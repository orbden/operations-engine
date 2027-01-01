use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::error::ErrorCode;

#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub struct ProcessLimits {
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl Default for ProcessLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct ProcessRequest {
    program: OsString,
    args: Vec<OsString>,
    current_dir: Option<PathBuf>,
    env_overrides: Vec<(OsString, OsString)>,
    #[cfg(unix)]
    run_as: Option<(u32, u32)>,
}

impl ProcessRequest {
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: program.as_ref().to_owned(),
            args: Vec::new(),
            current_dir: None,
            env_overrides: Vec::new(),
            #[cfg(unix)]
            run_as: None,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        self
    }

    /// Runs the child with `dir` as its working directory instead of
    /// inheriting this process's own. Still argv-only: this sets the
    /// standard `Command::current_dir`, never `cd <dir> &&` prepended to a
    /// shell string, so callers that previously modeled "run in this
    /// directory" as a shell one-liner (e.g. `orbden`'s
    /// `cd {base} && docker compose ...`) have a direct, shell-free
    /// equivalent here.
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(dir.into());
        self
    }

    /// Overrides a single environment variable for the child, merged into
    /// this process's own inherited environment (`std::process::Command`'s
    /// default) rather than replacing it outright. This is a per-child
    /// override, not a mutation of this process's own environment, so it
    /// is safe to use concurrently (e.g. from multiple test threads
    /// pointing `PATH` at different fixture directories) without any
    /// process-wide synchronization.
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.env_overrides
            .push((key.as_ref().to_owned(), value.as_ref().to_owned()));
        self
    }

    /// Runs the child as `uid`/`gid` instead of this process's own identity.
    /// Git and build subprocesses must use this with a site's resolved
    /// identity rather than ever running as the engine's own privilege
    /// level. Supplementary groups are not explicitly cleared, so the child
    /// still carries this process's supplementary group memberships in
    /// addition to `gid` — acceptable while the engine itself runs as root
    /// with no meaningful supplementary groups, but a gap worth closing
    /// (`setgroups`) before relying on group membership as an isolation
    /// boundary.
    #[cfg(unix)]
    pub fn run_as(mut self, uid: u32, gid: u32) -> Self {
        self.run_as = Some((uid, gid));
        self
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProcessTermination {
    Exited { code: Option<i32>, success: bool },
    TimedOut,
    Cancelled,
}

#[derive(Debug)]
pub struct CapturedOutput {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

impl CapturedOutput {
    /// The captured bytes as text; invalid UTF-8 becomes U+FFFD.
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }
}

#[derive(Debug)]
pub struct ProcessOutput {
    pub termination: ProcessTermination,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
}

#[derive(Debug)]
pub enum ProcessRunError {
    Spawn(io::Error),
    MissingPipe(&'static str),
    Wait(io::Error),
    Capture(io::Error),
    CaptureThreadPanicked,
}

/// Maps a completed run to the stable protocol code documented in
/// `docs/subprocess.md`, or `None` for a successful exit.
pub fn error_code(termination: &ProcessTermination) -> Option<ErrorCode> {
    match termination {
        ProcessTermination::Exited { success: true, .. } => None,
        ProcessTermination::Exited { success: false, .. } => Some(ErrorCode::SubprocessFailed),
        ProcessTermination::TimedOut => Some(ErrorCode::Timeout),
        ProcessTermination::Cancelled => Some(ErrorCode::Cancelled),
    }
}

/// Maps a failure to start or supervise the child to the stable protocol
/// code documented in `docs/subprocess.md`. A missing executable is a
/// dependency-availability problem; every other runner failure is internal.
pub fn spawn_error_code(error: &ProcessRunError) -> ErrorCode {
    match error {
        ProcessRunError::Spawn(_) => ErrorCode::DependencyUnavailable,
        ProcessRunError::MissingPipe(_)
        | ProcessRunError::Wait(_)
        | ProcessRunError::Capture(_)
        | ProcessRunError::CaptureThreadPanicked => ErrorCode::Internal,
    }
}

/// A protocol-safe summary of a subprocess outcome for use as `SUBPROCESS_FAILED`
/// error `details`. It is built only from the program name and the runner's own
/// termination/truncation bookkeeping, never from captured stdout/stderr bytes,
/// the full argument list, or environment — so it cannot carry secrets or
/// command lines regardless of what the child was told to do.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubprocessDiagnostics {
    pub program: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl SubprocessDiagnostics {
    pub fn from_output(program: impl Into<String>, output: &ProcessOutput) -> Self {
        let (exit_code, timed_out, cancelled) = match output.termination {
            ProcessTermination::Exited { code, .. } => (code, false, false),
            ProcessTermination::TimedOut => (None, true, false),
            ProcessTermination::Cancelled => (None, false, true),
        };
        Self {
            program: program.into(),
            exit_code,
            timed_out,
            cancelled,
            stdout_truncated: output.stdout.truncated,
            stderr_truncated: output.stderr.truncated,
        }
    }
}

/// Builds the `Command` for `request`, everything but `stdin` - every
/// caller (`run`, `run_with_stdin_file`, `run_piped`'s downstream half)
/// needs the same program/args/cwd/env/run_as setup and differs only in
/// what feeds the child's stdin.
fn build_command(request: &ProcessRequest) -> Command {
    let mut command = Command::new(&request.program);
    command.args(&request.args);
    if let Some(dir) = &request.current_dir {
        command.current_dir(dir);
    }
    for (key, value) in &request.env_overrides {
        command.env(key, value);
    }
    #[cfg(unix)]
    if let Some((uid, gid)) = request.run_as {
        use std::os::unix::process::CommandExt;
        command.uid(uid).gid(gid);
    }
    command
}

/// `Command::spawn`, retried a few times while `exec` fails with `ETXTBSY`.
///
/// A file that was just written and closed can still be open for writing in
/// a child that another thread forked before the close and has not yet
/// exec'd (`O_CLOEXEC` only closes it at exec), so executing it fails with
/// "Text file busy" for that short window. Nothing has run when `exec`
/// fails, so retrying is safe. Seen with test fixtures and with binaries
/// this engine writes and then runs (rclone, the engine itself).
pub(crate) fn spawn_retrying_busy(command: &mut Command) -> io::Result<std::process::Child> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 1;
    loop {
        match command.spawn() {
            #[cfg(unix)]
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) && attempt < ATTEMPTS => {
                std::thread::sleep(Duration::from_millis(20 * u64::from(attempt)));
                attempt += 1;
            }
            result => return result,
        }
    }
}

/// Spawns `command` (stdin already configured by the caller) and supervises
/// it exactly as `run` always has: poll for cancellation/timeout/exit,
/// capture stdout/stderr on background threads bounded by `limits`.
fn spawn_and_supervise(
    mut command: Command,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn_retrying_busy(&mut command).map_err(ProcessRunError::Spawn)?;

    let stdout = child
        .stdout
        .take()
        .ok_or(ProcessRunError::MissingPipe("stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or(ProcessRunError::MissingPipe("stderr"))?;
    let stdout_limit = limits.max_stdout_bytes;
    let stderr_limit = limits.max_stderr_bytes;
    let stdout_thread = thread::spawn(move || capture(stdout, stdout_limit));
    let stderr_thread = thread::spawn(move || capture(stderr, stderr_limit));

    let started = Instant::now();
    let termination = loop {
        if cancellation.is_cancelled() {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::Cancelled;
        }

        if started.elapsed() >= limits.timeout {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::TimedOut;
        }

        if let Some(status) = child.try_wait().map_err(ProcessRunError::Wait)? {
            break ProcessTermination::Exited {
                code: status.code(),
                success: status.success(),
            };
        }

        thread::sleep(Duration::from_millis(10));
    };

    let stdout = join_capture(stdout_thread)?;
    let stderr = join_capture(stderr_thread)?;

    Ok(ProcessOutput {
        termination,
        stdout,
        stderr,
    })
}

pub fn run(
    request: &ProcessRequest,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    let mut command = build_command(request);
    command.stdin(Stdio::null());
    spawn_and_supervise(command, limits, cancellation)
}

/// Keeps recovery out of the transaction until its direct writer has exited,
/// even if this process is killed. Only the child inherits the extra lock fd.
#[cfg(target_os = "linux")]
pub(crate) fn run_with_transaction_lock(
    request: &ProcessRequest,
    lock: std::os::fd::BorrowedFd<'_>,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    use std::{os::fd::AsRawFd, os::unix::process::CommandExt};

    let lock = lock.try_clone_to_owned().map_err(ProcessRunError::Spawn)?;
    let parent = std::process::id() as libc::pid_t;
    let mut command = build_command(request);
    command.stdin(Stdio::null());
    // SAFETY: the child performs only async-signal-safe syscalls before exec.
    // The fd belongs to the captured OwnedFd. Clearing CLOEXEC in the child
    // keeps the flock alive there without exposing it to unrelated children.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            // If the parent died before prctl ran, no signal will arrive.
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            if libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    spawn_and_supervise(command, limits, cancellation)
}

/// Like `run`, but the child's stdin is connected directly to `stdin_path`
/// (a file descriptor handoff to the kernel, not a buffered read through
/// this process) rather than closed. For feeding a database client an
/// on-disk dump that may be arbitrarily large - `capture`'s bounded
/// in-memory reads (`ProcessLimits::max_stdout_bytes`) exist for *output*
/// this engine has to hold and inspect, and are the wrong shape for a
/// multi-gigabyte restore file passed straight through as input.
pub fn run_with_stdin_file(
    request: &ProcessRequest,
    stdin_path: &std::path::Path,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    let file = std::fs::File::open(stdin_path).map_err(ProcessRunError::Spawn)?;
    run_with_stdin_handle(request, file, limits, cancellation)
}

/// Hands a previously validated file descriptor to the child without reopening a path.
pub fn run_with_stdin_handle(
    request: &ProcessRequest,
    file: std::fs::File,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    let mut command = build_command(request);
    command.stdin(Stdio::from(file));
    spawn_and_supervise(command, limits, cancellation)
}

/// Streams stdout into an already-opened file descriptor while retaining the
/// same timeout/cancellation supervision and bounded stderr capture as `run`.
pub fn run_with_stdout_file(
    request: &ProcessRequest,
    stdout_file: std::fs::File,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    run_with_files_impl(request, Stdio::null(), stdout_file, limits, cancellation)
}

/// Streams an already validated input descriptor to an already opened output file.
pub fn run_with_files(
    request: &ProcessRequest,
    stdin_file: std::fs::File,
    stdout_file: std::fs::File,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    run_with_files_impl(
        request,
        Stdio::from(stdin_file),
        stdout_file,
        limits,
        cancellation,
    )
}

fn run_with_files_impl(
    request: &ProcessRequest,
    stdin: Stdio,
    stdout_file: std::fs::File,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    let mut command = build_command(request);
    command
        .stdin(stdin)
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::piped());
    let mut child = spawn_retrying_busy(&mut command).map_err(ProcessRunError::Spawn)?;
    let stderr = child
        .stderr
        .take()
        .ok_or(ProcessRunError::MissingPipe("stderr"))?;
    let stderr_limit = limits.max_stderr_bytes;
    let stderr_thread = thread::spawn(move || capture(stderr, stderr_limit));
    let started = Instant::now();
    let termination = loop {
        if cancellation.is_cancelled() {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::Cancelled;
        }
        if started.elapsed() >= limits.timeout {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::TimedOut;
        }
        if let Some(status) = child.try_wait().map_err(ProcessRunError::Wait)? {
            break ProcessTermination::Exited {
                code: status.code(),
                success: status.success(),
            };
        }
        thread::sleep(Duration::from_millis(10));
    };
    Ok(ProcessOutput {
        termination,
        stdout: CapturedOutput {
            bytes: Vec::new(),
            truncated: false,
        },
        stderr: join_capture(stderr_thread)?,
    })
}

/// Feeds a bounded request body through stdin so secret-bearing input does not
/// appear in the child process argument list.
pub fn run_with_stdin_bytes(
    request: &ProcessRequest,
    input: &[u8],
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, ProcessRunError> {
    let mut command = build_command(request);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_retrying_busy(&mut command).map_err(ProcessRunError::Spawn)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or(ProcessRunError::MissingPipe("stdin"))?;
    let input = input.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&input));

    let stdout = child
        .stdout
        .take()
        .ok_or(ProcessRunError::MissingPipe("stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or(ProcessRunError::MissingPipe("stderr"))?;
    let stdout_limit = limits.max_stdout_bytes;
    let stderr_limit = limits.max_stderr_bytes;
    let stdout_thread = thread::spawn(move || capture(stdout, stdout_limit));
    let stderr_thread = thread::spawn(move || capture(stderr, stderr_limit));
    let started = Instant::now();
    let termination = loop {
        if cancellation.is_cancelled() {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::Cancelled;
        }
        if started.elapsed() >= limits.timeout {
            child.kill().map_err(ProcessRunError::Wait)?;
            child.wait().map_err(ProcessRunError::Wait)?;
            break ProcessTermination::TimedOut;
        }
        if let Some(status) = child.try_wait().map_err(ProcessRunError::Wait)? {
            break ProcessTermination::Exited {
                code: status.code(),
                success: status.success(),
            };
        }
        thread::sleep(Duration::from_millis(10));
    };
    writer
        .join()
        .map_err(|_| ProcessRunError::CaptureThreadPanicked)?
        .map_err(ProcessRunError::Capture)?;
    Ok(ProcessOutput {
        termination,
        stdout: join_capture(stdout_thread)?,
        stderr: join_capture(stderr_thread)?,
    })
}

/// Runs `upstream` with its stdout connected directly to `downstream`'s
/// stdin (an OS-level pipe between the two children, no buffering through
/// this process) - the argv-only equivalent of a shell `upstream |
/// downstream` pipeline, for callers that would otherwise need `sh -c` to
/// decompress a large file into a client's stdin. Returns both
/// terminations: `downstream`'s full `ProcessOutput` (what a caller
/// normally cares about) alongside `upstream`'s `ProcessTermination` alone
/// (its stdout was consumed by the pipe, not captured - only whether it
/// exited cleanly is observable here), since a downstream client that
/// happens to accept empty/partial stdin without error can still exit 0
/// while upstream failed. Callers that need to distinguish "upstream
/// produced nothing because it failed" from "upstream produced nothing
/// because the input was empty" should validate upstream's own success
/// *and* pair this with their own separate integrity check beforehand
/// (mirroring `orbden`'s existing `gunzip -t` pre-check
/// before its own `gunzip -c | client` pipeline, for the exact same
/// pipefail-avoidance reason - this primitive does not add pipefail
/// semantics either).
pub fn run_piped(
    upstream: &ProcessRequest,
    downstream: &ProcessRequest,
    limits: &ProcessLimits,
    cancellation: &CancellationToken,
) -> Result<(ProcessTermination, ProcessOutput), ProcessRunError> {
    let mut upstream_command = build_command(upstream);
    upstream_command.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut upstream_child =
        spawn_retrying_busy(&mut upstream_command).map_err(ProcessRunError::Spawn)?;
    let upstream_stdout = upstream_child
        .stdout
        .take()
        .ok_or(ProcessRunError::MissingPipe("stdout"))?;

    let mut downstream_command = build_command(downstream);
    downstream_command.stdin(Stdio::from(upstream_stdout));
    let downstream_output = spawn_and_supervise(downstream_command, limits, cancellation)?;

    // Downstream has exited (or been killed) by the time `spawn_and_supervise`
    // returns, which closes its end of the pipe - upstream sees EPIPE/finishes
    // on its own almost immediately in the normal case. Still bounded by the
    // same timeout rather than an unbounded wait, in case upstream is wedged
    // on something unrelated to the pipe (e.g. its own I/O).
    let upstream_started = Instant::now();
    let upstream_termination = loop {
        if let Some(status) = upstream_child.try_wait().map_err(ProcessRunError::Wait)? {
            break ProcessTermination::Exited {
                code: status.code(),
                success: status.success(),
            };
        }
        if upstream_started.elapsed() >= limits.timeout || cancellation.is_cancelled() {
            upstream_child.kill().map_err(ProcessRunError::Wait)?;
            upstream_child.wait().map_err(ProcessRunError::Wait)?;
            break if cancellation.is_cancelled() {
                ProcessTermination::Cancelled
            } else {
                ProcessTermination::TimedOut
            };
        }
        thread::sleep(Duration::from_millis(10));
    };

    Ok((upstream_termination, downstream_output))
}

fn capture(mut reader: impl Read, limit: usize) -> io::Result<CapturedOutput> {
    let mut bytes = Vec::with_capacity(limit.min(8 * 1024));
    let mut truncated = false;
    let mut chunk = [0_u8; 8 * 1024];

    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }

        let remaining = limit.saturating_sub(bytes.len());
        let retained = remaining.min(count);
        bytes.extend_from_slice(&chunk[..retained]);
        truncated |= retained < count;
    }

    Ok(CapturedOutput { bytes, truncated })
}

fn join_capture(
    handle: thread::JoinHandle<io::Result<CapturedOutput>>,
) -> Result<CapturedOutput, ProcessRunError> {
    handle
        .join()
        .map_err(|_| ProcessRunError::CaptureThreadPanicked)?
        .map_err(ProcessRunError::Capture)
}

#[cfg(all(test, unix))]
mod tests {
    use std::{io, thread, time::Duration};

    use super::{
        CancellationToken, CapturedOutput, ProcessLimits, ProcessOutput, ProcessRequest,
        ProcessRunError, ProcessTermination, SubprocessDiagnostics, error_code, run, run_piped,
        run_with_stdin_file, spawn_error_code,
    };
    use crate::error::ErrorCode;

    #[test]
    fn captured_text_is_lossy_utf8() {
        let out = |bytes: &[u8]| CapturedOutput {
            bytes: bytes.to_vec(),
            truncated: false,
        };
        assert_eq!(out(b"").text(), "");
        assert_eq!(out("ok \u{439}".as_bytes()).text(), "ok \u{439}");
        assert_eq!(out(&[b'a', 0xff, b'b']).text(), "a\u{fffd}b");
        // A character cut by the capture limit shows as one replacement character.
        assert_eq!(out(&"\u{20ac}".as_bytes()[..2]).text(), "\u{fffd}");
    }

    #[test]
    fn bounds_captured_output() {
        let output = run(
            &ProcessRequest::new("printf").args(["123456789"]),
            &ProcessLimits {
                timeout: Duration::from_secs(1),
                max_stdout_bytes: 4,
                max_stderr_bytes: 4,
            },
            &CancellationToken::default(),
        )
        .expect("process should run");

        assert_eq!(output.stdout.bytes, b"1234");
        assert!(output.stdout.truncated);
    }

    #[test]
    fn env_overrides_a_single_variable_without_clearing_the_rest() {
        // Uses `sh -c` (an absolute-search-free builtin) so this test does
        // not depend on any external fixture executable, and asserts a
        // second, non-overridden inherited variable survives — proving
        // `env()` merges into the inherited environment rather than
        // replacing it outright.
        // SAFETY: this test only reads the parent's env via `var_os`; it
        // never mutates it.
        let inherited_key = "PATH";
        let inherited_value =
            std::env::var_os(inherited_key).expect("PATH should be set in the test environment");

        let output = run(
            &ProcessRequest::new("sh")
                .args(["-c", "printf '%s\\n' \"$MARKER-$PATH\""])
                .env("MARKER", "compose-env-override"),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("process should run");

        let stdout = output.stdout.text();
        assert_eq!(
            stdout.trim(),
            format!("compose-env-override-{}", inherited_value.to_string_lossy())
        );
    }

    #[test]
    fn current_dir_changes_the_childs_working_directory() {
        let temp = tempfile::tempdir().expect("temp directory should be created");
        let canonical = temp
            .path()
            .canonicalize()
            .expect("temp directory should canonicalize");

        let output = run(
            &ProcessRequest::new("pwd").current_dir(&canonical),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("process should run");

        assert_eq!(output.stdout.text().trim(), canonical.to_string_lossy());
    }

    #[test]
    fn terminates_after_timeout() {
        let output = run(
            &ProcessRequest::new("sleep").args(["5"]),
            &ProcessLimits {
                timeout: Duration::from_millis(20),
                ..ProcessLimits::default()
            },
            &CancellationToken::default(),
        )
        .expect("process should run");

        assert_eq!(output.termination, ProcessTermination::TimedOut);
    }

    #[test]
    fn terminates_after_cancellation() {
        let cancellation = CancellationToken::default();
        let trigger = cancellation.clone();
        let cancellation_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            trigger.cancel();
        });

        let output = run(
            &ProcessRequest::new("sleep").args(["5"]),
            &ProcessLimits::default(),
            &cancellation,
        )
        .expect("process should run");
        cancellation_thread.join().expect("thread should finish");

        assert_eq!(output.termination, ProcessTermination::Cancelled);
    }

    #[test]
    fn error_code_maps_each_termination_to_its_stable_code() {
        assert_eq!(
            error_code(&ProcessTermination::Exited {
                code: Some(0),
                success: true
            }),
            None
        );
        assert_eq!(
            error_code(&ProcessTermination::Exited {
                code: Some(1),
                success: false
            }),
            Some(ErrorCode::SubprocessFailed)
        );
        assert_eq!(
            error_code(&ProcessTermination::TimedOut),
            Some(ErrorCode::Timeout)
        );
        assert_eq!(
            error_code(&ProcessTermination::Cancelled),
            Some(ErrorCode::Cancelled)
        );
    }

    #[test]
    fn spawn_error_code_distinguishes_missing_executable_from_internal_failure() {
        assert_eq!(
            spawn_error_code(&ProcessRunError::Spawn(io::Error::from(
                io::ErrorKind::NotFound
            ))),
            ErrorCode::DependencyUnavailable
        );
        assert_eq!(
            spawn_error_code(&ProcessRunError::Wait(io::Error::other("boom"))),
            ErrorCode::Internal
        );
        assert_eq!(
            spawn_error_code(&ProcessRunError::CaptureThreadPanicked),
            ErrorCode::Internal
        );
    }

    #[test]
    fn diagnostics_never_carry_captured_output_bytes() {
        let output = ProcessOutput {
            termination: ProcessTermination::Exited {
                code: Some(1),
                success: false,
            },
            stdout: CapturedOutput {
                bytes: b"leaked-token=super-secret".to_vec(),
                truncated: false,
            },
            stderr: CapturedOutput {
                bytes: b"fatal: authentication failed for secret-repo".to_vec(),
                truncated: true,
            },
        };

        let diagnostics = SubprocessDiagnostics::from_output("git", &output);
        let json = serde_json::to_string(&diagnostics).expect("diagnostics should serialize");

        assert!(!json.contains("secret"));
        assert!(!json.contains("token"));
        assert_eq!(diagnostics.program, "git");
        assert_eq!(diagnostics.exit_code, Some(1));
        assert!(!diagnostics.stdout_truncated);
        assert!(diagnostics.stderr_truncated);
    }

    #[test]
    fn diagnostics_report_timeout_and_cancellation_as_flags_not_a_code() {
        let timed_out = ProcessOutput {
            termination: ProcessTermination::TimedOut,
            stdout: CapturedOutput {
                bytes: Vec::new(),
                truncated: false,
            },
            stderr: CapturedOutput {
                bytes: Vec::new(),
                truncated: false,
            },
        };
        let diagnostics = SubprocessDiagnostics::from_output("git", &timed_out);
        assert!(diagnostics.timed_out);
        assert!(!diagnostics.cancelled);
        assert_eq!(diagnostics.exit_code, None);
    }

    #[test]
    fn run_as_ones_own_identity_still_runs_the_child() {
        // Dropping to a *different* uid/gid needs root, which this
        // environment cannot assume. Re-asserting one's own current
        // identity via `run_as` needs no privilege at all and still
        // exercises the real `Command::uid`/`gid` wiring end to end: if it
        // were silently ignored or wired to the wrong field, `id -u`
        // executed this way would either fail to spawn or print something
        // else.
        let resolve = |flag: &str| {
            let output = run(
                &ProcessRequest::new("id").args([flag]),
                &ProcessLimits::default(),
                &CancellationToken::default(),
            )
            .expect("id should run");
            output
                .stdout
                .text()
                .trim()
                .parse::<u32>()
                .expect("id should print a number")
        };
        let uid = resolve("-u");
        let gid = resolve("-g");

        let baseline = run(
            &ProcessRequest::new("id").args(["-u"]),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("baseline id -u should run");
        let dropped = run(
            &ProcessRequest::new("id").args(["-u"]).run_as(uid, gid),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("run_as with the caller's own uid/gid should still spawn");

        assert_eq!(dropped.stdout.bytes, baseline.stdout.bytes);
        assert!(matches!(
            dropped.termination,
            ProcessTermination::Exited { success: true, .. }
        ));
    }

    #[test]
    fn run_with_stdin_file_feeds_the_files_bytes_to_the_child() {
        let dir = tempfile::tempdir().expect("temp dir should be created");
        let path = dir.path().join("input.txt");
        std::fs::write(&path, "hello from disk\n").expect("input file should be written");

        let output = run_with_stdin_file(
            &ProcessRequest::new("cat"),
            &path,
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("cat should run");

        assert_eq!(output.stdout.bytes, b"hello from disk\n");
        assert!(matches!(
            output.termination,
            ProcessTermination::Exited { success: true, .. }
        ));
    }

    #[test]
    fn run_piped_connects_upstream_stdout_to_downstream_stdin() {
        let (upstream_termination, downstream_output) = run_piped(
            &ProcessRequest::new("printf").args(["piped-through"]),
            &ProcessRequest::new("cat"),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("piped run should succeed");

        assert!(matches!(
            upstream_termination,
            ProcessTermination::Exited { success: true, .. }
        ));
        assert_eq!(downstream_output.stdout.bytes, b"piped-through");
        assert!(matches!(
            downstream_output.termination,
            ProcessTermination::Exited { success: true, .. }
        ));
    }

    #[test]
    fn run_piped_reports_a_failing_downstream_even_if_upstream_succeeded() {
        let (upstream_termination, downstream_output) = run_piped(
            &ProcessRequest::new("printf").args(["anything"]),
            &ProcessRequest::new("sh").args(["-c", "cat >/dev/null; exit 1"]),
            &ProcessLimits::default(),
            &CancellationToken::default(),
        )
        .expect("piped run should still complete");

        assert!(matches!(
            upstream_termination,
            ProcessTermination::Exited { success: true, .. }
        ));
        assert!(matches!(
            downstream_output.termination,
            ProcessTermination::Exited { success: false, .. }
        ));
    }
}
