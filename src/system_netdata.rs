//! `system.installNetdata`: the Netdata monitoring agent from Netdata's own
//! apt repository, listening on localhost only.
//!
//! - The signing key is compiled in ([`KEYRING`], fingerprint
//!   `6E15 5DC1 5390 6B73 765A  74A9 9DD4 A74C ECFA 8F4F`) and must hash to
//!   [`KEYRING_SHA256`]. Nothing fetched at run time decides what apt trusts.
//! - Only the releases `system.installDocker` accepts.
//! - A Netdata that is already there (any source) is left as it is.
//! - `bind to = localhost` and the opt-out of anonymous statistics are written
//!   before the package, so the agent never listens on the network. A
//!   `netdata.conf` that already exists is not touched and then nothing is
//!   installed: what it would listen on is not the engine's to guess.
//! - The repository file and key are removed again when apt fails.

use crate::{
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{
        self, CancellationToken, ProcessLimits, ProcessRequest, ProcessTermination,
        SubprocessDiagnostics,
    },
    site::SiteRelativePath,
    system_install_docker::supported_release,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        state::{self, TransactionStatus},
    },
    util::sha256_hex,
};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const OPERATION: &str = "system.installNetdata";
pub const KEYRING: &[u8] = include_bytes!("../assets/netdata-archive-keyring.asc");
pub const KEYRING_SHA256: &str = "a18bd0303840126254b05a972f20df17c851d1573d28866ff67f55e152762e4f";
const CONFIG: &str =
    "# Written by OrbDen: the panel reads Netdata over SSH.\n[web]\n    bind to = localhost\n";

pub struct Request {
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug)]
pub enum RequestError {
    InvalidRequestId,
    InvalidIdempotencyKey,
}

impl Request {
    pub fn parse(request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        Ok(Self {
            request_id: RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError::InvalidIdempotencyKey)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Host,
    Prepare,
    Update,
    Install,
    Start,
}

impl Stage {
    fn message(self) -> &'static str {
        match self {
            Self::Host => "this distribution release is not supported",
            Self::Prepare => "could not prepare the Netdata repository and configuration",
            Self::Update => "could not refresh the apt package index",
            Self::Install => "could not install Netdata",
            Self::Start => "Netdata was installed but its service does not run",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    /// `false` when Netdata was already there and nothing was changed.
    pub changed: bool,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub apt_get_program: &'a str,
    pub dpkg_query_program: &'a str,
    pub systemctl_program: &'a str,
    /// `/` on a real host; the files below are relative to it.
    pub root: &'a Path,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Run(Stage, process::ProcessRunError),
    Rejected(Stage, SubprocessDiagnostics),
    UnsupportedHost(String),
    SystemdRequired,
    UnmanagedConfig,
    PostCommit { result: InstallResult },
    Replayed { code: ErrorCode, message: String },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another Netdata installation is in progress".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Run(stage, error) => (process::spawn_error_code(error), stage.message().into()),
            Self::Rejected(stage, diagnostics) => (
                if diagnostics.timed_out {
                    ErrorCode::Timeout
                } else if diagnostics.cancelled {
                    ErrorCode::Cancelled
                } else {
                    ErrorCode::SubprocessFailed
                },
                stage.message().into(),
            ),
            Self::UnsupportedHost(why) => (ErrorCode::UnsupportedPlatform, why.clone()),
            Self::SystemdRequired => (
                ErrorCode::UnsupportedPlatform,
                crate::systemd::INSTALL_REQUIRED.into(),
            ),
            Self::UnmanagedConfig => (
                ErrorCode::Conflict,
                "/etc/netdata/netdata.conf already exists; install Netdata yourself".into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => (
                ErrorCode::Internal,
                "internal Netdata installation error".into(),
            ),
        }
    }
}

fn run_apt(
    ctx: &Context<'_>,
    stage: Stage,
    args: &[&str],
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let output = process::run(
        &ProcessRequest::new(ctx.apt_get_program)
            .args(args)
            .env("DEBIAN_FRONTEND", "noninteractive"),
        &ProcessLimits {
            timeout: Duration::from_secs(10 * 60),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        },
        cancel,
    )
    .map_err(|e| Error::Run(stage, e))?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(Error::Rejected(
            stage,
            SubprocessDiagnostics::from_output(ctx.apt_get_program, &output),
        ));
    }
    Ok(())
}

fn present(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<bool, Error> {
    // A static install lives outside dpkg.
    if ctx.root.join("opt/netdata").exists() || ctx.root.join("usr/sbin/netdata").exists() {
        return Ok(true);
    }
    let output = process::run(
        &ProcessRequest::new(ctx.dpkg_query_program).args(["-W", "-f=${Status}", "netdata"]),
        &ProcessLimits::default(),
        cancel,
    )
    .map_err(|e| Error::Run(Stage::Host, e))?;
    Ok(matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) && output.stdout.text().trim() == "install ok installed")
}

fn prepare(ctx: &Context<'_>, distribution: &str, codename: &str) -> std::io::Result<()> {
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};
    let write = |relative: &str, bytes: &[u8]| -> std::io::Result<()> {
        let path = ctx.root.join(relative);
        fs::create_dir_all(path.parent().expect("a file path"))?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    fs::remove_file(&path)?;
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                } else {
                    Err(e)
                }
            })?;
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))
    };
    write("etc/netdata/netdata.conf", CONFIG.as_bytes())?;
    write("etc/netdata/.opt-out-from-anonymous-statistics", b"")?;
    write(KEYRING_PATH, KEYRING)?;
    write(
        SOURCES_PATH,
        format!(
            "deb [signed-by=/{KEYRING_PATH}] https://repository.netdata.cloud/repos/stable/{distribution}/ {codename}/\n"
        )
        .as_bytes(),
    )
}

const KEYRING_PATH: &str = "etc/apt/keyrings/netdata.asc";
const SOURCES_PATH: &str = "etc/apt/sources.list.d/netdata.list";

fn install(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<bool, Error> {
    if present(ctx, cancel)? {
        return Ok(false);
    }
    let os_release = std::fs::read_to_string(ctx.root.join("etc/os-release"))
        .map_err(|_| Error::UnsupportedHost("missing a readable os-release".into()))?;
    let (distribution, codename) =
        supported_release(&os_release).map_err(Error::UnsupportedHost)?;
    let systemd_run_dir = ctx
        .root
        .join(crate::systemd::RUN_DIR.trim_start_matches('/'));
    if !crate::systemd::is_running(&systemd_run_dir).map_err(Error::Io)? {
        return Err(Error::SystemdRequired);
    }
    // Ours from an earlier, failed attempt is written again.
    match std::fs::read_to_string(ctx.root.join("etc/netdata/netdata.conf")) {
        Ok(text) if text != CONFIG => return Err(Error::UnmanagedConfig),
        _ => {}
    }
    if sha256_hex(KEYRING) != KEYRING_SHA256 {
        return Err(Error::Io(std::io::Error::other(
            "keyring checksum mismatch",
        )));
    }
    let undo = || {
        let _ = std::fs::remove_file(ctx.root.join(SOURCES_PATH));
        let _ = std::fs::remove_file(ctx.root.join(KEYRING_PATH));
    };
    prepare(ctx, &distribution, &codename).map_err(Error::Io)?;
    run_apt(ctx, Stage::Update, &["update", "-y"], cancel)
        .and_then(|()| {
            run_apt(
                ctx,
                Stage::Install,
                &[
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "install",
                    "-y",
                    "netdata",
                ],
                cancel,
            )
        })
        .inspect_err(|_| undo())?;
    for args in [
        ["enable", "--now", "netdata"].as_slice(),
        &["is-active", "netdata"],
    ] {
        let output = process::run(
            &ProcessRequest::new(ctx.systemctl_program).args(args),
            &ProcessLimits::default(),
            cancel,
        )
        .map_err(|e| Error::Run(Stage::Start, e))?;
        if !matches!(
            output.termination,
            ProcessTermination::Exited { success: true, .. }
        ) {
            return Err(Error::Rejected(
                Stage::Start,
                SubprocessDiagnostics::from_output(ctx.systemctl_program, &output),
            ));
        }
    }
    Ok(true)
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<InstallResult, Error> {
    let scope_path = SiteRelativePath::parse("system-netdata").unwrap();
    ctx.engine_state
        .create_dir_all(&scope_path)
        .map_err(Error::Io)?;
    let scope = ctx
        .engine_state
        .open_managed_dir(&scope_path)
        .map_err(Error::Io)?;
    for child in ["locks", "transactions", "audit"] {
        scope
            .create_dir_all(&SiteRelativePath::parse(child).unwrap())
            .map_err(Error::Io)?;
    }
    let admitted = match preflight::run(
        &scope,
        req.request_id,
        req.idempotency_key.as_ref(),
        OPERATION,
    )
    .map_err(Error::Preflight)?
    {
        preflight::Outcome::Replay(id) => return replay(&scope, id),
        preflight::Outcome::Proceed(value) => value,
    };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path =
        SiteRelativePath::parse(format!("transactions/{}.json", req.request_id)).unwrap();
    let audit_path = SiteRelativePath::parse("audit/events.jsonl").unwrap();

    let changed = match install(ctx, cancel) {
        Ok(changed) => changed,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };

    let result = InstallResult {
        changed,
        completed_at_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    state
        .mark_committed(serde_json::to_value(&result).unwrap())
        .unwrap();
    if state::save(&scope, &state_path, &state).is_err() {
        drop(lock);
        return Err(Error::PostCommit { result });
    }
    let _ = audit::append(
        &scope,
        &audit_path,
        &AuditRecord::result(req.request_id, true, None),
    );
    drop(lock);
    Ok(result)
}

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<InstallResult, Error> {
    let path = SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap();
    let loaded = state::load(scope, &path)
        .map_err(|error| Error::Io(std::io::Error::other(format!("{error:?}"))))?;
    if loaded.operation != OPERATION {
        return Err(Error::Io(std::io::Error::other(
            "transaction operation mismatch",
        )));
    }
    match loaded.status {
        TransactionStatus::InProgress => Err(Error::ReplayInProgress),
        TransactionStatus::Committed => {
            serde_json::from_value(loaded.outcome.unwrap().result.unwrap())
                .map_err(|error| Error::Io(std::io::Error::other(error)))
        }
        TransactionStatus::Failed => {
            let outcome = loaded.outcome.unwrap();
            Err(Error::Replayed {
                code: outcome.error_code.unwrap_or(ErrorCode::Internal),
                message: outcome.error_message.unwrap_or_default(),
            })
        }
    }
}

fn fail(
    scope: &ManagedRoot,
    state_path: &SiteRelativePath,
    audit_path: &SiteRelativePath,
    mut state: crate::transaction::state::TransactionState,
    error: Error,
) -> Error {
    let (code, message) = error.protocol();
    let _ = state.mark_failed(code, message);
    let _ = state::save(scope, state_path, &state);
    let _ = audit::append(
        scope,
        audit_path,
        &AuditRecord::result(state.request_id, false, Some(code)),
    );
    error
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn script(directory: &Path, name: &str, body: &str) -> String {
        let path = directory.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    struct Run {
        dir: tempfile::TempDir,
        result: Result<InstallResult, Error>,
    }

    impl Run {
        fn calls(&self) -> String {
            fs::read_to_string(self.dir.path().join("calls.log")).unwrap_or_default()
        }
        fn has(&self, path: &str) -> bool {
            self.dir.path().join(path).exists()
        }
    }

    fn run(os: &str, installed: bool, apt_exit: i32, config: Option<&str>) -> Run {
        run_with_systemd(os, installed, apt_exit, config, true)
    }

    fn run_with_systemd(
        os: &str,
        installed: bool,
        apt_exit: i32,
        config: Option<&str>,
        systemd_running: bool,
    ) -> Run {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc/netdata")).unwrap();
        if systemd_running {
            fs::create_dir_all(root.join("run/systemd/system")).unwrap();
        }
        fs::write(root.join("etc/os-release"), os).unwrap();
        if let Some(text) = config {
            fs::write(root.join("etc/netdata/netdata.conf"), text).unwrap();
        }
        let log = root.join("calls.log");
        let record = format!("echo \"$(basename $0) $*\" >> '{}'", log.display());
        let apt = script(root, "apt-get", &format!("{record}; exit {apt_exit}"));
        let systemctl = script(root, "systemctl", &record);
        let dpkg = script(
            root,
            "dpkg-query",
            if installed {
                "printf 'install ok installed'"
            } else {
                "exit 1"
            },
        );
        let state = ManagedRoot::open(&crate::site::TrustedRoot::parse(root).unwrap()).unwrap();
        let ctx = Context {
            engine_state: &state,
            apt_get_program: &apt,
            dpkg_query_program: &dpkg,
            systemctl_program: &systemctl,
            root,
        };
        let request = Request::parse(ID, None).unwrap();
        let result = execute(&ctx, &request, &CancellationToken::default());
        Run { dir, result }
    }

    const NOBLE: &str = "ID=ubuntu\nVERSION_CODENAME=noble\n";

    #[test]
    fn requires_systemd_before_installing_and_accepts_an_existing_installation() {
        let absent = run_with_systemd(NOBLE, false, 0, None, false);
        assert!(matches!(absent.result, Err(Error::SystemdRequired)));
        assert!(absent.calls().is_empty());
        assert!(!absent.has(SOURCES_PATH) && !absent.has(KEYRING_PATH));
        assert!(!absent.has("etc/netdata/netdata.conf"));
        let already_installed = run_with_systemd(NOBLE, true, 0, None, false);
        assert!(!already_installed.result.as_ref().unwrap().changed);
        assert!(already_installed.calls().is_empty());
    }

    #[test]
    fn writes_the_localhost_config_and_the_repository_then_installs() {
        let run = run(NOBLE, false, 0, None);
        assert!(run.result.as_ref().unwrap().changed);
        let read = |p: &str| fs::read_to_string(run.dir.path().join(p)).unwrap();
        assert!(read("etc/netdata/netdata.conf").contains("bind to = localhost"));
        assert!(run.has("etc/netdata/.opt-out-from-anonymous-statistics"));
        assert!(read(SOURCES_PATH).contains("/repos/stable/ubuntu/ noble/"));
        let calls = run.calls();
        assert!(calls.contains("apt-get update -y"), "{calls}");
        assert!(calls.contains("install -y netdata"), "{calls}");
        assert!(calls.contains("systemctl enable --now netdata"), "{calls}");
    }

    #[test]
    fn leaves_an_existing_netdata_and_refuses_a_foreign_config_or_release() {
        let there = run(NOBLE, true, 0, None);
        assert!(!there.result.as_ref().unwrap().changed);
        assert!(there.calls().is_empty());
        for (os, config) in [
            (NOBLE, Some("[web]\n bind to = *\n")),
            ("ID=fedora\nVERSION_CODENAME=x\n", None),
        ] {
            let refused = run(os, false, 0, config);
            assert!(refused.result.is_err(), "{os}");
            assert!(refused.calls().is_empty());
            assert!(!refused.has(SOURCES_PATH));
        }
    }

    #[test]
    fn a_failed_apt_removes_the_repository_again() {
        let run = run(NOBLE, false, 1, None);
        assert!(matches!(run.result, Err(Error::Rejected(Stage::Update, _))));
        assert!(!run.has(SOURCES_PATH) && !run.has(KEYRING_PATH));
    }

    #[test]
    fn the_compiled_key_matches_its_pin() {
        assert_eq!(sha256_hex(KEYRING), KEYRING_SHA256);
    }
}
