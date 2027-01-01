//! Download one remote backup artifact into the fixed imports directory and
//! verify its declared SHA-256 before publishing it. The caller verifies the
//! snapshot manifest and supplies the digest; this operation owns the mutation.

use crate::util::sha256_reader;
use crate::{
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{self, CancellationToken, ProcessLimits, ProcessRequest},
    site::SiteRelativePath,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        lock::SiteLockGuard,
        state::{self, TransactionStatus},
    },
};
use serde::Deserialize;
use std::{fs, path::Path, time::Duration};

pub const OPERATION: &str = "backup.importRemote";
pub const IMPORT_ROOT: &str = "/root/db-backups/imports";
pub const RCLONE_CONFIG: &str = "/root/.wcp/rclone.conf";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    remote_name: String,
    bucket: String,
    prefix: String,
    filename: String,
    sha256: String,
}

pub struct Request {
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    remote_path: String,
    basename: String,
    digest: String,
}

impl Request {
    pub fn parse(json: &str, id: &str, key: Option<&str>) -> Result<Self, &'static str> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| "invalid request JSON")?;
        let directory = remote_directory(&plan.remote_name, &plan.bucket, &plan.prefix)?;
        if !safe_remote_path(&plan.filename) {
            return Err("invalid remote path");
        }
        if plan.sha256.len() != 64 || !plan.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid SHA-256 digest");
        }
        let basename = plan
            .filename
            .rsplit('/')
            .next()
            .ok_or("invalid filename")?
            .to_owned();
        Ok(Self {
            request_id: RequestId::parse(id).map_err(|_| "invalid request ID")?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| "invalid idempotency key")?,
            remote_path: format!("{directory}/{}", plan.filename),
            basename,
            digest: plan.sha256.to_ascii_lowercase(),
        })
    }
}

/// Validate a directory on an already configured rclone remote.
pub(crate) fn remote_directory(
    remote: &str,
    bucket: &str,
    prefix: &str,
) -> Result<String, &'static str> {
    if remote.is_empty()
        || remote.len() > 64
        || !remote
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !remote
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        || bucket.is_empty()
        || bucket.len() > 63
        || !bucket
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !bucket
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    {
        return Err("invalid remote or bucket");
    }
    if prefix.is_empty() {
        return Ok(format!("{remote}:{bucket}"));
    }
    if !safe_remote_path(prefix) {
        return Err("invalid remote path");
    }
    Ok(format!("{remote}:{bucket}/{prefix}"))
}

fn safe_remote_path(path: &str) -> bool {
    path.len() <= 1024
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.contains('\\')
                && !part.chars().any(char::is_control)
        })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub file_path: String,
    pub sha256: String,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub import_root: &'a Path,
    pub rclone_config: &'a Path,
    pub rclone_program: &'a str,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Run(process::ProcessRunError),
    Rejected(ErrorCode),
    DigestMismatch,
    Replayed { code: ErrorCode, message: String },
    PostCommit { result: ImportResult },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) | Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "remote import is already in progress".into(),
            ),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "remote download could not start".into(),
            ),
            Self::Rejected(code) => (*code, "remote download failed".into()),
            Self::DigestMismatch => (
                ErrorCode::InvalidInput,
                "remote artifact SHA-256 did not match".into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            _ => (
                ErrorCode::Internal,
                "remote import could not complete".into(),
            ),
        }
    }
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<ImportResult, Error> {
    let scope_path = SiteRelativePath::parse("backup-import-remote").unwrap();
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
    let result = download(ctx, req, &lock, cancel);
    let result = match result {
        Ok(value) => value,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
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

fn download(
    ctx: &Context<'_>,
    req: &Request,
    lock: &SiteLockGuard<'_>,
    cancel: &CancellationToken,
) -> Result<ImportResult, Error> {
    fs::create_dir_all(ctx.import_root).map_err(Error::Io)?;
    let destination = ctx
        .import_root
        .join(format!("{}_{}", req.request_id, req.basename));
    let partial = destination.with_extension(format!(
        "{}.partial",
        destination
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
    ));
    // A request ID names one destination. Do not let a replay or a pre-existing
    // path overwrite an import, including through a symlink.
    if destination.symlink_metadata().is_ok() || partial.symlink_metadata().is_ok() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "import path exists",
        )));
    }
    let copy = ProcessRequest::new(ctx.rclone_program).args([
        "--config",
        ctx.rclone_config.to_str().unwrap_or(RCLONE_CONFIG),
        "copyto",
        &req.remote_path,
        partial
            .to_str()
            .ok_or_else(|| Error::Io(std::io::Error::other("invalid import path")))?,
    ]);
    let limits = ProcessLimits {
        timeout: Duration::from_secs(6 * 60 * 60),
        max_stdout_bytes: 16 * 1024,
        max_stderr_bytes: 16 * 1024,
    };
    let cleanup = || {
        let _ = remove_import_partials(ctx.import_root, req.request_id);
    };
    #[cfg(target_os = "linux")]
    let output = {
        use std::os::fd::AsFd;
        process::run_with_transaction_lock(&copy, lock.as_fd(), &limits, cancel)
    };
    #[cfg(not(target_os = "linux"))]
    let output = {
        let _ = lock;
        process::run(&copy, &limits, cancel)
    };
    let output = match output {
        Ok(value) => value,
        Err(error) => {
            cleanup();
            return Err(Error::Run(error));
        }
    };
    if let Some(code) = process::error_code(&output.termination) {
        cleanup();
        return Err(Error::Rejected(code));
    }
    let verified = (|| -> Result<String, Error> {
        let metadata = partial.symlink_metadata().map_err(Error::Io)?;
        if !metadata.file_type().is_file() {
            return Err(Error::Io(std::io::Error::other(
                "remote import is not a regular file",
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).map_err(Error::Io)?;
        }
        let file = fs::File::open(&partial).map_err(Error::Io)?;
        let (_, actual) = sha256_reader(file).map_err(Error::Io)?;
        if actual != req.digest {
            return Err(Error::DigestMismatch);
        }
        Ok(actual)
    })();
    let actual = match verified {
        Ok(value) => value,
        Err(error) => {
            cleanup();
            return Err(error);
        }
    };
    fs::rename(&partial, &destination).map_err(|error| {
        cleanup();
        Error::Io(error)
    })?;
    Ok(ImportResult {
        file_path: destination.to_string_lossy().into_owned(),
        sha256: actual,
    })
}

/// A pending import can have both the Engine's staging path and a temporary
/// file created by rclone. Both are plain files named for this request.
pub(crate) fn remove_import_partials(import_root: &Path, id: RequestId) -> std::io::Result<u32> {
    let prefix = format!("{id}_");
    let entries = match fs::read_dir(import_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with(&prefix) && name.ends_with(".partial")) {
            continue;
        }
        let path = entry.path();
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
        {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<ImportResult, Error> {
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
    use crate::util::sha256_hex;
    use std::os::unix::fs::PermissionsExt;
    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn fixture(
        script: &str,
    ) -> (
        tempfile::TempDir,
        ManagedRoot,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state");
        fs::create_dir(&state_path).unwrap();
        let state =
            ManagedRoot::open(&crate::site::TrustedRoot::parse(&state_path).unwrap()).unwrap();
        let imports = dir.path().join("imports");
        let rclone = dir.path().join("rclone.sh");
        fs::write(&rclone, script).unwrap();
        fs::set_permissions(&rclone, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, state, imports, rclone)
    }

    fn request(hash: String) -> Request {
        Request::parse(&serde_json::json!({"remoteName":"remote","bucket":"bucket","prefix":"daily","filename":"dump.sql.gz","sha256":hash}).to_string(), ID, Some("same-key")).unwrap()
    }

    #[test]
    fn downloads_verified_artifact_once_then_replays() {
        let (dir, state, imports, rclone) = fixture("#!/bin/sh\nprintf 'hello' > \"$5\"\n");
        let context = Context {
            engine_state: &state,
            import_root: &imports,
            rclone_config: dir.path(),
            rclone_program: rclone.to_str().unwrap(),
        };
        let hash = sha256_hex(b"hello");
        let req = request(hash);
        let first = execute(&context, &req, &CancellationToken::default()).unwrap();
        assert_eq!(fs::read(&first.file_path).unwrap(), b"hello");
        assert_eq!(
            fs::metadata(&first.file_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let second = execute(&context, &req, &CancellationToken::default()).unwrap();
        assert_eq!(first.file_path, second.file_path);
    }

    #[test]
    fn a_failed_downloader_cleans_its_transfer_temporary_files() {
        let (dir, state, imports, rclone) =
            fixture("#!/bin/sh\nprintf interrupted > \"$5.transfer.partial\"\nkill -KILL \"$$\"\n");
        fs::create_dir(&imports).unwrap();
        let unrelated = imports.join("another-request.sql.partial");
        fs::write(&unrelated, "keep").unwrap();
        let context = Context {
            engine_state: &state,
            import_root: &imports,
            rclone_config: dir.path(),
            rclone_program: rclone.to_str().unwrap(),
        };
        let req = request(sha256_hex(b"complete"));
        let result = execute(&context, &req, &CancellationToken::default());
        assert!(matches!(
            result,
            Err(Error::Rejected(ErrorCode::SubprocessFailed))
        ));
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&imports).unwrap().count(), 1);
        assert_eq!(
            execute(&context, &req, &CancellationToken::default())
                .unwrap_err()
                .protocol(),
            result.unwrap_err().protocol(),
        );
    }

    #[test]
    fn digest_mismatch_removes_partial_and_records_failure() {
        let (dir, state, imports, rclone) = fixture("#!/bin/sh\nprintf 'wrong' > \"$5\"\n");
        let context = Context {
            engine_state: &state,
            import_root: &imports,
            rclone_config: dir.path(),
            rclone_program: rclone.to_str().unwrap(),
        };
        let error = execute(
            &context,
            &request("a".repeat(64)),
            &CancellationToken::default(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::DigestMismatch));
        assert_eq!(fs::read_dir(imports).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn import_crash_child() {
        let Some(fixture) = std::env::var_os("WCP_TEST_IMPORT_CRASH_FIXTURE") else {
            return;
        };
        let fixture = std::path::PathBuf::from(fixture);
        let state =
            ManagedRoot::open(&crate::site::TrustedRoot::parse(fixture.join("state")).unwrap())
                .unwrap();
        let rclone = fixture.join("rclone.sh");
        let context = Context {
            engine_state: &state,
            import_root: &fixture.join("imports"),
            rclone_config: &fixture,
            rclone_program: rclone.to_str().unwrap(),
        };
        let _ = execute(
            &context,
            &request("a".repeat(64)),
            &CancellationToken::default(),
        );
        panic!("the parent test should kill this import while its downloader waits");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_crashed_import_cannot_write_after_discard() {
        use crate::backup_recover;
        use std::{os::unix::process::ExitStatusExt, time::Instant};

        let (dir, state, imports, _) = fixture(
            r#"#!/bin/sh
printf '%s\n' "$$" > "$2/downloader.pid"
attempts=0
while [ ! -e "$2/resume-downloader" ]; do
    attempts=$((attempts+1))
    [ "$attempts" -lt 300 ] || exit 1
    sleep .02
done
printf 'late bytes' > "$5"
"#,
        );
        let mut engine = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "backup_import_remote::tests::import_crash_child"])
            .env("WCP_TEST_IMPORT_CRASH_FIXTURE", dir.path())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let writer = loop {
            let pid = fs::read_to_string(dir.path().join("downloader.pid"))
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok());
            if pid.is_some() || Instant::now() >= deadline {
                break pid;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        engine.kill().unwrap();
        assert_eq!(engine.wait().unwrap().signal(), Some(libc::SIGKILL));
        let writer = writer.expect("the downloader started");
        let context = backup_recover::Context {
            engine_state: &state,
            backup_root: &state,
            import_root: &imports,
        };
        let request = backup_recover::Request::parse(
            None,
            true,
            false,
            None,
            ID,
            "223e4567-e89b-12d3-a456-426614174000",
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = loop {
            match backup_recover::execute(&context, &request) {
                Err(backup_recover::Error::LockHeld) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => break other.unwrap(),
            }
        };
        assert!(result.closed);
        fs::write(dir.path().join("resume-downloader"), []).unwrap();
        let status = format!("/proc/{writer}/stat");
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Ok(stat) = fs::read_to_string(&status) {
            if stat
                .rsplit_once(") ")
                .is_some_and(|(_, fields)| fields.starts_with("Z "))
            {
                break;
            }
            assert!(Instant::now() < deadline, "the downloader exited");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::read_dir(imports).unwrap().count(), 0);
    }

    #[test]
    fn rejects_traversal_before_running() {
        let json = serde_json::json!({"remoteName":"remote","bucket":"bucket","prefix":"daily","filename":"../secret.sql","sha256":"a".repeat(64)}).to_string();
        assert!(Request::parse(&json, ID, None).is_err());
        let empty_prefix = serde_json::json!({"remoteName":"remote","bucket":"bucket","prefix":"","filename":"dump.sql.gz","sha256":"a".repeat(64)}).to_string();
        assert!(Request::parse(&empty_prefix, ID, None).is_ok());
    }
}
