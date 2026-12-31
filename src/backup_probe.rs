//! Write, read back and remove one temporary object using an installed rclone
//! remote. The destination scope and the pending payload identify the exact
//! object that recovery may remove after an interrupted request.

use std::{io, path::Path, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    backup_import_remote::remote_directory,
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{
        self, CancellationToken, ProcessLimits, ProcessOutput, ProcessRequest, ProcessTermination,
    },
    site::{SiteRelativePath, TrustedRoot},
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        lock,
        state::{self, TransactionStatus},
    },
    util::{read_bounded, sha256_hex},
};

pub const OPERATION: &str = "backup.probeRemoteWrite";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    remote_name: String,
    bucket: String,
    prefix: String,
    cleanup_probe_id: Option<String>,
}

pub struct Request {
    directory: String,
    id: RequestId,
    key: Option<IdempotencyKey>,
    cleanup: Option<RequestId>,
}

impl Request {
    pub fn parse(json: &str, id: &str, key: Option<&str>) -> Result<Self, &'static str> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| "invalid remote probe plan")?;
        let cleanup = plan
            .cleanup_probe_id
            .as_deref()
            .map(RequestId::parse)
            .transpose()
            .map_err(|_| "invalid cleanup probe ID")?;
        if cleanup.is_some() && key.is_some() {
            return Err("cleanup does not accept an idempotency key");
        }
        Ok(Self {
            directory: remote_directory(&plan.remote_name, &plan.bucket, &plan.prefix)?,
            id: RequestId::parse(id).map_err(|_| "invalid request ID")?,
            key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| "invalid idempotency key")?,
            cleanup,
        })
    }
}

pub struct Context<'a> {
    pub state: &'a ManagedRoot,
    pub state_root: &'a TrustedRoot,
    pub config: &'a Path,
    pub rclone: &'a str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultInfo {
    pub verified: bool,
    pub cleaned_up: bool,
}

#[derive(Debug)]
pub enum Error {
    Internal,
    Busy,
    Missing,
    Collision,
    CleanupRequired,
    Step(ErrorCode, &'static str),
    Replayed(ErrorCode, String),
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        let (code, message) = match self {
            Self::Internal => (ErrorCode::Internal, "remote probe state is unavailable"),
            Self::Busy => (
                ErrorCode::Conflict,
                "another probe is in progress or requires cleanup",
            ),
            Self::Missing => (
                ErrorCode::NotFound,
                "probe request was not found for this destination",
            ),
            Self::Collision => (
                ErrorCode::Conflict,
                "the temporary probe object already exists",
            ),
            Self::CleanupRequired => (
                ErrorCode::RollbackIncomplete,
                "remote probe cleanup could not be verified; retry with cleanupProbeId",
            ),
            Self::Step(code, message) => (*code, *message),
            Self::Replayed(code, message) => return (*code, message.clone()),
        };
        (code, message.into())
    }
}

fn relative(path: impl AsRef<Path>) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("fixed paths and request IDs are valid")
}

fn transaction_path(id: RequestId) -> SiteRelativePath {
    relative(format!("transactions/{id}.json"))
}

fn pending_path(id: RequestId) -> SiteRelativePath {
    relative(format!("pending/{id}"))
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<ResultInfo, Error> {
    let path = relative(format!(
        "backup-remote-probe/{}",
        sha256_hex(req.directory.as_bytes())
    ));
    if req.cleanup.is_none() {
        ctx.state
            .create_dir_all(&path)
            .map_err(|_| Error::Internal)?;
    }
    let scope = ctx.state.open_managed_dir(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::Missing
        } else {
            Error::Internal
        }
    })?;
    if let Some(id) = req.cleanup {
        let _guard =
            lock::acquire(&scope, &relative("locks/mutation.lock"), req.id).map_err(|error| {
                match error {
                    lock::LockError::Held { .. } => Error::Busy,
                    lock::LockError::Io => Error::Internal,
                }
            })?;
        let outcome = recover(ctx, &scope, &req.directory, id, cancel);
        let _ = audit::append(
            &scope,
            &relative("audit/events.jsonl"),
            &AuditRecord::result(
                req.id,
                outcome.is_ok(),
                outcome.as_ref().err().map(|error| error.protocol().0),
            ),
        );
        return outcome;
    }

    for subdir in ["locks", "transactions", "audit", "pending"] {
        scope
            .create_dir_all(&relative(subdir))
            .map_err(|_| Error::Internal)?;
    }
    let admitted =
        match preflight::run(&scope, req.id, req.key.as_ref(), OPERATION).map_err(|error| {
            match error {
                preflight::Error::Lock(lock::LockError::Held { .. }) => Error::Busy,
                _ => Error::Internal,
            }
        })? {
            preflight::Outcome::Proceed(value) => value,
            preflight::Outcome::Replay(id) => return replay(&scope, id),
        };
    let preflight::Admitted {
        lock: _guard,
        mut state,
    } = admitted;
    let result = probe(ctx, &scope, &path, req, cancel);
    match &result {
        Ok(value) => state
            .mark_committed(serde_json::to_value(value).expect("probe result serializes"))
            .map_err(|_| Error::Internal)?,
        Err(Error::CleanupRequired) => {}
        Err(error) => {
            let (code, detail) = error.protocol();
            state
                .mark_failed(code, detail)
                .map_err(|_| Error::Internal)?;
        }
    }
    let record = AuditRecord::result(
        req.id,
        result.is_ok(),
        result.as_ref().err().map(|error| error.protocol().0),
    );
    let _ = audit::append(&scope, &relative("audit/events.jsonl"), &record);
    if state.status != TransactionStatus::InProgress {
        state::save(&scope, &transaction_path(req.id), &state).map_err(|_| Error::Internal)?;
    }
    result
}

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<ResultInfo, Error> {
    let record = state::load(scope, &transaction_path(id)).map_err(|_| Error::Internal)?;
    if record.operation != OPERATION {
        return Err(Error::Internal);
    }
    if record.status == TransactionStatus::InProgress {
        return Err(Error::Busy);
    }
    let outcome = record.outcome.ok_or(Error::Internal)?;
    if outcome.ok {
        serde_json::from_value(outcome.result.ok_or(Error::Internal)?).map_err(|_| Error::Internal)
    } else {
        Err(Error::Replayed(
            outcome.error_code.ok_or(Error::Internal)?,
            outcome.error_message.unwrap_or_default(),
        ))
    }
}

fn probe(
    ctx: &Context<'_>,
    scope: &ManagedRoot,
    scope_path: &SiteRelativePath,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<ResultInfo, Error> {
    let pending_dir = scope
        .open_managed_dir(&relative("pending"))
        .map_err(|_| Error::Internal)?;
    if pending_dir
        .file_names()
        .map_err(|_| Error::Internal)?
        .iter()
        .any(|name| RequestId::parse(name).is_ok())
    {
        return Err(Error::Busy);
    }
    let destination_stat = check(
        rclone(
            ctx,
            &[
                "lsjson",
                "--stat",
                "--no-modtime",
                "--no-mimetype",
                "--",
                &req.directory,
            ],
            "backup destination could not be inspected",
            cancel,
        )?,
        "backup destination could not be inspected",
    )?;
    if serde_json::from_slice::<serde_json::Value>(&destination_stat.stdout.bytes)
        .ok()
        .and_then(|value| value["IsDir"].as_bool())
        != Some(true)
    {
        return Err(Error::Step(
            ErrorCode::InvalidInput,
            "backup destination is not a directory",
        ));
    }
    let marker = uuid::Uuid::new_v4().to_string();
    let destination = format!("{}/.orbden-probe-{marker}", req.directory);
    if read_object(ctx, &destination, cancel)?.is_some() {
        return Err(Error::Collision);
    }
    let pending = pending_path(req.id);
    let local = ctx
        .state_root
        .as_path()
        .join(scope_path.as_path())
        .join(pending.as_path());
    let local = local.to_str().ok_or(Error::Internal)?;
    // Keep an owner-only copy of the marker before the first remote mutation.
    scope
        .write_atomic_private(&pending, marker.as_bytes())
        .map_err(|_| Error::Internal)?;
    pending_dir.sync_all().map_err(|_| Error::CleanupRequired)?;

    let upload = rclone(
        ctx,
        &[
            "copyto",
            "--immutable",
            "--max-duration",
            "15s",
            "--",
            local,
            &destination,
        ],
        "probe upload failed",
        cancel,
    )
    .and_then(|output| check(output, "probe upload failed"));
    // Once rclone was asked to write, cleanup still runs after cancellation.
    let cleanup = remove_matching(ctx, &destination, &marker, &CancellationToken::default());
    match (upload, cleanup) {
        (upload, Ok(true)) => {
            scope
                .remove_file(&pending)
                .map_err(|_| Error::CleanupRequired)?;
            upload?;
            Ok(ResultInfo {
                verified: true,
                cleaned_up: true,
            })
        }
        (Err(error @ Error::Step(ErrorCode::SubprocessFailed, _)), Ok(false)) => {
            scope
                .remove_file(&pending)
                .map_err(|_| Error::CleanupRequired)?;
            Err(error)
        }
        // A timed-out or successful upload whose object cannot be seen yet
        // still needs its recovery evidence. A subsequent cleanup is safe.
        _ => Err(Error::CleanupRequired),
    }
}

fn recover(
    ctx: &Context<'_>,
    scope: &ManagedRoot,
    directory: &str,
    id: RequestId,
    cancel: &CancellationToken,
) -> Result<ResultInfo, Error> {
    let transaction = transaction_path(id);
    let mut previous = state::load(scope, &transaction).map_err(|error| {
        if error == state::StateError::NotFound {
            Error::Missing
        } else {
            Error::Internal
        }
    })?;
    if previous.operation != OPERATION {
        return Err(Error::Missing);
    }
    let pending = pending_path(id);
    match scope.open_regular_read(&pending) {
        Ok(file) => {
            let bytes = read_bounded(file, 36)
                .map_err(|_| Error::Internal)?
                .ok_or(Error::Internal)?;
            let marker = std::str::from_utf8(&bytes).map_err(|_| Error::Internal)?;
            RequestId::parse(marker).map_err(|_| Error::Internal)?;
            let destination = format!("{directory}/.orbden-probe-{marker}");
            remove_matching(ctx, &destination, marker, cancel)
                .map_err(|_| Error::CleanupRequired)?;
            scope
                .remove_file(&pending)
                .map_err(|_| Error::CleanupRequired)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Internal),
    }
    if previous.status == TransactionStatus::InProgress {
        previous
            .mark_failed(ErrorCode::Cancelled, "remote probe closed by cleanup")
            .map_err(|_| Error::Internal)?;
        state::save(scope, &transaction, &previous).map_err(|_| Error::Internal)?;
        let _ = audit::append(
            scope,
            &relative("audit/events.jsonl"),
            &AuditRecord::result(id, false, Some(ErrorCode::Cancelled)),
        );
    }
    Ok(ResultInfo {
        verified: false,
        cleaned_up: true,
    })
}

fn remove_matching(
    ctx: &Context<'_>,
    destination: &str,
    marker: &str,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    let Some(bytes) = read_object(ctx, destination, cancel)? else {
        return Ok(false);
    };
    if bytes != marker.as_bytes() {
        return Err(Error::Collision);
    }
    check(
        rclone(
            ctx,
            &["deletefile", "--", destination],
            "probe deletion failed",
            cancel,
        )?,
        "probe deletion failed",
    )?;
    if read_object(ctx, destination, cancel)?.is_some() {
        return Err(Error::CleanupRequired);
    }
    Ok(true)
}

fn read_object(
    ctx: &Context<'_>,
    destination: &str,
    cancel: &CancellationToken,
) -> Result<Option<Vec<u8>>, Error> {
    // Read one byte past the 36-byte marker so a matching prefix is insufficient.
    let output = rclone(
        ctx,
        &["cat", "--head", "37", "--", destination],
        "probe read failed",
        cancel,
    )?;
    if matches!(
        output.termination,
        ProcessTermination::Exited {
            code: Some(3 | 4),
            ..
        }
    ) {
        return Ok(None);
    }
    let output = check(output, "probe read failed")?;
    Ok(Some(output.stdout.bytes))
}

fn check(output: ProcessOutput, message: &'static str) -> Result<ProcessOutput, Error> {
    if matches!(
        output.termination,
        ProcessTermination::Exited { code: Some(10), .. }
    ) {
        return Err(Error::Step(ErrorCode::Timeout, message));
    }
    if let Some(code) = process::error_code(&output.termination) {
        return Err(Error::Step(code, message));
    }
    if output.stdout.truncated {
        return Err(Error::Collision);
    }
    Ok(output)
}

fn rclone(
    ctx: &Context<'_>,
    command: &[&str],
    message: &'static str,
    cancel: &CancellationToken,
) -> Result<ProcessOutput, Error> {
    let config = ctx.config.to_str().ok_or(Error::Internal)?;
    let request = ProcessRequest::new(ctx.rclone)
        .env("RCLONE_S3_NO_CHECK_BUCKET", "true")
        .args([
            "--config",
            config,
            "--contimeout",
            "5s",
            "--timeout",
            "10s",
            "--retries",
            "1",
            "--low-level-retries",
            "1",
        ])
        .args(command.iter().copied());
    process::run(
        &request,
        &ProcessLimits {
            timeout: Duration::from_secs(20),
            max_stdout_bytes: 4096,
            max_stderr_bytes: 0,
        },
        cancel,
    )
    .map_err(|error| Error::Step(process::spawn_error_code(&error), message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    const ID: &str = "123e4567-e89b-12d3-a456-426614174001";
    const CLEANUP: &str = "123e4567-e89b-12d3-a456-426614174002";
    const OTHER: &str = "123e4567-e89b-12d3-a456-426614174003";
    const PLAN: &str = r#"{"remoteName":"fixture","bucket":"test","prefix":"daily"}"#;

    struct Fixture {
        dir: tempfile::TempDir,
        state: ManagedRoot,
        root: TrustedRoot,
        program: String,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let program = dir.path().join("rclone");
            let root = TrustedRoot::parse(dir.path()).unwrap();
            let directory = crate::test_support::shell_quote(dir.path());
            fs::write(
                &program,
                format!(
                    r#"#!/bin/sh
cd {directory}
shift 10
printf '%s\n' "$1" >> calls
case "$1" in
    lsjson)
        if [ -f absent-dir ]; then exit 3; fi
        printf '{{"IsDir":true}}' ;;
    cat) if [ -f object ]; then cat object; else exit 4; fi ;;
    copyto) cp "$6" object ;;
    deletefile)
        if [ -f refuse ]; then printf 'do not expose backend logging' >&2; exit 1; fi
        rm object ;;
    *) exit 2 ;;
esac
"#,
                ),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            Self {
                state: ManagedRoot::open(&root).unwrap(),
                program: program.to_str().unwrap().to_owned(),
                dir,
                root,
            }
        }

        fn run(&self, req: &Request) -> Result<ResultInfo, Error> {
            execute(
                &Context {
                    state: &self.state,
                    state_root: &self.root,
                    config: self.dir.path(),
                    rclone: &self.program,
                },
                req,
                &CancellationToken::default(),
            )
        }

        fn cleanup(&self, id: &str, prefix: &str) -> Result<ResultInfo, Error> {
            let json = serde_json::json!({
                "remoteName": "fixture",
                "bucket": "test",
                "prefix": prefix,
                "cleanupProbeId": ID,
            });
            self.run(&Request::parse(&json.to_string(), id, None).unwrap())
        }
    }

    #[test]
    fn validates_destination_and_cleanup_before_rclone_runs() {
        assert!(Request::parse(PLAN, ID, Some("same-probe")).is_ok());
        for value in [
            r#"{"remoteName":":local:","bucket":"test","prefix":""}"#,
            r#"{"remoteName":"fixture","bucket":"test","prefix":"daily/../other"}"#,
            r#"{"remoteName":"fixture","bucket":"test","prefix":"daily//other"}"#,
            r#"{"remoteName":"fixture","bucket":"test","prefix":"daily","cleanupProbeId":"../other"}"#,
        ] {
            assert!(Request::parse(value, ID, None).is_err());
        }
    }

    #[test]
    fn verifies_the_write_and_delete_then_replays_without_another_upload() {
        let fixture = Fixture::new();
        let request = Request::parse(PLAN, ID, Some("same-probe")).unwrap();
        let result = fixture.run(&request).unwrap();
        assert_eq!(
            result,
            ResultInfo {
                verified: true,
                cleaned_up: true
            }
        );
        assert_eq!(fixture.run(&request).unwrap(), result);
        assert!(!fixture.dir.path().join("object").exists());
        assert_eq!(
            fs::read_to_string(fixture.dir.path().join("calls")).unwrap(),
            "lsjson\ncat\ncopyto\ncat\ndeletefile\ncat\n"
        );
    }

    #[test]
    fn a_missing_directory_is_never_created_by_the_probe() {
        let fixture = Fixture::new();
        fs::write(fixture.dir.path().join("absent-dir"), "").unwrap();
        assert!(
            fixture
                .run(&Request::parse(PLAN, ID, None).unwrap())
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(fixture.dir.path().join("calls")).unwrap(),
            "lsjson\n"
        );
        assert!(!fixture.dir.path().join("object").exists());
    }

    #[test]
    fn refused_cleanup_is_recoverable_and_never_deletes_a_replaced_object() {
        let fixture = Fixture::new();
        let object = fixture.dir.path().join("object");
        let refuse = fixture.dir.path().join("refuse");
        fs::write(&refuse, "").unwrap();
        assert!(matches!(
            fixture.run(&Request::parse(PLAN, ID, None).unwrap()),
            Err(Error::CleanupRequired)
        ));
        let marker = fs::read(&object).unwrap();
        assert!(matches!(
            fixture.run(&Request::parse(PLAN, OTHER, None).unwrap()),
            Err(Error::Busy)
        ));
        assert!(matches!(
            fixture.cleanup(CLEANUP, "other"),
            Err(Error::Missing)
        ));
        fs::remove_file(refuse).unwrap();
        fs::write(&object, b"someone else's object").unwrap();
        assert!(matches!(
            fixture.cleanup(CLEANUP, "daily"),
            Err(Error::CleanupRequired)
        ));
        assert_eq!(fs::read(&object).unwrap(), b"someone else's object");
        fs::write(&object, marker).unwrap();
        assert_eq!(
            fixture.cleanup(CLEANUP, "daily").unwrap(),
            ResultInfo {
                verified: false,
                cleaned_up: true
            }
        );
        assert!(!object.exists());
        assert!(fixture.cleanup(CLEANUP, "daily").unwrap().cleaned_up);
    }
}
