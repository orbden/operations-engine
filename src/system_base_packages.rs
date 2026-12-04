//! `system.installBasePackages`: installs whichever of a closed list of
//! distribution packages the host does not have: what the product's own
//! operations and agents call (`git`, `curl`, `cron`, `python3`, ...). A
//! complete host is a no-op that runs no `apt-get`. Docker and rclone have
//! their own operations. A failed install leaves what apt left; asking again
//! installs the rest.

use crate::{
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{
        self, CancellationToken, ProcessLimits, ProcessRequest, ProcessTermination,
        SubprocessDiagnostics,
    },
    site::SiteRelativePath,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        state::{self, TransactionStatus},
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const OPERATION: &str = "system.installBasePackages";
/// The closed list. Nothing from a request is ever installed.
pub const PACKAGES: [&str; 9] = [
    "ca-certificates",
    "curl",
    "git",
    "cron",
    "python3",
    "openssl",
    "bind9-dnsutils",
    "tar",
    "gzip",
];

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
    Update,
    Install,
}

impl Stage {
    fn message(self) -> &'static str {
        match self {
            Self::Update => "could not refresh the apt package index",
            Self::Install => "could not install the base packages",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    /// What this request installed; empty when nothing was missing.
    pub installed: Vec<String>,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub apt_get_program: &'a str,
    pub dpkg_query_program: &'a str,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Run(Stage, process::ProcessRunError),
    Rejected(Stage, SubprocessDiagnostics),
    PostCommit { result: InstallResult },
    Replayed { code: ErrorCode, message: String },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another base package installation is in progress".into(),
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
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => (
                ErrorCode::Internal,
                "internal base package installation error".into(),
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

/// The packages of the list that dpkg does not report as installed. A package
/// it does not know is missing; dpkg-query itself not running is an error.
fn missing(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<Vec<&'static str>, Error> {
    let mut missing = Vec::new();
    for package in PACKAGES {
        let output = process::run(
            &ProcessRequest::new(ctx.dpkg_query_program).args(["-W", "-f=${Status}", package]),
            &ProcessLimits::default(),
            cancel,
        )
        .map_err(|e| Error::Run(Stage::Install, e))?;
        let installed = matches!(
            output.termination,
            ProcessTermination::Exited { success: true, .. }
        ) && output.stdout.text().trim() == "install ok installed";
        if !installed {
            missing.push(package);
        }
    }
    Ok(missing)
}

fn install(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<Vec<String>, Error> {
    let wanted = missing(ctx, cancel)?;
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    run_apt(ctx, Stage::Update, &["update", "-y"], cancel)?;
    let mut args = vec!["install", "-y"];
    args.extend_from_slice(&wanted);
    run_apt(ctx, Stage::Install, &args, cancel)?;
    Ok(wanted.into_iter().map(str::to_owned).collect())
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<InstallResult, Error> {
    let scope_path = SiteRelativePath::parse("system-base-packages").unwrap();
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

    let installed = match install(ctx, cancel) {
        Ok(installed) => installed,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };

    let result = InstallResult {
        installed,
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
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};

    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn script(directory: &Path, name: &str, body: &str) -> String {
        let path = directory.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// Runs with a `dpkg-query` that lacks the packages named in `absent`.
    fn run(absent: &str, apt_exit: i32) -> (Result<InstallResult, Error>, String) {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls.log");
        let apt = script(
            dir.path(),
            "apt-get",
            &format!("echo \"$*\" >> '{}'; exit {apt_exit}", log.display()),
        );
        let dpkg = script(
            dir.path(),
            "dpkg-query",
            &format!(
                "case ' {absent} ' in *\" $3 \"*) exit 1;; esac; printf 'install ok installed'"
            ),
        );
        let state =
            ManagedRoot::open(&crate::site::TrustedRoot::parse(dir.path()).unwrap()).unwrap();
        let ctx = Context {
            engine_state: &state,
            apt_get_program: &apt,
            dpkg_query_program: &dpkg,
        };
        let request = Request::parse(ID, None).unwrap();
        let result = execute(&ctx, &request, &CancellationToken::default());
        (result, fs::read_to_string(log).unwrap_or_default())
    }

    #[test]
    fn installs_only_what_is_missing() {
        let (result, calls) = run("git cron", 0);
        assert_eq!(result.unwrap().installed, ["git", "cron"]);
        assert_eq!(calls, "update -y\ninstall -y git cron\n");
    }

    #[test]
    fn a_complete_host_runs_no_apt() {
        let (result, calls) = run("", 0);
        assert!(result.unwrap().installed.is_empty());
        assert!(calls.is_empty(), "{calls}");
    }

    #[test]
    fn a_failed_refresh_installs_nothing() {
        let (result, calls) = run("git", 1);
        assert!(matches!(result, Err(Error::Rejected(Stage::Update, _))));
        assert_eq!(calls, "update -y\n");
    }
}
