//! `system.grantDockerAccess`: adds one local account to the `docker` group,
//! so a client that logs in as that account can reach the Docker socket. A
//! fresh server needs this after `system.installDocker` when the SSH user is
//! not root.
//!
//! Membership of `docker` is equal to root on the host, so this is its own
//! operation (never a side effect of the install) and the client must ask the
//! user first.
//!
//! - The account must exist in the local passwd file and the `docker` group
//!   in the local group file (Docker's packages create it); nothing is
//!   created here.
//! - `root` and an account already in the group are success with
//!   `changed: false`.
//! - The only subprocess is `usermod -aG docker <user>`; the group file is
//!   read again afterwards and the operation fails when the account is not in
//!   the group.
//! - Sessions opened before the change keep their old groups: the client has
//!   to reconnect.

use crate::{
    clock::unix_now_secs,
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{
        self, CancellationToken, ProcessLimits, ProcessRequest, ProcessTermination,
        SubprocessDiagnostics,
    },
    site::SiteRelativePath,
    ssh_authorized_keys::valid_user,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        state::{self, TransactionStatus},
    },
};
use std::{path::Path, time::Duration};

pub const OPERATION: &str = "system.grantDockerAccess";
pub const GROUP_FILE: &str = "/etc/group";
pub const GROUP: &str = "docker";
const SCOPE: &str = "system-docker-access";

pub struct Request {
    pub user: String,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidUser,
    InvalidRequestId,
    InvalidIdempotencyKey,
}

impl Request {
    pub fn parse(user: &str, request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        if !valid_user(user) {
            return Err(RequestError::InvalidUser);
        }
        Ok(Self {
            user: user.to_owned(),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError::InvalidIdempotencyKey)?,
        })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantResult {
    pub user: String,
    /// `false` for `root` and for an account already in the group.
    pub changed: bool,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub passwd_file: &'a Path,
    pub group_file: &'a Path,
    pub usermod_program: &'a str,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    UnknownUser,
    NoDockerGroup,
    Run(process::ProcessRunError),
    Rejected(SubprocessDiagnostics),
    NotApplied,
    PostCommit { result: GrantResult },
    Replayed { code: ErrorCode, message: String },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another Docker access change is in progress".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::UnknownUser => (
                ErrorCode::NotFound,
                "the account does not exist on this server".into(),
            ),
            Self::NoDockerGroup => (
                ErrorCode::DependencyUnavailable,
                "this server has no docker group; install Docker first".into(),
            ),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "could not add the account to the docker group".into(),
            ),
            Self::Rejected(diagnostics) => (
                if diagnostics.timed_out {
                    ErrorCode::Timeout
                } else if diagnostics.cancelled {
                    ErrorCode::Cancelled
                } else {
                    ErrorCode::SubprocessFailed
                },
                "could not add the account to the docker group".into(),
            ),
            Self::NotApplied => (
                ErrorCode::SubprocessFailed,
                "the account is still not in the docker group".into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => {
                (ErrorCode::Internal, "internal Docker access error".into())
            }
        }
    }
}

/// The `(uid, primary gid)` of `user` in passwd text.
fn account(passwd: &str, user: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 || fields[0] != user {
            return None;
        }
        Some((fields[2].parse().ok()?, fields[3].parse().ok()?))
    })
}

/// Whether `user` belongs to `docker` (as primary or supplementary group);
/// `None` when there is no such group.
fn is_member(group: &str, user: &str, primary_gid: u32) -> Option<bool> {
    group.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 || fields[0] != GROUP {
            return None;
        }
        Some(fields[2].parse() == Ok(primary_gid) || fields[3].split(',').any(|m| m == user))
    })
}

fn grant(ctx: &Context<'_>, user: &str, cancel: &CancellationToken) -> Result<bool, Error> {
    let passwd = std::fs::read_to_string(ctx.passwd_file).map_err(Error::Io)?;
    let (uid, gid) = account(&passwd, user).ok_or(Error::UnknownUser)?;
    if uid == 0 {
        return Ok(false);
    }
    let member = || -> Result<bool, Error> {
        let group = std::fs::read_to_string(ctx.group_file).map_err(Error::Io)?;
        is_member(&group, user, gid).ok_or(Error::NoDockerGroup)
    };
    if member()? {
        return Ok(false);
    }
    let output = process::run(
        &ProcessRequest::new(ctx.usermod_program).args(["-aG", GROUP, user]),
        &ProcessLimits {
            timeout: Duration::from_secs(60),
            max_stdout_bytes: 16 * 1024,
            max_stderr_bytes: 16 * 1024,
        },
        cancel,
    )
    .map_err(Error::Run)?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(Error::Rejected(SubprocessDiagnostics::from_output(
            ctx.usermod_program,
            &output,
        )));
    }
    if !member()? {
        return Err(Error::NotApplied);
    }
    Ok(true)
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<GrantResult, Error> {
    let scope_path = SiteRelativePath::parse(SCOPE).unwrap();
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

    let changed = match grant(ctx, &req.user, cancel) {
        Ok(changed) => changed,
        Err(error) => {
            let (code, message) = error.protocol();
            let _ = state.mark_failed(code, message);
            let _ = state::save(&scope, &state_path, &state);
            let _ = audit::append(
                &scope,
                &audit_path,
                &AuditRecord::result(req.request_id, false, Some(code)),
            );
            return Err(error);
        }
    };
    let result = GrantResult {
        user: req.user.clone(),
        changed,
        completed_at_unix_secs: unix_now_secs(),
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

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<GrantResult, Error> {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::shell_quote;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    struct Host {
        dir: tempfile::TempDir,
        usermod: String,
    }

    impl Host {
        /// A fake `usermod` that logs its argv and, unless `inert`, adds the
        /// account to the fake group file.
        fn new(group: &str, exit: i32, inert: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = |name: &str| dir.path().join(name);
            fs::create_dir(path("state")).unwrap();
            fs::write(
                path("passwd"),
                "root:x:0:0::/root:/bin/sh\nops:x:1001:1001::/home/ops:/bin/sh\n",
            )
            .unwrap();
            fs::write(path("group"), group).unwrap();
            let apply = if inert {
                String::new()
            } else {
                format!(
                    "printf 'docker:x:999:ops\\n' > {}\n",
                    shell_quote(&path("group"))
                )
            };
            fs::write(
                path("usermod"),
                format!(
                    "#!/bin/sh\necho \"$*\" >> {}\n{apply}exit {exit}\n",
                    shell_quote(&path("calls"))
                ),
            )
            .unwrap();
            fs::set_permissions(path("usermod"), fs::Permissions::from_mode(0o755)).unwrap();
            let usermod = path("usermod").display().to_string();
            Self { dir, usermod }
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.dir.path().join("calls")).unwrap_or_default()
        }

        fn run(&self, user: &str) -> Result<GrantResult, Error> {
            let state = ManagedRoot::open(
                &crate::site::TrustedRoot::parse(self.dir.path().join("state")).unwrap(),
            )
            .unwrap();
            let passwd: PathBuf = self.dir.path().join("passwd");
            let group: PathBuf = self.dir.path().join("group");
            let context = Context {
                engine_state: &state,
                passwd_file: &passwd,
                group_file: &group,
                usermod_program: &self.usermod,
            };
            let request = Request::parse(user, ID, None).unwrap();
            execute(&context, &request, &CancellationToken::default())
        }
    }

    #[test]
    fn user_names_are_validated() {
        for user in ["ops", "root", "_svc", "deploy-1", "first.last"] {
            assert!(Request::parse(user, ID, None).is_ok(), "{user}");
        }
        for user in ["", "-a", "A", "a b", "a;id", "a,b", "../x", &"a".repeat(33)] {
            assert!(
                matches!(
                    Request::parse(user, ID, None),
                    Err(RequestError::InvalidUser)
                ),
                "{user}"
            );
        }
    }

    #[test]
    fn adds_the_account_with_a_fixed_argv() {
        let host = Host::new("docker:x:999:\n", 0, false);
        assert!(host.run("ops").unwrap().changed);
        assert_eq!(host.calls(), "-aG docker ops\n");
    }

    #[test]
    fn root_and_members_change_nothing() {
        let host = Host::new("docker:x:999:other,ops\n", 0, false);
        assert!(!host.run("ops").unwrap().changed);
        assert_eq!(host.calls(), "");
        let host = Host::new("docker:x:999:\n", 0, false);
        assert!(!host.run("root").unwrap().changed);
        assert_eq!(host.calls(), "");
    }

    #[test]
    fn unknown_account_and_missing_group_are_refused() {
        let host = Host::new("docker:x:999:\n", 0, false);
        assert!(matches!(host.run("nobody"), Err(Error::UnknownUser)));
        let host = Host::new("sudo:x:27:ops\n", 0, false);
        assert!(matches!(host.run("ops"), Err(Error::NoDockerGroup)));
        assert_eq!(host.calls(), "");
    }

    #[test]
    fn a_failing_or_ineffective_usermod_is_an_error() {
        let host = Host::new("docker:x:999:\n", 1, true);
        assert!(matches!(host.run("ops"), Err(Error::Rejected(_))));
        let host = Host::new("docker:x:999:\n", 0, true);
        assert!(matches!(host.run("ops"), Err(Error::NotApplied)));
    }
}
