//! `wordpress.setValkeyAccess`: writes a site's Valkey login (the
//! `WP_REDIS_*` constants the Redis Object Cache plugin reads) into
//! `wp-config.php` as one lock/idempotency/transaction/audit-backed request.
//!
//! It works like `wordpress.setSmtpRelay` (same stdin-only secret, same
//! private-copy-and-rename write, see [`crate::wordpress_smtp_relay`]) and
//! shares its apply script.
//!
//! With `"check": true` it changes nothing: it reports which of the constants
//! are already in `wp-config.php` (names only, never values), so the panel
//! can tell the owner before it writes. A check needs only the container,
//! the root and the user; it takes no lock and leaves no transaction.

use crate::{
    db_restore::{ContainerName, RestoreRequestError},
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
        commit::PreCommit,
        resource_lock,
        state::{self, TransactionStatus},
    },
    wordpress_smtp_relay::APPLY_PHP,
};
use serde::Deserialize;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub const OPERATION: &str = "wordpress.setValkeyAccess";
const MAX_SECRET_LEN: usize = 1024;
const MAX_USERNAME_LEN: usize = 128;
/// Site databases are 1..=255 (see `valkey::site_access`).
const MAX_DATABASE: u16 = 255;

/// The constants this operation owns, in the order they are written.
pub const CONSTANTS: [&str; 5] = [
    "WP_REDIS_HOST",
    "WP_REDIS_PORT",
    "WP_REDIS_USERNAME",
    "WP_REDIS_PASSWORD",
    "WP_REDIS_DATABASE",
];

/// Reads `wp-config.php` (never writes) and prints the JSON list of the
/// names in `CONSTANTS` that it defines. Fixed text.
pub const CHECK_PHP: &str = r#"$plan = json_decode(stream_get_contents(STDIN), true);
if (!is_array($plan) || !isset($plan['names']) || !is_array($plan['names'])) { fwrite(STDERR, "invalid plan\n"); exit(2); }
if (!class_exists('WPConfigTransformer')) { fwrite(STDERR, "WPConfigTransformer is unavailable\n"); exit(3); }
$config = \WP_CLI\Utils\locate_wp_config();
if (!$config || !is_file($config)) { fwrite(STDERR, "wp-config.php was not found\n"); exit(4); }
try {
    $transformer = new WPConfigTransformer($config);
    $found = array();
    foreach ($plan['names'] as $name) {
        if ($transformer->exists('constant', (string) $name)) { $found[] = (string) $name; }
    }
} catch (Throwable $error) {
    fwrite(STDERR, "could not read wp-config.php\n");
    exit(6);
}
echo json_encode($found), "\n";"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    container: String,
    root: String,
    uid: u32,
    gid: u32,
    #[serde(default)]
    check: bool,
    host: Option<String>,
    port: Option<u32>,
    username: Option<String>,
    password: Option<String>,
    database: Option<u32>,
}

struct Login {
    host: String,
    port: u16,
    username: String,
    password: String,
    database: u16,
}

pub struct Request {
    container: ContainerName,
    root: PathBuf,
    uid: u32,
    gid: u32,
    /// `None`: only report what `wp-config.php` already holds.
    login: Option<Login>,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestError;

fn valid_text(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.chars().any(char::is_control)
}

impl Request {
    pub fn parse(json: &str, request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| RequestError)?;
        let root = PathBuf::from(plan.root);
        if !root.is_absolute()
            || root.as_os_str().len() > 4096
            || root
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(RequestError);
        }
        let login = if plan.check {
            // A check carries no login: a stray secret is a bad request.
            if plan.host.is_some()
                || plan.port.is_some()
                || plan.username.is_some()
                || plan.password.is_some()
                || plan.database.is_some()
            {
                return Err(RequestError);
            }
            None
        } else {
            let host = plan.host.ok_or(RequestError)?;
            let username = plan.username.ok_or(RequestError)?;
            let password = plan.password.ok_or(RequestError)?;
            if !crate::host_name::is_dns_name_or_ipv4(&host)
                || !valid_text(&username, MAX_USERNAME_LEN)
                || !valid_text(&password, MAX_SECRET_LEN)
            {
                return Err(RequestError);
            }
            let port = plan
                .port
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .ok_or(RequestError)?;
            let database = plan
                .database
                .and_then(|d| u16::try_from(d).ok())
                .filter(|d| (1..=MAX_DATABASE).contains(d))
                .ok_or(RequestError)?;
            Some(Login {
                host,
                port,
                username,
                password,
                database,
            })
        };
        Ok(Self {
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
            login,
            request_id: RequestId::parse(request_id).map_err(|_| RequestError)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError)?,
        })
    }

    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    pub fn is_check(&self) -> bool {
        self.login.is_none()
    }

    fn constants(login: &Login) -> serde_json::Value {
        let constant = |name: &str, value: &str, raw: bool| serde_json::json!({ "name": name, "value": value, "raw": raw });
        serde_json::json!({
            "constants": [
                constant(CONSTANTS[0], &login.host, false),
                constant(CONSTANTS[1], &login.port.to_string(), true),
                constant(CONSTANTS[2], &login.username, false),
                constant(CONSTANTS[3], &login.password, false),
                constant(CONSTANTS[4], &login.database.to_string(), true),
            ]
        })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValkeyConfigResult {
    /// `wp-config.php` was changed. Always `false` for a check.
    pub applied: bool,
    /// Which of the `WP_REDIS_*` constants `wp-config.php` held before this
    /// request, by name.
    pub existing: Vec<String>,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub docker_program: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Read,
    WriteConfig,
}

impl Stage {
    fn message(self) -> &'static str {
        match self {
            Self::Read => "could not read wp-config.php",
            Self::WriteConfig => {
                "could not write the Valkey settings to wp-config.php; it was left unchanged"
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    ResourceBusy,
    Preflight(preflight::Error),
    ReplayInProgress,
    Cancelled,
    Run(Stage, process::ProcessRunError),
    Rejected(Stage, SubprocessDiagnostics),
    Malformed,
    PostCommit { result: ValkeyConfigResult },
    Replayed { code: ErrorCode, message: String },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::ResourceBusy => (
                ErrorCode::Conflict,
                "another operation on this WordPress site is in progress".into(),
            ),
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another Valkey settings change for this site is in progress".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (
                ErrorCode::Cancelled,
                "cancelled before wp-config.php was changed".into(),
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
            Self::Malformed | Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => (
                ErrorCode::Internal,
                "internal Valkey settings configuration error".into(),
            ),
        }
    }
}

fn wp_args(req: &Request, script: &str) -> Vec<String> {
    vec![
        "exec".to_owned(),
        "-i".to_owned(),
        "--user".to_owned(),
        format!("{}:{}", req.uid, req.gid),
        req.container.as_str().to_owned(),
        "wp".to_owned(),
        format!("--path={}", req.root.display()),
        "--allow-root".to_owned(),
        "--skip-wordpress".to_owned(),
        "eval".to_owned(),
        script.to_owned(),
    ]
}

fn run_php(
    ctx: &Context<'_>,
    req: &Request,
    stage: Stage,
    script: &str,
    plan: &str,
    cancel: &CancellationToken,
) -> Result<process::ProcessOutput, Error> {
    let output = process::run_with_stdin_bytes(
        &ProcessRequest::new(ctx.docker_program).args(wp_args(req, script)),
        plan.as_bytes(),
        &ProcessLimits::default(),
        cancel,
    )
    .map_err(|e| Error::Run(stage, e))?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(Error::Rejected(
            stage,
            SubprocessDiagnostics::from_output(ctx.docker_program, &output),
        ));
    }
    Ok(output)
}

/// The names from `CONSTANTS` that `wp-config.php` holds. Anything else the
/// script prints is dropped: the answer is a fixed set of names.
fn existing(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Vec<String>, Error> {
    let plan = serde_json::json!({ "names": CONSTANTS }).to_string();
    let output = run_php(ctx, req, Stage::Read, CHECK_PHP, &plan, cancel)?;
    let found: Vec<String> =
        serde_json::from_str(output.stdout.text().trim()).map_err(|_| Error::Malformed)?;
    Ok(CONSTANTS
        .iter()
        .filter(|name| found.iter().any(|f| f == *name))
        .map(|name| (*name).to_owned())
        .collect())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<ValkeyConfigResult, Error> {
    let Some(login) = &req.login else {
        return Ok(ValkeyConfigResult {
            applied: false,
            existing: existing(ctx, req, cancel)?,
            completed_at_unix_secs: now(),
        });
    };
    let hash = resource_lock::canonical_hash(&req.root);
    let scope_path = SiteRelativePath::parse(format!("wordpress-valkey-config/{hash}")).unwrap();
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
    let _resource_lock = resource_lock::acquire(ctx.engine_state, &req.root, req.request_id)
        .map_err(|_| Error::ResourceBusy)?;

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
    let pre_commit = PreCommit::new(cancel.clone());

    let before = match existing(ctx, req, cancel) {
        Ok(names) => names,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };
    if pre_commit.check().is_err() {
        return Err(fail(
            &scope,
            &state_path,
            &audit_path,
            state,
            Error::Cancelled,
        ));
    }
    let _post_commit = pre_commit.commit();
    // Past the commit point: never cancelled mid-write.
    let plan = Request::constants(login).to_string();
    if let Err(error) = run_php(
        ctx,
        req,
        Stage::WriteConfig,
        APPLY_PHP,
        &plan,
        &CancellationToken::default(),
    ) {
        return Err(fail(&scope, &state_path, &audit_path, state, error));
    }

    let result = ValkeyConfigResult {
        applied: true,
        existing: before,
        completed_at_unix_secs: now(),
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

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<ValkeyConfigResult, Error> {
    let loaded = state::load(
        scope,
        &SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap(),
    )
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
    const ID_2: &str = "123e4567-e89b-12d3-a456-426614174001";
    const SECRET: &str = "s3cr3t 'quoted\" $pass";

    fn plan_json(root: &str, overrides: &[(&str, serde_json::Value)]) -> String {
        let mut plan = serde_json::json!({
            "container": "site-php", "root": root, "uid": 1000, "gid": 1000,
            "host": "valkey", "port": 6379, "username": "site_a.test",
            "password": SECRET, "database": 3,
        });
        for (key, value) in overrides {
            plan[*key] = value.clone();
        }
        plan.to_string()
    }

    fn check_json(root: &str) -> String {
        serde_json::json!({"container": "site-php", "root": root, "uid": 1000, "gid": 1000, "check": true})
            .to_string()
    }

    fn managed(directory: &std::path::Path) -> ManagedRoot {
        ManagedRoot::open(&crate::site::TrustedRoot::parse(directory).unwrap()).unwrap()
    }

    /// A fake `docker`: the check script prints the names listed in the file
    /// `present` next to it; the apply script logs its stdin.
    fn fake_docker(directory: &std::path::Path) -> String {
        let script = directory.join("docker");
        fs::write(
            &script,
            r#"#!/bin/sh
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
printf '%s\n' "$*" >> "$DIR/argv.log"
INPUT="$(cat)"
case "$*" in
  *'WPConfigTransformer($config)'*)
    printf '%s\n' "$INPUT" >> "$DIR/check-stdin.log"
    [ -f "$DIR/fail_read" ] && exit 6
    cat "$DIR/present" 2>/dev/null || echo '[]'
    exit 0
    ;;
  *'rename($tmp, $config)'*)
    printf '%s\n' "$INPUT" >> "$DIR/stdin.log"
    [ -f "$DIR/fail_config" ] && exit 6
    exit 0
    ;;
esac
exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script.to_string_lossy().into_owned()
    }

    struct Harness {
        dir: tempfile::TempDir,
        docker: String,
    }

    impl Harness {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for sub in ["state", "content"] {
                fs::create_dir(dir.path().join(sub)).unwrap();
            }
            let docker = fake_docker(dir.path());
            Self { dir, docker }
        }

        fn root(&self) -> String {
            self.dir.path().join("content").to_str().unwrap().to_owned()
        }

        fn run_plan(
            &self,
            json: &str,
            id: &str,
            key: Option<&str>,
        ) -> Result<ValkeyConfigResult, Error> {
            let req = Request::parse(json, id, key).unwrap();
            let state = managed(&self.dir.path().join("state"));
            let ctx = Context {
                engine_state: &state,
                docker_program: &self.docker,
            };
            execute(&ctx, &req, &CancellationToken::default())
        }

        fn run(&self, id: &str, key: Option<&str>) -> Result<ValkeyConfigResult, Error> {
            self.run_plan(&plan_json(&self.root(), &[]), id, key)
        }

        fn log(&self, name: &str) -> String {
            fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
        }

        fn write(&self, name: &str, text: &str) {
            fs::write(self.dir.path().join(name), text).unwrap();
        }
    }

    #[test]
    fn parses_a_well_formed_plan_and_rejects_invalid_fields() {
        assert!(Request::parse(&plan_json("/srv/site", &[]), ID, None).is_ok());
        assert!(
            Request::parse(&check_json("/srv/site"), ID, None)
                .unwrap()
                .is_check()
        );
        for (key, value) in [
            ("root", serde_json::json!("relative/site")),
            ("root", serde_json::json!("/srv/../etc")),
            ("host", serde_json::json!("")),
            ("host", serde_json::json!("valkey; rm -rf /")),
            ("host", serde_json::json!("valkey'")),
            ("port", serde_json::json!(0)),
            ("port", serde_json::json!(65_536)),
            ("database", serde_json::json!(0)),
            ("database", serde_json::json!(256)),
            ("username", serde_json::json!("")),
            ("username", serde_json::json!("nul\u{0}")),
            ("password", serde_json::json!("")),
            ("password", serde_json::json!("line\nbreak")),
            ("container", serde_json::json!("bad name")),
        ] {
            assert_eq!(
                Request::parse(&plan_json("/srv/site", &[(key, value.clone())]), ID, None).err(),
                Some(RequestError),
                "{key} = {value}"
            );
        }
        // A write needs the whole login; a check takes none.
        for missing in ["host", "port", "username", "password", "database"] {
            let mut plan: serde_json::Value =
                serde_json::from_str(&plan_json("/srv/site", &[])).unwrap();
            plan.as_object_mut().unwrap().remove(missing);
            assert!(
                Request::parse(&plan.to_string(), ID, None).is_err(),
                "{missing}"
            );
        }
        let mut check: serde_json::Value = serde_json::from_str(&check_json("/srv/site")).unwrap();
        check["password"] = serde_json::json!("x");
        assert!(Request::parse(&check.to_string(), ID, None).is_err());
        let mut extra: serde_json::Value =
            serde_json::from_str(&plan_json("/srv/site", &[])).unwrap();
        extra["command"] = serde_json::json!("eval");
        assert!(Request::parse(&extra.to_string(), ID, None).is_err());
    }

    #[test]
    fn plans_the_five_constants_with_raw_literals_for_the_numbers() {
        let req = Request::parse(&plan_json("/srv/site", &[]), ID, None).unwrap();
        let plan = Request::constants(req.login.as_ref().unwrap());
        let list = plan["constants"].as_array().unwrap();
        let names: Vec<_> = list.iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, CONSTANTS);
        let raw: Vec<_> = list
            .iter()
            .filter(|c| c["raw"] == true)
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(raw, ["WP_REDIS_PORT", "WP_REDIS_DATABASE"]);
        assert_eq!(list[3]["value"], SECRET);
        assert_eq!(list[4]["value"], "3");
    }

    #[test]
    fn a_check_reports_names_only_and_changes_nothing() {
        let harness = Harness::new();
        harness.write(
            "present",
            r#"["WP_REDIS_PASSWORD","NOT_OURS","WP_REDIS_HOST"]"#,
        );
        let result = harness
            .run_plan(&check_json(&harness.root()), ID, None)
            .unwrap();
        // In the engine's own order, and only the constants it owns.
        assert_eq!(result.existing, ["WP_REDIS_HOST", "WP_REDIS_PASSWORD"]);
        assert!(!result.applied);
        assert!(harness.log("stdin.log").is_empty());
        // No transaction state was written for a check.
        assert!(
            fs::read_dir(harness.dir.path().join("state"))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_check_that_cannot_read_the_config_fails_instead_of_saying_nothing_exists() {
        let harness = Harness::new();
        harness.write("fail_read", "");
        let error = harness
            .run_plan(&check_json(&harness.root()), ID, None)
            .unwrap_err();
        assert!(matches!(error, Error::Rejected(Stage::Read, _)));
    }

    #[test]
    fn writes_the_login_only_on_stdin_reports_what_was_there_and_replays() {
        let harness = Harness::new();
        harness.write("present", r#"["WP_REDIS_HOST","WP_REDIS_PORT"]"#);
        let first = harness.run(ID, Some("valkey-key")).unwrap();
        let second = harness.run(ID_2, Some("valkey-key")).unwrap();

        assert!(first.applied);
        assert_eq!(first.existing, ["WP_REDIS_HOST", "WP_REDIS_PORT"]);
        assert_eq!(first.completed_at_unix_secs, second.completed_at_unix_secs);
        let argv = harness.log("argv.log");
        assert_eq!(
            argv.matches("rename($tmp, $config)").count(),
            1,
            "replay must not write again"
        );
        assert!(argv.contains("--user 1000:1000 site-php wp --path="));
        assert!(!argv.contains("s3cr3t"));
        assert!(!argv.contains("site_a.test"));
        let plan: serde_json::Value =
            serde_json::from_str(harness.log("stdin.log").trim()).unwrap();
        assert_eq!(plan["constants"][3]["value"], SECRET);
    }

    #[test]
    fn a_failed_write_is_reported_and_replayed() {
        let harness = Harness::new();
        harness.write("fail_config", "");

        let first = harness.run(ID, Some("k")).unwrap_err();
        let second = harness.run(ID_2, Some("k")).unwrap_err();

        assert!(matches!(first, Error::Rejected(Stage::WriteConfig, _)));
        assert!(first.protocol().1.contains("left unchanged"));
        assert!(matches!(
            second,
            Error::Replayed {
                code: ErrorCode::SubprocessFailed,
                ..
            }
        ));
    }

    #[test]
    fn the_scripts_contain_no_request_specific_text() {
        assert!(!CHECK_PHP.contains("WP_REDIS_"));
        assert!(!APPLY_PHP.contains("WP_REDIS_"));
        assert!(CHECK_PHP.contains("stream_get_contents(STDIN)"));
        // The check never writes.
        for write in ["rename(", "copy(", "update(", "unlink("] {
            assert!(!CHECK_PHP.contains(write), "{write}");
        }
    }
}
