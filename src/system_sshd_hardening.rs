//! `system.setSshdHardening`: tighten the host's SSH daemon with one drop-in
//! file, `/etc/ssh/sshd_config.d/00-orbden-hardening.conf`, and take it back by
//! removing that file. It replaces hand-edited `sshd_config` lines.
//!
//! The caller picks from a fixed menu, never text:
//!
//! - `noPasswords`: `PasswordAuthentication no` and
//!   `KbdInteractiveAuthentication no` (a password can also arrive through
//!   keyboard-interactive, which is how PAM asks for one);
//! - `rootKeysOnly`: `PermitRootLogin prohibit-password`.
//!
//! No flag at all removes the drop-in (back to what the distribution ships).
//!
//! The file is named `00-` on purpose: sshd takes the first value it reads for
//! a setting, and the distribution's own drop-ins (`50-cloud-init.conf` sets
//! `PasswordAuthentication yes` on cloud images) sort after it. That only works
//! when the main config includes the directory, so the operation refuses to
//! tighten when `sshd_config` has no active
//! `Include /etc/ssh/sshd_config.d/*.conf` line.
//!
//! Locking the owner out is the risk, so nothing is trusted until the daemon
//! itself says so, and a failure at any step puts the previous file back (or
//! removes the new one):
//!
//! 1. `sshd -t` accepts the new configuration;
//! 2. `sshd -T`, the effective settings, show the requested values (a `Match`
//!    block or an earlier setting that wins is caught here, not guessed);
//! 3. the service reloads (`ssh`, then `sshd` as the unit name). A reload keeps
//!    the sessions that are open, so the caller's own connection survives.
//!
//! The panel opens a new connection after this returns and calls the
//! operation again with no flag if it cannot log in.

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

pub const OPERATION: &str = "system.setSshdHardening";
const SCOPE: &str = "system-sshd-hardening";
pub const SSHD_CONFIG_DIR: &str = "/etc/ssh/sshd_config.d";
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
pub const DROP_IN: &str = "00-orbden-hardening.conf";
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const HEADER: &str =
    "# Managed by OrbDen. Remove this file to return to the distribution defaults.\n";

#[derive(Debug)]
pub struct Request {
    pub no_passwords: bool,
    pub root_keys_only: bool,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidRequestId,
    InvalidIdempotencyKey,
}

impl Request {
    pub fn parse(
        no_passwords: bool,
        root_keys_only: bool,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        Ok(Self {
            no_passwords,
            root_keys_only,
            request_id: RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError::InvalidIdempotencyKey)?,
        })
    }

    /// The drop-in this request asks for; `None` removes it.
    fn content(&self) -> Option<String> {
        if !self.no_passwords && !self.root_keys_only {
            return None;
        }
        let mut text = String::from(HEADER);
        if self.no_passwords {
            text.push_str("PasswordAuthentication no\nKbdInteractiveAuthentication no\n");
        }
        if self.root_keys_only {
            text.push_str("PermitRootLogin prohibit-password\n");
        }
        Some(text)
    }
}

/// What the daemon uses after the change, as `sshd -T` reports it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshdHardeningResult {
    /// The drop-in changed (written, replaced or removed).
    pub changed: bool,
    /// The drop-in exists now.
    pub active: bool,
    pub password_authentication: Option<bool>,
    pub keyboard_interactive_authentication: Option<bool>,
    pub permit_root_login: Option<String>,
    pub completed_at_unix_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Validate,
    Effective,
    Reload,
}

impl Stage {
    fn message(self) -> &'static str {
        match self {
            Self::Validate => "sshd rejected the new configuration; nothing was changed",
            Self::Effective => "sshd could not report its effective settings; nothing was changed",
            Self::Reload => "the SSH service could not be reloaded; nothing was changed",
        }
    }
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    /// Opened on [`SSHD_CONFIG_DIR`].
    pub config_dir: &'a ManagedRoot,
    /// The main `sshd_config`, read to see whether it includes the directory.
    pub main_config: &'a std::path::Path,
    pub sshd_program: &'a str,
    pub systemctl_program: &'a str,
    pub systemd_run_dir: &'a std::path::Path,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Cancelled,
    SystemdRequired,
    /// `sshd_config` does not include `sshd_config.d`, so the drop-in would not
    /// be read.
    NotIncluded,
    Run(Stage, process::ProcessRunError),
    Rejected(Stage, SubprocessDiagnostics),
    /// The daemon accepts the file but a setting is not what was asked for
    /// (an earlier or `Match` setting wins).
    NotEffective,
    /// A step failed and the previous file could not be put back.
    RollbackFailed,
    PostCommit {
        result: SshdHardeningResult,
    },
    Replayed {
        code: ErrorCode,
        message: String,
    },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) => (
                ErrorCode::Conflict,
                "another SSH hardening change is in progress".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (
                ErrorCode::Cancelled,
                "cancelled before the SSH configuration was changed".into(),
            ),
            Self::SystemdRequired => (
                ErrorCode::UnsupportedPlatform,
                crate::systemd::SSH_RELOAD_REQUIRED.into(),
            ),
            Self::NotIncluded => (
                ErrorCode::ConfigValidationFailed,
                "sshd_config does not include /etc/ssh/sshd_config.d, so the setting would not \
                 be read; nothing was changed"
                    .into(),
            ),
            Self::Run(stage, error) => (process::spawn_error_code(error), stage.message().into()),
            Self::Rejected(stage, diagnostics) => (
                if diagnostics.timed_out {
                    ErrorCode::Timeout
                } else if diagnostics.cancelled {
                    ErrorCode::Cancelled
                } else if *stage == Stage::Reload {
                    ErrorCode::ConfigReloadFailed
                } else {
                    ErrorCode::ConfigValidationFailed
                },
                stage.message().into(),
            ),
            Self::NotEffective => (
                ErrorCode::ConfigValidationFailed,
                "sshd does not use the requested settings (another setting wins); nothing was \
                 changed"
                    .into(),
            ),
            Self::RollbackFailed => (
                ErrorCode::RollbackIncomplete,
                "the SSH change failed and the previous file could not be restored; check \
                 /etc/ssh/sshd_config.d/00-orbden-hardening.conf"
                    .into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => {
                (ErrorCode::Internal, "internal SSH hardening error".into())
            }
        }
    }
}

fn rel(path: &str) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("literal path is valid")
}

fn run(
    program: &str,
    args: &[&str],
    stage: Stage,
    cancel: &CancellationToken,
) -> Result<process::ProcessOutput, Error> {
    let output = process::run(
        &ProcessRequest::new(program).args(args),
        &ProcessLimits {
            timeout: if stage == Stage::Reload {
                RELOAD_TIMEOUT
            } else {
                CHECK_TIMEOUT
            },
            max_stdout_bytes: 256 * 1024,
            max_stderr_bytes: 16 * 1024,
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
            SubprocessDiagnostics::from_output(program, &output),
        ));
    }
    Ok(output)
}

/// True when an active (not commented) `Include` line names the drop-in
/// directory's `*.conf` files.
pub(crate) fn includes_drop_in_dir(config: &str) -> bool {
    config.lines().any(|line| {
        let mut words = line.split_whitespace();
        words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("include"))
            && words.any(|path| path == "/etc/ssh/sshd_config.d/*.conf")
    })
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Effective {
    pub password_authentication: Option<bool>,
    pub keyboard_interactive_authentication: Option<bool>,
    pub permit_root_login: Option<String>,
}

/// The three settings out of `sshd -T` output (lower-case `key value` lines).
pub(crate) fn parse_effective(output: &str) -> Effective {
    let mut effective = Effective::default();
    for line in output.lines() {
        let mut words = line.split_whitespace();
        let (Some(key), Some(value), None) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        let yes_no = match value {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        };
        match key {
            "passwordauthentication" => effective.password_authentication = yes_no,
            "kbdinteractiveauthentication" => {
                effective.keyboard_interactive_authentication = yes_no
            }
            // OpenSSH before 10 prints the old name of the same setting.
            "permitrootlogin" => {
                effective.permit_root_login = Some(match value {
                    "without-password" => "prohibit-password".to_string(),
                    other => other.to_string(),
                })
            }
            _ => {}
        }
    }
    effective
}

fn matches_request(effective: &Effective, req: &Request) -> bool {
    (!req.no_passwords
        || (effective.password_authentication == Some(false)
            && effective.keyboard_interactive_authentication == Some(false)))
        && (!req.root_keys_only
            || effective.permit_root_login.as_deref() == Some("prohibit-password"))
}

fn read_optional(root: &ManagedRoot, path: &SiteRelativePath) -> Result<Option<Vec<u8>>, Error> {
    match root.read_bytes(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Io(error)),
    }
}

fn put(root: &ManagedRoot, path: &SiteRelativePath, content: &Option<Vec<u8>>) -> bool {
    match content {
        Some(bytes) => root.write_atomic(path, bytes).is_ok(),
        None => match root.remove_file(path) {
            Ok(()) => true,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        },
    }
}

fn reload(ctx: &Context<'_>, cancel: &CancellationToken) -> Result<(), Error> {
    // The unit is `ssh` on Debian and Ubuntu, `sshd` elsewhere.
    match run(
        ctx.systemctl_program,
        &["reload", "ssh"],
        Stage::Reload,
        cancel,
    ) {
        Ok(_) => Ok(()),
        Err(Error::Cancelled) => Err(Error::Cancelled),
        Err(_) => run(
            ctx.systemctl_program,
            &["reload", "sshd"],
            Stage::Reload,
            cancel,
        )
        .map(|_| ()),
    }
}

/// Everything after the file is written: validate, check what the daemon will
/// use, reload. Returns what `sshd -T` reports.
fn verify_and_reload(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Effective, Error> {
    run(ctx.sshd_program, &["-t"], Stage::Validate, cancel)?;
    let output = run(ctx.sshd_program, &["-T"], Stage::Effective, cancel)?;
    let effective = parse_effective(&output.stdout.text());
    if !matches_request(&effective, req) {
        return Err(Error::NotEffective);
    }
    reload(ctx, cancel)?;
    Ok(effective)
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<SshdHardeningResult, Error> {
    ctx.engine_state
        .create_dir_all(&rel(SCOPE))
        .map_err(Error::Io)?;
    let scope = ctx
        .engine_state
        .open_managed_dir(&rel(SCOPE))
        .map_err(Error::Io)?;
    for child in ["locks", "transactions", "audit"] {
        scope.create_dir_all(&rel(child)).map_err(Error::Io)?;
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
    let audit_path = rel("audit/events.jsonl");

    let outcome = apply(ctx, req, cancel);
    let result = match outcome {
        Ok(result) => result,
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

fn apply(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<SshdHardeningResult, Error> {
    if !crate::systemd::is_running(ctx.systemd_run_dir).map_err(Error::Io)? {
        return Err(Error::SystemdRequired);
    }
    let path = rel(DROP_IN);
    let wanted = req.content();
    if wanted.is_some() {
        // Only a tightening needs the directory to be read; taking the file
        // away must always be possible.
        let config = std::fs::File::open(ctx.main_config)
            .and_then(|file| {
                use std::io::Read;
                let mut text = String::new();
                file.take(MAX_CONFIG_BYTES).read_to_string(&mut text)?;
                Ok(text)
            })
            .map_err(Error::Io)?;
        if !includes_drop_in_dir(&config) {
            return Err(Error::NotIncluded);
        }
    }
    let previous = read_optional(ctx.config_dir, &path)?;
    let next = wanted.as_ref().map(|text| text.clone().into_bytes());
    let changed = previous != next;
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }

    if changed {
        match &next {
            Some(bytes) => ctx
                .config_dir
                .write_atomic(&path, bytes)
                .map_err(Error::Io)?,
            None => ctx.config_dir.remove_file(&path).map_err(Error::Io)?,
        }
    }
    // An unchanged file is still checked: the daemon must agree before the
    // caller is told the settings are in force.
    match verify_and_reload(ctx, req, cancel) {
        Ok(effective) => Ok(SshdHardeningResult {
            changed,
            active: next.is_some(),
            password_authentication: effective.password_authentication,
            keyboard_interactive_authentication: effective.keyboard_interactive_authentication,
            permit_root_login: effective.permit_root_login,
            completed_at_unix_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }),
        Err(error) => {
            if changed {
                if !put(ctx.config_dir, &path, &previous) {
                    return Err(Error::RollbackFailed);
                }
                // The daemon never saw the new file when `-t`/`-T` failed;
                // after a failed reload it may have, so ask it to read the
                // restored file too (best effort: the old sessions live on).
                if matches!(
                    error,
                    Error::Rejected(Stage::Reload, _) | Error::Run(Stage::Reload, _)
                ) {
                    let _ = reload(ctx, &CancellationToken::default());
                }
            }
            Err(error)
        }
    }
}

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<SshdHardeningResult, Error> {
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
    const ID2: &str = "123e4567-e89b-12d3-a456-426614174001";
    const ID3: &str = "123e4567-e89b-12d3-a456-426614174002";
    const INCLUDE: &str = "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n";

    /// Fake `sshd` and `systemctl`. `sshd -T` prints what the drop-in says
    /// (so the "effective" answer follows the file the operation wrote) unless
    /// `win` is set, which makes an earlier setting win.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new(include: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(dir.path().join("state")).unwrap();
            fs::create_dir_all(dir.path().join("conf.d")).unwrap();
            fs::create_dir(dir.path().join("systemd")).unwrap();
            fs::write(dir.path().join("sshd_config"), include).unwrap();
            let me = Self { dir };
            me.script("sshd", &format!(
                "#!/bin/sh\necho \"sshd $*\" >> '{log}'\n\
                 case \"$1\" in\n\
                 -t) [ -e '{d}/bad' ] && exit 1; exit 0 ;;\n\
                 -T) if [ -e '{d}/win' ]; then printf 'passwordauthentication yes\\nkbdinteractiveauthentication yes\\npermitrootlogin yes\\n'; else\n\
                   p=yes; k=yes; r=yes\n\
                   f='{d}/conf.d/00-orbden-hardening.conf'\n\
                   if [ -f \"$f\" ]; then grep -q '^PasswordAuthentication no' \"$f\" && p=no; grep -q '^KbdInteractiveAuthentication no' \"$f\" && k=no; grep -q '^PermitRootLogin prohibit-password' \"$f\" && r=prohibit-password; fi\n\
                   printf 'passwordauthentication %s\\nkbdinteractiveauthentication %s\\npermitrootlogin %s\\n' $p $k $r; fi ;;\n\
                 esac\n",
                log = me.dir.path().join("calls.log").display(),
                d = me.dir.path().display(),
            ));
            me.script(
                "systemctl",
                &format!(
                    "#!/bin/sh\necho \"systemctl $*\" >> '{log}'\n\
                 [ -e '{d}/no-reload' ] && exit 1\n\
                 [ -e '{d}/only-sshd' ] && [ \"$2\" = ssh ] && exit 1\nexit 0\n",
                    log = me.dir.path().join("calls.log").display(),
                    d = me.dir.path().display(),
                ),
            );
            me
        }

        fn script(&self, name: &str, body: &str) {
            let path = self.dir.path().join(name);
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn flag(&self, name: &str) {
            fs::write(self.dir.path().join(name), "").unwrap();
        }

        fn root(&self, name: &str) -> ManagedRoot {
            ManagedRoot::open(&crate::site::TrustedRoot::parse(self.dir.path().join(name)).unwrap())
                .unwrap()
        }

        fn drop_in(&self) -> Option<String> {
            fs::read_to_string(self.dir.path().join("conf.d").join(DROP_IN)).ok()
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.dir.path().join("calls.log")).unwrap_or_default()
        }

        fn run(&self, req: &Request) -> Result<SshdHardeningResult, Error> {
            let state = self.root("state");
            let config_dir = self.root("conf.d");
            let main = self.dir.path().join("sshd_config");
            let sshd = self.dir.path().join("sshd").to_string_lossy().into_owned();
            let systemctl = self
                .dir
                .path()
                .join("systemctl")
                .to_string_lossy()
                .into_owned();
            execute(
                &Context {
                    engine_state: &state,
                    config_dir: &config_dir,
                    main_config: &main,
                    sshd_program: &sshd,
                    systemctl_program: &systemctl,
                    systemd_run_dir: &self.dir.path().join("systemd"),
                },
                req,
                &CancellationToken::default(),
            )
        }
    }

    fn request(no_passwords: bool, root_keys_only: bool, id: &str) -> Request {
        Request::parse(no_passwords, root_keys_only, id, Some(&format!("key-{id}"))).unwrap()
    }

    #[test]
    fn refuses_tightening_and_removal_without_systemd_before_touching_ssh() {
        let fixture = Fixture::new("Include /etc/ssh/sshd_config.d/*.conf\n");
        let run_dir = fixture.dir.path().join("systemd");
        fs::remove_dir(&run_dir).unwrap();
        let enable = request(true, false, ID);
        let error = fixture.run(&enable).unwrap_err();
        assert!(matches!(error, Error::SystemdRequired));
        assert!(fixture.drop_in().is_none());

        let previous = enable.content().unwrap();
        fs::write(fixture.dir.path().join("conf.d").join(DROP_IN), &previous).unwrap();
        let disable = request(false, false, "223e4567-e89b-12d3-a456-426614174000");
        assert!(matches!(fixture.run(&disable), Err(Error::SystemdRequired)));
        fs::create_dir(run_dir).unwrap();
        assert_eq!(
            fixture.run(&enable).unwrap_err().protocol(),
            error.protocol()
        );
        assert_eq!(fixture.drop_in().as_deref(), Some(previous.as_str()));
        assert!(fixture.calls().is_empty());
    }

    #[test]
    fn requests_parse_and_render_a_fixed_menu() {
        assert_eq!(
            Request::parse(true, false, "not-a-uuid", None).unwrap_err(),
            RequestError::InvalidRequestId
        );
        assert_eq!(
            Request::parse(true, false, ID, Some("")).unwrap_err(),
            RequestError::InvalidIdempotencyKey
        );
        assert_eq!(request(false, false, ID).content(), None);
        let both = request(true, true, ID).content().unwrap();
        assert!(both.starts_with(HEADER));
        for line in [
            "PasswordAuthentication no\n",
            "KbdInteractiveAuthentication no\n",
            "PermitRootLogin prohibit-password\n",
        ] {
            assert!(both.contains(line), "{line}");
        }
        let only_root = request(false, true, ID).content().unwrap();
        assert!(!only_root.contains("PasswordAuthentication"));
        assert!(only_root.contains("PermitRootLogin prohibit-password"));
    }

    #[test]
    fn include_lines_table() {
        for (config, expected) in [
            ("Include /etc/ssh/sshd_config.d/*.conf\n", true),
            ("  include /etc/ssh/sshd_config.d/*.conf  # distro\n", true),
            (
                "Include /etc/ssh/other.conf /etc/ssh/sshd_config.d/*.conf\n",
                true,
            ),
            ("#Include /etc/ssh/sshd_config.d/*.conf\n", false),
            ("Include /etc/ssh/sshd_config.d/*.cfg\n", false),
            ("Banner /etc/ssh/sshd_config.d/*.conf\n", false),
            ("", false),
        ] {
            assert_eq!(includes_drop_in_dir(config), expected, "{config:?}");
        }
    }

    #[test]
    fn effective_settings_are_read_from_the_daemons_own_output() {
        let effective = parse_effective(
            "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n",
        );
        assert_eq!(effective.password_authentication, Some(false));
        assert_eq!(effective.keyboard_interactive_authentication, Some(false));
        assert_eq!(
            effective.permit_root_login.as_deref(),
            Some("prohibit-password")
        );
        assert_eq!(
            parse_effective("passwordauthentication maybe\n"),
            Effective::default()
        );
        assert_eq!(parse_effective(""), Effective::default());
    }

    #[test]
    fn tightening_writes_the_file_checks_it_and_reloads() {
        let f = Fixture::new(INCLUDE);
        let result = f.run(&request(true, true, ID)).unwrap();
        assert!(result.changed && result.active);
        assert_eq!(result.password_authentication, Some(false));
        assert_eq!(result.keyboard_interactive_authentication, Some(false));
        assert_eq!(
            result.permit_root_login.as_deref(),
            Some("prohibit-password")
        );
        assert!(f.drop_in().unwrap().contains("PasswordAuthentication no"));
        let calls = f.calls();
        let order: Vec<_> = calls.lines().collect();
        assert_eq!(order, ["sshd -t", "sshd -T", "systemctl reload ssh"]);
    }

    #[test]
    fn the_same_request_again_changes_nothing_and_a_replay_returns_the_first_result() {
        let f = Fixture::new(INCLUDE);
        let first = f.run(&request(true, false, ID)).unwrap();
        let again = f.run(&request(true, false, ID2)).unwrap();
        assert!(first.changed && !again.changed && again.active);
        let replay = f.run(&request(true, false, ID)).unwrap();
        assert_eq!(replay, first);
    }

    #[test]
    fn no_flags_takes_the_file_away() {
        let f = Fixture::new(INCLUDE);
        f.run(&request(true, true, ID)).unwrap();
        let result = f.run(&request(false, false, ID2)).unwrap();
        assert!(result.changed && !result.active);
        assert!(f.drop_in().is_none());
        assert_eq!(result.password_authentication, Some(true));
        // Taking it away works even when sshd_config no longer includes the directory.
        fs::write(f.dir.path().join("sshd_config"), "").unwrap();
        assert!(f.run(&request(false, false, ID3)).is_ok());
    }

    #[test]
    fn a_config_that_does_not_include_the_directory_is_refused_untouched() {
        let f = Fixture::new("PasswordAuthentication yes\n");
        let error = f.run(&request(true, false, ID)).unwrap_err();
        assert!(matches!(error, Error::NotIncluded));
        assert!(f.drop_in().is_none());
        assert_eq!(f.calls(), "");
    }

    #[test]
    fn a_configuration_sshd_rejects_puts_the_old_file_back() {
        let f = Fixture::new(INCLUDE);
        f.run(&request(false, true, ID)).unwrap();
        let before = f.drop_in().unwrap();
        f.flag("bad");
        let error = f.run(&request(true, true, ID2)).unwrap_err();
        assert!(matches!(error, Error::Rejected(Stage::Validate, _)));
        assert_eq!(error.protocol().0, ErrorCode::ConfigValidationFailed);
        assert_eq!(f.drop_in().unwrap(), before);
    }

    #[test]
    fn a_new_file_that_sshd_rejects_is_removed() {
        let f = Fixture::new(INCLUDE);
        f.flag("bad");
        assert!(f.run(&request(true, false, ID)).is_err());
        assert!(f.drop_in().is_none());
    }

    #[test]
    fn a_setting_that_does_not_take_effect_is_refused_and_removed() {
        let f = Fixture::new(INCLUDE);
        f.flag("win");
        let error = f.run(&request(true, false, ID)).unwrap_err();
        assert!(matches!(error, Error::NotEffective));
        assert!(f.drop_in().is_none());
        assert!(!f.calls().contains("reload"), "{}", f.calls());
    }

    #[test]
    fn the_sshd_unit_name_is_tried_when_ssh_does_not_exist() {
        let f = Fixture::new(INCLUDE);
        f.flag("only-sshd");
        assert!(f.run(&request(true, false, ID)).is_ok());
        assert!(f.calls().contains("systemctl reload sshd"));
    }

    #[test]
    fn a_failed_reload_restores_the_previous_file_and_says_so() {
        let f = Fixture::new(INCLUDE);
        f.flag("no-reload");
        let error = f.run(&request(true, true, ID)).unwrap_err();
        assert!(matches!(error, Error::Rejected(Stage::Reload, _)));
        assert_eq!(error.protocol().0, ErrorCode::ConfigReloadFailed);
        assert!(f.drop_in().is_none());
    }

    #[test]
    fn a_failed_request_is_replayed_as_the_same_failure() {
        let f = Fixture::new(INCLUDE);
        f.flag("bad");
        assert!(f.run(&request(true, false, ID)).is_err());
        fs::remove_file(f.dir.path().join("bad")).unwrap();
        let replay = f.run(&request(true, false, ID)).unwrap_err();
        assert!(matches!(replay, Error::Replayed { .. }));
    }
}
