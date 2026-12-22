//! Four small, typed Drupal mutations run through the site's Drush under one
//! lock/idempotency/transaction/audit-backed request:
//! `drupal.cacheRebuild` (`drush cache:rebuild`), `drupal.cronRun`
//! (`drush core:cron`), `drupal.maintenance` (maintenance mode on/off) and
//! `drupal.installDrush` (`composer require drush/drush` in the project with
//! the engine-managed Composer, so Drush lives in the project's
//! `vendor/bin/drush`, never globally).
//!
//! There is deliberately no way to pass a Drush command or argument: the
//! action selects a fixed argv, the only caller-controlled values are the
//! validated container/roots/UID/GID and, for maintenance, an explicit
//! `on`/`off`. Drush runs as the site user, never root, inside the site's
//! runtime container, from the project root (project-local
//! `vendor/bin/drush` first, `drush` on `PATH` as fallback) with the public
//! document root passed as `--root`. The result carries no Drush output: only
//! the action, whether it succeeded and, for maintenance, the state read back
//! after the change. A retried request with the same idempotency key replays
//! the recorded outcome instead of running Drush again.

use crate::{
    db_restore::{ContainerName, RestoreRequestError},
    drupal_site::{self, DrupalSiteIdentity},
    drupal_update::composer_reason::ComposerReason,
    drupal_watchdog::{self, SiteError},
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
        resource_lock,
        state::{self, TransactionStatus},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const CACHE_REBUILD: &str = "drupal.cacheRebuild";
pub const CRON_RUN: &str = "drupal.cronRun";
pub const MAINTENANCE: &str = "drupal.maintenance";
pub const INSTALL_DRUSH: &str = "drupal.installDrush";
pub const UPDATE_DB: &str = "drupal.updateDb";
pub const AUTOMATED_CRON: &str = "drupal.automatedCron";

/// Upper bound for a restored interval (one year, in seconds); Drupal offers
/// 3 hours to 1 week, `0` turns the web-triggered cron off.
const MAX_CRON_INTERVAL: u32 = 31_536_000;

/// Path of the engine-managed Composer inside runtime containers (the tools
/// directory is mounted read-only at `/opt/wcp-tools`).
pub(crate) const CONTAINER_COMPOSER: &str = "/opt/wcp-tools/composer/current/composer.phar";
/// Writable by any site user; Composer's home and cache for one run.
pub(crate) const COMPOSER_HOME: &str = "/tmp/wcp-composer";
pub(crate) const INSTALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Drush's `cache:rebuild` and `core:cron` can legitimately take minutes on a
/// large site; anything longer is a hang.
pub(crate) const RUN_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Database updates (`hook_update_N`, post-updates) can legitimately run
/// long on a big site.
pub(crate) const UPDATE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_OUTPUT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    CacheRebuild,
    CronRun,
    Maintenance {
        enabled: bool,
    },
    InstallDrush,
    UpdateDb,
    /// Set `automated_cron.settings:interval` (seconds; `0` = off).
    AutomatedCron {
        interval: u32,
    },
}

impl Action {
    pub const fn operation(self) -> &'static str {
        match self {
            Self::CacheRebuild => CACHE_REBUILD,
            Self::CronRun => CRON_RUN,
            Self::Maintenance { .. } => MAINTENANCE,
            Self::InstallDrush => INSTALL_DRUSH,
            Self::UpdateDb => UPDATE_DB,
            Self::AutomatedCron { .. } => AUTOMATED_CRON,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::CacheRebuild => "cacheRebuild",
            Self::CronRun => "cronRun",
            Self::Maintenance { .. } => "maintenance",
            Self::InstallDrush => "installDrush",
            Self::UpdateDb => "updateDb",
            Self::AutomatedCron { .. } => "automatedCron",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    container: String,
    project_root: String,
    document_root: String,
    uid: u32,
    gid: u32,
    /// `"on"` or `"off"`; required for maintenance, forbidden otherwise.
    state: Option<String>,
    /// Seconds for `automated-cron` (default `0` = off); forbidden otherwise.
    interval: Option<u32>,
    /// One site of a multisite project; accepted for `cache-rebuild` only.
    site: Option<SitePlan>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SitePlan {
    host: String,
    directory: String,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub action: Action,
    container: ContainerName,
    project_root: PathBuf,
    document_root: PathBuf,
    uid: u32,
    gid: u32,
    /// Host passed to Drush as `--uri` for one site of a multisite project.
    /// Set only by a caller that validated it against `sites.php`.
    site_host: Option<String>,
    /// The `sites/<directory>` the host must map to (set with `site_host`).
    site_directory: Option<String>,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidJson,
    InvalidState,
    InvalidInterval,
    InvalidRoot,
    InvalidSite,
    InvalidContainer,
    InvalidRequestId,
    InvalidIdempotencyKey,
}

/// An absolute path made of plain components: no `..`, no control
/// characters, bounded length. It is passed as one argv element and never
/// through a shell, so this is defence in depth rather than quoting.
fn plain_absolute_path(value: &str) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    (path.is_absolute()
        && value.len() <= 4096
        && !value.chars().any(char::is_control)
        && !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir)))
    .then_some(path)
}

impl Request {
    /// `kind` is `cache-rebuild`, `cron-run` or `maintenance`, as named by
    /// the CLI subcommand.
    pub fn parse(
        kind: &str,
        json: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| RequestError::InvalidJson)?;
        if plan.interval.is_some() && kind != "automated-cron" {
            return Err(RequestError::InvalidInterval);
        }
        // The cache rebuild, the cron run and the maintenance mode are unlocked
        // for one site of a multisite project; every other action stays
        // single-site.
        let site = match plan.site {
            None => None,
            Some(site) if matches!(kind, "cache-rebuild" | "cron-run" | "maintenance") => {
                drupal_site::check_host(&site.host).map_err(|_| RequestError::InvalidSite)?;
                drupal_site::check_directory(&site.directory)
                    .map_err(|_| RequestError::InvalidSite)?;
                Some(site)
            }
            Some(_) => return Err(RequestError::InvalidSite),
        };
        let action = match (kind, plan.state.as_deref()) {
            ("automated-cron", None) => {
                let interval = plan.interval.unwrap_or(0);
                if interval > MAX_CRON_INTERVAL {
                    return Err(RequestError::InvalidInterval);
                }
                Action::AutomatedCron { interval }
            }
            ("cache-rebuild", None) => Action::CacheRebuild,
            ("cron-run", None) => Action::CronRun,
            ("install-drush", None) => Action::InstallDrush,
            ("update-db", None) => Action::UpdateDb,
            ("maintenance", Some("on")) => Action::Maintenance { enabled: true },
            ("maintenance", Some("off")) => Action::Maintenance { enabled: false },
            _ => return Err(RequestError::InvalidState),
        };
        let project_root =
            plain_absolute_path(&plan.project_root).ok_or(RequestError::InvalidRoot)?;
        let document_root =
            plain_absolute_path(&plan.document_root).ok_or(RequestError::InvalidRoot)?;
        // The public root is the project root itself (classic layout) or a
        // directory below it (Composer `web/` layout); never outside it.
        if !document_root.starts_with(&project_root) {
            return Err(RequestError::InvalidRoot);
        }
        Ok(Self {
            action,
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError::InvalidContainer)?,
            project_root,
            document_root,
            uid: plan.uid,
            gid: plan.gid,
            site_host: site.as_ref().map(|site| site.host.clone()),
            site_directory: site.map(|site| site.directory),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError::InvalidIdempotencyKey)?,
        })
    }

    pub fn root(&self) -> &std::path::Path {
        &self.project_root
    }

    /// The same request aimed at one site of a multisite project.
    pub(crate) fn for_site(&self, host: Option<String>) -> Self {
        Self {
            site_host: host,
            ..self.clone()
        }
    }

    pub(crate) fn site_host(&self) -> Option<&str> {
        self.site_host.as_deref()
    }

    pub(crate) fn document_root_str(&self) -> String {
        self.document_root.display().to_string()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResult {
    pub action: String,
    /// For `maintenance`: the mode read back from Drupal after the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_mode: Option<bool>,
    /// For `installDrush`: `false` when the project already had Drush.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    /// For `automatedCron`: the interval (seconds) before the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_interval: Option<u32>,
    /// For `automatedCron`: the interval (seconds) read back after the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u32>,
    /// For `updateDb`: how many database updates `updatedb:status` listed
    /// before the run (`0` means nothing was run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates_pending: Option<u32>,
    /// For `updateDb`: how many were still listed after the run (`0` on
    /// success; the request fails otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates_remaining: Option<u32>,
    /// For `updateDb` that ran updates: the maintenance mode before the run
    /// (it is restored to this afterwards, also when the run failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_maintenance_mode: Option<bool>,
    /// For `updateDb` that ran updates: the database dump taken first,
    /// relative to the backup root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_file: Option<String>,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub docker_program: &'a str,
    /// Host directory of the engine-managed tools ([`crate::tool_manage::TOOLS_DIR`]).
    pub tools_dir: &'a std::path::Path,
    /// Managed backup root; `updateDb` writes its pre-update database dump
    /// under `drupal-updates/<request id>/` there.
    pub backup_root: &'a ManagedRoot,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    ResourceBusy,
    /// The named site could not be confirmed; nothing was changed.
    Site(SiteError),
    Cancelled,
    Run(process::ProcessRunError),
    Rejected(SubprocessDiagnostics),
    /// The Composer step of `installDrush` failed. Kept apart from
    /// `Rejected` so the message names Composer, not Drush.
    ComposerFailed(SubprocessDiagnostics, ComposerReason),
    /// Composer added Drush but `drush --version` does not run.
    DrushDoesNotRun(SubprocessDiagnostics),
    /// Drupal did not report the maintenance mode that was just set.
    StateMismatch,
    /// `updatedb:status` printed something that is not the JSON list of
    /// pending updates, so the engine does not run an update blind.
    UpdateStatusUnreadable,
    /// `config:get` printed something that is not a whole number of seconds.
    CronIntervalUnreadable,
    /// Updates were still listed after `updatedb` finished.
    UpdatesRemain(u32),
    /// The maintenance mode before `updateDb` could not be read, so it could
    /// not be restored; nothing was changed.
    MaintenanceUnreadable,
    /// The pre-update database dump failed; no update was run.
    BackupFailed(SubprocessDiagnostics),
    /// `drush sql:conf` did not give a usable database connection, so no
    /// dump was taken and no update was run.
    BackupConfigUnreadable,
    /// The backup root could not be written; no update was run.
    BackupUnavailable(std::io::Error),
    /// `updateDb` failed (or finished) and the previous maintenance mode
    /// could not be put back: the site may be left in maintenance mode.
    MaintenanceNotRestored,
    /// The engine-managed Composer is not installed on the host.
    ComposerMissing,
    /// The project root has no `composer.json`: Drush is installed per
    /// Composer project only.
    NotAComposerProject,
    PostCommit {
        result: ActionResult,
    },
    Replayed {
        code: ErrorCode,
        message: String,
    },
}

pub(crate) fn subprocess_code(diagnostics: &SubprocessDiagnostics) -> ErrorCode {
    if diagnostics.timed_out {
        ErrorCode::Timeout
    } else if diagnostics.cancelled {
        ErrorCode::Cancelled
    } else {
        ErrorCode::SubprocessFailed
    }
}

/// How the child ended, from the runner's own bookkeeping only (never from
/// what it printed): " (timed out)", " (cancelled)" or " (exit code N)".
fn outcome_suffix(diagnostics: &SubprocessDiagnostics) -> String {
    if diagnostics.timed_out {
        " (timed out)".into()
    } else if diagnostics.cancelled {
        " (cancelled)".into()
    } else if let Some(code) = diagnostics.exit_code {
        format!(" (exit code {code})")
    } else {
        String::new()
    }
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) | Self::ResourceBusy => (
                ErrorCode::Conflict,
                "another operation is already in progress for this site".into(),
            ),
            Self::Site(error) => (
                ErrorCode::InvalidInput,
                format!(
                    "{}; nothing was changed",
                    error.message().trim_end_matches("; nothing was read")
                ),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (ErrorCode::Cancelled, "cancelled".into()),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "could not run Drush".into(),
            ),
            Self::Rejected(diagnostics) => (
                subprocess_code(diagnostics),
                format!("Drush reported an error{}", outcome_suffix(diagnostics)),
            ),
            Self::ComposerFailed(diagnostics, reason) => (
                subprocess_code(diagnostics),
                format!(
                    "Composer could not add drush/drush to the project (reason: {}): {}{}",
                    reason.token(),
                    reason.sentence(),
                    outcome_suffix(diagnostics)
                ),
            ),
            Self::DrushDoesNotRun(diagnostics) => (
                subprocess_code(diagnostics),
                format!(
                    "Drush was added to the project but does not run{}",
                    outcome_suffix(diagnostics)
                ),
            ),
            Self::StateMismatch => (
                ErrorCode::SubprocessFailed,
                "Drupal did not report the requested maintenance mode".into(),
            ),
            Self::UpdateStatusUnreadable => (
                ErrorCode::SubprocessFailed,
                "Drush did not report the pending database updates in a readable form".into(),
            ),
            Self::CronIntervalUnreadable => (
                ErrorCode::SubprocessFailed,
                "Drush did not report the automated cron interval in a readable form".into(),
            ),
            Self::UpdatesRemain(count) => (
                ErrorCode::SubprocessFailed,
                format!("{count} database update(s) are still pending after the run"),
            ),
            Self::MaintenanceUnreadable => (
                ErrorCode::SubprocessFailed,
                "Drush did not report the maintenance mode in a readable form; no update was run"
                    .into(),
            ),
            Self::BackupFailed(diagnostics) => (
                subprocess_code(diagnostics),
                format!(
                    "the database backup before the update failed{}; no update was run",
                    outcome_suffix(diagnostics)
                ),
            ),
            Self::BackupConfigUnreadable => (
                ErrorCode::SubprocessFailed,
                "the database connection could not be read for the backup before the update; \
                 no update was run"
                    .into(),
            ),
            Self::BackupUnavailable(_) => (
                ErrorCode::Internal,
                "the backup root could not be written; no update was run".into(),
            ),
            Self::MaintenanceNotRestored => (
                ErrorCode::SubprocessFailed,
                "the database update did not finish cleanly and the previous maintenance mode \
                 could not be restored; the site may still be in maintenance mode"
                    .into(),
            ),
            Self::ComposerMissing => (
                ErrorCode::DependencyUnavailable,
                "the managed Composer tool is not installed".into(),
            ),
            Self::NotAComposerProject => (
                ErrorCode::InvalidInput,
                "the site has no composer.json, so Drush cannot be installed for it".into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => {
                (ErrorCode::Internal, "internal Drupal action error".into())
            }
        }
    }
}

/// Runs `drush --root=<docroot> <args>` as the site user from the project
/// root, preferring the project's own Drush. `sh` only selects the binary;
/// every value reaches it as a positional parameter, never as shell text.
pub(crate) fn drush(
    ctx: &Context<'_>,
    req: &Request,
    drush_args: &[&str],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, Error> {
    let mut args: Vec<String> = vec![
        "exec".into(),
        "-i".into(),
        "--user".into(),
        format!("{}:{}", req.uid, req.gid),
        "-w".into(),
        req.project_root.display().to_string(),
        req.container.as_str().to_owned(),
        "sh".into(),
        "-c".into(),
        "if [ -x ./vendor/bin/drush ]; then exec ./vendor/bin/drush \"$@\"; else exec drush \"$@\"; fi"
            .into(),
        "drush".into(),
        format!("--root={}", req.document_root.display()),
        "--no-interaction".into(),
    ];
    if let Some(host) = &req.site_host {
        args.push(format!("--uri={host}"));
    }
    args.extend(drush_args.iter().map(|arg| (*arg).to_owned()));
    let output = process::run(
        &ProcessRequest::new(ctx.docker_program).args(args),
        &ProcessLimits {
            timeout,
            max_stdout_bytes: MAX_OUTPUT,
            max_stderr_bytes: MAX_OUTPUT,
        },
        cancel,
    )
    .map_err(Error::Run)?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(Error::Rejected(SubprocessDiagnostics::from_output(
            ctx.docker_program,
            &output,
        )));
    }
    Ok(output.stdout.bytes)
}

/// Runs a fixed `docker exec` as the site user in the project root. Used for
/// the Composer step of `installDrush`; `program_and_args` never contains
/// caller-controlled text.
pub(crate) fn container_exec(
    ctx: &Context<'_>,
    req: &Request,
    env: &[&str],
    program_and_args: &[&str],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<process::ProcessOutput, Error> {
    let mut args: Vec<String> = vec![
        "exec".into(),
        "-i".into(),
        "--user".into(),
        format!("{}:{}", req.uid, req.gid),
        "-w".into(),
        req.project_root.display().to_string(),
    ];
    for value in env {
        args.push("-e".into());
        args.push((*value).to_owned());
    }
    args.push(req.container.as_str().to_owned());
    args.extend(program_and_args.iter().map(|arg| (*arg).to_owned()));
    process::run(
        &ProcessRequest::new(ctx.docker_program).args(args),
        &ProcessLimits {
            timeout,
            max_stdout_bytes: MAX_OUTPUT,
            max_stderr_bytes: MAX_OUTPUT,
        },
        cancel,
    )
    .map_err(Error::Run)
}

pub(crate) fn exited_ok(output: &process::ProcessOutput) -> bool {
    matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    )
}

/// `Ok(None)` when the project's Drush runs `--version`, otherwise what the
/// failed run reported.
fn drush_runs(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Option<SubprocessDiagnostics>, Error> {
    match drush(ctx, req, &["--version"], READ_TIMEOUT, cancel) {
        Ok(_) => Ok(None),
        Err(Error::Rejected(diagnostics)) => Ok(Some(diagnostics)),
        Err(other) => Err(other),
    }
}

/// Runs the managed Composer in the project with a fixed argument list.
fn composer(
    ctx: &Context<'_>,
    req: &Request,
    args: &[&str],
    cancel: &CancellationToken,
) -> Result<process::ProcessOutput, Error> {
    let home = format!("COMPOSER_HOME={COMPOSER_HOME}");
    let cache = format!("COMPOSER_CACHE_DIR={COMPOSER_HOME}/cache");
    let mut full = vec!["php", CONTAINER_COMPOSER];
    full.extend_from_slice(args);
    full.extend_from_slice(&[
        "--no-interaction",
        "--no-ansi",
        "--no-progress",
        "--no-scripts",
        "--quiet",
    ]);
    container_exec(
        ctx,
        req,
        &[&home, &cache, "COMPOSER_NO_INTERACTION=1"],
        &full,
        INSTALL_TIMEOUT,
        cancel,
    )
}

/// Whether `composer.json` names `package` (a fixed string, not a pattern).
fn composer_json_names(
    ctx: &Context<'_>,
    req: &Request,
    package: &str,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    Ok(exited_ok(&container_exec(
        ctx,
        req,
        &[],
        &["grep", "-qF", &format!("\"{package}\""), "./composer.json"],
        READ_TIMEOUT,
        cancel,
    )?))
}

/// Installs Drush into the project with the managed Composer. Returns
/// whether anything changed. Drush counts as installed only when it runs.
/// Some Drupal 10 projects resolve `consolidation/robo` to a release that
/// needs a newer Symfony than the project has, and Drush then fails at
/// start; the install retries once with robo 5.1.0, and when Drush still
/// does not run, removes what this call added so no broken binary stays.
fn install_drush(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    // Already there: an executable vendor/bin/drush that also runs.
    if exited_ok(&container_exec(
        ctx,
        req,
        &[],
        &["test", "-x", "./vendor/bin/drush"],
        READ_TIMEOUT,
        cancel,
    )?) && drush_runs(ctx, req, cancel)?.is_none()
    {
        return Ok(false);
    }
    if !exited_ok(&container_exec(
        ctx,
        req,
        &[],
        &["test", "-f", "./composer.json"],
        READ_TIMEOUT,
        cancel,
    )?) {
        return Err(Error::NotAComposerProject);
    }
    if !ctx
        .tools_dir
        .join("composer/current/composer.phar")
        .is_file()
    {
        return Err(Error::ComposerMissing);
    }
    let had_drush = composer_json_names(ctx, req, "drush/drush", cancel)?;
    let had_robo = composer_json_names(ctx, req, "consolidation/robo", cancel)?;
    let output = composer(ctx, req, &["require", "drush/drush"], cancel)?;
    if !exited_ok(&output) {
        let diagnostics = SubprocessDiagnostics::from_output(ctx.docker_program, &output);
        let reason = ComposerReason::classify(&diagnostics, &output);
        return Err(Error::ComposerFailed(diagnostics, reason));
    }
    // Prove the result works the way later operations will run it.
    let Some(mut failure) = drush_runs(ctx, req, cancel)? else {
        return Ok(true);
    };
    let mut pinned_robo = false;
    let retry = composer(
        ctx,
        req,
        &[
            "require",
            "consolidation/robo:5.1.0",
            "--with-all-dependencies",
        ],
        cancel,
    )?;
    if exited_ok(&retry) {
        pinned_robo = !had_robo;
        match drush_runs(ctx, req, cancel)? {
            None => return Ok(true),
            Some(diagnostics) => failure = diagnostics,
        }
    }
    // Still broken: take back what this call added (best effort).
    let mut remove = vec!["remove"];
    if !had_drush {
        remove.push("drush/drush");
    }
    if pinned_robo {
        remove.push("consolidation/robo");
    }
    if remove.len() > 1 {
        remove.push("--update-with-dependencies");
        let _ = composer(ctx, req, &remove, cancel);
    }
    Err(Error::DrushDoesNotRun(failure))
}

fn maintenance_flag(bytes: &[u8]) -> Option<bool> {
    match String::from_utf8_lossy(bytes).trim() {
        "1" | "true" | "TRUE" => Some(true),
        "0" | "false" | "FALSE" | "" => Some(false),
        _ => None,
    }
}

/// What one action reports besides its name.
#[derive(Default)]
struct Outcome {
    maintenance_mode: Option<bool>,
    changed: Option<bool>,
    previous_interval: Option<u32>,
    interval: Option<u32>,
    updates_pending: Option<u32>,
    updates_remaining: Option<u32>,
    previous_maintenance_mode: Option<bool>,
    backup_file: Option<String>,
}

/// Number of pending updates in `drush updatedb:status --format=json`
/// output: empty output and an empty list/object mean none, a JSON array or
/// object counts its entries, anything else is unreadable.
fn pending_updates(bytes: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        return Some(0);
    }
    match serde_json::from_str::<serde_json::Value>(text).ok()? {
        serde_json::Value::Array(items) => u32::try_from(items.len()).ok(),
        serde_json::Value::Object(items) => u32::try_from(items.len()).ok(),
        serde_json::Value::Null => Some(0),
        _ => None,
    }
}

/// Drush versions report either a scalar or a single named config value.
/// Accept only the requested interval; unrelated or ambiguous output is unknown.
fn cron_interval(bytes: &[u8]) -> Option<u32> {
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(bytes).trim()).ok()?;
    let interval = match &value {
        serde_json::Value::Object(items) if items.len() == 1 => {
            items.get("automated_cron.settings:interval")?
        }
        _ => &value,
    };
    interval
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
}

fn read_cron_interval(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<u32, Error> {
    let bytes = drush(
        ctx,
        req,
        &[
            "config:get",
            "automated_cron.settings",
            "interval",
            "--format=json",
        ],
        READ_TIMEOUT,
        cancel,
    )?;
    cron_interval(&bytes).ok_or(Error::CronIntervalUnreadable)
}

/// Reads the interval (failing when Drupal or the module is not there), sets
/// it through Drupal's own config API only when it differs, and reads it back.
fn automated_cron(
    ctx: &Context<'_>,
    req: &Request,
    interval: u32,
    cancel: &CancellationToken,
) -> Result<Outcome, Error> {
    let previous = read_cron_interval(ctx, req, cancel)?;
    if previous == interval {
        return Ok(Outcome {
            changed: Some(false),
            previous_interval: Some(previous),
            interval: Some(previous),
            ..Outcome::default()
        });
    }
    drush(
        ctx,
        req,
        &[
            "config:set",
            "--no-interaction",
            "--input-format=yaml",
            "automated_cron.settings",
            "interval",
            &interval.to_string(),
        ],
        READ_TIMEOUT,
        cancel,
    )?;
    let now = read_cron_interval(ctx, req, cancel)?;
    if now != interval {
        return Err(Error::StateMismatch);
    }
    Ok(Outcome {
        changed: Some(true),
        previous_interval: Some(previous),
        interval: Some(now),
        ..Outcome::default()
    })
}

pub(crate) fn update_status(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<u32, Error> {
    let bytes = drush(
        ctx,
        req,
        &["updatedb:status", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )?;
    pending_updates(&bytes).ok_or(Error::UpdateStatusUnreadable)
}

pub(crate) fn read_maintenance(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    maintenance_flag(&drush(
        ctx,
        req,
        &["state:get", "system.maintenance_mode"],
        READ_TIMEOUT,
        cancel,
    )?)
    .ok_or(Error::StateMismatch)
}

/// Sets maintenance mode through Drupal's state API, rebuilds so cached pages
/// follow, and reads it back.
pub(crate) fn set_maintenance(
    ctx: &Context<'_>,
    req: &Request,
    enabled: bool,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let value = if enabled { "1" } else { "0" };
    drush(
        ctx,
        req,
        &[
            "state:set",
            "system.maintenance_mode",
            value,
            "--input-format=integer",
        ],
        READ_TIMEOUT,
        cancel,
    )?;
    // Drupal only honours the new mode for cached pages after a rebuild.
    drush(ctx, req, &["cache:rebuild"], RUN_TIMEOUT, cancel)?;
    if read_maintenance(ctx, req, cancel)? != enabled {
        return Err(Error::StateMismatch);
    }
    Ok(())
}

/// The connection `drush sql:conf` reports for the site's default database.
/// Never logged, returned or put in argv: only the password travels, in the
/// environment of one `docker exec`.
pub(crate) struct DbConnection {
    pub(crate) host: String,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) database: String,
}

/// Reads the MySQL/MariaDB connection with `drush sql:conf`. `Ok(None)` for
/// another driver (the dump then falls back to `drush sql:dump`); an
/// unreadable answer is an error, so nothing is guessed.
pub(crate) fn read_db_connection(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Option<DbConnection>, Error> {
    let stdout = drush(
        ctx,
        req,
        &["sql:conf", "--format=json", "--show-passwords"],
        READ_TIMEOUT,
        cancel,
    )?;
    let value: serde_json::Value =
        serde_json::from_slice(&stdout).map_err(|_| Error::BackupConfigUnreadable)?;
    // Some Drush versions nest the spec under `database.default.default`.
    let spec = value
        .get("database")
        .filter(|inner| inner.is_object())
        .and_then(|inner| inner.get("default").and_then(|d| d.get("default")))
        .unwrap_or(&value);
    let text = |key: &str| spec.get(key).and_then(|v| v.as_str()).map(str::to_owned);
    match text("driver").as_deref() {
        Some("mysql") => {}
        Some(_) => return Ok(None),
        None => return Err(Error::BackupConfigUnreadable),
    }
    let (Some(host), Some(user), Some(database)) =
        (text("host"), text("username"), text("database"))
    else {
        return Err(Error::BackupConfigUnreadable);
    };
    let password = text("password").unwrap_or_default();
    // The host must name the database container; a socket or an address
    // gives nothing to `docker exec` into.
    if ContainerName::parse(&host).is_err()
        || host == "localhost"
        || user.is_empty()
        || database.is_empty()
        || user.starts_with('-')
        || database.starts_with('-')
        || user.chars().chain(database.chars()).any(char::is_control)
    {
        return Err(Error::BackupConfigUnreadable);
    }
    Ok(Some(DbConnection {
        host,
        user,
        password,
        database,
    }))
}

/// Dumps the database into the managed backup root
/// (`drupal-updates/<request id>/database.sql`) and returns that relative
/// path. The dump is streamed to the file, never held in memory or returned.
/// A MySQL/MariaDB site is dumped by the database container's own client
/// (the PHP container usually has none), with the connection from `drush
/// sql:conf`; any other driver uses `drush sql:dump`.
pub(crate) fn backup_database(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<String, Error> {
    let connection = read_db_connection(ctx, req, cancel)?;
    let dir = format!("drupal-updates/{}", req.request_id);
    let dir_path = SiteRelativePath::parse(&dir).unwrap();
    ctx.backup_root
        .create_dir_all(&dir_path)
        .map_err(Error::BackupUnavailable)?;
    let relative = format!("{dir}/database.sql");
    let file = ctx
        .backup_root
        .create_new_file(&SiteRelativePath::parse(&relative).unwrap())
        .map_err(Error::BackupUnavailable)?;
    let request = match &connection {
        Some(db) => ProcessRequest::new(ctx.docker_program)
            .env("MYSQL_PWD", &db.password)
            .args([
                "exec".to_owned(),
                "-i".into(),
                "-e".into(),
                "MYSQL_PWD".into(),
                db.host.clone(),
                "mariadb-dump".into(),
                format!("-u{}", db.user),
                "--single-transaction".into(),
                "--routines".into(),
                "--triggers".into(),
                db.database.clone(),
            ]),
        None => {
            let mut args: Vec<String> = vec![
                "exec".into(),
                "-i".into(),
                "--user".into(),
                format!("{}:{}", req.uid, req.gid),
                "-w".into(),
                req.project_root.display().to_string(),
                req.container.as_str().to_owned(),
                "sh".into(),
                "-c".into(),
                "if [ -x ./vendor/bin/drush ]; then exec ./vendor/bin/drush \"$@\"; else exec drush \"$@\"; fi"
                    .into(),
                "drush".into(),
                format!("--root={}", req.document_root.display()),
                "--no-interaction".into(),
            ];
            if let Some(host) = &req.site_host {
                args.push(format!("--uri={host}"));
            }
            args.push("sql:dump".into());
            ProcessRequest::new(ctx.docker_program).args(args)
        }
    };
    let output = process::run_with_stdout_file(
        &request,
        file,
        &ProcessLimits {
            timeout: UPDATE_TIMEOUT,
            max_stdout_bytes: 0,
            max_stderr_bytes: MAX_OUTPUT,
        },
        cancel,
    )
    .map_err(Error::Run)?;
    if !exited_ok(&output) {
        // A partial dump is not a backup: do not leave it looking like one.
        let _ = ctx
            .backup_root
            .remove_file(&SiteRelativePath::parse(&relative).unwrap());
        return Err(Error::BackupFailed(SubprocessDiagnostics::from_output(
            ctx.docker_program,
            &output,
        )));
    }
    Ok(relative)
}

/// `updatedb:status` first; nothing is run when nothing is pending. When
/// updates are pending: read the maintenance mode, dump the database, turn
/// maintenance on, run `updatedb`, and put the PREVIOUS mode back whatever
/// happened (also on error and after a cancel). Afterwards the status is read
/// again and must be empty.
fn update_db(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Outcome, Error> {
    let pending = update_status(ctx, req, cancel)?;
    if pending == 0 {
        return Ok(Outcome {
            changed: Some(false),
            updates_pending: Some(0),
            updates_remaining: Some(0),
            ..Outcome::default()
        });
    }
    let previous = read_maintenance(ctx, req, cancel).map_err(|_| Error::MaintenanceUnreadable)?;
    let backup_file = backup_database(ctx, req, cancel)?;

    // From here on maintenance may have been touched: always run the restore.
    let ran = (|| {
        if !previous {
            set_maintenance(ctx, req, true, cancel)?;
        }
        drush(ctx, req, &["updatedb"], UPDATE_TIMEOUT, cancel)?;
        let remaining = update_status(ctx, req, cancel)?;
        if remaining > 0 {
            return Err(Error::UpdatesRemain(remaining));
        }
        Ok(())
    })();
    // A cancelled request must still leave the site as it found it.
    let restore_cancel = CancellationToken::default();
    let restored = if previous {
        Ok(())
    } else {
        set_maintenance(ctx, req, false, &restore_cancel)
    };
    if restored.is_err() {
        return Err(Error::MaintenanceNotRestored);
    }
    ran?;
    Ok(Outcome {
        changed: Some(true),
        updates_pending: Some(pending),
        updates_remaining: Some(0),
        previous_maintenance_mode: Some(previous),
        backup_file: Some(backup_file),
        ..Outcome::default()
    })
}

fn run_action(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Outcome, Error> {
    match req.action {
        Action::InstallDrush => install_drush(ctx, req, cancel).map(|changed| Outcome {
            changed: Some(changed),
            ..Outcome::default()
        }),
        Action::UpdateDb => update_db(ctx, req, cancel),
        Action::AutomatedCron { interval } => automated_cron(ctx, req, interval, cancel),
        _ => run_drush_action(ctx, req, cancel).map(|maintenance_mode| Outcome {
            maintenance_mode,
            ..Outcome::default()
        }),
    }
}

fn run_drush_action(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Option<bool>, Error> {
    match req.action {
        Action::InstallDrush | Action::UpdateDb | Action::AutomatedCron { .. } => {
            unreachable!("handled by run_action")
        }
        Action::CacheRebuild => {
            drush(ctx, req, &["cache:rebuild"], RUN_TIMEOUT, cancel)?;
            Ok(None)
        }
        Action::CronRun => {
            drush(ctx, req, &["core:cron"], RUN_TIMEOUT, cancel)?;
            Ok(None)
        }
        Action::Maintenance { enabled } => {
            let value = if enabled { "1" } else { "0" };
            drush(
                ctx,
                req,
                &[
                    "state:set",
                    "system.maintenance_mode",
                    value,
                    "--input-format=integer",
                ],
                READ_TIMEOUT,
                cancel,
            )?;
            // Drupal only honours the new mode for cached pages after a
            // rebuild.
            drush(ctx, req, &["cache:rebuild"], RUN_TIMEOUT, cancel)?;
            let read_back = maintenance_flag(&drush(
                ctx,
                req,
                &["state:get", "system.maintenance_mode"],
                READ_TIMEOUT,
                cancel,
            )?)
            .ok_or(Error::StateMismatch)?;
            if read_back != enabled {
                return Err(Error::StateMismatch);
            }
            Ok(Some(read_back))
        }
    }
}

/// The identity of the requested site, from the static `sites.php` map; the
/// directory must be the one the host maps to.
fn resolve_site(req: &Request) -> Result<Option<DrupalSiteIdentity>, Error> {
    let (Some(host), Some(directory)) = (&req.site_host, &req.site_directory) else {
        return Ok(None);
    };
    let site = |e: drupal_site::Error| Error::Site(SiteError::from(e));
    let map = drupal_site::read_sites_map(&req.document_root).map_err(site)?;
    let identity = DrupalSiteIdentity::resolve(&req.document_root, &map, host).map_err(site)?;
    if identity.directory() != directory {
        return Err(Error::Site(SiteError::DirectoryMismatch));
    }
    Ok(Some(identity))
}

/// Drush, run with `--uri=<host>`, must select that same `sites/<directory>`
/// with a connected database before anything is changed.
fn verify_site(
    ctx: &Context<'_>,
    req: &Request,
    identity: &DrupalSiteIdentity,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let status = drush(
        ctx,
        req,
        &["status", "--fields=site,db-name,db-status", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )?;
    let conf = drush(
        ctx,
        req,
        &["sql:conf", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )?;
    drupal_watchdog::verify_drush(identity, &status, &conf)
        .map(|_| ())
        .map_err(Error::Site)
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<ActionResult, Error> {
    let hash = resource_lock::canonical_hash(&req.project_root);
    let scope_path = SiteRelativePath::parse(format!("drupal-action/{hash}")).unwrap();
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
    // The named site is read from `sites.php` as text before any lock.
    let identity = resolve_site(req)?;
    // Project lock, then (once a request names a site) the site lock.
    let _resource_lock =
        drupal_site::acquire_locks(ctx.engine_state, &req.project_root, None, req.request_id)
            .map_err(|_| Error::ResourceBusy)?;
    let _site_lock = match &identity {
        Some(identity) => Some(
            resource_lock::acquire(
                ctx.engine_state,
                &req.document_root.join(identity.relative_path()),
                req.request_id,
            )
            .map_err(|_| Error::ResourceBusy)?,
        ),
        None => None,
    };

    let operation = req.action.operation();
    let admitted = match preflight::run(
        &scope,
        req.request_id,
        req.idempotency_key.as_ref(),
        operation,
    )
    .map_err(Error::Preflight)?
    {
        preflight::Outcome::Replay(id) => return replay(&scope, id, operation),
        preflight::Outcome::Proceed(value) => value,
    };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path =
        SiteRelativePath::parse(format!("transactions/{}.json", req.request_id)).unwrap();
    let audit_path = SiteRelativePath::parse("audit/events.jsonl").unwrap();

    if cancel.is_cancelled() {
        return Err(fail(
            &scope,
            &state_path,
            &audit_path,
            state,
            Error::Cancelled,
        ));
    }

    let verified = match &identity {
        Some(identity) => verify_site(ctx, req, identity, cancel),
        None => Ok(()),
    };
    let outcome = match verified.and_then(|()| run_action(ctx, req, cancel)) {
        Ok(value) => value,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };
    let result = ActionResult {
        action: req.action.name().into(),
        maintenance_mode: outcome.maintenance_mode,
        changed: outcome.changed,
        previous_interval: outcome.previous_interval,
        interval: outcome.interval,
        updates_pending: outcome.updates_pending,
        updates_remaining: outcome.updates_remaining,
        previous_maintenance_mode: outcome.previous_maintenance_mode,
        backup_file: outcome.backup_file,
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

fn replay(scope: &ManagedRoot, id: RequestId, operation: &str) -> Result<ActionResult, Error> {
    let path = SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap();
    let loaded = state::load(scope, &path)
        .map_err(|error| Error::Io(std::io::Error::other(format!("{error:?}"))))?;
    if loaded.operation != operation {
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
mod tests;
