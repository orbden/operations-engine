//! Recovery-first Drupal updates: `drupal.updateCore`, `drupal.updatePackages`
//! and `drupal.restoreUpdate`, each one lock/idempotency/transaction/audit
//! backed request on a single-site Composer project.
//!
//! Flow: preflight (no change) -> recovery bundle (files, database dump,
//! manifest under `drupal-updates/<request id>/` in the backup root) ->
//! maintenance on -> `composer update` (allowlisted package names only) ->
//! `drush updatedb` -> `drush cache:rebuild` -> health probe -> maintenance
//! back to its previous mode. A failing step after the bundle is rolled back
//! by the engine itself: files are replaced from the bundle, the database is
//! dropped and re-imported, then the probe runs again. Only a probe that
//! passes after the rollback reports `rolledBack`; anything else is a
//! `recovery required` failure, never a success. `restoreUpdate` runs the
//! same rollback from a kept bundle on explicit request.
//!
//! Nothing here takes a command: the caller supplies validated paths, UID/GID
//! and, for packages, `vendor/name` identifiers that must already be locked
//! in the project. Non-MySQL databases are refused before anything is changed.
//!
//! A multisite project is refused unless the request names one site with
//! `site` (`{host, directory}`). The host must be mapped to that directory by
//! a static `sites.php` and Drush, run with `--uri=<host>`, must select that
//! same `sites/<directory>` with a connected database; the site's database
//! must not be shared through a table prefix (the rollback empties the whole
//! database). Composer and core code are shared by every site, so the update
//! changes all of them: the result says so (`site.affectsAllSites`). The
//! recovery bundle holds the whole project's files and the named site's
//! database only (`site.recoveryScope`); other sites' databases are not saved
//! and not restored. A bundle remembers its site, and `restoreUpdate` must
//! name the same one.

use crate::clock::unix_now_secs;
use crate::{
    db_restore::{ContainerName, RestoreRequestError},
    drupal_action::{
        self, COMPOSER_HOME, CONTAINER_COMPOSER, INSTALL_TIMEOUT, MAX_OUTPUT, READ_TIMEOUT,
        RUN_TIMEOUT, UPDATE_TIMEOUT, container_exec, drush, exited_ok,
    },
    drupal_site::{self, DrupalSiteIdentity},
    drupal_watchdog::{self, SiteError},
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{self, CancellationToken, ProcessLimits, ProcessRequest, SubprocessDiagnostics},
    site::SiteRelativePath,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        resource_lock,
        state::{self, TransactionStatus},
    },
    wordpress_migrate_export::sha256_file,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const CORE: &str = "drupal.updateCore";
pub const PACKAGES: &str = "drupal.updatePackages";
pub const RESTORE: &str = "drupal.restoreUpdate";

const MAX_PACKAGES: usize = 128;
/// Recovery bundles are kept this long.
const MAX_LOCK_BYTES: u64 = 64 * 1024 * 1024;
/// Core packages `updateCore` may name, when the project requires them.
const CORE_PACKAGES: [&str; 6] = [
    "drupal/core",
    "drupal/core-recommended",
    "drupal/core-composer-scaffold",
    "drupal/core-project-message",
    "drupal/core-vendor-hardening",
    "drupal/core-dev",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Core,
    Packages,
    Restore,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    container: String,
    project_root: String,
    document_root: String,
    uid: u32,
    gid: u32,
    /// `updatePackages` only.
    packages: Option<Vec<String>>,
    /// `restoreUpdate` only: the request id of the update to undo.
    recovery_id: Option<String>,
    /// The one site of a multisite project this request is about.
    site: Option<SitePlan>,
    /// `project`: every site of a multisite project, together.
    scope: Option<String>,
    /// With `scope`: only list the sites that would be updated.
    plan_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SitePlan {
    host: String,
    directory: String,
}

/// The requested site: both parts are validated (`drupal_site::check_*`) at
/// parse time and checked against `sites.php` and Drush before any change.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SiteSelector {
    host: String,
    directory: String,
}

pub struct Request {
    kind: Kind,
    packages: Vec<String>,
    recovery_id: Option<RequestId>,
    site: Option<SiteSelector>,
    /// Update every site of a multisite project together.
    project: bool,
    /// List the sites of the project, change nothing.
    plan_only: bool,
    /// The shared Drush/Composer request shape of `drupal_action`.
    base: drupal_action::Request,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidJson,
    InvalidPackage,
    InvalidRecoveryId,
    InvalidShape,
    InvalidSite,
    InvalidScope,
    Base(drupal_action::RequestError),
}

fn package_name(value: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    };
    value.len() <= 200
        && value
            .split_once('/')
            .is_some_and(|(vendor, name)| part(vendor) && part(name))
}

impl Request {
    /// `kind` is `update-core`, `update-packages` or `restore-update`.
    pub fn parse(
        kind: &str,
        json: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| RequestError::InvalidJson)?;
        let (kind, packages, recovery_id) = match (kind, plan.packages, plan.recovery_id) {
            ("update-core", None, None) => (Kind::Core, Vec::new(), None),
            ("update-packages", Some(packages), None) => {
                if packages.is_empty()
                    || packages.len() > MAX_PACKAGES
                    || packages.iter().any(|name| !package_name(name))
                {
                    return Err(RequestError::InvalidPackage);
                }
                // Core goes through `updateCore`, so the two stay separate
                // operations with their own checks.
                if packages.iter().any(|name| name.starts_with("drupal/core")) {
                    return Err(RequestError::InvalidPackage);
                }
                let mut sorted = packages;
                sorted.sort();
                sorted.dedup();
                (Kind::Packages, sorted, None)
            }
            ("restore-update", None, Some(id)) => (
                Kind::Restore,
                Vec::new(),
                Some(RequestId::parse(&id).map_err(|_| RequestError::InvalidRecoveryId)?),
            ),
            _ => return Err(RequestError::InvalidShape),
        };
        let project = match plan.scope.as_deref() {
            None => false,
            Some("project") => true,
            Some(_) => return Err(RequestError::InvalidScope),
        };
        let plan_only = plan.plan_only.unwrap_or(false);
        let scoped_wrongly =
            (project || plan_only) && (kind == Kind::Restore || plan.site.is_some());
        if scoped_wrongly || (plan_only && !project) {
            return Err(RequestError::InvalidScope);
        }
        let base_json = serde_json::json!({
            "container": plan.container,
            "projectRoot": plan.project_root,
            "documentRoot": plan.document_root,
            "uid": plan.uid,
            "gid": plan.gid,
        })
        .to_string();
        let site = match plan.site {
            None => None,
            Some(site) => {
                drupal_site::check_host(&site.host).map_err(|_| RequestError::InvalidSite)?;
                drupal_site::check_directory(&site.directory)
                    .map_err(|_| RequestError::InvalidSite)?;
                Some(SiteSelector {
                    host: site.host,
                    directory: site.directory,
                })
            }
        };
        let base = drupal_action::Request::parse("cache-rebuild", &base_json, request_id, key)
            .map_err(RequestError::Base)?
            .for_site(site.as_ref().map(|site| site.host.clone()));
        let _: ContainerName =
            ContainerName::parse(&plan.container).map_err(|_: RestoreRequestError| {
                RequestError::Base(drupal_action::RequestError::InvalidContainer)
            })?;
        Ok(Self {
            kind,
            packages,
            recovery_id,
            site,
            project,
            plan_only,
            base,
            request_id: RequestId::parse(request_id)
                .map_err(|_| RequestError::Base(drupal_action::RequestError::InvalidRequestId))?,
            idempotency_key: key.map(IdempotencyKey::parse).transpose().map_err(|_| {
                RequestError::Base(drupal_action::RequestError::InvalidIdempotencyKey)
            })?,
        })
    }

    pub fn root(&self) -> &Path {
        self.base.root()
    }

    pub const fn operation(&self) -> &'static str {
        match self.kind {
            Kind::Core => CORE,
            Kind::Packages => PACKAGES,
            Kind::Restore => RESTORE,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResult {
    /// `updated`, `rolledBack`, `planned` (a plan only) or (restore) `restored`.
    pub outcome: String,
    /// Request id of the update whose bundle holds the recovery data.
    pub recovery_id: String,
    /// Why the update was rolled back (engine-written, no tool output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub versions_before: BTreeMap<String, String>,
    #[serde(default)]
    pub versions_after: BTreeMap<String, String>,
    /// The site of a multisite project this request was about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<UpdateSite>,
    /// A project-wide update: every site that was (or, for `planned`, would
    /// be) updated together.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<project::ProjectSite>,
    pub completed_at_unix_secs: u64,
}

/// What a multisite update did and did not cover. No credential.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSite {
    pub host: String,
    pub directory: String,
    pub database: String,
    /// Always `true`: Composer and core code are shared by every site.
    pub affects_all_sites: bool,
    /// What the recovery bundle covers.
    pub recovery_scope: String,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub docker_program: &'a str,
    pub tar_program: &'a str,
    pub tools_dir: &'a Path,
    pub backup_root: &'a ManagedRoot,
    /// Host path of `backup_root`, for `tar` and checksums.
    pub backup_path: &'a Path,
}

impl<'a> Context<'a> {
    fn action(&self) -> drupal_action::Context<'a> {
        drupal_action::Context {
            engine_state: self.engine_state,
            docker_program: self.docker_program,
            tools_dir: self.tools_dir,
            backup_root: self.backup_root,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    ResourceBusy,
    Cancelled,
    Action(drupal_action::Error),
    Run(process::ProcessRunError),
    Multisite,
    /// `scope: project` on a project with one site.
    NotMultisite,
    /// A multisite update names one site: refused, the whole project is updated.
    UseProjectScope,
    /// A `sites/<dir>` with a `settings.php` that `sites.php` does not map.
    SiteNotMapped(String),
    TooManySites,
    /// The named site could not be confirmed (see [`SiteError`]).
    Site(SiteError),
    /// The site's tables share a database through a prefix (or the prefix is
    /// unknown), so a database-wide dump and restore would reach other sites.
    SiteDatabaseShared,
    /// A bundle belongs to another site than the request names.
    BundleSiteMismatch,
    NotAComposerProject,
    ComposerMissing,
    UnsupportedDatabase,
    NoCorePackages,
    PackageNotInstalled(String),
    LockUnreadable,
    /// The bundle could not be written; nothing was changed.
    BundleFailed,
    BundleMissing,
    BundleCorrupt,
    ComposerFailed(SubprocessDiagnostics, ComposerReason),
    /// Rolled back automatically did not work out: the site needs
    /// `restoreUpdate`, or hands.
    RecoveryRequired(String),
    PostCommit {
        result: UpdateResult,
    },
    Replayed {
        code: ErrorCode,
        message: String,
    },
}

impl Error {
    pub fn protocol(&self) -> (ErrorCode, String) {
        match self {
            Self::Preflight(preflight::Error::Lock(_)) | Self::ResourceBusy => (
                ErrorCode::Conflict,
                "another operation is already in progress for this site".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (ErrorCode::Cancelled, "cancelled".into()),
            Self::Action(error) => error.protocol(),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "could not run an update step".into(),
            ),
            Self::Multisite => (
                ErrorCode::InvalidInput,
                "this Drupal project is a multisite; its code is shared, so update the whole \
                 project (scope project); nothing was changed"
                    .into(),
            ),
            Self::UseProjectScope => (
                ErrorCode::InvalidInput,
                "the code of a multisite is shared by every site, so one site cannot be updated \
                 alone; update the whole project (scope project); nothing was changed"
                    .into(),
            ),
            Self::NotMultisite => (
                ErrorCode::InvalidInput,
                "this Drupal project has one site; update it without a scope; nothing was changed"
                    .into(),
            ),
            Self::SiteNotMapped(dir) => (
                ErrorCode::InvalidInput,
                format!(
                    "the site directory {} has a settings.php but no host in sites.php, so it \
                     cannot be confirmed; nothing was changed",
                    if drupal_site::check_directory(dir).is_ok() {
                        dir.as_str()
                    } else {
                        "(unusable name)"
                    }
                ),
            ),
            Self::TooManySites => (
                ErrorCode::InvalidInput,
                format!(
                    "this project has more than {} sites; nothing was changed",
                    project::MAX_SITES
                ),
            ),
            Self::Site(error) => (
                ErrorCode::InvalidInput,
                format!(
                    "{}; nothing was changed",
                    error.message().trim_end_matches("; nothing was read")
                ),
            ),
            Self::SiteDatabaseShared => (
                ErrorCode::InvalidInput,
                "the site's tables use a prefix (or none is reported), so its database may hold \
                 other sites and a backup of this site alone cannot be taken; nothing was changed"
                    .into(),
            ),
            Self::BundleSiteMismatch => (
                ErrorCode::InvalidInput,
                "the recovery bundle belongs to another site (or to none); name that site to \
                 restore it; nothing was changed"
                    .into(),
            ),
            Self::NotAComposerProject => (
                ErrorCode::InvalidInput,
                "the site has no composer.json and composer.lock; nothing was changed".into(),
            ),
            Self::ComposerMissing => (
                ErrorCode::DependencyUnavailable,
                "the managed Composer tool is not installed".into(),
            ),
            Self::UnsupportedDatabase => (
                ErrorCode::InvalidInput,
                "the site database is not a MySQL/MariaDB one reachable by container name, so a \
                 restorable backup cannot be taken; nothing was changed"
                    .into(),
            ),
            Self::NoCorePackages => (
                ErrorCode::InvalidInput,
                "composer.json requires no drupal/core package; nothing was changed".into(),
            ),
            Self::PackageNotInstalled(name) => (
                ErrorCode::InvalidInput,
                format!("{name} is not installed in composer.lock; nothing was changed"),
            ),
            Self::LockUnreadable => (
                ErrorCode::InvalidInput,
                "composer.lock could not be read; nothing was changed".into(),
            ),
            Self::BundleFailed => (
                ErrorCode::Internal,
                "the recovery bundle could not be written; nothing was changed".into(),
            ),
            Self::BundleMissing => (
                ErrorCode::NotFound,
                "no recovery bundle exists for this update (it may have expired)".into(),
            ),
            Self::BundleCorrupt => (
                ErrorCode::InvalidInput,
                "the recovery bundle does not match its manifest; nothing was changed".into(),
            ),
            Self::ComposerFailed(diagnostics, reason) => (
                drupal_action::subprocess_code(diagnostics),
                format!(
                    "Composer could not update the packages (reason: {}): {}",
                    reason.token(),
                    reason.sentence()
                ),
            ),
            Self::RecoveryRequired(why) => (
                ErrorCode::SubprocessFailed,
                format!(
                    "recovery required: {why}. The recovery bundle is kept; run restoreUpdate \
                     with the recovery id of this update"
                ),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit { .. } => {
                (ErrorCode::Internal, "internal Drupal update error".into())
            }
        }
    }
}

impl From<drupal_action::Error> for Error {
    fn from(error: drupal_action::Error) -> Self {
        match error {
            drupal_action::Error::Cancelled => Self::Cancelled,
            other => Self::Action(other),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    version: u32,
    operation: String,
    request_id: String,
    project_root: String,
    document_root: String,
    created_at_unix_secs: u64,
    previous_maintenance_mode: bool,
    versions_before: BTreeMap<String, String>,
    files_sha256: String,
    database_sha256: String,
    /// The site whose database `database.sql` holds (multisite only).
    #[serde(default)]
    site: Option<UpdateSite>,
    /// A project-wide update: one dump per site, `database-<n>.sql`. Then
    /// `database_sha256` is empty.
    #[serde(default)]
    databases: Vec<BundleDatabase>,
    /// The sites' public files left out of `files.tar.gz`, relative to the
    /// project root: exactly what a rollback leaves alone. A bundle without
    /// the list (older engine) leaves what is there now.
    #[serde(default)]
    excluded: Option<Vec<std::path::PathBuf>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleDatabase {
    site: project::ProjectSite,
    sha256: String,
}

fn rel(path: String) -> SiteRelativePath {
    SiteRelativePath::parse(path).unwrap()
}

/// `name -> version` for every package in `composer.lock`.
fn locked_versions(root: &Path) -> Result<BTreeMap<String, String>, Error> {
    let path = root.join("composer.lock");
    let meta = std::fs::metadata(&path).map_err(|_| Error::LockUnreadable)?;
    if !meta.is_file() || meta.len() > MAX_LOCK_BYTES {
        return Err(Error::LockUnreadable);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).map_err(|_| Error::LockUnreadable)?)
            .map_err(|_| Error::LockUnreadable)?;
    let mut out = BTreeMap::new();
    for section in ["packages", "packages-dev"] {
        for item in value
            .get(section)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            if let (Some(name), Some(version)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("version").and_then(|v| v.as_str()),
            ) {
                out.insert(name.to_owned(), version.trim_start_matches('v').to_owned());
            }
        }
    }
    Ok(out)
}

/// The core packages composer.json requires (the only ones `updateCore`
/// names).
fn required_core_packages(root: &Path) -> Result<Vec<String>, Error> {
    let bytes =
        std::fs::read(root.join("composer.json")).map_err(|_| Error::NotAComposerProject)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::NotAComposerProject)?;
    let mut out = Vec::new();
    for section in ["require", "require-dev"] {
        if let Some(map) = value.get(section).and_then(|v| v.as_object()) {
            for name in CORE_PACKAGES {
                if map.contains_key(name) {
                    out.push(name.to_owned());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err(Error::NoCorePackages);
    }
    Ok(out)
}

fn is_multisite(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    // More than one `sites/*/settings.php`, or a `sites.php` map, means
    // several sites share this code.
    let script = r#"n=0; for f in "$1"/sites/*/settings.php; do [ -f "$f" ] && n=$((n+1)); done; if [ "$n" -gt 1 ] || [ -f "$1/sites/sites.php" ]; then exit 3; fi"#;
    let output = container_exec(
        &ctx.action(),
        &req.base,
        &[],
        &["sh", "-c", script, "sh", &req.base.document_root_str()],
        READ_TIMEOUT,
        cancel,
    )?;
    Ok(!exited_ok(&output))
}

/// Confirms the named site against `sites.php` and Drush (`--uri=<host>`
/// selects it) before anything is changed, and that its database is its own.
/// `base` already carries the site's host.
fn verify_site(
    ctx: &Context<'_>,
    base: &drupal_action::Request,
    selector: &SiteSelector,
    cancel: &CancellationToken,
) -> Result<drupal_watchdog::VerifiedSite, Error> {
    let docroot = base.document_root_str();
    let map = drupal_site::read_sites_map(Path::new(&docroot))
        .map_err(|e| Error::Site(SiteError::from(e)))?;
    let identity = DrupalSiteIdentity::resolve(Path::new(&docroot), &map, &selector.host)
        .map_err(|e| Error::Site(SiteError::from(e)))?;
    if identity.directory() != selector.directory {
        return Err(Error::Site(SiteError::DirectoryMismatch));
    }
    verify_identity(ctx, base, &identity, cancel)
}

fn verify_identity(
    ctx: &Context<'_>,
    base: &drupal_action::Request,
    identity: &DrupalSiteIdentity,
    cancel: &CancellationToken,
) -> Result<drupal_watchdog::VerifiedSite, Error> {
    let action = ctx.action();
    let status = drupal_action::drush(
        &action,
        base,
        &["status", "--fields=site,db-name,db-status", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )?;
    let conf = drupal_action::drush(
        &action,
        base,
        &["sql:conf", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )?;
    let verified = drupal_watchdog::verify_drush(identity, &status, &conf).map_err(Error::Site)?;
    // The rollback empties the whole database: only a database without a
    // table prefix belongs to this site alone.
    if verified.table_prefix.as_deref() != Some("") {
        return Err(Error::SiteDatabaseShared);
    }
    Ok(verified)
}

/// `<docroot>/sites/<dir>/files` (relative to the project root) that exist,
/// also as a link. They are the visitors' and editors' content, not code: the
/// bundle does not hold them (`files_exclude`) and a rollback leaves them
/// (`empty_keeping`), both from this one list. A name with a character tar
/// would read as a pattern is not listed, so it is saved and restored like
/// code.
fn public_files(base: &drupal_action::Request) -> Result<Vec<std::path::PathBuf>, Error> {
    let docroot = base.document_root_str();
    let Ok(relative) = Path::new(&docroot).strip_prefix(base.root()) else {
        return Ok(Vec::new());
    };
    let plain = |part: &std::ffi::OsStr| {
        part.to_str()
            .is_some_and(|p| !p.contains(['*', '?', '[', ']', '\\']))
    };
    if !relative.iter().all(plain) {
        return Ok(Vec::new());
    }
    let entries = match std::fs::read_dir(Path::new(&docroot).join("sites")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::Io(error)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(Error::Io)?;
        if !plain(&entry.file_name()) {
            continue;
        }
        let path = relative.join("sites").join(entry.file_name()).join("files");
        match std::fs::symlink_metadata(base.root().join(&path)) {
            Ok(_) => found.push(path),
            // `sites/sites.php` is a file: nothing is under it.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }
    found.sort();
    Ok(found)
}

/// Empties `dir` (whose path from the project root is `here`) except the
/// paths in `keep` and what leads to them. Every step goes through a directory
/// handle that cannot leave the root, so a link swapped in meanwhile does not
/// send the removal elsewhere.
fn empty_keeping(
    dir: &cap_std::fs::Dir,
    here: &Path,
    keep: &[std::path::PathBuf],
) -> std::io::Result<()> {
    use cap_std::fs::PermissionsExt;
    for entry in dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let path = here.join(&name);
        if keep.contains(&path) {
            continue;
        }
        if !entry.file_type()?.is_dir() {
            dir.remove_file(&name)?;
        } else if keep.iter().any(|kept| kept.starts_with(&path)) {
            let inner = dir.open_dir(&name)?;
            // `sites/default` is read-only after install.
            let mode = inner.dir_metadata()?.permissions().mode();
            inner.set_permissions(
                ".",
                cap_std::fs::Permissions::from_std(std::os::unix::fs::PermissionsExt::from_mode(
                    mode | 0o200,
                )),
            )?;
            empty_keeping(&inner, &path, keep)?;
        } else {
            dir.remove_dir_all(&name)?;
        }
    }
    Ok(())
}

fn tar_bundle(
    ctx: &Context<'_>,
    req: &Request,
    dir: &str,
    excluded: &[std::path::PathBuf],
    cancel: &CancellationToken,
) -> Result<(), Error> {
    // Literal names: `public_files` lists none with a wildcard character.
    let exclude: Vec<String> = excluded
        .iter()
        .map(|path| format!("./{}", path.display()))
        .collect();
    update_bundle::tar_bundle(
        ctx.backup_root,
        ctx.tar_program,
        req.root(),
        dir,
        &exclude,
        cancel,
    )
    .map_err(|error| match error {
        update_bundle::TarError::Run(error) => Error::Run(error),
        _ => Error::BundleFailed,
    })
}

fn bundle(
    ctx: &Context<'_>,
    req: &Request,
    previous_maintenance: bool,
    versions_before: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let dir = format!("drupal-updates/{}", req.request_id);
    ctx.backup_root
        .create_dir_all(&rel(dir.clone()))
        .map_err(|_| Error::BundleFailed)?;
    let excluded = public_files(&req.base)?;
    tar_bundle(ctx, req, &dir, &excluded, cancel)?;
    // `database.sql` is written by the shared dump helper into the same dir.
    drupal_action::backup_database(&ctx.action(), &req.base, cancel)?;
    let bundle_dir = ctx.backup_path.join(&dir);
    let (_, files_sha256) = sha256_file(&bundle_dir.join("files.tar.gz")).map_err(Error::Io)?;
    let (_, database_sha256) = sha256_file(&bundle_dir.join("database.sql")).map_err(Error::Io)?;
    let manifest = Manifest {
        version: 1,
        operation: req.operation().into(),
        request_id: req.request_id.to_string(),
        project_root: req.root().display().to_string(),
        document_root: req.base.document_root_str(),
        created_at_unix_secs: unix_now_secs(),
        previous_maintenance_mode: previous_maintenance,
        versions_before: versions_before.clone(),
        files_sha256,
        database_sha256,
        site: None,
        databases: Vec::new(),
        excluded: Some(excluded),
    };
    ctx.backup_root
        .create_new(
            &rel(format!("{dir}/manifest.json")),
            &serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .map_err(|_| Error::BundleFailed)?;
    record(ctx, req.request_id, Step::Bundled);
    Ok(())
}

fn prune_bundles(ctx: &Context<'_>, keep: RequestId) {
    update_bundle::prune_bundles(ctx.backup_root, "drupal-updates", keep);
}

/// Drupal makes `sites/default` read-only after install, and the core
/// scaffold plugin writes there on every `composer update`. The directory is
/// made owner-writable for the run and put back afterwards. Returns what to
/// restore.
fn unlock_default_site(req: &Request) -> Option<(std::path::PathBuf, u32)> {
    use std::os::unix::fs::PermissionsExt;
    let path = Path::new(&req.base.document_root_str()).join("sites/default");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o200 != 0 {
        return None;
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode | 0o200)).ok()?;
    Some((path, mode))
}

fn relock_default_site(saved: Option<(std::path::PathBuf, u32)>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some((path, mode)) = saved {
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
    }
}

fn composer_update(
    ctx: &Context<'_>,
    req: &Request,
    names: &[String],
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let home = format!("COMPOSER_HOME={COMPOSER_HOME}");
    let cache = format!("COMPOSER_CACHE_DIR={COMPOSER_HOME}/cache");
    let mut args: Vec<&str> = vec!["php", CONTAINER_COMPOSER, "update"];
    args.extend(names.iter().map(String::as_str));
    args.extend([
        "--with-dependencies",
        "--no-interaction",
        "--no-ansi",
        "--no-progress",
    ]);
    let output = container_exec(
        &ctx.action(),
        &req.base,
        &[&home, &cache, "COMPOSER_NO_INTERACTION=1"],
        &args,
        INSTALL_TIMEOUT,
        cancel,
    )?;
    if !exited_ok(&output) {
        let diagnostics = SubprocessDiagnostics::from_output(ctx.docker_program, &output);
        let reason = ComposerReason::classify(&diagnostics, &output);
        return Err(Error::ComposerFailed(diagnostics, reason));
    }
    Ok(())
}

/// Bootstrap must be `Successful`, nothing may be left pending in
/// `updatedb:status`, and for a core update Drupal must report the version
/// `composer.lock` now holds.
fn probe(
    ctx: &Context<'_>,
    base: &drupal_action::Request,
    expect_core: Option<&str>,
    require_no_pending: bool,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let action = ctx.action();
    let bytes = drush(
        &action,
        base,
        &["status", "--format=json"],
        READ_TIMEOUT,
        cancel,
    )
    .map_err(|_| "drush status failed".to_owned())?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "drush status was unreadable".to_owned())?;
    if value.get("bootstrap").and_then(|v| v.as_str()) != Some("Successful") {
        return Err("Drupal did not bootstrap".into());
    }
    if let Some(expected) = expect_core {
        let reported = value
            .get("drupal-version")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if reported != expected {
            return Err(format!(
                "Drupal reports {reported}, composer.lock holds {expected}"
            ));
        }
    }
    // A site restored to its earlier state may legitimately have updates
    // pending; only a fresh update must leave none.
    if !require_no_pending {
        return Ok(());
    }
    match drupal_action::update_status(&action, base, cancel) {
        Ok(0) => Ok(()),
        Ok(count) => Err(format!("{count} database update(s) are still pending")),
        Err(_) => Err("pending database updates could not be read".into()),
    }
}

fn apply(
    ctx: &Context<'_>,
    req: &Request,
    names: &[String],
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, String>, String> {
    let action = ctx.action();
    let step = |label: &str, result: Result<(), Error>| {
        result.map_err(|error| format!("{label}: {}", error.protocol().1))
    };
    step("composer update", composer_update(ctx, req, names, cancel))?;
    record(ctx, req.request_id, Step::ComposerDone);
    step(
        "database updates",
        drush(&action, &req.base, &["updatedb"], UPDATE_TIMEOUT, cancel)
            .map(|_| ())
            .map_err(Error::from),
    )?;
    record(ctx, req.request_id, Step::DatabaseUpdated);
    step(
        "cache rebuild",
        drush(&action, &req.base, &["cache:rebuild"], RUN_TIMEOUT, cancel)
            .map(|_| ())
            .map_err(Error::from),
    )?;
    let after = locked_versions(req.root()).map_err(|_| "composer.lock unreadable".to_owned())?;
    let core = (req.kind == Kind::Core)
        .then(|| after.get("drupal/core").cloned())
        .flatten();
    probe(ctx, &req.base, core.as_deref(), true, cancel)?;
    record(ctx, req.request_id, Step::Probed);
    Ok(after)
}

/// Replaces the project's files and database with the bundle's. The bundle
/// is verified (checksums, readable archive) before anything is removed.
fn rollback(
    ctx: &Context<'_>,
    base: &drupal_action::Request,
    id: RequestId,
) -> Result<Manifest, Error> {
    let cancel = CancellationToken::default();
    let dir = format!("drupal-updates/{id}");
    let manifest: Manifest = serde_json::from_str(
        &ctx.backup_root
            .read_to_string(&rel(format!("{dir}/manifest.json")))
            .map_err(|_| Error::BundleMissing)?,
    )
    .map_err(|_| Error::BundleCorrupt)?;
    if manifest.project_root != base.root().display().to_string()
        || manifest.document_root != base.document_root_str()
    {
        return Err(Error::BundleCorrupt);
    }
    // A bundle holds one site's database: only that site may restore it.
    if manifest.site.as_ref().map(|site| site.host.as_str()) != base.site_host() {
        return Err(Error::BundleSiteMismatch);
    }
    let bundle_dir = ctx.backup_path.join(&dir);
    let files = bundle_dir.join("files.tar.gz");
    // `(host, dump file, checksum)` of every database the bundle holds: one
    // for a single site, one per site for a whole project.
    let dumps: Vec<(Option<String>, String, String)> = if manifest.databases.is_empty() {
        vec![(
            base.site_host().map(str::to_owned),
            "database.sql".into(),
            manifest.database_sha256.clone(),
        )]
    } else {
        manifest
            .databases
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                (
                    entry.site.host.clone(),
                    format!("database-{index}.sql"),
                    entry.sha256.clone(),
                )
            })
            .collect()
    };
    let mut checked = vec![(files.clone(), manifest.files_sha256.clone())];
    checked.extend(
        dumps
            .iter()
            .map(|(_, name, sha)| (bundle_dir.join(name), sha.clone())),
    );
    for (path, expected) in checked {
        match sha256_file(&path) {
            Ok((_, sum)) if sum == expected => {}
            _ => return Err(Error::BundleCorrupt),
        }
    }
    let limits = ProcessLimits {
        timeout: UPDATE_TIMEOUT,
        max_stdout_bytes: 0,
        max_stderr_bytes: MAX_OUTPUT,
    };
    let sink = || std::fs::File::create("/dev/null").map_err(Error::Io);
    let listing = process::run_with_stdout_file(
        &ProcessRequest::new(ctx.tar_program)
            .args(["-tzf".to_owned(), files.display().to_string()]),
        sink()?,
        &limits,
        &cancel,
    )
    .map_err(Error::Run)?;
    if !exited_ok(&listing) {
        return Err(Error::BundleCorrupt);
    }

    record(ctx, id, Step::RollbackStarted);
    // Files: empty the project root (links are removed, never followed) but
    // for the sites' public files, then extract.
    let root = cap_std::fs::Dir::open_ambient_dir(base.root(), cap_std::ambient_authority())
        .map_err(Error::Io)?;
    let keep = match &manifest.excluded {
        Some(list) => list.clone(),
        None => public_files(base)?,
    };
    empty_keeping(&root, Path::new(""), &keep).map_err(Error::Io)?;
    let archive = ctx
        .backup_root
        .open_regular_read(&rel(format!("{dir}/files.tar.gz")))
        .map_err(Error::Io)?;
    let extracted = process::run_with_stdin_handle(
        &ProcessRequest::new(ctx.tar_program).args([
            "-C".to_owned(),
            base.root().display().to_string(),
            "-xzpf".into(),
            "-".into(),
            "--numeric-owner".into(),
        ]),
        archive,
        &limits,
        &cancel,
    )
    .map_err(Error::Run)?;
    if !exited_ok(&extracted) {
        return Err(Error::RecoveryRequired(
            "the files could not be extracted".into(),
        ));
    }

    record(ctx, id, Step::FilesRestored);
    // Databases: Drush (restored with the files) names each connection.
    let action = ctx.action();
    for (host, name, _) in &dumps {
        let site_base = base.for_site(host.clone());
        let connection = drupal_action::read_db_connection(&action, &site_base, &cancel)?
            .ok_or(Error::UnsupportedDatabase)?;
        update_db::empty_database(ctx.docker_program, &connection, &limits, &cancel).map_err(
            |error| match error {
                update_db::DbError::Run(error) => Error::Run(error),
                update_db::DbError::Failed(why) => Error::RecoveryRequired(why.into()),
            },
        )?;
        let dump = ctx
            .backup_root
            .open_regular_read(&rel(format!("{dir}/{name}")))
            .map_err(Error::Io)?;
        let imported = process::run_with_stdin_handle(
            &update_db::db_client(ctx.docker_program, &connection),
            dump,
            &limits,
            &cancel,
        )
        .map_err(Error::Run)?;
        if !exited_ok(&imported) {
            return Err(Error::RecoveryRequired("the database import failed".into()));
        }
    }
    record(ctx, id, Step::DatabaseRestored);
    let before = manifest.versions_before.get("drupal/core").cloned();
    for (host, _, _) in &dumps {
        let site_base = base.for_site(host.clone());
        drush(
            &action,
            &site_base,
            &["cache:rebuild"],
            RUN_TIMEOUT,
            &cancel,
        )?;
        probe(ctx, &site_base, before.as_deref(), false, &cancel)
            .map_err(|why| Error::RecoveryRequired(format!("after restoring: {why}")))?;
    }
    record(ctx, id, Step::RolledBack);
    Ok(manifest)
}

/// The Composer tool, the lock and the packages the request will update.
fn prepare(
    ctx: &Context<'_>,
    req: &Request,
) -> Result<(BTreeMap<String, String>, Vec<String>), Error> {
    if !ctx
        .tools_dir
        .join("composer/current/composer.phar")
        .is_file()
    {
        return Err(Error::ComposerMissing);
    }
    let before = locked_versions(req.root())?;
    let names = match req.kind {
        Kind::Core => required_core_packages(req.root())?,
        _ => {
            for name in &req.packages {
                if !before.contains_key(name) {
                    return Err(Error::PackageNotInstalled(name.clone()));
                }
            }
            req.packages.clone()
        }
    };
    Ok((before, names))
}

fn watched_versions(
    before: &BTreeMap<String, String>,
    names: &[String],
) -> BTreeMap<String, String> {
    before
        .iter()
        .filter(|(name, _)| names.contains(name) || name.starts_with("drupal/core"))
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect()
}

fn run(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<UpdateResult, Error> {
    let action = ctx.action();
    if req.kind == Kind::Restore {
        let id = req.recovery_id.unwrap();
        let manifest = rollback(ctx, &req.base, id)?;
        return Ok(UpdateResult {
            outcome: "restored".into(),
            recovery_id: id.to_string(),
            reason: None,
            versions_before: manifest.versions_before.clone(),
            versions_after: manifest.versions_before,
            site: manifest.site,
            sites: manifest.databases.into_iter().map(|d| d.site).collect(),
            completed_at_unix_secs: unix_now_secs(),
        });
    }

    // Preflight: nothing is changed until all of this holds.
    let (before, names) = prepare(ctx, req)?;
    if req.site.is_some() {
        return Err(Error::UseProjectScope);
    }
    let multisite = is_multisite(ctx, req, cancel)?;
    if multisite != req.project {
        return Err(if multisite {
            Error::Multisite
        } else {
            Error::NotMultisite
        });
    }
    if req.project {
        return project::run(ctx, req, &before, &names, cancel);
    }
    if drupal_action::read_db_connection(&action, &req.base, cancel)?.is_none() {
        return Err(Error::UnsupportedDatabase);
    }
    let previous = drupal_action::read_maintenance(&action, &req.base, cancel)?;
    let watched = watched_versions(&before, &names);

    prune_bundles(ctx, req.request_id);
    bundle(ctx, req, previous, &watched, cancel)?;

    // From here a failure is rolled back by the engine.
    let unlocked = unlock_default_site(req);
    let attempt = (|| {
        if !previous {
            drupal_action::set_maintenance(&action, &req.base, true, cancel)
                .map_err(|e| format!("maintenance: {}", Error::from(e).protocol().1))?;
        }
        record(ctx, req.request_id, Step::MaintenanceOn);
        apply(ctx, req, &names, cancel)
    })();
    relock_default_site(unlocked);
    let restore_cancel = CancellationToken::default();
    match attempt {
        Ok(after) => {
            if !previous {
                drupal_action::set_maintenance(&action, &req.base, false, &restore_cancel)
                    .map_err(|_| {
                        Error::RecoveryRequired(
                            "the update succeeded but maintenance mode could not be turned off"
                                .into(),
                        )
                    })?;
            }
            record(ctx, req.request_id, Step::Finished);
            let after = after
                .into_iter()
                .filter(|(name, _)| watched.contains_key(name))
                .collect();
            Ok(UpdateResult {
                outcome: "updated".into(),
                recovery_id: req.request_id.to_string(),
                reason: None,
                versions_before: watched,
                versions_after: after,
                site: None,
                sites: Vec::new(),
                completed_at_unix_secs: unix_now_secs(),
            })
        }
        Err(reason) => {
            rollback(ctx, &req.base, req.request_id).map_err(|error| {
                Error::RecoveryRequired(format!(
                    "the update failed ({reason}) and rolling back failed ({})",
                    error.protocol().1
                ))
            })?;
            Ok(UpdateResult {
                outcome: "rolledBack".into(),
                recovery_id: req.request_id.to_string(),
                reason: Some(reason),
                versions_before: watched.clone(),
                versions_after: watched,
                site: None,
                sites: Vec::new(),
                completed_at_unix_secs: unix_now_secs(),
            })
        }
    }
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<UpdateResult, Error> {
    let hash = resource_lock::canonical_hash(req.root());
    let scope_path = SiteRelativePath::parse(format!("drupal-update/{hash}")).unwrap();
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
    // Same lock the other Drupal actions take: no cron or cache action runs
    // against a half-updated project.
    let _resource_lock =
        drupal_site::acquire_locks(ctx.engine_state, req.root(), None, req.request_id)
            .map_err(|_| Error::ResourceBusy)?;

    // A plan reads and changes nothing, so it neither records a transaction
    // nor rolls an earlier update back.
    if req.plan_only {
        return project::plan(ctx, req, cancel);
    }
    let operation = req.operation();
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
    // An earlier update of this project that died half way is rolled back
    // first, so this request starts from a consistent site.
    if let Err(error) =
        reconcile::reconcile(ctx, &req.base, &scope, req.request_id, req.recovery_id)
    {
        return Err(fail(&scope, &state_path, &audit_path, state, error));
    }
    let result = match run(ctx, req, cancel) {
        Ok(value) => value,
        Err(Error::RecoveryRequired(why)) => {
            let id = req.recovery_id.unwrap_or(req.request_id);
            let error = Error::RecoveryRequired(format!("{why} (recovery id {id})"));
            return Err(fail(&scope, &state_path, &audit_path, state, error));
        }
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
    // `reconcile` leaves the bundle a restore asks for to the restore itself,
    // so the record of the run that died is closed once the restore worked.
    if req.recovery_id.is_some() {
        reconcile::close_interrupted(&scope, req.request_id, None);
    }
    drop(lock);
    Ok(result)
}

fn replay(scope: &ManagedRoot, id: RequestId, operation: &str) -> Result<UpdateResult, Error> {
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

pub(crate) mod composer_reason;
use composer_reason::ComposerReason;
mod project;
mod reconcile;
mod steps;
use crate::{update_bundle, update_db};
use steps::{Step, record};

#[cfg(all(test, unix))]
mod tests;
