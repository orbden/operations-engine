//! `node.cloneApp`: a Laravel Rust application becomes a second, independent
//! site on the same server. Two releases never share storage or a database, so
//! the copy gets its own of everything: the project directory, the running
//! release, `storage/`, the database content and its own container, network and
//! route, started with the variables of the request.
//!
//! Consistency: the source's application, worker and scheduler containers are
//! paused (`docker pause`) while the database is dumped and `storage/` is
//! copied, so both are of the same moment; requests wait meanwhile. They are
//! unpaused on every handled path, and by recovery after an interruption.
//! Nothing of the source is written.
//!
//! The target must be new: no route, no container, no release, no data, and no
//! files in its directory. That is what makes undoing safe: everything under
//! the target name was made by this operation. The target database and its
//! role are made by the caller and must be empty; the dump is loaded as that
//! role, so a statement that names another database is refused by the server.
//! A failed or interrupted clone leaves the database to the caller.
//!
//! Interrupted: `node-app/<domain>/clone-pending.json` names the paused
//! containers and the target; `node.recoverClones`, `site.reconcile` and the
//! next clone to the same domain unpause and remove what was made.

use super::*;
use crate::{
    db_restore::{ContainerName, DatabaseName, DbType},
    transaction::{lock, resource_lock},
};

pub const CLONE: &str = "node.cloneApp";
pub const RECOVER: &str = "node.recoverClones";

const PENDING: &str = "clone-pending.json";
const COPY_MAX_ENTRIES: usize = 1_000_000;
const COPY_MAX_DEPTH: usize = 64;
const DB_TIMEOUT: Duration = Duration::from_secs(1800);
/// Left free on the volume after the copy.
const FREE_MARGIN_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabasePlan {
    engine: String,
    container: String,
    root_password: String,
    source: String,
    target: String,
    user: String,
    password: String,
}

struct Database {
    engine: DbType,
    container: ContainerName,
    root_password: String,
    source: DatabaseName,
    target: DatabaseName,
    user: DatabaseName,
    password: String,
}

pub struct CloneRequest {
    source: Domain,
    source_root: PathBuf,
    database: Option<Database>,
    /// The deploy of the copy; its release is filled in from the source.
    deploy: DeployRequest,
}

impl std::fmt::Debug for CloneRequest {
    /// Never prints a secret value or a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloneRequest")
            .field("source", &self.source)
            .field("deploy", &self.deploy)
            .finish_non_exhaustive()
    }
}

fn secret_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.contains(['\0', '\n', '\r'])
}

fn database(plan: DatabasePlan) -> Result<Database, RequestError> {
    let name = |value: &str| DatabaseName::parse(value).map_err(|_| RequestError::InvalidJson);
    let db = Database {
        engine: DbType::parse(&plan.engine).map_err(|_| RequestError::InvalidJson)?,
        container: ContainerName::parse(&plan.container).map_err(|_| RequestError::InvalidJson)?,
        source: name(&plan.source)?,
        target: name(&plan.target)?,
        user: name(&plan.user)?,
        root_password: plan.root_password,
        password: plan.password,
    };
    let system = [
        "mysql",
        "sys",
        "information_schema",
        "performance_schema",
        "postgres",
        "template0",
        "template1",
        "root",
    ];
    let reserved = |value: &DatabaseName| {
        system
            .iter()
            .any(|n| value.as_str().eq_ignore_ascii_case(n))
    };
    if db.source == db.target
        || reserved(&db.source)
        || reserved(&db.target)
        || reserved(&db.user)
        || !secret_ok(&db.root_password)
        || !secret_ok(&db.password)
    {
        return Err(RequestError::InvalidJson);
    }
    Ok(db)
}

impl CloneRequest {
    /// The request is a `node.deployApp` plan of the new domain without
    /// `buildId`, `releaseId`, `adapter` and `migrate`, plus `sourceDomain`,
    /// `sourceRoot` and the optional `database`.
    pub fn parse(json: &str, request_id: &str, key: Option<&str>) -> Result<Self, RequestError> {
        let mut plan: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(json).map_err(|_| RequestError::InvalidJson)?;
        let text = |value: Option<serde_json::Value>| match value {
            Some(serde_json::Value::String(text)) => Some(text),
            _ => None,
        };
        let source = text(plan.remove("sourceDomain")).ok_or(RequestError::InvalidDomain)?;
        let source = Domain::parse(&source).map_err(|_| RequestError::InvalidDomain)?;
        let source_root =
            PathBuf::from(text(plan.remove("sourceRoot")).ok_or(RequestError::InvalidRoot)?);
        if TrustedRoot::parse(&source_root).is_err() {
            return Err(RequestError::InvalidRoot);
        }
        let database = match plan.remove("database") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(database(
                serde_json::from_value(value).map_err(|_| RequestError::InvalidJson)?,
            )?),
        };
        // The caller chooses neither what is released nor a migration.
        if ["buildId", "releaseId", "adapter", "migrate"]
            .iter()
            .any(|name| plan.contains_key(*name))
        {
            return Err(RequestError::InvalidJson);
        }
        plan.insert("adapter".into(), Adapter::LaravelRust.name().into());
        // A placeholder until the source's release is read.
        plan.insert("releaseId".into(), request_id.into());
        let deploy = DeployRequest::parse(
            &serde_json::Value::Object(plan).to_string(),
            request_id,
            key,
        )?;
        if source == deploy.domain {
            return Err(RequestError::InvalidDomain);
        }
        if source_root.starts_with(deploy.root()) || deploy.root().starts_with(&source_root) {
            return Err(RequestError::InvalidRoot);
        }
        Ok(Self {
            source,
            source_root,
            database,
            deploy,
        })
    }

    pub fn source_root(&self) -> &Path {
        &self.source_root
    }

    pub fn root(&self) -> &Path {
        self.deploy.root()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Marker {
    request_id: RequestId,
    domain: String,
    target_root: PathBuf,
    /// The directory existed (empty) before: it stays, its content goes.
    had_target_root: bool,
    /// Containers of the source this operation paused.
    paused: Vec<String>,
}

fn save_marker(scope: &Scope, marker: &Marker) -> Result<(), Error> {
    let bytes = serde_json::to_vec(marker).map_err(|e| Error::Io(io::Error::other(e)))?;
    scope
        .root
        .write_atomic_private(&rel(PENDING), &bytes)
        .map_err(Error::Io)
}

/// Unpauses on every way out of the copy.
struct Paused<'a, 'b> {
    ctx: &'a Context<'b>,
    names: Vec<String>,
}

impl Paused<'_, '_> {
    /// `false` when a container is still paused.
    fn resume(&mut self) -> bool {
        let ctx = self.ctx;
        self.names.retain(|name| !unpause(ctx, name));
        self.names.is_empty()
    }
}

impl Drop for Paused<'_, '_> {
    fn drop(&mut self) {
        self.resume();
    }
}

/// `true` when the container is not paused afterwards.
fn unpause(ctx: &Context<'_>, name: &str) -> bool {
    docker_quiet(ctx, &argv(&["unpause", name]))
        || matches!(inspect(ctx, name), Ok(None))
        || matches!(inspect(ctx, name), Ok(Some(facts)) if facts.status != "paused")
}

// ───────────────────────────── files ─────────────────────────────

/// What of a project is not taken: credentials, dependencies and build output.
fn skip_project(name: &str, beside_cargo_toml: bool) -> bool {
    name == "node_modules"
        || (name == "target" && beside_cargo_toml)
        || name == ".env"
        || (name.starts_with(".env.") && name != ".env.example")
}

fn skip_none(_: &str, _: bool) -> bool {
    false
}

/// A relative link that stays inside the tree that is copied. `depth` is how
/// many directories below the tree's root the link is.
fn link_stays_inside(target: &Path, depth: usize) -> bool {
    use std::path::Component;
    let mut level = depth as i64;
    for part in target.components() {
        match part {
            Component::Normal(_) => level += 1,
            Component::CurDir => {}
            Component::ParentDir => level -= 1,
            Component::RootDir | Component::Prefix(_) => return false,
        }
        if level < 0 {
            return false;
        }
    }
    true
}

struct Mirror {
    skip: fn(&str, bool) -> bool,
    owner: Option<(u32, u32)>,
    entries: usize,
    bytes: u64,
}

/// Copies a tree without following links, keeping modes. A link that leaves
/// the tree is refused: the copy would share files with its source. Without a
/// destination the tree is only measured (and refused for the same reasons).
fn mirror(
    from: &ManagedRoot,
    to: Option<&ManagedRoot>,
    work: &mut Mirror,
    depth: usize,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    use cap_std::fs::PermissionsExt;
    if depth > COPY_MAX_DEPTH {
        return Err(Error::Project("a directory is nested too deeply"));
    }
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let children = from
        .child_entries_bounded(COPY_MAX_ENTRIES.saturating_sub(work.entries))
        .map_err(|_| Error::Project("there are too many files to copy"))?;
    let cargo = from.symlink_metadata(&rel("Cargo.toml")).is_ok();
    for child in children {
        let name = child
            .name
            .to_str()
            .ok_or(Error::Project("a file name is not valid UTF-8"))?;
        if (work.skip)(name, cargo) {
            continue;
        }
        work.entries += 1;
        let path = SiteRelativePath::parse(name)
            .map_err(|_| Error::Project("a file name is not allowed"))?;
        let metadata = from.symlink_metadata(&path).map_err(Error::Io)?;
        let mode = metadata.permissions().mode() & 0o777;
        if metadata.is_symlink() {
            let target = from.read_link(&path).map_err(|_| {
                Error::Project("a symbolic link points outside the directory that holds it")
            })?;
            if !link_stays_inside(&target, depth) {
                return Err(Error::Project(
                    "a symbolic link points outside the directory that holds it",
                ));
            }
            if let Some(to) = to {
                to.symlink_relative(&path, &target).map_err(Error::Io)?;
            }
        } else if metadata.is_dir() {
            let below = from.open_child_dir_nofollow(&path).map_err(Error::Io)?;
            let into = match to {
                Some(to) => {
                    to.create_dir(&path).map_err(Error::Io)?;
                    to.set_mode(&path, mode | 0o700).map_err(Error::Io)?;
                    if let Some((uid, gid)) = work.owner {
                        to.chown(&path, uid, gid).map_err(Error::Io)?;
                    }
                    Some(to.open_child_dir_nofollow(&path).map_err(Error::Io)?)
                }
                None => None,
            };
            mirror(&below, into.as_ref(), work, depth + 1, cancel)?;
        } else if metadata.is_file() {
            work.bytes = work.bytes.saturating_add(metadata.len());
            if let Some(to) = to {
                let mut input = from.open_regular_read(&path).map_err(Error::Io)?;
                let mut output = to
                    .create_new_file_with_mode(&path, 0o600)
                    .map_err(Error::Io)?;
                io::copy(&mut input, &mut output).map_err(Error::Io)?;
                drop(output);
                to.set_mode(&path, mode).map_err(Error::Io)?;
                if let Some((uid, gid)) = work.owner {
                    to.chown(&path, uid, gid).map_err(Error::Io)?;
                }
            }
        }
        // Sockets and pipes belong to a running process, not to the data.
    }
    Ok(())
}

fn copy_files(
    from: &ManagedRoot,
    to: Option<&ManagedRoot>,
    skip: fn(&str, bool) -> bool,
    owner: Option<(u32, u32)>,
    cancel: &CancellationToken,
) -> Result<u64, Error> {
    let mut work = Mirror {
        skip,
        owner,
        entries: 0,
        bytes: 0,
    };
    mirror(from, to, &mut work, 0, cancel)?;
    Ok(work.bytes)
}

/// Bytes free to an unprivileged writer on the volume of `path`.
fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: a NUL-terminated path and a buffer statvfs fills on success.
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: initialised by the successful call above.
    let stats = unsafe { stats.assume_init() };
    #[allow(clippy::unnecessary_cast)] // the field types differ per platform
    Some((stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64))
}

// ───────────────────────────── database ─────────────────────────────

/// `docker exec` of a database client; the password only in the environment.
fn client(ctx: &Context<'_>, db: &Database, password: &str, words: &[&str]) -> ProcessRequest {
    let variable = match db.engine {
        DbType::Mariadb => "MYSQL_PWD",
        DbType::Postgres => "PGPASSWORD",
    };
    let mut args = argv(&["exec", "-i", "-e", variable, db.container.as_str()]);
    args.extend(argv(words));
    ProcessRequest::new(ctx.docker_program)
        .env(variable, password)
        .args(&args)
}

fn db_limits() -> ProcessLimits {
    ProcessLimits {
        timeout: DB_TIMEOUT,
        max_stdout_bytes: MAX_OUTPUT,
        max_stderr_bytes: MAX_OUTPUT,
    }
}

fn db_ok(
    ctx: &Context<'_>,
    step: &'static str,
    output: Result<ProcessOutput, process::ProcessRunError>,
) -> Result<ProcessOutput, Error> {
    let output = output.map_err(Error::Run)?;
    if exited_ok(&output) {
        Ok(output)
    } else {
        Err(Error::Docker {
            step,
            diagnostics: SubprocessDiagnostics::from_output(ctx.docker_program, &output),
        })
    }
}

/// The database the caller made for the copy has nothing in it yet.
fn check_empty(ctx: &Context<'_>, db: &Database, cancel: &CancellationToken) -> Result<(), Error> {
    let query = match db.engine {
        // The name is `[A-Za-z0-9_]` only.
        DbType::Mariadb => format!(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '{}'",
            db.target.as_str()
        ),
        DbType::Postgres => "SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%'".to_owned(),
    };
    let request = match db.engine {
        DbType::Mariadb => client(
            ctx,
            db,
            &db.root_password,
            &["mariadb", "-uroot", "-N", "-B", "-e", &query],
        ),
        DbType::Postgres => client(
            ctx,
            db,
            &db.root_password,
            &[
                "psql",
                "-X",
                "-U",
                "postgres",
                "-d",
                db.target.as_str(),
                "-tA",
                "-c",
                &query,
            ],
        ),
    };
    let output = db_ok(
        ctx,
        "checking the new database",
        process::run(&request, &db_limits(), cancel),
    )?;
    if output.stdout.text().trim() != "0" {
        return Err(Error::Conflict("the new database is not empty"));
    }
    Ok(())
}

fn dump(
    ctx: &Context<'_>,
    db: &Database,
    file: std::fs::File,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let request = match db.engine {
        DbType::Mariadb => client(
            ctx,
            db,
            &db.root_password,
            &[
                "mariadb-dump",
                "-uroot",
                "--single-transaction",
                "--routines",
                "--triggers",
                "--events",
                db.source.as_str(),
            ],
        ),
        DbType::Postgres => client(
            ctx,
            db,
            &db.root_password,
            &[
                "pg_dump",
                "-U",
                "postgres",
                "--no-owner",
                "--no-privileges",
                // A lock held by the paused application must not keep it
                // paused: give up instead.
                "--lock-wait-timeout=60000",
                db.source.as_str(),
            ],
        ),
    };
    db_ok(
        ctx,
        "the database dump",
        process::run_with_stdout_file(&request, file, &db_limits(), cancel),
    )
    .map(|_| ())
}

/// Loaded as the new database's own role, which has no right on any other.
fn load(
    ctx: &Context<'_>,
    db: &Database,
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let request = match db.engine {
        DbType::Mariadb => client(
            ctx,
            db,
            &db.password,
            &[
                "mariadb",
                "--protocol=tcp",
                "-h",
                "127.0.0.1",
                "-u",
                db.user.as_str(),
                db.target.as_str(),
            ],
        ),
        DbType::Postgres => client(
            ctx,
            db,
            &db.password,
            &[
                "psql",
                "-X",
                "-q",
                "-h",
                "127.0.0.1",
                "-U",
                db.user.as_str(),
                "-d",
                db.target.as_str(),
                "-v",
                "ON_ERROR_STOP=1",
                "--single-transaction",
            ],
        ),
    };
    db_ok(
        ctx,
        "loading the database as the new role (views, triggers or extensions that need another role cannot be copied)",
        process::run_with_stdin_file(&request, path, &db_limits(), cancel),
    )
    .map(|_| ())
}

// ───────────────────────────── clone ─────────────────────────────

/// Removes everything a clone made under the new domain. `false` when
/// something is left.
fn discard(ctx: &Context<'_>, roots: &[TrustedRoot], scope: &Scope, marker: &Marker) -> bool {
    let Ok(domain) = Domain::parse(&marker.domain) else {
        return false;
    };
    let mut clean = true;
    let route = route_for(&domain, Adapter::LaravelRust);
    match read_route(ctx, &route_path(&domain)) {
        Ok(Some(text)) if text == route => {
            clean &= remove_route(ctx, &domain, &route).is_ok();
        }
        Ok(_) => {}
        Err(_) => clean = false,
    }
    let container = node_ingress::container_name(&domain);
    let mut names = vec![container.clone(), format!("{container}-previous")];
    for role in [Role::Queue, Role::Schedule, Role::Migrate] {
        names.push(role_container(&domain, role));
    }
    for name in names {
        docker_quiet(ctx, &argv(&["rm", "-f", &name]));
        clean &= matches!(inspect(ctx, &name), Ok(None));
    }
    let network = node_ingress::network_name(&domain);
    docker_quiet(
        ctx,
        &argv(&[
            "network",
            "disconnect",
            "--force",
            &network,
            INGRESS_CONTAINER,
        ]),
    );
    docker_quiet(ctx, &argv(&["network", "rm", &network]));
    if let Ok(static_root) = ManagedRoot::open(ctx.static_root) {
        for suffix in ["", ".new", ".old"] {
            let path = rel(format!(
                "{}{suffix}",
                node_ingress::assets_dir_name(&domain)
            ));
            if static_root.symlink_metadata(&path).is_ok() {
                clean &= static_root.remove_dir_all(&path).is_ok();
            }
        }
    }
    for child in ["releases", "data", "clone"] {
        let path = rel(child);
        if scope.root.symlink_metadata(&path).is_ok() {
            clean &= scope.root.remove_dir_all(&path).is_ok();
        }
    }
    clean &= scope.root.create_dir_all(&rel("releases")).is_ok();
    clean &= scope.root.create_dir_all(&rel("data")).is_ok();
    clean &= remove_target_root(roots, marker).is_ok();
    clean
}

fn content_relative(content: &TrustedRoot, path: &Path) -> Result<SiteRelativePath, Error> {
    path.strip_prefix(content.as_path())
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| SiteRelativePath::parse(p).ok())
        .ok_or(Error::Project(
            "the site directory is not under a content root",
        ))
}

fn remove_target_root(roots: &[TrustedRoot], marker: &Marker) -> Result<(), Error> {
    let content = roots
        .iter()
        .find(|root| marker.target_root.starts_with(root.as_path()))
        .ok_or(Error::Project(
            "the site directory is not under a content root",
        ))?;
    let relative = content_relative(content, &marker.target_root)?;
    let root = ManagedRoot::open(content).map_err(Error::Io)?;
    if root.symlink_metadata(&relative).is_err() {
        return Ok(());
    }
    if !marker.had_target_root {
        return root.remove_dir_all(&relative).map_err(Error::Io);
    }
    let dir = root.open_managed_dir(&relative).map_err(Error::Io)?;
    for child in dir.child_entries().map_err(Error::Io)? {
        let name = child
            .name
            .to_str()
            .and_then(|n| SiteRelativePath::parse(n).ok())
            .ok_or(Error::Project("a file name is not allowed"))?;
        if child.is_dir {
            dir.remove_dir_all(&name).map_err(Error::Io)?;
        } else {
            dir.remove_file(&name).map_err(Error::Io)?;
        }
    }
    Ok(())
}

/// Undoes a clone that was interrupted: the caller holds the new domain's
/// lock. `Ok(false)`: there was none.
fn recover_marker(ctx: &Context<'_>, roots: &[TrustedRoot], scope: &Scope) -> Result<bool, Error> {
    let text = match scope.root.read_to_string(&rel(PENDING)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(Error::Io(error)),
    };
    let marker: Marker = serde_json::from_str(&text)
        .map_err(|_| Error::Conflict("the record of an interrupted clone cannot be read"))?;
    // The source first: it must not stay paused whatever else fails.
    let resumed = marker
        .paused
        .iter()
        .filter(|name| !unpause(ctx, name))
        .count()
        == 0;
    let state_path = rel(format!("transactions/{}.json", marker.request_id));
    let state = state::load(&scope.root, &state_path).ok();
    let committed = state
        .as_ref()
        .is_some_and(|s| s.status == TransactionStatus::Committed);
    if !committed {
        if !discard(ctx, roots, scope, &marker) {
            return Err(Error::Conflict(
                "an interrupted clone could not be removed completely",
            ));
        }
        if let Some(mut state) = state.filter(|s| s.status == TransactionStatus::InProgress) {
            let _ = state.mark_failed(ErrorCode::Internal, "interrupted and removed");
            let _ = state::save(&scope.root, &state_path, &state);
        }
    }
    if !resumed {
        return Err(Error::Conflict(
            "a container of the source of an interrupted clone is still paused",
        ));
    }
    scope.root.remove_file(&rel(PENDING)).map_err(Error::Io)?;
    Ok(true)
}

/// The domains with a record of a clone that did not finish.
pub fn pending(engine_state: &ManagedRoot) -> Vec<Domain> {
    let Ok(apps) = engine_state.open_managed_dir(&rel("node-app")) else {
        return Vec::new();
    };
    let Ok(names) = apps.dir_names() else {
        return Vec::new();
    };
    names
        .iter()
        .filter_map(|name| Domain::parse(name).ok())
        .filter(|domain| {
            apps.symlink_metadata(&rel(format!("{domain}/{PENDING}")))
                .is_ok()
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovered {
    RolledBack,
    /// A clone of this domain is running now.
    Busy,
}

/// `site.reconcile`'s part for one domain of [`pending`]; `roots` are the
/// configured content roots.
pub fn recover(
    ctx: &Context<'_>,
    roots: &[TrustedRoot],
    domain: &Domain,
    holder: RequestId,
) -> Result<Recovered, Error> {
    let scope = open_scope(ctx, domain)?;
    let Ok(_lock) = lock::acquire(&scope.root, &preflight::lock_path(), holder) else {
        return Ok(Recovered::Busy);
    };
    recover_marker(ctx, roots, &scope)?;
    Ok(Recovered::RolledBack)
}

/// The release the source runs, when it is a healthy Laravel Rust application.
fn source_release(ctx: &Context<'_>, req: &CloneRequest) -> Result<(Scope, String), Error> {
    let name = node_ingress::container_name(&req.source);
    let facts =
        inspect(ctx, &name)?.ok_or(Error::Project("the source application is not deployed"))?;
    if facts.status != "running" {
        return Err(Error::Conflict("the source application is not running"));
    }
    let release = RequestId::parse(&facts.release)
        .map_err(|_| Error::Project("the source's release cannot be read"))?
        .to_string();
    let scope = open_scope(ctx, &req.source)?;
    if !scope.root.exists(&rel(format!(
        "releases/{release}/{}",
        Adapter::LaravelRust.entry()
    ))) {
        return Err(Error::Project(
            "the source is not a Laravel Rust application",
        ));
    }
    Ok((scope, release))
}

/// The new domain is free and nothing is kept under its name.
fn check_target(
    ctx: &Context<'_>,
    content: &TrustedRoot,
    req: &CloneRequest,
    scope: &Scope,
) -> Result<bool, Error> {
    let domain = &req.deploy.domain;
    for suffix in ["caddyfile", "caddyfile.disabled", "maintenance-backup"] {
        if read_route(ctx, &rel(format!("{domain}.{suffix}")))?.is_some() {
            return Err(Error::Conflict("the new domain is already a site"));
        }
    }
    for role in [Role::App, Role::Queue, Role::Schedule] {
        if inspect(ctx, &role_container(domain, role))?.is_some() {
            return Err(Error::Conflict("the new domain already has a container"));
        }
    }
    for child in ["releases", "data"] {
        let dir = scope
            .root
            .open_managed_dir(&rel(child))
            .map_err(Error::Io)?;
        if !dir.child_entries().map_err(Error::Io)?.is_empty() {
            return Err(Error::Conflict(
                "the new domain has releases or data kept from an earlier application",
            ));
        }
    }
    let relative = content_relative(content, req.deploy.root())?;
    let root = ManagedRoot::open(content).map_err(Error::Io)?;
    match root.symlink_metadata(&relative) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::Io(error)),
        Ok(metadata) if metadata.is_dir() => {
            let dir = root.open_managed_dir(&relative).map_err(Error::Io)?;
            if dir.child_entries().map_err(Error::Io)?.is_empty() {
                Ok(true)
            } else {
                Err(Error::Conflict("the new site directory is not empty"))
            }
        }
        Ok(_) => Err(Error::Conflict("the new site directory is not a directory")),
    }
}

#[allow(clippy::too_many_arguments)]
fn clone_steps(
    ctx: &Context<'_>,
    content: &TrustedRoot,
    req: &CloneRequest,
    source: &Scope,
    release: &str,
    target: &Scope,
    marker: &mut Marker,
    cancel: &CancellationToken,
) -> Result<DeployResult, Error> {
    let deploy = &req.deploy;
    let owner = root_owner(deploy.uid, deploy.gid);
    let content_root = ManagedRoot::open(content).map_err(Error::Io)?;
    let from_root = content_root
        .open_managed_dir(&content_relative(content, &req.source_root)?)
        .map_err(|_| Error::Project("the source site directory does not exist"))?;
    let from_data = source
        .root
        .open_managed_dir(&rel("data"))
        .map_err(Error::Io)?;
    let from_release = source
        .root
        .open_managed_dir(&rel(format!("releases/{release}")))
        .map_err(Error::Io)?;

    // Measured before anything is written, and links refused early.
    let needed = copy_files(&from_root, None, skip_project, None, cancel)?
        .saturating_add(copy_files(&from_data, None, skip_none, None, cancel)?)
        .saturating_add(copy_files(&from_release, None, skip_none, None, cancel)?);
    let free =
        free_bytes(&target.dir).ok_or(Error::Conflict("the free disk space cannot be read"))?;
    if needed.saturating_add(FREE_MARGIN_BYTES) > free {
        return Err(Error::Conflict(
            "there is not enough free disk space for the copy",
        ));
    }
    if let Some(db) = &req.database {
        check_empty(ctx, db, cancel)?;
    }

    // The release and the project are not written by the application.
    let release_rel = rel(format!("releases/{release}"));
    target.root.create_dir(&release_rel).map_err(Error::Io)?;
    target
        .root
        .set_mode(&release_rel, 0o755)
        .map_err(Error::Io)?;
    if let Some((uid, gid)) = owner {
        target
            .root
            .chown(&release_rel, uid, gid)
            .map_err(Error::Io)?;
    }
    let to_release = target
        .root
        .open_managed_dir(&release_rel)
        .map_err(Error::Io)?;
    copy_files(&from_release, Some(&to_release), skip_none, owner, cancel)?;

    let relative = content_relative(content, deploy.root())?;
    if !marker.had_target_root {
        content_root.create_dir(&relative).map_err(Error::Io)?;
    }
    content_root.set_mode(&relative, 0o755).map_err(Error::Io)?;
    if let Some((uid, gid)) = owner {
        content_root.chown(&relative, uid, gid).map_err(Error::Io)?;
    }
    let to_root = content_root
        .open_managed_dir(&relative)
        .map_err(Error::Io)?;
    copy_files(&from_root, Some(&to_root), skip_project, owner, cancel)?;

    target
        .root
        .create_dir_all(&rel("clone"))
        .map_err(Error::Io)?;
    target
        .root
        .set_mode(&rel("clone"), 0o700)
        .map_err(Error::Io)?;
    let dump_rel = rel("clone/dump.sql");
    let to_data = target
        .root
        .open_managed_dir(&rel("data"))
        .map_err(Error::Io)?;

    // The database and `storage/` of one moment.
    {
        let mut running = Vec::new();
        for role in [Role::Schedule, Role::Queue, Role::App] {
            let name = role_container(&req.source, role);
            if inspect(ctx, &name)?.is_some_and(|facts| facts.status == "running") {
                running.push(name);
            }
        }
        // Recorded before the first pause, so recovery knows them all.
        marker.paused = running.clone();
        save_marker(target, marker)?;
        let mut paused = Paused {
            ctx,
            names: Vec::new(),
        };
        for name in running {
            paused.names.push(name.clone());
            docker_ok(
                ctx,
                "pausing the source application",
                &argv(&["pause", &name]),
                DOCKER_TIMEOUT,
                cancel,
            )?;
        }
        crate::failpoint::hit("node-clone.paused");
        if let Some(db) = &req.database {
            let file = target.root.create_new_file(&dump_rel).map_err(Error::Io)?;
            target.root.set_mode(&dump_rel, 0o600).map_err(Error::Io)?;
            dump(ctx, db, file, cancel)?;
        }
        copy_files(&from_data, Some(&to_data), skip_none, owner, cancel)?;
        if !paused.resume() {
            return Err(Error::Conflict(
                "the source application could not be unpaused",
            ));
        }
    }
    marker.paused.clear();
    save_marker(target, marker)?;

    if let Some(db) = &req.database {
        load(ctx, db, &target.dir.join("clone/dump.sql"), cancel)?;
    }
    target
        .root
        .remove_dir_all(&rel("clone"))
        .map_err(Error::Io)?;
    crate::failpoint::hit("node-clone.copied");

    let start = DeployRequest {
        source: DeploySource::Release(
            RequestId::parse(release)
                .map_err(|_| Error::Project("the source's release cannot be read"))?,
        ),
        ..clone_of(deploy)
    };
    let mut progress = Progress::default();
    deploy_steps(ctx, &start, target, &mut progress, cancel).inspect_err(|_| {
        rollback(ctx, &start, target, &progress);
    })
}

fn clone_of(req: &DeployRequest) -> DeployRequest {
    DeployRequest {
        domain: req.domain.clone(),
        project_root: req.project_root.clone(),
        source: req.source,
        image: req.image.clone(),
        uid: req.uid,
        gid: req.gid,
        adapter: req.adapter,
        memory_mb: req.memory_mb,
        env: req.env.clone(),
        secret_env: req.secret_env.clone(),
        migrate: false,
        queue: req.queue,
        schedule: req.schedule,
        backend_network: req.backend_network,
        health_path: req.health_path.clone(),
        request_id: req.request_id,
        idempotency_key: req.idempotency_key.clone(),
    }
}

/// Clones the source application into the request's domain. `content` is the
/// content root both site directories lie under.
pub fn clone_app(
    ctx: &Context<'_>,
    content: &TrustedRoot,
    req: &CloneRequest,
    cancel: &CancellationToken,
) -> Result<DeployResult, Error> {
    let id = req.deploy.request_id;
    let target = open_scope(ctx, &req.deploy.domain)?;
    let value = transact(
        &target,
        CLONE,
        id,
        req.deploy.idempotency_key.as_ref(),
        || {
            recover_marker(ctx, std::slice::from_ref(content), &target)?;
            let had_target_root = check_target(ctx, content, req, &target)?;
            // No deploy, restart or removal of the source meanwhile, and no
            // other operation on either directory.
            let (source, release) = source_release(ctx, req)?;
            let busy = || Error::Conflict("another operation is in progress for one of the sites");
            let _source_lock =
                lock::acquire(&source.root, &preflight::lock_path(), id).map_err(|_| busy())?;
            let _files =
                resource_lock::acquire_pair(ctx.engine_state, &req.source_root, req.root(), id)
                    .map_err(|_| busy())?;
            let mut marker = Marker {
                request_id: id,
                domain: req.deploy.domain.to_string(),
                target_root: req.root().to_path_buf(),
                had_target_root,
                paused: Vec::new(),
            };
            save_marker(&target, &marker)?;
            match clone_steps(
                ctx,
                content,
                req,
                &source,
                &release,
                &target,
                &mut marker,
                cancel,
            ) {
                Ok(result) => Ok(serde_json::to_value(&result).unwrap()),
                Err(error) => {
                    let resumed = marker.paused.iter().all(|name| unpause(ctx, name));
                    if discard(ctx, std::slice::from_ref(content), &target, &marker) && resumed {
                        let _ = target.root.remove_file(&rel(PENDING));
                        Err(error)
                    } else {
                        Err(Error::RollbackIncomplete(Box::new(error)))
                    }
                }
            }
        },
    );
    // Only after the commit is recorded: until then recovery would undo.
    if value.is_ok() {
        let _ = target.root.remove_file(&rel(PENDING));
    }
    typed(value)
}

#[cfg(test)]
mod unit {
    use super::*;
    use serde_json::json;

    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn plan() -> serde_json::Value {
        json!({
            "sourceDomain": "a.test", "sourceRoot": "/var/www/a.test",
            "domain": "b.test", "projectRoot": "/var/www/b.test",
            "image": format!("ghcr.io/orbden/rust-runtime:12@sha256:{}", "0".repeat(64)),
            "uid": 1001, "gid": 1001,
            "secretEnv": {"APP_KEY": "base64:k"},
            "database": {
                "engine": "postgres", "container": "wcp-postgres-1", "rootPassword": "r",
                "source": "a_db", "target": "b_db", "user": "b_user", "password": "p"
            }
        })
    }

    fn parse(value: serde_json::Value) -> bool {
        CloneRequest::parse(&value.to_string(), ID, None).is_ok()
    }

    #[test]
    fn a_clone_request_names_two_sites_and_two_databases() {
        assert!(parse(plan()));
        let mut without = plan();
        without.as_object_mut().unwrap().remove("database");
        assert!(parse(without));
        for (pointer, value) in [
            ("/sourceDomain", json!("b.test")),
            ("/sourceDomain", json!("../x")),
            ("/sourceRoot", json!("/var/www/b.test")),
            ("/sourceRoot", json!("/var/www/b.test/sub")),
            ("/projectRoot", json!("/var/www/a.test/sub")),
            ("/sourceRoot", json!("relative")),
            ("/database/target", json!("a_db")),
            ("/database/target", json!("mysql")),
            ("/database/source", json!("postgres")),
            ("/database/user", json!("root")),
            ("/database/target", json!("b-db;")),
            ("/database/engine", json!("sqlite")),
            ("/database/container", json!("-x y")),
            ("/database/password", json!("a\nb")),
            ("/database/rootPassword", json!("")),
        ] {
            let mut bad = plan();
            *bad.pointer_mut(pointer).unwrap() = value.clone();
            assert!(!parse(bad), "{pointer} {value}");
        }
        for extra in ["buildId", "releaseId", "adapter", "migrate", "command"] {
            let mut bad = plan();
            bad[extra] = json!("x");
            assert!(!parse(bad), "{extra}");
        }
        let request = CloneRequest::parse(&plan().to_string(), ID, None).unwrap();
        let shown = format!("{request:?}");
        assert!(!shown.contains("base64:k") && !shown.contains("rootPassword"));
    }

    #[test]
    fn credentials_dependencies_and_build_output_are_left_behind() {
        for (name, cargo, skipped) in [
            (".env", false, true),
            (".env.production", false, true),
            (".env.example", false, false),
            ("node_modules", false, true),
            ("target", true, true),
            ("target", false, false),
            ("src", true, false),
            (".git", true, false),
        ] {
            assert_eq!(skip_project(name, cargo), skipped, "{name} {cargo}");
        }
    }

    #[test]
    fn a_link_that_leaves_the_tree_is_refused() {
        for (target, depth, inside) in [
            ("file", 0, true),
            ("a/b", 0, true),
            ("../storage/app/public", 1, true),
            ("./x", 0, true),
            ("../x", 0, false),
            ("a/../../x", 0, false),
            ("../../x", 1, false),
            ("/etc/passwd", 3, false),
        ] {
            assert_eq!(
                link_stays_inside(Path::new(target), depth),
                inside,
                "{target} {depth}"
            );
        }
    }
}
