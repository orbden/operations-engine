use crate::{
    db_restore::{ContainerName, RestoreRequestError},
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::{self, CancellationToken, ProcessLimits, ProcessRequest, ProcessTermination},
    site::SiteRelativePath,
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        resource_lock,
        state::{self, TransactionStatus},
    },
};
use serde::Deserialize;
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const OPERATION: &str = "wordpress.updateCore";
pub const PLUGINS_OPERATION: &str = "wordpress.updatePlugins";
pub const THEMES_OPERATION: &str = "wordpress.updateThemes";
pub const RESTORE_OPERATION: &str = "wordpress.restoreUpdate";
const BUNDLES_DIR: &str = "wordpress-updates";

/// What a recovery bundle says about itself, written before the bundle counts
/// as complete (`bundled`). `projectRoot` is what the incomplete list offers
/// as the restore target.
#[derive(serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    version: u32,
    operation: String,
    request_id: String,
    project_root: String,
    created_at_unix_secs: u64,
    files_sha256: String,
    database_sha256: String,
}

mod steps {
    //! The journal of how far one update got (see `update_steps`): step names
    //! only, written best effort next to the recovery files. WordPress has no
    //! engine rollback, so the journal only lets a client recognise an
    //! interrupted update. `WCP_FAILPOINT=wordpress-update-after-<step>` kills
    //! the process after a step is written (failpoints feature, tests only).

    use super::Context;
    pub use crate::update_steps::{Journal, Step};
    use crate::{clock::unix_now_secs, site::SiteRelativePath, transaction::RequestId};

    fn path(id: RequestId) -> SiteRelativePath {
        SiteRelativePath::parse(format!("wordpress-updates/{id}/steps.json")).unwrap()
    }

    /// Appends `step` to the journal of update `id`, then hits its failpoint.
    /// Errors are ignored: the journal is diagnostic.
    pub fn record(ctx: &Context<'_>, id: RequestId, step: Step) {
        let journal = ctx
            .backup_root
            .read_to_string(&path(id))
            .ok()
            .and_then(|text| Journal::parse(&text))
            .unwrap_or_default();
        if let Some(bytes) = journal.with_step(step, unix_now_secs()) {
            let _ = ctx.backup_root.write_atomic(&path(id), &bytes);
        }
        crate::failpoint::hit(&step.failpoint("wordpress"));
    }
}
use steps::{Step, record};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    container: String,
    root: String,
    uid: u32,
    gid: u32,
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PluginsPlan {
    container: String,
    root: String,
    uid: u32,
    gid: u32,
    plugins: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemesPlan {
    container: String,
    root: String,
    uid: u32,
    gid: u32,
    themes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestorePlan {
    container: String,
    root: String,
    uid: u32,
    gid: u32,
    recovery_id: String,
}

enum Update {
    Restore(RequestId),
    Core(Option<String>),
    Plugins(Vec<String>),
    Themes(Vec<String>),
}

pub struct Request {
    container: ContainerName,
    root: PathBuf,
    uid: u32,
    gid: u32,
    update: Update,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug)]
pub struct RequestError;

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
        if plan.version.as_deref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        }) {
            return Err(RequestError);
        }
        Ok(Self {
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
            update: Update::Core(plan.version),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError)?,
        })
    }
    pub fn parse_plugins(
        json: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let plan: PluginsPlan = serde_json::from_str(json).map_err(|_| RequestError)?;
        if plan.plugins.len() > 128
            || plan.plugins.iter().any(|slug| {
                slug.is_empty()
                    || slug.len() > 200
                    || !slug.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                    })
            })
        {
            return Err(RequestError);
        }
        let root = PathBuf::from(plan.root);
        if !root.is_absolute()
            || root.as_os_str().len() > 4096
            || root
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(RequestError);
        }
        Ok(Self {
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
            update: Update::Plugins(plan.plugins),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError)?,
        })
    }

    pub fn parse_themes(
        json: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let plan: ThemesPlan = serde_json::from_str(json).map_err(|_| RequestError)?;
        if plan.themes.len() > 128
            || plan.themes.iter().any(|slug| {
                slug.is_empty()
                    || slug.len() > 200
                    || !slug.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                    })
            })
        {
            return Err(RequestError);
        }
        let root = PathBuf::from(plan.root);
        if !root.is_absolute()
            || root.as_os_str().len() > 4096
            || root
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(RequestError);
        }
        Ok(Self {
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
            update: Update::Themes(plan.themes),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError)?,
        })
    }

    /// The request to put the site back from the recovery bundle of update
    /// `recoveryId`.
    pub fn parse_restore(
        json: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        let plan: RestorePlan = serde_json::from_str(json).map_err(|_| RequestError)?;
        let root = PathBuf::from(plan.root);
        if !root.is_absolute()
            || root.as_os_str().len() > 4096
            || root
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(RequestError);
        }
        Ok(Self {
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
            update: Update::Restore(RequestId::parse(&plan.recovery_id).map_err(|_| RequestError)?),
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
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResult {
    pub recovery_id: String,
    pub output: String,
    pub completed_at_unix_secs: u64,
}

/// The answer of `wordpress.restoreUpdate`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub outcome: String,
    pub recovery_id: String,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub backup_root: &'a ManagedRoot,
    pub docker_program: &'a str,
    pub tar_program: &'a str,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Run(process::ProcessRunError),
    Rejected(ErrorCode),
    InvalidOutput,
    ResourceBusy,
    PostCommit {
        result: UpdateResult,
    },
    /// `restoreUpdate`: no bundle (or no manifest) for that update.
    BundleMissing,
    /// `restoreUpdate`: the bundle does not match its manifest or the request.
    BundleCorrupt,
    /// `restoreUpdate` failed half way; the bundle is kept.
    RecoveryRequired(&'static str),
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
                "another WordPress update is in progress for this site".into(),
            ),
            Self::ResourceBusy => (
                ErrorCode::Conflict,
                "another WordPress operation is already in progress for this site".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Run(error) => (
                process::spawn_error_code(error),
                "could not run WordPress update prerequisite".into(),
            ),
            Self::Rejected(code) => (*code, "WordPress recovery snapshot or update failed".into()),
            Self::InvalidOutput => (
                ErrorCode::Internal,
                "WordPress update output was invalid".into(),
            ),
            Self::BundleMissing => (
                ErrorCode::NotFound,
                "no recovery bundle exists for this update (it may have expired)".into(),
            ),
            Self::BundleCorrupt => (
                ErrorCode::InvalidInput,
                "the recovery bundle does not match its manifest or this site; nothing was changed"
                    .into(),
            ),
            Self::RecoveryRequired(why) => (
                ErrorCode::SubprocessFailed,
                format!(
                    "recovery required: {why}. The recovery bundle is kept; run restoreUpdate \
                     again with the recovery id of this update"
                ),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            _ => (
                ErrorCode::Internal,
                "internal WordPress update error".into(),
            ),
        }
    }
}

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<UpdateResult, Error> {
    let operation = match req.update {
        Update::Core(_) => OPERATION,
        Update::Plugins(_) => PLUGINS_OPERATION,
        Update::Themes(_) => THEMES_OPERATION,
        // A restore goes through `restore`.
        Update::Restore(_) => return Err(Error::BundleCorrupt),
    };
    let hash = resource_lock::canonical_hash(&req.root);
    let scope_path = SiteRelativePath::parse(format!("wordpress-update/{hash}")).unwrap();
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
    let recovery_dir =
        SiteRelativePath::parse(format!("wordpress-updates/{}", req.request_id)).unwrap();
    ctx.backup_root.create_dir_all(&recovery_dir).map_err(|e| {
        fail(
            &scope,
            &state_path,
            &audit_path,
            state.clone(),
            Error::Io(e),
        )
    })?;
    let files_path =
        SiteRelativePath::parse(format!("{}/files.tar.gz", recovery_dir.as_path().display()))
            .unwrap();
    let db_path =
        SiteRelativePath::parse(format!("{}/database.sql", recovery_dir.as_path().display()))
            .unwrap();
    let files = ctx.backup_root.create_new_file(&files_path).map_err(|e| {
        fail(
            &scope,
            &state_path,
            &audit_path,
            state.clone(),
            Error::Io(e),
        )
    })?;
    run_to_file(
        ProcessRequest::new(ctx.tar_program).args([
            "-C",
            req.root.to_str().unwrap(),
            "-czf",
            "-",
            ".",
        ]),
        files,
        ctx.tar_program,
        cancel,
    )
    .map_err(|e| fail(&scope, &state_path, &audit_path, state.clone(), e))?;
    let database = ctx.backup_root.create_new_file(&db_path).map_err(|e| {
        fail(
            &scope,
            &state_path,
            &audit_path,
            state.clone(),
            Error::Io(e),
        )
    })?;
    run_to_file(
        ProcessRequest::new(ctx.docker_program).args(wp_args(req, ["db", "export", "-"])),
        database,
        ctx.docker_program,
        cancel,
    )
    .map_err(|e| fail(&scope, &state_path, &audit_path, state.clone(), e))?;
    write_manifest(ctx, req, operation, &files_path, &db_path)
        .map_err(|e| fail(&scope, &state_path, &audit_path, state.clone(), e))?;
    record(ctx, req.request_id, Step::Bundled);
    let update = match &req.update {
        Update::Core(version) => {
            let mut args = vec!["core".to_owned(), "update".to_owned()];
            if let Some(version) = version {
                args.push(format!("--version={version}"));
            }
            args
        }
        Update::Plugins(plugins) => {
            let mut args = vec!["plugin".to_owned(), "update".to_owned()];
            if plugins.is_empty() {
                args.push("--all".into());
            } else {
                args.extend(plugins.iter().cloned());
            }
            args
        }
        Update::Themes(themes) => {
            let mut args = vec!["theme".to_owned(), "update".to_owned()];
            if themes.is_empty() {
                args.push("--all".into());
            } else {
                args.extend(themes.iter().cloned());
            }
            args
        }
        Update::Restore(_) => unreachable!("rejected above"),
    };
    let output = process::run(
        &ProcessRequest::new(ctx.docker_program).args(wp_args(req, update)),
        &ProcessLimits {
            timeout: Duration::from_secs(1800),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        },
        cancel,
    )
    .map_err(|e| {
        fail(
            &scope,
            &state_path,
            &audit_path,
            state.clone(),
            Error::Run(e),
        )
    })?;
    if let Some(code) = process::error_code(&output.termination) {
        return Err(fail(
            &scope,
            &state_path,
            &audit_path,
            state,
            Error::Rejected(code),
        ));
    }
    record(ctx, req.request_id, Step::Updated);
    let text = String::from_utf8(output.stdout.bytes).map_err(|_| {
        fail(
            &scope,
            &state_path,
            &audit_path,
            state.clone(),
            Error::InvalidOutput,
        )
    })?;
    let result = UpdateResult {
        recovery_id: req.request_id.to_string(),
        output: text,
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
    record(ctx, req.request_id, Step::Finished);
    drop(lock);
    Ok(result)
}

fn sha256_of(root: &ManagedRoot, path: &SiteRelativePath) -> Result<String, Error> {
    let file = root.open_regular_read(path).map_err(Error::Io)?;
    crate::util::sha256_reader(file)
        .map(|(_, sum)| sum)
        .map_err(Error::Io)
}

/// Written when both parts of the bundle are complete and before `bundled`
/// is journaled: a bundle without a manifest is never offered for a restore.
fn write_manifest(
    ctx: &Context<'_>,
    req: &Request,
    operation: &str,
    files: &SiteRelativePath,
    database: &SiteRelativePath,
) -> Result<(), Error> {
    let manifest = Manifest {
        version: 1,
        operation: operation.to_owned(),
        request_id: req.request_id.to_string(),
        project_root: req.root.display().to_string(),
        created_at_unix_secs: crate::clock::unix_now_secs(),
        files_sha256: sha256_of(ctx.backup_root, files)?,
        database_sha256: sha256_of(ctx.backup_root, database)?,
    };
    let path =
        SiteRelativePath::parse(format!("{BUNDLES_DIR}/{}/manifest.json", req.request_id)).unwrap();
    ctx.backup_root
        .write_atomic(
            &path,
            &serde_json::to_vec(&manifest).map_err(|e| Error::Io(e.into()))?,
        )
        .map_err(Error::Io)
}

/// `wordpress.restoreUpdate`: puts the site back from the recovery bundle of
/// an earlier update, files and database whole. Everything changed since that
/// update (uploads, orders, posts) is lost. Under the same per-site lock as the
/// update, so a running update is never mistaken for a dead one; the dead
/// update's record is closed once the site is back.
pub fn restore(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<RestoreResult, Error> {
    let Update::Restore(id) = req.update else {
        return Err(Error::BundleCorrupt);
    };
    let hash = resource_lock::canonical_hash(&req.root);
    let scope_path = SiteRelativePath::parse(format!("wordpress-update/{hash}")).unwrap();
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
        RESTORE_OPERATION,
    )
    .map_err(Error::Preflight)?
    {
        preflight::Outcome::Replay(replayed) => {
            return replay(&scope, replayed, RESTORE_OPERATION);
        }
        preflight::Outcome::Proceed(value) => value,
    };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path =
        SiteRelativePath::parse(format!("transactions/{}.json", req.request_id)).unwrap();
    let audit_path = SiteRelativePath::parse("audit/events.jsonl").unwrap();
    if let Err(error) = restore_bundle(ctx, req, id, cancel) {
        return Err(fail(&scope, &state_path, &audit_path, state, error));
    }
    // The update that died is over: its record stops showing as interrupted.
    let dead = SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap();
    if id != req.request_id
        && let Ok(mut record) = state::load(&scope, &dead)
        && record.status == TransactionStatus::InProgress
    {
        let _ = record.mark_failed(
            ErrorCode::Internal,
            "the update was interrupted and the site was restored from its recovery bundle",
        );
        let _ = state::save(&scope, &dead, &record);
        let _ = audit::append(
            &scope,
            &audit_path,
            &AuditRecord::result(id, false, Some(ErrorCode::Internal)),
        );
    }
    let result = RestoreResult {
        outcome: "restored".into(),
        recovery_id: id.to_string(),
        completed_at_unix_secs: crate::clock::unix_now_secs(),
    };
    state
        .mark_committed(serde_json::to_value(&result).unwrap())
        .unwrap();
    if state::save(&scope, &state_path, &state).is_err() {
        drop(lock);
        return Err(Error::PostCommit {
            result: UpdateResult {
                recovery_id: id.to_string(),
                output: serde_json::to_string(&result).unwrap_or_default(),
                completed_at_unix_secs: result.completed_at_unix_secs,
            },
        });
    }
    let _ = audit::append(
        &scope,
        &audit_path,
        &AuditRecord::result(req.request_id, true, None),
    );
    drop(lock);
    Ok(result)
}

fn restore_bundle(
    ctx: &Context<'_>,
    req: &Request,
    id: RequestId,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let rel = |name: &str| SiteRelativePath::parse(format!("{BUNDLES_DIR}/{id}/{name}")).unwrap();
    let manifest: Manifest = serde_json::from_str(
        &ctx.backup_root
            .read_to_string(&rel("manifest.json"))
            .map_err(|_| Error::BundleMissing)?,
    )
    .map_err(|_| Error::BundleCorrupt)?;
    if std::path::Path::new(&manifest.project_root) != req.root || manifest.version != 1 {
        return Err(Error::BundleCorrupt);
    }
    for (name, expected) in [
        ("files.tar.gz", &manifest.files_sha256),
        ("database.sql", &manifest.database_sha256),
    ] {
        if &sha256_of(ctx.backup_root, &rel(name))? != expected {
            return Err(Error::BundleCorrupt);
        }
    }
    let limits = ProcessLimits {
        timeout: Duration::from_secs(1800),
        max_stdout_bytes: 0,
        max_stderr_bytes: 64 * 1024,
    };
    let ok = |output: &process::ProcessOutput| {
        matches!(
            output.termination,
            ProcessTermination::Exited { success: true, .. }
        )
    };
    record(ctx, id, Step::RollbackStarted);
    // Files: emptied and extracted as the site's own UID/GID inside its
    // container, so a link planted in the tree can lead nowhere the site
    // could not already write (the engine itself never writes into it).
    let as_site = |tail: Vec<String>, stdin: bool| {
        let mut args = vec!["exec".to_owned()];
        if stdin {
            args.push("-i".into());
        }
        args.extend([
            "--user".into(),
            format!("{}:{}", req.uid, req.gid),
            req.container.as_str().into(),
        ]);
        args.extend(tail);
        ProcessRequest::new(ctx.docker_program).args(args)
    };
    let emptied = process::run(
        &as_site(
            vec![
                "find".into(),
                req.root.display().to_string(),
                "-mindepth".into(),
                "1".into(),
                "-delete".into(),
            ],
            false,
        ),
        &limits,
        cancel,
    )
    .map_err(Error::Run)?;
    if !ok(&emptied) {
        return Err(Error::RecoveryRequired(
            "the site files could not be removed",
        ));
    }
    let archive = ctx
        .backup_root
        .open_regular_read(&rel("files.tar.gz"))
        .map_err(Error::Io)?;
    let extracted = process::run_with_stdin_handle(
        &as_site(
            vec![
                "tar".into(),
                "-C".into(),
                req.root.display().to_string(),
                "-xzpf".into(),
                "-".into(),
            ],
            true,
        ),
        archive,
        &limits,
        cancel,
    )
    .map_err(Error::Run)?;
    if !ok(&extracted) {
        return Err(Error::RecoveryRequired("the files could not be extracted"));
    }
    record(ctx, id, Step::FilesRestored);
    // Database: reset, then import the dump.
    let reset = process::run(
        &ProcessRequest::new(ctx.docker_program).args(wp_args(req, ["db", "reset", "--yes"])),
        &limits,
        cancel,
    )
    .map_err(Error::Run)?;
    if !ok(&reset) {
        return Err(Error::RecoveryRequired("the database could not be reset"));
    }
    let dump = ctx
        .backup_root
        .open_regular_read(&rel("database.sql"))
        .map_err(Error::Io)?;
    let imported = process::run_with_stdin_handle(
        &ProcessRequest::new(ctx.docker_program).args(wp_args(req, ["db", "import", "-"])),
        dump,
        &limits,
        cancel,
    )
    .map_err(Error::Run)?;
    if !ok(&imported) {
        return Err(Error::RecoveryRequired("the database import failed"));
    }
    record(ctx, id, Step::DatabaseRestored);
    record(ctx, id, Step::RolledBack);
    Ok(())
}

fn wp_args<I, S>(req: &Request, tail: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = vec![
        "exec".into(),
        "-i".into(),
        "--user".into(),
        format!("{}:{}", req.uid, req.gid),
        req.container.as_str().into(),
        "wp".into(),
        format!("--path={}", req.root.display()),
        "--allow-root".into(),
    ];
    args.extend(tail.into_iter().map(|v| v.as_ref().to_owned()));
    args
}
fn run_to_file(
    request: ProcessRequest,
    file: std::fs::File,
    program: &str,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let output = process::run_with_stdout_file(
        &request,
        file,
        &ProcessLimits {
            timeout: Duration::from_secs(1800),
            max_stdout_bytes: 0,
            max_stderr_bytes: 64 * 1024,
        },
        cancel,
    )
    .map_err(Error::Run)?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(Error::Rejected(
            process::error_code(&output.termination).unwrap_or(ErrorCode::SubprocessFailed),
        ));
    }
    let _ = program;
    Ok(())
}
fn replay<T: serde::de::DeserializeOwned>(
    scope: &ManagedRoot,
    id: RequestId,
    operation: &str,
) -> Result<T, Error> {
    let loaded = state::load(
        scope,
        &SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap(),
    )
    .map_err(|e| Error::Io(std::io::Error::other(format!("{e:?}"))))?;
    if loaded.operation != operation {
        return Err(Error::Io(std::io::Error::other(
            "transaction operation mismatch",
        )));
    }
    match loaded.status {
        TransactionStatus::InProgress => Err(Error::ReplayInProgress),
        TransactionStatus::Committed => {
            serde_json::from_value(loaded.outcome.unwrap().result.unwrap())
                .map_err(|e| Error::Io(std::io::Error::other(e)))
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
    path: &SiteRelativePath,
    audit_path: &SiteRelativePath,
    mut state: crate::transaction::state::TransactionState,
    error: Error,
) -> Error {
    let (code, message) = error.protocol();
    let _ = state.mark_failed(code, message);
    let _ = state::save(scope, path, &state);
    let _ = audit::append(
        scope,
        audit_path,
        &AuditRecord::result(state.request_id, false, Some(code)),
    );
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::TrustedRoot;
    #[test]
    fn validates_version_without_shell_fragments() {
        assert!(Request::parse(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"version":"6.8.2"}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_ok());
        assert!(Request::parse(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"version":"6.8;id"}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_err());
    }
    #[test]
    fn validates_bounded_plugin_slugs() {
        assert!(Request::parse_plugins(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"plugins":["woocommerce","seo_pack"]}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_ok());
        assert!(Request::parse_plugins(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"plugins":["bad;id"]}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_err());
    }
    #[test]
    fn validates_bounded_theme_slugs() {
        assert!(Request::parse_themes(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"themes":["twentytwentyfive"]}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_ok());
        assert!(Request::parse_themes(r#"{"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000,"themes":["../theme"]}"#, "123e4567-e89b-12d3-a456-426614174000", None).is_err());
    }

    #[test]
    fn a_concurrent_operation_holding_the_resource_lock_blocks_update() {
        let directory = tempfile::tempdir().unwrap();
        let content_dir = directory.path().join("content");
        let state_dir = directory.path().join("state");
        let backup_dir = directory.path().join("backup");
        std::fs::create_dir_all(content_dir.join("example.com")).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();
        let engine_state = ManagedRoot::open(&TrustedRoot::parse(&state_dir).unwrap()).unwrap();
        let backup_root = ManagedRoot::open(&TrustedRoot::parse(&backup_dir).unwrap()).unwrap();
        let site_root = content_dir.join("example.com");

        let other_holder = RequestId::parse("223e4567-e89b-12d3-a456-426614174000")
            .expect("test UUID should be canonical");
        let _held = resource_lock::acquire(&engine_state, &site_root, other_holder)
            .expect("resource lock should be free to acquire");

        let request_json = format!(
            r#"{{"container":"runtime-1","root":"{}","uid":1000,"gid":1000,"version":"6.8.2"}}"#,
            site_root.display()
        );
        let req = Request::parse(&request_json, "123e4567-e89b-12d3-a456-426614174000", None)
            .expect("request should parse");
        let ctx = Context {
            engine_state: &engine_state,
            backup_root: &backup_root,
            docker_program: "/bin/true",
            tar_program: "/bin/true",
        };

        let outcome = execute(&ctx, &req, &CancellationToken::default());
        assert!(
            matches!(outcome, Err(Error::ResourceBusy)),
            "an update must not proceed while another operation holds this root's resource \
             lock: {outcome:?}"
        );
    }

    fn fixture() -> (tempfile::TempDir, ManagedRoot, ManagedRoot, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let site = directory.path().join("content/example.com");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::create_dir_all(directory.path().join("state")).unwrap();
        std::fs::create_dir_all(directory.path().join("backup")).unwrap();
        let state = ManagedRoot::open(&TrustedRoot::parse(directory.path().join("state")).unwrap())
            .unwrap();
        let backup =
            ManagedRoot::open(&TrustedRoot::parse(directory.path().join("backup")).unwrap())
                .unwrap();
        (directory, state, backup, site)
    }

    fn program(candidates: &[&'static str]) -> &'static str {
        candidates
            .iter()
            .copied()
            .find(|path| std::path::Path::new(path).exists())
            .expect("a system program")
    }

    /// A `docker` that runs `exec ... <container> <command>` on this machine
    /// (the site tree is a plain directory here) and answers every `wp` call
    /// with success.
    fn docker(directory: &std::path::Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join("docker");
        std::fs::write(
            &path,
            "#!/bin/sh\nshift\n[ \"$1\" = \"-i\" ] && shift\nshift 2\nshift\ncase \"$1\" in wp) exit 0;; esac\nexec \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.display().to_string()
    }

    fn tar() -> &'static str {
        program(&["/usr/bin/tar", "/bin/tar"])
    }

    const UPDATE_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const RESTORE_ID: &str = "223e4567-e89b-12d3-a456-426614174000";

    fn requests(site: &std::path::Path) -> (Request, Request) {
        let update = format!(
            r#"{{"container":"runtime-1","root":"{}","uid":1000,"gid":1000,"version":"6.8.2"}}"#,
            site.display()
        );
        let restore = format!(
            r#"{{"container":"runtime-1","root":"{}","uid":1000,"gid":1000,"recoveryId":"{UPDATE_ID}"}}"#,
            site.display()
        );
        (
            Request::parse(&update, UPDATE_ID, None).unwrap(),
            Request::parse_restore(&restore, RESTORE_ID, None).unwrap(),
        )
    }

    #[test]
    fn a_restore_request_needs_a_canonical_recovery_id() {
        let ok = r#"{"container":"runtime-1","root":"/var/www/s","uid":1,"gid":1,"recoveryId":"123e4567-e89b-12d3-a456-426614174000"}"#;
        assert!(Request::parse_restore(ok, RESTORE_ID, None).is_ok());
        for bad in ["../x", "", "not-a-uuid"] {
            let json = ok.replace("123e4567-e89b-12d3-a456-426614174000", bad);
            assert!(
                Request::parse_restore(&json, RESTORE_ID, None).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_restore_puts_the_files_back_and_closes_nothing_else() {
        let (directory, state, backup, site) = fixture();
        std::fs::write(site.join("a.txt"), "before").unwrap();
        let (update, restore_request) = requests(&site);
        let stand_in = docker(directory.path());
        let ctx = Context {
            engine_state: &state,
            backup_root: &backup,
            docker_program: &stand_in,
            tar_program: tar(),
        };
        let cancel = CancellationToken::default();
        execute(&ctx, &update, &cancel).expect("the update runs with a stand-in docker");
        // Changed after the update: the restore undoes it.
        std::fs::write(site.join("a.txt"), "after").unwrap();
        std::fs::write(site.join("b.txt"), "new").unwrap();
        let done = restore(&ctx, &restore_request, &cancel).expect("restore");
        assert_eq!(done.outcome, "restored");
        assert_eq!(
            std::fs::read_to_string(site.join("a.txt")).unwrap(),
            "before"
        );
        assert!(!site.join("b.txt").exists());
        let journal = backup
            .read_to_string(
                &SiteRelativePath::parse(format!("wordpress-updates/{UPDATE_ID}/steps.json"))
                    .unwrap(),
            )
            .unwrap();
        assert!(journal.contains("rolledBack"), "{journal}");
    }

    #[test]
    fn a_restore_refuses_a_bundle_that_changed_and_touches_nothing() {
        let (directory, state, backup, site) = fixture();
        std::fs::write(site.join("a.txt"), "before").unwrap();
        let (update, restore_request) = requests(&site);
        let stand_in = docker(directory.path());
        let ctx = Context {
            engine_state: &state,
            backup_root: &backup,
            docker_program: &stand_in,
            tar_program: tar(),
        };
        let cancel = CancellationToken::default();
        execute(&ctx, &update, &cancel).unwrap();
        std::fs::write(site.join("a.txt"), "after").unwrap();
        let dump = directory
            .path()
            .join(format!("backup/wordpress-updates/{UPDATE_ID}/database.sql"));
        std::fs::write(dump, "tampered").unwrap();
        let refused = restore(&ctx, &restore_request, &cancel);
        assert!(matches!(refused, Err(Error::BundleCorrupt)), "{refused:?}");
        assert_eq!(
            std::fs::read_to_string(site.join("a.txt")).unwrap(),
            "after"
        );
    }

    #[test]
    fn a_restore_without_a_bundle_is_not_found() {
        let (_directory, state, backup, site) = fixture();
        let (_, restore_request) = requests(&site);
        let ctx = Context {
            engine_state: &state,
            backup_root: &backup,
            docker_program: program(&["/usr/bin/true", "/bin/true"]),
            tar_program: tar(),
        };
        let refused = restore(&ctx, &restore_request, &CancellationToken::default());
        assert!(matches!(refused, Err(Error::BundleMissing)), "{refused:?}");
    }

    #[test]
    fn the_same_restore_asked_twice_gets_the_first_answer_back() {
        let (directory, state, backup, site) = fixture();
        std::fs::write(site.join("a.txt"), "before").unwrap();
        let (update, _) = requests(&site);
        let stand_in = docker(directory.path());
        let ctx = Context {
            engine_state: &state,
            backup_root: &backup,
            docker_program: &stand_in,
            tar_program: tar(),
        };
        let cancel = CancellationToken::default();
        execute(&ctx, &update, &cancel).unwrap();
        let plan = format!(
            r#"{{"container":"runtime-1","root":"{}","uid":1000,"gid":1000,"recoveryId":"{UPDATE_ID}"}}"#,
            site.display()
        );
        let key = "323e4567-e89b-12d3-a456-426614174000";
        let first = Request::parse_restore(&plan, RESTORE_ID, Some(key)).unwrap();
        let done = restore(&ctx, &first, &cancel).unwrap();
        std::fs::write(site.join("a.txt"), "changed later").unwrap();
        let again =
            Request::parse_restore(&plan, "423e4567-e89b-12d3-a456-426614174000", Some(key))
                .unwrap();
        let replayed = restore(&ctx, &again, &cancel).expect("the replay answers");
        assert_eq!(replayed.outcome, done.outcome);
        assert_eq!(replayed.completed_at_unix_secs, done.completed_at_unix_secs);
        // Nothing ran a second time.
        assert_eq!(
            std::fs::read_to_string(site.join("a.txt")).unwrap(),
            "changed later"
        );
    }
}
