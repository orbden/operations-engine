//! The update of a whole multisite project. Composer and core code are shared
//! by every site, so the update is one operation on all of them: every site is
//! confirmed first, the files and every site's database are saved, every site
//! goes into maintenance, the code is updated once, every site's database is
//! updated and probed, and a failure of any part rolls the whole project back
//! (files and every database). There is no state in which some sites are
//! updated and others are not.
//!
//! The sites are the directories `sites.php` maps (one per directory, however
//! many hosts name it) plus `sites/default` when it has a `settings.php`.
//! Every `sites/<dir>/settings.php` must be one of them; a project of more
//! than [`MAX_SITES`] sites, a site whose database is shared (a table prefix
//! or the same database as another site) or one that cannot be confirmed
//! refuses the whole update before anything is changed.

use super::*;
use std::collections::BTreeSet;

pub(super) const MAX_SITES: usize = 10;

/// One site of a project-wide update.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSite {
    /// A host `sites.php` maps to the directory; `None` for `sites/default`
    /// when `sites.php` does not name it.
    pub host: Option<String>,
    pub directory: String,
    pub database: String,
    /// The site's maintenance mode before the update; put back after it.
    pub previous_maintenance: bool,
}

/// Directories of `sites/` that hold a `settings.php`. An entry that cannot be
/// read, has no UTF-8 name or is a link to a directory is not skipped: the
/// whole update is refused, so no site can hide from the check.
fn settings_directories(docroot: &Path) -> Result<Vec<String>, Error> {
    let unusable = || Error::Site(SiteError::DirectoryNotUsable);
    let mut found = Vec::new();
    for entry in std::fs::read_dir(docroot.join("sites")).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let name = entry.file_name().into_string().map_err(|_| unusable())?;
        let kind = entry.file_type().map_err(Error::Io)?;
        if kind.is_symlink() {
            // Only a link that resolves to a plain file is no site; a link to
            // a directory, a dead one or one that cannot be read refuses.
            match std::fs::metadata(entry.path()) {
                Ok(target) if target.is_file() => continue,
                _ => return Err(unusable()),
            }
        }
        if !kind.is_dir() {
            continue;
        }
        match std::fs::symlink_metadata(entry.path().join("settings.php")) {
            Ok(_) => found.push(name),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }
    found.sort();
    Ok(found)
}

/// Every site of the project, each confirmed with Drush (`--uri` of its host)
/// and with a database of its own.
fn enumerate(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<Vec<ProjectSite>, Error> {
    let docroot = req.base.document_root_str();
    let docroot = Path::new(&docroot);
    let map = drupal_site::read_sites_map(docroot).map_err(|e| Error::Site(SiteError::from(e)))?;
    let mut sites: BTreeMap<String, Option<String>> = map
        .directories()
        .into_iter()
        .map(|(directory, host)| (directory, Some(host)))
        .collect();
    for directory in settings_directories(docroot)? {
        if !sites.contains_key(&directory) && directory != "default" {
            return Err(Error::SiteNotMapped(directory));
        }
        sites.entry(directory).or_insert(None);
    }
    if sites.len() > MAX_SITES {
        return Err(Error::TooManySites);
    }
    let action = ctx.action();
    let mut databases = BTreeSet::new();
    let mut out = Vec::new();
    for (directory, host) in sites {
        let base = req.base.for_site(host.clone());
        let verified = match &host {
            Some(host) => {
                let selector = SiteSelector {
                    host: host.clone(),
                    directory: directory.clone(),
                };
                verify_site(ctx, &base, &selector, cancel)?
            }
            None => {
                let identity = DrupalSiteIdentity::default_site(docroot)
                    .map_err(|e| Error::Site(SiteError::from(e)))?;
                verify_identity(ctx, &base, &identity, cancel)?
            }
        };
        // Two sites in one database would make a dump of one a dump of both.
        if !databases.insert(verified.database.clone()) {
            return Err(Error::SiteDatabaseShared);
        }
        if drupal_action::read_db_connection(&action, &base, cancel)?.is_none() {
            return Err(Error::UnsupportedDatabase);
        }
        out.push(ProjectSite {
            previous_maintenance: drupal_action::read_maintenance(&action, &base, cancel)?,
            host,
            directory,
            database: verified.database,
        });
    }
    Ok(out)
}

/// The sites an update of this project would cover. Reads, changes nothing.
pub(super) fn plan(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<UpdateResult, Error> {
    let (before, names) = prepare(ctx, req)?;
    if !is_multisite(ctx, req, cancel)? {
        return Err(Error::NotMultisite);
    }
    let sites = enumerate(ctx, req, cancel)?;
    Ok(UpdateResult {
        outcome: "planned".into(),
        recovery_id: req.request_id.to_string(),
        reason: None,
        versions_before: watched_versions(&before, &names),
        versions_after: BTreeMap::new(),
        site: None,
        sites,
        completed_at_unix_secs: unix_now_secs(),
    })
}

/// The files and one dump per site, written under the request's id.
fn bundle(
    ctx: &Context<'_>,
    req: &Request,
    sites: &[ProjectSite],
    versions_before: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<(), Error> {
    let dir = format!("drupal-updates/{}", req.request_id);
    ctx.backup_root
        .create_dir_all(&rel(dir.clone()))
        .map_err(|_| Error::BundleFailed)?;
    let excluded = public_files(&req.base)?;
    tar_bundle(ctx, req, &dir, &excluded, cancel)?;
    let action = ctx.action();
    let limits = ProcessLimits {
        timeout: UPDATE_TIMEOUT,
        max_stdout_bytes: 0,
        max_stderr_bytes: MAX_OUTPUT,
    };
    let bundle_dir = ctx.backup_path.join(&dir);
    let mut databases = Vec::new();
    for (index, site) in sites.iter().enumerate() {
        let base = req.base.for_site(site.host.clone());
        let connection = drupal_action::read_db_connection(&action, &base, cancel)?
            .ok_or(Error::UnsupportedDatabase)?;
        let name = format!("database-{index}.sql");
        let file = ctx
            .backup_root
            .create_new_file(&rel(format!("{dir}/{name}")))
            .map_err(|_| Error::BundleFailed)?;
        update_db::dump(ctx.docker_program, &connection, file, &limits, cancel).map_err(
            |error| match error {
                update_db::DbError::Run(error) => Error::Run(error),
                update_db::DbError::Failed(_) => Error::BundleFailed,
            },
        )?;
        let (_, sha256) = sha256_file(&bundle_dir.join(&name)).map_err(Error::Io)?;
        databases.push(BundleDatabase {
            site: site.clone(),
            sha256,
        });
    }
    let (_, files_sha256) = sha256_file(&bundle_dir.join("files.tar.gz")).map_err(Error::Io)?;
    let manifest = Manifest {
        version: 1,
        operation: req.operation().into(),
        request_id: req.request_id.to_string(),
        project_root: req.root().display().to_string(),
        document_root: req.base.document_root_str(),
        created_at_unix_secs: unix_now_secs(),
        previous_maintenance_mode: false,
        versions_before: versions_before.clone(),
        files_sha256,
        database_sha256: String::new(),
        site: None,
        databases,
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

fn apply(
    ctx: &Context<'_>,
    req: &Request,
    sites: &[ProjectSite],
    names: &[String],
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, String>, String> {
    let action = ctx.action();
    let step = |label: &str, result: Result<(), Error>| {
        result.map_err(|error| format!("{label}: {}", error.protocol().1))
    };
    step("composer update", composer_update(ctx, req, names, cancel))?;
    record(ctx, req.request_id, Step::ComposerDone);
    for site in sites {
        let base = req.base.for_site(site.host.clone());
        let label = format!("database updates of {}", site.directory);
        step(
            &label,
            drush(&action, &base, &["updatedb"], UPDATE_TIMEOUT, cancel)
                .map(|_| ())
                .map_err(Error::from),
        )?;
    }
    record(ctx, req.request_id, Step::DatabaseUpdated);
    for site in sites {
        let base = req.base.for_site(site.host.clone());
        let label = format!("cache rebuild of {}", site.directory);
        step(
            &label,
            drush(&action, &base, &["cache:rebuild"], RUN_TIMEOUT, cancel)
                .map(|_| ())
                .map_err(Error::from),
        )?;
    }
    let after = locked_versions(req.root()).map_err(|_| "composer.lock unreadable".to_owned())?;
    let core = (req.kind == Kind::Core)
        .then(|| after.get("drupal/core").cloned())
        .flatten();
    for site in sites {
        let base = req.base.for_site(site.host.clone());
        probe(ctx, &base, core.as_deref(), true, cancel)
            .map_err(|why| format!("{}: {why}", site.directory))?;
    }
    record(ctx, req.request_id, Step::Probed);
    Ok(after)
}

pub(super) fn run(
    ctx: &Context<'_>,
    req: &Request,
    before: &BTreeMap<String, String>,
    names: &[String],
    cancel: &CancellationToken,
) -> Result<UpdateResult, Error> {
    let action = ctx.action();
    let sites = enumerate(ctx, req, cancel)?;
    let watched = watched_versions(before, names);
    prune_bundles(ctx, req.request_id);
    bundle(ctx, req, &sites, &watched, cancel)?;

    // From here a failure is rolled back by the engine, for every site.
    let unlocked = unlock_default_site(req);
    let attempt = (|| {
        for site in sites.iter().filter(|site| !site.previous_maintenance) {
            let base = req.base.for_site(site.host.clone());
            drupal_action::set_maintenance(&action, &base, true, cancel)
                .map_err(|e| format!("maintenance: {}", Error::from(e).protocol().1))?;
        }
        record(ctx, req.request_id, Step::MaintenanceOn);
        apply(ctx, req, &sites, names, cancel)
    })();
    relock_default_site(unlocked);
    let restore_cancel = CancellationToken::default();
    match attempt {
        Ok(after) => {
            for site in sites.iter().filter(|site| !site.previous_maintenance) {
                let base = req.base.for_site(site.host.clone());
                drupal_action::set_maintenance(&action, &base, false, &restore_cancel).map_err(
                    |_| {
                        Error::RecoveryRequired(format!(
                            "the update succeeded but maintenance mode of {} could not be \
                             turned off",
                            site.directory
                        ))
                    },
                )?;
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
                sites,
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
                sites,
                completed_at_unix_secs: unix_now_secs(),
            })
        }
    }
}
