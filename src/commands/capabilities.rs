use serde::Serialize;

use crate::protocol::{Response, ResponseBuildError};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CapabilitiesResult {
    operations: &'static [&'static str],
    output_formats: [&'static str; 1],
    features: Features,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Features {
    json_lines_progress: bool,
    cancellation: bool,
    mutations: bool,
    /// The `ops-engine agent <sub>` helper commands this engine has.
    agent_helpers: &'static [&'static str],
    /// `site.changeLog.append`/`list` exist and the engine journals its own
    /// `engine.*` and `site.deploy`/`rollback`/`renameManifest`/`unenroll`
    /// operations (`source: "engine"`).
    change_log: bool,
    /// The `cms` values `site.adminUsers`/`site.adminLogin` accept. Clients
    /// show the one-time login only for a listed CMS; an engine without this
    /// field supports WordPress only.
    admin_login_cms: &'static [&'static str],
    /// `wordpress.clone` accepts `stagingDefaults` (a closed list of safety
    /// settings applied to the copy). Without this field the engine rejects
    /// the key, so clients send it only when this is true.
    clone_staging_defaults: bool,
    clone_mailpit: bool,
    /// `drupal.updateDb` backs the database up first and wraps the run in
    /// maintenance mode, restoring the previous mode afterwards. Clients may
    /// then drop their own reminder to back up.
    drupal_update_db_safety: bool,
    /// `drupal.watchdog` accepts `site` (`{host, directory}`) for a multisite
    /// project and answers with the verified site. Without this field the
    /// engine rejects the key.
    drupal_watchdog_site: bool,
    /// `drupal.updateCore`, `drupal.updatePackages` and `drupal.restoreUpdate`
    /// accept `site` (`{host, directory}`) for one site of a multisite
    /// project and report it in the result. Without this field the engine
    /// rejects the key.
    drupal_update_site: bool,
    /// `drupal.updateCore` and `drupal.updatePackages` accept
    /// `scope: "project"` (every site of a multisite project together, with
    /// `planOnly` to list them) and a multisite update that names one `site`
    /// is refused. Without this field the engine rejects the keys.
    drupal_update_project: bool,
    /// `cms.clearCache` accepts the kinds `shopware`, `prestashop`, `pimcore`,
    /// `craft`, `typo3`, `flarum`, `magento`, `grav`, `concrete`, `moodle`,
    /// `matomo` and `phpbb` besides `laravel`. Without this field the engine
    /// rejects them.
    cms_clear_cache_kinds: bool,
    /// `cms.maintenance` accepts the kind `magento` (flag file
    /// `var/.maintenance.flag`). Without this field the engine rejects it.
    cms_maintenance_magento: bool,
    /// `cms.maintenance` accepts the kind `craft`.
    cms_maintenance_craft: bool,
    /// `drupal.cacheRebuild` accepts `site` (`{host, directory}`) for one site
    /// of a multisite project. Without this field the engine rejects the key.
    drupal_cache_rebuild_site: bool,
    /// `drupal.cronRun` and `drupal.maintenance` accept `site` like
    /// `drupal.cacheRebuild`. Without this field the engine rejects the key.
    drupal_cron_maintenance_site: bool,
    /// `joomla.updateCore` accepts `allowMajor` to confirm an update to the
    /// next major version. Without this field the engine rejects the key.
    joomla_update_major: bool,
    /// `wordpress.rotateDebugLog` accepts `--compress` (gzip of the rotated
    /// copy). An engine without this field rejects the flag.
    debug_log_gzip: bool,
    /// `wordpress.migrateImport` accepts `application` in its plan and imports
    /// these applications; without this field it imports WordPress only.
    backup_import_applications: &'static [&'static str],
    /// `site.importArchive` accepts the `preserveWordpressConfig` plan field.
    site_archive_preserve_wordpress_config: bool,
    /// `panelState.put` accepts `backupJobs` in the server settings. An
    /// engine without this field rejects the key, so clients send it only when
    /// this is true.
    panel_state_backup_jobs: bool,
    panel_state_operational_records: bool,
    content_recovery_evidence: bool,
    /// The sensitive-path catalog `ingress.applyAdminPaths` accepts, per site
    /// kind. Absent on an engine without the operation.
    admin_paths: Vec<AdminPathsKind>,
    /// `ingress.applyAdminPaths` accepts an allowlist and Basic auth together
    /// and a `rateLimit` (enforced by the brute-force guard agent). Without
    /// this field it takes exactly one `mode`.
    admin_paths_combined: bool,
    /// `security.affected` matches carry the rule's replacement image, digest
    /// and platforms, and `security.dockerImageReplace` exists.
    security_image_replace: bool,
    /// `wordpress.cleanup` knows `revisionsKeep` and `preview` (with `keep`).
    wordpress_cleanup_keep: bool,
    /// `wordpress.cleanup` `revisionsKeep` dumps the database to the backup
    /// root first and stops if the dump fails.
    wordpress_cleanup_snapshot: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminPathsKind {
    kind: &'static str,
    paths: Vec<AdminPathsEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminPathsEntry {
    id: &'static str,
    patterns: &'static [&'static str],
    public_exceptions: &'static [&'static str],
}

fn admin_paths_catalog() -> Vec<AdminPathsKind> {
    crate::ingress::admin_paths::CATALOG
        .iter()
        .map(|kind| AdminPathsKind {
            kind: kind.kind,
            paths: kind
                .entries
                .iter()
                .map(|entry| AdminPathsEntry {
                    id: entry.id,
                    patterns: entry.paths,
                    public_exceptions: entry.except,
                })
                .collect(),
        })
        .collect()
}

/// Every protocol operation this engine implements, as `capabilities`
/// reports them. Agents' `requires_ops` are checked against this list.
pub const OPERATIONS: &[&str] = &[
    "version",
    "capabilities",
    "doctor",
    "operation.status",
    "operation.resourceStatus",
    "operation.list",
    "operation.incomplete",
    "backup.delete",
    "backup.verifyLocal",
    #[cfg(target_os = "linux")]
    "backup.lockStatus",
    "backup.discardPartial",
    "backup.recoverConfig",
    "backup.importRemote",
    #[cfg(unix)]
    "backup.probeRemoteWrite",
    "backup.installRclone",
    "backup.createDatabase",
    "backup.scheduleDatabase",
    "backup.unscheduleDatabase",
    "backup.listScheduledDatabase",
    "backup.runScheduledDatabase",
    "backup.activateConfig",
    "backup.triggerNow",
    "site.list",
    "site.deploy",
    "site.recoverDeployment",
    "site.create",
    "site.recoverCreate",
    "site.delete",
    "site.resumeDelete",
    "site.publishStatic",
    "site.staticStatus",
    "site.recoverStatic",
    "site.rollback",
    "site.moveRoot",
    "site.prepareRoot",
    "site.removeRoot",
    "site.releaseRoot",
    "site.renameManifest",
    "releases.prune",
    "site.enroll",
    "site.unenroll",
    "site.allocateIdentity",
    "site.releaseIdentity",
    "site.updateIdentity",
    "site.renameIdentity",
    "engine.install",
    "engine.rollback",
    "ingress.activateConfig",
    "ingress.park",
    "ingress.unpark",
    "ingress.removeRoute",
    "ingress.setEnabled",
    "ingress.applyBans",
    "ingress.applyAdminPaths",
    "ingress.reconcile",
    "runtime.activateConfig",
    "runtime.patchStatus",
    "runtime.patchUpdate",
    "runtime.setPatchWindow",
    "runtime.runPatchWindow",
    "runtime.patchWindowStatus",
    "runtime.removeConfig",
    "runtime.reconcile",
    "cron.installTab",
    "db.restore",
    "db.restoreProtected",
    "db.restoreRecoveryInfo",
    "db.recoverRestore",
    "db.export",
    "db.provisionMariaDb",
    "db.dropMariaDb",
    "db.dropMariaDbUser",
    "db.ensureReadonlyUser",
    "db.revokeReadonlyUser",
    "db.clearMariaSlowLog",
    "db.configureMariaSlowLog",
    "db.deleteValkeyKey",
    "db.flushValkeyDb",
    "db.flushAllValkey",
    "db.provisionValkeySite",
    "db.revokeValkeySite",
    "db.flushValkeySite",
    "db.renameValkeySite",
    "db.provisionPostgres",
    "db.dropPostgres",
    "db.provisionPostgresUser",
    "db.dropPostgresUser",
    "db.migrateMariadbLine",
    "dbTool.converge",
    "dbTool.remove",
    "compose.activateConfig",
    "meilisearch.upgrade",
    "meilisearch.cleanup",
    "permissions.fixOwnership",
    "permissions.fixWorldWritable",
    "wordpress.cleanup",
    "application.install",
    "wordpress.install",
    "wordpress.import",
    "wordpress.clone",
    "joomla.clone",
    "joomla.clearCache",
    "joomla.restoreUpdate",
    "joomla.updateCore",
    "nextcloud.restoreUpdate",
    "nextcloud.updateCore",
    "drupal.clone",
    "wordpress.migrateExport",
    "wordpress.migrateDiscard",
    "wordpress.migrateImport",
    "site.inspectBackup",
    "wordpress.restoreUpdate",
    "wordpress.updateCore",
    "wordpress.updatePlugins",
    "wordpress.updateThemes",
    "wordpress.rotateCredentials",
    "wordpress.multisiteDeleteSite",
    "wordpress.dropTables",
    "wordpress.boundedAction",
    // The typed replacements for free-form `wp:cli` mutations
    // (cache/rewrite flush, salts, cron, config flags,
    // maintenance, users, search-replace, site URL, plugin
    // install), carried by `wordpress.boundedAction`.
    "wordpress.typedActions",
    "wordpress.setSmtpRelay",
    "wordpress.setValkeyAccess",
    "wordpress.rotateDebugLog",
    "cms.clearCache",
    "cms.maintenance",
    "cms.safeMode",
    "node.build",
    "node.deployApp",
    "node.setCompanions",
    "node.compiledApp",
    "node.clearBuildCache",
    "node.appStatus",
    "node.restartApp",
    "node.removeApp",
    "node.cloneApp",
    "node.recoverClones",
    "drupal.automatedCron",
    "drupal.cacheRebuild",
    "drupal.cronRun",
    "drupal.installDrush",
    "drupal.maintenance",
    "drupal.restoreUpdate",
    "drupal.updateCore",
    "drupal.updateDb",
    "drupal.updatePackages",
    "drupal.watchdog",
    "security.affected",
    "security.baselineAccept",
    "security.baselineCapture",
    "security.baselineCompare",
    "security.baselinePrune",
    "security.dockerImageReplace",
    "security.setAutomatic",
    "security.runAutomatic",
    "security.automaticStatus",
    "security.history",
    "security.refresh",
    "security.setPolicy",
    "security.status",
    "tool.install",
    "tool.remove",
    "tool.status",
    "agent.activateBruteforceConfig",
    "agent.install",
    "agent.installFromRegistry",
    "agent.approve",
    "agent.unapprove",
    "agent.remove",
    "agent.bruteforceUnban",
    "agent.run",
    "agent.configure",
    "agent.validate",
    "system.activateAutoupdatesConfig",
    "system.installAutoupdates",
    "system.installBasePackages",
    "system.installNetdata",
    "system.installDocker",
    "system.grantDockerAccess",
    "system.startDocker",
    "system.signalProcess",
    "system.removeAuthorizedKey",
    "system.addAuthorizedKey",
    "system.updatesStatus",
    "system.updatesCheck",
    "system.updatesApply",
    "system.createSwap",
    "system.deleteSwap",
    "system.resizeSwap",
    "stack.deploy",
    "stack.recoverDeploy",
    "stack.reloadCaddy",
    "stack.stopIdleRuntime",
    "stack.ensureRuntime",
    "stack.ensureDataService",
    "stack.stopDataService",
    "stack.reloadWorkers",
    "stack.flushFpc",
    "stack.writeSiteService",
    "stack.activateSiteConfig",
    "stack.setSiteAppProfile",
    "stack.setSitePhpIni",
    "stack.readSitePhpIni",
    "stack.setSiteStaticCache",
    "stack.readSiteStaticCache",
    "stack.removeSiteService",
    "docker.prune",
    "docker.containerAction",
    "docker.setLimits",
    "docker.network",
    "docker.imagePull",
    "docker.imageRemove",
    "docker.volumeRemove",
    "site.writeEnvFile",
    "site.writeFile",
    "site.quarantineFile",
    "site.phpInfoSession",
    "site.probe",
    "site.setErrorPages",
    "site.exportArchive",
    "site.importArchive",
    "site.inspectArchive",
    "site.discardArchive",
    "site.reconcile",
    "site.recoverContent",
    "site.migrateRuntime",
    "system.service",
    "system.setSshdHardening",
    "compose.action",
    "compose.remove",
    "site.changeLog.append",
    "site.changeLog.list",
    "site.adminUsers",
    "site.adminLogin",
    "panelState.get",
    "panelState.put",
    "panelState.retire",
    "panelState.historyList",
    "panelState.historyAppend",
];

/// CMS kinds the one-time admin login supports.
pub const ADMIN_LOGIN_CMS: &[&str] = &["wordpress", "joomla", "drupal"];

pub fn run() -> Result<Response, ResponseBuildError> {
    Response::success(
        "capabilities",
        CapabilitiesResult {
            operations: OPERATIONS,
            output_formats: ["json"],
            features: Features {
                json_lines_progress: false,
                cancellation: false,
                mutations: true,
                agent_helpers: crate::agent_lifecycle::AGENT_HELPERS,
                change_log: cfg!(unix),
                admin_login_cms: ADMIN_LOGIN_CMS,
                clone_staging_defaults: true,
                clone_mailpit: true,
                drupal_update_db_safety: true,
                drupal_watchdog_site: true,
                drupal_update_site: true,
                drupal_update_project: true,
                cms_clear_cache_kinds: true,
                cms_maintenance_magento: true,
                cms_maintenance_craft: true,
                drupal_cache_rebuild_site: true,
                drupal_cron_maintenance_site: true,
                joomla_update_major: true,
                debug_log_gzip: true,
                backup_import_applications: &["wordpress", "joomla", "drupal"],
                site_archive_preserve_wordpress_config: cfg!(unix),
                panel_state_backup_jobs: cfg!(unix),
                panel_state_operational_records: cfg!(unix),
                content_recovery_evidence: true,
                admin_paths: admin_paths_catalog(),
                admin_paths_combined: true,
                security_image_replace: true,
                wordpress_cleanup_keep: true,
                wordpress_cleanup_snapshot: true,
            },
        },
    )
}
