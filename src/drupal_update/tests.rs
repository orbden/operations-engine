use super::*;
use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

const ID: &str = "123e4567-e89b-12d3-a456-426614174000";

fn managed(directory: &Path) -> ManagedRoot {
    ManagedRoot::open(&crate::site::TrustedRoot::parse(directory).unwrap()).unwrap()
}

fn plan(root: &str, extra: &str) -> String {
    format!(
        r#"{{"container":"runtime-1","projectRoot":"{root}","documentRoot":"{root}/web","uid":1000,"gid":1000{extra}}}"#
    )
}

#[test]
fn parse_accepts_each_kind_and_normalises_packages() {
    assert!(Request::parse("update-core", &plan("/var/www/s", ""), ID, None).is_ok());
    let req = Request::parse(
        "update-packages",
        &plan(
            "/var/www/s",
            r#","packages":["drupal/token","drupal/pathauto","drupal/token"]"#,
        ),
        ID,
        None,
    )
    .unwrap();
    assert_eq!(req.packages, ["drupal/pathauto", "drupal/token"]);
    assert!(
        Request::parse(
            "restore-update",
            &plan("/var/www/s", &format!(r#","recoveryId":"{ID}""#)),
            ID,
            None
        )
        .is_ok()
    );
}

#[test]
fn parse_refuses_what_is_not_a_bounded_package_or_the_wrong_shape() {
    let packages = |list: &str| {
        Request::parse(
            "update-packages",
            &plan("/var/www/s", &format!(r#","packages":{list}"#)),
            ID,
            None,
        )
        .err()
    };
    for bad in [
        r#"[]"#,
        r#"["drupal/core"]"#,
        r#"["drupal/core-recommended"]"#,
        r#"["token"]"#,
        r#"["Drupal/Token"]"#,
        r#"["drupal/token --no-scripts"]"#,
        r#"["drupal/*"]"#,
        r#"["-x/y"]"#,
        r#"["a/b/c"]"#,
    ] {
        assert_eq!(packages(bad), Some(RequestError::InvalidPackage), "{bad}");
    }
    let many = format!(
        "[{}]",
        (0..129)
            .map(|n| format!(r#""v/p{n}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(packages(&many), Some(RequestError::InvalidPackage));
    // a version, a command or packages on the core operation are shape errors
    for (kind, extra) in [
        ("update-core", r#","packages":["drupal/token"]"#),
        ("update-core", r#","version":"10.3.1""#),
        ("update-packages", ""),
        ("restore-update", ""),
        ("restore-update", r#","recoveryId":"nope""#),
        ("run-composer", ""),
    ] {
        assert!(
            Request::parse(kind, &plan("/var/www/s", extra), ID, None).is_err(),
            "{kind} {extra}"
        );
    }
    assert!(Request::parse("update-core", &plan("web/../x", ""), ID, None).is_err());
}

struct Fixture {
    dir: tempfile::TempDir,
    root: PathBuf,
}

use std::path::PathBuf;

fn fixture(lock: &str, json: &str, multisite: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    fs::create_dir_all(root.join("web")).unwrap();
    fs::write(root.join("composer.lock"), lock).unwrap();
    fs::write(root.join("composer.json"), json).unwrap();
    fs::create_dir_all(dir.path().join("composer/current")).unwrap();
    fs::write(dir.path().join("composer/current/composer.phar"), "").unwrap();
    let docker = dir.path().join("fake-docker");
    // Everything succeeds, except the multisite probe on a multisite site;
    // the log shows which mutating commands ran.
    fs::write(
        &docker,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\ncase \"$*\" in *sites.php*) {multi} ;; esac\nexit 0\n",
            log = dir.path().join("docker.log").display(),
            multi = if multisite { "exit 3" } else { "exit 0" },
        ),
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    Fixture { dir, root }
}

fn run_request(fx: &Fixture, kind: &str, extra: &str) -> Result<UpdateResult, Error> {
    run_request_as(fx, kind, extra, ID)
}

fn run_request_as(fx: &Fixture, kind: &str, extra: &str, id: &str) -> Result<UpdateResult, Error> {
    let state_dir = fx.dir.path().join("state");
    let backup_dir = fx.dir.path().join("backups");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();
    let state = managed(&state_dir);
    let backups = managed(&backup_dir);
    let docker = fx.dir.path().join("fake-docker");
    let ctx = Context {
        engine_state: &state,
        docker_program: docker.to_str().unwrap(),
        tar_program: "tar",
        tools_dir: fx.dir.path(),
        backup_root: &backups,
        backup_path: &backup_dir,
    };
    let req = Request::parse(kind, &plan(fx.root.to_str().unwrap(), extra), id, None).unwrap();
    execute(&ctx, &req, &CancellationToken::default())
}

fn docker_log(fx: &Fixture) -> String {
    fs::read_to_string(fx.dir.path().join("docker.log")).unwrap_or_default()
}

const LOCK: &str = r#"{"packages":[{"name":"drupal/core","version":"10.3.1"},{"name":"drupal/token","version":"v1.14.0"}],"packages-dev":[]}"#;
const JSON: &str = r#"{"require":{"drupal/core-recommended":"^10.3","drupal/token":"^1.14"}}"#;

#[test]
fn a_multisite_project_is_refused_before_anything_changes() {
    let fx = fixture(LOCK, JSON, true);
    let error = run_request(&fx, "update-core", "").unwrap_err();
    assert!(matches!(error, Error::Multisite), "{error:?}");
    let log = docker_log(&fx);
    assert!(!log.contains("composer.phar"), "{log}");
    assert!(!log.contains("maintenance_mode 1"), "{log}");
    assert!(!fx.dir.path().join("backups/drupal-updates").exists());
}

#[test]
fn a_package_that_is_not_locked_is_refused() {
    let fx = fixture(LOCK, JSON, false);
    let error =
        run_request(&fx, "update-packages", r#","packages":["drupal/pathauto"]"#).unwrap_err();
    assert!(matches!(error, Error::PackageNotInstalled(name) if name == "drupal/pathauto"));
    assert!(docker_log(&fx).is_empty());
}

#[test]
fn core_needs_a_required_core_package_and_a_readable_lock() {
    let fx = fixture(LOCK, r#"{"require":{"drupal/token":"^1"}}"#, false);
    assert!(matches!(
        run_request(&fx, "update-core", "").unwrap_err(),
        Error::NoCorePackages
    ));
    let fx = fixture("not json", JSON, false);
    assert!(matches!(
        run_request(&fx, "update-core", "").unwrap_err(),
        Error::LockUnreadable
    ));
}

#[test]
fn restoring_without_a_bundle_or_with_a_tampered_one_changes_nothing() {
    let fx = fixture(LOCK, JSON, false);
    let extra = format!(r#","recoveryId":"{ID}""#);
    assert!(matches!(
        run_request(&fx, "restore-update", &extra).unwrap_err(),
        Error::BundleMissing
    ));
    // A manifest whose checksums do not match the files.
    let bundle = fx.dir.path().join("backups/drupal-updates").join(ID);
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("files.tar.gz"), "x").unwrap();
    fs::write(bundle.join("database.sql"), "y").unwrap();
    let manifest = Manifest {
        version: 1,
        operation: CORE.into(),
        request_id: ID.into(),
        project_root: fx.root.display().to_string(),
        document_root: format!("{}/web", fx.root.display()),
        created_at_unix_secs: 0,
        previous_maintenance_mode: false,
        versions_before: BTreeMap::new(),
        files_sha256: "0".repeat(64),
        database_sha256: "0".repeat(64),
        site: None,
        databases: Vec::new(),
        excluded: None,
    };
    fs::write(
        bundle.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(fx.root.join("keep"), "mine").unwrap();
    assert!(matches!(
        run_request_as(
            &fx,
            "restore-update",
            &extra,
            "123e4567-e89b-12d3-a456-426614174001"
        )
        .unwrap_err(),
        Error::BundleCorrupt
    ));
    assert_eq!(fs::read_to_string(fx.root.join("keep")).unwrap(), "mine");
}

#[test]
fn locked_versions_strip_the_v_prefix() {
    let fx = fixture(LOCK, JSON, false);
    let versions = locked_versions(&fx.root).unwrap();
    assert_eq!(versions["drupal/token"], "1.14.0");
    assert_eq!(versions["drupal/core"], "10.3.1");
}

#[test]
fn bundles_older_than_a_week_are_pruned_and_fresh_ones_kept() {
    let fx = fixture(LOCK, JSON, false);
    let backups = fx.dir.path().join("backups");
    let old = backups.join("drupal-updates/old-one");
    let fresh = backups.join("drupal-updates/fresh-one");
    fs::create_dir_all(&old).unwrap();
    fs::create_dir_all(&fresh).unwrap();
    fs::write(old.join("files.tar.gz"), "x").unwrap();
    let eight_days = SystemTime::now() - std::time::Duration::from_secs(8 * 24 * 3600);
    fs::File::open(&old)
        .unwrap()
        .set_modified(eight_days)
        .unwrap();
    let managed = managed(&backups);
    let state_dir = fx.dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state = self::managed(&state_dir);
    let ctx = Context {
        engine_state: &state,
        docker_program: "docker",
        tar_program: "tar",
        tools_dir: fx.dir.path(),
        backup_root: &managed,
        backup_path: &backups,
    };
    prune_bundles(&ctx, RequestId::parse(ID).unwrap());
    assert!(!old.exists());
    assert!(fresh.exists());
}

#[test]
fn a_read_only_default_site_is_unlocked_for_the_run_and_put_back() {
    let fx = fixture(LOCK, JSON, false);
    let default = fx.root.join("web/sites/default");
    fs::create_dir_all(&default).unwrap();
    fs::set_permissions(&default, fs::Permissions::from_mode(0o555)).unwrap();
    let req = Request::parse(
        "update-core",
        &plan(fx.root.to_str().unwrap(), ""),
        ID,
        None,
    )
    .unwrap();
    let saved = unlock_default_site(&req);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&default), 0o755);
    relock_default_site(saved);
    assert_eq!(mode(&default), 0o555);
    // Already writable: nothing to restore.
    fs::set_permissions(&default, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(unlock_default_site(&req).is_none());
    assert_eq!(mode(&default), 0o775);
}

#[test]
fn the_step_journal_is_appended_in_order_and_holds_only_step_names() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(backups.join(format!("drupal-updates/{ID}"))).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let (managed_backups, state) = (managed(&backups), managed(&state_dir));
    let ctx = Context {
        engine_state: &state,
        docker_program: "docker",
        tar_program: "tar",
        tools_dir: dir.path(),
        backup_root: &managed_backups,
        backup_path: &backups,
    };
    let id = RequestId::parse(ID).unwrap();
    record(&ctx, id, Step::Bundled);
    record(&ctx, id, Step::ComposerDone);
    let text = fs::read_to_string(backups.join(format!("drupal-updates/{ID}/steps.json"))).unwrap();
    let journal: steps::Journal = serde_json::from_str(&text).unwrap();
    let names: Vec<Step> = journal.steps.iter().map(|e| e.step).collect();
    assert_eq!(names, [Step::Bundled, Step::ComposerDone]);
    assert!(!text.contains('/'), "no paths in the journal: {text}");
}

const OLDER_ID: &str = "123e4567-e89b-12d3-a456-426614174009";

/// A fake docker that also answers the two Drush calls a rollback needs.
fn answering_docker(fx: &Fixture) {
    let docker = fx.dir.path().join("fake-docker");
    fs::write(
        &docker,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\ncase \"$*\" in\n\
             *sql:conf*) echo '{{\"driver\":\"mysql\",\"host\":\"db1\",\"username\":\"u\",\"password\":\"p\",\"database\":\"d\"}}' ;;\n\
             *status*) echo '{{\"bootstrap\":\"Successful\"}}' ;;\nesac\nexit 0\n",
            log = fx.dir.path().join("docker.log").display(),
        ),
    )
    .unwrap();
}

/// A complete bundle of the fixture project as it is now, with the given
/// steps in its journal and, if asked, an in-progress transaction.
fn bundle_of_now(fx: &Fixture, id: &str, steps: &[Step], transaction: bool) {
    let backups = fx.dir.path().join("backups");
    let bundle = backups.join("drupal-updates").join(id);
    fs::create_dir_all(&bundle).unwrap();
    let status = std::process::Command::new("tar")
        .args(["-C", fx.root.to_str().unwrap(), "-czf"])
        .arg(bundle.join("files.tar.gz"))
        .arg(".")
        .status()
        .unwrap();
    assert!(status.success());
    fs::write(bundle.join("database.sql"), "SELECT 1;").unwrap();
    let manifest = Manifest {
        version: 1,
        operation: CORE.into(),
        request_id: id.into(),
        project_root: fx.root.display().to_string(),
        document_root: format!("{}/web", fx.root.display()),
        created_at_unix_secs: 1,
        previous_maintenance_mode: false,
        versions_before: BTreeMap::new(),
        files_sha256: sha256_file(&bundle.join("files.tar.gz")).unwrap().1,
        database_sha256: sha256_file(&bundle.join("database.sql")).unwrap().1,
        site: None,
        databases: Vec::new(),
        excluded: None,
    };
    fs::write(
        bundle.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let managed_backups = managed(&backups);
    let state = fx.dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let ctx = Context {
        engine_state: &managed(&state),
        docker_program: "docker",
        tar_program: "tar",
        tools_dir: fx.dir.path(),
        backup_root: &managed_backups,
        backup_path: &backups,
    };
    let request_id = RequestId::parse(id).unwrap();
    for step in steps {
        record(&ctx, request_id, *step);
    }
    if transaction {
        let hash = crate::transaction::resource_lock::canonical_hash(&fx.root);
        let scope_dir = state.join(format!("drupal-update/{hash}"));
        for child in ["locks", "transactions", "audit"] {
            fs::create_dir_all(scope_dir.join(child)).unwrap();
        }
        let scope = managed(&scope_dir);
        let record = crate::transaction::state::TransactionState::start(request_id, None, CORE);
        state::create(
            &scope,
            &SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap(),
            &record,
        )
        .unwrap();
    }
}

fn last_step(fx: &Fixture, id: &str) -> String {
    let text = fs::read_to_string(
        fx.dir
            .path()
            .join(format!("backups/drupal-updates/{id}/steps.json")),
    )
    .unwrap();
    let journal: steps::Journal = serde_json::from_str(&text).unwrap();
    format!("{:?}", journal.last().unwrap())
}

fn transaction_status(fx: &Fixture, id: &str) -> TransactionStatus {
    let hash = crate::transaction::resource_lock::canonical_hash(&fx.root);
    let scope = managed(&fx.dir.path().join(format!("state/drupal-update/{hash}")));
    state::load(
        &scope,
        &SiteRelativePath::parse(format!("transactions/{id}.json")).unwrap(),
    )
    .unwrap()
    .status
}

const NOT_LOCKED: &str = r#","packages":["drupal/not-locked"]"#;

#[test]
fn the_next_request_rolls_back_an_update_that_died_half_way() {
    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(
        &fx,
        OLDER_ID,
        &[Step::Bundled, Step::MaintenanceOn, Step::ComposerDone],
        true,
    );
    // What the interrupted update did to the site.
    fs::write(fx.root.join("added-by-update"), "x").unwrap();

    let error = run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
    assert!(matches!(error, Error::PackageNotInstalled(_)), "{error:?}");

    assert!(!fx.root.join("added-by-update").exists(), "files are back");
    assert!(fx.root.join("composer.lock").is_file());
    assert_eq!(last_step(&fx, OLDER_ID), "RolledBack");
    assert_eq!(transaction_status(&fx, OLDER_ID), TransactionStatus::Failed);
}

#[test]
fn restoring_the_bundle_of_a_dead_run_closes_its_record() {
    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(&fx, OLDER_ID, &[Step::Bundled, Step::ComposerDone], true);
    let asked = format!(r#","recoveryId":"{OLDER_ID}""#);
    run_request(&fx, "restore-update", &asked).unwrap();
    assert_eq!(transaction_status(&fx, OLDER_ID), TransactionStatus::Failed);
}

#[test]
fn a_finished_or_rolled_back_update_is_left_alone() {
    for last in [Step::Finished, Step::RolledBack] {
        let fx = fixture(LOCK, JSON, false);
        answering_docker(&fx);
        bundle_of_now(&fx, OLDER_ID, &[Step::Bundled, last], false);
        fs::write(fx.root.join("later-change"), "x").unwrap();
        run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
        assert!(fx.root.join("later-change").exists(), "{last:?}");
    }
}

#[test]
fn an_update_without_a_journal_is_rolled_back_only_if_its_transaction_never_finished() {
    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(&fx, OLDER_ID, &[], false);
    fs::write(fx.root.join("later-change"), "x").unwrap();
    run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
    assert!(
        fx.root.join("later-change").exists(),
        "no transaction: left alone"
    );

    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(&fx, OLDER_ID, &[], true);
    fs::write(fx.root.join("later-change"), "x").unwrap();
    run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
    assert!(
        !fx.root.join("later-change").exists(),
        "interrupted: rolled back"
    );
}

#[test]
fn a_bundle_that_cannot_be_rolled_back_stops_the_request_and_changes_nothing() {
    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(&fx, OLDER_ID, &[Step::Bundled, Step::ComposerDone], true);
    fs::write(
        fx.dir
            .path()
            .join(format!("backups/drupal-updates/{OLDER_ID}/database.sql")),
        "tampered",
    )
    .unwrap();
    fs::write(fx.root.join("keep"), "mine").unwrap();
    let error = run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
    assert!(matches!(error, Error::RecoveryRequired(_)), "{error:?}");
    assert_eq!(fs::read_to_string(fx.root.join("keep")).unwrap(), "mine");
    assert_eq!(
        transaction_status(&fx, OLDER_ID),
        TransactionStatus::InProgress,
        "still open for the next attempt"
    );
}

#[test]
fn a_bundle_of_another_project_is_not_touched() {
    let fx = fixture(LOCK, JSON, false);
    answering_docker(&fx);
    bundle_of_now(&fx, OLDER_ID, &[Step::Bundled, Step::ComposerDone], false);
    let manifest_path = fx
        .dir
        .path()
        .join(format!("backups/drupal-updates/{OLDER_ID}/manifest.json"));
    let text = fs::read_to_string(&manifest_path)
        .unwrap()
        .replace(&fx.root.display().to_string(), "/var/www/other");
    fs::write(&manifest_path, text).unwrap();
    fs::write(fx.root.join("later-change"), "x").unwrap();
    run_request(&fx, "update-packages", NOT_LOCKED).unwrap_err();
    assert!(fx.root.join("later-change").exists());
    assert_eq!(last_step(&fx, OLDER_ID), "ComposerDone");
}

const SITE: &str = r#","site":{"host":"shop.test","directory":"shop"}"#;
const PROJECT: &str = r#","scope":"project""#;

#[test]
fn parse_validates_the_site_and_never_takes_free_text() {
    let ok = Request::parse("update-core", &plan("/var/www/s", SITE), ID, None).unwrap();
    assert_eq!(ok.base.site_host(), Some("shop.test"));
    for bad in [
        r#","site":{"host":"","directory":"shop"}"#,
        r#","site":{"host":"a b","directory":"shop"}"#,
        r#","site":{"host":"--root=/x","directory":"shop"}"#,
        r#","site":{"host":"a.com","directory":"../x"}"#,
        r#","site":{"host":"a.com","directory":"all"}"#,
        r#","site":{"host":"a.com"}"#,
        r#","site":{"host":"a.com","directory":"shop","uri":"x"}"#,
    ] {
        assert!(
            Request::parse("update-core", &plan("/var/www/s", bad), ID, None).is_err(),
            "{bad}"
        );
    }
    assert!(
        Request::parse("update-core", &plan("/var/www/s", ""), ID, None)
            .unwrap()
            .base
            .site_host()
            .is_none()
    );
}

/// A multisite project whose `sites.php` maps shop.test to `sites/shop`, with a
/// fake Drush that selects `sites/shop` using the given table prefix.
fn site_fixture(prefix: &str) -> Fixture {
    let fx = fixture(LOCK, JSON, true);
    fs::create_dir_all(fx.root.join("web/sites/shop")).unwrap();
    fs::write(
        fx.root.join("web/sites/sites.php"),
        "<?php\n$sites['shop.test'] = 'shop';\n",
    )
    .unwrap();
    let docker = fx.dir.path().join("fake-docker");
    fs::write(
        &docker,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\ncase \"$*\" in\n\
             *sites.php*) exit 3 ;;\n\
             *sql:conf*) echo '{{\"driver\":\"mysql\",\"host\":\"db1\",\"username\":\"u\",\"password\":\"p\",\"database\":\"d\",\"prefix\":\"{prefix}\"}}' ;;\n\
             *status*) echo '{{\"site\":\"sites/shop\",\"db-name\":\"d\",\"db-status\":\"Connected\",\"bootstrap\":\"Successful\"}}' ;;\nesac\nexit 0\n",
            log = fx.dir.path().join("docker.log").display(),
        ),
    )
    .unwrap();
    fx
}

#[test]
fn a_site_with_a_table_prefix_is_refused_before_anything_changes() {
    let fx = site_fixture("shop_");
    let error = run_request(&fx, "update-core", PROJECT).unwrap_err();
    assert!(matches!(error, Error::SiteDatabaseShared), "{error:?}");
    let log = docker_log(&fx);
    assert!(log.contains("--uri=shop.test"), "{log}");
    assert!(!log.contains("composer.phar"), "{log}");
    assert!(!fx.dir.path().join("backups/drupal-updates").exists());
}

#[test]
fn a_bundle_of_one_site_cannot_be_restored_as_another_or_as_none() {
    let fx = site_fixture("");
    let bundle = fx.dir.path().join("backups/drupal-updates").join(ID);
    fs::create_dir_all(&bundle).unwrap();
    let manifest = Manifest {
        version: 1,
        operation: CORE.into(),
        request_id: ID.into(),
        project_root: fx.root.display().to_string(),
        document_root: format!("{}/web", fx.root.display()),
        created_at_unix_secs: 0,
        previous_maintenance_mode: false,
        versions_before: BTreeMap::new(),
        files_sha256: "0".repeat(64),
        database_sha256: "0".repeat(64),
        site: Some(UpdateSite {
            host: "shop.test".into(),
            directory: "shop".into(),
            database: "d".into(),
            affects_all_sites: true,
            recovery_scope: "files and the database of this site".into(),
        }),
        databases: Vec::new(),
        excluded: None,
    };
    fs::write(
        bundle.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let other = "123e4567-e89b-12d3-a456-426614174002";
    let none = format!(r#","recoveryId":"{ID}""#);
    let error = run_request_as(&fx, "restore-update", &none, other).unwrap_err();
    assert!(matches!(error, Error::BundleSiteMismatch), "{error:?}");
    let wrong =
        format!(r#","recoveryId":"{ID}","site":{{"host":"other.test","directory":"shop"}}"#);
    let error = run_request_as(
        &fx,
        "restore-update",
        &wrong,
        "123e4567-e89b-12d3-a456-426614174003",
    )
    .unwrap_err();
    assert!(matches!(error, Error::BundleSiteMismatch), "{error:?}");
}

#[test]
fn one_site_of_a_multisite_cannot_be_updated_alone() {
    let fx = site_fixture("");
    let error = run_request(&fx, "update-core", SITE).unwrap_err();
    assert!(matches!(error, Error::UseProjectScope), "{error:?}");
    let error = run_request_as(
        &fx,
        "update-core",
        "",
        "123e4567-e89b-12d3-a456-426614174005",
    )
    .unwrap_err();
    assert!(matches!(error, Error::Multisite), "{error:?}");
    assert!(!docker_log(&fx).contains("composer.phar"));
    assert!(!fx.dir.path().join("backups/drupal-updates").exists());
}

#[test]
fn the_project_scope_is_validated_when_parsed() {
    for (kind, extra, ok) in [
        ("update-core", PROJECT, true),
        ("update-core", r#","scope":"project","planOnly":true"#, true),
        ("update-core", r#","scope":"all""#, false),
        ("update-core", r#","planOnly":true"#, false),
        ("update-core", &format!("{PROJECT}{SITE}"), false),
        (
            "restore-update",
            &format!(r#","recoveryId":"{ID}"{PROJECT}"#),
            false,
        ),
    ] {
        let got = Request::parse(kind, &plan("/var/www/s", extra), ID, None).is_ok();
        assert_eq!(got, ok, "{kind} {extra}");
    }
}

/// Three sites: `sites/default` (not in `sites.php`), `shop` (two hosts) and
/// `blog`. The fake Drush selects the site its `--uri` names, each with its
/// own database. A file `fail-blog-updatedb` in the temp dir makes the blog's
/// database update fail.
fn project_fixture() -> Fixture {
    let fx = fixture(LOCK, JSON, true);
    for dir in ["default", "shop", "blog"] {
        let site = fx.root.join("web/sites").join(dir);
        fs::create_dir_all(site.join("files")).unwrap();
        fs::write(site.join("settings.php"), "<?php\n").unwrap();
        fs::write(site.join("files/upload.txt"), format!("{dir} upload")).unwrap();
    }
    fs::write(
        fx.root.join("web/sites/sites.php"),
        "<?php\n$sites['shop.test'] = 'shop';\n$sites['www.shop.test'] = 'shop';\n$sites['blog.test'] = 'blog';\n",
    )
    .unwrap();
    let docker = fx.dir.path().join("fake-docker");
    fs::write(
        &docker,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$*\" in *sites.php*) exit 3 ;; esac\n\
             case \"$*\" in *--uri=blog.test\\ updatedb) [ -f '{dir}/fail-blog-updatedb' ] && exit 1 ;; esac\n\
             case \"$*\" in *--uri=shop.test*) site=shop ;; *--uri=blog.test*) site=blog ;; *) site=default ;; esac\n\
             prev=''; val=''; for a in \"$@\"; do [ \"$prev\" = system.maintenance_mode ] && val=$a; prev=$a; done\n\
             case \"$*\" in *updatedb:status*) exit 0 ;; esac\n\
             case \"$*\" in *state:set*) echo \"$val\" > '{dir}'/maint-$site; exit 0 ;; *state:get*) cat '{dir}'/maint-$site 2>/dev/null || echo 0; exit 0 ;; esac\n\
             case \"$*\" in\n\
             *sql:conf*) echo \"{{\\\"driver\\\":\\\"mysql\\\",\\\"host\\\":\\\"db1\\\",\\\"username\\\":\\\"u\\\",\\\"password\\\":\\\"p\\\",\\\"database\\\":\\\"${{site}}_db\\\",\\\"prefix\\\":\\\"\\\"}}\" ;;\n\
             *status*) echo \"{{\\\"site\\\":\\\"sites/$site\\\",\\\"db-name\\\":\\\"${{site}}_db\\\",\\\"db-status\\\":\\\"Connected\\\",\\\"bootstrap\\\":\\\"Successful\\\",\\\"drupal-version\\\":\\\"10.3.1\\\"}}\" ;;\nesac\nexit 0\n",
            log = fx.dir.path().join("docker.log").display(),
            dir = fx.dir.path().display(),
        ),
    )
    .unwrap();
    fx
}

#[test]
fn a_plan_lists_every_site_and_changes_nothing() {
    let fx = project_fixture();
    let result = run_request(&fx, "update-core", r#","scope":"project","planOnly":true"#).unwrap();
    assert_eq!(result.outcome, "planned");
    let listed: Vec<(&str, Option<&str>, &str)> = result
        .sites
        .iter()
        .map(|s| (s.directory.as_str(), s.host.as_deref(), s.database.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            ("blog", Some("blog.test"), "blog_db"),
            ("default", None, "default_db"),
            ("shop", Some("shop.test"), "shop_db"),
        ]
    );
    let log = docker_log(&fx);
    assert!(
        !log.contains("composer.phar") && !log.contains("updatedb\n"),
        "{log}"
    );
    assert!(!fx.dir.path().join("backups/drupal-updates").exists());
}

#[test]
fn a_project_with_a_site_that_cannot_be_confirmed_changes_nothing() {
    // A directory with a settings.php that sites.php does not map.
    let fx = project_fixture();
    fs::create_dir_all(fx.root.join("web/sites/stray")).unwrap();
    fs::write(fx.root.join("web/sites/stray/settings.php"), "<?php\n").unwrap();
    let error = run_request(&fx, "update-core", PROJECT).unwrap_err();
    assert!(
        matches!(error, Error::SiteNotMapped(ref d) if d == "stray"),
        "{error:?}"
    );
    // More sites than the limit.
    let fx = project_fixture();
    let mut map =
        String::from("<?php\n$sites['shop.test'] = 'shop';\n$sites['blog.test'] = 'blog';\n");
    for n in 0..11 {
        fs::create_dir_all(fx.root.join(format!("web/sites/s{n}"))).unwrap();
        map.push_str(&format!("$sites['s{n}.test'] = 's{n}';\n"));
    }
    fs::write(fx.root.join("web/sites/sites.php"), map).unwrap();
    let error = run_request(&fx, "update-core", PROJECT).unwrap_err();
    assert!(matches!(error, Error::TooManySites), "{error:?}");
    let log = docker_log(&fx);
    assert!(!log.contains("composer.phar"), "{log}");
    assert!(!fx.dir.path().join("backups/drupal-updates").exists());
}

#[test]
fn a_project_update_updates_every_site_and_saves_each_database() {
    let fx = project_fixture();
    let result = run_request(&fx, "update-core", PROJECT).unwrap();
    assert_eq!(result.outcome, "updated", "{result:?}");
    assert_eq!(result.sites.len(), 3);
    let log = docker_log(&fx);
    for uri in ["--uri=shop.test updatedb", "--uri=blog.test updatedb"] {
        assert!(log.contains(uri), "{uri}\n{log}");
    }
    assert!(
        log.lines()
            .any(|l| l.ends_with("--no-interaction updatedb")),
        "the default site: {log}"
    );
    let bundle = fx.dir.path().join("backups/drupal-updates").join(ID);
    for name in [
        "files.tar.gz",
        "database-0.sql",
        "database-1.sql",
        "database-2.sql",
        "manifest.json",
    ] {
        assert!(bundle.join(name).is_file(), "{name}");
    }
    // The sites' public files are not in the bundle.
    let listing = std::process::Command::new("tar")
        .arg("-tzf")
        .arg(bundle.join("files.tar.gz"))
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(listing.contains("settings.php"), "{listing}");
    assert!(!listing.contains("upload.txt"), "{listing}");
}

#[test]
fn a_failure_on_one_site_rolls_back_the_whole_project() {
    let fx = project_fixture();
    // Not a public files directory: saved with the code and put back by it.
    let private = fx.root.join("web/sites/default/private/files");
    fs::create_dir_all(&private).unwrap();
    fs::write(private.join("p.txt"), "private").unwrap();
    fs::write(fx.dir.path().join("fail-blog-updatedb"), "").unwrap();
    let result = run_request(&fx, "update-core", PROJECT).unwrap();
    assert_eq!(result.outcome, "rolledBack", "{result:?}");
    assert!(
        result.reason.as_deref().unwrap_or("").contains("blog"),
        "{result:?}"
    );
    let log = docker_log(&fx);
    // Every site's database was emptied and imported again, not only the one
    // that failed, and the sites' public files were left alone.
    assert!(log.matches("mariadb -uu shop_db").count() >= 2, "{log}");
    assert!(log.matches("mariadb -uu default_db").count() >= 2, "{log}");
    assert_eq!(
        fs::read_to_string(private.join("p.txt")).unwrap(),
        "private"
    );
    for dir in ["default", "shop", "blog"] {
        let upload = fx.root.join("web/sites").join(dir).join("files/upload.txt");
        assert_eq!(fs::read_to_string(upload).unwrap(), format!("{dir} upload"));
    }
}

#[test]
fn a_site_directory_that_is_a_link_refuses_the_whole_project() {
    let fx = project_fixture();
    fs::create_dir_all(fx.root.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(fx.root.join("elsewhere"), fx.root.join("web/sites/linked"))
        .unwrap();
    let error = run_request(&fx, "update-core", PROJECT).unwrap_err();
    assert!(
        matches!(error, Error::Site(SiteError::DirectoryNotUsable)),
        "{error:?}"
    );
    assert!(!docker_log(&fx).contains("composer.phar"));
}

#[test]
fn only_plain_public_files_directories_are_left_out_of_the_bundle() {
    let fx = project_fixture();
    fs::create_dir_all(fx.root.join("web/sites/we*ird/files")).unwrap();
    let base = Request::parse(
        "update-core",
        &plan(&fx.root.display().to_string(), ""),
        ID,
        None,
    )
    .unwrap()
    .base;
    let listed: Vec<String> = public_files(&base)
        .unwrap()
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(
        listed.iter().all(|p| !p.contains(['*', '?', '['])),
        "{listed:?}"
    );
    assert!(
        listed.contains(&"web/sites/shop/files".to_string()),
        "{listed:?}"
    );
}

#[test]
fn a_rollback_leaves_exactly_what_the_bundle_left_out() {
    let fx = project_fixture();
    fs::write(fx.dir.path().join("fail-blog-updatedb"), "").unwrap();
    let result = run_request(&fx, "update-core", PROJECT).unwrap();
    assert_eq!(result.outcome, "rolledBack", "{result:?}");
    let manifest = fs::read_to_string(
        fx.dir
            .path()
            .join("backups/drupal-updates")
            .join(ID)
            .join("manifest.json"),
    )
    .unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(
        manifest["excluded"],
        serde_json::json!([
            "web/sites/blog/files",
            "web/sites/default/files",
            "web/sites/shop/files"
        ])
    );
}

#[test]
fn a_link_to_a_missing_target_in_sites_refuses_the_project() {
    let fx = project_fixture();
    std::os::unix::fs::symlink("nowhere", fx.root.join("web/sites/dangling")).unwrap();
    let error = run_request(&fx, "update-core", PROJECT).unwrap_err();
    assert!(
        matches!(error, Error::Site(SiteError::DirectoryNotUsable)),
        "{error:?}"
    );
}
