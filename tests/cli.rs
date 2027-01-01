// The capability list outgrew serde_json::json!'s default macro depth.
#![recursion_limit = "256"]

use assert_cmd::Command;
use serde_json::Value;

fn run_json(args: &[&str]) -> Value {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(args)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    serde_json::from_slice(&output).expect("stdout should contain one JSON response")
}

#[test]
fn version_returns_protocol_envelope() {
    let response = run_json(&["version", "--output", "json"]);

    assert_eq!(response["protocolVersion"], 1);
    assert_eq!(response["operation"], "version");
    assert_eq!(response["ok"], true);
    assert_eq!(
        response["result"]["engineVersion"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(response["result"]["build"]["targetOs"].is_string());
    assert!(response["result"]["build"]["targetArchitecture"].is_string());
    assert!(response["error"].is_null());
}

#[test]
#[cfg(unix)]
fn inspect_archive_reports_invalid_request_ids_as_protocol_errors() {
    let output = Command::cargo_bin("ops-engine")
        .unwrap()
        .args(["site", "inspect-archive", "--request-id", "invalid"])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let response: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["operation"], "site.inspectArchive");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
}

#[test]
#[cfg(unix)]
fn backup_verify_local_reports_a_protocol_failure_for_a_missing_request() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::cargo_bin("ops-engine")
        .unwrap()
        .args(["backup", "verify-local", "--request-file"])
        .arg(dir.path().join("missing.json"))
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let response: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["operation"], "backup.verifyLocal");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
}

#[test]
#[cfg(target_os = "linux")]
fn backup_lock_status_returns_a_read_only_observation() {
    let response = run_json(&["backup", "lock-status"]);
    assert_eq!(response["operation"], "backup.lockStatus");
    let result = &response["result"];
    assert!(matches!(
        result["state"].as_str(),
        Some("free" | "held" | "unknown")
    ));
    assert!(result["holders"].is_array());
    assert!(result["waiting"].is_array());
}

#[test]
fn capabilities_describe_only_implemented_operations() {
    let response = run_json(&["capabilities"]);

    let mut operations = response["result"]["operations"].clone();
    let list = operations
        .as_array_mut()
        .expect("operations should be an array");
    let lock_status = list
        .iter()
        .position(|operation| operation == "backup.lockStatus");
    assert_eq!(lock_status.is_some(), cfg!(target_os = "linux"));
    if let Some(index) = lock_status {
        list.remove(index);
    }
    let write_probe = list
        .iter()
        .position(|operation| operation == "backup.probeRemoteWrite");
    assert_eq!(write_probe.is_some(), cfg!(unix));
    if let Some(index) = write_probe {
        list.remove(index);
    }
    assert_eq!(
        operations,
        serde_json::json!([
            "version",
            "capabilities",
            "doctor",
            "operation.status",
            "operation.resourceStatus",
            "operation.list",
            "operation.incomplete",
            "backup.delete",
            "backup.verifyLocal",
            "backup.discardPartial",
            "backup.recoverConfig",
            "backup.importRemote",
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
            "panelState.historyAppend"
        ])
    );
    assert_eq!(response["result"]["features"]["mutations"], true);
    assert_eq!(
        response["result"]["features"]["siteArchivePreserveWordpressConfig"],
        cfg!(unix)
    );
    assert_eq!(
        response["result"]["features"]["panelStateBackupJobs"],
        cfg!(unix)
    );
    assert_eq!(response["result"]["features"]["changeLog"], cfg!(unix));
    assert_eq!(
        response["result"]["features"]["adminLoginCms"],
        serde_json::json!(["wordpress", "joomla", "drupal"])
    );
    assert_eq!(
        response["result"]["features"]["cloneStagingDefaults"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["drupalUpdateDbSafety"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["drupalUpdateSite"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["drupalUpdateProject"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["cmsClearCacheKinds"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["cmsMaintenanceMagento"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["cmsMaintenanceCraft"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["drupalCacheRebuildSite"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["drupalCronMaintenanceSite"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["joomlaUpdateMajor"],
        serde_json::json!(true)
    );
    assert_eq!(
        response["result"]["features"]["agentHelpers"],
        serde_json::json!([
            "heartbeat",
            "lock",
            "log",
            "result",
            "config",
            "site",
            "version",
            "tool"
        ])
    );
    // Neither mechanism is wired to the CLI process lifecycle yet: nothing
    // ever calls `CancellationToken::cancel()` from a signal, and `--output`
    // has no JSON Lines variant. Advertising either now would be a real
    // regression under the "don't advertise before implemented" rule.
    assert_eq!(response["result"]["features"]["cancellation"], false);
    assert_eq!(response["result"]["features"]["jsonLinesProgress"], false);
}

#[test]
fn doctor_returns_structured_checks() {
    let response = run_json(&["doctor"]);

    assert_eq!(response["operation"], "doctor");
    assert_eq!(response["ok"], true);
    assert!(response["result"]["ready"].is_boolean());
    assert!(response["result"]["platform"]["os"].is_string());
    assert!(response["result"]["dependencies"].is_array());
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_is_deterministic_with_controlled_dependencies() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let directory = tempfile::tempdir().expect("temporary directory should be created");
    for (name, version) in [("git", "git test 1.0"), ("docker", "docker test 1.0")] {
        let path = directory.path().join(name);
        fs::write(&path, format!("#!/bin/sh\nprintf '%s\\n' '{version}'\n"))
            .expect("fake dependency should be written");
        let mut permissions = fs::metadata(&path)
            .expect("fake dependency metadata should exist")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("fake dependency should be executable");
    }

    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .arg("doctor")
        .env("PATH", directory.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let response: Value =
        serde_json::from_slice(&output).expect("stdout should contain one JSON response");

    assert_eq!(response["result"]["ready"], true);
    assert_eq!(response["warnings"], serde_json::json!([]));
    assert_eq!(
        response["result"]["dependencies"][0]["version"],
        "git test 1.0"
    );
}

#[test]
fn engine_install_requires_a_version_and_request_id() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(["engine", "install"])
        .assert()
        .failure();
    let stderr =
        String::from_utf8(output.get_output().stderr.clone()).expect("stderr should be UTF-8");
    assert!(
        stderr.contains("--version"),
        "clap should report the missing --version flag"
    );
}

#[test]
fn ingress_activate_config_requires_a_domain_content_file_and_request_id() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(["ingress", "activate-config"])
        .assert()
        .failure();
    let stderr =
        String::from_utf8(output.get_output().stderr.clone()).expect("stderr should be UTF-8");
    assert!(
        stderr.contains("--domain"),
        "clap should report the missing --domain flag"
    );
    assert!(
        stderr.contains("--content-file"),
        "clap should report the missing --content-file flag"
    );
}

#[test]
fn ingress_activate_config_rejects_an_invalid_domain_before_touching_the_filesystem() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args([
            "ingress",
            "activate-config",
            "--domain",
            "NOT A DOMAIN",
            "--content-file",
            "/nonexistent/path/should/not/be/read.caddyfile",
            "--request-id",
            "123e4567-e89b-12d3-a456-426614174000",
        ])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let response: Value =
        serde_json::from_slice(&output).expect("stdout should contain one JSON response");

    assert_eq!(response["operation"], "ingress.activateConfig");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
    // `content-file` also produces `INVALID_INPUT` when it cannot be read,
    // so pin the message too: this must be a domain-validation rejection,
    // not the file-read failure it would be if the content file were read
    // before the cheap fields were validated.
    assert_eq!(
        response["error"]["message"],
        "domain is not a valid domain name"
    );
}

#[test]
fn ingress_park_requires_a_domain_content_file_and_request_id() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(["ingress", "park"])
        .assert()
        .failure();
    let stderr =
        String::from_utf8(output.get_output().stderr.clone()).expect("stderr should be UTF-8");
    assert!(
        stderr.contains("--domain"),
        "clap should report the missing --domain flag"
    );
    assert!(
        stderr.contains("--content-file"),
        "clap should report the missing --content-file flag"
    );
}

#[test]
fn ingress_park_rejects_an_invalid_domain_before_touching_the_filesystem() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args([
            "ingress",
            "park",
            "--domain",
            "NOT A DOMAIN",
            "--content-file",
            "/nonexistent/path/should/not/be/read.caddyfile",
            "--request-id",
            "123e4567-e89b-12d3-a456-426614174000",
        ])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let response: Value =
        serde_json::from_slice(&output).expect("stdout should contain one JSON response");

    assert_eq!(response["operation"], "ingress.park");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
    // `content-file` also produces `INVALID_INPUT` when it cannot be read,
    // so pin the message too: this must be a domain-validation rejection,
    // not the file-read failure it would be if the content file were read
    // before the cheap fields were validated.
    assert_eq!(
        response["error"]["message"],
        "domain is not a valid domain name"
    );
}

#[test]
fn ingress_unpark_requires_a_domain_and_request_id() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(["ingress", "unpark"])
        .assert()
        .failure();
    let stderr =
        String::from_utf8(output.get_output().stderr.clone()).expect("stderr should be UTF-8");
    assert!(
        stderr.contains("--domain"),
        "clap should report the missing --domain flag"
    );
    assert!(
        stderr.contains("--request-id"),
        "clap should report the missing --request-id flag"
    );
}

#[test]
fn ingress_unpark_rejects_an_invalid_domain_before_touching_the_filesystem() {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args([
            "ingress",
            "unpark",
            "--domain",
            "NOT A DOMAIN",
            "--request-id",
            "123e4567-e89b-12d3-a456-426614174000",
        ])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let response: Value =
        serde_json::from_slice(&output).expect("stdout should contain one JSON response");

    assert_eq!(response["operation"], "ingress.unpark");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
    assert_eq!(
        response["error"]["message"],
        "domain is not a valid domain name"
    );
}

#[cfg(unix)]
fn journal_failure(args: &[&str]) -> Value {
    let output = Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args(args)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&output).expect("stdout should contain one JSON response")
}

/// Validation runs before the engine configuration is read, so these
/// answers do not depend on the host the tests run on.
#[cfg(unix)]
#[test]
fn journal_append_rejects_invalid_fields_before_touching_state() {
    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    let base = |extra: &[&str]| {
        let mut args = vec![
            "change-log",
            "append",
            "--actor",
            "admin@example.com",
            "--action",
            "cms.adminLogin",
            "--result",
            "ok",
            "--request-id",
            ID,
        ];
        args.extend_from_slice(extra);
        journal_failure(&args)
    };
    for (extra, message) in [
        (
            vec!["--summary", "open https://example.com/?token=abc"],
            "summary is not allowed",
        ),
        (
            vec!["--summary", "password=hunter2"],
            "summary is not allowed",
        ),
        (
            vec!["--target", "https://example.com/login"],
            "target is invalid",
        ),
        (vec!["--site", "a b"], "site is invalid"),
        (vec!["--environment", "prod"], "environment is invalid"),
        (vec!["--error-code", "lower"], "error-code is invalid"),
        (
            vec!["--idempotency-key", "has space"],
            "idempotency-key is invalid",
        ),
    ] {
        let response = base(&extra);
        assert_eq!(response["operation"], "site.changeLog.append");
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "INVALID_INPUT");
        assert_eq!(response["error"]["message"], message);
        // Rejected values are never echoed back.
        let text = response.to_string();
        assert!(
            !text.contains("hunter2") && !text.contains("example.com/"),
            "{text}"
        );
    }

    let response = journal_failure(&[
        "change-log",
        "append",
        "--actor",
        "u",
        "--action",
        "nope.thing",
        "--result",
        "ok",
        "--request-id",
        ID,
    ]);
    assert_eq!(response["error"]["message"], "action is invalid");
    let response = journal_failure(&[
        "change-log",
        "append",
        "--actor",
        "u",
        "--action",
        "site.deploy",
        "--result",
        "ok",
        "--request-id",
        "not-a-uuid",
    ]);
    assert_eq!(response["error"]["code"], "INVALID_INPUT");
}

#[cfg(unix)]
#[test]
fn journal_list_rejects_invalid_filters() {
    for (args, message) in [
        (vec!["--result", "maybe"], "result is invalid"),
        (vec!["--source", "panel"], "source is invalid"),
        (vec!["--site", "a b"], "site is invalid"),
        (vec!["--environment", "prod"], "environment is invalid"),
        (vec!["--subsite", "a b"], "subsite is invalid"),
        (vec!["--action-prefix", "cms?"], "action-prefix is invalid"),
    ] {
        let mut full = vec!["change-log", "list"];
        full.extend(args);
        let response = journal_failure(&full);
        assert_eq!(response["operation"], "site.changeLog.list");
        assert_eq!(response["error"]["code"], "INVALID_INPUT");
        assert_eq!(response["error"]["message"], message);
    }
}

#[cfg(unix)]
#[test]
fn admin_login_requires_an_idempotency_key_and_never_returns_a_secret_on_failure() {
    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    // The idempotency key is mandatory at the argument level.
    Command::cargo_bin("ops-engine")
        .expect("binary should build")
        .args([
            "site",
            "admin-login",
            "--request-file",
            "/nonexistent",
            "--request-id",
            ID,
        ])
        .assert()
        .failure();

    let response = journal_failure(&[
        "site",
        "admin-login",
        "--request-file",
        "/nonexistent",
        "--request-id",
        ID,
        "--idempotency-key",
        "k1",
    ]);
    assert_eq!(response["operation"], "site.adminLogin");
    assert_eq!(response["ok"], false);
    assert!(response["result"].is_null());
    assert!(response.get("secretResult").is_none());

    let response = journal_failure(&["site", "admin-users", "--request-file", "/nonexistent"]);
    assert_eq!(response["operation"], "site.adminUsers");
    assert_eq!(response["ok"], false);

    let response = journal_failure(&["drupal", "watchdog", "--request-file", "/nonexistent"]);
    assert_eq!(response["operation"], "drupal.watchdog");
    assert_eq!(response["ok"], false);
}

#[cfg(unix)]
#[test]
fn prune_releases_rejects_an_invalid_site_and_a_traversal_name_before_touching_anything() {
    let id = "123e4567-e89b-12d3-a456-426614174000";
    for (site, confirm, message) in [
        ("nope", None, "site-id is not a canonical UUID"),
        (
            id,
            Some("../etc"),
            "confirm must be the exact name of a release directory",
        ),
    ] {
        let mut args = vec!["site", "prune-releases", "--site-id", site];
        if let Some(confirm) = confirm {
            args.extend(["--confirm", confirm]);
        }
        args.extend(["--request-id", id]);
        let response = journal_failure(&args);
        assert_eq!(response["operation"], "releases.prune");
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "INVALID_INPUT");
        assert_eq!(response["error"]["message"], message);
    }
}

#[cfg(unix)]
#[test]
fn panel_state_rejects_bad_input_before_touching_state() {
    const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const SITE: &str = "223e4567-e89b-12d3-a456-426614174000";
    let cases: Vec<(Vec<&str>, &str, &str)> = vec![
        (
            vec!["panel-state", "get", "--scope", "everything"],
            "panelState.get",
            "scope must be index, server, site, retired or user",
        ),
        (
            vec!["panel-state", "get", "--scope", "site"],
            "panelState.get",
            "site-id is required for this scope",
        ),
        (
            vec!["panel-state", "get", "--scope", "site", "--site-id", "nope"],
            "panelState.get",
            "site-id is invalid",
        ),
        (
            vec!["panel-state", "get", "--scope", "server", "--site-id", SITE],
            "panelState.get",
            "site-id is not valid for this scope",
        ),
        (
            vec![
                "panel-state",
                "put",
                "--request-file",
                "/nonexistent",
                "--request-id",
                "x",
            ],
            "panelState.put",
            "request-id is not a canonical UUID",
        ),
        (
            vec![
                "panel-state",
                "put",
                "--request-file",
                "/nonexistent",
                "--request-id",
                ID,
            ],
            "panelState.put",
            "request-file must be a root-owned regular file within the size limit",
        ),
        (
            vec!["panel-state", "get", "--scope", "user"],
            "panelState.get",
            "user is required for this scope",
        ),
        (
            vec![
                "panel-state",
                "get",
                "--scope",
                "user",
                "--user",
                "Bad User",
            ],
            "panelState.get",
            "user is invalid",
        ),
        (
            vec![
                "panel-state",
                "get",
                "--scope",
                "server",
                "--user",
                "deploy",
            ],
            "panelState.get",
            "user is only valid for the user scope",
        ),
        (
            vec![
                "panel-state",
                "history-list",
                "--user",
                "deploy",
                "--kind",
                "audit",
            ],
            "panelState.historyList",
            "kind is invalid",
        ),
        (
            vec![
                "panel-state",
                "history-list",
                "--user",
                "../x",
                "--kind",
                "compose",
            ],
            "panelState.historyList",
            "user is invalid",
        ),
        (
            vec![
                "panel-state",
                "history-append",
                "--request-file",
                "/nonexistent",
                "--request-id",
                ID,
            ],
            "panelState.historyAppend",
            "request-file must be a root-owned regular file within the size limit",
        ),
        (
            vec![
                "panel-state",
                "retire",
                "--site-id",
                "nope",
                "--request-id",
                ID,
            ],
            "panelState.retire",
            "site-id is invalid",
        ),
        (
            vec![
                "panel-state",
                "retire",
                "--site-id",
                SITE,
                "--request-id",
                "x",
            ],
            "panelState.retire",
            "request-id is not a canonical UUID",
        ),
    ];
    for (args, operation, message) in cases {
        let response = journal_failure(&args);
        assert_eq!(response["operation"], operation, "{args:?}");
        assert_eq!(response["ok"], false, "{args:?}");
        assert_eq!(response["error"]["code"], "INVALID_INPUT", "{args:?}");
        assert_eq!(response["error"]["message"], message, "{args:?}");
    }
}

#[test]
fn remove_authorized_key_rejects_input_before_reading_the_config() {
    for (user, fingerprint, message) in [
        (
            "Root",
            "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g",
            "user is not a valid account name",
        ),
        (
            "deploy",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 a@b",
            "fingerprint must be SHA256: followed by 43 base64 characters",
        ),
    ] {
        let output = Command::cargo_bin("ops-engine")
            .expect("binary should build")
            .args([
                "system",
                "remove-authorized-key",
                "--user",
                user,
                "--fingerprint",
                fingerprint,
                "--request-id",
                "123e4567-e89b-12d3-a456-426614174000",
            ])
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let response: Value =
            serde_json::from_slice(&output).expect("stdout should contain one JSON response");
        assert_eq!(response["operation"], "system.removeAuthorizedKey");
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"]["code"], "INVALID_INPUT");
        assert_eq!(response["error"]["message"], message);
    }
}

#[test]
fn add_authorized_key_rejects_input_before_reading_the_config() {
    for (user, public_key, message) in [
        (
            "Root",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINUwkZKaOChkgduAwsfTlc+EWRDX1zGWorR5KEn0Caio a@b",
            "user is not a valid account name",
        ),
        (
            "deploy",
            "no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINUwkZKaOChkgduAwsfTlc+EWRDX1zGWorR5KEn0Caio",
            "public-key must start with a supported key type (ssh-ed25519, ssh-rsa, \
             ecdsa-sha2-nistp256/384/521 or a security-key type); options are not accepted",
        ),
        (
            "deploy",
            "ssh-ed25519 AAAA\nssh-rsa AAAA",
            "public-key must be one line: type, base64 key and an optional comment",
        ),
    ] {
        let output = Command::cargo_bin("ops-engine")
            .expect("binary should build")
            .args([
                "system",
                "add-authorized-key",
                "--user",
                user,
                "--public-key",
                public_key,
                "--request-id",
                "123e4567-e89b-12d3-a456-426614174000",
            ])
            .assert()
            .failure()
            .get_output()
            .stdout
            .clone();
        let response: Value =
            serde_json::from_slice(&output).expect("stdout should contain one JSON response");
        assert_eq!(response["operation"], "system.addAuthorizedKey");
        assert_eq!(response["error"]["code"], "INVALID_INPUT");
        assert_eq!(response["error"]["message"], message);
    }
}
