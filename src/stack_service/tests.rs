use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Mutex};

use super::*;

const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
const OTHER_ID: &str = "123e4567-e89b-12d3-a456-426614174001";

/// Fork-heavy fixture tests share flock state with forked children;
/// serialize them like `tests/deploy.rs` does.
static SERIAL: Mutex<()> = Mutex::new(());

struct Fixture {
    _dir: tempfile::TempDir,
    state: ManagedRoot,
    runtime_root: TrustedRoot,
    site_services_root: TrustedRoot,
    log_root: TrustedRoot,
    stack_dir: PathBuf,
    docker: String,
    calls: PathBuf,
    health: PathBuf,
    base: PathBuf,
}

impl Fixture {
    fn new(exit: i32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        for sub in ["state", "runtimes", "site-services", "stack", "logs"] {
            fs::create_dir(base.join(sub)).unwrap();
        }
        let calls = base.join("calls.log");
        let docker = base.join("docker");
        fs::write(
            &docker,
            format!(
                "#!/bin/sh\necho \"$(pwd) $*\" >> '{calls}'\n\
                 case \"$*\" in\n\
                 *' ps -q '*) cat '{running}' 2>/dev/null || echo c0ffee ;;\n\
                 *' exec -T '*) cat '{content}' 2>/dev/null ;;\n\
                 inspect*) cat '{health}' 2>/dev/null || echo healthy ;;\n\
                 esac\nexit {exit}\n",
                calls = calls.display(),
                health = base.join("health").display(),
                running = base.join("running").display(),
                content = base.join("content").display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            state: ManagedRoot::open(&TrustedRoot::parse(base.join("state")).unwrap()).unwrap(),
            runtime_root: TrustedRoot::parse(base.join("runtimes")).unwrap(),
            site_services_root: TrustedRoot::parse(base.join("site-services")).unwrap(),
            log_root: TrustedRoot::parse(base.join("logs")).unwrap(),
            stack_dir: base.join("stack"),
            docker: docker.to_string_lossy().into_owned(),
            health: base.join("health"),
            base: base.clone(),
            calls,
            _dir: dir,
        }
    }

    fn ctx(&self) -> Context<'_> {
        self.ctx_waiting(Duration::from_millis(200))
    }

    /// A context whose health wait gives up after `timeout`.
    fn ctx_waiting(&self, timeout: Duration) -> Context<'_> {
        Context {
            engine_state: &self.state,
            runtime_root: &self.runtime_root,
            site_services_root: &self.site_services_root,
            log_root: &self.log_root,
            chown_logs: false,
            stack_dir: &self.stack_dir,
            docker: &self.docker,
            health: HealthWait {
                timeout,
                interval: Duration::from_millis(20),
            },
        }
    }

    fn health(&self, status: &str) {
        fs::write(&self.health, format!("{status}\n")).unwrap();
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(&self.calls)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn site_config(&self, runtime_id: &str, name: &str) {
        let dir = self.runtime_root.as_path().join(runtime_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(name), "example.com {\n}\n").unwrap();
    }

    /// Rewrites the fake `docker` so it exits 1 only when its arguments
    /// contain `marker`, and 0 otherwise — the one knob the shared
    /// single-exit fixture lacks, used to fail just the readiness probe.
    fn fail_on(&self, marker: &str) {
        fs::write(
            &self.docker,
            format!(
                "#!/bin/sh\necho \"$(pwd) $*\" >> '{calls}'\n\
                 case \"$*\" in *'{marker}'*) exit 1 ;; esac\nexit 0\n",
                calls = self.calls.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&self.docker, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn seed_dir(&self, runtime_id: &str, domain: &str) {
        fs::create_dir_all(
            self.site_services_root
                .as_path()
                .join(runtime_id)
                .join(domain),
        )
        .unwrap();
    }

    fn service_file(&self, runtime_id: &str, domain: &str, name: &str) -> String {
        fs::read_to_string(
            self.site_services_root
                .as_path()
                .join(runtime_id)
                .join(domain)
                .join(name),
        )
        .unwrap()
    }
}

fn content_roots() -> Vec<TrustedRoot> {
    vec![TrustedRoot::parse("/var/www").unwrap()]
}

fn write_req(id: &str, key: Option<&str>) -> WriteSiteServiceRequest {
    WriteSiteServiceRequest::parse(
        "fp1-php83",
        "example.test",
        10123,
        10123,
        9000,
        "/var/www/example".into(),
        "/var/www/example".into(),
        true,
        2,
        &content_roots(),
        id,
        key,
    )
    .unwrap()
}

#[test]
fn open_basedir_follows_the_project_root_not_the_document_root() {
    let req = WriteSiteServiceRequest::parse(
        "fp1-php83",
        "example.test",
        10123,
        10123,
        9000,
        "/var/www/example/public".into(),
        "/var/www/example".into(),
        false,
        1,
        &content_roots(),
        ID,
        None,
    )
    .unwrap();
    assert_eq!(req.config.root, "/var/www/example/public");
    assert!(
        site_open_basedir_ini(&req.config.project_root)
            .contains("open_basedir = /var/www/example:/var/www/example-data:/tmp:")
    );
    // A project root that does not contain the root is refused.
    assert_eq!(
        WriteSiteServiceRequest::parse(
            "fp1-php83",
            "example.test",
            10123,
            10123,
            9000,
            "/var/www/example/public".into(),
            "/var/www/other".into(),
            false,
            1,
            &content_roots(),
            ID,
            None,
        )
        .err(),
        Some(RequestError::InvalidProjectRoot)
    );
}

fn sample_caddyfile(port: u16) -> String {
    site_process_caddyfile(
        &Domain::parse("example.test").unwrap(),
        &RuntimeId::parse("fp1-php83").unwrap(),
        port,
        "/var/www/example",
        true,
        2,
    )
}

fn activate_req(hash: Option<&str>, id: &str, key: Option<&str>) -> ActivateSiteConfigRequest {
    ActivateSiteConfigRequest::parse(
        "fp1-php83",
        "example.test",
        9000,
        "/var/www/example".into(),
        "/var/www/example".into(),
        sample_caddyfile(9000),
        hash,
        &content_roots(),
        id,
        key,
    )
    .unwrap()
}

#[test]
fn write_site_service_writes_the_three_files_and_scans_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);

    let result = write_site_service(
        &fixture.ctx(),
        &write_req(ID, Some("ws-1")),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(result.domain, "example.test");
    // A retried request replays without writing or scanning twice.
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, Some("ws-1")),
        &CancellationToken::default(),
    )
    .unwrap();

    let run = fixture.service_file("fp1-php83", "example.test", "run");
    assert!(run.starts_with("#!/bin/sh\n"));
    assert!(run.contains("setpriv --reuid=10123 --regid=10123"));
    assert!(run.contains("--config /etc/wcp/site-services/example.test/Caddyfile"));
    let caddy = fixture.service_file("fp1-php83", "example.test", "Caddyfile");
    assert!(caddy.contains("http://127.0.0.1:9000 {"));
    assert!(caddy.contains("root * /var/www/example"));
    assert!(caddy.contains("worker /var/www/example/index.php 2"));
    let ini = fixture.service_file("fp1-php83", "example.test", "open-basedir.ini");
    assert!(ini.contains("open_basedir = /var/www/example:/var/www/example-data:/tmp"));
    assert_eq!(
        fixture.calls(),
        vec![format!(
            "{} exec -T runtime-fp1-php83 sh -c i=0; while [ \"$i\" -lt 10 ]; do \
             s6-svscanctl -a /etc/wcp/site-services && exit 0; i=$((i+1)); sleep 0.3; done; \
             exit 1",
            compose_prefix(&fixture)
        )]
    );
}

#[test]
fn write_site_service_precreates_the_runtime_log_for_the_site_identity() {
    use std::os::unix::fs::MetadataExt;

    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    // Chowning to oneself works unprivileged, which is all a unit test
    // can prove about the handover; the Lima run covers a foreign uid.
    let own = fs::metadata(fixture.log_root.as_path()).unwrap();
    let (uid, gid) = (own.uid(), own.gid());
    let mut ctx = fixture.ctx();
    ctx.chown_logs = true;
    let request = WriteSiteServiceRequest::parse(
        "fp1-php83",
        "example.test",
        uid,
        gid,
        9000,
        "/var/www/example".into(),
        "/var/www/example".into(),
        false,
        2,
        &content_roots(),
        ID,
        None,
    )
    .unwrap();
    // A pre-existing wider-mode log is tightened, not truncated.
    let log = fixture
        .log_root
        .as_path()
        .join("runtime-fp1-php83-example.test.log");
    fs::write(&log, "kept\n").unwrap();
    fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();

    write_site_service(&ctx, &request, &CancellationToken::default()).unwrap();

    let meta = fs::metadata(&log).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!((meta.uid(), meta.gid()), (uid, gid));
    assert_eq!(fs::read_to_string(&log).unwrap(), "kept\n");
    // Only the site's own runtime log is created; the ingress log is not.
    assert_eq!(fs::read_dir(fixture.log_root.as_path()).unwrap().count(), 1);
}

#[test]
fn write_site_service_refuses_a_runtime_log_that_is_not_a_regular_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fs::create_dir(
        fixture
            .log_root
            .as_path()
            .join("runtime-fp1-php83-example.test.log"),
    )
    .unwrap();
    let error = write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Io(_)));
    // Nothing was registered with s6.
    assert!(fixture.calls().is_empty());
}

#[test]
fn only_site_identities_may_run_a_service() {
    assert!(validate_site_identity(1000, 1000).is_ok());
    for (uid, gid) in [(0, 0), (0, 1000), (1000, 0), (999, 999), (10_000, 33)] {
        assert_eq!(
            validate_site_identity(uid, gid),
            Err(RequestError::InvalidIdentity)
        );
    }
}

#[test]
fn write_site_service_overwrites_an_existing_run_script() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    // A second, distinct request over the same directory must not fail
    // on the already-present `run` file.
    write_site_service(
        &fixture.ctx(),
        &write_req(OTHER_ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(
        fixture
            .service_file("fp1-php83", "example.test", "run")
            .contains("setpriv")
    );
}

#[test]
fn activate_validates_swaps_restarts_and_probes_in_order() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");

    activate_site_config(
        &fixture.ctx(),
        &activate_req(None, ID, Some("act-1")),
        &CancellationToken::default(),
    )
    .unwrap();

    let prefix = compose_prefix(&fixture);
    let calls = fixture.calls();
    assert_eq!(
        calls[0],
        format!(
            "{prefix} exec -T runtime-fp1-php83 frankenphp validate --config \
             /etc/wcp/site-services/example.test/Caddyfile.tmp --adapter caddyfile"
        )
    );
    assert_eq!(
        calls[1],
        format!(
            "{prefix} exec -T runtime-fp1-php83 s6-svc -r \
             /etc/wcp/site-services/example.test"
        )
    );
    assert!(
        calls[2].contains("curl -s --max-time 5 -o /dev/null"),
        "{}",
        calls[2]
    );
    // The validated Caddyfile is live and no staging file is left behind.
    assert!(
        fixture
            .service_file("fp1-php83", "example.test", "Caddyfile")
            .contains("http://127.0.0.1:9000 {")
    );
    assert!(
        !fixture
            .site_services_root
            .as_path()
            .join("fp1-php83/example.test/Caddyfile.tmp")
            .exists()
    );
}

#[test]
fn activate_rejects_a_stale_prior_hash_before_touching_docker() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.site_config("ignored", "x"); // unrelated
    // Seed a live Caddyfile, then present a wrong expected hash.
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    fs::read_to_string(&fixture.calls).ok();
    fs::write(&fixture.calls, "").unwrap();

    let bad = ConfigHash::of(b"something else");
    let error = activate_site_config(
        &fixture.ctx(),
        &activate_req(Some(bad.as_str()), OTHER_ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::HashMismatch));
    assert_eq!(error.protocol().0, ErrorCode::ConfigHashMismatch);
    assert!(fixture.calls().is_empty());
}

#[test]
fn activate_absent_guard_refuses_an_existing_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    fs::write(&fixture.calls, "").unwrap();

    let error = activate_site_config(
        &fixture.ctx(),
        &activate_req(None, OTHER_ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::HashMismatch));
}

#[test]
fn an_invalid_new_config_removes_the_staging_file_and_fails() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");
    fixture.fail_on("frankenphp validate");

    let error = activate_site_config(
        &fixture.ctx(),
        &activate_req(None, ID, Some("act-bad")),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::ValidateConfig, _)));
    assert_eq!(error.protocol().0, ErrorCode::ConfigValidationFailed);
    assert!(
        !fixture
            .site_services_root
            .as_path()
            .join("fp1-php83/example.test/Caddyfile.tmp")
            .exists()
    );
}

#[test]
fn a_probe_failure_restores_the_previous_config_and_restarts_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    // Seed a known-good live config to roll back to.
    let prior = write_req(ID, None);
    write_site_service(&fixture.ctx(), &prior, &CancellationToken::default()).unwrap();
    let live = fixture.service_file("fp1-php83", "example.test", "Caddyfile");
    let live_hash = ConfigHash::of(live.as_bytes());
    // A newer activation whose restarted process never answers.
    fixture.fail_on("http_code");
    fs::write(&fixture.calls, "").unwrap();

    let req = ActivateSiteConfigRequest::parse(
        "fp1-php83",
        "example.test",
        9100, // a changed port, so the file content differs
        "/var/www/example".into(),
        "/var/www/example".into(),
        sample_caddyfile(9100),
        Some(live_hash.as_str()),
        &content_roots(),
        OTHER_ID,
        None,
    )
    .unwrap();
    let error =
        activate_site_config(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert_eq!(error.protocol().0, ErrorCode::ConfigReloadFailed);
    // The live Caddyfile is byte-for-byte the previous one again.
    assert_eq!(
        fixture.service_file("fp1-php83", "example.test", "Caddyfile"),
        live
    );
    // validate, restart(new), probe(fail), restart(restored).
    let restarts = fixture
        .calls()
        .iter()
        .filter(|c| c.contains("s6-svc -r"))
        .count();
    assert_eq!(restarts, 2);
}

#[test]
fn a_held_stack_lock_blocks_a_site_write_before_docker_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();

    let error = write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::StackBusy));
    assert!(fixture.calls().is_empty());
}

fn remove_req(id: &str, key: Option<&str>) -> RemoveSiteServiceRequest {
    RemoveSiteServiceRequest::parse("fp1-php83", "example.test", id, key).unwrap()
}

fn service_dir_exists(fixture: &Fixture) -> bool {
    fixture
        .site_services_root
        .as_path()
        .join("fp1-php83/example.test")
        .exists()
}

#[test]
fn guarded_service_removal_preserves_changed_configuration() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(OTHER_ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    fs::remove_file(&fixture.calls).unwrap();
    let mut req = remove_req(ID, None);
    req.expected_files = Some(vec![(
        service_rel(&req.runtime_id, &req.domain, "Caddyfile"),
        "a different creation attempt".into(),
    )]);
    assert!(matches!(
        remove_site_service(&fixture.ctx(), &req, &CancellationToken::default()),
        Err(Error::HashMismatch)
    ));
    assert!(service_dir_exists(&fixture));
    assert!(
        fixture.calls().is_empty(),
        "a mismatched service must not even be stopped"
    );
}

#[test]
fn remove_site_service_stops_removes_and_rescans_in_order() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(OTHER_ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    fs::remove_file(&fixture.calls).unwrap();

    let result = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, Some("rs-1")),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(result.removed);
    assert!(result.pool_running);
    assert!(!service_dir_exists(&fixture));
    // A retried request replays the outcome without a second stop.
    let replayed = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, Some("rs-1")),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(replayed.removed);

    let prefix = compose_prefix(&fixture);
    assert_eq!(
        fixture.calls(),
        vec![
            format!("{prefix} ps -q runtime-fp1-php83"),
            format!(
                "{prefix} exec -T runtime-fp1-php83 s6-svc -d \
                 /etc/wcp/site-services/example.test"
            ),
            format!(
                "{prefix} exec -T runtime-fp1-php83 sh -c i=0; while [ \"$i\" -lt 10 ]; do \
                 s6-svscanctl -a /etc/wcp/site-services && exit 0; i=$((i+1)); sleep 0.3; \
                 done; exit 1"
            ),
        ]
    );
}

#[test]
fn remove_site_service_without_a_directory_is_a_no_op() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);

    let result = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!result.removed);
    assert!(fixture.calls().is_empty());
}

#[test]
fn a_failed_stop_leaves_the_service_directory_in_place() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");
    // `ps -q` must report the pool running for the stop to be attempted.
    fs::write(
        &fixture.docker,
        format!(
            "#!/bin/sh\necho \"$(pwd) $*\" >> '{calls}'\n\
             case \"$*\" in *' ps -q '*) echo c0ffee ;; *'s6-svc -d'*) exit 1 ;; esac\nexit 0\n",
            calls = fixture.calls.display(),
        ),
    )
    .unwrap();

    let error = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::StopService, _)));
    assert!(service_dir_exists(&fixture));
    assert!(!fixture.calls().iter().any(|c| c.contains("s6-svscanctl")));
}

#[test]
fn a_service_without_a_supervisor_is_removed_without_a_stop() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");
    fs::write(
        &fixture.docker,
        format!(
            "#!/bin/sh\necho \"$(pwd) $*\" >> '{calls}'\n\
             case \"$*\" in *' ps -q '*) echo c0ffee ;; *'s6-svc -d'*) exit 1 ;; \
             *s6-svstat*) echo 's6-svstat: fatal: unable to read status: s6-supervise not running' ;; esac\nexit 0\n",
            calls = fixture.calls.display(),
        ),
    )
    .unwrap();

    let result = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(result.removed);
    assert!(!service_dir_exists(&fixture));
}

#[test]
fn a_stopped_pool_only_loses_the_directory() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");
    // Empty `ps -q` output: no running container for the pool.
    fixture.fail_on("never-matches");

    let result = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(result.removed);
    assert!(!result.pool_running);
    assert!(!service_dir_exists(&fixture));
    assert_eq!(
        fixture.calls().len(),
        1,
        "only the ps probe: {:?}",
        fixture.calls()
    );
}

#[test]
fn a_held_stack_lock_blocks_a_site_removal_before_docker_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.seed_dir("fp1-php83", "example.test");
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();

    let error = remove_site_service(
        &fixture.ctx(),
        &remove_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::StackBusy));
    assert!(fixture.calls().is_empty());
    assert!(service_dir_exists(&fixture));
}

#[test]
fn remove_site_service_rejects_malformed_fields() {
    assert_eq!(
        RemoveSiteServiceRequest::parse("fp1-php83", "../etc", ID, None).err(),
        Some(RequestError::InvalidDomain)
    );
    assert_eq!(
        RemoveSiteServiceRequest::parse("bad id", "example.test", ID, None).err(),
        Some(RequestError::InvalidRuntimeId)
    );
}

#[test]
fn site_requests_reject_malformed_fields() {
    assert_eq!(
        ActivateSiteConfigRequest::parse(
            "fp1-php83",
            "example.test",
            0,
            "/var/www/r".into(),
            "/var/www/r".into(),
            "x {}".into(),
            None,
            &content_roots(),
            ID,
            None
        )
        .err(),
        Some(RequestError::InvalidPort)
    );
    assert_eq!(
        ActivateSiteConfigRequest::parse(
            "fp1-php83",
            "-bad.test",
            80,
            "/var/www/r".into(),
            "/var/www/r".into(),
            "x {}".into(),
            None,
            &content_roots(),
            ID,
            None
        )
        .err(),
        Some(RequestError::InvalidDomain)
    );
    assert_eq!(
        ActivateSiteConfigRequest::parse(
            "fp1-php83",
            "example.test",
            80,
            "/var/www/r".into(),
            "/var/www/r".into(),
            "x {}".into(),
            Some("zz"),
            &content_roots(),
            ID,
            None
        )
        .err(),
        Some(RequestError::InvalidPriorHash)
    );
}

const HOSTILE_ROOTS: &[&str] = &[
    "",
    "/",
    "/var/www",
    "/var/www/",
    "/etc/passwd",
    "/var/wwwx/a",
    "var/www/a",
    "/var/www/a b",
    "/var/www/a\nroot * /etc",
    "/var/www/a\r\nimport /etc/x",
    "/var/www/a}",
    "/var/www/a {",
    "/var/www/a{",
    "/var/www/a}\nhandle {",
    "/var/www/../etc",
    "/var/www/a/../../etc",
    "/var/www/a/./b",
    "/var/www//a",
    "/var/www/a;rm",
    "/var/www/a:/etc",
    "/var/www/a\"b",
    "/var/www/a`b",
    "/var/www/a$HOME",
    "/var/www/a\0b",
];

#[test]
fn site_requests_reject_hostile_roots() {
    for root in HOSTILE_ROOTS {
        assert_eq!(
            WriteSiteServiceRequest::parse(
                "fp1-php83",
                "example.test",
                10123,
                10123,
                9000,
                (*root).into(),
                (*root).into(),
                true,
                2,
                &content_roots(),
                ID,
                None,
            )
            .err(),
            Some(RequestError::InvalidRoot),
            "write {root:?}"
        );
        assert_eq!(
            ActivateSiteConfigRequest::parse(
                "fp1-php83",
                "example.test",
                9000,
                (*root).into(),
                (*root).into(),
                "x {}".into(),
                None,
                &content_roots(),
                ID,
                None,
            )
            .err(),
            Some(RequestError::InvalidRoot),
            "activate {root:?}"
        );
    }
}

#[test]
fn site_requests_accept_the_roots_the_panel_sends() {
    for root in [
        "/var/www/example.test",
        "/var/www/example.test/public",
        "/var/www/sites/0b0c5b0e-6a39-4f55-8b8c-0f6a3d8b7b10/current",
    ] {
        assert!(
            WriteSiteServiceRequest::parse(
                "fp1-php83",
                "example.test",
                10123,
                10123,
                9000,
                root.into(),
                root.into(),
                false,
                1,
                &content_roots(),
                ID,
                None,
            )
            .is_ok(),
            "{root}"
        );
        assert!(
            ActivateSiteConfigRequest::parse(
                "fp1-php83",
                "example.test",
                9000,
                root.into(),
                root.into(),
                "x {}".into(),
                None,
                &content_roots(),
                ID,
                None,
            )
            .is_ok(),
            "{root}"
        );
    }
    // No content root configured means nothing is acceptable.
    assert_eq!(
        WriteSiteServiceRequest::parse(
            "fp1-php83",
            "example.test",
            10123,
            10123,
            9000,
            "/var/www/example.test".into(),
            "/var/www/example.test".into(),
            false,
            1,
            &[],
            ID,
            None,
        )
        .err(),
        Some(RequestError::InvalidRoot)
    );
}

fn compose_prefix(fixture: &Fixture) -> String {
    format!(
        "{} compose -p wcp --env-file .env -f stack/docker-compose.yml",
        fixture.stack_dir.display()
    )
}

#[test]
fn service_accepts_only_ingress_or_a_runtime_pool() {
    assert_eq!(Service::parse("ingress"), Some(Service::Ingress));
    assert_eq!(
        Service::parse("runtime-fp1-php83").map(|s| s.name()),
        Some("runtime-fp1-php83".to_owned())
    );
    for bad in [
        "",
        "mariadb",
        "runtime-",
        "runtime-FP1",
        "runtime-../x",
        "runtime--x",
        "ingress ",
    ] {
        assert_eq!(Service::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn reload_runs_the_fixed_caddy_reload_in_the_stack_directory_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = ReloadRequest::parse("runtime-fp1-php83", ID, Some("reload-1")).unwrap();

    let result = reload(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(result.service, "runtime-fp1-php83");
    // A retried request replays the outcome without reloading twice.
    reload(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();

    assert_eq!(
        fixture.calls(),
        vec![format!(
            "{} exec -T runtime-fp1-php83 frankenphp reload --config /etc/caddy/Caddyfile \
             --adapter caddyfile",
            compose_prefix(&fixture)
        )]
    );
}

#[test]
fn a_rejected_reload_is_a_reload_failure_and_replays_as_one() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(1);
    let req = ReloadRequest::parse("ingress", ID, Some("reload-2")).unwrap();

    let error = reload(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::Reload, _)));
    assert_eq!(error.protocol().0, ErrorCode::ConfigReloadFailed);
    let replayed = reload(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(
        replayed,
        Error::Replayed {
            code: ErrorCode::ConfigReloadFailed,
            ..
        }
    ));
    assert_eq!(fixture.calls().len(), 1);
}

#[test]
fn a_held_stack_lock_blocks_a_reload_before_docker_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();

    let req = ReloadRequest::parse("ingress", ID, None).unwrap();
    let error = reload(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::StackBusy));
    assert_eq!(error.protocol().0, ErrorCode::Conflict);
    assert!(fixture.calls().is_empty());
}

#[test]
fn stop_stops_a_pool_with_no_site_configs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    // Leftover staging/rollback files do not keep a pool alive.
    fixture.site_config("fp1-php84", "example.com.caddyfile.tmp");
    fixture.site_config("fp1-php84", "example.com.caddyfile.rollback-x");
    let req = StopRequest::parse("fp1-php84", ID, None).unwrap();

    let result = stop_idle_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert!(result.stopped);
    assert_eq!(result.site_configs, 0);
    assert_eq!(
        fixture.calls(),
        vec![format!(
            "{} stop runtime-fp1-php84",
            compose_prefix(&fixture)
        )]
    );
}

#[test]
fn stop_treats_a_missing_pool_directory_as_idle() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = StopRequest::parse("fp1-php84", ID, None).unwrap();

    let result = stop_idle_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert!(result.stopped);
    assert_eq!(fixture.calls().len(), 1);
}

#[test]
fn stop_leaves_a_pool_with_a_site_config_running() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.site_config("fp1-php84", "example.com.caddyfile");
    let req = StopRequest::parse("fp1-php84", ID, None).unwrap();

    let result = stop_idle_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert!(!result.stopped);
    assert_eq!(result.site_configs, 1);
    assert!(fixture.calls().is_empty());
}

#[test]
fn a_failed_stop_is_reported_as_a_subprocess_failure() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(1);
    let req = StopRequest::parse("fp1-php84", ID, None).unwrap();

    let error = stop_idle_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::Stop, _)));
    assert_eq!(error.protocol().0, ErrorCode::SubprocessFailed);
}

#[test]
fn a_held_stack_lock_blocks_a_stop_before_docker_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();

    let req = StopRequest::parse("fp1-php84", ID, None).unwrap();
    assert!(matches!(
        stop_idle_runtime(&fixture.ctx(), &req, &CancellationToken::default()),
        Err(Error::StackBusy)
    ));
    assert!(fixture.calls().is_empty());
}

#[test]
fn ensure_starts_the_pool_under_its_profile_and_waits_for_healthy() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = EnsureRequest::parse("fp1-php84", Some("php-8.4"), ID, Some("up-1")).unwrap();

    let result = ensure_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(result.service, "runtime-fp1-php84");
    ensure_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();

    let prefix = compose_prefix(&fixture);
    assert_eq!(
        fixture.calls(),
        vec![
            format!("{prefix} --profile php-8.4 up -d runtime-fp1-php84"),
            format!("{prefix} ps -q runtime-fp1-php84"),
            format!(
                "{} inspect -f {{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}} \
                 c0ffee",
                fixture.stack_dir.display()
            ),
        ]
    );
}

#[test]
fn ensure_without_a_profile_is_a_plain_up() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = EnsureRequest::parse("fp1-php83", None, ID, None).unwrap();

    ensure_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(
        fixture.calls()[0],
        format!("{} up -d runtime-fp1-php83", compose_prefix(&fixture))
    );
}

#[test]
fn a_pool_that_never_turns_healthy_times_out_and_replays_as_one() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fixture.health("starting");
    let req = EnsureRequest::parse("fp1-php83", None, ID, Some("up-2")).unwrap();

    // Each poll starts a shell script, so on a loaded machine a short
    // window can hold fewer than two of them; a generous one cannot.
    let waiting = fixture.ctx_waiting(Duration::from_secs(3));
    let error = ensure_runtime(&waiting, &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(&error, Error::Unhealthy(Some(status)) if status == "starting"));
    assert_eq!(error.protocol().0, ErrorCode::Timeout);
    let polls = fixture
        .calls()
        .iter()
        .filter(|call| call.contains(" inspect"))
        .count();
    assert!(polls >= 2, "polled more than once: {polls}");
    let calls = fixture.calls().len();
    assert!(matches!(
        ensure_runtime(&fixture.ctx(), &req, &CancellationToken::default()),
        Err(Error::Replayed {
            code: ErrorCode::Timeout,
            ..
        })
    ));
    assert_eq!(fixture.calls().len(), calls);
}

#[test]
fn a_failed_up_skips_the_health_wait() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(1);
    let req = EnsureRequest::parse("fp1-php83", None, ID, None).unwrap();

    let error = ensure_runtime(&fixture.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::Up, _)));
    assert_eq!(error.protocol().0, ErrorCode::SubprocessFailed);
    assert_eq!(fixture.calls().len(), 1);
}

#[test]
fn ensure_data_service_starts_the_line_under_its_profile_and_waits_for_healthy() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = EnsureDataServiceRequest::parse("postgres-19", Some("postgres-19"), ID, Some("pg-1"))
        .unwrap();

    let result = ensure_data_service(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(result.service, "postgres-19");
    ensure_data_service(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();

    let prefix = compose_prefix(&fixture);
    assert_eq!(
        fixture.calls(),
        vec![
            format!("{prefix} --profile postgres-19 up -d postgres-19"),
            format!("{prefix} ps -q postgres-19"),
            format!(
                "{} inspect -f {{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}} \
                 c0ffee",
                fixture.stack_dir.display()
            ),
        ]
    );
}

#[test]
fn ensure_data_service_without_a_profile_is_a_plain_up_and_a_failed_up_skips_the_wait() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = EnsureDataServiceRequest::parse("postgres-18", None, ID, None).unwrap();
    ensure_data_service(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(
        fixture.calls()[0],
        format!("{} up -d postgres-18", compose_prefix(&fixture))
    );

    let failing = Fixture::new(1);
    let error =
        ensure_data_service(&failing.ctx(), &req, &CancellationToken::default()).unwrap_err();
    assert!(matches!(error, Error::Rejected(Stage::Up, _)));
    assert_eq!(failing.calls().len(), 1);
}

#[test]
fn ensure_data_service_takes_the_stack_lock() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();
    let req =
        EnsureDataServiceRequest::parse("postgres-19", Some("postgres-19"), ID, None).unwrap();
    assert!(matches!(
        ensure_data_service(&fixture.ctx(), &req, &CancellationToken::default()),
        Err(Error::StackBusy)
    ));
    assert!(fixture.calls().is_empty());
}

#[test]
fn ensure_data_service_accepts_only_a_postgres_line_and_its_own_profile() {
    for good in ["postgres-18", "postgres-19", "postgres-100"] {
        assert!(
            EnsureDataServiceRequest::parse(good, None, ID, None).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "",
        "postgres",
        "postgres-",
        "postgres-1",
        "postgres-1000",
        "postgres-1x",
        "Postgres-18",
        "postgres-18 ",
        "runtime-fp1-php83",
        "ingress",
        "mariadb-11",
        "../postgres-18",
        "postgres-18/../x",
    ] {
        assert_eq!(
            EnsureDataServiceRequest::parse(bad, None, ID, None).err(),
            Some(RequestError::InvalidDataService),
            "{bad:?}"
        );
    }
    for good in ["postgres", "postgres-19"] {
        assert!(
            EnsureDataServiceRequest::parse("postgres-19", Some(good), ID, None).is_ok(),
            "{good}"
        );
    }
    for bad in ["", "postgres-18", "php-8.4", "mariadb", "postgres ", "all"] {
        assert_eq!(
            EnsureDataServiceRequest::parse("postgres-19", Some(bad), ID, None).err(),
            Some(RequestError::InvalidDataProfile),
            "{bad:?}"
        );
    }
    assert_eq!(
        EnsureDataServiceRequest::parse("postgres-19", None, "nope", None).err(),
        Some(RequestError::InvalidRequestId)
    );
}

#[test]
fn reload_workers_restarts_the_pool_site_services() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = RuntimeRequest::parse("fp1-php84", ID, None).unwrap();

    let result = reload_workers(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(result.service, "runtime-fp1-php84");
    assert_eq!(
        fixture.calls(),
        vec![format!(
            "{} exec -T runtime-fp1-php84 sh -c {RELOAD_WORKERS_SCRIPT}",
            compose_prefix(&fixture)
        )]
    );
}

#[test]
fn flush_fpc_runs_the_fixed_purge_in_the_pool() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let req = RuntimeRequest::parse("fp1-php84", ID, None).unwrap();

    flush_fpc(&fixture.ctx(), &req, &CancellationToken::default()).unwrap();
    assert_eq!(
        fixture.calls(),
        vec![format!(
            "{} exec -T runtime-fp1-php84 sh -c {FLUSH_FPC_SCRIPT}",
            compose_prefix(&fixture)
        )]
    );
}

#[test]
fn a_held_stack_lock_blocks_ensure_and_both_pool_actions() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let stack_scope = crate::stack_deploy::open_scope(&fixture.state).unwrap();
    let _held =
        crate::stack_deploy::acquire_stack_lock(&stack_scope, RequestId::parse(OTHER_ID).unwrap())
            .unwrap();
    let cancel = CancellationToken::default();
    let ensure = EnsureRequest::parse("fp1-php83", None, ID, None).unwrap();
    let pool = RuntimeRequest::parse("fp1-php83", ID, None).unwrap();

    assert!(matches!(
        ensure_runtime(&fixture.ctx(), &ensure, &cancel),
        Err(Error::StackBusy)
    ));
    assert!(matches!(
        reload_workers(&fixture.ctx(), &pool, &cancel),
        Err(Error::StackBusy)
    ));
    assert!(matches!(
        flush_fpc(&fixture.ctx(), &pool, &cancel),
        Err(Error::StackBusy)
    ));
    assert!(fixture.calls().is_empty());
}

#[test]
fn ensure_accepts_only_a_php_version_profile() {
    for good in ["php-8.4", "php-10.12"] {
        assert!(
            EnsureRequest::parse("fp1-php84", Some(good), ID, None).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "",
        "php-8",
        "php-8.4.1",
        "php-8.x",
        "PHP-8.4",
        "php-8.4 ",
        "db",
    ] {
        assert_eq!(
            EnsureRequest::parse("fp1-php84", Some(bad), ID, None).err(),
            Some(RequestError::InvalidProfile),
            "{bad:?}"
        );
    }
}

#[test]
fn requests_reject_malformed_fields() {
    assert_eq!(
        ReloadRequest::parse("db", ID, None).err(),
        Some(RequestError::InvalidService)
    );
    assert_eq!(
        ReloadRequest::parse("ingress", "nope", None).err(),
        Some(RequestError::InvalidRequestId)
    );
    assert_eq!(
        StopRequest::parse("../x", ID, None).err(),
        Some(RequestError::InvalidRuntimeId)
    );
}

#[test]
fn stop_data_service_stops_only_an_empty_line() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let req = StopDataServiceRequest::parse("postgres-19", ID, None).unwrap();

    let empty = Fixture::new(0);
    fs::write(empty.base.join("content"), "0 0\n").unwrap();
    let result = stop_data_service(&empty.ctx(), &req, &CancellationToken::default()).unwrap();
    assert!(result.stopped);
    let calls = empty.calls();
    assert!(
        calls.last().unwrap().ends_with(" stop postgres-19"),
        "{calls:?}"
    );

    for content in ["1 0\n", "0 2\n"] {
        let full = Fixture::new(0);
        fs::write(full.base.join("content"), content).unwrap();
        let result = stop_data_service(&full.ctx(), &req, &CancellationToken::default()).unwrap();
        assert!(!result.stopped, "{content}");
        assert!(
            !full.calls().iter().any(|c| c.contains(" stop ")),
            "{content}"
        );
    }
}

#[test]
fn stop_data_service_leaves_a_line_it_cannot_ask_and_skips_one_that_is_not_running() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let req = StopDataServiceRequest::parse("postgres-19", ID, None).unwrap();

    let unreadable = Fixture::new(0);
    fs::write(unreadable.base.join("content"), "psql: error").unwrap();
    assert!(stop_data_service(&unreadable.ctx(), &req, &CancellationToken::default()).is_err());
    assert!(!unreadable.calls().iter().any(|c| c.contains(" stop ")));

    let down = Fixture::new(0);
    fs::write(down.base.join("running"), "").unwrap();
    let result = stop_data_service(&down.ctx(), &req, &CancellationToken::default()).unwrap();
    assert!(result.stopped);
    assert_eq!(down.calls().len(), 1);
}

#[test]
fn stop_data_service_accepts_only_a_postgres_line() {
    for good in ["postgres-18", "postgres-19", "postgres-100"] {
        assert!(
            StopDataServiceRequest::parse(good, ID, None).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "postgres",
        "postgres-1",
        "postgres-1000",
        "mariadb",
        "ingress",
        "runtime-php",
        "postgres-1a",
        "postgres-19; rm",
    ] {
        assert!(
            StopDataServiceRequest::parse(bad, ID, None).is_err(),
            "{bad}"
        );
    }
    assert!(StopDataServiceRequest::parse("postgres-19", "nope", None).is_err());
}

fn profile_req(profile: &str, id: &str) -> SetSiteAppProfileRequest {
    SetSiteAppProfileRequest::parse("fp1-php83", "example.test", 9000, profile, id, None).unwrap()
}

fn app_ini_path(fixture: &Fixture) -> PathBuf {
    fixture
        .site_services_root
        .as_path()
        .join("fp1-php83/example.test")
        .join(APP_INI_FILE)
}

#[test]
fn app_profile_parses_only_known_names() {
    for (value, ok) in [
        ("nextcloud", true),
        ("none", true),
        ("", false),
        ("Nextcloud", false),
        ("nextcloud ", false),
        ("wordpress", false),
        ("nextcloud\n", false),
    ] {
        assert_eq!(AppProfile::parse(value).is_ok(), ok, "{value:?}");
    }
    assert_eq!(
        SetSiteAppProfileRequest::parse("fp1-php83", "example.test", 0, "none", ID, None).err(),
        Some(RequestError::InvalidPort)
    );
    assert_eq!(
        SetSiteAppProfileRequest::parse("fp1-php83", "example.test", 9000, "x", ID, None).err(),
        Some(RequestError::InvalidAppProfile)
    );
}

#[test]
fn nextcloud_profile_carries_what_its_user_ini_sets() {
    let ini = site_app_ini(AppProfile::Nextcloud);
    for line in [
        "output_buffering = 0",
        "upload_max_filesize = 16G",
        "post_max_size = 16G",
        "memory_limit = 512M",
        "max_input_time = 3600",
        "max_execution_time = 3600",
    ] {
        assert!(ini.lines().any(|l| l == line), "{line}");
    }
}

#[test]
fn set_app_profile_writes_the_ini_restarts_and_is_idempotent() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!app_ini_path(&fixture).exists());
    fs::write(&fixture.calls, "").unwrap();

    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", OTHER_ID),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(
        fixture.service_file("fp1-php83", "example.test", APP_INI_FILE),
        site_app_ini(AppProfile::Nextcloud)
    );
    // The open_basedir file beside it is untouched.
    assert!(
        fixture
            .service_file("fp1-php83", "example.test", "open-basedir.ini")
            .contains("open_basedir = /var/www/example:")
    );
    let restarts = |f: &Fixture| f.calls().iter().filter(|c| c.contains("s6-svc -r")).count();
    assert_eq!(restarts(&fixture), 1);

    // The same profile again changes nothing and restarts nothing.
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", "123e4567-e89b-12d3-a456-426614174002"),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(restarts(&fixture), 1);

    // `none` takes the file out.
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("none", "123e4567-e89b-12d3-a456-426614174003"),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!app_ini_path(&fixture).exists());
    assert_eq!(restarts(&fixture), 2);
}

#[test]
fn set_app_profile_needs_a_site_service() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let error = set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", ID),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteConfigMissing));
    assert!(!app_ini_path(&fixture).exists());
}

#[test]
fn a_failed_probe_after_a_profile_change_puts_the_old_state_back() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    // First write succeeds, so there is a prior file to come back to.
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", OTHER_ID),
        &CancellationToken::default(),
    )
    .unwrap();
    let prior = fixture.service_file("fp1-php83", "example.test", APP_INI_FILE);
    fixture.fail_on("http_code");
    let error = set_site_app_profile(
        &fixture.ctx(),
        &profile_req("none", "123e4567-e89b-12d3-a456-426614174002"),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert_eq!(
        fixture.service_file("fp1-php83", "example.test", APP_INI_FILE),
        prior
    );

    // A first-time write that fails leaves no file behind.
    let _ = fs::remove_file(app_ini_path(&fixture));
    let error = set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", "123e4567-e89b-12d3-a456-426614174004"),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert!(!app_ini_path(&fixture).exists());
}

#[test]
fn the_run_script_scans_the_directory_that_holds_the_app_ini() {
    let run = site_run_script(10123, 10123, "/etc/wcp/site-services/example.test");
    assert!(run.contains(
        "PHP_INI_SCAN_DIR=\"/usr/local/etc/php/conf.d:/etc/wcp/site-services/example.test\""
    ));
}

fn ini_req(settings: &[&str], id: &str) -> SetSitePhpIniRequest {
    let settings: Vec<String> = settings.iter().map(|s| (*s).to_owned()).collect();
    SetSitePhpIniRequest::parse("fp1-php83", "example.test", 9000, &settings, id, None).unwrap()
}

fn site_ini_path(fixture: &Fixture) -> PathBuf {
    fixture
        .site_services_root
        .as_path()
        .join("fp1-php83/example.test")
        .join(SITE_INI_FILE)
}

fn restart_count(f: &Fixture) -> usize {
    f.calls().iter().filter(|c| c.contains("s6-svc -r")).count()
}

fn fixture_with_service() -> Fixture {
    let fixture = Fixture::new(0);
    write_site_service(
        &fixture.ctx(),
        &write_req(ID, None),
        &CancellationToken::default(),
    )
    .unwrap();
    fs::write(&fixture.calls, "").unwrap();
    fixture
}

#[test]
fn php_settings_accept_and_refuse_by_table() {
    let accepted = [
        ("memory_limit", "128M"),
        ("memory_limit", "512m"),
        ("memory_limit", "2G"),
        ("memory_limit", "-1"),
        ("memory_limit", "262144"),
        ("memory_limit", "1K"),
        ("upload_max_filesize", "64M"),
        ("upload_max_filesize", "999999G"),
        ("post_max_size", "0"),
        ("post_max_size", "16G"),
        ("max_execution_time", "0"),
        ("max_execution_time", "86400"),
        ("max_execution_time", "120"),
        ("max_input_time", "-1"),
        ("max_input_time", "0"),
        ("max_input_time", "3600"),
        ("max_input_vars", "1"),
        ("max_input_vars", "5000"),
        ("max_input_vars", "1000000"),
    ];
    for (name, value) in accepted {
        assert!(php_setting_is_valid(name, value), "{name}={value}");
    }
    let refused = [
        ("memory_limit", ""),
        ("memory_limit", "0"),
        ("memory_limit", "-2"),
        ("memory_limit", "0M"),
        ("memory_limit", "064M"),
        ("memory_limit", "M"),
        ("memory_limit", "1000000M"),
        ("memory_limit", "64MB"),
        ("memory_limit", "64 M"),
        ("memory_limit", "64M\n"),
        ("memory_limit", "64M\nopen_basedir=/"),
        ("memory_limit", "1.5G"),
        ("memory_limit", "+5M"),
        ("memory_limit", "0x10"),
        ("upload_max_filesize", "0"),
        ("upload_max_filesize", "-1"),
        ("post_max_size", "-1"),
        ("max_execution_time", "-1"),
        ("max_execution_time", "86401"),
        ("max_execution_time", "01"),
        ("max_execution_time", "-0"),
        ("max_execution_time", "12M"),
        ("max_execution_time", ""),
        ("max_input_time", "-2"),
        ("max_input_time", "86401"),
        ("max_input_vars", "0"),
        ("max_input_vars", "1000001"),
        ("max_input_vars", "-1"),
        ("open_basedir", "/"),
        ("disable_functions", ""),
        ("auto_prepend_file", "/x.php"),
        ("Memory_Limit", "64M"),
        ("memory_limit ", "64M"),
        ("", "64M"),
    ];
    for (name, value) in refused {
        assert!(!php_setting_is_valid(name, value), "{name}={value:?}");
    }
}

#[test]
fn a_php_ini_request_refuses_what_is_not_name_value_once() {
    let parse = |settings: &[&str]| {
        let settings: Vec<String> = settings.iter().map(|s| (*s).to_owned()).collect();
        SetSitePhpIniRequest::parse("fp1-php83", "example.test", 9000, &settings, ID, None).err()
    };
    assert_eq!(parse(&[]), None);
    assert_eq!(parse(&["memory_limit=256M", "post_max_size=64M"]), None);
    for bad in [
        &["memory_limit"][..],
        &["memory_limit=256M", "memory_limit=512M"],
        &["open_basedir=/"],
        &["memory_limit=256M;"],
        &["memory_limit=1\nopen_basedir=/"],
        &["=64M"],
        &[" memory_limit=64M"],
    ] {
        assert_eq!(parse(bad), Some(RequestError::InvalidPhpSetting), "{bad:?}");
    }
    let one = ["memory_limit=1M".to_owned()];
    assert_eq!(
        SetSitePhpIniRequest::parse("fp1-php83", "example.test", 0, &one, ID, None).err(),
        Some(RequestError::InvalidPort)
    );
    assert_eq!(
        SetSitePhpIniRequest::parse("fp1-php83", "no way", 9000, &one, ID, None).err(),
        Some(RequestError::InvalidDomain)
    );
}

#[test]
fn the_owners_ini_is_read_after_the_app_profile_and_open_basedir() {
    // PHP reads a scan directory's files in alphabetical order; the later
    // file wins. The owner's file must follow both the profile and open_basedir.
    assert!(APP_INI_FILE < "open-basedir.ini");
    assert!("open-basedir.ini" < SITE_INI_FILE);
    // And nothing it can hold touches open_basedir.
    assert!(php_setting_names().all(|name| name != "open_basedir"));
}

#[test]
fn the_ini_text_is_the_same_for_the_same_settings() {
    let a = ini_req(&["post_max_size=64M", "memory_limit=256M"], ID);
    let b = ini_req(&["memory_limit=256M", "post_max_size=64M"], OTHER_ID);
    assert_eq!(site_php_ini(&a.settings), site_php_ini(&b.settings));
    assert_eq!(
        site_php_ini(&a.settings).unwrap(),
        "; Managed by OrbDen - do not edit manually\nmemory_limit = 256M\npost_max_size = 64M\n"
    );
    assert_eq!(site_php_ini(&Default::default()), None);
}

#[test]
fn set_php_ini_writes_restarts_reads_back_and_is_idempotent() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    let read = |f: &Fixture| {
        read_site_php_ini(
            &f.ctx(),
            &ReadSitePhpIniRequest::parse("fp1-php83", "example.test").unwrap(),
        )
        .unwrap()
    };
    let empty = read(&fixture);
    assert!(empty.settings.is_empty() && empty.unmanaged.is_empty());
    assert_eq!(empty.app_profile, None);

    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&["memory_limit=256M", "upload_max_filesize=32M"], OTHER_ID),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(restart_count(&fixture), 1);
    // The open_basedir file is untouched.
    assert!(
        fixture
            .service_file("fp1-php83", "example.test", "open-basedir.ini")
            .contains("open_basedir = /var/www/example:")
    );
    let state = read(&fixture);
    assert_eq!(state.settings["memory_limit"], "256M");
    assert_eq!(state.settings["upload_max_filesize"], "32M");
    assert!(state.unmanaged.is_empty());

    // The same settings, in another order: no write, no restart.
    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(
            &["upload_max_filesize=32M", "memory_limit=256M"],
            "123e4567-e89b-12d3-a456-426614174002",
        ),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(restart_count(&fixture), 1);

    // No settings takes the file out.
    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&[], "123e4567-e89b-12d3-a456-426614174003"),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!site_ini_path(&fixture).exists());
    assert_eq!(restart_count(&fixture), 2);
    assert!(read(&fixture).settings.is_empty());
}

#[test]
fn the_app_profile_and_the_owners_ini_are_separate_files() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", OTHER_ID),
        &CancellationToken::default(),
    )
    .unwrap();
    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(
            &["upload_max_filesize=2G"],
            "123e4567-e89b-12d3-a456-426614174002",
        ),
        &CancellationToken::default(),
    )
    .unwrap();
    // Taking the profile out leaves the owner's file, and the reverse.
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("none", "123e4567-e89b-12d3-a456-426614174003"),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(site_ini_path(&fixture).exists() && !app_ini_path(&fixture).exists());
    set_site_app_profile(
        &fixture.ctx(),
        &profile_req("nextcloud", "123e4567-e89b-12d3-a456-426614174004"),
        &CancellationToken::default(),
    )
    .unwrap();
    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&[], "123e4567-e89b-12d3-a456-426614174005"),
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!site_ini_path(&fixture).exists() && app_ini_path(&fixture).exists());
    let state = read_site_php_ini(
        &fixture.ctx(),
        &ReadSitePhpIniRequest::parse("fp1-php83", "example.test").unwrap(),
    )
    .unwrap();
    assert_eq!(state.app_profile.as_deref(), Some("nextcloud"));
    fs::write(app_ini_path(&fixture), "memory_limit = 1G\n").unwrap();
    let state = read_site_php_ini(
        &fixture.ctx(),
        &ReadSitePhpIniRequest::parse("fp1-php83", "example.test").unwrap(),
    )
    .unwrap();
    assert_eq!(state.app_profile.as_deref(), Some("unknown"));
}

#[test]
fn a_hand_edited_site_ini_is_reported_not_hidden() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    fs::write(
        site_ini_path(&fixture),
        "; mine\nmemory_limit = 256M\nmemory_limit = 512M\nauto_prepend_file = /x.php\nnonsense\npost_max_size = bad\n",
    )
    .unwrap();
    let state = read_site_php_ini(
        &fixture.ctx(),
        &ReadSitePhpIniRequest::parse("fp1-php83", "example.test").unwrap(),
    )
    .unwrap();
    assert_eq!(state.settings.len(), 1);
    assert_eq!(state.settings["memory_limit"], "256M");
    assert_eq!(
        state.unmanaged,
        [
            "memory_limit",
            "auto_prepend_file",
            "nonsense",
            "post_max_size"
        ]
    );
}

#[test]
fn reading_a_site_without_a_service_is_an_error_not_an_empty_answer() {
    let fixture = Fixture::new(0);
    let error = read_site_php_ini(
        &fixture.ctx(),
        &ReadSitePhpIniRequest::parse("fp1-php83", "example.test").unwrap(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteConfigMissing));
}

#[test]
fn set_php_ini_needs_a_site_service() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let error = set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&["memory_limit=256M"], ID),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteConfigMissing));
    assert!(!site_ini_path(&fixture).exists());
}

#[test]
fn a_failed_probe_after_a_php_ini_change_puts_the_old_state_back() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&["memory_limit=256M"], OTHER_ID),
        &CancellationToken::default(),
    )
    .unwrap();
    let prior = fixture.service_file("fp1-php83", "example.test", SITE_INI_FILE);
    fixture.fail_on("http_code");
    let error = set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&["memory_limit=1G"], "123e4567-e89b-12d3-a456-426614174002"),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert_eq!(
        fixture.service_file("fp1-php83", "example.test", SITE_INI_FILE),
        prior
    );
    // Removing it fails the same way and brings it back.
    let error = set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&[], "123e4567-e89b-12d3-a456-426614174003"),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert_eq!(
        fixture.service_file("fp1-php83", "example.test", SITE_INI_FILE),
        prior
    );

    // A first-time write that fails leaves no file behind.
    fs::remove_file(site_ini_path(&fixture)).unwrap();
    let error = set_site_php_ini(
        &fixture.ctx(),
        &ini_req(&["memory_limit=2G"], "123e4567-e89b-12d3-a456-426614174004"),
        &CancellationToken::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::SiteRolledBack));
    assert!(!site_ini_path(&fixture).exists());
}

#[test]
fn moving_a_site_to_another_pool_carries_its_own_files() {
    let fixture = Fixture::new(0);
    let from = RuntimeId::parse("fp1-php83").unwrap();
    let to = RuntimeId::parse("fp1-php84").unwrap();
    let domain = Domain::parse("example.test").unwrap();
    let dir = fixture.site_services_root.as_path();
    // Nothing to carry: nothing is created.
    carry_site_files(&fixture.ctx(), &from, &to, &domain).unwrap();
    assert!(!dir.join("fp1-php84").exists());

    fs::create_dir_all(dir.join("fp1-php83/example.test")).unwrap();
    for (name, text) in [
        (APP_INI_FILE, "a = 1\n"),
        (SITE_INI_FILE, "memory_limit = 2G\n"),
        (STATIC_CACHE_FILE, "header @static X y\n"),
        ("open-basedir.ini", "open_basedir = /x\n"),
        ("run", "#!/bin/sh\n"),
    ] {
        fs::write(dir.join("fp1-php83/example.test").join(name), text).unwrap();
    }
    carry_site_files(&fixture.ctx(), &from, &to, &domain).unwrap();
    let target = dir.join("fp1-php84/example.test");
    assert_eq!(
        fs::read_to_string(target.join(APP_INI_FILE)).unwrap(),
        "a = 1\n"
    );
    assert_eq!(
        fs::read_to_string(target.join(SITE_INI_FILE)).unwrap(),
        "memory_limit = 2G\n"
    );
    assert_eq!(
        fs::read_to_string(target.join(STATIC_CACHE_FILE)).unwrap(),
        "header @static X y\n"
    );
    // Only the owner's settings travel: the rest is regenerated.
    assert!(!target.join("run").exists() && !target.join("open-basedir.ini").exists());
}

/// A site `Caddyfile` as earlier releases wrote it, with a later edit.
fn legacy_caddyfile(port: u16) -> String {
    let current = sample_caddyfile(port);
    assert!(current.contains(STATIC_CACHE));
    format!(
        "{}\n# kept\n",
        current.replacen(STATIC_CACHE, LEGACY_STATIC_CACHE, 1)
    )
}

fn put_site(fixture: &Fixture, domain: &str, text: &str) -> PathBuf {
    let dir = fixture
        .site_services_root
        .as_path()
        .join("fp1-php83")
        .join(domain);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("Caddyfile"), text).unwrap();
    dir.join("Caddyfile")
}

#[test]
fn immutable_is_only_for_hashed_vite_assets() {
    let text = sample_caddyfile(9000);
    assert!(
        text.contains("header @static Cache-Control \"public, max-age=3600, must-revalidate\"")
    );
    assert!(text.contains("header @hashed Cache-Control \"public, max-age=31536000, immutable\""));
    assert!(!text.contains("header @static Cache-Control \"public, max-age=31536000"));
    assert!(text.contains("path_regexp /build/assets/[^/]+-[A-Za-z0-9_-]{8}\\."));
}

#[test]
fn refresh_replaces_the_legacy_block_once_and_keeps_other_edits() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let site = put_site(&fixture, "a.test", &legacy_caddyfile(9000));
    let own = "# my own rules\n";
    let untouched = put_site(&fixture, "b.test", own);

    let report = refresh_site_cache_headers(&fixture.ctx(), &CancellationToken::default());

    assert_eq!(report.updated, ["a.test"]);
    assert!(report.failed.is_empty() && !report.incomplete);
    let text = fs::read_to_string(&site).unwrap();
    assert_eq!(text, format!("{}\n# kept\n", sample_caddyfile(9000)));
    assert_eq!(fs::read_to_string(untouched).unwrap(), own);
    assert!(fixture.calls().iter().any(|c| c.contains("s6-svc -r")));
    assert!(
        fixture
            .calls()
            .iter()
            .any(|c| c.contains(" frankenphp validate "))
    );

    let again = refresh_site_cache_headers(&fixture.ctx(), &CancellationToken::default());
    assert_eq!(again, SiteConfigRefresh::default());
}

#[test]
fn refresh_puts_the_prior_file_back_when_the_site_does_not_answer() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    let prior = legacy_caddyfile(9000);
    let site = put_site(&fixture, "a.test", &prior);
    // A running pool whose readiness probe fails.
    fs::write(
        &fixture.docker,
        "#!/bin/sh\ncase \"$*\" in\n*' ps -q '*) echo c0ffee ;;\n*http_code*) exit 1 ;;\nesac\n",
    )
    .unwrap();

    let report = refresh_site_cache_headers(&fixture.ctx(), &CancellationToken::default());

    assert_eq!(report.failed, ["a.test"]);
    assert!(report.updated.is_empty());
    assert_eq!(fs::read_to_string(site).unwrap(), prior);
}

#[test]
fn refresh_of_a_stopped_pool_only_writes_the_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = Fixture::new(0);
    fs::write(fixture.base.join("running"), "").unwrap();
    let site = put_site(&fixture, "a.test", &legacy_caddyfile(9000));

    let report = refresh_site_cache_headers(&fixture.ctx(), &CancellationToken::default());

    assert_eq!(report.updated, ["a.test"]);
    assert!(fs::read_to_string(site).unwrap().contains(STATIC_CACHE));
    assert!(!fixture.calls().iter().any(|c| c.contains(" exec ")));
}

const ONE_DAY: &str = "header @static Cache-Control \"public, max-age=86400, must-revalidate\"";

fn cache_req(duration: &str, id: &str) -> SetSiteStaticCacheRequest {
    SetSiteStaticCacheRequest::parse("fp1-php83", "example.test", 9000, duration, id, None).unwrap()
}

fn cache_state(fixture: &Fixture) -> String {
    read_site_static_cache(
        &fixture.ctx(),
        &ReadSiteStaticCacheRequest::parse("fp1-php83", "example.test").unwrap(),
    )
    .unwrap()
    .duration
}

fn set_cache(fixture: &Fixture, duration: &str, id: u32) -> Result<SiteServiceResult, Error> {
    set_site_static_cache(
        &fixture.ctx(),
        &cache_req(duration, &format!("123e4567-e89b-12d3-a456-{id:012}")),
        &CancellationToken::default(),
    )
}

fn site_file(fixture: &Fixture, name: &str) -> PathBuf {
    fixture
        .site_services_root
        .as_path()
        .join("fp1-php83/example.test")
        .join(name)
}

#[test]
fn static_cache_durations_are_a_closed_set() {
    for (name, secs) in [
        ("6h", Some(21_600)),
        ("1d", Some(86_400)),
        ("1w", Some(604_800)),
        ("1m", Some(2_592_000)),
        ("default", None),
    ] {
        let choice = StaticCacheDuration::parse(name).unwrap();
        assert_eq!(choice.name(), name);
        match secs {
            Some(secs) => assert!(
                choice
                    .file_text()
                    .unwrap()
                    .contains(&format!("max-age={secs}, must-revalidate"))
            ),
            None => assert!(choice.file_text().is_none()),
        }
    }
    for bad in [
        "", "1h", "2d", "1y", "1M", "86400", "1d\n", " 1d", "unknown",
    ] {
        assert_eq!(
            StaticCacheDuration::parse(bad).err(),
            Some(RequestError::InvalidStaticCacheDuration),
            "{bad:?}"
        );
    }
}

#[test]
fn the_site_caddyfile_imports_the_choice_between_the_hour_and_the_year() {
    let text = sample_caddyfile(9000);
    let hour = text.find("max-age=3600").unwrap();
    let import = text.find("    import static-cache*.caddy\n").unwrap();
    let year = text.find("max-age=31536000").unwrap();
    assert!(hour < import && import < year, "{text}");
    assert_eq!(
        STATIC_CACHE.replace("    import static-cache*.caddy\n", ""),
        PRIOR_STATIC_CACHE
    );
}

#[test]
fn static_cache_is_set_read_back_kept_across_a_rewrite_and_taken_out() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    assert_eq!(cache_state(&fixture), "default");

    set_cache(&fixture, "1d", 1).unwrap();
    assert_eq!(cache_state(&fixture), "1d");
    let file = site_file(&fixture, STATIC_CACHE_FILE);
    assert!(fs::read_to_string(&file).unwrap().contains(ONE_DAY));
    assert_eq!(restart_count(&fixture), 1);
    assert!(
        fixture
            .calls()
            .iter()
            .any(|c| c.contains(" frankenphp validate "))
    );

    // The same choice again restarts nothing.
    set_cache(&fixture, "1d", 2).unwrap();
    assert_eq!(restart_count(&fixture), 1);

    // A rewrite of the whole service keeps the choice.
    write_site_service(
        &fixture.ctx(),
        &write_req("123e4567-e89b-12d3-a456-000000000003", None),
        &CancellationToken::default(),
    )
    .unwrap();
    assert_eq!(cache_state(&fixture), "1d");

    set_cache(&fixture, "default", 4).unwrap();
    assert_eq!(cache_state(&fixture), "default");
    assert!(!file.exists());
}

#[test]
fn static_cache_adds_the_import_to_the_prior_block_and_keeps_other_edits() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    let prior = format!(
        "{}\n# kept\n",
        sample_caddyfile(9000).replacen(STATIC_CACHE, PRIOR_STATIC_CACHE, 1)
    );
    let caddy = site_file(&fixture, "Caddyfile");
    fs::write(&caddy, &prior).unwrap();
    assert_eq!(cache_state(&fixture), "default");
    // A file the Caddyfile does not read says nothing.
    let file = site_file(&fixture, STATIC_CACHE_FILE);
    fs::write(&file, StaticCacheDuration::OneWeek.file_text().unwrap()).unwrap();
    assert_eq!(cache_state(&fixture), "unknown");

    set_cache(&fixture, "1w", 1).unwrap();
    assert_eq!(cache_state(&fixture), "1w");
    assert_eq!(
        fs::read_to_string(&caddy).unwrap(),
        format!("{}\n# kept\n", sample_caddyfile(9000))
    );
}

#[test]
fn static_cache_that_is_not_the_engines_is_unknown_and_never_overwritten_blindly() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    fs::write(
        site_file(&fixture, STATIC_CACHE_FILE),
        "header @static Cache-Control \"public, max-age=5\"\n",
    )
    .unwrap();
    assert_eq!(cache_state(&fixture), "unknown");

    for (id, text) in [
        (1, "# my own rules\n".to_owned()),
        (
            2,
            sample_caddyfile(9000).replacen(STATIC_CACHE, LEGACY_STATIC_CACHE, 1),
        ),
    ] {
        fs::write(site_file(&fixture, "Caddyfile"), &text).unwrap();
        assert_eq!(cache_state(&fixture), "unknown");
        assert!(matches!(
            set_cache(&fixture, "1d", id).unwrap_err(),
            Error::ConfigMalformed(_)
        ));
        assert_eq!(
            fs::read_to_string(site_file(&fixture, "Caddyfile")).unwrap(),
            text
        );
    }

    fs::remove_file(site_file(&fixture, "Caddyfile")).unwrap();
    assert!(matches!(
        read_site_static_cache(
            &fixture.ctx(),
            &ReadSiteStaticCacheRequest::parse("fp1-php83", "example.test").unwrap(),
        )
        .unwrap_err(),
        Error::SiteConfigMissing
    ));
}

#[test]
fn static_cache_is_put_back_when_validation_or_the_probe_fails() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = fixture_with_service();
    set_cache(&fixture, "6h", 1).unwrap();
    let before = fs::read_to_string(site_file(&fixture, STATIC_CACHE_FILE)).unwrap();

    fixture.fail_on(" frankenphp validate ");
    assert!(set_cache(&fixture, "1m", 2).is_err());
    assert_eq!(cache_state(&fixture), "6h");
    assert!(!site_file(&fixture, "Caddyfile.tmp").exists());

    fixture.fail_on("http_code");
    assert!(matches!(
        set_cache(&fixture, "1m", 3).unwrap_err(),
        Error::SiteRolledBack
    ));
    assert_eq!(
        fs::read_to_string(site_file(&fixture, STATIC_CACHE_FILE)).unwrap(),
        before
    );
}
