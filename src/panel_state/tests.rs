use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::site::TrustedRoot;

const SITE: &str = "223e4567-e89b-12d3-a456-426614174000";
const OTHER: &str = "223e4567-e89b-12d3-a456-426614174001";
const DAY: u64 = 24 * 60 * 60;

fn state() -> (tempfile::TempDir, ManagedRoot) {
    let directory = tempfile::tempdir().unwrap();
    let root = ManagedRoot::open(&TrustedRoot::parse(directory.path()).unwrap()).unwrap();
    (directory, root)
}

fn rid(n: u32) -> RequestId {
    RequestId::parse(&format!("123e4567-e89b-12d3-a456-4266141{n:05}")).unwrap()
}

fn site_json(id: &str, expected: u64, settings: &str) -> String {
    format!(
        r#"{{"scope":"site","siteId":"{id}","expectedRevision":{expected},"settings":{settings}}}"#
    )
}

fn put_site(
    root: &ManagedRoot,
    id: &str,
    expected: u64,
    settings: &str,
    n: u32,
    now: u64,
) -> Result<WriteOutcome, PanelStateError> {
    let request = PutRequest::parse(&site_json(id, expected, settings)).unwrap();
    put(root, &request, &rid(n), now)
}

fn doc(root: &ManagedRoot, query: Query) -> Option<Value> {
    get(root, &query, 0).unwrap().document
}

fn sid(id: &str) -> SiteId {
    SiteId::parse(id).unwrap()
}

#[test]
fn site_settings_accept_the_documented_shape() {
    let ok = r#"{"domain":"example.com","environment":"staging","notes":"line one\nline two",
        "database":{"type":"postgres","name":"shop_db","source":"provision","postgresLine":"postgres-18"},
        "nodeDeploy":{"projectDir":"app","script":"start","memoryMb":512,"env":{"NODE_ENV":"production"},
          "lastReleaseId":"20260101T000000Z","lastBuildId":"b-1","lastDeployedAt":1700000000},
        "smokeUrls":["/","/health"],"valkeySlot":3}"#;
    assert!(PutRequest::parse(&site_json(SITE, 0, ok)).is_ok());
    assert!(PutRequest::parse(&site_json(SITE, 0, r#"{"domain":"example.com"}"#)).is_ok());
}

#[test]
fn site_settings_reject_each_bad_field() {
    let node = |inner: &str| {
        format!(
            r#"{{"domain":"a.com","nodeDeploy":{{"projectDir":"","script":"s","memoryMb":512,{inner}}}}}"#
        )
    };
    let cases: Vec<(String, &str)> = vec![
        (r#"{"domain":"Example.com"}"#.into(), "uppercase domain"),
        (r#"{"domain":"a b.com"}"#.into(), "space in domain"),
        (r#"{"domain":""}"#.into(), "empty domain"),
        (r#"{"domain":"a.com","extra":1}"#.into(), "unknown field"),
        (r#"{"domain":"a.com","environment":"prod"}"#.into(), "unknown environment"),
        (format!(r#"{{"domain":"a.com","notes":"{}"}}"#, "x".repeat(4001)), "long notes"),
        (r#"{"domain":"a.com","notes":"a\u0000b"}"#.into(), "NUL in notes"),
        (r#"{"domain":"a.com","database":{"type":"mariadb","name":"a b","source":"manual"}}"#.into(), "database name"),
        (r#"{"domain":"a.com","database":{"type":"mariadb","name":"db","source":"manual","postgresLine":"postgres-18"}}"#.into(), "line on mariadb"),
        (r#"{"domain":"a.com","database":{"type":"postgres","name":"db","source":"manual","postgresLine":"mysql-1"}}"#.into(), "bad line"),
        (r#"{"domain":"a.com","database":{"type":"oracle","name":"db","source":"manual"}}"#.into(), "unknown type"),
        (r#"{"domain":"a.com","smokeUrls":["health"]}"#.into(), "relative smoke url"),
        (r#"{"domain":"a.com","smokeUrls":["/a b"]}"#.into(), "space in smoke url"),
        (r#"{"domain":"a.com","smokeUrls":["/a","/a"]}"#.into(), "duplicate smoke url"),
        (r#"{"domain":"a.com","valkeySlot":1024}"#.into(), "slot too high"),
        (node(r#""env":{"API_TOKEN":"x"}"#), "secret env name"),
        (node(r#""env":{"DATABASE_URL":"x"}"#), "database url env name"),
        (node(r#""env":{"1BAD":"x"}"#), "bad env name"),
        (node(r#""env":{"A":"x\ny"}"#), "newline in env value"),
        (
            r#"{"domain":"a.com","nodeDeploy":{"projectDir":"../x","script":"s","memoryMb":512}}"#.into(),
            "parent path",
        ),
        (
            r#"{"domain":"a.com","nodeDeploy":{"projectDir":"/abs","script":"s","memoryMb":512}}"#.into(),
            "absolute path",
        ),
        (
            r#"{"domain":"a.com","nodeDeploy":{"projectDir":"","script":"s","memoryMb":8}}"#.into(),
            "memory too low",
        ),
        (
            r#"{"domain":"a.com","nodeDeploy":{"projectDir":"","script":"","memoryMb":512}}"#.into(),
            "empty script",
        ),
    ];
    for (settings, name) in cases {
        assert!(
            PutRequest::parse(&site_json(SITE, 0, &settings)).is_err(),
            "{name} must be rejected"
        );
    }
    assert!(PutRequest::parse(&site_json("not-a-uuid", 0, r#"{"domain":"a.com"}"#)).is_err());
    assert!(
        PutRequest::parse(r#"{"scope":"cluster","expectedRevision":0,"settings":{}}"#).is_err()
    );
}

#[test]
fn server_settings_are_bounded_and_secret_free() {
    let server = |settings: &str| {
        format!(r#"{{"scope":"server","expectedRevision":0,"settings":{settings}}}"#)
    };
    assert!(PutRequest::parse(&server(r#"{"resourceAlerts":{"cpu":{"warn":80}},"aiPolicy":{"enabled":true},"serviceConfigs":{"caddy":{"a":1}}}"#)).is_ok());
    assert!(PutRequest::parse(&server("{}")).is_ok());
    for bad in [
        r#"{"resourceAlerts":{"apiToken":"x"}}"#,
        r#"{"aiPolicy":{"nested":{"password":"x"}}}"#,
        r#"{"serviceConfigs":{"bad name":{}}}"#,
        r#"{"resourceAlerts":{"bad key!":1}}"#,
        r#"{"other":1}"#,
        r#"{"resourceAlerts":{"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}}}"#,
    ] {
        assert!(PutRequest::parse(&server(bad)).is_err(), "{bad}");
    }
    let many: Vec<String> = (0..600).map(|n| format!("{n}")).collect();
    assert!(
        PutRequest::parse(&server(&format!(
            r#"{{"resourceAlerts":{{"list":[{}]}}}}"#,
            many.join(",")
        )))
        .is_err()
    );
}

#[test]
fn query_scopes_are_a_closed_set() {
    assert!(matches!(
        Query::parse("index", None, None),
        Ok(Query::Index)
    ));
    assert!(matches!(
        Query::parse("server", None, None),
        Ok(Query::Server)
    ));
    assert!(matches!(
        Query::parse("site", Some(SITE), None),
        Ok(Query::Site(_))
    ));
    assert!(matches!(
        Query::parse("retired", Some(SITE), None),
        Ok(Query::Retired(_))
    ));
    for (scope, id) in [
        ("site", None),
        ("site", Some("bad")),
        ("index", Some(SITE)),
        ("server", Some(SITE)),
        ("all", None),
    ] {
        assert!(Query::parse(scope, id, None).is_err(), "{scope} {id:?}");
    }
}

#[test]
fn put_creates_then_updates_by_revision() {
    let (_directory, root) = state();
    let first = put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    assert_eq!(
        (first.revision, first.updated_at, first.replayed),
        (1, 100, false)
    );
    let second = put_site(&root, SITE, 1, r#"{"domain":"a.com","notes":"hi"}"#, 2, 200).unwrap();
    assert_eq!(second.revision, 2);
    let stored = doc(&root, Query::Site(sid(SITE))).unwrap();
    assert_eq!(stored["revision"], 2);
    assert_eq!(stored["updatedAt"], 200);
    assert_eq!(stored["settings"]["notes"], "hi");
}

#[test]
fn a_stale_or_wrong_revision_conflicts_and_writes_nothing() {
    let (_directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    assert_eq!(
        put_site(&root, SITE, 0, r#"{"domain":"a.com","notes":"x"}"#, 2, 200).unwrap_err(),
        PanelStateError::Conflict {
            current_revision: 1
        }
    );
    assert_eq!(
        put_site(&root, SITE, 5, r#"{"domain":"a.com","notes":"x"}"#, 3, 200).unwrap_err(),
        PanelStateError::Conflict {
            current_revision: 1
        }
    );
    let stored = doc(&root, Query::Site(sid(SITE))).unwrap();
    assert_eq!(stored["revision"], 1);
    assert!(stored["settings"].get("notes").is_none());
    // A missing document with a non-zero expectation is a conflict too.
    assert_eq!(
        put_site(&root, OTHER, 3, r#"{"domain":"b.com"}"#, 4, 200).unwrap_err(),
        PanelStateError::Conflict {
            current_revision: 0
        }
    );
}

#[test]
fn the_same_request_id_replays_and_writes_nothing() {
    let (_directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    let again = put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 999).unwrap();
    assert_eq!(
        (again.revision, again.updated_at, again.replayed),
        (1, 100, true)
    );
    assert_eq!(
        doc(&root, Query::Site(sid(SITE))).unwrap()["updatedAt"],
        100
    );
}

#[test]
fn server_settings_round_trip() {
    let (_directory, root) = state();
    let request = PutRequest::parse(
        r#"{"scope":"server","expectedRevision":0,"settings":{"aiPolicy":{"enabled":true}}}"#,
    )
    .unwrap();
    assert_eq!(put(&root, &request, &rid(1), 50).unwrap().revision, 1);
    let stored = doc(&root, Query::Server).unwrap();
    assert_eq!(stored["settings"]["aiPolicy"]["enabled"], true);
    assert_eq!(stored["schemaVersion"], SCHEMA_VERSION);
}

#[test]
fn nothing_stored_is_not_found_and_the_index_is_empty() {
    let (_directory, root) = state();
    assert!(!get(&root, &Query::Server, 0).unwrap().found);
    assert!(!get(&root, &Query::Site(sid(SITE)), 0).unwrap().found);
    let index = doc(&root, Query::Index).unwrap();
    assert_eq!(index["sites"], serde_json::json!([]));
    assert_eq!(index["retired"], serde_json::json!([]));
}

#[test]
fn the_index_links_every_document_and_is_recomputed_from_the_files() {
    let (directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    put_site(&root, OTHER, 0, r#"{"domain":"b.com"}"#, 2, 110).unwrap();
    let server =
        PutRequest::parse(r#"{"scope":"server","expectedRevision":0,"settings":{}}"#).unwrap();
    put(&root, &server, &rid(3), 120).unwrap();
    let index = doc(&root, Query::Index).unwrap();
    assert_eq!(index["server"]["revision"], 1);
    let domains: Vec<_> = index["sites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["domain"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(domains, ["a.com", "b.com"]);
    // The stored index file is deleted: get still answers from the files.
    std::fs::remove_file(directory.path().join("panel-state/index.json")).unwrap();
    assert_eq!(
        doc(&root, Query::Index).unwrap()["sites"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn files_and_directories_are_private() {
    let (directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    let mode = |path: &str| {
        std::fs::metadata(directory.path().join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("panel-state"), 0o700);
    assert_eq!(mode("panel-state/sites"), 0o700);
    assert_eq!(mode(&format!("panel-state/sites/{SITE}.json")), 0o600);
    assert_eq!(mode("panel-state/index.json"), 0o600);
    assert_eq!(mode("panel-state/panel-state.lock"), 0o600);
}

#[test]
fn retire_moves_the_document_and_keeps_it_for_180_days() {
    let (directory, root) = state();
    put_site(
        &root,
        SITE,
        0,
        r#"{"domain":"a.com","notes":"keep"}"#,
        1,
        100,
    )
    .unwrap();
    let done = retire(&root, &sid(SITE), &rid(2), 1_000).unwrap();
    assert!(done.retired && !done.replayed);
    assert!(!get(&root, &Query::Site(sid(SITE)), 0).unwrap().found);
    let kept = doc(&root, Query::Retired(sid(SITE))).unwrap();
    assert_eq!(kept["retiredAt"], 1_000);
    assert_eq!(kept["settings"]["notes"], "keep");
    let index = doc(&root, Query::Index).unwrap();
    assert_eq!(index["sites"], serde_json::json!([]));
    assert_eq!(index["retired"][0]["domain"], "a.com");
    assert_eq!(index["retired"][0]["purgeAfter"], 1_000 + RETENTION_SECS);

    // One second before the end of the window nothing is removed.
    put_site(
        &root,
        OTHER,
        0,
        r#"{"domain":"b.com"}"#,
        3,
        1_000 + RETENTION_SECS - 1,
    )
    .unwrap();
    assert!(get(&root, &Query::Retired(sid(SITE)), 0).unwrap().found);
    // At the end of the window the next write removes it.
    put_site(
        &root,
        OTHER,
        1,
        r#"{"domain":"b.com"}"#,
        4,
        1_000 + RETENTION_SECS,
    )
    .unwrap();
    assert!(!get(&root, &Query::Retired(sid(SITE)), 0).unwrap().found);
    assert!(
        !directory
            .path()
            .join(format!("panel-state/retired/{SITE}.json"))
            .exists()
    );
    assert_eq!(RETENTION_SECS, 180 * DAY);
}

#[test]
fn retire_is_idempotent_and_an_absent_site_is_not_an_error() {
    let (_directory, root) = state();
    let none = retire(&root, &sid(SITE), &rid(1), 100).unwrap();
    assert!(!none.retired && !none.replayed);
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 2, 100).unwrap();
    assert!(retire(&root, &sid(SITE), &rid(3), 200).unwrap().retired);
    let replay = retire(&root, &sid(SITE), &rid(3), 300).unwrap();
    assert!(replay.retired && replay.replayed);
    // Another request id finds nothing active.
    let other = retire(&root, &sid(SITE), &rid(4), 300).unwrap();
    assert!(!other.retired);
    assert_eq!(
        doc(&root, Query::Retired(sid(SITE))).unwrap()["retiredAt"],
        200
    );
}

#[test]
fn an_active_site_drops_its_retired_copy() {
    let (_directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    retire(&root, &sid(SITE), &rid(2), 200).unwrap();
    put_site(
        &root,
        SITE,
        0,
        r#"{"domain":"a.com","notes":"back"}"#,
        3,
        300,
    )
    .unwrap();
    assert!(!get(&root, &Query::Retired(sid(SITE)), 0).unwrap().found);
    assert_eq!(doc(&root, Query::Site(sid(SITE))).unwrap()["revision"], 1);
}

#[test]
fn an_unreadable_document_is_unknown_never_guessed_or_purged() {
    let (directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    put_site(&root, OTHER, 0, r#"{"domain":"b.com"}"#, 2, 100).unwrap();
    retire(&root, &sid(OTHER), &rid(3), 100).unwrap();
    let site_path = directory
        .path()
        .join(format!("panel-state/sites/{SITE}.json"));
    std::fs::write(&site_path, b"{ not json").unwrap();
    let retired_path = directory
        .path()
        .join(format!("panel-state/retired/{OTHER}.json"));
    std::fs::write(&retired_path, b"{ not json").unwrap();

    assert_eq!(
        get(&root, &Query::Site(sid(SITE)), 0).unwrap_err(),
        PanelStateError::Corrupt
    );
    assert_eq!(
        put_site(&root, SITE, 1, r#"{"domain":"a.com"}"#, 4, 200).unwrap_err(),
        PanelStateError::Corrupt
    );
    let index = doc(&root, Query::Index).unwrap();
    assert_eq!(index["unreadable"].as_array().unwrap().len(), 2);
    // A later write long after the window leaves the unreadable retired file.
    let third = "223e4567-e89b-12d3-a456-426614174002";
    put_site(
        &root,
        third,
        0,
        r#"{"domain":"c.com"}"#,
        5,
        100 + RETENTION_SECS * 2,
    )
    .unwrap();
    assert!(retired_path.exists());
}

#[test]
fn a_newer_schema_is_unknown_not_misread() {
    let (directory, root) = state();
    put_site(&root, SITE, 0, r#"{"domain":"a.com"}"#, 1, 100).unwrap();
    let path = directory
        .path()
        .join(format!("panel-state/sites/{SITE}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"schemaVersion\": 1", "\"schemaVersion\": 2");
    std::fs::write(&path, text).unwrap();
    assert_eq!(
        get(&root, &Query::Site(sid(SITE)), 0).unwrap_err(),
        PanelStateError::Corrupt
    );
}

#[test]
fn a_large_allowed_document_is_stored_and_one_over_the_limit_is_refused_not_cut() {
    let (_directory, root) = state();
    let big = serde_json::json!({"domain":"a.com","notes":"n".repeat(4000),
        "smokeUrls": (0..50).map(|n| format!("/{}{}", "p".repeat(150), n)).collect::<Vec<_>>()});
    assert!(put_site(&root, SITE, 0, &big.to_string(), 1, 100).is_ok());

    // 150 strings of 1 KiB pass the shape checks but exceed the stored limit.
    let text = "x".repeat(1024);
    let list: Vec<&str> = (0..150).map(|_| text.as_str()).collect();
    let request = PutRequest::parse(
        &serde_json::json!({"scope":"server","expectedRevision":0,
            "settings":{"resourceAlerts":{"list":list}}})
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        put(&root, &request, &rid(2), 100).unwrap_err(),
        PanelStateError::TooLarge
    );
    assert!(!get(&root, &Query::Server, 0).unwrap().found);
}

// ------------------------------------------------------------------ users

fn put_user(
    root: &ManagedRoot,
    user: &str,
    expected: u64,
    settings: &str,
    n: u32,
    now: u64,
) -> Result<WriteOutcome, PanelStateError> {
    let request = PutRequest::parse(&format!(
        r#"{{"scope":"user","user":"{user}","expectedRevision":{expected},"settings":{settings}}}"#
    ))
    .unwrap();
    put(root, &request, &rid(n), now)
}

#[test]
fn user_settings_accept_the_documented_shape_and_reject_the_rest() {
    let parse = |user: &str, settings: &str| {
        PutRequest::parse(&format!(
            r#"{{"scope":"user","user":"{user}","expectedRevision":0,"settings":{settings}}}"#
        ))
    };
    assert!(parse("deploy", "{}").is_ok());
    assert!(parse(
        "ops.user-1",
        r#"{"aiDiagnosticsMaxBundleKb":512,"aiDiagnosticsMaxOutputKb":256,"wpPluginFreshnessCheck":true}"#
    )
    .is_ok());
    for (user, settings, name) in [
        ("Root", "{}", "uppercase user"),
        ("", "{}", "empty user"),
        ("1abc", "{}", "digit first"),
        ("a b", "{}", "space in user"),
        ("a/b", "{}", "slash in user"),
        ("../x", "{}", "traversal"),
        (&"a".repeat(33), "{}", "long user"),
        ("deploy", r#"{"aiDiagnosticsMaxBundleKb":0}"#, "zero limit"),
        (
            "deploy",
            r#"{"aiDiagnosticsMaxOutputKb":65537}"#,
            "limit too high",
        ),
        (
            "deploy",
            r#"{"aiDiagnosticsMaxBundleKb":-1}"#,
            "negative limit",
        ),
        (
            "deploy",
            r#"{"wpPluginFreshnessCheck":"yes"}"#,
            "text for a flag",
        ),
        ("deploy", r#"{"other":1}"#, "unknown field"),
    ] {
        assert!(parse(user, settings).is_err(), "{name} must be rejected");
    }
}

#[test]
fn user_documents_round_trip_conflict_and_appear_in_the_index() {
    let (directory, root) = state();
    assert!(!get(&root, &Query::User("deploy".into()), 0).unwrap().found);
    let first = put_user(
        &root,
        "deploy",
        0,
        r#"{"wpPluginFreshnessCheck":true}"#,
        1,
        100,
    )
    .unwrap();
    assert_eq!(first.revision, 1);
    assert_eq!(
        put_user(&root, "deploy", 0, "{}", 2, 110).unwrap_err(),
        PanelStateError::Conflict {
            current_revision: 1
        }
    );
    put_user(
        &root,
        "deploy",
        1,
        r#"{"aiDiagnosticsMaxBundleKb":64}"#,
        3,
        120,
    )
    .unwrap();
    put_user(&root, "other", 0, "{}", 4, 130).unwrap();
    let stored = doc(&root, Query::User("deploy".into())).unwrap();
    assert_eq!(stored["revision"], 2);
    assert_eq!(stored["settings"]["aiDiagnosticsMaxBundleKb"], 64);
    // One user's document never shows up for another.
    assert_eq!(
        doc(&root, Query::User("other".into())).unwrap()["revision"],
        1
    );
    let index = doc(&root, Query::Index).unwrap();
    let users: Vec<_> = index["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["user"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(users, ["deploy", "other"]);
    let mode = |path: &str| {
        std::fs::metadata(directory.path().join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("panel-state/users"), 0o700);
    assert_eq!(mode("panel-state/users/deploy.json"), 0o600);
    // A replay writes nothing.
    assert!(
        put_user(
            &root,
            "deploy",
            1,
            r#"{"aiDiagnosticsMaxBundleKb":64}"#,
            3,
            999
        )
        .unwrap()
        .replayed
    );
}

#[test]
fn the_user_query_is_closed() {
    assert!(matches!(
        Query::parse("user", None, Some("deploy")),
        Ok(Query::User(_))
    ));
    for (scope, site, user) in [
        ("user", None, None),
        ("user", None, Some("Bad")),
        ("user", Some(SITE), Some("deploy")),
        ("site", Some(SITE), Some("deploy")),
        ("server", None, Some("deploy")),
    ] {
        assert!(
            Query::parse(scope, site, user).is_err(),
            "{scope} {site:?} {user:?}"
        );
    }
}

// ------------------------------------------------------------ backup jobs

fn job(extra: &str) -> String {
    format!(
        r#"{{"name":"nightly","jobType":"db","dbType":"mariadb","database":"shop","remoteName":"r2","bucket":"my-backups","prefix":"backups","schedule":"0 2 * * *","localRetentionDays":7,"remoteRetentionDays":30,"enabled":true{extra}}}"#
    )
}

fn server_with_job(job: &str) -> Result<PutRequest, Rejected> {
    PutRequest::parse(&format!(
        r#"{{"scope":"server","expectedRevision":0,"settings":{{"backupJobs":{{"4f1c0b0e-2d0a-4b53-9c0e-0a1b2c3d4e5f":{job}}}}}}}"#
    ))
}

#[test]
fn backup_jobs_accept_the_documented_shape() {
    assert!(server_with_job(&job("")).is_ok());
    assert!(
        server_with_job(&job(
            r#","path":"/var/www/a.com","excludePatterns":["*.log","cache/"]"#
        ))
        .is_ok()
    );
}

#[test]
fn backup_jobs_reject_each_bad_field() {
    for (extra, name) in [
        (r#","extra":1"#, "unknown field"),
        (r#","path":"relative""#, "relative path"),
        (r#","path":"/a\nb""#, "newline in path"),
        (r#","excludePatterns":[""]"#, "empty pattern"),
        (r#","dbType":"oracle""#, "database type"),
    ] {
        assert!(
            server_with_job(&job(extra)).is_err(),
            "{name} must be rejected"
        );
    }
    for (from, to, name) in [
        (r#""name":"nightly""#, r#""name":"""#, "empty name"),
        (r#""jobType":"db""#, r#""jobType":"cron""#, "job type"),
        (
            r#""database":"shop""#,
            r#""database":"a b""#,
            "database name",
        ),
        (
            r#""remoteName":"r2""#,
            r#""remoteName":"r 2""#,
            "remote name",
        ),
        (
            r#""remoteName":"r2""#,
            r#""remoteName":"-r2""#,
            "remote name dash",
        ),
        (r#""bucket":"my-backups""#, r#""bucket":"a/b""#, "bucket"),
        (
            r#""schedule":"0 2 * * *""#,
            r#""schedule":"0 2 * *""#,
            "four cron fields",
        ),
        (
            r#""schedule":"0 2 * * *""#,
            r#""schedule":"0 2 * * *; rm""#,
            "shell in schedule",
        ),
        (
            r#""localRetentionDays":7"#,
            r#""localRetentionDays":3651"#,
            "retention",
        ),
        (
            r#""localRetentionDays":7"#,
            r#""localRetentionDays":-1"#,
            "negative retention",
        ),
        (r#""enabled":true"#, r#""enabled":1"#, "number for a flag"),
    ] {
        let bad = job("").replacen(from, to, 1);
        assert_ne!(bad, job(""), "{name}: the case must change the job");
        assert!(server_with_job(&bad).is_err(), "{name} must be rejected");
    }
    let id = |id: &str| {
        PutRequest::parse(&format!(
            r#"{{"scope":"server","expectedRevision":0,"settings":{{"backupJobs":{{"{id}":{}}}}}}}"#,
            job("")
        ))
    };
    assert!(id("a/b").is_err());
    assert!(id("").is_err());
    let many: String = (0..101)
        .map(|n| format!(r#""j{n}":{}"#, job("")))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        PutRequest::parse(&format!(
            r#"{{"scope":"server","expectedRevision":0,"settings":{{"backupJobs":{{{many}}}}}}}"#
        ))
        .is_err()
    );
}

#[test]
fn backup_jobs_round_trip_through_the_server_document() {
    let (_directory, root) = state();
    let request = server_with_job(&job(r#","path":"/var/www/a.com""#)).unwrap();
    put(&root, &request, &rid(1), 100).unwrap();
    let stored = doc(&root, Query::Server).unwrap();
    let job = &stored["settings"]["backupJobs"]["4f1c0b0e-2d0a-4b53-9c0e-0a1b2c3d4e5f"];
    assert_eq!(job["remoteName"], "r2");
    assert_eq!(job["path"], "/var/www/a.com");
    assert_eq!(job["enabled"], true);
}
