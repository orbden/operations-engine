//! `panelState.historyList` and `panelState.historyAppend`: the panel's
//! configuration history (site config files, Compose files, stack deploys),
//! kept on the server per SSH user.
//!
//! ```text
//! panel-state/history/<user>/         0700
//!   siteConfig.json                   0600  entries, newest kept
//!   compose.json                      0600
//!   stackDeploy.json                  0600
//! ```
//!
//! History only grows, so two computers never conflict: each entry has an id
//! made from its own content (`entry_id`), appending an id that exists is a
//! no-op, and the panel unions the two sides. At most [`KEEP_PER_KEY`] entries
//! are kept per key (a file name, a stack name); older ones are dropped by the
//! append that pushes them out. The user name is a label the client sends, not
//! an authenticated identity. Content that looks like it holds a secret
//! (`password=…`, `token: …`) is refused, never rewritten.

use std::io;

use serde::{Deserialize, Serialize};

use super::{
    DIR, LOCK, LOCK_WAIT, PanelStateError, Rejected, dir_lock, open_dir, rel, user_name_ok,
};
use crate::{
    filesystem::ManagedRoot,
    journal::has_secret_assignment,
    util::{charset_ok, read_bounded, sha256_hex},
};

pub const LIST_OPERATION: &str = "panelState.historyList";
pub const APPEND_OPERATION: &str = "panelState.historyAppend";

const HISTORY: &str = "history";
pub const SCHEMA_VERSION: u32 = 1;
/// Entries kept per key.
pub const KEEP_PER_KEY: usize = 50;
/// Largest entry content.
pub const MAX_CONTENT_BYTES: usize = 64 * 1024;
/// Largest stored history file and largest request document.
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Most entries one list answers.
pub const MAX_LIST: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    SiteConfig,
    Compose,
    StackDeploy,
}

impl Kind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "siteConfig" => Some(Self::SiteConfig),
            "compose" => Some(Self::Compose),
            "stackDeploy" => Some(Self::StackDeploy),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::SiteConfig => "siteConfig",
            Self::Compose => "compose",
            Self::StackDeploy => "stackDeploy",
        }
    }
}

/// The identity of an entry: SHA-256 of its kind, key, time and content, each
/// followed by a NUL. The panel computes the same value for its own rows.
pub fn entry_id(kind: Kind, key: &str, at: u64, content: &str) -> String {
    let mut bytes = Vec::new();
    for part in [kind.name(), key, &at.to_string(), content] {
        bytes.extend_from_slice(part.as_bytes());
        bytes.push(0);
    }
    sha256_hex(&bytes)
}

fn key_ok(key: &str) -> bool {
    charset_ok(
        key,
        128,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'),
    )
}

fn content_ok(content: &str) -> Result<(), Rejected> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(Rejected("content is too large"));
    }
    if content
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(Rejected("content holds control characters"));
    }
    if has_secret_assignment(&content.to_ascii_lowercase()) {
        return Err(Rejected("content looks like it holds a secret"));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub key: String,
    pub at: u64,
    pub content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAppend {
    user: String,
    kind: String,
    key: String,
    at: u64,
    content: String,
}

#[derive(Debug)]
pub struct AppendRequest {
    pub user: String,
    pub kind: Kind,
    pub key: String,
    pub at: u64,
    pub content: String,
}

impl AppendRequest {
    pub fn parse(json: &str) -> Result<Self, Rejected> {
        let raw: RawAppend = serde_json::from_str(json)
            .map_err(|_| Rejected("request is not a valid panelState.historyAppend document"))?;
        if !user_name_ok(&raw.user) {
            return Err(Rejected("user is invalid"));
        }
        let kind = Kind::parse(&raw.kind).ok_or(Rejected("kind is invalid"))?;
        if !key_ok(&raw.key) {
            return Err(Rejected("key is invalid"));
        }
        if raw.at == 0 || raw.at > 253_402_300_799 {
            return Err(Rejected("at is not a plausible Unix time"));
        }
        content_ok(&raw.content)?;
        Ok(Self {
            user: raw.user,
            kind,
            key: raw.key,
            at: raw.at,
            content: raw.content,
        })
    }
}

#[derive(Debug)]
pub struct ListRequest {
    pub user: String,
    pub kind: Kind,
    pub key: Option<String>,
    pub limit: usize,
}

impl ListRequest {
    pub fn parse(
        user: &str,
        kind: &str,
        key: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Self, Rejected> {
        if !user_name_ok(user) {
            return Err(Rejected("user is invalid"));
        }
        let kind = Kind::parse(kind).ok_or(Rejected("kind is invalid"))?;
        if key.is_some_and(|key| !key_ok(key)) {
            return Err(Rejected("key is invalid"));
        }
        Ok(Self {
            user: user.to_string(),
            kind,
            key: key.map(str::to_owned),
            limit: limit.unwrap_or(MAX_LIST).clamp(1, MAX_LIST),
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct File {
    schema_version: u32,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppendOutcome {
    pub id: String,
    /// False when an entry with this id was already there.
    pub added: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListOutcome {
    pub entries: Vec<Entry>,
    /// More entries exist than `limit` returned.
    pub truncated: bool,
}

fn user_dir(
    root: &ManagedRoot,
    user: &str,
    create: bool,
) -> Result<Option<ManagedRoot>, PanelStateError> {
    let Some(history) = open_dir(root, HISTORY, create)? else {
        return Ok(None);
    };
    open_dir(&history, user, create)
}

fn read_file(dir: &ManagedRoot, kind: Kind) -> Result<File, PanelStateError> {
    let path = rel(format!("{}.json", kind.name()));
    let handle = match dir.open_regular_read(&path) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(File {
                schema_version: SCHEMA_VERSION,
                entries: Vec::new(),
            });
        }
        Err(_) => return Err(PanelStateError::Corrupt),
    };
    let bytes = match read_bounded(handle, MAX_FILE_BYTES as u64) {
        Ok(Some(bytes)) => bytes,
        _ => return Err(PanelStateError::Corrupt),
    };
    let file: File = serde_json::from_slice(&bytes).map_err(|_| PanelStateError::Corrupt)?;
    if file.schema_version != SCHEMA_VERSION {
        return Err(PanelStateError::Corrupt);
    }
    Ok(file)
}

fn newest_first(entries: &mut [Entry]) {
    entries.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| b.id.cmp(&a.id)));
}

/// Appends one entry (a no-op when its id exists) and drops what falls out of
/// the newest [`KEEP_PER_KEY`] of its key.
pub fn append(
    state: &ManagedRoot,
    request: &AppendRequest,
) -> Result<AppendOutcome, PanelStateError> {
    let root = open_dir(state, DIR, true)?.ok_or(PanelStateError::Io)?;
    let _guard = dir_lock::acquire(&root, LOCK, LOCK_WAIT)?;
    let dir = user_dir(&root, &request.user, true)?.ok_or(PanelStateError::Io)?;
    let mut file = read_file(&dir, request.kind)?;
    let id = entry_id(request.kind, &request.key, request.at, &request.content);
    if file.entries.iter().any(|entry| entry.id == id) {
        return Ok(AppendOutcome { id, added: false });
    }
    file.entries.push(Entry {
        id: id.clone(),
        key: request.key.clone(),
        at: request.at,
        content: request.content.clone(),
    });
    let mut same: Vec<Entry> = file
        .entries
        .iter()
        .filter(|entry| entry.key == request.key)
        .cloned()
        .collect();
    newest_first(&mut same);
    let dropped: Vec<String> = same
        .iter()
        .skip(KEEP_PER_KEY)
        .map(|entry| entry.id.clone())
        .collect();
    file.entries.retain(|entry| !dropped.contains(&entry.id));
    let kept = file.entries.iter().any(|entry| entry.id == id);
    let bytes = serde_json::to_vec(&file).map_err(|_| PanelStateError::Io)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(PanelStateError::TooLarge);
    }
    dir.write_atomic_private(&rel(format!("{}.json", request.kind.name())), &bytes)?;
    Ok(AppendOutcome { id, added: kept })
}

/// Entries of one kind (and key) for one user, newest first.
pub fn list(state: &ManagedRoot, request: &ListRequest) -> Result<ListOutcome, PanelStateError> {
    let Some(root) = open_dir(state, DIR, false)? else {
        return Ok(ListOutcome {
            entries: Vec::new(),
            truncated: false,
        });
    };
    let _guard = dir_lock::acquire(&root, LOCK, LOCK_WAIT)?;
    let Some(dir) = user_dir(&root, &request.user, false)? else {
        return Ok(ListOutcome {
            entries: Vec::new(),
            truncated: false,
        });
    };
    let mut entries: Vec<Entry> = read_file(&dir, request.kind)?
        .entries
        .into_iter()
        .filter(|entry| request.key.as_deref().is_none_or(|key| entry.key == key))
        .collect();
    newest_first(&mut entries);
    let truncated = entries.len() > request.limit;
    entries.truncate(request.limit);
    Ok(ListOutcome { entries, truncated })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::site::TrustedRoot;

    fn state() -> (tempfile::TempDir, ManagedRoot) {
        let directory = tempfile::tempdir().unwrap();
        let root = ManagedRoot::open(&TrustedRoot::parse(directory.path()).unwrap()).unwrap();
        (directory, root)
    }

    fn request(user: &str, kind: &str, key: &str, at: u64, content: &str) -> AppendRequest {
        AppendRequest::parse(
            &serde_json::json!({"user": user, "kind": kind, "key": key, "at": at, "content": content})
                .to_string(),
        )
        .unwrap()
    }

    fn list_all(root: &ManagedRoot, user: &str, kind: &str, key: Option<&str>) -> ListOutcome {
        list(root, &ListRequest::parse(user, kind, key, None).unwrap()).unwrap()
    }

    #[test]
    fn the_entry_id_formula_is_pinned() {
        // The panel computes the same value for its own rows; both sides test
        // this vector, so changing the formula breaks both loudly.
        assert_eq!(
            entry_id(
                Kind::SiteConfig,
                "a.com.caddyfile",
                1_700_000_000,
                "x {\n}\n"
            ),
            "3a5a44e6148b7ad40e41e7e3502d89299dd32a25e7b4cba3d62e68baed8aed0b"
        );
        assert_ne!(
            entry_id(Kind::Compose, "k", 1, "c"),
            entry_id(Kind::SiteConfig, "k", 1, "c")
        );
        assert_ne!(
            entry_id(Kind::Compose, "ka", 1, "c"),
            entry_id(Kind::Compose, "k", 1, "ac")
        );
    }

    #[test]
    fn requests_accept_the_documented_shape_and_reject_each_bad_field() {
        let ok = |v: serde_json::Value| AppendRequest::parse(&v.to_string());
        let base = serde_json::json!({"user":"deploy","kind":"siteConfig","key":"a.com.caddyfile","at":1700000000u64,"content":"line\n\tindent"});
        assert!(ok(base.clone()).is_ok());
        let with = |field: &str, value: serde_json::Value| {
            let mut v = base.clone();
            v[field] = value;
            v
        };
        for (field, value, name) in [
            ("user", serde_json::json!("Root"), "uppercase user"),
            ("user", serde_json::json!("../x"), "traversal user"),
            ("kind", serde_json::json!("audit"), "unknown kind"),
            ("key", serde_json::json!(""), "empty key"),
            ("key", serde_json::json!("a/b"), "slash in key"),
            ("key", serde_json::json!("-a"), "dash first"),
            ("key", serde_json::json!("k".repeat(129)), "long key"),
            ("at", serde_json::json!(0), "zero time"),
            ("at", serde_json::json!(999_999_999_999u64), "far future"),
            ("content", serde_json::json!("a\u{0}b"), "NUL"),
            ("content", serde_json::json!("a\u{1b}b"), "escape"),
            (
                "content",
                serde_json::json!("x".repeat(MAX_CONTENT_BYTES + 1)),
                "too large",
            ),
            (
                "content",
                serde_json::json!("MYSQL_ROOT_PASSWORD: hunter2"),
                "password",
            ),
            ("content", serde_json::json!("api_key = abc"), "api key"),
            (
                "content",
                serde_json::json!("Authorization: Bearer x"),
                "authorization",
            ),
        ] {
            assert!(ok(with(field, value)).is_err(), "{name} must be rejected");
        }
        let mut extra = base.clone();
        extra["unknown"] = serde_json::json!(1);
        assert!(ok(extra).is_err());
        assert!(
            ok(with(
                "content",
                serde_json::json!("x".repeat(MAX_CONTENT_BYTES))
            ))
            .is_ok()
        );
        // Words that merely contain a secret word, with no assignment, are fine.
        assert!(
            ok(with(
                "content",
                serde_json::json!("# the password page is /login")
            ))
            .is_ok()
        );
    }

    #[test]
    fn list_requests_are_closed_and_the_limit_is_clamped() {
        assert!(ListRequest::parse("deploy", "compose", None, None).is_ok());
        assert_eq!(
            ListRequest::parse("deploy", "compose", None, Some(0))
                .unwrap()
                .limit,
            1
        );
        assert_eq!(
            ListRequest::parse("deploy", "compose", None, Some(9999))
                .unwrap()
                .limit,
            MAX_LIST
        );
        for (user, kind, key) in [
            ("Bad", "compose", None),
            ("deploy", "x", None),
            ("deploy", "compose", Some("a/b")),
        ] {
            assert!(ListRequest::parse(user, kind, key, None).is_err());
        }
    }

    #[test]
    fn entries_are_listed_newest_first_and_a_repeat_is_not_added_twice() {
        let (directory, root) = state();
        assert!(
            list_all(&root, "deploy", "compose", None)
                .entries
                .is_empty()
        );
        let a = append(&root, &request("deploy", "compose", "stack", 100, "one")).unwrap();
        let b = append(&root, &request("deploy", "compose", "stack", 300, "three")).unwrap();
        append(&root, &request("deploy", "compose", "stack", 200, "two")).unwrap();
        assert!(a.added && b.added);
        let again = append(&root, &request("deploy", "compose", "stack", 100, "one")).unwrap();
        assert_eq!((again.added, again.id.as_str()), (false, a.id.as_str()));
        let all = list_all(&root, "deploy", "compose", None);
        let contents: Vec<_> = all.entries.iter().map(|e| e.content.as_str()).collect();
        assert_eq!(contents, ["three", "two", "one"]);
        assert!(!all.truncated);
        assert_eq!(all.entries[2].id, a.id);

        let limited = list(
            &root,
            &ListRequest::parse("deploy", "compose", None, Some(2)).unwrap(),
        )
        .unwrap();
        assert_eq!(limited.entries.len(), 2);
        assert!(limited.truncated);

        let mode = |path: &str| {
            std::fs::metadata(directory.path().join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("panel-state/history"), 0o700);
        assert_eq!(mode("panel-state/history/deploy"), 0o700);
        assert_eq!(mode("panel-state/history/deploy/compose.json"), 0o600);
    }

    #[test]
    fn users_kinds_and_keys_do_not_mix() {
        let (_directory, root) = state();
        append(
            &root,
            &request("alice", "siteConfig", "a.caddyfile", 1, "A"),
        )
        .unwrap();
        append(
            &root,
            &request("alice", "siteConfig", "b.caddyfile", 2, "B"),
        )
        .unwrap();
        append(&root, &request("alice", "compose", "a.caddyfile", 3, "C")).unwrap();
        append(&root, &request("bob", "siteConfig", "a.caddyfile", 4, "D")).unwrap();
        let alice = list_all(&root, "alice", "siteConfig", None);
        assert_eq!(alice.entries.len(), 2);
        let only_a = list_all(&root, "alice", "siteConfig", Some("a.caddyfile"));
        assert_eq!(only_a.entries.len(), 1);
        assert_eq!(only_a.entries[0].content, "A");
        assert_eq!(
            list_all(&root, "bob", "siteConfig", None).entries[0].content,
            "D"
        );
        assert!(list_all(&root, "bob", "compose", None).entries.is_empty());
        assert!(
            list_all(&root, "carol", "siteConfig", None)
                .entries
                .is_empty()
        );
    }

    #[test]
    fn only_the_newest_fifty_of_a_key_are_kept_and_other_keys_are_untouched() {
        let (_directory, root) = state();
        append(
            &root,
            &request("deploy", "siteConfig", "other.caddyfile", 1, "keep"),
        )
        .unwrap();
        for at in 1..=(KEEP_PER_KEY as u64 + 5) {
            append(
                &root,
                &request("deploy", "siteConfig", "a.caddyfile", at, &format!("v{at}")),
            )
            .unwrap();
        }
        let mine = list_all(&root, "deploy", "siteConfig", Some("a.caddyfile"));
        assert_eq!(mine.entries.len(), KEEP_PER_KEY);
        assert_eq!(mine.entries[0].content, format!("v{}", KEEP_PER_KEY + 5));
        assert_eq!(mine.entries.last().unwrap().content, "v6");
        assert_eq!(
            list_all(&root, "deploy", "siteConfig", Some("other.caddyfile"))
                .entries
                .len(),
            1
        );
        // An entry older than all fifty kept is not stored at all.
        let old = append(
            &root,
            &request("deploy", "siteConfig", "a.caddyfile", 1, "ancient"),
        )
        .unwrap();
        assert!(!old.added);
        assert_eq!(
            list_all(&root, "deploy", "siteConfig", Some("a.caddyfile"))
                .entries
                .len(),
            KEEP_PER_KEY
        );
    }

    #[test]
    fn an_unreadable_history_file_is_unknown_and_is_never_overwritten() {
        let (directory, root) = state();
        append(&root, &request("deploy", "compose", "s", 1, "x")).unwrap();
        let path = directory
            .path()
            .join("panel-state/history/deploy/compose.json");
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(
            list(
                &root,
                &ListRequest::parse("deploy", "compose", None, None).unwrap()
            )
            .unwrap_err(),
            PanelStateError::Corrupt
        );
        assert_eq!(
            append(&root, &request("deploy", "compose", "s", 2, "y")).unwrap_err(),
            PanelStateError::Corrupt
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
        let newer = r#"{"schemaVersion":2,"entries":[]}"#;
        std::fs::write(&path, newer).unwrap();
        assert_eq!(
            append(&root, &request("deploy", "compose", "s", 3, "z")).unwrap_err(),
            PanelStateError::Corrupt
        );
    }
}
