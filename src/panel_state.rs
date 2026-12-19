//! `panelState.get`, `panelState.put` and `panelState.retire`: the panel's
//! non-secret settings, kept on the server so a second computer sees them.
//!
//! The server is the source of truth; the panel keeps a local cache. The
//! engine stores the documents and enforces their shape. It never decides what
//! a setting means.
//!
//! Storage (below the engine state root, root-owned):
//!
//! ```text
//! panel-state/                       0700
//!   panel-state.lock                 0600  flock target, serializes every call
//!   server.json                      0600  settings of the server
//!   sites/<siteId>.json              0600  settings of one site
//!   retired/<siteId>.json            0600  a retired site, kept RETENTION_SECS
//!   index.json                       0600  derived list that links them all
//! ```
//!
//! - **Revisions.** Every document carries a `revision` that starts at 1 and
//!   grows by one on each write. `put` takes `expectedRevision` (0 = the
//!   document must not exist) and refuses with a conflict when it differs. The
//!   engine never merges; the client shows both sides and the user chooses.
//! - **Idempotency.** The request id of the last write is stored in the
//!   document; the same request id again returns the recorded result
//!   (`replayed: true`) and writes nothing.
//! - **Retirement.** `retire` moves a site document to `retired/` and stamps
//!   `retiredAt`. A retired document is removed on the next `put` or `retire`
//!   once it is older than [`RETENTION_SECS`] (the engine is not a daemon, so
//!   there is no timer). A document that cannot be read is never removed.
//! - **Index.** `index.json` is derived from the files, always rewritten last,
//!   and `get` of the index recomputes it from the files, so a torn write can
//!   never make the index lie.
//! - **No secrets.** Every field is a closed, bounded shape. Names that look
//!   like secrets are refused (never rewritten), free text is length-bounded.
//!   The documents are plain JSON and carry no secret on purpose.

pub mod operational;

use std::{collections::BTreeMap, io, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    dir_lock::{self, LockError},
    filesystem::ManagedRoot,
    host_name::is_dns_name_or_ipv4,
    journal::{Environment, SECRET_WORDS},
    site::{SiteId, SiteRelativePath},
    transaction::RequestId,
    util::{charset_ok, read_bounded},
};

pub const GET_OPERATION: &str = "panelState.get";
pub const PUT_OPERATION: &str = "panelState.put";
pub const RETIRE_OPERATION: &str = "panelState.retire";

pub const SCHEMA_VERSION: u32 = 1;
/// How long a retired site's settings are kept: 180 days.
pub const RETENTION_SECS: u64 = 180 * 24 * 60 * 60;
/// Largest stored document and largest accepted request document.
pub const MAX_DOCUMENT_BYTES: usize = 128 * 1024;
/// Most site documents (active plus retired) the engine lists.
pub const MAX_SITES: usize = 2000;

const DIR: &str = "panel-state";
const LOCK: &str = "panel-state.lock";
const LOCK_WAIT: Duration = Duration::from_secs(3);
const SERVER: &str = "server.json";
const INDEX: &str = "index.json";
const SITES: &str = "sites";
const RETIRED: &str = "retired";
const USERS: &str = "users";

/// Fragments that also mark a key as a secret in settings, on top of the
/// journal's secret words.
const SECRET_KEY_FRAGMENTS: &[&str] = &["database_url", "dsn", "private_key"];

#[derive(Debug, Eq, PartialEq)]
pub struct Rejected(&'static str);

impl Rejected {
    pub fn message(&self) -> &'static str {
        self.0
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum PanelStateError {
    /// The lock stayed busy; retry.
    Busy,
    /// A file operation failed.
    Io,
    /// A stored document cannot be read: its state is unknown, never guessed.
    Corrupt,
    /// `expectedRevision` is not the stored revision.
    Conflict { current_revision: u64 },
    /// More site documents than [`MAX_SITES`].
    TooMany,
    /// The document would exceed [`MAX_DOCUMENT_BYTES`].
    TooLarge,
}

impl From<LockError> for PanelStateError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Busy => Self::Busy,
            LockError::Io => Self::Io,
        }
    }
}

impl From<io::Error> for PanelStateError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

// ---------------------------------------------------------------- settings

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseKind {
    Mariadb,
    Postgres,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingSource {
    Manual,
    Provision,
    Wordpress,
    Drupal,
    Joomla,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabaseBinding {
    #[serde(rename = "type")]
    pub kind: DatabaseKind,
    pub name: String,
    pub source: BindingSource,
    /// `postgres-18` and the like; only for a PostgreSQL binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres_line: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeDeploy {
    pub project_dir: String,
    pub script: String,
    pub memory_mb: u32,
    /// Ordinary variables only; a secret-looking name is refused.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_release_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_deployed_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteSettings {
    /// Lowercase host name of the site; it names the site in the index.
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    /// The operator's own note. Plain text, not a place for secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_deploy: Option<NodeDeploy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub smoke_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valkey_slot: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operational_records: BTreeMap<String, Value>,
}

/// Settings of the server. The shapes belong to the panel; the engine bounds
/// them and refuses secret-looking keys.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_alerts: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_policy: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_configs: BTreeMap<String, Value>,
    /// The panel's remote backup jobs, keyed by a stable id the panel
    /// generates. The cloud credentials they use are not part of a job.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub backup_jobs: BTreeMap<String, BackupJob>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operational_records: BTreeMap<String, Value>,
}

/// One remote backup job as the panel records it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupJob {
    pub name: String,
    /// `db` or `files`.
    pub job_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    /// The rclone remote's name (a section header), never its credentials.
    pub remote_name: String,
    pub bucket: String,
    pub prefix: String,
    /// Five cron fields.
    pub schedule: String,
    pub local_retention_days: u32,
    pub remote_retention_days: u32,
    pub enabled: bool,
}

impl BackupJob {
    fn validate(&self) -> Result<(), Rejected> {
        if self.name.is_empty() || !plain_text(&self.name, 128, false) {
            return reject("a backup job name is invalid");
        }
        if !matches!(self.job_type.as_str(), "db" | "files") {
            return reject("a backup job type must be db or files");
        }
        if let Some(kind) = &self.db_type {
            if !matches!(kind.as_str(), "mariadb" | "postgres") {
                return reject("a backup job database type is invalid");
            }
        }
        if let Some(database) = &self.database {
            if !charset_ok(database, 64, name_first, name_rest) {
                return reject("a backup job database name is invalid");
            }
        }
        if let Some(path) = &self.path {
            if !path.starts_with('/') || path.is_empty() || !plain_text(path, 512, false) {
                return reject("a backup job path must be absolute plain text");
            }
        }
        if self.exclude_patterns.len() > 50
            || self
                .exclude_patterns
                .iter()
                .any(|pattern| pattern.is_empty() || !plain_text(pattern, 256, false))
        {
            return reject("a backup job has invalid exclude patterns");
        }
        if !charset_ok(
            &self.remote_name,
            64,
            |b| b.is_ascii_alphanumeric() || b == b'_',
            |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
        ) {
            return reject("a backup job remote name is invalid");
        }
        if !charset_ok(
            &self.bucket,
            63,
            |b| b.is_ascii_alphanumeric(),
            |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'),
        ) {
            return reject("a backup job bucket is invalid");
        }
        if !plain_text(&self.prefix, 255, false) {
            return reject("a backup job prefix is invalid");
        }
        let fields = self.schedule.split(' ').count();
        if fields != 5
            || self.schedule.len() > 64
            || !self
                .schedule
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'/' | b',' | b'-' | b' '))
        {
            return reject("a backup job schedule must be five cron fields");
        }
        if self.local_retention_days > 3650 || self.remote_retention_days > 3650 {
            return reject("a backup job retention is at most 3650 days");
        }
        Ok(())
    }
}

/// Preferences of one SSH user on this server. The user name is a label the
/// client sends, not an authenticated identity: it separates people's settings,
/// it does not protect one person's from another's.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_diagnostics_max_bundle_kb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_diagnostics_max_output_kb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wp_plugin_freshness_check: Option<bool>,
}

impl UserSettings {
    pub fn validate(&self) -> Result<(), Rejected> {
        for value in [
            self.ai_diagnostics_max_bundle_kb,
            self.ai_diagnostics_max_output_kb,
        ]
        .into_iter()
        .flatten()
        {
            if !(1..=65_536).contains(&value) {
                return reject("an AI diagnostics limit must be between 1 and 65536 KB");
            }
        }
        Ok(())
    }
}

/// An SSH user name: lowercase letters, digits, `_`, `-` and `.`, at most 32
/// bytes, starting with a letter or `_`.
pub(crate) fn user_name_ok(value: &str) -> bool {
    charset_ok(
        value,
        32,
        |b| b.is_ascii_lowercase() || b == b'_',
        |b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'),
    )
}

fn reject<T>(message: &'static str) -> Result<T, Rejected> {
    Err(Rejected(message))
}

fn plain_text(value: &str, max: usize, allow_newlines: bool) -> bool {
    value.len() <= max
        && value
            .chars()
            .all(|c| !c.is_control() || (allow_newlines && matches!(c, '\n' | '\r' | '\t')))
}

fn secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_WORDS
        .iter()
        .chain(SECRET_KEY_FRAGMENTS)
        .any(|word| lower.contains(word))
}

fn name_first(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn name_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$')
}

fn token_first(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn token_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn env_first(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn env_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl DatabaseBinding {
    fn validate(&self) -> Result<(), Rejected> {
        if !charset_ok(&self.name, 64, name_first, name_rest) {
            return reject("database name is invalid");
        }
        match (&self.kind, &self.postgres_line) {
            (DatabaseKind::Mariadb, Some(_)) => {
                reject("postgresLine is only valid for a postgres database")
            }
            (_, Some(line))
                if !(line.starts_with("postgres-")
                    && charset_ok(
                        line,
                        32,
                        |b| b.is_ascii_lowercase(),
                        |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-',
                    )) =>
            {
                reject("postgresLine is invalid")
            }
            _ => Ok(()),
        }
    }
}

impl NodeDeploy {
    fn validate(&self) -> Result<(), Rejected> {
        if !plain_text(&self.project_dir, 200, false)
            || self.project_dir.starts_with('/')
            || self.project_dir.split('/').any(|part| part == "..")
        {
            return reject("projectDir must be a relative path without `..`");
        }
        if self.script.is_empty() || !plain_text(&self.script, 200, false) {
            return reject("script is invalid");
        }
        if !(16..=65_536).contains(&self.memory_mb) {
            return reject("memoryMb must be between 16 and 65536");
        }
        if self.env.len() > 64 {
            return reject("env has too many variables");
        }
        for (key, value) in &self.env {
            if !charset_ok(key, 64, env_first, env_rest) {
                return reject("an env variable name is invalid");
            }
            if secret_key(key) {
                return reject("an env variable name looks like a secret");
            }
            if !plain_text(value, 1024, false) {
                return reject("an env variable value is invalid");
            }
        }
        for id in [&self.last_release_id, &self.last_build_id]
            .into_iter()
            .flatten()
        {
            if !charset_ok(id, 64, token_first, token_rest) {
                return reject("a deploy id is invalid");
            }
        }
        Ok(())
    }
}

impl SiteSettings {
    pub fn validate(&self) -> Result<(), Rejected> {
        if !operational::valid_records(true, &self.operational_records) {
            return reject("Invalid site operational records");
        }
        if self.domain != self.domain.to_ascii_lowercase() || !is_dns_name_or_ipv4(&self.domain) {
            return reject("domain must be a lowercase host name");
        }
        if let Some(notes) = &self.notes {
            if !plain_text(notes, 4000, true) {
                return reject("notes are too long or hold control characters");
            }
        }
        if let Some(database) = &self.database {
            database.validate()?;
        }
        if let Some(node) = &self.node_deploy {
            node.validate()?;
        }
        if self.smoke_urls.len() > 50 {
            return reject("smokeUrls has too many entries");
        }
        let mut seen = std::collections::BTreeSet::new();
        for path in &self.smoke_urls {
            let printable = path.bytes().all(|b| (0x21..=0x7e).contains(&b));
            if !path.starts_with('/') || path.len() > 200 || !printable || !seen.insert(path) {
                return reject("a smoke url must be a unique absolute path");
            }
        }
        if self.valkey_slot.is_some_and(|slot| slot > 1023) {
            return reject("valkeySlot must be at most 1023");
        }
        Ok(())
    }
}

const MAX_JSON_DEPTH: usize = 6;
const MAX_JSON_NODES: usize = 500;

fn bounded_json(value: &Value, depth: usize, nodes: &mut usize) -> Result<(), Rejected> {
    *nodes += 1;
    if depth > MAX_JSON_DEPTH || *nodes > MAX_JSON_NODES {
        return reject("a setting is nested too deep or too large");
    }
    match value {
        Value::String(text) if !plain_text(text, 1024, true) => reject("a setting text is invalid"),
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| bounded_json(item, depth + 1, nodes)),
        Value::Object(map) => map.iter().try_for_each(|(key, item)| {
            let key_ok = charset_ok(
                key,
                64,
                |b| b.is_ascii_alphanumeric(),
                |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'),
            );
            if !key_ok {
                return reject("a setting name is invalid");
            }
            if secret_key(key) {
                return reject("a setting name looks like a secret");
            }
            bounded_json(item, depth + 1, nodes)
        }),
        _ => Ok(()),
    }
}

impl ServerSettings {
    pub fn validate(&self) -> Result<(), Rejected> {
        if !operational::valid_records(false, &self.operational_records) {
            return reject("Invalid server operational records");
        }
        let mut nodes = 0;
        for value in [&self.resource_alerts, &self.ai_policy]
            .into_iter()
            .flatten()
        {
            bounded_json(value, 0, &mut nodes)?;
        }
        if self.service_configs.len() > 32 {
            return reject("serviceConfigs has too many services");
        }
        for (name, value) in &self.service_configs {
            if !charset_ok(name, 64, token_first, token_rest) {
                return reject("a service name is invalid");
            }
            bounded_json(value, 0, &mut nodes)?;
        }
        if self.backup_jobs.len() > 100 {
            return reject("backupJobs has too many jobs");
        }
        for (id, job) in &self.backup_jobs {
            if !charset_ok(id, 64, token_first, token_rest) {
                return reject("a backup job id is invalid");
            }
            job.validate()?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- requests

/// One `put`. `expectedRevision` is 0 for a document that must not exist yet.
#[derive(Debug, Deserialize)]
#[serde(
    tag = "scope",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum RawPut {
    Server {
        expected_revision: u64,
        settings: ServerSettings,
    },
    Site {
        site_id: String,
        expected_revision: u64,
        settings: Box<SiteSettings>,
    },
    User {
        user: String,
        expected_revision: u64,
        settings: UserSettings,
    },
}

#[derive(Debug)]
pub enum Target {
    Server,
    Site(SiteId),
    User(String),
}

#[derive(Debug)]
pub enum Settings {
    Server(ServerSettings),
    Site(SiteSettings),
    User(UserSettings),
}

#[derive(Debug)]
pub struct PutRequest {
    pub target: Target,
    pub expected_revision: u64,
    pub settings: Settings,
}

impl PutRequest {
    pub fn parse(json: &str) -> Result<Self, Rejected> {
        let raw: RawPut = serde_json::from_str(json)
            .map_err(|_| Rejected("request is not a valid panelState.put document"))?;
        match raw {
            RawPut::Server {
                expected_revision,
                settings,
            } => {
                settings.validate()?;
                Ok(Self {
                    target: Target::Server,
                    expected_revision,
                    settings: Settings::Server(settings),
                })
            }
            RawPut::Site {
                site_id,
                expected_revision,
                settings,
            } => {
                let site = SiteId::parse(&site_id).map_err(|_| Rejected("siteId is invalid"))?;
                settings.validate()?;
                Ok(Self {
                    target: Target::Site(site),
                    expected_revision,
                    settings: Settings::Site(*settings),
                })
            }
            RawPut::User {
                user,
                expected_revision,
                settings,
            } => {
                if !user_name_ok(&user) {
                    return reject("user is invalid");
                }
                settings.validate()?;
                Ok(Self {
                    target: Target::User(user),
                    expected_revision,
                    settings: Settings::User(settings),
                })
            }
        }
    }
}

/// What `get` reads.
#[derive(Debug)]
pub enum Query {
    Index,
    Server,
    Site(SiteId),
    Retired(SiteId),
    User(String),
}

impl Query {
    pub fn parse(scope: &str, site_id: Option<&str>, user: Option<&str>) -> Result<Self, Rejected> {
        let site = |value: Option<&str>| {
            value
                .ok_or(Rejected("site-id is required for this scope"))
                .and_then(|id| SiteId::parse(id).map_err(|_| Rejected("site-id is invalid")))
        };
        if scope == "user" {
            return match (user, site_id) {
                (Some(user), None) if user_name_ok(user) => Ok(Self::User(user.to_string())),
                (Some(_), None) => reject("user is invalid"),
                (None, _) => reject("user is required for this scope"),
                (Some(_), Some(_)) => reject("site-id is not valid for this scope"),
            };
        }
        if user.is_some() {
            return reject("user is only valid for the user scope");
        }
        match (scope, site_id) {
            ("index", None) => Ok(Self::Index),
            ("server", None) => Ok(Self::Server),
            ("index" | "server", Some(_)) => reject("site-id is not valid for this scope"),
            ("site", id) => Ok(Self::Site(site(id)?)),
            ("retired", id) => Ok(Self::Retired(site(id)?)),
            _ => reject("scope must be index, server, site, retired or user"),
        }
    }
}

// --------------------------------------------------------------- documents

/// A stored document. `T` is [`ServerSettings`] or [`SiteSettings`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub revision: u64,
    pub updated_at: u64,
    pub last_request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<u64>,
    pub settings: T,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteOutcome {
    pub revision: u64,
    pub updated_at: u64,
    pub replayed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetireOutcome {
    /// False when there was nothing to retire.
    pub retired: bool,
    pub replayed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetOutcome {
    pub found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IndexServer {
    revision: u64,
    updated_at: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IndexSite {
    site_id: String,
    domain: String,
    revision: u64,
    updated_at: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IndexUser {
    user: String,
    revision: u64,
    updated_at: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IndexRetired {
    site_id: String,
    domain: String,
    retired_at: u64,
    purge_after: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    generated_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<IndexServer>,
    sites: Vec<IndexSite>,
    retired: Vec<IndexRetired>,
    users: Vec<IndexUser>,
    /// Files that exist but cannot be read; their state is unknown.
    unreadable: Vec<String>,
}

/// Reads only what the index needs from a site document, whatever else it holds.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    schema_version: u32,
    revision: u64,
    updated_at: u64,
    #[serde(default)]
    retired_at: Option<u64>,
    settings: SummarySettings,
}

#[derive(Deserialize)]
struct SummarySettings {
    #[serde(default)]
    domain: String,
}

fn rel(path: impl AsRef<std::path::Path>) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("panel state paths are fixed or built from valid ids")
}

fn site_file(site: &SiteId) -> SiteRelativePath {
    rel(format!("{site}.json"))
}

/// Opens (creating, 0700) a directory below `parent`.
fn open_dir(
    parent: &ManagedRoot,
    name: &str,
    create: bool,
) -> Result<Option<ManagedRoot>, PanelStateError> {
    let path = rel(name);
    if create {
        parent.create_dir_all(&path)?;
        if parent.mode(&path)? != 0o700 {
            parent.set_mode(&path, 0o700)?;
        }
    }
    match parent.open_managed_dir(&path) {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => Ok(None),
        Err(_) => Err(PanelStateError::Io),
    }
}

fn read_file(
    dir: &ManagedRoot,
    path: &SiteRelativePath,
) -> Result<Option<Vec<u8>>, PanelStateError> {
    let file = match dir.open_regular_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(PanelStateError::Corrupt),
    };
    match read_bounded(file, MAX_DOCUMENT_BYTES as u64) {
        Ok(Some(bytes)) => Ok(Some(bytes)),
        _ => Err(PanelStateError::Corrupt),
    }
}

fn read_envelope<T: for<'de> Deserialize<'de>>(
    dir: &ManagedRoot,
    path: &SiteRelativePath,
) -> Result<Option<Envelope<T>>, PanelStateError> {
    let Some(bytes) = read_file(dir, path)? else {
        return Ok(None);
    };
    let envelope: Envelope<T> =
        serde_json::from_slice(&bytes).map_err(|_| PanelStateError::Corrupt)?;
    if envelope.schema_version != SCHEMA_VERSION {
        return Err(PanelStateError::Corrupt);
    }
    Ok(Some(envelope))
}

fn write_envelope<T: Serialize>(
    dir: &ManagedRoot,
    path: &SiteRelativePath,
    envelope: &Envelope<T>,
) -> Result<(), PanelStateError> {
    let bytes = serde_json::to_vec_pretty(envelope).map_err(|_| PanelStateError::Io)?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(PanelStateError::TooLarge);
    }
    dir.write_atomic_private(path, &bytes)?;
    Ok(())
}

fn remove_if_present(dir: &ManagedRoot, path: &SiteRelativePath) -> Result<(), PanelStateError> {
    match dir.remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(PanelStateError::Io),
    }
}

fn to_document<T: Serialize>(envelope: Envelope<T>) -> Result<Value, PanelStateError> {
    serde_json::to_value(envelope).map_err(|_| PanelStateError::Io)
}

fn json_names(dir: &ManagedRoot) -> Result<Vec<String>, PanelStateError> {
    let (names, truncated) = dir.file_names_bounded(MAX_SITES + 1)?;
    if truncated {
        return Err(PanelStateError::TooMany);
    }
    Ok(names)
}

/// Builds the index from the files. `unreadable` collects what cannot be read.
fn build_index(root: &ManagedRoot, now: u64) -> Result<Index, PanelStateError> {
    let mut index = Index {
        schema_version: SCHEMA_VERSION,
        generated_at: now,
        server: None,
        sites: Vec::new(),
        retired: Vec::new(),
        users: Vec::new(),
        unreadable: Vec::new(),
    };
    match read_summary(root, &rel(SERVER)) {
        Ok(Some(summary)) => {
            index.server = Some(IndexServer {
                revision: summary.revision,
                updated_at: summary.updated_at,
            })
        }
        Ok(None) => {}
        Err(PanelStateError::Corrupt) => index.unreadable.push(SERVER.to_owned()),
        Err(error) => return Err(error),
    }
    for (folder, retired) in [(SITES, false), (RETIRED, true)] {
        let Some(dir) = open_dir(root, folder, false)? else {
            continue;
        };
        let mut names = json_names(&dir)?;
        names.sort();
        for name in names {
            let Some(id) = name
                .strip_suffix(".json")
                .and_then(|s| SiteId::parse(s).ok())
            else {
                index.unreadable.push(format!("{folder}/{name}"));
                continue;
            };
            let summary = match read_summary(&dir, &site_file(&id)) {
                Ok(Some(summary)) => summary,
                Ok(None) => continue,
                Err(PanelStateError::Corrupt) => {
                    index.unreadable.push(format!("{folder}/{name}"));
                    continue;
                }
                Err(error) => return Err(error),
            };
            if retired {
                let retired_at = summary.retired_at.unwrap_or(summary.updated_at);
                index.retired.push(IndexRetired {
                    site_id: id.to_string(),
                    domain: summary.settings.domain,
                    retired_at,
                    purge_after: retired_at.saturating_add(RETENTION_SECS),
                });
            } else {
                index.sites.push(IndexSite {
                    site_id: id.to_string(),
                    domain: summary.settings.domain,
                    revision: summary.revision,
                    updated_at: summary.updated_at,
                });
            }
        }
    }
    if let Some(dir) = open_dir(root, USERS, false)? {
        let mut names = json_names(&dir)?;
        names.sort();
        for name in names {
            let Some(user) = name
                .strip_suffix(".json")
                .filter(|stem| user_name_ok(stem))
                .map(str::to_owned)
            else {
                index.unreadable.push(format!("{USERS}/{name}"));
                continue;
            };
            match read_summary(&dir, &rel(&name)) {
                Ok(Some(summary)) => index.users.push(IndexUser {
                    user,
                    revision: summary.revision,
                    updated_at: summary.updated_at,
                }),
                Ok(None) => {}
                Err(PanelStateError::Corrupt) => {
                    index.unreadable.push(format!("{USERS}/{name}"));
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(index)
}

fn read_summary(
    dir: &ManagedRoot,
    path: &SiteRelativePath,
) -> Result<Option<Summary>, PanelStateError> {
    let Some(bytes) = read_file(dir, path)? else {
        return Ok(None);
    };
    let summary: Summary = serde_json::from_slice(&bytes).map_err(|_| PanelStateError::Corrupt)?;
    if summary.schema_version != SCHEMA_VERSION {
        return Err(PanelStateError::Corrupt);
    }
    Ok(Some(summary))
}

fn write_index(root: &ManagedRoot, now: u64) -> Result<(), PanelStateError> {
    let index = build_index(root, now)?;
    let bytes = serde_json::to_vec_pretty(&index).map_err(|_| PanelStateError::Io)?;
    root.write_atomic_private(&rel(INDEX), &bytes)?;
    Ok(())
}

/// Removes retired documents older than [`RETENTION_SECS`]. A document that
/// cannot be read is left alone.
fn purge_expired(root: &ManagedRoot, now: u64) -> Result<(), PanelStateError> {
    let Some(dir) = open_dir(root, RETIRED, false)? else {
        return Ok(());
    };
    for name in json_names(&dir)? {
        let Some(id) = name
            .strip_suffix(".json")
            .and_then(|s| SiteId::parse(s).ok())
        else {
            continue;
        };
        let path = site_file(&id);
        if let Ok(Some(summary)) = read_summary(&dir, &path) {
            let retired_at = summary.retired_at.unwrap_or(summary.updated_at);
            if retired_at.saturating_add(RETENTION_SECS) <= now {
                remove_if_present(&dir, &path)?;
            }
        }
    }
    Ok(())
}

// -------------------------------------------------------------- operations

/// Reads one document, or the index. Read-only: it takes the lock so a write
/// in progress is never seen half done, and it writes nothing.
pub fn get(state: &ManagedRoot, query: &Query, now: u64) -> Result<GetOutcome, PanelStateError> {
    let Some(root) = open_dir(state, DIR, false)? else {
        return Ok(match query {
            Query::Index => GetOutcome {
                found: true,
                document: Some(
                    serde_json::to_value(Index {
                        schema_version: SCHEMA_VERSION,
                        generated_at: now,
                        server: None,
                        sites: Vec::new(),
                        retired: Vec::new(),
                        users: Vec::new(),
                        unreadable: Vec::new(),
                    })
                    .map_err(|_| PanelStateError::Io)?,
                ),
            },
            _ => GetOutcome {
                found: false,
                document: None,
            },
        });
    };
    let _guard = dir_lock::acquire(&root, LOCK, LOCK_WAIT)?;
    let document = match query {
        Query::Index => {
            Some(serde_json::to_value(build_index(&root, now)?).map_err(|_| PanelStateError::Io)?)
        }
        Query::Server => read_envelope::<ServerSettings>(&root, &rel(SERVER))?
            .map(to_document)
            .transpose()?,
        Query::User(user) => match open_dir(&root, USERS, false)? {
            Some(dir) => read_envelope::<UserSettings>(&dir, &rel(format!("{user}.json")))?
                .map(to_document)
                .transpose()?,
            None => None,
        },
        Query::Site(id) | Query::Retired(id) => {
            let folder = if matches!(query, Query::Site(_)) {
                SITES
            } else {
                RETIRED
            };
            match open_dir(&root, folder, false)? {
                Some(dir) => read_envelope::<SiteSettings>(&dir, &site_file(id))?
                    .map(to_document)
                    .transpose()?,
                None => None,
            }
        }
    };
    Ok(GetOutcome {
        found: document.is_some(),
        document,
    })
}

fn replay<T>(existing: &Option<Envelope<T>>, request_id: &RequestId) -> Option<WriteOutcome> {
    existing
        .as_ref()
        .filter(|doc| doc.last_request_id == request_id.to_string())
        .map(|doc| WriteOutcome {
            revision: doc.revision,
            updated_at: doc.updated_at,
            replayed: true,
        })
}

fn next_revision<T>(existing: &Option<Envelope<T>>, expected: u64) -> Result<u64, PanelStateError> {
    let current = existing.as_ref().map_or(0, |doc| doc.revision);
    if current != expected {
        return Err(PanelStateError::Conflict {
            current_revision: current,
        });
    }
    Ok(current + 1)
}

/// Writes one settings document under its revision check.
pub fn put(
    state: &ManagedRoot,
    request: &PutRequest,
    request_id: &RequestId,
    now: u64,
) -> Result<WriteOutcome, PanelStateError> {
    let root = open_dir(state, DIR, true)?.ok_or(PanelStateError::Io)?;
    let _guard = dir_lock::acquire(&root, LOCK, LOCK_WAIT)?;
    let outcome = match (&request.target, &request.settings) {
        (Target::Server, Settings::Server(settings)) => {
            let path = rel(SERVER);
            let existing = read_envelope::<ServerSettings>(&root, &path)?;
            if let Some(done) = replay(&existing, request_id) {
                return Ok(done);
            }
            let revision = next_revision(&existing, request.expected_revision)?;
            write_envelope(
                &root,
                &path,
                &Envelope {
                    schema_version: SCHEMA_VERSION,
                    revision,
                    updated_at: now,
                    last_request_id: request_id.to_string(),
                    retired_at: None,
                    settings: settings.clone(),
                },
            )?;
            WriteOutcome {
                revision,
                updated_at: now,
                replayed: false,
            }
        }
        (Target::Site(site), Settings::Site(settings)) => {
            let sites = open_dir(&root, SITES, true)?.ok_or(PanelStateError::Io)?;
            let path = site_file(site);
            let existing = read_envelope::<SiteSettings>(&sites, &path)?;
            if let Some(done) = replay(&existing, request_id) {
                return Ok(done);
            }
            let revision = next_revision(&existing, request.expected_revision)?;
            write_envelope(
                &sites,
                &path,
                &Envelope {
                    schema_version: SCHEMA_VERSION,
                    revision,
                    updated_at: now,
                    last_request_id: request_id.to_string(),
                    retired_at: None,
                    settings: settings.clone(),
                },
            )?;
            // A site that is active again no longer has a retired copy.
            if let Some(retired) = open_dir(&root, RETIRED, false)? {
                remove_if_present(&retired, &path)?;
            }
            WriteOutcome {
                revision,
                updated_at: now,
                replayed: false,
            }
        }
        (Target::User(user), Settings::User(settings)) => {
            let users = open_dir(&root, USERS, true)?.ok_or(PanelStateError::Io)?;
            let path = rel(format!("{user}.json"));
            let existing = read_envelope::<UserSettings>(&users, &path)?;
            if let Some(done) = replay(&existing, request_id) {
                return Ok(done);
            }
            let revision = next_revision(&existing, request.expected_revision)?;
            write_envelope(
                &users,
                &path,
                &Envelope {
                    schema_version: SCHEMA_VERSION,
                    revision,
                    updated_at: now,
                    last_request_id: request_id.to_string(),
                    retired_at: None,
                    settings: settings.clone(),
                },
            )?;
            WriteOutcome {
                revision,
                updated_at: now,
                replayed: false,
            }
        }
        _ => return Err(PanelStateError::Io),
    };
    purge_expired(&root, now)?;
    write_index(&root, now)?;
    Ok(outcome)
}

/// Moves a site's document to `retired/`. Nothing to retire is not an error.
pub fn retire(
    state: &ManagedRoot,
    site: &SiteId,
    request_id: &RequestId,
    now: u64,
) -> Result<RetireOutcome, PanelStateError> {
    let root = open_dir(state, DIR, true)?.ok_or(PanelStateError::Io)?;
    let _guard = dir_lock::acquire(&root, LOCK, LOCK_WAIT)?;
    let sites = open_dir(&root, SITES, true)?.ok_or(PanelStateError::Io)?;
    let retired = open_dir(&root, RETIRED, true)?.ok_or(PanelStateError::Io)?;
    let path = site_file(site);
    let Some(mut document) = read_envelope::<SiteSettings>(&sites, &path)? else {
        let already = read_envelope::<SiteSettings>(&retired, &path)?
            .is_some_and(|doc| doc.last_request_id == request_id.to_string());
        return Ok(RetireOutcome {
            retired: already,
            replayed: already,
        });
    };
    document.retired_at = Some(now);
    document.last_request_id = request_id.to_string();
    // The retired copy is written before the active one is removed, so an
    // interruption leaves both and a retry finishes the move.
    write_envelope(&retired, &path, &document)?;
    remove_if_present(&sites, &path)?;
    purge_expired(&root, now)?;
    write_index(&root, now)?;
    Ok(RetireOutcome {
        retired: true,
        replayed: false,
    })
}

pub mod history;

#[cfg(test)]
mod tests;
