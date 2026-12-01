//! `system.removeAuthorizedKey`: removes one public key from a local user's
//! `~/.ssh/authorized_keys`. Replaces the panel's raw `ssh.exec` command
//! (`mktemp` + `grep -F -x -v` + rewrite in place).
//!
//! The caller names the account and the key's SHA-256 fingerprint
//! (`SHA256:<base64>`, as `ssh-keygen -lf` prints it), never a raw line, so
//! nothing the caller sends is interpreted as text in the file and the
//! journal only ever holds the fingerprint. Every line whose key has that
//! fingerprint goes, whatever its options or comment; every other line,
//! comment and blank line is kept byte for byte.
//!
//! Safety rules, all checked before anything changes:
//!
//! - the account comes from the local passwd file; its home must be an
//!   absolute path; `.ssh` is opened without following a symlink and must be
//!   owned by the account;
//! - `authorized_keys` is opened without following a symlink, must be a
//!   regular file with one link, owned by the account, and at most
//!   [`MAX_FILE_BYTES`];
//! - the result must still hold at least one key: the operation refuses to
//!   lock the account out by emptying the file;
//! - the replacement is written to a temp file in `.ssh`, given the old
//!   owner, group and mode through its own descriptor, synced, and renamed
//!   over the old file only if the old file is still the one that was read
//!   (inode, size and modification time); otherwise nothing changes and the
//!   caller retries.
//!
//! Idempotency: a key that is not there (or no file at all) is success with
//! `changed: false`. A crash before the rename leaves the old file and at
//! most a `.authorized_keys.wcp-<request-id>.tmp`, which sshd never reads and
//! the next request removes; a crash after it leaves the new file.
//! Serialization: one host-wide lock (`ssh-authorized-keys` scope). Writers
//! outside the engine (an `>>` append by the user) cannot take that lock; the
//! inode/size/mtime check turns such a race into a refusal, not a lost key.

use crate::{
    clock::unix_now_secs,
    error::ErrorCode,
    filesystem::ManagedRoot,
    mutation::preflight,
    process::CancellationToken,
    site::{SiteRelativePath, TrustedRoot},
    transaction::{
        IdempotencyKey, RequestId,
        audit::{self, AuditRecord},
        commit::PreCommit,
        state::{self, TransactionStatus},
    },
    util::read_bounded,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use cap_std::fs::MetadataExt as _;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

pub const OPERATION: &str = "system.removeAuthorizedKey";
pub const PASSWD_FILE: &str = "/etc/passwd";
/// Far above any real `authorized_keys` (a key line is under 1 KiB).
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
const SCOPE: &str = "ssh-authorized-keys";
const SSH_DIR: &str = ".ssh";
const FILE_NAME: &str = "authorized_keys";
const TEMP_PREFIX: &str = ".authorized_keys.wcp-";
const TEMP_SUFFIX: &str = ".tmp";
const FINGERPRINT_PREFIX: &str = "SHA256:";
/// Unpadded base64 of a 32-byte digest.
const FINGERPRINT_DIGEST_CHARS: usize = 43;

/// A local account name: the SSH user name rule the panel-state documents
/// already use.
pub fn valid_user(value: &str) -> bool {
    crate::panel_state::user_name_ok(value)
}

/// `SHA256:` followed by exactly 43 characters of the standard base64
/// alphabet, without padding.
pub fn valid_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(FINGERPRINT_PREFIX)
        .is_some_and(|digest| {
            digest.len() == FINGERPRINT_DIGEST_CHARS
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        })
}

pub struct Request {
    pub user: String,
    pub fingerprint: String,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidUser,
    InvalidFingerprint,
    InvalidRequestId,
    InvalidIdempotencyKey,
}

impl Request {
    pub fn parse(
        user: &str,
        fingerprint: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, RequestError> {
        if !valid_user(user) {
            return Err(RequestError::InvalidUser);
        }
        if !valid_fingerprint(fingerprint) {
            return Err(RequestError::InvalidFingerprint);
        }
        Ok(Self {
            user: user.to_owned(),
            fingerprint: fingerprint.to_owned(),
            request_id: RequestId::parse(request_id).map_err(|_| RequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| RequestError::InvalidIdempotencyKey)?,
        })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveResult {
    pub user: String,
    pub fingerprint: String,
    /// Lines removed (the same key can appear on several lines with
    /// different options).
    pub removed_lines: u32,
    /// Keys left in the file afterwards.
    pub remaining_keys: u32,
    /// `false` when the key (or the file) was not there.
    pub changed: bool,
    pub completed_at_unix_secs: u64,
}

pub struct Context<'a> {
    pub engine_state: &'a ManagedRoot,
    pub passwd_file: &'a Path,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Preflight(preflight::Error),
    ReplayInProgress,
    Cancelled,
    UnknownUser,
    /// The home is not an absolute path, or `.ssh` is a symlink, not a
    /// directory, or not owned by the account.
    UnsafeSshDir,
    /// `authorized_keys` is a symlink, not a regular file, has more than one
    /// link or is not owned by the account.
    UnsafeFile,
    FileTooLarge,
    /// Removing the key would leave no key in the file.
    WouldEmpty,
    /// The file changed between reading and replacing it. Nothing changed.
    FileChanged,
    PostCommit(RemoveResult),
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
                "another authorized_keys change is in progress".into(),
            ),
            Self::ReplayInProgress => (
                ErrorCode::Conflict,
                "the original request is still in progress".into(),
            ),
            Self::Cancelled => (
                ErrorCode::Cancelled,
                "cancelled before authorized_keys was changed".into(),
            ),
            Self::UnknownUser => (
                ErrorCode::NotFound,
                "no local account with that name".into(),
            ),
            Self::UnsafeSshDir => (
                ErrorCode::Conflict,
                "~/.ssh is a symlink, not a directory, or not owned by the account; refusing to \
                 change it"
                    .into(),
            ),
            Self::UnsafeFile => (
                ErrorCode::Conflict,
                "authorized_keys is a symlink, not a regular file, hard-linked, or not owned by \
                 the account; refusing to change it"
                    .into(),
            ),
            Self::FileTooLarge => (
                ErrorCode::InvalidInput,
                "authorized_keys is larger than 1 MiB; refusing to rewrite it".into(),
            ),
            Self::WouldEmpty => (
                ErrorCode::Conflict,
                "refusing to remove the last key from authorized_keys".into(),
            ),
            Self::FileChanged => (
                ErrorCode::Conflict,
                "authorized_keys changed while it was being edited; nothing was changed, try \
                 again"
                    .into(),
            ),
            Self::Replayed { code, message } => (*code, message.clone()),
            Self::Io(_) | Self::Preflight(_) | Self::PostCommit(_) => (
                ErrorCode::Internal,
                "internal authorized_keys operation error".into(),
            ),
        }
    }
}

// ── key lines ────────────────────────────────────────────────────────────────

/// Splits a line into whitespace-separated words, keeping double-quoted
/// spans (with `\"` escapes) inside one word, as sshd reads the options
/// field.
fn words(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => escaped = true,
            '"' => {
                quoted = !quoted;
                start.get_or_insert(index);
            }
            ' ' | '\t' if !quoted => {
                if let Some(begin) = start.take() {
                    out.push(&line[begin..index]);
                }
            }
            _ => {
                start.get_or_insert(index);
            }
        }
    }
    if let Some(begin) = start {
        out.push(&line[begin..]);
    }
    out
}

/// The decoded key blob of `blob` when its embedded type name is `kind`.
fn key_blob(kind: &str, blob: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(blob).ok()?;
    let len = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    (bytes.get(4..4 + len)? == kind.as_bytes()).then_some(bytes)
}

/// The `SHA256:` fingerprint of the key on one `authorized_keys` line, or
/// `None` for a blank line, a comment or a line that holds no valid key.
pub fn line_fingerprint(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?.trim();
    if text.is_empty() || text.starts_with('#') {
        return None;
    }
    let words = words(text);
    // Without options the line starts with the key type; with them, the
    // options field comes first.
    let blob = key_blob(words.first()?, words.get(1)?)
        .or_else(|| key_blob(words.get(1)?, words.get(2)?))?;
    Some(format!(
        "{FINGERPRINT_PREFIX}{}",
        STANDARD_NO_PAD.encode(Sha256::digest(&blob))
    ))
}

struct Edit {
    contents: Vec<u8>,
    removed: u32,
    remaining: u32,
}

/// The file without the lines whose key has `fingerprint`.
fn without_key(contents: &[u8], fingerprint: &str) -> Edit {
    let mut edit = Edit {
        contents: Vec::with_capacity(contents.len()),
        removed: 0,
        remaining: 0,
    };
    for line in contents.split_inclusive(|byte| *byte == b'\n') {
        match line_fingerprint(line) {
            Some(found) if found == fingerprint => edit.removed += 1,
            Some(_) => {
                edit.remaining += 1;
                edit.contents.extend_from_slice(line);
            }
            None => edit.contents.extend_from_slice(line),
        }
    }
    edit
}

// ── accounts ─────────────────────────────────────────────────────────────────

struct Account {
    uid: u32,
    home: String,
}

fn lookup(passwd: &str, name: &str) -> Option<Account> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 || fields[0] != name {
            return None;
        }
        Some(Account {
            uid: fields[2].parse().ok()?,
            home: fields[5].to_owned(),
        })
    })
}

// ── the edit ─────────────────────────────────────────────────────────────────

fn rel(path: &str) -> SiteRelativePath {
    SiteRelativePath::parse(path).expect("fixed relative path")
}

fn open_ssh_dir(account: &Account) -> Result<ManagedRoot, Error> {
    let home = TrustedRoot::parse(&account.home).map_err(|_| Error::UnsafeSshDir)?;
    let home = ManagedRoot::open(&home).map_err(Error::Io)?;
    let ssh = match home.open_child_dir_nofollow(&rel(SSH_DIR)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Error::Io(error)),
        Err(_) => return Err(Error::UnsafeSshDir),
    };
    if ssh.own_metadata().map_err(Error::Io)?.uid() != account.uid {
        return Err(Error::UnsafeSshDir);
    }
    Ok(ssh)
}

/// Removes temp files a crashed earlier request left behind.
fn remove_stale_temps(ssh: &ManagedRoot) -> Result<(), Error> {
    for entry in ssh.child_entries().map_err(Error::Io)? {
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if entry.is_dir || !name.starts_with(TEMP_PREFIX) || !name.ends_with(TEMP_SUFFIX) {
            continue;
        }
        if let Ok(path) = SiteRelativePath::parse(name) {
            let _ = ssh.remove_file(&path);
        }
    }
    Ok(())
}

fn unchanged(a: &cap_std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.ino() == b.ino()
        && a.dev() == b.dev()
        && a.size() == b.size()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
}

fn remove(ctx: &Context<'_>, req: &Request, pre_commit: PreCommit) -> Result<RemoveResult, Error> {
    let passwd = std::fs::read_to_string(ctx.passwd_file).map_err(Error::Io)?;
    let account = lookup(&passwd, &req.user).ok_or(Error::UnknownUser)?;
    let result = |removed: u32, remaining: u32| RemoveResult {
        user: req.user.clone(),
        fingerprint: req.fingerprint.clone(),
        removed_lines: removed,
        remaining_keys: remaining,
        changed: removed > 0,
        completed_at_unix_secs: unix_now_secs(),
    };

    let ssh = match open_ssh_dir(&account) {
        Ok(dir) => dir,
        // No home or no `.ssh`: there is no key to remove.
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(result(0, 0));
        }
        Err(error) => return Err(error),
    };
    remove_stale_temps(&ssh)?;

    let name = rel(FILE_NAME);
    let file = match ssh.symlink_metadata(&name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(result(0, 0)),
        Err(error) => return Err(Error::Io(error)),
        Ok(meta) if !meta.is_file() => return Err(Error::UnsafeFile),
        Ok(_) => ssh
            .open_regular_read(&name)
            .map_err(|_| Error::UnsafeFile)?,
    };
    let before = file.metadata().map_err(Error::Io)?;
    {
        use std::os::unix::fs::MetadataExt as _;
        if before.uid() != account.uid || before.nlink() != 1 {
            return Err(Error::UnsafeFile);
        }
    }
    let contents = read_bounded(&file, MAX_FILE_BYTES)
        .map_err(Error::Io)?
        .ok_or(Error::FileTooLarge)?;
    let edit = without_key(&contents, &req.fingerprint);
    if edit.removed == 0 {
        return Ok(result(0, edit.remaining));
    }
    if edit.remaining == 0 {
        return Err(Error::WouldEmpty);
    }
    pre_commit.check().map_err(|_| Error::Cancelled)?;
    let _post_commit = pre_commit.commit();

    let (uid, gid, mode) = {
        use std::os::unix::fs::MetadataExt as _;
        (before.uid(), before.gid(), before.mode() & 0o777)
    };
    let temp = rel(&format!("{TEMP_PREFIX}{}{TEMP_SUFFIX}", req.request_id));
    let staged = (|| -> Result<(), Error> {
        let mut out = ssh
            .create_new_file_with_mode(&temp, 0o600)
            .map_err(Error::Io)?;
        // Owner and mode go through the descriptor, so a name swapped in
        // `.ssh` (which the account can write) cannot redirect them.
        std::os::unix::fs::fchown(&out, Some(uid), Some(gid)).map_err(Error::Io)?;
        out.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(Error::Io)?;
        out.write_all(&edit.contents).map_err(Error::Io)?;
        out.sync_all().map_err(Error::Io)?;
        drop(out);
        crate::failpoint::hit("ssh_authorized_keys::before_rename");
        let now = ssh.symlink_metadata(&name).map_err(Error::Io)?;
        if !unchanged(&now, &before) {
            return Err(Error::FileChanged);
        }
        ssh.rename(&temp, &name).map_err(Error::Io)?;
        let _ = ssh.sync_all();
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = ssh.remove_file(&temp);
        return Err(error);
    }
    Ok(result(edit.removed, edit.remaining))
}

// ── transaction ──────────────────────────────────────────────────────────────

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<RemoveResult, Error> {
    let scope_path = rel(SCOPE);
    ctx.engine_state
        .create_dir_all(&scope_path)
        .map_err(Error::Io)?;
    let scope = ctx
        .engine_state
        .open_managed_dir(&scope_path)
        .map_err(Error::Io)?;
    for child in ["locks", "transactions", "audit"] {
        scope.create_dir_all(&rel(child)).map_err(Error::Io)?;
    }
    let admitted = match preflight::run(
        &scope,
        req.request_id,
        req.idempotency_key.as_ref(),
        OPERATION,
    )
    .map_err(Error::Preflight)?
    {
        preflight::Outcome::Replay(id) => return replay(&scope, id),
        preflight::Outcome::Proceed(value) => value,
    };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path = rel(&format!("transactions/{}.json", req.request_id));
    let audit_path = rel("audit/events.jsonl");

    let result = match remove(ctx, req, PreCommit::new(cancel.clone())) {
        Ok(value) => value,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };
    state
        .mark_committed(serde_json::to_value(&result).expect("result serializes"))
        .expect("state is in progress");
    if state::save(&scope, &state_path, &state).is_err() {
        drop(lock);
        return Err(Error::PostCommit(result));
    }
    let _ = audit::append(
        &scope,
        &audit_path,
        &AuditRecord::result(req.request_id, true, None),
    );
    drop(lock);
    Ok(result)
}

fn replay(scope: &ManagedRoot, id: RequestId) -> Result<RemoveResult, Error> {
    let loaded = state::load(scope, &rel(&format!("transactions/{id}.json")))
        .map_err(|error| Error::Io(io::Error::other(format!("{error:?}"))))?;
    if loaded.operation != OPERATION {
        return Err(Error::Io(io::Error::other(
            "transaction operation mismatch",
        )));
    }
    match loaded.status {
        TransactionStatus::InProgress => Err(Error::ReplayInProgress),
        TransactionStatus::Committed => loaded
            .outcome
            .and_then(|outcome| outcome.result)
            .ok_or_else(|| Error::Io(io::Error::other("committed record has no result")))
            .and_then(|value| {
                serde_json::from_value(value).map_err(|error| Error::Io(io::Error::other(error)))
            }),
        TransactionStatus::Failed => {
            let (code, message) = loaded
                .outcome
                .map(|outcome| (outcome.error_code, outcome.error_message))
                .unwrap_or_default();
            Err(Error::Replayed {
                code: code.unwrap_or(ErrorCode::Internal),
                message: message.unwrap_or_default(),
            })
        }
    }
}

fn fail(
    scope: &ManagedRoot,
    state_path: &SiteRelativePath,
    audit_path: &SiteRelativePath,
    mut state: state::TransactionState,
    error: Error,
) -> Error {
    let (code, message) = error.protocol();
    let _ = state.mark_failed(code, message);
    let _ = state::save(scope, state_path, &state);
    let _ = audit::append(
        scope,
        audit_path,
        &AuditRecord::result(state.request_id, false, Some(code)),
    );
    error
}

#[cfg(test)]
mod tests;
