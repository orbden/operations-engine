//! `system.removeAuthorizedKey` and `system.addAuthorizedKey`: remove one
//! public key from, or add one to, a local user's `~/.ssh/authorized_keys`.
//! They replace the panel's raw `ssh.exec` commands (`grep -F -x -v` +
//! rewrite in place, and `echo ... >>`).
//!
//! Adding takes one plain key line (`type base64 [comment]`, no options; see
//! [`PublicKeyLine`]). A key already in the file (by fingerprint, whatever
//! its options) is success with `changed: false`. A missing `.ssh` is created
//! 0700 and a missing file 0600, both owned by the account, and only when the
//! home belongs to the account. The new line goes after the existing ones
//! through the same temp file and rename as a removal, with the same checks.
//!
//! Removal is described below.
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
pub const ADD_OPERATION: &str = "system.addAuthorizedKey";
/// Far above any real public key line (an RSA-16384 key is about 2.8 KiB).
pub const MAX_KEY_LINE_BYTES: usize = 16 * 1024;
pub const MAX_COMMENT_BYTES: usize = 256;
/// The key types `system.addAuthorizedKey` accepts.
pub const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];
const NEW_DIR_MODE: u32 = 0o700;
const NEW_FILE_MODE: u32 = 0o600;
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

/// One public key in the form `ssh-keygen` writes it: a type from
/// [`KEY_TYPES`], the base64 blob (whose embedded type must match) and an
/// optional comment of printable ASCII. Options are not accepted: a key added
/// here is a plain login key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKeyLine {
    /// `type blob[ comment]`, single spaces, no trailing newline.
    pub line: String,
    pub fingerprint: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyLineError {
    Empty,
    TooLong,
    /// A control character (a newline would add a second line).
    ControlCharacter,
    UnknownType,
    InvalidBlob,
    CommentTooLong,
}

impl PublicKeyLine {
    pub fn parse(value: &str) -> Result<Self, KeyLineError> {
        let text = value.trim();
        if text.is_empty() {
            return Err(KeyLineError::Empty);
        }
        if text.len() > MAX_KEY_LINE_BYTES {
            return Err(KeyLineError::TooLong);
        }
        if text.bytes().any(|b| b.is_ascii_control() && b != b' ') {
            return Err(KeyLineError::ControlCharacter);
        }
        let mut words = text.split(' ').filter(|word| !word.is_empty());
        let kind = words.next().ok_or(KeyLineError::Empty)?;
        if !KEY_TYPES.contains(&kind) {
            return Err(KeyLineError::UnknownType);
        }
        let blob_text = words.next().ok_or(KeyLineError::InvalidBlob)?;
        let blob = key_blob(kind, blob_text).ok_or(KeyLineError::InvalidBlob)?;
        let comment = words.collect::<Vec<_>>().join(" ");
        if comment.len() > MAX_COMMENT_BYTES || !comment.is_ascii() {
            return Err(KeyLineError::CommentTooLong);
        }
        let mut line = format!("{kind} {blob_text}");
        if !comment.is_empty() {
            line.push(' ');
            line.push_str(&comment);
        }
        Ok(Self {
            line,
            fingerprint: format!(
                "{FINGERPRINT_PREFIX}{}",
                STANDARD_NO_PAD.encode(Sha256::digest(&blob))
            ),
        })
    }
}

pub struct AddRequest {
    pub user: String,
    pub key: PublicKeyLine,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddRequestError {
    InvalidUser,
    InvalidKey(KeyLineError),
    InvalidRequestId,
    InvalidIdempotencyKey,
}

impl AddRequest {
    pub fn parse(
        user: &str,
        public_key: &str,
        request_id: &str,
        key: Option<&str>,
    ) -> Result<Self, AddRequestError> {
        if !valid_user(user) {
            return Err(AddRequestError::InvalidUser);
        }
        let public_key = PublicKeyLine::parse(public_key).map_err(AddRequestError::InvalidKey)?;
        Ok(Self {
            user: user.to_owned(),
            key: public_key,
            request_id: RequestId::parse(request_id)
                .map_err(|_| AddRequestError::InvalidRequestId)?,
            idempotency_key: key
                .map(IdempotencyKey::parse)
                .transpose()
                .map_err(|_| AddRequestError::InvalidIdempotencyKey)?,
        })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddResult {
    pub user: String,
    pub fingerprint: String,
    /// `false` when a line with this key was already there.
    pub changed: bool,
    /// `.ssh` or `authorized_keys` did not exist and was created.
    pub created_file: bool,
    /// Keys in the file afterwards.
    pub keys: u32,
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
    /// The account's home directory does not exist.
    NoHome,
    /// The home is not owned by the account: `.ssh` is not created there.
    UnsafeHome,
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
    PostCommit(serde_json::Value),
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
            Self::NoHome => (
                ErrorCode::NotFound,
                "the account's home directory does not exist".into(),
            ),
            Self::UnsafeHome => (
                ErrorCode::Conflict,
                "the home directory is not owned by the account; refusing to create ~/.ssh in it"
                    .into(),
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
    gid: u32,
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
            gid: fields[3].parse().ok()?,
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

/// Puts `contents` at `name` in `.ssh` through a temp file and a rename.
/// The temp file gets `owner` (uid, gid, mode) through its own descriptor,
/// so a name swapped in `.ssh` (which the account can write) cannot redirect
/// them. The rename happens only if `name` is still what was read: the same
/// file (`before`), or still nothing (`None`); otherwise nothing changes.
fn replace_file(
    ssh: &ManagedRoot,
    name: &SiteRelativePath,
    before: Option<&std::fs::Metadata>,
    contents: &[u8],
    (uid, gid, mode): (u32, u32, u32),
    request_id: RequestId,
) -> Result<(), Error> {
    let temp = rel(&format!("{TEMP_PREFIX}{request_id}{TEMP_SUFFIX}"));
    let staged = (|| -> Result<(), Error> {
        let mut out = ssh
            .create_new_file_with_mode(&temp, 0o600)
            .map_err(Error::Io)?;
        std::os::unix::fs::fchown(&out, Some(uid), Some(gid)).map_err(Error::Io)?;
        out.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(Error::Io)?;
        out.write_all(contents).map_err(Error::Io)?;
        out.sync_all().map_err(Error::Io)?;
        drop(out);
        crate::failpoint::hit("ssh_authorized_keys::before_rename");
        let still = match (ssh.symlink_metadata(name), before) {
            (Ok(now), Some(before)) => unchanged(&now, before),
            (Err(error), None) => error.kind() == io::ErrorKind::NotFound,
            (Ok(_), None) => false,
            (Err(error), Some(_)) => return Err(Error::Io(error)),
        };
        if !still {
            return Err(Error::FileChanged);
        }
        ssh.rename(&temp, name).map_err(Error::Io)?;
        let _ = ssh.sync_all();
        Ok(())
    })();
    if staged.is_err() {
        let _ = ssh.remove_file(&temp);
    }
    staged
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
    replace_file(
        &ssh,
        &name,
        Some(&before),
        &edit.contents,
        (uid, gid, mode),
        req.request_id,
    )?;
    Ok(result(edit.removed, edit.remaining))
}

/// The account's `.ssh`, created (0700, owned by the account) when it is
/// missing and the home belongs to the account.
fn open_or_create_ssh_dir(account: &Account) -> Result<(ManagedRoot, bool), Error> {
    match open_ssh_dir(account) {
        Ok(dir) => return Ok((dir, false)),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let home = TrustedRoot::parse(&account.home).map_err(|_| Error::UnsafeSshDir)?;
    let home = match ManagedRoot::open(&home) {
        Ok(home) => home,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Error::NoHome),
        Err(error) => return Err(Error::Io(error)),
    };
    if home.own_metadata().map_err(Error::Io)?.uid() != account.uid {
        return Err(Error::UnsafeHome);
    }
    let created = match home.create_dir(&rel(SSH_DIR)) {
        Ok(()) => true,
        // Created meanwhile: the owner check below decides whether to use it.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(Error::Io(error)),
    };
    let ssh = home
        .open_child_dir_nofollow(&rel(SSH_DIR))
        .map_err(|_| Error::UnsafeSshDir)?;
    if created {
        // Only a directory this request made is given to the account.
        ssh.chown_self(account.uid, account.gid)
            .map_err(Error::Io)?;
        ssh.set_own_mode(NEW_DIR_MODE).map_err(Error::Io)?;
    }
    if ssh.own_metadata().map_err(Error::Io)?.uid() != account.uid {
        return Err(Error::UnsafeSshDir);
    }
    Ok((ssh, created))
}

fn add(ctx: &Context<'_>, req: &AddRequest, pre_commit: PreCommit) -> Result<AddResult, Error> {
    let passwd = std::fs::read_to_string(ctx.passwd_file).map_err(Error::Io)?;
    let account = lookup(&passwd, &req.user).ok_or(Error::UnknownUser)?;
    let (ssh, _created_dir) = open_or_create_ssh_dir(&account)?;
    remove_stale_temps(&ssh)?;

    let name = rel(FILE_NAME);
    let existing = match ssh.symlink_metadata(&name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(Error::Io(error)),
        Ok(meta) if !meta.is_file() => return Err(Error::UnsafeFile),
        Ok(_) => {
            let file = ssh
                .open_regular_read(&name)
                .map_err(|_| Error::UnsafeFile)?;
            let meta = file.metadata().map_err(Error::Io)?;
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.uid() != account.uid || meta.nlink() != 1 {
                    return Err(Error::UnsafeFile);
                }
            }
            let contents = read_bounded(&file, MAX_FILE_BYTES)
                .map_err(Error::Io)?
                .ok_or(Error::FileTooLarge)?;
            Some((meta, contents))
        }
    };
    let (contents, keys_before, present) = match &existing {
        None => (Vec::new(), 0, false),
        Some((_, contents)) => {
            let mut keys = 0;
            let mut present = false;
            for line in contents.split_inclusive(|byte| *byte == b'\n') {
                if let Some(found) = line_fingerprint(line) {
                    keys += 1;
                    present |= found == req.key.fingerprint;
                }
            }
            (contents.clone(), keys, present)
        }
    };
    let result = |changed: bool, keys: u32| AddResult {
        user: req.user.clone(),
        fingerprint: req.key.fingerprint.clone(),
        changed,
        created_file: changed && existing.is_none(),
        keys,
        completed_at_unix_secs: unix_now_secs(),
    };
    if present {
        return Ok(result(false, keys_before));
    }
    let mut updated = contents;
    if !updated.is_empty() && !updated.ends_with(b"\n") {
        updated.push(b'\n');
    }
    updated.extend_from_slice(req.key.line.as_bytes());
    updated.push(b'\n');
    if updated.len() as u64 > MAX_FILE_BYTES {
        return Err(Error::FileTooLarge);
    }
    pre_commit.check().map_err(|_| Error::Cancelled)?;
    let _post_commit = pre_commit.commit();
    let owner = match &existing {
        Some((meta, _)) => {
            use std::os::unix::fs::MetadataExt as _;
            (meta.uid(), meta.gid(), meta.mode() & 0o777)
        }
        None => (account.uid, account.gid, NEW_FILE_MODE),
    };
    replace_file(
        &ssh,
        &name,
        existing.as_ref().map(|(meta, _)| meta),
        &updated,
        owner,
        req.request_id,
    )?;
    Ok(result(true, keys_before + 1))
}

// ── transaction ──────────────────────────────────────────────────────────────

pub fn execute(
    ctx: &Context<'_>,
    req: &Request,
    cancel: &CancellationToken,
) -> Result<RemoveResult, Error> {
    transact(
        ctx,
        req.request_id,
        req.idempotency_key.as_ref(),
        OPERATION,
        cancel,
        |pre_commit| remove(ctx, req, pre_commit),
    )
}

pub fn execute_add(
    ctx: &Context<'_>,
    req: &AddRequest,
    cancel: &CancellationToken,
) -> Result<AddResult, Error> {
    transact(
        ctx,
        req.request_id,
        req.idempotency_key.as_ref(),
        ADD_OPERATION,
        cancel,
        |pre_commit| add(ctx, req, pre_commit),
    )
}

/// Runs `body` under the host-wide lock with idempotency admission, a
/// transaction record and an audit entry in the `ssh-authorized-keys` scope.
fn transact<T, F>(
    ctx: &Context<'_>,
    request_id: RequestId,
    key: Option<&IdempotencyKey>,
    operation: &'static str,
    cancel: &CancellationToken,
    body: F,
) -> Result<T, Error>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
    F: FnOnce(PreCommit) -> Result<T, Error>,
{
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
    let admitted =
        match preflight::run(&scope, request_id, key, operation).map_err(Error::Preflight)? {
            preflight::Outcome::Replay(id) => return replay(&scope, id, operation),
            preflight::Outcome::Proceed(value) => value,
        };
    let preflight::Admitted { lock, mut state } = admitted;
    let state_path = rel(&format!("transactions/{request_id}.json"));
    let audit_path = rel("audit/events.jsonl");

    let result = match body(PreCommit::new(cancel.clone())) {
        Ok(value) => value,
        Err(error) => return Err(fail(&scope, &state_path, &audit_path, state, error)),
    };
    let encoded = serde_json::to_value(&result).expect("result serializes");
    state
        .mark_committed(encoded.clone())
        .expect("state is in progress");
    if state::save(&scope, &state_path, &state).is_err() {
        drop(lock);
        return Err(Error::PostCommit(encoded));
    }
    let _ = audit::append(
        &scope,
        &audit_path,
        &AuditRecord::result(request_id, true, None),
    );
    drop(lock);
    Ok(result)
}

fn replay<T: serde::de::DeserializeOwned>(
    scope: &ManagedRoot,
    id: RequestId,
    operation: &str,
) -> Result<T, Error> {
    let loaded = state::load(scope, &rel(&format!("transactions/{id}.json")))
        .map_err(|error| Error::Io(io::Error::other(format!("{error:?}"))))?;
    if loaded.operation != operation {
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
