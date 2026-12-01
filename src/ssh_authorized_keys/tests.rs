use super::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
};

const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
const ID_2: &str = "123e4567-e89b-12d3-a456-426614174001";
const ID_3: &str = "123e4567-e89b-12d3-a456-426614174002";

// Real keys; the fingerprints are what `ssh-keygen -lf` prints for them.
const ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINUwkZKaOChkgduAwsfTlc+EWRDX1zGWorR5KEn0Caio alice@laptop";
const ED25519_FP: &str = "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g";
const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHLEbIFnAR24yQK1sYwRw0K2eLbeUTqZuxMs6E8MDbeANxVkmrWDAvekjAoJo/JMFIGiBl7GlJ+hRtv9f4Q6oxI= bob";
const ECDSA_FP: &str = "SHA256:5T0gIAC0h4bgxxhbeVSshrPJSOuz8HgN5R6vFnXzjc4";
const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDSSh+8tMB1Ed1cYaIYa/6/BlTlFcl0Tb7S1qYL5lzw3dhWr1MBaQYE5xhtI9/Z28FOQi+U86M4earC67JX1IdDBQlbE9WkAGwnWzpJZLIGv35iU7fj7JATC8rYlOh/XIwzVwpsHOVqVyATsm/rCmyjRF3uXrSIZMdFefjPAfOFtw== carol";
const RSA_FP: &str = "SHA256:hCEdOMMB9HsPwErVwS0yThSrEfDVwM0i9StCxGnTBUQ";

#[test]
fn valid_user_pins_its_accepted_and_rejected_names() {
    for good in ["root", "deploy", "_svc", "web-1", "a.b", &"a".repeat(32)] {
        assert!(valid_user(good), "{good:?}");
    }
    for bad in [
        "",
        "Root",
        "1user",
        "-user",
        ".user",
        "us er",
        "user/x",
        "user:x",
        "usér",
        &"a".repeat(33),
    ] {
        assert!(!valid_user(bad), "{bad:?}");
    }
}

#[test]
fn valid_fingerprint_pins_its_accepted_and_rejected_values() {
    for good in [
        ED25519_FP,
        ECDSA_FP,
        RSA_FP,
        &format!("SHA256:{}", "+/".repeat(21) + "a"),
    ] {
        assert!(valid_fingerprint(good), "{good:?}");
    }
    for bad in [
        "",
        "SHA256:",
        "QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g",
        "sha256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g",
        "MD5:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g",
        "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4",
        "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4g=",
        "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn4gg",
        "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn-g",
        "SHA256:QCrxwyo0qR0MO7ehQ1JIItsxTVsqTL0DINpEPUZrn g",
    ] {
        assert!(!valid_fingerprint(bad), "{bad:?}");
    }
}

#[test]
fn line_fingerprint_matches_ssh_keygen_with_and_without_options() {
    for (line, fp) in [(ED25519, ED25519_FP), (ECDSA, ECDSA_FP), (RSA, RSA_FP)] {
        assert_eq!(line_fingerprint(line.as_bytes()).as_deref(), Some(fp));
        assert_eq!(
            line_fingerprint(format!("  {line}\r\n").as_bytes()).as_deref(),
            Some(fp)
        );
    }
    let with_options =
        format!("from=\"10.0.0.1\",command=\"echo \\\"a b\\\" done\",no-pty {ED25519}\n");
    assert_eq!(
        line_fingerprint(with_options.as_bytes()).as_deref(),
        Some(ED25519_FP)
    );
    let no_comment = ED25519.rsplit_once(' ').unwrap().0;
    assert_eq!(
        line_fingerprint(no_comment.as_bytes()).as_deref(),
        Some(ED25519_FP)
    );
}

#[test]
fn line_fingerprint_ignores_lines_without_a_valid_key() {
    let blob = ED25519.split(' ').nth(1).unwrap();
    for line in [
        String::new(),
        "   \n".into(),
        format!("# {ED25519}"),
        "ssh-ed25519".into(),
        "ssh-ed25519 not-base64!".into(),
        // The blob's own type name must match the word before it.
        format!("ssh-rsa {blob} wrong-type"),
        "ssh-ed25519 AAAA".into(),
    ] {
        assert_eq!(line_fingerprint(line.as_bytes()), None, "{line:?}");
    }
    assert_eq!(line_fingerprint(b"ssh-ed25519 \xff\xfe"), None);
}

struct Host {
    dir: tempfile::TempDir,
    uid: u32,
}

impl Host {
    /// A home with `.ssh/authorized_keys` holding `contents` (mode 0640) and
    /// a passwd file naming `alice` with this process's uid.
    fn new(contents: &str) -> Self {
        let host = Self::empty();
        fs::create_dir(host.ssh()).unwrap();
        fs::set_permissions(host.ssh(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(host.file(), contents).unwrap();
        fs::set_permissions(host.file(), fs::Permissions::from_mode(0o640)).unwrap();
        host
    }

    fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: getuid has no failure mode.
        let uid = unsafe { libc::getuid() };
        for sub in ["state", "home"] {
            fs::create_dir(dir.path().join(sub)).unwrap();
        }
        let host = Self { dir, uid };
        host.passwd(uid);
        host
    }

    fn passwd(&self, uid: u32) {
        fs::write(
            self.dir.path().join("passwd"),
            format!(
                "root:x:0:0:root:/root:/bin/sh\nalice:x:{uid}:{gid}:Alice:{}:/bin/sh\n",
                self.dir.path().join("home").display(),
                // SAFETY: getgid has no failure mode.
                gid = unsafe { libc::getgid() },
            ),
        )
        .unwrap();
    }

    fn ssh(&self) -> PathBuf {
        self.dir.path().join("home/.ssh")
    }

    fn file(&self) -> PathBuf {
        self.ssh().join("authorized_keys")
    }

    fn contents(&self) -> String {
        fs::read_to_string(self.file()).unwrap()
    }

    fn run(
        &self,
        user: &str,
        fp: &str,
        id: &str,
        key: Option<&str>,
    ) -> Result<RemoveResult, Error> {
        let state =
            ManagedRoot::open(&TrustedRoot::parse(self.dir.path().join("state")).unwrap()).unwrap();
        let passwd = self.dir.path().join("passwd");
        let ctx = Context {
            engine_state: &state,
            passwd_file: &passwd,
        };
        let req = Request::parse(user, fp, id, key).unwrap();
        execute(&ctx, &req, &CancellationToken::default())
    }

    fn ssh_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.ssh())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

#[test]
fn removes_every_line_of_the_key_and_keeps_the_rest_byte_for_byte() {
    let original = format!(
        "# managed by hand\n{ED25519}\n\nno-pty {RSA}\r\ncommand=\"echo hi\" {ED25519} second\n{ECDSA}"
    );
    let host = Host::new(&original);
    let result = host.run("alice", ED25519_FP, ID, None).unwrap();
    assert!(result.changed);
    assert_eq!(result.removed_lines, 2);
    assert_eq!(result.remaining_keys, 2);
    assert_eq!(result.fingerprint, ED25519_FP);
    assert_eq!(
        host.contents(),
        format!("# managed by hand\n\nno-pty {RSA}\r\n{ECDSA}")
    );
    let meta = fs::metadata(host.file()).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o640);
    assert_eq!(meta.uid(), host.uid);
    assert_eq!(host.ssh_entries(), vec!["authorized_keys"]);
}

#[test]
fn a_missing_key_file_or_directory_changes_nothing() {
    let host = Host::new(&format!("{RSA}\n"));
    let before = fs::metadata(host.file()).unwrap();
    let result = host.run("alice", ED25519_FP, ID, None).unwrap();
    assert!(!result.changed);
    assert_eq!((result.removed_lines, result.remaining_keys), (0, 1));
    let after = fs::metadata(host.file()).unwrap();
    assert_eq!(
        (before.ino(), before.mtime_nsec()),
        (after.ino(), after.mtime_nsec())
    );

    fs::remove_file(host.file()).unwrap();
    assert!(!host.run("alice", ED25519_FP, ID_2, None).unwrap().changed);

    let bare = Host::empty();
    assert!(!bare.run("alice", ED25519_FP, ID, None).unwrap().changed);
}

#[test]
fn refuses_to_remove_the_last_key() {
    let original = format!("# only one\n{ED25519}\n{ED25519} again\n");
    let host = Host::new(&original);
    let error = host.run("alice", ED25519_FP, ID, None).unwrap_err();
    assert!(matches!(error, Error::WouldEmpty), "{error:?}");
    assert_eq!(error.protocol().0, ErrorCode::Conflict);
    assert_eq!(host.contents(), original);
}

#[test]
fn refuses_unsafe_files_and_directories() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    let real = host.dir.path().join("real_keys");
    fs::rename(host.file(), &real).unwrap();
    symlink(&real, host.file()).unwrap();
    assert!(matches!(
        host.run("alice", ED25519_FP, ID, None),
        Err(Error::UnsafeFile)
    ));
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        format!("{ED25519}\n{RSA}\n")
    );

    fs::remove_file(host.file()).unwrap();
    fs::hard_link(&real, host.file()).unwrap();
    assert!(matches!(
        host.run("alice", ED25519_FP, ID_2, None),
        Err(Error::UnsafeFile)
    ));

    fs::remove_file(host.file()).unwrap();
    fs::create_dir(host.file()).unwrap();
    assert!(matches!(
        host.run("alice", ED25519_FP, ID_3, None),
        Err(Error::UnsafeFile)
    ));
}

#[test]
fn refuses_a_symlinked_ssh_directory() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    let elsewhere = host.dir.path().join("elsewhere");
    fs::rename(host.ssh(), &elsewhere).unwrap();
    symlink(&elsewhere, host.ssh()).unwrap();
    assert!(matches!(
        host.run("alice", ED25519_FP, ID, None),
        Err(Error::UnsafeSshDir)
    ));
}

#[test]
fn refuses_files_the_account_does_not_own() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    // The passwd entry names another uid than the one owning the files.
    host.passwd(host.uid + 1);
    assert!(matches!(
        host.run("alice", ED25519_FP, ID, None),
        Err(Error::UnsafeSshDir)
    ));
    assert_eq!(host.contents(), format!("{ED25519}\n{RSA}\n"));
}

#[test]
fn an_unknown_account_is_not_found() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    let error = host.run("mallory", ED25519_FP, ID, None).unwrap_err();
    assert!(matches!(error, Error::UnknownUser));
    assert_eq!(error.protocol().0, ErrorCode::NotFound);
}

#[test]
fn refuses_an_oversized_file() {
    let mut big = format!("{RSA}\n{ED25519}\n");
    big.push_str(&"#".repeat(MAX_FILE_BYTES as usize));
    let host = Host::new(&big);
    assert!(matches!(
        host.run("alice", ED25519_FP, ID, None),
        Err(Error::FileTooLarge)
    ));
}

#[test]
fn removes_temp_files_a_crashed_request_left_behind() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    let stale = host.ssh().join(format!("{TEMP_PREFIX}{ID_3}{TEMP_SUFFIX}"));
    fs::write(&stale, "partial").unwrap();
    fs::write(host.ssh().join("id_ed25519.pub"), ED25519).unwrap();
    host.run("alice", ED25519_FP, ID, None).unwrap();
    assert_eq!(
        host.ssh_entries(),
        vec!["authorized_keys", "id_ed25519.pub"]
    );
}

#[test]
fn a_retry_with_the_same_key_replays_and_a_new_request_finds_nothing() {
    let host = Host::new(&format!("{ED25519}\n{RSA}\n"));
    let first = host.run("alice", ED25519_FP, ID, Some("remove-1")).unwrap();
    let again = host
        .run("alice", ED25519_FP, ID_2, Some("remove-1"))
        .unwrap();
    assert!(first.changed && again.changed);
    assert_eq!(again.completed_at_unix_secs, first.completed_at_unix_secs);
    let fresh = host.run("alice", ED25519_FP, ID_3, None).unwrap();
    assert!(!fresh.changed);
    assert_eq!(host.contents(), format!("{RSA}\n"));
}

#[test]
fn a_failed_request_replays_its_failure() {
    let host = Host::new(&format!("{ED25519}\n"));
    host.run("alice", ED25519_FP, ID, Some("last")).unwrap_err();
    let replayed = host
        .run("alice", ED25519_FP, ID_2, Some("last"))
        .unwrap_err();
    assert!(
        matches!(
            &replayed,
            Error::Replayed {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "{replayed:?}"
    );
}

#[test]
fn request_parse_rejects_bad_input() {
    assert_eq!(
        Request::parse("Bad", ED25519_FP, ID, None).err(),
        Some(RequestError::InvalidUser)
    );
    assert_eq!(
        Request::parse("alice", "SHA256:x", ID, None).err(),
        Some(RequestError::InvalidFingerprint)
    );
    assert_eq!(
        Request::parse("alice", ED25519_FP, "nope", None).err(),
        Some(RequestError::InvalidRequestId)
    );
    assert_eq!(
        Request::parse("alice", ED25519_FP, ID, Some("")).err(),
        Some(RequestError::InvalidIdempotencyKey)
    );
}

// ── system.addAuthorizedKey ──────────────────────────────────────────────────

impl Host {
    fn add(&self, user: &str, line: &str, id: &str, key: Option<&str>) -> Result<AddResult, Error> {
        let state =
            ManagedRoot::open(&TrustedRoot::parse(self.dir.path().join("state")).unwrap()).unwrap();
        let passwd = self.dir.path().join("passwd");
        let ctx = Context {
            engine_state: &state,
            passwd_file: &passwd,
        };
        let req = AddRequest::parse(user, line, id, key).unwrap();
        execute_add(&ctx, &req, &CancellationToken::default())
    }
}

#[test]
fn public_key_line_accepts_plain_keys_and_normalizes_spacing() {
    for (line, fp) in [(ED25519, ED25519_FP), (ECDSA, ECDSA_FP), (RSA, RSA_FP)] {
        let parsed = PublicKeyLine::parse(line).unwrap();
        assert_eq!(
            (parsed.line.as_str(), parsed.fingerprint.as_str()),
            (line, fp)
        );
    }
    let (kind, rest) = ED25519.split_once(' ').unwrap();
    let (blob, comment) = rest.split_once(' ').unwrap();
    let spaced = format!("  {kind}   {blob}  {comment}  \n");
    assert_eq!(PublicKeyLine::parse(&spaced).unwrap().line, ED25519);
    let bare = format!("{kind} {blob}");
    assert_eq!(PublicKeyLine::parse(&bare).unwrap().line, bare);
    let two_words = format!("{kind} {blob} alice at laptop");
    assert_eq!(PublicKeyLine::parse(&two_words).unwrap().line, two_words);
}

#[test]
fn public_key_line_rejects_what_is_not_one_plain_key() {
    let (kind, rest) = ED25519.split_once(' ').unwrap();
    let blob = rest.split_once(' ').unwrap().0;
    let rsa_blob = RSA.split(' ').nth(1).unwrap();
    for (line, expected) in [
        (String::new(), KeyLineError::Empty),
        ("   \n".into(), KeyLineError::Empty),
        (format!("no-pty {ED25519}"), KeyLineError::UnknownType),
        (
            format!("command=\"id\" {ED25519}"),
            KeyLineError::UnknownType,
        ),
        (format!("ssh-dss {blob}"), KeyLineError::UnknownType),
        (kind.to_string(), KeyLineError::InvalidBlob),
        (format!("{kind} not-base64!"), KeyLineError::InvalidBlob),
        // The blob's embedded type must be the one named.
        (format!("{kind} {rsa_blob}"), KeyLineError::InvalidBlob),
        (format!("{ED25519}\n{RSA}"), KeyLineError::ControlCharacter),
        (format!("{kind}\t{blob}"), KeyLineError::ControlCharacter),
        (
            format!("{kind} {blob} a\rb"),
            KeyLineError::ControlCharacter,
        ),
        (
            format!("{kind} {blob} {}", "c".repeat(257)),
            KeyLineError::CommentTooLong,
        ),
        (format!("{kind} {blob} usér"), KeyLineError::CommentTooLong),
        (
            format!("{kind} {}", "A".repeat(MAX_KEY_LINE_BYTES)),
            KeyLineError::TooLong,
        ),
    ] {
        assert_eq!(PublicKeyLine::parse(&line), Err(expected), "{line:?}");
    }
    assert!(PublicKeyLine::parse(&format!("{kind} {blob} {}", "c".repeat(256))).is_ok());
}

#[test]
fn adds_a_key_after_the_existing_lines_keeping_owner_and_mode() {
    // No trailing newline: the new key must start on its own line.
    let original = format!("# mine\n{RSA}");
    let host = Host::new(&original);
    let result = host.add("alice", ED25519, ID, None).unwrap();
    assert!(result.changed && !result.created_file);
    assert_eq!((result.keys, result.fingerprint.as_str()), (2, ED25519_FP));
    assert_eq!(host.contents(), format!("# mine\n{RSA}\n{ED25519}\n"));
    let meta = fs::metadata(host.file()).unwrap();
    assert_eq!((meta.mode() & 0o777, meta.uid()), (0o640, host.uid));
    assert_eq!(host.ssh_entries(), vec!["authorized_keys"]);
}

#[test]
fn a_key_already_there_is_left_as_it_is() {
    // Present with options and another comment: the same key all the same.
    let original = format!(
        "no-pty {} other\n{RSA}\n",
        ED25519.rsplit_once(' ').unwrap().0
    );
    let host = Host::new(&original);
    let before = fs::metadata(host.file()).unwrap();
    let result = host.add("alice", ED25519, ID, None).unwrap();
    assert!(!result.changed && !result.created_file);
    assert_eq!(result.keys, 2);
    assert_eq!(host.contents(), original);
    assert_eq!(fs::metadata(host.file()).unwrap().ino(), before.ino());
}

#[test]
fn creates_ssh_and_the_file_for_the_account_when_missing() {
    let host = Host::empty();
    let result = host.add("alice", ED25519, ID, None).unwrap();
    assert!(result.changed && result.created_file);
    assert_eq!(result.keys, 1);
    assert_eq!(host.contents(), format!("{ED25519}\n"));
    let dir = fs::metadata(host.ssh()).unwrap();
    assert_eq!((dir.mode() & 0o777, dir.uid()), (0o700, host.uid));
    let file = fs::metadata(host.file()).unwrap();
    assert_eq!((file.mode() & 0o777, file.uid()), (0o600, host.uid));

    // `.ssh` there, the file not.
    fs::remove_file(host.file()).unwrap();
    let again = host.add("alice", ED25519, ID_2, None).unwrap();
    assert!(again.created_file);
    assert_eq!(host.contents(), format!("{ED25519}\n"));
}

#[test]
fn refuses_a_missing_home_or_one_the_account_does_not_own() {
    let host = Host::empty();
    host.passwd(host.uid + 1);
    let error = host.add("alice", ED25519, ID, None).unwrap_err();
    assert!(matches!(error, Error::UnsafeHome), "{error:?}");
    assert!(!host.ssh().exists());

    host.passwd(host.uid);
    fs::remove_dir(host.dir.path().join("home")).unwrap();
    let error = host.add("alice", ED25519, ID_2, None).unwrap_err();
    assert!(matches!(error, Error::NoHome), "{error:?}");
    assert_eq!(error.protocol().0, ErrorCode::NotFound);
}

#[test]
fn add_refuses_unsafe_files() {
    let host = Host::new(&format!("{RSA}\n"));
    let real = host.dir.path().join("real_keys");
    fs::rename(host.file(), &real).unwrap();
    symlink(&real, host.file()).unwrap();
    assert!(matches!(
        host.add("alice", ED25519, ID, None),
        Err(Error::UnsafeFile)
    ));
    assert_eq!(fs::read_to_string(&real).unwrap(), format!("{RSA}\n"));

    fs::remove_file(host.file()).unwrap();
    fs::hard_link(&real, host.file()).unwrap();
    assert!(matches!(
        host.add("alice", ED25519, ID_2, None),
        Err(Error::UnsafeFile)
    ));
}

#[test]
fn an_add_retry_replays_and_add_then_remove_round_trips() {
    let host = Host::new(&format!("{RSA}\n"));
    let first = host.add("alice", ED25519, ID, Some("add-1")).unwrap();
    let again = host.add("alice", ED25519, ID_2, Some("add-1")).unwrap();
    assert!(first.changed && again.changed);
    assert_eq!(again.completed_at_unix_secs, first.completed_at_unix_secs);
    let removed = host.run("alice", ED25519_FP, ID_3, None).unwrap();
    assert_eq!(removed.removed_lines, 1);
    assert_eq!(host.contents(), format!("{RSA}\n"));
}

#[test]
fn add_request_parse_rejects_bad_input() {
    assert_eq!(
        AddRequest::parse("Bad", ED25519, ID, None).err(),
        Some(AddRequestError::InvalidUser)
    );
    assert_eq!(
        AddRequest::parse("alice", "ssh-dss AAAA", ID, None).err(),
        Some(AddRequestError::InvalidKey(KeyLineError::UnknownType))
    );
    assert_eq!(
        AddRequest::parse("alice", ED25519, "nope", None).err(),
        Some(AddRequestError::InvalidRequestId)
    );
}
