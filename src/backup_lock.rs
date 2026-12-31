//! Read-only snapshot of the lock shared by the backup and restore drill agents.

use std::{
    fs::{File, OpenOptions, symlink_metadata},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

use serde::{Deserialize, Serialize};

use crate::{agent_config::ROOT, util::read_bounded};

pub const OPERATION: &str = "backup.lockStatus";
const MAX_PROC_LOCKS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROCESS_FILE_BYTES: u64 = 64 * 1024;
const MAX_MATCHING_LOCKS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Free,
    Held,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Operation {
    RemoteBackup,
    RestoreDrill,
    Unknown,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Status {
    state: State,
    holders: Vec<Operation>,
    waiting: Vec<Operation>,
    #[serde(rename = "restoreDownload", skip_serializing_if = "Option::is_none")]
    restore_download: Option<DownloadProgress>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DownloadProgress {
    snapshot_id: String,
    phase: DownloadPhase,
    downloaded_bytes: u64,
    total_bytes: u64,
    updated_at_unix_secs: u64,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum DownloadPhase {
    Downloading,
    Verifying,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgressRecord {
    pid: u32,
    start_ticks: u64,
    progress: DownloadProgress,
}

impl Status {
    fn empty(state: State) -> Self {
        Self {
            state,
            holders: Vec::new(),
            waiting: Vec::new(),
            restore_download: None,
        }
    }
}

type FileId = (u32, u32, u64);

#[derive(Debug, Eq, PartialEq)]
struct Lock {
    pid: Option<u32>,
    waiting: bool,
}

pub fn status() -> Status {
    let root = Path::new(ROOT);
    inspect(
        &root.join("backups/.lock"),
        Path::new("/proc"),
        &root.join("agents"),
    )
}

fn file_id(path: &Path) -> io::Result<FileId> {
    let metadata = symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let device = metadata.dev();
    Ok((libc::major(device), libc::minor(device), metadata.ino()))
}

fn inspect(path: &Path, proc_root: &Path, agents: &Path) -> Status {
    let id = match file_id(path) {
        Ok(id) => id,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Status::empty(State::Free),
        Err(_) => return Status::empty(State::Unknown),
    };
    let Some(locks) = read_locks(proc_root, id) else {
        return Status::empty(State::Unknown);
    };
    let mut result = Status::empty(if locks.is_empty() {
        State::Free
    } else {
        State::Held
    });
    for lock in &locks {
        let operation = lock
            .pid
            .and_then(|pid| identify_agent(proc_root, pid, agents))
            .unwrap_or(Operation::Unknown);
        if !lock.waiting
            && operation == Operation::RestoreDrill
            && let (Some(pid), Some(directory)) = (lock.pid, path.parent())
        {
            result.restore_download = read_progress(directory, proc_root, pid);
        }
        let group = if lock.waiting {
            &mut result.waiting
        } else {
            &mut result.holders
        };
        if !group.contains(&operation) {
            group.push(operation);
        }
    }
    // Recheck identity after reading process information. An agent can finish
    // or a different process can acquire the same inode while this runs.
    if file_id(path).ok() != Some(id)
        || (!locks.is_empty() && result.holders.is_empty())
        || read_locks(proc_root, id).as_ref() != Some(&locks)
    {
        return Status::empty(State::Unknown);
    }
    result
}

fn read_locks(proc_root: &Path, id: FileId) -> Option<Vec<Lock>> {
    let bytes = read_bounded(
        File::open(proc_root.join("locks")).ok()?,
        MAX_PROC_LOCKS_BYTES,
    )
    .ok()??;
    parse_locks(std::str::from_utf8(&bytes).ok()?, id)
}

fn parse_locks(text: &str, id: FileId) -> Option<Vec<Lock>> {
    let mut matches = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(_number) = fields.next() else {
            continue;
        };
        let mut kind = fields.next()?;
        let mut waiting = false;
        // A blocked request is indented with an arrow after its record number.
        while kind == "->" {
            waiting = true;
            kind = fields.next()?;
        }
        let pid = fields.nth(2)?;
        let file = fields.next()?;
        if parse_file_id(file)? != id {
            continue;
        }
        // With a different lock mechanism the proc record cannot establish
        // whether this filesystem treats it as conflicting with flock.
        if kind != "FLOCK" || matches.len() == MAX_MATCHING_LOCKS {
            return None;
        }
        matches.push(Lock {
            pid: pid.parse::<u32>().ok().filter(|pid| *pid != 0),
            waiting,
        });
    }
    Some(matches)
}

fn parse_file_id(field: &str) -> Option<FileId> {
    let (major, rest) = field.split_once(':')?;
    let (minor, inode) = rest.split_once(':')?;
    Some((
        u32::from_str_radix(major, 16).ok()?,
        u32::from_str_radix(minor, 16).ok()?,
        inode.parse().ok()?,
    ))
}

fn process_file(proc_root: &Path, pid: u32, name: &str) -> Option<Vec<u8>> {
    let path = proc_root.join(pid.to_string()).join(name);
    read_bounded(File::open(path).ok()?, MAX_PROCESS_FILE_BYTES).ok()?
}

fn process_identity(proc_root: &Path, pid: u32) -> Option<(u32, u64)> {
    let stat = process_file(proc_root, pid, "stat")?;
    let stat = std::str::from_utf8(&stat).ok()?;
    // The parent and start time are fields 4 and 22, after the name and state.
    let mut fields = stat.rsplit_once(") ")?.1.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let start_ticks = fields.nth(17)?.parse().ok()?;
    Some((parent, start_ticks))
}

fn read_progress(directory: &Path, proc_root: &Path, pid: u32) -> Option<DownloadProgress> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(directory.join("restore-download.json"))
        .ok()?;
    let metadata = file.metadata().ok()?;
    // SAFETY: geteuid reads the effective UID and takes no arguments.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return None;
    }
    let bytes = read_bounded(file, 1024).ok()??;
    let record: ProgressRecord = serde_json::from_slice(&bytes).ok()?;
    if record.pid != pid || record.start_ticks != process_identity(proc_root, pid)?.1 {
        return None;
    }
    let (timestamp, id) = record.progress.snapshot_id.split_once('-')?;
    if timestamp.is_empty()
        || timestamp.len() > 20
        || !timestamp.bytes().all(|b| b.is_ascii_digit())
        || id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || record.progress.total_bytes == 0
    {
        return None;
    }
    Some(record.progress)
}

fn identify_agent(proc_root: &Path, pid: u32, agents: &Path) -> Option<Operation> {
    // Both agents take the lock in their Python child, launched as
    // `python3 -` by the Bash script. Recognize only the bundled script paths.
    let child = process_file(proc_root, pid, "cmdline")?;
    let mut args = child.strip_suffix(&[0])?.split(|byte| *byte == 0);
    let program = Path::new(std::ffi::OsStr::from_bytes(args.next()?));
    if program.file_name()? != "python3" || args.next()? != b"-" {
        return None;
    }
    let (parent, _) = process_identity(proc_root, pid)?;
    let parent = process_file(proc_root, parent, "cmdline")?;
    let mut args = parent.strip_suffix(&[0])?.split(|byte| *byte == 0);
    let bash = Path::new(std::ffi::OsStr::from_bytes(args.next()?));
    if bash.file_name()? != "bash" {
        return None;
    }
    let script = Path::new(std::ffi::OsStr::from_bytes(args.next()?));
    if script.parent()? != agents {
        return None;
    }
    match script.file_name()?.as_bytes() {
        b"backup-agent.sh" => Some(Operation::RemoteBackup),
        b"backup-restore-drill.sh" => Some(Operation::RestoreDrill),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::fd::AsRawFd,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn kernel_rows_distinguish_holders_and_waiters_on_the_same_inode() {
        let rows = "+1: POSIX ADVISORY WRITE 40 00:0f:123 0 EOF
2: FLOCK ADVISORY WRITE 20 00:0e:123 0 EOF
2: -> FLOCK ADVISORY WRITE 30 00:0e:123 0 EOF
2: -> -> FLOCK ADVISORY WRITE 31 00:0e:123 0 EOF
3: FLOCK ADVISORY WRITE 50 00:0e:124 0 EOF
";
        assert_eq!(
            parse_locks(rows, (0, 14, 123)).unwrap(),
            [
                Lock {
                    pid: Some(20),
                    waiting: false
                },
                Lock {
                    pid: Some(30),
                    waiting: true
                },
                Lock {
                    pid: Some(31),
                    waiting: true
                }
            ]
        );
        assert_eq!(parse_locks(rows, (0, 15, 123)), None);
        assert_eq!(parse_locks(rows, (0, 15, 222)), Some(Vec::new()));
    }

    #[test]
    fn identifies_only_the_two_bundled_agent_scripts() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let child = root.join("20");
        let parent = root.join("10");
        fs::create_dir(&child).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::write(
            child.join("cmdline"),
            b"/usr/bin/python3\0-\0--job-id\0example\0",
        )
        .unwrap();
        fs::write(
            child.join("stat"),
            format!("20 (python3 (child)) S 10 {}42", "0 ".repeat(17)),
        )
        .unwrap();

        for (command, expected) in [
            (
                &b"bash\0/root/.wcp/agents/backup-agent.sh\0"[..],
                Some(Operation::RemoteBackup),
            ),
            (
                &b"/bin/bash\0/root/.wcp/agents/backup-restore-drill.sh\0hidden-argument\0"[..],
                Some(Operation::RestoreDrill),
            ),
            (&b"bash\0/tmp/backup-agent.sh\0"[..], None),
        ] {
            fs::write(parent.join("cmdline"), command).unwrap();
            assert_eq!(
                identify_agent(root, 20, Path::new("/root/.wcp/agents")),
                expected
            );
        }
        fs::remove_dir_all(&parent).unwrap();
        assert_eq!(
            identify_agent(root, 20, Path::new("/root/.wcp/agents")),
            None
        );
    }

    #[test]
    fn only_a_real_kernel_lock_counts_as_held() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join(".lock");
        let proc_root = Path::new("/proc");
        let agents = fixture.path();
        assert_eq!(
            inspect(&path, proc_root, agents),
            Status::empty(State::Free)
        );
        let open = File::create(&path).unwrap();
        assert_eq!(
            inspect(&path, proc_root, agents),
            Status::empty(State::Free)
        );
        // SAFETY: the test owns this open descriptor until `drop`.
        assert_eq!(
            unsafe { libc::flock(open.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert_eq!(
            inspect(&path, proc_root, agents),
            Status {
                state: State::Held,
                holders: vec![Operation::Unknown],
                waiting: Vec::new(),
                restore_download: None,
            }
        );
        // Explicit unlock also covers a concurrent fork that has inherited
        // the descriptor and has not reached exec yet.
        // SAFETY: the test still owns the open descriptor.
        assert_eq!(unsafe { libc::flock(open.as_raw_fd(), libc::LOCK_UN) }, 0);
        drop(open);
        assert_eq!(
            inspect(&path, proc_root, agents),
            Status::empty(State::Free)
        );
        assert_eq!(
            inspect(&path, agents, agents),
            Status::empty(State::Unknown)
        );

        let other_path = fixture.path().join("link");
        symlink(&path, &other_path).unwrap();
        assert_eq!(
            inspect(&other_path, proc_root, agents),
            Status::empty(State::Unknown)
        );
    }

    #[test]
    fn progress_is_bound_to_the_current_process_and_keeps_only_typed_fields() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path();
        let process = directory.join("20");
        fs::create_dir(&process).unwrap();
        let stat = process.join("stat");
        fs::write(&stat, format!("20 (python3) S 10 {}42", "0 ".repeat(17))).unwrap();
        let sample = directory.join("restore-download.json");
        fs::write(&sample, r#"{"pid":20,"start_ticks":42,"progress":{"snapshotId":"1-00000000000000000000000000000000","phase":"downloading","downloadedBytes":123,"totalBytes":456,"updatedAtUnixSecs":100}}"#).unwrap();
        fs::set_permissions(&sample, fs::Permissions::from_mode(0o600)).unwrap();
        let progress = read_progress(directory, directory, 20).unwrap();
        assert_eq!(progress.downloaded_bytes, 123);
        assert!(read_progress(directory, directory, 21).is_none());
        fs::write(&stat, format!("20 (python3) S 10 {}43", "0 ".repeat(17))).unwrap();
        assert!(read_progress(directory, directory, 20).is_none());
    }
}
