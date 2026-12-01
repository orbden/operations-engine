//! A short exclusive `flock` on a private file inside a managed directory.
//!
//! Shared by the small state stores that serialize their own readers and
//! writers (the change journal, the panel state documents). The lock file is
//! created `0600` and an existing one is tightened to `0600`. The lock is
//! released when the guard drops, including when the holder panics.

use std::{
    io,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use crate::{filesystem::ManagedRoot, site::SiteRelativePath};

#[derive(Debug, Eq, PartialEq)]
pub enum LockError {
    /// The lock stayed held by someone else for the whole wait.
    Busy,
    /// The lock file could not be created, opened or locked.
    Io,
}

pub struct DirLock(std::fs::File);

impl Drop for DirLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is open until this returns.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Takes the exclusive lock on `name` inside `dir`, retrying for at most
/// `wait`. `name` is a fixed file name chosen by the caller, never user input.
pub fn acquire(dir: &ManagedRoot, name: &str, wait: Duration) -> Result<DirLock, LockError> {
    let path = SiteRelativePath::parse(name).map_err(|_| LockError::Io)?;
    match dir.create_new_file_with_mode(&path, 0o600) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if dir.mode(&path).map_err(|_| LockError::Io)? != 0o600 {
                dir.set_mode(&path, 0o600).map_err(|_| LockError::Io)?;
            }
        }
        Err(_) => return Err(LockError::Io),
    }
    let file = dir.open_or_create_file(&path).map_err(|_| LockError::Io)?;
    let started = Instant::now();
    loop {
        // SAFETY: the descriptor is open for the duration of the call.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result == 0 {
            return Ok(DirLock(file));
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock {
            return Err(LockError::Io);
        }
        if started.elapsed() >= wait {
            return Err(LockError::Busy);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::TrustedRoot;
    use std::os::unix::fs::PermissionsExt;

    fn root() -> (tempfile::TempDir, ManagedRoot) {
        let directory = tempfile::tempdir().unwrap();
        let root = ManagedRoot::open(&TrustedRoot::parse(directory.path()).unwrap()).unwrap();
        (directory, root)
    }

    #[test]
    fn a_second_holder_waits_then_reports_busy_and_the_drop_releases() {
        let (_directory, root) = root();
        let first = acquire(&root, "x.lock", Duration::from_millis(20)).unwrap();
        assert_eq!(
            acquire(&root, "x.lock", Duration::from_millis(20)).err(),
            Some(LockError::Busy)
        );
        drop(first);
        assert!(acquire(&root, "x.lock", Duration::from_millis(20)).is_ok());
    }

    #[test]
    fn the_lock_file_is_private_even_when_it_existed_wider() {
        let (directory, root) = root();
        std::fs::write(directory.path().join("y.lock"), b"").unwrap();
        std::fs::set_permissions(
            directory.path().join("y.lock"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let _guard = acquire(&root, "y.lock", Duration::from_millis(20)).unwrap();
        let mode = std::fs::metadata(directory.path().join("y.lock"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_name_that_is_not_a_plain_file_name_is_refused() {
        let (_directory, root) = root();
        assert_eq!(
            acquire(&root, "../x", Duration::from_millis(5)).err(),
            Some(LockError::Io)
        );
    }
}
