//! A project's own build cache for compiled builds (`node.build` with `kind:
//! "go"` or `"rust"`): the Go build and module caches, or Cargo's registry and
//! `target/`, kept between builds of the same project so a build compiles only
//! what changed.
//!
//! Safety, in the order it matters:
//!
//! - **One cache per project, never shared.** It lives under the project's own
//!   build scope (`node-build/<hash>/cache/<name>`), next to its staging
//!   copies and artifacts. A project can only ever read what its own earlier
//!   builds wrote, so a cache another project poisoned cannot reach it.
//! - **Reset, not repaired.** A cache is thrown away whole when the toolchain
//!   image changed (a stored key differs), when it grew past
//!   [`CACHE_MAX_BYTES`] or [`CACHE_MAX_ENTRIES`], or when it cannot be read
//!   completely (a name that is not text, a tree too deep, an I/O error). It
//!   is never partly trusted.
//! - **No link is ever followed.** The size walk and the removal go through
//!   [`ManagedRoot`] with no-follow opens, so a symlink the build container
//!   planted (it runs as the site's user and writes here) is counted as a
//!   link and left alone, never read through.
//! - **The cache is optional.** When it cannot be prepared the build runs as
//!   it did before, in the staging copy, and the log says so.
//!
//! Nothing here runs a command; the caller mounts [`BuildCache::host_path`]
//! at `/cache` of the sandbox.

use std::{
    io,
    path::{Path, PathBuf},
};

use crate::{filesystem::ManagedRoot, site::SiteRelativePath};

/// The most a project's cache may hold before it is reset (Cargo's `target/`
/// is the large one).
pub const CACHE_MAX_BYTES: u64 = 4 << 30;
/// The most entries (files, directories, links) a cache may hold.
pub const CACHE_MAX_ENTRIES: usize = 400_000;
/// The deepest directory nesting the walk accepts.
const CACHE_MAX_DEPTH: usize = 48;

fn rel(path: impl Into<String>) -> SiteRelativePath {
    SiteRelativePath::parse(path.into()).expect("a fixed cache path is a valid relative path")
}

/// A prepared cache of one project and kind.
#[derive(Debug)]
pub struct BuildCache {
    /// The directory on the host, to mount at `/cache`.
    pub host_path: PathBuf,
    /// Its path below the build scope (`cache/go`, `cache/rust`).
    pub scope_path: SiteRelativePath,
    /// What was done, for the build log (`reused`, `fresh`, `reset: ...`).
    pub note: String,
}

/// Why a cache is thrown away.
#[derive(Debug, PartialEq, Eq)]
enum Reset {
    Key,
    TooBig,
    Unreadable,
}

impl Reset {
    fn note(&self) -> &'static str {
        match self {
            Self::Key => "reset: the toolchain image changed",
            Self::TooBig => "reset: it grew past its limit",
            Self::Unreadable => "reset: it could not be read completely",
        }
    }
}

/// The bytes of everything below `dir`, one walk. Links count as entries
/// (their own size) and are never followed. A limit passed is [`Reset::TooBig`];
/// anything that cannot be read completely is [`Reset::Unreadable`].
fn tree_bytes(dir: &ManagedRoot) -> Result<u64, Reset> {
    fn walk(
        dir: &ManagedRoot,
        depth: usize,
        entries: &mut usize,
        bytes: &mut u64,
    ) -> Result<(), Reset> {
        if depth > CACHE_MAX_DEPTH {
            return Err(Reset::Unreadable);
        }
        let room = CACHE_MAX_ENTRIES.saturating_sub(*entries);
        let children = dir.child_entries_bounded(room).map_err(|_| Reset::TooBig)?;
        for child in children {
            *entries += 1;
            let name = child.name.to_str().ok_or(Reset::Unreadable)?;
            let path = SiteRelativePath::parse(name).map_err(|_| Reset::Unreadable)?;
            let meta = dir.symlink_metadata(&path).map_err(|_| Reset::Unreadable)?;
            *bytes = bytes.saturating_add(meta.len());
            if *bytes > CACHE_MAX_BYTES {
                return Err(Reset::TooBig);
            }
            if child.is_dir {
                let inner = dir
                    .open_child_dir_nofollow(&path)
                    .map_err(|_| Reset::Unreadable)?;
                walk(&inner, depth + 1, entries, bytes)?;
            }
        }
        Ok(())
    }
    let (mut entries, mut bytes) = (0usize, 0u64);
    walk(dir, 0, &mut entries, &mut bytes)?;
    Ok(bytes)
}

/// Prepares `cache/<name>` below `scope` for a build whose toolchain image is
/// `key`: reuses what is there when the key matches and it is within its
/// limits, else starts it empty. The directory is owned by `owner` (the
/// build identity), because the sandbox runs as that user and writes to it.
///
/// `name` is a fixed word (`go`, `rust`), never taken from a request.
pub fn prepare(
    scope: &ManagedRoot,
    scope_dir: &Path,
    name: &'static str,
    key: &str,
    owner: Option<(u32, u32)>,
) -> io::Result<BuildCache> {
    let dir_rel = rel(format!("cache/{name}"));
    let key_rel = rel(format!("cache/{name}.key"));
    scope.create_dir_all(&rel("cache"))?;

    let stored = scope.read_to_string(&key_rel).ok();
    let note = match scope.open_managed_dir(&dir_rel) {
        Err(_) => "fresh".to_owned(),
        Ok(_) if stored.as_deref() != Some(key) => Reset::Key.note().to_owned(),
        Ok(dir) => match tree_bytes(&dir) {
            Ok(bytes) => format!("reused ({} MiB)", bytes >> 20),
            Err(reason) => reason.note().to_owned(),
        },
    };
    if !note.starts_with("fresh") && !note.starts_with("reused") {
        scope.remove_dir_all(&dir_rel)?;
    }
    scope.create_dir_all(&dir_rel)?;
    if let Some((uid, gid)) = owner {
        scope.chown(&dir_rel, uid, gid)?;
    }
    scope.open_managed_dir(&dir_rel)?.set_own_mode(0o755)?;
    if stored.as_deref() != Some(key) {
        scope.write_atomic_private(&key_rel, key.as_bytes())?;
    }
    let host_path = scope_dir.join("cache").join(name);
    // The mount option text is comma separated: a path that could break it is
    // not used.
    if host_path
        .to_str()
        .is_none_or(|text| text.contains([',', '=', '\n']))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the cache path is not usable",
        ));
    }
    Ok(BuildCache {
        host_path,
        scope_path: dir_rel,
        note,
    })
}

/// What clearing a project's cache found and did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cleared {
    /// There was a cache to remove.
    pub cleared: bool,
    /// What it held in bytes; `null` when it was too large or too odd to
    /// measure (it is removed all the same).
    pub bytes: Option<u64>,
}

/// Removes every cache of the project whose build scope is `scope`, whole. A
/// scope without one is not an error: nothing was cached. Links inside are
/// removed, never followed.
pub fn clear(scope: &ManagedRoot) -> io::Result<Cleared> {
    let Ok(dir) = scope.open_managed_dir(&rel("cache")) else {
        return Ok(Cleared {
            cleared: false,
            bytes: Some(0),
        });
    };
    let bytes = tree_bytes(&dir).ok();
    drop(dir);
    scope.remove_dir_all(&rel("cache"))?;
    Ok(Cleared {
        cleared: true,
        bytes,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::site::TrustedRoot;
    use std::fs;

    struct Scope {
        _dir: tempfile::TempDir,
        path: PathBuf,
        root: ManagedRoot,
    }

    fn scope() -> Scope {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scope");
        fs::create_dir(&path).unwrap();
        let root = ManagedRoot::open(&TrustedRoot::parse(&path).unwrap()).unwrap();
        Scope {
            _dir: dir,
            path,
            root,
        }
    }

    fn prepare_go(s: &Scope, key: &str) -> BuildCache {
        prepare(&s.root, &s.path, "go", key, None).unwrap()
    }

    #[test]
    fn the_first_build_is_fresh_and_the_next_reuses_what_the_first_wrote() {
        let s = scope();
        let first = prepare_go(&s, "image-a");
        assert_eq!(first.note, "fresh");
        assert_eq!(first.host_path, s.path.join("cache/go"));
        fs::write(first.host_path.join("entry"), vec![0u8; 3 << 20]).unwrap();

        let second = prepare_go(&s, "image-a");
        assert_eq!(second.note, "reused (3 MiB)");
        assert!(second.host_path.join("entry").is_file());
    }

    #[test]
    fn a_changed_toolchain_image_starts_the_cache_empty() {
        let s = scope();
        let first = prepare_go(&s, "image-a");
        fs::write(first.host_path.join("entry"), "x").unwrap();
        let again = prepare_go(&s, "image-b");
        assert_eq!(again.note, "reset: the toolchain image changed");
        assert!(!again.host_path.join("entry").exists());
        // The new key is the one kept.
        assert_eq!(prepare_go(&s, "image-b").note, "reused (0 MiB)");
    }

    #[test]
    fn a_cache_past_its_limit_is_reset_not_trimmed() {
        let s = scope();
        let first = prepare_go(&s, "k");
        // Sparse: counts as its length, costs nothing on disk.
        let big = fs::File::create(first.host_path.join("big")).unwrap();
        big.set_len(CACHE_MAX_BYTES + 1).unwrap();
        fs::write(first.host_path.join("small"), "x").unwrap();
        let again = prepare_go(&s, "k");
        assert_eq!(again.note, "reset: it grew past its limit");
        assert!(!again.host_path.join("big").exists());
        assert!(!again.host_path.join("small").exists(), "all of it goes");
    }

    #[test]
    fn a_link_in_the_cache_is_counted_and_never_followed() {
        let s = scope();
        let outside = s._dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret");
        fs::write(&secret, vec![1u8; 1 << 20]).unwrap();
        let first = prepare_go(&s, "k");
        std::os::unix::fs::symlink(&outside, first.host_path.join("to-dir")).unwrap();
        std::os::unix::fs::symlink(&secret, first.host_path.join("to-file")).unwrap();
        // Reused, and the 1 MiB behind the links is not counted.
        let again = prepare_go(&s, "k");
        assert_eq!(again.note, "reused (0 MiB)");
        // A reset removes the links, never what they point at.
        let reset = prepare_go(&s, "other");
        assert_eq!(reset.note, "reset: the toolchain image changed");
        assert!(secret.is_file() && outside.is_dir());
        assert!(!reset.host_path.join("to-dir").exists());
    }

    #[test]
    fn a_tree_that_cannot_be_read_completely_is_reset() {
        let s = scope();
        let first = prepare_go(&s, "k");
        // Nested deeper than the walk accepts.
        let mut deep = first.host_path.clone();
        for _ in 0..(CACHE_MAX_DEPTH + 2) {
            deep.push("d");
        }
        fs::create_dir_all(&deep).unwrap();
        let again = prepare_go(&s, "k");
        assert_eq!(again.note, "reset: it could not be read completely");
        assert!(!again.host_path.join("d").exists());
    }

    #[test]
    fn each_kind_has_its_own_cache_and_key() {
        let s = scope();
        let go = prepare_go(&s, "k");
        fs::write(go.host_path.join("entry"), "x").unwrap();
        let rust = prepare(&s.root, &s.path, "rust", "k", None).unwrap();
        assert_eq!(rust.note, "fresh");
        assert_ne!(rust.host_path, go.host_path);
        assert!(go.host_path.join("entry").exists());
    }

    #[test]
    fn a_path_that_could_break_the_mount_option_is_refused() {
        let s = scope();
        let odd = s.path.join("a,b");
        fs::create_dir(&odd).unwrap();
        let root = ManagedRoot::open(&TrustedRoot::parse(&odd).unwrap()).unwrap();
        assert!(prepare(&root, &odd, "go", "k", None).is_err());
    }

    #[test]
    fn clearing_removes_every_kind_and_the_next_build_starts_fresh() {
        let s = scope();
        let go = prepare_go(&s, "k");
        fs::write(go.host_path.join("entry"), vec![0u8; 2 << 20]).unwrap();
        let rust = prepare(&s.root, &s.path, "rust", "k", None).unwrap();
        fs::write(rust.host_path.join("entry"), "x").unwrap();

        let cleared = clear(&s.root).unwrap();
        assert!(cleared.cleared);
        assert_eq!(cleared.bytes.map(|b| b >> 20), Some(2));
        assert!(!s.path.join("cache").exists());
        assert_eq!(prepare_go(&s, "k").note, "fresh");
    }

    #[test]
    fn clearing_a_project_without_a_cache_is_not_an_error() {
        let s = scope();
        let cleared = clear(&s.root).unwrap();
        assert_eq!(
            cleared,
            Cleared {
                cleared: false,
                bytes: Some(0)
            }
        );
        assert_eq!(clear(&s.root).unwrap(), cleared, "and it repeats");
    }

    #[test]
    fn clearing_removes_links_but_never_what_they_point_at() {
        let s = scope();
        let outside = s._dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "x").unwrap();
        let go = prepare_go(&s, "k");
        std::os::unix::fs::symlink(&outside, go.host_path.join("to-dir")).unwrap();
        clear(&s.root).unwrap();
        assert!(outside.join("secret").is_file());
        assert!(!s.path.join("cache").exists());
    }
}
