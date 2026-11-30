//! Moves a site's baseline to a new domain when the site is renamed.
//!
//! The baseline is keyed by the site's domain. A rename calls
//! [`move_baseline`], which stages a complete copy under the new name (each
//! generation rewritten to the new domain and project root), renames it into
//! place with one `rename`, retires the old directory with a second one and
//! only then deletes it. Every step before the first `rename` can fail without
//! touching the old baseline; a failure after it puts the old one back.

use std::io;

use super::store::{Generation, ROOT_DIR, Store, rel};
use crate::{filesystem::ManagedRoot, site::Domain};

/// How a stored project root follows the move of the site's directory.
#[derive(Clone, Copy, Debug)]
pub struct RootMove<'a> {
    /// The project root of the site before the rename, as the identity record
    /// names it.
    pub old_project_root: &'a str,
    /// The project root after the rename; it has to exist (it is canonicalised
    /// to the form baselines store).
    pub new_project_root: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoveOutcome {
    /// The site had no baseline; nothing to move.
    NoBaseline,
    Moved {
        generations: usize,
        /// The stored roots were rewritten to the new project root.
        root_rewritten: bool,
    },
}

#[derive(Debug)]
pub enum MoveError {
    /// The new domain already has a baseline; neither is changed.
    Conflict(&'static str),
    /// The old baseline cannot be read completely; it is left as it was.
    Unreadable(&'static str),
    /// The new project root cannot be resolved.
    Root(&'static str),
    Io(io::Error),
}

impl MoveError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Conflict(message) | Self::Unreadable(message) | Self::Root(message) => message,
            Self::Io(_) => "the code baseline could not be moved to the new domain",
        }
    }
}

impl From<io::Error> for MoveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn site_path(name: &str) -> crate::site::SiteRelativePath {
    rel(format!("{ROOT_DIR}/{name}"))
}

/// `new` for a stored root that is `old` or below it; `None` otherwise.
fn follow(stored: &str, old: &str, new: &str) -> Option<String> {
    let old = old.trim_end_matches('/');
    if stored == old {
        return Some(new.to_owned());
    }
    stored
        .strip_prefix(old)
        .filter(|rest| rest.starts_with('/'))
        .map(|rest| format!("{new}{rest}"))
}

/// Moves the baseline of `from` to `to`. Idempotent: no baseline under `from`
/// is [`MoveOutcome::NoBaseline`], so a repeat after a completed move is a
/// no-op.
pub fn move_baseline(
    state: &ManagedRoot,
    from: &Domain,
    to: &Domain,
    root: Option<RootMove<'_>>,
) -> Result<MoveOutcome, MoveError> {
    if from.as_str() == to.as_str() {
        return Ok(MoveOutcome::NoBaseline);
    }
    let staging_name = format!(".moving-{}", to.as_str());
    let retired_name = format!(".moved-{}", from.as_str());
    // Leftovers of an interrupted earlier move; neither is a baseline.
    for stale in [&staging_name, &retired_name] {
        if state.exists(&site_path(stale)) {
            state.remove_dir_all(&site_path(stale))?;
        }
    }
    let Some(source) = Store::open(state, from.as_str(), false)? else {
        return Ok(MoveOutcome::NoBaseline);
    };
    if state.exists(&site_path(to.as_str())) {
        return Err(MoveError::Conflict("the new domain already has a baseline"));
    }
    let new_root = match root {
        Some(root) => Some(
            std::fs::canonicalize(root.new_project_root)
                .ok()
                .and_then(|path| path.to_str().map(str::to_owned))
                .ok_or(MoveError::Root("the new project root does not exist"))?,
        ),
        None => None,
    };

    let staged = stage(
        state,
        &source,
        &staging_name,
        to,
        root.zip(new_root.as_deref()),
    );
    let (generations, root_rewritten) = match staged {
        Ok(done) => done,
        Err(error) => {
            let _ = state.remove_dir_all(&site_path(&staging_name));
            return Err(error);
        }
    };
    crate::failpoint::hit("baseline.move.staged");

    if let Err(error) = state.rename(&site_path(&staging_name), &site_path(to.as_str())) {
        let _ = state.remove_dir_all(&site_path(&staging_name));
        return Err(error.into());
    }
    crate::failpoint::hit("baseline.move.placed");
    if let Err(error) = state.rename(&site_path(from.as_str()), &site_path(&retired_name)) {
        // The old directory is intact; take the copy away again.
        let _ = state.remove_dir_all(&site_path(to.as_str()));
        return Err(error.into());
    }
    // The move is complete; a failed delete leaves a hidden `.moved-*` that
    // the next move clears and that no baseline operation reads.
    let _ = state.remove_dir_all(&site_path(&retired_name));
    Ok(MoveOutcome::Moved {
        generations,
        root_rewritten,
    })
}

/// Writes the rewritten copy under `staging_name`; returns the number of
/// generations and whether every stored root followed the move.
fn stage(
    state: &ManagedRoot,
    source: &Store,
    staging_name: &str,
    to: &Domain,
    root: Option<(RootMove<'_>, &str)>,
) -> Result<(usize, bool), MoveError> {
    let index = source
        .load_index()
        .map_err(|_| MoveError::Unreadable("the stored baseline index is unreadable"))?;
    let staging = Store::open(state, staging_name, true)?
        .ok_or(MoveError::Io(io::Error::other("staging unavailable")))?;
    let mut rewritten = root.is_some();
    for number in &index.generations {
        let mut generation: Generation = source
            .load_generation(*number)
            .map_err(|_| MoveError::Unreadable("a stored baseline generation is unreadable"))?;
        generation.site = to.as_str().to_owned();
        match root.and_then(|(root, new)| follow(&generation.root, root.old_project_root, new)) {
            Some(moved) => generation.root = moved,
            None => rewritten = false,
        }
        staging.save_generation(&generation)?;
    }
    staging.save_index(&index)?;
    // Written back and compared, so a torn copy never replaces the original.
    if staging.load_index().ok().as_ref() != Some(&index) {
        return Err(MoveError::Io(io::Error::other("staged index differs")));
    }
    for number in &index.generations {
        staging
            .load_generation(*number)
            .map_err(|_| MoveError::Unreadable("a staged baseline generation is unreadable"))?;
    }
    Ok((index.generations.len(), rewritten))
}

#[cfg(all(test, unix))]
mod tests {
    use std::{collections::BTreeMap, fs};

    use super::*;
    use crate::{
        security_baseline::store::{Index, LimitsRecord, digest},
        security_baseline::{ALGORITHM, SCHEMA_VERSION},
        site::TrustedRoot,
    };

    struct Fixture {
        dir: tempfile::TempDir,
        state: ManagedRoot,
    }

    fn domain(name: &str) -> Domain {
        Domain::parse(name).unwrap()
    }

    fn generation(site: &str, root: &str, number: u32) -> Generation {
        let mut files = BTreeMap::new();
        files.insert("index.php".to_owned(), "ab".repeat(32));
        Generation {
            schema_version: SCHEMA_VERSION,
            site: site.into(),
            subsite: None,
            kind: "wordpress".into(),
            root: root.into(),
            generation: number,
            created_at_unix_secs: 1,
            algorithm: ALGORITHM.into(),
            scope: "s".into(),
            limits: LimitsRecord {
                max_files: 1,
                max_bytes: 1,
                timeout_secs: 1,
            },
            file_count: 1,
            bytes_read: 1,
            complete: true,
            incomplete_reason: None,
            incomplete_path: None,
            digest: digest(&files),
            files: files.into_iter().collect(),
        }
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("state")).unwrap();
            for site in ["new.test", "old.test"] {
                fs::create_dir_all(dir.path().join("www").join(site)).unwrap();
            }
            let state =
                ManagedRoot::open(&TrustedRoot::parse(dir.path().join("state")).unwrap()).unwrap();
            Self { dir, state }
        }

        fn www(&self, site: &str) -> String {
            self.dir
                .path()
                .join("www")
                .join(site)
                .canonicalize()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        }

        /// Accepted generation 1, candidate generation 2.
        fn baseline(&self, site: &str) {
            let store = Store::open(&self.state, site, true).unwrap().unwrap();
            let root = self.www("old.test");
            store.save_generation(&generation(site, &root, 1)).unwrap();
            store.save_generation(&generation(site, &root, 2)).unwrap();
            store
                .save_index(&Index {
                    next_generation: 3,
                    accepted: Some(1),
                    candidate: Some(2),
                    accepted_at_unix_secs: Some(7),
                    generations: vec![1, 2],
                    ..Index::default()
                })
                .unwrap();
        }

        fn entries(&self) -> Vec<String> {
            let mut names: Vec<String> =
                fs::read_dir(self.dir.path().join("state/security-baselines"))
                    .map(|rd| {
                        rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                            .collect()
                    })
                    .unwrap_or_default();
            names.sort();
            names
        }

        fn roots(&self) -> RootMove<'static> {
            // Leaked: the test needs 'static strs for a struct of borrowed ones.
            let old: &'static str = Box::leak(self.www("old.test").into_boxed_str());
            let new: &'static str = Box::leak(self.www("new.test").into_boxed_str());
            RootMove {
                old_project_root: old,
                new_project_root: new,
            }
        }
    }

    #[test]
    fn the_baseline_follows_the_rename_with_generations_and_index_intact() {
        let f = Fixture::new();
        f.baseline("old.test");
        let outcome = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap();
        assert_eq!(
            outcome,
            MoveOutcome::Moved {
                generations: 2,
                root_rewritten: true
            }
        );
        assert_eq!(
            f.entries(),
            vec!["new.test"],
            "nothing is left under the old domain"
        );
        let store = Store::open(&f.state, "new.test", false).unwrap().unwrap();
        let index = store.load_index().unwrap();
        assert_eq!(
            (index.accepted, index.candidate, index.generations.clone()),
            (Some(1), Some(2), vec![1, 2])
        );
        assert_eq!(index.accepted_at_unix_secs, Some(7));
        for number in [1, 2] {
            let loaded = store.load_generation(number).unwrap();
            assert_eq!(loaded.site, "new.test");
            assert_eq!(loaded.root, f.www("new.test"));
            assert_eq!(loaded.files.len(), 1);
        }
        assert!(Store::open(&f.state, "old.test", false).unwrap().is_none());
        // A repeat finds nothing under the old name.
        assert_eq!(
            move_baseline(
                &f.state,
                &domain("old.test"),
                &domain("new.test"),
                Some(f.roots())
            )
            .unwrap(),
            MoveOutcome::NoBaseline
        );
    }

    #[test]
    fn a_site_without_a_baseline_moves_nothing() {
        let f = Fixture::new();
        assert_eq!(
            move_baseline(
                &f.state,
                &domain("old.test"),
                &domain("new.test"),
                Some(f.roots())
            )
            .unwrap(),
            MoveOutcome::NoBaseline
        );
        assert!(f.entries().is_empty());
    }

    #[test]
    fn moving_there_and_back_restores_the_original_domain_and_root() {
        let f = Fixture::new();
        f.baseline("old.test");
        move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap();
        let back = RootMove {
            old_project_root: f.roots().new_project_root,
            new_project_root: f.roots().old_project_root,
        };
        move_baseline(
            &f.state,
            &domain("new.test"),
            &domain("old.test"),
            Some(back),
        )
        .unwrap();
        assert_eq!(f.entries(), vec!["old.test"]);
        let store = Store::open(&f.state, "old.test", false).unwrap().unwrap();
        let loaded = store.load_generation(1).unwrap();
        assert_eq!(
            (loaded.site.as_str(), loaded.root),
            ("old.test", f.www("old.test"))
        );
    }

    #[test]
    fn an_existing_baseline_of_the_new_domain_is_never_overwritten() {
        let f = Fixture::new();
        f.baseline("old.test");
        f.baseline("new.test");
        let error = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap_err();
        assert!(matches!(error, MoveError::Conflict(_)));
        assert_eq!(f.entries(), vec!["new.test", "old.test"]);
        let old = Store::open(&f.state, "old.test", false).unwrap().unwrap();
        assert_eq!(old.load_generation(1).unwrap().site, "old.test");
    }

    #[test]
    fn an_unreadable_generation_fails_the_move_and_leaves_the_baseline_alone() {
        let f = Fixture::new();
        f.baseline("old.test");
        let broken = f
            .dir
            .path()
            .join("state/security-baselines/old.test/gen-000002.json");
        fs::write(&broken, "not json").unwrap();
        let error = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap_err();
        assert!(matches!(error, MoveError::Unreadable(_)));
        assert_eq!(
            f.entries(),
            vec!["old.test"],
            "no staging or new directory is left"
        );
        let old = Store::open(&f.state, "old.test", false).unwrap().unwrap();
        assert_eq!(old.load_generation(1).unwrap().site, "old.test");
        assert_eq!(fs::read_to_string(&broken).unwrap(), "not json");
    }

    #[test]
    fn a_corrupt_index_fails_the_move_and_leaves_the_baseline_alone() {
        let f = Fixture::new();
        f.baseline("old.test");
        fs::write(
            f.dir
                .path()
                .join("state/security-baselines/old.test/index.json"),
            "{",
        )
        .unwrap();
        let error = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap_err();
        assert!(matches!(error, MoveError::Unreadable(_)));
        assert_eq!(f.entries(), vec!["old.test"]);
    }

    #[test]
    fn a_missing_new_project_root_fails_before_anything_is_written() {
        let f = Fixture::new();
        f.baseline("old.test");
        let roots = RootMove {
            old_project_root: f.roots().old_project_root,
            new_project_root: "/nonexistent/wcp-baseline-test",
        };
        let error = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(roots),
        )
        .unwrap_err();
        assert!(matches!(error, MoveError::Root(_)));
        assert_eq!(f.entries(), vec!["old.test"]);
    }

    #[test]
    fn a_root_that_is_not_the_old_project_root_is_kept_and_reported() {
        let f = Fixture::new();
        f.baseline("old.test");
        let roots = RootMove {
            old_project_root: "/somewhere/else",
            new_project_root: f.roots().new_project_root,
        };
        let outcome = move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(roots),
        )
        .unwrap();
        assert_eq!(
            outcome,
            MoveOutcome::Moved {
                generations: 2,
                root_rewritten: false
            }
        );
        let store = Store::open(&f.state, "new.test", false).unwrap().unwrap();
        assert_eq!(store.load_generation(1).unwrap().root, f.www("old.test"));
    }

    #[test]
    fn leftovers_of_an_interrupted_move_are_cleared_by_the_next_one() {
        let f = Fixture::new();
        f.baseline("old.test");
        let base = f.dir.path().join("state/security-baselines");
        fs::create_dir_all(base.join(".moving-new.test")).unwrap();
        fs::write(base.join(".moving-new.test/gen-000009.json"), "x").unwrap();
        fs::create_dir_all(base.join(".moved-old.test")).unwrap();
        move_baseline(
            &f.state,
            &domain("old.test"),
            &domain("new.test"),
            Some(f.roots()),
        )
        .unwrap();
        assert_eq!(f.entries(), vec!["new.test"]);
    }

    #[test]
    fn follow_rewrites_only_the_root_itself_or_paths_below_it() {
        assert_eq!(follow("/a/b", "/a/b", "/c"), Some("/c".into()));
        assert_eq!(follow("/a/b/app", "/a/b", "/c"), Some("/c/app".into()));
        assert_eq!(follow("/a/bc", "/a/b", "/c"), None);
        assert_eq!(follow("/x", "/a/b", "/c"), None);
        assert_eq!(follow("/a/b", "/a/b/", "/c"), Some("/c".into()));
    }
}
