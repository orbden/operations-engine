//! The file half of a recovery bundle every recovery-first update shares: the
//! `files.tar.gz` of the project and the removal of bundles past the
//! retention window. The database dump is in `update_db`. Used by the Drupal,
//! Joomla and Nextcloud updates.

use crate::{
    drupal_action::{MAX_OUTPUT, UPDATE_TIMEOUT, exited_ok},
    filesystem::ManagedRoot,
    process::{self, CancellationToken, ProcessLimits, ProcessRequest},
    site::SiteRelativePath,
    transaction::RequestId,
};
use std::path::Path;

const RETENTION_SECS: u64 = 7 * 24 * 60 * 60;

/// Why `files.tar.gz` could not be written. The callers map it to their own
/// error; there is no tool output here.
pub(crate) enum TarError {
    Create,
    Run(process::ProcessRunError),
    Failed,
}

fn rel(path: String) -> SiteRelativePath {
    SiteRelativePath::parse(path).unwrap()
}

/// Streams `tar -czpf` of the directory `from` into `<dir>/files.tar.gz` of
/// `backup_root` (a new file; an existing one is an error). `exclude` are tar
/// `--exclude` patterns for what the bundle must not hold.
pub(crate) fn tar_bundle(
    backup_root: &ManagedRoot,
    tar_program: &str,
    from: &Path,
    dir: &str,
    exclude: &[String],
    cancel: &CancellationToken,
) -> Result<(), TarError> {
    let file = backup_root
        .create_new_file(&rel(format!("{dir}/files.tar.gz")))
        .map_err(|_| TarError::Create)?;
    let output = process::run_with_stdout_file(
        &ProcessRequest::new(tar_program)
            .args(exclude.iter().map(|pattern| format!("--exclude={pattern}")))
            .args([
                "-C".to_owned(),
                from.display().to_string(),
                "-czpf".into(),
                "-".into(),
                "--numeric-owner".into(),
                ".".into(),
            ]),
        file,
        &ProcessLimits {
            timeout: UPDATE_TIMEOUT,
            max_stdout_bytes: 0,
            max_stderr_bytes: MAX_OUTPUT,
        },
        cancel,
    )
    .map_err(TarError::Run)?;
    if !exited_ok(&output) {
        return Err(TarError::Failed);
    }
    Ok(())
}

/// Removes bundles of `bundles_dir` older than the retention window. Best
/// effort: a bundle that cannot be removed stays for the next run, and the one
/// belonging to this request is never touched.
pub(crate) fn prune_bundles(backup_root: &ManagedRoot, bundles_dir: &str, keep: RequestId) {
    let Ok(parent) = backup_root.open_managed_dir(&rel(bundles_dir.into())) else {
        return;
    };
    let Ok(children) = parent.child_entries() else {
        return;
    };
    for child in children {
        let Some(name) = child.name.to_str().filter(|n| *n != keep.to_string()) else {
            continue;
        };
        let path = rel(name.to_owned());
        let old = child.is_dir
            && parent
                .modified(&path)
                .ok()
                .and_then(|time| time.elapsed().ok())
                .is_some_and(|age| age.as_secs() > RETENTION_SECS);
        if old {
            let _ = parent.remove_dir_all(&path);
        }
    }
}
