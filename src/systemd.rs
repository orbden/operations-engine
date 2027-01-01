use std::{io, path::Path};

pub(crate) const RUN_DIR: &str = "/run/systemd/system";
pub(crate) const SERVICE_REQUIRED: &str =
    "starting or restarting host services requires systemd as the running init";
pub(crate) const INSTALL_REQUIRED: &str =
    "installing this host service requires systemd as the running init";
pub(crate) const SSH_RELOAD_REQUIRED: &str =
    "applying SSH hardening requires systemd to reload the SSH service";

/// Matches the running-systemd check used by sd_booted(3).
pub(crate) fn is_running(run_dir: &Path) -> io::Result<bool> {
    match run_dir.metadata() {
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
