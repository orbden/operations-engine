//! Build limits of a Rust project, derived from the server that runs the build.
//!
//! A `cargo build --release` of a web framework needs gigabytes of memory and
//! disk and all the processor time it can get, and the same server hosts the
//! sites of its customers. So the limits are not a fixed number: they come
//! from what this server can spare right now. A server that cannot spare the
//! minimum is refused before anything starts, with the numbers in the message;
//! a value that cannot be read is a refusal too, never a guess.

use std::path::Path;

/// Below this a release build of a typical Axum application is killed by the
/// memory limit half way, which costs the customer a quarter of an hour.
pub const MIN_MEMORY_MB: u64 = 1536;
/// The most one build may take, whatever the server has.
pub const MAX_MEMORY_MB: u64 = 8192;
/// The `target` directory and the crate registry of a release build.
pub const MIN_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// One `rustc` process of a release build needs about this much.
const MEMORY_PER_JOB_MB: u64 = 1024;
/// Kept for the host and its running sites: the larger of this and a fifth of
/// the server's memory.
const RESERVE_FLOOR_MB: u64 = 512;
const TIMEOUT_AT_FOUR_JOBS_SECS: u64 = 1800;
const TIMEOUT_MIN_SECS: u64 = 900;
const TIMEOUT_MAX_SECS: u64 = 3600;

/// What the server can spare, in bytes and processors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostFacts {
    pub mem_total: u64,
    pub mem_available: u64,
    pub cpus: u32,
    pub disk_free: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub memory_mb: u32,
    pub jobs: u32,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The server cannot spare the minimum memory.
    Memory {
        spare_mb: u64,
        free_mb: u64,
        reserved_mb: u64,
    },
    /// The caller's ceiling is below the minimum a build needs.
    Ceiling { ceiling_mb: u64 },
    /// Not enough free disk next to the engine state.
    Disk { free_mb: u64 },
    /// A fact could not be read, so nothing is guessed.
    Unknown(&'static str),
}

impl Refusal {
    pub fn message(&self) -> String {
        match self {
            Self::Memory {
                spare_mb,
                free_mb,
                reserved_mb,
            } => format!(
                "this server cannot build a Rust project now: it can spare {spare_mb} MiB of \
                 memory ({free_mb} MiB free, {reserved_mb} MiB kept for the sites) and a build \
                 needs at least {MIN_MEMORY_MB} MiB"
            ),
            Self::Ceiling { ceiling_mb } => format!(
                "the memory limit of {ceiling_mb} MiB is below the {MIN_MEMORY_MB} MiB a Rust \
                 build needs"
            ),
            Self::Disk { free_mb } => format!(
                "this server cannot build a Rust project now: {free_mb} MiB of disk is free and \
                 a build needs at least {} MiB",
                MIN_DISK_BYTES / (1024 * 1024)
            ),
            Self::Unknown(what) => {
                format!("this server's {what} could not be read, so no build was started")
            }
        }
    }
}

/// The limits for `facts`; `ceiling_mb` is an optional cap from the request.
pub fn derive(facts: &HostFacts, ceiling_mb: Option<u32>) -> Result<Limits, Refusal> {
    if facts.cpus == 0 {
        return Err(Refusal::Unknown("processor count"));
    }
    let mb = |bytes: u64| bytes / (1024 * 1024);
    if facts.disk_free < MIN_DISK_BYTES {
        return Err(Refusal::Disk {
            free_mb: mb(facts.disk_free),
        });
    }
    let reserved = RESERVE_FLOOR_MB.max(mb(facts.mem_total) / 5);
    let free = mb(facts.mem_available);
    let spare = free.saturating_sub(reserved);
    if spare < MIN_MEMORY_MB {
        return Err(Refusal::Memory {
            spare_mb: spare,
            free_mb: free,
            reserved_mb: reserved,
        });
    }
    let mut memory = spare.min(MAX_MEMORY_MB);
    if let Some(ceiling) = ceiling_mb {
        let ceiling = u64::from(ceiling);
        if ceiling < MIN_MEMORY_MB {
            return Err(Refusal::Ceiling {
                ceiling_mb: ceiling,
            });
        }
        memory = memory.min(ceiling);
    }
    // One processor stays with the sites when there is more than one.
    let by_cpu = u64::from(facts.cpus.saturating_sub(1).max(1));
    let jobs = (memory / MEMORY_PER_JOB_MB).clamp(1, by_cpu);
    let timeout_secs =
        (TIMEOUT_AT_FOUR_JOBS_SECS * 4 / jobs).clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS);
    Ok(Limits {
        memory_mb: u32::try_from(memory).unwrap_or(u32::MAX),
        jobs: u32::try_from(jobs).unwrap_or(u32::MAX),
        timeout_secs,
    })
}

/// A value of a `/proc/meminfo` text, in bytes.
fn meminfo_bytes(meminfo: &str, key: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find(|line| line.strip_prefix(key).is_some_and(|r| r.starts_with(':')))?;
    let mut fields = line.split_whitespace().skip(1);
    let value: u64 = fields.next()?.parse().ok()?;
    match fields.next() {
        Some("kB") => value.checked_mul(1024),
        None => Some(value),
        Some(_) => None,
    }
}

/// The facts of this host; `state` is a path on the file system the build
/// writes to.
#[cfg(unix)]
pub fn host_facts(state: &Path) -> Result<HostFacts, Refusal> {
    let meminfo =
        std::fs::read_to_string("/proc/meminfo").map_err(|_| Refusal::Unknown("memory"))?;
    let mem_total = meminfo_bytes(&meminfo, "MemTotal").ok_or(Refusal::Unknown("memory"))?;
    let mem_available =
        meminfo_bytes(&meminfo, "MemAvailable").ok_or(Refusal::Unknown("free memory"))?;
    let cpus = std::thread::available_parallelism()
        .map_err(|_| Refusal::Unknown("processor count"))?
        .get();
    let disk_free = disk_free(state).ok_or(Refusal::Unknown("free disk"))?;
    Ok(HostFacts {
        mem_total,
        mem_available,
        cpus: u32::try_from(cpus).unwrap_or(u32::MAX),
        disk_free,
    })
}

// The statvfs field widths differ between platforms (u32 on macOS, u64 on Linux).
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn disk_free(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn facts(total_gib: u64, available_gib: u64, cpus: u32, disk_gib: u64) -> HostFacts {
        HostFacts {
            mem_total: total_gib * GIB,
            mem_available: available_gib * GIB,
            cpus,
            disk_free: disk_gib * GIB,
        }
    }

    #[test]
    fn limits_follow_the_server_not_a_fixed_number() {
        // 16 GiB server, 10 free: 3276 MiB kept for the sites, the rest is the limit.
        let big = derive(&facts(16, 10, 8, 50), None).unwrap();
        assert_eq!(big.memory_mb, 10 * 1024 - 3276);
        assert_eq!(
            big.jobs, 6,
            "a job needs 1 GiB; one processor stays with the sites"
        );
        // 4 GiB server, 3 free: 819 MiB kept, 2253 MiB for the build, two jobs.
        let small = derive(&facts(4, 3, 4, 20), None).unwrap();
        assert_eq!(small.memory_mb, 3 * 1024 - 819);
        assert_eq!(small.jobs, 2);
        assert!(
            small.timeout_secs > big.timeout_secs,
            "fewer jobs, more time"
        );
    }

    #[test]
    fn the_most_a_build_takes_is_capped() {
        let huge = derive(&facts(256, 200, 64, 500), None).unwrap();
        assert_eq!(u64::from(huge.memory_mb), MAX_MEMORY_MB);
        assert_eq!(huge.timeout_secs, TIMEOUT_MIN_SECS);
    }

    #[test]
    fn a_request_ceiling_only_lowers_the_limit() {
        let capped = derive(&facts(16, 10, 8, 50), Some(4096)).unwrap();
        assert_eq!(capped.memory_mb, 4096);
        assert_eq!(capped.jobs, 4);
        let raised = derive(&facts(4, 3, 4, 20), Some(8192)).unwrap();
        assert_eq!(raised.memory_mb, 3 * 1024 - 819, "a ceiling never raises");
        assert_eq!(
            derive(&facts(16, 10, 8, 50), Some(1024)),
            Err(Refusal::Ceiling { ceiling_mb: 1024 })
        );
    }

    #[test]
    fn a_server_without_enough_is_refused_with_the_numbers() {
        // 2 GiB server, 1.5 free: the reserve leaves less than the minimum.
        let refused = derive(&facts(2, 1, 2, 20), None).unwrap_err();
        let Refusal::Memory {
            spare_mb,
            free_mb,
            reserved_mb,
        } = refused.clone()
        else {
            panic!("{refused:?}");
        };
        assert_eq!((free_mb, reserved_mb), (1024, 512));
        assert_eq!(spare_mb, 512);
        let message = refused.message();
        assert!(message.contains("512 MiB of memory"), "{message}");
        assert!(message.contains("at least 1536 MiB"), "{message}");

        let disk = derive(&facts(16, 12, 8, 3), None).unwrap_err();
        assert_eq!(disk, Refusal::Disk { free_mb: 3072 });
        assert!(disk.message().contains("3072 MiB of disk"));
    }

    #[test]
    fn an_unknown_fact_refuses_instead_of_guessing() {
        let mut none = facts(16, 10, 8, 50);
        none.cpus = 0;
        assert_eq!(
            derive(&none, None),
            Err(Refusal::Unknown("processor count"))
        );
        assert!(
            Refusal::Unknown("free memory")
                .message()
                .contains("could not be read")
        );
    }

    #[test]
    fn meminfo_values_are_read_in_bytes_and_unknown_stays_unknown() {
        let text = "MemTotal:       16384 kB\nMemFree: 1 kB\nMemAvailable:    2048 kB\n";
        assert_eq!(meminfo_bytes(text, "MemTotal"), Some(16384 * 1024));
        assert_eq!(meminfo_bytes(text, "MemAvailable"), Some(2048 * 1024));
        assert_eq!(meminfo_bytes(text, "Missing"), None);
        assert_eq!(meminfo_bytes("MemTotal: lots kB\n", "MemTotal"), None);
        assert_eq!(meminfo_bytes("MemTotalX: 1 kB\n", "MemTotal"), None);
    }
}
