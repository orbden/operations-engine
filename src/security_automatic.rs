//! Automatic security updates: at one daily time of the server, the engine
//! applies the security fixes of the accepted feed to the PHP runtimes that
//! run an affected image, by itself, while the panel is closed. Off by default
//! and switched on only with an explicit confirmation
//! (`AUTOMATIC SECURITY UPDATES`): replacing a shared runtime image restarts
//! it and interrupts every site on it.
//!
//! What may be applied is never chosen by a caller. The run takes the rules of
//! the engine's own accepted feed (a fresh one, which the feed policy
//! `checkOnly` keeps current), keeps only digest-pinned images under the
//! catalog's repository (`stack_deploy::patch`'s own check), and sends each
//! through the same sequence as the manual `security.dockerImageReplace`
//! (health wait, restore of the previous image when it fails). Nothing else is
//! updated: a plain patch, a database or another line is not touched here.
//!
//! A fix that fails is recorded with its reason and *blocked*: the next day
//! does not try it again. Only a new confirmation (switching the mode on
//! again) clears the blocks, as with the service patch window.

use std::{
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde::{Deserialize, Serialize};

pub const SET_OPERATION: &str = "security.setAutomatic";
pub const RUN_OPERATION: &str = "security.runAutomatic";
pub const STATUS_OPERATION: &str = "security.automaticStatus";
pub const CONFIG_PATH: &str = "/etc/wcp/security-automatic.json";
pub const CONFIRMATION: &str = "AUTOMATIC SECURITY UPDATES";
const UNIT_NAME: &str = "wcp-security-automatic";
const MAX_BLOCKED: usize = 100;
const MAX_MESSAGE: usize = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    Malformed,
    InvalidTime,
    ConfirmationMissing,
}

impl RequestError {
    pub fn message(self) -> String {
        match self {
            Self::Malformed => "request-file is not a valid automatic security request".into(),
            Self::InvalidTime => "hour must be 0-23 and minute 0-59".into(),
            Self::ConfirmationMissing => format!(
                "confirm must be exactly `{CONFIRMATION}`: security fixes restart shared PHP \
                 runtimes, which interrupts every site on them, without anyone present"
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Blocked {
    pub service: String,
    pub fix_id: String,
    pub reason: String,
    pub at_unix_secs: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub service: String,
    pub fix_id: String,
    /// `updated`, `alreadyCurrent`, `skipped` or `failed`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastRun {
    pub at_unix_secs: u64,
    pub results: Vec<Outcome>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Automatic {
    pub schema_version: u32,
    pub enabled: bool,
    /// Server local time.
    pub hour: u8,
    pub minute: u8,
    pub approved_at_unix_secs: u64,
    pub blocked: Vec<Blocked>,
    pub last: Option<LastRun>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    enabled: bool,
    hour: u8,
    minute: u8,
    #[serde(default)]
    confirm: String,
}

#[derive(Debug)]
pub struct SetRequest {
    pub enabled: bool,
    pub hour: u8,
    pub minute: u8,
}

impl SetRequest {
    pub fn parse(json: &str) -> Result<Self, RequestError> {
        let wire: Wire = serde_json::from_str(json).map_err(|_| RequestError::Malformed)?;
        if wire.hour > 23 || wire.minute > 59 {
            return Err(RequestError::InvalidTime);
        }
        if wire.enabled && wire.confirm != CONFIRMATION {
            return Err(RequestError::ConfirmationMissing);
        }
        Ok(Self {
            enabled: wire.enabled,
            hour: wire.hour,
            minute: wire.minute,
        })
    }
}

/// The stored setting; `None` when it was never configured.
pub fn load(path: &Path) -> io::Result<Option<Automatic>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    serde_json::from_str(&text).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the automatic security updates file is invalid",
        )
    })
}

/// Root-only, atomically replaced.
pub fn store(path: &Path, value: &Automatic) -> io::Result<()> {
    let temporary = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(
        serde_json::to_string_pretty(value)
            .expect("serializes")
            .as_bytes(),
    )?;
    file.sync_all()?;
    drop(file);
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&temporary, path)
}

/// The setting after `request`: a new confirmation is a new decision, so
/// switching on clears every block; switching off keeps the last run.
pub fn after_set(previous: Option<Automatic>, request: &SetRequest, now: u64) -> Automatic {
    Automatic {
        schema_version: 1,
        enabled: request.enabled,
        hour: request.hour,
        minute: request.minute,
        approved_at_unix_secs: if request.enabled {
            now
        } else {
            previous.as_ref().map_or(0, |a| a.approved_at_unix_secs)
        },
        blocked: Vec::new(),
        last: previous.and_then(|a| a.last),
    }
}

/// The fixed systemd units of the daily run for a server-local time. Only the
/// two validated numbers vary.
pub fn timer_units(hour: u8, minute: u8) -> (String, String) {
    let service = "[Unit]\n\
Description=OrbDen automatic security updates (accepted feed only)\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/bin/sh -c 'exec /usr/local/bin/ops-engine security run-automatic --request-id \"$(cat /proc/sys/kernel/random/uuid)\"'\n\
TimeoutStartSec=3600\n"
        .to_owned();
    let timer = format!(
        "[Unit]\n\
Description=OrbDen automatic security updates, daily at {hour:02}:{minute:02} server time\n\
\n\
[Timer]\n\
OnCalendar=*-*-* {hour:02}:{minute:02}:00\n\
Persistent=false\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
    );
    (service, timer)
}

pub fn sync_timer(
    value: &Automatic,
    unit_dir: &Path,
    run_dir: &Path,
    program: &str,
) -> crate::security_timer::Timer {
    let (service, timer) = timer_units(value.hour, value.minute);
    crate::security_timer::sync_units(
        UNIT_NAME,
        (&service, &timer),
        value.enabled,
        unit_dir,
        run_dir,
        program,
    )
}

/// Whether the daily timer's unit file is there (read-only).
pub fn timer_installed(unit_dir: &Path) -> bool {
    unit_dir.join(format!("{UNIT_NAME}.timer")).is_file()
}

/// One runtime and the accepted fix that applies to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub service: String,
    pub fix_id: String,
}

/// The fixes to apply: for each runtime whose image the feed names as
/// affected, the first affected rule. A runtime whose state could not be
/// judged (`unknown`) or that is already patched is never a candidate.
pub fn candidates(affected: &crate::security_affected::Affected) -> Vec<Candidate> {
    use crate::security_affected::Verdict;
    affected
        .components
        .iter()
        .filter(|row| row.verdict == Verdict::Affected)
        .filter_map(|row| {
            row.matches
                .iter()
                .find(|m| m.verdict == Verdict::Affected)
                .map(|m| Candidate {
                    service: row.service.clone(),
                    fix_id: m.fix_id.clone(),
                })
        })
        .collect()
}

#[derive(Debug)]
pub enum RunError {
    NotEnabled,
    Io(io::Error),
}

fn short(message: &str) -> String {
    message.chars().take(MAX_MESSAGE).collect()
}

/// What `apply` reports for one candidate: whether the image changed, or the
/// engine's own short reason for the failure (already rolled back).
pub type Applied = Result<bool, String>;

/// One daily run. `fresh` says whether the accepted feed is fresh; without it
/// nothing is applied and the run says why. A failure blocks that fix on that
/// runtime and the run goes on to the next candidate.
pub fn run(
    path: &Path,
    now: u64,
    fresh: bool,
    candidates: &[Candidate],
    apply: &mut dyn FnMut(&Candidate) -> Applied,
) -> Result<LastRun, RunError> {
    let mut stored = load(path)
        .map_err(RunError::Io)?
        .ok_or(RunError::NotEnabled)?;
    if !stored.enabled {
        return Err(RunError::NotEnabled);
    }
    let mut results = Vec::new();
    if !fresh {
        results.push(Outcome {
            service: "-".into(),
            fix_id: "-".into(),
            outcome: "skipped".into(),
            message: Some("the security feed is not fresh, so nothing was applied".into()),
        });
    } else {
        for candidate in candidates {
            let blocked = stored
                .blocked
                .iter()
                .any(|b| b.service == candidate.service && b.fix_id == candidate.fix_id);
            if blocked {
                results.push(Outcome {
                    service: candidate.service.clone(),
                    fix_id: candidate.fix_id.clone(),
                    outcome: "skipped".into(),
                    message: Some("blocked after an earlier failure; approve it again".into()),
                });
                continue;
            }
            match apply(candidate) {
                Ok(changed) => results.push(Outcome {
                    service: candidate.service.clone(),
                    fix_id: candidate.fix_id.clone(),
                    outcome: if changed { "updated" } else { "alreadyCurrent" }.into(),
                    message: None,
                }),
                Err(reason) => {
                    let reason = short(&reason);
                    if stored.blocked.len() < MAX_BLOCKED {
                        stored.blocked.push(Blocked {
                            service: candidate.service.clone(),
                            fix_id: candidate.fix_id.clone(),
                            reason: reason.clone(),
                            at_unix_secs: now,
                        });
                    }
                    results.push(Outcome {
                        service: candidate.service.clone(),
                        fix_id: candidate.fix_id.clone(),
                        outcome: "failed".into(),
                        message: Some(reason),
                    });
                }
            }
        }
    }
    let last = LastRun {
        at_unix_secs: now,
        results,
    };
    stored.last = Some(last.clone());
    store(path, &stored).map_err(RunError::Io)?;
    Ok(last)
}

/// What to tell the webhook channels about a run: the fixes that failed (and
/// were rolled back), or `None` when nothing failed. Names and the engine's own
/// short reason only; no image, no secret.
pub fn failure_summary(last: &LastRun) -> Option<(String, serde_json::Value)> {
    let failed: Vec<&Outcome> = last
        .results
        .iter()
        .filter(|r| r.outcome == "failed")
        .collect();
    if failed.is_empty() {
        return None;
    }
    let lines: Vec<String> = failed
        .iter()
        .map(|r| {
            format!(
                "{} ({}): {}",
                r.service,
                r.fix_id,
                r.message.as_deref().unwrap_or("failed")
            )
        })
        .collect();
    let text = format!(
        "Automatic security updates: {} fix(es) failed and were rolled back; they are blocked until approved again. {}",
        failed.len(),
        lines.join("; ")
    );
    let payload = serde_json::json!({
        "event": "security-automatic",
        "status": "failed",
        "atUnixSecs": last.at_unix_secs,
        "failed": failed.iter().map(|r| serde_json::json!({
            "service": r.service, "fixId": r.fix_id, "message": r.message,
        })).collect::<Vec<_>>(),
    });
    Some((text, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_affected::{Affected, ComponentRow, RuleMatch, Verdict};

    fn row(service: &str, verdict: Verdict, matches: &[(&str, Verdict)]) -> ComponentRow {
        ComponentRow {
            component: crate::security_affected::COMPONENT_PHP_RUNTIME,
            service: service.into(),
            container_status: "running".into(),
            declared_image: "ghcr.io/orbden/frankenphp:1".into(),
            platform: Some("linux/amd64".into()),
            digests: vec![],
            verdict,
            matches: matches
                .iter()
                .map(|(fix, verdict)| RuleMatch {
                    fix_id: (*fix).into(),
                    advisory_id: "adv".into(),
                    to_image: "ghcr.io/orbden/frankenphp@sha256:".to_owned() + &"b".repeat(64),
                    to_digest: "sha256:".to_owned() + &"b".repeat(64),
                    platforms: vec!["linux/amd64".into()],
                    verdict: *verdict,
                })
                .collect(),
        }
    }

    fn affected(components: Vec<ComponentRow>) -> Affected {
        Affected {
            freshness: crate::security_feed::Freshness::Fresh,
            inventory: "ok",
            rule_count: 1,
            skipped_rules: 0,
            components,
        }
    }

    fn enabled(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("auto.json");
        let request = SetRequest::parse(
            r#"{"enabled":true,"hour":3,"minute":30,"confirm":"AUTOMATIC SECURITY UPDATES"}"#,
        )
        .unwrap();
        store(&path, &after_set(None, &request, 100)).unwrap();
        path
    }

    fn c(service: &str, fix: &str) -> Candidate {
        Candidate {
            service: service.into(),
            fix_id: fix.into(),
        }
    }

    #[test]
    fn switching_on_needs_the_exact_phrase_and_a_real_time() {
        let ok = |json: &str| SetRequest::parse(json).map(|r| (r.enabled, r.hour, r.minute));
        assert_eq!(
            ok(r#"{"enabled":true,"hour":3,"minute":30,"confirm":"AUTOMATIC SECURITY UPDATES"}"#),
            Ok((true, 3, 30))
        );
        for bad in [
            r#"{"enabled":true,"hour":3,"minute":30}"#,
            r#"{"enabled":true,"hour":3,"minute":30,"confirm":"automatic security updates"}"#,
            r#"{"enabled":true,"hour":3,"minute":30,"confirm":"AUTOMATIC RESTARTS"}"#,
        ] {
            assert_eq!(ok(bad), Err(RequestError::ConfirmationMissing), "{bad}");
        }
        for bad in [
            r#"{"enabled":false,"hour":24,"minute":0}"#,
            r#"{"enabled":false,"hour":0,"minute":60}"#,
        ] {
            assert_eq!(ok(bad), Err(RequestError::InvalidTime), "{bad}");
        }
        assert_eq!(
            ok(r#"{"enabled":false,"hour":1,"minute":2,"x":1}"#),
            Err(RequestError::Malformed)
        );
        // Switching off needs no phrase.
        assert_eq!(
            ok(r#"{"enabled":false,"hour":1,"minute":2}"#),
            Ok((false, 1, 2))
        );
    }

    #[test]
    fn only_a_runtime_the_feed_names_as_affected_is_a_candidate() {
        let list = candidates(&affected(vec![
            row(
                "runtime-1",
                Verdict::Affected,
                &[("f1", Verdict::Patched), ("f2", Verdict::Affected)],
            ),
            row("runtime-2", Verdict::Patched, &[("f2", Verdict::Patched)]),
            row("runtime-3", Verdict::Unknown, &[("f2", Verdict::Unknown)]),
            row("runtime-4", Verdict::NoRule, &[]),
        ]));
        assert_eq!(list, [c("runtime-1", "f2")]);
    }

    #[test]
    fn a_failure_is_blocked_and_not_tried_again_until_confirmed_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = enabled(dir.path());
        let todo = [c("runtime-1", "f1"), c("runtime-2", "f1")];
        let mut seen = Vec::new();
        let first = run(&path, 200, true, &todo, &mut |cand| {
            seen.push(cand.service.clone());
            if cand.service == "runtime-1" {
                Err("health check failed; the previous image was restored".into())
            } else {
                Ok(true)
            }
        })
        .unwrap();
        assert_eq!(seen, ["runtime-1", "runtime-2"]);
        assert_eq!(first.results[0].outcome, "failed");
        assert_eq!(first.results[1].outcome, "updated");
        assert!(failure_summary(&first).unwrap().0.contains("runtime-1"));

        // The next day the failed one is skipped, the other is current.
        let mut seen = Vec::new();
        let second = run(&path, 300, true, &todo, &mut |cand| {
            seen.push(cand.service.clone());
            Ok(false)
        })
        .unwrap();
        assert_eq!(seen, ["runtime-2"]);
        assert_eq!(second.results[0].outcome, "skipped");
        assert_eq!(second.results[1].outcome, "alreadyCurrent");
        assert!(failure_summary(&second).is_none());
        let stored = load(&path).unwrap().unwrap();
        assert_eq!(stored.blocked.len(), 1);
        assert_eq!(stored.last.unwrap().at_unix_secs, 300);

        // A new confirmation clears the block and keeps the last run.
        let again = after_set(
            load(&path).unwrap(),
            &SetRequest::parse(
                r#"{"enabled":true,"hour":3,"minute":30,"confirm":"AUTOMATIC SECURITY UPDATES"}"#,
            )
            .unwrap(),
            400,
        );
        assert!(again.blocked.is_empty());
        assert_eq!(again.approved_at_unix_secs, 400);
        assert!(again.last.is_some());
    }

    #[test]
    fn a_stale_feed_or_a_switched_off_setting_applies_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = enabled(dir.path());
        let mut called = false;
        let stale = run(&path, 200, false, &[c("runtime-1", "f1")], &mut |_| {
            called = true;
            Ok(true)
        })
        .unwrap();
        assert!(!called);
        assert_eq!(stale.results[0].outcome, "skipped");
        assert!(
            stale.results[0]
                .message
                .as_deref()
                .unwrap()
                .contains("not fresh")
        );

        let off = after_set(
            load(&path).unwrap(),
            &SetRequest::parse(r#"{"enabled":false,"hour":3,"minute":30}"#).unwrap(),
            300,
        );
        store(&path, &off).unwrap();
        assert!(matches!(
            run(&path, 400, true, &[c("runtime-1", "f1")], &mut |_| {
                called = true;
                Ok(true)
            }),
            Err(RunError::NotEnabled)
        ));
        assert!(!called);
        assert!(matches!(
            run(&dir.path().join("none.json"), 1, true, &[], &mut |_| Ok(
                true
            )),
            Err(RunError::NotEnabled)
        ));
    }

    #[test]
    fn the_units_vary_only_by_the_validated_time() {
        let (service, timer) = timer_units(3, 5);
        assert!(timer.contains("OnCalendar=*-*-* 03:05:00"));
        assert!(service.contains("security run-automatic --request-id"));
        assert!(!service.contains("{hour"));
        let stored = Automatic {
            schema_version: 1,
            enabled: true,
            hour: 3,
            minute: 5,
            approved_at_unix_secs: 1,
            blocked: vec![],
            last: None,
        };
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            sync_timer(&stored, dir.path(), &dir.path().join("no-run"), "systemctl"),
            crate::security_timer::Timer::Unavailable
        );
        assert!(!timer_installed(dir.path()));
    }
}
