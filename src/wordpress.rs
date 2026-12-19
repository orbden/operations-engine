use crate::{
    db_restore::{ContainerName, RestoreRequestError},
    error::ErrorCode,
    process::{
        self, CancellationToken, ProcessLimits, ProcessRequest, ProcessTermination,
        SubprocessDiagnostics,
    },
};
use serde::Deserialize;
use std::{path::PathBuf, time::Duration};

pub const OPERATION: &str = "wordpress.cleanup";

/// Revisions kept per post by `revisionsKeep` and counted by `preview`.
pub const MAX_KEEP: u32 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Revisions,
    WcSessions,
    ScheduledActions,
    PaymentTransients,
    /// Deletes all but the newest `keep` revisions of every post.
    RevisionsKeep(u32),
    /// Reads, never changes: what the cleanups would touch.
    Preview(u32),
}

impl Action {
    fn parse(value: &str, keep: Option<u32>) -> Option<Self> {
        let keep_ok = keep.filter(|k| (1..=MAX_KEEP).contains(k));
        match (value, keep) {
            ("revisionsKeep", _) => keep_ok.map(Self::RevisionsKeep),
            ("preview", _) => keep_ok.map(Self::Preview),
            // `keep` belongs to the two actions above only.
            (_, Some(_)) => None,
            ("revisions", None) => Some(Self::Revisions),
            ("wc_sessions", None) => Some(Self::WcSessions),
            ("action_scheduler", None) => Some(Self::ScheduledActions),
            ("payment_transients", None) => Some(Self::PaymentTransients),
            _ => None,
        }
    }
    /// The PHP `wp eval` runs. `keep` is a number checked against `MAX_KEEP`;
    /// nothing else is ever interpolated.
    fn php(self) -> String {
        match self {
            Self::RevisionsKeep(keep) => format!(
                r#"global $wpdb; $keep = {keep}; $rows = $wpdb->get_results("SELECT ID, post_parent FROM {{$wpdb->posts}} WHERE post_type = 'revision' ORDER BY post_parent, post_date DESC, ID DESC"); $seen = array(); $n = 0; foreach ($rows as $r) {{ $p = (int) $r->post_parent; $seen[$p] = isset($seen[$p]) ? $seen[$p] + 1 : 1; if ($seen[$p] > $keep) {{ if (wp_delete_post_revision((int) $r->ID)) {{ $n++; }} }} }} echo "Deleted {{$n}} revision(s), kept the newest {{$keep}} of each post.\n";"#
            ),
            Self::Preview(keep) => format!(
                r#"global $wpdb; $keep = {keep}; $rows = $wpdb->get_results("SELECT ID, post_parent FROM {{$wpdb->posts}} WHERE post_type = 'revision' ORDER BY post_parent, post_date DESC, ID DESC"); $seen = array(); $over = 0; foreach ($rows as $r) {{ $p = (int) $r->post_parent; $seen[$p] = isset($seen[$p]) ? $seen[$p] + 1 : 1; if ($seen[$p] > $keep) {{ $over++; }} }} $t = $wpdb->get_row("SELECT COUNT(*) AS n, IFNULL(SUM(LENGTH(option_value)), 0) AS b FROM {{$wpdb->options}} WHERE (option_name LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_transient\\_timeout\\_%') OR (option_name LIKE '\\_site\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_timeout\\_%')"); $e = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {{$wpdb->options}} WHERE (option_name LIKE %s OR option_name LIKE %s) AND CAST(option_value AS UNSIGNED) < %d", $wpdb->esc_like('_transient_timeout_') . '%', $wpdb->esc_like('_site_transient_timeout_') . '%', time())); echo wp_json_encode(array('keep' => $keep, 'revisions' => count($rows), 'revisionsOver' => $over, 'transients' => (int) $t->n, 'transientBytes' => (int) $t->b, 'expiredTransients' => $e));"#
            ),
            fixed => fixed.fixed_php().to_owned(),
        }
    }
    fn fixed_php(self) -> &'static str {
        match self {
            Self::RevisionsKeep(_) | Self::Preview(_) => unreachable!("built in `php`"),
            Self::Revisions => {
                r#"global $wpdb; $n = $wpdb->query("DELETE FROM {$wpdb->posts} WHERE post_type = 'revision'"); echo "Deleted {$n} revision(s).\n";"#
            }
            Self::WcSessions => {
                r#"global $wpdb; $n = $wpdb->query("DELETE FROM {$wpdb->prefix}woocommerce_sessions WHERE session_expiry < " . time()); echo "Deleted {$n} expired session(s).\n";"#
            }
            Self::ScheduledActions => {
                r#"global $wpdb; $n = $wpdb->query("DELETE FROM {$wpdb->prefix}actionscheduler_actions WHERE status = 'complete' AND scheduled_date_gmt < DATE_SUB(NOW(), INTERVAL 1 DAY)"); echo "Deleted {$n} completed action(s).\n";"#
            }
            Self::PaymentTransients => {
                r#"global $wpdb; $n = $wpdb->query("DELETE FROM {$wpdb->prefix}options WHERE option_name REGEXP '_transient_(timeout_)?(stripe|paypal|wc_braintree|wc_paypal)'"); echo "Deleted {$n} transient(s).\n";"#
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    action: String,
    #[serde(default)]
    keep: Option<u32>,
    container: String,
    root: String,
    uid: u32,
    gid: u32,
}

pub struct Request {
    action: Action,
    container: ContainerName,
    root: PathBuf,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct RequestError;

impl Request {
    pub fn parse(json: &str) -> Result<Self, RequestError> {
        let plan: Plan = serde_json::from_str(json).map_err(|_| RequestError)?;
        let root = PathBuf::from(plan.root);
        if !root.is_absolute()
            || root.as_os_str().len() > 4096
            || root
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(RequestError);
        }
        Ok(Self {
            action: Action::parse(&plan.action, plan.keep).ok_or(RequestError)?,
            container: ContainerName::parse(&plan.container)
                .map_err(|_: RestoreRequestError| RequestError)?,
            root,
            uid: plan.uid,
            gid: plan.gid,
        })
    }

    pub fn root(&self) -> &std::path::Path {
        &self.root
    }
}

#[derive(Debug, serde::Serialize)]
pub struct CleanupResult {
    pub output: String,
}

#[derive(Debug)]
pub enum ExecuteError {
    Run(process::ProcessRunError),
    Rejected(SubprocessDiagnostics),
    TooLarge,
    InvalidUtf8,
}
impl ExecuteError {
    pub fn protocol(&self) -> (ErrorCode, &'static str) {
        match self {
            Self::Run(e) => (
                process::spawn_error_code(e),
                "could not run WordPress cleanup",
            ),
            Self::Rejected(d) if d.timed_out => (ErrorCode::Timeout, "WordPress cleanup timed out"),
            Self::Rejected(_) => (ErrorCode::SubprocessFailed, "WordPress cleanup failed"),
            Self::TooLarge => (
                ErrorCode::Internal,
                "WordPress cleanup output exceeded its limit",
            ),
            Self::InvalidUtf8 => (
                ErrorCode::Internal,
                "WordPress cleanup output was not valid UTF-8",
            ),
        }
    }
}

pub fn execute(request: &Request, docker: &str) -> Result<CleanupResult, ExecuteError> {
    let args = [
        "exec".to_owned(),
        "-i".to_owned(),
        "--user".to_owned(),
        format!("{}:{}", request.uid, request.gid),
        request.container.as_str().to_owned(),
        "wp".to_owned(),
        format!("--path={}", request.root.display()),
        "--allow-root".to_owned(),
        "eval".to_owned(),
        request.action.php(),
    ];
    let output = process::run(
        &ProcessRequest::new(docker).args(args),
        &ProcessLimits {
            timeout: Duration::from_secs(120),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        },
        &CancellationToken::default(),
    )
    .map_err(ExecuteError::Run)?;
    if !matches!(
        output.termination,
        ProcessTermination::Exited { success: true, .. }
    ) {
        return Err(ExecuteError::Rejected(SubprocessDiagnostics::from_output(
            docker, &output,
        )));
    }
    if output.stdout.truncated || output.stderr.truncated {
        return Err(ExecuteError::TooLarge);
    }
    let bytes = if output.stdout.bytes.is_empty() {
        output.stderr.bytes
    } else {
        output.stdout.bytes
    };
    String::from_utf8(bytes)
        .map(|output| CleanupResult { output })
        .map_err(|_| ExecuteError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    #[test]
    fn accepts_only_known_actions_and_safe_identifiers() {
        assert!(Request::parse(r#"{"action":"revisions","container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000}"#).is_ok());
        assert!(Request::parse(r#"{"action":"shell","container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000}"#).is_err());
        assert!(Request::parse(r#"{"action":"revisions","container":"bad;name","root":"/var/www/site","uid":1000,"gid":1000}"#).is_err());
    }

    #[test]
    fn passes_the_fixed_php_as_one_argv_element() {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("fake-docker");
        fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let request = Request::parse(r#"{"action":"revisions","container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1001}"#).unwrap();

        let result = execute(&request, script.to_str().unwrap()).unwrap();

        let args: Vec<_> = result.output.lines().collect();
        assert_eq!(
            &args[..8],
            [
                "exec",
                "-i",
                "--user",
                "1000:1001",
                "runtime-1",
                "wp",
                "--path=/var/www/site",
                "--allow-root"
            ]
        );
        assert_eq!(args[8], "eval");
        assert!(args[9].contains("post_type = 'revision'"));
        assert_eq!(args.len(), 10);
    }

    fn plan(action: &str, keep: &str) -> String {
        format!(
            r#"{{"action":"{action}"{keep},"container":"runtime-1","root":"/var/www/site","uid":1000,"gid":1000}}"#
        )
    }

    #[test]
    fn keep_belongs_to_the_two_revision_actions_and_is_bounded() {
        for ok in [
            plan("revisionsKeep", r#","keep":1"#),
            plan("revisionsKeep", r#","keep":100"#),
            plan("preview", r#","keep":5"#),
            plan("revisions", ""),
            plan("wc_sessions", ""),
        ] {
            assert!(Request::parse(&ok).is_ok(), "{ok}");
        }
        for bad in [
            plan("revisionsKeep", ""),
            plan("revisionsKeep", r#","keep":0"#),
            plan("revisionsKeep", r#","keep":101"#),
            plan("revisionsKeep", r#","keep":-1"#),
            plan("preview", ""),
            plan("revisions", r#","keep":5"#),
            plan("wc_sessions", r#","keep":5"#),
        ] {
            assert!(Request::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_keep_php_names_the_number_and_the_preview_changes_nothing() {
        let keep = Action::RevisionsKeep(7).php();
        assert!(keep.contains("$keep = 7;"), "{keep}");
        assert!(keep.contains("wp_delete_post_revision"), "{keep}");
        let preview = Action::Preview(7).php();
        assert!(preview.contains("$keep = 7;"), "{preview}");
        for word in ["DELETE", "wp_delete", "UPDATE", "INSERT", "delete_option"] {
            assert!(!preview.contains(word), "{word} in {preview}");
        }
        assert!(preview.contains("wp_json_encode"), "{preview}");
        // Nothing else is a variable part of the script.
        assert_eq!(Action::Revisions.php(), Action::Revisions.fixed_php());
    }
}
