//! Runs the Python unit tests of the shared agent library
//! (`resources/agents/wcp_agent_lib.py`). The agents are Python, so the library
//! is tested in Python; this wrapper keeps it in `cargo test`.

use std::{path::Path, process::Command};

#[test]
fn the_agent_library_passes_its_python_tests() {
    run_python_tests("tests/agent_lib/test_wcp_agent_lib.py");
}

#[test]
fn the_bruteforce_guard_path_rules_pass_their_python_tests() {
    run_python_tests("tests/agent_lib/test_bruteforce_paths.py");
}

#[cfg(unix)]
#[test]
fn the_database_restore_drill_checks_space_before_creating_a_container() {
    run_python_tests("tests/agent_lib/test_restore_drill_space.py");
}

#[cfg(unix)]
#[test]
fn the_resource_alert_checks_published_backup_age_with_a_cooldown() {
    run_python_tests("tests/agent_lib/test_backup_age_alert.py");
}

fn run_python_tests(test: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = match Command::new("python3")
        .arg("-I")
        .arg(root.join(test))
        .arg(root.join("resources/agents"))
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("python3 is not installed; the agent library tests were skipped");
            return;
        }
        Err(error) => panic!("python3: {error}"),
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
