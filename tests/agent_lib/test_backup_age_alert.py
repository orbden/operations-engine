"""Exercise the bundled resource alert with cron, snapshot and webhook fixtures."""
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

agents_dir = Path(sys.argv.pop(1))
sys.path.insert(0, str(agents_dir))
sys.dont_write_bytecode = True
import wcp_agent_lib

script = (agents_dir / "resource-alert.sh").read_text()
source = script.split("<< 'PYEOF'\n", 1)[1].rsplit("\nPYEOF", 1)[0]
agent = compile(source, "resource-alert.sh", "exec")
DAY = 86400
COMMAND = "bash /root/.wcp/agents/backup-agent.sh"


class BackupAgeAlert(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = 1800000000
        self.lines = []
        self.delivered = []
        (self.root / "agents").mkdir()
        self.log = self.root / "resource-alerts.jsonl"
        self.state = self.root / "resource-alert.state"
        self.cpu = self.root / "stat"
        self.cpu.write_text("cpu 0 0 0 100\n")
        self.mem = self.root / "meminfo"
        self.mem.write_text("MemTotal: 10000 kB\nMemAvailable: 9999 kB\n")
        (self.root / "agents/resource-alert.conf").write_text(
            "WEBHOOK_URL=https://example.invalid/fixture-secret\n"
        )
        self.heartbeat(0)

    def configure(self, *jobs):
        (self.root / "backup.conf").write_text(json.dumps({"jobs": jobs}))

    def heartbeat(self, age):
        (self.root / "agents/backup-agent.heartbeat").write_text(
            json.dumps({"ts": self.now - age, "exit_code": 1})
        )

    def snapshot(self, job, age, complete=True):
        namespace = hashlib.sha256(str(job).encode()).hexdigest()
        generation = f"{(self.now - age) * 1_000_000_000}-{'b' * 32}"
        if not complete:
            generation += ".partial"
        path = self.root / "backups" / namespace / generation
        path.mkdir(parents=True)
        (path / "manifest.json").write_text("{}")

    def run_agent(self):
        def fake_run(command, timeout):
            output = "\n".join(self.lines) if command == "crontab -l" else ""
            return subprocess.CompletedProcess(command, 0, output, "")

        def fake_send(argv, **kwargs):
            self.assertNotIn("fixture-secret", " ".join(argv))
            self.assertEqual(json.loads(self.state.read_text())["last_backup_missed"], self.now)
            self.assertIn(self.now, json.loads(self.state.read_text())["sends"])
            self.delivered.append(json.loads(argv[argv.index("-d") + 1]))
            return subprocess.CompletedProcess(argv, 0, "", "")

        environment = {"WCP_DIR": str(self.root), "PROC_STAT": str(self.cpu), "PROC_MEMINFO": str(self.mem)}
        namespace = {}
        with patch.dict(os.environ, environment, clear=True), \
                patch.object(time, "time", return_value=self.now), \
                patch.object(time, "sleep"), \
                patch.object(wcp_agent_lib, "run", fake_run), \
                patch.object(subprocess, "run", fake_send):
            try:
                exec(agent, namespace)
            finally:
                if "lock" in namespace:
                    namespace["lock"].close()

    def test_daily_stale_job_uses_its_own_schedule_and_shares_the_backup_cooldown(self):
        self.lines = [
            f"0 2 * * * {COMMAND} --job-id 1",
            f"0 3 * * 0 {COMMAND} --job-id 2",
        ]
        self.configure({"id": 1, "name": "fixture-private-name"}, {"id": 2})
        self.snapshot(1, 3 * DAY)
        self.snapshot(1, 1, complete=False)
        self.snapshot(2, 4 * DAY)
        self.run_agent()
        self.run_agent()
        self.assertEqual(len(self.delivered), 1)
        event = self.delivered[0]
        self.assertEqual(event["event_type"], "backup:missed")
        self.assertEqual((event["reason"], event["job_id"], event["value"], event["threshold"]),
                         ("stale_archive", "1", 72, 36))
        self.assertNotIn("fixture-private-name", self.log.read_text())
        self.assertNotIn("fixture-secret", self.log.read_text())

        self.now += DAY
        self.heartbeat(0)
        self.run_agent()
        self.assertEqual(len(self.delivered), 2)

    def test_missing_paused_disabled_and_fresh_jobs_stay_quiet(self):
        self.lines = [
            f"0 2 * * * {COMMAND} --job-id 1",
            f"# 0 2 * * * {COMMAND} --job-id 2",
            f"0 2 * * * {COMMAND} --job-id 3",
            f"0 2 * * * {COMMAND} --job-id 4",
        ]
        self.configure({"id": 1}, {"id": 2}, {"id": 3, "enabled": False}, {"id": 4})
        self.snapshot(2, 5 * DAY)
        self.snapshot(3, 5 * DAY)
        self.snapshot(4, 5 * DAY)
        self.snapshot(4, 100)
        self.run_agent()
        self.assertFalse(self.delivered)
        self.assertEqual(self.log.read_text(), "")

    def test_missed_heartbeat_takes_precedence_over_a_stale_snapshot(self):
        self.lines = [f"0 2 * * * {COMMAND}"]
        self.configure({"id": 1})
        self.heartbeat(4 * DAY)
        self.snapshot(1, 5 * DAY)
        self.run_agent()
        self.assertEqual(len(self.delivered), 1)
        self.assertEqual(self.delivered[0]["event_type"], "backup:missed")
        self.assertNotIn("reason", self.delivered[0])

    def test_shared_rate_limit_and_active_run_lock(self):
        self.lines = [f"0 2 * * * {COMMAND}"]
        self.configure({"id": 1})
        self.snapshot(1, 5 * DAY)
        with (self.root / "agents/resource-alert.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(SystemExit) as exit_code:
                self.run_agent()
            self.assertEqual(exit_code.exception.code, 0)
        self.assertFalse(self.log.exists())

        self.state.write_text(json.dumps({"sends": [self.now - 1] * 6}))
        self.run_agent()
        self.assertFalse(self.delivered)
        queued = json.loads(self.log.read_text())
        self.assertEqual(queued["delivery"]["webhook"], "suppressed")


if __name__ == "__main__":
    unittest.main()
