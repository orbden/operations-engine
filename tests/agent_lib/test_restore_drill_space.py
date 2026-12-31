"""Exercise the bundled agent with an isolated backup tree and fake Docker."""
import gzip
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

agents_dir = Path(sys.argv.pop(1))
sys.path.insert(0, str(agents_dir))
sys.dont_write_bytecode = True
import wcp_agent_lib

script = (agents_dir / "backup-restore-drill.sh").read_text()
source = script.split("<< 'PYEOF'\n", 1)[1].rsplit("\nPYEOF", 1)[0]
agent = compile(source, "backup-restore-drill.sh", "exec")
SQL = b"SELECT 'restore-drill-fixture';\n"
MIB = 1024 * 1024


class RestoreDrillSpace(unittest.TestCase):
    def run_drill(self, db_type, docker_free, scratch_free=None, unknown_storage=False):
        with tempfile.TemporaryDirectory() as temp:
            wcp_dir = Path(temp)
            docker_root = wcp_dir / "docker"
            docker_root.mkdir()
            scratch = wcp_dir / "backups"
            generation = scratch / hashlib.sha256(b"1").hexdigest() / ("1-" + "0" * 32)
            (generation / "data").mkdir(parents=True)
            job = dict(id=1, db_type=db_type, database="fixture", container="live-db",
                       remote_name="fixture-remote", bucket="fixture")
            (wcp_dir / "backup.conf").write_text(json.dumps({"jobs": [job]}))
            stored = gzip.compress(SQL)
            (generation / "data" / "fixture.sql.gz").write_bytes(stored)
            marker = generation / "manifest.json"
            marker.write_text(json.dumps({
                "job_id": "1", "job_type": "db", "databases": [{
                    "database": "fixture", "file": "fixture.sql.gz",
                    "sha256": hashlib.sha256(stored).hexdigest(),
                    "sql_sha256": hashlib.sha256(SQL).hexdigest(),
                }],
            }))

            calls = []

            def run(command, timeout):
                shell_command = shlex.split(command)[-1] if command.startswith("bash ") else command
                args = shlex.split(shell_command)
                calls.append(args[:3])
                stdout = ""
                if args[:2] == ["docker", "info"] and not unknown_storage:
                    stdout = str(docker_root)
                if args[:2] == ["docker", "inspect"]:
                    stdout = "fixture-image"
                if ">" in args:
                    Path(args[-1]).write_bytes(SQL)
                return subprocess.CompletedProcess(args, 0, stdout, "")

            def disk_usage(path):
                self.assertIn(path, (docker_root, scratch))
                return SimpleNamespace(free=docker_free if path == docker_root else scratch_free)

            real_stat = Path.stat

            def stat(path, **kwargs):
                result = real_stat(path, **kwargs)
                if path == scratch and scratch_free is not None:
                    fields = list(result)
                    fields[2] += 1
                    return os.stat_result(fields)
                return result

            with patch.dict(os.environ, {"WCP_DIR": temp}, clear=True), \
                    patch.object(wcp_agent_lib, "run", run), \
                    patch.object(shutil, "disk_usage", disk_usage), \
                    patch.object(Path, "stat", stat), \
                    self.assertRaises(SystemExit) as exit_code:
                exec(agent, {})

            entry = json.loads((wcp_dir / "logs" / "restore-drill.log").read_text().splitlines()[-1])
            verified = json.loads(marker.read_text()).get("restore_verified", False)
            return exit_code.exception.code, entry, verified, calls

    def test_shared_filesystem_requires_space_for_both_writes(self):
        for db_type in ("mariadb", "postgres"):
            with self.subTest(db_type=db_type):
                code, entry, verified, calls = self.run_drill(db_type, 550 * MIB)
                self.assertEqual(code, 1)
                self.assertIn("Insufficient space for database restore and verification dump", entry["error"])
                self.assertFalse(verified)
                self.assertNotIn(["docker", "run", "-d"], calls)

    def test_separate_filesystems_check_scratch_independently(self):
        code, entry, verified, calls = self.run_drill("postgres", 550 * MIB, 32 * MIB)
        self.assertEqual(code, 1)
        self.assertIn("Insufficient space for verification dump", entry["error"])
        self.assertFalse(verified)
        self.assertNotIn(["docker", "run", "-d"], calls)

    def test_unknown_docker_storage_stops_before_creating_a_container(self):
        code, entry, verified, calls = self.run_drill("mariadb", 1024 * MIB, unknown_storage=True)
        self.assertEqual(code, 1)
        self.assertIn("Docker storage directory is unavailable", entry["error"])
        self.assertFalse(verified)
        self.assertNotIn(["docker", "run", "-d"], calls)

    def test_sufficient_space_allows_restore_and_volume_cleanup(self):
        code, entry, verified, calls = self.run_drill("postgres", 550 * MIB, 128 * MIB)
        self.assertEqual(code, 0)
        self.assertEqual(entry["databases_verified"], ["fixture"])
        self.assertTrue(verified)
        self.assertIn(["docker", "run", "-d"], calls)
        self.assertIn(["docker", "rm", "-fv"], calls)


if __name__ == "__main__":
    unittest.main()
