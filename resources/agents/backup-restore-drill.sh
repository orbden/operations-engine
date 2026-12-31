#!/usr/bin/env bash
# wcp-agent: backup-restore-drill
# wcp-agent-version: 1.7.0
# wcp-agent-description: Verifies database restores and downloads file snapshots into an isolated temporary directory

set -euo pipefail

WCP_DIR="${WCP_DIR:-/root/.wcp}"
export WCP_DIR
trap 'ec=$?; mkdir -p "$WCP_DIR/agents"; echo "{\"ts\":$(date +%s),\"exit_code\":$ec}" > "$WCP_DIR/agents/backup-restore-drill.heartbeat"' EXIT

python3 - << 'PYEOF'
import fcntl, gzip, hashlib, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from pathlib import Path

WCP_DIR = Path(os.environ.get("WCP_DIR", "/root/.wcp"))
sys.path.insert(0, str(WCP_DIR / "agents"))
from wcp_agent_lib import log_entry, notify, notify_channels, read_agent_conf, channels_from_conf, run, shell_quote, database_dump_command, sql_digest, compose_service_container

backup_dir = WCP_DIR / "backups"
backup_dir.mkdir(parents=True, exist_ok=True)
lock = open(backup_dir / ".lock", "a")
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit("A backup or restore drill is already running")

progress_file = backup_dir / "restore-download.json"
progress_temp = progress_file.with_suffix(".tmp")


def clear_download_progress():
    for path in (progress_temp, progress_file):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


clear_download_progress()


def publish_download_progress(progress, owner):
    if owner is None:
        return
    try:
        fd = os.open(progress_temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"pid": os.getpid(), "start_ticks": owner, "progress": progress}, stream)
        progress_temp.replace(progress_file)
    except OSError:
        # Progress is advisory. Let the restore and its final verification run.
        clear_download_progress()


def download_snapshot(config, remote, destination, needed, result):
    try:
        owner = int(Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        owner = None
    progress = {"snapshotId": result["snapshot_id"], "phase": "downloading",
                "downloadedBytes": 0, "totalBytes": needed, "updatedAtUnixSecs": int(time.time())}
    publish_download_progress(progress, owner)
    argv = ["rclone", "--config", str(config), "copy", "--max-transfer", f"{needed}B",
            "--use-json-log", "--stats", "1s", "--stats-log-level", "NOTICE", "--", remote, destination]
    with subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        expired = threading.Event()

        def terminate_download():
            expired.set()
            process.kill()

        timer = threading.Timer(1800, terminate_download)
        timer.daemon = True
        timer.start()
        try:
            oversized = False
            while line := process.stderr.readline(65537):
                if not line.endswith(b"\n"):
                    oversized = True
                    continue
                if oversized:
                    oversized = False
                    continue
                try:
                    stats = json.loads(line).get("stats")
                    downloaded = stats.get("bytes") if isinstance(stats, dict) else None
                except (ValueError, AttributeError):
                    continue
                if type(downloaded) is not int or not progress["downloadedBytes"] <= downloaded <= (1 << 64) - 1:
                    continue
                progress.update(downloadedBytes=downloaded, updatedAtUnixSecs=int(time.time()))
                result["downloaded_bytes"] = downloaded
                publish_download_progress(progress, owner)
            code = process.wait()
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
    if expired.is_set():
        raise RuntimeError("The file snapshot download timed out")
    if code:
        raise RuntimeError(f"Restore verification failed while downloading the file snapshot (exit {code})")
    progress.update(phase="verifying", updatedAtUnixSecs=int(time.time()))
    publish_download_progress(progress, owner)


def checked(command, step):
    # `step` names what was being done, so a failure says where it happened. The
    # command itself and its output stay out of the message: they can hold the
    # throwaway database's password.
    result = run("bash -o pipefail -c " + shell_quote(command), timeout=1800)
    if result.returncode:
        raise RuntimeError(f"Restore verification failed while {step} (exit {result.returncode})")
    return result.stdout.strip()


def require_disk_space(directory, needed, step):
    free = shutil.disk_usage(directory).free
    if needed > free:
        raise RuntimeError(f"Insufficient space for {step}: {needed} bytes estimated, {free} bytes free")


def check_database_restore_space(docker_root, scratch, sql_bytes):
    # Allow for database tables, indexes and transaction logs, plus a separate
    # copy of the SQL from the verification dump. This is a preflight estimate.
    database_bytes = 3 * sql_bytes + 512 * 1024 * 1024
    scratch_bytes = sql_bytes + max(64 * 1024 * 1024, sql_bytes // 10)
    if docker_root.stat().st_dev == scratch.stat().st_dev:
        require_disk_space(docker_root, database_bytes + scratch_bytes, "database restore and verification dump")
    else:
        require_disk_space(docker_root, database_bytes, "database restore")
        require_disk_space(scratch, scratch_bytes, "verification dump")


conf_path = WCP_DIR / "backup.conf"
if not conf_path.exists():
    sys.exit(0)
with open(conf_path) as f:
    jobs = [j for j in json.load(f).get("jobs", []) if j.get("job_type", "db") in ("db", "files") and j.get("enabled", True)]
if not jobs:
    sys.exit(0)
state_path = WCP_DIR / "restore-drill.state"
try:
    previous = json.loads(state_path.read_text())["last_index"]
except (OSError, ValueError, KeyError):
    previous = -1
index = (previous + 1) % len(jobs)
selected_job = os.environ.get("WCP_DRILL_JOB")
selected_snapshot = os.environ.get("WCP_DRILL_SNAPSHOT")
if selected_job is not None or selected_snapshot is not None:
    if not selected_job or not selected_snapshot or not re.fullmatch(r"[0-9]+-[0-9a-f]{32}", selected_snapshot):
        sys.exit("Invalid restore drill selection")
    job = next((item for item in jobs if str(item["id"]) == selected_job), None)
    if job is None:
        sys.exit("The selected backup job is unavailable")
else:
    state_path.write_text(json.dumps({"last_index": index}))
    job = jobs[index]
job_id = str(job["id"])
start = time.time()
result = {"ts": int(start), "job_id": job_id, "job_name": job.get("name", job_id),
          "database": job.get("database", "*"), "status": "error", "databases_verified": []}
try:
    root = backup_dir / hashlib.sha256(job_id.encode()).hexdigest()
    markers = sorted(root.glob("*/manifest.json"))
    markers = [p for p in markers if re.fullmatch(r"[0-9]+-[0-9a-f]{32}", p.parent.name)]
    if not markers:
        raise RuntimeError("No completed snapshot manifest; legacy dumps require manual verification")
    marker = next((item for item in markers if item.parent.name == selected_snapshot), None) if selected_snapshot else markers[-1]
    if marker is None:
        raise RuntimeError("The selected backup generation is no longer available")
    result["snapshot_id"] = marker.parent.name
    manifest = json.loads(marker.read_text())
    job_type = job.get("job_type", "db")
    if manifest.get("job_id") != job_id or manifest.get("job_type") != job_type:
        raise RuntimeError("Snapshot ownership mismatch")
    if job_type == "files":
        expected = manifest.get("files")
        if not isinstance(expected, dict) or not expected:
            raise RuntimeError("No file checksums in snapshot")
        prefix = job.get("prefix", "backups").strip("/")
        remote = f"{job['remote_name']}:{job['bucket']}" + ("/" + prefix if prefix else "")
        remote += "/jobs/" + root.name + "/" + marker.parent.name + "/data"
        with tempfile.TemporaryDirectory(dir=backup_dir, prefix="files-drill-") as temp:
            config = shell_quote(str(WCP_DIR / "rclone.conf"))
            size = json.loads(checked(f"rclone --config {config} size --json {shell_quote(remote)}", "estimating file restore disk space"))
            needed = size.get("bytes")
            if not isinstance(needed, int) or needed <= 0 or size.get("sizeless", 0):
                raise RuntimeError("The remote snapshot size could not be established")
            reserve = max(64 * 1024 * 1024, needed // 10)
            require_disk_space(temp, needed + reserve, "file restore")
            download_snapshot(WCP_DIR / "rclone.conf", remote, temp, needed, result)
            base = Path(temp)
            observed = {}
            for path in base.rglob("*"):
                if path.is_symlink() or (not path.is_dir() and not path.is_file()):
                    raise RuntimeError("Unexpected entry in the downloaded snapshot")
                if path.is_file():
                    digest = hashlib.sha256()
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    observed[path.relative_to(base).as_posix()] = digest.hexdigest()
            if observed != expected:
                raise RuntimeError("Restored file list or checksums differ from the manifest")
            result["files_verified"] = len(observed)
    else:
        entries = manifest["databases"]
        if manifest.get("job_id") != job_id or not entries:
            raise RuntimeError("Invalid or empty snapshot coverage")
        if job.get("database", "*") != "*" and [e["database"] for e in entries] != [job["database"]]:
            raise RuntimeError("Snapshot database coverage mismatch")
        db_type = job.get("db_type", "mariadb")

        def image_of(container, what):
            found = checked("docker inspect --format '{{.Config.Image}}' " + shell_quote(container), f"reading the {what}'s image")
            if not found:
                raise RuntimeError("Database image is unknown")
            return found

        # A dump from a PostgreSQL line is restored into that line's own image;
        # a line that is not running cannot be verified, which is an error.
        line_services = {str(l.get("line")): str(l.get("service")) for l in job.get("lines") or []}
        images = {}
        docker_root = None

        def image_for(entry):
            line = entry.get("line")
            if not line:
                if None not in images:
                    images[None] = image_of(job["container"], "database container")
                return images[None]
            service = line_services.get(str(line))
            if not service or not re.fullmatch(r"[A-Za-z0-9_-]+", str(line)):
                raise RuntimeError(f"Snapshot names a PostgreSQL line the job does not know: {line}")
            if line not in images:
                container = compose_service_container(service)
                if not container:
                    raise RuntimeError(f"PostgreSQL line {line} is not running, so its snapshot cannot be verified")
                images[line] = image_of(container, f"PostgreSQL line {line}")
            return images[line]

        for entry in entries:
            image = image_for(entry)
            database = entry["database"]
            if not re.fullmatch(r"[A-Za-z0-9_-]+", database) or Path(entry["file"]).name != entry["file"]:
                raise RuntimeError("Invalid snapshot path/database")
            dump = marker.parent / "data" / entry["file"]
            with open(dump, "rb") as f:
                digest = hashlib.sha256()
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != entry["sha256"]:
                raise RuntimeError("Snapshot checksum mismatch")
            with gzip.open(dump, "rb") as f:
                if sql_digest(f) != entry["sql_sha256"]:
                    raise RuntimeError("SQL snapshot checksum mismatch")
                sql_bytes = f.tell()
            if docker_root is None:
                root_path = Path(checked("docker info --format '{{.DockerRootDir}}'", "locating Docker storage"))
                if not root_path.is_absolute() or not root_path.is_dir():
                    raise RuntimeError("Docker storage directory is unavailable on this host")
                docker_root = root_path
            check_database_restore_space(docker_root, backup_dir, sql_bytes)
            name = "wcp-drill-" + os.urandom(12).hex()
            password = os.urandom(24).hex()
            try:
                env = "MARIADB_ROOT_PASSWORD" if db_type == "mariadb" else "POSTGRES_PASSWORD"
                db_env = "MARIADB_DATABASE" if db_type == "mariadb" else "POSTGRES_DB"
                checked(f"docker run -d --name {name} -e {env}={password} -e {db_env}={shell_quote(database)} {shell_quote(image)}", "starting the throwaway database")
                # The image first starts a temporary server (no network, socket only)
                # to set the database up, stops it, and starts the real one. A probe
                # over the socket can reach the temporary one and report ready just
                # before it goes away, which made the restore below fail now and
                # then under load. Over TCP only the real server answers.
                for attempt in range(30):
                    probe = (f"docker exec -e MYSQL_PWD={password} {name} mariadb -uroot -h127.0.0.1 {shell_quote(database)} -e 'SELECT 1'" if db_type == "mariadb"
                             else f"docker exec -e PGPASSWORD={password} {name} psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres {shell_quote(database)} -c 'SELECT 1'")
                    if run(probe, timeout=5).returncode == 0:
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("Throwaway database did not become ready")
                client = (f"docker exec -i -e MYSQL_PWD={password} {name} mariadb -uroot {shell_quote(database)}" if db_type == "mariadb"
                          else f"docker exec -i -e PGPASSWORD={password} {name} psql -v ON_ERROR_STOP=1 -U postgres {shell_quote(database)}")
                checked(f"gunzip -c {shell_quote(str(dump))} | {client}", "loading the snapshot into the throwaway database")
                with tempfile.TemporaryDirectory(dir=backup_dir) as temp:
                    restored = Path(temp) / "restored.sql"
                    checked(database_dump_command(db_type, name, password, database) + " > " + shell_quote(str(restored)), "dumping the restored database")
                    with open(restored, "rb") as f:
                        if sql_digest(f) != entry["sql_sha256"]:
                            raise RuntimeError("Restored schema/data differs from the SQL snapshot")
                result["databases_verified"].append(database)
            finally:
                checked(f"docker rm -fv {name}", "removing the throwaway database")
    manifest["restore_verified"] = True
    marker.write_text(json.dumps(manifest))
    prefix = job.get("prefix", "backups").strip("/")
    remote = f"{job['remote_name']}:{job['bucket']}" + ("/" + prefix if prefix else "")
    remote += "/jobs/" + root.name + "/" + marker.parent.name + "/manifest.json"
    checked("rclone --config " + shell_quote(str(WCP_DIR / "rclone.conf")) + " copyto " + shell_quote(str(marker)) + " " + shell_quote(remote), "uploading the verified manifest")
    result["snapshot_id"] = marker.parent.name
    result["status"] = "ok"
except Exception as e:
    result["error"] = str(e)
finally:
    clear_download_progress()
result["duration_s"] = int(time.time() - start)
log_entry(str(WCP_DIR / "logs/restore-drill.log"), result)
_notify_args = dict(is_failure=result["status"] != "ok", is_success=result["status"] == "ok",
                    summary_text=f"Restore drill: {result['status']}", event_payload=result, username="WCP Restore Drill")
# Own channel file (0600, written by `ops-engine agent configure`); the shared notify.conf only until it exists.
_agent_conf = read_agent_conf(str(WCP_DIR / "agents" / "backup-restore-drill.conf"))
if _agent_conf is None:
    notify(str(WCP_DIR / "notify.conf"), **_notify_args)
else:
    notify_channels(channels_from_conf(_agent_conf), **_notify_args)
sys.exit(0 if result["status"] == "ok" else 1)
PYEOF
