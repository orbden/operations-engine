#!/usr/bin/env bash
# wcp-agent: resource-alert
# wcp-agent-version: 1.2.0
# wcp-agent-description: CPU/RAM/Disk threshold monitor - writes alerts to /root/.wcp/resource-alerts.jsonl

set -euo pipefail

WCP_DIR="${WCP_DIR:-/root/.wcp}"
export WCP_DIR
trap 'ec=$?; mkdir -p "$WCP_DIR/agents"; echo "{\"ts\":$(date +%s),\"exit_code\":$ec}" > "$WCP_DIR/agents/resource-alert.heartbeat"' EXIT

PROC_STAT="${PROC_STAT:-/proc/stat}"
PROC_MEMINFO="${PROC_MEMINFO:-/proc/meminfo}"
export PROC_STAT PROC_MEMINFO

python3 - << 'PYEOF'
import json, os, re, subprocess, sys, time

WCP_DIR      = os.environ.get("WCP_DIR", "/root/.wcp")
PROC_STAT    = os.environ["PROC_STAT"]
PROC_MEMINFO = os.environ["PROC_MEMINFO"]
CONF_FILE    = os.path.join(WCP_DIR, "resource-alert.conf")
LOG_FILE     = os.path.join(WCP_DIR, "resource-alerts.jsonl")
STATE_FILE   = os.path.join(WCP_DIR, "resource-alert.state")
NOTIFY_FILE  = os.path.join(WCP_DIR, "notify.conf")
# Written by `ops-engine agent configure` (0600, KEY=VALUE): WEBHOOK_URL is a secret.
AGENT_CONF   = os.path.join(WCP_DIR, "agents", "resource-alert.conf")
MAX_SENDS_PER_HOUR = 6
SERVER_SENT_METRICS = ("disk", "ram")
MAX_LINES    = 10000

sys.path.insert(0, os.path.join(WCP_DIR, "agents"))
from wcp_agent_lib import make_logger, notify as _notify, read_json, run, write_json

os.makedirs(WCP_DIR, exist_ok=True)
open(LOG_FILE, "a").close()
log_entry = make_logger(LOG_FILE, MAX_LINES)

conf = read_json(CONF_FILE, {}) or {}
cpu_pct = int(conf.get("cpu_pct", 90))
ram_pct = int(conf.get("ram_pct", 90))
disk_pct = int(conf.get("disk_pct", 90))
cooldown_min = int(conf.get("cooldown_min", 30))

now = int(time.time())
cooldown_sec = cooldown_min * 60

state = read_json(STATE_FILE, {}) or {}
last_cpu = int(state.get("last_cpu", 0))
last_ram = int(state.get("last_ram", 0))
last_disk = int(state.get("last_disk", 0))
sends = [int(t) for t in state.get("sends", []) if now - int(t) < 3600]


def webhook_url():
    """WEBHOOK_URL from agents/resource-alert.conf, or "" (not configured or not a plain http(s) URL)."""
    try:
        with open(AGENT_CONF) as f:
            for line in f:
                if line.startswith("WEBHOOK_URL="):
                    url = line[len("WEBHOOK_URL="):].strip()
                    return url if re.fullmatch(r'https?://[^\s"\\]+', url) else ""
    except OSError:
        pass
    return ""


def send_webhook(url, payload):
    """POST the payload; the URL goes to curl on stdin so it is never in argv, a log or an error."""
    try:
        r = subprocess.run(
            ["curl", "-sS", "-f", "-o", "/dev/null", "-m", "10",
             "-X", "POST", "-H", "Content-Type: application/json", "-d", json.dumps(payload), "-K", "-"],
            input='url = "%s"\n' % url, capture_output=True, text=True, timeout=30)
        return "sent" if r.returncode == 0 else "failed"
    except Exception:
        return "failed"


def emit(metric, value, threshold, mount=None):
    entry = {"metric": metric, "value": value, "threshold": threshold, "ts": now}
    if mount is not None:
        entry["mount"] = mount
    url = webhook_url() if metric in SERVER_SENT_METRICS else ""
    if url:
        if len(sends) >= MAX_SENDS_PER_HOUR:
            result = "suppressed"
        else:
            result = send_webhook(url, {"event": "resource_alert", "event_type": "resource:" + metric,
                                        "source": "server", **entry})
            sends.append(now)
        entry["delivery"] = {"webhook": result}
    log_entry(entry)

    summary = f"Resource alert: {metric} at {value}% (threshold {threshold}%)"
    if mount is not None:
        summary += f" on {mount}"
    _notify(
        NOTIFY_FILE,
        is_failure=True,
        is_success=False,
        summary_text=summary,
        event_payload={"event": "resource_alert", **entry},
        username="WCP Resource Alert",
    )


# ── CPU - use /proc/stat for a 1-second sample ───────────────────────────────

def read_cpu_fields():
    with open(PROC_STAT) as f:
        for line in f:
            if line.startswith("cpu "):
                fields = line.split()[1:]
                idle = int(fields[3]) if len(fields) > 3 else 0
                total = sum(int(x) for x in fields)
                return total, idle
    return 0, 0


total1, idle1 = read_cpu_fields()
time.sleep(1)
total2, idle2 = read_cpu_fields()
d_total = total2 - total1
d_idle = idle2 - idle1
cpu_val = (d_total - d_idle) * 100 // d_total if d_total != 0 else 0

if cpu_val >= cpu_pct and now - last_cpu >= cooldown_sec:
    emit("cpu", cpu_val, cpu_pct)
    last_cpu = now

# ── RAM - from /proc/meminfo ─────────────────────────────────────────────────

mem_total = mem_avail = None
with open(PROC_MEMINFO) as f:
    for line in f:
        if line.startswith("MemTotal:"):
            mem_total = int(line.split()[1])
        elif line.startswith("MemAvailable:"):
            mem_avail = int(line.split()[1])

if mem_total is not None and mem_total > 0 and mem_avail is not None:
    ram_used = mem_total - mem_avail
    ram_val = ram_used * 100 // mem_total
    if ram_val >= ram_pct and now - last_ram >= cooldown_sec:
        emit("ram", ram_val, ram_pct)
        last_ram = now

# ── Disk - check all non-tmpfs mountpoints, alert on worst ──────────────────

r = run("df -x tmpfs -x devtmpfs -x overlay --output=source,size,used,avail,pcent,target", timeout=30)
worst_disk = 0
worst_mount = ""
for line in r.stdout.splitlines()[1:]:
    parts = line.split()
    if len(parts) < 6:
        continue
    pct_str = parts[4].rstrip("%")
    if not pct_str.isdigit():
        continue
    pct = int(pct_str)
    if pct > worst_disk:
        worst_disk = pct
        worst_mount = parts[5]

if worst_disk >= disk_pct and now - last_disk >= cooldown_sec:
    emit("disk", worst_disk, disk_pct, mount=worst_mount)
    last_disk = now

# ── Persist updated state ────────────────────────────────────────────────────

write_json(STATE_FILE, {"last_cpu": last_cpu, "last_ram": last_ram, "last_disk": last_disk, "sends": sends})
PYEOF
