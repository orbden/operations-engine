#!/usr/bin/env bash
# wcp-agent: resource-alert
# wcp-agent-version: 1.4.0
# wcp-agent-description: CPU/RAM/Disk threshold monitor - writes alerts to /root/.wcp/resource-alerts.jsonl

set -euo pipefail

WCP_DIR="${WCP_DIR:-/root/.wcp}"
export WCP_DIR
trap 'ec=$?; mkdir -p "$WCP_DIR/agents"; echo "{\"ts\":$(date +%s),\"exit_code\":$ec}" > "$WCP_DIR/agents/resource-alert.heartbeat"' EXIT

PROC_STAT="${PROC_STAT:-/proc/stat}"
PROC_MEMINFO="${PROC_MEMINFO:-/proc/meminfo}"
export PROC_STAT PROC_MEMINFO

python3 - << 'PYEOF'
import datetime, json, os, re, subprocess, sys, time

WCP_DIR      = os.environ.get("WCP_DIR", "/root/.wcp")
PROC_STAT    = os.environ["PROC_STAT"]
PROC_MEMINFO = os.environ["PROC_MEMINFO"]
CONF_FILE    = os.path.join(WCP_DIR, "resource-alert.conf")
LOG_FILE     = os.path.join(WCP_DIR, "resource-alerts.jsonl")
STATE_FILE   = os.path.join(WCP_DIR, "resource-alert.state")
NOTIFY_FILE  = os.path.join(WCP_DIR, "notify.conf")
# Written by `ops-engine agent configure` (0600, KEY=VALUE): WEBHOOK_URL and the CHANNEL_<n>_URL
# addresses are secrets. Channels come from this file once it holds CHANNELS_SET=1 (the panel
# writes it with the channels); until then, the shared notify.conf.
AGENT_CONF   = os.path.join(WCP_DIR, "agents", "resource-alert.conf")
MAX_SENDS_PER_HOUR = 6
SERVER_SENT_METRICS = ("disk", "ram", "backup_missed")
HEARTBEAT_FILE = os.path.join(WCP_DIR, "agents", "backup-agent.heartbeat")
BACKUP_CONF = os.path.join(WCP_DIR, "backup.conf")
BACKUP_SCRIPT = "agents/backup-agent.sh"
BACKUP_COOLDOWN_SEC = 86400
MAX_LINES    = 10000

sys.path.insert(0, os.path.join(WCP_DIR, "agents"))
from wcp_agent_lib import make_logger, notify as _notify, notify_channels as _notify_channels, read_agent_conf, channels_from_conf, read_json, run, write_json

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
last_backup_missed = int(state.get("last_backup_missed", 0))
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
            event_type = "backup:missed" if metric == "backup_missed" else "resource:" + metric
            result = send_webhook(url, {"event": "resource_alert", "event_type": event_type,
                                        "source": "server", **entry})
            sends.append(now)
        entry["delivery"] = {"webhook": result}
    log_entry(entry)
    if metric == "backup_missed":
        return  # server-only event: the shared notify.conf channels are not told

    summary = f"Resource alert: {metric} at {value}% (threshold {threshold}%)"
    if mount is not None:
        summary += f" on {mount}"
    args = dict(is_failure=True, is_success=False, summary_text=summary,
                event_payload={"event": "resource_alert", **entry}, username="WCP Resource Alert")
    file_conf = read_agent_conf(AGENT_CONF)
    # The file also holds WEBHOOK_URL (older servers), so only CHANNELS_SET moves the channels here.
    # An unreadable or group/world-readable file gives {} = no channels, never notify.conf.
    if file_conf is None or (file_conf and "CHANNELS_SET" not in file_conf):
        _notify(NOTIFY_FILE, **args)
    else:
        _notify_channels(channels_from_conf(file_conf), **args)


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

# ── Missed backup - the backup-agent heartbeat is older than its crontab line allows ──

CRON_ALIASES = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
                "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *"}


def cron_field(spec, lo, hi):
    """The numbers a cron field names, or None when it is not plain numbers, `*`, ranges, lists and steps."""
    out = set()
    for part in spec.split(","):
        m = re.fullmatch(r"(\*|(\d+)(?:-(\d+))?)(?:/(\d+))?", part)
        if not m or m.group(4) == "0":
            return None
        step = int(m.group(4) or 1)
        if m.group(1) == "*":
            a, b = lo, hi
        else:
            a = int(m.group(2))
            b = int(m.group(3)) if m.group(3) else (hi if m.group(4) else a)
        if a < lo or b > hi or a > b:
            return None
        out.update(range(a, b + 1, step))
    return out


def cron_max_gap(schedule):
    """The longest wait in seconds between two runs of a 5-field cron schedule over the next 400 days,
    or None when it cannot be known (unparseable, names, fewer than two runs in that window)."""
    schedule = CRON_ALIASES.get(schedule.strip(), schedule)
    f = schedule.split()
    if len(f) != 5:
        return None
    mins, hours = cron_field(f[0], 0, 59), cron_field(f[1], 0, 23)
    doms, months, dows = cron_field(f[2], 1, 31), cron_field(f[3], 1, 12), cron_field(f[4], 0, 7)
    if None in (mins, hours, doms, months, dows) or not (mins and hours and doms and months and dows):
        return None
    dows = {d % 7 for d in dows}
    day_part = sorted(h * 60 + m for h in hours for m in mins)
    dom_any, dow_any = f[2].startswith("*"), f[4].startswith("*")
    day = datetime.date(2001, 1, 1)
    prev = last = None
    gap = 0
    for i in range(400):
        d = day + datetime.timedelta(days=i)
        by_dom, by_dow = d.day in doms, (d.weekday() + 1) % 7 in dows
        hit = (by_dom and by_dow) if dom_any or dow_any else (by_dom or by_dow)
        if d.month not in months or not hit:
            continue
        for t in day_part:
            at = i * 1440 + t
            if prev is not None:
                gap = max(gap, at - prev)
            prev = at
            last = at
    return gap * 60 if last is not None and gap > 0 else None


def backup_allowed_seconds():
    """How long the backup agent may stay silent: the loosest of its crontab lines plus a grace period.
    None when there is no line or one cannot be read (unknown, never a guess)."""
    r = run("crontab -l", timeout=30)
    if r.returncode != 0:
        return None
    gaps = []
    for line in r.stdout.splitlines():
        if line.lstrip().startswith("#") or BACKUP_SCRIPT not in line:
            continue
        words = line.split()
        n = 1 if words and words[0].startswith("@") else 5
        gap = cron_max_gap(" ".join(words[:n]))
        if gap is None:
            return None
        gaps.append(gap)
    return max(gaps) + max(max(gaps) // 2, 3600) if gaps else None


def backup_last_run():
    """When the backup agent last ran: its heartbeat, else when backup.conf was deployed. None = unknown."""
    try:
        with open(HEARTBEAT_FILE) as f:
            ts = json.load(f).get("ts")
        return ts if isinstance(ts, int) and 0 < ts <= now + 86400 else None
    except FileNotFoundError:
        try:
            return int(os.stat(BACKUP_CONF).st_mtime)
        except OSError:
            return None
    except (OSError, ValueError, AttributeError):
        return None


if webhook_url() and now - last_backup_missed >= max(cooldown_sec, BACKUP_COOLDOWN_SEC):
    allowed, last_run = backup_allowed_seconds(), backup_last_run()
    if allowed is not None and last_run is not None and now - last_run > allowed:
        emit("backup_missed", (now - last_run) // 3600, allowed // 3600)
        last_backup_missed = now

# ── Persist updated state ────────────────────────────────────────────────────

write_json(STATE_FILE, {"last_cpu": last_cpu, "last_ram": last_ram, "last_disk": last_disk,
                       "last_backup_missed": last_backup_missed, "sends": sends})
PYEOF
