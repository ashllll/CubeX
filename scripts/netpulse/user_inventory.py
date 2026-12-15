"""Collect failed units without giving the gateway monitor other users' credentials."""
import json
import pwd
import re
import subprocess
import time
from pathlib import Path

SNAPSHOT = Path("/run/rp5-netdoctor-users/failed.json")
FAILED_ARGS = ("list-units", "--failed", "--type=service", "--no-pager", "--full", "--output=json")
SERVICE = re.compile(r"[-a-zA-Z0-9:_.@\\]{1,247}\.service")
UNIT_FAILURE = "d9b373ed55a64feb8242e02dbe79a49c"
JOB_FAILURE = "be02cf6855d2428ba40df7e9d022f03d"
EVENT_LIMIT = 512


def parse_failed(raw):
    try:
        units = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(units, list):
        return None
    names = []
    for unit in units:
        if not isinstance(unit, dict) or unit.get("active") != "failed":
            return None
        name = unit.get("unit")
        if not isinstance(name, str) or not SERVICE.fullmatch(name):
            return None
        names.append(name)
    return sorted(names)


def active_uids():
    raw = subprocess.check_output(
        ["/usr/bin/systemctl", "--system", "list-units", "user@*.service", "--state=active",
         "--type=service", "--no-pager", "--full", "--output=json"], timeout=4)
    units = json.loads(raw)
    if not isinstance(units, list):
        raise ValueError("invalid user manager list")
    uids = set()
    for unit in units:
        match = re.fullmatch(r"user@([0-9]+)\.service", unit["unit"])
        if not match or unit["active"] != "active" or int(match[1]) >= 2**32 - 1:
            raise ValueError("invalid user manager")
        uids.add(match[1])
    return uids


def collect():
    users = {}
    for uid in sorted(active_uids()):
        try:
            user = pwd.getpwuid(int(uid))
            raw = subprocess.check_output(
                ["/usr/bin/systemctl", "--user", *FAILED_ARGS],
                user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                env={"XDG_RUNTIME_DIR": "/run/user/" + uid, "LC_ALL": "C.UTF-8"},
                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            users[uid] = parse_failed(raw)
        except (KeyError, OSError, subprocess.SubprocessError):
            users[uid] = None
    # A manager can exit between discovery and its query.
    if None in users.values():
        for uid in users.keys() - active_uids():
            del users[uid]
    return users


def service_events():
    # Only manager-generated fields are needed. Never copy log messages or command lines.
    try:
        raw = subprocess.check_output([
            "/usr/bin/journalctl", "--quiet", "--no-pager", "--output=json", "-n", str(EVENT_LIMIT),
            "--output-fields=_PID,_UID,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,UNIT,USER_UNIT,UNIT_RESULT,JOB_RESULT",
            "_EXE=/usr/lib/systemd/systemd", "MESSAGE_ID=" + UNIT_FAILURE, "MESSAGE_ID=" + JOB_FAILURE,
        ], timeout=4)
        events = []
        for line in raw.splitlines():
            row = json.loads(line)
            if not isinstance(row, dict):
                return None
            uid = row.get("_UID", "")
            if row.get("_PID") == "1" and uid == "0":
                name = row.get("UNIT", "")
                owner = None
            elif (isinstance(uid, str) and uid.isdecimal() and row.get("_SYSTEMD_UNIT") == f"user@{uid}.service"
                  and row.get("_SYSTEMD_USER_UNIT") == "init.scope"):
                name = row.get("USER_UNIT", "")
                owner = uid
            else:
                continue
            result = row.get("UNIT_RESULT") or row.get("JOB_RESULT")
            if not isinstance(name, str) or not SERVICE.fullmatch(name):
                continue
            if not isinstance(result, str) or not re.fullmatch(r"[a-z0-9-]{1,48}", result):
                continue
            events.append([row["__CURSOR"], int(row["__REALTIME_TIMESTAMP"]) // 1000, owner, name, result])
        return events
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        return None


def read_snapshot():
    try:
        data = json.loads(SNAPSHOT.read_bytes())
        if not 0 <= time.monotonic() - data["checked"] < 30:
            return {}
        return data
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}


def read_users():
    users = read_snapshot().get("users")
    if not isinstance(users, dict):
        return None
    for uid, names in users.items():
        if not uid.isdecimal() or (names is not None and
                (not isinstance(names, list) or not all(isinstance(n, str) for n in names))):
            return None
    return users


if __name__ == "__main__":
    SNAPSHOT.unlink(missing_ok=True)
    users = collect()
    tmp = SNAPSHOT.with_suffix(".tmp")
    events = service_events()
    tmp.write_text(json.dumps({"checked": time.monotonic(), "users": users, "events": events}))
    tmp.replace(SNAPSHOT)
