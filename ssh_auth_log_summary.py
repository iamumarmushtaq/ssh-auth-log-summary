"""ssh-auth-log-summary: summarise OpenSSH auth logs and flag brute force, fail-then-success and root logins."""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

__version__ = "0.1.0"

# "Dec 14 09:00:01 host sshd[123]: msg" (syslog / journalctl default)
SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<prog>sshd(?:-session)?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
# "2026-12-14T09:00:01.123+00:00 host sshd[123]: msg" (rsyslog high precision, journalctl -o short-iso)
ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})? (?P<host>\S+) "
    r"(?P<prog>sshd(?:-session)?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
IP = r"(?P<ip>[0-9A-Fa-f:.]+)"

PATTERNS = [
    ("accepted", re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} port \d+")),
    ("failed", re.compile(rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from {IP} port \d+")),
    ("invalid_user", re.compile(rf"^Invalid user (?P<user>.*?) from {IP}(?: port \d+)?")),
    ("too_many", re.compile(
        rf"^(?:error: )?(?:maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*?) from {IP}"
        rf"|Disconnecting (?:invalid|authenticating) user (?P<user2>.*?) (?P<ip2>[0-9A-Fa-f:.]+) port \d+: "
        r"Too many authentication failures)")),
    ("pam_failure", re.compile(r"^pam_unix\(sshd:auth\): authentication failure;.*?rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")),
    ("preauth_disconnect", re.compile(
        rf"^(?:Disconnected from|Connection closed by|Received disconnect from)"
        rf"(?: (?:invalid|authenticating) user (?P<user>\S+))? {IP} port \d+.*\[preauth\]")),
]
EVENT_LABELS = {
    "failed": "failed password/key",
    "invalid_user": "invalid user",
    "pam_failure": "pam auth failure",
    "too_many": "too many auth failures",
    "preauth_disconnect": "preauth disconnect",
    "accepted": "accepted login",
}
BARS = " ▁▂▃▄▅▆▇█"


def parse_line(line: str, year: int) -> dict | None:
    """Parse one sshd log line into {ts, host, pid, kind, ip, user, ...}. None if it is not an sshd event we know."""
    line = line.rstrip("\n")
    m = SYSLOG.match(line)
    if m:
        mon = MONTHS.get(m["mon"])
        if mon is None:
            return None
        try:
            ts = datetime.strptime(f"{year}-{mon:02d}-{int(m['day']):02d} {m['time']}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
        has_year = False
    else:
        m = ISO.match(line)
        if not m:
            return None
        ts = datetime.strptime(m["iso"], "%Y-%m-%dT%H:%M:%S")
        has_year = True
    msg = m["msg"]
    for kind, rx in PATTERNS:
        e = rx.match(msg)
        if e:
            g = e.groupdict()
            user = g.get("user") or g.get("user2")
            return {"ts": ts, "has_year": has_year, "host": m["host"], "pid": m["pid"], "kind": kind,
                    "ip": g.get("ip") or g.get("ip2"), "user": user, "method": g.get("method"),
                    "invalid": kind == "invalid_user" or bool(g.get("invalid"))}
    return {"ts": ts, "has_year": has_year, "host": m["host"], "pid": m["pid"], "kind": "other",
            "ip": None, "user": None, "method": None, "invalid": False}


def _fix_years(events: list[dict]) -> None:
    """Syslog lines carry no year: when the month goes from Dec back to Jan, roll the year forward."""
    shift = 0
    last_month = None
    for e in events:
        if e["has_year"]:
            continue
        if last_month is not None and e["ts"].month < last_month and last_month - e["ts"].month >= 6:
            shift += 1
        last_month = e["ts"].month
        if shift:
            e["ts"] = e["ts"].replace(year=e["ts"].year + shift)


def failed_attempts(events: list[dict]) -> list[dict]:
    """One record per failed authentication attempt.

    A connection (host + sshd pid + IP) counts its `Failed ...` lines. A connection that only logged
    `Invalid user`, a PAM failure or a too-many-failures line counts as one attempt, so the same try is
    never counted twice through its PAM and sshd lines.
    """
    conns: dict[tuple, dict] = {}
    attempts: list[dict] = []
    for i, e in enumerate(events):
        if e["kind"] not in ("failed", "invalid_user", "pam_failure", "too_many"):
            continue
        key = (e["host"], e["pid"], e["ip"]) if e["pid"] else ("line", i)
        c = conns.setdefault(key, {"failed": 0, "first": e})
        if e["kind"] == "failed":
            c["failed"] += 1
            attempts.append(e)
        elif e["user"] and not c["first"]["user"]:
            c["first"] = {**c["first"], "user": e["user"]}
        if e["invalid"]:
            c["first"] = {**c["first"], "invalid": True}
    for c in conns.values():
        if c["failed"] == 0:
            attempts.append(c["first"])
    attempts.sort(key=lambda e: e["ts"])
    return attempts


def sparkline(values: list[int]) -> str:
    if not values:
        return ""
    top = max(values) or 1
    return "".join(BARS[0 if v == 0 else max(1, round(v / top * 8))] for v in values)


def analyse(lines, year: int, threshold: int = 10, top: int = 5) -> dict:
    events: list[dict] = []
    skipped = 0
    for line in lines:
        if not line.strip() or line.startswith("-- "):
            continue
        e = parse_line(line, year)
        if e is None:
            skipped += 1
        else:
            events.append(e)
    _fix_years(events)
    known = [e for e in events if e["kind"] != "other"]
    attempts = failed_attempts(known)
    accepted = [e for e in known if e["kind"] == "accepted"]

    hours = Counter(e["ts"].strftime("%Y-%m-%d %H:00") for e in attempts)
    hour_rows: list[tuple[str, int]] = []
    if attempts:
        h = attempts[0]["ts"].replace(minute=0, second=0)
        end = attempts[-1]["ts"]
        while h <= end and len(hour_rows) < 24 * 31:
            k = h.strftime("%Y-%m-%d %H:00")
            hour_rows.append((k, hours.get(k, 0)))
            h += timedelta(hours=1)

    per_ip = Counter(e["ip"] for e in attempts)
    first_fail: dict[str, datetime] = {}
    for e in attempts:
        first_fail.setdefault(e["ip"], e["ts"])

    brute = [{"ip": ip, "failed_attempts": n} for ip, n in per_ip.most_common() if n >= threshold]
    fail_then_success = []
    seen: set[tuple[str, str]] = set()
    for a in accepted:
        ip = a["ip"]
        if ip in first_fail and first_fail[ip] < a["ts"] and (ip, a["user"]) not in seen:
            seen.add((ip, a["user"]))
            before = sum(1 for e in attempts if e["ip"] == ip and e["ts"] < a["ts"])
            fail_then_success.append({"ip": ip, "user": a["user"], "method": a["method"],
                                      "failed_before": before, "accepted_at": a["ts"].isoformat(sep=" ")})
    root_logins = [{"ip": a["ip"], "method": a["method"], "at": a["ts"].isoformat(sep=" ")}
                   for a in accepted if a["user"] == "root"]

    return {
        "sshd_lines": len(events),
        "skipped_lines": skipped,
        "first_seen": events[0]["ts"].isoformat(sep=" ") if events else None,
        "last_seen": max(e["ts"] for e in events).isoformat(sep=" ") if events else None,
        "events": {k: sum(1 for e in known if e["kind"] == k) for k in EVENT_LABELS},
        "failed_attempts": len(attempts),
        "by_ip": per_ip.most_common(top),
        "by_user": Counter(e["user"] or "?" for e in attempts).most_common(top),
        "by_hour": hour_rows,
        "invalid_users": sorted({e["user"] for e in known if e["invalid"] and e["user"]}),
        "accepted": [{"at": a["ts"].isoformat(sep=" "), "user": a["user"], "ip": a["ip"], "method": a["method"]}
                     for a in accepted],
        "brute_force": brute,
        "fail_then_success": fail_then_success,
        "root_logins": root_logins,
        "threshold": threshold,
    }


def render(rep: dict, source: str) -> str:
    out = [f"{source}: {rep['sshd_lines']} sshd lines ({rep['skipped_lines']} other lines skipped)"]
    if rep["first_seen"]:
        out.append(f"Time range: {rep['first_seen']} to {rep['last_seen']}")
    out.append("\nEvents")
    for k, label in EVENT_LABELS.items():
        out.append(f"  {label:<24}{rep['events'][k]:>6}")
    out.append(f"  {'= failed attempts':<24}{rep['failed_attempts']:>6}  (one per try, PAM duplicates merged)")

    if rep["by_hour"]:
        counts = [n for _, n in rep["by_hour"]]
        top = max(counts) or 1
        out.append(f"\nFailed attempts per hour  {sparkline(counts)}")
        rows = rep["by_hour"] if len(rep["by_hour"]) <= 48 else [r for r in rep["by_hour"] if r[1]]
        for hour, n in rows:
            bar = "█" * round(n / top * 30) if n else ""
            out.append(f"  {hour}  {bar:<30} {n:>4}")

    out.append("\nTop source IPs (failed attempts)")
    out += [f"  {n:>5}  {ip}" for ip, n in rep["by_ip"]] or ["  none"]
    out.append("\nTop targeted users")
    out += [f"  {n:>5}  {u}" for u, n in rep["by_user"]] or ["  none"]
    inv = rep["invalid_users"]
    out.append(f"\nInvalid usernames tried ({len(inv)}): " + (", ".join(inv) if inv else "none"))

    out.append(f"\nSuccessful logins ({len(rep['accepted'])})")
    out += [f"  {a['at']}  {a['user']:<10} from {a['ip']:<16} {a['method']}" for a in rep["accepted"]] or ["  none"]

    out.append("\nFindings")
    found = False
    for f in rep["fail_then_success"]:
        found = True
        out.append(f"  !! fail-then-success  {f['ip']}: {f['failed_before']} failed attempts, then "
                   f"Accepted {f['method']} for {f['user']} at {f['accepted_at']}. Check this login.")
    for b in rep["brute_force"]:
        found = True
        out.append(f"  !  brute-force        {b['ip']}: {b['failed_attempts']} failed attempts "
                   f"(threshold {rep['threshold']})")
    for r in rep["root_logins"]:
        found = True
        out.append(f"  !  root-login         root logged in from {r['ip']} with {r['method']} at {r['at']}; "
                   "consider PermitRootLogin no")
    if not found:
        out.append("  none")
    return "\n".join(out)


def _open(path: str):
    if path == "-":
        return sys.stdin
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ssh-auth-log-summary", description=__doc__)
    p.add_argument("logs", nargs="+", help="auth.log, secure or journalctl output (.gz ok), or - for stdin")
    p.add_argument("--year", type=int, default=None,
                   help="year for syslog lines, which carry none (default: this year)")
    p.add_argument("--threshold", type=int, default=10,
                   help="failed attempts from one IP that count as brute force (default 10)")
    p.add_argument("--top", type=int, default=5, help="rows in the IP and user tables (default 5)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if a.threshold < 1 or a.top < 1:
        print("ssh-auth-log-summary: --threshold and --top must be at least 1", file=sys.stderr)
        return 2
    year = a.year or datetime.now().year

    lines: list[str] = []
    try:
        for path in a.logs:
            with _open(path) as fh:
                lines.extend(fh)
    except (OSError, EOFError) as exc:
        print(f"ssh-auth-log-summary: {exc}", file=sys.stderr)
        return 2
    rep = analyse(lines, year, a.threshold, a.top)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(render(rep, "stdin" if a.logs == ["-"] else ", ".join(a.logs)))
    return 1 if rep["brute_force"] or rep["fail_then_success"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
