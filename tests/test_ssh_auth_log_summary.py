import gzip
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import ssh_auth_log_summary as sals

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "auth.log")


def fail(pid, ip, sec, user="root", invalid=False):
    who = f"invalid user {user}" if invalid else user
    return f"Dec 14 09:{sec // 60:02d}:{sec % 60:02d} h sshd[{pid}]: Failed password for {who} from {ip} port 4000 ssh2"


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = sals.main(argv)
    return code, buf.getvalue()


class ParseTests(unittest.TestCase):
    def test_syslog_journal_and_iso_formats(self):
        e = sals.parse_line("Dec  4 07:01:02 host sshd[77]: Accepted publickey for alice from 192.0.2.1 port 22 ssh2", 2026)
        self.assertEqual((e["kind"], e["user"], e["ip"], e["method"]), ("accepted", "alice", "192.0.2.1", "publickey"))
        self.assertEqual(e["ts"].year, 2026)
        e = sals.parse_line("2025-03-01T10:00:00.123456+00:00 db sshd-session[9]: Invalid user bob from 2001:db8::5 port 1", 2026)
        self.assertEqual((e["kind"], e["user"], e["ip"], e["ts"].year), ("invalid_user", "bob", "2001:db8::5", 2025))
        e = sals.parse_line("Dec 4 07:01:02 h sshd[1]: Disconnecting authenticating user root 198.51.100.7 port 5: "
                            "Too many authentication failures [preauth]", 2026)
        self.assertEqual((e["kind"], e["user"], e["ip"]), ("too_many", "root", "198.51.100.7"))
        self.assertIsNone(sals.parse_line("Dec 4 07:01:02 h CRON[1]: session opened", 2026))

    def test_pam_and_failed_lines_are_one_attempt(self):
        lines = [
            "Dec 14 09:00:00 h sshd[5]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.9  user=root",
            fail(5, "192.0.2.9", 2),
            "Dec 14 09:00:05 h sshd[6]: Invalid user zed from 192.0.2.9 port 9",  # probe with no password try
        ]
        rep = sals.analyse(lines, 2026)
        self.assertEqual(rep["failed_attempts"], 2)
        self.assertEqual(rep["invalid_users"], ["zed"])

    def test_year_rolls_over_new_year(self):
        lines = ["Dec 31 23:59:00 h sshd[1]: Invalid user a from 192.0.2.1 port 1",
                 "Jan  1 00:01:00 h sshd[2]: Invalid user b from 192.0.2.1 port 1"]
        rep = sals.analyse(lines, 2025)
        self.assertEqual(rep["last_seen"], "2026-01-01 00:01:00")


class FindingTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        lines = [fail(100 + i, "203.0.113.50", i) for i in range(10)] + [fail(200, "203.0.113.51", 30)]
        self.assertEqual([b["ip"] for b in sals.analyse(lines, 2026)["brute_force"]], ["203.0.113.50"])
        self.assertEqual(sals.analyse(lines, 2026, threshold=11)["brute_force"], [])

    def test_fail_then_success_and_root_login(self):
        lines = [fail(1, "198.51.100.3", 0, "deploy"),
                 "Dec 14 09:05:00 h sshd[2]: Accepted password for deploy from 198.51.100.3 port 1 ssh2",
                 "Dec 14 09:06:00 h sshd[3]: Accepted publickey for root from 192.0.2.8 port 1 ssh2",
                 # success first, failure later: not a fail-then-success
                 "Dec 14 09:07:00 h sshd[4]: Accepted publickey for amy from 192.0.2.20 port 1 ssh2",
                 fail(5, "192.0.2.20", 500, "amy")]
        rep = sals.analyse(lines, 2026)
        self.assertEqual([(f["ip"], f["user"], f["failed_before"]) for f in rep["fail_then_success"]],
                         [("198.51.100.3", "deploy", 1)])
        self.assertEqual([r["ip"] for r in rep["root_logins"]], ["192.0.2.8"])

    def test_example_log(self):
        with open(EX) as fh:
            rep = sals.analyse(fh, 2026)
        self.assertEqual(rep["by_ip"][0], ("203.0.113.77", 16))
        self.assertEqual([b["ip"] for b in rep["brute_force"]], ["203.0.113.77"])
        self.assertEqual([f["ip"] for f in rep["fail_then_success"]], ["198.51.100.23"])
        self.assertEqual(len(rep["accepted"]), 4)

    def test_exit_codes_and_gzip(self):
        self.assertEqual(run([EX, "--year", "2026"])[0], 1)
        with tempfile.TemporaryDirectory() as d:
            gz = os.path.join(d, "auth.log.1.gz")
            with gzip.open(gz, "wt") as fh:
                fh.write("Dec 14 09:00:00 h sshd[1]: Accepted publickey for amy from 192.0.2.20 port 1 ssh2\n")
            code, out = run([gz, "--year", "2026"])
            self.assertEqual(code, 0)
            self.assertIn("Successful logins (1)", out)
            self.assertEqual(run([os.path.join(d, "missing.log")])[0], 2)


if __name__ == "__main__":
    unittest.main()
