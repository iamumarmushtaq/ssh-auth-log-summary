# ssh-auth-log-summary

[![CI](https://github.com/iamumarmushtaq/ssh-auth-log-summary/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/ssh-auth-log-summary/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/ssh-auth-log-summary/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/ssh-auth-log-summary) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Summarise OpenSSH auth logs and flag brute force, fail-then-success logins and root logins.**

Reads OpenSSH logs from Debian/Ubuntu (`/var/log/auth.log`), RHEL (`/var/log/secure`) or `journalctl -u ssh`, plain, `.gz` or piped in. It counts failed passwords, invalid users, PAM failures, too-many-failures disconnects and successful logins, then breaks failed attempts down by source IP, target user and hour. The finding that matters most is an IP that failed and then got in, because that can mean a guessed password.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 ssh_auth_log_summary.py examples/auth.log --year 2026
```

More ways to use it:

```bash
python3 ssh_auth_log_summary.py /var/log/auth.log              # Debian / Ubuntu
python3 ssh_auth_log_summary.py /var/log/secure secure-*.gz     # RHEL / Fedora, rotated logs too
journalctl -u ssh --since today | python3 ssh_auth_log_summary.py -
python3 ssh_auth_log_summary.py auth.log --threshold 20 --json  # machine-readable report
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/ssh-auth-log-summary` and run `ssh-auth-log-summary`.

## Sample output

```console
$ python3 ssh_auth_log_summary.py examples/auth.log --year 2026
examples/auth.log: 87 sshd lines (3 other lines skipped)
Time range: 2026-12-14 08:57:12 to 2026-12-14 12:02:51

Events
  failed password/key         24
  invalid user                11
  pam auth failure            22
  too many auth failures       2
  preauth disconnect          12
  accepted login               4
  = failed attempts           24  (one per try, PAM duplicates merged)

Failed attempts per hour  ▁█▃
  2026-12-14 08:00  ████                              2
  2026-12-14 09:00  ██████████████████████████████   16
  2026-12-14 10:00  ███████████                       6

Top source IPs (failed attempts)
     16  203.0.113.77
      6  198.51.100.23
      2  203.0.113.5

Top targeted users
      6  root
      6  deploy
      2  admin
      2  support
      1  oracle

Invalid usernames tried (10): admin, ftpuser, git, oracle, pi, postgres, support, test, ubuntu, user

Successful logins (4)
  2026-12-14 08:57:12  alice      from 192.0.2.10       publickey
  2026-12-14 10:12:40  deploy     from 198.51.100.23    password
  2026-12-14 11:05:19  root       from 192.0.2.44       password
  2026-12-14 12:02:51  alice      from 192.0.2.10       publickey

Findings
  !! fail-then-success  198.51.100.23: 6 failed attempts, then Accepted password for deploy at 2026-12-14 10:12:40. Check this login.
  !  brute-force        203.0.113.77: 16 failed attempts (threshold 10)
  !  root-login         root logged in from 192.0.2.44 with password at 2026-12-14 11:05:19; consider PermitRootLogin no
```

## What it flags

- `fail-then-success`: an IP with failed attempts that later logged in. Check that login first
- `brute-force`: an IP with `--threshold` or more failed attempts (default 10)
- `root-login`: any successful login as `root`
- A failed attempt is one try: the PAM failure and the sshd `Failed password` line for the same connection are counted once
- Syslog lines carry no year, so pass `--year` (default: this year); a Dec to Jan rollover inside the log is handled

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No brute force and no fail-then-success login |
| `1` | A brute-force IP or a fail-then-success login was found |
| `2` | A log file could not be read, or a bad option |

## Scope

Reads log files you already have. It sends nothing over the network. The sample log uses reserved documentation IP ranges (RFC 5737).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
