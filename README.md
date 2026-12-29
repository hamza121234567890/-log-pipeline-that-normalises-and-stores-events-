# Log Pipeline (Task 2)

Reads auth, web and firewall logs, normalises them and stores them in SQLite.
**All log data is generated sample data.**

## Run
    python3 make_logs.py
    python3 pipeline.py

## Event format
| Field | Meaning |
|---|---|
| time | ISO time (year 2026 is assumed for syslog lines) |
| source_ip | where the event came from |
| user | username, empty if none |
| action | login, HTTP request, or protocol and port |
| status | success/failed, HTTP code, or allow/block |
| source_file | log the line came from |

## One parsed event from each log type
```
('2026-12-21T09:00:00', '192.0.2.10', 'ali', 'login', 'failed', 'logs/auth.log')
('2026-12-21T09:00:00', '203.0.113.50', None, 'TCP port 443', 'block', 'logs/firewall.log')
('2026-12-21T09:00:00', '192.0.2.11', None, 'GET /admin', '200', 'logs/web.log')
```

## Result
Events loaded: 90  
Lines skipped: 9

## Detection rules (Task 3)
Run after pipeline.py: `python3 rules.py`. First run `python3 add_test_data.py`
to add the fake test lines. All data is fake.

| Rule | Severity | Triggers when | Found |
|---|---|---|---|
| failed_login_burst | MEDIUM | 5+ failed logins, one IP, 2 min | 203.0.113.99, 192.0.2.88 |
| success_after_failures | HIGH | success after 5+ failures in 5 min | 203.0.113.99, 192.0.2.88 |
| web_404_burst | LOW | 10+ 404s, one IP, 1 min | 203.0.113.99 |
| firewall_deny_burst | MEDIUM | 10+ blocks, one IP, 1 min | 203.0.113.99 |

## False positives and edge cases
- False positive: 192.0.2.88 is a forgetful user (ali) who mistyped 5 times,
  then logged in. Two rules flagged him. I kept the limit at 5 and would
  confirm with the user before blocking.
- Edge case: sara mistyped 3 times, then logged in. No alert, as intended.

## Findings and evidence
```

[MEDIUM] failed_login_burst from 192.0.2.88 (5 lines)
    Dec 22 10:00:00 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:06 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:12 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:18 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:24 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2

[MEDIUM] failed_login_burst from 203.0.113.99 (6 lines)
    Dec 22 10:00:00 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:05 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:10 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:15 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:20 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:25 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2

[HIGH] success_after_failures from 192.0.2.88 (6 lines)
    Dec 22 10:00:00 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:06 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:12 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:18 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:24 hub sshd[2000]: Failed password for ali from 192.0.2.88 port 40000 ssh2
    Dec 22 10:00:45 hub sshd[2000]: Accepted password for ali from 192.0.2.88 port 40000 ssh2

[HIGH] success_after_failures from 203.0.113.99 (7 lines)
    Dec 22 10:00:00 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:05 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:10 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:15 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:20 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:25 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
    Dec 22 10:00:40 hub sshd[2000]: Accepted password for admin from 203.0.113.99 port 40000 ssh2

[LOW] web_404_burst from 203.0.113.99 (12 lines)
    203.0.113.99 - - [22/Dec/2026:10:01:00 +0500] "GET /hidden0 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:01 +0500] "GET /hidden1 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:02 +0500] "GET /hidden2 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:03 +0500] "GET /hidden3 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:04 +0500] "GET /hidden4 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:05 +0500] "GET /hidden5 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:06 +0500] "GET /hidden6 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:07 +0500] "GET /hidden7 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:08 +0500] "GET /hidden8 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:09 +0500] "GET /hidden9 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:10 +0500] "GET /hidden10 HTTP/1.1" 404 512
    203.0.113.99 - - [22/Dec/2026:10:01:11 +0500] "GET /hidden11 HTTP/1.1" 404 512

[MEDIUM] firewall_deny_burst from 203.0.113.99 (12 lines)
    Dec 22 10:02:00 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=20
    Dec 22 10:02:01 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=21
    Dec 22 10:02:02 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=22
    Dec 22 10:02:03 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=23
    Dec 22 10:02:04 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=24
    Dec 22 10:02:05 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=25
    Dec 22 10:02:06 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=26
    Dec 22 10:02:07 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=27
    Dec 22 10:02:08 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=28
    Dec 22 10:02:09 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=29
    Dec 22 10:02:10 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=30
    Dec 22 10:02:11 gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 PROTO=TCP SPT=50000 DPT=31

Total findings: 6
```

## Triage

Each finding has a status (new, investigating, closed), a note and an updated time. Every change is saved in the triage_history table. All data is generated sample data.

```
$ python3 triage.py list
id=1  rule=failed_login_burst  severity=MEDIUM  source_ip=192.0.2.88  status=new  updated_at=None
id=2  rule=failed_login_burst  severity=MEDIUM  source_ip=203.0.113.99  status=new  updated_at=None
id=3  rule=success_after_failures  severity=HIGH  source_ip=192.0.2.88  status=new  updated_at=None
id=4  rule=success_after_failures  severity=HIGH  source_ip=203.0.113.99  status=new  updated_at=None
id=5  rule=web_404_burst  severity=LOW  source_ip=203.0.113.99  status=new  updated_at=None
id=6  rule=firewall_deny_burst  severity=MEDIUM  source_ip=203.0.113.99  status=new  updated_at=None

$ python3 triage.py update 4 --status investigating --note "Checking login after repeated failures"
Finding 4 updated: new -> investigating

$ python3 triage.py update 4 --status closed --note "Confirmed as simulated attack in sample data"
Finding 4 updated: investigating -> closed

$ python3 triage.py update 4 --status done
Error: invalid status 'done'. Use one of: new, investigating, closed

$ python3 triage.py show 4
id: 4
rule: success_after_failures
severity: HIGH
source_ip: 203.0.113.99
evidence: Dec 22 10:00:00 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:05 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:10 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:15 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:20 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:25 hub sshd[2000]: Failed password for admin from 203.0.113.99 port 40000 ssh2
Dec 22 10:00:40 hub sshd[2000]: Accepted password for admin from 203.0.113.99 port 40000 ssh2
status: closed
note: Confirmed as simulated attack in sample data
updated_at: 2026-12-29 08:32:41

History:
  2026-12-29 08:32:41  new -> investigating  Checking login after repeated failures
  2026-12-29 08:32:41  investigating -> closed  Confirmed as simulated attack in sample data

```
