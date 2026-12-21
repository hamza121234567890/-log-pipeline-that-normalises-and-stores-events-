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
