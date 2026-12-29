"""Runs detection rules over events.db and saves the findings."""
import sqlite3
from datetime import datetime, timedelta

def fetch(db, where):
    rows = db.execute("SELECT time, source_ip, status, raw FROM events "
                      f"WHERE {where} ORDER BY source_ip, time").fetchall()
    by_ip = {}
    for time, ip, status, raw in rows:
        by_ip.setdefault(ip, []).append((datetime.fromisoformat(time), status, raw))
    return by_ip

def burst(db, where, limit, minutes):
    """IPs with at least `limit` matching events inside `minutes` minutes."""
    window = timedelta(minutes=minutes)
    for ip, events in fetch(db, where).items():
        i = 0
        while i < len(events):
            group = [e for e in events[i:] if e[0] - events[i][0] <= window]
            if len(group) >= limit:
                yield ip, [e[2] for e in group]
                i += len(group)  # one finding per burst
            else:
                i += 1

def success_after_failures(db, limit, minutes):
    window = timedelta(minutes=minutes)
    for ip, events in fetch(db, "action = 'login'").items():
        for time, status, raw in events:
            if status != "success":
                continue
            fails = [r for t, s, r in events
                     if s == "failed" and timedelta(0) <= time - t <= window]
            if len(fails) >= limit:
                yield ip, fails + [raw]

def main():
    db = sqlite3.connect("events.db")
    rules = [
        ("failed_login_burst", "MEDIUM",
         burst(db, "action = 'login' AND status = 'failed'", 5, 2)),
        ("success_after_failures", "HIGH",
         success_after_failures(db, 5, 5)),
        ("web_404_burst", "LOW",
         burst(db, "source_file = 'logs/web.log' AND status = '404'", 10, 1)),
        ("firewall_deny_burst", "MEDIUM",
         burst(db, "status = 'block'", 10, 1)),
    ]
    cols = [c[1] for c in db.execute("PRAGMA table_info(findings)")]
    if cols and "id" not in cols:
        db.execute("DROP TABLE findings")  # old Task 3 table, rebuilt once
    db.execute("CREATE TABLE IF NOT EXISTS findings ("
               "id INTEGER PRIMARY KEY, rule TEXT, severity TEXT, "
               "source_ip TEXT, evidence TEXT, "
               "UNIQUE (rule, source_ip, evidence))")
    for name, severity, results in rules:
        for ip, lines in list(results):
            db.execute("INSERT OR IGNORE INTO findings (rule, severity, source_ip, evidence) VALUES (?,?,?,?)",
                       (name, severity, ip, "\n".join(lines)))
            print(f"\n[{severity}] {name} from {ip} ({len(lines)} lines)")
            for line in lines:
                print("   ", line)
    db.commit()
    total = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    print(f"\nTotal findings: {total}")
    db.close()

if __name__ == "__main__":
    main()
