import sqlite3
from parsers import parse_auth, parse_web, parse_firewall

SOURCES = {"logs/auth.log": parse_auth, "logs/web.log": parse_web,
           "logs/firewall.log": parse_firewall}

def main():
    db = sqlite3.connect("events.db")
    db.execute("DROP TABLE IF EXISTS events")  # rerun without duplicates
    db.execute("CREATE TABLE events (time TEXT, source_ip TEXT, user TEXT, "
               "action TEXT, status TEXT, source_file TEXT, raw TEXT)")
    loaded = skipped = 0
    for path, parse in SOURCES.items():
        try:
            with open(path, errors="replace") as f:
                for line in f:
                    try:
                        event = parse(line)
                    except ValueError:  # e.g. impossible date
                        event = None
                    if event is None:
                        skipped += 1
                        continue
                    db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (*event, path, line.strip()))
                    loaded += 1
        except FileNotFoundError:
            print(f"Warning: {path} not found")
    db.commit()
    db.close()
    print(f"Events loaded: {loaded}")
    print(f"Lines skipped: {skipped}")

if __name__ == "__main__":
    main()
