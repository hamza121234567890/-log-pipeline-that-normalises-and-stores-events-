#!/usr/bin/env python3
"""Triage tool: list findings and track their status, notes and history."""
import argparse
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

STATUSES = ("new", "investigating", "closed")


def connect(path):
    if not Path(path).is_file():
        sys.exit(f"Error: database '{path}' not found. Use --db to give the right file.")
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    cols = [r["name"] for r in db.execute("PRAGMA table_info(findings)")]
    if not cols:
        sys.exit("Error: no 'findings' table. Run the detection step first.")
    if "id" not in cols:
        sys.exit("Error: the 'findings' table has no 'id' column.")
    with db:
        if "status" not in cols:
            db.execute("ALTER TABLE findings ADD COLUMN status TEXT NOT NULL DEFAULT 'new'")
        if "note" not in cols:
            db.execute("ALTER TABLE findings ADD COLUMN note TEXT NOT NULL DEFAULT ''")
        if "updated_at" not in cols:
            db.execute("ALTER TABLE findings ADD COLUMN updated_at TEXT")
        db.execute("""CREATE TABLE IF NOT EXISTS triage_history (
            id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL,
            old_status TEXT, new_status TEXT, note TEXT, changed_at TEXT)""")
    return db


def check_status(value):
    value = value.strip().lower()
    if value not in STATUSES:
        sys.exit(f"Error: invalid status '{value}'. Use one of: {', '.join(STATUSES)}")
    return value


def get_finding(db, finding_id):
    row = db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        sys.exit(f"Error: no finding with id {finding_id}.")
    return row


def print_finding(row):
    print("  ".join(f"{k}={row[k]}" for k in row.keys() if k not in ("note", "evidence")))
    if row["note"]:
        print(f"    note: {row['note']}")


def cmd_list(db, args):
    sql, params = "SELECT * FROM findings", ()
    if args.status is not None:
        sql, params = sql + " WHERE status = ?", (check_status(args.status),)
    rows = db.execute(sql + " ORDER BY id", params).fetchall()
    if not rows:
        print("No findings.")
    for row in rows:
        print_finding(row)


def cmd_show(db, args):
    row = get_finding(db, args.id)
    for key in row.keys():
        print(f"{key}: {row[key]}")
    print("\nHistory:")
    for h in db.execute("SELECT * FROM triage_history WHERE finding_id = ? ORDER BY id", (args.id,)):
        print(f"  {h['changed_at']}  {h['old_status']} -> {h['new_status']}  {h['note']}")


def cmd_update(db, args):
    if args.status is None and args.note is None:
        sys.exit("Error: give --status, --note or both.")
    row = get_finding(db, args.id)
    status = row["status"] if args.status is None else check_status(args.status)
    note = row["note"] if args.note is None else args.note.strip()
    now = datetime.now().isoformat(sep=" ", timespec="seconds")
    with db:  # both writes succeed or neither does
        db.execute("UPDATE findings SET status = ?, note = ?, updated_at = ? WHERE id = ?",
                   (status, note, now, args.id))
        db.execute("INSERT INTO triage_history (finding_id, old_status, new_status, note, changed_at) "
                   "VALUES (?, ?, ?, ?, ?)", (args.id, row["status"], status, args.note or "", now))
    print(f"Finding {args.id} updated: {row['status']} -> {status}")


def main():
    p = argparse.ArgumentParser(description="Triage security findings")
    p.add_argument("--db", default="events.db", help="SQLite database file")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("list", help="list findings")
    s.add_argument("--status")
    s.set_defaults(func=cmd_list)
    s = sub.add_parser("show", help="show one finding and its history")
    s.add_argument("id", type=int)
    s.set_defaults(func=cmd_show)
    s = sub.add_parser("update", help="set status and/or note")
    s.add_argument("id", type=int)
    s.add_argument("--status")
    s.add_argument("--note")
    s.set_defaults(func=cmd_update)
    args = p.parse_args()
    args.func(connect(args.db), args)


if __name__ == "__main__":
    main()
