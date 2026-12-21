"""One parser per log type. Each returns a tuple, or None for a bad line.
Tuple order: time, source_ip, user, action, status
"""
import re
from datetime import datetime

YEAR = 2026  # syslog lines carry no year

AUTH = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: (Accepted|Failed) \w+ "
                  r"for (?:invalid user )?(\S+) from (\S+) port \d+")
WEB = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3})')
FIREWALL = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) .*\[UFW (ALLOW|BLOCK)\].* SRC=(\S+) "
                      r".*PROTO=(\S+).* DPT=(\d+)")

def syslog_time(text):
    return datetime.strptime(f"{YEAR} {text}", "%Y %b %d %H:%M:%S").isoformat()

def parse_auth(line):
    m = AUTH.search(line)
    if not m:
        return None
    time, result, user, ip = m.groups()
    status = "success" if result == "Accepted" else "failed"
    return syslog_time(time), ip, user, "login", status

def parse_web(line):
    m = WEB.search(line)
    if not m:
        return None
    ip, user, time, method, path, code = m.groups()
    time = datetime.strptime(time, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None).isoformat()
    return time, ip, None if user == "-" else user, f"{method} {path}", code

def parse_firewall(line):
    m = FIREWALL.search(line)
    if not m:
        return None
    time, verdict, ip, proto, port = m.groups()
    return syslog_time(time), ip, None, f"{proto} port {port}", verdict.lower()
