"""Creates FAKE web and firewall logs. Also creates auth.log only if you have none."""
import os, random
from datetime import datetime, timedelta

random.seed(1)
start = datetime(2026, 12, 21, 9, 0, 0)
ips = ["192.0.2.10", "192.0.2.11", "198.51.100.7", "203.0.113.50"]
bad = ["", "### corrupted line ###", "Dec 21 09:"]
os.makedirs("logs", exist_ok=True)

def write(name, make):
    lines = [make(start + timedelta(minutes=i)) for i in range(30)] + bad
    with open(f"logs/{name}", "w") as f:
        f.write("\n".join(lines) + "\n")

write("web.log", lambda t: f'{random.choice(ips)} - - [{t:%d/%b/%Y:%H:%M:%S} +0500] '
      f'"GET {random.choice(["/", "/login", "/admin"])} HTTP/1.1" {random.choice([200, 401, 404])} 512')
write("firewall.log", lambda t: f'{t:%b %d %H:%M:%S} gw kernel: [UFW {random.choice(["ALLOW", "BLOCK"])}] '
      f'SRC={random.choice(ips)} DST=10.0.0.5 PROTO=TCP SPT=50000 DPT={random.choice([22, 80, 443])}')

if not os.path.exists("logs/auth.log"):
    write("auth.log", lambda t: f'{t:%b %d %H:%M:%S} hub sshd[1000]: {random.choice(["Accepted", "Failed"])} '
          f'password for {random.choice(["ali", "sara", "admin"])} from {random.choice(ips)} port 40000 ssh2')
print("Sample logs ready in logs/")
