"""Appends FAKE attack and normal-user lines so every rule can be tested."""

def add(path, marker, lines):
    with open(path, errors="replace") as f:
        if marker in f.read():  # already added
            return
    with open(path, "a") as f:
        f.write("\n" + "\n".join(lines) + "\n")

def auth(second, result, user, ip):
    return (f"Dec 22 10:00:{second:02d} hub sshd[2000]: {result} password "
            f"for {user} from {ip} port 40000 ssh2")

# attacker: 6 failures, then gets in
add("logs/auth.log", "203.0.113.99",
    [auth(i * 5, "Failed", "admin", "203.0.113.99") for i in range(6)]
    + [auth(40, "Accepted", "admin", "203.0.113.99")]
    # normal user: 3 typos, then correct (should NOT alert)
    + [auth(i * 5, "Failed", "sara", "192.0.2.77") for i in range(3)]
    + [auth(20, "Accepted", "sara", "192.0.2.77")]
    # forgetful user: 5 typos, then correct (expected false positive)
    + [auth(i * 6, "Failed", "ali", "192.0.2.88") for i in range(5)]
    + [auth(45, "Accepted", "ali", "192.0.2.88")])

add("logs/web.log", "203.0.113.99",
    [f'203.0.113.99 - - [22/Dec/2026:10:01:{i:02d} +0500] "GET /hidden{i} HTTP/1.1" 404 512'
     for i in range(12)])

add("logs/firewall.log", "203.0.113.99",
    [f"Dec 22 10:02:{i:02d} gw kernel: [UFW BLOCK] SRC=203.0.113.99 DST=10.0.0.5 "
     f"PROTO=TCP SPT=50000 DPT={20 + i}" for i in range(12)])

print("Test data added")
