"""Creates the made-up sample log. No real people, servers or IPs are used.

The attacker IPs come from ranges reserved for documentation (RFC 5737).
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
DAY = datetime(2026, 12, 21)
rows = []


def add(time, result, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    rows.append((time, f"{result} password for {who} from {ip} "
                       f"port {random.randint(40000, 60000)} ssh2"))


# Normal staff: they log in through the day and sometimes mistype a password.
for user, ip in [("sara", "10.0.0.21"), ("james", "10.0.0.34"), ("priya", "10.0.0.48")]:
    for hour in (9, 13, 16):
        time = DAY + timedelta(hours=hour, minutes=random.randint(0, 50))
        for _ in range(random.choice([0, 0, 1, 3])):
            add(time, "Failed", user, ip)
            time += timedelta(seconds=random.randint(5, 15))
        add(time, "Accepted", user, ip)

# Attack 1: guesses common usernames and never gets in.
time = DAY + timedelta(hours=3, minutes=12)
for _ in range(40):
    add(time, "Failed", random.choice(["admin", "test", "oracle", "ubuntu"]),
        "203.0.113.45", invalid=True)
    time += timedelta(seconds=random.randint(1, 6))

# Attack 2: guesses the backup account's password and gets in.
time = DAY + timedelta(hours=14, minutes=27)
for _ in range(25):
    add(time, "Failed", "backup", "198.51.100.23")
    time += timedelta(seconds=random.randint(2, 8))
add(time, "Accepted", "backup", "198.51.100.23")

# Attack 3: one guess every 25 minutes, all day, to stay under the normal limit.
time = DAY + timedelta(minutes=6)
for number in range(48):
    add(time, "Failed", ["root", "admin", "deploy"][number % 3], "203.0.113.150")
    time += timedelta(minutes=random.randint(22, 28))

# Attack 4: tries two passwords on each of nine accounts.
time = DAY + timedelta(hours=11, minutes=40)
for password in range(2):
    for user in ["sara", "james", "priya", "tom", "aisha", "liam", "chloe", "omar", "grace"]:
        add(time, "Failed", user, "203.0.113.88")
        time += timedelta(seconds=random.randint(3, 9))

# Attack 5: a group of hacked computers takes turns guessing one account.
time = DAY + timedelta(hours=18, minutes=5)
for number in range(14):
    add(time, "Failed", "finance", f"192.0.2.{101 + number % 7}")
    time += timedelta(seconds=random.randint(6, 16))

rows.sort(key=lambda row: row[0])
output = Path(__file__).resolve().parent.parent / "sample_logs" / "auth.log"
with open(output, "w", encoding="utf-8", newline="\n") as file:
    for number, (time, message) in enumerate(rows):
        file.write(f"{time:%b %d %H:%M:%S} web01 sshd[{2000 + number}]: {message}\n")
print(f"Wrote {len(rows)} lines to {output}")
