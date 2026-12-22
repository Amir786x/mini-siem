"""Creates the made-up sample web log. No real people, sites or IPs are used."""
import random
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote_plus

random.seed(11)
DAY = datetime(2026, 12, 21)
rows = []


def add(time, ip, target, status, agent="Mozilla/5.0"):
    rows.append((time, f'{ip} - - [{time:%d/%b/%Y:%H:%M:%S} +0000] "GET {target} HTTP/1.1" '
                       f'{status} {random.randint(300, 9000)} "-" "{agent}"'))


# Normal visitors, including searches that look a bit like SQL but are harmless.
pages = ["/", "/products", "/products?id=4", "/products?id=9", "/basket", "/contact",
         "/search?q=student+union", "/search?q=O%27Brien", "/search?q=select+a+gift"]
for _ in range(60):
    add(DAY + timedelta(seconds=random.randint(8 * 3600, 20 * 3600)),
        f"10.0.1.{random.randint(10, 40)}", random.choice(pages), 200)

# The attack: someone tests the product page with SQL injection.
time = DAY + timedelta(hours=11, minutes=2, seconds=14)
for payload, status in [
    ("4'", 500),
    ("4' OR '1'='1", 200),
    ("4' OR 1=1-- ", 200),
    ("4' UNION SELECT NULL-- ", 500),
    ("4' UNION SELECT NULL,NULL-- ", 200),
    ("4' UNION SELECT table_name,NULL FROM information_schema.tables-- ", 200),
    ("4' AND SLEEP(5)-- ", 200),
]:
    add(time, "192.0.2.77", "/products?id=" + quote_plus(payload), status)
    time += timedelta(seconds=random.randint(8, 25))

# The same visitor tries other attacks, after first hunting for hidden pages.
time = DAY + timedelta(hours=10, minutes=48)
for page in ["admin", "backup", "old", "test", "dev", "login", "wp-admin", "phpmyadmin", "config", "api", "db", "private",
             "secret", "staging", "uploads", "tmp", "logs", "shell", "console", "panel", "manager", "setup", "install", ".git"]:
    add(time, "192.0.2.77", "/" + page, 404, "gobuster/3.6")
    time += timedelta(seconds=random.randint(1, 3))
time = DAY + timedelta(hours=11, minutes=5)
for target, status in [("/search?q=" + quote_plus("<script>alert(1)</script>"), 200),
                       ("/download?file=" + quote_plus("../../../../etc/passwd"), 403),
                       ("/ping?host=" + quote_plus("127.0.0.1;whoami"), 404)]:
    add(time, "192.0.2.77", target, status)
    time += timedelta(seconds=random.randint(8, 25))

rows.sort(key=lambda row: row[0])
output = Path(__file__).resolve().parent.parent / "sample_logs" / "access.log"
with open(output, "w", encoding="utf-8", newline="\n") as file:
    file.writelines(line + "\n" for _, line in rows)
print(f"Wrote {len(rows)} lines to {output}")
