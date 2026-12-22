"""Reads web server logs (Apache and Nginx) and spots SQL injection attempts."""
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote_plus


@dataclass
class WebRequest:
    time: datetime
    ip: str
    method: str
    target: str
    status: int


# 10.0.0.5 - - [21/Dec/2026:11:02:14 +0000] "GET /shop?id=1 HTTP/1.1" 200 512
LINE = re.compile(
    r'^(?P<ip>\S+) \S+ .*?\[(?P<time>\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] '
    r'"(?P<method>[A-Z]+) (?P<target>(?:[^"\\]|\\.)*?)(?: HTTP/[\d.]+)?" (?P<status>\d{3})\b'
)

# Each pattern is a trick used in SQL injection, with a name for the report.
SQLI_PATTERNS = [
    ("UNION SELECT", re.compile(r"\bunion\s+(?:all\s+)?select\b")),
    ("always-true condition", re.compile(
        r"\b(?:or|and)\s+(?:'[^']*'\s*=\s*'|\d+\s*=\s*\d+)")),
    ("comment after a quote", re.compile(r"'\s*(?:--|#)")),
    ("extra SQL command", re.compile(r";\s*(?:drop|delete|insert|update|alter)\s")),
    ("time delay", re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b")),
    ("database structure lookup", re.compile(r"\binformation_schema\b")),
]


def parse_lines(lines):
    requests = []
    for line in lines:
        match = LINE.match(line.strip())
        if not match:
            continue
        try:
            time = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        requests.append(WebRequest(time.replace(tzinfo=None), match["ip"],
                                   match["method"], match["target"], int(match["status"])))
    return requests


def parse_file(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        return parse_lines(file)


def sqli_tricks(target):
    """Return the names of any SQL injection tricks in a web address."""
    # Attackers hide attacks with encoding (%27 is '), sometimes twice,
    # and with SQL comments in place of spaces, so undo both first.
    text = unquote_plus(unquote_plus(target)).lower()
    text = re.sub(r"/\*.*?\*/", " ", text)
    return [name for name, pattern in SQLI_PATTERNS if pattern.search(text)]
