"""Reads web server logs (Apache and Nginx) and spots SQL injection attempts."""
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote_plus

from minisiem.logfile import read_lines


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

# Each attack has a name, a MITRE ATT&CK technique, and named tricks to look for.
SQLI = "SQL injection attempt"
ATTACKS = {
    SQLI: ("T1190 Exploit Public-Facing Application", [
        ("UNION SELECT", r"\bunion\s+(?:all\s+)?select\b"),
        ("always-true condition", r"\b(?:or|and)\s+(?:'[^']*'\s*=\s*'|\d+\s*=\s*\d+)"),
        ("comment after a quote", r"'\s*(?:--|#)"),
        ("extra SQL command", r";\s*(?:drop|delete|insert|update|alter)\s"),
        ("time delay", r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b"),
        ("database structure lookup", r"\binformation_schema\b"),
    ]),
    "Cross-site scripting attempt": ("T1059.007 JavaScript", [
        ("script tag", r"<\s*script\b"),
        ("javascript link", r"javascript:"),
        ("code in an event", r"[\s\"'/]on(?:error|load|click|mouseover|focus)\s*="),
    ]),
    "Path traversal attempt": ("T1190 Exploit Public-Facing Application", [
        ("../ to climb folders", r"(?:\.\.[/\\]){2,}"),
        ("system password file", r"/etc/(?:passwd|shadow)\b"),
        ("Windows system file", r"\bwin\.ini\b"),
    ]),
    "Command injection attempt": ("T1190 Exploit Public-Facing Application", [
        ("system command", r"(?:;|\||&&|\$\()\s*(?:cat|whoami|wget|curl|nc|bash|ping|powershell)\b"),
        ("Log4Shell", r"\$\{(?:jndi|lower|upper|::-|env):"),
    ]),
}
ATTACKS = {name: (technique, [(trick, re.compile(pattern)) for trick, pattern in tricks])
           for name, (technique, tricks) in ATTACKS.items()}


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
    return parse_lines(read_lines(path))


def find_tricks(target):
    """Return {attack: [tricks]} for a web address."""
    # Attackers hide attacks with encoding (%27 is '), sometimes twice,
    # and with SQL comments in place of spaces, so undo both first.
    text = unquote_plus(unquote_plus(target)).lower()
    text = re.sub(r"/\*.*?\*/", " ", text)
    found = {}
    for attack, (_, tricks) in ATTACKS.items():
        names = [name for name, pattern in tricks if pattern.search(text)]
        if names:
            found[attack] = names
    return found


def sqli_tricks(target):
    """Return the names of any SQL injection tricks in a web address."""
    return find_tricks(target).get(SQLI, [])
