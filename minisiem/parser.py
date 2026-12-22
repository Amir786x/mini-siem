"""Step 1: turn raw log lines into LoginEvent objects."""
import re
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass
class LoginEvent:
    time: datetime
    host: str
    user: str
    ip: str
    success: bool


# Older Linux: "Dec 21 09:14:02 web01 sshd[812]: message"
# Newer Linux: "2026-12-21T09:14:02.123456+00:00 web01 sshd[812]: message"
LINE = re.compile(
    r"^(?P<time>\w{3}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"(?P<host>\S+) sshd(?:-session)?\[\d+\]: (?P<message>.*)$"
)

# A login attempt. The user part is greedy (.*) so the LAST "from <ip>" is used.
# This stops an attacker hiding by using a username like "bob from 10.0.0.1".
LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) \w+(?:[-/]\w+)* for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)

# Linux shortens identical lines to "message repeated 3 times: [ ... ]"
REPEATED = re.compile(r"^message repeated (?P<count>\d+) times: \[ (?P<message>.*)\]$")

MAX_REPEATS = 10_000  # so one bad line cannot fill up the memory


def parse_time(text, year):
    """Read either time format. The older format has no year, so we supply it."""
    if text[0].isdigit():
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse_lines(lines, year=None):
    """Return every SSH login attempt found in the lines."""
    now = datetime.now()
    guess_year = year is None
    year = year or now.year
    events = []
    previous = None

    for line in lines:
        match = LINE.match(line.strip())
        if not match:
            continue
        try:
            time = parse_time(match["time"], year)
        except ValueError:
            continue

        if not match["time"][0].isdigit():
            # A date in the future means the log is from last year.
            if guess_year and previous is None and time > now + timedelta(days=1):
                year -= 1
                time = time.replace(year=year)
            # Going from December back to January means a new year started.
            elif previous and previous - time > timedelta(days=180):
                year += 1
                time = time.replace(year=year)
        previous = time

        message, count = match["message"], 1
        repeated = REPEATED.match(message)
        if repeated:
            message = repeated["message"]
            count = min(int(repeated["count"]), MAX_REPEATS)

        login = LOGIN.match(message)
        if login:
            event = LoginEvent(
                time, match["host"], login["user"], login["ip"],
                login["result"] == "Accepted",
            )
            events.extend([event] * count)
    return events


def parse_file(path, year=None):
    with open(path, encoding="utf-8", errors="replace") as file:
        return parse_lines(file, year)
