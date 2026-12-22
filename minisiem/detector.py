"""Step 2: look through the events for attacks."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from minisiem.weblog import sqli_tricks


@dataclass
class Alert:
    severity: str
    rule: str
    ip: str
    start: datetime
    end: datetime
    count: int
    evidence: str
    advice: str


def names(users):
    shown = ", ".join(u or "(blank)" for u in users[:8])
    return shown + (f" and {len(users) - 8} more" if len(users) > 8 else "")


def logins(count, events):
    users = sorted({e.user for e in events})
    return f"{count} failed logins. Accounts: {names(users)}"


def find_bursts(failures, threshold, window):
    """Group one IP's failed logins into attacks.

    An attack starts when `threshold` failures happen inside `window`.
    It carries on until there is a gap longer than `window`.
    """
    bursts = []
    recent = []
    current = None
    for event in failures:
        if current and event.time - current[-1].time <= window:
            current.append(event)
            continue
        current = None
        recent = [e for e in recent if event.time - e.time <= window]
        recent.append(event)
        if len(recent) >= threshold:
            current = recent
            bursts.append(current)
            recent = []
    return bursts


def detect_logins(events, threshold=5, window_minutes=5):
    """Find password guessing in SSH logins."""
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for event in sorted(events, key=lambda e: e.time):
        by_ip[event.ip].append(event)

    alerts = []
    for ip, ip_events in by_ip.items():
        failures = [e for e in ip_events if not e.success]
        successes = [e for e in ip_events if e.success]

        for burst in find_bursts(failures, threshold, window):
            start, end = burst[0].time, burst[-1].time
            # Rule 1: lots of failed logins in a short time.
            alerts.append(Alert(
                "HIGH", "Brute force", ip, start, end, len(burst),
                logins(len(burst), burst),
                "Block this IP and check whether the targeted accounts are safe.",
            ))
            # Rule 2: the same IP got in during the attack or just after it.
            attack_began = burst[threshold - 1].time
            got_in = [e for e in successes if attack_began <= e.time <= end + window]
            if got_in:
                alerts.append(Alert(
                    "CRITICAL", "Login after brute force", ip,
                    got_in[0].time, got_in[-1].time, len(burst),
                    logins(len(burst), got_in),
                    "Treat the account as compromised: disable it, end its sessions "
                    "and check what it did after logging in.",
                ))

    return alerts


def detect_sqli(requests, window_minutes=5):
    """Find SQL injection attempts in web requests, one alert per attack."""
    by_ip = defaultdict(list)
    for request in sorted(requests, key=lambda r: r.time):
        if sqli_tricks(request.target):
            by_ip[request.ip].append(request)

    alerts = []
    for ip, attempts in by_ip.items():
        for burst in find_bursts(attempts, 1, timedelta(minutes=window_minutes)):
            tricks = sorted({t for r in burst for t in sqli_tricks(r.target)})
            pages = sorted({r.target.split("?")[0] for r in burst})
            loaded = sum(r.status == 200 for r in burst)
            # A 200 reply only means the page loaded. It does not prove that
            # the attack worked, so the alert asks a person to check.
            alerts.append(Alert(
                "HIGH", "SQL injection attempt", ip, burst[0].time, burst[-1].time,
                len(burst),
                f"{len(burst)} suspicious requests, {loaded} got a normal reply (200). "
                f"Pages: {names(pages)}. Tricks: {', '.join(tricks)}",
                "Check whether the pages leaked data, block this IP and make sure "
                "the code uses parameterised queries.",
            ))
    return alerts


def sort_alerts(alerts):
    """Most serious first, then oldest first."""
    order = {"CRITICAL": 0, "HIGH": 1}
    return sorted(alerts, key=lambda a: (order[a.severity], a.start))
