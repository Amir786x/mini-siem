"""Step 2: look through the events for attacks."""
import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from minisiem.weblog import ATTACKS, find_tricks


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
    technique: str = ""

    @property
    def key(self):
        """Stays the same while an attack grows, so live mode only reports it once."""
        return self.rule, self.ip, self.start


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
            tries = Counter(e.user for e in burst)
            if len(tries) >= 5 and max(tries.values()) <= 3:
                # A few guesses at many accounts avoids locking any of them.
                alerts.append(Alert(
                    "HIGH", "Password spraying", ip, start, end, len(burst),
                    logins(len(burst), burst),
                    "Block this IP, then check every account it tried for later logins from anywhere.",
                    "T1110.003 Password Spraying",
                ))
            else:
                alerts.append(Alert(
                    "HIGH", "Brute force", ip, start, end, len(burst),
                    logins(len(burst), burst),
                    "Block this IP and check whether the targeted accounts are safe.",
                    "T1110.001 Password Guessing",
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
                    "T1078 Valid Accounts",
                ))

    return alerts


def detect_slow(events, threshold=15, hours=24, fast_threshold=5, window_minutes=5):
    """Find patient attackers who guess slowly to stay under the normal limit."""
    fast = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for event in sorted(events, key=lambda e: e.time):
        if not event.success:
            by_ip[event.ip].append(event)
    alerts = []
    for ip, failures in by_ip.items():
        # Guesses that already raised a normal alert are left out, so nothing is reported twice.
        loud = {id(e) for burst in find_bursts(failures, fast_threshold, fast) for e in burst}
        quiet = [e for e in failures if id(e) not in loud]
        for burst in find_bursts(quiet, threshold, timedelta(hours=hours)):
            alerts.append(Alert(
                "MEDIUM", "Slow password guessing", ip, burst[0].time, burst[-1].time, len(burst),
                f"{logins(len(burst), burst)}. They were spread out to avoid being noticed.",
                "Block this IP. Someone patient is behind it, so look for the same accounts being tried from elsewhere.",
                "T1110.001 Password Guessing",
            ))
    return alerts


def detect_many_addresses(events, threshold=5, window_minutes=5):
    """Find one account attacked from many addresses, which looking at each address would miss."""
    by_user = defaultdict(list)
    for event in sorted(events, key=lambda e: e.time):
        if not event.success:
            by_user[event.user].append(event)
    alerts = []
    for user, failures in by_user.items():
        for burst in find_bursts(failures, threshold, timedelta(minutes=window_minutes)):
            addresses = {e.ip for e in burst}
            if len(addresses) >= 5:
                alerts.append(Alert(
                    "HIGH", "Spread-out attack", "several addresses", burst[0].time, burst[-1].time,
                    len(burst), f"{len(burst)} failed logins for {user or '(blank)'} from {len(addresses)} addresses: {names(sorted(addresses))}",
                    "Blocking one address will not help. Protect the account with MFA and reset its password.",
                    "T1110 Brute Force",
                ))
    return alerts


def detect_web(requests, window_minutes=5, scan_threshold=20):
    """Find attacks in web requests, one alert for each attack."""
    window = timedelta(minutes=window_minutes)
    attacks, missing = defaultdict(list), defaultdict(list)
    for request in sorted(requests, key=lambda r: r.time):
        for attack, tricks in find_tricks(request.target).items():
            attacks[attack, request.ip].append((request, tricks))
        if request.status == 404:
            missing[request.ip].append(request)

    alerts = []
    for (attack, ip), found in attacks.items():
        tricks_for = {id(request): tricks for request, tricks in found}
        for burst in find_bursts([request for request, _ in found], 1, window):
            tricks = sorted({t for r in burst for t in tricks_for[id(r)]})
            pages = sorted({r.target.split("?")[0] for r in burst})
            loaded = sum(r.status == 200 for r in burst)
            # A 200 reply only means the page loaded. It does not prove that
            # the attack worked, so the alert asks a person to check.
            alerts.append(Alert(
                "HIGH", attack, ip, burst[0].time, burst[-1].time, len(burst),
                f"{len(burst)} suspicious {'request' if len(burst) == 1 else 'requests'}, "
                f"{loaded} got a normal reply (200). "
                f"Pages: {names(pages)}. Tricks: {', '.join(tricks)}",
                WEB_ADVICE[attack], ATTACKS[attack][0],
            ))
    for ip, requests_for_ip in missing.items():
        for burst in find_bursts(requests_for_ip, scan_threshold, window):
            alerts.append(Alert(
                "MEDIUM", "Website scanning", ip, burst[0].time, burst[-1].time, len(burst),
                f"{len(burst)} requests for pages that do not exist.",
                "Check which pages it did find, then limit or block the address.",
                "T1595.003 Wordlist Scanning",
            ))
    return alerts


WEB_ADVICE = {
    "SQL injection attempt": "Check whether the pages leaked data, block this IP and make sure "
                             "the code uses parameterised queries.",
    "Cross-site scripting attempt": "Check that the page escapes what visitors type, and add a Content Security Policy.",
    "Path traversal attempt": "Check whether private files were sent, and only allow file names from a fixed list.",
    "Command injection attempt": "Check the server for new processes and files, and never pass visitor text to a command.",
}


def detect_all(events, requests, config):
    """Run every rule, leaving out addresses that should be ignored."""
    ignored = [ipaddress.ip_network(entry, strict=False) for entry in config["ignore"]]
    if ignored:
        events = [e for e in events if not is_ignored(e.ip, ignored)]
        requests = [r for r in requests if not is_ignored(r.ip, ignored)]
    limit, window = config["brute_force_threshold"], config["window_minutes"]
    return sort_alerts(
        detect_logins(events, limit, window)
        + detect_slow(events, config["slow_threshold"], config["slow_hours"], limit, window)
        + detect_many_addresses(events, limit, window)
        + detect_web(requests, window, config["scan_threshold"]))


def is_ignored(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def addresses_to_block(alerts):
    """Return the real addresses behind serious alerts, for a firewall. Private ones are left out."""
    found = []
    for alert in alerts:
        try:
            address = ipaddress.ip_address(alert.ip)
        except ValueError:
            continue
        inside = address.is_loopback or address.is_link_local or any(
            address in ipaddress.ip_network(network) for network in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7") if address.version == ipaddress.ip_network(network).version)
        if alert.severity in ("CRITICAL", "HIGH") and not inside:
            found.append(str(address))
    return sorted(set(found), key=lambda ip: (ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip))))


def sort_alerts(alerts):
    """Most serious first, then oldest first."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(alerts, key=lambda a: (order[a.severity], a.start))
