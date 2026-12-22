"""Reads and checks config.json."""
import ipaddress
import json

STANDARD = {
    "brute_force_threshold": 5,  # failed logins that count as an attack
    "window_minutes": 5,         # how close together they must be
    "slow_threshold": 15,        # failed logins that count as a slow attack
    "slow_hours": 24,            # with no gap longer than this
    "scan_threshold": 20,        # missing pages that count as scanning
    "ignore": [],                # addresses or networks to leave out, such as "10.0.0.0/8"
}


def check(values):
    """Fill in anything missing, and explain anything wrong."""
    if not isinstance(values, dict):
        raise ValueError("it should be a list of settings inside { }")
    unknown = set(values) - set(STANDARD)
    if unknown:
        raise ValueError(f"there is no setting called {sorted(unknown)[0]}")
    config = {**STANDARD, **values}
    for name in ("brute_force_threshold", "slow_threshold", "scan_threshold"):
        if type(config[name]) is not int or config[name] < 2:
            raise ValueError(f"{name} must be a whole number, 2 or more")
    for name in ("window_minutes", "slow_hours"):
        if type(config[name]) not in (int, float) or not 0 < config[name] < 10_000:
            raise ValueError(f"{name} must be above 0")
    if not isinstance(config["ignore"], list):
        raise ValueError("ignore must be a list")
    for entry in config["ignore"]:
        ipaddress.ip_network(entry, strict=False)  # explains itself if the address is wrong
    return config


def load(path):
    return check(json.loads(path.read_text(encoding="utf-8")))
