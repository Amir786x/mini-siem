# mini-siem

[![Tests](https://github.com/Amir786x/mini-siem/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/mini-siem/actions/workflows/tests.yml)

A small Python tool that reads SSH login logs and web server logs, finds password guessing and SQL injection attempts, and shows them in a web report.

It uses only Python's standard library, so there is nothing extra to install.

![A mini-siem report showing four alerts](docs/report.png)

## Run it

You need Python 3.10 or newer.

```
python main.py
```

This checks the made-up sample logs and opens the report in your browser. To check other logs:

```
python main.py path/to/auth.log path/to/access.log
```

## What it detects

| Alert | Severity | When it fires |
|---|---|---|
| Brute force | High | 5 or more failed logins from one IP within 5 minutes |
| Login after brute force | Critical | The same IP logs in during the attack or within 5 minutes after it |
| SQL injection attempt | High | A web address contains a known SQL injection trick, such as `UNION SELECT` or `OR 1=1` |

These relate to MITRE ATT&CK techniques T1110 (Brute Force) and T1190 (Exploit Public-Facing Application). You can change the limits in `config.json`.

## How it works

1. `minisiem/parser.py` reads SSH logs and `minisiem/weblog.py` reads Apache and Nginx logs.
2. `minisiem/detector.py` groups events by IP address and applies the rules.
3. `minisiem/report.py` creates the text output and the web page.

## Tests

```
python -m unittest -v
```

## Limits

- It only reads SSH logins and web server access logs.
- It only sees SQL injection in the web address. Attacks sent in a form (POST) are not in these logs.
- A normal reply (200) to an attack does not prove that it worked, so a person still has to check.
- It checks a saved file; it does not watch logs live.
- An attacker who guesses slowly or uses many IP addresses can stay under the limits.

## Sample data

The sample logs are made up by the scripts in `tools`. They contain no real people or systems.
