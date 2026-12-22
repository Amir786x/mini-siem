# mini-siem

[![Tests](https://github.com/Amir786x/mini-siem/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/mini-siem/actions/workflows/tests.yml)

A command-line tool that finds attacks in SSH and web server logs. It can watch a log live, write a web report, give its results to other programs as JSON, and list addresses for a firewall to block.

It uses only Python's standard library, so it runs on a server with nothing extra to install.

![A mini-siem report](docs/report.png)

## Run it

You need Python 3.10 or newer.

```
python main.py
```

This checks the made-up sample logs and opens the report in your browser. Other ways to use it:

| Command | What it does |
|---|---|
| `python main.py auth.log access.log.gz` | Checks your own logs, including compressed ones |
| `python main.py --follow /var/log/auth.log` | Watches a log and prints each new attack |
| `python main.py auth.log --json` | Prints JSON for other programs |
| `python main.py auth.log --block-list block.txt` | Saves the addresses behind serious attacks |
| `journalctl -u ssh \| python main.py - --no-open` | Reads from another program |

The exit code is 0 for no attacks, 1 for attacks found and 2 for a problem, so a script can act on the result.

## What it detects

| Alert | Severity | MITRE ATT&CK |
|---|---|---|
| Login after brute force | Critical | T1078 |
| Brute force | High | T1110.001 |
| Password spraying: a few guesses at many accounts | High | T1110.003 |
| Spread-out attack: many addresses, one account | High | T1110 |
| Slow password guessing, spread over hours | Medium | T1110.001 |
| SQL injection, path traversal, command injection, Log4Shell | High | T1190 |
| Cross-site scripting | High | T1059.007 |
| Website scanning | Medium | T1595.003 |

You can change the limits in `config.json`, and list addresses to ignore, such as `"10.0.0.0/8"`.

## Tested on real logs

| Log | Result |
|---|---|
| 2,000 lines from a public SSH server | 12 alerts, all password guessing |
| 10,000 requests to a public website | No alerts |
| 200,000 requests | Checked in under 3 seconds |

## How it works

1. `minisiem/logfile.py` opens logs and follows them as they grow.
2. `minisiem/parser.py` reads SSH logs and `minisiem/weblog.py` reads Apache and Nginx logs.
3. `minisiem/detector.py` groups events and applies the rules.
4. `minisiem/report.py` creates the text, the web page and the JSON.

## Tests

```
python -m unittest -v
```

There are 36, including live mode with a log that is replaced while it is being watched.

## Limits

- It only reads SSH logins and web server access logs.
- It only sees attacks in the web address. Attacks sent in a form (POST) are not in these logs.
- A normal reply (200) to an attack does not prove that it worked, so a person still has to check.
- Check the block list before using it. Many people can share one address.

My larger project, `soc-desk`, reads Windows logs too and joins alerts into whole incidents.

## Sample data

The sample logs are made up by the scripts in `tools`. They contain no real people or systems.
