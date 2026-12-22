"""Run mini-siem.  Example: python main.py sample_logs/auth.log sample_logs/access.log"""
import argparse
import sys
import webbrowser
from pathlib import Path

from minisiem import config as settings
from minisiem import parser, weblog
from minisiem.detector import addresses_to_block, detect_all
from minisiem.logfile import follow
from minisiem.report import as_html, as_json, as_text, when

HERE = Path(__file__).resolve().parent
SAMPLES = [HERE / "sample_logs" / "auth.log", HERE / "sample_logs" / "access.log"]
MOST_REMEMBERED = 50_000  # events kept in live mode, so it can run for months


def read_arguments(arguments=None):
    args = argparse.ArgumentParser(
        description="Find attacks in SSH and web server logs.",
        epilog="The exit code is 0 for no attacks, 1 for attacks found and 2 for a problem.")
    args.add_argument("logs", nargs="*", default=SAMPLES,
                      help="log files to check, .gz files too, or - for input from another program "
                           "(default: the sample logs)")
    args.add_argument("--year", type=int, help="year of the SSH log, if it has none")
    args.add_argument("--no-open", action="store_true", help="do not open the report in the browser")
    args.add_argument("--json", action="store_true", help="print JSON for other programs, with no report")
    args.add_argument("--block-list", metavar="FILE", help="save the attackers' addresses, one on each line")
    args.add_argument("--follow", action="store_true", help="keep watching one log and print new attacks")
    return args.parse_args(arguments)


def say(text):
    """Print anything, even if this terminal cannot show some of the characters."""
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "replace").decode(encoding), flush=True)


def problem(text):
    print(text, file=sys.stderr)
    sys.exit(2)


def watch(log, year, config, stop=lambda: False):
    """Print each new attack as it happens."""
    say(f"Watching {log}. Press Ctrl+C to stop.")
    events, requests, seen = [], [], {}
    for lines in follow(log, stop=stop):
        new_events, new_requests = parser.parse_lines(lines, year), weblog.parse_lines(lines)
        if not new_events and not new_requests:
            continue
        events = (events + new_events)[-MOST_REMEMBERED:]
        requests = (requests + new_requests)[-MOST_REMEMBERED:]
        for alert in detect_all(events, requests, config):
            # Say so again if a known attack has grown to 10 times the size.
            if alert.key not in seen or alert.count >= seen[alert.key] * 10:
                seen[alert.key] = alert.count
                text = f"[{alert.severity}] {alert.rule} from {alert.ip}. {when(alert)}. {alert.evidence}"
                say("".join(c if c.isprintable() else "?" for c in text))


def main(arguments=None):
    args = read_arguments(arguments)
    try:
        config = settings.load(HERE / "config.json")
    except (OSError, ValueError) as error:
        problem(f"Problem with config.json: {error}")

    if args.follow:
        if len(args.logs) != 1 or str(args.logs[0]) == "-":
            problem("Choose one log file to watch.")
        try:
            watch(args.logs[0], args.year, config)
        except OSError as error:
            problem(f"Could not read the log: {error}")
        except KeyboardInterrupt:
            say("Stopped.")
        return 0

    events, requests = [], []
    for log in args.logs:
        try:
            lines = list(parser.read_lines(log))
        except (OSError, EOFError) as error:
            problem(f"Could not read the log: {error}")
        new_events, new_requests = parser.parse_lines(lines, args.year), weblog.parse_lines(lines)
        if not new_events and not new_requests:
            print(f"Warning: nothing to check in {log}. Is it an SSH or web server log?", file=sys.stderr)
        events += new_events
        requests += new_requests
    if not events and not requests:
        problem("Nothing to report.")

    alerts = detect_all(events, requests, config)
    if args.block_list:
        try:
            Path(args.block_list).write_text("".join(ip + "\n" for ip in addresses_to_block(alerts)), encoding="utf-8")
        except OSError as error:
            problem(f"Could not save the block list: {error}")
    if args.json:
        say(as_json(events, requests, alerts))
        return 1 if alerts else 0

    say(as_text(events, requests, alerts))
    report = HERE / "report.html"
    source = ", ".join(Path(log).name for log in args.logs)
    report.write_text(as_html(events, requests, alerts, source), encoding="utf-8")
    say(f"Report saved to {report}")
    if not args.no_open:
        webbrowser.open(report.as_uri())
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
