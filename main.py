"""Run mini-siem.  Example: python main.py sample_logs/auth.log sample_logs/access.log"""
import argparse
import json
import sys
import webbrowser
from pathlib import Path

from minisiem import parser, weblog
from minisiem.detector import detect_logins, detect_sqli, sort_alerts
from minisiem.report import as_html, as_text

HERE = Path(__file__).resolve().parent
SAMPLES = [HERE / "sample_logs" / "auth.log", HERE / "sample_logs" / "access.log"]


def main():
    args = argparse.ArgumentParser(description="Find attacks in SSH and web server logs.")
    args.add_argument("logs", nargs="*", default=SAMPLES,
                      help="log files to check (default: the sample logs)")
    args.add_argument("--year", type=int, help="year of the SSH log, if it has none")
    args.add_argument("--no-open", action="store_true",
                      help="do not open the report in the browser")
    args = args.parse_args()

    try:
        config = json.loads((HERE / "config.json").read_text(encoding="utf-8"))
        threshold = int(config["brute_force_threshold"])
        window = float(config["window_minutes"])
        if threshold < 2 or window <= 0:
            raise ValueError("threshold must be 2 or more and window above 0")
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Problem with config.json: {error}")

    events, requests = [], []
    for log in args.logs:
        try:
            new_events = parser.parse_file(log, args.year)
            new_requests = weblog.parse_file(log)
        except OSError as error:
            sys.exit(f"Could not read the log: {error}")
        if not new_events and not new_requests:
            print(f"Warning: nothing to check in {log}. Is it an SSH or web server log?")
        events += new_events
        requests += new_requests
    if not events and not requests:
        sys.exit("Nothing to report.")

    alerts = sort_alerts(detect_logins(events, threshold, window)
                         + detect_sqli(requests, window))
    text = as_text(events, requests, alerts)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "replace").decode(encoding))

    report = HERE / "report.html"
    source = ", ".join(Path(log).name for log in args.logs)
    report.write_text(as_html(events, requests, alerts, source), encoding="utf-8")
    print(f"Report saved to {report}")
    if not args.no_open:
        webbrowser.open(report.as_uri())


if __name__ == "__main__":
    main()
