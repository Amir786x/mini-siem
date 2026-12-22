"""Run with: python -m unittest -v"""
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from minisiem.detector import detect_all, detect_logins as detect, detect_web, sort_alerts
from minisiem.config import STANDARD
from minisiem.parser import LoginEvent, parse_file, parse_lines
from minisiem.report import as_html, as_text
from minisiem import weblog

START = datetime(2026, 12, 21, 12, 0)
SAMPLE = Path(__file__).resolve().parent.parent / "sample_logs" / "auth.log"


def attempts(count, gap=10, success=False, start=0, ip="203.0.113.9", user="root"):
    return [LoginEvent(START + timedelta(seconds=start + i * gap), "web01", user, ip, success)
            for i in range(count)]


class ParserTests(unittest.TestCase):
    def parse(self, message, time="Dec 21 09:14:02"):
        return parse_lines([f"{time} web01 sshd[99]: {message}"], 2026)

    def test_failed_login(self):
        event, = self.parse("Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2")
        self.assertEqual((event.user, event.ip, event.success), ("admin", "203.0.113.9", False))
        self.assertEqual(event.time, datetime(2026, 12, 21, 9, 14, 2))

    def test_key_login(self):
        event, = self.parse("Accepted publickey for sara from 10.0.0.2 port 4242 ssh2: ED25519 SHA256:abc")
        self.assertTrue(event.success)

    def test_new_time_format(self):
        event, = self.parse("Failed password for root from 10.0.0.2 port 1 ssh2",
                            "2026-12-21T09:14:02.123456+00:00")
        self.assertEqual(event.time.hour, 9)

    def test_repeated_message(self):
        events = self.parse("message repeated 3 times: [ Failed password for root from 10.0.0.2 port 1 ssh2]")
        self.assertEqual(len(events), 3)

    def test_username_cannot_fake_the_ip(self):
        event, = self.parse("Failed password for invalid user bob from 10.0.0.1 port 5 ssh2 "
                            "from 203.0.113.9 port 4242 ssh2")
        self.assertEqual(event.ip, "203.0.113.9")

    def test_new_year(self):
        line = "{} web01 sshd[1]: Failed password for root from 10.0.0.2 port 1 ssh2"
        events = parse_lines([line.format("Dec 31 23:59:58"), line.format("Jan  1 00:00:03")], 2026)
        self.assertEqual([e.time.year for e in events], [2026, 2027])

    def test_other_lines_are_ignored(self):
        self.assertEqual(parse_lines(["", "rubbish", "Dec 21 09:00:00 web01 cron[1]: hello"]), [])


class DetectorTests(unittest.TestCase):
    def rules(self, events):
        return [a.rule for a in detect(events, 5, 5)]

    def test_five_failures_is_an_attack(self):
        self.assertEqual(self.rules(attempts(5)), ["Brute force"])

    def test_four_failures_is_not(self):
        self.assertEqual(self.rules(attempts(4)), [])

    def test_slow_failures_are_not(self):
        self.assertEqual(self.rules(attempts(10, gap=120)), [])

    def test_different_ips_are_counted_separately(self):
        self.assertEqual(self.rules(attempts(3) + attempts(3, ip="203.0.113.10")), [])

    def test_one_long_attack_is_one_alert(self):
        alert, = detect(attempts(100), 5, 5)
        self.assertEqual(alert.count, 100)

    def test_two_separate_attacks_are_two_alerts(self):
        self.assertEqual(len(detect(attempts(5) + attempts(5, start=7200), 5, 5)), 2)

    def test_login_after_attack_is_critical(self):
        alerts = sort_alerts(detect(attempts(6) + attempts(1, start=90, success=True), 5, 5))
        self.assertEqual(alerts[0].severity, "CRITICAL")

    def test_login_long_after_attack_is_not_critical(self):
        self.assertEqual(self.rules(attempts(6) + attempts(1, start=7200, success=True)), ["Brute force"])


class WebTests(unittest.TestCase):
    def request(self, target, minute=0):
        return (f'192.0.2.7 - - [21/Dec/2026:11:{minute:02}:14 +0000] '
                f'"GET {target} HTTP/1.1" 200 512 "-" "test"')

    def test_reads_a_request(self):
        request, = weblog.parse_lines([self.request("/shop?id=1")])
        self.assertEqual((request.ip, request.target, request.status), ("192.0.2.7", "/shop?id=1", 200))

    def test_attacks_are_spotted(self):
        for target in ["/p?id=1%27+OR+%271%27%3D%271", "/p?id=1+UNION+SELECT+1,2",
                       "/p?id=1%2527%2520OR%25201%253D1", "/p?id=1/**/union/**/select/**/1",
                       "/p?id=1;DROP+TABLE+users", "/p?id=1+AND+SLEEP(5)", "/p?u=admin%27--"]:
            with self.subTest(target):
                self.assertTrue(weblog.sqli_tricks(target))

    def test_normal_requests_are_not(self):
        for target in ["/", "/p?id=1", "/search?q=student+union", "/search?q=O%27Brien",
                       "/search?q=select+a+gift", "/search?q=salt+and+vinegar", "/search?q=sleep"]:
            with self.subTest(target):
                self.assertEqual(weblog.sqli_tricks(target), [])

    def test_one_attack_is_one_alert(self):
        bad = "/p?id=1+OR+1=1"
        requests = weblog.parse_lines([self.request(bad, m) for m in (0, 1, 2, 30)])
        self.assertEqual([a.count for a in detect_web(requests)], [3, 1])

    def test_sample_web_log(self):
        alerts = detect_web(weblog.parse_file(SAMPLE.with_name("access.log")))
        self.assertEqual({a.ip for a in alerts}, {"192.0.2.77"})
        self.assertEqual({a.rule: a.count for a in alerts}, {
            "SQL injection attempt": 6, "Cross-site scripting attempt": 1, "Path traversal attempt": 1,
            "Command injection attempt": 1, "Website scanning": 24})


class ReportTests(unittest.TestCase):
    def test_html_in_usernames_is_made_safe(self):
        events = attempts(5, user="<script>alert(1)</script>")
        page = as_html(events, [], detect(events), "x.log")
        self.assertNotIn("<script>", page)

    def test_control_characters_are_removed_from_text(self):
        events = attempts(5, user="\x1b[2Jroot")
        self.assertNotIn("\x1b", as_text(events, [], detect(events)))


class SampleTests(unittest.TestCase):
    def test_sample_log(self):
        alerts = detect_all(parse_file(SAMPLE, 2026), [], STANDARD)
        self.assertEqual([(a.rule, a.ip) for a in alerts], [
            ("Login after brute force", "198.51.100.23"),
            ("Brute force", "203.0.113.45"),
            ("Password spraying", "203.0.113.88"),
            ("Brute force", "198.51.100.23"),
            ("Spread-out attack", "several addresses"),
            ("Slow password guessing", "203.0.113.150"),
        ])


if __name__ == "__main__":
    unittest.main()
