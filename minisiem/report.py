"""Step 3: show the results as text and as a web page."""
import json
from collections import Counter
from dataclasses import asdict
from html import escape

STYLE = """
:root{--bg:#f4f5f3;--card:#fff;--ink:#1d2421;--soft:#5b6661;--line:#d9ddd9;--crit:#a3182b;--high:#96530a;--med:#23528a}
@media(prefers-color-scheme:dark){:root{--bg:#151a18;--card:#1e2522;--ink:#e8ece9;--soft:#a3aea8;--line:#35403b;--crit:#ff8a97;--high:#f0b061;--med:#8fb8ea}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:900px;margin:auto;padding:40px 20px}
h1{margin:0;font-size:28px}h2{margin:36px 0 12px;font-size:19px}
.soft{color:var(--soft)}
.alert{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:12px 0}
.alert h3{margin:0 0 6px;font-size:17px}.alert p{margin:4px 0;overflow-wrap:anywhere}
.CRITICAL{color:var(--crit)}.HIGH{color:var(--high)}.MEDIUM{color:var(--med)}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}
th,td{padding:9px 14px;text-align:left;border-bottom:1px solid var(--line)}
th{color:var(--soft);font-weight:600}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
"""


def when(alert):
    if alert.start == alert.end:
        return f"{alert.start:%d %b %Y %H:%M:%S}"
    return f"{alert.start:%d %b %Y %H:%M:%S} to {alert.end:%d %b %Y %H:%M:%S}"


def summary(events, requests, alerts):
    parts = []
    if events:
        failed = sum(not e.success for e in events)
        parts.append(f"{len(events)} login attempts: {failed} failed, "
                     f"{len(events) - failed} successful.")
    if requests:
        parts.append(f"{len(requests)} web requests.")
    parts.append(f"{len(alerts)} alert{'' if len(alerts) == 1 else 's'}.")
    return " ".join(parts)


def as_text(events, requests, alerts):
    lines = ["mini-siem", summary(events, requests, alerts), ""]
    for a in alerts:
        lines += [
            f"[{a.severity}] {a.rule} from {a.ip}",
            f"  When:     {when(a)}",
            f"  Evidence: {a.evidence}",
            f"  Do next:  {a.advice}",
            f"  ATT&CK:   {a.technique}",
            "",
        ]
    if not alerts:
        lines.append("No attacks found.")
    # Log text is untrusted, so remove control characters before printing it.
    return "\n".join("".join(c if c.isprintable() else "?" for c in x) for x in lines)


def as_json(events, requests, alerts):
    """For other programs to read."""
    return json.dumps({
        "login_attempts": len(events),
        "web_requests": len(requests),
        "alerts": [{**asdict(a), "start": a.start.isoformat(), "end": a.end.isoformat()} for a in alerts],
    }, indent=2)


def as_html(events, requests, alerts, source):
    # escape() matters: attackers choose the usernames they try, so a username
    # like <script>...</script> would otherwise run in the analyst's browser.
    cards = "".join(
        f'<section class="alert"><h3><span class="{a.severity}">{a.severity}</span> '
        f"{escape(a.rule)} from {escape(a.ip)}</h3>"
        f'<p class="soft">{when(a)}. MITRE ATT&amp;CK {escape(a.technique)}</p>'
        f"<p>{escape(a.evidence)}</p>"
        f"<p><strong>Do next:</strong> {escape(a.advice)}</p></section>"
        for a in alerts
    ) or "<p>No attacks found.</p>"

    failed = Counter(e.ip for e in events if not e.success)
    passed = Counter(e.ip for e in events if e.success)
    rows = "".join(
        f'<tr><td>{escape(ip)}</td><td class="n">{count}</td>'
        f'<td class="n">{passed[ip]}</td></tr>'
        for ip, count in failed.most_common(10)
    )
    table = f"""<h2>IP addresses with the most failed logins</h2>
<div class="scroll"><table><tr><th>IP address</th><th class="n">Failed</th><th class="n">Successful</th></tr>{rows}</table></div>""" if rows else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>mini-siem report</title><style>{STYLE}</style></head><body><main>
<h1>mini-siem report</h1>
<p>{summary(events, requests, alerts)}<br><span class="soft">Log files: {escape(source)}</span></p>
<h2>Alerts</h2>{cards}
{table}
</main></body></html>"""
