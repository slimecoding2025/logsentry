"""Text, JSON, HTML and firewall output."""

import html
import ipaddress
import json

COLORS = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207"}


def as_text(alerts, events):
    lines = [f"{a.severity.upper():9}{a.kind:25}{a.ip:18}{a.count:5}  {_clean(a.detail)}" for a in alerts]
    lines.append(f"{len(alerts)} alert(s) from {events} event(s)")
    return "\n".join(lines)


def _clean(text):
    """Log content is attacker controlled: never send escape codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def as_json(alerts, events):
    return json.dumps({"events": events, "alerts": [a.to_dict() for a in alerts]}, indent=2)


def as_html(alerts, events):
    rows = "".join(
        f'<tr><td style="color:{COLORS[a.severity]}"><b>{a.severity}</b></td>'
        + "".join(f"<td>{html.escape(str(v))}</td>" for v in (a.kind, a.ip, a.count, a.first, a.detail))
        + "</tr>"
        for a in alerts
    )
    return (
        '<!doctype html><meta charset="utf-8"><title>logsentry report</title>'
        "<style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse;width:100%}"
        "td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left}</style>"
        f"<h1>logsentry report</h1><p>{len(alerts)} alerts from {events} events</p>"
        "<table><tr><th>Severity</th><th>Type</th><th>Source</th><th>Count</th><th>First seen</th><th>Detail</th></tr>"
        f"{rows}</table>"
    )


def block_commands(alerts):
    """Commands to review and run by hand. Private and local addresses are never listed."""
    addresses = []
    for alert in alerts:
        if alert.severity == "medium" or alert.ip in addresses:
            continue
        try:
            if ipaddress.ip_address(alert.ip).is_global:
                addresses.append(alert.ip)
        except ValueError:
            continue
    return [f"{'ip6tables' if ':' in ip else 'iptables'} -I INPUT -s {ip} -j DROP" for ip in addresses]
