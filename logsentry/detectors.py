"""Attack detection over a list of events."""

import re
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import timedelta


@dataclass(frozen=True)
class Alert:
    severity: str
    kind: str
    ip: str
    count: int
    first: str
    last: str
    detail: str

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class Settings:
    failures: int = 5
    window: int = 300  # seconds
    spray_users: int = 5
    not_found: int = 20


SIGNATURES = (
    ("sql-injection", "high", re.compile(r"(?i)(\bunion\b.{0,40}\bselect\b|\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1|\bsleep\(\d|information_schema)")),
    ("path-traversal", "high", re.compile(r"(?i)(\.\./\.\./|/etc/passwd|win\.ini)")),
    ("xss", "medium", re.compile(r"(?i)(<script\b|javascript:|onerror\s*=)")),
    ("sensitive-file", "medium", re.compile(r"(?i)/(\.env|\.git/|wp-config\.php|id_rsa|\.aws/credentials)")),
)
SCANNERS = re.compile(r"(?i)\b(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab)\b")


def _alert(severity, kind, ip, events, detail):
    return Alert(severity, kind, ip, len(events), events[0].time.isoformat(),
                 events[-1].time.isoformat(), detail)


def _peak(events, seconds):
    """Largest number of events inside any sliding time window."""
    window, best = deque(), []
    for event in events:
        window.append(event)
        while event.time - window[0].time > timedelta(seconds=seconds):
            window.popleft()
        if len(window) > len(best):
            best = list(window)
    return best


def analyze(events, settings=Settings()):
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)

    alerts = []
    for ip, items in by_ip.items():
        items.sort(key=lambda e: e.time)
        failures = [e for e in items if e.kind == "ssh_fail"]
        burst = _peak(failures, settings.window)
        if len(burst) >= settings.failures:
            alerts.append(_alert("high", "ssh-brute-force", ip, burst,
                                 f"{len(burst)} failed logins within {settings.window}s"))
        users = {e.user for e in failures}
        if len(users) >= settings.spray_users:
            alerts.append(_alert("medium", "password-spraying", ip, failures, f"{len(users)} different user names"))

        # The one that matters most: the guessing worked.
        for success in (e for e in items if e.kind == "ssh_ok"):
            before = [e for e in failures if timedelta(0) <= success.time - e.time <= timedelta(seconds=settings.window)]
            if len(before) >= settings.failures:
                alerts.append(_alert("critical", "login-after-brute-force", ip, before + [success],
                                     f"user '{success.user}' logged in after {len(before)} failures"))
                break

        web = [e for e in items if e.kind == "http"]
        for name, severity, pattern in SIGNATURES:
            hits = [e for e in web if pattern.search(e.path)]
            if hits:
                served = any(200 <= e.status < 300 for e in hits)
                detail = hits[0].path[:80] + (" (server answered 2xx: check it)" if served else "")
                alerts.append(_alert(severity, name, ip, hits, detail))
        tools = [e for e in web if SCANNERS.search(e.agent)]
        if tools:
            alerts.append(_alert("medium", "scanner-tool", ip, tools, SCANNERS.search(tools[0].agent)[1].lower()))
        missing = _peak([e for e in web if e.status == 404], settings.window)
        if len(missing) >= settings.not_found:
            alerts.append(_alert("medium", "directory-scan", ip, missing,
                                 f"{len(missing)} not found within {settings.window}s"))

    rank = {"critical": 0, "high": 1, "medium": 2}
    return sorted(alerts, key=lambda a: (rank[a.severity], -a.count, a.ip, a.kind))
