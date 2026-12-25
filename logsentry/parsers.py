"""Turn SSH and web server log lines into events."""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import unquote_plus


@dataclass(frozen=True)
class Event:
    time: datetime
    ip: str
    kind: str  # ssh_fail, ssh_ok or http
    user: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""


SSH_PREFIX = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)|(?P<old>[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d))"
    r" \S+ sshd(?:-session)?\[\d+\]: (?P<message>.*)$"
)
SSH_FAIL = re.compile(r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>.*) from (?P<ip>[0-9a-fA-F.:]+) port \d+")
SSH_OK = re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+")
ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?:[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "[^"]*" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)


def _aware(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(text):
    """Python 3.10 only reads 3 or 6 fraction digits and offsets with a colon."""
    text = text.replace("Z", "+00:00")
    text = re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), text)
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    return _aware(datetime.fromisoformat(text))


def parse_ssh(line, year):
    prefix = SSH_PREFIX.match(line)
    if not prefix:
        return None
    message = prefix["message"]
    failed = SSH_FAIL.match(message)
    match = failed or SSH_OK.match(message)
    if not match:
        return None
    try:
        if prefix["iso"]:
            time = _iso(prefix["iso"])
        else:  # classic syslog has no year
            time = _aware(datetime.strptime(f"{year} {prefix['old']}", "%Y %b %d %H:%M:%S"))
    except ValueError:
        return None
    return Event(time, match["ip"], "ssh_fail" if failed else "ssh_ok", user=match["user"])


def parse_access(line):
    match = ACCESS.match(line)
    if not match:
        return None
    try:
        time = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return Event(time, match["ip"], "http", path=unquote_plus(match["path"]),
                 status=int(match["status"]), agent=match["agent"] or "")


def parse(lines, year=None):
    year = year or datetime.now().year
    for line in lines:
        line = line.rstrip("\r\n")
        event = parse_ssh(line, year) or parse_access(line)
        if event:
            yield event
