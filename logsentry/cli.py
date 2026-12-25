"""Command line interface."""

import argparse
import gzip
import sys
from pathlib import Path

from . import __version__, detectors, parsers, report


def read_lines(path):
    if path == "-":
        yield from sys.stdin
        return
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle


def build_parser():
    parser = argparse.ArgumentParser(prog="logsentry", description="Detect attacks in SSH and web server logs.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("files", nargs="+", help="log files, .gz allowed, '-' for stdin")
    parser.add_argument("--year", type=int, help="year of classic syslog lines")
    parser.add_argument("--failures", type=int, default=5)
    parser.add_argument("--window", type=int, default=300, help="seconds")
    parser.add_argument("--format", choices=["text", "json", "html"], default="text")
    parser.add_argument("-o", "--output")
    parser.add_argument("--block", action="store_true", help="print firewall commands to review")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        events = [e for f in args.files for e in parsers.parse(read_lines(f), args.year)]
        alerts = detectors.analyze(events, detectors.Settings(failures=args.failures, window=args.window))
        if args.block:
            text = "\n".join(report.block_commands(alerts))
        else:
            render = {"text": report.as_text, "json": report.as_json, "html": report.as_html}[args.format]
            text = render(alerts, len(events))
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        elif text:
            print(text)
    except (OSError, EOFError) as error:
        print(f"logsentry: {error}", file=sys.stderr)
        return 2
    if not events:
        print("logsentry: no recognised log lines", file=sys.stderr)
        return 2
    return 1 if alerts else 0
