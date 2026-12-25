import unittest
from pathlib import Path

from logsentry import detectors, parsers, report

SAMPLE = Path(__file__).parent.parent / "sample"


def load(name):
    return list(parsers.parse((SAMPLE / name).read_text().splitlines(), year=2026))


class DetectionTests(unittest.TestCase):
    def test_brute_force_then_login_is_critical(self):
        alerts = detectors.analyze(load("auth.log"))
        self.assertEqual(alerts[0].kind, "login-after-brute-force")
        self.assertEqual({a.kind for a in alerts}, {"login-after-brute-force", "ssh-brute-force", "password-spraying"})
        self.assertEqual({a.ip for a in alerts}, {"45.33.32.156"})

    def test_web_attacks(self):
        kinds = {a.kind for a in detectors.analyze(load("access.log"))}
        self.assertEqual(kinds, {"sql-injection", "path-traversal", "scanner-tool", "directory-scan"})

    def test_slow_failures_are_not_a_burst(self):
        lines = [f"Dec 25 1{i}:00:00 h sshd[1]: Failed password for root from 45.33.32.156 port 1 ssh2" for i in range(6)]
        self.assertEqual(detectors.analyze(parsers.parse(lines, 2026)), [])

    def test_user_name_cannot_forge_the_source_address(self):
        line = "Dec 25 10:00:00 h sshd[1]: Failed password for invalid user a from 8.8.8.8 port 1 from 45.33.32.156 port 2 ssh2"
        self.assertEqual(next(parsers.parse([line], 2026)).ip, "45.33.32.156")

    def test_iso_timestamps(self):
        line = "2026-12-25T10:00:00.5+01:00 h sshd-session[1]: Accepted password for a from ::1 port 1 ssh2"
        self.assertEqual(next(parsers.parse([line])).kind, "ssh_ok")

    def test_html_is_escaped(self):
        line = '45.33.32.156 - - [25/Dec/2026:10:00:00 +0100] "GET /?q=<script>x</script> HTTP/1.1" 200 1 "-" "a"'
        page = report.as_html(detectors.analyze(parsers.parse([line])), 1)
        self.assertNotIn("<script>", page)

    def test_private_addresses_are_never_blocked(self):
        lines = [f"Dec 25 10:00:0{i} h sshd[1]: Failed password for root from 192.168.1.5 port 1 ssh2" for i in range(6)]
        self.assertEqual(report.block_commands(detectors.analyze(parsers.parse(lines, 2026))), [])


if __name__ == "__main__":
    unittest.main()
