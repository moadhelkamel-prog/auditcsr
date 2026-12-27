import unittest

from auditcsr.parsers import parse_line


class TestParsers(unittest.TestCase):
    def test_failed_password(self):
        ev = parse_line("Dec 27 02:14:05 srv sshd[123]: Failed password for admin "
                        "from 203.0.113.45 port 51122 ssh2", year=2026)
        self.assertEqual(ev.event_type, "ssh_failed")
        self.assertEqual(ev.username, "admin")
        self.assertEqual(ev.src_ip, "203.0.113.45")
        self.assertTrue(ev.ts.startswith("2026-12-27T02:14:05"))

    def test_failed_invalid_user(self):
        ev = parse_line("Dec 27 02:14:05 srv sshd[123]: Failed password for invalid "
                        "user oracle from 203.0.113.45 port 51122 ssh2", year=2026)
        self.assertEqual(ev.username, "oracle")

    def test_accepted_publickey(self):
        ev = parse_line("Dec 27 09:00:00 srv sshd[123]: Accepted publickey for moadh "
                        "from 192.0.2.10 port 51234 ssh2", year=2026)
        self.assertEqual(ev.event_type, "ssh_accepted")

    def test_invalid_user(self):
        ev = parse_line("Dec 27 09:00:00 srv sshd[123]: Invalid user test "
                        "from 203.0.113.45 port 51000", year=2026)
        self.assertEqual(ev.event_type, "ssh_invalid_user")
        self.assertEqual(ev.username, "test")

    def test_max_auth(self):
        ev = parse_line("Dec 27 09:00:00 srv sshd[123]: maximum authentication attempts "
                        "exceeded for admin from 203.0.113.45 port 51000 ssh2", year=2026)
        self.assertEqual(ev.event_type, "ssh_max_auth")

    def test_iso_format(self):
        ev = parse_line("2026-12-27T09:00:00+01:00 srv sshd[123]: Accepted password "
                        "for moadh from 192.0.2.10 port 51234 ssh2")
        self.assertEqual(ev.event_type, "ssh_accepted")
        self.assertIn("+01:00", ev.ts)

    def test_sudo(self):
        ev = parse_line("Dec 27 09:05:00 srv sudo:   moadh : TTY=pts/0 ; PWD=/home/moadh ; "
                        "USER=root ; COMMAND=/usr/bin/systemctl restart ssh", year=2026)
        self.assertEqual(ev.event_type, "sudo_command")
        self.assertEqual(ev.username, "moadh")

    def test_session_opened(self):
        ev = parse_line("Dec 27 09:05:00 srv systemd-logind[900]: New session 3 of user moadh.",
                        year=2026)
        self.assertIsNotNone(ev)  # ligne syslog générique acceptée

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_line("n'importe quoi"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("   "))

    def test_unknown_syslog_kept(self):
        ev = parse_line("Dec 27 09:05:00 srv cron[555]: job terminé", year=2026)
        self.assertEqual(ev.event_type, "syslog")
        self.assertEqual(ev.source, "cron")


if __name__ == "__main__":
    unittest.main()
