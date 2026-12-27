import json
import tempfile
import unittest
from pathlib import Path

from auditcsr.db import Database
from auditcsr.parsers import parse_line
from auditcsr.rules import DetectionEngine, load_rules


def ev(msg, time="14:00:00", day=27):
    return parse_line(f"Dec {day} {time} srv sshd[1]: {msg}", year=2026)


class TestRules(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.engine = DetectionEngine(self.db)

    def tearDown(self):
        self.db.close()

    def test_bruteforce_triggers_at_threshold(self):
        alerts = []
        for i in range(5):
            alerts += self.engine.process(ev(
                f"Failed password for admin from 203.0.113.45 port 5100{i} ssh2",
                time=f"14:0{i}:00"))
        self.assertEqual([a["rule_id"] for a in alerts], ["ssh_bruteforce"])
        self.assertEqual(alerts[0]["severity"], "high")

    def test_bruteforce_below_threshold_silent(self):
        alerts = []
        for i in range(4):
            alerts += self.engine.process(ev(
                "Failed password for admin from 203.0.113.45 port 51000 ssh2",
                time=f"14:0{i}:00"))
        self.assertEqual(alerts, [])

    def test_bruteforce_window_expires(self):
        alerts = []
        for i in range(4):
            alerts += self.engine.process(ev(
                "Failed password for admin from 203.0.113.45 port 51000 ssh2",
                time=f"14:0{i}:00"))
        alerts += self.engine.process(ev(
            "Failed password for admin from 203.0.113.45 port 51000 ssh2", time="15:30:00"))
        self.assertEqual(alerts, [])  # fenêtre de 10 min dépassée

    def test_bruteforce_no_duplicate_alert(self):
        alerts = []
        for i in range(9):
            alerts += self.engine.process(ev(
                "Failed password for admin from 203.0.113.45 port 51000 ssh2",
                time=f"14:0{i}:00"))
        self.assertEqual(len([a for a in alerts if a["rule_id"] == "ssh_bruteforce"]), 1)

    def test_user_probing(self):
        alerts = []
        for i, user in enumerate(["admin", "oracle", "test", "pi"]):
            alerts += self.engine.process(ev(
                f"Invalid user {user} from 203.0.113.45 port 5100{i}", time=f"14:0{i}:00"))
        self.assertEqual([a["rule_id"] for a in alerts], ["ssh_user_probing"])

    def test_success_after_failures_critical(self):
        for i in range(3):
            self.engine.process(ev(
                "Failed password for moadh from 203.0.113.45 port 51000 ssh2",
                time=f"14:0{i}:00"))
        alerts = self.engine.process(ev(
            "Accepted password for moadh from 203.0.113.45 port 51200 ssh2", time="14:05:00"))
        self.assertIn("ssh_success_after_failures", [a["rule_id"] for a in alerts])
        crit = [a for a in alerts if a["rule_id"] == "ssh_success_after_failures"][0]
        self.assertEqual(crit["severity"], "critical")

    def test_off_hours_login(self):
        alerts = self.engine.process(ev(
            "Accepted publickey for moadh from 192.0.2.10 port 51234 ssh2", time="03:17:00"))
        self.assertIn("ssh_off_hours", [a["rule_id"] for a in alerts])

    def test_business_hours_no_off_hours(self):
        alerts = self.engine.process(ev(
            "Accepted publickey for moadh from 192.0.2.10 port 51234 ssh2", time="10:00:00"))
        self.assertNotIn("ssh_off_hours", [a["rule_id"] for a in alerts])

    def test_new_source_ip_after_history(self):
        self.engine.process(ev(
            "Accepted publickey for moadh from 192.0.2.10 port 51234 ssh2", time="10:00:00"))
        alerts = self.engine.process(ev(
            "Accepted publickey for moadh from 198.51.100.77 port 51234 ssh2", time="11:00:00"))
        self.assertIn("ssh_new_source_ip", [a["rule_id"] for a in alerts])

    def test_first_login_ever_no_new_ip_alert(self):
        alerts = self.engine.process(ev(
            "Accepted publickey for nouveau from 192.0.2.10 port 51234 ssh2", time="10:00:00"))
        self.assertNotIn("ssh_new_source_ip", [a["rule_id"] for a in alerts])

    def test_alerts_persisted(self):
        for i in range(5):
            self.engine.process(ev(
                "Failed password for admin from 203.0.113.45 port 51000 ssh2",
                time=f"14:0{i}:00"))
        self.assertEqual(len(self.db.list_alerts(severity="high")), 1)

    def test_load_rules_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps({"rules": {
                "ssh_bruteforce": {"threshold": 2, "severity": "critical"}}}))
            rules = load_rules(path)
        self.assertEqual(rules["ssh_bruteforce"]["threshold"], 2)
        self.assertEqual(rules["ssh_bruteforce"]["severity"], "critical")
        self.assertEqual(rules["ssh_off_hours"]["start_hour"], 7)  # défaut conservé

    def test_load_rules_invalid_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps({"rules": {"ssh_bruteforce": {"severity": "énorme"}}}))
            with self.assertRaises(ValueError):
                load_rules(path)


if __name__ == "__main__":
    unittest.main()
