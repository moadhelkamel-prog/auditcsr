import os
import tempfile
import unittest
from pathlib import Path

from auditcsr import hardening


class FixtureMixin:
    def make_file(self, content, name="fixture"):
        tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=name)
        tmp.write(content)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        return tmp.name


class TestSshConfig(FixtureMixin, unittest.TestCase):
    def test_root_login_flagged(self):
        path = self.make_file("PermitRootLogin yes\nPasswordAuthentication no\nPort 2222\n")
        findings = hardening.check_ssh_config(path)
        self.assertEqual(findings[0]["check_id"], "ssh_root_login")
        self.assertEqual(findings[0]["severity"], "high")

    def test_password_auth_flagged(self):
        path = self.make_file("PermitRootLogin no\nPasswordAuthentication yes\nPort 2222\n")
        ids = [f["check_id"] for f in hardening.check_ssh_config(path)]
        self.assertIn("ssh_password_auth", ids)

    def test_hardened_config_clean(self):
        path = self.make_file("PermitRootLogin no\nPasswordAuthentication no\nPort 2222\n")
        findings = hardening.check_ssh_config(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")

    def test_missing_config(self):
        findings = hardening.check_ssh_config("/nonexistent/sshd_config")
        self.assertEqual(findings[0]["check_id"], "ssh_config")

    def test_comments_ignored(self):
        path = self.make_file("#PermitRootLogin yes\nPermitRootLogin no\n"
                              "PasswordAuthentication no\nPort 2222\n")
        ids = [f["check_id"] for f in hardening.check_ssh_config(path)]
        self.assertNotIn("ssh_root_login", ids)


class TestSystemChecks(FixtureMixin, unittest.TestCase):
    def test_uid0_extra_detected(self):
        path = self.make_file("root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n")
        findings = hardening.check_uid0_users(path)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("backdoor", findings[0]["detail"])

    def test_uid0_clean(self):
        path = self.make_file("root:x:0:0::/root:/bin/bash\nmoadh:x:1000:1000::/home/moadh:/bin/bash\n")
        self.assertEqual(hardening.check_uid0_users(path)[0]["severity"], "low")

    def test_password_policy_weak(self):
        path = self.make_file("PASS_MAX_DAYS 99999\n")
        self.assertEqual(hardening.check_password_policy(path)[0]["severity"], "medium")

    def test_password_policy_ok(self):
        path = self.make_file("PASS_MAX_DAYS 90\n")
        self.assertEqual(hardening.check_password_policy(path)[0]["severity"], "low")

    def test_shadow_world_readable(self):
        path = self.make_file("root:!:19000:0:99999:7:::\n")
        os.chmod(path, 0o644)
        self.assertEqual(hardening.check_shadow_perms(path)[0]["severity"], "critical")

    def test_shadow_locked_down(self):
        path = self.make_file("root:!:19000:0:99999:7:::\n")
        os.chmod(path, 0o640)
        self.assertEqual(hardening.check_shadow_perms(path)[0]["severity"], "low")

    def test_world_writable_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "danger"
            target.write_text("x")
            os.chmod(target, 0o666)
            findings = hardening.check_world_writable((tmp,))
        self.assertEqual(findings[0]["severity"], "high")

    def test_listening_ports_risky(self):
        # /proc/net/tcp : port 23 = 0x17, état LISTEN = 0A
        path = self.make_file(
            "  sl  local_address rem_address   st\n"
            "   0: 00000000:0017 00000000:0000 0A\n")
        findings = hardening.check_listening_ports(path)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("23", findings[0]["detail"])

    def test_every_finding_has_remediation(self):
        for finding in hardening.run_audit():
            self.assertTrue(finding["remediation"])
            self.assertIn(finding["severity"], ("low", "medium", "high", "critical"))


if __name__ == "__main__":
    unittest.main()
