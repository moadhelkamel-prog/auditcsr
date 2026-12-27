import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from auditcsr import dashboard
from auditcsr.db import Database
from auditcsr.demo import seed_demo


class TestDatabase(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")

    def tearDown(self):
        self.db.close()

    def test_alert_crud_and_filters(self):
        self.db.add_alert("r1", "high", "Alerte haute", src_ip="203.0.113.45")
        self.db.add_alert("r2", "low", "Alerte basse")
        self.assertEqual(len(self.db.list_alerts()), 2)
        self.assertEqual(len(self.db.list_alerts(severity="high")), 1)
        alert_id = self.db.list_alerts(severity="high")[0]["id"]
        self.assertTrue(self.db.set_alert_status(alert_id, "acknowledged"))
        self.assertEqual(len(self.db.list_alerts(status="open")), 1)

    def test_stats_and_severity_counts(self):
        self.db.add_alert("r1", "critical", "Critique")
        self.db.add_alert("r2", "critical", "Critique 2")
        stats = self.db.stats()
        self.assertEqual(stats["by_severity"]["critical"], 2)
        self.assertEqual(stats["alerts_open"], 2)

    def test_asset_ports_lifecycle(self):
        asset_id = self.db.upsert_asset("192.0.2.20", "serveur-web")
        self.db.upsert_port(asset_id, 443, "https", "")
        self.db.upsert_port(asset_id, 22, "ssh", "SSH-2.0-OpenSSH")
        assets = self.db.list_assets()
        self.assertEqual([p["port"] for p in assets[0]["ports"]], [22, 443])
        self.db.close_port(asset_id, 22)
        self.assertEqual([p["port"] for p in self.db.list_assets()[0]["ports"]], [443])

    def test_known_ips(self):
        self.assertFalse(self.db.user_has_history("moadh"))
        self.db.remember_ip("moadh", "192.0.2.10")
        self.assertTrue(self.db.is_known_ip("moadh", "192.0.2.10"))
        self.assertFalse(self.db.is_known_ip("moadh", "198.51.100.77"))


class TestDashboard(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        seed_demo(self.db)

    def tearDown(self):
        self.db.close()

    def test_demo_seed_creates_alerts_and_assets(self):
        stats = self.db.stats()
        self.assertGreaterEqual(stats["alerts_total"], 4)
        self.assertEqual(stats["assets"], 4)
        rules = {a["rule_id"] for a in self.db.list_alerts()}
        self.assertIn("ssh_bruteforce", rules)
        self.assertIn("ssh_success_after_failures", rules)

    def test_overview_renders_cards_and_charts(self):
        page = dashboard.render_overview(self.db, demo=True)
        self.assertIn("données synthétiques", page)
        self.assertIn("Alertes ouvertes", page)
        self.assertIn("<svg", page)

    def test_alerts_page_filter(self):
        page = dashboard.render_alerts(self.db, severity="critical")
        self.assertIn("Critique", page)

    def test_assets_and_scans_pages(self):
        self.assertIn("serveur-web", dashboard.render_assets(self.db))
        self.assertIn("192.0.2.0/24", dashboard.render_scans(self.db))
        self.assertIn("PASS_MAX_DAYS", dashboard.render_findings(self.db))

    def test_xss_escaped(self):
        self.db.add_alert("x", "low", "<script>alert(1)</script>")
        page = dashboard.render_alerts(self.db)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_http_endpoints(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     dashboard.make_handler(self.db, demo=True))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with urllib.request.urlopen(base + "/healthz") as resp:
                self.assertEqual(json.load(resp)["status"], "ok")
            with urllib.request.urlopen(base + "/api/stats") as resp:
                self.assertGreaterEqual(json.load(resp)["assets"], 4)
            with urllib.request.urlopen(base + "/") as resp:
                self.assertIn("AuditCSR", resp.read().decode())
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/inexistant")
            self.assertEqual(ctx.exception.code, 404)
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
