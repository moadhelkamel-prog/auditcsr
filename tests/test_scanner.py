import socket
import threading
import unittest

from auditcsr.db import Database
from auditcsr.scanner import (diff_ports, expand_targets, parse_ports,
                              probe_port, run_scan, scan_host)


class LocalServer:
    """Serveur TCP éphémère avec bannière, pour tester le scanner en réel."""

    def __enter__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.alive = True
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def _serve(self):
        while self.alive:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.sendall(b"SSH-2.0-TestServer\r\n")

    def __exit__(self, *exc):
        self.alive = False
        self.thread.join(timeout=2)
        self.sock.close()


class TestScannerHelpers(unittest.TestCase):
    def test_expand_single_ip(self):
        self.assertEqual(expand_targets("192.0.2.10"), ["192.0.2.10"])

    def test_expand_cidr(self):
        hosts = expand_targets("192.0.2.0/30")
        self.assertEqual(hosts, ["192.0.2.1", "192.0.2.2"])

    def test_expand_too_large(self):
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/16")

    def test_parse_ports_list_and_range(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_parse_ports_default(self):
        self.assertIn(22, parse_ports(None))

    def test_parse_ports_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_diff_ports(self):
        previous = [{"port": 22, "state": "open"}, {"port": 80, "state": "open"},
                    {"port": 443, "state": "closed"}]
        current = [{"port": 22}, {"port": 443}, {"port": 8080}]
        diff = diff_ports(previous, current)
        self.assertEqual(diff["new"], [443, 8080])
        self.assertEqual(diff["closed"], [80])
        self.assertEqual(diff["unchanged"], [22])


class TestScannerLive(unittest.TestCase):
    def test_probe_open_port_with_banner(self):
        with LocalServer() as server:
            result = probe_port("127.0.0.1", server.port, timeout=1.0)
        self.assertIsNotNone(result)
        self.assertIn("TestServer", result["banner"])

    def test_probe_closed_port(self):
        with LocalServer() as server:
            port = server.port
        self.assertIsNone(probe_port("127.0.0.1", port, timeout=0.5))

    def test_scan_host_finds_open(self):
        with LocalServer() as server:
            found = scan_host("127.0.0.1", [server.port], timeout=1.0)
        self.assertEqual([p["port"] for p in found], [server.port])

    def test_run_scan_inventory_and_diff_alerts(self):
        db = Database(":memory:")
        with LocalServer() as server:
            first = run_scan(db, "127.0.0.1", ports=[server.port], timeout=1.0)
            self.assertEqual(first["hosts_up"], 1)
            rules = [a["rule_id"] for a in db.list_alerts()]
            self.assertIn("asset_new_host", rules)
            # Deuxième scan identique : aucun nouvel événement
            second = run_scan(db, "127.0.0.1", ports=[server.port], timeout=1.0)
            self.assertEqual(second["alerts"], [])
            assets = db.list_assets()
            self.assertEqual(len(assets), 1)
            self.assertEqual(assets[0]["ports"][0]["port"], server.port)
        # Serveur arrêté : le port doit être détecté fermé
        third = run_scan(db, "127.0.0.1", ports=[server.port], timeout=0.5)
        self.assertEqual(third["hosts_up"], 0)  # plus aucun port ouvert
        db.close()


if __name__ == "__main__":
    unittest.main()
