"""Scanner d'actifs réseau : découverte TCP, inventaire, diff entre scans.

Scan "connect" (socket TCP complet) : pas besoin de privilèges root,
contrairement au SYN scan. À n'utiliser que sur son propre réseau ou
avec une autorisation explicite.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389,
                5432, 5900, 6379, 8080, 8443, 27017]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}

# Ports dont l'ouverture mérite une alerte de sévérité plus élevée.
SENSITIVE_PORTS = {23: "Telnet en clair", 445: "SMB exposé", 3389: "RDP exposé",
                   5900: "VNC exposé", 6379: "Redis souvent sans mot de passe",
                   27017: "MongoDB exposé", 3306: "MySQL exposé", 5432: "PostgreSQL exposé"}


def expand_targets(target: str, max_hosts: int = 256) -> list[str]:
    """'192.168.1.10', '192.168.1.0/24' ou nom d'hôte -> liste d'IP."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    except ValueError:
        hosts = [socket.gethostbyname(target)]
    if len(hosts) > max_hosts:
        raise ValueError(f"Cible trop large : {len(hosts)} hôtes (max {max_hosts})")
    return hosts


def parse_ports(spec: str | None) -> list[int]:
    if not spec:
        return list(COMMON_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports invalides : {bad}")
    return sorted(ports)


def probe_port(ip: str, port: int, timeout: float = 0.6) -> dict | None:
    """Retourne {port, service, banner} si le port est ouvert, sinon None."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = ""
            sock.settimeout(0.4)
            try:
                data = sock.recv(256)
                banner = data.decode("utf-8", errors="replace").strip()
                banner = "".join(c for c in banner if c.isprintable())[:160]
            except (socket.timeout, OSError):
                pass
            return {"port": port, "service": SERVICE_NAMES.get(port, "inconnu"),
                    "banner": banner}
    except OSError:
        return None


def scan_host(ip: str, ports: list[int], timeout: float = 0.6,
              workers: int = 64) -> list[dict]:
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as pool:
        results = pool.map(lambda p: probe_port(ip, p, timeout), ports)
    return sorted((r for r in results if r), key=lambda r: r["port"])


def diff_ports(previous: list[dict], current: list[dict]) -> dict:
    """Compare l'état connu (DB) et le résultat d'un scan."""
    prev_open = {p["port"] for p in previous if p["state"] == "open"}
    cur_open = {p["port"] for p in current}
    return {"new": sorted(cur_open - prev_open),
            "closed": sorted(prev_open - cur_open),
            "unchanged": sorted(cur_open & prev_open)}


def run_scan(db, target: str, ports: list[int] | None = None,
             timeout: float = 0.6) -> dict:
    """Scanne, met à jour l'inventaire et génère les alertes de changement."""
    ports = ports or list(COMMON_PORTS)
    hosts = expand_targets(target)
    started = time.monotonic()
    summary = {"target": target, "hosts_scanned": len(hosts), "hosts_up": 0,
               "open_ports": 0, "alerts": [], "results": {}}
    for ip in hosts:
        found = scan_host(ip, ports, timeout)
        known = db.conn.execute("SELECT id FROM assets WHERE ip=?", (ip,)).fetchone()
        if not found and known is None:
            continue
        if found:
            summary["hosts_up"] += 1
            summary["open_ports"] += len(found)
            summary["results"][ip] = found
        asset_id = db.upsert_asset(ip)
        if known is None:
            alert_id = db.add_alert(
                "asset_new_host", "medium", f"Nouvel hôte détecté : {ip}",
                f"{len(found)} port(s) ouvert(s) : "
                + ", ".join(str(p['port']) for p in found), src_ip=ip)
            summary["alerts"].append(alert_id)
        diff = diff_ports(db.asset_ports(asset_id), found)
        by_port = {p["port"]: p for p in found}
        for port in diff["new"]:
            if known is not None:  # sur un nouvel hôte, l'alerte hôte suffit
                sensitive = SENSITIVE_PORTS.get(port)
                alert_id = db.add_alert(
                    "asset_new_port", "high" if sensitive else "medium",
                    f"Nouveau port ouvert : {ip}:{port} ({by_port[port]['service']})",
                    sensitive or "Service apparu depuis le dernier scan.",
                    src_ip=ip, context={"port": port})
                summary["alerts"].append(alert_id)
            db.upsert_port(asset_id, port, by_port[port]["service"], by_port[port]["banner"])
        for port in diff["unchanged"]:
            db.upsert_port(asset_id, port, by_port[port]["service"], by_port[port]["banner"])
        for port in diff["closed"]:
            db.close_port(asset_id, port)
            alert_id = db.add_alert(
                "asset_port_closed", "low", f"Port fermé : {ip}:{port}",
                "Le service ne répond plus depuis le dernier scan.",
                src_ip=ip, context={"port": port})
            summary["alerts"].append(alert_id)
    duration = time.monotonic() - started
    summary["duration_s"] = round(duration, 2)
    summary["scan_id"] = db.add_scan(target, summary["hosts_up"],
                                     summary["open_ports"], summary["duration_s"])
    return summary
