"""Données de démonstration synthétiques.

Génère un scénario réaliste mais entièrement fictif (IP de documentation
RFC 5737 : 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) pour découvrir
le dashboard sans superviser de vrai système. Le dashboard affiche un
bandeau « données de démonstration » quand ce mode est actif.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .parsers import parse_line
from .rules import DetectionEngine


def demo_log_lines(now: datetime | None = None) -> list[str]:
    """Journal SSH synthétique : brute-force, probing, succès suspect, nuit."""
    now = now or datetime.now(timezone.utc)
    lines: list[str] = []

    def fmt(dt, msg):
        return dt.strftime("%b %d %H:%M:%S") + f" serveur-lab sshd[4242]: {msg}"

    # Connexions normales de l'admin (heures ouvrées, IP habituelle)
    for day in range(6, 0, -1):
        dt = (now - timedelta(days=day)).replace(hour=9, minute=12, second=0)
        lines.append(fmt(dt, "Accepted publickey for moadh from 192.0.2.10 port 51234 ssh2"))
    # Énumération d'utilisateurs puis brute-force depuis une IP externe
    base = (now - timedelta(days=1)).replace(hour=14, minute=2, second=0)
    for i, user in enumerate(["admin", "oracle", "test", "ubuntu", "pi"]):
        lines.append(fmt(base + timedelta(seconds=20 * i),
                         f"Invalid user {user} from 203.0.113.45 port 510{i}0"))
    for i in range(9):
        lines.append(fmt(base + timedelta(minutes=2, seconds=15 * i),
                         f"Failed password for moadh from 203.0.113.45 port 511{i}0 ssh2"))
    # Succès après échecs : le scénario critique
    lines.append(fmt(base + timedelta(minutes=5),
                     "Accepted password for moadh from 203.0.113.45 port 51200 ssh2"))
    # Connexion nocturne depuis une nouvelle IP
    night = now.replace(hour=3, minute=17, second=0)
    lines.append(fmt(night, "Accepted publickey for moadh from 198.51.100.77 port 51300 ssh2"))
    # Quelques échecs isolés (bruit normal, sous le seuil)
    lines.append(fmt(now - timedelta(hours=2),
                     "Failed password for moadh from 192.0.2.10 port 51400 ssh2"))
    return lines


def seed_demo(db) -> dict:
    """Remplit la base avec le scénario de démonstration complet."""
    engine = DetectionEngine(db)
    events = [parse_line(line) for line in demo_log_lines()]
    events = [e for e in events if e]
    for ev in events:
        db.add_event(ev.ts, ev.source, ev.event_type, ev.username, ev.src_ip, ev.raw)
    alerts = engine.process_many(events)

    # Inventaire d'actifs fictif + deux scans pour montrer le diff
    lab_assets = [
        ("192.0.2.10", "poste-admin", [(22, "ssh", "SSH-2.0-OpenSSH_9.6")]),
        ("192.0.2.20", "serveur-web", [(22, "ssh", "SSH-2.0-OpenSSH_9.6"),
                                        (80, "http", ""), (443, "https", "")]),
        ("192.0.2.30", "base-de-donnees", [(22, "ssh", "SSH-2.0-OpenSSH_9.6"),
                                            (5432, "postgresql", "")]),
        ("192.0.2.40", "ancienne-imprimante", [(23, "telnet", ""), (80, "http", "")]),
    ]
    now = datetime.now(timezone.utc)
    for ip, hostname, ports in lab_assets:
        asset_id = db.upsert_asset(ip, hostname, ts=(now - timedelta(days=7)).isoformat())
        for port, service, banner in ports:
            db.upsert_port(asset_id, port, service, banner,
                           ts=(now - timedelta(days=7)).isoformat())
    db.add_scan("192.0.2.0/24 (démo)", 4, 8, 3.42, ts=(now - timedelta(days=7)).isoformat())
    # Deuxième scan : un port Telnet « découvert », alerté comme nouveau
    db.add_alert("asset_new_port", "high",
                 "Nouveau port ouvert : 192.0.2.40:23 (telnet)",
                 "Telnet en clair — service apparu depuis le dernier scan (démo).",
                 src_ip="192.0.2.40", ts=(now - timedelta(hours=5)).isoformat(),
                 context={"port": 23})
    db.add_scan("192.0.2.0/24 (démo)", 4, 8, 3.18, ts=(now - timedelta(hours=5)).isoformat())

    # Findings de durcissement d'exemple
    for check_id, severity, title, detail, remediation in [
        ("ssh_password_auth", "medium", "Authentification SSH par mot de passe active",
         "Les mots de passe sont vulnérables au brute-force (démo).",
         "Déployer des clés SSH puis 'PasswordAuthentication no'."),
        ("password_policy", "medium", "Expiration des mots de passe faible",
         "PASS_MAX_DAYS = 99999 (démo).", "Définir PASS_MAX_DAYS 90."),
        ("firewall", "low", "Pare-feu actif (ufw)", "Filtrage en place (démo).",
         "Aucune action."),
    ]:
        db.add_finding(check_id, severity, title, detail, remediation,
                       ts=(now - timedelta(hours=4)).isoformat())
    return {"events": len(events), "alerts": len(alerts) + 1, "assets": len(lab_assets)}
