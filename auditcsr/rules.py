"""Moteur de détection de AuditCSR.

Les règles sont décrites dans un fichier JSON (voir rules.json à la racine)
afin de pouvoir ajuster seuils et sévérités sans toucher au code :

- ssh_bruteforce        : N échecs SSH depuis une même IP dans une fenêtre
- ssh_user_probing      : N utilisateurs invalides testés depuis une même IP
- ssh_success_after_failures : connexion réussie après des échecs répétés
- ssh_off_hours         : connexion réussie hors des heures ouvrées
- ssh_new_source_ip     : première connexion d'un utilisateur depuis une IP
"""

from __future__ import annotations

import json
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path

from .parsers import Event

DEFAULT_RULES = {
    "ssh_bruteforce": {"enabled": True, "severity": "high", "threshold": 5, "window_minutes": 10},
    "ssh_user_probing": {"enabled": True, "severity": "medium", "threshold": 4, "window_minutes": 10},
    "ssh_success_after_failures": {"enabled": True, "severity": "critical", "threshold": 3, "window_minutes": 30},
    "ssh_off_hours": {"enabled": True, "severity": "medium", "start_hour": 7, "end_hour": 20},
    "ssh_new_source_ip": {"enabled": True, "severity": "low"},
}

SEVERITIES = ("low", "medium", "high", "critical")


def load_rules(path: str | Path | None = None) -> dict:
    """Charge la configuration des règles, fusionnée avec les valeurs par défaut."""
    rules = {k: dict(v) for k, v in DEFAULT_RULES.items()}
    if path and Path(path).exists():
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for rule_id, cfg in data.get("rules", data).items():
            if rule_id in rules and isinstance(cfg, dict):
                rules[rule_id].update(cfg)
    for rule_id, cfg in rules.items():
        if cfg.get("severity") not in SEVERITIES:
            raise ValueError(f"Sévérité invalide pour {rule_id}: {cfg.get('severity')}")
    return rules


class DetectionEngine:
    """Évalue les événements un par un et produit des alertes.

    L'état (fenêtres glissantes) est en mémoire ; les IP connues par
    utilisateur sont persistées via la base pour survivre aux redémarrages.
    """

    def __init__(self, db, rules: dict | None = None):
        self.db = db
        self.rules = rules or load_rules()
        self._failures: dict[str, deque] = defaultdict(deque)   # ip -> moments
        self._invalid: dict[str, deque] = defaultdict(deque)
        self._failures_by_user_ip: dict[tuple, deque] = defaultdict(deque)
        self._alerted: set[tuple] = set()  # anti-doublon par fenêtre

    # -- helpers ---------------------------------------------------------------
    def _prune(self, dq: deque, now, window_minutes: int):
        limit = now - timedelta(minutes=window_minutes)
        while dq and dq[0] < limit:
            dq.popleft()

    def _emit(self, alerts, rule_id, title, detail, event, context=None):
        cfg = self.rules[rule_id]
        alert_id = self.db.add_alert(
            rule_id, cfg["severity"], title, detail,
            src_ip=event.src_ip, username=event.username,
            ts=event.ts, context=context or {})
        alerts.append({"id": alert_id, "rule_id": rule_id,
                       "severity": cfg["severity"], "title": title,
                       "src_ip": event.src_ip, "username": event.username})

    # -- point d'entrée ----------------------------------------------------------
    def process(self, event: Event) -> list[dict]:
        alerts: list[dict] = []
        now = event.moment
        if event.event_type in ("ssh_failed", "ssh_max_auth") and event.src_ip:
            self._on_failure(event, now, alerts)
        elif event.event_type == "ssh_invalid_user" and event.src_ip:
            self._on_invalid(event, now, alerts)
        elif event.event_type == "ssh_accepted":
            self._on_accepted(event, now, alerts)
        return alerts

    def process_many(self, events) -> list[dict]:
        out = []
        for ev in events:
            out.extend(self.process(ev))
        return out

    # -- règles ------------------------------------------------------------------
    def _on_failure(self, event, now, alerts):
        cfg = self.rules["ssh_bruteforce"]
        dq = self._failures[event.src_ip]
        dq.append(now)
        self._prune(dq, now, cfg["window_minutes"])
        self._failures_by_user_ip[(event.username, event.src_ip)].append(now)
        if cfg["enabled"] and len(dq) >= cfg["threshold"]:
            key = ("ssh_bruteforce", event.src_ip, now.strftime("%Y-%m-%dT%H"))
            if key not in self._alerted:
                self._alerted.add(key)
                self._emit(alerts, "ssh_bruteforce",
                           f"Brute-force SSH suspect depuis {event.src_ip}",
                           f"{len(dq)} échecs d'authentification en "
                           f"{cfg['window_minutes']} minutes (seuil {cfg['threshold']}).",
                           event, {"failures": len(dq)})

    def _on_invalid(self, event, now, alerts):
        cfg = self.rules["ssh_user_probing"]
        dq = self._invalid[event.src_ip]
        dq.append(now)
        self._prune(dq, now, cfg["window_minutes"])
        if cfg["enabled"] and len(dq) >= cfg["threshold"]:
            key = ("ssh_user_probing", event.src_ip, now.strftime("%Y-%m-%dT%H"))
            if key not in self._alerted:
                self._alerted.add(key)
                self._emit(alerts, "ssh_user_probing",
                           f"Énumération d'utilisateurs SSH depuis {event.src_ip}",
                           f"{len(dq)} noms d'utilisateurs invalides testés en "
                           f"{cfg['window_minutes']} minutes.",
                           event, {"invalid_users": len(dq)})

    def _on_accepted(self, event, now, alerts):
        cfg = self.rules["ssh_success_after_failures"]
        dq = self._failures_by_user_ip.get((event.username, event.src_ip), deque())
        self._prune(dq, now, cfg["window_minutes"])
        if cfg["enabled"] and len(dq) >= cfg["threshold"]:
            self._emit(alerts, "ssh_success_after_failures",
                       f"Connexion SSH réussie après échecs répétés ({event.username})",
                       f"{len(dq)} échecs puis un succès depuis {event.src_ip} : "
                       "compromission possible, à vérifier immédiatement.",
                       event, {"failures_before": len(dq)})
            dq.clear()

        cfg = self.rules["ssh_off_hours"]
        if cfg["enabled"] and not (cfg["start_hour"] <= now.hour < cfg["end_hour"]):
            self._emit(alerts, "ssh_off_hours",
                       f"Connexion SSH hors heures ouvrées ({event.username})",
                       f"Connexion à {now.strftime('%H:%M')} depuis {event.src_ip} "
                       f"(plage normale {cfg['start_hour']}h-{cfg['end_hour']}h).",
                       event)

        cfg = self.rules["ssh_new_source_ip"]
        if cfg["enabled"] and event.username and event.src_ip:
            if self.db.user_has_history(event.username) and \
                    not self.db.is_known_ip(event.username, event.src_ip):
                self._emit(alerts, "ssh_new_source_ip",
                           f"Nouvelle IP source pour {event.username}",
                           f"Première connexion de {event.username} depuis {event.src_ip}.",
                           event)
            self.db.remember_ip(event.username, event.src_ip, ts=event.ts)
