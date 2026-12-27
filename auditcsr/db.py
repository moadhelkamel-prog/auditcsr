"""Couche de persistance SQLite de AuditCSR.

Toutes les données (événements, alertes, actifs, scans, findings) vivent
dans une seule base SQLite : aucun serveur de base de données à installer,
ce qui rend la plateforme utilisable sur un petit serveur ou un Raspberry Pi.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT,
    src_ip TEXT,
    raw TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    src_ip TEXT,
    username TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed')),
    context TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    hostname TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS asset_ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    port INTEGER NOT NULL,
    service TEXT,
    banner TEXT,
    state TEXT NOT NULL DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(asset_id, port)
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    target TEXT NOT NULL,
    hosts_up INTEGER NOT NULL DEFAULT 0,
    open_ports INTEGER NOT NULL DEFAULT 0,
    duration_s REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    check_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS known_ips (
    username TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (username, src_ip)
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip, event_type);
"""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Database:
    """Petit wrapper SQLite avec les requêtes utilisées par la plateforme."""

    def __init__(self, path: str | Path = "auditcsr.db"):
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # -- événements & alertes -------------------------------------------------
    def add_event(self, ts, source, event_type, username, src_ip, raw) -> int:
        cur = self.conn.execute(
            "INSERT INTO events(ts,source,event_type,username,src_ip,raw) VALUES(?,?,?,?,?,?)",
            (ts, source, event_type, username, src_ip, raw),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def add_alert(self, rule_id, severity, title, detail="", src_ip=None,
                  username=None, ts=None, context=None) -> int:
        cur = self.conn.execute(
            "INSERT INTO alerts(ts,rule_id,severity,title,detail,src_ip,username,context)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ts or utcnow_iso(), rule_id, severity, title, detail, src_ip,
             username, json.dumps(context or {}, ensure_ascii=False)),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_alerts(self, severity=None, status=None, limit=200):
        sql = "SELECT * FROM alerts WHERE 1=1"
        args: list = []
        if severity:
            sql += " AND severity=?"; args.append(severity)
        if status:
            sql += " AND status=?"; args.append(status)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"; args.append(limit)
        return [dict(r) for r in self.conn.execute(sql, args)]

    def set_alert_status(self, alert_id: int, status: str) -> bool:
        cur = self.conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        self.conn.commit()
        return cur.rowcount > 0

    def alerts_by_severity(self) -> dict:
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) c FROM alerts WHERE status='open' GROUP BY severity")
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in rows:
            out[r["severity"]] = r["c"]
        return out

    def alerts_per_day(self, days=14):
        rows = self.conn.execute(
            "SELECT substr(ts,1,10) d, COUNT(*) c FROM alerts GROUP BY d ORDER BY d DESC LIMIT ?",
            (days,))
        return [(r["d"], r["c"]) for r in reversed(rows.fetchall())]

    # -- actifs & scans --------------------------------------------------------
    def upsert_asset(self, ip, hostname=None, ts=None) -> int:
        ts = ts or utcnow_iso()
        self.conn.execute(
            "INSERT INTO assets(ip,hostname,first_seen,last_seen) VALUES(?,?,?,?)"
            " ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen,"
            " hostname=COALESCE(excluded.hostname, assets.hostname)",
            (ip, hostname, ts, ts))
        self.conn.commit()
        row = self.conn.execute("SELECT id FROM assets WHERE ip=?", (ip,)).fetchone()
        return int(row["id"])

    def asset_ports(self, asset_id: int):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM asset_ports WHERE asset_id=? ORDER BY port", (asset_id,))]

    def upsert_port(self, asset_id, port, service=None, banner=None, ts=None):
        ts = ts or utcnow_iso()
        self.conn.execute(
            "INSERT INTO asset_ports(asset_id,port,service,banner,state,first_seen,last_seen)"
            " VALUES(?,?,?,?,'open',?,?)"
            " ON CONFLICT(asset_id,port) DO UPDATE SET service=excluded.service,"
            " banner=excluded.banner, state='open', last_seen=excluded.last_seen",
            (asset_id, port, service, banner, ts, ts))
        self.conn.commit()

    def close_port(self, asset_id, port, ts=None):
        self.conn.execute(
            "UPDATE asset_ports SET state='closed', last_seen=? WHERE asset_id=? AND port=?",
            (ts or utcnow_iso(), asset_id, port))
        self.conn.commit()

    def list_assets(self):
        assets = [dict(r) for r in self.conn.execute("SELECT * FROM assets ORDER BY ip")]
        for a in assets:
            a["ports"] = [p for p in self.asset_ports(a["id"]) if p["state"] == "open"]
        return assets

    def add_scan(self, target, hosts_up, open_ports, duration_s, ts=None) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans(ts,target,hosts_up,open_ports,duration_s) VALUES(?,?,?,?,?)",
            (ts or utcnow_iso(), target, hosts_up, open_ports, duration_s))
        self.conn.commit()
        return int(cur.lastrowid)

    def list_scans(self, limit=50):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM scans ORDER BY ts DESC, id DESC LIMIT ?", (limit,))]

    # -- findings & IP connues --------------------------------------------------
    def add_finding(self, check_id, severity, title, detail, remediation, ts=None) -> int:
        cur = self.conn.execute(
            "INSERT INTO findings(ts,check_id,severity,title,detail,remediation) VALUES(?,?,?,?,?,?)",
            (ts or utcnow_iso(), check_id, severity, title, detail, remediation))
        self.conn.commit()
        return int(cur.lastrowid)

    def list_findings(self, limit=200):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM findings ORDER BY ts DESC, id DESC LIMIT ?", (limit,))]

    def is_known_ip(self, username, src_ip) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM known_ips WHERE username=? AND src_ip=?",
            (username, src_ip)).fetchone() is not None

    def remember_ip(self, username, src_ip, ts=None):
        self.conn.execute(
            "INSERT OR IGNORE INTO known_ips(username,src_ip,first_seen) VALUES(?,?,?)",
            (username, src_ip, ts or utcnow_iso()))
        self.conn.commit()

    def user_has_history(self, username) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM known_ips WHERE username=? LIMIT 1", (username,)).fetchone() is not None

    def stats(self) -> dict:
        q = lambda sql: self.conn.execute(sql).fetchone()[0]
        last = self.conn.execute("SELECT ts FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "alerts_open": q("SELECT COUNT(*) FROM alerts WHERE status='open'"),
            "alerts_total": q("SELECT COUNT(*) FROM alerts"),
            "assets": q("SELECT COUNT(*) FROM assets"),
            "open_ports": q("SELECT COUNT(*) FROM asset_ports WHERE state='open'"),
            "events": q("SELECT COUNT(*) FROM events"),
            "findings_open": q("SELECT COUNT(*) FROM findings WHERE status='open'"),
            "last_scan": last["ts"] if last else None,
            "by_severity": self.alerts_by_severity(),
        }
