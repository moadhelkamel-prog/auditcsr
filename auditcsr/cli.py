"""Interface en ligne de commande AuditCSR.

Exemples :
    auditcsr demo                       # base de démonstration + dashboard
    auditcsr ingest /var/log/auth.log   # ingère un journal SSH
    auditcsr scan 192.168.1.0/24        # inventaire réseau + diff
    auditcsr audit                      # durcissement Linux (lecture seule)
    auditcsr serve --port 8765          # dashboard web
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .dashboard import serve
from .db import Database
from .demo import seed_demo
from .hardening import run_audit
from .parsers import parse_file
from .rules import DetectionEngine, load_rules
from .scanner import parse_ports, run_scan

SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def _db(args) -> Database:
    return Database(args.db)


def cmd_ingest(args) -> int:
    db = _db(args)
    engine = DetectionEngine(db, load_rules(args.rules))
    events = parse_file(args.logfile, year=args.year)
    for ev in events:
        db.add_event(ev.ts, ev.source, ev.event_type, ev.username, ev.src_ip, ev.raw)
    alerts = engine.process_many(events)
    print(f"{len(events)} événements ingérés, {len(alerts)} alerte(s) générée(s).")
    for a in alerts:
        print(f"  {SEVERITY_ICON[a['severity']]} [{a['severity']}] {a['title']}")
    return 0


def cmd_scan(args) -> int:
    db = _db(args)
    summary = run_scan(db, args.target, parse_ports(args.ports), timeout=args.timeout)
    print(f"Scan {args.target} : {summary['hosts_up']}/{summary['hosts_scanned']} hôte(s) "
          f"actif(s), {summary['open_ports']} port(s) ouvert(s), "
          f"{len(summary['alerts'])} alerte(s) de changement, {summary['duration_s']} s.")
    for ip, ports in summary["results"].items():
        listing = ", ".join(f"{p['port']}/{p['service']}" for p in ports)
        print(f"  {ip} : {listing}")
    return 0


def cmd_audit(args) -> int:
    db = _db(args)
    findings = run_audit(db)
    for f in findings:
        print(f"{SEVERITY_ICON[f['severity']]} [{f['severity']}] {f['title']}")
        print(f"   {f['detail']}")
        if f["severity"] in ("medium", "high", "critical"):
            print(f"   → {f['remediation']}")
    return 0


def cmd_serve(args) -> int:
    serve(_db(args), host=args.host, port=args.port, demo=args.demo)
    return 0


def cmd_demo(args) -> int:
    db = Database(":memory:") if args.memory else _db(args)
    result = seed_demo(db)
    print(f"Démo prête : {result['events']} événements, {result['alerts']} alertes, "
          f"{result['assets']} actifs (données synthétiques).")
    serve(db, host=args.host, port=args.port, demo=True)
    return 0


def cmd_alerts(args) -> int:
    db = _db(args)
    alerts = db.list_alerts(severity=args.severity, status=args.status)
    if args.json:
        print(json.dumps(alerts, ensure_ascii=False, indent=2))
    else:
        for a in alerts:
            print(f"{SEVERITY_ICON[a['severity']]} #{a['id']} [{a['severity']}] "
                  f"{a['title']} ({a['status']})")
        print(f"{len(alerts)} alerte(s).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditcsr",
        description="AuditCSR — mini plateforme de supervision de sécurité "
                    "pour petit réseau / lab (projet personnel).")
    parser.add_argument("--db", default="auditcsr.db",
                        help="chemin de la base SQLite (défaut : auditcsr.db)")
    parser.add_argument("--version", action="version", version=f"auditcsr {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest", help="ingérer un journal SSH/syslog")
    p.add_argument("logfile")
    p.add_argument("--rules", default="rules.json", help="configuration des règles JSON")
    p.add_argument("--year", type=int, default=None,
                   help="année des logs au format syslog classique")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("scan", help="scanner un hôte ou un sous-réseau (son propre réseau !)")
    p.add_argument("target", help="IP, CIDR (ex. 192.168.1.0/24) ou nom d'hôte")
    p.add_argument("--ports", default=None, help="ex. 22,80,443 ou 1-1024")
    p.add_argument("--timeout", type=float, default=0.6)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("audit", help="audit de durcissement Linux (lecture seule)")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("serve", help="lancer le dashboard web")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--demo", action="store_true", help="bandeau données de démonstration")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("demo", help="données synthétiques + dashboard")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--memory", action="store_true", help="base en mémoire uniquement")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("alerts", help="lister les alertes")
    p.add_argument("--severity", choices=["low", "medium", "high", "critical"], default=None)
    p.add_argument("--status", choices=["open", "acknowledged", "closed"], default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_alerts)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
