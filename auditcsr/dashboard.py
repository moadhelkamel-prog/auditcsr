"""Dashboard web de AuditCSR (bibliothèque standard uniquement).

Serveur HTTP intégré, rendu HTML côté serveur, graphiques en SVG inline
générés depuis les vraies données SQLite. Aucun CDN, aucun JavaScript
externe : la page fonctionne hors-ligne, ce qui convient à un lab isolé.
"""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SEVERITY_COLORS = {"critical": "#e5484d", "high": "#f76b15",
                   "medium": "#ffb224", "low": "#46a758"}
SEVERITY_FR = {"critical": "Critique", "high": "Haute",
               "medium": "Moyenne", "low": "Basse"}

CSS = """
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;
background:#0b1220;color:#e6edf3}
header{display:flex;align-items:center;gap:14px;padding:16px 28px;background:#0f1a2e;
border-bottom:1px solid #1e2c47;position:sticky;top:0}
.logo{font-size:22px;font-weight:800;letter-spacing:.4px}.logo span{color:#2dd4bf}
nav a{color:#9fb3c8;text-decoration:none;margin-right:18px;font-size:14px}
nav a:hover{color:#2dd4bf}main{max-width:1180px;margin:0 auto;padding:26px 28px 60px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:26px}
.card{background:#111c31;border:1px solid #1e2c47;border-radius:14px;padding:18px}
.card .num{font-size:32px;font-weight:800}.card .lbl{color:#9fb3c8;font-size:13px;margin-top:4px}
h2{font-size:17px;margin:28px 0 12px}table{width:100%;border-collapse:collapse;background:#111c31;
border:1px solid #1e2c47;border-radius:12px;overflow:hidden;font-size:13.5px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #1a2742;vertical-align:top}
th{color:#9fb3c8;font-weight:600;background:#0f1a2e}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:700;color:#0b1220}
.muted{color:#9fb3c8}.demo{background:#3a2b07;border:1px solid #8a6d1a;color:#ffd97a;
padding:10px 16px;border-radius:10px;margin-bottom:20px;font-size:14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:820px){.grid2{grid-template-columns:1fr}}
.filters a{color:#9fb3c8;margin-right:12px;font-size:13px}.filters a.on{color:#2dd4bf;font-weight:700}
code{background:#0f1a2e;padding:1px 6px;border-radius:6px}
"""


def _esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#888")
    return (f'<span class="badge" style="background:{color}">'
            f'{SEVERITY_FR.get(severity, severity)}</span>')


def severity_chart(by_severity: dict) -> str:
    """Barres horizontales SVG des alertes ouvertes par sévérité."""
    total = max(1, sum(by_severity.values()))
    rows, y = [], 8
    for sev in ("critical", "high", "medium", "low"):
        n = by_severity.get(sev, 0)
        width = int(300 * n / total)
        rows.append(
            f'<text x="0" y="{y + 13}" fill="#9fb3c8" font-size="12">{SEVERITY_FR[sev]}</text>'
            f'<rect x="78" y="{y}" width="{width}" height="16" rx="4" fill="{SEVERITY_COLORS[sev]}"/>'
            f'<text x="{86 + width}" y="{y + 13}" fill="#e6edf3" font-size="12">{n}</text>')
        y += 26
    return f'<svg width="460" height="{y}" role="img" aria-label="Alertes par sévérité">{"".join(rows)}</svg>'


def daily_chart(per_day: list[tuple]) -> str:
    """Histogramme SVG des alertes par jour."""
    if not per_day:
        return '<p class="muted">Aucune alerte pour le moment.</p>'
    peak = max(c for _, c in per_day) or 1
    bar_w, gap, height = 26, 8, 120
    width = len(per_day) * (bar_w + gap)
    bars = []
    for i, (day, count) in enumerate(per_day):
        h = int(height * count / peak)
        x = i * (bar_w + gap)
        bars.append(
            f'<rect x="{x}" y="{height - h}" width="{bar_w}" height="{h}" rx="3" fill="#2dd4bf"/>'
            f'<text x="{x + 2}" y="{height + 14}" fill="#9fb3c8" font-size="9">{day[8:10]}/{day[5:7]}</text>'
            f'<text x="{x + 6}" y="{height - h - 4}" fill="#e6edf3" font-size="10">{count}</text>')
    return (f'<svg width="{width}" height="{height + 20}" role="img" '
            f'aria-label="Alertes par jour">{"".join(bars)}</svg>')


def _layout(title: str, body: str, demo: bool = False) -> str:
    banner = ('<div class="demo">⚠ Mode démonstration — données synthétiques '
              'de démonstration, aucun système réel supervisé.</div>') if demo else ""
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(title)} — AuditCSR</title><style>{CSS}</style></head><body>
<header><div class="logo">🛡 Audit<span>CSR</span></div>
<nav><a href="/">Vue d'ensemble</a><a href="/alerts">Alertes</a>
<a href="/assets">Actifs</a><a href="/scans">Scans</a><a href="/findings">Durcissement</a></nav></header>
<main>{banner}{body}</main></body></html>"""


def render_overview(db, demo=False) -> str:
    s = db.stats()
    cards = "".join(
        f'<div class="card"><div class="num">{value}</div><div class="lbl">{label}</div></div>'
        for value, label in [
            (s["alerts_open"], "Alertes ouvertes"),
            (s["by_severity"]["critical"] + s["by_severity"]["high"], "Critiques + hautes"),
            (s["assets"], "Actifs inventoriés"),
            (s["open_ports"], "Ports ouverts connus"),
            (s["events"], "Événements ingérés"),
            (s["findings_open"], "Findings de durcissement"),
        ])
    recent = db.list_alerts(limit=8)
    rows = "".join(
        f"<tr><td>{_badge(a['severity'])}</td><td>{_esc(a['title'])}</td>"
        f"<td class='muted'>{_esc(a['ts'][:16].replace('T', ' '))}</td>"
        f"<td>{_esc(a['src_ip'] or '—')}</td></tr>" for a in recent)
    body = f"""<div class="cards">{cards}</div>
<div class="grid2">
<div class="card"><h2>Alertes ouvertes par sévérité</h2>{severity_chart(s['by_severity'])}</div>
<div class="card"><h2>Alertes par jour</h2>{daily_chart(db.alerts_per_day())}</div>
</div>
<h2>Dernières alertes</h2>
<table><tr><th>Sévérité</th><th>Titre</th><th>Date</th><th>IP source</th></tr>{rows}</table>
<p class="muted">Dernier scan réseau : {_esc(s['last_scan'] or 'aucun')}</p>"""
    return _layout("Vue d'ensemble", body, demo)


def render_alerts(db, severity=None, demo=False) -> str:
    alerts = db.list_alerts(severity=severity)
    links = " ".join(
        f'<a class="{"on" if severity == sev else ""}" href="/alerts'
        f'{"?severity=" + sev if sev else ""}">{label}</a>'
        for sev, label in [(None, "Toutes"), ("critical", "Critiques"),
                           ("high", "Hautes"), ("medium", "Moyennes"), ("low", "Basses")])
    rows = "".join(
        f"<tr><td>{_badge(a['severity'])}</td><td><strong>{_esc(a['title'])}</strong>"
        f"<br><span class='muted'>{_esc(a['detail'])}</span></td>"
        f"<td><code>{_esc(a['rule_id'])}</code></td>"
        f"<td>{_esc(a['src_ip'] or '—')}</td><td>{_esc(a['username'] or '—')}</td>"
        f"<td class='muted'>{_esc(a['ts'][:16].replace('T', ' '))}</td>"
        f"<td>{_esc(a['status'])}</td></tr>" for a in alerts)
    body = f"""<h2>Alertes ({len(alerts)})</h2><p class="filters">{links}</p>
<table><tr><th>Sévérité</th><th>Alerte</th><th>Règle</th><th>IP</th>
<th>Utilisateur</th><th>Date</th><th>Statut</th></tr>{rows}</table>"""
    return _layout("Alertes", body, demo)


def render_assets(db, demo=False) -> str:
    rows = ""
    for asset in db.list_assets():
        ports = ", ".join(
            f"<code>{p['port']}/{_esc(p['service'] or '?')}</code>" for p in asset["ports"])
        rows += (f"<tr><td><strong>{_esc(asset['ip'])}</strong></td>"
                 f"<td>{_esc(asset['hostname'] or '—')}</td><td>{ports or '—'}</td>"
                 f"<td class='muted'>{_esc(asset['first_seen'][:10])}</td>"
                 f"<td class='muted'>{_esc(asset['last_seen'][:16].replace('T', ' '))}</td></tr>")
    body = f"""<h2>Inventaire des actifs</h2>
<table><tr><th>IP</th><th>Nom d'hôte</th><th>Ports ouverts</th>
<th>Premier vu</th><th>Dernier vu</th></tr>{rows}</table>"""
    return _layout("Actifs", body, demo)


def render_scans(db, demo=False) -> str:
    rows = "".join(
        f"<tr><td class='muted'>{_esc(s['ts'][:16].replace('T', ' '))}</td>"
        f"<td><code>{_esc(s['target'])}</code></td><td>{s['hosts_up']}</td>"
        f"<td>{s['open_ports']}</td><td>{s['duration_s']} s</td></tr>"
        for s in db.list_scans())
    body = f"""<h2>Historique des scans</h2>
<table><tr><th>Date</th><th>Cible</th><th>Hôtes actifs</th>
<th>Ports ouverts</th><th>Durée</th></tr>{rows}</table>"""
    return _layout("Scans", body, demo)


def render_findings(db, demo=False) -> str:
    rows = "".join(
        f"<tr><td>{_badge(f['severity'])}</td><td><strong>{_esc(f['title'])}</strong>"
        f"<br><span class='muted'>{_esc(f['detail'])}</span></td>"
        f"<td>{_esc(f['remediation'])}</td>"
        f"<td class='muted'>{_esc(f['ts'][:10])}</td></tr>"
        for f in db.list_findings())
    body = f"""<h2>Findings de durcissement Linux</h2>
<table><tr><th>Sévérité</th><th>Constat</th><th>Remédiation</th><th>Date</th></tr>{rows}</table>"""
    return _layout("Durcissement", body, demo)


def make_handler(db, demo=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence les logs HTTP
            pass

        def _send(self, body: str, content_type="text/html; charset=utf-8", status=200):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            path = parsed.path.rstrip("/") or "/"
            if path == "/":
                self._send(render_overview(db, demo))
            elif path == "/alerts":
                sev = params.get("severity", [None])[0]
                self._send(render_alerts(db, sev if sev in SEVERITY_COLORS else None, demo))
            elif path == "/assets":
                self._send(render_assets(db, demo))
            elif path == "/scans":
                self._send(render_scans(db, demo))
            elif path == "/findings":
                self._send(render_findings(db, demo))
            elif path == "/api/stats":
                self._send(json.dumps(db.stats(), ensure_ascii=False),
                           "application/json; charset=utf-8")
            elif path == "/api/alerts":
                sev = params.get("severity", [None])[0]
                self._send(json.dumps(db.list_alerts(severity=sev), ensure_ascii=False),
                           "application/json; charset=utf-8")
            elif path == "/healthz":
                self._send('{"status": "ok"}', "application/json")
            else:
                self._send(_layout("404", "<h2>Page introuvable</h2>", demo), status=404)

    return Handler


def serve(db, host="127.0.0.1", port=8765, demo=False):
    server = ThreadingHTTPServer((host, port), make_handler(db, demo))
    print(f"AuditCSR — dashboard sur http://{host}:{port} (Ctrl+C pour arrêter)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
