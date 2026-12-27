# Changelog

## [1.0.0] — 2026-12-27

Première version publique du projet (projet personnel / lab).

### Ajouté
- Ingestion de journaux SSH (`auth.log`) et syslog générique, formats
  classique et ISO, événements normalisés en SQLite.
- Moteur de détection configurable (`rules.json`) : brute-force SSH,
  énumération d'utilisateurs, succès après échecs, connexion hors heures
  ouvrées, nouvelle IP source ; sévérités et anti-doublon.
- Scanner d'actifs TCP connect avec bannières, inventaire persistant et
  alertes de diff (nouvel hôte, nouveau port, port fermé).
- Audit de durcissement Linux en lecture seule (SSH, pare-feu, UID 0,
  politique de mots de passe, `/etc/shadow`, fichiers world-writable,
  ports sensibles en écoute) avec remédiations.
- Dashboard web sombre sans CDN : vue d'ensemble, alertes filtrables,
  actifs, scans, findings, graphiques SVG, API JSON, healthcheck.
- Mode démonstration avec scénario synthétique étiqueté (RFC 5737).
- CLI complète : `ingest`, `scan`, `audit`, `serve`, `demo`, `alerts`.
- Docker (image + compose, volume, utilisateur non-root, healthcheck).
- 58 tests unitaires et CI GitHub Actions (Python 3.10, 3.11, 3.12).
- Documentation en français : architecture, règles de détection,
  guide d'entretien.
