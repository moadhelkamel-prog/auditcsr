<div align="center">

# 🛡️ AuditCSR

**Mini plateforme de supervision de sécurité pour petit réseau / lab**
Détection sur journaux SSH · Inventaire réseau · Audit de durcissement Linux · Dashboard web

[![CI](https://github.com/moadhelkamel-prog/auditcsr/actions/workflows/ci.yml/badge.svg)](https://github.com/moadhelkamel-prog/auditcsr/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-z%C3%A9ro-2dd4bf)
![Tests](https://img.shields.io/badge/tests-58%20OK-46a758)
![Licence](https://img.shields.io/badge/licence-MIT-blue)
![Version](https://img.shields.io/badge/version-1.0.0-orange)

*Projet personnel d'apprentissage — construit pour comprendre, de l'intérieur,
comment fonctionne un SOC : collecter, détecter, inventorier, visualiser.*

</div>

![Dashboard AuditCSR — vue d'ensemble (aperçu, données de démonstration)](docs/screenshots/dashboard-overview.svg)

## Pourquoi ce projet ?

Les outils SOC professionnels (Wazuh, Splunk, QRadar…) sont puissants mais
lourds à déployer pour un petit réseau ou un lab personnel. AuditCSR
reproduit leur **chaîne de valeur essentielle** à échelle réduite, en Python
**sans aucune dépendance externe** (bibliothèque standard uniquement) :

1. **Collecter** — ingérer les journaux d'authentification SSH / syslog ;
2. **Détecter** — appliquer des règles (brute-force, énumération, succès
   après échecs, connexion nocturne, nouvelle IP source) ;
3. **Inventorier** — scanner le réseau, suivre les actifs et leurs ports,
   alerter sur tout changement ;
4. **Durcir** — auditer la configuration Linux et expliquer les corrections ;
5. **Visualiser** — dashboard web sombre, graphiques et API JSON.

## Fonctionnalités

| Module | Ce qu'il fait | Détails |
|---|---|---|
| 🔎 **Ingestion** | Parse `auth.log` SSH et syslog générique (formats classique et ISO) | Événements normalisés en SQLite |
| 🚨 **Détection** | 5 règles configurables en JSON, sévérités, fenêtres glissantes, anti-doublon | [docs/detection-rules.md](docs/detection-rules.md) |
| 🌐 **Scanner d'actifs** | Scan TCP connect, bannières de services, inventaire persistant | Diff entre scans → alertes nouveau hôte / nouveau port / port fermé |
| 🔐 **Durcissement** | Audit Linux lecture seule : SSH, pare-feu, UID 0, mots de passe, `/etc/shadow`, fichiers world-writable, ports en écoute | Chaque finding inclut la remédiation |
| 📊 **Dashboard** | Vue d'ensemble, alertes filtrables, actifs, scans, findings, graphiques SVG | Aucun CDN : fonctionne hors-ligne |
| ⌨️ **CLI** | `ingest`, `scan`, `audit`, `serve`, `demo`, `alerts` | Sorties texte ou JSON |
| 🐳 **Docker** | Image + compose, volume de données, healthcheck, utilisateur non-root | `docker compose up` |
| ✅ **Qualité** | 58 tests unitaires, CI GitHub Actions (Python 3.10 → 3.12) | `make test` |

![Alertes AuditCSR (aperçu, données de démonstration)](docs/screenshots/dashboard-alerts.svg)

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        LOG["auth.log / syslog"]
        NET["Réseau local"]
        SYS["Système Linux"]
    end
    subgraph AuditCSR["AuditCSR (Python stdlib)"]
        PARSE["Parseurs"]
        RULES["Moteur de détection<br/>(rules.json)"]
        SCAN["Scanner d'actifs<br/>(TCP connect)"]
        HARD["Audit durcissement<br/>(lecture seule)"]
        DB[("SQLite")]
        WEB["Dashboard web<br/>+ API JSON"]
    end
    LOG --> PARSE --> RULES --> DB
    NET --> SCAN --> DB
    SYS --> HARD --> DB
    DB --> WEB
    WEB --> USER["Analyste / admin"]
```

Choix techniques détaillés : [docs/architecture.md](docs/architecture.md).

## Démarrage rapide

### Option 1 — Démo en 10 secondes (données synthétiques)

```bash
git clone https://github.com/moadhelkamel-prog/auditcsr.git
cd auditcsr
python3 -m auditcsr demo --memory
# → http://127.0.0.1:8765
```

La démo rejoue un scénario complet et **entièrement fictif** (IP de
documentation RFC 5737) : énumération d'utilisateurs, brute-force SSH,
connexion réussie après échecs (alerte critique), connexion nocturne depuis
une nouvelle IP, inventaire de 4 actifs et findings de durcissement.
Un bandeau signale clairement les données de démonstration.

### Option 2 — Docker

```bash
docker compose up -d
# → http://localhost:8765  (base persistée dans le volume auditcsr-data)
```

### Option 3 — Usage réel sur son lab

```bash
# 1. Ingérer un vrai journal SSH
python3 -m auditcsr ingest /var/log/auth.log

# 2. Inventorier son propre réseau (uniquement avec autorisation !)
python3 -m auditcsr scan 192.168.1.0/24

# 3. Auditer le durcissement de la machine
python3 -m auditcsr audit

# 4. Ouvrir le dashboard
python3 -m auditcsr serve --port 8765

# Lister les alertes critiques en JSON
python3 -m auditcsr alerts --severity critical --json
```

> ⚠️ **Éthique** : ne scannez que des réseaux qui vous appartiennent ou pour
> lesquels vous avez une autorisation écrite.

## Règles de détection (extrait)

| Règle | Déclencheur par défaut | Sévérité |
|---|---|---|
| `ssh_bruteforce` | ≥ 5 échecs SSH / même IP / 10 min | 🟠 Haute |
| `ssh_user_probing` | ≥ 4 utilisateurs invalides / même IP / 10 min | 🟡 Moyenne |
| `ssh_success_after_failures` | Succès après ≥ 3 échecs (30 min) | 🔴 Critique |
| `ssh_off_hours` | Connexion réussie hors 7h–20h | 🟡 Moyenne |
| `ssh_new_source_ip` | Première IP source pour un utilisateur connu | 🟢 Basse |
| `asset_new_host` / `asset_new_port` | Nouvel hôte / nouveau port au scan | 🟡 / 🟠 |
| `asset_port_closed` | Port disparu depuis le dernier scan | 🟢 Basse |

Seuils et sévérités se règlent dans [`rules.json`](rules.json) sans toucher
au code. Détail de chaque règle : [docs/detection-rules.md](docs/detection-rules.md).

## Structure du projet

```
auditcsr/
├── auditcsr/
│   ├── parsers.py      # auth.log / syslog → événements normalisés
│   ├── rules.py        # moteur de détection (fenêtres glissantes)
│   ├── scanner.py      # découverte TCP, inventaire, diff
│   ├── hardening.py    # audit Linux lecture seule
│   ├── dashboard.py    # serveur web + graphiques SVG (zéro CDN)
│   ├── demo.py         # scénario synthétique de démonstration
│   ├── db.py           # persistance SQLite
│   └── cli.py          # interface en ligne de commande
├── tests/              # 58 tests (unittest, bibliothèque standard)
├── docs/               # architecture, règles, guide d'entretien, aperçus
├── examples/           # journal SSH synthétique d'exemple
├── rules.json          # configuration des règles de détection
├── Dockerfile · docker-compose.yml · Makefile · pyproject.toml
└── .github/workflows/ci.yml
```

## Tests

```bash
make test
# Ran 58 tests ... OK
```

Couverture : parseurs (formats, cas limites), chaque règle de détection
(seuils, fenêtres, anti-doublon), scanner réel sur serveur local éphémère
(bannière, diff, port fermé), contrôles de durcissement sur fixtures,
base de données, rendu du dashboard, endpoints HTTP et protection XSS.

## Limites honnêtes

- Projet **personnel / lab** (v1.0.0) : pas un remplaçant de Wazuh/Splunk en production.
- Ingestion par fichier (pas encore de syslog réseau temps réel ni d'agent).
- Scan TCP connect uniquement (pas de SYN scan, pas de détection d'OS).
- Dashboard sans authentification : à exposer uniquement sur un réseau de confiance.
- Règles basées sur des seuils, pas de corrélation multi-sources ni de ML.

## Roadmap

- [ ] Ingestion syslog UDP/TCP temps réel (collecteur réseau)
- [ ] Notifications d'alertes (webhook / Telegram / e-mail)
- [ ] Authentification du dashboard + rôles lecture/analyste
- [ ] Règles supplémentaires : sudo inhabituel, création d'utilisateur, cron suspect
- [ ] Export des alertes au format CEF/JSON pour SIEM externe
- [ ] Scan planifié intégré (scheduler) avec rapport hebdomadaire

## Documentation

- [Architecture et choix techniques](docs/architecture.md)
- [Règles de détection en détail](docs/detection-rules.md)
- [Guide d'entretien — expliquer le projet](docs/guide-entretien.md)
- [Changelog](CHANGELOG.md) · [Contribuer](CONTRIBUTING.md) · [Sécurité](SECURITY.md)

## Auteur

**Moadh EL KAMEL** — Technicien Réseaux & Systèmes, étudiant en Bachelor
Cybersécurité et Technologie Cloud (EST Sidi Bennour).
[GitHub](https://github.com/moadhelkamel-prog) · [LinkedIn](https://www.linkedin.com/in/moadh-el-kamel)

Licence [MIT](LICENSE).
