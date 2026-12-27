# Architecture de AuditCSR

## Vue d'ensemble

AuditCSR est un monolithe modulaire en Python, **sans dépendance
externe** : seuls les modules de la bibliothèque standard sont utilisés
(`http.server`, `sqlite3`, `socket`, `concurrent.futures`, `argparse`…).
Ce choix est délibéré :

- **Déploiement trivial** : `python3 -m auditcsr demo` fonctionne partout,
  y compris sur un Raspberry Pi ou un serveur sans accès Internet.
- **Surface d'attaque réduite** : pas de chaîne de dépendances à auditer
  pour un outil de sécurité.
- **Lisibilité** : chaque module tient en un fichier et se comprend seul,
  ce qui sert l'objectif d'apprentissage du projet.

## Modules

| Module | Responsabilité | Points clés |
|---|---|---|
| `parsers.py` | Transformer des lignes de log en événements normalisés | Regex SSH/sudo, formats syslog classique et ISO, lignes inconnues ignorées sans exception |
| `rules.py` | Moteur de détection | Fenêtres glissantes en mémoire, seuils/sévérités depuis `rules.json`, anti-doublon par heure et par IP |
| `scanner.py` | Découverte réseau et inventaire | Scan TCP connect multithread, bannières assainies, diff avec l'état connu en base |
| `hardening.py` | Audit de configuration Linux | Lecture seule, chemins paramétrables pour les tests, remédiation pour chaque finding |
| `db.py` | Persistance | SQLite, schéma créé automatiquement, index sur sévérité/date |
| `dashboard.py` | Interface web | Rendu serveur, graphiques SVG générés depuis la base, échappement HTML systématique (anti-XSS), API JSON |
| `demo.py` | Données synthétiques | Scénario complet étiqueté, IP RFC 5737 |
| `cli.py` | Point d'entrée | Sous-commandes `ingest/scan/audit/serve/demo/alerts` |

## Flux de données

1. **Ingestion** : `auditcsr ingest auth.log` parse chaque ligne, stocke
   l'événement brut normalisé, puis le moteur évalue les règles.
2. **Détection** : les règles à seuil utilisent des files (`deque`) de
   timestamps par IP ; on purge les entrées hors fenêtre à chaque événement.
   Les IP connues par utilisateur sont persistées (`known_ips`) pour que la
   règle « nouvelle IP source » survive aux redémarrages.
3. **Scan** : pour chaque hôte répondant, l'état des ports est comparé à
   l'inventaire. Nouvel hôte, nouveau port (sévérité renforcée pour les
   services sensibles : Telnet, SMB, RDP, Redis…), port fermé → alertes.
4. **Audit** : les findings de sévérité moyenne et plus sont persistés ;
   les contrôles OK restent affichés en CLI sans polluer la base.
5. **Dashboard** : lit uniquement la base ; aucune logique métier dans la
   couche web, ce qui la rend remplaçable.

## Modèle de données (SQLite)

`events` · `alerts` (statut open/acknowledged/closed) · `assets` ·
`asset_ports` (état open/closed, first/last seen) · `scans` · `findings` ·
`known_ips`.

## Sécurité de l'outil lui-même

- Bannières réseau assainies (caractères imprimables, longueur bornée).
- Échappement HTML de toutes les données affichées (test XSS inclus).
- Conteneur Docker en utilisateur non-root, healthcheck intégré.
- Aucun secret dans le code ; la base est un fichier local.
- Dashboard sans authentification en v1 : réseau de confiance uniquement
  (voir limites dans le README et la roadmap).

## Alternatives envisagées

- **Flask/FastAPI** : plus confortable, mais dépendance externe et serveur
  WSGI/ASGI à gérer ; écarté pour la v1, envisageable si l'API grandit.
- **PostgreSQL** : surdimensionné pour un lab ; SQLite suffit largement
  (milliers d'événements/seconde en écriture locale).
- **SYN scan (scapy/nmap)** : plus rapide et discret, mais exige root et
  une dépendance ; le TCP connect couvre le besoin d'inventaire.
