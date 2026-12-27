# Guide d'entretien — expliquer AuditCSR

## Pitch en 30 secondes

« AuditCSR est une mini plateforme de supervision de sécurité que j'ai
développée en Python pour un petit réseau ou un lab. Elle ingère les
journaux SSH et détecte les brute-forces, les énumérations d'utilisateurs
et les connexions suspectes ; elle inventorie le réseau et alerte dès qu'un
hôte ou un port nouveau apparaît ; elle audite le durcissement Linux ; et
tout est visualisé dans un dashboard web. Le tout sans aucune dépendance
externe, avec 58 tests et une CI. »

## Le problème

Les SIEM professionnels sont lourds pour un lab ou une TPE. Je voulais
comprendre la mécanique d'un SOC — collecte, normalisation, détection par
règles, inventaire, visualisation — en la reconstruisant à échelle réduite,
avec des choix que je peux justifier un par un.

## Architecture à raconter

- **Parseurs** : regex sur `auth.log`, deux formats de dates (syslog
  classique et ISO), événements normalisés stockés en SQLite.
- **Moteur de règles** : fenêtres glissantes par IP, seuils configurables
  en JSON, anti-doublon pour éviter le spam d'alertes.
- **Scanner** : TCP connect multithread (pas besoin de root), bannières,
  inventaire persistant et **diff entre scans** — c'est le diff qui crée
  la valeur sécurité, pas le scan lui-même.
- **Durcissement** : lecture seule, chaque finding explique la correction.
- **Dashboard** : rendu serveur, graphiques SVG depuis la base, zéro CDN
  donc utilisable hors-ligne ; API JSON pour brancher d'autres outils.

## Choix techniques et leurs raisons

| Question probable | Réponse |
|---|---|
| Pourquoi pas Flask ? | Zéro dépendance = déploiement partout, surface d'attaque réduite, et je maîtrise toute la chaîne HTTP. |
| Pourquoi SQLite ? | Un fichier, zéro administration, largement suffisant à cette échelle ; migration PostgreSQL possible si multi-utilisateur. |
| Pourquoi TCP connect et pas SYN scan ? | Pas de privilèges root requis, portable ; en contrepartie plus visible dans les logs de la cible — acceptable pour de l'inventaire autorisé. |
| Comment évites-tu les faux positifs ? | Seuils + fenêtres, anti-doublon, phase d'apprentissage pour les IP connues, sévérités graduées. |
| Et la sécurité de ton outil ? | Échappement HTML testé (XSS), bannières assainies, conteneur non-root, aucun secret ; limite assumée : dashboard sans auth en v1, réseau de confiance. |

## Limites à assumer (elles montrent la maturité)

Ingestion par fichier et non temps réel ; pas de corrélation multi-sources ;
règles à seuils, pas de ML ; dashboard mono-utilisateur. Chacune a une
évolution prévue dans la roadmap du README.

## Démo à montrer en entretien

```bash
python3 -m auditcsr demo --memory   # puis http://127.0.0.1:8765
```

Scénario : énumération → brute-force → succès après échecs (critique) →
connexion nocturne nouvelle IP → inventaire et findings. Insister sur le
fait que les données sont synthétiques et étiquetées comme telles.
