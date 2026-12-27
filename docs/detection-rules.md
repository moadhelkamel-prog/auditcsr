# Règles de détection

Toutes les règles se configurent dans [`rules.json`](../rules.json) :
activation, sévérité, seuils, fenêtres. Aucun redéploiement de code n'est
nécessaire pour ajuster la sensibilité.

## Règles sur journaux SSH

### `ssh_bruteforce` — 🟠 Haute
**Logique** : au moins `threshold` (défaut 5) échecs d'authentification
depuis la même IP dans `window_minutes` (défaut 10).
**Pourquoi** : signature classique d'une attaque par force brute ou
password spraying.
**Anti-bruit** : une seule alerte par IP et par heure.
**Faux positifs** : utilisateur qui se trompe de mot de passe plusieurs
fois — d'où le seuil à 5 et non à 2.

### `ssh_user_probing` — 🟡 Moyenne
**Logique** : au moins 4 noms d'utilisateurs *invalides* testés depuis la
même IP en 10 minutes.
**Pourquoi** : phase de reconnaissance, souvent avant le brute-force.

### `ssh_success_after_failures` — 🔴 Critique
**Logique** : connexion réussie d'un couple (utilisateur, IP) ayant
accumulé au moins 3 échecs dans les 30 minutes précédentes.
**Pourquoi** : c'est le scénario de compromission le plus probable :
l'attaquant a fini par trouver le bon mot de passe. À traiter en priorité.

### `ssh_off_hours` — 🟡 Moyenne
**Logique** : connexion réussie hors de la plage `start_hour`–`end_hour`
(défaut 7h–20h, heure du journal).
**Pourquoi** : les comptes compromis sont souvent utilisés la nuit.
À adapter aux habitudes réelles de l'équipe.

### `ssh_new_source_ip` — 🟢 Basse
**Logique** : première connexion d'un utilisateur *déjà connu* depuis une
IP jamais vue pour lui. La toute première connexion d'un nouvel
utilisateur ne déclenche rien (phase d'apprentissage).
**Pourquoi** : signal faible mais utile en corrélation (voyage légitime
ou vol d'identifiants).

## Règles d'inventaire réseau

| Règle | Déclencheur | Sévérité |
|---|---|---|
| `asset_new_host` | Hôte jamais vu répondant au scan | 🟡 Moyenne |
| `asset_new_port` | Port ouvert absent du scan précédent | 🟡 Moyenne, 🟠 Haute si service sensible (Telnet, SMB, RDP, VNC, Redis, MongoDB, MySQL, PostgreSQL) |
| `asset_port_closed` | Port connu ne répondant plus | 🟢 Basse |

**Pourquoi** : la plupart des incidents commencent par un service oublié
ou nouvellement exposé. Le diff d'inventaire est le contrôle compensatoire
le plus simple à mettre en place sur un petit réseau.

## Réglage

Exemple : durcir le brute-force à 3 échecs et désactiver les heures ouvrées.

```json
{
  "rules": {
    "ssh_bruteforce": {"threshold": 3, "severity": "critical"},
    "ssh_off_hours": {"enabled": false}
  }
}
```

Les valeurs non précisées conservent leurs défauts. Une sévérité invalide
fait échouer le chargement avec un message explicite (fail-fast).
