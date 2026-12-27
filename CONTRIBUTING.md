# Contribuer

Merci de l'intérêt porté à AuditCSR ! Le projet est un projet
personnel d'apprentissage ; les contributions sont bienvenues si elles
respectent ses principes :

1. **Zéro dépendance externe** : bibliothèque standard Python uniquement.
2. **Tests obligatoires** : toute fonctionnalité arrive avec ses tests
   (`python3 -m unittest discover -s tests` doit rester vert).
3. **Documentation en français**, ton honnête : pas de promesse de
   production, les limites sont écrites noir sur blanc.
4. **Lecture seule par défaut** pour les audits ; aucun scan de réseaux
   tiers dans les exemples (IP RFC 5737 uniquement).

## Développement local

```bash
git clone https://github.com/moadhelkamel-prog/auditcsr.git
cd auditcsr
make test
python3 -m auditcsr demo --memory
```

Idées bienvenues : nouvelles règles de détection, parseurs (Apache/Nginx,
Windows Event Log exporté), notifications webhook, authentification du
dashboard. Ouvrez une issue pour en discuter avant une grosse PR.
