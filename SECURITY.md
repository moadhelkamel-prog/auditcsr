# Politique de sécurité

AuditCSR est un projet personnel destiné à un lab ou un petit réseau
de confiance. Il n'a pas fait l'objet d'un audit de sécurité formel.

## Bonnes pratiques d'usage

- Ne scannez que des réseaux vous appartenant ou avec autorisation écrite.
- Le dashboard v1 n'a **pas d'authentification** : ne l'exposez pas sur
  Internet ; limitez-le à localhost ou à un VLAN d'administration.
- La base SQLite contient des journaux d'authentification : protégez le
  fichier comme un fichier de logs sensible.

## Signaler une vulnérabilité

Ouvrez une issue GitHub décrivant le problème (sans données sensibles) ou
contactez l'auteur via son profil GitHub. Les correctifs seront publiés
dans le changelog avec le numéro de version concerné.
