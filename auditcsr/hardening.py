"""Audit de durcissement Linux en lecture seule.

Chaque contrôle retourne un finding {check_id, severity, title, detail,
remediation}. Le module ne modifie jamais le système : il lit des fichiers
de configuration et l'état du système, puis explique comment corriger.
Les chemins sont paramétrables pour pouvoir tester sur des fixtures.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import stat
import subprocess
from pathlib import Path


def _finding(check_id, severity, title, detail, remediation):
    return {"check_id": check_id, "severity": severity, "title": title,
            "detail": detail, "remediation": remediation}


def _read(path) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _sshd_option(text: str, option: str) -> str | None:
    value = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(rf"{option}\s+(\S+)", line, re.IGNORECASE)
        if m:
            value = m.group(1).lower()
    return value


def check_ssh_config(path="/etc/ssh/sshd_config") -> list[dict]:
    text = _read(path)
    if text is None:
        return [_finding("ssh_config", "low", "Configuration SSH introuvable",
                         f"{path} illisible ou absent (serveur SSH non installé ?).",
                         "Vérifier si openssh-server est nécessaire sur cette machine.")]
    findings = []
    root = _sshd_option(text, "PermitRootLogin")
    if root not in ("no", "prohibit-password", "forced-commands-only"):
        findings.append(_finding(
            "ssh_root_login", "high", "Connexion SSH root autorisée",
            f"PermitRootLogin = {root or 'valeur par défaut'} : un attaquant peut "
            "cibler directement le compte root.",
            "Définir 'PermitRootLogin no' dans sshd_config puis redémarrer sshd."))
    password = _sshd_option(text, "PasswordAuthentication")
    if password != "no":
        findings.append(_finding(
            "ssh_password_auth", "medium", "Authentification SSH par mot de passe active",
            "Les mots de passe sont vulnérables au brute-force ; les clés sont préférables.",
            "Déployer des clés SSH puis 'PasswordAuthentication no'."))
    port = _sshd_option(text, "Port")
    if port in (None, "22"):
        findings.append(_finding(
            "ssh_default_port", "low", "SSH sur le port par défaut (22)",
            "Le port 22 reçoit l'essentiel du bruit de scan automatisé.",
            "Optionnel : changer de port réduit le bruit, sans remplacer "
            "les clés ni fail2ban."))
    if not findings:
        findings.append(_finding("ssh_config", "low", "Configuration SSH durcie",
                                 "Root désactivé, clés uniquement, port non standard.",
                                 "Aucune action."))
    return findings


def check_firewall(runner=subprocess.run) -> list[dict]:
    for tool, args in (("ufw", ["ufw", "status"]),
                       ("firewall-cmd", ["firewall-cmd", "--state"]),
                       ("nft", ["nft", "list", "ruleset"])):
        if shutil.which(tool):
            try:
                out = runner(args, capture_output=True, text=True, timeout=5)
                text = (out.stdout or "") + (out.stderr or "")
            except (OSError, subprocess.TimeoutExpired):
                continue
            active = ("active" in text.lower() and "inactive" not in text.lower()) \
                or "running" in text.lower() or "table" in text.lower()
            if active:
                return [_finding("firewall", "low", f"Pare-feu actif ({tool})",
                                 "Un filtrage réseau local est en place.", "Aucune action.")]
            return [_finding("firewall", "high", f"Pare-feu {tool} inactif",
                             "Aucun filtrage des connexions entrantes.",
                             f"Activer le pare-feu (ex. 'sudo ufw enable') et "
                             "n'autoriser que les ports nécessaires.")]
    return [_finding("firewall", "high", "Aucun pare-feu détecté",
                     "Ni ufw, ni firewalld, ni nftables trouvés.",
                     "Installer et activer ufw ou firewalld.")]


def check_uid0_users(path="/etc/passwd") -> list[dict]:
    text = _read(path)
    if text is None:
        return []
    extra = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
            extra.append(parts[0])
    if extra:
        return [_finding("uid0_users", "critical", "Comptes UID 0 supplémentaires",
                         "Comptes avec les pleins pouvoirs : " + ", ".join(extra),
                         "Supprimer ou verrouiller ces comptes immédiatement "
                         "s'ils ne sont pas légitimes.")]
    return [_finding("uid0_users", "low", "Seul root possède l'UID 0",
                     "Aucun compte super-utilisateur caché.", "Aucune action.")]


def check_password_policy(path="/etc/login.defs") -> list[dict]:
    text = _read(path)
    if text is None:
        return []
    m = re.search(r"^PASS_MAX_DAYS\s+(\d+)", text, re.MULTILINE)
    days = int(m.group(1)) if m else None
    if days is None or days > 365:
        return [_finding("password_policy", "medium", "Expiration des mots de passe faible",
                         f"PASS_MAX_DAYS = {days if days is not None else 'non défini'} "
                         "(recommandé : 90 à 365 jours).",
                         "Définir PASS_MAX_DAYS 90 dans /etc/login.defs.")]
    return [_finding("password_policy", "low", "Politique d'expiration correcte",
                     f"PASS_MAX_DAYS = {days}.", "Aucune action.")]


def check_shadow_perms(path="/etc/shadow") -> list[dict]:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return [_finding("shadow_perms", "low", "/etc/shadow non lisible",
                         "Permissions ou absence à vérifier manuellement.",
                         "Vérifier : chown root:shadow et chmod 640 /etc/shadow.")]
    if mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IRGRP & stat.S_IWGRP):
        return [_finding("shadow_perms", "critical", "/etc/shadow trop permissif",
                         f"Mode actuel : {oct(stat.S_IMODE(mode))}. Les hashes de "
                         "mots de passe ne doivent pas être lisibles par tous.",
                         "chmod 640 /etc/shadow et chown root:shadow.")]
    return [_finding("shadow_perms", "low", "Permissions /etc/shadow correctes",
                     f"Mode : {oct(stat.S_IMODE(mode))}.", "Aucune action.")]


def check_world_writable(roots=("/etc", "/usr/local/bin"), limit=20) -> list[dict]:
    bad = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                p = os.path.join(dirpath, name)
                try:
                    if os.stat(p).st_mode & stat.S_IWOTH:
                        bad.append(p)
                        if len(bad) >= limit:
                            break
                except OSError:
                    continue
            if len(bad) >= limit:
                break
    if bad:
        return [_finding("world_writable", "high", "Fichiers modifiables par tous",
                         f"{len(bad)} fichier(s) world-writable, ex. {bad[0]}",
                         "Retirer le droit d'écriture 'other' : chmod o-w <fichier>.")]
    return [_finding("world_writable", "low", "Aucun fichier world-writable sensible",
                     "Répertoires système vérifiés.", "Aucune action.")]


def check_listening_ports(proc_net_tcp="/proc/net/tcp") -> list[dict]:
    text = _read(proc_net_tcp)
    if text is None:
        return []
    ports = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[3] == "0A":  # état LISTEN
            ports.add(int(parts[1].split(":")[1], 16))
    risky = sorted(p for p in ports if p in (23, 445, 3389, 5900, 6379, 27017))
    if risky:
        return [_finding("listening_ports", "high", "Ports sensibles en écoute",
                         "Ports à risque ouverts localement : "
                         + ", ".join(map(str, risky)),
                         "Fermer ou filtrer ces services s'ils ne sont pas indispensables.")]
    return [_finding("listening_ports", "low", "Ports en écoute maîtrisés",
                     f"{len(ports)} port(s) TCP en écoute, aucun dans la liste à risque.",
                     "Aucune action.")]


def run_audit(db=None, **paths) -> list[dict]:
    """Lance tous les contrôles ; persiste les findings si db est fourni."""
    findings: list[dict] = []
    findings += check_ssh_config(paths.get("sshd_config", "/etc/ssh/sshd_config"))
    findings += check_firewall()
    findings += check_uid0_users(paths.get("passwd", "/etc/passwd"))
    findings += check_password_policy(paths.get("login_defs", "/etc/login.defs"))
    findings += check_shadow_perms(paths.get("shadow", "/etc/shadow"))
    findings += check_world_writable(paths.get("ww_roots", ("/etc", "/usr/local/bin")))
    findings += check_listening_ports(paths.get("proc_net_tcp", "/proc/net/tcp"))
    if db is not None:
        for f in findings:
            if f["severity"] in ("medium", "high", "critical"):
                db.add_finding(f["check_id"], f["severity"], f["title"],
                               f["detail"], f["remediation"])
    return findings
