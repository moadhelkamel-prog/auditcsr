"""Parseurs de journaux : auth.log SSH et syslog générique.

Chaque ligne reconnue devient un événement normalisé (dict) :
ts, source, event_type, username, src_ip, raw.
Les lignes inconnues sont ignorées proprement (retour None), jamais d'exception.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# Dec 27 02:14:05 serveur sshd[1234]: Failed password for admin from 203.0.113.45 port 51122 ssh2
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
# Format ISO (rsyslog moderne) : 2026-12-27T02:14:05+01:00 serveur sshd[1234]: ...
_ISO_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")

_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+) port \d+")
_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+) port \d+")
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+)")
_MAXAUTH = re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$")
_SESSION = re.compile(r"session opened for user (?P<user>\S+)")


@dataclass
class Event:
    ts: str
    source: str
    event_type: str
    username: str | None
    src_ip: str | None
    raw: str

    def as_dict(self) -> dict:
        return vars(self).copy()

    @property
    def moment(self) -> datetime:
        return datetime.fromisoformat(self.ts)


def _syslog_ts(mon: str, day: str, hms: str, year: int | None) -> str:
    year = year or datetime.now(timezone.utc).year
    dt = datetime(year, MONTHS[mon], int(day),
                  *map(int, hms.split(":")), tzinfo=timezone.utc)
    return dt.isoformat()


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse une ligne de log ; retourne None si elle n'est pas reconnue."""
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = _ISO_RE.match(line)
    if m:
        ts_raw = m.group("iso").replace(" ", "T")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).isoformat()
        except ValueError:
            return None
        proc, msg = m.group("proc"), m.group("msg")
    else:
        m = _SYSLOG_RE.match(line)
        if not m:
            return None
        try:
            ts = _syslog_ts(m.group("mon"), m.group("day"), m.group("hms"), year)
        except (KeyError, ValueError):
            return None
        proc, msg = m.group("proc"), m.group("msg")

    if "sshd" in proc:
        for regex, etype in ((_FAILED, "ssh_failed"), (_ACCEPTED, "ssh_accepted"),
                             (_INVALID, "ssh_invalid_user"), (_MAXAUTH, "ssh_max_auth")):
            hit = regex.search(msg)
            if hit:
                return Event(ts, "sshd", etype, hit.group("user"), hit.group("ip"), line)
        return Event(ts, "sshd", "ssh_other", None, None, line)
    if proc == "sudo":
        hit = _SUDO.search(msg)
        if hit:
            return Event(ts, "sudo", "sudo_command", hit.group("user"), None, line)
    if "session opened" in msg:
        hit = _SESSION.search(msg)
        if hit:
            return Event(ts, proc, "session_opened", hit.group("user"), None, line)
    return Event(ts, proc, "syslog", None, None, line)


def parse_file(path: str, year: int | None = None) -> list[Event]:
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_line(line, year=year)
            if ev is not None:
                events.append(ev)
    return events
