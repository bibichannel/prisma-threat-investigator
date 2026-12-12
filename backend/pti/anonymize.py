"""Pseudonymisation for exports shared outside the team.

User names, internal addresses, internal host names, firewall rule names and the tenant name are replaced by
stable aliases (`user-3fa2c1`, `internal-91b0e4`, `rule-5d2a77`, `host-0c4e19.internal`). The same value gets the
same alias in every export of this installation (keyed HMAC with a random local secret), so shared files can be
cross-referenced without revealing who or what they are. Public indicators (internet IPs, external domains,
URLs, hashes) are kept: they are what a partner needs.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets as _secrets

from . import enrich

_USER = re.compile(r"(?<![\w.\\-])[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$@-]+")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_HOST = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![\w-])")
_IP_PORT = re.compile(r"^\[?([0-9a-fA-F:.]+)\]?:\d+$")


def secret(con) -> bytes:
    value = enrich._setting(con, "anon_secret")
    if not value:
        value = _secrets.token_hex(32)
        enrich._put(con, "anon_secret", value)
    return bytes.fromhex(value)


class Pseudonymizer:
    def __init__(self, con, tenant: str | None = None):
        self._key = secret(con)
        self._privacy = enrich.privacy(con)
        self._known: dict[str, str] = {}
        self._cache: dict[tuple[str, str], str] = {}
        if tenant:
            self._known[tenant] = "customer"

    def _alias(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key in self._cache:
            return self._cache[key]
        digest = hmac.new(self._key, f"{kind}:{value.lower()}".encode(), hashlib.sha256).hexdigest()[:6]
        self._cache[key] = f"{kind}-{digest}"
        return self._cache[key]

    # -- single fields --

    def user(self, value: str | None) -> str | None:
        if not value:
            return value
        m = _IP_PORT.match(value)  # inbound "Source User" values are "IP:port"
        if m and _is_ip(m.group(1)):
            return self.ip(m.group(1))
        name = value.split("\\", 1)[-1]  # drop the AD domain prefix
        alias = self._alias("user", name)
        self._known[value] = alias
        return alias

    def ip(self, value: str | None) -> str | None:
        if not value or not _is_ip(value) or not self._privacy.internal_ip(value):
            return value
        alias = self._alias("internal", value)
        self._known[value] = alias
        return alias

    def rule(self, value: str | None) -> str | None:
        if not value:
            return value
        alias = self._alias("rule", value)
        self._known[value] = alias
        return alias

    def entity(self, value: str | None) -> str | None:
        """A case entity: user, host address, or 'Internet → <internal target>'."""
        if not value:
            return value
        if value.startswith("Internet → "):
            return "Internet → " + (self.ip(value[len("Internet → "):]) or "")
        return self.ip(value) if _is_ip(value) else self.user(value)

    def learn(self, value: str | None, kind: str) -> None:
        """Remember a sensitive value so it is replaced wherever it appears in free text."""
        if value:
            {"user": self.user, "rule": self.rule, "entity": self.entity, "ip": self.ip}[kind](value)

    # -- free text --

    def text(self, value, known: bool = True):
        """Replace sensitive values in free text. `known=False` skips the learned-values pass (raw log fields,
        where users, addresses and rules have their own columns) and keeps exports of big months fast."""
        if not isinstance(value, str) or not value:
            return value
        if known:
            for original in sorted(self._known, key=len, reverse=True):
                if original and original in value:
                    value = value.replace(original, self._known[original])
        value = _USER.sub(lambda m: self.user(m.group(0)), value)
        value = _IPV4.sub(lambda m: self.ip(m.group(0)), value)
        return _HOST.sub(lambda m: self._host(m.group(0)), value)

    def _host(self, host: str) -> str:
        if "." in host and self._privacy.internal_host(host):
            return self._alias("host", host.lower().rstrip(".")) + ".internal"
        return host

    def deep(self, obj):
        """Apply `text` to every string inside dicts and lists."""
        if isinstance(obj, dict):
            return {k: self.deep(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.deep(v) for v in obj]
        return self.text(obj)


def _is_ip(value: str | None) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (TypeError, ValueError):
        return False


def report_content(con, content: dict) -> dict:
    """Anonymised copy of reports.content() output."""
    p = Pseudonymizer(con, content["report"]["tenant"])
    for c in content["cases"]:
        p.learn(c["entity"], "entity")
        for r in c.get("related", []):
            p.learn(r["entity"], "entity")
    for g in content["gaps"]:
        for rule in g["rules"]:
            p.learn(rule, "rule")
    for u in content["stats"]["top_users"]:
        p.learn(u["entity"], "entity")
    slim = {**content, "cases": [{k: v for k, v in c.items() if k not in ("evidence", "packets", "events")}
                                 for c in content["cases"]]}
    out = p.deep(slim)
    out["report"]["tenant"] = "customer"
    return out


# Columns rewritten in a raw log export; Packet is dropped (payloads can hold anything).
LOG_FIELDS = {"Source User": "user", "Destination User": "user", "Source Address": "ip",
              "Destination Address": "ip", "Rule": "rule"}
DROPPED = {"Packet"}


def log_row(p: Pseudonymizer, row: dict) -> dict:
    out = {}
    for col, value in row.items():
        if col in DROPPED:
            out[col] = ""
        elif col in LOG_FIELDS:
            out[col] = getattr(p, LOG_FIELDS[col])(value)
        else:
            out[col] = p.text(value, known=False)
    return out
