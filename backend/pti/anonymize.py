"""Pseudonymisation for exports shared outside the team.

User names, internal addresses, internal host names, firewall rule names and the tenant name are replaced by
stable aliases (`user-3fa2c1`, `net-3fa2c1.h-91b0e4`, `rule-5d2a77`, `host-0c4e19.internal`). An internal address
alias names its /24 (IPv4) or /64 (IPv6) subnet and its host separately, so hosts of one subnet share the `net-`
part. The same value gets the same alias in every export made with the same secret (keyed HMAC; the secret is
random unless the user sets one in Settings), so shared files can be cross-referenced without revealing who or what
they are. Public indicators (internet IPs, external domains,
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
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_UNC = re.compile(r"\\\\([A-Za-z0-9_.-]+)")  # \\server\share
MIN_LEARNED = 3  # shorter learned values are too likely to hit unrelated words
_IP_PORT = re.compile(r"^\[?([0-9a-fA-F:.]+)\]?:\d+$")


MIN_SECRET = 8


class InvalidSecret(ValueError):
    pass


def current_secret(con) -> str:
    """The pseudonymization secret as shown in Settings; a random one is made on first use."""
    return enrich.get_setting(con, "anon_secret") or new_secret(con)


def new_secret(con) -> str:
    value = _secrets.token_hex(32)
    enrich.put_setting(con, "anon_secret", value)
    return value


def set_secret(con, value: str) -> None:
    if len(value or "") < MIN_SECRET:
        raise InvalidSecret(f"The secret must be at least {MIN_SECRET} characters long.")
    enrich.put_setting(con, "anon_secret", value)


_GENERATED = re.compile(r"[0-9a-f]{64}")


def secret(con) -> bytes:
    """HMAC key. A generated secret (64 hex characters) is used as the bytes it encodes, as it always was, so
    aliases of existing installations stay the same; any other secret is used as its UTF-8 text."""
    value = current_secret(con)
    return bytes.fromhex(value) if _GENERATED.fullmatch(value) else value.encode()


class Pseudonymizer:
    def __init__(self, con, tenant: str | None = None):
        self._key = secret(con)
        self._privacy = enrich.privacy(con)
        self._known: dict[str, str] = {}
        self._cache: dict[tuple[str, str], str] = {}
        self._pattern: re.Pattern | None = None
        self._originals: dict[str, str] = {}  # alias -> the value it stands for, to map a reply back
        self._restore_pattern: re.Pattern | None = None
        self._taught: dict[tuple[str, str], None] = {}  # (kind, real value) in the order learned, see `taught`
        if tenant:
            self._remember(tenant, "customer")
            self._note("tenant", tenant)

    def _note(self, kind: str, value: str) -> None:
        self._taught.setdefault((kind, value), None)

    @property
    def taught(self) -> list[list[str]]:
        """Every (kind, real value) this pseudonymizer replaced or was taught, so another one can be taught the
        same with `teach` (an AI run stores it to export its decisions later). Real values: keep it local."""
        return [list(k) for k in self._taught]

    def teach(self, pairs) -> None:
        """Learn the values of another pseudonymizer's `taught`."""
        for kind, value in pairs or []:
            if kind == "tenant":
                self._remember(value, "customer")
                self._note(kind, value)
            elif kind.startswith("named:"):
                self.named(kind[len("named:"):], value)
            elif kind in ("user", "ip", "rule", "location"):
                self.learn(value, kind)

    def _remember(self, value: str, alias: str) -> None:
        if value and len(value) >= MIN_LEARNED and value.lower() not in self._known:
            self._known[value.lower()] = alias
            self._pattern = None

    def _original(self, alias: str, value: str) -> str:
        if alias not in self._originals:
            self._originals[alias] = value
            self._restore_pattern = None
        return alias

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
        prefix, _, name = value.rpartition("\\")  # drop the AD domain prefix
        self._note("user", value)
        alias = self._original(self._alias("user", name), value)
        self._remember(value, alias)
        self._remember(name, alias)  # the bare name, as written in notes
        if prefix:
            self._remember(prefix, self._original(self._alias("domain", prefix), prefix))
        return alias

    def ip(self, value: str | None) -> str | None:
        if not value or not _is_ip(value) or not self._privacy.internal_ip(value):
            return value
        ip = ipaddress.ip_address(value)
        subnet = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)
        alias = self._original(f"{self._alias('net', str(subnet))}.{self._alias('h', str(ip))}", value)
        self._note("ip", value)
        self._remember(value, alias)
        return alias

    def rule(self, value: str | None) -> str | None:
        if not value:
            return value
        alias = self._original(self._alias("rule", value), value)
        self._remember(value, alias)
        self._note("rule", value)
        return alias

    def location(self, value: str | None) -> str | None:
        """Prisma Access location: region names stay; a remote network or service connection is named
        "<site>:<region>", and the site part is replaced."""
        if not value or ":" not in value:
            return value
        site, _, region = value.partition(":")
        self._note("location", value)
        alias = self._original(self._alias("site", site), site)
        self._remember(site, alias)
        return f"{alias}:{region}"

    def entity(self, value: str | None) -> str | None:
        """A case entity: user, host address, or 'Internet → <internal target>'."""
        if not value:
            return value
        if value.startswith("Internet → "):
            return "Internet → " + (self.ip(value[len("Internet → "):]) or "")
        return self.ip(value) if _is_ip(value) else self.user(value)

    def named(self, kind: str, value: str | None) -> str | None:
        """Alias of a value of another kind (an analyst's account, a tenant): `<kind>-xxxxxx`. The value is replaced
        in free text too."""
        if not value:
            return value
        alias = self._original(self._alias(kind, value), value)
        self._remember(value, alias)
        self._note("named:" + kind, value)
        return alias

    def learn(self, value: str | None, kind: str) -> None:
        """Remember a sensitive value so it is replaced wherever it appears in free text."""
        if value:
            {"user": self.user, "rule": self.rule, "entity": self.entity, "ip": self.ip,
             "location": self.location}[kind](value)

    # -- free text --

    def text(self, value, known: bool = True):
        """Replace sensitive values in free text. `known=False` skips the learned-values pass (raw log fields,
        where users, addresses and rules have their own columns) and keeps exports of big months fast."""
        if not isinstance(value, str) or not value:
            return value
        if known and self._known:
            if self._pattern is None:  # whole words only, any case: "bob" must not touch "bobcat.test"
                words = sorted(self._known, key=len, reverse=True)
                self._pattern = re.compile(r"(?<![\w.-])(" + "|".join(map(re.escape, words)) + r")(?![\w-])",
                                           re.IGNORECASE)
            value = self._pattern.sub(lambda m: self._known[m.group(0).lower()], value)
        value = _USER.sub(lambda m: self.user(m.group(0)), value)
        value = _IPV4.sub(lambda m: self.ip(m.group(0)), value)
        value = _IPV6.sub(lambda m: self.ip(m.group(0)) if _is_ip(m.group(0)) else m.group(0), value)
        value = _UNC.sub(lambda m: "\\\\" + self._unc(m.group(1)), value)
        return _HOST.sub(lambda m: self._host(m.group(0)), value)

    def _unc(self, server: str) -> str:
        if server in self._originals:  # already an alias (text pseudonymized twice): one alias, restorable
            return server
        return self._original(self._alias("host", server) + ".internal", server)

    def _host(self, host: str) -> str:
        if host in self._originals:  # already an alias (text pseudonymized twice)
            return host
        if "." in host and self._privacy.internal_host(host):
            return self._original(self._alias("host", host.lower().rstrip(".")) + ".internal", host)
        return host

    def restore(self, obj):
        """Map aliases made by this pseudonymizer back to the real values, in a string or inside dicts and lists
        (e.g. a model's reply). The tenant ("customer") is left as it is: the word is too common."""
        if isinstance(obj, dict):
            return {k: self.restore(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.restore(v) for v in obj]
        if not isinstance(obj, str) or not obj or not self._originals:
            return obj
        if self._restore_pattern is None:
            aliases = sorted(self._originals, key=len, reverse=True)  # "net-x.h-y" before any shorter alias
            self._restore_pattern = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, aliases)) + r")(?![\w-])")
        return self._restore_pattern.sub(lambda m: self._originals[m.group(0)], obj)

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
    for c in content["cases"].values():
        p.learn(c["entity"], "entity")
    for g in content["gaps"]:
        for rule in g["rules"]:
            p.learn(rule, "rule")
    for u in content["stats"]["top_users"]:
        p.learn(u["entity"], "entity")
    for site in [content["report"].get("location"), *(s["location"] for s in content.get("locations", []))]:
        p.learn(site, "location")
    for g in content["gaps"]:
        for item in g.get("locations", []):
            for site in (*item["allowed_at"], *item["blocked_at"]):
                p.learn(site, "location")
    logs = content.get("logs", [])
    out = p.deep({k: v for k, v in content.items() if k != "logs"})
    if logs:  # by column, like the raw log export: fast enough for a big month
        by_column = {"source_user": p.user, "source_address": p.ip, "destination_address": p.ip, "rule": p.rule,
                     "prisma_access_location": p.location}
        out["logs"] = [{k: by_column[k](v) if k in by_column else p.text(v, known=False) for k, v in row.items()}
                       for row in logs]
    out["report"]["tenant"] = "customer"
    return out


# Columns rewritten in a raw log export; Packet is dropped (payloads can hold anything).
LOG_FIELDS = {"Source User": "user", "Destination User": "user", "Source Address": "ip",
              "Destination Address": "ip", "Rule": "rule", "Prisma Access Location": "location"}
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
