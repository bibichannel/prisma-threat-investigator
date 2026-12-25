"""Enrichment of case IOCs: which IOCs may leave the machine, the 7-day cache and the background job.

Only public IPs, external domains, URLs and file hashes are sent; usernames, private addresses and
domains under the configured internal suffixes never are.
"""
from __future__ import annotations

import ipaddress
import json
import os
import ssl
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import duckdb
import httpx
import truststore

from . import cases, packets
from .flow import ALLOWED
from .sources import (BY_NAME, KEY_NAMES, SOURCES, VERDICT_RANK, RateLimited, Source, SourceError, outbound_url,
                      url_host)

TTL = timedelta(days=7)
TYPES = ("ip", "domain", "url", "hash")
AUTO_TIERS = ("P1", "P2")
JOB_LIMIT = 300  # IOCs per background run; the rest waits for the next import or a manual run
# Free-tier daily quotas. Background runs use at most BACKGROUND_SHARE of them so manual lookups still work.
DAILY_LIMITS = {"virustotal": 500, "abuseipdb": 1000, "greynoise": 25}
BACKGROUND_SHARE = 0.8
TYPE_ORDER = {"hash": 0, "url": 1, "domain": 2, "ip": 3}  # most specific indicators first
UNVERIFIED_HISTORY = 20  # unverified background runs kept in the status
DEFAULT_INTERNAL = [".local", ".lan", ".internal", ".intranet", ".localdomain", ".home.arpa", ".corp"]


class InvalidSetting(ValueError):
    pass


# ---- settings (local DuckDB; keys can also come from PTI_KEY_<NAME> environment variables) ----

def _setting(con, name: str, default=None):
    row = con.execute("SELECT value FROM settings WHERE name = ?", [name]).fetchone()
    return json.loads(row[0]) if row else default


def get_setting(con, name: str, default=None):
    return _setting(con, name, default)


def put_setting(con, name: str, value) -> None:
    _put(con, name, value)


def _put(con, name: str, value) -> None:
    if value is None:
        con.execute("DELETE FROM settings WHERE name = ?", [name])
    else:
        con.execute("INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)", [name, json.dumps(value)])


def api_key(con, name: str | None) -> str | None:
    if not name:
        return None
    return _setting(con, f"key.{name}") or os.environ.get(f"PTI_KEY_{name.upper()}") or None


def internal_suffixes(con) -> list[str]:
    return _setting(con, "internal_suffixes", DEFAULT_INTERNAL)


def customer_networks(con) -> list[str]:
    """The customer's own public ranges (egress NAT, published servers): treated as internal."""
    return _setting(con, "customer_networks", [])


def auto_enrich(con) -> bool:
    return _setting(con, "auto_enrich", True)


# ---- TLS verification (PTI_TLS_VERIFY / PTI_CA_BUNDLE win over the stored setting) ----------------

TLS_MODES = ("system", "ca_bundle", "off")
TLS_OFF_WARNING = ("TLS verification is off: anyone on the network path can read or change enrichment answers. "
                   "Use it only as a temporary workaround.")
TLS_HINT = ("TLS certificate not trusted, probably a proxy that inspects HTTPS. In Settings, set TLS verification "
            "to 'System trust store' or point it to the company CA bundle (PTI_TLS_VERIFY / PTI_CA_BUNDLE).")


def tls_config(con) -> dict:
    env_mode = os.environ.get("PTI_TLS_VERIFY", "").strip().lower()
    env_ca = os.environ.get("PTI_CA_BUNDLE", "").strip()
    if env_mode or env_ca:
        mode, ca, from_env = env_mode or "ca_bundle", env_ca or None, True
    else:
        mode, ca, from_env = _setting(con, "tls_mode", "system"), _setting(con, "ca_bundle"), False
    return {"mode": mode, "ca_bundle": ca if mode == "ca_bundle" else None, "from_env": from_env,
            "warning": TLS_OFF_WARNING if mode == "off" else None}


def tls_verify(mode: str, ca_bundle: str | None = None) -> ssl.SSLContext | bool:
    """The `verify` value for httpx. Raises InvalidSetting for an unknown mode or an unusable CA bundle."""
    if mode == "system":
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if mode == "ca_bundle":
        return ssl.create_default_context(cafile=_ca_bundle(ca_bundle))
    if mode == "off":
        return False
    raise InvalidSetting(f"unknown TLS verification mode: {mode} (use one of {', '.join(TLS_MODES)})")


def _ca_bundle(path: str | None) -> str:
    if not path or not path.strip():
        raise InvalidSetting("enter the path of the CA bundle (a PEM file)")
    p = Path(path.strip()).expanduser()
    if not p.is_file():
        raise InvalidSetting(f"CA bundle not found: {p}")
    try:
        pem = "-----BEGIN CERTIFICATE-----" in p.read_text(encoding="ascii", errors="replace")
        if pem:
            ssl.create_default_context(cafile=str(p))
    except (OSError, ssl.SSLError):
        pem = False
    if not pem:
        raise InvalidSetting(f"not a PEM certificate bundle: {p}")
    return str(p)


def configured_verify(con) -> tuple[ssl.SSLContext | bool, str | None]:
    """The `verify` value for outbound clients from the TLS setting, and an error when the setting is unusable (e.g.
    PTI_CA_BUNDLE points to a missing file): then the system trust store is used instead."""
    cfg = tls_config(con)
    try:
        return tls_verify(cfg["mode"], cfg["ca_bundle"]), None
    except InvalidSetting as e:
        return tls_verify("system"), f"{e}; using the system trust store instead"


def is_certificate_error(e: BaseException) -> bool:
    while e is not None:
        if isinstance(e, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(e):
            return True
        e = e.__cause__ or e.__context__
    return False


def settings(con) -> dict:
    keys = {k: api_key(con, k) is not None for k in KEY_NAMES}
    return {
        "sources": [{"name": s.name, "label": s.label, "types": list(s.types), "key": s.key,
                     "key_required": s.key_required, "signup": s.signup,
                     "usable": not s.key_required or keys.get(s.key, False)} for s in SOURCES],
        "keys": keys,
        "internal_suffixes": internal_suffixes(con),
        "customer_networks": customer_networks(con),
        "auto_enrich": auto_enrich(con),
        "tls": tls_config(con),
    }


def update_settings(con, keys: dict | None = None, suffixes: list[str] | None = None,
                    auto: bool | None = None, networks: list[str] | None = None, tls: dict | None = None) -> None:
    if tls is not None:
        mode = tls.get("mode") or "system"
        tls_verify(mode, tls.get("ca_bundle"))  # validate before anything is saved
        ca = _ca_bundle(tls.get("ca_bundle")) if mode == "ca_bundle" else None
    for name in keys or {}:
        if name not in KEY_NAMES:
            raise InvalidSetting(f"unknown API key name: {name}")
    cleaned = []
    for n in networks or []:
        if n.strip():
            try:
                cleaned.append(str(ipaddress.ip_network(n.strip(), strict=False)))
            except ValueError as e:
                raise InvalidSetting(f"not an IP range: {n}") from e
    if networks is not None:
        _put(con, "customer_networks", cleaned)
    for name, value in (keys or {}).items():
        _put(con, f"key.{name}", (value or "").strip() or None)
    if suffixes is not None:
        _put(con, "internal_suffixes", [s.strip().lower() for s in suffixes if s.strip()])
    if auto is not None:
        _put(con, "auto_enrich", bool(auto))
    if tls is not None:
        _put(con, "tls_mode", mode)
        _put(con, "ca_bundle", ca)


# ---- what may be sent ------------------------------------------------------------------------

class Privacy:
    """What may leave the machine: public IPs outside the customer's ranges, external domains, URLs, hashes."""

    def __init__(self, suffixes: list[str], networks: list[str] = ()):
        self.suffixes = suffixes
        self.networks = [ipaddress.ip_network(n) for n in networks]

    def internal_ip(self, ip: str) -> bool:
        if not packets.routable(ip):
            return True
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self.networks)

    def internal_host(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        if "." not in host:
            return True  # single-label names are internal
        return any(host == s.lstrip(".") or host.endswith("." + s.lstrip(".")) for s in self.suffixes)

    def shareable(self, kind: str, value: str) -> bool:
        if kind not in TYPES or not value:
            return False
        if kind == "hash":
            return True
        host = url_host(value) if kind == "url" else value
        if kind == "ip" or _is_ip(host):
            return not self.internal_ip(host)
        return not self.internal_host(host)


def privacy(con) -> Privacy:
    return Privacy(internal_suffixes(con), customer_networks(con))


def _is_ip(text: str | None) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except (TypeError, ValueError):
        return False


# ---- the engine --------------------------------------------------------------------------------

def default_http(verify: ssl.SSLContext | bool) -> httpx.Client:
    return httpx.Client(timeout=15.0, verify=verify, headers={"User-Agent": "prisma-threat-investigator"})


class Enricher:
    def __init__(self, con, http_factory: Callable[[ssl.SSLContext | bool], httpx.Client] | None = None,
                 clock: Callable[[], datetime] | None = None, sleep: Callable[[float], None] = time.sleep):
        self.con = con
        self._http_factory = http_factory or default_http
        self.tls_error: str | None = None
        self.http = self._build_http(con)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.sleep = sleep
        self._lock = threading.Lock()
        self._pending: deque[str] = deque()
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._last_call: dict[str, float] = {}  # per source, for free-tier pacing across a whole run
        self._pace: dict[str, threading.Lock] = {}  # per source, held while waiting for its next turn
        self._status = {"running": False, "tenant": None, "done": 0, "total": 0, "errors": {}, "finished_at": None,
                        "verified": None, "tls_warning": None, "unverified_runs": []}

    def _build_http(self, con) -> httpx.Client:
        verify, self.tls_error = configured_verify(con)
        return self._http_factory(verify)

    def reload_tls(self, con) -> None:
        """Rebuild the shared HTTP client after the TLS setting changed; lookups in flight finish on the old one."""
        self.http = self._build_http(con)

    @property
    def status(self) -> dict:
        with self._lock:
            return {**self._status, "errors": dict(self._status["errors"]),
                    "unverified_runs": list(self._status["unverified_runs"])}

    def _now(self) -> datetime:
        return self.clock().astimezone(timezone.utc).replace(tzinfo=None)

    # -- lookups --

    def enrich(self, con, iocs: list[dict], force=False, throttle=False, skip: set[str] | None = None,
               errors: dict | None = None, share: float = BACKGROUND_SHARE) -> None:
        """Look up each shareable IOC in every usable source, unless a fresh cached answer exists. With `throttle`,
        lookups keep to `share` of each source's daily quota and to its free-tier pacing."""
        priv = privacy(con)
        for ioc in iocs:
            if self._stop.is_set():
                return
            if not priv.shareable(ioc["type"], ioc["value"]):
                continue
            fresh = set() if force else self._fresh(con, ioc["type"], ioc["value"])
            for src in SOURCES:
                if ioc["type"] not in src.types or src.name in fresh or src.name in (skip or set()):
                    continue
                key = api_key(con, src.key)
                if src.key_required and not key:
                    continue
                if throttle and not self._within_quota(con, src.name, share):
                    if skip is not None:
                        skip.add(src.name)
                    if errors is not None:
                        whose = "background runs" if share == BACKGROUND_SHARE else "lookups"
                        with self._lock:
                            errors[src.name] = (f"daily quota for {whose} used "
                                                f"({self._quota(src.name, share)}); the rest waits for tomorrow")
                    continue
                if throttle and src.min_interval:
                    self._wait_turn(src)
                self._last_call[src.name] = time.monotonic()
                self._lookup(con, src, ioc["type"], ioc["value"], key, skip, errors)

    def _wait_turn(self, src: Source) -> None:
        """Wait until the source may be asked again; callers at the same time (two AI runs) go one after the other."""
        with self._lock:
            turn = self._pace.setdefault(src.name, threading.Lock())
        with turn:
            wait = src.min_interval - (time.monotonic() - self._last_call.get(src.name, -1e9))
            if wait > 0:
                self.sleep(wait)
            self._last_call[src.name] = time.monotonic()

    def _lookup(self, con, src: Source, kind, value, key, skip, errors) -> None:
        verdict = summary = link = error = None
        details = {}
        sent = outbound_url(value) if kind == "url" else value
        try:
            f = src.lookup(self.http, kind, sent, key, now=self.clock())
            verdict, summary, link, details = f.verdict, f.summary, f.link, f.details
        except RateLimited as e:
            error = str(e)
            if skip is not None:
                skip.add(src.name)  # don't hammer a source that said stop
        except (SourceError, httpx.HTTPError) as e:
            error = TLS_HINT if is_certificate_error(e) else (str(e) or type(e).__name__)
        except Exception as e:  # noqa: BLE001 - one bad answer must not stop the other lookups
            error = f"unexpected answer ({type(e).__name__})"
        if error and errors is not None:
            with self._lock:
                errors[src.name] = error
        try:
            if error:
                # keep the last good answer visible; the error marks it stale so it is retried next time
                updated = con.execute("UPDATE enrichment SET error = ? WHERE kind = ? AND value = ? AND source = ? "
                                      "RETURNING 1", [error, kind, value, src.name]).fetchall()
                if updated:
                    return
            con.execute("""INSERT OR REPLACE INTO enrichment
                           (kind, value, source, fetched_at, verdict, summary, link, details, error)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        [kind, value, src.name, self._now(), verdict, summary, link, json.dumps(details), error])
        except duckdb.Error as e:  # e.g. the same row written by a manual lookup and the background run
            if errors is not None:
                with self._lock:
                    errors[src.name] = f"not saved ({type(e).__name__})"

    def _quota(self, source: str, share: float = BACKGROUND_SHARE) -> int | None:
        limit = DAILY_LIMITS.get(source)
        return None if limit is None else int(limit * share)

    def _within_quota(self, con, source: str, share: float = BACKGROUND_SHARE) -> bool:
        quota = self._quota(source, share)
        if quota is None:
            return True
        day_start = self._now().replace(hour=0, minute=0, second=0, microsecond=0)
        used = con.execute("SELECT count(*) FROM enrichment WHERE source = ? AND fetched_at >= ?",
                           [source, day_start]).fetchone()[0]
        return used < quota

    def missing(self, con, ioc: dict) -> list[str]:
        """Usable sources (key set or not needed) with no fresh answer for a shareable IOC: what `enrich` would look
        up now."""
        if not privacy(con).shareable(ioc["type"], ioc["value"]):
            return []
        fresh = self._fresh(con, ioc["type"], ioc["value"])
        return [s.name for s in SOURCES if ioc["type"] in s.types and s.name not in fresh
                and (api_key(con, s.key) or not s.key_required)]

    def _fresh(self, con, kind, value) -> set[str]:
        rows = con.execute("""SELECT source FROM enrichment
                              WHERE kind = ? AND value = ? AND error IS NULL AND fetched_at >= ?""",
                           [kind, value, self._now() - TTL]).fetchall()
        return {r[0] for r in rows}

    # -- results --

    def attach(self, con, iocs: list[dict]) -> list[dict]:
        return attach(con, iocs)

    # -- background job for a tenant's P1/P2 cases --

    def schedule(self, tenant: str) -> None:
        with self._lock:
            if tenant not in self._pending:
                self._pending.append(tenant)
            self._status["running"] = True
            if self._worker is None:
                self._worker = threading.Thread(target=self._work, daemon=True, name="enrich")
                self._worker.start()

    def _work(self) -> None:
        con = self.con.cursor()
        try:
            while not self._stop.is_set():
                with self._lock:
                    if not self._pending:
                        # cleared under the lock, so a schedule() from now on starts a new worker
                        self._worker = None
                        self._status.update(running=False, finished_at=self._now().isoformat())
                        return
                    tenant = self._pending.popleft()
                self._run(con, tenant)
        finally:
            with self._lock:
                if self._stop.is_set():
                    self._worker = None
                    self._status["running"] = False
            con.close()

    def _run(self, con, tenant: str) -> None:
        iocs = self.tier_iocs(con, tenant)
        errors: dict = {}
        warning = tls_config(con)["warning"]
        with self._lock:
            self._status.update(tenant=tenant, done=0, total=len(iocs), errors=errors,
                                verified=warning is None, tls_warning=warning)
            if warning:  # keep a record of which runs went unverified
                runs = self._status["unverified_runs"]
                runs.append({"tenant": tenant, "started_at": self._now().isoformat()})
                del runs[:-UNVERIFIED_HISTORY]
        skip = {s.name for s in SOURCES if s.on_demand}
        for ioc in iocs:
            if self._stop.is_set():
                return
            try:
                self.enrich(con, [ioc], throttle=True, skip=skip, errors=errors)
            except Exception as e:  # noqa: BLE001 - keep the job alive; show the error
                with self._lock:
                    errors["job"] = f"{type(e).__name__}: {e}"
            with self._lock:
                self._status["done"] += 1

    def tier_iocs(self, con, tenant: str) -> list[dict]:
        """Shareable IOCs of open P1/P2 cases that still need a lookup, most urgent first, capped at JOB_LIMIT.

        IOCs with a fresh answer from every background source are left out, so each run moves on to the next ones.
        Those that only miss answers from failed lookups come last: a source that keeps failing must not hold up the
        rest. Within both groups the busiest IOCs of every case (ENRICH_LIMIT) come before the rest of any case, so one
        large case does not delay the others. Then the order is: P1 before P2, then traffic that was let through (alert/allow) before
        blocked traffic, then hashes and URLs before domains before IPs, then the case score."""
        priv = privacy(con)
        best: dict[tuple[str, str], tuple] = {}
        for c in cases.list_cases(con, tenant=tenant, status="open", limit=100000):
            if c["tier"] not in AUTO_TIERS:
                continue
            allowed = bool(set(ALLOWED) & set(c["actions"]))
            for n, ioc in enumerate(cases.case_iocs(con, c["id"])):
                k = (ioc["type"], ioc["value"])
                if not priv.shareable(*k):
                    continue
                rank = (n >= cases.ENRICH_LIMIT, AUTO_TIERS.index(c["tier"]), 0 if allowed else 1,
                        TYPE_ORDER.get(ioc["type"], 9), -c["score"])
                if k not in best or rank < best[k]:
                    best[k] = rank
        retry = self._pending_lookups(con)
        ordered = sorted((k for k in best if retry(k) is not None), key=lambda k: (retry(k), best[k], k))
        return [{"type": t, "value": v} for t, v in ordered[:JOB_LIMIT]]

    def _pending_lookups(self, con) -> Callable[[tuple[str, str]], bool | None]:
        """For an IOC (type, value): None when every background source has a fresh answer, True when all that is
        missing are failed lookups to retry, False when a source was never asked or its answer expired."""
        usable = [s for s in SOURCES if not s.on_demand and (not s.key_required or api_key(con, s.key))]
        oldest = self._now() - TTL
        fresh, failed = set(), set()
        for kind, value, source, fetched_at, error in con.execute(
                "SELECT kind, value, source, fetched_at, error FROM enrichment").fetchall():
            if error is not None:
                failed.add((kind, value, source))
            elif fetched_at >= oldest:
                fresh.add((kind, value, source))

        def retry(ioc: tuple[str, str]) -> bool | None:
            missing = [(*ioc, s.name) for s in usable if ioc[0] in s.types and (*ioc, s.name) not in fresh]
            return all(m in failed for m in missing) if missing else None
        return retry

    def shutdown(self) -> None:
        self._stop.set()
        if self._worker:
            self._worker.join(timeout=5)


def attach(con, iocs: list[dict]) -> list[dict]:
    """Add `shareable` and the cached `enrichment` (or None) to each IOC."""
    priv = privacy(con)
    for ioc in iocs:
        ioc["shareable"] = priv.shareable(ioc["type"], ioc["value"])
        rows = con.execute("""SELECT source, fetched_at, verdict, summary, link, error FROM enrichment
                              WHERE kind = ? AND value = ?""", [ioc["type"], ioc["value"]]).fetchall() \
            if ioc["shareable"] else []
        ioc["enrichment"] = _summarise(rows) if rows else None
    return iocs


def cached(con) -> dict[tuple[str, str], dict]:
    """Every cached answer, (kind, value) -> enrichment as in `attach`: one query for a whole report."""
    found: dict[tuple[str, str], list] = {}
    for kind, value, *row in con.execute("SELECT kind, value, source, fetched_at, verdict, summary, link, error "
                                         "FROM enrichment").fetchall():
        found.setdefault((kind, value), []).append(row)
    return {key: _summarise(rows) for key, rows in found.items()}


def _summarise(rows) -> dict:
    sources = []
    for name, fetched_at, verdict, summary, link, error in rows:
        src = BY_NAME.get(name)
        sources.append({"source": name, "label": src.label if src else name, "verdict": verdict,
                        "summary": summary, "link": link, "error": error,
                        "fetched_at": fetched_at and fetched_at.isoformat()})
    order = [s.name for s in SOURCES]
    sources.sort(key=lambda s: order.index(s["source"]) if s["source"] in order else 99)
    ok = [s for s in sources if s["verdict"]]  # a failed refresh keeps the previous answer
    verdict = max((s["verdict"] for s in ok), key=lambda v: VERDICT_RANK.get(v, 0), default="unknown")
    return {
        "verdict": verdict,
        "flagged_by": [s["label"] for s in ok if s["verdict"] in ("malicious", "suspicious")],
        "checked_at": max((s["fetched_at"] for s in sources if s["fetched_at"]), default=None),
        "sources": sources,
    }
