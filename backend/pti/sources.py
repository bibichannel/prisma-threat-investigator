"""Threat-intelligence sources used to enrich IOCs.

Each source turns one HTTP lookup into a `Finding`: a verdict (malicious, suspicious, harmless or unknown),
a one-line summary and a link to the source's own page. Only the IOC value is ever sent.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import quote, urlsplit

import httpx

VERDICT_RANK = {"unknown": 0, "harmless": 1, "suspicious": 2, "malicious": 3}


class SourceError(Exception):
    """The lookup failed (network, HTTP error, unexpected answer)."""


class RateLimited(SourceError):
    """The source refused more lookups for now (HTTP 429 or quota message)."""


@dataclass
class Finding:
    verdict: str
    summary: str
    link: str | None = None
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Source:
    name: str
    label: str
    types: tuple[str, ...]
    key: str | None          # settings name of the API key; shared by the abuse.ch sources
    key_required: bool
    signup: str
    lookup: Callable[..., Finding]  # (http, kind, value, key, now=datetime) -> Finding
    min_interval: float = 0.0  # seconds between calls in background runs (free-tier limits)
    on_demand: bool = False  # quota too small for background runs: only asked for one case at a time


def _get(http: httpx.Client, url: str, **kw) -> httpx.Response | None:
    return _check(http.get(url, **kw))


def _post(http: httpx.Client, url: str, **kw) -> httpx.Response | None:
    return _check(http.post(url, **kw))


def _check(r: httpx.Response) -> httpx.Response | None:
    """None for 'not found'; raises for limits and errors."""
    if r.status_code == 429:
        raise RateLimited("rate limited")
    if r.status_code == 404:
        return None
    if r.status_code in (401, 403):
        raise SourceError(f"HTTP {r.status_code}: API key rejected")
    if r.status_code >= 400:
        raise SourceError(f"HTTP {r.status_code}")
    return r


def _json(r: httpx.Response) -> dict:
    try:
        return r.json()
    except ValueError as e:
        raise SourceError("unexpected answer (not JSON)") from e


NOT_FOUND = Finding("unknown", "not found")


# ---- VirusTotal ----------------------------------------------------------------------

def _vt_path(kind: str, value: str) -> tuple[str, str]:
    if kind == "ip":
        return f"ip_addresses/{value}", f"ip-address/{value}"
    if kind == "domain":
        return f"domains/{value}", f"domain/{value}"
    if kind == "hash":
        return f"files/{value}", f"file/{value}"
    url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    return f"urls/{url_id}", f"url/{url_id}"


def virustotal(http, kind, value, key, **_) -> Finding:
    api, gui = _vt_path(kind, value)
    r = _get(http, f"https://www.virustotal.com/api/v3/{api}", headers={"x-apikey": key})
    if r is None:
        return NOT_FOUND
    attrs = _json(r).get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats") or {}
    bad, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    total = sum(v for v in stats.values() if isinstance(v, int))
    verdict = ("malicious" if bad >= 3 else "suspicious" if bad or sus >= 2
               else "harmless" if stats.get("harmless", 0) else "unknown")
    summary = f"{bad}/{total} engines malicious" + (f", {sus} suspicious" if sus else "")
    names = attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
    if names:
        summary += f" · {names}"
    return Finding(verdict, summary, f"https://www.virustotal.com/gui/{gui}",
                   {"stats": stats, "reputation": attrs.get("reputation")})


# ---- AbuseIPDB -----------------------------------------------------------------------

def abuseipdb(http, kind, value, key, **_) -> Finding:
    r = _get(http, "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90},
             headers={"Key": key, "Accept": "application/json"})
    if r is None:
        return NOT_FOUND
    d = _json(r).get("data", {})
    score, reports = d.get("abuseConfidenceScore", 0) or 0, d.get("totalReports", 0) or 0
    verdict = ("malicious" if score >= 75 else "suspicious" if score >= 25
               else "harmless" if reports == 0 and d.get("isWhitelisted") else "unknown")
    parts = [f"confidence {score}%", f"{reports} reports"]
    parts += [p for p in (d.get("usageType"), d.get("isp"), d.get("countryCode")) if p]
    if d.get("isTor"):
        parts.append("Tor exit")
    return Finding(verdict, " · ".join(parts), f"https://www.abuseipdb.com/check/{value}",
                   {"score": score, "reports": reports, "tor": bool(d.get("isTor"))})


# ---- AlienVault OTX ------------------------------------------------------------------

OTX_SUSPICIOUS_PULSES = 5


def otx(http, kind, value, key, **_) -> Finding:
    section = {"domain": "domain", "hash": "file", "url": "url"}.get(kind) or ("IPv6" if ":" in value else "IPv4")
    r = _get(http, f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
             headers={"X-OTX-API-KEY": key} if key else {})
    if r is None:
        return NOT_FOUND
    d = _json(r)
    pulses = (d.get("pulse_info") or {}).get("count", 0) or 0
    if d.get("validation"):
        return Finding("harmless", "allow-listed by OTX", f"https://otx.alienvault.com/indicator/{section.lower()}/{value}")
    # Many benign indicators appear in a few community pulses; only many pulses are a signal.
    return Finding("suspicious" if pulses >= OTX_SUSPICIOUS_PULSES else "unknown", f"{pulses} pulses",
                   f"https://otx.alienvault.com/indicator/{section.lower()}/{quote(value, safe='')}",
                   {"pulses": pulses})


# ---- abuse.ch (URLhaus, ThreatFox, MalwareBazaar; one Auth-Key) -----------------------

def urlhaus(http, kind, value, key, **_) -> Finding:
    if kind == "hash" and len(value) not in (32, 64):
        return Finding("unknown", "only MD5 and SHA256 are searchable")
    path, form = {"url": ("url", {"url": value}), "domain": ("host", {"host": value}),
                  "ip": ("host", {"host": value})}.get(kind) or ("payload", {"sha256_hash" if len(value) == 64
                                                                            else "md5_hash": value})
    r = _post(http, f"https://urlhaus-api.abuse.ch/v1/{path}/", data=form, headers={"Auth-Key": key})
    d = _json(r) if r is not None else {}
    if d.get("query_status") != "ok":
        return NOT_FOUND
    if path == "url":
        summary = f"malware URL ({d.get('url_status', '?')}) · {d.get('threat') or 'malware'}"
        link = d.get("urlhaus_reference")
    elif path == "host":
        summary = f"{d.get('url_count', len(d.get('urls') or []))} malware URLs on this host"
        link = d.get("urlhaus_reference")
    else:
        summary = f"payload seen {d.get('url_count', '?')} times · {d.get('signature') or 'unknown family'}"
        link = None
    return Finding("malicious", summary, link)


def threatfox(http, kind, value, key, **_) -> Finding:
    body = ({"query": "search_hash", "hash": value} if kind == "hash"
            else {"query": "search_ioc", "search_term": value, "exact_match": True})
    r = _post(http, "https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": key})
    d = _json(r) if r is not None else {}
    hits = d.get("data") if d.get("query_status") == "ok" and isinstance(d.get("data"), list) else []
    if not hits:
        return NOT_FOUND
    top = max(hits, key=lambda h: h.get("confidence_level") or 0)
    summary = f"{top.get('malware_printable') or 'malware'} · {top.get('threat_type') or 'ioc'} · confidence {top.get('confidence_level', '?')}%"
    return Finding("malicious", summary, f"https://threatfox.abuse.ch/ioc/{top['id']}/" if top.get("id") else None)


def malwarebazaar(http, kind, value, key, **_) -> Finding:
    r = _post(http, "https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value},
              headers={"Auth-Key": key})
    d = _json(r) if r is not None else {}
    if d.get("query_status") != "ok" or not d.get("data"):
        return NOT_FOUND
    s = d["data"][0]
    return Finding("malicious", f"{s.get('signature') or 'malware sample'} · {s.get('file_type') or '?'}",
                   f"https://bazaar.abuse.ch/sample/{s.get('sha256_hash', value)}/")


# ---- GreyNoise, Shodan InternetDB, RDAP, ipinfo ---------------------------------------

def greynoise(http, kind, value, key, **_) -> Finding:
    r = _get(http, f"https://api.greynoise.io/v3/community/{value}", headers={"key": key} if key else {})
    if r is None:
        return Finding("unknown", "not seen scanning the internet")
    d = _json(r)
    cls = d.get("classification") or "unknown"
    if d.get("riot"):
        return Finding("harmless", f"known business service · {d.get('name') or ''}".strip(" ·"), d.get("link"))
    verdict = {"malicious": "malicious", "suspicious": "suspicious", "benign": "harmless"}.get(cls, "unknown")
    summary = f"internet scanner · {cls}" if d.get("noise") else cls
    if d.get("last_seen"):
        summary += f" · last seen {d['last_seen']}"
    return Finding(verdict, summary, d.get("link"))


def internetdb(http, kind, value, key, **_) -> Finding:
    r = _get(http, f"https://internetdb.shodan.io/{value}")
    if r is None:
        return Finding("unknown", "no open services recorded")
    d = _json(r)
    parts = []
    if d.get("ports"):
        parts.append("ports " + ", ".join(str(p) for p in d["ports"][:10]))
    if d.get("vulns"):
        parts.append(f"{len(d['vulns'])} CVEs")
    if d.get("tags"):
        parts.append("tags " + ", ".join(d["tags"]))
    if d.get("hostnames"):
        parts.append(d["hostnames"][0])
    return Finding("unknown", " · ".join(parts) or "no open services recorded",
                   f"https://www.shodan.io/host/{value}", {"vulns": d.get("vulns", [])[:20]})


NEW_DOMAIN_DAYS = 30


def rdap(http, kind, value, key, now: datetime | None = None, **_) -> Finding:
    r = http.get(f"https://rdap.org/{'domain' if kind == 'domain' else 'ip'}/{value}", follow_redirects=True)
    if _check(r) is None:
        return NOT_FOUND
    d = _json(r)
    if kind == "ip":
        parts = [p for p in (d.get("name"), d.get("country"), d.get("handle")) if p]
        return Finding("unknown", " · ".join(parts) or "registered", None)
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    registered = events.get("registration")
    registrar = next((_vcard_name(e) for e in d.get("entities", []) if "registrar" in (e.get("roles") or [])), None)
    verdict, parts = "unknown", []
    if registered:
        when = datetime.fromisoformat(registered.replace("Z", "+00:00"))
        age = ((now or datetime.now(timezone.utc)) - when).days
        parts.append(f"registered {registered[:10]} ({age} days ago)")
        if age < NEW_DOMAIN_DAYS:
            verdict = "suspicious"
            parts.append("newly registered")
    if registrar:
        parts.append(registrar)
    return Finding(verdict, " · ".join(parts) or "registered", None, {"registered": registered})


def _vcard_name(entity: dict) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn":
            return item[3]
    return None


def ipinfo(http, kind, value, key, **_) -> Finding:
    r = _get(http, f"https://api.ipinfo.io/lite/{value}", params={"token": key})
    if r is None:
        return NOT_FOUND
    d = _json(r)
    parts = [p for p in (d.get("asn"), d.get("as_name"), d.get("country")) if p]
    return Finding("unknown", " · ".join(parts) or "no data", f"https://ipinfo.io/{value}")


SOURCES: list[Source] = [
    Source("virustotal", "VirusTotal", ("ip", "domain", "url", "hash"), "virustotal", True,
           "https://www.virustotal.com/gui/join-us", virustotal, min_interval=15.0),
    Source("abuseipdb", "AbuseIPDB", ("ip",), "abuseipdb", True, "https://www.abuseipdb.com/register", abuseipdb),
    Source("otx", "AlienVault OTX", ("ip", "domain", "url", "hash"), "otx", False,
           "https://otx.alienvault.com/", otx),
    Source("urlhaus", "URLhaus (abuse.ch)", ("url", "domain", "ip", "hash"), "abusech", True,
           "https://auth.abuse.ch/", urlhaus),
    Source("threatfox", "ThreatFox (abuse.ch)", ("url", "domain", "ip", "hash"), "abusech", True,
           "https://auth.abuse.ch/", threatfox),
    Source("malwarebazaar", "MalwareBazaar (abuse.ch)", ("hash",), "abusech", True,
           "https://auth.abuse.ch/", malwarebazaar),
    Source("greynoise", "GreyNoise Community", ("ip",), "greynoise", False,
           "https://viz.greynoise.io/signup", greynoise, min_interval=1.0, on_demand=True),
    Source("internetdb", "Shodan InternetDB", ("ip",), None, False, "https://internetdb.shodan.io/", internetdb),
    Source("rdap", "RDAP (registration)", ("domain", "ip"), None, False, "https://about.rdap.org/", rdap),
    Source("ipinfo", "IPinfo Lite", ("ip",), "ipinfo", True, "https://ipinfo.io/signup", ipinfo),
]
BY_NAME = {s.name: s for s in SOURCES}
KEY_NAMES = sorted({s.key for s in SOURCES if s.key})


def url_host(url: str) -> str | None:
    try:
        return urlsplit(url if "://" in url else f"http://{url}").hostname
    except ValueError:
        return None


def outbound_url(url: str) -> str:
    """The form of a URL sent to sources: scheme, host, port and path only. Query strings, fragments and
    user info can carry user names or tokens, so they are dropped."""
    parts = urlsplit(url if "://" in url else f"http://{url}")
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme or 'http'}://{host}{port}{parts.path or '/'}"
