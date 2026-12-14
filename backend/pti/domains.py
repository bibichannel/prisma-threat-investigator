"""Base ("registrable") domains: the part of a host name that one owner registers, per the Public Suffix List.

"a.b.example.co.uk" -> "example.co.uk". Proxy/VPN services and DGAs spread over many subdomains; grouping them by base
domain keeps IOC lists short and saves threat-intel quota. The list snapshot shipped with tldextract is used, so
nothing is downloaded. Names under a suffix the list does not know (internal or reserved TLDs) keep their last two
labels.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def host_of(value: str | None) -> str:
    """Host name of a domain or URL as logged by SLS (no scheme), lower case, without the trailing dot."""
    v = (value or "").strip().lower()
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0].split("?", 1)[0]
    if v.count(":") == 1:  # host:port
        v = v.split(":", 1)[0]
    return v.rstrip(".")


@lru_cache(maxsize=65536)
def base_domain(value: str | None) -> str:
    host = host_of(value)
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    parts = _extract(host)
    if parts.suffix and parts.domain:
        return f"{parts.domain}.{parts.suffix}"
    labels = [x for x in host.split(".") if x]
    return ".".join(labels[-2:])
