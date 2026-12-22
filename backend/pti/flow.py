"""Traffic flow of a case: Location -> Source -> Application -> Action -> Destination, weighted by log count.

Location depends on the direction: for outbound traffic the Prisma Access location the user or host connected
through (site, region or mobile users), for inbound traffic the country of the attacking address.

The matched security rule is not part of the path (it says which policy inspected the traffic, not who talked to
whom); it is returned on the side, for the policy-gap hint on default rules.

Outbound cases start at the internal source IPs of the user or host; inbound cases start at the attacking IPs, and
each targeted server carries the Prisma Access locations it was seen at. Destinations are domains (base domains for
proxy/VPN and noise cases) for DNS queries and URLs, otherwise IP:port. The busiest locations, sources and
destinations are kept and the rest folded into one "N other ..." node, so a case with hundreds of domains still reads
at a glance.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .domains import base_domain, host_of

COLUMNS = ["Location", "Source", "Application", "Action", "Destination"]
LOC, SRC, APP, ACT, DST = range(5)
TOP_LOCATIONS = 5
TOP_SOURCES = 6
TOP_DESTINATIONS = 10
ALLOWED = ("alert", "allow")  # actions that let the traffic through; the one definition for the whole tool


def action_kind(action: str) -> str:
    if action in ALLOWED:
        return "allowed"
    if action == "sinkhole":
        return "sinkhole"
    return "blocked"


def path(row: dict, is_dns: bool, sites: bool = True, inbound: bool = False) -> list[str]:
    """The five raw labels of one log (before the long tail is folded). With `sites`, domains are shown as their
    base domain; otherwise as the host itself."""
    site = base_domain if sites else host_of
    if is_dns and row.get("file_name"):
        dst = site(row["file_name"])
    elif row.get("url_domain") and host_of(row["url_domain"]):
        dst = site(row["url_domain"])
    else:
        ip, port = row.get("destination_address") or "?", row.get("destination_port")
        dst = f"{ip}:{port}" if port else ip
    location = (row.get("source_location") if inbound else row.get("prisma_access_location")) or "(unknown)"
    return [location, row.get("source_address") or "?", row.get("application") or "(unknown app)", row.get("action") or "(none)",
            dst]


def link_iocs(flow_out: dict, iocs: list[dict], sites: bool) -> None:
    """Mark each destination node with the case IOC it stands for (`ioc`: {type, value}), so the diagram can show
    that indicator's threat-intel verdict. Destinations are labelled as sites, hosts or IP:port, IOCs as hosts, sites,
    URLs or IPs: both are brought to the destination's form before matching; the busiest IOC wins."""
    site = base_domain if sites else host_of
    best: dict[str, dict] = {}
    for i in iocs:  # busiest first within a type
        kind, value = i["type"], i["value"]
        labels = {value} if kind == "ip" else {site(value), host_of(value)} if kind in ("domain", "url") else set()
        for label in labels:
            best.setdefault(label, i)
    for n in flow_out["nodes"]:
        if n["column"] != DST:
            continue
        label = n["name"]
        hit = best.get(label)
        if not hit and ":" in label:  # IP:port -> the IP
            ip, _, port = label.rpartition(":")
            hit = best.get(ip) if port.isdigit() else None
        if hit:
            n["ioc"] = {"type": hit["type"], "value": hit["value"]}


class Folder:
    """Maps raw labels to what the diagram shows: the top ones as they are, the rest as one "other" node."""

    def __init__(self, weighted_paths: list[tuple[list[str], int]]):
        def keep(col: int, top: int) -> set[str]:
            totals = Counter()
            for p, n in weighted_paths:
                totals[p[col]] += n
            ranked = sorted(totals, key=lambda k: (-totals[k], k))
            return set(ranked if len(ranked) <= top + 1 else ranked[:top]), len(ranked)

        (self.loc, n_loc), (self.src, n_src) = keep(LOC, TOP_LOCATIONS), keep(SRC, TOP_SOURCES)
        self.dst, n_dst = keep(DST, TOP_DESTINATIONS)
        self.other_loc = f"{n_loc - len(self.loc)} other locations"
        self.other_src = f"{n_src - len(self.src)} other sources"
        self.other_dst = f"{n_dst - len(self.dst)} other destinations"

    def fold(self, p: list[str]) -> list[str]:
        return [p[LOC] if p[LOC] in self.loc else self.other_loc, p[SRC] if p[SRC] in self.src else self.other_src,
                p[APP], p[ACT], p[DST] if p[DST] in self.dst else self.other_dst]


KEYS = ("source_address", "application", "action", "file_name", "url_domain", "destination_address",
        "destination_port", "rule", "source_location", "prisma_access_location")


def build(rows: list[tuple], is_dns: bool, sites: bool = True, inbound: bool = False) -> tuple[dict, Folder]:
    """`rows`: the KEYS columns followed by the number of logs."""
    weighted = [(path(dict(zip(KEYS, r[:-1])), is_dns, sites, inbound), r[-1]) for r in rows]
    rules: dict[str, int] = defaultdict(int)
    for r in rows:
        rules[r[KEYS.index("rule")] or "(no rule)"] += r[-1]
    # inbound: where the targeted server sits (the Prisma Access location that saw the traffic)
    server_sites: dict[str, set] = defaultdict(set)
    if inbound:
        for r, (p, _) in zip(rows, weighted):
            if r[KEYS.index("prisma_access_location")]:
                server_sites[p[DST]].add(r[KEYS.index("prisma_access_location")])
    folder = Folder(weighted)
    nodes: dict[tuple[int, str], int] = {}
    links: dict[tuple[int, int], int] = defaultdict(int)

    def node(col: int, label: str) -> int:
        return nodes.setdefault((col, label), len(nodes))

    for p, n in weighted:
        shown = folder.fold(p)
        ids = [node(i, label) for i, label in enumerate(shown)]
        for a, b in zip(ids, ids[1:]):
            links[(a, b)] += n
    # per column, busiest first and the folded "other" node last, so the diagram reads top-down by volume
    volume: dict[int, int] = defaultdict(int)
    for (a, b), v in links.items():
        volume[b] += v
        if a not in {t for _, t in links}:
            volume[a] += v
    folded = {folder.other_loc, folder.other_src, folder.other_dst}
    order = sorted(nodes.items(), key=lambda kv: (kv[0][0], kv[0][1] in folded, -volume[kv[1]], kv[0][1]))
    new_id = {old: new for new, (_, old) in enumerate(order)}
    out_nodes = [{"name": label, "column": col, **({"kind": action_kind(label)} if col == ACT else {}),
                  **({"locations": sorted(server_sites[label])} if col == DST and server_sites.get(label) else {})}
                 for (col, label), _ in order]
    out_links = sorted(({"source": new_id[a], "target": new_id[b], "value": v} for (a, b), v in links.items()),
                       key=lambda l: (l["source"], l["target"]))
    return {"columns": COLUMNS, "nodes": out_nodes, "links": out_links,
            "rules": [{"name": k, "logs": v} for k, v in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))],
            "total": sum(n for _, n in weighted)}, folder
