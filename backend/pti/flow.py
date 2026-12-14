"""Traffic flow of a case, for a Sankey diagram: Source -> Rule -> Action -> Destination, weighted by log count.

Outbound cases start at the internal source IPs of the user or host; inbound cases start at the attacking IPs.
Destinations are domains (base domains for proxy/VPN and noise cases) for DNS queries and URLs, otherwise IP:port. The busiest sources and destinations
are kept and the rest folded into one "N other ..." node, so a case with hundreds of domains still reads at a glance.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .domains import base_domain, host_of

COLUMNS = ["Source", "Rule", "Action", "Destination"]
TOP_SOURCES = 6
TOP_DESTINATIONS = 10
ALLOWED = {"alert", "allow"}


def action_kind(action: str) -> str:
    if action in ALLOWED:
        return "allowed"
    if action == "sinkhole":
        return "sinkhole"
    return "blocked"


def path(row: dict, is_dns: bool, sites: bool = True) -> list[str]:
    """The four raw labels of one log (before the long tail is folded). With `sites`, domains are shown as their
    base domain; otherwise as the host itself."""
    site = base_domain if sites else host_of
    if is_dns and row.get("file_name"):
        dst = site(row["file_name"])
    elif row.get("url_domain") and host_of(row["url_domain"]):
        dst = site(row["url_domain"])
    else:
        ip, port = row.get("destination_address") or "?", row.get("destination_port")
        dst = f"{ip}:{port}" if port else ip
    return [row.get("source_address") or "?", row.get("rule") or "(no rule)", row.get("action") or "(none)", dst]


class Folder:
    """Maps raw labels to what the diagram shows: the top ones as they are, the rest as one "other" node."""

    def __init__(self, weighted_paths: list[tuple[list[str], int]]):
        def keep(col: int, top: int) -> set[str]:
            totals = Counter()
            for p, n in weighted_paths:
                totals[p[col]] += n
            ranked = sorted(totals, key=lambda k: (-totals[k], k))
            return set(ranked if len(ranked) <= top + 1 else ranked[:top]), len(ranked)

        (self.src, n_src), (self.dst, n_dst) = keep(0, TOP_SOURCES), keep(3, TOP_DESTINATIONS)
        self.other_src = f"{n_src - len(self.src)} other sources"
        self.other_dst = f"{n_dst - len(self.dst)} other destinations"

    def fold(self, p: list[str]) -> list[str]:
        return [p[0] if p[0] in self.src else self.other_src, p[1], p[2],
                p[3] if p[3] in self.dst else self.other_dst]


def build(rows: list[tuple], is_dns: bool, sites: bool = True) -> tuple[dict, Folder]:
    """`rows`: (source_address, rule, action, file_name, url_domain, destination_address, destination_port, logs)."""
    keys = ("source_address", "rule", "action", "file_name", "url_domain", "destination_address", "destination_port")
    weighted = [(path(dict(zip(keys, r[:-1])), is_dns, sites), r[-1]) for r in rows]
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
    folded = {folder.other_src, folder.other_dst}
    order = sorted(nodes.items(), key=lambda kv: (kv[0][0], kv[0][1] in folded, -volume[kv[1]], kv[0][1]))
    new_id = {old: new for new, (_, old) in enumerate(order)}
    out_nodes = [{"name": label, "column": col, **({"kind": action_kind(label)} if col == 2 else {})}
                 for (col, label), _ in order]
    out_links = sorted(({"source": new_id[a], "target": new_id[b], "value": v} for (a, b), v in links.items()),
                       key=lambda l: (l["source"], l["target"]))
    return {"columns": COLUMNS, "nodes": out_nodes, "links": out_links,
            "total": sum(n for _, n in weighted)}, folder
