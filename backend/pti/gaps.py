"""Policy gaps: patterns in a period's logs that point at a security policy to tighten.

Each rule looks at the logs of one tenant and period and, when it fires, returns the evidence (counts,
users, the firewall rules involved, sample cases) and a concrete recommendation. Rules are independent:
add one by writing a function and listing it in RULES.
"""
from __future__ import annotations

from typing import Callable

from .cases import GROUPED_LOGS, NOISE_CATEGORIES, linked_indicators
from .flow import ALLOWED
from .period import Period

HIGH = ("High", "Critical")
NOISE_SHARE = 0.2      # G5 fires when noise categories exceed this share of the period's logs
SAMPLE_CASES = 10
G6_CASE_LIMIT = 200  # keeps the evidence query small
G7_THREAT_LIMIT = 20
TOP_RULES = 5


def _in(values) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _evidence(con, period: Period, condition: str, params: list | None = None) -> dict | None:
    """Counts, users, rules, categories and sample case ids of the logs matching `condition`."""
    sql = f"WITH g AS ({GROUPED_LOGS} {period.where}) SELECT * FROM g WHERE {condition}"
    args = [*period.params, *(params or [])]
    logs, users = con.execute(f"""
        SELECT count(*), count(DISTINCT entity) FILTER (WHERE NOT inbound) FROM ({sql})""", args).fetchone()
    if not logs:
        return None
    rules = [r for r, in con.execute(f"""
        SELECT rule FROM ({sql}) WHERE coalesce(rule, '') <> '' GROUP BY rule ORDER BY count(*) DESC, rule
        LIMIT {TOP_RULES}""", args).fetchall()]
    categories = [c for c, in con.execute(f"""
        SELECT category FROM ({sql}) GROUP BY category ORDER BY count(*) DESC, category""", args).fetchall()]
    case_ids = [i for i, in con.execute(f"""
        SELECT c.id FROM ({sql}) g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
        GROUP BY c.id, c.score ORDER BY c.score DESC, c.id LIMIT {SAMPLE_CASES}""", args).fetchall()]
    total = con.execute(f"SELECT count(*) FROM logs {period.where}", period.params).fetchone()[0]
    return {"logs": logs, "users": users, "rules": rules, "categories": categories, "case_ids": case_ids,
            "share": round(100 * logs / total, 1) if total else 0.0, "_where": (condition, params or [])}


# How much work each change is for the customer, and what it achieves (for the report).
EFFORT = {"G1": "Medium", "G2": "Low", "G3": "Medium", "G4": "High", "G5": "Low", "G6": "Medium", "G7": "Medium"}
# The recommendation in one line, for lists.
FIX = {
    "G1": "Block High/Critical threats instead of only alerting",
    "G2": "Block proxy and VPN apps, not only their DNS lookups",
    "G3": "Block threats from the internet on the inbound rules",
    "G4": "Decrypt more traffic, so that threats in it can be seen",
    "G5": "Keep low-value DNS categories out of alerting",
    "G6": "Align the rules that treat the same indicator differently",
    "G7": "Use the stricter profile at every Prisma Access location",
}
EFFECT = {
    "G1": "Blocks {logs:,} High/Critical events that were let through ({share}% of the month's logs).",
    "G2": "Stops proxy/VPN avoidance on {users} user/host account(s) and removes {logs:,} DNS events ({share}%).",
    "G3": "Blocks {logs:,} inbound threat events that were let through.",
    "G4": "Brings {logs:,} TLS sessions that threat prevention cannot inspect today into inspection.",
    "G5": "Takes {logs:,} low-value events ({share}%) out of alerting, so real threats stand out.",
    "G6": "Stops {logs:,} allowed events for indicators that are already blocked elsewhere.",
    "G7": "Stops {logs:,} allowed events at locations where the same threat is blocked elsewhere.",
}


# What applying the recommendation does to the gap's logs, for the expected reduction:
#   block:  the traffic is blocked, so allowed events stop; the attempts are still logged (as blocked).
#   remove: the traffic is blocked before it produces these logs, so the events disappear too.
#   quiet:  the events leave alerting; nothing that was let through changes.
#   None:   the fix adds visibility (more inspection) rather than removing events.
KIND = {"G1": "block", "G3": "block", "G6": "block", "G7": "block", "G2": "remove", "G5": "quiet", "G4": None}
NO_REDUCTION = {"events": 0, "allowed": 0, "high_allowed": 0, "cases": 0}


def _gap(id_, severity, title, ev, evidence, recommendation, **extra) -> dict:
    return {"id": id_, "severity": severity, "title": title, "evidence": evidence,
            "recommendation": recommendation, "effort": EFFORT[id_], "effect": EFFECT[id_].format(**ev),
            **ev, **extra}


def g1_high_allowed(con, period):
    ev = _evidence(con, period, f"NOT inbound AND severity IN ({_in(HIGH)}) AND action IN ({_in(ALLOWED)})")
    if not ev:
        return None
    return _gap("G1", "High", "High/Critical threats are only alerted, not blocked", ev,
                f"{ev['logs']:,} High/Critical logs from {ev['users']} users/hosts were let through "
                f"(action alert/allow) in {', '.join(ev['categories'][:4])}.",
                "Set the action for these threat categories to reset-both (Anti-Spyware, Vulnerability Protection "
                "and Advanced Threat Prevention inline cloud analysis) in the profiles attached to the listed "
                "rules, after one week of monitoring for false positives.")


def g2_proxy(con, period):
    ev = _evidence(con, period, "category = 'dns-proxy'")
    if not ev:
        return None
    return _gap("G2", "High" if ev["share"] >= 20 else "Medium",
                "Proxy/VPN avoidance is only sinkholed at DNS", ev,
                f"{ev['logs']:,} proxy/VPN DNS queries ({ev['share']}% of all logs) from {ev['users']} users/hosts.",
                "Block the URL category proxy-avoidance-and-anonymizers and the matching App-IDs (VPN and "
                "unblocker applications) in the security policy, and ask the users' managers to remove the "
                "extensions or clients from these machines.")


def g3_inbound_alert(con, period):
    ev = _evidence(con, period, f"inbound AND action IN ({_in(ALLOWED)})")
    if not ev:
        return None
    # the recommendation is about Medium and above, so name the rules that let those through
    if worse := _evidence(con, period, f"inbound AND action IN ({_in(ALLOWED)}) AND severity IN ({_in((*HIGH, 'Medium'))})"):
        ev["rules"] = worse["rules"]
    return _gap("G3", "Medium", "Threats from the internet are only alerted", ev,
                f"{ev['logs']:,} inbound threat logs were let through (action alert/allow).",
                "Attach a Vulnerability Protection profile that resets or drops severity medium and above to "
                "the inbound rules, and review whether each inbound rule is still needed.")


def g4_undecrypted(con, period):
    ev = _evidence(con, period, "threat_name_firewall LIKE 'Non-RFC Compliant SSL%'")
    if not ev:
        return None
    return _gap("G4", "Medium", "Encrypted traffic that appears not to be decrypted", ev,
                f"{ev['logs']:,} 'Non-RFC Compliant SSL' logs suggest TLS traffic that threat prevention cannot "
                "inspect.",
                "Review the SSL Forward Proxy decryption scope: decrypt high-risk URL categories and exclude only "
                "destinations that must not be decrypted (pinned apps, privacy categories).")


def g5_noise(con, period):
    # inbound, a DNS category is an invalid request to the proxy, not a lookup (see reports.INVALID_PROXY)
    ev = _evidence(con, period, f"NOT inbound AND category IN ({_in(sorted(NOISE_CATEGORIES))})")
    if not ev or ev["share"] < 100 * NOISE_SHARE:
        return None
    return _gap("G5", "Low", "Low-value categories dominate the threat logs", ev,
                f"{ev['logs']:,} logs ({ev['share']}%) are parked, benign, ad-tracking or new-domain DNS events.",
                "Keep the sinkhole action but exclude these categories from threat log forwarding or alerting, "
                "and review them only as monthly statistics.")


def g6_inconsistent(con, period):
    links = linked_indicators(con, period.tenant, period)
    # a case that was mostly blocked is under the right rule already (see g7_locations)
    mostly = {tuple(r) for r in con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where}) SELECT entity, category, threat FROM g GROUP BY ALL
        HAVING 2 * count(*) FILTER (WHERE action IN ({_in(ALLOWED)})) >= count(*)""", period.params).fetchall()}
    allowed_cases = [k for k, (allowed_here, _, _) in links.items() if allowed_here and k in mostly][:G6_CASE_LIMIT]
    if not allowed_cases:
        return None
    indicators = sorted({links[k][1] for k in allowed_cases})
    clause = " OR ".join(["(entity = ? AND category = ? AND threat = ?)"] * len(allowed_cases))
    ev = _evidence(con, period, f"action IN ({_in(ALLOWED)}) AND ({clause})",
                   [v for k in allowed_cases for v in k])
    if not ev:
        return None
    return _gap("G6", "High", "The same indicator is blocked in one place but allowed in another", ev,
                f"{len(indicators)} indicators were blocked for some users or rules but allowed for others "
                f"({ev['logs']:,} allowed logs).",
                "Align the security profiles of the listed rules with the stricter ones, so that an indicator "
                "blocked anywhere is blocked everywhere.", indicators=indicators[:20])


def g7_locations(con, period):
    """The same threat is let through at one Prisma Access location and blocked at another: usually the
    security profiles attached to Mobile Users and Remote Networks differ. A location that stopped a threat more often
    than it let it through has the right profile: a few stray events are not a difference between locations."""
    skip = [*NOISE_CATEGORIES, "dns-proxy"]
    rows = con.execute(f"""
        WITH per_loc AS (
            SELECT threat_name_firewall AS threat, prisma_access_location AS loc,
                   count(*) FILTER (WHERE action IN ({_in(ALLOWED)})) AS allowed,
                   count(*) FILTER (WHERE coalesce(action, '') NOT IN ({_in(ALLOWED)})) AS blocked,
                   bool_or(severity IN ({_in(HIGH)}) AND action IN ({_in(ALLOWED)})) AS high
            FROM logs {period.where} AND coalesce(prisma_access_location, '') <> ''
              AND coalesce(threat_category, '') NOT IN ({', '.join('?' * len(skip))})
            GROUP BY ALL)
        SELECT threat,
               list(loc ORDER BY loc) FILTER (WHERE allowed >= blocked),
               list(loc ORDER BY loc) FILTER (WHERE allowed < blocked),
               sum(allowed), bool_or(high)
        FROM per_loc GROUP BY threat
        HAVING bool_or(allowed >= blocked) AND bool_or(allowed < blocked)
        ORDER BY bool_or(high) DESC, sum(allowed) DESC, threat LIMIT {G7_THREAT_LIMIT}
    """, [*period.params, *skip]).fetchall()
    if not rows:
        return None
    pairs = [(threat, loc) for threat, allowed_at, *_ in rows for loc in allowed_at]
    clause = " OR ".join(["(threat_name_firewall = ? AND prisma_access_location = ?)"] * len(pairs))
    ev = _evidence(con, period, f"action IN ({_in(ALLOWED)}) AND ({clause})", [v for pair in pairs for v in pair])
    if not ev:
        return None
    places = sorted({loc for _, a, b, *_ in rows for loc in (*a, *b)})
    return _gap("G7", "High" if any(r[4] for r in rows) else "Medium",
                "A threat is blocked at one Prisma Access location but allowed at another", ev,
                f"{len(rows)} {'threat was' if len(rows) == 1 else 'threats were'} blocked at some locations but "
                "allowed at others "
                f"({ev['logs']:,} allowed logs across {', '.join(places[:6])}).",
                "Compare the security profile groups attached to the Mobile Users, Remote Networks and Service "
                "Connections policies, and apply the stricter action everywhere.",
                locations=[{"threat": t, "allowed_at": a, "blocked_at": b, "allowed_logs": int(n)}
                           for t, a, b, n, _ in rows])


RULES: list[Callable] = [g1_high_allowed, g6_inconsistent, g7_locations, g2_proxy, g3_inbound_alert, g4_undecrypted, g5_noise]


def _reductions(con, period: Period, found: list[dict]) -> tuple[list[dict], dict]:
    """Expected reduction for each gap and for all of them together, as if each recommendation had been in place
    for the period. A log covered by several gaps counts once in the total. `cases` are the cases whose every log
    in the period is covered (by the gap, or by any of the gaps for the total)."""
    active = [g for g in found if KIND[g["id"]]]
    if not active:
        return [dict(NO_REDUCTION) for _ in found], dict(NO_REDUCTION)
    flags = ", ".join(f"coalesce(({g['_where'][0]}), false) AS m{i}" for i, g in enumerate(active))
    params = [*period.params, *(p for g in active for p in g["_where"][1])]
    allowed = f"action IN ({_in(ALLOWED)})"
    high = f"severity IN ({_in(HIGH)})"

    def counts(match: str, kinds: set[str]) -> str:
        """events, allowed, high_allowed for logs matching `match`, under the effect kinds that apply."""
        return ", ".join([f"count(*) FILTER (WHERE {match})" if kinds & {"remove", "quiet"} else "0",
                          f"count(*) FILTER (WHERE {match} AND {allowed})" if kinds & {"block", "remove"} else "0",
                          f"count(*) FILTER (WHERE {match} AND {allowed} AND {high})"
                          if kinds & {"block", "remove"} else "0"])

    def any_of(kinds: set[str]) -> str:
        return " OR ".join([f"m{i}" for i, g in enumerate(active) if KIND[g["id"]] in kinds] or ["false"])

    per_gap = [counts(f"m{i}", {KIND[g["id"]]}) for i, g in enumerate(active)]
    union = ", ".join([f"count(*) FILTER (WHERE {any_of({'remove', 'quiet'})})",
                       f"count(*) FILTER (WHERE ({any_of({'block', 'remove'})}) AND {allowed})",
                       f"count(*) FILTER (WHERE ({any_of({'block', 'remove'})}) AND {allowed} AND {high})"])
    marked = f"WITH g AS ({GROUPED_LOGS} {period.where}), m AS (SELECT *, {flags} FROM g)"
    row = con.execute(f"{marked} SELECT {', '.join(per_gap)}, {union} FROM m", params).fetchone()
    every = ", ".join(f"bool_and(m{i})" for i in range(len(active)))
    covered = con.execute(f"""
        {marked}, per_case AS (
            SELECT {every}, bool_and({any_of({'block', 'remove', 'quiet'})}) FROM m JOIN cases c
              ON c.tenant = m.tenant AND c.entity = m.entity AND c.category = m.category AND c.threat = m.threat
            GROUP BY c.id)
        SELECT {', '.join(f'count(*) FILTER (WHERE col{i})' for i in range(len(active) + 1))}
        FROM per_case AS t({', '.join(f'col{i}' for i in range(len(active) + 1))})""", params).fetchone()
    by_id = {g["id"]: {"events": row[3 * i], "allowed": row[3 * i + 1], "high_allowed": row[3 * i + 2],
                       "cases": covered[i]} for i, g in enumerate(active)}
    n = 3 * len(active)
    total = {"events": row[n], "allowed": row[n + 1], "high_allowed": row[n + 2], "cases": covered[-1]}
    return [by_id.get(g["id"], dict(NO_REDUCTION)) for g in found], total


def _detect(con, period: Period) -> list[dict]:
    return [g for rule in RULES if (g := rule(con, period))]


def detect(con, tenant: str, date_from: str | None = None, date_to: str | None = None,
           location: str | None = None, reduction: bool = True) -> list[dict]:
    """Gaps found in the period. With `reduction`, each carries the expected reduction of its fix."""
    period = Period(tenant, date_from, date_to, location)
    found = _detect(con, period)
    if reduction:
        for g, r in zip(found, _reductions(con, period, found)[0]):
            g["reduction"] = r
    for g in found:
        del g["_where"]
    return found


def total_reduction(con, tenant: str, date_from: str | None = None, date_to: str | None = None,
                    location: str | None = None, ids: list[str] | None = None) -> dict:
    """Expected reduction of all the gaps found (or only those in `ids`) together, each log counted once."""
    period = Period(tenant, date_from, date_to, location)
    found = [g for g in _detect(con, period) if ids is None or g["id"] in ids]
    return _reductions(con, period, found)[1]
