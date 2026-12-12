"""Policy gaps: patterns in a period's logs that point at a security policy to tighten.

Each rule looks at the logs of one tenant and period and, when it fires, returns the evidence (counts,
users, the firewall rules involved, sample cases) and a concrete recommendation. Rules are independent:
add one by writing a function and listing it in RULES.
"""
from __future__ import annotations

from typing import Callable

from .cases import GROUPED_LOGS, NOISE_CATEGORIES, linked_indicators
from .period import Period

ALLOWED = ("alert", "allow")
HIGH = ("High", "Critical")
NOISE_SHARE = 0.2      # G5 fires when noise categories exceed this share of the period's logs
SAMPLE_CASES = 10
G6_CASE_LIMIT = 200  # keeps the evidence query small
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
            "share": round(100 * logs / total, 1) if total else 0.0}


def _gap(id_, severity, title, ev, evidence, recommendation, **extra) -> dict:
    return {"id": id_, "severity": severity, "title": title, "evidence": evidence,
            "recommendation": recommendation, **ev, **extra}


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
    return _gap("G3", "Medium", "Threats from the internet are only alerted", ev,
                f"{ev['logs']:,} inbound threat logs were allowed (action alert/allow) by the listed rules.",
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
    ev = _evidence(con, period, f"category IN ({_in(sorted(NOISE_CATEGORIES))})")
    if not ev or ev["share"] < 100 * NOISE_SHARE:
        return None
    return _gap("G5", "Low", "Low-value categories dominate the threat logs", ev,
                f"{ev['logs']:,} logs ({ev['share']}%) are parked, benign, ad-tracking or new-domain DNS events.",
                "Keep the sinkhole action but exclude these categories from threat log forwarding or alerting, "
                "and review them only as monthly statistics.")


def g6_inconsistent(con, period):
    links = linked_indicators(con, period.tenant, period)
    allowed_cases = [k for k, (allowed_here, _, _) in links.items() if allowed_here][:G6_CASE_LIMIT]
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


RULES: list[Callable] = [g1_high_allowed, g6_inconsistent, g2_proxy, g3_inbound_alert, g4_undecrypted, g5_noise]


def detect(con, tenant: str, date_from: str | None = None, date_to: str | None = None) -> list[dict]:
    period = Period(tenant, date_from, date_to)
    return [g for rule in RULES if (g := rule(con, period))]
