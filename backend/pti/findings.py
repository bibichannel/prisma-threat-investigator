"""Findings: the cases of a report period grouped by cause, so the customer report tells each story once.

A case is one user and one threat, so one web page that loads a bad domain gives one case per user. A finding puts
them together. Every P1/P2 case of the period, and every P3 case with High or Critical events, is in exactly one
finding; the first rule that matches wins:

1. user:     one user looked up DEVICE_DOMAINS or more different malicious domains: the cause is on the device
2. domain:   the same malicious domain was looked up by several users: the cause is shared. Domains with only a few
             users each are one finding, so they do not crowd out the rest of the report
3. gap:      the traffic falls under a policy gap (G1 to G4): one policy change covers all of it
4. outbound: other traffic that left the network and was let through
5. category: the rest, per threat category

Findings are worked out from the logs each time; only what the analyst changed is stored with the report draft
(`edits`: texts, placement, merged findings, cases split off), under keys that stay the same between imports.
"""
from __future__ import annotations

import re
from collections import Counter

from . import enrich, followup, gaps as gap_rules
from .cases import GROUPED_LOGS, SEV_WEIGHT, case_followup, groups_sites
from .countries import name as country_name
from .domains import base_domain, host_of
from .period import Period
from .verdicts import NOT_A_THREAT, OPEN

DEVICE_DOMAINS = 3     # malicious domains of one user that make it a finding about the device
SHARED_CAUSE = 5       # users of one domain from which a shared page or application is the likely cause
FEW_USERS = "domain:*"  # key of the finding that joins the domains of fewer than SHARED_CAUSE users
WORD_LIMIT = 7         # findings explained in the Word report; the others get a line there and their rows in Excel
NAMED = 3              # top values named where only the main ones matter, and in a title or a shortened list
LIST_LIMIT = 20        # a longer list is shortened, and says which Excel sheet has all of it
BAD_DOMAIN = {"dns-malware": "malware", "dns-phishing": "phishing", "dns-c2": "command and control"}
MEMBER_GAPS = ("G1", "G2", "G3", "G4")   # gaps whose logs are one kind of traffic; G6/G7 cut across findings
NO_FINDING_GAPS = ("G5",)                # log noise: a tuning tip for the Policy changes sheet, not a finding
PLACEMENTS = ("word", "excel")
TEXT_FIELDS = ("title", "what", "meaning", "action", "done")
RELAY = {"icloud.com", "apple-dns.net"}    # mask.icloud.com, mask.apple-dns.net: iCloud Private Relay
QUIET_DAYS = 7      # days without a lookup before the newest log: the cause may be gone already
EDIT_KEYS = ("texts", "placement", "merged", "splits")
TIERS = {"P1": 0, "P2": 1, "P3": 2}
STATES = {"action": "Needs your action", "policy": "Needs a policy change", "review": "Under review by us",
          "closed": "Closed, no action"}
NO_ACTION_NOTE = re.compile(r"\bno (further |additional |other )?action(s)? (is |are )?(required|needed|necessary)\b"
                            r"|\bno security (risk|impact)\b", re.IGNORECASE)

# Plain names of threat categories, for a reader who does not know the firewall's own
LABELS = {
    "dns-malware": "malicious domains", "dns-phishing": "phishing domains", "dns-c2": "command-and-control domains",
    "dns-grayware": "grayware domains", "dns-proxy": "proxy and VPN services", "dns-ddns": "dynamic DNS domains",
    "dns-new-domain": "newly registered domains", "dns-parked": "parked domains", "dns-benign": "harmless domains",
    "dns-adtracking": "ad-tracking domains", "botnet": "botnet traffic", "cryptominer": "crypto-mining",
    "hacktool": "hacking tools", "grayware": "grayware", "ddns": "dynamic DNS", "info-leak": "information leaks",
    "code-execution": "code execution attempts", "inline-cloud-exploit": "exploit attempts",
    "brute-force": "password guessing", "insecure-credentials": "unprotected credentials", "overflow": "overflow attempts",
    "pe": "program downloads", "sql-injection": "SQL injection attempts", "dos": "denial-of-service attempts",
}


class InvalidEdits(ValueError):
    pass


def label(category: str | None) -> str:
    return LABELS.get(category or "", (category or "other threats").replace("-", " "))


def check_edits(edits: dict) -> dict:
    """The analyst's edits, refused when a key or value is not one the report understands."""
    for key, value in edits.items():
        if key not in EDIT_KEYS or not isinstance(value, dict):
            raise InvalidEdits(f"Unknown edit {key!r}; expected one of {', '.join(EDIT_KEYS)}")
    for texts in edits.get("texts", {}).values():
        if not isinstance(texts, dict) or any(f not in TEXT_FIELDS or not isinstance(t, str) for f, t in texts.items()):
            raise InvalidEdits(f"A finding's texts are {', '.join(TEXT_FIELDS)}")
    if any(p not in PLACEMENTS for p in edits.get("placement", {}).values()):
        raise InvalidEdits(f"A finding goes to {' or '.join(PLACEMENTS)}")
    for key in ("merged", "splits"):
        if any(not isinstance(v, str) for v in edits.get(key, {}).values()):
            raise InvalidEdits(f"{key} maps ids to ids")
    return edits


def rename_case(edits: dict, old: str, new: str) -> dict:
    """The edits after case `old` was merged into case `new`."""
    def renamed(key: str) -> str:
        return f"split:{new}" if key == f"split:{old}" else key
    out = {k: {renamed(a): b for a, b in v.items()} for k, v in edits.items()}
    out["merged"] = {a: renamed(b) for a, b in out.get("merged", {}).items()}
    splits = out.get("splits", {})
    out["splits"] = {new if i == old else i: new if to == old else to for i, to in splits.items()}
    return {k: v for k, v in out.items() if v}


# ---- the cases of the period ----------------------------------------------------------------------

def _cases(con, period: Period) -> list[dict]:
    """Every case with logs in the period and what those logs say: counts, days, dates, actions, severity."""
    high = ", ".join(f"'{h}'" for h in gap_rules.HIGH)
    allowed = ", ".join(f"'{a}'" for a in gap_rules.ALLOWED)
    cur = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where}),
        p AS (SELECT tenant, entity, category, threat, count(*) AS logs, count(DISTINCT CAST(ts AS DATE)) AS days,
                     min(ts) AS first_ts, max(ts) AS last_ts,
                     count(*) FILTER (WHERE action IN ({allowed})) AS allowed,
                     count(*) FILTER (WHERE severity IN ({high})) AS high,
                     count(*) FILTER (WHERE action IN ({allowed}) AND severity IN ({high})) AS high_allowed,
                     list(DISTINCT action ORDER BY action) FILTER (WHERE coalesce(action, '') <> '') AS actions,
                     list(DISTINCT severity) FILTER (WHERE severity IS NOT NULL) AS severities
              FROM g GROUP BY ALL)
        SELECT c.id, c.entity, c.category, c.threat, c.inbound, c.tier, c.score, c.status, c.reason, c.mitre,
               c.mitre_name, c.log_count AS ever_logs, c.first_ts AS ever_first,
               p.* EXCLUDE (tenant, entity, category, threat)
        FROM p JOIN cases c ON c.tenant = p.tenant AND c.entity = p.entity AND c.category = p.category
                           AND c.threat = p.threat
        ORDER BY c.score DESC, p.logs DESC, c.id""", period.params)
    cols = [d[0] for d in cur.description]
    out = [dict(zip(cols, r)) for r in cur.fetchall()]
    notes = dict(con.execute("SELECT case_id, arg_max(note, id) FROM case_events WHERE coalesce(note, '') <> '' "
                             "GROUP BY 1").fetchall())
    for c in out:
        c["actions"] = c["actions"] or []
        c["severity"] = max(c.pop("severities") or ["Informational"], key=lambda s: SEV_WEIGHT.get(s, 0))
        c["note"] = notes.get(c["id"], "")
        # a P3 case that was stopped is reported, but nobody has to review it
        c["open"] = c["status"] in OPEN and (c["tier"] != "P3" or c["allowed"] > 0)
        c["is_dns"] = (c["category"] or "").startswith("dns")
        c["domain"] = base_domain(c["threat"].split(":", 1)[1]) if c["is_dns"] and ":" in (c["threat"] or "") else ""
    return out


def _gap_of(c: dict) -> str | None:
    """The policy gap whose logs this case is made of (the same conditions as in gaps.py)."""
    if c["category"] == "dns-proxy":
        return "G2"
    if c["inbound"]:
        return "G3" if c["allowed"] else None
    if c["high_allowed"]:
        return "G1"
    return "G4" if (c["threat"] or "").startswith("Non-RFC Compliant SSL") else None


def _keys(cases: list[dict], gap_ids: set[str]) -> dict[str, str]:
    """Case id -> finding key. A P3 case joins only when it was let through or has High or Critical events."""
    main = [c for c in cases if c["tier"] != "P3"]
    bad = [c for c in main if c["category"] in BAD_DOMAIN and not c["inbound"] and c["domain"]]
    per_user: dict[str, set] = {}
    for c in bad:
        per_user.setdefault(c["entity"], set()).add(c["domain"])
    devices = {u for u, domains in per_user.items() if len(domains) >= DEVICE_DOMAINS}
    users = Counter(d for d, _ in {(c["domain"], c["entity"]) for c in bad if c["entity"] not in devices})
    bad_ids = {c["id"] for c in bad}
    out = {}
    for c in cases:
        gap = _gap_of(c)
        if c["id"] in bad_ids and c["entity"] in devices:
            key = f"user:{c['entity']}"
        elif c["id"] in bad_ids and users[c["domain"]] > 1:
            key = f"domain:{c['domain']}"
        elif gap in gap_ids:
            key = f"gap:{gap}"
        elif c["allowed"] and not c["inbound"]:
            key = "outbound"
        elif c["tier"] != "P3" or c["high"]:
            key = f"category:{'inbound' if c['inbound'] else c['category']}"
        else:
            continue
        out[c["id"]] = key
    return out


def _merge_target(key: str, merged: dict[str, str]) -> str:
    seen = [key]
    while key in merged:
        key = merged[key]
        if key in seen:  # a loop: all its members end at the same key
            return min(seen[seen.index(key):])
        seen.append(key)
    return key


def _join_small_domains(groups: dict[str, list[dict]], edits: dict) -> dict[str, list[dict]]:
    """Put the domains with only a few users in one finding, except those the analyst worked on."""
    merged = edits.get("merged", {})
    touched = {*merged, *merged.values(), *edits.get("texts", {}), *edits.get("placement", {})}
    small = [k for k, members in groups.items() if k.startswith("domain:") and k not in touched
             and len({c["entity"] for c in members}) < SHARED_CAUSE]
    if len(small) < 2:
        return groups
    out = {k: members for k, members in groups.items() if k not in small}
    out.setdefault(_merge_target(FEW_USERS, merged), []).extend(c for k in small for c in groups[k])
    return out


# ---- indicators -------------------------------------------------------------------------------------

def _indicators(con, period: Period, cases: dict[str, dict]) -> list[dict]:
    """Every public indicator of the given cases: which cases, how many logs, what threat intel says, and the
    follow-up action. The rules are those of followup.py, worked out for all the cases in one query."""
    ids = list(cases)
    if not ids:
        return []
    privacy, known = enrich.privacy(con), enrich.cached(con)
    allowed = ", ".join(f"'{a}'" for a in gap_rules.ALLOWED)
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where}),
        l AS (SELECT c.id, c.inbound AS case_inbound, g.* FROM g JOIN cases c
                ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
              WHERE c.id IN (SELECT unnest(?)))
        SELECT id, kind, value, count(*), count(*) FILTER (WHERE action IN ({allowed})) FROM (
            SELECT id, action, 'domain' AS kind, file_name AS value FROM l WHERE category LIKE 'dns%'
            UNION ALL SELECT id, action, CASE WHEN contains(url_domain, '/') THEN 'url' ELSE 'domain' END, url_domain FROM l
            UNION ALL SELECT id, action, 'hash', file_hash FROM l
            UNION ALL SELECT id, action, 'ip', CASE WHEN case_inbound THEN source_address ELSE destination_address END FROM l
        ) WHERE coalesce(value, '') <> '' GROUP BY ALL""", [*period.params, ids]).fetchall()
    chosen = {(cid, k, v): a for cid, k, v, a in con.execute(
        "SELECT case_id, kind, value, action FROM followups WHERE case_id IN (SELECT unnest(?))", [ids]).fetchall()}
    counts: dict[tuple, list] = {}
    for cid, kind, value, logs, let_through in rows:
        if kind == "domain":
            value = host_of(value) or value
            if groups_sites(cases[cid]["category"]) and not privacy.internal_host(value):
                value = base_domain(value) or value
        if not privacy.shareable(kind, value):
            continue
        n = counts.setdefault((kind, value, cid), [0, 0])
        n[0] += logs
        n[1] += let_through
    out: dict[tuple, dict] = {}
    for (kind, value, cid), (logs, let_through) in counts.items():
        c = cases[cid]
        intel = known.get((kind, value))
        i = out.setdefault((kind, value), {"type": kind, "value": value, "logs": 0, "allowed": 0, "rows": [],
                                           "verdict": intel["verdict"] if intel else "not checked",
                                           "flagged_by": intel["flagged_by"] if intel else [],
                                           "sources": [f"{s['label']}: {s['error'] or s['summary'] or ''}"
                                                       for s in intel["sources"]] if intel else []})
        i["logs"] += logs
        i["allowed"] += let_through
        action, _ = followup.suggest(status=c["status"], category=c["category"], inbound=c["inbound"], kind=kind,
                                     allowed=let_through)
        by_hand = chosen.get((cid, kind, value))
        i["rows"].append({"case": cid, "entity": c["entity"], "action": by_hand or action, "by_hand": bool(by_hand),
                          "logs": logs, "still_allowed": None})
    _still_allowed(con, out, cases)
    rank = {"malicious": 0, "suspicious": 1}
    return sorted(out.values(), key=lambda i: (rank.get(i["verdict"], 2), -len(i["rows"]), -i["logs"], i["value"]))


def _still_allowed(con, indicators: dict[tuple, dict], cases: dict[str, dict]) -> None:
    """Mark blocks recommended earlier that later logs show are not in effect (followup.rows does the check)."""
    blocks = {r["case"] for i in indicators.values() for r in i["rows"] if r["action"] == "Block"}
    for cid in blocks:
        checked = {(r["type"], r["target"]): r["still_allowed"] for r in case_followup(con, cid)["rows"]}
        for (kind, value), i in indicators.items():
            for r in i["rows"]:
                if r["case"] == cid:
                    r["still_allowed"] = checked.get((kind, value))


# ---- texts --------------------------------------------------------------------------------------------

def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def listed(values, sheet: str = "Cases", limit: int = LIST_LIMIT) -> str:
    """Every value by name; the customer cannot act on "and 2 more". A list over `limit` points at an Excel sheet."""
    values = list(values)
    if len(values) > limit:
        return f"{', '.join(values[:NAMED])} and {len(values) - NAMED:,} more (full list: Excel, sheet {sheet})"
    return " and ".join([", ".join(values[:-1]), values[-1]]) if len(values) > 1 else "".join(values)


def _stopped(f: dict) -> str:
    unit = f["unit"]
    if not f["allowed"]:
        return f"Every {unit} was stopped."
    if f["allowed"] == f["logs"]:
        return f"Every {unit} was let through."
    return f"{f['logs'] - f['allowed']:,} of {f['logs']:,} {unit}s were stopped; {f['allowed']:,} let through."


def _severe(f: dict, members: list[dict]) -> str:
    """How many events were High or Critical, and the threats behind most of them."""
    if not f["high"]:
        return ""
    top = Counter()
    for c in members:
        top[c["threat"]] += c["high"]
    names = [name.rstrip(", ") for name, n in top.most_common() if n]
    return f" {f['high']:,} {'was' if f['high'] == 1 else 'were'} High or Critical: {listed(names)}."


def _seen(f: dict) -> str:
    return f" Seen on {f['first']}." if f["first"] == f["last"] else f" Seen from {f['first']} to {f['last']}."


def _intel(f: dict, domains: list[str] | None = None) -> str:
    flagged = [i for i in f["indicators"] if i["verdict"] in ("malicious", "suspicious")]
    if not flagged:
        return ""
    sources = list(dict.fromkeys(s for i in flagged for s in i["flagged_by"]))
    by = f"flagged by threat intelligence ({listed(sources)})"
    if len(flagged) > LIST_LIMIT:
        return f" {len(flagged):,} indicators are {by}; Excel, sheet Indicators, lists them."
    # the text has just named the domains: say how many are flagged instead of listing them again
    hit = {base_domain(i["value"]) or i["value"] for i in flagged if i["type"] == "domain"}
    if domains and hit >= set(domains):
        return f" {'It is' if len(domains) == 1 else 'All of them are'} also {by}."
    return f" {by[0].upper()}{by[1:]}: {listed([i['value'] for i in flagged], 'Indicators')}."


def _relay(f: dict) -> str:
    """Apple devices look up iCloud Private Relay on their own, so those lookups say nothing about the user."""
    n = sum(i["logs"] for i in f["indicators"] if i["type"] == "domain" and (base_domain(i["value"]) or "") in RELAY)
    return f" {n:,} of the lookups {'is' if n == 1 else 'are'} for Apple iCloud Private Relay, which Apple devices use on their own." if n else ""


def _texts(f: dict, members: list[dict], gap: dict | None) -> tuple[str, str, str]:
    """Default title, what was seen and what it means. No user is named here: Word names a user only in an action."""
    kind, users, unit = f["kind"], f["users"], f["unit"]
    domains = sorted({c["domain"] for c in members if c["domain"]})
    if kind == "user":
        title = f"{'One user' if users == 1 else plural(users, 'user')} looked up {len(domains)} malicious domains"
        return (title, f"{'The device' if users == 1 else 'The devices'} looked up {listed(domains)}.{_intel(f, domains)} {_stopped(f)}{_seen(f)}",
                ("Some lookups were let through, so treat a device as possibly compromised until it is checked. "
                 if f["allowed"] else "Nothing was reached. ")
                + "Several unrelated bad domains from one user point to a cause on the device itself, such as adware "
                  "or a browser extension.")
    if kind == "domain":
        by_kind = {k: sorted({c["domain"] for c in members if c["domain"] and BAD_DOMAIN.get(c["category"]) == k})
                   for k in sorted(set(BAD_DOMAIN.values()))}
        listed_as = listed([f"{listed(names)} as {k}" for k, names in by_kind.items() if names])
        what = f"Prisma Access lists {listed_as}.{_intel(f, domains)} {_stopped(f)}{_seen(f)}"
        per_domain = Counter(d for d, _ in {(c["domain"], c["entity"]) for c in members if c["domain"]})
        if len(per_domain) > 1 and max(per_domain.values()) < SHARED_CAUSE:
            meaning = ("Each of these domains was looked up by only a few users, so each may have its own cause, such as "
                       "one web page, email or application.")
        elif users >= SHARED_CAUSE:
            meaning = ("The same lookup from this many users points to a shared cause, such as a web page or application "
                       f"that loads content from {'this domain' if len(domains) == 1 else 'these domains'}, rather than to {users} infected devices.")
        else:
            meaning = ("Several users with the same lookup may share a cause, such as one web page, email or "
                       "application.")
        named = listed(domains) if len(domains) <= NAMED else f"{len(domains)} malicious domains"
        return f"{plural(users, 'user')} looked up {named}", what, meaning
    if kind == "gap" and gap:
        titles = {"G1": "High or Critical threats were let through",
                  "G2": f"{plural(users, 'user or device', 'users or devices')} looked up proxy or VPN services",
                  "G3": "Threats from the internet were let through",
                  "G4": "Encrypted traffic could not be inspected"}
        meanings = {
            "G1": "These events reached their target, because the firewall only records this kind of threat today.",
            "G2": "Proxies and VPNs get around the company's filtering. Stopping them at DNS alone does not stop a "
                  "client that connects by IP address.",
            "G3": "Scans of public addresses are routine, but the firewall only records these events today, so a real "
                  "attack of the same kind would also pass.",
            "G4": "Threat prevention cannot see inside this traffic, so a threat in it would pass unnoticed.",
        }
        top = Counter()
        for c in members:
            top[c["threat"]] += c["logs"]
        most = f" Most frequent: {top.most_common(1)[0][0].rstrip(', ')}." if top else ""
        whats = {"G1": f"{_stopped(f)}{most}",
                 "G2": f"{_stopped(f)}{_relay(f)}",
                 "G3": f"{_stopped(f)}{most}",
                 "G4": gap["evidence"]}
        if gap["id"] in titles:
            return titles[gap["id"]], whats[gap["id"]] + _intel(f), meanings[gap["id"]]
        return gap["title"], gap["evidence"], gap["effect"]
    if kind == "outbound":
        top = Counter(label(c["category"]) for c in members for _ in range(c["allowed"])).most_common()
        where = f" Main destinations: {listed([f'{n} ({k:,})' for n, k in f['countries']])}." if f["countries"] else ""
        return ("Flagged outbound connections were let through",
                f"{plural(f['allowed'], 'event')} from {plural(users, 'user or device', 'users or devices')}: "
                f"{listed([name for name, _ in top])}.{where}{_intel(f)}",
                "The firewall flagged these connections, on what was sent or received, but did not block them."
                + (" We are checking whether they were legitimate." if f["open_cases"] else ""))
    if f["key"] == "category:inbound":
        return ("Attacks from the internet were stopped",
                f"{plural(f['logs'], 'event')} against {plural(f['targets'], 'target address', 'target addresses')}. {_stopped(f)}"
                f"{_severe(f, members)}",
                "The firewall blocked every event, so none of them reached its target.")
    names = listed(list(dict.fromkeys(label(c["category"]) for c in members)))
    seen = f"{plural(f['logs'], unit)} from {plural(users, 'user or device', 'users or devices')}. {_stopped(f)}{_severe(f, members)}{_intel(f)}"
    return (names[:1].upper() + names[1:], seen,
            "Some of it was let through, so it may have reached its target." if f["allowed"]
            else "Nothing was reached. The attempts still show software or a link on the device that asked for it.")


def _action(text: str, done: str, priority: str, gaps: list[str] | None = None) -> dict:
    return {"text": text, "done": done, "priority": priority, "gaps": gaps or []}


def _case_actions(f: dict, members: list[dict]) -> list[dict]:
    """Actions that follow from the verdicts: only confirmed cases ask something of the customer."""
    confirmed = {c["id"]: c for c in members if c["status"] == "tp_resolved"}
    out = []
    # "no new lookups for 7 days" would be met before the customer reads it
    check, gone = ((f" The last lookup was on {f['last']}, so first check whether the cause is still there.",
                    "The cause is removed, or confirmed to be gone.") if f["quiet"] else ("", None))
    if confirmed and f["kind"] == "user":
        devices = "device" if len(f["entities"]) == 1 else "devices"
        out.append(_action(f"Check the {devices} of {listed(f['entities'])}: run a full EDR scan, review browser extensions, and "
                           "remove the cause of the lookups." + check,
                           gone or "The cause is identified and removed; no new lookups for 7 days.", "P1"))
    elif confirmed and f["kind"] == "domain":
        names = sorted({c["domain"] for c in members if c["domain"]})
        domains = listed(names)
        cause = "find the web page, application or browser extension that causes the lookups"
        out.append(_action((f"For {domains}, {cause}, then remove or replace it." if len(names) == 1 else
                            f"For each of {domains}, {cause}, then remove or replace it.")
                           + " The users are listed in Excel, sheet Cases." + check,
                           gone or f"No new lookups of {domains} for 7 days.", f["priority"]))
    targets: dict[str, list] = {}
    hosts: dict[str, list] = {}
    for i in f["indicators"]:
        for r in i["rows"]:
            if r["case"] not in confirmed:
                continue
            if r["action"] == "Block":
                targets.setdefault(i["value"], []).append(r)
            elif r["action"] == "Clean host" and r["by_hand"] and not out:
                hosts.setdefault(r["entity"], []).append(i["value"])
    if targets:
        out.append(_action(f"Block {listed(targets, 'Indicators')}: confirmed threat that the firewall let through.",
                           "No further traffic to it is let through.", "P1"))
    if hosts:
        out.append(_action(f"Check and clean the device of {listed(hosts)}, which contacted "
                           f"{listed(dict.fromkeys(v for vs in hosts.values() for v in vs), 'Indicators')}.",
                           "The cause is identified and removed; no new contact for 7 days.", "P1"))
    return out


# One line per change; the Policy changes sheet has the full recommendation with its evidence
GAP_ACTION = {
    "G1": "Change the security profiles from alert to reset-both for High and Critical threats.",
    "G2": "Block the URL category proxy-avoidance-and-anonymizers and the matching VPN applications.",
    "G3": "On the inbound rules, change Vulnerability Protection from alert to reset or drop for Medium severity and "
          "above.",
    "G4": "Decrypt high-risk URL categories, and exclude only destinations that must not be decrypted.",
}
GAP_DONE = {
    "G1": "No High or Critical event is let through.", "G2": "Proxy and VPN connections are denied by policy.",
    "G3": "Inbound threats of Medium severity and above are no longer let through.",
    "G4": "The traffic is decrypted, or listed as a deliberate exception.",
}
GAP_PRIORITY = {"G1": "P1", "G2": "P2", "G3": "P2", "G4": "P3", "G6": "P3", "G7": "P3"}


def _gap_action(gap: dict) -> dict:
    # G2's rules are those that logged the DNS lookups, not the web access rule where the block belongs
    rules = f" Rules: {', '.join(gap['rules'])}." if gap["rules"] and gap["id"] != "G2" else ""
    return _action(GAP_ACTION[gap["id"]] + rules, GAP_DONE[gap["id"]], GAP_PRIORITY[gap["id"]], [gap["id"]])


def _alignment_action(found: list[dict]) -> dict:
    """One change for G6 and G7: they see the same difference between security profiles from two sides."""
    sheet = "Policy changes"
    rules = list(dict.fromkeys(r for g in found for r in g["rules"]))
    targets = list(dict.fromkeys([*(i for g in found for i in g.get("indicators", [])),
                                  *(t["threat"] for g in found if g["id"] == "G7" and len(found) == 1
                                    for t in g["locations"])]))
    let = sorted({s for g in found for t in g.get("locations", []) for s in t["allowed_at"]})
    stop = sorted({s for g in found for t in g.get("locations", []) for s in t["blocked_at"]} - set(let))
    where = f" It is let through at {listed(let, sheet)} and stopped at {listed(stop, sheet)}." if let and stop else ""
    on = f" on {listed(rules, sheet)}" if rules else ""
    return _action(f"Apply the stricter security profile everywhere{on}, so that {listed(targets, sheet)} is stopped for "
                   f"every user and location.{where}", "The same threat is stopped everywhere.",
                   "P2" if any(g["id"] == "G7" and g["severity"] == "High" for g in found) else "P3",
                   [g["id"] for g in found])


# ---- findings ------------------------------------------------------------------------------------------

def _destinations(con, period: Period, ids: list[str]) -> list[tuple[str, int]]:
    allowed = ", ".join(f"'{a}'" for a in gap_rules.ALLOWED)
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where})
        SELECT g.destination_location, count(*) FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
        WHERE c.id IN (SELECT unnest(?)) AND g.action IN ({allowed}) AND coalesce(g.destination_location, '') <> ''
          AND NOT regexp_matches(g.destination_location, '^[0-9]')  -- a private address range, not a country
        GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT {NAMED}""", [*period.params, ids]).fetchall()
    return [(country_name(code), n) for code, n in rows]


def build(con, report: dict, found_gaps: list[dict]) -> dict:
    """The findings of a report, most urgent first, with their cases, indicators and actions.

    `found_gaps` are the policy gaps of the period, as from gaps.detect."""
    period = Period(report["tenant"], report["date_from"], report["date_to"], report.get("location"))
    edits = report["edits"]
    selected = {g["id"]: g for g in found_gaps if g["id"] in report["gap_ids"]}
    cases = [c for c in _cases(con, period) if c["status"] not in NOT_A_THREAT]
    keys = _keys(cases, set(selected) & set(MEMBER_GAPS))
    splits, merged = edits.get("splits", {}), edits.get("merged", {})
    groups: dict[str, list[dict]] = {}
    for c in cases:
        if c["id"] in keys:
            key = f"split:{splits[c['id']]}" if c["id"] in splits else keys[c["id"]]
            groups.setdefault(_merge_target(key, merged), []).append(c)
    groups = _join_small_domains(groups, edits)
    in_finding = {c["id"]: c for members in groups.values() for c in members}
    indicators = _indicators(con, period, in_finding)

    where = {c["id"]: key for key, members in groups.items() for c in members}
    extra: dict[str, list[dict]] = {}          # gap actions that belong to a finding of another kind
    align: dict[str, list[dict]] = {}
    for gid, g in selected.items():
        if gid in NO_FINDING_GAPS:
            continue
        own = f"gap:{gid}"
        home = own if own in groups else next((where[i] for i in g["case_ids"] if i in where), None)
        if home is None:
            home = own
            groups[own] = []
        if gid in ("G6", "G7"):
            align.setdefault(home, []).append(g)
        elif home != own:
            extra.setdefault(home, []).append(_gap_action(g))
    for home, found in align.items():
        extra.setdefault(home, []).append(_alignment_action(sorted(found, key=lambda g: g["id"])))

    newest = con.execute(f"SELECT max(ts) FROM logs {period.where}", period.params).fetchone()[0]
    out = [_finding(con, period, key, members, indicators, selected, extra.get(key, []), edits, newest)
           for key, members in groups.items()]
    out.sort(key=_urgency)
    word = n = 0
    for f in sorted(out, key=lambda f: not f["allowed"]):   # what got through is explained before what was stopped
        default = "word" if (f["actions"] or (f["allowed"] and f["state"] != "closed")) and word < WORD_LIMIT else "excel"
        f["placement"] = edits.get("placement", {}).get(f["key"], default)
        word += f["placement"] == "word"
    out.sort(key=lambda f: f["placement"] != "word")   # stable: numbers follow the order of the Word report
    for i, f in enumerate(out, 1):
        f["id"] = f"F-{i:02d}"
    # the most urgent action first, whichever finding it comes from
    for a, f in sorted(((a, f) for f in out for a in f["actions"]), key=lambda x: (x[0]["priority"], x[1]["id"])):
        n += 1
        a["id"], a["finding"] = f"A-{n:02d}", f["id"]
    for f in out:
        f["actions"].sort(key=lambda a: a["id"])
    return {"findings": out, "cases": in_finding, "indicators": indicators,
            "coverage": {"cases": sum(1 for c in in_finding.values() if c["tier"] != "P3"),
                         "high_p3": sum(1 for c in in_finding.values() if c["tier"] == "P3" and c["high"]),
                         "findings": len(out)},
            "warnings": _warnings(con, period, out, in_finding)}


def _urgency(f: dict) -> tuple:
    states = {"action": 0, "policy": 0, "review": 1, "closed": 2}
    return (states[f["state"]], TIERS[f["priority"]], -f["high_allowed"], -f["allowed"], -f["users"], -f["logs"],
            f["key"])


def _finding(con, period, key, members, indicators, gaps, extra_actions, edits, newest) -> dict:
    kind, _, subject = key.partition(":")
    gap = gaps.get(subject) if kind == "gap" else None
    ids = {c["id"] for c in members}
    entities = {c["entity"] for c in members}
    own = [{**i, "rows": [r for r in i["rows"] if r["case"] in ids]} for i in indicators]
    f = {"key": key, "kind": kind, "gap": gap["id"] if gap else None,
         "case_ids": [c["id"] for c in members], "open_cases": sum(1 for c in members if c["open"]),
         "users": len({c["entity"] for c in members if not c["inbound"]}),
         "targets": len({c["entity"] for c in members if c["inbound"]}),
         "entities": sorted(entities),
         "logs": sum(c["logs"] for c in members), "allowed": sum(c["allowed"] for c in members),
         "high": sum(c["high"] for c in members), "high_allowed": sum(c["high_allowed"] for c in members),
         "first": min((c["first_ts"] for c in members), default=None), "last": max((c["last_ts"] for c in members), default=None),
         "unit": "lookup" if members and all(c["is_dns"] for c in members) else "event",
         "indicators": [i for i in own if i["rows"]],
         "countries": _destinations(con, period, list(ids)) if kind == "outbound" else []}
    f["quiet"] = bool(newest and f["last"]) and (newest.date() - f["last"].date()).days >= QUIET_DAYS
    for day in ("first", "last"):
        f[day] = f[day] and f[day].date().isoformat()
    if gap and not members:
        f["logs"], f["users"] = gap["logs"], gap["users"]
    tier = min((c["tier"] for c in members), key=TIERS.get, default="P3")
    # traffic that was let through is worth a look even when each case alone is only statistics
    f["priority"] = "P2" if tier == "P3" and (f["allowed"] or gap) else tier
    title, what, meaning = _texts(f, members, gap)
    actions = _case_actions(f, members)
    if gap and gap["id"] in GAP_DONE:
        actions.insert(0, _gap_action(gap))
    texts = edits.get("texts", {}).get(key, {})
    f["title"], f["what"], f["meaning"] = (texts.get("title") or title, texts.get("what") or what,
                                           texts.get("meaning") or meaning)
    if "action" in texts or "done" in texts:  # the analyst's own wording replaces what the tool derived
        first = actions[0] if actions else _action("", "", f["priority"])
        own_text = texts.get("action", first["text"]).strip()
        actions = [{**first, "text": own_text, "done": texts.get("done", first["done"])}] if own_text else []
    f["actions"] = actions + extra_actions
    if any(not a["gaps"] for a in f["actions"]):
        f["state"] = "action"
    elif f["actions"]:
        f["state"] = "policy"
    else:
        f["state"] = "review" if f["open_cases"] else "closed"
    f["edited"] = bool(texts)
    return f


def _warnings(con, period: Period, findings: list[dict], cases: dict[str, dict]) -> list[dict]:
    """What to look at before the files go to the customer. Nothing here blocks the export."""
    out = []
    for f in findings:
        if not any(not a["gaps"] for a in f["actions"]):
            continue
        ids = [i for i in f["case_ids"] if NO_ACTION_NOTE.search(cases[i]["note"] or "")]
        if ids:
            verb = "has a note" if len(ids) == 1 else "have a note"
            out.append({"kind": "contradiction", "finding": f["id"], "case_ids": ids,
                        "text": f"{plural(len(ids), 'case')} of {f['id']} {verb} saying no action is needed, but the "
                                "finding asks the customer to act."})
    waiting = [c["id"] for c in cases.values() if c["open"] and c["tier"] != "P3"]
    if waiting:
        out.append({"kind": "no_verdict", "finding": None, "case_ids": waiting,
                    "text": f"{plural(len(waiting), 'P1/P2 case')} without a verdict. The report shows "
                            f"{'it' if len(waiting) == 1 else 'them'} as under review."})
    first, last = con.execute(f"SELECT min(ts), max(ts) FROM logs {period.where}", period.params).fetchone()
    if last and last.date().isoformat() < period.date_to:
        out.append({"kind": "partial_month", "finding": None, "case_ids": [],
                    "text": f"The newest log is from {last.date().isoformat()}, before the end of the period "
                            f"({period.date_to}). The report states the days it covers."})
    return out


def summary(result: dict) -> dict:
    """What the review screen needs: findings without their full indicator lists, their cases, and the warnings."""
    hidden = ("indicators", "entities", "countries")
    cases = result["cases"]
    return {
        "findings": [{**{k: v for k, v in f.items() if k not in hidden}, "state_label": STATES[f["state"]],
                      "cases": [{k: cases[i][k] for k in ("id", "entity", "threat", "tier", "status", "logs", "allowed")}
                                for i in f["case_ids"]]} for f in result["findings"]],
        "warnings": result["warnings"], "coverage": result["coverage"],
    }
