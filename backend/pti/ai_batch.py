"""AI investigation of several cases (issue #131): what of a selection is worth a run, the line they wait in, and the
proposals that wait for the analyst's decision. The runs themselves are those of ai.Runner.

A run of a batch is a row of ai_runs with a batch_id: 'waiting' until its turn, then as any run, or 'skipped' with the
reason when it never started. Nothing here sets a verdict."""
from __future__ import annotations

import threading

from . import ai, cases, verdicts

AT_ONCE = 2  # runs of batches going at the same time: they share the threat-intel sources' free-tier pace
CLOSED = "The case has a verdict."
RUNNING = "A run on this case is still going."
WAITING = "The case already waits for its turn."
UNDECIDED = "A proposal waits for your decision."
CANCELLED = "Cancelled by the analyst before it started."

# The newest run with a proposal of each case, when it is not decided yet and the case is still open
_UNDECIDED = f"""
    SELECT id, case_id FROM (
        SELECT r.id, r.case_id, r.decision, c.tenant, c.status, c.tier, c.score FROM ai_runs r
        JOIN cases c ON c.id = r.case_id WHERE r.status = 'done' AND r.proposal IS NOT NULL
        QUALIFY row_number() OVER (PARTITION BY r.case_id ORDER BY r.id DESC) = 1
    ) WHERE decision IS NULL AND status IN ({', '.join(f"'{s}'" for s in verdicts.OPEN)})"""


class NothingToRun(ValueError):
    pass


def undecided(con) -> set[str]:
    """The open cases, of every tenant, with a proposal that waits for a decision."""
    return {cid for _, cid in con.execute(_UNDECIDED).fetchall()}


def proposals(con, tenant: str) -> list[dict]:
    """The proposals of the tenant's open cases that wait for a decision, worst case first. `accept_together`: a
    benign or false positive verdict on a case that did not change and got no logs since the run started."""
    rows = con.execute(f"{_UNDECIDED} AND tenant = ? ORDER BY tier, score DESC, case_id", [tenant]).fetchall()
    out = []
    for run_id, _ in rows:
        run = ai.get_run(con, run_id)
        run.pop("tool_calls")
        out.append({**run, "accept_together": together(con, run) is None})
    return out


def together(con, run: dict) -> str | None:
    """Why a run's proposal cannot be accepted with others in one click, None when it can. Undecided runs only."""
    if run["verdict"] not in verdicts.NOT_A_THREAT:
        return "Only benign and false positive proposals are accepted together; decide on this one by itself."
    if run["id"] not in {i for i, _ in con.execute(f"{_UNDECIDED} AND case_id = ?", [run["case_id"]]).fetchall()}:
        return "The case has a newer proposal, a decision or a verdict; reload the queue."
    if run["case_changed"]:
        return "The case changed since this run started; check it and decide on it by itself."
    if ai.new_evidence(con, run["id"]):
        return "New logs or a confirmed look-alike came in after this run started; check the case and decide on it by itself."
    return None


def _unfit(con, case_ids: list[str], own: int | None = None) -> dict[str, str]:
    """The cases a run would be wasted on, with the reason. `own`: the waiting run that asks."""
    marks = ", ".join("?" * len(case_ids))
    why = {i: "The case no longer exists." for i in case_ids}
    for cid, status in con.execute(f"SELECT id, status FROM cases WHERE id IN ({marks})", case_ids).fetchall():
        why.pop(cid)
        if status not in verdicts.OPEN:
            why[cid] = CLOSED
    for cid, status in con.execute(f"""SELECT case_id, status FROM ai_runs WHERE case_id IN ({marks})
                                       AND status IN ('running', 'waiting') AND id IS DISTINCT FROM ?""",
                                   [*case_ids, own]).fetchall():
        why.setdefault(cid, RUNNING if status == "running" else WAITING)
    for _, cid in con.execute(f"{_UNDECIDED} AND case_id IN ({marks})", case_ids).fetchall():
        why.setdefault(cid, UNDECIDED)
    return why


def plan(con, case_ids: list[str], model: str, include_similar: bool, now) -> dict:
    """What a selection comes to: the cases to investigate (worst first), the near-identical ones each represented by
    one of them, the ones left out and why, the expected cost (None before the model's first run) and the budget."""
    ids = list(dict.fromkeys(case_ids))
    why = _unfit(con, ids) if ids else {}
    fit = [i for i in ids if i not in why]
    ranked = con.execute(f"""SELECT tenant, id FROM cases WHERE id IN ({', '.join('?' * len(fit))})
                             ORDER BY tier, score DESC, id""", fit).fetchall() if fit else []
    chosen, similar = [], []
    like: dict[str, set[str]] = {}
    if not include_similar:
        for tenant in {t for t, _ in ranked}:
            like.update(cases.near_identical(con, tenant, [i for t, i in ranked if t == tenant]))
    for _, cid in ranked:
        rep = next((c for c in chosen if c in like.get(cid, ())), None)
        if rep:
            similar.append({"case_id": cid, "like": rep})
        else:
            chosen.append(cid)
    average, runs = con.execute("""SELECT avg(cost), count(*) FROM ai_runs WHERE model = ? AND finished_at IS NOT NULL
                                   AND status IN ('done', 'stopped')""", [model]).fetchone()
    spend = ai.month_usage(con, now)
    return {"investigate": chosen, "similar": similar,
            "left_out": [{"case_id": i, "reason": why[i]} for i in ids if i in why],
            "estimate": {"cost": average * len(chosen), "runs": runs} if runs else None,
            "budget_left": max(0.0, spend["budget_usd"] - spend["spent_usd"]), "at_once": AT_ONCE}


class Batches:
    """The line of waiting runs. Starts the next one whenever a run ends."""

    def __init__(self, con, runner: ai.Runner):
        self.con, self.runner = con, runner
        self._lock = threading.Lock()
        self._closed = False
        runner.on_end = self._pump

    def start(self, case_ids: list[str], model: str, include_similar: bool = False) -> dict:
        """Put the cases worth a run in the line; they join the tenant's batch that is still going, if any."""
        c = self.con.cursor()
        if model not in {m["name"] for m in ai.models(c)}:
            raise ai.CannotRun(f"Unknown model {model!r}: add it with its prices under AI investigation in Settings.")
        ai.connection(c)  # raises when no gateway is set up
        ai.check_budget(c, self.runner.clock())
        with self._lock:
            chosen = plan(c, case_ids, model, include_similar, self.runner.clock())["investigate"]
            if not chosen:
                raise NothingToRun("None of these cases needs a run: they have a verdict, a run that is going or a "
                                   "proposal waiting for your decision.")
            tenants = dict(c.execute(f"SELECT id, tenant FROM cases WHERE id IN ({', '.join('?' * len(chosen))})",
                                     chosen).fetchall())
            if len(set(tenants.values())) > 1:
                raise NothingToRun("Pick cases of one tenant.")
            tenant = tenants[chosen[0]]
            going = progress(c, tenant)
            batch = going["id"] if going and going["active"] else c.execute(
                "SELECT coalesce(max(batch_id), 0) + 1 FROM ai_runs").fetchone()[0]
            c.executemany("""INSERT INTO ai_runs (case_id, model, status, started_by, tool_calls, batch_id)
                             VALUES (?, ?, 'waiting', ?, '[]', ?)""",
                          [[i, model, verdicts.analyst(), batch] for i in chosen])
        self._pump()
        return progress(c, tenant)

    def cancel_waiting(self, batch: int | None = None, run_id: int | None = None) -> int:
        """Take the waiting runs of a batch, or one run, out of the line; returns how many."""
        column, value = ("batch_id", batch) if run_id is None else ("id", run_id)
        with self._lock:
            return len(self._skip(self.con.cursor(), CANCELLED, f"{column} = ?", value))

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True

    @staticmethod
    def _skip(c, reason: str, where: str = "true", *params) -> list:
        return c.execute(f"UPDATE ai_runs SET status = 'skipped', error = ? WHERE status = 'waiting' AND {where} "
                         "RETURNING id", [reason, *params]).fetchall()

    def _pump(self) -> None:
        """Start waiting runs, first come first served, until AT_ONCE are going."""
        with self._lock:
            c = self.con.cursor()
            try:
                while not self._closed:
                    busy = [i for (i,) in c.execute("SELECT id FROM ai_runs WHERE batch_id IS NOT NULL "
                                                    "AND status = 'running'").fetchall() if self.runner.going(i)]
                    row = c.execute("SELECT id, case_id, model FROM ai_runs WHERE status = 'waiting' "
                                    "ORDER BY id LIMIT 1").fetchone()
                    if row is None or len(busy) >= AT_ONCE:
                        return
                    run_id, case_id, model = row
                    unfit = _unfit(c, [case_id], own=run_id).get(case_id)
                    if unfit:
                        self._skip(c, unfit, "id = ?", run_id)
                        continue
                    try:
                        self.runner.start(case_id, model, waiting=run_id)
                    except ai.OverBudget as e:
                        self._skip(c, str(e))
                    except Exception as e:  # noqa: BLE001 - this case is left out with the reason, the line goes on
                        self._skip(c, str(e) or type(e).__name__, "id = ?", run_id)
            finally:
                c.close()


def progress(con, tenant: str) -> dict | None:
    """The tenant's latest batch: its runs by state, what it cost so far, and the cases without a proposal and why."""
    batch = con.execute("SELECT max(r.batch_id) FROM ai_runs r JOIN cases c ON c.id = r.case_id WHERE c.tenant = ?",
                        [tenant]).fetchone()[0]
    if batch is None:
        return None
    rows = con.execute("SELECT case_id, status, error, cost FROM ai_runs WHERE batch_id = ? ORDER BY id",
                       [batch]).fetchall()
    count = {s: sum(1 for r in rows if r[1] == s) for s in ("done", "running", "waiting", "skipped")}
    return {"id": batch, "total": len(rows), **count, "failed": len(rows) - sum(count.values()),
            "active": count["running"] + count["waiting"] > 0, "cost": sum(r[3] or 0 for r in rows),
            "problems": [{"case_id": cid, "status": s, "reason": error or ""} for cid, s, error, _ in rows
                         if s not in ("done", "running", "waiting")]}
