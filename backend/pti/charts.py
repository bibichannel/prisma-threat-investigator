"""Charts for the Word report, drawn with matplotlib as PNG images.

One look for every chart: thin horizontal bars, a navy hue for blocked or neutral volume and a red accent for
traffic that was let through, light grid, labels in dark grey. Each function returns PNG bytes, or None when there
is nothing worth drawing.
"""
from __future__ import annotations

import io

import matplotlib
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import FuncFormatter, MaxNLocator

NAVY = "#1F3A5F"
SOFT = "#9DB3CC"
RED = "#C0392B"
INK = "#333333"
GRID = "#E3E8EE"
WIDTH = 6.3  # inches: A4 text width with 2 cm margins
ALLOWED = ("alert", "allow")
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]

matplotlib.rcParams.update({"font.size": 8, "axes.edgecolor": GRID, "axes.labelcolor": INK, "xtick.color": INK,
                     "ytick.color": INK, "font.family": "DejaVu Sans"})
_thousands = FuncFormatter(lambda v, _: f"{int(v):,}")


def _figure(width: float, height: float, cols: int = 1):
    """A figure outside pyplot's global registry: safe in the web server's worker threads, nothing to close."""
    fig = Figure(figsize=(width, height))
    FigureCanvasAgg(fig)
    axes = fig.subplots(1, cols)
    return fig, axes


def _png(fig) -> bytes:
    out = io.BytesIO()
    fig.savefig(out, format="png", dpi=200, bbox_inches="tight", facecolor="white")
    return out.getvalue()


def _short(label: str, n: int = 38) -> str:
    label = str(label)
    return label if len(label) <= n else label[: n - 1] + "…"


def _bars(labels, blocked, allowed, *, title, legend=("Blocked / sinkholed", "Allowed")) -> bytes:
    """Horizontal stacked bars, biggest first at the top."""
    n = len(labels)
    fig, ax = _figure(WIDTH, 0.32 * n + 0.9)
    y = range(n)
    ax.barh(y, blocked, color=NAVY, height=0.6, label=legend[0])
    ax.barh(y, allowed, left=blocked, color=RED, height=0.6, label=legend[1])
    ax.set_yticks(list(y), [_short(lbl) for lbl in labels])
    ax.invert_yaxis()
    ax.xaxis.set_major_formatter(_thousands)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=6))
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    for i, (b, a) in enumerate(zip(blocked, allowed)):
        ax.text(b + a, i, f"  {b + a:,}", va="center", fontsize=7, color=INK)
    ax.set_title(title, loc="left", fontsize=9, color=INK, fontweight="bold")
    if any(allowed) and legend[1]:  # under the axis, so it never covers a bar or the title
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12 - 0.6 / (n + 2)), ncol=2, frameon=False, fontsize=7)
    return _png(fig)


def categories(rows: list[dict], top: int = 8) -> bytes | None:
    rows = rows[:top]
    if not rows:
        return None
    return _bars([r["category"] for r in rows], [r["logs"] - r["allowed"] for r in rows],
                 [r["allowed"] for r in rows], title="Threat logs by category")


def severity_action(cells: list[dict]) -> bytes | None:
    totals: dict[str, list[int]] = {}
    for c in cells:
        t = totals.setdefault(c["severity"] or "Unknown", [0, 0])
        t[1 if c["action"] in ALLOWED else 0] += c["logs"]
    if not totals:
        return None
    order = [s for s in SEVERITIES if s in totals] + [s for s in totals if s not in SEVERITIES]
    return _bars(order, [totals[s][0] for s in order], [totals[s][1] for s in order],
                 title="Threat logs by severity")


def top_users(rows: list[dict], top: int = 10) -> bytes | None:
    rows = rows[:top]
    if not rows:
        return None
    fig_bytes = _bars([r["entity"] for r in rows], [r["logs"] for r in rows], [0] * len(rows),
                      title="Users / hosts with the most threat logs", legend=("Logs", ""))
    return fig_bytes


def locations(rows: list[dict]) -> bytes | None:
    if len(rows) < 2:
        return None
    rows = rows[:10]
    return _bars([r["location"] for r in rows], [r["logs"] - r["high_allowed"] for r in rows],
                 [r["high_allowed"] for r in rows], title="Threat logs by Prisma Access location",
                 legend=("Other logs", "High/Critical allowed"))


def countries(rows: list[dict], names, title: str, top: int = 10) -> bytes | None:
    rows = rows[:top]
    if not rows:
        return None
    return _bars([names(r["country"]) for r in rows], [r["logs"] for r in rows], [0] * len(rows),
                 title=title, legend=("Logs", ""))


def trend(months: list[dict]) -> bytes | None:
    """Small multiples: High/Critical allowed, and P1 + P2 cases, per month."""
    if len(months) < 2:
        return None
    labels = [m["month"] for m in months]
    series = [("High/Critical events allowed", [m["high_allowed"] for m in months], RED),
              ("P1 + P2 cases", [m["cases"]["P1"] + m["cases"]["P2"] for m in months], NAVY)]
    fig, axes = _figure(WIDTH, 2.1, cols=2)
    for ax, (title, values, color) in zip(axes, series):
        ax.plot(labels, values, color=color, linewidth=2, marker="o", markersize=4)
        for x, v in zip(labels, values):
            ax.annotate(f"{v:,}", (x, v), textcoords="offset points", xytext=(0, 6), ha="center", fontsize=7)
        ax.set_ylim(bottom=0, top=max(values + [1]) * 1.25)
        ax.yaxis.set_major_formatter(_thousands)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=4))
        ax.grid(axis="y", color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.set_title(title, loc="left", fontsize=9, color=INK, fontweight="bold")
    fig.tight_layout()
    return _png(fig)
