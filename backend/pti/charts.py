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
RED = "#C0392B"
INK = "#333333"
GRID = "#E3E8EE"
WIDTH = 6.3  # inches: A4 text width with 2 cm margins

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


def _bars(labels, blocked, allowed, *, legend=("Blocked / sinkholed", "Allowed")) -> bytes:
    """Horizontal stacked bars, biggest first at the top."""
    n = len(labels)
    fig, ax = _figure(WIDTH, 0.26 * n + 0.5)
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
    if any(allowed) and legend[1]:  # under the axis, so it never covers a bar or the title
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12 - 0.6 / (n + 2)), ncol=2, frameon=False, fontsize=7)
    return _png(fig)


def kinds(rows: list[dict]) -> bytes | None:
    """Events per kind, stopped and let through (reports.kinds)."""
    if not rows:
        return None
    return _bars([r["kind"] for r in rows], [r["stopped"] for r in rows], [r["allowed"] for r in rows],
                 legend=("Stopped", "Let through"))
