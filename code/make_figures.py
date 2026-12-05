"""Figures for the report, from the summary CSV that analyze.py writes.

Usage (from code/, after analyze.py --split test):
    uv run --with matplotlib make_figures.py
    uv run --with matplotlib make_figures.py --split dev
Writes results/fig_pairs_right_<split>.png and results/fig_cost_<split>.png
(300 dpi, sized for one ACM column). No API calls; free.
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
ORDER = ["drea", "self_refine", "explore", "filter", "verified", "verified+gate"]
NAMES = {"drea": "DREA", "self_refine": "Self-Refine", "explore": "Explore", "filter": "Filter",
         "verified": "Verified (ours)", "verified+gate": "Verified + gate (ours)"}
OURS = {"verified", "verified+gate"}
GRAY, BLUE = "#9aa0a6", "#1a73e8"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="deepseek-v3.2")
    ap.add_argument("--split", default="test")
    ap.add_argument("--results", type=Path, default=HERE / "results")
    args = ap.parse_args()

    with (args.results / f"summary_{args.model}_{args.split}.csv").open(encoding="utf-8") as f:
        rows = {r["condition"]: r for r in csv.DictReader(f)}
    conds = [c for c in ORDER if c in rows]
    right = [int(rows[c]["P-C"].split("/")[0]) for c in conds]
    total = int(rows[conds[0]]["P-C"].split("/")[1])
    cost = [float(rows[c]["extra_$"] or 0) for c in conds]
    pvals = [rows[c].get("McNemar_p", "") for c in conds]
    colors = [BLUE if c in OURS else GRAY for c in conds]
    plt.rcParams.update({"font.size": 8, "font.family": "sans-serif"})

    # Figure: pairs right per setup, with the McNemar p against DREA
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    bars = ax.barh([NAMES[c] for c in conds], right, color=colors)
    for bar, n, p in zip(bars, right, pvals):
        label = f"{n}" + (f"  (p = {float(p):.3f})" if p not in ("", None) else "")
        ax.text(bar.get_width() + 0.4, bar.get_y() + bar.get_height() / 2, label, va="center")
    ax.invert_yaxis()
    ax.set_xlim(0, max(right) * 1.85)
    ax.set_xlabel(f"Pairs right of {total} (both versions correct)", loc="right")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    out1 = args.results / f"fig_pairs_right_{args.split}.png"
    fig.savefig(out1, dpi=300)

    # Figure: extra cost over DREA against pairs right
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    ax.scatter(cost, right, color=colors, s=28, zorder=3)
    offsets = {"drea": (5, -10), "self_refine": (6, 4)}   # these two sit on top of each other
    for c, x, y in zip(conds, cost, right):
        ax.annotate(NAMES[c], (x, y), textcoords="offset points", xytext=offsets.get(c, (5, 3)))
    ax.set_xlabel(f"Extra cost over DREA, all {total} pairs (US$)")
    ax.set_ylabel(f"Pairs right (of {total})")
    ax.set_xlim(-3, max(cost) * 1.35 + 3)
    ax.set_ylim(min(right) - 2, max(right) + 3)
    ax.grid(alpha=0.3, zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    out2 = args.results / f"fig_cost_{args.split}.png"
    fig.savefig(out2, dpi=300)
    print(f"Wrote {out1} and {out2}")


if __name__ == "__main__":
    main()
