"""Rebuild the DS-cache recovery timeline using the science-plotting style guide.
The marks are sampled observations, not continuously measured transition times.
"""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

HERE = Path(__file__).resolve().parent
LAB = next(p for p in HERE.parents if p.name == "lab")
BASE = LAB / "experiments" / "results"
INPUTS = [
    "20261026T125400Z/cachef8/dual_cache_window/cache_window.json",
    "20261026T133000Z/cachef8_r2/dual_ds_cache_window_r2/cache_window.json",
    "20261026T134000Z/cachef8_r3/dual_ds_cache_window/cache_window.json",
]

# Map x = elapsed seconds since the parent DS update; y = trial.
# Diamond = first dual-DS response observed at B; X = last SERVFAIL;
# circle = first later NOERROR+AD sample (open circle for sparse follow-up).
rows = []
for run, relative_path in enumerate(INPUTS, 1):
    data = json.loads((BASE / relative_path).read_text(encoding="utf-8"))
    samples = data["samples"]
    dual_ds = next(
        sample["elapsed_seconds"]
        for sample in samples
        if len(sample["resolvers"]["B"]["ds"]["ds_records"]) == 2
    )
    b_child = [
        (sample["elapsed_seconds"], sample["resolvers"]["B"]["child"])
        for sample in samples
    ]
    last_fail = max(
        t for t, answer in b_child
        if answer["rcode"] == "SERVFAIL" and not answer["ad"]
    )
    successful = [
        t for t, answer in b_child
        if answer["rcode"] == "NOERROR" and answer["ad"]
    ]
    followup = data.get("post_window_followup")
    if successful:
        first_success = min(successful)
        expected = data.get("first_valid_ad_seconds_after_transition", {}).get("B")
        if expected is not None:
            assert abs(first_success - expected) < 0.001
        sparse_followup = False
    else:
        assert followup
        answer = followup["resolvers"]["B"]
        assert answer["rcode"] == "NOERROR" and answer["ad"]
        first_success = followup["elapsed_seconds_since_transition"]
        sparse_followup = True
    assert last_fail < first_success
    rows.append((run, dual_ds, last_fail, first_success, sparse_followup))

# Science-style restrained palette, serif labels, vector-safe text, no decorative grid.
blue = "#5A76A8"
red = "#C96A6A"
teal = "#4FA38F"
charcoal = "#3F454A"
reference = "#747474"
interval = "#8B9298"
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "STIX Two Text", "DejaVu Serif"],
    "font.size": 8.5,
    "axes.labelsize": 9,
    "axes.titlesize": 9,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8.5,
    "pdf.fonttype": 42,
    "svg.fonttype": "none",
    "axes.edgecolor": charcoal,
    "axes.linewidth": 0.7,
})
fig, ax = plt.subplots(figsize=(6.5, 3.35))
ax.axvline(300, color=reference, linestyle=(0, (3, 2)), linewidth=1.0, zorder=0)

for run, dual_ds, last_fail, first_success, sparse_followup in rows:
    y = 4 - run
    # A capped bracket shows only the interval between two sampled endpoints.
    ax.hlines(y, last_fail, first_success, color=interval, linewidth=1.15, zorder=1)
    ax.vlines([last_fail, first_success], y - 0.075, y + 0.075,
              color=interval, linewidth=0.9, zorder=1)
    ax.scatter(dual_ds, y, marker="D", s=37, color=blue,
               edgecolor="white", linewidth=0.6, zorder=3)
    ax.scatter(last_fail, y, marker="x", s=48, color=red,
               linewidth=1.8, zorder=4)
    ax.scatter(first_success, y, marker="o", s=38,
               facecolor="white" if sparse_followup else teal,
               edgecolor=teal, linewidth=1.45, zorder=4)
    if sparse_followup:
        ax.annotate(
            "follow-up ~541 s", (first_success, y),
            xytext=(-8, 15), textcoords="offset points",
            ha="right", va="bottom", fontsize=7.5, color=teal,
            arrowprops={"arrowstyle": "-", "color": teal, "lw": 0.7},
        )

ax.set_xlim(0, 600)
ax.set_ylim(0.55, 3.45)
ax.set_xticks(range(0, 601, 100))
ax.set_yticks([3, 2, 1], ["Run 1", "Run 2", "Run 3"])
ax.set_xlabel("Elapsed time after old-only to dual-DS update (s)", labelpad=6)
ax.tick_params(axis="y", length=0, pad=6, colors=charcoal)
ax.tick_params(axis="x", length=3, width=0.65, colors=charcoal)
for spine in ax.spines.values():
    spine.set_color(charcoal)

legend = [
    Line2D([], [], marker="D", linestyle="None", color=blue, markersize=5.5,
           label="First dual DS at B"),
    Line2D([], [], marker="x", linestyle="None", color=red, markersize=6,
           markeredgewidth=1.6, label="Last SERVFAIL"),
    Line2D([], [], marker="o", linestyle="None", color=teal, markersize=5.5,
           label="First later NOERROR + AD"),
    Line2D([], [], color=interval, linewidth=1.15, marker="|", markersize=5,
           label="Interval between samples"),
    Line2D([], [], color=reference, linestyle=(0, (3, 2)), linewidth=1.0,
           label="Configured DS TTL: 300 s"),
]
ax.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, 1.24),
          ncol=3, frameon=False, fontsize=7.5, columnspacing=1.4,
          handletextpad=0.5, borderaxespad=0.0)
fig.subplots_adjust(left=0.105, right=0.985, top=0.78, bottom=0.20)

for extension, options in (("pdf", {}), ("svg", {}), ("png", {"dpi": 300})):
    fig.savefig(HERE / f"ds-cache-recovery.{extension}",
                bbox_inches="tight", facecolor="white", **options)
for row in rows:
    print("run, first dual DS, last SERVFAIL, first later success, sparse follow-up:", row)
plt.close(fig)