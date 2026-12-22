#!/usr/bin/env python3
"""Render the single benchmark report and its two figures from lab/data/bench/.

Inputs (gitignored, produced by lab/benchmark.py):
  lab/data/bench/{windows.csv, labels.csv, alerts-*.csv, benchmark.json}

Outputs (committed, the whole reports/ directory):
  reports/benchmark.md           — single self-contained report
  reports/benchmark-overview.png — episode-by-episode detection map
  reports/benchmark-scores.png   — scored-timeline diagnostic (scores + thresholds)
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Patch, Rectangle

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
BENCH = LAB / "data" / "bench"
REPORTS = ROOT / "reports"

COLORS = plt.get_cmap("tab10").colors
ALERT = "#dc2626"
CLEAR = "#e5e7eb"
INK = "#172033"
MUTED = "#56616f"

EPISODE_META = {
    "poll-storm": (
        "POLL STORM (15 min)",
        "hmi-1 scans 1.6x faster (+21% fleet load)",
        "Requests / min", "n_req", COLORS[1],
    ),
    "write-flood": (
        "WRITE FLOOD (15 min)",
        "Unauthorized setpoint writes across multiple registers",
        "Write requests / min", "n_write_fc", COLORS[2],
    ),
    "off-schedule": (
        "OFF-SCHEDULE POLLING (20 min)",
        "historian-1 leaves its 30 s sweep for 1-5 s polls",
        "Pooled poll-gap CV", "poll_gap_cv", COLORS[3],
    ),
    "rogue-master": (
        "ROGUE MASTER (20 min)",
        "Stealthy 5th client polling plc-01 every 10 s (no writes)",
        "Masters seen / min", "n_masters", COLORS[4],
    ),
    "exception-storm": (
        "RECON / EXCEPTION BURST (5 min)",
        "Short burst of invalid-address reads & FC8/FC43 probes",
        "Exceptions / min", "n_except", COLORS[5],
    ),
    "timing-drift": (
        "GRADUAL TIMING DRIFT (60 min)",
        "Slowly worsening HMI jitter + creeping exceptions",
        "Exceptions / min (ramping)", "n_except", COLORS[0],
    ),
}


def load():
    windows = pd.read_csv(BENCH / "windows.csv").set_index("window_id")
    labels_df = pd.read_csv(BENCH / "labels.csv").set_index("window_id")
    alerts = {m: pd.read_csv(BENCH / f"alerts-{m}.csv").set_index("window_id")
              for m in ("kmeans", "iforest", "ewma")}
    doc = json.loads((BENCH / "benchmark.json").read_text())
    return windows, labels_df, alerts, doc


def _fmt_num(v: float) -> str:
    if abs(v) >= 20:
        return f"{v:.0f}"
    if abs(v) >= 1:
        return f"{v:.1f}"
    return f"{v:.2f}"


def plot_overview(windows: pd.DataFrame, labels_df: pd.DataFrame,
                  alerts: dict[str, pd.DataFrame], doc: dict) -> Path:
    """Episode-by-episode minute tile map with per-episode flagged counts + AUC."""
    episodes = [e["scenario"] for e in doc["episodes"]]
    numeric = windows.apply(pd.to_numeric, errors="coerce")
    n_train = doc["split"]["n_train"]
    baseline = numeric.iloc[:n_train].mean()
    labels = labels_df["label"]

    rows = [
        ("k-means", "kmeans", "kmeans"),
        ("Isolation Forest", "iforest", "iforest"),
        ("EWMA (out-of-ctrl)", "ewma", "ewma-ooc"),
    ]

    fig = plt.figure(figsize=(14.5, 11.8), facecolor="white")
    fig.text(0.035, 0.965, "OT Anomaly Detection Benchmark — Episode Overview",
             fontsize=21, fontweight="bold", color=INK)
    fig.text(
        0.035, 0.943,
        f"Six realistic Modbus/TCP incidents separated by {doc['params']['recovery_min']}-minute normal recovery gaps "
        f"(trained on {doc['params']['hours_train']:g} h normal = {n_train} windows).",
        fontsize=11, color=MUTED,
    )

    # Legend
    for x, color in [(0.036, ALERT), (0.175, CLEAR)]:
        fig.add_artist(Rectangle((x, 0.914), 0.010, 0.009,
                                 transform=fig.transFigure, facecolor=color, edgecolor="none"))
    fig.text(0.050, 0.9185, "flagged minute", va="center", fontsize=10, color=INK)
    fig.text(0.189, 0.9185, "not flagged", va="center", fontsize=10, color=INK)
    fig.text(0.305, 0.9185, "each square = one 60-second window (widths reflect actual incident length)",
             va="center", fontsize=10, color=MUTED)

    # Clean normal false-alarm banner
    n_clean = doc["split"]["n_clean_normal"]
    ops = doc["operating_points"]
    parts = [
        f"k-means {ops['kmeans']['metrics']['fp_clean']}/{n_clean} ({100 * ops['kmeans']['metrics']['fpr_clean']:.1f}%)",
        f"IForest {ops['iforest']['metrics']['fp_clean']}/{n_clean} ({100 * ops['iforest']['metrics']['fpr_clean']:.1f}%)",
        f"EWMA ooc {ops['ewma-ooc']['metrics']['fp_clean']}/{n_clean} ({100 * ops['ewma-ooc']['metrics']['fpr_clean']:.1f}%)",
        f"EWMA latched {ops['ewma-alarm']['metrics']['fp_clean']}/{n_clean} ({100 * ops['ewma-alarm']['metrics']['fpr_clean']:.1f}%)",
    ]
    fig.text(0.035, 0.889,
             f"Clean normal ({n_clean} min held out) false alarms:   " + "  ·  ".join(parts),
             fontsize=9.5, fontweight="bold", color="#334155")

    fig.text(0.035, 0.864, "INCIDENT & TRAFFIC CHANGE (baseline → episode)",
             fontsize=8.8, fontweight="bold", color=MUTED)
    fig.text(0.848, 0.864, "FLAGGED    AUC", fontsize=8.8, fontweight="bold", color=MUTED)

    grid_left, grid_width, axis_height = 0.365, 0.465, 0.056
    first_top, step = 0.824, 0.123
    scenario_ids = {s: labels.index[labels == s].to_numpy() for s in episodes}
    max_n = max(len(ids) for ids in scenario_ids.values())

    for card_idx, scn in enumerate(episodes):
        top = first_top - card_idx * step
        title, desc, measure, feat, color = EPISODE_META[scn]
        ids = scenario_ids[scn]
        n = len(ids)

        fig.add_artist(Rectangle((0.025, top - 0.095), 0.950, 0.114,
                                 transform=fig.transFigure,
                                 facecolor="#fbfcfd", edgecolor="#e2e8f0",
                                 lw=0.8, zorder=-5))
        fig.add_artist(Rectangle((0.025, top - 0.095), 0.004, 0.114,
                                 transform=fig.transFigure,
                                 facecolor=color, edgecolor="none", zorder=-4))
        fig.text(0.036, top + 0.004, title, fontsize=11.5, fontweight="bold",
                 color=color, va="center")
        fig.text(0.036, top - 0.017, desc, fontsize=9.5, color=INK, va="center")
        fig.text(0.036, top - 0.038,
                 f"{measure}: {_fmt_num(baseline[feat])} → {_fmt_num(numeric.loc[ids, feat].mean())}",
                 fontsize=9.5, fontweight="bold", color=INK, va="center")

        ax = fig.add_axes([grid_left, top - 0.089, grid_width, axis_height])
        ax.set_facecolor("none")
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_xlim(-0.5, max_n - 0.5)
        ax.set_ylim(-0.6, 2.6)
        ax.set_yticks([2, 1, 0], [lbl for lbl, _m, _op in rows])
        ax.tick_params(axis="y", length=0, pad=8, labelsize=9, colors=INK)
        xticks = np.arange(0, max_n + 1, 10)
        ax.set_xticks(xticks)
        ax.tick_params(axis="x", length=0, pad=5, labelsize=8.5,
                       labelbottom=card_idx == len(episodes) - 1, colors=MUTED)
        ax.axvspan(-0.5, n - 0.5, color=color, alpha=0.06, lw=0, zorder=0)

        for row_idx, (_lbl, method, op_key) in enumerate(rows):
            y = 2 - row_idx
            flagged = (alerts[method].loc[ids, "score"] > 0 if method == "ewma"
                       else alerts[method].loc[ids, "alert"] == 1).to_numpy()
            for x, is_flagged in enumerate(flagged):
                ax.barh(y, 0.90, left=x - 0.45, height=0.66,
                        color=ALERT if is_flagged else CLEAR,
                        edgecolor="white", linewidth=0.5, zorder=2)
            n_flag = int(flagged.sum())
            auc = ops[op_key]["metrics"]["scenario_auc"][scn]
            auc_s = f"{auc:.2f}" if auc is not None else "n/a"
            ax.text(1.03, y, f"{n_flag:2d} / {n:<2d}",
                    transform=ax.get_yaxis_transform(), va="center", ha="left",
                    fontsize=9.2, fontweight="bold" if n_flag == n else "normal",
                    color=ALERT if n_flag else MUTED, clip_on=False)
            ax.text(1.17, y, auc_s,
                    transform=ax.get_yaxis_transform(), va="center", ha="left",
                    fontsize=9.2, color=INK, clip_on=False)

    fig.text(grid_left, 0.078, "minutes since episode start", fontsize=9.5, color=MUTED)
    fig.text(
        0.035, 0.043,
        "AUC = per-episode ROC-AUC against the clean held-out normal block (threshold-independent ranking quality).\n"
        "EWMA shows out-of-control minutes (score > 0); see benchmark-scores.png for its post-incident recovery cooldown.",
        fontsize=8.8, color=MUTED,
    )
    fig.text(
        0.035, 0.017,
        f"Offline Modbus/TCP fleet benchmark · seed {doc['params']['seed']} · "
        "Reproduce: cd lab && just benchmark",
        fontsize=8.6, color=MUTED,
    )
    out = REPORTS / "benchmark-overview.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def plot_scores(labels_df: pd.DataFrame, alerts: dict[str, pd.DataFrame], doc: dict) -> Path:
    """Scored-region score timeline for all 3 detectors (makes drift catch,
    IForest threshold saturation, and EWMA recovery cooldown visually clear)."""
    n_train = doc["split"]["n_train"]
    ops = doc["operating_points"]
    scored_ids = labels_df.index[n_train:]
    x_min = np.arange(len(scored_ids))  # minutes since end of training

    id_to_x = {wid: i for i, wid in enumerate(scored_ids)}
    spans = []
    for ep in doc["episodes"]:
        ids = labels_df.index[labels_df["label"] == ep["scenario"]]
        if len(ids):
            spans.append((ep["scenario"], id_to_x[ids[0]] - 0.5, id_to_x[ids[-1]] + 0.5))

    fig, axes = plt.subplots(3, 1, figsize=(13.5, 7.6), sharex=True, facecolor="white")
    specs = [
        ("kmeans", "k-means — Euclidean distance to nearest normal centroid",
         alerts["kmeans"].loc[scored_ids, "score"].to_numpy(),
         alerts["kmeans"].loc[scored_ids, "alert"].to_numpy() == 1,
         None, ops["kmeans"]["thr"], False),
        ("iforest", "Isolation Forest — anomaly score (−score_samples)",
         alerts["iforest"].loc[scored_ids, "score"].to_numpy(),
         alerts["iforest"].loc[scored_ids, "alert"].to_numpy() == 1,
         None, ops["iforest"]["thr"], False),
        ("ewma", "EWMA — max control-chart breach above 3σ (symlog scale)",
         alerts["ewma"].loc[scored_ids, "score"].to_numpy(),
         alerts["ewma"].loc[scored_ids, "score"].to_numpy() > 0,
         alerts["ewma"].loc[scored_ids, "alert"].to_numpy() == 1,
         0.0, True),
    ]

    for ax, (_key, title, sc, flagged, latched, thr, symlog) in zip(axes, specs):
        ax.plot(x_min, sc, lw=0.95, color="#334155", label="score")
        ax.scatter(x_min[flagged], sc[flagged], s=14, facecolors="none",
                   edgecolors=ALERT, lw=0.9, label="flagged", zorder=4)
        if latched is not None:
            ax.scatter(x_min[latched], sc[latched], s=44, marker="^",
                       color="#f59e0b", edgecolors="#172033", lw=0.6,
                       label="latched alarm", zorder=5)
        if thr is not None:
            ax.axhline(thr, ls="--", lw=0.9, color="#64748b",
                       label=f"threshold ({thr:.3g})")
        if symlog:
            ax.set_yscale("symlog", linthresh=0.5)
            ax.set_ylim(bottom=0)
        for scn, x0, x1 in spans:
            color = EPISODE_META[scn][4]
            ax.axvspan(x0, x1, color=color, alpha=0.18, lw=0)
        ax.set_title(title, fontsize=10.5, loc="left", fontweight="bold", color=INK)
        ax.legend(fontsize=8, loc="upper left", frameon=True, facecolor="white", framealpha=0.85)
        ax.grid(axis="y", alpha=0.25, lw=0.6)

    axes[-1].set_xlabel("minutes into scored evaluation timeline (first 240 min = clean held-out normal)",
                        fontsize=10, color=INK)
    handles = [Patch(facecolor=EPISODE_META[s][4], alpha=0.35, label=s)
               for s, _x0, _x1 in spans]
    fig.legend(handles=handles, fontsize=9, ncol=len(handles),
               loc="lower center", frameon=False)
    fig.suptitle(
        f"Detector Scores Across the Scored Timeline (seed {doc['params']['seed']}; "
        f"{doc['params']['recovery_min']} min normal recovery between incidents)",
        fontsize=12.5, fontweight="bold", color=INK,
    )
    fig.subplots_adjust(left=0.06, right=0.99, top=0.92, bottom=0.11, hspace=0.28)
    out = REPORTS / "benchmark-scores.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def _lat_str(v: int | None) -> str:
    return "—" if v is None else f"{v} min"


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{100 * v:.1f}%"


def _f3(v: float | None) -> str:
    return "n/a" if v is None else f"{v:.3f}"


def write_markdown(doc: dict) -> Path:
    """Write the single concise, self-contained reports/benchmark.md."""
    p = doc["params"]
    sp = doc["split"]
    ops = doc["operating_points"]
    km = ops["kmeans"]["metrics"]
    ifm = ops["iforest"]["metrics"]
    ew_o = ops["ewma-ooc"]["metrics"]
    ew_a = ops["ewma-alarm"]["metrics"]

    episodes = doc["episodes"]
    total_h = sp["n_total"] / 60.0

    lines = [
        "# OT Anomaly Detection Benchmark Report",
        "",
        f"Comparison of **k-means**, **Isolation Forest**, and **EWMA** on one continuous "
        f"{total_h:.1f}-hour simulated Modbus/TCP fleet timeline (10 PLCs, 4 pollers, 2 operator consoles; "
        f"seed `{p['seed']}`, 60 s windows).",
        "",
        "## Key Takeaways",
        "",
        f"- **k-means** delivers the best overall point-detection balance (**F1 {km['f1']:.2f}**, "
        f"**ROC-AUC {km['roc_auc']:.3f}**, clean FPR **{_pct(km['fpr_clean'])}**), catching every sudden "
        f"incident at zero-minute latency without post-incident ringing — but misses almost all of the "
        f"gradual `timing-drift` ramp (**{_pct(km['rates']['timing-drift'])}**).",
        f"- **Isolation Forest** ranks anomalies just as accurately (**ROC-AUC {ifm['roc_auc']:.3f}**), "
        f"but its hard `q99` threshold saturates near the score of rare normal double-write windows, "
        f"reducing thresholded recall (**F1 {ifm['f1']:.2f}**), especially on single-feature shifts "
        f"(`write-flood`, `off-schedule`) and features that never vary in training (`n_other_fc` in `exception-storm`).",
        f"- **EWMA** is the only detector that reliably catches the slow **`timing-drift`** ramp "
        f"(**{_pct(ew_o['rates']['timing-drift'])}** out-of-control vs {_pct(km['rates']['timing-drift'])} for k-means "
        f"and {_pct(ifm['rates']['timing-drift'])} for Isolation Forest) and smooths across quiet minutes "
        f"inside `write-flood` (**{_pct(ew_o['rates']['write-flood'])}**). Its trade-off is a post-incident "
        f"recovery cooldown (**{_pct(ew_o['fpr_recovery'])}** out-of-control during recovery windows), which "
        f"its latched-alarm view handles (**{ew_a['episodes_caught']}/{ew_a['episodes_total']}** episodes "
        f"alarmed at **{_pct(ew_a['fpr_clean'])}** clean FPR).",
        "",
        "![Episode-by-episode detection overview](benchmark-overview.png)",
        "",
        "## Overall Comparison",
        "",
        f"Every detector trains on the identical **{sp['n_train']} normal windows** ({p['hours_train']:g} h) "
        f"and scores the remaining **{sp['n_scored']} windows** ({sp['n_clean_normal']} clean held-out normal, "
        f"{sp['n_scored_anom']} anomaly across {len(episodes)} episodes, and {sp['n_recovery_normal']} normal "
        f"recovery windows between episodes).",
        "",
        "| Detector | ROC-AUC | PR-AUC | F1 | Clean Normal FPR | Recovery Normal FPR | Episodes Caught |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for key, label in [
        ("kmeans", "k-means (`dist > q99`)"),
        ("iforest", "Isolation Forest (`score > q99`)"),
        ("ewma-ooc", "EWMA (`score > 0`, out-of-ctrl)"),
        ("ewma-alarm", "EWMA (`alert == 1`, latched)"),
    ]:
        m = ops[key]["metrics"]
        lines.append(
            f"| {label} | {_f3(m['roc_auc'])} | {_f3(m['pr_auc'])} | {_f3(m['f1'])} "
            f"| {_pct(m['fpr_clean'])} ({m['fp_clean']}/{m['n_clean_normal']}) "
            f"| {_pct(m['fpr_recovery'])} ({m['fp_recovery']}/{m['n_recovery_normal']}) "
            f"| {m['episodes_caught']}/{m['episodes_total']} |"
        )

    lines += [
        "",
        "## Per-Scenario Results",
        "",
        "Each cell reports `window recall (first-alert latency) · per-episode ROC-AUC` "
        "(EWMA recall/latency shown for out-of-control `score > 0`).",
        "",
        "| Scenario | Duration | k-means | Isolation Forest | EWMA (out-of-ctrl) |",
        "|---|---:|---|---|---|",
    ]
    for ep in episodes:
        s = ep["scenario"]
        dur = f"{ep['duration_min']} min"
        cells = []
        for key in ("kmeans", "iforest", "ewma-ooc"):
            m = ops[key]["metrics"]
            cells.append(
                f"{_pct(m['rates'][s])} ({_lat_str(m['latency'][s])}) · AUC {_f3(m['scenario_auc'][s])}"
            )
        lines.append(f"| `{s}` | {dur} | {cells[0]} | {cells[1]} | {cells[2]} |")

    lines += [
        "",
        "## Score Timeline Diagnostic",
        "",
        "Showing the scored region only (minutes 0–239 are clean held-out normal; shaded bands mark the six "
        "incidents). This makes three behaviors directly visible: k-means' sharp baseline separation, "
        "Isolation Forest's score ceiling near its `q99` cutoff, and EWMA's early drift sensitivity alongside "
        "its ~20-minute recovery tail after sustained excursions.",
        "",
        "![Detector scores across the benchmark timeline](benchmark-scores.png)",
        "",
        "## Detectors & Trade-Offs",
        "",
        "| Approach | Script | Features & Scoring | Strong At | Weak At |",
        "|---|---|---|---|---|",
        "| **One-class k-means** | `lab/detect_kmeans.py` | All 10 numeric window features, train z-scored, k=1..3 via silhouette, Euclidean distance > `q99(train)` | Sudden multi- or single-feature rate/mix/timing shifts; zero recovery lag | Gradual drift; non-spherical / multi-regime normal distributions |",
        "| **Isolation Forest** | `lab/detect_iforest.py` | All 10 features, 200 trees (`max_samples = full train`), `-score_samples > q99(train)` | Threshold-free anomaly ranking; non-linear feature combinations without cluster assumptions | Bounding-box saturation near `q99`; constant-in-train features; gradual drift |",
        "| **EWMA Control Chart** | `lab/detect_ewma.py` | 4 heartbeat variables (`poll_gap_cv`, `n_write_fc`, `n_masters`, `n_except`), `span=20`, ±3σ limits, ±10σ winsorization | Slow drift (`timing-drift`); sustained low-rate shifts (`write-flood`); operator explainability | Post-incident recovery cooldown; short point bursts; uncharted features |",
        "",
        "## Benchmark Setup & Scenarios",
        "",
        "- **Normal fleet baseline**: 4 pollers (`hmi-1` 2 s, `hmi-2` 3 s, `scada-1` 5 s, `historian-1` 30 s) "
        "scanning 10 PLCs continuously (~439 req/min), rare operator FC6 setpoint writes (~1 per 10 min), "
        "mild scheduling jitter (±80 ms + 1% brief hiccups), and rare transient PLC exceptions (~0.2/min).",
        "- **`poll-storm`** (15 min): `hmi-1` polls 1.6× faster (+21% fleet request rate).",
        "- **`write-flood`** (15 min): unauthorized FC6 writes (~3/min) across holding registers 0–2.",
        "- **`off-schedule`** (20 min): `historian-1` abandons its 30 s burst sweep for irregular 1–5 s polling at the same request budget.",
        "- **`rogue-master`** (20 min): stealthy 5th client polls `plc-01` every 10 s (~6 req/min, persistent `n_masters = 5` without writes).",
        "- **`exception-storm`** (5 min): brief address/FC recon burst (~4 probes/min, invalid addresses + FC8/FC43).",
        "- **`timing-drift`** (60 min): gradual zero-mean HMI pacing jitter ramp (0 → ±1.2 s) plus mild exception creep (mean request rate unchanged).",
        "",
        "Reproduce everything from the `lab/` directory:",
        "",
        "```sh",
        f"cd lab && just benchmark {p['hours_train']:g} {p['hours_normal_eval']:g} {p['recovery_min']} {p['seed']}",
        "```",
        "",
    ]

    out = REPORTS / "benchmark.md"
    out.write_text("\n".join(lines))
    return out


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    windows, labels_df, alerts, doc = load()
    p1 = plot_overview(windows, labels_df, alerts, doc)
    p2 = plot_scores(labels_df, alerts, doc)
    md = write_markdown(doc)
    for path in (md, p1, p2):
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
