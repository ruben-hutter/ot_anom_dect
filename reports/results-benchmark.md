# Detector benchmark — k-means vs Isolation Forest vs EWMA

All three detectors score the **same labeled timeline** under the same split:
`simulate.py` generates 8 h of traffic — a normal head followed by the
five anomaly scenarios back-to-back (deterministic per seed 42) —
`featurize.py` turns it into one `windows.csv` (60 s windows, pinned
schema), and each detector trains on the normal head and scores the rest with
its own documented threshold convention. No detector is retuned. Method docs:
[k-means](detect-kmeans.md) · [Isolation Forest](detect-iforest.md) ·
[EWMA](detect-ewma.md). Per-detector deep dives: [results-kmeans.md](results-kmeans.md).

## How to reproduce

```sh
cd lab && just benchmark        # simulate -> featurize once -> 3 detectors -> metrics -> this report + plots
```

equivalent to:

```sh
python3 lab/benchmark.py --seed 42 --hours-normal 3 --hours-scenario 1
python3 reports/make_benchmark_plots.py
```

This report is generated — rerunning with the same arguments reproduces it
byte-identically.

## Data and protocol

| scenario | injected change | hours | windows | events |
|---|---|---|---|---|
| normal | — (normal baseline) | 3 | 179 | 6011 |
| poll-storm | HMI poll interval ÷ 10 | 1 | 61 | 19901 |
| write-flood | FC6 write every ~2 s | 1 | 60 | 3796 |
| off-schedule | poll gaps uniform 0.2–6 s | 1 | 59 | 1288 |
| rogue-master | 2nd source IP, 1 s period | 1 | 61 | 5606 |
| exception-storm | ~1/3 of requests excepted | 1 | 59 | 2006 |

- **Ground truth**: the scenario that contributed the majority of a window's
  events (5 boundary window(s) at scenario transitions saw two
  scenarios; ties go to the earlier one). Labels are contiguous blocks, so the
  split below never leaks anomalies into training.
- **Edge windows**: the window grid is aligned to the first event, so the
  timeline's first and last windows hold partial 60 s coverage; the benchmark
  drops them (1–2 rows) as start/end artifacts — every detector scores the
  identical remaining windows.csv.
- **Split**: train on the first 90 windows (first
  0.50 of the normal block); score the remaining
  389 windows — 89 held-out normal
  (false-alarm measurement) + 300 anomaly windows.
- **Operating points** (native defaults, no retuning):

| operating point | construction |
|---|---|
| k-means (dist > q99 train) | distance to nearest centroid > 0.99-quantile of training distances |
| iforest (score > q99 train) | −`score_samples` > 0.99-quantile of training scores |
| EWMA alarms (3σ panel, latched) | new alarm on a 3σ control-limit breach (span 20), latched with re-arm |
| EWMA out-of-control (score > 0) | score > 0 — any charted feature currently beyond its limits (per-window view of the same run) |
| normalized | score > 0.99-quantile of the detector's own train scores — same construction for all three (identical to the native point for k-means/iforest) |



## Scenario injections vs normal baseline

Window means of each scenario's target feature vs the training baseline:

| scenario | traffic change | target feature | normal (train) | scenario | divergence |
|---|---|---|---|---|---|
| poll-storm | HMI poll interval ÷ 10 | `n_req` | 33.46 | 326.98 | ×9.8 ↑ |
| write-flood | FC6 write every ~2 s | `n_write_fc` | 0.13 | 30.07 | ×225.5 ↑ |
| off-schedule | poll gaps uniform 0.2–6 s | `poll_gap_cv` | 0.34 | 0.64 | ×1.9 ↑ |
| rogue-master | 2nd source IP, 1 s period | `n_masters` | 1.00 | 2.00 | ×2.0 ↑ |
| exception-storm | ~1/3 of requests excepted | `n_except` | 0.00 | 11.24 | new signal |

## Detection results — native operating points

Per-scenario detection rate (% of the scenario's windows flagged):

| scenario | k-means | iforest | EWMA alarms | EWMA out-of-ctrl |
|---|---|---|---|---|
| poll-storm | 100.0% | 3.3% | 3.3% | 100.0% |
| write-flood | 100.0% | 0.0% | 0.0% | 100.0% |
| off-schedule | 100.0% | 0.0% | 3.4% | 100.0% |
| rogue-master | 100.0% | 1.6% | 3.3% | 100.0% |
| exception-storm | 98.3% | 1.7% | 0.0% | 100.0% |

| scored-region metric | k-means | iforest | EWMA alarms | EWMA out-of-ctrl |
|---|---|---|---|---|
| false-alarm rate on normal | 0.0% | 0.0% | 0.0% | 0.0% |
| precision | 1.00 | 1.00 | 1.00 | 1.00 |
| recall | 1.00 | 0.01 | 0.02 | 1.00 |
| **F1** | **1.00** | **0.03** | **0.04** | **1.00** |
(false alarms measured on the 89 held-out normal windows; precision/recall/F1 over all scored windows)

## First-alert latency

Windows from episode start to the first alert (1 window = 60 s):

| scenario | k-means | iforest | EWMA alarms | EWMA out-of-ctrl |
|---|---|---|---|---|
| poll-storm | w+0 (immediate) | w+39 (~39 min) | w+0 (immediate) | w+0 (immediate) |
| write-flood | w+0 (immediate) | — | — | w+0 (immediate) |
| off-schedule | w+0 (immediate) | — | w+0 (immediate) | w+0 (immediate) |
| rogue-master | w+0 (immediate) | w+39 (~39 min) | w+0 (immediate) | w+0 (immediate) |
| exception-storm | w+0 (immediate) | w+38 (~38 min) | — | w+0 (immediate) |

## Normalized operating point (score > q99 of train scores)

The same metrics with every detector thresholded at the 0.99-quantile of its
own training scores — thresholds (and therefore false-alarm budgets) are now
directly comparable:

| scenario | k-means | iforest | EWMA |
|---|---|---|---|
| poll-storm | 100.0% | 3.3% | 98.4% |
| write-flood | 100.0% | 0.0% | 100.0% |
| off-schedule | 100.0% | 0.0% | 100.0% |
| rogue-master | 100.0% | 1.6% | 100.0% |
| exception-storm | 98.3% | 1.7% | 100.0% |

| scored-region metric | k-means | iforest | EWMA |
|---|---|---|---|
| false-alarm rate on normal | 0.0% | 0.0% | 0.0% |
| precision | 1.00 | 1.00 | 1.00 |
| recall | 1.00 | 0.01 | 1.00 |
| **F1** | **1.00** | **0.03** | **1.00** |
(false alarms measured on the 89 held-out normal windows; precision/recall/F1 over all scored windows)

## Plots

Feature timeline with scenario bands (band = normal train mean ±2σ):

![features](plots/benchmark-features.png)

Detector scores over the whole timeline; red = flagged windows
(EWMA: circles = out of control, triangles = latched alarms):

![scores](plots/benchmark-scores.png)

Detection rate per scenario and false-alarm rate on normal:

![rates](plots/benchmark-detection-rates.png)

## Findings

- **Best per-window F1 on the scored region: EWMA out-of-control (score > 0) and k-means (dist > q99 train) — tie at 1.00. Behind: EWMA alarms 0.04, iforest 0.03.
- k-means flags 99.7% of all anomaly windows (299 of 300) with 0 false alarm(s) on 89 held-out normal windows. Its only miss(es): exception-storm (98.3% coverage) — windows where the injected signal is weakest (e.g. few exception responses) sit inside the 1%-quantile train budget.
- **Isolation Forest's scores rank the attacks, but its train-quantile threshold breaks on this traffic.** Normal train windows have a heavy score tail (rare-but-legitimate events: clustered operator writes, high `poll_gap_cv` from FC3-pooled gaps) reaching 0.82, while attack windows score 0.34–0.82 (normal median 0.37 — the ranking is clean). The q99-of-train threshold (0.785) therefore lands inside the attack range: only stray windows alert. This is the documented train-quantile failure mode on heavy-tailed normal features — with small train splits the quantile is effectively max-of-train (see detect-iforest.md's known limitations).
- **Attacks on train-constant features separate the methods. exception-storm** changes only `n_except`, which is constant in normal train: the forest never splits on it, so exception windows keep normal scores (mean 0.44) and go undetected — while k-means keeps the feature in its z-scored distance (98% coverage) and EWMA charts it as a hard invariant (any deviation breaches: 100% out of control). **rogue-master's** `n_masters` invariant behaves the same, though its extra request volume still moves iforest's other features.
- EWMA's alarm panel latches **one alarm per excursion** (6 alarms while 300 windows are out of control) — the dead-time design working, not a miss; the out-of-control column is the per-window comparison. The scenarios where the alarm *rate* reads 0% (write-flood, exception-storm) are a label-granularity effect: their single alarm fires in the boundary window where the episode starts, which the majority-of-events rule assigns to the preceding scenario. Control charts also carry state — after each episode the smoothed chart takes ~2·span windows to decay, so some next-scenario windows are recovery bleed (every scenario is still covered by its own chart).
- False alarms on held-out normal windows: k-means 0.0%, iforest 0.0%, EWMA alarms 0.0%, EWMA out-of-ctrl 0.0% (89 held-out windows, so rates resolve only to ~1.1%; the q99 construction budgets ~1% on train — k-means/iforest spend less out-of-sample, EWMA's 3σ limits are effectively tighter).
- Detecting operating points raise their first alert immediately (in the first window of each episode) — differences between methods show up in coverage and false alarms, not in lead time (iforest's rare alerts are threshold stragglers mid-episode, not lead time).
