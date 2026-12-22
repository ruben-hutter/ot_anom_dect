# OT Anomaly Detection Benchmark Report

Comparison of **k-means**, **Isolation Forest**, and **EWMA** on one continuous 24.2-hour simulated Modbus/TCP fleet timeline (10 PLCs, 4 pollers, 2 operator consoles; seed `42`, 60 s windows).

## Key Takeaways

- **k-means** delivers the best overall point-detection balance (**F1 0.66**, **ROC-AUC 0.864**, clean FPR **1.2%**), catching every sudden incident at zero-minute latency without post-incident ringing — but misses almost all of the gradual `timing-drift` ramp (**3.3%**).
- **Isolation Forest** ranks anomalies just as accurately (**ROC-AUC 0.893**), but its hard `q99` threshold saturates near the score of rare normal double-write windows, reducing thresholded recall (**F1 0.24**), especially on single-feature shifts (`write-flood`, `off-schedule`) and features that never vary in training (`n_other_fc` in `exception-storm`).
- **EWMA** is the only detector that reliably catches the slow **`timing-drift`** ramp (**76.7%** out-of-control vs 3.3% for k-means and 1.7% for Isolation Forest) and smooths across quiet minutes inside `write-flood` (**100.0%**). Its trade-off is a post-incident recovery cooldown (**33.1%** out-of-control during recovery windows), which its latched-alarm view handles (**6/6** episodes alarmed at **4.2%** clean FPR).

![Episode-by-episode detection overview](benchmark-overview.png)

## Overall Comparison

Every detector trains on the identical **720 normal windows** (12 h) and scores the remaining **735 windows** (240 clean held-out normal, 135 anomaly across 6 episodes, and 360 normal recovery windows between episodes).

| Detector | ROC-AUC | PR-AUC | F1 | Clean Normal FPR | Recovery Normal FPR | Episodes Caught |
|---|---:|---:|---:|---:|---:|---:|
| k-means (`dist > q99`) | 0.864 | 0.778 | 0.657 | 1.2% (3/240) | 0.3% (1/360) | 6/6 |
| Isolation Forest (`score > q99`) | 0.893 | 0.680 | 0.239 | 1.2% (3/240) | 0.6% (2/360) | 4/6 |
| EWMA (`score > 0`, out-of-ctrl) | 0.865 | 0.599 | 0.612 | 6.7% (16/240) | 33.1% (119/360) | 6/6 |
| EWMA (`alert == 1`, latched) | 0.865 | 0.599 | 0.155 | 4.2% (10/240) | 2.8% (10/360) | 6/6 |

## Per-Scenario Results

Each cell reports `window recall (first-alert latency) · per-episode ROC-AUC` (EWMA recall/latency shown for out-of-control `score > 0`).

| Scenario | Duration | k-means | Isolation Forest | EWMA (out-of-ctrl) |
|---|---:|---|---|---|
| `poll-storm` | 15 min | 100.0% (0 min) · AUC 1.000 | 100.0% (0 min) · AUC 0.988 | 93.3% (1 min) · AUC 0.963 |
| `write-flood` | 15 min | 46.7% (0 min) · AUC 0.947 | 6.7% (14 min) · AUC 0.978 | 100.0% (0 min) · AUC 1.000 |
| `off-schedule` | 20 min | 100.0% (0 min) · AUC 1.000 | 0.0% (—) · AUC 0.980 | 100.0% (0 min) · AUC 1.000 |
| `rogue-master` | 20 min | 100.0% (0 min) · AUC 0.996 | 10.0% (3 min) · AUC 0.983 | 95.0% (1 min) · AUC 0.973 |
| `exception-storm` | 5 min | 80.0% (0 min) · AUC 0.887 | 0.0% (—) · AUC 0.939 | 100.0% (0 min) · AUC 0.988 |
| `timing-drift` | 60 min | 3.3% (55 min) · AUC 0.720 | 1.7% (18 min) · AUC 0.784 | 76.7% (14 min) · AUC 0.873 |

## Score Timeline Diagnostic

Showing the scored region only (minutes 0–239 are clean held-out normal; shaded bands mark the six incidents). This makes three behaviors directly visible: k-means' sharp baseline separation, Isolation Forest's score ceiling near its `q99` cutoff, and EWMA's early drift sensitivity alongside its ~20-minute recovery tail after sustained excursions.

![Detector scores across the benchmark timeline](benchmark-scores.png)

## Detectors & Trade-Offs

| Approach | Script | Features & Scoring | Strong At | Weak At |
|---|---|---|---|---|
| **One-class k-means** | `lab/detect_kmeans.py` | All 10 numeric window features, train z-scored, k=1..3 via silhouette, Euclidean distance > `q99(train)` | Sudden multi- or single-feature rate/mix/timing shifts; zero recovery lag | Gradual drift; non-spherical / multi-regime normal distributions |
| **Isolation Forest** | `lab/detect_iforest.py` | All 10 features, 200 trees (`max_samples = full train`), `-score_samples > q99(train)` | Threshold-free anomaly ranking; non-linear feature combinations without cluster assumptions | Bounding-box saturation near `q99`; constant-in-train features; gradual drift |
| **EWMA Control Chart** | `lab/detect_ewma.py` | 4 heartbeat variables (`poll_gap_cv`, `n_write_fc`, `n_masters`, `n_except`), `span=20`, ±3σ limits, ±10σ winsorization | Slow drift (`timing-drift`); sustained low-rate shifts (`write-flood`); operator explainability | Post-incident recovery cooldown; short point bursts; uncharted features |

## Benchmark Setup & Scenarios

- **Normal fleet baseline**: 4 pollers (`hmi-1` 2 s, `hmi-2` 3 s, `scada-1` 5 s, `historian-1` 30 s) scanning 10 PLCs continuously (~439 req/min), rare operator FC6 setpoint writes (~1 per 10 min), mild scheduling jitter (±80 ms + 1% brief hiccups), and rare transient PLC exceptions (~0.2/min).
- **`poll-storm`** (15 min): `hmi-1` polls 1.6× faster (+21% fleet request rate).
- **`write-flood`** (15 min): unauthorized FC6 writes (~3/min) across holding registers 0–2.
- **`off-schedule`** (20 min): `historian-1` abandons its 30 s burst sweep for irregular 1–5 s polling at the same request budget.
- **`rogue-master`** (20 min): stealthy 5th client polls `plc-01` every 10 s (~6 req/min, persistent `n_masters = 5` without writes).
- **`exception-storm`** (5 min): brief address/FC recon burst (~4 probes/min, invalid addresses + FC8/FC43).
- **`timing-drift`** (60 min): gradual zero-mean HMI pacing jitter ramp (0 → ±1.2 s) plus mild exception creep (mean request rate unchanged).

Reproduce everything from the `lab/` directory:

```sh
cd lab && just benchmark 12 4 60 42
```
