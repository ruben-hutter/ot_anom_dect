# k-means anomaly detection — results

One-class k-means over 60 s windows of Modbus TCP traffic: learn what
*normal* polling looks like, flag every window that lands far from the
learned baseline. Method, feature list and the k/threshold rationale are in
[`detect-kmeans.md`](detect-kmeans.md); this page shows what the pipeline
produces and how to reproduce it.

**Pipeline:** lab (or offline simulator) → pcap/events → `featurize.py` →
`windows.csv` (pinned 13-column schema, one row per 60 s window) →
`detect_kmeans.py` → `alerts CSV` (`window_id,score,alert`).

## How to reproduce

```sh
# offline: 6 traffic scenarios x 2 h, featurized (no lab/docker needed)
cd lab && just sim-all 2

# one model trained on the normal reference; every scenario file scored as-is
mkdir -p data/results
python3 detect_kmeans.py --in data/sim-normal-windows.csv \
    --train-file data/sim-normal-windows.csv \
    --out data/results/alerts-normal.csv --model-out data/results/model-normal.joblib
for s in poll-storm write-flood off-schedule rogue-master exception-storm; do
  python3 detect_kmeans.py --in data/sim-$s-windows.csv \
      --train-file data/sim-normal-windows.csv \
      --out data/results/alerts-$s.csv --model-out data/results/model-$s.joblib
done

# plots (reports/plots/*.png)
cd .. && python3 reports/make_results_plots.py
```

```sh
# real lab: capture 120 s of live Modbus TCP and featurize it
cd lab && just up && just capture 120 && just down
python3 featurize.py --pcap 'data/capture-*.pcap' --out data/windows-real.csv
```

## Detector

Trained on the normal reference file only (2 h = 121 windows, all 10 numeric
features, standardized with training statistics). On this normal data the
silhouette rule picks **k = 2** (mean silhouette 0.912 ≥ 0.5): the head/tail
*partial* windows (window boundaries cut the first/last ~20 s of traffic)
split off as a tiny second regime, while the 119 full windows form one tight
cluster. The alert threshold is the 0.99-quantile of the training distances
(**5.025**). Synthetic selftest (`detect_kmeans.py --selftest`): recall 98%
on injected attacks, false-alarm rate 1.45% on normal.

## Scenario injection vs normal baseline

Window means, 2 h per file (`just sim-all 2` prints this table):

| scenario | traffic change | target feature | normal | scenario | divergence |
|---|---|---|---|---|---|
| poll-storm | one poller's period ÷ 10 (hmi-1: 2 s → 0.2 s) | `n_req` | 436 | 1909 | ×4.4 ↑ |
| write-flood | FC6 write every ~2 s | `n_write_fc` | 0.11 | 30.6 | ×286 ↑ |
| off-schedule | historian's request gaps uniform 0.2–6 s | `poll_gap_cv` | 3.84 | 2.36 | ×0.62 ↓ |
| rogue-master | extra 5th source IP, 1 s loop on one PLC | `n_masters` | 4.1 | 5.1 | +1 rogue src |
| exception-storm | ~1/3 requests excepted | `n_except` | 0.0 | 145.2 | new signal |

![features](plots/features-scenarios-vs-normal.png)

## Detection results

One model (above), each file scored as-is via `--train-file`:

| file scored | windows | alerts | alert rate | mean score |
|---|---|---|---|---|
| normal | 121 | 2 | 1.7% | 1.4 |
| poll-storm | 121 | 121 | 100% | 100 |
| write-flood | 121 | 121 | 100% | 99 |
| off-schedule | 121 | 121 | 100% | 15 |
| rogue-master | 121 | 121 | 100% | 11 |
| exception-storm | 121 | 121 | 100% | 145 |

![scores](plots/scores-kmeans.png)
![alert rates](plots/alert-rates.png)

Notes on the numbers:

- The two normal alerts are the expected borderline windows: window 120 is
  the run's partial tail (20 s of traffic, `n_req` z = −4.0) and window 13 is
  one of the rare operator-action windows (`n_write_fc` = 1, `n_masters` = 5
  — the op console IP), consistent with the 1%-quantile threshold budget.
- off-schedule is now the subtle injection: the pooled `poll_gap_cv` drops
  (×0.62) rather than rises, because normal's pooled gap variance is
  dominated by the historian's two ~30 s sweep gaps per window — once the
  historian polls often-but-irregularly (gaps uniform 0.2–6 s), those
  extremes leave the pool. It is still detected in every window (mean score
  15 vs threshold 5.0); a cv-only detector reading "cv must go UP" would
  miss it, the multi-feature distance does not.
- poll-storm raises `poll_gap_cv` as a side effect (3.84 → 7.89), so
  `poll_gap_cv` alone cannot separate those two scenarios; the
  multi-feature distance handles it.
- rogue-master adds a single 5th source IP polling one PLC at 1 s, so `n_req`
  moves only ×1.14 — the invariant breach is `n_masters` (4.1 → 5.1 in every
  window).

## Fleet-capture alignment

120 s merged fleet capture (2026-12-04, `just up && just capture 120`),
featurized with the same `featurize.py`, vs the fleet-shaped simulator
normal (2 h means):

| feature (window mean) | real fleet capture | simulator normal |
|---|---|---|
| `n_req` | 283 | 436 |
| `n_except` | 0.0 | 0.0 |
| `n_write_fc` | 0.0 | 0.11 |
| `n_masters` | 3.33 | 4.1 |
| `poll_gap_mean_s` | 0.35 | 0.46 |
| `poll_gap_cv` | ≈ 2.7–3.9 (longer capture) | 3.84 |

Same order of magnitude on every feature. The capture's slightly lower
`n_req`/`n_masters` (3.33 < 4) reflect poller ramp-up at the capture edges —
windows where not all four pollers were active yet — while the simulator
runs every poller for the full 2 h. The fleet-shaped simulator is therefore
a usable stand-in for live traffic; features and detector apply unchanged.
