# ot_anom_dect

Simulate Modbus TCP traffic in a small containerlab network, capture it,
and detect anomalies with one-class k-means over 60 s traffic windows.
Current results: [`reports/results-kmeans.md`](reports/results-kmeans.md).

## Start in 3 commands

```sh
direnv allow           # activate the nix dev shell (once, at this root)
cd lab && just up      # 16 containers: 10 PLCs + 4 pollers + 2 op consoles (first run builds the node image)
just run               # all 4 pollers scan the PLC fleet: watch process values move
just down              # tear down
```

`just hello` is a fleet smoke test (write + read-back on every PLC),
`just sp 300 plc-07` simulates an operator setpoint change, and `just capture`
produces pcaps of the poll traffic in `lab/data/` (per-PLC + merged fleet view).
The **offline data pipeline needs no lab at all**: `cd lab && just simulate`,
`just featurize …`, `just sim-all` generate lab-like traffic (normal + 5 anomaly
scenarios) and window features. Details: `lab/README.md`.

## What each file is

| Path | What it is |
|---|---|
| `lab/justfile` | lab commands: `up`, `hello`, `run`, `sp`, `capture`, `down`, `image`, `topology`, `check` — fleet loops are generated from the topology, no node names hardcoded |
| `lab/clab-ot-anom.clab.yml` | the topology (GENERATED — edit `gen_topology.py`, run `just topology`): 10 PLCs with individual process profiles, 4 pollers (HMI/HMI/SCADA/historian), 2 operator consoles; also read by the VS Code Containerlab extension |
| `lab/gen_topology.py` | the fleet definition + generator: emits the clab YAML and the node facts the justfile loops over (single source of truth) |
| `lab/node.Dockerfile` | node image: debian:bookworm-slim + python3-pymodbus + tcpdump → `ot-anom-node:latest` (built by `just up` when missing) |
| `lab/modbus/` | the pymodbus scripts bind-mounted into the nodes: `server.py` (PLC + process sim + request log, fully parameterized per PLC), `master.py` (multi-target HMI/SCADA scan-loop poller), `op.py` (operator setpoint write) |
| `lab/simulate.py` | **offline** fleet-shaped traffic simulator → `events.jsonl` (pinned contract): the 4 pollers scan their target lists in fixed-period bursts, normal + 5 anomaly scenarios, deterministic per `--seed` |
| `lab/featurize.py` | **offline** featurizer → `windows.csv` (pinned schema) from `events.jsonl` and/or pcaps (host-side tshark) |
| `lab/detect_kmeans.py` | **offline** one-class k-means detector → `alerts CSV` (`window_id,score,alert`); train on a normal reference (`--train-file`) or on the head of the input; `--selftest` included |
| `lab/benchmark.py` | **offline** three-way detector benchmark (k-means vs Isolation Forest vs EWMA): one labeled timeline, identical split for all detectors → alert-map dashboard + plots |
| `reports/` | results report with plots (`results-kmeans.md`), benchmark alert map (`benchmark-overview.png`), detector method docs (`detect-*.md`), plot scripts |
| `docs/primer-modbus-kmeans.md` | **read this**: Modbus TCP + k-means onboarding for this project |
| `flake.nix` + `flake.lock` + `.envrc` | reproducible dev shell (nix + direnv) |

The offline simulator (`lab/simulate.py`) models the deployed fleet's traffic
shape — the 4 pollers from `gen_topology.py` walk their target lists in
fixed-period scan bursts (2/3/5/30 s), rare operator FC6 writes round it off —
so simulator `normal` now matches the real fleet's magnitudes (multi-master,
~436 requests/window, burst-pooled poll gaps); see `lab/README.md` for the
measured numbers.

## Results

The detector flags **100% of windows** in all five injected scenarios
(poll storm, write flood, off-schedule polling, rogue master, exception
storm) at a **1.7% alert rate on normal** traffic; the simulator's normal
magnitudes now land in the fleet-capture ballpark (multi-master scan
bursts, not the old 1-PLC heartbeat). Tables, plots and one-command
reproduction: [`reports/results-kmeans.md`](reports/results-kmeans.md).

**Three-way benchmark** (`cd lab && just benchmark`): k-means, Isolation
Forest and EWMA score the identical labeled timeline — 8 h of fleet-shaped
traffic (3 h normal + all five scenarios back-to-back) featurized into 479
60-second windows; every detector trains on the first 90 normal windows and
scores the same 389 (89 held-out normal + 300 anomaly) under its own
documented threshold convention. The alert map below uses **one square per
60-second window**: red is flagged traffic, pale is not flagged. Side-by-side
rows make caught and missed episodes easy to compare. On the fleet timeline
k-means (k=3, q99-of-train distances) and EWMA (out-of-control view) flag
**100% of every episode at zero-window latency**; k-means raises 3 false
alarms on the 89 held-out normal windows (3.4%), EWMA none. Isolation Forest
still ranks four of the five episodes above the training traffic, but its
q99-of-train threshold saturates near the training maximum: only 10 of 300
anomaly windows are flagged (9 of them poll-storm), and exception-storm no
longer separates on the score itself. Larger diagnostic plots are in
[`reports/plots/`](reports/plots/).

![Per-minute alert map: which detector flagged which unusual traffic](reports/benchmark-overview.png)

Goal: a solid, well-evaluated k-means (and beyond) detector for Modbus TCP
traffic.
