# Mini OT network lab

A containerlab network that behaves like a small real installation — **16 OT
devices**: 10 PLCs with individual process dynamics, 4 pollers (two line
HMIs, a site SCADA, a historian) and 2 operator consoles, all on the pinned
`172.27.100.0/24` mgmt network:

```
   operator (you)                       HMI/SCADA/historian (4 pollers)
   `just sp 300 plc-07` ──┐        fixed-period FC4 scans, FC3 checks,
                          ▼        different intervals + target lists
   ┌───────────────────────────────────────────────────────────────┐
   │ plc-01 … plc-10 :502  — Modbus TCP PLCs (unit id 1), each     │
   │ with its own register map + heated-loop process simulation    │
   └───────────────────────────────────────────────────────────────┘
```

The traffic this fleet generates — multi-master, multi-PLC, read-mostly,
fixed-period — is the "normal" baseline for anomaly detection.

## The fleet

Node names come from `gen_topology.py` (the single source of truth; it also
emits `clab-ot-anom.clab.yml`, the file containerlab and the VS Code
Containerlab extension deploy — don't hand-edit the YAML, run `just topology`
after changing the generator).

| Nodes | What they run |
|---|---|
| `plc-01`…`plc-10` | `modbus/server.py`: pymodbus Modbus/TCP slave (unit id 1) + a heated-loop process simulation with hysteresis thermostat. Each PLC gets its own profile (flags set by the generator's `exec` lines, which also auto-start the sims at deploy). |
| `hmi-1`, `hmi-2` | line HMIs (`modbus/master.py`): fixed-period scan loops, 2 s / 3 s, one fleet half each. |
| `scada-1` | site SCADA (`modbus/master.py`): slower 5 s scan over **all** PLCs, checks setpoints more often. |
| `historian-1` | logging poller (`modbus/master.py`): slowest sweep (30 s), FC4 only — never reads setpoints. |
| `op-1`, `op-2` | operator consoles (`modbus/op.py`): rare single FC6 setpoint writes, on demand via `just sp`. |

Pollers run on demand (`just run` / `just capture` start them, they exit
after the duration); the PLC sims run from deploy until `just down`.

### PLC process profiles

All PLCs expose the same register map (below); the profiles differ in the
*process dynamics* — ambient/setpoint, heater strength, heat loss,
thermostat band, noise, sim tick and register count — so a capture isn't 10
copies of the same conversation (see `PLCS` in `gen_topology.py`). Examples:
`plc-04` runs a fast 2 Hz loop, `plc-07` is a big slow heater (2 s tick),
`plc-10` is a struggling freezer whose PV barely reaches its setpoint.

### Register map (unit id 1, every PLC)

| Register | Meaning                                   | Access    |
|---|---|---|
| `ir[0]`  | process value PV, tenths of °C            | read-only |
| `ir[1]`  | heater output state, 0/1                  | read-only |
| `hr[0]`  | setpoint SP, tenths of °C (default per profile) | read/write |

### Node image

`just up` builds `ot-anom-node:latest` from `node.Dockerfile` when missing
(digest-pinned debian:bookworm-slim + python3-pymodbus + tcpdump — no
per-node apt-get at deploy). Build it manually with `just image`.

## Recipes (`just`, run from this directory)

| Recipe | What it does |
|---|---|
| `just image` | build the node image `ot-anom-node:latest` (auto-done by `up` when missing) |
| `just up` | deploy all 16 containers and auto-start the PLC sims (topology `exec` lines) |
| `just hello` | smoke test **every PLC**: operator FC6 setpoint write + FC4/FC3 read-back via `op-1` |
| `just run [secs=30]` | start all 4 pollers for `secs`, then show excerpts across the fleet |
| `just sp [tenths=250] [plc=plc-01] [op=op-1]` | operator writes the setpoint, e.g. `just sp 300 plc-07 op-2` |
| `just capture [secs=30]` | tcpdump port 502 on **all** PLCs + run the pollers → per-PLC pcaps in `data/capture-<ts>/` and a merged fleet view `data/capture-<ts>.pcap` |
| `just servers` | (re)start the PLC sim processes (normally auto-started by `up`) |
| `just down` | tear down |
| `just check` | run all offline selftests (generator, simulator, featurizer, detector) |
| `just topology` | regenerate `clab-ot-anom.clab.yml` from `gen_topology.py` |
| `just simulate [hours=1] [scenario=normal]` | **offline**: simulate traffic → `data/sim-<scenario>.jsonl` (no lab needed) |
| `just featurize <events…> [out]` | **offline**: events.jsonl → `windows.csv` |
| `just featurize-pcap <pcap…> [out]` | pcap(s) → `windows.csv` (tshark runs on the host; glob ok) |
| `just sim-all [hours=0.5]` | **offline**: all 6 scenarios + per-scenario `windows.csv` + feature comparison table |
| `just benchmark [hours-normal=3] [hours-scenario=1] [seed=42]` | **offline**: score one labeled timeline with all three detectors → per-minute alert map + diagnostic plots |

## Traffic profile = "normal" baseline

The point of this lab is traffic with learnable structure for anomaly
detection. Compared to the original 1-PLC lab, the fleet adds structure on
three axes: **multiple masters** (4 pollers with different intervals and
target lists), **multiple PLCs** (10 different process dynamics), and **scan
bursts** (each poller walks its target list one FC4 per cycle, plus the FC3
setpoint check every Nth cycle — so a master's requests arrive in short
bursts once per scan period). Rare operator FC6 writes round it off.

Measured on a real 75 s fleet capture (`just capture 75`, full 60 s windows),
next to the offline simulator's fleet-shaped `normal` (`just sim-all 2`):

| feature | old 1-PLC lab | fleet, merged pcap | fleet, per-PLC pcap | sim normal (fleet-shaped) |
|---|---|---|---|---|
| `n_req` / window | ≈ 32 | ≈ 365 | ≈ 50–82 | ≈ 436 |
| `n_masters` | 1 | 4 | 3–4 | ≈ 4.1 |
| `n_write_fc` | ≈ 0 | ≈ 0 | ≈ 0 | ≈ 0.1 |
| `poll_gap_mean_s` | ≈ 1.8 | ≈ 0.4–0.5 | ≈ 1.2–1.6 | ≈ 0.46 |
| `poll_gap_cv` | ≈ 0.33 | ≈ 2.7–3.9 | ≈ 1.4–2.3 | ≈ 3.8 |

Why the gap stats differ: the pinned `poll_gap_*` definition pools
consecutive FC3/FC4 read requests **per master** — with multi-target
masters, that pool includes the near-zero gaps *between* targets inside one
scan burst, not just the between-cycles heartbeat. (The same effect already
existed in the 1-PLC lab from the FC3-after-FC4 pooling; the scan bursts
amplify it.) The heartbeat is still exactly fixed-period — it's just pooled
differently. The offline simulator reproduces this shape, so sim normal now
lands in the same ballpark as fleet captures (rightmost column) — good
enough to smoke-test detectors offline; for published numbers, train and
validate on real captures.

`data/` is gitignored — captures and generated datasets never get committed.

## Offline data pipeline: simulator, scenarios, featurizer

`simulate.py` and `featurize.py` run on the host (no lab, no docker).
They produce/consume the **pinned data contract** the anomaly detectors in
the sibling worktrees are built against:

**`events.jsonl`** — one Modbus request/response pair per line (ts = request
time, src = master; `values` from the response, `null` if absent/exception):

```json
{"ts": 1765000000.5, "src": "172.27.100.11", "dst": "172.27.100.101", "unit_id": 1,
 "fc": 4, "addr": 0, "count": 2, "values": [213, 1], "exception": false}
```

**`windows.csv`** — one row per 60 s window (only windows with ≥1 event),
header exactly:

```
window_id,t_start,t_end,n_req,n_resp,n_except,n_read_fc,n_write_fc,n_other_fc,n_masters,poll_gap_mean_s,poll_gap_cv,n_unique_write_addr
```

fc classes: read = 1,2,3,4 · write = 5,6,15,16 · other = rest. `n_masters` =
unique request src IPs. `poll_gap_*` = gaps between consecutive FC3/FC4 read
requests of the same master, pooled across masters (cv = std/mean, population
std); **empty cell** when a window has no such gap. `n_unique_write_addr` =
distinct addresses written.

### `simulate.py` — offline traffic simulator

Mimics the **deployed fleet's** traffic shape (poller table from
`gen_topology.py`, which it imports): the 4 pollers run fixed-period scan
loops over their target lists — one FC4 `ir[0..1]` read per PLC per cycle
plus an FC3 `hr[0]` check on every target of the Nth cycle (hmi-1 2 s,
hmi-2 3 s, scada-1 5 s, historian-1 30 s FC4-only), requests inside a burst
fire at sub-10 ms gaps and the poller sleeps out the rest of its cycle, like
`modbus/master.py`. Rare operator FC6 setpoint writes (~1 per 10 min, from
an op console IP, with an op.py-style FC4/FC3 read-back) round it off.
Poller/PLC IPs are synthetic but distinct per node (features only care about
distinctness); register values come from per-PLC heated-loop process sims
using the fleet's profiles (same formula as `modbus/server.py`).
Deterministic per `--seed`; `--hours 1` runs in milliseconds. Normal
magnitudes land in the fleet-capture ballpark (≈436 requests/window, 4
masters, burst-pooled `poll_gap_mean_s` ≈ 0.46 with cv ≈ 3.8 — see the
table above), so `just sim-all` closes the old simulator-vs-fleet gap.

`--scenario` emits labeled traffic targeting one window feature each
(featurize + compare: `just sim-all`):

| Scenario | Traffic | Target feature |
|---|---|---|
| `normal` | fleet scan-loop baseline (above) | — |
| `poll-storm` | one poller's period ÷ 10 (hmi-1: 2 s → 0.2 s) | `n_req` ↑ |
| `write-flood` | operator FC6 write every ~2 s | `n_write_fc` ↑ |
| `off-schedule` | one poller's request gaps uniform 0.2–6 s (historian-1) | `poll_gap_cv` ↓ (pooling artifact, see note below) |
| `rogue-master` | extra 5th src IP looping on one PLC at 1 s | `n_masters` ↑ |
| `exception-storm` | ~1/3 of requests excepted | `n_except` ↑ |

Scenario notes:

- **off-schedule** makes the historian's request gaps uniform 0.2–6 s — wild
  compared to its 30 s sweep, yet the *pooled* `poll_gap_cv` drops (≈ ×0.6):
  normal's pooled cv is dominated by the historian's two ~30 s sweep gaps per
  window, and once the historian polls often-but-irregularly those extremes
  leave the pool. The per-master view shows the true irregularity (its own
  gap cv ≈ 0.47), and the detector flags every window on the joint distance.
- **rogue-master** deliberately polls a single PLC, so `n_req` barely moves
  and the new 5th source IP is the dominant signal.
- **write-flood** writes come from the op console IP, so `n_masters` lifts to
  5 alongside the `n_write_fc` spike.

### `featurize.py` — events/pcap → windows.csv

`--events x.jsonl` (one or more) reads the contract directly. `--pcap y.pcap`
(one or more, glob ok) is parsed on the host via
`tshark -r … -Y mbtcp -T json`: requests are the frames with tcp dst port
502 (Modbus servers listen there), request/response paired by (tcp stream,
MBAP transaction id), response register values become `values`. `--window`
overrides the 60 s default. Fleet captures work as-is: per-PLC pcaps
(`data/capture-<ts>/<plc>.pcap`) or the merged fleet view
(`data/capture-<ts>.pcap` — a `data/capture-*.pcap` glob matches only merged
files, never double-counting the per-PLC ones).

Both scripts self-test: `python3 lab/simulate.py --selftest`,
`python3 lab/featurize.py --selftest` (featurize's exercises tshark on a
hand-crafted capture — run inside the dev shell); `just check` runs all of
them plus the generator's, the detectors' and the benchmark's.

### `benchmark.py` — three-way detector comparison

`just benchmark` runs the comparison the per-detector reports cannot give:
it simulates all six scenarios **back-to-back on one clock** (same `--seed`,
deterministic), featurizes the whole timeline once, derives a ground-truth
label per window (the majority scenario of its events), and scores the
result with all three detectors under the identical chronological split —
train on the first half of the normal block, score a held-out normal tail
(for false-alarm measurement) plus every anomaly window. Each detector keeps
its documented threshold convention; a normalized q99-of-train-score point
makes thresholds directly comparable.

The main output is **`reports/benchmark-overview.png`**, a human-readable
alert map: one tile per 60-second window, one row per detector, with red
flagged windows and plain-English descriptions of what made each scenario
strange. Held-out normal false alarms are summarized above the incidents.
`reports/plots/benchmark-{features,scores,detection-rates}.png` provide
supporting diagnostics; `lab/data/bench/benchmark.json` contains the detailed
machine-readable rates, latency, precision and F1 (gitignored). All outputs
are deterministic for the same seed and parameters; `benchmark.py --selftest`
exercises a mini end-to-end run in a temp dir.

Fleet-timeline results (seed 42: 3 h normal + 5 × 1 h scenarios → 479
windows, 90 train / 389 scored): k-means and EWMA's out-of-control view flag
100% of every episode, with 3.4% (k-means, 3/89) and 0% false alarms on the
held-out normal tail. Isolation Forest's q99-of-train threshold saturates
near the training maximum on this bursty fleet normal — 10/300 anomaly
windows flagged — so there it works as a ranking signal, not a threshold
alarm.
