# Mini OT network lab

A containerlab network that behaves like a small real installation — **16 OT
devices**: 10 PLCs with individual process dynamics, 4 pollers (two line
HMIs, a site SCADA, a historian) and 2 operator consoles, wired through an
**OT data-plane switch with a SPAN port** and watched by a **passive Zeek
sensor**. Every node is dual-homed: `eth0` on the pinned `172.27.100.0/24`
mgmt network (docker exec / `just`), `eth1` on the OT data plane
`172.31.100.0/24` where the Modbus traffic lives. PLCs serve Modbus on their
OT address only and no node forwards between its two interfaces, so `eth0`
carries management traffic alone and the SPAN sees every Modbus byte:

```
   operator (you)                        HMI/SCADA/historian (4 pollers)
   `just sp 300 plc-07` ──┐         fixed-period FC4 scans, FC3 checks,
                          ▼         different intervals + target lists
   ┌──────────────────────────────────────────────────────────────────┐
   │ plc-01 … plc-10 :502 — Modbus TCP PLCs (unit id 1), each with    │
   │ its own register map + heated-loop process simulation             │
   └──────────────────────────────┬───────────────────────────────────┘
                          eth1    │  eth1                 eth1
   ┌──────────────────────────────┴───────────────────────────────────┐
   │ ot-switch — linux bridge br0 (OT data plane 172.31.100.0/24);    │
   │ clsact ingress mirrors on every OT port = SPAN ──► eth18         │
   └──────────────────────────────────────────────┬───────────────────┘
                                                  │ eth18 (mirror only)
                                   ┌──────────────┴───────────────────┐
                                   │ sensor — Zeek + icsnpp-modbus,   │
                                   │ NO IP on the OT plane; JSON logs │
                                   │ → data/sensor-logs/ (host bind)  │
                                   └──────────────────────────────────┘
                                                  │
                                   sensor/detector.py (Tier-1: k-means + EWMA)
                                   → data/tier2-inbox/incident-*/ (Tier-2)
```

The traffic this fleet generates — multi-master, multi-PLC, read-mostly,
fixed-period — is the "normal" baseline for anomaly detection.

## The fleet

Node names come from `gen_topology.py` (the single source of truth; it also
emits `clab-ot-anom.clab.yml`, the file containerlab and the VS Code
Containerlab extension deploy — don't hand-edit the YAML, run `just topology`
after changing the generator). The extension resolves `containerlab` from its
own PATH and checks the binary's setuid bit itself (the dev shell's
`containerlab` shim doesn't pass), so point the VS Code user setting
`containerlab.binaryPath` at the host's setuid-root binary
(`/usr/bin/containerlab` here) rather than relying on the dev shell's PATH.

| Nodes | What they run |
|---|---|
| `plc-01`…`plc-10` | `modbus/server.py`: pymodbus Modbus/TCP slave (unit id 1, bound to the node's OT address — never reachable on mgmt) + a heated-loop process simulation with hysteresis thermostat. Each PLC gets its own profile (flags set by the generator's `exec` lines, which also auto-start the sims at deploy). |
| `hmi-1`, `hmi-2` | line HMIs (`modbus/master.py`): fixed-period scan loops, 2 s / 3 s, one fleet half each. |
| `scada-1` | site SCADA (`modbus/master.py`): slower 5 s scan over **all** PLCs, checks setpoints more often. |
| `historian-1` | logging poller (`modbus/master.py`): slowest sweep (30 s), FC4 only — never reads setpoints. |
| `op-1`, `op-2` | operator consoles (`modbus/op.py`): rare single FC6 setpoint writes, on demand via `just sp`. |
| `ot-switch` | OT data-plane switch (node image): `br0` linux bridge over every node's `eth1`; a `clsact` ingress `mirred` filter on each OT port mirrors all traffic to the sensor port (`switch_setup_cmd()` in the generator — a mirror on br0's *egress* would see nothing, forwarded frames bypass it). |
| `sensor` | passive tap (`ot-anom-sensor:latest`): Zeek 7.2 + vendored `cisagov/icsnpp-modbus` sniffing the mirror port; no IP on the OT plane. JSON logs land in `data/sensor-logs/` on the host (`modbus_detailed.log` is what the detector tails). |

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
per-node apt-get at deploy). Rebuild after changing `node.Dockerfile`:
`docker build -t ot-anom-node:latest -f node.Dockerfile .` (or delete the
image — `just up` rebuilds it when missing). `just up` also builds
`ot-anom-sensor:latest` from `sensor.Dockerfile` when missing (upstream
`zeek/zeek` image + the vendored `icsnpp/` scripts installed under
`share/zeek/site`, a `local.zeek` policy with JSON logging, and
`zeek -i eth1` as the entry command). Rebuild after changing either:
`just sensor-build`.

## Recipes (`just`, run from this directory)

| Recipe | What it does |
|---|---|
| `just up` | deploy all 18 containers (16 OT devices + `ot-switch` + `sensor`; builds both images when missing) and auto-start the PLC sims + Zeek (topology `exec` lines / image CMD) |
| `just hello` | smoke test **every PLC**: operator FC6 setpoint write + FC4/FC3 read-back via `op-1` |
| `just run [secs=30]` | start all 4 pollers for `secs`, then show excerpts across the fleet |
| `just sp [tenths=250] [plc=plc-01] [op=op-1]` | operator writes the setpoint, e.g. `just sp 300 plc-07 op-2` |
| `just capture [secs=30]` | tcpdump port 502 on **all** PLCs (`eth1`, the OT plane) + run the pollers → per-PLC pcaps in `data/capture-<ts>/`, a merged fleet view `data/capture-<ts>.pcap`, and a copy of the sensor's `modbus_detailed.log` |
| `just down` | tear down |
| `just check` | run all offline selftests (generator, simulator, featurizer incl. `--zeek`, detectors, live sensor detector replay/escalation, benchmark) |
| `just topology` | regenerate `clab-ot-anom.clab.yml` from `gen_topology.py` |
| `just simulate [hours=1] [scenario=normal]` | **offline**: simulate traffic → `data/sim-<scenario>.jsonl` (no lab needed) |
| `just featurize <events…> [out]` | **offline**: events.jsonl → `windows.csv` |
| `just featurize-pcap <pcap…> [out]` | pcap(s) → `windows.csv` (tshark runs on the host; glob ok) |
| `just featurize-zeek <log…> [out]` | sensor Zeek `modbus_detailed.log` (JSON lines or TSV) → `windows.csv` |
| `just sensor-status` | sensor container, Zeek log files, SPAN filters on the switch, `modbus_detailed.log` size, inbox count |
| `just sensor-logs [n=20]` | follow the sensor's live Modbus dissection |
| `just sensor-build` | rebuild `ot-anom-sensor:latest` |
| `just train-baseline [log]` | fit both models on ≥ 20 complete minutes of **normal** sensor traffic (~22 min live capture; exclude potentially partial first/last minutes) → `data/baseline/` |
| `just detect [args…]` | run the live Tier-1 detector daemon (live warmup by default; `--baseline data/baseline`, `--warmup N`, `--replay --log FILE`) → incident bundles in `data/tier2-inbox/` |
| `just detect-replay <log> [inbox]` | push a whole sensor log through the detector at once (offline) |
| `just inject-flood [secs=120] [plc] [op]` | inject an anomaly: unauthorized FC6 setpoint writes every 2 s |
| `just inbox` | list the incident bundles (detector scores, bundle size) |
| `just sim-all [hours=0.5]` | **offline**: all 7 scenarios + per-scenario `windows.csv` + feature comparison table |
| `just benchmark [hours-train=12] [hours-normal-eval=4] [recovery-min=60] [seed=42]` | **offline**: continuous 24 h timeline scored by all three detectors → single report `reports/benchmark.md` + 2 figures |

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
They produce/consume the **pinned data contract** shared by all three
detectors (`detect_kmeans.py`, `detect_iforest.py`, `detect_ewma.py`) and by
the live sensor daemon (`sensor/detector.py`):

**`events.jsonl`** — one Modbus request/response pair per line (ts = request
time, src = master; `values` from the response, `null` if absent/exception):

```json
{"ts": 1765000000.5, "src": "172.31.100.11", "dst": "172.31.100.101", "unit_id": 1,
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

`--scenario` emits labeled traffic targeting realistic OT incident patterns
(featurize + compare: `just sim-all`), while `generate_timeline()` runs
multiple episodes continuously without poller phase resets across boundaries:

| Scenario | Traffic | Primary signal |
|---|---|---|
| `normal` | fleet scan-loop baseline + mild jitter (±80 ms, 1% hiccups) + rare transient exceptions (~0.2/min) + rare FC6 writes (~1/10 min) | — |
| `poll-storm` | `hmi-1` scan rate ×1.6 (2.0 s → 1.25 s, +21% fleet load) | `n_req` ↑, `poll_gap_mean_s` ↓ |
| `write-flood` | unauthorized FC6 setpoint writes (~3/min) across addresses 0–2 | `n_write_fc` ↑, `n_unique_write_addr` ↑ |
| `off-schedule` | `historian-1` drops its 30 s sweep for irregular 1–5 s polling (same request budget) | `poll_gap_cv` ↓ (30 s sweep leaves pool) |
| `rogue-master` | stealthy 5th client polling `plc-01` every 10 s (~6 req/min, no writes) | persistent `n_masters = 5` without writes |
| `exception-storm` | address/FC recon probes (~4.3/min: invalid register reads + FC8/FC43) | `n_except` ↑, `n_other_fc` ↑ |
| `timing-drift` | gradual zero-mean HMI jitter ramp (0 → ±1.2 s) + creeping exceptions (mean rate unchanged) | slow drift in `poll_gap_cv` & `n_except` |

### Passive sensor (Zeek + icsnpp-modbus) and the live Tier-1 detector

The sensor never touches the OT data plane: `ot-switch` copies every frame
its ports receive to the mirror port, and the sensor's `eth1` has no IP — it
can only listen. Zeek's built-in Modbus parser plus the vendored
`cisagov/icsnpp-modbus` scripts (see `icsnpp/PROVENANCE.md`) dissect it into
JSON logs (`modbus_detailed.log`: one record per matched request/response
pair with `func`, `address`, `quantity`, `request_values`, `response_values`,
`exception_code`). The log dir is bind-mounted to `data/sensor-logs/`.

`sensor/detector.py` is the **live Tier-1 daemon**: it tails that log (JSON
lines or Zeek TSV; survives rotation), keeps a rolling 5-minute buffer of
1-minute JSONL slices (`data/sensor-buffer/`), featurizes every completed
60 s window with the pinned `windows.csv` contract (`featurize.py`, same
numbers as `--events`/`--pcap`), and scores it with **k-means** (the
`detect_kmeans.py` one-class model, z-score + nearest-centroid distance >
q99 of training scores) and **EWMA** (`detect_ewma.py`'s control chart on
`poll_gap_cv`, `n_write_fc`, `n_masters`, `n_except`; span 20, 3σ,
winsorized, latched alarms). Both channels either load a **pre-trained
baseline** (`just train-baseline` → `data/baseline/{kmeans.joblib,ewma.json}`,
the exact artifacts `detect_kmeans.py --model-out` / `detect_ewma.py
--model-out` write). Both models are fitted on **all** complete normal minutes;
the accompanying `windows.csv` also initializes the pre-trained EWMA's chart
history. Alternatively, learn **live** from the first `--warmup` minutes
(default 15, minimum 10) of observed traffic; the window history persists in
`data/sensor-state/` so a restart resumes warm. On a fresh live start, existing
log records seed the 5-minute evidence buffer but are not scored as new alerts;
scoring begins with the first complete minute after startup (`--replay` still
processes an entire historical log).

On a detection (either channel, then a `--cooldown` of 10 min) it writes an
incident bundle for the (simulated) Tier-2 analyst into `data/tier2-inbox/`:

```
incident-<utc>/
├── alert.json                    window features, per-channel score/threshold/z, bundle stats
└── modbus_detailed_5min.jsonl.gz raw sensor log of the 5 minutes ending at the alerting window
```

Live check: `just up`, `just run 300 &`, `just detect --warmup 10 --cooldown 2`,
wait ~11 min, `just inject-flood 120` → `just inbox`. Offline:
`python3 sensor/detector.py --selftest` (part of `just check`) replays
simulated normal → write-flood traffic, converted to Zeek JSON lines, through
both the live-warmup and the pre-trained path and asserts the bundle content.

### `featurize.py` — events/pcap/zeek → windows.csv

`--events x.jsonl` (one or more) reads the contract directly. `--pcap y.pcap`
(one or more, glob ok) is parsed on the host via
`tshark -r … -Y mbtcp -T json`: requests are the frames with tcp dst port
502 (Modbus servers listen there), request/response paired by (tcp stream,
MBAP transaction id), response register values become `values`. `--window`
overrides the 60 s default. Fleet captures work as-is: per-PLC pcaps
(`data/capture-<ts>/<plc>.pcap`) or the merged fleet view
(`data/capture-<ts>.pcap` — a `data/capture-*.pcap` glob matches only merged
files, never double-counting the per-PLC ones). `--zeek z.log` reads the
sensor's `icsnpp-modbus` `modbus_detailed.log` — JSON lines (the sensor's
`LogAscii::use_json` writer) or Zeek's classic TSV — where each row is
already a matched request/response pair; symbolic `func` names
(`READ_INPUT_REGISTERS`, …) are mapped back to numeric function codes, so a
sensor log and a pcap of the same traffic featurize identically
(`just featurize-zeek data/sensor-logs/modbus_detailed.log`).

Both scripts self-test: `python3 lab/simulate.py --selftest`,
`python3 lab/featurize.py --selftest` (featurize's exercises tshark on a
hand-crafted capture — run inside the dev shell); `just check` runs all of
them plus the generator's, the detectors' and the benchmark's.

### `benchmark.py` & `report.py` — three-way detector comparison

`just benchmark` runs one continuous **24.25-hour** fleet timeline
(`generate_timeline`, deterministic per `--seed`): 12 h normal training,
4 h clean held-out normal, and all six anomaly episodes (5–60 min each)
separated by 60-minute normal recovery gaps so stateful detectors (EWMA)
reset cleanly between incidents. All three detector CLIs score the identical
`windows.csv` and split.

Metrics (ROC-AUC, PR-AUC, F1, clean vs recovery normal FPR, per-scenario
recall and first-alert latency) go to `lab/data/bench/benchmark.json`
(gitignored), and `report.py` renders the entire `reports/` directory:

- `reports/benchmark.md` — single self-contained report with comparison
  tables and detector trade-offs
- `reports/benchmark-overview.png` — episode-by-episode minute tile map
  with per-episode ROC-AUC
- `reports/benchmark-scores.png` — scored-timeline diagnostic showing
  detector scores, thresholds, and recovery tails
