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
(debian:bookworm-slim + python3-pymodbus + tcpdump — no per-node apt-get at
deploy). Build it manually with `just image`.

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

## Traffic profile = "normal" baseline

The point of this lab is traffic with learnable structure for anomaly
detection. Compared to the original 1-PLC lab, the fleet adds structure on
three axes: **multiple masters** (4 pollers with different intervals and
target lists), **multiple PLCs** (10 different process dynamics), and **scan
bursts** (each poller walks its target list one FC4 per cycle, plus the FC3
setpoint check every Nth cycle — so a master's requests arrive in short
bursts once per scan period). Rare operator FC6 writes round it off.

Measured on a real 75 s fleet capture (`just capture 75`, full 60 s windows):

| feature | old 1-PLC lab | fleet, merged pcap | fleet, per-PLC pcap |
|---|---|---|---|
| `n_req` / window | ≈ 32 | ≈ 365 | ≈ 50–82 |
| `n_masters` | 1 | 4 | 3–4 |
| `n_write_fc` | ≈ 0 | ≈ 0 | ≈ 0 |
| `poll_gap_mean_s` | ≈ 1.8 | ≈ 0.4–0.5 | ≈ 1.2–1.6 |
| `poll_gap_cv` | ≈ 0.33 | ≈ 2.7–3.9 | ≈ 1.4–2.3 |

Why the gap stats differ: the pinned `poll_gap_*` definition pools
consecutive FC3/FC4 read requests **per master** — with multi-target
masters, that pool includes the near-zero gaps *between* targets inside one
scan burst, not just the between-cycles heartbeat. (The same effect already
existed in the 1-PLC lab from the FC3-after-FC4 pooling; the scan bursts
amplify it.) The heartbeat is still exactly fixed-period — it's just pooled
differently. Train/detect on fleet captures, not on simulator normal, if
you want the fleet magnitudes.

`data/` is gitignored — captures and generated datasets never get committed.

## Offline data pipeline: simulator, scenarios, featurizer

`simulate.py` and `featurize.py` run on the host (no lab, no docker).
They produce/consume the **pinned data contract** the anomaly detectors in
the sibling worktrees are built against:

**`events.jsonl`** — one Modbus request/response pair per line (ts = request
time, src = master; `values` from the response, `null` if absent/exception):

```json
{"ts": 1765000000.5, "src": "172.27.100.2", "dst": "172.27.100.3", "unit_id": 1,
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

Mimics the **original 1-PLC lab's** traffic: one HMI master polling FC4
`ir[0..1]` every `--interval` (2 s ±0.2 s jitter) + FC3 `hr[0]` every 10th
cycle, operator FC6 setpoint writes ~1 per 10 min; register values come from
the same 1 Hz heated-loop process sim as `modbus/server.py`. Deterministic
per `--seed`; `--hours 1` runs in milliseconds. IPs are illustrative (master
172.27.100.2 → PLC 172.27.100.3). The simulator does **not** model the fleet
yet — its `normal` magnitudes match the old single-PLC lab (see the table
above for the fleet's). Extending it to the fleet shape is future work; the
events contract itself is unchanged.

`--scenario` emits labeled traffic targeting one window feature each
(featurize + compare: `just sim-all`):

| Scenario | Traffic | Target feature |
|---|---|---|
| `normal` | baseline (above) | — |
| `poll-storm` | poll interval / 10 | `n_req` ↑, `poll_gap_mean_s` ↓ |
| `write-flood` | FC6 write every ~2 s | `n_write_fc` ↑ |
| `off-schedule` | poll gaps uniform 0.2–6 s | `poll_gap_cv` ↑ |
| `rogue-master` | 2nd src IP polling at 1 s | `n_masters` = 2 |
| `exception-storm` | ~1/3 of requests excepted | `n_except` ↑ |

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
them plus the generator's and the detector's.
