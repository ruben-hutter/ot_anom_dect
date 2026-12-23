# ot_anom_dect

Simulate Modbus TCP traffic in a small containerlab OT network, capture or
simulate it offline, and compare anomaly-detection approaches (one-class
k-means, Isolation Forest, EWMA control charts) over 60 s traffic windows.
Full results: [`reports/benchmark.md`](reports/benchmark.md).

## Start in 3 commands

**Host prerequisites:** a Docker daemon with your user in the `docker` group,
and root for containerlab — the dev shell ships `clab` and falls back to the
flake's binary, so as root it works out of the box; otherwise make a one-time
setuid copy per machine (the shell prints the exact command on entry).

```sh
direnv allow           # activate the nix dev shell (once, at this root)
cd lab && just up      # 19 containers: 16 OT devices + VLAN ot-switch + nftables ot-fw + passive Zeek sensor
just run               # all 4 pollers scan the PLC fleet: watch process values move
just detect &          # live Tier-1 detector tails the sensor's Zeek log (10 min live warmup)
just inject-flood 120  # unauthorized FC6 writes -> incident bundle in lab/data/tier2-inbox/
just inbox             # inspect the escalated bundles (alert.json + last 5 min of modbus_detailed.log)
just down              # tear down
```

`just hello` is a fleet smoke test (write + read-back on every PLC),
`just sp 300 plc-07` simulates an operator setpoint change, and `just capture`
produces mixed OT pcaps in `lab/data/` (Modbus plus NTP, SNMP, syslog and ICMP
chatter; per-PLC + merged fleet view). Background chatter is low-volume and
fixed-period (site NTP on `scada-1`, SNMPv2c agents on `ot-switch`/`ot-fw`,
syslog collector on `scada-1`, ICMP reachability from `scada-1`); the
simulator and detectors stay Modbus-only, so it does not change the feature
space or detection results.
The **offline data pipeline needs no lab at all**: `cd lab && just benchmark`
simulates a continuous 24 h fleet timeline with realistic incidents, runs all
three detectors on the identical split, and regenerates `reports/benchmark.md`.
Details: [`lab/README.md`](lab/README.md).

## What each file is

| Path | What it is |
|---|---|
| `lab/justfile` | lab, sensor and offline pipeline commands (`up`, `hello`, `run`, `sp`, `recon`, `policy-check`, `switch-check`, `sensor-oneway-check`, `port-security-check`, `fw-log`, `capture`, `sensor-status`, `sensor-logs`, `train-baseline`, `detect`, `inject-flood`, `inbox`, `down`, `topology`, `simulate`, `featurize*`, `benchmark`, `check`) |
| `lab/gen_topology.py` | fleet, zones, routes and policy definitions (single source of truth): emits the containerlab topology, generated nftables traffic matrix (Modbus + NTP rule class), service configs and `switch/setup.sh` |
| `lab/clab-ot-anom.clab.yml` | generated containerlab topology (16 OT devices, VLAN `ot-switch`, stateful `ot-fw`, `sensor`); edit `gen_topology.py`, run `just topology` |
| `lab/fw/nftables.conf` | generated default-deny inter-zone firewall policy: each master's targets + both operators to all PLCs tcp/502, every OT node → `scada-1` udp/123 NTP, diagnostic ICMP echo, NFLOG-logged drops, no NAT |
| `lab/fw/*.conf` | generated daemon configs: chrony NTP server allow list, snmpd agents on switch SVI/`ot-fw`, syslog collector target/NFLOG group |
| `lab/switch/setup.sh` | generated `ot-switch` setup: MTU-1500 links + VLAN bridge `br0`, SVI `br0.101` (`172.31.101.2`), endpoint-ingress + infra-IP + BPDU egress SPAN, user-space RSTP via `mstpd`, sticky-MAC launchers and switch background services |
| `lab/switch/port-security.sh` | generated sticky-MAC learner: waits for an endpoint's first dynamic MAC, then installs a bridge-nft pre-routing drop for any other source on that port |
| `lab/switch_check.py` | live switch/link realism checks (MTU + MSS, RSTP + mirrored BPDUs, one-way sensor, sticky-MAC spoof counter) + parsers selftest (`just switch-check` / `just sensor-oneway-check` / `just port-security-check`) |
| `lab/services/` | background OT chatter scripts bind-mounted into the nodes: query-only NTP client/server, SNMPv2c agent/poller, syslog collector/clients, ICMP monitor |
| `lab/policy_check.py` | live full-matrix firewall/PLC/P0 checks, PLC wire-behaviour checks (device id, FC set, unit filter, connection limit), NTP/SNMP/syslog checks + exactly-once inter-zone sensor assertion (`just policy-check`) |
| `lab/dynamics_check.py` | accelerated ~90 s live test of sensor-observed scan jitter/stalls, reconnect handshakes, and supervised PLC outage/recovery (`just dynamics-check`) |
| `lab/node.Dockerfile` | node image: digest-pinned debian:bookworm-slim + python3-pymodbus + tcpdump + iproute2 + iputils-ping + nftables + chrony + snmpd/snmp + `mstpd`/`mstpctl` (built from Debian's SHA256-pinned 0.2.0 source in a separate stage) → `ot-anom-node:latest` |
| `lab/sensor.Dockerfile` | sensor image: `zeek/zeek` + `iproute2`/`tcpdump` for the one-way tap + vendored `cisagov/icsnpp-modbus` scripts + conn/ntp/snmp/syslog analyzers, JSON logs, sniffing the SPAN port → `ot-anom-sensor:latest` |
| `lab/icsnpp/` | vendored icsnpp-modbus Zeek scripts (`modbus_detailed.log` etc.; see `PROVENANCE.md`) |
| `lab/modbus/` | pymodbus scripts bind-mounted into the nodes: `server.py` + `supervise.sh` (PLC wire/process behaviour + restarts), `master.py` (jittered scan loop + session reconnects), `operator.py` (shift-hour writes), `op.py` (manual setpoint write), `recon.py` (raw-frame scanner for `just recon`) |
| `lab/simulate.py` | **offline** continuous fleet-shaped traffic simulator → `events.jsonl` (normal + 8 anomaly scenarios incl. `recon`/`plc-restart`, deterministic per `--seed`; imports the generator's dynamics) |
| `lab/featurize.py` | featurizer → 60 s `windows.csv` (pinned 13-column schema) from `events.jsonl`, pcaps (host-side `tshark`) and/or the sensor's Zeek `modbus_detailed.log` (`--zeek`) |
| `lab/sensor/detector.py` | **live Tier-1 sensor daemon**: tails `modbus_detailed.log`, rolling 5-min JSONL buffer, 60 s windows, k-means + EWMA (pre-trained baseline or live warmup), incident bundles (`alert.json` + `modbus_detailed_5min.jsonl.gz`) → `lab/data/tier2-inbox/` |
| `lab/detect_kmeans.py` | **offline** one-class k-means detector (`window_id,score,alert`) |
| `lab/detect_iforest.py` | **offline** Isolation Forest detector (`window_id,score,alert`) |
| `lab/detect_ewma.py` | **offline** EWMA control-chart detector (`window_id,score,alert`) |
| `lab/benchmark.py` | **offline** three-way benchmark: continuous 24 h timeline, identical split, ROC-AUC / PR-AUC / F1 / latency metrics → `lab/data/bench/benchmark.json` |
| `lab/report.py` | renders the single report [`reports/benchmark.md`](reports/benchmark.md) and its two figures from `lab/data/bench/` |
| `reports/` | single benchmark report (`benchmark.md`) + its two figures (`benchmark-overview.png`, `benchmark-scores.png`) |
| `docs/primer-modbus-kmeans.md` | Modbus TCP + k-means onboarding for this project |
| `flake.nix` + `flake.lock` + `.envrc` | reproducible dev shell (nix + direnv): python312 stack, just, tshark, `clab` (containerlab) |

## Benchmark Results

`cd lab && just benchmark` simulates one continuous **24.25-hour** fleet
timeline (12 h normal training, 4 h clean held-out normal, and six realistic
incidents separated by 60-minute normal recovery gaps — 1,455 60-second
windows) and scores the identical split with **k-means**, **Isolation
Forest**, and **EWMA**:

- **k-means** achieves the best point-detection F1 (**0.66**, ROC-AUC
  **0.864**, **1.2%** clean FPR), catching every sudden incident at
  zero-minute latency with no post-incident ringing — but misses almost all of
  the slow `timing-drift` ramp (**3.3%**).
- **Isolation Forest** ranks anomalies highest overall (**ROC-AUC 0.893**),
  yet its hard `q99` cutoff saturates near rare normal double-write windows
  (F1 **0.24**), reducing recall on single-feature shifts and constant-in-train
  features.
- **EWMA** is the only detector that reliably catches the gradual
  `timing-drift` ramp (**76.7%** out-of-control vs 3.3% / 1.7%) and smooths
  across quiet minutes inside `write-flood` (**100%**), at the cost of a
  ~20-minute post-incident recovery cooldown (handled by its latched-alarm
  panel: 6/6 episodes alarmed).

Full tables, score timeline diagnostic, and detector trade-offs:
[`reports/benchmark.md`](reports/benchmark.md).

![Episode-by-episode benchmark overview](reports/benchmark-overview.png)
