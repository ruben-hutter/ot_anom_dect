# Mini OT network lab

A containerlab network that behaves like a small real installation — **16 OT
devices**: 10 PLCs with individual process dynamics, 4 pollers (two line
HMIs, a site SCADA, a historian) and 2 operator consoles, segmented into
**three VLAN zones** with a **stateful nftables firewall** and watched by a
**passive Zeek sensor**. Together with `ot-switch`, `ot-fw`, and `sensor`, the
lab has **19 containers**. Every OT device is dual-homed: `eth0` on the pinned
`172.27.100.0/24` management network (docker exec / `just`), `eth1` on its OT
zone. PLCs serve Modbus on their OT address only; only `ot-fw` enables IPv4
forwarding, and management never carries Modbus.

```
 field / VLAN 100        supervisory / VLAN 101       operators / VLAN 102
 plc-01…plc-10           scada-1 .11                  op-1 .31
 hmi-1 .11, hmi-2 .12    historian-1 .12              op-2 .32
         \                         |                         /
          +----------- ot-switch: managed br0 --------------+
                      VLAN-aware access ports
                 eth17/100     eth18/101     eth19/102
                       \           |             /
                        +-------- ot-fw --------+
                           nftables forward chain
                       default deny, no NAT, no eth0 Modbus

 ot-switch eth1…eth16: endpoint ingress + infra-IP/BPDU egress mirrors
 (firewall ports are NOT mirrored)  ──► eth20 ──► sensor (Zeek + icsnpp-modbus)
                                           no OT IP + all eth1 egress dropped
                                                         │
                                      sensor/detector.py (k-means + EWMA)
                                      → data/tier2-inbox/incident-*/ (Tier-2)
```

The management plane also connects to `ot-switch`, `ot-fw`, and `sensor` for
containerlab/docker administration; it is out-of-band and is intentionally
absent from the Modbus data paths above.

## Zones, routes, and enforcement

| zone | VLAN | subnet | members (host part) | `ot-fw` address |
|---|---:|---|---|---|
| `field` | 100 | `172.31.100.0/24` | `plc-01`…`plc-10` `.101–.110`; `hmi-1` `.11`; `hmi-2` `.12` | `172.31.100.1` |
| `supervisory` | 101 | `172.31.101.0/24` | `scada-1` `.11`; `historian-1` `.12` | `172.31.101.1` |
| `operators` | 102 | `172.31.102.0/24` | `op-1` `.31`; `op-2` `.32` | `172.31.102.1` |

Every OT endpoint has static routes to only the *other* two zone prefixes via
its zone's `ot-fw` address. The management default route on `eth0` is untouched
and no endpoint enables forwarding. `ot-fw` uses three untagged access ports,
keeps source/destination IPs unchanged (**no NAT**), allows ICMP echo for
diagnostics, allows the generated NTP rule class (every OT node → `scada-1`
udp/123), and counts/logs all denied forwarded packets with an nftables NFLOG
group forwarded to `scada-1` syslog (`just fw-log`). The OT data plane is
IPv4-only: IPv6 is disabled on `eth1`/firewall OT ports/switch bridge ports so
link-local router solicitations do not add noise; `eth0`'s management IPv6 is
untouched.

| Flow | Enforcement and result |
|---|---|
| `hmi-1` → `plc-01…05`; `hmi-2` → `plc-06…10`, reads | Allowed entirely inside field VLAN by L2; each PLC also trusts only its assigned masters + both operators. |
| `scada-1` / `historian-1` → every PLC, reads | Allowed by an explicit `ot-fw` tcp/502 rule and the PLC trust list. |
| either operator → every PLC, reads/writes | Allowed by `ot-fw` tcp/502; the two operator IPs are each PLC's only permitted FC5/6/15/16 writers. |
| another same-zone peer → a PLC (for example `hmi-2` → `plc-01`) | L2 reaches the PLC, so the PLC closes the TCP connection without a Modbus response and logs `refused connection from …`. |
| trusted non-operator (including historian) writes FC5/6/15/16 | PLC returns Modbus exception **0x01**, leaves the datastore unchanged, and logs `rejected write from …`. |
| every non-`scada-1` OT device, `ot-switch` SVI and `ot-fw` → `scada-1` udp/123, NTP | Allowed by the generated NTP rule class (17 rules, one per client); all other udp/123 is default-deny. |
| `scada-1` → `ot-switch` SVI (`172.31.101.2:161`) and `ot-fw` (`172.31.101.1:161`), SNMPv2c `public` RO | Same supervisory VLAN (L2), no firewall forwarding involved. |
| `op-1` → `ot-switch` SVI udp/161 | `ot-fw` default deny: timeout/drop, counter, `OT_FW_DROP` local4.warning line in `scada-1` syslog. |
| `ot-switch` / `ot-fw` → `scada-1` udp/514, syslog | Same supervisory VLAN (L2); switch link/status events and firewall deny forwarding. |
| any other inter-zone flow (including PLC/HMI-initiated and operators → supervisory) | `ot-fw` default deny: timeout/drop, counter, `OT_FW_DROP` log. |
| management address → PLC :502 | Connection refused: each PLC binds only its OT address (P0 invariant). |

The generator derives all 67 firewall allows (50 Modbus tcp/502 + 17 NTP
udp/123) and every PLC trust/writer list from `MASTERS`, `PLCS`, and `OPS`,
then writes `clab-ot-anom.clab.yml`, `fw/nftables.conf`, `fw/*.conf`,
`switch/setup.sh` and `switch/port-security.sh`. Run `just topology` after
changing fleet addressing, link parameters, switch services or the traffic
matrix; never hand-edit generated files.

### Background OT chatter

Real plant captures contain low-rate time sync, monitoring, logging and
reachability traffic alongside Modbus. The lab generates this on the existing
OT plane with **no new containers** and generated service configs:

| service | server / target | clients / sources | period | behavior |
|---|---|---|---|---|
| NTP udp/123 | `scada-1` `172.31.101.11` (`chronyd -x`, `local stratum 8`, `allow` the three OT prefixes) | all 15 other OT devices + `ot-fw` + `ot-switch` SVI `172.31.101.2` | 64 s + short startup burst | Query-only Python mode-3 client (valid mode-4 reply, stratum 1–15, echoed transmit timestamp; never steps the host clock). Generated firewall class allows each client → `scada-1`. |
| SNMP udp/161 | `snmpd` v2c, community `public`, read-only on `ot-switch` SVI `172.31.101.2` and `ot-fw` `172.31.101.1` | `scada-1` NMS | 60 s | `snmpget` of `sysUpTime` + `ifNumber`/`ifDescr`/`ifOperStatus`/`ifInOctets`/`ifOutOctets`; `op-1` → switch SVI is blocked by the firewall (negative policy check). |
| syslog udp/514 | Python UDP collector bound to `scada-1` `172.31.101.11:514` → `/var/log/ot-syslog.log` | `ot-switch` and `ot-fw` | events / 300 s | RFC 3164 lines; switch sends link-up lines at start + a status summary every 300 s (`local7.info`); firewall forwards every denied packet as `local4.warning` via an nftables NFLOG group listener (`nft log` → `/opt/services/syslog_client.py`, since kernel syslog logging from nftables is suppressed in non-init network namespaces when `nf_log_all_netns=0`). PLCs/HMIs do not syslog. |
| ICMP echo | — | `scada-1` → 10 PLCs + switch SVI + `ot-fw` | 30 s | Reachability pings; already allowed by the firewall's diagnostic ICMP rule. |
| ARP | — | endpoints at L2 | on demand | Normal neighbor resolution; no separate daemon. |

All clients use fixed periods and named OT addresses; none binds `0.0.0.0`.
The combined chatter is ~85–90 packets/min (~1.4 pps), roughly 5% of a merged
fleet capture's packets and negligible in bytes; Modbus request/response
features are unchanged. The offline simulator (`simulate.py`) and the live
Tier-1 detector are **Modbus-only by design** — chatter is invisible to the
14-column feature space and is deliberately not added to simulations;
`featurize.py --pcap` filters `tshark -Y mbtcp`, so mixed captures yield the
same Modbus windows as before.

### Sensor visibility (SPAN) across the firewall

The SPAN is a `clsact` mirror on all 16 **endpoint** switch ports: an ingress
`matchall` filter sends every packet received by an endpoint to `eth20`,
four egress `flower src_ip` filters per endpoint port mirror packets
originated by the switch SVI and `ot-fw`'s three zone addresses (`INFRA_IPS`),
and a fifth non-IP egress `flower dst_mac 01:80:c2:00:00:00` rule mirrors each
mstpd BPDU. Endpoint unicast traffic is therefore seen once at the receiving
endpoint (so Modbus request/response pairs are not duplicated);
infrastructure-originated packets — SNMP replies from the switch/fw, syslog,
the firewall's own NTP/ICMP traffic and routed ICMP replies — are visible via
the egress filters without mirroring every routed packet (L2 `src_mac` matching
would duplicate all inter-zone traffic because `ot-fw` rewrites the Ethernet
source MAC). BPDUs are a separate, infrastructure-only class: they do not
interact with Modbus exactly-once accounting. `ot-fw`'s three access ports are
deliberately never mirrored. Broadcast ARP can appear on more than one endpoint
ingress. Firewall ports remain unmirrored by design.

Every OT-plane veth is **MTU 1500** (both ends of all 16 endpoint, three fw and
one sensor link); management links are untouched. Consequently a fresh TCP SYN
advertises **MSS 1460**. SPAN copies complete L2 frames as received — the SVI
inherits MTU 1500 and the sensor's `eth1` is 1500 as well. Zeek has no stock STP
analyzer, so BPDUs are observed in the raw pcaps; generic `conn.log` may show
link-local frames, if anything, and `modbus_detailed.log` never changes shape.

Since there is no NAT, Zeek retains the real supervisory (`172.31.101.x`) and
operator (`172.31.102.x`) addresses. A flow blocked by `ot-fw` appears only as
a half-open TCP/SYN attempt, not as a successful Modbus exchange; a PLC-refused
connection likewise yields no Modbus response, while a write-policy rejection
is visible as a Modbus exception. During `just recon` the sensor's icsnpp
Modbus analyzer dissects the `0x2B` probe as `ENCAP_INTERFACE_TRANSPORT`
with `mei_type` Read Device Identification and the exceptions with
`exception_code` (`ILLEGAL_FUNCTION`, `ILLEGAL_DATA_ADDRESS`,
`ILLEGAL_DATA_VALUE`), so `featurize.py --zeek` turns the recon window into
raised `n_except` / `n_other_fc`. Zeek also loads the standard `conn`, `ntp`,
`snmp` and `syslog` analyzers, so `ntp.log`, `snmp.log`, `syslog.log` and
UDP/ICMP `conn.log` entries grow alongside `modbus_detailed.log`;
`modbus_detailed.log` keeps its exact icsnpp record shape (non-Modbus frames
are ignored).

The traffic this fleet generates — multi-master, multi-PLC, read-mostly,
phase-anchored with modest jitter — is the "normal" baseline for anomaly
detection. A voluntary reconnect is visible as a fresh TCP handshake (new
source port and Zeek uid) followed by the same Modbus stream. A PLC restart is
a request/response gap for every poller of that PLC, then fresh connections as
service resumes; attempted connections during the outage create no Modbus
request/response records.

### Switch and link realism

| Feature | Modelled how | How to observe / verify |
|---|---|---|
| Plant Ethernet MTU and TCP MSS | Per-link `mtu: 1500` on all **20 OT-plane links** (16 endpoint + 3 fw + sensor), emitted by the generator; `br0` and `br0.101` inherit 1500. Management veths are unchanged. | `just switch-check` checks both ends of every link and a fresh SYN's **MSS 1460**; or `docker exec clab-ot-anom-plc-01 ip link show eth1`. |
| RSTP | `mstpd` drives user-space RSTP while kernel bridge STP stays off (`stp_state=0`). The only bridge is priority-0 root; all 19 access ports are point-to-point admin-edge ports and forward immediately. Hello time is **2 s**. | `just switch-check` asserts root/forwarding state and captures three BPDUs on `plc-01:eth1` and the matching mirrored stream on the sensor. `mstpctl showbridge br0` / `showport br0` on `ot-switch` shows the live state. |
| BPDU visibility | One additional egress `flower` mirror per endpoint port matches `01:80:c2:00:00:00`; this catches non-IP switch-infrastructure BPDUs that the four `src_ip` mirrors cannot. | A 30 s `just capture` puts endpoint BPDUs in the merged pcap and the independent SPAN stream in `data/capture-<ts>/sensor.pcap`. `tcpdump -nn -tt -r that-file 'ether dst 01:80:c2:00:00:00'` shows the two-second hello cadence. |
| One-way passive TAP | Sensor `eth1` has no OT address **and** its generated exec installs a clsact `matchall action drop` on every egress attempt. Management `eth0` and Zeek's receive path are unaffected. | `just sensor-oneway-check` listens on `ot-switch:eth20`, attempts a raw `AF_PACKET` transmission from the sensor, and requires both an increased local drop counter and no frame at the switch. |
| Sticky-MAC port security | After each endpoint's first dynamic source-MAC FDB entry, a generated worker adds one bridge-family nftables pre-routing rule: another source on that port is counted and dropped. Exactly the 16 endpoint ports participate; fw ports, the sensor port, VLAN filtering and SPAN are independent. | `just port-security-check` verifies all learned MACs, sends a spoofed raw frame from `op-1`, requires its per-port counter to increase, then proves the real MAC still reaches `op-2`. `nft list chain bridge ot_port_security prerouting` on `ot-switch` exposes every rule/counter. |

`mstpd` 0.2.0 is built from Debian's official, SHA256-pinned source tarball in
a separate Docker build stage because it entered Debian after bookworm; only
`mstpd`, `mstpctl` and their licence enter the runtime image. No compiler or
newer libc is installed in lab nodes.

**Explicitly not modelled:** storm control; IGMP or DHCP snooping; QoS/DSCP
marking and queueing (pymodbus, like many simple OT devices, sends ToS 0);
redundant power supplies or links (so no real loop-block/recovery scenario);
and switch-CPU control-plane protection (including CoPP/BPDU guard). Port
security is one sticky MAC per directly attached endpoint, not 802.1X, dynamic
reauthentication, aging, or a violation-shutdown mode. Link impairment is also
out of scope.

### Live traffic dynamics

`DYNAMICS` and `MASTERS` in `gen_topology.py` own these distributions for both
live scripts and `simulate.py`. Nominal scan deadlines advance by exactly the
base period; zero-mean jitter and rare stalls never accumulate into drift.

| behavior | distribution / default |
|---|---|
| hmi-1 / hmi-2 cycle jitter | uniform ±0.03 s |
| scada-1 cycle jitter | uniform ±0.02 s |
| historian-1 cycle jitter | uniform ±0.01 s (30 s period remains well below the 120 s idle timeout) |
| benign stalls (every poller) | probability 0.01/cycle, extra uniform 0.15–0.75 s |
| poller→PLC sessions | voluntary close/backoff (1–2 s)/reconnect after exponential 4 h MTBF per session; network failures use the same path |
| PLC lifetime / outage | exponential 72 h MTBF, supervised cold start after 8 s downtime (`0` disables the server's restart timer); `just plc-restart` forces one on demand |
| each operator console | independent Poisson setpoint walk, mean 600 s during 06:00–14:00 and 14:00–22:00 local time only; each write has FC4/FC3 read-back |

Pollers run on demand (`just run` / `just capture`; their generator-derived
dynamics flags are passed automatically). Operators run only via `just
operators`; PLC sims and supervisors run from deploy until `just down`.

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
| `plc-01`…`plc-10` | `modbus/server.py` under `modbus/supervise.sh`: Modbus/TCP PLC (unit id 1 only — other unit ids silently dropped, bound to the node's OT address, never reachable on mgmt, spec-correct function-code set and exceptions, `0x2B/0x0E` device identification, max 8 simultaneous clients, 120 s idle timeout, ~5 ms scan-cycle response delay) + a heated-loop process simulation with hysteresis thermostat. Each PLC gets its own profile and 72 h restart MTBF; the supervisor cold-starts it after an exit. Each also runs the query-only NTP client. |
| `hmi-1`, `hmi-2` | line HMIs (`modbus/master.py`): phase-anchored scan loops, 2 s / 3 s with small jitter, rare stalls and session reconnects, one fleet half each, plus NTP client. |
| `scada-1` | site SCADA (`modbus/master.py`): slower 5 s scan over **all** PLCs, checks setpoints more often. Also site time server (`chronyd -x`), syslog collector (`/var/log/ot-syslog.log`), SNMPv2c NMS poller and ICMP reachability monitor. |
| `historian-1` | logging poller (`modbus/master.py`): slowest sweep (30 s), FC4 only — never reads setpoints, plus NTP client. |
| `op-1`, `op-2` | operator consoles (`modbus/op.py` manual; `modbus/operator.py` shift-hour Poisson setpoint writes + read-back), plus NTP client. |
| `ot-switch` | managed OT data-plane switch (node image): MTU-1500 links; `br0` with `vlan_filtering=1`, one access PVID per zone and three untagged fw access ports; user-space RSTP via `mstpd` (2 s BPDUs, immediate edge forwarding); management SVI `br0.101` = `172.31.101.2/24` with `snmpd`. Generated `switch/setup.sh` mirrors endpoint ingress plus four infra-IP/BPDU egress classes per port to `eth20`; `switch/port-security.sh` learns and enforces one sticky MAC per endpoint. Also runs NTP and syslog clients. Firewall and sensor ports are not mirror sources or sticky-MAC ports. |
| `ot-fw` | the only forwarding container (`ip_forward=1`): nftables stateful default-deny inter-zone firewall, generated explicit tcp/502 matrix + 17-rule NTP class, diagnostic ICMP echo, NFLOG-logged denied packets, no NAT; runs `snmpd`, the NTP client and the NFLOG → syslog deny forwarder. |
| `sensor` | one-way passive tap (`ot-anom-sensor:latest`): Zeek 7.2 + vendored `cisagov/icsnpp-modbus` + `conn`/`ntp`/`snmp`/`syslog` analyzers sniffing `eth20`'s mirror at MTU 1500; no OT IP and every `eth1` egress attempt hits a tc drop. JSON logs (`modbus_detailed.log`, `ntp.log`, `snmp.log`, `syslog.log`, `conn.log`, …) land in `data/sensor-logs/` on the host (`modbus_detailed.log` is what the detector tails). |

Pollers run on demand (`just run` / `just capture` start them, they exit
after the duration); operators run only on explicit `just operators`; the
supervised PLC sims run from deploy until `just down`.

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

### PLC wire behaviour (Modbus/TCP)

Every PLC answers like a real Modbus/TCP device, not a generic pymodbus
slave (all implemented in `modbus/server.py`, flags passed by the generator):

| Request | Response |
|---|---|
| FC 01, 02, 03, 04 reads; FC 05, 06, 15, 16 writes | normal data access; quantity violations `0x03`, bad/straddling addresses `0x02`; writes additionally follow the op-console writer policy (`0x01` from trusted non-operators) |
| FC 08 sub-function `0x0000` (Return Query Data) | echoes the request data (the common TCP scan "ping") |
| FC 08 any other sub-function | exception **0x01**, connection stays open |
| FC 0x2B / MEI 0x0E (Read Device Identification) | device identification, see below |
| FC 07 Read Exception Status, `0x0B` Get Comm Event Counter, `0x0C` Get Comm Event Log, `0x11` (decimal 17) Report Server ID, `0x16` (decimal 22) Mask Write Register, `0x17` (decimal 23) Read/Write Multiple Registers, `0x18` (decimal 24) Read FIFO Queue | exception **0x01** (serial-line-only per the Messaging Implementation Guide; the PLC does not offer them) |
| any unknown function code (e.g. `0x5A`) | exception **0x01**, connection stays open |
| malformed MBAP/PDU, protocol id ≠ 0, wrong length or truncated frame | connection closed and logged, server keeps running |

**Device identification** (`0x2B`/`0x0E`, conformity level **0x81**, stream +
individual access, objects from the generator's device-identity constants):
VendorName `Ot-Anom Labs`, ProductCode `OAN-PLC-<nn>` (derived from the PLC
name, e.g. `plc-01` → `OAN-PLC-01`), MajorMinorRevision `1.4.2` (basic objects
`00`–`02`), ModelName `Heated Loop Controller` and UserApplicationName
`Heated Loop Controller` (regular objects `05`, `06`). Read codes: `01` basic,
`02` regular, `03` extended (served at the device's conformity), `04` one
specific object (unknown object → `0x02`); an illegal read code → `0x03`.
The string `pymodbus` never appears in any response.

**Device limits** (generator flags on every PLC exec line): only **unit id 1**
is answered — other unit ids get no response, the connection stays open and
`ignored unit id <n> from <ip>` is logged; at most **8 simultaneous
connections** (`--max-clients 8`) — trusted connection #9 is closed right
after accept and `refused connection from <ip>, 8 clients connected` is
logged; connections idle for **120 s** (`--idle-timeout 120`) are closed with
`closed idle connection from <ip>`; every response is delayed by **5 ms ±2 ms
jitter** (`--response-delay 5`) for scan-cycle-style latency. Untrusted
peers are still closed immediately, and the write policy is unchanged.
`modbus/server.py` bare (no flags) remains unrestricted: every peer trusted,
no unit filter, no connection limit, no idle timeout, no response delay.

### Node image

`just up` builds `ot-anom-node:latest` from `node.Dockerfile` when missing or
older than that Dockerfile (digest-pinned debian:bookworm-slim + python3-pymodbus
+ tcpdump + iproute2 + iputils-ping + nftables + chrony + snmpd/snmp —
`--no-install-recommends`, no per-node apt-get at deploy; `mstpd`/`mstpctl`
are built in a separate stage from Debian's SHA256-pinned source tarball, since
the package entered Debian after bookworm). To rebuild explicitly after
dependency changes, run `just node-build`. `just up` also builds
`ot-anom-sensor:latest` from `sensor.Dockerfile` when missing **or older than
that Dockerfile** (upstream `zeek/zeek` image plus `iproute2` and `tcpdump` for
the one-way tap checks, the vendored `icsnpp/` scripts installed under
`share/zeek/site`, a `local.zeek` policy loading `icsnpp` plus
`conn`/`ntp`/`snmp`/`syslog` analyzers with JSON logging, and `zeek -i eth1`
as the entry command). Rebuild after changing `node.Dockerfile`,
`sensor.Dockerfile` or vendored scripts with `just node-build` and
`just sensor-build` (both rebuild automatically at `just up` when their
Dockerfile is newer than the image).

## Recipes (`just`, run from this directory)

| Recipe | What it does |
|---|---|
| `just up` | deploy all **19 containers** (16 OT devices + `ot-switch` + `ot-fw` + `sensor`), regenerating topology/policy and rebuilding a missing/stale node image; auto-start PLC sims + Zeek |
| `just hello` | smoke test **every PLC**: operator FC6 setpoint write + FC4/FC3 read-back via `op-1` |
| `just run [secs=30]` | start all 4 pollers with generator-owned jitter/stall/reconnect flags for `secs`, then show excerpts; does not start operators |
| `just operators [secs=0]` | start independent shift-hour Poisson operators on both op consoles (`0` runs until stopped) |
| `just operators-stop` | stop both shift-hour operator processes |
| `just plc-restart [plc=plc-01] [downtime=8]` | kill one PLC child; its supervisor waits then cold-starts the original process profile/setpoint |
| `just dynamics-check` | ~90 s accelerated live test: jitter/stall IAT, fresh reconnect uid/source port, and PLC outage/recovery; non-zero on failure |
| `just sp [tenths=250] [plc=plc-01] [op=op-1]` | operator writes the setpoint, e.g. `just sp 300 plc-07 op-2` |
| `just recon [plc=plc-01] [src=scada-1]` | live raw-frame Modbus scanner from `src`: `0x2B` device-id probe, FC 0x07/0x0B/0x11/0x16/0x17/0x18, FC 08 echo/sub-function, unit-id sweep (0, 1, 2, 255), out-of-range read and over-long write (from a non-writer source such as the default `scada-1` the over-long write shows the write-policy exception 0x01, from `op-1`/`op-2` the quantity check 0x03; FC 0x04 quantity 126 shows 0x03 on every source); prints what came back and exits non-zero on any mismatch |
| `just policy-check` | live full allow matrix + representative inter-zone drops/counters + PLC refusals, write exception 0x01 and PLC wire behaviour (device id without `pymodbus`, FC set exceptions, FC08 echo, unit-id drop, 0x03/0x02 cases, connection #9 refused) + P0 management isolation + sensor exactly-once + NTP/SNMP allow/deny + firewall-drop syslog + switch link-up syslog checks; non-zero on any failure |
| `just fw-log` | show live nftables rules/counters and recent `OT_FW_DROP` lines forwarded into `scada-1`'s syslog |
| `just capture [secs=30]` | tcpdump all `eth1` traffic on **all** PLCs plus non-Modbus `scada-1` OT traffic (deduplicated against PLC captures) + run the pollers + one blocked SNMP probe to exercise firewall-drop syslog → mixed pcaps in `data/capture-<ts>/`, merged fleet view `data/capture-<ts>.pcap` (BPDUs included from the endpoint taps), the sensor's raw SPAN pcap `data/capture-<ts>/sensor.pcap` (not merged — it duplicates mirrored Modbus), and a copy of the sensor's `modbus_detailed.log` |
| `just down` | tear down |
| `just check` | run all offline selftests (generator, PLC server, simulator, featurizer incl. `--zeek`, detectors, live sensor detector replay/escalation, benchmark) |
| `just topology` | regenerate `clab-ot-anom.clab.yml`, `fw/nftables.conf`, `fw/*.conf` service configs and `switch/setup.sh` from `gen_topology.py` |
| `just simulate [hours=1] [scenario=normal]` | **offline**: simulate traffic → `data/sim-<scenario>.jsonl` (no lab needed) |
| `just featurize <events…> [out]` | **offline**: events.jsonl → `windows.csv` |
| `just featurize-pcap <pcap…> [out]` | pcap(s) → `windows.csv` (tshark runs on the host; glob ok) |
| `just featurize-zeek <log…> [out]` | sensor Zeek `modbus_detailed.log` (JSON lines or TSV) → `windows.csv` |
| `just sensor-status` | sensor container, Zeek log files, SPAN filter counts, `modbus_detailed.log` + `ntp.log`/`snmp.log`/`syslog.log`/`conn.log` sizes, inbox count |
| `just sensor-logs [n=20]` | follow the sensor's live Modbus dissection |
| `just node-build` | rebuild `ot-anom-node:latest` (also automatic when missing/older than `node.Dockerfile` at `just up`) |
| `just sensor-build` | rebuild `ot-anom-sensor:latest` |
| `just train-baseline [log]` | fit both models on ≥ 20 complete minutes of **normal** sensor traffic (~22 min live capture; exclude potentially partial first/last minutes) → `data/baseline/` |
| `just detect [args…]` | run the live Tier-1 detector daemon (live warmup by default; `--baseline data/baseline`, `--warmup N`, `--replay --log FILE`) → incident bundles in `data/tier2-inbox/` |
| `just detect-replay <log> [inbox]` | push a whole sensor log through the detector at once (offline) |
| `just inject-flood [secs=120] [plc] [op]` | inject an anomaly: unauthorized FC6 setpoint writes every 2 s |
| `just inbox` | list the incident bundles (detector scores, bundle size) |
| `just sim-all [hours=0.5]` | **offline**: all 9 scenarios + per-scenario `windows.csv` + feature comparison table |
| `just benchmark [hours-train=12] [hours-normal-eval=4] [recovery-min=60] [seed=42]` | **offline**: continuous 24 h timeline scored by all three detectors → single report `reports/benchmark.md` + 2 figures |

## Traffic profile = "normal" baseline

The point of this lab is traffic with learnable structure for anomaly
detection. Compared to the original 1-PLC lab, the fleet adds structure on
three axes: **multiple masters** (4 pollers with different intervals and
target lists), **multiple PLCs** (10 different process dynamics), and **scan
bursts** (each poller walks its target list one FC4 per cycle, plus the FC3
setpoint check every Nth cycle — so a master's requests arrive in short
bursts once per scan period). Rare shift-hour operator FC6 writes round it off.

### Measured live vs. sim dynamics

After P4, a **23 min 29 s Zeek capture** (2026-12-23, all four pollers and both
shift operators) was compared with `python3 simulate.py --hours 1 --scenario
normal` (seed 42). Live FC4 requests are deduplicated by Zeek uid + Modbus
transaction id because an occasional unmatched response flush otherwise
repeats the request timestamp. IAT statistics below use consecutive requests
on each hmi-1→PLC pair (population SD):

| pair | live requests | live mean / SD (s) | sim requests | sim mean / SD (s) |
|---|---:|---:|---:|---:|
| hmi-1→plc-01 | 704 | 2.000006 / 0.059486 | 1800 | 1.999993 / 0.073730 |
| hmi-1→plc-02 | 704 | 2.000007 / 0.059681 | 1800 | 1.999993 / 0.073820 |
| hmi-1→plc-03 | 704 | 2.000005 / 0.059841 | 1800 | 1.999992 / 0.073830 |
| hmi-1→plc-04 | 704 | 2.000005 / 0.060063 | 1800 | 1.999992 / 0.073910 |
| hmi-1→plc-05 | 704 | 2.000008 / 0.060238 | 1800 | 1.999996 / 0.073909 |

A **stall** here is an IAT of at least 2.15 s and below 3.5 s; a
**reconnect-like gap** is at least 3.5 s (there was no forced restart in this
sample). Pooling hmi-1's five pairs gives **25/3515 = 0.711%** stalls live
versus **75/8995 = 0.834%** in sim. Both samples had **zero** natural
reconnect-like gaps: with a four-hour per-session MTBF, zero is unsurprising
and is not evidence that reconnects cannot occur. The accelerated `just
dynamics-check` shortens that MTBF and verifies the resulting new uid/source
port directly. Means, variability, and stall rates now agree statistically;
the perfect 2.000 s teeth are gone.

The distributions still are not identical: live captures include kernel
scheduling and real bridge/firewall/PLC response noise, and two random draws
need not have the same SD. The simulator intentionally emits no TCP
handshake, ARP, NTP/SNMP/syslog/ICMP, or partial Zeek rows; it models a
reconnect solely as missing Modbus reads. The pinned `poll_gap_*` detector
features also pool the near-zero gaps between targets inside a scan burst,
not just these per-pair heartbeats. For published detector numbers, train and
validate on real captures.

`data/` is gitignored — captures and generated datasets never get committed.

## Offline data pipeline: simulator, scenarios, featurizer

`simulate.py` and `featurize.py` run on the host (no lab, no docker). The
simulated `plc-restart` scenario forces plc-03 down for 8 s at the scenario
midpoint, removing that PLC's Modbus events from every assigned poller; it does
not invent a synthetic Modbus PDU for the TCP reconnect.
They produce/consume the **pinned data contract** shared by all three
detectors (`detect_kmeans.py`, `detect_iforest.py`, `detect_ewma.py`) and by
the live sensor daemon (`sensor/detector.py`):

**`events.jsonl`** — one Modbus request/response pair per line (ts = request
time, src = master; `values` from the response, `null` if absent/exception):

```json
{"ts": 1765000000.5, "src": "172.31.101.11", "dst": "172.31.100.101", "unit_id": 1,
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

Mimics the **deployed fleet's** traffic shape and imports the generator's
poller jitter/stalls/session MTBF, PLC restart distribution/downtime, and
operator shifts. The 4 pollers run phase-anchored scan loops over their target
lists—one FC4 `ir[0..1]` read per PLC per cycle plus an FC3 `hr[0]` check on
every target of the Nth cycle (hmi-1 2 s, hmi-2 3 s, scada-1 5 s, historian-1
30 s FC4-only). Small intra-burst delays mirror live request latency. A
poller→PLC reconnect is one missing request cycle; a PLC outage removes every
request to that PLC while it is down. Two independent operator streams emit
shift-hour FC6 setpoint writes with op.py-style FC4/FC3 read-back, never
background writes at night.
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
| `normal` | fleet scan-loop baseline + per-poller jitter/stalls, rare reconnects and PLC restarts + transient exceptions (~0.2/min) + shift-hour FC6 writes (mean 10 min/console) | — |
| `poll-storm` | `hmi-1` scan rate ×1.6 (2.0 s → 1.25 s, +21% fleet load) | `n_req` ↑, `poll_gap_mean_s` ↓ |
| `write-flood` | unauthorized FC6 setpoint writes (~3/min) across addresses 0–2 | `n_write_fc` ↑, `n_unique_write_addr` ↑ |
| `off-schedule` | `historian-1` drops its 30 s sweep for irregular 1–5 s polling (same request budget) | `poll_gap_cv` ↓ (30 s sweep leaves pool) |
| `rogue-master` | stealthy 5th client polling `plc-01` every 10 s (~6 req/min, no writes) | persistent `n_masters = 5` without writes |
| `exception-storm` | address/FC recon probes (~4.3/min: invalid register reads + FC8/FC43) | `n_except` ↑, `n_other_fc` ↑ |
| `timing-drift` | gradual zero-mean HMI jitter ramp (0 → ±1.2 s) + creeping exceptions (mean rate unchanged) | slow drift in `poll_gap_cv` & `n_except` |
| `recon` | `just recon`-style sweep: one master (`scada-1`) probes every PLC in turn for ~3 s, repeating across the episode (2B/0E device id, FC 0x07/0x0B/0x11/0x16/0x17/0x18, FC 08 echo/other, unit-id sweep 0/1/2/255, out-of-range read, over-long write, unknown FC) | `n_except` ↑, `n_other_fc` ↑ |
| `plc-restart` | plc-03 cold restarts once at the scenario midpoint (8 s gap for every assigned poller) on top of normal fleet traffic | short local `n_req` / availability dip |

### Passive sensor (Zeek + icsnpp-modbus) and the live Tier-1 detector

The sensor never touches the OT data plane: `ot-switch` copies every frame
received on a mirrored **endpoint** port (not an `ot-fw` port) to the mirror
port, and the sensor's `eth1` has no IP **and** a clsact egress drop — a
compromised sensor cannot inject or answer anything on the tap (it can only
listen; management `eth0` is unaffected). Zeek's built-in Modbus parser plus
the vendored `cisagov/icsnpp-modbus` scripts (see `icsnpp/PROVENANCE.md`)
dissect it into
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
history. After the zone re-addressing, retrain with `just train-baseline`
on fresh normal traffic before using `just detect --baseline`; older
per-IP baselines do not describe the supervisory/operator addresses.
Alternatively, learn **live** from the first `--warmup` minutes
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
them plus the generator's (incl. the PLC behaviour flags on every exec
line), the PLC server's, the detectors' and the benchmark's.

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
