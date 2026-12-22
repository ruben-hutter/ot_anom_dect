#!/usr/bin/env python3
"""Fleet definition + topology generator: the lab's single source of truth.

Emits clab-ot-anom.clab.yml (deployed by containerlab and the VS Code
Containerlab extension) and prints the node facts the justfile loops over —
no node name or per-PLC profile is hardcoded twice. 18 containers: 10 PLCs with
individual heated-loop process profiles, 4 pollers (hmi-1/hmi-2 2 s / 3 s
over half the fleet each, scada-1 5 s over all PLCs, historian-1 30 s
FC4-only), 2 op consoles — all wired to an `ot-switch` (a linux bridge +
tc-mirred port mirror) — plus a passive Zeek `sensor` watching the mirror.
The OT plane carries Modbus only (each PLC binds to its OT address) and no
node routes between the OT plane and the mgmt network.
Pollers start on demand; PLC sims auto-start via the topology's exec lines
at deploy; the sensor's Zeek starts via its image CMD.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

IMAGE = "ot-anom-node:latest"
SENSOR_IMAGE = "ot-anom-sensor:latest"
TOPOLOGY = Path(__file__).parent / "clab-ot-anom.clab.yml"
BINDS = ["./modbus:/opt/modbus:ro", "./gen_topology.py:/opt/gen_topology.py:ro"]

# --- PLC process profiles (units: tenths of °C; see modbus/server.py flags) ---
# Constraint checked by --selftest: ambient + heat_gain/loss (max attainable PV)
# must exceed sp + hysteresis, else the heater never cycles.
PLCS: dict[str, dict] = {
    "plc-01": dict(ambient=200, sp=250, heat_gain=3, loss=0.02, hysteresis=10, noise=2, tick=1.0, registers=1000),  # the classic
    "plc-02": dict(ambient=180, sp=210, heat_gain=2, loss=0.03, hysteresis=8, noise=1, tick=1.0, registers=500),   # cool room, weak heater
    "plc-03": dict(ambient=320, sp=300, heat_gain=4, loss=0.02, hysteresis=12, noise=3, tick=1.0, registers=1000),  # hot process
    "plc-04": dict(ambient=220, sp=280, heat_gain=3, loss=0.015, hysteresis=10, noise=2, tick=0.5, registers=2000),  # fast 2 Hz loop
    "plc-05": dict(ambient=190, sp=240, heat_gain=2, loss=0.03, hysteresis=6, noise=1, tick=1.0, registers=500),   # tight thermostat band
    "plc-06": dict(ambient=210, sp=260, heat_gain=3, loss=0.02, hysteresis=10, noise=2, tick=1.0, registers=1000),
    "plc-07": dict(ambient=280, sp=320, heat_gain=5, loss=0.01, hysteresis=15, noise=4, tick=2.0, registers=1000),  # big slow heater
    "plc-08": dict(ambient=200, sp=230, heat_gain=2, loss=0.02, hysteresis=10, noise=2, tick=1.0, registers=1000),
    "plc-09": dict(ambient=230, sp=270, heat_gain=3, loss=0.025, hysteresis=9, noise=2, tick=1.0, registers=1500),
    "plc-10": dict(ambient=170, sp=200, heat_gain=2, loss=0.05, hysteresis=5, noise=1, tick=0.5, registers=400),   # struggling freezer
}

# --- pollers (master.py): scan period s, FC3 setpoint check every Nth cycle
# (0 = never), target PLCs of the scan loop ---
MASTERS: dict[str, dict] = {
    "hmi-1": dict(interval=2.0, fc3_every=10,
                  targets=["plc-01", "plc-02", "plc-03", "plc-04", "plc-05"]),
    "hmi-2": dict(interval=3.0, fc3_every=10,
                  targets=["plc-06", "plc-07", "plc-08", "plc-09", "plc-10"]),
    "scada-1": dict(interval=5.0, fc3_every=5, targets=list(PLCS)),
    "historian-1": dict(interval=30.0, fc3_every=0, targets=list(PLCS)),
}

OPS = ["op-1", "op-2"]

# --- OT data plane (separate from the containerlab mgmt network) -------------
# Every OT device gets a second link into `ot-switch`, a linux bridge node.
# It also hosts the SPAN: ingress traffic on every OT-device port is mirrored
# to the sensor's port. The sensor sees the mirrored copies but holds NO IP on
# this network — a passive tap.
OT_SUBNET = "172.31.100"          # OT data plane prefix (mgmt is 172.27.100)
OT_PLC_IP = f"{OT_SUBNET}.{{101 + i}}"   # per-PLC static ip (i = fleet index)
OT_MASTER_IP = f"{OT_SUBNET}.{{11 + i}}"  # per-poller static ip (i = master index)
OT_SWITCH = "ot-switch"
SENSOR = "sensor"
OT_MASK = 24
# Per network namespace: the dual-homed OT nodes and the switch never route
# between the mgmt network and the OT plane (bridging needs no forwarding).
NO_FORWARD = "echo 0 > /proc/sys/net/ipv4/ip_forward"

# "all" = every fleet node (OT devices + sensor); "containers" additionally
# counts the ot-switch, i.e. everything `clab dep` starts (the `just up` count).
KINDS = {"plc": list(PLCS), "master": list(MASTERS), "op": OPS,
         "sensor": [SENSOR],
         "all": list(PLCS) + list(MASTERS) + OPS + [SENSOR],
         "containers": list(PLCS) + list(MASTERS) + OPS + [SENSOR, OT_SWITCH]}


def ot_ip(node: str) -> str:
    """Static OT data-plane IP of a PLC/poller/op node (mirrors simulate.py)."""
    if node in PLCS:
        return f"{OT_SUBNET}.{101 + list(PLCS).index(node)}"
    if node in MASTERS:
        return f"{OT_SUBNET}.{11 + list(MASTERS).index(node)}"
    if node in OPS:
        return f"{OT_SUBNET}.{31 + OPS.index(node)}"
    raise KeyError(node)


def ot_node_cmd(name: str) -> str:
    """Exec-line prefix shared by every OT device (PLC/poller/op): bring up
    eth1 on the OT data plane and switch off IPv4 forwarding, so the
    dual-homed node cannot route between the mgmt network and the OT plane."""
    return f"ip addr add {ot_ip(name)}/{OT_MASK} dev eth1 && {NO_FORWARD}"


def server_cmd(name: str) -> str:
    """Full server.py command line for one PLC (the YAML exec line runs it).
    The slave binds to the PLC's OT address only: Modbus never leaves the OT
    plane, so the mgmt network cannot reach a PLC behind the SPAN's back."""
    p = PLCS[name]
    return (
        f"{ot_node_cmd(name)} && "
        f"python3 /opt/modbus/server.py --name {name} --bind {ot_ip(name)}"
        f" --ambient {p['ambient']} --sp {p['sp']}"
        f" --heat-gain {p['heat_gain']:g} --loss {p['loss']:g}"
        f" --hysteresis {p['hysteresis']} --noise {p['noise']}"
        f" --tick {p['tick']:g} --registers {p['registers']}"
        " >/tmp/modbus-server.log 2>&1 &"
    )


def switch_setup_cmd() -> str:
    """Bridge + SPAN setup the ot-switch runs at deploy (topology exec).

    Ports eth1..eth16 = OT devices (PLC/poller/op); eth18 = sensor tap, NOT
    bridged (a pure mirror destination; the sensor holds no OT IP).
    SPAN = a clsact ingress mirror on EVERY OT port: each frame a device sends
    into the switch is duplicated to the sensor port, so Zeek sees both
    directions of every conversation. (A mirror on br0's egress does NOT work:
    forwarded frames never traverse the bridge device's own egress qdisc.)

    The switch never routes either (ip_forward off): mgmt and the OT plane
    stay separate L3 domains on it, like a real OT access switch.

    NOTE: no ": " may appear in this string — containerlab parses the exec
    line as a plain YAML scalar.
    """
    ot_ports = " ".join(f"eth{1 + i}" for i in range(len(list(PLCS) + list(MASTERS) + OPS)))
    return (
        "ip link add br0 type bridge && "
        f"for p in {ot_ports}; do ip link set $p master br0; done && "
        "ip link set br0 up && "
        f"for p in {ot_ports}; do tc qdisc add dev $p clsact && "
        "tc filter add dev $p ingress pref 1 matchall "
        "action mirred egress mirror dev eth18; done && "
        f"{NO_FORWARD} && "
        "echo ot-switch-bridge-up-SPAN-to-sensor-active"
    )


def emit_yaml() -> str:
    lines = [
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "# Fleet: 10 PLCs (individual process profiles) + 4 pollers (HMI/HMI/SCADA/",
        "# historian) + 2 operator consoles = 16 OT devices, all dual-homed: eth0",
        "# mgmt (SSH/just) + eth1 OT data plane through ot-switch. ot-switch SPANs",
        "# every OT port's ingress to the passive Zeek sensor (no sensor OT IP).",
        "# PLCs serve Modbus on their OT address only and nothing forwards between",
        "# mgmt and the OT plane, so the SPAN sees every Modbus byte.",
        "# Deploying also starts every PLC sim (exec lines); the sensor's Zeek runs",
        "# from its image CMD. Pollers start via `just run`.",
        "name: ot-anom",
        "",
        "# Pinned subnet so the lab doesn't collide with other docker networks on",
        "# this host (the containerlab default 172.20.20.0/24 overlapped one).",
        "mgmt:",
        "  network: ot-anom-mgmt",
        "  ipv4-subnet: 172.27.100.0/24",
        "  ipv6-subnet: 3fff:172:27:100::/64",
        "",
        "topology:",
        "  nodes:",
    ]
    for name in PLCS:
        lines += [
            f"    # PLC with its own process profile (generator: PLCS['{name}'])",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in BINDS],
            "      exec:",
            f'        - sh -c "{server_cmd(name)}"',
        ]
    for name, m in MASTERS.items():
        role = "site SCADA" if name.startswith("scada") else (
            "historian" if name.startswith("historian") else "HMI")
        lines += [
            f"    # {role} poller: every {m['interval']:g}s over {len(m['targets'])} PLCs"
            f" (generator: MASTERS['{name}'])",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in BINDS],
            "      exec:",
            f'        - sh -c "{ot_node_cmd(name)}"',
        ]
    for name in OPS:
        lines += [
            f"    # operator console (op.py on demand, `just sp`)",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in BINDS],
            "      exec:",
            f'        - sh -c "{ot_node_cmd(name)}"',
        ]
    # OT data-plane switch: bridge + static mirror towards the sensor port.
    # The topology exec configures the bridge and mirrors at deploy.
    lines += [
        "    # OT data-plane switch: L2 bridge for all eth1 links; tc mirred",
        "    # mirrors every OT port's ingress to the sensor port (SPAN). See",
        "    # switch_setup_cmd() in the generator.",
        f"    {OT_SWITCH}:",
        "      kind: linux",
        f"      image: {IMAGE}",
        "      exec:",
        f'        - sh -c "{switch_setup_cmd()}"',
    ]
    lines += [
        "    # passive Zeek sensor: icsnpp-modbus dissection of the SPAN'd OT",
        "    # traffic; no IP on the OT plane (eth1 stays addressless) and no",
        "    # forwarding either. Logs to /var/log/zeek (host bind: data/sensor-logs).",
        f"    {SENSOR}:",
        "      kind: linux",
        f"      image: {SENSOR_IMAGE}",
        "      binds:",
        "        - ./data/sensor-logs:/var/log/zeek",
        "      exec:",
        f'        - sh -c "{NO_FORWARD}"',
    ]
    lines += ["  links:"]
    # every OT device: eth1 into the switch
    for name in list(PLCS) + list(MASTERS) + OPS:
        port = 1 + (list(PLCS) + list(MASTERS) + OPS).index(name)
        lines += [f'    - endpoints: ["{OT_SWITCH}:eth{port}", "{name}:eth1"]']
    # sensor: its own port (highest)
    sensor_port = 1 + len(list(PLCS) + list(MASTERS) + OPS) + 1
    lines += [f'    - endpoints: ["{OT_SWITCH}:eth{sensor_port}", "{SENSOR}:eth1"]']
    return "\n".join(lines) + "\n"


def selftest() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and cond

    total = len(KINDS["all"])
    check(10 <= total <= 20, f"fleet size {total} in 10..20")
    for mname, m in MASTERS.items():
        check(all(t in PLCS for t in m["targets"]),
              f"{mname} targets all exist ({len(m['targets'])} PLCs)")
    check(len(KINDS["plc"]) + len(KINDS["master"]) + len(KINDS["op"])
          + len(KINDS["sensor"]) == total,
          "node kinds partition the fleet")
    for pname, p in PLCS.items():
        max_pv = p["ambient"] + p["heat_gain"] / p["loss"]
        check(max_pv > p["sp"] + p["hysteresis"] + 3,
              f"{pname} can reach setpoint (max PV {max_pv:.0f} > SP+hyst+noise {p['sp'] + p['hysteresis'] + 3})")
    covered = {t for m in MASTERS.values() for t in m["targets"]}
    check(covered == set(PLCS), "every PLC is polled by at least one poller")
    # OT data-plane sanity: unique IPs, sensor not addressed, links coherent
    ot_nodes = list(PLCS) + list(MASTERS) + OPS
    ips = [ot_ip(n) for n in ot_nodes]
    check(len(set(ips)) == len(ips), f"OT data-plane IPs unique ({len(ips)} nodes)")
    check(all(ip.startswith(OT_SUBNET + ".") for ip in ips),
          "OT IPs on the OT subnet")
    yaml = emit_yaml()
    n_links = yaml.count("    - endpoints:")
    check(n_links == len(ot_nodes) + 1,
          f"topology wires {len(ot_nodes)} OT devices + sensor via {n_links} links")
    check(f"{SENSOR}:eth1" in yaml, "sensor hangs off the OT switch (eth1)")
    check(ot_ip("plc-01").startswith(OT_SUBNET) and ot_ip("plc-01").endswith("101"),
          "OT IPs match simulate.py's numbering")
    # mgmt stays management-only: Modbus is served on the OT address and no
    # dual-homed node (nor the switch) routes between its two interfaces
    check(all(f"--bind {ot_ip(p)}" in server_cmd(p) for p in PLCS),
          "every PLC serves Modbus on its OT data-plane IP only")
    check("0.0.0.0" not in yaml, "no exec line listens on all interfaces")
    ot_execs = [server_cmd(p) for p in PLCS] + [ot_node_cmd(n) for n in list(MASTERS) + OPS]
    check(all(NO_FORWARD in c for c in ot_execs),
          f"ip_forward off in every OT device exec line ({len(ot_execs)})")
    check(yaml.count(NO_FORWARD) == len(KINDS["containers"]),
          f"ip_forward off in all {len(KINDS['containers'])} containers (OT devices, switch, sensor)")
    check(len(KINDS["containers"]) == total + 1 and OT_SWITCH in KINDS["containers"]
          and OT_SWITCH not in KINDS["all"],
          f"{len(KINDS['containers'])} containers = {total} nodes + {OT_SWITCH}")
    print(f"fleet: {len(PLCS)} PLCs + {len(MASTERS)} pollers + {len(OPS)} op consoles "
          f"+ 1 sensor = {total} nodes (OT plane {OT_SUBNET}.0/24); "
          f"{len(KINDS['containers'])} containers incl. {OT_SWITCH}")
    return 0 if ok else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="ot-anom fleet generator (see module docstring)")
    ap.add_argument("--out", metavar="FILE", help="write clab YAML here")
    ap.add_argument("--names", choices=KINDS, help="print node names of a kind")
    ap.add_argument("--masters", action="store_true",
                    help="print name|interval|targets lines (justfile poller loops)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if args.names:
        print(" ".join(KINDS[args.names]))
    for name, m in MASTERS.items():
        if args.masters:
            print(f"{name}|{m['interval']:g}|{','.join(m['targets'])}")
    if args.out:
        Path(args.out).write_text(emit_yaml())
        print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
