#!/usr/bin/env python3
"""Fleet definition + topology/policy generator: the lab's source of truth.

Emits clab-ot-anom.clab.yml and fw/nftables.conf, and prints node facts for
justfile loops. The 19 containers are 16 OT devices, a VLAN-aware ot-switch,
a stateful ot-fw, and a passive Zeek sensor. OT devices are dual-homed: eth0
is management-only and eth1 is in one of three OT zones. PLCs bind Modbus to
their OT address and enforce their trusted-master/write lists; ot-fw permits
only the generated master->PLC matrix between zones. No node routes between
management and OT, and no firewall rule performs NAT.

Pollers start on demand; PLC sims, switch configuration, firewall rules, and
Zeek start at deploy. Never hand-edit either generated output: change this
file and run `just topology`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

IMAGE = "ot-anom-node:latest"
SENSOR_IMAGE = "ot-anom-sensor:latest"
TOPOLOGY = Path(__file__).parent / "clab-ot-anom.clab.yml"
FW_RULES = Path(__file__).parent / "fw" / "nftables.conf"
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

# --- pollers (master.py): scan period s, FC3 setpoint check every Nth cycle ---
MASTERS: dict[str, dict] = {
    "hmi-1": dict(interval=2.0, fc3_every=10,
                  targets=["plc-01", "plc-02", "plc-03", "plc-04", "plc-05"]),
    "hmi-2": dict(interval=3.0, fc3_every=10,
                  targets=["plc-06", "plc-07", "plc-08", "plc-09", "plc-10"]),
    "scada-1": dict(interval=5.0, fc3_every=5, targets=list(PLCS)),
    "historian-1": dict(interval=30.0, fc3_every=0, targets=list(PLCS)),
}

OPS = ["op-1", "op-2"]

# --- Purdue-style OT zones; VLAN id is the third IP octet --------------------
# HMIs remain beside their PLCs in field. Only supervisory and operator traffic
# crosses ot-fw. eth0 on every node remains the pinned containerlab mgmt net.
ZONES: dict[str, dict] = {
    "field": dict(vlan=100, prefix="172.31.100", fw_ip="172.31.100.1", fw_interface="eth1"),
    "supervisory": dict(vlan=101, prefix="172.31.101", fw_ip="172.31.101.1", fw_interface="eth2"),
    "operators": dict(vlan=102, prefix="172.31.102", fw_ip="172.31.102.1", fw_interface="eth3"),
}
OT_SUBNET = ZONES["field"]["prefix"]  # backwards-compatible field/PLC prefix
OT_MASK = 24
OT_SWITCH = "ot-switch"
OT_FW = "ot-fw"
SENSOR = "sensor"
OT_DEVICES = list(PLCS) + list(MASTERS) + OPS

# Per network namespace: nothing except ot-fw may forward IPv4 packets.
NO_FORWARD = "echo 0 > /proc/sys/net/ipv4/ip_forward"
ENABLE_FORWARD = "echo 1 > /proc/sys/net/ipv4/ip_forward"

# "all" = fleet nodes (OT devices + sensor); "containers" additionally counts
# the switch and firewall, i.e. everything `clab dep` starts.
KINDS = {"plc": list(PLCS), "master": list(MASTERS), "op": OPS,
         "sensor": [SENSOR],
         "all": OT_DEVICES + [SENSOR],
         "containers": OT_DEVICES + [SENSOR, OT_SWITCH, OT_FW]}


def node_zone(name: str) -> str:
    """Return the OT zone containing an endpoint (not ot-fw, which spans all)."""
    if name in PLCS or name in ("hmi-1", "hmi-2"):
        return "field"
    if name in ("scada-1", "historian-1"):
        return "supervisory"
    if name in OPS:
        return "operators"
    raise KeyError(name)


def zone_subnet(zone: str) -> str:
    return f"{ZONES[zone]['prefix']}.0/{OT_MASK}"


def ot_ip(node: str) -> str:
    """Static OT data-plane IP of a PLC/poller/op (mirrors simulate.py)."""
    zone = node_zone(node)
    prefix = ZONES[zone]["prefix"]
    if node in PLCS:
        return f"{prefix}.{101 + list(PLCS).index(node)}"
    if node in MASTERS:
        zone_masters = [n for n in MASTERS if node_zone(n) == zone]
        return f"{prefix}.{11 + zone_masters.index(node)}"
    if node in OPS:
        return f"{prefix}.{31 + OPS.index(node)}"
    raise KeyError(node)


def route_cmds(name: str) -> list[str]:
    """Routes to other OT zones only; never shadow the eth0 mgmt default."""
    own = node_zone(name)
    return [
        f"ip route add {zone_subnet(zone)} via {ZONES[own]['fw_ip']} dev eth1"
        for zone in ZONES if zone != own
    ]


def ot_node_cmd(name: str) -> str:
    """Bring up an OT endpoint, disable forwarding, and install zone routes."""
    parts = [f"ip addr add {ot_ip(name)}/{OT_MASK} dev eth1",
             "ip link set eth1 up", NO_FORWARD, *route_cmds(name)]
    return " && ".join(parts)


def trusted_masters(plc: str) -> list[str]:
    return [name for name, m in MASTERS.items() if plc in m["targets"]]


def plc_trusted_ips(plc: str) -> list[str]:
    return [ot_ip(name) for name in trusted_masters(plc) + OPS]


def plc_writer_ips() -> list[str]:
    return [ot_ip(name) for name in OPS]


def server_cmd(name: str) -> str:
    """Auto-start one PLC with its process and device-level security policy."""
    p = PLCS[name]
    return (
        f"{ot_node_cmd(name)} && "
        f"python3 /opt/modbus/server.py --name {name} --bind {ot_ip(name)}"
        f" --trusted {','.join(plc_trusted_ips(name))}"
        f" --writers {','.join(plc_writer_ips())}"
        f" --ambient {p['ambient']} --sp {p['sp']}"
        f" --heat-gain {p['heat_gain']:g} --loss {p['loss']:g}"
        f" --hysteresis {p['hysteresis']} --noise {p['noise']}"
        f" --tick {p['tick']:g} --registers {p['registers']}"
        " >/tmp/modbus-server.log 2>&1 &"
    )


def switch_port_vlans() -> list[tuple[int, int]]:
    """Access-port PVIDs: 16 endpoints, then ot-fw's three zone interfaces."""
    ports = [(1 + i, ZONES[node_zone(name)]["vlan"])
             for i, name in enumerate(OT_DEVICES)]
    ports += [(1 + len(OT_DEVICES) + i, zone["vlan"])
              for i, zone in enumerate(ZONES.values())]
    return ports


def sensor_switch_port() -> int:
    # The port immediately after the 16 endpoints + 3 firewall access ports.
    return len(OT_DEVICES) + len(ZONES) + 1


def switch_setup_cmd() -> str:
    """Configure VLAN access ports and endpoint-only ingress SPAN on ot-switch.

    eth1..eth16 are endpoints, eth17..eth19 are ot-fw access ports, and eth20
    is the unbridged sensor mirror destination. Mirroring only endpoint ingress
    preserves each Modbus request/response exactly once: forwarded copies on
    ot-fw's ports are deliberately not mirrored. There must be no ": " in this
    plain-YAML exec string.
    """
    ports = switch_port_vlans()
    ot_ports = " ".join(f"eth{port}" for port, _vlan in ports[:len(OT_DEVICES)])
    bridge_ports = " ".join(f"eth{port}" for port, _vlan in ports)
    # Expand port/vlan pairs in Python: containerlab's YAML parser rejects
    # shell ${...} parameter expansion inside these exec scalars.
    vlan_cmds = " && ".join(
        f"bridge vlan add dev eth{port} vid {vlan} pvid untagged && "
        f"bridge vlan del dev eth{port} vid 1" for port, vlan in ports)
    return (
        "set -e; ip link add br0 type bridge && "
        "ip link set dev br0 type bridge vlan_filtering 1 && "
        f"for p in {bridge_ports}; do ip link set $p master br0; ip link set $p up; done && "
        f"ip link set br0 up && {vlan_cmds} && "
        f"for p in {ot_ports}; do tc qdisc add dev $p clsact && "
        f"tc filter add dev $p ingress pref 1 matchall action mirred egress mirror dev eth{sensor_switch_port()}; "
        f"done && {NO_FORWARD} && echo ot-switch-VLANs-and-endpoint-SPAN-active"
    )


def firewall_cmd() -> str:
    """Address ot-fw's three access interfaces and load the generated rules."""
    parts = []
    for zone in ZONES.values():
        parts += [f"ip addr add {zone['fw_ip']}/{OT_MASK} dev {zone['fw_interface']}",
                  f"ip link set {zone['fw_interface']} up"]
    parts += [ENABLE_FORWARD, "nft -f /opt/fw/nftables.conf"]
    return " && ".join(parts)


def firewall_allows() -> list[dict[str, str]]:
    """The complete Modbus L4 allow matrix, derived only from fleet policy.

    Intra-field HMI rules are included to make the generated file a literal
    traffic matrix, although those flows are switched and never reach ot-fw.
    """
    pairs = [(master, plc) for master, m in MASTERS.items() for plc in m["targets"]]
    pairs += [(op, plc) for op in OPS for plc in PLCS]
    return [
        {"src_name": src, "dst_name": dst,
         "src": ot_ip(src), "dst": ot_ip(dst),
         "iif": ZONES[node_zone(src)]["fw_interface"],
         "oif": ZONES[node_zone(dst)]["fw_interface"]}
        for src, dst in pairs
    ]


def emit_nftables() -> str:
    """Render a stateful, default-deny inter-zone policy with no NAT."""
    lines = [
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "# Allowed Modbus flows are exactly MASTERS.targets plus OPS -> all PLCS.",
        "# Same-zone rules document policy but are enforced at each PLC, not here.",
        "flush ruleset",
        "",
        "table inet ot_zones {",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "    ct state established,related accept",
    ]
    for rule in firewall_allows():
        lines.append(
            f"    # {rule['src_name']} -> {rule['dst_name']}\n"
            f"    iifname \"{rule['iif']}\" oifname \"{rule['oif']}\" "
            f"ip saddr {rule['src']} ip daddr {rule['dst']} "
            "tcp dport 502 ct state new accept"
        )
    ot_ifs = ", ".join(f'"{z["fw_interface"]}"' for z in ZONES.values())
    lines += [
        "    # Diagnostic echo between OT zones; management is never an OT interface.",
        f"    iifname {{ {ot_ifs} }} oifname {{ {ot_ifs} }} ip protocol icmp icmp type echo-request accept",
        "    # Count and log every denied inter-zone packet; default remains deny.",
        "    counter log prefix \"OT_FW_DROP \" drop",
        "  }",
        "}",
        "",
    ]
    return "\n".join(lines)


def emit_yaml() -> str:
    lines = [
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "# 16 OT devices in field/supervisory/operator VLANs, plus ot-switch,",
        "# stateful ot-fw, and a passive Zeek sensor = 19 containers. eth0 is the",
        "# pinned management network; eth1 (eth1-3 on ot-fw) is the OT data plane.",
        "# ot-switch mirrors endpoint ingress only, so routed traffic is seen once.",
        "# PLCs bind their OT address and enforce trusted masters + op-only writes.",
        "# ot-fw has no NAT and is the only container with IPv4 forwarding enabled.",
        "name: ot-anom",
        "",
        "# Pinned subnet so the lab doesn't collide with other docker networks.",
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
            f"    # field-zone PLC (generator: PLCS['{name}'])",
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
            f"    # {node_zone(name)}-zone {role}: every {m['interval']:g}s over "
            f"{len(m['targets'])} PLCs (generator: MASTERS['{name}'])",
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
            "    # operators-zone console (op.py on demand, `just sp`)",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in BINDS],
            "      exec:",
            f'        - sh -c "{ot_node_cmd(name)}"',
        ]
    lines += [
        "    # Managed L2 switch: one access VLAN per zone. Endpoint-only ingress",
        "    # SPAN sends each request/response to the sensor exactly once.",
        f"    {OT_SWITCH}:",
        "      kind: linux",
        f"      image: {IMAGE}",
        "      exec:",
        f'        - sh -c "{switch_setup_cmd()}"',
        "    # The sole inter-zone router: stateful nftables, explicit Modbus",
        "    # allows, default deny, no NAT. Rules are generated in fw/nftables.conf.",
        f"    {OT_FW}:",
        "      kind: linux",
        f"      image: {IMAGE}",
        "      binds:",
        "        - ./fw:/opt/fw:ro",
        "      exec:",
        f'        - sh -c "{firewall_cmd()}"',
        "    # Passive Zeek sensor: no OT IP; eth1 is a pure mirror destination.",
        f"    {SENSOR}:",
        "      kind: linux",
        f"      image: {SENSOR_IMAGE}",
        "      binds:",
        "        - ./data/sensor-logs:/var/log/zeek",
        "      exec:",
        f'        - sh -c "{NO_FORWARD}"',
        "  links:",
    ]
    for i, name in enumerate(OT_DEVICES, start=1):
        lines += [f'    - endpoints: ["{OT_SWITCH}:eth{i}", "{name}:eth1"]']
    for i, zone in enumerate(ZONES.values(), start=1 + len(OT_DEVICES)):
        lines += [f'    - endpoints: ["{OT_SWITCH}:eth{i}", "{OT_FW}:{zone["fw_interface"]}"]']
    lines += [f'    - endpoints: ["{OT_SWITCH}:eth{sensor_switch_port()}", "{SENSOR}:eth1"]']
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
          + len(KINDS["sensor"]) == total, "node kinds partition the fleet")
    for pname, p in PLCS.items():
        max_pv = p["ambient"] + p["heat_gain"] / p["loss"]
        check(max_pv > p["sp"] + p["hysteresis"] + 3,
              f"{pname} can reach setpoint (max PV {max_pv:.0f})")
    covered = {t for m in MASTERS.values() for t in m["targets"]}
    check(covered == set(PLCS), "every PLC is polled by at least one poller")

    # Addressing mirrors the offline simulator exactly.
    import simulate
    ips = [ot_ip(n) for n in OT_DEVICES]
    check(len(set(ips)) == len(ips), f"OT data-plane IPs unique ({len(ips)} endpoints)")
    check(all(ot_ip(n).startswith(ZONES[node_zone(n)]["prefix"] + ".") for n in OT_DEVICES),
          "every endpoint address belongs to its zone")
    check({n: ot_ip(n) for n in MASTERS} == simulate.MASTER_IPS
          and {n: ot_ip(n) for n in PLCS} == simulate.PLC_IPS
          and ot_ip("op-1") == simulate.OP_IP and OT_SUBNET == simulate.SUBNET,
          "simulate.py SUBNET/MASTER_IPS/PLC_IPS/OP_IP mirror the generator")
    check(ot_ip("scada-1") == "172.31.101.11"
          and ot_ip("historian-1") == "172.31.101.12"
          and ot_ip("op-1") == "172.31.102.31"
          and ot_ip("op-2") == "172.31.102.32",
          "supervisory and operator re-addressing is stable")

    # Every endpoint has exactly the routes to the other zones via its local GW.
    for name in OT_DEVICES:
        own = node_zone(name)
        expected = [zone_subnet(z) for z in ZONES if z != own]
        cmds = route_cmds(name)
        check(len(cmds) == 2
              and all(any(zone_subnet(z) in c and f"via {ZONES[own]['fw_ip']}" in c
                          for c in cmds) for z in ZONES if z != own)
              and all(not any(zone_subnet(z) in c for c in cmds) for z in [own])
              and all("default" not in c for c in cmds),
              f"{name} routes only {', '.join(expected)} via {ZONES[own]['fw_ip']}")

    # VLAN assignment and SPAN scope on every switch port.
    expected_ports = [(i, ZONES[node_zone(n)]["vlan"])
                      for i, n in enumerate(OT_DEVICES, start=1)]
    expected_ports += [(17, 100), (18, 101), (19, 102)]
    sw_cmd = switch_setup_cmd()
    check(switch_port_vlans() == expected_ports and sensor_switch_port() == 20,
          "VLAN per endpoint/firewall port; sensor is eth20")
    check("vlan_filtering 1" in sw_cmd
          and all(f"bridge vlan add dev eth{port} vid {vlan} pvid untagged" in sw_cmd
                  and f"bridge vlan del dev eth{port} vid 1" in sw_cmd
                  for port, vlan in expected_ports)
          and "${" not in sw_cmd,
          "switch enables VLAN filtering, sets access PVIDs, drops default vid 1")
    mirror_match = re.search(r"for p in (eth1(?: eth\d+)+); do tc qdisc", sw_cmd)
    mirrored = mirror_match.group(1).split() if mirror_match else []
    check(mirrored == [f"eth{i}" for i in range(1, 17)]
          and not {"eth17", "eth18", "eth19"} & set(mirrored),
          "SPAN mirrors all 16 endpoint ports and no firewall port")
    check(f"egress mirror dev eth{sensor_switch_port()}" in sw_cmd
          and f"ip link set eth{sensor_switch_port()} master" not in sw_cmd,
          "sensor port is a mirror destination, not a bridge port")

    # Parse back the generated Modbus allow lines: no missing or extra flows.
    nft = emit_nftables()
    pattern = re.compile(
        r'^    iifname "(eth\d)" oifname "(eth\d)" ip saddr (\S+) ip daddr (\S+) '
        r'tcp dport 502 ct state new accept$', re.MULTILINE)
    actual = [(m.group(1), m.group(2), m.group(3), m.group(4))
              for m in pattern.finditer(nft)]
    expected = [(r["iif"], r["oif"], r["src"], r["dst"]) for r in firewall_allows()]
    expected_pairs = {(m, p) for m, cfg in MASTERS.items() for p in cfg["targets"]}
    expected_pairs |= {(op, p) for op in OPS for p in PLCS}
    check(actual == expected and len(actual) == len(set(actual)) == 50,
          "nftables contains each master->target and op->PLC allow exactly once (50)")
    check({(r["src_name"], r["dst_name"]) for r in firewall_allows()} == expected_pairs,
          "firewall rule matrix equals MASTERS/PLCS/OPS, with nothing else allowed")
    check("ct state established,related accept" in nft
          and "policy drop" in nft and "OT_FW_DROP " in nft
          and "counter log prefix" in nft and "icmp type echo-request accept" in nft,
          "firewall is stateful, default-deny, diagnostic, counted and logged")
    check(" nat " not in nft and "masquerade" not in nft and "dnat" not in nft,
          "firewall preserves inter-zone IP addresses (no NAT)")

    # Device trust and writer flags are likewise derived from the fleet matrix.
    for plc in PLCS:
        cmd = server_cmd(plc)
        trusted = re.search(r" --trusted ([^ ]+)", cmd)
        writers = re.search(r" --writers ([^ ]+)", cmd)
        check(trusted is not None and trusted.group(1).split(",") == plc_trusted_ips(plc)
              and writers is not None and writers.group(1).split(",") == plc_writer_ips()
              and set(plc_trusted_ips(plc)) == {ot_ip(m) for m in trusted_masters(plc)} | set(plc_writer_ips()),
              f"{plc} trust list = its masters + ops; writers = ops")

    yaml = emit_yaml()
    check(yaml.count("    - endpoints:") == len(OT_DEVICES) + len(ZONES) + 1,
          "topology wires 16 endpoints + 3 ot-fw interfaces + sensor (20 links)")
    check(all(f"--bind {ot_ip(p)}" in server_cmd(p) for p in PLCS)
          and "0.0.0.0" not in yaml, "every PLC serves Modbus on its OT address only")
    check(yaml.count(NO_FORWARD) == len(KINDS["containers"]) - 1
          and yaml.count(ENABLE_FORWARD) == 1 and ENABLE_FORWARD in firewall_cmd(),
          f"ip_forward off everywhere except {OT_FW}")
    check(len(KINDS["containers"]) == total + 2 == 19
          and {OT_SWITCH, OT_FW} <= set(KINDS["containers"]),
          "19 containers = 17 fleet nodes + ot-switch + ot-fw")
    exec_lines = [line for line in yaml.splitlines() if line.strip().startswith("- sh -c")]
    check(all('": "' not in line and ': "' not in line.split('- sh -c ', 1)[1] for line in exec_lines),
          "containerlab exec scalars contain no YAML-breaking colon-space")
    print(f"fleet: 10 PLCs + 4 pollers + 2 op consoles + sensor = {total} nodes; "
          f"19 containers incl. {OT_SWITCH} + {OT_FW}; zones="
          + ",".join(f"{z}:{zone_subnet(z)}" for z in ZONES))
    return 0 if ok else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="ot-anom fleet/topology/policy generator")
    ap.add_argument("--out", metavar="FILE", help="write clab YAML here")
    ap.add_argument("--fw-out", metavar="FILE",
                    help="write nftables rules here (default: fw/nftables.conf beside --out)")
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
        out = Path(args.out)
        out.write_text(emit_yaml())
        fw_out = Path(args.fw_out) if args.fw_out else out.parent / "fw" / "nftables.conf"
        fw_out.parent.mkdir(parents=True, exist_ok=True)
        fw_out.write_text(emit_nftables())
        print(f"wrote {out} and {fw_out}")


if __name__ == "__main__":
    main()
