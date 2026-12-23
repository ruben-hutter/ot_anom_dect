#!/usr/bin/env python3
"""Fleet definition + topology/policy generator: the lab's source of truth.

Emits clab-ot-anom.clab.yml, fw/nftables.conf, generated service configs in
fw/, and switch/setup.sh, and prints node facts for justfile loops. The 19
containers are 16 OT devices, a VLAN-aware ot-switch, a stateful ot-fw, and a
passive Zeek sensor. OT devices are dual-homed: eth0 is management-only and
eth1 is in one of three OT zones. PLCs bind Modbus to their OT address and
enforce their trusted-master/write lists; ot-fw permits only the generated
master->PLC matrix plus NTP to scada-1 between zones. No node routes between
management and OT, and no firewall rule performs NAT.

Pollers start on demand; PLC sims, switch configuration, firewall rules,
background OT services (NTP, SNMP, syslog, ICMP monitoring), and Zeek start
at deploy. Never hand-edit any generated output: change this file and run
`just topology`.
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
SWITCH_SETUP = Path(__file__).parent / "switch" / "setup.sh"
PORT_SECURITY_SETUP = Path(__file__).parent / "switch" / "port-security.sh"
BINDS = ["./modbus:/opt/modbus:ro", "./gen_topology.py:/opt/gen_topology.py:ro"]
SERVICE_BIND = "./services:/opt/services:ro"
FW_BIND = "./fw:/opt/fw:ro"

# --- background OT chatter (NTP, SNMP, syslog, ICMP) -----------------------
NTP_SERVER = "scada-1"
NTP_PORT = 123
SYSLOG_PORT = 514
SNMP_PORT = 161
SNMP_COMMUNITY = "public"
FW_LOG_GROUP = 1  # NFLOG group used by ot-fw's denied-packet log rule
SWITCH_SVI_IP = "172.31.101.2"
OT_MTU = 1500
BPDU_MAC = "01:80:c2:00:00:00"
RSTP_HELLO_S = 2
# Fixed infrastructure MAC addresses give the switch SVI and ot-fw zone ports
# a deterministic L2 identity (the switch never wants random container MACs).
INFRA_MACS = {
    "switch_svi": "02:aa:00:00:00:01",
    "fw_field": "02:aa:00:00:00:11",
    "fw_supervisory": "02:aa:00:00:00:12",
    "fw_operators": "02:aa:00:00:00:13",
}

# --- PLC device identity (Modbus 0x2B/0x0E Read Device Identification) ---
# Vendor/model/application are firmware facts read by modbus/server.py from
# here (like master.py reads ot_ip); the revision is the fleet-wide constant.
DEVICE_VENDOR = "Ot-Anom Labs"
DEVICE_MODEL = "Heated Loop Controller"
DEVICE_APP_NAME = "Heated Loop Controller"
DEVICE_REVISION = "1.4.2"

# --- PLC wire behaviour flags (passed on every PLC exec line) ----------------
PLC_UNIT_ID = 1            # only unit 1 answers; other unit ids are dropped
PLC_MAX_CLIENTS = 8        # simultaneous connections before refusing
PLC_IDLE_TIMEOUT = 120     # seconds without a request before closing
PLC_RESPONSE_DELAY_MS = 5  # scan-cycle style response delay (±2 ms jitter)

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

# --- Traffic dynamics shared by the live lab and simulate.py ----------------
# Times are seconds; shifts use each node's local wall clock. The restart MTBF
# is deliberately long for demos; `just plc-restart` provides an on-demand one.
DYNAMICS = {
    "stall_range_s": (0.15, 0.75),
    "plc_restart_mtbf_s": 72 * 3600.0,
    "plc_downtime_s": 8.0,
    "operator_shift_windows": (("06:00", "14:00"), ("14:00", "22:00")),
    "operator_write_mean_s": 600.0,  # per console, so two independent streams
    "sp_min": 180,
    "sp_max": 350,
    "sp_step": 40,
}

# --- pollers (master.py): period, reads, jitter, stalls and session MTBF ----
SESSION_MTBF_S = 4 * 3600.0
MASTERS: dict[str, dict] = {
    "hmi-1": dict(interval=2.0, fc3_every=10, jitter_s=0.03,
                  stall_p=0.01, stall_range_s=DYNAMICS["stall_range_s"],
                  mtbf_s=SESSION_MTBF_S,
                  targets=["plc-01", "plc-02", "plc-03", "plc-04", "plc-05"]),
    "hmi-2": dict(interval=3.0, fc3_every=10, jitter_s=0.03,
                  stall_p=0.01, stall_range_s=DYNAMICS["stall_range_s"],
                  mtbf_s=SESSION_MTBF_S,
                  targets=["plc-06", "plc-07", "plc-08", "plc-09", "plc-10"]),
    "scada-1": dict(interval=5.0, fc3_every=5, jitter_s=0.02,
                    stall_p=0.01, stall_range_s=DYNAMICS["stall_range_s"],
                    mtbf_s=SESSION_MTBF_S, targets=list(PLCS)),
    "historian-1": dict(interval=30.0, fc3_every=0, jitter_s=0.01,
                        stall_p=0.01, stall_range_s=DYNAMICS["stall_range_s"],
                        mtbf_s=SESSION_MTBF_S, targets=list(PLCS)),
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
# Source IPs of packets the switch/firewall themselves originate. Egress SPAN
# matches these L3 sources because L2 source-MAC matching would also mirror
# every inter-zone packet ot-fw forwards (the fw rewrites L2 src to its MAC).
INFRA_IPS = {
    "switch_svi": SWITCH_SVI_IP,
    "fw_field": ZONES["field"]["fw_ip"],
    "fw_supervisory": ZONES["supervisory"]["fw_ip"],
    "fw_operators": ZONES["operators"]["fw_ip"],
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

# OT data-plane interfaces are IPv4-only: disabling IPv6 per interface prevents
# link-local router-solicitation chatter without touching eth0's mgmt IPv6.
NO_OT_IPV6 = "echo 1 > /proc/sys/net/ipv6/conf/eth1/disable_ipv6"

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
    parts = [NO_OT_IPV6,
             f"ip addr add {ot_ip(name)}/{OT_MASK} dev eth1",
             "ip link set eth1 up", NO_FORWARD, *route_cmds(name)]
    return " && ".join(parts)


def trusted_masters(plc: str) -> list[str]:
    return [name for name, m in MASTERS.items() if plc in m["targets"]]


def plc_trusted_ips(plc: str) -> list[str]:
    return [ot_ip(name) for name in trusted_masters(plc) + OPS]


def plc_writer_ips() -> list[str]:
    return [ot_ip(name) for name in OPS]


# --- generated background service configs ---------------------------------

def ntp_clients() -> dict[str, str]:
    """Every OT endpoint except the scada-1 server itself, plus switch/fw."""
    clients = {name: ot_ip(name) for name in OT_DEVICES if name != NTP_SERVER}
    clients[OT_FW] = ZONES["supervisory"]["fw_ip"]
    clients[OT_SWITCH] = SWITCH_SVI_IP
    return clients


def ntp_allows() -> list[dict[str, str]]:
    """Literal NTP traffic matrix: each client -> scada-1 udp/123."""
    dst = NTP_SERVER
    dst_zone = node_zone(dst)
    flows = []
    for src, src_ip in ntp_clients().items():
        src_zone = "supervisory" if src in (OT_FW, OT_SWITCH) else node_zone(src)
        flows.append({
            "src_name": src, "dst_name": dst,
            "src": src_ip, "dst": ot_ip(dst),
            "iif": ZONES[src_zone]["fw_interface"],
            "oif": ZONES[dst_zone]["fw_interface"],
        })
    return flows


def service_configs() -> dict[str, str]:
    """Generated config texts for daemons that reference topology facts."""
    scada_ip = ot_ip(NTP_SERVER)
    fw_sup_ip = ZONES["supervisory"]["fw_ip"]
    allow = "\n".join(f"allow {zone_subnet(zone)}" for zone in ZONES)
    header = "# GENERATED by gen_topology.py — edit the generator, then `just topology`.\n"
    chrony = (
        header
        + "# scada-1 site time server: local stratum 8, query-only lab clock safety.\n"
        + f"bindaddress {scada_ip}\n"
        + f"port {NTP_PORT}\n"
        + "local stratum 8\n"
        + allow + "\n"
        + "driftfile /tmp/chrony.drift\n"
        + "pidfile /tmp/chronyd.pid\n"
        + "cmdport 0\n"
    )

    def snmpd(hostname: str, ip: str) -> str:
        return (
            header
            + f"# {hostname} SNMPv2c agent: OT address only, community {SNMP_COMMUNITY}, RO from {NTP_SERVER}.\n"
            + f"agentAddress udp:{ip}:{SNMP_PORT}\n"
            + f"rocommunity {SNMP_COMMUNITY} {scada_ip}\n"
            + f"sysName {hostname}\n"
            + "sysLocation ot-lab\n"
            + "sysContact ot-ops@example.invalid\n"
        )

    syslog = (
        header
        + "# scada-1 OT syslog collector (RFC 3164 over UDP).\n"
        + f"SYSLOG_SERVER={scada_ip}\n"
        + f"SYSLOG_PORT={SYSLOG_PORT}\n"
        + f"FW_LOG_GROUP={FW_LOG_GROUP}\n"
    )
    return {
        "chrony-server.conf": chrony,
        "snmpd-switch.conf": snmpd(OT_SWITCH, SWITCH_SVI_IP),
        "snmpd-fw.conf": snmpd(OT_FW, fw_sup_ip),
        "syslog.conf": syslog,
    }


def start_bg(role: str, args: str, logname: str) -> str:
    """Run one service via /opt/services/start.sh in the background."""
    return (f"(sh /opt/services/start.sh {role} {args} "
            f">/tmp/{logname}.log 2>&1 &)")


def endpoint_binds(name: str) -> list[str]:
    binds = BINDS + [SERVICE_BIND]
    if name == NTP_SERVER:
        binds.append(FW_BIND)
    return binds


def shift_windows_arg() -> str:
    """CLI representation shared by operator launchers and the simulator."""
    return ",".join(f"{start}-{end}"
                     for start, end in DYNAMICS["operator_shift_windows"])


def master_launch_fields(name: str, m: dict) -> list[str]:
    """Pipe-delimited fields consumed by the justfile poller loop."""
    stall_min, stall_max = m["stall_range_s"]
    return [name, f"{m['interval']:g}", ",".join(m["targets"]),
            str(m["fc3_every"]), f"{m['jitter_s']:g}", f"{m['stall_p']:g}",
            f"{stall_min:g}", f"{stall_max:g}", f"{m['mtbf_s']:g}"]


def operator_args() -> str:
    """Shift/setpoint flags passed to both independent operator consoles."""
    return (f"--targets {','.join(PLCS)}"
            f" --write-mean {DYNAMICS['operator_write_mean_s']:g}"
            f" --shift-windows {shift_windows_arg()}"
            f" --sp-min {DYNAMICS['sp_min']} --sp-max {DYNAMICS['sp_max']}"
            f" --sp-step {DYNAMICS['sp_step']}")


def server_cmd(name: str) -> str:
    """Auto-start one supervised PLC with process and device-level policy."""
    p = PLCS[name]
    modbus = (
        f"python3 /opt/modbus/server.py --name {name} --bind {ot_ip(name)}"
        f" --trusted {','.join(plc_trusted_ips(name))}"
        f" --writers {','.join(plc_writer_ips())}"
        f" --ambient {p['ambient']} --sp {p['sp']}"
        f" --heat-gain {p['heat_gain']:g} --loss {p['loss']:g}"
        f" --hysteresis {p['hysteresis']} --noise {p['noise']}"
        f" --tick {p['tick']:g} --registers {p['registers']}"
        f" --unit {PLC_UNIT_ID} --max-clients {PLC_MAX_CLIENTS}"
        f" --idle-timeout {PLC_IDLE_TIMEOUT}"
        f" --response-delay {PLC_RESPONSE_DELAY_MS}"
        f" --restart-mtbf {DYNAMICS['plc_restart_mtbf_s']:g}"
    )
    supervised = (f"sh /opt/modbus/supervise.sh {DYNAMICS['plc_downtime_s']:g} "
                  + modbus)
    return " && ".join([
        ot_node_cmd(name),
        start_bg("ntp-client", f"{ot_ip(NTP_SERVER)} {ot_ip(name)}", "ntp-client"),
        f"({supervised} >/tmp/modbus-server.log 2>&1 &)",
        "echo plc-ready",
    ])


def endpoint_cmd(name: str) -> str:
    """Bring up a poller/operator endpoint and its background OT services."""
    parts = [ot_node_cmd(name)]
    if name == NTP_SERVER:
        fw_sup_ip = ZONES["supervisory"]["fw_ip"]
        icmp_targets = [ot_ip(p) for p in PLCS] + [SWITCH_SVI_IP, fw_sup_ip]
        parts += [
            start_bg("ntp-server", "/opt/fw/chrony-server.conf", "chronyd"),
            start_bg("syslog-server", "/opt/fw/syslog.conf", "syslog-server"),
            start_bg("snmp-poller", f"{SWITCH_SVI_IP},{fw_sup_ip}", "snmp-poller"),
            start_bg("icmp-monitor", f"{ot_ip(name)} {','.join(icmp_targets)}",
                     "icmp-monitor"),
        ]
    else:
        parts.append(start_bg("ntp-client", f"{ot_ip(NTP_SERVER)} {ot_ip(name)}",
                              "ntp-client"))
    parts.append("echo endpoint-ready")
    return " && ".join(parts)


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


def port_security_script() -> str:
    """Learn one dynamic endpoint MAC, then reject every other source.

    The bridge learns the first unicast source before enforcement is installed,
    preserving VLAN/FDB behaviour. Enforcement uses nftables' bridge pre-routing
    hook, independently of the terminal tc mirror action. One process runs per
    endpoint port; firewall and sensor ports never run it. Emitted as explicit
    lines so a backslash-newline never collapses inside a Python literal.
    """
    lines = [
        "#!/bin/sh",
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "set -eu",
        "port=${1:?endpoint switch port required}",
        "mac=",
        'while [ -z "$mac" ]; do',
        '  mac=$(bridge fdb show dev "$port" | awk \'',
        "    $0 ~ /master br0/ && $0 !~ /(self|permanent|static|router)/ &&",
        "    $1 ~ /^[[:xdigit:]][02468ace]:/ {print $1; exit}')",
        '  [ -n "$mac" ] || sleep 0.05',
        "done",
        'nft add rule bridge ot_port_security prerouting iifname "$port" \\',
        '  ether saddr != "$mac" counter drop',
        'printf \'%s\\n\' "$mac" > "/tmp/port-security-$port.mac"',
        'printf \'sticky MAC %s locked on %s\\n\' "$mac" "$port"',
    ]
    return "\n".join(lines) + "\n"


def sensor_cmd() -> str:
    """Receive-only tap: no OT address and an unconditional egress drop."""
    return " && ".join([
        NO_FORWARD,
        "ip link set eth1 up",
        "tc qdisc add dev eth1 clsact",
        "tc filter add dev eth1 egress pref 1 matchall action drop",
        "echo sensor-receive-only",
    ])


def switch_setup_script() -> str:
    """Generated /opt/switch/setup.sh: VLANs, SVI, SPAN, and switch services.

    eth1..eth16 are endpoints, eth17..eth19 are ot-fw access ports, and eth20
    is the unbridged sensor mirror destination. Endpoint ingress carries each
    endpoint-consumed/received packet exactly once; endpoint egress mirrors
    only packets whose IP source is infrastructure-owned (switch SVI + ot-fw's
    three zone addresses), so switch/fw-originated replies, syslog and NTP are
    visible without duplicating endpoint or routed endpoint-to-endpoint traffic.
    A separate non-IP egress rule mirrors infrastructure-originated RSTP BPDUs.
    mstpd owns STP in user space (kernel STP is not enabled) and edge ports go
    straight to forwarding; firewall ports remain unmirrored.
    """
    ports = switch_port_vlans()
    ot_ports = " ".join(f"eth{port}" for port, _vlan in ports[:len(OT_DEVICES)])
    bridge_ports = " ".join(f"eth{port}" for port, _vlan in ports)
    sensor_port = sensor_switch_port()
    sup_vlan = ZONES["supervisory"]["vlan"]
    lines = [
        "#!/bin/sh",
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "set -e",
        "ip link add br0 type bridge",
        f"ip link set dev br0 address {INFRA_MACS['switch_svi']}",
        "ip link set dev br0 type bridge vlan_filtering 1 stp_state 0",
        f"for p in {bridge_ports}; do ip link set $p master br0; "
        "echo 1 > /proc/sys/net/ipv6/conf/$p/disable_ipv6; ip link set $p up; done",
        f"echo 1 > /proc/sys/net/ipv6/conf/eth{sensor_port}/disable_ipv6",
        "echo 1 > /proc/sys/net/ipv6/conf/br0/disable_ipv6",
        "ip link set br0 up",
    ]
    for port, vlan in ports:
        lines += [
            f"bridge vlan add dev eth{port} vid {vlan} pvid untagged",
            f"bridge vlan del dev eth{port} vid 1",
        ]
    lines += [
        f"bridge vlan add dev br0 vid {sup_vlan} self",
        f"ip link add link br0 name br0.{sup_vlan} type vlan id {sup_vlan}",
        f"ip link set dev br0.{sup_vlan} address {INFRA_MACS['switch_svi']}",
        f"ip addr add {SWITCH_SVI_IP}/{OT_MASK} dev br0.{sup_vlan}",
        f"echo 1 > /proc/sys/net/ipv6/conf/br0.{sup_vlan}/disable_ipv6",
        f"ip link set br0.{sup_vlan} up",
        f"for p in {ot_ports}; do",
        "  tc qdisc add dev $p clsact",
        f"  tc filter add dev $p ingress pref 1 matchall "
        f"action mirred egress mirror dev eth{sensor_port}",
    ]
    pref = 1
    for src_ip in INFRA_IPS.values():
        lines.append(
            f"  tc filter add dev $p egress pref {pref} protocol ip flower src_ip {src_ip} "
            f"action mirred egress mirror dev eth{sensor_port}")
        pref += 1
    lines += [
        f"  tc filter add dev $p egress pref {pref} protocol all flower "
        f"dst_mac {BPDU_MAC} action mirred egress mirror dev eth{sensor_port}",
        "done",
        "# User-space RSTP: one bridge/root, direct endpoint edge ports, hello 2 s.",
        "mkdir -p /run/mstpd",
        "mstpd -d -v 2 >/tmp/mstpd.log 2>&1 &",
        "rstp_tries=0",
        "until mstpctl addbridge br0 2>/dev/null; do",
        "  rstp_tries=$((rstp_tries + 1))",
        "  if [ $rstp_tries -ge 50 ]; then cat /tmp/mstpd.log >&2; exit 1; fi",
        "  sleep 0.05",
        "done",
        "mstpctl setforcevers br0 rstp",
        f"mstpctl sethello br0 {RSTP_HELLO_S}",
        "mstpctl settreeprio br0 0 0",
        f"for p in {bridge_ports}; do",
        "  mstpctl setportadminedge br0 $p yes",
        "  mstpctl setportp2p br0 $p yes",
        "done",
        "# Learn the first endpoint MAC independently on each endpoint port.",
        "nft add table bridge ot_port_security",
        "nft add chain bridge ot_port_security prerouting "
        "'{ type filter hook prerouting priority -300; policy accept; }'",
        f"for p in {ot_ports}; do",
        '  sh /opt/switch/port-security.sh "$p" >"/tmp/port-security-$p.log" 2>&1 &',
        "done",
        NO_FORWARD,
        start_bg("ntp-client", f"{ot_ip(NTP_SERVER)} {SWITCH_SVI_IP}", "ntp-client"),
        start_bg("snmp-agent", "/opt/fw/snmpd-switch.conf", "snmpd"),
        start_bg("syslog-client", f"switch {SWITCH_SVI_IP} {OT_SWITCH} /opt/fw/syslog.conf",
                 "syslog-client"),
        "echo ot-switch-VLANs-and-endpoint-SPAN-active",
    ]
    return "\n".join(lines) + "\n"


def firewall_cmd() -> str:
    """Address ot-fw's three access interfaces and load the generated rules."""
    parts = []
    for zone_key, zone in ZONES.items():
        iface = zone["fw_interface"]
        parts += [f"ip link set {iface} address {INFRA_MACS[f'fw_{zone_key}']}",
                  f"echo 1 > /proc/sys/net/ipv6/conf/{iface}/disable_ipv6",
                  f"ip addr add {zone['fw_ip']}/{OT_MASK} dev {iface}",
                  f"ip link set {iface} up"]
    fw_sup_ip = ZONES["supervisory"]["fw_ip"]
    parts += [
        ENABLE_FORWARD,
        "nft -f /opt/fw/nftables.conf",
        start_bg("ntp-client", f"{ot_ip(NTP_SERVER)} {fw_sup_ip}", "ntp-client"),
        start_bg("snmp-agent", "/opt/fw/snmpd-fw.conf", "snmpd"),
        start_bg("syslog-client", f"firewall {fw_sup_ip} {OT_FW} /opt/fw/syslog.conf",
                 "syslog-client"),
        "echo ot-fw-ready",
    ]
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
    """Render a stateful, default-deny inter-zone + firewall-input policy with no NAT."""
    scada_ip = ot_ip(NTP_SERVER)
    sup_if = ZONES["supervisory"]["fw_interface"]
    fw_sup_ip = ZONES["supervisory"]["fw_ip"]
    field_if = ZONES["field"]["fw_interface"]
    field_subnet = zone_subnet("field")
    lines = [
        "# GENERATED by gen_topology.py — edit the generator, then `just topology`.",
        "# Allowed Modbus flows are exactly MASTERS.targets plus OPS -> all PLCS.",
        "# Same-zone rules document policy but are enforced at each PLC, not here.",
        "# NTP allow class: every OT node/client -> site server scada-1 udp/123.",
        "flush ruleset",
        "",
        "table inet ot_zones {",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    iifname \"lo\" accept",
        "    # Management interface for containerlab / docker exec only.",
        "    iifname \"eth0\" accept",
        "    ct state established,related accept",
        f"    # {NTP_SERVER} -> {OT_FW} (SNMPv2c poll)",
        f"    iifname \"{sup_if}\" ip saddr {scada_ip} ip daddr {fw_sup_ip} udp dport {SNMP_PORT} accept",
        f"    # {NTP_SERVER} -> {OT_FW} (ICMP reachability monitor)",
        f"    iifname \"{sup_if}\" ip saddr {scada_ip} ip daddr {fw_sup_ip} ip protocol icmp icmp type echo-request accept",
        "    # Count and log every denied packet aimed at ot-fw itself; default remains deny.",
        f"    counter log prefix \"OT_FW_DROP \" group {FW_LOG_GROUP} snaplen 128 drop",
        "  }",
        "",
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
    for rule in ntp_allows():
        lines.append(
            f"    # {rule['src_name']} -> {rule['dst_name']} (NTP)\n"
            f"    iifname \"{rule['iif']}\" oifname \"{rule['oif']}\" "
            f"ip saddr {rule['src']} ip daddr {rule['dst']} "
            "udp dport 123 ct state new accept"
        )
    lines += [
        f"    # {NTP_SERVER} -> field zone (ICMP reachability monitor only; no cross-zone ping sweeps).",
        f"    iifname \"{sup_if}\" oifname \"{field_if}\" ip saddr {scada_ip} ip daddr {field_subnet} ip protocol icmp icmp type echo-request accept",
        "    # Count and log every denied inter-zone packet; default remains deny.",
        f"    counter log prefix \"OT_FW_DROP \" group {FW_LOG_GROUP} snaplen 128 drop",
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
        "# ot-switch mirrors endpoint ingress + infrastructure-IP egress only.",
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
            *[f"        - {b}" for b in endpoint_binds(name)],
            "      exec:",
            f'        - sh -c "{server_cmd(name)}"',
        ]
    for name, m in MASTERS.items():
        role = "site SCADA" if name.startswith("scada") else (
            "historian" if name.startswith("historian") else "HMI")
        lines += [
            f"    # {node_zone(name)}-zone {role}: every {m['interval']:g}s over "
            f"{len(m['targets'])} PLCs, jitter +/-{m['jitter_s']:g}s, "
            f"session MTBF {m['mtbf_s']:g}s",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in endpoint_binds(name)],
            "      exec:",
            f'        - sh -c "{endpoint_cmd(name)}"',
        ]
    for name in OPS:
        lines += [
            "    # operators-zone console (op.py on demand, operator.py by shift)",
            f"    {name}:",
            "      kind: linux",
            f"      image: {IMAGE}",
            "      binds:",
            *[f"        - {b}" for b in endpoint_binds(name)],
            "      exec:",
            f'        - sh -c "{endpoint_cmd(name)}"',
        ]
    lines += [
        "    # Managed L2 switch: one access VLAN per zone, br0.101 SVI (.2),",
        "    # endpoint ingress SPAN, infra-IP egress SPAN, and background services.",
        f"    {OT_SWITCH}:",
        "      kind: linux",
        f"      image: {IMAGE}",
        "      binds:",
        "        - ./services:/opt/services:ro",
        "        - ./fw:/opt/fw:ro",
        "        - ./switch:/opt/switch:ro",
        "      exec:",
        '        - sh -c "sh /opt/switch/setup.sh"',
        "    # The sole inter-zone router: stateful nftables, explicit Modbus",
        "    # allows + NTP, default deny, no NAT, SNMP/syslog/NTP services.",
        f"    {OT_FW}:",
        "      kind: linux",
        f"      image: {IMAGE}",
        "      binds:",
        "        - ./services:/opt/services:ro",
        "        - ./fw:/opt/fw:ro",
        "      exec:",
        f'        - sh -c "{firewall_cmd()}"',
        "    # Receive-only Zeek sensor: no OT IP; eth1 drops every attempted egress.",
        f"    {SENSOR}:",
        "      kind: linux",
        f"      image: {SENSOR_IMAGE}",
        "      binds:",
        "        - ./data/sensor-logs:/var/log/zeek",
        "      exec:",
        f'        - sh -c "{sensor_cmd()}"',
        "  links:",
    ]
    for i, name in enumerate(OT_DEVICES, start=1):
        lines += [f'    - endpoints: ["{OT_SWITCH}:eth{i}", "{name}:eth1"]',
                  f"      mtu: {OT_MTU}"]
    for i, zone in enumerate(ZONES.values(), start=1 + len(OT_DEVICES)):
        lines += [f'    - endpoints: ["{OT_SWITCH}:eth{i}", "{OT_FW}:{zone["fw_interface"]}"]',
                  f"      mtu: {OT_MTU}"]
    lines += [f'    - endpoints: ["{OT_SWITCH}:eth{sensor_switch_port()}", "{SENSOR}:eth1"]',
              f"      mtu: {OT_MTU}"]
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
    sw_cmd = switch_setup_script()
    check(switch_port_vlans() == expected_ports and sensor_switch_port() == 20,
          "VLAN per endpoint/firewall port; sensor is eth20")
    check("vlan_filtering 1" in sw_cmd
          and all(f"bridge vlan add dev eth{port} vid {vlan} pvid untagged" in sw_cmd
                  and f"bridge vlan del dev eth{port} vid 1" in sw_cmd
                  for port, vlan in expected_ports)
          and "${" not in sw_cmd,
          "switch enables VLAN filtering, sets access PVIDs, drops default vid 1")
    check("bridge vlan add dev br0 vid 101 self" in sw_cmd
          and "ip link add link br0 name br0.101 type vlan id 101" in sw_cmd
          and f"ip addr add {SWITCH_SVI_IP}/{OT_MASK} dev br0.101" in sw_cmd
          and f"ip link set dev br0.101 address {INFRA_MACS['switch_svi']}" in sw_cmd,
          f"switch creates br0.101 SVI at {SWITCH_SVI_IP}/{OT_MASK} with fixed infra MAC")
    mirror_match = re.search(
        r"for p in (eth1(?: eth\d+)+); do\n  tc qdisc add dev \$p clsact\n"
        r"  tc filter add dev \$p ingress pref 1 matchall action mirred egress "
        r"mirror dev eth(\d+)", sw_cmd)
    mirrored = mirror_match.group(1).split() if mirror_match else []
    check(mirrored == [f"eth{i}" for i in range(1, 17)]
          and not {"eth17", "eth18", "eth19"} & set(mirrored)
          and mirror_match is not None
          and mirror_match.group(2) == str(sensor_switch_port()),
          "SPAN mirrors all 16 endpoint ingress ports and no firewall port")
    check(all(
        f"tc filter add dev $p egress pref {pref} protocol ip flower src_ip {ip} "
        f"action mirred egress mirror dev eth{sensor_switch_port()}" in sw_cmd
        for pref, ip in enumerate(INFRA_IPS.values(), start=1))
        and "src_mac" not in sw_cmd,
        "egress SPAN mirrors only switch SVI + ot-fw infrastructure source IPs")
    bpdu_rule = (f"egress pref {len(INFRA_IPS) + 1} protocol all flower "
                 f"dst_mac {BPDU_MAC} action mirred egress mirror dev eth{sensor_switch_port()}")
    check(bpdu_rule in sw_cmd and sw_cmd.count(bpdu_rule) == 1,
          "one non-IP egress rule mirrors RSTP BPDUs on every endpoint port")
    check(f"egress mirror dev eth{sensor_switch_port()}" in sw_cmd
          and f"ip link set eth{sensor_switch_port()} master" not in sw_cmd,
          "sensor port is a mirror destination, not a bridge port")

    # Managed-switch realism: mstpd owns RSTP, with immediate edge forwarding.
    check("vlan_filtering 1 stp_state 0" in sw_cmd
          and "mkdir -p /run/mstpd" in sw_cmd
          and "mstpd -d -v 2" in sw_cmd
          and "until mstpctl addbridge br0 2>/dev/null; do" in sw_cmd
          and "mstpctl setforcevers br0 rstp" in sw_cmd
          and f"mstpctl sethello br0 {RSTP_HELLO_S}" in sw_cmd
          and "mstpctl settreeprio br0 0 0" in sw_cmd
          and all(cmd in sw_cmd for cmd in (
                  "mstpctl setportadminedge br0 $p yes",
                  "mstpctl setportp2p br0 $p yes")),
          "mstpd emits user-space RSTP root config with hello=2 and admin-edge ports")
    check(sw_cmd.index("bridge vlan add dev eth19 vid 102")
          < sw_cmd.index("mstpd -d") < sw_cmd.index("ntp-client"),
          "mstpd starts only after bridge VLAN setup")
    ps_cmd = port_security_script()
    check("bridge fdb show dev" in ps_cmd
          and "master br0" in ps_cmd and "permanent|static|router" in ps_cmd
          and "ether saddr !=" in ps_cmd and "counter drop" in ps_cmd
          and '/tmp/port-security-$port.mac' in ps_cmd
          and "tc filter add" not in ps_cmd
          and "nft add chain bridge ot_port_security prerouting" in sw_cmd,
          "sticky port security learns one dynamic MAC before bridge-nft ingress drop")
    endpoint_span_loop = re.search(
        r"for p in (eth1(?: eth\d+)+); do\n"
        r"  tc qdisc add dev \$p clsact", sw_cmd)
    endpoint_security_loop = re.search(
        r"for p in (eth1(?: eth\d+)+); do\n"
        r"  sh /opt/switch/port-security.sh", sw_cmd)
    check(endpoint_security_loop is not None and endpoint_span_loop is not None
          and endpoint_security_loop.group(1) == endpoint_span_loop.group(1)
          and endpoint_security_loop.group(1).split()
          == [f"eth{i}" for i in range(1, len(OT_DEVICES) + 1)],
          "port security covers exactly the 16 endpoint ports, not fw/sensor ports")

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
    scada_ip = ot_ip(NTP_SERVER)
    fw_sup_ip = ZONES["supervisory"]["fw_ip"]
    sup_if = ZONES["supervisory"]["fw_interface"]
    field_if = ZONES["field"]["fw_interface"]
    check("ct state established,related accept" in nft
          and "chain input {" in nft
          and "type filter hook input priority 0; policy drop;" in nft
          and f'iifname "{sup_if}" ip saddr {scada_ip} ip daddr {fw_sup_ip} udp dport {SNMP_PORT} accept' in nft
          and f'iifname "{sup_if}" ip saddr {scada_ip} ip daddr {fw_sup_ip} ip protocol icmp icmp type echo-request accept' in nft
          and f'iifname "{sup_if}" oifname "{field_if}" ip saddr {scada_ip} ip daddr {zone_subnet("field")} ip protocol icmp icmp type echo-request accept' in nft
          and nft.count(f'counter log prefix "OT_FW_DROP " group {FW_LOG_GROUP} snaplen 128 drop') == 2
          and 'iifname { "eth1", "eth2", "eth3" }' not in nft,
          "firewall has default-deny input+forward, scada-only ICMP/SNMP, counted and NFLOG-logged")
    check(" nat " not in nft and "masquerade" not in nft and "dnat" not in nft,
          "firewall preserves inter-zone IP addresses (no NAT)")

    # Generated NTP allow class: each client -> scada-1 udp/123, exactly once.
    yaml = emit_yaml()
    mtus = re.findall(r'^    - endpoints: [^\n]+\n      mtu: (\d+)$',
                      yaml, re.MULTILINE)
    check(len(mtus) == len(OT_DEVICES) + len(ZONES) + 1 == 20
          and set(mtus) == {str(OT_MTU)}
          and yaml.count("      mtu:") == 20,
          "all 20 OT-plane links (16 endpoints + 3 fw + sensor) carry MTU 1500")
    check(f'- sh -c "{sensor_cmd()}"' in yaml
          and "tc filter add dev eth1 egress pref 1 matchall action drop" in yaml
          and "tc qdisc add dev eth1 clsact" in yaml,
          "sensor exec installs a clsact drop on every eth1 egress attempt")
    ntp_pattern = re.compile(
        r'^    iifname "(eth\d)" oifname "(eth\d)" ip saddr (\S+) ip daddr (\S+) '
        r'udp dport 123 ct state new accept$', re.MULTILINE)
    actual_ntp = [(m.group(1), m.group(2), m.group(3), m.group(4))
                  for m in ntp_pattern.finditer(nft)]
    expected_ntp = [(r["iif"], r["oif"], r["src"], r["dst"])
                    for r in ntp_allows()]
    check(actual_ntp == expected_ntp
          and len(actual_ntp) == len(set(actual_ntp)) == len(ntp_clients())
          and all(dst == ot_ip(NTP_SERVER) for _i, _o, _s, dst in actual_ntp)
          and len(actual_ntp) == len(OT_DEVICES) + 1,
          "NTP allow class has exactly one udp/123 rule per client -> scada-1")
    check(all(f"ntp-client {ot_ip(NTP_SERVER)} {ot_ip(n)}" in yaml
              for n in OT_DEVICES if n != NTP_SERVER)
          and f"ntp-client {ot_ip(NTP_SERVER)} {SWITCH_SVI_IP}" in sw_cmd
          and f"ntp-client {ot_ip(NTP_SERVER)} {ZONES['supervisory']['fw_ip']}" in firewall_cmd(),
          "all OT endpoints except the server, plus switch SVI and ot-fw, run NTP clients")

    # Generated service configs bind only OT addresses (never wildcards).
    cfgs = service_configs()
    chrony_conf = cfgs["chrony-server.conf"]
    check(f"bindaddress {ot_ip(NTP_SERVER)}" in chrony_conf
          and "local stratum 8" in chrony_conf
          and all(f"allow {zone_subnet(z)}" in chrony_conf for z in ZONES)
          and "0.0.0.0" not in chrony_conf,
          "chrony server binds scada-1 OT IP, local stratum 8, allows three OT prefixes")
    check(f"agentAddress udp:{SWITCH_SVI_IP}:{SNMP_PORT}" in cfgs["snmpd-switch.conf"]
          and f"agentAddress udp:{ZONES['supervisory']['fw_ip']}:{SNMP_PORT}"
          in cfgs["snmpd-fw.conf"]
          and all(f"rocommunity {SNMP_COMMUNITY} {ot_ip(NTP_SERVER)}" in cfgs[k]
                  for k in ("snmpd-switch.conf", "snmpd-fw.conf"))
          and "0.0.0.0" not in cfgs["snmpd-switch.conf"] + cfgs["snmpd-fw.conf"],
          "snmpd agents bind only switch SVI and ot-fw OT addresses (v2c public RO from scada-1 only)")
    check(f"SYSLOG_SERVER={ot_ip(NTP_SERVER)}" in cfgs["syslog.conf"]
          and f"SYSLOG_PORT={SYSLOG_PORT}" in cfgs["syslog.conf"]
          and f"FW_LOG_GROUP={FW_LOG_GROUP}" in cfgs["syslog.conf"],
          "syslog collector targets scada-1 OT address udp/514; fw logger group carried")
    check(all("0.0.0.0" not in text for text in [yaml, *cfgs.values()]),
          "no generated config binds a wildcard address")
    check("ntp-server /opt/fw/chrony-server.conf" in yaml
          and "syslog-server /opt/fw/syslog.conf" in yaml
          and f"snmp-poller {SWITCH_SVI_IP},{ZONES['supervisory']['fw_ip']}" in yaml
          and f"icmp-monitor {ot_ip(NTP_SERVER)} " in yaml,
          "scada-1 starts NTP server, syslog collector, SNMP poller and ICMP monitor")
    check(f"snmp-agent /opt/fw/snmpd-switch.conf" in sw_cmd
          and f"syslog-client switch {SWITCH_SVI_IP} {OT_SWITCH} /opt/fw/syslog.conf" in sw_cmd
          and "snmp-agent /opt/fw/snmpd-fw.conf" in firewall_cmd()
          and f"syslog-client firewall {ZONES['supervisory']['fw_ip']} {OT_FW} "
          "/opt/fw/syslog.conf" in firewall_cmd(),
          "ot-switch and ot-fw start SNMP agents and syslog clients on OT addresses")

    # Device trust and writer flags are likewise derived from the fleet matrix.
    for plc in PLCS:
        cmd = server_cmd(plc)
        trusted = re.search(r" --trusted ([^ ]+)", cmd)
        writers = re.search(r" --writers ([^ ]+)", cmd)
        check(trusted is not None and trusted.group(1).split(",") == plc_trusted_ips(plc)
              and writers is not None and writers.group(1).split(",") == plc_writer_ips()
              and set(plc_trusted_ips(plc)) == {ot_ip(m) for m in trusted_masters(plc)} | set(plc_writer_ips()),
              f"{plc} trust list = its masters + ops; writers = ops")
        check(f" --unit {PLC_UNIT_ID} " in cmd
              and f" --max-clients {PLC_MAX_CLIENTS} " in cmd
              and f" --idle-timeout {PLC_IDLE_TIMEOUT} " in cmd
              and f" --response-delay {PLC_RESPONSE_DELAY_MS} " in cmd,
              f"{plc} exec line carries unit/max-clients/idle-timeout/response-delay")
        check(cmd.count("sh /opt/modbus/supervise.sh") == 1
              and f"supervise.sh {DYNAMICS['plc_downtime_s']:g} python3" in cmd
              and f"--restart-mtbf {DYNAMICS['plc_restart_mtbf_s']:g}" in cmd,
              f"{plc} supervisor carries restart MTBF and downtime")
    justfile = Path(__file__).with_name("justfile").read_text()
    forwarded = ("fc3_every", "jitter", "stall_p", "stall_min", "stall_max", "mtbf")
    flags = ("fc3-every", "jitter", "stall-p", "stall-min", "stall-max", "mtbf")
    check(all(f"--{flag} '${var}'" in justfile
              for flag, var in zip(flags, forwarded)),
          "justfile forwards every emitted dynamics field to every poller")
    for name, m in MASTERS.items():
        stall_min, stall_max = m["stall_range_s"]
        check(master_launch_fields(name, m)[3:] == [
                  str(m["fc3_every"]), f"{m['jitter_s']:g}", f"{m['stall_p']:g}",
                  f"{stall_min:g}", f"{stall_max:g}", f"{m['mtbf_s']:g}"],
              f"{name} launch carries all generator-owned dynamics flags")
    check("--write-mean 600" in operator_args()
          and shift_windows_arg() == "06:00-14:00,14:00-22:00",
          "operator launch carries write mean and both shift windows")
    # As a script this module is __main__, while simulate imports gen_topology;
    # compare values because Python loads those as two module objects.
    check(simulate.DYNAMICS == DYNAMICS
          and simulate.REQ_DELAY == (0.001, 0.008)
          and all(simulate.MASTERS[name][key] == m[key]
                  for name, m in MASTERS.items()
                  for key in ("jitter_s", "stall_p", "stall_range_s", "mtbf_s")),
          "simulate.py imports the generator's dynamics without local copies")

    check(yaml.count("    - endpoints:") == len(OT_DEVICES) + len(ZONES) + 1,
          "topology wires 16 endpoints + 3 ot-fw interfaces + sensor (20 links)")
    check(all(f"--bind {ot_ip(p)}" in server_cmd(p) for p in PLCS)
          and "0.0.0.0" not in yaml, "every PLC serves Modbus on its OT address only")
    all_exec = yaml + "\n" + sw_cmd
    check(all_exec.count(NO_FORWARD) == len(KINDS["containers"]) - 1
          and all_exec.count(ENABLE_FORWARD) == 1 and ENABLE_FORWARD in firewall_cmd(),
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
                    help="print poller launch fields for the justfile")
    ap.add_argument("--operator-args", action="store_true",
                    help="print shared operator.py flags from DYNAMICS")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if args.names:
        print(" ".join(KINDS[args.names]))
    for name, m in MASTERS.items():
        if args.masters:
            print("|".join(master_launch_fields(name, m)))
    if args.operator_args:
        print(operator_args())
    if args.out:
        out = Path(args.out)
        base = out.parent
        out.write_text(emit_yaml())
        fw_dir = Path(args.fw_out).parent if args.fw_out else base / "fw"
        fw_out = Path(args.fw_out) if args.fw_out else fw_dir / "nftables.conf"
        fw_dir.mkdir(parents=True, exist_ok=True)
        fw_out.write_text(emit_nftables())
        for filename, text in service_configs().items():
            (fw_dir / filename).write_text(text)
        switch_out = base / "switch" / "setup.sh"
        switch_out.parent.mkdir(parents=True, exist_ok=True)
        switch_out.write_text(switch_setup_script())
        switch_out.chmod(0o755)
        port_security_out = switch_out.parent / "port-security.sh"
        port_security_out.write_text(port_security_script())
        port_security_out.chmod(0o755)
        print(f"wrote {out}, {fw_out}, generated fw/*.conf, "
              f"{switch_out}, and {port_security_out}")


if __name__ == "__main__":
    main()
