#!/usr/bin/env python3
"""Live switch/link realism checks; run from lab/ with the lab deployed.

`just switch-check` covers every check. The narrower just recipes select the
raw sensor or spoofed-MAC check independently. --selftest only exercises the
parsers and timing assertions, so `just check` needs no running containers.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

from gen_topology import (
    BPDU_MAC,
    OT_DEVICES,
    OT_FW,
    OT_MTU,
    OT_SWITCH,
    RSTP_HELLO_S,
    SENSOR,
    ZONES,
    ot_ip,
    sensor_switch_port,
)

LAB = Path(__file__).resolve().parent
ETH_P_ALL = 0x0003

# Injected on sensor:eth1. The switch-side AF_PACKET listener ignores outgoing
# mirrored frames, so seeing this marker means the sensor really transmitted.
SENSOR_MARKER = b"OT_SENSOR_EGRESS_PROBE_P5"

RAW_SEND = r'''
import socket
import sys

iface, source, marker_hex = sys.argv[1:]
frame = (bytes.fromhex("ffffffffffff" + source.replace(":", "") + "88b5")
         + bytes.fromhex(marker_hex).ljust(46, b"\0"))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((iface, 0))
print(f"sent={s.send(frame)}", flush=True)
'''

SWITCH_LISTEN = r'''
import socket
import sys
import time

iface, marker_hex = sys.argv[1:]
marker = bytes.fromhex(marker_hex)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((iface, 0))
# SOL_PACKET/PACKET_IGNORE_OUTGOING: ignore this port's SPAN transmissions.
s.setsockopt(263, 23, 1)
s.settimeout(0.2)
print("READY", flush=True)
end = time.monotonic() + 1.5
leaked = False
while time.monotonic() < end:
    try:
        frame = s.recv(65535)
    except (TimeoutError, socket.timeout):
        continue
    if marker in frame:
        leaked = True
        break
print("LEAKED" if leaked else "CLEAR", flush=True)
raise SystemExit(2 if leaked else 0)
'''


class CheckFailure(RuntimeError):
    pass


def cname(node: str) -> str:
    return f"clab-ot-anom-{node}"


def docker(*args: str, check: bool = True, input_text: str | None = None,
           timeout: float = 15) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["docker", *args], cwd=LAB, text=True, input=input_text,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise CheckFailure(f"docker {' '.join(args)} timed out") from exc
    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise CheckFailure(f"docker {' '.join(args)} failed: {detail}")
    return result


def parse_mtu(output: str) -> int:
    match = re.search(r"\bmtu (\d+)\b", output)
    if not match:
        raise CheckFailure(f"cannot parse MTU from {output!r}")
    return int(match.group(1))


def parse_mac(output: str) -> str:
    match = re.search(r"\blink/ether ([0-9a-f:]{17})\b", output.lower())
    if not match:
        raise CheckFailure(f"cannot parse MAC from {output!r}")
    return match.group(1)


def interface_mac(node: str, iface: str) -> str:
    return parse_mac(docker("exec", cname(node), "ip", "-o", "link", "show",
                            "dev", iface).stdout)


def parse_tc_drops(output: str) -> int:
    match = re.search(r"\bdropped (\d+),", output)
    if not match:
        raise CheckFailure(f"cannot parse tc action drops from {output!r}")
    return int(match.group(1))


def sensor_drop_count() -> int:
    return parse_tc_drops(docker(
        "exec", cname(SENSOR), "tc", "-s", "filter", "show", "dev", "eth1",
        "egress", "pref", "1").stdout)


def ot_link_interfaces() -> list[tuple[str, str]]:
    interfaces = []
    for port, node in enumerate(OT_DEVICES, start=1):
        interfaces.extend(((OT_SWITCH, f"eth{port}"), (node, "eth1")))
    for port, zone in enumerate(ZONES.values(), start=1 + len(OT_DEVICES)):
        interfaces.extend(((OT_SWITCH, f"eth{port}"), (OT_FW, zone["fw_interface"])))
    interfaces.extend(((OT_SWITCH, f"eth{sensor_switch_port()}"), (SENSOR, "eth1")))
    return interfaces


def mtu_check() -> str:
    interfaces = ot_link_interfaces()
    wrong = []
    for node, iface in interfaces:
        output = docker("exec", cname(node), "ip", "-o", "link", "show",
                        "dev", iface).stdout
        mtu = parse_mtu(output)
        if mtu != OT_MTU:
            wrong.append(f"{node}:{iface}={mtu}")
    # These are not veth links, but their inherited MTU matters to the SVI too.
    inherited = {}
    for iface in ("br0", "br0.101"):
        inherited[iface] = parse_mtu(docker(
            "exec", cname(OT_SWITCH), "ip", "-o", "link", "show", "dev", iface).stdout)
        if inherited[iface] != OT_MTU:
            wrong.append(f"{OT_SWITCH}:{iface}={inherited[iface]}")
    if wrong:
        raise CheckFailure("non-1500 OT interfaces: " + ", ".join(wrong))
    return (f"{len(interfaces)} link interfaces plus br0/br0.101 all MTU {OT_MTU}; "
            "management links untouched")


def communicate(process: subprocess.Popen[str], timeout: float = 12) -> tuple[str, str]:
    # A script fed over stdin may have been closed explicitly while waiting for
    # its READY line; subprocess.communicate must not try to flush it again.
    if process.stdin is not None and process.stdin.closed:
        process.stdin = None
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        stdout, stderr = process.communicate()
        raise CheckFailure(f"capture timed out: {stdout}\n{stderr}") from exc
    if process.returncode:
        raise CheckFailure(f"capture exited {process.returncode}: {stdout}\n{stderr}")
    return stdout, stderr


def bpdu_deltas(output: str, label: str) -> list[float]:
    stamps = [float(value) for value in
              re.findall(r"(?m)^(\d+\.\d+)\s+STP\s", output)]
    if len(stamps) != 3:
        raise CheckFailure(f"{label}: wanted three BPDUs, got {len(stamps)}: {output!r}")
    deltas = [b - a for a, b in zip(stamps, stamps[1:])]
    for delta in deltas:
        if abs(delta - RSTP_HELLO_S) > 0.25:
            raise CheckFailure(f"{label}: BPDU intervals {deltas} are not {RSTP_HELLO_S} s")
    return deltas


def rstp_check() -> str:
    bridge = docker("exec", cname(OT_SWITCH), "mstpctl", "showbridge", "br0").stdout
    def field(name: str) -> str | None:
        match = re.search(rf"(?m)^\s*{re.escape(name)}\s+(\S+)", bridge)
        return match.group(1) if match else None

    if (field("enabled") != "yes" or field("force protocol version") != "rstp"
            or field("bridge id") != field("designated root")
            or field("hello time") != str(RSTP_HELLO_S)):
        raise CheckFailure(f"unexpected mstpd bridge state:\n{bridge}")
    stp_state = docker("exec", cname(OT_SWITCH), "cat",
                       "/sys/class/net/br0/bridge/stp_state").stdout.strip()
    if stp_state != "0":
        raise CheckFailure(f"kernel STP must stay off (stp_state=0), got {stp_state}")
    ports = docker("exec", cname(OT_SWITCH), "mstpctl", "showport", "br0").stdout
    forwarding = set(re.findall(r"(?m)^\s*E\s+(eth\d+)\s+\S+\s+forw\s", ports))
    expected = {f"eth{i}" for i in range(1, sensor_switch_port())}
    if forwarding != expected:
        raise CheckFailure(f"RSTP forwarding ports differ: {sorted(forwarding)} != {sorted(expected)}")

    switch_mac = interface_mac(OT_SWITCH, "eth1")
    endpoint = subprocess.Popen(
        ["docker", "exec", cname("plc-01"), "tcpdump", "-i", "eth1", "-nn",
         "-tt", "-l", "-c", "3", f"ether dst {BPDU_MAC}"],
        cwd=LAB, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        mirrored = subprocess.Popen(
            ["docker", "exec", cname(SENSOR), "tcpdump", "-i", "eth1", "-nn",
             "-tt", "-l", "-c", "3",
             f"ether dst {BPDU_MAC} and ether src {switch_mac}"],
            cwd=LAB, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            endpoint_out, _ = communicate(endpoint)
            mirror_out, _ = communicate(mirrored)
        finally:
            if mirrored.poll() is None:
                mirrored.kill()
                mirrored.communicate()
    finally:
        if endpoint.poll() is None:
            endpoint.kill()
            endpoint.communicate()
    endpoint_deltas = bpdu_deltas(endpoint_out, "plc-01 eth1")
    mirror_deltas = bpdu_deltas(mirror_out, "sensor eth1")
    return (f"mstpd RSTP root, kernel STP=0, {len(forwarding)} ports forwarding; "
            f"endpoint BPDU gaps {endpoint_deltas}; mirrored gaps {mirror_deltas}")


def mss_check() -> str:
    capture = subprocess.Popen(
        ["docker", "exec", cname("plc-01"), "tcpdump", "-i", "eth1", "-nn",
         "-l", "-vv", "-c", "1", "dst port 502 and tcp[tcpflags] = tcp-syn"],
        cwd=LAB, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(0.3)
        connector = r'''import socket
s = socket.create_connection(("172.31.100.101", 502), timeout=2)
s.close()
'''
        docker("exec", cname("scada-1"), "python3", "-c", connector)
        output, _ = communicate(capture)
    finally:
        if capture.poll() is None:
            capture.kill()
            capture.communicate()
    match = re.search(r"\bmss (\d+)\b", output)
    expected = OT_MTU - 40
    if not match or int(match.group(1)) != expected:
        raise CheckFailure(f"expected SYN MSS {expected}, capture was: {output}")
    return f"fresh scada-1 -> plc-01 SYN advertised MSS {expected}"


def raw_send(node: str, iface: str, source: str, marker: bytes,
             dropped_ok: bool = False) -> None:
    result = docker("exec", "-i", cname(node), "python3", "-", iface, source,
                    marker.hex(), input_text=RAW_SEND, check=False)
    if "sent=60" in result.stdout:
        return
    # clsact egress drop commonly reports ENOBUFS to AF_PACKET send(2); this is
    # success for a blocked sensor attempt, never for the op-console spoof.
    detail = result.stdout + result.stderr
    if dropped_ok and "[Errno 105] No buffer space available" in detail:
        return
    raise CheckFailure(f"raw send on {node}:{iface} returned {detail!r}")


def sensor_oneway_check() -> str:
    before = sensor_drop_count()
    listener = subprocess.Popen(
        ["docker", "exec", "-i", cname(OT_SWITCH), "python3", "-",
         f"eth{sensor_switch_port()}", SENSOR_MARKER.hex()],
        cwd=LAB, text=True, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert listener.stdin is not None and listener.stdout is not None
        listener.stdin.write(SWITCH_LISTEN)
        listener.stdin.flush()
        listener.stdin.close()
        listener.stdin = None
        ready = listener.stdout.readline().strip()
        if ready != "READY":
            raise CheckFailure(f"switch raw listener did not start: {ready!r}")
        raw_send(SENSOR, "eth1", "02:de:ad:00:00:01", SENSOR_MARKER,
                 dropped_ok=True)
        listener_out, listener_err = communicate(listener, timeout=5)
        if listener_out.strip() != "CLEAR":
            raise CheckFailure(f"sensor frame reached switch: {listener_out} {listener_err}")
        after = sensor_drop_count()
    finally:
        if listener.poll() is None:
            listener.kill()
            listener.communicate()
    if after <= before:
        raise CheckFailure(f"sensor egress drop counter did not rise ({before} -> {after})")
    return (f"AF_PACKET transmit was dropped locally (counter {before} -> {after}); "
            f"no marker appeared on {OT_SWITCH}:eth{sensor_switch_port()}")


def parse_port_rule(rules: str, port: int) -> tuple[str, int]:
    port_name = f"eth{port}"
    match = re.search(
        rf'(?m)^\s*iifname "{port_name}" ether saddr != ([0-9a-f:]{{17}}) '
        r"counter packets (\d+) bytes \d+ drop", rules)
    if not match:
        raise CheckFailure(f"no bridge-nft sticky-MAC drop rule for {port_name}")
    return match.group(1), int(match.group(2))


def port_rule(port: int) -> tuple[str, int]:
    rules = docker("exec", cname(OT_SWITCH), "nft", "list", "chain", "bridge",
                   "ot_port_security", "prerouting").stdout
    return parse_port_rule(rules, port)


def wait_for_port_security() -> dict[int, str]:
    expected = {1 + OT_DEVICES.index(node): node for node in OT_DEVICES}
    deadline = time.monotonic() + 15
    learned: dict[int, str] = {}
    while time.monotonic() < deadline:
        try:
            for port, node in expected.items():
                actual = interface_mac(node, "eth1")
                sticky, _ = port_rule(port)
                saved = docker("exec", cname(OT_SWITCH), "cat",
                               f"/tmp/port-security-eth{port}.mac").stdout.strip()
                if actual != sticky or actual != saved:
                    raise CheckFailure(
                        f"{node} MAC {actual} != sticky rule/status {sticky}/{saved}")
                learned[port] = sticky
            return learned
        except CheckFailure:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)
    raise CheckFailure("timed out waiting for all sticky-MAC port rules")


def port_security_check() -> str:
    learned = wait_for_port_security()
    source, target = "op-1", "op-2"
    port = 1 + OT_DEVICES.index(source)
    sticky, before = port_rule(port)
    raw_send(source, "eth1", "02:11:22:33:44:55", b"OT_PORT_SECURITY_PROBE_P5")
    after = before
    deadline = time.monotonic() + 2
    while after <= before and time.monotonic() < deadline:
        time.sleep(0.1)
        _sticky, after = port_rule(port)
    if after <= before:
        raise CheckFailure(f"spoof counter on eth{port} did not rise ({before} -> {after})")
    ping = docker("exec", cname(source), "ping", "-n", "-c", "1", "-W", "1",
                  "-I", ot_ip(source), ot_ip(target), check=False)
    if ping.returncode:
        raise CheckFailure(f"legitimate {source} MAC stopped working: {ping.stdout} {ping.stderr}")
    return (f"16 endpoint rules match live MACs; spoof on {source}/eth{port} "
            f"increased drop counter {before} -> {after}; {sticky} still pings {target}")


def selftest() -> int:
    failures = 0

    def check(condition: bool, label: str) -> None:
        nonlocal failures
        print(("PASS " if condition else "FAIL ") + label)
        if not condition:
            failures += 1

    link = ("3452: eth1@if3453: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
            "qdisc noqueue state UP \\    link/ether AA:C1:AB:E9:F3:36 brd ff:ff:ff:ff:ff:ff")
    check(parse_mtu(link) == 1500, "parse ip-link MTU")
    check(parse_mac(link) == "aa:c1:ab:e9:f3:36", "parse ip-link MAC case-insensitively")
    action = "Sent 0 bytes 0 pkt (dropped 8, overlimits 0 requeues 0)"
    check(parse_tc_drops(action) == 8, "parse tc drop counter")
    rules = ('\tiifname "eth15" ether saddr != aa:c1:ab:d9:f0:d1 '
             'counter packets 12 bytes 552 drop # handle 3')
    check(parse_port_rule(rules, 15) == ("aa:c1:ab:d9:f0:d1", 12),
          "parse per-port sticky rule and counter")
    bpdu = "\n".join(f"{ts:.6f} STP 802.1w, Rapid STP" for ts in (10.0, 12.001, 14.002))
    deltas = bpdu_deltas(bpdu, "fixture")
    check(len(deltas) == 2 and all(abs(delta - 2) < 0.01 for delta in deltas),
          "BPDU timestamps enforce a two-second hello interval")
    check(len(ot_link_interfaces()) == 40, "OT link check covers both ends of all 20 links")
    print("switch-check selftest OK" if not failures else f"switch-check selftest: {failures} failure(s)")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--selftest", action="store_true")
    group.add_argument("--sensor-only", action="store_true")
    group.add_argument("--port-security-only", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if args.sensor_only:
        checks = [("receive-only sensor", sensor_oneway_check)]
    elif args.port_security_only:
        checks = [("sticky-MAC port security", port_security_check)]
    else:
        checks = [
            ("OT-plane MTU", mtu_check),
            ("RSTP and mirrored BPDUs", rstp_check),
            ("TCP SYN MSS", mss_check),
            ("receive-only sensor", sensor_oneway_check),
            ("sticky-MAC port security", port_security_check),
        ]
    failures = 0
    for label, function in checks:
        try:
            detail = function()
        except Exception as exc:
            failures += 1
            print(f"FAIL {label}: {exc}", flush=True)
        else:
            print(f"PASS {label}: {detail}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
