#!/usr/bin/env python3
"""Live end-to-end check of the OT zone, firewall, PLC, and sensor policy.

Run from lab/ as `just policy-check` with the 19-container lab deployed. The
probes execute inside the named source containers, so no management-plane
traffic can accidentally satisfy a check. Covers the Modbus allow matrix,
firewall drops, PLC trust/write policy and wire behaviour (device
identification without pymodbus, function-code set and exceptions, unit-id
filter, connection limit), P0 management isolation, the passive sensor and
background services (NTP/SNMP/syslog). Exit status is non-zero on any
failure; all independent failures are reported before exiting.
"""
from __future__ import annotations

import json
import random
import subprocess
import sys
import time
from pathlib import Path

from gen_topology import (
    BPDU_MAC,
    DEVICE_APP_NAME,
    DEVICE_MODEL,
    DEVICE_REVISION,
    DEVICE_VENDOR,
    INFRA_IPS,
    MASTERS,
    NTP_SERVER,
    OPS,
    OT_DEVICES,
    OT_FW,
    OT_SWITCH,
    PLCS,
    SWITCH_SVI_IP,
    ot_ip,
    sensor_switch_port,
)

LAB = Path(__file__).resolve().parent
SENSOR_LOG = LAB / "data" / "sensor-logs" / "modbus_detailed.log"

# Executed via `docker exec -i <source> python3 -`. Raw MBAP makes connection
# closure, timeout, and exception-code behaviour explicit across pymodbus
# versions. Arguments: mode, target IPv4, transaction id, FC6 value.
PROBE = r'''
import json
import socket
import struct
import sys

mode, target = sys.argv[1:3]
tid = int(sys.argv[3])
value = int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)


def fail(message):
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(1)


if mode in ("blocked", "closed"):
    try:
        s.connect((target, 502))
    except (TimeoutError, socket.timeout):
        if mode != "blocked":
            fail(f"expected connection refused from {target}:502, got timeout")
        print("timeout", flush=True)
        raise SystemExit(0)
    except ConnectionRefusedError:
        if mode != "closed":
            fail(f"expected firewall timeout to {target}:502, got connection refused")
        print("refused", flush=True)
        raise SystemExit(0)
    except OSError as exc:
        fail(f"connect to {target}:502 failed unexpectedly: {exc!r}")
    else:
        fail(f"connect to {target}:502 unexpectedly succeeded in {mode} mode")

try:
    s.connect((target, 502))
except Exception as exc:
    fail(f"{mode}: TCP connect to {target}:502 failed before Modbus: {exc!r}")

port = s.getsockname()[1]
pdu = struct.pack(">BHH", 6 if mode in ("write", "rejected") else 4, 0,
                  value if mode in ("write", "rejected") else 2)
packet = struct.pack(">HHHB", tid, 0, len(pdu) + 1, 1) + pdu


def recv_exact(size):
    data = bytearray()
    while len(data) < size:
        chunk = s.recv(size - len(data))
        if not chunk:
            raise EOFError("peer closed without a complete Modbus response")
        data.extend(chunk)
    return bytes(data)


try:
    s.sendall(packet)
    header = recv_exact(6)
    body = recv_exact(struct.unpack(">H", header[4:6])[0])
except (EOFError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
    if mode == "refused":
        print(json.dumps({"tid": tid, "port": port, "result": "closed"}), flush=True)
        raise SystemExit(0)
    fail(f"{mode}: no Modbus response from {target}: {exc!r}")
except (TimeoutError, socket.timeout) as exc:
    fail(f"{mode}: timed out waiting for Modbus response: {exc!r}")

if mode == "refused":
    fail("untrusted peer received a Modbus response instead of connection closure")
rx_tid, protocol, _length = struct.unpack(">HHH", header)
if rx_tid != tid or protocol != 0 or not body or body[0] != 1:
    fail(f"invalid MBAP/unit response: tid={rx_tid} protocol={protocol} body={body.hex()}")
response = body[1:]
if mode == "rejected":
    if response != b"\x86\x01":
        fail(f"expected FC6 exception 0x01 (86 01), got {response.hex()}")
elif mode == "read":
    if len(response) != 6 or response[0] != 4 or response[1] != 4:
        fail(f"expected FC4 two-register response, got {response.hex()}")
elif mode == "write":
    if response != pdu:
        fail(f"FC6 response did not echo request: {response.hex()} != {pdu.hex()}")
print(json.dumps({"tid": tid, "port": port, "result": response.hex()}), flush=True)
s.close()
'''


# Executed via `docker exec -i <source> python3 - <source_ip>`. Sends one valid
# NTPv4 mode-3 request to scada-1 and validates the mode-4 server reply.
NTP_PROBE = r'''
import socket
import struct
import sys
import time

source, server = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((source, 0))
s.settimeout(2.0)
when = time.time() + 2208988800
sec = int(when) & 0xFFFFFFFF
frac = int((when % 1) * (1 << 32)) & 0xFFFFFFFF
xmt = struct.pack("!II", sec, frac)
request = bytes([0x23, 0, 6, 0xEC]) + b"\x00" * 36 + xmt
s.sendto(request, (server, 123))
try:
    data, _ = s.recvfrom(1024)
except (TimeoutError, socket.timeout, OSError) as exc:
    print(f"no NTP reply from {server}: {exc}", file=sys.stderr)
    raise SystemExit(1)
if len(data) < 48 or (data[0] & 7) != 4 or not (1 <= data[1] <= 15):
    print(f"invalid NTP reply len={len(data)} mode={data[0] & 7} "
          f"stratum={data[1] if len(data) > 1 else '?'}", file=sys.stderr)
    raise SystemExit(1)
if data[24:32] != xmt:
    print("NTP reply did not echo our transmit timestamp", file=sys.stderr)
    raise SystemExit(1)
print(f"mode=4 stratum={data[1]} version={(data[0] >> 3) & 7}", flush=True)
'''


# Executed via `docker exec -i <source> python3 - <mode> <args...>`. Raw
# Modbus/TCP frames (no pymodbus client) checking the PLC wire behaviour:
# device identification, function-code set/exceptions, unit-id filter and
# the simultaneous-connection limit. Prints a JSON summary; non-zero exit on
# any mismatch.
PLC_PROBE = r'''
import json
import socket
import struct
import sys

mode, target = sys.argv[1], sys.argv[2]
args = sys.argv[3:]


def fail(message):
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(1)


def mbap(pdu, unit=1, tid=1):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def connect():
    s = socket.create_connection((target, 502), timeout=2.0)
    s.settimeout(2.0)
    return s


def recv_exact(s, size):
    data = bytearray()
    while len(data) < size:
        chunk = s.recv(size - len(data))
        if not chunk:
            raise EOFError("peer closed")
        data.extend(chunk)
    return bytes(data)


def request(s, pdu, unit=1, tid=1, timeout=2.0):
    s.settimeout(timeout)
    s.sendall(mbap(pdu, unit, tid))
    try:
        header = recv_exact(s, 6)
        _tid, pid, length = struct.unpack(">HHH", header)
        body = recv_exact(s, length)
    except (socket.timeout, TimeoutError):
        return None
    if pid != 0:
        fail(f"bad protocol id {pid} in response")
    return body[1:]


def fcread(count=2):
    return bytes([4]) + struct.pack(">HH", 0, count)


if mode == "device":
    vendor, product, revision, model, app = args
    s = connect()
    resp = request(s, bytes([0x2B, 0x0E, 0x01, 0x00]))
    if resp is None or len(resp) < 7 or resp[:2] != b"\x2b\x0e":
        fail(f"no 2B/0E basic response: {resp!r}")
    if resp[3] != 0x81 or resp[4:6] != b"\x00\x00":
        fail(f"unexpected conformity/more/next: {resp.hex()}")
    count = resp[6]
    objs, pos = {}, 7
    for _ in range(count):
        oid, length = resp[pos], resp[pos + 1]
        objs[oid] = resp[pos + 2:pos + 2 + length].decode("ascii", "replace")
        pos += 2 + length
    if set(objs) != {0, 1, 2} or objs[0] != vendor or objs[1] != product \
            or objs[2] != revision:
        fail(f"basic objects mismatch: {objs}")
    if "pymodbus" in resp.decode("latin-1").lower():
        fail("response mentions pymodbus")
    resp = request(s, bytes([0x2B, 0x0E, 0x02, 0x00]))
    if resp is None or resp[:2] != b"\x2b\x0e":
        fail("no 2B/0E regular response")
    count = resp[6]
    objs, pos = {}, 7
    for _ in range(count):
        oid, length = resp[pos], resp[pos + 1]
        objs[oid] = resp[pos + 2:pos + 2 + length].decode("ascii", "replace")
        pos += 2 + length
    if objs.get(5) != model or objs.get(6) != app:
        fail(f"regular objects mismatch: {objs}")
    if "pymodbus" in resp.decode("latin-1").lower():
        fail("regular response mentions pymodbus")
    resp = request(s, bytes([0x2B, 0x0E, 0x04, 0x7F]))
    if resp != b"\xab\x02":
        fail(f"unknown object should be exception 0x02, got {resp!r}")
    s.close()
    print(json.dumps({"vendor": vendor, "product": product,
                      "revision": revision, "model": model,
                      "application": app}), flush=True)

elif mode == "fcs":
    s = connect()
    results = {}
    for label, pdu, want in (
        ("fc0x07", bytes([0x07]), b"\x87\x01"),
        ("fc0x0b", bytes([0x0B]), b"\x8b\x01"),
        ("fc0x11", bytes([0x11]), b"\x91\x01"),
        ("fc0x16", bytes([0x16]) + struct.pack(">HHH", 0, 0xFFFF, 0),
         b"\x96\x01"),
    ):
        resp = request(s, pdu)
        if resp != want:
            fail(f"{label}: expected {want.hex()}, got {resp.hex() if resp else None}")
        results[label] = resp.hex()
    echo = bytes([0x08]) + struct.pack(">HH", 0x0000, 0xBEEF)
    resp = request(s, echo)
    if resp != echo:
        fail(f"FC08/0000 echo mismatch: {resp.hex() if resp else None}")
    results["fc0x08_echo"] = resp.hex()
    resp = request(s, bytes([4]) + struct.pack(">HH", 0, 0))
    if resp != b"\x84\x03":
        fail(f"FC4 quantity 0 should be 0x03, got {resp.hex() if resp else None}")
    results["fc4_q0"] = resp.hex()
    resp = request(s, bytes([4]) + struct.pack(">HH", 0, 126))
    if resp != b"\x84\x03":
        fail(f"FC4 quantity 126 should be 0x03, got {resp.hex() if resp else None}")
    results["fc4_q126"] = resp.hex()
    resp = request(s, bytes([3]) + struct.pack(">HH", 60000, 2))
    if resp != b"\x83\x02":
        fail(f"out-of-range read should be 0x02, got {resp.hex() if resp else None}")
    results["fc3_oob"] = resp.hex()
    overlong = bytes([16]) + struct.pack(">HHB", 0, 124, 248) + b"\x00" * 248
    resp = request(s, overlong)
    if resp != b"\x90\x03":
        fail(f"FC16 qty 124 should be 0x03, got {resp.hex() if resp else None}")
    results["fc16_q124"] = resp.hex()
    s.close()
    print(json.dumps(results), flush=True)

elif mode == "unit":
    ignored = int(args[0])
    s = connect()
    resp = request(s, fcread(), unit=ignored, timeout=0.6)
    if resp is not None:
        fail(f"unit {ignored} should be silently dropped, got {resp.hex()}")
    resp = request(s, fcread(), unit=1)
    if resp is None or resp[0] != 4 or resp[1] != 4:
        fail(f"unit 1 response missing after dropped unit {ignored}: {resp!r}")
    s.close()
    print(json.dumps({"ignored": ignored, "unit1": resp.hex()}), flush=True)

elif mode == "clients":
    socks = []
    for i in range(8):
        s = connect()
        resp = request(s, fcread(), tid=i + 1)
        if resp is None or resp[0] != 4 or resp[1] != 4:
            fail(f"connection {i + 1} did not answer: {resp!r}")
        socks.append(s)
    ninth = connect()
    try:
        ninth.settimeout(1.0)
        ninth.sendall(mbap(fcread(), tid=99))
        data = ninth.recv(64)
        closed = data == b""
    except (socket.timeout, TimeoutError):
        closed = False
    except OSError:  # reset/aborted/broken pipe: the PLC closed the connection
        closed = True
    ninth.close()
    for s in socks:
        s.close()
    if not closed:
        fail("connection #9 was not closed by the PLC")
    print(json.dumps({"open": 8, "ninth": "closed"}), flush=True)

else:
    fail(f"unknown mode {mode}")
'''


def syslog_drop_matches(source_ip: str, dpt: str = "161") -> list[str]:
    result = docker("exec", f"clab-ot-anom-{NTP_SERVER}", "sh", "-c",
                    "cat /var/log/ot-syslog.log 2>/dev/null || true", check=False)
    matches = []
    for line in result.stdout.splitlines():
        if (line.startswith("<164>") and "OT_FW_DROP" in line
                and f"SRC={source_ip}" in line and f"DPT={dpt}" in line):
            matches.append(line)
    return matches


class CheckFailure(RuntimeError):
    pass


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], cwd=LAB, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        raise CheckFailure(f"docker {' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result


def probe(source: str, mode: str, target: str, tid: int = 0, value: int = 250) -> dict | None:
    result = subprocess.run(
        ["docker", "exec", "-i", f"clab-ot-anom-{source}", "python3", "-",
         mode, target, str(tid), str(value)],
        cwd=LAB, text=True, input=PROBE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise CheckFailure(result.stderr.strip() or result.stdout.strip()
                           or f"probe exited {result.returncode}")
    if mode in ("blocked", "closed"):
        return None
    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError as exc:
        raise CheckFailure(f"invalid probe output: {result.stdout!r}") from exc


def plc_probe(mode: str, source: str, target: str, *args: str) -> dict:
    """Run one PLC wire-behaviour probe script from the source container."""
    result = subprocess.run(
        ["docker", "exec", "-i", f"clab-ot-anom-{source}", "python3", "-",
         mode, ot_ip(target), *args],
        cwd=LAB, text=True, input=PLC_PROBE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise CheckFailure(result.stderr.strip() or result.stdout.strip()
                           or f"PLC probe {mode} exited {result.returncode}")
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        raise CheckFailure(f"invalid PLC probe output: {result.stdout!r}") from exc


def transaction_id() -> int:
    # The ephemeral source port is also matched, so reruns remain unambiguous.
    return random.SystemRandom().randint(20000, 65000)


def fw_drop_count(chain: str = "forward") -> int:
    result = docker("exec", f"clab-ot-anom-{OT_FW}", "nft", "--json",
                    "list", "chain", "inet", "ot_zones", chain)
    document = json.loads(result.stdout)
    for item in document.get("nftables", []):
        rule = item.get("rule", {})
        expressions = rule.get("expr", [])
        is_drop_log = any(expr.get("log", {}).get("prefix") == "OT_FW_DROP "
                          for expr in expressions)
        if not is_drop_log:
            continue
        for expr in expressions:
            counter = expr.get("counter")
            if isinstance(counter, dict) and "packets" in counter:
                return int(counter["packets"])
    raise CheckFailure(f"could not find ot-fw's OT_FW_DROP packet counter in {chain}")


def blocked(source: str, destination: str) -> str:
    before = fw_drop_count()
    probe(source, "blocked", ot_ip(destination))
    after = fw_drop_count()
    if after <= before:
        raise CheckFailure(f"firewall drop counter did not increase ({before} -> {after})")
    return f"timed out; drop counter {before} -> {after}"


def allowed_group(source: str, targets: list[str], write: bool = False) -> str:
    for plc in targets:
        value = 300 if (source, plc) == ("op-2", "plc-07") else 250
        probe(source, "write" if write else "read", ot_ip(plc), transaction_id(), value)
    return f"{len(targets)} {'FC6 writes' if write else 'FC4 reads'} succeeded"


def refused(source: str, plc: str) -> str:
    probe(source, "refused", ot_ip(plc), transaction_id())
    expected = f"refused connection from {ot_ip(source)}"
    result = docker("exec", f"clab-ot-anom-{plc}", "grep", "-F", expected,
                    "/tmp/modbus-server.log", check=False)
    if result.returncode:
        raise CheckFailure(f"PLC closed the connection but {plc} lacks log line {expected!r}")
    return expected


def rejected_write() -> str:
    probe("historian-1", "rejected", ot_ip("plc-01"), transaction_id())
    expected = f"rejected write from {ot_ip('historian-1')} fc=6"
    result = docker("exec", "clab-ot-anom-plc-01", "grep", "-F", expected,
                    "/tmp/modbus-server.log", check=False)
    if result.returncode:
        raise CheckFailure(f"exception was returned but plc-01 lacks log line {expected!r}")
    return "historian-1 -> plc-01 returned FC6 exception 0x01 and logged the rejection"


def plc_device_id(plc: str = "plc-01") -> str:
    suffix = plc.rsplit("-", 1)[-1]
    product = f"OAN-PLC-{suffix}"
    result = plc_probe("device", "scada-1", plc, DEVICE_VENDOR, product,
                       DEVICE_REVISION, DEVICE_MODEL, DEVICE_APP_NAME)
    return (f"{plc} 2B/0E basic+regular objects, conformity 0x81, "
            f"product={result['product']} rev={result['revision']}, no pymodbus")


def plc_function_codes(plc: str = "plc-01") -> str:
    # op-1 is a permitted writer, so the over-long FC16 reaches the quantity
    # check (0x03) instead of the write-policy rejection (0x01).
    result = plc_probe("fcs", "op-1", plc)
    return (f"{plc}: FC 0x07/0x0B/0x11/0x16 -> 0x01, FC 0x08/0000 echo, "
            f"FC 0x04 q0/q126 & FC16 q124 -> 0x03, out-of-range read -> 0x02 "
            f"({', '.join(f'{k}={v}' for k, v in result.items())})")


def plc_unit_filter(plc: str = "plc-01") -> str:
    result = plc_probe("unit", "scada-1", plc, "2")
    expected = f"ignored unit id 2 from {ot_ip('scada-1')}"
    log = docker("exec", f"clab-ot-anom-{plc}", "grep", "-F", expected,
                 "/tmp/modbus-server.log", check=False)
    if log.returncode:
        raise CheckFailure(f"unit 2 was dropped but {plc} lacks log line {expected!r}")
    return (f"{plc} silently dropped unit 2 (connection stayed open for unit 1) "
            f"and logged {expected!r}")


def plc_connection_limit(plc: str = "plc-01") -> str:
    # Settle: earlier probes close their sockets, the count decrements async.
    time.sleep(0.4)
    result = plc_probe("clients", "scada-1", plc)
    expected = (f"refused connection from {ot_ip('scada-1')}, "
                f"{result['open']} clients connected")
    log = docker("exec", f"clab-ot-anom-{plc}", "grep", "-F", expected,
                 "/tmp/modbus-server.log", check=False)
    if log.returncode:
        raise CheckFailure(f"connection #9 closed but {plc} lacks log line {expected!r}")
    return (f"{plc} accepted 8 simultaneous clients, closed connection #9 "
            f"and logged {expected!r}")


def mgmt_refused() -> str:
    for plc in PLCS:
        # Ask each PLC for its eth0 address, then probe it from another mgmt
        # namespace. The OT-bound server must answer with RST, never Modbus.
        output = docker("exec", f"clab-ot-anom-{plc}", "sh", "-c",
                        "ip -4 -o addr show dev eth0 | awk '{split($4,a,\"/\"); print a[1]}'")
        mgmt_ip = output.stdout.strip()
        if not mgmt_ip.startswith("172.27."):
            raise CheckFailure(f"{plc} has unexpected management address {mgmt_ip!r}")
        probe("op-1", "closed", mgmt_ip)
    return "mgmt :502 refused on all 10 PLCs (OT :502 covered by allowed reads/writes)"


def mirror_scope() -> str:
    infra_ips = set(INFRA_IPS.values())
    for port in range(1, len(OT_DEVICES) + 1):
        ingress = docker("exec", f"clab-ot-anom-{OT_SWITCH}", "tc", "filter", "show",
                         "dev", f"eth{port}", "ingress")
        if "mirred" not in ingress.stdout:
            raise CheckFailure(f"endpoint eth{port} has no ingress mirror")
        egress = docker("exec", f"clab-ot-anom-{OT_SWITCH}", "tc", "filter", "show",
                        "dev", f"eth{port}", "egress")
        seen = {ip for ip in infra_ips if f"src_ip {ip}" in egress.stdout}
        if (seen != infra_ips or f"dst_mac {BPDU_MAC}" not in egress.stdout
                or "mirred" not in egress.stdout or "src_mac" in egress.stdout):
            raise CheckFailure(
                f"endpoint eth{port} egress mirror lacks infra IP/BPDU scope: {seen}")
    for port in range(len(OT_DEVICES) + 1, sensor_switch_port()):
        for direction in ("ingress", "egress"):
            result = docker("exec", f"clab-ot-anom-{OT_SWITCH}", "tc", "filter",
                            "show", "dev", f"eth{port}", direction)
            if "mirred" in result.stdout:
                raise CheckFailure(f"firewall port eth{port} {direction} must not be mirrored")
    return ("16 endpoint ingress mirrors; egress mirrors only switch SVI + ot-fw "
            "infrastructure source IPs plus RSTP BPDUs; no mirror on any ot-fw access port")


def ntp_ok(source: str) -> str:
    result = subprocess.run(
        ["docker", "exec", "-i", f"clab-ot-anom-{source}", "python3", "-",
         ot_ip(source), ot_ip(NTP_SERVER)],
        cwd=LAB, text=True, input=NTP_PROBE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise CheckFailure(result.stderr.strip() or result.stdout.strip()
                           or f"NTP probe exited {result.returncode}")
    return result.stdout.strip()


def snmpget_blocked(source: str = "op-1", target: str = SWITCH_SVI_IP,
                    chain: str | None = "forward") -> str:
    before = fw_drop_count(chain) if chain else None
    result = docker("exec", f"clab-ot-anom-{source}", "snmpget", "-v2c", "-c", "public",
                    "-t", "1", "-r", "0", "-On", target,
                    "1.3.6.1.2.1.1.3.0", check=False)
    combined = (result.stdout + result.stderr).strip()
    if result.returncode == 0:
        raise CheckFailure(f"{source} snmpget to {target} unexpectedly succeeded: {combined}")
    if "Timeout" not in combined and "No Response" not in combined:
        raise CheckFailure(f"{source} snmpget failed for a non-timeout reason: {combined!r}")
    if chain is not None:
        after = fw_drop_count(chain)
        if after <= before:
            raise CheckFailure(f"firewall {chain} drop counter did not increase ({before} -> {after})")
        return f"timed out; {chain} drop counter {before} -> {after}"
    return "timed out (rejected by snmpd rocommunity source ACL)"


def icmp_allowed(source: str, target_ip: str) -> str:
    result = docker("exec", f"clab-ot-anom-{source}", "ping", "-n", "-c", "1",
                    "-W", "1", "-I", ot_ip(source), target_ip, check=False)
    if result.returncode != 0:
        raise CheckFailure(f"expected ICMP {source} -> {target_ip} to succeed: {result.stderr or result.stdout}")
    return f"{source} -> {target_ip} echo reply OK"


def icmp_blocked(source: str, target_ip: str, chain: str = "forward") -> str:
    before = fw_drop_count(chain)
    result = docker("exec", f"clab-ot-anom-{source}", "ping", "-n", "-c", "1",
                    "-W", "1", "-I", ot_ip(source), target_ip, check=False)
    if result.returncode == 0:
        raise CheckFailure(f"ICMP {source} -> {target_ip} unexpectedly succeeded")
    after = fw_drop_count(chain)
    if after <= before:
        raise CheckFailure(f"firewall {chain} drop counter did not increase ({before} -> {after})")
    return f"timed out; {chain} drop counter {before} -> {after}"


def syslog_switch_link_up() -> str:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = docker("exec", f"clab-ot-anom-{NTP_SERVER}", "sh", "-c",
                        "cat /var/log/ot-syslog.log 2>/dev/null || true", check=False)
        for line in result.stdout.splitlines():
            if line.startswith("<190>") and "ot-switch" in line and "link up" in line:
                return line[:140]
        time.sleep(0.25)
    raise CheckFailure("scada-1 syslog has no switch link-up lines (<190> local7.info)")


def syslog_fw_drop(baseline: int, source_ip: str, dpt: str = "161") -> str:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        matches = syslog_drop_matches(source_ip, dpt)
        if len(matches) > baseline:
            return matches[-1][:180]
        time.sleep(0.25)
    raise CheckFailure(
        f"scada-1 syslog lacks new local4.warning firewall drop "
        f"SRC={source_ip} DPT={dpt} (existing matches={baseline})")


def switch_snmp_allowed() -> str:
    result = docker("exec", f"clab-ot-anom-{NTP_SERVER}", "snmpget", "-v2c", "-c",
                    "public", "-t", "1", "-r", "0", "-On", SWITCH_SVI_IP,
                    "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.2.2.1.2.1")
    lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
    if len(lines) < 2:
        raise CheckFailure(f"unexpected snmpget output: {result.stdout!r}")
    return f"scada-1 -> switch SVI SNMP OK ({len(lines)} OIDs)"


def sensor_once() -> str:
    src, dst = "scada-1", "plc-01"
    probe_result = probe(src, "read", ot_ip(dst), transaction_id())
    assert probe_result is not None
    tid, port = probe_result["tid"], probe_result["port"]
    deadline = time.monotonic() + 12
    matches = []
    while time.monotonic() < deadline:
        # Re-read from scratch: repeated polls must not count the same log row
        # again before Zeek has emitted the matched request/response record.
        matches = []
        if SENSOR_LOG.exists():
            for line in SENSOR_LOG.read_text().splitlines():
                if not line.startswith("{"):
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (row.get("id.orig_h") == ot_ip(src)
                        and row.get("id.resp_h") == ot_ip(dst)
                        and row.get("id.orig_p") == port
                        and row.get("id.resp_p") == 502
                        and row.get("tid") == tid):
                    matches.append(row)
            if len(matches) == 1 and matches[0].get("matched") is True:
                row = matches[0]
                if (row.get("func") == "READ_INPUT_REGISTERS" and row.get("address") == 0
                        and row.get("quantity") == 2
                        and isinstance(row.get("response_values"), list)
                        and len(row["response_values"]) == 2):
                    return (f"scada-1 -> plc-01 tid={tid}: one matched request+response "
                            f"(src port {port}), no duplicate record")
        time.sleep(0.25)
    raise CheckFailure(
        f"sensor did not produce exactly one matched request+response for tid={tid} "
        f"src={ot_ip(src)} dst={ot_ip(dst)} sport={port}; matches={matches!r}")


def main() -> int:
    failures = 0

    def check(label: str, fn) -> None:
        nonlocal failures
        try:
            detail = fn()
        except Exception as exc:  # report the whole matrix before exiting
            failures += 1
            print(f"FAIL {label}: {exc}", flush=True)
        else:
            print(f"PASS {label}: {detail}", flush=True)

    check("switch SPAN scope", mirror_scope)
    for master, config in MASTERS.items():
        check(f"allowed {master} -> its {len(config['targets'])} targets",
              lambda master=master, targets=config["targets"]: allowed_group(master, targets))
    for op in OPS:
        check(f"allowed {op} -> every PLC", lambda op=op: allowed_group(op, list(PLCS), write=True))

    for source, destination in (("op-1", "scada-1"), ("plc-01", "scada-1"),
                                ("hmi-1", "scada-1")):
        check(f"firewall blocks {source} -> {destination}:502",
              lambda source=source, destination=destination: blocked(source, destination))
    for source, plc in (("hmi-2", "plc-01"), ("hmi-1", "plc-06")):
        check(f"PLC trust list refuses {source} -> {plc}",
              lambda source=source, plc=plc: refused(source, plc))
    check("PLC write policy", rejected_write)
    check("PLC device identification (0x2B/0x0E)", plc_device_id)
    check("PLC function-code set and exceptions", plc_function_codes)
    check("PLC unit-id filter", plc_unit_filter)
    check("PLC connection limit (8 clients)", plc_connection_limit)
    check("P0 management-plane isolation", mgmt_refused)
    check("sensor exactly-once inter-zone visibility", sensor_once)

    # Background OT chatter: NTP allow class, SNMP allow/deny, ICMP scope, syslog delivery.
    check("NTP PLC -> scada-1 succeeds", lambda: ntp_ok("plc-01"))
    check("NTP op-1 -> scada-1 succeeds", lambda: ntp_ok("op-1"))
    check("SNMP scada-1 -> switch SVI succeeds", switch_snmp_allowed)
    check("SNMP historian-1 -> switch SVI rejected by snmpd source ACL",
          lambda: snmpget_blocked("historian-1", SWITCH_SVI_IP, chain=None))
    fw_sup_ip = INFRA_IPS["fw_supervisory"]
    syslog_baseline = len(syslog_drop_matches(ot_ip("op-1"), "161"))
    check("SNMP op-1 -> switch SVI is dropped by firewall forward", snmpget_blocked)
    check("SNMP op-1 -> ot-fw is dropped by firewall input",
          lambda: snmpget_blocked("op-1", fw_sup_ip, chain="input"))
    check("ICMP scada-1 -> plc-01 succeeds", lambda: icmp_allowed("scada-1", ot_ip("plc-01")))
    check("ICMP scada-1 -> ot-fw succeeds", lambda: icmp_allowed("scada-1", fw_sup_ip))
    check("ICMP op-1 -> plc-01 is dropped by firewall forward",
          lambda: icmp_blocked("op-1", ot_ip("plc-01"), chain="forward"))
    check("ICMP plc-01 -> scada-1 is dropped by firewall forward",
          lambda: icmp_blocked("plc-01", ot_ip("scada-1"), chain="forward"))
    check("firewall drop appears in scada-1 syslog as local4.warning",
          lambda: syslog_fw_drop(syslog_baseline, ot_ip("op-1"), "161"))
    check("scada-1 syslog has switch link-up lines", syslog_switch_link_up)

    if failures:
        print(f"policy-check: {failures} failure(s)", file=sys.stderr)
        return 1
    print("policy-check: full live policy passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
