#!/usr/bin/env python3
"""Live end-to-end check of the OT zone, firewall, PLC, and sensor policy.

Run from lab/ as `just policy-check` with the 19-container lab deployed. The
probes execute inside the named source containers, so no management-plane
traffic can accidentally satisfy a check. Exit status is non-zero on any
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
    MASTERS,
    OPS,
    OT_DEVICES,
    OT_FW,
    OT_SWITCH,
    PLCS,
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


def transaction_id() -> int:
    # The ephemeral source port is also matched, so reruns remain unambiguous.
    return random.SystemRandom().randint(20000, 65000)


def fw_drop_count() -> int:
    result = docker("exec", f"clab-ot-anom-{OT_FW}", "nft", "--json",
                    "list", "chain", "inet", "ot_zones", "forward")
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
    raise CheckFailure("could not find ot-fw's OT_FW_DROP packet counter")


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
    for port in range(1, len(OT_DEVICES) + 1):
        result = docker("exec", f"clab-ot-anom-{OT_SWITCH}", "tc", "filter", "show",
                        "dev", f"eth{port}", "ingress")
        if "mirred" not in result.stdout:
            raise CheckFailure(f"endpoint eth{port} has no ingress mirror")
    for port in range(len(OT_DEVICES) + 1, sensor_switch_port()):
        result = docker("exec", f"clab-ot-anom-{OT_SWITCH}", "tc", "filter", "show",
                        "dev", f"eth{port}", "ingress")
        if "mirred" in result.stdout:
            raise CheckFailure(f"firewall port eth{port} must not be mirrored")
    return "16 endpoint mirrors; no mirror on any ot-fw access port"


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
    check("P0 management-plane isolation", mgmt_refused)
    check("sensor exactly-once inter-zone visibility", sensor_once)

    if failures:
        print(f"policy-check: {failures} failure(s)", file=sys.stderr)
        return 1
    print("policy-check: full live policy passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
