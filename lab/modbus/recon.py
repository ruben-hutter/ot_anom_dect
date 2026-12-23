#!/usr/bin/env python3
"""Modbus/TCP recon scanner: raw-frame probe of one lab PLC's wire behaviour.

Behaves like a Modbus scanner (nmap modbus-discover / mbpoll class of tool):
raw sockets and MBAP frames, no pymodbus client objects. Sends the PLC
behaviour probe sequence — Read Device Identification (0x2B/0x0E), FC
0x07/0x0B/0x11/0x16/0x17/0x18, FC 08 echo/sub-function, a unit-id sweep (0, 1, 2, 255),
an out-of-range read and an over-long write — prints what came back and
asserts the target PLC behaviour. Non-zero exit on any mismatch.

    python3 recon.py [plc-01]
"""
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gen_topology import (  # noqa: E402
    DEVICE_APP_NAME,
    DEVICE_MODEL,
    DEVICE_REVISION,
    DEVICE_VENDOR,
    MASTERS,
    OPS,
    PLCS,
    ot_ip,
    plc_writer_ips,
)

PORT = 502
UNIT = 1
TIMEOUT = 1.0
RESULT_TIMEOUT = 0.6  # silent-drop unit ids: wait this long for "no response"


def mbap(pdu: bytes, unit: int = UNIT, tid: int = 1) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("peer closed the connection")
        data.extend(chunk)
    return bytes(data)


class Link:
    """One raw Modbus/TCP connection (MBAP + PDU, transaction ids matched)."""

    def __init__(self, host: str):
        self.sock = socket.create_connection((host, PORT), timeout=3.0)
        self.sock.settimeout(TIMEOUT)
        self.tid = 0

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def request(self, pdu: bytes, unit: int = UNIT,
                timeout: float = TIMEOUT) -> bytes | None:
        """Send one request; return the response PDU, or None on timeout."""
        self.tid = (self.tid % 0xFFFF) + 1
        self.sock.settimeout(timeout)
        self.sock.sendall(mbap(pdu, unit, self.tid))
        try:
            header = recv_exact(self.sock, 6)
            tid, pid, length = struct.unpack(">HHH", header)
            body = recv_exact(self.sock, length)
        except (socket.timeout, TimeoutError):
            return None
        if tid != self.tid or pid != 0:
            raise AssertionError(f"bad MBAP header tid={tid} pid={pid}")
        return body[1:]  # drop the echoed unit id

    def rtt_ms(self, pdu: bytes, unit: int = UNIT) -> tuple[bytes | None, float]:
        start = time.perf_counter()
        resp = self.request(pdu, unit)
        return resp, (time.perf_counter() - start) * 1000.0


def parse_device_objects(pdu: bytes) -> tuple[int, int, dict[int, bytes]]:
    """Decode a 2B/0E response PDU -> (read_code, conformity, objects)."""
    if len(pdu) < 7 or pdu[0] != 0x2B or pdu[1] != 0x0E:
        raise ValueError(f"not a 2B/0E response: {pdu.hex()}")
    read_code, conformity, _more, _next, count = pdu[2], pdu[3], pdu[4], pdu[5], pdu[6]
    objects: dict[int, bytes] = {}
    pos = 7
    for _ in range(count):
        oid, length = pdu[pos], pdu[pos + 1]
        objects[oid] = pdu[pos + 2:pos + 2 + length]
        pos += 2 + length
    if pos != len(pdu):
        raise ValueError(f"trailing bytes in 2B/0E response: {pdu.hex()}")
    return read_code, conformity, objects


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "plc-01"
    host = sys.argv[2] if len(sys.argv) > 2 else ot_ip(name)
    print(f"recon {name} ({host}:{PORT}) — raw Modbus/TCP frames", flush=True)
    failures = []

    def check(label: str, cond: bool, detail: str) -> None:
        if not cond:
            failures.append(label)
        print(f"{'PASS' if cond else 'FAIL'} {label}: {detail}", flush=True)

    link = Link(host)
    local_ip = link.sock.getsockname()[0]
    # In the fleet every PLC carries --writers (only the op consoles may write);
    # a standalone server has no write policy at all.
    lab_ips = {ot_ip(n) for n in list(PLCS) + list(MASTERS) + OPS}
    write_policy = local_ip in lab_ips and local_ip not in plc_writer_ips()
    role = "non-writer: write policy active" if write_policy else "writer or standalone"
    print(f"source {local_ip} ({role})", flush=True)
    try:
        # --- response time (scan-cycle style delay in front of every reply) ---
        times = []
        for _ in range(5):
            resp, ms = link.rtt_ms(bytes([4]) + struct.pack(">HH", 0, 2))
            times.append(ms)
            ok = (resp is not None and len(resp) == 6 and resp[0] == 4
                  and resp[1] == 4)
            if not ok:
                break
        mean_ms = sum(times) / len(times)
        check("FC 0x04 response time",
              1.0 <= mean_ms <= 50.0,
              f"mean {mean_ms:.1f} ms over {len(times)} reads "
              f"(min {min(times):.1f}, max {max(times):.1f})")

        # --- Read Device Identification (0x2B/0x0E) -------------------------
        resp = link.request(bytes([0x2B, 0x0E, 0x01, 0x00]))
        check("2B/0E basic read code answered", resp is not None,
              resp.hex() if resp else "no response")
        if resp is not None:
            read_code, conformity, objs = parse_device_objects(resp)
            vendor = objs.get(0x00, b"").decode("ascii", "replace")
            product = objs.get(0x01, b"").decode("ascii", "replace")
            revision = objs.get(0x02, b"").decode("ascii", "replace")
            suffix = name.rsplit("-", 1)[-1] if name.startswith("plc-") else "00"
            check("device id basic objects",
                  read_code == 1 and conformity == 0x81 and set(objs) == {0, 1, 2},
                  f"read_code={read_code} conformity=0x{conformity:02x} "
                  f"objects={sorted(objs)} vendor={vendor!r} "
                  f"product={product!r} revision={revision!r}")
            check("device id consistent and never pymodbus",
                  vendor == DEVICE_VENDOR and product == f"OAN-PLC-{suffix}"
                  and revision == DEVICE_REVISION
                  and b"pymodbus" not in resp.lower(),
                  f"vendor={vendor!r} product={product!r} "
                  f"revision={revision!r}")
        resp = link.request(bytes([0x2B, 0x0E, 0x02, 0x00]))
        ok = False
        detail = resp.hex() if resp else "no response"
        if resp is not None:
            read_code, conformity, objs = parse_device_objects(resp)
            ok = (read_code == 2 and conformity == 0x81
                  and {0x05, 0x06} <= set(objs)
                  and objs.get(0x05) == DEVICE_MODEL.encode()
                  and objs.get(0x06) == DEVICE_APP_NAME.encode()
                  and b"pymodbus" not in resp.lower())
            detail = (f"read_code={read_code} objects={sorted(objs)} "
                      f"model={objs.get(0x05, b'').decode()} "
                      f"app={objs.get(0x06, b'').decode()}")
        check("2B/0E regular read code", ok, detail)
        resp = link.request(bytes([0x2B, 0x0E, 0x04, 0x00]))
        ok = False
        detail = resp.hex() if resp else "no response"
        if resp is not None and resp[:2] == b"\x2b\x0e":
            _rc, _cf, objs = parse_device_objects(resp)
            ok = list(objs) == [0x00] and objs[0x00] == DEVICE_VENDOR.encode()
            detail = f"individual object 00 = {objs.get(0, b'').decode()!r}"
        check("2B/0E individual access", ok, detail)
        resp = link.request(bytes([0x2B, 0x0E, 0x04, 0x7F]))
        check("2B/0E unknown object -> 0x02",
              resp == bytes([0xAB, 0x02]), resp.hex() if resp else "no response")
        resp = link.request(bytes([0x2B, 0x0E, 0x05, 0x00]))
        check("2B/0E illegal read code -> 0x03",
              resp == bytes([0xAB, 0x03]), resp.hex() if resp else "no response")

        # --- function codes the TCP PLC does not implement -> 0x01 ----------
        for label, pdu in (
            ("FC 0x07 Read Exception Status", bytes([0x07])),
            ("FC 0x0B Get Comm Event Counter", bytes([0x0B])),
            ("FC 0x11 Report Server ID", bytes([0x11])),
            ("FC 0x16 Mask Write Register",
             bytes([0x16]) + struct.pack(">HHH", 0, 0xFFFF, 0)),
            ("FC 0x17 Read/Write Multiple Registers",
             bytes([0x17]) + struct.pack(">HHHHB", 0, 1, 0, 1, 2)
             + struct.pack(">H", 260)),
            ("FC 0x18 Read FIFO Queue", bytes([0x18]) + struct.pack(">H", 0)),
            ("unknown FC 0x5A", bytes([0x5A])),
        ):
            resp = link.request(pdu)
            want = bytes([pdu[0] | 0x80, 0x01])
            check(f"{label} -> exception 0x01",
                  resp == want,
                  resp.hex() if resp else "no response (connection closed?)")

        # --- FC 08 diagnostics: echo stays, other sub-functions -> 0x01 -------
        echo = bytes([0x08]) + struct.pack(">HH", 0x0000, 0xBEEF)
        resp = link.request(echo)
        check("FC 0x08 sub 0x0000 echo", resp == echo,
              resp.hex() if resp else "no response")
        resp = link.request(bytes([0x08]) + struct.pack(">HH", 0x000B, 0))
        check("FC 0x08 other sub-function -> 0x01 (connection open)",
              resp == bytes([0x88, 0x01]),
              resp.hex() if resp else "no response")
        resp = link.request(bytes([4]) + struct.pack(">HH", 0, 2))
        check("connection alive after FC 0x08 sub 0x000B",
              resp is not None and resp[0] == 4,
              resp.hex() if resp else "no response")

        # --- unit-id sweep: only unit 1 answers, others silently dropped -----
        for unit in (0, 1, 2, 255):
            pdu = bytes([4]) + struct.pack(">HH", 0, 2)
            resp = link.request(pdu, unit=unit, timeout=RESULT_TIMEOUT)
            if unit == UNIT:
                check(f"unit id {unit} answered",
                      resp is not None and resp[0] == 4 and resp[1] == 4
                      and len(resp) == 6,
                      resp.hex() if resp else "no response")
            else:
                check(f"unit id {unit} silently dropped",
                      resp is None, resp.hex() if resp else "no response (timeout)")
                alive = link.request(pdu, unit=UNIT)
                check(f"connection open after unit id {unit}",
                      alive is not None and alive[0] == 4,
                      alive.hex() if alive else "no response")

        # --- quantity/address validation -------------------------------------
        resp = link.request(bytes([4]) + struct.pack(">HH", 0, 126))
        check("FC 0x04 quantity 126 -> exception 0x03",
              resp == bytes([0x84, 0x03]),
              resp.hex() if resp else "no response")
        resp = link.request(bytes([3]) + struct.pack(">HH", 60000, 2))
        check("out-of-range read -> exception 0x02",
              resp == bytes([0x83, 0x02]),
              resp.hex() if resp else "no response")
        overlong = (bytes([16]) + struct.pack(">HHB", 0, 124, 248)
                    + b"\x00" * 248)
        resp = link.request(overlong)
        if write_policy:
            check("non-writer FC16 write -> exception 0x01 (write policy)",
                  resp == bytes([0x90, 0x01]),
                  resp.hex() if resp else "no response")
        else:
            check("over-long write (FC16 qty 124) -> exception 0x03",
                  resp == bytes([0x90, 0x03]),
                  resp.hex() if resp else "no response")
    finally:
        link.close()

    if failures:
        print(f"recon {name}: {len(failures)} failure(s): "
              + ", ".join(failures), flush=True)
        return 1
    print(f"recon {name}: all PLC behaviour probes passed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
