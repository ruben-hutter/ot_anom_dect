#!/usr/bin/env python3
"""Modbus TCP PLC for one lab node (unit id 1) + heated-loop process sim.

Register map: ir[0] = PV (tenths of °C), ir[1] = heater state 0/1,
hr[0] = setpoint (tenths of °C, read/write). A ~1 Hz sim thread advances a
heated loop with hysteresis thermostat and writes ir[] directly on the data
block (bypassing LoggingSlaveContext) so the server log stays
wire-traffic-only. Every process parameter is a CLI flag so gen_topology.py
can give each PLC its own dynamics; bare `python3 server.py` matches the
original 1-PLC lab and stays unrestricted.

Wire behaviour is a real Modbus/TCP PLC, not a generic pymodbus slave:
supported function codes are the data-access set 01/02/03/04/05/06/15/16,
FC 08 sub 0x0000 (echo) and FC 2B/0E (Read Device Identification, own
objects, never "pymodbus"); everything else (07/0B/0C/11/16/17/18/0x2B
other MEI/unknown FC) returns exception 0x01 without closing the connection.
A malformed MBAP/PDU or protocol id != 0 closes the connection. Optional
flags add the fleet's device limits: `--unit N` answers only unit N (other
unit ids are silently dropped and logged), `--max-clients N` refuses trusted
connections beyond N, `--idle-timeout S` closes idle connections, and
`--response-delay MS` adds a scan-cycle style delay (±2 ms jitter) in front
of every response. `--trusted` closes connections from other L2-reachable
peers and `--writers` returns exception 0x01 for unauthorized FC5/6/15/16;
omitting every flag leaves the standalone server unrestricted.
"""
import logging
import os

# pymodbus logs noisy errors on client disconnects; we only care about the
# request log below (plain print, so nothing can swallow it).
logging.disable(logging.CRITICAL)

import argparse  # noqa: E402
import asyncio  # noqa: E402
import random  # noqa: E402
import re  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from pymodbus.datastore import (  # noqa: E402
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:  # fleet device identity lives in the generator (single source of truth)
    from gen_topology import (
        DEVICE_APP_NAME,
        DEVICE_MODEL,
        DEVICE_REVISION,
        DEVICE_VENDOR,
        DYNAMICS,
    )
    RESTART_MTBF_S = DYNAMICS["plc_restart_mtbf_s"]
except ImportError:  # standalone outside the lab tree: same firmware defaults
    DEVICE_VENDOR = "Ot-Anom Labs"
    DEVICE_MODEL = "Heated Loop Controller"
    DEVICE_APP_NAME = "Heated Loop Controller"
    DEVICE_REVISION = "1.4.2"
    RESTART_MTBF_S = 72 * 3600.0

# --- process simulation defaults (temperatures in tenths of °C) ---
AMBIENT = 200      # ambient temperature 20.0 °C; PV starts here
SP_DEFAULT = 250   # default setpoint 25.0 °C (hr[0] before an operator writes it)
HEAT_GAIN = 3      # heater contribution per tick
LOSS = 0.02        # fraction of (ambient - PV) exchanged with ambient per tick
                   # (max attainable PV = ambient + HEAT_GAIN/LOSS = 35.0 °C)
HYSTERESIS = 10    # thermostat band: ±1.0 °C around the setpoint
NOISE = 2          # process/measurement noise: ±0.2 °C per tick
TICK = 1.0         # simulation tick, seconds (~1 Hz)

FC_NAMES = {
    1: "read coils",
    2: "read discrete inputs",
    3: "read holding registers",
    4: "read input registers",
    5: "write single coil",
    6: "write single register",
    15: "write multiple coils",
    16: "write multiple registers",
}
REGISTERS = 1000
# pymodbus's ModbusSlaveContext shifts every context (wire) address by +1
# before touching the data blocks (one-based datastore). The simulation
# works directly on the blocks, so it must apply the same shift.
DATASTORE_ADDR = 1

# --- Modbus wire behaviour -------------------------------------------------
DATA_FCS = frozenset({1, 2, 3, 4, 5, 6, 15, 16})   # data access (pymodbus)
WRITE_FCS = frozenset({5, 6, 15, 16})              # op-console only in the fleet
DIAG_FC = 0x08                                     # diagnostics: echo only
MEI_FC = 0x2B                                      # encapsulated interface
MEI_READ_DEVICE_ID = 0x0E                          # Read Device Identification
MAX_PDU = 253                                      # spec PDU limit, bytes
# MBAP length counts unit id + PDU. 255 tolerates the 254-byte PDU of a
# 124-register FC16 write (an over-long write must reach execute -> 0x03).
MAX_MBAP_LENGTH = 255
EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_ADDRESS = 0x02
EXC_ILLEGAL_VALUE = 0x03
EXC_SLAVE_FAILURE = 0x04
IDENTITY_CONFORMITY = 0x81   # basic+regular stream access + individual access
RESPONSE_JITTER_MS = 2.0     # scan-cycle jitter around --response-delay

NAME = "plc"  # node name for log lines (set from --name / hostname)


def run_restart_timer(mtbf_s: float) -> None:
    """Exit after one exponential lifetime so the external supervisor cold-starts us."""
    if mtbf_s <= 0:
        return
    lifetime = random.expovariate(1.0 / mtbf_s)
    out(f"restart timer armed: lifetime {lifetime:.3f}s, mean {mtbf_s:g}s")
    time.sleep(lifetime)
    out("restart timer expired; exiting for supervised cold start")
    os._exit(0)


def out(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {NAME}: {msg}", flush=True)


# --------------------------------------------------------------- PDU helpers


def exception_pdu(fc: int, code: int) -> bytes:
    """Exception response PDU: function code | 0x80 followed by the code."""
    return bytes([(fc | 0x80) & 0xFF, code])


def diagnostic_response(pdu: bytes) -> bytes:
    """FC 08 Diagnostics: only sub-function 0x0000 (Return Query Data) is
    offered and echoes the request data; other sub-functions are illegal."""
    if len(pdu) >= 3 and pdu[1] == 0x00 and pdu[2] == 0x00:
        return pdu
    return exception_pdu(DIAG_FC, EXC_ILLEGAL_FUNCTION)


def device_id_objects(vendor: str, product_code: str, revision: str,
                      model: str, user_app: str) -> tuple[tuple[int, str], ...]:
    """Read Device Identification objects: basic (00-02) + regular (05-06).

    The regular category's optional VendorUrl (03) and ProductName (04) are
    omitted; 05 ModelName and 06 UserApplicationName are provided.
    """
    return (
        (0x00, vendor),
        (0x01, product_code),
        (0x02, revision),
        (0x05, model),
        (0x06, user_app),
    )


IDENTITY_BASIC_IDS = frozenset({0x00, 0x01, 0x02})
IDENTITY_REGULAR_IDS = frozenset({0x00, 0x01, 0x02, 0x05, 0x06})


def mei_response(pdu: bytes,
                 objects: tuple[tuple[int, str], ...]) -> bytes | None:
    """FC 0x2B Read Device Identification (MEI 0x0E) response PDU.

    Read code 01 = basic stream, 02 = regular stream, 03 = extended stream
    (served at this device's actual conformity), 04 = one specific object.
    An unknown MEI type is exception 0x01, an illegal read code 0x03 and an
    unknown object for individual access 0x02. Returns None when the request
    PDU has the wrong length (malformed -> connection closed by the caller).
    """
    if len(pdu) < 2:
        return None
    if pdu[1] != MEI_READ_DEVICE_ID:
        return exception_pdu(MEI_FC, EXC_ILLEGAL_FUNCTION)
    if len(pdu) != 4:
        return None
    read_code, object_id = pdu[2], pdu[3]
    if read_code not in (1, 2, 3, 4):
        return exception_pdu(MEI_FC, EXC_ILLEGAL_VALUE)
    if read_code == 4:
        selected = [(oid, val) for oid, val in objects if oid == object_id]
        if not selected:
            return exception_pdu(MEI_FC, EXC_ILLEGAL_ADDRESS)
    else:
        allowed = IDENTITY_BASIC_IDS if read_code == 1 else IDENTITY_REGULAR_IDS
        selected = [(oid, val) for oid, val in objects if oid in allowed]
        if object_id:
            # stream access starts at the requested object; an unknown object
            # id restarts at the beginning (MODBUS spec 6.21)
            start = next((i for i, (oid, _v) in enumerate(selected)
                          if oid == object_id), 0)
            selected = selected[start:]
    body = bytearray([MEI_FC, MEI_READ_DEVICE_ID, read_code,
                      IDENTITY_CONFORMITY, 0x00, 0x00, len(selected)])
    for oid, val in selected:
        data = val.encode("ascii") if isinstance(val, str) else bytes(val)
        body += bytes([oid, len(data)]) + data
    if len(body) > MAX_PDU:
        return None
    return bytes(body)


def product_code(name: str) -> str:
    """OAN-PLC-<nn> derived from the PLC node name (`plc-07` -> OAN-PLC-07)."""
    m = re.search(r"plc-(\d+)$", name or "")
    return f"OAN-PLC-{m.group(1)}" if m else "OAN-PLC-00"


class PolicyRequestHandler(asyncio.Protocol):
    """Per-connection Modbus/TCP handler with PLC device behaviour.

    Class attributes are configured once by main before StartTcpServer. None
    (and 0 for the delay) means unrestricted, preserving the bare
    standalone-server behaviour.
    """

    trusted: frozenset[str] | None = None
    writers: frozenset[str] | None = None
    unit_id: int | None = None
    max_clients: int | None = None
    idle_timeout: float | None = None
    response_delay_ms: float = 0.0
    device_objects: tuple[tuple[int, str], ...] = ()
    connected = 0  # open trusted connections (connection_made/connection_lost)

    def __init__(self, owner=None):
        self.server = owner  # pymodbus ModbusTcpServer (decoder + context)
        self.transport = None
        self.client_address = None
        self.running = False
        self.handler_task = None
        self.receive_queue: asyncio.Queue = asyncio.Queue()
        self._buffer = bytearray()
        self._counted = False
        self._malformed = False
        self._deadline = 0.0

    # -- connection lifecycle ------------------------------------------------
    def peer_ip(self) -> str:
        if self.transport is None:
            return "unknown"
        peer = self.transport.get_extra_info("peername")
        return peer[0] if peer else "unknown"

    def connection_made(self, transport):
        peer = transport.get_extra_info("peername")
        peer_ip = peer[0] if peer else "unknown"
        self.transport = transport
        self.client_address = peer
        cls = type(self)
        if self.trusted is not None and peer_ip not in self.trusted:
            out(f"refused connection from {peer_ip}")
            transport.close()
            return
        if self.max_clients is not None and cls.connected >= self.max_clients:
            out(f"refused connection from {peer_ip}, "
                f"{cls.connected} clients connected")
            transport.close()
            return
        cls.connected += 1
        self._counted = True
        self.running = True
        if self.idle_timeout is not None:
            self._deadline = time.monotonic() + self.idle_timeout
        self.handler_task = asyncio.create_task(self.handle())

    def connection_lost(self, call_exc):
        cls = type(self)
        if self._counted:  # never leak the connection count
            self._counted = False
            cls.connected = max(0, cls.connected - 1)
        while True:  # pick up bytes the handler task had not consumed yet
            try:
                self._buffer.extend(self.receive_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if (self._buffer and not self._malformed
                and not self._complete_frames(self._buffer)):
            out(f"malformed or truncated request from {self.peer_ip()}, "
                "closing connection")
        self.running = False
        if self.handler_task is not None and not self.handler_task.done():
            self.handler_task.cancel()

    @staticmethod
    def _complete_frames(buf: bytes | bytearray) -> bool:
        """True when the buffer holds only whole, well-formed MBAP frames."""
        ptr = 0
        while ptr + 6 <= len(buf):
            _tid, pid, length = struct.unpack(">HHH", bytes(buf[ptr:ptr + 6]))
            if pid != 0 or length < 2 or length > MAX_MBAP_LENGTH:
                return False
            if ptr + 6 + length > len(buf):
                return False
            ptr += 6 + length
        return ptr == len(buf)

    def data_received(self, data):
        if data:
            self.receive_queue.put_nowait(data)

    async def _recv_(self):
        return await self.receive_queue.get()

    # -- framing + dispatch --------------------------------------------------
    async def handle(self):
        try:
            while self.running:
                try:
                    if (self.idle_timeout is not None
                            and self.receive_queue.empty()):
                        remaining = self._deadline - time.monotonic()
                        if remaining <= 0:
                            data = None
                        else:
                            data = await asyncio.wait_for(self._recv_(), remaining)
                    else:
                        data = await self._recv_()
                except asyncio.TimeoutError:
                    data = None
                if data is None:  # nothing arrived before the idle deadline
                    if self.idle_timeout is not None:
                        out(f"closed idle connection from {self.peer_ip()}")
                    self.running = False
                    self.transport.close()
                    return
                if not data:
                    continue
                self._buffer.extend(data)
                if self.idle_timeout is not None:
                    self._deadline = time.monotonic() + self.idle_timeout
                while await self._next_frame():
                    pass
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # never let a bad client crash the server
            out(f"handler error from {self.peer_ip()}: {exc!r}")
            self.running = False
            if self.transport is not None:
                self.transport.close()

    def _close_malformed(self, reason: str) -> None:
        self._malformed = True
        self._buffer.clear()
        out(f"malformed request from {self.peer_ip()}: {reason}; "
            "closing connection")
        self.running = False
        if self.transport is not None:
            self.transport.close()

    async def _next_frame(self) -> bool:
        buf = self._buffer
        if len(buf) < 6:
            return False
        tid, pid, length = struct.unpack(">HHH", bytes(buf[:6]))
        if pid != 0:
            self._close_malformed(f"protocol id {pid}")
            return False
        if length < 2 or length > MAX_MBAP_LENGTH:
            self._close_malformed(f"MBAP length {length}")
            return False
        if len(buf) < 6 + length:
            return False
        frame = bytes(buf[:6 + length])
        del buf[:6 + length]
        await self._dispatch(tid, frame[6], frame[7:])
        return self.running

    async def _dispatch(self, tid: int, uid: int, pdu: bytes) -> None:
        peer_ip = self.peer_ip()
        if self.unit_id is not None and uid != self.unit_id:
            out(f"ignored unit id {uid} from {peer_ip}")
            return
        fc = pdu[0]
        if fc == DIAG_FC:
            response = diagnostic_response(pdu)
        elif fc == MEI_FC:
            response = mei_response(pdu, self.device_objects)
            if response is None:
                self._close_malformed("bad Read Device Identification PDU")
                return
        elif fc not in DATA_FCS:
            response = exception_pdu(fc, EXC_ILLEGAL_FUNCTION)
        elif (fc in WRITE_FCS and self.writers is not None
              and peer_ip not in self.writers):
            out(f"rejected write from {peer_ip} fc={fc}")
            response = exception_pdu(fc, EXC_ILLEGAL_FUNCTION)
        else:
            response = self._execute_data_fc(pdu)
            if response is None:
                self._close_malformed(f"undecodable PDU (fc={fc})")
                return
        await self._send_pdu(tid, uid, response)

    def _execute_data_fc(self, pdu: bytes) -> bytes | None:
        """Decode + execute one data-access request against the datastore.

        Uses the pymodbus request classes so quantity/address validation
        (0x03/0x02) and the logging context stay exactly as before.
        """
        fc = pdu[0]
        try:
            request = self.server.decoder.decode(pdu)
        except Exception:
            return None
        if request is None or request.function_code != fc:
            return None
        try:
            response = request.execute(self.server.context[0])
        except Exception as exc:  # pymodbus could not fulfil the request
            out(f"request failed fc={fc}: {exc!r}")
            return exception_pdu(fc, EXC_SLAVE_FAILURE)
        try:
            return bytes([response.function_code]) + response.encode()
        except Exception:
            return None

    async def _send_pdu(self, tid: int, uid: int, pdu: bytes) -> None:
        if self.response_delay_ms > 0:
            delay = self.response_delay_ms + random.uniform(
                -RESPONSE_JITTER_MS, RESPONSE_JITTER_MS)
            await asyncio.sleep(max(0.0, delay) / 1000.0)
        if self.transport is None or self.transport.is_closing():
            return
        self.transport.write(
            struct.pack(">HHHB", tid, 0, len(pdu) + 1, uid) + pdu)


def parse_ip_list(value: str | None) -> frozenset[str] | None:
    """Parse comma-separated peers; distinguish no flag from an empty list."""
    if value is None:
        return None
    return frozenset(ip.strip() for ip in value.split(",") if ip.strip())


class LoggingSlaveContext(ModbusSlaveContext):
    """Log every read/write against the datastore (addresses as on the wire).

    Only Modbus requests served over TCP pass through here — the simulation
    thread writes to the raw data blocks instead (see run_process).
    """

    def getValues(self, fc_as_hex, address, count=1):
        vals = super().getValues(fc_as_hex, address, count)
        fc = FC_NAMES.get(fc_as_hex, f"fc=0x{fc_as_hex:x}")
        out(f"served {fc} addr={address} count={count} -> {vals}")
        return vals

    def setValues(self, fc_as_hex, address, values):
        super().setValues(fc_as_hex, address, values)
        fc = FC_NAMES.get(fc_as_hex, f"fc=0x{fc_as_hex:x}")
        out(f"applied {fc} addr={address} values={list(values)}")


def build_context(registers=REGISTERS, ambient=AMBIENT, sp_default=SP_DEFAULT):
    """Build the datastore; return (context, ir_block, hr_block).

    The raw blocks are returned so the simulation thread can read/write them
    without producing log lines (the blocks are the same objects the logging
    context wraps, so wire reads see the sim's updates).
    """
    di_block = ModbusSequentialDataBlock(0, [0] * registers)
    co_block = ModbusSequentialDataBlock(0, [0] * registers)
    hr_block = ModbusSequentialDataBlock(0, [0] * registers)
    ir_block = ModbusSequentialDataBlock(0, [0] * registers)
    # seed directly on the raw blocks (wire ir[0]/hr[0] == block addr 1,
    # see DATASTORE_ADDR): PV at ambient, heater off, setpoint at default
    ir_block.setValues(DATASTORE_ADDR, [ambient, 0])
    hr_block.setValues(DATASTORE_ADDR, [sp_default])
    store = LoggingSlaveContext(di=di_block, co=co_block, hr=hr_block, ir=ir_block)
    return ModbusServerContext(slaves=store, single=True), ir_block, hr_block


def run_process(ir_block, hr_block, ambient=AMBIENT, heat_gain=HEAT_GAIN,
                loss=LOSS, hysteresis=HYSTERESIS, noise=NOISE, tick=TICK) -> None:
    """~1 Hz heated-loop simulation: thermostat + first-order physics.

    Writes go straight to the data blocks (not the logging context) so the
    log only shows wire traffic. List slice-assignment under the GIL is
    atomic enough here: wire reads see either the previous or the new state,
    never a torn one that matters at 1 Hz.
    """
    pv = ambient
    heater = False
    while True:
        sp = hr_block.getValues(DATASTORE_ADDR, 1)[0]
        delta = loss * (ambient - pv) + (heat_gain if heater else 0.0)
        delta += random.randint(-noise, noise)
        # registers are 16-bit: clamp so a silly setpoint can't overflow
        pv = int(min(65535, max(0, pv + round(delta))))
        # thermostat with hysteresis around the operator-set setpoint
        if heater:
            if pv >= sp + hysteresis:
                heater = False
        elif pv < sp - hysteresis:
            heater = True
        ir_block.setValues(DATASTORE_ADDR, [pv, int(heater)])
        time.sleep(tick)


def parse_args(argv: list[str] | None = None):
    ap = argparse.ArgumentParser(
        description="Modbus TCP PLC: slave + heated-loop process simulation")
    ap.add_argument("--name", default=socket.gethostname(),
                    help="node name for log lines (default: container hostname)")
    ap.add_argument("--ambient", type=int, default=AMBIENT,
                    help="ambient temperature, tenths of °C (default 200)")
    ap.add_argument("--sp", type=int, default=SP_DEFAULT,
                    help="initial setpoint hr[0], tenths of °C (default 250)")
    ap.add_argument("--heat-gain", type=float, default=HEAT_GAIN,
                    help="heater contribution per tick (default 3)")
    ap.add_argument("--loss", type=float, default=LOSS,
                    help="fraction of (ambient-PV) lost per tick (default 0.02)")
    ap.add_argument("--hysteresis", type=int, default=HYSTERESIS,
                    help="thermostat band ± tenths of °C (default 10)")
    ap.add_argument("--noise", type=int, default=NOISE,
                    help="± noise per tick, tenths of °C (default 2)")
    ap.add_argument("--tick", type=float, default=TICK,
                    help="simulation tick seconds (default 1.0)")
    ap.add_argument("--registers", type=int, default=REGISTERS,
                    help="registers per data space (default 1000)")
    ap.add_argument("--bind", default="0.0.0.0",
                    help="local address to listen on (default 0.0.0.0; the lab "
                         "binds each PLC to its OT data-plane IP)")
    ap.add_argument("--trusted", default=None, metavar="IP,...",
                    help="close connections from peers outside this list "
                         "(default: trust every peer)")
    ap.add_argument("--writers", default=None, metavar="IP,...",
                    help="peers allowed to use FC5/6/15/16; others receive "
                         "Modbus exception 0x01 (default: every trusted peer)")
    ap.add_argument("--unit", type=int, default=None, metavar="N",
                    help="answer only unit id N; other unit ids are silently "
                         "dropped (default: answer every unit id)")
    ap.add_argument("--max-clients", type=int, default=None, metavar="N",
                    help="maximum simultaneous connections (default: unlimited)")
    ap.add_argument("--idle-timeout", type=float, default=None, metavar="S",
                    help="close connections idle for S seconds "
                         "(default: no timeout)")
    ap.add_argument("--response-delay", type=float, default=0.0, metavar="MS",
                    help="delay every response by MS milliseconds ±2 ms jitter "
                         "(default: 0)")
    ap.add_argument("--restart-mtbf", type=float, default=RESTART_MTBF_S, metavar="S",
                    help="exponential supervised restart lifetime, 0 disables "
                         "(default: 72 h)")
    return ap.parse_args(argv)


def main() -> None:
    global NAME
    a = parse_args()
    NAME = a.name
    unit = "any" if a.unit is None else str(a.unit)
    out(f"Modbus TCP slave up on {a.bind}:502 (unit id {unit}), "
        f"{a.registers} registers/space")
    context, ir_block, hr_block = build_context(
        registers=a.registers, ambient=a.ambient, sp_default=a.sp)
    out(
        f"seeded: ir[0]=PV (tenths C, starts {a.ambient / 10:.1f} C), "
        f"ir[1]=heater (0/1), hr[0]=setpoint ({a.sp / 10:.1f} C)"
    )
    sim = threading.Thread(
        target=run_process,
        args=(ir_block, hr_block),
        kwargs=dict(ambient=a.ambient, heat_gain=a.heat_gain, loss=a.loss,
                    hysteresis=a.hysteresis, noise=a.noise, tick=a.tick),
        name="process-sim", daemon=True,
    )
    sim.start()
    restart = threading.Thread(
        target=run_restart_timer, args=(a.restart_mtbf,),
        name="restart-timer", daemon=True)
    restart.start()
    out(
        f"sim: process simulation running ({1 / a.tick:.1f} Hz tick, "
        f"ambient {a.ambient / 10:.1f} C, hysteresis ±{a.hysteresis / 10:.1f} C)"
    )
    PolicyRequestHandler.trusted = parse_ip_list(a.trusted)
    PolicyRequestHandler.writers = parse_ip_list(a.writers)
    PolicyRequestHandler.unit_id = a.unit
    PolicyRequestHandler.max_clients = a.max_clients
    PolicyRequestHandler.idle_timeout = a.idle_timeout
    PolicyRequestHandler.response_delay_ms = a.response_delay
    PolicyRequestHandler.connected = 0
    PolicyRequestHandler.device_objects = device_id_objects(
        DEVICE_VENDOR, product_code(a.name), DEVICE_REVISION,
        DEVICE_MODEL, DEVICE_APP_NAME)
    # A supervised cold restart must be able to rebind while the previous
    # process's client sessions are in TIME_WAIT. Without SO_REUSEADDR,
    # pymodbus can fail create_server and its helper waits forever (its bind
    # error is below logging.CRITICAL, intentionally silenced above).
    StartTcpServer(context=context, address=(a.bind, 502),
                   handler=PolicyRequestHandler, allow_reuse_address=True)


# ---------------------------------------------------------------- selftest


def _parse_device_objects(pdu: bytes) -> tuple[int, dict[int, bytes]]:
    """Split a 2B/0E response PDU into (read_code, {object_id: value})."""
    assert pdu[0] == MEI_FC and pdu[1] == MEI_READ_DEVICE_ID, pdu.hex()
    read_code, count = pdu[2], pdu[6]
    objects: dict[int, bytes] = {}
    pos = 7
    for _ in range(count):
        oid, length = pdu[pos], pdu[pos + 1]
        objects[oid] = pdu[pos + 2:pos + 2 + length]
        pos += 2 + length
    assert pos == len(pdu), (pos, len(pdu))
    return read_code, objects


async def _handler_selftest() -> bool:
    """Exercise the handler's framing/dispatch over a real loopback socket.

    Covers the standalone defaults (any unit id answered, FC 0x01/echo,
    no unit filter) and the unit-id filter (silent drop, connection open)
    without needing a pymodbus server.
    """
    import types

    saved = {k: getattr(PolicyRequestHandler, k) for k in (
        "trusted", "writers", "unit_id", "max_clients", "idle_timeout",
        "response_delay_ms", "device_objects", "connected")}
    PolicyRequestHandler.trusted = None
    PolicyRequestHandler.writers = None
    PolicyRequestHandler.unit_id = None
    PolicyRequestHandler.max_clients = None
    PolicyRequestHandler.idle_timeout = None
    PolicyRequestHandler.response_delay_ms = 0.0
    PolicyRequestHandler.connected = 0
    PolicyRequestHandler.device_objects = device_id_objects(
        DEVICE_VENDOR, product_code("plc-01"), DEVICE_REVISION,
        DEVICE_MODEL, DEVICE_APP_NAME)
    fake_server = types.SimpleNamespace(decoder=None, context=None)

    def frame(pdu: bytes, unit: int, tid: int) -> bytes:
        return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu

    async def exchange(reader, writer, pdu, unit=1, tid=1):
        writer.write(frame(pdu, unit, tid))
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(6), 1.0)
        _tid, _pid, length = struct.unpack(">HHH", header)
        body = await asyncio.wait_for(reader.readexactly(length), 1.0)
        return body[0], body[1:]

    loop = asyncio.get_running_loop()
    srv = await loop.create_server(lambda: PolicyRequestHandler(fake_server),
                                   "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    ok = True
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        unit, resp = await exchange(reader, writer,
                                    bytes([MEI_FC, MEI_READ_DEVICE_ID, 1, 0]),
                                    unit=7)
        ok &= unit == 7 and resp[:2] == bytes([MEI_FC, MEI_READ_DEVICE_ID])
        unit, resp = await exchange(reader, writer, bytes([0x07]), unit=0)
        ok &= unit == 0 and resp == exception_pdu(0x07, EXC_ILLEGAL_FUNCTION)
        echo = bytes([DIAG_FC]) + struct.pack(">HH", 0, 0xBEEF)
        unit, resp = await exchange(reader, writer, echo, unit=0xFE)
        ok &= unit == 0xFE and resp == echo
        writer.close()
        await writer.wait_closed()

        PolicyRequestHandler.unit_id = 1
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        _unit, resp = await exchange(
            reader, writer, bytes([MEI_FC, MEI_READ_DEVICE_ID, 1, 0]), unit=1)
        ok &= resp[:2] == bytes([MEI_FC, MEI_READ_DEVICE_ID])
        writer.write(frame(bytes([MEI_FC, MEI_READ_DEVICE_ID, 1, 0]), 2, 2))
        await writer.drain()
        try:
            await asyncio.wait_for(reader.readexactly(1), 0.2)
            ok = False  # unit 2 must not answer
        except asyncio.TimeoutError:
            pass
        _unit, resp = await exchange(
            reader, writer, bytes([MEI_FC, MEI_READ_DEVICE_ID, 1, 0]), 1, 3)
        ok &= resp[:2] == bytes([MEI_FC, MEI_READ_DEVICE_ID])
        writer.close()
        await writer.wait_closed()
    finally:
        srv.close()
        await srv.wait_closed()
        for key, val in saved.items():
            setattr(PolicyRequestHandler, key, val)
    return ok


def selftest() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and cond

    # standalone defaults: unrestricted (no trust list/limit/unit filter/delay)
    d = parse_args([])
    check(d.trusted is None and d.writers is None and d.unit is None
          and d.max_clients is None and d.idle_timeout is None
          and d.response_delay == 0,
          "standalone defaults: no trust list, limit, unit filter or delay")
    check(PolicyRequestHandler.trusted is None
          and PolicyRequestHandler.unit_id is None
          and PolicyRequestHandler.max_clients is None
          and PolicyRequestHandler.idle_timeout is None
          and PolicyRequestHandler.response_delay_ms == 0,
          "handler defaults are unrestricted")
    f = parse_args(["--unit", "1", "--max-clients", "8",
                    "--idle-timeout", "120", "--response-delay", "5",
                    "--restart-mtbf", "0"])
    check((f.unit, f.max_clients, f.idle_timeout, f.response_delay,
           f.restart_mtbf) == (1, 8, 120, 5, 0),
          "fleet PLC flags parse; zero restart MTBF disables self-restart")
    check(d.restart_mtbf == RESTART_MTBF_S == 72 * 3600,
          "standalone restart lifetime defaults to 72 h from the generator")

    # device identification: basic + regular, conformity 0x81, no pymodbus
    objs = device_id_objects(DEVICE_VENDOR, product_code("plc-07"),
                             DEVICE_REVISION, DEVICE_MODEL, DEVICE_APP_NAME)
    resp = mei_response(bytes([MEI_FC, MEI_READ_DEVICE_ID, 0x01, 0x00]), objs)
    assert resp is not None
    read_code, found = _parse_device_objects(resp)
    check(read_code == 1 and resp[3] == IDENTITY_CONFORMITY
          and resp[4:6] == b"\x00\x00" and set(found) == {0, 1, 2},
          "2B/0E basic read code returns objects 00-02 at conformity 0x81")
    check(found.get(0) == DEVICE_VENDOR.encode()
          and found.get(1) == b"OAN-PLC-07"
          and found.get(2) == DEVICE_REVISION.encode(),
          "device identity is vendor/product (from name)/revision")
    check(b"pymodbus" not in resp.lower(), "device identity never says pymodbus")
    resp = mei_response(bytes([MEI_FC, MEI_READ_DEVICE_ID, 0x02, 0x00]), objs)
    assert resp is not None
    _rc, found = _parse_device_objects(resp)
    check(set(found) == {0, 1, 2, 5, 6} and found[5] == DEVICE_MODEL.encode()
          and found[6] == DEVICE_APP_NAME.encode(),
          "2B/0E regular read code adds ModelName and UserApplicationName")
    resp = mei_response(bytes([MEI_FC, MEI_READ_DEVICE_ID, 0x04, 0x01]), objs)
    assert resp is not None
    _rc, found = _parse_device_objects(resp)
    check(list(found) == [1] and found[1] == b"OAN-PLC-07",
          "2B/0E individual access returns exactly the requested object")
    check(mei_response(bytes([MEI_FC, MEI_READ_DEVICE_ID, 0x04, 0x7F]), objs)
          == exception_pdu(MEI_FC, EXC_ILLEGAL_ADDRESS),
          "2B/0E unknown object under read code 04 is exception 0x02")
    check(mei_response(bytes([MEI_FC, MEI_READ_DEVICE_ID, 0x05, 0x00]), objs)
          == exception_pdu(MEI_FC, EXC_ILLEGAL_VALUE),
          "2B/0E illegal read code is exception 0x03")
    check(mei_response(bytes([MEI_FC, 0x0D, 0x01, 0x00]), objs)
          == exception_pdu(MEI_FC, EXC_ILLEGAL_FUNCTION),
          "2B unknown MEI type is exception 0x01")

    # FC 08: echo sub 0x0000, everything else illegal function (stays open)
    echo = bytes([DIAG_FC, 0x00, 0x00, 0xBE, 0xEF])
    check(diagnostic_response(echo) == echo,
          "FC 08 sub 0x0000 echoes the request data")
    check(diagnostic_response(bytes([DIAG_FC, 0x00, 0x0B, 0x00, 0x00]))
          == exception_pdu(DIAG_FC, EXC_ILLEGAL_FUNCTION),
          "FC 08 other sub-functions are exception 0x01")
    check(product_code("plc-10") == "OAN-PLC-10"
          and product_code("plc-01") == "OAN-PLC-01",
          "product code is derived from the PLC node name")
    check(asyncio.run(_handler_selftest()),
          "handler loopback: standalone defaults unrestricted, unit filter "
          "drops silently")
    print(f"supported data fcs: {sorted(DATA_FCS)}; write fcs: "
          f"{sorted(WRITE_FCS)}; FC 08/0000 + 2B/0E")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    main()
