#!/usr/bin/env python3
"""Modbus TCP slave for one lab PLC (unit id 1) + heated-loop process sim.

Register map: ir[0] = PV (tenths of °C), ir[1] = heater state 0/1,
hr[0] = setpoint (tenths of °C, read/write). A ~1 Hz sim thread advances a
heated loop with hysteresis thermostat and writes ir[] directly on the data
block (bypassing LoggingSlaveContext) so the server log stays
wire-traffic-only. Every process parameter is a CLI flag so gen_topology.py
can give each PLC its own dynamics; bare `python3 server.py` matches the
original 1-PLC lab. In the fleet the generator passes `--bind <OT IP>` so the
slave listens on the node's OT data-plane address only: the mgmt network
never carries Modbus. `--trusted` closes connections from other L2-reachable
peers and `--writers` returns exception 0x01 for unauthorized FC5/6/15/16;
omitting both flags leaves the standalone server unrestricted.
"""
import logging

# pymodbus logs noisy errors on client disconnects; we only care about the
# request log below (plain print, so nothing can swallow it).
logging.disable(logging.CRITICAL)

import argparse  # noqa: E402
import random  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402

from pymodbus.datastore import (  # noqa: E402
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.pdu import ModbusExceptions  # noqa: E402
from pymodbus.server import StartTcpServer  # noqa: E402
from pymodbus.server.async_io import ModbusConnectedRequestHandler  # noqa: E402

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

NAME = "plc"  # node name for log lines (set from --name / hostname)


def out(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {NAME}: {msg}", flush=True)


class PolicyRequestHandler(ModbusConnectedRequestHandler):
    """Pymodbus 3.0 request handler with connection and write allowlists.

    Class attributes are configured once by main before StartTcpServer. None
    means unrestricted, preserving the bare standalone-server behaviour.
    """

    trusted: frozenset[str] | None = None
    writers: frozenset[str] | None = None
    WRITE_FCS = frozenset({5, 6, 15, 16})

    def peer_ip(self) -> str:
        peer = self.transport.get_extra_info("peername")
        return peer[0] if peer else "unknown"

    def connection_made(self, transport):
        peer = transport.get_extra_info("peername")
        peer_ip = peer[0] if peer else "unknown"
        if self.trusted is not None and peer_ip not in self.trusted:
            # Initialize the attributes the parent connection_lost expects,
            # but do not start a Modbus handler or register an active client.
            self.transport = transport
            self.client_address = peer
            out(f"refused connection from {peer_ip}")
            transport.close()
            return
        super().connection_made(transport)

    def execute(self, request, *addr):
        peer_ip = self.peer_ip()
        fc = request.function_code
        if self.writers is not None and fc in self.WRITE_FCS and peer_ip not in self.writers:
            out(f"rejected write from {peer_ip} fc={fc}")
            response = request.doException(ModbusExceptions.IllegalFunction)
            response.transaction_id = request.transaction_id
            response.unit_id = request.unit_id
            self.send(response, *addr)
            return
        super().execute(request, *addr)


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


def parse_args():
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
    return ap.parse_args()


def main() -> None:
    global NAME
    a = parse_args()
    NAME = a.name
    out(f"Modbus TCP slave up on {a.bind}:502 (unit id 1), {a.registers} registers/space")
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
    out(
        f"sim: process simulation running ({1 / a.tick:.1f} Hz tick, "
        f"ambient {a.ambient / 10:.1f} C, hysteresis ±{a.hysteresis / 10:.1f} C)"
    )
    PolicyRequestHandler.trusted = parse_ip_list(a.trusted)
    PolicyRequestHandler.writers = parse_ip_list(a.writers)
    StartTcpServer(context=context, address=(a.bind, 502),
                   handler=PolicyRequestHandler)


if __name__ == "__main__":
    main()
