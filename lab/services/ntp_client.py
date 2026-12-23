#!/usr/bin/env python3
"""Query-only NTP client for the OT background chatter lab.

Sends a valid NTPv4 mode-3 request from the node's OT address every `period`
seconds (with a short burst at startup) and validates the mode-4 reply. It
NEVER adjusts the system clock: containers share the host kernel clock and
must not step it, so this script only opens a UDP socket and prints errors.
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
import time

NTP_PORT = 123
NTP_EPOCH_DELTA = 2208988800


def ntp_timestamp(when: float) -> bytes:
    sec = int(when + NTP_EPOCH_DELTA) & 0xFFFFFFFF
    frac = int((when % 1.0) * (1 << 32)) & 0xFFFFFFFF
    return struct.pack("!II", sec, frac)


def make_request(when: float) -> bytes:
    # LI=0, VN=4, Mode=3 (client); poll exponent 6 (64 s); transmit timestamp set.
    header = bytes([0x23, 0, 6, 0xEC])
    return header + b"\x00" * 36 + ntp_timestamp(when)


def drain(sock: socket.socket) -> None:
    """Discard any late reply left over from a previous query."""
    old_timeout = sock.gettimeout()
    sock.setblocking(False)
    try:
        while True:
            sock.recvfrom(1024)
    except (BlockingIOError, OSError):
        pass
    finally:
        sock.settimeout(old_timeout)


def query(sock: socket.socket, server: str) -> bool:
    request = make_request(time.time())
    sent_xmt = request[40:48]
    drain(sock)
    try:
        sock.sendto(request, (server, NTP_PORT))
    except OSError as exc:
        print(f"ntp-client: cannot send to {server}: {exc}", flush=True)
        return False
    deadline = time.monotonic() + 2.0
    stale = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = (f"{stale} reply(s) did not echo our transmit timestamp"
                      if stale else "timed out")
            print(f"ntp-client: no reply from {server}: {detail}", flush=True)
            return False
        sock.settimeout(remaining)
        try:
            data, _addr = sock.recvfrom(1024)
        except (TimeoutError, socket.timeout, OSError) as exc:
            print(f"ntp-client: no reply from {server}: {exc}", flush=True)
            return False
        if len(data) < 48:
            print(f"ntp-client: short reply from {server} ({len(data)} bytes)", flush=True)
            return False
        mode = data[0] & 0x07
        version = (data[0] >> 3) & 0x07
        stratum = data[1]
        if mode != 4 or version < 3 or not (1 <= stratum <= 15):
            print(f"ntp-client: invalid reply from {server} "
                  f"(version={version} mode={mode} stratum={stratum})", flush=True)
            return False
        if data[24:32] != sent_xmt:
            stale += 1
            continue
        if data[32:48] == b"\x00" * 16:
            print(f"ntp-client: reply from {server} has empty receive/transmit time", flush=True)
            return False
        return True


def main() -> None:
    ap = argparse.ArgumentParser(description="query-only OT NTP client")
    ap.add_argument("server", help="NTP server OT address")
    ap.add_argument("bind", help="local OT address to source queries from")
    ap.add_argument("--period", type=float, default=64.0)
    ap.add_argument("--burst", type=int, default=4)
    ap.add_argument("--burst-gap", type=float, default=2.0)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, 0))
    sock.settimeout(2.0)
    print(f"ntp-client: {args.bind} -> {args.server}:{NTP_PORT} "
          f"every {args.period:g}s, burst {args.burst} (query-only)", flush=True)

    # Give the site server a moment to bind at deploy, then do the startup burst.
    time.sleep(2.0)
    for i in range(args.burst):
        query(sock, args.server)
        if i + 1 < args.burst:
            time.sleep(args.burst_gap)

    next_poll = time.monotonic() + args.period
    while True:
        delay = next_poll - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        query(sock, args.server)
        next_poll += args.period
        if next_poll < time.monotonic():
            next_poll = time.monotonic() + args.period


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
