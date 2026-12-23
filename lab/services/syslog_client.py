#!/usr/bin/env python3
"""OT syslog client: switch link/status events and firewall deny forwarding.

Runs in two modes:
  switch   - emits RFC 3164 link-up lines at startup (local7.info) and a
             status summary every 300 s;
  firewall - listens on ot-fw's nftables NFLOG group for `OT_FW_DROP`
             denied-packet records and forwards each one to the scada-1
             collector as local4.warning (RFC 3164). NFLOG is used because
             kernel syslog logging from nftables is suppressed in non-init
             network namespaces on hosts with nf_log_all_netns=0.
All sends are sourced from the node's OT address and targeted at the
generated syslog collector address; the mgmt network is never used.
"""
from __future__ import annotations

import argparse
import socket
import struct
import subprocess
import time
from pathlib import Path

SYSLOG_PORT_DEFAULT = 514
LOCAL4_WARNING = 20 * 8 + 4   # facility local4, severity warning
LOCAL7_INFO = 23 * 8 + 6      # facility local7, severity info

# Linux nfnetlink_log (NFLOG) constants for the firewall deny listener.
NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET = 0
NFULNL_MSG_CONFIG = 1
NFULA_PAYLOAD = 9
NFULA_PREFIX = 10
NFULA_IFINDEX_INDEV = 4
NFULA_IFINDEX_OUTDEV = 5
NFULA_CFG_CMD = 1
NFULA_CFG_MODE = 2
NFULNL_CFG_CMD_BIND = 1
NFULNL_CFG_CMD_PF_UNBIND = 4
NFULNL_CFG_CMD_PF_BIND = 3
NFULNL_COPY_PACKET = 2


def read_config(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def rfc3164_timestamp() -> str:
    now = time.localtime()
    return f"{time.strftime('%b', now)} {now.tm_mday:2d} {time.strftime('%H:%M:%S', now)}"


class Sender:
    def __init__(self, source_ip: str, hostname: str, target: tuple[str, int]):
        self.hostname = hostname
        self.target = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((source_ip, 0))
        self.source_ip = source_ip

    def send(self, facility_severity: int, tag: str, message: str) -> None:
        line = (f"<{facility_severity}>{rfc3164_timestamp()} {self.hostname} "
                f"{tag}: {message}\n")
        self.sock.sendto(line.encode("utf-8"), self.target)


def switch_link_names() -> list[str]:
    try:
        result = subprocess.run(["ip", "-o", "link", "show"],
                                capture_output=True, text=True, timeout=3)
    except Exception:
        result = None
    names: list[str] = []
    if result and result.returncode == 0:
        for raw in result.stdout.splitlines():
            if ": " not in raw:
                continue
            name = raw.split(": ", 1)[1].split(":", 1)[0].split("@", 1)[0].strip()
            if name.startswith("eth") and name != "eth0":
                names.append(name)
            elif name in ("br0", "br0.101"):
                names.append(name)
    if not names:
        names = ["br0", "br0.101"] + [f"eth{i}" for i in range(1, 21)]
    return sorted(names, key=lambda n: (not n.startswith("br"), n))


def run_switch(sender: Sender, interval: float) -> None:
    # Wait briefly so the scada-1 collector is bound after deploy.
    time.sleep(5.0)
    for name in switch_link_names():
        sender.send(LOCAL7_INFO, "kernel", f"{name}: link up, 1000Mb/s, full-duplex")
    while True:
        up = len(switch_link_names())
        sender.send(LOCAL7_INFO, "ot-switch",
                    f"status: {up} OT links up, br0 VLAN filtering active, 0 drops")
        time.sleep(interval)


def nflog_attr(kind: int, payload: bytes) -> bytes:
    length = 4 + len(payload)
    return struct.pack("=HH", length, kind) + payload + b"\x00" * ((-length) % 4)


def open_nflog(group: int) -> socket.socket:
    """Bind an NFLOG netlink group and configure full-packet copies."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    sock.bind((0, 0))
    port_id = sock.getsockname()[0]
    seq = 0

    def config(command: int, family: int, res_id: int, attrs: bytes = b"") -> None:
        nonlocal seq
        body = struct.pack("!BBH", family, 0, res_id) + attrs
        header = struct.pack("=IHHII", 16 + len(body),
                             (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG,
                             0x1, seq, port_id)
        seq += 1
        sock.send(header + body)

    for command in (NFULNL_CFG_CMD_PF_UNBIND, NFULNL_CFG_CMD_PF_BIND):
        config(command, socket.AF_INET, 0,
               nflog_attr(NFULA_CFG_CMD, struct.pack("=B", command)))
    config(NFULNL_CFG_CMD_BIND, socket.AF_UNSPEC, group,
           nflog_attr(NFULA_CFG_CMD, struct.pack("=B", NFULNL_CFG_CMD_BIND)))
    mode = struct.pack("!IBB", 256, NFULNL_COPY_PACKET, 0)
    config(0, socket.AF_UNSPEC, group, nflog_attr(NFULA_CFG_MODE, mode))
    return sock


def parse_nflog(data: bytes) -> str | None:
    """Turn one NFLOG packet message into an RFC 3164 firewall deny message."""
    if len(data) < 20:
        return None
    nl_len, nl_type, _flags, _seq, _pid = struct.unpack("=IHHII", data[:16])
    if nl_type != (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET:
        return None
    prefix = b""
    payload = b""
    indev = outdev = 0
    off = 20  # nlmsghdr (16) + nfgenmsg (4)
    while off + 4 <= nl_len:
        alen, atype = struct.unpack("=HH", data[off:off + 4])
        if alen < 4 or off + alen > nl_len:
            break
        value = data[off + 4:off + alen]
        if atype == NFULA_PREFIX:
            prefix = value
        elif atype == NFULA_PAYLOAD:
            payload = value
        elif atype == NFULA_IFINDEX_INDEV:
            indev = struct.unpack("!I", value[:4])[0] if len(value) >= 4 else 0
        elif atype == NFULA_IFINDEX_OUTDEV:
            outdev = struct.unpack("!I", value[:4])[0] if len(value) >= 4 else 0
        off += (alen + 3) & ~3
    if b"OT_FW_DROP" not in prefix or len(payload) < 20:
        return None
    if payload[0] >> 4 != 4:
        return None
    ihl = (payload[0] & 0x0F) * 4
    if ihl < 20 or len(payload) < ihl:
        return None
    src = socket.inet_ntoa(payload[12:16])
    dst = socket.inet_ntoa(payload[16:20])
    proto_num = payload[9]
    proto = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto_num, str(proto_num))
    parts = ["OT_FW_DROP"]
    for label, index in (("IN", indev), ("OUT", outdev)):
        if index:
            try:
                parts.append(f"{label}={socket.if_indextoname(index)}")
            except OSError:
                parts.append(f"{label}=if{index}")
    parts += [f"SRC={src}", f"DST={dst}", f"PROTO={proto}"]
    if proto in ("TCP", "UDP") and len(payload) >= ihl + 4:
        sport, dport = struct.unpack("!HH", payload[ihl:ihl + 4])
        parts += [f"SPT={sport}", f"DPT={dport}"]
    return " ".join(parts)


def run_firewall(sender: Sender, group: int) -> None:
    while True:
        try:
            sock = open_nflog(group)
        except OSError as exc:
            print(f"syslog-client: cannot open NFLOG group {group}: {exc}", flush=True)
            time.sleep(5)
            continue
        print(f"syslog-client: firewall listening on NFLOG group {group}", flush=True)
        try:
            while True:
                data, _addr = sock.recvfrom(65535)
                message = parse_nflog(data)
                if message:
                    sender.send(LOCAL4_WARNING, "kernel", message)
        except OSError as exc:
            print(f"syslog-client: NFLOG listener stopped: {exc}", flush=True)
            time.sleep(2)
        finally:
            sock.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="OT syslog client (switch or firewall)")
    ap.add_argument("mode", choices=("switch", "firewall"))
    ap.add_argument("source", help="local OT address")
    ap.add_argument("hostname")
    ap.add_argument("config", nargs="?", default="/opt/fw/syslog.conf")
    ap.add_argument("--interval", type=float, default=300.0)
    args = ap.parse_args()
    cfg = read_config(args.config)
    target = (cfg["SYSLOG_SERVER"], int(cfg.get("SYSLOG_PORT", str(SYSLOG_PORT_DEFAULT))))
    sender = Sender(args.source, args.hostname, target)
    print(f"syslog-client: {args.mode} {args.source} -> {target[0]}:{target[1]}", flush=True)
    if args.mode == "switch":
        run_switch(sender, args.interval)
    else:
        run_firewall(sender, int(cfg.get("FW_LOG_GROUP", "1")))


if __name__ == "__main__":
    main()
