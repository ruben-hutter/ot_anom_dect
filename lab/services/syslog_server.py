#!/usr/bin/env python3
"""Tiny UDP syslog collector bound only to scada-1's OT address (RFC 3164)."""
from __future__ import annotations

import argparse
import socket
from pathlib import Path


def read_config(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def main() -> None:
    ap = argparse.ArgumentParser(description="OT syslog collector")
    ap.add_argument("--config", default="/opt/fw/syslog.conf")
    ap.add_argument("--log", default="/var/log/ot-syslog.log")
    args = ap.parse_args()
    cfg = read_config(args.config)
    bind_ip = cfg["SYSLOG_SERVER"]
    port = int(cfg.get("SYSLOG_PORT", "514"))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"syslog-server: listening on {bind_ip}:{port} -> {log_path}", flush=True)
    with log_path.open("a", encoding="utf-8", buffering=1) as log:
        while True:
            data, _addr = sock.recvfrom(65535)
            text = data.decode("utf-8", errors="replace")
            for line in text.splitlines():
                if line.strip():
                    log.write(line.rstrip("\r\n") + "\n")
                    log.flush()


if __name__ == "__main__":
    main()
