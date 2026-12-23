#!/bin/sh
# One-shot downtime override + SIGTERM for only the PLC's python child.
set -eu
printf '%s\n' "${1:-8}" > /tmp/modbus-restart-downtime
exec python3 /opt/modbus/proc_signal.py /opt/modbus/server.py
