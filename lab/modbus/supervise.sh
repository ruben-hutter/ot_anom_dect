#!/bin/sh
# Restart one PLC server after an exit. `just plc-restart PLC DOWNTIME` writes
# the one-shot override before killing only the python child, not this loop.
set -u

default_downtime=${1:-8}
shift || true
override=/tmp/modbus-restart-downtime

while :; do
    printf '%s supervisor: starting %s\n' "$(date -u +%H:%M:%S)" "$*"
    "$@"
    status=$?
    downtime=$default_downtime
    if [ -f "$override" ]; then
        read -r requested < "$override" || requested=$default_downtime
        downtime=$requested
        rm -f "$override"
    fi
    printf '%s supervisor: server exited status %s; restarting after %ss\n' \
        "$(date -u +%H:%M:%S)" "$status" "$downtime"
    sleep "$downtime"
done
