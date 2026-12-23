#!/bin/sh
# Background OT service dispatcher for the lab node image.
# Every daemon is started by a generated topology exec line or by the
# generated ot-switch setup script; scripts/configs live in /opt/services
# and /opt/fw (bind-mounted read-only from the lab worktree).
set -eu
role="${1:?usage: start.sh ROLE [args...]}"
shift
case "$role" in
  ntp-client)
    exec python3 /opt/services/ntp_client.py "$@"
    ;;
  ntp-server)
    exec chronyd -x -f "$1" -u _chrony -d
    ;;
  snmp-agent)
    exec snmpd -f -Lo -C -c "$1" -p /tmp/snmpd.pid
    ;;
  snmp-poller)
    mkdir -p /var/lib/snmp/cert_indexes
    exec python3 /opt/services/snmp_poller.py "$@"
    ;;
  syslog-server)
    exec python3 /opt/services/syslog_server.py --config "$1" --log /var/log/ot-syslog.log
    ;;
  syslog-client)
    exec python3 /opt/services/syslog_client.py "$@"
    ;;
  icmp-monitor)
    exec python3 /opt/services/icmp_monitor.py "$@"
    ;;
  *)
    echo "start.sh: unknown service role '$role'" >&2
    exit 2
    ;;
esac
