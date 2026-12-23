# ot-anom lab node image: debian + pymodbus (PLC/poller scripts) + tcpdump
# (capture) + iproute2/iputils-ping + nftables (VLAN switch, ot-fw, diagnostics)
# + chrony (site NTP server) + net-snmp snmpd/snmpget (SNMPv2c agents/NMS).
# Baked once so `just up` doesn't apt-get-install in every node —
# the README's "bake an image when the lab grows" promise.
# Build: cd lab && just node-build
# (just up builds it when missing or older than this Dockerfile)
# Digest pin 2026-12-10: reproducible lab rebuilds (bump the pin deliberately).
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

LABEL org.opencontainers.image.title="ot-anom-node" \
      org.opencontainers.image.description="containerlab fleet node for the ot-anom lab: debian + pymodbus (PLC/poller scripts) + tcpdump" \
      org.opencontainers.image.source="https://github.com/ruben-hutter/ot_anom_dect"

# Runtime deps are explicit (--no-install-recommends): bookworm's pymodbus
# (3.0.0rc1) imports pyserial/pyserial-asyncio unconditionally in its server
# module, so python3-serial + python3-serial-asyncio are named here instead of
# being pulled in implicitly via apt recommends.
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      python3-pymodbus python3-serial python3-serial-asyncio tcpdump \
      iproute2 iputils-ping nftables chrony snmpd snmp \
 && rm -rf /var/lib/apt/lists/*

# Runs as root on purpose: every lab recipe (`just capture`'s tcpdump needs
# CAP_NET_RAW; `just hello/run/pollers` and the topology exec lines)
# uses the container's default user — these are disposable lab containers.
