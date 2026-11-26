# ot-anom lab node image: debian + pymodbus (PLC/poller scripts) + tcpdump
# (capture). Baked once so `just up` doesn't apt-get-install in every node —
# the README's "bake an image when the lab grows" promise.
# Build: cd lab && just image   (just up builds it automatically if missing)
FROM debian:bookworm-slim
# NB: no --no-install-recommends — bookworm's pymodbus (3.0.0.rc1) imports
# pyserial/pyserial-asyncio unconditionally in its server module, and Debian
# ships those as recommends. The old 2-node lab installed them implicitly the
# same way.
RUN apt-get update -qq \
 && apt-get install -y -qq python3-pymodbus tcpdump \
 && rm -rf /var/lib/apt/lists/*
