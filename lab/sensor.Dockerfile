# ot-anom sensor image: Zeek (upstream container) + vendored cisagov/icsnpp-modbus
# scripts + a tail-friendly flat log dir. Layered on the upstream zeek image so
# the pinned Zeek build travels with the image (nothing installed at deploy).
#
# The mirrored OT traffic is dissection-only: eth1 has no address and the
# generated topology adds a clsact egress-drop filter, so even a compromised
# sensor cannot answer or inject a frame on the OT tap.
#
# Build: cd lab && docker build -t ot-anom-sensor:latest -f sensor.Dockerfile .
# (just up / just sensor-build rebuilds it when missing — touch this file or
#  the vendored icsnpp/ scripts and run `just sensor-build` after changes.)

FROM zeek/zeek:7.2.1

# tc enforces the one-way tap; tcpdump captures raw BPDUs and verifies that a
# transmit attempt never reaches the switch. Neither is present upstream.
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends iproute2 tcpdump \
 && rm -rf /var/lib/apt/lists/*

# vendored cisagov/icsnpp-modbus scripts (see icsnpp/PROVENANCE.md) — loaded
# from site/local.zeek, the same place a zkg install would put them.
COPY icsnpp/ /usr/local/zeek/share/zeek/site/icsnpp/
# Load icsnpp-modbus plus the background OT chatter analyzers (NTP, SNMP,
# syslog and conn for UDP/ICMP). icsnpp ignores non-Modbus frames, so
# modbus_detailed.log keeps its exact shape.
RUN printf '\n@load icsnpp\nredef Modbus_Extended::additional_tcp_ports += {502/tcp};\n@load base/protocols/conn\n@load base/protocols/ntp\n@load base/protocols/snmp\n@load base/protocols/syslog\n' \
      >> /usr/local/zeek/share/zeek/site/local.zeek

# sensor policy: JSON logs (epoch ts, unset fields omitted), checksum-agnostic
# (the mirrored copies look offloaded to Zeek), flat in /var/log/zeek, and
# unbuffered writes on modbus_detailed.log so the live Tier-1 detector never
# misses end-of-minute events waiting in Zeek's stdio buffer.
RUN printf 'redef LogAscii::use_json = T;\nredef LogAscii::json_timestamps = JSON::TS_EPOCH;\nredef LogAscii::json_include_unset_fields = F;\nredef ignore_checksums = T;\nredef Log::default_logdir = "/var/log/zeek";\nevent zeek_init() &priority=-5 {\n  Log::set_buf(Modbus_Extended::LOG_DETAILED, F);\n}\n' \
      > /usr/local/zeek/share/zeek/site/sensor-local.zeek && \
    printf '@load ./sensor-local\n' >> /usr/local/zeek/share/zeek/site/local.zeek && \
    mkdir -p /var/log/zeek

# entry policy file: just loads site/local (the zeekctl-style policy entry
# point; explicit so `zeek -i eth1 entry` pulls in icsnpp + sensor-local).
RUN printf '@load local\n' > /usr/local/zeek/share/zeek/site/entry.zeek

# The image command sniffs the mirrored OT interface eth1 forever (no IP and
# an egress drop configured by the topology exec), with logs in /var/log/zeek.
CMD ["sh", "-c", "cd /var/log/zeek && exec zeek -i eth1 entry"]
