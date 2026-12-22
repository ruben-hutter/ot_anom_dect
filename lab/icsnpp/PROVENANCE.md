# Vendored ICSNPP Modbus package (zeek scripts only)

These Zeek scripts are vendored verbatim from
https://github.com/cisagov/icsnpp-modbus at commit
`6dd3dab173169e454a73925d0426d3c019104852` (2026-10-17, post-1.1.x tip;
BSD-3-Clause, © 2023 Battelle Energy Alliance, LLC — see LICENSE.txt).

Only the `scripts/` payload plus license/readme/zkg.meta are kept; the
upstream testing/ and CI files are dropped. Loaded by the sensor image as
`@load icsnpp` (ZKG installs the same files under `share/zeek/site/`).

Re-vendoring:
    git clone --depth 1 https://github.com/cisagov/icsnpp-modbus /tmp/icsnpp-modbus
    rm -rf lab/icsnpp && mkdir lab/icsnpp
    cp /tmp/icsnpp-modbus/scripts/*.zeek /tmp/icsnpp-modbus/{zkg.meta,LICENSE.txt,README.md} lab/icsnpp/
    # update the commit hash here
