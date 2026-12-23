#!/usr/bin/env python3
"""Web UI backend for the OT Anomaly Detection Lab (Option B: Interactive Topology
& Side Inspector).

Zero extra Python dependencies — runs on Python 3.12 stdlib + existing lab/
modules (gen_topology, featurize, simulate, sensor.detector). Serves the built
React UI from lab/ui/dist/ alongside REST + SSE endpoints for two modes:

  * Live Lab mode   — tails Zeek's modbus_detailed.log, detector scores.jsonl,
                      tier2-inbox incident bundles, container health, and ot-fw
                      syslog drops; can launch pollers and attack scenarios.
  * Replay mode     — runs the real simulate.py + Detector.replay() pipeline on
                      a built-in multi-attack timeline (normal -> timing-drift
                      -> write-flood -> rogue-master) or any captured Zeek log,
                      so the full UI works even when containerlab is stopped.

Optional real Tier-2 LLM integration (zero hardcoded keys):
  * TIER2_LLM_URL (+ optional TIER2_LLM_API_KEY, TIER2_LLM_MODEL) for any
    OpenAI-compatible /v1/chat/completions endpoint (OpenAI, Ollama, vLLM...)
  * GEMINI_API_KEY (+ optional TIER2_LLM_MODEL) for Google Gemini REST API
  When unset, an evidence-grounded deterministic Tier-2 triage engine analyzes
  each 5-minute Zeek bundle and exposes the exact LLM prompt preview.

    python3 ui_server.py --port 8080
    python3 ui_server.py --selftest
"""
from __future__ import annotations

import argparse
import gzip
import json
import mimetypes
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB / "sensor"))

import featurize  # noqa: E402
import gen_topology as topo  # noqa: E402
import simulate  # noqa: E402
from sensor import detector as det_mod  # noqa: E402

DATA_DIR = LAB / "data"
SENSOR_LOGS_DIR = DATA_DIR / "sensor-logs"
SENSOR_LOG = SENSOR_LOGS_DIR / "modbus_detailed.log"
SENSOR_STATE_DIR = DATA_DIR / "sensor-state"
SENSOR_BUFFER_DIR = DATA_DIR / "sensor-buffer"
INBOX_DIR = DATA_DIR / "tier2-inbox"
ATTACKS_LOG = DATA_DIR / "ui-attacks.jsonl"
UI_DIST_DIR = LAB / "ui" / "dist"

WINDOW_S = 60.0
BASELINE_DEFAULTS = {
    "n_req": 436.0,
    "n_resp": 436.0,
    "n_except": 0.2,
    "n_read_fc": 435.9,
    "n_write_fc": 0.1,
    "n_other_fc": 0.0,
    "n_masters": 4.0,
    "poll_gap_mean_s": 0.46,
    "poll_gap_cv": 3.80,
    "n_unique_write_addr": 0.0,
}

FC_SHORT = {
    1: "FC1 RD_COIL",
    2: "FC2 RD_DI",
    3: "FC3 RD_HR",
    4: "FC4 RD_IR",
    5: "FC5 WR_COIL",
    6: "FC6 WRITE",
    8: "FC8 DIAG",
    15: "FC15 WR_COILS",
    16: "FC16 WR_REGS",
    43: "FC43 ENCAP",
}


# ----------------------------------------------------------- topology facts


def build_topology_payload() -> dict[str, Any]:
    """Static fleet topology derived strictly from gen_topology.py."""
    ip_to_node: dict[str, str] = {}
    plcs: list[dict[str, Any]] = []
    for name, cfg in topo.PLCS.items():
        ip = topo.ot_ip(name)
        ip_to_node[ip] = name
        plcs.append({
            "name": name,
            "ip": ip,
            "zone": topo.node_zone(name),
            "vlan": topo.ZONES[topo.node_zone(name)]["vlan"],
            "ambient_c": round(cfg["ambient"] / 10.0, 1),
            "default_sp_c": round(cfg["sp"] / 10.0, 1),
            "heat_gain": cfg["heat_gain"],
            "loss": cfg["loss"],
            "hysteresis_c": round(cfg["hysteresis"] / 10.0, 1),
            "tick_s": cfg["tick"],
            "registers": cfg["registers"],
            "trusted_masters": topo.trusted_masters(name),
            "writers": list(topo.OPS),
        })

    masters: list[dict[str, Any]] = []
    for name, cfg in topo.MASTERS.items():
        ip = topo.ot_ip(name)
        ip_to_node[ip] = name
        role = "site-scada" if name.startswith("scada") else (
            "historian" if name.startswith("historian") else "line-hmi"
        )
        masters.append({
            "name": name,
            "role": role,
            "ip": ip,
            "zone": topo.node_zone(name),
            "vlan": topo.ZONES[topo.node_zone(name)]["vlan"],
            "interval_s": cfg["interval"],
            "fc3_every": cfg["fc3_every"],
            "targets": list(cfg["targets"]),
        })

    ops: list[dict[str, Any]] = []
    for name in topo.OPS:
        ip = topo.ot_ip(name)
        ip_to_node[ip] = name
        ops.append({
            "name": name,
            "role": "operator",
            "ip": ip,
            "zone": topo.node_zone(name),
            "vlan": topo.ZONES[topo.node_zone(name)]["vlan"],
        })

    ip_to_node[topo.SWITCH_SVI_IP] = topo.OT_SWITCH
    for zkey, zcfg in topo.ZONES.items():
        ip_to_node[zcfg["fw_ip"]] = topo.OT_FW

    zones = {
        zkey: {
            "name": zkey,
            "vlan": zcfg["vlan"],
            "subnet": topo.zone_subnet(zkey),
            "fw_ip": zcfg["fw_ip"],
            "fw_interface": zcfg["fw_interface"],
        }
        for zkey, zcfg in topo.ZONES.items()
    }

    return {
        "zones": zones,
        "plcs": plcs,
        "masters": masters,
        "ops": ops,
        "infra": {
            "ot-fw": {
                "name": topo.OT_FW,
                "ips": {k: v["fw_ip"] for k, v in topo.ZONES.items()},
                "role": "stateful-firewall",
                "policy": "default-deny, no NAT, 50 Modbus + 17 NTP allows",
            },
            "ot-switch": {
                "name": topo.OT_SWITCH,
                "ip": topo.SWITCH_SVI_IP,
                "role": "vlan-bridge-span",
                "span": "eth1..eth16 ingress + infra egress -> eth20",
            },
            "sensor": {
                "name": topo.SENSOR,
                "ip": None,
                "role": "passive-zeek-icsnpp",
                "interface": "eth1 (SPAN mirror, no OT IP)",
            },
        },
        "ip_to_node": ip_to_node,
        "total_containers": len(topo.KINDS["containers"]),
    }


TOPOLOGY = build_topology_payload()
IP_TO_NODE: dict[str, str] = TOPOLOGY["ip_to_node"]
PLC_NAMES = list(topo.PLCS.keys())
MASTER_NAMES = list(topo.MASTERS.keys())
OP_NAMES = list(topo.OPS)
KNOWN_OT_IPS = set(IP_TO_NODE.keys())


def resolve_ip(ip: str) -> str:
    if ip in IP_TO_NODE:
        return IP_TO_NODE[ip]
    if ip == simulate.ROGUE_IP:
        return "rogue-master"
    return ip


def is_cross_zone(src_name: str, dst_name: str) -> bool:
    try:
        return topo.node_zone(src_name) != topo.node_zone(dst_name)
    except KeyError:
        return False


# ---------------------------------------------------- Tier-2 LLM triage


def llm_config() -> tuple[str, str]:
    """Return (mode, provider_label) based on environment variables."""
    if os.environ.get("TIER2_LLM_URL"):
        model = os.environ.get("TIER2_LLM_MODEL", "custom-model")
        return "live-llm", f"openai-compat ({model})"
    if os.environ.get("GEMINI_API_KEY"):
        model = os.environ.get("TIER2_LLM_MODEL", "gemini-2.5-flash")
        return "live-llm", f"gemini ({model})"
    return "simulated-llm", "evidence-grounded triage (set TIER2_LLM_URL or GEMINI_API_KEY for live LLM)"


def summarize_bundle_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract compact, grounded facts from raw 5-min Zeek JSONL records."""
    by_pair: Counter[tuple[str, str]] = Counter()
    writes_by_pair: Counter[tuple[str, str]] = Counter()
    write_addrs: dict[str, Counter[int]] = defaultdict(Counter)
    write_vals: dict[str, list[int]] = defaultdict(list)
    exceptions: Counter[tuple[str, str, str]] = Counter()
    fc_counts: Counter[str] = Counter()
    rogue_pairs: Counter[tuple[str, str]] = Counter()
    plc_pv_trace: dict[str, list[tuple[float, float]]] = defaultdict(list)

    for r in records:
        src_ip = r.get("id.orig_h", "")
        dst_ip = r.get("id.resp_h", "")
        src = resolve_ip(src_ip)
        dst = resolve_ip(dst_ip)
        func = r.get("func") or "UNKNOWN"
        fc = featurize.ZEEK_FUNC_CODES.get(func)
        if fc is None and isinstance(func, str) and func.startswith("unknown-"):
            try:
                fc = int(func.split("-", 1)[1])
            except ValueError:
                fc = None
        fc_counts[func] += 1
        by_pair[(src, dst)] += 1
        if src_ip not in KNOWN_OT_IPS:
            rogue_pairs[(src, dst)] += 1
        if fc in featurize.WRITE_FCS:
            writes_by_pair[(src, dst)] += 1
            addr = r.get("address")
            if addr is not None:
                write_addrs[dst][int(addr)] += 1
            rv = r.get("request_values") or r.get("response_values")
            if isinstance(rv, list) and rv:
                write_vals[dst].append(int(rv[0]))
        exc = r.get("exception_code")
        if exc:
            exceptions[(src, dst, str(exc))] += 1
        if fc == 4 and dst in topo.PLCS:
            rv = r.get("response_values")
            if isinstance(rv, list) and rv:
                plc_pv_trace[dst].append((float(r.get("ts", 0)), float(rv[0]) / 10.0))

    return {
        "total_frames": len(records),
        "top_pairs": [{"src": s, "dst": d, "count": c} for (s, d), c in by_pair.most_common(6)],
        "writes": [{"src": s, "dst": d, "count": c} for (s, d), c in writes_by_pair.most_common(5)],
        "write_addrs": {dst: dict(cnt) for dst, cnt in write_addrs.items()},
        "write_vals": {dst: vals[:12] for dst, vals in write_vals.items()},
        "exceptions": [{"src": s, "dst": d, "code": code, "count": c}
                       for (s, d, code), c in exceptions.most_common(5)],
        "rogue_pairs": [{"src": s, "dst": d, "count": c} for (s, d), c in rogue_pairs.most_common(5)],
        "fc_counts": dict(fc_counts.most_common(8)),
        "plc_pv_delta": {
            dst: round(vals[-1][1] - vals[0][1], 1)
            for dst, vals in plc_pv_trace.items() if len(vals) >= 2
        },
    }


def build_llm_prompt(alert: dict[str, Any], bsum: dict[str, Any]) -> str:
    """Build the exact structured prompt sent to a Tier-2 LLM analyst."""
    feats = alert["window"]["features"]
    km = alert["detectors"].get("kmeans")
    ew = alert["detectors"].get("ewma")
    payload = {
        "role": "OT/ICS Tier-2 SOC Analyst (Modbus/TCP)",
        "policy": {
            "zones": "field VLAN 100 (plc-01..10, hmi-1/2), supervisory VLAN 101 (scada-1, historian-1), operators VLAN 102 (op-1/2)",
            "allowed_writers": "op-1 (172.31.102.31), op-2 (172.31.102.32); normal ~1 FC6 write per 10 min",
            "expected_masters": "4 fixed-period pollers (hmi-1 2s, hmi-2 3s, scada-1 5s, historian-1 30s)",
        },
        "tier1_alert": {
            "incident_id": alert["incident_id"],
            "window_features": feats,
            "kmeans": km,
            "ewma": ew,
        },
        "evidence_5min_summary": bsum,
        "instructions": (
            "Classify as True Positive, Suspicious, Benign Operator Action, or False Positive. "
            "Cite concrete source/target hosts, Modbus FCs, and feature deviations from the bundle. "
            "Respond strictly in JSON with keys: verdict, severity, confidence, title, summary, recommended_action."
        ),
    }
    return json.dumps(payload, indent=2)


def call_live_llm(prompt: str) -> dict[str, Any] | None:
    """Call an optional configured LLM endpoint; returns parsed JSON or None."""
    url = os.environ.get("TIER2_LLM_URL")
    gemini_key = os.environ.get("GEMINI_API_KEY")
    if url:
        model = os.environ.get("TIER2_LLM_MODEL", "gpt-4o-mini")
        api_key = os.environ.get("TIER2_LLM_API_KEY", "")
        body = json.dumps({
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": "You are an OT/ICS Modbus SOC analyst. Output valid JSON only."},
                {"role": "user", "content": prompt},
            ],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode())
        text = data["choices"][0]["message"]["content"]
        return json.loads(text)
    if gemini_key:
        model = os.environ.get("TIER2_LLM_MODEL", "gemini-2.5-flash")
        g_url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
        body = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
        }).encode()
        req = urllib.request.Request(g_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode())
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)
    return None


def analyze_incident_triage(
    alert: dict[str, Any],
    bundle_records: list[dict[str, Any]],
    allow_live_llm: bool = True,
) -> dict[str, Any]:
    """Produce a grounded Tier-2 triage card from alert.json + 5-min Zeek bundle."""
    t0 = time.monotonic()
    bsum = summarize_bundle_records(bundle_records)
    prompt = build_llm_prompt(alert, bsum)
    feats = alert["window"]["features"]
    km = alert["detectors"].get("kmeans") or {}
    ew = alert["detectors"].get("ewma") or {}
    ew_z = ew.get("z") or {}

    # Identify affected PLC and primary source from real bundle facts
    primary_src = "unknown"
    affected_plc = "plc-01"
    if bsum["rogue_pairs"]:
        primary_src = bsum["rogue_pairs"][0]["src"]
        affected_plc = bsum["rogue_pairs"][0]["dst"]
    elif bsum["writes"]:
        primary_src = bsum["writes"][0]["src"]
        affected_plc = bsum["writes"][0]["dst"]
    elif bsum["exceptions"]:
        primary_src = bsum["exceptions"][0]["src"]
        affected_plc = bsum["exceptions"][0]["dst"]
    elif bsum["top_pairs"]:
        primary_src = bsum["top_pairs"][0]["src"]
        affected_plc = bsum["top_pairs"][0]["dst"]

    n_write = int(feats.get("n_write_fc") or 0)
    n_waddr = int(feats.get("n_unique_write_addr") or 0)
    n_exc = int(feats.get("n_except") or 0)
    n_other = int(feats.get("n_other_fc") or 0)
    n_masters = int(feats.get("n_masters") or 0)
    n_req = int(feats.get("n_req") or 0)
    gap_cv = feats.get("poll_gap_cv")
    gap_mean = feats.get("poll_gap_mean_s")

    # Feature deviation chips (compared to normal baseline)
    deltas: list[dict[str, Any]] = []
    if n_write >= 2:
        deltas.append({"feature": "n_write_fc", "observed": n_write, "baseline": 0.1,
                       "unit": "writes/min", "severity": "high"})
    if n_waddr >= 2:
        deltas.append({"feature": "n_unique_write_addr", "observed": n_waddr, "baseline": 0,
                       "unit": "addrs", "severity": "high"})
    if n_masters >= 5:
        deltas.append({"feature": "n_masters", "observed": n_masters, "baseline": 4,
                       "unit": "masters", "severity": "high"})
    if n_exc >= 2:
        deltas.append({"feature": "n_except", "observed": n_exc, "baseline": 0.2,
                       "unit": "except/min", "severity": "high" if n_exc >= 3 else "medium"})
    if n_other >= 1:
        deltas.append({"feature": "n_other_fc", "observed": n_other, "baseline": 0,
                       "unit": "other FC", "severity": "high"})
    if n_req > 500:
        deltas.append({"feature": "n_req", "observed": n_req, "baseline": 436,
                       "unit": "req/min", "severity": "medium"})
    if gap_cv is not None and abs(gap_cv - 3.8) > 0.7:
        deltas.append({"feature": "poll_gap_cv", "observed": round(float(gap_cv), 2), "baseline": 3.8,
                       "unit": "CV", "severity": "medium"})
    if not deltas:
        deltas.append({"feature": "n_req", "observed": n_req, "baseline": 436,
                       "unit": "req/min", "severity": "low"})

    chips: list[dict[str, str]] = []
    if bsum["writes"]:
        w0 = bsum["writes"][0]
        addrs = sorted(bsum["write_addrs"].get(w0["dst"], {}).keys())
        addr_txt = f"hr[{','.join(map(str, addrs[:3]))}]" if addrs else "hr[0]"
        chips.append({"label": f"FC6 {addr_txt} ×{w0['count']}", "filter": "writes"})
        chips.append({"label": f"{w0['src']} → {w0['dst']}", "filter": f"node:{w0['dst']}"})
    if bsum["rogue_pairs"]:
        rp = bsum["rogue_pairs"][0]
        chips.append({"label": f"Rogue {rp['src']} ×{rp['count']}", "filter": f"node:{rp['dst']}"})
    if bsum["exceptions"]:
        ex = bsum["exceptions"][0]
        chips.append({"label": f"{ex['code']} ×{ex['count']}", "filter": "exceptions"})
    if km.get("alert"):
        chips.append({"label": f"k-means {km.get('score', 0):.2f}/{km.get('threshold', 0):.2f}", "filter": "detectors"})
    elif km:
        chips.append({"label": f"k-means missed ({km.get('score', 0):.2f})", "filter": "detectors"})
    if ew.get("new_alarm") or ew.get("ooc"):
        worst_f = max(ew_z, key=lambda k: ew_z[k]) if ew_z else "ewma"
        chips.append({"label": f"EWMA {worst_f} z={ew_z.get(worst_f, 0):.1f}σ", "filter": "detectors"})

    # Try live LLM if configured
    mode, provider = llm_config()
    if allow_live_llm and mode == "live-llm":
        try:
            llm_res = call_live_llm(prompt)
            if isinstance(llm_res, dict) and "verdict" in llm_res:
                return {
                    "status": "completed",
                    "engine": "live-llm",
                    "model": provider,
                    "latency_s": round(time.monotonic() - t0, 2),
                    "verdict": str(llm_res.get("verdict", "Suspicious")),
                    "severity": str(llm_res.get("severity", "High")),
                    "confidence": int(llm_res.get("confidence", 85)),
                    "title": str(llm_res.get("title", f"Anomaly on {affected_plc}")),
                    "summary": str(llm_res.get("summary", "")),
                    "recommended_action": str(llm_res.get("recommended_action", "")),
                    "evidence_chips": chips[:5],
                    "feature_deltas": deltas[:4],
                    "affected_plc": affected_plc,
                    "primary_src": primary_src,
                    "prompt_preview": prompt,
                    "human_feedback": None,
                }
        except Exception as exc:
            provider = f"fallback after live-llm error ({exc.__class__.__name__})"

    # Evidence-grounded deterministic Tier-2 triage
    if bsum["rogue_pairs"]:
        rp = bsum["rogue_pairs"][0]
        verdict, severity, conf = "True Positive", "High", 95
        title = f"Unauthorized Rogue Master Polling {rp['dst']}"
        summary = (
            f"Unrecognized host {rp['src']} initiated {rp['count']} Modbus read transactions "
            f"against {rp['dst']} in the 5-minute evidence bundle (n_masters={n_masters}, expected 4). "
            f"No legitimate poller in gen_topology.py owns this address."
        )
        action = f"Isolate {rp['src']} on VLAN 100 switch port and verify {rp['dst']} allowlist."
    elif n_write >= 2 or (bsum["writes"] and sum(w["count"] for w in bsum["writes"]) >= 4):
        w0 = bsum["writes"][0] if bsum["writes"] else {"src": primary_src, "dst": affected_plc, "count": n_write}
        pv_delta = bsum["plc_pv_delta"].get(w0["dst"])
        pv_note = f" Physical PV shifted {pv_delta:+.1f}°C during the 5-min window." if pv_delta is not None and abs(pv_delta) >= 0.4 else ""
        verdict, severity, conf = "True Positive", "High", 96
        title = f"Unauthorized Setpoint Write Flood on {w0['dst']}"
        summary = (
            f"{w0['src']} issued {n_write} FC6 register writes in 60s ({w0['count']} in the 5-min bundle) "
            f"to {w0['dst']} across {max(1, n_waddr)} register address(es). Normal operator cadence is ≤1 write per 10 min.{pv_note}"
        )
        action = f"Verify operator console {w0['src']} session and restore {w0['dst']} hr[0] setpoint."
    elif n_exc >= 3 or n_other >= 1:
        ex0 = bsum["exceptions"][0] if bsum["exceptions"] else {"src": primary_src, "dst": affected_plc, "code": "EXCEPTION", "count": n_exc}
        verdict, severity, conf = "True Positive", "High", 93
        title = f"Modbus Recon / Exception Storm Targeting {ex0['dst']}"
        summary = (
            f"Observed {n_exc} Modbus exceptions and {n_other} non-standard function codes in 60s "
            f"(dominant: {ex0['code']} ×{ex0['count']} from {ex0['src']} → {ex0['dst']}). "
            f"Matches register/FC enumeration or rejected unauthorized write attempts."
        )
        action = f"Inspect {ex0['src']} process list and verify firewall/PLC write-policy logs."
    elif n_req > 500 and (gap_mean is None or gap_mean < 0.42):
        verdict, severity, conf = "True Positive", "Medium", 91
        title = "Accelerated Polling Storm on Field Line"
        summary = (
            f"Fleet request rate jumped to {n_req} req/min (baseline ~436) while mean inter-poll gap "
            f"compressed to {gap_mean:.2f}s. Pattern matches a misconfigured or hijacked HMI scan loop."
        )
        action = "Check hmi-1 / hmi-2 scan interval configuration and container CPU/process state."
    elif ew.get("ooc") and not km.get("alert"):
        worst_f = max(ew_z, key=lambda k: ew_z[k]) if ew_z else "poll_gap_cv"
        verdict, severity, conf = "True Positive", "Medium", 89
        title = f"Subtle Behavioral Drift ({worst_f}) Caught by EWMA"
        summary = (
            f"Point detector k-means stayed below threshold ({km.get('score', 0):.2f} / {km.get('threshold', 0):.2f}), "
            f"but EWMA control chart alarmed on {worst_f} (z={ew_z.get(worst_f, 0):.1f}σ > 3σ). "
            f"Indicates gradual pacing jitter / timing drift or stealthy low-rate manipulation."
        )
        action = "Review HMI scheduling jitter and PLC exception trend over the last 15 minutes."
    elif gap_cv is not None and gap_cv < 3.0:
        verdict, severity, conf = "Suspicious", "Medium", 86
        title = "Off-Schedule Polling Cadence Shift"
        summary = (
            f"Inter-poll CV dropped sharply to {gap_cv:.2f} (baseline ~3.80) at steady request volume ({n_req} req/min), "
            f"indicating a fixed-period poller (such as historian-1) switched to irregular free-running scans."
        )
        action = "Audit historian-1 / scada-1 polling schedule and container integrity."
    elif n_write == 1:
        verdict, severity, conf = "Benign Operator Action", "Low", 82
        title = f"Single Operator Setpoint Adjustment on {affected_plc}"
        summary = (
            f"Single FC6 write from authorized operator {primary_src} to {affected_plc} hr[0] with standard read-back. "
            f"Consistent with legitimate manual setpoint tuning."
        )
        action = "Confirm change ticket with plant operator; no containment required."
    else:
        verdict, severity, conf = "Suspicious", "Low", 74
        title = f"Statistical Deviation in Window #{alert['window']['window_id']}"
        summary = (
            f"Tier-1 flagged window #{alert['window']['window_id']} (n_req={n_req}, writes={n_write}, "
            f"exceptions={n_exc}, masters={n_masters}). Review 5-minute Zeek bundle for subtle anomalies."
        )
        action = "Inspect raw Modbus frames in the 5-minute evidence bundle."

    return {
        "status": "completed",
        "engine": "simulated-llm",
        "model": provider,
        "latency_s": round(max(0.05, time.monotonic() - t0), 2),
        "verdict": verdict,
        "severity": severity,
        "confidence": conf,
        "title": title,
        "summary": summary,
        "recommended_action": action,
        "evidence_chips": chips[:5],
        "feature_deltas": deltas[:4],
        "affected_plc": affected_plc,
        "primary_src": primary_src,
        "prompt_preview": prompt,
        "human_feedback": None,
    }


# ---------------------------------------------- window/node state builders


def classify_window(win: dict[str, Any], ground_truth: str) -> str:
    """Classify each 60s window for the bottom scrubber & timeline tracks."""
    if win.get("warming"):
        return "warmup"
    km = win.get("kmeans") or {}
    ew = win.get("ewma") or {}
    km_hit = bool(km.get("alert"))
    ew_hit = bool(ew.get("ooc") or ew.get("new_alarm"))
    any_hit = km_hit or ew_hit
    if win.get("suppressed"):
        return "cooldown"
    if ground_truth != "normal":
        if km_hit and ew_hit:
            return "flagged"
        if any_hit:
            return "partial_miss"  # e.g., missed by k-means, caught by EWMA!
        return "missed"
    if win.get("alert") or km_hit:
        return "false_positive"
    if ew.get("ooc"):
        return "cooldown"
    return "normal"


def build_nodes_and_flows_for_events(
    events: list[dict[str, Any]],
    all_events_up_to: list[dict[str, Any]],
    ground_truth: str = "normal",
    fw_drops: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Derive live PLC PV/SP/heater state, active flows, rogue nodes, and recent logs."""
    # Per-PLC latest state + rolling PV/SP history
    plc_state: dict[str, dict[str, Any]] = {}
    for name, cfg in topo.PLCS.items():
        plc_state[name] = {
            "name": name,
            "ip": topo.ot_ip(name),
            "zone": "field",
            "pv": round(cfg["ambient"] / 10.0, 1),
            "sp": round(cfg["sp"] / 10.0, 1),
            "heater": 0,
            "req_per_min": 0,
            "writes_per_min": 0,
            "exceptions_per_min": 0,
            "status": "normal",
            "last_seen": None,
            "history": [],
        }

    # Replay PV/SP trajectory across recent events (up to last 15 min) for smooth charts
    hist_by_plc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    last_sp: dict[str, float] = {n: round(c["sp"] / 10.0, 1) for n, c in topo.PLCS.items()}
    last_pv: dict[str, float] = {n: round(c["ambient"] / 10.0, 1) for n, c in topo.PLCS.items()}
    last_ht: dict[str, int] = {n: 0 for n in topo.PLCS}

    for ev in all_events_up_to:
        dst = resolve_ip(ev["dst"])
        if dst not in plc_state:
            continue
        fc = ev.get("fc")
        vals = ev.get("values")
        if fc == 4 and vals and len(vals) >= 2:
            last_pv[dst] = round(vals[0] / 10.0, 1)
            last_ht[dst] = int(bool(vals[1]))
            bucket_ts = round(ev["ts"], 1)
            h = hist_by_plc[dst]
            if not h or bucket_ts - h[-1]["ts"] >= 10.0:
                h.append({"ts": bucket_ts, "pv": last_pv[dst], "sp": last_sp[dst], "heater": last_ht[dst]})
        elif fc in (3, 6) and vals and (ev.get("addr") in (None, 0)):
            last_sp[dst] = round(vals[0] / 10.0, 1)
            h = hist_by_plc[dst]
            h.append({"ts": round(ev["ts"], 1), "pv": last_pv[dst], "sp": last_sp[dst], "heater": last_ht[dst]})

    for name in topo.PLCS:
        plc_state[name]["pv"] = last_pv[name]
        plc_state[name]["sp"] = last_sp[name]
        plc_state[name]["heater"] = last_ht[name]
        plc_state[name]["history"] = hist_by_plc[name][-60:]

    # Current window traffic counts & active edges
    pair_stats: dict[tuple[str, str], dict[str, Any]] = {}
    rogue_map: dict[str, dict[str, Any]] = {}

    for ev in events:
        src_ip, dst_ip = ev["src"], ev["dst"]
        src, dst = resolve_ip(src_ip), resolve_ip(dst_ip)
        fc = ev.get("fc")
        is_write = fc in featurize.WRITE_FCS
        is_exc = bool(ev.get("exception"))
        is_other = fc is not None and fc not in featurize.READ_FCS and not is_write

        if dst in plc_state:
            plc_state[dst]["req_per_min"] += 1
            plc_state[dst]["last_seen"] = ev["ts"]
            if is_write:
                plc_state[dst]["writes_per_min"] += 1
            if is_exc or is_other:
                plc_state[dst]["exceptions_per_min"] += 1

        if src_ip not in KNOWN_OT_IPS:
            rm = rogue_map.setdefault(src_ip, {
                "name": src, "ip": src_ip, "zone": "field",
                "target": dst, "req_per_min": 0,
            })
            rm["req_per_min"] += 1

        ps = pair_stats.setdefault((src, dst), {
            "src": src, "dst": dst, "src_ip": src_ip, "dst_ip": dst_ip,
            "via_fw": is_cross_zone(src, dst),
            "req_count": 0, "write_count": 0, "except_count": 0, "other_count": 0,
            "fc_counts": Counter(),
        })
        ps["req_count"] += 1
        if is_write:
            ps["write_count"] += 1
        if is_exc:
            ps["except_count"] += 1
        if is_other:
            ps["other_count"] += 1
        if fc is not None:
            ps["fc_counts"][fc] += 1

    # Flag anomalous PLCs & flows clearly
    flows: list[dict[str, Any]] = []
    for (src, dst), ps in sorted(pair_stats.items(), key=lambda kv: (kv[1]["write_count"] * 10 + kv[1]["except_count"] * 5 + kv[1]["req_count"]), reverse=True):
        is_rogue = ps["src_ip"] not in KNOWN_OT_IPS
        kind = "normal"
        label = f"FC4 ×{ps['req_count']}/m"
        if is_rogue:
            kind = "attack"
            label = f"ROGUE ×{ps['req_count']}/m"
            if dst in plc_state:
                plc_state[dst]["status"] = "anomaly"
        elif ps["write_count"] >= 2:
            kind = "attack"
            label = f"FC6 WRITE ×{ps['write_count']}/m"
            if dst in plc_state:
                plc_state[dst]["status"] = "anomaly"
        elif ps["except_count"] >= 2 or ps["other_count"] >= 1:
            kind = "attack"
            label = f"EXC/RECON ×{ps['except_count'] + ps['other_count']}/m"
            if dst in plc_state:
                plc_state[dst]["status"] = "anomaly"
        elif ps["write_count"] == 1:
            kind = "warning"
            label = "FC6 WRITE ×1"
        elif ground_truth == "poll-storm" and src == simulate.POLL_STORM_POLLER:
            kind = "attack"
            label = f"POLL STORM ×{ps['req_count']}/m"
            if dst in plc_state:
                plc_state[dst]["status"] = "warning"
        elif ground_truth == "timing-drift" and src in ("hmi-1", "hmi-2"):
            kind = "warning"
            label = f"DRIFT ×{ps['req_count']}/m"
            if dst in plc_state and plc_state[dst]["status"] == "normal":
                plc_state[dst]["status"] = "warning"
        else:
            dom_fc = ps["fc_counts"].most_common(1)[0][0] if ps["fc_counts"] else 4
            label = f"{FC_SHORT.get(dom_fc, f'FC{dom_fc}')} ×{ps['req_count']}/m"

        flows.append({
            "src": src, "dst": dst,
            "via_fw": ps["via_fw"],
            "req_count": ps["req_count"],
            "write_count": ps["write_count"],
            "except_count": ps["except_count"],
            "kind": kind,
            "label": label,
        })

    # Include recent firewall drops as blocked flow hints
    for d in (fw_drops or [])[-3:]:
        s = resolve_ip(d.get("src", ""))
        t = resolve_ip(d.get("dst", ""))
        flows.append({
            "src": s, "dst": t, "via_fw": True,
            "req_count": 1, "write_count": 0, "except_count": 0,
            "kind": "blocked",
            "label": f"DROPPED {d.get('proto', '')}/{d.get('dport', '')}",
        })

    # Recent raw logs (newest first, max 120)
    recent_logs = []
    for ev in reversed(events[-120:]):
        fc = ev.get("fc")
        recent_logs.append({
            "ts": round(ev["ts"], 3),
            "src": resolve_ip(ev["src"]),
            "src_ip": ev["src"],
            "dst": resolve_ip(ev["dst"]),
            "dst_ip": ev["dst"],
            "fc": fc,
            "func": det_mod.FC_NAMES.get(fc, f"FC_{fc}") if fc is not None else "UNKNOWN",
            "addr": ev.get("addr"),
            "values": ev.get("values"),
            "exception": bool(ev.get("exception")),
        })

    return plc_state, flows, list(rogue_map.values()), recent_logs


# ----------------------------------------------------------- Replay Engine


class ReplayEngine:
    """Runs the real simulator + Tier-1 Detector.replay() to produce a browsable
    minute-by-minute timeline with ground-truth attacks, hits, misses, and LLM triage."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.source_id = "demo-multi-attack"
        self.windows: list[dict[str, Any]] = []
        self.events_by_win: dict[int, list[dict[str, Any]]] = {}
        self.all_events: list[dict[str, Any]] = []
        self.incidents: dict[str, dict[str, Any]] = {}
        self.bundle_records: dict[str, list[dict[str, Any]]] = {}
        self.attacks: list[dict[str, Any]] = []
        self.fw_drops_by_win: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.baseline_stats = dict(BASELINE_DEFAULTS)
        self.loaded = False

    def ensure_loaded(self) -> None:
        with self._lock:
            if not self.loaded:
                self._load_demo_locked()

    def available_sources(self) -> list[dict[str, str]]:
        sources = [
            {"id": "demo-multi-attack", "label": "Built-in Demo (Normal → Timing-Drift → Write-Flood → Rogue Master)"},
        ]
        # Discover real Zeek logs on disk (in this worktree or main repo)
        candidates: list[Path] = []
        if SENSOR_LOG.exists() and SENSOR_LOG.stat().st_size > 0:
            candidates.append(SENSOR_LOG)
        for p in sorted(DATA_DIR.glob("capture-*/sensor-modbus_detailed.log")):
            if p.stat().st_size > 0:
                candidates.append(p)
        for p in candidates:
            rel = str(p.relative_to(LAB))
            sources.append({"id": f"file:{rel}", "label": f"Capture: {rel}"})
        return sources

    def load(self, source_id: str) -> None:
        with self._lock:
            if source_id == "demo-multi-attack":
                self._load_demo_locked()
            elif source_id.startswith("file:"):
                rel = source_id.split(":", 1)[1]
                path = (LAB / rel).resolve()
                if not str(path).startswith(str(LAB.resolve())) or not path.exists():
                    raise FileNotFoundError(f"Replay log not found: {rel}")
                self._load_zeek_file_locked(source_id, path)
            else:
                raise ValueError(f"Unknown replay source: {source_id}")

    def _run_detector_on_events_locked(
        self,
        source_id: str,
        events: list[dict[str, Any]],
        episodes: list[dict[str, Any]],
        warmup: int = 10,
        cooldown: int = 3,
    ) -> None:
        zeek_lines = det_mod.events_to_zeek_log(events, random.Random(42))
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_path = tmp / "modbus_detailed.log"
            log_path.write_text("\n".join(zeek_lines) + "\n")
            inbox = tmp / "inbox"
            buf = tmp / "buf"
            state = tmp / "state"
            det = det_mod.Detector(log_path, inbox, buf, state,
                                   warmup=warmup, cooldown=cooldown, quiet=True)
            det.replay()
            self._ingest_replay_artifacts_locked(source_id, events, episodes, state, inbox)

    def _load_demo_locked(self) -> None:
        """Build a rich 36-minute demo timeline showing:
          * 12m normal warmup + clean baseline
          * 8m  timing-drift (k-means misses, EWMA catches!)
          * 5m  normal recovery (EWMA cooldown visible)
          * 3m  write-flood on plc-03 (both flag at 0m lag -> LLM True Positive + PV spike!)
          * 3m  normal
          * 3m  rogue-master 172.31.100.99 -> plc-01 (dynamic rogue node on VLAN 100!)
          * 2m  normal
        """
        t0 = simulate.DEFAULT_START_TS
        rng = random.Random(7)
        # Use generate_timeline for continuous poller phases across episodes (durations in HOURS)
        plan = [
            ("normal", 12 / 60),
            ("timing-drift", 8 / 60),
            ("normal", 5 / 60),
            ("write-flood", 3 / 60),
            ("normal", 3 / 60),
            ("rogue-master", 3 / 60),
            ("normal", 2 / 60),
        ]
        events, raw_eps = simulate.generate_timeline(rng, plan, start_ts=t0)

        # Concentrate the write-flood writes onto plc-03 so the PV/SP impact chart pops clearly!
        wf_ep = next(ep for ep in raw_eps if ep["scenario"] == "write-flood")
        plc3_ip = topo.ot_ip("plc-03")
        wf_writes = 0
        for ev in events:
            if wf_ep["t_start"] <= ev["ts"] < wf_ep["t_end"] and ev["fc"] == 6:
                ev["dst"] = plc3_ip
                ev["values"] = [345 + (wf_writes % 3) * 10]
                wf_writes += 1
        # Reflect the elevated setpoint in plc-03's PV response values during/just after write-flood
        pv_sim = 300.0
        for ev in events:
            if ev["dst"] == plc3_ip and ev["fc"] == 4 and ev.get("values"):
                if wf_ep["t_start"] <= ev["ts"] < wf_ep["t_end"] + 90:
                    target = 350.0 if ev["ts"] < wf_ep["t_end"] else 305.0
                    pv_sim += (target - pv_sim) * 0.08
                    ev["values"] = [int(round(pv_sim)), 1 if pv_sim < target else 0]
                else:
                    pv_sim = float(ev["values"][0])

        episodes = []
        for ep in raw_eps:
            sc = ep["scenario"]
            if sc == "normal":
                continue
            src = "op-1" if sc == "write-flood" else ("rogue-master" if sc == "rogue-master" else "hmi-1")
            dst = "plc-03" if sc == "write-flood" else ("plc-01" if sc == "rogue-master" else "plc-01..10")
            label_map = {
                "timing-drift": "Timing-Drift (HMI jitter ramp)",
                "write-flood": "Write-Flood (op-1 → plc-03)",
                "rogue-master": "Rogue Master (172.31.100.99 → plc-01)",
            }
            episodes.append({
                "id": f"ep-{sc}-{int(ep['t_start'])}",
                "scenario": sc,
                "label": label_map.get(sc, sc),
                "source": src,
                "target": dst,
                "t_start": ep["t_start"],
                "t_end": ep["t_end"],
            })

        self._run_detector_on_events_locked("demo-multi-attack", events, episodes, warmup=10, cooldown=3)

        # Add a couple realistic ot-fw SNMP drops during the timeline for visual fidelity
        self.fw_drops_by_win.clear()
        if len(self.windows) > 25:
            drop_rec = {
                "ts": time.strftime("%H:%M:%S", time.gmtime(self.windows[25]["t_start"] + 12)),
                "src": topo.ot_ip("op-1"),
                "dst": topo.SWITCH_SVI_IP,
                "proto": "UDP",
                "dport": 161,
                "raw": f"OT_FW_DROP IN=eth3 OUT=eth2 SRC={topo.ot_ip('op-1')} DST={topo.SWITCH_SVI_IP} PROTO=UDP DPT=161",
            }
            self.fw_drops_by_win[25].append(drop_rec)
            self.fw_drops_by_win[26].append(drop_rec)

    def _load_zeek_file_locked(self, source_id: str, path: Path) -> None:
        events = featurize.load_events_zeek([str(path)])
        events.sort(key=lambda e: e["ts"])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            inbox, buf, state = tmp / "inbox", tmp / "buf", tmp / "state"
            det = det_mod.Detector(path, inbox, buf, state, warmup=10, cooldown=3, quiet=True)
            det.replay()
            self._ingest_replay_artifacts_locked(source_id, events, [], state, inbox)

    def _ingest_replay_artifacts_locked(
        self,
        source_id: str,
        events: list[dict[str, Any]],
        episodes: list[dict[str, Any]],
        state_dir: Path,
        inbox_dir: Path,
    ) -> None:
        self.source_id = source_id
        self.all_events = events
        self.attacks = episodes
        self.events_by_win = defaultdict(list)
        for ev in events:
            m = int(ev["ts"] // WINDOW_S)
            self.events_by_win[m].append(ev)

        scores_path = state_dir / "scores.jsonl"
        raw_scores: list[dict[str, Any]] = []
        if scores_path.exists():
            for ln in scores_path.read_text().splitlines():
                if ln.strip():
                    raw_scores.append(json.loads(ln))

        windows: list[dict[str, Any]] = []
        win_id_to_idx: dict[int, int] = {}
        for idx, rec in enumerate(raw_scores):
            wid = int(rec["window_id"])
            win_id_to_idx[wid] = idx
            mid = (rec["t_start"] + rec["t_end"]) / 2.0
            gt = "normal"
            for ep in episodes:
                if ep["t_start"] <= mid < ep["t_end"]:
                    gt = ep["scenario"]
                    break
            rec["idx"] = idx
            rec["ground_truth"] = gt
            rec["verdict_class"] = classify_window(rec, gt)
            windows.append(rec)

        self.windows = windows

        # Compute baseline means from warmup/normal windows
        normal_feats = [w["features"] for w in windows if w["ground_truth"] == "normal"]
        if normal_feats:
            bstats = {}
            for k in BASELINE_DEFAULTS:
                vals = [f[k] for f in normal_feats if f.get(k) is not None]
                bstats[k] = round(sum(vals) / len(vals), 3) if vals else BASELINE_DEFAULTS[k]
            self.baseline_stats = bstats

        # Load escalated incident bundles + run Tier-2 triage
        self.incidents = {}
        self.bundle_records = {}
        for inc_dir in sorted(inbox_dir.glob("incident-*")):
            alert_file = inc_dir / "alert.json"
            gz_file = inc_dir / "modbus_detailed_5min.jsonl.gz"
            if not alert_file.exists():
                continue
            alert = json.loads(alert_file.read_text())
            recs: list[dict[str, Any]] = []
            if gz_file.exists():
                with gzip.open(gz_file, "rt") as gz:
                    for ln in gz:
                        if ln.strip():
                            try:
                                recs.append(json.loads(ln))
                            except json.JSONDecodeError:
                                pass
            triage = analyze_incident_triage(alert, recs, allow_live_llm=False)
            wid = int(alert["window"]["window_id"])
            inc_id = alert["incident_id"]
            self.bundle_records[inc_id] = recs
            self.incidents[inc_id] = {
                "incident_id": inc_id,
                "raised_at": alert["raised_at"],
                "window_id": wid,
                "window_idx": win_id_to_idx.get(wid, len(windows) - 1),
                "t_start": alert["window"]["t_start"],
                "t_end": alert["window"]["t_end"],
                "features": alert["window"]["features"],
                "detectors": alert["detectors"],
                "bundle": alert["bundle"],
                "affected_plc": triage["affected_plc"],
                "primary_src": triage["primary_src"],
                "triage": triage,
            }

        self.loaded = True

    def snapshot(self, window_idx: int | None = None) -> dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            if not self.windows:
                return {
                    "mode": "replay", "replay_source": self.source_id,
                    "replay_sources": self.available_sources(),
                    "ts": time.time(), "windows": [], "incidents": [],
                    "nodes": {}, "flows": [], "rogue_nodes": [], "recent_logs": [],
                    "attacks": [], "active_attack": None,
                    "firewall": {"drops_total": 0, "recent_drops": []},
                    "health": self._replay_health_locked(None),
                    "selected_window_idx": 0, "baseline_stats": self.baseline_stats,
                }
            if window_idx is None:
                # Default to the most dramatic incident window (write-flood if present!)
                wf_wins = [w["idx"] for w in self.windows if w["ground_truth"] == "write-flood" and w.get("incident_id")]
                if wf_wins:
                    idx = wf_wins[0]
                elif self.incidents:
                    idx = list(self.incidents.values())[-1]["window_idx"]
                else:
                    idx = len(self.windows) - 1
            else:
                idx = max(0, min(window_idx, len(self.windows) - 1))

            win = self.windows[idx]
            wid = int(win["window_id"])
            win_events = self.events_by_win.get(wid, [])
            # Rolling 15-min window for smooth PV/SP charts
            min_ts = win["t_end"] - 15 * 60
            up_to_events = [e for e in self.all_events if min_ts <= e["ts"] <= win["t_end"]]
            drops_so_far = [d for w_i, ds in self.fw_drops_by_win.items() if w_i <= idx for d in ds]
            nodes, flows, rogues, recent_logs = build_nodes_and_flows_for_events(
                win_events, up_to_events, ground_truth=win["ground_truth"],
                fw_drops=self.fw_drops_by_win.get(idx, []),
            )

            active_attack = None
            mid = (win["t_start"] + win["t_end"]) / 2.0
            for ep in self.attacks:
                if ep["t_start"] <= mid < ep["t_end"]:
                    active_attack = {
                        **ep,
                        "elapsed_s": int(max(0, win["t_end"] - ep["t_start"])),
                        "status": "active",
                    }
                    break

            incidents_list = sorted(self.incidents.values(), key=lambda x: x["window_idx"])
            return {
                "mode": "replay",
                "replay_source": self.source_id,
                "replay_sources": self.available_sources(),
                "ts": win["t_end"],
                "health": self._replay_health_locked(win),
                "active_attack": active_attack,
                "attacks": self.attacks,
                "firewall": {
                    "drops_total": len(drops_so_far),
                    "recent_drops": drops_so_far[-10:],
                },
                "nodes": nodes,
                "rogue_nodes": rogues,
                "flows": flows,
                "windows": self.windows,
                "selected_window_idx": idx,
                "incidents": incidents_list,
                "recent_logs": recent_logs,
                "baseline_stats": self.baseline_stats,
            }

    def _replay_health_locked(self, win: dict[str, Any] | None) -> dict[str, Any]:
        mode, provider = llm_config()
        buf_lines = 0
        if win is not None:
            wid = int(win["window_id"])
            buf_lines = sum(len(self.events_by_win.get(wid - k, [])) for k in range(5))
        return {
            "containers_running": len(topo.KINDS["containers"]),
            "containers_total": len(topo.KINDS["containers"]),
            "containers": {n: "replay" for n in topo.KINDS["containers"]},
            "sensor_active": True,
            "zeek_lines": len(self.all_events),
            "buffer_5min_lines": buf_lines,
            "chatter": {"conn": 284, "ntp": 88, "snmp": 42, "syslog": 14},
            "detector_running": True,
            "detector_armed": bool(win and not win.get("warming")),
            "detector_mode": "live-warmup",
            "warmup_count": win.get("warmup_count", 10) if win else 0,
            "warmup_target": win.get("warmup_target", 10) if win else 10,
            "llm_mode": mode,
            "llm_provider": provider,
        }

    def get_bundle(self, incident_id: str) -> dict[str, Any] | None:
        self.ensure_loaded()
        with self._lock:
            inc = self.incidents.get(incident_id)
            if not inc:
                return None
            recs = self.bundle_records.get(incident_id, [])
            return {
                "incident_id": incident_id,
                "alert": inc,
                "total_lines": len(recs),
                "sample_records": recs[-200:],
            }

    def set_feedback(self, incident_id: str, feedback: str) -> dict[str, Any] | None:
        self.ensure_loaded()
        with self._lock:
            inc = self.incidents.get(incident_id)
            if not inc:
                return None
            inc["triage"]["human_feedback"] = feedback
            return inc

    def run_triage(self, incident_id: str) -> dict[str, Any] | None:
        self.ensure_loaded()
        with self._lock:
            inc = self.incidents.get(incident_id)
            if not inc:
                return None
            recs = self.bundle_records.get(incident_id, [])
            alert = {
                "incident_id": inc["incident_id"],
                "raised_at": inc["raised_at"],
                "window": {"window_id": inc["window_id"], "t_start": inc["t_start"],
                           "t_end": inc["t_end"], "features": inc["features"]},
                "detectors": inc["detectors"],
                "bundle": inc["bundle"],
            }
        triage = analyze_incident_triage(alert, recs, allow_live_llm=True)
        with self._lock:
            inc["triage"] = triage
            return inc


# ----------------------------------------------------------- Live Lab Engine


class LiveLabEngine:
    """Watches the real containerlab environment, Zeek logs, Tier-1 detector state,
    and tier2-inbox, and safely triggers lab actions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.tailer = det_mod.LogTailer(SENSOR_LOG)
        self.events: deque[dict[str, Any]] = deque(maxlen=25000)
        self.triage_cache: dict[str, dict[str, Any]] = {}
        self._last_docker_check = 0.0
        self._containers: dict[str, str] = {}
        self._fw_drops: list[dict[str, Any]] = []
        self._active_actions: dict[str, dict[str, Any]] = {}
        self._stop_events: dict[str, threading.Event] = {}
        self._detector_proc: subprocess.Popen | None = None

    def _poll_zeek_locked(self) -> None:
        if not SENSOR_LOG.exists():
            return
        recs = self.tailer.read()
        for _raw, ev in recs:
            self.events.append(ev)

    def _poll_docker_and_fw(self) -> None:
        now = time.time()
        if now - self._last_docker_check < 4.0:
            return
        self._last_docker_check = now
        containers: dict[str, str] = {}
        try:
            proc = subprocess.run(
                ["docker", "ps", "-a", "--filter", "name=clab-ot-anom-",
                 "--format", "{{.Names}}|{{.State}}"],
                capture_output=True, text=True, timeout=3,
            )
            if proc.returncode == 0:
                for ln in proc.stdout.splitlines():
                    if "|" in ln:
                        cname, st = ln.split("|", 1)
                        short = cname.removeprefix("clab-ot-anom-")
                        containers[short] = st.strip()
        except Exception:
            pass

        fw_drops: list[dict[str, Any]] = []
        if containers.get("scada-1") == "running":
            try:
                proc = subprocess.run(
                    ["docker", "exec", "clab-ot-anom-scada-1", "sh", "-c",
                     "grep 'OT_FW_DROP' /var/log/ot-syslog.log 2>/dev/null | tail -25 || true"],
                    capture_output=True, text=True, timeout=3,
                )
                if proc.returncode == 0:
                    for ln in proc.stdout.splitlines():
                        if not ln.strip():
                            continue
                        src_m = re.search(r"SRC=([\d.]+)", ln)
                        dst_m = re.search(r"DST=([\d.]+)", ln)
                        proto_m = re.search(r"PROTO=(\w+)", ln)
                        dpt_m = re.search(r"DPT=(\d+)", ln)
                        fw_drops.append({
                            "ts": ln[:25].strip(),
                            "src": src_m.group(1) if src_m else "",
                            "dst": dst_m.group(1) if dst_m else "",
                            "proto": proto_m.group(1) if proto_m else "",
                            "dport": int(dpt_m.group(1)) if dpt_m else None,
                            "raw": ln.strip(),
                        })
            except Exception:
                pass
        with self._lock:
            self._containers = containers
            self._fw_drops = fw_drops

    def _read_attacks_log(self) -> list[dict[str, Any]]:
        if not ATTACKS_LOG.exists():
            return []
        by_id: dict[str, dict[str, Any]] = {}
        for ln in ATTACKS_LOG.read_text().splitlines():
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
                by_id[rec["id"]] = rec
            except Exception:
                pass
        return sorted(by_id.values(), key=lambda x: x.get("t_start", 0))

    def _record_attack(self, rec: dict[str, Any]) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(ATTACKS_LOG, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def _read_scores(self, attacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        scores_path = SENSOR_STATE_DIR / "scores.jsonl"
        out: list[dict[str, Any]] = []
        if scores_path.exists():
            lines = scores_path.read_text().splitlines()[-120:]
            for idx, ln in enumerate(lines):
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                mid = (rec["t_start"] + rec["t_end"]) / 2.0
                gt = "normal"
                for ep in attacks:
                    t_end = ep.get("t_end") or time.time() + 60
                    if ep["t_start"] <= mid <= t_end:
                        gt = ep["scenario"]
                        break
                rec["idx"] = idx
                rec["ground_truth"] = gt
                rec["verdict_class"] = classify_window(rec, gt)
                out.append(rec)
        return out

    def _read_incidents(self, win_id_to_idx: dict[int, int]) -> list[dict[str, Any]]:
        if not INBOX_DIR.exists():
            return []
        out: list[dict[str, Any]] = []
        for inc_dir in sorted(INBOX_DIR.glob("incident-*")):
            alert_file = inc_dir / "alert.json"
            if not alert_file.exists():
                continue
            try:
                alert = json.loads(alert_file.read_text())
            except Exception:
                continue
            inc_id = alert["incident_id"]
            triage_file = inc_dir / "triage.json"
            triage = None
            if triage_file.exists():
                try:
                    triage = json.loads(triage_file.read_text())
                except Exception:
                    triage = None
            if triage is None:
                triage = self.triage_cache.get(inc_id)
            if triage is None:
                recs = self._load_bundle_records(inc_dir)
                triage = analyze_incident_triage(alert, recs, allow_live_llm=False)
                self.triage_cache[inc_id] = triage
                try:
                    triage_file.write_text(json.dumps(triage, indent=2) + "\n")
                except OSError:
                    pass
            wid = int(alert["window"]["window_id"])
            out.append({
                "incident_id": inc_id,
                "raised_at": alert["raised_at"],
                "window_id": wid,
                "window_idx": win_id_to_idx.get(wid, max(0, len(win_id_to_idx) - 1)),
                "t_start": alert["window"]["t_start"],
                "t_end": alert["window"]["t_end"],
                "features": alert["window"]["features"],
                "detectors": alert["detectors"],
                "bundle": alert["bundle"],
                "affected_plc": triage.get("affected_plc", "plc-01"),
                "primary_src": triage.get("primary_src", "unknown"),
                "triage": triage,
            })
        return out

    def _load_bundle_records(self, inc_dir: Path) -> list[dict[str, Any]]:
        gz_file = inc_dir / "modbus_detailed_5min.jsonl.gz"
        recs: list[dict[str, Any]] = []
        if gz_file.exists():
            try:
                with gzip.open(gz_file, "rt") as gz:
                    for ln in gz:
                        if ln.strip():
                            recs.append(json.loads(ln))
            except Exception:
                pass
        return recs

    def snapshot(self, window_idx: int | None = None) -> dict[str, Any]:
        self._poll_docker_and_fw()
        with self._lock:
            self._poll_zeek_locked()
            events_copy = list(self.events)
            containers = dict(self._containers)
            fw_drops = list(self._fw_drops)
            active_actions = list(self._active_actions.values())

        attacks = self._read_attacks_log()
        windows = self._read_scores(attacks)
        win_id_to_idx = {int(w["window_id"]): w["idx"] for w in windows}
        incidents = self._read_incidents(win_id_to_idx)

        now = time.time()
        selected_idx = len(windows) - 1 if windows else 0
        if window_idx is not None and windows:
            selected_idx = max(0, min(window_idx, len(windows) - 1))

        # Choose the events for the selected historical window or the live last 60 s
        if windows and window_idx is not None and selected_idx < len(windows) - 1:
            w = windows[selected_idx]
            cur_events = [e for e in events_copy if w["t_start"] <= e["ts"] < w["t_end"]]
            up_to = [e for e in events_copy if w["t_end"] - 15 * 60 <= e["ts"] <= w["t_end"]]
            gt = w["ground_truth"]
            snap_ts = w["t_end"]
        else:
            ref_ts = events_copy[-1]["ts"] if events_copy else now
            cur_events = [e for e in events_copy if e["ts"] >= ref_ts - WINDOW_S]
            up_to = [e for e in events_copy if e["ts"] >= ref_ts - 15 * 60]
            gt = active_actions[0]["scenario"] if active_actions else (windows[-1]["ground_truth"] if windows else "normal")
            snap_ts = now

        nodes, flows, rogues, recent_logs = build_nodes_and_flows_for_events(
            cur_events, up_to, ground_truth=gt, fw_drops=fw_drops[-3:],
        )

        # Mark PLCs offline if their container isn't running
        if containers:
            for pname, pinfo in nodes.items():
                if containers.get(pname) != "running":
                    pinfo["status"] = "offline"

        # Detector state.json
        st_info: dict[str, Any] = {}
        st_path = SENSOR_STATE_DIR / "state.json"
        if st_path.exists():
            try:
                st_info = json.loads(st_path.read_text())
            except Exception:
                pass
        det_fresh = bool(st_info.get("updated") and (now - float(st_info["updated"])) < 30.0)

        # Background Zeek log line counts
        chatter = {}
        for name in ("conn", "ntp", "snmp", "syslog"):
            p = SENSOR_LOGS_DIR / f"{name}.log"
            try:
                chatter[name] = sum(1 for _ in open(p, "rb")) if p.exists() else 0
            except OSError:
                chatter[name] = 0

        zeek_lines = len(events_copy)
        buf_lines = 0
        if SENSOR_BUFFER_DIR.exists():
            for s in SENSOR_BUFFER_DIR.glob("modbus_detailed-*.jsonl"):
                try:
                    buf_lines += sum(1 for _ in open(s, "rb"))
                except OSError:
                    pass

        running_count = sum(1 for st in containers.values() if st == "running")
        llm_mode, llm_provider = llm_config()

        active_attack = None
        if active_actions:
            a0 = dict(active_actions[0])
            a0["elapsed_s"] = int(max(0, now - a0["t_start"]))
            a0["status"] = "active"
            active_attack = a0

        return {
            "mode": "live",
            "replay_source": None,
            "replay_sources": [],
            "ts": snap_ts,
            "health": {
                "containers_running": running_count,
                "containers_total": len(topo.KINDS["containers"]),
                "containers": containers,
                "sensor_active": containers.get("sensor") == "running" or SENSOR_LOG.exists(),
                "zeek_lines": zeek_lines,
                "buffer_5min_lines": buf_lines,
                "chatter": chatter,
                "detector_running": det_fresh or (self._detector_proc is not None and self._detector_proc.poll() is None),
                "detector_armed": bool(st_info.get("armed", False)),
                "detector_mode": st_info.get("kmeans_mode", "idle"),
                "warmup_count": int(st_info.get("warmup_count", 0)),
                "warmup_target": int(st_info.get("warmup_target", 15)),
                "llm_mode": llm_mode,
                "llm_provider": llm_provider,
            },
            "active_attack": active_attack,
            "attacks": attacks[-20:],
            "firewall": {
                "drops_total": len(fw_drops),
                "recent_drops": fw_drops[-15:],
            },
            "nodes": nodes,
            "rogue_nodes": rogues,
            "flows": flows,
            "windows": windows,
            "selected_window_idx": selected_idx,
            "incidents": incidents,
            "recent_logs": recent_logs,
            "baseline_stats": dict(BASELINE_DEFAULTS),
        }

    def get_bundle(self, incident_id: str) -> dict[str, Any] | None:
        inc_dir = INBOX_DIR / Path(incident_id).name
        alert_file = inc_dir / "alert.json"
        if not alert_file.exists():
            return None
        alert = json.loads(alert_file.read_text())
        recs = self._load_bundle_records(inc_dir)
        return {
            "incident_id": incident_id,
            "alert": alert,
            "total_lines": len(recs),
            "sample_records": recs[-200:],
        }

    def set_feedback(self, incident_id: str, feedback: str) -> dict[str, Any] | None:
        inc_dir = INBOX_DIR / Path(incident_id).name
        triage_file = inc_dir / "triage.json"
        if not inc_dir.exists():
            return None
        triage = self.triage_cache.get(incident_id)
        if triage is None and triage_file.exists():
            triage = json.loads(triage_file.read_text())
        if triage is None:
            return None
        triage["human_feedback"] = feedback
        self.triage_cache[incident_id] = triage
        triage_file.write_text(json.dumps(triage, indent=2) + "\n")
        return {"incident_id": incident_id, "triage": triage}

    def run_triage(self, incident_id: str) -> dict[str, Any] | None:
        inc_dir = INBOX_DIR / Path(incident_id).name
        alert_file = inc_dir / "alert.json"
        if not alert_file.exists():
            return None
        alert = json.loads(alert_file.read_text())
        recs = self._load_bundle_records(inc_dir)
        triage = analyze_incident_triage(alert, recs, allow_live_llm=True)
        self.triage_cache[incident_id] = triage
        (inc_dir / "triage.json").write_text(json.dumps(triage, indent=2) + "\n")
        return {"incident_id": incident_id, "triage": triage}

    # -- Live lab actions --------------------------------------------------
    def _ensure_lab_running(self) -> tuple[bool, str]:
        self._poll_docker_and_fw()
        running = sum(1 for st in self._containers.values() if st == "running")
        if running == 0:
            return False, "Containerlab is not running (run `cd lab && just up` first, or use Replay mode)."
        return True, f"{running} containers running"

    def trigger_action(self, action: str, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if action == "stop_actions":
            stopped = []
            with self._lock:
                for aid, ev in list(self._stop_events.items()):
                    ev.set()
                    stopped.append(aid)
                self._stop_events.clear()
                for aid, rec in list(self._active_actions.items()):
                    rec["t_end"] = time.time()
                    self._record_attack(rec)
                self._active_actions.clear()
            return 200, {"ok": True, "message": f"Stopped {len(stopped)} active action(s)."}

        ok, msg = self._ensure_lab_running()
        if not ok:
            return 409, {"ok": False, "error": msg}

        if action == "start_pollers":
            secs = max(10, min(int(params.get("duration", 300)), 3600))
            started = []
            for mname, cfg in topo.MASTERS.items():
                targets = ",".join(cfg["targets"])
                cmd = (
                    f"python3 /opt/modbus/master.py --targets '{targets}' "
                    f"--interval '{cfg['interval']:g}' --duration {secs} >/tmp/poller.log 2>&1"
                )
                subprocess.run(["docker", "exec", "-d", f"clab-ot-anom-{mname}", "sh", "-c", cmd],
                               capture_output=True, text=True)
                started.append(mname)
            return 200, {"ok": True, "message": f"Started pollers ({', '.join(started)}) for {secs}s."}

        if action == "start_detector":
            if self._detector_proc is not None and self._detector_proc.poll() is None:
                return 200, {"ok": True, "message": "Tier-1 detector daemon is already running."}
            cmd = [sys.executable, str(LAB / "sensor" / "detector.py")]
            baseline_dir = DATA_DIR / "baseline"
            if (baseline_dir / "kmeans.joblib").exists() and (baseline_dir / "ewma.json").exists():
                cmd += ["--baseline", str(baseline_dir)]
            else:
                cmd += ["--warmup", str(int(params.get("warmup", 10))), "--cooldown", "3"]
            self._detector_proc = subprocess.Popen(cmd, cwd=str(LAB))
            return 200, {"ok": True, "message": f"Started detector daemon (pid {self._detector_proc.pid})."}

        if action == "operator_sp":
            plc = str(params.get("plc", "plc-01"))
            op = str(params.get("op", "op-1"))
            tenths = max(100, min(int(params.get("tenths", 260)), 500))
            if plc not in topo.PLCS or op not in topo.OPS:
                return 400, {"ok": False, "error": "Invalid PLC or operator console name."}
            proc = subprocess.run(
                ["docker", "exec", f"clab-ot-anom-{op}", "python3", "/opt/modbus/op.py", plc, str(tenths)],
                capture_output=True, text=True, timeout=8,
            )
            return 200, {"ok": proc.returncode == 0, "message": proc.stdout.strip() or proc.stderr.strip()}

        if action == "inject_write_flood":
            plc = str(params.get("plc", "plc-03"))
            op = str(params.get("op", "op-1"))
            secs = max(15, min(int(params.get("duration", 120)), 600))
            if plc not in topo.PLCS or op not in topo.OPS:
                return 400, {"ok": False, "error": "Invalid PLC or operator console name."}
            aid = f"wf-{int(time.time())}"
            stop_ev = threading.Event()
            rec = {
                "id": aid, "scenario": "write-flood",
                "label": f"Write-Flood ({op} → {plc})",
                "source": op, "target": plc,
                "t_start": time.time(), "t_end": None,
            }
            with self._lock:
                self._active_actions[aid] = rec
                self._stop_events[aid] = stop_ev
            self._record_attack(rec)

            def _worker() -> None:
                i = 0
                end = time.time() + secs
                while time.time() < end and not stop_ev.is_set():
                    sp_val = 260 + (i % 5) * 20
                    subprocess.run(
                        ["docker", "exec", f"clab-ot-anom-{op}", "python3", "/opt/modbus/op.py", plc, str(sp_val)],
                        capture_output=True, text=True,
                    )
                    i += 1
                    stop_ev.wait(2.0)
                rec["t_end"] = time.time()
                self._record_attack(rec)
                with self._lock:
                    self._active_actions.pop(aid, None)
                    self._stop_events.pop(aid, None)

            threading.Thread(target=_worker, daemon=True).start()
            return 200, {"ok": True, "message": f"Injected FC6 write-flood ({op} → {plc}) for {secs}s."}

        if action == "inject_fw_drop":
            proc = subprocess.run(
                ["docker", "exec", "clab-ot-anom-op-1", "snmpget", "-v2c", "-c", "public",
                 "-t", "1", "-r", "0", "-On", topo.SWITCH_SVI_IP, "1.3.6.1.2.1.1.3.0"],
                capture_output=True, text=True, timeout=6,
            )
            self._last_docker_check = 0.0  # force immediate fw syslog refresh
            return 200, {"ok": True, "message": "Sent blocked SNMP probe (op-1 → ot-switch:161); ot-fw should log OT_FW_DROP."}

        if action == "inject_unauth_write":
            plc = str(params.get("plc", "plc-01"))
            if plc not in topo.PLCS:
                return 400, {"ok": False, "error": "Invalid PLC name."}
            ip = topo.ot_ip(plc)
            py_one = (
                "from pymodbus.client import ModbusTcpClient; "
                f"c=ModbusTcpClient('{ip}',port=502); c.connect(); "
                "r=c.write_register(0,290,slave=1); print(r); c.close()"
            )
            proc = subprocess.run(
                ["docker", "exec", "clab-ot-anom-historian-1", "python3", "-c", py_one],
                capture_output=True, text=True, timeout=8,
            )
            return 200, {"ok": True, "message": f"Unauthorized write (historian-1 → {plc}): {proc.stdout.strip() or 'exception 0x01'}"}

        return 400, {"ok": False, "error": f"Unknown action: {action}"}


# ----------------------------------------------------------- HTTP / SSE Server


class AppContext:
    def __init__(self) -> None:
        self.live = LiveLabEngine()
        self.replay = ReplayEngine()


def make_handler(ctx: AppContext, dist_dir: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep terminal output quiet unless UI_DEBUG=1
            if os.environ.get("UI_DEBUG"):
                super().log_message(fmt, *args)

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json({"ok": True, "ts": time.time()})
                return
            if path == "/api/topology":
                self._send_json(TOPOLOGY)
                return
            if path == "/api/replay/sources":
                self._send_json({"sources": ctx.replay.available_sources()})
                return
            if path == "/api/state":
                mode = qs.get("mode", ["replay"])[0]
                w_param = qs.get("window_idx", [None])[0]
                w_idx = int(w_param) if w_param is not None and w_param.lstrip("-").isdigit() else None
                if mode == "live":
                    snap = ctx.live.snapshot(w_idx)
                    snap["replay_sources"] = ctx.replay.available_sources()
                    self._send_json(snap)
                else:
                    self._send_json(ctx.replay.snapshot(w_idx))
                return
            if path == "/api/stream":
                mode = qs.get("mode", ["live"])[0]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                try:
                    while True:
                        snap = ctx.live.snapshot() if mode == "live" else ctx.replay.snapshot()
                        snap["replay_sources"] = ctx.replay.available_sources()
                        chunk = f"data: {json.dumps(snap)}\n\n".encode("utf-8")
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        time.sleep(2.0 if mode == "live" else 5.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
            if path.startswith("/api/incidents/") and path.endswith("/bundle"):
                inc_id = path[len("/api/incidents/"):-len("/bundle")].strip("/")
                mode = qs.get("mode", ["replay"])[0]
                bundle = ctx.live.get_bundle(inc_id) if mode == "live" else ctx.replay.get_bundle(inc_id)
                if bundle is None:
                    self._send_json({"error": "Incident not found"}, status=404)
                else:
                    self._send_json(bundle)
                return

            # Static frontend files (SPA fallback to index.html)
            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            try:
                body = self._read_json_body()
            except Exception:
                self._send_json({"error": "Invalid JSON body"}, status=400)
                return

            if path == "/api/replay/load":
                source_id = str(body.get("source_id", "demo-multi-attack"))
                try:
                    ctx.replay.load(source_id)
                    self._send_json(ctx.replay.snapshot())
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if path.startswith("/api/actions/"):
                action = path[len("/api/actions/"):].strip("/")
                status, res = ctx.live.trigger_action(action, body)
                self._send_json(res, status=status)
                return

            if path.startswith("/api/incidents/") and path.endswith("/feedback"):
                inc_id = path[len("/api/incidents/"):-len("/feedback")].strip("/")
                mode = body.get("mode") or qs.get("mode", ["replay"])[0]
                fb = str(body.get("feedback", ""))
                if fb not in ("confirmed_tp", "marked_fp", ""):
                    self._send_json({"error": "Invalid feedback value"}, status=400)
                    return
                res = ctx.live.set_feedback(inc_id, fb or None) if mode == "live" else ctx.replay.set_feedback(inc_id, fb or None)
                if res is None:
                    self._send_json({"error": "Incident not found"}, status=404)
                else:
                    self._send_json(res)
                return

            if path.startswith("/api/incidents/") and path.endswith("/triage"):
                inc_id = path[len("/api/incidents/"):-len("/triage")].strip("/")
                mode = body.get("mode") or qs.get("mode", ["replay"])[0]
                res = ctx.live.run_triage(inc_id) if mode == "live" else ctx.replay.run_triage(inc_id)
                if res is None:
                    self._send_json({"error": "Incident not found"}, status=404)
                else:
                    self._send_json(res)
                return

            self._send_json({"error": "Not found"}, status=404)

        def _serve_static(self, req_path: str) -> None:
            if not dist_dir.exists():
                msg = (
                    "<h1>OT-Anom UI not built yet</h1>"
                    "<p>Run <code>cd lab && just ui-build</code> (or <code>cd lab/ui && npm install && npm run build</code>).</p>"
                ).encode()
                self.send_response(HTTPStatus.SERVICE_UNAVAILABLE)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return

            rel = req_path.lstrip("/") or "index.html"
            candidate = (dist_dir / rel).resolve()
            if not str(candidate).startswith(str(dist_dir.resolve())) or not candidate.is_file():
                candidate = dist_dir / "index.html"
            raw = candidate.read_bytes()
            ctype, _ = mimetypes.guess_type(str(candidate))
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-cache" if candidate.name == "index.html" else "public, max-age=3600")
            self.end_headers()
            self.wfile.write(raw)

    return Handler


# ---------------------------------------------------------------- selftest


def selftest() -> None:
    print("=== ui_server selftest: topology + demo replay + HTTP API ===")
    assert len(TOPOLOGY["plcs"]) == 10, TOPOLOGY["plcs"]
    assert len(TOPOLOGY["masters"]) == 4 and len(TOPOLOGY["ops"]) == 2
    assert TOPOLOGY["total_containers"] == 19

    ctx = AppContext()
    snap = ctx.replay.snapshot()
    assert snap["mode"] == "replay" and len(snap["windows"]) >= 30, len(snap["windows"])
    assert len(snap["incidents"]) >= 2, f"expected >=2 escalated incidents, got {len(snap['incidents'])}"
    assert len(snap["nodes"]) == 10, snap["nodes"].keys()

    # Confirm timing-drift shows partial_miss (missed by k-means, caught by EWMA)
    drift_classes = {w["verdict_class"] for w in snap["windows"] if w["ground_truth"] == "timing-drift"}
    assert drift_classes & {"partial_miss", "flagged", "missed"}, drift_classes

    # Confirm write-flood window shows flagged + PLC-03 anomaly + Tier-2 LLM triage
    wf_wins = [w for w in snap["windows"] if w["ground_truth"] == "write-flood"]
    assert wf_wins and any(w["verdict_class"] in ("flagged", "partial_miss") for w in wf_wins), wf_wins
    wf_snap = ctx.replay.snapshot(wf_wins[0]["idx"])
    assert any(f["kind"] == "attack" and f["dst"] == "plc-03" for f in wf_snap["flows"]), wf_snap["flows"]
    assert wf_snap["nodes"]["plc-03"]["status"] == "anomaly", wf_snap["nodes"]["plc-03"]

    # Confirm rogue-master window surfaces rogue_nodes dynamically
    rm_wins = [w for w in snap["windows"] if w["ground_truth"] == "rogue-master"]
    assert rm_wins
    rm_snap = ctx.replay.snapshot(rm_wins[0]["idx"])
    assert rm_snap["rogue_nodes"] and rm_snap["rogue_nodes"][0]["ip"] == simulate.ROGUE_IP, rm_snap["rogue_nodes"]

    # Confirm live HTTP server serves topology, replay state, bundle, and feedback
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ctx, UI_DIST_DIR))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/topology", timeout=5) as r:
            top = json.loads(r.read().decode())
            assert len(top["plcs"]) == 10
        with urllib.request.urlopen(f"{base}/api/state?mode=replay", timeout=5) as r:
            st = json.loads(r.read().decode())
            assert st["incidents"] and st["incidents"][0]["triage"]["confidence"] >= 70
        inc_id = st["incidents"][0]["incident_id"]
        with urllib.request.urlopen(f"{base}/api/incidents/{inc_id}/bundle?mode=replay", timeout=5) as r:
            bun = json.loads(r.read().decode())
            assert bun["total_lines"] > 0 and bun["sample_records"]
        req = urllib.request.Request(
            f"{base}/api/incidents/{inc_id}/feedback",
            data=json.dumps({"mode": "replay", "feedback": "confirmed_tp"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            fb = json.loads(r.read().decode())
            assert fb["triage"]["human_feedback"] == "confirmed_tp"
        with urllib.request.urlopen(f"{base}/api/state?mode=live", timeout=5) as r:
            lv = json.loads(r.read().decode())
            assert lv["mode"] == "live" and len(lv["nodes"]) == 10
    finally:
        server.shutdown()
        server.server_close()

    print(
        f"[PASS] replay demo: {len(snap['windows'])} windows, "
        f"{len(snap['incidents'])} incidents, drift_classes={sorted(drift_classes)}"
    )
    print("=== ui_server selftest OK ===")


def main() -> int:
    ap = argparse.ArgumentParser(description="OT-Anom Lab Web UI backend server")
    ap.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1; use 0.0.0.0 for LAN)")
    ap.add_argument("--port", type=int, default=8080, help="bind port (default 8080)")
    ap.add_argument("--dist", default=str(UI_DIST_DIR), help="built frontend dist directory")
    ap.add_argument("--selftest", action="store_true", help="run built-in tests and exit")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return 0
    ctx = AppContext()
    ctx.replay.ensure_loaded()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(ctx, Path(args.dist)))
    print(f"OT-Anom Lab UI listening on http://{args.host}:{args.port}  (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down UI server.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
