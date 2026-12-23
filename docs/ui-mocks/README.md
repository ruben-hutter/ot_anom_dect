# OT-Anom Lab — Web UI Research & Design Mockups

> **Status:** Design exploration only (no implementation started). Created on worktree `/data/ot_anom_dect/web-ui` (branch `feat/web-ui`).

This document summarizes UX research for visualizing the live `ot_anom_dect` lab — from physical PLC process dynamics and injected "attacks" through Zeek passive capture, Tier-1 statistical detection (k-means & EWMA flagging or missing), and Tier-2 LLM triage — and presents **four distinct visual concepts** to choose from (or combine).

---

## 1. UX Research Takeaways (What Makes This Kind of Tool "Nice" to Use)

Drawing from OT/ICS security platforms (**Nozomi Networks, Claroty, Dragos**), modern **AI-SOC triage UIs**, and **cyber-range attack visualizers**, five UX principles stand out for this lab:

1. **Always Separate Ground Truth from Detector Opinion ("Flagging or Not")**
   The most informative moment in an anomaly-detection lab is often a *miss* or *partial catch* (for example, `k-means` staying below `q99` on slow `timing-drift` while `EWMA` catches it, or a second alert being suppressed during the 10-minute cooldown). The UI should always show *what is actually happening in the lab* alongside *what each detector channel decided*.
2. **Respect OT Zones & Physical Context (IEC 62443 / Purdue Model)**
   Raw IPs like `172.31.100.103` mean little at a glance. Showing `plc-03` inside **Field (VLAN 100)** with its live temperature **PV vs SP** and heater state instantly connects network anomalies (`FC6` writes) to physical consequences.
3. **Progressive Disclosure for the LLM Handoff (The "Evidence Bundle" Pattern)**
   Don't dump a 2,000-line Zeek log or raw prompt onto the main screen. Show three clean layers:
   - *Glance:* Verdict pill + confidence + 2-sentence plain-English summary.
   - *Inspect:* Key Tier-1 feature deltas (`n_write_fc: 30 vs 0.1`), affected PLC trend, and clickable evidence chips (`[FC6 hr[0] x30]`).
   - *Audit:* Expandable raw `alert.json`, LLM prompt/response, and `modbus_detailed_5min.jsonl.gz` lines.
4. **Live Mode + Time Scrubber / Replay Mode**
   Live 60-second windows move slowly during demos or debugging. A bottom timeline scrubber lets you jump back to a past window, and an **Offline Replay** mode lets the exact same UI visualize recorded `modbus_detailed.log` captures or simulated `benchmark` timelines without booting all 19 containers.
5. **Low-Friction Lab Controls Without Terminal Juggling**
   Triggering `just run`, `just sp`, `just inject-flood`, or other attack profiles right from a clean top bar (with a visible active-attack banner and a single **Stop** button) makes live demos and experiments effortless.

---

## 2. Four Visual Mockups to Choose From

### Option A — Live Pipeline Mission Control (Dark, Flow-First)

![Concept A: Live Pipeline Mission Control](mock-a-pipeline.jpg)

- **Core idea:** Follow an event left-to-right across four connected stages: **1. OT Plant & Zones → 2. Passive Zeek Sensor → 3. Tier-1 Detector → 4. Tier-2 LLM Analyst**, with a 30-minute synchronized score timeline underneath.
- **Strengths:**
  - Best "at-a-glance" storytelling of the entire architecture — anyone immediately understands how data flows from PLCs to Zeek to Tier-1 to the LLM.
  - Shows every layer simultaneously without clicking through tabs.
  - Great for live demos, presentations, and watching attacks propagate in real time.
- **Trade-offs:**
  - Dense on smaller laptop screens (four columns side-by-side).
  - Network routing through `ot-fw` and `ot-switch` is summarized rather than spatially drawn.

---

### Option B — Interactive Plant Topology & Side Inspector (Dark, Map-First)

![Concept B: Interactive Plant Topology and Side Inspector](mock-b-topology.jpg)

- **Core idea:** Inspired by Nozomi / Claroty. The **interactive VLAN network map** (Operators VLAN 102, Supervisory VLAN 101, Field VLAN 100, `ot-fw`, `ot-switch`, and the purple dashed `SPAN Mirror` to Zeek) is the hero; clicking any node or incident populates the right-hand **Inspector Drawer** (Tier-1 scores, LLM triage, PLC PV/SP chart). A 60-second window scrubber sits at the bottom.
- **Strengths:**
  - Makes VLAN segmentation, firewall drops (`ot-fw`), allowed vs. abnormal paths (`op-1 → plc-03`), and passive SPAN mirroring spatially obvious.
  - Natural drill-down workflow: click a PLC to see its registers/history, click `ot-fw` to see dropped packets, click a window block on the scrubber to inspect hits vs. misses (`Missed by k-means`).
- **Trade-offs:**
  - Requires clicking tabs (`Incident & LLM`, `Detectors`, `Selected Node`, `Raw Logs`) to inspect multiple layers at once.
  - Topology layout takes more effort to keep clean if the fleet grows well beyond 16 devices.

---

### Option C — Detection & Telemetry Engineering Workbench (Light, Timeline-First)

![Concept C: Detection and Telemetry Engineering Workbench](mock-c-workbench.jpg)

- **Core idea:** Inspired by Grafana, Datadog, and the lab's existing `reports/benchmark.md`. A crisp **light-mode** workbench anchored by a **4-track synchronized timeline** (Attack Ground Truth, k-means score vs. `q99`, EWMA max z-score vs. `3σ` + cooldown shading, and Tier-2 LLM escalation markers), paired below with a live PLC fleet table and a side-by-side Tier-1 Bundle / Tier-2 LLM card.
- **Strengths:**
  - Unbeatable for evaluating **"detector flagging (or not)"** — misses, detection latency, false positives, and EWMA cooldown tails jump off the screen immediately.
  - High-contrast light mode is easy to read during long sessions and screenshots cleanly into papers, thesis chapters, or reports.
  - Scales cleanly to long timelines (hours) and offline replay of `benchmark.json`.
- **Trade-offs:**
  - More analytical/engineering-oriented; less visually dramatic than an animated topology or left-to-right pipeline.

---

### Option D — Human-Friendly Live Story Feed & AI Triage Inbox (Hybrid, Narrative-First)

![Concept D: Human-Friendly Live Story Feed and AI Triage Inbox](mock-d-story-triage.jpg)

- **Core idea:** Inspired by Linear and modern AI-SOC triage apps. A sleek dark navigation rail paired with a calm light workspace where the lab narrates itself in plain English (`Attack Started` → `Tier-1 Flagged & Sent to LLM` → `LLM Verdict`, or `Partial Detection: k-means Missed, EWMA Caught`). Selecting any story card opens the full visual breakdown (feature deltas, PLC thermal impact, LLM reasoning with inline Zeek citations, and confirm/override triage buttons) on the right.
- **Strengths:**
  - Lowest cognitive load and most approachable for non-specialists or stakeholders.
  - Puts the **Tier-2 LLM reasoning, evidence audit, and human-in-the-loop review** front and center.
  - Multi-page navigation rail leaves dedicated room for `Plant & PLCs`, `Attack Scenarios`, `LLM Inbox`, and `Detectors` without cramming everything onto one screen.
- **Trade-offs:**
  - Single-screen overview hides the live network topology unless you switch to the `Plant & PLCs` view.

---

## 3. Quick Comparison Matrix

| Dimension | A: Pipeline Mission Control | B: Plant Topology + Inspector | C: Detection Workbench | D: Story Feed & AI Inbox |
|---|---|---|---|---|
| **Primary Focus** | End-to-end data flow | Network zones & live paths | Detector accuracy & timelines | Plain-English story & LLM triage |
| **Visual Theme** | Dark SOC | Dark Industrial Map | Clean Light Engineering | Dark Rail + Clean Light Workspace |
| **Showing "Flagging or Not"** | Strong (live dual cards + strip) | Good (bottom scrubber blocks) | **Best** (4-track aligned charts) | Strong (explicit hit/miss cards) |
| **Showing Physical Plant / PLCs** | Compact mini-tiles | **Best** (VLAN zones + paths) | Structured status table | Per-incident impact chart + tab |
| **Showing LLM Handoff & Reasoning** | High-level summary card | Tabbed side drawer | Side-by-side Bundle vs Verdict | **Best** (citations + audit + actions) |
| **Best Use Case** | Live demos & architecture view | Network/OT security exploration | Experimentation, tuning, reports | Everyday monitoring & AI triage |

> **Hybrid option:** You don't have to pick strictly one! For example, many teams love **Option A or B as the "Live Overview" page** combined with **Option C's 4-track timeline** on a "Detection Timeline" tab and **Option D's clean LLM Inbox** on an "Incidents" tab — with a Light/Dark theme toggle.

---

## 4. How This Maps Cleanly to the Existing Lab (Implementation Notes for Later)

No changes are needed to the core OT network or detector math. Everything the UI needs already exists in the lab:

- **Topology & Fleet Metadata:** `lab/gen_topology.py` (single source of truth for VLANs, IPs, pollers, PLC profiles, firewall matrix).
- **Live Modbus & PLC Process Values (PV, SP, Heater):** Tailing `lab/data/sensor-logs/modbus_detailed.log` (already has `response_values` `[PV, heater]` on FC4 and `[SP]` on FC3/FC6 — passive, zero extra load on PLCs!) plus `conn.log` / `ntp.log` / `snmp.log` / `syslog.log`.
- **Firewall Drops & Container Health:** Periodic lightweight check of `docker ps` + `scada-1` `/var/log/ot-syslog.log` (`OT_FW_DROP`).
- **Tier-1 Detector State & Scores:** Tailing `lab/data/sensor-state/windows.csv`, `state.json`, and a tiny structured JSONL score log emitted per window by `lab/sensor/detector.py` (recording both k-means and EWMA scores, thresholds, cooldown state, and warmup progress — even when *no* alert fires, so misses are visible!).
- **Tier-2 LLM Handoff & Verdicts:** Watching `lab/data/tier2-inbox/incident-*/` (`alert.json` + `modbus_detailed_5min.jsonl.gz`) and storing each LLM triage response alongside the bundle (e.g., `triage.json`) with live status (`queued` → `analyzing` → `verdict`).
- **Attack / Scenario Triggers:** Thin backend wrappers invoking the existing `just` / container scripts (and tagging start/stop timestamps in an `attacks.jsonl` ground-truth ledger so the UI can shade exact attack windows!).

### Recommended Lightweight Tech Stack (When Ready to Build)

- **Backend:** Python **FastAPI** + **Server-Sent Events (SSE)** (or WebSocket) running on the host alongside `lab/` — reuses existing Python modules (`gen_topology.py`, `featurize.py`, `detector.py`) directly, zero extra containers needed.
- **Frontend:** **React + TypeScript + Vite + Tailwind CSS** — fast dev loop, clean static build served right from FastAPI (single `just ui` command to launch on `http://localhost:8080`).
  - *If Option B (Topology):* **React Flow** (or Cytoscape.js) for interactive VLAN nodes and animated edges.
  - *If Option C (Workbench):* **ECharts** or **uPlot** for crisp, synchronized multi-track time-series charts.
- **Dual Mode:** Support both **Live Lab** (watching running containers/logs) and **Offline Replay** (feeding any saved `modbus_detailed.log` or `benchmark` run) so the UI is useful even when containerlab is down.
