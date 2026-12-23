import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FileSearch,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Wrench,
} from 'lucide-react';
import type {
  IncidentRecord,
  InspectorTab,
  LabSnapshot,
  TopologyPayload,
} from '../types';
import { PlcChart } from './PlcChart';
import { DetectorCharts } from './DetectorCharts';

interface InspectorDrawerProps {
  topology: TopologyPayload;
  snapshot: LabSnapshot;
  activeTab: InspectorTab;
  onTabChange: (tab: InspectorTab) => void;
  selectedNode: string | null;
  onSelectNode: (name: string) => void;
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
  onSelectWindow: (idx: number) => void;
  onOpenBundle: (incidentId: string) => void;
  onFeedback: (incidentId: string, feedback: 'confirmed_tp' | 'marked_fp') => Promise<void>;
  onRerunTriage: (incidentId: string) => Promise<void>;
  onAction: (action: string, params?: Record<string, unknown>) => Promise<void>;
  triageBusy: boolean;
}

export const InspectorDrawer: React.FC<InspectorDrawerProps> = ({
  topology,
  snapshot,
  activeTab,
  onTabChange,
  selectedNode,
  onSelectNode,
  selectedIncidentId,
  onSelectIncident,
  onSelectWindow,
  onOpenBundle,
  onFeedback,
  onRerunTriage,
  onAction,
  triageBusy,
}) => {
  const [logFilter, setLogFilter] = useState<'all' | 'writes' | 'exceptions' | 'node'>('all');
  const [spInput, setSpInput] = useState<string>('28.0');

  const curWin = snapshot.windows[snapshot.selected_window_idx];

  // Pick incident matching current window, or explicitly selected, or latest
  const activeIncident: IncidentRecord | undefined =
    (curWin?.incident_id && snapshot.incidents.find((i) => i.incident_id === curWin.incident_id)) ||
    snapshot.incidents.find((i) => i.incident_id === selectedIncidentId) ||
    snapshot.incidents[snapshot.incidents.length - 1];

  // Pick affected PLC for the bottom PV/SP chart on the Incident tab
  const chartPlcName =
    (activeIncident && snapshot.nodes[activeIncident.affected_plc] ? activeIncident.affected_plc : null) ||
    Object.values(snapshot.nodes).find((n) => n.status === 'anomaly')?.name ||
    'plc-03';
  const chartPlc = snapshot.nodes[chartPlcName];

  // Tier-1 badge states for current window
  const km = curWin?.kmeans;
  const ew = curWin?.ewma;
  const ewMaxZ = ew ? Math.max(0, ...Object.values(ew.z)) : 0;
  const isAttackActive = curWin ? curWin.ground_truth !== 'normal' : Boolean(snapshot.active_attack);
  const kmMissed = Boolean(isAttackActive && km && !km.alert);
  const ewMissed = Boolean(isAttackActive && ew && !ew.ooc && !ew.new_alarm);

  // Filtered raw logs
  const filteredLogs = snapshot.recent_logs.filter((lg) => {
    if (logFilter === 'writes') return lg.fc !== null && [5, 6, 15, 16].includes(lg.fc);
    if (logFilter === 'exceptions') return lg.exception;
    if (logFilter === 'node' && selectedNode) {
      return lg.src === selectedNode || lg.dst === selectedNode;
    }
    return true;
  });

  // Selected node lookup helpers
  const plcMeta = topology.plcs.find((p) => p.name === selectedNode);
  const masterMeta = topology.masters.find((m) => m.name === selectedNode);
  const opMeta = topology.ops.find((o) => o.name === selectedNode);
  const rogueMeta = snapshot.rogue_nodes.find((r) => r.name === selectedNode);

  return (
    <aside className="flex w-full lg:w-[420px] xl:w-[460px] shrink-0 flex-col border-l border-slate-800/90 bg-[#0F1721]">
      {/* Tab Bar */}
      <div className="flex shrink-0 items-center border-b border-slate-800/90 bg-[#0C131C] px-2 pt-2 text-xs font-medium">
        {(
          [
            { id: 'incident', label: 'Incident & LLM', count: snapshot.incidents.length },
            { id: 'detectors', label: 'Detectors', count: null },
            { id: 'node', label: 'Selected Node', count: null },
            { id: 'logs', label: 'Raw Logs', count: null },
          ] as { id: InspectorTab; label: string; count: number | null }[]
        ).map((t) => {
          const active = activeTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => onTabChange(t.id)}
              className={`relative flex items-center gap-1.5 px-3 py-2 transition cursor-pointer ${
                active ? 'text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>{t.label}</span>
              {t.count !== null && t.count > 0 && (
                <span className="rounded-full bg-purple-500/25 px-1.5 py-0.2 font-mono text-[10px] text-purple-200">
                  {t.count}
                </span>
              )}
              {active && (
                <span className="absolute right-1.5 bottom-0 left-1.5 h-0.5 rounded-full bg-cyan-400" />
              )}
            </button>
          );
        })}
      </div>

      {/* Scrollable Tab Body */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3.5">
        {/* ==================== TAB 1: INCIDENT & LLM ==================== */}
        {activeTab === 'incident' && (
          <>
            {/* Tier-1 Detection Status Card */}
            <div className="rounded-xl border border-slate-800/90 bg-[#131C27] p-3">
              <div className="mb-2.5 flex items-center justify-between">
                <div className="text-xs font-semibold text-slate-200">
                  Tier-1 Detection Status{' '}
                  <span className="font-mono text-slate-400">
                    {curWin ? `(Win #${curWin.idx + 1})` : '(Live)'}
                  </span>
                </div>
                {curWin?.suppressed && (
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                    Cooldown Suppressed
                  </span>
                )}
                {!curWin?.suppressed && curWin && curWin.ground_truth !== 'normal' && (
                  <span className="rounded-full border border-red-500/40 bg-red-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-300">
                    GT: {curWin.ground_truth}
                  </span>
                )}
              </div>

              <div className="grid grid-cols-2 gap-2">
                {/* k-means pill */}
                <div
                  className={`flex items-center justify-between rounded-lg border px-2.5 py-2 text-xs ${
                    km?.alert
                      ? 'border-red-500/60 bg-red-500/12 text-red-200'
                      : kmMissed
                        ? 'border-amber-500/60 bg-amber-500/12 text-amber-200'
                        : 'border-slate-700/80 bg-[#0E1620] text-slate-300'
                  }`}
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    {km?.alert ? (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-red-400" />
                    ) : kmMissed ? (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    )}
                    <span className="truncate font-semibold">k-means</span>
                  </div>
                  <span className="font-mono text-[11px] font-semibold">
                    {!km
                      ? 'WARMUP'
                      : km.alert
                        ? `FLAG (${km.score.toFixed(2)})`
                        : kmMissed
                          ? `MISS (${km.score.toFixed(2)})`
                          : `${km.score.toFixed(2)}/${km.threshold.toFixed(1)}`}
                  </span>
                </div>

                {/* EWMA pill */}
                <div
                  className={`flex items-center justify-between rounded-lg border px-2.5 py-2 text-xs ${
                    ew?.new_alarm || ew?.ooc
                      ? 'border-red-500/60 bg-red-500/12 text-red-200'
                      : ewMissed
                        ? 'border-amber-500/60 bg-amber-500/12 text-amber-200'
                        : 'border-slate-700/80 bg-[#0E1620] text-slate-300'
                  }`}
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    {ew?.new_alarm || ew?.ooc ? (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-red-400" />
                    ) : ewMissed ? (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    )}
                    <span className="truncate font-semibold">EWMA</span>
                  </div>
                  <span className="font-mono text-[11px] font-semibold">
                    {!ew
                      ? 'WARMUP'
                      : ew.new_alarm
                        ? `ALARM (${ewMaxZ.toFixed(1)}σ)`
                        : ew.ooc
                          ? `OOC (${ewMaxZ.toFixed(1)}σ)`
                          : `${ewMaxZ.toFixed(1)}σ`}
                  </span>
                </div>
              </div>
            </div>

            {/* Tier-2 LLM Triage Card */}
            {activeIncident ? (
              <div className="rounded-xl border border-purple-500/35 bg-[#131B28] p-3.5 space-y-3 shadow-lg">
                {/* Incident header + switcher */}
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                      <Sparkles className="h-3.5 w-3.5 shrink-0 text-purple-400" />
                      <span className="truncate">Tier-2 LLM Triage</span>
                    </div>
                    {snapshot.incidents.length > 1 ? (
                      <select
                        value={activeIncident.incident_id}
                        onChange={(e) => {
                          const id = e.target.value;
                          onSelectIncident(id);
                          const found = snapshot.incidents.find((x) => x.incident_id === id);
                          if (found) onSelectWindow(found.window_idx);
                        }}
                        className="mt-1 rounded border border-slate-700 bg-[#0D141D] px-2 py-0.5 font-mono text-[11px] text-purple-200 outline-none"
                      >
                        {snapshot.incidents.map((inc) => (
                          <option key={inc.incident_id} value={inc.incident_id}>
                            {inc.incident_id} (Win #{inc.window_idx + 1})
                          </option>
                        ))}
                      </select>
                    ) : (
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {activeIncident.incident_id}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <span
                      className="rounded-full border border-purple-500/35 bg-purple-500/15 px-2 py-0.5 font-mono text-[10px] text-purple-200"
                      title={activeIncident.triage.model}
                    >
                      {activeIncident.triage.engine === 'live-llm' ? 'Live LLM' : 'Tier-2'} ·{' '}
                      {activeIncident.triage.latency_s}s
                    </span>
                    <button
                      onClick={() => onRerunTriage(activeIncident.incident_id)}
                      disabled={triageBusy}
                      title="Re-run Tier-2 LLM analysis"
                      className="rounded-md border border-slate-700 bg-[#0E1620] p-1 text-slate-400 hover:border-purple-500/50 hover:text-purple-200 disabled:opacity-40"
                    >
                      <RefreshCw className={`h-3 w-3 ${triageBusy ? 'animate-spin' : ''}`} />
                    </button>
                  </div>
                </div>

                {/* Verdict & Title */}
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[11px] font-bold ${
                        activeIncident.triage.verdict === 'True Positive'
                          ? 'border-red-500/50 bg-red-500/15 text-red-300'
                          : activeIncident.triage.verdict === 'Benign Operator Action'
                            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                      }`}
                    >
                      {activeIncident.triage.verdict} · {activeIncident.triage.severity} (
                      {activeIncident.triage.confidence}%)
                    </span>
                    {activeIncident.triage.human_feedback && (
                      <span className="rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-200">
                        {activeIncident.triage.human_feedback === 'confirmed_tp'
                          ? 'Analyst Confirmed TP'
                          : 'Analyst Marked FP'}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 text-xs font-semibold text-slate-100">
                    {activeIncident.triage.title}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    {activeIncident.triage.summary}
                  </p>
                </div>

                {/* Clickable Evidence Chips */}
                <div className="flex flex-wrap gap-1.5">
                  {activeIncident.triage.evidence_chips.map((chip, idx) => (
                    <button
                      key={idx}
                      onClick={() => {
                        if (chip.filter === 'detectors') {
                          onTabChange('detectors');
                        } else if (chip.filter.startsWith('node:')) {
                          onSelectNode(chip.filter.slice(5));
                          onTabChange('node');
                        } else {
                          setLogFilter(chip.filter === 'writes' ? 'writes' : 'exceptions');
                          onTabChange('logs');
                        }
                      }}
                      className="rounded-md border border-slate-700/90 bg-[#0D141D] px-2 py-0.5 font-mono text-[10px] text-cyan-300 transition hover:border-cyan-500/60 hover:bg-cyan-500/10 cursor-pointer"
                    >
                      {chip.label}
                    </button>
                  ))}
                </div>

                {/* Evidence Bundle Feature Deltas */}
                <div className="rounded-lg border border-slate-800 bg-[#0D141D] p-2.5 space-y-2">
                  <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <span>Evidence Bundle Deltas</span>
                    <span className="font-mono text-slate-500">Observed vs Baseline</span>
                  </div>
                  {activeIncident.triage.feature_deltas.map((d) => {
                    const ratio = Math.min(100, Math.max(15, (d.observed / Math.max(d.baseline * 4, d.observed, 1)) * 100));
                    return (
                      <div key={d.feature} className="space-y-0.5">
                        <div className="flex items-center justify-between font-mono text-[11px]">
                          <span className="text-slate-300">{d.feature}</span>
                          <span>
                            <span
                              className={
                                d.severity === 'high'
                                  ? 'font-bold text-red-300'
                                  : 'font-semibold text-amber-300'
                              }
                            >
                              {d.observed}
                            </span>
                            <span className="text-slate-500"> vs {d.baseline}</span>
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              d.severity === 'high' ? 'bg-red-500' : 'bg-amber-400'
                            }`}
                            style={{ width: `${ratio}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}

                  <div className="pt-1 text-[11px] text-slate-400">
                    <span className="font-semibold text-slate-300">Next check:</span>{' '}
                    {activeIncident.triage.recommended_action}
                  </div>
                </div>

                {/* Actions: View 5-min Zeek Bundle + Human Feedback */}
                <div className="space-y-2">
                  <button
                    onClick={() => onOpenBundle(activeIncident.incident_id)}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-purple-500/40 bg-purple-500/12 px-3 py-2 text-xs font-semibold text-purple-200 transition hover:border-purple-400 hover:bg-purple-500/20 cursor-pointer"
                  >
                    <FileSearch className="h-3.5 w-3.5" />
                    <span>
                      View 5-min Zeek Bundle ({activeIncident.bundle.lines.toLocaleString()} lines)
                    </span>
                    <ExternalLink className="h-3 w-3 opacity-70" />
                  </button>

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      onClick={() => onFeedback(activeIncident.incident_id, 'confirmed_tp')}
                      className={`flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition cursor-pointer ${
                        activeIncident.triage.human_feedback === 'confirmed_tp'
                          ? 'border-emerald-400 bg-emerald-500/20 text-emerald-200'
                          : 'border-slate-700/80 bg-[#0E1620] text-slate-300 hover:border-emerald-500/50'
                      }`}
                    >
                      <ThumbsUp className="h-3 w-3" />
                      Confirm TP
                    </button>
                    <button
                      onClick={() => onFeedback(activeIncident.incident_id, 'marked_fp')}
                      className={`flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition cursor-pointer ${
                        activeIncident.triage.human_feedback === 'marked_fp'
                          ? 'border-amber-400 bg-amber-500/20 text-amber-200'
                          : 'border-slate-700/80 bg-[#0E1620] text-slate-300 hover:border-amber-500/50'
                      }`}
                    >
                      <ThumbsDown className="h-3 w-3" />
                      Mark False Positive
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-slate-800 bg-[#121A24]/60 p-5 text-center">
                <Sparkles className="mx-auto mb-2 h-5 w-5 text-slate-600" />
                <div className="text-xs font-semibold text-slate-300">No Tier-2 Incidents Yet</div>
                <p className="mt-1 text-[11px] text-slate-500">
                  When k-means or EWMA flags a window, the 5-minute Zeek evidence bundle escalates
                  here for Tier-2 LLM triage.
                </p>
              </div>
            )}

            {/* Affected PLC Process Chart (PV vs SP) */}
            {chartPlc && (
              <PlcChart
                plcName={chartPlc.name}
                history={chartPlc.history}
                currentPv={chartPlc.pv}
                currentSp={chartPlc.sp}
                heater={chartPlc.heater}
                attacks={snapshot.attacks}
              />
            )}
          </>
        )}

        {/* ==================== TAB 2: DETECTORS ==================== */}
        {activeTab === 'detectors' && (
          <>
            <DetectorCharts
              windows={snapshot.windows}
              selectedIdx={snapshot.selected_window_idx}
              onSelectWindow={onSelectWindow}
            />

            {/* 10-feature table for selected window vs baseline */}
            {curWin && (
              <div className="rounded-xl border border-slate-800/90 bg-[#0D141D] p-3">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-200">
                    Window #{curWin.idx + 1} Feature Vector
                  </span>
                  <span className="font-mono text-[10px] text-slate-400">
                    GT: {curWin.ground_truth}
                  </span>
                </div>
                <div className="divide-y divide-slate-800/70 font-mono text-[11px]">
                  {[
                    'n_req',
                    'n_resp',
                    'n_except',
                    'n_read_fc',
                    'n_write_fc',
                    'n_other_fc',
                    'n_masters',
                    'poll_gap_mean_s',
                    'poll_gap_cv',
                    'n_unique_write_addr',
                  ].map((k) => {
                    const val = curWin.features[k];
                    const base = snapshot.baseline_stats[k];
                    const high =
                      val !== null &&
                      base !== undefined &&
                      ((k === 'n_write_fc' && val >= 2) ||
                        (k === 'n_except' && val >= 2) ||
                        (k === 'n_masters' && val >= 5) ||
                        (k === 'n_other_fc' && val >= 1));
                    return (
                      <div key={k} className="flex items-center justify-between py-1.5">
                        <span className="text-slate-400">{k}</span>
                        <div className="flex items-center gap-3">
                          <span className={high ? 'font-bold text-red-300' : 'text-slate-100'}>
                            {val === null || val === undefined
                              ? '—'
                              : Number.isInteger(val)
                                ? val
                                : val.toFixed(3)}
                          </span>
                          <span className="w-14 text-right text-[10px] text-slate-500">
                            base {base !== undefined ? base.toFixed(1) : '—'}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </>
        )}

        {/* ==================== TAB 3: SELECTED NODE ==================== */}
        {activeTab === 'node' && (
          <div className="space-y-3">
            {!selectedNode ? (
              <div className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                Click any PLC, HMI, SCADA, operator, firewall, switch, or sensor node on the
                topology map to inspect it.
              </div>
            ) : plcMeta ? (
              <>
                <div className="rounded-xl border border-slate-800 bg-[#131C27] p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Cpu className="h-4 w-4 text-cyan-400" />
                      <span className="text-sm font-semibold text-slate-100">{plcMeta.name}</span>
                    </div>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      {plcMeta.ip}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                    <div className="rounded-lg bg-[#0D141D] p-2">
                      <div className="text-[10px] text-slate-500">REQ/MIN</div>
                      <div className="text-sm font-bold text-slate-100">
                        {snapshot.nodes[plcMeta.name]?.req_per_min ?? 0}
                      </div>
                    </div>
                    <div className="rounded-lg bg-[#0D141D] p-2">
                      <div className="text-[10px] text-slate-500">WRITES/M</div>
                      <div
                        className={`text-sm font-bold ${
                          (snapshot.nodes[plcMeta.name]?.writes_per_min ?? 0) >= 2
                            ? 'text-red-300'
                            : 'text-slate-100'
                        }`}
                      >
                        {snapshot.nodes[plcMeta.name]?.writes_per_min ?? 0}
                      </div>
                    </div>
                    <div className="rounded-lg bg-[#0D141D] p-2">
                      <div className="text-[10px] text-slate-500">EXCEPT/M</div>
                      <div className="text-sm font-bold text-amber-300">
                        {snapshot.nodes[plcMeta.name]?.exceptions_per_min ?? 0}
                      </div>
                    </div>
                  </div>
                  <div className="space-y-1 text-[11px] text-slate-400">
                    <div>
                      <span className="text-slate-500">Trusted masters:</span>{' '}
                      <span className="font-mono text-slate-200">
                        {plcMeta.trusted_masters.join(', ')}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">Allowed FC6 writers:</span>{' '}
                      <span className="font-mono text-slate-200">{plcMeta.writers.join(', ')}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Physics profile:</span> ambient{' '}
                      {plcMeta.ambient_c}°C · tick {plcMeta.tick_s}s · band ±{plcMeta.hysteresis_c}
                      °C
                    </div>
                  </div>

                  {/* Quick operator SP write in Live mode */}
                  {snapshot.mode === 'live' && (
                    <div className="flex items-center gap-2 border-t border-slate-800 pt-2.5">
                      <Wrench className="h-3.5 w-3.5 text-sky-400" />
                      <input
                        type="number"
                        step="0.5"
                        value={spInput}
                        onChange={(e) => setSpInput(e.target.value)}
                        className="w-20 rounded border border-slate-700 bg-[#0D141D] px-2 py-1 font-mono text-xs text-slate-100"
                      />
                      <span className="text-[11px] text-slate-400">°C</span>
                      <button
                        onClick={() =>
                          onAction('operator_sp', {
                            plc: plcMeta.name,
                            op: 'op-1',
                            tenths: Math.round(parseFloat(spInput) * 10),
                          })
                        }
                        className="ml-auto rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                      >
                        Write SP (op-1)
                      </button>
                    </div>
                  )}
                </div>

                {snapshot.nodes[plcMeta.name] && (
                  <PlcChart
                    plcName={plcMeta.name}
                    history={snapshot.nodes[plcMeta.name].history}
                    currentPv={snapshot.nodes[plcMeta.name].pv}
                    currentSp={snapshot.nodes[plcMeta.name].sp}
                    heater={snapshot.nodes[plcMeta.name].heater}
                    attacks={snapshot.attacks}
                  />
                )}
              </>
            ) : selectedNode === 'ot-fw' ? (
              <div className="rounded-xl border border-amber-500/35 bg-[#131C27] p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-amber-400" />
                    <span className="text-sm font-semibold text-slate-100">ot-fw (nftables)</span>
                  </div>
                  <span className="rounded bg-amber-500/20 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                    {snapshot.firewall.drops_total} DROPS
                  </span>
                </div>
                <p className="text-xs text-slate-400">{topology.infra['ot-fw'].policy}</p>
                <div className="space-y-1.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Recent OT_FW_DROP Syslog Lines
                  </div>
                  {snapshot.firewall.recent_drops.length === 0 ? (
                    <div className="rounded-lg bg-[#0D141D] p-3 text-xs text-slate-500">
                      No inter-zone firewall drops recorded yet.
                    </div>
                  ) : (
                    snapshot.firewall.recent_drops.map((d, i) => (
                      <div
                        key={i}
                        className="rounded-lg border border-amber-500/25 bg-[#0D141D] p-2 font-mono text-[10px] text-amber-200"
                      >
                        <div>
                          {d.ts} · {d.src} → {d.dst} ({d.proto}/{d.dport})
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            ) : selectedNode === 'sensor' || selectedNode === 'ot-switch' ? (
              <div className="rounded-xl border border-purple-500/35 bg-[#131C27] p-3.5 space-y-2.5">
                <div className="text-sm font-semibold text-purple-100">
                  {selectedNode === 'sensor' ? 'Zeek + icsnpp-modbus Sensor' : 'ot-switch (VLAN br0)'}
                </div>
                <p className="text-xs text-slate-400">
                  {selectedNode === 'sensor'
                    ? 'Passive SPAN tap on eth1 (no OT IP). Dissects Modbus/TCP + background NTP/SNMP/syslog/conn JSON logs.'
                    : topology.infra['ot-switch'].span}
                </p>
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <div className="rounded-lg bg-[#0D141D] p-2">
                    <div className="text-[10px] text-slate-500">MODBUS FRAMES</div>
                    <div className="text-sm font-bold text-purple-200">
                      {snapshot.health.zeek_lines.toLocaleString()}
                    </div>
                  </div>
                  <div className="rounded-lg bg-[#0D141D] p-2">
                    <div className="text-[10px] text-slate-500">5-MIN BUFFER</div>
                    <div className="text-sm font-bold text-cyan-200">
                      {snapshot.health.buffer_5min_lines.toLocaleString()}
                    </div>
                  </div>
                </div>
                <div className="rounded-lg bg-[#0D141D] p-2.5 font-mono text-[11px]">
                  <div className="mb-1 text-[10px] uppercase text-slate-500">
                    Background OT Chatter Logs
                  </div>
                  <div className="grid grid-cols-2 gap-1 text-slate-300">
                    {Object.entries(snapshot.health.chatter).map(([k, v]) => (
                      <div key={k} className="flex justify-between pr-2">
                        <span className="text-slate-500">{k}.log</span>
                        <span>{v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : masterMeta ? (
              <div className="rounded-xl border border-slate-800 bg-[#131C27] p-3.5 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-100">{masterMeta.name}</span>
                  <span className="font-mono text-cyan-300">{masterMeta.ip}</span>
                </div>
                <div className="text-slate-400">
                  Zone: <span className="text-slate-200">{masterMeta.zone} (VLAN {masterMeta.vlan})</span>
                </div>
                <div className="text-slate-400">
                  Scan interval: <span className="font-mono text-slate-200">{masterMeta.interval_s}s</span> ·
                  FC3 check: <span className="font-mono text-slate-200">{masterMeta.fc3_every ? `every ${masterMeta.fc3_every} cycles` : 'never (FC4 only)'}</span>
                </div>
                <div className="text-slate-400">
                  Targets:{' '}
                  <span className="font-mono text-slate-200">{masterMeta.targets.join(', ')}</span>
                </div>
              </div>
            ) : opMeta ? (
              <div className="rounded-xl border border-slate-800 bg-[#131C27] p-3.5 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-100">{opMeta.name}</span>
                  <span className="font-mono text-cyan-300">{opMeta.ip}</span>
                </div>
                <div className="text-slate-400">
                  Operator Console · VLAN {opMeta.vlan} — Authorized for FC5/6/15/16 writes across
                  all 10 PLCs (normal cadence ≤1 write / 10 min).
                </div>
              </div>
            ) : rogueMeta ? (
              <div className="rounded-xl border border-red-500/60 bg-red-500/12 p-3.5 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-bold text-red-200">{rogueMeta.name}</span>
                  <span className="font-mono text-red-300">{rogueMeta.ip}</span>
                </div>
                <p className="text-red-200/90">
                  Unrecognized Modbus client polling <span className="font-mono font-bold">{rogueMeta.target}</span> at{' '}
                  {rogueMeta.req_per_min} req/min. Not present in <code>gen_topology.py</code>.
                </p>
              </div>
            ) : null}
          </div>
        )}

        {/* ==================== TAB 4: RAW LOGS ==================== */}
        {activeTab === 'logs' && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex rounded-lg border border-slate-800 bg-[#0C131B] p-0.5 text-[11px]">
                {(
                  [
                    ['all', 'All'],
                    ['writes', 'Writes'],
                    ['exceptions', 'Exceptions'],
                    ...(selectedNode ? [['node', selectedNode]] : []),
                  ] as [string, string][]
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    onClick={() => setLogFilter(k as 'all' | 'writes' | 'exceptions' | 'node')}
                    className={`rounded-md px-2 py-1 transition cursor-pointer ${
                      logFilter === k
                        ? 'bg-cyan-500/20 text-cyan-200'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
              <span className="font-mono text-[10px] text-slate-500">
                {filteredLogs.length} frames
              </span>
            </div>

            <div className="space-y-1 font-mono text-[10.5px]">
              {filteredLogs.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-800 py-10 text-center text-slate-500">
                  <Terminal className="mx-auto mb-1.5 h-4 w-4 opacity-50" />
                  No Modbus frames match this filter.
                </div>
              ) : (
                filteredLogs.slice(0, 80).map((lg, i) => {
                  const isWrite = lg.fc !== null && [5, 6, 15, 16].includes(lg.fc);
                  const ts = new Date(lg.ts * 1000).toISOString().slice(11, 21);
                  return (
                    <div
                      key={i}
                      className={`rounded border px-2 py-1.5 leading-snug ${
                        isWrite
                          ? 'border-red-500/40 bg-red-500/12 text-red-200'
                          : lg.exception
                            ? 'border-amber-500/40 bg-amber-500/12 text-amber-200'
                            : 'border-slate-800/75 bg-[#0D141D] text-slate-300'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500">{ts}</span>
                        <span className="truncate font-semibold text-cyan-300">
                          {lg.src} → {lg.dst}
                        </span>
                      </div>
                      <div className="mt-0.5 flex items-center justify-between gap-2">
                        <span className={isWrite ? 'font-bold text-red-300' : 'text-emerald-300/90'}>
                          FC{lg.fc ?? '?'} {lg.func}
                        </span>
                        <span className="truncate text-slate-400">
                          {lg.addr !== null ? `addr=${lg.addr}` : ''}{' '}
                          {lg.values ? `val=${JSON.stringify(lg.values)}` : ''}
                          {lg.exception ? ' EXCEPTION' : ''}
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
