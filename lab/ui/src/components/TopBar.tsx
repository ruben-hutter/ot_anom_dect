import React, { useState, useRef, useEffect } from 'react';
import {
  Activity,
  ChevronDown,
  Cpu,
  Flame,
  Network,
  Play,
  Radio,
  ShieldAlert,
  Sparkles,
  Square,
  Wrench,
  Zap,
} from 'lucide-react';
import type { LabSnapshot } from '../types';

interface TopBarProps {
  snapshot: LabSnapshot;
  mode: 'live' | 'replay';
  onModeChange: (mode: 'live' | 'replay') => void;
  onReplaySourceChange: (sourceId: string) => void;
  onAction: (action: string, params?: Record<string, unknown>) => Promise<void>;
  actionBusy: boolean;
  toast: string | null;
}

function formatDuration(secs: number): string {
  const m = Math.floor(secs / 60);
  const s = Math.floor(secs % 60);
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export const TopBar: React.FC<TopBarProps> = ({
  snapshot,
  mode,
  onModeChange,
  onReplaySourceChange,
  onAction,
  actionBusy,
  toast,
}) => {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const { health, active_attack } = snapshot;
  const containersOk = health.containers_running > 0;
  const detectorLabel = !health.detector_running
    ? 'Tier-1 Idle'
    : health.detector_armed
      ? 'Tier-1 Armed'
      : `Warming ${health.warmup_count}/${health.warmup_target}`;

  return (
    <header className="relative z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-800/90 bg-[#0E151D] px-4">
      {/* Left: Brand & Mode Switch */}
      <div className="flex items-center gap-3.5 min-w-0">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <Network className="h-4 w-4" />
          </div>
          <div className="leading-tight">
            <div className="flex items-center gap-1.5 text-sm font-semibold tracking-tight text-slate-100">
              <span>OT-Anom Lab</span>
              <span className="text-slate-600">·</span>
              <span className="text-cyan-400/90 font-medium">Live Topology</span>
            </div>
          </div>
        </div>

        {/* Mode Segmented Toggle */}
        <div className="flex items-center rounded-lg border border-slate-700/80 bg-[#0A1016] p-0.5 text-xs">
          <button
            onClick={() => onModeChange('live')}
            className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
              mode === 'live'
                ? 'bg-cyan-500/20 text-cyan-300 shadow-inner'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Live Lab
          </button>
          <button
            onClick={() => onModeChange('replay')}
            className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
              mode === 'replay'
                ? 'bg-cyan-500/20 text-cyan-300 shadow-inner'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Replay
          </button>
        </div>

        {/* Replay Source Selector */}
        {mode === 'replay' && snapshot.replay_sources.length > 0 && (
          <select
            value={snapshot.replay_source ?? 'demo-multi-attack'}
            onChange={(e) => onReplaySourceChange(e.target.value)}
            className="hidden xl:block max-w-[260px] truncate rounded-lg border border-slate-700/80 bg-[#121A24] px-2.5 py-1 text-xs text-slate-200 outline-none focus:border-cyan-500/60"
          >
            {snapshot.replay_sources.map((src) => (
              <option key={src.id} value={src.id}>
                {src.label}
              </option>
            ))}
          </select>
        )}
      </div>

      {/* Center: Scenario Status & Live Attack Injector */}
      <div className="flex items-center gap-2">
        {active_attack ? (
          <div className="flex items-center gap-2 rounded-full border border-red-500/60 bg-red-500/15 px-3 py-1 text-xs font-semibold text-red-300 shadow-[0_0_16px_rgba(239,68,68,0.22)]">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-red-400 opacity-75" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-red-500" />
            </span>
            <span>{active_attack.label}</span>
            {active_attack.elapsed_s !== undefined && (
              <span className="font-mono text-red-200/90">
                ({formatDuration(active_attack.elapsed_s)})
              </span>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span>Normal Baseline</span>
          </div>
        )}

        {/* Live Action / Attack Dropdown */}
        {mode === 'live' && (
          <div className="relative" ref={menuRef}>
            <button
              onClick={() => setMenuOpen((o) => !o)}
              disabled={actionBusy}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#16202B] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:bg-[#1B2735] disabled:opacity-50"
            >
              <Zap className="h-3.5 w-3.5 text-amber-400" />
              <span>Inject / Controls</span>
              <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
            </button>

            {menuOpen && (
              <div className="absolute right-0 mt-2 w-72 rounded-xl border border-slate-700/90 bg-[#121A24] p-1.5 shadow-2xl">
                <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Lab Operations
                </div>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('start_pollers', { duration: 300 });
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/80"
                >
                  <Play className="h-3.5 w-3.5 text-cyan-400" />
                  <div>
                    <div className="font-medium">Start All 4 Pollers (5 min)</div>
                    <div className="text-[11px] text-slate-400">hmi-1, hmi-2, scada-1, historian-1</div>
                  </div>
                </button>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('start_detector', { warmup: 10 });
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/80"
                >
                  <Activity className="h-3.5 w-3.5 text-emerald-400" />
                  <div>
                    <div className="font-medium">Start Tier-1 Detector</div>
                    <div className="text-[11px] text-slate-400">Tails Zeek log (baseline or 10m warmup)</div>
                  </div>
                </button>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('operator_sp', { plc: 'plc-07', op: 'op-1', tenths: 310 });
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/80"
                >
                  <Wrench className="h-3.5 w-3.5 text-sky-400" />
                  <div>
                    <div className="font-medium">Normal Operator Setpoint</div>
                    <div className="text-[11px] text-slate-400">Single FC6 write: op-1 → plc-07 (31.0°C)</div>
                  </div>
                </button>

                <div className="my-1 border-t border-slate-800" />
                <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-red-400/80">
                  Attack Scenarios
                </div>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('inject_write_flood', { plc: 'plc-03', op: 'op-1', duration: 120 });
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-red-200 hover:bg-red-500/15"
                >
                  <Flame className="h-3.5 w-3.5 text-red-400" />
                  <div>
                    <div className="font-medium">Inject Write-Flood (2 min)</div>
                    <div className="text-[11px] text-slate-400">op-1 → plc-03 FC6 every 2s</div>
                  </div>
                </button>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('inject_unauth_write', { plc: 'plc-01' });
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-amber-200 hover:bg-amber-500/15"
                >
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                  <div>
                    <div className="font-medium">Unauthorized Write (0x01)</div>
                    <div className="text-[11px] text-slate-400">historian-1 → plc-01 FC6 rejected</div>
                  </div>
                </button>
                <button
                  onClick={() => {
                    setMenuOpen(false);
                    onAction('inject_fw_drop');
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-amber-200 hover:bg-amber-500/15"
                >
                  <ShieldAlert className="h-3.5 w-3.5 text-orange-400" />
                  <div>
                    <div className="font-medium">Firewall Drop Probe</div>
                    <div className="text-[11px] text-slate-400">op-1 → ot-switch SNMP (OT_FW_DROP)</div>
                  </div>
                </button>

                {active_attack && (
                  <>
                    <div className="my-1 border-t border-slate-800" />
                    <button
                      onClick={() => {
                        setMenuOpen(false);
                        onAction('stop_actions');
                      }}
                      className="flex w-full items-center gap-2 rounded-lg bg-red-500/20 px-2.5 py-2 text-xs font-semibold text-red-300 hover:bg-red-500/30"
                    >
                      <Square className="h-3.5 w-3.5 fill-current" />
                      <span>Stop Active Attack</span>
                    </button>
                  </>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right: Health Status Pills */}
      <div className="hidden md:flex items-center gap-2 text-[11px] font-medium">
        <span
          className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${
            containersOk
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : 'border-slate-700 bg-slate-800/70 text-slate-400'
          }`}
          title={
            containersOk
              ? `${health.containers_running} of ${health.containers_total} containerlab nodes active`
              : 'Lab containers offline — switch to Replay mode to inspect simulated or recorded runs'
          }
        >
          <Cpu className="h-3 w-3" />
          {mode === 'replay'
            ? '19/19 Sim'
            : `${health.containers_running}/${health.containers_total} Lab`}
        </span>

        <span
          className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${
            health.sensor_active
              ? 'border-purple-500/35 bg-purple-500/12 text-purple-300'
              : 'border-slate-700 bg-slate-800/70 text-slate-400'
          }`}
        >
          <Radio className="h-3 w-3" />
          Zeek SPAN
        </span>

        <span
          className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${
            health.detector_armed
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : health.detector_running
                ? 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                : 'border-slate-700 bg-slate-800/70 text-slate-400'
          }`}
        >
          <Activity className="h-3 w-3" />
          {detectorLabel}
        </span>

        <span
          className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${
            health.llm_mode === 'live-llm'
              ? 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200'
              : 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300'
          }`}
          title={health.llm_provider}
        >
          <Sparkles className="h-3 w-3" />
          {health.llm_mode === 'live-llm' ? 'LLM Live' : 'Tier-2 Triage'}
        </span>
      </div>

      {/* Action feedback toast */}
      {toast && (
        <div className="fixed top-16 left-1/2 z-50 -translate-x-1/2 rounded-lg border border-cyan-500/40 bg-[#121D29]/95 px-4 py-2 text-xs font-medium text-cyan-100 shadow-2xl backdrop-blur">
          {toast}
        </div>
      )}
    </header>
  );
};
