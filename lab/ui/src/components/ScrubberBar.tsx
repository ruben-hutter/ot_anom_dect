import React from 'react';
import { Pause, Play, Sparkles, Radio } from 'lucide-react';
import type { WindowScore } from '../types';

interface ScrubberBarProps {
  windows: WindowScore[];
  selectedIdx: number;
  playing: boolean;
  speed: number;
  mode: 'live' | 'replay';
  onSelectWindow: (idx: number) => void;
  onTogglePlay: () => void;
  onCycleSpeed: () => void;
  onJumpLive: () => void;
}

function fmtUtc(ts: number): string {
  const d = new Date(ts * 1000);
  return d.toISOString().slice(11, 19) + ' UTC';
}

function blockStyle(w: WindowScore, isSelected: boolean): string {
  const ring = isSelected
    ? 'ring-2 ring-white ring-offset-1 ring-offset-[#0D141C] scale-y-115 z-10'
    : 'opacity-85 hover:opacity-100';

  switch (w.verdict_class) {
    case 'flagged':
      return `bg-red-500/80 border-red-400/90 shadow-[0_0_10px_rgba(239,68,68,0.45)] ${ring}`;
    case 'partial_miss':
      return `bg-amber-500/75 border-amber-300/90 ${ring}`;
    case 'missed':
      return `bg-orange-600/75 border-orange-400/90 ${ring}`;
    case 'cooldown':
      return `bg-amber-900/50 border-amber-500/45 ${ring}`;
    case 'false_positive':
      return `bg-rose-500/55 border-rose-400/70 ${ring}`;
    case 'warmup':
      return `bg-slate-700/75 border-slate-600/80 ${ring}`;
    default:
      return `bg-emerald-600/55 border-emerald-500/55 ${ring}`;
  }
}

export const ScrubberBar: React.FC<ScrubberBarProps> = ({
  windows,
  selectedIdx,
  playing,
  speed,
  mode,
  onSelectWindow,
  onTogglePlay,
  onCycleSpeed,
  onJumpLive,
}) => {
  const current = windows[selectedIdx];
  const isAtLiveEdge = mode === 'live' && selectedIdx >= Math.max(0, windows.length - 1);

  return (
    <footer className="flex h-[74px] shrink-0 items-center gap-4 border-t border-slate-800/90 bg-[#0D141C] px-4">
      {/* Playback Controls & Clock */}
      <div className="flex shrink-0 items-center gap-2.5">
        <button
          onClick={onTogglePlay}
          disabled={windows.length === 0}
          className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 bg-[#15202C] text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-40"
          title={playing ? 'Pause playback' : 'Play timeline'}
        >
          {playing ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4 ml-0.5" />}
        </button>

        {mode === 'replay' ? (
          <button
            onClick={onCycleSpeed}
            className="rounded-md border border-slate-700/80 bg-[#141E29] px-2 py-1 font-mono text-[11px] font-semibold text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            title="Cycle playback speed"
          >
            {speed}×
          </button>
        ) : (
          <button
            onClick={onJumpLive}
            className={`flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-semibold transition ${
              isAtLiveEdge
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                : 'border-slate-700 bg-[#141E29] text-slate-300 hover:border-emerald-500/50'
            }`}
          >
            <Radio className="h-3 w-3" />
            LIVE
          </button>
        )}

        <div className="min-w-[116px] leading-tight">
          <div className="font-mono text-xs font-semibold text-slate-100">
            {current ? fmtUtc(current.t_end) : '--:--:-- UTC'}
          </div>
          <div className="text-[11px] text-slate-400">
            {current
              ? `60s Win #${current.idx + 1}/${windows.length}`
              : 'Waiting for 60s window'}
          </div>
        </div>
      </div>

      {/* 60-second Window Scrubber Blocks */}
      <div className="relative flex flex-1 flex-col justify-center overflow-x-auto py-1">
        {windows.length === 0 ? (
          <div className="flex h-8 items-center justify-center rounded-md border border-dashed border-slate-800 text-xs text-slate-500">
            No completed 60 s detector windows yet — run pollers + detector, or switch to Replay mode
          </div>
        ) : (
          <div className="relative flex items-end gap-1 pt-4 pb-0.5">
            {windows.map((w) => {
              const isSelected = w.idx === selectedIdx;
              const isPartialMiss = w.verdict_class === 'partial_miss';
              const isMissed = w.verdict_class === 'missed';
              const kmMissed = w.kmeans && !w.kmeans.alert && w.ground_truth !== 'normal';
              const tooltip = [
                `Window #${w.idx + 1} (${fmtUtc(w.t_end)})`,
                `Ground truth: ${w.ground_truth}`,
                w.kmeans
                  ? `k-means: ${w.kmeans.score.toFixed(2)}/${w.kmeans.threshold.toFixed(2)} ${w.kmeans.alert ? 'FLAGGED' : 'ok'}`
                  : 'k-means: warming up',
                w.ewma
                  ? `EWMA: ${w.ewma.score.toFixed(2)} ${w.ewma.new_alarm ? 'NEW ALARM' : w.ewma.ooc ? 'OOC' : 'ok'}`
                  : 'EWMA: warming up',
                w.suppressed ? 'Cooldown suppressed' : '',
                w.incident_id ? `Sent to LLM: ${w.incident_id}` : '',
              ]
                .filter(Boolean)
                .join('\n');

              return (
                <div
                  key={w.window_id}
                  className="relative flex flex-1 min-w-[14px] flex-col items-center"
                >
                  {/* Purple LLM Escalation Pin */}
                  {w.incident_id && (
                    <span
                      title={`Escalated to Tier-2 LLM (${w.incident_id})`}
                      className="pointer-events-none absolute -top-4 flex items-center justify-center text-purple-400 drop-shadow-[0_0_6px_rgba(192,132,252,0.8)]"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                    </span>
                  )}

                  {/* Inline micro-badge on first missed/partial window */}
                  {isSelected && (isPartialMiss || isMissed) && (
                    <span className="pointer-events-none absolute -top-5 z-20 whitespace-nowrap rounded bg-amber-500/95 px-1.5 py-0.5 text-[9px] font-bold text-slate-950 shadow">
                      {kmMissed ? 'Missed by k-means' : 'Partial / Missed'}
                    </span>
                  )}

                  <button
                    onClick={() => onSelectWindow(w.idx)}
                    title={tooltip}
                    className={`h-6 w-full rounded-[4px] border transition-all cursor-pointer ${blockStyle(
                      w,
                      isSelected,
                    )}`}
                  />
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Compact Legend */}
      <div className="hidden xl:flex shrink-0 items-center gap-3 text-[10px] text-slate-400">
        <span className="flex items-center gap-1">
          <span className="h-2.5 w-2.5 rounded-sm bg-slate-600" />
          Warmup
        </span>
        <span className="flex items-center gap-1">
          <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500/70" />
          Normal
        </span>
        <span className="flex items-center gap-1">
          <span className="h-2.5 w-2.5 rounded-sm bg-amber-500/85" />
          Partial / Miss
        </span>
        <span className="flex items-center gap-1">
          <span className="h-2.5 w-2.5 rounded-sm bg-red-500/85" />
          Flagged
        </span>
        <span className="flex items-center gap-1 text-purple-300">
          <Sparkles className="h-3 w-3 text-purple-400" />
          Sent to LLM
        </span>
      </div>
    </footer>
  );
};
