import React from 'react';
import type { WindowScore } from '../types';

interface DetectorChartsProps {
  windows: WindowScore[];
  selectedIdx: number;
  onSelectWindow: (idx: number) => void;
}

export const DetectorCharts: React.FC<DetectorChartsProps> = ({
  windows,
  selectedIdx,
  onSelectWindow,
}) => {
  if (windows.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0D141D] p-4 text-center text-xs text-slate-500">
        No scored 60 s windows yet.
      </div>
    );
  }

  const W = 400;
  const H = 86;
  const padL = 32;
  const padR = 10;
  const padT = 10;
  const padB = 14;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const n = Math.max(1, windows.length - 1);
  const sx = (idx: number) => padL + (idx / n) * plotW;

  // k-means scores & threshold
  const kmScores = windows.map((w) => w.kmeans?.score ?? null);
  const kmThresh = windows.find((w) => w.kmeans)?.kmeans?.threshold ?? 2.5;
  const kmMax = Math.max(
    kmThresh * 1.45,
    ...kmScores.filter((v): v is number => v !== null),
    3.0,
  );
  const syKm = (v: number) => padT + (1 - Math.min(v, kmMax) / kmMax) * plotH;

  // EWMA max z-score & 3-sigma limit
  const ewZMaxList = windows.map((w) => {
    if (!w.ewma) return null;
    const vals = Object.values(w.ewma.z);
    return vals.length ? Math.max(...vals) : 0;
  });
  const ewSigma = windows.find((w) => w.ewma)?.ewma?.sigma ?? 3.0;
  const ewMax = Math.max(
    ewSigma * 1.6,
    ...ewZMaxList.filter((v): v is number => v !== null),
    5.0,
  );
  const syEw = (v: number) => padT + (1 - Math.min(v, ewMax) / ewMax) * plotH;

  const buildPath = (vals: (number | null)[], sy: (v: number) => number) => {
    let d = '';
    vals.forEach((v, i) => {
      if (v === null) return;
      const cmd = d === '' || vals[i - 1] === null ? 'M' : 'L';
      d += `${cmd} ${sx(i).toFixed(1)} ${sy(v).toFixed(1)} `;
    });
    return d;
  };

  const kmPath = buildPath(kmScores, syKm);
  const ewPath = buildPath(ewZMaxList, syEw);

  const cur = windows[selectedIdx];
  const ewZ = cur?.ewma?.z ?? {};

  return (
    <div className="space-y-3">
      {/* k-means Track */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0D141D] p-3">
        <div className="mb-1.5 flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-200">k-means Distance vs q99 Threshold</span>
          <span className="font-mono text-[11px] text-cyan-300">
            q99 = {kmThresh.toFixed(2)}
          </span>
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full cursor-pointer">
          {/* Attack ground truth bands */}
          {windows.map((w) =>
            w.ground_truth !== 'normal' ? (
              <rect
                key={`gt-km-${w.idx}`}
                x={sx(w.idx) - plotW / Math.max(2, windows.length) / 2}
                y={padT}
                width={Math.max(4, plotW / Math.max(1, windows.length))}
                height={plotH}
                fill={
                  w.ground_truth === 'timing-drift'
                    ? 'rgba(245, 158, 11, 0.16)'
                    : 'rgba(239, 68, 68, 0.18)'
                }
                onClick={() => onSelectWindow(w.idx)}
              />
            ) : null,
          )}
          {/* Threshold dashed line */}
          <line
            x1={padL}
            x2={W - padR}
            y1={syKm(kmThresh)}
            y2={syKm(kmThresh)}
            stroke="#EF4444"
            strokeWidth="1.2"
            strokeDasharray="4 3"
            opacity="0.75"
          />
          <text x={padL - 4} y={syKm(kmThresh) + 3} textAnchor="end" className="fill-red-400 font-mono text-[8px]">
            {kmThresh.toFixed(1)}
          </text>
          <text x={padL - 4} y={padT + 6} textAnchor="end" className="fill-slate-500 font-mono text-[8px]">
            {kmMax.toFixed(1)}
          </text>
          {/* Curve */}
          <path d={kmPath} fill="none" stroke="#38BDF8" strokeWidth="1.9" />
          {/* Selected window vertical cursor */}
          <line
            x1={sx(selectedIdx)}
            x2={sx(selectedIdx)}
            y1={padT}
            y2={H - padB}
            stroke="#F8FAFC"
            strokeWidth="1"
            opacity="0.6"
          />
          {/* Click hitboxes */}
          {windows.map((w) => (
            <rect
              key={`hit-km-${w.idx}`}
              x={sx(w.idx) - plotW / Math.max(2, windows.length) / 2}
              y={0}
              width={Math.max(5, plotW / Math.max(1, windows.length))}
              height={H}
              fill="transparent"
              onClick={() => onSelectWindow(w.idx)}
            />
          ))}
        </svg>
      </div>

      {/* EWMA Track */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0D141D] p-3">
        <div className="mb-1.5 flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-200">EWMA Control Chart (Max Z vs {ewSigma}σ)</span>
          <span className="font-mono text-[11px] text-amber-300">
            limit = {ewSigma.toFixed(1)}σ
          </span>
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full cursor-pointer">
          {windows.map((w) =>
            w.ground_truth !== 'normal' ? (
              <rect
                key={`gt-ew-${w.idx}`}
                x={sx(w.idx) - plotW / Math.max(2, windows.length) / 2}
                y={padT}
                width={Math.max(4, plotW / Math.max(1, windows.length))}
                height={plotH}
                fill={
                  w.ground_truth === 'timing-drift'
                    ? 'rgba(245, 158, 11, 0.16)'
                    : 'rgba(239, 68, 68, 0.18)'
                }
                onClick={() => onSelectWindow(w.idx)}
              />
            ) : null,
          )}
          <line
            x1={padL}
            x2={W - padR}
            y1={syEw(ewSigma)}
            y2={syEw(ewSigma)}
            stroke="#F59E0B"
            strokeWidth="1.2"
            strokeDasharray="4 3"
            opacity="0.8"
          />
          <text x={padL - 4} y={syEw(ewSigma) + 3} textAnchor="end" className="fill-amber-400 font-mono text-[8px]">
            {ewSigma}σ
          </text>
          <text x={padL - 4} y={padT + 6} textAnchor="end" className="fill-slate-500 font-mono text-[8px]">
            {ewMax.toFixed(0)}σ
          </text>
          <path d={ewPath} fill="none" stroke="#34D399" strokeWidth="1.9" />
          <line
            x1={sx(selectedIdx)}
            x2={sx(selectedIdx)}
            y1={padT}
            y2={H - padB}
            stroke="#F8FAFC"
            strokeWidth="1"
            opacity="0.6"
          />
          {windows.map((w) => (
            <rect
              key={`hit-ew-${w.idx}`}
              x={sx(w.idx) - plotW / Math.max(2, windows.length) / 2}
              y={0}
              width={Math.max(5, plotW / Math.max(1, windows.length))}
              height={H}
              fill="transparent"
              onClick={() => onSelectWindow(w.idx)}
            />
          ))}
        </svg>

        {/* Per-feature EWMA Z-score breakdown for selected window */}
        {Object.keys(ewZ).length > 0 && (
          <div className="mt-2.5 space-y-1.5 border-t border-slate-800/80 pt-2.5">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Selected Window EWMA Channels (3σ Limit)
            </div>
            {Object.entries(ewZ).map(([feat, zVal]) => {
              const pct = Math.min(100, (zVal / Math.max(ewSigma * 2, zVal)) * 100);
              const breached = zVal > ewSigma;
              return (
                <div key={feat} className="flex items-center gap-2 text-[11px]">
                  <span className="w-24 shrink-0 font-mono text-slate-400">{feat}</span>
                  <div className="relative h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all ${
                        breached ? 'bg-red-500' : 'bg-emerald-500/80'
                      }`}
                      style={{ width: `${Math.max(4, pct)}%` }}
                    />
                  </div>
                  <span
                    className={`w-12 text-right font-mono font-semibold ${
                      breached ? 'text-red-300' : 'text-slate-300'
                    }`}
                  >
                    {zVal.toFixed(1)}σ
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
