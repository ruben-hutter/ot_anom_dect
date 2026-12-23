import React from 'react';
import type { PlcPoint, AttackEpisode } from '../types';

interface PlcChartProps {
  plcName: string;
  history: PlcPoint[];
  currentPv: number;
  currentSp: number;
  heater: number;
  attacks?: AttackEpisode[];
  height?: number;
}

export const PlcChart: React.FC<PlcChartProps> = ({
  plcName,
  history,
  currentPv,
  currentSp,
  heater,
  attacks = [],
  height = 148,
}) => {
  const pts: PlcPoint[] =
    history.length >= 2
      ? history
      : [
          { ts: 0, pv: currentPv, sp: currentSp, heater },
          { ts: 60, pv: currentPv, sp: currentSp, heater },
        ];

  const W = 420;
  const H = height;
  const padL = 38;
  const padR = 12;
  const padT = 12;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const tMin = pts[0].ts;
  const tMax = Math.max(tMin + 1, pts[pts.length - 1].ts);
  const allVals = pts.flatMap((p) => [p.pv, p.sp]);
  const rawMin = Math.min(...allVals);
  const rawMax = Math.max(...allVals);
  const yMin = Math.floor(rawMin - 1.5);
  const yMax = Math.ceil(rawMax + 1.5);
  const ySpan = Math.max(2, yMax - yMin);

  const sx = (t: number) => padL + ((t - tMin) / (tMax - tMin)) * plotW;
  const sy = (v: number) => padT + (1 - (v - yMin) / ySpan) * plotH;

  const pvPath = pts
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${sx(p.ts).toFixed(1)} ${sy(p.pv).toFixed(1)}`)
    .join(' ');
  const spPath = pts
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${sx(p.ts).toFixed(1)} ${sy(p.sp).toFixed(1)}`)
    .join(' ');

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => yMin + frac * ySpan);
  const spChanged = Math.abs(currentPv - currentSp) > 1.8;

  return (
    <div className="rounded-xl border border-slate-800/90 bg-[#0D141D] p-3">
      <div className="mb-2 flex items-center justify-between">
        <div className="text-xs font-semibold text-slate-200">
          {plcName} Process Value (PV) vs Setpoint (SP)
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono">
          <span className={spChanged ? 'text-red-300 font-semibold' : 'text-cyan-300'}>
            PV {currentPv.toFixed(1)}°C
          </span>
          <span className="text-slate-400">SP {currentSp.toFixed(1)}°C</span>
          <span
            className={`rounded px-1.5 py-0.5 text-[10px] ${
              heater
                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/35'
                : 'bg-slate-800 text-slate-400 border border-slate-700'
            }`}
          >
            {heater ? 'HEATER ON' : 'OFF'}
          </span>
        </div>
      </div>

      <svg viewBox={`0 0 ${W} ${H}`} className="w-full overflow-visible">
        {/* Horizontal gridlines + Y labels */}
        {yTicks.map((val, i) => {
          const y = sy(val);
          return (
            <g key={i}>
              <line
                x1={padL}
                x2={W - padR}
                y1={y}
                y2={y}
                stroke="#1E293B"
                strokeWidth="1"
              />
              <text
                x={padL - 6}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-500 font-mono text-[9px]"
              >
                {val.toFixed(0)}°C
              </text>
            </g>
          );
        })}

        {/* Active attack shading */}
        {attacks.map((ep) => {
          const epEnd = ep.t_end ?? tMax;
          if (epEnd < tMin || ep.t_start > tMax) return null;
          const x1 = sx(Math.max(tMin, ep.t_start));
          const x2 = sx(Math.min(tMax, epEnd));
          return (
            <rect
              key={ep.id}
              x={x1}
              y={padT}
              width={Math.max(3, x2 - x1)}
              height={plotH}
              fill="rgba(239, 68, 68, 0.14)"
              stroke="rgba(239, 68, 68, 0.35)"
              strokeWidth="0.75"
            />
          );
        })}

        {/* Setpoint dashed curve */}
        <path
          d={spPath}
          fill="none"
          stroke="#94A3B8"
          strokeWidth="1.4"
          strokeDasharray="4 3"
          opacity="0.85"
        />

        {/* Process value curve */}
        <path
          d={pvPath}
          fill="none"
          stroke={spChanged ? '#F87171' : '#38BDF8'}
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        {/* End dot */}
        <circle
          cx={sx(pts[pts.length - 1].ts)}
          cy={sy(pts[pts.length - 1].pv)}
          r="3.2"
          fill={spChanged ? '#EF4444' : '#38BDF8'}
        />

        {/* Legend bottom */}
        <g transform={`translate(${padL}, ${H - 5})`}>
          <line x1="0" x2="14" y1="-3" y2="-3" stroke={spChanged ? '#F87171' : '#38BDF8'} strokeWidth="2" />
          <text x="18" y="0" className="fill-slate-400 text-[9px]">
            PV (°C)
          </text>
          <line
            x1="64"
            x2="78"
            y1="-3"
            y2="-3"
            stroke="#94A3B8"
            strokeWidth="1.4"
            strokeDasharray="3 2"
          />
          <text x="82" y="0" className="fill-slate-400 text-[9px]">
            Setpoint SP
          </text>
        </g>
      </svg>
    </div>
  );
};
