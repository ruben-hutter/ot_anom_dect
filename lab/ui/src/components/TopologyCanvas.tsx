import React from 'react';
import {
  AlertTriangle,
  Cpu,
  Database,
  Monitor,
  Radio,
  Server,
  Shield,
  Shuffle,
  Terminal,
} from 'lucide-react';
import type { LabSnapshot, TopologyPayload, TrafficFlow } from '../types';

interface TopologyCanvasProps {
  topology: TopologyPayload;
  snapshot: LabSnapshot;
  selectedNode: string | null;
  onSelectNode: (name: string) => void;
}

/**
 * Option B: Interactive Plant Topology Canvas.
 * Uses a deterministic 1000×640 SVG coordinate overlay synchronized with
 * cleanly structured VLAN zone containers so orthogonal animated traffic lines
 * align accurately with every zone, firewall, switch, sensor, and PLC card.
 */
export const TopologyCanvas: React.FC<TopologyCanvasProps> = ({
  topology,
  snapshot,
  selectedNode,
  onSelectNode,
}) => {
  const { nodes, flows, rogue_nodes, firewall, health } = snapshot;

  // Quick lookup for active attack flows
  const attackFlows = flows.filter((f) => f.kind === 'attack');
  const warningFlows = flows.filter((f) => f.kind === 'warning');
  const blockedFlows = flows.filter((f) => f.kind === 'blocked');
  const normalFlows = flows.filter((f) => f.kind === 'normal');

  const isSourceAttacking = (name: string) => attackFlows.some((f) => f.src === name);
  const sourceAttackLabel = (name: string): string | null => {
    const f = attackFlows.find((fl) => fl.src === name);
    return f ? f.label : null;
  };
  const isFlowActive = (src: string, dst?: string) =>
    flows.some((f) => f.src === src && (dst ? f.dst === dst : true));

  // Highlighted PLC targets in the attack
  const attackedPlcs = new Set(attackFlows.map((f) => f.dst));
  const primaryAttack: TrafficFlow | undefined = attackFlows[0];
  const primaryWarning: TrafficFlow | undefined = warningFlows[0];

  // Deterministic coordinates inside the 1000x640 virtual canvas for crisp orthogonal paths
  // Operators box: x=30..360, y=24..144  (op-1 center ~115,96; op-2 center ~270,96)
  // Supervisory box: x=610..970, y=24..144 (scada-1 ~705,96; historian-1 ~875,96)
  // ot-fw center: (485, 224)
  // ot-switch center: (485, 344)
  // Zeek sensor center: (780, 344)
  // Field box: x=30..970, y=424..622
  //   hmi-1: (100, 488), hmi-2: (100, 566)
  //   plc-01..05 row 1 (y=488): x = 236, 392, 548, 704, 860
  //   plc-06..10 row 2 (y=566): x = 236, 392, 548, 704, 860
  const plcX = (idx: number) => 236 + (idx % 5) * 156;
  const plcY = (idx: number) => (idx < 5 ? 488 : 566);

  const plcCoords: Record<string, [number, number]> = {};
  topology.plcs.forEach((p, idx) => {
    plcCoords[p.name] = [plcX(idx), plcY(idx)];
  });

  const op1ActiveAttack = attackFlows.find((f) => f.src === 'op-1');
  const op2ActiveAttack = attackFlows.find((f) => f.src === 'op-2');
  const scadaActive = isFlowActive('scada-1');
  const histActive = isFlowActive('historian-1');
  const hmi1Active = isFlowActive('hmi-1');
  const hmi2Active = isFlowActive('hmi-2');

  const isSelected = (name: string) => selectedNode === name;

  return (
    <div className="relative flex flex-1 flex-col overflow-auto bg-[#0A1016] bg-dot-grid p-3 lg:p-4">
      {/* Main responsive 1000x640 aspect container */}
      <div className="relative mx-auto my-auto w-full max-w-[1060px] min-w-[740px]" style={{ aspectRatio: '1000 / 640' }}>
        {/* SVG Routing & Animated Traffic Layer */}
        <svg
          viewBox="0 0 1000 640"
          className="pointer-events-none absolute inset-0 h-full w-full"
          preserveAspectRatio="none"
        >
          <defs>
            <filter id="redGlow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="3.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <filter id="purpleGlow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="2.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <marker id="arrowPurple" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,1 L7,4 L0,7 Z" fill="#A855F7" />
            </marker>
            <marker id="arrowRed" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,1 L7,4 L0,7 Z" fill="#EF4444" />
            </marker>
            <marker id="arrowAmber" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,1 L6,3.5 L0,6 Z" fill="#F59E0B" />
            </marker>
          </defs>

          {/* Baseline structural conduits (subtle slate) */}
          {/* Operators -> ot-fw */}
          <path d="M 115 144 L 115 224 L 408 224" fill="none" stroke="#1E2D3D" strokeWidth="2" />
          <path d="M 270 144 L 270 205 L 408 205" fill="none" stroke="#1E2D3D" strokeWidth="1.5" />

          {/* Supervisory -> ot-fw */}
          <path d="M 705 144 L 705 214 L 562 214" fill="none" stroke="#1E2D3D" strokeWidth="2" />
          <path d="M 875 144 L 875 232 L 562 232" fill="none" stroke="#1E2D3D" strokeWidth="1.5" />

          {/* ot-fw <-> ot-switch */}
          <path d="M 485 262 L 485 308" fill="none" stroke="#25364A" strokeWidth="2.5" />

          {/* ot-switch -> Field bus */}
          <path d="M 485 380 L 485 412 L 236 412 L 236 444" fill="none" stroke="#1E2D3D" strokeWidth="1.8" />
          <path d="M 485 412 L 860 412 L 860 444" fill="none" stroke="#1E2D3D" strokeWidth="1.8" />
          <path d="M 485 412 L 392 412 L 392 444" fill="none" stroke="#1E2D3D" strokeWidth="1.5" />
          <path d="M 485 412 L 548 412 L 548 444" fill="none" stroke="#1E2D3D" strokeWidth="1.5" />
          <path d="M 485 412 L 704 412 L 704 444" fill="none" stroke="#1E2D3D" strokeWidth="1.5" />

          {/* Normal active SCADA polling stream (cyan animated) */}
          {scadaActive && (
            <>
              <path
                d="M 705 144 L 705 214 L 562 214"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="1.8"
                strokeDasharray="6 8"
                opacity="0.65"
                className="animate-flow"
              />
              <path
                d="M 479 262 L 479 308"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="1.8"
                strokeDasharray="5 7"
                opacity="0.65"
                className="animate-flow"
              />
              <path
                d="M 479 380 L 479 412 L 236 412 L 236 444"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="1.6"
                strokeDasharray="6 8"
                opacity="0.5"
                className="animate-flow"
              />
              <path
                d="M 479 412 L 704 412 L 704 444"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="1.6"
                strokeDasharray="6 8"
                opacity="0.5"
                className="animate-flow"
              />
            </>
          )}

          {/* Historian polling */}
          {histActive && (
            <path
              d="M 875 144 L 875 232 L 562 232"
              fill="none"
              stroke="#38BDF8"
              strokeWidth="1.4"
              strokeDasharray="4 10"
              opacity="0.5"
              className="animate-flow"
            />
          )}

          {/* HMI L2 polling inside Field VLAN 100 */}
          {(hmi1Active || normalFlows.length > 0) && (
            <path
              d="M 156 488 L 190 488"
              fill="none"
              stroke={primaryWarning?.src === 'hmi-1' ? '#F59E0B' : '#22D3EE'}
              strokeWidth="2"
              strokeDasharray="4 5"
              opacity="0.75"
              className="animate-flow"
            />
          )}
          {(hmi2Active || normalFlows.length > 0) && (
            <path
              d="M 156 566 L 190 566"
              fill="none"
              stroke={primaryWarning?.src === 'hmi-2' ? '#F59E0B' : '#22D3EE'}
              strokeWidth="2"
              strokeDasharray="4 5"
              opacity="0.75"
              className="animate-flow"
            />
          )}

          {/* SPAN Mirror dashed purple line: ot-switch -> Zeek Sensor */}
          <path
            d="M 562 344 L 680 344"
            fill="none"
            stroke="#A855F7"
            strokeWidth="2.4"
            strokeDasharray="6 5"
            filter="url(#purpleGlow)"
            markerEnd="url(#arrowPurple)"
            className={health.sensor_active ? 'animate-flow' : ''}
          />

          {/* Blocked Firewall Drop flow (amber dashed stopping at ot-fw) */}
          {blockedFlows.length > 0 && (
            <path
              d="M 145 144 L 145 212 L 404 212"
              fill="none"
              stroke="#F59E0B"
              strokeWidth="2"
              strokeDasharray="5 4"
              markerEnd="url(#arrowAmber)"
              className="animate-flow"
            />
          )}

          {/* ACTIVE ATTACK PATHS (pulsing crimson red!) */}
          {(op1ActiveAttack || op2ActiveAttack) && (() => {
            const af = (op1ActiveAttack || op2ActiveAttack)!;
            const srcX = af.src === 'op-1' ? 115 : 270;
            const target = plcCoords[af.dst] ?? [548, 488];
            const tx = target[0];
            const isRow2 = target[1] > 520;
            const dstPath = isRow2
              ? `M 491 380 L 491 412 L ${tx} 412 L ${tx} 532`
              : `M 491 380 L 491 412 L ${tx} 412 L ${tx} 448`;
            return (
              <g filter="url(#redGlow)">
                {/* Operator -> ot-fw */}
                <path
                  d={`M ${srcX} 144 L ${srcX} 224 L 404 224`}
                  fill="none"
                  stroke="#EF4444"
                  strokeWidth="3"
                  strokeDasharray="10 6"
                  markerEnd="url(#arrowRed)"
                  className="animate-flow-fast"
                />
                {/* ot-fw -> ot-switch */}
                <path
                  d="M 491 262 L 491 306"
                  fill="none"
                  stroke="#EF4444"
                  strokeWidth="3"
                  strokeDasharray="8 5"
                  className="animate-flow-fast"
                />
                {/* ot-switch -> Target PLC */}
                <path
                  d={dstPath}
                  fill="none"
                  stroke="#EF4444"
                  strokeWidth="3"
                  strokeDasharray="10 6"
                  markerEnd="url(#arrowRed)"
                  className="animate-flow-fast"
                />
              </g>
            );
          })()}

          {/* Rogue Master direct L2 attack path inside Field VLAN 100 */}
          {rogue_nodes.length > 0 && (() => {
            const rn = rogue_nodes[0];
            const target = plcCoords[rn.target] ?? [236, 488];
            return (
              <g filter="url(#redGlow)">
                <path
                  d={`M 145 452 L 172 452 L 172 480 L ${target[0] - 58} 480`}
                  fill="none"
                  stroke="#EF4444"
                  strokeWidth="3"
                  strokeDasharray="8 5"
                  markerEnd="url(#arrowRed)"
                  className="animate-flow-fast"
                />
              </g>
            );
          })()}
        </svg>

        {/* Floating Attack Path Pill on Operator -> Firewall conduit */}
        {(op1ActiveAttack || op2ActiveAttack) && (
          <div
            className="pointer-events-none absolute z-20 -translate-x-1/2 -translate-y-1/2 rounded-full border border-red-400/80 bg-red-600/90 px-2.5 py-0.5 font-mono text-[10px] font-bold text-white shadow-[0_0_16px_rgba(239,68,68,0.65)]"
            style={{ left: '26%', top: '35%' }}
          >
            {(op1ActiveAttack || op2ActiveAttack)!.label}
          </div>
        )}

        {/* Floating SPAN Mirror Label */}
        <div
          className="pointer-events-none absolute z-10 -translate-x-1/2 text-[10px] font-medium tracking-wide text-purple-300/90"
          style={{ left: '62.2%', top: '50.8%' }}
        >
          SPAN Mirror
        </div>

        {/* ==================== ZONE 1: OPERATORS (VLAN 102) ==================== */}
        <div
          className="absolute rounded-xl border border-slate-700/75 bg-[#101822]/90 p-3 shadow-lg backdrop-blur-sm"
          style={{ left: '2.5%', top: '3.2%', width: '34.5%', height: '20.5%' }}
        >
          <div className="mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            <span>Operators · VLAN 102</span>
            <span className="font-mono text-slate-500">172.31.102.0/24</span>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            {topology.ops.map((op) => {
              const attacking = isSourceAttacking(op.name);
              const badge = sourceAttackLabel(op.name);
              return (
                <button
                  key={op.name}
                  onClick={() => onSelectNode(op.name)}
                  className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 text-left transition cursor-pointer ${
                    attacking
                      ? 'border-red-500 bg-red-500/15 animate-attack-glow'
                      : isSelected(op.name)
                        ? 'border-cyan-400 bg-cyan-500/10'
                        : 'border-slate-700/80 bg-[#151F2B] hover:border-slate-500'
                  }`}
                >
                  <Terminal
                    className={`h-4 w-4 shrink-0 ${attacking ? 'text-red-400' : 'text-slate-400'}`}
                  />
                  <div className="min-w-0 leading-tight">
                    <div className="flex items-center gap-1.5">
                      <span className="text-xs font-semibold text-slate-100">{op.name}</span>
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-400">{op.ip}</div>
                    <div
                      className={`mt-0.5 truncate text-[10px] font-medium ${
                        attacking ? 'text-red-300' : 'text-slate-500'
                      }`}
                    >
                      {badge ?? 'Idle'}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* ==================== ZONE 2: SUPERVISORY (VLAN 101) ==================== */}
        <div
          className="absolute rounded-xl border border-slate-700/75 bg-[#101822]/90 p-3 shadow-lg backdrop-blur-sm"
          style={{ left: '61%', top: '3.2%', width: '36.5%', height: '20.5%' }}
        >
          <div className="mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            <span>Supervisory · VLAN 101</span>
            <span className="font-mono text-slate-500">172.31.101.0/24</span>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            {topology.masters
              .filter((m) => m.zone === 'supervisory')
              .map((m) => {
                const attacking = isSourceAttacking(m.name);
                return (
                  <button
                    key={m.name}
                    onClick={() => onSelectNode(m.name)}
                    className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 text-left transition cursor-pointer ${
                      attacking
                        ? 'border-red-500 bg-red-500/15 animate-attack-glow'
                        : isSelected(m.name)
                          ? 'border-cyan-400 bg-cyan-500/10'
                          : 'border-slate-700/80 bg-[#151F2B] hover:border-slate-500'
                    }`}
                  >
                    {m.name.startsWith('historian') ? (
                      <Database className="h-4 w-4 shrink-0 text-sky-400" />
                    ) : (
                      <Server className="h-4 w-4 shrink-0 text-cyan-400" />
                    )}
                    <div className="min-w-0 leading-tight">
                      <div className="text-xs font-semibold text-slate-100">{m.name}</div>
                      <div className="truncate font-mono text-[10px] text-slate-400">{m.ip}</div>
                      <div className="mt-0.5 text-[10px] text-slate-500">{m.interval_s}s poll</div>
                    </div>
                  </button>
                );
              })}
          </div>
        </div>

        {/* ==================== CENTER INFRA: OT-FW ==================== */}
        <button
          onClick={() => onSelectNode('ot-fw')}
          style={{ left: '40.5%', top: '29.2%', width: '16%', height: '12%' }}
          className={`absolute flex items-center justify-center gap-2.5 rounded-xl border px-3 py-2 text-left transition cursor-pointer shadow-lg ${
            firewall.drops_total > 0
              ? 'border-amber-500/60 bg-[#171E28] hover:border-amber-400'
              : isSelected('ot-fw')
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-slate-700 bg-[#141D28] hover:border-slate-500'
          }`}
        >
          <Shield
            className={`h-5 w-5 shrink-0 ${
              firewall.drops_total > 0 ? 'text-amber-400' : 'text-cyan-400'
            }`}
          />
          <div className="min-w-0 leading-tight">
            <div className="text-xs font-semibold text-slate-100">ot-fw</div>
            <div className="text-[10px] text-slate-400">nftables</div>
            <div
              className={`mt-1 inline-block rounded px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                firewall.drops_total > 0
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {firewall.drops_total} DROPS
            </div>
          </div>
        </button>

        {/* ==================== CENTER INFRA: OT-SWITCH ==================== */}
        <button
          onClick={() => onSelectNode('ot-switch')}
          style={{ left: '40.5%', top: '48.2%', width: '16%', height: '11.2%' }}
          className={`absolute flex items-center justify-center gap-2.5 rounded-xl border px-3 py-2 text-left transition cursor-pointer shadow-lg ${
            isSelected('ot-switch')
              ? 'border-cyan-400 bg-cyan-500/10'
              : 'border-slate-700 bg-[#141D28] hover:border-slate-500'
          }`}
        >
          <Shuffle className="h-5 w-5 shrink-0 text-cyan-400" />
          <div className="min-w-0 leading-tight">
            <div className="text-xs font-semibold text-slate-100">ot-switch</div>
            <div className="text-[10px] text-slate-400">VLAN br0 · SPAN</div>
          </div>
        </button>

        {/* ==================== PASSIVE SENSOR: ZEEK ==================== */}
        <button
          onClick={() => onSelectNode('sensor')}
          style={{ left: '68.5%', top: '48.2%', width: '21.5%', height: '11.2%' }}
          className={`absolute flex items-center gap-2.5 rounded-xl border px-3 py-2 text-left transition cursor-pointer shadow-lg ${
            isSelected('sensor')
              ? 'border-purple-400 bg-purple-500/20'
              : 'border-purple-500/55 bg-[#191529]/95 hover:border-purple-400'
          }`}
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-purple-500/20 text-purple-300">
            <Radio className="h-4 w-4" />
          </div>
          <div className="min-w-0 leading-tight">
            <div className="text-xs font-semibold text-purple-100">Zeek Sensor (SPAN)</div>
            <div className="mt-0.5 font-mono text-[10px] text-purple-300">
              {health.buffer_5min_lines.toLocaleString()} ev/5m · passive
            </div>
          </div>
        </button>

        {/* ==================== ZONE 3: FIELD (VLAN 100) ==================== */}
        <div
          className="absolute rounded-xl border border-slate-700/75 bg-[#101822]/92 p-3 shadow-lg backdrop-blur-sm"
          style={{ left: '2.5%', top: '65.8%', width: '95%', height: '31.5%' }}
        >
          <div className="mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            <span>Field · VLAN 100 (10 PLCs + 2 Line HMIs)</span>
            <div className="flex items-center gap-3">
              {primaryAttack && (
                <span className="font-mono text-red-400 font-semibold">
                  ACTIVE ANOMALY: {primaryAttack.src} → {primaryAttack.dst}
                </span>
              )}
              <span className="font-mono text-slate-500">172.31.100.0/24</span>
            </div>
          </div>

          <div className="grid h-[calc(100%-22px)] grid-cols-12 gap-2.5">
            {/* Left column: hmi-1, hmi-2 (+ dynamic rogue-master if present!) */}
            <div className="col-span-2 flex flex-col justify-between gap-1.5">
              {rogue_nodes.map((rn) => (
                <button
                  key={rn.ip}
                  onClick={() => onSelectNode(rn.name)}
                  className="flex items-center gap-1.5 rounded-lg border border-red-500 bg-red-500/20 px-2 py-1 text-left animate-attack-glow cursor-pointer"
                >
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-red-400" />
                  <div className="min-w-0 leading-tight">
                    <div className="truncate text-[10px] font-bold text-red-200">{rn.name}</div>
                    <div className="truncate font-mono text-[9px] text-red-300/90">{rn.ip}</div>
                  </div>
                </button>
              ))}

              {topology.masters
                .filter((m) => m.zone === 'field')
                .map((m) => {
                  const warn = primaryWarning?.src === m.name;
                  return (
                    <button
                      key={m.name}
                      onClick={() => onSelectNode(m.name)}
                      className={`flex flex-1 items-center gap-2 rounded-lg border px-2 py-1.5 text-left transition cursor-pointer ${
                        warn
                          ? 'border-amber-500/70 bg-amber-500/10'
                          : isSelected(m.name)
                            ? 'border-cyan-400 bg-cyan-500/10'
                            : 'border-slate-700/80 bg-[#151F2B] hover:border-slate-500'
                      }`}
                    >
                      <Monitor
                        className={`h-3.5 w-3.5 shrink-0 ${
                          warn ? 'text-amber-400' : 'text-cyan-400'
                        }`}
                      />
                      <div className="min-w-0 leading-tight">
                        <div className="text-[11px] font-semibold text-slate-100">{m.name}</div>
                        <div className="font-mono text-[9px] text-slate-400">{m.interval_s}s scan</div>
                      </div>
                    </button>
                  );
                })}
            </div>

            {/* Right 10 cols: 2x5 PLC Grid */}
            <div className="col-span-10 grid grid-cols-5 grid-rows-2 gap-2">
              {topology.plcs.map((p) => {
                const rt = nodes[p.name];
                const pv = rt ? rt.pv : p.ambient_c;
                const sp = rt ? rt.sp : p.default_sp_c;
                const heater = rt ? rt.heater : 0;
                const isAnom = rt?.status === 'anomaly' || attackedPlcs.has(p.name);
                const isWarn = !isAnom && rt?.status === 'warning';
                const isOff = rt?.status === 'offline';

                return (
                  <button
                    key={p.name}
                    onClick={() => onSelectNode(p.name)}
                    className={`relative flex flex-col justify-between rounded-lg border px-2.5 py-1.5 text-left transition cursor-pointer ${
                      isAnom
                        ? 'border-red-500 bg-red-500/18 animate-attack-glow'
                        : isSelected(p.name)
                          ? 'border-cyan-400 bg-cyan-500/12'
                          : isWarn
                            ? 'border-amber-500/60 bg-amber-500/10'
                            : 'border-slate-700/80 bg-[#151F2B] hover:border-slate-500'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <Cpu
                          className={`h-3.5 w-3.5 shrink-0 ${
                            isAnom
                              ? 'text-red-400'
                              : isOff
                                ? 'text-slate-600'
                                : 'text-slate-400'
                          }`}
                        />
                        <span className="truncate text-xs font-semibold text-slate-100">
                          {p.name}
                        </span>
                      </div>
                      {/* Heater / Status dot */}
                      <span
                        title={
                          isAnom
                            ? 'Anomaly detected'
                            : heater
                              ? 'Heater ON'
                              : 'Heater OFF'
                        }
                        className={`h-2 w-2 shrink-0 rounded-full ${
                          isAnom
                            ? 'bg-red-400 shadow-[0_0_8px_#ef4444]'
                            : isOff
                              ? 'bg-slate-600'
                              : heater
                                ? 'bg-cyan-400 shadow-[0_0_6px_#22d3ee]'
                                : 'bg-slate-600'
                        }`}
                      />
                    </div>

                    <div className="mt-1 flex items-baseline justify-between gap-1 font-mono">
                      <span
                        className={`text-[11px] font-semibold ${
                          isAnom ? 'text-red-200' : 'text-slate-200'
                        }`}
                      >
                        {pv.toFixed(1)}°C
                      </span>
                      <span
                        className={`text-[9px] ${
                          isAnom ? 'text-red-300 font-semibold' : 'text-slate-500'
                        }`}
                      >
                        SP {sp.toFixed(1)}°
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
