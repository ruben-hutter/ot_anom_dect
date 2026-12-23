export interface ZoneInfo {
  name: string;
  vlan: number;
  subnet: string;
  fw_ip: string;
  fw_interface: string;
}

export interface PlcTopology {
  name: string;
  ip: string;
  zone: string;
  vlan: number;
  ambient_c: number;
  default_sp_c: number;
  heat_gain: number;
  loss: number;
  hysteresis_c: number;
  tick_s: number;
  registers: number;
  trusted_masters: string[];
  writers: string[];
}

export interface MasterTopology {
  name: string;
  role: string;
  ip: string;
  zone: string;
  vlan: number;
  interval_s: number;
  fc3_every: number;
  targets: string[];
}

export interface OpTopology {
  name: string;
  role: string;
  ip: string;
  zone: string;
  vlan: number;
}

export interface TopologyPayload {
  zones: Record<string, ZoneInfo>;
  plcs: PlcTopology[];
  masters: MasterTopology[];
  ops: OpTopology[];
  infra: {
    'ot-fw': { name: string; ips: Record<string, string>; role: string; policy: string };
    'ot-switch': { name: string; ip: string; role: string; span: string };
    sensor: { name: string; ip: string | null; role: string; interface: string };
  };
  ip_to_node: Record<string, string>;
  total_containers: number;
}

export interface PlcPoint {
  ts: number;
  pv: number;
  sp: number;
  heater: number;
}

export interface PlcRuntimeState {
  name: string;
  ip: string;
  zone: string;
  pv: number;
  sp: number;
  heater: number;
  req_per_min: number;
  writes_per_min: number;
  exceptions_per_min: number;
  status: 'normal' | 'anomaly' | 'warning' | 'offline';
  last_seen: number | null;
  history: PlcPoint[];
}

export interface RogueNode {
  name: string;
  ip: string;
  zone: string;
  target: string;
  req_per_min: number;
}

export interface TrafficFlow {
  src: string;
  dst: string;
  via_fw: boolean;
  req_count: number;
  write_count: number;
  except_count: number;
  kind: 'normal' | 'attack' | 'warning' | 'blocked';
  label: string;
}

export interface KMeansResult {
  score: number;
  threshold: number;
  alert: boolean;
  k: number;
  mode: string;
}

export interface EwmaResult {
  score: number;
  ooc: boolean;
  new_alarm: boolean;
  sigma: number;
  span: number;
  mode: string;
  z: Record<string, number>;
}

export interface WindowScore {
  idx: number;
  window_id: number;
  t_start: number;
  t_end: number;
  features: Record<string, number | null>;
  kmeans: KMeansResult | null;
  ewma: EwmaResult | null;
  warming: boolean;
  warmup_count: number;
  warmup_target: number;
  raw_alert: boolean;
  suppressed: boolean;
  alert: boolean;
  incident_id: string | null;
  suppress_until: number | null;
  ground_truth: string;
  verdict_class:
    | 'normal'
    | 'warmup'
    | 'flagged'
    | 'partial_miss'
    | 'missed'
    | 'cooldown'
    | 'false_positive';
}

export interface FeatureDelta {
  feature: string;
  observed: number;
  baseline: number;
  unit: string;
  severity: 'high' | 'medium' | 'low';
}

export interface EvidenceChip {
  label: string;
  filter: string;
}

export interface TriageResult {
  status: string;
  engine: 'live-llm' | 'simulated-llm';
  model: string;
  latency_s: number;
  verdict: string;
  severity: string;
  confidence: number;
  title: string;
  summary: string;
  recommended_action: string;
  evidence_chips: EvidenceChip[];
  feature_deltas: FeatureDelta[];
  affected_plc: string;
  primary_src: string;
  prompt_preview: string;
  human_feedback: 'confirmed_tp' | 'marked_fp' | null;
}

export interface IncidentRecord {
  incident_id: string;
  raised_at: string;
  window_id: number;
  window_idx: number;
  t_start: number;
  t_end: number;
  features: Record<string, number | null>;
  detectors: {
    kmeans: KMeansResult | null;
    ewma: EwmaResult | null;
  };
  bundle: {
    file: string;
    lines: number;
    minutes: number;
    slices?: string[];
  };
  affected_plc: string;
  primary_src: string;
  triage: TriageResult;
}

export interface AttackEpisode {
  id: string;
  scenario: string;
  label: string;
  source: string;
  target: string;
  t_start: number;
  t_end: number | null;
  elapsed_s?: number;
  status?: string;
}

export interface FirewallDrop {
  ts: string;
  src: string;
  dst: string;
  proto: string;
  dport: number | null;
  raw: string;
}

export interface ModbusLogEntry {
  ts: number;
  src: string;
  src_ip: string;
  dst: string;
  dst_ip: string;
  fc: number | null;
  func: string;
  addr: number | null;
  values: number[] | null;
  exception: boolean;
}

export interface LabHealth {
  containers_running: number;
  containers_total: number;
  containers: Record<string, string>;
  sensor_active: boolean;
  zeek_lines: number;
  buffer_5min_lines: number;
  chatter: Record<string, number>;
  detector_running: boolean;
  detector_armed: boolean;
  detector_mode: string;
  warmup_count: number;
  warmup_target: number;
  llm_mode: string;
  llm_provider: string;
}

export interface ReplaySource {
  id: string;
  label: string;
}

export interface LabSnapshot {
  mode: 'live' | 'replay';
  replay_source: string | null;
  replay_sources: ReplaySource[];
  ts: number;
  health: LabHealth;
  active_attack: AttackEpisode | null;
  attacks: AttackEpisode[];
  firewall: {
    drops_total: number;
    recent_drops: FirewallDrop[];
  };
  nodes: Record<string, PlcRuntimeState>;
  rogue_nodes: RogueNode[];
  flows: TrafficFlow[];
  windows: WindowScore[];
  selected_window_idx: number;
  incidents: IncidentRecord[];
  recent_logs: ModbusLogEntry[];
  baseline_stats: Record<string, number>;
}

export interface BundlePayload {
  incident_id: string;
  alert: IncidentRecord;
  total_lines: number;
  sample_records: Record<string, unknown>[];
}

export type InspectorTab = 'incident' | 'detectors' | 'node' | 'logs';
