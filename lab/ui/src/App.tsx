import React, { useEffect, useState, useCallback, useRef } from 'react';
import type {
  BundlePayload,
  InspectorTab,
  LabSnapshot,
  TopologyPayload,
} from './types';
import { TopBar } from './components/TopBar';
import { TopologyCanvas } from './components/TopologyCanvas';
import { InspectorDrawer } from './components/InspectorDrawer';
import { ScrubberBar } from './components/ScrubberBar';
import { BundleModal } from './components/BundleModal';

const SPEEDS = [1, 3, 8];

export function App() {
  const [topology, setTopology] = useState<TopologyPayload | null>(null);
  const [mode, setMode] = useState<'live' | 'replay'>('replay');
  const [snapshot, setSnapshot] = useState<LabSnapshot | null>(null);
  const [selectedWindowIdx, setSelectedWindowIdx] = useState<number | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>('plc-03');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<InspectorTab>('incident');
  const [playing, setPlaying] = useState<boolean>(false);
  const [speedIdx, setSpeedIdx] = useState<number>(0);
  const [actionBusy, setActionBusy] = useState<boolean>(false);
  const [triageBusy, setTriageBusy] = useState<boolean>(false);
  const [toast, setToast] = useState<string | null>(null);
  const [bundleModal, setBundleModal] = useState<BundlePayload | null>(null);
  const [bundleLoading, setBundleLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const toastTimer = useRef<number | null>(null);
  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 4000);
  }, []);

  // Load static topology once + auto-detect whether live lab is running
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [topoRes, liveRes] = await Promise.all([
          fetch('/api/topology'),
          fetch('/api/state?mode=live'),
        ]);
        const topoData: TopologyPayload = await topoRes.json();
        const liveData: LabSnapshot = await liveRes.json();
        if (cancelled) return;
        setTopology(topoData);
        if (liveData.health.containers_running > 0) {
          setMode('live');
          setSnapshot(liveData);
          setSelectedWindowIdx(liveData.selected_window_idx);
        } else {
          setMode('replay');
          const repRes = await fetch('/api/state?mode=replay');
          const repData: LabSnapshot = await repRes.json();
          if (cancelled) return;
          setSnapshot(repData);
          setSelectedWindowIdx(repData.selected_window_idx);
        }
      } catch (e) {
        if (!cancelled) setError(String(e));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const fetchSnapshot = useCallback(
    async (targetMode: 'live' | 'replay', wIdx: number | null) => {
      const q = new URLSearchParams({ mode: targetMode });
      if (wIdx !== null) q.set('window_idx', String(wIdx));
      const res = await fetch(`/api/state?${q.toString()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: LabSnapshot = await res.json();
      setSnapshot(data);
      setSelectedWindowIdx(data.selected_window_idx);
      return data;
    },
    [],
  );

  // Live polling / SSE refresh when in Live mode at live edge
  useEffect(() => {
    if (mode !== 'live') return;
    const isPinnedToHistory =
      snapshot !== null &&
      selectedWindowIdx !== null &&
      snapshot.windows.length > 0 &&
      selectedWindowIdx < snapshot.windows.length - 1;
    if (isPinnedToHistory) return;

    const es = new EventSource('/api/stream?mode=live');
    es.onmessage = (ev) => {
      try {
        const data: LabSnapshot = JSON.parse(ev.data);
        setSnapshot(data);
        setSelectedWindowIdx(data.selected_window_idx);
      } catch {
        // ignore transient parse errors
      }
    };
    return () => es.close();
  }, [mode, selectedWindowIdx, snapshot?.windows.length]);

  // Replay playback timer
  useEffect(() => {
    if (!playing || mode !== 'replay' || !snapshot || snapshot.windows.length === 0) return;
    const intervalMs = Math.max(250, Math.round(1400 / SPEEDS[speedIdx]));
    const id = window.setInterval(() => {
      setSelectedWindowIdx((prev) => {
        const cur = prev ?? snapshot.selected_window_idx;
        const next = cur + 1 >= snapshot.windows.length ? 0 : cur + 1;
        void fetchSnapshot('replay', next);
        return next;
      });
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [playing, mode, speedIdx, snapshot?.windows.length, fetchSnapshot]);

  const handleModeChange = async (newMode: 'live' | 'replay') => {
    setPlaying(false);
    setMode(newMode);
    setSelectedIncidentId(null);
    try {
      await fetchSnapshot(newMode, null);
    } catch (e) {
      showToast(`Failed to switch mode: ${String(e)}`);
    }
  };

  const handleReplaySourceChange = async (sourceId: string) => {
    setPlaying(false);
    showToast('Loading replay timeline...');
    try {
      const res = await fetch('/api/replay/load', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source_id: sourceId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Replay load failed');
      setSnapshot(data);
      setSelectedWindowIdx(data.selected_window_idx);
      setSelectedIncidentId(null);
      showToast('Replay loaded.');
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleSelectWindow = async (idx: number) => {
    setPlaying(false);
    setSelectedWindowIdx(idx);
    try {
      await fetchSnapshot(mode, idx);
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleSelectNode = (name: string) => {
    setSelectedNode(name);
    setActiveTab('node');
  };

  const handleAction = async (action: string, params: Record<string, unknown> = {}) => {
    setActionBusy(true);
    try {
      const res = await fetch(`/api/actions/${action}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(params),
      });
      const data = await res.json();
      showToast(data.message || data.error || (res.ok ? 'Action started' : 'Action failed'));
      await fetchSnapshot(mode, null);
    } catch (e) {
      showToast(`Action error: ${String(e)}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleOpenBundle = async (incidentId: string) => {
    setBundleLoading(true);
    setBundleModal(null);
    try {
      const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/bundle?mode=${mode}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: BundlePayload = await res.json();
      setBundleModal(data);
    } catch (e) {
      showToast(`Failed to load bundle: ${String(e)}`);
    } finally {
      setBundleLoading(false);
    }
  };

  const handleFeedback = async (incidentId: string, feedback: 'confirmed_tp' | 'marked_fp') => {
    try {
      const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, feedback }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await fetchSnapshot(mode, selectedWindowIdx);
      showToast(feedback === 'confirmed_tp' ? 'Marked as Confirmed True Positive.' : 'Marked as False Positive.');
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleRerunTriage = async (incidentId: string) => {
    setTriageBusy(true);
    try {
      const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/triage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await fetchSnapshot(mode, selectedWindowIdx);
      showToast('Tier-2 triage refreshed.');
    } catch (e) {
      showToast(String(e));
    } finally {
      setTriageBusy(false);
    }
  };

  if (error) {
    return (
      <div className="flex h-screen items-center justify-center bg-[#0B1117] p-6 text-center">
        <div className="max-w-md rounded-2xl border border-red-500/40 bg-[#131C27] p-6">
          <div className="text-sm font-semibold text-red-300">Unable to connect to OT-Anom backend</div>
          <p className="mt-2 font-mono text-xs text-slate-400">{error}</p>
          <p className="mt-3 text-xs text-slate-400">
            Start the backend via <code className="text-cyan-300">cd lab && just ui</code>.
          </p>
        </div>
      </div>
    );
  }

  if (!topology || !snapshot) {
    return (
      <div className="flex h-screen flex-col items-center justify-center gap-3 bg-[#0B1117] text-slate-300">
        <div className="h-7 w-7 animate-spin rounded-full border-2 border-cyan-500 border-t-transparent" />
        <div className="text-xs font-medium tracking-wide text-slate-400">
          Loading OT-Anom Lab topology & detector timeline...
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#0B1117] text-slate-100">
      <TopBar
        snapshot={snapshot}
        mode={mode}
        onModeChange={handleModeChange}
        onReplaySourceChange={handleReplaySourceChange}
        onAction={handleAction}
        actionBusy={actionBusy}
        toast={toast}
      />

      <main className="flex min-h-0 flex-1 flex-col lg:flex-row overflow-hidden">
        <TopologyCanvas
          topology={topology}
          snapshot={snapshot}
          selectedNode={selectedNode}
          onSelectNode={handleSelectNode}
        />

        <InspectorDrawer
          topology={topology}
          snapshot={snapshot}
          activeTab={activeTab}
          onTabChange={setActiveTab}
          selectedNode={selectedNode}
          onSelectNode={handleSelectNode}
          selectedIncidentId={selectedIncidentId}
          onSelectIncident={setSelectedIncidentId}
          onSelectWindow={handleSelectWindow}
          onOpenBundle={handleOpenBundle}
          onFeedback={handleFeedback}
          onRerunTriage={handleRerunTriage}
          onAction={handleAction}
          triageBusy={triageBusy}
        />
      </main>

      <ScrubberBar
        windows={snapshot.windows}
        selectedIdx={snapshot.selected_window_idx}
        playing={playing}
        speed={SPEEDS[speedIdx]}
        mode={mode}
        onSelectWindow={handleSelectWindow}
        onTogglePlay={() => setPlaying((p) => !p)}
        onCycleSpeed={() => setSpeedIdx((s) => (s + 1) % SPEEDS.length)}
        onJumpLive={() => {
          setSelectedWindowIdx(null);
          void fetchSnapshot('live', null);
        }}
      />

      <BundleModal
        bundle={bundleModal}
        loading={bundleLoading}
        onClose={() => {
          setBundleModal(null);
          setBundleLoading(false);
        }}
      />
    </div>
  );
}

export default App;
