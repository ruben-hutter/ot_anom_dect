import React, { useState, useMemo } from 'react';
import { X, FileJson, Sparkles, Terminal, Search } from 'lucide-react';
import type { BundlePayload } from '../types';

interface BundleModalProps {
  bundle: BundlePayload | null;
  loading: boolean;
  onClose: () => void;
}

export const BundleModal: React.FC<BundleModalProps> = ({ bundle, loading, onClose }) => {
  const [tab, setTab] = useState<'frames' | 'prompt' | 'alert'>('frames');
  const [filter, setFilter] = useState<'all' | 'writes' | 'exceptions'>('all');
  const [query, setQuery] = useState('');

  const filteredRecords = useMemo(() => {
    if (!bundle) return [];
    return bundle.sample_records.filter((r) => {
      const func = String(r.func ?? '');
      const hasExc = Boolean(r.exception_code);
      if (filter === 'writes' && !func.includes('WRITE')) return false;
      if (filter === 'exceptions' && !hasExc) return false;
      if (query.trim()) {
        const hay = JSON.stringify(r).toLowerCase();
        if (!hay.includes(query.trim().toLowerCase())) return false;
      }
      return true;
    });
  }, [bundle, filter, query]);

  if (!bundle && !loading) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="flex h-[82vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-700/90 bg-[#101822] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Sparkles className="h-4 w-4 text-purple-400" />
              <span>Tier-2 Evidence Bundle · {bundle?.incident_id ?? 'Loading...'}</span>
            </div>
            {bundle && (
              <div className="mt-0.5 text-xs text-slate-400">
                {bundle.total_lines.toLocaleString()} raw Zeek frames in{' '}
                <code className="text-purple-300">modbus_detailed_5min.jsonl.gz</code> (showing last{' '}
                {bundle.sample_records.length})
              </div>
            )}
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Sub-tabs */}
        <div className="flex items-center justify-between border-b border-slate-800/80 bg-[#0C131B] px-5 py-2">
          <div className="flex items-center gap-1.5 text-xs">
            <button
              onClick={() => setTab('frames')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium ${
                tab === 'frames'
                  ? 'bg-purple-500/20 text-purple-200 border border-purple-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Terminal className="h-3.5 w-3.5" />
              5-min Zeek Frames
            </button>
            <button
              onClick={() => setTab('prompt')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium ${
                tab === 'prompt'
                  ? 'bg-purple-500/20 text-purple-200 border border-purple-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sparkles className="h-3.5 w-3.5" />
              LLM Prompt Payload
            </button>
            <button
              onClick={() => setTab('alert')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium ${
                tab === 'alert'
                  ? 'bg-purple-500/20 text-purple-200 border border-purple-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileJson className="h-3.5 w-3.5" />
              alert.json
            </button>
          </div>

          {tab === 'frames' && (
            <div className="flex items-center gap-2">
              <div className="flex rounded-md border border-slate-700/80 bg-[#121B26] p-0.5 text-[11px]">
                {(['all', 'writes', 'exceptions'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setFilter(f)}
                    className={`rounded px-2 py-0.5 capitalize ${
                      filter === f ? 'bg-slate-700 text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter IP / FC..."
                  className="w-40 rounded-md border border-slate-700/80 bg-[#121B26] py-1 pl-7 pr-2 text-xs text-slate-200 placeholder:text-slate-500 outline-none focus:border-purple-500/50"
                />
              </div>
            </div>
          )}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-auto p-4">
          {loading ? (
            <div className="flex h-full items-center justify-center text-sm text-slate-400">
              Loading evidence bundle...
            </div>
          ) : !bundle ? null : tab === 'frames' ? (
            <div className="space-y-1 font-mono text-[11px]">
              {filteredRecords.length === 0 ? (
                <div className="py-12 text-center text-slate-500">No frames match this filter.</div>
              ) : (
                filteredRecords.map((r, i) => {
                  const func = String(r.func ?? '');
                  const isWrite = func.includes('WRITE');
                  const isExc = Boolean(r.exception_code);
                  const ts = typeof r.ts === 'number' ? new Date(r.ts * 1000).toISOString().slice(11, 23) : '';
                  return (
                    <div
                      key={i}
                      className={`flex items-center gap-3 rounded border px-2.5 py-1.5 ${
                        isWrite
                          ? 'border-red-500/35 bg-red-500/10 text-red-200'
                          : isExc
                            ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                            : 'border-slate-800/80 bg-[#0D141D] text-slate-300'
                      }`}
                    >
                      <span className="shrink-0 text-slate-500">{ts}</span>
                      <span className="shrink-0 text-cyan-300">
                        {String(r['id.orig_h'] ?? '')} → {String(r['id.resp_h'] ?? '')}
                      </span>
                      <span className="shrink-0 font-semibold">{func}</span>
                      {r.address !== undefined && (
                        <span className="text-slate-400">addr={String(r.address)}</span>
                      )}
                      {r.request_values !== undefined && (
                        <span className="text-red-300">req={JSON.stringify(r.request_values)}</span>
                      )}
                      {r.response_values !== undefined && (
                        <span className="text-emerald-300">resp={JSON.stringify(r.response_values)}</span>
                      )}
                      {isExc && (
                        <span className="ml-auto rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                          {String(r.exception_code)}
                        </span>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          ) : tab === 'prompt' ? (
            <pre className="whitespace-pre-wrap rounded-xl border border-slate-800 bg-[#0A1016] p-4 font-mono text-xs leading-relaxed text-indigo-100/90">
              {bundle.alert.triage.prompt_preview}
            </pre>
          ) : (
            <pre className="whitespace-pre-wrap rounded-xl border border-slate-800 bg-[#0A1016] p-4 font-mono text-xs leading-relaxed text-slate-200">
              {JSON.stringify(bundle.alert, null, 2)}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
};
