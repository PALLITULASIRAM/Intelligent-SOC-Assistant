import { useEffect, useMemo, useState } from 'react';
import { Badge, EmptyState } from '@/components/ui';
import { SEVERITY_ORDER, SEVERITY_STYLE } from '@/lib/types';
import { syncRuleCatalog, setRuleEnabled, type DetectionRuleRecord } from '@/lib/workflow';
import { RULE_CATALOG } from '@/lib/detection';
import { Layers, Power, PowerOff, RefreshCw, Search } from 'lucide-react';

export default function DetectionIndexView() {
  const [rules, setRules] = useState<DetectionRuleRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [query, setQuery] = useState('');

  const load = async () => {
    setLoading(true);
    const synced = await syncRuleCatalog(RULE_CATALOG);
    setRules(synced);
    setLoading(false);
  };

  useEffect(() => {
    load();
  }, []);

  const toggle = async (rule: DetectionRuleRecord) => {
    setBusyId(rule.id);
    try {
      await setRuleEnabled(rule.id, !rule.enabled);
      setRules((rs) => rs.map((r) => (r.id === rule.id ? { ...r, enabled: !r.enabled } : r)));
    } finally {
      setBusyId(null);
    }
  };

  const filtered = useMemo(() => {
    if (!query) return rules;
    const q = query.toLowerCase();
    return rules.filter(
      (r) =>
        r.name.toLowerCase().includes(q) ||
        r.rule_id.includes(q) ||
        (r.technique_id ?? '').toLowerCase().includes(q) ||
        (r.tactic ?? '').toLowerCase().includes(q),
    );
  }, [rules, query]);

  const enabledCount = rules.filter((r) => r.enabled).length;
  const totalFires = rules.reduce((s, r) => s + r.times_fired, 0);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Detection Index</h1>
          <p className="text-xs text-slate-500">
            Rule catalog backing the detection engine — {enabledCount}/{rules.length} enabled · {totalFires} lifetime fires
          </p>
        </div>
        <button onClick={load} disabled={loading} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      <div className="relative">
        <Search className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-600" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search rules by name, id, technique, or tactic..."
          className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none"
        />
      </div>

      {loading && rules.length === 0 ? (
        <div className="flex h-48 items-center justify-center text-sm text-slate-500">
          <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Syncing rule catalog...
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState icon={<Layers className="h-10 w-10" />} title="No rules match" hint="Try a different search term." />
      ) : (
        <div className="space-y-2">
          {filtered.map((r) => {
            const s = SEVERITY_STYLE[r.default_severity];
            return (
              <div
                key={r.id}
                className={`animate-fade-in rounded-xl border p-4 transition-colors ${
                  r.enabled ? 'border-slate-800 bg-slate-900/60 hover:border-slate-700' : 'border-slate-800/50 bg-slate-900/30 opacity-70'
                }`}
              >
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${r.enabled ? s.dot : 'bg-slate-700'}`}
                    title={r.enabled ? 'Rule enabled' : 'Rule disabled'}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-medium text-slate-200">{r.name}</p>
                      <Badge className="bg-slate-800 font-mono text-slate-400">{r.rule_id}</Badge>
                      <Badge className={`${s.bg} ${s.text} ring-1 ${s.ring}`}>{r.default_severity}</Badge>
                      {r.technique_id && (
                        <Badge className="bg-cyan-950/50 text-cyan-300 ring-1 ring-cyan-500/30">
                          {r.technique_id} {r.technique_name}
                        </Badge>
                      )}
                      {r.tactic && <span className="text-[10px] uppercase tracking-wide text-slate-600">{r.tactic}</span>}
                    </div>
                    <p className="mt-1 text-xs text-slate-500">{r.description}</p>
                    {r.logic && <p className="mt-0.5 font-mono text-[10px] text-slate-600">Logic: {r.logic}</p>}
                    <p className="mt-1 text-[10px] text-slate-600">
                      Fired {r.times_fired} time{r.times_fired === 1 ? '' : 's'}
                      {r.last_fired_at ? ` · last ${new Date(r.last_fired_at).toLocaleString()}` : ' · never fired'}
                    </p>
                  </div>
                  <button
                    onClick={() => toggle(r)}
                    disabled={busyId === r.id}
                    className={`flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50 ${
                      r.enabled
                        ? 'border border-slate-700 text-slate-300 hover:bg-slate-800'
                        : 'bg-cyan-600 text-white hover:bg-cyan-500'
                    }`}
                  >
                    {r.enabled ? <PowerOff className="h-3.5 w-3.5" /> : <Power className="h-3.5 w-3.5" />}
                    {r.enabled ? 'Disable' : 'Enable'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
      <p className="text-center text-[11px] text-slate-600">
        Disabled rules are skipped on the next ingestion scan. The engine never takes response actions — it only raises alerts for analyst review.
      </p>
    </div>
  );
}
