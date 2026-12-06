import { useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase';
import type { ThreatIntelRecord } from '@/lib/types';
import { SEVERITY_STYLE } from '@/lib/types';
import { AppShell, Badge, EmptyState } from '@/components/ui';
import { Database, Plus } from 'lucide-react';

export default function IntelView() {
  const [intel, setIntel] = useState<ThreatIntelRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({ ioc_value: '', ioc_type: 'ip', severity: 'medium', source: 'Analyst', description: '' });

  const load = async () => {
    setLoading(true);
    const { data } = await supabase.from('threat_intel').select('*').order('severity', { ascending: false });
    setIntel((data as ThreatIntelRecord[]) ?? []);
    setLoading(false);
  };

  const addIoc = async () => {
    if (!form.ioc_value.trim() || !form.description.trim()) return;
    await supabase.from('threat_intel').insert({ ...form, ioc_value: form.ioc_value.trim().toLowerCase(), first_seen: new Date().toISOString().slice(0, 10) });
    setForm({ ioc_value: '', ioc_type: 'ip', severity: 'medium', source: 'Analyst', description: '' });
    setShowForm(false);
    load();
  };

  const deleteIoc = async (id: string) => {
    await supabase.from('threat_intel').delete().eq('id', id);
    load();
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <AppShell active="intel" onNavigate={() => {}}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Threat Intelligence</h1>
          <p className="text-xs text-slate-500">IOC watchlist used to enrich alerts and events</p>
        </div>
        <button onClick={() => setShowForm(!showForm)} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500">
          <Plus className="h-3.5 w-3.5" /> Add IOC
        </button>
      </div>

      {showForm && (
        <div className="animate-fade-in mt-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <input value={form.ioc_value} onChange={(e) => setForm({ ...form, ioc_value: e.target.value })} placeholder="Indicator (IP, domain, hash, user-agent)" className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
            <select value={form.ioc_type} onChange={(e) => setForm({ ...form, ioc_type: e.target.value })} className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 focus:border-cyan-600 focus:outline-none">
              {['ip', 'domain', 'hash', 'user_agent'].map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 focus:border-cyan-600 focus:outline-none">
              {['low', 'medium', 'high', 'critical'].map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <input value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} placeholder="Source" className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Description / context" className="sm:col-span-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
          </div>
          <button onClick={addIoc} className="mt-3 rounded-lg bg-cyan-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-cyan-500">Save Indicator</button>
        </div>
      )}

      {loading ? (
        <div className="flex h-48 items-center justify-center text-sm text-slate-500">Loading watchlist...</div>
      ) : intel.length === 0 ? (
        <div className="mt-4"><EmptyState icon={<Database className="h-10 w-10" />} title="Watchlist empty" hint="Add IP addresses, domains, file hashes, or user agents to enrich incoming alerts." /></div>
      ) : (
        <div className="mt-4 overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/80 text-slate-400">
              <tr>
                <th className="px-4 py-2 font-medium">Indicator</th>
                <th className="px-4 py-2 font-medium">Type</th>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">Source</th>
                <th className="px-4 py-2 font-medium">Description</th>
                <th className="px-4 py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-slate-900/40">
              {intel.map((i) => (
                <tr key={i.id} className="transition-colors hover:bg-slate-900/70">
                  <td className="px-4 py-2 font-mono text-slate-300">{i.ioc_value}</td>
                  <td className="px-4 py-2 text-slate-400">{i.ioc_type}</td>
                  <td className="px-4 py-2">
                    <Badge className={`${SEVERITY_STYLE[i.severity].bg} ${SEVERITY_STYLE[i.severity].text} ring-1 ${SEVERITY_STYLE[i.severity].ring}`}>{i.severity}</Badge>
                  </td>
                  <td className="px-4 py-2 text-slate-400">{i.source}</td>
                  <td className="max-w-xs truncate px-4 py-2 text-slate-500">{i.description}</td>
                  <td className="px-4 py-2">
                    <button onClick={() => deleteIoc(i.id)} className="text-slate-600 hover:text-red-400">Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AppShell>
  );
}
