import { useEffect, useMemo, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { generateEvents } from '@/lib/logGenerator';
import { enrichEvents, isInternalIp } from '@/lib/enrichment';
import type { SecurityEvent, ThreatIntelRecord } from '@/lib/types';
import { AppShell, Badge, EmptyState } from '@/components/ui';
import { Radio, RefreshCw, Search, Database } from 'lucide-react';

export default function EventStreamView() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [intel, setIntel] = useState<ThreatIntelRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'all' | 'linux' | 'windows'>('all');

  const load = async () => {
    setLoading(true);
    const [eventsRes, intelRes] = await Promise.all([
      supabase.from('security_events').select('*').order('event_time', { ascending: false }).limit(300),
      supabase.from('threat_intel').select('*'),
    ]);
    setEvents((eventsRes.data as SecurityEvent[]) ?? []);
    setIntel((intelRes.data as ThreatIntelRecord[]) ?? []);
    setLoading(false);
  };

  const ingest = async () => {
    setLoading(true);
    const fresh = generateEvents(40);
    await supabase.from('security_events').insert(fresh);
    await load();
  };

  useEffect(() => {
    load();
  }, []);

  const intelValues = useMemo(() => new Set(intel.map((i) => i.ioc_value.toLowerCase())), [intel]);

  const filtered = useMemo(() => {
    return events.filter((e) => {
      if (sourceFilter !== 'all' && e.source_type !== sourceFilter) return false;
      if (!query) return true;
      const q = query.toLowerCase();
      return (
        e.hostname.toLowerCase().includes(q) ||
        e.event_type.toLowerCase().includes(q) ||
        (e.actor_user ?? '').toLowerCase().includes(q) ||
        (e.raw_message ?? '').toLowerCase().includes(q) ||
        (e.src_ip ?? '').includes(q) ||
        (e.dest_ip ?? '').includes(q)
      );
    });
  }, [events, query, sourceFilter]);

  const isFlagged = (e: SecurityEvent): boolean => {
    const candidates = [e.src_ip, e.dest_ip].filter(Boolean) as string[];
    if (candidates.some((ip) => intelValues.has(ip.toLowerCase()))) return true;
    const cl = (e.command_line ?? '').toLowerCase();
    for (const v of intelValues) {
      if (v.includes('.') && !/^\d/.test(v) && cl.includes(v)) return true;
    }
    return false;
  };

  return (
    <AppShell active="events" onNavigate={() => {}}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Event Stream</h1>
          <p className="text-xs text-slate-500">Raw ingested Linux and Windows security logs</p>
        </div>
        <button onClick={ingest} disabled={loading} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Ingest Batch
        </button>
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-600" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search host, user, event, IP, message..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none"
          />
        </div>
        {(['all', 'linux', 'windows'] as const).map((s) => (
          <button
            key={s}
            onClick={() => setSourceFilter(s)}
            className={`rounded-lg px-3 py-1 text-xs font-medium capitalize ${sourceFilter === s ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-300'}`}
          >
            {s}
          </button>
        ))}
      </div>

      {loading && events.length === 0 ? (
        <div className="flex h-48 items-center justify-center text-sm text-slate-500">
          <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Loading event stream...
        </div>
      ) : filtered.length === 0 ? (
        <div className="mt-4"><EmptyState icon={<Radio className="h-10 w-10" />} title="No events match" hint="Adjust your search or ingest a new batch of simulated logs." /></div>
      ) : (
        <div className="mt-4 space-y-1.5">
          {filtered.slice(0, 100).map((e) => {
            const flagged = isFlagged(e);
            return (
              <div
                key={e.id}
                className={`animate-fade-in rounded-lg border p-3 font-mono text-[11px] leading-relaxed transition-colors ${
                  flagged ? 'border-red-900/60 bg-red-950/20 hover:border-red-800' : 'border-slate-800 bg-slate-900/40 hover:border-slate-700'
                }`}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-slate-500">{e.event_time.slice(11, 19)}</span>
                  <Badge className={`${e.source_type === 'linux' ? 'bg-slate-800 text-slate-300' : 'bg-cyan-950/50 text-cyan-300'} capitalize`}>{e.source_type}</Badge>
                  <span className="text-slate-300">{e.hostname}</span>
                  <span className="text-amber-200/70">{e.event_type}</span>
                  {e.event_code && <span className="text-slate-600">[{e.event_code}]</span>}
                  {flagged && <Badge className="bg-red-500/15 text-red-300 ring-1 ring-red-500/30">IOC match</Badge>}
                  {e.dest_ip && !isInternalIp(e.dest_ip) && <Badge className="bg-slate-800 text-slate-400">external egress</Badge>}
                </div>
                {e.actor_user && <div className="mt-1 text-slate-500">user: <span className="text-cyan-300">{e.actor_user}</span></div>}
                {e.command_line && <div className="mt-0.5 break-all text-amber-200/70">&gt; {e.command_line}</div>}
                <div className="mt-0.5 break-all text-slate-500">{e.raw_message}</div>
              </div>
            );
          })}
        </div>
      )}
      <p className="mt-3 text-center text-[11px] text-slate-600">
        Showing {Math.min(filtered.length, 100)} of {filtered.length} events · {intel.length} IOC watchlist entries active
      </p>
    </AppShell>
  );
}
