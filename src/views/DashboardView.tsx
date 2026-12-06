import { useEffect, useMemo, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { generateEvents } from '@/lib/logGenerator';
import { runDetections, buildAlertFromDetection, describeAnomalyScore } from '@/lib/detection';
import { enrichEvents } from '@/lib/enrichment';
import { extractFeatures, initStats, updateStats, scoreAnomaly, type ModelStats } from '@/lib/anomaly';
import type { Alert, SecurityEvent, ThreatIntelRecord } from '@/lib/types';
import { SEVERITY_ORDER } from '@/lib/types';
import { AppShell, StatCard, SeverityBadge, EmptyState } from '@/components/ui';
import { ShieldAlert, Radio, Database, Activity, RefreshCw, ShieldCheck } from 'lucide-react';

interface DashboardData {
  events: SecurityEvent[];
  alerts: Alert[];
  intel: ThreatIntelRecord[];
}

export default function DashboardView({ onNavigate }: { onNavigate: (v: string) => void }) {
  const [data, setData] = useState<DashboardData>({ events: [], alerts: [], intel: [] });
  const [loading, setLoading] = useState(true);
  const [action, setAction] = useState<string | null>(null);

  const runPipeline = async (existingEvents: SecurityEvent[], intelData: ThreatIntelRecord[], injectNew: number) => {
    const batch = injectNew > 0 ? [...generateEvents(injectNew), ...existingEvents] : existingEvents;
    if (injectNew > 0) await supabase.from('security_events').insert(generateEvents(injectNew));

    const stats: ModelStats = initStats();
    let prev: SecurityEvent | undefined;
    const ordered = [...batch].sort((a, b) => a.event_time.localeCompare(b.event_time));
    const scored = ordered.map((e) => {
      const f = extractFeatures([e], prev);
      const score = scoreAnomaly(stats, f);
      updateStats(stats, f);
      prev = e;
      return { event: e, score };
    });

    const created: Alert[] = [];
    for (const det of runDetections(ordered, intelData)) {
      const avg = Math.round(det.matched.reduce((s, m) => s + (scored.find((x) => x.event.id === m.id)?.score ?? 20), 0) / det.matched.length);
      created.push(buildAlertFromDetection(det, intelData, describeAnomalyScore(det.matched, avg / 100)));
    }
    const byRule = new Map<string, Alert>();
    for (const a of created) {
      const existing = byRule.get(a.detection_rule);
      if (!existing || SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[existing.severity]) byRule.set(a.detection_rule, a);
    }
    const finalAlerts = [...byRule.values()];
    if (finalAlerts.length) await supabase.from('alerts').insert(finalAlerts);
    return { batch, finalAlerts };
  };

  const load = async () => {
    setLoading(true);
    const [eventsRes, intelRes, alertsRes] = await Promise.all([
      supabase.from('security_events').select('*').order('event_time', { ascending: false }).limit(400),
      supabase.from('threat_intel').select('*'),
      supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100),
    ]);
    let events = (eventsRes.data as SecurityEvent[]) ?? [];
    const intel = (intelRes.data as ThreatIntelRecord[]) ?? [];
    let alerts = (alertsRes.data as Alert[]) ?? [];

    if (events.length < 40) {
      const { finalAlerts, batch } = await runPipeline(events, intel, 120);
      events = batch;
      const { data: refreshed } = await supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100);
      alerts = (refreshed as Alert[]) ?? finalAlerts;
    }
    setData({ events, alerts, intel });
    setLoading(false);
  };

  useEffect(() => {
    load();
  }, []);

  const stats = useMemo(() => {
    const open = data.alerts.filter((a) => a.status !== 'closed');
    const critical = open.filter((a) => a.severity === 'critical').length;
    const high = open.filter((a) => a.severity === 'high').length;
    const last24h = data.events.filter((e) => new Date(e.event_time).getTime() > Date.now() - 24 * 3600 * 1000).length;
    return { open: open.length, critical, high, events24h: last24h, intelCount: data.intel.length };
  }, [data]);

  const severityTrend = useMemo(() => {
    const buckets = new Map<string, { count: number; maxSeverity: number }>();
    for (const a of data.alerts) {
      const day = a.created_at.slice(0, 10);
      const b = buckets.get(day) ?? { count: 0, maxSeverity: 0 };
      b.count += 1;
      b.maxSeverity = Math.max(b.maxSeverity, SEVERITY_ORDER[a.severity]);
      buckets.set(day, b);
    }
    return [...buckets.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(-7);
  }, [data.alerts]);

  const topTechniques = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of data.alerts) {
      if (a.technique_id) m.set(`${a.technique_id} ${a.technique_name}`, (m.get(`${a.technique_id} ${a.technique_name}`) ?? 0) + 1);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [data.alerts]);

  const runScan = async () => {
    setAction('Ingesting new simulated logs and re-running detection pipeline...');
    setLoading(true);
    await runPipeline(data.events, data.intel, 60);
    await load();
    setAction(null);
  };

  return (
    <AppShell active="dashboard" onNavigate={onNavigate}>
      {action && (
        <div className="mb-4 flex items-center gap-2 rounded-lg border border-cyan-800/50 bg-cyan-950/40 px-4 py-2 text-xs text-cyan-200">
          <RefreshCw className="h-3.5 w-3.5 animate-spin" /> {action}
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <StatCard label="Open Alerts" value={stats.open} icon={<ShieldAlert className="h-4 w-4" />} tone="red" sub="requiring triage" />
        <StatCard label="Critical" value={stats.critical} icon={<Activity className="h-4 w-4" />} tone="red" sub="highest priority" />
        <StatCard label="High Severity" value={stats.high} icon={<Activity className="h-4 w-4" />} tone="amber" sub="elevated risk" />
        <StatCard label="Events (24h)" value={stats.events24h} icon={<Radio className="h-4 w-4" />} sub="Linux + Windows" />
        <StatCard label="IOC Watchlist" value={stats.intelCount} icon={<Database className="h-4 w-4" />} tone="emerald" sub="active indicators" />
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        <button onClick={runScan} disabled={loading} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Ingest & Detect
        </button>
        <button onClick={() => onNavigate('alerts')} className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800">View Alerts</button>
        <button onClick={() => onNavigate('events')} className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800">Event Stream</button>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-medium text-slate-300">Alerts by Day</h3>
          {severityTrend.length === 0 ? (
            <p className="mt-4 text-xs text-slate-500">No alert history yet. Run a detection scan.</p>
          ) : (
            <div className="mt-4 flex h-32 items-end gap-3">
              {severityTrend.map(([day, b]) => (
                <div key={day} className="flex flex-1 flex-col items-center gap-1">
                  <div
                    className={`w-full rounded-t transition-all ${b.maxSeverity === 3 ? 'bg-red-500/70' : b.maxSeverity === 2 ? 'bg-orange-500/70' : 'bg-amber-500/70'}`}
                    style={{ height: `${Math.max(b.count * 18, 8)}%` }}
                  />
                  <span className="text-[10px] text-slate-500">{day.slice(5)}</span>
                  <span className="text-[10px] font-medium text-slate-400">{b.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="text-sm font-medium text-slate-300">Top MITRE ATT&CK Techniques</h3>
          {topTechniques.length === 0 ? (
            <p className="mt-4 text-xs text-slate-500">No technique mappings yet.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {topTechniques.map(([tech, count]) => (
                <li key={tech} className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2">
                  <span className="text-xs text-slate-300">{tech}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-400">{count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <div className="mt-6">
        <h3 className="text-sm font-medium text-slate-300">Latest Alerts</h3>
        {data.alerts.length === 0 ? (
          <div className="mt-2"><EmptyState icon={<ShieldCheck className="h-10 w-10" />} title="No alerts yet" hint="Run 'Ingest & Detect' to analyze simulated logs for threats." /></div>
        ) : (
          <div className="mt-2 space-y-2">
            {data.alerts.slice(0, 5).map((a) => (
              <div key={a.id} className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <SeverityBadge severity={a.severity} />
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-slate-200">{a.title}</p>
                  <p className="text-[10px] text-slate-500">{a.technique_id ? `${a.technique_id} · ` : ''}{a.entities.hosts.join(', ') || 'n/a'}</p>
                </div>
                <span className="text-[10px] text-slate-600">{new Date(a.created_at).toLocaleTimeString()}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
}
