import { useEffect, useMemo, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { generateEvents } from '@/lib/logGenerator';
import { runDetections, buildAlertFromDetection, describeAnomalyScore, RULE_CATALOG } from '@/lib/detection';
import { extractFeatures, initStats, updateStats, scoreAnomaly, type ModelStats } from '@/lib/anomaly';
import { enrichEvents } from '@/lib/enrichment';
import { syncRuleCatalog, recordRuleFires } from '@/lib/workflow';
import type { Alert, SecurityEvent, ThreatIntelRecord } from '@/lib/types';
import { SEVERITY_ORDER, SEVERITY_STYLE } from '@/lib/types';
import { Badge, SeverityBadge, StatusBadge, ScoreBar, EmptyState } from '@/components/ui';
import { ShieldAlert, RefreshCw, FileSearch, Sparkles, ChevronRight } from 'lucide-react';

function AlertDetail({ alert, events, intel, onBack }: { alert: Alert; events: SecurityEvent[]; intel: ThreatIntelRecord[]; onBack: () => void }) {
  const [notes, setNotes] = useState(alert.analyst_notes);
  const [saved, setSaved] = useState(false);
  const [report, setReport] = useState<{ summary: string; recommendations: string[]; generator: string } | null>(null);
  const [loading, setLoading] = useState(false);

  const alertEvents = useMemo(
    () => events.filter((e) => alert.event_ids.includes(e.id)).sort((a, b) => a.event_time.localeCompare(b.event_time)),
    [alert, events],
  );
  const enrichment = useMemo(() => enrichEvents(alertEvents, intel), [alertEvents, intel]);

  const generateReport = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/summarize-incident`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${import.meta.env.VITE_SUPABASE_ANON_KEY}`,
        },
        body: JSON.stringify({
          alert: {
            title: alert.title,
            severity: alert.severity,
            risk_score: alert.risk_score,
            anomaly_score: alert.anomaly_score,
            confidence: alert.confidence,
            technique_id: alert.technique_id,
            technique_name: alert.technique_name,
            tactic: alert.tactic,
            entities: alert.entities,
            detection_rule: alert.detection_rule,
          },
          events: alertEvents.map((e) => ({
            time: e.event_time,
            host: e.hostname,
            type: e.event_type,
            user: e.actor_user,
            command: e.command_line,
            dest: e.dest_ip,
            port: e.dest_port,
            bytes: e.bytes_out,
            success: e.success,
            raw: e.raw_message,
          })),
        }),
      });
      const body = await res.json();
      if (body?.summary) {
        setReport({ summary: body.summary, recommendations: body.recommendations, generator: body.generator });
        await supabase.from('alert_summaries').insert({
          alert_id: alert.id,
          generator: body.generator === 'llm' ? 'llm' : 'rulebased',
          summary: body.summary,
          recommendations: body.recommendations,
        });
      }
    } finally {
      setLoading(false);
    }
  };

  const saveNotes = async () => {
    await supabase.from('alerts').update({ analyst_notes: notes, updated_at: new Date().toISOString() }).eq('id', alert.id);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const setStatus = async (status: string) => {
    await supabase.from('alerts').update({ status, updated_at: new Date().toISOString() }).eq('id', alert.id);
  };

  return (
    <div className="animate-fade-in space-y-4">
      <button onClick={onBack} className="flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200">
        <ChevronRight className="h-3 w-3 rotate-180" /> Back to alerts
      </button>
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold text-slate-100">{alert.title}</h2>
        <SeverityBadge severity={alert.severity} />
        <StatusBadge status={alert.status} />
        {alert.technique_id && (
          <Badge className="bg-violet-500/10 text-violet-300 ring-1 ring-violet-500/30">
            {alert.technique_id} · {alert.technique_name}
          </Badge>
        )}
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-medium text-slate-300">Correlated Events ({alertEvents.length})</h3>
            <div className="mt-3 space-y-2">
              {alertEvents.map((e) => (
                <div key={e.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 font-mono text-[11px] leading-relaxed text-slate-400">
                  <div className="text-slate-500">{e.event_time.slice(11, 19)} · {e.hostname} · {e.event_type}{e.event_code ? ` (${e.event_code})` : ''}</div>
                  {e.actor_user && <div>user: <span className="text-cyan-300">{e.actor_user}</span></div>}
                  {e.command_line && <div className="text-amber-200/80 break-all">&gt; {e.command_line}</div>}
                  <div className="text-slate-500 break-all">{e.raw_message}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-medium text-slate-300">Analyst Notes</h3>
              {saved && <span className="text-xs text-emerald-400">Saved</span>}
            </div>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Document your investigation findings, hypotheses, and next steps..."
              className="mt-2 h-28 w-full resize-none rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none"
            />
            <div className="mt-2 flex gap-2">
              <button onClick={saveNotes} className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500">Save Notes</button>
              {['open', 'in_progress', 'closed'].map((s) => (
                <button
                  key={s}
                  onClick={() => setStatus(s)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  {s.replace('_', ' ')}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
            <h3 className="text-sm font-medium text-slate-300">Risk Assessment</h3>
            <ScoreBar label="Risk Score" value={alert.risk_score} />
            <ScoreBar label="Anomaly Score" value={alert.anomaly_score} />
            <ScoreBar label="Confidence" value={alert.confidence} />
            <div className="text-xs text-slate-500">Detection rule: <span className="font-mono text-slate-400">{alert.detection_rule}</span></div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-medium text-slate-300">Threat Intel Matches</h3>
            {enrichment.iocHits.length === 0 ? (
              <p className="mt-2 text-xs text-slate-500">No known IOCs matched the entities in this alert.</p>
            ) : (
              <ul className="mt-2 space-y-2">
                {enrichment.iocHits.map((h) => (
                  <li key={h.ioc.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <div className="flex items-center gap-2">
                      <Badge className={`ring-1 ${SEVERITY_STYLE[h.ioc.severity].bg} ${SEVERITY_STYLE[h.ioc.severity].text} ${SEVERITY_STYLE[h.ioc.severity].ring}`}>
                        {h.ioc.severity}
                      </Badge>
                      <span className="font-mono text-xs text-slate-300">{h.ioc.ioc_value}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-500">{h.ioc.source}: {h.ioc.description}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-sm font-medium text-slate-300">
                <Sparkles className="h-4 w-4 text-cyan-400" /> AI Incident Report
              </h3>
              <button onClick={generateReport} disabled={loading} className="flex items-center gap-1 rounded-lg bg-cyan-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
                <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} /> {loading ? 'Analyzing...' : 'Generate'}
              </button>
            </div>
            {report ? (
              <div className="mt-3 space-y-3">
                <div className="whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs leading-relaxed text-slate-300">
                  {report.summary}
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-400">Recommended analyst actions:</p>
                  <ul className="mt-1 space-y-1">
                    {report.recommendations.map((r, i) => (
                      <li key={i} className="flex gap-2 text-xs text-slate-400">
                        <span className="text-cyan-500">{i + 1}.</span> {r}
                      </li>
                    ))}
                  </ul>
                </div>
                <p className="text-[10px] text-slate-600">Generated via {report.generator === 'llm' ? 'LLM' : 'rule-based fallback engine'}</p>
              </div>
            ) : (
              <p className="mt-2 text-xs text-slate-500">Generate a plain-language briefing of this incident with investigation recommendations.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function AlertsView() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [intel, setIntel] = useState<ThreatIntelRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [filter, setFilter] = useState<'all' | 'open' | 'closed'>('all');

  const load = async () => {
    setLoading(true);
    const [eventsRes, intelRes, alertsRes] = await Promise.all([
      supabase.from('security_events').select('*').order('event_time', { ascending: false }).limit(500),
      supabase.from('threat_intel').select('*'),
      supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100),
    ]);
    const allEvents = (eventsRes.data as SecurityEvent[]) ?? [];
    const intelData = (intelRes.data as ThreatIntelRecord[]) ?? [];
    let alertData = (alertsRes.data as Alert[]) ?? [];
    if (alertData.length === 0) {
      alertData = await runPipeline(allEvents.length ? allEvents : [], intelData);
    }
    setEvents(allEvents);
    setIntel(intelData);
    setAlerts(alertData);
    setLoading(false);
  };

  const runPipeline = async (existingEvents: SecurityEvent[], intelData: ThreatIntelRecord[]) => {
    const batch = existingEvents.length >= 40 ? existingEvents : generateEvents(120);
    if (existingEvents.length < 40) {
      await supabase.from('security_events').insert(batch);
    }
    // Sync the Detection Index and skip rules the analyst disabled.
    const rules = await syncRuleCatalog(RULE_CATALOG);
    const disabled = new Set(rules.filter((r) => !r.enabled).map((r) => r.rule_id));

    const stats: ModelStats = initStats();
    let prev: SecurityEvent | undefined;
    const scored = batch.map((e) => {
      const f = extractFeatures([e], prev);
      const score = scoreAnomaly(stats, f);
      updateStats(stats, f);
      prev = e;
      return { event: e, score };
    });

    const created: Alert[] = [];
    for (const det of runDetections(batch, intelData, disabled)) {
      const avgAnomaly = Math.round(
        det.matched.reduce((s, m) => s + (scored.find((x) => x.event.id === m.id)?.score ?? 20), 0) / det.matched.length,
      );
      const built = buildAlertFromDetection(det, intelData, describeAnomalyScore(det.matched, avgAnomaly / 100));
      created.push(built);
    }
    // de-duplicate by detection rule: keep highest-severity alert per rule
    const byRule = new Map<string, Alert>();
    for (const a of created) {
      const prev = byRule.get(a.detection_rule);
      if (!prev || SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[prev.severity]) byRule.set(a.detection_rule, a);
    }
    const finalAlerts = [...byRule.values()];
    if (finalAlerts.length) {
      await supabase.from('alerts').insert(finalAlerts);
      const fireCounts = new Map<string, number>();
      for (const a of finalAlerts) fireCounts.set(a.detection_rule, (fireCounts.get(a.detection_rule) ?? 0) + 1);
      await recordRuleFires(fireCounts);
    }
    const { data: refreshed } = await supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100);
    return (refreshed as Alert[]) ?? finalAlerts;
  };

  const rerunPipeline = async () => {
    setLoading(true);
    const fresh = generateEvents(60);
    await supabase.from('security_events').insert(fresh);
    const { data: allEvents } = await supabase.from('security_events').select('*').order('event_time', { ascending: false }).limit(500);
    const { data: intelData } = await supabase.from('threat_intel').select('*');
    await runPipeline((allEvents as SecurityEvent[]) ?? [], (intelData as ThreatIntelRecord[]) ?? []);
    await load();
  };

  useEffect(() => {
    load();
  }, []);

  const filtered = useMemo(
    () => (filter === 'all' ? alerts : alerts.filter((a) => (filter === 'open' ? a.status !== 'closed' : a.status === 'closed'))),
    [alerts, filter],
  );

  if (selected) return <AlertDetail alert={selected} events={events} intel={intel} onBack={() => { setSelected(null); load(); }} />;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Security Alerts</h1>
          <p className="text-xs text-slate-500">Detections correlated from ingested events, mapped to MITRE ATT&CK</p>
        </div>
        <button onClick={rerunPipeline} disabled={loading} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Ingest & Re-scan
        </button>
      </div>

      <div className="flex gap-2">
        {(['all', 'open', 'closed'] as const).map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`rounded-lg px-3 py-1 text-xs font-medium capitalize ${filter === f ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-300'}`}
          >
            {f} {f === 'all' ? `(${alerts.length})` : `(${alerts.filter((a) => (f === 'open' ? a.status !== 'closed' : a.status === 'closed')).length})`}
          </button>
        ))}
      </div>

      {loading && alerts.length === 0 ? (
        <div className="flex h-48 items-center justify-center text-sm text-slate-500">
          <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Ingesting simulated logs and running detections...
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState icon={<ShieldAlert className="h-10 w-10" />} title="No alerts" hint="Run an ingestion scan to detect suspicious activity from the event stream." />
      ) : (
        <div className="space-y-2">
          {filtered.map((a) => (
            <button
              key={a.id}
              onClick={() => setSelected(a)}
              className="animate-fade-in flex w-full items-center gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition-colors hover:border-slate-600 hover:bg-slate-900"
            >
              <SeverityBadge severity={a.severity} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <p className="truncate text-sm font-medium text-slate-200">{a.title}</p>
                  {a.technique_id && <Badge className="bg-slate-800 text-slate-400">{a.technique_id}</Badge>}
                </div>
                <p className="mt-0.5 truncate text-xs text-slate-500">{a.description}</p>
                <p className="mt-1 text-[10px] text-slate-600">
                  {a.entities.hosts.join(', ') || 'n/a'} · {new Date(a.created_at).toLocaleString()} · risk {a.risk_score}/100
                </p>
              </div>
              <StatusBadge status={a.status} />
              <ChevronRight className="h-4 w-4 shrink-0 text-slate-600" />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
