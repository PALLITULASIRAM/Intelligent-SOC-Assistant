import { useEffect, useMemo, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { Badge, EmptyState, SeverityBadge } from '@/components/ui';
import type { Alert, IncidentUpdate, Severity } from '@/lib/types';
import {
  INCIDENT_STATUSES,
  addIncidentNote,
  createIncident,
  fetchIncidentUpdates,
  fetchIncidents,
  highestSeverity,
  logExport,
  saveIncidentNotes,
  updateIncidentStatus,
  type Incident,
} from '@/lib/workflow';
import { exportIncidentPdf, type ExportData } from '@/lib/pdfExport';
import { FolderKanban, Plus, RefreshCw, ChevronRight, History, UserCircle2, FileDown, StickyNote, Clock } from 'lucide-react';

const STATUS_TONE: Record<Incident['status'], string> = {
  open: 'bg-red-500/10 text-red-300 ring-1 ring-red-500/30',
  investigating: 'bg-amber-500/10 text-amber-300 ring-1 ring-amber-500/30',
  resolved: 'bg-emerald-500/10 text-emerald-300 ring-1 ring-emerald-500/30',
};

const KIND_LABEL: Record<IncidentUpdate['kind'], string> = {
  created: 'Opened',
  status_change: 'Status',
  note: 'Note',
  alert_linked: 'Alerts linked',
  exported: 'PDF export',
};

const KIND_TONE: Record<IncidentUpdate['kind'], string> = {
  created: 'bg-cyan-950/60 text-cyan-300',
  status_change: 'bg-amber-950/60 text-amber-300',
  note: 'bg-slate-800 text-slate-300',
  alert_linked: 'bg-indigo-950/60 text-indigo-300',
  exported: 'bg-emerald-950/60 text-emerald-300',
};

function IncidentDetail({ incident, onBack }: { incident: Incident; onBack: () => void }) {
  const [updates, setUpdates] = useState<IncidentUpdate[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [allEvents, setAllEvents] = useState([]);
  const [intel, setIntel] = useState([]);
  const [notes, setNotes] = useState(incident.analyst_notes);
  const [notesSaved, setNotesSaved] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const loadSurroundings = async () => {
    const [u, alertRes, eventRes, intelRes] = await Promise.all([
      fetchIncidentUpdates(incident.id),
      supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100),
      supabase.from('security_events').select('*').order('event_time', { ascending: false }).limit(500),
      supabase.from('threat_intel').select('*'),
    ]);
    setUpdates(u);
    setAlerts((alertRes.data as Alert[]) ?? []);
    setAllEvents((eventRes.data as never[]) ?? []);
    setIntel((intelRes.data as never[]) ?? []);
  };

  useEffect(() => {
    loadSurroundings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const linkedAlerts = useMemo(() => alerts.filter((a) => incident.alert_ids.includes(a.id)), [alerts, incident]);
  const linkedEvents = useMemo(
    () => allEvents.filter((e: { id: string }) => linkedAlerts.some((a) => a.event_ids.includes(e.id))),
    [allEvents, linkedAlerts],
  );

  const changeStatus = async (status: Incident['status']) => {
    if (status === 'resolved') {
      const reason = window.prompt('Resolution summary (required to resolve):');
      if (!reason?.trim()) return;
      setBusy(true);
      await updateIncidentStatus(incident, 'resolved', reason.trim());
      setBusy(false);
    } else {
      setBusy(true);
      await updateIncidentStatus(incident, status);
      setBusy(false);
    }
    onBack();
  };

  const saveNotes = async () => {
    setBusy(true);
    await saveIncidentNotes(incident, notes);
    setNotesSaved(true);
    setBusy(false);
    await loadSurroundings();
    setTimeout(() => setNotesSaved(false), 2000);
  };

  const addNote = async () => {
    if (!note.trim()) return;
    setBusy(true);
    await addIncidentNote(incident.id, note);
    setNote('');
    setBusy(false);
    await loadSurroundings();
  };

  const doExport = async (what: 'journal' | 'full') => {
    setBusy(true);
    const payload: ExportData = {
      incident: { ...incident, analyst_notes: notes },
      updates: what === 'full' ? updates : updates.filter((u) => u.kind !== 'exported'),
      alerts: linkedAlerts,
      events: what === 'full' ? linkedEvents : [],
      intel: [],
      report: null,
    };
    if (what === 'full') {
      const summaryRes = await supabase
        .from('alert_summaries')
        .select('*')
        .in('alert_id', linkedAlerts.map((a) => a.id))
        .order('created_at', { ascending: false })
        .limit(1);
      const s = (summaryRes.data?.[0] ?? null) as { summary: string; recommendations: string[]; generator: string } | null;
      payload.report = s;
      const intelForEvents = await supabase.from('threat_intel').select('*');
      payload.intel = (intelForEvents.data as never[]) ?? [];
    }
    exportIncidentPdf(payload);
    await logExport(incident.id, what === 'full' ? 'Full incident report' : 'Incident activity journal');
    setBusy(false);
    await loadSurroundings();
  };

  return (
    <div className="animate-fade-in space-y-4">
      <button onClick={onBack} className="flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200">
        <ChevronRight className="h-3 w-3 rotate-180" /> Back to incidents
      </button>
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold text-slate-100">{incident.title}</h2>
        <SeverityBadge severity={incident.severity} />
        <Badge className={STATUS_TONE[incident.status]}>{incident.status}</Badge>
        <div className="ml-auto flex gap-2">
          <button onClick={() => doExport('journal')} disabled={busy} className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50">
            <FileDown className="h-3.5 w-3.5" /> Export Journal PDF
          </button>
          <button onClick={() => doExport('full')} disabled={busy} className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
            <FileDown className="h-3.5 w-3.5" /> Export Full Report PDF
          </button>
        </div>
      </div>
      {incident.description && <p className="text-sm text-slate-400">{incident.description}</p>}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="flex items-center gap-1.5 text-sm font-medium text-slate-300">
              <Clock className="h-4 w-4 text-cyan-400" /> Timeline
            </h3>
            <div className="mt-3 space-y-0">
              {updates.length === 0 && <p className="text-xs text-slate-500">No activity recorded yet.</p>}
              {updates.map((u, i) => (
                <div key={u.id} className="relative flex gap-3 pb-4">
                  {i < updates.length - 1 && <span className="absolute left-[5px] top-4 h-full w-px bg-slate-800" />}
                  <span className={`mt-1.5 h-[11px] w-[11px] shrink-0 rounded-full ring-2 ring-slate-950 ${u.kind === 'status_change' ? 'bg-amber-400' : u.kind === 'created' ? 'bg-cyan-400' : u.kind === 'exported' ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                      <Badge className={KIND_TONE[u.kind]}>{KIND_LABEL[u.kind]}</Badge>
                      <span>{new Date(u.created_at).toLocaleString()}</span>
                      <span className="ml-auto flex items-center gap-1"><UserCircle2 className="h-3 w-3" /> {u.author}</span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">{u.message}</p>
                  </div>
                </div>
              ))}
            </div>
            <textarea
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Add a timestamped journal entry to the timeline..."
              className="mt-2 h-20 w-full resize-none rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none"
            />
            <button onClick={addNote} disabled={busy} className="mt-2 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
              Add Timeline Entry
            </button>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
            <h3 className="text-sm font-medium text-slate-300">Workflow Status</h3>
            {INCIDENT_STATUSES.map((s) => (
              <button
                key={s}
                onClick={() => changeStatus(s)}
                disabled={busy || s === incident.status}
                className={`w-full rounded-lg px-3 py-2 text-left text-xs font-medium capitalize transition-colors disabled:opacity-40 ${
                  s === incident.status ? STATUS_TONE[s] : 'border border-slate-700 text-slate-300 hover:bg-slate-800'
                }`}
              >
                {s}
                {s === 'resolved' && <span className="ml-1 font-normal opacity-70">(summary required)</span>}
              </button>
            ))}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-sm font-medium text-slate-300">
                <StickyNote className="h-4 w-4 text-cyan-400" /> Analyst Notes
              </h3>
              {notesSaved && <span className="text-xs text-emerald-400">Saved</span>}
            </div>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Running conclusions, hypotheses, evidence references..."
              className="mt-2 h-32 w-full resize-none rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none"
            />
            <button onClick={saveNotes} disabled={busy} className="mt-2 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
              Save Notes
            </button>
            <p className="mt-2 text-[10px] text-slate-600">Notes are included in the exported PDF report.</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-medium text-slate-300">Scope</h3>
            <p className="mt-2 text-xs text-slate-400">Accounts</p>
            <div className="mt-1 flex flex-wrap gap-1">
              {incident.entities.users.length ? incident.entities.users.map((u) => <Badge key={u} className="bg-slate-800 text-slate-300">{u}</Badge>) : <span className="text-xs text-slate-600">none</span>}
            </div>
            <p className="mt-2 text-xs text-slate-400">Hosts</p>
            <div className="mt-1 flex flex-wrap gap-1">
              {incident.entities.hosts.length ? incident.entities.hosts.map((h) => <Badge key={h} className="bg-slate-800 text-slate-300">{h}</Badge>) : <span className="text-xs text-slate-600">none</span>}
            </div>
            <p className="mt-2 text-xs text-slate-400">Network entities</p>
            <div className="mt-1 flex flex-wrap gap-1">
              {incident.entities.ips.length ? incident.entities.ips.map((ip) => <Badge key={ip} className="bg-slate-800 font-mono text-slate-300">{ip}</Badge>) : <span className="text-xs text-slate-600">none</span>}
            </div>
            <p className="mt-3 text-[11px] text-slate-500">{incident.alert_ids.length} linked alert(s) · assignee: {incident.assignee || 'unassigned'}</p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function IncidentsView() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [form, setForm] = useState({ title: '', description: '', assignee: '' });
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setLoading(true);
    const [inc, alertRes] = await Promise.all([
      fetchIncidents(),
      supabase.from('alerts').select('*').order('created_at', { ascending: false }).limit(100),
    ]);
    setIncidents(inc);
    setAlerts((alertRes.data as Alert[]) ?? []);
    setLoading(false);
  };

  useEffect(() => {
    load();
  }, []);

  const openAlerts = useMemo(() => alerts.filter((a) => a.status !== 'closed'), [alerts]);

  const escalate = async () => {
    if (checked.size === 0 || !form.title.trim()) return;
    setBusy(true);
    const chosen = alerts.filter((a) => checked.has(a.id));
    await createIncident({
      title: form.title.trim(),
      description: form.description.trim(),
      severity: highestSeverity(chosen),
      assignee: form.assignee.trim(),
      alerts: chosen,
    });
    setForm({ title: '', description: '', assignee: '' });
    setChecked(new Set());
    setShowForm(false);
    await load();
    setBusy(false);
  };

  if (selected) return <IncidentDetail incident={selected} onBack={() => { setSelected(null); load(); }} />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Incidents</h1>
          <p className="text-xs text-slate-500">Analyst-managed cases with tracked workflow, timeline, and PDF reporting</p>
        </div>
        <button onClick={() => setShowForm(!showForm)} className="flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500">
          <Plus className="h-3.5 w-3.5" /> Open Incident from Alerts
        </button>
      </div>

      {showForm && (
        <div className="animate-fade-in rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <p className="text-xs text-slate-400">Select open alerts to roll up ({checked.size} selected):</p>
          <div className="mt-2 max-h-44 space-y-1 overflow-y-auto">
            {openAlerts.length === 0 && <p className="text-xs text-slate-600">No open alerts to escalate.</p>}
            {openAlerts.map((a) => (
              <label key={a.id} className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 hover:border-slate-700">
                <input
                  type="checkbox"
                  checked={checked.has(a.id)}
                  onChange={(e) => {
                    const next = new Set(checked);
                    if (e.target.checked) next.add(a.id);
                    else next.delete(a.id);
                    setChecked(next);
                  }}
                  className="h-3.5 w-3.5 accent-cyan-500"
                />
                <SeverityBadge severity={a.severity} />
                <span className="flex-1 truncate text-xs text-slate-300">{a.title}</span>
                <span className="text-[10px] text-slate-600">{a.entities.hosts[0] ?? ''}</span>
              </label>
            ))}
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-3">
            <input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Incident title (required)" className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
            <input value={form.assignee} onChange={(e) => setForm({ ...form, assignee: e.target.value })} placeholder="Assignee (optional)" className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Initial hypothesis / context" className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300 placeholder:text-slate-600 focus:border-cyan-600 focus:outline-none" />
          </div>
          <button onClick={escalate} disabled={busy || checked.size === 0 || !form.title.trim()} className="mt-3 rounded-lg bg-cyan-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
            {busy ? 'Opening...' : `Open Incident (${checked.size} alert${checked.size === 1 ? '' : 's'})`}
          </button>
        </div>
      )}

      {loading && incidents.length === 0 ? (
        <div className="flex h-48 items-center justify-center text-sm text-slate-500">
          <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Loading incidents...
        </div>
      ) : incidents.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-10 w-10" />}
          title="No incidents open"
          hint="Select one or more alerts above and open an incident to begin a tracked investigation."
        />
      ) : (
        <div className="space-y-2">
          {incidents.map((i) => (
            <button
              key={i.id}
              onClick={() => setSelected(i)}
              className="animate-fade-in flex w-full items-center gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition-colors hover:border-slate-600 hover:bg-slate-900"
            >
              <SeverityBadge severity={i.severity} />
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium text-slate-200">{i.title}</p>
                <p className="mt-0.5 text-[10px] text-slate-500">
                  {i.alert_ids.length} alert(s) · {i.entities.hosts.join(', ') || 'n/a'} · {i.assignee || 'unassigned'} · opened {new Date(i.created_at).toLocaleDateString()}
                </p>
              </div>
              <Badge className={STATUS_TONE[i.status]}>{i.status}</Badge>
              <ChevronRight className="h-4 w-4 shrink-0 text-slate-600" />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
