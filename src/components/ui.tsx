import type { ReactNode } from 'react';
import { Activity, ShieldAlert, Radio, Database, ScrollText, AlertTriangle, Layers, FolderKanban } from 'lucide-react';
import type { Alert } from '@/lib/types';
import { SEVERITY_STYLE, STATUS_STYLE, SEVERITY_ORDER } from '@/lib/types';

export function Badge({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${className}`}>
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Alert['severity'] }) {
  const s = SEVERITY_STYLE[severity];
  return (
    <Badge className={`${s.bg} ${s.text} ring-1 ${s.ring}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {severity}
    </Badge>
  );
}

export function StatusBadge({ status }: { status: Alert['status'] }) {
  return <Badge className={STATUS_STYLE[status]}>{status.replace('_', ' ')}</Badge>;
}

export function StatCard({ label, value, sub, icon, tone = 'slate' }: { label: string; value: ReactNode; sub?: string; icon: ReactNode; tone?: 'slate' | 'red' | 'amber' | 'emerald' }) {
  const tones = {
    slate: 'text-slate-300',
    red: 'text-red-300',
    amber: 'text-amber-300',
    emerald: 'text-emerald-300',
  } as const;
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 transition-colors hover:border-slate-700">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <span className={tones[tone]}>{icon}</span>
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums text-slate-100">{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export function ScoreBar({ label, value }: { label: string; value: number }) {
  const color = value >= 80 ? 'bg-red-500' : value >= 60 ? 'bg-orange-500' : value >= 35 ? 'bg-amber-500' : 'bg-slate-500';
  return (
    <div>
      <div className="flex justify-between text-xs text-slate-400">
        <span>{label}</span>
        <span className="tabular-nums text-slate-300">{value}/100</span>
      </div>
      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full rounded-full ${color} transition-all duration-500`} style={{ width: `${value}%` }} />
      </div>
    </div>
  );
}

export function EmptyState({ icon, title, hint }: { icon: ReactNode; title: string; hint: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/40 px-6 py-14 text-center">
      <div className="text-slate-600">{icon}</div>
      <p className="mt-3 text-sm font-medium text-slate-300">{title}</p>
      <p className="mt-1 max-w-sm text-xs text-slate-500">{hint}</p>
    </div>
  );
}

export function AppShell({ active, onNavigate, children }: { active: string; onNavigate: (v: string) => void; children: ReactNode }) {
  const nav = [
    { id: 'dashboard', label: 'Dashboard', icon: <Activity className="h-4 w-4" /> },
    { id: 'alerts', label: 'Alerts', icon: <ShieldAlert className="h-4 w-4" /> },
    { id: 'incidents', label: 'Incidents', icon: <FolderKanban className="h-4 w-4" /> },
    { id: 'detections', label: 'Detections', icon: <Layers className="h-4 w-4" /> },
    { id: 'events', label: 'Event Stream', icon: <Radio className="h-4 w-4" /> },
    { id: 'intel', label: 'Threat Intel', icon: <Database className="h-4 w-4" /> },
    { id: 'playbook', label: 'Playbook', icon: <ScrollText className="h-4 w-4" /> },
  ];
  return (
    <div className="min-h-screen bg-slate-950 text-slate-200">
      <header className="sticky top-0 z-20 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-7xl items-center gap-6 px-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-5 w-5 text-cyan-400" />
            <span className="text-sm font-semibold tracking-wide text-slate-100">SOC Assistant</span>
            <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-cyan-300">Analyst Assist</span>
          </div>
          <nav className="ml-auto flex items-center gap-1">
            {nav.map((n) => (
              <button
                key={n.id}
                onClick={() => onNavigate(n.id)}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                  active === n.id ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                {n.icon}
                <span className="hidden sm:inline">{n.label}</span>
              </button>
            ))}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-6">{children}</main>
      <footer className="border-t border-slate-800 px-4 py-3 text-center text-[11px] text-slate-600">
        Read-only analyst assistance platform. This system never blocks IPs, terminates processes, deletes files, or modifies systems.
      </footer>
    </div>
  );
}

export { SEVERITY_ORDER };
