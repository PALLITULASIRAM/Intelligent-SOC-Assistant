import { AppShell, Badge } from '@/components/ui';
import { ShieldCheck, Ban, Eye, FileText, Search, UserCheck } from 'lucide-react';

const PHASES = [
  {
    icon: <Eye className="h-4 w-4" />,
    title: 'Triage & Validation',
    steps: [
      'Review correlated events chronologically to confirm the detection logic fired correctly.',
      'Check whether the involved accounts performed actions consistent with the legitimate owner.',
      'Determine scope: which hosts, users, and external IPs appear in the activity window.',
    ],
  },
  {
    icon: <Search className="h-4 w-4" />,
    title: 'Investigation & Hunting',
    steps: [
      'Pull surrounding logs from adjacent hosts, firewalls, and proxies for the same timeframe.',
      'Enrich external IPs and domains against the threat-intel watchlist and external sources.',
      'Hunt for the same indicators across the rest of the estate before concluding scope.',
    ],
  },
  {
    icon: <UserCheck className="h-4 w-4" />,
    title: 'Escalation & Coordination',
    steps: [
      'If credentials are suspected compromised, flag the accounts for rotation through the identity team.',
      'Notify the data owner before investigating potential data-exposure events.',
      'Page the on-call incident commander for critical- or high-severity confirmations.',
    ],
  },
  {
    icon: <FileText className="h-4 w-4" />,
    title: 'Documentation',
    steps: [
      'Record findings, hypotheses, and evidence in the analyst notes for each alert.',
      'Close out with a clear disposition: confirmed benign, confirmed malicious, or unresolved.',
      'Suggest improvements to detection rules when gaps are found.',
    ],
  },
];

export default function PlaybookView() {
  return (
    <AppShell active="playbook" onNavigate={() => {}}>
      <div>
        <h1 className="text-xl font-semibold text-slate-100">Analyst Playbook</h1>
        <p className="text-xs text-slate-500">Standard workflow for investigating alerts in this console</p>
      </div>

      <div className="mt-4 flex items-start gap-3 rounded-xl border border-cyan-900/50 bg-cyan-950/30 p-4">
        <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-cyan-400" />
        <div>
          <p className="text-sm font-medium text-cyan-200">Analyst-assist boundary</p>
          <p className="mt-1 text-xs leading-relaxed text-cyan-100/70">
            This platform surfaces detections, enriches indicators, and drafts briefings — but every response action
            requires a human decision. It never blocks IP addresses, terminates processes, deletes files, or modifies systems on its own.
          </p>
        </div>
      </div>

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        {PHASES.map((p, i) => (
          <div key={p.title} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-2">
              <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-800 text-cyan-300">{p.icon}</span>
              <h3 className="text-sm font-medium text-slate-200">{i + 1}. {p.title}</h3>
            </div>
            <ul className="mt-3 space-y-2">
              {p.steps.map((s) => (
                <li key={s} className="flex gap-2 text-xs leading-relaxed text-slate-400">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-600" /> {s}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div className="mt-6 flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-900/40 p-4">
        <Ban className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
        <p className="text-xs leading-relaxed text-slate-500">
          Out of scope by design: automated IP blocking, process termination, file deletion, quarantine, or any system
          modification. Containment actions must always be executed by a human analyst through approved channels.
        </p>
      </div>
    </AppShell>
  );
}
