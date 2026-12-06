import type { Alert, IncidentUpdate, SecurityEvent, ThreatIntelRecord } from './types';
import { SEVERITY_ORDER } from './types';
import type { Incident } from './workflow';

export interface ExportData {
  incident: Incident;
  updates: IncidentUpdate[];
  alerts: Alert[];
  events: SecurityEvent[];
  intel: ThreatIntelRecord[];
  report: { summary: string; recommendations: string[]; generator: string } | null;
}

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(iso: string): string {
  return new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
}

export function buildIncidentPdfHtml(data: ExportData): string {
  const { incident, updates, alerts, events, intel, report } = data;

  const alertRows = alerts.length
    ? alerts
        .map(
          (a) => `<tr>
            <td>${esc(a.severity.toUpperCase())}</td>
            <td>${esc(a.title)}</td>
            <td>${esc(a.technique_id ?? '—')} ${esc(a.technique_name ?? '')}</td>
            <td>${a.risk_score}/100</td>
            <td>${esc(a.status)}</td>
          </tr>`,
        )
        .join('')
    : `<tr><td colspan="5">No alerts linked.</td></tr>`;

  const timelineRows = updates.length
    ? updates
        .map(
          (u) => `<tr>
            <td class="nowrap">${fmtTime(u.created_at)}</td>
            <td>${esc(u.kind.replace('_', ' '))}</td>
            <td>${esc(u.author)}</td>
            <td>${esc(u.message)}</td>
          </tr>`,
        )
        .join('')
    : `<tr><td colspan="4">No activity recorded.</td></tr>`;

  const eventRows = events
    .slice(0, 60)
    .map(
      (e) => `<tr>
        <td class="nowrap">${esc(e.event_time.slice(0, 19).replace('T', ' '))}</td>
        <td>${esc(e.hostname)}</td>
        <td>${esc(e.event_type)}</td>
        <td>${esc(e.actor_user ?? '—')}</td>
        <td>${esc((e.command_line ?? e.raw_message).slice(0, 140))}</td>
      </tr>`,
    )
    .join('');

  const intelRows = intel.length
    ? intel
        .map(
          (i) => `<tr>
            <td>${esc(i.ioc_value)}</td>
            <td>${esc(i.ioc_type)}</td>
            <td>${esc(i.severity.toUpperCase())}</td>
            <td>${esc(i.source)}</td>
            <td>${esc(i.description)}</td>
          </tr>`,
        )
        .join('')
    : `<tr><td colspan="5">No IOC matches.</td></tr>`;

  const recList = report?.recommendations?.length
    ? report.recommendations.map((r) => `<li>${esc(r)}</li>`).join('')
    : '<li>No recommendations generated yet. Generate the AI report in the console before exporting.</li>';

  const highest = alerts.reduce<Alert['severity']>((acc, a) => (SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[acc] ? a.severity : acc), 'low');

  return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Incident Report — ${esc(incident.title)}</title>
<style>
  @page { size: A4; margin: 18mm 14mm; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #1a2332; font-size: 11px; line-height: 1.55; margin: 0; }
  h1 { font-size: 20px; margin: 0 0 2px; color: #0f172a; }
  h2 { font-size: 13px; margin: 22px 0 6px; padding-bottom: 4px; border-bottom: 2px solid #0e7490; color: #0e7490; text-transform: uppercase; letter-spacing: 0.5px; }
  .sub { color: #64748b; font-size: 10px; }
  .meta { background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 14px; margin-top: 12px; }
  .meta div { margin: 2px 0; }
  .lbl { display: inline-block; min-width: 120px; font-weight: 600; color: #475569; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 4px; font-weight: 700; font-size: 10px; }
  .sev-critical { background: #fee2e2; color: #b91c1c; }
  .sev-high { background: #ffedd5; color: #c2410c; }
  .sev-medium { background: #fef3c7; color: #a16207; }
  .sev-low { background: #e2e8f0; color: #475569; }
  .st-open { background: #fee2e2; color: #b91c1c; }
  .st-investigating { background: #fef3c7; color: #a16207; }
  .st-resolved { background: #d1fae5; color: #047857; }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; }
  th { background: #f1f5f9; text-align: left; padding: 5px 8px; font-size: 9.5px; text-transform: uppercase; letter-spacing: 0.4px; color: #475569; border: 1px solid #e2e8f0; }
  td { padding: 5px 8px; border: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }
  .nowrap { white-space: nowrap; }
  .report { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px 16px; white-space: pre-wrap; font-size: 11px; }
  ul { margin: 6px 0 0; padding-left: 20px; }
  li { margin: 3px 0; }
  .notes { background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 12px 16px; white-space: pre-wrap; }
  footer { margin-top: 26px; padding-top: 8px; border-top: 1px solid #e2e8f0; color: #94a3b8; font-size: 9px; }
</style>
</head>
<body>
  <h1>Incident Report — ${esc(incident.title)}</h1>
  <div class="sub">Generated ${fmtTime(new Date().toISOString())} · SOC Assistant (analyst-assist platform) · For offline reporting and compliance</div>

  <div class="meta">
    <div><span class="lbl">Severity</span> <span class="badge sev-${esc(incident.severity)}">${esc(incident.severity.toUpperCase())}</span>
         &nbsp;Status <span class="badge st-${esc(incident.status)}">${esc(incident.status.toUpperCase())}</span></div>
    <div><span class="lbl">Opened</span> ${fmtTime(incident.created_at)}</div>
    <div><span class="lbl">Last updated</span> ${fmtTime(incident.updated_at)}</div>
    <div><span class="lbl">Assignee</span> ${esc(incident.assignee || 'Unassigned')}</div>
    <div><span class="lbl">Linked alerts</span> ${incident.alert_ids.length} (highest linked severity: ${esc(highest.toUpperCase())})</div>
    <div><span class="lbl">Scope — accounts</span> ${esc(incident.entities.users.join(', ') || '—')}</div>
    <div><span class="lbl">Scope — hosts</span> ${esc(incident.entities.hosts.join(', ') || '—')}</div>
    <div><span class="lbl">Scope — network</span> ${esc(incident.entities.ips.join(', ') || '—')}</div>
    ${incident.resolved_reason ? `<div><span class="lbl">Resolution</span> ${esc(incident.resolved_reason)}</div>` : ''}
  </div>

  ${incident.description ? `<h2>Description</h2><div>${esc(incident.description)}</div>` : ''}

  <h2>Analyst Notes</h2>
  <div class="notes">${esc(incident.analyst_notes || 'No analyst notes recorded yet.')}</div>

  ${report ? `<h2>Incident Summary (generated via ${esc(report.generator === 'llm' ? 'LLM' : 'built-in report engine')})</h2>
  <div class="report">${esc(report.summary)}</div>
  <h2>Recommended Analyst Actions</h2>
  <ul>${recList}</ul>` : '<h2>Incident Summary</h2><div class="report">No AI report generated yet. Open the incident in the console and generate the report before exporting.</div>'}

  <h2>Linked Alerts</h2>
  <table>
    <thead><tr><th>Severity</th><th>Alert</th><th>ATT&amp;CK</th><th>Risk</th><th>Status</th></tr></thead>
    <tbody>${alertRows}</tbody>
  </table>

  <h2>Activity Journal</h2>
  <table>
    <thead><tr><th>Time</th><th>Kind</th><th>Author</th><th>Entry</th></tr></thead>
    <tbody>${timelineRows}</tbody>
  </table>

  <h2>Correlated Events (${Math.min(events.length, 60)} of ${events.length})</h2>
  <table>
    <thead><tr><th>Time</th><th>Host</th><th>Event</th><th>User</th><th>Detail</th></tr></thead>
    <tbody>${eventRows}</tbody>
  </table>

  <h2>Threat Intel Matches</h2>
  <table>
    <thead><tr><th>Indicator</th><th>Type</th><th>Severity</th><th>Source</th><th>Description</th></tr></thead>
    <tbody>${intelRows}</tbody>
  </table>

  <footer>
    This report was produced by the SOC Assistant platform for analyst reporting purposes. The platform is
    analyst-assist only: no containment or response actions (IP blocking, process termination, file deletion,
    system modification) were performed automatically. All observations are based on simulated security telemetry.
  </footer>
</body>
</html>`;
}

export function exportIncidentPdf(data: ExportData): void {
  const html = buildIncidentPdfHtml(data);
  const win = window.open('', '_blank', 'width=900,height=700');
  if (!win) {
    alert('Your browser blocked the export window. Allow pop-ups for this site and try again.');
    return;
  }
  win.document.write(html);
  win.document.close();
  win.focus();
  setTimeout(() => win.print(), 400);
}
