import type { Alert, AlertSummary, SecurityEvent } from './types';
import { SEVERITY_ORDER } from './types';

/**
 * Deterministic, rule-based incident report generator. Used as the fallback
 * when no LLM key is configured (the edge function decides).
 */
export function generateRuleBasedSummary(alert: Alert, events: SecurityEvent[]): AlertSummary {
  const users = alert.entities.users.join(', ') || 'unknown';
  const hosts = alert.entities.hosts.join(', ') || 'unknown';
  const ips = alert.entities.ips.join(', ') || 'unknown';
  const window = events.length
    ? `${new Date(events[0].event_time).toISOString().slice(0, 16).replace('T', ' ')} to ${new Date(
        events[events.length - 1].event_time,
      ).toISOString().slice(0, 16).replace('T', ' ')} UTC`
    : 'n/a';

  const attackChain = events
    .slice(0, 6)
    .map((e) => `• ${e.event_time.slice(11, 19)} — ${e.event_type} on ${e.hostname}${e.actor_user ? ` (user: ${e.actor_user})` : ''}${e.command_line ? `: ${e.command_line.slice(0, 90)}` : ''}`)
    .join('\n');

  const summary = [
    `Alert "${alert.title}" was raised at ${alert.created_at.slice(0, 16).replace('T', ' ')} UTC with ${alert.severity.toUpperCase()} severity (risk score ${alert.risk_score}/100, anomaly score ${alert.anomaly_score}/100).`,
    ``,
    `Affected host(s): ${hosts}. Account(s) involved: ${users}. Network entities: ${ips}.`,
    `Event window: ${window}, covering ${events.length} correlated events.`,
    alert.technique_id ? `Mapped MITRE ATT&CK technique: ${alert.technique_id} — ${alert.technique_name} (${alert.tactic}).` : `No specific MITRE ATT&CK technique could be mapped with confidence.`,
    ``,
    `Observed activity timeline:`,
    attackChain,
    ``,
    `This finding was produced by detection rule "${alert.detection_rule}" with ${alert.confidence}% confidence. As an analyst-assist system, no containment actions have been taken automatically.`,
  ].join('\n');

  const recs: string[] = [];
  if (alert.technique_id?.startsWith('T1110')) {
    recs.push('Verify whether the successful authentication came from an approved device or VPN range for that account.');
    recs.push('Review the account\'s recent activity for actions the legitimate owner would not take.');
  }
  if (alert.technique_id?.startsWith('T1003')) {
    recs.push('Treat credentials cached on the affected host as exposed; prioritize credential rotation for accounts that logged in there.');
    recs.push('Check whether LSASS protection (Credential Guard) is enabled on the host.');
  }
  if (alert.technique_id?.startsWith('T1059')) {
    recs.push('Capture the full command line and parent process chain for the suspicious process before any endpoint cleanup.');
    recs.push('Hunt laterally for the same script pattern across other hosts in the estate.');
  }
  if (alert.technique_id?.startsWith('T1041')) {
    recs.push('Identify what data was staged for transfer (file names, sizes, share paths) before contacting the data owner.');
    recs.push('Review firewall/proxy logs for the destination to confirm the volume and timing of transfers.');
  }
  if (alert.technique_id?.startsWith('T1098')) {
    recs.push('Confirm the group membership change against change tickets; revert unauthorized membership after analyst approval.');
    recs.push('Audit all other accounts modified by the same actor in the window.');
  }
  recs.push('Document your findings in the analyst notes so the next shift has full context.');
  if (SEVERITY_ORDER[alert.severity] >= 2) {
    recs.push('Given the elevated severity, consider paging the on-call incident commander for awareness.');
  }

  return {
    id: crypto.randomUUID(),
    alert_id: alert.id,
    generator: 'rulebased',
    summary,
    recommendations: recs,
    created_at: new Date().toISOString(),
  };
}
