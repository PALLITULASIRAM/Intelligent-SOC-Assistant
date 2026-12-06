import { supabase } from './supabase';
import type { Alert, AlertEntities, IncidentUpdate, SecurityEvent, Severity } from './types';

export interface DetectionRuleRecord {
  id: string;
  rule_id: string;
  name: string;
  description: string;
  logic: string;
  tactic: string | null;
  technique_id: string | null;
  technique_name: string | null;
  default_severity: Severity;
  enabled: boolean;
  times_fired: number;
  last_fired_at: string | null;
  created_at: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: 'open' | 'investigating' | 'resolved';
  assignee: string;
  analyst_notes: string;
  alert_ids: string[];
  entities: AlertEntities;
  resolved_reason: string;
  created_at: string;
  updated_at: string;
}

export const INCIDENT_STATUSES: Incident['status'][] = ['open', 'investigating', 'resolved'];

/** Ensures every engine rule has a row in detection_rules; inserts missing ones. */
export async function syncRuleCatalog(
  catalog: Array<Omit<DetectionRuleRecord, 'id' | 'enabled' | 'times_fired' | 'last_fired_at' | 'created_at'>>,
): Promise<DetectionRuleRecord[]> {
  try {
    const { error } = await supabase
      .from('detection_rules')
      .upsert(catalog, { onConflict: 'rule_id', ignoreDuplicates: true });
    if (error) throw new Error(error.message);
  } catch {
    // Sync is best-effort; fall through to reading whatever is in the catalog.
  }
  const { data: all } = await supabase.from('detection_rules').select('*').order('rule_id');
  return (all as DetectionRuleRecord[]) ?? [];
}

export async function setRuleEnabled(id: string, enabled: boolean): Promise<void> {
  const { error } = await supabase.from('detection_rules').update({ enabled }).eq('id', id);
  if (error) throw new Error(error.message);
}

export async function recordRuleFires(ruleKeys: Map<string, number>): Promise<void> {
  const now = new Date().toISOString();
  for (const [ruleId, count] of ruleKeys) {
    const { data: rec } = await supabase
      .from('detection_rules')
      .select('id, times_fired')
      .eq('rule_id', ruleId)
      .maybeSingle();
    if (!rec) continue;
    await supabase
      .from('detection_rules')
      .update({ times_fired: (rec.times_fired ?? 0) + count, last_fired_at: now })
      .eq('id', rec.id);
  }
}

export async function fetchIncidents(): Promise<Incident[]> {
  const { data } = await supabase.from('incidents').select('*').order('created_at', { ascending: false });
  return (data as Incident[]) ?? [];
}

export async function fetchIncidentUpdates(incidentId: string): Promise<IncidentUpdate[]> {
  const { data } = await supabase
    .from('incident_updates')
    .select('*')
    .eq('incident_id', incidentId)
    .order('created_at', { ascending: true });
  return (data as IncidentUpdate[]) ?? [];
}

export async function createIncident(input: {
  title: string;
  description: string;
  severity: Severity;
  assignee: string;
  alerts: Alert[];
}): Promise<Incident | null> {
  const entities: AlertEntities = { users: [], hosts: [], ips: [] };
  for (const a of input.alerts) {
    entities.users.push(...a.entities.users);
    entities.hosts.push(...a.entities.hosts);
    entities.ips.push(...a.entities.ips);
  }
  entities.users = [...new Set(entities.users)];
  entities.hosts = [...new Set(entities.hosts)];
  entities.ips = [...new Set(entities.ips)];

  const { data, error } = await supabase
    .from('incidents')
    .insert({
      title: input.title,
      description: input.description,
      severity: input.severity,
      status: 'open',
      assignee: input.assignee,
      alert_ids: input.alerts.map((a) => a.id),
      entities,
    })
    .select()
    .maybeSingle();
  if (error) throw new Error(error.message);
  const incident = data as Incident | null;
  if (incident) {
    await supabase.from('incident_updates').insert({
      incident_id: incident.id,
      kind: 'created',
      message: `Incident opened from ${input.alerts.length} alert(s): ${input.alerts.map((a) => a.title).join('; ')}. ${input.description}`.trim(),
    });
  }
  return incident;
}

export async function updateIncidentStatus(
  incident: Incident,
  status: Incident['status'],
  resolvedReason = '',
): Promise<void> {
  const { error } = await supabase
    .from('incidents')
    .update({
      status,
      resolved_reason: status === 'resolved' ? resolvedReason : incident.resolved_reason,
      updated_at: new Date().toISOString(),
    })
    .eq('id', incident.id);
  if (error) throw new Error(error.message);
  await supabase.from('incident_updates').insert({
    incident_id: incident.id,
    kind: 'status_change',
    message:
      status === 'resolved' && resolvedReason
        ? `Status changed to resolved. Resolution: ${resolvedReason}`
        : `Status changed from ${incident.status} to ${status}.`,
  });
}

export async function addIncidentNote(incidentId: string, message: string): Promise<void> {
  if (!message.trim()) return;
  await supabase.from('incident_updates').insert({ incident_id: incidentId, kind: 'note', message: message.trim() });
}

export async function saveIncidentNotes(incident: Incident, notes: string): Promise<void> {
  const { error } = await supabase
    .from('incidents')
    .update({ analyst_notes: notes, updated_at: new Date().toISOString() })
    .eq('id', incident.id);
  if (error) throw new Error(error.message);
  if (notes.trim()) {
    await supabase.from('incident_updates').insert({ incident_id: incident.id, kind: 'note', message: `Analyst notes updated: ${notes.trim()}` });
  }
}

export async function logExport(incidentId: string, what: string): Promise<void> {
  await supabase.from('incident_updates').insert({
    incident_id: incidentId,
    kind: 'exported',
    message: `${what} exported to PDF for offline reporting/compliance.`,
  });
}

export async function linkAlertsToIncident(incident: Incident, alerts: Alert[]): Promise<void> {
  const ids = [...new Set([...incident.alert_ids, ...alerts.map((a) => a.id)])];
  await supabase
    .from('incidents')
    .update({ alert_ids: ids, updated_at: new Date().toISOString() })
    .eq('id', incident.id);
  await supabase.from('incident_updates').insert({
    incident_id: incident.id,
    kind: 'alert_linked',
    message: `Linked ${alerts.length} alert(s): ${alerts.map((a) => a.title).join('; ')}.`,
  });
}

export function highestSeverity(alerts: Alert[]): Severity {
  const order: Severity[] = ['low', 'medium', 'high', 'critical'];
  return alerts.reduce<Severity>((acc, a) => (order.indexOf(a.severity) > order.indexOf(acc) ? a.severity : acc), 'low');
}
