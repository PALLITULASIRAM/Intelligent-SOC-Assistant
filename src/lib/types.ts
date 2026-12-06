export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'open' | 'in_progress' | 'closed';
export type SourceType = 'linux' | 'windows';
export type IocType = 'ip' | 'domain' | 'hash' | 'user_agent';

export interface SecurityEvent {
  id: string;
  event_time: string;
  source_type: SourceType;
  hostname: string;
  event_type: string;
  event_code: string | null;
  actor_user: string | null;
  process_name: string | null;
  command_line: string | null;
  parent_process: string | null;
  src_ip: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  bytes_out: number | null;
  success: boolean | null;
  raw_message: string;
}

export interface ThreatIntelRecord {
  id: string;
  ioc_value: string;
  ioc_type: IocType;
  severity: Severity;
  source: string;
  description: string;
  first_seen: string | null;
}

export interface AlertEntities {
  users: string[];
  hosts: string[];
  ips: string[];
}

export interface Alert {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  detection_rule: string;
  tactic: string | null;
  technique_id: string | null;
  technique_name: string | null;
  confidence: number;
  anomaly_score: number;
  risk_score: number;
  entities: AlertEntities;
  event_ids: string[];
  analyst_notes: string;
  created_at: string;
  updated_at: string;
}

export interface AlertSummary {
  id: string;
  alert_id: string;
  generator: 'llm' | 'rulebased';
  summary: string;
  recommendations: string[];
  created_at: string;
}

export interface IocHit {
  ioc: ThreatIntelRecord;
  matchedFields: string[];
}

export interface EnrichmentResult {
  iocHits: IocHit[];
  geoNote?: string;
}

export interface IncidentUpdate {
  id: string;
  incident_id: string;
  author: string;
  kind: 'created' | 'status_change' | 'note' | 'alert_linked' | 'exported';
  message: string;
  created_at: string;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export const SEVERITY_STYLE: Record<Severity, { bg: string; text: string; ring: string; dot: string }> = {
  low: { bg: 'bg-slate-500/10', text: 'text-slate-300', ring: 'ring-slate-500/30', dot: 'bg-slate-400' },
  medium: { bg: 'bg-amber-500/10', text: 'text-amber-300', ring: 'ring-amber-500/30', dot: 'bg-amber-400' },
  high: { bg: 'bg-orange-500/10', text: 'text-orange-300', ring: 'ring-orange-500/30', dot: 'bg-orange-400' },
  critical: { bg: 'bg-red-500/10', text: 'text-red-300', ring: 'ring-red-500/30', dot: 'bg-red-400' },
};

export const STATUS_STYLE: Record<AlertStatus, string> = {
  open: 'bg-red-500/10 text-red-300 ring-1 ring-red-500/30',
  in_progress: 'bg-amber-500/10 text-amber-300 ring-1 ring-amber-500/30',
  closed: 'bg-emerald-500/10 text-emerald-300 ring-1 ring-emerald-500/30',
};
