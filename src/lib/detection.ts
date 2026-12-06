import type { Alert, AlertEntities, SecurityEvent, Severity } from './types';
import { mapToMitre } from './mitre';
import { classifySeverity, describeAnomalyScore } from './severity';
import { enrichEvents, isInternalIp } from './enrichment';
import type { ThreatIntelRecord } from './types';

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  match: (events: SecurityEvent[]) => SecurityEvent[] | null;
}

const FAILED_THEN_SUCCESS_WINDOW_MS = 10 * 60 * 1000;

function withinWindow(a: SecurityEvent, b: SecurityEvent, ms: number): boolean {
  const diff = Math.abs(new Date(b.event_time).getTime() - new Date(a.event_time).getTime());
  return diff <= ms;
}

function groupBy<I, K>(items: I[], key: (item: I) => K): Map<K, I[]> {
  const m = new Map<K, I[]>();
  for (const it of items) {
    const k = key(it);
    const arr = m.get(k) ?? [];
    arr.push(it);
    m.set(k, arr);
  }
  return m;
}

export const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'bruteforce-success',
    name: 'Successful sign-in following repeated failures',
    description: 'Multiple failed authentication attempts followed by a successful login from the same source address.',
    match: (events) => {
      const failures = events.filter((e) => e.success === false);
      const successes = events.filter((e) => e.success === true);
      for (const [ip, fails] of groupBy(failures, (e) => e.src_ip ?? 'unknown')) {
        if (fails.length < 2) continue;
        const ok = successes.find((s) => s.src_ip === ip && withinWindow(s, fails[0], FAILED_THEN_SUCCESS_WINDOW_MS));
        if (ok) return [...fails, ok];
      }
      return null;
    },
  },
  {
    id: 'lsass-dump',
    name: 'LSASS memory access via comsvcs.dll MiniDump',
    description: 'A process invoked comsvcs.dll with the MiniDump export against LSASS, a hallmark of credential dumping.',
    match: (events) => {
      const hits = events.filter((e) => /comsvcs\.dll|minidump|lsass/i.test(`${e.command_line ?? ''} ${e.process_name ?? ''}`));
      return hits.length ? hits : null;
    },
  },
  {
    id: 'encoded-powershell',
    name: 'Hidden or encoded PowerShell execution',
    description: 'PowerShell launched with -enc / -w hidden, commonly used to obfuscate malicious payloads.',
    match: (events) => {
      const hits = events.filter((e) => /powershell.*(-enc|-w hidden|-nop)/i.test(`${e.command_line ?? ''} ${e.raw_message}`));
      return hits.length ? hits : null;
    },
  },
  {
    id: 'sudo-group-add',
    name: 'Unauthorized sudo group modification',
    description: 'A user was added to a privileged group (sudo / administrators) outside change-management channels.',
    match: (events) => {
      const hits = events.filter((e) => /usermod\s+.*-aG\s+sudo|net\s+localgroup\s+administrators|adduser.*sudo/i.test(e.command_line ?? ''));
      return hits.length ? hits : null;
    },
  },
  {
    id: 'curl-pipe-shell',
    name: 'Remote script downloaded and executed inline',
    description: 'curl/wget piping a remote script directly into bash or sh — fileless execution of untrusted code.',
    match: (events) => {
      const hits = events.filter((e) => /curl|wget/i.test(e.command_line ?? '') && /\|\s*(ba)?sh/.test(e.command_line ?? ''));
      return hits.length ? hits : null;
    },
  },
  {
    id: 'bulk-egress',
    name: 'Large outbound transfer to an uncommon destination',
    description: 'More than 50MB sent to a single external endpoint, consistent with staged data exfiltration.',
    match: (events) => {
      const hits = events.filter((e) => (e.bytes_out ?? 0) > 50_000_000 && e.dest_ip && !isInternalIp(e.dest_ip));
      return hits.length ? hits : null;
    },
  },
];

function entitiesOf(events: SecurityEvent[]): AlertEntities {
  const users = new Set<string>();
  const hosts = new Set<string>();
  const ips = new Set<string>();
  for (const e of events) {
    if (e.actor_user) users.add(e.actor_user);
    hosts.add(e.hostname);
    if (e.src_ip) ips.add(e.src_ip);
    if (e.dest_ip) ips.add(e.dest_ip);
  }
  return { users: [...users], hosts: [...hosts], ips: [...ips] };
}

export interface DetectionResult {
  rule: DetectionRule;
  matched: SecurityEvent[];
}

export function runDetections(
  events: SecurityEvent[],
  intel: ThreatIntelRecord[],
  disabledRuleIds: Set<string> = new Set(),
): DetectionResult[] {
  const results: DetectionResult[] = [];
  for (const rule of DETECTION_RULES) {
    if (disabledRuleIds.has(rule.id)) continue;
    const matched = rule.match(events);
    if (matched && matched.length > 0) results.push({ rule, matched });
  }
  return results;
}

const RULE_LOGIC: Record<string, string> = {
  'bruteforce-success': '≥2 failed authentications followed by a successful login from the same source IP within 10 minutes',
  'lsass-dump': 'Command line or process name references comsvcs.dll, MiniDump, or LSASS',
  'encoded-powershell': 'PowerShell launched with -enc, -w hidden, or -nop flags',
  'sudo-group-add': 'usermod -aG sudo, net localgroup administrators, or equivalent privileged-group modification',
  'curl-pipe-shell': 'curl or wget piping a remote script directly into bash/sh',
  'bulk-egress': 'Over 50MB outbound to a single non-private destination IP',
};

const RULE_MITRE: Record<string, { tactic: string; techniqueId: string; techniqueName: string }> = {
  'bruteforce-success': { tactic: 'Credential Access', techniqueId: 'T1110', techniqueName: 'Brute Force' },
  'lsass-dump': { tactic: 'Credential Access', techniqueId: 'T1003.001', techniqueName: 'LSASS Memory Dump' },
  'encoded-powershell': { tactic: 'Execution', techniqueId: 'T1059.001', techniqueName: 'PowerShell' },
  'sudo-group-add': { tactic: 'Persistence', techniqueId: 'T1098', techniqueName: 'Account Manipulation' },
  'curl-pipe-shell': { tactic: 'Execution', techniqueId: 'T1059.004', techniqueName: 'Unix Shell' },
  'bulk-egress': { tactic: 'Exfiltration', techniqueId: 'T1041', techniqueName: 'Exfiltration Over C2 Channel' },
};

const RULE_SEVERITY: Record<string, 'low' | 'medium' | 'high' | 'critical'> = {
  'bruteforce-success': 'high',
  'lsass-dump': 'critical',
  'encoded-powershell': 'high',
  'sudo-group-add': 'high',
  'curl-pipe-shell': 'medium',
  'bulk-egress': 'medium',
};

/** Metadata for the Detection Index catalog, keyed by engine rule id. */
export const RULE_CATALOG: Array<{
  rule_id: string;
  name: string;
  description: string;
  logic: string;
  tactic: string | null;
  technique_id: string | null;
  technique_name: string | null;
  default_severity: 'low' | 'medium' | 'high' | 'critical';
}> = DETECTION_RULES.map((r) => ({
  rule_id: r.id,
  name: r.name,
  description: r.description,
  logic: RULE_LOGIC[r.id] ?? '',
  tactic: RULE_MITRE[r.id]?.tactic ?? null,
  technique_id: RULE_MITRE[r.id]?.techniqueId ?? null,
  technique_name: RULE_MITRE[r.id]?.techniqueName ?? null,
  default_severity: RULE_SEVERITY[r.id] ?? 'medium',
}));

export function buildAlertFromDetection(
  detection: DetectionResult,
  intel: ThreatIntelRecord[],
  anomalyScore: number,
): Alert {
  const { rule, matched } = detection;
  const sample = matched[0];
  const enrichment = enrichEvents(matched, intel);
  const entities = entitiesOf(matched);
  const mitre = mapToMitre({
    eventTypes: matched.map((e) => e.event_type),
    processNames: matched.map((e) => e.process_name ?? ''),
    commands: matched.map((e) => e.command_line ?? ''),
    targetPorts: matched.map((e) => e.dest_port ?? 0),
    isWindows: sample.source_type === 'windows',
  });

  const maxHit = enrichment.iocHits.reduce<Severity | null>((acc, h) => {
    if (!acc) return h.ioc.severity;
    const order = { low: 0, medium: 1, high: 2, critical: 3 };
    return order[h.ioc.severity] > order[acc] ? h.ioc.severity : acc;
  }, null);

  const entityCount = entities.users.length + entities.hosts.length + entities.ips.length;
  const classified = classifySeverity({
    severity: 'medium',
    anomalyScore,
    intelHits: enrichment.iocHits.length,
    intelMaxSeverity: maxHit,
    entitiesAffected: entityCount,
  });

  const now = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    title: rule.name,
    description: rule.description,
    severity: classified.severity,
    status: 'open',
    detection_rule: rule.id,
    tactic: mitre?.tactic ?? null,
    technique_id: mitre?.techniqueId ?? null,
    technique_name: mitre?.techniqueName ?? null,
    confidence: Math.min(95, 40 + matched.length * 8 + (enrichment.iocHits.length ? 15 : 0)),
    anomaly_score: anomalyScore,
    risk_score: classified.score,
    entities,
    event_ids: matched.map((e) => e.id),
    analyst_notes: '',
    created_at: now,
    updated_at: now,
  };
}

export { describeAnomalyScore };
