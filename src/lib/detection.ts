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

export function runDetections(events: SecurityEvent[], intel: ThreatIntelRecord[]): DetectionResult[] {
  const results: DetectionResult[] = [];
  for (const rule of DETECTION_RULES) {
    const matched = rule.match(events);
    if (matched && matched.length > 0) results.push({ rule, matched });
  }
  return results;
}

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
