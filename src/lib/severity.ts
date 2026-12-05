import type { SecurityEvent, Severity } from './types';
import { SEVERITY_ORDER } from './types';

export interface SeverityInput {
  severity: Severity;
  anomalyScore: number; // 0-100
  intelHits: number;
  intelMaxSeverity: Severity | null;
  entitiesAffected: number;
}

const WEIGHTS = {
  base: 25,
  anomaly: 0.45,
  intel: 18,
  entity: 6,
};

export function classifySeverity(input: SeverityInput): { severity: Severity; score: number } {
  let score = WEIGHTS.base;
  score += (input.anomalyScore / 100) * WEIGHTS.anomaly * 100 * 0.5; // up to ~22.5
  if (input.intelHits > 0) score += WEIGHTS.intel;
  if (input.intelMaxSeverity === 'critical') score += 12;
  else if (input.intelMaxSeverity === 'high') score += 8;
  score += Math.min(input.entitiesAffected, 3) * WEIGHTS.entity;

  const intelBoost = input.intelMaxSeverity === 'critical' ? 1 : 0;
  if (intelBoost && input.anomalyScore >= 55) score += 10;

  const rounded = Math.round(Math.min(100, Math.max(0, score)));
  let severity: Severity = 'low';
  if (rounded >= 80) severity = 'critical';
  else if (rounded >= 60) severity = 'high';
  else if (rounded >= 35) severity = 'medium';

  // Never downgrade below the intel-implied severity by more than one notch.
  if (input.intelMaxSeverity === 'critical' && SEVERITY_ORDER[severity] < SEVERITY_ORDER.high) {
    severity = 'high';
  }
  return { severity, score: rounded };
}

export function severityFromEventVolumes(eventCount: number): Severity {
  if (eventCount >= 12) return 'high';
  if (eventCount >= 6) return 'medium';
  return 'low';
}

export function describeAnomalyScore(events: SecurityEvent[], baselineRate: number): number {
  // Simple heuristic blend: unusual event-type mix + volume burst.
  const typeCounts = new Map<string, number>();
  for (const e of events) typeCounts.set(e.event_type, (typeCounts.get(e.event_type) ?? 0) + 1);
  const failureRatio =
    (typeCounts.get('auth_failure') ?? 0) + (typeCounts.get('logon_failure') ?? 0);
  const unusual =
    failureRatio / Math.max(events.length, 1) * 55 +
    Math.min(events.length / 8, 1) * 25 +
    baselineRate * 20;
  return Math.round(Math.min(100, unusual));
}
