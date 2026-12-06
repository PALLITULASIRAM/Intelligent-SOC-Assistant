import type { SecurityEvent } from './types';

/**
 * Lightweight online anomaly detector: a per-feature z-score model using
 * running means/variances (Welford-style) plus a time-burst feature.
 * This gives the "machine learning" flavor without heavy dependencies and
 * runs fully in the browser over simulated log batches.
 */

export interface AnomalyFeatures {
  eventIntervalSec: number;
  bytesOut: number;
  destPortUnusual: number; // 1 if port is nonstandard, else 0
  authFailureRatio: number;
  offHoursActivity: number; // 1 if event hour outside 08:00-19:00, else 0
}

export interface ModelStats {
  n: number;
  means: Record<string, number>;
  variances: Record<string, number>;
}

const FEATURE_KEYS: (keyof AnomalyFeatures)[] = [
  'eventIntervalSec',
  'bytesOut',
  'destPortUnusual',
  'authFailureRatio',
  'offHoursActivity',
];

export function extractFeatures(events: SecurityEvent[], prev?: SecurityEvent): AnomalyFeatures {
  const last = events[events.length - 1];
  const ts = new Date(last.event_time).getTime();
  const prevTs = prev ? new Date(prev.event_time).getTime() : ts - 300_000;
  const interval = Math.max(0, Math.min((ts - prevTs) / 1000, 3600));
  const bytes = events.reduce((s, e) => s + (e.bytes_out ?? 0), 0);
  const failures = events.filter((e) => e.success === false).length;
  const nonStandardPorts = events.some((e) => e.dest_port != null && ![80, 443, 53].includes(e.dest_port)) ? 1 : 0;
  const hour = new Date(last.event_time).getHours();
  const offHours = hour < 8 || hour >= 19 ? 1 : 0;
  return {
    eventIntervalSec: interval,
    bytesOut: Math.log10(bytes + 1),
    destPortUnusual: nonStandardPorts,
    authFailureRatio: events.length ? failures / events.length : 0,
    offHoursActivity: offHours,
  };
}

export function initStats(): ModelStats {
  return { n: 0, means: Object.fromEntries(FEATURE_KEYS.map((k) => [k, 0])), variances: Object.fromEntries(FEATURE_KEYS.map((k) => [k, 1])) };
}

export function updateStats(stats: ModelStats, f: AnomalyFeatures): void {
  stats.n += 1;
  for (const key of FEATURE_KEYS) {
    const v = f[key];
    const oldMean = stats.means[key];
    stats.means[key] = oldMean + (v - oldMean) / stats.n;
    stats.variances[key] = stats.n > 1
      ? ((stats.n - 1) * stats.variances[key] + (v - stats.means[key]) * (v - oldMean)) / stats.n
      : 1;
  }
}

/** Returns a 0-100 anomaly score using Mahalanobis-style z-score aggregation. */
export function scoreAnomaly(stats: ModelStats, f: AnomalyFeatures): number {
  if (stats.n < 5) return 20; // not enough history yet
  let total = 0;
  let count = 0;
  for (const key of FEATURE_KEYS) {
    const std = Math.sqrt(stats.variances[key]) || 1e-6;
    const z = Math.abs((f[key] - stats.means[key]) / std);
    total += Math.min(z, 6); // clip outliers to keep the score stable
    count += 1;
  }
  const avgZ = total / count;
  return Math.round(Math.min(100, (avgZ / 4) * 100));
}
