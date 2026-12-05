import type { EnrichmentResult, IocHit, SecurityEvent, ThreatIntelRecord, IocType } from './types';

const PRIVATE_IP = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/;
const HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{64}$/i;

export function classifyIocType(value: string): IocType | null {
  const v = value.trim().toLowerCase();
  if (HASH_RE.test(v)) return 'hash';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return 'ip';
  if (/^https?:\/\//.test(v)) return 'domain';
  if (v.includes('/')) return 'user_agent';
  if (v.includes('.')) return 'domain';
  return null;
}

function extractIocCandidates(event: SecurityEvent): { value: string; field: string }[] {
  const out: { value: string; field: string }[] = [];
  if (event.src_ip) out.push({ value: event.src_ip, field: 'src_ip' });
  if (event.dest_ip) out.push({ value: event.dest_ip, field: 'dest_ip' });
  const cl = event.command_line ?? '';
  const domainMatches = cl.match(/\b(?:https?:\/\/)?([a-z0-9-]+\.(?:com|net|io|org|xyz))\b/gi) ?? [];
  for (const d of domainMatches) out.push({ value: d.replace(/^https?:\/\//, '').toLowerCase(), field: 'command_line' });
  const hashMatches = cl.match(/\b[a-f0-9]{64}\b|\b[a-f0-9]{32}\b/gi) ?? [];
  for (const h of hashMatches) out.push({ value: h.toLowerCase(), field: 'command_line' });
  return out;
}

export function enrichEvents(events: SecurityEvent[], intel: ThreatIntelRecord[]): EnrichmentResult {
  const byValue = new Map<string, ThreatIntelRecord>();
  for (const rec of intel) byValue.set(rec.ioc_value.toLowerCase(), rec);

  const hits = new Map<string, IocHit>();
  for (const ev of events) {
    for (const { value, field } of extractIocCandidates(ev)) {
      const rec = byValue.get(value.toLowerCase());
      if (!rec) continue;
      const existing = hits.get(rec.ioc_value);
      if (existing) {
        if (!existing.matchedFields.includes(field)) existing.matchedFields.push(field);
      } else {
        hits.set(rec.ioc_value, { ioc: rec, matchedFields: [field] });
      }
    }
  }
  return { iocHits: [...hits.values()] };
}

export function summarizeEnrichment(result: EnrichmentResult): string {
  if (result.iocHits.length === 0) return 'No threat intelligence matches found for this alert.';
  return result.iocHits
    .map((h) => `${h.ioc.ioc_value} [${h.ioc.severity}] — ${h.ioc.source}: ${h.ioc.description} (matched: ${h.matchedFields.join(', ')})`)
    .join('\n');
}

export function isInternalIp(ip: string): boolean {
  return PRIVATE_IP.test(ip);
}
