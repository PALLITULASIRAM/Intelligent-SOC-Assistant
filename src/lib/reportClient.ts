import { generateRuleBasedSummary } from './summarizer';
import type { Alert, AlertSummary, SecurityEvent } from './types';
import { SUPABASE_URL, SUPABASE_ANON_KEY, supabase } from './supabase';

/**
 * Tries the summarize edge function (which uses an LLM when a key is
 * configured server-side). Falls back to the deterministic report generator.
 */
export async function generateIncidentReport(alert: Alert, events: SecurityEvent[]): Promise<AlertSummary> {
  try {
    const res = await fetch(`${SUPABASE_URL}/functions/v1/summarize-incident`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${SUPABASE_ANON_KEY}`,
      },
      body: JSON.stringify({
        alert: {
          title: alert.title,
          severity: alert.severity,
          risk_score: alert.risk_score,
          anomaly_score: alert.anomaly_score,
          confidence: alert.confidence,
          technique_id: alert.technique_id,
          technique_name: alert.technique_name,
          tactic: alert.tactic,
          entities: alert.entities,
          detection_rule: alert.detection_rule,
        },
        events: events.slice(0, 25).map((e) => ({
          time: e.event_time,
          host: e.hostname,
          type: e.event_type,
          user: e.actor_user,
          command: e.command_line,
          dest: e.dest_ip,
          port: e.dest_port,
          bytes: e.bytes_out,
          success: e.success,
          raw: e.raw_message,
        })),
      }),
    });
    if (res.ok) {
      const body = await res.json();
      if (body && typeof body.summary === 'string' && Array.isArray(body.recommendations)) {
        return {
          id: crypto.randomUUID(),
          alert_id: alert.id,
          generator: body.generator === 'llm' ? 'llm' : 'rulebased',
          summary: body.summary,
          recommendations: body.recommendations,
          created_at: new Date().toISOString(),
        };
      }
    }
  } catch {
    // network or function error — fall through to local generator
  }
  return generateRuleBasedSummary(alert, events);
}

export async function saveReport(report: AlertSummary): Promise<void> {
  const { error } = await supabase.from('alert_summaries').insert({
    alert_id: report.alert_id,
    generator: report.generator,
    summary: report.summary,
    recommendations: report.recommendations,
  });
  if (error) throw new Error(error.message);
}
