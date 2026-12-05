/*
# Create SOC assistant schema

1. New Tables
- `security_events`: raw ingested simulated security logs (Linux + Windows).
  Columns: id (uuid pk), event_time (timestamptz), source_type ('linux'|'windows'),
  hostname, event_type (e.g. auth_failure, process_create, network_connection),
  event_code (Windows event id or Linux facility), actor_user, process_name,
  command_line, parent_process, src_ip, dest_ip, dest_port, bytes_out (bigint),
  success (boolean), raw_message (text), created_at.
- `alerts`: detections produced by the detection engine for clusters of events.
  Columns: id, title, description, severity ('low'|'medium'|'high'|'critical'),
  status ('open'|'in_progress'|'closed'), detection_rule (text),
  tactic, technique_id, technique_name (MITRE ATT&CK mapping),
  confidence (int 0-100), anomaly_score (int 0-100), risk_score (int 0-100),
  entities (jsonb: users/hosts/ips involved), event_ids (uuid[]),
  analyst_notes (text, written by the analyst), created_at, updated_at.
- `threat_intel`: IOC watchlist used for enrichment.
  Columns: id, ioc_value (text, unique), ioc_type ('ip'|'domain'|'hash'|'user_agent'),
  severity ('low'|'medium'|'high'|'critical'), source (text), description (text),
  first_seen (date).
- `alert_summaries`: cached generated incident summaries.
  Columns: id (uuid pk), alert_id (fk -> alerts, cascade), generator
  ('llm'|'rulebased'), summary (text), recommendations (jsonb array of strings),
  created_at.

2. Security
- Enable RLS on all four tables.
- This is a single-tenant, no-sign-in analyst console: policies allow
  anon + authenticated CRUD on all tables (data is intentionally shared).
- Grant SELECT/INSERT/UPDATE/DELETE to anon + authenticated, plus service_role.
*/

CREATE TABLE IF NOT EXISTS security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_time timestamptz NOT NULL DEFAULT now(),
  source_type text NOT NULL CHECK (source_type IN ('linux','windows')),
  hostname text NOT NULL,
  event_type text NOT NULL,
  event_code text,
  actor_user text,
  process_name text,
  command_line text,
  parent_process text,
  src_ip text,
  dest_ip text,
  dest_port int,
  bytes_out bigint,
  success boolean,
  raw_message text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  description text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','closed')),
  detection_rule text NOT NULL,
  tactic text,
  technique_id text,
  technique_name text,
  confidence int NOT NULL DEFAULT 50,
  anomaly_score int NOT NULL DEFAULT 0,
  risk_score int NOT NULL DEFAULT 0,
  entities jsonb NOT NULL DEFAULT '{"users":[],"hosts":[],"ips":[]}'::jsonb,
  event_ids uuid[] NOT NULL DEFAULT '{}',
  analyst_notes text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS threat_intel (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ioc_value text UNIQUE NOT NULL,
  ioc_type text NOT NULL CHECK (ioc_type IN ('ip','domain','hash','user_agent')),
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  source text NOT NULL,
  description text NOT NULL,
  first_seen date
);

CREATE TABLE IF NOT EXISTS alert_summaries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  alert_id uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  generator text NOT NULL CHECK (generator IN ('llm','rulebased')),
  summary text NOT NULL,
  recommendations jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_security_events_time ON security_events (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events (event_type);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_alert_summaries_alert ON alert_summaries (alert_id);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE threat_intel ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_summaries ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON security_events TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON alerts TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON threat_intel TO anon, authenticated;
GRANT SELECT ON alert_summaries TO anon, authenticated;
GRANT INSERT ON alert_summaries TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON security_events TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON alerts TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON threat_intel TO service_role;
GRANT SELECT, INSERT ON alert_summaries TO service_role;

DROP POLICY IF EXISTS "anon_select_security_events" ON security_events;
CREATE POLICY "anon_select_security_events" ON security_events FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_security_events" ON security_events;
CREATE POLICY "anon_insert_security_events" ON security_events FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_security_events" ON security_events;
CREATE POLICY "anon_update_security_events" ON security_events FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_security_events" ON security_events;
CREATE POLICY "anon_delete_security_events" ON security_events FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_alerts" ON alerts;
CREATE POLICY "anon_select_alerts" ON alerts FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_alerts" ON alerts;
CREATE POLICY "anon_insert_alerts" ON alerts FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_alerts" ON alerts;
CREATE POLICY "anon_update_alerts" ON alerts FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_alerts" ON alerts;
CREATE POLICY "anon_delete_alerts" ON alerts FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_threat_intel" ON threat_intel;
CREATE POLICY "anon_select_threat_intel" ON threat_intel FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_threat_intel" ON threat_intel;
CREATE POLICY "anon_insert_threat_intel" ON threat_intel FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_threat_intel" ON threat_intel;
CREATE POLICY "anon_update_threat_intel" ON threat_intel FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_threat_intel" ON threat_intel;
CREATE POLICY "anon_delete_threat_intel" ON threat_intel FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_alert_summaries" ON alert_summaries;
CREATE POLICY "anon_select_alert_summaries" ON alert_summaries FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_alert_summaries" ON alert_summaries;
CREATE POLICY "anon_insert_alert_summaries" ON alert_summaries FOR INSERT TO anon, authenticated WITH CHECK (true);
