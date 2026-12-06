/*
# Add detection rules catalog and incident workflow tables

1. New Tables
- `detection_rules`: the detection catalog (Detection Index). One row per rule.
  Columns: id (uuid pk), rule_id (text, unique — matches the engine's rule key),
  name, description, logic (plain-English match logic), tactic, technique_id,
  technique_name, default_severity, enabled (boolean, default true),
  times_fired (int, default 0), last_fired_at (timestamptz), created_at.
- `incidents`: analyst-managed incident cases that one or more alerts roll up to.
  Columns: id, title, description, severity, status ('new'|'investigating'|'contained'|'resolved'),
  assignee (text), alert_ids (uuid[]), entities (jsonb), resolved_reason (text),
  created_at, updated_at.
- `incident_updates`: append-only activity journal per incident.
  Columns: id, incident_id (fk -> incidents, cascade), author, kind
  ('created'|'status_change'|'note'|'alert_linked'), message, created_at.

2. Security
- Enable RLS on all three tables.
- Single-tenant no-auth console: anon + authenticated CRUD policies.
- Grants to anon, authenticated, service_role.
*/

CREATE TABLE IF NOT EXISTS detection_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  rule_id text UNIQUE NOT NULL,
  name text NOT NULL,
  description text NOT NULL,
  logic text NOT NULL DEFAULT '',
  tactic text,
  technique_id text,
  technique_name text,
  default_severity text NOT NULL DEFAULT 'medium' CHECK (default_severity IN ('low','medium','high','critical')),
  enabled boolean NOT NULL DEFAULT true,
  times_fired int NOT NULL DEFAULT 0,
  last_fired_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status text NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','contained','resolved')),
  assignee text NOT NULL DEFAULT '',
  alert_ids uuid[] NOT NULL DEFAULT '{}',
  entities jsonb NOT NULL DEFAULT '{"users":[],"hosts":[],"ips":[]}'::jsonb,
  resolved_reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS incident_updates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  author text NOT NULL DEFAULT 'analyst',
  kind text NOT NULL CHECK (kind IN ('created','status_change','note','alert_linked')),
  message text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incident_updates_incident ON incident_updates (incident_id);
CREATE INDEX IF NOT EXISTS idx_detection_rules_enabled ON detection_rules (enabled);

ALTER TABLE detection_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_updates ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON detection_rules TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON incidents TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON incident_updates TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON detection_rules TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON incidents TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON incident_updates TO service_role;

DROP POLICY IF EXISTS "anon_select_detection_rules" ON detection_rules;
CREATE POLICY "anon_select_detection_rules" ON detection_rules FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_detection_rules" ON detection_rules;
CREATE POLICY "anon_insert_detection_rules" ON detection_rules FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_detection_rules" ON detection_rules;
CREATE POLICY "anon_update_detection_rules" ON detection_rules FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_detection_rules" ON detection_rules;
CREATE POLICY "anon_delete_detection_rules" ON detection_rules FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_incidents" ON incidents;
CREATE POLICY "anon_select_incidents" ON incidents FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_incidents" ON incidents;
CREATE POLICY "anon_insert_incidents" ON incidents FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_incidents" ON incidents;
CREATE POLICY "anon_update_incidents" ON incidents FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_incidents" ON incidents;
CREATE POLICY "anon_delete_incidents" ON incidents FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_incident_updates" ON incident_updates;
CREATE POLICY "anon_select_incident_updates" ON incident_updates FOR SELECT TO anon, authenticated USING (true);
DROP POLICY IF EXISTS "anon_insert_incident_updates" ON incident_updates;
CREATE POLICY "anon_insert_incident_updates" ON incident_updates FOR INSERT TO anon, authenticated WITH CHECK (true);
DROP POLICY IF EXISTS "anon_update_incident_updates" ON incident_updates;
CREATE POLICY "anon_update_incident_updates" ON incident_updates FOR UPDATE TO anon, authenticated USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS "anon_delete_incident_updates" ON incident_updates;
CREATE POLICY "anon_delete_incident_updates" ON incident_updates FOR DELETE TO anon, authenticated USING (true);
