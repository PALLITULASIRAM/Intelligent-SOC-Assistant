/*
# Incident workflow upgrade: simplified statuses, analyst notes, export logging

1. Modified Tables
- `incidents`
  - Status values simplified to the analyst workflow: 'open', 'investigating',
    'resolved' (previously 'new', 'investigating', 'contained', 'resolved').
  - Existing rows migrated: 'new' -> 'open', 'contained' -> 'investigating'.
  - New column `analyst_notes` (text, default '') for the analyst's running
    conclusions on the incident, editable in the incident view.
- `incident_updates`
  - New journal kind 'exported' so PDF report exports are recorded in the
    append-only audit trail.

2. Security
- No policy changes; existing RLS policies and grants remain in effect.
*/

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analyst_notes text NOT NULL DEFAULT '';

ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
UPDATE incidents SET status = 'open' WHERE status = 'new';
UPDATE incidents SET status = 'investigating' WHERE status = 'contained';
ALTER TABLE incidents ADD CONSTRAINT incidents_status_check
  CHECK (status IN ('open', 'investigating', 'resolved'));

ALTER TABLE incident_updates DROP CONSTRAINT IF EXISTS incident_updates_kind_check;
ALTER TABLE incident_updates ADD CONSTRAINT incident_updates_kind_check
  CHECK (kind IN ('created', 'status_change', 'note', 'alert_linked', 'exported'));
