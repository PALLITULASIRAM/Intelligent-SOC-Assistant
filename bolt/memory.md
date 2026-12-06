# Project memory

## Product intent & audience

- Security operations / SIEM-style platform: ingests events, runs a detection engine over a rule catalog, surfaces alerts, and manages incident response.
- Audience: SOC analysts — workflows assume triage, investigation, handover, and audit/compliance needs.
- Core capabilities: six-rule detection engine, Alerts list, Detection Index, Incident workflow (statuses, analyst notes, timeline), AI-generated incident reports, and PDF export of incident journals/reports for offline reporting and compliance.

## Brand personality & voice

- Professional, precise, audit-oriented tone; wording emphasizes traceability and analyst control ("tracked lifecycle", "append-only activity journal").

## Visual design & UX direction

- Multi-tab navigation: Detections and Incidents tabs alongside Alerts.
- Detection Index: searchable rule catalog showing logic, MITRE ATT&CK technique, default severity, lifetime fire count, last-fired timestamp, enable/disable toggle.
- Incidents: case-opening from Alerts (multi-select → title + assignee); inherits highest severity, merges entities (accounts, hosts, IPs) into scope.
- Incident detail: status flow **open → investigating → resolved** (resolved requires summary); dedicated Analyst Notes panel separate from the timestamped journal; visual Timeline with color-coded entries (opened, status change, alert linked, note, PDF export), author + timestamp, inline entry creation.
- PDF export buttons per incident: "Export Journal PDF" (header + timeline) and "Export Full Report PDF" (notes, linked alerts with ATT&CK/risk, raw events, threat-intel matches, AI summary, no-automated-response statement). Export rendered as styled HTML opened via the browser print dialog ("Save as PDF") — fully offline, no PDF library.
- Tailwind CSS + lucide-react icons are the established UI stack.

## Decisions, constraints & rationale

- Module constants must be declared before use (rule-catalog constant ordering once crashed the app) — keep lookup constants above `RULE_CATALOG`.
- Rule sync uses an upsert/skip pattern to avoid duplicate-key errors; sync is additionally best-effort — a transient sync failure must never block page load (existing stored rules are shown regardless).
- Disabled rules are skipped at next scan; engine persists fire counts per rule.
- Incident status flow open → investigating → resolved is enforced at the database level (exactly three workflow states); the one pre-existing incident migrated cleanly to "investigating".
- Platform deliberately never performs containment actions; incidents track investigation only — PDF reports state no automated response was taken.
- Activity journal/timeline is append-only for handover/audit; PDF exports are themselves logged as timeline events for compliance traceability.
- AI reporting is an edge function (LLM keys + fallback built-in engine); redeploying requires touching the function source when the deploy tool sees no changes.
- PDF export chosen as browser-print HTML over adding jsPDF or similar, honoring the no-extra-dependencies rule in `.bolt/prompt`.
- Stack per `.bolt/prompt` (Vite/React, JSX, Tailwind, lucide-react, `@/` alias).

## Open questions & assumptions

- Only six detection rules exist; rule set may expand.
- Assignee handling appears free-form (no user/role management observed).
- Entity merging scope (accounts/hosts/IPs) assumed sufficient for incident correlation.
- Browser-print PDF flow assumed acceptable for compliance needs; a true server-side PDF generator may be requested later.