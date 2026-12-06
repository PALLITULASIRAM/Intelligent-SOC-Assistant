<div align="center">

#  AI-Powered SOC Assistant

Security monitoring, threat detection, and AI-assisted incident investigation in one analyst dashboard.


</div>

---

## Overview

Security teams deal with large volumes of logs and alerts, and manually correlating them is slow. This project is a Security Operations Center (SOC) platform that ingests simulated Linux and Windows security events, detects suspicious behavior, enriches findings with threat intelligence, maps them to **MITRE ATT&CK**, and uses **LLMs** to generate incident briefings with recommended investigation steps.

It follows a human-in-the-loop model: the platform assists analysts with detection and investigation, and never executes containment or remediation on its own.

<!-- Add 2-3 screenshots here, for example:
![Dashboard](docs/screenshots/dashboard.png)
![Alert Detail](docs/screenshots/alert-detail.png)
![Incident Timeline](docs/screenshots/incident.png)
-->

## Highlights

- Rule-based detection for six attack scenarios, each mapped to a MITRE ATT&CK technique
- Statistical anomaly scoring (0–100) using z-scores with Welford-style online statistics
- Threat intelligence enrichment against a managed IOC watchlist (IPs, domains, hashes, user agents)
- AI incident summaries via OpenAI GPT-4o-mini or Anthropic Claude 3.5 Haiku, with a deterministic rule-based fallback
- Full incident workflow: create cases, link alerts, assign, track status, add analyst notes, and export reports to PDF

## Features

| Area | Capabilities |
|---|---|
| Dashboard | Event and alert statistics, severity breakdown, threat intel overview |
| Event Stream | Simulated Linux/Windows logs (authentication, process, network), search and OS filtering, batch ingestion |
| Detection Engine | Six built-in rules, enable/disable controls, execution stats, last-fired timestamps |
| Anomaly Detection | Behavioral features: event frequency, outbound volume, unusual ports, auth-failure ratio, off-hours activity |
| Threat Intel | IOC watchlist with add/remove, severity classification, automatic event matching |
| Alerts | Severity and status views, correlated events, IOC matches, analyst notes, generated reports |
| Incidents | Alert linking, analyst assignment, Open / Investigating / Resolved states, append-only activity journal, PDF export |
| Playbook | Triage, investigation and hunting, escalation, documentation and reporting |

### Detection Rules

| Rule | What it detects | MITRE ATT&CK |
|---|---|---|
| Brute-Force Authentication | Repeated failed logins followed by a success from the same source IP within a time window | T1110 |
| LSASS Credential Dumping | Suspicious LSASS memory access and MiniDump activity | T1003.001 |
| Encoded PowerShell Execution | Hidden or encoded PowerShell commands | T1059.001 |
| Privilege Escalation | Changes to privileged groups such as sudo or administrators | T1098 |
| Remote Script Execution | `curl`/`wget` output piped directly into a shell | T1059.004 |
| Data Exfiltration | Outbound transfers over 50 MB to external IPs | T1041 |

### Incident Workflow

- Case creation from alerts: select related alerts, set a title and assignee. The incident inherits the highest severity and merges affected users, hosts, and IPs.
- Enforced lifecycle: `open → investigating → resolved`, with a resolution summary required to close. Enforced at the database level.
- Audit-friendly timeline: append-only journal of opened, status change, alert linked, note, and export events with author and timestamp.
- PDF export: a Journal PDF (header and timeline) or a Full Report PDF (notes, linked alerts, raw events, IOC matches, AI summary). Generated through the browser print dialog with no extra PDF library, and each export is logged to the timeline.

## Architecture

```mermaid
flowchart TD
    A[Simulated Linux / Windows Logs] --> B[Event Ingestion & Processing]
    B --> C[Rule-Based Detection]
    B --> D[Anomaly Scoring]
    C --> E[Threat Enrichment]
    D --> E
    E --> F[IOC Matching]
    E --> G[MITRE ATT&CK Mapping]
    F --> H[Risk Assessment]
    G --> H
    H --> I[Alert Generation]
    I --> J[Supabase Edge Function]
    J --> K[OpenAI / Anthropic LLM]
    J --> L[Rule-Based Fallback]
    I --> M[(Supabase PostgreSQL)]
    K --> M
    L --> M
    M --> N[SOC Dashboard]
    N --> O[Alert & Incident Management]
```

## Tech Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind CSS, Lucide React |
| Backend | Supabase, PostgreSQL, Supabase Edge Functions (Deno) |
| AI | OpenAI GPT-4o-mini, Anthropic Claude 3.5 Haiku, prompt engineering |
| Security | SIEM-style detection, anomaly detection, IOC enrichment, MITRE ATT&CK, incident response |

## Project Structure

```text
AI-Powered-SOC-Assistant/
├── src/
│   ├── components/        # Shared UI components
│   ├── lib/               # Detection, anomaly, enrichment, MITRE mapping, log generator,
│   │                      # summarizer, PDF export, workflow logic
│   ├── views/             # Dashboard, Alerts, Incidents, Detection Rules,
│   │                      # Event Stream, Threat Intel, Playbook
│   ├── App.tsx
│   └── main.tsx
├── supabase/
│   ├── functions/summarize-incident/   # LLM summarization Edge Function
│   └── migrations/                     # Database schema and seed data
├── .env.example
└── package.json
```

## Getting Started

### Prerequisites

- Node.js 18+ and npm
- A Supabase account
- An OpenAI or Anthropic API key (optional, for LLM-generated reports)

### Installation

```bash
git clone https://github.com/PALLITULASIRAM/AI-Powered-SOC-Assistant.git
cd AI-Powered-SOC-Assistant
npm install
```

### Configuration

1. Create a `.env` file in the project root (or copy `.env.example`):

   ```env
   VITE_SUPABASE_URL=your_supabase_project_url
   VITE_SUPABASE_ANON_KEY=your_supabase_anon_key
   ```

2. In the Supabase SQL Editor, run the files in `supabase/migrations/` in chronological order. This creates the `security_events`, `alerts`, `threat_intel`, `alert_summaries`, `detection_rules`, `incidents`, and `incident_updates` tables and seeds the IOC watchlist.

3. (Optional) Enable AI summaries by storing a provider key as a server-side secret and deploying the Edge Function:

   ```bash
   supabase secrets set OPENAI_API_KEY=your_openai_api_key
   # or
   supabase secrets set ANTHROPIC_API_KEY=your_anthropic_api_key

   supabase login
   supabase link --project-ref YOUR_PROJECT_REF
   supabase functions deploy summarize-incident
   ```

   Without a provider key, the app falls back to a built-in rule-based summarizer.

### Run

```bash
npm run dev
```

Open `http://localhost:5173`.

### Scripts

| Command | Description |
|---|---|
| `npm run dev` | Start the development server |
| `npm run build` | Create a production build |
| `npm run preview` | Preview the production build |
| `npm run lint` | Run ESLint |
| `npm run typecheck` | Run the TypeScript type check |

## How It Works

1. Generate simulated Linux and Windows security events
2. Detect suspicious patterns with predefined rules
3. Score behavior using running statistical means and variances
4. Enrich events by matching IPs, domains, and hashes against the IOC watchlist
5. Map activity to MITRE ATT&CK techniques and tactics
6. Classify risk from anomaly scores, intel matches, and affected entities
7. Summarize with an LLM (or the rule-based fallback), including investigation recommendations
8. Investigate by reviewing alerts, managing incidents, and documenting findings

## Security Notes

- API keys are stored as server-side Supabase secrets and never exposed to the frontend.
- AI-generated reports are investigative aids and must be validated by an analyst.
- The current database policies allow broad anonymous access for a single-tenant demo console. **Do not deploy publicly** without adding authentication, authorization, and Row Level Security.
- Never commit `.env` files or API keys.

## Scope and Limitations

- Events are simulated by an internal log generator, not collected from real endpoints.
- Detection uses predefined TypeScript rules, not a production SIEM correlation engine.
- Anomaly detection is lightweight statistical scoring, not a trained ML model.
- MITRE mapping is based on keyword and event-pattern matching.
- Threat intel comes from a local watchlist, not live feeds.

## Roadmap

- [ ] Real Syslog and Windows Event Log ingestion
- [ ] Integrations with Wazuh, Splunk, and Elastic Security
- [ ] Trained ML models for anomaly detection
- [ ] VirusTotal and AbuseIPDB enrichment
- [ ] RAG-based security knowledge retrieval
- [ ] Role-based access control and multi-tenancy
- [ ] Cross-host alert correlation
- [ ] Automated tests and CI/CD
- [ ] Expanded MITRE ATT&CK coverage

## What This Project Demonstrates

- SOC workflows: monitoring, triage, investigation, and incident response
- Detection engineering with MITRE ATT&CK alignment
- Statistical anomaly detection and threat intelligence enrichment
- LLM integration with graceful fallback and server-side key handling
- Full-stack development with React, TypeScript, and Supabase

## Disclaimer

This project is for educational and demonstration purposes. All security events are simulated, and detection results or AI-generated reports should not be treated as definitive evidence of malicious activity. The platform performs no automated containment, IP blocking, process termination, or file deletion.

## Author

PALLI TULASIRAM

Software Engineer | Python • Cybersecurity • IEEE Published Researcher

[GitHub](https://github.com/PALLITULASIRAM) · [LinkedIn](https://linkedin.com/in/tulasi-ram-54029a24b)
