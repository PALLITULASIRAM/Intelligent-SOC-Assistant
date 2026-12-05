# AI-Powered SOC Assistant - Intelligent Security Monitoring, Threat Detection & Incident Investigation Platform

An AI-assisted security operations platform that turns raw security logs into prioritized, explained, and investigation-ready incidents.

Security analysts spend much of their time triaging noisy alerts and writing incident reports by hand. This project combines rule-based detection, statistical anomaly scoring, threat intelligence, and LLMs to cut that effort. It surfaces the alerts that matter, maps them to MITRE ATT&CK, and drafts plain-language summaries with recommended next steps.

> Built and tested on simulated Linux and Windows logs for demonstration purposes.

## What It Does

- Detects threats across simulated Linux and Windows logs: brute-force logins, credential dumping, suspicious PowerShell execution, privilege escalation, and unusual outbound data transfers
- Scores anomalies by comparing activity against a baseline, alongside pattern-based rules
- Enriches alerts by checking IPs, domains, and file hashes against a managed threat intelligence list
- Maps detections to MITRE ATT&CK tactics and techniques
- Assists investigation with LLM-generated incident summaries, event correlation, and suggested response steps
- Prioritizes work through a dashboard with a live-style event feed, severity-ranked alerts, and incident workflow

## How It Works

```
Logs -> Normalization -> Detection (rules + anomaly scoring)
     -> Threat Intel Enrichment -> MITRE ATT&CK Mapping
     -> PostgreSQL -> LLM Summaries -> Analyst Dashboard
```

1. Events are normalized into a common format.
2. Rules and anomaly scoring flag suspicious activity.
3. Alerts are enriched with threat intelligence and ATT&CK techniques.
4. Related alerts are grouped into incidents.
5. The LLM drafts a summary and next steps, which the analyst reviews.

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | React.js, TypeScript, Vite, Tailwind CSS |
| Backend | Supabase, PostgreSQL |
| AI | OpenAI API, Anthropic API |
| Security Framework | MITRE ATT&CK |

## Getting Started

```bash
git clone https://github.com/<username>/<repo>.git
cd <repo>
npm install
npm run dev
```

Create a `.env` file:

```env
VITE_SUPABASE_URL=your_supabase_url
VITE_SUPABASE_ANON_KEY=your_supabase_anon_key
```

LLM API keys are stored as server-side secrets and are never exposed in frontend code.

## Design Decisions

- Hybrid detection: rules give predictable results, and anomaly scoring catches what rules miss.
- Human in the loop: LLM output is a suggestion for analysts, not an automated action.
- Secure by default: row-level security on database tables and secrets kept off the client.

## Limitations

- Runs on simulated data, not live production logs
- Detection logic is simplified for demonstration
- LLM summaries can be wrong and need analyst review

## Roadmap

- Ingest real log sources (syslog, Windows Event Forwarding)
- Analyst feedback on true and false positives
- Measure detection quality with precision and recall
- Response playbooks with human approval

## Author

Palli Tulasiram | [LinkedIn](https://linkedin.com/in/tulasi-ram-54029a24b) | [GitHub](https://github.com/PALLITULASIRAM)
