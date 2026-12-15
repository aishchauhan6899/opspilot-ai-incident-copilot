# OpsPilot — AI Incident Triage Copilot

OpsPilot is a portfolio-grade incident analysis app for technical support and production operations teams. It turns application logs into a structured triage report with severity, evidence, likely causes, relevant runbooks, recommended checks, and a customer-facing update.

> **Important:** OpsPilot is a decision-support prototype. It does not prove root cause, execute remediation, or replace an engineer's judgment. Findings are hypotheses grounded in the supplied log patterns and local runbook content.

## Why this project matters

Senior support engineers routinely correlate logs, assess impact, prioritize incidents, search runbooks, and communicate clearly with customers and engineering teams. OpsPilot demonstrates how automation and AI-assisted workflows can reduce repetitive triage work while keeping evidence and human review visible.

## Features

- Upload `.log` / `.txt` files or paste logs directly.
- Detect common production patterns: HTTP 5xx, timeouts, authentication failures, database connection errors, rate limits, and webhook delivery failures.
- Assign a suggested priority (P1–P4) using transparent rules.
- Extract timestamps, error lines, request IDs, and HTTP status codes where present.
- Match local troubleshooting runbooks using TF-IDF similarity.
- Generate a structured incident summary and customer update.
- Export the report as JSON.
- Includes sample logs and unit tests.
- Works locally without an external AI API key.

## Quick start

### 1. Create an environment

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the app

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit.

## Example input

Try `sample_data/payment_api_timeout.log` or paste:

```text
2026-12-14T10:21:33Z ERROR payment-service request_id=req-8472 HTTP 504 Gateway Timeout upstream payment-provider timed out after 30s
2026-12-14T10:21:34Z WARN payment-service retry attempt=1 request_id=req-8472
2026-12-14T10:21:35Z ERROR webhook-service delivery failed status=500 event_id=evt-2931
```

## How the analysis works

1. **Parsing:** extracts log lines, timestamps, HTTP codes, request IDs, and recognized error patterns.
2. **Prioritization:** transparent rules estimate severity based on signals such as 5xx errors, payment failures, authentication failures, and timeouts.
3. **Runbook retrieval:** TF-IDF vectorization ranks the local Markdown runbooks against the incident evidence. No data leaves the machine.
4. **Report generation:** creates a structured incident report with evidence, hypotheses, recommended checks, and a draft customer update.

The current implementation uses deterministic pattern analysis and local retrieval. This makes the project reproducible and safe to demo. A production extension could connect a hosted LLM for grounded summarization, with redaction, access controls, evaluation, and human approval.

## Project structure

```text
opspilot-ai-incident-copilot/
├── app.py
├── incident_engine.py
├── requirements.txt
├── Dockerfile
├── .gitignore
├── .env.example
├── runbooks/
│   ├── api_5xx.md
│   ├── database_connectivity.md
│   ├── webhook_delivery.md
│   └── authentication.md
├── sample_data/
│   ├── payment_api_timeout.log
│   ├── database_connection.log
│   └── webhook_failure.log
└── tests/
    └── test_incident_engine.py
```

## Tests

```bash
pytest -q
```

## Docker

```bash
docker build -t opspilot .
docker run --rm -p 8501:8501 opspilot
```

## Suggested GitHub repository description

**AI-assisted incident triage for technical support and SRE teams — log analysis, severity suggestions, runbook retrieval, and customer-ready incident reports.**

Suggested topics: `incident-management` `ai-for-ops` `technical-support` `observability` `log-analysis` `python` `streamlit` `sre` `runbook-automation`

## Roadmap

- [ ] Add structured JSON log ingestion.
- [ ] Add PII / secret redaction before any external model call.
- [ ] Add optional LLM summarization grounded only in retrieved log evidence and runbooks.
- [ ] Add incident history and trend analysis.
- [ ] Add integrations with Jira / ServiceNow / Slack through approved APIs.
- [ ] Add evaluation cases to measure severity and retrieval quality.

## Responsible use

Do not upload production logs containing credentials, tokens, personal data, customer identifiers, or confidential business information. Use sanitized data. Recommendations are hypotheses and must be validated before action.
