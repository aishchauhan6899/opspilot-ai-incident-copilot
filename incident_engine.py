"""Transparent, local incident analysis primitives for OpsPilot."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

PATTERNS = {
    "http_5xx": re.compile(r"\bHTTP\s*5\d\d\b|\bstatus[=: ]+5\d\d\b|\b5\d\d\s+(?:server error|gateway)\b", re.I),
    "timeout": re.compile(r"\btimeout\b|\btimed out\b|\bdeadline exceeded\b", re.I),
    "database": re.compile(r"database|postgres|mysql|mongodb|connection pool|too many connections", re.I),
    "webhook": re.compile(r"webhook|event delivery|delivery failed", re.I),
    "auth": re.compile(r"\b401\b|\b403\b|unauthori[sz]ed|forbidden|invalid token|authentication failed", re.I),
    "rate_limit": re.compile(r"\b429\b|rate.?limit|too many requests", re.I),
    "payment": re.compile(r"payment|checkout|transaction|billing", re.I),
}

RUNBOOKS = {
    "api_5xx.md": ["HTTP 5xx", "gateway", "upstream", "service unavailable", "server error", "timeout", "latency"],
    "database_connectivity.md": ["database", "postgres", "mysql", "connection pool", "connection refused", "too many connections"],
    "webhook_delivery.md": ["webhook", "event delivery", "retry", "delivery failed", "callback", "signature"],
    "authentication.md": ["401", "403", "unauthorized", "forbidden", "token", "authentication", "permission"],
}

CAUSES = {
    "http_5xx": "An upstream service or application component may be failing or returning server errors.",
    "timeout": "A dependency may be slow/unavailable, or the service may be experiencing resource saturation.",
    "database": "Database reachability, connection-pool exhaustion, or database-side load may be involved.",
    "webhook": "The receiver may be unavailable, rejecting requests, or failing signature / payload validation.",
    "auth": "Credentials, token expiry, scopes, or authorization policy may have changed.",
    "rate_limit": "A provider or API rate limit may have been reached.",
    "payment": "A payment-path dependency may be affected; verify transaction state before retrying to avoid duplicates.",
}

CHECKS = {
    "http_5xx": ["Check service health and error rate around the first failure.", "Correlate request IDs across gateway and upstream service logs.", "Check recent deployments, dependency health, and saturation metrics."],
    "timeout": ["Compare latency with the service's normal baseline.", "Check upstream dependency health, network errors, and retry volume.", "Review timeout and retry settings; avoid increasing them without evidence."],
    "database": ["Check database availability, connection count, and pool saturation.", "Review recent schema, credential, network, or configuration changes.", "Inspect slow queries and database resource utilization."],
    "webhook": ["Inspect the receiver response code and delivery attempt history.", "Verify endpoint reachability, signature validation, and payload compatibility.", "Use the event ID to check whether the receiver processed the event before replaying it."],
    "auth": ["Verify token expiry, issuer, audience, scopes, and service-account permissions.", "Check recent credential rotation and authorization-policy changes.", "Confirm the failure is not limited to one user, tenant, or endpoint."],
    "rate_limit": ["Check provider rate-limit headers and quota dashboards.", "Review request bursts, concurrency, and retry behavior.", "Use bounded exponential backoff and respect Retry-After when present."],
    "payment": ["Verify transaction status with the payment provider before retrying.", "Correlate payment, order, and idempotency identifiers.", "Check provider status and recent payment integration changes."],
}

def _extract_matches(pattern: re.Pattern[str], text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if pattern.search(line)]

def analyze_incident(log_text: str, runbook_dir: str | Path | None = None) -> dict[str, Any]:
    """Analyze supplied log text and return an evidence-led triage report."""
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    detected = {name: _extract_matches(pattern, log_text) for name, pattern in PATTERNS.items()}
    detected = {name: matches for name, matches in detected.items() if matches}

    evidence = []
    for category, matches in detected.items():
        evidence.extend({"category": category, "line": line} for line in matches[:5])

    codes = sorted(set(re.findall(r"\b(?:HTTP\s*)?([45]\d\d)\b", log_text)))
    request_ids = sorted(set(re.findall(r"\b(?:request_id|requestId|correlation_id)[=: ]+([A-Za-z0-9._-]+)", log_text, re.I)))
    timestamps = re.findall(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", log_text)

    # Transparent prioritization heuristic. This is a suggestion, not an SLA determination.
    if ("payment" in detected and ("http_5xx" in detected or "timeout" in detected)) or len(detected.get("http_5xx", [])) >= 3:
        priority = "P1"
        rationale = "Payment-path failures or repeated server errors were detected; assess customer and transaction impact immediately."
    elif "http_5xx" in detected or "database" in detected or "timeout" in detected:
        priority = "P2"
        rationale = "A service-side failure, dependency issue, or timeout pattern was detected."
    elif "auth" in detected or "rate_limit" in detected or "webhook" in detected:
        priority = "P3"
        rationale = "A scoped integration, access, or throttling issue was detected; validate affected users and workflows."
    elif detected:
        priority = "P3"
        rationale = "Recognized operational signals were found; confirm scope and business impact."
    else:
        priority = "P4"
        rationale = "No known high-signal patterns were detected. Review the raw logs and add domain-specific rules if needed."

    likely_causes = [CAUSES[key] for key in detected if key in CAUSES]
    recommended_checks = []
    for key in detected:
        for item in CHECKS.get(key, []):
            if item not in recommended_checks:
                recommended_checks.append(item)

    runbooks = retrieve_runbooks(log_text, runbook_dir)
    if not recommended_checks:
        recommended_checks = ["Confirm the time window, affected service, and user impact.", "Search adjacent logs using a request or correlation ID.", "Compare behavior with a known-good transaction or environment."]

    return {
        "priority": priority,
        "priority_rationale": rationale,
        "detected_categories": list(detected.keys()),
        "likely_causes": likely_causes or ["Insufficient signal for a specific hypothesis; gather surrounding logs and service context."],
        "recommended_checks": recommended_checks,
        "evidence": evidence,
        "http_status_codes": codes,
        "request_ids": request_ids,
        "timestamps": timestamps[:10],
        "runbooks": runbooks,
        "log_line_count": len(lines),
        "incident_summary": _summary(priority, detected, len(lines)),
    }

def retrieve_runbooks(query: str, runbook_dir: str | Path | None = None, top_k: int = 3) -> list[dict[str, Any]]:
    """Rank local runbooks with TF-IDF cosine similarity; safe local retrieval."""
    base = Path(runbook_dir) if runbook_dir else Path(__file__).parent / "runbooks"
    docs = []
    for filename, keywords in RUNBOOKS.items():
        path = base / filename
        if path.exists():
            content = path.read_text(encoding="utf-8")
        else:
            content = " ".join(keywords)
        docs.append((filename, content))
    if not docs:
        return []
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity
        corpus = [query] + [content for _, content in docs]
        matrix = TfidfVectorizer(stop_words="english").fit_transform(corpus)
        scores = cosine_similarity(matrix[0:1], matrix[1:]).flatten()
        ranked = sorted(zip(docs, scores), key=lambda item: item[1], reverse=True)
        return [{"name": name, "score": round(float(score), 3), "path": f"runbooks/{name}"} for ((name, _), score) in ranked[:top_k] if score > 0]
    except ValueError:
        return []

def _summary(priority: str, detected: dict[str, list[str]], count: int) -> str:
    labels = ", ".join(detected.keys()) if detected else "no recognized error patterns"
    return f"{priority} suggested priority based on {labels}. Analyzed {count} non-empty log lines. Validate the affected service, scope, and customer impact before escalation or remediation."

def customer_update(report: dict[str, Any]) -> str:
    """Create a cautious customer-facing draft without asserting an unverified root cause."""
    categories = ", ".join(report["detected_categories"]) or "an issue"
    return (
        f"We are investigating {categories} affecting the reported workflow. "
        f"Our initial review suggests a {report['priority']} priority based on the available logs. "
        "We are validating the scope and checking the relevant service dependencies. "
        "We will share a further update once we have confirmed the impact and next steps."
    )
