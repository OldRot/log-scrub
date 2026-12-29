# Positioning vs alternatives (knowledge-based, not a benchmark)

- Microsoft Presidio: broader entity coverage via NER, heavier Python/spaCy runtime. log-scrub is smaller/faster for ad-hoc log scrubbing, offline.
- Nightfall/cloud DLP: policy-rich, SaaS, per-scan billing, data egress. log-scrub has zero egress and no account.
- GitGuardian: secret scanning focus, cloud-oriented. log-scrub is local redaction with report.
- Manual find/replace: free but inconsistent and error-prone. log-scrub deterministic + report.