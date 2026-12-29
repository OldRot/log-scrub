# STRATEGY.md — log-scrub

## Problem

Developers and support engineers share logs, crash dumps, and support bundles with vendors, consultants, and auditors. These artifacts routinely contain PII (emails, IPs, phone numbers, card numbers) and secrets (API tokens, AWS keys, JWTs). Leakage creates GDPR/KVKK exposure and security incidents.

## Competitors

- **Microsoft Presidio** — open-source, Python/NER-based, heavy, cloud-oriented. Strong entity coverage but requires Python runtime and config. Overkill for quick CLI use.
- **Nightfall / cloud DLP** — SaaS, API-driven, billed per scan, data leaves the machine. Compliance friction for regulated environments.
- **GitGuardian / secret scanners** — focused on git repos and CI, not arbitrary log bundles; cloud-centric.
- **Manual find/replace** — free but inconsistent, error-prone, no audit trail.

## Wedge

Single static binary, fully offline, deterministic, format-preserving redaction with a machine-readable report. No runtime, no cloud, no data egress. Drop-in for CI and support workflows.

## Pricing (idea)

- **OSS core (MIT/Apache)**: CLI, detectors, report. Builds community and trust.
- **Pro (paid)**: archive/bundle handling (.zip/.tar.gz), custom detector rules, allowlists, SARIF/CSV reports, policy packs (GDPR/KVKK/PCI), signed audit logs, team config sync.

## Go-to-market

1. Publish to GitHub + crates.io; provide prebuilt binaries (Windows/macOS/Linux) via GitHub Releases.
2. Target developer communities: Reddit r/rust, Hacker News, dev.to; emphasize privacy/offline angle.
3. Integrations: GitHub Action, pre-commit hook, VS Code task snippet.
4. Partnerships: support-tool vendors (Sentry, Datadog) for "scrub before you share" workflows.
5. Content: "How we accidentally leaked a customer email in a support ticket" case study.

## Risks

- Heuristic false positives may annoy; mitigate with allowlists and confidence scores in Pro.
- Regex-only detection misses novel secret formats; plan pluggable detectors.
- Competitors could add offline mode; speed and simplicity are the moat.
