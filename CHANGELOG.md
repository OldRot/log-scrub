# Changelog

## 0.2.1

- Patch release after independent QA (v0.2 QA report): fixed phone detector false positives on UUID/date runs and credit-card-like groupings; excluded 40/64-char git SHAs from long-token detection; restored trailing newline in PEM block redaction.
- Added MIT LICENSE, packaging script, release workflow, site sync.
- Docs: release notes and comparison notes.

## 0.2.0

- Added pseudonymization mode (`--pseudonymize` / `--mode pseudo`) with stable salted tokens.
- Added allowlist support (`--allow`).
- Added `--exclude` glob filter.
- Added detectors: IPv6, MAC, Slack tokens, Stripe keys, Google API keys, PEM private key blocks, Authorization Bearer.
- Expanded tests and examples.

## 0.1.0

- Initial MVP.