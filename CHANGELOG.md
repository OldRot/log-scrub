# Changelog

## [Unreleased]

- Documentation & site links: GitHub Pages site, release download links, footer navigation.
- GitHub community files (issue/PR templates, SECURITY, CONTRIBUTING) and Dependabot config.
- GitHub Pages workflow verification.

## 0.3.0

- Added reproducible labeled evaluation harness under `eval/` (generator + runner).
- Fixed phone detector: trailing whitespace over-consumption, parentheses handling, SHA/timestamp/card-fragment false positives.
- Improved detection quality on synthetic corpus: TP exact-match 54/54 (100.0%), HN exact-match 40/40 (100.0%), 0 false-positive lines (before: 30/35 TP, 16/19 HN, 3 FP lines).
- Tests: 23 passing.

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