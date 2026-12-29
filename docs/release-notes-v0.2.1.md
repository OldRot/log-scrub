# Release Notes — log-scrub v0.2.1

## Highlights
- Single offline Rust binary for deterministic PII/secret redaction in logs and support bundles.
- Typed placeholders and stable salted pseudonyms.
- Allowlists, exclude globs, in-place with .bak, directory mode, JSON report.
- MIT licensed.

## QA fixes (v0.2 -> v0.2.1)
- Phone detector: added adjacency guards to avoid capturing UUID suffixes and date runs.
- Long-token detector: excluded 40/64-char lowercase hex git SHAs.
- Credit-card-like 4x4 grouping no longer misclassified as phone.
- PEM block: restored trailing newline.
- 18 unit tests passing; release build OK.

## Known limitations
- Heuristic detectors; false positives/negatives possible.
- No archive handling; binary files skipped.
- Pseudonyms are not anonymization for low-entropy data.