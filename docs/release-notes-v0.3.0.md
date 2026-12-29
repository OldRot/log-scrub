# Release Notes - log-scrub v0.3.0

## Highlights
- Single offline Rust binary for deterministic PII/secret redaction in logs and support bundles.
- Typed placeholders and stable salted pseudonyms.
- Allowlists, exclude globs, in-place with .bak, directory mode, JSON report.
- Reproducible labeled evaluation harness under `eval/`.
- MIT licensed.

## Changes since v0.2.1
- Added synthetic labeled corpus generator (`eval/gen_corpus.py`) and evaluation runner (`eval/run_eval.py`).
- Documented detection quality methodology and results in `docs/DEGERLENDIRME.md`.
- Phone detector: fixed trailing-whitespace over-consumption and parentheses wrapping.
- Phone detector: added SHA hex, timestamp colon, and card-fragment adjacency guards to reduce false positives.
- README: documented eval harness usage.

## Measured detection quality (synthetic, not a guarantee)
On the 94-case synthetic labeled suite (54 true positives, 40 hard negatives), default redact mode, exact-line match:
- TP exact-match: 54/54 (100.0%)
- HN exact-match: 40/40 (100.0%)
- False-positive lines: 0
Before these fixes the initial harness scored 30/35 TP and 16/19 HN with 3 false-positive lines.

## Tests
- 23 unit tests passing; release build OK.

## Known limitations
- Heuristic detectors; false positives/negatives possible on real-world logs.
- Synthetic corpus only; real-world logs may differ.
- Phone detection remains loose by design; may match long numeric identifiers not in corpus.
- No keyword/password rule.
- No archive handling; binary files skipped.
- Pseudonyms are not anonymization for low-entropy data.