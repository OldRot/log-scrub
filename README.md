# log-scrub

[![CI](https://github.com/OldRot/log-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/OldRot/log-scrub/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/OldRot/log-scrub)](https://github.com/OldRot/log-scrub/releases/tag/v0.3.0)
[![Site](https://img.shields.io/badge/site-GitHub%20Pages-blue)](https://oldrot.github.io/log-scrub/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Local-first, deterministic privacy redactor for logs and support bundles.

`log-scrub` scans text files for common PII and secret patterns and replaces them with typed placeholders like `[REDACTED_EMAIL]`. It runs entirely offline as a single binary, preserves line structure, skips binary files, and emits a JSON report of what was redacted.

## Why

Developers and support teams routinely share logs with vendors, consultants, and auditors. Those logs leak emails, IPs, phone numbers, credit-card numbers, API tokens, AWS keys, and JWTs. Enterprise DLP tools are heavy and cloud-based; manual find/replace is error-prone. `log-scrub` is a single offline binary with deterministic, format-preserving redaction and a machine-readable report.

## Install

Prebuilt binaries are attached to each [GitHub Release](https://github.com/OldRot/log-scrub/releases):

- `log-scrub-linux-x64.zip`
- `log-scrub-windows-x64.zip`
- `log-scrub-macos-x64.zip` (when published)

Download the archive for your platform, extract, and put `log-scrub` on your `PATH`.

Or build from source:

```sh
cargo build --release
# binary: target/release/log-scrub (or log-scrub.exe on Windows)
```

Or install locally with Cargo:

```sh
cargo install --path .
```

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Build

```sh
cargo build --release
# binary: target/release/log-scrub (or log-scrub.exe on Windows)
```

## Usage

```sh
# Print redacted content to stdout
log-scrub app.log

# In place (creates .bak backup)
log-scrub app.log --in-place

# Write to a new file
log-scrub app.log --output app.scrubbed.log

# JSON report to stdout
log-scrub app.log --json

# Write report to file
log-scrub app.log --report report.json

# Directory mode (recursive)
log-scrub ./logs --output ./scrubbed --report report.json
log-scrub ./logs --in-place
```

Stdin is supported: `cat app.log | log-scrub -`.

## Detectors

- Email
- IPv4 and IPv6 (common forms incl. compressed)
- MAC addresses
- Phone numbers (loose)
- Credit-card-like numbers (Luhn-validated)
- AWS access keys (`AKIA...`)
- Token-like secrets (`ghp_`, `sk-`, `sk_live_`, `rk_`, `rk_live_`, `pk_`, `xoxb-`, `xoxp-`, `github_pat_`, Google API keys `AIza...`, Stripe keys, Slack tokens, PEM private key blocks, bearer tokens, long token runs)
- JWTs

Replacements use typed placeholders by default: `[REDACTED_EMAIL]`, `[REDACTED_IP]`, `[REDACTED_MAC]`, `[REDACTED_PHONE]`, `[REDACTED_CC]`, `[REDACTED_AWS_KEY]`, `[REDACTED_TOKEN]`, `[REDACTED_JWT]`.

## Modes

- Default: typed placeholders (backward compatible).
- `--pseudonymize` / `--mode pseudo`: stable pseudonyms like `EMAIL_a1b2c3d4` (FNV-1a 64-bit, salted) so entities stay correlatable across files without exposing PII. Same entity -> same token within a run.

Caveat: pseudonyms are pseudonymous, not anonymized. Low-entropy inputs (e.g. phone numbers) can be re-identified by brute force. Use allowlists and review before sharing.

## Flags

- `--allow <file>`: allowlist literal values or domain suffixes (one per line) to leave unredacted.
- `--exclude <glob>`: skip files matching glob.
- `--salt <str>`: salt for pseudonymization (default `log-scrub`).
- `--mode redact|pseudo`.

## Report

JSON report includes files scanned, files changed, lines changed, and counts by category (plus per-file breakdown).

## Evaluation

A reproducible labeled evaluation harness lives under `eval/`:

```sh
python eval/gen_corpus.py   # regenerate the 94-case synthetic corpus (deterministic)
python eval/run_eval.py     # runs target/release/log-scrub.exe; reports TP/HN exact-match and FP lines
```

Requires Python 3 and a release build. Results and methodology: `docs/DEGERLENDIRME.md`. The current suite scores 54/54 true positives and 40/40 hard negatives with 0 false-positive lines; the corpus is synthetic and not a guarantee on real-world logs.

## Limitations

- Heuristic detectors; false positives/negatives possible. Not a substitute for a full DLP review.
- Phone detection is loose and may match long numeric identifiers.
- No decryption or archive handling; binary files are skipped.
- Does not handle compressed bundles (.zip/.tar) in MVP.
- No context-aware partial redaction (whole token replaced).

## License

MIT
