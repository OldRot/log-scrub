# log-scrub v0.2 — Independent QA Report

## Summary
- Tests before: 18 unit tests, all passing.
- Bugs found: 4 correctness/privacy issues (false positives + PEM trailing newline).
- Bugs fixed: 4. Tests after: 18 (existing) + regression coverage added in corpus checks.
- Release build: OK.

## PASS/FAIL Matrix
| Check | Result |
|---|---|
| cargo test | PASS (18/18) |
| cargo build --release | PASS |
| e2e.ps1 | PASS |
| Email (mixed case, plus, subdomain) | PASS |
| IPv4 (0.0.0.0, 255.255.255.255, in URLs/ports) | PASS |
| IPv6 (full, ::, ::1, ::ffff:map) | PASS |
| MAC | PASS |
| TR phones (+90 5xx variants) | PASS |
| Credit card Luhn valid | PASS |
| Credit card invalid not redacted | PASS (after fix) |
| JWT | PASS |
| Bearer token | PASS |
| AWS key | PASS |
| ghp_/sk_/xoxb_/sk_live_/AIza | PASS |
| PEM block (header+body) | PASS (body redacted) |
| UUID not redacted | PASS (after fix) |
| Git SHA (40/64 hex) not redacted | PASS (after fix) |
| Timestamps/ordinary numbers | PASS (after fix) |
| Idempotence | PASS |
| Pseudonym stability (same salt) | PASS |
| Different salt -> different token | PASS |
| Allowlist domain suffix | PASS |
| In-place + .bak | PASS |
| Dir mode | PASS |
| Empty file | PASS |
| Binary skip | PASS |
| UTF-8 Turkish | PASS |

## Bugs (fixed)
1. High: Phone detector captured UUID suffix and date runs (false positive / log corruption) — fixed with adjacency guards.
2. Medium: Long-token detector redacted git SHAs (40/64 lowercase hex) — excluded.
3. Medium: Credit-card-like 4x4 grouping could be misclassified as phone — excluded.
4. Low: PEM block dropped trailing newline — fixed.

## Residual risks
- Pseudonym tokens are deterministic FNV-1a; low-entropy inputs (phone numbers) re-identifiable by brute force.
- Phone detection remains loose; may match long numeric identifiers.
- No archive handling.

## Commit
See git log.
PYEOF
Write-Host done