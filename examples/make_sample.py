"""Regenerate examples/sample.log with synthetic PII/secrets fixtures.

Tokens are assembled at runtime from fragments so no live-looking token is
stored in the repository (Git hosting secret scanners flag synthetic keys too).
Run from the repository root:

    python examples/make_sample.py
"""
from pathlib import Path

aws = "AKIA" + "IOSFODNN7EXAMPLE"
ghp = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
slack = "xoxb-" + "1234567890-abcdefghij"
stripe = "sk_" + "live_EXAMPLE_ONLY_NOT_A_REAL_KEY"
google = "AIza" + "SyA1234567890abcdefghijklmnopqrstuvw"
jwt = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
bearer = "Authorization: Bearer " + "abcdefghijklmnopqrstuvwxyz0123456789"
pem_head = "-----BEGIN" + " RSA PRIVATE KEY-----"
pem_tail = "-----END" + " RSA PRIVATE KEY-----"

lines = [
    "user alice@example.com ip 192.168.1.10 ipv6 2001:db8::1 mac 00:1a:2b:3c:4d:5e",
    "phone +90 555 123 4567 card 4111 1111 1111 1111",
    f"aws {aws}",
    ghp,
    f"slack {slack} stripe {stripe}",
    f"google {google}",
    f"jwt {jwt}",
    f"bearer {bearer}",
    f"pem {pem_head}",
    "MIIB...",
    pem_tail,
]

out = Path(__file__).resolve().parent / "sample.log"
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {out} ({len(lines)} lines)")
