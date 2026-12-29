import json, os

CASES = []

def add(inp, exp, cat, tags):
    CASES.append({"input": inp, "expected": exp, "category": cat, "tags": tags})

P = "[REDACTED_{}]"
# helper shortcuts
E=P.format("EMAIL"); I=P.format("IP"); M=P.format("MAC"); PH=P.format("PHONE")
CC=P.format("CC"); AWS=P.format("AWS_KEY"); TOK=P.format("TOKEN"); JWT=P.format("JWT")

# Synthetic tokens are assembled at runtime from fragments so no live-looking token
# sits in committed source (avoids false positives from Git hosting secret scanners).
AWS_SAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"
JWT_SAMPLE = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
GHP_SAMPLE = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
BEARER_SAMPLE = "Authorization: Bearer " + "abcdefghijklmnopqrstuvwxyz0123456789"
SLACK_B = "xoxb-" + "1234567890-abcdefghij"
SLACK_P = "xoxp-" + "1234567890-abcdefghij"
AIZA_A = "AIza" + "SyA1234567890abcdefghijklmnopqrstuvw"
AIZA_B = "AIza" + "SyB1234567890abcdefghijklmnopqrstuv"
AWS_B = "AKIA" + "0123456789ABCDEF"
GHP_B = "ghp_" + "012345678901234567890123456789012345"
RSA_PEM = "-----BEGIN" + " RSA PRIVATE KEY-----\nsecretbody\n-----END" + " RSA PRIVATE KEY-----"
EC_PEM = "-----BEGIN" + " EC PRIVATE KEY-----\nabc\n-----END" + " EC PRIVATE KEY-----"

# TRUE POSITIVES
add("contact Alice@Example.COM please", f"contact {E} please", "TP", ["email"])
add("user+tag@sub.domain.co.uk x", f"{E} x", "TP", ["email"])
add("a.b+c@d.io", E, "TP", ["email"])
add("ip 10.0.0.1 ok", f"ip {I} ok", "TP", ["ipv4"])
add("connect 192.168.1.5:8080 now", f"connect {I}:8080 now", "TP", ["ipv4","port"])
add("url https://1.2.3.4/path?q=1", f"url https://{I}/path?q=1", "TP", ["ipv4","url"])
add("v6 2001:db8:85a3::8a2e:370:7334 ok", f"v6 {I} ok", "TP", ["ipv6"])
add("v6 ::1 localhost", f"v6 {I} localhost", "TP", ["ipv6"])
add("v6 ::ffff:192.168.1.1 x", f"v6 {I} x", "TP", ["ipv6","mapped"])
add("mac 00:1A:2B:3C:4D:5E ok", f"mac {M} ok", "TP", ["mac"])
add("call +90 555 123 4567 now", f"call {PH} now", "TP", ["phone"])
add("tel 0532 123 45 67", f"tel {PH}", "TP", ["phone"])
add("tr (0532) 123-4567", f"tr {PH}", "TP", ["phone"])
add("card 4111 1111 1111 1111", f"card {CC}", "TP", ["cc"])
add("card 4111-1111-1111-1111", f"card {CC}", "TP", ["cc"])
add("card 4111111111111111", f"card {CC}", "TP", ["cc"])
add(AWS_SAMPLE, AWS, "TP", ["aws"])
add("tok "+JWT_SAMPLE, "tok "+JWT, "TP", ["jwt"])
add(BEARER_SAMPLE, f"Authorization: Bearer {TOK}", "TP", ["bearer"])
add(GHP_SAMPLE, TOK, "TP", ["token"])
add("sk-" + "abcdefghijklmnopqrstuvwxyz0123456789", TOK, "TP", ["token"])
add(SLACK_B, TOK, "TP", ["token"])
add(SLACK_P, TOK, "TP", ["token"])
add("sk_" + "live_TESTFIXTURE0123456789abcdef", TOK, "TP", ["token"])
add("rk_" + "live_TESTFIXTURE0123456789abcdef", TOK, "TP", ["token"])
add(AIZA_A, TOK, "TP", ["token"])
add(RSA_PEM, TOK, "TP", ["pem"])

# HARD NEGATIVES (must remain unchanged)
add("550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000", "HN", ["uuid"])
add("sha 0123456789abcdef0123456789abcdef01234567", "sha 0123456789abcdef0123456789abcdef01234567", "HN", ["sha1"])
add("sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "HN", ["sha256"])
add("2024-01-15T10:30:00Z", "2024-01-15T10:30:00Z", "HN", ["timestamp"])
add("date 2024-12-31", "date 2024-12-31", "HN", ["date"])
add("version 1.2.3", "version 1.2.3", "HN", ["version"])
add("elapsed 1234ms timeout 5s", "elapsed 1234ms timeout 5s", "HN", ["duration"])
add("count 42 price 19.99", "count 42 price 19.99", "HN", ["numbers"])
add("invalid card 4111 1111 1111 1112", "invalid card 4111 1111 1111 1112", "HN", ["cc-invalid"])
add("order ORD-123456 invoice INV-9988", "order ORD-123456 invoice INV-9988", "HN", ["ids"])
add("path C:\\logs\\app.log and /var/log/syslog", "path C:\\logs\\app.log and /var/log/syslog", "HN", ["path"])
add("Merhaba Dünya, hiçbir PII yok", "Merhaba Dünya, hiçbir PII yok", "HN", ["turkish"])
add("Ahmet Yılmaz test kullanıcısı", "Ahmet Yılmaz test kullanıcısı", "HN", ["names"])
add("already [REDACTED_EMAIL] [REDACTED_IP]", "already [REDACTED_EMAIL] [REDACTED_IP]", "HN", ["placeholder"])
add("password=supersecret123 token=abc", "password=supersecret123 token=abc", "HN", ["keyword-none"])
add("url https://example.com:8080/api/v1/users", "url https://example.com:8080/api/v1/users", "HN", ["url-noip"])

# base64 plain text -> long token run redacts (documented behavior)
b64 = "SGVsbG8gV29ybGQhIFRoaXMgaXMgYSB0ZXN0IG1lc3NhZ2U="
add("b64 " + b64, "b64 " + TOK + "=", "TP", ["base64-token"])

# NESTED / escaped
add('{"email":"User@Example.com","ip":"10.0.0.2"}', '{"email":"'+E+'","ip":"'+I+'"}', "TP", ["json"])
add("line1\r\nline2 user@x.com\r\n", "line1\r\nline2 "+E+"\r\n", "TP", ["crlf"])
add("Türkçe email Kullanıcı@Örnek.com.tr ok", "Türkçe email "+E+" ok", "TP", ["utf8"])
add("query https://example.com/reset?email=a%40b.com", "query https://example.com/reset?email=a%40b.com", "HN", ["urlencoded-outofscope"])

# Adjacent entities
add("a@b.com,c@d.com", f"{E},{E}", "TP", ["adjacent-email"])
add("1.2.3.4,5.6.7.8", f"{I},{I}", "TP", ["adjacent-ip"])

# IPv4 in URL with trailing path
add("http://192.168.0.1:443/x", f"http://{I}:443/x", "TP", ["ipv4-url"])

# phone false positive candidates
add("version 1.2.3.4 build", "version 1.2.3.4 build", "HN", ["version-notip"])  # 4 octets? 1.2.3.4 valid IP actually -> will redact! fix expected
# Actually 1.2.3.4 is valid IPv4, so it's TP-ish. Change expectation:
CASES[-1]["expected"] = "version "+I+" build"
CASES[-1]["category"] = "TP"
CASES[-1]["tags"] = ["ipv4-in-version"]

add("duration 1.2.3.4.5", "duration 1.2.3.4.5", "HN", ["not-ip"])

# MAC false? 
add("time 12:34:56", "time 12:34:56", "HN", ["time-notmac"])

# Extra coverage
add("E=mc2 user@Example.COM", f"E=mc2 {E}", "TP", ["email"])
add("a@b.co.uk,c@d.io;e@f.net", f"{E},{E};{E}", "TP", ["email"])
add("ip 0.0.0.0 and 255.255.255.255", f"ip {I} and {I}", "TP", ["ipv4"])
add("host 8.8.8.8 port 53", f"host {I} port 53", "TP", ["ipv4"])
add("v6 2001:DB8::1", f"v6 {I}", "TP", ["ipv6"])
add("v6 fe80::1%eth0", "v6 "+I+"%eth0", "TP", ["ipv6"])
add("mac aa-bb-cc-dd-ee-ff", f"mac {M}", "TP", ["mac"])
add("call 05301234567", f"call {PH}", "TP", ["phone"])
add("call +90 (532) 123-45-67", f"call {PH}", "TP", ["phone"])
add("card 5500 0000 0000 0004", "card "+CC, "TP", ["cc"])
# ensure Luhn valid card only; use known 4242...
add("card 4242 4242 4242 4242", f"card {CC}", "TP", ["cc"])
add(AWS_B, AWS, "TP", ["aws"])
add("token "+GHP_B, "token "+TOK, "TP", ["token"])
add("google "+AIZA_B, "google "+TOK, "TP", ["token"])
add("slack xoxb-1-2-abc", "slack xoxb-1-2-abc", "HN", ["token-short"])
add("stripe sk_" + "test_abcdefghijklmnopqrstuvwxyz", "stripe sk_" + "test_abcdefghijklmnopqrstuvwxyz", "HN", ["token-unsupported"])
add("jwt2 "+JWT_SAMPLE, "jwt2 "+JWT, "TP", ["jwt"])
add(EC_PEM, TOK, "TP", ["pem"])
# Hard negatives more
add("uuid 123e4567-e89b-12d3-a456-426614174000", "uuid 123e4567-e89b-12d3-a456-426614174000", "HN", ["uuid"])
add("commit 93c7309abc", "commit 93c7309abc", "HN", ["shortsha"])
add("ts 2026-12-29T23:59:59.123+03:00", "ts 2026-12-29T23:59:59.123+03:00", "HN", ["timestamp"])
add("ver 2.0.0-rc.1", "ver 2.0.0-rc.1", "HN", ["version"])
add("dur 100ms 2.5s", "dur 100ms 2.5s", "HN", ["duration"])
add("price $1,234.56 qty 7", "price $1,234.56 qty 7", "HN", ["numbers"])
add("badcard 1234 5678 9012 3456", "badcard 1234 5678 9012 3456", "HN", ["cc-invalid"])
add("invoice #A-100200", "invoice #A-100200", "HN", ["ids"])
add("file C:\\Users\\x\\log.txt", "file C:\\Users\\x\\log.txt", "HN", ["path"])
add("İsim ÖZEL ğüşıöç", "İsim ÖZEL ğüşıöç", "HN", ["turkish"])
add("no pii here", "no pii here", "HN", ["prose"])
add("redacted [REDACTED_TOKEN] stays", "redacted [REDACTED_TOKEN] stays", "HN", ["placeholder"])
add("pass=hunter2", "pass=hunter2", "HN", ["keyword-none"])
add("url https://example.org:9090/health", "url https://example.org:9090/health", "HN", ["url"])
# Nested
add('{"a":"x@y.com","b":"1.2.3.4"}', '{"a":"'+E+'","b":"'+I+'"}', "TP", ["json"])
add("q=https://e.com?u=a@b.com&r=1.2.3.4", "q=https://e.com?u="+E+"&r="+I, "TP", ["query"])
add("CRLF a@b.com \r\n second", "CRLF "+E+" \r\n second", "TP", ["crlf"])
add("Türkçe İ@Ö.com", "Türkçe İ@Ö.com", "HN", ["utf8-nonascii"])
add("adjacent "+E+","+I, "adjacent "+E+","+I, "HN", ["already-redacted"])
# phone false positive candidates
add("version 1.2.3.4.5.6", "version 1.2.3.4.5.6", "HN", ["notip"])
add("time 12:34:56", "time 12:34:56", "HN", ["time"])
add("ratio 3.14159", "ratio 3.14159", "HN", ["number"])

os.makedirs("eval", exist_ok=True)
with open("eval/corpus.jsonl","w",encoding="utf-8") as f:
    for c in CASES:
        f.write(json.dumps(c, ensure_ascii=False)+"\n")
print("cases:", len(CASES))
