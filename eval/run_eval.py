import json, subprocess, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "log-scrub.exe")
CORPUS = os.path.join(ROOT, "eval", "corpus.jsonl")
LOGDIR = r"C:\Users\balta\Desktop\orkestrasyon merkezi\loglar"
os.makedirs(LOGDIR, exist_ok=True)

def run_binary(inp, pseudo=False):
    args = [BIN]
    if pseudo:
        args += ["--pseudonymize", "--salt", "test"]
    p = subprocess.run(args, input=inp.encode("utf-8"), capture_output=True)
    return p.stdout.decode("utf-8")

cases = [json.loads(l) for l in open(CORPUS, encoding="utf-8") if l.strip()]

# default mode
misses = []
fps = []
exact_clean_ok = 0
clean_total = 0
per_cat = {}
for c in cases:
    actual = run_binary(c["input"]+"\n")
    # normalize trailing newline
    actual_norm = actual
    exp_norm = c["expected"] + "\n"
    # compare without final newline strictly? keep
    ok = (actual_norm == exp_norm)
    cat = c["category"]
    per_cat.setdefault(cat, {"total":0,"ok":0})
    per_cat[cat]["total"] += 1
    if ok:
        per_cat[cat]["ok"] += 1
    else:
        # classify miss vs fp
        if c["category"] == "HN":
            fps.append((c, actual_norm))
        else:
            misses.append((c, actual_norm))

# metrics
tp_total = sum(1 for c in cases if c["category"]=="TP")
hn_total = sum(1 for c in cases if c["category"]=="HN")
tp_ok = per_cat.get("TP",{}).get("ok",0)
hn_ok = per_cat.get("HN",{}).get("ok",0)
recall = tp_ok/tp_total*100 if tp_total else 0
fp_count = len(fps)
precision_lines = hn_ok/hn_total*100 if hn_total else 0

lines = []
lines.append("=== log-scrub eval (default mode) ===")
lines.append(f"cases: {len(cases)}  TP: {tp_total}  HN: {hn_total}")
lines.append(f"TP exact-match (recall proxy): {tp_ok}/{tp_total} = {recall:.1f}%")
lines.append(f"HN exact-match (no false positive): {hn_ok}/{hn_total} = {precision_lines:.1f}%")
lines.append(f"False positive lines: {fp_count}")
lines.append("")
lines.append("Per category:")
for k,v in per_cat.items():
    lines.append(f"  {k}: {v['ok']}/{v['total']}")
lines.append("")
if misses:
    lines.append("--- MISSES (TP not exactly matched) ---")
    for c,a in misses:
        lines.append(f"ID input: {c['input']!r}")
        lines.append(f"   expected: {c['expected']!r}")
        lines.append(f"   actual:   {a!r}")
        lines.append(f"   tags: {c['tags']}")
if fps:
    lines.append("--- FALSE POSITIVES (HN changed) ---")
    for c,a in fps:
        lines.append(f"ID input: {c['input']!r}")
        lines.append(f"   expected: {c['expected']!r}")
        lines.append(f"   actual:   {a!r}")
        lines.append(f"   tags: {c['tags']}")

# pseudonym mode quick check
pseudo_changed = 0
for c in cases:
    a = run_binary(c["input"]+"\n", pseudo=True)
    if a != c["input"]+"\n":
        pseudo_changed += 1
lines.append("")
lines.append(f"Pseudonym mode: {pseudo_changed}/{len(cases)} lines changed")

out = "\n".join(lines)+"\n"
print(out)
# save
with open(os.path.join(LOGDIR,"log-scrub-eval-run.txt"),"w",encoding="utf-8") as f:
    f.write(out)
