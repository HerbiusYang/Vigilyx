#!/usr/bin/env python3
"""Audit a k-fold data set before training (training server; numpy for `dups`).

usage: audit_folds.py FOLDS_DATA MODE   (FOLDS_DATA = build_kfold.py output)

* sample: print random corpus (`vtd:`) training texts per label, to read them.
* cues: surface features per label (length, URLs, quoted-chain headers,
  placeholders) and the most label-skewed tokens (Chinese bigrams, Latin words)
  among corpus rows. Skewed tokens that are not semantic point at rendering
  artifacts; semantic ones still need counterfactual checks (make_probes.py).
* dups: MinHash (character 5-grams, 64 hashes, 16x4 LSH bands) near-duplicates
  with estimated Jaccard >= 0.7; reports, per source, the test rows that have a
  near-duplicate in their own fold's train/dev (leakage), cross-source pairs and
  near-duplicate pairs with different labels.

v3 result (2026-11-17): corpus 0%, synthetic 0%, E-PhishLLM 0.02%, Fraud-R1 1.0%.
"""
import collections, json, math, random, re, sys
import numpy as np

root = sys.argv[1]
mode = sys.argv[2]

def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]

if mode == "sample":
    rows = [r for r in load(f"{root}/final/train.jsonl") + load(f"{root}/final/dev.jsonl") if r["id"].startswith("vtd:")]
    rng = random.Random(7)
    for label, n in ((1, 10), (0, 6)):
        pick = rng.sample([r for r in rows if r["label"] == label], n)
        for r in pick:
            print(f"===== {r['id']} label={label} len={len(r['text'])}")
            print(r["text"][:650].replace("\n\n", "\n"))
    sys.exit()

if mode == "cues":
    seen = {}
    for r in load(f"{root}/final/train.jsonl") + load(f"{root}/final/dev.jsonl"):
        if r["id"].startswith("vtd:"):
            seen[r["id"]] = r
    rows = list(seen.values())
    feats = {
        "url": re.compile(r"https?://|www\."),
        "email_addr": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
        "quoted_hdr": re.compile(r"(发件人[:：]|From:|-----Original|原始邮件|写道[:：]|wrote:)"),
        "placeholder_paren": re.compile(r"\((name|email|url|phone|link)\)|\[(链接|URL|LINK|附件)\]", re.I),
        "attachment_word": re.compile(r"附件|attach", re.I),
        "phone_digits": re.compile(r"\d{3,4}[- ]?\d{7,8}|1[3-9]\d{9}"),
    }
    by = {0: [r for r in rows if r["label"] == 0], 1: [r for r in rows if r["label"] == 1]}
    print("n", {k: len(v) for k, v in by.items()})
    for k, v in by.items():
        lens = sorted(len(r["text"]) for r in v)
        print("len label", k, "p10/p50/p90", lens[len(lens)//10], lens[len(lens)//2], lens[9*len(lens)//10])
    for name, rx in feats.items():
        print(f"{name:18s}", {k: round(sum(1 for r in v if rx.search(r["text"])) / len(v), 3) for k, v in by.items()})
    # log-odds of tokens (zh char bigrams, latin words), document frequency
    def toks(t):
        out = set(re.findall(r"[A-Za-z][A-Za-z']{2,}", t.lower()))
        han = re.findall(r"[\u4e00-\u9fff]+", t)
        for seg in han:
            out.update(seg[i:i+2] for i in range(len(seg) - 1))
        return out
    df = {0: collections.Counter(), 1: collections.Counter()}
    for k, v in by.items():
        for r in v:
            df[k].update(toks(r["text"]))
    n0, n1 = len(by[0]), len(by[1])
    scored = []
    for tok in set(df[0]) | set(df[1]):
        a, b = df[1][tok], df[0][tok]
        if a + b < 40:
            continue
        lo = math.log((a + 0.5) / (n1 - a + 0.5)) - math.log((b + 0.5) / (n0 - b + 0.5))
        scored.append((lo, tok, a, b))
    scored.sort()
    print("most benign-skewed (logodds, tok, mal_df, ben_df):")
    print([(round(s, 2), t, a, b) for s, t, a, b in scored[:40]])
    print("most malicious-skewed:")
    print([(round(s, 2), t, a, b) for s, t, a, b in scored[-40:][::-1]])
    sys.exit()

if mode == "dups":
    P = (1 << 31) - 1
    rng = np.random.default_rng(1)
    A = rng.integers(1, P, 64, dtype=np.int64)
    B = rng.integers(0, P, 64, dtype=np.int64)
    folds = []
    texts = {}
    meta = {}
    for k in range(5):
        sets = {}
        for split in ("train", "dev", "test"):
            ids = set()
            for r in load(f"{root}/fold{k}/{split}.jsonl"):
                ids.add(r["id"]); texts[r["id"]] = r["text"]; meta[r["id"]] = (r["label"], r.get("group", "?"))
            sets[split] = ids
        folds.append(sets)
    ids = sorted(texts)
    sig = {}
    for i in ids:
        t = re.sub(r"\s+", " ", texts[i].lower())
        sh = {hash(t[j:j+5]) & P for j in range(max(1, len(t) - 4))}
        if len(t) < 30:
            continue
        x = np.fromiter(sh, dtype=np.int64)
        sig[i] = ((np.outer(x, A) + B) % P).min(axis=0)
    buckets = collections.defaultdict(list)
    for i, s in sig.items():
        for b in range(16):
            buckets[(b, s[b*4:(b+1)*4].tobytes())].append(i)
    pairs = set()
    for members in buckets.values():
        if 1 < len(members) <= 200:
            for x in range(len(members)):
                for y in range(x + 1, len(members)):
                    pairs.add((members[x], members[y]))
    near = collections.defaultdict(set)
    for a, b in pairs:
        if (sig[a] == sig[b]).mean() >= 0.7:
            near[a].add(b); near[b].add(a)
    print("rows", len(ids), "with_sig", len(sig), "near_pairs", sum(len(v) for v in near.values()) // 2)
    def src(i):
        return "corpus" if i.startswith("vtd:") else meta[i][1].split("/")[0]
    leak = collections.Counter(); tot = collections.Counter(); conflict = collections.Counter()
    xsrc = collections.Counter()
    examples = []
    for k, sets in enumerate(folds):
        train = sets["train"] | sets["dev"]
        for i in sets["test"]:
            tot[src(i)] += 1
            partners = [p for p in near.get(i, ()) if p in train]
            if partners:
                leak[src(i)] += 1
                if any(meta[p][0] != meta[i][0] for p in partners):
                    conflict[src(i)] += 1
                for p in partners:
                    if src(p) != src(i):
                        xsrc[(src(i), src(p))] += 1
                if len(examples) < 6 and src(i) == "corpus":
                    examples.append((i, partners[0]))
    print("test rows with a near-dup (J>=0.7) in their fold's train/dev, by source:")
    for s in sorted(tot):
        print(f"  {s:30s} {leak[s]:6d}/{tot[s]:6d} = {leak[s]/tot[s]:.3%}  label-conflict {conflict[s]}")
    print("cross-source partner counts:", xsrc.most_common(10))
    # label conflicts anywhere (same near text, different label)
    lc = sum(1 for a in near for b in near[a] if a < b and meta[a][0] != meta[b][0])
    print("near-dup pairs with different labels (all rows):", lc)
    for i, p in examples:
        print("--", i, meta[i], "|", p, meta[p]); print("   ", texts[i][:160].replace("\n", " ")); print("   ", texts[p][:160].replace("\n", " "))
