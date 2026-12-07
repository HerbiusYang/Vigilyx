#!/usr/bin/env python3
"""Compare candidate ensembles out of fold on identical rows (training server).

Every --member is a k-fold group (RUN_PREFIX + fold, each with
accuracy_scores.npz) whose fold dev/test rows match --folds-data. A
--candidate is members joined by '+' and decided the way the engine decides:
each member's logits standardised with its fold dev mean/std, equal-weight
mean, threshold = fold dev accuracy maximum, applied unchanged to the fold's
test rows. Members trained on augmented data are comparable as long as the
fold dev/test files are the same.

Reports errors, false negatives and positives per source and the worst types
(corpus records are `vtd:<domain>`, notices from --notice-types), and exact
two-sided McNemar tests for --pair A:B on the paired decisions. Writes
--output JSON with per-candidate error ids.
"""

import argparse
import collections
import json
import math
from pathlib import Path

import numpy as np

from kfold_ensemble import fold_scores, threshold_acc


def mcnemar(a_right, b_right):
    only_a = sum(1 for x, y in zip(a_right, b_right) if x and not y)
    only_b = sum(1 for x, y in zip(a_right, b_right) if y and not x)
    n = only_a + only_b
    if not n:
        return only_a, only_b, 1.0
    tail = sum(math.comb(n, k) for k in range(min(only_a, only_b) + 1)) / 2 ** n
    return only_a, only_b, min(1.0, 2 * tail)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--member", action="append", required=True, metavar="NAME=RUN_PREFIX")
    parser.add_argument("--candidate", action="append", required=True, metavar="LABEL=NAME[+NAME...]")
    parser.add_argument("--pair", action="append", default=[], metavar="A:B")
    parser.add_argument("--folds-data", required=True, type=Path)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--notice-types", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    members = dict(m.split("=", 1) for m in args.member)
    candidates = dict(c.split("=", 1) for c in args.candidate)
    types = json.loads(args.notice_types.read_text(encoding="utf-8")) if args.notice_types else {}
    rows, decided = {}, collections.defaultdict(dict)
    for fold in range(args.folds):
        fold_dir = args.folds_data / f"fold{fold}"
        scores = {name: fold_scores(Path(prefix + str(fold)), fold_dir) for name, prefix in members.items()}
        first = next(iter(scores.values()))
        dev_rows, test_rows = first["dev"][1], first["test"][1]
        for other in scores.values():
            assert [r["id"] for r in other["test"][1]] == [r["id"] for r in test_rows]
            assert [r["id"] for r in other["dev"][1]] == [r["id"] for r in dev_rows]
        y_dev = np.array([r["label"] for r in dev_rows])
        rows.update({r["id"]: r for r in test_rows})
        std = {}
        for name, s in scores.items():
            mean, sd = s["dev"][0].mean(), s["dev"][0].std() + 1e-9
            std[name] = ((s["dev"][0] - mean) / sd, (s["test"][0] - mean) / sd)
        for label, spec in candidates.items():
            parts = spec.split("+")
            dev = sum(std[p][0] for p in parts) / len(parts)
            test = sum(std[p][1] for p in parts) / len(parts)
            tau = threshold_acc(dev, y_dev)
            for r, flag in zip(test_rows, test > tau):
                decided[label][r["id"]] = bool(flag)
    ids = sorted(rows)

    def source(row):
        return "corpus" if row["id"].startswith("vtd:") else row.get("group", "?").split("/")[0]

    def kind(row):
        return types.get(row["id"], row["group"] if row["id"].startswith("vtd:") else "-")

    report = {}
    for label in candidates:
        right = [decided[label][i] == (rows[i]["label"] == 1) for i in ids]
        errors = [i for i, ok in zip(ids, right) if not ok]
        per = collections.Counter((source(rows[i]), "FN" if rows[i]["label"] == 1 else "FP") for i in errors)
        types_err = collections.Counter((kind(rows[i]), rows[i]["label"]) for i in errors)
        report[label] = {"members": candidates[label], "errors": len(errors),
                         "accuracy": round(1 - len(errors) / len(ids), 5),
                         "by_source": {f"{s}/{k}": c for (s, k), c in sorted(per.items())},
                         "worst_types": [[t, l, c] for (t, l), c in types_err.most_common(8)],
                         "error_ids": errors, "_right": right}
        print(f"{label:22s} errors={len(errors):4d} acc={100 * report[label]['accuracy']:.3f}%  "
              + " ".join(f"{k}={v}" for k, v in report[label]["by_source"].items()))
    for pair in args.pair:
        a, b = pair.split(":")
        only_a, only_b, p = mcnemar(report[a]["_right"], report[b]["_right"])
        print(f"McNemar {a} vs {b}: only {a} right={only_a}, only {b} right={only_b}, p={p:.4g}")
        report.setdefault("_mcnemar", {})[pair] = {"only_a_right": only_a, "only_b_right": only_b, "p": p}
    for label in candidates:
        report[label].pop("_right")
    args.output.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
