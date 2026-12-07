#!/usr/bin/env python3
"""Add re-rendered corpus records as train-only rows tied to their source fold (stdlib only).

Each --variants file is add_vigilyx_corpus.py --rows-out output for the same
canonical records rendered with another --seed (other people, signatures and
quote styles; same content and label). A variant gets the id SOURCE#TAG and the
assignment [[source test fold], 0, 1]: build_kfold.py leaves it out of the fold
that tests its source and trains every other fold with it. Sources that are
inner dev anywhere (assignment [fold, 1]) are refused, so no variant reaches a
dev set, and variants whose text equals any existing text are dropped.

Writes --output/{train,dev,test}.jsonl (base files, variants appended to train)
and --assign-out. Fold dev and test sets stay identical to the base experiment,
so runs on both data sets are compared record by record.
"""

import argparse
import collections
import json
import shutil
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variants", action="append", required=True, metavar="TAG=FILE")
    parser.add_argument("--base-data", required=True, type=Path, help="prepare_ft_data.py-style train/dev/test")
    parser.add_argument("--base-assign", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--assign-out", required=True, type=Path)
    args = parser.parse_args()
    assignment = json.loads(args.base_assign.read_text(encoding="utf-8"))
    texts = set()
    for name in ("train", "dev", "test"):
        for line in open(args.base_data / f"{name}.jsonl", encoding="utf-8"):
            if line.strip():
                texts.add(json.loads(line)["text"])
    added, skipped = [], collections.Counter()
    for spec in args.variants:
        tag, path = spec.split("=", 1)
        for line in open(path, encoding="utf-8"):
            if not line.strip():
                continue
            row = json.loads(line)
            source = assignment.get(row["id"])
            if source is None or len(source) != 2:
                raise SystemExit("variant source is not an assigned fold record: %s" % row["id"])
            if source[1]:
                raise SystemExit("variant source is inner dev: %s" % row["id"])
            if row["text"] in texts:
                skipped["duplicate_text"] += 1
                continue
            texts.add(row["text"])
            new_id = "%s#%s" % (row["id"], tag)
            if new_id in assignment:
                raise SystemExit("variant id already assigned: %s" % new_id)
            assignment[new_id] = [[source[0]], 0, 1]
            added.append(dict(row, id=new_id))
    args.output.mkdir(parents=True)
    for name in ("dev", "test"):
        shutil.copyfile(args.base_data / f"{name}.jsonl", args.output / f"{name}.jsonl")
    with open(args.output / "train.jsonl", "x", encoding="utf-8") as out:
        out.write((args.base_data / "train.jsonl").read_text(encoding="utf-8").rstrip("\n") + "\n")
        for row in added:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    with open(args.assign_out, "x", encoding="utf-8") as out:
        json.dump(assignment, out)
    print(json.dumps({"added": len(added), "skipped": dict(skipped),
                      "labels": dict(collections.Counter(r["label"] for r in added))}))


if __name__ == "__main__":
    main()
