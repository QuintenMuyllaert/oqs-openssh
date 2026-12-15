#!/usr/bin/env python3
# Compare the generate.yml that lib/selection.nix emits for the shipped selection
# against scratch/generate.yml's enabled blocks. The point is to prove the selection
# layer reproduces the current build exactly before anything is wired to it.
import sys

import yaml

a = yaml.safe_load(open(sys.argv[1]))
b = yaml.safe_load(open(sys.argv[2]))


def enabled(doc, key):
    return [x for x in doc[key] if x.get("enable")]


diffs = 0
for key in ("kexs", "sigs"):
    ea, eb = enabled(a, key), enabled(b, key)
    print(f"{key}: selection {len(ea)} blocks, shipped {len(eb)} enabled blocks")
    if len(ea) != len(eb):
        print(f"  COUNT DIFFERS")
        diffs += 1
        continue
    for x, y in zip(ea, eb):
        if x["name"] != y["name"]:
            print(f"  ORDER DIFF: {x['name']} vs {y['name']}")
            diffs += 1
            continue
        for k in sorted(set(x) | set(y)):
            if k == "enable":
                continue
            if x.get(k) != y.get(k):
                print(f"  {x['name']}.{k}:")
                print(f"    selection: {x.get(k)!r}")
                print(f"    shipped:   {y.get(k)!r}")
                diffs += 1

print("identical" if diffs == 0 else f"{diffs} differences")
sys.exit(1 if diffs else 0)
