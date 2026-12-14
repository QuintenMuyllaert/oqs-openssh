# Key-type count and the ssh-keyscan.c KT mask shift, per generated file.
#
# generate.py filters config['sigs'] on enable, so only enabled blocks count. The mask
# fragment starts its counter at 6 and adds one per key type (pure + composite); the
# classic types are hardcoded at shifts 0 to 5, so the fragment's first shift is 7 and
# the last is 6 + key_types.
#
# The mask is a uint64_t but ssh-keyscan.c switches on `int c_keytype`, so each case
# label is 1<<N converted to int. 1<<31 is INT_MIN, distinct from every other label.
# 1<<32 and 1<<33 both convert to 0, so the first collision is at 32 and the ceiling is
# 26 key types. Measured at 24, 25, 26, 27 and 513 with scratch/ceiling.nix.
import sys

import yaml

files = sys.argv[1:] or [
    "scratch/generate.yml",
    "scratch/generate-kex-all.yml",
    "scratch/generate-all.yml",
    "scratch/ceiling-25.yml",
    "scratch/ceiling-26.yml",
    "scratch/ceiling-27.yml",
]


def to_int(n):
    v = (1 << n) % (1 << 32)
    return v - (1 << 32) if v >= (1 << 31) else v


for f in files:
    c = yaml.safe_load(open(f))
    sigs = [s for s in c["sigs"] if s.get("enable")]
    kexs = [k for k in c["kexs"] if k.get("enable")]
    kt = len(sigs) + sum(len(s.get("mix_with") or []) for s in sigs)
    last = 6 + kt
    kex_names = sum(1 + len(k.get("mix_with") or []) for k in kexs)

    # Duplicate case values: labels that convert to the same int.
    seen = {}
    for i in range(kt):
        v = to_int(7 + i)
        seen[v] = seen.get(v, 0) + 1
    dupes = sum(n - 1 for n in seen.values())

    verdict = "fails" if dupes else "builds"
    print(f"{f:34} key types {kt:4}  last shift {last:4}  {verdict}  duplicate cases {dupes}")
