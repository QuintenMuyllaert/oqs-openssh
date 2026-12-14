# Build a generate.yml that lands the ssh-keyscan.c key-type count on an exact
# number, so the mask ceiling is measured rather than inferred.
#
# The shipped fork's fragment has 24 key types, shifts 7 to 30. Each enabled
# signature adds 1 + len(mix_with) key types, so a signature with an empty mix_with
# adds exactly 1 and the last shift becomes 30 + added.
#
# The signatures added are level 5 with no mix_with. Level 5 matters: ssh-rsa.c's
# list_l1_rsa_hybrids.fragment closes its `if (` paren only when the last enabled
# level-1 signature has an RSA hybrid. A level-1 addition with an empty mix_with
# makes ssh-rsa.c fail with "expected expression before 'return'" before
# ssh-keyscan.c is ever reached. Level 5 leaves the level-1 list alone.
#
# Run inside nix develop:
#   python3 scratch/ceiling-exact.py 26 > scratch/ceiling-26.yml
import csv
import sys

import yaml

target = int(sys.argv[1])

a = yaml.safe_load(open("scratch/generate.yml"))
sigs = list(a["sigs"])
enabled = [s for s in sigs if s.get("enable")]
current = len(enabled) + sum(len(s.get("mix_with") or []) for s in enabled)

need = target - current
if need < 0:
    raise SystemExit(f"target {target} is below the shipped {current}")

# Level-5 signatures from liboqs 0.16.0 that generate.yml does not already carry.
have = {s["name"] for s in sigs}
levels = {}
for row in csv.reader(open("scratch/all16-probed.tsv"), delimiter="\t"):
    if row[0] == "S":
        levels[row[1]] = int(row[2])
cands = []
for line in open("scratch/sig16-map.tsv"):
    if not line.strip():
        continue
    macro, string = line.rstrip("\n").split("\t")[:2]
    if macro in have or levels.get(string) != 5:
        continue
    cands.append((macro, string))

if len(cands) < need:
    raise SystemExit(f"need {need} level-5 signatures, only {len(cands)} available")

added = []
for macro, string in cands[:need]:
    family = string.split("-")[0]
    sigs.append(
        {
            "family": family,
            "name": macro,
            "enable": True,
            "level": 5,
            "mix_with": [],
        }
    )
    added.append(macro)


def emit(block, indent=4):
    # Same shape as scratch/gen-all.py's emit. The sub-item dash goes at pad+2 and
    # its keys at pad+4; a hardcoded "  -" instead makes YAML read the mix_with
    # entries as sibling kex blocks, so mix_with loads as None and the fork's
    # fragments crash on `for curve in kex['mix_with']`.
    pad = " " * indent
    lines = ["  -"]
    for key, val in block.items():
        if key == "mix_with":
            lines.append(f"{pad}mix_with:")
            if not val:
                lines[-1] += " []"
                continue
            for sub in val:
                lines.append(f"{pad}  -")
                for k2, v2 in sub.items():
                    if isinstance(v2, bool):
                        lines.append(f"{pad}    {k2}: {'true' if v2 else 'false'}")
                    elif isinstance(v2, str):
                        lines.append(f"{pad}    {k2}: '{v2}'")
                    else:
                        lines.append(f"{pad}    {k2}: {v2}")
        elif isinstance(val, bool):
            lines.append(f"{pad}{key}: {'true' if val else 'false'}")
        elif isinstance(val, str):
            lines.append(f"{pad}{key}: '{val}'")
        else:
            lines.append(f"{pad}{key}: {val}")
    return lines


out = ["# kexs cannot be empty due to myproposal.h", "kexs:"]
for k in a["kexs"]:
    out += emit(k)
out.append("")
out.append("sigs:")
for s in sigs:
    out += emit(s)
print("\n".join(out))

new_enabled = [s for s in sigs if s.get("enable")]
new_count = len(new_enabled) + sum(len(s.get("mix_with") or []) for s in new_enabled)
print(f"# key types: {new_count}", file=sys.stderr)
print(f"# last shift: {6 + new_count}", file=sys.stderr)
print(f"# added: {added}", file=sys.stderr)
