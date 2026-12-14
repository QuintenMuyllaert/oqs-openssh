# Reproduce the ssh-rsa.c generator bug found while building the ceiling fixtures.
#
# oqs-template/ssh-rsa.c/list_l1_rsa_hybrids.fragment closes the `if (` paren it
# opened in ssh-rsa.c only when the last enabled level-1 signature also has an RSA
# hybrid:
#
#     strcmp(ident, "ssh-...") == 0 {%- if outer_loop_last and loop.last -%}){%- else %} || {%- endif %}
#
# `outer_loop_last` is the last *signature* in the whole list, not the last level-1
# one. So appending a level-1 signature with an empty mix_with as the final enabled
# block leaves the chain ending in `||` immediately before `return SSH_DIGEST_SHA256`,
# and ssh-rsa.c fails to compile:
#
#     ssh-rsa.c:342:17: error: expected expression before 'return'
#     ssh-rsa.c:346:1: error: expected expression before '}' token
#
# The shipped generate.yml does not hit it: its last enabled signature is level 5.
# Any "enable one more level-1 signature" edit hits it, which is why the ceiling
# fixtures add level-5 signatures instead.
#
# Run inside nix develop, then generate against scratch/pristine:
#   python3 scratch/rsa-bug.py
#   cp scratch/rsa-bug.yml scratch/pristine/oqs-template/generate.yml
#   cd scratch/pristine && python3 oqs-template/generate.py
import yaml


def emit(block, indent=4):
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


a = yaml.safe_load(open("scratch/generate.yml"))
sigs = list(a["sigs"])
sigs.append(
    {
        "family": "CROSS",
        "name": "cross_rsdp_192_balanced",
        "enable": True,
        "level": 1,
        "mix_with": [],
    }
)

out = ["# kexs cannot be empty due to myproposal.h", "kexs:"]
for k in a["kexs"]:
    out += emit(k)
out.append("")
out.append("sigs:")
for s in sigs:
    out += emit(s)
open("scratch/rsa-bug.yml", "w").write("\n".join(out) + "\n")
print("wrote scratch/rsa-bug.yml")
