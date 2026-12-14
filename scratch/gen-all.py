#!/usr/bin/env python3
# Builds an "all algorithms" oqs-template/generate.yml from liboqs' own headers.
#
# Nothing here is typed by hand: the algorithm names, the liboqs strings and the
# claimed_nist_level all come out of the liboqs 0.16.0 this repo pins, read as data
# (kem16-map.tsv, sig16-map.tsv, all16-probed.tsv). The generator in the fork
# (oqs-template/generate.py) is generic — OQS_KEM_alg_{{ name }} and
# OQS_SIG_alg_{{ name }} come straight from `name:` — so enabling a family is a
# generate.yml edit, not C code.
#
# Rules, chosen to match the conventions the fork already uses:
#   hash:      level 1 -> sha256, 3 -> sha384, 5 -> sha512, 2 -> sha512
#   kex curve: level 1/2 -> nistp256 + x25519, 3 -> nistp384, 5 -> nistp521
#   sig mix:   level 1/2 -> rsa3072 + ecdsa_nistp256, 3 -> ecdsa_nistp384,
#              5 -> ecdsa_nistp521
# The families already in generate.yml keep their existing blocks untouched, so the
# diff is purely additive.
#
# Run inside `nix develop` (it needs jinja2 + pyyaml):
#   python3 scratch/gen-all.py > scratch/generate-all.yml

import csv
import re
import sys

import yaml

SCRATCH = "scratch"

NID = {
    "nistp256": "NID_X9_62_prime256v1",
    "nistp384": "NID_secp384r1",
    "nistp521": "NID_secp521r1",
}

HASH = {1: "sha256", 2: "sha512", 3: "sha384", 5: "sha512"}

KEX_CURVES = {1: ["nistp256", "x25519"], 2: ["nistp256", "x25519"], 3: ["nistp384"], 5: ["nistp521"]}

SIG_MIX = {1: ["rsa3072", "nistp256"], 2: ["rsa3072", "nistp256"], 3: ["nistp384"], 5: ["nistp521"]}


def read_map(path):
    """macro -> liboqs string, from the header's own #define lines."""
    out = {}
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            macro, string = line.rstrip("\n").split("\t")
            out[macro] = string
    return out


def read_levels(path, kind):
    """liboqs string -> claimed_nist_level, read out of the library by probe.c."""
    levels = {}
    with open(path) as f:
        for row in csv.reader(f, delimiter="\t"):
            if row[0] == kind:
                levels[row[1]] = int(row[2])
    return levels


def family_of(string):
    """Family label from the liboqs string, e.g. 'Classic-McEliece-348864' -> 'Classic McEliece'."""
    s = string
    if s.startswith("SLH_DSA"):
        return "SLH-DSA"
    if s.startswith("ML-DSA"):
        return "ML-DSA"
    if s.startswith("Falcon-padded"):
        return "Falcon-padded"
    if s.startswith("Falcon"):
        return "Falcon"
    if s.startswith("MAYO"):
        return "MAYO"
    if s.startswith("OV-"):
        return "UOV"
    if s.startswith("SNOVA"):
        return "SNOVA"
    if s.startswith("MQOM"):
        return "MQOM"
    if s.startswith("cross-rsdp"):
        return "cross-rsdp"
    if s.startswith("cross-rsdpg"):
        return "cross-rsdpg"
    m = re.match(r"([A-Za-z]+)", s)
    return m.group(1) if m else s


def wire_name(macro):
    """The fork's pure-key wire name: ssh-<macro minus underscores>."""
    return "ssh-" + macro.replace("_", "")


def kex_pretty(macro, string, hash_):
    """Pure KEX name: the liboqs string lowercased, dashes kept, hash appended."""
    base = string.lower()
    return f"{base}-{hash_}"


def hybrid_pretty(string, hash_, curve):
    base = string.lower()
    if curve == "x25519":
        return f"x25519-{base}-{hash_}@openquantumsafe.org"
    return f"ecdh-{curve}-{base}-{hash_}@openquantumsafe.org"


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    kem_map = read_map(f"{SCRATCH}/kem16-map.tsv")
    sig_map = read_map(f"{SCRATCH}/sig16-map.tsv")
    kem_levels = read_levels(f"{SCRATCH}/all16-probed.tsv", "K")
    sig_levels = read_levels(f"{SCRATCH}/all16-probed.tsv", "S")

    # The existing file, so the blocks already in it are reproduced verbatim.
    with open(f"{SCRATCH}/generate.yml") as f:
        existing = yaml.safe_load(f)

    existing_kex_names = {k["name"] for k in existing["kexs"]}
    existing_sig_names = {s["name"] for s in existing["sigs"]}

    # The fork's generate.yml uses liboqs 0.15.0 names. On the 0.16.0 pin those names
    # do not exist, so a block with one of them compiles fine and fails at runtime:
    # OQS_KEM_new("hqc_128") returns NULL. Prune them. HQC is HQC-1/3/5 in 0.16.0,
    # dilithium_2/3/5 is ml_dsa_44/65/87, slh_dsa_*_simple is slh_dsa_pure_*.
    kem_macros = set(kem_map.keys())
    sig_macros = set(sig_map.keys())

    stale_kex = [k["name"] for k in existing["kexs"] if k["name"] not in kem_macros]
    stale_sig = [s["name"] for s in existing["sigs"] if s["name"] not in sig_macros]

    kexs = [k for k in existing["kexs"] if k["name"] in kem_macros]
    for macro, string in sorted(kem_map.items()):
        if macro in existing_kex_names:
            continue
        level = kem_levels[string]
        hash_ = HASH[level]
        mix = []
        for curve in KEX_CURVES[level]:
            if curve == "x25519":
                mix.append({"name": "x25519", "x25519": True,
                            "pretty_name": hybrid_pretty(string, hash_, "x25519")})
            else:
                mix.append({"name": curve, "openssl_nid": NID[curve],
                            "pretty_name": hybrid_pretty(string, hash_, curve)})
        kexs.append({
            "family": family_of(string),
            "name": macro,
            "enable": True,
            "hash": hash_,
            "pretty_name": kex_pretty(macro, string, hash_),
            "mix_with": mix,
        })

    sigs = [s for s in existing["sigs"] if s["name"] in sig_macros]
    if mode == "all":
        new_sigs = sorted(sig_map.items())
    elif mode.startswith("sig-"):
        # Boundary test: enable the first N liboqs sigs, so the key-type count can be
        # put exactly on both sides of the ssh-keyscan.c KT mask ceiling.
        n = int(mode.split("-")[1])
        new_sigs = sorted(sig_map.items())[:n]
    elif mode.startswith("pure-"):
        # Same boundary test, with no composites: each sig adds exactly one key type,
        # so the key-type count is 24 + N and the last KT shift is 30 + N.
        n = int(mode.split("-")[1])
        new_sigs = sorted(sig_map.items())[:n]
    else:
        new_sigs = []
    for macro, string in new_sigs:
        if macro in existing_sig_names:
            continue
        level = sig_levels[string]
        mix = []
        if not mode.startswith("pure-"):
            for m in SIG_MIX[level]:
                if m == "rsa3072":
                    mix.append({"name": "rsa3072", "rsa": True})
                else:
                    mix.append({"name": "ecdsa_" + m, "openssl_nid": NID[m]})
        sigs.append({
            "family": family_of(string),
            "name": macro,
            "enable": True,
            "level": level,
            "mix_with": mix,
        })

    # Emit with the same block shape the fork uses: `-` on its own line, then
    # indented keys, mix_with as a nested list. Generic over keys so the blocks
    # already in generate.yml come out identical, pretty_name included: dropping it
    # would rename the wire name (ml_dsa_44 -> ssh-mldsa44 instead of ssh-mldsa-44).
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

    out = ["# kexs cannot be empty due to myproposal.h", "kexs:"]
    for k in kexs:
        out += emit(k)

    out.append("")
    out.append("sigs:")
    for s in sigs:
        out += emit(s)

    print("\n".join(out))

    kex_new = sum(1 for k in kexs if k["name"] not in existing_kex_names)
    sig_new = sum(1 for s in sigs if s["name"] not in existing_sig_names)
    # Only enabled sig blocks get a KT_ define in ssh-keyscan.c. The generator emits
    # the mask from the sigs it actually turns on, so counting disabled blocks here
    # over-reports: the shipped file has 26 sig blocks but 24 fragment key types.
    enabled = [s for s in sigs if s.get("enable")]
    key_types = len(enabled) + sum(len(s.get("mix_with") or []) for s in enabled)
    kex_names = sum(1 + len([c for c in k["mix_with"]]) for k in kexs)
    print(f"# mode: {mode}", file=sys.stderr)
    print(f"# kex blocks: {len(kexs)} (+{kex_new})", file=sys.stderr)
    print(f"# sig blocks: {len(sigs)} (+{sig_new})", file=sys.stderr)
    print(f"# pruned kex (not in liboqs 0.16.0): {len(stale_kex)} {stale_kex}", file=sys.stderr)
    print(f"# pruned sig (not in liboqs 0.16.0): {len(stale_sig)} {stale_sig}", file=sys.stderr)
    print(f"# key types: {key_types}", file=sys.stderr)
    print(f"# kex names: {kex_names}", file=sys.stderr)


if __name__ == "__main__":
    main()
