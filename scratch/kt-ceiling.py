# Key-type count and the ssh-keyscan.c KT mask shift, per generated file.
#
# generate.py filters config['sigs'] on enable, so only enabled blocks count. The
# mask fragment starts its counter at 6 and adds one per key type (pure + composite),
# so the last shift is 6 + key_types. ssh-keyscan.c switches on `int c_keytype`, so a
# shift of 31 overflows to 0 and collides. The shipped fork's last shift is 30.
import yaml

files = [
    "scratch/generate.yml",
    "scratch/generate-kex-all.yml",
    "scratch/generate-pure1.yml",
    "scratch/generate-pure31.yml",
    "scratch/generate-pure32.yml",
    "scratch/generate-all.yml",
]

for f in files:
    c = yaml.safe_load(open(f))
    sigs = [s for s in c["sigs"] if s.get("enable")]
    kexs = [k for k in c["kexs"] if k.get("enable")]
    kt = len(sigs) + sum(len(s["mix_with"]) for s in sigs)
    last = 6 + kt
    kex_names = sum(1 + len(k["mix_with"]) for k in kexs)
    verdict = "OVERFLOW int" if last > 30 else "fits int"
    print(f"{f}: sigs enabled {len(sigs)}, key types {kt}, last KT shift {last} -> {verdict}; kex blocks {len(kexs)}, kex names {kex_names}")
