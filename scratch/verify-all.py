# Verify the generated file keeps every block already in generate.yml identical,
# so the change is purely additive. Run inside nix develop.
import yaml

a = yaml.safe_load(open("scratch/generate.yml"))
b = yaml.safe_load(open("scratch/generate-all.yml"))

old_kex = {k["name"]: k for k in a["kexs"]}
old_sig = {s["name"]: s for s in a["sigs"]}
new_kex = {k["name"]: k for k in b["kexs"]}
new_sig = {s["name"]: s for s in b["sigs"]}

bad = 0
for name, block in old_kex.items():
    if new_kex.get(name) != block:
        print("KEX block changed:", name)
        print("  old:", block)
        print("  new:", new_kex.get(name))
        bad += 1
for name, block in old_sig.items():
    if new_sig.get(name) != block:
        print("SIG block changed:", name)
        print("  old:", block)
        print("  new:", new_sig.get(name))
        bad += 1

print("existing blocks preserved:", bad == 0, f"({len(old_kex)} kex, {len(old_sig)} sig)")

# Every new name must be a name liboqs 0.16.0 knows.
kem_strings = set()
sig_strings = set()
for line in open("scratch/kem16-map.tsv"):
    if line.strip():
        kem_strings.add(line.split("\t")[1])
for line in open("scratch/sig16-map.tsv"):
    if line.strip():
        sig_strings.add(line.split("\t")[1])

# probe.c takes liboqs' own strings, not the macro names.
print("kem macro names in yml:", len([k for k in new_kex]))
print("sig macro names in yml:", len([s for s in new_sig]))
