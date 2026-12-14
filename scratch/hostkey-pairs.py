# The keygenType -> host key path pairs the module uses, as a TSV.
#
# lib/algorithms.nix builds hostKeys as { type = keygenType; path = "/etc/ssh/ssh_host_${pathName}_key"; },
# and the module adds ed25519 and rsa. The pairs are evaluated out of the flake, so this
# file is derived from the module, not typed by hand.
import json

ks = json.load(open("scratch/hostkey-pairs.json"))
out = [f"{k['type']}\t{k['path']}" for k in ks]
out.append("ed25519\t/etc/ssh/ssh_host_ed25519_key")
out.append("rsa\t/etc/ssh/ssh_host_rsa_key")
open("scratch/hostkey-pairs.tsv", "w").write("\n".join(out) + "\n")
print("pairs:", len(out))
