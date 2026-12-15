# The algorithm inventory, derived from lib/default-selection.nix.
#
# This file used to be the source of truth: 25 hand-written signature keys, a
# hand-written 39-name KEX list, a hand-written kexLevel table. That is what kept the
# config side correct and the build side unmentioned — scratch/generate.yml said what
# the binary implements, this file said what the config offers, and nothing checked
# that they agreed. Which is how the composite host key on freedom ended up configured
# but never generated: sshd offering a key type the build did not have.
#
# Now this is a thin wrapper over lib/selection.nix, which is the one place a selection
# is written. The selection produces the generate.yml the fork's generator turns into C
# *and* this inventory, so a name cannot appear on one side and not the other.
#
# Everything here is still checked against the built package, just by a check instead of
# by hand:
#
#   nix build .#checks.x86_64-linux.priority-order   # every name here is in `ssh -Q`
#   nix build .#checks.x86_64-linux.sshd-config     # every host key here keygens
#   nix build .#checks.x86_64-linux.selection        # the selection reproduces the build
#
# Two names matter and they are not always the same:
#
#   keygenType  what you pass to `ssh-keygen -t` (used by services.openssh.hostKeys)
#   wireName    what goes in HostKeyAlgorithms / PubkeyAcceptedAlgorithms
#
# For 24 of the 25 they differ only by the `ssh-` prefix, and the prefixed form works
# for both. The exception is the upstream composite: `ssh-keygen -t mldsa44-ed25519`
# works but `ssh-keygen -t ssh-mldsa44-ed25519` fails, and its wire name is
# `ssh-mldsa44-ed25519@openssh.com`. Getting this backwards is the usual reason a
# post-quantum host key silently never gets generated.
#
# Verified with the fork at rev 4c308eff (OpenSSH 10.4p1 + OQS 2026-08):
#   ssh-keygen -q -t ssh-mldsa44-ed25519 -f k -N ""  -> unknown key type
#   ssh-keygen -q -t mldsa44-ed25519     -f k -N ""  -> ssh-mldsa44-ed25519@openssh.com
#
# `level` is liboqs' claimed_nist_level, read out of the probe in
# scratch/all16-probed.tsv and carried into lib/inventory.nix, not a number copied from
# a table. `standard` is liboqs' own alg_version string — "FIPS204", "FIPS205",
# "round2", "20211101 with PQClean patches" — which is how far the scheme has got, and
# the tie-breaker inside a NIST category.
#
# For a composite the level is the post-quantum part's level. The classical half adds
# nothing against the adversary this ordering is built for: a CRQC breaks Ed25519, P-256
# and RSA-3072, so `ssh-ecdsa-nistp256-mldsa-44` is a category-2 key that also needs
# P-256 to still work. `ssh-oqs.c:ssh_generic_verify` confirms both halves must verify,
# so a composite is never stronger than its post-quantum part and is one assumption
# weaker to rely on than the pure key beside it.
#
# Key exchange order: category descending, and inside a category a hybrid (post-quantum
# plus a classical exchange) before a pure post-quantum one, because a hybrid still
# holds if either half breaks. Consecutive blocks of the same family and level are one
# group, so frodokem_1344_aes and frodokem_1344_shake interleave their names instead of
# each listing its own three.
#
# mlkem1024nistp384-sha384 heads the list and stock OpenSSH 10.6p2 does not know it.
# That is safe: a stock client proposes its own list, the server matches the first name
# both sides have, and stock lands on mlkem768x25519-sha256. Measured against a server
# whose KexAlgorithms leads with mlkem1024nistp384-sha384:
#
#     fork client  -> mlkem1024nistp384-sha384   (category 5)
#     stock client -> mlkem768x25519-sha256       (category 3)
#
# Stock 10.6p2 has no category-5 KEX at all, so a stock peer caps the session at
# category 3 whatever this list leads with.
#
# Classic KEX is left in on purpose: a peer without the fork has to be able to connect.
# Deliberately absent, three of the 51 in `ssh -Q kex`: diffie-hellman-group1-sha1
# (1024-bit MODP), and the two SHA-1 exchanges diffie-hellman-group14-sha1 and
# diffie-hellman-group-exchange-sha1. The fork offers all three and they will negotiate;
# they are left out because a client that can only reach them has bigger problems than
# the KEX choice.
{ }:
let
  select = import ./selection.nix { };
  default = import ./default-selection.nix;

  s = select { };
in
{
  inherit (s)
    signatureKeys
    signatureClassic
    kexPostQuantum
    kexClassic
    kexLevel
    kexLevels
    stockCompatibleKex
    stockCompatibleSignatures
    signatureAlgorithms
    signatureLevels
    kexAlgorithms
    hostKeys
    counts
    keyTypes
    keyTypesPerSig
    generateYml
    ;

  # The selection this inventory describes, so a caller can see what was chosen rather
  # than reverse-engineering it from the wire names.
  inherit default;

  # The selection run through lib/selection.nix, so a caller can see what was chosen
  # rather than reverse-engineering it from the wire names. `select` is the bound name
  # of the imported function; writing `selection = selection { }` here is a
  # self-reference, and because Nix is lazy it does not fail until something actually
  # reads the attribute.
  selection = select { };
}
