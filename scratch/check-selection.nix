# Compare the selection-derived inventory against the hand-written lib/algorithms.nix,
# field by field, so replacing the hand-written one is a decision and not a hope.
#
#   nix eval --impure --raw -f scratch/check-selection.nix
let
  sel = import ../lib/selection.nix { };
  inv = import ../lib/algorithms.nix { };
  default = import ../lib/default-selection.nix;

  s = sel { };

  mapIndices =
    f: xs:
    let
      pairs = builtins.foldl' (
        acc: x:
        acc
        ++ [
          {
            i = builtins.length acc;
            v = x;
          }
        ]
      ) [ ] xs;
    in
    map (p: f p.i p.v) pairs;

  # The hand-written list has the hardcoded upstream composite; the selection adds it
  # too, so both are 25.
  line =
    label: a: b:
    let
      same = a == b;
      details = builtins.concatStringsSep "\n" (
        builtins.filter (x: x != "") (
          mapIndices (
            i: x:
            let
              y = if i < builtins.length b then builtins.elemAt b i else null;
            in
            if x == y then "" else "  [${toString i}] ${toString x}  !=  ${toString y}"
          ) a
        )
      );
    in
    "${label}: ${
      if same then "match" else "DIFFER"
    }  (${toString (builtins.length a)} vs ${toString (builtins.length b)})"
    + (if same || details == "" then "" else "\n${details}");

  # Set equality, ignoring order: proves nothing was dropped or invented.
  setLine =
    label: a: b:
    let
      sa = builtins.sort (x: y: x < y) a;
      sb = builtins.sort (x: y: x < y) b;
    in
    "${label} (as a set): ${if sa == sb then "same" else "DIFFERENT"}";

  # kexLevel as name=level pairs, in each list's own order.
  levelsOf = inv': builtins.map (n: "${n} = ${toString inv'.kexLevel.${n}}") inv'.kexPostQuantum;
in
builtins.concatStringsSep "\n" [
  (line "signatureAlgorithms" s.signatureAlgorithms inv.signatureAlgorithms)
  (line "signatureLevels" s.signatureLevels inv.signatureLevels)
  (line "hostKeys" s.hostKeys inv.hostKeys)
  (line "kexPostQuantum" s.kexPostQuantum inv.kexPostQuantum)
  (setLine "kexPostQuantum" s.kexPostQuantum inv.kexPostQuantum)
  (setLine "signatureAlgorithms" s.signatureAlgorithms inv.signatureAlgorithms)
  (line "kexClassic" s.kexClassic inv.kexClassic)
  (line "signatureClassic" s.signatureClassic inv.signatureClassic)
  (line "stockCompatibleKex" s.stockCompatibleKex inv.stockCompatibleKex)
  (line "kexLevel" (levelsOf s) (levelsOf inv))
  "keyTypes (generated): ${toString s.keyTypes}"
  "counts: ${builtins.toJSON s.counts}"
  "default selection: ${toString (builtins.length default.kex)} kex, ${toString (builtins.length default.sig)} sig"
]
