# Turn a selection of algorithms into (a) the oqs-template/generate.yml the fork's
# generator consumes and (b) the runtime inventory the NixOS module writes into
# sshd_config / ssh_config.
#
# Why this file exists
# ====================
#
# Before it, the two sides were kept in sync by hand: scratch/generate.yml said what
# the *binary* implements, lib/algorithms.nix said what the *config* offers, and
# nothing checked that they agreed. That is how the composite host key on freedom ended
# up configured but never generated: the config named a key type the build did not have.
#
# Now one selection produces both. A selection is which KEM blocks to enable, which
# signature blocks to enable, and for each signature which classical partner(s) to
# composite it with. The composites are the interesting part: the fork builds them
# from `mix_with` in generate.yml, so "falcon-1024 + rsa3072" is a selection edit, not
# C code.
#
# The ceiling is checked here, at eval time
# -----------------------------------------
#
# ssh-keyscan.c gives every key type a bit in a mask. The classic types are hardcoded
# at shifts 1..6 (KT_RSA .. KT_MLDSA44_ED25519); the generated fragment starts at 7 and
# adds one shift per enabled signature plus one per composite. The mask is a uint64_t
# but ssh-keyscan.c switches on `int c_keytype`, so each case label is (1<<N) converted
# to int:
#
#   1<<31 -> 2147483648 as uint64, -2147483648 as int   (INT_MIN, distinct)
#   1<<32 -> 4294967296 as uint64,              0 as int
#   1<<33 -> 8589934592 as uint64,              0 as int  <- collides with 1<<32
#
# so the last shift that fits is 32, i.e. 26 generated key types. Measured at 24, 25,
# 26, 27 and 513 with scratch/ceiling.nix; see docs/adr/0006.
#
# Without this file a selection over the ceiling fails deep in the C with
# "duplicate case value" after a full dependency build. With it, `nix eval` says how
# many key types the selection asks for and which signature pushed it over.
#
# The second fork constraint checked here is the ssh-rsa.c one:
# oqs-template/ssh-rsa.c/list_l1_rsa_hybrids.fragment emits
#
#     if (strcmp(ident, "rsa-sha2-256") == 0 ||
#         <fragment: strcmp(...) == 0 || ... )
#         return SSH_DIGEST_SHA256;
#
# and the closing paren is emitted only on the last RSA hybrid of the last enabled
# level-1 signature. Enable a level-1 signature with no RSA hybrid as the last level-1
# one and ssh-rsa.c fails with "expected expression before 'return'" — before
# ssh-keyscan.c is even reached. So: the last enabled level-1 signature must have an
# rsa3072 partner.
{
  inventory ? import ./inventory.nix,
}:

let
  inherit (builtins)
    length
    map
    filter
    head
    all
    any
    concatLists
    ;

  # builtins has no reverseList; only lib.reverseList, and this file is imported
  # without pkgs.lib so it has to do its own.
  reverseList = builtins.foldl' (acc: x: [ x ] ++ acc) [ ];

  # The ssh-keyscan.c mask ceiling, generated key types only. See the header comment.
  maxKeyTypes = 26;

  # The classical half of a composite. The fork's fragments key off `rsa: true` versus
  # an `openssl_nid`, so these two shapes are not interchangeable.
  classical = {
    rsa3072 = {
      name = "rsa3072";
      rsa = true;
    };
    ecdsa_nistp256 = {
      name = "ecdsa_nistp256";
      openssl_nid = "NID_X9_62_prime256v1";
    };
    ecdsa_nistp384 = {
      name = "ecdsa_nistp384";
      openssl_nid = "NID_secp384r1";
    };
    ecdsa_nistp521 = {
      name = "ecdsa_nistp521";
      openssl_nid = "NID_secp521r1";
    };
  };

  kexIndex = builtins.listToAttrs (
    map (k: {
      name = k.name;
      value = k;
    }) inventory.kex
  );

  sigIndex = builtins.listToAttrs (
    map (s: {
      name = s.name;
      value = s;
    }) inventory.sig
  );

  # ---- selection normalisation ----------------------------------------------------
  #
  # sig entries may be a bare name or { name, mix }. mix is a list of keys from
  # `classical`; omitting it keeps the fork's default pairing for that level.
  # `mix = null` means "whatever the inventory pairs this with", which is what a bare
  # name means too. `mix = [ ]` is a real choice: a pure post-quantum key with no
  # composite at all. A submodule always materialises its defaults, so the two have to
  # be distinguishable or `{ name = "ml_dsa_87"; }` would silently drop the composite.
  normSig = e: if builtins.isString e then { name = e; } else e;

  resolveSig =
    e:
    let
      sel = normSig e;
      base =
        sigIndex.${sel.name}
          or (throw "lib.selection: signature '${sel.name}' is not in lib/inventory.nix");
      mix =
        if (sel.mix or null) == null then
          base.mixWith
        else
          map (
            m:
            classical.${m}
              or (throw "lib.selection: composite partner '${m}' for '${sel.name}' is not one of ${builtins.concatStringsSep ", " (builtins.attrNames classical)}")
          ) sel.mix;
    in
    base
    // {
      inherit mix;
      enable = true;
    };

  # A KEX hybrid is named by its curve: "nistp256", "nistp384", "nistp521" or
  # "x25519". The pretty_name (the wire name) comes from the inventory, because the
  # fork's own suffixes are not uniform: frodokem hybrids carry an "r2", bike carries
  # "r4", kyber carries "r3-d00", and ml_kem_768's nistp256 hybrid is
  # mlkem768nistp256-sha256 with no ecdh- prefix at all.
  curveOf = m: if m.x25519 or false then "x25519" else m.name;

  resolveKex =
    e:
    let
      sel = if builtins.isString e then { name = e; } else e;
      base =
        kexIndex.${sel.name} or (throw "lib.selection: KEM '${sel.name}' is not in lib/inventory.nix");
      byCurve = builtins.listToAttrs (
        map (m: {
          name = curveOf m;
          value = m;
        }) base.mixWith
      );
      pick =
        c:
        byCurve.${c} or (throw ''
          lib.selection: '${sel.name}' has no ${c} hybrid in lib/inventory.nix.
          Available: ${builtins.concatStringsSep ", " (builtins.attrNames byCurve)}
        '');
      mix = if (sel.mix or null) == null then base.mixWith else map pick sel.mix;
    in
    base
    // {
      inherit mix;
      enable = true;
    };

  # ---- the key-type count, and the two fork constraints ---------------------------

  # (name, count) pairs, so an over-ceiling error can name the signature that did it.
  running =
    sigs:
    let
      step = acc: s: {
        n = acc.n + 1 + length s.mix;
        at = acc.at ++ [
          {
            sig = s.name;
            total = acc.n + 1 + length s.mix;
          }
        ];
      };
      fold = builtins.foldl' step {
        n = 0;
        at = [ ];
      } sigs;
    in
    {
      total = fold.n;
      perSig = fold.at;
    };

  checkKeyTypes =
    sigs:
    let
      r = running sigs;
      over = filter (x: x.total > maxKeyTypes) r.perSig;
    in
    if over == [ ] then
      sigs
    else
      throw ''
        lib.selection: this selection needs ${toString r.total} key types, and the
        ssh-keyscan.c key-type mask caps the fork at ${toString maxKeyTypes}.

        ${(head over).sig} is the signature that crosses it (running total ${toString (head over).total}).

        Each enabled signature costs 1 key type and each composite partner costs 1 more.
        Drop a composite partner or drop a signature. The shipped build uses 24, so
        there are ${toString (maxKeyTypes - 24)} key types of headroom.
      '';

  # The ssh-rsa.c closing-paren constraint, checked rather than discovered by the
  # compiler: the last enabled level-1 signature must have an rsa3072 partner.
  # Returns the list unchanged so the check is forced by normal use of the result.
  checkLevel1Rsa =
    sigs:
    let
      level1 = filter (s: s.level == 1) sigs;
      last = head (reverseList level1);
    in
    if level1 == [ ] || any (m: m.rsa or false) last.mix then
      sigs
    else
      throw ''
        lib.selection: '${last.name}' is the last enabled level-1 signature and has no
        rsa3072 partner. oqs-template/ssh-rsa.c/list_l1_rsa_hybrids.fragment emits the
        closing paren of its strcmp chain only on the last RSA hybrid of the last
        level-1 signature, so ssh-rsa.c fails to compile with
        "expected expression before 'return'". Give '${last.name}' an rsa3072 partner
        or order a level-1 signature with one after it.
      '';

  yamlVal =
    v:
    if v == true then
      "true"
    else if v == false then
      "false"
    else if builtins.isInt v then
      builtins.toString v
    else if builtins.isString v then
      "'${v}'"
    else
      throw "lib.selection: cannot emit ${builtins.typeOf v} as YAML";

  emitMix =
    mix:
    if mix == [ ] then
      [ "    mix_with: []" ]
    else
      [ "    mix_with:" ]
      ++ concatLists (
        map (
          m:
          [
            "      -"
          ]
          ++ map (k: "        ${k}: ${yamlVal m.${k}}") (builtins.attrNames m)
        ) mix
      );

  emitKex =
    k:
    [
      "  -"
      "    family: '${k.family}'"
      "    name: '${k.name}'"
      "    enable: true"
      "    hash: '${k.hash}'"
      "    pretty_name: '${k.prettyName}'"
    ]
    ++ emitMix k.mix;

  emitSig =
    s:
    [
      "  -"
      "    family: '${s.family}'"
      "    name: '${s.name}'"
      "    enable: true"
      "    level: ${toString s.level}"
    ]
    ++ (if s ? prettyName then [ "    pretty_name: '${s.prettyName}'" ] else [ ])
    ++ emitMix s.mix;

  # ---- the runtime inventory, derived from the same selection ---------------------

  # Wire names, exactly as the fork's fragments derive them:
  #   pure:      ssh-<pretty_name or name-without-underscores>
  #   rsa:       ssh-<partner name>-<pretty>            (rsa3072 keeps its name)
  #   ecdsa:     ssh-<partner name, _ -> ->-<pretty>
  prettyOf = s: s.prettyName or (builtins.replaceStrings [ "_" ] [ "" ] s.name);

  wireNamePure = s: "ssh-${prettyOf s}";

  wireNameMix =
    s: m:
    "ssh-"
    + (if m.rsa or false then m.name else builtins.replaceStrings [ "_" ] [ "-" ] m.name)
    + "-"
    + prettyOf s;

  # ssh_host_<...>_key. The wire name for the upstream composite carries @ and dots,
  # which make a bad filename, so the path is the wire name minus ssh-/suffix, dashes
  # to underscores.
  pathNameOf =
    wire:
    builtins.replaceStrings [ "-" ] [ "_" ] (
      builtins.replaceStrings [ "ssh-" ] [ "" ] (builtins.replaceStrings [ "@openssh.com" ] [ "" ] wire)
    );

  signatureKeysOf =
    sigs:
    concatLists (
      mapIndices (
        i: s:
        [
          {
            keygenType = wireNamePure s;
            wireName = wireNamePure s;
            pathName = pathNameOf (wireNamePure s);
            family = s.family;
            level = s.nistLevel;
            buildLevel = s.level;
            # liboqs' own alg_version: "FIPS204", "FIPS205", "round2",
            # "20211101 with PQClean patches". How far the scheme has got, which is the
            # tie-breaker inside a NIST category.
            standard = s.standard or "";
            composite = false;
            sigOrder = i;
            partnerRank = 0;
          }
        ]
        # The one post-quantum host key the fork does not generate: ssh-mldsa-eddsa.c
        # has no OQS_TEMPLATE_FRAGMENT markers at all, it is compiled in by USE_MLDSA
        # (defines.h, always 1), and its ssh-keyscan.c mask bit is hardcoded at shift 6
        # next to the classic types — so it costs no key types from the 26-key budget.
        # It is ML-DSA-44 + Ed25519, and it is the only post-quantum host key stock
        # OpenSSH 10.6 has a name for. It sits with its own family, right after the
        # pure ML-DSA-44 key and before that key's classical composites.
        ++ (if s.name == "ml_dsa_44" then [ (upstreamComposite i) ] else [ ])
        ++ map (m: {
          keygenType = wireNameMix s m;
          wireName = wireNameMix s m;
          pathName = pathNameOf (wireNameMix s m);
          family = "${s.family} + ${if m.rsa or false then "RSA-3072" else "ECDSA"}";
          level = s.nistLevel;
          buildLevel = s.level;
          standard = s.standard or "";
          composite = true;
          sigOrder = i;
          # ECDSA before RSA. The shipped proposal order puts every ECDSA hybrid ahead
          # of the RSA hybrid of the same signature, which is also the better order:
          # the ECDSA half is smaller and faster to verify.
          partnerRank = if m.rsa or false then 2 else 1;
        }) s.mix
      ) (builtins.genList (i: i) (length sigs)) sigs
    );

  mapIndices =
    f: idxs: xs:
    map (i: f i (builtins.elemAt xs i)) idxs;

  upstreamComposite = i: {
    # keygenType and wireName differ here, and getting it backwards is the usual reason
    # a post-quantum host key silently never gets generated: `ssh-keygen -t
    # ssh-mldsa44-ed25519` fails with "unknown key type", `ssh-keygen -t
    # mldsa44-ed25519` works.
    keygenType = "mldsa44-ed25519";
    wireName = "ssh-mldsa44-ed25519@openssh.com";
    pathName = "mldsa44_ed25519";
    family = "ML-DSA-44 + Ed25519";
    level = 2;
    buildLevel = 1;
    standard = "FIPS204";
    composite = true;
    sigOrder = i;
    partnerRank = 0;
    note = "the only post-quantum host key stock OpenSSH 10.6 has a name for, under a name the fork will not parse";
  };

  # One order, used for both sides.
  #
  # The selection's list order is the proposal order: what sshd_config and ssh_config
  # get, and therefore what a peer negotiates (OpenSSH picks the first name the client
  # proposed that the server also offers, so order is the whole decision). It is also
  # the order the sigs and kexs blocks are emitted in, so it is the build order.
  #
  # It cannot be derived. The fork's own generate.yml groups signatures by family in
  # the order the OQS project chose (falcon, dilithium, SLH-DSA, ML-DSA, MAYO) while
  # the proposal order this repo uses is NIST category descending with a family
  # preference inside each category (ML-DSA, SLH-DSA, Falcon, MAYO). Neither is a sort
  # of the other, so the order is authored as data and then checked:
  #
  #   - categories non-increasing, head 5            (checks.priority-order asserts the
  #     same rule on the generated config; docs/adr/0005)
  #   - the ssh-rsa.c level-1 RSA-hybrid closing paren
  #   - the ssh-keyscan.c key-type mask ceiling
  #
  # A selection that violates one of these fails at `nix eval` with a message naming
  # the algorithm, instead of after a full dependency build at the compiler.
  # One order, used for both sides.
  #
  # The selection's list order is the proposal order: what sshd_config and ssh_config
  # get, and therefore what a peer negotiates (OpenSSH picks the first name the client
  # proposed that the server also offers, so order is the whole decision). Listing
  # ml_dsa_87 before slh_dsa_pure_sha2_256f before falcon_1024 before mayo_5 is the
  # family preference, written as data.
  #
  # The key list is then derived from it: NIST category descending, pure key before its
  # composites (a composite adds a classical dependency without adding post-quantum
  # strength), composites in the order their partners are listed, ECDSA before RSA.
  # That reproduces the order lib/algorithms.nix hand-writes today, which is what
  # checks.selection diffs.
  #
  # The build order is the same list, and three things are checked on it so a bad
  # selection fails at `nix eval` naming the algorithm, instead of after a full
  # dependency build at the compiler:
  #
  #   - categories non-increasing, head 5  (checks.priority-order asserts the same rule
  #     on the generated config; docs/adr/0005)
  #   - the ssh-rsa.c level-1 RSA-hybrid closing paren
  #   - the ssh-keyscan.c key-type mask ceiling
  sortKeys =
    keys:
    let
      rank = k: {
        level = k.level;
        composite = if k.composite or false then 1 else 0;
        sigOrder = k.sigOrder or 0;
        partnerRank = k.partnerRank or 0;
      };
      less =
        a: b:
        let
          x = rank a;
          y = rank b;
        in
        x.level > y.level
        || (
          x.level == y.level
          && (
            x.composite < y.composite
            || (
              x.composite == y.composite
              && (x.sigOrder < y.sigOrder || (x.sigOrder == y.sigOrder && x.partnerRank < y.partnerRank))
            )
          )
        );
    in
    builtins.sort less keys;

  checkProposalOrder =
    { levels, what }:
    let
      bad =
        builtins.foldl'
          (
            acc: l:
            acc
            // {
              prev = l;
              breaks = acc.breaks ++ (if l > acc.prev then [ l ] else [ ]);
            }
          )
          {
            prev = 99;
            breaks = [ ];
          }
          levels;
    in
    if bad.breaks == [ ] then
      levels
    else
      throw ''
        lib.selection: ${what} categories are not non-increasing: ${builtins.concatStringsSep ", " (map toString levels)}.
        A category ${toString (head bad.breaks)} follows a lower one, so a weaker scheme
        would be proposed before a stronger one. Reorder the selection.
      '';

  # Three key exchanges the fork does not generate from generate.yml: they are upstream
  # OpenSSH implementations, compiled in by defines.h (USE_MLKEM768X25519 and
  # USE_SNTRUP761X25519 are both `1`, with no configure flag to turn them off), and
  # named by myproposal.h rather than by a kexs block. A selection that enables the KEM
  # gets them, because `ssh -Q kex` lists them whether the selection wants them or not.
  #
  # ml_kem_768 -> mlkem768x25519-sha256
  # ntruprime_sntrup761 -> sntrup761x25519-sha512 and ...@openssh.com
  #
  # The last two are the same exchange under two names; upstream accepts both, and the
  # @openssh.com form is the one stock OpenSSH proposes.
  hardcodedHybrids = {
    ml_kem_768 = [
      {
        name = "x25519";
        x25519 = true;
        pretty_name = "mlkem768x25519-sha256";
      }
    ];
    ntruprime_sntrup761 = [
      {
        name = "x25519";
        x25519 = true;
        pretty_name = "sntrup761x25519-sha512";
      }
      {
        name = "x25519";
        x25519 = true;
        pretty_name = "sntrup761x25519-sha512@openssh.com";
      }
    ];
  };

  # Key exchange proposal names. The selection's block order *is* the proposal order —
  # it is data the repo author chose, not something derivable, and OpenSSH negotiates
  # the first name both sides have, so the order decides what actually gets used.
  #
  # Consecutive blocks of the same family and level are one group: frodokem_1344_aes and
  # frodokem_1344_shake are the same scheme with two hash choices, so their names
  # interleave rather than each block listing its own three. ml_kem_768 and ml_kem_1024
  # are different strengths and stay separate groups.
  #
  # Inside a group: hybrids before pure, because a hybrid still holds if either half
  # breaks; x25519 before an ecdh curve, because x25519 is the smaller, faster half; and
  # within a curve, the order the blocks are listed in. See docs/adr/0005.
  kexNamesOf =
    kexs:
    let
      groupKey = k: "${k.family}-${toString k.level}";

      # Group consecutive blocks: merge into the previous group when the key matches.
      # The fold carries the finished groups and the open one separately, so "the last
      # group" is a value and not a list-index trick.
      folded =
        builtins.foldl'
          (
            acc: k:
            let
              g = groupKey k;
            in
            if acc.open != null && acc.open.key == g then
              acc
              // {
                open = acc.open // {
                  blocks = acc.open.blocks ++ [ k ];
                };
              }
            else
              {
                groups = acc.groups ++ (if acc.open == null then [ ] else [ acc.open ]);
                open = {
                  key = g;
                  blocks = [ k ];
                };
              }
          )
          {
            groups = [ ];
            open = null;
          }
          kexs;

      grouped = folded.groups ++ (if folded.open == null then [ ] else [ folded.open ]);

      hybrid = k: hardcodedHybrids.${k.name} or [ ];
      x25519 = g: concatLists (map (k: filter (m: m.x25519 or false) (hybrid k ++ k.mix)) g.blocks);
      ecdh = g: concatLists (map (k: filter (m: !m.x25519 or false) k.mix) g.blocks);
      pure = g: map (k: { pretty_name = k.prettyName; }) g.blocks;

      namesOf = g: map (m: m.pretty_name) (x25519 g ++ ecdh g ++ pure g);
    in
    concatLists (map namesOf grouped);

  kexLevelOf =
    kexs:
    builtins.listToAttrs (
      concatLists (
        map (
          k:
          map (m: {
            name = m.pretty_name;
            value = k.level;
          }) k.mix
          ++ map (m: {
            name = m.pretty_name;
            value = k.level;
          }) (hardcodedHybrids.${k.name} or [ ])
          ++ [
            {
              name = k.prettyName;
              value = k.level;
            }
          ]
        ) kexs
      )
    );

  # OpenSSH's own algorithms. Not a selection choice — a peer without the fork has to
  # be able to connect, and `^` keeps these behind the post-quantum head.
  #
  # Deliberately absent, three of the 51 in `ssh -Q kex`: diffie-hellman-group1-sha1
  # (1024-bit MODP), and the two SHA-1 exchanges diffie-hellman-group14-sha1 and
  # diffie-hellman-group-exchange-sha1. The fork offers all three and they negotiate;
  # they are left out because a client that can only reach them has bigger problems than
  # the KEX choice.
  kexClassic = [
    "curve25519-sha256"
    "curve25519-sha256@libssh.org"
    "ecdh-sha2-nistp256"
    "ecdh-sha2-nistp384"
    "ecdh-sha2-nistp521"
    "diffie-hellman-group-exchange-sha256"
    "diffie-hellman-group18-sha512"
    "diffie-hellman-group16-sha512"
    "diffie-hellman-group14-sha256"
  ];

  signatureClassic = [
    "ssh-ed25519"
    "ecdsa-sha2-nistp256"
    "ecdsa-sha2-nistp384"
    "ecdsa-sha2-nistp521"
    "rsa-sha2-512"
    "rsa-sha2-256"
  ];

  # What stock OpenSSH 10.6p2 also accepts, measured with `ssh -Q` on both builds
  # rather than reasoned out. The intersection is computed, not asserted: stock's own
  # list is data here, and a selection that drops ml_kem_768 or ntruprime_sntrup761
  # shrinks it, which is exactly what stockCompatibleClient should then write.
  #
  #   stock 10.6p2  ->  16 KEX, 22 host key algorithms
  #   the fork      ->  51 KEX, 46 host key algorithms
  #
  # Host keys are the hard part: the overlap is 20 and all 20 are classic. Stock's
  # `ssh-mldsa44-ed25519` and the fork's `ssh-mldsa44-ed25519@openssh.com` are the same
  # composite key under names neither build accepts from the other, so there is no
  # post-quantum host key a stock client can be told to expect.
  stockKex = [
    "curve25519-sha256"
    "curve25519-sha256@libssh.org"
    "diffie-hellman-group14-sha1"
    "diffie-hellman-group14-sha256"
    "diffie-hellman-group16-sha512"
    "diffie-hellman-group18-sha512"
    "diffie-hellman-group1-sha1"
    "diffie-hellman-group-exchange-sha1"
    "diffie-hellman-group-exchange-sha256"
    "ecdh-sha2-nistp256"
    "ecdh-sha2-nistp384"
    "ecdh-sha2-nistp521"
    "mlkem768nistp256-sha256"
    "mlkem768x25519-sha256"
    "sntrup761x25519-sha512"
    "sntrup761x25519-sha512@openssh.com"
  ];

  stockSignatureAlgorithms = [
    "ecdsa-sha2-nistp256"
    "ecdsa-sha2-nistp384"
    "ecdsa-sha2-nistp521"
    "rsa-sha2-256"
    "rsa-sha2-512"
    "sk-ecdsa-sha2-nistp256"
    "sk-ssh-ed25519"
    "ssh-ed25519"
    "ssh-mldsa44-ed25519"
    "ssh-rsa"
    "webauthn-sk-ecdsa-sha2-nistp256"
  ];

  # What this repo ships when nobody selects anything: lib/default-selection.nix, the
  # same 16 KEMs and 10 signatures the fork's own generate.yml enables.
  defaultSelection = import ./default-selection.nix;
in
{
  kex ? defaultSelection.kex,
  sig ? defaultSelection.sig,
}@selection:
let
  # The fork constraints run before anything is emitted, so a bad selection fails at
  # `nix eval` naming the algorithm, instead of after a full dependency build at the
  # compiler. Each check returns its input unchanged, so using the result forces it.
  # `kex` and `sig` are the pattern's names, so they carry the defaults; `selection` is
  # the raw argument and has no `sig` at all when the caller passed only `kex`.
  sigs = checkLevel1Rsa (checkKeyTypes (map resolveSig sig));
  kexs = map resolveKex kex;

  kt = running sigs;
  keyTypes = kt.total;

  signatureKeys = sortKeys (signatureKeysOf sigs);
  signatureAlgorithms = map (k: k.wireName) signatureKeys;
  # checkProposalOrder returns the levels it checked, so reading signatureLevels forces
  # the check. A `let` binding nobody reads never runs.
  signatureLevels = checkProposalOrder {
    levels = map (k: k.level) signatureKeys;
    what = "signature";
  };

  hostKeys = map (k: {
    type = k.keygenType;
    path = "/etc/ssh/ssh_host_${k.pathName}_key";
  }) signatureKeys;

  kexPostQuantum = kexNamesOf kexs;
  kexLevel = kexLevelOf kexs;
  kexLevels = checkProposalOrder {
    levels = map (
      n: kexLevel.${n} or (throw "lib.selection: no NIST category for KEX '${n}'")
    ) kexPostQuantum;
    what = "key exchange";
  };

  # The intersection with stock OpenSSH 10.6p2, computed rather than asserted: drop
  # ml_kem_768 from the selection and stockCompatibleKex shrinks with it, which is
  # what stockCompatibleClient should then write.
  #
  # KEX is where the intersection is real: ML-KEM-768 and NTRU Prime hybrids are
  # upstream OpenSSH names, so a stock client can be told to expect them.
  #
  # Signatures are the empty half, and it is the classic list that survives, not the
  # post-quantum one. stockSignatureAlgorithms is stock 10.6p2's own `ssh -Q key`
  # output; intersecting it with signatureAlgorithms — which is post-quantum only —
  # returns nothing, because the one post-quantum host key stock has a name for,
  # `ssh-mldsa44-ed25519`, is spelled `ssh-mldsa44-ed25519@openssh.com` by the fork and
  # neither build accepts the other's spelling. So a stock-compatible client falls back
  # to a classic host key, and the intersection is over signatureClassic.
  stockCompatibleKex = builtins.filter (n: builtins.elem n stockKex) kexPostQuantum;
  stockCompatibleSignatures = builtins.filter (
    n: builtins.elem n stockSignatureAlgorithms
  ) signatureClassic;
in
{
  inherit sigs kexs;

  generateYml =
    "# Generated by lib/selection.nix from a services.oqs-openssh.algorithms selection.\n"
    + "# kexs cannot be empty due to myproposal.h\n"
    + "kexs:\n"
    + builtins.concatStringsSep "\n" (concatLists (map emitKex kexs))
    + "\n\nsigs:\n"
    + builtins.concatStringsSep "\n" (concatLists (map emitSig sigs))
    + "\n";

  inherit
    keyTypes
    signatureKeys
    signatureAlgorithms
    signatureLevels
    hostKeys
    kexPostQuantum
    kexLevel
    kexLevels
    kexClassic
    signatureClassic
    stockCompatibleKex
    stockCompatibleSignatures
    ;

  kexAlgorithms = kexPostQuantum ++ kexClassic;

  keyTypesPerSig = kt.perSig;

  counts = {
    signature = length signatureKeys;
    kexPostQuantum = length kexPostQuantum;
    kexClassic = length kexClassic;
    keyTypes = kt.total;
  };
}
