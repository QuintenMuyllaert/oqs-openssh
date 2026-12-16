import sys

# manifest.tsv lines:  label<TAB>want<TAB>bin
# want = the store path gvfs was told to bake
# bin  = the binary it baked it into
#
# The comparison is host-side on purpose. Doing it inside a Nix builder is what made the
# earlier sweeps abort: a grep that matches nothing exits 1, bash -e kills the builder, and
# the verdict never gets written.
for line in open(sys.argv[1]):
    line = line.rstrip("\n")
    if not line:
        continue
    label, want, binp = line.split("\t")
    hash_ = want.split("/")[2].split("-")[0]
    try:
        data = open(binp, "rb").read()
    except OSError as e:
        print(f"{label:22s} BUILD-FAIL  {e}")
        continue

    frags = [f.decode("latin1") for f in data.split(b"\0") if hash_.encode() in f]
    exact = want.encode() in data
    if exact:
        print(f"{label:22s} OK          baked == want")
    elif frags:
        print(f"{label:22s} MANGLED     want: {want}")
        for f in sorted(set(frags)):
            print(f"{'':24s}got:  {f}")
    else:
        print(f"{label:22s} ABSENT      want: {want}  (no fragment holds the store hash)")
