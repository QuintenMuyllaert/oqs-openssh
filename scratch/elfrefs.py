import re, struct, subprocess, sys

OBJDUMP = subprocess.run(["bash", "-c", "command -v objdump"], capture_output=True,
                         text=True).stdout.strip() or sys.exit("no objdump")

SHF_ALLOC = 0x2  # not 0x40000000 — that was the bug in the previous version


def sections(d):
    shoff = struct.unpack_from("<Q", d, 0x28)[0]
    esz = struct.unpack_from("<H", d, 0x3A)[0]
    num = struct.unpack_from("<H", d, 0x3C)[0]
    sn = struct.unpack_from("<H", d, 0x3E)[0]
    strtab = struct.unpack_from("<Q", d, shoff + sn * esz + 24)[0]
    S = []
    for i in range(num):
        b = shoff + i * esz
        noff, typ, fl, addr, off, size = struct.unpack_from("<IIQQQQ", d, b)
        name = d[strtab + noff:d.index(b"\0", strtab + noff)].decode()
        S.append(dict(name=name, addr=addr, off=off, size=size, flags=fl))
    return S


def a2o(S, v):
    for s in S:
        if s["flags"] & SHF_ALLOC and s["addr"] <= v < s["addr"] + s["size"]:
            return s["off"] + (v - s["addr"]), s["name"]
    return None, None


def cstr(d, o):
    e = d.find(b"\0", o)
    return d[o:e].decode("latin1") if e >= 0 else None


for path in sys.argv[1:]:
    d = open(path, "rb").read()
    S = sections(d)
    dis = subprocess.run([OBJDUMP, "-d", path], capture_output=True, text=True).stdout

    print(f"=== {path}")
    hits = {}
    for m in re.finditer(r"#\s+([0-9a-f]{4,16})(\s|$)", dis):
        v = int(m.group(1), 16)
        off, sec = a2o(S, v)
        if off is None:
            continue
        s = cstr(d, off)
        if s and "openssh" in s:
            hits.setdefault(s, []).append((sec, hex(v)))

    if not hits:
        print("    no openssh string reachable from a rip-relative reference")
    for s, refs in sorted(hits.items()):
        print(f"    {len(s):3d}B {s!r}")
        for sec, v in refs[:3]:
            print(f"        from {sec} ref {v}")
    print()
