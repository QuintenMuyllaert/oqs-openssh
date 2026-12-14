import base64, struct, subprocess, tempfile, os
FORK="/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1"
W=tempfile.mkdtemp()
def u32(b,i): return struct.unpack(">I", b[i:i+4])[0]
rows=[]
for t in ["ssh-mldsa-87","ssh-slhdsapuresha2256f","ssh-falcon1024","ssh-mayo5","ssh-mldsa-44","ssh-mayo2","ssh-ed25519"]:
    k=os.path.join(W,"k"); p=os.path.join(W,"p")
    subprocess.run([FORK+"/bin/ssh-keygen","-q","-t",t,"-f",k,"-N",""],check=True)
    open(p,"w").write("probe\n")
    subprocess.run([FORK+"/bin/ssh-keygen","-Y","sign","-f",k,"-n","test",p],check=True,capture_output=True)
    arm=open(p+".sig").read()
    body="".join(l for l in arm.splitlines() if not l.startswith("-----"))
    b=base64.b64decode(body)
    assert b[:6]==b"SSHSIG", b[:6]
    ver=u32(b,6); i=10
    pl=u32(b,i); i+=4; pub=b[i:i+pl]; i+=pl
    al=u32(b,i); i+=4; alg=b[i:i+al]; i+=al
    sl=u32(b,i); i+=4; sig=b[i:i+sl]; i+=sl
    rl=u32(b,i); i+=4; i+=rl
    pad=len(b)-i
    print(f"{t:26s} file={len(b):5d} pub={pl:5d} alg={al:2d} sigblob={sl:5d} reserved={rl} pad={pad}")
    print(f"{'':26s} handshake sig (algname+sigblob) = {4+al+4+sl}")
