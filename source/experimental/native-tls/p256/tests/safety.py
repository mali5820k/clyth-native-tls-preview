#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Test protected-buffer erasure, allocation failures and exact x86-64 block traces."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from qualify import ORDER

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--build",required=True,type=Path)
    ap.add_argument("--compiler",required=True,type=Path)
    args=ap.parse_args()
    b=args.build.resolve()
    sdk=args.compiler.resolve().parents[1]
    cc=sdk/"libexec/zig-c.sh"
    src=Path(__file__).parent.resolve()
    qemu=shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    assert qemu,"Install QEMU user-mode for x86-64"
    with tempfile.TemporaryDirectory(dir=b) as td:
        w=Path(td)
        env=os.environ|{"ZIG_GLOBAL_CACHE_DIR":str(b/".build/zig-global"),"ZIG_LOCAL_CACHE_DIR":str(b/".build/zig-local")}
        def run(*cmd):
            return subprocess.check_output(cmd,cwd=w,env=env,stderr=subprocess.PIPE)
        def rewrite(obj,out,mapping):
            opts=[]
            for key,value in mapping.items():opts+=["--redefine-sym",key+"="+value]
            run("objcopy",*opts,obj,out)
        run(cc,"-g0","-Wno-override-module","-c",b/"ephemeral.ll","-o","ephemeral.o")
        rewrite(b/"p256.o","instrumented.o",{**{n:"tested_"+n for n in ("malloc","calloc","realloc","free")},"getentropy":"tested_entropy"})
        objs=["instrumented.o"]
        for o in [w/"ephemeral.o",sdk/"lib/platform.o",sdk/"lib/standard.o"]:
            new="t-"+o.name
            rewrite(o,new,{"free":"tested_free","realloc":"customer_realloc"});objs.append(new)
        run(cc,"-O2","-Wl,--gc-sections",*objs,sdk/"lib/allocator.o",src/"allocator.c","-o","observed")
        def inject(at,mode,valid):
            (w/"output").unlink(missing_ok=True)
            r=subprocess.run([w/"observed"],env=env|{"P256_FAIL_ALLOC":str(at),"P256_ENTROPY":mode},cwd=w,capture_output=True,timeout=8)
            m=re.search(rb'allocations=(\d+) failed=(\d+) wiped=(\d+) entropy=(\d+) live=0',r.stderr)
            assert m and r.returncode==(0 if valid else 1) and (w/"output").exists()==valid,(at,mode,r.returncode,r.stderr)
            count,failed,wiped,entropy=map(int,m.groups());assert failed==int(at>0)
            return count,wiped,entropy
        count,wiped,entropy=inject(0,"random",True)
        assert wiped>=6 and entropy==1,(wiped,entropy)
        for i in range(1,count+1):inject(i,"random",False)
        assert inject(0,"fail",False)[2]==1
        assert inject(0,"retry",True)[2]==2
        for mode in ("zero","high"):assert inject(0,mode,False)[2]==64
        report={"allocationOrdinals":count,"protectedBuffersCheckedForZeroBeforeFree":wiped,
                "visibleProtectedExtents":[32,64,1800],"entropyCases":["fail","first invalid then valid","64 zeros","64 out-of-range"],
                "liveTrackedAllocationsAtExit":0,"machine":{}}
        cases=[1,2,0x5555, int("aa"*32,16), ORDER-1]
        groups={"peer":{"p256Ladder","p256Double","p256PointAdd","p256PointPick"},
                "field":{"p256Mul","p256Pick","p256Add","p256Sub","p256SubtractWords","p256Word","p256Put"}}
        def section(file):
            line=next(x.split() for x in run("objdump","-h",file).decode().splitlines() if x.split()[1:2]==[".text"])
            return int(line[3],16),int(line[5],16)
        for app,names in groups.items():
            twin=w/"symbols"
            run(cc,"-g0","-Wno-override-module","-Wl,--gc-sections",b/(app+".ll"),sdk/"lib/platform.o",sdk/"lib/standard.o",b/"p256.o",sdk/"lib/allocator.o","-o",twin)
            original=(b/app).read_bytes();sym=twin.read_bytes()
            va,oa=section(b/app);vs,osym=section(twin);selected={}
            for line in run("nm","-n","-S",twin).decode().splitlines():
                fields=line.split()
                if len(fields)!=4:continue
                addr,size,_,name=fields
                if name.split(".")[-1] not in names or ".p256." not in name:continue
                addr=int(addr,16);size=int(size,16)
                if size<=5:continue
                code=sym[addr-vs+osym:addr-vs+osym+size]
                assert code==original[addr-va+oa:addr-va+oa+size]
                selected[name]=(addr,size,hashlib.sha256(code).hexdigest())
            assert names=={name.split(".")[-1] for name in selected}
            filt=",".join(f"0x{v[0]:x}+0x{v[1]:x}" for v in selected.values())
            records=set()
            for scalar in cases:
                (w/"scalar").write_bytes(scalar.to_bytes(32,"big"));(w/"peer").write_bytes(b"");(w/"mode").write_bytes(b"\x00")
                log=w/"trace"
                run(qemu,"-seed","42","-d","exec,nochain","-dfilter",filt,"-D",log,b/app)
                h=hashlib.sha256();events=0
                with log.open("rb") as handle:
                    for line in handle:
                        m=re.match(rb"Trace \d+: 0x[\da-f]+ \[[\da-f]+/([\da-f]+)/",line);assert m
                        h.update(int(m[1],16).to_bytes(8,"little"));events+=1
                assert events>100;records.add((h.hexdigest(),events))
            assert len(records)==1,(app,records)
            digest,events=records.pop()
            report["machine"][app]={"equalBlockTraceAcrossCases":len(cases),"eventsPerCase":events,
                                      "blockTraceSha256":digest,"functionBytesSha256":{n:v[2] for n,v in selected.items()}}
        asm=run("objdump","-dr","--no-show-raw-insn",b/"p256.o").decode()
        (b/"p256.asm").write_text(asm)
        all_names=set.union(*groups.values())
        for name in all_names:
            for block in re.findall(r'^\S+ <[^>]+\.p256\.'+name+r'>:\n(.*?)(?:\n\n|\Z)',asm,re.M|re.S):
                assert not re.search(r'^\s*[0-9a-f]+:\s+i?div[bwlq]?\s',block,re.M),name
        report["scope"]="Native x86-64 taken blocks of the complete point ladder and representative arithmetic. Values and data addresses, microarchitectural leakage, registers and other architectures require additional review."
        (b/"safety.json").write_text(json.dumps(report,indent=2)+"\n")
        print("Passed",count,"allocation failures and",wiped,"wipe checks;",{k:v["eventsPerCase"] for k,v in report["machine"].items()})
if __name__=="__main__":
    main()
