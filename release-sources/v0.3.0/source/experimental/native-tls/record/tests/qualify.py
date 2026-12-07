#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Compare compiled Clyth against published GCM answers and freshly generated Go answers."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]

def run(args, **kw):
    return subprocess.run(args,check=True,**kw)

def main(out):
    rng=random.Random(38100038)
    out.mkdir(parents=True,exist_ok=True)
    sdk=ROOT/"dist/clythc"
    module=out/"aesgcm.cmod"; binary=out/"vector"; oracle=out/"oracle"
    run([sdk,"build-module",HERE.parent,"--name","aesgcm","-o",module])
    run([sdk,"build",HERE/"vector.clyth","--module",f"aesgcm={module}","-o",binary])
    run(["go","build","-trimpath","-o",oracle,HERE/"oracle.go"])
    nist=["58e2fccefa7e3061367f1d57a4e7455a","0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"]
    sizes=[(0,0),(16,0),*[(a,b) for a in [0,1,15,16,17,31,32,33,255,1024,16384,16385] for b in (0,5,16,33)],
           *[(rng.randrange(2049),rng.randrange(80)) for _ in range(96)]]
    with tempfile.TemporaryDirectory(dir=out) as work:
        w=Path(work)
        for i,(n,al) in enumerate(sizes):
            for name,size in [('key',16),('iv',12),('plain',n),('aad',al)]:
                (w/name).write_bytes(bytes(size) if i<2 else rng.randbytes(size))
            run([oracle],cwd=w)
            ref=(w/"reference").read_bytes()
            if i<2: assert ref.hex()==nist[i]
            run([binary],cwd=w)
            assert (w/"sealed").read_bytes()==ref
            # Exercise every tag position with a nonzero error; cleartext must be withheld.
            if i==9:
                for pos in range(16):
                    bad=bytearray(ref); bad[-1-pos]^=128
                    (w/"reference").write_bytes(bad)
                    assert subprocess.run([binary],cwd=w).returncode==4
    data={"primitive":"AES-128-GCM / 96-bit IV / 128-bit tag","knownAnswers":len(nist),"goDifferentialCases":len(sizes),
          "tagRejections":16,"seed":38100038,"maximumPlaintext":16385,"go":subprocess.check_output(["go","version"],text=True).strip(),
          "executableSha256":hashlib.sha256(binary.read_bytes()).hexdigest()}
    (out/"primitive.json").write_text(json.dumps(data,indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--out",required=True,type=Path);main(p.parse_args().out.resolve())
