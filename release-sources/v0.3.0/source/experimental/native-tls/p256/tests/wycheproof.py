#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Run every pinned SEC1 P-256 ECDH fixture through the production-compiled native module."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
PIN="c0cfeee0654850a5f407628a00381e6e685227cd"
NAME="ecdh_secp256r1_ecpoint_test.json"
SHA="648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886"
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--vectors",type=Path,required=True)
    args=p.parse_args();b=args.build.resolve();original=args.vectors.read_bytes()
    assert hashlib.sha256(original).hexdigest()==SHA
    dataset=json.loads(original);stats=Counter()
    with tempfile.TemporaryDirectory(dir=b) as td:
        w=Path(td);(w/"mode").write_bytes(bytes([1]))
        for g in dataset["testGroups"]:
            for t in g["tests"]:
                # The corpus represents some scalars as signed, padded ASN.1 integers.
                # Convert this integer into the public API's fixed 32-byte secret scalar.
                scalar=int(t["private"],16)
                (w/"scalar").write_bytes(scalar.to_bytes(32,"big"))
                (w/"peer").write_bytes(bytes.fromhex(t["public"]))
                out=w/"output";out.unlink(missing_ok=True)
                status=subprocess.run([b/"peer"],cwd=w,timeout=10).returncode
                assert status in (0,1),(t["tcId"],status)
                if t["result"]=="valid":
                    assert status==0 and out.read_bytes().hex()==t["shared"],t["tcId"]
                else:
                    # RFC 8446 4.2.8.2 requires uncompressed TLS key shares.
                    if t["result"]=="acceptable":assert len(bytes.fromhex(t["public"]))==33
                    assert status==1 and not out.exists(),t["tcId"]
                stats[t["result"]]+=1
    assert sum(stats.values())==dataset["numberOfTests"]
    report={"revision":PIN,"source":f"https://github.com/C2SP/wycheproof/blob/{PIN}/testvectors_v1/{NAME}",
            "sha256":SHA,"counts":dict(stats),"acceptablePolicy":"Compressed point rejected by TLS SEC1 profile"}
    (b/"wycheproof.json").write_text(json.dumps(report,indent=2)+"\n");print(stats)
if __name__=="__main__":main()
