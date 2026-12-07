#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
import argparse, hashlib, json, subprocess, tempfile
from pathlib import Path
DIGEST="985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7"
def main(vector, data, receipt):
    raw=data.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==DIGEST
    seen={"valid":[],"invalid":[]}
    corpus=json.loads(raw)
    with tempfile.TemporaryDirectory() as tmp:
        w=Path(tmp)
        for group in corpus["testGroups"]:
            if (group["keySize"],group["ivSize"],group["tagSize"])!=(128,96,128): continue
            for t in group["tests"]:
                for local,key in [("plain","msg"),("key","key"),("iv","iv"),("aad","aad")]:
                    (w/local).write_bytes(bytes.fromhex(t[key]))
                expected=bytes.fromhex(t["ct"]+t["tag"]); (w/"reference").write_bytes(expected)
                rc=subprocess.run([vector],cwd=w,timeout=5).returncode
                if t["result"]=="valid": assert rc==0 and (w/"sealed").read_bytes()==expected,t["tcId"]
                else: assert t["result"]=="invalid" and rc==4,t["tcId"]
                seen[t["result"]].append(t["tcId"])
    assert all(seen.values())
    receipt.write_text(json.dumps({"upstream":"C2SP/wycheproof","revision":"c0cfeee0654850a5f407628a00381e6e685227cd",
      "corpusSha256":DIGEST,"scope":"all AES-128/96-bit IV/128-bit tag cases","caseIds":seen},indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("vector",type=Path);p.add_argument("corpus",type=Path);p.add_argument("receipt",type=Path)
    a=p.parse_args(); main(a.vector.resolve(),a.corpus,a.receipt)
