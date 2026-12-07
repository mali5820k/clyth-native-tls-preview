#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
sys.path.insert(0,str(ROOT/"packages/incubator/tlsclient/tests"))
from interop import issue

def run(out):
    deps=("sha256","tlskeys","aesgcm","tlsrecords","x25519","x509","tlsclient")
    if (out/"p256.cmod").exists(): deps=("p256",*deps)
    flags=[v for m in deps for v in ("--module",f"{m}={out}/{m}.cmod")]
    subprocess.run([ROOT/"dist/clythc","build",HERE/"update.clyth",*flags,"-o",out/"update"],check=True)
    subprocess.run(["cc","-O2","-Wall","-Wextra","-Werror",HERE/"peer.c","-lssl","-lcrypto","-o",out/"openssl-peer"],check=True)
    subprocess.run([ROOT/"dist/clythc","build",HERE/"ticket.clyth",*flags,"-o",out/"ticket-test"],check=True)
    subprocess.run([out/"ticket-test"],check=True)
    results=[]
    with tempfile.TemporaryDirectory() as work:
        w=Path(work);issue(w)
        (w/"utc").write_text(datetime.now(timezone.utc).strftime("%Y%m%d%H%M%SZ"))
        groups=["X25519"]
        if (out/"p256.cmod").exists(): groups.append("P-256")
        trials=[(s,g,c) for s in ("TLS_AES_128_GCM_SHA256","TLS_CHACHA20_POLY1305_SHA256") for g in groups for c in (False,True)]
        for suite,group,cookie in trials:
            r,wfd=os.pipe()
            try:
                with subprocess.Popen([out/"openssl-peer",suite,group,"cookie" if cookie else "ordinary"],stdin=r,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=w) as server:
                    client=subprocess.run([out/"update"],stdin=server.stdout,stdout=wfd,stderr=subprocess.PIPE,cwd=w,timeout=18)
                    server.stdout.close()
                    msg=server.stderr.read().decode().strip()
                    err=(w/"failure").read_text() if (w/"failure").exists() else ""
                    assert client.returncode==0 and server.wait(timeout=5)==0 and msg==f"{suite} 2 3 3",(client.returncode,msg,err)
                    results.append({"cipher":suite,"group":group,"cookieRetry":cookie,"tickets":2,"serverRequestedUpdates":3,"observedClientUpdateReplies":3,"authenticatedClose":True})
            finally:
                os.close(r);os.close(wfd)
    (out/"updated-epochs.json").write_text(json.dumps(results,indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);run(p.parse_args().out.resolve())
