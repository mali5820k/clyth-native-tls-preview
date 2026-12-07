#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Observe native client alerts with the independent ChaCha20-Poly1305 wire oracle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[4]
CASES = ("record-overflow","peer-plaintext-fatal","peer-handshake-fatal","signed-cv","signed-finished",
         "wire-tag","peer-app-fatal","short-ciphertext","bad-alert-length","bad-inner-type")

def check(out):
    sys.path.insert(0, str(ROOT / "packages/incubator/tlsclient/tests"))
    from alerts import issue, trial
    modules = ["sha256","tlskeys","aesgcm","tlsrecords","x25519","x509","tlsclient"]
    if (out / "p256.cmod").is_file():
        modules.insert(0,"p256")
    flags = [v for m in modules for v in ("--module",f"{m}={out}/{m}.cmod")]
    client = out / "get"
    subprocess.run([ROOT/"dist/clythc","build",ROOT/"packages/incubator/tlsclient/examples/get.clyth",
                    *flags,"-o",client],check=True)
    with tempfile.TemporaryDirectory() as directory:
        work=Path(directory)
        issue(work)
        observations={case:trial(client,work,case) for case in CASES}
    (out/"fatal-alerts.json").write_text(json.dumps({
        "profile":"TLS 1.3 ChaCha20-Poly1305 reference peer",
        "clientSha256":hashlib.sha256(client.read_bytes()).hexdigest(),"observations":observations
    },indent=2)+"\n")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--peer-configured",action="store_true",help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.peer_configured:
        check(args.out.resolve())
    else:
        with tempfile.TemporaryDirectory() as directory:
            config=Path(directory)/"peer.cnf"
            config.write_text("openssl_conf=init\n[init]\nssl_conf=tls\n[tls]\nsystem_default=policy\n"
                              "[policy]\nCiphersuites=TLS_CHACHA20_POLY1305_SHA256\nGroups=X25519\n")
            subprocess.run([sys.executable,"-B",__file__,"--out",args.out,"--peer-configured"],check=True,
                           env=dict(os.environ,OPENSSL_CONF=str(config)))
