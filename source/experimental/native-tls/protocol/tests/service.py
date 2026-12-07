#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Verify native signer + Clyth HTTP service with authenticated independent OpenSSL clients."""
import argparse
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
PKG=ROOT/"packages/incubator"
sys.path[:0]=[str(PKG/"http/tests"),str(PKG/"tlsclient/tests")]
from check_wire import Client,Inflater,frame,headers_block,read_response
from interop import issue

def exchange(port,protocol,suite,group):
    ctx=ssl.create_default_context(cafile="root.pem")
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.set_ecdh_curve({"X25519":"X25519","P-256":"prime256v1"}[group])
    ctx.set_alpn_protocols([protocol])
    deadline=time.monotonic()+12
    while True:
        try: sock=socket.create_connection(("127.0.0.1",port),timeout=10);break
        except ConnectionRefusedError:
            if time.monotonic()>=deadline: raise
            time.sleep(.03)
    with sock,ctx.wrap_socket(sock,server_hostname="api.example.test") as channel:
        assert channel.cipher()[:2]==(suite,"TLSv1.3") and channel.selected_alpn_protocol()==protocol,channel.cipher()
        if protocol=="h2":
            h2=Client.__new__(Client);h2.socket,h2.buffer=channel,b""
            channel.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+frame(4,0,0)+frame(1,5,1,headers_block(b"GET",b"/hello/Ada",[])))
            with closing(Inflater()) as decoder:
                fields,body=read_response(h2,1,decoder)
                status=int(fields[b":status"])
        else:
            channel.sendall(b"GET /hello/Ada HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
            with http.client.HTTPResponse(channel) as res:
                res.begin();body=res.read();status=res.status
        assert (status,body)==(200,b"Hello Ada")
        channel.unwrap().close()

def build_and_run(o,web,signer):
    cc=ROOT/"dist/clythc"
    deps=("sha256","tlskeys","aesgcm","tlsrecords","x25519","x509","tlsclient","tlsserver")
    if (o/"p256.cmod").exists(): deps=("p256",*deps)
    flags=[v for m in deps for v in ("--module",f"{m}={o}/{m}.cmod")]
    flags.extend(v for m in ("h2wire","web") for v in ("--module",f"{m}={web}/{m}.cmod"))
    for target,source in [("https-service",PKG/"tlsserver/examples/https.clyth"),("feed",PKG/"http/examples/feed.clyth")]:
        subprocess.run([cc,"build",source,*flags,"-o",o/target],check=True)
    rows=[]
    with tempfile.TemporaryDirectory() as directory:
        w=Path(directory);issue(w)
        for args in [("x509","-in","leaf.pem","-outform","DER","-out","leaf.der"),("rsa","-in","leaf.key","-traditional","-outform","DER","-out","private.der")]:
            subprocess.run(["openssl",*args],cwd=w,check=True,capture_output=True)
        (w/"private.der").chmod(0o600)
        for protocol in ("http/1.1","h2"):
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
            with subprocess.Popen([signer,"private.der","leaf.der","api.example.test",o/"https-service","leaf.der",str(port),"api.example.test",protocol],cwd=w) as service:
                try:
                    groups=("X25519","P-256") if (o/"p256.cmod").exists() else ("X25519",)
                    for suite,group in ((s,g) for s in ("TLS_AES_128_GCM_SHA256","TLS_CHACHA20_POLY1305_SHA256") for g in groups):
                        cfg=w/"peer.cnf"
                        cfg.write_text(f"openssl_conf=init\n[init]\nssl_conf=tls\n[tls]\nsystem_default=policy\n[policy]\nCiphersuites={suite}\nGroups={group}\n")
                        subprocess.run([sys.executable,"-B",__file__,"--peer",str(port),protocol,suite,group],cwd=w,env=dict(os.environ,OPENSSL_CONF=str(cfg)),check=True,timeout=20)
                        rows.append({"protocol":protocol,"suite":suite,"group":group,"status":200,"response":"Hello Ada"})
                finally:
                    service.terminate();service.wait(timeout=5)
    sums={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (cc,signer,signer.with_name("rsa-signer-core"),o/"https-service",o/"feed")}
    (o/"native-signed-http.json").write_text(json.dumps({"connections":rows,"files":sums},indent=2)+"\n")
if __name__=="__main__":
    if sys.argv[1]=="--peer":
        exchange(int(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5])
    else:
        p=argparse.ArgumentParser()
        for k in ("out","web","signer"):p.add_argument("--"+k,required=True,type=Path)
        a=p.parse_args();build_and_run(a.out.resolve(),a.web.resolve(),a.signer.resolve())
