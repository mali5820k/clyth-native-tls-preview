#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Exercise the exact native signer and frozen HTTP and TLS endpoint over real loopback."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

root=Path(__file__).resolve().parents[4]
def load_http():
    path=root/'packages/incubator/tlsserver/tests/https.py'
    spec=importlib.util.spec_from_file_location('server_https_gate',path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def run(target, service, feed, out, baseline=None):
    gate=load_http()
    out.mkdir(parents=True,exist_ok=True)
    checked=[]; sample={}
    with tempfile.TemporaryDirectory(dir=out) as work:
        w=Path(work)
        gate.issue(w)
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=w,check=True,capture_output=True)
        openssl('x509','-in','leaf.pem','-outform','DER','-out','leaf.der')
        openssl('rsa','-in','leaf.key','-traditional','-outform','DER','-out','private.der')
        os.chmod(w/'private.der',0o600)
        cmd=[str(target),str(w/'private.der'),str(w/'leaf.der'),'api.example.test']
        smoke=subprocess.run(cmd,input=b'\x80'*32,capture_output=True,timeout=15)
        if smoke.returncode or len(smoke.stdout)!=259 or smoke.stdout[:3]!=b'\1\1\0':
            raise RuntimeError(f'signer standalone framing failed: {smoke.returncode}, {len(smoke.stdout)}, {smoke.stderr!r}')
        if baseline:
            for implementation,argv in [('native',cmd),('qualified-openssl',[str(baseline),str(w/'leaf.key'),str(w/'leaf.der')])]:
                with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                    assert proc.stdout.read(1)==bytes([1])
                    times=[]
                    for byte in [6,118,45]:
                        t=time.monotonic();proc.stdin.write(bytes([byte])*32);proc.stdin.flush()
                        size=int.from_bytes(proc.stdout.read(2),'big');signature=proc.stdout.read(size)
                        times.append(time.monotonic()-t);assert size==len(signature)==256
                    proc.stdin.close();assert proc.wait(timeout=8)==0
                    sample[implementation]=times
        for proto in ('http/1.1','h2'):
            with socket.socket() as reserve:
                reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
            with subprocess.Popen([*cmd,str(service),str(w/'leaf.der'),str(port),'api.example.test',proto],cwd=w) as app:
                try:
                    client=gate.context(w/'root.pem',[proto])
                    end=time.monotonic()+8
                    while True:
                        try:
                            gate.exchange(port,client,proto)
                            break
                        except ConnectionRefusedError:
                            if app.poll() is not None or time.monotonic()>end: raise
                            time.sleep(.025)
                    kids=Path(f'/proc/{app.pid}/task/{app.pid}/children').read_text().split()
                    assert len(kids)==1
                    limits=Path(f'/proc/{kids[0]}/limits').read_text()
                    assert any(row.split()[:6]==['Max','core','file','size','0','0'] for row in limits.splitlines())
                    checked.append(f'OpenSSL client, native signer and HTTP service: {proto}, GET /hello/Ada')
                    if proto=='http/1.1':
                        gate.native_reader(feed,w,port)
                        checked.append('native TLS client JSON feed to native server')
                finally:
                    if app.poll() is None: app.terminate()
                    assert app.wait(timeout=10)==0
        for detail, mut in [('wrong DNS', [cmd[0],cmd[1],cmd[2],'wrong.example.test']),
                             ('wrong key',[cmd[0],str(w/'other.der'),*cmd[2:]])]:
            if detail=='wrong key':
                openssl('genrsa','-out','other.pem','2048')
                openssl('rsa','-in','other.pem','-traditional','-outform','DER','-out','other.der')
                os.chmod(w/'other.der',0o600)
            r=subprocess.run(mut,input=b'',capture_output=True,timeout=8)
            assert r.returncode!=0 and r.stdout==b'',detail
            checked.append(f'refused {detail} before readiness')
        for label,start,end in [('expired','20000101000000Z','20010101000000Z'),('future','20400101000000Z','20410101000000Z')]:
            openssl('x509','-req','-in','leaf.csr','-CA','root.pem','-CAkey','root.key','-set_serial','4',
                    '-sha256','-not_before',start,'-not_after',end,'-extfile','ext','-outform','DER','-out','time.der')
            r=subprocess.run([cmd[0],cmd[1],str(w/'time.der'),cmd[3]],input=b'',capture_output=True,timeout=8)
            assert r.returncode!=0 and not r.stdout
            checked.append(f'refused {label} certificate before readiness')
        (w/'link').symlink_to('private.der')
        for path in ('link','private.der'):
            if path=='private.der': os.chmod(w/path,0o644)
            r=subprocess.run([cmd[0],str(w/path),*cmd[2:]],input=b'',capture_output=True,timeout=4)
            assert r.returncode!=0 and r.stdout==b''
        checked.extend(['refused symlink and group/world readable key file','zero hard/soft core limits for private reader'])
    receipt={'checks':checked,'singleWorkerPrivateOperationSeconds2048':sample,'sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (target,target.with_name('rsa-signer-core'),service,feed)}}
    (out/'wire.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('Verified',len(checked),'native TLS signer and HTTP checks')

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    for name in ('signer','service','feed','out'): ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--baseline',type=Path)
    a=ap.parse_args()
    run(a.signer.resolve(),a.service.resolve(),a.feed.resolve(),a.out.resolve(),a.baseline.resolve() if a.baseline else None)
