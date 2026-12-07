#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Verify the native signer's two-second operation watchdog and each TLS key width."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
import time

from wire import load_http
from qualify import components, require_pss

HOST='api.example.test'

def exact(stream, n, deadline):
    chunks=bytearray()
    while len(chunks)<n:
        if not select.select([stream],[],[],max(0.,deadline-time.monotonic()))[0]:
            raise TimeoutError("deadline reading from signer")
        chunk=os.read(stream.fileno(),n-len(chunks))
        if not chunk:
            raise EOFError("signer exited without a complete response")
        chunks.extend(chunk)
    return bytes(chunks)

def worker_times(cmd,n,byte_width):
    samples=[]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as child:
        try:
            assert exact(child.stdout,1,time.monotonic()+5)==b'\x01'
            for i in range(3):
                digest=hashlib.sha256(bytes([i])).digest()
                start=time.monotonic()
                child.stdin.write(digest);child.stdin.flush()
                end=start+8
                length=int.from_bytes(exact(child.stdout,2,end),'big')
                assert length==byte_width
                signature=exact(child.stdout,length,end)
                samples.append(time.monotonic()-start)
                require_pss(signature,n,digest)
            child.stdin.close()
            assert child.wait(timeout=3)==0
        finally:
            if child.poll() is None:child.kill()
    return samples

def blocked_worker(cmd):
    # Suspend after the child has consumed CPU servicing the request. The
    # real kernel alarm must terminate the worker before any signature reply.
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as child:
        try:
            assert exact(child.stdout,1,time.monotonic()+5)==b'\x01'
            stat=Path(f'/proc/{child.pid}/stat')
            ticks=lambda:sum(map(int,stat.read_text().split(') ',1)[1].split()[11:13]))
            initial=ticks(); child.stdin.write(bytes(32));child.stdin.flush()
            until=time.monotonic()+1
            while ticks()<=initial+1:
                if time.monotonic()>until: raise TimeoutError('worker failed to enter signing operation')
                time.sleep(.002)
            child.send_signal(signal.SIGSTOP)
            time.sleep(2.2)
            child.send_signal(signal.SIGCONT)
            assert child.wait(timeout=1)==-signal.SIGALRM and child.stdout.read()==b''
        finally:
            if child.poll() is None:child.kill()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('signer','service','receipt'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--previous-native',type=Path)
    args=parser.parse_args()
    gate=load_http(); signer=args.signer.resolve(); service=args.service.resolve()
    receipt=args.receipt.resolve(); receipt.parent.mkdir(parents=True,exist_ok=True)
    rows=[]
    with tempfile.TemporaryDirectory(dir=receipt.parent) as tmp:
        w=Path(tmp); gate.issue(w)
        def ssl(*args):subprocess.run(['openssl',*args],cwd=w,check=True,capture_output=True,timeout=60)
        for bits in (2048,3072,4096):
            ssl('req','-new','-newkey',f'rsa:{bits}','-nodes','-subj','/CN=unused','-keyout','leaf.key','-out','leaf.csr')
            ssl('x509','-req','-in','leaf.csr','-CA','root.pem','-CAkey','root.key','-set_serial','23',
                '-days','2','-sha256','-extfile','ext','-outform','DER','-out','leaf.der')
            ssl('rsa','-in','leaf.key','-traditional','-outform','DER','-out','key.der')
            key=w/'key.der';key.chmod(0o600); mod=components(key.read_bytes())[1][0]
            cert=w/'leaf.der'; base=[str(signer),str(key),str(cert),HOST]
            samples=worker_times(base,mod,bits//8)
            assert max(samples)<2,(bits,samples)
            old=None
            if args.previous_native:
                old=worker_times([str(args.previous_native.resolve()),*base[1:]],mod,bits//8)
            groups=[]
            for proto in ('http/1.1','h2'):
                with socket.socket() as holder:
                    holder.bind(('127.0.0.1',0)); port=holder.getsockname()[1]
                app=subprocess.Popen([*base,str(service),str(cert),str(port),HOST,proto],cwd=w)
                try:
                    context=gate.context(w/'root.pem',[proto])
                    ready=time.monotonic()+5
                    while True:
                        try:
                            gate.exchange(port,context,proto);break
                        except ConnectionRefusedError:
                            if app.poll() is not None or time.monotonic()>ready:raise
                            time.sleep(.025)
                    groups.append(proto)
                finally:
                    if app.poll() is None:app.terminate()
                    assert app.wait(timeout=5)==0
            if bits==4096:blocked_worker(base)
            rows.append({'rsaBits':bits,'requestSeconds':samples,'previousNativeSameRequestSeconds':old,
                         'verifiedTls13Alpn':groups})
    digest=lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
    receipt.write_text(json.dumps({'unit':'seconds per single-worker framed SHA-256 transcript, before independent verification',
        'nativeWorkerAlarmSeconds':2,'stalledWorkerKilledBySigalrmWithoutReply':True,'profiles':rows,
        'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),
        'sdkSignerCoreSha256':digest(signer.with_name('rsa-signer-core')),'httpsServiceSha256':digest(service),
        'fixedCpuAffinity':sorted(os.sched_getaffinity(0)), 'temporaryKeysRemoved':True},indent=2)+'\n')
    print('Verified three RSA key widths, six TLS 1.3 HTTP exchanges, and a real watchdog expiration.')

if __name__=='__main__':main()
