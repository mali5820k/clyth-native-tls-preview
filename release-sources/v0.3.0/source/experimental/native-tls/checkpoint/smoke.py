#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Relocate an extracted supplemental distribution and exercise its native programs."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

def smoke(bundle):
    sys.path.insert(0,str(bundle/'source/packages/incubator/tlsclient/tests'))
    from interop import issue
    observations={}
    with tempfile.TemporaryDirectory() as working:
        stage=Path(working)
        def run(*args,expected=0):
            p=subprocess.run(args,cwd=stage,stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
            if p.returncode!=expected: raise RuntimeError((args,p.returncode,p.stderr))
            return (p.stdout+p.stderr).decode()
        name=run(bundle/'registry/bin/clythp','--version').strip()
        if 'clythp 0.3.0' not in name:raise ValueError(name)
        observations['packageClient']=name
        assert 'rsa-signer' in run(bundle/'signer/rsa-signer',expected=2)
        issue(stage)
        run('openssl','x509','-in','leaf.pem','-outform','DER','-out','leaf.der')
        run('openssl','rsa','-in','leaf.key','-traditional','-outform','DER','-out','private.der')
        (stage/'private.der').chmod(0o600)
        for profile,group in [('x25519','X25519'),('x25519-p256','prime256v1')]:
            prefix=bundle/profile/'bin'
            run(prefix/'feed',expected=2)
            with tempfile.TemporaryDirectory(dir=stage) as isolated:
                result=subprocess.run([prefix/'peer'],cwd=isolated,stdin=subprocess.DEVNULL,timeout=5,capture_output=True)
                assert result.returncode==3 and (Path(isolated)/'failure').stat().st_size
            with socket.socket() as reserve:
                reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
            peer=subprocess.Popen([bundle/'signer/rsa-signer','private.der','leaf.der','api.example.test',prefix/'https-service','leaf.der',str(port),'api.example.test','http/1.1'],
                                  cwd=stage,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                ctx=ssl.create_default_context(cafile=str(stage/'root.pem'))
                ctx.maximum_version=ctx.minimum_version=ssl.TLSVersion.TLSv1_3
                ctx.set_alpn_protocols(['http/1.1']);ctx.set_ecdh_curve(group)
                limit=time.monotonic()+12
                while True:
                    try: raw=socket.create_connection(('127.0.0.1',port),timeout=7);break
                    except ConnectionRefusedError:
                        if peer.poll() is not None or time.monotonic()>=limit:raise
                        time.sleep(.03)
                with raw,ctx.wrap_socket(raw,server_hostname='api.example.test') as sock:
                    assert sock.selected_alpn_protocol()=='http/1.1' and sock.version()=='TLSv1.3'
                    sock.sendall(b'GET /hello/Ada HTTP/1.1\r\nHost: api.example.test\r\n\r\n')
                    buf=b''
                    while b'Hello Ada' not in buf and len(buf)<65536:
                        piece=sock.recv(8192)
                        if not piece: break
                        buf+=piece
                    if not buf.startswith(b'HTTP/1.1 200 ') or not buf.endswith(b'Hello Ada'):raise ValueError(buf)
                    observations[profile]={'offeredGroup':group,'protocol':sock.version(),'cipher':sock.cipher()[0],'alpn':sock.selected_alpn_protocol(),'response':'200 Hello Ada'}
                    sock.unwrap().close()
            finally:
                peer.terminate()
                try: peer.wait(timeout=3)
                except subprocess.TimeoutExpired:peer.kill();peer.wait()
                peer.stderr.close()
    return observations

if __name__=='__main__':print(json.dumps(smoke(Path(sys.argv[1]).resolve()),indent=2))
