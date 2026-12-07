#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Build a Clyth web service and check its real loopback HTTP/2 wire behavior."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[4]
PACKAGE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'benchmarks/harness/h2'), str(ROOT/'packages/native/tests')]
from h2_client import Client, frame
from response_headers import Inflater


def literal(name, value):
    # All test field strings fit in HPACK's single-byte literal length.
    assert len(name) < 127 and len(value) < 127
    return b'\x00' + bytes([len(name)]) + name + bytes([len(value)]) + value


def headers_block(method, path, extra):
    return (literal(b':method',method) + b'\x86' + literal(b':authority',b'localhost') +
            literal(b':path',path) + b''.join(literal(k,v) for k,v in extra))


def read_response(client, stream, inflater):
    headers = []
    body = bytearray()
    while True:
        prefix = client.read(9)
        size = int.from_bytes(prefix[:3],'big')
        kind,flags = prefix[3:5]
        sid = int.from_bytes(prefix[5:9],'big') & 0x7fffffff
        data = client.read(size)
        if kind == 4 and flags & 1 == 0:
            client.socket.sendall(frame(4,1,0))
        if kind in (3,7):
            raise RuntimeError(f'protocol error frame {kind} on stream {sid}: {data!r}')
        if sid != stream:
            continue
        if kind == 1:
            assert flags & 4
            headers = inflater.decode(data)
        if kind == 0:
            body.extend(data)
        if kind in (0,1) and flags & 1:
            assert headers
            return dict(headers),bytes(body)


def test(server, directory):
    cases = [
        ('GET','/hello/Ada?tab=1', [], None, 200, b'Hello Ada', b'text/plain'),
        ('GET','/hello/A%2FB', [], None, 200, b'Hello A%2FB', b'text/plain'),
        ('GET','/hello/', [], None, 404, b'Not Found', b'text/plain'),
        ('HEAD','/hello/Ada', [], None, 200, b'', b'text/plain'),
        ('GET','/query?tab=1&name=a%2Fb', [], None, 200, b'tab=1&name=a%2Fb', b'text/plain'),
        ('GET','/hello/Ada', [(b'x-paused',b'yes')], None, 503, b'Temporarily paused', b'text/plain'),
        ('POST','/echo', [], b'{"items":[1, 2]}', 200, b'{"items":[1,2]}', b'application/json'),
        ('POST','/echo', [], b'{"a":', 400, b'Invalid JSON', b'text/plain'),
        ('POST','/bytes', [], b'A\x00B', 200, b'A\x00B', b'application/octet-stream'),
        ('GET','/parts', [(b'x-part',b'left'),(b'x-part',b'right')], None, 200, b'leftright', b'text/plain'),
        ('PUT','/echo', [], None, 404, b'Not Found', b'text/plain'),
        ('GET','/fail', [], None, 500, b'Internal Server Error', b'text/plain'),
        ('GET','/hello/StillAlive', [], None, 200, b'Hello StillAlive', b'text/plain'),
    ]
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1',0))
        port = reserve.getsockname()[1]
    log = directory/'service.log'
    checked = []
    with log.open('wb') as logs, subprocess.Popen([server,str(port)],cwd=directory,stdout=logs,stderr=logs) as proc:
        try:
            deadline = time.monotonic()+8
            while True:
                try:
                    client = Client(port)
                    break
                except OSError:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f'listener unavailable: {log.read_text()}')
                    time.sleep(.03)
            with closing(client):
                inflater = Inflater()
                try:
                    for ix,(method,path,extra,payload,status,body,media) in enumerate(cases):
                        stream = 2*ix+1
                        client.socket.sendall(frame(1,5 if payload is None else 4,stream,
                            headers_block(method.encode(),path.encode(),extra)))
                        if payload is not None:
                            client.socket.sendall(frame(0,1,stream,payload))
                        got,content = read_response(client,stream,inflater)
                        assert got[b':status']==str(status).encode() and got[b'content-type']==media, (path,got)
                        assert body==content and int(got[b'content-length'])==(9 if method=='HEAD' else len(body)), (path,content,got)
                        checked.append({'method':method,'path':path,'status':status,'bytes':len(body)})
                finally:
                    inflater.close()
            # An incomplete header block on one peer must not stall another.
            with closing(Client(port)) as first, closing(Client(port)) as second:
                a, b = Inflater(), Inflater()
                try:
                    fields = headers_block(b'GET', b'/hello/First', [])
                    first.socket.sendall(frame(1,1,1,fields[:4]))
                    second.socket.sendall(frame(1,5,1,headers_block(b'GET',b'/hello/Second',[])))
                    assert read_response(second,1,b)[1] == b'Hello Second'
                    first.socket.sendall(frame(9,4,1,fields[4:]))
                    assert read_response(first,1,a)[1] == b'Hello First'
                finally:
                    a.close()
                    b.close()
            # Use nghttp2's decoded disposition for both cookies and repeated requests.
            with closing(Client(port)) as extra_client, closing(Inflater()) as inflater:
                for stream,path in [(1,b'/redirect'),(3,b'/redirect'),(5,b'/empty'),(7,b'/bad-response')]:
                    extra_client.socket.sendall(frame(1,5,stream,headers_block(b'GET',path,[])))
                    got,content=read_response(extra_client,stream,inflater)
                    if path==b'/redirect':
                        assert got[b':status']==b'303' and got[b'location']==b'/hello/Ada' and not content
                        assert got[b'set-cookie']==b'theme=light'
                        assert [flags & 1 for name,flags in inflater.last_field_flags if name==b'set-cookie']==[1,1]
                    elif path==b'/empty':
                        assert got[b':status']==b'204' and b'content-length' not in got and not content
                    else:
                        assert got[b':status']==b'500' and b'x-provisional' not in got and b'connection' not in got
                    checked.append({'method':'GET','path':path.decode(),'status':int(got[b':status']),'bytes':len(content)})
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(timeout=5)==0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--compiler',type=Path,default=ROOT/'dist/clythc')
    args = parser.parse_args()
    cli = args.compiler.resolve(strict=True); out = args.out.resolve()
    out.mkdir(exist_ok=True,parents=True)
    def build(*args):
        subprocess.run([cli,*args],cwd=out,check=True)
    build('build-module',ROOT/'packages/native/h2o','--name','h2wire','-o','h2wire.cmod')
    dependency = ['--module','h2wire=h2wire.cmod']
    build('build-module',PACKAGE,'--name','web',*dependency,'-o','web.cmod')
    both = [*dependency,'--module','web=web.cmod']
    build('build',PACKAGE/'examples/hello.clyth',*both,'-o','hello')
    build('build',PACKAGE/'examples/service.clyth',*both,'-o','service')
    assert subprocess.run([out/'service','65536'],cwd=out).returncode==2
    notices = json.loads((out/'service.licenses.json').read_bytes())
    assert 'h2o' in {component['id'] for component in notices['components']}
    cases = test(out/'service',out)
    receipt = {'sdk':json.loads(subprocess.check_output([cli,'--metadata']))['release'],
        'binarySha256':hashlib.sha256((out/'service').read_bytes()).hexdigest(),
        'protocol':'h2c prior knowledge','listener':'loopback','cases':cases,'separatePeersWhileContinuationPending':True,
        'concurrentPeerResponses':2,'invalidPortExit':2,'h2oNotice':True,'signalExit':0}
    (out/'wire.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f'{len(cases)} HTTP/2 request/response cases and two interleaved peer responses passed; clean SIGTERM shutdown')


if __name__=='__main__':
    main()
