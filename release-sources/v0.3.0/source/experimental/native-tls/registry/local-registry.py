#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Install an authentic source package via two TLS origins using the full candidate clythp."""
import argparse
import contextlib
import hashlib
import http.server
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

HERE=Path(__file__).resolve().parents[3]
def certs(at,host):
    def openssl(*args):
        subprocess.run(['openssl',*args],cwd=at,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=20)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','2','-subj','/CN=Clyth registry fixture',
            '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign',
            '-keyout','root.key','-out','root.pem')
    openssl('x509','-in','root.pem','-outform','DER','-out','root.der')
    openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=unused','-keyout','server.key','-out','server.csr')
    (at/'extensions').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+host+'\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
    openssl('x509','-req','-days','2','-sha256','-in','server.csr','-CA','root.pem','-CAkey','root.key','-set_serial','5','-extfile','extensions','-out','server.pem')
@contextlib.contextmanager
def endpoint(directory,responses,observed):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            observed.append([self.path,self.connection.selected_alpn_protocol(),self.connection.cipher()[0]])
            status,headers,body=responses.get(self.path,(404,{},b'missing'))
            self.send_response(status)
            for k,v in headers.items():self.send_header(k,v)
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_3;context.num_tickets=0
        context.set_alpn_protocols(['http/1.1']);context.load_cert_chain(directory/'server.pem',directory/'server.key')
        server.socket=context.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield server.server_port
        finally:server.shutdown();thread.join()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--cli',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    args=p.parse_args();cli=args.cli.resolve()
    pkg=HERE/'ecosystem/clythp/examples/local-store'
    with tempfile.TemporaryDirectory() as d:
        at=Path(d);certs(at,'localhost')
        index=json.loads((pkg/'clyth-repo-store.json').read_text());row=index['packages'][0]
        data=(pkg/row['source']).read_bytes();notice=(pkg/row['notices']).read_bytes()
        before=[];after=[];r1={};r2={'/asset':(200,{},data)}
        env={'HOME':d,'PATH':'/nonexistent','CLYTHP_NATIVE_CA_DER':str(at/'root.der')}
        def call(*args,expected=0,env=env):
            result=subprocess.run([cli,*args],cwd=at,capture_output=True,env=env,timeout=20)
            if (result.returncode==0)!=(expected==0):
                raise RuntimeError('candidate registry unexpectedly returned '+str(result.returncode)+' '+(result.stderr+result.stdout).decode(errors='replace')[:400])
            return (result.stdout+result.stderr).decode()
        with endpoint(at,r1,before) as i,endpoint(at,r2,after) as j:
            origin=f'https://localhost:{i}'
            other=f'https://localhost:{j}'
            row['source']=origin+'/go';row['notices']=origin+'/notices'
            r1['/index.json']=(200,{},json.dumps(index).encode())
            r1['/go']=(302,{'Location':other+'/asset'},b'')
            r1['/notices']=(200,{},notice)
            lock=at/'pkg.lock';dest=at/'install'
            call('--registry',origin+'/index.json','lock','digest@0.1.0','-o',lock)
            call('sync',lock,'--dest',dest)
            package=dest/'current/digest@0.1.0'
            assert (package/'sources.zip').read_bytes()==data and (package/'sources.txt.licenses.json').read_bytes()==notice
            assert after and after[-1][0]=='/asset'
            assert all(evt[1]=='http/1.1' for evt in before+after)
            selected=(dest/'current').readlink()
            call('--registry',origin.replace('localhost','127.0.0.1')+'/index.json','search',expected=1)
            call('--registry',origin+'/index.json','search',expected=1,env={'HOME':d,'PATH':'/nonexistent'})
            r1['/go']=(302,{'Location':'http://localhost/insecure'},b'')
            call('sync',lock,'--dest',at/'fresh-failure',expected=1)
            assert not (at/'fresh-failure/current').exists() and (dest/'current').readlink()==selected
        call('--offline','sync',lock,'--dest',dest,env={'HOME':d,'PATH':'/nonexistent'})
    args.out.parent.mkdir(exist_ok=True,parents=True)
    args.out.write_text(json.dumps({'schemaVersion':1,'checks':['native Clyth TLS client and unmodified clythp HTTP/lock/install',
        'private RSA CA, DNS SAN and ALPN http/1.1 verified on each new connection','302 across two origins',
        'complete installed source ZIP and notice bytes match published digest package','IP SAN mismatch, missing trust and insecure redirect rejected',
        'prior installation selection preserved','offline sync with network endpoints shut down and no trust config'],
        'paths':[item[0] for item in before+after],'negotiated':sorted({item[2] for item in before+after}),
        'cliSha256':hashlib.sha256(cli.read_bytes()).hexdigest(),'coreSha256':hashlib.sha256((cli.parents[1]/'libexec/clythp-core').read_bytes()).hexdigest()},indent=2)+'\n')
    print(args.out)
if __name__=='__main__':main()
