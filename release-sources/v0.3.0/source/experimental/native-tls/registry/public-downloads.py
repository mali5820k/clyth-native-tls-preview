#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Read two small public assets through the real package manager and native TLS client."""
import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
import ssl
import subprocess
import tempfile
import threading
import urllib.parse

ASSETS = [
    ('jq', 'https://github.com/jqlang/jq/releases/download/jq-1.8.1/sha256sum.txt',
     '43580cdaf04c3ac63b9baa7fe68f28c79c5e30c3cc4fc594f87daf520626bbfa',
     'https://api.github.com/repos/jqlang/jq/releases/tags/jq-1.8.1'),
    ('six', 'https://files.pythonhosted.org/packages/94/e7/b2c673351809dca68a0e064b6af791aa332cf192da575fd474ed7d6f16a2/six-1.17.0.tar.gz',
     'ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81',
     'https://pypi.org/pypi/six/1.17.0/json')
]
HOSTS = {'github.com', 'release-assets.githubusercontent.com', 'files.pythonhosted.org'}
HERE = Path(__file__).resolve().parents[3]

def digest(content):
    return hashlib.sha256(content).hexdigest()

def b2(content):
    return hashlib.blake2b(content, digest_size=32).hexdigest()

def oracle(url, context):
    hops = []
    for _ in range(5):
        target = urllib.parse.urlsplit(url)
        if target.scheme!='https' or target.hostname not in HOSTS or target.port not in (None,443) or target.username or target.password:
            raise ValueError('unexpected public test origin')
        conn = http.client.HTTPSConnection(target.hostname,443,timeout=15,context=context)
        try:
            conn.connect()
            s = conn.sock
            path = s.get_verified_chain()
            certs = []
            for der in path:
                dump = subprocess.run(['openssl','x509','-inform','der','-noout','-text'],input=der,check=True,capture_output=True).stdout.decode()
                alg = next(line.partition(':')[2].strip() for line in dump.splitlines() if 'Public Key Algorithm:' in line)
                sig = next(line.partition(':')[2].strip() for line in dump.splitlines() if 'Signature Algorithm:' in line)
                certs.append({'sha256':digest(der),'publicKey':alg,'signature':sig})
            conn.request('GET',target.path+('?' + target.query if target.query else ''),headers={'Connection':'close','User-Agent':'clyth-release-qualification','Accept-Encoding':'identity'})
            response = conn.getresponse()
            hops.append(({'host':target.hostname,'status':response.status,'tls':s.version(),'cipher':s.cipher()[0],'verifiedPath':certs}, path[-1],url))
            if response.status in (301,302,303,307,308):
                url=urllib.parse.urljoin(url,response.getheader('Location'))
                continue
            if response.status!=200:raise ValueError(f'HTTP {response.status} at {target.hostname}')
            body=response.read(131073)
            if len(body)>131072:raise ValueError('oversized test asset')
            return hops,body
        finally:
            conn.close()
    raise RuntimeError('excessive test redirects')

def wire_probe(host, root, native, tmp):
    """Only ciphertext is relayed. The child verifies SNI, certificates and Finished."""
    rootfile=tmp/(host+'.der')
    rootfile.write_bytes(root)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
        handshake=[]
        def relay():
            try:
                client,_=listener.accept()
                with client, socket.create_connection((host,443),timeout=10) as upstream, selectors.DefaultSelector() as sel:
                    for a,b in ((client,upstream),(upstream,client)):
                        a.settimeout(9);sel.register(a,selectors.EVENT_READ,b)
                    while sel.get_map():
                        ready=sel.select(12)
                        if not ready:return
                        for k,_ in ready:
                            data=k.fileobj.recv(65536)
                            if data:
                                if k.fileobj is upstream and not handshake:
                                    handshake.append(data[:7].hex())
                                k.data.sendall(data)
                            else:
                                sel.unregister(k.fileobj)
                                try:k.data.shutdown(socket.SHUT_WR)
                                except OSError:pass
            except (OSError,TimeoutError):pass
        t=threading.Thread(target=relay,daemon=True);t.start()
        now=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%SZ')
        proc=subprocess.run([native,str(listener.getsockname()[1]),rootfile,host,now],capture_output=True,timeout=20)
        t.join(12)
        if t.is_alive():raise RuntimeError('TCP relay did not terminate')
    result={'host':host,'anchorSha256':digest(root),'trustedUTC':now,'exit':proc.returncode,'firstServerRecordPrefix':handshake}
    if proc.returncode:
        result['reason']=proc.stdout.decode(errors='replace').strip()[:200]
    else:
        result['responseBytes']=len(proc.stdout)
    return result

def native_package_verdict(cli, url, body, name, tmp, ca, transport_env=None):
    store=tmp/'store';store.mkdir(exist_ok=True)
    notices=(HERE/'ecosystem/clythp/examples/local-store/objects/9381aeea5fc8f51255e8739af2cf7eb5acffd425da16a90612a15a93f80301b0').read_bytes()
    (store/'notices').write_bytes(notices)
    results={}
    for tag,expected in [('matches',b2(body)),('wrong','0'*64)]:
        row={'name':'publicasset','version':'1.0.0','source':url,'notices':'notices','sourceBlake2b256':expected,
             'noticesBlake2b256':b2(notices),'dependencies':[],'license':'MIT','compiler':'1.0.0'}
        index=store/'index.json';index.write_text(json.dumps({'schemaVersion':1,'packages':[row]}))
        out=tmp/f'{name}-{tag}'
        proc=subprocess.run([cli,'--registry',index,'install','publicasset@1.0.0','--dest',out],capture_output=True,timeout=40,
                            env={'HOME':str(tmp),'PATH':'/nonexistent','CLYTHP_CA_FILE':str(ca),**(transport_env or {})})
        message=(proc.stdout+proc.stderr).decode(errors='replace').strip()
        required='invalid package directory' if tag=='matches' else 'package failed integrity verification'
        if proc.returncode==0 or required not in message or (out/'current').exists():
            raise RuntimeError(f'shipped CLI did not reach expected {tag} gate: '+message[:300])
        results[tag]=required
    return results

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--cli',required=True,type=Path);ap.add_argument('--native-get',required=True,type=Path)
    ap.add_argument('--ca-file',type=Path,default=Path(ssl.get_default_verify_paths().cafile or '/etc/ssl/certs/ca-certificates.crt'))
    ap.add_argument('--receipt',required=True,type=Path)
    args=ap.parse_args();cli=args.cli.resolve();native=args.native_get.resolve()
    context=ssl.create_default_context(cafile=str(args.ca_file));context.minimum_version=ssl.TLSVersion.TLSv1_3
    checks=[];probes={};trusted={digest(cert) for cert in context.get_ca_certs(binary_form=True)}
    with tempfile.TemporaryDirectory() as td:
        for name,url,expected,source in ASSETS:
            hops,body=oracle(url,context)
            if digest(body)!=expected:raise ValueError(f'upstream {name} checksum mismatch')
            if name=='jq' and (len(hops)<2 or hops[-1][0]['host']!='release-assets.githubusercontent.com'):
                raise ValueError('GitHub test did not exercise a release-asset redirect')
            for hop,root,_ in hops:
                if digest(root) not in trusted:raise ValueError('oracle anchor absent from configured trust store')
                if hop['host'] not in probes:
                    probes[hop['host']]=wire_probe(hop['host'],root,native,Path(td))
            result=native_package_verdict(cli,url,body,name,Path(td),args.ca_file)
            checks.append({'asset':name,'url':url,'upstreamMetadata':source,'sha256':expected,'bytes':len(body),'blake2b256':b2(body),
                           'shippedCliDownloadIntegrityBranches':result,'referenceHTTP':[hop for hop,_,_ in hops]})
    evidence={'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'shippedCli':digest(cli.read_bytes()),'nativeClient':digest(native.read_bytes()),
              'caBundle':digest(args.ca_file.read_bytes()),'oracle':ssl.OPENSSL_VERSION,'publicAssets':checks,'nativeTlsProbes':list(probes.values()),
              'scope':'Public foreign assets deliberately fail the Clyth ZIP gate after digest verification. TLS-only native probes use GET / on the named origin through a test-only TCP relay.'}
    args.receipt.parent.mkdir(exist_ok=True,parents=True)
    args.receipt.write_text(json.dumps(evidence,indent=2)+'\n')
    print([(r['asset'],r['bytes']) for r in checks]);print(list(probes.values()))
if __name__=='__main__':main()
