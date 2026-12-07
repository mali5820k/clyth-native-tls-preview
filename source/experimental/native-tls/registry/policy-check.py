#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Verify server trust cutoffs and cross-signed key exclusion through the actual native package CLI."""
import argparse
import datetime as dt
import importlib.util
import json
import ssl
from pathlib import Path
import subprocess
import tempfile

def load(name):
    path=Path(__file__).with_name(name+'.py');spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
local=load('local-registry');policy=load('system-policy')
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--cli',required=True,type=Path);ap.add_argument('--out',required=True,type=Path)
    a=ap.parse_args();cli=a.cli.resolve()
    index=(local.HERE/'ecosystem/clythp/examples/local-store/clyth-repo-store.json').read_bytes()
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);local.certs(tmp,'localhost');b=tmp/'b';b.mkdir();local.certs(b,'localhost')
        def openssl(*args):
            return subprocess.run(['openssl',*args],cwd=tmp,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=15).stdout
        openssl('req','-new','-key','root.key','-subj','/CN=Clyth registry fixture','-out','cross.csr')
        (tmp/'ca-ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
        # Distinct subject names prevent accidental matching by DN alone.
        openssl('req','-x509','-new','-key',str(b/'root.key'),'-sha256','-days','2','-subj','/CN=Clyth outer CA',
                '-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-out',str(b/'outer.pem'))
        openssl('x509','-req','-in','cross.csr','-CA',str(b/'outer.pem'),'-CAkey',str(b/'root.key'),'-set_serial','919',
                '-sha256','-days','2','-extfile','ca-ext','-out','cross.pem')
        leaf=(tmp/'server.pem').read_bytes();root=(tmp/'root.der').read_bytes();outer=ssl.PEM_cert_to_DER_cert((b/'outer.pem').read_text())
        crossed=ssl.PEM_cert_to_DER_cert((tmp/'cross.pem').read_text());leafder=ssl.PEM_cert_to_DER_cert(leaf.decode())
        key=policy.keyid(root);assert policy.keyid(crossed)==key and root!=crossed
        validity=openssl('x509','-in','server.pem','-noout','-startdate','-dateopt','iso_8601').decode().strip().split('=',1)[1]
        instant=dt.datetime.strptime(validity,'%Y-%m-%d %H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
        def cut(s):return (instant+dt.timedelta(seconds=s)).strftime('%Y%m%d%H%M%SZ')
        results=[]
        for alt in (False,True):
            (tmp/'server.pem').write_bytes(leaf+((tmp/'cross.pem').read_bytes() if alt else b''))
            anchors=[outer] if alt else [root]
            with local.endpoint(tmp,{'/index.json':(200,{},index)},[]) as port:
                for label,rules,ok in [('allowed',{},True),('blocked',{key:policy.BLOCK},False),
                                    ('cutoff-before',{key:cut(-1)},False),('cutoff-equal',{key:cut(0)},True),
                                    ('cutoff-after',{key:cut(1)},True),('blocked-leaf',{policy.keyid(leafder):policy.BLOCK},False)]:
                    store=tmp/'trust.ctp';store.write_bytes(policy.encode(anchors,rules))
                    proc=subprocess.run([cli,'--registry',f'https://localhost:{port}/index.json','search'],
                        env={'HOME':td,'PATH':'/absent','CLYTHP_NATIVE_TRUST_POLICY':str(store)},cwd=tmp,capture_output=True,timeout=20)
                    success=proc.returncode==0 and proc.stdout==b'digest@0.1.0\n'
                    if ok!=success:raise RuntimeError(f'{label} cross={alt}: {proc.returncode} {proc.stderr!r} {proc.stdout!r}')
                    if not ok and not any(s in proc.stderr for s in (b'local trust policy',b'certificate path',b'certificate chain',b'anchor')):
                        raise RuntimeError(f'unexpected trust rejection {proc.stderr!r}')
                    results.append({'chain':'cross-sign' if alt else 'direct','case':label,'accepted':success})
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps({'cases':results,'core':policy.sha((cli.parents[1]/'libexec/clythp-core').read_bytes())},indent=2)+'\n')
    print(len(results),'tested')
if __name__=='__main__':main()
