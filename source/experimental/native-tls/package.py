#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Assemble and verify the optional x86-64 native TLS candidate from public evidence."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAME = 'clyth-native-tls-experimental-0.4.0-x86_64-linux-musl'
MODULES = ('sha256','tlskeys','aesgcm','tlsrecords','x25519','x509','tlsclient','tlsio','tlsserver')
BASES = (*[f'packages/incubator/{n}' for n in ('digest','sha256','tlskeys','x25519','x509','tlsrecords','tlsclient','tlsserver','tlsio','http')], 'packages/native/h2o','ecosystem/clythp/src')
SOURCES = ('packages/incubator/tlsclient/examples/get.clyth','packages/incubator/tlsclient/tests/alerts.py','packages/incubator/tlsclient/tests/peer.clyth','packages/incubator/tlsclient/tests/interop.py','packages/incubator/tlsserver/examples/https.clyth','packages/incubator/http/examples/feed.clyth','packages/incubator/http/tests/check_wire.py','ecosystem/clythp/native/session.c','tests/ecosystem/security/module-allocator.c','compiler/production-release.txt','LICENSE','THIRD_PARTY_PROVENANCE.md','ExternalLicenses.json')
RECEIPTS = (
    *[f'{profile}/{receipt}.json' for profile in ('combined','all-groups')
      for receipt in ('native-signed-http','updated-epochs','fatal-alerts')],
    'rsa/qualification.json','rsa/cleanup.json','rsa/control-flow.json','rsa/interop/wire.json','rsa/service-widths.json',
    'pkix/qualified.json','pkix/path/qualification.json','pkix/crls/crl-qualification.json',
    'pkix/cleanup/cleanup.json','pkix/signatures/wycheproof.json',
    'registry/policy-public.json','registry/policy-check.json','registry/path-policy.json',
    'registry/system-policy.json','registry/final-local-install.json','registry/shipped-trust.json')
RETAINED = ('p256/qualification.json','p256/safety.json','record/primitive.json','record/wycheproof.json',
    'record/safety/native-traces.json','record/safety/native-cleanup.json','record/safety/secret-zeroization.json')
def sha(data):
    return hashlib.sha256(data).hexdigest()
def encode(value):
    return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
def components():
    rows = []
    for section in ('record','rsa','x509','p256'):
        path=HERE/section/'sources.txt.licenses.json'
        for row in json.loads(path.read_bytes())['components']:
            assert row['revision'] and row['sourceHeaderNotices'] and all(i['text'] for i in row['licenseFiles'])
            rows.append(dict(row,sourceSidecar=str(path.relative_to(ROOT))))
    return {'schemaVersion':1,'scope':'Additional implementation-level notices for the experimental component closure. SDK and application-specific notices accompany every artifact.','components':rows,'original':'Clyth integration and independently authored portions retain MIT.','testReferences':['OpenSSL, Go standard library and C2SP/Wycheproof are independent test references.']}
def payload(check,prior):
    files={}
    def put(path,data,mode=0o644):
        if path in files and files[path]!=(data,mode):raise ValueError('conflicting entry '+path)
        files[path]=(data,mode)
    def add(path,target=None):
        if not path.is_file():raise FileNotFoundError(path)
        put(target or 'source/'+str(path.relative_to(ROOT)),path.read_bytes(),0o755 if path.suffix in ('.sh','.py') and os.access(path,os.X_OK) else 0o644)
    for base in BASES:
        area=ROOT/base; manifest=area/'sources.txt'
        for f in [manifest,*[area/f for f in manifest.read_text().splitlines() if f.strip()],area/'LICENSE',area/'package.json']:
            for candidate in [f,Path(str(f)+'.license'),Path(str(f)+'.licenses.json')]:
                if candidate.is_file():add(candidate)
    for src in SOURCES:add(ROOT/src)
    for p in sorted(HERE.rglob('*')):
        if p.is_file() and not any(a.startswith('.') or a=='__pycache__' for a in p.relative_to(HERE).parts):
            if p.suffix not in {'.clyth','.c','.ll','.md','.txt','.json','.py','.sh','.patch','.inc','.go','.BearSSL','.mbedtls'} and not ('LICENSE' in p.name or p.name.endswith('COPYING')):
                raise ValueError('unexpected maintained source type '+str(p))
            add(p)
    for name in ['qualify.py','roundtrip.clyth','zero.py','zero.c']:
        add(prior/'record/safety'/name,'reproduction/record-safety/'+name)
    for name in RECEIPTS:
        src=check/name
        json.loads(src.read_bytes())
        add(src,'qualification/'+name)
    for name in RETAINED:
        add(prior/name,'qualification/carried-forward/0.3.0/'+name)
    for module,area in [('aesgcm','combined'),('p256','all-groups')]:
        checkfile=check/area/(module+'.cmod')
        old=prior/area/checkfile.name
        if checkfile.read_bytes()!=old.read_bytes() or Path(str(checkfile)+'.licenses.json').read_bytes()!=Path(str(old)+'.licenses.json').read_bytes():
            raise ValueError('primitive changed; new qualification required: '+module)
    def artifact(src,dst,executable):
        put(dst,src.read_bytes(),0o755 if executable else 0o644)
        notice=Path(str(src)+'.licenses.json')
        if not json.loads(notice.read_bytes())['components']:raise ValueError('empty notices: '+str(src))
        add(notice,dst+'.licenses.json')
    for label,dirname,modules in [('x25519','combined',MODULES),('x25519-p256','all-groups',(*MODULES,'p256'))]:
        orig=check/dirname
        for m in modules:artifact(orig/(m+'.cmod'),label+'/modules/'+m+'.cmod',False)
        for name in ('peer','https-service','feed'):artifact(orig/name,label+'/bin/'+name,True)
        http=json.loads((orig/'native-signed-http.json').read_bytes())
        for name in ('https-service','feed'):assert sha((orig/name).read_bytes())==http['files'][name]
        for name in ('rsa-signer','rsa-signer-core'):assert sha((check/'rsa/build'/name).read_bytes())==http['files'][name]
    if (prior/'p256/p256.cmod').read_bytes()!=(check/'all-groups/p256.cmod').read_bytes():raise ValueError('P-256 integration did not use final primitive')
    if sha((prior/'p256/peer').read_bytes())!=json.loads((prior/'p256/qualification.json').read_bytes())['binarySha256']:raise ValueError('P-256 witness identity mismatch')
    if json.loads((check/'all-groups/p256.cmod.licenses.json').read_bytes())!=json.loads((prior/'p256/p256.cmod.licenses.json').read_bytes()):raise ValueError('P-256 notices differ')
    for app in ('rsa-signer','rsa-signer-core'):artifact(check/'rsa/build'/app,'signer/'+app,True)
    for app in ('rsasecret','rsaos'):artifact(check/'rsa/build'/(app+'.cmod'),'signer/modules/'+app+'.cmod',False)
    for name in ('bin/clythp','libexec/clythp-core'):
        src=check/'registry/policy-qualified/pkg'/name; artifact(src,'registry/'+name,True)
        column='cliSha256' if name.startswith('bin/') else 'coreSha256'
        assert sha(src.read_bytes())==json.loads((check/'registry/policy-public.json').read_bytes())[column]
    # The signer was built against the frozen x509 profile. Preserve its exact
    # dependencies independently of the extended PKIX modules carried by peers.
    for name in ('sha256','tlskeys','x509'):
        src=prior/'combined'/(name+'.cmod')
        if not src.exists(): raise FileNotFoundError(src)
        artifact(src,'signer/modules/'+name+'.cmod',False)
        interface=subprocess.check_output(['ar','p',src,'interface.clyth'])
        put('reproduction/signer-inputs/'+name+'.clyth',interface)
        add(Path(str(src)+'.licenses.json'),'reproduction/signer-inputs/'+name+'.clyth.licenses.json')
        recorded=check/'rsa/build'/(name+'.o')
        if subprocess.check_output(['ar','p',src,'unit.o'])!=recorded.read_bytes(): raise ValueError('signer dependency mismatch '+name)
    x509=sha((check/'pkix/x509.cmod').read_bytes())
    for profile in ('combined','all-groups'):
        if sha((check/profile/'x509.cmod').read_bytes())!=x509:
            raise ValueError('certificate module mismatch in '+profile)
    if any(json.loads((check/name).read_bytes())[column]!=x509 for name,column in [
            ('pkix/path/qualification.json','qualifiedModule'),('pkix/crls/crl-qualification.json','moduleSha256'),
            ('pkix/cleanup/cleanup.json','moduleSha256'),('pkix/signatures/wycheproof.json','moduleSha256')]):
        raise ValueError('certificate qualification mismatch')
    rsa_digest=sha((check/'rsa/build/rsa-signer-core').read_bytes())
    if json.loads((check/'rsa/service-widths.json').read_bytes())['sdkSignerCoreSha256']!=rsa_digest:
        raise ValueError('signer watchdog receipt mismatch')
    supplement=encode(components())
    if supplement!=(HERE/'ExternalLicenses.experimental.json').read_bytes():raise ValueError('stale supplemental license registry')
    put('ExternalLicenses.experimental.json',supplement)
    provenance=json.loads((check/'registry/policy-qualified/build.json').read_bytes())
    if provenance['modules']['p256']!=sha((check/'all-groups/p256.cmod').read_bytes()) or provenance['modules']['x509']!=x509:
        raise ValueError('registry profile dependency mismatch')
    provenance['cInputs']=['experimental/native-tls/registry/dial.c','ecosystem/clythp/native/session.c']
    put('qualification/registry/build-portable.json',encode(provenance))
    put('README.md',(HERE/'checkpoint/HANDOFF.md').read_bytes())
    put('LICENSE',(ROOT/'LICENSE').read_bytes())
    put('manifest.json',encode({'schemaVersion':1,'identity':NAME,'sdk':(ROOT/'compiler/production-release.txt').read_text().strip(),
        'status':'experimental, independent security review outstanding','profiles':{'x25519':'combined PKIX/AES/X25519','x25519-p256':'separately compiled combined profile adding P-256 key agreement','signer':'RSA private service linked to frozen public-verification dependency','registry':'X25519/P-256 profile with raw sockets, host trust policy and opt-in path policy'},
        'sha256':{path:sha(data) for path,(data,mode) in sorted(files.items())}}))
    for name,(data,mode) in files.items():
        if re.search(rb'^-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\r?$',data,re.M):raise ValueError('private key '+name)
    return files
def write(files,path):
    with path.open('wb') as raw, gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0) as compressed,tarfile.open(fileobj=compressed,mode='w|',format=tarfile.USTAR_FORMAT) as tar:
        for name,(data,mode) in sorted(files.items()):
            entry=tarfile.TarInfo(NAME+'/'+name);entry.size=len(data);entry.mode=mode
            tar.addfile(entry,io.BytesIO(data))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checkpoint',type=Path,default=ROOT/'.build/release-checkpoints/native-finish')
    p.add_argument('--prior',type=Path,default=ROOT/'.build/release-checkpoints/final-native-tls',
                   help='sealed 0.3.0 primitive receipts and signer verification dependencies')
    p.add_argument('--out',type=Path,default=ROOT/'dist/artifacts/optional')
    p.add_argument('--refresh-notices',action='store_true')
    a=p.parse_args()
    if a.refresh_notices:
        (HERE/'ExternalLicenses.experimental.json').write_bytes(encode(components()));return
    a.out.mkdir(exist_ok=True,parents=True);dest=a.out/(NAME+'.tar.gz')
    data=payload(a.checkpoint.resolve(),a.prior.resolve())
    with tempfile.TemporaryDirectory(dir=a.out) as staging:
        tmp=Path(staging);a1=tmp/'first';write(data,a1)
        a2=tmp/'second';write(data,a2)
        digest=sha(a1.read_bytes())
        if digest!=sha(a2.read_bytes()):raise RuntimeError('nondeterministic supplemental archive')
        with tarfile.open(a1) as t:
            if {m.name for m in t}!=set(NAME+'/'+f for f in data):raise ValueError('archive inventory mismatch')
            for path,(expected,mode) in data.items():
                m=t.getmember(NAME+'/'+path)
                if not m.isfile() or m.mode!=mode or sha(t.extractfile(m).read())!=sha(expected):raise ValueError(path)
        detached=tmp/'portable path with spaces'
        detached.mkdir()
        with tarfile.open(a1) as t:t.extractall(detached,filter='data')
        directory=detached/NAME
        result=subprocess.check_output(['python3','-B',directory/'source/experimental/native-tls/checkpoint/smoke.py',directory],cwd=detached)
        observation=json.loads(result)
        observation.update({'archiveSha256':digest,'filesVerified':len(data),'duplicateBuildBytesIdentical':True})
        (a.checkpoint/'optional-packaging.json').write_bytes(encode(observation))
        if dest.exists() and sha(dest.read_bytes())!=digest:
            raise ValueError('existing published archive has a different identity: '+str(dest))
        a1.replace(dest)
    checks=dest.with_suffix(dest.suffix+'.sha256');checks.write_text(digest+'  '+dest.name+'\n');print(checks.read_text(),end='')
if __name__=='__main__':main()
