#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Prepare a bounded TLS-server trust snapshot from supported host p11-kit policy objects."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile

PEM=re.compile(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',re.S)
BLOCK='-'*15
def sha(data):return hashlib.sha256(data).hexdigest()

def dump(data):
    for block in data.split('[p11-kit-object-v1]')[1:]:
        fields={}
        for line in block.splitlines():
            if ': ' in line and not line.startswith('#'):
                k,v=line.split(': ',1)
                if k in fields:raise ValueError('repeated p11-kit property')
                fields[k]=v
        cert=PEM.search(block)
        yield fields,ssl.PEM_cert_to_DER_cert(cert.group()) if cert else None

def tlv(raw,offset):
    tag=raw[offset];n=raw[offset+1];p=offset+2
    if n&128:
        width=n&127
        if not 1<=width<=3:raise ValueError('DER length outside converter profile')
        n=int.from_bytes(raw[p:p+width],'big');p+=width
    if n>len(raw)-p:raise ValueError('truncated local trust object')
    return tag,p,p+n

def keyid(cert):
    # SHA-256 over the public key bits, excluding the unused-bit-count octet.
    # This also covers cross signed certificates and alternate algorithm parameters.
    _,p,_=tlv(cert,0);_,p,_=tlv(cert,p)
    if cert[p]==0xa0:_,_,p=tlv(cert,p)
    for tag in (2,48,48,48,48):
        k,_,p=tlv(cert,p)
        if k!=tag:raise ValueError('unsupported trusted certificate structure')
    k,p,_=tlv(cert,p)
    if k!=48:raise ValueError('missing SPKI')
    _,_,p=tlv(cert,p);k,p,end=tlv(cert,p)
    if k!=3 or not p<end or cert[p]!=0:raise ValueError('unsupported key BIT STRING')
    return sha(cert[p+1:end])

def earliest(rules,key,cutoff):
    if key not in rules or cutoff==BLOCK or (rules[key]!=BLOCK and cutoff<rules[key]):
        rules[key]=cutoff

def encode(anchors,rules):
    if len(rules)>512 or not 1<=len(anchors)<=512:raise ValueError('trust snapshot exceeds candidate limits')
    entries=b''
    for k,v in sorted(rules.items()):
        if not re.fullmatch('[0-9a-f]{64}',k) or not (v==BLOCK or re.fullmatch('[0-9]{14}Z',v)):
            raise ValueError('invalid local policy rule')
        entries+=(k+v).encode('ascii')
    return b'CTP1'+len(rules).to_bytes(2,'big')+entries+b''.join(sorted(set(anchors),key=sha))

def restrictions(base, crls, policy):
    """Encode operator-provided complete DER lists and an optional concrete policy OID."""
    if not base.startswith(b'CTP1') or len(base) <= 6:
        raise ValueError('expected a complete CTP1 trust snapshot')
    if not crls and not policy:
        return base
    if policy:
        if not re.fullmatch(r'(?:[0-9a-f]{2}){1,127}', policy):
            raise ValueError('policy must be lowercase DER OID content in hexadecimal')
        content=bytes.fromhex(policy)
        first=True
        for byte in content:
            if first and byte==128:
                raise ValueError('nonminimal policy OID')
            first=byte<128
        if not first or content==bytes.fromhex('551d2000'):
            raise ValueError('expected a concrete policy OID')
    for raw in crls:
        if len(raw)<3 or tlv(raw,0)[0]!=48 or tlv(raw,0)[2]!=len(raw):
            raise ValueError('expected one complete DER CertificateList per --crl')
    lists=b''.join(crls)
    if len(base)+len(policy)+len(lists)+8>4194304:
        raise ValueError('extended trust policy exceeds transport limit')
    return b'CTP2'+bytes([len(policy)])+len(lists).to_bytes(3,'big')+policy.encode('ascii')+lists+base

def snapshot():
    def cmd(args):return subprocess.check_output(['trust',*args],env=os.environ|{'LC_ALL':'C'})
    policy=cmd(['dump','--filter=trust-policy'])
    all_objects=cmd(['dump','--filter=all'])
    blocked=cmd(['list','--filter=blocklist'])
    if blocked.strip():raise ValueError('this converter has not qualified system blocklist objects; use explicit administrator trust policy')
    with tempfile.TemporaryDirectory() as td:
        dst=Path(td)/'anchors.pem'
        cmd(['extract','--filter=ca-anchors','--purpose=server-auth','--format=pem-bundle',str(dst)])
        anchors=set(ssl.PEM_cert_to_DER_cert(cert) for cert in PEM.findall(dst.read_text()))
    # Refuse a changing store rather than mixing two revisions of local policy.
    if all_objects!=cmd(['dump','--filter=all']):raise ValueError('system trust changed during extraction')
    rules={};timed=[];objects=0;allowed={keyid(c) for c in anchors};seen=set()
    for fields,cert in dump(all_objects.decode()):
        cls=fields.get('class')
        if cls=='x-certificate-extension' and fields.get('object-id')!='2.5.29.37':
            raise ValueError('unsupported external certificate extension')
        if cls=='x-trust-assertion' and fields.get('x-assertion-type') not in ('x-anchored-certificate',):
            raise ValueError('unsupported p11-kit trust assertion')
        if cls=='nss-trust' and fields.get('nss-trust-server-auth') not in ('nss-trust-unknown','nss-trusted-delegator'):
            raise ValueError('unsupported NSS server trust category')
        if cls not in (None,'x-trust-assertion','x-certificate-extension','nss-trust','nss-builtin-root-list'):
            raise ValueError('unsupported p11-kit object class')
    for fields,cert in dump(policy.decode()):
        if cert is None:raise ValueError('unsupported certificate-less trust policy')
        objects+=1;seen.add(cert)
        key=keyid(cert)
        if key not in allowed or fields.get('x-distrusted')=='true':
            earliest(rules,key,BLOCK)
        cutoff=fields.get('nss-server-distrust-after')
        if cutoff not in (None,'"%00"'):
            when=cutoff.strip('"')
            if not re.fullmatch(r'[0-9]{12}Z',when):raise ValueError('unsupported distrust-after value')
            when=('19' if int(when[:2])>=50 else '20')+when
            dt.datetime.strptime(when,'%Y%m%d%H%M%SZ')
            earliest(rules,key,when)
            timed.append({'label':fields.get('label','').strip('"'),'key':key,'distrustAfter':when,'inTlsAnchorSet':cert in anchors})
    if not anchors.issubset(seen):raise ValueError('unidentified trust anchor')
    bundle=encode(anchors,rules)
    report={'format':'CTP1','policyObjectCount':objects,'serverAuthAnchors':len(anchors),'blockedOrCutoffKeys':len(rules),
            'nssServerDistrustAfter':timed,'explicitBlocklistObjects':0,
            'strictSubset':'keys authorized solely for other purposes and any blocked certificate key are excluded throughout the path, including cross-signs',
            'externalExtensions':['2.5.29.37 via trust extract --purpose=server-auth'],
            'sourceDumpSha256':sha(all_objects),'snapshotSha256':sha(bundle),'snapshotBytes':len(bundle)}
    return bundle,report
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--out',required=True,type=Path);ap.add_argument('--receipt',required=True,type=Path)
    ap.add_argument('--crl',type=Path,action='append',default=[],help='DER direct complete CRL; repeat for each issuing CA')
    ap.add_argument('--require-policy-oid-hex',default='',help='concrete certificate policy, DER content bytes in lowercase hex')
    a=ap.parse_args()
    bundle,report=snapshot()
    lists=[p.read_bytes() for p in a.crl]
    bundle=restrictions(bundle,lists,a.require_policy_oid_hex)
    report.update(format=bundle[:4].decode(),requiredPolicy=a.require_policy_oid_hex or None,
                  crlSha256=[sha(v) for v in lists],snapshotSha256=sha(bundle),snapshotBytes=len(bundle))
    a.out.parent.mkdir(parents=True,exist_ok=True);
    with tempfile.NamedTemporaryFile(dir=a.out.parent,delete=False) as f:
        temp=Path(f.name)
        try:
            f.write(bundle);f.flush();os.fsync(f.fileno());f.close();temp.replace(a.out)
        finally:temp.unlink(missing_ok=True)
    a.receipt.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
