#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""PSS interoperability, official RSA primitive KAT, DER key rejection and signing bounds."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tarfile
import tempfile
import time

root=Path(__file__).resolve().parents[4]
context=b' '*64+b'TLS 1.3, server CertificateVerify\0'

def read_der_element(data, index):
    tag=data[index]; n=data[index+1]; index+=2
    if n>=128:
        k=n-128; n=int.from_bytes(data[index:index+k],'big'); index+=k
    return tag,index,index+n

def components(der):
    tag,i,end=read_der_element(der,0); assert tag==48 and end==len(der)
    values=[]
    while i<end:
        tag,start,i=read_der_element(der,i); assert tag==2
        values.append((int.from_bytes(der[start:i],'big'),start,i))
    assert len(values)==9
    return values

def require_pss(sig,n,digest):
    k=len(sig); em=pow(int.from_bytes(sig,'big'),65537,n).to_bytes(k,'big')
    assert em[-1]==188 and em[0]<128
    h=em[-33:-1]
    mask=b''.join(sha256(h+i.to_bytes(4,'big')).digest() for i in range((k-33+31)//32))
    db=bytearray(a^b for a,b in zip(em[:-33],mask)); db[0]&=127
    assert db[:-33]==bytes(k-66) and db[-33]==1
    assert h==sha256(bytes(8)+sha256(context+digest).digest()+db[-32:]).digest()
    return bytes(db[-32:])

def main(build,receipt):
    receipt.parent.mkdir(parents=True,exist_ok=True)
    records=[]; malformed=[]; rng=random.Random(0xC171)
    with tempfile.TemporaryDirectory(dir=receipt.parent) as temp:
        w=Path(temp)
        def call(argv,data=None):
            return subprocess.run(argv,input=data,cwd=w,capture_output=True,timeout=20)
        def ok(argv,data=None):
            proc=call(argv,data); assert proc.returncode==0,(argv,proc.stderr,proc.stdout[:100]);return proc.stdout
        def ssl(*args):return ok(['openssl',*args])
        for bits in [2048,3072,4096]:
            ssl('genrsa','-out','key.pem',str(bits))
            ssl('rsa','-in','key.pem','-traditional','-outform','DER','-out','key.der')
            ssl('pkey','-in','key.pem','-pubout','-out','pub.pem')
            der=(w/'key.der').read_bytes(); values=components(der)
            n=values[1][0]; assert n.bit_length()==bits
            (w/'modulus').write_bytes(n.to_bytes(bits//8,'big'))
            salts=[];timings=[]
            for m in [bytes(32),bytes(32),bytes(range(32))]:
                (w/'digest').write_bytes(m); (w/'msg').write_bytes(context+m)
                start=time.monotonic(); ok([build/'sign']); timings.append(time.monotonic()-start)
                sig=(w/'sig').read_bytes(); assert len(sig)==bits//8
                salts.append(require_pss(sig,n,m))
                ssl('dgst','-sha256','-sigopt','rsa_padding_mode:pss','-sigopt','rsa_pss_saltlen:32','-verify','pub.pem','-signature','sig','msg')
            assert len(set(salts))==len(salts)
            ssl('dgst','-sha256','-sign','key.pem','-sigopt','rsa_padding_mode:pss','-sigopt','rsa_pss_saltlen:32','-out','peer.sig','msg')
            ok([build/'verify-signature'])
            bad=bytearray((w/'peer.sig').read_bytes()); bad[len(bad)//2]^=1
            (w/'peer.sig').write_bytes(bad)
            assert call([build/'verify-signature']).returncode==1
            records.append({'bits':bits,'signaturesVerifiedByOpenSSLAndIntegerOracle':3,'distinctSalts':3,'nativeVerifiedOpenSSLSignature':True,'alteredSignatureRejected':True,'fixtureLoadImportAndSignSeconds':timings})
            if bits==2048:
                cases=[('suffix',der+b'\0'),('indefinite-length',b'\x30\x80'+der[4:]+b'\0\0'),('nonminimal-length',b'\x30\x83\0'+der[2:]),('full.empty',b'')]
                cases.extend((f'truncated.{i}',der[:i]) for i in rng.sample(range(1,len(der)),64))
                for i,(_,p,end) in enumerate(values):
                    da=bytearray(der);da[p]=0xff;cases.append((f'negative.{i}',da))
                    if i>=1:
                        da=bytearray(der);da[end-1]^=2;cases.append((f'components.{i}',da))
                for name,da in cases:
                    (w/'key.der').write_bytes(da);(w/'sig').unlink(missing_ok=True)
                    r=call([build/'sign'])
                    assert r.returncode==1 and not (w/'sig').exists(),(name,r.returncode,r.stdout)
                    malformed.append(name)
        # Standard test fixture from the pinned upstream OpenSSL 3.5.9
        # archive. It tests the non-CRT private exponentiation against the
        # published 2048-bit RSA signature. Its zero salt is test input only.
        arc=root/'third-party/h2o-bench/openssl-3.5.9.tar.gz'
        member='openssl-openssl-3.5.9/test/recipes/30-test_evp_data/evppkey_rsa_common.txt'
        with tarfile.open(arc) as archive: raw=archive.extractfile(member).read()
        vectors=raw.decode(); key=re.search(r'PrivateKey = RSA-2048\n(-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----)',vectors,re.S)[1]
        (w/'known.pem').write_text(key+'\n');ssl('rsa','-in','known.pem','-traditional','-outform','DER','-out','known.der')
        values=components((w/'known.der').read_bytes());n=values[1][0];d=values[3][0]
        pattern=r'# Zero salt length makes output deterministic.*?Input="([^"]+)"\nOutput=([0-9A-F]+)'
        msg,expected=re.search(pattern,vectors,re.S).groups();known=bytes.fromhex(expected)
        # Reconstruct the encoded message independently under RFC 8017.
        h=sha256(bytes(8)+msg.encode()).digest();mask=b''.join(sha256(h+i.to_bytes(4,'big')).digest() for i in range(7))
        db=bytes(222)+b'\1';masked=bytearray(x^y for x,y in zip(db,mask));masked[0]&=127
        em=bytes(masked)+h+b'\xbc'
        for name,v in [('n',n),('a',int.from_bytes(em,'big')),('e',d)]:
            (w/name).write_bytes(v.to_bytes(256,'little'))
        ok([build/'power']);assert (w/'result').read_bytes()[::-1]==known
        # Independent small-width arithmetic differential corpus exercises
        # carries, borrow propagation and exponent bit patterns cheaply.
        for i in range(64):
            n=rng.randrange(2**63,2**64)|1;v=rng.randrange(n);e=rng.randrange(2**64)
            for file,intval in [('n',n),('a',v),('e',e)]: (w/file).write_bytes(intval.to_bytes(8,'little'))
            ok([build/'power']);assert int.from_bytes((w/'result').read_bytes(),'little')==pow(v,e,n)
        kat={'sourceArchive':str(arc.relative_to(root)),'member':member,'memberSha256':sha256(raw).hexdigest(),'fixture':'RSA-2048 deterministic PSS-SHA256 with zero salt (raw private arithmetic only)','knownAnswerSha256':sha256(known).hexdigest()}
    report={'profiles':records,'malformedKeyCasesRejected':malformed,'differentialPowCases':64,'rawPrivateKnownAnswer':kat,'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),'testKeys':'temporary; deleted','seed':'0xc171'}
    receipt.write_text(json.dumps(report,indent=2)+'\n');print('Native RSA tests passed',len(malformed),'invalid keys and three supported key widths')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args();main(a.build.resolve(),a.receipt.resolve())
