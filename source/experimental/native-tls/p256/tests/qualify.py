#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""RFC 5903 §8.1 and deterministic OpenSSL 3 differential checks of TLS SEC1 ECDH."""
import argparse
import hashlib
import json
import random
import subprocess
import tempfile
from pathlib import Path

ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
SPKI = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
SCALARS = [bytes.fromhex(x) for x in (
    "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433",
    "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53",
)]
SHARES = [bytes.fromhex(x) for x in (
    "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
    "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
    "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
    "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
)]
SECRET = bytes.fromhex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    build = args.build.resolve()
    binary = build / "peer"
    with tempfile.TemporaryDirectory(dir=build) as td:
        w = Path(td)
        def run(scalar, peer=None, valid=True):
            (w/"scalar").write_bytes(scalar)
            (w/"mode").write_bytes(bytes([int(peer is not None)]))
            (w/"peer").write_bytes(peer or b"")
            out = w/"output"
            out.unlink(missing_ok=True)
            result=subprocess.run([binary],cwd=w,timeout=10)
            assert result.returncode == (0 if valid else 1) and out.exists()==valid, (len(scalar),(peer or b"").hex(),result)
            return out.read_bytes() if valid else None
        def openssl(*args):
            return subprocess.check_output(["openssl",*args], cwd=w,stderr=subprocess.PIPE)
        def key(value):
            # SEC 1 ECPrivateKey with named P-256 parameters. The public key is derived by OpenSSL.
            s=value.to_bytes(32,"big")
            return s, bytes.fromhex("30310201010420")+s+bytes.fromhex("a00a06082a8648ce3d030107")
        for i in range(2):
            assert run(SCALARS[i])==SHARES[i]
            assert run(SCALARS[i],SHARES[1-i])==SECRET
        rng=random.Random(856027)
        values=[1,2,3,ORDER-2,ORDER-1]+[rng.randrange(1,ORDER) for _ in range(24)]
        shares=[]
        for value in values:
            s, der=key(value);(w/"a.der").write_bytes(der)
            public=openssl("pkey","-inform","DER","-in","a.der","-pubout","-outform","DER")
            assert public[:-65]==SPKI
            share=run(s);assert share==public[-65:]
            shares.append(share)
        leading_zero=False
        for i,value in enumerate(values):
            s, der=key(value);(w/"a.der").write_bytes(der);public=shares[(i+9)%len(shares)]
            (w/"b.der").write_bytes(SPKI+public)
            expected=openssl("pkeyutl","-derive","-inkey","a.der","-keyform","DER","-peerkey","b.der","-peerform","DER")
            assert len(expected)==32 and run(s,public)==expected
            leading_zero |= expected[0]==0
        # Force a reference point with x < 2^248; the TLS shared secret must remain full-width.
        for v in range(1,4097):
            _,der=key(v);(w/"a.der").write_bytes(der)
            public=openssl("pkey","-inform","DER","-in","a.der","-pubout","-outform","DER")[-65:]
            if public[1]==0:
                assert run(key(1)[0],public)==public[1:33];leading_zero=True;break
        assert leading_zero
        bad_scalars=[b"",bytes(32),ORDER.to_bytes(32,"big"),bytes([255])*32,bytes(31),bytes(33)]
        for s in bad_scalars: run(s,SHARES[0],False)
        bad_points=[b"",b"\0",b"\4",bytes(65),SHARES[0][:-1],SHARES[0]+b"\0",
                    b"\2"+SHARES[0][1:33],b"\6"+SHARES[0][1:],b"\4"+bytes(64),
                    b"\4"+PRIME.to_bytes(32,"big")+SHARES[0][33:],
                    SHARES[0][:33]+PRIME.to_bytes(32,"big")]
        for _ in range(96):
            point=bytearray(SHARES[rng.randrange(2)])
            point[rng.randrange(1,65)] ^= 1<<rng.randrange(8)
            bad_points.append(bytes(point))
        for p in bad_points: run(SCALARS[0],p,False)
        report={"openssl":openssl("version").decode().strip(),"binarySha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
                "rfc5903Section8_1Cases":4,"opensslPublicKeyCases":len(values),"opensslSharedKeyCases":len(values),
                "leadingZeroSharedSecret":leading_zero,"rejectedNoncanonicalScalars":len(bad_scalars),
                "rejectedInvalidPeerPoints":len(bad_points),"seed":856027}
        (build/"qualification.json").write_text(json.dumps(report,indent=2)+"\n")
        print(json.dumps(report))
if __name__=="__main__":
    main()
