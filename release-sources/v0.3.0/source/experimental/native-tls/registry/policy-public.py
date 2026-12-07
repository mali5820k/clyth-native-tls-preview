#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Check the complete public release path against a locally prepared p11-kit purpose/policy snapshot."""
import argparse
import importlib.util
import json
import ssl
from pathlib import Path
import subprocess
import tempfile
import datetime as dt

def load(name):
    path=Path(__file__).with_name(name+'.py');spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module);return module
public=load('public-downloads')
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cli','probe','policy','out'):p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--ca-file',type=Path,default=Path('/etc/ssl/certs/ca-certificates.crt'))
    a=p.parse_args();ctx=ssl.create_default_context(cafile=str(a.ca_file))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    observations=[]
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);config={'CLYTHP_NATIVE_TRUST_POLICY':str(a.policy.resolve())}
        for name,url,digest,meta in public.ASSETS:
            hops,reference=public.oracle(url,ctx)
            assert public.digest(reference)==digest
            native=tmp/(name+'.bin')
            probe=subprocess.run([a.probe.resolve(),url,native],cwd=tmp,env={'HOME':td,'PATH':'/none',**config},capture_output=True,timeout=60)
            if probe.returncode or not native.exists():raise RuntimeError(f'public {name} fetch failed: '+(probe.stderr+probe.stdout).decode(errors='replace')[:240].split('?')[0])
            actual=native.read_bytes()
            if actual!=reference or public.digest(actual)!=digest or probe.stdout.decode().strip()!=public.b2(actual):
                raise RuntimeError('public reference/native downloaded bytes differ')
            branches=public.native_package_verdict(a.cli.resolve(),url,actual,name,tmp,a.ca_file,config)
            observations.append({'asset':name,'requested':url,'upstreamMetadata':meta,'bytes':len(actual),'sha256':digest,'blake2b256':public.b2(actual),
                                 'referenceHops':[(hop['host'],hop['status']) for hop,_,_ in hops],
                                 'nativeStandaloneByteEquality':True,'shippedPackageLogicUnderNativeTls':branches})
    a.out.write_text(json.dumps({'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'observations':observations,
                    'cliSha256':public.digest(a.cli.read_bytes()),'coreSha256':public.digest((a.cli.parents[1]/'libexec/clythp-core').read_bytes()),
                    'snapshotSha256':public.digest(a.policy.read_bytes()),'rawWitnessCoreSha256':public.digest((a.probe.parents[1]/'libexec/clythp-core').read_bytes()),
                    'method':'genuine public origins and redirect; only locally prepared TLS-purpose CTP1 store used by Clyth, no reference-selected individual root; SHA-256, BLAKE2b and complete bytes independently compared; signed redirect not stored'},indent=2)+'\n')
if __name__=='__main__':main()
