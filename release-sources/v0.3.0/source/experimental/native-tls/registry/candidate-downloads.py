#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Qualify the actual native clythp core and plain musl socket broker against public release assets."""
import argparse
import importlib.util
import json
from pathlib import Path
import ssl
import tempfile

def load(file):
    spec=importlib.util.spec_from_file_location(file.stem,file)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
base=Path(__file__).resolve().parent
public=load(base/'public-downloads.py')
local=load(base/'local-registry.py')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli',type=Path,required=True);parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--ca-file',type=Path,default=Path(ssl.get_default_verify_paths().cafile or '/etc/ssl/certs/ca-certificates.crt'))
    args=parser.parse_args();cli=args.cli.resolve()
    ctx=ssl.create_default_context(cafile=str(args.ca_file));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    trusted={public.digest(b) for b in ctx.get_ca_certs(binary_form=True)}
    records=[]
    def attempt(url,data,label,tmp,params):
        try:
            got=public.native_package_verdict(cli,url,data,label,tmp,args.ca_file,params)
        except RuntimeError as exc:
            # Error may include a Location; never persist a signed redirect query.
            clean=str(exc).split('?')[0][:280]
            return {'complete':False,'failure':clean}
        return {'complete':True,'integrityGates':got}
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);local.certs(tmp,'localhost')
        for name,url,pin,_ in public.ASSETS:
            hops,data=public.oracle(url,ctx)
            assert public.digest(data)==pin
            roots={}
            for row,root,_ in hops:
                sha=public.digest(root);assert sha in trusted
                roots[sha]=root
            bundle=tmp/(name+'.der');bundle.write_bytes((tmp/'root.der').read_bytes()+b''.join(roots.values()))
            env={'CLYTHP_NATIVE_CA_DER':str(bundle)}
            report={'asset':name,'sha256':pin,'bytes':len(data),'operatorAnchorHashes':sorted(roots),'originalUrl':attempt(url,data,name+'-direct',tmp,env)}
            if name=='jq':
                # The reference obtained this short-lived URL from GitHub. The
                # Clyth TLS stack must authenticate the new public origin itself.
                assert hops[-1][0]['host']=='release-assets.githubusercontent.com'
                issued=hops[-1][2]
                with local.endpoint(tmp,{'/r':(302,{'Location':issued},b'')},[]) as port:
                    report['independentlyIssuedCdnRedirect']=attempt('https://localhost:'+str(port)+'/r',data,name+'-cdn',tmp,env)
            records.append(report)
    j={'cliSha256':public.digest(cli.read_bytes()),'coreSha256':public.digest((cli.parents[1]/'libexec/clythp-core').read_bytes()),
       'trustMethod':'explicit test-only trusted roots from system-authenticated reference chain, never downloaded from an unverified peer; additional local origin for isolated CDN test',
       'publicAssets':records}
    args.out.parent.mkdir(parents=True,exist_ok=True);args.out.write_text(json.dumps(j,indent=2)+'\n')
    print(json.dumps(records))
if __name__=='__main__':main()
