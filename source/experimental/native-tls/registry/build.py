#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Build an isolated native-TLS package client with the ordinary production CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
def change(text,source,destination):
    if text.count(source)!=1:raise ValueError(f'expected one qualified source site: {source}')
    return text.replace(source,destination)
def run(args,cwd=None,env=None):
    subprocess.run(args,cwd=cwd,env=env,check=True)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',required=True,type=Path)
    ap.add_argument('--x509',type=Path)
    ap.add_argument('--combined',type=Path,help='qualified candidate modules and source/tlsclient overlay')
    ap.add_argument('--tlsclient-source',type=Path,default=ROOT/'packages/incubator/tlsclient')
    ap.add_argument('--record-source',type=Path,default=ROOT/'packages/incubator/tlsrecords')
    ap.add_argument('--sdk',type=Path,default=ROOT/'dist/clythc')
    args=ap.parse_args();out=args.out.resolve();out.mkdir(exist_ok=True,parents=True)
    cli=args.sdk.resolve();sdk=ROOT/'dist/releases'/(ROOT/'compiler/production-release.txt').read_text().strip()
    tmp=out/'build';tmp.mkdir(exist_ok=True)
    prefix=out/'pkg';(prefix/'bin').mkdir(exist_ok=True,parents=True);(prefix/'libexec').mkdir(exist_ok=True)
    if not args.x509 and not args.combined:ap.error('supply --x509 or --combined')
    bindings={};inc=ROOT/'packages/incubator'
    records={}
    def compile_module(name,source,deps=()):
        dest=tmp/(name+'.cmod')
        run([cli,'build-module',source,'--name',name,*sum((['--module',f'{m}={bindings[m]}'] for m in deps),[]),'-o',dest])
        bindings[name]=dest
        records[name]=hashlib.sha256(dest.read_bytes()).hexdigest()
    if args.combined:
        deps=('sha256','tlskeys','aesgcm','tlsrecords','x25519','x509')
        # Bind precisely the key-exchange providers named by this combined profile.
        # A directory may contain artifacts left by another build.
        client_sources=args.combined/'source/tlsclient'
        if any('import p256' in (client_sources/n).read_text().splitlines()
               for n in (client_sources/'sources.txt').read_text().splitlines() if n):
            deps=('p256',*deps)
        for name in deps:
            f=(args.combined/(name+'.cmod')).resolve()
            bindings[name]=f;records[name]=hashlib.sha256(f.read_bytes()).hexdigest()
        args.tlsclient_source=args.combined/'source/tlsclient'
    else:
        deps=('sha256','x509','x25519','tlskeys','tlsrecords')
        for name,parents,src in [('sha256',(),inc/'sha256'),('x509',('sha256',),args.x509),('x25519',(),inc/'x25519'),('tlskeys',('sha256',),inc/'tlskeys'),('tlsrecords',(),args.record_source)]:
            if src.is_file() and src.suffix=='.cmod':
                bindings[name]=src.resolve();records[name]=hashlib.sha256(src.read_bytes()).hexdigest()
            else:
                compile_module(name,src,parents)
    compile_module('digest',inc/'digest',())
    module=tmp/'tlsclient-src'
    shutil.copytree(args.tlsclient_source,module,dirs_exist_ok=True)
    p=module/'transport.clyth';t=p.read_text()
    t=change(t,'    void pipes() {',(HERE/'record-io.clyth.inc').read_text()+'    void pipes() {')
    t=change(t,'return this.mode==2;', 'return this.mode==2 || this.mode==3;')
    t=change(t,'        if (this.mode==2 && monotonicNanos()', '''        if (this.mode==3) {
            try { this.wireCall(29,wire,0,wire.size()); } catch (Exception ignored) {}
        }
        if (this.mode==2 && monotonicNanos()''')
    t=change(t,'        if (this.mode==1) { view<Vector<FileStream>> files=this.files; view<FileStream> reader=files[0]; return reader.read', '''        if (this.mode==3) { return this.wireCall(27,data,at,n); }
        if (this.mode==1) { view<Vector<FileStream>> files=this.files; view<FileStream> reader=files[0]; return reader.read''')
    t=change(t,'        if (this.mode==1) { view<Vector<FileStream>> files=this.files; view<FileStream> writer=files[1]; return writer.write', '''        if (this.mode==3) { return this.wireCall(26,data,at,n); }
        if (this.mode==1) { view<Vector<FileStream>> files=this.files; view<FileStream> writer=files[1]; return writer.write''')
    t=change(t,'        if (previous==2) {','''        if (previous==3) {
            try { Vector<uint8> empty=new Vector<uint8>();this.wireCall(28,empty,0,0); } catch (Exception ignored) {}
        }
        if (previous==2) {''')
    p.write_text(t)
    if args.combined:
        cp=module/'client.clyth'
        c=change(cp.read_text(),'return x509AuthenticateServer(leaf,issuers,root,name,utc);','return registryAuthenticate(leaf,issuers,root,name,utc);')
        cp.write_text((HERE/'trust-policy.clyth.inc').read_text()+c)
    compile_module('tlsclient',module,deps)
    src=tmp/'core-src';shutil.copytree(ROOT/'ecosystem/clythp/src',src,dirs_exist_ok=True)
    # Replace only the HTTP stream boundary. Input rules, resolver, locks,
    # integrity checks, extraction, framing and redirect handling stay identical.
    p=src/'https.clyth';s=p.read_text()
    parser,fetch=s.split('string pkgGet(',1)
    parser=parser.replace('view<PkgOS> os','view<NativeRegistryChannel> os')
    parser=change(parser,'os.call(17,"","","")','os.read()')
    old='os.call(15,dest.host,dest.port,"");if(os.status==3){raise PackageError("this clythp build supports local registries; HTTPS requires its authenticated TLS provider");}'
    fetch=change(fetch,old,'NativeRegistryChannel transport=pkgAuthenticate(os,dest.host,dest.port); try {')
    fetch=change(fetch,'os.call(16,"","","GET ','transport.write("GET ')
    fetch=fetch.replace('os.call(18,"","","")','transport.close()')
    for method in ('line','fill','append'):
        fetch=fetch.replace('input.'+method+'(os','input.'+method+'(transport')
    fetch=change(fetch,'    }\n    raise PackageError("excessive HTTPS redirects");','        } catch (Exception issue) { transport.abort(); raise PackageError(issue.message); }\n    }\n    raise PackageError("excessive HTTPS redirects");')
    p.write_text((HERE/'package-channel.clyth.inc').read_text()+parser+'string pkgGet('+fetch)
    run([cli,'build',src,*sum((['--module',f'{k}={v}'] for k,v in bindings.items()),[]),'-o',prefix/'libexec/clythp-core'])
    session=(ROOT/'ecosystem/clythp/native/session.c').read_text()
    decl='static int syscall_request(unsigned op,char *a,char *b,uint8_t *in,uint32_t n,uint8_t **out,uint32_t *size) {'
    session=change(session,decl,'int pkg_raw_socket(unsigned,const char*,const char*,const uint8_t*,uint32_t,uint8_t**,uint32_t*);\n'+decl+'\n    if(op>=25 && op<=29) return pkg_raw_socket(op,a,b,in,n,out,size);')
    session_file=tmp/'session.c';session_file.write_text(session)
    env=os.environ|{'ZIG_GLOBAL_CACHE_DIR':str(out/'zig-cache'),'ZIG_LOCAL_CACHE_DIR':str(out/'zig-local')}
    run([sdk/'libexec/zig-c.sh','-std=c11','-Wall','-Wextra','-Werror','-g0','-s',session_file,HERE/'dial.c',sdk/'lib/allocator.o','-pthread','-o',prefix/'bin/clythp'],env=env)
    # This companion verifies byte-for-byte public downloads. The ordinary
    # package client retains its source-format validation and full command set.
    probe=out/'probe'
    (probe/'bin').mkdir(parents=True,exist_ok=True);(probe/'libexec').mkdir(exist_ok=True)
    shutil.copy2(prefix/'bin/clythp',probe/'bin/get')
    shutil.copy2(HERE/'download.clyth',src/'main.clyth')
    run([cli,'build',src,*sum((['--module',f'{k}={v}'] for k,v in bindings.items()),[]),'-o',probe/'libexec/clythp-core'])
    for p in [prefix/'bin/clythp',prefix/'libexec/clythp-core']:run([sdk/'libexec/audit_no_gnu_abi.sh',p])
    run(['python3','-B',sdk/'libexec/notices.py',sdk/'ExternalLicenses.json',prefix/'bin/clythp.licenses.json'])
    (out/'build.json').write_text(json.dumps({'cli':hashlib.sha256((prefix/'bin/clythp').read_bytes()).hexdigest(),
        'core':hashlib.sha256((prefix/'libexec/clythp-core').read_bytes()).hexdigest(),'modules':records,
        'compiler':sdk.name,'cInputs':[str(HERE/'dial.c'),str(ROOT/'ecosystem/clythp/native/session.c')],'linkedNativeLibraries':['musl','mimalloc']},indent=2)+'\n')
if __name__=='__main__':main()
