#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
import argparse, json, os, re, subprocess, tempfile
from pathlib import Path
p=argparse.ArgumentParser()
for name in ('build','compiler','receipt','modules'):p.add_argument('--'+name,required=True,type=Path)
a=p.parse_args();b=a.build.resolve();cli=a.compiler.resolve();sdk=cli.parents[1];mods=a.modules.resolve();here=Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(dir=b) as td:
    w=Path(td);env=os.environ|{'ZIG_GLOBAL_CACHE_DIR':str(b/'.build/zig-global'),'ZIG_LOCAL_CACHE_DIR':str(b/'.build/zig-local')}
    def run(*args):return subprocess.run(args,cwd=w,env=env,check=True,capture_output=True).stdout
    def red(src,out,pairs):
        args=[]
        for name,target in pairs: args+=['--redefine-sym',name+'='+target]
        run('objcopy',*args,src,out)
    binds=[]
    for mod in ('sha256','x509','tlskeys'):binds+=['--module',f'{mod}={mods}/{mod}.cmod']
    run(cli,'emit-llvm',here/'sign.clyth',*binds,'--module',f'rsasecret={b}/rsasecret.cmod','-o','sign.ll')
    cc=sdk/'libexec/zig-c.sh'
    run(cc,'-g0','-Wno-override-module','-c','sign.ll','-o','sign.o')
    red(b/'rsasecret.o','rsa-traced.o',[(v,'observed_'+v) for v in ('calloc','malloc','realloc','free')]+[('getentropy','test_entropy')])
    objects=['rsa-traced.o']
    for obj in [w/'sign.o',sdk/'lib/platform.o',sdk/'lib/standard.o',b/'sha256.o',b/'x509.o',b/'tlskeys.o']:
        name='t-'+obj.name;red(obj,name,[('free','observed_free'),('realloc','consumer_realloc')]);objects.append(name)
    run(cc,'-O2','-Wl,--gc-sections',*objects,sdk/'lib/allocator.o',here/'allocator.c','-pthread','-o','observed')
    run('openssl','genrsa','-out','key.pem','2048')
    run('openssl','rsa','-in','key.pem','-traditional','-outform','DER','-out','key.der')
    (w/'digest').write_bytes(bytes(32))
    def check(at,rand):
        (w/'sig').unlink(missing_ok=True)
        proc=subprocess.run([w/'observed'],cwd=w,capture_output=True,timeout=8,env=env|{'CLYTH_FAIL_MODULE_ALLOCATION':str(at),'RSA_FAIL_ENTROPY':str(rand)})
        m=re.search(rb'module allocations=(\d+) injected=(\d+) live=0 wipes=(\d+) entropy=(\d+)',proc.stderr)
        if not m or proc.returncode!=int(bool(at or rand)) or (w/'sig').exists()!=bool(not at and not rand):
            raise RuntimeError((at,rand,proc.returncode,proc.stderr,proc.stdout))
        count,failed,wiped,randoms=map(int,m.groups());assert failed==int(at!=0)
        return count,wiped,randoms
    count,wiped,randoms=check(0,0)
    assert wiped>=20 and randoms==3,(wiped,randoms)
    for i in range(1,count+1):check(i,0)
    for i in range(1,randoms+1):check(0,i)
    report={'moduleAllocationOrdinals':count,'rngCallsFailedIndividually':randoms,'zeroedObservedBuffersOnSuccess':wiped,'observedSecretBackingByteWidths':[28,128,256,264,288,520,4096],'liveTrackedAllocationsAtExit':0,'failureEmittedSignature':False,'scope':'instrumented compiled 2048-bit module; consumer frees followed; deterministic test blinding/salt; selected private module allocation widths checked bytewise upon release; no instrumentation in distribution'}
    a.receipt.write_text(json.dumps(report,indent=2)+'\n');print(report)
