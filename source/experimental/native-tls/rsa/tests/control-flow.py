#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Compare native branch targets in the fixed-schedule exponentiation arithmetic."""
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--build',required=True,type=Path);p.add_argument('--receipt',required=True,type=Path)
a=p.parse_args();b=a.build.resolve();sdk=a.compiler.resolve().parents[1]
qemu=shutil.which('qemu-x86_64-static') or shutil.which('qemu-x86_64')
assert qemu
def output(*args): return subprocess.check_output(args)
def sections(path):
    row=next(l.split() for l in output('objdump','-h',path).decode().splitlines() if l.split()[1:2]==['.text'])
    return int(row[3],16),int(row[5],16)
with tempfile.TemporaryDirectory(dir=b) as temp:
    w=Path(temp); twin=w/'power-symbols';app=b/'power'
    env=dict(os.environ,ZIG_GLOBAL_CACHE_DIR=str(b/'.build/zig-global'),ZIG_LOCAL_CACHE_DIR=str(b/'.build/zig-local'))
    objs=[b/(m+'.o') for m in ('sha256','tlskeys','x509','rsasecret')]
    subprocess.run([sdk/'libexec/zig-c.sh','-g0','-Wno-override-module','-Wl,--gc-sections',b/'power.ll',sdk/'lib/platform.o',sdk/'lib/standard.o',*objs,sdk/'lib/allocator.o','-o',twin],check=True,env=env)
    syms={}
    verbs=('rsPrivateExp','rsWindowSelect','rsSelect','rsWord','rsPut','rsPick','rsSubtract','rsMont','rsMla')
    for line in output('nm','-n','-S',twin).decode().splitlines():
        fields=line.split()
        if len(fields)==4 and fields[-1].startswith(('k.status.rsasecret.','k.result.rsasecret.','f.rsasecret.')) and fields[-1].split('.')[-1] in verbs:
            addr,size=map(lambda x:int(x,16),fields[:2])
            if size>5: syms[fields[-1]]=(addr,size)
    assert any(n.endswith('rsPrivateExp') for n in syms)
    addrs={};binary=app.read_bytes();symbolic=twin.read_bytes()
    va,ia=sections(app);vt,it=sections(twin)
    for name,(start,n) in syms.items():
        body=symbolic[start-vt+it:start-vt+it+n];assert body==binary[start-va+ia:start-va+ia+n],name
        addrs[name]=hashlib.sha256(body).hexdigest()
    filt=','.join(f'0x{x:x}+0x{n:x}' for x,n in syms.values())
    records=[]
    modulus=(1<<64)-59
    for exponent,base in [(0,3),((1<<64)-1,3),(0x5555555555555555,modulus-1),(0xaaaabbbbeeee4321,modulus//2),(1,0)]:
        for name,v in [('n',modulus),('a',base),('e',exponent)]: (w/name).write_bytes(v.to_bytes(8,'little'))
        log=w/'trace'
        subprocess.run([qemu,'-seed','42','-d','exec,nochain','-dfilter',filt,'-D',log,app],cwd=w,check=True,timeout=45)
        assert int.from_bytes((w/'result').read_bytes(),'little')==pow(base,exponent,modulus)
        digest=hashlib.sha256(); count=0
        with log.open('rb') as stream:
            for line in stream:
                m=re.match(rb'Trace \d+: 0x[\da-f]+ \[[\da-f]+/([\da-f]+)/',line)
                assert m,line
                pc=int(m.group(1),16); assert any(x<=pc<x+n for x,n in syms.values())
                digest.update(pc.to_bytes(8,'little'));count+=1
        assert count>1000;records.append((count,digest.hexdigest()))
    assert len(set(records))==1,records
    asm=output('objdump','-dr','--no-show-raw-insn',b/'rsasecret.o').decode()
    (b/'private-code.asm').write_text(asm)
    # Check only selected secret arithmetic routines; DER/formatting use public indexes.
    for name in syms:
        block=re.search(r'^\S+ <'+re.escape(name)+r'>:\n(.*?)(?:\n\n|\Z)',asm,re.M|re.S)
        assert block and not re.search(r'^\s*[0-9a-f]+:\s+i?div[bwlq]?\s',block[1],re.M),name
    a.receipt.write_text(json.dumps({'checkedFunctionSha256':addrs,'traceCases':5,'eventsPerCase':records[0][0],'takenBlockTraceSha256':records[0][1],'productionCompiledModuleSha256':hashlib.sha256((b/'rsasecret.o').read_bytes()).hexdigest(),'elfSha256':hashlib.sha256(binary).hexdigest(),'scope':'identical selected x86-64 native block addresses across five public 64-bit fixture values using exact production-compiled module functions; does not cover data-address traces, unselected code, all keys, microarchitecture, other targets or register erasure'},indent=2)+'\n')
    print('Verified matching',records[0][0],'native blocks across five arithmetic fixtures')
