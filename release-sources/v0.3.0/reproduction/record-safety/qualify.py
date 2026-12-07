#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Trace only unchanged native crypto instructions and inject compiled module allocations."""
from pathlib import Path
import subprocess as sp,os,sys,hashlib,json,random,re,shutil
w=Path(__file__).resolve().parent
root=next(p for p in w.parents if (p/'compiler/production-release.txt').exists())
sdk=root/'dist/releases'/(root/'compiler/production-release.txt').read_text().strip()
cli=sdk/'bin/clythc';cc=sdk/'libexec/zig-c.sh';module=w.parent/'aesgcm.cmod'
env=os.environ|{'ZIG_GLOBAL_CACHE_DIR':str(root/'.build/zig-global'),'ZIG_LOCAL_CACHE_DIR':str(w/'zig-local')}
def call(*args,check=True,extra={},**kw):return sp.run(args,cwd=w,env=env|extra,check=check,**kw)
def sha(b):return hashlib.sha256(b).hexdigest()
def put(name,data): (w/name).write_text(json.dumps(data,indent=2)+'\n')
def textloc(p):
 rows=call('objdump','-h',p,stdout=sp.PIPE,text=True).stdout.splitlines()
 row=next(line.split() for line in rows if line.split()[1:2]==['.text'])
 return int(row[3],16),int(row[5],16)
call(cli,'build',w/'roundtrip.clyth','--module',f'aesgcm={module}','--emit-llvm','roundtrip.ll','-o','roundtrip')
unit=call('ar','p',module,'unit.o',stdout=sp.PIPE).stdout;(w/'unit.o').write_bytes(unit)
libs=[sdk/'lib/platform.o',sdk/'lib/standard.o']
call(cc,'-g0','-Wno-override-module','-Wl,--gc-sections','roundtrip.ll',*libs,'unit.o',sdk/'lib/allocator.o','-o','symbols')
entries=call('nm','-S','symbols',stdout=sp.PIPE,text=True).stdout.splitlines()
syms={}
for row in entries:
 cols=row.split()
 if len(cols)!=4 or 'aesgcm.' not in cols[3] or cols[2] not in ('T','t'):continue
 name=cols[3];start,size=int(cols[0],16),int(cols[1],16)
 if size<=5:continue
 syms[name]=(start,size)
start,offset=textloc('roundtrip');assert textloc('symbols')==(start,offset)
elf=(w/'roundtrip').read_bytes();twin=(w/'symbols').read_bytes()
for name,(lo,n) in syms.items():
 pos=lo-start+offset;assert elf[pos:pos+n]==twin[pos:pos+n],name
spans=','.join(f'{a:#x}+{n:#x}' for a,n in syms.values())
qemu=shutil.which('qemu-x86_64-static') or shutil.which('qemu-x86_64')
rng=random.Random(66192026)
def inputs():
 for name,n in [('key',16),('iv',12),('plain',33),('aad',5)]: (w/name).write_bytes(rng.randbytes(n))
 call(w.parent/'oracle')
def trial(code):
 log=w/'exec.trace'
 result=call(qemu,'-seed','42','-d','exec,nochain','-dfilter',spans,'-D',log,'./roundtrip',check=False)
 assert result.returncode==code,result.returncode
 addresses=[int(i,16) for i in re.findall(rb'Trace \d+: 0x[0-9a-f]+ \[[0-9a-f]+/([0-9a-f]+)/',log.read_bytes())]
 log.unlink(); by={}
 for sym,(a,n) in syms.items():
  rel=[pc-a for pc in addresses if a<=pc<a+n]
  if rel:by[sym]={'takenBlocks':len(rel),'sha256':sha(b''.join(i.to_bytes(4,'little') for i in rel))}
 return by
positive=[]
for i in range(6):inputs();positive.append(trial(0))
wire=(w/'reference').read_bytes();negative=[]
for pos in range(16):
 bad=bytearray(wire);bad[-1-pos]^=128;(w/'reference').write_bytes(bad);negative.append(trial(4))
(w/'reference').write_bytes(wire)
assert all(t==positive[0] for t in positive),[s for s in syms if any(t.get(s)!=positive[0].get(s) for t in positive)]
assert all(t==negative[0] for t in negative)
important=['aesSubWord','ghMultiply','aesGcmOpen','aesGcmSeal','Aes128.block','Aes128.constructor']
assert all(any(s.endswith(name) for s in positive[0]) for name in important),list(positive[0])
put('native-traces.json',{'sdk':sdk.name,'moduleSha256':sha(module.read_bytes()),'elfSha256':sha(elf),'qemu':call(qemu,'--version',stdout=sp.PIPE,text=True).stdout.splitlines()[0],'identicalNativeModuleBodies':len(syms),'publicLengths':{'key':16,'nonce':12,'plain':33,'aad':5},'validInputs':len(positive),'oneByteTagFailurePositions':len(negative),'valid':positive[0],'tagFailure':negative[0],'boundary':'Taken-block observations inside symbol-matched compiled module functions on x86_64, excluding callees external to the module. No proof of universal constant-time or microarchitectural behavior.'})
print('qualified traces',len(positive[0]),flush=True)
call(cc,'-O2','-Wno-override-module','-c','roundtrip.ll','-o','app.o')
(w/'observed.o').write_bytes(unit)
call('objcopy',*[x for sym in ('free','malloc','calloc','realloc') for x in ('--redefine-sym',f'{sym}=observed_{sym}')],'observed.o')
for file in libs:shutil.copyfile(file,w/file.name)
for obj in ('app.o','platform.o','standard.o'):call('objcopy','--redefine-sym','free=observed_free','--redefine-sym','realloc=consumer_realloc',obj)
call(cc,'-O2','-Wl,--gc-sections','observed.o','app.o','platform.o','standard.o',sdk/'lib/allocator.o',root/'tests/ecosystem/security/module-allocator.c','-pthread','-o','observed')
def witness(at,code):
 result=call('./observed',check=False,capture_output=True,extra={'CLYTH_FAIL_MODULE_ALLOCATION':str(at)})
 m=re.search(rb'module allocations=(\d+) injected=(\d+) live=(\d+)',result.stderr)
 if not m or result.returncode!=(9 if at else code) or m[2]!=(b'1' if at else b'0') or m[3]!=b'0':raise RuntimeError((at,code,result.returncode,result.stderr))
 return int(m[1])
reports={}
for case,code in [('success',0),('tagFailure',4),('constructorExtent',8)]:
 if code==4:(w/'reference').write_bytes(wire[:-1]+bytes([wire[-1]^1]))
 if code==8:(w/'key').write_bytes(b'x'*15)
 n=witness(0,code)
 assert n>0
 for i in range(1,n+1):witness(i,code)
 reports[case]={'moduleAllocationOrdinals':n,'typedFailureCount':n,'outstandingAllocations':0}
put('native-cleanup.json',{'moduleSha256':sha(module.read_bytes()),'allocator':'production mimalloc','scope':'Relocation-only observer on compiled AES module malloc/calloc/realloc/free and transferred frees, during whole seal and open paths','cases':reports})
print(reports)
