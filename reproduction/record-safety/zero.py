#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Observe volatile zero bytes on every module-owned secret backing release."""
import hashlib,os,json,re,subprocess as sp
from pathlib import Path
w=Path(__file__).resolve().parent
root=next(p for p in w.parents if (p/'compiler/production-release.txt').exists())
sdk=root/'dist/releases'/(root/'compiler/production-release.txt').read_text().strip()
env=os.environ|{'ZIG_GLOBAL_CACHE_DIR':str(root/'.build/zig-global'),'ZIG_LOCAL_CACHE_DIR':str(w/'zig-local')}
sp.run([sdk/'libexec/zig-c.sh','-O2','-Wl,--gc-sections','observed.o','app.o','platform.o','standard.o',sdk/'lib/allocator.o','-I'+str(root/'tests/ecosystem/security'),'zero.c','-pthread','-o','zero'],cwd=w,env=env,check=True)
dis=sp.check_output(['objdump','-d','--no-show-raw-insn',w/'zero'],text=True)
sites={}
for section in dis.split('\n\n'):
 rows=section.splitlines()
 if not rows:continue
 name=rows[0].strip().split(' <')[-1].removesuffix('>:')
 for i,row in enumerate(rows[:-1]):
  if not re.search(r'call\s+\w+ <observed_(malloc|calloc)>',row):continue
  if (name=='construct.SecretBytes' and 'observed_malloc' in row
      or name=='f.aesgcm.aesAuthTag' and 'observed_calloc' in row
      or name in ('f.aesgcm.aesGcmSeal','f.aesgcm.aesGcmOpen') and 'observed_malloc' in row and '$0xb0' in rows[i-1]):
   addr=rows[i+1].strip().split(':')[0];sites[addr]=name
# Additional app-local constructors may share a symbol name; they use native malloc, outside observation.
assert len(sites)==7,sites
env['WIPE_SITES']=','.join(sites)
for name,n in [('key',16),('iv',12),('plain',33),('aad',5)]:(w/name).write_bytes(bytes(i+32 for i in range(n)))
sp.run([w.parent/'oracle'],cwd=w,check=True)
report={}
for case,expected in [('success',0),('tagFailure',4),('invalidKey',8)]:
 if expected==4:
  wire=(w/'reference').read_bytes();(w/'reference').write_bytes(wire[:-1]+bytes([wire[-1]^2]))
 if expected==8:(w/'key').write_bytes(b'\xff'*15)
 def trial(ordinal):
  r=sp.run([w/'zero'],cwd=w,capture_output=True,env=env|{'CLYTH_FAIL_MODULE_ALLOCATION':str(ordinal)})
  assert r.returncode==(9 if ordinal else expected),(case,ordinal,r.returncode,r.stderr)
  counts=re.search(rb'secret allocated=(\d+) wiped=(\d+)',r.stderr)
  module=re.search(rb'module allocations=(\d+) injected=(\d+) live=(\d+)',r.stderr)
  assert counts and counts[1]==counts[2] and module[3]==b'0' and int(module[2])==bool(ordinal)
  return int(module[1]),int(counts[2])
 n,count=trial(0)
 total=sum(trial(i)[1] for i in range(1,n+1))
 report[case]={'zeroedReleasesWithoutInjection':count,'moduleAllocationOrdinals':n,'zeroedReleasesDuringInjections':total}
assert report['success']['zeroedReleasesWithoutInjection']==17,report
result={'moduleSha256':hashlib.sha256((w.parent/'aesgcm.cmod').read_bytes()).hexdigest(),'returnSitesInWitnessELF':sites,'cases':report,'scope':'Compiled module SecretBytes backing for expanded AES-128 keys, cryptographic state, counter streams, tags and owned plaintext. Each byte observed zero immediately before release. Does not cover register or function stack remnants.'}
(w/'secret-zeroization.json').write_text(json.dumps(result,indent=2)+'\n');print(report)
