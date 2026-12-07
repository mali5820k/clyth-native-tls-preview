#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Trace trust-file opens of the unmodified package manager in its own test child."""
import argparse
from pathlib import Path
import hashlib
import json
import tempfile
import shutil
import subprocess
import re

def main():
    p=argparse.ArgumentParser();p.add_argument('--cli',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();cli=a.cli.resolve()
    gdb=shutil.which('gdb') or shutil.which('gdb.minimal')
    with tempfile.TemporaryDirectory() as tmp:
        cmd=Path(tmp)/'observe.gdb'
        cmd.write_text('''set pagination off
set confirm off
set follow-fork-mode parent
set detach-on-fork on
set debuginfod enabled off
catch syscall 2 257
commands
silent
if $orig_rax==2
x/s $rdi
else
x/s $rsi
end
continue
end
run
''')
        run=subprocess.run([gdb,'-q','-nx','--batch','-x',cmd,'--args',cli,'--registry','https://pypi.org/x.json','search'],
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env={'HOME':tmp,'PATH':'/usr/bin:/bin','DEBUGINFOD_URLS':''},timeout=45)
        log=run.stdout.decode(errors='replace')
    paths=sorted(set(re.findall(r'0x[0-9a-f]+:\s*"([^"\n]*)"',log)))
    ca='/etc/ssl/certs/ca-certificates.crt'
    if ca not in paths or '404' not in log:raise RuntimeError(log[-1100:])
    result={'sdkClientSha256':hashlib.sha256(cli.read_bytes()).hexdigest(),'selectedPath':ca,'resolvedPath':str(Path(ca).resolve()),
        'selectedSha256':hashlib.sha256(Path(ca).read_bytes()).hexdigest(),'p11kitOpened':any('p11-kit' in s for s in paths),
        'opensslAuxStoreOpened':any('ca-bundle.trust.crt' in s for s in paths),'publicHttpStatus':404,'environment':'no CA overrides',
        'observation':'native adapter loaded the purpose-scoped plain PEM bundle; the checkout calls SSL_CTX_load_verify_file. This does not convey the separate p11-kit NSS distrust-after dates.'}
    a.out.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
