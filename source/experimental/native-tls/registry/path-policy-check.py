#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Exercise operator CRLs and explicit policy in a native clythp HTTPS request."""
import argparse
import hashlib
import json
import runpy
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
local = runpy.run_path(str(HERE / 'local-registry.py'))
policy = runpy.run_path(str(HERE / 'system-policy.py'))


def qualify(cli, work):
    local['certs'](work, 'localhost')

    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=work, check=True, capture_output=True, timeout=15)

    with (work / 'extensions').open('a') as out:
        out.write('certificatePolicies=1.2.3.4\n')
    openssl('x509', '-req', '-days', '2', '-sha256', '-in', 'server.csr', '-CA', 'root.pem',
            '-CAkey', 'root.key', '-set_serial', '5', '-extfile', 'extensions', '-out', 'server.pem')
    (work / 'index').write_text('')
    (work / 'number').write_text('10\n')
    (work / 'ca.cnf').write_text('[ca]\ndefault_ca=issuer\n[issuer]\ncertificate=root.pem\n'
                                'private_key=root.key\ndatabase=index\ncrlnumber=number\ndefault_md=sha256\n'
                                'default_crl_days=2\ncrl_extensions=opts\n[opts]\nauthorityKeyIdentifier=keyid:always\n')

    def current_list():
        openssl('ca', '-batch', '-config', 'ca.cnf', '-gencrl', '-out', 'status.pem')
        openssl('crl', '-in', 'status.pem', '-outform', 'DER', '-out', 'status.der')
        return (work / 'status.der').read_bytes()

    clean = current_list()
    openssl('ca', '-batch', '-config', 'ca.cnf', '-revoke', 'server.pem', '-crl_reason', 'keyCompromise')
    revoked = current_list()
    root = (work / 'root.der').read_bytes()
    base = policy['encode']([root], {})
    blocked = policy['encode']([root], {policy['keyid'](root): policy['BLOCK']})
    wrap = policy['restrictions']
    both = wrap(base, [clean], '2a0304')
    cases = [
        ('valid signed direct CRL', wrap(base, [clean], ''), True),
        ('concrete policy', wrap(base, [], '2a0304'), True),
        ('both constraints', both, True),
        ('missing policy', wrap(base, [clean], '2a0305'), False),
        ('revoked leaf despite matching policy', wrap(base, [revoked], '2a0304'), False),
        ('excluded trust anchor despite valid CRL', wrap(blocked, [clean], '2a0304'), False),
        ('invalid CRL signature', wrap(base, [clean[:-1]+bytes([clean[-1]^1])], ''), False),
        ('empty envelope', b'CTP2'+bytes(4)+base, False),
        ('nested raw anchor instead of policy', both[:-len(base)]+root, False),
        ('truncated envelope', both[:10], False),
    ]
    observations = []
    requests = []
    data = (local['HERE'] / 'ecosystem/clythp/examples/local-store/clyth-repo-store.json').read_bytes()
    with local['endpoint'](work, {'/index.json': (200, {}, data)}, requests) as port:
        for label, config, allowed in cases:
            snapshot = work / 'trust.ctp'
            snapshot.write_bytes(config)
            before = len(requests)
            result = subprocess.run([cli, '--registry', f'https://localhost:{port}/index.json', 'search'],
                                    cwd=work, env={'HOME': str(work), 'PATH':'/nonexistent',
                                                   'CLYTHP_NATIVE_TRUST_POLICY': str(snapshot)},
                                    capture_output=True, timeout=20)
            if allowed:
                assert result.returncode==0 and result.stdout==b'digest@0.1.0\n', (label,result.stderr)
            else:
                assert result.returncode!=0 and not result.stdout, (label,result.stdout,result.stderr)
            assert len(requests)-before == int(allowed), label
            observations.append(dict(case=label, accepted=allowed, httpRequests=len(requests)-before))
    return observations


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory() as work:
        rows = qualify(cli, Path(work))
    core = cli.parents[1] / 'libexec/clythp-core'
    args.out.write_text(json.dumps(dict(cases=rows, coreSha256=hashlib.sha256(core.read_bytes()).hexdigest()), indent=2)+'\n')
    print(len(rows), 'native registry path policy checks passed')
