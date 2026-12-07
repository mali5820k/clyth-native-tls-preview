#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Cross a real OpenSSL server and Clyth client. All test credentials are disposable."""
import argparse
from ctypes import CDLL, byref, c_ulonglong, create_string_buffer
from ctypes.util import find_library
import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import ssl
import subprocess
import tempfile
import time

PKG = Path(__file__).resolve().parents[1]


def issue(at, intermediate=False):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=at, check=True, capture_output=True, timeout=30)
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '3', '-subj', '/CN=Clyth test anchor',
            '-addext', f'basicConstraints=critical,CA:TRUE,pathlen:{int(intermediate)}', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', 'root.key', '-out', 'root.pem')
    openssl('x509', '-in', 'root.pem', '-outform', 'DER', '-out', 'root.der')
    issuer = 'root'
    if intermediate:
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Clyth test issuer',
                '-keyout', 'issuer.key', '-out', 'issuer.csr')
        (at/'ca-ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'
                                 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
        openssl('x509', '-req', '-in', 'issuer.csr', '-sha256', '-days', '2', '-CA', 'root.pem', '-CAkey',
                'root.key', '-set_serial', '14', '-extfile', 'ca-ext', '-out', 'issuer.pem')
        issuer = 'issuer'
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=unused', '-keyout', 'leaf.key', '-out', 'leaf.csr')
    (at/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n'
                          'subjectAltName=DNS:api.example.test\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
    openssl('x509', '-req', '-in', 'leaf.csr', '-sha256', '-days', '2', '-CA', issuer+'.pem', '-CAkey', issuer+'.key',
            '-set_serial', '15', '-extfile', 'ext', '-out', 'leaf.pem')
    if intermediate:
        with (at/'leaf.pem').open('ab') as chain:
            chain.write((at/'issuer.pem').read_bytes())
            chain.write((at/'root.pem').read_bytes())


def records(data):
    while data:
        assert len(data) >= 5
        n = 5 + int.from_bytes(data[3:5], 'big')
        assert len(data) >= n
        yield data[:n]
        data = data[n:]


def read_record(pipe):
    def exact(count):
        data = bytearray()
        end = time.monotonic() + 15
        while len(data) < count:
            if not select.select([pipe], [], [], max(0, end-time.monotonic()))[0]:
                raise TimeoutError('peer record timeout')
            chunk = os.read(pipe.fileno(), count-len(data))
            if not chunk:
                raise EOFError('peer ended before sending a full record')
            data.extend(chunk)
        return bytes(data)
    header = exact(5)
    return header + exact(int.from_bytes(header[3:5], 'big'))


def label(secret, name, n):
    label = b'tls13 ' + name
    return hmac.digest(secret, n.to_bytes(2, 'big') + bytes([len(label)]) + label + b'\0\1', 'sha256')[:n]


def make_record(key, nonce, inner):
    sodium = CDLL(find_library('sodium') or 'libsodium.so')
    header=b'\x17\x03\x03' + (len(inner)+16).to_bytes(2,'big')
    out=create_string_buffer(len(inner)+16)
    size=c_ulonglong()
    assert sodium.crypto_aead_chacha20poly1305_ietf_encrypt(out,byref(size),inner,c_ulonglong(len(inner)),
            header,c_ulonglong(5),None,nonce,key)==0
    return header+out.raw[:size.value]


def reframe(flight, traffic, mode):
    # Only this peer-side oracle sees OpenSSL's disposable server handshake secret.
    # Verify every original tag, keep the plaintext transcript unchanged in the
    # fragment case, then reseal under the server's fresh record sequence.
    sodium = CDLL(find_library('sodium') or 'libsodium.so')
    key = label(traffic, b'key', 32)
    iv = int.from_bytes(label(traffic, b'iv', 12), 'big')
    prefix = bytearray()
    messages = bytearray()
    sequence = 0
    for r in records(flight):
        if r[0] == 22:
            for frag in (r[5:8], r[8:]):
                prefix.extend(b'\x16\x03\x03' + len(frag).to_bytes(2, 'big') + frag)
        elif r[0] == 20:
            prefix.extend(r)
        else:
            out = create_string_buffer(len(r))
            size = c_ulonglong()
            nonce = (iv ^ sequence).to_bytes(12, 'big')
            assert sodium.crypto_aead_chacha20poly1305_ietf_decrypt(out, byref(size), None, r[5:], c_ulonglong(len(r)-5),
                    r[:5], c_ulonglong(5), nonce, key) == 0
            inner = out.raw[:size.value].rstrip(b'\x00')
            assert inner[-1] == 22
            messages.extend(inner[:-1])
            sequence += 1
    pos = 0
    while pos < len(messages):
        end = pos+4+int.from_bytes(messages[pos+1:pos+4], 'big')
        assert end <= len(messages)
        if (mode == 'signed-finished' and messages[pos] == 20) or (mode == 'signed-cv' and messages[pos] == 15):
            messages[end-1] ^= 1
        if mode == 'wrong-order' and messages[pos] == 11:
            messages[pos] = 15
        if mode == 'overlong' and messages[pos] == 11:
            messages[pos+1:pos+4] = b'\x02\x00\x01'
        pos = end
    if mode == 'trailing-handshake':
        messages.extend(b'\x04\x00\x00\x00')
    sequence = 0
    pos = 0
    while pos < len(messages):
        # Split a handshake header, coalesce message boundaries and split DER.
        width = len(messages) if mode == 'trailing-handshake' else (2, 17, 511)[sequence % 3]
        frag = bytes(messages[pos:pos+width]) + b'\x16\x00'
        nonce = (iv ^ sequence).to_bytes(12, 'big')
        prefix.extend(make_record(key,nonce,frag))
        sequence += 1
        pos += width
    return bytes(prefix)


def trial(binary, at, mode):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(at/'leaf.pem', at/'leaf.key')
    server.num_tickets = 0
    protocols = {"alpn-h2": "h2", "alpn-http1": "http/1.1", "alpn-missing": "h2"}
    required = protocols.get(mode)
    if required and mode != "alpn-missing":
        server.set_alpn_protocols(["h2", "http/1.1"])
    log = at/'oracle-secrets'
    log.unlink(missing_ok=True)
    server.keylog_filename = str(log)
    rx, tx = ssl.MemoryBIO(), ssl.MemoryBIO()
    conn = server.wrap_bio(rx, tx, server_side=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%SZ')
    name = 'wrong.example.test' if mode == 'wrong-name' else 'api.example.test'
    error_path = at/'failure'
    error_path.unlink(missing_ok=True)
    with subprocess.Popen([binary, name, now, *([required] if required else [])], cwd=at, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as client:
        try:
            rx.write(read_record(client.stdout))
            try:
                conn.do_handshake()
            except ssl.SSLWantReadError:
                pass
            flight = tx.read()
            if mode in ('fragment', 'signed-finished', 'signed-cv', 'wrong-order', 'overlong', 'trailing-handshake'):
                traffic = next(bytes.fromhex(line.split()[2]) for line in log.read_text().splitlines()
                               if line.startswith('SERVER_HANDSHAKE_TRAFFIC_SECRET '))
                flight = reframe(flight, traffic, mode)
            if mode == 'wire-tag':
                flight = flight[:-1] + bytes([flight[-1] ^ 1])
            if mode == 'legacy-compatibility':
                parts=list(records(flight))
                hello=parts.pop(0)[5:]
                dummy=b'\x14\x03\x01\x00\x01\x01'
                a,b=hello[:7],hello[7:]
                flight=(dummy*2+b'\x16\x03\x01'+len(a).to_bytes(2,'big')+a+dummy+
                    b'\x16\x03\x02'+len(b).to_bytes(2,'big')+b+dummy*2+b''.join(parts))
            if mode == 'compatibility':
                parts = list(records(flight))
                flight = parts[0] + b'\x14\x03\x03\x00\x01\x02' + b''.join(parts[1:])
            if mode == 'bad-suite':
                flight = bytearray(flight)
                assert flight[44:46] == b'\x13\x03'
                flight[45] = 1
            for i in range(0, len(flight), 67):
                try:
                    client.stdin.write(flight[i:i+67])
                except BrokenPipeError:
                    break
            if mode in ('alpn-missing', 'signed-finished', 'signed-cv', 'wire-tag', 'wrong-name', 'bad-suite', 'wrong-order', 'overlong', 'trailing-handshake', 'compatibility'):
                assert client.wait(15) == 3
                assert client.stdout.read() == b''
                return error_path.read_text()
            rx.write(read_record(client.stdout))
            conn.do_handshake()
            assert conn.cipher()[0] == 'TLS_CHACHA20_POLY1305_SHA256'
            assert conn.selected_alpn_protocol() == required
            rx.write(read_record(client.stdout))
            assert conn.read() == b'Clyth\0'
            conn.write(b'peer\0')
            response = tx.read()
            if mode == 'bad-app-tag':
                client.stdin.write(response[:-1] + bytes([response[-1] ^ 1]))
                assert client.wait(15) == 3
                return error_path.read_text()
            client.stdin.write(response)
            if mode == 'truncation':
                client.stdin.close()
                assert client.wait(15) == 3
                return error_path.read_text()
            try:
                conn.unwrap()
            except ssl.SSLWantReadError:
                pass
            final=tx.read()
            if mode=='legacy-alert-level':
                # OpenSSL emitted a real close_notify. Vary only its ignored
                # legacy level in the authenticated TLS alert.
                traffic=next(bytes.fromhex(line.split()[2]) for line in log.read_text().splitlines()
                            if line.startswith('SERVER_TRAFFIC_SECRET_0 '))
                key=label(traffic,b'key',32)
                nonce=(int.from_bytes(label(traffic,b'iv',12),'big') ^ 1).to_bytes(12,'big')
                final=make_record(key,nonce,b'\x02\x00\x15')
            client.stdin.write(final)
            rx.write(read_record(client.stdout))
            conn.unwrap()
            assert client.wait(15) == 0
            return 'authenticated round trip and reciprocal close_notify'
        except Exception:
            if error_path.is_file():
                print(mode, error_path.read_text(), flush=True)
            raise
        finally:
            if client.poll() is None:
                client.kill()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    opt = p.parse_args()
    sdk, out = opt.compiler.resolve(), opt.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    modules = []
    for name, deps in [('sha256', ()), ('tlskeys', ('sha256',)), ('tlsrecords', ()), ('x25519', ()),
                       ('x509', ('sha256',)), ('tlsclient', ('sha256','tlskeys','tlsrecords','x25519','x509'))]:
        flags = [part for dep in deps for part in ('--module', f'{dep}={dep}.cmod')]
        subprocess.run([sdk,'build-module',PKG.parent/name,'--name',name,*flags,'-o',f'{name}.cmod'], cwd=out, check=True)
        modules.extend(['--module',f'{name}={name}.cmod'])
    subprocess.run([sdk,'build',PKG/'tests/peer.clyth',*modules,'-o','peer'],cwd=out,check=True)
    subprocess.run([sdk,'build',PKG/'tests/protocol.clyth',*modules,'-o','protocol'],cwd=out,check=True)
    subprocess.run([out/'protocol'],cwd=out,check=True)
    # Verify that independent assignment cannot duplicate record sequences/keys.
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        bad = Path(tmp)/'duplicate.clyth'
        src=(PKG/'tests/peer.clyth').read_text().replace('        SecretBytes request=', '        TlsClientChannel duplicate=session;\n        SecretBytes request=')
        bad.write_text(src)
        rejected=subprocess.run([sdk,'build',bad,*modules,'-o',Path(tmp)/'must-not-build'],
                                cwd=out,capture_output=True,text=True)
        if rejected.returncode==0 or not ('copy' in rejected.stderr.lower() or 'copy' in rejected.stdout.lower()):
            raise AssertionError(('session independent copy',rejected.stdout,rejected.stderr))
    notices={c['id'] for c in json.loads((out/'peer.licenses.json').read_bytes())['components']}
    required={'mbedtls-sha256','mbedtls-hkdf','mbedtls-x509-profile','monocypher-x25519','monocypher-ietf-aead'}
    assert required<=notices
    layout=subprocess.check_output(['readelf','-lW',out/'peer'],text=True)
    assert 'INTERP' not in layout
    modes = ('ordinary','alpn-h2','alpn-http1','alpn-missing','fragment','legacy-compatibility','legacy-alert-level','truncation','wrong-name','wire-tag','bad-suite','signed-cv','signed-finished','bad-app-tag','wrong-order','overlong','trailing-handshake','compatibility')
    expected = {'alpn-missing':'did not negotiate the required application protocol','truncation':'end of TLS transport','wrong-name':'DNS','wire-tag':'authentication failed',
                'wrong-order':'unexpected TLS handshake','overlong':'exceeds supported','trailing-handshake':'trailing handshake',
                'compatibility':'invalid compatibility','bad-suite':'did not select','signed-cv':'PSS','signed-finished':'Finished authentication failed','bad-app-tag':'authentication failed'}
    with tempfile.TemporaryDirectory(dir=out) as temp:
        at=Path(temp)
        issue(at)
        checks={}
        for mode in modes:
            result=trial(out/'peer',at,mode)
            if mode in expected and expected[mode].lower() not in result.lower():
                raise AssertionError((mode,result))
            checks[mode]=result
    info=dict(alpnDecoderCases=8,openssl=ssl.OPENSSL_VERSION,sdk=json.loads(subprocess.check_output([sdk,'--metadata']))['release'],
              copyRejected=True,staticMuslExecutable=True,cryptoNotices=sorted(required),nativeSha256=hashlib.sha256((out/'peer').read_bytes()).hexdigest(),checks=checks,
              certificate='ephemeral RSA-2048 leaf and independently supplied direct RSA-2048 root; exact DNS SAN',
              group='X25519',cipher='TLS_CHACHA20_POLY1305_SHA256',signature='rsa_pss_rsae_sha256')
    (out/'interop.json').write_text(json.dumps(info,indent=2)+'\n')
    print(json.dumps(checks,indent=2))


if __name__=='__main__':
    main()
