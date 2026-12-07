#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Verify the first and last bytes on the wire and the peer's authenticated alert."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from interop import issue, label, make_record, read_record, records, reframe


def encrypted_alert(flight, secret, description):
    prefix = b''.join(r for r in records(flight) if r[0] in (20, 22))
    return prefix + make_record(label(secret, b'key', 32), label(secret, b'iv', 12),
                                bytes([2, description, 21]))


def expect_alert(protocol_step, reason):
    try:
        protocol_step()
    except ssl.SSLError as failure:
        assert failure.reason.endswith('_ALERT_' + reason), (failure, reason)
    else:
        raise AssertionError(f'peer missed authenticated alert {reason}')


def trial(binary, at, mode):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.load_cert_chain(at/'leaf.pem', at/'leaf.key')
    log = at/'test-epochs'
    log.unlink(missing_ok=True)
    ctx.keylog_filename = str(log)
    rx, tx = ssl.MemoryBIO(), ssl.MemoryBIO()
    ssl_peer = ctx.wrap_bio(rx, tx, server_side=True)
    now = datetime.now(timezone.utc).strftime('%Y%m%d%H%M%SZ')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(7)
        with subprocess.Popen([binary, str(listener.getsockname()[1]), at/'root.der', 'api.example.test', now],
                              cwd=at, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
            try:
                conn, _ = listener.accept()
                with conn, conn.makefile('rb', buffering=0) as reader:
                    conn.settimeout(7)
                    rx.write(read_record(reader))
                    try:
                        ssl_peer.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    flight = tx.read()
                    hs = next(bytes.fromhex(line.split()[2]) for line in log.read_text().splitlines()
                              if line.startswith('SERVER_HANDSHAKE_TRAFFIC_SECRET '))
                    if mode == 'unsupported-suite':
                        hello = bytearray(next(records(flight)))
                        assert hello[44:46] == b'\x13\x03'
                        hello[45] = 1
                        conn.sendall(hello)
                        assert read_record(reader) == bytes([21, 3, 3, 0, 2, 2, 47])
                        result = 'plaintext illegal_parameter'
                    elif mode == 'record-overflow':
                        conn.sendall(bytes([22, 3, 3, 0x40, 1]))
                        assert read_record(reader) == bytes([21, 3, 3, 0, 2, 2, 22])
                        result = 'plaintext record_overflow before reading body'
                    elif mode == 'peer-plaintext-fatal':
                        conn.sendall(bytes([21, 3, 3, 0, 2, 2, 40]))
                        result = 'no reply to peer fatal alert'
                    elif mode == 'peer-handshake-fatal':
                        conn.sendall(encrypted_alert(flight, hs, 40))
                        result = 'no reply to authenticated peer fatal alert'
                    elif mode in ('signed-cv', 'signed-finished', 'wire-tag'):
                        # Send only up to the first failing flight. No additional application I/O.
                        data = (flight[:-1] + bytes([flight[-1] ^ 1]) if mode == 'wire-tag'
                                else reframe(flight, hs, mode))
                        conn.sendall(data)
                        alert = read_record(reader)
                        assert alert[0] == 23
                        rx.write(alert)
                        reason = 'BAD_RECORD_MAC' if mode == 'wire-tag' else 'DECRYPT_ERROR'
                        expect_alert(ssl_peer.do_handshake, reason)
                        result = 'authenticated handshake ' + reason.lower()
                    elif mode in ('peer-app-fatal', 'short-ciphertext', 'bad-alert-length', 'bad-inner-type'):
                        conn.sendall(flight)
                        rx.write(read_record(reader))
                        ssl_peer.do_handshake()
                        rx.write(read_record(reader))
                        assert ssl_peer.read().startswith(b'GET / HTTP/1.1')
                        if mode == 'peer-app-fatal':
                            app = next(bytes.fromhex(line.split()[2]) for line in log.read_text().splitlines()
                                       if line.startswith('SERVER_TRAFFIC_SECRET_0 '))
                            conn.sendall(make_record(label(app, b'key', 32), label(app, b'iv', 12),
                                                     bytes([1, 40, 21])))
                            result = 'no reply to authenticated peer error with legacy warning level'
                        elif mode in ('bad-alert-length', 'bad-inner-type'):
                            app = next(bytes.fromhex(line.split()[2]) for line in log.read_text().splitlines()
                                       if line.startswith('SERVER_TRAFFIC_SECRET_0 '))
                            inner = bytes([2, 21]) if mode == 'bad-alert-length' else bytes([0, 0, 0])
                            conn.sendall(make_record(label(app, b'key', 32), label(app, b'iv', 12), inner))
                            rx.write(read_record(reader))
                            reason = 'DECODE_ERROR' if mode == 'bad-alert-length' else 'UNEXPECTED_MESSAGE'
                            expect_alert(ssl_peer.read, reason)
                            result = 'authenticated application ' + reason.lower()
                        else:
                            conn.sendall(bytes([23, 3, 3, 0, 1, 0]))
                            rx.write(read_record(reader))
                            expect_alert(ssl_peer.read, 'BAD_RECORD_MAC')
                            result = 'authenticated application bad_record_mac'
                    else:
                        raise ValueError(mode)
                    # Closing a socket with unread peer data may be reported as a reset.
                    # For silent cases the complete record test still forbids any output.
                    try:
                        assert conn.recv(1) == b'', 'bytes after terminal outcome'
                    except ConnectionResetError:
                        pass
                stdout, stderr = client.communicate(timeout=7)
                assert client.returncode == 1 and stdout.strip() and not stderr, (mode, stdout, stderr)
                return dict(wire=result, localDiagnostic=stdout.decode().strip())
            finally:
                if client.poll() is None:
                    client.kill()


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--out', type=Path, required=True, help='output from https.py with compiled get client')
    opt = args.parse_args()
    out = opt.out.resolve()
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        at = Path(tmp)
        issue(at)
        results = {case: trial(out/'get', at, case) for case in
                   ('unsupported-suite', 'record-overflow', 'peer-plaintext-fatal', 'peer-handshake-fatal',
                    'signed-cv', 'signed-finished', 'wire-tag', 'peer-app-fatal', 'short-ciphertext',
                    'bad-alert-length', 'bad-inner-type')}
    (out/'alerts.json').write_text(json.dumps(dict(openssl=ssl.OPENSSL_VERSION, results=results), indent=2)+'\n')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
