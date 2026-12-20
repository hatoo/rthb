"""Loopback TLS tests. Requires Python 3 and the openssl command."""

import socket
import ssl
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def client(*options, count=1, connections=None, trusted=True, protocol="http/1.1", error=None, resumed=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if protocol:
        context.set_alpn_protocols([protocol])
    names = []
    context.set_servername_callback(lambda sock, name, ctx: names.append(name))
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        port = server.getsockname()[1]
        cmd = ["./bazel-bin/rthb", "--tls", *options]
        if trusted:
            cmd.extend(["--cacert", cert])
        cmd.extend([f"127.0.0.1:{port}", "/test", str(count)])
        if connections is not None:
            cmd.append(str(connections))
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            def accept(raw=False, rotate=False):
                conn, _ = server.accept()
                conn.settimeout(4)
                if raw:
                    return conn, context
                if rotate:
                    # A fresh server context cannot decrypt the old ticket.
                    fresh = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    fresh.load_cert_chain(cert, key)
                    fresh.set_alpn_protocols([protocol])
                    return fresh.wrap_socket(conn, server_side=True)
                return context.wrap_socket(conn, server_side=True)

            try:
                yield accept, port, names
                out, err = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            if resumed is not None:
                assert f"tls_full={count - resumed} tls_resumed={resumed}" in out, out
            # An empty diagnostic matches a parser error reported only in the counts.
            if error is not None:
                assert proc.returncode == 1 and error in err and "io_errors=1" in out, (out, err)
            else:
                assert proc.returncode == 0 and f"2xx={count} other=0 io_errors=0" in out, (out, err)


def frame(kind, flags, sid, body=b""):
    return struct.pack("!IBI", len(body) << 8 | kind, flags, sid) + body


def read_frame(reader):
    header, flags, sid = struct.unpack("!IBI", reader.read(9))
    return header & 255, flags, sid, reader.read(header >> 8)


with tempfile.TemporaryDirectory() as tmp:
    key, cert = Path(tmp) / "key.pem", Path(tmp) / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-out", cert, "-keyout", key], check=True, capture_output=True)

    with client("--server-name", "localhost", count=2) as (accept, port, names):
        with accept() as conn, conn.makefile("rb") as reader:
            assert names == ["localhost"] and conn.selected_alpn_protocol() == "http/1.1"
            for _ in range(2):
                assert reader.readline() == b"GET /test HTTP/1.1\r\n"
                assert reader.readline() == f"Host: localhost:{port}\r\n".encode()
                assert reader.readline() == b"Connection: keep-alive\r\n"
                assert reader.readline() == b"\r\n"
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"x" * 100000)

    # Each send is one short TLS record. Put the excess byte in the same
    # read as the end of the declared body, including after a partial body.
    for split in (False, True):
        with client(count=2, error="") as (accept, _, _):
            with accept() as conn:
                assert conn.recv(1024).startswith(b"GET /test ")
                prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nO"
                # Warm the worker's header entry before the overlong reply.
                conn.sendall(prefix + b"K")
                assert conn.recv(1024).startswith(b"GET /test ")
                if split:
                    conn.sendall(prefix)
                    conn.sendall(b"K!")
                else:
                    conn.sendall(prefix + b"K!")

    # A complete record and only part of the next encrypted record arrive
    # together. The second read can block even though SSL_has_pending was true.
    with client() as (accept, _, _):
        conn, context = accept(raw=True)
        with conn:
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            server = context.wrap_bio(incoming, outgoing, server_side=True)
            while True:
                try:
                    request = server.read()
                    assert request.startswith(b"GET /test ")
                    break
                except ssl.SSLWantReadError:
                    conn.sendall(outgoing.read())
                    data = conn.recv(16384)
                    assert data
                    incoming.write(data)
            server.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            server.write(b"body")
            records = outgoing.read()
            conn.sendall(records[:-2])
            time.sleep(0.02)
            conn.sendall(records[-2:])
            assert conn.recv(1024)  # Client finishes without a server FIN.

    with client("--disable-keep-alive", count=2, protocol=None) as (accept, port, names):
        for _ in range(2):
            with accept() as conn:
                assert b"Connection: close" in conn.recv(1024)
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        assert names == [None, None]

    # Check on the server that the second TCP connection actually resumes.
    for options, expected in [([], False), (["--tls-resume"], True)]:
        with client("--disable-keep-alive", *options, count=2, resumed=1 if expected else None) as (accept, _, _):
            for reused in (False, expected):
                with accept() as conn:
                    assert conn.session_reused == reused
                    assert b"Connection: close" in conn.recv(1024)
                    conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                    assert conn.recv(1) == b""

    # HTTP/2 must still negotiate ALPN when resuming. A new ticket key
    # forces a full handshake on the third connection.
    with client("--http2", "--tls-resume", "--disable-keep-alive",
                count=3, protocol="h2", resumed=1) as (accept, _, _):
        for i in range(3):
            with accept(rotate=i == 2) as conn, conn.makefile("rb") as reader:
                assert conn.session_reused == (i == 1)
                assert conn.selected_alpn_protocol() == "h2"
                assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                assert read_frame(reader)[:3] == (4, 0, 0)
                assert read_frame(reader)[:3] == (8, 0, 0)
                assert read_frame(reader)[:3] == (1, 5, 1)
                conn.sendall(frame(4, 0, 0) + frame(1, 5, 1, b"\x88"))
                assert conn.recv(1) == b""

    with client("--http2", "-p", "2", "--server-name", "localhost", count=2, protocol="h2") as (accept, port, names):
        with accept() as conn, conn.makefile("rb") as reader:
            assert names == ["localhost"] and conn.selected_alpn_protocol() == "h2"
            assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            assert read_frame(reader)[:3] == (4, 0, 0)
            assert read_frame(reader)[:3] == (8, 0, 0)
            authority = f"localhost:{port}".encode()
            first = b"\x82\x87\x41" + bytes([len(authority)]) + authority + b"\x44\x05/test"
            assert read_frame(reader) == (1, 5, 1, first)
            conn.sendall(frame(4, 0, 0))
            assert read_frame(reader) == (4, 1, 0, b"")
            assert read_frame(reader) == (1, 5, 3, b"\x82\x87\xbf\xbe")
            # Coalesce separate TLS records, splitting an HTTP/2 frame.
            # No FIN or subsequent record should be needed to wake the client.
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
            responses = frame(1, 5, 3, b"\x88") + frame(1, 5, 1, b"\x88")
            for part in (responses[:4], responses[4:10], responses[10:]):
                conn.sendall(part)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
            assert conn.recv(1) == b""

    # Each worker has 99 extra streams. Resume after an idle poll with
    # out-of-order replies in separate TLS records on both connections.
    with client("--http2", "-t", "2", "-p", "100", count=200, connections=2,
                protocol="h2") as (accept, _, _):
        with accept() as a, accept() as b:
            for conn in (a, b):
                with conn.makefile("rb") as reader:
                    assert conn.selected_alpn_protocol() == "h2"
                    assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    assert [read_frame(reader)[0] for _ in range(3)] == [4, 8, 1]
                    conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
                    assert read_frame(reader) == (4, 1, 0, b"")
                    for sid in range(3, 200, 2):
                        assert read_frame(reader)[:3] == (1, 5, sid)
            for first in (3, 1):
                time.sleep(0.002)
                burst = b"".join(frame(1, 5, sid, b"\x88") for sid in range(first, 200, 4))
                for conn in (a, b):
                    conn.sendall(burst)

    with client("--http2", error="ALPN") as (accept, _, _):
        with accept() as conn:
            assert conn.recv(1) == b""

    for options, trusted in [([], False), (["--server-name", "wrong.example"], True)]:
        with client(*options, trusted=trusted, error="TLS:") as (accept, _, _):
            try:
                with accept():
                    raise AssertionError("untrusted server accepted")
            except ssl.SSLError:
                pass

for options in [["--tls-resume"], ["--tls", "--h2c"], ["--cacert", "ca.pem"], ["--server-name", "localhost"],
                ["--tls", "--server-name", "evil\r\nHost: bad"]]:
    result = subprocess.run(["./bazel-bin/rthb", *options, "127.0.0.1:1", "/", "1"],
                            capture_output=True, timeout=3)
    assert result.returncode == 2, result

print("TLS tests passed")
