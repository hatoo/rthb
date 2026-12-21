"""HTTP/3 integration tests. Requires nginx with http_v3_module and openssl."""

import re
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

BIN = "./bazel-bin/rthb"


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    return sock


@contextmanager
def loss(port):
    # Drop the first Initial and 1-RTT datagrams, then reverse the first
    # two large short-header response packets to exercise reassembly.
    with udp() as relay:
        relay.settimeout(.1)
        server = ("127.0.0.1", port)
        stop = threading.Event()
        dropped = set()
        reordered = threading.Event()

        def run():
            client = held = None
            while not stop.is_set():
                try:
                    data, sender = relay.recvfrom(65536)
                except socket.timeout:
                    continue
                if sender == server:
                    if not reordered.is_set() and not data[0] & 128 and len(data) >= 900:
                        if held is None:
                            held = data
                            continue
                        relay.sendto(data, client)
                        relay.sendto(held, client)
                        reordered.set()
                        continue
                    relay.sendto(data, client)
                    continue
                client = sender
                kind = data[0] >> 4 if data[0] & 128 else 0
                if kind in (12, 0) and kind not in dropped:
                    dropped.add(kind)
                    continue
                relay.sendto(data, server)

        thread = threading.Thread(target=run)
        thread.start()
        try:
            yield relay.getsockname()[1]
            assert dropped == {12, 0} and reordered.is_set()
        finally:
            stop.set()
            thread.join()


def check(port, count, *options, path="/", connections=1, result=0, trust=True):
    cmd = [BIN, "--http3", *options]
    if trust:
        cmd.extend(["--cacert", str(root / "cert")])
    if count is None:
        cmd += ["-d", "300ms"]
    cmd.extend([f"127.0.0.1:{port}", path])
    if count is not None:
        cmd.append(str(count))
    p = subprocess.run([*cmd, str(connections)], capture_output=True, text=True, timeout=12)
    assert p.returncode == result, p
    if result == 2:
        return
    match = re.search(r"requests=(\d+) 2xx=(\d+) other=(\d+) io_errors=(\d+)", p.stdout)
    assert match, p
    total, success, other, errors = map(int, match.groups())
    if count is None:
        assert total > 0 and "elapsed=0.300000s" in p.stdout, p
    else:
        assert total == count, p
    if not result:
        assert success == total and not other and not errors, p
    elif path in ("/missing", "/short-error"):
        assert other == count and not errors, p
    else:
        assert errors == count and "QUIC TLS" in p.stderr, p


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-out", root / "cert", "-keyout", root / "key"], check=True, capture_output=True)
    with udp() as one, udp() as two:
        port, retry = one.getsockname()[1], two.getsockname()[1]
    (root / "body.bin").write_bytes(b"a" * (5 * 1024 * 1024))
    (root / "fragmented.bin").write_bytes(b"x" * 8192)
    config = root / "nginx.conf"
    config.write_text(f"""
daemon off;
master_process off;
pid nginx.pid;
error_log stderr error;
events {{ worker_connections 8192; }}
http {{
    log_format port_only "$remote_port";
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    ssl_protocols TLSv1.3;
    ssl_certificate cert;
    ssl_certificate_key key;
    keepalive_requests 1000000;
    server {{
        listen 127.0.0.1:{port} quic reuseport;
        http3 on;
        root {root};
        location = /body.bin {{ }}
        location = /fragmented.bin {{
            add_header X-Long "{'a' * 3000}";
        }}
        location = /logged {{
            access_log {root}/requests.log port_only;
            return 200 "ok";
        }}
        location = /missing {{ return 404; }}
        location = /short-error {{ return 503 "busy"; }}
        location = /data63 {{ return 200 "{'x' * 63}"; }}
        location = /data64 {{ return 200 "{'x' * 64}"; }}
        location = /empty {{ return 204; }}
        location = /test {{
            if ($ssl_server_name != localhost) {{ return 403; }}
            if ($host != localhost) {{ return 400; }}
            if ($args != "a=1") {{ return 400; }}
            return 201 "ok";
        }}
        location / {{ return 200 "ok"; }}
    }}
    server {{
        listen 127.0.0.1:{retry} quic reuseport;
        http3 on;
        quic_retry on;
        location / {{ return 200 "ok"; }}
    }}
}}
""")
    with subprocess.Popen(["nginx", "-p", tmp + "/", "-c", config, "-e", "stderr"]) as nginx:
        try:
            for _ in range(100):
                assert nginx.poll() is None
                if (root / "nginx.pid").exists():
                    break
                time.sleep(.02)
            check(port, 1)
            # Multiple ready sockets share a send batch. Verify the exact
            # budget on both sides, including a partial final batch.
            start = 0
            for parallel in (1, 2, 8):
                check(port, 4099, "-p", str(parallel), "-t", "2", connections=64, path="/logged")
                ports = (root / "requests.log").read_text().splitlines()[start:]
                assert len(ports) == 4099 and len(set(ports)) == 64
                start += len(ports)
            # Reuse stream lookup slots over many batches, including a
            # partial last batch with a non-power-of-two stream limit.
            check(port, 10003, "-p", "97", "-t", "2", connections=8, path="/logged")
            ports = (root / "requests.log").read_text().splitlines()[start:]
            assert len(ports) == 10003 and len(set(ports)) == 8
            # A single connection crosses both the 64 and 16,384 stream
            # ID boundaries. Count requests at nginx as well as responses.
            start += len(ports)
            check(port, 5001, "-p", "100", path="/logged")
            ports = (root / "requests.log").read_text().splitlines()[start:]
            assert len(ports) == 5001 and len(set(ports)) == 1
            # Refill pairs of short responses on one socket and finish
            # with a single stream. Check for duplicate sends or reconnects.
            start += len(ports)
            check(port, 1025, "-p", "2", path="/logged")
            ports = (root / "requests.log").read_text().splitlines()[start:]
            assert len(ports) == 1025 and len(set(ports)) == 1
            # For these literal paths the HTTP/3 and QPACK fields add ten
            # bytes plus the authority. Cross the one-byte STREAM length
            # boundary and the transition to four-byte stream IDs.
            # With 34-byte requests, 52–54 frames fit in two compact
            # packets but exceed the two original 1,024-byte budgets.
            for size, streams in ((63, 16), (63, 17), (64, 16),
                                  (34, 51), (34, 52), (34, 54), (34, 55)):
                start += len(ports)
                length = size - 10 - len(f"127.0.0.1:{port}")
                path = "/logged?".ljust(length, "x")
                check(port, 4201, "-p", str(streams), path=path)
                ports = (root / "requests.log").read_text().splitlines()[start:]
                assert len(ports) == 4201 and len(set(ports)) == 1
            check(port, 10, "--disable-keep-alive", connections=2)
            check(port, 2048, "--server-name", "localhost", "-t", "2", "-p", "32",
                  connections=4, path="/test?a=1")
            # Compare 30 and 32 extra streams across two sockets per worker
            # with 32 on one socket. Finish with a partial batch.
            # Eight sockets per worker allow 992 or 1,000 extra streams.
            for connections, parallel in ((4, 16), (4, 17), (2, 33), (16, 125), (16, 126)):
                start = len((root / "requests.log").read_text().splitlines())
                check(port, 2051, "-t", "2", "-p", str(parallel), connections=connections, path="/logged")
                ports = (root / "requests.log").read_text().splitlines()[start:]
                assert len(ports) == 2051 and len(set(ports)) == connections
            check(port, 8, "-p", "4", path="/long?q=" + "a" * 3000)
            # A partial request must keep sending before the batch flush.
            check(port, 513, "-p", "4", connections=32, path="/long?q=" + "a" * 3000)
            check(port, 3, path="/empty")
            check(port, 4, path="/missing", result=1)
            # Exercise both sides of the one-byte DATA length limit
            # and a short indexed non-2xx response under multiplexing.
            # A 63-byte body plus HEADERS requires a two-byte FIN offset.
            # Stay on one connection until IDs grow to four bytes.
            check(port, 4353, "-p", "100", path="/data63")
            check(port, 128, "-p", "16", path="/data64")
            check(port, 128, "-p", "16", path="/short-error", result=1)
            # Refill non-power-of-two batches of fragmented responses so
            # swap removal must preserve the moved stream's parser state.
            check(port, 131, "-p", "17", path="/fragmented.bin")
            check(port, 1, path="/body.bin")
            check(port, None, "-p", "8", "-t", "2", connections=4)
            # With 12 connections per worker, each worker can exceed
            # 1,000 additional streams and use the longer batching wait.
            check(port, None, "-p", "100", "-t", "2", connections=24)
            check(port, 1, trust=False, result=1)
            check(port, 1, "--server-name", "wrong.example", result=1)
            check(retry, 500, "-p", "10", connections=2)
            # Reorder packets carrying many complete responses. Skipped
            # streams must remain active when the next batch starts.
            start = len((root / "requests.log").read_text().splitlines())
            with loss(port) as relay:
                check(relay, 257, "-p", "97", path="/logged")
            ports = (root / "requests.log").read_text().splitlines()[start:]
            assert len(ports) == 257 and len(set(ports)) == 1
            with loss(retry) as relay:
                check(relay, 2, path="/fragmented.bin")
            with loss(retry) as relay:
                check(relay, 19, "-p", "3", path="/fragmented.bin")
            # Keep multiple request packets in flight while ACKs release
            # buffers and the missing first application packet is retried.
            with loss(retry) as relay:
                check(relay, 23, "-p", "4", path="/fragmented.bin?q=" + "b" * 2300)
            for flags in (["--http2"], ["--h2c"], ["--tls-resume"],
                          ["--disable-keep-alive", "-p", "2"]):
                check(port, 1, *flags, result=2)
        finally:
            nginx.terminate()
print("HTTP/3 tests passed")
