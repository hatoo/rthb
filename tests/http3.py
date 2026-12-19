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
    # Drop the first Initial and the first 1-RTT datagram. Forward everything
    # else, including Retry, over the same UDP socket.
    with udp() as relay:
        relay.settimeout(.1)
        server = ("127.0.0.1", port)
        stop = threading.Event()
        dropped = set()

        def run():
            client = None
            while not stop.is_set():
                try:
                    data, sender = relay.recvfrom(65536)
                except socket.timeout:
                    continue
                if sender == server:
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
            assert dropped == {12, 0}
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
    elif path == "/missing":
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
    config = root / "nginx.conf"
    config.write_text(f"""
daemon off;
master_process off;
pid nginx.pid;
error_log stderr error;
events {{ worker_connections 8192; }}
http {{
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
        location = /missing {{ return 404; }}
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
            check(port, 10, "--disable-keep-alive", connections=2)
            check(port, 2048, "--server-name", "localhost", "-t", "2", "-p", "32",
                  connections=4, path="/test?a=1")
            check(port, 8, "-p", "4", path="/long?q=" + "a" * 3000)
            check(port, 3, path="/empty")
            check(port, 4, path="/missing", result=1)
            check(port, 1, path="/body.bin")
            check(port, None, "-p", "8", "-t", "2", connections=4)
            check(port, 1, trust=False, result=1)
            check(port, 1, "--server-name", "wrong.example", result=1)
            check(retry, 500, "-p", "10", connections=2)
            with loss(retry) as relay:
                check(relay, 1)
            for flags in (["--http2"], ["--h2c"], ["--tls-resume"],
                          ["--disable-keep-alive", "-p", "2"]):
                check(port, 1, *flags, result=2)
        finally:
            nginx.terminate()
print("HTTP/3 tests passed")
