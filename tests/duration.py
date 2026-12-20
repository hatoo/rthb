"""Check time-limited runs with local peers that leave requests outstanding."""
import select
import socket
import struct
import subprocess
import time
from contextlib import contextmanager

binary = "./bazel-bin/rthb"


@contextmanager
def timed(options, expected, connections=None):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(2)
        addr = "127.0.0.1:%d" % server.getsockname()[1]
        cmd = [binary, *options, addr, "/"]
        if connections is not None:
            cmd.append(str(connections))
        start = time.monotonic()
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
            try:
                yield server
                output, _ = proc.communicate(timeout=2)
                elapsed = time.monotonic() - start
                assert 0.19 <= elapsed < 2, elapsed
                ok, other, errors = expected
                total = sum(expected)
                assert f"requests={total} 2xx={ok} other={other} io_errors={errors}" in output, output
                assert f"elapsed=0.200000s requests/sec={total * 5:.2f}" in output, output
                assert proc.returncode == (not total or ok != total), output
            finally:
                if proc.poll() is None:
                    proc.kill()


def request(sock):
    data = b""
    while not data.endswith(b"\r\n\r\n"):
        part = sock.recv(4096)
        assert part
        data += part
    assert data.startswith(b"GET / HTTP/1.1")


# Both workers get one response, then stall on the next request.
with timed(["--duration", "200ms", "-t", "2"], (1, 1, 0), 2) as server:
    a, _ = server.accept()
    b, _ = server.accept()
    for sock, status in ((a, 200), (b, 404)):
        sock.settimeout(1)
        request(sock)
        sock.sendall(f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n".encode())
        request(sock)
a.close()
b.close()

# Reuse one connection across two bursts separated by a full epoll timeout.
# Leave the last request outstanding while the worker waits for the deadline.
with timed(["-d", "200ms", "-t", "1"], (16, 0, 0), 1) as server:
    sock, _ = server.accept()
    sock.settimeout(1)
    request(sock)
    for i in range(16):
        if i == 8:
            time.sleep(0.060)
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        request(sock)
sock.close()

# Seven connections split across three workers. Keep each socket busy so
# any eighth connection must be an over-allocation, not a replacement.
with timed(["-d", "200ms", "-t", "3"], (7, 0, 0), 7) as server:
    peers = [server.accept()[0] for _ in range(7)]
    for sock in peers:
        sock.settimeout(1)
        request(sock)
        sock.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        request(sock)
    assert not select.select([server], [], [], 0.02)[0]
for sock in peers:
    sock.close()

# Two workers at the 32-socket batching threshold. Each connection must
# wait for its own response body before sending its next keep-alive GET.
with timed(["-d", "200ms", "-t", "2"], (64, 0, 0), 64) as server:
    peers = [server.accept()[0] for _ in range(64)]
    for sock in peers:
        sock.settimeout(1)
        request(sock)
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
    assert not select.select(peers, [], [], 0.01)[0]
    for sock in peers:
        sock.sendall(b"b")
    for sock in peers:
        request(sock)
for sock in peers:
    sock.close()

# A silent server should not extend the run to the five-second I/O timeout.
with timed(["-d", "200ms", "--disable-keep-alive"], (0, 0, 0)) as server:
    conn, _ = server.accept()
    conn.settimeout(1)
    request(conn)
conn.close()


def frame(kind, flags, sid, payload=b""):
    return struct.pack("!IBI", len(payload) << 8 | kind, flags, sid) + payload


def read_frame(reader):
    header, flags, sid = struct.unpack("!IBI", reader.read(9))
    assert len(reader.read(header >> 8)) == header >> 8
    return header & 255, flags, sid


# Complete two responses, reset one stream, leave all replacements open.
with timed(["--h2c", "-p", "3", "-d", "200ms"], (1, 1, 1)) as server:
    conn, _ = server.accept()
    conn.settimeout(1)
    reader = conn.makefile("rb")
    assert reader.read(24).startswith(b"PRI * HTTP/2.0")
    assert [read_frame(reader)[0] for _ in range(3)] == [4, 8, 1]
    conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
    assert read_frame(reader) == (4, 1, 0)
    assert [read_frame(reader)[2] for _ in range(2)] == [3, 5]
    conn.sendall(frame(1, 5, 3, b"\x88") + frame(1, 5, 1, b"\x8d")
                 + frame(3, 0, 5, struct.pack("!I", 8)))
    assert [read_frame(reader)[2] for _ in range(3)] == [7, 9, 11]
reader.close()
conn.close()

# Test both sides of the 32-extra-stream threshold, the scaled wait and
# the 1 ms cap. With more than four workers, also exercise CPU detection.
# Every worker must refill after an idle poll before cutoff.
for workers, streams in ((2, 16), (2, 32), (2, 33), (2, 100), (2, 501), (8, 64)):
    options = ["--h2c", "-t", str(workers), "-p", str(streams), "-d", "200ms"]
    with timed(options, (2 * workers, 0, 0), workers) as server:
        peers = [server.accept()[0] for _ in range(workers)]
        readers = [sock.makefile("rb") for sock in peers]
        for sock, reader in zip(peers, readers):
            sock.settimeout(1)
            assert reader.read(24).startswith(b"PRI * HTTP/2.0")
            assert [read_frame(reader)[0] for _ in range(3)] == [4, 8, 1]
            sock.sendall(frame(4, 0, 0) + frame(4, 1, 0))
            assert read_frame(reader) == (4, 1, 0)
            assert [read_frame(reader)[2] for _ in range(streams - 1)] == list(range(3, 2 * streams, 2))
        time.sleep(0.005)
        for sock in peers:
            sock.sendall(frame(1, 5, 1, b"\x88") + frame(1, 5, 3, b"\x88"))
        for reader in readers:
            assert [read_frame(reader)[2] for _ in range(2)] == [2 * streams + 1, 2 * streams + 3]
    for reader, sock in zip(readers, peers):
        reader.close()
        sock.close()

for args in (["-d", "0"], ["-d", "0ms"], ["-d", "-1s"], ["--duration", "1x"],
             ["-d", "1s", "--duration", "2s"], ["-d", "18446744073709551615h"],
             ["-d", "1s", "127.0.0.1:1", "/", "5", "2"], ["-d"]):
    cmd = [binary, *args]
    if len(args) in (2, 4):
        cmd.extend(["127.0.0.1:1", "/"])
    result = subprocess.run(cmd, capture_output=True, timeout=2)
    assert result.returncode == 2, result

print("rthb duration tests passed")
