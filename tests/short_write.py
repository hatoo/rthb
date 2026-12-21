"""Exercise HTTP/1.1 and h2c write retries on Linux with strace fault injection."""

import socket
import struct
import subprocess


def check(attempt, fault, skipped, large_first=False):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        address = "127.0.0.1:%d" % server.getsockname()[1]
        request = f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: keep-alive\r\n\r\n".encode()
        cmd = [
            "strace", "-qq", "-e", "trace=sendto,epoll_ctl", "-e", f"inject=sendto:{fault}:when={attempt}",
            "./bazel-bin/rthb", address, "/", "3", "1",
        ]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                conn, _ = server.accept()
                with conn, conn.makefile("rb") as reader:
                    conn.settimeout(4)
                    # strace replaces the selected syscall. A simulated short write
                    # reports success for bytes that never reach this socket.
                    for i in range(1, 4):
                        expected = request[skipped:] if i == attempt else request
                        assert reader.read(len(expected)) == expected, fault
                        if large_first and i == 1:
                            # Exceed the read budget so the connection can switch
                            # to level-triggered reads before the next full GET.
                            body = b"x" * (5 * 1024 * 1024)
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                            continue
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                out, trace = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            assert b"INJECTED" in trace, trace
            if large_first:
                # The second send completes in one write. Keep the current
                # read watch until the third send needs write readiness.
                assert b"EPOLL_CTL_MOD" not in trace.split(b"sendto(")[2], trace
            assert proc.returncode == 0 and b"2xx=3 other=0 io_errors=0" in out, (out, trace)


for attempt in (1, 2, 3):
    check(attempt, "error=EAGAIN", 0)
    check(attempt, "error=EINTR", 0)
    check(attempt, "retval=7", 7)
check(3, "error=EAGAIN", 0, large_first=True)
check(3, "retval=7", 7, large_first=True)
print("HTTP/1.1 write retry tests passed")


def check_h2(fault, skipped):
    def frame(kind, flags, sid, body=b""):
        return struct.pack("!IBI", len(body) << 8 | kind, flags, sid) + body

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        address = "127.0.0.1:%d" % server.getsockname()[1]
        # The preface and SETTINGS acknowledgement precede the first
        # direct write of a batch with no pending control frames.
        cmd = [
            "strace", "-qq", "-e", "trace=sendto", "-e", f"inject=sendto:{fault}:when=3",
            "./bazel-bin/rthb", "--h2c", "-p", "2", address, "/test", "6", "1",
        ]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                conn, _ = server.accept()
                with conn, conn.makefile("rb") as reader:
                    conn.settimeout(4)
                    assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    for kind in (4, 8, 1):
                        header = reader.read(9)
                        assert header[3] == kind
                        reader.read(int.from_bytes(header[:3], "big"))
                    conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
                    assert reader.read(9) == frame(4, 1, 0)
                    indexed = b"\x82\x86\xbf\xbe"
                    assert reader.read(13) == frame(1, 5, 3, indexed)
                    for first in (1, 5, 9):
                        conn.sendall(b"".join(frame(1, 5, sid, b"\x88") for sid in (first, first + 2)))
                        if first < 9:
                            batch = frame(1, 5, first + 4, indexed) + frame(1, 5, first + 6, indexed)
                            expected = batch[skipped:] if first == 1 else batch
                            assert reader.read(len(expected)) == expected, fault
                out, trace = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            assert b"INJECTED" in trace, trace
            assert proc.returncode == 0 and b"2xx=6 other=0 io_errors=0" in out, (out, trace)


for fault, skipped in (("error=EAGAIN", 0), ("error=EINTR", 0), ("retval=17", 17)):
    check_h2(fault, skipped)
print("h2c write retry tests passed")
