"""Exercise HTTP/1.1 keep-alive write retries on Linux with strace fault injection."""

import socket
import subprocess


def check(fault, skipped):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        address = "127.0.0.1:%d" % server.getsockname()[1]
        request = f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: keep-alive\r\n\r\n".encode()
        cmd = [
            "strace", "-qq", "-e", "trace=sendto", "-e", f"inject=sendto:{fault}:when=2",
            "./bazel-bin/rthb", address, "/", "3", "1",
        ]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                conn, _ = server.accept()
                with conn, conn.makefile("rb") as reader:
                    conn.settimeout(4)
                    # strace replaces the second syscall. A simulated short write
                    # reports success for bytes that never reach this socket.
                    for expected in (request, request[skipped:], request):
                        assert reader.read(len(expected)) == expected, fault
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                out, trace = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            assert b"INJECTED" in trace, trace
            assert proc.returncode == 0 and b"2xx=3 other=0 io_errors=0" in out, (out, trace)


check("error=EAGAIN", 0)
check("error=EINTR", 0)
check("retval=7", 7)
print("HTTP/1.1 write retry tests passed")
