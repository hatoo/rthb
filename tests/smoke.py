"""Run from the project root after building //:rthb."""

import select
import socket
import socketserver
import struct
import subprocess
import threading
import time


class Server(socketserver.ThreadingTCPServer):
    request_queue_size = 128
    daemon_threads = True


# Fixtures cover both the short decimal path and the checked fallback.
BAD_FIELDS = [
    b" Content-Length: 0", b"Content-Length : 0",
    b"\tContent-Length: 0", b"Content-Length\t: 0",
    b"Content-Length:", b"Content-Length: /", b"Content-Length: 0:",
    b"Content-Length: a00", b"Content-Length: 0a0", b"Content-Length: 00a",
    b"Content-Length: 18446744073709551616",
    b"Content-Length: 000\r\nContent-Length: 1",
    b"content-length:0\r\nContent-Length: 1",
    b"Content-Length: 0\r\nCONTENT-LENGTH:\t1",
    b"Content-Length: 0\r\nTransfer-Encoding: chunked",
    # Only the first colon has a space before it. Skipping it would accept the field.
    *(b"X" * (i - 1) + b" :v: ok" for i in (15, 16, 31, 32, 47, 48, 63, 64, 80)),
    # No colon before CRLF, including the final overlapping SIMD block.
    *(b"X" * n for n in (16, 17, 31, 33, 47, 48, 49, 63, 64, 65, 79, 95, 96, 97)),
]


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        path = self.rfile.readline().split()[1]
        headers = []
        while line := self.rfile.readline():
            if line == b"\r\n":
                break
            headers.append(line.lower().strip())
        if path in (b"/reuse", b"/disable", b"/close", b"/short", b"/bad"):
            self.persist(path, headers)
            return
        if path.startswith(b"/status/"):
            code = path.split(b"/")[-1]
            self.wfile.write(b"HTTP/1.1 " + code + b" Test\r\nContent-Length: 0\r\n\r\n")
            return
        if path == b"/equal-lengths":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length:  002\t\r\n"
                             b"content-length:2\r\nContent-Length: 2\r\n\r\nOK")
            return
        if path.startswith(b"/length/"):
            length = path.split(b"/")[-1]
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length:\t" + length +
                             b" \r\n\r\n" + b"x" * int(length))
            return
        if path.startswith(b"/bad-field/"):
            field = BAD_FIELDS[int(path.split(b"/")[-1])]
            self.wfile.write(b"HTTP/1.1 200 OK\r\n" + field + b"\r\n\r\n")
            return
        if path.startswith(b"/field-span/"):
            # The limit includes CR and excludes LF. Split the field so the
            # accumulated length crosses the boundary on the second read.
            span = int(path.split(b"/")[-1])
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX: " + b"x" * 32768)
            time.sleep(0.01)
            self.wfile.write(b"x" * (span - 32772) + b"\r\nContent-Length: 0\r\n\r\n")
            return
        if path == b"/split-fields":
            # Resume after a split CRLF, an interim response and a split name.
            for part in (b"HTTP/1.1 103 Early Hints\r\nX: a\r", b"\n\r",
                         b"\nHTTP/1.1 200 OK\r\nX: b\r\nContent-Len",
                         b"gth: 2\r\nX: c\r\n\r", b"\nOK"):
                self.wfile.write(part)
                time.sleep(0.005)
            return
        if path == b"/bare-end":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n")
            return
        if path.startswith(b"/simd-tail/"):
            # Vary the final field, blank line and body across scalar and SIMD tails.
            # The colon terminates the name at the last possible byte.
            size = int(path.rsplit(b"/", 1)[1])
            field = b"X" * (size - 6) + b":"
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n" +
                             field + b"\r\n\r\n:")
            return
        if path == b"/lines":
            # Place LF in every lane of the second 32-byte block.
            lines = b"".join(b"X: " + b"x" * (28 + i) + b"\r\n" for i in range(32))
            # Exercise the first colon in every valid SIMD lane and past the block.
            lines += b"".join(b"X" * i + b": value:with:colons\r\n" for i in range(1, 82))
            self.wfile.write(b"HTTP/1.1 200 OK\r\n" + lines + b"X-Long: " + b"x" * 8192 +
                             b"\r\nCoNtEnT-LeNgTh: 2\r\nConnection: Keep-Alive\r\n\r\nOK")
            assert self.rfile.readline().startswith(b"GET /lines ")
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            return
        if path in (b"/empty-name", b"/missing-colon"):
            field = b": no field name here" if path == b"/empty-name" else b"X" * 32
            self.wfile.write(b"HTTP/1.1 200 OK\r\n" + field + b"\r\nContent-Length: 0\r\n\r\n")
            return
        if path == b"/bare-lf":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX: " + b"x" * 29 +
                             b"\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            return
        if path == b"/large":
            # Cross the per-turn byte budget and reuse the connection at EOF of the body.
            size = 512 * 1024 + 17
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
            self.wfile.write(b"x" * size)
            assert self.rfile.readline().startswith(b"GET /large ")
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            return
        if path.startswith(b"/vary/"):
            with lock:
                server.connections += 1
                connection = server.connections
            if connection > 1:
                self.wfile.write(b"HTTP/1.1 204 No Content\r\n\r\n")
                return
            # Two different tails establish a shared prefix through Content-Length.
            prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
            if path != b"/vary/length":
                prefix += b"Connection: keep-alive\r\nX-Stable: abcd\r\n"
            for tail in (b"X-Id: a", b"X-Id: b"):
                self.wfile.write(prefix + tail + b"\r\n\r\nOK")
                assert self.rfile.readline().startswith(b"GET " + path + b" ")
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
            if path == b"/vary/split":
                self.wfile.write(prefix)
                time.sleep(0.01)
                self.wfile.write(b"Content-Length: 02\r\n\r\nOK")
            elif path == b"/vary/changed":
                # A previously stable field has become malformed.
                self.wfile.write(prefix.replace(b"X-Stable:", b"X-Stable ") + b"X-Id: c\r\n\r\nOK")
            elif path == b"/vary/same-size":
                # A shortened key must forget the original wire length.
                self.wfile.write(prefix + b"X-Id  c\r\n\r\nOK")
            elif path == b"/vary/close":
                self.wfile.write(prefix + b"Connection: close\r\n\r\nOK")
                # Keep the socket open so only the changed field prompts reconnect.
                self.connection.settimeout(2)
                assert not self.rfile.readline()
            elif path == b"/vary/length":
                self.wfile.write(prefix + b"Content-Length: 3\r\n\r\nOK")
            elif path == b"/vary/transfer":
                self.wfile.write(prefix + b"Transfer-Encoding: chunked\r\n\r\nOK")
            elif path == b"/vary/resized":
                self.wfile.write(prefix.replace(b"Length: 2", b"Length: 3") + b"\r\nNEW")
            elif path == b"/vary/status":
                self.wfile.write(prefix.replace(b"200", b"400") + b"\r\nOK")
            return
        if path.startswith(b"/empty/"):
            with lock:
                server.connections += 1
            empty = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            # Establish the entry, then repeat it before changing the response.
            for i in range(2):
                self.wfile.write(empty)
                assert self.rfile.readline().startswith(b"GET " + path + b" ")
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
            if path == b"/empty/excess":
                self.wfile.write(empty + b"x")
            elif path == b"/empty/resized":
                self.wfile.write(empty.replace(b"Length: 0", b"Length: 2") + b"OK")
            elif path == b"/empty/status":
                self.wfile.write(empty.replace(b"200", b"400"))
            return
        if path.startswith(b"/repeat-error/"):
            # An identical non-2xx header must keep its classification. A
            # change to a delimiter in any block must invalidate the hit.
            header = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\n"
            # Exercise an exact SIMD block boundary and both adjacent lengths.
            size = int(path.rsplit(b"/", 1)[1])
            header = header[:-2] + b"X:" + b"a" * (size - len(header) - 4) + b"\r\n\r\n"
            assert len(header) == size
            for i in range(3):
                if i:
                    assert self.rfile.readline().startswith(b"GET " + path + b" ")
                    while self.rfile.readline() not in (b"\r\n", b""):
                        pass
                if i == 2:
                    # At 96 bytes only the second vector covers the X: delimiter.
                    # At 67 bytes corrupt the first byte beyond the first pair.
                    bad = {67: 64, 96: header.index(b"X:") + 1}.get(size, size - 1)
                    self.wfile.write(header[:bad] + b"x" + header[bad + 1:] + b"\n")
                else:
                    self.wfile.write(header + bytes([65 + i]))
            return
        if path in (b"/same-headers", b"/same-excess", b"/split-excess"):
            with lock:
                server.connections += 1
            header = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"
            for i in range(5):
                if i:
                    assert self.rfile.readline().startswith(b"GET " + path + b" ")
                    while self.rfile.readline() not in (b"\r\n", b""):
                        pass
                if i == 1:
                    # A matching header alone cannot complete the response.
                    self.wfile.write(header + b"tw")
                    assert not select.select([self.connection], [], [], 0.03)[0]
                    self.wfile.write(b"o")
                elif i == 2:
                    # Split the cached prefix itself, including its final CRLF.
                    self.wfile.write(header[:-1])
                    time.sleep(0.01)
                    self.wfile.write(header[-1:] + b"tri")
                elif i == 4 and path == b"/split-excess":
                    # The continuation alone exceeds the one remaining byte.
                    self.wfile.write(header + b"ab")
                    assert not select.select([self.connection], [], [], 0.03)[0]
                    self.wfile.write(b"cd")
                elif i == 4:
                    # After a full hit, reject both early EOF and an extra byte.
                    self.wfile.write(header + (b"abcd" if path == b"/same-excess" else b"ab"))
                else:
                    self.wfile.write(header + b"one")
            return
        if path == b"/repeat":
            with lock:
                server.connections += 1
            ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
            # A cached 200 can also appear in a split 400 reason phrase
            # or in a 400 body. Neither may count as a success.
            for i in range(7):
                if i:
                    assert self.rfile.readline().startswith(b"GET /repeat ")
                    while self.rfile.readline() not in (b"\r\n", b""):
                        pass
                if i == 1:
                    self.wfile.write(b"HTTP/1.1 400 ")
                    time.sleep(0.01)
                    self.wfile.write(ok)
                elif i == 2:
                    self.wfile.write(ok.replace(b"200", b"400"))
                elif i == 4:
                    self.wfile.write(b"HTTP/1.1 400 Bad\r\nContent-Length: %d\r\n\r\n" % len(ok))
                    time.sleep(0.01)
                    self.wfile.write(ok)
                else:
                    self.wfile.write(ok)
            return
        if path == b"/alternate":
            # Exercise the buffer boundary, the extra reads and
            # a response that cannot fit even in 17 full reads.
            capacity = 260 * 1024
            sizes = (1, 300 * 1024, 256 * 1024, 256 * 1024 + 1,
                     4 * capacity + 17, 5 * capacity + 17,
                     8 * capacity + 17, 9 * capacity + 17,
                     16 * capacity + 17, 17 * capacity + 17)
            with lock:
                server.connections += 1
            for i in range(2 * len(sizes)):
                if i:
                    assert self.rfile.readline().startswith(b"GET /alternate ")
                    while self.rfile.readline() not in (b"\r\n", b""):
                        pass
                size = sizes[i % len(sizes)]
                header = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n" % size
                if size in (256 * 1024, 256 * 1024 + 1):
                    header += b"X:" + b"a" * (4096 - len(header) - 6) + b"\r\n"
                    assert len(header) + 2 == 4096
                if size == 16 * capacity + 17:
                    # A short read near the extended limit must not start a GET.
                    self.wfile.write(header + b"\r\n" + b"x" * (size - 1))
                    assert not select.select([self.connection], [], [], 0.02)[0]
                    self.wfile.write(b"x")
                else:
                    self.wfile.write(header + b"\r\n" + b"x" * size)
            return
        if path == b"/fixed-fin":
            with lock:
                server.connections += 1
            # Send the response with the FIN, without a Connection: close field.
            self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", socket.MSG_MORE)
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(2)
            assert not self.rfile.readline()
            return
        if path in (b"/body-fin", b"/body-reset"):
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody")
            if path == b"/body-reset":
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                # Close before socketserver can send an orderly shutdown.
                self.connection.close()
            return
        if path == b"/serial":
            # Split the CRLF and hold back the last body byte. A new GET must wait.
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r")
            time.sleep(0.005)
            self.wfile.write(b"\n\r\nO")
            assert not select.select([self.connection], [], [], 0.03)[0]
            self.wfile.write(b"K")
            assert self.rfile.readline().startswith(b"GET /serial ")
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            return
        if path == b"/batch":
            with lock:
                server.connections += 1
            while True:
                with lock:
                    server.received += 1
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                if not self.rfile.readline():
                    return
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
        if path == b"/stall":
            time.sleep(6)
            return
        if path == b"/mixed":
            with lock:
                server.requests += 1
                index = server.requests
                server.active += 1
                server.peak = max(server.peak, server.active)
            if index <= 4:
                first_batch.wait(timeout=3)
            self.wfile.write(b"HTTP/1.1 ")
            time.sleep(0.01)
            with lock:
                server.active -= 1
            if index % 3 == 0:
                return  # EOF before the status is complete
            code = b"200 OK" if index % 3 == 1 else b"404 Not Found"
            self.wfile.write(b"%s\r\nConnection: close\r\n\r\n" % code + b"x" * 40000)
        else:
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


    def persist(self, path, headers):
        with lock:
            server.connections += 1
        mode = b"close" if path == b"/disable" else b"keep-alive"
        assert b"connection: " + mode in headers
        i = 0
        while True:
            i += 1
            if path == b"/short":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nabc")
                return
            if path == b"/bad":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n")
                return
            if path == b"/disable" or (path == b"/close" and i == 2):
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: Close\r\nContent-Length: 0\r\n\r\n")
                return
            if i % 3 == 1:
                self.wfile.write(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\ncontent-len")
                time.sleep(0.002)
                self.wfile.write(b"gth: 40000\r\n\r\n" + b"x" * 40000)
            elif i % 3 == 2:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\nA;id=1\r\nabc")
                time.sleep(0.002)
                self.wfile.write(b"defghij\r\n2\r\nok\r\n0\r\nX-Test: yes\r\n\r\n")
            else:
                self.wfile.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            if not self.rfile.readline():
                return
            while self.rfile.readline() not in (b"\r\n", b""):
                pass


def check(path, count, concurrency, rc, expected, connections=None, options=()):
    server.connections = 0
    args = ["./bazel-bin/rthb", *options, address, path, str(count)]
    if concurrency is not None:
        args.append(str(concurrency))
    if path == "/disable":
        args.insert(1, "--disable-keep-alive")
    result = subprocess.run(args, capture_output=True, text=True, timeout=12)
    if connections is not None:
        assert server.connections == connections, (server.connections, result)
    assert result.returncode == rc and expected in result.stdout + result.stderr, result


lock = threading.Lock()
first_batch = threading.Barrier(4)
with Server(("127.0.0.1", 0), Handler) as server:
    address = "127.0.0.1:%d" % server.server_address[1]
    server.requests = server.active = server.peak = 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    check("/", 3, None, 0, "requests=3 2xx=3 other=0 io_errors=0")
    check("/", 1, 0, 2, "Usage")
    check("/mixed", 30, 4, 1, "requests=30 2xx=10 other=10 io_errors=10")
    assert server.peak == 4 and server.requests == 30
    check("/", 150, 80, 0, "requests=150 2xx=150 other=0 io_errors=0")
    check("/reuse", 9, None, 0, "2xx=9 other=0 io_errors=0", 1)
    check("/reuse", 30, 4, 0, "2xx=30 other=0 io_errors=0", 4)
    check("/disable", 5, 1, 0, "2xx=5 other=0 io_errors=0", 5)
    check("/close", 6, 1, 0, "2xx=6 other=0 io_errors=0", 3)
    check("/short", 2, 1, 1, "io_errors=2", 2)
    check("/bad", 2, 1, 1, "io_errors=2", 2)
    check("/reuse", 31, 7, 0, "requests=31 2xx=31 other=0 io_errors=0", 7, ("-t", "3"))
    check("/reuse", 13, None, 0, "2xx=13 other=0 io_errors=0", 4, ("--threads", "4"))
    check("/reuse", 7, 2, 0, "2xx=7 other=0 io_errors=0", 2, ("-t", "8"))
    check("/reuse", 2, 9, 0, "2xx=2 other=0 io_errors=0", 2, ("-t", "4"))
    check("/disable", 17, 5, 0, "2xx=17 other=0 io_errors=0", 17, ("-t", "3"))
    check("/", 1, 1, 2, "Usage", options=("-t", "0"))
    check("/", 1, 1, 2, "Usage", options=("--threads", "bad"))
    server.requests = server.active = server.peak = 0
    check("/mixed", 30, 4, 1, "requests=30 2xx=10 other=10 io_errors=10", options=("-t", "3"))
    assert server.peak == 4 and server.requests == 30
    for length in ("0", "9", "10", "99", "100", "007", "999", "1000"):
        check("/length/" + length, 1, 1, 0, "2xx=1 other=0 io_errors=0")
    check("/equal-lengths", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    for index in range(len(BAD_FIELDS)):
        check(f"/bad-field/{index}", 1, 1, 1, "2xx=0 other=0 io_errors=1")
    for code in ("099", "101", "a00", "2/0", "20:", "20", "2000"):
        check("/status/" + code, 1, 1, 1, "2xx=0 other=0 io_errors=1")
    check("/status/299", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    check("/status/300", 1, 1, 1, "2xx=0 other=1 io_errors=0")
    check("/field-span/65536", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    check("/field-span/65537", 1, 1, 1, "2xx=0 other=0 io_errors=1")
    check("/split-fields", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    check("/bare-end", 1, 1, 1, "2xx=0 other=0 io_errors=1")
    check("/lines", 2, 1, 0, "requests=2 2xx=2 other=0 io_errors=0")
    for size in range(7, 66):
        check(f"/simd-tail/{size}", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    for path in ("/empty-name", "/missing-colon"):
        check(path, 1, 1, 1, "requests=1 2xx=0 other=0 io_errors=1")
    check("/bare-lf", 1, 1, 1, "requests=1 2xx=0 other=0 io_errors=1")
    check("/large", 2, 1, 0, "2xx=2 other=0 io_errors=0")
    check("/alternate", 20, 1, 0, "2xx=20 other=0 io_errors=0", 1)
    check("/empty/excess", 3, 1, 1, "2xx=2 other=0 io_errors=1", 1)
    check("/empty/resized", 3, 1, 0, "2xx=3 other=0 io_errors=0", 1)
    check("/empty/status", 3, 1, 1, "2xx=2 other=1 io_errors=0", 1)
    check("/vary/split", 3, 1, 0, "2xx=3 other=0 io_errors=0", 1)
    check("/vary/close", 4, 1, 0, "2xx=4 other=0 io_errors=0", 2)
    for path in ("/vary/length", "/vary/transfer", "/vary/changed", "/vary/same-size"):
        check(path, 3, 1, 1, "2xx=2 other=0 io_errors=1", 1)
    check("/vary/resized", 3, 1, 0, "2xx=3 other=0 io_errors=0", 1)
    check("/vary/status", 3, 1, 1, "2xx=2 other=1 io_errors=0", 1)
    for size in (63, 64, 65, 67, 95, 96, 97, 127, 128, 129, 146, 511, 512):
        check(f"/repeat-error/{size}", 3, 1, 1, "2xx=0 other=2 io_errors=1")
    for path in ("/same-headers", "/same-excess", "/split-excess"):
        check(path, 5, 1, 1, "2xx=4 other=0 io_errors=1", 1)
    check("/repeat", 7, 1, 1, "2xx=4 other=3 io_errors=0", 1)
    check("/fixed-fin", 8, 1, 0, "2xx=8 other=0 io_errors=0", 8)
    check("/body-fin", 1, 1, 0, "2xx=1 other=0 io_errors=0")
    check("/body-reset", 1, 1, 1, "2xx=0 other=0 io_errors=1")
    check("/serial", 2, 1, 0, "2xx=2 other=0 io_errors=0")
    # Check the server's request count around the single-worker batching
    # threshold and the 64-event limit, including a partial last batch.
    for sockets in (7, 8, 64, 65):
        server.received = 0
        count = 32 * sockets + 3
        check("/batch", count, sockets, 0, f"requests={count} 2xx={count} other=0 io_errors=0",
              sockets, ("-t", "1"))
        assert server.received == count, (server.received, count)
    # Seven initial requests, then 3 workers reserving up to 64 at a time.
    # Check an empty pool, one ticket, full batches and partial tails.
    for count in (7, 8, 7 + 96 * 64, 7 + 96 * 64 + 1, 6301):
        server.received = 0
        check("/batch", count, 7, 0, f"requests={count} 2xx={count} other=0 io_errors=0",
              7, ("-t", "3"))
        assert server.received == count, (server.received, count)
    check("/stall", 2, 2, 1, "io_errors=2")
    server.shutdown()
check("/", 5, 2, 1, "io_errors=5")
print("rthb smoke tests passed")
