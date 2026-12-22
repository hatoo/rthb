"""Exercise h2c framing and stream accounting with a tiny scripted peer."""

import socket
import struct
import subprocess
import time
from contextlib import contextmanager


def frame(kind, flags, stream, body=b""):
    return struct.pack("!IBI", len(body) << 8 | kind, flags, stream) + body


def read_frame(reader):
    header, flags, stream = struct.unpack("!IBI", reader.read(9))
    length = header >> 8
    body = reader.read(length)
    assert len(body) == length
    return header & 255, flags, stream, body


def accept(server, path="/test?a=1"):
    conn, _ = server.accept()
    conn.settimeout(3)
    reader = conn.makefile("rb")
    assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    settings = read_frame(reader)
    assert settings[:3] == (4, 0, 0)
    assert (1, 0) in list(struct.iter_unpack("!HI", settings[3]))
    assert read_frame(reader)[:3] == (8, 0, 0)
    kind, flags, stream, body = read_frame(reader)
    if len(path) > 16384:
        assert (kind, flags, stream) == (1, 1, 1) and len(body) == 16384
        k, f, sid, middle = read_frame(reader)
        assert (k, f, sid, len(middle)) == (9, 0, 1, 16384)
        k, f, sid, rest = read_frame(reader)
        assert (k, f, sid) == (9, 4, 1)
        assert (body + middle + rest).endswith(path.encode())
        return conn, reader
    assert (kind, flags, stream) == (1, 5, 1)
    authority = ("%s:%d" % server.getsockname()).encode()
    encoded_path = b"\x84" if path == "/" else b"\x44\x09/test?a=1"
    assert body == b"\x82\x86\x41" + bytes([len(authority)]) + authority + encoded_path
    return conn, reader


@contextmanager
def client(count, expected, *args, path="/test?a=1"):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        addr = "127.0.0.1:%d" % server.getsockname()[1]
        cmd = ["./bazel-bin/rthb", "--h2c", addr, path, str(count), *args]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        try:
            yield server
            output, _ = proc.communicate(timeout=5)
            ok, other, errors = expected
            assert f"requests={count} 2xx={ok} other={other} io_errors={errors}" in output, output
            assert proc.returncode == int(ok != count)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


settings = frame(4, 0, 0, struct.pack("!HI", 3, 2)) + frame(4, 1, 0)
ok = frame(1, 5, 1, b"\x88")

# Two workers fill 100 streams each, then receive delayed bursts.
# Neither worker may stall or lose completions across an idle poll.
with client(200, (200, 0, 0), "-t", "2", "-p", "100", "2") as server:
    a, ar = accept(server)
    b, br = accept(server)
    with a, ar, b, br:
        for sock in (a, b):
            sock.sendall(frame(4, 0, 0, struct.pack("!HI", 3, 100)) + frame(4, 1, 0))
        for reader in (ar, br):
            assert read_frame(reader) == (4, 1, 0, b"")
            for sid in range(3, 200, 2):
                assert read_frame(reader)[:3] == (1, 5, sid)
        for start in (1, 51, 101, 151):
            time.sleep(0.002)
            burst = b"".join(frame(1, 5, sid, b"\x88") for sid in range(start, start + 50, 2))
            for sock in (a, b):
                sock.sendall(burst)

# The SETTINGS acknowledgement occupies nine bytes of the first write.
# The last 13-byte frame may cross 64 KiB. The next must wait for a refill.
with client(5100, (5100, 0, 0), "-p", "6000") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0, struct.pack("!HI", 3, 6000)) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        first = 1 + (65536 - 9 + 12) // 13
        for sid in range(3, 2 * first, 2):
            assert read_frame(reader) == (1, 5, sid, b"\x82\x86\xbf\xbe")
        # The PING acknowledgement marks the start of the next write.
        conn.sendall(frame(6, 0, 0, b"boundary") + ok)
        assert read_frame(reader) == (6, 1, 0, b"boundary")
        for sid in range(2 * first + 1, 2 * 5100, 2):
            assert read_frame(reader) == (1, 5, sid, b"\x82\x86\xbf\xbe")
        conn.sendall(b"".join(frame(1, 5, sid, b"\x88") for sid in range(3, 2 * 5100, 2)))

# Refill a full window, then shorter prefixes of the same template.
# Check every byte, including the stream ID carry from 255 to 257.
with client(135, (135, 0, 0), "-p", "8") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0) + ok)
        assert read_frame(reader) == (4, 1, 0, b"")
        first = 3
        for count in [8] * 16 + [6]:
            ids = range(first, first + count * 2, 2)
            for sid in ids:
                assert read_frame(reader) == (1, 5, sid, b"\x82\x86\xbf\xbe")
            conn.sendall(b"".join(frame(1, 4, sid, b"\x88") + frame(0, 1, sid, b"x")
                                  for sid in ids))
            first += count * 2

# A lower peer limit can temporarily leave more active streams than
# allowed. Do not open stream 5 until both previous streams have closed.
with client(3, (3, 0, 0), "-p", "4") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings)
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader)[:3] == (1, 5, 3)
        conn.sendall(frame(4, 0, 0, struct.pack("!HI", 3, 1)))
        assert read_frame(reader) == (4, 1, 0, b"")
        conn.sendall(ok + frame(6, 0, 0, b"one-left"))
        assert read_frame(reader) == (6, 1, 0, b"one-left")
        conn.sendall(frame(6, 0, 0, b"all-done") + frame(1, 5, 3, b"\x88"))
        assert read_frame(reader) == (6, 1, 0, b"all-done")
        assert read_frame(reader)[:3] == (1, 5, 5)
        conn.sendall(frame(1, 5, 5, b"\x88"))

# The static root path leaves :authority at dynamic index 62.
with client(2, (2, 0, 0), path="/") as server:
    conn, reader = accept(server, "/")
    with conn, reader:
        conn.sendall(settings + ok)
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader) == (1, 5, 3, b"\x82\x86\xbe\x84")
        conn.sendall(frame(1, 5, 3, b"\x88"))

# The path cannot fit in the default HPACK table. Both subsequent
# blocks must stay literal and split at the frame limit, including a reset.
long_url = "/" + "x" * 34000
with client(3, (3, 0, 0), path=long_url) as server:
    conn, reader = accept(server, long_url)
    with conn, reader:
        conn.sendall(settings + ok)
        assert read_frame(reader) == (4, 1, 0, b"")
        for stream in (3, 5):
            kind, flags, sid, first = read_frame(reader)
            assert (kind, flags, sid, len(first)) == (1, 1, stream, 16384)
            kind, flags, sid, middle = read_frame(reader)
            assert (kind, flags, sid, len(middle)) == (9, 0, stream, 16384)
            kind, flags, sid, rest = read_frame(reader)
            assert (kind, flags, sid) == (9, 4, stream)
            assert (first + middle + rest).endswith(long_url.encode())
            if stream == 3:
                conn.sendall(frame(4, 0, 0, struct.pack("!HI", 1, 0)))
                assert read_frame(reader) == (4, 1, 0, b"")
            else:
                assert first.startswith(b"\x20\x82")
            conn.sendall(frame(1, 5, stream, b"\x88"))

# The first two dynamic entries are :path and :authority. Shrinking
# the table forces an update followed by literals, even after reuse.
with client(4, (4, 0, 0)) as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + ok)
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader) == (1, 5, 3, b"\x82\x86\xbf\xbe")
        # Restoring capacity before the next request cannot undo the reset.
        conn.sendall(frame(4, 0, 0, struct.pack("!HIHI", 1, 0, 1, 4096)) + frame(1, 5, 3, b"\x88"))
        assert read_frame(reader) == (4, 1, 0, b"")
        kind, flags, stream, literal = read_frame(reader)
        assert (kind, flags, stream) == (1, 5, 5)
        assert literal.startswith(b"\x20\x82\x86\x41") and literal.endswith(b"/test?a=1")
        conn.sendall(frame(1, 5, 5, b"\x88"))
        assert read_frame(reader) == (1, 5, 7, literal[1:])
        conn.sendall(frame(1, 5, 7, b"\x88"))

with client(3, (2, 1, 0), "-p", "8") as server:
    conn, reader = accept(server)
    with conn, reader:
        # The peer limits the client to two concurrent streams.
        conn.sendall(settings + frame(6, 0, 0, b"12345678"))
        replies = [read_frame(reader) for _ in range(3)]
        assert (4, 1, 0, b"") in replies
        assert (6, 1, 0, b"12345678") in replies
        assert [s for k, f, s, b in replies if k == 1] == [3]
        # Stream 3 completes first. Split a literal 201 across a CONTINUATION.
        conn.sendall(frame(1, 1, 3, b"\x08\x03" + b"2") + frame(9, 4, 3, b"01")[:4])
        time.sleep(0.005)
        conn.sendall(frame(9, 4, 3, b"01")[4:])
        assert read_frame(reader)[:3] == (1, 5, 5)
        # Informational response, Huffman-encoded 200, padded DATA and trailers.
        conn.sendall(frame(1, 4, 1, b"\x08\x03103") +
                     frame(1, 4, 1, b"\x08\x82\x10\x01") +
                     frame(0, 8, 1, b"\x01ok\x00") +
                     frame(1, 5, 5, b"\x8d") + frame(1, 5, 1))

# Adjacent final DATA may belong to an earlier stream. Mix that case
# with two complete pairs, including an empty body and a non-2xx status.
with client(4, (2, 2, 0), "-p", "4") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in (3, 5, 7):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(frame(1, 4, 1, b"\x88") + frame(1, 4, 3, b"\x8d") +
                     frame(0, 1, 1, b"x") +
                     frame(1, 4, 7, b"\x8d") + frame(0, 1, 7, b"missing") +
                     frame(1, 4, 5, b"\x88") + frame(0, 1, 5) +
                     frame(0, 1, 3, b"end"))

# Ordered small pairs can be counted together. The 256-byte lengths
# and a non-200 status must still reach the full parser unchanged.
with client(6, (5, 1, 0), "-p", "6") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in range(3, 12, 2):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(frame(1, 4, 1, b"\x88") + frame(0, 1, 1) +
                     frame(1, 4, 3, b"\x88" + b"\x8f" * 254) + frame(0, 1, 3, b"x" * 255))
        conn.sendall(frame(1, 4, 5, b"\x88") + frame(0, 1, 5, b"x" * 256) +
                     frame(1, 4, 7, b"\x88" + b"\x8f" * 255) + frame(0, 1, 7, b"x") +
                     frame(1, 4, 9, b"\x8d") + frame(0, 1, 9, b"missing") +
                     frame(1, 4, 11, b"\x88") + frame(0, 1, 11, b"done"))

# Equal lengths alone cannot identify successes. Check every status and
# ID, then adjust to a different split with the same total wire length.
with client(7, (6, 1, 0), "-p", "7") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in range(3, 14, 2):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"abc") +
                     frame(1, 4, 3, b"\x88") + frame(0, 1, 3, b"def") +
                     frame(1, 4, 5, b"\x88\x8f") + frame(0, 1, 5, b"gh") +
                     frame(1, 4, 7, b"\x88\x8f") + frame(0, 1, 7, b"ij") +
                     frame(1, 4, 9, b"\x8d\x8f") + frame(0, 1, 9, b"kl") +
                     frame(1, 4, 13, b"\x88\x8f") + frame(0, 1, 13, b"mn") +
                     frame(1, 4, 11, b"\x88\x8f") + frame(0, 1, 11, b"op"))

# Wait for the next request batch before sending more responses, so
# predictions must survive a read boundary. Change the split while keeping
# the total length, then change only the second status in a matching pair.
with client(64, (63, 1, 0), "-p", "16") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for start, extra in [(1, 0), (33, 0), (65, 1), (97, 1)]:
            ids = range(start, start + 32, 2)
            for sid in ids:
                if sid != 1:
                    assert read_frame(reader)[:3] == (1, 5, sid)
            conn.sendall(b"".join(
                frame(1, 4, sid, (b"\x8d" if sid == 99 else b"\x88") + b"\x8f" * extra)
                + frame(0, 1, sid, bytes([sid]) * (9 - extra)) for sid in ids))

# The first response trains the prediction. The second DATA frame
# in the next two-response group lacks END_STREAM and is later reset.
with client(16, (15, 0, 1), "-p", "16") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in range(3, 32, 2):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(b"".join(frame(1, 4, sid, b"\x88") +
                              frame(0, 0 if sid == 5 else 1, sid, b"1234567")
                              for sid in range(1, 32, 2)) + frame(3, 0, 5, struct.pack("!I", 8)))

# At the 255 -> 257 carry, the low byte alone would alias stream 1.
# Replaying stream 1 must leave stream 257 incomplete.
with client(129, (128, 0, 1), "-p", "129") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0, struct.pack("!HI", 3, 129)) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in range(3, 258, 2):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(b"".join(frame(1, 4, sid, b"\x88") + frame(0, 1, sid, b"12345678")
                              for sid in [*range(1, 256, 2), 1]))

# The first pair is valid. The second DATA frame repeats the old ID,
# so the second stream is still outstanding when the connection fails.
with client(2, (1, 0, 1), "-p", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings)
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader)[:3] == (1, 5, 3)
        conn.sendall(frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"done") +
                     frame(1, 4, 3, b"\x88") + frame(0, 1, 1, b"oops"))

# Complete a prefix in order, promote a later stream before its
# predecessor, then refill with both kinds of stream still active.
# GOAWAY keeps a partial response and an untouched stream.
with client(7, (4, 1, 2), "-p", "5") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in (3, 5, 7, 9):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"one") +
                     frame(1, 4, 5, b"\x8d") + frame(0, 1, 5, b"five") +
                     frame(1, 4, 3, b"\x88"))
        for sid in (11, 13):
            assert read_frame(reader)[:3] == (1, 5, sid)
        conn.sendall(frame(1, 4, 7, b"\x88") + frame(0, 1, 7, b"seven") +
                     frame(7, 0, 0, struct.pack("!II", 9, 0)) +
                     frame(1, 4, 9, b"\x88") + frame(0, 1, 9, b"nine") +
                     frame(0, 1, 3, b"three"))

# An already consumed ID cannot be accepted a second time.
with client(2, (1, 0, 1), "-p", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings)
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader)[:3] == (1, 5, 3)
        pair = frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"done")
        conn.sendall(pair * 2)

# Split both the frame header and the payload. Following frames must start
# at exactly the right offset, even when they arrive with the last byte.
with client(2, (2, 0, 0), "-p", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(1, 4, 1, b"\x88"))
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader)[:3] == (1, 5, 3)
        data = frame(0, 1, 1, b"x" * 16384)
        for part in (data[:6], data[6:100], data[100:-1]):
            conn.sendall(part)
            time.sleep(0.005)
        padded = frame(0, 9, 3, b"\x01ok\x00")
        conn.sendall(data[-1:] + frame(1, 4, 3, b"\x88") + padded[:-1])
        time.sleep(0.005)
        conn.sendall(padded[-1:])

# Flow control accounts for the full DATA length exactly once, even when
# a read spans many frames. Check connection and stream credit at 8 MiB.
with client(1, (1, 0, 0)) as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(1, 4, 1, b"\x88"))
        assert read_frame(reader) == (4, 1, 0, b"")
        data = frame(0, 0, 1, b"x" * 16384)
        conn.sendall(data[:100])
        time.sleep(0.005)
        conn.sendall(data[100:] + data * 511)
        for sid in (0, 1):
            assert read_frame(reader) == (8, 0, sid, struct.pack("!I", 8 * 1024 * 1024))
        conn.sendall(frame(0, 1, 1))

# A complete pair can trigger connection credit while another stream
# stays open. No stream-level update is needed for the finished stream.
with client(2, (2, 0, 0), "-p", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(1, 4, 1, b"\x88"))
        assert read_frame(reader) == (4, 1, 0, b"")
        assert read_frame(reader)[:3] == (1, 5, 3)
        conn.sendall(frame(0, 0, 1, b"x" * 16384) * 511)
        conn.sendall(frame(1, 4, 3, b"\x88") + frame(0, 1, 3, b"y" * 16384))
        assert read_frame(reader) == (8, 0, 0, struct.pack("!I", 8 * 1024 * 1024))
        conn.sendall(frame(0, 1, 1))

# Stop a run of ordered pairs at the first WINDOW_UPDATE threshold.
# The next pair contributes only to the following credit interval.
with client(7, (7, 0, 0), "-p", "7") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(frame(4, 0, 0) + frame(4, 1, 0) + frame(1, 4, 1, b"\x88"))
        assert read_frame(reader) == (4, 1, 0, b"")
        for sid in range(3, 14, 2):
            assert read_frame(reader)[:3] == (1, 5, sid)
        # A run with equal DATA lengths must contribute exactly 3 * 123 bytes.
        conn.sendall(b"".join(frame(1, 4, sid, b"\x88") + frame(0, 1, sid, b"x" * 123)
                              for sid in (3, 5, 7)))
        conn.sendall(frame(0, 0, 1, b"x" * 16384) * 511 +
                     frame(0, 0, 1, b"x" * (16381 - 3 * 123)) + frame(6, 0, 0, b"boundary"))
        assert read_frame(reader) == (6, 1, 0, b"boundary")
        conn.sendall(frame(1, 4, 9, b"\x88") + frame(0, 1, 9, b"ab") +
                     frame(1, 4, 11, b"\x88") + frame(0, 1, 11, b"abc") +
                     frame(1, 4, 13, b"\x88") + frame(0, 1, 13, b"abcd"))
        assert read_frame(reader) == (8, 0, 0, struct.pack("!I", 8 * 1024 * 1024 + 2))
        conn.sendall(frame(0, 1, 1))

# Keep stream 1 live while 3,5,... finish. The new IDs
# reuse the position predicted for the slow stream.
with client(33, (31, 1, 1), "-p", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(1, 4, 1, b"\x8d"))
        assert read_frame(reader)[:3] == (4, 1, 0)
        for stream in range(3, 65, 2):
            assert read_frame(reader)[:3] == (1, 5, stream)
            conn.sendall(frame(1, 5, stream, b"\x88"))
        assert read_frame(reader)[:3] == (1, 5, 65)
        # 65 and 1 have the same hint. Retiring 1 also moves 65 into its slot.
        conn.sendall(frame(0, 1, 1, b"done") + frame(3, 0, 65, struct.pack("!I", 8)))

with client(3, (2, 0, 1), "--parallel", "2") as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings)
        assert read_frame(reader)[:3] == (4, 1, 0)
        assert read_frame(reader)[:3] == (1, 5, 3)
        conn.sendall(frame(7, 0, 0, struct.pack("!II", 1, 0)) + ok)
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + ok)

with client(2, (1, 0, 1)) as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(3, 0, 1, struct.pack("!I", 7)))
        assert read_frame(reader)[:3] == (4, 1, 0)
        assert read_frame(reader)[:3] == (1, 5, 3)
        conn.sendall(frame(1, 5, 3, b"\x89"))

with client(2, (2, 0, 0), "--disable-keep-alive") as server:
    for _ in range(2):
        conn, reader = accept(server)
        with conn, reader:
            conn.sendall(settings + ok)

# Exercise every final status in both encodings against the real receiver.
def huffman_digits(code):
    symbols = ("00000", "00001", "00010", "011001", "011010",
               "011011", "011100", "011101", "011110", "011111")
    bits = "".join(symbols[int(c)] for c in str(code))
    bits += "1" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


with client(800, (200, 600, 0)) as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings)
        assert read_frame(reader) == (4, 1, 0, b"")
        for i in range(800):
            sid = 2 * i + 1
            if i:
                assert read_frame(reader)[:3] == (1, 5, sid)
            code = 200 + i // 2
            text = huffman_digits(code) if i % 2 else str(code).encode()
            prefix = len(text) | (0x80 if i % 2 else 0)
            conn.sendall(frame(1, 5, sid, b"\x20\x08" + bytes([prefix]) + text))

# Literal Huffman :status, including the two EOS prefix bits in its name.
name = b"\x00\x85\xb8\x84\x8d\x36\xa3"
with client(1, (1, 0, 0)) as server:
    conn, reader = accept(server)
    with conn, reader:
        conn.sendall(settings + frame(1, 4, 1, name + b"\x82" + huffman_digits(103))
                     + frame(1, 5, 1, name + b"\x82" + huffman_digits(200)))

for invalid in (name[:-1] + b"\xa2\x03200", b"\x08\x82\xff\xff",
                b"\x08\x82" + huffman_digits(101), b"\x08\x83" + huffman_digits(600),
                b"\x87", b"\x8f", b"\xff\x00", b"\x21\x88", b"\x08\x7f",
                b"\x08\x0320", b"\x08\x03099", b"\x08\x03600",
                b"\x08\x82\x10\x00", b"\x08\x83\x10\x01\xff"):
    with client(1, (0, 0, 1)) as server:
        conn, reader = accept(server)
        with conn, reader:
            conn.sendall(settings + frame(1, 5, 1, invalid))

for bad in (settings + frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"abc")[:-1],
            settings + frame(1, 4, 1, b"\x08\x03103") + frame(0, 1, 1),
            settings + frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"x" * 16385),
            settings + frame(1, 4, 1, b"\x88") + frame(0, 9, 1, b"\x02x"),
            settings + frame(1, 4, 1, b"\x88") + frame(0, 1, 3),
            settings + frame(1, 5, 1, b"\x88" * 16385),
            settings + frame(1, 13, 1, b""),
            settings + frame(1, 13, 1, b"\x02\x88"),
            settings + frame(1, 5, 1, b"\x88")[:-1],
            b"HTTP/1.1 200 OK\r\n\r\n", settings + frame(1, 4, 1, b"\x88"),
            settings + frame(1, 5, 1, b"\x08\x03XYZ")):
    with client(1, (0, 0, 1)) as server:
        conn, reader = accept(server)
        with conn, reader:
            conn.sendall(bad)

for args in (["-p", "2"], ["--h2c", "-p", "0"],
             ["--h2c", "--disable-keep-alive", "-p", "2"]):
    proc = subprocess.run(["./bazel-bin/rthb", *args, "127.0.0.1:1", "/", "1"],
                          capture_output=True, timeout=3)
    assert proc.returncode == 2, proc

print("h2c tests passed")
