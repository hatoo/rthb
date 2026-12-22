# rthb

rthb is an HTTP GET benchmarking tool written in Rattle for x86_64 Linux.
It supports HTTP/1.1 and HTTP/2 over cleartext or TLS, and HTTP/3 over QUIC v1 with TLS 1.3.

## Build and run

The build uses the prebuilt Rattle compiler and standard library in `/home/hatoo/rattle/rattle`, as configured in `MODULE.bazel`.
You need Bazel 9.3.1 or Bazelisk, a C compiler, Make, and Perl.
The first build takes time to fetch dependencies and verify the standard library.

[openssl.bzl](openssl.bzl) downloads the OpenSSL 3.5.10 source, checks it against a pinned SHA-256 digest, builds it with `no-quic`, and links it statically.
The system OpenSSL installation stays unchanged. The default certificate directory is `/etc/ssl`.

```sh
bazel build //:rthb
./bazel-bin/rthb 127.0.0.1:8000 / 100 8
```

If the original build cache is still available in this environment, you can reuse it with the following command.

```sh
./.tools/bazel --output_user_root=/tmp/rthb-cache build //:rthb
```

To try the example locally, run `python3 -m http.server 8000 --bind 127.0.0.1 --protocol HTTP/1.1` in another terminal using Python 3.11 or later.

## Running a benchmark

`rthb [-t THREADS] [--tls] [--http2 | --h2c | --http3] [-p STREAMS] [--disable-keep-alive] IP:PORT /path COUNT [CONCURRENCY]`

The example above sends 100 requests in total over up to 8 concurrent connections.
Use positive integers for the request count and concurrency. Enclose IPv6 addresses in brackets, as in `[::1]:8000`.
The path can include a query string.

### HTTPS

Use `--tls` for TLS 1.2 or later. The default protocol is HTTP/1.1.
With `--tls --http2`, rthb sends HTTP/2 requests only if the server selects `h2` via ALPN.
`--h2c` requires a cleartext connection.

```sh
# HTTP/1.1 with a local test CA
./bazel-bin/rthb --tls --cacert ca.pem --server-name localhost 127.0.0.1:8443 / 1000 8

# HTTP/2 for 10 seconds with 100 connections and 100 streams each
./bazel-bin/rthb --tls --http2 --cacert ca.pem --server-name localhost -t 4 -p 100 -d 10s 127.0.0.1:8443 / 100
```

- Specify the destination by IP address and port. By default, rthb verifies the certificate against the IP address.
- Use `--server-name NAME` to supply a DNS name for certificate verification and SNI. rthb includes the name and port in `Host` or `:authority` and performs no DNS lookup.
- rthb uses OpenSSL’s default trust store. Use `--cacert FILE` to use a PEM file as the trust store instead.
- `--tls-resume` attempts to resume a TLS session on reconnection. By default, each connection performs a full handshake.
- The benchmark includes TLS handshake time. Certificate verification and ALPN failures count as `io_errors`.
- When benchmarking nginx with many streams, set `keepalive_requests` high enough for the expected requests per connection. If nginx reaches the limit and sends `GOAWAY`, unprocessed streams count as errors.

In this example, each request opens a new TCP connection, but a worker can reuse TLS sessions from its previous connections.

```sh
./bazel-bin/rthb --tls --tls-resume --disable-keep-alive --cacert ca.pem --server-name localhost -t 4 127.0.0.1:8443 / 5000 100
```

With `--tls-resume`, rthb reports successful full handshakes as `tls_full` and resumed connections as `tls_resumed`.
Each worker caches up to 64 sessions for the duration of the run. If the server declines resumption, rthb performs a full handshake.
Session resumption works independently of Keep-Alive, which reuses an existing TCP connection. rthb does not use 0-RTT.

The proofs assume the contracts of six functions for [TLS over TCP](tls.c) and seven functions for [QUIC cryptography and TLS](quic_tls.c).
After building, see `bazel-bin/rthb.verdict.axioms` for the list of assumptions. The proofs exclude the C code, OpenSSL, and the linked executable as a whole.

### HTTP/3

`--http3` connects directly to the server’s HTTP/3 UDP port using QUIC v1.
It uses TLS 1.3, negotiates `h3` via ALPN, and verifies the server certificate.
`--tls` is implicit. The `--server-name` and `--cacert` options work as they do for HTTPS.

```sh
# Send 10,000 requests over 8 connections with up to 16 concurrent streams each
./bazel-bin/rthb --http3 --cacert ca.pem --server-name localhost -p 16 127.0.0.1:8443 / 10000 8

# 4 threads, 100 connections, 100 streams per connection, 10 seconds
./bazel-bin/rthb --http3 --cacert ca.pem --server-name localhost -t 4 -p 100 -d 10s 127.0.0.1:8443 / 100
```

- `-p` defaults to 1. The peer’s stream limit also applies. With `--disable-keep-alive`, rthb sends one request per connection and accepts only `-p 1`.
- Each connection uses one UDP socket. When setting `worker_connections` in nginx, allow room for concurrent streams as well.
- rthb implements [QUIC I/O](src/quic.rt), [packet numbering and ACKs](src/quic/packet.rt), [stream reassembly](src/quic/wire.rt), and [HTTP/3 and QPACK](src/quic/http3.rt) in Rattle. The TLS handshake uses [OpenSSL’s external record layer callbacks](https://docs.openssl.org/3.5/man3/SSL_set_quic_tls_cbs/).
- rthb supports QUIC Retry, peer-initiated key updates, receive window updates, and timer-based retransmission. Congestion control and loss recovery are simplified. Retransmitted stream data retains its original stream ID and offset.
- rthb reads the final `:status` and counts a response as complete once all data up to the FIN has arrived. It does not validate the body contents, Content-Length, or other fields.
- The [QUIC variable-length integer decoder](src/quic/varint.rt) checks the available input once for the selected width and reads the value without a byte loop. Its proofs cover the decoded value and cursor advance for all four widths (1, 2, 4, and 8 bytes). A truncated input leaves the cursor unchanged.
- When a STREAM frame includes both offset and length, [`initial_length`](src/quic/varint.rt) checks for a one-byte zero offset and a two-byte length together. Its proof covers the decoded length and the three-byte cursor advance. On a miss the cursor stays in place for the general decoder.
- For a new response stream, rthb can process the initial data and an immediately following empty STREAM frame with FIN in one lookup. The [FIN check](src/quic/varint.rt) proves that the stream ID matches, the one- or two-byte offset equals the data length, and the payload length is zero. It covers all four stream ID widths and leaves the cursor unchanged on a miss. A four-byte stream ID and two-byte offset allow the decoder to check the entire eight-byte FIN frame with one initial bounds check. Other frames follow the usual reassembly path.
- A [verified fast path](src/quic/qpack.rt) reads a HEADERS frame and one complete DATA frame together when both lengths fit in one byte and the header block starts with a zero QPACK prefix and an indexed status of 200, 304, 404, or 503. The proof covers frame boundaries, status mapping, and recognition of this layout. The streaming parser handles other layouts and subsequent frames. The response still counts only after FIN and all preceding bytes arrive.
- The [static table status lookup](src/quic/qpack.rt) has a function-level proof covering all 14 status entries in [RFC 9204 Appendix A](https://www.rfc-editor.org/rfc/rfc9204.html#appendix-A) and rejection of all other indices. The proof does not establish full QUIC or HTTP/3 compliance.
- This implementation targets benchmarking. It uses `TLS_AES_128_GCM_SHA256` and a QPACK dynamic table capacity of zero. Outgoing HEADERS frames and incoming header blocks each have a 64 KiB limit. The request must also fit within the peer’s initial stream flow control window.
- HTTP/3 mode does not support 0-RTT, `--tls-resume`, connection migration, server push, Alt-Svc discovery, or fallback to HTTP/2. You cannot combine `--http3` with `--http2` or `--h2c`.

### Running for a fixed duration

All protocols accept `-d` or `--duration` in place of a request count.
In a timed run, the only argument after the path is the optional connection count. It defaults to the thread count.

```sh
# HTTP/1.1 with 8 threads and 100 connections for 10 seconds
./bazel-bin/rthb -t 8 -d 10s 127.0.0.1:8080 / 100

# h2c with 8 threads, 100 connections and 100 streams per connection for 30 seconds
./bazel-bin/rthb --h2c -t 8 -p 100 --duration 30s 127.0.0.1:8080 / 100
```

Use a positive integer with a time unit, such as `500ms`, `10s`, `2m`, or `1h`. The default unit is seconds.
Timing starts once all workers are ready and includes connection setup. All workers share a deadline.

Workers check the deadline on each iteration of the epoll loop. After processing the last batch of events, they close the connections and exclude unfinished requests from the results.
For timed runs, `elapsed` and the denominator for requests per second (RPS) both use the requested duration.
Connection cleanup can make the process run slightly longer.

### h2c (cleartext HTTP/2)

rthb defaults to HTTP/1.1. With `--h2c` (or `--http2` without TLS), it sends the HTTP/2 connection preface immediately after connecting.
Use a cleartext port that supports [HTTP/2 prior knowledge](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.3).
This mode skips TLS and HTTP/1.1 Upgrade and never falls back to HTTP/1.1.

```sh
./bazel-bin/rthb --h2c -t 4 -p 16 127.0.0.1:8080 / 100000 32
```

This example sends 100,000 requests across 4 threads and 32 TCP connections in total.
`-p` or `--parallel` sets the maximum number of concurrent streams **per connection**. The default is 1.
Here, each connection can have up to 16 outstanding requests, for a total of 512. The server’s concurrent stream limit also applies.
With `--disable-keep-alive`, rthb sends one request per connection and accepts only `-p 1`.

- On the request side, rthb adds `:authority` and `:path` to the HPACK dynamic table, using the static table for `/`. From the second request on the same connection, the header block takes just 4 bytes. If rthb cannot confirm that the entries fit in the default 4 KiB table, or the server reduces the capacity below 4 KiB, it sends the values with every request.
- The response decoder disables the HPACK dynamic table and server push. It reads the leading `:status` and marks the response complete at `END_STREAM`. It does not validate the body length or other headers. Compressed header blocks are limited to 64 KiB.
- Streams lost to `RST_STREAM` or disconnection and requests already sent beyond the last stream ID in `GOAWAY` count as `io_errors`. rthb does not retry them. Timeouts apply to the entire TCP connection.

#### What the HTTP/2 proofs cover

The [frame parser](src/h2/frames.rt) uses the standard Rattle dialect and [loop invariants](proofs/Invariants.antt).
The proofs cover bounds and integer arithmetic when extracting frames from the receive buffer. They also show that the reported byte count never exceeds the input length. The parser uses this bound in `remainder` to return the unconsumed slice directly.

At the start of a run of complete frames, rthb can count consecutive responses in stream ID order and update connection credit once for the batch.
The proof for `compact` checks that both frames carry the expected stream ID, that HEADERS starts with the indexed status 200 and that both payloads fit in the input and are at most 255 bytes each.
Each connection keeps the last two payload lengths from `compact` as a prediction for later reads. The parser still checks both lengths, frame types, flags, stream IDs and the indexed 200 status for each response.
At the start of a later read, [`repeated_run`](src/h2.rt) can use those lengths immediately. If `repeated` fails, the parser retries the same bytes with `compact` and updates the prediction on a match. Otherwise it leaves the bytes for the general parser.
If the entire unread buffer fits within the remaining connection credit before the next window update, the parser totals a run of equal DATA lengths by multiplying the length by the number of matching pairs. Near the threshold it checks credit after each pair.
The batch ends at the first mismatch or the DATA frame that triggers a connection window update. The parser resumes at the first unconsumed byte.

When a complete HEADERS frame with only `END_HEADERS` is immediately followed by a complete DATA frame with only `END_STREAM` for the same stream, rthb looks up the stream once for both frames.
The proof for `final_data` checks the decoded stream ID, frame type, flags, 16 KiB limit and available payload length.
Other frame sequences use the general parser.

For a fragmented, unpadded DATA frame, rthb tracks the remaining byte count without copying the body.
It handles flow control and `END_STREAM` when the last byte arrives.
The proof for `consume` shows that it reads at most the available input and the remaining frame length, and that the consumed bytes plus the new remainder equal the original remainder.
For indexed requests, the worker also uses `consume` to reserve up to one batch of stream slots from its local request budget. Fixed-count runs refill that budget from the shared counter when needed.

The session tracks newly opened streams as a range of odd IDs. The proof for `pending` gives the exact count when the endpoints differ by twice that count.
When a HEADERS and DATA pair completes the first stream in this range, the session advances the lower bound. For fragmented or out-of-order responses, it creates individual records through the affected ID.

For those records, each connection maintains a table of up to 1,024 entries that maps a stream ID to a candidate array position.
A matching ID gives a constant-time lookup. Collisions or shifted positions after `GOAWAY` trigger a linear search.
For any table contents, the proof for `locate` shows that a returned position is in bounds and has the requested ID, and that a failed lookup means the ID is absent from the array.

The [request encoder](src/h2/encode.rt) also has verified contracts for the following functions.

- `fits` checks whether the encoded length plus 79 bytes for field names and entry overhead fits within 4 KiB.
- `indexed` preserves all four bytes of the stream ID and produces the expected 13 bytes for the root or non-root path and the selected `:scheme` (`http` or `https`).
- `indexed_batch` calculates how many indexed frames can start before reaching the stream limit, exhausting stream IDs, or reaching 64 KiB of buffered output. The final frame can extend up to 12 bytes beyond that threshold. The remaining request count can further limit the batch.
- `templates` proves that the number of frames in the pool never decreases, and that the borrowed slice contains exactly the requested number of frames. The worker reuses that slice for sending and for saving unsent bytes after a short write.
- `set_id` replaces only the four stream ID bytes, so every request in a batch can reuse the same frame template.
- `boundary` advances without passing the end of the input and keeps the payload within 16 KiB, including the one-byte table size update.
- `control` selects the frame type and flags for a single frame or the first, intermediate, and final frames of a sequence.
- `resize` stops using dynamic references when capacity drops below 4 KiB and preserves any pending update even if capacity increases again.

The [HPACK response status decoder](src/hpack/decode.rt) provably terminates for every input. On success it returns a value from 100 to 599, excluding 101.
The proofs also cover the seven static table mappings, decimal conversion of three uncompressed digits, string slice bounds, and the value range and bit width (5 or 6 bits) of each Huffman-encoded digit.

The [AnTT specification](specs/Lib.antt) includes every code from [RFC 7541 Appendix B](https://www.rfc-editor.org/rfc/rfc7541.html#appendix-B) used in the `:status` name and value.
For any byte sequence, `huffman` agrees with the specification for three digits followed by the padding defined in [Section 5.2](https://www.rfc-editor.org/rfc/rfc7541.html#section-5.2), including on failure.
`status_name` accepts only the concatenated codes for the name followed by two 1 bits. General decoding of nonnumeric strings is outside the scope of the proof.
Integration tests send every status code from 200 through 599 in both plain and Huffman-encoded form and check the 2xx and non-2xx totals.

These proofs apply to individual functions. They exclude the correspondence between the initial HPACK encoding and later references, full HTTP/2 compliance, and peer behavior.


### Threads and concurrent connections

Use `-t` or `--threads` to set the number of worker threads. The default is 1.
If you omit the connection count, it defaults to the thread count.

```sh
./bazel-bin/rthb --threads 4 127.0.0.1:8000 / 10000 100
```

In this example, 4 threads use up to 25 connections each to send a total of 10,000 requests.
rthb automatically caps the thread count at the number of concurrent connections and, for fixed-count runs, at the number of requests.

Each worker uses its own Linux epoll instance to manage connections, writes, and reads.
The reusable TCP receive buffer starts at 64 KiB. A full read triggers a [single resize](src/schedule.rt) to 260 KiB for plain HTTP/1.1 or 256 KiB for HTTP/1.1 over TLS and HTTP/2.
The extra 4 KiB lets a 256 KiB body and up to 4 KiB of headers fit in one read when the data is already available. Larger headers and split responses still use the incremental parser.
Plain HTTP/1.1 and h2c use Linux `recvfrom` and `sendto` on connected TCP sockets. Sends use `MSG_NOSIGNAL` so a peer disconnect cannot raise SIGPIPE.
The [verified result check](src/epoll/transfer.rt) accepts exactly the byte counts from zero through the supplied buffer length. A zero-byte receive signals EOF. Negative results are errors, with separate handling for interrupted and would-block operations.
At startup, rthb divides the connections evenly among workers. In fixed-count runs, each worker sends one request per assigned connection, then claims the remaining requests in batches of up to 64.
The results include requests from all threads. Fixed-count runs report the wall-clock time for the entire run.

The worker checks that `epoll_wait` returned at most 64 events. The [verified decoder](src/epoll/event.rt) reads the connection ID and the low 16 flag bits from each packed x86-64 Linux event. One mask detects `EPOLLERR`, `EPOLLHUP` and `EPOLLRDHUP`. These events prevent connection reuse and count as readable, so the client can process a final response that arrives with a FIN.

After a batch of events, the worker checks epoll again immediately.
If that check finds no events, the worker normally returns to a timed wait.
During sustained activity it can retry once before waiting. This limits CPU usage when many workers share a core.

For plain HTTP/1.1, rthb tries the first GET immediately after initiating the nonblocking connection. If the socket accepts the entire request, rthb registers it for reads directly. After a partial send it waits for write readiness and sends only the remaining bytes. If the first send would block or is interrupted, rthb checks the connection on the next event before retrying. TLS and h2c keep their separate startup paths.

For plain HTTP/1.1, rthb starts each connection with edge-triggered reads and normally reads up to four times per socket per turn.
When the socket accepts the next keep-alive GET in one write, a [verified predicate](src/epoll/transfer.rt) lets the worker retain either an edge-triggered or a level-triggered read-only watch. This avoids switching back and forth between the two modes on consecutive large responses. The send position is already at the end of the request and the last read recorded the current batch timestamp, so both values stay unchanged.
After a short write, the worker waits for write readiness. A [verified offset check](src/epoll/transfer.rt) advances the send position by exactly the accepted byte count and rejects offsets beyond the request length. An interrupted or blocked write leaves the unsent bytes available for retry.
If the socket runs out of data, the worker waits for the next event. After four reads, the [verified read budget](src/schedule.rt) allows up to five more reads if the remaining fixed-length body fits in five buffers. If it needs more than five but fits in thirteen, the worker allows up to thirteen more reads. For an unknown or larger remainder, it yields immediately.
After each extra read, the worker checks that the rest of the body still fits within the remaining budget. For example, with two reads left and a 260 KiB buffer, the worker continues only if at most 520 KiB remains. This can avoid an epoll mode change for large responses, at the cost of a longer turn before other sockets are served. Once the budget runs out, the worker switches to level-triggered notifications so epoll reports any bytes still queued.

For TLS over TCP, rthb enables OpenSSL read-ahead after the handshake. Workers process buffered records without waiting for another epoll event.
If only part of a record has arrived, the worker handles other connections while waiting for the rest.
For HTTP/1.1 over TLS and plain HTTP/1.1 with Keep-Alive, each worker processes the reads in a batch of 8 or more epoll events before sending the next GET on each connection. This also applies to single-worker runs.
It always waits for the response to finish before sending another request on the same connection.

HTTP/1.1 and HTTP/3 workers store deferred sends in a [fixed-size stack](src/schedule.rt) of 64 connection IDs, matching the maximum epoll batch size. The verified operations preserve the capacity bound and return the most recently stored ID first. If the stack is full, the worker sends immediately.

With plain HTTP/1.1 and Keep-Alive, a worker in a multi-worker run can also pause for 64 µs on the first empty poll after a batch if it has at least 32 occupied connection slots.
With at least eight workers, a worker with 48 or more occupied slots pauses for 128 µs instead. This gives more sockets time to become readable together and can add latency.

For HTTP/2, the worker processes buffered records and then opens new streams in batches to reduce the number of writes.
Each connection reuses a batch of 13-byte indexed request frames and updates only the stream IDs. With no queued output, the worker sends the batch directly and saves any unsent suffix for a retry.

For HTTP/3, rthb parses in-order stream data directly from the receive buffer and retains unprocessed frame fragments and out-of-order data.
Each connection tracks consecutive new request IDs as a range with a stride of four. Completing the first request in order advances the range without a lookup or an array update. The [proof for `pending`](src/quic/packing.rt) covers the number of IDs in an aligned range.
When a response arrives out of order, the connection moves the skipped IDs into a lookup table. Fragmented responses also get a table entry and reassembly state.
The [stream helpers](src/quic/streams.rt) prove that the index of a unidirectional stream is valid after lookup or insertion, and that a response slot exists after growing the reassembly table. A fragmented response keeps the same borrowed slot through the flow control update.
If the lookup hint misses, [`matches4`](src/quic/packing.rt) compares four 64-bit stream IDs at a time. Each mask bit corresponds to one full ID comparison. The remaining one to three IDs are checked individually.
When the entire response and its FIN are available together, a successful `compact` check returns the status directly. Its proof guarantees a status of at least 200 and exact frame boundaries covering the whole response.
Other responses use the verified `final_status` check at FIN. It requires a final status of at least 200, no outstanding payload and no unparsed bytes.
At startup, rthb selects compact packing for encoded requests shorter than 64 bytes if the configured batch fits the single-packet estimate or compact packing is expected to save at least one packet.
The estimate assumes four-byte stream IDs and a full batch. Actual packet counts depend on stream IDs, control frames and available streams.
In compact mode each request uses a single STREAM frame with a one-byte length. If the frame would cross the packing limit, it starts in the next packet.
The [packing calculation](src/quic/packing.rt) reserves up to 10 bytes for the frame header and 16 bytes for an ACK within the 1,120-byte frame budget. Larger requests can span multiple packets.
For requests shorter than 64 bytes that fit in the current packet, the encoder appends the STREAM header in one operation for one-, two- and four-byte stream IDs. The proofs for `whole_limit` and `id_limit` cover the space reserved for a complete short request and the stream ID limit imposed by the peer and QUIC.
The [ACK range predicate](src/quic/ack.rt) is proved to match exactly the packet numbers in the inclusive range within the specified packet number space.
Each connection can reuse up to eight spare send buffers from acknowledged application packets. The `cache` predicate checks the packet number space and the eight-buffer limit.
For multiplexed connections, a table of up to 1,024 entries maps stream IDs to candidate positions. The worker checks the full ID and falls back to a linear search on a miss.
Once all active requests on a socket have completed, the worker immediately tries to open new streams. Level-triggered epoll reports any datagrams still queued on that socket.
When epoll returns at least 8 events at once, the worker can send the last datagram for each ready socket after processing the entire event batch.
This requires a confirmed handshake, all configured stream slots in use, and no partially encoded request. Earlier datagrams go out immediately.

When multiple workers multiplex HTTP/2 or HTTP/3 streams, a worker can wait briefly to collect more responses if epoll has no events immediately after processing a batch.
To calculate the wait time, each worker counts active streams across its connections, excluding the first stream on each connection.

At startup, each HTTP/3 worker calculates its maximum additional stream count as `assigned connections × (streams per connection − 1)`.
If the Linux CPU affinity mask allows at least two logical CPUs per worker, workers with a maximum below 1,000 skip both the socket scan and the batching wait.
With fewer CPUs or an unknown affinity mask, the cutoff is 32. Workers at or above the cutoff use the live stream count in the table below.
Blocking epoll waits remain available in all cases.

| Additional streams | HTTP/2 (h2c or TLS) | HTTP/3 |
|---:|---:|---:|
| 0–11 | No wait | No wait |
| 12–16 | 64 µs | No wait |
| 17–31 | 4 µs per additional stream | No wait |
| 32–127 | Scaled | 64 µs with at least two occupied sockets per worker, otherwise no wait |
| 128–999 | Scaled | 64 µs |
| 1,000 or more | 1 ms | 512 µs |

For the scaled HTTP/2 wait, each worker multiplies its additional stream count by a multiplier and clamps the result to 128–1,000 µs.
The multiplier is the worker count, capped at four when the process can use at least two logical CPUs per worker.
rthb checks the Linux CPU affinity mask at startup. This count can exceed a container's CPU quota. If the check fails, rthb uses the full worker count.
For example, two connections with 32 active streams each give a worker 62 additional streams. With 16 workers, the target is 248 µs on 32 logical CPUs and 992 µs on eight.
Shorter waits can increase both throughput and CPU usage.

The HTTP/2 and HTTP/3 waits in the table do not apply to single-worker runs or runs with one stream per connection.
OS scheduling can extend the wait. Batching favors throughput and may delay processing of individual responses.

#### What the timing and connection allocation proofs cover

The [scheduling code](src/schedule.rt) has proofs for the following calculations shared by all protocols.

- Conversion to milliseconds succeeds exactly when the duration multiplied by the unit multiplier fits in a positive unsigned 64-bit integer.
- Each nonempty epoll result adds one credit up to a maximum of eight. An empty result removes four credits down to a minimum of zero. Two consecutive empty results always exhaust the polling budget.
- The send batching predicate requires at least eight ready events and either TLS or plain HTTP/1.1 with Keep-Alive.
- Each incomplete plain HTTP/1.1 read reduces the budget, which starts at 17. The fourth read reduces the budget to zero, five or thirteen. After the fourth read, a positive result requires a known, nonzero body remainder no larger than the remaining read count times the buffer size.
- The HTTP/1.1 batching wait is zero below 32 occupied slots, 128 µs for at least 48 occupied slots with eight or more workers, and 64 µs otherwise.
- The HTTP/2 multiplier follows the CPU and worker thresholds above. The scaled wait equals the product within its range and is capped at 1,000 µs even on multiplication overflow.
- The HTTP/3 scan decision uses the exact capacity cutoff of 32 or 1,000 additional streams for the selected CPU policy.
- The HTTP/3 send predicate accepts exactly the three connection conditions above. The proof covers the predicate alone, excluding packet delivery and event ordering.
- In timed runs, the timeout for a blocking epoll wait is the smaller of 50 ms and the remaining whole milliseconds. Workers skip the batching wait if it would equal or exceed the time remaining at the time of calculation.
- Connection counts differ by at most one between workers. The [cumulative connection count specification](specs/Lib.antt) establishes that adding each worker’s share in order yields the requested total.
- In fixed-count runs, workers reserve requests in batches of 1 to 64. The final batch is limited to the number of unassigned requests.

The [inductive proof of request reservations](proofs/Reservations.antt) models `fetch_add` operations on the shared counter in modification order for fixed-count runs.
At every step, the number of reserved requests, including the initial requests for each connection, equals the smaller of the counter value and the requested total.
Reservation ranges never overlap. Once a reservation returns empty, all requests have been assigned.
If the number of empty reservations is at most the worker count, the 64-bit counter cannot wrap even at the maximum 32-bit request count.

The proofs also show that `claim` returns the batch size predicted by the model, `refill` consumes the first request and retains the rest, and `take` decrements the local count one request at a time and never resumes issuing requests after reaching the terminal state.
The model assumes the modification order and addition semantics of atomic operations. The proofs do not cover how the full execution of the threads corresponds to the model, when the OS wakes workers, or whether requests reach the server.

### HTTP/1.1 response parsing

When reading status and header lines, rthb [scans for line feeds](src/http/scan.rt) in 32-byte SIMD blocks, followed by a 16-byte block when available. It checks the last 0–15 bytes individually and handles CRLF pairs split across reads.
The parser recognizes the exact line `Connection: keep-alive` and the prefix `Content-Length:` followed by a space directly.
For other fields at least 16 bytes long, rthb finds the first colon using 32-byte and 16-byte SIMD comparisons. A final 16-byte comparison can overlap bytes already known to contain no colon. All loads stay within the field.
The [AnTT proof](proofs/Lib.antt) shows that each bit in both widths of the LF and colon masks matches the corresponding byte comparison.
The [loop invariants](proofs/Invariants.antt) bound the scan position by the input length. A nonzero 16-bit or 32-bit mask has fewer trailing zeros than its width, so the delimiter index stays inside the scanned block. The verified helpers return slices for the line and for the two sides of the colon.
When comparing cached headers, `common_end` proves that the proposed cut fits in both blocks. The parser checks that it is a valid field boundary before reusing it.

A dedicated loop processes consecutive complete header fields directly from the receive buffer. It stops at the blank line or saves a partial field for the next read.
The verified length check accepts a buffered prefix and a new fragment exactly when their combined length is at most 65,536 bytes, counting CR and excluding LF. For a complete field, the length helper checks for a final CR and returns the length without it.

A [fixed-width decimal decoder](src/http/scan.rt) handles status codes and one- to three-digit `Content-Length` values. The caller pads short lengths with leading zeroes. Longer lengths still use checked arithmetic.
The Rattle contracts prove that the decoder accepts exactly three ASCII digits and returns their decimal value. The status check also rejects values below 100 and protocol upgrades (101).
For nonempty header names, a verified predicate checks the first and last bytes for spaces and tabs. These proofs cover the individual functions. The surrounding parser and its handling of fragmented data are exercised by [regression tests](tests/smoke.py).

Both header paths use the same verified check for duplicate `Content-Length` fields. Repeated values must agree numerically.
For a fixed-length body, the parser consumes the rest of the current read in one step. The verified subtraction returns the exact number of bytes still needed and rejects a read containing more body bytes than remain.

Each HTTP/1.1 worker can retain one parsed header block of up to 512 bytes, including the status line and final CRLF. This applies to reusable HTTP/1.1 responses with a fixed body length, including an explicit `Content-Length: 0`, when the whole block arrives in the first read. A bodyless 304 response with a nonzero advertised length remains outside the cache. The same logic runs after TLS decryption.
When two eligible blocks differ, the worker keeps the longest matching sequence of complete lines that includes the first `Content-Length` field of the final response. For example, if a request ID changes after a stable `Connection: keep-alive` field, the worker can reuse both the length and the connection decision. It checks the entire request ID field and all later fields on every response, including any `Connection: close`, duplicate lengths or transfer encodings.
If an eligible block differs within the retained prefix and no shorter prefix qualifies, the worker clears the entry and skips the next 32 comparisons.

The [verified helpers](src/http/scan.rt) check that the shortened prefix matches byte for byte, ends in CRLF strictly inside both blocks and reaches the nonzero minimum offset supplied by the parser. Keys shorter than 32 bytes use a slice comparison. Longer keys use 32-byte SIMD blocks. After checking that the slice lengths match, `key_with_len` gives both SIMD loads the same bound. Its proof shows that this preserves the entire cached key. Each iteration compares two 32-byte blocks and combines their equality masks with a vector AND before testing the result once. The inductive proof for `pair_exact` shows that a match implies equality in both blocks. The tail uses one or two comparisons. If a partial block remains, the last comparison covers the final 32 bytes of the key, overlapping the previous block. The [loop invariant](proofs/Invariants.antt) records that all bytes before the current offset match. The [proof](proofs/Lib.antt) combines that prefix with the final comparison to show that a hit implies byte-for-byte equality over the entire key.
A partial status line puts the parser in a separate state, so a subsequent read cannot match a cached header in the middle of that line.
On a cache hit, the suffix length is exactly the number of bytes left in the current read. The parser chooses the field boundary and handles the suffix as more headers or body data.

For a full header, the worker caches the sum of the header size and declared body length. The proof for `wire_len` shows that a matching total implies the correct body length. Overflow skips caching, and a shortened key resets the total to zero so a nonempty read cannot complete on a partial match.

When a full header matches and the read contains exactly the declared body length, the worker can finish the response without changing or resetting the parser. The verified completion check requires an exact length match and classifies only status codes 200 through 299 as successful. Short reads resume incremental parsing, and excess bytes in the same read are rejected. The worker sends every GET and checks the full body length each time. It stores no body bytes in the cache.
Subsequent reads of a fixed-length body skip header parsing. The proof for `drain_left` shows that every accepted read reduces the remaining length by exactly the bytes received and rejects premature EOF and excess bytes.

### HTTP/1.1 connection reuse

**Keep-Alive is enabled by default.** On each connection, rthb reads the entire response before sending the next GET.
If the server sends `Connection: close` or closes the connection to signal the end of the response, rthb opens a new connection for the next GET.
For HTTP/1.0 responses, rthb reuses the connection only if the server explicitly specifies Keep-Alive.
These rules also apply to HTTP/1.1 over TLS. rthb does not use HTTP pipelining.

To open a new TCP connection for each request, use `--disable-keep-alive`. This sends `Connection: close` and closes the connection after each response.

```sh
./bazel-bin/rthb --disable-keep-alive 127.0.0.1:8000 / 100 8
```

### Interpreting the results

Connections time out after about 5 seconds without progress, measured from the start of the connection attempt or the last read or write. Timeouts count as `io_errors`.
If the connection count exceeds the file descriptor limit, socket creation fails. Check `ulimit -n` if needed.

- `requests/sec` is the number of requests with a known outcome, including failures, divided by elapsed seconds.
- `2xx` counts responses that rthb read in full with a final 2xx status. For HTTP/1.1, rthb determines the body length using `Content-Length`, chunked transfer encoding, or EOF. It treats 204 and 304 responses as having no body.
- `other` counts all other responses. `io_errors` includes connection failures, read and write errors, malformed chunks, and disconnects before the body is complete. rthb does not retry failed requests.
- The exit code is 0 if all results are 2xx, 1 if any request failed or no results were recorded, and 2 for invalid arguments.

## Local peak throughput

On Linux with nginx and `taskset`, run a loopback HTTP/1.1 Keep-Alive benchmark with 16 client threads, 1,000 connections, and a 13-byte response body.

```sh
python3 tests/peak.py --server-cpus 18 --runs 4 --seconds 10
```

To test larger responses, add `--body-bytes 2097152` for a 2 MiB body or `--body-bytes 4194304` for 4 MiB. This option serves a temporary file with nginx `sendfile` and checks its Content-Length before each run.

The script compares unrestricted placement with a temporary nginx instance limited to the highest-numbered 18 available logical CPUs. Both cases use one nginx worker per CPU available to the script. The client keeps its original CPU affinity. Each round reverses the run order. Only runs with all responses successful count toward peak and median RPS.

Choose counts smaller than the number of available CPUs. For example, use `--server-cpus 16 18 20` on a 32-CPU host. The best placement depends on the host and workload. These results measure client and server throughput together.

## Tests

After building, run `python3 tests/smoke.py` to start temporary local servers and test aggregation across threads, connection reuse with Keep-Alive enabled and disabled, concurrency, fragmented responses, timeouts, refused connections, and exit codes.

`python3 tests/short_write.py` uses Linux `strace` fault injection to check retries after interrupted, would-block, and partial sends on the first GET and the next two keep-alive GETs. It also checks that a full write after a 5 MiB response preserves read interest before a later write needs a retry. The h2c cases inject the same faults into a two-frame batch and check the remaining bytes and the next batch.

`python3 tests/h2c.py` uses a local server to test HTTP/2 multiplexing, out-of-order responses, fragmented headers, PING, GOAWAY, and RST_STREAM.
`python3 tests/tls.py` generates temporary certificates with the `openssl` command and tests HTTPS, HTTP/2 multiplexing, SNI, ALPN, and certificate errors locally.

`python3 tests/http3.py` requires nginx built with `http_v3_module` and the `openssl` command. It uses a local UDP port to test HTTP/3 multiplexing, request counts at the server, Retry, retransmission after packet loss, packet reordering, long paths, large responses, and certificate errors.

`python3 tests/duration.py` checks timed HTTP/1.1 and h2c runs, handling of unfinished requests, and invalid arguments.
