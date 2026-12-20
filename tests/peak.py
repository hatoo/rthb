"""Measure local HTTP/1.1 throughput with 16 threads and 1,000 connections."""

import argparse
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import socket
import statistics
import subprocess
import tempfile
import time


def measure(args, root, workers, cpus):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    # Keep the worker count constant even when nginx inherits a smaller CPU set.
    config = root / "nginx.conf"
    config.write_text(f"""
        daemon off;
        worker_processes {workers};
        pid nginx.pid;
        error_log stderr error;
        events {{ worker_connections 16384; }}
        http {{
            access_log off;
            client_body_temp_path body;
            proxy_temp_path proxy;
            fastcgi_temp_path fastcgi;
            uwsgi_temp_path uwsgi;
            scgi_temp_path scgi;
            default_type text/plain;
            keepalive_requests 100000000;
            keepalive_timeout 300s;
            server {{
                listen 127.0.0.1:{port} reuseport;
                location / {{ return 200 "hello, world!"; }}
                location = /payload {{ root .; sendfile on; }}
            }}
        }}
    """)
    cmd = [
        "taskset", "-c", ",".join(map(str, cpus)), args.nginx,
        "-p", f"{root}/", "-e", "stderr", "-c", str(config),
    ]
    server = subprocess.Popen(cmd)
    try:
        children = Path(f"/proc/{server.pid}/task/{server.pid}/children")
        for _ in range(250):
            if server.poll() is not None:
                raise RuntimeError("nginx exited during startup")
            if len(children.read_text().split()) == workers:
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("nginx workers did not start")
        time.sleep(0.4)
        path = "/" if args.body_bytes is None else "/payload"
        if args.body_bytes is not None:
            probe = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                probe.request("HEAD", path)
                response = probe.getresponse()
                if response.status != 200 or response.getheader("Content-Length") != str(args.body_bytes):
                    raise RuntimeError("nginx did not serve the requested body size")
            finally:
                probe.close()
        output = subprocess.check_output([
            "./bazel-bin/rthb", "-t", "16", "-d", f"{args.seconds}s",
            f"127.0.0.1:{port}", path, "1000",
        ], text=True, timeout=args.seconds + 15)
        if not re.search(r"requests=([1-9]\d*) 2xx=\1 other=0 io_errors=0\b", output):
            raise RuntimeError(output)
        return float(re.search(r"requests/sec=([\d.]+)", output)[1])
    finally:
        server.terminate()
        server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", default="nginx")
    parser.add_argument("--server-cpus", type=int, nargs="+", required=True)
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--body-bytes", type=int, help="serve a file of this size using nginx sendfile")
    args = parser.parse_args()
    if args.body_bytes is not None and args.body_bytes < 1:
        parser.error("body size must be positive")
    cpus = sorted(os.sched_getaffinity(0))
    if args.seconds < 1 or args.runs < 1:
        parser.error("seconds and runs must be positive")
    if any(n < 1 or n >= len(cpus) for n in args.server_cpus):
        parser.error(f"server CPU counts must be positive and below {len(cpus)}")

    results = {n: [] for n in [len(cpus), *args.server_cpus]}
    with tempfile.TemporaryDirectory() as directory:
        if args.body_bytes is not None:
            with (Path(directory) / "payload").open("wb") as f:
                f.truncate(args.body_bytes)
        for i in range(args.runs):
            for n in reversed(results) if i % 2 else results:
                rate = measure(args, Path(directory), len(cpus), cpus[-n:])
                results[n].append(rate)
                print(f"run={i+1} nginx_cpus={n} rps={rate:.0f}", flush=True)
    for n, rates in results.items():
        print(f"nginx_cpus={n} peak={max(rates):.0f} median={statistics.median(rates):.0f}")


if __name__ == "__main__":
    main()
