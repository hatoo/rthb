"""Compare rthb with wrk or shb against the same local HTTP endpoint, one at a time."""

import argparse
import json
import re
import statistics
import subprocess


def run(cmd):
    return subprocess.run(cmd, text=True, stdout=subprocess.PIPE, check=True).stdout


def wrk(args):
    output = run([
        "wrk", "-t", str(args.threads), "-c", str(args.connections),
        "-d", f"{args.seconds}s", "--timeout", "5s",
        "-H", "Connection: keep-alive", f"http://{args.address}{args.path}",
    ])
    if "errors:" in output or "Non-2xx" in output:
        raise RuntimeError(output)
    return float(re.search(r"Requests/sec:\s+([\d.]+)", output)[1])


def rthb(args):
    output = run([
        "./bazel-bin/rthb", "-t", str(args.threads), args.address,
        args.path, str(args.requests), str(args.connections),
    ])
    if f"requests={args.requests} 2xx={args.requests} other=0 io_errors=0" not in output:
        raise RuntimeError(output)
    return float(re.search(r"requests/sec=([\d.]+)", output)[1])


def shb(args, busy=False):
    cmd = [
        args.shb, "-j", "-t", str(args.threads), "-c", str(args.connections),
        "-n", str(args.requests), "-H", "Connection: keep-alive",
    ]
    if busy:
        cmd.append("--busy-poll")
    report = json.loads(run(cmd + [f"http://{args.address}{args.path}"]))
    counts = report["requests"]
    if (counts["ok"] != args.requests or counts["errors"] or counts["connectErrors"]
            or report["statusCodes"] != {"200": args.requests}):
        raise RuntimeError(report)
    return report["requestsPerSec"]


def shb_busy(args):
    return shb(args, busy=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("--shb", metavar="BINARY", help="compare shb default and --busy-poll instead of wrk")
    parser.add_argument("--path", default="/")
    parser.add_argument("-t", "--threads", type=int, default=8)
    parser.add_argument("-c", "--connections", type=int, default=1024)
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--requests", type=int, default=3750000)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    args.address = f"127.0.0.1:{args.port}"
    if min(args.threads, args.connections, args.seconds, args.rounds) < 1:
        parser.error("threads, connections, seconds and rounds must be positive")
    if args.connections % args.threads or args.requests < args.connections:
        parser.error("use a multiple of threads for connections and at least one request per connection")
    if not args.path.startswith("/") or not 1 <= args.port <= 65535:
        parser.error("expected a path beginning with / and a valid port")

    tools = [shb, rthb, shb_busy] if args.shb else [wrk, rthb]
    samples = {bench: [] for bench in tools}
    for i in range(args.rounds):
        offset = i % len(tools)
        for bench in tools[offset:] + tools[:offset]:
            rps = bench(args)
            samples[bench].append(rps)
            print(f"{i+1} {bench.__name__} {rps:,.0f} RPS", flush=True)
    rate = statistics.median(samples[rthb])
    print(f"Median rthb {rate:,.0f} RPS")
    for bench in tools:
        if bench != rthb:
            other = statistics.median(samples[bench])
            print(f"Median {bench.__name__} {other:,.0f} RPS (rthb {rate/other-1:+.1%})")


if __name__ == "__main__":
    main()
