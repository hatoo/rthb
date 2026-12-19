"""Build OpenSSL for its external TLS record callbacks on x86_64 Linux."""

def _openssl(ctx):
    ctx.download_and_extract(
        url = [
            "https://deb.debian.org/debian/pool/main/o/openssl/openssl_3.5.10.orig.tar.gz",
            "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz",
        ],
        sha256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03",
        stripPrefix = "openssl-3.5.10",
    )
    for args in [
        ["./Configure", "linux-x86_64", "no-shared", "no-tests", "no-quic", "--openssldir=/etc/ssl"],
        ["make", "-j8", "build_libs"],
    ]:
        ctx.report_progress(" ".join(args))
        result = ctx.execute(args, timeout = 900)
        if result.return_code:
            fail(result.stderr[-3000:])
    ctx.file("BUILD.bazel", """
load("@rules_cc//cc:cc_library.bzl", "cc_library")
cc_library(
    name = "ssl",
    srcs = ["libssl.a", "libcrypto.a"],
    hdrs = glob(["include/openssl/*.h"]),
    includes = ["include"],
    visibility = ["//visibility:public"],
)
""")

openssl = repository_rule(implementation = _openssl)
