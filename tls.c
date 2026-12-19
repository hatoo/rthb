// OpenSSL owns the TLS state. Rattle retains ownership of the nonblocking fd.
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Initialized once before workers start, then shared read-only.
static SSL_CTX *ctx;
static atomic_flag started = ATOMIC_FLAG_INIT;
static atomic_bool ready;

// Slot IDs are local to an epoll worker. No foreign pointer crosses the ABI.
static _Thread_local SSL **slots;
static _Thread_local size_t capacity, active;

static SSL *lookup(uintptr_t id) {
    return id && id <= capacity ? slots[id - 1] : NULL;
}
static char name[256];
static bool ip, http2, resume;

// The process has a single destination, trust store and ALPN choice.
// Hold at most one epoll batch of sessions per worker, each offered once.
struct sessions {
    size_t count;
    SSL_SESSION *items[64];
};
static CRYPTO_THREAD_LOCAL cache_key;

static void free_sessions(void *ptr) {
    struct sessions *cache = ptr;
    while (cache->count) SSL_SESSION_free(cache->items[--cache->count]);
    OPENSSL_free(cache);
}

static void remember_session(SSL *s) {
    SSL_SESSION *session = SSL_get0_session(s);
    if (!session || !SSL_SESSION_is_resumable(session)) return;
    struct sessions *cache = CRYPTO_THREAD_get_local(&cache_key);
    if (!cache) {
        cache = OPENSSL_zalloc(sizeof *cache);
        if (!cache) return;
        if (!CRYPTO_THREAD_set_local(&cache_key, cache)) {
            OPENSSL_free(cache);
            return;
        }
    }
    if (cache->count < 64 && SSL_SESSION_up_ref(session))
        cache->items[cache->count++] = session;
}

static atomic_flag reported = ATOMIC_FLAG_INIT;

static void report(const char *message) {
    if (!atomic_flag_test_and_set(&reported)) {
        fprintf(stderr, "TLS: %s\n", message);
        ERR_print_errors_fp(stderr);
    }
}

bool rthb_tls_init(const char *host, size_t len, const char *ca, size_t n, bool h2, bool reuse) {
    ERR_clear_error();
    if (atomic_flag_test_and_set(&started)) return false;
    if (!len || len >= sizeof name || memchr(host, 0, len)) return false;
    memcpy(name, host, len);
    struct in6_addr bytes;
    ip = inet_pton(AF_INET, name, &bytes) == 1 || inet_pton(AF_INET6, name, &bytes) == 1;
    http2 = h2;
    resume = reuse;
    if (resume && !CRYPTO_THREAD_init_local(&cache_key, free_sessions)) goto fail;
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) goto fail;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (n) {
        if (memchr(ca, 0, n)) goto fail;
        char *path = OPENSSL_strndup(ca, n);
        if (!path) goto fail;
        int ok = SSL_CTX_load_verify_locations(ctx, path, NULL);
        OPENSSL_free(path);
        if (!ok) goto fail;
    } else if (!SSL_CTX_set_default_verify_paths(ctx)) goto fail;
    const unsigned char *alpn = (const unsigned char *)(h2 ? "\002h2" : "\010http/1.1");
    if (SSL_CTX_set_alpn_protos(ctx, alpn, h2 ? 3 : 9)) goto fail;
    atomic_store(&ready, true);
    return true;
fail:
    report("failed to configure client");
    return false;
}

SSL *verified_client(void) {
    if (!atomic_load(&ready)) return NULL;
    SSL *s = SSL_new(ctx);
    if (!s) goto fail;
    if (ip) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), name)) goto fail;
    } else {
        SSL_set_hostflags(s, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (!SSL_set_tlsext_host_name(s, name) || !SSL_set1_host(s, name)) goto fail;
    }
    return s;
fail:
    SSL_free(s);
    return NULL;
}

uintptr_t rthb_tls_new(int fd, uint32_t slot) {
    if (!atomic_load(&ready) || fd < 0) return 0;
    if (slot >= capacity) {
        size_t size = capacity ? 2 * capacity : 64;
        // After all sockets closed, the next recycled slot need not be zero.
        if (slot >= size) size = (size_t)slot + 1;
        SSL **table = OPENSSL_realloc(slots, size * sizeof *slots);
        if (!table) return 0;
        memset(table + capacity, 0, (size - capacity) * sizeof *slots);
        slots = table;
        capacity = size;
    }
    if (slots[slot]) return 0;
    ERR_clear_error();
    SSL *s = verified_client();
    if (!s || !SSL_set_fd(s, fd)) goto fail;
    if (resume) {
        struct sessions *cache = CRYPTO_THREAD_get_local(&cache_key);
        if (cache && cache->count) {
            SSL_SESSION *session = cache->items[--cache->count];
            int ok = SSL_set_session(s, session);
            SSL_SESSION_free(session);
            if (!ok) goto fail;
        }
    }
    slots[slot] = s;
    active++;
    return (uintptr_t)slot + 1;
fail:
    report("failed to create connection");
    SSL_free(s);
    return 0;
}

// -1 and -2 describe the socket readiness required to retry the same operation.
static intptr_t failure(SSL *s, int rc, bool reading) {
    switch (SSL_get_error(s, rc)) {
    case SSL_ERROR_WANT_READ: return -1;
    case SSL_ERROR_WANT_WRITE: return -2;
    case SSL_ERROR_ZERO_RETURN: if (reading) return 0;
    }
    long verify = SSL_get_verify_result(s);
    report(verify == X509_V_OK ? "connection failed" : X509_verify_cert_error_string(verify));
    return -3;
}

intptr_t rthb_tls_connect(uintptr_t handle) {
    SSL *s = lookup(handle);
    if (!s) return -3;
    ERR_clear_error();
    int rc = SSL_connect(s);
    if (rc != 1) return failure(s, rc, false);
    const unsigned char *proto;
    unsigned int n;
    SSL_get0_alpn_selected(s, &proto, &n);
    if (http2 && (n != 2 || memcmp(proto, "h2", 2))) {
        report("server did not negotiate h2 via ALPN");
        return -3;
    }
    // Start read-ahead only after ALPN. Handshake reads must not hide
    // application records from the first EPOLLIN.
    SSL_set_read_ahead(s, 1);
    return SSL_session_reused(s) ? 2 : 1;
}

intptr_t rthb_tls_read(uintptr_t handle, void *buf, size_t len, bool *pending) {
    SSL *s = lookup(handle);
    if (!s) return -3;
    // Read ahead on the first record only. Drain buffered records before
    // returning to epoll, without continuously pulling in the next batch.
    // SSL_has_pending also covers partial records, so a retry can still
    // yield WANT_READ even if the previous call reported pending bytes.
    bool draining = *pending;
    if (draining) SSL_set_read_ahead(s, 0);
    ERR_clear_error();
    size_t n;
    int rc = SSL_read_ex(s, buf, len, &n);
    intptr_t result = rc ? (intptr_t)n : failure(s, rc, true);
    *pending = rc && SSL_has_pending(s);
    if (draining && !*pending) SSL_set_read_ahead(s, 1);
    return result;
}

intptr_t rthb_tls_write(uintptr_t handle, const void *buf, size_t len) {
    SSL *s = lookup(handle);
    if (!s) return -3;
    ERR_clear_error();
    size_t n;
    int rc = SSL_write_ex(s, buf, len, &n);
    if (!rc) return failure(s, rc, false);
    return (intptr_t)n;
}

void rthb_tls_free(uintptr_t handle, bool clean) {
    SSL *s = lookup(handle);
    if (!s) return;
    slots[handle - 1] = NULL;
    if (--active == 0) {
        OPENSSL_free(slots);
        slots = NULL;
        capacity = 0;
    }
    if (clean && SSL_is_init_finished(s)) {
        int rc = SSL_shutdown(s);
        if (resume && rc >= 0 && SSL_get_verify_result(s) == X509_V_OK)
            remember_session(s);
    }
    SSL_free(s);
}
