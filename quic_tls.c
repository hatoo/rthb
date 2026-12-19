// OpenSSL external TLS record callbacks and packet protection primitives.
// No UDP, QUIC framing, packet numbers or stream state live in this file.
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>

extern SSL *verified_client(void);
typedef unsigned char byte;
struct keys {
    EVP_CIPHER_CTX *aead, *hp;
    byte iv[12], secret[32];
};
struct handshake {
    byte params[512], peer[4096], input[65536], output[4096];
    size_t peer_len, received, consumed, written;
    unsigned read_level, write_level, input_level;
};
struct client {
    SSL *ssl;
    struct handshake *hs;
    struct keys keys[3][2], previous, next[2];
};
static _Thread_local struct client **table;
static _Thread_local size_t capacity, live;
static atomic_flag reported = ATOMIC_FLAG_INIT;

static struct client *lookup(size_t id) {
    return id < capacity ? table[id] : NULL;
}

static int expand(const byte *secret, const char *label, byte *out, size_t n) {
    byte info[64] = {0, (byte)n};
    size_t len = strlen(label);
    info[2] = (byte)len;
    memcpy(info + 3, label, len);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    int ok = ctx && EVP_PKEY_derive_init(ctx) > 0
        && EVP_PKEY_CTX_set_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) > 0
        && EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0
        && EVP_PKEY_CTX_set1_hkdf_key(ctx, secret, 32) > 0
        && EVP_PKEY_CTX_add1_hkdf_info(ctx, info, len + 4) > 0
        && EVP_PKEY_derive(ctx, out, &n) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int install(struct keys *k, int tx, const byte *secret) {
    byte key[16], hp[16];
    if (k->hp || k->aead) return 0;
    k->hp = EVP_CIPHER_CTX_new();
    k->aead = EVP_CIPHER_CTX_new();
    int ok = k->hp && k->aead
        && expand(secret, "tls13 quic key", key, sizeof key)
        && expand(secret, "tls13 quic hp", hp, sizeof hp)
        && expand(secret, "tls13 quic iv", k->iv, sizeof k->iv)
        && EVP_EncryptInit_ex(k->hp, EVP_aes_128_ecb(), NULL, hp, NULL)
        && EVP_CipherInit_ex(k->aead, EVP_aes_128_gcm(), NULL, key, k->iv, tx);
    if (ok) memcpy(k->secret, secret, sizeof k->secret);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(hp, sizeof hp);
    return ok;
}

static int initial(struct client *c, const byte *cid, size_t len) {
    static const byte salt[] = {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
        0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a};
    byte prk[32], secret[32];
    int ok = HMAC(EVP_sha256(), salt, sizeof salt, cid, len, prk, NULL)
        && expand(prk, "tls13 server in", secret, 32) && install(&c->keys[0][0], 0, secret)
        && expand(prk, "tls13 client in", secret, 32) && install(&c->keys[0][1], 1, secret);
    OPENSSL_cleanse(prk, sizeof prk);
    OPENSSL_cleanse(secret, sizeof secret);
    return ok;
}

static int emit(SSL *s, const byte *buf, size_t len, size_t *used, void *arg) {
    (void)s;
    struct handshake *h = ((struct client *)arg)->hs;
    if (h->write_level != h->input_level || len > sizeof h->output - h->written) return 0;
    memcpy(h->output + h->written, buf, len);
    h->written += len;
    *used = len;
    return 1;
}

static int receive(SSL *s, const byte **buf, size_t *len, void *arg) {
    (void)s;
    struct handshake *h = ((struct client *)arg)->hs;
    *buf = h->input + h->consumed;
    *len = h->received - h->consumed;
    if (*len && h->read_level != h->input_level) return 0;
    return 1;
}

static int release(SSL *s, size_t len, void *arg) {
    (void)s;
    struct handshake *h = ((struct client *)arg)->hs;
    if (len > h->received - h->consumed) return 0;
    h->consumed += len;
    return 1;
}

static int secret_cb(SSL *s, uint32_t level, int tx, const byte *secret, size_t n, void *arg) {
    (void)s;
    struct client *c = arg;
    if (level < 2 || level > 3 || n != 32 || (tx != 0 && tx != 1)) return 0;
    if (tx) c->hs->write_level = level - 1;
    else c->hs->read_level = level - 1;
    return install(&c->keys[level - 1][tx], tx, secret);
}

static int peer_params(SSL *s, const byte *buf, size_t len, void *arg) {
    (void)s;
    struct handshake *h = ((struct client *)arg)->hs;
    if (len > sizeof h->peer) return 0;
    memcpy(h->peer, buf, len);
    h->peer_len = len;
    return 1;
}

static int alert(SSL *s, byte code, void *arg) {
    (void)s; (void)code; (void)arg;
    return 1;
}

#define CB(which, fn) {OSSL_FUNC_SSL_QUIC_TLS_##which, (void (*)(void))fn}
static const OSSL_DISPATCH callbacks[] = {
    CB(CRYPTO_SEND, emit), CB(CRYPTO_RECV_RCD, receive), CB(CRYPTO_RELEASE_RCD, release),
    CB(YIELD_SECRET, secret_cb), CB(GOT_TRANSPORT_PARAMS, peer_params), CB(ALERT, alert),
    {0, NULL}
};

static void destroy(struct client *c) {
    SSL_free(c->ssl);
    OPENSSL_free(c->hs);
    for (int i = 0; i < 3; i++) for (int j = 0; j < 2; j++) {
        EVP_CIPHER_CTX_free(c->keys[i][j].aead);
        EVP_CIPHER_CTX_free(c->keys[i][j].hp);
    }
    EVP_CIPHER_CTX_free(c->previous.aead);
    for (int tx = 0; tx < 2; tx++) {
        EVP_CIPHER_CTX_free(c->next[tx].aead);
        EVP_CIPHER_CTX_free(c->next[tx].hp);
    }
    OPENSSL_clear_free(c, sizeof *c);
}

bool qt_random(byte *dst, size_t len) {
    return len <= 64 && RAND_bytes(dst, len) == 1;
}

bool qt_new(uint32_t id, const byte *cid, size_t len, const byte *params, size_t n) {
    if (len > 20 || n > 512) return false;
    if (id >= capacity) {
        size_t size = (size_t)id + 32;
        struct client **more = OPENSSL_realloc(table, size * sizeof *table);
        if (!more) return false;
        memset(more + capacity, 0, (size - capacity) * sizeof *table);
        table = more;
        capacity = size;
    }
    if (table[id]) return false;
    struct client *c = OPENSSL_zalloc(sizeof *c);
    if (!c) return false;
    c->hs = OPENSSL_zalloc(sizeof *c->hs);
    c->ssl = verified_client();
    if (!c->hs || !c->ssl) goto fail;
    memcpy(c->hs->params, params, n);
    SSL_set_connect_state(c->ssl);
    if (!initial(c, cid, len)
        || !SSL_set_ciphersuites(c->ssl, "TLS_AES_128_GCM_SHA256")
        || !SSL_set1_groups_list(c->ssl, "X25519:P-256")
        || SSL_set_alpn_protos(c->ssl, (const byte *)"\002h3", 3)
        || !SSL_set_quic_tls_cbs(c->ssl, callbacks, c)
        || !SSL_set_quic_tls_transport_params(c->ssl, c->hs->params, n)) goto fail;
    table[id] = c;
    live++;
    return true;
fail:
    destroy(c);
    return false;
}

void qt_free(uint32_t id) {
    struct client *c = lookup(id);
    if (!c) return;
    table[id] = NULL;
    destroy(c);
    if (!--live) {
        OPENSSL_free(table);
        table = NULL;
        capacity = 0;
    }
}

// Output consists of TLS handshake bytes. Peer parameters follow the
// handshake output once authenticated. The lengths are returned separately.
int qt_handshake(uint32_t id, unsigned level, const byte *src, size_t n,
                 byte *dst, size_t cap, size_t *written, size_t *params_len) {
    struct client *c = lookup(id);
    if (!c || !c->hs) return -1;
    struct handshake *h = c->hs;
    if (level != h->read_level || n > sizeof h->input - h->received) return -1;
    h->input_level = level;
    if (n) memcpy(h->input + h->received, src, n);
    h->received += n;
    h->written = 0;
    ERR_clear_error();
    int rc = SSL_do_handshake(c->ssl);
    if (rc != 1 && SSL_get_error(c->ssl, rc) != SSL_ERROR_WANT_READ) {
        if (!atomic_flag_test_and_set(&reported)) {
            fprintf(stderr, "QUIC TLS: handshake failed\n");
            ERR_print_errors_fp(stderr);
        }
        return -1;
    }
    *written = h->written;
    *params_len = rc == 1 ? h->peer_len : 0;
    if (*written + *params_len > cap) return -1;
    memcpy(dst, h->output, *written);
    if (rc != 1) return h->read_level;
    const byte *alpn;
    unsigned len;
    SSL_get0_alpn_selected(c->ssl, &alpn, &len);
    if (len != 2 || memcmp(alpn, "h3", 2) || SSL_get_verify_result(c->ssl) != X509_V_OK) return -1;
    memcpy(dst + *written, h->peer, *params_len);
    SSL_free(c->ssl);
    c->ssl = NULL;
    OPENSSL_free(c->hs);
    c->hs = NULL;
    return 2;
}

bool qt_mask(uint32_t id, unsigned level, bool tx, const byte *sample, size_t n,
             byte *out, size_t cap) {
    struct client *c = lookup(id);
    if (!c || level > 2 || n < 16 || cap < 16) return false;
    EVP_CIPHER_CTX *hp = c->keys[level][tx].hp;
    int len;
    return hp && EVP_EncryptUpdate(hp, out, &len, sample, 16) && len == 16;
}

// Prepare candidate AEAD keys once, including for unauthenticated packets.
// RFC 9001 section 6 keeps header protection unchanged across key phases.
static int prepare(struct client *c) {
    for (int tx = 0; tx < 2; tx++) {
        struct keys *next = &c->next[tx];
        if (next->aead) continue;
        byte secret[32];
        int ok = expand(c->keys[2][tx].secret, "tls13 quic ku", secret, sizeof secret)
            && install(next, tx, secret);
        OPENSSL_cleanse(secret, sizeof secret);
        EVP_CIPHER_CTX_free(next->hp);
        next->hp = NULL;
        if (!ok) {
            EVP_CIPHER_CTX_free(next->aead);
            next->aead = NULL;
            return 0;
        }
    }
    return 1;
}

static void rotate(struct client *c) {
    EVP_CIPHER_CTX_free(c->previous.aead);
    c->previous = c->keys[2][0];
    c->previous.hp = NULL;
    EVP_CIPHER_CTX_free(c->keys[2][1].aead);
    for (int tx = 0; tx < 2; tx++) {
        c->next[tx].hp = c->keys[2][tx].hp;
        c->keys[2][tx] = c->next[tx];
    }
    OPENSSL_cleanse(c->next, sizeof c->next);
}

bool qt_aead(uint32_t id, unsigned level, bool tx, int generation, uint64_t pn,
             byte *packet, size_t size, size_t head) {
    struct client *c = lookup(id);
    if (!c || level > 2 || size > 65535 || size < 16 || head > size - 16) return false;
    struct keys *k = &c->keys[level][tx];
    if (generation) {
        if (tx || level != 2 || c->hs) return false;
        if (generation > 0 && !prepare(c)) return false;
        k = generation < 0 ? &c->previous : &c->next[0];
    }
    EVP_CIPHER_CTX *ctx = k->aead;
    byte nonce[12], tail[16];
    memcpy(nonce, k->iv, sizeof nonce);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= pn >> (8 * i);
    int len, body = size - head - 16;
    byte *tag = packet + size - 16;
    int ok = ctx && EVP_CipherInit_ex(ctx, NULL, NULL, NULL, nonce, tx)
        && EVP_CipherUpdate(ctx, NULL, &len, packet, head)
        && EVP_CipherUpdate(ctx, packet + head, &len, packet + head, body) && len == body
        && (tx || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag))
        && EVP_CipherFinal_ex(ctx, tail, &len) && len == 0
        && (!tx || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
    if (ok && generation > 0) rotate(c);
    return ok;
}

// RFC 9001 section 5.8. Authenticate the Retry pseudo-packet before
// deriving the replacement Initial keys. Keep the TLS transcript intact.
bool qt_retry(uint32_t id, const byte *pseudo, size_t len, const byte *cid, size_t n) {
    static const byte key[] = {0xbe,0x0c,0x69,0x0b,0x9f,0x66,0x57,0x5a,
        0x1d,0x76,0x6b,0x54,0xe3,0x68,0xc8,0x4e};
    static const byte nonce[] = {0x46,0x15,0x99,0xd3,0x5d,0x63,0x2b,0xf2,0x23,0x98,0x25,0xbb};
    struct client *c = lookup(id);
    if (!c || !c->hs || len < 16 || len > 65535 || n > 20) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    byte tail[16];
    int written;
    int ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, nonce)
        && EVP_DecryptUpdate(ctx, NULL, &written, pseudo, len - 16)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(pseudo + len - 16))
        && EVP_DecryptFinal_ex(ctx, tail, &written);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return false;
    struct client temp = {0};
    int installed = initial(&temp, cid, n);
    for (int tx = 0; tx < 2; tx++) {
        struct keys *old = installed ? &c->keys[0][tx] : &temp.keys[0][tx];
        EVP_CIPHER_CTX_free(old->hp);
        EVP_CIPHER_CTX_free(old->aead);
        if (installed) c->keys[0][tx] = temp.keys[0][tx];
    }
    return installed;
}
