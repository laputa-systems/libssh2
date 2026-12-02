#include "libssh2_priv.h"
#include "misc.h"

#include <stdlib.h>
#include <string.h>

#if defined(LIBSSH2_GRAVIOLA)
LIBSSH2_API int libssh2_graviola_backend(void) { return 1; }
void ssh2_crypto_init(void) {}
void ssh2_crypto_exit(void) {}

int ssh2_random(unsigned char *buf, size_t len)
{
    return libssh2_graviola_random(buf, len) ? 0 : -1;
}

int ssh2_hash_init(ssh2_hash_ctx *ctx, ssh2_hash_alg alg)
{
    *ctx = libssh2_graviola_hash_new(alg);
    return *ctx != NULL;
}

int ssh2_hash_update(ssh2_hash_ctx *ctx, const void *input, size_t len)
{
    return libssh2_graviola_hash_update(*ctx, input, len);
}

int ssh2_hash_final(ssh2_hash_ctx *ctx, void *digest, size_t len)
{
    int ok = libssh2_graviola_hash_finish(*ctx, digest, len);
    *ctx = NULL;
    return ok;
}

int ssh2_hmac_ctx_init(ssh2_hmac_ctx *ctx)
{
    *ctx = NULL;
    return 1;
}

int ssh2_hmac_init(ssh2_hmac_ctx *ctx, ssh2_hmac_alg alg,
                   void *key, size_t len)
{
    *ctx = libssh2_graviola_hmac_new(alg, key, len);
    return *ctx != NULL;
}

int ssh2_hmac_update(ssh2_hmac_ctx *ctx, const void *input, size_t len)
{
    return libssh2_graviola_hmac_update(*ctx, input, len);
}

int ssh2_hmac_final(ssh2_hmac_ctx *ctx, void *mac, size_t len)
{
    return libssh2_graviola_hmac_finish(*ctx, mac, len);
}

void ssh2_hmac_cleanup(ssh2_hmac_ctx *ctx)
{
    libssh2_graviola_hmac_free(*ctx);
    *ctx = NULL;
}

ssh2_bn *ssh2_bn_init(void)
{
    return calloc(1, sizeof(ssh2_bn));
}

void ssh2_bn_free(ssh2_bn *bn)
{
    if(bn) {
        ssh2_explicit_zero(bn, sizeof(*bn));
        free(bn);
    }
}

int ssh2_bn_from_bin(ssh2_bn **bn, const unsigned char *data, size_t len)
{
    while(len && !*data) {
        data++;
        len--;
    }
    if(len > sizeof((*bn)->data))
        return -1;
    if(!*bn && !(*bn = ssh2_bn_init()))
        return -1;
    ssh2_explicit_zero((*bn)->data, sizeof((*bn)->data));
    memcpy((*bn)->data, data, len);
    (*bn)->len = len;
    return 0;
}

size_t ssh2_bn_bits(const ssh2_bn *bn)
{
    unsigned char first;
    size_t bits;
    if(!bn->len)
        return 0;
    first = bn->data[0];
    bits = (bn->len - 1) * 8;
    while(first) {
        bits++;
        first >>= 1;
    }
    return bits;
}

int ssh2_bn_to_bin(const ssh2_bn *bn, unsigned char *out)
{
    memcpy(out, bn->data, bn->len);
    return 0;
}

int ssh2_curve25519_new(LIBSSH2_SESSION *session, uint8_t **pub,
                        uint8_t **priv)
{
    unsigned char *p = NULL, *q = NULL;
    int rc = -1;
    if(!pub || !priv)
        return -1;
    p = SSH2_ALLOC(session, 32);
    q = SSH2_ALLOC(session, 32);
    if(p && q && libssh2_graviola_random(p, 32) &&
       libssh2_graviola_x25519_public(p, q)) {
        *priv = p;
        *pub = q;
        return 0;
    }
    if(p) {
        ssh2_explicit_zero(p, 32);
        SSH2_FREE(session, p);
    }
    if(q)
        SSH2_FREE(session, q);
    return rc;
}

int ssh2_curve25519_gen_k(ssh2_bn **k, uint8_t private_key[32],
                          uint8_t server_public_key[32])
{
    unsigned char secret[32];
    int rc = -1;
    if(k && *k && libssh2_graviola_x25519_shared(private_key,
                                                  server_public_key, secret))
        rc = ssh2_bn_from_bin(k, secret, sizeof(secret));
    ssh2_explicit_zero(secret, sizeof(secret));
    return rc;
}

int ssh2_ed25519_new_public(ssh2_ed25519_ctx **ctx, LIBSSH2_SESSION *session,
                            const unsigned char *key, size_t len)
{
    if(!ctx || !key || len != 32)
        return -1;
    *ctx = SSH2_ALLOC(session, sizeof(**ctx));
    if(!*ctx)
        return -1;
    memcpy((*ctx)->public_key, key, 32);
    return 0;
}

int ssh2_ed25519_verify(ssh2_ed25519_ctx *ctx, LIBSSH2_SESSION *session,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *message, size_t message_len)
{
    (void)session;
    if(!ctx || sig_len != 64)
        return -1;
    return libssh2_graviola_ed25519_verify(ctx->public_key, sig, message,
                                           message_len) ? 0 : -1;
}

void ssh2_ed25519_free(ssh2_ed25519_ctx *ctx, LIBSSH2_SESSION *session)
{
    if(ctx)
        SSH2_FREE(session, ctx);
}

int ssh2_ed25519_new_priv(ssh2_ed25519_ctx **ctx, LIBSSH2_SESSION *session,
                          const char *filename, const char *blob,
                          size_t blob_len, const char *passphrase)
{
    (void)ctx; (void)session; (void)filename; (void)blob;
    (void)blob_len; (void)passphrase;
    return -1;
}

int ssh2_ed25519_sign(ssh2_ed25519_ctx *ctx, LIBSSH2_SESSION *session,
                      uint8_t **sig, size_t *sig_len,
                      const uint8_t *message, size_t message_len)
{
    (void)ctx; (void)session; (void)sig; (void)sig_len;
    (void)message; (void)message_len;
    return -1;
}

int ssh2_cipher_init(ssh2_cipher_ctx *ctx, SSH2_CIPHER_T(algo),
                     unsigned char *iv, unsigned char *secret, int encrypt)
{
    (void)ctx; (void)algo; (void)iv; (void)secret; (void)encrypt;
    return -1;
}

int ssh2_cipher_crypt(ssh2_cipher_ctx *ctx, SSH2_CIPHER_T(algo),
                      int encrypt, unsigned char *block, size_t size,
                      int firstlast)
{
    (void)ctx; (void)algo; (void)encrypt; (void)block;
    (void)size; (void)firstlast;
    return -1;
}

void ssh2_cipher_dtor(ssh2_cipher_ctx *ctx)
{
    (void)ctx;
}

int ssh2_pub_privkey(LIBSSH2_SESSION *session, char **method,
                     unsigned char **pubkey, size_t *pubkey_len,
                     const char *filename, const char *blob, size_t blob_len,
                     const char *passphrase)
{
    (void)session; (void)method; (void)pubkey; (void)pubkey_len;
    (void)filename; (void)blob; (void)blob_len; (void)passphrase;
    return -1;
}

#endif
