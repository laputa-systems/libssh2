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
    (*ctx)->private_key = NULL;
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
    if(ctx) {
        libssh2_graviola_ed25519_key_free(ctx->private_key);
        ssh2_explicit_zero(ctx, sizeof(*ctx));
        SSH2_FREE(session, ctx);
    }
}

static int graviola_openssh_ed25519(LIBSSH2_SESSION *session,
                                    const char *filename, const char *blob,
                                    size_t blob_len, const char *passphrase,
                                    libssh2_graviola_ed25519_key **key)
{
    struct string_buf *decrypted = NULL;
    unsigned char *public_key, *private_key, *comment;
    size_t public_len, private_len, comment_len;
    unsigned char derived[32];
    unsigned int padding = 1;
    int rc;

    *key = NULL;
    rc = ssh2_openssh_pem_parse(session, filename, blob, blob_len,
                                passphrase, &decrypted);
    if(rc)
        return rc;
    rc = LIBSSH2_ERROR_KEYFILE_AUTH_FAILED;
    if(ssh2_match_string(decrypted, "ssh-ed25519") ||
       ssh2_get_string(decrypted, &public_key, &public_len) ||
       public_len != 32 ||
       ssh2_get_string(decrypted, &private_key, &private_len) ||
       private_len != 64 ||
       ssh2_get_string(decrypted, &comment, &comment_len))
        goto out;
    (void)comment;
    (void)comment_len;
    while(decrypted->dataptr < decrypted->data + decrypted->len) {
        if(*decrypted->dataptr++ != padding++)
            goto out;
    }
    *key = libssh2_graviola_ed25519_from_seed(private_key);
    if(!*key || !libssh2_graviola_ed25519_public(*key, derived) ||
       memcmp(derived, public_key, sizeof(derived)) ||
       memcmp(derived, private_key + 32, sizeof(derived)))
        goto out;
    rc = 0;
out:
    if(rc) {
        libssh2_graviola_ed25519_key_free(*key);
        *key = NULL;
        ssh2_err(session, rc, "Invalid Ed25519 private key");
    }
    ssh2_explicit_zero(derived, sizeof(derived));
    ssh2_zero_free(session, decrypted->data, decrypted->len + 1);
    decrypted->data = NULL;
    ssh2_string_buf_free(session, decrypted);
    return rc;
}

int ssh2_ed25519_new_priv(ssh2_ed25519_ctx **ctx, LIBSSH2_SESSION *session,
                          const char *filename, const char *blob,
                          size_t blob_len, const char *passphrase)
{
    unsigned char *der = NULL;
    size_t der_len = 0;
    libssh2_graviola_ed25519_key *key = NULL;
    int rc;

    if(!ctx || !session)
        return LIBSSH2_ERROR_BAD_USE;
    *ctx = NULL;
    rc = ssh2_pem_parse(session, "-----BEGIN PRIVATE KEY-----",
                        "-----END PRIVATE KEY-----", filename, blob, blob_len,
                        passphrase, &der, &der_len, NULL);
    if(!rc && der) {
        key = libssh2_graviola_ed25519_from_pkcs8(der, der_len);
        ssh2_zero_free(session, der, der_len);
        if(!key)
            return ssh2_err(session, LIBSSH2_ERROR_KEYFILE_AUTH_FAILED,
                            "Invalid Ed25519 PKCS#8 private key");
    }
    else {
        rc = graviola_openssh_ed25519(session, filename, blob, blob_len,
                                      passphrase, &key);
        if(rc)
            return rc;
    }
    *ctx = SSH2_CALLOC(session, sizeof(**ctx));
    if(!*ctx) {
        libssh2_graviola_ed25519_key_free(key);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate Ed25519 key");
    }
    (*ctx)->private_key = key;
    if(!libssh2_graviola_ed25519_public(key, (*ctx)->public_key)) {
        ssh2_ed25519_free(*ctx, session);
        *ctx = NULL;
        return ssh2_err(session, LIBSSH2_ERROR_KEYFILE_AUTH_FAILED,
                        "Unable to derive Ed25519 public key");
    }
    return 0;
}

int ssh2_ed25519_sign(ssh2_ed25519_ctx *ctx, LIBSSH2_SESSION *session,
                      uint8_t **sig, size_t *sig_len,
                      const uint8_t *message, size_t message_len)
{
    unsigned char *output;
    if(!sig || !sig_len)
        return -1;
    *sig = NULL;
    *sig_len = 0;
    if(!ctx || !ctx->private_key)
        return -1;
    output = SSH2_ALLOC(session, SSH2_ED25519_SIG_LEN);
    if(!output)
        return -1;
    if(!libssh2_graviola_ed25519_sign(ctx->private_key, message,
                                       message_len, output)) {
        SSH2_FREE(session, output);
        return -1;
    }
    *sig = output;
    *sig_len = SSH2_ED25519_SIG_LEN;
    return 0;
}

static int graviola_pem_ctr_init(LIBSSH2_SESSION *session,
                                 const struct crypt_method *method,
                                 unsigned char *iv, int *free_iv,
                                 unsigned char *secret, int *free_secret,
                                 int encrypt, int privkeyfile, void **abstract)
{
    (void)session;
    (void)method;
    (void)encrypt;
    if(!privkeyfile)
        return -1;
    *abstract = libssh2_graviola_aes256ctr_new(secret, iv);
    if(!*abstract)
        return -1;
    *free_iv = 1;
    *free_secret = 1;
    return 0;
}

static int graviola_pem_ctr_crypt(LIBSSH2_SESSION *session, unsigned int seqno,
                                  unsigned char *block, size_t size,
                                  void **abstract, int firstlast)
{
    (void)session;
    (void)seqno;
    (void)firstlast;
    return libssh2_graviola_aes256ctr_apply(*abstract, block, size) ? 0 : -1;
}

static int graviola_pem_ctr_dtor(LIBSSH2_SESSION *session, void **abstract)
{
    (void)session;
    libssh2_graviola_aes256ctr_free(*abstract);
    *abstract = NULL;
    return 0;
}

const struct crypt_method *ssh2_graviola_pem_aes256ctr(void)
{
    static const struct crypt_method method = {
        "aes256-ctr", "", 16, 16, 32, 0, 0,
        &graviola_pem_ctr_init, NULL, &graviola_pem_ctr_crypt,
        &graviola_pem_ctr_dtor, 0
    };
    return &method;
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
    static const char name[] = "ssh-ed25519";
    ssh2_ed25519_ctx *ctx = NULL;
    unsigned char *data, *p;
    char *method_name;
    size_t len = 4 + sizeof(name) - 1 + 4 + 32;
    int rc;
    if(!method || !pubkey || !pubkey_len)
        return LIBSSH2_ERROR_BAD_USE;
    *method = NULL;
    *pubkey = NULL;
    *pubkey_len = 0;
    rc = ssh2_ed25519_new_priv(&ctx, session, filename, blob, blob_len,
                                passphrase);
    if(rc)
        return rc;
    method_name = SSH2_ALLOC(session, sizeof(name));
    data = SSH2_ALLOC(session, len);
    if(!method_name || !data) {
        if(method_name)
            SSH2_FREE(session, method_name);
        if(data)
            SSH2_FREE(session, data);
        ssh2_ed25519_free(ctx, session);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate Ed25519 public key");
    }
    memcpy(method_name, name, sizeof(name));
    p = data;
    ssh2_store_str(&p, name, sizeof(name) - 1);
    ssh2_store_str(&p, ctx->public_key, 32);
    ssh2_ed25519_free(ctx, session);
    *method = method_name;
    *pubkey = data;
    *pubkey_len = len;
    return 0;
}

#endif
