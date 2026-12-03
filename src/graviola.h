#ifndef LIBSSH2_GRAVIOLA_H
#define LIBSSH2_GRAVIOLA_H

#include "../graviola-bridge/graviola_bridge.h"

#define SSH2_CRYPTO_ENGINE libssh2_graviola
#define SSH2_CRYPTO_ENGINE_NAME "Graviola"
#define LIBSSH2_MD5 0
#define LIBSSH2_HMAC_RIPEMD 0
#define LIBSSH2_HMAC_SHA256 1
#define LIBSSH2_HMAC_SHA512 0
#define LIBSSH2_AES_CBC 0
#define LIBSSH2_AES_CTR 0
#define LIBSSH2_AES_GCM 0
#define LIBSSH2_BLOWFISH 0
#define LIBSSH2_RC4 0
#define LIBSSH2_CAST 0
#define LIBSSH2_3DES 0
#define LIBSSH2_RSA 0
#define LIBSSH2_RSA_SHA1 0
#define LIBSSH2_RSA_SHA2 0
#define LIBSSH2_DSA 0
#define LIBSSH2_ECDSA 0
#define LIBSSH2_ED25519 1
#define LIBSSH2_MLKEM 0
#ifdef LIBSSH2_HMAC_SHA1_ENABLE
#error "Graviola backend does not support SHA-1 transport MACs"
#endif

#include "crypto_config.h"

#define ssh2_hash_ctx libssh2_graviola_hash *
#define ssh2_hash_alg uint32_t
#define SSH2_SHA1_ALG 1
#define SSH2_SHA256_ALG 256
#define SSH2_SHA384_ALG 384
#define SSH2_SHA512_ALG 512
#define ssh2_hmac_ctx libssh2_graviola_hmac_ctx *

struct graviola_ed25519_ctx {
    unsigned char public_key[32];
    libssh2_graviola_ed25519_key *private_key;
};
#define ssh2_ed25519_ctx struct graviola_ed25519_ctx

struct crypt_method;
const struct crypt_method *ssh2_graviola_pem_aes256ctr(void);

struct graviola_bn { unsigned char data[32]; size_t len; };
#define ssh2_bn struct graviola_bn
#define ssh2_bn_bytes(bn) ((bn)->len)
struct graviola_dh_ctx { int unused; };
#define ssh2_dh_ctx struct graviola_dh_ctx

#define ssh2_cipher_ctx int
#define SSH2_CIPHER_T(algo) int algo
#define ssh2_cipher_chacha20 0

#define SSH2_DH_GEX_MINGROUP 2048
#define SSH2_DH_GEX_OPTGROUP 4096
#define SSH2_DH_GEX_MAXGROUP 8192
#define SSH2_DH_MAX_MODULUS_BITS 16384

#endif
