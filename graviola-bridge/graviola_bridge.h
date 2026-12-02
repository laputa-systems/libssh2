#ifndef LIBSSH2_GRAVIOLA_BRIDGE_H
#define LIBSSH2_GRAVIOLA_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

typedef struct libssh2_graviola_ssh_cipher libssh2_graviola_ssh_cipher;
typedef struct libssh2_graviola_ed25519_key libssh2_graviola_ed25519_key;
typedef struct libssh2_graviola_aes256ctr libssh2_graviola_aes256ctr;
libssh2_graviola_aes256ctr *libssh2_graviola_aes256ctr_new(const uint8_t key[32], const uint8_t iv[16]);
int libssh2_graviola_aes256ctr_apply(libssh2_graviola_aes256ctr *ctx, uint8_t *data, size_t len);
void libssh2_graviola_aes256ctr_free(libssh2_graviola_aes256ctr *ctx);
libssh2_graviola_ed25519_key *libssh2_graviola_ed25519_from_seed(const uint8_t seed[32]);
libssh2_graviola_ed25519_key *libssh2_graviola_ed25519_from_pkcs8(const uint8_t *der, size_t len);
int libssh2_graviola_ed25519_public(const libssh2_graviola_ed25519_key *key, uint8_t out[32]);
int libssh2_graviola_ed25519_sign(const libssh2_graviola_ed25519_key *key, const uint8_t *message, size_t len, uint8_t out[64]);
void libssh2_graviola_ed25519_key_free(libssh2_graviola_ed25519_key *key);
libssh2_graviola_ssh_cipher *libssh2_graviola_ssh_cipher_new(const uint8_t key[64]);
int libssh2_graviola_ssh_cipher_length(const libssh2_graviola_ssh_cipher *ctx, uint32_t seq, const uint8_t input[4], uint8_t out[4]);
int libssh2_graviola_ssh_cipher_packet(libssh2_graviola_ssh_cipher *ctx, uint32_t seq, uint8_t *packet, size_t len, int encrypt);
void libssh2_graviola_ssh_cipher_free(libssh2_graviola_ssh_cipher *ctx);
typedef struct libssh2_graviola_hash libssh2_graviola_hash;
libssh2_graviola_hash *libssh2_graviola_hash_new(uint32_t algorithm);
int libssh2_graviola_hash_update(libssh2_graviola_hash *ctx,
                                const uint8_t *data, size_t len);
/* Finishing consumes ctx, including on an output error. */
int libssh2_graviola_hash_finish(libssh2_graviola_hash *ctx,
                                uint8_t *out, size_t out_len);
void libssh2_graviola_hash_free(libssh2_graviola_hash *ctx);
typedef struct libssh2_graviola_hmac_ctx libssh2_graviola_hmac_ctx;
libssh2_graviola_hmac_ctx *libssh2_graviola_hmac_new(uint32_t algorithm, const uint8_t *key, size_t len);
int libssh2_graviola_hmac_update(libssh2_graviola_hmac_ctx *ctx, const uint8_t *data, size_t len);
int libssh2_graviola_hmac_finish(const libssh2_graviola_hmac_ctx *ctx, uint8_t *out, size_t len);
void libssh2_graviola_hmac_free(libssh2_graviola_hmac_ctx *ctx);
int libssh2_graviola_random(uint8_t *out, size_t len);
int libssh2_graviola_x25519_public(const uint8_t private_key[32], uint8_t out[32]);
int libssh2_graviola_x25519_shared(const uint8_t private_key[32],
                                   const uint8_t peer[32], uint8_t out[32]);
int libssh2_graviola_ed25519_verify(const uint8_t public_key[32],
                                    const uint8_t signature[64],
                                    const uint8_t *message, size_t message_len);

#endif
