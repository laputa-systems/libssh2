#include "libssh2_priv.h"

extern void libssh2_graviola_test_hash_panic(unsigned int skip);

int main(void)
{
    static const unsigned char data[] = { 1, 2, 3 };
    unsigned char digest[32];
    ssh2_hash_ctx ctx;
    int ok = ssh2_hash_init(&ctx, SSH2_SHA256_ALG);
    if(!ok)
        return 1;
    libssh2_graviola_test_hash_panic(0);
    ok &= ssh2_hash_update(&ctx, data, sizeof(data));
    ok &= ssh2_hash_final(&ctx, digest, sizeof(digest));
    return ok ? 1 : 0;
}
