#include "libssh2_priv.h"
#include "mac.h"

#include <string.h>

static int mock_hash(LIBSSH2_SESSION *session, unsigned char *out,
                     uint32_t seqno, const unsigned char *packet,
                     size_t packet_len, const unsigned char *addtl,
                     size_t addtl_len, void **abstract)
{
    const unsigned char value[4] = { 1, 2, 3, 4 };
    (void)session; (void)seqno; (void)packet; (void)packet_len;
    (void)addtl; (void)addtl_len;
    memcpy(out, value, sizeof(value));
    return *(int *)*abstract;
}

int main(void)
{
    const unsigned char expected[4] = { 1, 2, 3, 4 };
    const struct mac_method method = { "mock", 4, 0, NULL, mock_hash, NULL, 0 };
    int failure = 1;
    void *state = &failure;
    int rc = ssh2_mac_verify(NULL, &method, 0, NULL, 0, NULL, 0, &state, expected);
    if(rc != LIBSSH2_ERROR_MAC_FAILURE)
        return 1;
    failure = 0;
    rc = ssh2_mac_verify(NULL, &method, 0, NULL, 0, NULL, 0, &state, expected);
    return rc != 0;
}
