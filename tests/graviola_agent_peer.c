#include "libssh2.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct sockaddr_in address = {0};
    struct libssh2_knownhost *match = NULL;
    struct libssh2_agent_publickey *identity = NULL;
    LIBSSH2_KNOWNHOSTS *known = NULL;
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_AGENT *agent = NULL;
    const char *hostkey;
    size_t key_len;
    int key_type, port, fd = -1, status = 1;

    if(argc != 3)
        return 2;
    port = atoi(argv[1]);
    if(port < 1 || port > 65535 || libssh2_init(0))
        return 2;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof(address)))
        goto done;
    session = libssh2_session_init();
    if(!session)
        goto done;
    libssh2_session_set_timeout(session, 5000);
    if(libssh2_session_handshake(session, fd))
        goto done;
    known = libssh2_knownhost_init(session);
    if(!known || libssh2_knownhost_readfile(known, argv[2],
                                           LIBSSH2_KNOWNHOST_FILE_OPENSSH) < 0)
        goto done;
    hostkey = libssh2_session_hostkey(session, &key_len, &key_type);
    if(!hostkey || key_type != LIBSSH2_HOSTKEY_TYPE_ED25519 ||
       libssh2_knownhost_checkp(known, "127.0.0.1", port, hostkey, key_len,
          LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW |
          LIBSSH2_KNOWNHOST_KEY_ED25519, &match) != LIBSSH2_KNOWNHOST_CHECK_MATCH) {
        status = 3;
        goto done;
    }
    agent = libssh2_agent_init(session);
    if(!agent || libssh2_agent_connect(agent) || libssh2_agent_list_identities(agent) ||
       libssh2_agent_get_identity(agent, &identity, NULL) ||
       libssh2_agent_userauth(agent, "root", identity)) {
        status = 4;
        goto done;
    }
    status = 0;
done:
    if(agent) {
        libssh2_agent_disconnect(agent);
        libssh2_agent_free(agent);
    }
    if(known)
        libssh2_knownhost_free(known);
    if(session)
        libssh2_session_free(session);
    if(fd >= 0)
        close(fd);
    libssh2_exit();
    return status;
}
