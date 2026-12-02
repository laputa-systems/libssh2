#include "libssh2.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct sockaddr_in address = {0};
    struct libssh2_knownhost *match = NULL;
    LIBSSH2_KNOWNHOSTS *known = NULL;
    LIBSSH2_SESSION *session = NULL;
    const char *hostkey, *passphrase;
    char *private_key = NULL;
    size_t key_len, private_len = 0;
    int key_type, port, fd = -1, status = 1, rc;

    if(argc != 6)
        return 2;
    port = atoi(argv[1]);
    passphrase = strcmp(argv[5], "-") ? argv[5] : NULL;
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
    if(!strcmp(argv[4], "memory")) {
        FILE *file = fopen(argv[3], "rb");
        long length;
        if(!file)
            goto done;
        if(fseek(file, 0, SEEK_END) || (length = ftell(file)) < 0 ||
           fseek(file, 0, SEEK_SET)) {
            fclose(file);
            goto done;
        }
        private_len = (size_t)length;
        private_key = malloc(private_len ? private_len : 1);
        if(!private_key || fread(private_key, 1, private_len, file) != private_len) {
            fclose(file);
            goto done;
        }
        fclose(file);
        rc = libssh2_userauth_publickey_frommemory(session, "root", 4, NULL, 0,
                                                   private_key, private_len,
                                                   passphrase);
    }
    else if(!strcmp(argv[4], "file"))
        rc = libssh2_userauth_publickey_fromfile_ex(session, "root", 4, NULL,
                                                    argv[3], passphrase);
    else
        goto done;
    if(rc) {
        char *message = NULL;
        int message_len = 0;
        libssh2_session_last_error(session, &message, &message_len, 0);
        if(message && message_len > 0)
            fprintf(stderr, "authentication failed: %.*s\n", message_len, message);
        status = 4;
        goto done;
    }
    status = 0;
done:
    if(private_key) {
        volatile char *p = private_key;
        size_t i;
        for(i = 0; i < private_len; i++)
            p[i] = 0;
        free(private_key);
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
