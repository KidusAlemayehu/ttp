#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <port> <ca_file> <payload>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    const char *ca_file = argv[2];
    const char *payload = argv[3];

    OPENSSL_init_ssl(0, NULL);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 1;
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) return 1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 1;

    SSL *ssl = SSL_new(ctx);
    SSL_set1_host(ssl, "localhost");
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) return 1;

    if (SSL_write(ssl, payload, (int)strlen(payload)) <= 0) return 1;
    /* Half-close: send TLS close_notify while keeping read side open */
    SSL_shutdown(ssl);

    char buf[1024];
    int total = 0;
    while (total < (int)sizeof(buf) - 1) {
        int n = SSL_read(ssl, buf + total, (int)(sizeof(buf) - 1 - (size_t)total));
        if (n <= 0) break;
        total += n;
    }
    buf[total] = '\0';
    printf("%s", buf);

    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
