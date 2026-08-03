#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SERVER_PORT 8050
#define SERVER_IP "127.0.0.1"

int main(void) {
    OPENSSL_init_ssl(0, NULL);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }

    const char *ca_file = getenv("TTP_CA_FILE");
    if (ca_file == NULL || ca_file[0] == '\0') {
        ca_file = "certs/server.crt";
    }
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
        fprintf(stderr, "Failed to load CA file: %s\n", ca_file);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }
    SSL_set1_host(ssl, "localhost");

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("Unable to create socket");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid server IP\n");
        close(server_fd);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    if (connect(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Unable to connect to server");
        close(server_fd);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    SSL_set_fd(ssl, server_fd);
    if (SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        close(server_fd);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    const char *message = "Hello, Server!";
    if (SSL_write(ssl, message, (int)strlen(message)) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(server_fd);
        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    char buffer[1024];
    int bytes_read = SSL_read(ssl, buffer, (int)(sizeof(buffer) - 1));
    if (bytes_read > 0) {
        buffer[bytes_read] = '\0';
        printf("Received data from server: %s\n", buffer);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(server_fd);
    SSL_CTX_free(ctx);
    return EXIT_SUCCESS;
}
