#include "socket_utils.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "logger.h"

int net_set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    return 0;
}

int net_set_nodelay(int fd) {
    int opt = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
}

int net_get_socket_error(int fd) {
    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        return errno;
    }
    return err;
}

int net_listen(const char *host, int port, int backlog, int reuseport) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    const char *bind_host = (host != NULL && host[0] != '\0') ? host : NULL;
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(bind_host, port_str, &hints, &res);
    if (gai != 0) {
        log_error("getaddrinfo(%s:%s) failed: %s",
                  bind_host ? bind_host : "*", port_str, gai_strerror(gai));
        return -1;
    }

    int listen_fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }

        int opt = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
            close(fd);
            continue;
        }

#ifdef SO_REUSEPORT
        if (reuseport) {
            if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt)) != 0) {
                close(fd);
                continue;
            }
        }
#else
        (void)reuseport;
#endif

        if (rp->ai_family == AF_INET6) {
            int v6only = (bind_host != NULL && strcmp(bind_host, "::") == 0) ? 0 : 1;
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }

        if (net_set_nonblocking(fd) != 0) {
            close(fd);
            continue;
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) == 0 && listen(fd, backlog) == 0) {
            listen_fd = fd;
            break;
        }

        close(fd);
    }

    freeaddrinfo(res);
    if (listen_fd < 0) {
        log_error("Failed to bind/listen on %s:%s", bind_host ? bind_host : "*", port_str);
    }
    return listen_fd;
}

int net_connect_nonblocking(const char *host, int port, int *in_progress) {
    if (in_progress != NULL) {
        *in_progress = 0;
    }
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        log_error("getaddrinfo(%s:%s) failed: %s", host, port_str, gai_strerror(gai));
        return -1;
    }

    int sock_fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (net_set_nonblocking(fd) != 0) {
            close(fd);
            continue;
        }
        (void)net_set_nodelay(fd);

        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            sock_fd = fd;
            if (in_progress != NULL) {
                *in_progress = 0;
            }
            break;
        }
        if (errno == EINPROGRESS) {
            sock_fd = fd;
            if (in_progress != NULL) {
                *in_progress = 1;
            }
            break;
        }
        close(fd);
    }

    freeaddrinfo(res);
    return sock_fd;
}
