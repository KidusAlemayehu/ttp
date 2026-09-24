#ifndef SOCKET_UTILS_H
#define SOCKET_UTILS_H

int net_set_nonblocking(int fd);
int net_set_nodelay(int fd);
int net_get_socket_error(int fd);
int net_listen(const char *host, int port, int backlog, int reuseport);
int net_connect_nonblocking(const char *host, int port, int *in_progress);

#endif /* SOCKET_UTILS_H */
