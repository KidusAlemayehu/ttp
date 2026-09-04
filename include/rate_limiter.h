#ifndef RATE_LIMITER_H
#define RATE_LIMITER_H

#include <netinet/in.h>
#include <stddef.h>
#include <time.h>

#ifndef INET6_ADDRSTRLEN
#define INET6_ADDRSTRLEN 46
#endif

#define RATE_LIMIT_CAPACITY 4096

int get_client_ip_addr(int client_fd, char *ip_addr, size_t ip_len);
void rate_limiter_configure(size_t max_requests, time_t window_sec);
void rate_limiter_reset(void);
int check_rate_limit(const char *ip_addr);
int check_rate_limit_at(const char *ip_addr, time_t now);

#endif /* RATE_LIMITER_H */
