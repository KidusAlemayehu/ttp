#include "rate_limiter.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

typedef struct {
    char ip_addr[INET6_ADDRSTRLEN];
    time_t window_start;
    time_t last_seen;
    size_t request_count;
    int occupied;
} rate_limit_entry_t;

static rate_limit_entry_t rate_table[RATE_LIMIT_CAPACITY];
static pthread_mutex_t rate_limiter_mutex = PTHREAD_MUTEX_INITIALIZER;
static size_t g_max_requests = 5;
static time_t g_window_sec = 60;

static uint64_t fnv1a_hash(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    while (*s != '\0') {
        h ^= (unsigned char)(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

int get_client_ip_addr(int client_fd, char *ip_addr, size_t ip_len) {
    if (ip_addr == NULL || ip_len == 0) {
        return -1;
    }
    ip_addr[0] = '\0';

    struct sockaddr_storage addr;
    socklen_t addr_len = sizeof(addr);
    memset(&addr, 0, sizeof(addr));

    if (getpeername(client_fd, (struct sockaddr *)&addr, &addr_len) != 0) {
        snprintf(ip_addr, ip_len, "unknown");
        return -1;
    }

    const void *src = NULL;
    if (addr.ss_family == AF_INET) {
        src = &((const struct sockaddr_in *)&addr)->sin_addr;
    } else if (addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&addr;
        src = &sin6->sin6_addr;
    } else {
        snprintf(ip_addr, ip_len, "unknown");
        return -1;
    }

    if (inet_ntop(addr.ss_family, src, ip_addr, (socklen_t)ip_len) == NULL) {
        snprintf(ip_addr, ip_len, "unknown");
        return -1;
    }

    return 0;
}

void rate_limiter_configure(size_t max_requests, time_t window_sec) {
    pthread_mutex_lock(&rate_limiter_mutex);
    g_max_requests = max_requests > 0 ? max_requests : 1;
    g_window_sec = window_sec > 0 ? window_sec : 1;
    pthread_mutex_unlock(&rate_limiter_mutex);
}

void rate_limiter_reset(void) {
    pthread_mutex_lock(&rate_limiter_mutex);
    memset(rate_table, 0, sizeof(rate_table));
    pthread_mutex_unlock(&rate_limiter_mutex);
}

static rate_limit_entry_t *find_or_evict_slot(const char *ip_addr, time_t now) {
    size_t start = (size_t)(fnv1a_hash(ip_addr) % RATE_LIMIT_CAPACITY);
    size_t first_reusable = SIZE_MAX;
    size_t oldest_idx = start;
    time_t oldest_seen = 0;

    for (size_t i = 0; i < RATE_LIMIT_CAPACITY; i++) {
        size_t idx = (start + i) % RATE_LIMIT_CAPACITY;
        rate_limit_entry_t *entry = &rate_table[idx];

        if (!entry->occupied) {
            size_t target = (first_reusable != SIZE_MAX) ? first_reusable : idx;
            rate_limit_entry_t *dst = &rate_table[target];
            memset(dst, 0, sizeof(*dst));
            snprintf(dst->ip_addr, sizeof(dst->ip_addr), "%s", ip_addr);
            dst->window_start = now;
            dst->last_seen = now;
            dst->occupied = 1;
            return dst;
        }

        if (strcmp(entry->ip_addr, ip_addr) == 0) {
            return entry;
        }

        if (first_reusable == SIZE_MAX && difftime(now, entry->window_start) >= (double)g_window_sec) {
            first_reusable = idx;
        }

        if (i == 0 || entry->last_seen < oldest_seen) {
            oldest_seen = entry->last_seen;
            oldest_idx = idx;
        }
    }

    size_t evict_idx = (first_reusable != SIZE_MAX) ? first_reusable : oldest_idx;
    rate_limit_entry_t *dst = &rate_table[evict_idx];
    memset(dst, 0, sizeof(*dst));
    snprintf(dst->ip_addr, sizeof(dst->ip_addr), "%s", ip_addr);
    dst->window_start = now;
    dst->last_seen = now;
    dst->occupied = 1;
    return dst;
}

int check_rate_limit_at(const char *ip_addr, time_t now) {
    if (ip_addr == NULL || ip_addr[0] == '\0') {
        return 0;
    }

    pthread_mutex_lock(&rate_limiter_mutex);
    rate_limit_entry_t *entry = find_or_evict_slot(ip_addr, now);

    if (difftime(now, entry->window_start) >= (double)g_window_sec) {
        entry->window_start = now;
        entry->request_count = 0;
    }

    entry->last_seen = now;
    if (entry->request_count >= g_max_requests) {
        pthread_mutex_unlock(&rate_limiter_mutex);
        return 0;
    }

    entry->request_count++;
    pthread_mutex_unlock(&rate_limiter_mutex);
    return 1;
}

int check_rate_limit(const char *ip_addr) {
    return check_rate_limit_at(ip_addr, time(NULL));
}
