#include "proxy.h"

#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "buffer.h"
#include "event.h"
#include "logger.h"
#include "rate_limiter.h"
#include "socket_utils.h"

typedef enum {
    CONN_TLS_HANDSHAKE = 0,
    CONN_UPSTREAM_CONNECT,
    CONN_FORWARDING,
    CONN_SHUTTING_DOWN,
    CONN_CLOSED
} conn_state_t;

typedef enum {
    FD_TAG_LISTENER = 0,
    FD_TAG_CLIENT,
    FD_TAG_UPSTREAM
} fd_tag_kind_t;

struct ttp_conn;

typedef struct {
    fd_tag_kind_t kind;
    struct ttp_conn *conn;
} fd_tag_t;

typedef struct ttp_conn {
    int client_fd;
    int upstream_fd;
    SSL *ssl;
    ttp_tls_bundle_t *bundle_ref;
    conn_state_t state;

    uint32_t tls_want;       /* For handshake/shutdown */
    uint32_t tls_read_want;  /* For SSL_read during forwarding */
    uint32_t tls_write_want; /* For SSL_write during forwarding */
    uint32_t last_client_ev;
    uint32_t last_upstream_ev;

    ttp_ringbuf_t c2u;
    ttp_ringbuf_t u2c;

    int client_eof;
    int upstream_eof;
    int client_shut_wr;
    int upstream_shut_wr;

    int64_t deadline_ms;
    int64_t linger_deadline_ms;

    /* Bandwidth token bucket (bytes) */
    double bw_tokens;
    int64_t bw_last_ms;

    char ip_addr[INET6_ADDRSTRLEN];

    fd_tag_t client_tag;
    fd_tag_t upstream_tag;

    struct ttp_conn *prev;
    struct ttp_conn *next;
} ttp_conn_t;

typedef struct {
    ttp_proxy_shared_t *shared;
    ttp_event_loop_t *loop;
    int listen_fd;
    fd_tag_t listen_tag;
    ttp_conn_t *conns;
    size_t local_conn_count;
} worker_ctx_t;

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static size_t bw_take_tokens(ttp_conn_t *c, size_t want, size_t bps, int64_t now) {
    if (bps == 0) {
        return want;
    }
    int64_t elapsed = now - c->bw_last_ms;
    if (elapsed > 0) {
        c->bw_tokens += ((double)bps * (double)elapsed) / 1000.0;
        double burst = (double)bps; /* 1-second burst cap */
        if (c->bw_tokens > burst) {
            c->bw_tokens = burst;
        }
        c->bw_last_ms = now;
    }
    if (c->bw_tokens < 1.0) {
        return 0;
    }
    size_t avail = (size_t)c->bw_tokens;
    size_t granted = (want < avail) ? want : avail;
    c->bw_tokens -= (double)granted;
    return granted;
}

static void conn_list_add(worker_ctx_t *w, ttp_conn_t *c) {
    c->prev = NULL;
    c->next = w->conns;
    if (w->conns != NULL) {
        w->conns->prev = c;
    }
    w->conns = c;
    w->local_conn_count++;
}

static void conn_list_remove(worker_ctx_t *w, ttp_conn_t *c) {
    if (c->prev != NULL) {
        c->prev->next = c->next;
    } else {
        w->conns = c->next;
    }
    if (c->next != NULL) {
        c->next->prev = c->prev;
    }
    c->prev = NULL;
    c->next = NULL;
    if (w->local_conn_count > 0) {
        w->local_conn_count--;
    }
}

static void conn_close_fds(worker_ctx_t *w, ttp_conn_t *c) {
    if (c == NULL) {
        return;
    }
    c->state = CONN_CLOSED;
    if (c->client_fd >= 0) {
        (void)event_loop_del(w->loop, c->client_fd);
    }
    if (c->upstream_fd >= 0) {
        (void)event_loop_del(w->loop, c->upstream_fd);
        close(c->upstream_fd);
        c->upstream_fd = -1;
    }
    if (c->ssl != NULL) {
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->client_fd >= 0) {
        close(c->client_fd);
        c->client_fd = -1;
    }
}

static void conn_destroy(worker_ctx_t *w, ttp_conn_t *c) {
    if (c == NULL) {
        return;
    }
    conn_list_remove(w, c);
    conn_close_fds(w, c);
    tls_bundle_release(c->bundle_ref);
    ringbuf_free(&c->c2u);
    ringbuf_free(&c->u2c);

    atomic_fetch_sub(&w->shared->metrics->active_connections, 1);
    free(c);
}

static void update_events(worker_ctx_t *w, ttp_conn_t *c) {
    if (c->state == CONN_CLOSED) {
        return;
    }

    uint32_t client_ev = 0;
    uint32_t upstream_ev = 0;

    if (c->state == CONN_TLS_HANDSHAKE || c->state == CONN_SHUTTING_DOWN) {
        client_ev = c->tls_want;
    } else if (c->state == CONN_UPSTREAM_CONNECT) {
        upstream_ev = TTP_EV_WRITE;
    } else if (c->state == CONN_FORWARDING) {
        if (c->tls_read_want == TTP_EV_READ || c->tls_write_want == TTP_EV_READ ||
            (!c->client_eof && ringbuf_writable(&c->c2u) > 0 && c->tls_read_want == 0)) {
            client_ev |= TTP_EV_READ;
        }
        if (c->tls_read_want == TTP_EV_WRITE || c->tls_write_want == TTP_EV_WRITE ||
            (ringbuf_readable(&c->u2c) > 0 && c->tls_write_want == 0)) {
            client_ev |= TTP_EV_WRITE;
        }

        if (!c->upstream_eof && ringbuf_writable(&c->u2c) > 0) {
            upstream_ev |= TTP_EV_READ;
        }
        if (ringbuf_readable(&c->c2u) > 0) {
            upstream_ev |= TTP_EV_WRITE;
        }
    }

    if (c->client_fd >= 0 && client_ev != c->last_client_ev) {
        if (event_loop_mod(w->loop, c->client_fd, client_ev, &c->client_tag) == 0) {
            c->last_client_ev = client_ev;
        }
    }
    if (c->upstream_fd >= 0 && upstream_ev != c->last_upstream_ev) {
        if (event_loop_mod(w->loop, c->upstream_fd, upstream_ev, &c->upstream_tag) == 0) {
            c->last_upstream_ev = upstream_ev;
        }
    }
}

static void start_upstream_connect(worker_ctx_t *w, ttp_conn_t *c, int64_t now) {
    const ttp_config_t *cfg = w->shared->cfg;
    int in_progress = 0;
    int ufd = net_connect_nonblocking(cfg->upstream_host, cfg->upstream_port, &in_progress);
    if (ufd < 0) {
        log_error("Upstream connect failed for %s", c->ip_addr);
        c->state = CONN_CLOSED;
        return;
    }

    c->upstream_fd = ufd;
    c->upstream_tag.kind = FD_TAG_UPSTREAM;
    c->upstream_tag.conn = c;

    if (in_progress) {
        c->state = CONN_UPSTREAM_CONNECT;
        c->deadline_ms = now + cfg->connect_timeout_ms;
        c->last_upstream_ev = TTP_EV_WRITE;
        if (event_loop_add(w->loop, ufd, TTP_EV_WRITE, &c->upstream_tag) != 0) {
            c->state = CONN_CLOSED;
        }
    } else {
        c->state = CONN_FORWARDING;
        c->deadline_ms = now + cfg->idle_timeout_ms;
        c->last_upstream_ev = TTP_EV_READ;
        if (event_loop_add(w->loop, ufd, TTP_EV_READ, &c->upstream_tag) != 0) {
            c->state = CONN_CLOSED;
        }
    }
}

static void step_tls_handshake(worker_ctx_t *w, ttp_conn_t *c, int64_t now) {
    int rc = SSL_accept(c->ssl);
    if (rc == 1) {
        c->tls_want = 0;
        log_debug("TLS handshake complete for %s (fd=%d)", c->ip_addr, c->client_fd);
        start_upstream_connect(w, c, now);
        return;
    }

    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
        c->tls_want = TTP_EV_READ;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        c->tls_want = TTP_EV_WRITE;
    } else {
        atomic_fetch_add(&w->shared->metrics->handshake_failures, 1);
        log_error("TLS handshake failed from %s (ssl_err=%d)", c->ip_addr, err);
        log_ssl_errors("SSL_accept");
        c->state = CONN_CLOSED;
    }
}

static void step_tls_shutdown(worker_ctx_t *w, ttp_conn_t *c) {
    (void)w;
    int rc = SSL_shutdown(c->ssl);
    if (rc == 1) {
        c->client_shut_wr = 1;
        c->state = CONN_CLOSED;
        return;
    }
    if (rc == 0) {
        /* Sent close_notify; if client also sent EOF, we are done */
        c->client_shut_wr = 1;
        if (c->client_eof) {
            c->state = CONN_CLOSED;
            return;
        }
        rc = SSL_shutdown(c->ssl);
        if (rc == 1) {
            c->state = CONN_CLOSED;
            return;
        }
    }
    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
        c->tls_want = TTP_EV_READ;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        c->tls_want = TTP_EV_WRITE;
    } else {
        c->state = CONN_CLOSED;
    }
}

static void step_forwarding(worker_ctx_t *w, ttp_conn_t *c, int64_t now) {
    const ttp_config_t *cfg = w->shared->cfg;
    int activity = 0;

    /* 1. Client TLS -> c2u buffer */
    while (!c->client_eof && ringbuf_writable(&c->c2u) > 0) {
        size_t avail = 0;
        uint8_t *ptr = ringbuf_write_ptr(&c->c2u, &avail);
        c->tls_read_want = 0;
        int n = SSL_read(c->ssl, ptr, (int)avail);
        if (n > 0) {
            ringbuf_commit_write(&c->c2u, (size_t)n);
            atomic_fetch_add(&w->shared->metrics->bytes_c2u, (uint64_t)n);
            activity = 1;
        } else {
            int err = SSL_get_error(c->ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN || (n == 0 && err == SSL_ERROR_SYSCALL && errno == 0)) {
                c->client_eof = 1;
            } else if (err == SSL_ERROR_WANT_READ) {
                c->tls_read_want = TTP_EV_READ;
            } else if (err == SSL_ERROR_WANT_WRITE) {
                c->tls_read_want = TTP_EV_WRITE;
            } else {
                log_error("SSL_read error for %s: n=%d err=%d errno=%d", c->ip_addr, n, err, errno);
                log_ssl_errors("SSL_read");
                c->state = CONN_CLOSED;
                return;
            }
            break;
        }
    }

    /* 2. c2u buffer -> Upstream TCP */
    while (ringbuf_readable(&c->c2u) > 0) {
        size_t avail = 0;
        const uint8_t *ptr = ringbuf_read_ptr(&c->c2u, &avail);
        ssize_t n = send(c->upstream_fd, ptr, avail, MSG_NOSIGNAL);
        if (n > 0) {
            ringbuf_consume(&c->c2u, (size_t)n);
            activity = 1;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            log_error("upstream send error for %s: n=%zd errno=%d", c->ip_addr, n, errno);
            c->state = CONN_CLOSED;
            return;
        }
    }

    /* Propagate client half-close to upstream */
    if (c->client_eof && ringbuf_readable(&c->c2u) == 0 && !c->upstream_shut_wr) {
        (void)shutdown(c->upstream_fd, SHUT_WR);
        c->upstream_shut_wr = 1;
        if (c->linger_deadline_ms == 0) {
            c->linger_deadline_ms = now + cfg->linger_timeout_ms;
        }
    }

    /* 3. Upstream TCP -> u2c buffer */
    while (!c->upstream_eof && ringbuf_writable(&c->u2c) > 0) {
        size_t avail = 0;
        uint8_t *ptr = ringbuf_write_ptr(&c->u2c, &avail);
        ssize_t n = recv(c->upstream_fd, ptr, avail, 0);
        if (n > 0) {
            ringbuf_commit_write(&c->u2c, (size_t)n);
            atomic_fetch_add(&w->shared->metrics->bytes_u2c, (uint64_t)n);
            activity = 1;
        } else if (n == 0) {
            c->upstream_eof = 1;
            break;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        } else {
            log_error("upstream recv error for %s: errno=%d", c->ip_addr, errno);
            c->state = CONN_CLOSED;
            return;
        }
    }

    /* 4. u2c buffer -> Client TLS */
    while (ringbuf_readable(&c->u2c) > 0) {
        size_t avail = 0;
        const uint8_t *ptr = ringbuf_read_ptr(&c->u2c, &avail);
        size_t to_write = bw_take_tokens(c, avail, cfg->bandwidth_bps, now);
        if (to_write == 0) {
            break;
        }
        c->tls_write_want = 0;
        int n = SSL_write(c->ssl, ptr, (int)to_write);
        if (n > 0) {
            ringbuf_consume(&c->u2c, (size_t)n);
            activity = 1;
        } else {
            int err = SSL_get_error(c->ssl, n);
            if (err == SSL_ERROR_WANT_WRITE) {
                c->tls_write_want = TTP_EV_WRITE;
            } else if (err == SSL_ERROR_WANT_READ) {
                c->tls_write_want = TTP_EV_READ;
            } else {
                log_error("SSL_read error for %s: n=%d err=%d errno=%d", c->ip_addr, n, err, errno);
                log_ssl_errors("SSL_read");
                c->state = CONN_CLOSED;
                return;
            }
            break;
        }
    }

    if (activity) {
        c->deadline_ms = now + cfg->idle_timeout_ms;
    }

    /* Propagate upstream EOF to client TLS shutdown */
    if (c->upstream_eof && ringbuf_readable(&c->u2c) == 0) {
        if (c->linger_deadline_ms == 0) {
            c->linger_deadline_ms = now + cfg->linger_timeout_ms;
        }
        if (c->client_eof && ringbuf_readable(&c->c2u) == 0) {
            c->state = CONN_SHUTTING_DOWN;
            c->tls_want = 0;
            step_tls_shutdown(w, c);
        } else if (!c->client_shut_wr) {
            /* Send close_notify to client while keeping c2u open if client hasn't closed */
            int sd = SSL_shutdown(c->ssl);
            if (sd >= 0) {
                c->client_shut_wr = 1;
            }
        }
    }
}

static void accept_new_connections(worker_ctx_t *w, int64_t now) {
    const ttp_config_t *cfg = w->shared->cfg;

    while (!(*w->shared->stop_requested)) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof(addr);
        int cfd = accept(w->listen_fd, (struct sockaddr *)&addr, &addr_len);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EMFILE || errno == ENFILE) {
                log_error("accept hit fd limit (%s)", strerror(errno));
                break;
            }
            log_error("accept error: %s", strerror(errno));
            break;
        }

        char ip_addr[INET6_ADDRSTRLEN];
        if (get_client_ip_addr(cfd, ip_addr, sizeof(ip_addr)) != 0) {
            log_debug("Could not resolve peer IP for fd %d", cfd);
        }

        if (cfg->rate_limit_max > 0 && !check_rate_limit(ip_addr)) {
            atomic_fetch_add(&w->shared->metrics->rate_limited, 1);
            log_info("Pre-handshake rate limit exceeded for %s", ip_addr);
            close(cfd);
            continue;
        }

        size_t active = atomic_load(&w->shared->metrics->active_connections);
        if (active >= cfg->max_connections) {
            log_error("Max connections (%zu) reached; rejecting %s", cfg->max_connections, ip_addr);
            close(cfd);
            continue;
        }

        if (net_set_nonblocking(cfd) != 0) {
            close(cfd);
            continue;
        }
        (void)net_set_nodelay(cfd);

        ttp_conn_t *c = calloc(1, sizeof(ttp_conn_t));
        if (c == NULL) {
            close(cfd);
            continue;
        }
        c->client_fd = cfd;
        c->upstream_fd = -1;
        c->state = CONN_TLS_HANDSHAKE;
        c->deadline_ms = now + cfg->handshake_timeout_ms;
        c->bw_tokens = (double)cfg->bandwidth_bps;
        c->bw_last_ms = now;
        snprintf(c->ip_addr, sizeof(c->ip_addr), "%s", ip_addr);

        if (ringbuf_init(&c->c2u, cfg->buffer_size) != 0 ||
            ringbuf_init(&c->u2c, cfg->buffer_size) != 0) {
            ringbuf_free(&c->c2u);
            ringbuf_free(&c->u2c);
            close(cfd);
            free(c);
            continue;
        }

        ttp_tls_bundle_t *bundle = tls_bundle_retain(atomic_load(&w->shared->tls_bundle));
        c->bundle_ref = bundle;
        c->ssl = SSL_new(bundle->default_ctx);
        if (c->ssl == NULL || SSL_set_fd(c->ssl, cfd) != 1) {
            log_ssl_errors("SSL_new/SSL_set_fd");
            if (c->ssl != NULL) SSL_free(c->ssl);
            tls_bundle_release(bundle);
            ringbuf_free(&c->c2u);
            ringbuf_free(&c->u2c);
            close(cfd);
            free(c);
            continue;
        }

        c->client_tag.kind = FD_TAG_CLIENT;
        c->client_tag.conn = c;
        c->tls_want = TTP_EV_READ;
        c->last_client_ev = TTP_EV_READ;

        if (event_loop_add(w->loop, cfd, TTP_EV_READ, &c->client_tag) != 0) {
            SSL_free(c->ssl);
            tls_bundle_release(bundle);
            ringbuf_free(&c->c2u);
            ringbuf_free(&c->u2c);
            close(cfd);
            free(c);
            continue;
        }

        atomic_fetch_add(&w->shared->metrics->active_connections, 1);
        atomic_fetch_add(&w->shared->metrics->total_connections, 1);
        conn_list_add(w, c);

        /* Drive initial handshake step immediately */
        step_tls_handshake(w, c, now);
        if (c->state == CONN_CLOSED) {
            conn_destroy(w, c);
        } else {
            update_events(w, c);
        }
    }
}

static void sweep_timeouts(worker_ctx_t *w, int64_t now) {
    ttp_conn_t *c = w->conns;
    while (c != NULL) {
        ttp_conn_t *next = c->next;
        int expired = (c->deadline_ms > 0 && now >= c->deadline_ms) ||
                      (c->linger_deadline_ms > 0 && now >= c->linger_deadline_ms);
        if (c->state == CONN_CLOSED || expired) {
            if (expired && c->state != CONN_CLOSED) {
                log_debug("Connection %s (state=%d) timed out", c->ip_addr, (int)c->state);
            }
            conn_destroy(w, c);
        }
        c = next;
    }
}

static void maybe_reload_tls(worker_ctx_t *w) {
    if (!(*w->shared->reload_requested)) {
        return;
    }
    *w->shared->reload_requested = 0;

    ttp_tls_bundle_t *new_bundle = tls_bundle_create(w->shared->cfg);
    if (new_bundle == NULL) {
        log_error("SIGHUP certificate reload failed; keeping existing certificates");
        return;
    }
    ttp_tls_bundle_t *old = atomic_exchange(&w->shared->tls_bundle, new_bundle);
    tls_bundle_release(old);
    log_info("Reloaded TLS certificates successfully");
}

int proxy_run_worker(ttp_proxy_shared_t *shared, int worker_id, int listen_fd) {
    worker_ctx_t w;
    memset(&w, 0, sizeof(w));
    w.shared = shared;
    w.listen_fd = listen_fd;
    w.loop = event_loop_create();
    if (w.loop == NULL) {
        log_error("Worker %d failed to create event loop", worker_id);
        return -1;
    }

    w.listen_tag.kind = FD_TAG_LISTENER;
    w.listen_tag.conn = NULL;
    if (event_loop_add(w.loop, listen_fd, TTP_EV_READ, &w.listen_tag) != 0) {
        log_error("Worker %d failed to add listen_fd to event loop", worker_id);
        event_loop_destroy(w.loop);
        return -1;
    }

    ttp_event_t events[128];
    while (!(*shared->stop_requested)) {
        if (worker_id == 0) {
            maybe_reload_tls(&w);
        }

        int n = event_loop_wait(w.loop, events, 128, 250);
        if (n < 0) {
            log_error("Worker %d event_loop_wait failed: %s", worker_id, strerror(errno));
            break;
        }

        int64_t now = now_ms();
        for (int i = 0; i < n; i++) {
            fd_tag_t *tag = (fd_tag_t *)events[i].udata;
            if (tag == NULL) {
                continue;
            }
            if (tag->kind == FD_TAG_LISTENER) {
                accept_new_connections(&w, now);
                continue;
            }

            ttp_conn_t *c = tag->conn;
            if (c == NULL || c->state == CONN_CLOSED) {
                continue;
            }

            if (events[i].events & TTP_EV_ERR) {
                conn_close_fds(&w, c);
                continue;
            }

            if (c->state == CONN_TLS_HANDSHAKE) {
                step_tls_handshake(&w, c, now);
            } else if (c->state == CONN_UPSTREAM_CONNECT) {
                if (tag->kind == FD_TAG_UPSTREAM) {
                    int sock_err = net_get_socket_error(c->upstream_fd);
                    if (sock_err != 0) {
                        log_error("Upstream connect error for %s: %s", c->ip_addr, strerror(sock_err));
                        c->state = CONN_CLOSED;
                    } else {
                        c->state = CONN_FORWARDING;
                        c->deadline_ms = now + shared->cfg->idle_timeout_ms;
                        step_forwarding(&w, c, now);
                    }
                }
            } else if (c->state == CONN_FORWARDING) {
                step_forwarding(&w, c, now);
            } else if (c->state == CONN_SHUTTING_DOWN) {
                step_tls_shutdown(&w, c);
            }

            if (c->state == CONN_CLOSED) {
                conn_close_fds(&w, c);
            } else {
                update_events(&w, c);
            }
        }

        sweep_timeouts(&w, now);
    }

    while (w.conns != NULL) {
        conn_destroy(&w, w.conns);
    }
    event_loop_destroy(w.loop);
    if (w.listen_fd >= 0) {
        close(w.listen_fd);
    }
    return 0;
}
