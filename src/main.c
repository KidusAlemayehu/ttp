#include <errno.h>
#include <grp.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "logger.h"
#include "proxy.h"
#include "rate_limiter.h"
#include "socket_utils.h"
#include "ssl_utils.h"

static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_reload_requested = 0;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

static void handle_reload_signal(int sig) {
    (void)sig;
    g_reload_requested = 1;
}

static int install_signal_handlers(void) {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    if (sigaction(SIGPIPE, &sa_ign, NULL) != 0) {
        return -1;
    }

    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = handle_stop_signal;
    sigemptyset(&sa_stop.sa_mask);
    if (sigaction(SIGINT, &sa_stop, NULL) != 0 ||
        sigaction(SIGTERM, &sa_stop, NULL) != 0) {
        return -1;
    }

    struct sigaction sa_hup;
    memset(&sa_hup, 0, sizeof(sa_hup));
    sa_hup.sa_handler = handle_reload_signal;
    sigemptyset(&sa_hup.sa_mask);
    if (sigaction(SIGHUP, &sa_hup, NULL) != 0) {
        return -1;
    }

    return 0;
}

static int drop_privileges(const char *user, const char *group) {
    if (group != NULL && group[0] != '\0') {
        struct group *gr = getgrnam(group);
        if (gr == NULL) {
            log_error("Unknown group: %s", group);
            return -1;
        }
        if (setgid(gr->gr_gid) != 0) {
            log_error("setgid(%s) failed: %s", group, strerror(errno));
            return -1;
        }
    }
    if (user != NULL && user[0] != '\0') {
        struct passwd *pw = getpwnam(user);
        if (pw == NULL) {
            log_error("Unknown user: %s", user);
            return -1;
        }
        if (setuid(pw->pw_uid) != 0) {
            log_error("setuid(%s) failed: %s", user, strerror(errno));
            return -1;
        }
    }
    return 0;
}

typedef struct {
    ttp_proxy_shared_t *shared;
    int worker_id;
    int listen_fd;
} worker_arg_t;

static void *worker_thread_main(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    proxy_run_worker(wa->shared, wa->worker_id, wa->listen_fd);
    return NULL;
}

int main(int argc, char **argv) {
    ttp_config_t cfg;
    config_init_defaults(&cfg);

    int help_requested = 0;
    if (config_parse_args(&cfg, argc, argv, &help_requested) != 0) {
        config_print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (help_requested) {
        config_print_usage(argv[0]);
        return EXIT_SUCCESS;
    }
    if (config_validate(&cfg) != 0) {
        fprintf(stderr, "Invalid configuration\n");
        return EXIT_FAILURE;
    }

    log_set_level(cfg.log_level);

    if (install_signal_handlers() != 0) {
        perror("install_signal_handlers failed");
        return EXIT_FAILURE;
    }

    OPENSSL_init_ssl(0, NULL);
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    ttp_tls_bundle_t *bundle = tls_bundle_create(&cfg);
    if (bundle == NULL) {
        log_error("Failed to initialize TLS context");
        return EXIT_FAILURE;
    }

    rate_limiter_configure(cfg.rate_limit_max, cfg.rate_limit_window_sec);

    int listen_fds[64];
    size_t n_workers = cfg.workers;
    int reuseport = (n_workers > 1) ? 1 : 0;
    for (size_t i = 0; i < n_workers; i++) {
        listen_fds[i] = net_listen(cfg.listen_host, cfg.listen_port, 128, reuseport);
        if (listen_fds[i] < 0) {
            for (size_t j = 0; j < i; j++) {
                close(listen_fds[j]);
            }
            tls_bundle_release(bundle);
            return EXIT_FAILURE;
        }
    }

    if (drop_privileges(cfg.run_user, cfg.run_group) != 0) {
        for (size_t i = 0; i < n_workers; i++) {
            close(listen_fds[i]);
        }
        tls_bundle_release(bundle);
        return EXIT_FAILURE;
    }

    ttp_metrics_t metrics;
    memset(&metrics, 0, sizeof(metrics));

    ttp_proxy_shared_t shared;
    memset(&shared, 0, sizeof(shared));
    shared.cfg = &cfg;
    shared.metrics = &metrics;
    atomic_init(&shared.tls_bundle, bundle);
    shared.stop_requested = &g_stop_requested;
    shared.reload_requested = &g_reload_requested;

    log_info("TTP listening on %s:%d -> %s:%d (workers=%zu, max_conn=%zu)",
             cfg.listen_host, cfg.listen_port,
             cfg.upstream_host, cfg.upstream_port,
             n_workers, cfg.max_connections);

    if (n_workers == 1) {
        proxy_run_worker(&shared, 0, listen_fds[0]);
    } else {
        pthread_t threads[64];
        worker_arg_t args[64];
        size_t started = 0;
        for (size_t i = 0; i < n_workers; i++) {
            args[i].shared = &shared;
            args[i].worker_id = (int)i;
            args[i].listen_fd = listen_fds[i];
            if (pthread_create(&threads[i], NULL, worker_thread_main, &args[i]) != 0) {
                log_error("Failed to create worker thread %zu", i);
                g_stop_requested = 1;
                for (size_t j = i; j < n_workers; j++) {
                    close(listen_fds[j]);
                }
                break;
            }
            started++;
        }
        for (size_t i = 0; i < started; i++) {
            pthread_join(threads[i], NULL);
        }
    }

    ttp_tls_bundle_t *final_bundle = atomic_load(&shared.tls_bundle);
    tls_bundle_release(final_bundle);
    rate_limiter_reset();

    log_info("Shutdown complete (total_conn=%llu, handshake_fail=%llu, rate_limited=%llu, bytes_c2u=%llu, bytes_u2c=%llu)",
             (unsigned long long)atomic_load(&metrics.total_connections),
             (unsigned long long)atomic_load(&metrics.handshake_failures),
             (unsigned long long)atomic_load(&metrics.rate_limited),
             (unsigned long long)atomic_load(&metrics.bytes_c2u),
             (unsigned long long)atomic_load(&metrics.bytes_u2c));

    return EXIT_SUCCESS;
}
