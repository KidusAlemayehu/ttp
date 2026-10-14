#ifndef PROXY_H
#define PROXY_H

#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>

#include "config.h"
#include "ssl_utils.h"

typedef struct {
    atomic_size_t active_connections;
    atomic_uint_fast64_t total_connections;
    atomic_uint_fast64_t handshake_failures;
    atomic_uint_fast64_t rate_limited;
    atomic_uint_fast64_t bytes_c2u;
    atomic_uint_fast64_t bytes_u2c;
} ttp_metrics_t;

typedef struct {
    const ttp_config_t *cfg;
    ttp_metrics_t *metrics;
    _Atomic(ttp_tls_bundle_t *) tls_bundle;
    volatile sig_atomic_t *stop_requested;
    volatile sig_atomic_t *reload_requested;
} ttp_proxy_shared_t;

int proxy_run_worker(ttp_proxy_shared_t *shared, int worker_id, int listen_fd);

#endif /* PROXY_H */
