#ifndef SSL_UTILS_H
#define SSL_UTILS_H

#include <openssl/ssl.h>
#include <stdatomic.h>

#include "config.h"

typedef struct {
    char hostname[TTP_MAX_HOST];
    SSL_CTX *ctx;
} ttp_sni_ctx_t;

typedef struct {
    SSL_CTX *default_ctx;
    ttp_sni_ctx_t sni[TTP_MAX_SNI_ENTRIES];
    size_t sni_count;
    atomic_size_t refcount;
} ttp_tls_bundle_t;

ttp_tls_bundle_t *tls_bundle_create(const ttp_config_t *cfg);
ttp_tls_bundle_t *tls_bundle_retain(ttp_tls_bundle_t *bundle);
void tls_bundle_release(ttp_tls_bundle_t *bundle);

void log_ssl_errors(const char *context);

#endif /* SSL_UTILS_H */
