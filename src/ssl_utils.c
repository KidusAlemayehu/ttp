#include "ssl_utils.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "logger.h"

static const char *const TTP_TLS12_CIPHERS =
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305";

static const char *const TTP_TLS13_CIPHERSUITES =
    "TLS_AES_128_GCM_SHA256:"
    "TLS_AES_256_GCM_SHA384:"
    "TLS_CHACHA20_POLY1305_SHA256";

void log_ssl_errors(const char *context) {
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        log_error("%s: %s", context ? context : "OpenSSL", buf);
    }
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    const char *alpn_cfg = (const char *)arg;
    if (alpn_cfg == NULL || alpn_cfg[0] == '\0') {
        return SSL_TLSEXT_ERR_NOACK;
    }

    /* Simple comma-separated ALPN match */
    char copy[128];
    snprintf(copy, sizeof(copy), "%s", alpn_cfg);
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL;
         tok = strtok_r(NULL, ",", &saveptr)) {
        size_t tlen = strlen(tok);
        if (tlen == 0 || tlen > 255) {
            continue;
        }
        unsigned int pos = 0;
        while (pos < inlen) {
            unsigned char plen = in[pos++];
            if (pos + plen > inlen) {
                break;
            }
            if (plen == tlen && memcmp(in + pos, tok, tlen) == 0) {
                *out = in + pos;
                *outlen = plen;
                return SSL_TLSEXT_ERR_OK;
            }
            pos += plen;
        }
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int sni_select_cb(SSL *ssl, int *al, void *arg) {
    (void)al;
    ttp_tls_bundle_t *bundle = (ttp_tls_bundle_t *)arg;
    const char *servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (servername == NULL || bundle == NULL) {
        return SSL_TLSEXT_ERR_OK;
    }

    for (size_t i = 0; i < bundle->sni_count; i++) {
        if (strcasecmp(servername, bundle->sni[i].hostname) == 0) {
            SSL_set_SSL_CTX(ssl, bundle->sni[i].ctx);
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *create_single_ctx(const ttp_config_t *cfg, const char *cert_file,
                                  const char *key_file) {
    const SSL_METHOD *method = TLS_server_method();
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (ctx == NULL) {
        log_ssl_errors("SSL_CTX_new");
        return NULL;
    }

    int min_ver = (cfg->min_tls_version == 13) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, min_ver) != 1) {
        log_ssl_errors("SSL_CTX_set_min_proto_version");
        SSL_CTX_free(ctx);
        return NULL;
    }

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (SSL_CTX_set_cipher_list(ctx, TTP_TLS12_CIPHERS) != 1) {
        log_ssl_errors("SSL_CTX_set_cipher_list");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_set_ciphersuites(ctx, TTP_TLS13_CIPHERSUITES) != 1) {
        log_ssl_errors("SSL_CTX_set_ciphersuites");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
        log_ssl_errors("SSL_CTX_use_certificate_chain_file");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
        log_ssl_errors("SSL_CTX_use_PrivateKey_file");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_check_private_key(ctx) != 1) {
        log_ssl_errors("SSL_CTX_check_private_key");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (cfg->require_client_cert && cfg->ca_file[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
            log_ssl_errors("SSL_CTX_load_verify_locations");
            SSL_CTX_free(ctx);
            return NULL;
        }
        STACK_OF(X509_NAME) *ca_list = SSL_load_client_CA_file(cfg->ca_file);
        if (ca_list != NULL) {
            SSL_CTX_set_client_CA_list(ctx, ca_list);
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }

    if (cfg->alpn[0] != '\0') {
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, (void *)cfg->alpn);
    }

    return ctx;
}

ttp_tls_bundle_t *tls_bundle_create(const ttp_config_t *cfg) {
    if (cfg == NULL) {
        return NULL;
    }

    ttp_tls_bundle_t *bundle = calloc(1, sizeof(ttp_tls_bundle_t));
    if (bundle == NULL) {
        return NULL;
    }
    atomic_init(&bundle->refcount, 1);

    bundle->default_ctx = create_single_ctx(cfg, cfg->cert_file, cfg->key_file);
    if (bundle->default_ctx == NULL) {
        free(bundle);
        return NULL;
    }

    for (size_t i = 0; i < cfg->sni_count; i++) {
        SSL_CTX *sni_ctx = create_single_ctx(cfg, cfg->sni_entries[i].cert_file,
                                             cfg->sni_entries[i].key_file);
        if (sni_ctx == NULL) {
            tls_bundle_release(bundle);
            return NULL;
        }
        snprintf(bundle->sni[bundle->sni_count].hostname,
                 sizeof(bundle->sni[bundle->sni_count].hostname),
                 "%s", cfg->sni_entries[i].hostname);
        bundle->sni[bundle->sni_count].ctx = sni_ctx;
        bundle->sni_count++;
    }

    if (bundle->sni_count > 0) {
        SSL_CTX_set_tlsext_servername_callback(bundle->default_ctx, sni_select_cb);
        SSL_CTX_set_tlsext_servername_arg(bundle->default_ctx, bundle);
    }

    return bundle;
}

ttp_tls_bundle_t *tls_bundle_retain(ttp_tls_bundle_t *bundle) {
    if (bundle != NULL) {
        atomic_fetch_add(&bundle->refcount, 1);
    }
    return bundle;
}

void tls_bundle_release(ttp_tls_bundle_t *bundle) {
    if (bundle == NULL) {
        return;
    }
    if (atomic_fetch_sub(&bundle->refcount, 1) == 1) {
        if (bundle->default_ctx != NULL) {
            SSL_CTX_free(bundle->default_ctx);
        }
        for (size_t i = 0; i < bundle->sni_count; i++) {
            if (bundle->sni[i].ctx != NULL) {
                SSL_CTX_free(bundle->sni[i].ctx);
            }
        }
        free(bundle);
    }
}
