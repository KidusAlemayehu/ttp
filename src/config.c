#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *trim_whitespace(char *s) {
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_int_range(const char *val, int min_v, int max_v, int *out) {
    if (val == NULL || *val == '\0') {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    long parsed = strtol(val, &end, 10);
    if (errno != 0 || end == val || *end != '\0') {
        return -1;
    }
    if (parsed < min_v || parsed > max_v) {
        return -1;
    }
    *out = (int)parsed;
    return 0;
}

static int parse_size_range(const char *val, size_t min_v, size_t max_v, size_t *out) {
    if (val == NULL || *val == '\0' || *val == '-') {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(val, &end, 10);
    if (errno != 0 || end == val || *end != '\0') {
        return -1;
    }
    if (parsed < min_v || parsed > max_v) {
        return -1;
    }
    *out = (size_t)parsed;
    return 0;
}

static int parse_bool(const char *val, int *out) {
    if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0 || strcmp(val, "yes") == 0) {
        *out = 1;
        return 0;
    }
    if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0 || strcmp(val, "no") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_host_port(const char *arg, char *host, size_t host_sz, int *port) {
    if (arg == NULL || *arg == '\0') {
        return -1;
    }

    const char *colon = strrchr(arg, ':');
    if (colon == NULL) {
        return -1;
    }

    if (arg[0] == '[') {
        const char *close_br = strchr(arg, ']');
        if (close_br == NULL || close_br[1] != ':') {
            return -1;
        }
        size_t hlen = (size_t)(close_br - (arg + 1));
        if (hlen == 0 || hlen >= host_sz) {
            return -1;
        }
        memcpy(host, arg + 1, hlen);
        host[hlen] = '\0';
        return parse_int_range(close_br + 2, 1, 65535, port);
    }

    size_t hlen = (size_t)(colon - arg);
    if (hlen == 0 || hlen >= host_sz) {
        return -1;
    }
    memcpy(host, arg, hlen);
    host[hlen] = '\0';
    return parse_int_range(colon + 1, 1, 65535, port);
}

static int add_sni_entry(ttp_config_t *cfg, const char *val) {
    if (cfg->sni_count >= TTP_MAX_SNI_ENTRIES) {
        return -1;
    }
    /* Format: hostname,cert_path,key_path */
    const char *c1 = strchr(val, ',');
    if (c1 == NULL) {
        return -1;
    }
    const char *c2 = strchr(c1 + 1, ',');
    if (c2 == NULL || strchr(c2 + 1, ',') != NULL) {
        return -1;
    }

    size_t hlen = (size_t)(c1 - val);
    size_t clen = (size_t)(c2 - (c1 + 1));
    size_t klen = strlen(c2 + 1);
    if (hlen == 0 || hlen >= TTP_MAX_HOST ||
        clen == 0 || clen >= TTP_MAX_PATH ||
        klen == 0 || klen >= TTP_MAX_PATH) {
        return -1;
    }

    ttp_sni_entry_t *e = &cfg->sni_entries[cfg->sni_count++];
    memcpy(e->hostname, val, hlen);
    e->hostname[hlen] = '\0';
    memcpy(e->cert_file, c1 + 1, clen);
    e->cert_file[clen] = '\0';
    memcpy(e->key_file, c2 + 1, klen);
    e->key_file[klen] = '\0';
    return 0;
}

void config_init_defaults(ttp_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->listen_host, sizeof(cfg->listen_host), "0.0.0.0");
    cfg->listen_port = 8050;
    snprintf(cfg->upstream_host, sizeof(cfg->upstream_host), "127.0.0.1");
    cfg->upstream_port = 9000;
    snprintf(cfg->cert_file, sizeof(cfg->cert_file), "certs/server.crt");
    snprintf(cfg->key_file, sizeof(cfg->key_file), "certs/server.key");
    cfg->min_tls_version = 12;
    cfg->max_connections = 1024;
    cfg->handshake_timeout_ms = 10000;
    cfg->connect_timeout_ms = 5000;
    cfg->idle_timeout_ms = 60000;
    cfg->linger_timeout_ms = 5000;
    cfg->rate_limit_max = 100;
    cfg->rate_limit_window_sec = 60;
    cfg->bandwidth_bps = 0;
    cfg->workers = 1;
    cfg->buffer_size = 32768;
    cfg->log_level = TTP_LOG_INFO;
}

static int apply_kv(ttp_config_t *cfg, const char *key, const char *val) {
    if (strcmp(key, "listen_host") == 0) {
        if (strlen(val) == 0 || strlen(val) >= sizeof(cfg->listen_host)) return -1;
        snprintf(cfg->listen_host, sizeof(cfg->listen_host), "%s", val);
    } else if (strcmp(key, "listen_port") == 0) {
        return parse_int_range(val, 1, 65535, &cfg->listen_port);
    } else if (strcmp(key, "upstream_host") == 0) {
        if (strlen(val) == 0 || strlen(val) >= sizeof(cfg->upstream_host)) return -1;
        snprintf(cfg->upstream_host, sizeof(cfg->upstream_host), "%s", val);
    } else if (strcmp(key, "upstream_port") == 0) {
        return parse_int_range(val, 1, 65535, &cfg->upstream_port);
    } else if (strcmp(key, "cert_file") == 0) {
        if (strlen(val) == 0 || strlen(val) >= sizeof(cfg->cert_file)) return -1;
        snprintf(cfg->cert_file, sizeof(cfg->cert_file), "%s", val);
    } else if (strcmp(key, "key_file") == 0) {
        if (strlen(val) == 0 || strlen(val) >= sizeof(cfg->key_file)) return -1;
        snprintf(cfg->key_file, sizeof(cfg->key_file), "%s", val);
    } else if (strcmp(key, "ca_file") == 0) {
        if (strlen(val) >= sizeof(cfg->ca_file)) return -1;
        snprintf(cfg->ca_file, sizeof(cfg->ca_file), "%s", val);
    } else if (strcmp(key, "require_client_cert") == 0) {
        return parse_bool(val, &cfg->require_client_cert);
    } else if (strcmp(key, "sni") == 0) {
        return add_sni_entry(cfg, val);
    } else if (strcmp(key, "alpn") == 0) {
        if (strlen(val) >= sizeof(cfg->alpn)) return -1;
        snprintf(cfg->alpn, sizeof(cfg->alpn), "%s", val);
    } else if (strcmp(key, "min_tls_version") == 0) {
        if (strcmp(val, "1.2") == 0) cfg->min_tls_version = 12;
        else if (strcmp(val, "1.3") == 0) cfg->min_tls_version = 13;
        else return -1;
    } else if (strcmp(key, "max_connections") == 0) {
        return parse_size_range(val, 1, 100000, &cfg->max_connections);
    } else if (strcmp(key, "handshake_timeout_ms") == 0) {
        return parse_int_range(val, 100, 300000, &cfg->handshake_timeout_ms);
    } else if (strcmp(key, "connect_timeout_ms") == 0) {
        return parse_int_range(val, 100, 300000, &cfg->connect_timeout_ms);
    } else if (strcmp(key, "idle_timeout_ms") == 0) {
        return parse_int_range(val, 100, 3600000, &cfg->idle_timeout_ms);
    } else if (strcmp(key, "linger_timeout_ms") == 0) {
        return parse_int_range(val, 100, 60000, &cfg->linger_timeout_ms);
    } else if (strcmp(key, "rate_limit_max") == 0) {
        return parse_size_range(val, 0, 1000000, &cfg->rate_limit_max);
    } else if (strcmp(key, "rate_limit_window_sec") == 0) {
        return parse_int_range(val, 1, 86400, &cfg->rate_limit_window_sec);
    } else if (strcmp(key, "bandwidth_bps") == 0) {
        return parse_size_range(val, 0, 10000000000ULL, &cfg->bandwidth_bps);
    } else if (strcmp(key, "workers") == 0) {
        return parse_size_range(val, 1, 64, &cfg->workers);
    } else if (strcmp(key, "buffer_size") == 0) {
        return parse_size_range(val, 1024, 1048576, &cfg->buffer_size);
    } else if (strcmp(key, "log_level") == 0) {
        if (strcmp(val, "error") == 0) cfg->log_level = TTP_LOG_ERROR;
        else if (strcmp(val, "info") == 0) cfg->log_level = TTP_LOG_INFO;
        else if (strcmp(val, "debug") == 0) cfg->log_level = TTP_LOG_DEBUG;
        else return -1;
    } else if (strcmp(key, "run_user") == 0) {
        if (strlen(val) >= sizeof(cfg->run_user)) return -1;
        snprintf(cfg->run_user, sizeof(cfg->run_user), "%s", val);
    } else if (strcmp(key, "run_group") == 0) {
        if (strlen(val) >= sizeof(cfg->run_group)) return -1;
        snprintf(cfg->run_group, sizeof(cfg->run_group), "%s", val);
    } else {
        return -1;
    }
    return 0;
}

int config_load_file(ttp_config_t *cfg, const char *path) {
    if (cfg == NULL || path == NULL) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    char line[1024];
    int line_no = 0;
    int rc = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        line_no++;
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            rc = -1;
            break;
        }
        char *p = trim_whitespace(line);
        if (*p == '\0' || *p == '#') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (eq == NULL) {
            rc = -1;
            break;
        }
        *eq = '\0';
        char *key = trim_whitespace(p);
        char *val = trim_whitespace(eq + 1);
        if (*key == '\0' || apply_kv(cfg, key, val) != 0) {
            rc = -1;
            break;
        }
    }

    fclose(fp);
    (void)line_no;
    return rc;
}

int config_parse_args(ttp_config_t *cfg, int argc, char **argv, int *help_requested) {
    if (help_requested != NULL) {
        *help_requested = 0;
    }
    optind = 1;
    int opt;
    while ((opt = getopt(argc, argv, "c:l:u:C:K:A:w:h")) != -1) {
        switch (opt) {
        case 'c':
            if (config_load_file(cfg, optarg) != 0) {
                return -1;
            }
            break;
        case 'l':
            if (parse_host_port(optarg, cfg->listen_host, sizeof(cfg->listen_host),
                                &cfg->listen_port) != 0) {
                return -1;
            }
            break;
        case 'u':
            if (parse_host_port(optarg, cfg->upstream_host, sizeof(cfg->upstream_host),
                                &cfg->upstream_port) != 0) {
                return -1;
            }
            break;
        case 'C':
            if (strlen(optarg) >= sizeof(cfg->cert_file)) return -1;
            snprintf(cfg->cert_file, sizeof(cfg->cert_file), "%s", optarg);
            break;
        case 'K':
            if (strlen(optarg) >= sizeof(cfg->key_file)) return -1;
            snprintf(cfg->key_file, sizeof(cfg->key_file), "%s", optarg);
            break;
        case 'A':
            if (strlen(optarg) >= sizeof(cfg->ca_file)) return -1;
            snprintf(cfg->ca_file, sizeof(cfg->ca_file), "%s", optarg);
            cfg->require_client_cert = 1;
            break;
        case 'w':
            if (parse_size_range(optarg, 1, 64, &cfg->workers) != 0) return -1;
            break;
        case 'h':
            if (help_requested != NULL) *help_requested = 1;
            return 0;
        default:
            return -1;
        }
    }
    if (optind < argc) {
        return -1;
    }
    return 0;
}

int config_validate(const ttp_config_t *cfg) {
    if (cfg == NULL) return -1;
    if (cfg->listen_host[0] == '\0' || cfg->listen_port < 1 || cfg->listen_port > 65535) return -1;
    if (cfg->upstream_host[0] == '\0' || cfg->upstream_port < 1 || cfg->upstream_port > 65535) return -1;
    if (cfg->cert_file[0] == '\0' || cfg->key_file[0] == '\0') return -1;
    if (cfg->require_client_cert && cfg->ca_file[0] == '\0') return -1;
    if (cfg->min_tls_version != 12 && cfg->min_tls_version != 13) return -1;
    if (cfg->max_connections == 0 || cfg->workers == 0 || cfg->buffer_size < 1024) return -1;
    if (cfg->handshake_timeout_ms < 100 || cfg->connect_timeout_ms < 100 ||
        cfg->idle_timeout_ms < 100 || cfg->linger_timeout_ms < 100) return -1;
    return 0;
}

void config_print_usage(const char *prog_name) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  -c <file>        Load configuration file (key=value)\n"
            "  -l <host:port>   Listen address and port (default 0.0.0.0:8050)\n"
            "  -u <host:port>   Upstream address and port (default 127.0.0.1:9000)\n"
            "  -C <cert_file>   Server certificate chain PEM\n"
            "  -K <key_file>    Server private key PEM\n"
            "  -A <ca_file>     Client CA PEM (enables mTLS)\n"
            "  -w <workers>     Number of epoll worker threads (1-64)\n"
            "  -h               Show this help message\n",
            prog_name);
}
