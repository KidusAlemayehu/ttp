#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

#define TTP_MAX_PATH 512
#define TTP_MAX_HOST 256
#define TTP_MAX_SNI_ENTRIES 16

typedef enum {
    TTP_LOG_ERROR = 0,
    TTP_LOG_INFO = 1,
    TTP_LOG_DEBUG = 2
} ttp_log_level_t;

typedef struct {
    char hostname[TTP_MAX_HOST];
    char cert_file[TTP_MAX_PATH];
    char key_file[TTP_MAX_PATH];
} ttp_sni_entry_t;

typedef struct {
    char listen_host[TTP_MAX_HOST];
    int listen_port;
    char upstream_host[TTP_MAX_HOST];
    int upstream_port;

    char cert_file[TTP_MAX_PATH];
    char key_file[TTP_MAX_PATH];
    char ca_file[TTP_MAX_PATH];
    int require_client_cert;

    ttp_sni_entry_t sni_entries[TTP_MAX_SNI_ENTRIES];
    size_t sni_count;
    char alpn[128];
    int min_tls_version; /* 12 for TLS 1.2, 13 for TLS 1.3 */

    size_t max_connections;
    int handshake_timeout_ms;
    int connect_timeout_ms;
    int idle_timeout_ms;
    int linger_timeout_ms;

    size_t rate_limit_max;
    int rate_limit_window_sec;
    size_t bandwidth_bps; /* 0 = unlimited */

    size_t workers;
    size_t buffer_size;
    ttp_log_level_t log_level;

    char run_user[64];
    char run_group[64];
} ttp_config_t;

void config_init_defaults(ttp_config_t *cfg);
int config_load_file(ttp_config_t *cfg, const char *path);
int config_parse_args(ttp_config_t *cfg, int argc, char **argv, int *help_requested);
int config_validate(const ttp_config_t *cfg);
void config_print_usage(const char *prog_name);

#endif /* CONFIG_H */
