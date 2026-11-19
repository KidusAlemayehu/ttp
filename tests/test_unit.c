#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "buffer.h"
#include "config.h"
#include "logger.h"
#include "rate_limiter.h"

static void test_config_parsing_and_validation(void) {
    ttp_config_t cfg;
    config_init_defaults(&cfg);
    assert(config_validate(&cfg) == 0);

    const char *tmp_cfg = "/tmp/ttp_test_cfg.conf";
    FILE *fp = fopen(tmp_cfg, "w");
    assert(fp != NULL);
    fprintf(fp,
            "# Comment line\n"
            "listen_host = ::1\n"
            "listen_port = 8443\n"
            "upstream_host = 127.0.0.1\n"
            "upstream_port = 9001\n"
            "min_tls_version = 1.3\n"
            "max_connections = 512\n"
            "bandwidth_bps = 1048576\n"
            "workers = 2\n"
            "alpn = http/1.1\n");
    fclose(fp);

    assert(config_load_file(&cfg, tmp_cfg) == 0);
    assert(strcmp(cfg.listen_host, "::1") == 0);
    assert(cfg.listen_port == 8443);
    assert(cfg.upstream_port == 9001);
    assert(cfg.min_tls_version == 13);
    assert(cfg.max_connections == 512);
    assert(cfg.bandwidth_bps == 1048576);
    assert(cfg.workers == 2);
    assert(strcmp(cfg.alpn, "http/1.1") == 0);
    assert(config_validate(&cfg) == 0);
    unlink(tmp_cfg);

    /* Invalid config file (unknown key) */
    fp = fopen(tmp_cfg, "w");
    assert(fp != NULL);
    fprintf(fp, "unknown_key = 123\n");
    fclose(fp);
    assert(config_load_file(&cfg, tmp_cfg) == -1);
    unlink(tmp_cfg);

    /* Validation catches missing CA when mTLS enabled */
    config_init_defaults(&cfg);
    cfg.require_client_cert = 1;
    assert(config_validate(&cfg) == -1);
}

static void test_ring_buffer_wraparound(void) {
    ttp_ringbuf_t rb;
    assert(ringbuf_init(&rb, 16) == 0);
    assert(ringbuf_readable(&rb) == 0);
    assert(ringbuf_writable(&rb) == 16);

    size_t avail = 0;
    uint8_t *wp = ringbuf_write_ptr(&rb, &avail);
    assert(avail == 16);
    memcpy(wp, "0123456789", 10);
    ringbuf_commit_write(&rb, 10);
    assert(ringbuf_readable(&rb) == 10);
    assert(ringbuf_writable(&rb) == 6);

    const uint8_t *rp = ringbuf_read_ptr(&rb, &avail);
    assert(avail == 10);
    assert(memcmp(rp, "0123456789", 10) == 0);
    ringbuf_consume(&rb, 6);
    assert(ringbuf_readable(&rb) == 4);
    assert(ringbuf_writable(&rb) == 12);

    /* Write across wrap boundary */
    wp = ringbuf_write_ptr(&rb, &avail);
    assert(avail == 6);
    memcpy(wp, "ABCDEF", 6);
    ringbuf_commit_write(&rb, 6);

    wp = ringbuf_write_ptr(&rb, &avail);
    assert(avail == 6);
    memcpy(wp, "GHIJKL", 6);
    ringbuf_commit_write(&rb, 6);
    assert(ringbuf_writable(&rb) == 0);
    assert(ringbuf_readable(&rb) == 16);

    char out[17];
    size_t pos = 0;
    while (ringbuf_readable(&rb) > 0) {
        rp = ringbuf_read_ptr(&rb, &avail);
        memcpy(out + pos, rp, avail);
        pos += avail;
        ringbuf_consume(&rb, avail);
    }
    out[pos] = '\0';
    assert(strcmp(out, "6789ABCDEFGHIJKL") == 0);
    ringbuf_free(&rb);
}

static void test_ip_extraction_ipv4(void) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_fd >= 0);

    int opt = 1;
    assert(setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == 0);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    assert(bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(listen_fd, (struct sockaddr *)&addr, &len) == 0);
    assert(listen(listen_fd, 1) == 0);

    int client_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(client_fd >= 0);
    assert(connect(client_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    int accepted_fd = accept(listen_fd, NULL, NULL);
    assert(accepted_fd >= 0);

    char ip[INET6_ADDRSTRLEN];
    assert(get_client_ip_addr(accepted_fd, ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "127.0.0.1") == 0);

    assert(get_client_ip_addr(-1, ip, sizeof(ip)) == -1);
    assert(strcmp(ip, "unknown") == 0);

    close(accepted_fd);
    close(client_fd);
    close(listen_fd);
}

static void test_rate_limiter_per_ip(void) {
    rate_limiter_reset();
    rate_limiter_configure(5, 60);

    const char *ip1 = "192.0.2.10";
    const char *ip2 = "2001:db8::1";
    time_t t0 = 1000000;

    for (int i = 0; i < 5; i++) {
        assert(check_rate_limit_at(ip1, t0) == 1);
    }
    assert(check_rate_limit_at(ip1, t0 + 10) == 0);
    assert(check_rate_limit_at(ip1, t0 + 61) == 1);
    assert(check_rate_limit_at(ip2, t0) == 1);

    for (int i = 0; i < RATE_LIMIT_CAPACITY + 128; i++) {
        char buf[32];
        snprintf(buf, sizeof(buf), "10.%d.%d.%d", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
        assert(check_rate_limit_at(buf, t0 + i) == 1);
    }

    assert(check_rate_limit(NULL) == 0);
    assert(check_rate_limit("") == 0);
    rate_limiter_reset();
}

static void test_logger_variadic(void) {
    log_set_level(TTP_LOG_DEBUG);
    log_debug("Debug check: %d", 1);
    log_info("Test info message: %s=%d", "count", 42);
    log_error("Test error message: %s", "simulated");
    log_set_level(TTP_LOG_INFO);
}

int main(void) {
    test_config_parsing_and_validation();
    test_ring_buffer_wraparound();
    test_ip_extraction_ipv4();
    test_rate_limiter_per_ip();
    test_logger_variadic();
    printf("All unit tests passed!\n");
    return 0;
}
