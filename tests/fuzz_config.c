#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "config.h"

static void fuzz_one(const uint8_t *data, size_t size) {
    char path[] = "/tmp/ttp_fuzz_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return;
    }
    size_t written = 0;
    while (written < size) {
        ssize_t n = write(fd, data + written, size - written);
        if (n <= 0) {
            break;
        }
        written += (size_t)n;
    }
    close(fd);

    ttp_config_t cfg;
    config_init_defaults(&cfg);
    if (config_load_file(&cfg, path) == 0) {
        (void)config_validate(&cfg);
    }
    unlink(path);
}

int main(void) {
    uint8_t buf[256];
    srand(12345);
    for (int iter = 0; iter < 500; iter++) {
        size_t len = (size_t)(rand() % (int)sizeof(buf));
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(rand() & 0xff);
        }
        fuzz_one(buf, len);
    }
    printf("Config fuzz smoke test (500 random inputs) passed!\n");
    return 0;
}
