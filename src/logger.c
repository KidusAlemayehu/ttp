#include "logger.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_log_level = TTP_LOG_INFO;

void log_set_level(ttp_log_level_t level) {
    atomic_store(&g_log_level, (int)level);
}

static void vlog_msg(const char *level, const char *msg, va_list args) {
    time_t now = time(NULL);
    struct tm tm_now;
    char time_buf[32] = "unknown-time";

    if (localtime_r(&now, &tm_now) != NULL) {
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_now);
    }

    pthread_mutex_lock(&log_mutex);
    fprintf(stderr, "[%s] %s - ", time_buf, level);
    vfprintf(stderr, msg, args);
    fputc('\n', stderr);
    fflush(stderr);
    pthread_mutex_unlock(&log_mutex);
}

void log_debug(const char *message, ...) {
    if (atomic_load(&g_log_level) < TTP_LOG_DEBUG) {
        return;
    }
    va_list args;
    va_start(args, message);
    vlog_msg("DEBUG", message, args);
    va_end(args);
}

void log_info(const char *message, ...) {
    if (atomic_load(&g_log_level) < TTP_LOG_INFO) {
        return;
    }
    va_list args;
    va_start(args, message);
    vlog_msg("INFO", message, args);
    va_end(args);
}

void log_error(const char *message, ...) {
    va_list args;
    va_start(args, message);
    vlog_msg("ERROR", message, args);
    va_end(args);
}
