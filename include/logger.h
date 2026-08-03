#ifndef LOGGER_H
#define LOGGER_H

#include "config.h"

#ifdef __GNUC__
#define TTP_PRINTF_FMT(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define TTP_PRINTF_FMT(fmt_idx, arg_idx)
#endif

void log_set_level(ttp_log_level_t level);
void log_debug(const char *message, ...) TTP_PRINTF_FMT(1, 2);
void log_info(const char *message, ...) TTP_PRINTF_FMT(1, 2);
void log_error(const char *message, ...) TTP_PRINTF_FMT(1, 2);

#endif /* LOGGER_H */
