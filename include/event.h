#ifndef EVENT_H
#define EVENT_H

#include <stdint.h>

#define TTP_EV_READ  (1u << 0)
#define TTP_EV_WRITE (1u << 1)
#define TTP_EV_ERR   (1u << 2)
#define TTP_EV_HUP   (1u << 3)

typedef struct {
    int fd;
    uint32_t events;
    void *udata;
} ttp_event_t;

typedef struct ttp_event_loop ttp_event_loop_t;

ttp_event_loop_t *event_loop_create(void);
void event_loop_destroy(ttp_event_loop_t *loop);

int event_loop_add(ttp_event_loop_t *loop, int fd, uint32_t events, void *udata);
int event_loop_mod(ttp_event_loop_t *loop, int fd, uint32_t events, void *udata);
int event_loop_del(ttp_event_loop_t *loop, int fd);
int event_loop_wait(ttp_event_loop_t *loop, ttp_event_t *out, int max_events, int timeout_ms);

#endif /* EVENT_H */
