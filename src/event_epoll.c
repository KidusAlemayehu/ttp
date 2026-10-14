#include "event.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

struct ttp_event_loop {
    int epfd;
};

static uint32_t to_epoll_events(uint32_t ev) {
    uint32_t ep = 0;
    if (ev & TTP_EV_READ) ep |= EPOLLIN;
    if (ev & TTP_EV_WRITE) ep |= EPOLLOUT;
    return ep;
}

static uint32_t from_epoll_events(uint32_t ep) {
    uint32_t ev = 0;
    if (ep & (EPOLLIN | EPOLLRDHUP)) ev |= TTP_EV_READ;
    if (ep & EPOLLOUT) ev |= TTP_EV_WRITE;
    if (ep & EPOLLERR) ev |= TTP_EV_ERR;
    if (ep & EPOLLHUP) ev |= TTP_EV_HUP;
    return ev;
}

ttp_event_loop_t *event_loop_create(void) {
    ttp_event_loop_t *loop = malloc(sizeof(ttp_event_loop_t));
    if (loop == NULL) {
        return NULL;
    }
    loop->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (loop->epfd < 0) {
        free(loop);
        return NULL;
    }
    return loop;
}

void event_loop_destroy(ttp_event_loop_t *loop) {
    if (loop == NULL) {
        return;
    }
    if (loop->epfd >= 0) {
        close(loop->epfd);
    }
    free(loop);
}

int event_loop_add(ttp_event_loop_t *loop, int fd, uint32_t events, void *udata) {
    struct epoll_event ev;
    ev.events = to_epoll_events(events) | EPOLLRDHUP;
    ev.data.ptr = udata;
    return epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ev);
}

int event_loop_mod(ttp_event_loop_t *loop, int fd, uint32_t events, void *udata) {
    struct epoll_event ev;
    ev.events = to_epoll_events(events) | EPOLLRDHUP;
    ev.data.ptr = udata;
    return epoll_ctl(loop->epfd, EPOLL_CTL_MOD, fd, &ev);
}

int event_loop_del(ttp_event_loop_t *loop, int fd) {
    return epoll_ctl(loop->epfd, EPOLL_CTL_DEL, fd, NULL);
}

int event_loop_wait(ttp_event_loop_t *loop, ttp_event_t *out, int max_events, int timeout_ms) {
    if (max_events <= 0 || out == NULL) {
        return -1;
    }
    if (max_events > 256) {
        max_events = 256;
    }
    struct epoll_event events[256];
    int n = epoll_wait(loop->epfd, events, max_events, timeout_ms);
    if (n < 0) {
        if (errno == EINTR) {
            return 0;
        }
        return -1;
    }
    for (int i = 0; i < n; i++) {
        out[i].fd = -1;
        out[i].events = from_epoll_events(events[i].events);
        out[i].udata = events[i].data.ptr;
    }
    return n;
}
