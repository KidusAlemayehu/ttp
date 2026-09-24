#include "buffer.h"

#include <stdlib.h>

int ringbuf_init(ttp_ringbuf_t *rb, size_t capacity) {
    if (rb == NULL || capacity == 0) {
        return -1;
    }
    rb->data = malloc(capacity);
    if (rb->data == NULL) {
        rb->cap = 0;
        rb->head = 0;
        rb->tail = 0;
        rb->len = 0;
        return -1;
    }
    rb->cap = capacity;
    rb->head = 0;
    rb->tail = 0;
    rb->len = 0;
    return 0;
}

void ringbuf_free(ttp_ringbuf_t *rb) {
    if (rb == NULL) {
        return;
    }
    free(rb->data);
    rb->data = NULL;
    rb->cap = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->len = 0;
}

size_t ringbuf_readable(const ttp_ringbuf_t *rb) {
    return rb->len;
}

size_t ringbuf_writable(const ttp_ringbuf_t *rb) {
    return rb->cap - rb->len;
}

const uint8_t *ringbuf_read_ptr(const ttp_ringbuf_t *rb, size_t *avail) {
    if (rb->len == 0) {
        *avail = 0;
        return NULL;
    }
    size_t to_end = rb->cap - rb->head;
    *avail = (rb->len < to_end) ? rb->len : to_end;
    return rb->data + rb->head;
}

void ringbuf_consume(ttp_ringbuf_t *rb, size_t n) {
    if (n > rb->len) {
        n = rb->len;
    }
    rb->head = (rb->head + n) % rb->cap;
    rb->len -= n;
    if (rb->len == 0) {
        rb->head = 0;
        rb->tail = 0;
    }
}

uint8_t *ringbuf_write_ptr(ttp_ringbuf_t *rb, size_t *avail) {
    size_t space = rb->cap - rb->len;
    if (space == 0) {
        *avail = 0;
        return NULL;
    }
    size_t to_end = rb->cap - rb->tail;
    *avail = (space < to_end) ? space : to_end;
    return rb->data + rb->tail;
}

void ringbuf_commit_write(ttp_ringbuf_t *rb, size_t n) {
    size_t space = rb->cap - rb->len;
    if (n > space) {
        n = space;
    }
    rb->tail = (rb->tail + n) % rb->cap;
    rb->len += n;
}
