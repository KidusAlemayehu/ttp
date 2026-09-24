#ifndef BUFFER_H
#define BUFFER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t head;
    size_t tail;
    size_t len;
} ttp_ringbuf_t;

int ringbuf_init(ttp_ringbuf_t *rb, size_t capacity);
void ringbuf_free(ttp_ringbuf_t *rb);

size_t ringbuf_readable(const ttp_ringbuf_t *rb);
size_t ringbuf_writable(const ttp_ringbuf_t *rb);

const uint8_t *ringbuf_read_ptr(const ttp_ringbuf_t *rb, size_t *avail);
void ringbuf_consume(ttp_ringbuf_t *rb, size_t n);

uint8_t *ringbuf_write_ptr(ttp_ringbuf_t *rb, size_t *avail);
void ringbuf_commit_write(ttp_ringbuf_t *rb, size_t n);

#endif /* BUFFER_H */
