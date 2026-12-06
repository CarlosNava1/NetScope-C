
#ifndef NETSCOPE_RING_BUFFER_H
#define NETSCOPE_RING_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#define RING_BUFFER_CAPACITY 1024

typedef struct {
    uint8_t *data;
    size_t length;
} packet_buffer_item_t;

typedef struct {
    packet_buffer_item_t items[RING_BUFFER_CAPACITY];

    size_t head;
    size_t tail;
    size_t count;

    bool closed;

    pthread_mutex_t mutex;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;

    bool initialized;
} ring_buffer_t;

/* Initialize the ring buffer */
int ring_buffer_init(ring_buffer_t *buffer);

/* Insert a packet, waiting if the buffer is full */
bool ring_buffer_push(
    ring_buffer_t *buffer,
    const uint8_t *data,
    size_t length
);

/* Insert a packet without waiting if the buffer is full */
bool ring_buffer_try_push(
    ring_buffer_t *buffer,
    const uint8_t *data,
    size_t length
);

/* Retrieve a packet, waiting while the buffer is empty */
bool ring_buffer_pop(
    ring_buffer_t *buffer,
    packet_buffer_item_t *item
);

/* Return the current number of queued packets */
size_t ring_buffer_count(ring_buffer_t *buffer);

/* Close the buffer and wake waiting threads */
void ring_buffer_close(ring_buffer_t *buffer);

/* Release all resources */
void ring_buffer_destroy(ring_buffer_t *buffer);

#endif
