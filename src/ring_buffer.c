
#include "ring_buffer.h"

#include <stdlib.h>
#include <string.h>

/* Internal insertion implementation */
static bool ring_buffer_insert(
    ring_buffer_t *buffer,
    const uint8_t *data,
    size_t length,
    bool wait_if_full
)
{
    if (buffer == NULL || data == NULL || length == 0 ||
        !buffer->initialized) {
        return false;
    }

    uint8_t *copy = malloc(length);

    if (copy == NULL) {
        return false;
    }

    memcpy(copy, data, length);

    pthread_mutex_lock(&buffer->mutex);

    while (buffer->count == RING_BUFFER_CAPACITY &&
           !buffer->closed &&
           wait_if_full) {
        pthread_cond_wait(&buffer->not_full, &buffer->mutex);
    }

    if (buffer->closed ||
        buffer->count == RING_BUFFER_CAPACITY) {

        pthread_mutex_unlock(&buffer->mutex);
        free(copy);

        return false;
    }

    buffer->items[buffer->tail].data = copy;
    buffer->items[buffer->tail].length = length;

    buffer->tail =
        (buffer->tail + 1) % RING_BUFFER_CAPACITY;

    buffer->count++;

    pthread_cond_signal(&buffer->not_empty);

    pthread_mutex_unlock(&buffer->mutex);

    return true;
}

/* Initialize the ring buffer */
int ring_buffer_init(ring_buffer_t *buffer)
{
    if (buffer == NULL) {
        return -1;
    }

    memset(buffer, 0, sizeof(*buffer));

    if (pthread_mutex_init(&buffer->mutex, NULL) != 0) {
        return -1;
    }

    if (pthread_cond_init(&buffer->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&buffer->mutex);
        return -1;
    }

    if (pthread_cond_init(&buffer->not_full, NULL) != 0) {
        pthread_cond_destroy(&buffer->not_empty);
        pthread_mutex_destroy(&buffer->mutex);
        return -1;
    }

    buffer->initialized = true;

    return 0;
}

/* Insert a packet, waiting if the buffer is full */
bool ring_buffer_push(
    ring_buffer_t *buffer,
    const uint8_t *data,
    size_t length
)
{
    return ring_buffer_insert(
        buffer,
        data,
        length,
        true
    );
}

/* Insert a packet without waiting if the buffer is full */
bool ring_buffer_try_push(
    ring_buffer_t *buffer,
    const uint8_t *data,
    size_t length
)
{
    return ring_buffer_insert(
        buffer,
        data,
        length,
        false
    );
}

/* Retrieve a packet */
bool ring_buffer_pop(
    ring_buffer_t *buffer,
    packet_buffer_item_t *item
)
{
    if (buffer == NULL || item == NULL ||
        !buffer->initialized) {
        return false;
    }

    pthread_mutex_lock(&buffer->mutex);

    while (buffer->count == 0 && !buffer->closed) {
        pthread_cond_wait(&buffer->not_empty, &buffer->mutex);
    }

    if (buffer->count == 0) {
        pthread_mutex_unlock(&buffer->mutex);
        return false;
    }

    *item = buffer->items[buffer->head];

    buffer->items[buffer->head].data = NULL;
    buffer->items[buffer->head].length = 0;

    buffer->head =
        (buffer->head + 1) % RING_BUFFER_CAPACITY;

    buffer->count--;

    pthread_cond_signal(&buffer->not_full);

    pthread_mutex_unlock(&buffer->mutex);

    return true;
}

/* Return the current number of queued packets */
size_t ring_buffer_count(ring_buffer_t *buffer)
{
    if (buffer == NULL || !buffer->initialized) {
        return 0;
    }

    pthread_mutex_lock(&buffer->mutex);
    size_t count = buffer->count;
    pthread_mutex_unlock(&buffer->mutex);

    return count;
}

/* Close the buffer */
void ring_buffer_close(ring_buffer_t *buffer)
{
    if (buffer == NULL || !buffer->initialized) {
        return;
    }

    pthread_mutex_lock(&buffer->mutex);

    buffer->closed = true;

    pthread_cond_broadcast(&buffer->not_empty);
    pthread_cond_broadcast(&buffer->not_full);

    pthread_mutex_unlock(&buffer->mutex);
}

/* Release all resources */
void ring_buffer_destroy(ring_buffer_t *buffer)
{
    if (buffer == NULL || !buffer->initialized) {
        return;
    }

    ring_buffer_close(buffer);

    pthread_mutex_lock(&buffer->mutex);

    for (size_t i = 0; i < RING_BUFFER_CAPACITY; i++) {
        free(buffer->items[i].data);

        buffer->items[i].data = NULL;
        buffer->items[i].length = 0;
    }

    buffer->count = 0;

    pthread_mutex_unlock(&buffer->mutex);

    pthread_cond_destroy(&buffer->not_empty);
    pthread_cond_destroy(&buffer->not_full);
    pthread_mutex_destroy(&buffer->mutex);

    buffer->initialized = false;
}
