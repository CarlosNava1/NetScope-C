
#include "ring_buffer.h"

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_PACKET_COUNT 10000

typedef struct {
    ring_buffer_t *buffer;
    uint32_t packet_count;
} test_context_t;

/* Test 1: Initialization */
static void test_initialization(void)
{
    ring_buffer_t buffer;

    assert(ring_buffer_init(&buffer) == 0);

    assert(buffer.count == 0);
    assert(buffer.head == 0);
    assert(buffer.tail == 0);
    assert(!buffer.closed);

    ring_buffer_destroy(&buffer);

    printf("[PASS] Ring buffer initialization\n");
}

/* Test 2: FIFO insertion and extraction */
static void test_fifo_operations(void)
{
    ring_buffer_t buffer;
    assert(ring_buffer_init(&buffer) == 0);

    uint32_t values[] = {100, 200, 300};

    for (size_t i = 0; i < 3; i++) {
        assert(ring_buffer_try_push(
            &buffer,
            (const uint8_t *)&values[i],
            sizeof(values[i])
        ));
    }

    for (size_t i = 0; i < 3; i++) {
        packet_buffer_item_t item;

        assert(ring_buffer_pop(&buffer, &item));
        assert(item.length == sizeof(uint32_t));

        uint32_t received;
        memcpy(&received, item.data, sizeof(received));

        assert(received == values[i]);

        free(item.data);
    }

    assert(buffer.count == 0);

    ring_buffer_destroy(&buffer);

    printf("[PASS] FIFO insertion and extraction\n");
}

/* Test 3: Full buffer rejects non-blocking insertion */
static void test_buffer_capacity(void)
{
    ring_buffer_t buffer;
    assert(ring_buffer_init(&buffer) == 0);

    uint32_t value = 1234;

    for (size_t i = 0; i < RING_BUFFER_CAPACITY; i++) {
        assert(ring_buffer_try_push(
            &buffer,
            (const uint8_t *)&value,
            sizeof(value)
        ));
    }

    assert(buffer.count == RING_BUFFER_CAPACITY);

    assert(!ring_buffer_try_push(
        &buffer,
        (const uint8_t *)&value,
        sizeof(value)
    ));

    packet_buffer_item_t item;

    assert(ring_buffer_pop(&buffer, &item));
    free(item.data);

    assert(buffer.count == RING_BUFFER_CAPACITY - 1);

    ring_buffer_destroy(&buffer);

    printf("[PASS] Buffer capacity and full handling\n");
}

/* Test 4: Closing the buffer */
static void test_buffer_close(void)
{
    ring_buffer_t buffer;
    assert(ring_buffer_init(&buffer) == 0);

    uint32_t value = 5678;

    assert(ring_buffer_try_push(
        &buffer,
        (const uint8_t *)&value,
        sizeof(value)
    ));

    ring_buffer_close(&buffer);

    assert(buffer.closed);

    /* New insertions must fail */
    assert(!ring_buffer_try_push(
        &buffer,
        (const uint8_t *)&value,
        sizeof(value)
    ));

    /* Existing items must still be retrievable */
    packet_buffer_item_t item;

    assert(ring_buffer_pop(&buffer, &item));

    uint32_t received;
    memcpy(&received, item.data, sizeof(received));

    assert(received == value);

    free(item.data);

    /* Closed and empty: pop must return false */
    assert(!ring_buffer_pop(&buffer, &item));

    ring_buffer_destroy(&buffer);

    printf("[PASS] Buffer close and shutdown\n");
}

/* Producer thread */
static void *producer_thread(void *argument)
{
    test_context_t *context = argument;

    for (uint32_t i = 0; i < context->packet_count; i++) {
        if (!ring_buffer_push(
            context->buffer,
            (const uint8_t *)&i,
            sizeof(i)
        )) {
            ring_buffer_close(context->buffer);
            return (void *)1;
        }
    }

    ring_buffer_close(context->buffer);

    return NULL;
}

/* Consumer thread */
static void *consumer_thread(void *argument)
{
    test_context_t *context = argument;

    uint32_t expected = 0;
    packet_buffer_item_t item;

    while (ring_buffer_pop(context->buffer, &item)) {
        assert(item.length == sizeof(uint32_t));

        uint32_t received;
        memcpy(&received, item.data, sizeof(received));

        assert(received == expected);

        expected++;

        free(item.data);
    }

    assert(expected == context->packet_count);

    return NULL;
}

/* Test 5: Concurrent producer and consumer */
static void test_concurrent_producer_consumer(void)
{
    ring_buffer_t buffer;
    assert(ring_buffer_init(&buffer) == 0);

    test_context_t context = {
        .buffer = &buffer,
        .packet_count = TEST_PACKET_COUNT
    };

    pthread_t producer;
    pthread_t consumer;

    assert(pthread_create(
        &consumer,
        NULL,
        consumer_thread,
        &context
    ) == 0);

    assert(pthread_create(
        &producer,
        NULL,
        producer_thread,
        &context
    ) == 0);

    void *producer_result = NULL;

    assert(pthread_join(producer, &producer_result) == 0);
    assert(pthread_join(consumer, NULL) == 0);

    assert(producer_result == NULL);
    assert(buffer.count == 0);

    ring_buffer_destroy(&buffer);

    printf("[PASS] Concurrent producer/consumer (10000 packets)\n");
}

int main(void)
{
    printf("\n");
    printf("====================================\n");
    printf("     NetScope-C Ring Buffer Tests   \n");
    printf("====================================\n");

    test_initialization();
    test_fifo_operations();
    test_buffer_capacity();
    test_buffer_close();
    test_concurrent_producer_consumer();

    printf("------------------------------------\n");
    printf("All ring buffer tests passed!\n");
    printf("====================================\n");

    return 0;
}
