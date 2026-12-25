#include <assert.h>
#include <limits.h>
#include <string.h>

#include "worker_queue.h"

static struct worker_event event(enum worker_event_type type, int bridge_idx)
{
	return (struct worker_event) {
		.type = type,
		.bridge_idx = bridge_idx,
	};
}

static void test_order_and_wraparound(void)
{
	struct worker_event_queue queue;
	struct worker_event out;
	unsigned int i;

	worker_event_queue_init(&queue);
	for (i = 0; i < WORKER_CONTROL_LIMIT; i++) {
		struct worker_event in = event(WORKER_EV_BRIDGE_ADD, i);
		assert(worker_event_queue_push(&queue, &in));
	}
	assert(!worker_event_queue_push(&queue,
		&(struct worker_event) { .type = WORKER_EV_BRIDGE_REMOVE }));

	for (i = 0; i < WORKER_CONTROL_LIMIT / 2; i++) {
		assert(worker_event_queue_pop(&queue, &out));
		assert(out.bridge_idx == (int)i);
	}
	for (i = WORKER_CONTROL_LIMIT; i < WORKER_CONTROL_LIMIT + WORKER_CONTROL_LIMIT / 2; i++) {
		struct worker_event in = event(WORKER_EV_BRIDGE_REMOVE, i);
		assert(worker_event_queue_push(&queue, &in));
	}
	for (i = WORKER_CONTROL_LIMIT / 2; i < WORKER_CONTROL_LIMIT + WORKER_CONTROL_LIMIT / 2; i++) {
		assert(worker_event_queue_pop(&queue, &out));
		assert(out.bridge_idx == (int)i);
	}
	assert(!worker_event_queue_pop(&queue, &out));
}

static void test_reserve_and_coalescing(void)
{
	struct worker_event_queue queue;
	struct worker_event out;
	unsigned int i;

	for (i = 0; i <= WORKER_CONTROL_LIMIT; i++) {
		struct worker_event control = event(WORKER_EV_BRIDGE_ADD, 0);
		struct worker_event packet = event(WORKER_EV_RECV_PACKET, 0);
		struct worker_event link = event(WORKER_EV_BRIDGE_EVENT, 0);
		struct worker_event tick = event(WORKER_EV_ONE_SECOND, 0);
		unsigned int j;

		worker_event_queue_init(&queue);
		for (j = 0; j < i; j++)
			assert(worker_event_queue_push(&queue, &control));
		assert(worker_event_queue_push(&queue, &packet));
		assert(worker_event_queue_push(&queue, &link));
		assert(worker_event_queue_push(&queue, &tick));
		for (; j < WORKER_CONTROL_LIMIT; j++)
			assert(worker_event_queue_push(&queue, &control));
		assert(queue.count == WORKER_QUEUE_SIZE);
		assert(!worker_event_queue_push(&queue, &control));
		assert(worker_event_queue_push(&queue, &packet));
		assert(worker_event_queue_push(&queue, &link));
		assert(worker_event_queue_push(&queue, &tick));
		for (j = 0; j < i; j++) {
			assert(worker_event_queue_pop(&queue, &out));
			assert(out.type == control.type);
		}
		assert(worker_event_queue_pop(&queue, &out));
		assert(out.type == packet.type && out.count == 1);
		assert(worker_event_queue_pop(&queue, &out));
		assert(out.type == link.type && out.count == 1);
		assert(worker_event_queue_pop(&queue, &out));
		assert(out.type == tick.type && out.count == 2);
		for (; j < WORKER_CONTROL_LIMIT; j++) {
			assert(worker_event_queue_pop(&queue, &out));
			assert(out.type == control.type);
		}
		assert(!queue.count && !queue.controls);
	}
}

static void test_tick_count(void)
{
	struct worker_event_queue queue;
	struct worker_event tick = event(WORKER_EV_ONE_SECOND, 0);
	struct worker_event out;
	unsigned int i;

	worker_event_queue_init(&queue);
	for (i = 0; i < 1000; i++)
		assert(worker_event_queue_push(&queue, &tick));
	assert(queue.count == 1);
	assert(worker_event_queue_pop(&queue, &out));
	assert(out.type == WORKER_EV_ONE_SECOND && out.count == 1000);

	worker_event_queue_init(&queue);
	tick.count = UINT_MAX;
	assert(worker_event_queue_push(&queue, &tick));
	queue.events[queue.head].count = UINT_MAX;
	assert(worker_event_queue_push(&queue, &tick));
	assert(worker_event_queue_pop(&queue, &out));
	assert(out.count == UINT_MAX);
}

int main(void)
{
	test_order_and_wraparound();
	test_reserve_and_coalescing();
	test_tick_count();
	return 0;
}
