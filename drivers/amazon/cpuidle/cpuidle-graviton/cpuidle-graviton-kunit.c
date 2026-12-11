// SPDX-License-Identifier: GPL-2.0
/**
 * Copyright Amazon.com Inc. or its affiliates.
 * KUnit tests for poll_until().
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#ifndef CONFIG_ARM64
#error "cpuidle-graviton-kunit supports arm64 only"
#endif

#include <linux/kconfig.h>

#if !IS_ENABLED(CONFIG_KUNIT)
#error "cpuidle-graviton-kunit needs CONFIG_KUNIT in the target kernel"
#endif

#include <kunit/test.h>

#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/slab.h>

#include "poll-until.h"

/* The bit these tests poll. */
#define POLL_BIT 5

/* Number of test loops. */
#define PING_PONG_ROUNDS 10000
#define TIMEOUT_LOOPS 10000

/* Long enough that a timeout means the poll is broken, not just slow. */
#define PING_PONG_TIMEOUT_NS (100 * NSEC_PER_MSEC)

struct ping_pong_producer_ctx {
	unsigned long word;
	int transitions;
};

/* Raise POLL_BIT whenever the test side has cleared it. */
static int ping_pong_producer(void *arg)
{
	struct ping_pong_producer_ctx *pctx = arg;

	while (!kthread_should_stop()) {
		if (!(READ_ONCE(pctx->word) & BIT(POLL_BIT))) {
			set_bit(POLL_BIT, &pctx->word);
			pctx->transitions++;
		}

		usleep_range(10, 50);
	}

	return 0;
}

struct noise_producer_ctx {
	unsigned long word;
};

/* Churns bits the test is not polling for. */
static int noise_producer(void *arg)
{
	struct noise_producer_ctx *pctx = arg;
	int set_bit_idx = 1;
	int clear_bit_idx = 0;

	while (!kthread_should_stop()) {
		if (set_bit_idx != POLL_BIT)
			set_bit(set_bit_idx, &pctx->word);
		if (clear_bit_idx != POLL_BIT)
			clear_bit(clear_bit_idx, &pctx->word);

		++set_bit_idx;
		++clear_bit_idx;

		if (set_bit_idx >= BITS_PER_LONG)
			set_bit_idx = 0;
		if (clear_bit_idx >= BITS_PER_LONG)
			clear_bit_idx = 0;

		cond_resched();
	}

	return 0;
}

/* Test case: ns to cycle conversion. */
static void poll_until_ns_conversion(struct kunit *test)
{
	u32 frq = arch_timer_get_cntfrq();

	KUNIT_ASSERT_NE(test, frq, 0);

	KUNIT_EXPECT_EQ(test, poll_until_ns_to_cycles(0), 0);
	KUNIT_EXPECT_EQ(test, poll_until_ns_to_cycles(NSEC_PER_SEC), frq);
	KUNIT_EXPECT_EQ(test, poll_until_ns_to_cycles(NSEC_PER_SEC / 2),
			frq / 2);
}

/*
 * Test case: Ping-pong one bit with a producer thread: it raises the bit
 * whenever it sees it clear, we wait for the bit and clear it again.
 * Each side counts the transitions it caused, and the two must agree.
 */
static void poll_until_bit(struct kunit *test)
{
	u64 timeout_cycles = poll_until_ns_to_cycles(PING_PONG_TIMEOUT_NS);
	struct ping_pong_producer_ctx *pctx;
	struct task_struct *producer;
	int consumed = 0;
	int timeouts = 0;

	/* setup */
	pctx = kunit_kzalloc(test, sizeof(*pctx), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, pctx);

	producer = kthread_run(ping_pong_producer, pctx, "ping_pong_producer");
	KUNIT_ASSERT_FALSE(test, IS_ERR(producer));

	/* test */
	while (consumed < PING_PONG_ROUNDS) {
		unsigned long value;

		value = poll_until(&pctx->word, BIT(POLL_BIT), BIT(POLL_BIT),
				   timeout_cycles);

		if (!(value & BIT(POLL_BIT))) {
			timeouts++;
			break;
		}

		consumed++;

		/*
		 * Deliberately leave the bit set on the last round. The
		 * producer only raises it when it sees it clear, so this is
		 * what stops its count running past ours during teardown.
		 */
		if (consumed < PING_PONG_ROUNDS)
			clear_bit(POLL_BIT, &pctx->word);
	}

	/* teardown */
	kthread_stop(producer);

	/* results, once the producer's count has stopped moving. */
	KUNIT_EXPECT_EQ_MSG(test, timeouts, 0,
			    "timed out waiting for the bit after %d transitions",
			    consumed);
	KUNIT_EXPECT_EQ(test, consumed, PING_PONG_ROUNDS);
	KUNIT_EXPECT_EQ_MSG(test, pctx->transitions, consumed,
			    "producer set the bit %d times, we cleared it %d times",
			    pctx->transitions, consumed);
}

static const u64 timeout_ns_cases[] = {
	1 * NSEC_PER_USEC,
	10 * NSEC_PER_USEC,
	100 * NSEC_PER_USEC,
};

/*
 * Test case: Nothing ever writes the word, so every poll has to run its
 * deadline out. Repeated over a few timeouts to show the deadline tracks
 * the argument.
 */
static void poll_until_timeout(struct kunit *test)
{
	unsigned long word;
	int c, i;

	/* setup */
	word = 0;

	/* test */
	for (c = 0; c < ARRAY_SIZE(timeout_ns_cases); c++) {
		u64 timeout_ns = timeout_ns_cases[c];
		u64 timeout_cycles = poll_until_ns_to_cycles(timeout_ns);
		u64 start, elapsed;
		int matches = 0;

		start = ktime_get_ns();

		for (i = 0; i < TIMEOUT_LOOPS; i++) {
			unsigned long value;

			value = poll_until(&word, BIT(POLL_BIT),
					   BIT(POLL_BIT), timeout_cycles);

			if (value & BIT(POLL_BIT))
				matches++;

			cond_resched();
		}

		elapsed = ktime_get_ns() - start;

		KUNIT_EXPECT_EQ_MSG(test, matches, 0,
				    "the bit is never set, but %d of %d polls matched at %llu ns",
				    matches, TIMEOUT_LOOPS, timeout_ns);
		KUNIT_EXPECT_GE_MSG(test, elapsed,
				    (u64)TIMEOUT_LOOPS * timeout_ns,
				    "%d polls at %llu ns returned in %llu ns total",
				    TIMEOUT_LOOPS, timeout_ns, elapsed);
	}
}

/*
 * Test case: The same timeouts again, but with a producer storing to the
 * same word the whole time. Those stores wake the poll's wfe early and
 * leave the unmasked bits changing under it, and it still has to wait
 * the deadline out.
 */
static void poll_until_timeout_with_noise(struct kunit *test)
{
	struct noise_producer_ctx *pctx;
	struct task_struct *producer;
	int c, i;

	/* setup */
	pctx = kunit_kzalloc(test, sizeof(*pctx), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, pctx);

	producer = kthread_run(noise_producer, pctx, "noise_producer");
	KUNIT_ASSERT_FALSE(test, IS_ERR(producer));

	/* test */
	for (c = 0; c < ARRAY_SIZE(timeout_ns_cases); c++) {
		u64 timeout_ns = timeout_ns_cases[c];
		u64 timeout_cycles = poll_until_ns_to_cycles(timeout_ns);
		u64 start, elapsed;
		int matches = 0;

		start = ktime_get_ns();

		for (i = 0; i < TIMEOUT_LOOPS; i++) {
			unsigned long value;

			value = poll_until(&pctx->word, BIT(POLL_BIT),
					   BIT(POLL_BIT), timeout_cycles);

			if (value & BIT(POLL_BIT))
				matches++;

			cond_resched();
		}

		elapsed = ktime_get_ns() - start;

		KUNIT_EXPECT_EQ_MSG(test, matches, 0,
				    "the bit is never set, but %d of %d polls matched at %llu ns",
				    matches, TIMEOUT_LOOPS, timeout_ns);
		KUNIT_EXPECT_GE_MSG(test, elapsed,
				    (u64)TIMEOUT_LOOPS * timeout_ns,
				    "%d polls at %llu ns returned in %llu ns total",
				    TIMEOUT_LOOPS, timeout_ns, elapsed);
	}

	/* teardown */
	kthread_stop(producer);

	/* The noise has to have been landing on bits the poll ignored. */
	KUNIT_EXPECT_EQ_MSG(test, READ_ONCE(pctx->word) & BIT(POLL_BIT), 0UL,
			    "noise producer touched the polled bit");
}

static struct kunit_case poll_until_test_cases[] = {
	KUNIT_CASE(poll_until_ns_conversion),
	KUNIT_CASE(poll_until_bit),
	KUNIT_CASE(poll_until_timeout),
	KUNIT_CASE(poll_until_timeout_with_noise),
	{}
};

static struct kunit_suite poll_until_test_suite = {
	.name = "poll_until",
	.test_cases = poll_until_test_cases,
};

kunit_test_suite(poll_until_test_suite);

MODULE_DESCRIPTION("KUnit tests for poll_until()");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Haris Okanovic <harisokn@amazon.com>");
