/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright Amazon.com Inc. or its affiliates.
 * Bounded poll of a memory word.
 */

#ifndef CPUIDLE_GRAVITON_POLL_UNTIL_H
#define CPUIDLE_GRAVITON_POLL_UNTIL_H

#include <linux/time64.h>
#include <linux/types.h>

#include <asm/alternative.h>
#include <asm/arch_timer.h>
#include <asm/sysreg.h>

/* Read arch timer into @reg */
#define READ_CNTVCT(reg) \
	ALTERNATIVE( \
		"isb\n mrs " reg ", cntvct_el0", \
		"nop\n " __mrs_s(reg, SYS_CNTVCTSS_EL0), \
		ARM64_HAS_ECV \
	)

/* Convert @ns to arch timer cycles for poll_until() */
static __always_inline u64 poll_until_ns_to_cycles(u64 ns)
{
	return (ns * arch_timer_get_cntfrq()) / NSEC_PER_SEC;
}

/*
 * Poll @addr until "*addr & mask == val", or until @timeout_cycles of
 * the arch timer elapses. Returns the last value read from @addr, so
 * callers can differentiate a match from timeout.
 */
static __always_inline unsigned long poll_until(
	unsigned long *addr, unsigned long mask, unsigned long val,
	u64 timeout_cycles)
{
	unsigned long value, masked;
	u64 now, deadline;

	asm volatile(
			READ_CNTVCT("%[now]") /* sample the clock */
			"add	%[deadline], %[now], %[timeout_cycles]\n" /* deadline */
			"sevl\n" /* prime wfe */
			"wfe\n" /* prime wfe, never waits here */
			"1:\n" /* start of polling loop */
			"ldxr %[value], %[addr]\n" /* read addr, arm monitor */
			"and %[masked], %[value], %[mask]\n" /* apply mask */
			"cmp %[masked], %[val]\n" /* compare against val */
			"b.eq 2f\n" /* stop waiting on a match */
			"wfe\n" /* else, wait for change, event stream, or interrupt */
			READ_CNTVCT("%[now]") /* sample the clock again */
			"cmp %[now], %[deadline]\n" /* check deadline */
			"b.lo 1b\n" /* try again */
			"2:\n" /* exit point */
		: [value] "=&r" (value),
			[masked] "=&r" (masked),
			[now] "=&r" (now),
			[deadline] "=&r" (deadline)
		: [addr] "Q" (*addr),
			[mask] "r" (mask),
			[val] "r" (val),
			[timeout_cycles] "r" (timeout_cycles)
		: "cc"
	);

	return value;
}

#endif /* CPUIDLE_GRAVITON_POLL_UNTIL_H */
