// SPDX-License-Identifier: GPL-2.0
/**
 * Copyright Amazon.com Inc. or its affiliates.
 * AWS Graviton cpuidle driver.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kconfig.h>

#if !IS_ENABLED(CONFIG_ARM64)
#error "cpuidle-graviton supports arm64 only"
#endif

#if !IS_ENABLED(CONFIG_ACPI)
#error "cpuidle-graviton needs CONFIG_ACPI to identify the platform"
#endif

#include <linux/acpi.h>
#include <linux/cpu.h>
#include <linux/cpuidle.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/sched/clock.h>
#include <linux/sched/idle.h>
#include <linux/thread_info.h>

#include <asm/arch_timer.h>

#include "poll-until.h"

#if !defined(TIF_POLLING_NRFLAG) || !defined(_TIF_POLLING_NRFLAG)
#error "cpuidle-graviton needs TIF_POLLING_NRFLAG and _TIF_POLLING_NRFLAG in arch/arm64/include/asm/thread_info.h"
#endif

#if !defined(TIF_NEED_RESCHED) || !defined(_TIF_NEED_RESCHED)
#error "cpuidle-graviton needs TIF_NEED_RESCHED and _TIF_NEED_RESCHED in arch/arm64/include/asm/thread_info.h"
#endif

/* How long to poll in ns until going idle. */
#define POLL_LIMIT_NS (1 * NSEC_PER_MSEC)

/* The POLL_LIMIT_NS in arch timer cycles, computed at init. */
static u64 poll_limit_cycles __read_mostly;

static struct cpuidle_device __percpu *cpuidle_graviton_devices;
static enum cpuhp_state cpuidle_graviton_hp_state;

static __cpuidle int cpuidle_graviton_poll(
	struct cpuidle_device *dev, struct cpuidle_driver *drv, int index)
{
	unsigned long *flags_addr = &current_thread_info()->flags;
	unsigned long flags;

	dev->poll_time_limit = false;

	raw_local_irq_enable();
	if (!current_set_polling_and_test()) {
		flags = poll_until(flags_addr, _TIF_NEED_RESCHED,
			_TIF_NEED_RESCHED, poll_limit_cycles);

		/* poll_until() timed out if the flag is still not set. */
		dev->poll_time_limit = !(flags & _TIF_NEED_RESCHED);
	}
	raw_local_irq_disable();

	current_clr_polling();

	return index;
}

static __cpuidle int cpuidle_graviton_default(
	struct cpuidle_device *dev, struct cpuidle_driver *drv, int index)
{
	if (current_clr_polling_and_test())
		return index;

	arch_cpu_idle();
	return index;
}

static struct cpuidle_driver cpuidle_graviton_driver = {
	.name = "cpuidle_graviton",
	.states = {
		{
			.name = "gv_poll",
			.desc = "cpuidle_graviton_poll",
			.exit_latency_ns = 0,
			.target_residency_ns = 0,
			.power_usage = -1,
			.enter = cpuidle_graviton_poll,
			.flags = CPUIDLE_FLAG_POLLING,
		},
		{
			.name = "gv_default",
			.desc = "cpuidle_graviton_default",
			.exit_latency_ns = (1 * NSEC_PER_USEC),
			.target_residency_ns = POLL_LIMIT_NS,
			.power_usage = -1,
			.enter = cpuidle_graviton_default,
			.flags = 0,
		},
	},
	.safe_state_index = 0,
	.state_count = 2,
};

static int cpuidle_graviton_cpu_online(unsigned int cpu)
{
	struct cpuidle_device *dev;

	dev = per_cpu_ptr(cpuidle_graviton_devices, cpu);
	if (!dev->registered) {
		dev->cpu = cpu;
		if (cpuidle_register_device(dev)) {
			pr_notice("cpuidle_register_device %d failed!\n", cpu);
			return -EIO;
		}
	}

	return 0;
}

static int cpuidle_graviton_cpu_offline(unsigned int cpu)
{
	struct cpuidle_device *dev;

	dev = per_cpu_ptr(cpuidle_graviton_devices, cpu);
	if (dev->registered) {
		cpuidle_unregister_device(dev);
	}

	return 0;
}

static void cpuidle_graviton_uninit(void)
{
	if (cpuidle_graviton_hp_state) {
		cpuhp_remove_state(cpuidle_graviton_hp_state);
		cpuidle_graviton_hp_state = 0;
	}

	cpuidle_unregister_driver(&cpuidle_graviton_driver);

	free_percpu(cpuidle_graviton_devices);
	cpuidle_graviton_devices = NULL;
}

static bool __init awsnitro_detect_via_acpi(void)
{
	if (acpi_disabled)
		return false;

	/* hypervisor_id is only available in ACPI v6+. */
	if (acpi_gbl_FADT.header.revision < 6)
		return false;

	if (strncmp((char *)&acpi_gbl_FADT.hypervisor_id, "AWSNITRO", 8) != 0)
		return false;

	return true;
}

static int __init cpuidle_graviton_init(void)
{
	int ret;
	u32 rate;
	struct cpuidle_driver *drv = &cpuidle_graviton_driver;

	if (!awsnitro_detect_via_acpi())
		return -ENODEV;

	/* arch_timer_evtstrm_available() is not exported to modules */
	if (!arch_timer_have_evtstrm_feature()) {
		pr_notice("arch timer event stream unavailable\n");
		return -ENODEV;
	}

	rate = arch_timer_get_cntfrq();
	if (!rate) {
		pr_notice("arch timer frequency unavailable\n");
		return -ENODEV;
	}
	poll_limit_cycles = poll_until_ns_to_cycles(POLL_LIMIT_NS);

	ret = cpuidle_register_driver(drv);
	if (ret < 0)
		return ret;

	cpuidle_graviton_devices = alloc_percpu(struct cpuidle_device);
	if (cpuidle_graviton_devices == NULL) {
		cpuidle_unregister_driver(drv);
		return -ENOMEM;
	}

	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN,
				"cpuidle/cpuidle_graviton:online",
				cpuidle_graviton_cpu_online,
				cpuidle_graviton_cpu_offline);
	if (ret < 0) {
		cpuidle_graviton_uninit();
	} else {
		cpuidle_graviton_hp_state = ret;
		pr_info("registered on AWSNITRO system\n");
		ret = 0;
	}

	return ret;
}

static void __exit cpuidle_graviton_exit(void)
{
	cpuidle_graviton_uninit();
}

module_init(cpuidle_graviton_init);
module_exit(cpuidle_graviton_exit);
MODULE_DESCRIPTION("AWS Graviton cpuidle driver");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Haris Okanovic <harisokn@amazon.com>");
