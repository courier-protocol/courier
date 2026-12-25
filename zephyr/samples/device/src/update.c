/*
 * Firmware update of the sample: trust anchors from Kconfig and the local test of a new image.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include <zephyr/dfu/mcuboot.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/util.h>

#include <courier/courier.h>

#include "sensor.h"
#include "update.h"

LOG_MODULE_REGISTER(update, LOG_LEVEL_INF);

static struct courier_fw_trust trust;

#ifdef CONFIG_ARCH_POSIX
#include "cmdline.h"
#include "posix_native_task.h"

/* For the tests: the new image fails its local test, or hangs before the stack starts. */
static bool fail_test;
static bool hang_start;

static void add_options(void)
{
	static struct args_struct_t options[] = {
		{.is_switch = true,
		 .option = "fail_test",
		 .type = 'b',
		 .dest = &fail_test,
		 .descript = "The local test of a new image fails"},
		{.is_switch = true,
		 .option = "hang_start",
		 .type = 'b',
		 .dest = &hang_start,
		 .descript = "The image hangs before it starts Bluetooth and the stack"},
		ARG_TABLE_ENDMARKER,
	};

	native_add_command_line_opts(options);
}
NATIVE_TASK(add_options, PRE_BOOT_1, 1);
#else
static const bool fail_test;
static const bool hang_start;
#endif

void update_test_hang(void)
{
	if (hang_start) {
		LOG_WRN("test: the image hangs before the start");
		k_sleep(K_FOREVER);
	}
}

static void add_key(const char *hex)
{
	uint8_t *key = trust.author_keys[trust.author_key_count];

	if (hex[0] == '\0') {
		return;
	}
	if (hex2bin(hex, strlen(hex), key, 65) != 65) {
		LOG_ERR("an author key is no P-256 point in 130 hex digits");
		return;
	}
	trust.author_key_count++;
}

void update_init(void)
{
	if (hex2bin(CONFIG_SAMPLE_VENDOR_ID, strlen(CONFIG_SAMPLE_VENDOR_ID), trust.vendor_id,
		    16) != 16 ||
	    hex2bin(CONFIG_SAMPLE_CLASS_ID, strlen(CONFIG_SAMPLE_CLASS_ID), trust.class_id, 16) !=
		    16) {
		LOG_ERR("vendor or class identifier has not 32 hex digits");
		return;
	}
	add_key(CONFIG_SAMPLE_AUTHOR_KEY);
	add_key(CONFIG_SAMPLE_AUTHOR_KEY_2);
	if (trust.author_key_count == 0) {
		LOG_WRN("no author key: the device rejects every update");
	}
	courier_fw_trust_set(&trust);
}

/* The start of the Bluetooth host, of the stack and of its storage passed before. */
static bool local_test(void)
{
	int32_t t;

	return !fail_test && sensor_read(&t) == 0;
}

void update_test_new_image(void)
{
	struct mcuboot_img_header h;
	bool passed;
	int r;

	if (boot_read_bank_header(PARTITION_ID(slot0_partition), &h, sizeof(h)) == 0) {
		LOG_INF("image version %u.%u.%u", h.h.v1.sem_ver.major, h.h.v1.sem_ver.minor,
			h.h.v1.sem_ver.revision);
	}
	if (courier_fw_trial_pending()) {
		passed = local_test();
		r = courier_fw_trial_result(passed);
		LOG_INF("local test of the new image %s (%d)", passed ? "passed" : "failed", r);
		return;
	}
	if (CONFIG_SAMPLE_FW_SEQUENCE > 0) {
		/* Fails during an update. The next start repeats it. */
		(void)courier_fw_sequence_set(CONFIG_SAMPLE_FW_SEQUENCE);
	}
}
