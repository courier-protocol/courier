/*
 * Courier device sample.
 *
 *   Uplink   POST temp        sensor value as text, "21.50", once per interval
 *   Downlink POST identify    command: the LED is on for the given seconds, "1" to "300"
 *   Downlink PUT  interval    configuration: seconds between two values, "10" to "86400"
 *            GET  interval    reads the value in use
 *
 * All payloads are text, to keep the sample short. The device stores the interval before it
 * confirms the request.
 *
 * With CONFIG_COURIER_FW_UPDATE the device accepts signed firmware (update.c).
 *
 * Provision the device in the shell:
 *   courier provision <subject>
 *   courier bind <server-name> <cred_r in hex>
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/reboot.h>

#include <courier/courier.h>

#include "sensor.h"
#include "update.h"

LOG_MODULE_REGISTER(app, LOG_LEVEL_INF);

/* MCUboot runs before this image and sets the debug port in its own start code. */
BUILD_ASSERT(!(IS_ENABLED(CONFIG_NRF_APPROTECT_LOCK) && IS_ENABLED(CONFIG_BOOTLOADER_MCUBOOT)) ||
		     IS_ENABLED(CONFIG_SAMPLE_BOOTLOADER_LOCKS_DEBUG_PORT),
	     "The debug port lock needs MCUboot with the lock: build with sysbuild and "
	     "-DSB_CONFIG_SAMPLE_PRODUCTION=y, not with production.conf alone.");

#define INTERVAL_MIN_S     10U
#define INTERVAL_MAX_S     86400U
#define INTERVAL_DEFAULT_S 900U
#define IDENTIFY_MAX_S     300U
/* Pause before the reset after a failed start. */
#define START_RETRY_S      10

/* Record of the application (courier_data_*): 4 bytes, big endian. */
#define DATA_INTERVAL 1

static const struct gpio_dt_spec led = GPIO_DT_SPEC_GET_OR(DT_ALIAS(led0), gpios, {0});
static atomic_t interval_s = ATOMIC_INIT(INTERVAL_DEFAULT_S);
/* Ends the pause of the main thread: a new interval or an active binding. */
static K_SEM_DEFINE(wake, 0, 1);

static void led_set(bool on)
{
	if (led.port != NULL) {
		(void)gpio_pin_set_dt(&led, on ? 1 : 0);
	}
	LOG_INF("led %s", on ? "on" : "off");
}

static void led_off_fn(struct k_work *work)
{
	ARG_UNUSED(work);
	led_set(false);
}
static K_WORK_DELAYABLE_DEFINE(led_off, led_off_fn);

/* Decimal number without sign, at most 6 digits. The payload is no C string. */
static int parse_number(const uint8_t *p, size_t len, uint32_t min, uint32_t max, uint32_t *out)
{
	uint32_t v = 0;

	if (len == 0 || len > 6) {
		return -EINVAL;
	}
	for (size_t i = 0; i < len; i++) {
		if (p[i] < '0' || p[i] > '9') {
			return -EINVAL;
		}
		v = v * 10U + (p[i] - '0');
	}
	if (v < min || v > max) {
		return -ERANGE;
	}
	*out = v;
	return 0;
}

static void load_interval(void)
{
	uint8_t b[4];
	int r = courier_data_load(DATA_INTERVAL, b, sizeof(b));
	uint32_t v;

	if (r != sizeof(b)) {
		if (r != -ENOENT) {
			LOG_WRN("stored interval unusable (%d), default in use", r);
		}
		return;
	}
	v = sys_get_be32(b);
	if (v >= INTERVAL_MIN_S && v <= INTERVAL_MAX_S) {
		atomic_set(&interval_s, (atomic_val_t)v);
	}
}

static uint8_t set_interval(const struct courier_request *request)
{
	uint8_t b[4];
	uint32_t v;

	if (parse_number(request->payload, request->payload_len, INTERVAL_MIN_S, INTERVAL_MAX_S,
			 &v) != 0) {
		return COURIER_CODE_BAD_REQUEST;
	}
	sys_put_be32(v, b);
	if (courier_data_store(DATA_INTERVAL, b, sizeof(b)) != 0) {
		return COURIER_CODE_INTERNAL_ERROR;
	}
	atomic_set(&interval_s, (atomic_val_t)v);
	LOG_INF("interval %u s", v);
	k_sem_give(&wake);
	return COURIER_CODE_CHANGED;
}

static uint8_t identify(const struct courier_request *request)
{
	uint32_t seconds;

	if (parse_number(request->payload, request->payload_len, 1, IDENTIFY_MAX_S, &seconds) !=
	    0) {
		return COURIER_CODE_BAD_REQUEST;
	}
	LOG_INF("identify for %u s", seconds);
	led_set(true);
	(void)k_work_reschedule(&led_off, K_SECONDS(seconds));
	return COURIER_CODE_CHANGED;
}

static uint32_t on_freshness(const struct courier_request *request, void *user_data)
{
	ARG_UNUSED(user_data);

	if (request->code == COURIER_CODE_GET) {
		return 0;
	}
	if (strcmp(request->path, "interval") == 0) {
		return COURIER_FRESH_STATE_S;
	}
	/* A physical effect, and everything that this function does not know. */
	return COURIER_FRESH_ACTION_S;
}

/* Runs in the Courier thread. */
static void on_request(const struct courier_request *request, struct courier_response *response,
		       void *user_data)
{
	ARG_UNUSED(user_data);

	if (strcmp(request->path, "identify") == 0) {
		response->code = request->code == COURIER_CODE_POST
					 ? identify(request)
					 : COURIER_CODE_METHOD_NOT_ALLOWED;
	} else if (strcmp(request->path, "interval") == 0) {
		if (request->code == COURIER_CODE_PUT) {
			response->code = set_interval(request);
		} else if (request->code == COURIER_CODE_GET) {
			int n = snprintf((char *)response->payload, response->payload_cap, "%u",
					 (unsigned int)atomic_get(&interval_s));

			if (n > 0 && (size_t)n < response->payload_cap) {
				response->payload_len = (size_t)n;
				response->content_format = COURIER_FORMAT_TEXT;
				response->code = COURIER_CODE_CONTENT;
			}
		} else {
			response->code = COURIER_CODE_METHOD_NOT_ALLOWED;
		}
	} else {
		response->code = COURIER_CODE_NOT_FOUND;
	}
}

static void on_uplink_done(uint32_t id, enum courier_uplink_status status, uint8_t code,
			   const uint8_t *payload, size_t payload_len, void *user_data)
{
	ARG_UNUSED(payload);
	ARG_UNUSED(payload_len);
	ARG_UNUSED(user_data);

	if (status == COURIER_UPLINK_RESPONSE) {
		LOG_INF("uplink %u: response %u.%02u", id, code >> 5, code & 0x1f);
	} else {
		LOG_WRN("uplink %u expired", id);
	}
}

static void on_binding_event(uint8_t binding, enum courier_binding_event event, void *user_data)
{
	ARG_UNUSED(binding);
	ARG_UNUSED(user_data);

	if (event == COURIER_BINDING_ACTIVE) {
		/* A new binding gets a value now and not after the interval. */
		k_sem_give(&wake);
	}
}

static const struct courier_callbacks callbacks = {
	.freshness = on_freshness,
	.request = on_request,
	.uplink_done = on_uplink_done,
	.binding_event = on_binding_event,
};

static void report(void)
{
	struct courier_status status;
	int32_t t;
	char text[16];
	int n, r;

	/* Without a complete handshake a value would wait in the queue and be old. */
	if (courier_status_get(&status) != 0 || (status.active & BIT(0)) == 0) {
		return;
	}
	r = sensor_read(&t);
	if (r != 0) {
		LOG_WRN("sensor: %d", r);
		return;
	}
	n = snprintf(text, sizeof(text), "%s%d.%02d", t < 0 ? "-" : "", (int)(t < 0 ? -t : t) / 100,
		     (int)(t < 0 ? -t : t) % 100);
	r = courier_send(0, COURIER_CODE_POST, "temp", COURIER_FORMAT_TEXT, (const uint8_t *)text,
			 (size_t)n, 0, NULL);
	/* If the queue is full, the next report has the newer value. */
	if (r != 0) {
		LOG_WRN("courier_send: %d", r);
	} else {
		LOG_INF("temp %s queued", text);
	}
}

/* A device that does not start can get no repair over the radio. The reset is the only way
 * on: if this image runs for a trial, MCUboot restores the previous image. Otherwise the same
 * image starts again, and the pause limits the rate.
 */
static void start_failed(const char *what, int r)
{
	LOG_ERR("%s: %d, reset in %d s", what, r, START_RETRY_S);
	k_sleep(K_SECONDS(START_RETRY_S));
	sys_reboot(SYS_REBOOT_COLD);
}

int main(void)
{
	int r;

	update_test_hang();
	r = bt_enable(NULL);
	if (r != 0) {
		start_failed("bt_enable", r);
		return 0;
	}
	if (led.port != NULL && gpio_is_ready_dt(&led)) {
		(void)gpio_pin_configure_dt(&led, GPIO_OUTPUT_INACTIVE);
	}
	update_init();
	r = courier_start(&callbacks, NULL);
	if (r != 0) {
		start_failed("courier_start", r);
		return 0;
	}
	load_interval();
	LOG_INF("Courier device sample. Experimental, no cryptographic review.");
	LOG_INF("%s sensor, interval %u s", sensor_simulated ? "simulated" : "chip temperature",
		(unsigned int)atomic_get(&interval_s));

	/* bt_enable, courier_start and load_interval ran before this line. */
	update_test_new_image();

	for (;;) {
		report();
		(void)k_sem_take(&wake, K_SECONDS(atomic_get(&interval_s)));
	}
	return 0;
}
