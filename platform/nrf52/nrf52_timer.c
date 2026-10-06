/*
 * ReadySTX - nRF52 radio clock on a dedicated TIMER peripheral
 *
 * The TIMER instance comes from the devicetree chosen node
 * "readystx,timer"; the module CMake passes its base address as
 * RSTX_TIMER_BASE_ADDR and enforces that the node stays disabled so no
 * Zephyr driver claims it. CC usage is documented in nrf52_private.h.
 *
 * The port declares a 64-bit counter on a TIMER that counts 32 bits,
 * so radio time is the TIMER's count extended in software - each
 * reading adds the TIMER's advance since the previous one
 * (nrf52_bridge.h) - plus an offset. The extension is exact while two
 * readings are less than one TIMER period (2^32 ticks, 268 s at 16
 * MHz) apart, and a kernel timer reads the counter every 2^30 ticks of
 * it so that no idle interval, however long, breaks that.
 *
 * The offset exists because the counter does not run in `SLEEP`. The
 * port releases the HF crystal there and only there, and the TIMER is
 * STOPPED across that interval rather than left counting on the
 * internal oscillator: PCLK16M follows the crystal only while something
 * holds it, and a TIMER counting on the oscillator's percent-class rate
 * is the silent failure the bridge exists to refuse. The bridge at the
 * bottom of this file is what makes the stop legitimate - the always-on
 * 32.768 kHz counter measures the interval, nrf52_bridge.h converts it
 * exactly, and the difference between that and what the restarted TIMER
 * reads lands in the offset. Every function here therefore has a raw
 * half and a radio-time half, and the raw value never leaves the file.
 *
 * The CC arm procedure is load-bearing: park the outgoing CC at
 * now + 2^31 BEFORE clearing the COMPARE event - until the new CC value
 * is written the channel still holds the previous target, and on a busy
 * channel that old target routinely reaches the counter inside this
 * function; parking first makes "cancelled" mean "cannot fire", so the
 * post-__DMB event re-check can only be tripped by the target this call
 * just armed. A target the counter reached before the write landed
 * raises no event at all, so the arm also reads the counter after the
 * write and refuses a target that reading has reached. That reading is
 * what decides whether a written target is kept: the arm measures no
 * distance from its own entry sample, because its path from that sample
 * to the write is longer than any such distance would have to be to mean
 * anything.
 *
 * A target is armed on the compare only once it lies within half the
 * TIMER's period of the counter, because the compare register holds 32
 * bits and the arm's own checks are signed differences over them. A
 * target further out - which a 64-bit counter admits - is DEFERRED: the
 * compare stays parked and the kernel timer that keeps the extension
 * within one wrap re-parks it on every reading and arms the target on
 * the first reading that finds it within range, a quarter period or
 * more before it is due. The radio is already programmed and its route
 * enabled beneath the deferred target (the port powers nothing down
 * beneath an armed operation), so the compare that reading writes is
 * what starts the operation. A target further BEHIND the counter than
 * that is refused, as a missed target: its low 32 bits read as ahead.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/drivers/timer/nrf_rtc_timer.h>
#include <zephyr/kernel.h>

#include <hal/nrf_timer.h>

#include "nrf52_bridge.h"
#include "nrf52_private.h"

#ifndef RSTX_TIMER_BASE_ADDR
#error "RSTX_TIMER_BASE_ADDR missing: /chosen { readystx,timer = &timerN; } not wired"
#endif

#define RSTX_TIMER ((NRF_TIMER_Type *)(uintptr_t)(RSTX_TIMER_BASE_ADDR))

/* Half the 32-bit compare wrap (~134 s at 16 MHz), out of reach of any
 * target the compare is armed with. While a target is deferred the
 * epoch reading below moves the parked compare on long before the
 * counter reaches it; an idle parked compare is reached in time, which
 * is harmless, since no route from it is enabled while no operation is
 * armed and its event starts nothing. */
#define RSTX_TIMER_CC_PARK_TICKS 0x80000000U

/* The furthest a target may lie ahead of the counter, or behind it,
 * and be written to the compare: half the TIMER's period, where the
 * signed difference over the compare's 32 bits stops ordering the two.
 * One further ahead is deferred and one further behind refused. */
#define RSTX_TIMER_ARM_RANGE_TICKS ((int64_t)1 << 31)

/* How often the counter is read whether anybody asks or not: a quarter
 * of the TIMER's period, 2^30 ticks = 67.1 s at 16 MHz. Well inside the
 * one period the extension needs, and a deferred target first found
 * within the arm range is then still a quarter period away. */
#define RSTX_TIMER_EPOCH_US ((1U << 30) / 16U)

/*
 * Radio time = extended counter + timer_offset. Zero until the first
 * bridged interval closes, so a port that never sleeps reads the
 * extended counter exactly.
 */
static uint64_t timer_offset;
/* The extended counter at the last reading (nrf52_bridge.h). */
static uint64_t timer_raw_ext;
static struct rstx_nrf52_bridge timer_bridge;
/* A target in radio time the compare is not armed with yet because it
 * lies beyond the arm range; cleared by every park and every arm. */
static bool sched_deferred;
static uint64_t sched_target;

/* The periodic reading (RSTX_TIMER_EPOCH_US), started with the clock. */
static struct k_timer timer_epoch;

static void nrf52_timer_epoch_expiry(struct k_timer *timer);

/* The counter itself. Capture-then-read is not atomic against an
 * interrupting context that also samples now, which is why every
 * caller holds the interrupt lock: the extension below moves on each
 * reading, and a reading taken before an interrupting one but extended
 * after it would be a whole period out. */
static uint32_t timer_raw_now(void)
{
	nrf_timer_task_trigger(RSTX_TIMER,
			       nrf_timer_capture_task_get(RSTX_NRF52_CC_NOW));
	return nrf_timer_cc_get(RSTX_TIMER,
				(nrf_timer_cc_channel_t)RSTX_NRF52_CC_NOW);
}

/* The counter now, extended. Interrupts locked. */
static uint64_t timer_ext_now(void)
{
	timer_raw_ext = rstx_nrf52_bridge_extend(timer_raw_ext,
						 timer_raw_now());
	return timer_raw_ext;
}

/* A capture register, extended against a reading taken after it.
 * Interrupts locked. */
static uint64_t timer_ext_capture(uint8_t cc)
{
	uint64_t now = timer_ext_now();

	return rstx_nrf52_bridge_extend_back(
		now, nrf_timer_cc_get(RSTX_TIMER, (nrf_timer_cc_channel_t)cc));
}

/* Park the schedule compare out of reach and drop any deferred target.
 * Interrupts locked. */
static void timer_park_locked(void)
{
	sched_deferred = false;
	nrf_timer_cc_set(RSTX_TIMER,
			 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_SCHEDULE,
			 timer_raw_now() + RSTX_TIMER_CC_PARK_TICKS);
}

void rstx_nrf52_timer_start(void)
{
	unsigned int key = irq_lock();

	timer_offset = 0;
	timer_raw_ext = 0;
	timer_bridge = (struct rstx_nrf52_bridge){0};
	sched_deferred = false;

	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_STOP);
	nrf_timer_mode_set(RSTX_TIMER, NRF_TIMER_MODE_TIMER);
	nrf_timer_bit_width_set(RSTX_TIMER, NRF_TIMER_BIT_WIDTH_32);
	nrf_timer_prescaler_set(RSTX_TIMER, 0); /* f_TIMER = 16 MHz */
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_CLEAR);
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_START);
	irq_unlock(key);

	k_timer_init(&timer_epoch, nrf52_timer_epoch_expiry, NULL);
	k_timer_start(&timer_epoch, K_USEC(RSTX_TIMER_EPOCH_US),
		      K_USEC(RSTX_TIMER_EPOCH_US));
}

uint64_t rstx_nrf52_timer_now(void)
{
	unsigned int key = irq_lock();
	uint64_t t;

	/*
	 * While the crystal is released the TIMER is stopped, so radio
	 * time comes from the always-on counter instead: coarse to one
	 * of its ticks and deliberately short of the truth, which is
	 * what keeps this monotonic across the correction that closes
	 * the interval (nrf52_bridge.h).
	 */
	if (timer_bridge.open) {
		t = rstx_nrf52_bridge_serve(&timer_bridge,
					    z_nrf_rtc_timer_read());
	} else {
		t = timer_ext_now() + timer_offset;
	}
	irq_unlock(key);
	return t;
}

void rstx_nrf52_timer_park_schedule(void)
{
	unsigned int key = irq_lock();

	timer_park_locked();
	irq_unlock(key);
}

/*
 * Write a raw target, within the arm range of the counter on either
 * side, into the schedule compare, the event already cleared behind a
 * park. Interrupts locked. Returns 0, or -1 where the target was missed:
 * the compare fired between the write and the check, or the counter
 * read after the write has reached the target, or is about to - which
 * covers a target already behind the counter when this is called.
 */
static int timer_compare_write(uint64_t raw_target)
{
	nrf_timer_event_t event =
		nrf_timer_compare_event_get(RSTX_NRF52_CC_SCHEDULE);

	nrf_timer_cc_set(RSTX_TIMER,
			 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_SCHEDULE,
			 (uint32_t)raw_target);
	__DMB();

	/*
	 * The first miss: the COMPARE event fired between cc_set and this
	 * read, meaning the counter passed the target.
	 */
	if (nrf_timer_event_check(RSTX_TIMER, event)) {
		nrf_timer_event_clear(RSTX_TIMER, event);
		timer_park_locked();
		return -1;
	}
	/*
	 * The second miss, which no event can show: a target the counter
	 * had already reached when the write landed never fires, so the
	 * check above passes and the operation would wait for a compare
	 * that does not come. The counter is read again AFTER the write,
	 * and the target is judged against that reading itself, so a
	 * target that is ahead by any margin the write lead allows is
	 * armed and only one the counter has reached, or reaches within
	 * that lead, is not. The raw reading and not the extended one,
	 * because extending it is arithmetic the arm would spend on its
	 * own path to the compare, and within the arm range the 32 bits
	 * order the two (rstx_nrf52_timer_compare_ahead). Parked before
	 * the event is cleared, so a compare that fires between this
	 * reading and the park is cleared rather than left latched.
	 * Nothing has started from it: the arms enable the route from the
	 * event only after this returns, and the deferred target the
	 * epoch reading writes lies a quarter period ahead.
	 */
	if (!rstx_nrf52_timer_compare_ahead((uint32_t)raw_target,
					    timer_raw_now())) {
		timer_park_locked();
		nrf_timer_event_clear(RSTX_TIMER, event);
		return -1;
	}
	return 0;
}

int rstx_nrf52_timer_arm_schedule(uint64_t target)
{
	nrf_timer_event_t event =
		nrf_timer_compare_event_get(RSTX_NRF52_CC_SCHEDULE);
	unsigned int key = irq_lock();
	uint64_t now;
	int64_t ahead;
	int err = -1;

	/*
	 * The compare register is the raw counter's, and the caller's
	 * target is radio time; the offset between them is the bridge's.
	 * An interval may not be open here at all - the correction is
	 * about to move the very time this target is expressed in - and
	 * that is enforced rather than assumed, because the failure it
	 * would produce is an operation that airs at the wrong instant
	 * with every status still reporting success. A refusal is read
	 * as a missed target and rejects the command at intake, which is
	 * the outcome every other impossible arm here gets.
	 */
	if (timer_bridge.open) {
		goto out;
	}
	now = timer_ext_now();

	/* Park before clearing: a cancelled target expiring between the
	 * clear and the post-write check must be impossible (see header
	 * comment), so first make the old target unreachable. */
	timer_park_locked();
	nrf_timer_event_clear(RSTX_TIMER, event);

	ahead = (int64_t)(target - timer_offset - now);
	if (ahead <= -RSTX_TIMER_ARM_RANGE_TICKS) {
		/* Behind the counter by more than the compare's 32 bits
		 * order: missed, whatever the reading after a write would
		 * make of its low half. */
		goto out;
	}
	if (ahead >= RSTX_TIMER_ARM_RANGE_TICKS) {
		/* Too far out for the compare's 32 bits: parked, and
		 * armed by the epoch reading once it is in range. */
		sched_target = target;
		sched_deferred = true;
		err = 0;
		goto out;
	}
	err = timer_compare_write(target - timer_offset);
out:
	irq_unlock(key);
	return err;
}

/*
 * The epoch reading, in the kernel timer's context: it keeps the
 * extension within one TIMER period on an idle port, and it is where a
 * deferred target reaches the compare. A target still beyond the arm
 * range gets the parked compare moved on again, so that the park
 * position - half a period from where it was written - is never
 * reached while the target waits. One found in range is armed with a
 * quarter period to spare, on a radio the arm already programmed and a
 * route it already enabled, so a compare that fires between the write
 * and the check has started the operation and the write's miss report
 * means nothing here. One already due, which only a kernel timer
 * delayed a quarter of the TIMER's period past its own can produce, is
 * refused by the write's own reading after it and left parked rather
 * than armed late, because a late transmission is always dropped.
 */
static void nrf52_timer_epoch_expiry(struct k_timer *timer)
{
	unsigned int key = irq_lock();
	uint64_t now = timer_ext_now();

	ARG_UNUSED(timer);

	if (sched_deferred && !timer_bridge.open) {
		int64_t ahead = (int64_t)(sched_target - timer_offset - now);

		if (ahead >= RSTX_TIMER_ARM_RANGE_TICKS) {
			nrf_timer_cc_set(
				RSTX_TIMER,
				(nrf_timer_cc_channel_t)RSTX_NRF52_CC_SCHEDULE,
				(uint32_t)now + RSTX_TIMER_CC_PARK_TICKS);
		} else {
			sched_deferred = false;
			nrf_timer_event_clear(
				RSTX_TIMER, nrf_timer_compare_event_get(
						    RSTX_NRF52_CC_SCHEDULE));
			if (ahead > -RSTX_TIMER_ARM_RANGE_TICKS) {
				(void)timer_compare_write(sched_target -
							  timer_offset);
			}
		}
	}
	irq_unlock(key);
}

bool rstx_nrf52_timer_schedule_fired(void)
{
	return nrf_timer_event_check(RSTX_TIMER, nrf_timer_compare_event_get(
						       RSTX_NRF52_CC_SCHEDULE));
}

void rstx_nrf52_timer_schedule_irq(bool on)
{
	uint32_t mask = nrf_timer_compare_int_get(RSTX_NRF52_CC_SCHEDULE);

	if (on) {
		nrf_timer_int_enable(RSTX_TIMER, mask);
	} else {
		nrf_timer_int_disable(RSTX_TIMER, mask);
	}
}

bool rstx_nrf52_timer_schedule_take(void)
{
	nrf_timer_event_t evt =
		nrf_timer_compare_event_get(RSTX_NRF52_CC_SCHEDULE);

	if (!nrf_timer_event_check(RSTX_TIMER, evt)) {
		return false;
	}
	nrf_timer_event_clear(RSTX_TIMER, evt);
	rstx_nrf52_timer_schedule_irq(false);
	return true;
}

uint64_t rstx_nrf52_timer_cc_get(uint8_t cc)
{
	unsigned int key = irq_lock();
	uint64_t t = timer_ext_capture(cc) + timer_offset;

	irq_unlock(key);
	return t;
}

/*
 * The bridge. Both ends read CC[BRIDGE], which a compare on the
 * always-on counter captured at an exact low-frequency tick edge - the
 * hardware pin is the whole point, since a software read of that
 * counter knows the instant only to its own tick, 30.5 us, which is
 * most of the receive guard it would be spent against.
 */
void rstx_nrf52_timer_bridge_open(uint64_t lf_tick)
{
	unsigned int key = irq_lock();
	uint64_t raw = timer_ext_capture(RSTX_NRF52_CC_BRIDGE);

	/* The third argument is the radio time this path has ALREADY
	 * served, which is a little past the pin: the counter kept
	 * running between the compare edge and this call. Serving from
	 * the pin alone would take those microseconds back. */
	rstx_nrf52_bridge_open(&timer_bridge, lf_tick, raw + timer_offset,
			       timer_ext_now() + timer_offset);
	/*
	 * The radio clock does not run in `SLEEP`. Stopped AFTER the
	 * pin is read and the published value sampled, because both
	 * need the running counter, and inside the caller's lock, so
	 * nothing reads a counter that is between the two.
	 */
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_STOP);
	irq_unlock(key);
}

void rstx_nrf52_timer_bridge_resume(void)
{
	/*
	 * START and never rstx_nrf52_timer_start(): that one clears the
	 * counter and zeroes the offset, which would fold radio time to
	 * zero. Where the counter resumes from does not matter - the
	 * closing correction assumes nothing about what it counted - but
	 * it has to be counting before the closing pin captures it, and
	 * before the software-capture fallback that stands in for the
	 * pin, or either would capture a frozen value.
	 */
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_START);
}

/*
 * Take the bridge capture from software. The pin the bridge wants is a
 * hardware one; this is the fallback for a compare that never arrived,
 * and it relates the two clocks only to the always-on counter's own
 * tick - the same 30.5 us the coarse service was already serving, and
 * bounded, where leaving the interval open would be neither.
 */
void rstx_nrf52_timer_bridge_capture(void)
{
	nrf_timer_task_trigger(
		RSTX_TIMER, nrf_timer_capture_task_get(RSTX_NRF52_CC_BRIDGE));
}

int64_t rstx_nrf52_timer_bridge_close(uint64_t lf_tick)
{
	unsigned int key = irq_lock();
	uint64_t raw = timer_ext_capture(RSTX_NRF52_CC_BRIDGE);
	uint64_t before = timer_offset;

	timer_offset = rstx_nrf52_bridge_close(&timer_bridge, lf_tick, raw);
	irq_unlock(key);
	/* What the offset MOVED, signed. With the TIMER stopped across
	 * the interval that is the interval itself less what the counter
	 * counted between its restart and the pin - arithmetic, not
	 * silicon - so a bench run reads it as the witness that the clock
	 * was stopped (RSTX_NRF52_BRIDGE_DIAG). */
	return (int64_t)(timer_offset - before);
}

uint32_t rstx_nrf52_timer_schedule_event_addr(void)
{
	return nrf_timer_event_address_get(
		RSTX_TIMER,
		nrf_timer_compare_event_get(RSTX_NRF52_CC_SCHEDULE));
}

uint32_t rstx_nrf52_timer_capture_task_addr(uint8_t cc)
{
	return nrf_timer_task_address_get(RSTX_TIMER,
					  nrf_timer_capture_task_get(cc));
}
