/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 radio clock on a dedicated TIMER peripheral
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
 * more before it is due. The radio is already programmed beneath the
 * deferred target (the port powers nothing down beneath an armed
 * operation), but its start route and the compare's interrupt are enabled
 * by the reading that writes the target and not by the arm, so a park
 * position the counter reaches while the target waits - a reading delayed
 * past it, a debugger halt across it - starts nothing, and the compare
 * that reading writes is what starts the operation. A target further
 * BEHIND the counter than that is refused, as a missed target: its low
 * 32 bits read as ahead.
 */

#include <zephyr/drivers/timer/nrf_rtc_timer.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include <hal/nrf_rtc.h>
#include <hal/nrf_timer.h>

#include "nrf52_alarm.h"
#include "nrf52_bridge.h"
#include "nrf52_private.h"

LOG_MODULE_REGISTER(readystx_nrf52_timer, CONFIG_READYSTX_LOG_LEVEL);

#ifndef RSTX_TIMER_BASE_ADDR
#error "RSTX_TIMER_BASE_ADDR missing: /chosen { readystx,timer = &timerN; } not wired"
#endif

/** The radio-clock TIMER's registers. */
#define RSTX_TIMER ((NRF_TIMER_Type *)(uintptr_t)(RSTX_TIMER_BASE_ADDR))

/** Half the 32-bit compare wrap (~134 s at 16 MHz), out of reach of any
 * target the compare is armed with. While a target is deferred the
 * epoch reading below moves the parked compare on long before the
 * counter reaches it; a parked compare reached all the same is harmless,
 * since no route from it is enabled while no operation is armed or while
 * its target is deferred, and its event starts nothing. */
#define RSTX_TIMER_CC_PARK_TICKS 0x80000000U

/** How often the counter is read whether anybody asks or not: a quarter
 * of the TIMER's period, 2^30 ticks = 67.1 s at 16 MHz. Well inside the
 * one period the extension needs, and a deferred target first found
 * within the arm range is then still a quarter period away. */
#define RSTX_TIMER_EPOCH_US ((1U << 30) / 16U)

/**
 * Radio time = extended counter + timer_offset. Zero until the first
 * bridged interval closes, so a port that never sleeps reads the
 * extended counter exactly.
 */
static uint64_t timer_offset;
/** The extended counter at the last reading (nrf52_bridge.h). */
static uint64_t timer_raw_ext;
/** The state of the bridged interval. */
static struct rstx_nrf52_bridge timer_bridge;
/** A target in radio time the compare is not armed with yet because it
 * lies beyond the arm range; cleared by every park and every arm. */
static bool sched_deferred;
/** The deferred target, in radio time, while sched_deferred is set. */
static uint64_t sched_target;
/** A receive deadline the deadline compare is not armed with yet because
 * it lies beyond the arm range: `dl_dist` ticks past the extended reading
 * `dl_origin`. Cleared by every park of that compare and every write. */
static bool dl_deferred;
/** The extended reading a deferred deadline is measured from. */
static uint64_t dl_origin;
/** The ticks a deferred deadline lies past dl_origin. */
static struct rstx_nrf52_ticks dl_dist;

/** Radio time has lost a TIMER wrap since boot. */
static bool timer_lost;
/** The always-on counter's tick at the last continuity check. */
static uint64_t chk_lf;
/** Radio time at the last continuity check. */
static uint64_t chk_time;

/** The periodic reading (RSTX_TIMER_EPOCH_US), started with the clock
 * and delivered on the system work queue (nrf52_alarm.h): the kernel
 * timer's expiry only submits the work item that makes it. */
static struct rstx_nrf52_reading timer_epoch;

static void nrf52_timer_epoch_reading(void);

/**
 * @brief Capture and read the TIMER's 32-bit counter through CC[NOW].
 *
 * The counter itself. Capture-then-read is not atomic against an
 * interrupting context that also samples now, which is why every
 * caller holds the interrupt lock: the extension below moves on each
 * reading, and a reading taken before an interrupting one but extended
 * after it would be a whole period out.
 *
 * @return The raw 32-bit counter.
 */
static uint32_t timer_raw_now(void)
{
	nrf_timer_task_trigger(RSTX_TIMER,
			       nrf_timer_capture_task_get(RSTX_NRF52_CC_NOW));
	return nrf_timer_cc_get(RSTX_TIMER,
				(nrf_timer_cc_channel_t)RSTX_NRF52_CC_NOW);
}

/**
 * @brief Read the counter and extend it to 64 bits.
 *
 * The counter now, extended. Interrupts locked.
 *
 * @return The extended counter, also stored as the last reading.
 */
static uint64_t timer_ext_now(void)
{
	timer_raw_ext = rstx_nrf52_bridge_extend(timer_raw_ext,
						 timer_raw_now());
	return timer_raw_ext;
}

/**
 * @brief Read a capture register extended to 64 bits.
 *
 * A capture register, extended against a reading taken after it.
 * Interrupts locked.
 *
 * @param cc The CC channel to read.
 * @return The extended capture, without the bridge's offset.
 */
static uint64_t timer_ext_capture(uint8_t cc)
{
	uint64_t now = timer_ext_now();

	return rstx_nrf52_bridge_extend_back(
		now, nrf_timer_cc_get(RSTX_TIMER, (nrf_timer_cc_channel_t)cc));
}

/**
 * @brief Park CC[SCHEDULE] out of reach and drop a deferred target.
 *
 * Park the schedule compare out of reach and drop any deferred target.
 * Interrupts locked.
 */
static void timer_park_locked(void)
{
	sched_deferred = false;
	nrf_timer_cc_set(RSTX_TIMER,
			 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_SCHEDULE,
			 timer_raw_now() + RSTX_TIMER_CC_PARK_TICKS);
}

/**
 * @brief Park CC[DEADLINE] out of reach and drop a deferred deadline.
 *
 * Park the deadline compare out of reach, its interrupt off and the
 * event the old position may have raised cleared behind the park, and
 * drop a deferred deadline. Interrupts locked.
 */
static void timer_park_deadline_locked(void)
{
	dl_deferred = false;
	nrf_timer_int_disable(RSTX_TIMER, nrf_timer_compare_int_get(
						  RSTX_NRF52_CC_DEADLINE));
	nrf_timer_cc_set(RSTX_TIMER,
			 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_DEADLINE,
			 timer_raw_now() + RSTX_TIMER_CC_PARK_TICKS);
	__DMB();
	nrf_timer_event_clear(RSTX_TIMER, nrf_timer_compare_event_get(
						  RSTX_NRF52_CC_DEADLINE));
}

/**
 * @brief Check radio time against the always-on counter.
 *
 * A reading that extends the TIMER more than one period after the one
 * before it misses a wrap, which a work queue stalled for that long, or
 * a debugger halt the system clock counts, produces. Radio time is then
 * a whole period short of the always-on counter's span since the last
 * check, and is declared lost (rstx_nrf52_timer_wrap_missed). Skipped
 * while the bridge is open: the TIMER is stopped and wraps nothing.
 * Interrupts locked.
 *
 * @return True where this check declared the loss.
 */
static bool timer_check_locked(void)
{
	uint64_t lf;
	uint64_t t;
	bool found = false;

	if (timer_bridge.open) {
		return false;
	}
	lf = rstx_nrf52_lf_now();
	t = timer_ext_now() + timer_offset;
	if (!timer_lost &&
	    rstx_nrf52_timer_wrap_missed(t - chk_time, lf - chk_lf)) {
		timer_lost = true;
		found = true;
		/* Handed to the port inside this lock, so no ADDRESS capture
		 * locks a frame between the declaration and the port's
		 * flag. */
		rstx_nrf52_port_time_lost();
	}
	chk_lf = lf;
	chk_time = t;
	return found;
}

/**
 * @brief Report a loss just declared.
 *
 * Logged once, so the console says why the node goes off air; the
 * check that declared it has handed it to the port. A receive
 * deadline still deferred can no longer be placed, so it is reported
 * expired here, on whichever check declared the loss, and the reception
 * ends at once with its timeout status. Callable with interrupts
 * locked.
 */
static void timer_lost_report(void)
{
	unsigned int key = irq_lock();
	bool deadline_due = dl_deferred;

	if (deadline_due) {
		timer_park_deadline_locked();
	}
	irq_unlock(key);
	LOG_ERR("radio time lost: a TIMER wrap was missed; off air until "
		"reboot");
	if (deadline_due) {
		rstx_nrf52_port_deadline();
	}
}

bool rstx_nrf52_timer_lost(void)
{
	unsigned int key = irq_lock();
	bool found = timer_check_locked();
	bool lost = timer_lost;

	irq_unlock(key);
	if (found) {
		timer_lost_report();
	}
	return lost;
}

void rstx_nrf52_timer_check_base(void)
{
	unsigned int key = irq_lock();

	chk_lf = rstx_nrf52_lf_now();
	chk_time = timer_ext_now() + timer_offset;
	irq_unlock(key);
}

void rstx_nrf52_timer_start(void)
{
	unsigned int key = irq_lock();

	timer_offset = 0;
	timer_raw_ext = 0;
	timer_bridge = (struct rstx_nrf52_bridge){0};
	sched_deferred = false;
	dl_deferred = false;

	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_STOP);
	nrf_timer_mode_set(RSTX_TIMER, NRF_TIMER_MODE_TIMER);
	nrf_timer_bit_width_set(RSTX_TIMER, NRF_TIMER_BIT_WIDTH_32);
	nrf_timer_prescaler_set(RSTX_TIMER, 0); /* f_TIMER = 16 MHz */
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_CLEAR);
	nrf_timer_task_trigger(RSTX_TIMER, NRF_TIMER_TASK_START);
	timer_lost = false;
	chk_lf = rstx_nrf52_lf_now();
	chk_time = 0;
	irq_unlock(key);

	rstx_nrf52_reading_start(&timer_epoch, nrf52_timer_epoch_reading,
				 K_USEC(RSTX_TIMER_EPOCH_US));
}

/*
 * The driver's reading first and the register second, the order
 * rstx_nrf52_rtc_tick's argument rests on. RTC1 is the kernel's system
 * clock RTC (drivers/timer/nrf_rtc_timer.c); reading its COUNTER changes
 * nothing the driver keeps.
 */
uint64_t rstx_nrf52_lf_now(void)
{
	uint64_t read = z_nrf_rtc_timer_read();

	return rstx_nrf52_rtc_tick(read, nrf_rtc_counter_get(NRF_RTC1),
				   CONFIG_NRF_RTC_COUNTER_BIT_WIDTH);
}

uint32_t rstx_nrf52_timer_raw(void)
{
	unsigned int key = irq_lock();
	uint32_t raw = timer_raw_now();

	irq_unlock(key);
	return raw;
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
	 * the interval (nrf52_bridge.h). The tick is the one the counter
	 * is on, which the driver reports a tick early through a narrow
	 * counter's last tick before its wrap.
	 */
	if (timer_bridge.open) {
		t = rstx_nrf52_bridge_serve(&timer_bridge,
					    rstx_nrf52_lf_now());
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

/**
 * @brief Write a raw target into CC[SCHEDULE] and check that it will fire.
 *
 * Write a raw target, within the arm range of the counter on either
 * side, into the schedule compare, the event already cleared behind a
 * park. Interrupts locked. Returns 0, or -1 where the target was missed:
 * the compare fired between the write and the check, or the counter
 * read after the write has reached the target, or is about to - which
 * covers a target already behind the counter when this is called.
 *
 * @param raw_target The target as an extended raw counter value; its low 32
 *                   bits are written.
 * @return 0, or -1 where the target was missed.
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
	 * event only after this returns, and the epoch reading only
	 * behind a write this has passed, the target it writes lying more
	 * than the margin ahead.
	 */
	if (!rstx_nrf52_timer_compare_ahead((uint32_t)raw_target,
					    timer_raw_now())) {
		timer_park_locked();
		nrf_timer_event_clear(RSTX_TIMER, event);
		return -1;
	}
	return 0;
}

/**
 * @brief Write a receive deadline into CC[DEADLINE] and check that it will
 *        fire.
 *
 * Write a receive deadline `remain` ticks past the extended reading `ext`
 * into the deadline compare, parked and its event cleared before this is
 * called, `remain` inside the arm range. Interrupts locked. Returns 0
 * with the compare armed and its interrupt enabled, or
 * RSTX_NRF52_TIMER_REACHED with the compare parked again. The write is
 * judged as the schedule compare's is (timer_compare_write): an event
 * behind it, or a counter read after it that has reached the target or is
 * within the write lead of it, is a compare that may never fire. Such a
 * target lies at most the write lead ahead, so the counter reaches it
 * within two radio ticks, and the deadline is reported only then: a
 * deadline that concludes a reception before its instant would cut short
 * a frame still within the interval it bounds.
 *
 * @param ext The extended reading the deadline is measured from.
 * @param remain The ticks the deadline lies past @p ext.
 * @return 0 when armed, or RSTX_NRF52_TIMER_REACHED once the counter has
 *         reached the deadline.
 */
static int timer_deadline_write(uint64_t ext, uint64_t remain)
{
	uint32_t raw_target = (uint32_t)(ext + remain);

	nrf_timer_cc_set(RSTX_TIMER,
			 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_DEADLINE,
			 raw_target);
	__DMB();
	if (!nrf_timer_event_check(RSTX_TIMER, nrf_timer_compare_event_get(
					       RSTX_NRF52_CC_DEADLINE)) &&
	    rstx_nrf52_timer_compare_ahead(raw_target, timer_raw_now())) {
		nrf_timer_int_enable(RSTX_TIMER, nrf_timer_compare_int_get(
							 RSTX_NRF52_CC_DEADLINE));
		return 0;
	}
	while (!rstx_nrf52_timer_reached(raw_target, timer_raw_now())) {
	}
	timer_park_deadline_locked();
	return RSTX_NRF52_TIMER_REACHED;
}

int rstx_nrf52_timer_arm_deadline(uint64_t from, struct rstx_nrf52_ticks dt)
{
	unsigned int key = irq_lock();
	uint64_t ext = timer_ext_now();
	/* What is left of the deadline at this reading, which lies the
	 * caller's own path after the instant it was computed at. */
	struct rstx_nrf52_ticks remain = rstx_nrf52_deadline_remain(
		dt, ext + timer_offset - from);
	int ret;

	timer_park_deadline_locked();
	if (!rstx_nrf52_deadline_writable(remain) && timer_lost) {
		/* Not placeable against a lost count: expired at once. */
		ret = RSTX_NRF52_TIMER_REACHED;
	} else if (!rstx_nrf52_deadline_writable(remain)) {
		dl_origin = ext;
		dl_dist = remain;
		dl_deferred = true;
		ret = RSTX_NRF52_TIMER_DEFERRED;
	} else {
		ret = timer_deadline_write(ext, remain.lo);
	}
	irq_unlock(key);
	return ret;
}

void rstx_nrf52_timer_park_deadline(void)
{
	unsigned int key = irq_lock();

	timer_park_deadline_locked();
	irq_unlock(key);
}

bool rstx_nrf52_timer_deadline_take(void)
{
	uint32_t mask = nrf_timer_compare_int_get(RSTX_NRF52_CC_DEADLINE);
	nrf_timer_event_t evt =
		nrf_timer_compare_event_get(RSTX_NRF52_CC_DEADLINE);

	if (nrf_timer_int_enable_check(RSTX_TIMER, mask) == 0U ||
	    !nrf_timer_event_check(RSTX_TIMER, evt)) {
		return false;
	}
	nrf_timer_int_disable(RSTX_TIMER, mask);
	nrf_timer_event_clear(RSTX_TIMER, evt);
	return true;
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
	 * the outcome every other impossible arm here gets. No arm reaches
	 * it: an interval is open only while the radio sleeps, and the
	 * port's arms run only on a radio awake, whose wake closed it.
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
	if (ahead <= -RSTX_NRF52_TIMER_ARM_RANGE_TICKS) {
		/* Behind the counter by more than the compare's 32 bits
		 * order: missed, whatever the reading after a write would
		 * make of its low half. */
		goto out;
	}
	if (ahead >= RSTX_NRF52_TIMER_ARM_RANGE_TICKS) {
		/* Too far out for the compare's 32 bits: parked, and
		 * written by the epoch reading once it is in range, which
		 * then enables the start route and the compare's interrupt
		 * (rstx_nrf52_port_route_on). The caller leaves both off. */
		sched_target = target;
		sched_deferred = true;
		err = RSTX_NRF52_TIMER_DEFERRED;
		goto out;
	}
	err = timer_compare_write(target - timer_offset);
out:
	irq_unlock(key);
	return err;
}

/**
 * @brief The periodic reading of the radio clock.
 *
 * The epoch reading, on the system work queue: it keeps the extension
 * within one TIMER period on an idle port, and it is where a deferred
 * target reaches the compare. It parks the compare half a period ahead of
 * itself first and clears the event the old park position may have raised,
 * which started nothing: beneath a deferred target neither the start route
 * nor the compare's interrupt is enabled. A target still beyond the arm
 * range then waits on, the park position - half a period from where it was
 * written, and no later than the target - not reached while the readings
 * come on time, and starting nothing where a delayed reading finds it
 * reached. One found in range and more than the margin ahead is written,
 * with a quarter period or more to spare while the readings come on time,
 * on a radio the arm already programmed, and only behind a write that
 * holds are the route and the interrupt enabled
 * (rstx_nrf52_port_route_on). One found due, behind the counter or inside
 * the margin - which only a kernel timer delayed a quarter of the TIMER's
 * period past its own can produce - is not written: no compare will start
 * it, and a late operation is never started, so the compare stays parked
 * and the port concludes the operation unstarted, nothing of it having
 * gone on air.
 */
static void nrf52_timer_epoch_reading(void)
{
	unsigned int key = irq_lock();
	/* The loss is checked first: a reading a missed wrap left a period
	 * short would find a target past due in range, and a deferred
	 * target is not armed against a count that is lost. */
	bool found = timer_check_locked();
	uint64_t now = timer_ext_now();
	bool unstarted = false;
	bool deadline_due = false;

	if (sched_deferred && !timer_bridge.open) {
		int64_t ahead = (int64_t)(sched_target - timer_offset - now);
		enum rstx_nrf52_deferral step = timer_lost ?
			RSTX_NRF52_DEFERRAL_DUE : rstx_nrf52_timer_deferral(ahead);

		/* Parked half a period ahead of this reading first, so the
		 * compare cannot fire from here on, and the event the old
		 * park position may have raised cleared behind it, as the arm
		 * sequence parks before it clears. */
		nrf_timer_cc_set(RSTX_TIMER,
				 (nrf_timer_cc_channel_t)RSTX_NRF52_CC_SCHEDULE,
				 (uint32_t)now + RSTX_TIMER_CC_PARK_TICKS);
		__DMB();
		nrf_timer_event_clear(RSTX_TIMER, nrf_timer_compare_event_get(
						      RSTX_NRF52_CC_SCHEDULE));
		if (step == RSTX_NRF52_DEFERRAL_ARM) {
			sched_deferred = false;
			/* More than the margin ahead of a reading a few
			 * instructions old, so the write's checks cannot find
			 * the target reached; were they to, the compare is
			 * parked and the operation is concluded unstarted as
			 * one found due is. The route and the interrupt follow
			 * the write, inside this lock, so the one compare that
			 * starts the operation is its target's. */
			if (timer_compare_write(sched_target - timer_offset) !=
			    0) {
				unstarted = true;
			} else if (rstx_nrf52_port_route_on()) {
				/* Fired inside the write's window, which
				 * only a halt reaches: the edge started
				 * nothing, as one found due. */
				timer_park_locked();
				unstarted = true;
			}
		} else if (step == RSTX_NRF52_DEFERRAL_DUE) {
			/* Left parked where the line above put it. */
			sched_deferred = false;
			unstarted = true;
		}
	}
	/*
	 * A receive deadline waiting beyond the arm range is re-parked half
	 * a period ahead of this reading, as the schedule compare is, and
	 * written once it is in range. Written whatever its distance then:
	 * a deadline is a bound and not a start, so one this reading finds
	 * close is armed and one it finds reached - which only a reading
	 * delayed past it can - is reported expired late rather than early
	 * (timer_deadline_write). Against a lost count it can no longer be
	 * placed, so the reception ends now with its timeout status.
	 */
	if (dl_deferred && !timer_bridge.open) {
		struct rstx_nrf52_ticks remain =
			rstx_nrf52_deadline_remain(dl_dist, now - dl_origin);

		timer_park_deadline_locked();
		if (timer_lost) {
			deadline_due = true;
		} else if (rstx_nrf52_deadline_writable(remain)) {
			deadline_due = timer_deadline_write(now, remain.lo) != 0;
		} else {
			dl_origin = now;
			dl_dist = remain;
			dl_deferred = true;
		}
	}
	irq_unlock(key);
	if (found) {
		timer_lost_report();
	}
	if (unstarted) {
		rstx_nrf52_port_unstarted();
	}
	if (deadline_due) {
		rstx_nrf52_port_deadline();
	}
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

	if (nrf_timer_int_enable_check(
		    RSTX_TIMER,
		    nrf_timer_compare_int_get(RSTX_NRF52_CC_SCHEDULE)) == 0U ||
	    !nrf_timer_event_check(RSTX_TIMER, evt)) {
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
	uint64_t raw;
	/* The last check before the TIMER stops, so a wrap missed while it
	 * ran is reported in SLEEP too. */
	bool found = timer_check_locked();

	raw = timer_ext_capture(RSTX_NRF52_CC_BRIDGE);

	/* The third argument is the radio time this path has ALREADY
	 * served, which is a little past the pin: the counter kept running
	 * between the compare edge and this call. Serving from the pin
	 * alone would take those microseconds back. */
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
	if (found) {
		timer_lost_report();
	}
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
	/* What the offset MOVED, signed. With the TIMER stopped across the
	 * interval that is the interval itself less what the counter
	 * counted between the bridge's two captures, from the opening one
	 * to its stop and from its restart to the closing one - arithmetic,
	 * not silicon - so a run on a board reads it as the witness that the
	 * clock was stopped (RSTX_NRF52_BRIDGE_DIAG). */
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
