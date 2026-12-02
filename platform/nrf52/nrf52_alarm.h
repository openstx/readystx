/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - the nRF52 port's Core wake alarm
 *
 * The Core wake alarm: an exact compare on a channel of the always-on
 * RTC the kernel's system clock runs on, which keeps counting while the
 * radio and its high-speed clock are off, so an alarm armed across a
 * sleep costs no radio TIMER. The port allocates the channel from the
 * kernel's RTC driver (drivers/timer/nrf_rtc_timer.c), as the bridge's
 * pin does, and arms it with z_nrf_rtc_timer_exact_set, which never
 * moves a compare on: nothing of the kernel's timeout list lies between
 * the instant and the call, so the driver's push-out of a compare
 * written close to its tick, and the announcement that carries it into
 * the next timeout, reach no alarm. The compare's handler runs in the
 * RTC's interrupt and does nothing but submit a work item to the system
 * work queue, which is where every RAL outcome is replayed, so Core is
 * called in its one context. One alarm serves the one Core the port
 * carries.
 *
 * What the driver cannot arm is handled here, each case delivering the
 * call no earlier than the instant and as soon after it as the case
 * allows (rstx_nrf52_alarm_step):
 *
 *  - an instant whose tick - the kernel tick the alarm waits for
 *    (rstx_nrf52_alarm_due) - lies fewer than
 *    RSTX_NRF52_ALARM_MIN_AHEAD_TICKS ahead, which the exact path
 *    refuses, is waited out where it is armed - in the arming call, with
 *    interrupts unlocked, or in a stage's handler where the RTC
 *    interrupt runs that late (rstx_nrf52_alarm_arm) - at most that many
 *    ticks, 92 us, and its work item submitted then; one whose tick is
 *    reached is submitted at once;
 *  - one whose tick lies more than half the counter's span ahead, which
 *    the driver refuses as too distant (0.5 s on the nRF52832's 15-bit
 *    counter), is staged: a compare a quarter of the counter's span
 *    ahead re-arms the alarm from its handler, as often as the distance
 *    needs;
 *  - a compare the driver refuses all the same, the counter having moved
 *    on between the reading and the write, is taken again from a fresh
 *    reading, which waits it out once it is that close.
 *
 * The arm writes every compare over a channel holding no target:
 * setting an alarm aborts the channel as the instant is stored, the
 * driver drops a compare's target before it calls the compare's handler
 * (process_channel), and a write the driver refuses sets none
 * (compare_set_nolocks). So the driver never takes a write for the
 * target it already holds, which it would skip, and the arm aborts
 * nothing of its own. A refused write leaves its compare routed at the
 * target refused until the channel is next written or aborted, and the
 * interrupt that compare raises finds the channel holding no target and
 * calls nothing (process_channel). A staged compare and the final one
 * never fall on the first tick of a narrow counter's wrap, which the
 * driver writes as the tick after it: the final one is the instant
 * rstx_nrf52_alarm_due gives, and a stage steps past such a tick.
 *
 * The item calls the function stored with the alarm only once system
 * time has reached the instant stored beside it, and that check is what
 * makes arming again replace an alarm still pending. An alarm whose
 * instant has passed can be pending with its item queued and not yet
 * run, and Core, running on the same queue, can arm again before the
 * item runs: the item then finds the instant moved and calls nothing,
 * and the new instant's own compare delivers the new function.
 * Withdrawing the queued item instead (k_work_cancel) would also mark a
 * running work item as cancelling, and the kernel refuses to resubmit an
 * item in that state until its handler returns, so an alarm Core arms
 * from inside the alarm's own call, whose instant passes before that
 * call returns, would never be delivered.
 *
 * Beside the alarm, the header carries the port's one other kernel timer,
 * the radio clock's periodic reading, delivered on the same work queue
 * (rstx_nrf52_reading_start).
 *
 * This header is that alarm and that reading's delivery and nothing else -
 * the RTC driver's channel calls, the kernel's timers, work queue and
 * uptime, and no HAL, no registers and no radio - so a host test can
 * compile it on native_sim's kernel, with the four driver calls standing
 * in for the part's (carried over a kernel timer), the way
 * nrf52_bridge.h compiles where no radio exists.
 * The port holds the one instance its Core port's alarm_set and
 * alarm_cancel serve, and allocates its channel at the port's init.
 *
 * The instant is Core's, in the system time the port gives it, and that
 * reads a tick behind the kernel's uptime through a narrow counter's last
 * tick before its wrap. So where the instant is the first tick of such a
 * wrap the alarm waits for the kernel tick after it
 * (rstx_nrf52_alarm_due), and is never called while Core's system time
 * still reads the tick before its instant. One kernel tick is one count
 * of the RTC (nrf52_port.c holds the build to it), so the driver's
 * reading and the instant are one count.
 */

#ifndef READYSTX_PLATFORM_NRF52_ALARM_H_
#define READYSTX_PLATFORM_NRF52_ALARM_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>
#include <zephyr/irq.h>
#include <zephyr/sys/util.h>
#include <zephyr/drivers/timer/nrf_rtc_timer.h>

#include <readystx/core.h>

#include "nrf52_bridge.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The fewest ticks ahead of the driver's reading an instant may lie for
 * z_nrf_rtc_timer_exact_set to arm it: the driver writes no compare
 * closer than three counts, the nearest it finds always to trigger
 * (drivers/timer/nrf_rtc_timer.c, set_alarm, MIN_CYCLES_FROM_NOW).
 */
#define RSTX_NRF52_ALARM_MIN_AHEAD_TICKS 3u

/** The parts the span the driver arms is cut into for a stage: a target
 * beyond that span is staged one such part ahead, half of it. */
#define RSTX_NRF52_ALARM_STAGE_PARTS 2u

/** How long one step of waiting out an instant inside that lead spins,
 * in microseconds, between readings of the counter. */
#define RSTX_NRF52_ALARM_WAIT_STEP_US 1u

/**
 * The processor's share of the alarm's delivery, in kernel ticks: from
 * the compare that ends the work queue's hold (below) to Core's call -
 * the RTC interrupt that sees it, the rest of the sleep command and of
 * the work item that issued it, what the layer above runs after the
 * command that slept the radio, the queue taking the alarm's item and
 * the item's call - and from the end of a wait to the pin's reading,
 * which moves the pin's compare by no more than it lasts. The figure
 * is not derived from the code: it is five whole ticks, a margin over
 * the deepest share recorded on that path, at most 2.7 ticks with the
 * tick a waited-out instant's wait ends past it (79.8 us on the
 * nRF52840, 81.3 us on the nRF52832).
 */
#define RSTX_NRF52_ALARM_HOP_TICKS 5u

/**
 * @brief The longest interval, in kernel ticks, by which the alarm's call
 *        follows the instant it is armed for.
 *
 * The longest interval, in kernel ticks, by which the alarm's call can
 * follow the instant Core armed it for, on a counter the kernel's RTC
 * driver runs `bits` wide: the delivery the port declares to Core
 * (`alarm_delivery_ticks`), which
 * CONFIG_READYSTX_NRF52_ALARM_DELIVERY_TICKS defaults to and
 * nrf52_port.c holds the build to - 9 ticks, 275 us, at the nRF52840's
 * 24 bits and 10, 305 us, at the nRF52832's 15.
 *
 * Core arms W and then sleeps the radio from the same work item, and the
 * port's sleep takes the crystal bridge's pin: a compare
 * RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS past its reading of the counter, spun
 * on until it fires (nrf52_bridge.h, nrf52_port.c). The alarm's item is
 * queued behind that item, so an instant inside the spin, waited out or
 * fired by its compare, is called after the pin. The latest is an
 * instant waited out: the wait ends in the instant's own tick, or in the
 * tick after a narrow wrap's first tick (rstx_nrf52_alarm_due), the pin
 * reads the counter in that tick and fires the lead after it, and a tick
 * later still on a counter narrower than the RTC's 24 bits where the
 * pin's reading falls in the counter's last tick before a wrap and
 * reports the tick after it, or the pin's target is a wrap's first tick
 * and steps past it. Each of the three belongs to a different instant,
 * so no instant takes more than that one tick. An instant armed on its
 * compare lies at least RSTX_NRF52_ALARM_MIN_AHEAD_TICKS past the
 * reading the pin follows, and the pin's compare passes it by less.
 * RSTX_NRF52_ALARM_HOP_TICKS comes on top. Two waits on the path end
 * only on a fault and are no part of it: the pin's spin budget, for a
 * compare its interrupt never answers, and the clock driver's bound on
 * the crystal reporting it stopped.
 *
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 */
#define RSTX_NRF52_ALARM_DELIVERY_TICKS(bits)                              \
	(RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS +                                \
	 ((bits) < RSTX_NRF52_RTC_BITS ? 1u : 0u) +                         \
	 RSTX_NRF52_ALARM_HOP_TICKS)

/**
 * One alarm: what delivers it and what it delivers. The function, its
 * argument and its instant are stored together, so the work item of an
 * alarm replaced - queued already, or the compare firing before a
 * re-arm - delivers the new function only once the new instant is
 * reached. `chan` is the RTC channel the port allocated, `armed` says
 * the alarm is set and not yet delivered or cancelled, and `ready` says
 * the work item has been initialised, which rstx_nrf52_alarm_init does.
 */
struct rstx_nrf52_alarm {
	/** The work item that delivers the alarm. */
	struct k_work work;
	/** The function the alarm calls. */
	void (*fn)(void *arg);
	/** The argument the function is called with. */
	void *arg;
	/** The system instant the alarm is set for. */
	rstx_system_instant_t at;
	/** The width the kernel's RTC driver runs the counter at, which
	 * decides the kernel tick the alarm waits for and the span it may
	 * arm across. */
	unsigned int bits;
	/** The RTC channel the port allocated. */
	int32_t chan;
	/** Whether the alarm is set and not yet delivered or cancelled. */
	bool armed;
	/** Whether the work item has been initialised. */
	bool ready;
};

/**
 * @brief The kernel tick an alarm for a system instant waits for.
 *
 * The kernel tick an alarm for the system instant `at` waits for, on a
 * counter the kernel's RTC driver runs `bits` wide: `at` itself, or the
 * tick after it where `at` is the first tick of a counter narrower than
 * the RTC's 24 bits coming back from its wrap. Through the counter's
 * last tick before that wrap the kernel's uptime already reads `at`
 * while the system time the port gives Core reads the tick before it
 * (rstx_nrf52_rtc_tick), and the uptime reads `at` + 1 only once the
 * counter is past `at`, so an alarm waiting for it is never called
 * before Core's system time reaches `at`. The compare loses nothing by
 * it: the driver writes the compare of such a tick as the tick after
 * it, and asking for that tick keeps the compare off the wrap. The one
 * alarm instant in 2^bits is then delivered a tick late, which the
 * delivery the port declares leaves room for.
 *
 * @param at The system instant the alarm is set for.
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 * @return @p at, or @p at + 1 where @p at is the first tick of a counter
 *         narrower than 24 bits coming back from its wrap.
 */
static inline rstx_system_instant_t
rstx_nrf52_alarm_due(rstx_system_instant_t at, unsigned int bits)
{
	if (bits < RSTX_NRF52_RTC_BITS &&
	    (at & ((UINT64_C(1) << bits) - 1u)) == 0u) {
		return at + 1u;
	}
	return at;
}

/** What the arm does with a compare for `target` from the reading `now`. */
enum rstx_nrf52_alarm_action {
	/** Inside the driver's lead, or reached: waited out, then
	 * submitted. */
	RSTX_NRF52_ALARM_WAIT = 0,
	/** Within the span the driver arms: the compare is the target. */
	RSTX_NRF52_ALARM_ARM,
	/** Beyond half the counter's span: a stage at `*compare` first. */
	RSTX_NRF52_ALARM_STAGE,
};

/**
 * @brief The arm's decision for a compare at a kernel tick.
 *
 * The arm's decision for a compare at the kernel tick `target` from the
 * driver's reading `now`, on a counter `bits` wide, and the tick it
 * writes into `*compare` where it writes one. A target fewer than
 * RSTX_NRF52_ALARM_MIN_AHEAD_TICKS ahead, or reached, is waited out; one
 * at most half the counter's span ahead - the most the driver arms - is
 * armed at itself; one further is staged half that span ahead, stepped
 * past a narrow counter's wrap tick the driver would move.
 *
 * @param target The kernel tick the alarm waits for.
 * @param now The driver's reading of the counter.
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 * @param compare Set to the tick to write into the compare for
 *                RSTX_NRF52_ALARM_ARM and RSTX_NRF52_ALARM_STAGE; left alone
 *                for RSTX_NRF52_ALARM_WAIT.
 * @return RSTX_NRF52_ALARM_WAIT, RSTX_NRF52_ALARM_ARM or
 *         RSTX_NRF52_ALARM_STAGE.
 */
static inline enum rstx_nrf52_alarm_action
rstx_nrf52_alarm_step(uint64_t target, uint64_t now, unsigned int bits,
		      uint64_t *compare)
{
	const uint64_t half = UINT64_C(1) << (bits - 1u);
	int64_t ahead = (int64_t)(target - now);

	if (ahead < (int64_t)RSTX_NRF52_ALARM_MIN_AHEAD_TICKS) {
		return RSTX_NRF52_ALARM_WAIT;
	}
	if ((uint64_t)ahead <= half) {
		*compare = target;
		return RSTX_NRF52_ALARM_ARM;
	}
	*compare = now + half / RSTX_NRF52_ALARM_STAGE_PARTS;
	if (bits < RSTX_NRF52_RTC_BITS &&
	    (*compare & ((UINT64_C(1) << bits) - 1u)) == 0u) {
		*compare += 1u;
	}
	return RSTX_NRF52_ALARM_STAGE;
}

/**
 * @brief The alarm's work item: calls the stored function with its argument,
 *        and disarms the alarm, once the tick the alarm waits for is reached.
 *
 * @param work The work item of a struct rstx_nrf52_alarm.
 */
static inline void rstx_nrf52_alarm_work_handler(struct k_work *work)
{
	struct rstx_nrf52_alarm *a =
		CONTAINER_OF(work, struct rstx_nrf52_alarm, work);
	void (*fn)(void *arg) = NULL;
	void *arg = NULL;
	unsigned int key;

	key = irq_lock();
	if (a->armed &&
	    (int64_t)((rstx_system_instant_t)k_uptime_ticks() -
		      rstx_nrf52_alarm_due(a->at, a->bits)) >= 0) {
		fn = a->fn;
		arg = a->arg;
		a->armed = false;
	}
	irq_unlock(key);
	if (fn != NULL) {
		fn(arg);
	}
}

static inline void rstx_nrf52_alarm_compare(int32_t chan,
					    uint64_t expire_time,
					    void *user_data);

/**
 * @brief Arm the alarm's RTC channel for its instant, or wait the instant out
 *        and submit the work item.
 *
 * Arm the channel for the alarm's instant from a fresh reading, over a
 * channel holding no target (the file comment). Called with interrupts
 * unlocked from the arming call, so the RADIO's interrupt runs through a
 * wait there - on the host, a test can read whether interrupts are
 * locked at every reading of the counter that the wait for an instant
 * two ticks ahead takes there, and find none locked - and from the
 * compare's handler for a stage. Every distance is measured to the tick
 * the alarm waits for (rstx_nrf52_alarm_due), not to the instant. A stage
 * is written a quarter of the counter's span ahead of a reading that tick
 * lay more than half the span ahead of, so from the stage's own tick it
 * lies at least a quarter of the span ahead (rstx_nrf52_alarm_step): the
 * handler arms it or stages again, and waits only where the RTC interrupt
 * runs within the driver's lead of that tick, a quarter of the span less
 * that lead after the stage's compare - about 0.25 s on the nRF52832's
 * 15-bit counter, 128 s on the nRF52840's 24-bit one - and nowhere else.
 *
 * @param a The alarm, its instant and width already stored.
 */
static inline void rstx_nrf52_alarm_arm(struct rstx_nrf52_alarm *a)
{
	uint64_t target = rstx_nrf52_alarm_due(a->at, a->bits);

	for (;;) {
		uint64_t now = z_nrf_rtc_timer_read();
		uint64_t compare = 0u;
		enum rstx_nrf52_alarm_action act =
			rstx_nrf52_alarm_step(target, now, a->bits, &compare);

		if (act == RSTX_NRF52_ALARM_WAIT) {
			while ((int64_t)(z_nrf_rtc_timer_read() - target) < 0) {
				k_busy_wait(RSTX_NRF52_ALARM_WAIT_STEP_US);
			}
			k_work_submit(&a->work);
			return;
		}
		if (z_nrf_rtc_timer_exact_set(a->chan, compare,
					      rstx_nrf52_alarm_compare,
					      a) == 0) {
			return;
		}
	}
}

/**
 * @brief Handler of the alarm's RTC compare.
 *
 * The compare's handler, in the RTC's interrupt: a stage arms the alarm
 * again toward its instant, and the instant's own compare submits the
 * work item. An alarm cancelled or delivered since is left alone.
 *
 * @param chan The RTC channel; unused.
 * @param expire_time The kernel tick the compare was set for.
 * @param user_data The struct rstx_nrf52_alarm the compare was set for.
 */
static inline void rstx_nrf52_alarm_compare(int32_t chan,
					    uint64_t expire_time,
					    void *user_data)
{
	struct rstx_nrf52_alarm *a = user_data;
	unsigned int key;
	bool armed;
	bool stage;

	ARG_UNUSED(chan);
	key = irq_lock();
	armed = a->armed;
	stage = (int64_t)(expire_time -
			  rstx_nrf52_alarm_due(a->at, a->bits)) < 0;
	irq_unlock(key);
	if (!armed) {
		return;
	}
	if (stage) {
		rstx_nrf52_alarm_arm(a);
	} else {
		k_work_submit(&a->work);
	}
}

/**
 * @brief Bind an alarm to an RTC channel, disarmed, initialising its work item
 *        once.
 *
 * Bind the alarm to the RTC channel `chan` the caller allocated.
 *
 * @param a The alarm.
 * @param chan The RTC channel the caller allocated.
 */
static inline void rstx_nrf52_alarm_init(struct rstx_nrf52_alarm *a,
					 int32_t chan)
{
	a->chan = chan;
	a->armed = false;
	if (!a->ready) {
		k_work_init(&a->work, rstx_nrf52_alarm_work_handler);
		a->ready = true;
	}
}

/**
 * @brief Cancel an alarm: disarm it and abort its RTC channel.
 *
 * @param a The alarm.
 */
static inline void rstx_nrf52_alarm_cancel(struct rstx_nrf52_alarm *a)
{
	unsigned int key;

	key = irq_lock();
	a->armed = false;
	/* An item already queued finds the alarm disarmed and calls
	 * nothing; the channel is aborted so it queues no further one. */
	if (a->ready) {
		z_nrf_rtc_timer_abort(a->chan);
	}
	irq_unlock(key);
}

/**
 * The radio clock's periodic reading (nrf52_timer.c), delivered on the
 * work queue: a kernel timer on the system clock whose expiry, in the
 * system clock's interrupt, does nothing but submit the work item, and
 * the item makes the reading. The reading then runs where every RAL
 * outcome is replayed, between two of that queue's items and never
 * inside one, so it cannot preempt the replay of an outcome or the
 * issue of the operation after it, and the clock's interrupt carries
 * none of its time. `fn` is the reading, `ready` says the timer and the
 * item are initialised.
 */
struct rstx_nrf52_reading {
	/** The kernel timer whose expiry submits the work item. */
	struct k_timer timer;
	/** The work item that makes the reading. */
	struct k_work work;
	/** The reading. */
	void (*fn)(void);
	/** Whether the timer and the work item have been initialised. */
	bool ready;
};

/**
 * @brief The periodic reading's work item: makes the reading.
 *
 * @param work The work item of a struct rstx_nrf52_reading.
 */
static inline void rstx_nrf52_reading_work_handler(struct k_work *work)
{
	struct rstx_nrf52_reading *r =
		CONTAINER_OF(work, struct rstx_nrf52_reading, work);

	r->fn();
}

/**
 * @brief The periodic reading's kernel timer expiry: submits the work item.
 *
 * @param timer The kernel timer of a struct rstx_nrf52_reading.
 */
static inline void rstx_nrf52_reading_expiry(struct k_timer *timer)
{
	struct rstx_nrf52_reading *r =
		CONTAINER_OF(timer, struct rstx_nrf52_reading, timer);

	k_work_submit(&r->work);
}

/**
 * @brief Start the periodic reading.
 *
 * Start the reading every `period`, the first a period from now. The
 * timer and the item are initialised once: re-initialising the running
 * timer would unlink it from the kernel's timeout list behind the list's
 * back, and the system clock's interrupt would then cycle over it
 * without end; every start after the first restarts it with
 * k_timer_start alone.
 *
 * @param r The reading.
 * @param fn The reading to make, stored by the first start only.
 * @param period The interval between readings, and before the first.
 */
static inline void rstx_nrf52_reading_start(struct rstx_nrf52_reading *r,
					    void (*fn)(void),
					    k_timeout_t period)
{
	if (!r->ready) {
		r->fn = fn;
		k_timer_init(&r->timer, rstx_nrf52_reading_expiry, NULL);
		k_work_init(&r->work, rstx_nrf52_reading_work_handler);
		r->ready = true;
	}
	k_timer_start(&r->timer, period, period);
}

/**
 * @brief Set an alarm to call a function at a system instant, replacing any
 *        instant set before.
 *
 * Returns 0, or -ENODEV for an alarm no channel was bound to.
 *
 * @param a The alarm.
 * @param at The system instant to deliver at.
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 * @param fn The function the work item calls.
 * @param arg The argument @p fn is called with.
 * @return 0, or -ENODEV where rstx_nrf52_alarm_init has not bound the alarm.
 */
static inline int rstx_nrf52_alarm_set(struct rstx_nrf52_alarm *a,
				       rstx_system_instant_t at,
				       unsigned int bits,
				       void (*fn)(void *arg), void *arg)
{
	unsigned int key;

	if (!a->ready) {
		return -ENODEV;
	}
	/* The abort is for the instant replaced, whose compare can fire while
	 * the new instant is stored. Its interrupt, pending behind the lock,
	 * would run once the lock is released, find the new instant later
	 * than the replaced compare's tick and re-arm toward it from the RTC
	 * interrupt - waiting there for one inside the driver's lead, which
	 * the alarm waits out only in the arming call or a stage's handler.
	 * Aborted under the lock, that compare calls nothing, and the arm
	 * writes over a channel holding no target. The calls Core receives
	 * are the same without it: what it holds is where the alarm waits. */
	key = irq_lock();
	z_nrf_rtc_timer_abort(a->chan);
	a->fn = fn;
	a->arg = arg;
	a->at = at;
	a->bits = bits;
	a->armed = true;
	irq_unlock(key);
	rstx_nrf52_alarm_arm(a);
	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_ALARM_H_ */
