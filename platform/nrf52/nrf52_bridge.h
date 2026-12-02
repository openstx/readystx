/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 radio-clock bridge across a released HF crystal
 *
 * The radio clock is a 16 MHz TIMER fed by PCLK16M, which runs from
 * the HF crystal while something holds it and from the part's internal
 * oscillator otherwise. The port releases the crystal in `SLEEP` and
 * STOPS the TIMER with it: a counter left running on the oscillator
 * advances at a percent-class rate instead of a tens-of-ppm one - a
 * grid that moves while every command still succeeds, which is the one
 * failure this stack cannot see from the interface - and a counter
 * that is stopped has simply not counted the interval, which is the
 * loud failure the bridge turns back into radio time.
 *
 * The bridge is what makes the release and the stop legitimate: the
 * always-on 32.768 kHz crystal measures the interval, and one of its
 * ticks is exactly 15625/32 radio ticks, so what the radio clock SHOULD
 * read when the interval closes is arithmetic and not estimation.
 *
 * The same header carries the other half of the radio clock's
 * arithmetic: the TIMER counts 32 bits and the port declares a 64-bit
 * counter (`radioTimeCounterWidth` = 64), so every reading is extended
 * in software by the wraps the TIMER has made since the previous one.
 * Radio time is that extended count plus the offset the bridge
 * maintains, and every quantity below is 64 bits wide.
 *
 * This header is that arithmetic and nothing else - no HAL, no
 * registers, no Zephyr - so a host test can compile it where no radio
 * exists, the way the PHY descriptors of nrf52_phy.h compile there. The hardware around it (the compare channel, the
 * PPI route into the TIMER capture, the crystal request, the reading
 * that keeps the extension within one wrap) is nrf52_timer.c and
 * nrf52_port.c.
 */

#ifndef READYSTX_PLATFORM_NRF52_BRIDGE_H_
#define READYSTX_PLATFORM_NRF52_BRIDGE_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Numerator of the radio ticks per always-on counter tick.
 *
 * 16000000 / 32768 = 15625 / 32, exactly. The fraction is the whole
 * reason the bridge can be arithmetic: no measured ratio, no rounding
 * constant, and the only rounding anywhere is the division below,
 * whose remainder is carried rather than dropped.
 */
#define RSTX_NRF52_BRIDGE_NUM 15625u
/** Denominator of the radio ticks per always-on counter tick. */
#define RSTX_NRF52_BRIDGE_DEN 32u

/**
 * @brief Extend a reading of the TIMER to 64 bits.
 *
 * The TIMER's reading extended to 64 bits: `last` is the extended value
 * at the previous reading and `raw` the counter now. The counter has
 * advanced by `(raw - last) mod 2^32` since, which is the whole of the
 * extension - exact as long as two readings are less than one TIMER
 * period (2^32 ticks, 268 s at 16 MHz) apart, which the port keeps true
 * by reading the counter at least that often.
 *
 * @param last The extended value at the previous reading.
 * @param raw The 32-bit counter now.
 * @return @p last advanced by `(raw - last) mod 2^32`.
 */
static inline uint64_t rstx_nrf52_bridge_extend(uint64_t last, uint32_t raw)
{
	return last + (uint32_t)(raw - (uint32_t)last);
}

/**
 * @brief Extend a capture register against a reading taken after it.
 *
 * A capture register extended against a reading taken after it: the
 * capture `raw` lies at or before `now`, and less than one TIMER period
 * before it, so it is `now` less the counter's advance since.
 *
 * @param now The extended reading, taken at or after the capture.
 * @param raw The 32-bit capture.
 * @return @p now less the counter's advance since the capture.
 */
static inline uint64_t rstx_nrf52_bridge_extend_back(uint64_t now,
						     uint32_t raw)
{
	return now - (uint32_t)((uint32_t)now - raw);
}

/**
 * The fewest ticks the schedule compare's target may lie ahead of a
 * reading of the counter taken AFTER the target was written, for the
 * compare to be known to fire. A compare matches when the counter
 * reaches its value, so a target the counter has already reached when
 * the write lands never matches until the counter comes round again,
 * 2^32 ticks (268 s) later, and in between raises no event: the arm's
 * re-check of the event finds nothing, and an operation that is never
 * going to start is reported armed. A reading taken after the write is
 * no earlier than the instant the write took effect, so a target one
 * tick past it was ahead of the counter when the write landed; the
 * second tick is margin over that, kept as margin, a measurement having
 * found it unneeded on the parts measured.
 */
#define RSTX_NRF52_TIMER_WRITE_LEAD_TICKS 2

/**
 * @brief Whether a schedule compare just written will fire.
 *
 * Whether a schedule compare written with `raw_target` will fire, judged
 * from `raw_after`, the counter read after the write: the target lies at
 * least RSTX_NRF52_TIMER_WRITE_LEAD_TICKS ahead of that reading. This
 * reading is the one rule the arm applies to a target it writes - it
 * judges no distance from its own earlier sample. Both are raw 32-bit
 * TIMER values and the difference is signed over them, which orders any
 * target the arm writes, since it writes only targets within half the
 * TIMER's period of the counter on either side: one further ahead is
 * deferred and one further behind refused before the write, which is the
 * range of the compare's 32 bits and not a judgement of the target's
 * distance.
 *
 * @param raw_target The raw 32-bit target written.
 * @param raw_after The raw 32-bit counter read after the write.
 * @return True where @p raw_target lies at least
 *         RSTX_NRF52_TIMER_WRITE_LEAD_TICKS ahead of @p raw_after.
 */
static inline bool rstx_nrf52_timer_compare_ahead(uint32_t raw_target,
						  uint32_t raw_after)
{
	return (int32_t)(raw_target - raw_after) >=
	       (int32_t)RSTX_NRF52_TIMER_WRITE_LEAD_TICKS;
}

/**
 * The furthest a schedule target may lie ahead of the counter, or behind
 * it, and be written to the compare: half the TIMER's period (2^31 ticks,
 * 134 s at 16 MHz), where the signed difference over the compare's 32
 * bits stops ordering the two. The arm defers a target further ahead and
 * refuses one further behind.
 */
#define RSTX_NRF52_TIMER_ARM_RANGE_TICKS ((int64_t)1 << 31)

/**
 * How far ahead of the counter a deferred target must still lie for the
 * periodic reading to write it: 2^16 ticks, 4.1 ms at 16 MHz. The reading
 * finds a deferred target at least a quarter of the TIMER's period ahead
 * (RSTX_TIMER_EPOCH_US in nrf52_timer.c), so one this close is a kernel
 * timer delayed some 67 s, and the margin is three orders of magnitude
 * longer than the path from the reading to the compare write. A target
 * inside it is not written, so the write's own checks never meet a
 * target the counter is reaching, and the start route the reading
 * enables behind a write that holds cannot miss a compare that fired
 * before it.
 */
#define RSTX_NRF52_TIMER_DEFERRED_MARGIN_TICKS ((int64_t)1 << 16)

/**
 * @brief Whether the counter has reached a compare target.
 *
 * Whether the counter, read as `raw_now`, has reached the compare target
 * `raw_target`: both raw 32-bit TIMER values, ordered by their signed
 * difference within the arm range as rstx_nrf52_timer_compare_ahead
 * orders them. A receive deadline the arm could not write ahead of the
 * counter - one inside the write lead, or one the counter has already
 * passed - is reported expired only once this holds, so it concludes the
 * reception no earlier than the instant it bounds, as its compare would.
 *
 * @param raw_target The raw 32-bit target.
 * @param raw_now The raw 32-bit counter.
 * @return True where @p raw_now is at or past @p raw_target.
 */
static inline bool rstx_nrf52_timer_reached(uint32_t raw_target,
					    uint32_t raw_now)
{
	return (int32_t)(raw_target - raw_now) <= 0;
}

/**
 * @brief A distance in radio ticks, exact past 2^64.
 *
 * A distance in radio ticks: `hi` whole multiples of 2^64 and `lo` more.
 * A reception places its window's end and the deadlines hung from it by
 * their distance from an instant ahead of all of them, unreduced modulo
 * the counter's period, and a window's span, `frame_timeout` and the
 * PHY-characteristic part of the detection interval are each a 64-bit
 * count, so their sums need more than 64 bits; this carries them whole.
 */
struct rstx_nrf52_ticks {
	/** The distance modulo 2^64, in ticks. */
	uint64_t lo;
	/** The whole multiples of 2^64 ticks the distance holds. */
	uint32_t hi;
};

/**
 * @brief A 64-bit tick count as a distance.
 *
 * @param t The count, in ticks.
 * @return @p t as a struct rstx_nrf52_ticks.
 */
static inline struct rstx_nrf52_ticks rstx_nrf52_ticks_of(uint64_t t)
{
	struct rstx_nrf52_ticks r = { t, 0U };

	return r;
}

/**
 * @brief The exact sum of a distance and a tick count.
 *
 * @param a The distance.
 * @param b The count added to it, in ticks.
 * @return @p a + @p b, the carry out of the low 64 bits kept in `hi`.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_ticks_add(struct rstx_nrf52_ticks a, uint64_t b)
{
	struct rstx_nrf52_ticks r;

	r.lo = a.lo + b;
	r.hi = a.hi + ((r.lo < b) ? 1U : 0U);
	return r;
}

/**
 * @brief Whether a 64-bit position lies past a distance.
 *
 * @param pos The position, in ticks from the same origin as @p d.
 * @param d The distance.
 * @return True where @p pos is greater than @p d.
 */
static inline bool rstx_nrf52_ticks_past(uint64_t pos,
					 struct rstx_nrf52_ticks d)
{
	return d.hi == 0U && pos > d.lo;
}

/**
 * @brief Whether a distance is zero.
 *
 * @param d The distance.
 * @return True where @p d is no tick at all.
 */
static inline bool rstx_nrf52_ticks_zero(struct rstx_nrf52_ticks d)
{
	return d.hi == 0U && d.lo == 0U;
}

/**
 * @brief What is left of a receive deadline.
 *
 * What is left of a receive deadline `dist` ticks from an origin, `pos`
 * ticks after that origin: the distance less the time since, and nothing
 * once the deadline is reached. Distances and not signed differences of
 * counter values, so a deadline half a period or more ahead is ahead
 * (struct rstx_nrf52_phy_window in nrf52_phy.h), and exact past 2^64
 * ticks, so a deadline that far ahead is reached at its own instant.
 *
 * @param dist The deadline's distance from its origin, in ticks.
 * @param pos The ticks elapsed since that origin.
 * @return @p dist less @p pos, or 0 once @p pos reaches @p dist.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_deadline_remain(struct rstx_nrf52_ticks dist, uint64_t pos)
{
	struct rstx_nrf52_ticks r = { 0U, 0U };

	if (dist.hi == 0U && dist.lo <= pos) {
		return r;
	}
	r.lo = dist.lo - pos;
	r.hi = dist.hi - ((dist.lo < pos) ? 1U : 0U);
	return r;
}

/**
 * @brief Whether a receive deadline is written to its compare now.
 *
 * Whether a receive deadline `remain` ticks ahead is written to its
 * compare now: inside the arm range, whatever its distance, since the
 * write's own checks report one the counter reaches before the write
 * holds as expired once it falls, and never earlier. One further out
 * waits beyond the compare's 32 bits and is written by the periodic
 * reading that first finds it in range.
 *
 * @param remain The ticks left of the deadline.
 * @return True where @p remain is inside the arm range.
 */
static inline bool rstx_nrf52_deadline_writable(struct rstx_nrf52_ticks remain)
{
	return remain.hi == 0U &&
	       remain.lo < (uint64_t)RSTX_NRF52_TIMER_ARM_RANGE_TICKS;
}

/** What the periodic reading does with a target the arm deferred. */
enum rstx_nrf52_deferral {
	/** Still beyond the arm range: the parked compare is moved on. */
	RSTX_NRF52_DEFERRAL_WAIT = 0,
	/** In range and ahead by more than the margin: written. */
	RSTX_NRF52_DEFERRAL_ARM,
	/** Due, past, or within the margin: no compare will start the
	 * operation, and the port concludes it unstarted. */
	RSTX_NRF52_DEFERRAL_DUE,
};

/**
 * @brief The periodic reading's decision for a deferred target.
 *
 * The periodic reading's decision for a deferred target `ahead` ticks
 * from the counter, in radio time.
 *
 * @param ahead The ticks the target lies ahead of the counter, in radio time.
 * @return RSTX_NRF52_DEFERRAL_WAIT, RSTX_NRF52_DEFERRAL_ARM or
 *         RSTX_NRF52_DEFERRAL_DUE.
 */
static inline enum rstx_nrf52_deferral rstx_nrf52_timer_deferral(
	int64_t ahead)
{
	if (ahead >= RSTX_NRF52_TIMER_ARM_RANGE_TICKS) {
		return RSTX_NRF52_DEFERRAL_WAIT;
	}
	if (ahead > RSTX_NRF52_TIMER_DEFERRED_MARGIN_TICKS) {
		return RSTX_NRF52_DEFERRAL_ARM;
	}
	return RSTX_NRF52_DEFERRAL_DUE;
}

/** State of one bridged interval. Zeroed at port init; `open` is what
 * says whether radio time is currently served from the TIMER (false)
 * or from the always-on counter (true). */
struct rstx_nrf52_bridge {
	/** Low-frequency tick the opening pin captured at. */
	uint64_t pin_lf;
	/** Bridged radio time at that tick, which is the TIMER capture
	 * of the same edge plus the offset in force then. */
	uint64_t pin_time;
	/** Remainder of the last division, in 1/RSTX_NRF52_BRIDGE_DEN
	 * radio ticks, carried into the next interval. Dropping it costs
	 * under one tick per interval, and how fast that accumulates
	 * depends on the interval LENGTH rather than on the mechanism -
	 * over the 1245 and 1246 always-on ticks the tree's terms give the
	 * shipped duty cycle's 1280 TU off phase, whose remainders are 5 and
	 * 14 thirty-seconds of a radio tick, it walks a node out of its own
	 * 50 us receive guard in about 2700 intervals, under three minutes
	 * at one per 2048 TU timeframe, and at 1246 alone in about 1800,
	 * under two minutes; the 1243 and 1244 an nRF52840 pair measured
	 * walk it out sooner. That is the exact silent failure the
	 * bridge exists to prevent, arrived at by arithmetic instead of by
	 * silicon. */
	uint32_t frac;
	/** The radio time the TIMER path had already published when the
	 * interval opened. The pin's instant is a little earlier than
	 * the call that records it - an interrupt has to be taken and a
	 * thread resumed - and the TIMER was still being read during
	 * those microseconds, so serving from the pin alone would retire
	 * them and step the counter backwards. Nothing below this is
	 * ever published. The closing correction is held to it too,
	 * which matters only for an interval so short that the pins
	 * bracket less time than the seam. */
	uint64_t floor;
	/** The HF crystal is released and the TIMER is stopped: nothing
	 * it reads is radio time until the interval closes. */
	bool open;
};

/**
 * @brief The ticks past the always-on counter's reading a pin asks its
 *        compare for.
 *
 * The tick a pin asks the always-on counter's compare for, from that
 * counter's reading `now` and the width in bits `bits` the kernel's RTC
 * driver runs it at (CONFIG_NRF_RTC_COUNTER_BIT_WIDTH).
 *
 * Four ticks out, not the three the driver needs between a read and a
 * compare, so that one tick passing between the read and the write does
 * not make the attempt refusable. And never a tick whose low `bits` bits
 * are all zero where `bits` is below the RTC's own 24: the driver then
 * clears the counter over PPI at every 2^bits ticks, and since a compare
 * of 0 set together with that CLEAR fires no event, it writes such a
 * compare as 1 - one tick later, on the exact path as on the ordinary
 * one - and reports the tick it was asked for to the handler
 * (drivers/timer/nrf_rtc_timer.c, set_alarm and process_channel). The
 * capture would then be of one tick and the pin booked at another, a
 * whole tick of error in the one number the bridge exists to get right,
 * so the pin asks for the next tick instead, which costs one tick of
 * waiting on one pin in 2^bits. So the tick the bridge books for each
 * pin is the tick its compare fires at.
 */
#define RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS 4u
/** The RTC's own counter width in bits. */
#define RSTX_NRF52_RTC_BITS 24u

/**
 * @brief The tick a pin asks the always-on counter's compare for.
 *
 * @param now The always-on counter's reading.
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 * @return @p now plus RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS, one more where that
 *         tick is a narrow counter's wrap tick.
 */
static inline uint64_t rstx_nrf52_bridge_pin_target(uint64_t now,
						    unsigned int bits)
{
	uint64_t target = now + RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS;

	if (bits < RSTX_NRF52_RTC_BITS &&
	    (target & ((UINT64_C(1) << bits) - 1u)) == 0u) {
		target++;
	}
	return target;
}

/**
 * @brief Whether a pin's compare has fired, from the always-on counter.
 *
 * The RTC raises COMPARE as its counter is incremented to the value the
 * compare holds (nRF52 Product Specification, RTC, Compare), and the
 * bridge routes that event over PPI into the TIMER's capture, so a
 * counter that has reached the target is one whose compare has been
 * captured, whether or not its handler has run - provided the counter
 * was read before the compare was aborted: the abort's EVTENCLR stops
 * the event reaching the TIMER, so a target reached after it is one the
 * TIMER never captured, and the caller reads the counter first.
 *
 * @param now The tick the counter is on (rstx_nrf52_rtc_tick's view).
 * @param target The tick the pin's compare was set for.
 * @return True where @p now has reached @p target.
 */
static inline bool rstx_nrf52_bridge_pin_fired(uint64_t now, uint64_t target)
{
	return now >= target;
}

/**
 * @brief The tick the always-on counter's RTC COUNTER register and the TIMER's
 *        captures are on.
 *
 * The tick of the always-on counter that its RTC COUNTER register and the
 * TIMER's captures are on, from the kernel's 64-bit reading of the
 * counter `read`, the register `counter` read after it, and the width in
 * bits `bits` the kernel's RTC driver runs the counter at
 * (CONFIG_NRF_RTC_COUNTER_BIT_WIDTH).
 *
 * Where `bits` is below the RTC's own 24 the driver clears the counter
 * over PPI from a compare at its last value, 2^bits - 1, and counts the
 * wrap in that compare's interrupt; the clear lands at the next tick
 * edge, so from the interrupt to that edge the driver reads the counter
 * as cleared and reports the next tick, and so does the kernel's uptime,
 * which reads through it (drivers/timer/nrf_rtc_timer.c,
 * z_nrf_rtc_timer_read and rtc_nrf_isr). The register still reads the
 * last value there. So a reading whose low `bits` bits are all zero,
 * beside a register at 2^bits - 1, is the next tick reported early, and
 * the tick the counter is on is the one before it. At the RTC's own
 * width the driver counts the wrap from the RTC's overflow, once the
 * counter has wrapped, and reports no tick early.
 *
 * The register is read after the reading, and that order is what makes
 * the test sound. A reading whose low bits are zero is reported inside
 * that early window or once the counter has cleared, and a cleared
 * counter does not come back to its last value for another 2^bits ticks,
 * so a register read after the reading and still at 2^bits - 1 places
 * the reading in the window. Read the other way round, a register read
 * on the tick before the last and a reading taken after the wrap's
 * interrupt would leave the early report standing.
 *
 * @param read The kernel's 64-bit reading of the counter.
 * @param counter The RTC COUNTER register, read after @p read.
 * @param bits The width in bits the kernel's RTC driver runs the counter at.
 * @return @p read, or @p read - 1 where the driver reports the next tick early.
 */
static inline uint64_t rstx_nrf52_rtc_tick(uint64_t read, uint32_t counter,
					   unsigned int bits)
{
	uint64_t last = (UINT64_C(1) << bits) - 1u;

	if (bits < RSTX_NRF52_RTC_BITS && (read & last) == 0u &&
	    (uint64_t)counter == last) {
		return read - 1u;
	}
	return read;
}

/**
 * @brief Whether one radio instant is behind another.
 *
 * Wraparound-safe "a is behind b" over the 64-bit counter: every
 * comparison of two radio instants in this port is a signed difference,
 * never a magnitude test.
 *
 * @param a The instant tested.
 * @param b The instant compared against.
 * @return True where the signed difference `a - b` is negative.
 */
static inline bool rstx_nrf52_bridge_behind(uint64_t a, uint64_t b)
{
	return (int64_t)(a - b) < 0;
}

/**
 * @brief Radio ticks in a span of low-frequency ticks.
 *
 * Radio ticks in a span of `lf` low-frequency ticks, starting from a
 * carried remainder of `frac_in` and reporting what is left over in
 * `*frac_out` when that is not NULL.
 *
 * Truncating: the result is never more than the true span, which is
 * what lets the coarse service below stay behind the exact correction
 * that closes the interval. A caller that is only READING passes NULL
 * and leaves the carry alone; the one caller that advances the bridge
 * takes it.
 *
 * `lf` is split at the denominator before it is scaled, so the only
 * products are a remainder below 32 times the numerator and a quotient
 * times the numerator that is a part of the result: nothing leaves 64
 * bits unless the span itself does, which holds the bridge exact over
 * every interval shorter than half the counter's wrap. One product of
 * `lf` and the numerator would leave 64 bits past 2^59 radio ticks of
 * interval.
 *
 * @param lf The span, in low-frequency ticks.
 * @param frac_in The carried remainder, in 1/RSTX_NRF52_BRIDGE_DEN radio ticks.
 * @param frac_out Set to the remainder left over, or NULL to leave the carry
 *                 alone.
 * @return The span in radio ticks, truncated.
 */
static inline uint64_t rstx_nrf52_bridge_span(uint64_t lf, uint32_t frac_in,
					      uint32_t *frac_out)
{
	uint64_t part = (lf % RSTX_NRF52_BRIDGE_DEN) * RSTX_NRF52_BRIDGE_NUM +
			(uint64_t)frac_in;

	if (frac_out != NULL) {
		*frac_out = (uint32_t)(part % RSTX_NRF52_BRIDGE_DEN);
	}
	return lf / RSTX_NRF52_BRIDGE_DEN * RSTX_NRF52_BRIDGE_NUM +
	       part / RSTX_NRF52_BRIDGE_DEN;
}

/**
 * @brief Whether radio time may have missed a TIMER wrap between two checks.
 *
 * Whether radio time may have lost a whole TIMER period between two
 * checks of it against the always-on counter, `radio` radio ticks and
 * `lf` low-frequency ticks apart, the TIMER running at both: the
 * always-on counter's span, converted, exceeds the radio span by half the
 * TIMER's period or more. An extension that misses a wrap leaves radio
 * time a whole period short, while the two crystals' tolerances part the
 * spans by under half a period over any span shorter than half the
 * period over their relative drift, days at the parts' tolerances. A
 * radio span AHEAD of the always-on one - the nRF52832's system clock
 * stopping across a debugger halt the TIMER counts - is never a loss.
 *
 * @param radio The radio time elapsed between the checks, in radio ticks.
 * @param lf The always-on counter's ticks elapsed between them.
 * @return True where the always-on span leads the radio span by half the
 *         TIMER's period or more.
 */
static inline bool rstx_nrf52_timer_wrap_missed(uint64_t radio, uint64_t lf)
{
	uint64_t sys = rstx_nrf52_bridge_span(lf, 0U, NULL);

	return sys >= radio &&
	       sys - radio >= (uint64_t)RSTX_NRF52_TIMER_ARM_RANGE_TICKS;
}

/**
 * @brief Open a bridged interval.
 *
 * Open an interval: `lf` is the low-frequency tick the pin captured
 * at and `time` the bridged radio time of that same edge. Called with
 * the crystal still running, because the pin is the last instant at
 * which the TIMER can be believed.
 *
 * @param b The bridge.
 * @param lf The low-frequency tick the opening pin captured at.
 * @param time The bridged radio time of that same edge.
 * @param published The radio time the TIMER path had already published, stored
 *                  as the floor.
 */
static inline void rstx_nrf52_bridge_open(struct rstx_nrf52_bridge *b,
					  uint64_t lf, uint64_t time,
					  uint64_t published)
{
	b->pin_lf = lf;
	b->pin_time = time;
	b->floor = published;
	b->open = true;
}

/**
 * @brief Radio time while the interval is open.
 *
 * Radio time while the interval is open, served from the always-on
 * counter: the opening pin plus whatever has elapsed since, converted
 * without touching the carry. Coarse (one low-frequency tick, 30.5 us)
 * and deliberately an UNDERESTIMATE, so no value published here can be
 * ahead of the exact one that closes the interval.
 *
 * @param b The bridge.
 * @param lf_now The always-on counter's tick now.
 * @return The opening pin's radio time plus the span since, never below the
 *         floor.
 */
static inline uint64_t
rstx_nrf52_bridge_serve(const struct rstx_nrf52_bridge *b, uint64_t lf_now)
{
	uint64_t t = b->pin_time +
		     rstx_nrf52_bridge_span(lf_now - b->pin_lf, b->frac, NULL);

	return rstx_nrf52_bridge_behind(t, b->floor) ? b->floor : t;
}

/**
 * @brief Close a bridged interval.
 *
 * Close an interval: `lf` is the low-frequency tick the closing pin
 * captured at and `raw` the TIMER's own value at that same edge,
 * extended - on this port, wherever it stopped plus what it counted
 * since its restart; on a port that let it run, the drifted count.
 * Nothing here assumes which, and that is a property the port relies
 * on. Returns the offset to add to every subsequent extended TIMER
 * read, and carries the division's remainder into the next interval.
 *
 * The offset is a plain 64-bit difference and wraps with the counter,
 * which is the whole of the wraparound handling: radio time is 64 bits
 * and every comparison against it is already wraparound-safe.
 *
 * @param b The bridge.
 * @param lf The low-frequency tick the closing pin captured at.
 * @param raw The extended TIMER value at that same edge.
 * @return The offset to add to every subsequent extended TIMER read.
 */
static inline uint64_t rstx_nrf52_bridge_close(struct rstx_nrf52_bridge *b,
					       uint64_t lf, uint64_t raw)
{
	uint64_t exact = b->pin_time +
			 rstx_nrf52_bridge_span(lf - b->pin_lf, b->frac,
						&b->frac);

	if (rstx_nrf52_bridge_behind(exact, b->floor)) {
		exact = b->floor;
	}
	b->open = false;
	return exact - raw;
}

/**
 * The attempt from which the closing pin's software fallback also keeps
 * a bracket one tick wide: the always-on counter read, the TIMER
 * captured, the counter read again. The interrupt lock keeps an attempt
 * a few microseconds long against the counter's 30.5 us tick, and the
 * fallback reaches this attempt only where the two before it each
 * bracket a tick edge, which needs them to span more than a tick
 * together: the core held under the lock for about a tick. An attempt
 * that meets two edges, which needs the core held past a tick, is taken
 * again.
 */
#define RSTX_NRF52_SOFT_CAPTURE_ATTEMPTS 3u

/**
 * @brief Whether a software capture between two readings of the always-on
 *        counter is kept.
 *
 * Whether a software capture taken between two readings of the always-on
 * counter, `before` and `after`, is kept, and the tick it is paired
 * with, in `*tick`, where it is. The capture lies after the instant
 * `before` was read, which is in tick `before`, and ahead of the instant
 * `after` was read, which is in tick `after`. Readings naming one tick
 * keep it paired with that tick, which it lies in, so the pair is short
 * of the truth by less than one tick. Readings one tick apart put a tick
 * edge inside the bracket, on either side of the capture, and keep it
 * only where `last` says no further attempt is to be preferred, paired
 * with `after`: the capture lies less than one tick either side of the
 * edge that opens tick `after`, so the pair is short or long by less
 * than one tick. Readings further apart, or going back, are never kept,
 * since no tick is within one of every instant they bracket.
 *
 * @param before The counter read before the capture.
 * @param after The counter read after the capture.
 * @param last Whether no further attempt is to be preferred.
 * @param tick Set to the tick the capture is paired with, where it is kept.
 * @return True where the capture is kept.
 */
static inline bool rstx_nrf52_bridge_soft_capture_keep(uint64_t before,
						       uint64_t after,
						       bool last,
						       uint64_t *tick)
{
	if (after == before) {
		*tick = before;
		return true;
	}
	if (last && after - before == 1u) {
		*tick = after;
		return true;
	}
	return false;
}

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_BRIDGE_H_ */
