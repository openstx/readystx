/*
 * ReadySTX - nRF52 radio-clock bridge across a released HF crystal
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
 * counter (RAL_TICK_COUNTER_WIDTH = 64), so every reading is extended
 * in software by the wraps the TIMER has made since the previous one.
 * Radio time is that extended count plus the offset the bridge
 * maintains, and every quantity below is 64 bits wide.
 *
 * This header is that arithmetic and nothing else - no HAL, no
 * registers, no Zephyr - so the host suite tests/platform/bridge can
 * compile it where no radio exists, the way tests/platform/phy compiles
 * the PHY descriptors. The hardware around it (the compare channel, the
 * PPI route into the TIMER capture, the crystal request, the reading
 * that keeps the extension within one wrap) is nrf52_timer.c and
 * nrf52_port.c.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_PLATFORM_NRF52_BRIDGE_H_
#define READYSTX_PLATFORM_NRF52_BRIDGE_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 16000000 / 32768 = 15625 / 32, exactly. The fraction is the whole
 * reason the bridge can be arithmetic: no measured ratio, no rounding
 * constant, and the only rounding anywhere is the division below,
 * whose remainder is carried rather than dropped.
 */
#define RSTX_NRF52_BRIDGE_NUM 15625u
#define RSTX_NRF52_BRIDGE_DEN 32u

/*
 * The TIMER's reading extended to 64 bits: `last` is the extended value
 * at the previous reading and `raw` the counter now. The counter has
 * advanced by `(raw - last) mod 2^32` since, which is the whole of the
 * extension - exact as long as two readings are less than one TIMER
 * period (2^32 ticks, 268 s at 16 MHz) apart, which the port keeps
 * true by reading the counter at least that often.
 */
static inline uint64_t rstx_nrf52_bridge_extend(uint64_t last, uint32_t raw)
{
	return last + (uint32_t)(raw - (uint32_t)last);
}

/*
 * A capture register extended against a reading taken after it: the
 * capture `raw` lies at or before `now`, and less than one TIMER period
 * before it, so it is `now` less the counter's advance since.
 */
static inline uint64_t rstx_nrf52_bridge_extend_back(uint64_t now,
						     uint32_t raw)
{
	return now - (uint32_t)((uint32_t)now - raw);
}

/*
 * The fewest ticks the schedule compare's target may lie ahead of a
 * reading of the counter taken AFTER the target was written, for the
 * compare to be known to fire. A compare matches when the counter
 * reaches its value, so a target the counter has already reached when
 * the write lands never matches until the counter comes round again,
 * 2^32 ticks (268 s) later, and in between raises no event: the arm's
 * re-check of the event finds nothing, and an operation that is never
 * going to start is reported armed. A reading taken after the write is
 * no earlier than the instant the write took effect, so a target still
 * this far ahead of it was ahead of the counter when the write landed;
 * the two ticks are the margin over that instant.
 */
#define RSTX_NRF52_TIMER_WRITE_LEAD_TICKS 2

/*
 * Whether a schedule compare written with `raw_target` will fire, judged
 * from `raw_after`, the counter read after the write: the target lies at
 * least RSTX_NRF52_TIMER_WRITE_LEAD_TICKS ahead of that reading. This
 * reading is the one rule the arm applies to a target it writes - it
 * judges no distance from its own earlier sample. Both are raw 32-bit
 * TIMER values and the difference is signed over them, which orders any
 * target the arm writes, since it writes only targets within half the
 * TIMER's period of the counter on either side: one further ahead is
 * deferred and one further behind refused before the write, which is
 * the range of the compare's 32 bits and not a judgement of the target's
 * distance.
 */
static inline bool rstx_nrf52_timer_compare_ahead(uint32_t raw_target,
						  uint32_t raw_after)
{
	return (int32_t)(raw_target - raw_after) >=
	       (int32_t)RSTX_NRF52_TIMER_WRITE_LEAD_TICKS;
}

/* State of one bridged interval. Zeroed at port init; `open` is what
 * says whether radio time is currently served from the TIMER (false)
 * or from the always-on counter (true). */
struct rstx_nrf52_bridge {
	/* Low-frequency tick the opening pin captured at. */
	uint64_t pin_lf;
	/* Bridged radio time at that tick, which is the TIMER capture
	 * of the same edge plus the offset in force then. */
	uint64_t pin_time;
	/* Remainder of the last division, in 1/RSTX_NRF52_BRIDGE_DEN
	 * radio ticks, carried into the next interval. Dropping it costs
	 * under one tick per interval, and how fast that accumulates
	 * depends on the interval LENGTH rather than on the mechanism -
	 * over intervals as long as the shipped duty cycle's off phase it
	 * walks a node out of its own 50 us receive guard in about
	 * fourteen hundred intervals, a minute and a half at one per
	 * timeframe (tests/platform/bridge pins the horizon). That is the exact
	 * silent failure the bridge exists to prevent, arrived at by
	 * arithmetic instead of by silicon. */
	uint32_t frac;
	/* The radio time the TIMER path had already published when the
	 * interval opened. The pin's instant is a little earlier than
	 * the call that records it - an interrupt has to be taken and a
	 * thread resumed - and the TIMER was still being read during
	 * those microseconds, so serving from the pin alone would retire
	 * them and step the counter backwards. Nothing below this is
	 * ever published. The closing correction is held to it too,
	 * which matters only for an interval so short that the pins
	 * bracket less time than the seam. */
	uint64_t floor;
	/* The HF crystal is released and the TIMER is stopped: nothing
	 * it reads is radio time until the interval closes. */
	bool open;
};

/*
 * Wraparound-safe "a is behind b" over the 64-bit counter: every
 * comparison of two radio instants in this port is a signed difference,
 * never a magnitude test.
 */
static inline bool rstx_nrf52_bridge_behind(uint64_t a, uint64_t b)
{
	return (int64_t)(a - b) < 0;
}

/*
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

/*
 * Open an interval: `lf` is the low-frequency tick the pin captured
 * at and `time` the bridged radio time of that same edge. Called with
 * the crystal still running, because the pin is the last instant at
 * which the TIMER can be believed.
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

/*
 * Radio time while the interval is open, served from the always-on
 * counter: the opening pin plus whatever has elapsed since, converted
 * without touching the carry. Coarse (one low-frequency tick, 30.5 us)
 * and deliberately an UNDERESTIMATE, so no value published here can be
 * ahead of the exact one that closes the interval.
 */
static inline uint64_t
rstx_nrf52_bridge_serve(const struct rstx_nrf52_bridge *b, uint64_t lf_now)
{
	uint64_t t = b->pin_time +
		     rstx_nrf52_bridge_span(lf_now - b->pin_lf, b->frac, NULL);

	return rstx_nrf52_bridge_behind(t, b->floor) ? b->floor : t;
}

/*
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

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_BRIDGE_H_ */
