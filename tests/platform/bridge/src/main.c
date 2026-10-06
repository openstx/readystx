/*
 * readystx: nRF52 radio-clock bridge arithmetic
 *
 * The nRF52 port releases the HF crystal in RAL `SLEEP` and stops the
 * radio clock with it; a clock left counting on the internal
 * oscillator instead would run at a percent-class rate, silently.
 * What buys the grid back either way is the always-on 32.768 kHz
 * crystal: a hardware pin at each end of the interval, and the
 * conversion in nrf52_bridge.h between the two clocks, which assumes
 * nothing about what the TIMER counted between them.
 *
 * The conversion is where a silent version of the same failure lives.
 * A drifting counter loses the grid loudly enough to be measured on a
 * bench; a conversion that drops its remainder loses it at 62.5 ns an
 * interval, which no bench run is long enough to see and which walks a
 * node sleeping once a timeframe out of its own receive guard in under
 * two minutes. So
 * the arithmetic is tested where it needs no radio at all - the header
 * includes no HAL, no Zephyr and no registers - the way
 * tests/platform/phy tests the PHY descriptors. The same header extends
 * the 32-bit TIMER to the 64-bit counter the port declares, and that
 * arithmetic is tested here too. The hardware half (the compare
 * channel, the PPI route into the TIMER capture, the crystal request,
 * the reading that keeps the extension within one TIMER period) is
 * nrf52_timer.c and nrf52_port.c and is answered by the bench - with
 * one exception. Where the schedule compare will fire is the same
 * header's arithmetic, and what makes the rule worth having is a
 * property of the part rather than of the arithmetic: on the board this
 * suite is built with the nRF52 port in the image
 * (boards/nrf52840dk_nrf52840.conf), so the test that holds the
 * predicate also drives the port's own arm of that compare there. On
 * the host the same test holds the predicate alone, which is what keeps
 * the two platforms' test counts equal.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include <nrf52/nrf52_bridge.h>

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
#include <zephyr/kernel.h>

#include <nrf52/nrf52_private.h>
#endif

/* The RX guard a lost tick eventually eats, in radio ticks: 800 = 50 us
 * at 16 MHz. Named here because it is the bound that makes the carry
 * load-bearing rather than tidy. */
#define RX_GUARD_TICKS 800u

/* One bridged interval as long as the off phase of the shipped duty
 * cycle, in ticks of the always-on counter: 1255 to 1257, jittering by
 * the tick, measured on the bench over the 1256 TU interval duty.conf
 * leaves as the off phase of its 2048 TU period. The spread matters
 * here rather than being noise - the remainder a length leaves behind
 * is length * 15625 mod 32, which is 31, 8 and 17 for these three, so
 * a test that picked one length would be measuring that choice. */
#define INTERVAL_LF_MIN 1255
#define INTERVAL_LF_MAX 1257
/* One of them, for the tests that only need an interval to be typical. */
#define TIMEFRAME_LF_TICKS 1256u

/* One low-frequency tick is exactly 15625/32 radio ticks, which is what
 * makes the correction arithmetic rather than estimation. Both halves
 * of that are asserted: the whole number of ticks a span converts to,
 * and the remainder it leaves behind - up to the far end of the
 * bridge's range, an interval just short of half the 64-bit counter's
 * wrap, where one product of the span and the numerator would not fit
 * 64 bits. */
ZTEST(platform_bridge, test_low_frequency_tick_is_an_exact_radio_span)
{
	uint32_t frac = 0;

	/* 32 low-frequency ticks divide exactly, and are the only span
	 * shorter than that which does. */
	zassert_equal(rstx_nrf52_bridge_span(32, 0, &frac), 15625u,
		      "32 lf ticks are not 15625 radio ticks");
	zassert_equal(frac, 0u, "an exact span left a remainder");

	/* One tick is 488 whole ticks and 9/32 of one. Dropping that
	 * ninth is the bug this header exists to not have. */
	frac = 0;
	zassert_equal(rstx_nrf52_bridge_span(1, 0, &frac), 488u,
		      "one lf tick is not 488 whole radio ticks");
	zassert_equal(frac, 9u, "one lf tick did not leave 9/32 over");

	/* A carry already at hand is part of the span, not beside it:
	 * 23/32 plus 9/32 is a whole tick more. */
	frac = 23;
	zassert_equal(rstx_nrf52_bridge_span(1, frac, &frac), 489u,
		      "a carried remainder did not complete a tick");
	zassert_equal(frac, 0u, "carry not consumed");

	/* Reading must not move the carry: the coarse service reads the
	 * same span many times while an interval is open. */
	frac = 9;
	(void)rstx_nrf52_bridge_span(7, frac, NULL);
	zassert_equal(frac, 9u, "a NULL frac_out still moved the carry");

	/* 2^54 + 5 low-frequency ticks, some 8.8e18 radio ticks: under
	 * 2^63, and past 2^64 / 15625, where the span times the numerator
	 * wraps. The whole ticks and the remainder are those of the exact
	 * quotient, a carry included. */
	frac = 0;
	zassert_equal(rstx_nrf52_bridge_span((1ull << 54) + 5u, 0, &frac),
		      8796093022208002441ull,
		      "a span near half the counter's wrap is not exact");
	zassert_equal(frac, 13u, "the far span left the wrong remainder");
	frac = 23;
	zassert_equal(rstx_nrf52_bridge_span((1ull << 54) + 5u, frac, &frac),
		      8796093022208002442ull,
		      "a carry did not complete a tick of the far span");
	zassert_equal(frac, 4u, "the far span's carry was not taken");
}

/* The remainder is carried into the next interval rather than dropped.
 * The test is the failure it prevents, run over interval lengths as
 * long as the shipped duty cycle's off phase and stated as the horizon
 * at which it costs a guard - a horizon, because how fast the loss
 * accumulates depends on the lengths, and the tree does not get to
 * pick them. */
ZTEST(platform_bridge, test_truncation_is_carried_not_dropped)
{
	/* Comfortably past the horizon below, and bounded so a
	 * regression fails rather than loops. */
	const uint32_t limit = 4000;
	struct rstx_nrf52_bridge b = {0};
	uint64_t total_lf = 0;
	uint64_t carried = 0;
	uint64_t dropped = 0;
	uint32_t horizon = 0;
	uint64_t exact;
	uint32_t i;

	for (i = 0; i < limit; i++) {
		uint32_t lf = INTERVAL_LF_MIN + (i % (INTERVAL_LF_MAX -
						      INTERVAL_LF_MIN + 1u));
		uint32_t sink = 0;

		total_lf += lf;
		carried += rstx_nrf52_bridge_span(lf, b.frac, &b.frac);
		/* The same conversion with the remainder thrown away,
		 * which is what an implementation that never noticed the
		 * fraction would compute. */
		dropped += rstx_nrf52_bridge_span(lf, 0, &sink);

		/* The carried sum is the exact span of everything so far,
		 * to the tick, at EVERY step: the intervals are not
		 * converted independently, they are one conversion taken
		 * in pieces. */
		exact = (total_lf * RSTX_NRF52_BRIDGE_NUM) /
			RSTX_NRF52_BRIDGE_DEN;
		zassert_equal(carried, exact,
			      "carried sum %llu is not the exact span %llu "
			      "after %u intervals",
			      (unsigned long long)carried,
			      (unsigned long long)exact, i + 1u);
		zassert_true(b.frac < RSTX_NRF52_BRIDGE_DEN,
			     "carry %u grew past the divisor", b.frac);

		if (horizon == 0u && exact - dropped > RX_GUARD_TICKS) {
			horizon = i + 1u;
		}
	}

	/* Dropping it costs a whole receive guard, and the number of
	 * intervals that takes is the number this project quotes. A bench
	 * run is not long enough to see it; a node is. */
	zassert_true(horizon > 0u,
		     "dropping the remainder cost only %llu ticks over %u "
		     "intervals, which would make the carry a nicety rather "
		     "than a requirement",
		     (unsigned long long)(exact - dropped), limit);
	zassert_between_inclusive(horizon, 1200, 1600,
				  "the horizon moved to %u intervals; the "
				  "figure quoted in nrf52_bridge.h"
				  " is about 1400, which at one "
				  "interval per timeframe is about a minute "
				  "and a half", horizon);
}

/* While the crystal is off, radio time is served from the always-on
 * counter, and that service is an UNDERESTIMATE of the exact value the
 * closing pin settles. That is what keeps the counter monotonic across
 * the correction, which the specification requires outside `SLEEP` and
 * which this port also honours inside it. */
ZTEST(platform_bridge, test_coarse_service_never_overtakes_the_correction)
{
	struct rstx_nrf52_bridge b = {0};
	const uint64_t open_lf = 5000;
	const uint64_t close_lf = open_lf + TIMEFRAME_LF_TICKS;
	const uint64_t open_time = 0x1000u;
	/* One whole tick of the always-on counter, in radio ticks: the
	 * bound the coarse service may lag the correction by. */
	const uint64_t lf_tick = 489u;
	uint64_t exact;
	uint64_t last = 0;
	uint64_t lf;

	rstx_nrf52_bridge_open(&b, open_lf, open_time, open_time);
	zassert_true(b.open, "open did not mark the interval open");

	/* Every instant a client could read the counter at, from the
	 * opening pin to the closing one. */
	for (lf = open_lf; lf <= close_lf; lf++) {
		uint64_t now = rstx_nrf52_bridge_serve(&b, lf);

		zassert_true(now >= last,
			     "coarse service went backwards at lf %llu",
			     (unsigned long long)lf);
		last = now;
	}

	/* Whatever the TIMER read at the closing edge, the value the
	 * correction settles is the exact one - and it is at or ahead of
	 * everything already published. */
	exact = 0xDEADu + rstx_nrf52_bridge_close(&b, close_lf, 0xDEADu);
	zassert_false(b.open, "close did not mark the interval closed");
	zassert_true(exact >= last,
		     "correction settled %llu behind the last coarse read "
		     "%llu", (unsigned long long)exact,
		     (unsigned long long)last);
	zassert_true(exact - last < lf_tick,
		     "coarse service was more than one lf tick behind the "
		     "correction (%llu ticks)",
		     (unsigned long long)(exact - last));
}

/* The counter must not step backwards at the correction, and the
 * direction of the drift is not the port's to choose. An internal
 * oscillator running FAST is what a naive bridge gets wrong - serving
 * the TIMER's own value while the interval is open would publish an
 * instant the exact correction then has to walk back from. Both
 * directions are run here against the same interval. */
static uint64_t bridged_close(uint64_t raw_at_close)
{
	struct rstx_nrf52_bridge b = {0};
	const uint64_t open_lf = 77;
	const uint64_t close_lf = open_lf + 1023u;
	uint64_t last;

	rstx_nrf52_bridge_open(&b, open_lf, 0x2000u, 0x2000u);
	/* Read at the closing edge itself, which is the tightest instant
	 * the property has to hold at: a low-frequency tick of slack
	 * would hide an overestimate of a few hundred radio ticks. */
	last = rstx_nrf52_bridge_serve(&b, close_lf);
	zassert_true(raw_at_close + rstx_nrf52_bridge_close(&b, close_lf,
							   raw_at_close) >= last,
		     "the correction moved the counter back behind %llu",
		     (unsigned long long)last);
	return last;
}

/*
 * The correction that closes an interval may not retire time the
 * coarse service already published, whatever the TIMER read while the
 * crystal was away.
 */
ZTEST(platform_bridge, test_correction_never_moves_the_counter_backwards)
{
	/* The true span is 1023 lf ticks = 499511 radio ticks and change.
	 * A TIMER that ran 2 percent fast reads about 10000 ticks more
	 * than that across the interval; one 2 percent slow, that much
	 * less. Neither is allowed to make the served counter retreat. */
	const uint64_t truth = 499511u;


	(void)bridged_close(truth + 10000u); /* oscillator ran fast */
	(void)bridged_close(truth - 10000u); /* oscillator ran slow */
	(void)bridged_close(truth);          /* and the lucky case */
}

/* The offset is a 64-bit difference and the counter is a 64-bit tick
 * counter, so an interval that spans the wrap needs no special case -
 * which is a claim worth testing rather than asserting, because it is
 * the one place the arithmetic could look right and be wrong. */
ZTEST(platform_bridge, test_bridge_crosses_the_counter_wrap)
{
	struct rstx_nrf52_bridge b = {0};
	/* This test's own interval, independent of what the shipped duty
	 * cycle happens to produce: the subject is the wrap, not the
	 * length. 1023 lf ticks are 499511 whole radio ticks. */
	const uint64_t open_lf = 900000;
	const uint64_t close_lf = open_lf + 1023u;
	const uint64_t span = 499511u;
	const uint64_t open_time = UINT64_MAX - 999u;
	const uint64_t raw = 0x40000000u; /* the TIMER is wherever it is */
	/* 1000 ticks short of the wrap plus 499511 lands here, written
	 * out rather than recomputed: an assertion against the same
	 * expression it is checking proves nothing about the wrap. */
	const uint64_t landing = 498511u;
	uint64_t offset;
	uint64_t now;

	zassert_equal(open_time + span, landing,
		      "the test's own wrap arithmetic is wrong");

	rstx_nrf52_bridge_open(&b, open_lf, open_time, open_time);

	/* Served across the wrap while the crystal is off. */
	now = rstx_nrf52_bridge_serve(&b, close_lf);
	zassert_equal(now, landing,
		      "coarse service across the wrap read %llu",
		      (unsigned long long)now);

	offset = rstx_nrf52_bridge_close(&b, close_lf, raw);
	zassert_equal(raw + offset, landing,
		      "the corrected counter does not land where the "
		      "always-on crystal says it should");
}

/* The counter may not step backwards, and the place it would is not
 * the arithmetic but the SEAM. A pin is taken by hardware at one
 * instant and consumed by software a few microseconds later, and the
 * TIMER was still being read in between - so serving from the pin
 * alone retires time that has already been published. The port passes
 * what it last served, and nothing below that is ever served again. */
ZTEST(platform_bridge, test_open_seam_never_retires_published_time)
{
	struct rstx_nrf52_bridge b = {0};
	const uint64_t open_lf = 4242;
	const uint64_t pin_time = 0x9000u;
	/* What the TIMER path had already reported by the time the
	 * opening pin was recorded: a few microseconds past the pin. */
	const uint64_t published = pin_time + 40u;

	rstx_nrf52_bridge_open(&b, open_lf, pin_time, published);

	/* Straight after the open, and for the whole first tick, the
	 * pin's own value is behind what was published. */
	zassert_equal(rstx_nrf52_bridge_serve(&b, open_lf), published,
		      "the seam retired published time");
	zassert_equal(rstx_nrf52_bridge_serve(&b, open_lf + 1u),
		      pin_time + 488u,
		      "the first whole tick did not overtake the floor");

	/* And an interval so short that it closes inside the seam still
	 * cannot walk the counter back. */
	zassert_equal(pin_time + rstx_nrf52_bridge_close(&b, open_lf,
							 pin_time),
		      published, "the correction retired published time");
}

/* The correction that closes an interval assumes nothing about what
 * the TIMER counted across it. The port STOPS the radio clock for the
 * interval and starts it again just before the closing pin, so the
 * value the pin captures is wherever the counter stopped plus a few
 * thousand ticks of restart - where a counter that kept running would
 * have captured the whole span, plus its drift. Both closes must land
 * radio time on the same instant, the crystal's arithmetic and not the
 * TIMER's count, and carry the same remainder into the next interval.
 * A close that trusted the count - one that refused a correction
 * larger than any plausible drift, say - would fold the whole slept
 * interval away on the stopped clock. */
ZTEST(platform_bridge, test_correction_is_independent_of_what_the_timer_counted)
{
	struct rstx_nrf52_bridge stopped = { 0 };
	struct rstx_nrf52_bridge running = { 0 };
	const uint64_t lf_open = 5000u;
	/* Wraps inside the interval, at the 64-bit counter's own wrap. */
	const uint64_t raw_open = UINT64_MAX - 0xfffu;
	const uint64_t published = raw_open + 9u;
	const uint64_t lf = TIMEFRAME_LF_TICKS;
	uint32_t frac = 0;
	uint64_t span = rstx_nrf52_bridge_span(lf, 0, &frac);
	uint64_t exact = raw_open + span;
	/* Restarted about 190 us before the pin. */
	uint64_t raw_stopped = raw_open + 3000u;
	/* Kept counting, and gained 37 ticks on the internal oscillator. */
	uint64_t raw_running = raw_open + span + 37u;
	uint64_t off_stopped;
	uint64_t off_running;

	rstx_nrf52_bridge_open(&stopped, lf_open, raw_open, published);
	rstx_nrf52_bridge_open(&running, lf_open, raw_open, published);
	off_stopped = rstx_nrf52_bridge_close(&stopped, lf_open + lf,
					      raw_stopped);
	off_running = rstx_nrf52_bridge_close(&running, lf_open + lf,
					      raw_running);

	zassert_equal(raw_stopped + off_stopped, exact,
		      "a stopped clock closed %llu ticks from the crystal's "
		      "instant",
		      (unsigned long long)(raw_stopped + off_stopped - exact));
	zassert_equal(raw_running + off_running, exact,
		      "a running clock closed %llu ticks from the crystal's "
		      "instant",
		      (unsigned long long)(raw_running + off_running - exact));
	zassert_equal(stopped.frac, frac,
		      "the stopped clock carried remainder %u, expected %u",
		      stopped.frac, frac);
	zassert_equal(running.frac, frac,
		      "the running clock carried remainder %u, expected %u",
		      running.frac, frac);
	zassert_false(stopped.open, "interval left open");
	zassert_false(running.open, "interval left open");
}

/*
 * The port declares a 64-bit counter on a TIMER that counts 32 bits, so
 * every reading is extended by the TIMER's advance since the previous
 * one. The extended counter wraps to 0 after 2^64 - 1 and nowhere else:
 * across every wrap of the TIMER it keeps counting, where what the
 * TIMER reads just past its wrap is numerically tiny. A capture
 * register, which the TIMER took before the reading it is extended
 * against, lands behind that reading, across a TIMER wrap between the
 * two as well. The values below are written out rather than recomputed,
 * so the extension is held to the counter and not to a second statement
 * of itself.
 */
ZTEST(platform_bridge, test_the_extension_carries_every_timer_wrap)
{
	/* A step a little under a quarter of the TIMER's period, the
	 * interval the port's periodic reading keeps between two, walked
	 * across three whole TIMER periods. */
	const uint32_t step = 0x3fffff00u;
	uint64_t ext = 0;
	uint32_t raw = 0;

	for (uint32_t i = 1; i <= 12u; i++) {
		raw += step;
		ext = rstx_nrf52_bridge_extend(ext, raw);
		zassert_equal(ext, (uint64_t)i * step,
			      "the counter lost a TIMER wrap at reading %u "
			      "(%llu)", i, (unsigned long long)ext);
	}

	/* One reading either side of a wrap. */
	zassert_equal(rstx_nrf52_bridge_extend(0xffffff00ull, 0x100u),
		      0x100000100ull, "the first TIMER wrap was lost");
	zassert_equal(rstx_nrf52_bridge_extend(0x5fffffff0ull, 0x10u),
		      0x600000010ull, "a later TIMER wrap was lost");
	/* A reading the TIMER has not moved since. */
	zassert_equal(rstx_nrf52_bridge_extend(0x5fffffff0ull, 0xfffffff0u),
		      0x5fffffff0ull);
	/* The counter's own wrap, which is 2^64 and not 2^32. */
	zassert_equal(rstx_nrf52_bridge_extend(UINT64_MAX - 0xfu, 0x10u),
		      0x10u, "the counter did not wrap at 2^64");

	/* A capture behind the reading it is extended against. */
	zassert_equal(rstx_nrf52_bridge_extend_back(0x100000100ull, 0x80u),
		      0x100000080ull);
	zassert_equal(rstx_nrf52_bridge_extend_back(0x100000100ull, 0x100u),
		      0x100000100ull, "a capture at the reading itself");
	zassert_equal(rstx_nrf52_bridge_extend_back(0x100000100ull,
						    0xffffff00u),
		      0xffffff00ull,
		      "a capture before the TIMER wrap was placed after it");
}

/*
 * The schedule compare is reported armed only where it will fire. A
 * compare matches when the counter reaches its value, so a target the
 * counter has reached by the time the write lands never matches and
 * raises no event - the arm's re-check of the event cannot see it, and
 * an operation armed on it is accepted and never starts. The arm
 * therefore reads the counter after the write and keeps the target only
 * where it still lies RSTX_NRF52_TIMER_WRITE_LEAD_TICKS or more ahead of
 * that reading, as a signed difference over the TIMER's 32 bits so the
 * rule holds across the TIMER's own wrap. That reading is the one rule
 * the arm applies to a target it writes; what keeps the 32 bits ordering
 * the two is the arm's range, which defers a target further than half
 * the TIMER's period ahead and refuses one further than that behind,
 * before anything is written.
 *
 * On the part the same rule is driven through the port's arm itself:
 * targets from the arm's own sample up to 160 ticks past it, one tick
 * apart and many times over, each either refused or watched until the
 * counter is past it - and every one the arm reported armed must have
 * raised its event. The arm's path from its sample to the write is
 * longer than the nearest of those targets on this part, so a sweep
 * this fine meets targets the counter has already reached when the
 * write lands; an arm that judged them by the event alone, or by their
 * distance from its own sample, would report some of them armed, and
 * the count of armed targets that never fired would not be zero. A
 * target more than half the TIMER's period behind the sample is handed
 * to it as well, which the reading alone would read as ahead over 32
 * bits, and must be refused. The sweep also has to arm every target
 * far enough out, or a port refusing everything would pass it.
 */
ZTEST(platform_bridge, test_a_compare_the_counter_has_reached_is_refused)
{
	/* The lead itself is ahead; one tick less is not. */
	zassert_true(rstx_nrf52_timer_compare_ahead(
			     1000u + RSTX_NRF52_TIMER_WRITE_LEAD_TICKS, 1000u),
		     "a target the write lead ahead of the reading was "
		     "refused");
	zassert_false(rstx_nrf52_timer_compare_ahead(
			      1000u + RSTX_NRF52_TIMER_WRITE_LEAD_TICKS - 1u,
			      1000u),
		      "a target inside the write lead was kept");
	/* Reached, and passed. */
	zassert_false(rstx_nrf52_timer_compare_ahead(1000u, 1000u),
		      "a target the counter has reached was kept");
	zassert_false(rstx_nrf52_timer_compare_ahead(990u, 1000u),
		      "a target the counter has passed was kept");
	/* Across the TIMER's wrap, in both directions: a target written
	 * just past the wrap from a reading just before it is ahead, and
	 * the reverse is behind, which a magnitude test would invert. */
	zassert_true(rstx_nrf52_timer_compare_ahead(0x10u, 0xfffffff0u),
		     "a target across the TIMER's wrap was refused");
	zassert_false(rstx_nrf52_timer_compare_ahead(0xfffffff0u, 0x10u),
		      "a target behind the reading across the wrap was kept");
	/* As far ahead as the arm ever writes one, just under half the
	 * TIMER's period. */
	zassert_true(rstx_nrf52_timer_compare_ahead(0x7fffff00u, 0u),
		     "a target half a period ahead was refused");

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
	{
		/* Targets 0 to 160 ticks past the sample: the arm's path to
		 * the write is well under 160, so the far end is armed on
		 * every pass. */
		const uint32_t span = 160u;
		const uint32_t passes = 48u;
		uint32_t armed = 0u;
		uint32_t refused = 0u;
		uint32_t unfired = 0u;
		uint32_t far_refused = 0u;
		uint32_t behind_armed = 0u;

		rstx_nrf52_timer_start();
		/* A target more than half the TIMER's period behind the
		 * sample, which the compare's 32 bits alone would place
		 * ahead. */
		for (uint32_t pass = 0u; pass < passes; pass++) {
			unsigned int key = irq_lock();
			uint64_t now = rstx_nrf52_timer_now();
			int err = rstx_nrf52_timer_arm_schedule(
				now - ((uint64_t)1 << 31) - 1000u - pass);

			irq_unlock(key);
			if (err == 0) {
				behind_armed++;
			}
			rstx_nrf52_timer_park_schedule();
		}
		zassert_equal(behind_armed, 0u,
			      "%u targets half a period behind were armed",
			      behind_armed);
		for (uint32_t pass = 0u; pass < passes; pass++) {
			for (uint32_t d = 0u; d <= span; d++) {
				unsigned int key = irq_lock();
				uint64_t now = rstx_nrf52_timer_now();
				int err = rstx_nrf52_timer_arm_schedule(now +
									d);

				irq_unlock(key);
				if (err != 0) {
					refused++;
					if (d == span) {
						far_refused++;
					}
					continue;
				}
				armed++;
				/* Watched until the counter is well past the
				 * target, then read: an armed compare has
				 * fired by then or never will. */
				while ((int64_t)(rstx_nrf52_timer_now() -
						 (now + d + 64u)) < 0) {
				}
				if (!rstx_nrf52_timer_schedule_fired()) {
					unfired++;
				}
				rstx_nrf52_timer_park_schedule();
			}
		}
		zassert_equal(unfired, 0u,
			      "%u of %u armed compares never fired", unfired,
			      armed);
		zassert_equal(far_refused, 0u,
			      "a target %u ticks out was refused %u times",
			      span, far_refused);
		zassert_true(refused > 0u,
			     "no target was refused, so the sweep never "
			     "reached the counter");
		TC_PRINT("compare arm on the part: %u armed, %u refused, "
			 "%u armed and unfired; %u of %u targets half a period "
			 "behind armed\n", armed, refused, unfired,
			 behind_armed, passes);
	}
#endif
}

ZTEST_SUITE(platform_bridge, NULL, NULL, NULL, NULL, NULL);
