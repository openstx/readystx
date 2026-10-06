/*
 * ReadySTX spec conformance: RAL Time Service
 *
 * Events are recorded from the synchronous callback; the virtual clock
 * moves only inside rstx_sim_advance*() calls.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

#define REC_MAX 16

static struct rstx_sim_ether ether;
static struct rstx_sim_node node;
static struct rstx_ral ral;

static struct {
	struct rstx_ral_event events[REC_MAX];
	int count;
} rec;

static void record_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		      void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);

	zassert_true(rec.count < REC_MAX, "event recorder overflow");
	rec.events[rec.count++] = *event;
}

/*
 * A port of this suite's own, identical to the simulator's but for a
 * counter on `time_now`. That an instant served in SLEEP came from the
 * port is something no event can carry on its own: a Time Service
 * handing back a value it remembered emits an event of the same shape.
 * So the observation is the call itself, taken at the one boundary a
 * suite owns - the operation table the RAL was bound with.
 */
static struct rstx_ral_port counting_port;
static struct rstx_ral_port_ops counting_ops;
static const struct rstx_ral_port_ops *counted_ops;
static unsigned int time_now_calls;

static rstx_ral_instant_t counting_time_now(const struct rstx_ral_port *port)
{
	time_now_calls++;
	return counted_ops->time_now(port);
}

/* Bind `ral` to a copy of `port` whose `time_now` counts. Everything
 * else tails into the simulator's own table, so the RAL under test is
 * the RAL every other case in this suite drives. */
static const struct rstx_ral_port *counting_port_of(
	const struct rstx_ral_port *port)
{
	counting_port = *port;
	counted_ops = port->ops;
	counting_ops = *port->ops;
	counting_ops.time_now = counting_time_now;
	counting_port.ops = &counting_ops;
	time_now_calls = 0;
	return &counting_port;
}

/* Fresh ether + node + RAL; a fresh RAL is in SLEEP, wake on request. */
static void world_init(const struct rstx_sim_config *cfg, bool wake)
{
	const struct rstx_ral_port *port;

	rstx_sim_ether_init(&ether, cfg);
	port = rstx_sim_node_init(&node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&ral, port, record_cb, NULL));
	if (wake) {
		zassert_ok(rstx_ral_state_wakeup(&ral));
	}
	rec.count = 0;
}

static void world_init_width(uint8_t width, bool wake)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = width;
	world_init(&cfg, wake);
}

static const struct rstx_ral_event *expect_only(int base,
						enum rstx_ral_event_id id)
{
	zassert_equal(rec.count, base + 1, "expected exactly one event, got %d",
		      rec.count - base);
	zassert_equal((int)rec.events[base].id, (int)id, "unexpected event id");
	return &rec.events[base];
}

/* Instant_Now with SUCCESS expected; returns the reported instant. */
static rstx_ral_instant_t instant_now_ok(void)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_time_instant_now(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_TIME_INSTANT_NOW_END);
	zassert_equal((int)evt->time_instant_now_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	return evt->time_instant_now_end.instant;
}

/* Instant_Diff; returns the diff from its solicited end event. */
static rstx_ral_instant_diff_t instant_diff(rstx_ral_instant_t t1,
					    rstx_ral_instant_t t2)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	/* The Diff command has no failure path. */
	zassert_ok(rstx_ral_time_instant_diff(&ral, t1, t2));
	evt = expect_only(base, RSTX_RAL_EVT_TIME_INSTANT_DIFF_END);
	return evt->time_instant_diff_end.diff;
}

static void *suite_setup(void)
{
	return NULL;
}

static void suite_before(void *fixture)
{
	ARG_UNUSED(fixture);
	world_init(NULL, true);
}

ZTEST_SUITE(ral_time, NULL, suite_setup, suite_before, NULL, NULL);

/* compute_diff examples 1-3 from ral-time-service.md, 16-bit
 * counter, transcribed verbatim. */
ZTEST(ral_time, test_compute_diff_spec_examples_16bit)
{
	rstx_ral_instant_diff_t diff;

	/* Example 1: t1 = 0x0015, t2 = 0x0A39; t1 happened 0x0A24 before t2 */
	diff = rstx_ral_compute_diff(0x0015, 0x0A39, 16);
	zassert_equal(diff, 0x0A24);
	zassert_true(diff > 0);

	/* Example 2: t1 = 0xFF47, t2 = 0x0021; t1 happened 0x00DA before t2
	 * (counter wrapped between t1 and t2) */
	diff = rstx_ral_compute_diff(0xFF47, 0x0021, 16);
	zassert_equal(diff, 0x00DA);
	zassert_true(diff > 0);

	/* Example 3: t1 = 0x0015, t2 = 0xFE12; t1 happened 0x0203 after t2 */
	diff = rstx_ral_compute_diff(0x0015, 0xFE12, 16);
	zassert_equal(diff, -0x0203);
	zassert_true(diff < 0);
}

/* compute_diff example 4 from ral-time-service.md, 10-bit counter,
 * inputs passed as 16-bit values. The discard of bits at or above the
 * counter width is NOT claimed here and could not be: neither of the
 * example's operands carries one, so an implementation that skipped the
 * discard computes the same answer. That rule's own tests are
 * test_compute_diff_discards_upper_bits and
 * test_instant_diff_command. */
ZTEST(ral_time, test_compute_diff_spec_example_10bit)
{
	rstx_ral_instant_diff_t diff;

	/* t1 = 0x0015, t2 = 0x03F1: u_diff = (t2 - t1) mod 2^10 = 0x03DC,
	 * sign_extend(0x03DC, 6) = 0xFFDC; t1 happened 0x0024 after t2 */
	diff = rstx_ral_compute_diff(0x0015, 0x03F1, 10);
	zassert_equal(diff, -0x0024);
	zassert_true(diff < 0);
}

/* The sign extension happens at exactly half the counter range, which
 * is what makes the whole RalInstantDiff range -2^(W-1) .. 2^(W-1)-1
 * reachable. The band just below the boundary is the far half of the
 * validity window, so a difference whose high bits are set but whose
 * sign bit is clear must still read positive; the first value with the
 * sign bit set is the most negative diff, not the largest positive
 * one. */
ZTEST(ral_time, test_compute_diff_sign_boundary)
{
	/* 16-bit counter, the three instants around 2^15. */
	zassert_equal(rstx_ral_compute_diff(0, 0x7FFF, 16), 32767);
	zassert_equal(rstx_ral_compute_diff(0, 0x8000, 16), -32768);
	zassert_equal(rstx_ral_compute_diff(0, 0x8001, 16), -32767);

	/* 10-bit counter: the boundary follows the counter width, not
	 * the width of the instant type. */
	zassert_equal(rstx_ral_compute_diff(0, 0x1FF, 10), 511);
	zassert_equal(rstx_ral_compute_diff(0, 0x200, 10), -512);
}

/* The Instant_Diff end event applies the same half-range boundary,
 * and applies it to the difference rather than to the instants: the
 * pair either side of it is measured from a t1 that is not the
 * counter origin. */
ZTEST(ral_time, test_instant_diff_sign_boundary)
{
	world_init_width(16, true);

	zassert_equal(instant_diff(0x1000, 0x1000 + 0x7FFF), 32767);
	zassert_equal(instant_diff(0x1000, 0x1000 + 0x8000), -32768);
}

/* At the 64 bits both ports declare, the Instant_Diff end event spans
 * RalInstantDiff's whole range. The sign boundary sits at 2^63, where
 * the difference type's own width ends, a pair straddling the
 * counter's wrap at 2^64 is its plain distance either way round, and
 * a pair a whole 32-bit period apart is a positive difference rather
 * than a wrap. */
ZTEST(ral_time, test_instant_diff_at_the_64_bit_boundary)
{
	zassert_equal(ether.cfg.tick_counter_width, 64u,
		      "the default platform is not the ports' width");

	zassert_equal(instant_diff(0x1000, 0x1000 + 0x7FFFFFFFFFFFFFFFull),
		      INT64_MAX);
	zassert_equal(instant_diff(0x1000, 0x1000 + 0x8000000000000000ull),
		      INT64_MIN);
	zassert_equal(instant_diff(UINT64_MAX - 9u, 10u), 20);
	zassert_equal(instant_diff(10u, UINT64_MAX - 9u), -20);
	zassert_equal(instant_diff(0xFFFFFF00u, 0x1FFFFFF00ull),
		      0x100000000ll);
}

/* Bits at positions >= RAL_TICK_COUNTER_WIDTH are discarded
 * from t1 and t2 before computing the difference. */
ZTEST(ral_time, test_compute_diff_discards_upper_bits)
{
	zassert_equal(rstx_ral_compute_diff(0xABCD0015ULL, 0x12340A39ULL, 16),
		      0x0A24);
	zassert_equal(rstx_ral_compute_diff(0x5555FF47ULL, 0xAAAA0021ULL, 16),
		      0x00DA);
	zassert_equal(rstx_ral_compute_diff(0xFFFF0015ULL, 0xFFFFFE12ULL, 16),
		      -0x0203);
}

/*
 * Instant_Now emits exactly one synchronous end event whose instant is the
 * current tick masked to the counter width, upper bits zero. */
ZTEST(ral_time, test_instant_now_masked_to_counter_width)
{
	rstx_ral_instant_t instant;

	world_init_width(16, true);

	/* virtual time beyond 2^16 so masking is observable */
	rstx_sim_advance_to(&ether, 0x12345);
	instant = instant_now_ok();

	zassert_equal(instant, 0x12345ULL & 0xFFFFULL);
	zassert_true(instant <= 0xFFFFULL, "bits >= width must be 0");
	/* the clock did not move during the call */
	zassert_equal(rstx_sim_now(&ether), 0x12345ULL);
}

/* Instant_Now answers in every state, SLEEP included, with the port's
 * counter: one end event, SUCCESS and the instant the port reads,
 * taken through the port once. The RAL is woken, the clock advanced,
 * the RAL slept and the clock advanced again before the read, so the
 * instant cannot be a value the RAL remembered from before the sleep;
 * the RAL is bound to a port of the suite's own whose `time_now`
 * counts, which is what says the answer came from the port. */
ZTEST(ral_time, test_instant_now_answers_in_sleep)
{
	const struct rstx_ral_event *evt;
	const struct rstx_ral_port *port;
	int base;

	rstx_sim_ether_init(&ether, NULL);
	port = rstx_sim_node_init(&node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&ral, counting_port_of(port), record_cb,
				 NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral));
	rstx_sim_advance_to(&ether, 0x4000);
	zassert_ok(rstx_ral_state_sleep(&ral));
	rstx_sim_advance_to(&ether, 0x5000);
	rec.count = 0;
	time_now_calls = 0;

	base = rec.count;
	zassert_ok(rstx_ral_time_instant_now(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_TIME_INSTANT_NOW_END);
	zassert_equal((int)evt->time_instant_now_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->time_instant_now_end.instant,
		      port->ops->time_now(port),
		      "the instant in SLEEP is not the port's counter");
	zassert_equal(time_now_calls, 1,
		      "Instant_Now in SLEEP read the port %u time(s)",
		      time_now_calls);
}

/* The Instant_Diff command's end event carries the diff of the
 * normative compute_diff procedure and agrees with the exposed
 * helper. */
ZTEST(ral_time, test_instant_diff_command)
{
	world_init_width(16, true);

	zassert_equal(instant_diff(0xFF47, 0x0021), 0x00DA);
	zassert_equal(instant_diff(0x0015, 0xFE12), -0x0203);
	zassert_equal(instant_diff(0x0015, 0x0A39),
		      rstx_ral_compute_diff(0x0015, 0x0A39, 16));
	/* upper bits of the command inputs are discarded too */
	zassert_equal(instant_diff(0xABCD0015ULL, 0x12340A39ULL), 0x0A24);
}

/* Instants captured around a known advance differ by exactly that
 * advance; the counter does not move between rstx_sim_advance calls.
 * This is the AWAKE, non-wrapping pair the monotonicity rule is
 * stated over - the state a sleeping RAL is excluded from and a
 * wrapping one is the exception to - which is why the rule is claimed
 * from here and not from either of the sleep-grid tests. */
ZTEST(ral_time, test_instant_now_tracks_virtual_clock)
{
	rstx_ral_instant_t i1;
	rstx_ral_instant_t i1b;
	rstx_ral_instant_t i2;

	rstx_sim_advance_to(&ether, 0x100);
	i1 = instant_now_ok();
	zassert_equal(i1, 0x100ULL);

	/* repeated Now at the same tick agrees */
	i1b = instant_now_ok();
	zassert_equal(i1b, i1);

	rstx_sim_advance(&ether, 0x500);
	i2 = instant_now_ok();
	zassert_equal(i2, 0x600ULL);
	zassert_true(i2 >= i1, "monotonically non-decreasing outside SLEEP");

	zassert_equal(instant_diff(i1, i2), 0x500);
}

/* Across a tick counter wraparound the instant wraps in-range and
 * Instant_Diff still reports the true elapsed ticks (interval below
 * P / 2). This is the means the RalInstant rule offers an upper layer
 * that has to handle the wraparound itself: the command, over a pair
 * the wrap falls between. */
ZTEST(ral_time, test_wraparound)
{
	rstx_ral_instant_t i1;
	rstx_ral_instant_t i2;

	world_init_width(16, true);

	rstx_sim_advance_to(&ether, 0xFFF0);
	i1 = instant_now_ok();
	zassert_equal(i1, 0xFFF0ULL);

	rstx_sim_advance(&ether, 0x20); /* crosses 2^16 */
	i2 = instant_now_ok();
	zassert_equal(i2, 0x0010ULL);
	zassert_true(i2 <= 0xFFFFULL, "bits >= width must be 0");
	zassert_true(i2 < i1, "counter must wrap, not saturate");

	zassert_equal(instant_diff(i1, i2), 0x20);
}

/* One sleep between two instants on a simulator arm of the caller's
 * choosing: a 16-bit counter so the pair can straddle the wrap, and a
 * wake latency so the interval the counter must account for is not the
 * slept interval alone. Returns the instant captured before the sleep
 * through *before and the one captured after the wake through *after. */
#define SLEEP_PAIR_SLEPT   0x200u
#define SLEEP_PAIR_LATENCY 300u

static void sleep_pair(enum rstx_sim_sleep_clock clock,
		       rstx_ral_instant_t *before, rstx_ral_instant_t *after)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	cfg.wake_latency = SLEEP_PAIR_LATENCY;
	cfg.sleep_clock = clock;
	world_init(&cfg, true);

	rstx_sim_advance_to(&ether, 0xFF00);
	*before = instant_now_ok();

	zassert_ok(rstx_ral_state_sleep(&ral));
	rstx_sim_advance(&ether, SLEEP_PAIR_SLEPT);
	zassert_ok(rstx_ral_state_wakeup(&ral));

	/* The medium moved by the slept interval and the whole latency,
	 * on either arm: nothing else is due on this ether to clamp the
	 * wake, so what the two arms differ in below is the counter and
	 * not the time that passed. */
	zassert_equal(rstx_sim_now(&ether),
		      0xFF00u + SLEEP_PAIR_SLEPT + SLEEP_PAIR_LATENCY,
		      "the sleep and the wake took %llu ticks of the medium",
		      (unsigned long long)(rstx_sim_now(&ether) - 0xFF00u));
	*after = instant_now_ok();
}

/* On the arm that declares continuity the counter counts every tick of
 * an interval spent in SLEEP, the wake latency included, so two
 * instants captured either side of it differ by exactly the ticks that
 * elapsed between the captures - here across the counter's wrap as
 * well, which the pair's own values show. The equality is the rule: a
 * counter that lost the latency, or the sleep, reads short by exactly
 * that much, and test_a_stopped_clock_counts_none_of_the_sleep takes
 * the same instants on the arm that counts none of it. */
ZTEST(ral_time, test_a_running_clock_counts_the_sleep_between_two_instants)
{
	rstx_ral_instant_t t1;
	rstx_ral_instant_t t2;

	sleep_pair(RSTX_SIM_SLEEP_CLOCK_RUNS, &t1, &t2);

	zassert_equal(t1, 0xFF00ULL);
	zassert_equal(t2, (0xFF00ULL + SLEEP_PAIR_SLEPT + SLEEP_PAIR_LATENCY) &
			  0xFFFFULL,
		      "the counter read 0x%llx after the wake",
		      (unsigned long long)t2);
	zassert_true(t2 < t1, "the pair was meant to straddle the wrap");
	zassert_equal(instant_diff(t1, t2),
		      SLEEP_PAIR_SLEPT + SLEEP_PAIR_LATENCY,
		      "a running counter differenced a sleep of %u ticks and "
		      "a wake of %u as %lld", SLEEP_PAIR_SLEPT,
		      SLEEP_PAIR_LATENCY, (long long)instant_diff(t1, t2));
}

/* The arm that declares no continuity, on the same instants. Its
 * counter counts none of the interval - neither the sleep nor the wake
 * latency, and not the latency its first wake cost either, which is why
 * the instant before the sleep already reads that much behind the
 * medium - so the pair differences to zero across a sleep the medium
 * measured in hundreds of ticks. The counter then counts again from the
 * wake, which is what separates a counter that stopped for the sleep
 * from one that stopped for good. */
ZTEST(ral_time, test_a_stopped_clock_counts_none_of_the_sleep)
{
	rstx_ral_instant_t t1;
	rstx_ral_instant_t t2;

	sleep_pair(RSTX_SIM_SLEEP_CLOCK_STOPS, &t1, &t2);

	zassert_equal(t1, 0xFF00ULL - SLEEP_PAIR_LATENCY,
		      "the first wake's latency was counted: 0x%llx",
		      (unsigned long long)t1);
	zassert_equal(instant_diff(t1, t2), 0,
		      "a stopped counter differenced a sleep of %u ticks and a "
		      "wake of %u as %lld", SLEEP_PAIR_SLEPT,
		      SLEEP_PAIR_LATENCY, (long long)instant_diff(t1, t2));

	rstx_sim_advance(&ether, 0x40);
	zassert_equal(instant_diff(t2, instant_now_ok()), 0x40,
		      "the counter did not resume at the wake");
}
