/*
 * ReadySTX spec conformance: the values a platform hands the RAL, and
 * what the RAL reports of them, and what the RAL does with a port's
 * REFUSAL to change the radio's power state.
 *
 * Three values reach a client through a service's end event after
 * crossing the platform port boundary: a tick counter masked to the
 * declared width, a configuration value carried only for a read that
 * succeeded, a reception's PTA masked for a reception that succeeded.
 * The RAL makes all three true at its own outward boundary, so the
 * specification's sentences about those event parameters hold for every
 * port rather than for the two this tree ships.
 *
 * Both shipped ports hand the RAL values already in range, which is
 * exactly why neither can witness the RAL's own masking: with such a
 * port beneath it, normalising a value and passing it through are
 * indistinguishable. This suite supplies the missing half of that
 * experiment - a platform whose values are out of range on all three -
 * and asserts on the emitted event sequence.
 *
 * Which side produces the out-of-range value differs by rule, and
 * each test says so where it matters. The counter and the attribute
 * come out of the port's own operations, so `slack_time_now` and
 * `slack_conf_read` break those two clauses on every call. The
 * reception timestamp does not: `rstx_ral_port_on_rx_done()` is the
 * RAL's function and a platform is what CALLS it, so the third clause
 * is broken by the argument the test passes, which is the same
 * position a real port is in.
 *
 * The two refusals are the same experiment from the other side. A port
 * that cannot bring the radio up, or will not take it down, answers its
 * `wakeup` or `sleep` op with a nonzero result. No host suite's port
 * does: `sim_port_wakeup` has no failure path, and both shipped sleep
 * entries return 0 on every path. The nRF52 port does refuse a wakeup,
 * on a crystal that did not stabilise, and no host suite links it. So
 * what the RAL does with those answers - stay in SLEEP over a radio
 * that did not come up, enter SLEEP over one that stayed powered - is
 * reachable on the host from a port the suite binds itself and from
 * nowhere else, which is where this suite already sits.
 *
 * The oracle here is the port, so no platform of the tree is linked
 * (prj.conf).
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#define REC_MAX 16

/* Narrow enough that a 64-bit RalInstant has room above it, wide enough
 * that a receive window fits inside half its wraparound period. */
#define PORT_WIDTH 16U
#define PORT_MASK ((rstx_ral_instant_t)((1ULL << PORT_WIDTH) - 1ULL))
/* Bits the declared counter cannot hold. Set in every instant this port
 * hands over, so a value that reaches a client unmasked is unmistakable
 * rather than merely large. */
#define PORT_DIRTY 0xA5A50000ULL

/* The value the port writes into a caller's variable whichever answer
 * it is about to give. Not a value any attribute of this port serves,
 * so it cannot be mistaken for a descriptor constant. */
#define PORT_POISON 0x5A5A5A5AU

static struct rstx_ral ral;

static struct {
	/* In-range counter this port models; the dirty bits are added
	 * as it hands the value over. */
	rstx_ral_instant_t now;
	/* What conf_read() answers, in the port result convention: 0, -1,
	 * or the -2 a conforming port gives for a value it calls invalid.
	 * All three are driven here. The service collapses the two
	 * refusals to one status on a Get, so what a suite-bound port
	 * answering -2 pins is the status the Get end event's own range
	 * carries rather than the one it forbids. */
	int conf_read_result;
	/* conf_read() calls the service let through. */
	int reads;
	/* The buffer the last rx_arm() was given. */
	struct rstx_ral_packet_buffer *armed;
	/* What wakeup() and sleep() answer: 0, or the refusal a port
	 * gives for a radio it cannot bring up or will not take down. */
	int wakeup_result;
	int sleep_result;
	/* How often the RAL asked. A refusal the RAL reported without
	 * asking would be a wrong-state refusal wearing the port's. */
	int wakeups;
	int sleeps;
} slack;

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

/* ------------------------------------------------------------------ */
/* A platform whose values are out of range                           */
/* ------------------------------------------------------------------ */

/*
 * Two of these hand the RAL values out of range - `slack_time_now` and
 * `slack_conf_read` - and the rest are ordinary. There is no radio
 * behind any of them: an arm records what it was given and the test
 * reports the outcome, which is the whole of what these three rules
 * need.
 *
 * The table is deliberately partial, the way `tests/ral/conf`'s own
 * platform is: `init` and `tx_arm` are absent because no test here
 * reaches them. The RAL checks `init` for NULL; `tx_arm` it does not,
 * so a transmit test added to this suite has to supply one. `wakeup`
 * and `sleep` are present because two tests need a port that refuses,
 * and they answer whatever the test put in `slack` for them.
 */

static rstx_ral_instant_t slack_time_now(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);

	/* Contract: "masked to the counter width". This one is not. */
	return slack.now | PORT_DIRTY;
}

static int slack_conf_read(const struct rstx_ral_port *port,
			   enum rstx_ral_conf_attr attribute,
			   rstx_ral_conf_value_t *value)
{
	ARG_UNUSED(port);
	ARG_UNUSED(attribute);

	slack.reads++;
	/* Contract: "the value is written only when the read succeeds".
	 * This one writes first and answers afterwards. */
	*value = PORT_POISON;
	return slack.conf_read_result;
}

static int slack_conf_apply(const struct rstx_ral_port *port,
			    enum rstx_ral_conf_attr attribute,
			    rstx_ral_conf_value_t value)
{
	ARG_UNUSED(port);
	ARG_UNUSED(attribute);
	ARG_UNUSED(value);

	return 0;
}

static int slack_rx_arm(const struct rstx_ral_port *port,
			struct rstx_ral_packet_buffer *packet,
			const struct rstx_ral_rx_params *params)
{
	ARG_UNUSED(port);
	ARG_UNUSED(params);

	slack.armed = packet;
	return 0;
}

static void slack_op_abort(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
}

static int slack_wakeup(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);

	slack.wakeups++;
	return slack.wakeup_result;
}

static int slack_sleep(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);

	slack.sleeps++;
	return slack.sleep_result;
}

static const struct rstx_ral_port_ops slack_ops = {
	.time_now = slack_time_now,
	.rx_arm = slack_rx_arm,
	.op_abort = slack_op_abort,
	.conf_apply = slack_conf_apply,
	.conf_read = slack_conf_read,
	.wakeup = slack_wakeup,
	.sleep = slack_sleep,
};

static const struct rstx_ral_port slack_port = {
	.ops = &slack_ops,
	.tick_counter_width = (uint8_t)PORT_WIDTH,
	.tick_freq_hz = 16000000,
	.buffer_space_margin = 2,
	.psdu_offset = 2,
	.phy_max_psdu_length = 127,
	.phy_standard = RSTX_RAL_PHY_STANDARD_NONE,
	.min_schedule_lead = 8,
};

/* ------------------------------------------------------------------ */
/* Harness                                                             */
/* ------------------------------------------------------------------ */

static const struct rstx_ral_event *expect_only(int base,
						enum rstx_ral_event_id id)
{
	zassert_equal(rec.count, base + 1, "expected exactly one event, got %d",
		      rec.count - base);
	zassert_equal((int)rec.events[base].id, (int)id, "unexpected event id");
	return &rec.events[base];
}

/* The instant the port would hand over right now, read through the port
 * interface rather than recomputed here: a test asserting the RAL
 * masked something has to know the port did not. */
static rstx_ral_instant_t raw_port_instant(void)
{
	return slack_port.ops->time_now(&slack_port);
}

static void suite_before(void *fixture)
{
	ARG_UNUSED(fixture);

	slack.now = 0x1000;
	slack.conf_read_result = 0;
	slack.reads = 0;
	slack.armed = NULL;
	slack.wakeup_result = 0;
	slack.sleep_result = 0;
	slack.wakeups = 0;
	slack.sleeps = 0;
	rec.count = 0;
	zassert_ok(rstx_ral_init(&ral, &slack_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral));
	rec.count = 0;
	slack.wakeups = 0;
}

ZTEST_SUITE(ral_port, NULL, NULL, suite_before, NULL, NULL);

/* The Time Service masks the instant it reports to the counter width
 * whatever the port hands it, so a port that keeps bits above its own
 * declared width cannot put one into an Instant_Now end event. The
 * port beneath this test keeps those bits on every call, which is
 * what separates the service's truncation from a port that masked -
 * with either shipped platform the two are indistinguishable. */
ZTEST(ral_port, test_an_instant_the_port_left_wide_is_reported_masked)
{
	const struct rstx_ral_event *evt;
	int base = rec.count;

	slack.now = 0x2345;

	/* The premise: what crosses the boundary is out of range. */
	zassert_true((raw_port_instant() & ~PORT_MASK) != 0ULL,
		     "the port under this test must hand over a wide value");

	zassert_ok(rstx_ral_time_instant_now(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_TIME_INSTANT_NOW_END);
	zassert_equal((int)evt->time_instant_now_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->time_instant_now_end.instant, 0x2345ULL);
	zassert_equal(evt->time_instant_now_end.instant & ~PORT_MASK, 0ULL,
		      "bits >= the counter width must be 0");
}

/* The Configuration Service carries a value in a Get end event only for
 * SUCCESS, whatever the port wrote into the variable it was given. The
 * port beneath this test writes its value before deciding the answer,
 * so a service that reported what the variable holds would report it
 * here; the successful read is the control that says the value travels
 * at all. One refusal is all this rule needs, since what it grades is
 * the gate on SUCCESS rather than the mapping; which refusal, and why
 * the other one is not driven, is on the port's own
 * `conf_read_result`. */
ZTEST(ral_port, test_a_value_a_failed_read_wrote_never_reaches_the_client)
{
	const struct rstx_ral_event *evt;
	int base;
	int reads;

	/* Control: the port's value does reach the client when the read
	 * succeeds, so the assertions below are about the status and not
	 * about a value that never travels. */
	base = rec.count;
	slack.conf_read_result = 0;
	zassert_ok(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_PHY_TX_POWER));
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->conf_get_end.value, PORT_POISON);

	reads = slack.reads;
	base = rec.count;
	slack.conf_read_result = -1;
	zassert_true(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_PHY_TX_POWER) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal((int)evt->conf_get_end.attribute,
		      (int)RSTX_RAL_ATTR_PHY_TX_POWER);
	/* The port was consulted, so it wrote its value into the service's
	 * variable before answering. */
	zassert_equal(slack.reads, reads + 1,
		      "the read must have reached the port");
	zassert_equal(evt->conf_get_end.value, 0,
		      "a Get that did not succeed carries no value");
}

/* A Get whose value comes from the port reports NOT_ALLOWED for every
 * nonzero answer the port's reader gives, including the -2 the result
 * convention reserves for an invalid value. The status the Get end
 * event may carry is SUCCESS or NOT_ALLOWED and nothing else, so a
 * service that mapped -2 the way the Set does would put a status on the
 * event that the event's own parameter table forbids - which is what
 * the two shipped ports hide by never answering -2 at all. The port
 * beneath this test does, and the two refusals are asserted to be
 * indistinguishable at the event while the successful read is the
 * control that says the answer travels.
 *
 * The Set of the same convention is the other half and is deliberately
 * NOT re-asserted here: -2 is in the Set end event's range, and the
 * mapping is asserted where the Set is. */
ZTEST(ral_port, test_a_get_never_reports_a_status_its_event_cannot_carry)
{
	const struct rstx_ral_event *evt;
	int base;
	int reads;

	/* Control: the port's value reaches the client when it succeeds. */
	base = rec.count;
	slack.conf_read_result = 0;
	zassert_ok(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_PHY_TX_POWER));
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->conf_get_end.value, PORT_POISON);

	reads = slack.reads;
	base = rec.count;
	slack.conf_read_result = -2;
	zassert_true(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_PHY_TX_POWER) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "a port's invalid-value answer must not reach a Get end "
		      "event as a status its range does not carry");
	zassert_equal((int)evt->conf_get_end.attribute,
		      (int)RSTX_RAL_ATTR_PHY_TX_POWER);
	zassert_equal(evt->conf_get_end.value, 0,
		      "a Get that did not succeed carries no value");
	/* The premise: the port WAS consulted, so the status is the
	 * service's collapse of its answer and not a refusal taken
	 * before the port was reached. */
	zassert_equal(slack.reads, reads + 1,
		      "the read must have reached the port");
}

/* The Executor masks a successful reception's PTA to the counter width
 * whatever the port reported, so a port that timestamps out of range
 * cannot put a bit above the width into RxEnd.
 *
 * The window this schedules is computed from the counter the port
 * MODELS while the port reports that counter with the dirty bits on,
 * so the intake accepts it only because the executor's own range
 * checks mask what they compare (rstx_ral_compute_diff). A schedule
 * refused here would fail this test before its own assertion. */
ZTEST(ral_port, test_a_receptions_pta_is_reported_masked_to_the_counter_width)
{
	static uint8_t region[64];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_rx_params params = { 0 };
	const struct rstx_ral_event *evt;
	int base = rec.count;

	zassert_ok(rstx_ral_buffer_create(&ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  region, (uint16_t)sizeof(region)));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status, (int)RSTX_RAL_SUCCESS);
	pb = evt->buffer_create_end.packet_buffer;
	zassert_not_null(pb);
	/* The partition a RAL binding no cipher realises, the whole PSDU
	 * plain: a reception into a buffer with none is rejected. */
	zassert_ok(rstx_ral_buffer_configure_regions(
		&ral, pb,
		(uint16_t)(sizeof(region) - (uint16_t)(pb->psdu - pb->buffer_data) -
			   ral.port->psdu_fcs_octets),
		0, (uint16_t)(sizeof(region) - (uint16_t)(pb->psdu - pb->buffer_data))));

	params.packet = pb;
	params.rx_min_at = slack.now + 0x100;
	params.rx_max_at = slack.now + 0x200;
	params.frame_timeout = 0x100;

	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &params));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	zassert_equal_ptr(slack.armed, pb);

	base = rec.count;
	rstx_ral_port_on_rx_done(&ral, RSTX_RAL_SUCCESS,
				 0x1234ULL | PORT_DIRTY, 8);
	evt = expect_only(base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->rx_schedule_end.t_rx, 0x1234ULL);
	zassert_equal(evt->rx_schedule_end.t_rx & ~PORT_MASK, 0ULL,
		      "bits >= the counter width must be 0");
}

/* The same platform with a PSDU that counts a two-octet FCS, the shape
 * an IEEE 802.15.4 binding has. */
static const struct rstx_ral_port fcs_port = {
	.ops = &slack_ops,
	.tick_counter_width = (uint8_t)PORT_WIDTH,
	.tick_freq_hz = 16000000,
	.buffer_space_margin = 2,
	.psdu_offset = 2,
	.phy_max_psdu_length = 127,
	.psdu_fcs_octets = 2,
	.phy_standard = RSTX_RAL_PHY_STANDARD_NONE,
	.min_schedule_lead = 8,
};

/* A reception into `pb` the port then concludes with `status` and the
 * on-air length `w`, returning the status its end event carried. */
static enum rstx_ral_status conclude_with(struct rstx_ral_packet_buffer *pb,
					  enum rstx_ral_status status,
					  uint16_t w)
{
	struct rstx_ral_rx_params params = { 0 };
	const struct rstx_ral_event *evt;
	int base;

	params.packet = pb;
	params.rx_min_at = slack.now + 0x100;
	params.rx_max_at = slack.now + 0x200;
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &params));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	base = rec.count;
	rstx_ral_port_on_rx_done(&ral, status, 0x1234ULL, w);
	evt = expect_only(base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	return evt->rx_schedule_end.command_status;
}

/* The RAL measures every frame that ended against the lengths the
 * reception accepts, whatever the port that reports it. Where the PSDU
 * counts a two-octet FCS, a frame of one octet is shorter than the FCS
 * alone - `W < M + F`, `M` being zero on this unsecured partition - and
 * ends ERROR_FRAME_REJECTED, and so does one past the declared
 * `psdu_length`; a frame of exactly the FCS is delivered, its length set
 * to `W` and its one region, the unsecured one, ending at
 * `psdu_length - F`, which here is no octet at all. The length rules
 * decide ahead of a check field the port reports failed: a frame they
 * refuse is refused, and one they admit stays the port's
 * ERROR_FRAME_CORRUPTED. The port is one a suite binds, since neither
 * shipped port puts a frame shorter than its FCS on air. */
ZTEST(ral_port, test_a_frame_the_length_rules_refuse_is_rejected)
{
	static uint8_t region[64];
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	const uint16_t declared = 20;

	zassert_ok(rstx_ral_init(&ral, &fcs_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral));
	zassert_ok(rstx_ral_buffer_create(&ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  region, (uint16_t)sizeof(region)));
	evt = &rec.events[rec.count - 1];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_BUFFER_CREATE_END);
	pb = evt->buffer_create_end.packet_buffer;
	zassert_not_null(pb);
	zassert_ok(rstx_ral_buffer_configure_regions(&ral, pb, declared - 2u, 0,
						     declared));

	zassert_equal((int)conclude_with(pb, RSTX_RAL_SUCCESS, 1),
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame shorter than its FCS was not refused");
	zassert_equal(pb->psdu_length, declared,
		      "a refused frame moved the declared length");
	zassert_equal((int)conclude_with(pb, RSTX_RAL_SUCCESS, declared + 1u),
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame past the declaration was not refused");
	zassert_equal((int)conclude_with(pb, RSTX_RAL_ERROR_FRAME_CORRUPTED, 1),
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame the length rules refuse was reported for its "
		      "check field instead");
	zassert_equal((int)conclude_with(pb, RSTX_RAL_ERROR_FRAME_CORRUPTED, 8),
		      (int)RSTX_RAL_ERROR_FRAME_CORRUPTED,
		      "a frame the length rules admit lost the port's verdict");

	zassert_equal((int)conclude_with(pb, RSTX_RAL_SUCCESS, 2),
		      (int)RSTX_RAL_SUCCESS,
		      "a frame of exactly its FCS was refused");
	zassert_equal(pb->psdu_length, 2, "the delivered length is not W");
	zassert_equal(pb->psdu_region_unsecured_size, 0,
		      "the unsecured region does not end at psdu_length - F");
}

/* The state the RAL reports, read through RAL_State_Get's end event
 * rather than off the instance, since the event is what a client has. */
static enum rstx_ral_state reported_state(void)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_state_get(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_STATE_GET_END);
	zassert_equal((int)evt->state_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	return evt->state_get_end.ral_state;
}

/* A port that cannot make the radio operational answers its wakeup op
 * with a failure, and the RAL then ends RAL_State_Wakeup_Command with
 * ERROR_NOT_ALLOWED and stays in SLEEP - the same status a wrong-state
 * refusal carries, which is the cost the decision records. What
 * separates the two here is the port's own count: the RAL asked, and
 * refused because of the answer. Once the port answers 0 the same
 * command succeeds from the same state, so the refusal was the port's
 * and not a state the RAL had entered by itself. */
ZTEST(ral_port, test_a_wakeup_the_port_refuses_leaves_the_ral_asleep)
{
	const struct rstx_ral_event *evt;
	int base;

	/* Into SLEEP first, with a port that lets it go. */
	base = rec.count;
	zassert_ok(rstx_ral_state_sleep(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_equal((int)evt->state_sleep_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_SLEEP);

	slack.wakeup_result = -1;
	slack.wakeups = 0;
	base = rec.count;
	zassert_true(rstx_ral_state_wakeup(&ral) != 0,
		     "a refused wakeup must not return success");
	evt = expect_only(base, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_equal((int)evt->state_wakeup_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "wakeup end status %d",
		      (int)evt->state_wakeup_end.command_status);
	zassert_equal(slack.wakeups, 1, "the port was asked %d times",
		      slack.wakeups);
	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_SLEEP,
		     "the RAL left SLEEP over a radio that did not come up");

	/* The same command from the same state, once the port agrees. */
	slack.wakeup_result = 0;
	base = rec.count;
	zassert_ok(rstx_ral_state_wakeup(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_equal((int)evt->state_wakeup_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(slack.wakeups, 2);
	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_IDLE);
}

/* The Sleep side is not the Wakeup twin. Power saving is a permission
 * and not an obligation ("The RAL may cause the radio hardware to
 * enter a power-saving mode", ral-overview.md), so a port that answers
 * its sleep op with a failure keeps its radio powered and the RAL
 * still transitions to SLEEP and ends RAL_State_Sleep_Command with
 * SUCCESS. The port's count says the RAL did ask it, so the transition
 * is not one that skipped the port; and the RAL is in SLEEP by the
 * state a client reads, from which the wakeup the port agrees to
 * returns it to IDLE. */
ZTEST(ral_port, test_a_sleep_the_port_refuses_still_enters_sleep)
{
	const struct rstx_ral_event *evt;
	int base;

	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_IDLE);

	slack.sleep_result = -1;
	base = rec.count;
	zassert_ok(rstx_ral_state_sleep(&ral),
		   "a sleep from IDLE must return success whatever the port "
		   "answers");
	evt = expect_only(base, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_equal((int)evt->state_sleep_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "sleep end status %d",
		      (int)evt->state_sleep_end.command_status);
	zassert_equal(slack.sleeps, 1, "the port was asked %d times",
		      slack.sleeps);
	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_SLEEP,
		     "the RAL stayed out of SLEEP over a port that kept its "
		     "radio powered");

	base = rec.count;
	zassert_ok(rstx_ral_state_wakeup(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_equal((int)evt->state_wakeup_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal((int)reported_state(), (int)RSTX_RAL_STATE_IDLE);
}

/* ------------------------------------------------------------------ */
/* A port that judges each octet at its own deadline                   */
/* ------------------------------------------------------------------ */

/*
 * The deadline a stopped transmission missed is named by the RAL from
 * what its port reports of the instant it stopped: the first octet it
 * did not hold final, how far the octets due by then reach, and the
 * commit position it held (`rstx_ral_port_on_tx_late`). The simulator
 * composes a frame whole at its PTA, so every octet it reports is due at
 * one instant; the nRF52 port judges each octet at its own deadline and
 * reports one, and no host suite links it. This port is the second
 * kind, with a cipher that does nothing - what is graded is the RAL's
 * reading of the report, not a frame - so the reports are the test's to
 * make, in the position a port is in.
 */
static rstx_ral_instant_t late_now = 1000u;

static rstx_ral_instant_t late_time_now(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	return late_now;
}

static int late_tx_arm(const struct rstx_ral_port *port,
		       const struct rstx_ral_packet_buffer *packet,
		       rstx_ral_instant_t tx_at)
{
	ARG_UNUSED(port);
	ARG_UNUSED(packet);
	ARG_UNUSED(tx_at);
	return 0;
}

static int late_conf_refuse(const struct rstx_ral_port *port,
			    enum rstx_ral_conf_attr attribute,
			    rstx_ral_conf_value_t *value)
{
	ARG_UNUSED(port);
	ARG_UNUSED(attribute);
	ARG_UNUSED(value);
	return -1;
}

static int late_set_key(const struct rstx_ral_port *port, const uint8_t *key)
{
	ARG_UNUSED(port);
	ARG_UNUSED(key);
	return 0;
}

static int late_self_test(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	return 0;
}

static void late_clear_key(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
}

static int late_random(const struct rstx_ral_port *port, uint8_t *out,
		       uint8_t len)
{
	ARG_UNUSED(port);
	memset(out, 0x5a, len);
	return 0;
}

static int late_seal(const struct rstx_ral_port *port, const uint8_t *nonce,
		     const uint8_t *aad, uint16_t aad_len,
		     const uint8_t *body, uint16_t body_len,
		     uint16_t body_off, uint8_t mic_len, uint16_t committed,
		     struct rstx_ral_seal_progress *progress)
{
	ARG_UNUSED(port);
	ARG_UNUSED(nonce);
	ARG_UNUSED(aad);
	ARG_UNUSED(aad_len);
	ARG_UNUSED(body);
	ARG_UNUSED(body_len);
	ARG_UNUSED(body_off);
	ARG_UNUSED(mic_len);
	ARG_UNUSED(committed);
	ARG_UNUSED(progress);
	return 0;
}

static void late_seal_clear(const struct rstx_ral_port *port,
			    const uint8_t *clear, uint16_t from, uint16_t to)
{
	ARG_UNUSED(port);
	ARG_UNUSED(clear);
	ARG_UNUSED(from);
	ARG_UNUSED(to);
}

static int late_unseal(const struct rstx_ral_port *port, const uint8_t *nonce,
		       const uint8_t *aad, uint16_t aad_len, uint8_t *body,
		       uint16_t body_len, uint16_t body_plain,
		       const uint8_t *mic, uint8_t mic_len)
{
	ARG_UNUSED(port);
	ARG_UNUSED(nonce);
	ARG_UNUSED(aad);
	ARG_UNUSED(aad_len);
	ARG_UNUSED(body);
	ARG_UNUSED(body_len);
	ARG_UNUSED(body_plain);
	ARG_UNUSED(mic);
	ARG_UNUSED(mic_len);
	return 0;
}

static int late_decipher(const struct rstx_ral_port *port,
			 const uint8_t *nonce, uint8_t *body, uint16_t from,
			 uint16_t to, struct rstx_ral_keystream *carry)
{
	ARG_UNUSED(port);
	ARG_UNUSED(nonce);
	ARG_UNUSED(body);
	ARG_UNUSED(from);
	ARG_UNUSED(to);
	ARG_UNUSED(carry);
	return 0;
}

static const struct rstx_ral_crypto_backend late_crypto = {
	.set_key = late_set_key,
	.self_test = late_self_test,
	.clear_key = late_clear_key,
	.random = late_random,
	.seal = late_seal,
	.seal_clear = late_seal_clear,
	.unseal = late_unseal,
	.decipher = late_decipher,
};

static const struct rstx_ral_port_ops late_ops = {
	.time_now = late_time_now,
	.tx_arm = late_tx_arm,
	.op_abort = slack_op_abort,
	.conf_apply = slack_conf_apply,
	.conf_read = late_conf_refuse,
};

static const struct rstx_ral_port late_port = {
	.ops = &late_ops,
	.tick_counter_width = 32U,
	.tick_freq_hz = 16000000,
	.buffer_space_margin = 0,
	.psdu_offset = 0,
	.phy_max_psdu_length = 127,
	.phy_standard = RSTX_RAL_PHY_STANDARD_NONE,
	.min_schedule_lead = 8,
	.crypto = &late_crypto,
};

static struct rstx_ral late_ral;
static uint8_t late_buf[64];

/* What a test does to the transmission before the port reports it
 * stopped: commit the frame content to a position, or commit the
 * nonce. */
#define LATE_NONCE 0xffffu
#define LATE_STEPS 3

/* A protected frame of 4 authenticated octets and 8 encrypted ones - the
 * frame content is octets 0 to 11 and its integrity code 12 to 15 - put
 * through `steps` and then reported stopped; the status it ends with. */
static int late_case(bool data_implicit, bool nonce_implicit,
		     const uint16_t steps[LATE_STEPS], uint16_t octet,
		     uint16_t due_end, uint16_t commit_pos)
{
	static const uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN] = { 1 };
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb = NULL;
	struct rstx_ral_tx_params tx;
	int base;

	/* Each case is a lifecycle of its own, recorded from nothing. */
	rec.count = 0;
	zassert_ok(rstx_ral_init(&late_ral, &late_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&late_ral));
	zassert_ok(rstx_ral_crypto_configure_key(&late_ral, key, sizeof(key)));
	base = rec.count;
	zassert_ok(rstx_ral_buffer_create(&late_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  late_buf, sizeof(late_buf)));
	pb = rec.events[base].buffer_create_end.packet_buffer;
	zassert_not_null(pb);
	zassert_ok(rstx_ral_buffer_configure_regions(&late_ral, pb, 0, 4, 12));
	pb->psdu_length = 12;
	memset(&tx, 0, sizeof(tx));
	tx.packet = pb;
	tx.tx_at = late_now + 100u;
	tx.packet_implicit_commit = data_implicit;
	tx.nonce = nonce;
	tx.nonce_implicit_commit = nonce_implicit;
	zassert_ok(rstx_ral_tx_schedule(&late_ral, &tx));
	for (int i = 0; i < LATE_STEPS && steps[i] != 0u; i++) {
		if (steps[i] == LATE_NONCE) {
			zassert_ok(rstx_ral_nonce_commit(&late_ral));
		} else {
			zassert_ok(rstx_ral_tx_data_commit(
				&late_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				steps[i]));
		}
	}
	base = rec.count;
	rstx_ral_port_on_tx_late(&late_ral, octet, due_end, commit_pos);
	zassert_equal(rec.count, base + 1, "the stop emitted %d events",
		      rec.count - base);
	zassert_equal((int)rec.events[base].id,
		      (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	return (int)rec.events[base].tx_schedule_end.command_status;
}

/* A transmission a port stopped at an octet's deadline ends with the
 * deadline the octets due by then missed, read from what the port
 * reported of that instant. An octet not committed missed the data
 * commit's deadline, whether or not the nonce was committed, and so does
 * a clear octet the commit that committed it was still placing. A
 * committed octet the cipher produces, with no nonce committed, missed
 * the nonce's. With the nonce committed the cipher was outpaced, and the
 * deadline is that of the input that completed the octet's pair last:
 * the nonce where the octet was committed before it, the data commit
 * where after it or where both came with the command - the integrity
 * code's pair being completed by whichever of the last frame-content
 * commit and the nonce came second. Where the due octets missed
 * deadlines of both kinds, the status is the data deadline's.
 *
 * So the same committed octet, waiting for a nonce never committed, ends
 * ERROR_NONCE_LATE where it alone was due - the later octets, not yet
 * committed, had deadlines still ahead - and ERROR_TX_DATA_LATE where
 * every later octet was due at the same instant, as it is on a port
 * that composes its frame whole. And the commit position read is the
 * port's, the one standing when the radio stopped: an octet committed
 * only after the stop missed its deadline all the same. */
ZTEST(ral_port, test_a_late_stop_is_named_by_the_deadline_each_due_octet_missed)
{
	static const struct {
		const char *what;
		bool data_implicit;
		bool nonce_implicit;
		uint16_t steps[LATE_STEPS];
		uint16_t octet;
		uint16_t due_end;
		uint16_t commit_pos;
		enum rstx_ral_status want;
	} cases[] = {
		{ "a clear octet not committed", false, false, { 0 },
		  0, 1, 0, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "a committed encrypted octet, no nonce, it alone due",
		  false, false, { 6 }, 4, 5, 6, RSTX_RAL_ERROR_NONCE_LATE },
		{ "the same with every later octet due", false, false, { 6 },
		  4, 16, 6, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "the integrity code, the frame committed, no nonce", true,
		  false, { 0 }, 13, 14, 12, RSTX_RAL_ERROR_NONCE_LATE },
		{ "the nonce committed last, an encrypted octet", true, false,
		  { LATE_NONCE }, 8, 9, 12, RSTX_RAL_ERROR_NONCE_LATE },
		{ "the nonce committed last, the integrity code", true, false,
		  { LATE_NONCE }, 12, 13, 12, RSTX_RAL_ERROR_NONCE_LATE },
		{ "an octet committed before the nonce", false, false,
		  { 6, LATE_NONCE, 12 }, 5, 6, 12, RSTX_RAL_ERROR_NONCE_LATE },
		{ "an octet committed after the nonce", false, false,
		  { 6, LATE_NONCE, 12 }, 7, 8, 12,
		  RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "the integrity code, the frame completed after the nonce",
		  false, false, { 6, LATE_NONCE, 12 }, 12, 13, 12,
		  RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "both with the command, an encrypted octet", true, true,
		  { 0 }, 4, 5, 12, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "both with the command, a clear octet", true, true, { 0 },
		  2, 3, 12, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "a committed clear octet, no nonce", true, false, { 0 },
		  2, 3, 12, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "an octet committed only after the stop", false, false,
		  { 8, 12, LATE_NONCE }, 9, 10, 8, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ "the same octet committed before the stop", false, false,
		  { 8, 12, LATE_NONCE }, 9, 10, 12, RSTX_RAL_ERROR_NONCE_LATE },
	};

	for (size_t k = 0; k < ARRAY_SIZE(cases); k++) {
		int status = late_case(cases[k].data_implicit,
				       cases[k].nonce_implicit, cases[k].steps,
				       cases[k].octet, cases[k].due_end,
				       cases[k].commit_pos);

		zassert_equal(status, (int)cases[k].want,
			      "%s: ended %d, not %d", cases[k].what, status,
			      (int)cases[k].want);
	}
}
