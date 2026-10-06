/*
 * ReadySTX spec conformance: Core Configuration Service.
 *
 * Events are the normative surface: every command must emit exactly
 * one end event, synchronously, before the command function returns;
 * the recorder isolates each command by clearing before it.
 *
 * That coreTuSize governs slot timing on the ether is verified
 * in tests/core/packet (wire format test) and tests/integration.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <readystx/core_types.h>
#include <sim/sim_port.h>

#define REC_MAX 32

/* TU size used by the tests: 488 radio ticks = 1 sim system tick. */
#define TU_SIZE 488u

/* A tick counter narrow enough that the build's receive guard lies
 * outside the range the attribute admits on it, which is what makes
 * the clamp at initialisation observable. */
#define NARROW_WIDTH 10u
#define NARROW_GUARD_MAX (1u << (NARROW_WIDTH - 2u))
BUILD_ASSERT(CONFIG_READYSTX_CORE_RX_GUARD_TICKS > NARROW_GUARD_MAX,
	     "the narrow counter must be too narrow for the build's "
	     "default guard, or the clamp is not exercised");

struct evt_rec {
	struct rstx_core_event evt[REC_MAX];
	unsigned int count;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;
static struct rstx_sim_node node;
static struct rstx_ral ral;
static struct rstx_core core;
static struct rstx_core_port core_port;
static struct evt_rec rec;

/*
 * In-callback probe: one function run from inside the delivery of the
 * first event of the armed id. Every command settles its own state
 * before it reports it, and a client issuing a command from inside
 * the event is the only observer of that order - from outside the
 * callback, an attribute written before the emission and one written
 * after it read the same.
 */
typedef void (*probe_fn_t)(struct rstx_core *core,
			   const struct rstx_core_event *event);

static struct {
	probe_fn_t fn;
	enum rstx_core_event_id on;
	int runs;
	rstx_core_conf_value_t value; /* what the probe's Get read back */
	enum rstx_core_status status;
	uint64_t at; /* the virtual radio instant the probe ran at */
} probe;

static void probe_arm(enum rstx_core_event_id on, probe_fn_t fn)
{
	probe.fn = fn;
	probe.on = on;
	probe.runs = 0;
	probe.value = 0;
	probe.status = RSTX_CORE_REJECTED; /* never a Config_Get status */
	probe.at = 0;
}

static void probe_expect_ran(void)
{
	zassert_equal(probe.runs, 1, "the in-callback probe ran %d times",
		      probe.runs);
}

static void core_cb(struct rstx_core *c, const struct rstx_core_event *event,
		    void *user_data)
{
	struct evt_rec *r = user_data;

	zassert_true(r->count < REC_MAX, "event recorder overflow");
	r->evt[r->count++] = *event;

	if (probe.fn != NULL && event->id == probe.on) {
		probe_fn_t fn = probe.fn;

		probe.fn = NULL; /* one shot, so a probe cannot recurse */
		probe.runs++;
		fn(c, event);
	}
}

/* Core takes over RAL event dispatch after rstx_core_init(). */
static void ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		   void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

static void rec_clear(void)
{
	rec.count = 0;
}

/* Exactly one event since the last clear, of the given id. */
static const struct rstx_core_event *rec_only(enum rstx_core_event_id id)
{
	zassert_equal(rec.count, 1, "expected exactly one event, got %u",
		      rec.count);
	zassert_equal(rec.evt[0].id, id, "unexpected event id %d",
		      (int)rec.evt[0].id);
	return &rec.evt[0];
}

static rstx_system_instant_t sys_now(void)
{
	return core_port.system_time_now(&core_port);
}

static rstx_core_conf_value_t conf_get_ok(enum rstx_core_conf_attr attr)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_config_get(&core, attr), "config get rejected");
	e = rec_only(RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_equal(e->config_get_end.command_status, RSTX_CORE_SUCCESS,
		      "config get status %d",
		      (int)e->config_get_end.command_status);
	zassert_equal(e->config_get_end.attribute, attr,
		      "config get attribute echo");
	return e->config_get_end.value;
}

static void conf_set_expect(enum rstx_core_conf_attr attr,
			    rstx_core_conf_value_t value,
			    enum rstx_core_status status)
{
	const struct rstx_core_event *e;
	int ret;

	rec_clear();
	ret = rstx_core_config_set(&core, attr, value);
	if (status == RSTX_CORE_SUCCESS) {
		zassert_ok(ret, "config set failed");
	} else {
		zassert_true(ret < 0, "config set return must be negative");
	}
	e = rec_only(RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_equal(e->config_set_end.command_status, status,
		      "config set status %d, expected %d",
		      (int)e->config_set_end.command_status, (int)status);
	zassert_equal(e->config_set_end.attribute, attr,
		      "config set attribute echo");
}

/* A key of `len` octets written to `coreSecurityKey`, expecting a
 * status. */
static void key_set_expect(size_t len, enum rstx_core_status status)
{
	static const uint8_t key[32] = { 0x2b, 0x7e, 0x15, 0x16 };
	const struct rstx_core_event *e;

	rec_clear();
	(void)rstx_core_config_set_octets(&core, RSTX_CORE_ATTR_SECURITY_KEY,
					  key, len);
	e = rec_only(RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_equal(e->config_set_end.command_status, status,
		      "a key of %u octets ended %d, expected %d",
		      (unsigned int)len, (int)e->config_set_end.command_status,
		      (int)status);
	zassert_equal(e->config_set_end.attribute, RSTX_CORE_ATTR_SECURITY_KEY);
}

static void tref_set_ok(rstx_system_instant_t instant)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_tref_set(&core, instant), "tref set failed");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status, RSTX_CORE_SUCCESS,
		      "tref set status");
}

static struct rstx_core_packet *packet_create_ok(void)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_packet_create(&core, 16u),
		   "packet create failed");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status, RSTX_CORE_SUCCESS,
		      "packet create status");
	zassert_not_null(e->packet_create_end.core_packet,
			 "created CorePacket");
	return e->packet_create_end.core_packet;
}

static void before_fn(void *fixture)
{
	const struct rstx_ral_port *port;

	ARG_UNUSED(fixture);

	memset(&probe, 0, sizeof(probe));
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	rstx_sim_core_port_init(&core_port, &ether);

	zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb, &rec),
		   "core init");
	/* A fresh RAL is in SLEEP; Core scheduling needs it IDLE. */
	zassert_ok(rstx_ral_state_wakeup(&ral), "ral wakeup");
	rec_clear();
}

ZTEST_SUITE(core_conf, NULL, NULL, before_fn, NULL, NULL);

/* The fixture again on a 32-bit counter, whose half wraparound period
 * of 2^31 ticks an idle in a run can pass, where at the 64 bits both
 * ports declare the same idle would be 2^63 ticks. */
static void env_setup_32(void)
{
	const struct rstx_ral_port *port;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 32;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb, &rec),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(&ral), "ral wakeup");
	rec_clear();
}

/*
 * coreTuSize Set/Get round-trip, one synchronous end event per
 * command, the attribute echoed on both events, value present on
 * SUCCESS, Get does not modify state.
 */
ZTEST(core_conf, test_tu_size_roundtrip)
{
	rstx_core_conf_value_t v;

	/* Initial value is implementation-defined; only capture it. */
	(void)conf_get_ok(RSTX_CORE_ATTR_TU_SIZE);

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);

	v = conf_get_ok(RSTX_CORE_ATTR_TU_SIZE);
	zassert_equal(v, TU_SIZE, "tu size read back %llu",
		      (unsigned long long)v);

	/* Get twice: reading must not modify Core state. */
	v = conf_get_ok(RSTX_CORE_ATTR_TU_SIZE);
	zassert_equal(v, TU_SIZE, "tu size stable across reads");
}

static void probe_get_tu_size(struct rstx_core *c,
			      const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	(void)rstx_core_config_get(c, RSTX_CORE_ATTR_TU_SIZE);
	zassert_true(rec.count > 0, "nested Get emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id, RSTX_CORE_EVT_CONFIG_GET_END,
		      "nested Get emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].config_get_end.command_status;
	probe.value = rec.evt[rec.count - 1].config_get_end.value;
}

/*
 * The Set rule reads "a successful Set applies the new value; a
 * subsequent Get returns it" - and the soonest a client can ask is from
 * inside the Set's own end event, which is also the only place where
 * applying the value before reporting it and applying it afterwards
 * differ. A client that configures coreTuSize and opens its first
 * timeframe from that callback is the ordinary shape of this, and it
 * needs the value to be in effect already.
 */
ZTEST(core_conf, test_get_from_set_callback)
{
	unsigned int base;

	probe_arm(RSTX_CORE_EVT_CONFIG_SET_END, probe_get_tu_size);

	rec_clear();
	base = rec.count;
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TU_SIZE, TU_SIZE),
		   "config set failed");
	probe_expect_ran();
	zassert_equal(rec.count, base + 2,
		      "expected the Set and the nested Get end event");
	zassert_equal(rec.evt[base].id, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_equal(rec.evt[base].config_set_end.command_status,
		      RSTX_CORE_SUCCESS);

	zassert_equal(probe.status, RSTX_CORE_SUCCESS, "nested Get status %d",
		      (int)probe.status);
	zassert_equal(probe.value, TU_SIZE,
		      "coreTuSize read %llu from inside the end event of the "
		      "Set that applied %u",
		      (unsigned long long)probe.value, TU_SIZE);
}

/*
 * coreTuSize = 0 fails validation with ERROR_INVALID_VALUE and
 * leaves the attribute unchanged.
 */
ZTEST(core_conf, test_tu_size_invalid_value)
{
	rstx_core_conf_value_t before;

	before = conf_get_ok(RSTX_CORE_ATTR_TU_SIZE);

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, 0,
			RSTX_CORE_ERROR_INVALID_VALUE);

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), before,
		      "rejected set must leave the attribute unchanged");
}

/*
 * A Set of coreTuSize is rejected with ERROR_NOT_ALLOWED while a
 * timeframe is active, even with no action slot in the schedule
 * (timeframe fully allocated by a skip), and the attribute stays
 * unchanged.
 */
ZTEST(core_conf, test_tu_size_set_rejected_while_timeframe_active)
{
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1000),
		   "schedule timeframe");
	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&core, 1000, false),
		   "schedule skip");

	/* Move into the timeframe span so it is active under any
	 * reading of "active" (scheduled vs. covering now). */
	rstx_sim_advance(&ether, 20 * TU_SIZE);

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 12,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE,
		      "rejected set must leave the attribute unchanged");
}

/*
 * This binding reads the Description's write window by its rejection
 * rule's own antecedent, an upcoming ACTION slot, so a skip - which
 * contains no TX or RX operation - freezes nothing. A Set is admitted
 * while only skips stand ahead, and again while one of them is running,
 * and an action accepted behind them refuses the same Set.
 *
 * Two skips rather than one, so the pending slot is not the timeframe's
 * own opening instant: the first begins where the timeframe does and
 * the second sixteen TU into it. The action is the control: it is what
 * makes the admissions above the antecedent's answer rather than a
 * freeze that refuses nothing.
 */
ZTEST(core_conf, test_a_set_is_admitted_while_only_skips_stand)
{
	struct rstx_core_packet *pkt;
	rstx_core_conf_value_t before;

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
		   "schedule timeframe");
	before = conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET);

	zassert_ok(rstx_core_schedule_skip(&core, 16, false), "first skip");
	zassert_ok(rstx_core_schedule_skip(&core, 64, false), "second skip");

	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, before + 3,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), before + 3,
		      "a Set admitted with only skips ahead was not applied");

	/* Past the second skip's START and inside it. */
	rstx_sim_advance(&ether, 40 * TU_SIZE);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, before + 4,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), before + 4,
		      "a Set admitted while a skip ran was not applied");

	/* An action behind the skips is an upcoming action slot. */
	pkt = packet_create_ok();
	pkt->data[0] = 0x5au;
	pkt->data_len = 1;
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt, NULL), "tx");
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, before + 5,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), before + 4,
		      "a Set refused for an upcoming action changed the "
		      "attribute anyway");
}

/*
 * The guard on `coreTuSize` lifts at the end of the timeframe scheduled
 * last and not at the system tick containing it. A timeframe is active
 * until its TU interval has ended, and that end is a grid instant Core
 * compares in system time outside a tick either side of it and in radio
 * time inside that window.
 *
 * Every other test in this suite runs at a `coreTuSize` of exactly one
 * system tick, where every grid instant falls on a tick boundary and
 * the question below cannot be asked. Core admits any nonzero TU size,
 * and the ports do not make one a multiple of the other - the nRF52
 * binds a 16 MHz counter to a 32768 Hz reference and declares no
 * integer ratio at all - so a timeframe ending INSIDE a system tick is
 * ordinary rather than exotic. There the floored instant reads equal to
 * now while the clock has not reached it, and a write admitted there is
 * admitted while the timeframe still runs.
 *
 * Three instants around the timeframe's end, which is what makes this a
 * test of the boundary rather than of a direction. One radio tick
 * before: refused, because the timeframe is active. At the end and one
 * tick after: admitted, because it is not - and a guard that held here
 * would refuse a write the rule permits.
 */
ZTEST(core_conf, test_the_tu_size_guard_lifts_at_the_timeframes_own_end)
{
	/* Four arms over three inputs. `tu` shorter than the port's tick is
	 * what puts a grid instant inside one; `quotient` is whether the
	 * port declares an integer ratio; `advances` is how many timeframes
	 * the grid has walked before the question is asked, because the
	 * conversion's remainder accumulates across them and on the
	 * quotient binding it accumulates against the radio frequency. */
	static const struct { unsigned quotient, advances; uint32_t tu; } arm[] = {
		{ 0u, 0u, 100u }, { 1u, 0u, 100u },
		{ 0u, 3u, 100u }, { 1u, 3u, 488u },
	};

	/* Both bindings, because they fail in different places. An exact
	 * ratio pairs a system instant with a true tick boundary; a port
	 * declaring none pairs it with whatever the radio read, and that
	 * offset is in no field of the system-time pair.
	 *
	 * `core.tref_radio` is read to POSITION the virtual clock at the
	 * timeframe's own end - it is where the grid was placed, and on the
	 * quotient binding there is no ratio with which to recompute it
	 * from outside. Nothing is asserted on it: what is asserted is
	 * the status the Configuration Service answers and the value it
	 * reads back. */
	for (unsigned a = 0; a < ARRAY_SIZE(arm); a++) {
		const unsigned quotient = arm[a].quotient;
		const uint32_t tu = arm[a].tu;
		const struct rstx_ral_port *port;
		rstx_system_instant_t tref;
		uint64_t tref_radio, end_radio;

		rstx_sim_config_default(&cfg);
		rstx_sim_ether_init(&ether, &cfg);
		port = rstx_sim_node_init(&node, &ether);
		rstx_sim_core_port_init(&core_port, &ether);
		if (quotient) {
			core_port.radio_ticks_per_system_tick = 0;
		}
		zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
		zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb,
					  &rec), "core init");
		zassert_ok(rstx_ral_state_wakeup(&ral), "ral wakeup");
		rec_clear();

		/* Anchor from INSIDE a system tick. Radio instant zero is a
		 * boundary, and anchoring there is the one case in which
		 * the offset this test is about does not exist. */
		rstx_sim_advance(&ether, 251);

		conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, tu, RSTX_CORE_SUCCESS);
		tref = sys_now() + 10;
		tref_set_ok(tref);

		/* Walk the grid first where the arm asks for it: TREF is
		 * advanced by a remainder-carrying division per timeframe,
		 * and a floor that drops that remainder parts company with
		 * the grid only once it has accumulated. */
		for (unsigned k = 0; k < arm[a].advances; k++) {
			zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
				   "schedule timeframe %u", k);
			zassert_ok(rstx_core_schedule_skip(&core, 1024, false),
				   "fill timeframe %u", k);
			rstx_sim_advance(&ether, (uint64_t)1024 * tu);
		}

		/* The timeframe scheduled last, 65 TU, filled by a skip of
		 * one TU and one of 64. */
		zassert_ok(rstx_core_schedule_timeframe(&core, 65),
			   "schedule timeframe");
		zassert_ok(rstx_core_schedule_skip(&core, 1, false),
			   "first skip");
		zassert_ok(rstx_core_schedule_skip(&core, 64, false),
			   "second skip");

		/* Where TREF landed in radio time, read from the grid the
		 * timeframe was placed on rather than recomputed: on the
		 * quotient binding there is no ratio to recompute it with,
		 * which is the whole point of this arm. */
		tref_radio = core.tref_radio;
		end_radio = tref_radio + (uint64_t)65 * tu;
		/* The premise, stated over the two declared frequencies
		 * rather than over anything read out of the instance: a TU
		 * shorter than one system tick is what puts a grid instant
		 * inside one, and the exact ratio is not the measure of
		 * that on the binding that declares none - 488 radio ticks
		 * is one whole tick there and is less than one here.
		 * Without this the arm asks nothing the rest of the suite
		 * does not already ask. */
		zassert_true((uint64_t)tu * core_port.system_time_freq_hz <
			     cfg.tick_freq_hz,
			     "coreTuSize %u is not shorter than one system"
			     " tick of %u Hz against a %u Hz counter, so no"
			     " grid instant falls inside one here", tu,
			     core_port.system_time_freq_hz, cfg.tick_freq_hz);

		rstx_sim_advance_to(&ether, end_radio - 1u);
		conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, tu + 1u,
				RSTX_CORE_ERROR_NOT_ALLOWED);
		zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), tu,
			      "coreTuSize was written a radio tick before its"
			      " timeframe ended, on the %s binding at coreTuSize"
			      " %u after %u timeframe(s)",
			      quotient ? "quotient" : "exact-ratio", tu,
			      arm[a].advances);

		rstx_sim_advance_to(&ether, end_radio);
		conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, tu + 1u,
				RSTX_CORE_SUCCESS);
		zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), tu + 1u,
			      "the guard held past the instant its timeframe"
			      " ended, on the %s binding at coreTuSize %u after"
			      " %u timeframe(s)",
			      quotient ? "quotient" : "exact-ratio", tu,
			      arm[a].advances);

		rstx_sim_advance_to(&ether, end_radio + 1u);
		conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, tu + 2u,
				RSTX_CORE_SUCCESS);
		zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), tu + 2u,
			      "the guard came back after its timeframe had"
			      " ended, on the %s binding at coreTuSize %u after"
			      " %u timeframe(s)",
			      quotient ? "quotient" : "exact-ratio", tu,
			      arm[a].advances);
	}
}

/*
 * A timeframe whose end Core cannot establish to have passed is
 * active. Within a system tick of the end the one clock that answers
 * is the radio's, and a RAL in SLEEP cannot be read, so there the
 * timeframe is active and a write of `coreTuSize` is refused - and
 * Core does not wake the RAL to ask.
 *
 * Three answers at two instants, which is what confines the refusal to
 * that window. One system tick past the end with the RAL asleep: the
 * window, a tick either way of the end, does not decide it, and the
 * radio cannot be read, so the write is refused. The same instant
 * awake: the radio says the interval has ended and the write is
 * admitted. One tick further, asleep again: the system clock decides it
 * alone, and the write is admitted without the radio.
 *
 * The timeframe is placed from the reference this test chose: on the
 * simulator's declared integer ratio a system instant is a radio tick
 * boundary and one TU here is one system tick, so a timeframe of 65 TU
 * ends at radio instant (TREF + 65) times the ratio.
 */
ZTEST(core_conf, test_a_timeframe_whose_end_cannot_be_established_is_active)
{
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	rstx_system_instant_t tref;
	uint64_t end_radio;

	zassert_equal(TU_SIZE, ratio, "one TU is one system tick here");
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	tref = sys_now() + 10;
	tref_set_ok(tref);
	zassert_ok(rstx_core_schedule_timeframe(&core, 65),
		   "schedule timeframe");
	zassert_ok(rstx_core_schedule_skip(&core, 1, false), "first skip");
	zassert_ok(rstx_core_schedule_skip(&core, 64, false), "second skip");
	end_radio = ((uint64_t)tref + 65u) * ratio;

	rstx_sim_advance_to(&ether, end_radio + ratio);
	zassert_ok(rstx_ral_state_sleep(&ral), "ral sleep");
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 1u,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE,
		      "coreTuSize was written over a timeframe whose end the "
		      "radio could not be asked about");

	zassert_ok(rstx_ral_state_wakeup(&ral), "ral wakeup");
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 1u,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE + 1u,
		      "the guard held past a timeframe the radio says has "
		      "ended");

	rstx_sim_advance(&ether, ratio);
	zassert_ok(rstx_ral_state_sleep(&ral), "ral sleep");
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 2u,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE + 2u,
		      "the guard held, with the RAL asleep, past a timeframe "
		      "the system clock says has ended");
}

/*
 * Whether a timeframe is active is judged on a clock that does not wrap, so
 * an instance left alone answers a write of `coreTuSize` on where its
 * schedule actually reaches rather than on where a wrapped counter puts it.
 *
 * What the guard reads is the end of the timeframe scheduled last, and
 * nothing bounds how long a client may leave an instance before it
 * configures it. Read in radio time that instant would age past the
 * half wraparound period every radio difference is defined within and
 * come back as a FUTURE one, refusing the write for good; read in
 * system time it cannot. The idle below is three quarters of a 32-bit
 * counter's period, past the point at which the two readings part.
 */
ZTEST(core_conf, test_the_tu_size_guard_reads_a_clock_that_does_not_wrap)
{
	env_setup_32();
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 16),
		   "schedule timeframe");
	zassert_ok(rstx_core_schedule_skip(&core, 16, false), "skip");

	/* The timeframe is still ahead, so the guard holds. */
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 1u,
			RSTX_CORE_ERROR_NOT_ALLOWED);

	rstx_sim_advance(&ether, (uint64_t)3 << 30);

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 1u,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE + 1u,
		      "a timeframe that ended half a counter ago is not an "
		      "active one");
}

/*
 * The Set a pipelined client issues from a slot's own end event, and
 * what the freeze admits it over.
 *
 * The probe records the status rather than asserting it, so the test
 * below states what the rule owes at the site that reads it.
 */
static void probe_set_channel_map(struct rstx_core *c,
				  const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	probe.at = rstx_sim_now(&ether);
	(void)rstx_core_config_set(c, RSTX_CORE_ATTR_CHANNEL_MAP, 0x30u);
	zassert_true(rec.count > 0, "nested Set emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id, RSTX_CORE_EVT_CONFIG_SET_END,
		      "nested Set emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].config_set_end.command_status;
}

/*
 * The freeze is over every upcoming action slot, and an accepted action
 * is upcoming until the lifecycle of the command that scheduled it
 * closes - so a slot Core has accepted but not yet submitted is one,
 * whether or not it has begun. What its transmission carries is decided
 * at the submission, and the attributes it is decided from are the ones
 * standing then.
 *
 * A freeze read off a slot's START would answer no upcoming slot here: a
 * client that pipelines two slots and whose first closes after the
 * second has begun is past every start it accepted. Core emits a
 * transmission's end event before it submits the next accepted action,
 * so that end event is an instant at which the second slot stands
 * accepted and unsubmitted, and only a freeze held to the lifecycle of
 * the command that scheduled it refuses the write there.
 *
 * Reaching it needs a slot whose transmission ends past the next one's
 * start while the next PTA is still far enough ahead for the RAL to
 * take it, and both are arithmetic on the simulator's own figures: at
 * 488 ticks per TU, 128 ticks an octet, two octets of check field and a
 * 640-tick scheduling lead, a 10 TU slot carrying a 14-octet payload
 * behind the fifteen-octet header at a 3 TU offset ends 552 ticks into
 * the second slot with the second PTA 912 ticks further on.
 */
ZTEST(core_conf, test_the_freeze_holds_over_a_slot_not_yet_submitted)
{
	struct rstx_core_packet *pkt[2];
	rstx_ral_conf_value_t chan[2] = { 0, 0 };
	unsigned int armed = 0;
	unsigned int ends = 0;

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_CHANNEL_MAP, 0x0fu, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 3, RSTX_CORE_SUCCESS);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
		   "schedule timeframe");

	for (unsigned int i = 0; i < 2; i++) {
		pkt[i] = packet_create_ok();
		memset(pkt[i]->data, (int)(0xa0u + i), 14);
		pkt[i]->data_len = 14;
	}

	probe_arm(RSTX_CORE_EVT_SCHEDULE_TX_END, probe_set_channel_map);

	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt[0], NULL), "tx 0");
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt[1], NULL), "tx 1");

	/* Past both slots, so both transmissions have closed, watching
	 * the channel each one was ARMED on: that is what the ether
	 * matches a transmitter against a receiver on, and it is read
	 * from `coreChannelMap` at the submission. */
	for (unsigned int spins = 0; spins < 400u; spins++) {
		if (node.op == RSTX_SIM_OP_TX && node.op_started &&
		    armed < 2u &&
		    (armed == 0u || node.op_channel != chan[armed - 1u])) {
			chan[armed++] = node.op_channel;
		}
		rstx_sim_advance(&ether, TU_SIZE / 4u);
	}

	probe_expect_ran();
	for (unsigned int i = 0; i < rec.count; i++) {
		if (rec.evt[i].id == RSTX_CORE_EVT_SCHEDULE_TX_END) {
			ends++;
		}
	}
	zassert_equal(ends, 2,
		      "the pipeline did not run: %u transmissions closed",
		      ends);

	zassert_equal(probe.status, RSTX_CORE_ERROR_NOT_ALLOWED,
		      "a Set from the first slot's end event was answered %d "
		      "while the second slot stood accepted and unsubmitted",
		      (int)probe.status);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP), 0x0fu,
		      "the refused Set changed the attribute anyway");

	/* What the admitted write reached, and the reason the freeze is
	 * over the slot rather than over the command: the channel is read
	 * from the map at the SUBMISSION, so the second slot - accepted
	 * before the write and submitted after it - goes on air on a
	 * member of the map the client installed from the first slot's
	 * end event. A peer whose own slot was accepted under the first
	 * map listens on a member of that one. */
	zassert_equal(armed, 2u, "%u transmissions were armed", armed);
	zassert_true(((1ull << chan[0]) & 0x0fu) != 0,
		     "the first slot was armed on channel %u, outside the "
		     "map it was accepted under",
		     (unsigned int)chan[0]);
	zassert_true(((1ull << chan[1]) & 0x0fu) != 0,
		     "the second slot was armed on channel %u, a member of "
		     "the map a Set installed after it was accepted",
		     (unsigned int)chan[1]);
}

/*
 * An accepted action stops being upcoming when the lifecycle of the
 * command that scheduled it closes, and not when the TU interval its
 * slot was allocated ends. A transmission's end event normally arrives
 * while that interval is still running, and an end event is the only
 * instant a client owning no timer is woken at, so a write from it is
 * admitted once nothing else the schedule accepted is still ahead.
 *
 * The control comes first, because it is what makes the admission mean
 * something: with a second transmission accepted behind the first, the
 * same write from the first one's end event is refused, since the second
 * one's lifecycle is open. Then one transmission alone, and the write
 * from its end event is admitted - at an instant read against the end of
 * its slot, which is the premise that makes this the interval question
 * rather than a write made after the slot.
 *
 * The slots are placed from the reference this test chose: on the
 * simulator's declared integer ratio a system instant is a radio tick
 * boundary, and one TU here is one system tick, so the n-th TU of the
 * timeframe begins at radio instant (TREF + n) times the ratio.
 */
ZTEST(core_conf, test_the_freeze_releases_an_action_when_its_lifecycle_closes)
{
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	struct rstx_core_packet *pkt[3];
	rstx_system_instant_t tref;
	uint64_t lone_end;

	zassert_equal(TU_SIZE, ratio, "one TU is one system tick here");
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_CHANNEL_MAP, 0x0fu, RSTX_CORE_SUCCESS);
	tref = sys_now() + 10;
	tref_set_ok(tref);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
		   "schedule timeframe");

	for (unsigned int i = 0; i < 3; i++) {
		pkt[i] = packet_create_ok();
		pkt[i]->data[0] = (uint8_t)(0x40u + i);
		pkt[i]->data_len = 1;
	}

	/* Two back to back, TU 0 to 10 and 10 to 20. The first one's frame
	 * has flown long before the second slot begins, so at its end
	 * event the second stands accepted, not yet begun and not yet
	 * submitted. */
	probe_arm(RSTX_CORE_EVT_SCHEDULE_TX_END, probe_set_channel_map);
	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt[0], NULL), "tx 0");
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt[1], NULL), "tx 1");
	rstx_sim_advance_to(&ether, ((uint64_t)tref + 15u) * ratio);
	probe_expect_ran();
	zassert_equal(probe.status, RSTX_CORE_ERROR_NOT_ALLOWED,
		      "a Set from the first transmission's end event was "
		      "answered %d while a second one stood accepted",
		      (int)probe.status);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP), 0x0fu,
		      "the refused Set changed the attribute anyway");

	/* One alone, TU 20 to 30: nothing else the schedule accepted is
	 * open when its end event arrives, and its own interval is still
	 * running. */
	probe_arm(RSTX_CORE_EVT_SCHEDULE_TX_END, probe_set_channel_map);
	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&core, 10, pkt[2], NULL), "tx 2");
	lone_end = ((uint64_t)tref + 30u) * ratio;
	rstx_sim_advance_to(&ether, lone_end);
	probe_expect_ran();
	zassert_true(probe.at < lone_end,
		     "the lone transmission ended at %llu, not inside its slot"
		     " ending at %llu, so the write below is not the interval"
		     " question", (unsigned long long)probe.at,
		     (unsigned long long)lone_end);
	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "a Set from a lone transmission's end event was "
		      "answered %d while its slot's interval was still "
		      "running", (int)probe.status);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP), 0x30u,
		      "the admitted Set was not applied");
}

/*
 * The schedule capacities are constant read-only attributes serving
 * the Kconfig values; a Set is rejected with ERROR_NOT_ALLOWED and
 * leaves them unchanged; coreExpiredScheduleCapacity is at least 1.
 */
ZTEST(core_conf, test_capacities_read_only)
{
	rstx_core_conf_value_t v;

	v = conf_get_ok(RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY);
	zassert_equal(v, CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY,
		      "upcoming capacity %llu", (unsigned long long)v);

	v = conf_get_ok(RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY);
	zassert_equal(v, CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY,
		      "expired capacity %llu", (unsigned long long)v);
	zassert_true(v >= 1, "expired capacity must be at least 1");

	conf_set_expect(RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY, 16,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY, 5,
			RSTX_CORE_ERROR_NOT_ALLOWED);

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY),
		      CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY,
		      "upcoming capacity unchanged");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY),
		      CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY,
		      "expired capacity unchanged");
}

/*
 * The four attributes the Core Configuration Service gained with the
 * frame format hold what a client sets and answer a Get with it. Their
 * defaults say what a node that has configured nothing starts from: the
 * PTA at the slot start, and neither address assigned, so a transmission
 * naming a source mode other than NONE is refused at Core's intake until
 * the address it names is.
 */
ZTEST(core_conf, test_frame_attributes_roundtrip)
{
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), 0,
		      "coreTxOffset defaults to a PTA at the slot start");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SHORT_ADDRESS),
		      RSTX_CORE_SHORT_ADDRESS_NONE,
		      "coreShortAddress defaults to unassigned");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_EXTENDED_ADDRESS), 0,
		      "coreExtendedAddress defaults to unassigned");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_PAN_ID),
		      RSTX_CORE_PAN_ID_BROADCAST,
		      "corePanId defaults to the broadcast PAN");

	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 3, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0xbeef,
			RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_EXTENDED_ADDRESS,
			0x0123456789abcdefULL, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_PAN_ID, 0x1234, RSTX_CORE_SUCCESS);

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), 3);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SHORT_ADDRESS), 0xbeef);
	/*
	 * The one attribute that needs the whole carrier. A Get that
	 * returned the low half would look right in every octet a
	 * sixteen-bit address uses, so the value walked here has a
	 * different octet in all eight positions.
	 */
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_EXTENDED_ADDRESS),
		      0x0123456789abcdefULL,
		      "coreExtendedAddress is carried at its full width");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_PAN_ID), 0x1234);
}

/*
 * `coreTimeframeCounter` holds what a client sets and answers a Get
 * with it, at the full thirty-two bits of the field a frame carries -
 * and it defaults to zero, which is where a node that starts a
 * network begins numbering.
 *
 * The value walked has a different octet in each of its four positions
 * and a set bit in its fourth, because that is the octet a twenty-four-
 * bit carrier would lose. The widest value is walked too, since it is
 * the one the counter wraps from.
 */
ZTEST(core_conf, test_the_timeframe_counter_reads_back_what_was_set)
{
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 0,
		      "a fresh instance is in timeframe zero");

	conf_set_expect(RSTX_CORE_ATTR_TIMEFRAME_COUNTER, 0x89abcdefULL,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		      0x89abcdefULL,
		      "the timeframe counter is carried at its full thirty-two "
		      "bits");

	/* Four octets, so 2^32 is refused rather than truncated into the
	 * header field. */
	zassert_equal(RSTX_CORE_TFC_LIMIT, 0x100000000ULL,
		      "the counter is not the four octets of the TFC field");
	conf_set_expect(RSTX_CORE_ATTR_TIMEFRAME_COUNTER, RSTX_CORE_TFC_LIMIT,
			RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		      0x89abcdefULL,
		      "a refused set leaves the timeframe counter alone");
	conf_set_expect(RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
			RSTX_CORE_TFC_LIMIT - 1u, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		      RSTX_CORE_TFC_LIMIT - 1u);
}

/*
 * `coreChannelMap` holds what a client sets and answers a Get with it.
 * Zero is the default and is no hopping.
 *
 * Every bit pattern is a legal map, which is what separates this
 * attribute from the narrow ones beside it: Core holds no set of the
 * bound PHY's channels to check a member against, so there is no value
 * to refuse, and what the test has to show instead is that the WHOLE
 * carrier survives the round trip. The value walked has a set bit in the
 * highest position the map has - channel 63, which no PHY this tree
 * binds offers - because a map that lost it would hop over one fewer
 * channel and be wrong only on a network large enough to notice, and
 * because accepting it is the rule.
 */
ZTEST(core_conf, test_the_channel_map_reads_back_what_was_set)
{
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP), 0,
		      "a fresh instance hops over nothing");

	/* Bluetooth's forty channels are the width this attribute exists
	 * for, so the map walked here names the highest of them and the
	 * lowest, with a scatter between. */
	conf_set_expect(RSTX_CORE_ATTR_CHANNEL_MAP, 0x8000000123456789ULL,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP),
		      0x8000000123456789ULL,
		      "the channel map is carried at its full width");

	conf_set_expect(RSTX_CORE_ATTR_CHANNEL_MAP, 0, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_CHANNEL_MAP), 0,
		      "an emptied map reads back empty");
}

/*
 * The receive guard is an attribute rather than a build-time constant,
 * so a client can read what its Core will use and write another value.
 * A fresh instance answers with the build's default rather than with
 * the zero of the narrowest possible window: the proposed attribute
 * leaves that default to the binding, so a stated width is what it
 * asks for rather than a departure from it.
 */
ZTEST(core_conf, test_the_receive_guard_reads_back_what_was_set)
{
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD),
		      CONFIG_READYSTX_CORE_RX_GUARD_TICKS,
		      "a fresh instance carries the build's guard");

	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, 1234, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD), 1234,
		      "the guard reads back what was written");

	/* Zero is a legal guard and not an unset one: it is the
	 * narrowest window a synced slot can be given. */
	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, 0, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD), 0,
		      "zero is a value the attribute takes");
}

/*
 * `coreSystemTimeAccuracy` is read/write, and what a Get answers before
 * any Set is the bound port's own one-device figure DOUBLED. The
 * doubling is the rule rather than an implementation detail of the
 * default: the quantity is the deviation between two devices' clocks, a
 * binding characterises one, and this attribute is where the pair is
 * stated - which is also why it is writable.
 */
ZTEST(core_conf, test_the_system_time_accuracy_defaults_to_the_ports_figure_doubled)
{
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY),
		      2u * (rstx_core_conf_value_t)cfg.system_time_accuracy_ppb,
		      "the default is the port's figure for the pair");
}

/*
 * A client that knows its fleet writes what it knows, and a Get answers
 * it. Zero is a value the attribute takes rather than a refusal,
 * because a client stating that it wants no drift term has said
 * something the interface has to be able to carry - the term is then
 * off and every guarded window is its floor. And the attribute takes
 * every value of the carrier, which is the range this project proposes:
 * a value above the width the other timing attributes hold is accepted
 * and read back unchanged rather than refused (as a value is for a
 * field it does not fit) or narrowed.
 */
ZTEST(core_conf, test_the_system_time_accuracy_reads_back_what_was_set)
{
	conf_set_expect(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY, 250000u,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY),
		      250000u, "a written accuracy reads back");

	conf_set_expect(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY,
			0x100000005ULL, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY),
		      0x100000005ULL,
		      "a value above 32 bits was refused or narrowed");

	conf_set_expect(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY, 0u,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY), 0u,
		      "zero is a value the attribute takes");
}

/*
 * The guard's range is the bound port's tick counter and not the
 * field's width - a quarter of the counter, which is what keeps a
 * window whose half-width starts at the guard inside the half
 * wraparound period every interval comparison is defined within. The
 * drift term is clamped to the same quarter where it is computed, so
 * the sum a window actually takes is bounded there too; that clamp is
 * the drift rule's own and is asserted where it lives.
 *
 * Walked on a counter narrow enough for the build-time default to lie
 * outside that range, which is the only configuration where the two
 * halves of the rule are distinguishable: the initial value is clamped
 * to what a Set would accept, so the interface never answers a Get
 * with a value it would refuse to be given. Then at the 64-bit counter
 * both ports declare, where the range's top is 2^62.
 */
ZTEST(core_conf, test_the_receive_guard_range_is_the_bound_ports)
{
	const struct rstx_ral_port *port;
	const rstx_core_conf_value_t max = NARROW_GUARD_MAX;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = NARROW_WIDTH;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb, &rec),
		   "core init");
	rec_clear();

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD), max,
		      "the default is clamped to what the counter admits");

	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, max + 1u,
			RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD), max,
		      "a refused set leaves the guard alone");

	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, max, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD), max,
		      "the widest guard the counter admits is accepted");

	/* And at the 64 bits both ports declare, where the quarter is
	 * 2^62: a guard that wide is taken and read back whole, which a
	 * guard held in fewer bits than the counter's quarter could not
	 * do, and one tick more is refused. */
	rstx_sim_config_default(&cfg);
	zassert_equal(cfg.tick_counter_width, 64u,
		      "the default platform is not the ports' width");
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb, &rec),
		   "core init");
	rec_clear();

	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD,
			((rstx_core_conf_value_t)1 << 62) + 1u,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, (rstx_core_conf_value_t)1 << 62,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_RX_GUARD),
		      (rstx_core_conf_value_t)1 << 62,
		      "the widest guard a 64-bit counter admits did not "
		      "read back whole");
}

/*
 * The carrier is wider than every attribute but three, so a value too
 * wide for the attribute's own field is refused and the attribute
 * keeps what it had. On the two driven here that are written into a
 * frame, refusing is what stops an octet nobody asked for reaching
 * one; `coreTxOffset` is driven beside them because the same refusal
 * covers a field that reaches no frame at all. A rejected Set changes
 * no state either.
 */
ZTEST(core_conf, test_frame_attribute_value_ranges)
{
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0x4321,
			RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_PAN_ID, 0x8765, RSTX_CORE_SUCCESS);

	/* One past the widest value each field can hold. */
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0x10000,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_PAN_ID, 0x10000,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 0x100000000ULL,
			RSTX_CORE_ERROR_INVALID_VALUE);

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SHORT_ADDRESS), 0x4321,
		      "a refused set leaves the short address alone");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_PAN_ID), 0x8765,
		      "a refused set leaves the PAN ID alone");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), 0,
		      "a refused set leaves the transmit offset alone");

	/* The widest value each one does hold. */
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0xffff,
			RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_PAN_ID, 0xffff, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 0xffffffffULL,
			RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), 0xffffffffULL);
}

/*
 * The timeframe guard is coreTuSize's alone. The attribute section
 * states it for no attribute, and what carries it is the overview's
 * precondition on that one attribute, so every attribute that does not
 * scale an anchored timeframe stays writable while one is open - the
 * schedule guard beside it is what stops a write racing a slot that is
 * already placed. The other nine are walked rather than sampled, because
 * the rule is over all of them and a sample cannot say so.
 *
 * The guard is stated before validation, so a coreTuSize that would also
 * fail validation - zero, or a value too wide for the attribute's 32-bit
 * field - is refused for the open timeframe (ERROR_NOT_ALLOWED) and not
 * for its value (ERROR_INVALID_VALUE). The two refusals answer different
 * statuses, which is what lets the pair say which came first: two that
 * answer one status cannot. The wide value is refused for itself first,
 * before the timeframe, so the pair is known to co-occur.
 */
ZTEST(core_conf, test_timeframe_guard_is_tu_size_alone)
{
	static const struct {
		enum rstx_core_conf_attr attr;
		uint64_t value;
	} others[] = {
		{ RSTX_CORE_ATTR_TX_OFFSET, 2 },
		{ RSTX_CORE_ATTR_SHORT_ADDRESS, 0x0a0b },
		{ RSTX_CORE_ATTR_EXTENDED_ADDRESS, 0x0102030405060708ULL },
		{ RSTX_CORE_ATTR_PAN_ID, 0x0c0d },
		{ RSTX_CORE_ATTR_TIMEFRAME_COUNTER, 7 },
		{ RSTX_CORE_ATTR_CHANNEL_MAP, 0x0000000007ffffffULL },
		{ RSTX_CORE_ATTR_RX_GUARD, 100 },
		{ RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY, 200 },
	};

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, 0x100000000ULL,
			RSTX_CORE_ERROR_INVALID_VALUE);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
		   "schedule timeframe");

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 100,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, 0,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, 0x100000000ULL,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE,
		      "coreTuSize unchanged while a timeframe is open");

	for (size_t i = 0; i < ARRAY_SIZE(others); i++) {
		conf_set_expect(others[i].attr, others[i].value,
				RSTX_CORE_SUCCESS);
		zassert_equal(conf_get_ok(others[i].attr), others[i].value,
			      "attribute %d must be settable while a "
			      "timeframe is open", (int)others[i].attr);
	}
}

/*
 * Unsupported attributes are rejected with ERROR_UNSUPPORTED on both
 * Set and Get; the end events echo the attribute even on rejection -
 * the Set event and the Get one alike - and the value they echo is by
 * construction outside the range the parameter states. That a Get
 * reports `value` only on SUCCESS is asserted here rather than in the
 * round-trip test, which has only successful Gets: a standing value is
 * established first, so the `value` a refused Get reports is asserted
 * against a field that has something to leak. Under this binding
 * nothing reachable fills it on a refused Get - the switch that would
 * does not run for an attribute outside the set - so what the
 * assertion holds is the structure: a Get that looked the value up
 * before validating the attribute would report the standing one here.
 */
ZTEST(core_conf, test_unsupported_attribute)
{
	const enum rstx_core_conf_attr bad[] = {
		RSTX_CORE_ATTR_COUNT,
		(enum rstx_core_conf_attr)(RSTX_CORE_ATTR_COUNT + 3),
	};
	const struct rstx_core_event *e;

	/* Something for a rejected Get to leak. Without it the field is
	 * zero whether the rule holds or not. */
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		conf_set_expect(bad[i], 1, RSTX_CORE_ERROR_UNSUPPORTED);

		rec_clear();
		zassert_true(rstx_core_config_get(&core, bad[i]) < 0,
			     "get of unsupported attribute must fail");
		e = rec_only(RSTX_CORE_EVT_CONFIG_GET_END);
		zassert_equal(e->config_get_end.command_status,
			      RSTX_CORE_ERROR_UNSUPPORTED,
			      "config get status");
		zassert_equal(e->config_get_end.attribute, bad[i],
			      "config get attribute echo on rejection");
		zassert_equal(e->config_get_end.value, 0,
			      "a refused Get reported a value, and the "
			      "standing attribute above is what it would "
			      "have to be");
	}
}

/*
 * While an upcoming action slot exists, Config Set is rejected with
 * ERROR_NOT_ALLOWED and leaves the attribute unchanged, and that
 * refusal is the first one stated, so it answers before every refusal
 * stated after it that answers another status - the
 * unsupported-attribute one, and each of the two ways a value fails
 * validation for an attribute the freeze can meet: too wide for the
 * attribute's own field, and a receive guard past the counter's range.
 * Config Get is never rejected for scheduling reasons, even while the
 * underlying RAL is PENDING (contrast with the RAL Conf Get rule).
 *
 * Each value is refused for itself first, before anything is
 * scheduled, so the pair is known to co-occur: a value that validated
 * would say nothing about the order.
 */
ZTEST(core_conf, test_set_rejected_with_upcoming_action_slot)
{
	struct rstx_core_packet *pkt;
	const struct rstx_core_event *e;
	const struct rstx_ral_port *port;
	rstx_core_conf_value_t guard_over;

	rstx_sim_config_default(&cfg);
	/* One past the widest guard the counter admits. */
	guard_over = ((rstx_core_conf_value_t)1
		      << (cfg.tick_counter_width - 2u)) + 1u;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_ral_init(&ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&core, &ral, &core_port, core_cb, &rec),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(&ral), "ral wakeup");
	rec_clear();

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 2, RSTX_CORE_SUCCESS);
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0x10000,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, guard_over,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_MIC_SIZE, 5,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_SECURITY_ENABLED, 1,
			RSTX_CORE_ERROR_UNSUPPORTED);
	key_set_expect(16u, RSTX_CORE_ERROR_UNSUPPORTED);
	tref_set_ok(sys_now() + 10);
	zassert_ok(rstx_core_schedule_timeframe(&core, 1024),
		   "schedule timeframe");
	pkt = packet_create_ok();
	pkt->data[0] = 0x42;
	pkt->data_len = 1;

	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&core, 66, pkt, NULL), "schedule tx");
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_id, RSTX_CORE_CMD_SCHEDULE_TX,
		      "command status id");
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "tx action accepted");

	/* Upcoming TX action slot exists: Set must be rejected. */
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE + 100,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE,
		      "rejected set must leave the attribute unchanged");

	/* Gets succeed regardless of the pending schedule. */
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY),
		      CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY,
		      "get succeeds while an action is pending");

	/*
	 * The freeze refusal before the unsupported-attribute refusal,
	 * on the one input the two MUSTs disagree on: an unsupported
	 * attribute set while an upcoming action slot exists. The
	 * schedule guard is a condition on the COMMAND - no Set may be
	 * issued at all - while supportedness is a property of an
	 * attribute that only matters once the command is admissible, so
	 * the schedule guard answers first. The spec orders the two
	 * nowhere; this is the binding's order.
	 */
	conf_set_expect((enum rstx_core_conf_attr)(RSTX_CORE_ATTR_COUNT + 3), 1,
			RSTX_CORE_ERROR_NOT_ALLOWED);

	/* The same before every validation refusal the freeze can meet,
	 * each of which answers ERROR_INVALID_VALUE on its own above. */
	conf_set_expect(RSTX_CORE_ATTR_SHORT_ADDRESS, 0x10000,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_RX_GUARD, guard_over,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_TX_OFFSET, 1,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TX_OFFSET), 2,
		      "a refused Set moved the transmit offset");

	/* And before the security attributes' own refusals, each of
	 * which answers another status on its own above: a `coreMicSize`
	 * the attribute does not take, protection asked of a RAL without
	 * a cipher, and a key that RAL cannot install. */
	conf_set_expect(RSTX_CORE_ATTR_MIC_SIZE, 5,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_CORE_ATTR_SECURITY_ENABLED, 1,
			RSTX_CORE_ERROR_NOT_ALLOWED);
	key_set_expect(16u, RSTX_CORE_ERROR_NOT_ALLOWED);
}

/*
 * A fresh instance reads `coreSecurityEnabled` FALSE and `coreMicSize`
 * 4, the values they hold until written, and a Get of the write-only
 * `coreSecurityKey` ends ERROR_NOT_ALLOWED with no value - after an
 * attribute has been set, so the refused Get has something to leak.
 */
ZTEST(core_conf, test_the_security_attributes_read_their_initial_values)
{
	const struct rstx_core_event *e;

	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SECURITY_ENABLED), 0u,
		      "protection reads on before it was written");
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_MIC_SIZE), 4u,
		      "coreMicSize does not read 4 before it was written");

	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	rec_clear();
	zassert_true(rstx_core_config_get(&core, RSTX_CORE_ATTR_SECURITY_KEY) < 0,
		     "a Get of the write-only key succeeded");
	e = rec_only(RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_equal(e->config_get_end.command_status,
		      RSTX_CORE_ERROR_NOT_ALLOWED,
		      "a Get of the write-only key ended %d",
		      (int)e->config_get_end.command_status);
	zassert_equal(e->config_get_end.attribute, RSTX_CORE_ATTR_SECURITY_KEY);
	zassert_equal(e->config_get_end.value, 0u,
		      "a refused Get of the key reported a value");
}

/*
 * `coreMicSize` takes 4, 8 and 16 and reads each back; every other value -
 * either side of each, zero and one past the carrier's 32 bits - fails
 * validation with ERROR_INVALID_VALUE and leaves the attribute as it was.
 * The RAL here has no cipher, so protection is off and a write of it is
 * admitted.
 */
ZTEST(core_conf, test_core_mic_size_takes_four_eight_or_sixteen)
{
	static const rstx_core_conf_value_t good[] = { 8u, 16u, 4u };
	static const rstx_core_conf_value_t bad[] = {
		0u, 3u, 5u, 7u, 9u, 15u, 17u, 32u, 0x100000004ull,
	};

	for (size_t i = 0; i < ARRAY_SIZE(good); i++) {
		conf_set_expect(RSTX_CORE_ATTR_MIC_SIZE, good[i],
				RSTX_CORE_SUCCESS);
		zassert_equal(conf_get_ok(RSTX_CORE_ATTR_MIC_SIZE), good[i]);
	}
	conf_set_expect(RSTX_CORE_ATTR_MIC_SIZE, 16u, RSTX_CORE_SUCCESS);
	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		conf_set_expect(RSTX_CORE_ATTR_MIC_SIZE, bad[i],
				RSTX_CORE_ERROR_INVALID_VALUE);
		zassert_equal(conf_get_ok(RSTX_CORE_ATTR_MIC_SIZE), 16u,
			      "a refused write of %llu moved coreMicSize",
			      (unsigned long long)bad[i]);
	}
}

/*
 * The key is an octet string and every other attribute a number, and a
 * value in the other carrier fails validation: the key written through
 * the integer carrier, and a number written through the octet one, end
 * ERROR_INVALID_VALUE and change nothing. A key of a length the
 * attribute does not take - 15 or 17 octets, none, no octets at all - is
 * refused the same way before the RAL is asked, which on this RAL
 * without a cipher would answer ERROR_UNSUPPORTED, as it does for 16
 * and 32. `coreSecurityEnabled` is a Boolean carried as 0 and 1.
 */
ZTEST(core_conf, test_the_key_is_carried_as_octets_alone)
{
	static const uint8_t octets[32] = { 0x11 };
	static const size_t bad_len[] = { 15u, 17u, 0u };

	conf_set_expect(RSTX_CORE_ATTR_SECURITY_KEY, 0x0102030405060708ull,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_TU_SIZE, TU_SIZE, RSTX_CORE_SUCCESS);
	rec_clear();
	zassert_true(rstx_core_config_set_octets(&core, RSTX_CORE_ATTR_TU_SIZE,
						 octets, 4u) < 0);
	zassert_equal(rec_only(RSTX_CORE_EVT_CONFIG_SET_END)
			      ->config_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_TU_SIZE), TU_SIZE,
		      "octets written to a number moved it");

	for (size_t i = 0; i < ARRAY_SIZE(bad_len); i++) {
		key_set_expect(bad_len[i], RSTX_CORE_ERROR_INVALID_VALUE);
	}
	rec_clear();
	zassert_true(rstx_core_config_set_octets(&core,
						 RSTX_CORE_ATTR_SECURITY_KEY,
						 NULL, 16u) < 0);
	zassert_equal(rec_only(RSTX_CORE_EVT_CONFIG_SET_END)
			      ->config_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE);
	key_set_expect(16u, RSTX_CORE_ERROR_UNSUPPORTED);
	key_set_expect(32u, RSTX_CORE_ERROR_UNSUPPORTED);

	conf_set_expect(RSTX_CORE_ATTR_SECURITY_ENABLED, 2u,
			RSTX_CORE_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_CORE_ATTR_SECURITY_ENABLED, 0u, RSTX_CORE_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_CORE_ATTR_SECURITY_ENABLED), 0u);
}
