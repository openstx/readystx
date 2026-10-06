/*
 * ReadySTX spec conformance: Core Synchronization Service.
 *
 * Node "b" runs the Core under test; node "a" is a bare RAL peer on
 * the same simulated ether that transmits hand-crafted PSDUs,
 * including the TUC-less frame a ReadySTX Core never sends itself.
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

/* Coarse TREF offset from system now; 10 system ticks = 4880 radio
 * ticks clears the RAL min_schedule_lead (640) with margin. */
#define TREF_OFFSET_SYS 10u

struct evt_rec {
	struct rstx_core_event evt[REC_MAX];
	unsigned int count;
};

struct ral_rec {
	struct rstx_ral_event evt[REC_MAX];
	unsigned int count;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;

static struct rstx_sim_node node_b;
static struct rstx_ral b_ral;
static struct rstx_core b_core;
static struct rstx_core_port b_core_port;
static struct evt_rec rec;

static struct rstx_sim_node node_a;
static struct rstx_ral a_ral;
static struct ral_rec arec;
static uint8_t a_bufs[4][64];
static unsigned int a_buf_next;
/* The buffer a_rx_pta_until() last received into. */
static struct rstx_ral_packet_buffer *a_last_pb;

/*
 * In-callback probe: one function run from inside the delivery of the
 * first event of the armed id. Every command settles its own state
 * before it reports it, and a client issuing a command from inside
 * the event is the only observer of that order - from outside the
 * callback, a TREF adopted before the emission and one adopted after
 * it read the same.
 */
typedef void (*probe_fn_t)(struct rstx_core *core,
			   const struct rstx_core_event *event);

static struct {
	probe_fn_t fn;
	enum rstx_core_event_id on;
	int runs;
	rstx_system_instant_t tref; /* what the probe's Tref_Get read */
	enum rstx_core_status status;
	struct rstx_core_packet *pkt; /* what the probe's schedule uses */
	uint32_t tu;
	rstx_core_handle_t handle; /* what the probe's retained sync names */
	int ret;
} probe;

/* Never a command return value, so "the probe issued no command" is
 * distinguishable from "the command succeeded". */
#define PROBE_RET_UNSET 0x5a5a

static void probe_arm(enum rstx_core_event_id on, probe_fn_t fn)
{
	probe.fn = fn;
	probe.on = on;
	probe.runs = 0;
	probe.tref = 0;
	probe.status = RSTX_CORE_REJECTED; /* never a Tref_Get status */
	probe.ret = PROBE_RET_UNSET;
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

	zassert_true(r->count < REC_MAX, "core event recorder overflow");
	r->evt[r->count++] = *event;

	if (probe.fn != NULL && event->id == probe.on) {
		probe_fn_t fn = probe.fn;

		probe.fn = NULL; /* one shot, so a probe cannot recurse */
		probe.runs++;
		fn(c, event);
	}
}

/* Core takes over RAL event dispatch after rstx_core_init(). */
static void b_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

static void a_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	struct ral_rec *rr = user_data;

	ARG_UNUSED(r);
	zassert_true(rr->count < REC_MAX, "ral event recorder overflow");
	rr->evt[rr->count++] = *event;
}

static void rec_clear(void)
{
	rec.count = 0;
}

/* Exactly one Core event since the last clear, of the given id. */
static const struct rstx_core_event *rec_only(enum rstx_core_event_id id)
{
	zassert_equal(rec.count, 1, "expected exactly one event, got %u",
		      rec.count);
	zassert_equal(rec.evt[0].id, id, "unexpected event id %d",
		      (int)rec.evt[0].id);
	return &rec.evt[0];
}

static const struct rstx_core_event *rec_last(enum rstx_core_event_id id)
{
	for (int i = (int)rec.count - 1; i >= 0; i--) {
		if (rec.evt[i].id == id) {
			return &rec.evt[i];
		}
	}
	return NULL;
}

static unsigned int rec_count(enum rstx_core_event_id id)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < rec.count; i++) {
		if (rec.evt[i].id == id) {
			n++;
		}
	}
	return n;
}

static rstx_system_instant_t sys_now(void)
{
	return b_core_port.system_time_now(&b_core_port);
}

static void tref_set_ok(rstx_system_instant_t instant)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_tref_set(&b_core, instant), "tref set failed");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status, RSTX_CORE_SUCCESS,
		      "tref set status");
	zassert_equal(e->tref_set_end.tref, instant,
		      "tref set end must carry the supplied instant");
}

static rstx_system_instant_t tref_get_ok(void)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_tref_get(&b_core), "tref get failed");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status, RSTX_CORE_SUCCESS,
		      "tref get status");
	return e->tref_get_end.tref;
}

static const struct rstx_core_event *tref_sync_expect(rstx_core_handle_t handle,
						      enum rstx_core_status status)
{
	const struct rstx_core_event *e;
	int ret;

	rec_clear();
	ret = rstx_core_tref_sync(&b_core, handle);
	if (status == RSTX_CORE_SUCCESS) {
		zassert_ok(ret, "tref sync failed");
	} else {
		zassert_true(ret < 0, "tref sync return must be negative");
	}
	e = rec_only(RSTX_CORE_EVT_TREF_SYNC_END);
	zassert_equal(e->tref_sync_end.command_status, status,
		      "tref sync status %d, expected %d",
		      (int)e->tref_sync_end.command_status, (int)status);
	/* The tref field is present only when the status is SUCCESS, so
	 * a rejected sync must not hand out the TREF it left standing -
	 * a reader keying on the field alone would take the unchanged
	 * TREF for a freshly adopted one. */
	if (status != RSTX_CORE_SUCCESS) {
		zassert_equal(e->tref_sync_end.tref, 0,
			      "rejected sync must not carry a TREF");
	}
	return e;
}

static struct rstx_core_packet *packet_create_ok(void)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_packet_create(&b_core, 16u),
		   "packet create failed");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status, RSTX_CORE_SUCCESS,
		      "packet create status");
	zassert_not_null(e->packet_create_end.core_packet,
			 "created CorePacket");
	return e->packet_create_end.core_packet;
}

/* Schedule a Core TX or RX action and return the handle reported in
 * the intake CORE_CommandStatusEvent (valid iff ACCEPTED). An RX is
 * scheduled as an expected transmission (guarded window); a reception
 * that must land anywhere in its slot goes through
 * schedule_scan_accepted instead. */
static rstx_core_handle_t schedule_action_intent(bool tx, uint32_t duration_tu,
						 struct rstx_core_packet *pkt,
						 bool discovery)
{
	const struct rstx_core_event *e;

	rec_clear();
	if (tx) {
		zassert_ok(rstx_core_schedule_tx(&b_core, duration_tu, pkt, NULL),
			   "schedule tx");
	} else {
		zassert_ok(rstx_core_schedule_rx(&b_core, duration_tu, pkt,
						 discovery, NULL),
			   "schedule rx");
	}
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_id,
		      tx ? RSTX_CORE_CMD_SCHEDULE_TX : RSTX_CORE_CMD_SCHEDULE_RX,
		      "command status id");
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "action accepted");
	return e->command_status.command_handle;
}

static rstx_core_handle_t schedule_action_accepted(bool tx, uint32_t duration_tu,
						   struct rstx_core_packet *pkt)
{
	return schedule_action_intent(tx, duration_tu, pkt, false);
}

/* Schedule a Core RX carrying the discovery intent: the slot is
 * covered whole, so a frame lands wherever inside it. */
static rstx_core_handle_t schedule_scan_accepted(uint32_t duration_tu,
						 struct rstx_core_packet *pkt)
{
	return schedule_action_intent(false, duration_tu, pkt, true);
}

/* coreTuSize + coarse future TREF + one open timeframe. Returns the
 * TREF system instant. */
static rstx_system_instant_t b_open_timeframe_tu(uint32_t tu_size,
						 uint32_t duration_tu)
{
	rstx_system_instant_t s = sys_now() + TREF_OFFSET_SYS;

	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					tu_size), "tu size set");
	tref_set_ok(s);
	zassert_ok(rstx_core_schedule_timeframe(&b_core, duration_tu),
		   "schedule timeframe");
	rec_clear();
	return s;
}

static rstx_system_instant_t b_open_timeframe(uint32_t duration_tu)
{
	return b_open_timeframe_tu(TU_SIZE, duration_tu);
}

/*
 * Re-bind the Core to a port that declares no exact
 * radio-ticks-per-system-tick ratio. That is what a hardware port does
 * (the exact ratio is a simulator property), and it puts every Core
 * time conversion on the frequency-quotient path instead of the exact
 * one. The platform underneath is unchanged: the system clock still
 * ticks once per 488 radio ticks, only the declaration differs.
 */
static void b_quotient_port(void)
{
	b_core_port.radio_ticks_per_system_tick = 0;
	zassert_ok(rstx_core_init(&b_core, &b_ral, &b_core_port, core_cb, &rec),
		   "core init without an exact ratio");
	rec_clear();
}

/* Radio ticks in system ticks as the quotient path computes them: by
 * the two declared frequencies, the system one being the truncated
 * integer Hz value the port serves (16000000 / 488). */
static rstx_system_instant_t quotient_sys(uint64_t radio_ticks)
{
	return (rstx_system_instant_t)(radio_ticks *
				       b_core_port.system_time_freq_hz /
				       cfg.tick_freq_hz);
}

/* The two presence bits, spelled here rather than reached for out of
 * the Core sources: a test that builds a header by hand has to be able
 * to leave either field out, and the whole-field constant a receiver is
 * held to (RSTX_CORE_HDR_FC_TFC_TUC) carries both set. */
#define RSTX_CORE_HDR_FC_BIT_TFC_TEST 0x0010u
#define RSTX_CORE_HDR_FC_BIT_TUC_TEST 0x0020u

/*
 * A fresh buffer on bare-RAL node "a", carrying the partition a RAL
 * binding no cipher realises: the plain region is the whole PSDU less
 * its frame check sequence, at the buffer's whole room. A schedule on a
 * buffer with no partition is rejected; without a cipher nothing
 * translates a boundary against the declared length.
 */
static struct rstx_ral_packet_buffer *a_make_buffer(void)
{
	struct rstx_ral_packet_buffer *pb;
	uint16_t room;

	zassert_true(a_buf_next < ARRAY_SIZE(a_bufs), "a buffer supply");
	arec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&a_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  a_bufs[a_buf_next], sizeof(a_bufs[0])),
		   "a buffer create");
	a_buf_next++;
	zassert_equal(arec.evt[arec.count - 1].id,
		      RSTX_RAL_EVT_BUFFER_CREATE_END, "a buffer create end");
	pb = arec.evt[arec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(pb, "a packet buffer");
	room = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
	zassert_ok(rstx_ral_buffer_configure_regions(
			   &a_ral, pb,
			   (uint16_t)(room - a_ral.port->psdu_fcs_octets), 0,
			   room),
		   "a plain partition");
	zassert_equal(arec.evt[arec.count - 1].
			      buffer_configure_regions_end.command_status,
		      RSTX_RAL_SUCCESS, "a plain partition end");
	pb->psdu_length = 0;
	arec.count = 0;
	return pb;
}

/* Transmit a raw PSDU from bare-RAL node "a": Core header (Frame
 * Control, optional four-octet LE timeframe counter, optional
 * three-octet LE TUC; an unprotected frame, so no `Aux Sec`) followed by
 * the payload. */
static void a_tx_raw_tfc(bool has_tfc, uint64_t tfc, bool has_tuc,
			 uint32_t tuc, const uint8_t *payload,
			 uint16_t payload_len, uint64_t tx_at)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params txp;
	uint8_t *psdu;
	unsigned int fc;
	uint16_t len = 0;

	pb = a_make_buffer();

	psdu = pb->psdu;
	/* The Frame Control field of an unaddressed frame, with TUC
	 * Present set or clear and TFC Present following has_tfc.
	 * The two presence bits are set independently because a
	 * receiver has to read either field's absence. */
	fc = RSTX_CORE_HDR_FC_TFC_TUC;
	if (!has_tuc) {
		fc &= ~RSTX_CORE_HDR_FC_BIT_TUC_TEST;
	}
	if (!has_tfc) {
		fc &= ~RSTX_CORE_HDR_FC_BIT_TFC_TEST;
	}
	psdu[len++] = (uint8_t)(fc & 0xffu);
	psdu[len++] = (uint8_t)(fc >> 8);
	if (has_tfc) {
		for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
			psdu[len++] = (uint8_t)((tfc >> (8u * i)) & 0xffu);
		}
	}
	if (has_tuc) {
		psdu[len++] = (uint8_t)(tuc & 0xff);
		psdu[len++] = (uint8_t)((tuc >> 8) & 0xff);
		psdu[len++] = (uint8_t)((tuc >> 16) & 0xff);
	}
	/* An unprotected frame: Security Enabled clear and no `Aux Sec`. */
	memcpy(&psdu[len], payload, payload_len);
	len += payload_len;
	pb->psdu_length = len;

	memset(&txp, 0, sizeof(txp));
	txp.packet = pb;
	txp.tx_at = tx_at;
	txp.packet_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&a_ral, &txp), "a raw tx schedule");
}

/* The same, for the tests whose frames carry a timeframe counter of
 * zero because they are about the TUC half. */
static void a_tx_raw(bool has_tuc, uint32_t tuc, const uint8_t *payload,
		     uint16_t payload_len, uint64_t tx_at)
{
	a_tx_raw_tfc(true, 0u, has_tuc, tuc, payload, payload_len, tx_at);
}

/* Bring the two-node environment up on the current cfg. A test that
 * needs different radio parameters (a narrower tick counter, say)
 * refills cfg and calls this again. */
static void env_setup(void)
{
	const struct rstx_ral_port *b_port;
	const struct rstx_ral_port *a_port;

	rstx_sim_ether_init(&ether, &cfg);
	b_port = rstx_sim_node_init(&node_b, &ether);
	a_port = rstx_sim_node_init(&node_a, &ether);
	rstx_sim_core_port_init(&b_core_port, &ether);

	zassert_ok(rstx_ral_init(&b_ral, b_port, b_ral_cb, NULL), "b ral init");
	zassert_ok(rstx_core_init(&b_core, &b_ral, &b_core_port, core_cb, &rec),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(&b_ral), "b ral wakeup");

	arec.count = 0;
	a_buf_next = 0;
	zassert_ok(rstx_ral_init(&a_ral, a_port, a_ral_cb, &arec), "a ral init");
	zassert_ok(rstx_ral_state_wakeup(&a_ral), "a ral wakeup");

	rec_clear();
	arec.count = 0;
}

static void before_fn(void *fixture)
{
	ARG_UNUSED(fixture);

	memset(&probe, 0, sizeof(probe));
	rstx_sim_config_default(&cfg);
	env_setup();
}

ZTEST_SUITE(core_sync, NULL, NULL, before_fn, NULL, NULL);

/*
 * SystemInstant values are monotonically non-decreasing and derive
 * from the always-on virtual clock.
 */
ZTEST(core_sync, test_system_time_monotonic)
{
	rstx_system_instant_t prev = sys_now();

	for (int i = 0; i < 20; i++) {
		rstx_sim_advance(&ether, 137);
		rstx_system_instant_t s = sys_now();

		zassert_true(s >= prev, "system time went backwards");
		prev = s;
	}
	zassert_equal(prev,
		      rstx_sim_now(&ether) / cfg.radio_ticks_per_system_tick,
		      "system time derives from the virtual radio clock");
}

/*
 * Tref_Get on a fresh instance emits exactly one end event
 * carrying ERROR_TREF_NOT_SET.
 */
ZTEST(core_sync, test_tref_get_before_set)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0,
		     "tref get before set must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET, "tref get status %d",
		      (int)e->tref_get_end.command_status);
}

/*
 * Tref_Set captures the radio time for the supplied system instant,
 * records that instant as the new TREF and reports it in exactly one
 * end event; the TREF takes effect immediately and Tref_Get answers it
 * in exactly one end event of its own. The second Get is the observable
 * form of a read that changes nothing - a property of this
 * implementation, not a sentence of the Synchronization Service, which
 * states it only for the Configuration Service's Get.
 */
ZTEST(core_sync, test_tref_set_and_get)
{
	rstx_system_instant_t s = sys_now() + 5;

	tref_set_ok(s);

	zassert_equal(tref_get_ok(), s, "tref get after set");
	zassert_equal(tref_get_ok(), s, "a repeated tref get must not move it");
}

static void probe_tref_get(struct rstx_core *c,
			   const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	(void)rstx_core_tref_get(c);
	zassert_true(rec.count > 0, "nested Tref_Get emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id, RSTX_CORE_EVT_TREF_GET_END,
		      "nested Tref_Get emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].tref_get_end.command_status;
	probe.tref = rec.evt[rec.count - 1].tref_get_end.tref;
}

/*
 * The Synchronization Service says of Tref_Set that "The new TREF takes
 * effect immediately", and immediately is measured from the command, not
 * from the end of its callback - so the TREF a client reads from inside
 * the Tref_Set end event is already the new one. That is the only place
 * the two orders differ, and it is where a client that opens its first
 * timeframe on the freshly anchored grid asks. Before any Set the Get is
 * ERROR_TREF_NOT_SET, so a TREF reported before it was adopted does not
 * merely read stale here - it reads as no TREF at all.
 */
ZTEST(core_sync, test_tref_get_from_set_callback)
{
	rstx_system_instant_t s = sys_now() + 5;

	probe_arm(RSTX_CORE_EVT_TREF_SET_END, probe_tref_get);

	rec_clear();
	zassert_ok(rstx_core_tref_set(&b_core, s), "tref set failed");
	probe_expect_ran();
	zassert_equal(rec.count, 2,
		      "expected the Set and the nested Get end event");
	zassert_equal(rec.evt[0].id, RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(rec.evt[0].tref_set_end.command_status,
		      RSTX_CORE_SUCCESS);

	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "Tref_Get from inside the Tref_Set end event answered "
		      "%d: the TREF was reported before it was established",
		      (int)probe.status);
	zassert_equal(probe.tref, s,
		      "Tref_Get read %llu from inside the end event of the "
		      "Tref_Set that established %llu",
		      (unsigned long long)probe.tref, (unsigned long long)s);
}

/*
 * A system instant whose radio time extrapolation a signed 64-bit
 * radio time difference cannot carry is one Core cannot place, so it
 * is not a valid SystemInstant: the end event carries
 * ERROR_INVALID_VALUE and no TREF is established. At 488 radio ticks
 * per system tick that is any instant more than INT64_MAX / 488 system
 * ticks from the one the command is processed at.
 */
ZTEST(core_sync, test_tref_set_invalid_instant)
{
	const uint64_t edge = (uint64_t)INT64_MAX /
			      cfg.radio_ticks_per_system_tick;
	const struct rstx_core_event *e;

	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() + edge + 1u) < 0,
		     "an instant no radio difference carries must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE, "tref set status %d",
		      (int)e->tref_set_end.command_status);

	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0, "no tref established");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET,
		      "rejected set must not establish a TREF");
}

/*
 * The invalid-instant rule on the general conversion path: a port that
 * declares no integer radio-per-system-tick ratio makes Core convert
 * through the two frequencies instead, and what bounds a SystemInstant
 * there is the product of the system-tick distance and the radio
 * frequency, which has to stay inside int64_t before it is divided. One
 * system tick past INT64_MAX / (frequency + 1) is refused rather than
 * wrapped.
 */
ZTEST(core_sync, test_tref_set_beyond_the_product_without_an_exact_ratio)
{
	const uint64_t edge = (uint64_t)INT64_MAX /
			      ((uint64_t)cfg.tick_freq_hz + 1u);
	const struct rstx_core_event *e;

	/* Same platform, but the port declares only its frequencies. */
	b_quotient_port();

	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() + edge + 1u) < 0,
		     "an instant past the product must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE, "tref set status %d",
		      (int)e->tref_set_end.command_status);

	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0, "no tref established");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET,
		      "rejected set must not establish a TREF");

	/* The edge itself is a valid SystemInstant on that path. */
	tref_set_ok(sys_now() + edge);
}

/*
 * The invalid-instant rule at the one input where a SystemInstant
 * difference has no magnitude: exactly half the uint64 range, where the
 * difference is the most negative int64 and negating it is undefined.
 * SystemInstant is bound to uint64, so every bit pattern is a legal
 * argument and this one is a client's to pass; whether the guard
 * rejects it must not depend on what the compiler does with the
 * overflow. Both conversion paths take it, since the pivot exceeds
 * either bound by many orders of magnitude.
 */
ZTEST(core_sync, test_tref_set_at_the_uint64_pivot)
{
	const rstx_system_instant_t pivot = (rstx_system_instant_t)1
					    << 63;
	const struct rstx_core_event *e;

	for (int quotient = 0; quotient < 2; quotient++) {
		if (quotient) {
			b_quotient_port();
		}

		rec_clear();
		zassert_true(rstx_core_tref_set(&b_core,
						sys_now() + pivot) < 0,
			     "the pivot instant must be refused");
		e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
		zassert_equal(e->tref_set_end.command_status,
			      RSTX_CORE_ERROR_INVALID_VALUE,
			      "tref set status %d",
			      (int)e->tref_set_end.command_status);

		rec_clear();
		zassert_true(rstx_core_tref_get(&b_core) < 0,
			     "no tref established");
		e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
		zassert_equal(e->tref_get_end.command_status,
			      RSTX_CORE_ERROR_TREF_NOT_SET,
			      "rejected set must not establish a TREF");

		/* The instant one tick short of the pivot is just as far
		 * past what a radio difference carries, and just as
		 * refused. */
		rec_clear();
		zassert_true(rstx_core_tref_set(&b_core,
						sys_now() + pivot - 1u) < 0,
			     "one tick short of the pivot must be refused");
		rec_clear();
	}
}

/*
 * A port may declare any nonzero radioTimeFrequency, and 4294967295 Hz
 * is the widest a descriptor field can carry. Absurd for a radio,
 * legal for a descriptor - and the arithmetic above it has to hold
 * there, because nothing bounds the attribute the way the counter
 * width is bounded.
 *
 * Both quotient-path sites that divide by the frequency are driven,
 * since one is not evidence for the other: the Tref_Set bound on what a
 * radio difference carries runs from the command, and the receive
 * window's drift term runs from a slot placed some way into an open
 * timeframe. Neither shipped
 * platform reaches this - both declare 16 MHz - so the port is built
 * here, and the exact-ratio declaration is dropped as well, since the
 * frequency divides nothing on the path that has one.
 */
ZTEST(core_sync, test_the_widest_declarable_frequency_converts)
{
	static const uint8_t payload[] = { 0xAA, 0xBB, 0xCC };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	struct rstx_core_packet *pkt;
	const struct rstx_core_event *e;
	rstx_core_handle_t h;
	rstx_system_instant_t s;

	rstx_sim_config_default(&cfg);
	cfg.tick_freq_hz = UINT32_MAX;
	env_setup();
	b_quotient_port();

	/* The premise: the platform beneath really does declare that
	 * frequency, so the arithmetic below is running on it. */
	zassert_equal(b_core_port.system_time_freq_hz,
		      (uint32_t)(UINT32_MAX / 488u),
		      "the port must carry the configured frequency");

	/* The Tref_Set guard: an instant one tick past what the product
	 * with this frequency carries is still refused rather than
	 * admitted by a divisor that collapsed, and one a few ticks ahead
	 * is still accepted. */
	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() +
					(uint64_t)INT64_MAX /
					((uint64_t)UINT32_MAX + 1u) + 1u) < 0,
		     "a far-future instant must still be refused");
	s = sys_now() + TREF_OFFSET_SYS;
	tref_set_ok(s);

	/* The receive window's drift term is gated on a CONFIRMED
	 * reference, which only a successful synchronization establishes
	 * - so a Tref_Set leaves it unreached, and the sync below is what
	 * opens the second site. */
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 2048), "timeframe");
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");
	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);

	/* And now the receive window's own drift term, which is gated on
	 * a CONFIRMED reference and so was unreachable before that sync:
	 * a further receive slot in the same timeframe sits a whole scan
	 * window past the confirmation, and the term converts that
	 * interval. */
	rec_clear();
	(void)schedule_action_accepted(false, 64, pkt);
}

/*
 * Zero is the one frequency Core refuses. The RAL binds a port
 * declaring zero - it serves every value a descriptor declares and
 * computes with none of them - so the refusal at `rstx_core_init()` is
 * the only one there is, and it is reached through the attribute a
 * bound RAL serves. The system clock is given a rate of its own, so
 * what Core refuses is the radio's and nothing beside it. One tick per
 * second, absurd for a radio and legal for a descriptor, binds under
 * the same port.
 */
ZTEST(core_sync, test_core_refuses_a_ral_whose_tick_rate_is_zero)
{
	static struct rstx_core zero_core;
	static struct rstx_ral zero_ral;
	static struct rstx_core_port zero_core_port;
	const struct rstx_ral_port *port;

	rstx_sim_config_default(&cfg);
	cfg.tick_freq_hz = 0;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node_b, &ether);
	rstx_sim_core_port_init(&zero_core_port, &ether);
	zero_core_port.system_time_freq_hz = 32768u;

	zassert_ok(rstx_ral_init(&zero_ral, port, b_ral_cb, NULL),
		   "the RAL binds a port declaring a tick rate of zero");
	zassert_true(rstx_core_init(&zero_core, &zero_ral, &zero_core_port,
				    core_cb, &rec) < 0,
		     "Core must refuse a RAL whose radioTimeFrequency is zero");

	cfg.tick_freq_hz = 1;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node_b, &ether);
	rstx_sim_core_port_init(&zero_core_port, &ether);
	zero_core_port.system_time_freq_hz = 32768u;
	zassert_ok(rstx_ral_init(&zero_ral, port, b_ral_cb, NULL));
	zassert_ok(rstx_core_init(&zero_core, &zero_ral, &zero_core_port,
				  core_cb, &rec),
		   "one tick per second is a rate and must bind");
}

/*
 * The bound is inclusive of the last instant a signed 64-bit radio time
 * difference carries, in both directions. At 512 radio ticks per system
 * tick that is INT64_MAX / 512 system ticks either side of the instant
 * the command is processed at: on it the instant is valid and TREF
 * lands there, one tick past it is refused. The past side needs no
 * clock that old, since a SystemInstant is any uint64 and the distance
 * is taken modulo 2^64 before its sign is read.
 */
ZTEST(core_sync, test_tref_set_at_the_representable_edge)
{
	const uint64_t ratio = 512;
	const uint64_t edge_sys = (uint64_t)INT64_MAX / ratio;
	const struct rstx_core_event *e;
	rstx_system_instant_t s;

	rstx_sim_config_default(&cfg);
	cfg.radio_ticks_per_system_tick = (uint32_t)ratio;
	env_setup();

	/* Future: one tick past the edge is refused. */
	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() + edge_sys + 1u) <
		     0, "an instant past the edge must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE, "tref set status %d",
		      (int)e->tref_set_end.command_status);
	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0, "no tref established");

	/* On the edge: valid. */
	s = sys_now() + edge_sys;
	tref_set_ok(s);
	zassert_equal(tref_get_ok(), s, "tref get after set");
}

/*
 * Tref_Set issued under a standing schedule establishes the new
 * reference and moves the grid with it, as a synchronization does. A
 * reception queued at TUC 16 of the standing timeframe, behind one
 * already submitted at TUC 0, keeps its TUC and runs on the new grid: a
 * frame the peer sends at that TUC on the NEW grid is received, which
 * it would not be on the old one, the move being many windows wide. The
 * next timeframe then starts where the moved one ends, a timeframe's
 * span after the new reference.
 */
ZTEST(core_sync, test_tref_set_moves_a_standing_schedule)
{
	static const uint8_t payload[] = { 0x51 };
	const uint32_t duration_tu = 64;
	const rstx_system_instant_t shift = 40;
	struct rstx_core_packet *pkt0;
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	rstx_system_instant_t s2;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	uint64_t pta;

	s = b_open_timeframe(duration_tu);
	pkt0 = packet_create_ok();
	pkt = packet_create_ok();
	(void)schedule_action_accepted(false, 16, pkt0);
	h = schedule_action_accepted(false, 16, pkt);

	s2 = s + shift;
	rec_clear();
	zassert_ok(rstx_core_tref_set(&b_core, s2),
		   "tref set under a standing schedule");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(e->tref_set_end.tref, s2, "the event carries the new TREF");
	zassert_equal(tref_get_ok(), s2, "the new TREF is standing");

	/* A Set refused while a reference stands reports none: an
	 * instant no radio difference carries. */
	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core,
					s2 + ((rstx_system_instant_t)1 << 62)) < 0,
		     "an instant no radio difference carries was accepted");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_equal(e->tref_set_end.tref, 0,
		      "a rejected set must not carry a TREF");
	zassert_equal(tref_get_ok(), s2, "TREF unchanged by the rejected set");

	/* The queued reception at TUC 16, on the new grid. */
	pta = (uint64_t)(s2 + 16u) * cfg.radio_ticks_per_system_tick;
	a_tx_raw(true, 16u, payload, sizeof(payload), pta);
	rstx_sim_advance_to(&ether, pta + 5000u);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_handle, h);
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the queued slot did not run on the new grid: status %d",
		      (int)e->schedule_rx_end.command_status);

	/* Fill the moved timeframe and open the next one from it. */
	zassert_ok(rstx_core_schedule_skip(&b_core, duration_tu - 32u, false),
		   "fill");
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, duration_tu),
		   "next timeframe");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.tref,
		      s2 + (rstx_system_instant_t)(duration_tu * TU_SIZE /
						   cfg.radio_ticks_per_system_tick),
		      "the next timeframe does not start where the moved one "
		      "ends");
}

/*
 * A TREF must be established before the first timeframe can be
 * scheduled; without one, the timeframe end event carries
 * ERROR_TREF_NOT_SET (status specified by the Execution Service,
 * precondition by this one).
 */
ZTEST(core_sync, test_schedule_timeframe_requires_tref)
{
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");

	rec_clear();
	zassert_true(rstx_core_schedule_timeframe(&b_core, 100) < 0,
		     "timeframe without TREF must fail");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET,
		      "timeframe end status %d",
		      (int)e->schedule_timeframe_end.command_status);
}

/*
 * TREF anchors TUC 0 of the current timeframe; once the current
 * timeframe is fully allocated, scheduling the next one advances TREF
 * by exactly the previous duration times coreTuSize (1 TU = 1 system
 * tick here), observable through Tref_Get and the timeframe end
 * event. Tolerance one system tick for the radio-to-system
 * conversion.
 */
ZTEST(core_sync, test_tref_advance_on_transition)
{
	rstx_system_instant_t s;
	rstx_system_instant_t advanced;
	const struct rstx_core_event *e;

	s = b_open_timeframe(100);
	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&b_core, 100, false),
		   "skip fills the timeframe");

	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 50),
		   "second timeframe after full allocation");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS, "timeframe end status");
	zassert_within(e->schedule_timeframe_end.tref, s + 100, 1,
		       "TREF advanced by the previous duration");
	/* The recorder slot is reused by later commands. */
	advanced = e->schedule_timeframe_end.tref;

	/* Past the first timeframe's end (radio ~53680) the advanced
	 * TREF is the current one under any transition timing. */
	rstx_sim_advance_to(&ether, 60000);
	zassert_within(tref_get_ok(), s + 100, 1, "tref get after advance");
	zassert_equal(tref_get_ok(), advanced,
		      "tref get matches the timeframe end event");
}

/*
 * Tref_Sync emits exactly one end event; a handle that does not identify a
 * CORE_Schedule_Rx_Command whose lifecycle has closed (unknown handle, RX
 * still open, TX handle open or retired) is rejected with
 * ERROR_INVALID_ACTION.
 *
 * None of those rejections carries a TREF, which tref_sync_expect
 * asserts of every end event whose status is not SUCCESS.
 *
 * The RX handle, once its detection timeout has closed it, is a
 * reception that did not conclude SUCCESS, and Tref_Sync on it is
 * refused ERROR_NOT_SYNCHRONIZABLE with protection off.
 */
ZTEST(core_sync, test_tref_sync_invalid_action)
{
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h_rx;
	rstx_core_handle_t h_tx;
	const struct rstx_core_event *e;

	b_open_timeframe(2048);

	/* Unknown handle. */
	tref_sync_expect(0x0BAD, RSTX_CORE_ERROR_INVALID_ACTION);

	/* RX action whose lifecycle is still open. */
	pkt = packet_create_ok();
	h_rx = schedule_action_accepted(false, 66, pkt);
	tref_sync_expect(h_rx, RSTX_CORE_ERROR_INVALID_ACTION);

	/* Close the RX by detection timeout (nothing on the ether). */
	rec_clear();
	rstx_sim_advance(&ether, 10000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "rx closes with detection timeout");

	/* The failure-closed RX handle is retained but carries no
	 * frame, hence no TUC: ERROR_NOT_SYNCHRONIZABLE - observably
	 * distinct from ERROR_INVALID_ACTION for unknown handles. */
	tref_sync_expect(h_rx, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);

	/* TX handles are never valid for Tref_Sync: neither while the
	 * action is open nor after the handle retires at lifecycle
	 * end. */
	pkt->data_len = 0;
	h_tx = schedule_action_accepted(true, 66, pkt);
	tref_sync_expect(h_tx, RSTX_CORE_ERROR_INVALID_ACTION);

	rec_clear();
	rstx_sim_advance_to(&ether, 45000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(e, "tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "tx end status");
	tref_sync_expect(h_tx, RSTX_CORE_ERROR_INVALID_ACTION);
}

/*
 * A received frame whose Core header announces no TUC (sent as a raw
 * PSDU by a bare RAL node) closes the RX successfully with the payload
 * starting after the header its own Frame Control field announces, but
 * Tref_Sync on its handle is rejected with ERROR_NOT_SYNCHRONIZABLE
 * and the TREF stays unchanged.
 *
 * The error alone does not state the rule: a Core that answered
 * ERROR_NOT_SYNCHRONIZABLE for every reception would pass a test that
 * only offers it the TUC-less frame. What separates the two is the
 * control beside it - test_tref_sync_golden drives this same slot shape
 * with the TUC Present bit set and the sync succeeds - so what the
 * refusal here is about is the announcement and not the reception.
 */
ZTEST(core_sync, test_tref_sync_not_synchronizable)
{
	static const uint8_t payload[] = { 0x11, 0x22 };
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	s = b_open_timeframe(2048);
	pkt = packet_create_ok();
	/* 1024 TU, scheduled with the discovery intent: the frame is
	 * picked up wherever in the slot it lands. */
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw_tfc(false, 0, false, 0, payload, sizeof(payload), 20000);

	rec_clear();
	rstx_sim_advance_to(&ether, 23000);

	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "rx end status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(e->schedule_rx_end.core_packet, pkt,
		      "rx end carries the bound CorePacket");
	zassert_equal(pkt->data_len, sizeof(payload), "payload length");
	zassert_equal(pkt->data[0], 0x11, "payload octet 0");
	zassert_equal(pkt->data[1], 0x22, "payload octet 1");
	zassert_equal((int)(pkt->data - (pkt->pb->psdu)),
		      RSTX_CORE_HDR_SIZE_MIN,
		      "payload begins after the frame control field");

	tref_sync_expect(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	zassert_equal(tref_get_ok(), s, "TREF unchanged by rejected sync");
}

static void probe_tref_sync(struct rstx_core *c,
			    const struct rstx_core_event *event)
{
	probe.ret = rstx_core_tref_sync(
		c, event->schedule_rx_end.command_handle);
	if (probe.ret != 0) {
		return;
	}
	zassert_true(rec.count > 0, "nested Tref_Sync emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id, RSTX_CORE_EVT_TREF_SYNC_END,
		      "nested Tref_Sync emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].tref_sync_end.command_status;
	probe.tref = rec.evt[rec.count - 1].tref_sync_end.tref;
}

/*
 * That an RX handle "remains valid after its lifecycle closes" is
 * measured from the CLOSE, not from the end of the callback that
 * reports it - so the handle a client is handed in the Schedule_Rx end
 * event already names a completed reception, and a Tref_Sync issued
 * from inside that event finds it.
 *
 * That is the moment a synchronizing client actually asks, and it is
 * the only place the two orders differ: from outside the callback, a
 * reception retained before the emission and one retained after it read
 * the same. A Core that retained it afterwards would answer this call
 * with `ERROR_INVALID_ACTION` while every test that syncs after the
 * callback returns passed.
 *
 * Which makes this also where the CAPTURE's availability to the sync is
 * observable: the reception's timestamp is held in the completed
 * command's own state and reached through its handle, and from outside
 * the callback a capture retained before the emission and one retained
 * after it read the same.
 */
ZTEST(core_sync, test_tref_sync_from_rx_end_callback)
{
	static const uint8_t payload[] = { 0x51, 0x52 };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	rstx_system_instant_t exp_sys;

	b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);

	probe_arm(RSTX_CORE_EVT_SCHEDULE_RX_END, probe_tref_sync);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	probe_expect_ran();

	zassert_equal(probe.ret, 0,
		      "Tref_Sync from inside the Schedule_Rx end event was "
		      "refused outright (%d)", probe.ret);
	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "Tref_Sync from inside the end event of its own "
		      "reception answered %d: the completed reception was "
		      "not retained yet", (int)probe.status);

	/* And it is the same TREF the same sync computes afterwards:
	 * t_rx - TUC * coreTuSize, in system time. */
	exp_sys = (tx_at - (uint64_t)tuc * TU_SIZE) /
		  cfg.radio_ticks_per_system_tick;
	zassert_within(probe.tref, exp_sys, 1,
		       "TREF %llu from inside the callback, expected %llu",
		       (unsigned long long)probe.tref,
		       (unsigned long long)exp_sys);
	zassert_equal(rec_count(RSTX_CORE_EVT_SCHEDULE_RX_END), 1,
		      "exactly one rx end event");
	(void)h;
}

/*
 * Golden path. A coarse local TREF plus a long scan RX (discovery);
 * node "a" transmits a PSDU whose Core header carries TUC 7 at radio
 * instant 20000; the RX handle stays valid after lifecycle end (also
 * across scheduling a new entry and deleting the CorePacket), and
 * Tref_Sync sets TREF = t_rx - TUC * coreTuSize, reported in system
 * time within one system tick and effective immediately.
 */
ZTEST(core_sync, test_tref_sync_golden)
{
	static const uint8_t payload[] = { 0xAA, 0xBB, 0xCC };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	rstx_system_instant_t exp_sys;
	rstx_system_instant_t synced;
	const struct rstx_core_event *e;

	b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);

	rec_clear();
	rstx_sim_advance_to(&ether, 23000);

	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(rec_count(RSTX_CORE_EVT_SCHEDULE_RX_END), 1,
		      "exactly one rx end event");
	zassert_equal(e->schedule_rx_end.command_handle, h,
		      "rx end handle correlation");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "rx end status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(e->schedule_rx_end.core_packet, pkt,
		      "rx end carries the bound CorePacket");

	/* Payload after the header both time fields make, inside the
	 * wrapped buffer. */
	zassert_equal(pkt->data_len, sizeof(payload), "payload length");
	zassert_mem_equal(pkt->data, payload, sizeof(payload),
			  "payload octets");
	zassert_equal((int)(pkt->data - (pkt->pb->psdu)),
		      RSTX_CORE_HDR_SIZE_TFC_TUC,
		      "payload begins after the header");
	zassert_true(pkt->data >= pkt->pb->buffer_data &&
		     pkt->data < pkt->pb->buffer_data + pkt->pb->buffer_size,
		     "data inside the wrapped buffer region");

	/* The completed handle survives scheduling a new entry. */
	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&b_core, 100, false),
		   "schedule a new entry");

	/* After lifecycle close the packet may be deleted; t_rx and
	 * TUC live in the retained schedule entry. */
	rec_clear();
	zassert_ok(rstx_core_packet_delete(&b_core, pkt),
		   "delete after rx lifecycle close");

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	exp_sys = (tx_at - (uint64_t)tuc * TU_SIZE) /
		  cfg.radio_ticks_per_system_tick;
	zassert_within(e->tref_sync_end.tref, exp_sys, 1,
		       "TREF = t_rx - TUC * coreTuSize within one system tick");
	synced = e->tref_sync_end.tref;

	/* Effective immediately - the very next command reads the
	 * synced value, not the standing one. */
	zassert_equal(tref_get_ok(), synced, "tref get after sync");
}

/*
 * Receive one frame carrying `tuc` into the timeframe's next scan slot
 * and return the retained handle. The 512 TU slot carries the
 * discovery intent, so the frame is picked up wherever in the slot it
 * lands; `tx_at` must sit inside it.
 */
static rstx_core_handle_t rx_one_tuc(struct rstx_core_packet *pkt,
				     uint32_t tuc, uint64_t tx_at)
{
	static const uint8_t payload[] = { 0x5A };
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	h = schedule_scan_accepted(512, pkt);
	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, tx_at + 3000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception itself succeeds");
	return h;
}

/*
 * A received TUC is a position inside a timeframe, so the positions a
 * timeframe of `duration` TU has are 0 to duration - 1 and a TUC
 * reaching `duration` claims one this node's timeframe does not hold:
 * ERROR_NOT_SYNCHRONIZABLE, TREF untouched. The rule is about a range,
 * so the test stands on both sides of its boundary rather than sampling
 * inside it - the first TUC past the timeframe and the last one in it -
 * and takes an all-ones TUC as well, because that is the shape the
 * field has in a frame this Core did not build (an unaddressed frame
 * carries no source PAN for the membership rule to read, so such frames
 * reach here).
 *
 * The clock starts two million ticks in so that the last TU of the
 * timeframe back-computes to a TREF that is not before the start of
 * time.
 */
ZTEST(core_sync, test_tref_sync_tuc_outside_the_timeframe)
{
	const uint32_t duration_tu = 2048;
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	rstx_sim_advance_to(&ether, 2000000);
	s = b_open_timeframe(duration_tu);
	pkt = packet_create_ok();

	/* One TU past the last position of the timeframe. */
	h = rx_one_tuc(pkt, duration_tu, 2100000);
	tref_sync_expect(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	zassert_equal(tref_get_ok(), s, "TREF unchanged by the boundary TUC");

	/* Every bit set: no timeframe this Core can schedule holds it,
	 * since a timeframe whose span reaches the compute_diff half
	 * window is refused at intake. */
	h = rx_one_tuc(pkt, 0xffffffffu, 2350000);
	tref_sync_expect(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	zassert_equal(tref_get_ok(), s, "TREF unchanged by an all-ones TUC");

	/* The last position that IS inside the timeframe: adopted. */
	h = rx_one_tuc(pkt, duration_tu - 1u, 2600000);
	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_within(e->tref_sync_end.tref,
		       (2600000ull - (uint64_t)(duration_tu - 1u) * TU_SIZE) /
		       cfg.radio_ticks_per_system_tick, 1,
		       "TREF = t_rx - TUC * coreTuSize for the last TU");
}

/*
 * A synchronization from a reception whose timeframe a later one has
 * already been scheduled after applies the reception's correction to the
 * whole grid. The schedule accepts the next timeframe as soon as the
 * current one is fully allocated, with the reception still pending, and
 * every slot of it is placed from the start computed for it then; the
 * reception back-computes the sender's start of its own timeframe, and
 * what it says is how far that lies from where this node put the same
 * timeframe. TUC 7 at radio tick 20000 puts the sender's start at 16584,
 * this node's is its TREF of `s` system ticks of 488. The sync is issued
 * while the first timeframe still runs, so the TREF it reports is that
 * timeframe's start as moved - the sender's, floored into its system
 * tick - and the second timeframe's start, which TREF refers to once it
 * begins, moves by the same distance. The frame's counter 5 is its own
 * timeframe's, so the most recently scheduled one becomes 6.
 */
ZTEST(core_sync, test_a_sync_from_a_left_timeframe_lands_on_the_current_grid)
{
	static const uint8_t payload[] = { 0x42 };
	const uint32_t duration_tu = 2048;
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	rstx_system_instant_t advanced;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int64_t moved;

	s = b_open_timeframe(duration_tu);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);
	/* Allocate the rest, then open the next timeframe while the
	 * reception is still pending. */
	zassert_ok(rstx_core_schedule_skip(&b_core, 1024, false),
		   "skip fills the timeframe");
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, duration_tu),
		   "next timeframe while the receive action is pending");
	advanced = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END)
			   ->schedule_timeframe_end.tref;
	zassert_equal(tref_get_ok(), s,
		      "TREF left the running timeframe before the next began");

	a_tx_raw_tfc(true, 5u, true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the reception itself succeeds");

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	moved = (int64_t)((tx_at - (uint64_t)tuc * TU_SIZE) / TU_SIZE) -
		(int64_t)s;
	zassert_equal(e->tref_sync_end.tref,
		      (rstx_system_instant_t)((int64_t)s + moved),
		      "the reported TREF is not the running timeframe's start "
		      "as the correction moved it");

	rec_clear();
	zassert_ok(rstx_core_config_get(&b_core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER));
	e = rec_last(RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	zassert_equal(e->config_get_end.value, 6u,
		      "the counter adopted is the frame's advanced by the "
		      "timeframes scheduled since");

	/* Once the second timeframe begins, TREF is its start, which the
	 * correction moved with the rest of the grid. */
	rstx_sim_advance_to(&ether,
			    (uint64_t)((int64_t)advanced + moved + 2) *
			    cfg.radio_ticks_per_system_tick);
	zassert_equal(tref_get_ok(),
		      (rstx_system_instant_t)((int64_t)advanced + moved),
		      "the next timeframe's start did not take the correction "
		      "the left timeframe measured");
}

/*
 * TREF is the start of the current timeframe, and a timeframe scheduled
 * while another runs becomes the current one - TREF referring to its
 * start - when it begins and not before. The first timeframe, 100 TU at
 * TREF `s`, is fully allocated by a skip and the second scheduled behind
 * it, whose end event carries the start it will have, a hundred TU on.
 * `CORE_Tref_Get_Command` answers `s` before the first timeframe begins,
 * inside it and a TU before its end, and the second's start a TU after the
 * second begins.
 */
ZTEST(core_sync, test_tref_is_the_start_of_the_running_timeframe)
{
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	rstx_system_instant_t s;
	rstx_system_instant_t next;

	s = b_open_timeframe(100);
	zassert_ok(rstx_core_schedule_skip(&b_core, 100, false),
		   "skip fills the timeframe");
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 50),
		   "second timeframe after full allocation");
	next = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END)
		       ->schedule_timeframe_end.tref;
	zassert_within(next, s + 100, 1,
		       "the second timeframe does not start a hundred TU on");

	zassert_equal(tref_get_ok(), s,
		      "TREF before the first timeframe begins");
	rstx_sim_advance_to(&ether, (uint64_t)(s + 50) * ratio);
	zassert_equal(tref_get_ok(), s, "TREF inside the first timeframe");
	rstx_sim_advance_to(&ether, (uint64_t)(s + 99) * ratio);
	zassert_equal(tref_get_ok(), s,
		      "TREF a TU before the second timeframe begins");
	rstx_sim_advance_to(&ether, (uint64_t)(next + 1) * ratio);
	zassert_equal(tref_get_ok(), next,
		      "TREF a TU after the second timeframe began");
}

/*
 * What a `CORE_Tref_Set_Command` establishes is TREF, the start of the
 * current timeframe, so the grid moves by the difference from that
 * start, a timeframe scheduled behind the current one included. The
 * first timeframe, 100 TU at `s`, is fully allocated and the second
 * scheduled behind it, to start a hundred TU on. A Set at `s` + 5 while
 * the first runs reports that instant and is the TREF read straight
 * after it, and the second timeframe's start moves by the same 5: once
 * it begins, TREF is a hundred and five TU after `s`. A Set measured
 * from the second timeframe's start would have moved the grid back by
 * ninety-five.
 */
ZTEST(core_sync, test_a_set_moves_the_grid_from_the_current_tref)
{
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	rstx_system_instant_t s;
	rstx_system_instant_t next;

	s = b_open_timeframe(100);
	zassert_ok(rstx_core_schedule_skip(&b_core, 100, false),
		   "skip fills the timeframe");
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 50),
		   "second timeframe after full allocation");
	next = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END)
		       ->schedule_timeframe_end.tref;
	rstx_sim_advance_to(&ether, (uint64_t)(s + 20) * ratio);
	zassert_equal(tref_get_ok(), s, "TREF inside the first timeframe");

	tref_set_ok(s + 5u);
	zassert_equal(tref_get_ok(), s + 5u, "the new TREF is not standing");
	rstx_sim_advance_to(&ether, (uint64_t)(next + 5u + 1u) * ratio);
	zassert_equal(tref_get_ok(), next + 5u,
		      "the second timeframe did not move with the Set");
}

/*
 * Tref_Set wakes a RAL in SLEEP before it samples the correspondence
 * pair, and the reference it establishes is the one it would have on an
 * awake RAL. The RAL is IDLE afterwards, which is what says the wake
 * was Core's.
 */
ZTEST(core_sync, test_a_sleeping_ral_is_woken_for_the_reference)
{
	rec_clear();
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	zassert_false(node_b.radio_awake, "the radio did not go to sleep");

	tref_set_ok(sys_now() + TREF_OFFSET_SYS);
	zassert_true(node_b.radio_awake,
		     "Tref_Set established a reference without waking the RAL");
}

/*
 * Tref_Set on a RAL that refuses the wake. The command still closes its
 * lifecycle with exactly one end event - ERROR_INVALID_VALUE, the same
 * vocabulary gap the sync direction has - the tref field stays absent,
 * and no TREF is established; the same command succeeds once the wake
 * is answered.
 */
ZTEST(core_sync, test_tref_set_radio_unavailable)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	rstx_sim_node_set_fail_wakes(&node_b, RSTX_SIM_FAIL_ARMS_ALWAYS);

	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() + TREF_OFFSET_SYS) < 0,
		     "tref set on a RAL refusing the wake must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE,
		      "refused-wake status %d",
		      (int)e->tref_set_end.command_status);
	zassert_equal(e->tref_set_end.tref, 0,
		      "a rejected set must not carry a TREF");

	/* No TREF was established by the refusal... */
	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0, "tref get succeeded");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET, "tref get status");

	/* ...and the same command works once the wake is answered. */
	rstx_sim_node_set_fail_wakes(&node_b, 0);
	tref_set_ok(sys_now() + TREF_OFFSET_SYS);
}

/*
 * Tref_Sync's refused-wake arm, the second ERROR_INVALID_VALUE producer.
 * A reception retained while the radio was awake does not synchronize
 * while the RAL, slept, refuses the wake Core issues for the
 * correspondence pair, and the same handle synchronizes once the wake is
 * answered, because the refusal consumed nothing.
 */
ZTEST(core_sync, test_tref_sync_radio_unavailable)
{
	static const uint8_t payload[] = { 0x2B };
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	s = b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, 7, payload, sizeof(payload), 20000);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");

	rec_clear();
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	rstx_sim_node_set_fail_wakes(&node_b, RSTX_SIM_FAIL_ARMS_ALWAYS);

	tref_sync_expect(h, RSTX_CORE_ERROR_INVALID_VALUE);
	rstx_sim_node_set_fail_wakes(&node_b, 0);
	zassert_equal(tref_get_ok(), s, "TREF unchanged by rejected sync");

	tref_sync_expect(h, RSTX_CORE_SUCCESS);
}

/*
 * Completed RX handles stay valid through the expired retention ring
 * (coreExpiredScheduleCapacity = 2) and are evicted oldest-first: of
 * three completed receive actions the oldest handle is invalid, the
 * two most recent still synchronize.
 */
ZTEST(core_sync, test_expired_ring_eviction)
{
	struct rstx_core_packet *pkt[3];
	rstx_core_handle_t h[3];
	const struct rstx_core_event *e;
	rstx_system_instant_t exp_sys;

	zassert_equal(CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY, 2,
		      "test assumes the default expired capacity");

	b_open_timeframe(2048);
	for (int i = 0; i < 3; i++) {
		pkt[i] = packet_create_ok();
		/* Three consecutive 400 TU discovery slots: each frame
		 * is picked up wherever in its slot it lands. */
		h[i] = schedule_scan_accepted(400, pkt[i]);
	}

	/* One frame into each slot span (slot k spans
	 * [tref + k * 195200, +195200) radio ticks, tref ~ 4880). */
	rec_clear();
	a_tx_raw(true, 1, (const uint8_t[]){ 0x01 }, 1, 30000);
	rstx_sim_advance_to(&ether, 40000);
	a_tx_raw(true, 2, (const uint8_t[]){ 0x02 }, 1, 230000);
	rstx_sim_advance_to(&ether, 240000);
	a_tx_raw(true, 3, (const uint8_t[]){ 0x03 }, 1, 430000);
	rstx_sim_advance_to(&ether, 445000);

	zassert_equal(rec_count(RSTX_CORE_EVT_SCHEDULE_RX_END), 3,
		      "three rx end events");
	for (unsigned int i = 0; i < rec.count; i++) {
		if (rec.evt[i].id == RSTX_CORE_EVT_SCHEDULE_RX_END) {
			zassert_equal(rec.evt[i].schedule_rx_end.command_status,
				      RSTX_CORE_SUCCESS, "rx %u succeeded", i);
		}
	}

	/* Oldest completed action evicted beyond the retention
	 * capacity of 2. */
	tref_sync_expect(h[0], RSTX_CORE_ERROR_INVALID_ACTION);

	e = tref_sync_expect(h[1], RSTX_CORE_SUCCESS);
	exp_sys = (230000ull - 2ull * TU_SIZE) / cfg.radio_ticks_per_system_tick;
	zassert_within(e->tref_sync_end.tref, exp_sys, 1, "sync to rx 1");

	e = tref_sync_expect(h[2], RSTX_CORE_SUCCESS);
	exp_sys = (430000ull - 3ull * TU_SIZE) / cfg.radio_ticks_per_system_tick;
	zassert_within(e->tref_sync_end.tref, exp_sys, 1, "sync to rx 2");
}

/* Listen at RAL level on node "a" and return the PTA of the frame it
 * receives; the guarded window makes the reception fail loudly rather
 * than silently pick up a different frame. expect_pta and the returned
 * PTA are RalInstants (masked to the tick counter width); until_abs is
 * the unmasked virtual instant to run the simulation to, which is a
 * separate quantity once the counter has wrapped. */
static uint64_t a_rx_pta_until(uint64_t expect_pta, uint64_t guard,
			       uint64_t until_abs)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_rx_params rxp;
	const struct rstx_ral_event *e = NULL;

	pb = a_make_buffer();

	/* Declared at the buffer's whole PSDU room, the largest PSDU the
	 * reception may deliver. */
	pb->psdu_length = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
	memset(&rxp, 0, sizeof(rxp));
	rxp.packet = pb;
	rxp.rx_min_at = expect_pta - guard;
	rxp.rx_max_at = expect_pta + guard;
	arec.count = 0;
	zassert_ok(rstx_ral_rx_schedule(&a_ral, &rxp), "a rx schedule");

	rstx_sim_advance_to(&ether, until_abs);
	for (unsigned int i = 0; i < arec.count; i++) {
		if (arec.evt[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			e = &arec.evt[i];
			break;
		}
	}
	zassert_not_null(e, "a rx end event");
	zassert_equal(e->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "a rx status %d (nothing arrived in the window)",
		      (int)e->rx_schedule_end.command_status);
	a_last_pb = pb;
	return e->rx_schedule_end.t_rx;
}

/* The timeframe counter the frame a_rx_pta_until() last received
 * carries in its Core header. */
static uint64_t a_last_tfc(void)
{
	const uint8_t *psdu = a_last_pb->psdu;
	uint64_t tfc = 0u;

	for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
		tfc |= (uint64_t)psdu[RSTX_CORE_HDR_TFC_OFF + i] << (8u * i);
	}
	return tfc;
}

/* The same listen where masked and unmasked instants coincide. */
static uint64_t a_rx_pta(uint64_t expect_pta, uint64_t guard)
{
	return a_rx_pta_until(expect_pta, guard, expect_pta + guard + 20000);
}

/*
 * Tref_Set treats the SystemInstant as the START of its system tick,
 * so the radio anchor is the tick boundary rather than the instant
 * the pair happened to be sampled at - which is the accuracy bound
 * the specification states. The difference only exists off a
 * boundary, which is where this test samples: the slot that TREF
 * anchors then lands on the system grid instead of the sampling
 * phase, which is what lets two nodes agree on a slot they both
 * derived from system time.
 *
 * The same assertion read the other way round: what the reference
 * becomes is the CAPTURED RADIO TIME corresponding to the instant,
 * not the instant re-echoed. A Core that stored the system value and
 * handed it back would satisfy a read of it and would put this slot
 * somewhere else on air, which is what the air instant below
 * measures.
 */
ZTEST(core_sync, test_tref_set_anchors_at_the_system_tick_boundary)
{
	const uint64_t phase = 137; /* mid-tick: 137 of 488 radio ticks */
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;

	rstx_sim_advance_to(&ether, 10 * TU_SIZE + phase);
	zassert_true(rstx_sim_now(&ether) % cfg.radio_ticks_per_system_tick != 0,
		     "the test must sample away from a tick boundary");

	s = sys_now() + 40;
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");
	tref_set_ok(s);
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 100), "timeframe");

	pkt = packet_create_ok();
	pkt->data[0] = 0x5A;
	pkt->data_len = 1;
	(void)schedule_action_accepted(true, 100, pkt);

	/* Slot 0 starts at TREF, and TREF is the boundary of system tick
	 * s - not that boundary plus the sampling phase. */
	zassert_equal(a_rx_pta((uint64_t)s * cfg.radio_ticks_per_system_tick,
			       2000),
		      (uint64_t)s * cfg.radio_ticks_per_system_tick,
		      "TREF anchored at the sampling instant, not at the "
		      "system tick boundary");
}

/*
 * On the conversion path a port that declares no integer ratio takes -
 * the one hardware runs, since the nRF52 port declares only the two
 * frequencies - the TREF a transition reports in its end event stays
 * within a tick of the instant its radio TREF names, however many
 * timeframes the grid has run. The simulator's system frequency is the
 * truncated 32786 Hz, so the quotient the two declared frequencies give
 * is 28 ppm off the clocks' real ratio - the shape two crystals have -
 * and nineteen advances of 6000 TU put the nominal quotient's sum more
 * than three ticks from that instant, where a pair sampled at each
 * transition keeps the report on it. The radio TREF's instant is read
 * off the ether, from the transmission a slot at the last timeframe's
 * start puts on air.
 */
ZTEST(core_sync, test_tref_advance_follows_the_clocks_without_an_exact_ratio)
{
	const uint32_t tu = TU_SIZE;
	const uint32_t dur = 6000;
	const unsigned int frames = 20;
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	rstx_system_instant_t s;
	rstx_system_instant_t reported;
	rstx_system_instant_t nominal;
	struct rstx_core_packet *pkt;
	uint64_t at;

	b_quotient_port();
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE, tu),
		   "tu size set");
	s = sys_now() + TREF_OFFSET_SYS;
	tref_set_ok(s);

	for (unsigned int i = 0; i < frames; i++) {
		/* Paced: a timeframe start counts against the capacity
		 * until its interval has ended, so each timeframe is
		 * opened halfway through the one before it, which leaves
		 * the last one's start ahead of the clock. */
		if (i > 0) {
			rstx_sim_advance_to(&ether,
					    (uint64_t)s * ratio +
					    (uint64_t)(2u * i - 1u) * dur * tu /
					    2u);
		}
		rec_clear(); /* the recorder holds one command's events */
		zassert_ok(rstx_core_schedule_timeframe(&b_core, dur),
			   "timeframe %u", i);
		if (i + 1u < frames) {
			zassert_ok(rstx_core_schedule_skip(&b_core, dur, false),
				   "skip fills timeframe %u", i);
		}
	}
	/* The TREF the last transition reports, the one its timeframe
	 * starts at. */
	reported = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END)
			   ->schedule_timeframe_end.tref;
	nominal = s + quotient_sys((uint64_t)(frames - 1) * dur * tu);

	rec_clear();
	pkt = packet_create_ok();
	pkt->data[0] = 0x5A;
	pkt->data_len = 1;
	rec_clear();
	(void)schedule_action_accepted(true, 8, pkt);
	at = (uint64_t)reported * ratio;
	rstx_sim_advance_to(&ether, at + 4u * ratio);
	zassert_true(node_b.last_tx_pta + ratio >= at &&
		     node_b.last_tx_pta < at + 2u * ratio,
		     "TREF was reported at tick %llu, and its radio instant "
		     "is at radio tick %llu",
		     (unsigned long long)reported,
		     (unsigned long long)node_b.last_tx_pta);
	zassert_true(nominal + 3u <= node_b.last_tx_pta / ratio ||
		     nominal >= node_b.last_tx_pta / ratio + 3u,
		     "the run must separate the nominal quotient's sum from "
		     "the clocks, or this test asserts nothing");
}

/*
 * A transition whose pair the RAL cannot give - the RAL is in SLEEP and
 * refuses the wake the pair needs - still succeeds, and advances the
 * system time TREF by the span converted at the nominal ratio from the
 * TREF the previous timeframe held. On the frequency quotient, over a
 * span long enough that the nominal conversion and the clocks disagree
 * by more than a tick, the report is the nominal one.
 */
ZTEST(core_sync, test_a_transition_the_ral_will_not_wake_for_advances_at_the_nominal_ratio)
{
	const uint32_t tu = TU_SIZE;
	const uint32_t dur = 60000;
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	const uint64_t span = (uint64_t)dur * tu;
	rstx_system_instant_t s;
	const struct rstx_core_event *e;

	b_quotient_port();
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE, tu),
		   "tu size set");
	s = sys_now() + TREF_OFFSET_SYS;
	tref_set_ok(s);
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, dur), "first");
	zassert_ok(rstx_core_schedule_skip(&b_core, dur, false), "filled");
	zassert_true(quotient_sys(span) + 2u <= span / ratio,
		     "the span must separate the nominal conversion from "
		     "the clocks, or this test asserts nothing");

	rstx_sim_advance_to(&ether, (uint64_t)s * ratio + span / 2u);
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	rstx_sim_node_set_fail_wakes(&node_b, RSTX_SIM_FAIL_ARMS_ALWAYS);
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 3), "second");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(e->schedule_timeframe_end.tref, s + quotient_sys(span),
		      "a transition with no pair reported %llu, not the "
		      "nominal advance",
		      (unsigned long long)e->schedule_timeframe_end.tref);
	rstx_sim_node_set_fail_wakes(&node_b, 0);
}

/*
 * The nominal advance a transition takes where the RAL will not wake for
 * its pair is exact at every span a 64-bit counter carries. Across a
 * timeframe of 2^24 - 1 TU of 2^32 - 1 radio ticks on the frequency
 * quotient, the 72057589726183425 ticks times the 32786 Hz system
 * frequency do not fit 64 bits, so the conversion is split before it is
 * scaled: the advance is 72057589726183425 * 32786 / 16000000 floored,
 * 147655008547665 system ticks, where the product taken modulo 2^64
 * would give 81055957989. The span is chosen so that the floor's
 * fraction, 0.61, is above one half: the pair a transition that wakes
 * the RAL samples reports the NEAREST tick, one later, so the assertion
 * holds only where the refused-wake arm is the one that ran.
 */
ZTEST(core_sync, test_a_transition_the_ral_will_not_wake_for_advances_exactly_past_64_bit_products)
{
	const uint32_t dur = (1u << 24) - 1u;
	const uint64_t span = (uint64_t)UINT32_MAX * dur;
	const struct rstx_core_event *e;
	rstx_system_instant_t s;

	b_quotient_port();
	zassert_true(span > UINT64_MAX / b_core_port.system_time_freq_hz,
		     "the span must overflow an unsplit product, or this "
		     "test asserts nothing");
	zassert_true(2u * ((span % cfg.tick_freq_hz) *
			   b_core_port.system_time_freq_hz % cfg.tick_freq_hz) >
		     cfg.tick_freq_hz,
		     "the floor's fraction must be above one half, so the "
		     "nearest tick a pair reports is a later one, or this "
		     "test cannot tell the two arms apart");
	s = b_open_timeframe_tu(UINT32_MAX, dur);
	zassert_ok(rstx_core_schedule_skip(&b_core, dur, false),
		   "the skip that fills the timeframe");
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	rstx_sim_node_set_fail_wakes(&node_b, RSTX_SIM_FAIL_ARMS_ALWAYS);
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 1),
		   "the timeframe after it");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(e->schedule_timeframe_end.tref, s + 147655008547665ull,
		      "a transition with no pair advanced TREF by %llu system "
		      "ticks, not the nominal 147655008547665",
		      (unsigned long long)(e->schedule_timeframe_end.tref - s));
	rstx_sim_node_set_fail_wakes(&node_b, 0);
}

/*
 * Where the binding declares an integer ratio, the TREF a transition
 * reports is the system tick that contains the radio TREF it advanced
 * to - here the exact elapsed radio time floored, because the reference
 * was set on a tick boundary. A TREF advanced by each timeframe's span
 * rounded on its own would fall behind it without bound, and this
 * configuration makes that visible: 3 TU of 500 ticks is 1500 radio
 * ticks and no whole number of 488-tick system ticks, so after 20
 * timeframes the two answers differ by a tick.
 */
ZTEST(core_sync, test_tref_advance_reports_the_tick_containing_the_radio_tref)
{
	const uint32_t tu = 500;
	const uint32_t dur = 3;
	const unsigned int frames = 20;
	rstx_system_instant_t s = sys_now() + TREF_OFFSET_SYS;
	rstx_system_instant_t expected;

	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE, tu),
		   "tu size set");
	tref_set_ok(s);

	for (unsigned int i = 0; i < frames; i++) {
		/* Paced: the clock passes each timeframe before the next
		 * is opened. */
		if (i > 0) {
			rstx_sim_advance_to(&ether,
					    (uint64_t)s *
					    cfg.radio_ticks_per_system_tick +
					    (uint64_t)i * dur * tu);
		}
		rec_clear(); /* the recorder holds one command's events */
		zassert_ok(rstx_core_schedule_timeframe(&b_core, dur),
			   "timeframe %u", i);
		zassert_ok(rstx_core_schedule_skip(&b_core, dur, false),
			   "skip fills timeframe %u", i);
	}

	/* TREF has advanced by (frames - 1) whole timeframes: the last
	 * command opened the frame whose TREF it reported. */
	expected = s + (rstx_system_instant_t)
		((uint64_t)(frames - 1) * dur * tu /
		 cfg.radio_ticks_per_system_tick);
	zassert_equal(tref_get_ok(), expected,
		      "TREF must be the tick containing the elapsed radio "
		      "time, not the sum of per-timeframe roundings");
}

/*
 * A TREF adopted from a reception takes effect immediately, so the
 * slots already queued against the superseded TREF are re-anchored
 * onto the adopted grid - that is what makes a follower's first flood
 * land in the network's slots rather than in its own. The slot already
 * submitted to the RAL keeps its old target, which is why the test
 * queues a third action behind it.
 *
 * That third action is also the receive-submission rule's own
 * antecedent: it is a reception queued behind a RAL command that has
 * not closed, so a Core that submitted every reception at intake would
 * put it on the radio while the first is still running - which the RAL
 * refuses, and the queued slot then never reaches the air.
 */
ZTEST(core_sync, test_tref_sync_retargets_queued_slots)
{
	static const uint8_t payload[] = { 0x5C };
	const uint64_t tx_at = 30000;
	const uint32_t tuc = 1;
	const uint32_t scan_tu = 400;   /* 195200 ticks: a discovery slot */
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_rx2;
	struct rstx_core_packet *pkt_tx;
	rstx_core_handle_t h;
	uint64_t synced_radio;
	const struct rstx_core_event *e;

	(void)b_open_timeframe(2048);

	pkt_rx = packet_create_ok();
	h = schedule_scan_accepted(scan_tu, pkt_rx);
	/* A second RX takes the RAL as soon as the first concludes, so
	 * the transmission below is still queued when TREF moves. */
	pkt_rx2 = packet_create_ok();
	(void)schedule_scan_accepted(scan_tu, pkt_rx2);
	pkt_tx = packet_create_ok();
	pkt_tx->data[0] = 0xA5;
	pkt_tx->data_len = 1;
	(void)schedule_action_accepted(true, 100, pkt_tx);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 33000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "discovery reception");

	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);

	/* The adopted grid: TREF = t_rx - TUC * coreTuSize, and the
	 * queued transmission sits at its own TUC on that grid. */
	synced_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	zassert_equal(a_rx_pta(synced_radio + 2ull * scan_tu * TU_SIZE, 2000),
		      synced_radio + 2ull * scan_tu * TU_SIZE,
		      "queued slot still targets the superseded TREF");
}

static void probe_schedule_tx(struct rstx_core *c,
			      const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	probe.ret = rstx_core_schedule_tx(c, probe.tu, probe.pkt, NULL);
}

/*
 * The new TREF takes effect immediately, and immediately means before
 * the end event that carries it - so a slot scheduled from inside that
 * callback is placed on the ADOPTED grid, not on the superseded one.
 * This is the ordinary shape of a follower: a reception re-anchors the
 * grid, and the very next thing the node does is fill the schedule
 * against it. Only a client commanding from inside the event can see the
 * order, and it sees it as a transmission a whole correction off
 * frequency-wise - here about 24.6 kticks, which no receive window
 * around the correct instant would contain.
 */
ZTEST(core_sync, test_schedule_from_tref_sync_callback)
{
	static const uint8_t payload[] = { 0x71 };
	const uint64_t tx_at = 30000;
	const uint32_t tuc = 1;
	const uint32_t scan_tu = 400;   /* 195200 ticks: a discovery slot */
	const uint32_t slot_tu = 100;
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_tx;
	rstx_core_handle_t h;
	uint64_t synced_radio;
	const struct rstx_core_event *e;

	(void)b_open_timeframe(2048);

	pkt_rx = packet_create_ok();
	h = schedule_scan_accepted(scan_tu, pkt_rx);

	pkt_tx = packet_create_ok();
	pkt_tx->data[0] = 0x71;
	pkt_tx->data_len = 1;

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 33000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "discovery reception");

	/* The transmission is scheduled from inside the sync's end event. */
	probe.pkt = pkt_tx;
	probe.tu = slot_tu;
	probe_arm(RSTX_CORE_EVT_TREF_SYNC_END, probe_schedule_tx);
	rec_clear();
	zassert_ok(rstx_core_tref_sync(&b_core, h), "tref sync failed");
	probe_expect_ran();
	zassert_ok(probe.ret,
		   "the slot scheduled from inside TrefSyncEnd was rejected "
		   "(ret %d)", probe.ret);

	/* TREF = t_rx - TUC * coreTuSize, and the slot sits at the first
	 * unallocated TU of the timeframe on THAT grid. */
	synced_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	zassert_equal(a_rx_pta(synced_radio + (uint64_t)scan_tu * TU_SIZE, 2000),
		      synced_radio + (uint64_t)scan_tu * TU_SIZE,
		      "the slot was placed on the superseded TREF: the grid "
		      "had not moved yet at the event announcing it had");
}

/*
 * The reported TREF is the system tick that CONTAINS it, not the nearest
 * one. TREF
 * lands inside a tick whenever coreTuSize and t_rx do not divide the
 * ratio, and the containing tick is the one a slot derived from system
 * time falls in; rounding to the nearest would put TREF a whole tick
 * ahead of the grid it anchors. Here t_rx - TUC * coreTuSize is
 * 16584 = 33 * 488 + 480, a remainder past half a tick, so the two
 * readings disagree.
 */
ZTEST(core_sync, test_tref_sync_floors_to_the_containing_system_tick)
{
	static const uint8_t payload[] = { 0xAA, 0xBB };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	const uint64_t tref_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	zassert_true(tref_radio % cfg.radio_ticks_per_system_tick >
		     cfg.radio_ticks_per_system_tick / 2,
		     "TREF must sit past the middle of its system tick");

	b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);

	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_equal(e->tref_sync_end.tref,
		      tref_radio / cfg.radio_ticks_per_system_tick,
		      "TREF must be reported in the system tick that "
		      "contains it, not in the nearest one");
}

/*
 * The advance after a synchronization inside a system tick reports the
 * tick that contains the advanced radio TREF, so the TREF's position
 * inside its own tick is kept rather than discarded. Here the adopted
 * TREF sits 396 radio ticks into its tick and the timeframe it opens
 * spans 2048 TU of 500 ticks, whose own remainder is 176: the two pass
 * a tick boundary together, so the tick reported after the next advance
 * is one later than the adopted TREF's tick and the span's whole ticks
 * would give.
 */
ZTEST(core_sync, test_an_advance_after_a_mid_tick_sync_reports_the_containing_tick)
{
	static const uint8_t payload[] = { 0xAA, 0xBB };
	const uint32_t tu = 500;
	const uint32_t dur = 2048;
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	const uint64_t ratio = cfg.radio_ticks_per_system_tick;
	const uint64_t tref_radio = tx_at - (uint64_t)tuc * tu;
	const uint64_t span = (uint64_t)dur * tu;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	zassert_true(tref_radio % ratio + span % ratio >= ratio,
		     "the phase and the span's remainder must reach the next "
		     "tick, or this test cannot tell a kept position from a "
		     "discarded one");

	(void)b_open_timeframe_tu(tu, dur);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);
	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");
	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_equal(e->tref_sync_end.tref, tref_radio / ratio);

	/* Fill the adopted timeframe and open the next once it has
	 * passed. */
	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&b_core, 1024, false));
	rstx_sim_advance_to(&ether, tref_radio + span + 10u);
	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 3));
	zassert_equal(tref_get_ok(),
		      (rstx_system_instant_t)((tref_radio + span) / ratio),
		      "the advance after a mid-tick sync lost the TREF's "
		      "position inside its tick");
}

/*
 * The system tick boundary that anchors Tref_Set is computed in the
 * unmasked system-time domain,
 * mask(sys_now * ratio). The radio counter wraps and the system clock
 * does not, so after each wrap the phase of the radio counter within a
 * system tick has moved by 2^width mod ratio (264 ticks here): a
 * boundary taken as radio_now - radio_now % ratio drifts a little
 * further from the system grid with every wrap, and two nodes that
 * wrapped a different number of times stop agreeing on a slot they
 * both derived from system time. The transmission at TUC 0 lands on
 * mask(TREF * ratio) whatever the counter has done.
 */
ZTEST(core_sync, test_tref_set_anchors_across_a_counter_wrap)
{
	const uint64_t mask = ((uint64_t)1 << 24) - 1u;
	const uint64_t start = ((uint64_t)1 << 24) + 5000;
	struct rstx_core_packet *pkt;
	rstx_system_instant_t s;
	uint64_t pta_abs;

	/* A 24-bit counter wraps within a simulated second. */
	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 24;
	env_setup();
	zassert_true(((mask + 1u) % cfg.radio_ticks_per_system_tick) != 0,
		     "the wrap period must not be a whole number of system "
		     "ticks, or the two domains cannot disagree");

	rstx_sim_advance_to(&ether, start);
	zassert_true(rstx_sim_now(&ether) > mask, "the counter must wrap");
	zassert_true(rstx_sim_now(&ether) % cfg.radio_ticks_per_system_tick != 0,
		     "the test must sample away from a tick boundary");

	s = sys_now() + 40;
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");
	tref_set_ok(s);
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 100), "timeframe");

	pkt = packet_create_ok();
	pkt->data[0] = 0x5A;
	pkt->data_len = 1;
	(void)schedule_action_accepted(true, 100, pkt);

	pta_abs = (uint64_t)s * cfg.radio_ticks_per_system_tick;
	zassert_equal(a_rx_pta_until(pta_abs & mask, 2000, pta_abs + 22000),
		      pta_abs & mask,
		      "slot 0 left the system grid by the wrap phase of the "
		      "radio counter");
}

/*
 * The TREF advance on the conversion path a port without an exact
 * ratio takes. The advance is a radio-tick span converted by the
 * frequency quotient, so the system time it reports moves by
 * span * SYSTEM_TIME_FREQUENCY / radioTimeFrequency; the quotient
 * inverted would move TREF by the ratio squared and the timeframe
 * grid would leave the system clock behind on the first transition.
 */
ZTEST(core_sync, test_tref_advance_on_transition_without_an_exact_ratio)
{
	const uint32_t dur = 100;
	const uint64_t ticks = (uint64_t)dur * TU_SIZE;
	rstx_system_instant_t s;
	const struct rstx_core_event *e;

	b_quotient_port();
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");
	s = sys_now() + TREF_OFFSET_SYS;
	tref_set_ok(s);

	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, dur),
		   "first timeframe");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS, "first timeframe status");
	zassert_equal(e->schedule_timeframe_end.tref, s,
		      "the first timeframe reports the TREF that was set");

	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&b_core, dur, false),
		   "skip fills the timeframe");

	rec_clear();
	zassert_ok(rstx_core_schedule_timeframe(&b_core, 50),
		   "second timeframe after full allocation");
	e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS, "second timeframe status");
	zassert_within(e->schedule_timeframe_end.tref, s + quotient_sys(ticks),
		       1, "TREF advanced by the previous duration converted "
		       "through the frequency quotient");
}

/*
 * Tref_Sync on the conversion path a port without an exact ratio
 * takes. TREF is back-computed in radio time as t_rx -
 * TUC * coreTuSize and the end event reports it as a SystemInstant,
 * which on this path means converted by the frequency quotient rather
 * than divided by a ratio. A radio-tick count reported as system time
 * would be off by the ratio and every slot the upper layer derives
 * from the reported TREF would miss.
 */
ZTEST(core_sync, test_tref_sync_golden_without_an_exact_ratio)
{
	static const uint8_t payload[] = { 0xAA, 0xBB, 0xCC };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 7;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	b_quotient_port();
	b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);

	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_within(e->tref_sync_end.tref,
		       quotient_sys(tx_at - (uint64_t)tuc * TU_SIZE), 1,
		       "TREF = t_rx - TUC * coreTuSize in system time within "
		       "one system tick");

	/* Effective immediately. */
	zassert_equal(tref_get_ok(), e->tref_sync_end.tref,
		      "tref get after sync");
}

/*
 * A TREF advance across a timeframe of 2^24 TU of 2^32 - 1 radio ticks
 * each - the widest `coreTuSize`, 7.2e16 ticks and so far past 2^32 -
 * reports exactly the system time the pair sampled at the transition
 * puts the advanced TREF at, on both conversion paths, at the 64-bit
 * counter both ports declare. On the frequency quotient the interval
 * times the system frequency does not fit 64 bits, so the extrapolation
 * is exact only if it is split before it is scaled. The expected values
 * are written out: 72057594021150720 / 488 floored on the exact path,
 * and 72057594021150720 * 32786 / 16000000 on the quotient, whose
 * nearest tick is its floor here because the fraction the pair's own
 * interval adds leaves it below one half.
 */
ZTEST(core_sync, test_tref_advances_exactly_past_64_bit_products)
{
	const uint32_t tu = UINT32_MAX;
	const uint32_t dur = 1u << 24;
	const struct rstx_core_event *e;
	rstx_system_instant_t s;

	zassert_equal(cfg.tick_counter_width, 64u,
		      "the default platform is not the ports' width");

	for (int quotient = 0; quotient < 2; quotient++) {
		const rstx_system_instant_t moved =
			quotient ? 147655017348590ull : 147659004141702ull;

		if (quotient) {
			env_setup();
			b_quotient_port();
		}
		s = b_open_timeframe_tu(tu, dur);
		rec_clear();
		zassert_ok(rstx_core_schedule_skip(&b_core, dur, false),
			   "the skip that fills the timeframe");
		rec_clear();
		zassert_ok(rstx_core_schedule_timeframe(&b_core, 1),
			   "the timeframe after it");
		e = rec_only(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
		zassert_equal(e->schedule_timeframe_end.command_status,
			      RSTX_CORE_SUCCESS);
		zassert_equal(e->schedule_timeframe_end.tref, s + moved,
			      "path %d advanced TREF by %llu system ticks, "
			      "not %llu", quotient,
			      (unsigned long long)(e->schedule_timeframe_end
							   .tref - s),
			      (unsigned long long)moved);
	}
}

/*
 * On the frequency quotient, a synchronization from a frame carrying
 * TUC 2^20 in a timeframe of 2^32 - 1 tick TU back-computes a TREF
 * 4.5e15 radio ticks behind the pair Core samples, and converts that
 * interval to the system time tick nearest the extrapolation. The
 * interval times the system frequency is past 64 bits, so the
 * conversion is split at the divisor before it is scaled. The pair is
 * (47, 23000) and TREF lies (2^20 * (2^32 - 1) + 3000) radio ticks
 * behind it: 9228438584293 system ticks at 32786 / 16000000, rounded to
 * nearest, written out.
 */
ZTEST(core_sync, test_a_sync_converts_an_interval_past_64_bit_products)
{
	static const uint8_t payload[] = { 0xAA, 0xBB, 0xCC };
	const uint64_t tx_at = 20000;
	const uint32_t tuc = 1u << 20;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	b_quotient_port();
	(void)b_open_timeframe_tu(UINT32_MAX, 1u << 24);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");
	zassert_equal(sys_now(), 47u, "the pair's system half moved");

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_equal(e->tref_sync_end.tref,
		      (rstx_system_instant_t)47u - 9228438584293ull,
		      "TREF is not the nearest system tick to the "
		      "extrapolation");
}

/*
 * A timeframe is active until its TU interval has ended, and on the
 * frequency quotient the end is taken in system time by converting the
 * timeframe's span. A timeframe of 2^24 TU of 2^32 - 1 ticks spans
 * 7.2e16 radio ticks, whose product with the system frequency is past 64
 * bits, so the conversion is split before it is scaled. A write of
 * `coreTuSize` is refused at the timeframe's start and still refused
 * 1e14 system ticks later, short of the 1.47e14 the span converts to -
 * where a product taken modulo 2^64 would already have let it through,
 * at about 8.1e10 - and accepted once the whole interval has passed.
 */
ZTEST(core_sync, test_a_timeframe_past_64_bit_products_stays_active)
{
	b_quotient_port();
	(void)b_open_timeframe_tu(UINT32_MAX, 1u << 24);
	rec_clear();
	zassert_ok(rstx_core_schedule_skip(&b_core,
					   1u << 24, false),
		   "the skip that fills the timeframe");

	rec_clear();
	zassert_true(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					  488u) < 0,
		     "coreTuSize was written at the timeframe's start");

	rstx_sim_advance_to(&ether, 100000000000000ull *
				    cfg.radio_ticks_per_system_tick);
	rec_clear();
	zassert_true(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					  488u) < 0,
		     "coreTuSize was written inside the timeframe's interval");

	rstx_sim_advance_to(&ether, 150000000000000ull *
				    cfg.radio_ticks_per_system_tick);
	rec_clear();
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE, 488u),
		   "coreTuSize was refused after the timeframe's interval");
}

/*
 * One synchronization on the conversion path a port without an exact
 * ratio takes: a frame carrying TUC 7 sent at `tx_at`, the command
 * issued with the simulation at `pair_at`. Returns the reported TREF,
 * the system half of the pair the command samples - nothing advances
 * the simulation between these reads and the command - and how far
 * TREF lies behind the pair's radio half, whole + part / tick_freq_hz
 * system ticks at the two declared frequencies.
 */
static rstx_system_instant_t quotient_sync_at(uint64_t tx_at,
					      uint64_t pair_at,
					      rstx_system_instant_t *pair_sys,
					      uint64_t *whole, uint64_t *part)
{
	static const uint8_t payload[] = { 0xAA, 0xBB, 0xCC };
	const uint32_t tuc = 7;
	const uint64_t tref_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	uint64_t behind;

	b_quotient_port();
	b_open_timeframe(2048);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);
	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);

	rec_clear();
	rstx_sim_advance_to(&ether, pair_at);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "reception succeeds");

	*pair_sys = sys_now();
	zassert_equal(rstx_sim_now(&ether), pair_at, "the pair moved");
	behind = (pair_at - tref_radio) * b_core_port.system_time_freq_hz;
	*whole = behind / cfg.tick_freq_hz;
	*part = behind % cfg.tick_freq_hz;

	e = tref_sync_expect(h, RSTX_CORE_SUCCESS);
	return e->tref_sync_end.tref;
}

/*
 * On the conversion path a port without an exact ratio takes, the
 * reported TREF is the system tick NEAREST to the instant extrapolated
 * from the pair Core samples. Without a ratio there is no tick boundary
 * to floor from, and with nothing known about where in its tick the
 * pair was sampled the nearest tick is the one most likely to contain
 * TREF: right unless the pair's phase is below the distance's
 * fractional part, where a floor from the pair is right only when it
 * is. This reading places the fractional part below one half, where the
 * two answers part: TREF at 16124 radio ticks, 20 into its tick, behind
 * a pair sampled at 22976, 40 into tick 47 - 14.04 system ticks - so
 * the nearest tick is 14 behind the sampled one, the floor 15, and the
 * nearest is also the tick that contains TREF, which is what the exact
 * path reports.
 */
ZTEST(core_sync, test_tref_sync_rounds_to_the_nearest_tick_without_an_exact_ratio)
{
	const uint64_t tx_at = 19540;
	const uint64_t tref_radio = tx_at - 7u * TU_SIZE;
	rstx_system_instant_t pair_sys;
	rstx_system_instant_t tref;
	uint64_t whole;
	uint64_t part;

	tref = quotient_sync_at(tx_at, 22976, &pair_sys, &whole, &part);
	zassert_true(part != 0 && 2u * part < cfg.tick_freq_hz,
		     "TREF must lie a fraction under half a tick further than "
		     "a whole number of ticks behind the pair, where the "
		     "nearest tick and a floor from the pair disagree");
	zassert_equal(tref, pair_sys - whole,
		      "TREF must be reported in the tick nearest to the "
		      "extrapolation (%llu), not floored from the pair (%llu)",
		      (unsigned long long)(pair_sys - whole),
		      (unsigned long long)(pair_sys - whole - 1u));
	zassert_equal(tref, tref_radio / cfg.radio_ticks_per_system_tick,
		      "the placement must be one where the nearest tick "
		      "contains TREF");
}

/*
 * The other side of one half. TREF at 16584 radio ticks, 480 into its
 * tick, behind a pair sampled at 23236, 300 into tick 47 - 13.63 system
 * ticks - so the nearest tick is 14 behind the sampled one where a
 * distance truncated toward the pair is 13, and the nearest again
 * contains TREF.
 */
ZTEST(core_sync, test_tref_sync_rounds_up_past_one_half_without_an_exact_ratio)
{
	const uint64_t tx_at = 20000;
	const uint64_t tref_radio = tx_at - 7u * TU_SIZE;
	rstx_system_instant_t pair_sys;
	rstx_system_instant_t tref;
	uint64_t whole;
	uint64_t part;

	tref = quotient_sync_at(tx_at, 23236, &pair_sys, &whole, &part);
	zassert_true(2u * part > cfg.tick_freq_hz,
		     "TREF must lie a fraction over half a tick further than "
		     "a whole number of ticks behind the pair, where the "
		     "nearest tick and a truncated distance disagree");
	zassert_equal(tref, pair_sys - whole - 1u,
		      "TREF must be reported in the tick nearest to the "
		      "extrapolation (%llu), not at the truncated distance "
		      "(%llu)", (unsigned long long)(pair_sys - whole - 1u),
		      (unsigned long long)(pair_sys - whole));
	zassert_equal(tref, tref_radio / cfg.radio_ticks_per_system_tick,
		      "the placement must be one where the nearest tick "
		      "contains TREF");
}

/*
 * The bound on a SystemInstant is on the distance and not the
 * direction. On the path a port without an exact ratio takes, an
 * instant further in the past than the product of the distance and the
 * radio frequency can carry is refused, and one on that edge is valid.
 */
ZTEST(core_sync, test_tref_set_far_past_without_an_exact_ratio)
{
	const uint64_t edge = (uint64_t)INT64_MAX /
			      ((uint64_t)cfg.tick_freq_hz + 1u);
	const struct rstx_core_event *e;
	rstx_system_instant_t s;

	b_quotient_port();

	rec_clear();
	zassert_true(rstx_core_tref_set(&b_core, sys_now() - edge - 1u) < 0,
		     "a past instant past the product must fail");
	e = rec_only(RSTX_CORE_EVT_TREF_SET_END);
	zassert_equal(e->tref_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE, "tref set status %d",
		      (int)e->tref_set_end.command_status);

	rec_clear();
	zassert_true(rstx_core_tref_get(&b_core) < 0, "no tref established");
	e = rec_only(RSTX_CORE_EVT_TREF_GET_END);
	zassert_equal(e->tref_get_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET,
		      "rejected set must not establish a TREF");

	s = sys_now() - edge;
	tref_set_ok(s);
	zassert_equal(tref_get_ok(), s, "tref get after set");
}



/* This node's own timeframe number, read through the Configuration
 * Service so nothing here touches the instance. */
static uint64_t counter_get(void)
{
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_get(&b_core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER));
	e = rec_last(RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	zassert_equal(e->config_get_end.command_status, RSTX_CORE_SUCCESS);
	return e->config_get_end.value;
}

static void counter_set(uint64_t v)
{
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&b_core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER, v));
	e = rec_last(RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

/*
 * A sync adopts the timeframe counter the received frame carried,
 * because the frame placed this node inside the sender's timeframe and
 * that is the timeframe's number.
 *
 * The value adopted is checked rather than merely "changed": a node
 * that advanced its own counter, or reset it, would also stop matching
 * what it had, and only one of the three lands on the sender's number.
 * The number chosen has a different octet in each of its four
 * positions, so a reader that lost or swapped one fails here - the
 * fourth included, which a twenty-four-bit carrier would lose.
 */
ZTEST(core_sync, test_tref_sync_adopts_the_timeframe_counter)
{
	static const uint8_t payload[] = { 0xAA, 0xBB };
	const uint64_t tx_at = 20000;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;

	b_open_timeframe(2048);
	counter_set(0x11u);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw_tfc(true, 0x89abcdefULL, true, 7, payload,
		     sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);

	zassert_equal(counter_get(), 0x11u,
		      "the counter moved before anything adopted it");
	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_equal(counter_get(), 0x89abcdefULL,
		      "the sync did not adopt the timeframe the frame was "
		      "sent in");
}

/*
 * A frame carrying a TUC and no timeframe counter synchronizes
 * TREF and adopts nothing.
 *
 * That is not the TUC's own refusal beside it: the format makes an
 * absent counter a legal frame, so the sync succeeds and simply has
 * nothing to take. A node that read the field anyway would take
 * whatever the next octets of the payload happened to be, which is
 * exactly the shape a guessed offset has.
 */
ZTEST(core_sync, test_tref_sync_leaves_the_counter_when_the_frame_carries_none)
{
	static const uint8_t payload[] = { 0xAA, 0xBB };
	const uint64_t tx_at = 20000;
	struct rstx_core_packet *pkt;
	rstx_core_handle_t h;

	b_open_timeframe(2048);
	counter_set(0x11u);
	pkt = packet_create_ok();
	h = schedule_scan_accepted(1024, pkt);

	a_tx_raw_tfc(false, 0x89abcdefu, true, 7, payload, sizeof(payload),
		     tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, 23000);

	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);
	zassert_equal(counter_get(), 0x11u,
		      "a frame that announced no timeframe counter moved "
		      "this node's anyway");
}

/*
 * Core emits a concluded action's terminal event before it issues the
 * RAL command for the next one, so a client that refines the time
 * reference from inside that event reaches the action queued behind it.
 * The transmission below is queued behind a discovery reception; the
 * reception's own end event issues the Tref_Sync, and the transmission
 * then airs on the ADOPTED grid, which it could only do if it had not
 * yet been submitted when the event was delivered - a Core that
 * dispatched first would have armed it on the superseded grid and the
 * sync would have left it there. The order is observable from nowhere
 * but inside the event, which is where the broadcast protocol issues
 * its own sync.
 */
ZTEST(core_sync, test_a_sync_from_the_rx_end_event_moves_the_slot_queued_behind_it)
{
	static const uint8_t payload[] = { 0x3D };
	const uint64_t tx_at = 30000;
	const uint32_t tuc = 1;
	const uint32_t scan_tu = 400;   /* 195200 ticks: a discovery slot */
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_tx;
	uint64_t synced_radio;

	(void)b_open_timeframe(2048);
	pkt_rx = packet_create_ok();
	(void)schedule_scan_accepted(scan_tu, pkt_rx);
	pkt_tx = packet_create_ok();
	pkt_tx->data[0] = 0x3D;
	pkt_tx->data_len = 1;
	(void)schedule_action_accepted(true, 100, pkt_tx);

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	probe_arm(RSTX_CORE_EVT_SCHEDULE_RX_END, probe_tref_sync);
	rec_clear();
	rstx_sim_advance_to(&ether, 33000);
	probe_expect_ran();
	zassert_equal(probe.ret, 0,
		      "Tref_Sync from inside the end event was refused (%d)",
		      probe.ret);
	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "Tref_Sync from inside the end event answered %d",
		      (int)probe.status);

	/* The adopted grid: TREF = t_rx - TUC * coreTuSize, and the
	 * queued transmission sits at its own TUC on that grid. */
	synced_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	zassert_equal(a_rx_pta(synced_radio + (uint64_t)scan_tu * TU_SIZE, 2000),
		      synced_radio + (uint64_t)scan_tu * TU_SIZE,
		      "the slot queued behind the reception aired on the "
		      "superseded grid: it had been submitted before the end "
		      "event that re-anchored it");
}

/* Refine the time reference from a reception concluded earlier and still
 * retained, from inside whatever event the probe is armed on. */
static void probe_tref_sync_retained(struct rstx_core *c,
				     const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	probe.ret = rstx_core_tref_sync(c, probe.handle);
	if (probe.ret != 0) {
		return;
	}
	zassert_true(rec.count > 0, "nested Tref_Sync emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id, RSTX_CORE_EVT_TREF_SYNC_END,
		      "nested Tref_Sync emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].tref_sync_end.command_status;
}

/*
 * The transmit half of the order the test above pins for a reception. A
 * concluded transmission's terminal event is emitted before the RAL
 * command for the action queued behind it, so a client that refines the
 * time reference from inside that event - from a discovery reception
 * concluded earlier and still retained - reaches the second
 * transmission: the sync succeeds and that transmission airs on the
 * ADOPTED grid.
 */
ZTEST(core_sync, test_a_sync_from_the_tx_end_event_moves_the_slot_queued_behind_it)
{
	static const uint8_t payload[] = { 0x3E };
	const uint64_t tx_at = 30000;
	const uint32_t tuc = 1;
	const uint32_t scan_tu = 400;   /* 195200 ticks: a discovery slot */
	const uint32_t tx_tu = 100;
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_tx1;
	struct rstx_core_packet *pkt_tx2;
	const struct rstx_core_event *e;
	rstx_core_handle_t h_rx;
	uint64_t synced_radio;
	uint64_t tx2_pta;

	(void)b_open_timeframe(2048);
	pkt_rx = packet_create_ok();
	h_rx = schedule_scan_accepted(scan_tu, pkt_rx);
	pkt_tx1 = packet_create_ok();
	pkt_tx1->data[0] = 0x3E;
	pkt_tx1->data_len = 1;
	(void)schedule_action_accepted(true, tx_tu, pkt_tx1);
	pkt_tx2 = packet_create_ok();
	pkt_tx2->data[0] = 0x3F;
	pkt_tx2->data_len = 1;
	(void)schedule_action_accepted(true, tx_tu, pkt_tx2);

	/* The discovery reception concludes and is retained; nothing acts
	 * on it from inside its own end event. */
	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rstx_sim_advance_to(&ether, 33000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "the discovery reception did not conclude");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the discovery reception ended %d",
		      (int)e->schedule_rx_end.command_status);

	/* The adopted grid, and the second transmission's TUC on it. */
	synced_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	tx2_pta = synced_radio + (uint64_t)(scan_tu + tx_tu) * TU_SIZE;

	/* A Core that dispatched first would have handed the second
	 * transmission to the RAL before the event, and a submitted
	 * transmission keeps the target it was armed with when a sync moves
	 * the grid, so the frame would air on the superseded grid, about
	 * 24.6 kticks from where the listener below waits for it. */
	probe_arm(RSTX_CORE_EVT_SCHEDULE_TX_END, probe_tref_sync_retained);
	probe.handle = h_rx;
	rstx_sim_advance_to(&ether, tx2_pta - 20000);
	probe_expect_ran();
	zassert_equal(probe.ret, 0,
		      "Tref_Sync from inside the first transmission's end "
		      "event was refused (%d): the transmission behind it had "
		      "already been submitted", probe.ret);
	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "Tref_Sync from inside the end event answered %d",
		      (int)probe.status);

	zassert_equal(a_rx_pta(tx2_pta, 2000), tx2_pta,
		      "the slot queued behind the transmission aired on the "
		      "superseded grid");
}

/* Listen at RAL level on node "a" over [from, until] and require that
 * nothing arrives: the window concludes at its own detection deadline. */
static void a_rx_expect_silence(uint64_t from, uint64_t until)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_rx_params rxp;
	const struct rstx_ral_event *e = NULL;

	pb = a_make_buffer();

	/* Declared at the buffer's whole PSDU room, the largest PSDU the
	 * reception may deliver. */
	pb->psdu_length = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
	memset(&rxp, 0, sizeof(rxp));
	rxp.packet = pb;
	rxp.rx_min_at = from;
	rxp.rx_max_at = until;
	arec.count = 0;
	zassert_ok(rstx_ral_rx_schedule(&a_ral, &rxp), "a rx schedule");

	rstx_sim_advance_to(&ether, until + 20000);
	for (unsigned int i = 0; i < arec.count; i++) {
		if (arec.evt[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			e = &arec.evt[i];
			break;
		}
	}
	zassert_not_null(e, "a rx end event");
	zassert_equal(e->rx_schedule_end.command_status,
		      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
		      "a frame aired in a window that had to stay empty "
		      "(status %d)", (int)e->rx_schedule_end.command_status);
}

/*
 * Core submits the instant it computed and substitutes no other for it
 * in either direction. A Tref_Sync that moves the reference back by more
 * than the distance to the next slots puts their targets in the past,
 * and Core hands the RAL exactly those instants: the transmission is
 * refused at intake and concludes ERROR_TX_FAILED with nothing on air,
 * and the reception behind it is refused the same way - Core moved
 * neither later. A Core that clamped a late tx_at to the earliest
 * instant the RAL would take would put a PPDU on air a whole correction
 * off the grid every other node holds, which is the case the rule
 * forbids.
 */
ZTEST(core_sync, test_a_slot_the_sync_moved_into_the_past_is_not_moved_later)
{
	static const uint8_t payload[] = { 0x7E };
	const uint64_t base = 2000000;
	const uint64_t tx_at = 2100000;
	const uint32_t tuc = 1200;      /* inside the 2048 TU timeframe */
	const uint32_t scan_tu = 400;
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_rx2;
	struct rstx_core_packet *pkt_tx;
	struct rstx_core_packet *pkt_rx3;
	rstx_core_handle_t h;
	rstx_core_handle_t h_tx;
	rstx_core_handle_t h_rx;
	rstx_system_instant_t s;
	uint64_t tref_radio;
	uint64_t synced_radio;
	const struct rstx_core_event *e;

	rstx_sim_advance_to(&ether, base);
	s = b_open_timeframe(2048);
	tref_radio = (uint64_t)s * cfg.radio_ticks_per_system_tick;

	pkt_rx = packet_create_ok();
	h = schedule_scan_accepted(scan_tu, pkt_rx);
	/* A second reception takes the RAL as soon as the first concludes,
	 * so both actions behind it are still queued when TREF moves. */
	pkt_rx2 = packet_create_ok();
	(void)schedule_scan_accepted(scan_tu, pkt_rx2);
	pkt_tx = packet_create_ok();
	pkt_tx->data[0] = 0x7E;
	pkt_tx->data_len = 1;
	h_tx = schedule_action_accepted(true, 100, pkt_tx);   /* TUC 800 */
	pkt_rx3 = packet_create_ok();
	h_rx = schedule_action_accepted(false, 100, pkt_rx3); /* TUC 900 */

	a_tx_raw(true, tuc, payload, sizeof(payload), tx_at);
	rec_clear();
	rstx_sim_advance_to(&ether, tx_at + 10000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "discovery reception");

	/* The adopted reference lies 1200 TU behind the frame, so the
	 * transmission's slot at TUC 800 is now 400 TU in the past and
	 * the reception's at TUC 900 is 300 TU in the past. */
	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);
	synced_radio = tx_at - (uint64_t)tuc * TU_SIZE;
	zassert_true(synced_radio + 800ull * TU_SIZE < rstx_sim_now(&ether),
		     "the test's own arithmetic: the shifted slot is not past");

	/* Nothing from node b reaches the air from here to well past the
	 * second reception's end, where both queued actions are submitted
	 * and refused. */
	rec_clear();
	a_rx_expect_silence(rstx_sim_now(&ether) + 5000,
			    tref_radio + 2ull * scan_tu * TU_SIZE + 60000);

	e = rec_last(RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(e, "the queued transmission never concluded");
	zassert_equal(e->schedule_tx_end.command_handle, h_tx, "tx handle");
	zassert_equal(e->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED,
		      "a transmission whose target was past reported %d",
		      (int)e->schedule_tx_end.command_status);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "the queued reception never concluded");
	zassert_equal(e->schedule_rx_end.command_handle, h_rx, "rx handle");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a reception whose window was past reported %d",
		      (int)e->schedule_rx_end.command_status);
}

/*
 * A slot's entry counts against the capacity until the TU interval it
 * was allocated has ended, and not only until its action's lifecycle
 * closes. The set is filled to coreUpcomingScheduleCapacity with one
 * transmission at the head and timeframe starts behind it, each fully
 * skip-allocated so the next may be scheduled and none retirable, since
 * every interval lies ahead. A request issued from inside that
 * transmission's own end event is REJECTED: the frame has flown, but
 * the slot it was allocated runs on and the entry with it. The same
 * request at the first intake past the slot's end is accepted, which is
 * where the entry goes - and a client inside the event is the one
 * observer for whom the two instants read differently.
 */
ZTEST(core_sync, test_a_concluded_slot_holds_its_entry_until_its_interval_ends)
{
	const uint32_t duration_tu = 2048;
	struct rstx_core_packet *extra;
	rstx_system_instant_t s;
	const struct rstx_core_event *e;

	s = b_open_timeframe(duration_tu);
	(void)schedule_action_accepted(true, 100, packet_create_ok());
	zassert_ok(rstx_core_schedule_skip(&b_core, duration_tu - 100u, false),
		   "skip fills the first timeframe");
	/* Markers behind the pending transmission, up to the capacity;
	 * the last timeframe keeps budget for the request below. */
	for (unsigned int n = 2; n < CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY;
	     n++) {
		zassert_ok(rstx_core_schedule_timeframe(&b_core, duration_tu),
			   "timeframe %u", n);
		if (n + 1 < CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY) {
			zassert_ok(rstx_core_schedule_skip(&b_core, duration_tu,
							   false),
				   "skip fills timeframe %u", n);
		}
	}
	extra = packet_create_ok();
	rec_clear();
	zassert_true(rstx_core_schedule_tx(&b_core, 100, extra, NULL) < 0,
		     "the upcoming set was not full");
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED,
		      "a full set answers REJECTED, not %d",
		      (int)e->command_status.command_status);

	/* The same request from inside the first conclusion's end event:
	 * the slot's interval has not ended, so the set is still full. */
	probe.pkt = extra;
	probe.tu = 100;
	probe_arm(RSTX_CORE_EVT_SCHEDULE_TX_END, probe_schedule_tx);
	rec_clear();
	rstx_sim_advance_to(&ether,
			    (uint64_t)s * cfg.radio_ticks_per_system_tick +
			    50ull * TU_SIZE);
	probe_expect_ran();
	zassert_true(probe.ret < 0,
		     "a request from inside the transmission's end event was "
		     "accepted: the slot's interval had not ended, so its entry "
		     "was still owed to the capacity");

	/* At the first intake past the slot's end the entry has gone. */
	rstx_sim_advance_to(&ether,
			    (uint64_t)s * cfg.radio_ticks_per_system_tick +
			    100ull * TU_SIZE);
	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&b_core, 100, extra, NULL),
		   "a request after the slot's interval ended was refused: "
		   "its entry had not been retired");
}

/*
 * The scenario the sleep rule is stated over, on a simulator arm of the
 * caller's choosing and with nothing else different between the arms.
 * Node b hears one frame carrying TUC 1, its client then sleeps the RAL
 * beneath Core for KEPT_SLEPT ticks and wakes it, and Core synchronizes
 * from the reception it retained before the sleep and places a
 * transmission in the next slot of the timeframe. Node a never sleeps,
 * so its counter is the medium's, and it listens at `expect_pta` with
 * the given guard. Returns the PTA node a received the frame at, and
 * holds the frame to the timeframe counter the reception carried: the
 * sleep leaves the reception as it was, so the synchronization adopts
 * the counter of the timeframe the frame was sent in.
 */
#define KEPT_SLEPT   100000u
#define KEPT_SCAN_TU 400u    /* 195200 ticks: a discovery slot */
#define KEPT_TX_AT   30000u
#define KEPT_TUC     1u

/* Where the sender's grid puts the slot after the scan: TREF is the
 * reception's timestamp less its TUC, and the slot starts KEPT_SCAN_TU
 * after it. */
#define KEPT_GRID_PTA ((uint64_t)KEPT_TX_AT - (uint64_t)KEPT_TUC * TU_SIZE + \
		       (uint64_t)KEPT_SCAN_TU * TU_SIZE)

static uint64_t kept_across_a_sleep(enum rstx_sim_sleep_clock clock,
				    uint64_t expect_pta, uint64_t guard)
{
	static const uint8_t payload[] = { 0x47 };
	struct rstx_core_packet *pkt_rx;
	struct rstx_core_packet *pkt_tx;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	uint64_t pta;

	rstx_sim_config_default(&cfg);
	cfg.sleep_clock = clock;
	env_setup();

	(void)b_open_timeframe(2048);
	pkt_rx = packet_create_ok();
	h = schedule_scan_accepted(KEPT_SCAN_TU, pkt_rx);
	pkt_tx = packet_create_ok();
	pkt_tx->data[0] = 0x47;
	pkt_tx->data_len = 1;

	a_tx_raw(true, KEPT_TUC, payload, sizeof(payload), KEPT_TX_AT);
	rec_clear();
	rstx_sim_advance_to(&ether, KEPT_TX_AT + 3000u);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the reception before the sleep");

	/* The client sleeps the RAL beneath Core. Nothing is armed, so
	 * the RAL is IDLE and the sleep is legal, and Core is told
	 * nothing about it. */
	zassert_ok(rstx_ral_state_sleep(&b_ral), "b ral sleep");
	zassert_false(node_b.radio_awake, "the radio did not go to sleep");
	rstx_sim_advance(&ether, KEPT_SLEPT);
	zassert_ok(rstx_ral_state_wakeup(&b_ral), "b ral wakeup");

	(void)tref_sync_expect(h, RSTX_CORE_SUCCESS);
	(void)schedule_action_accepted(true, 100, pkt_tx);

	pta = a_rx_pta_until(expect_pta, guard, expect_pta + guard + 20000u);
	zassert_equal(a_last_tfc(), 0u,
		      "the frame after the sleep carries timeframe %llu, the "
		      "reception carried 0",
		      (unsigned long long)a_last_tfc());
	return pta;
}

/*
 * Across a sleep its client takes, Core measures the sleep in system
 * time and moves nothing where the radio counter counted it too. On
 * the simulator arm whose counter runs through the sleep, the
 * transmission Core places after the wake, from the reception it
 * retained before it, lands on the sender's grid to the tick.
 */
ZTEST(core_sync, test_a_reference_kept_across_a_sleep_lands_on_the_senders_grid)
{
	uint64_t pta = kept_across_a_sleep(RSTX_SIM_SLEEP_CLOCK_RUNS,
					   KEPT_GRID_PTA, 200u);

	zassert_equal(pta, KEPT_GRID_PTA,
		      "the slot after the sleep aired at %llu, the sender's "
		      "grid puts it at %llu", (unsigned long long)pta,
		      (unsigned long long)KEPT_GRID_PTA);
}

/*
 * The same instants on the arm whose counter stops for the sleep, so
 * that afterwards this node's radio time lags the medium by the slept
 * interval. Core measured the sleep in system time and moved the
 * retained reception's timestamp by what the counter did not count, so
 * the transmission lands on the sender's grid to within one system
 * tick - the pairing error of the samples - rather than the slept
 * interval behind it.
 */
ZTEST(core_sync, test_a_reference_kept_across_a_stopped_sleep_lands_on_the_senders_grid)
{
	uint64_t pta = kept_across_a_sleep(RSTX_SIM_SLEEP_CLOCK_STOPS,
					   KEPT_GRID_PTA, 600u);
	int64_t off = (int64_t)(pta - KEPT_GRID_PTA);
	int64_t tick = (int64_t)cfg.radio_ticks_per_system_tick;

	zassert_true(tick > 0, "the simulator's two clocks divide");
	zassert_true(off > -tick && off < tick,
		     "the slot after a stopped sleep aired %lld ticks from "
		     "the sender's grid; the sleep was %u", (long long)off,
		     KEPT_SLEPT);
}
