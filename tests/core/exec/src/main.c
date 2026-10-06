/*
 * Spec-conformance tests: Core Execution Service.
 *
 * Topology: node A runs the Core under test; node B is a bare RAL
 * instance on the same simulated ether, used to observe frames at
 * absolute radio times and to inject frames into Core RX windows.
 *
 * Time moves only through rstx_sim_advance()/rstx_sim_advance_to().
 * Intake events are asserted synchronously.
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

BUILD_ASSERT(CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY == 8,
	     "capacity tests are written against the default of 8");
BUILD_ASSERT(CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY == 2,
	     "retention tests are written against the default of 2");

/* coreTuSize under test; equals the sim default of 488 radio ticks per
 * system tick, so 1 TU == 1 system tick and all conversions are exact. */
#define TU_TICKS 488u

#define OCTET_TICKS 128u /* sim airtime per PSDU octet */
/* Core header of an unprotected frame: FC, four-octet LE timeframe
 * counter, three-octet LE TUC, no `Aux Sec`. */
#define HDR_OCTETS ((unsigned int)RSTX_CORE_HDR_SIZE_TFC_TUC)
#define CRC_OCTETS 2u
#define GUARD 200u       /* rx window half-width for the bare RAL peer */

#define FRAME_TICKS(payload_len) \
	((uint64_t)(HDR_OCTETS + (payload_len) + CRC_OCTETS) * OCTET_TICKS)

static struct rstx_sim_ether ether;

/*
 * The `max_data_len` the suite's CorePackets are created with, and the
 * PSDU such a CorePacket accepts behind the RAL's margin on a fixture
 * whose PSDU carries no frame check sequence: the largest Core header
 * and the capacity, `L + max_data_len`, 175 octets - the frame the
 * suite's airtime figures are written for.
 */
#define PKT_CAP 142u
#define PKT_ROOM ((uint16_t)(RSTX_CORE_HDR_SIZE_MAX + PKT_CAP))

/*
 * What a discovery window holds past its late edge on the platform the
 * ether was configured as, computed from that configuration rather than
 * asked of Core: the detection interval, or the airtime past the PTA of
 * the largest PSDU a CorePacket created for `cap` octets accepts -
 * `L + cap + F` - and the checksum the model airs behind a PSDU that
 * counts none, whichever is longer.
 */
static uint64_t discovery_hold_for(uint16_t cap)
{
	const struct rstx_sim_config *c = &ether.cfg;
	uint64_t psdu = (uint64_t)RSTX_CORE_HDR_SIZE_MAX + cap +
			c->psdu_fcs_octets;
	uint64_t air = (psdu + (c->psdu_fcs_octets != 0u ? 0u :
				c->crc_octets)) * c->ticks_per_octet;

	return air > c->detect_interval ? air : c->detect_interval;
}

static uint64_t discovery_hold(void)
{
	return discovery_hold_for(PKT_CAP);
}
static struct rstx_sim_node node_a; /* Core under test */
static struct rstx_sim_node node_b; /* bare RAL observer/injector */
static struct rstx_ral ral_a;
static struct rstx_ral ral_b;
static struct rstx_core core;
static struct rstx_core_port core_port;

/* ------------------------------------------------------------------ */
/* Event recorders                                                     */
/* ------------------------------------------------------------------ */

#define MAX_EVTS 96

static struct rstx_core_event core_evts[MAX_EVTS];
/* The radio tick on the ether at which each was delivered. */
static uint64_t core_evt_tick[MAX_EVTS];
static int core_evt_cnt;

static struct rstx_ral_event b_evts[MAX_EVTS];
static int b_evt_cnt;

/* Re-entrant client behavior driven from inside the event callback: a
 * client that answers a failed transmission by scheduling another one.
 * Zero unless a test arms it, so every other test sees a plain
 * recorder. */
static int reentry_budget;
static struct rstx_core_packet *reentry_pkt;

/* The same mechanism for the other re-entrant client the schedule has
 * to survive: one that answers the CANCELLED end event of a queued RX
 * by scheduling the released CorePacket again, from inside that
 * callback. NULL unless a test arms it, and it fires once. */
static struct rstx_core_packet *rearm_pkt;
static uint32_t rearm_tu;

/* And the third: a client that cancels the very handle it is being
 * handed, from inside that handle's own end event. INVALID unless a
 * test arms it, and it fires once. */
static rstx_core_handle_t cancel_on_tx_end = RSTX_CORE_HANDLE_INVALID;
static bool cancel_on_tx_end_ran;

/* And the fourth: a client that synchronizes from inside the end event
 * of the reception it synchronizes from, which is the ordinary
 * event-driven shape and the only instant at which the slots behind
 * that reception are still queued - Core submits the next one
 * immediately after this callback returns. INVALID unless a test arms
 * it, and it fires once. */
static rstx_core_handle_t sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
static int sync_on_rx_end_ret;
/* The RAL event count either side of that sync, so a test can read what
 * the command itself issued to the RAL. */
static int sync_on_rx_end_ral_from;
static int sync_on_rx_end_ral_to;
static int a_ral_cnt;

/* And the fifth: a client that rewrites the RAL's stored transmit
 * calibration from inside the end event of a reception, which is an
 * instant the RAL accepts the write at (it holds no operation) and one
 * before Core submits the slot queued behind that reception. INVALID
 * unless a test arms it, and it fires once. */
static rstx_core_handle_t calibrate_on_rx_end = RSTX_CORE_HANDLE_INVALID;
static rstx_ral_conf_value_t calibrate_on_rx_end_value;
static int calibrate_on_rx_end_ret;

/* And the sixth: a client that cancels the action it is being told was
 * accepted, from inside that CORE_CommandStatusEvent. False unless a test
 * arms it, and it fires once. */
static bool cancel_on_accepted;
static int cancel_on_accepted_ret;

/* And the seventh: a client that sleeps the RAL from inside a TX end
 * event, which is an instant the RAL holds no operation at and one
 * before Core submits the slot queued behind that transmission.
 * INVALID unless a test arms it, and it fires once. */
static rstx_core_handle_t sleep_on_tx_end = RSTX_CORE_HANDLE_INVALID;
static int sleep_on_tx_end_ret;

static void core_cb(struct rstx_core *c, const struct rstx_core_event *e,
		    void *user_data)
{
	ARG_UNUSED(user_data);
	zassert_true(core_evt_cnt < MAX_EVTS, "core event overflow");
	core_evt_tick[core_evt_cnt] = rstx_sim_now(&ether);
	core_evts[core_evt_cnt++] = *e;

	if (cancel_on_accepted && e->id == RSTX_CORE_EVT_COMMAND_STATUS &&
	    e->command_status.command_status == RSTX_CORE_ACCEPTED) {
		cancel_on_accepted = false;
		cancel_on_accepted_ret =
			rstx_core_cancel(c, e->command_status.command_handle);
	}

	if (cancel_on_tx_end != RSTX_CORE_HANDLE_INVALID &&
	    e->id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
	    e->schedule_tx_end.command_handle == cancel_on_tx_end) {
		rstx_core_handle_t h = cancel_on_tx_end;

		cancel_on_tx_end = RSTX_CORE_HANDLE_INVALID;
		cancel_on_tx_end_ran = true;
		(void)rstx_core_cancel(c, h);
	}

	if (sleep_on_tx_end != RSTX_CORE_HANDLE_INVALID &&
	    e->id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
	    e->schedule_tx_end.command_handle == sleep_on_tx_end) {
		sleep_on_tx_end = RSTX_CORE_HANDLE_INVALID;
		sleep_on_tx_end_ret = rstx_ral_state_sleep(c->ral);
	}

	if (reentry_budget > 0 && e->id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
	    e->schedule_tx_end.command_status == RSTX_CORE_ERROR_TX_FAILED) {
		reentry_budget--;
		(void)rstx_core_schedule_tx(c, 1, reentry_pkt, NULL);
	}
	if (sync_on_rx_end != RSTX_CORE_HANDLE_INVALID &&
	    e->id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
	    e->schedule_rx_end.command_handle == sync_on_rx_end) {
		rstx_core_handle_t h = sync_on_rx_end;

		sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
		sync_on_rx_end_ral_from = a_ral_cnt;
		sync_on_rx_end_ret = rstx_core_tref_sync(c, h);
		sync_on_rx_end_ral_to = a_ral_cnt;
	}
	if (calibrate_on_rx_end != RSTX_CORE_HANDLE_INVALID &&
	    e->id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
	    e->schedule_rx_end.command_handle == calibrate_on_rx_end) {
		calibrate_on_rx_end = RSTX_CORE_HANDLE_INVALID;
		calibrate_on_rx_end_ret = rstx_ral_conf_set(
			c->ral, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
			calibrate_on_rx_end_value);
	}
	if (rearm_pkt != NULL && e->id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
	    e->schedule_rx_end.command_status == RSTX_CORE_CANCELLED) {
		struct rstx_core_packet *p = rearm_pkt;

		rearm_pkt = NULL;
		(void)rstx_core_schedule_rx(c, rearm_tu, p, false, NULL);
	}
}

/* Bring-up callback for node A's RAL; Core owns the RAL events after
 * rstx_core_init(), so nothing is asserted here. */
static void a_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *e,
		     void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(e);
	ARG_UNUSED(user_data);
}

/*
 * What Core issues to its RAL, in order. Core owns node A's RAL event
 * sink after rstx_core_init(), so the only way to observe the
 * commands Core issues is to sit in front of that sink: this spy records
 * each event id and forwards the event unchanged to the sink Core
 * installed. It is the only surface that can see a Buffer Manager
 * command at all, since those end events carry a status and nothing
 * else - no range, no buffer.
 */
static enum rstx_ral_event_id a_ral_ids[MAX_EVTS];
static rstx_ral_event_cb_t core_ral_sink;

/*
 * What the octets say once Core has asked for them, which is the only
 * place a test can stand to tell an ordering apart. Core's request and
 * its parse are one call chain with no event between them, so nothing
 * observes the parse; what observes it is the PSDU CHANGING at the
 * request and the terminal event reporting the change. Armed by one
 * test and left disarmed for every other, since this rewrites a
 * reception under Core's feet.
 */
static struct {
	struct rstx_ral_packet_buffer *pb;
	uint64_t tfc;
	bool fired;
} readable_probe;

static void a_ral_spy(struct rstx_ral *r, const struct rstx_ral_event *e,
		      void *user_data)
{
	if (a_ral_cnt < MAX_EVTS) {
		a_ral_ids[a_ral_cnt++] = e->id;
	}
	if (readable_probe.pb != NULL && !readable_probe.fired &&
	    e->id == RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END) {
		uint8_t *psdu = readable_probe.pb->psdu;

		for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
			psdu[RSTX_CORE_HDR_TFC_OFF + i] =
				(uint8_t)((readable_probe.tfc >> (8u * i)) &
					  0xffu);
		}
		readable_probe.fired = true;
	}
	core_ral_sink(r, e, user_data);
}

/* Index of the first recorded event with this id at or after `from`,
 * or -1. */
static int a_ral_find(int from, enum rstx_ral_event_id id)
{
	for (int i = from; i < a_ral_cnt; i++) {
		if (a_ral_ids[i] == id) {
			return i;
		}
	}
	return -1;
}

static void b_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *e,
		     void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);
	zassert_true(b_evt_cnt < MAX_EVTS, "ral event overflow");
	b_evts[b_evt_cnt++] = *e;
}

static const struct rstx_core_event *evt_from(int base,
					      enum rstx_core_event_id id)
{
	for (int i = base; i < core_evt_cnt; i++) {
		if (core_evts[i].id == id) {
			return &core_evts[i];
		}
	}
	return NULL;
}

/* Positional access to the recorded stream. Where a requirement fixes
 * the ORDER of two events, a search by id cannot see it: both orders
 * contain both events. */
static const struct rstx_core_event *evt_at(int idx)
{
	zassert_true(idx >= 0 && idx < core_evt_cnt,
		     "event %d was not emitted (%d recorded)", idx,
		     core_evt_cnt);
	return &core_evts[idx];
}

static int evt_count_from(int base, enum rstx_core_event_id id)
{
	int n = 0;

	for (int i = base; i < core_evt_cnt; i++) {
		if (core_evts[i].id == id) {
			n++;
		}
	}
	return n;
}

static const struct rstx_core_event *tx_end_of(rstx_core_handle_t handle)
{
	for (int i = 0; i < core_evt_cnt; i++) {
		if (core_evts[i].id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
		    core_evts[i].schedule_tx_end.command_handle == handle) {
			return &core_evts[i];
		}
	}
	return NULL;
}

static const struct rstx_core_event *rx_end_of(rstx_core_handle_t handle)
{
	for (int i = 0; i < core_evt_cnt; i++) {
		if (core_evts[i].id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
		    core_evts[i].schedule_rx_end.command_handle == handle) {
			return &core_evts[i];
		}
	}
	return NULL;
}

/* The same three lookups for a caller about to read the event it looks
 * up: an event that never arrived fails the test that expected it
 * rather than crashing the suite, which would take the verdict of every
 * test after it along. */
static const struct rstx_core_event *evt_from_ok(int base,
						 enum rstx_core_event_id id)
{
	const struct rstx_core_event *e = evt_from(base, id);

	zassert_not_null(e, "no event %d from index %d", (int)id, base);
	return e;
}

static const struct rstx_core_event *tx_end_ok(rstx_core_handle_t handle)
{
	const struct rstx_core_event *e = tx_end_of(handle);

	zassert_not_null(e, "no Schedule_Tx end for handle %u",
			 (unsigned int)handle);
	return e;
}

static const struct rstx_core_event *rx_end_ok(rstx_core_handle_t handle)
{
	const struct rstx_core_event *e = rx_end_of(handle);

	zassert_not_null(e, "no Schedule_Rx end for handle %u",
			 (unsigned int)handle);
	return e;
}

static const struct rstx_ral_event *b_evt_from(int base,
					       enum rstx_ral_event_id id)
{
	for (int i = base; i < b_evt_cnt; i++) {
		if (b_evts[i].id == id) {
			return &b_evts[i];
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Time helpers                                                        */
/* ------------------------------------------------------------------ */

static rstx_system_instant_t sys_now(void)
{
	return core_port.system_time_now(&core_port);
}

/* Exact while the virtual clocks both start at 0 (sim contract). */
static uint64_t sys2rad(rstx_system_instant_t t)
{
	return (uint64_t)t * ether.cfg.radio_ticks_per_system_tick;
}

/* ------------------------------------------------------------------ */
/* Core command helpers (assert the synchronous intake events)         */
/* ------------------------------------------------------------------ */

static void set_tu_size(uint32_t tu_size)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TU_SIZE, tu_size));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

static void set_tu(void)
{
	set_tu_size(TU_TICKS);
}

static void set_rx_guard(uint32_t ticks)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_RX_GUARD,
					ticks));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

static void set_sys_accuracy(rstx_core_conf_value_t ppb)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&core,
					RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY,
					ppb));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

static rstx_system_instant_t set_tref_in(uint32_t sys_ahead)
{
	rstx_system_instant_t t0 = sys_now() + sys_ahead;
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_tref_set(&core, t0));
	e = evt_from(base, RSTX_CORE_EVT_TREF_SET_END);
	zassert_not_null(e, "missing Tref_Set end event");
	zassert_equal(e->tref_set_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(e->tref_set_end.tref, t0);
	return t0;
}

static rstx_system_instant_t tref_get_ok(void)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_tref_get(&core));
	e = evt_from(base, RSTX_CORE_EVT_TREF_GET_END);
	zassert_not_null(e, "missing Tref_Get end event");
	zassert_equal(e->tref_get_end.command_status, RSTX_CORE_SUCCESS);
	return e->tref_get_end.tref;
}

/* Exactly one Schedule_Timeframe end event per command, emitted
 * synchronously. */
static const struct rstx_core_event *schedule_tf(uint32_t duration_tu)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	(void)rstx_core_schedule_timeframe(&core, duration_tu);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END),
		      1, "expected exactly one Schedule_Timeframe end event");
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END);
	return e;
}

static void schedule_tf_ok(uint32_t duration_tu, rstx_system_instant_t want_tref)
{
	const struct rstx_core_event *e = schedule_tf(duration_tu);

	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS, "timeframe of %u TU ended %d",
		      duration_tu, (int)e->schedule_timeframe_end.command_status);
	/* Updated TREF reported as SystemInstant */
	zassert_equal(e->schedule_timeframe_end.tref, want_tref,
		      "timeframe end event carries wrong TREF");
}

static void schedule_tf_status(uint32_t duration_tu, enum rstx_core_status want)
{
	const struct rstx_core_event *e = schedule_tf(duration_tu);

	zassert_equal(e->schedule_timeframe_end.command_status, want);
	/* The updated TREF is a field of the SUCCESS outcome only. A
	 * rejected timeframe updates no TREF, so an event carrying one
	 * would hand the client a reference it must not adopt - and one
	 * indistinguishable from a real update, since the value a
	 * rejection would report is the current TREF. Every caller of
	 * this helper wants a rejection. */
	zassert_equal(e->schedule_timeframe_end.tref, 0,
		      "a rejected timeframe must report no TREF");
}

/* Exactly one Schedule_Skip end event per command, at intake;
 * a skip never solicits a CommandStatusEvent. */
static void schedule_skip_status(uint32_t duration_tu, bool allow_sleep,
				 enum rstx_core_status want)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	(void)rstx_core_schedule_skip(&core, duration_tu, allow_sleep);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END), 1,
		      "expected exactly one Schedule_Skip end event at intake");
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_COMMAND_STATUS), 0,
		      "a skip must not solicit CORE_CommandStatusEvent");
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END);
	zassert_equal(e->schedule_skip_end.command_status, want,
		      "skip ended %d, expected %d",
		      (int)e->schedule_skip_end.command_status, (int)want);
}

static const struct rstx_core_event *action_cse(int base,
						enum rstx_core_cmd_id id)
{
	const struct rstx_core_event *e;

	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_COMMAND_STATUS), 1,
		      "expected exactly one CommandStatusEvent at intake");
	e = evt_from(base, RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_id, id);
	return e;
}

static rstx_core_handle_t schedule_tx_ok(uint32_t duration_tu,
					 struct rstx_core_packet *p)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_schedule_tx(&core, duration_tu, p, NULL));
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_TX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	/* An accepted command carries a handle */
	zassert_not_equal(e->command_status.command_handle,
			  RSTX_CORE_HANDLE_INVALID);
	return e->command_status.command_handle;
}

static void schedule_tx_rejected(uint32_t duration_tu,
				 struct rstx_core_packet *p)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;
	int ret = rstx_core_schedule_tx(&core, duration_tu, p, NULL);

	zassert_true(ret < 0, "rejected command must return negative");
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_TX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED);
}

static rstx_core_handle_t schedule_tx_ok_with(uint32_t duration_tu,
					     struct rstx_core_packet *p,
					     const struct rstx_core_tx_params *pa)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_schedule_tx(&core, duration_tu, p, pa));
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_TX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	return e->command_status.command_handle;
}

static void schedule_tx_rejected_with(uint32_t duration_tu,
				      struct rstx_core_packet *p,
				      const struct rstx_core_tx_params *pa)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_true(rstx_core_schedule_tx(&core, duration_tu, p, pa) < 0,
		     "transmission was not refused");
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_TX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		     "a refused transmission emits no terminal event");
}

static rstx_core_handle_t schedule_rx_intent_ok(uint32_t duration_tu,
						struct rstx_core_packet *p,
						bool discovery)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_schedule_rx(&core, duration_tu, p,
					 discovery, NULL));
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_RX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	zassert_not_equal(e->command_status.command_handle,
			  RSTX_CORE_HANDLE_INVALID);
	return e->command_status.command_handle;
}

/* An expected transmission: the guarded window. */
static rstx_core_handle_t schedule_rx_ok(uint32_t duration_tu,
					 struct rstx_core_packet *p)
{
	return schedule_rx_intent_ok(duration_tu, p, false);
}

/* The discovery intent: the whole-slot window. */
static rstx_core_handle_t schedule_rx_discovery_ok(uint32_t duration_tu,
						   struct rstx_core_packet *p)
{
	return schedule_rx_intent_ok(duration_tu, p, true);
}

static void schedule_rx_intent_rejected(uint32_t duration_tu,
					struct rstx_core_packet *p,
					bool discovery)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;
	int ret = rstx_core_schedule_rx(&core, duration_tu, p, discovery, NULL);

	zassert_true(ret < 0, "rejected command must return negative");
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_RX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED);
}

static void schedule_rx_rejected(uint32_t duration_tu,
				 struct rstx_core_packet *p)
{
	schedule_rx_intent_rejected(duration_tu, p, false);
}

/* Exactly one Cancel end event per command. */
static void cancel_status(rstx_core_handle_t handle, enum rstx_core_status want)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	(void)rstx_core_cancel(&core, handle);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_CANCEL_END), 1,
		      "expected exactly one Cancel end event");
	e = evt_from(base, RSTX_CORE_EVT_CANCEL_END);
	zassert_equal(e->cancel_end.command_status, want);
}

static rstx_system_instant_t tref_sync_status(rstx_core_handle_t handle,
					      enum rstx_core_status want)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	(void)rstx_core_tref_sync(&core, handle);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_TREF_SYNC_END), 1,
		      "expected exactly one Tref_Sync end event");
	e = evt_from(base, RSTX_CORE_EVT_TREF_SYNC_END);
	zassert_equal(e->tref_sync_end.command_status, want);
	return (want == RSTX_CORE_SUCCESS) ? e->tref_sync_end.tref : 0;
}

static struct rstx_core_packet *pkt_create_cap(uint16_t cap)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_packet_create(&core, cap));
	e = evt_from(base, RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_not_null(e, "missing Packet_Create end event");
	zassert_equal(e->packet_create_end.command_status, RSTX_CORE_SUCCESS);
	zassert_not_null(e->packet_create_end.core_packet);
	return e->packet_create_end.core_packet;
}

static struct rstx_core_packet *pkt_create(void)
{
	return pkt_create_cap(PKT_CAP);
}

static struct rstx_core_packet *pkt_with(const uint8_t *payload, uint16_t len)
{
	struct rstx_core_packet *p = pkt_create();

	memcpy(p->data, payload, len);
	p->data_len = len;
	return p;
}

static rstx_core_conf_value_t config_get_ok(enum rstx_core_conf_attr attr)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_get(&core, attr));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	zassert_equal(e->config_get_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(e->config_get_end.attribute, attr);
	return e->config_get_end.value;
}

/* ------------------------------------------------------------------ */
/* Bare RAL peer (node B) helpers                                      */
/* ------------------------------------------------------------------ */

static uint8_t b_mem[64];
static struct rstx_ral_packet_buffer *b_pb;

/*
 * Declare the partition a RAL binding no cipher realises: the plain
 * region is the whole PSDU less its frame check sequence, at the
 * buffer's whole room. A schedule on a buffer with no partition is
 * rejected, so the peer declares one before it transmits or receives
 * anything; without a cipher nothing translates a boundary against
 * the declared length.
 */
static void b_plain_partition(void)
{
	int base = b_evt_cnt;
	const struct rstx_ral_event *e;
	uint16_t room = (uint16_t)(b_pb->buffer_size - (uint16_t)(b_pb->psdu - b_pb->buffer_data));

	/* No schedule takes a PSDU past the PHY's maximum, so the
	 * declaration stops there. */
	if (room > ral_b.port->phy_max_psdu_length) {
		room = ral_b.port->phy_max_psdu_length;
	}
	zassert_ok(rstx_ral_buffer_configure_regions(
		&ral_b, b_pb,
		(uint16_t)(room - ral_b.port->psdu_fcs_octets), 0, room));
	e = b_evt_from(base, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_not_null(e, "missing Buffer_ConfigureRegions end event");
	zassert_equal(e->buffer_configure_regions_end.command_status,
		      RSTX_RAL_SUCCESS);
	b_pb->psdu_length = 0;
}

static void b_make_buffer(void)
{
	int base = b_evt_cnt;
	const struct rstx_ral_event *e;

	zassert_ok(rstx_ral_buffer_create(&ral_b,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  b_mem, sizeof(b_mem)));
	e = b_evt_from(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_not_null(e, "missing Buffer_Create end event");
	zassert_equal(e->buffer_create_end.command_status, RSTX_RAL_SUCCESS);
	b_pb = e->buffer_create_end.packet_buffer;
	zassert_not_null(b_pb);
	b_plain_partition();
}

static void b_listen(uint64_t pta, uint64_t guard)
{
	struct rstx_ral_rx_params params = {
		.packet = b_pb,
		.rx_min_at = pta - guard,
		.rx_max_at = pta + guard,
		.frame_timeout = 0,
		.scan = false,
		.psdu_trigger_count = 0,
	};

	/* Declared at the buffer's whole PSDU room up to the PHY's
	 * maximum, the largest PSDU the reception may deliver. */
	b_pb->psdu_length = MIN((uint16_t)(b_pb->buffer_size -
					   (uint16_t)(b_pb->psdu -
						      b_pb->buffer_data)),
				ral_b.port->phy_max_psdu_length);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &params));
}

/* An IV seed the Core under test adopts from a frame carrying it, where
 * the rule under test is that an unprotected frame does not use it. */
static const uint8_t test_seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
	0xa1, 0xb2, 0xc3, 0xd4,
};

/* Little-endian octets of a header field, the way Core writes them. */
static void le_put(uint8_t *at, uint64_t value, unsigned int len)
{
	for (unsigned int i = 0; i < len; i++) {
		at[i] = (uint8_t)((value >> (8u * i)) & 0xffu);
	}
}

static uint64_t le_get(const uint8_t *at, unsigned int len)
{
	uint64_t value = 0u;

	for (unsigned int i = 0; i < len; i++) {
		value |= (uint64_t)at[i] << (8u * i);
	}
	return value;
}

/* Transmit a Core-framed PSDU: the Frame Control field of an
 * unprotected, unaddressed frame carrying both time fields, the
 * four-octet LE timeframe counter, the three-octet LE TUC, then the
 * payload. PTA appears on air exactly at tx_at. */
static void b_send_tfc(uint64_t tx_at, uint64_t tfc, uint32_t tuc,
		       const uint8_t *payload, uint16_t len)
{
	uint8_t *psdu = b_pb->psdu;
	struct rstx_ral_tx_params params = {
		.packet = b_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};

	le_put(psdu, RSTX_CORE_HDR_FC_TFC_TUC, RSTX_CORE_HDR_SIZE_MIN);
	le_put(&psdu[RSTX_CORE_HDR_TFC_OFF], tfc, RSTX_CORE_HDR_TFC_LEN);
	le_put(&psdu[RSTX_CORE_HDR_TUC_OFF], tuc, RSTX_CORE_HDR_TUC_LEN);
	memcpy(&psdu[HDR_OCTETS], payload, len);
	/* The PSDU of the bound PHY, a frame check sequence it counts at
	 * its end included, whose octets the port computes. */
	b_pb->psdu_length = (uint16_t)(HDR_OCTETS + len +
				       ral_b.port->psdu_fcs_octets);

	zassert_ok(rstx_ral_tx_schedule(&ral_b, &params));
}

/* The same, for the tests that do not care which timeframe the frame
 * says it came from. */
static void b_send(uint64_t tx_at, uint32_t tuc, const uint8_t *payload,
		   uint16_t len)
{
	b_send_tfc(tx_at, 0u, tuc, payload, len);
}

/* Transmit an arbitrary PSDU: a frame Core did not build, which is the
 * only way to present it with a header it must refuse. */
static void b_send_raw(uint64_t tx_at, const uint8_t *octets, uint16_t len)
{
	uint8_t *psdu = b_pb->psdu;
	struct rstx_ral_tx_params params = {
		.packet = b_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};

	if (len > 0) {
		memcpy(psdu, octets, len);
	}
	b_pb->psdu_length = len;

	zassert_ok(rstx_ral_tx_schedule(&ral_b, &params));
}

/*
 * Synchronize the Core under test from a frame that carries an IV seed,
 * which it takes nothing of: a synchronization takes no seed, and a Core
 * that never turns protection on draws none. A raw frame at the PTA of a
 * 16 TU first slot carries `test_seed` in an `Aux Sec` its
 * `Aux Sec Present` bit announces, behind both time fields, so the
 * synchronization moves the grid by nothing; the frame is unprotected,
 * `Security Enabled` clear, as this Core accepts while its protection is
 * off. Needs the peer's buffer made and the timeframe open; returns the
 * radio instant the slot after it starts at.
 */
static uint64_t sync_from_a_seeded_frame(rstx_system_instant_t t0)
{
	uint8_t hdr[RSTX_CORE_HDR_SIZE_TFC_TUC + RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0
	};
	struct rstx_core_packet *p = pkt_create();
	rstx_core_handle_t h = schedule_rx_ok(16, p);

	/* Frame Control with bit 7, `Aux Sec Present`, set. */
	le_put(hdr, RSTX_CORE_HDR_FC_TFC_TUC | 0x0080u, RSTX_CORE_HDR_SIZE_MIN);
	memcpy(&hdr[RSTX_CORE_HDR_SIZE_TFC_TUC], test_seed,
	       RSTX_CORE_HDR_AUX_SEC_LEN);
	b_send_raw(sys2rad(t0), hdr, sizeof(hdr));
	rstx_sim_advance_to(&ether, sys2rad(t0) +
			    FRAME_TICKS(RSTX_CORE_HDR_AUX_SEC_LEN) + 500);
	zassert_not_null(rx_end_of(h), "the seeded frame was not received");
	zassert_equal(rx_end_ok(h)->schedule_rx_end.command_status,
		      RSTX_CORE_SUCCESS, "the seeded frame ended %d",
		      (int)rx_end_ok(h)->schedule_rx_end.command_status);
	(void)tref_sync_status(h, RSTX_CORE_SUCCESS);
	return sys2rad(t0 + 16);
}

/* What node B's last concluded reception delivered, which a reception
 * concluding SUCCESS leaves in the buffer's `psdu_length`. */
static uint16_t b_rx_delivered(void)
{
	for (int i = b_evt_cnt - 1; i >= 0; i--) {
		if (b_evts[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			zassert_equal(
				b_evts[i].rx_schedule_end.command_status,
				RSTX_RAL_SUCCESS,
				"node B's last reception delivered nothing");
			return b_pb->psdu_length;
		}
	}
	zassert_unreachable("node B concluded no reception");
	return 0;
}

/* Assert the PSDU node B received carries the Core header with the
 * given slot-start TUC, followed by the payload. */
static void b_check_psdu(const uint8_t *payload, uint16_t len, uint32_t tuc)
{
	const uint8_t *psdu = b_pb->psdu;
	uint32_t got_tuc;

	zassert_equal(b_rx_delivered(), HDR_OCTETS + len,
		      "received PSDU length mismatch");
	zassert_equal((uint32_t)psdu[0] | ((uint32_t)psdu[1] << 8),
		      RSTX_CORE_HDR_FC_TFC_TUC,
		      "Core header Frame Control mismatch");
	got_tuc = (uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF] |
		  ((uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF + 1] << 8) |
		  ((uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF + 2] << 16);
	zassert_equal(got_tuc, tuc, "Core header TUC mismatch");
	zassert_mem_equal(&psdu[HDR_OCTETS], payload, len,
			  "payload mismatch");
}

/* ------------------------------------------------------------------ */
/* A port that records the target node A's RAL arms it with            */
/* ------------------------------------------------------------------ */

/*
 * A copy of the simulator's port whose `tx_arm` and `rx_arm` record the
 * instants they are handed - a transmission's target, a reception's two
 * window edges and its frame deadline - and the buffer a reception is
 * armed into, and then arm exactly as the simulator would. What it is
 * for is a value no event and no frame can show: the bits of a derived
 * instant above the counter width are discarded by the Time Service
 * before it differences and by the simulator before it converts an
 * instant to the medium's time, a `frame_timeout` longer than every
 * frame sent decides nothing on the ether, and the buffer is the RAL's
 * once it is armed, so the only place they are visible is the boundary
 * the value crosses - the operation table the RAL is bound with, which
 * is the one boundary a suite owns. Off unless a test asks for it;
 * everything but the two entries tails into the simulator's own table.
 */
static bool record_a_port;
static struct rstx_ral_port recording_port;
static struct rstx_ral_port_ops recording_ops;
static const struct rstx_ral_port_ops *recorded_ops;
static rstx_ral_instant_t recorded_tx_at;
static unsigned int recorded_tx_arms;
static rstx_ral_instant_t recorded_rx_min_at;
static rstx_ral_instant_t recorded_rx_max_at;
static rstx_ral_instant_t recorded_rx_frame_timeout;
static const struct rstx_ral_packet_buffer *recorded_rx_packet;
static unsigned int recorded_rx_arms;

static int recording_tx_arm(const struct rstx_ral_port *port,
			    const struct rstx_ral_packet_buffer *packet,
			    rstx_ral_instant_t tx_at)
{
	recorded_tx_at = tx_at;
	recorded_tx_arms++;
	return recorded_ops->tx_arm(port, packet, tx_at);
}

static int recording_rx_arm(const struct rstx_ral_port *port,
			    struct rstx_ral_packet_buffer *packet,
			    const struct rstx_ral_rx_params *params)
{
	recorded_rx_min_at = params->rx_min_at;
	recorded_rx_max_at = params->rx_max_at;
	recorded_rx_frame_timeout = params->frame_timeout;
	recorded_rx_packet = packet;
	recorded_rx_arms++;
	return recorded_ops->rx_arm(port, packet, params);
}

static const struct rstx_ral_port *recording_port_of(
	const struct rstx_ral_port *port)
{
	recording_port = *port;
	recorded_ops = port->ops;
	recording_ops = *port->ops;
	recording_ops.tx_arm = recording_tx_arm;
	recording_ops.rx_arm = recording_rx_arm;
	recording_port.ops = &recording_ops;
	recorded_tx_at = 0;
	recorded_tx_arms = 0;
	recorded_rx_min_at = 0;
	recorded_rx_max_at = 0;
	recorded_rx_frame_timeout = 0;
	recorded_rx_packet = NULL;
	recorded_rx_arms = 0;
	return &recording_port;
}

/*
 * A Configuration Service that answers one attribute with a value of
 * the test's own. The RAL serves every quantity Core reads at
 * initialisation from a field of the bound port's descriptor, so on
 * every port this tree has the answer and that field are one number,
 * and a Core reading the field would compute exactly what a Core
 * reading the service computes. What tells the two apart is a RAL whose
 * answer is not that field - which the specification allows any RAL to
 * be, since it knows no descriptor - and this is one: the service's
 * own command runs, refusals and all, and only a successful answer's
 * value is replaced, on its way to the sink registered when the read
 * was issued. Reached through a link-time wrap of rstx_ral_conf_get()
 * in this image alone (CMakeLists.txt); with nothing armed every read
 * is the service's own.
 */
static bool conf_answer_armed;
static enum rstx_ral_conf_attr conf_answer_attr;
static rstx_ral_conf_value_t conf_answer_value;
static rstx_ral_event_cb_t conf_answer_sink;

int __real_rstx_ral_conf_get(struct rstx_ral *ral,
			     enum rstx_ral_conf_attr attribute);
int __wrap_rstx_ral_conf_get(struct rstx_ral *ral,
			     enum rstx_ral_conf_attr attribute);

static void conf_answer_rewrite(struct rstx_ral *ral,
				const struct rstx_ral_event *event,
				void *user_data)
{
	struct rstx_ral_event answered = *event;

	if (answered.id == RSTX_RAL_EVT_CONF_GET_END &&
	    answered.conf_get_end.command_status == RSTX_RAL_SUCCESS) {
		answered.conf_get_end.value = conf_answer_value;
	}
	conf_answer_sink(ral, &answered, user_data);
}

int __wrap_rstx_ral_conf_get(struct rstx_ral *ral,
			     enum rstx_ral_conf_attr attribute)
{
	int ret;

	if (!conf_answer_armed || attribute != conf_answer_attr) {
		return __real_rstx_ral_conf_get(ral, attribute);
	}
	conf_answer_sink = ral->event_cb;
	ral->event_cb = conf_answer_rewrite;
	ret = __real_rstx_ral_conf_get(ral, attribute);
	ral->event_cb = conf_answer_sink;
	return ret;
}

/* ------------------------------------------------------------------ */
/* Suite fixture                                                       */
/* ------------------------------------------------------------------ */

/* Build the whole topology on a given simulated platform. The fixture
 * uses the defaults; a test that needs different platform constants
 * (e.g. another detection interval) calls this again with its own. */
static void core_exec_setup(const struct rstx_sim_config *cfg)
{
	const struct rstx_ral_port *pa;
	const struct rstx_ral_port *pb;

	rstx_sim_ether_init(&ether, cfg);
	pa = rstx_sim_node_init(&node_a, &ether);
	pb = rstx_sim_node_init(&node_b, &ether);

	core_evt_cnt = 0;
	b_evt_cnt = 0;
	b_pb = NULL;
	reentry_budget = 0;
	reentry_pkt = NULL;
	rearm_pkt = NULL;
	rearm_tu = 0;
	cancel_on_tx_end = RSTX_CORE_HANDLE_INVALID;
	cancel_on_tx_end_ran = false;
	sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
	sync_on_rx_end_ret = -1;
	sync_on_rx_end_ral_from = 0;
	sync_on_rx_end_ral_to = 0;
	calibrate_on_rx_end = RSTX_CORE_HANDLE_INVALID;
	calibrate_on_rx_end_ret = -1;
	cancel_on_accepted = false;
	cancel_on_accepted_ret = -1;
	sleep_on_tx_end = RSTX_CORE_HANDLE_INVALID;
	sleep_on_tx_end_ret = -1;
	memset(&readable_probe, 0, sizeof(readable_probe));

	if (record_a_port) {
		pa = recording_port_of(pa);
	}
	zassert_ok(rstx_ral_init(&ral_a, pa, a_ral_cb, NULL));
	zassert_ok(rstx_ral_init(&ral_b, pb, b_ral_cb, NULL));
	/* A fresh RAL is in SLEEP; wake both before scheduling. */
	zassert_ok(rstx_ral_state_wakeup(&ral_a));
	zassert_ok(rstx_ral_state_wakeup(&ral_b));

	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_core_init(&core, &ral_a, &core_port, core_cb, NULL));

	/* Interpose the spy on the sink Core just installed. */
	core_ral_sink = ral_a.event_cb;
	ral_a.event_cb = a_ral_spy;
	a_ral_cnt = 0;

	/* Baseline: 10 system ticks into the timeline, tick-aligned so
	 * system/radio conversions in the tests stay exact. */
	rstx_sim_advance_to(&ether, 10 * ether.cfg.radio_ticks_per_system_tick);

	core_evt_cnt = 0;
	b_evt_cnt = 0;
	a_ral_cnt = 0;
}

static void core_exec_before(void *fixture)
{
	struct rstx_sim_config cfg;

	ARG_UNUSED(fixture);

	record_a_port = false;
	conf_answer_armed = false;
	rstx_sim_config_default(&cfg);
	core_exec_setup(&cfg);
}

ZTEST_SUITE(core_exec, NULL, NULL, core_exec_before, NULL, NULL);

/* The whole topology over a default platform whose Configuration
 * Service answers `attribute` with `value`, which is what Core reads
 * when core_exec_setup() initialises it; the answer is withdrawn
 * afterwards, so nothing but that read sees it. */
static void setup_with_answer(enum rstx_ral_conf_attr attribute,
			      rstx_ral_conf_value_t value)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	conf_answer_attr = attribute;
	conf_answer_value = value;
	conf_answer_armed = true;
	core_exec_setup(&cfg);
	conf_answer_armed = false;
}

/*
 * `rstx_core_init` takes the RAL's event registration and only then
 * reads `radioTimeFrequency` through it, because the read is captured
 * by the sink it just installed. So the one refusal that read has runs
 * with the registration already displaced, and an init that returns an
 * error gives it back: the caller has been told the instance is
 * unusable, and a RAL that went on dispatching into it would be holding
 * a pointer to a Core nobody owns.
 *
 * The refusal is reached the way a client would reach it, with no field
 * forged: `ral_b` is a RAL this suite drives directly, and a
 * Configuration Get is refused while the RAL is PENDING, so an
 * application bringing Core up over a RAL whose reception is already in
 * flight gets exactly this failure. What discriminates is the sink the
 * next RAL event reaches - the recorder that owned it before the call,
 * rather than the Core the call refused to build.
 */
ZTEST(core_exec, test_a_failed_init_gives_the_ral_registration_back)
{
	static struct rstx_core dead_core;
	static struct rstx_core_port dead_port;
	int base;

	const struct rstx_ral_event *e;

	b_make_buffer();
	b_listen(rstx_sim_now(&ether) + 4000u, 500u);

	/* The premise: with a reception pending, the read the init is
	 * about to make really is refused. Asserted here, since the
	 * init's own copy of it is consumed by the capture sink rather
	 * than delivered. */
	base = b_evt_cnt;
	zassert_true(rstx_ral_conf_get(&ral_b,
				       RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY) < 0);
	e = b_evt_from(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_not_null(e);
	zassert_equal((int)e->conf_get_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_ALLOWED);

	rstx_sim_core_port_init(&dead_port, &ether);
	zassert_equal(rstx_core_init(&dead_core, &ral_b, &dead_port, core_cb,
				     NULL), -EIO,
		      "an init whose frequency read is refused must fail");

	/* The next RAL event goes where it went before the call. */
	base = b_evt_cnt;
	core_evt_cnt = 0;
	zassert_ok(rstx_ral_cancel(&ral_b));
	zassert_not_null(b_evt_from(base, RSTX_RAL_EVT_RX_SCHEDULE_END),
			 "the reception's end must reach the previous sink");
	zassert_not_null(b_evt_from(base, RSTX_RAL_EVT_CANCEL_END),
			 "the cancel's end must reach the previous sink");
	zassert_equal(core_evt_cnt, 0,
		      "the instance the call refused to build must emit "
		      "nothing");
}

/* ------------------------------------------------------------------ */
/* Timeframe intake                                                    */
/* ------------------------------------------------------------------ */

/* Without an established TREF a timeframe request ends with
 * ERROR_TREF_NOT_SET, synchronously. */
ZTEST(core_exec, test_timeframe_requires_tref)
{
	int ret;

	set_tu();

	int base = core_evt_cnt;

	ret = rstx_core_schedule_timeframe(&core, 16);
	zassert_true(ret < 0);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END),
		      1, "expected exactly one end event");
	zassert_equal(evt_from(base, RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END)
			      ->schedule_timeframe_end.command_status,
		      RSTX_CORE_ERROR_TREF_NOT_SET);
}

/* coreTuSize is a precondition for the first timeframe; the binding
 * rejects at intake (the spec defines no status; asserting only
 * non-SUCCESS). */
ZTEST(core_exec, test_timeframe_requires_tu_size)
{
	const struct rstx_core_event *e;

	(void)set_tref_in(100);
	e = schedule_tf(16);
	zassert_not_equal(e->schedule_timeframe_end.command_status,
			  RSTX_CORE_SUCCESS,
			  "timeframe must not succeed without coreTuSize");
}

/*
 * While a timeframe is active and not fully allocated, a new timeframe ends
 * with ERROR_TIMEFRAME_ACTIVE and TREF is not updated.
 */
ZTEST(core_exec, test_timeframe_active_not_replaced)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	schedule_skip_status(4, false, RSTX_CORE_SUCCESS); /* partial fill */

	schedule_tf_status(16, RSTX_CORE_ERROR_TIMEFRAME_ACTIVE);
	zassert_equal(tref_get_ok(), t0, "TREF must not advance on rejection");

	/* The condition is FULL allocation, not nearly: one unallocated
	 * TU still holds the timeframe open, and the next TU releases it. */
	schedule_skip_status(11, false, RSTX_CORE_SUCCESS); /* 15 of 16 */
	schedule_tf_status(16, RSTX_CORE_ERROR_TIMEFRAME_ACTIVE);
	zassert_equal(tref_get_ok(), t0, "TREF must not advance on rejection");

	schedule_skip_status(1, false, RSTX_CORE_SUCCESS); /* 16 of 16 */
	schedule_tf_ok(16, t0 + 16);
}

/* First timeframe reports the established TREF; once fully allocated
 * (with a skip), a second timeframe succeeds and the TREF its end event
 * reports - the one it starts at - is advanced by exactly the previous
 * duration in system time (1 TU == 1 system tick here). */
ZTEST(core_exec, test_timeframe_after_skip_fill)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	schedule_skip_status(16, false, RSTX_CORE_SUCCESS); /* full fill */
	schedule_tf_ok(16, t0 + 16);
}

/* ------------------------------------------------------------------ */
/* Action intake                                                       */
/* ------------------------------------------------------------------ */

/*
 * TX/RX scheduling without a timeframe is REJECTED in the
 * CommandStatusEvent, which names the command and carries REJECTED as
 * the reason, and is followed by no other event at all - no terminal
 * event, and nothing else - while the clock runs on.
 */
ZTEST(core_exec, test_actions_need_timeframe)
{
	struct rstx_core_packet *p;
	static const uint8_t pay[1] = { 0x42 };
	int base;

	set_tu();
	(void)set_tref_in(100);
	p = pkt_with(pay, sizeof(pay));

	base = core_evt_cnt;
	schedule_tx_rejected(4, p);
	schedule_rx_rejected(4, p);

	rstx_sim_advance(&ether, 200000);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		      "REJECTED must close the lifecycle without an end event");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 0,
		      "REJECTED must close the lifecycle without an end event");
	zassert_equal(core_evt_cnt - base, 2,
		      "a rejected invocation was followed by %d other event(s)",
		      core_evt_cnt - base - 2);
}

/* A duration overrunning the remaining timeframe budget is REJECTED;
 * a duration that fits exactly is accepted. */
ZTEST(core_exec, test_action_overrun_rejected)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);
	p = pkt_with(pay, sizeof(pay));

	schedule_tf_ok(8, t0);

	schedule_tx_rejected(9, p);                        /* 9 > 8 */
	schedule_skip_status(4, false, RSTX_CORE_SUCCESS); /* 4 left */
	schedule_tx_rejected(5, p);
	schedule_rx_rejected(5, p);
	(void)schedule_tx_ok(4, p); /* exact fit is accepted */
}

/*
 * Skip end events are emitted synchronously at intake with the skip-specific
 * statuses; no CommandStatusEvent is emitted, and a skip that authorized
 * sleep with no action after it wakes nothing, so no Wakeup event is emitted
 * either (the window is slept before the action scheduled next).
 */
ZTEST(core_exec, test_skip_intake)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);

	schedule_skip_status(4, false, RSTX_CORE_ERROR_NO_TIMEFRAME);

	schedule_tf_ok(8, t0);
	schedule_skip_status(9, false, RSTX_CORE_ERROR_OVERRUN);
	schedule_skip_status(8, true, RSTX_CORE_SUCCESS);

	/* Cross the whole (empty) timeframe: the skip authorized sleep,
	 * and no action follows it to wake for, so CORE_Wakeup_Event
	 * must not appear. */
	rstx_sim_advance_to(&ether, sys2rad(t0 + 8) + 1000);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "Wakeup was emitted where sleep was only authorized");
}

/* Duration valid range is greater than 0 for all four scheduling
 * commands. The spec defines no rejection status for 0, so only
 * non-acceptance is asserted.
 *
 * The range is bounded BELOW and the floor is at zero rather than
 * above it, so the smallest positive duration is asserted beside the
 * refusals, at the skip intake: without it a binding that refused one
 * TU as well as zero would satisfy every assertion here, the controls
 * in this suite all standing at durations several TU wide. The
 * timeframe intake's own floor is not reachable from this test, a
 * second opening meeting ERROR_TIMEFRAME_ACTIVE before its duration is
 * read. */
ZTEST(core_exec, test_zero_duration_rejected)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x42 };
	int base;

	set_tu();
	t0 = set_tref_in(100);
	p = pkt_with(pay, sizeof(pay));

	e = schedule_tf(0);
	zassert_not_equal(e->schedule_timeframe_end.command_status,
			  RSTX_CORE_SUCCESS);

	schedule_tf_ok(8, t0);

	base = core_evt_cnt;
	(void)rstx_core_schedule_skip(&core, 0, false);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END), 1);
	zassert_not_equal(evt_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END)
				  ->schedule_skip_end.command_status,
			  RSTX_CORE_SUCCESS);

	base = core_evt_cnt;
	(void)rstx_core_schedule_tx(&core, 0, p, NULL);
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_TX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED);

	base = core_evt_cnt;
	(void)rstx_core_schedule_rx(&core, 0, p, false, NULL);
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_RX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_REJECTED);

	/* The smallest duration inside the range, at the same intake the
	 * zero above was refused at. The open timeframe has eight TU and
	 * nothing allocated, so one TU is admissible on every ground but
	 * the range itself. */
	base = core_evt_cnt;
	(void)rstx_core_schedule_skip(&core, 1, false);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END), 1);
	zassert_equal(evt_from(base, RSTX_CORE_EVT_SCHEDULE_SKIP_END)
			      ->schedule_skip_end.command_status,
		      RSTX_CORE_SUCCESS,
		      "one TU is inside the valid range, so a refusal that "
		      "reached it would be refusing a duration the range "
		      "admits");
}

/* ------------------------------------------------------------------ */
/* TX execution on the ether                                           */
/* ------------------------------------------------------------------ */

/*
 * An accepted TX in the slot starting at TUC s puts its PTA on air at
 * tref_radio + (s + coreTxOffset) * coreTuSize, framed with the PTA's own
 * TUC; the CommandStatusEvent carries the command, the status and the
 * handle, the end event carries that handle again, and it carries SUCCESS
 * because the RAL's own end event did - once, with the clock run on past
 * the conclusion. */
ZTEST(core_exec, test_tx_on_air)
{
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[3] = { 0xaa, 0xbb, 0xcc };
	int base;

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 3 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(3, false, RSTX_CORE_SUCCESS);

	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	base = core_evt_cnt;
	h = schedule_tx_ok(8, p);
	/* No end event before the RAL operation concluded */
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 0);

	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 1);

	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx, "peer RX did not conclude");
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "peer did not receive the frame");
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "PTA not at tref_radio + s * coreTuSize");
	b_check_psdu(pay, sizeof(pay), 3);
}

/*
 * On a PHY whose PSDU counts its frame check sequence, the frame Core
 * composes counts it after the header and the payload. Read off the air:
 * the peer receives the header, the payload and the two octets the port
 * computed in their place, so the length it reports is two more than the
 * header and the payload - where a Core leaving them out would have the
 * port put the FCS where the last two payload octets belong, and the peer
 * receive a payload two octets short.
 */
ZTEST(core_exec, test_core_counts_the_fcs_in_the_frame_it_composes)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[3] = { 0xaa, 0xbb, 0xcc };

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	core_exec_setup(&cfg);
	zassert_equal(ral_a.port->psdu_fcs_octets, 2);

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 3 * TU_TICKS;
	schedule_tf_ok(32, t0);
	schedule_skip_status(3, false, RSTX_CORE_SUCCESS);

	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);
	h = schedule_tx_ok(8, p);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(b_rx_delivered(), HDR_OCTETS + sizeof(pay) + 2U,
		      "the PSDU counts its FCS after the payload");
	zassert_mem_equal(b_pb->psdu + HDR_OCTETS,
			  pay, sizeof(pay), "the payload behind the header");
}

/*
 * The receive half. A frame whose PSDU ends with the FCS its PHY counts
 * is delivered with the payload ahead of it and not the FCS: the
 * CorePacket's payload is what the peer sent, neither two octets longer
 * nor ending in the check field.
 */
ZTEST(core_exec, test_core_leaves_the_fcs_out_of_the_payload)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[4] = { 0x01, 0x02, 0x03, 0x04 };

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	core_exec_setup(&cfg);

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(11, p);
	b_make_buffer();
	b_send(sys2rad(t0), 5, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
				    2000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(p->data_len, sizeof(pay),
		      "the payload counts the FCS behind it");
	zassert_mem_equal(p->data, pay, sizeof(pay));
}

/*
 * After the RAL reports SUCCESS, a PSDU shorter than the Core header it
 * announces and the frame check sequence the PHY counts inside it,
 * `psdu_length < H + F`, is refused with ERROR_RX_FAILED and no
 * CorePacket. On a PHY counting two FCS octets a peer sends an
 * unaddressed header of 9 octets: as a PSDU of 11, the header and the
 * FCS, it is delivered with an empty payload; as a PSDU of 10 the FCS
 * takes the header's last octet, and it is refused. The boundary is the
 * one a check comparing the PSDU with the header alone passes.
 */
ZTEST(core_exec, test_a_psdu_shorter_than_its_header_and_fcs_is_refused)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	uint64_t s0;
	uint8_t hdr[RSTX_CORE_HDR_SIZE_TFC_TUC + 2u] = { 0 };
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	core_exec_setup(&cfg);
	zassert_equal(ral_a.port->psdu_fcs_octets, 2);
	le_put(hdr, RSTX_CORE_HDR_FC_TFC_TUC, RSTX_CORE_HDR_SIZE_MIN);

	set_tu();
	t0 = set_tref_in(100);
	s0 = sys2rad(t0);
	schedule_tf_ok(64, t0);
	p = pkt_create();
	b_make_buffer();

	h = schedule_rx_ok(16, p);
	b_send_raw(s0, hdr, (uint16_t)(HDR_OCTETS + 2u));
	rstx_sim_advance_to(&ether, s0 + 8u * TU_TICKS);
	e = rx_end_ok(h);
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PSDU of the header and the FCS ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(p->data_len, 0, "the header and the FCS carry no payload");

	h = schedule_rx_ok(16, p);
	b_send_raw(s0 + 16u * TU_TICKS, hdr, (uint16_t)(HDR_OCTETS + 1u));
	rstx_sim_advance_to(&ether, s0 + 32u * TU_TICKS);
	e = rx_end_ok(h);
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a PSDU one octet short of the header and the FCS ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_is_null(e->schedule_rx_end.core_packet,
			"the refused frame delivered a CorePacket");
}

/*
 * A frame addressed to a short destination carries the fields the
 * Frame Control field announces, in the order the format has them,
 * and the payload begins behind all of them. The source mode is the
 * command's `src_addr_mode` parameter and the address value the
 * attribute's: the command names SHORT, so the frame carries
 * `coreShortAddress`, and no source PAN because the destination PAN
 * is not this node's own - which is the clear half of the PAN ID
 * Compression rule, the bit staying clear exactly because the two
 * differ, and a clear bit announcing no `Src PAN`. The set-bit case
 * is the compressed test below.
 */
ZTEST(core_exec, test_tx_addressed_short)
{
	static const uint8_t pay[2] = { 0x5a, 0xa5 };
	static const struct rstx_core_tx_params params = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.dst_addr = 0x1234,
		.dst_pan_id = 0xabcd,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	};
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	const uint8_t *psdu;
	uint16_t fc;

	set_tu();
	/*
	 * BOTH addresses are assigned, so the frame's source fields
	 * are decided by the command alone: it names SHORT, and the
	 * assigned extended address must leave no trace in the header.
	 */
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0042));
	zassert_ok(rstx_core_config_set(&core,
					RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID, 0x0eee));
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0);

	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	zassert_ok(rstx_core_schedule_tx(&core, 8, p, &params),
		   "addressed transmission refused");
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(16) + 500);

	psdu = b_pb->psdu;
	fc = (uint16_t)psdu[0] | (uint16_t)((uint16_t)psdu[1] << 8);
	/* Frame type, TFC and TUC Present, destination SHORT, source
	 * SHORT, no PAN ID Compression because the destination PAN is not
	 * this node's; Security Enabled and Aux Sec Present clear on a
	 * frame no protection covers. */
	zassert_equal(fc, 0x2831, "frame control 0x%04x", fc);
	zassert_equal(le_get(&psdu[2], 2), 0xabcd, "destination PAN");
	zassert_equal(le_get(&psdu[4], 2), 0x1234, "destination address");
	/* No source PAN under a clear bit, so the source address follows
	 * the destination address directly. */
	zassert_equal(le_get(&psdu[6], 2), 0x0042, "source address");
	/* The timeframe counter precedes the TUC in the drafted field
	 * order, so each is read at its own offset behind the addressing
	 * fields, and an unprotected frame carries no `Aux Sec` behind
	 * them. */
	zassert_equal(le_get(&psdu[8], RSTX_CORE_HDR_TFC_LEN), 0u,
		      "timeframe counter");
	zassert_equal(le_get(&psdu[12], RSTX_CORE_HDR_TUC_LEN), 0u, "TUC");
	zassert_equal(b_rx_delivered(), 15 + sizeof(pay),
		      "psdu length %u", b_rx_delivered());
	zassert_mem_equal(&psdu[15], pay, sizeof(pay), "payload");
}

/*
 * The two fields the short case cannot show. An extended source
 * address is eight octets, carried when the command's `src_addr_mode`
 * names EXTENDED, and the PAN ID Compression bit is set exactly when
 * both modes are present and the destination PAN is this node's own -
 * which is what puts the source PAN in the frame: the set bit
 * announces `Src PAN`, carrying `corePanId`, between the destination
 * address and the extended source address.
 */
ZTEST(core_exec, test_tx_addressed_extended_and_compressed)
{
	static const uint8_t pay[1] = { 0x77 };
	static const struct rstx_core_tx_params params = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.dst_addr = 0x9876,
		.dst_pan_id = 0x0eee,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
	};
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	const uint8_t *psdu;
	uint16_t fc;
	uint64_t src = 0;
	int i;

	set_tu();
	/* The command names EXTENDED and only that attribute is
	 * assigned; the PAN IDs agree, so compression applies. */
	zassert_ok(rstx_core_config_set(&core,
					RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID, 0x0eee));
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0);

	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	zassert_ok(rstx_core_schedule_tx(&core, 8, p, &params),
		   "addressed transmission refused");
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(24) + 500);

	psdu = b_pb->psdu;
	fc = (uint16_t)psdu[0] | (uint16_t)((uint16_t)psdu[1] << 8);
	/* Frame type, TFC and TUC Present, PAN ID Compression,
	 * destination SHORT, source EXTENDED. */
	zassert_equal(fc, 0x3871, "frame control 0x%04x", fc);
	zassert_equal(le_get(&psdu[2], 2), 0x0eee, "destination PAN");
	zassert_equal(le_get(&psdu[4], 2), 0x9876, "destination address");
	/* The source PAN the set bit announces, then the extended
	 * source address behind it. */
	zassert_equal(le_get(&psdu[6], 2), 0x0eee, "source PAN");
	for (i = 7; i >= 0; i--) {
		src = (src << 8) | psdu[8 + i];
	}
	zassert_equal(src, 0x0123456789abcdefULL, "source address");
	zassert_equal(b_rx_delivered(), 23 + sizeof(pay),
		      "psdu length %u", b_rx_delivered());
	zassert_mem_equal(&psdu[23], pay, sizeof(pay), "payload");
}

/*
 * Core determines a transmission's header, its TFC included, at the
 * acceptance and writes it there once, so a synchronization that sets
 * another TFC while the transmission is still queued rewrites nothing
 * of it. The frame airs the TFC it was accepted with, which receivers
 * holding the new one may refuse - the cost the Security Overview
 * names - and the synchronization issues no Buffer Manager command,
 * there being nothing to cover.
 *
 * The sync is issued from inside the reception's own end event, which is
 * where an event-driven client issues it and the only instant at which
 * the slot behind it is still queued: Core submits the next entry as
 * soon as this callback returns. The raw peer supplies the incoming
 * frame, a network whose TFC is 7, which the sync sets; the queued
 * transmission was accepted under this node's 0, and the peer reads that
 * off its own buffer.
 */
ZTEST(core_exec, test_a_queued_transmission_airs_the_tfc_it_was_accepted_with)
{
	static const uint8_t in_pay[2] = { 0x11, 0x22 };
	static const uint8_t out_pay[2] = { 0xa5, 0x5a };
	static const uint32_t net_tfc = 7u;
	rstx_system_instant_t t0;
	uint64_t rx_pta;
	uint64_t tx_pta;
	struct rstx_core_packet *p_rx;
	struct rstx_core_packet *p_tx;
	rstx_core_handle_t h_rx;
	const uint8_t *psdu;
	uint64_t got_tfc;

	set_tu();
	t0 = set_tref_in(100);
	rx_pta = sys2rad(t0);
	tx_pta = sys2rad(t0 + 16u);

	schedule_tf_ok(64, t0);
	p_rx = pkt_create();
	p_tx = pkt_with(out_pay, sizeof(out_pay));

	/* Both slots accepted before the sync, so the transmission's
	 * header is written under the pre-sync counter. */
	h_rx = schedule_rx_ok(16, p_rx);
	zassert_ok(rstx_core_schedule_tx(&core, 16, p_tx, NULL),
		   "queued transmission refused");

	/* The sync is issued from inside the reception's own end event,
	 * which is where an event-driven client issues it and the only
	 * instant at which the slot behind it is still queued: Core
	 * submits the next entry as soon as this callback returns. */
	sync_on_rx_end = h_rx;

	/* A frame of a network whose timeframe counter is 7. */
	b_make_buffer();
	b_send_tfc(rx_pta, net_tfc, 0u, in_pay, sizeof(in_pay));
	rstx_sim_advance_to(&ether, rx_pta + FRAME_TICKS(sizeof(in_pay)) + 500);

	zassert_equal(sync_on_rx_end_ret, 0,
		      "the sync from inside the end event returned %d",
		      sync_on_rx_end_ret);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		      net_tfc, "the sync did not set the network's TFC");
	{
		int marks = 0;

		for (int i = sync_on_rx_end_ral_from;
		     i < sync_on_rx_end_ral_to; i++) {
			marks += a_ral_ids[i] ==
				 RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END;
		}
		zassert_equal(marks, 0,
			      "the sync reported %d touched range(s) of a "
			      "header it has no reason to rewrite", marks);
	}

	/* The peer listens for the queued transmission. */
	b_listen(tx_pta, GUARD);
	rstx_sim_advance_to(&ether,
			    tx_pta + FRAME_TICKS(sizeof(out_pay)) + 500);

	psdu = b_pb->psdu;
	zassert_equal(b_rx_delivered(), HDR_OCTETS + sizeof(out_pay),
		      "the queued transmission did not reach the peer");
	got_tfc = le_get(&psdu[RSTX_CORE_HDR_TFC_OFF], RSTX_CORE_HDR_TFC_LEN);
	zassert_equal(got_tfc, 0u,
		      "the frame aired TFC %llu, not the 0 it was accepted "
		      "with", (unsigned long long)got_tfc);
}

/*
 * Where the grid puts a slot's timeframe moves with every correction of
 * the grid, whether the slot's own operation is already submitted or
 * already retained as a reception. Four receptions at TUC 0, 16, 32 and
 * 48, and a peer whose grid sits 400 radio ticks after this node's and
 * then drifts 400 more. The sync from the first moves the grid 400 while
 * the second is SUBMITTED, so the second's own frame then measures
 * nothing further and its sync leaves TREF where it is. The third and
 * fourth both conclude before the sync from the third moves the grid
 * another 400, so the fourth is RETAINED through that move and its sync
 * again leaves TREF standing. A timeframe start left behind by either
 * move would charge the same correction twice, and 400 ticks twice
 * crosses a system tick that 400 once does not, so the TREF each second
 * sync reports says which happened.
 */
ZTEST(core_exec, test_a_slots_timeframe_moves_with_the_grid_once_submitted_or_retained)
{
	static const uint8_t pay[2] = { 0x50, 0x51 };
	rstx_system_instant_t t0;
	rstx_system_instant_t tref;
	struct rstx_core_packet *p[4];
	rstx_core_handle_t h[4];

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	for (int i = 0; i < 4; i++) {
		p[i] = pkt_create();
		h[i] = schedule_rx_ok(16, p[i]);
	}
	b_make_buffer();

	/* The first reception concludes and the second is submitted. */
	b_send(sys2rad(t0) + 400u, 0u, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 400u +
					   FRAME_TICKS(sizeof(pay)) + 500);
	tref = tref_sync_status(h[0], RSTX_CORE_SUCCESS);

	b_send(sys2rad(t0 + 16u) + 400u, 16u, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0 + 16u) + 400u +
					   FRAME_TICKS(sizeof(pay)) + 500);
	zassert_equal(tref_sync_status(h[1], RSTX_CORE_SUCCESS), tref,
		      "a slot submitted before the move was charged the "
		      "move again");

	/* The peer drifts: both later frames 400 ticks further on. */
	b_send(sys2rad(t0 + 32u) + 800u, 32u, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0 + 32u) + 800u +
					   FRAME_TICKS(sizeof(pay)) + 500);
	b_send(sys2rad(t0 + 48u) + 800u, 48u, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0 + 48u) + 800u +
					   FRAME_TICKS(sizeof(pay)) + 500);
	tref = tref_sync_status(h[2], RSTX_CORE_SUCCESS);
	zassert_equal(tref_sync_status(h[3], RSTX_CORE_SUCCESS), tref,
		      "a reception retained before the move was charged the "
		      "move again");
}

/*
 * A synchronization that sets another TFC is not refused for a
 * transmission Core has already submitted to the RAL, and that
 * transmission, like the one queued behind it, airs the TFC it was
 * accepted with: Core determined each header at the acceptance and
 * rewrites none of it. The frame here carries 7 where this node's
 * timeframe is 0.
 *
 * The state needs one transmission behind the reception and the sync
 * issued after the end event returns: Core submits the next entry as
 * that callback unwinds, so the top-level sync on the retained handle
 * finds it submitted. A second transmission is queued behind it, and the
 * raw peer listens for both.
 */
ZTEST(core_exec, test_a_sync_past_a_submitted_transmission_leaves_its_frame)
{
	static const uint8_t in_pay[2] = { 0x11, 0x22 };
	static const uint8_t out_pay[2] = { 0xa5, 0x5a };
	rstx_system_instant_t t0;
	uint64_t rx_pta;
	struct rstx_core_packet *p_rx;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h_rx;

	set_tu();
	t0 = set_tref_in(100);
	rx_pta = sys2rad(t0);

	schedule_tf_ok(64, t0);
	p_rx = pkt_create();
	p1 = pkt_with(out_pay, sizeof(out_pay));
	p2 = pkt_with(out_pay, sizeof(out_pay));

	h_rx = schedule_rx_ok(16, p_rx);
	zassert_ok(rstx_core_schedule_tx(&core, 16, p1, NULL), "tx 1 refused");
	zassert_ok(rstx_core_schedule_tx(&core, 16, p2, NULL), "tx 2 refused");

	b_make_buffer();
	b_send_tfc(rx_pta, 7u, 0u, in_pay, sizeof(in_pay));
	rstx_sim_advance_to(&ether, rx_pta + FRAME_TICKS(sizeof(in_pay)) + 500);

	/* The reception concluded and Core has submitted the first
	 * transmission; the second is still queued. */
	(void)tref_sync_status(h_rx, RSTX_CORE_SUCCESS);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 7u,
		      "the sync did not set the frame's TFC");

	for (int i = 0; i < 2; i++) {
		uint64_t tx_pta = sys2rad(t0 + 16u * (uint32_t)(i + 1));
		uint64_t got;

		b_listen(tx_pta, GUARD);
		rstx_sim_advance_to(&ether, tx_pta +
					    FRAME_TICKS(sizeof(out_pay)) + 500);
		zassert_equal(b_rx_delivered(), HDR_OCTETS + sizeof(out_pay),
			      "transmission %d did not reach the peer", i);
		got = le_get(&b_pb->psdu[RSTX_CORE_HDR_TFC_OFF],
			     RSTX_CORE_HDR_TFC_LEN);
		zassert_equal(got, 0u,
			      "transmission %d aired TFC %llu, not the 0 it "
			      "was accepted with", i, (unsigned long long)got);
	}
}

/*
 * The source addressing mode is the command's `src_addr_mode`
 * parameter, so a command that claims no source airs the unaddressed
 * header whatever the attribute set holds. Both source-address
 * attributes are assigned and the command passes NULL, the broadcast
 * default - if the configuration alone could widen the header, this
 * frame would carry an address the caller never asked to announce.
 */
ZTEST(core_exec, test_tx_source_mode_is_the_commands)
{
	static const uint8_t pay[2] = { 0xc3, 0x3c };
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	const uint8_t *psdu;
	uint16_t fc;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0042));
	zassert_ok(rstx_core_config_set(&core,
					RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID, 0x0eee));
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0);

	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	zassert_ok(rstx_core_schedule_tx(&core, 8, p, NULL),
		   "unaddressed transmission refused");
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(16) + 500);

	psdu = b_pb->psdu;
	fc = (uint16_t)psdu[0] | (uint16_t)((uint16_t)psdu[1] << 8);
	/* Frame type, TFC and TUC Present, and nothing else: no
	 * addressing mode bits, no PAN ID Compression, and neither
	 * Security Enabled nor Aux Sec Present on a frame no protection
	 * covers. */
	zassert_equal(fc, 0x0031u, "frame control 0x%04x", fc);
	zassert_equal(b_rx_delivered(), HDR_OCTETS + sizeof(pay),
		      "psdu length %u", b_rx_delivered());
	zassert_mem_equal(&psdu[HDR_OCTETS], pay, sizeof(pay), "payload");
}

/*
 * A receiver reads the fields the Frame Control field announces and
 * hands the layer above the payload behind them - here under a set
 * PAN ID Compression bit, so the walk counts the two `Src PAN` octets
 * it announces and the payload is two octets further back than it
 * would be with the bit clear. The frame comes from the raw peer
 * because this Core would have to be configured into the sender's
 * identity to build one, and what is being checked is that the reader
 * walks a header it did not write.
 */
ZTEST(core_exec, test_rx_addressed_payload_offset)
{
	/* FC 0x3861: destination SHORT, source EXTENDED, PAN ID
	 * Compression, TUC present, no counter, unprotected.
	 * Nineteen octets of header, then three of payload. */
	static const uint8_t frame[22] = {
		0x61, 0x38,
		0xee, 0x0e,
		0x76, 0x98,
		0xee, 0x0e,
		0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
		0x2a, 0x00, 0x00,
		0xd0, 0x0d, 0x1e,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	set_tu();
	/* The PAN the frame is addressed to, which a Core refuses unless it
	 * is its own. */
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID, 0x0eee));
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(64, t0);
	p = pkt_create();

	h = schedule_rx_ok(16, p);
	b_send_raw(sys2rad(t0), frame, sizeof(frame));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 4000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "status %d", (int)e->schedule_rx_end.command_status);
	zassert_equal(p->data_len, 3, "payload behind a 19-octet header");
	zassert_mem_equal(p->data, &frame[19], 3, "received payload");
	/* And the TUC behind the addressing is the one that anchors
	 * TREF, so the walk landed on the right three octets. */
	zassert_equal(tref_sync_status(h, RSTX_CORE_SUCCESS), t0 - 42);
}

/*
 * The combinations this Core refuses rather than mis-frames. An
 * addressing mode the two-bit field can encode but no width is defined
 * for cannot be laid out at all, in either direction of the command, so
 * both are refused at intake and nothing reaches the air. Protection
 * adds no refusal of its own, which the secured image tests.
 */
ZTEST(core_exec, test_tx_addressing_refusals)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	struct rstx_core_tx_params params = {
		.dst_addr_mode = (enum rstx_core_addr_mode)1,
		.dst_addr = 0x1234,
		.dst_pan_id = 0xabcd,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_with(pay, sizeof(pay));

	/* The reserved addressing mode, in the destination direction. */
	schedule_tx_rejected_with(8, p, &params);

	/* And in the source direction, where the same two-bit field has
	 * the same hole. */
	params.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE;
	params.src_addr_mode = (enum rstx_core_addr_mode)1;
	schedule_tx_rejected_with(8, p, &params);
	params.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE;
	params.dst_addr_mode = RSTX_CORE_ADDR_MODE_SHORT;

	/* With nothing in the way the same transmission is accepted, so
	 * what the refusals refused is the combination and not the
	 * command. */
	(void)schedule_tx_ok_with(8, p, &params);
}

/*
 * coreTxOffset moves the PTA into the slot and the TUC on air with it.
 * The value the header carries is the position of the PTA rather than
 * of the slot, which is what a receiver subtracts to recover TREF - so
 * a follower reading the frame lands on the same TREF whatever the
 * offset is.
 */
ZTEST(core_exec, test_tx_offset_moves_the_pta_and_the_tuc)
{
	static const uint8_t pay[2] = { 0x0f, 0xf0 };
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET, 2));
	t0 = set_tref_in(100);

	schedule_tf_ok(32, t0);
	schedule_skip_status(3, false, RSTX_CORE_SUCCESS);
	/* Slot 3 with an offset of 2: the PTA is at TUC 5. */
	t_pta = sys2rad(t0) + 5 * TU_TICKS;

	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	h = schedule_tx_ok(8, p);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_not_null(tx_end_of(h), "missing Schedule_Tx end event");
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx, "peer RX did not conclude");
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "peer did not receive the frame");
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "PTA not at tref_radio + (s + coreTxOffset) * tu");
	/* The TUC on air is the PTA's position, not the slot's. */
	b_check_psdu(pay, sizeof(pay), 5);
}

/*
 * A slot no longer than coreTxOffset is refused, because a PTA
 * placed that far into it would fall outside it and the operation
 * has to be contained within its slot. The boundary is pinned from
 * both sides: a slot exactly as long as the offset is refused, one
 * TU longer is accepted.
 */
ZTEST(core_exec, test_tx_offset_bounds_the_slot)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET, 4));
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_create();

	schedule_tx_rejected(4, p);
	schedule_rx_rejected(4, p);
	(void)schedule_tx_ok(5, p);
}

/*
 * The other end of the same containment rule. A PHY puts its sync header
 * and PHY header on air BEFORE the PTA, so an offset that does not cover
 * that span leaves the beginning of every transmission outside its slot
 * whatever the slot's duration is - which is the case the slot-length
 * refusal cannot see and which the default offset of 0 fails on every
 * PHY that has a sync header. The simulator's own model puts nothing
 * ahead of its PTA, which is why this test gives it a platform that
 * does: 900 ticks of lead against a 488 tick TU is a floor of two TU,
 * and the boundary is pinned from both sides. The floor is the action's
 * refusal and not the attribute's: a write below it succeeds, because
 * the attribute's value space has no floor, and what refuses is the next
 * action scheduled with it - which is also what refuses an offset nobody
 * wrote.
 */
ZTEST(core_exec, test_tx_offset_floor_covers_the_phy_lead)
{
	struct rstx_sim_config phy_cfg;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	int base;

	rstx_sim_config_default(&phy_cfg);
	phy_cfg.pta_air_lead = 900u;
	core_exec_setup(&phy_cfg);

	set_tu();
	zassert_equal(rstx_core_tx_offset_floor_tu(&core), 2u,
		      "floor for 900 ticks of lead at a %u tick TU",
		      TU_TICKS);
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_create();

	/* The offset is still 0, nobody having written one, so intake is
	 * what refuses - a slot far longer than the offset, which
	 * the slot-length refusal alone would accept. */
	schedule_tx_rejected(32, p);
	schedule_rx_rejected(32, p);

	/* A write below the floor succeeds, with the end event's own
	 * status, and the next action is refused for it just as for the
	 * default. Attributes are writable only while no action slot is
	 * upcoming, and none is. */
	base = core_evt_cnt;
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET, 1),
		   "a write below the floor is not the write's to refuse");
	zassert_equal(evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END)
			      ->config_set_end.command_status,
		      RSTX_CORE_SUCCESS);
	schedule_tx_rejected(32, p);
	schedule_rx_rejected(32, p);

	/* Setting the floor makes the same action legal. */
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET,
					rstx_core_tx_offset_floor_tu(&core)));
	(void)schedule_tx_ok(32, p);
}

/*
 * The command a receive slot of this duration and intent meets at
 * intake, asked for real inside an open timeframe with room to spare
 * and nothing else queued, and withdrawn again where it was accepted.
 */
static bool rx_intake_accepts(uint32_t duration_tu, bool discovery)
{
	struct rstx_core_packet *p;
	int base;
	const struct rstx_core_event *e;
	bool accepted;

	/* One round's events are all this reads, so the recorder starts
	 * over rather than filling across rounds. */
	core_evt_cnt = 0;
	p = pkt_create();
	base = core_evt_cnt;

	(void)rstx_core_schedule_rx(&core, duration_tu, p, discovery, NULL);
	e = action_cse(base, RSTX_CORE_CMD_SCHEDULE_RX);
	accepted = e->command_status.command_status == RSTX_CORE_ACCEPTED;
	if (accepted) {
		zassert_ok(rstx_core_cancel(&core,
					    e->command_status.command_handle));
	}
	zassert_ok(rstx_core_packet_delete(&core, p));
	return accepted;
}

/*
 * Whether a receive slot would be admitted is readable before anything
 * is scheduled, and the answer is intake's: for every duration from one
 * TU to sixteen, with the intent and without, the query agrees with what
 * the command does - at an offset of 6 TU, which refuses every duration
 * no longer than it; on a port whose PHY puts two TU of lead on air, at
 * the offset of 0 that leaves under it, which refuses every duration;
 * and on that port at the offset floor, which refuses the durations no
 * longer than the floor. The first and the third are checked to contain
 * both answers, or the agreement would say nothing.
 */
ZTEST(core_exec, test_the_receive_slot_query_answers_what_intake_does)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;

	for (int cfgn = 0; cfgn < 3; cfgn++) {
		int yes = 0;
		int no = 0;

		rstx_sim_config_default(&cfg);
		if (cfgn > 0) {
			cfg.pta_air_lead = 2u * TU_TICKS;
		}
		core_exec_setup(&cfg);
		set_tu();
		if (cfgn == 0) {
			zassert_ok(rstx_core_config_set(
				&core, RSTX_CORE_ATTR_TX_OFFSET, 6));
		} else if (cfgn == 2) {
			zassert_ok(rstx_core_config_set(
				&core, RSTX_CORE_ATTR_TX_OFFSET,
				rstx_core_tx_offset_floor_tu(&core)));
		}
		t0 = set_tref_in(100);
		schedule_tf_ok(512, t0);
		for (uint32_t d = 1u; d <= 16u; d++) {
			bool want = rstx_core_rx_slot_admissible(&core, d);

			for (int intent = 0; intent < 2; intent++) {
				zassert_equal(rx_intake_accepts(d, intent != 0),
					      want,
					      "configuration %d, %u TU, intent "
					      "%d: the query and intake part",
					      cfgn, d, intent);
				yes += want ? 1 : 0;
				no += want ? 0 : 1;
			}
		}
		zassert_true(cfgn == 1 ? (yes == 0 && no > 0) :
					 (yes > 0 && no > 0),
			     "configuration %d held the wrong answers "
			     "(%d admitted, %d refused)", cfgn, yes, no);
	}
}

/*
 * The lead the RAL's transmit intake applies is readable in system time
 * ticks, rounded up, and it is the intake's own figure -
 * `radioSchedulingLead` with the stored `phyTxRmarkerOffset` in it, read
 * when asked. Held as figures, at 488 radio ticks per system tick: the
 * default 640-tick lead is two ticks where truncation would say one; a
 * lead of exactly two ticks is two; an offset of 400 stored on the
 * default lead is 1040 ticks, three system ticks where the bare lead
 * says two; and each holds against the figure
 * rstx_ral_tx_schedule_lead() serves at the same moment. The same
 * figures again where the binding declares no integer ratio and Core
 * converts through the two frequencies.
 */
ZTEST(core_exec, test_the_transmit_lead_is_served_in_system_ticks)
{
	struct rstx_sim_config cfg;

	for (int path = 0; path < 2; path++) {
		rstx_sim_config_default(&cfg);
		if (path == 1) {
			/* A counter that stops in SLEEP declares no ratio,
			 * so Core converts from the two frequencies. */
			cfg.sleep_clock = RSTX_SIM_SLEEP_CLOCK_STOPS;
		}
		core_exec_setup(&cfg);
		zassert_equal(core_port.radio_ticks_per_system_tick,
			      path == 0 ? 488u : 0u,
			      "path %d declares the wrong ratio", path);
		zassert_equal(rstx_ral_tx_schedule_lead(&ral_a), 640u,
			      "path %d: the default lead moved", path);
		zassert_equal(rstx_core_tx_lead_sys(&core), 2u,
			      "path %d: 640 ticks read as %llu system ticks",
			      path,
			      (unsigned long long)rstx_core_tx_lead_sys(&core));

		cfg.min_schedule_lead = 976u;
		core_exec_setup(&cfg);
		zassert_equal(rstx_core_tx_lead_sys(&core), 2u,
			      "path %d: 976 ticks read as %llu system ticks",
			      path,
			      (unsigned long long)rstx_core_tx_lead_sys(&core));

		cfg.min_schedule_lead = 640u;
		core_exec_setup(&cfg);
		zassert_ok(rstx_ral_conf_set(&ral_a,
					     RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
					     400));
		zassert_equal(rstx_ral_tx_schedule_lead(&ral_a), 1040u,
			      "path %d: the intake's lead is not 1040", path);
		zassert_equal(rstx_core_tx_lead_sys(&core), 3u,
			      "path %d: a 1040-tick transmit lead read as %llu "
			      "system ticks", path,
			      (unsigned long long)rstx_core_tx_lead_sys(&core));
	}
}

/*
 * The discovery tail reserves a following transmission's lead where
 * that is the larger room. At a +2000 calibration the transmit lead is
 * 2640, past the default guard plus the scheduling lead (1440): the
 * stretch the query serves is what the window holds past its late edge
 * plus that lead less the guard, and an empty 64 TU discovery window
 * concludes one detection interval after that edge - the hold less the
 * interval, and the lead, before its slot's end - so the transmission
 * queued behind it concludes SUCCESS.
 */
ZTEST(core_exec, test_a_discovery_tail_takes_a_following_transmissions_lead)
{
	rstx_system_instant_t t0;
	uint64_t slot_end;
	uint64_t concluded;
	struct rstx_core_packet *p;
	struct rstx_core_packet *q;
	rstx_core_handle_t h;
	rstx_core_handle_t h_tx;
	static const uint8_t tp[1] = { 0x5a };
	const struct rstx_core_event *e;
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;

	set_tu();
	zassert_ok(rstx_ral_conf_set(&ral_a,
				     RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, 2000));
	zassert_equal(rstx_ral_tx_schedule_lead(&ral_a), 2640u);
	zassert_true(2640u > guard + ether.cfg.min_schedule_lead,
		     "the transmit lead must be the larger room");
	zassert_equal(rstx_core_scan_blind_ticks(&core, 64, PKT_CAP),
		      discovery_hold() + 2640u - guard,
		      "the stretch does not carry the transmit lead");
	t0 = set_tref_in(100);
	schedule_tf_ok(128, t0);
	p = pkt_create();
	h = schedule_rx_discovery_ok(64, p);
	q = pkt_with(tp, sizeof(tp));
	h_tx = schedule_tx_ok(8, q);
	slot_end = sys2rad(t0) + 64u * TU_TICKS;
	/* The empty window's conclusion: its late edge, one detection
	 * interval on. */
	concluded = slot_end - (discovery_hold() - ether.cfg.detect_interval) -
		    2640u;
	rstx_sim_advance_to(&ether, concluded - 1u);
	zassert_is_null(rx_end_of(h), "the empty window concluded early");
	rstx_sim_advance_to(&ether, concluded);
	e = rx_end_of(h);
	zassert_not_null(e, "the empty discovery window did not conclude at "
			 "the transmission's arm");
	rstx_sim_advance_to(&ether, slot_end + 10u * TU_TICKS);
	e = tx_end_of(h_tx);
	zassert_not_null(e, "the transmission did not conclude");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "the transmission ended %d",
		      (int)e->schedule_tx_end.command_status);
}

/*
 * A discovery slot is armed with the scan tail it was accepted with.
 * The transmit lead the tail's room takes is read when the action is
 * accepted and kept with it, because it is a RAL attribute Core's own
 * freeze does not hold: a client may rewrite the calibration between
 * intake and submission, and a window placed from the rewritten figure
 * is not the one the slot was accepted with. A 64 TU discovery slot is
 * queued behind an 8 TU reception with the calibration at 0, whose tail
 * is what the window holds past its late edge, the guard and the lead;
 * from inside that reception's end event the calibration is raised to
 * +2000, a transmit lead of 2640, which would make the tail 1200 ticks
 * longer. A frame 600 ticks inside the late edge the slot was admitted
 * with, and so 600 ticks past the one the rewrite would place, is
 * received.
 */
ZTEST(core_exec, test_a_receive_slot_keeps_the_room_it_was_admitted_against)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h_a;
	rstx_core_handle_t h_b;
	static const uint8_t pay[2] = { 0x3c, 0x4d };
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	uint64_t tail;
	uint64_t pta_b;
	uint64_t frame_at;
	const struct rstx_core_event *e;

	set_tu();
	tail = discovery_hold() + guard + ether.cfg.min_schedule_lead;
	t0 = set_tref_in(100);
	schedule_tf_ok(128, t0);
	p = pkt_create();
	p2 = pkt_create();
	h_a = schedule_rx_ok(8, p);
	h_b = schedule_rx_discovery_ok(64, p2);
	calibrate_on_rx_end = h_a;
	calibrate_on_rx_end_value = 2000u;

	pta_b = sys2rad(t0) + 8u * TU_TICKS;
	frame_at = pta_b + 64u * TU_TICKS - tail - 600u;
	b_make_buffer();
	b_send(frame_at, 8, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, frame_at + FRAME_TICKS(sizeof(pay)) +
					   2000u);

	zassert_equal(calibrate_on_rx_end_ret, 0,
		      "the calibration was not rewritten between the two");
	zassert_true(rstx_ral_tx_schedule_lead(&ral_a) >
		     guard + ether.cfg.min_schedule_lead + 600u,
		     "the rewrite must move the tail past the frame");
	e = rx_end_of(h_b);
	zassert_not_null(e, "the discovery slot did not conclude");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a frame inside the window the slot was admitted with "
		      "was not received (%d)",
		      (int)e->schedule_rx_end.command_status);
}

/* Several commands are ACTIVE at the same time, one per scheduled slot.
 * An accepted scheduling command stays active until its operation
 * completes, so what shows the permission being used is that the second
 * and third are accepted while the first has produced no terminal
 * event - not merely that three slots sit in the schedule, which is a
 * different rule about entries, tested on its own. Each then completes
 * under its own handle, which is what one per scheduled slot means
 * here: three commands are concurrent while the RAL operations they
 * translate into are not.
 *
 * Submitting from the end event lets the second and third conclude.
 * Nothing calls into Core between the three commands and the single
 * clock advance that ends them, so the only instant at which Core can
 * hand the RAL the second transmission is the delivery of the first
 * one's terminal event, and the third's is the delivery of the
 * second's. A binding that deferred those submissions would leave two
 * of the three lifecycles open here. */
ZTEST(core_exec, test_several_commands_are_active_at_once)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	struct rstx_core_packet *p3;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	rstx_core_handle_t h3;
	static const uint8_t pay1[1] = { 0x11 };
	static const uint8_t pay2[1] = { 0x22 };
	static const uint8_t pay3[1] = { 0x33 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(24, t0);

	p1 = pkt_with(pay1, sizeof(pay1));
	h1 = schedule_tx_ok(8, p1);
	p2 = pkt_with(pay2, sizeof(pay2));
	h2 = schedule_tx_ok(8, p2);
	p3 = pkt_with(pay3, sizeof(pay3));
	h3 = schedule_tx_ok(8, p3);

	/* All three accepted, and none has completed: three commands are
	 * active at this instant, one per scheduled slot. */
	zassert_true(h1 != h2 && h2 != h3 && h1 != h3,
		     "each active command carries its own handle");
	zassert_is_null(tx_end_of(h1),
			"the first command is still active when the third "
			"is accepted");
	zassert_is_null(tx_end_of(h2));
	zassert_is_null(tx_end_of(h3));

	rstx_sim_advance_to(&ether, sys2rad(t0 + 24) + 500);

	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h3));
	zassert_equal(tx_end_ok(h3)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
}

/* A second timeframe is schedulable while the radio still executes the
 * first one; the transition is automatic and gapless: the first action
 * of the new timeframe airs exactly at the advanced TREF with TUC
 * restarted at 0. This shows the specification's rule that the radio
 * time of a slot is known one timeframe ahead of its execution, because
 * targets are computed at intake. The sentence that follows that rule
 * in the same paragraph, the RAL wake-from-sleep attribute this RAL
 * does not expose, is a rule of its own and nothing here exercises
 * it. */
ZTEST(core_exec, test_timeframe_pipelining)
{
	rstx_system_instant_t t0;
	uint64_t t_tf2;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	const struct rstx_ral_event *rx;
	static const uint8_t pay1[2] = { 0x01, 0x02 };
	static const uint8_t pay2[1] = { 0x33 };

	set_tu();
	t0 = set_tref_in(100);
	t_tf2 = sys2rad(t0 + 16);

	schedule_tf_ok(16, t0);
	p1 = pkt_with(pay1, sizeof(pay1));
	h1 = schedule_tx_ok(16, p1); /* fully allocates timeframe 1 */

	/* Accepted while the first TX is still pending at the RAL. */
	schedule_tf_ok(16, t0 + 16);
	p2 = pkt_with(pay2, sizeof(pay2));
	h2 = schedule_tx_ok(4, p2); /* TUC 0 of timeframe 2 */

	b_make_buffer();
	b_listen(t_tf2, GUARD);

	rstx_sim_advance_to(&ether, t_tf2 + FRAME_TICKS(sizeof(pay2)) + 500);

	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);

	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t_tf2,
		      "timeframe 2 slot 0 must air exactly at the new TREF");
	b_check_psdu(pay2, sizeof(pay2), 0);
}

/*
 * Sequential tail skips are removed from the upcoming ring early (20
 * skips exceed the ring if retained), while TUC accounting and on-air
 * behavior are unaffected: the following TX airs at TUC 20. The skips
 * permit sleep and follow one another without a gap, so they are one
 * window, slept once and woken once for the transmission. */
ZTEST(core_exec, test_skips_removed_early)
{
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[1] = { 0x99 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 20 * TU_TICKS;

	schedule_tf_ok(64, t0);
	for (int i = 0; i < 20; i++) {
		schedule_skip_status(1, true, RSTX_CORE_SUCCESS);
	}

	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);

	b_make_buffer();
	b_listen(t_pta, GUARD);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_not_null(tx_end_of(h));
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);

	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "dropped skips must still consume their TU interval");
	b_check_psdu(pay, sizeof(pay), 20);

	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 1,
		      "twenty adjoining skips were woken from %d times",
		      evt_count_from(0, RSTX_CORE_EVT_WAKEUP));
	zassert_equal(evt_from_ok(0, RSTX_CORE_EVT_WAKEUP)->wakeup.command_handle,
		      h);
}

/* ------------------------------------------------------------------ */
/* A skip's permission to sleep                                        */
/* ------------------------------------------------------------------ */

/*
 * W, the instant Core wakes a radio it slept for the next action,
 * for an action whose RAL command reaches back to `reach_at` after a
 * window ending at the system instant `end`: the earlier of the two,
 * less `radioWakeupTime` and `radioSchedulingLead`, which the simulator
 * serves as its wake latency and its scheduling lead, in system ticks
 * rounded so W is no later than the radio instant.
 */
static rstx_system_instant_t wake_instant(uint64_t reach_at,
					  rstx_system_instant_t end)
{
	uint64_t ratio = ether.cfg.radio_ticks_per_system_tick;
	uint64_t end_rad = sys2rad(end);
	uint64_t from = MIN(reach_at, end_rad);
	uint64_t lag = end_rad - from + ether.cfg.wake_latency +
		       ether.cfg.min_schedule_lead;

	return end - (rstx_system_instant_t)((lag + ratio - 1u) / ratio);
}

/*
 * A skip permitting sleep is slept. Core sends the RAL to SLEEP when
 * the skip begins and not before, and wakes it at W and not before,
 * with one CORE_Wakeup_Event carrying the handle of the transmission it
 * wakes for; the transmission airs at the instant it had without the
 * sleep. The platform's wake costs time, so the wake instant has to
 * count `radioWakeupTime` for the transmission to meet its lead. The
 * event is unsolicited: it arrives while time advances rather than
 * inside a command, and inside the transmission's lifecycle, which its
 * own end event closes afterwards.
 */
ZTEST(core_exec, test_a_permitted_skip_is_slept_until_its_wake_instant)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *wk;
	const struct rstx_ral_event *rx;
	int slept, woke;
	static const uint8_t pay[2] = { 0x5a, 0xa5 };

	rstx_sim_config_default(&cfg);
	cfg.wake_latency = 1000;
	core_exec_setup(&cfg);

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);
	zassert_true(w > t0, "the window is too short to sleep in");

	b_make_buffer();
	b_listen(t_pta, GUARD);

	rstx_sim_advance_to(&ether, sys2rad(t0) - 1);
	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END), -1,
		      "the radio was slept before its window began");

	rstx_sim_advance_to(&ether, sys2rad(t0));
	slept = a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(slept >= 0, "the window was not slept");

	rstx_sim_advance_to(&ether, sys2rad(w) - 1);
	zassert_equal(a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END), -1,
		      "the radio was woken before W");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0);

	rstx_sim_advance_to(&ether, sys2rad(w));
	woke = a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_true(woke >= 0, "the radio was not woken at W");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 1);
	wk = evt_from(0, RSTX_CORE_EVT_WAKEUP);
	zassert_equal(wk->wakeup.command_handle, h,
		      "the event carries handle %u, not the transmission's",
		      wk->wakeup.command_handle);
	zassert_is_null(tx_end_of(h), "the wake closed the transmission");

	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_not_null(tx_end_of(h));
	zassert_true(tx_end_of(h) > wk,
		     "the transmission's lifecycle closed before its wake");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "the slept window moved the transmission");
	b_check_psdu(pay, sizeof(pay), 16);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 1);
}

/* Core rebuilt over the same RAL on a binding that declares no integer
 * ratio of radio ticks to system ticks, which is what a binding owes a
 * counter that drifts against its system clock: such a counter is not
 * epoch-aligned with it, and the exact path's tick-boundary anchor
 * would place every correspondence the drift's width away. The spy
 * goes back on the sink the new Core installs. */
static void core_on_quotient(void)
{
	ral_a.event_cb = core_ral_sink;
	core_port.radio_ticks_per_system_tick = 0u;
	zassert_ok(rstx_core_init(&core, &ral_a, &core_port, core_cb, NULL));
	core_ral_sink = ral_a.event_cb;
	ral_a.event_cb = a_ral_spy;
	core_evt_cnt = 0;
	b_evt_cnt = 0;
	a_ral_cnt = 0;
}

/*
 * A node whose radio clock runs off the nominal ratio against system
 * time sleeps an off phase ahead of every timeframe's transmission and
 * wakes in time for every one. Every pair of crystals runs off that
 * ratio, and a node that never synchronizes - a network's timesync
 * node - is where the difference would gather: the wake is a system
 * time instant taken from TREF's system time expression and the
 * transmission's target is taken from its radio time one, so a TREF
 * advanced by the nominal ratio moves its system time expression away
 * from its radio instant by the clocks' relative error every timeframe,
 * and the wake follows it past the transmission's lead. Re-expressed at
 * every transition, the two stay on one instant.
 *
 * The counter runs 2000 ppm fast against the ether, so the binding
 * declares the frequency quotient (core_on_quotient). That is about 31
 * radio ticks a timeframe; the room a wake has past its budget is the
 * scheduling lead and a tick of rounding, under 1200 ticks, so a TREF
 * advanced by the nominal ratio has a transmission refused within forty
 * timeframes, and the run is three times that.
 */
ZTEST(core_exec, test_a_drifting_clock_wakes_in_time_for_every_timeframe)
{
	struct rstx_sim_config cfg;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x3c, 0xc3 };
	const unsigned int frames = 120;

	rstx_sim_config_default(&cfg);
	cfg.wake_latency = 1000;
	core_exec_setup(&cfg);
	core_on_quotient();
	rstx_sim_node_set_clock_skew(&node_a, 2000);

	set_tu();
	(void)set_tref_in(100);
	p = pkt_with(pay, sizeof(pay));

	for (unsigned int i = 0; i < frames; i++) {
		core_evt_cnt = 0;
		a_ral_cnt = 0;
		e = schedule_tf(32);
		zassert_equal(e->schedule_timeframe_end.command_status,
			      RSTX_CORE_SUCCESS, "timeframe %u ended %d", i,
			      (int)e->schedule_timeframe_end.command_status);
		h = schedule_tx_ok(8, p);
		schedule_skip_status(24, true, RSTX_CORE_SUCCESS);
		for (unsigned int step = 0; step < 64 && tx_end_of(h) == NULL;
		     step++) {
			rstx_sim_advance(&ether, 2 * TU_TICKS);
		}
		zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
			      RSTX_CORE_SUCCESS,
			      "timeframe %u's transmission was not woken in "
			      "time and ended %d", i,
			      (int)tx_end_ok(h)->schedule_tx_end.command_status);
		zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP),
			      i > 0 ? 1 : 0,
			      "timeframe %u's off phase was not slept", i);
	}
}

/*
 * A binding whose alarm reaches Core after the instant it was armed for
 * declares how long after, and Core arms it that much earlier, so the
 * wake still lands at W. Here the alarm is delivered three system ticks
 * late - 1464 radio ticks, more than the room past the wake's budget -
 * and the binding says so: the radio is woken at W, not before, and the
 * transmission airs at its instant. A wake armed at W itself would land
 * after the transmission's lead and the RAL would refuse it.
 */
ZTEST(core_exec, test_a_wake_leads_by_the_alarm_delivery_the_binding_declares)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	int slept, woke;
	static const uint8_t pay[2] = { 0x71, 0x17 };

	rstx_sim_config_default(&cfg);
	cfg.wake_latency = 1000;
	core_exec_setup(&cfg);
	rstx_sim_set_core_alarm_delay(&ether, 3u);
	core_port.alarm_delivery_ticks = 3u;

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);
	zassert_true(w > t0 + 3, "the window is too short to sleep in");

	/* The window's start is an alarm too, delivered as late as the
	 * wake's: the sleep begins three ticks into the window. */
	rstx_sim_advance_to(&ether, sys2rad(t0 + 3));
	slept = a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(slept >= 0, "the window was not slept");

	rstx_sim_advance_to(&ether, sys2rad(w) - 1);
	zassert_equal(a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END), -1,
		      "the radio was woken before W");

	rstx_sim_advance_to(&ether, sys2rad(w));
	woke = a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_true(woke >= 0, "the radio was not woken at W");
	zassert_equal(evt_from_ok(0, RSTX_CORE_EVT_WAKEUP)->wakeup.command_handle,
		      h);

	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS,
		      "a wake delivered late failed the transmission");
	zassert_equal(node_a.last_tx_pta, t_pta,
		      "the slept window moved the transmission");
}

/*
 * Without an integer ratio the wake falls no later than the instant it
 * is computed for, even where the window's end is expressed through a
 * TREF that lies after its radio instant. The frequency quotient
 * expresses a TREF as the tick NEAREST a pair's extrapolation, which is
 * the later tick whenever the instant lies in the upper half of its own;
 * so W is taken one tick earlier on that path. Here the transition to
 * the second timeframe re-expresses a TREF lying 265 radio ticks into
 * its system tick from a pair sampled on a tick boundary - TU of 512
 * ticks put it there - so that TREF is the next tick, the off phase
 * slept in the second timeframe ends a tick late in system time, and the
 * wake ahead of the third timeframe's transmission is asserted against
 * the radio instant it is computed from: the transmission's PTA, less
 * its lead, the wake time and the scheduling lead. The wake costs no
 * time here, so the event reports the instant the wake was issued at.
 */
ZTEST(core_exec, test_the_wake_stays_ahead_of_a_tref_rounded_up_without_an_exact_ratio)
{
	struct rstx_sim_config cfg;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	const struct rstx_core_event *wk;
	uint64_t bound;
	uint64_t woke_at;
	static const uint8_t pay[2] = { 0x5e, 0xe5 };

	rstx_sim_config_default(&cfg);
	core_exec_setup(&cfg);
	core_on_quotient();

	set_tu_size(512);
	(void)set_tref_in(100);
	e = schedule_tf(11);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS);
	schedule_skip_status(11, false, RSTX_CORE_SUCCESS);

	/* The transition's pair is sampled on a system tick boundary. */
	rstx_sim_advance_to(&ether, 112u * ether.cfg.radio_ticks_per_system_tick);
	e = schedule_tf(21);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS);
	schedule_skip_status(21, true, RSTX_CORE_SUCCESS);
	e = schedule_tf(4);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);

	for (unsigned int step = 0; step < 64 && tx_end_of(h) == NULL;
	     step++) {
		rstx_sim_advance(&ether, 2 * TU_TICKS);
	}
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	wk = evt_from_ok(0, RSTX_CORE_EVT_WAKEUP);
	zassert_equal(wk->wakeup.command_handle, h);
	woke_at = core_evt_tick[wk - core_evts];
	bound = node_a.last_tx_pta - rstx_ral_tx_schedule_lead(&ral_a) -
		cfg.wake_latency - cfg.min_schedule_lead;
	zassert_true(woke_at <= bound,
		     "the radio was woken at %llu, %llu ticks after the "
		     "instant its wake is computed for",
		     (unsigned long long)woke_at,
		     (unsigned long long)(woke_at - bound));
	zassert_true(woke_at + 2u * ether.cfg.radio_ticks_per_system_tick >
		     bound, "the radio was woken more than two ticks early");
}

/*
 * A reception after a slept window is woken for its early edge rather
 * than for its PTA - the guard and the drift term the arm places
 * `rx_min_at` by - less the wake time and the scheduling lead the RAL
 * requires ahead of that edge, and the peer's frame at the slot's PTA is
 * received. The reference is confirmed by a first reception, since a
 * drift term grows only from a confirmation.
 */
ZTEST(core_exec, test_a_reception_after_a_slept_skip_is_woken_for_its_early_edge)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0, w, confirm;
	uint64_t t_pta, drift, rx_min;
	int64_t elapsed;
	const uint64_t ppb = 20000000u;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *wk, *end;
	int wk_idx;
	static const uint8_t pay[3] = { 1, 2, 3 };

	rstx_sim_config_default(&cfg);
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;

	set_tu();
	/* Wide enough a deviation bound that the drift term over the
	 * slots to the reception is some hundred ticks rather than none. */
	set_sys_accuracy(ppb);
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 32 * TU_TICKS;

	schedule_tf_ok(64, t0);
	p = pkt_create();
	b_make_buffer();
	h = schedule_rx_ok(16, p);
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
					   500);
	zassert_equal(rx_end_ok(h)->schedule_rx_end.command_status,
		      RSTX_CORE_SUCCESS);
	confirm = sys_now();
	(void)tref_sync_status(h, RSTX_CORE_SUCCESS);

	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	h = schedule_rx_ok(16, p);

	rstx_sim_advance_to(&ether, t_pta - 4000);
	b_send(t_pta, 32, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_equal(recorded_rx_arms, 2);
	/* The early edge the reception is armed with when it is armed in
	 * time for all of it: the guard and the drift term over the
	 * interval from the confirmation to the PTA. A wake placed later
	 * arms a shorter edge, so the edge is computed here rather than
	 * read back from the arm. */
	elapsed = (int64_t)(t0 - confirm) + 32;
	zassert_true(elapsed > 0);
	drift = ((uint64_t)elapsed * ether.cfg.radio_ticks_per_system_tick *
		 ppb + 999999999ull) / 1000000000ull;
	rx_min = t_pta - config_get_ok(RSTX_CORE_ATTR_RX_GUARD) - drift;
	w = wake_instant(rx_min, t0 + 32);
	/* Non-vacuity: a wake reckoned from the guard alone lands a system
	 * tick or more later. */
	zassert_true(wake_instant(t_pta - config_get_ok(RSTX_CORE_ATTR_RX_GUARD),
				  t0 + 32) > w,
		     "the drift term does not move the wake");
	zassert_true(w > t0 + 16, "the window is too short to sleep in");
	zassert_equal(recorded_rx_min_at, rx_min,
		      "the reception was armed with the edge %llu, not %llu",
		      (unsigned long long)recorded_rx_min_at,
		      (unsigned long long)rx_min);

	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 1);
	wk = evt_from(0, RSTX_CORE_EVT_WAKEUP);
	wk_idx = (int)(wk - core_evts);
	zassert_equal(wk->wakeup.command_handle, h);
	zassert_equal(core_evt_tick[wk_idx], sys2rad(w),
		      "woken at tick %llu, W is %llu",
		      (unsigned long long)core_evt_tick[wk_idx],
		      (unsigned long long)sys2rad(w));

	end = rx_end_of(h);
	zassert_not_null(end);
	zassert_equal(end->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
}

/*
 * A skip that does not permit sleep is not slept, and nothing is
 * woken, so no CORE_Wakeup_Event is emitted; the transmission after it
 * airs at its instant as it does after a slept one.
 */
ZTEST(core_exec, test_a_skip_that_does_not_permit_sleep_is_not_slept)
{
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, false, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);

	b_make_buffer();
	b_listen(t_pta, GUARD);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END), -1,
		      "a skip that did not permit sleep was slept");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta);
}

/*
 * A window whose W does not fall after its start - one too short to
 * sleep and wake in - is not slept, and the permission is left
 * untaken: no SLEEP, no wake, no event, and the action is submitted as
 * it would be without the permission. The window is one TU, so its
 * start falls inside the transmission's lead and an action held until
 * the window began would be refused.
 */
ZTEST(core_exec, test_a_window_too_short_to_wake_in_is_not_slept)
{
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	static const uint8_t pay[1] = { 0x17 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(1, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	/* Non-vacuity: the window is one the rule refuses. */
	zassert_true(wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a),
				  t0 + 1) <= t0,
		     "the window is long enough to sleep in");
	/* And one whose start falls inside the transmission's lead, so an
	 * action held until the window begins would be refused. */
	zassert_true(sys2rad(t0) > t_pta - rstx_ral_tx_schedule_lead(&ral_a),
		     "the window begins outside the lead");

	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END), -1,
		      "a window too short to wake in was slept");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
}

/*
 * A window whose W has already passed when its action is dispatched is
 * not slept. The skip and the transmission are scheduled inside the
 * window, after W and still in time for the transmission's lead, so
 * sleeping would wake the radio at once for an action it no longer has
 * the wake time for; the transmission is submitted as it is and airs at
 * its instant, with no SLEEP and no event.
 */
ZTEST(core_exec, test_a_window_whose_wake_has_passed_is_not_slept)
{
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[1] = { 0x48 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);
	zassert_true(w > t0, "the window is too short to sleep in");

	schedule_tf_ok(32, t0);
	b_make_buffer();
	b_listen(t_pta, GUARD);
	rstx_sim_advance_to(&ether, sys2rad(w) + 1);
	/* Non-vacuity: W is behind, the transmission's lead is not. */
	zassert_true(rstx_sim_now(&ether) + rstx_ral_tx_schedule_lead(&ral_a) <
		     t_pta, "the transmission is out of reach");

	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END), -1,
		      "a window whose wake had passed was slept");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta);
}

/*
 * A command whose intake reads radio time during the sleep wakes the
 * RAL for the read and emits no CORE_Wakeup_Event for it; the sleep
 * is taken again at the end of that intake, and the one event is the
 * wake at W, for the action the window was slept for.
 */
ZTEST(core_exec, test_an_intake_during_the_sleep_wakes_it_without_the_event)
{
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p1, *p2;
	rstx_core_handle_t h1, h2;
	int slept, read, again;
	static const uint8_t pay[1] = { 0x21 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p1 = pkt_with(pay, sizeof(pay));
	h1 = schedule_tx_ok(8, p1);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);

	rstx_sim_advance_to(&ether, sys2rad(t0) + 2 * TU_TICKS);
	slept = a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(slept >= 0, "the window was not slept");
	zassert_true(sys2rad(t0) + 2 * TU_TICKS < sys2rad(w),
		     "the intake is not inside the sleep");

	p2 = pkt_with(pay, sizeof(pay));
	h2 = schedule_tx_ok(4, p2);
	read = a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_true(read >= 0, "the intake did not wake the RAL to read");
	again = a_ral_find(read, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(again >= 0, "the sleep was not taken again");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "a wake to read radio time emitted the event");

	rstx_sim_advance_to(&ether, sys2rad(w) - 1);
	zassert_equal(a_ral_find(again, RSTX_RAL_EVT_STATE_WAKEUP_END), -1,
		      "the sleep taken again ended before W");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0);

	rstx_sim_advance_to(&ether, t_pta + 16 * TU_TICKS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 1);
	zassert_equal(evt_from_ok(0, RSTX_CORE_EVT_WAKEUP)->wakeup.command_handle,
		      h1);
	zassert_equal(core_evt_tick[evt_from_ok(0, RSTX_CORE_EVT_WAKEUP) -
				    core_evts], sys2rad(w));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
}

/*
 * Cancelling the action a sleep is held for ends the window. The
 * RAL is woken without CORE_Wakeup_Event, the action concludes
 * CANCELLED, and nothing is woken for or sent afterwards.
 */
ZTEST(core_exec, test_cancelling_the_action_a_sleep_is_held_for_ends_the_sleep)
{
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	int slept, base;
	static const uint8_t pay[1] = { 0x33 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);

	b_make_buffer();
	b_listen(t_pta, GUARD);

	rstx_sim_advance_to(&ether, sys2rad(t0) + 2 * TU_TICKS);
	slept = a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(slept >= 0, "the window was not slept");
	zassert_true(sys2rad(t0) + 2 * TU_TICKS < sys2rad(w),
		     "the cancel is not inside the sleep");

	base = core_evt_cnt;
	cancel_status(h, RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h));
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_CANCELLED);
	zassert_true(a_ral_find(slept, RSTX_RAL_EVT_STATE_WAKEUP_END) >= 0,
		     "the cancel left the radio asleep");

	rstx_sim_advance_to(&ether, t_pta + 8 * TU_TICKS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "a wake that ended a cancelled window emitted the event");
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 1);
	zassert_not_equal(b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END)
				  ->rx_schedule_end.command_status,
			  RSTX_RAL_SUCCESS, "the cancelled frame went on air");
}

/*
 * A client's own wake during the sleep ends the window. Core submits
 * the action it held at once rather than at W, and emits no
 * CORE_Wakeup_Event then or at W, having woken nothing; the
 * transmission airs at its instant.
 */
ZTEST(core_exec, test_a_clients_wake_during_the_sleep_ends_it_without_the_event)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;
	int slept;
	static const uint8_t pay[1] = { 0x76 };

	rstx_sim_config_default(&cfg);
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);

	b_make_buffer();
	b_listen(t_pta, GUARD);

	rstx_sim_advance_to(&ether, sys2rad(t0) + 2 * TU_TICKS);
	slept = a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END);
	zassert_true(slept >= 0, "the window was not slept");
	zassert_true(sys2rad(t0) + 2 * TU_TICKS < sys2rad(w),
		     "the wake is not inside the sleep");
	zassert_equal(recorded_tx_arms, 0, "the held action was armed");

	zassert_ok(rstx_ral_state_wakeup(&ral_a), "the client's wake");
	zassert_true(a_ral_find(slept, RSTX_RAL_EVT_TX_SCHEDULE_END) < 0,
		     "the transmission concluded at the wake");
	zassert_equal(recorded_tx_arms, 1,
		      "the held action was not submitted at the client's wake");

	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "the event was emitted for a wake Core did not make");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta);
}

/*
 * No CORE_Wakeup_Event for the radio's first bring-up. Core is
 * initialised over a RAL straight out of its own initialisation - in
 * SLEEP and never woken - and wakes it for the first thing it reads
 * or submits; that wake is not one the event is about, so the
 * transmission airs and no event is emitted.
 */
ZTEST(core_exec, test_a_fresh_rals_first_wake_emits_no_event)
{
	const struct rstx_ral_port *pa;
	const struct rstx_ral_port *pb;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	static const uint8_t pay[1] = { 0x54 };

	rstx_sim_ether_init(&ether, NULL);
	pa = rstx_sim_node_init(&node_a, &ether);
	pb = rstx_sim_node_init(&node_b, &ether);
	zassert_ok(rstx_ral_init(&ral_a, pa, a_ral_cb, NULL));
	zassert_ok(rstx_ral_init(&ral_b, pb, b_ral_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral_b));
	zassert_false(node_a.radio_awake, "the RAL under Core was woken");
	rstx_sim_core_port_init(&core_port, &ether);
	zassert_ok(rstx_core_init(&core, &ral_a, &core_port, core_cb, NULL));
	rstx_sim_advance_to(&ether, 10 * ether.cfg.radio_ticks_per_system_tick);
	core_evt_cnt = 0;
	b_evt_cnt = 0;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(8, p);
	b_make_buffer();
	b_listen(sys2rad(t0), GUARD);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 16 * TU_TICKS);

	zassert_true(node_a.radio_awake, "Core never brought the RAL up");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "the first bring-up emitted CORE_Wakeup_Event");
}

/*
 * A wake the RAL refuses at W concludes the action it was for as a
 * refused submission does, `ERROR_TX_FAILED`, and no CORE_Wakeup_Event
 * is emitted, since the radio did not wake. One wake is refused and the
 * next is not, so an action that went on to be submitted through a
 * second wake would show here.
 */
ZTEST(core_exec, test_a_wake_refused_at_the_wake_instant_concludes_the_action)
{
	rstx_system_instant_t t0, w;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	static const uint8_t pay[1] = { 0x44 };

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	w = wake_instant(t_pta - rstx_ral_tx_schedule_lead(&ral_a), t0 + 16);

	b_make_buffer();
	b_listen(t_pta, GUARD);

	rstx_sim_advance_to(&ether, sys2rad(t0) + TU_TICKS);
	zassert_true(a_ral_find(0, RSTX_RAL_EVT_STATE_SLEEP_END) >= 0,
		     "the window was not slept");
	rstx_sim_node_set_fail_wakes(&node_a, 1);

	rstx_sim_advance_to(&ether, sys2rad(w));
	zassert_not_null(tx_end_of(h), "the refused wake left the action open");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_WAKEUP), 0,
		      "the event was emitted for a wake the RAL refused");

	rstx_sim_advance_to(&ether, t_pta + 8 * TU_TICKS);
	zassert_not_equal(b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END)
				  ->rx_schedule_end.command_status,
			  RSTX_RAL_SUCCESS,
			  "the action went on air after its wake was refused");
}

/* ------------------------------------------------------------------ */
/* Schedule capacity                                                   */
/* ------------------------------------------------------------------ */

/* Four back-to-back 1 TU timeframes each fully allocated by one 1 TU
 * TX make 8 upcoming entries (a timeframe start counts as one); the
 * next timeframe ends with ERROR_SCHEDULE_FULL. */
ZTEST(core_exec, test_timeframe_schedule_full)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[4];
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(400); /* far ahead: nothing executes */

	for (int i = 0; i < 4; i++) {
		schedule_tf_ok(1, t0 + i);
		p[i] = pkt_with(pay, sizeof(pay));
		(void)schedule_tx_ok(1, p[i]);
	}

	schedule_tf_status(1, RSTX_CORE_ERROR_SCHEDULE_FULL);
}

/*
 * With 8 pending entries and TU budget left in the current timeframe,
 * TX and RX are REJECTED and a skip ends with ERROR_SCHEDULE_FULL;
 * entries are not removed to make room. Once entries run to completion,
 * capacity frees up and a new request succeeds. */
ZTEST(core_exec, test_action_schedule_full)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[4];
	struct rstx_core_packet *spare;
	rstx_core_handle_t h[4];
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);

	/* Entries: TF(1) TX TF(1) TX TF(1) TX TF(100) TX = 8. The last
	 * timeframe keeps 99 TU of budget so rejections below cannot be
	 * attributed to overrun. */
	for (int i = 0; i < 4; i++) {
		schedule_tf_ok((i == 3) ? 100 : 1, t0 + i);
		p[i] = pkt_with(pay, sizeof(pay));
		h[i] = schedule_tx_ok(1, p[i]);
	}

	spare = pkt_with(pay, sizeof(pay));
	schedule_tx_rejected(1, spare);
	schedule_rx_rejected(1, spare);
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	/* Execute: TX in slot 0 completes on air; the 1 TU slots behind it
	 * are already in the past when they reach the FIFO head, so their
	 * RAL intake fails late and closes them with ERROR_TX_FAILED
	 * (a rejected submission and a failed transmission report the same
	 * status), freeing capacity either way. */
	rstx_sim_advance_to(&ether, sys2rad(t0) + 6000);

	zassert_not_null(tx_end_of(h[0]));
	zassert_equal(tx_end_ok(h[0])->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	for (int i = 1; i < 4; i++) {
		zassert_not_null(tx_end_of(h[i]),
				 "every accepted action must conclude");
		zassert_equal(tx_end_ok(h[i])->schedule_tx_end.command_status,
			      RSTX_CORE_ERROR_TX_FAILED);
	}

	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
}

/* ------------------------------------------------------------------ */
/* Cancel                                                              */
/* ------------------------------------------------------------------ */

/* Cancelling a pending (queued, not executing) TX yields Cancel
 * SUCCESS plus the action end event CANCELLED, both synchronously; the
 * freed interval behaves as a skip: nothing airs in it and the next
 * action keeps its TUC position. */
ZTEST(core_exec, test_cancel_pending_becomes_skip)
{
	rstx_system_instant_t t0;
	uint64_t t8;
	uint64_t t16;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	rstx_core_handle_t h3;
	const struct rstx_core_event *ce;
	const struct rstx_core_event *te;
	const struct rstx_ral_event *rx;
	static const uint8_t pay1[3] = { 0x11, 0x22, 0x33 };
	static const uint8_t pay3[3] = { 0x77, 0x88, 0x99 };
	int base;
	int b_base;

	set_tu();
	t0 = set_tref_in(100);
	t8 = sys2rad(t0) + 8 * TU_TICKS;
	t16 = sys2rad(t0) + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	p1 = pkt_with(pay1, sizeof(pay1));
	p2 = pkt_with(pay1, sizeof(pay1));
	h1 = schedule_tx_ok(8, p1); /* TUC 0, FIFO head, at the RAL */
	h2 = schedule_tx_ok(8, p2); /* TUC 8, queued locally */

	base = core_evt_cnt;
	zassert_ok(rstx_core_cancel(&core, h2));
	zassert_equal(core_evt_cnt, base + 2,
		      "cancel events must be synchronous");
	ce = evt_from(base, RSTX_CORE_EVT_CANCEL_END);
	zassert_not_null(ce);
	zassert_equal(ce->cancel_end.command_status, RSTX_CORE_SUCCESS);
	te = evt_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(te, "cancelled action must emit its end event");
	zassert_equal(te->schedule_tx_end.command_handle, h2);
	zassert_equal(te->schedule_tx_end.command_status, RSTX_CORE_CANCELLED);

	/* The cancelled interval is not reused: the next action lands at
	 * TUC 16, not TUC 8. The cancel also released p2 for reuse. */
	memcpy(p2->data, pay3, sizeof(pay3));
	p2->data_len = sizeof(pay3);
	h3 = schedule_tx_ok(8, p2);

	b_make_buffer();
	b_base = b_evt_cnt;
	b_listen(t8, GUARD);
	rstx_sim_advance_to(&ether, t8 + 2600);
	rx = b_evt_from(b_base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status,
		      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
		      "cancelled slot must stay silent on air");

	b_base = b_evt_cnt;
	b_listen(t16, GUARD);
	rstx_sim_advance_to(&ether, t16 + FRAME_TICKS(sizeof(pay3)) + 500);
	rx = b_evt_from(b_base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t16,
		      "slot after a cancelled one keeps its TUC position");
	b_check_psdu(pay3, sizeof(pay3), 16);

	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h3));
	zassert_equal(tx_end_ok(h3)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 3);
}

/* A Config_Set of coreRxGuard expecting a status, the one attribute
 * these tests write that the timeframe guard does not reach. */
static void rx_guard_set_expect(uint32_t ticks, enum rstx_core_status want)
{
	const struct rstx_core_event *e;
	int base = core_evt_cnt;

	(void)rstx_core_config_set(&core, RSTX_CORE_ATTR_RX_GUARD, ticks);
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, want,
		      "Config_Set ended %d, expected %d",
		      (int)e->config_set_end.command_status, (int)want);
}

/*
 * A timeframe is no longer active once its TU interval has ended,
 * allocated or not. A skip requested inside a timeframe is placed; the
 * same request once its interval has ended is refused with
 * ERROR_NO_TIMEFRAME rather than placed in a slot already past; and the
 * next timeframe is accepted though the ended one was never fully
 * allocated, starting at its end.
 */
ZTEST(core_exec, test_a_timeframe_whose_interval_ended_is_not_active)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(10);
	schedule_tf_ok(4, t0);
	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);

	rstx_sim_advance_to(&ether, sys2rad(t0) + 4u * TU_TICKS);
	schedule_skip_status(1, false, RSTX_CORE_ERROR_NO_TIMEFRAME);
	schedule_tf_ok(4, t0 + 4u);
}

/*
 * `coreTuSize` is writable only while no timeframe is active, and a
 * timeframe is not active once its interval has ended. The Set is
 * refused inside the timeframe and accepted after its end, and the
 * timeframe scheduled next starts at the previous one's end - four
 * system ticks after it, the span it was scheduled with - and not at a
 * span recomputed in the size written since, which would put it eight
 * ticks on.
 */
ZTEST(core_exec, test_tu_size_is_writable_once_the_timeframe_has_ended)
{
	rstx_system_instant_t t0;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(10);
	schedule_tf_ok(4, t0);

	base = core_evt_cnt;
	(void)rstx_core_config_set(&core, RSTX_CORE_ATTR_TU_SIZE,
				   2u * TU_TICKS);
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status,
		      RSTX_CORE_ERROR_NOT_ALLOWED,
		      "coreTuSize written while its timeframe was active");

	rstx_sim_advance_to(&ether, sys2rad(t0) + 4u * TU_TICKS);
	set_tu_size(2u * TU_TICKS);
	schedule_tf_ok(2, t0 + 4u);
	schedule_skip_status(2, false, RSTX_CORE_SUCCESS);
	schedule_tf_ok(1, t0 + 8u);
}

/*
 * A cancelled action slot's remainder is a skip slot, and a skip is not
 * an action slot, so the remainder freezes no configuration. Two
 * transmissions are accepted, the first submitted and the second queued
 * behind it, and a Set is refused while either is open. The queued one
 * is cancelled and the Set is still refused, for the submitted one; then
 * that one is cancelled too, and with both lifecycles closed the Set is
 * admitted at once, while the later slot's interval still runs.
 */
ZTEST(core_exec, test_a_cancelled_slots_remainder_freezes_no_configuration)
{
	rstx_system_instant_t t0;
	static const uint8_t pay[1] = { 0x24 };
	struct rstx_core_packet *p[2];
	rstx_core_handle_t h[2];

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p[0] = pkt_with(pay, sizeof(pay));
	p[1] = pkt_with(pay, sizeof(pay));
	h[0] = schedule_tx_ok(8, p[0]);
	h[1] = schedule_tx_ok(8, p[1]);
	rx_guard_set_expect(100u, RSTX_CORE_ERROR_NOT_ALLOWED);

	zassert_ok(rstx_core_cancel(&core, h[1]), "cancel the queued slot");
	zassert_not_null(tx_end_of(h[1]), "the queued slot did not end");
	rx_guard_set_expect(100u, RSTX_CORE_ERROR_NOT_ALLOWED);

	zassert_ok(rstx_core_cancel(&core, h[0]), "cancel the submitted slot");
	zassert_not_null(tx_end_of(h[0]), "the submitted slot did not end");
	zassert_true(rstx_sim_now(&ether) < sys2rad(t0) + 16u * TU_TICKS,
		     "the later slot's interval has ended, so the write below "
		     "is not the remainder question");
	rx_guard_set_expect(100u, RSTX_CORE_SUCCESS);
}

/*
 * The interval from the intake instant to the anchor is taken over the
 * whole counter rather than modulo it. On a 24-bit counter the
 * upcoming set is filled to `coreUpcomingScheduleCapacity` with
 * skip-only timeframes, which a further skip is then refused for, and
 * the clock is left to run three quarters of the wraparound period.
 * Differenced modulo the counter, every entry's end would read a
 * quarter of a period AHEAD and nothing would retire, so the next
 * timeframe would be refused for capacity as well; taken over the
 * whole counter they have all ended, the superseded timeframe starts
 * retire at the intake, and the timeframe is accepted.
 */
ZTEST(core_exec, test_entries_ended_past_half_a_period_retire)
{
	struct rstx_sim_config cfg;
	const int cap = CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY;
	const struct rstx_core_event *e;
	rstx_system_instant_t t0;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 24;
	core_exec_setup(&cfg);

	set_tu();
	t0 = set_tref_in((uint32_t)cap);
	for (int i = 0; i < cap; i++) {
		schedule_tf_ok(1, t0 + i);
		if (i + 1 < cap) {
			schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
		}
	}
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	rstx_sim_advance_to(&ether,
			    rstx_sim_now(&ether) + 3u * ((uint64_t)1 << 22));

	e = schedule_tf(1);
	zassert_equal(e->schedule_timeframe_end.command_status,
		      RSTX_CORE_SUCCESS,
		      "the timeframe was refused with status %d: the ended "
		      "entries did not retire",
		      (int)e->schedule_timeframe_end.command_status);
}

/* A cancel before submission releases the upcoming entry at the
 * cancellation, and keeps the TU interval the cancelled slot reserved
 * allocated. With the ring full a transmission is rejected; cancelling
 * a queued action makes room at once, while no slot's TU interval has
 * ended and no other action has concluded. The freed interval is not
 * offered back: 99 of the last timeframe's 100 TU remain, so a 100 TU
 * request is refused and a 99 TU one is accepted.
 *
 * That pair follows from composing the specification's rules rather
 * than departing from them - a slot completes when its TU interval
 * ends, the remainder of a cancelled slot is a skip, and a skip may
 * stop being counted before it completes. */
ZTEST(core_exec, test_cancel_releases_capacity_at_once)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[4];
	struct rstx_core_packet *spare;
	rstx_core_handle_t h[4];
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);

	/* Entries: TF(1) TX TF(1) TX TF(1) TX TF(100) TX = 8, the
	 * configured capacity. The last timeframe keeps 99 TU of budget,
	 * so the rejection below cannot be attributed to overrun. */
	for (int i = 0; i < 4; i++) {
		schedule_tf_ok((i == 3) ? 100 : 1, t0 + i);
		p[i] = pkt_with(pay, sizeof(pay));
		h[i] = schedule_tx_ok(1, p[i]);
	}

	spare = pkt_with(pay, sizeof(pay));
	schedule_tx_rejected(1, spare);

	/* The cancelled action is queued behind the head, so its RAL
	 * operation was never submitted: the entry is discarded here and
	 * not at a RAL conclusion. */
	cancel_status(h[3], RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h[3]));
	zassert_equal(tx_end_ok(h[3])->schedule_tx_end.command_status,
		      RSTX_CORE_CANCELLED);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 1,
		      "no other action may have concluded");

	/* Capacity is free before any TU interval has ended, and the
	 * cancelled slot's interval is still spent. */
	schedule_tx_rejected(100, spare);
	(void)schedule_tx_ok(99, spare);
}

/* A second Cancel against a handle whose command was already cancelled
 * is refused, and issues no RAL cancel; the cancelled reception is
 * retained all the same, and a Tref_Sync on it is answered about the
 * reception - not synchronizable - rather than about the handle.
 *
 * The snapshot defines `active command` twice and the two definitions
 * end at different instants: the Overview has a command active "until
 * its TX/RX operation completes", the Glossary "until its lifecycle
 * closes". A RECEIVE command is where they come apart, because its
 * handle outlives the close - a cancelled transmit handle is retired
 * by the Command handles section whichever definition is taken, so
 * Cancel refuses it either way and decides nothing. Cancelled before
 * submission there is no operation to complete, so under the Overview
 * the command stays active forever and this second Cancel would have
 * to issue `RAL_Cancel_Command` - which takes no parameters and would
 * abort the operation the RAL is actually running. The Glossary's
 * reading is the one taken. Two things say so:
 * `CORE_Tref_Sync_Command` still resolves the handle, so it is valid
 * rather than unknown, and the head action still reaches the air, so
 * the refused Cancel touched no radio. */
ZTEST(core_exec, test_cancel_of_an_already_cancelled_command_is_refused)
{
	rstx_system_instant_t t0;
	uint64_t t0r;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[3] = { 0x5a, 0x5b, 0x5c };
	int base;
	int b_base;

	set_tu();
	t0 = set_tref_in(100);
	t0r = sys2rad(t0);

	schedule_tf_ok(32, t0);
	p1 = pkt_with(pay, sizeof(pay));
	p2 = pkt_create();
	h1 = schedule_tx_ok(8, p1); /* TUC 0, FIFO head, at the RAL */
	h2 = schedule_rx_ok(8, p2); /* TUC 8, queued, never submitted */

	cancel_status(h2, RSTX_CORE_SUCCESS);
	zassert_not_null(rx_end_of(h2));
	zassert_equal(rx_end_ok(h2)->schedule_rx_end.command_status,
		      RSTX_CORE_CANCELLED);

	/* The handle is still VALID - it is retained, and Tref_Sync
	 * answers about the reception rather than about the handle. */
	tref_sync_status(h2, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);

	/* And it identifies no ACTIVE command, because the lifecycle
	 * has closed. Valid and inactive at the same instant is exactly
	 * what the two definitions disagree about. */
	base = core_evt_cnt;
	cancel_status(h2, RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END), 0,
		      "a refused Cancel must not emit a second end event");

	/* The head action, which the RAL is holding, is untouched: it
	 * goes on air. */
	b_make_buffer();
	b_base = b_evt_cnt;
	b_listen(t0r, GUARD);
	rstx_sim_advance_to(&ether, t0r + FRAME_TICKS(sizeof(pay)) + 500);
	rx = b_evt_from(b_base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the refused Cancel must not have aborted the head");
	b_check_psdu(pay, sizeof(pay), 0);

	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
}

/*
 * That a handle is "retired when the lifecycle of that command closes"
 * is measured from the CLOSE, not from the end of the callback that
 * reports it - so the handle a client is handed in the Schedule_Tx end
 * event names no active command any more, and a Cancel issued from
 * inside that event answers ERROR_ACTIVE_COMMAND_NOT_FOUND.
 *
 * A re-entrant client is the only observer of that order: cancelling
 * after the callback returns reads the same whether the action stopped
 * being active before the emission or after it, so a Core that left the
 * concluded action active while it emitted would cancel a transmission
 * that had already flown, and every test that cancels from outside
 * would pass through it.
 */
ZTEST(core_exec, test_cancel_from_inside_the_tx_end_event)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *ce;
	int base;
	static const uint8_t pay[1] = { 0x43 };

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(8, t0);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(8, p);

	base = core_evt_cnt;
	cancel_on_tx_end = h;
	cancel_on_tx_end_ran = false;
	rstx_sim_advance_to(&ether,
			    sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_true(cancel_on_tx_end_ran, "the in-callback cancel never ran");

	zassert_not_null(tx_end_of(h), "the transmission never concluded");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS, "the transmission did not air");

	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_CANCEL_END), 1,
		      "expected exactly one Cancel end event");
	ce = evt_from(base, RSTX_CORE_EVT_CANCEL_END);
	zassert_not_null(ce, "the in-callback cancel emitted no end event");
	zassert_equal(ce->cancel_end.command_status,
		      RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND,
		      "cancelling a handle from inside its own end event "
		      "answered %d: the concluded transmission was still "
		      "active",
		      (int)ce->cancel_end.command_status);

	/* And exactly one transmission aired: the cancel found nothing to
	 * stop rather than stopping something that had already flown. */
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 1,
		      "more than one transmit lifecycle closed");
}

/*
 * `command_status = ACCEPTED` says the command's processing has started,
 * so the handle the status carries names an active command from the
 * moment the event is delivered. A Cancel issued from inside that
 * CORE_CommandStatusEvent finds the action: it answers SUCCESS, the
 * action ends CANCELLED under the same handle, and nothing of it reaches
 * the air. Both scheduling commands are driven, the transmission first
 * and then a reception of the CorePacket the cancelled transmission
 * released.
 *
 * Only a client acting from inside the status can see it: from outside,
 * an action that became active before the status was emitted and one
 * that became active afterwards are the same action.
 */
ZTEST(core_exec, test_cancel_from_inside_the_accepted_status)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *rx;
	rstx_core_handle_t h;
	int base;
	static const uint8_t pay[1] = { 0x46 };

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(sys2rad(t0), GUARD);

	base = core_evt_cnt;
	cancel_on_accepted = true;
	zassert_ok(rstx_core_schedule_tx(&core, 8, p, NULL));
	zassert_false(cancel_on_accepted, "the in-callback cancel never ran");
	zassert_ok(cancel_on_accepted_ret,
		   "a cancel from inside ACCEPTED found no active command");
	zassert_equal(core_evt_cnt - base, 3,
		      "expected the status, the cancelled end and the cancel's");
	e = &core_evts[base];
	zassert_equal(e->id, RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	h = e->command_status.command_handle;
	e = &core_evts[base + 1];
	zassert_equal(e->id, RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_equal(e->schedule_tx_end.command_handle, h);
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_CANCELLED);
	e = &core_evts[base + 2];
	zassert_equal(e->id, RSTX_CORE_EVT_CANCEL_END);
	zassert_equal(e->cancel_end.command_status, RSTX_CORE_SUCCESS);

	base = core_evt_cnt;
	cancel_on_accepted = true;
	zassert_ok(rstx_core_schedule_rx(&core, 16, p, false, NULL));
	zassert_false(cancel_on_accepted, "the in-callback cancel never ran");
	zassert_ok(cancel_on_accepted_ret,
		   "a cancel from inside ACCEPTED found no active command");
	zassert_equal(core_evt_cnt - base, 3,
		      "expected the status, the cancelled end and the cancel's");
	e = &core_evts[base];
	zassert_equal(e->id, RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	h = e->command_status.command_handle;
	e = &core_evts[base + 1];
	zassert_equal(e->id, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_equal(e->schedule_rx_end.command_handle, h);
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_CANCELLED);
	e = &core_evts[base + 2];
	zassert_equal(e->id, RSTX_CORE_EVT_CANCEL_END);
	zassert_equal(e->cancel_end.command_status, RSTX_CORE_SUCCESS);

	/* Neither action reached the RAL: nothing airs where the
	 * transmission would have, and neither lifecycle is closed a second
	 * time. */
	base = core_evt_cnt;
	rstx_sim_advance_to(&ether, sys2rad(t0) + 32 * TU_TICKS);
	zassert_equal(core_evt_cnt, base,
		      "a cancelled action went on to report something");
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx, "the peer's window never concluded");
	zassert_equal(rx->rx_schedule_end.command_status,
		      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
		      "the cancelled transmission reached the air");
}

/* Cancelling an unknown handle ends with
 * ERROR_ACTIVE_COMMAND_NOT_FOUND; a TX handle is retired once its
 * lifecycle ends, so cancelling it afterwards is also not found. */
ZTEST(core_exec, test_cancel_unknown_or_retired)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);

	cancel_status(0x1234, RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);

	schedule_tf_ok(10, t0);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(10, p);

	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_not_null(tx_end_of(h));
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);

	cancel_status(h, RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);

	/* This binding's pick: a completed RX handle retained in the
	 * expired ring (still resolvable by Tref_Sync) is no longer a
	 * "known action" for Cancel - only upcoming actions are
	 * cancellable: ERROR_ACTIVE_COMMAND_NOT_FOUND. */
	schedule_tf_ok(16, t0 + 10);
	p = pkt_create();
	h = schedule_rx_ok(16, p);
	rstx_sim_advance_to(&ether, sys2rad(t0 + 26) + 3000);
	zassert_not_null(rx_end_of(h), "retained RX did not conclude");
	zassert_equal(rx_end_ok(h)->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT, "status %d",
		      (int)rx_end_ok(h)->schedule_rx_end.command_status);
	cancel_status(h, RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);
	/* The failure-closed RX is retained without a TUC: Tref_Sync
	 * distinguishes it (ERROR_NOT_SYNCHRONIZABLE) from an unknown
	 * or evicted handle (ERROR_INVALID_ACTION). */
	tref_sync_status(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
}

/* The reserved invalid handle names no action, so Cancel answers
 * ERROR_ACTIVE_COMMAND_NOT_FOUND for it. It is the value the schedule
 * carries on its timeframe start markers, which are not actions and have
 * no lifecycle to cancel. A match would emit a terminal event for an
 * action that never existed. */
ZTEST(core_exec, test_cancel_rejects_the_reserved_handle)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);

	/* An open timeframe: its start marker is in the upcoming
	 * schedule, carrying the reserved handle. */
	schedule_tf_ok(16, t0);

	cancel_status(RSTX_CORE_HANDLE_INVALID,
		      RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		      "cancelling the reserved handle ended a phantom action");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 0,
		      "cancelling the reserved handle ended a phantom action");
}

/* The other half of the reserved value's non-resolution, and the half
 * nothing asserted. Cancel reaches the ACTIVE command set;
 * `CORE_Tref_Sync_Command` reaches the RETAINED receive actions, which
 * are a different set with a different lifetime - a retained entry
 * outlives its own command precisely so that a client can still
 * synchronize against it. A reserved value matching there would hand a
 * client a time reference derived from an action it never scheduled, and
 * no assertion in this suite would have moved. The node is
 * synchronizable and holds a retained entry, so the refusal is
 * attributable to the handle rather than to an empty schedule: the
 * reception below completes and is what a valid handle would resolve
 * to. */
ZTEST(core_exec, test_a_reserved_handle_resolves_no_retained_action)
{
	rstx_system_instant_t t0;
	rstx_core_handle_t h;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);

	/* A concluded reception, so a RETAINED entry exists to be found. */
	h = schedule_rx_ok(8, pkt_create());
	cancel_status(h, RSTX_CORE_SUCCESS);

	/* The retained entry resolves under its own handle: the refusal
	 * below is the handle's and not an empty schedule's. */
	tref_sync_status(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);

	tref_sync_status(RSTX_CORE_HANDLE_INVALID,
			 RSTX_CORE_ERROR_INVALID_ACTION);
}

/* Cancelling the executing (FIFO head) RX action aborts the underlying
 * RAL operation; the RX end event is CANCELLED, the RAL having reported
 * CANCELLED for this cancellation, and a frame injected into the former
 * window is not received. */
ZTEST(core_exec, test_cancel_active_rx)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *ce;
	const struct rstx_core_event *re;
	static const uint8_t pay[1] = { 0x5a };
	int base;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(16, p); /* guarded window around TUC 0 */

	b_make_buffer();
	b_send(sys2rad(t0), 0, pay, sizeof(pay));

	base = core_evt_cnt;
	zassert_ok(rstx_core_cancel(&core, h));
	zassert_equal(core_evt_cnt, base + 2,
		      "cancel events must be synchronous");
	ce = evt_from(base, RSTX_CORE_EVT_CANCEL_END);
	zassert_not_null(ce);
	zassert_equal(ce->cancel_end.command_status, RSTX_CORE_SUCCESS);
	re = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(re);
	zassert_equal(re->schedule_rx_end.command_handle, h);
	zassert_equal(re->schedule_rx_end.command_status, RSTX_CORE_CANCELLED);

	/* Radio operation aborted: the injected frame is not received and
	 * no further event closes the already-closed lifecycle. */
	rstx_sim_advance_to(&ether, sys2rad(t0 + 16) + 1000);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 1,
		      "cancelled RX must not conclude a second time");
}

/* ------------------------------------------------------------------ */
/* RX execution                                                        */
/* ------------------------------------------------------------------ */

/*
 * Core parses a reception at the length the reception delivered, which
 * the RAL left in the buffer's `psdu_length`, and not at the partition
 * it declared for it.
 *
 * The two are far apart on every reception this Core makes, which is
 * what makes the rule observable at all: Core declares a partition at
 * the buffer's whole PSDU capacity before a reception, because the
 * frame's length is what the reception discovers. A Core parsing to
 * the declared capacity would report a payload running to the end of
 * the buffer. The asserted difference is the payload's own length,
 * which is the delivered length less the header Core walked.
 */
ZTEST(core_exec, test_rx_parses_at_the_length_the_reception_reported)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[3] = { 0x11, 0x22, 0x33 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_create();

	h = schedule_rx_ok(11, p);
	b_make_buffer();
	b_send(sys2rad(t0), 5, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
				    2000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(p->data_len, sizeof(pay),
		      "the payload is not the frame's");
	zassert_mem_equal(p->data, pay, sizeof(pay));
	zassert_equal(p->pb->psdu_length, HDR_OCTETS + sizeof(pay),
		      "the buffer holds %u, not the delivered length",
		      p->pb->psdu_length);

	/* The capacity the partition was declared at - the CorePacket's
	 * buffer less the RAL's margin - is wider than the frame, so a
	 * Core that had parsed to it would have reported a longer payload
	 * than the one asserted above. */
	zassert_true(PKT_ROOM > HDR_OCTETS + sizeof(pay),
		     "the declared capacity does not exceed the frame");
}

/*
 * An accepted RX receives a frame sent into its guarded window; the end
 * event carries the intake handle, SUCCESS and the bound CorePacket
 * with the payload (header stripped); the internally captured radio
 * timestamp feeds CORE_Tref_Sync_Command. */
ZTEST(core_exec, test_rx_success_and_tref_sync)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[3] = { 0xde, 0xad, 0xbe };
	int base;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	p = pkt_create();

	base = core_evt_cnt;
	h = schedule_rx_ok(11, p);
	/* No end event before the operation concluded */
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END), 0);

	/* Sender's frame claims slot position TUC 5 of its own schedule. */
	b_make_buffer();
	b_send(sys2rad(t0), 5, pay, sizeof(pay));

	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 2000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "status %d", (int)e->schedule_rx_end.command_status);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 1);
	/* core_packet valid on SUCCESS */
	zassert_equal_ptr(e->schedule_rx_end.core_packet, p);
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay),
			  "payload must follow the Core header");

	/* TREF = t_rx - received TUC * coreTuSize; the PTA arrived at
	 * TREF(t0), TUC 5, so the sender's TREF is t0 - 5. */
	zassert_equal(tref_sync_status(h, RSTX_CORE_SUCCESS), t0 - 5);
}

/* An RX window nobody transmits into concludes with
 * ERROR_DETECTION_TIMEOUT, in one end event. */
ZTEST(core_exec, test_rx_detection_timeout)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(16, p);

	rstx_sim_advance_to(&ether, sys2rad(t0) + 8000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 1);
}

/*
 * The receive window of a synced slot is symmetric around the expected
 * PTA - [pta - G, pta + G] for G = CONFIG_READYSTX_CORE_RX_GUARD_TICKS
 * - because
 * the clock offset a guard absorbs has no sign: a peer whose TREF runs
 * behind this node's transmits after the slot start just as often as
 * one running ahead transmits before it. Both edges are pinned in both
 * directions: a PTA exactly one guard out is received and one tick
 * further out is not, late and early alike. The early pair is what
 * says the window OPENS early rather than at the slot boundary, and
 * arithmetic that drops the early guard is invisible to the late pair.
 *
 * This instance never runs `CORE_Tref_Sync_Command`, so it has
 * confirmed no reference and both edges are the floor exactly. What a
 * CONFIRMED instance's edges do is a different rule, and the test
 * beside this one is where it is pinned.
 */
ZTEST(core_exec, test_synced_rx_window_guards_both_sides)
{
	rstx_system_instant_t t0;
	uint64_t slot0;
	uint64_t slot1;
	uint64_t slot2;
	uint64_t slot3;
	uint64_t pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x71, 0x72 };

	set_tu();
	t0 = set_tref_in(100);
	slot0 = sys2rad(t0);
	slot1 = slot0 + 16 * TU_TICKS;
	slot2 = slot0 + 32 * TU_TICKS;
	slot3 = slot0 + 48 * TU_TICKS;

	schedule_tf_ok(64, t0);
	p = pkt_create();
	b_make_buffer();

	/* Slot at TUC 0: PTA exactly at the late edge of the window. */
	pta = slot0 + CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	h = schedule_rx_ok(16, p);
	b_send(pta, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA one guard late is inside the window");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));

	/* Slot at TUC 16: the early edge, which is the half the symmetry
	 * claim rests on. A peer whose TREF runs ahead of this node's
	 * transmits BEFORE the slot start, so the window has to open a
	 * guard early - a window opening at the slot boundary misses such
	 * a frame entirely rather than receiving it late, which is a
	 * failure neither late-edge case can see. */
	pta = slot1 - CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	h = schedule_rx_ok(16, p);
	b_send(pta, 16, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA one guard early is inside the window");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));

	/* Slot at TUC 32: one tick further ahead is outside it. The two
	 * outside cases come last because each concludes only past its
	 * window - the early one at its detection deadline, the late one
	 * when its frame is detected past the late edge - and a peer for
	 * the slot behind it can only be armed while that slot's own
	 * window is still ahead of the clock. */
	pta = slot2 - CONFIG_READYSTX_CORE_RX_GUARD_TICKS - 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 32, pay, sizeof(pay));
	/* Past the detection deadline of this slot and well short of the
	 * next one's window, so the following case can still arm a peer
	 * inside it. */
	rstx_sim_advance_to(&ether, slot2 + 8 * TU_TICKS);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a PTA before the guard must not be received");

	/* Slot at TUC 48: one tick beyond the guard is outside it, and
	 * the window is bounded rather than open to the slot end. */
	pta = slot3 + CONFIG_READYSTX_CORE_RX_GUARD_TICKS + 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 48, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot3 + 8 * TU_TICKS);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a PTA past the guard must not be received");
}

/*
 * The drift the window is widened by, in radio ticks, for a slot whose
 * expected PTA falls `tuc` time units into the timeframe TREF now
 * anchors. Mirrors Core's drift arithmetic from quantities a client
 * can read: the elapsed interval is the PTA's own system instant less
 * the instant the reference was confirmed at, which is `tref + tuc`
 * less that instant because one TU is one system tick here.
 */
static uint64_t expect_drift(rstx_system_instant_t tref,
			     rstx_system_instant_t confirm, uint32_t tuc)
{
	uint64_t accuracy = 2ull * ether.cfg.system_time_accuracy_ppb;
	int64_t elapsed = (int64_t)(tref - confirm) + (int64_t)tuc;
	uint64_t radio;

	if (elapsed <= 0) {
		return 0u;
	}
	radio = (uint64_t)elapsed * ether.cfg.radio_ticks_per_system_tick;
	return (radio * accuracy + 999999999ull) / 1000000000ull;
}

/*
 * A confirmed reference ages, and both edges of a guarded window grow
 * with it. The floor covers what placement costs; what the interval
 * since the last successful `CORE_Tref_Sync_Command` costs is the
 * pairwise clock bound times that interval, and it is taken off the
 * early edge as well as added to the late one, since a peer's clock
 * runs fast as often as it runs slow.
 *
 * Each edge is pinned from both sides, because only the pair says the
 * term is the right SIZE: a PTA at exactly the floor plus the computed
 * drift is received, and one tick beyond it is not. The first case
 * alone would pass for a term of any larger size and the second for any
 * smaller one. Every command here is issued well ahead of its window,
 * so the early edge takes the whole term (the limit near the
 * scheduling lead is the next test's).
 *
 * The reference is confirmed from a real reception rather than by
 * forcing the instant, because which command stamps it is half the
 * rule: `CORE_Tref_Set_Command` establishes a grid and agrees with
 * nobody, so it confirms nothing, and the sync below is the only thing
 * in this test that could.
 */
ZTEST(core_exec, test_the_window_grows_with_the_interval_since_the_sync)
{
	rstx_system_instant_t t0;
	rstx_system_instant_t confirm;
	rstx_system_instant_t tref;
	uint64_t slot;
	uint64_t pta;
	uint64_t drift;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x93, 0x30 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(320, t0);
	p = pkt_create();
	b_make_buffer();

	/* Confirm the reference from a reception in the first slot. Slots
	 * are allocated in order, so every TUC below is the running total
	 * of what has been taken. */
	h = schedule_rx_ok(10, p);
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
					   2000);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	(void)tref_sync_status(h, RSTX_CORE_SUCCESS);
	confirm = sys_now();
	tref = tref_get_ok();

	/* Let the reference age. A skip completes at intake and allocates
	 * its time, which is what puts the slots below far enough out for
	 * the term to be worth more than a rounding tick. */
	schedule_skip_status(198, false, RSTX_CORE_SUCCESS);

	drift = expect_drift(tref, confirm, 208);
	zassert_true(drift > 1u,
		     "the interval has to buy more than a rounding tick, or "
		     "neither edge below says anything");
	slot = sys2rad(tref) + 208 * TU_TICKS;

	pta = slot + CONFIG_READYSTX_CORE_RX_GUARD_TICKS + drift;
	h = schedule_rx_ok(16, p);
	b_send(pta, 208, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA at the floor plus the drift is inside the window");

	drift = expect_drift(tref, confirm, 224);
	pta = sys2rad(tref) + 224 * TU_TICKS +
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS + drift + 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 224, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(tref) + 232 * TU_TICKS);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "one tick past the floor plus the drift is outside it");

	/* The early edge: a frame the same term early is received. */
	drift = expect_drift(tref, confirm, 240);
	pta = sys2rad(tref) + 240 * TU_TICKS -
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS - drift;
	h = schedule_rx_ok(16, p);
	b_send(pta, 240, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA the floor plus the drift early is inside the "
		      "window");

	/* And one tick earlier than that is not. */
	drift = expect_drift(tref, confirm, 256);
	pta = sys2rad(tref) + 256 * TU_TICKS -
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS - drift - 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 256, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(tref) + 264 * TU_TICKS);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "one tick before the floor plus the drift is outside it");
}

/*
 * The early edge's term is limited so that `rx_min_at` is no earlier
 * than `radioSchedulingLead` after the instant Core issues
 * `RAL_Rx_Schedule_Command`. A command issued close to its window -
 * the reception queued behind an action that concluded late in its
 * slot is the ordinary case, which is why intake reserves only the
 * guard and the lead for it - takes the part of the term the RAL can
 * still arm, rather than an edge it would have to open late.
 *
 * The command is issued here with the schedule idle, at an instant
 * `k` ticks short of the guard, the lead and the whole term ahead of
 * the slot's PTA, so the edge opens `k` ticks before the guard (the
 * peer's frame is armed ahead of that, since its own transmit command
 * needs a lead of its own): a PTA
 * exactly there is received and one tick earlier is not, although the
 * whole term would have admitted both. The reference is confirmed from
 * a reception, and a long skip ages it until the term is wide enough to
 * leave room on both sides of `k`.
 */
ZTEST(core_exec, test_the_early_term_stops_at_the_scheduling_lead)
{
	rstx_system_instant_t t0;
	rstx_system_instant_t confirm;
	rstx_system_instant_t tref;
	const uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	const uint64_t lead = ether.cfg.min_schedule_lead;
	uint64_t slot;
	uint64_t pta;
	uint64_t drift;
	uint64_t k;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x93, 0x31 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(4096, t0);
	p = pkt_create();
	b_make_buffer();

	h = schedule_rx_ok(10, p);
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
					   2000);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	(void)tref_sync_status(h, RSTX_CORE_SUCCESS);
	confirm = sys_now();
	tref = tref_get_ok();

	schedule_skip_status(1998, false, RSTX_CORE_SUCCESS);
	drift = expect_drift(tref, confirm, 2008);
	zassert_true(drift >= 8u,
		     "the term has to leave room either side of the limit");
	k = drift / 2u;

	/* Issued k ticks inside the whole term: the edge opens at the
	 * lead after the command, k ticks before the guard. */
	slot = sys2rad(tref) + 2008 * TU_TICKS;
	pta = slot - guard - k;
	rstx_sim_advance_to(&ether, slot - guard - lead - k - 4u * lead);
	b_send(pta, 2008, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot - guard - lead - k);
	h = schedule_rx_ok(16, p);
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA at the limited early edge is inside the window");

	/* The same placement one slot on, and a PTA one tick earlier. */
	zassert_true(expect_drift(tref, confirm, 2024) > k + 1u,
		     "the whole term would still admit the earlier PTA");
	slot = sys2rad(tref) + 2024 * TU_TICKS;
	pta = slot - guard - k - 1u;
	rstx_sim_advance_to(&ether, slot - guard - lead - k - 4u * lead);
	b_send(pta, 2024, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot - guard - lead - k);
	h = schedule_rx_ok(16, p);
	rstx_sim_advance_to(&ether, slot + 8 * TU_TICKS);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a PTA before the limited early edge must not be "
		      "received");
}

/*
 * The interval the drift term is computed over ends at the ACTION'S
 * OWN expected PTA, and a later timeframe accepted while the action
 * is still queued does not lengthen it.
 *
 * The state is one the schedule reaches by design rather than by
 * accident: a timeframe is admitted as soon as the current one is
 * fully allocated, which advances TREF, while a slot queued behind
 * the submitted one still carries the TUC of its own timeframe - the
 * case the entry's own generation field exists for. Reading the
 * offset from the standing TREF would place such an action one whole
 * timeframe further ahead than it is and widen its late edge by the
 * drift that phantom interval accumulates.
 *
 * Both edges are pinned for the reason the test above pins both, and
 * across two queued actions rather than one because a slot that
 * receives cannot also time out: a PTA at the floor plus the drift the
 * window arithmetic gives for the first queued slot is received, and one
 * tick past the floor plus the drift of the slot behind it is not. The
 * second assertion is the one that fails on an interval measured from
 * the standing reference, since the window it computes is 320 TU of
 * drift wider; the first is the one that fails on a drift term of no
 * size at all.
 */
ZTEST(core_exec, test_a_slot_queued_past_its_timeframe_keeps_its_own_interval)
{
	rstx_system_instant_t t0;
	rstx_system_instant_t confirm;
	rstx_system_instant_t tref;
	uint64_t drift;
	uint64_t pta;
	struct rstx_core_packet *p;
	struct rstx_core_packet *q;
	struct rstx_core_packet *r;
	rstx_core_handle_t first;
	rstx_core_handle_t queued;
	rstx_core_handle_t late;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x93, 0x31 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(320, t0);
	p = pkt_create();
	q = pkt_create();
	r = pkt_create();
	b_make_buffer();

	/* Confirm the reference from a reception in the first slot, as
	 * the test above does: only a successful sync stamps it. */
	first = schedule_rx_ok(10, p);
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
					   2000);
	e = rx_end_of(first);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	(void)tref_sync_status(first, RSTX_CORE_SUCCESS);
	confirm = sys_now();
	tref = tref_get_ok();

	/* Three actions far enough out to be schedulable, so the second
	 * and the third are still QUEUED while the first holds the one
	 * outstanding RAL command, and a skip that allocates the rest -
	 * which is what admits the next timeframe. */
	schedule_skip_status(38, false, RSTX_CORE_SUCCESS);
	first = schedule_rx_ok(16, p);
	queued = schedule_rx_ok(16, q);
	late = schedule_rx_ok(16, r);
	schedule_skip_status(224, false, RSTX_CORE_SUCCESS);
	schedule_tf_ok(320, t0 + 320);

	/* The first action ends with nothing on air, and the queued one
	 * is submitted from that end event - now, with TREF a whole
	 * timeframe past the one its TUC counts from. */
	rstx_sim_advance_to(&ether, sys2rad(tref) + 64 * TU_TICKS);
	e = rx_end_of(first);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);

	drift = expect_drift(tref, confirm, 64);
	zassert_true(drift > 1u,
		     "the interval has to buy more than a rounding tick, or "
		     "neither edge below says anything");
	pta = sys2rad(tref) + 64 * TU_TICKS +
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS + drift;
	b_send(pta, 64, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);
	e = rx_end_of(queued);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a PTA at the floor plus the drift the action's own "
		      "interval buys is inside the window");

	drift = expect_drift(tref, confirm, 80);
	pta = sys2rad(tref) + 80 * TU_TICKS +
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS + drift + 1;
	b_send(pta, 80, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(tref) + 96 * TU_TICKS);
	e = rx_end_of(late);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "the interval ends at the action's own PTA, so one tick "
		      "past the floor plus its drift is outside the window");
}

/*
 * An instance that has confirmed no reference reads the elapsed
 * interval as zero, so its windows are the floor to each side - the
 * width every guarded window had before the term existed.
 *
 * This is the case the alternative gets wrong rather than a degenerate
 * one. Reading an unconfirmed reference as an UNBOUNDED interval would
 * make every guarded receive of such an instance dwell its whole slot,
 * and a node that only ever sets its own TREF is a real role rather
 * than a corner: it transmits a grid for others to join and it
 * receives on it.
 *
 * The slot sits as far into the timeframe as the test above places its
 * second one, so a term computed from the interval rather than from the
 * confirmation would be worth the same ticks there - and those ticks
 * are what this asserts are absent.
 */
ZTEST(core_exec, test_an_unconfirmed_instance_gets_no_drift_term)
{
	rstx_system_instant_t t0;
	uint64_t pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x93, 0x31 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(320, t0);
	p = pkt_create();
	b_make_buffer();

	schedule_skip_status(208, false, RSTX_CORE_SUCCESS);

	pta = sys2rad(t0) + 208 * TU_TICKS +
	      CONFIG_READYSTX_CORE_RX_GUARD_TICKS + 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 208, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 232 * TU_TICKS);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a node that has confirmed nothing gets the floor, so "
		      "one tick past it is outside the window");
}

/*
 * The two window edges are derived from the guard ATTRIBUTE and not
 * from the constant an image was built with, so a client that writes
 * one gets a window of the width it asked for. Walked at a guard
 * wider than the build's default, which is what makes the two
 * distinguishable: a frame one build-default past the expected PTA is
 * inside the written window and would have been missed by the default
 * one, and a frame one tick past the written guard is outside it, so
 * what moved is the edge rather than the bound.
 */
ZTEST(core_exec, test_the_receive_window_follows_the_guard_attribute)
{
	const uint32_t guard = 2u * CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	rstx_system_instant_t t0;
	uint64_t slot0;
	uint64_t slot1;
	uint64_t pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x81, 0x82 };

	set_tu();
	set_rx_guard(guard);
	t0 = set_tref_in(100);
	slot0 = sys2rad(t0);
	slot1 = slot0 + 16 * TU_TICKS;

	schedule_tf_ok(64, t0);
	p = pkt_create();
	b_make_buffer();

	/* Slot at TUC 0: a PTA the build's own guard would have left
	 * outside the window. */
	pta = slot0 + CONFIG_READYSTX_CORE_RX_GUARD_TICKS + 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the window follows the written guard, not the build's");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));

	/* Slot at TUC 16: one tick past the written guard is outside the
	 * window, so the attribute bounds it rather than widening it
	 * indefinitely. */
	pta = slot1 + guard + 1;
	h = schedule_rx_ok(16, p);
	b_send(pta, 16, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot1 + 12 * TU_TICKS);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a PTA past the written guard must not be received");
}

/*
 * The receive procedure's third step names the buffer, the two window
 * edges and the frame deadline, and leaves two parameters to a
 * binding. They are asserted here by what they do at the RAL rather
 * than by reading Core state; the frame deadline is a rule of its own.
 *
 * The frame below is longer on air than the WINDOW it arrives in and
 * shorter than its frame deadline, so it is delivered whole: a window
 * is not a bound on a reception that has started, which is what
 * separates the two rules.
 *
 * scan = false: an empty slot concludes, because a detection deadline
 * exists to conclude it. Under scan = TRUE the RAL listens indefinitely
 * and the slot never ends, which a timer-free Core has no way to
 * repair.
 *
 * no PSDU trigger indexes on a reception whose partition is unprotected,
 * which is every reception of this image: no
 * RAL_Rx_Data_Available_CommandEvent is emitted while the frame arrives.
 */
ZTEST(core_exec, test_the_rx_submission_parameters_no_step_names)
{
	rstx_system_instant_t t0;
	uint64_t slot0;
	uint64_t slot1;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	rstx_core_handle_t h2;
	const struct rstx_core_event *e;
	/* Long enough that its airtime exceeds the guard: the frame ends
	 * at (HDR + len + CRC) * OCTET_TICKS past the PTA, well beyond
	 * rx_max_at = PTA + guard. */
	static const uint8_t pay[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

	BUILD_ASSERT(FRAME_TICKS(sizeof(pay)) >
		     (uint64_t)CONFIG_READYSTX_CORE_RX_GUARD_TICKS,
		     "the frame must outlast the window for the "
		     "frame_timeout half of this test to discriminate");

	set_tu();
	t0 = set_tref_in(100);
	slot0 = sys2rad(t0);
	slot1 = slot0 + 16 * TU_TICKS;

	schedule_tf_ok(32, t0);
	p = pkt_create();
	b_make_buffer();

	/* Slot at TUC 0: a frame that outlasts its window is delivered
	 * whole. */
	h = schedule_rx_ok(16, p);
	b_send(slot0, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot0 + FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a reception outlasting its window must not time out");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));
	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_RX_DATA_AVAILABLE), -1,
		      "a reception Core submitted must trigger on no octet");

	/* Slot at TUC 16, nothing on the ether: the slot concludes at
	 * its detection deadline rather than listening on. */
	h2 = schedule_rx_ok(16, p);
	rstx_sim_advance_to(&ether, slot1 + 16 * TU_TICKS);

	e = rx_end_of(h2);
	zassert_not_null(e, "an empty slot must conclude");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);
	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_RX_DATA_AVAILABLE), -1,
		      "a reception Core submitted must trigger on no octet");
}

/* A second buffer for the bare peer, wide enough for a frame that fills
 * the receive capacity Core declares. */
static uint8_t b_wide_mem[300];

static void b_make_wide_buffer(void)
{
	int base = b_evt_cnt;
	const struct rstx_ral_event *e;

	zassert_ok(rstx_ral_buffer_create(&ral_b,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  b_wide_mem, sizeof(b_wide_mem)));
	e = b_evt_from(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_not_null(e, "missing Buffer_Create end event");
	zassert_equal(e->buffer_create_end.command_status, RSTX_RAL_SUCCESS);
	b_pb = e->buffer_create_end.packet_buffer;
	zassert_not_null(b_pb);
	b_plain_partition();
}

/*
 * A reception whose declared partition carries no integrity code
 * requests no PSDU trigger index, even behind a synchronization from a
 * frame that carried a seed. This image links no cipher, so Core
 * declares its whole receive capacity as the plain region; the frame
 * here fills that capacity and is received whole, and no data event
 * reaches Core.
 */
ZTEST(core_exec, test_an_unprotected_reception_commits_no_nonce)
{
	rstx_system_instant_t t0;
	uint64_t slot1;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static uint8_t pay[300];
	uint16_t cap;
	uint16_t len;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(128, t0);
	p = pkt_create();
	cap = (uint16_t)(p->pb->buffer_size - (uint16_t)(p->pb->psdu - p->pb->buffer_data));
	len = (uint16_t)(cap - HDR_OCTETS);
	zassert_true(len <= sizeof(pay), "the payload does not fit its array");
	for (uint16_t i = 0; i < len; i++) {
		pay[i] = (uint8_t)i;
	}
	b_make_buffer();
	slot1 = sync_from_a_seeded_frame(t0);
	b_make_wide_buffer();

	h = schedule_rx_ok(64, p);
	zassert_equal(p->pb->psdu_region_unsecured_size, cap,
		      "the frame must reach the last octet of the plain region");
	b_send(slot1, 16, pay, len);
	rstx_sim_advance_to(&ether, slot1 + FRAME_TICKS(len) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the capacity-length frame ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_RX_DATA_AVAILABLE), -1,
		      "an unprotected reception requested a PSDU trigger");
}

/*
 * A transmission whose declared partition carries no integrity code is
 * submitted and goes on air behind a synchronization from a frame that
 * carried a seed, and no seed goes on air: an unprotected frame carries
 * no `Aux Sec` and no `Aux Sec Present` bit, even where its
 * `aux_sec_present` asks for one, so a Core that added the field to any
 * frame that asks would air one here.
 */
ZTEST(core_exec, test_an_unprotected_transmission_commits_no_nonce)
{
	static const struct rstx_core_tx_params asks = {
		.aux_sec_present = true,
	};
	rstx_system_instant_t t0;
	uint64_t slot1;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[3] = { 0x1c, 0x1d, 0x1e };

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	slot1 = sync_from_a_seeded_frame(t0);
	b_listen(slot1, 4 * TU_TICKS);

	h = schedule_tx_ok_with(8, p, &asks);
	rstx_sim_advance_to(&ether, slot1 + FRAME_TICKS(sizeof(pay) +
						      RSTX_CORE_HDR_AUX_SEC_LEN) +
			    500);

	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "the unprotected transmission ended %d",
		      (int)e->schedule_tx_end.command_status);
	/* The header of both time fields and nothing behind it: the
	 * payload follows the TUC directly, and the Frame Control field
	 * announces no `Aux Sec`. */
	b_check_psdu(pay, sizeof(pay), 16);
}

/* A Config_Set expecting a status, read off its end event. */
static void config_set_end_expect(int base, enum rstx_core_conf_attr attr,
				  enum rstx_core_status want)
{
	const struct rstx_core_event *e =
		evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);

	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.attribute, attr);
	zassert_equal(e->config_set_end.command_status, want,
		      "Config_Set of %d ended %d, expected %d", (int)attr,
		      (int)e->config_set_end.command_status, (int)want);
}

/*
 * On a RAL that has no cipher, which reports `nonceSize` 0, protection
 * cannot be turned on. A key written is issued to
 * `RAL_Crypto_ConfigureKey_Command` and the RAL's ERROR_UNSUPPORTED comes
 * back as the Set's; a write of TRUE ends ERROR_UNSUPPORTED - the first
 * of its stated refusals, where no key was installed either - and asks
 * the RAL for nothing, not even its `micSize`; a write of FALSE succeeds
 * with no key to remove, so no `RAL_Crypto_RemoveKey_Command` is issued.
 * Read off the RAL events Core's sink receives. The attribute reads FALSE
 * afterwards and the Core transmits unprotected, which says nothing was
 * left half on.
 */
ZTEST(core_exec, test_a_ral_without_a_cipher_refuses_protection)
{
	static const uint8_t key[16] = { 0x01 };
	static const uint8_t pay[2] = { 0x2e, 0x2f };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	rstx_core_handle_t h;
	int base;
	int ral;

	base = core_evt_cnt;
	ral = a_ral_cnt;
	zassert_true(rstx_core_config_set_octets(&core,
						 RSTX_CORE_ATTR_SECURITY_KEY,
						 key, sizeof(key)) < 0);
	config_set_end_expect(base, RSTX_CORE_ATTR_SECURITY_KEY,
			      RSTX_CORE_ERROR_UNSUPPORTED);
	zassert_true(a_ral_find(ral, RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END) >= 0,
		     "the key was not handed to the RAL");

	base = core_evt_cnt;
	ral = a_ral_cnt;
	zassert_true(rstx_core_config_set(&core, RSTX_CORE_ATTR_SECURITY_ENABLED,
					  1u) < 0);
	config_set_end_expect(base, RSTX_CORE_ATTR_SECURITY_ENABLED,
			      RSTX_CORE_ERROR_UNSUPPORTED);
	zassert_equal(a_ral_cnt, ral,
		      "a write of TRUE without a cipher issued %d RAL commands",
		      a_ral_cnt - ral);

	base = core_evt_cnt;
	ral = a_ral_cnt;
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_SECURITY_ENABLED,
					0u));
	config_set_end_expect(base, RSTX_CORE_ATTR_SECURITY_ENABLED,
			      RSTX_CORE_SUCCESS);
	zassert_equal(a_ral_find(ral, RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END), -1,
		      "a key was asked to be removed from a RAL without a "
		      "cipher");

	base = core_evt_cnt;
	zassert_ok(rstx_core_config_get(&core, RSTX_CORE_ATTR_SECURITY_ENABLED));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	zassert_equal(e->config_get_end.value, 0u,
		      "protection reads on without a cipher");

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(sys2rad(t0), 4 * TU_TICKS);
	h = schedule_tx_ok(8, p);
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 500);
	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "a transmission after the refused writes ended %d",
		      (int)e->schedule_tx_end.command_status);
}

/*
 * The case of a frame the RAL rejects. A frame longer than the PSDU
 * capacity Core declared for the reception is one the RAL refuses for its
 * length, ending that reception `ERROR_FRAME_REJECTED`, which Core
 * reports `ERROR_RX_FAILED` with no CorePacket rather than an empty
 * window. The peer airs it from a buffer wider than the CorePacket's,
 * which is what a network whose nodes size their buffers apart puts on
 * air. The second slot's frame, of a length the capacity admits, is
 * delivered, so the failure is the rejection and not a harness that
 * delivers nothing.
 */
ZTEST(core_exec, test_rx_rejection_maps_to_rx_failed)
{
	static uint8_t wide_mem[300];
	static uint8_t wide[260];
	rstx_system_instant_t t0;
	uint64_t slot0;
	uint64_t slot1;
	struct rstx_core_packet *p;
	struct rstx_ral_packet_buffer *wide_pb;
	struct rstx_ral_tx_params params = { 0 };
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *re;
	static const uint8_t pay[4] = { 0x71, 0x72, 0x73, 0x74 };
	uint16_t room;
	uint16_t len;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	slot0 = sys2rad(t0);
	/* A first slot long enough for the whole frame to arrive inside
	 * it. */
	slot1 = slot0 + 64 * TU_TICKS;

	schedule_tf_ok(96, t0);
	p = pkt_create();
	b_make_buffer();

	/* The peer's wide buffer, declared plain at the PHY's maximum. */
	base = b_evt_cnt;
	zassert_ok(rstx_ral_buffer_create(&ral_b,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  wide_mem, sizeof(wide_mem)));
	re = b_evt_from(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_not_null(re);
	wide_pb = re->buffer_create_end.packet_buffer;
	zassert_not_null(wide_pb);
	room = ral_b.port->phy_max_psdu_length;
	zassert_ok(rstx_ral_buffer_configure_regions(&ral_b, wide_pb,
		(uint16_t)(room - ral_b.port->psdu_fcs_octets), 0, room));

	/* A frame one octet longer than the CorePacket can be declared
	 * at - its buffer less the RAL's margin, `L + max_data_len`. The
	 * frame deadline is that capacity's airtime past `rx_max_at`,
	 * and the frame's PTA is the expected one, so the guard between the
	 * two leaves it room to complete: it is refused for its length. One
	 * longer by more than the guard's worth of octets would be cut at
	 * the deadline instead, ERROR_FRAME_TIMEOUT. */
	zassert_equal(ether.cfg.buffer_space_margin, 0u);
	zassert_true(OCTET_TICKS < CONFIG_READYSTX_CORE_RX_GUARD_TICKS,
		     "the guard must leave the one octet room to complete");
	len = (uint16_t)(PKT_ROOM + 1u);
	zassert_true(len <= room && len <= sizeof(wide),
		     "the frame must fit the PHY and the peer's buffer");
	memset(wide, 0x5a, sizeof(wide));
	le_put(wide, RSTX_CORE_HDR_FC_TFC_TUC, RSTX_CORE_HDR_SIZE_MIN);
	le_put(&wide[RSTX_CORE_HDR_TFC_OFF], 0u, RSTX_CORE_HDR_TFC_LEN);
	le_put(&wide[RSTX_CORE_HDR_TUC_OFF], 0u, RSTX_CORE_HDR_TUC_LEN);
	memcpy(wide_pb->psdu, wide, len);
	wide_pb->psdu_length = len;
	params.packet = wide_pb;
	params.tx_at = slot0;
	params.packet_implicit_commit = true;

	h = schedule_rx_ok(64, p);
	zassert_ok(rstx_ral_tx_schedule(&ral_b, &params));
	rstx_sim_advance_to(&ether, slot0 +
			    (uint64_t)(len + CRC_OCTETS) * OCTET_TICKS + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a frame the RAL rejected ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a frame the RAL rejected was delivered");

	h = schedule_rx_ok(16, p);
	b_send(slot1, 16, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot1 + FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a frame of a length the capacity admits ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));
}

/* A corrupted frame (RAL ERROR_FRAME_CORRUPTED) is reported as
 * ERROR_RX_FAILED. */
ZTEST(core_exec, test_rx_corruption_maps_to_rx_failed)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[3] = { 0xde, 0xad, 0xbe };

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(11, p);

	b_make_buffer();
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_node_corrupt_next_rx(&node_a);

	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 2000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED);
}

/*
 * A frame whose Core header cannot be read is a failed reception and
 * not a payload. The shapes a foreign, truncated or future transmission
 * produces: a frame type that is not the OpenSTX one, a Frame Version
 * this Core does not implement, a reserved Frame Control bit it does
 * not implement either, an addressing mode the field can encode and no
 * width is defined for, a PAN ID Compression bit beside a NONE mode -
 * which the rule sets only where neither mode is NONE - a PSDU too
 * short to carry a Frame Control field at all, and three lengths short
 * of the announced header - including an `Aux Sec` its `Aux Sec
 * Present` bit announces one octet short, which is the boundary a
 * length check off by one accepts and then reads the header's last
 * octet from outside the frame. Beside them, a frame whose `Security
 * Enabled` bit is set, which a Core whose protection is off refuses.
 * They come from the raw RAL peer because Core cannot build one. Every
 * shape but the one under test is unprotected, so each is refused for
 * its own reason and not for its `Security Enabled` bit, and the two
 * compression shapes are long enough to carry the `Src PAN` the bit
 * announces, so it is the rule and not the length that refuses them.
 *
 * Every value of the frame type and every bit of the other three
 * fields is walked rather than sampled. For a frame that claims no
 * identity the carrier and these refusals are the whole boundary -
 * the membership rule reads a destination PAN such frames do not
 * carry - so a mask that covers one of its two version bits
 * refuses half the frames it exists to refuse.
 *
 * Every one of the twenty-one shapes ends `ERROR_RX_FAILED`, the status
 * the event's range gives a frame that arrived and is unusable, whether
 * it names another format, announces this one and cannot be laid out or
 * read, or is too short to announce anything. Asserted per shape, so a
 * binding answering any of them with a status outside the range, or
 * with a timeout, is named by the shape. */
ZTEST(core_exec, test_rx_malformed_header_fails)
{
	static const struct {
		const char *what;
		uint8_t psdu[16];
		uint16_t len;
		enum rstx_core_status expect;
	} bad[] = {
		/* Frame type, every value but the OpenSTX 001, beside a
		 * TUC Present bit that would otherwise be well formed. */
		{ "frame type 000", { 0x20, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 010", { 0x22, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 011", { 0x23, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 100", { 0x24, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 101", { 0x25, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 110", { 0x26, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame type 111", { 0x27, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		/* Frame Version, bits 14 and 15. */
		{ "frame version bit 14", { 0x21, 0x40 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame version bit 15", { 0x21, 0x80 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		/* The two reserved bits, 8 and 9. */
		{ "reserved bit 8", { 0x21, 0x01 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "reserved bit 9", { 0x21, 0x02 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		/* The addressing mode value that names no width, in each
		 * of the two mode fields. */
		{ "destination mode 01", { 0x21, 0x04 }, 9, RSTX_CORE_ERROR_RX_FAILED },
		{ "source mode 01", { 0x21, 0x10 }, 9, RSTX_CORE_ERROR_RX_FAILED },
		/* PAN ID Compression beside a NONE mode, each side: the
		 * bit is set only where neither mode is NONE, so it
		 * announces a `Src PAN` of a frame the format does not
		 * define. */
		{ "compression without a destination",
		  { 0x61, 0x20, 0x01, 0x00 }, 14, RSTX_CORE_ERROR_RX_FAILED },
		{ "compression without a source",
		  { 0x61, 0x08, 0x34, 0x12, 0x02, 0x00 }, 16,
		  RSTX_CORE_ERROR_RX_FAILED },
		/* Security Enabled set: a protected frame, which a Core
		 * whose protection is off refuses. */
		{ "security enabled set", { 0x29, 0x00 }, 5, RSTX_CORE_ERROR_RX_FAILED },
		{ "no header at all", { 0 }, 0, RSTX_CORE_ERROR_RX_FAILED },
		{ "frame control one octet short", { 0x21 }, 1, RSTX_CORE_ERROR_RX_FAILED },
		{ "TUC announced but absent", { 0x21, 0x00 }, 2, RSTX_CORE_ERROR_RX_FAILED },
		{ "TUC one octet short",
		  { 0x21, 0x00, 0x2a, 0x00 }, 4, RSTX_CORE_ERROR_RX_FAILED },
		/* Aux Sec Present, bit 7, announcing four octets behind
		 * the TUC, of which three arrive. */
		{ "Aux Sec one octet short",
		  { 0xa1, 0x00, 0x2a, 0x00, 0x00 }, 8, RSTX_CORE_ERROR_RX_FAILED },
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok((uint32_t)(16 * ARRAY_SIZE(bad)), t0);
	p = pkt_create();

	/* One 16 TU slot per shape, so each reception concludes well
	 * before the next slot has to be armed, and the timeframe is
	 * sized from the table rather than from a number that has to be
	 * remembered when a shape is added. */
	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		uint64_t pta = sys2rad(t0 + 16 * (rstx_system_instant_t)i);
		rstx_core_handle_t h = schedule_rx_ok(16, p);
		const struct rstx_core_event *e;

		/* A parser reading past the length octets it was given
		 * would read whatever the buffer still holds, so the
		 * region starts clear: the refusal has to come from the
		 * frame's own length and not from a previous frame. */
		memset(p->pb->psdu, 0,
		       (size_t)(p->pb->buffer_size - (uint16_t)(p->pb->psdu - p->pb->buffer_data)));
		b_send_raw(pta, bad[i].psdu, bad[i].len);
		rstx_sim_advance_to(&ether, pta + 3000);

		e = rx_end_of(h);
		zassert_not_null(e, "%s: missing Schedule_Rx end event",
				 bad[i].what);
		zassert_equal(e->schedule_rx_end.command_status,
			      bad[i].expect,
			      "%s: status %d", bad[i].what,
			      (int)e->schedule_rx_end.command_status);
		/* No CorePacket unless the reception succeeded, so
		 * nothing hands the client a payload it cannot
		 * trust. */
		zassert_is_null(e->schedule_rx_end.core_packet,
				"%s: packet delivered", bad[i].what);
		/* And the reception is not a synchronization source. */
		(void)tref_sync_status(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	}
}

/*
 * A well-formed frame whose destination PAN is neither `corePanId` nor
 * the broadcast PAN is refused as ERROR_RX_FAILED and delivers no
 * payload, whatever `corePanId` holds - a Core still at its broadcast
 * default refuses a frame addressed to a specific PAN and admits one
 * addressed to `0xffff`. The walk fixes every clause of the rule rather
 * than the mismatch alone: the match and the broadcast PAN admitted - a
 * frame addressed to `0xffff` is for every PAN - the destination PAN
 * still the one compared where a set PAN ID Compression bit announces a
 * `Src PAN` behind it, whose two octets the walk counts, a frame with a
 * source and no destination left alone - no destination names no
 * network - and both modes NONE admitted as before, which is the residual
 * the header format leaves. The frames come from the raw RAL peer because
 * this Core always writes its own PAN.
 */
ZTEST(core_exec, test_rx_pan_membership)
{
	static const struct {
		const char *what;
		uint8_t psdu[20];
		uint16_t len;
		enum rstx_core_status expect;
	} frame[] = {
		/* dst SHORT, no source, TUC present. */
		{ "dst PAN of another network",
		  { 0x21, 0x08, 0x78, 0x56, 0x02, 0x00 }, 9,
		  RSTX_CORE_ERROR_RX_FAILED },
		{ "dst PAN of this network",
		  { 0x21, 0x08, 0x34, 0x12, 0x02, 0x00 }, 9,
		  RSTX_CORE_SUCCESS },
		{ "dst PAN broadcast",
		  { 0x21, 0x08, 0xff, 0xff, 0x02, 0x00 }, 9,
		  RSTX_CORE_SUCCESS },
		/* PAN ID Compression set: `Src PAN` follows the
		 * destination address, and the destination PAN is still
		 * the one compared. The source PAN names this network in
		 * the first frame, so only the destination refuses it. */
		{ "compressed, dst PAN of another network",
		  { 0x61, 0x28, 0x78, 0x56, 0x02, 0x00, 0x34, 0x12,
		    0x01, 0x00 }, 13,
		  RSTX_CORE_ERROR_RX_FAILED },
		{ "compressed, dst PAN of this network",
		  { 0x61, 0x28, 0x34, 0x12, 0x02, 0x00, 0x78, 0x56,
		    0x01, 0x00 }, 13,
		  RSTX_CORE_SUCCESS },
		/* src SHORT only: no destination, so no PAN on air. The
		 * foreign-looking octets at offset 2 are the source
		 * ADDRESS, which a reader taking them for a PAN would
		 * refuse. */
		{ "src only, no destination",
		  { 0x21, 0x20, 0x78, 0x56 }, 7,
		  RSTX_CORE_SUCCESS },
		/* Both modes NONE: no PAN on air, the shipped flood's
		 * own shape. */
		{ "no addressing at all",
		  { 0x21, 0x00 }, 5,
		  RSTX_CORE_SUCCESS },
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	uint64_t pta;

	set_tu();
	t0 = set_tref_in(100);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID,
					0x1234));
	b_make_buffer();
	schedule_tf_ok((uint32_t)(16 * (ARRAY_SIZE(frame) + 2)), t0);
	p = pkt_create();

	for (size_t i = 0; i < ARRAY_SIZE(frame); i++) {
		pta = sys2rad(t0 + 16 * (rstx_system_instant_t)i);
		h = schedule_rx_ok(16, p);

		memset(p->pb->psdu, 0,
		       (size_t)(p->pb->buffer_size - (uint16_t)(p->pb->psdu - p->pb->buffer_data)));
		b_send_raw(pta, frame[i].psdu, frame[i].len);
		rstx_sim_advance_to(&ether, pta + 3000);

		e = rx_end_of(h);
		zassert_not_null(e, "%s: missing Schedule_Rx end event",
				 frame[i].what);
		zassert_equal(e->schedule_rx_end.command_status,
			      frame[i].expect,
			      "%s: status %d", frame[i].what,
			      (int)e->schedule_rx_end.command_status);
		if (frame[i].expect != RSTX_CORE_SUCCESS) {
			zassert_is_null(e->schedule_rx_end.core_packet,
					"%s: packet delivered",
					frame[i].what);
		} else {
			/* No frame carries a payload, so a walk that
			 * miscounted a field hands one over. */
			zassert_equal(p->data_len, 0,
				      "%s: %u payload octets", frame[i].what,
				      (unsigned int)p->data_len);
		}
	}

	/* A Core at its corePanId default holds the broadcast PAN, which
	 * is not the PAN a frame addressed to a specific network names:
	 * that frame is refused, and one addressed to `0xffff` admitted. */
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID,
					RSTX_CORE_PAN_ID_BROADCAST));
	for (size_t k = 0; k < 2u; k++) {
		size_t i = (k == 0u) ? 0u : 2u;

		pta = sys2rad(t0 + 16 * (rstx_system_instant_t)
				   (ARRAY_SIZE(frame) + k));
		h = schedule_rx_ok(16, p);
		b_send_raw(pta, frame[i].psdu, frame[i].len);
		rstx_sim_advance_to(&ether, pta + 3000);
		e = rx_end_of(h);
		zassert_not_null(e, "broadcast receiver, %s: missing end event",
				 frame[i].what);
		zassert_equal(e->schedule_rx_end.command_status,
			      (k == 0u) ? RSTX_CORE_ERROR_RX_FAILED :
					  RSTX_CORE_SUCCESS,
			      "broadcast receiver, %s: status %d",
			      frame[i].what,
			      (int)e->schedule_rx_end.command_status);
	}
}

/*
 * Nothing of a refused foreign frame is retained for
 * CORE_Tref_Sync_Command to consume. The frame under test carries a
 * TUC a member's frame would synchronize from, so the assertion is
 * that the refusal reaches the retained entry and not only the
 * status: the handle is still found - retention keeps the entry -
 * but answers ERROR_NOT_SYNCHRONIZABLE, the no-TUC refusal, because
 * no TUC was kept, and TREF stands where it stood.
 */
ZTEST(core_exec, test_a_foreign_pan_reception_cannot_synchronize)
{
	/* dst SHORT, foreign Dst PAN, TUC 2 announced and carried; an
	 * unprotected frame, so no `Aux Sec`. */
	static const uint8_t psdu[] = { 0x21, 0x08, 0x78, 0x56, 0x01, 0x00,
					0x02, 0x00, 0x00 };
	rstx_system_instant_t t0;
	rstx_system_instant_t tref_before;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	uint64_t pta;

	set_tu();
	t0 = set_tref_in(100);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID,
					0x1234));
	b_make_buffer();
	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(16, p);

	pta = sys2rad(t0);
	b_send_raw(pta, psdu, sizeof(psdu));
	rstx_sim_advance_to(&ether, pta + 3000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED);

	tref_before = tref_get_ok();
	(void)tref_sync_status(h, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	zassert_equal(tref_get_ok(), tref_before,
		      "a refused foreign frame moved TREF");
}

/* A payload of zero octets is a valid CorePacket, so a frame of
 * exactly one header and nothing behind it is well formed - this Core
 * transmits one whenever a client schedules an empty CorePacket. It
 * concludes SUCCESS with the bound CorePacket at data_len 0 and it
 * synchronizes like any other frame: emptiness is a property of the
 * payload, not of the header the TUC lives in. The frame comes from
 * the raw RAL peer so its length is exactly the header, with no
 * payload octet to fall back on. */
/*
 * The caller side of the buffer reuse rule. A transmission adopts the
 * content of ranges nobody reported as modified, and the upper layer
 * never touches a PacketBuffer, so Core is the only layer that can
 * report the modification - and it has to do it before the transmit
 * command, since that command commits the PSDU. That Core reports it,
 * rather than the layer above, is the packet manager's coherence rule,
 * and this is where the positive half of it executes. The range is
 * named within `BUFFER_REGION_UNSECURED`, which is how Core states that
 * the octets it wrote carry no protection. Core cannot know which
 * octets the client wrote, so what it reports is the whole PSDU. On a
 * GPPB the command is a validated no-op, which is why the ONLY
 * observable is that the command was issued, and issued first: its end
 * event carries a status and no range. A port with a real radio buffer
 * would transmit stale octets without it.
 *
 * What this test does NOT see is WHERE the mark runs: one
 * transmission's acceptance and its submission fall inside one
 * synchronous call, so `mark < intake` holds whichever of the two the
 * command is issued at. That instant is a rule of its own, and the
 * test immediately below this one is where it is asserted.
 */
ZTEST(core_exec, test_tx_reports_the_psdu_as_touched_before_committing_it)
{
	static const uint8_t payload[] = { 0x11, 0x22, 0x33 };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	int mark;
	int intake;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_with(payload, sizeof(payload));

	a_ral_cnt = 0;
	(void)schedule_tx_ok(16, p);

	mark = a_ral_find(0, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END);
	zassert_true(mark >= 0,
		     "Core must report the PSDU it built as touched");
	intake = a_ral_find(0, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_true(intake >= 0, "the transmit command must reach the RAL");
	zassert_true(mark < intake,
		     "the marking must precede the command that commits the "
		     "PSDU, not follow it");
}

/*
 * WHERE the partition and the mark run, which the test above cannot
 * see. A single transmission's acceptance and its submission fall
 * inside one synchronous call, so a mark taken at either instant
 * precedes the transmit command. A second transmission behind a
 * submitted one separates them: Core accepts it, and issues its
 * transmit command only once the head retires. So the acceptance
 * carries the partition and the marking, beside the header write the
 * transmit procedure's step 2 places them with, and the submission
 * carries no Buffer Manager command at all. This suite has no cipher,
 * so the whole PSDU is one region and the marking is one command; a
 * protected frame is marked as a region-relative pair instead. The
 * head's own conclusion is asserted so that a short advance fails as a
 * short advance rather than as a missing submission.
 */
ZTEST(core_exec, test_a_queued_transmission_is_marked_at_acceptance)
{
	static const uint8_t pay[3] = { 0x11, 0x22, 0x33 };
	static const enum rstx_ral_event_id buffer_cmds[] = {
		RSTX_RAL_EVT_BUFFER_CREATE_END,
		RSTX_RAL_EVT_BUFFER_DELETE_END,
		RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END,
		RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END,
		RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END,
		RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	int conf;
	int mark;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p1 = pkt_with(pay, sizeof(pay));
	p2 = pkt_with(pay, sizeof(pay));

	h1 = schedule_tx_ok(8, p1); /* TUC 0, FIFO head, submitted here */

	a_ral_cnt = 0;
	(void)schedule_tx_ok(8, p2); /* TUC 8, accepted and queued */
	zassert_equal(a_ral_find(0, RSTX_RAL_EVT_COMMAND_STATUS), -1,
		      "the queued transmission was submitted at its "
		      "acceptance, so the two instants are not separated");
	conf = a_ral_find(0, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	mark = a_ral_find(0, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END);
	zassert_true(conf >= 0,
		     "a queued transmission must declare its partition at "
		     "its acceptance");
	zassert_true(mark > conf,
		     "a queued transmission must report its PSDU touched at "
		     "its acceptance, within the partition it declared");

	base = a_ral_cnt;
	rstx_sim_advance_to(&ether,
			    sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_not_null(tx_end_of(h1),
			 "the head must conclude before the queued slot is "
			 "submitted");
	zassert_true(a_ral_find(base, RSTX_RAL_EVT_COMMAND_STATUS) >= 0,
		     "the queued transmission was never submitted");
	for (size_t i = 0; i < ARRAY_SIZE(buffer_cmds); i++) {
		zassert_equal(a_ral_find(base, buffer_cmds[i]), -1,
			      "the submission issued a Buffer Manager command "
			      "(event id %d) the acceptance already had",
			      (int)buffer_cmds[i]);
	}
}

/*
 * The partition a transmission declares is the frame it is about to
 * send - an unprotected frame's, the whole of `H + data_len`
 * unsecured - and it is declared at the acceptance rather than left
 * standing from the packet's creation. Two observables and both are
 * the RAL's own: the declaration is issued, and issued before the
 * region-relative marking that depends on its boundaries; and the
 * region it left standing ends where the frame does, which an accepted
 * and a refused Mark_Touched bracket. The transmission owns its
 * committed frame by then, so the bracket is drawn with the two ranges
 * ownership does not reach: the empty range at the frame's end, which
 * holds no octet and is served, and a range one octet past it, which
 * is refused for its range ahead of any ownership question.
 */
ZTEST(core_exec, test_tx_declares_the_partition_it_transmits)
{
	static const uint8_t payload[] = { 0x11, 0x22, 0x33 };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	struct rstx_ral_packet_buffer *pb;
	uint16_t len;
	int conf;
	int mark;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_with(payload, sizeof(payload));
	pb = p->pb;

	a_ral_cnt = 0;
	(void)schedule_tx_ok(16, p);

	conf = a_ral_find(0, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	mark = a_ral_find(0, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END);
	zassert_true(conf >= 0,
		     "the transmission declared no partition of its own");
	zassert_true(mark >= 0, "Core reported no touched range");
	zassert_true(conf < mark,
		     "the declaration must precede the region-relative "
		     "command that depends on its boundaries");

	len = pb->psdu_length;
	zassert_ok(rstx_ral_buffer_mark_touched(&ral_a, pb,
					RSTX_RAL_BUFFER_REGION_UNSECURED, len,
					len),
		   "the declared region stops short of the frame");
	zassert_true(rstx_ral_buffer_mark_touched(&ral_a, pb,
					RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
					(uint16_t)(len + 1)) < 0,
		     "the declared region runs past the frame that was built");
}

/*
 * The transmit procedure declares a frame's partition before it writes a
 * header into it, and a Buffer Manager command that fails within the
 * command's execution concludes it ERROR_TX_FAILED, closing its
 * lifecycle. The declaration is refused the way a RAL with narrower
 * support than this one would refuse it: the Configuration Service
 * answers `fcsLength` 2 to the Core under test while the RAL's own
 * region arithmetic counts the descriptor's 0, so the partition Core
 * declares at `psdu_length = H + data_len + 2` is one that RAL refuses.
 * What the refusal leaves is read where it shows: ACCEPTED and then
 * ERROR_TX_FAILED, both inside the call; no Mark_Touched and no
 * `RAL_Tx_Schedule_Command` after the refused declaration; and the
 * PSDU's first octets still the ones the test put there, since nothing
 * of the frame is written into a partition the RAL refused.
 */
ZTEST(core_exec, test_a_refused_declaration_fails_the_transmission_before_its_header)
{
	static const uint8_t pay[2] = { 0x61, 0x62 };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	int base;
	int conf;

	setup_with_answer(RSTX_RAL_ATTR_FCS_LENGTH, 2u);
	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_with(pay, sizeof(pay));
	memset(p->pb->psdu, 0xee, HDR_OCTETS);

	base = core_evt_cnt;
	a_ral_cnt = 0;
	h = schedule_tx_ok(8, p);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 1,
		      "the refused declaration did not conclude the action "
		      "inside the call");
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED);
	conf = a_ral_find(0, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_true(conf >= 0, "no partition was declared");
	zassert_equal(a_ral_find(conf, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END),
		      -1, "a range was marked after the refused declaration");
	zassert_equal(a_ral_find(conf, RSTX_RAL_EVT_COMMAND_STATUS), -1,
		      "the transmission reached the RAL's schedule intake");
	for (unsigned int i = 0; i < HDR_OCTETS; i++) {
		zassert_equal(p->pb->psdu[i], 0xee,
			      "PSDU octet %u was written after the refused "
			      "declaration", i);
	}
	rstx_sim_advance_to(&ether, sys2rad(t0) + 16u * TU_TICKS);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 1,
		      "the closed lifecycle saw a second end event");
}

/*
 * An unprotected reception declares the largest PSDU the buffer
 * accepts, because there the length is what the reception discovers.
 * The transmission above is what makes the re-declaration load-bearing
 * rather than tidy - it leaves the partition standing at its own frame,
 * so a reception inheriting that partition would declare a capacity
 * shorter than the buffer's and read no further into the PSDU than the
 * previous frame reached.
 */
ZTEST(core_exec, test_rx_declares_the_capacity_a_transmission_left_behind)
{
	static const uint8_t payload[] = { 0x11, 0x22, 0x33 };
	rstx_system_instant_t t0;
	rstx_ral_instant_t t_pta;
	struct rstx_core_packet *p;
	struct rstx_ral_packet_buffer *pb;
	uint16_t capacity;

	set_tu();
	t0 = set_tref_in(100);
	t_pta = sys2rad(t0) + 3 * TU_TICKS;
	schedule_tf_ok(32, t0);
	schedule_skip_status(3, false, RSTX_CORE_SUCCESS);
	p = pkt_with(payload, sizeof(payload));
	pb = p->pb;
	capacity = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));

	(void)schedule_tx_ok(8, p);
	rstx_sim_advance_to(&ether,
			    t_pta + FRAME_TICKS(sizeof(payload)) + 500);
	zassert_true(rstx_ral_buffer_mark_touched(&ral_a, pb,
					RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
					capacity) < 0,
		     "the transmission did not narrow the partition, so the "
		     "reception below would prove nothing");

	(void)schedule_rx_ok(8, p);
	/* Read once the reception has concluded, empty: while it is the
	 * RAL's active operation the buffer is the RAL's and no range of it
	 * is a client's to mark, whatever its partition. */
	rstx_sim_advance_to(&ether, sys2rad(t0) + 20 * TU_TICKS);
	zassert_ok(rstx_ral_buffer_mark_touched(&ral_a, pb,
					RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
					capacity),
		   "the reception did not declare the buffer's capacity");
}

/*
 * The caller side of Ensure_Available. A received PSDU is not guaranteed
 * readable until the client asks for it, and the upper layer never touches
 * a PacketBuffer, so Core has to ask before it parses the Core header -
 * which it does on the way to the terminal event, inside the RAL's own end
 * event. It asks within `BUFFER_REGION_UNSECURED`, the region a received
 * PSDU lands in here. On a GPPB the command is a validated no-op, so the
 * observable is again that it was issued, and issued after the reception
 * concluded rather than before it.
 */
ZTEST(core_exec, test_rx_makes_the_psdu_readable_before_parsing_it)
{
	static const uint8_t payload[] = { 0x5a, 0x5b };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int rx_end;
	int avail;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(16, t0);
	p = pkt_create();

	h = schedule_rx_ok(16, p);
	a_ral_cnt = 0;
	b_send(sys2rad(t0), 0, payload, sizeof(payload));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);

	rx_end = a_ral_find(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_true(rx_end >= 0, "the reception must conclude at the RAL");
	avail = a_ral_find(0, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_true(avail >= 0,
		     "Core must make the received PSDU readable before it "
		     "reads the Core header out of it");
	zassert_true(rx_end < avail,
		     "the request belongs to the completion path, after the "
		     "octets have arrived");
}

/*
 * The same rule read from the other side. The test above establishes
 * that Core ASKS and that it asks after the reception concluded; this
 * one establishes that it asks BEFORE it parses, which no ordering of
 * events can show - the request and the parse are one call chain with
 * nothing emitted between them, so a Core that parsed first and asked
 * afterwards would produce exactly the same event stream.
 *
 * What tells them apart is the octets. The probe rewrites the
 * timeframe counter in the PSDU when the Ensure_Available end event
 * arrives, so the header
 * a parse reads after the request is not the header that was on air:
 * Core reports the rewritten value if it parsed after asking, and the
 * aired one if it parsed before. The control arm is the same
 * reception with the probe disarmed, which reports what was on air -
 * without it a Core reporting the aired value would be
 * indistinguishable from one whose probe never ran.
 *
 * Rewriting a reception under Core's feet is the test's own doing and
 * is why the probe is disarmed everywhere else; what it changes is the
 * client's own buffer, which is caller-allocated, and the octets of it
 * the RAL has already released.
 */
ZTEST(core_exec, test_rx_parses_the_octets_the_request_made_readable)
{
	static const uint8_t payload[] = { 0x5a, 0x5b };
	const uint64_t aired = 7u;
	const uint64_t rewritten = 0xa5004321ULL;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	/* The control: nothing rewrites anything, and what Core reports
	 * is what was on air. */
	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(16, t0);
	p = pkt_create();
	h = schedule_rx_ok(16, p);
	b_send_tfc(sys2rad(t0), aired, 16u, payload, sizeof(payload));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_true(e->schedule_rx_end.has_tfc,
		     "the frame announced a timeframe counter");
	zassert_equal(e->schedule_rx_end.tfc, aired,
		      "the control reports %llu rather than the aired %llu",
		      (unsigned long long)e->schedule_rx_end.tfc,
		      (unsigned long long)aired);

	/* The same reception with the probe armed. */
	core_exec_before(NULL);
	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(16, t0);
	p = pkt_create();
	readable_probe.pb = p->pb;
	readable_probe.tfc = rewritten;
	h = schedule_rx_ok(16, p);
	b_send_tfc(sys2rad(t0), aired, 16u, payload, sizeof(payload));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	zassert_true(readable_probe.fired,
		     "Core never asked for the PSDU, so this arm compares "
		     "nothing");
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_true(e->schedule_rx_end.has_tfc,
		     "the frame announced a timeframe counter");
	zassert_equal(e->schedule_rx_end.tfc, rewritten,
		      "Core reported %llu: it read the header before it asked "
		      "for the octets",
		      (unsigned long long)e->schedule_rx_end.tfc);
}

/*
 * The shortest frame that parses is a Core header with nothing behind
 * it. It concludes SUCCESS with the CorePacket bound at data_len 0, and
 * its capture synchronizes like any other - emptiness is a property of
 * the payload, not of the header the TUC lives in. The frame comes from
 * a raw RAL peer, so there is no payload octet to fall back on.
 *
 * `data_len` counting MEANINGFUL octets rather than whatever arrived is
 * the receive direction of that rule, and this is the frame that
 * separates them: nine octets came off the air and none of them is
 * payload, so a Core reporting the PSDU's length would report nine
 * where the answer is zero.
 */
ZTEST(core_exec, test_rx_empty_payload)
{
	/* FC 0x0031 (OpenSTX frame type, TFC and TUC Present,
	 * unaddressed, unprotected), timeframe counter 0 and TUC 42, both
	 * little endian, no payload. */
	static const uint8_t frame[HDR_OCTETS] = {
		0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	/* The timeframe has to hold TUC 42 for the frame to be a
	 * synchronization source at all. */
	schedule_tf_ok(64, t0);
	p = pkt_create();

	h = schedule_rx_ok(16, p);
	b_send_raw(sys2rad(t0), frame, sizeof(frame));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a header with no payload is a well-formed frame");
	zassert_equal_ptr(e->schedule_rx_end.core_packet, p,
			  "SUCCESS must bind the CorePacket");
	zassert_equal(p->data_len, 0, "an empty payload is 0 octets long");

	/* TREF = t_rx - received TUC * coreTuSize; the PTA arrived at
	 * TREF(t0) carrying TUC 42. */
	zassert_equal(tref_sync_status(h, RSTX_CORE_SUCCESS), t0 - 42);
}

/* A CorePacket that carried a reception can be transmitted, and what
 * goes on air is the header this Core builds followed by the same
 * payload the client read. The case that decides it is a received frame
 * whose header was SHORTER than the transmitted one - a sender that
 * carried neither time field - because the payload then sits seven
 * octets short of where a transmission needs it. */
ZTEST(core_exec, test_tx_after_rx_normalizes_the_payload)
{
	/* FC 0x0001: the OpenSTX frame type alone, so neither addressing
	 * nor a time field nor `Aux Sec`, unprotected. Payload is the last
	 * 3 octets. */
	static const uint8_t frame[5] = { 0x01, 0x00, 0xaa, 0xbb, 0xcc };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(64, t0);
	p = pkt_create();

	h = schedule_rx_ok(16, p);
	b_send_raw(sys2rad(t0), frame, sizeof(frame));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(p->data_len, 3,
		      "payload length behind a frame control field alone");
	zassert_mem_equal(p->data, &frame[2], 3, "received payload");

	/* Transmit the same CorePacket: the next slot starts at TUC 16. */
	(void)schedule_tx_ok(16, p);
	b_listen(sys2rad(t0 + 16), GUARD);
	rstx_sim_advance_to(&ether, sys2rad(t0 + 16) + FRAME_TICKS(3) + 2000);

	b_check_psdu(&frame[2], 3, 16);
}

/*
 * Handles are 16 bits and the allocator skips the two values that
 * would confuse a client - the reserved invalid one, and any value a
 * retained expired entry still carries. Both are only reachable near
 * the counter's wrap, so the test starts the allocator there; every
 * assertion is on an emitted event.
 *
 * One rule forbids reusing a value an active command or a retained
 * receive action still resolves under, and this binding reserves the
 * invalid value; both are what the two skips below are FOR, and this
 * test is where the allocator is driven past each of them.
 *
 * The exact values pin the allocation rule: each allocation lands on
 * the NEXT value the skips leave, so the space is walked rather than
 * sampled. Asserting only that a handle differs from the one before
 * it would pass on an allocator that re-picked a value the client
 * released two commands ago, which is the failure this rule exists
 * against. */
ZTEST(core_exec, test_handle_allocation_skips_reserved_and_retained)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h_last, h_wrapped, h_again;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_create();

	/* Two receptions nobody transmits into: both close with a
	 * detection timeout and are retained (the ring holds two). Each
	 * gets a 16 TU slot, so one concludes before the next is armed. */
	core.next_handle = (rstx_core_handle_t)(RSTX_CORE_HANDLE_INVALID - 1u);
	h_last = schedule_rx_ok(16, p);
	zassert_equal(h_last, (rstx_core_handle_t)(RSTX_CORE_HANDLE_INVALID - 1u),
		      "handle allocation did not start where the test put it");
	rstx_sim_advance_to(&ether, sys2rad(t0) + 3000);

	/* The next value is the reserved one and must be skipped, and the
	 * one after it is what the allocator must land on - not merely
	 * something else. */
	h_wrapped = schedule_rx_ok(16, p);
	zassert_not_equal(h_wrapped, RSTX_CORE_HANDLE_INVALID,
			  "the reserved handle was handed out");
	zassert_equal(h_wrapped,
		      (rstx_core_handle_t)(RSTX_CORE_HANDLE_INVALID + 1u),
		      "the allocator did not advance to the next free value");
	rstx_sim_advance_to(&ether, sys2rad(t0 + 16) + 3000);

	/* Rewound to a handle a retained entry still carries: that entry
	 * answers for it, so the allocator must pick another value. */
	core.next_handle = h_last;
	h_again = schedule_rx_ok(16, p);
	zassert_not_equal(h_again, h_last,
			  "a handle still held by a retained entry was reused");
	zassert_not_equal(h_again, h_wrapped,
			  "a handle still held by a retained entry was reused");
	zassert_equal(h_again,
		      (rstx_core_handle_t)(RSTX_CORE_HANDLE_INVALID + 2u),
		      "the allocator did not advance past both retained "
		      "handles to the next free value");

	/* Both retained handles still name their own (unsynchronizable)
	 * receptions, which is what makes reuse a defect at all. */
	(void)tref_sync_status(h_last, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
	(void)tref_sync_status(h_wrapped, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);
}

/*
 * A transmission from `p` with these parameters that Core accepts and
 * whose declaration the RAL refuses: ACCEPTED, then ERROR_TX_FAILED inside
 * the call, and nothing after the refused declaration - no range marked
 * and no `RAL_Tx_Schedule_Command`.
 */
static void tx_fails_at_its_declaration(struct rstx_core_packet *p,
					const struct rstx_core_tx_params *pa)
{
	int base = core_evt_cnt;
	rstx_core_handle_t h;
	int conf;

	a_ral_cnt = 0;
	h = schedule_tx_ok_with(4, p, pa);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 1,
		      "a frame of %u payload octets was not concluded inside "
		      "the call", p->data_len);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED);
	conf = a_ral_find(0, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_true(conf >= 0, "no partition was declared");
	zassert_equal(a_ral_find(conf, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END),
		      -1, "a range was marked after the refused declaration");
	zassert_equal(a_ral_find(conf, RSTX_RAL_EVT_COMMAND_STATUS), -1,
		      "the transmission reached the RAL's schedule intake");
}

/*
 * The PacketBuffer of a CorePacket created for `max_data_len` octets is
 * exactly `L + max_data_len + F + bufferSpaceMargin` octets, so it holds a
 * frame of the largest header and `max_data_len` payload octets and not
 * one octet more. An unprotected frame carries no `Aux Sec`, so the
 * largest header it takes is `L` less those four octets, and behind it the
 * buffer holds four payload octets past `max_data_len` - a PSDU of
 * `L + max_data_len` octets - and one octet more is refused by the Buffer
 * Manager where the transmission declares its partition: accepted at
 * intake, concluded ERROR_TX_FAILED, nothing marked and nothing scheduled.
 * Behind the narrowest header the same buffer holds `L - H` octets more
 * payload and refuses the next one, and a `data_len` the declared length's
 * carrier cannot express is refused the same way rather than declared at a
 * length it wraps to.
 */
ZTEST(core_exec, test_a_frame_its_packet_buffer_does_not_hold_fails_at_its_declaration)
{
	static const uint16_t cap = 8u;
	static const struct rstx_core_tx_params largest = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
		.dst_addr = 0x1122334455667788ull,
		.dst_pan_id = 0x0eee,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
	};
	static const struct rstx_core_tx_params narrowest = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
	};
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	int base;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x00000000000000a5ull));
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID, 0x0eee));
	t0 = set_tref_in(100);
	schedule_tf_ok(256, t0);
	p = pkt_create_cap(cap);
	memset(p->data, 0x3c, cap);

	/* One octet past what the buffer holds behind the largest header
	 * an unprotected frame takes is a frame it does not hold (TUC 0). */
	p->data_len = (uint16_t)(cap + RSTX_CORE_HDR_AUX_SEC_LEN + 1u);
	tx_fails_at_its_declaration(p, &largest);

	/* Behind the narrowest header the buffer holds `L - H` octets more
	 * (TUC 4), and not one more (TUC 8). */
	p->data_len = (uint16_t)(cap + RSTX_CORE_HDR_SIZE_MAX - HDR_OCTETS);
	base = core_evt_cnt;
	h = schedule_tx_ok_with(4, p, &narrowest);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		      "a frame the buffer holds was concluded at acceptance");
	zassert_ok(rstx_core_cancel(&core, h));
	p->data_len = (uint16_t)(p->data_len + 1u);
	tx_fails_at_its_declaration(p, &narrowest);

	/* A length past what `psdu_length` carries (TUC 12). */
	p->data_len = UINT16_MAX;
	tx_fails_at_its_declaration(p, &narrowest);

	/* The largest header and the most the buffer holds behind it air
	 * whole, `L + max_data_len` octets (TUC 16). */
	p->data_len = (uint16_t)(cap + RSTX_CORE_HDR_AUX_SEC_LEN);
	t_pta = sys2rad(t0) + 16u * TU_TICKS;
	b_make_buffer();
	b_listen(t_pta, GUARD);
	h = schedule_tx_ok_with(8, p, &largest);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(64) + 500);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(b_rx_delivered(), RSTX_CORE_HDR_SIZE_MAX + cap,
		      "the frame of the largest header aired %u octets",
		      b_rx_delivered());
}

/* An RX slot scheduled with the discovery intent is covered whole; a
 * frame arriving at an arbitrary instant inside the slot is received,
 * and Tref_Sync back-computes the sender's TREF from it (discovery
 * flow). */
ZTEST(core_exec, test_rx_scan_discovery)
{
	rstx_system_instant_t t0;
	uint64_t t_tx;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x5a };

	set_tu();
	t0 = set_tref_in(50);
	t_tx = sys2rad(t0 + 100);

	schedule_tf_ok(400, t0);
	p = pkt_create();
	h = schedule_rx_discovery_ok(350, p);

	b_make_buffer();
	b_send(t_tx, 7, pay, sizeof(pay));

	rstx_sim_advance_to(&ether, t_tx + FRAME_TICKS(sizeof(pay)) + 1000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));

	/* PTA at t0 + 100 system ticks carrying TUC 7: sender TREF is
	 * t0 + 100 - 7. */
	zassert_equal(tref_sync_status(h, RSTX_CORE_SUCCESS), t0 + 100 - 7);
}

/* ------------------------------------------------------------------ */
/* Handle retention                                                    */
/* ------------------------------------------------------------------ */

/* Completed RX handles stay valid via the retention ring
 * (capacity 2); after a third completion the oldest is evicted
 * oldest-first and becomes invalid for CORE_Tref_Sync_Command while
 * the two newest stay valid. */
ZTEST(core_exec, test_expired_ring_retention)
{
	rstx_system_instant_t t0;
	uint64_t t0r;
	struct rstx_core_packet *p;
	rstx_core_handle_t h[3];
	static const uint8_t pay[1] = { 0x5a };

	set_tu();
	t0 = set_tref_in(100);
	t0r = sys2rad(t0);

	schedule_tf_ok(64, t0);
	p = pkt_create();
	b_make_buffer();

	/* Three sequential 10 TU RX slots at TUC 0/10/20; node B
	 * transmits the matching slot-start TUC into each window. */
	for (int i = 0; i < 3; i++) {
		uint64_t slot = t0r + (uint64_t)i * 10 * TU_TICKS;
		const struct rstx_core_event *e;

		h[i] = schedule_rx_ok(10, p);
		b_send(slot, (uint32_t)(i * 10), pay, sizeof(pay));
		rstx_sim_advance_to(&ether,
				    slot + FRAME_TICKS(sizeof(pay)) + 500);
		e = rx_end_of(h[i]);
		zassert_not_null(e, "RX round did not conclude");
		zassert_equal(e->schedule_rx_end.command_status,
			      RSTX_CORE_SUCCESS);
	}

	tref_sync_status(h[0], RSTX_CORE_ERROR_INVALID_ACTION);
	zassert_equal(tref_sync_status(h[2], RSTX_CORE_SUCCESS), t0);
	zassert_equal(tref_sync_status(h[1], RSTX_CORE_SUCCESS), t0);
}

/* Both schedule limits are readable as constant attributes; the
 * expired capacity is at least 1. */
ZTEST(core_exec, test_capacity_attributes)
{
	rstx_core_conf_value_t v;

	v = config_get_ok(RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY);
	zassert_equal(v, CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY);

	v = config_get_ok(RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY);
	zassert_equal(v, CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY);
	zassert_true(v >= 1, "coreExpiredScheduleCapacity must be >= 1");
}

/*
 * A timeframe start counts against coreUpcomingScheduleCapacity until
 * it has run to completion - a later timeframe scheduled and its own
 * interval ended - and not a moment longer. Scheduled ahead of time,
 * skip-only timeframes hold their markers: the capacity's worth of them
 * fills the set, and the skip that would fill the last is refused for
 * capacity as the snapshot requires of a skip at the limit. Once the
 * clock has passed them, the next intake retires every superseded
 * marker whose interval has ended, and twice the capacity of
 * consecutive skip-only timeframes schedules cleanly when the client
 * paces itself, with the schedule fully operational afterwards: a real
 * action in the next timeframe airs at its TUC position on the advanced
 * grid.
 */
ZTEST(core_exec, test_skip_only_timeframes_release_capacity)
{
	rstx_system_instant_t t0;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[1] = { 0x7c };
	const int cap = CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY;
	const int frames = 2 * cap;

	set_tu();
	t0 = set_tref_in(400);

	/* Ahead of time every marker stands, so the set fills at the
	 * capacity's worth of timeframes. */
	for (int i = 0; i < cap; i++) {
		schedule_tf_ok(1, t0 + i);
		if (i + 1 < cap) {
			schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
		}
	}
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	/* The clock passes all but the current timeframe: the next intake
	 * retires the superseded markers whose intervals have ended, and
	 * the refused skip is accepted. */
	rstx_sim_advance_to(&ether,
			    sys2rad(t0) + (uint64_t)(cap - 1) * TU_TICKS);
	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);

	/* Paced by the clock, the second half schedules cleanly: each
	 * opening finds the timeframe before last ended, and the one
	 * before it is superseded by the opening itself. */
	for (int i = cap; i < frames; i++) {
		rstx_sim_advance_to(&ether,
				    sys2rad(t0) + (uint64_t)(i - 1) * TU_TICKS);
		schedule_tf_ok(1, t0 + i);
		schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
	}

	/* A real action in the next timeframe airs at its TUC position
	 * on the advanced grid. */
	schedule_tf_ok(8, t0 + frames);
	p = pkt_with(pay, sizeof(pay));
	h = schedule_tx_ok(4, p);
	t_pta = sys2rad(t0) + (uint64_t)frames * TU_TICKS;

	b_make_buffer();
	b_listen(t_pta, GUARD);
	rstx_sim_advance_to(&ether, t_pta + FRAME_TICKS(sizeof(pay)) + 500);

	zassert_not_null(tx_end_of(h));
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "TX after skip-only timeframes at wrong instant");
	b_check_psdu(pay, sizeof(pay), 0);
}

/*
 * A timeframe start's marker has run to completion once a later
 * timeframe has been scheduled AND its own interval has ended, and it
 * counts until both hold. Three short skip-only timeframes are
 * superseded by a long one holding the rest of the capacity in queued
 * actions: one tick before the first short timeframe's end the set is
 * full and a request is refused; at its end the next intake retires
 * that marker alone and the same request is accepted, every queued
 * action still ahead of the radio.
 */
ZTEST(core_exec, test_a_superseded_marker_counts_until_its_timeframe_ends)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[4];
	static const uint8_t pay[1] = { 0x5a };

	set_tu();
	t0 = set_tref_in(100);

	/* Entries: TF(1) TF(1) TF(1) TF(100) TX TX TX TX = 8. */
	for (int i = 0; i < 3; i++) {
		schedule_tf_ok(1, t0 + i);
		schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
	}
	schedule_tf_ok(100, t0 + 3);
	for (int i = 0; i < 4; i++) {
		p[i] = pkt_with(pay, sizeof(pay));
		(void)schedule_tx_ok(1, p[i]);
	}
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	/* One tick before the first timeframe's interval ends. */
	rstx_sim_advance_to(&ether, sys2rad(t0) + TU_TICKS - 1);
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	/* At its end, the marker has run to completion. */
	rstx_sim_advance_to(&ether, sys2rad(t0) + TU_TICKS);
	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		      "an action concluded before its slot came");
}

/*
 * An intake at which the RAL refuses the wake Core issues for its read
 * retires nothing, and the request is judged against the entries that
 * stand. Five transmissions run and conclude in one timeframe behind
 * two superseded skip-only ones, every interval ends, and no intake
 * happens in between, so all eight entries still stand. With the RAL
 * asleep and refusing the wake a skip is refused for capacity; with the
 * wake answered, the next intake wakes it, retires the lot and accepts
 * the same skip.
 */
ZTEST(core_exec, test_an_intake_whose_wake_is_refused_retires_nothing)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[5];
	rstx_core_handle_t h[5];
	static const uint8_t pay[1] = { 0x5b };

	set_tu();
	t0 = set_tref_in(100);

	/* Entries: TF(1) TF(1) TF(100) TX TX TX TX TX = 8, the
	 * transmissions seven TU apart so that each clears its
	 * predecessor's frame and the port's scheduling lead behind it,
	 * and really runs. */
	for (int i = 0; i < 2; i++) {
		schedule_tf_ok(1, t0 + i);
		schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
	}
	schedule_tf_ok(100, t0 + 2);
	for (int i = 0; i < 5; i++) {
		p[i] = pkt_with(pay, sizeof(pay));
		h[i] = schedule_tx_ok(7, p[i]);
	}
	rstx_sim_advance_to(&ether, sys2rad(t0) + 40 * TU_TICKS);
	for (int i = 0; i < 5; i++) {
		zassert_not_null(tx_end_of(h[i]), "transmission %d never ended", i);
		zassert_equal(tx_end_ok(h[i])->schedule_tx_end.command_status,
			      RSTX_CORE_SUCCESS,
			      "transmission %d did not run: status %d", i,
			      (int)tx_end_ok(h[i])->schedule_tx_end.command_status);
	}

	zassert_ok(rstx_ral_state_sleep(&ral_a), "ral sleep from IDLE");
	rstx_sim_node_set_fail_wakes(&node_a, RSTX_SIM_FAIL_ARMS_ALWAYS);
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);

	rstx_sim_node_set_fail_wakes(&node_a, 0);
	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
	zassert_true(node_a.radio_awake, "the intake did not wake the RAL");
}

/* The commit rule at the intake that enforces it: a CorePacket bound to
 * a pending action is committed and in use, so a second schedule
 * command on the same packet is REJECTED (accepting it would let Core
 * itself rewrite the committed PSDU header, or hand the same octets to
 * a concurrent reception). The packet is schedulable again once the
 * first lifecycle closes, which is the half that says the refusal is a
 * lifetime rule rather than a one-way retirement. */
ZTEST(core_exec, test_schedule_rejects_packet_in_use)
{
	rstx_system_instant_t t0;
	uint64_t t0r;
	struct rstx_core_packet *p;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[2] = { 0xc1, 0xc2 };
	static const uint8_t pay2[1] = { 0x33 };

	set_tu();
	t0 = set_tref_in(100);
	t0r = sys2rad(t0);

	schedule_tf_ok(64, t0);
	p = pkt_with(pay, sizeof(pay));
	h1 = schedule_tx_ok(8, p); /* commits p, freezes header TUC 0 */

	/* Same CorePacket while the TX is pending: REJECTED for both
	 * action kinds. A different packet is accepted. */
	schedule_tx_rejected(8, p);
	schedule_rx_rejected(8, p);
	p2 = pkt_with(pay2, sizeof(pay2));
	h2 = schedule_tx_ok(8, p2);

	/* The committed frame airs with its original header (TUC 0):
	 * the rejected commands modified nothing. */
	b_make_buffer();
	b_listen(t0r, GUARD);
	rstx_sim_advance_to(&ether, t0r + FRAME_TICKS(sizeof(pay)) + 500);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	b_check_psdu(pay, sizeof(pay), 0);

	/* Both lifecycles close; the commit is released and the packet
	 * is schedulable again. */
	rstx_sim_advance_to(&ether, t0r + 16 * TU_TICKS +
			    FRAME_TICKS(sizeof(pay2)) + 500);
	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	(void)schedule_tx_ok(8, p);
}

/*
 * A discovery-intent RX slot is bounded at its slot end. With nothing
 * on the ether, exactly one Schedule_Rx End (ERROR_DETECTION_TIMEOUT)
 * arrives no later than the slot boundary, and a TX queued in the
 * directly following slot still airs at its own TUC position.
 *
 * That queued TX is the reception half of submitting from inside the
 * terminal event: no caller enters Core between the two commands and
 * the advance that runs them, so the transmission reaches the RAL only
 * if Core submits it from inside the delivery of the reception's
 * terminal event.
 */
ZTEST(core_exec, test_long_rx_bounded_at_slot_end)
{
	rstx_system_instant_t t0;
	uint64_t slot_end;
	struct rstx_core_packet *p;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h;
	rstx_core_handle_t h2;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *rx;
	static const uint8_t pay[1] = { 0x21 };

	set_tu();
	t0 = set_tref_in(100);
	slot_end = sys2rad(t0) + 350 * TU_TICKS;

	schedule_tf_ok(400, t0);
	p = pkt_create();
	h = schedule_rx_discovery_ok(350, p);
	p2 = pkt_with(pay, sizeof(pay));
	h2 = schedule_tx_ok(50, p2); /* TUC 350, right after the RX slot */

	b_make_buffer();
	b_listen(slot_end, GUARD);

	/* Silent ether: the RX concludes by the slot boundary. */
	rstx_sim_advance_to(&ether, slot_end);
	e = rx_end_of(h);
	zassert_not_null(e, "empty long RX slot not bounded at slot end");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 1);

	/* The following slot is unaffected. */
	rstx_sim_advance_to(&ether, slot_end + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, slot_end,
		      "slot after a bounded RX slot lost its TUC position");
	b_check_psdu(pay, sizeof(pay), 350);
}

/*
 * What consecutive discovery windows leave uncovered between them,
 * read as a number rather than through its consequence.
 *
 * The stretch is the quantity a repeating layer above steps its grid
 * by, and it is not the tail the window's late edge leaves at the end
 * of the slot. The window opens `coreRxGuard` before an expected PTA
 * that sits `coreTxOffset` past the slot's own start, so the guard
 * covers part of what the tail leaves and the offset uncovers the head
 * of the next slot - the two cancel only on a platform whose offset is
 * zero, which is the default here and is what makes an absolute figure
 * worth asserting. Both cases are checked in one platform's terms:
 * with no offset the stretch is what the window holds past its late
 * edge plus the schedule lead, and with an offset past the guard and
 * the lead it is the offset plus that hold, less the guard.
 *
 * Asserted against the terms rather than against a literal, because
 * the terms are what the rule is; a literal would pin this platform's
 * arithmetic and say nothing about the rule's shape.
 */
ZTEST(core_exec, test_the_discovery_stretch_carries_the_offset_and_the_guard)
{
	struct rstx_sim_config cfg;
	uint64_t detect;
	uint64_t lead;
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	uint64_t off;

	rstx_sim_config_default(&cfg);
	core_exec_setup(&cfg);
	set_tu();
	detect = discovery_hold();
	lead = ether.cfg.min_schedule_lead;

	zassert_equal(rstx_core_scan_blind_ticks(&core, 1024, PKT_CAP),
		      detect + lead,
		      "a platform with no on-air lead leaves %llu uncovered",
		      (unsigned long long)rstx_core_scan_blind_ticks(&core,
								     1024, PKT_CAP));

	/* A PHY with a sync header, and an offset that covers it: the
	 * window's late edge is capped so its own empty conclusion
	 * stays inside the slot, and the head of every slot is uncovered
	 * by as much as the offset exceeds the guard. */
	rstx_sim_config_default(&cfg);
	cfg.pta_air_lead = 6u * TU_TICKS;
	core_exec_setup(&cfg);
	set_tu();
	off = (uint64_t)rstx_core_tx_offset_floor_tu(&core) * TU_TICKS;
	zassert_true(off > guard + lead,
		     "the lead did not take the offset past the cap: %llu",
		     (unsigned long long)off);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET,
					(uint32_t)(off / TU_TICKS)),
		   "the offset floor was refused");
	zassert_equal(rstx_core_scan_blind_ticks(&core, 1024, PKT_CAP),
		      off + detect - guard,
		      "an offset past the guard left %llu uncovered rather "
		      "than %llu",
		      (unsigned long long)rstx_core_scan_blind_ticks(&core,
								     1024, PKT_CAP),
		      (unsigned long long)(off + detect - guard));
}

/*
 * At or under the bound at which the whole-slot form becomes the wider
 * one, a discovery slot keeps the guarded window, and the stretch is
 * answered from it - one guard to each side of the expected PTA, so the
 * slot less two guards, and nothing where the slot holds no more than
 * that. The drift term a confirmed instance adds to both edges is per
 * action and not in it; this instance has confirmed nothing, so its
 * windows are exactly the guarded width.
 *
 * The test runs on a 480-tick TU, where 8 TU is 3840: the query answers
 * 2240, and four such slots run back to back on a silent ether, each
 * concluding with a detection timeout, which is the repetition the
 * figure describes. 7 TU is answered from the same arithmetic, and a
 * duration of no more than two guards is answered zero. The whole-slot
 * form takes over one TU past the bound, which is what the window holds
 * past its late edge plus two guards and the lead.
 */
ZTEST(core_exec, test_a_short_discovery_stretch_is_the_slot_less_two_guards)
{
	const uint32_t tu = 480u;
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	uint64_t bound;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[4];
	rstx_core_handle_t h[4];

	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TU_SIZE, tu));
	zassert_true(8u * tu > 2u * guard, "8 TU must leave a stretch");
	bound = discovery_hold() + 2u * guard + ether.cfg.min_schedule_lead;

	zassert_equal(rstx_core_scan_blind_ticks(&core, 8, PKT_CAP),
		      8u * tu - 2u * guard,
		      "a guarded window left %llu uncovered rather than the "
		      "slot less two guards",
		      (unsigned long long)rstx_core_scan_blind_ticks(&core, 8,
								     PKT_CAP));
	zassert_equal(rstx_core_scan_blind_ticks(&core, 7, PKT_CAP),
		      7u * tu - 2u * guard,
		      "a shorter duration is not answered from the same "
		      "arithmetic");
	zassert_equal(rstx_core_scan_blind_ticks(&core,
						 (uint32_t)(2u * guard / tu),
						 PKT_CAP),
		      0u, "a slot no longer than two guards leaves nothing");

	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	for (int i = 0; i < 4; i++) {
		p[i] = pkt_create();
		h[i] = schedule_rx_discovery_ok(8, p[i]);
	}
	rstx_sim_advance_to(&ether, sys2rad(t0) + 6u * 8u * tu);
	for (int i = 0; i < 4; i++) {
		const struct rstx_core_event *e = rx_end_of(h[i]);

		zassert_not_null(e, "window %d did not conclude", i);
		zassert_equal(e->schedule_rx_end.command_status,
			      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
			      "window %d of a silent run ended %d", i,
			      (int)e->schedule_rx_end.command_status);
	}
	/* At the bound the guarded form still answers; one TU over it the
	 * whole-slot form takes over, and its figure is the one it leaves. */
	zassert_equal(rstx_core_scan_blind_ticks(&core,
						 (uint32_t)(bound / tu), PKT_CAP),
		      (bound / tu) * tu - 2u * guard,
		      "the whole-slot form took over at or under the bound");
	zassert_equal(rstx_core_scan_blind_ticks(&core,
						 (uint32_t)(bound / tu + 1u),
						 PKT_CAP),
		      discovery_hold() + ether.cfg.min_schedule_lead,
		      "the whole-slot form did not take over past the bound");
}

/*
 * The tail of a whole-slot discovery window is derived from the platform
 * port, not configured, so where an empty slot concludes does not depend
 * on the platform's detection interval at all where that interval is
 * what the window holds past its late edge: the deadline is
 * rx_max_at + that interval and the tail subtracts it again, leaving
 * slot_end - (guard + min_schedule_lead + margin). This runs on a
 * platform whose interval is four times the default and whose
 * CorePackets are created for frames short enough that the interval
 * decides the hold, where a hand-set tail lets the slot overrun its
 * boundary by three intervals - silently, since the only symptom is a
 * discovery window concluding past the slot it was supposed to bound.
 */
ZTEST(core_exec, test_scan_tail_follows_the_platform_detection_interval)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	uint64_t slot_end;
	uint64_t deadline;
	struct rstx_core_packet *p;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h;
	rstx_core_handle_t h2;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x22 };

	rstx_sim_config_default(&cfg);
	cfg.detect_interval *= 4;
	cfg.phy_max_psdu_length = 40u;
	core_exec_setup(&cfg);
	zassert_equal(discovery_hold_for(4u), cfg.detect_interval,
		      "the largest frame, not the interval, decides the hold");

	set_tu();
	t0 = set_tref_in(100);
	slot_end = sys2rad(t0) + 350 * TU_TICKS;
	/* Independent of cfg.detect_interval: the window ends one tail
	 * before the slot, the deadline follows one interval later. */
	deadline = slot_end - (CONFIG_READYSTX_CORE_RX_GUARD_TICKS +
			       ether.cfg.min_schedule_lead);

	schedule_tf_ok(400, t0);
	p = pkt_create_cap(4u);
	h = schedule_rx_discovery_ok(350, p);
	p2 = pkt_create_cap(4u);
	memcpy(p2->data, pay, sizeof(pay));
	p2->data_len = sizeof(pay);
	h2 = schedule_tx_ok(50, p2); /* TUC 350, right after the RX slot */

	b_make_buffer();
	b_listen(slot_end, GUARD);

	rstx_sim_advance_to(&ether, deadline - 1);
	zassert_is_null(rx_end_of(h), "empty long RX concluded early");
	rstx_sim_advance_to(&ether, deadline);
	e = rx_end_of(h);
	zassert_not_null(e, "empty long RX not bounded by the derived tail");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);

	/* The next slot's action still clears the RAL schedule lead and
	 * airs on its own TUC position - the whole point of the tail. */
	rstx_sim_advance_to(&ether, slot_end + FRAME_TICKS(sizeof(pay)) + 500);
	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	b_check_psdu(pay, sizeof(pay), 350);
}

/*
 * The discovery intent does not override the fit bound, and under it a
 * discovery slot keeps the guarded window. The whole-slot form is used
 * only where it is wider than the guarded one, past the scan tail plus
 * the guard (32240 ticks here, on a port whose detection interval of
 * 30000 ticks outlasts the largest frame). At 65 TU (31720), between
 * the tail and the bound, a whole-slot window would exist 280 ticks
 * wide - narrower than the guard the client left in force - so the
 * slot keeps the guarded window, and a frame 600 ticks past the
 * expected PTA, inside the guard and past the narrower edge, is
 * received. 67 TU (32696) is past the bound and gets the whole-slot
 * window, 1256 ticks wide, which takes a frame 840 ticks past its PTA,
 * outside the guard.
 */
ZTEST(core_exec, test_a_discovery_slot_at_or_under_its_bound_keeps_the_guarded_window)
{
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	uint64_t s0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	uint64_t tail;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x7e };

	/* A port whose detection interval outlasts the largest frame, so
	 * what a discovery window holds past its edge is that interval and
	 * the bound below is the tail plus the guard. */
	rstx_sim_config_default(&cfg);
	cfg.detect_interval = 30000u;
	core_exec_setup(&cfg);
	zassert_equal(discovery_hold(), ether.cfg.detect_interval,
		      "the largest frame, not the interval, decides the hold");
	set_tu();
	tail = ether.cfg.detect_interval + guard + ether.cfg.min_schedule_lead;
	zassert_true(65u * TU_TICKS > tail &&
		     65u * TU_TICKS <= tail + guard &&
		     65u * TU_TICKS - tail < 600u && 600u < guard &&
		     67u * TU_TICKS > tail + guard &&
		     67u * TU_TICKS - tail > 840u && 840u > guard,
		     "65 TU must sit between the tail and the bound with a "
		     "whole-slot window narrower than 600 ticks, and 67 TU past "
		     "the bound with one wider than 840, past the guard");
	t0 = set_tref_in(100);
	s0 = sys2rad(t0);
	schedule_tf_ok(256, t0);
	p = pkt_create();
	b_make_buffer();

	h = schedule_rx_discovery_ok(65, p);
	b_send(s0 + 600u, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, s0 + 65u * TU_TICKS);
	e = rx_end_of(h);
	zassert_not_null(e, "the 65 TU discovery slot did not conclude");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a frame inside the guard was not received at 65 TU "
		      "(%d)", (int)e->schedule_rx_end.command_status);

	schedule_skip_status(8, false, RSTX_CORE_SUCCESS);
	h = schedule_rx_discovery_ok(67, p);
	b_send(s0 + 73u * TU_TICKS + 840u, 73, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, s0 + 140u * TU_TICKS);
	e = rx_end_of(h);
	zassert_not_null(e, "the 67 TU discovery slot did not conclude");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a frame past the guard was not received at 67 TU (%d)",
		      (int)e->schedule_rx_end.command_status);
}

/*
 * Both edges of a discovery window hang off the expected PTA, which
 * `coreTxOffset` displaces from the slot start, so the offset carries
 * the whole window into the slot and an empty window's own conclusion
 * would leave it once the offset passes the part of the tail that is
 * not the platform's detection interval. The latest instant that keeps
 * the conclusion inside caps the window. The cap is not floored at the
 * guarded width, so what this pins is the cap itself, from both sides.
 *
 * On the simulator's own numbers the bound is the next slot's room,
 * 1440 ticks, so 3 TU of offset (1464) is past it and an uncapped
 * window's late edge would sit 24 ticks later. What the cap keeps
 * inside the slot is what the window holds past that edge, the largest
 * frame it can deliver, so an EMPTY window concludes one detection
 * interval after the capped edge: the hold less that interval before
 * the slot's end. The first arm reads the conclusion instant from both
 * sides; the second reads that the capped window still covers the
 * slot it is for, which an over-eager cap would not.
 */
ZTEST(core_exec, test_a_discovery_window_is_capped_at_its_own_slot)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x3a };

	set_tu();
	t0 = set_tref_in(100);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_TX_OFFSET, 3));
	schedule_tf_ok(900, t0);
	p = pkt_create();

	/* Nobody transmits, so the window is empty and its conclusion is
	 * the cap's own instant less what the hold exceeds the interval
	 * by: still open one tick before it, concluded one tick after.
	 * Both sides, because an uncapped window would conclude 24 ticks
	 * later and only the near side would notice. */
	h = schedule_rx_discovery_ok(64, p);
	rstx_sim_advance_to(&ether, sys2rad(t0 + 64) -
			    (discovery_hold() - ether.cfg.detect_interval) - 1);
	zassert_is_null(rx_end_of(h),
			"the discovery window concluded before its cap");
	rstx_sim_advance_to(&ether, sys2rad(t0 + 64) -
			    (discovery_hold() - ether.cfg.detect_interval) + 1);
	e = rx_end_of(h);
	zassert_not_null(e, "the empty discovery window had not concluded at "
			    "its cap");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);

	/* And the capped window still covers the slot it is for: a frame
	 * 700 ticks past the next slot's PTA is received. */
	h = schedule_rx_discovery_ok(64, p);
	b_make_buffer();
	b_send(sys2rad(t0 + 64 + 3) + 700, 3, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0 + 128) + 3000);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a capped discovery window missed its own slot: %d",
		      (int)e->schedule_rx_end.command_status);
}

/*
 * The intent is decisive on the guarded side. A receive slot of any
 * duration scheduled without the discovery intent keeps the guarded
 * window: a frame transmitted inside the slot but outside the guard
 * is not received, and the empty window concludes with
 * ERROR_DETECTION_TIMEOUT rather than dwelling the slot.
 */
ZTEST(core_exec, test_a_long_slot_without_the_intent_stays_guarded)
{
	rstx_system_instant_t t0;
	uint64_t t0r;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x37 };

	set_tu();
	t0 = set_tref_in(100);
	t0r = sys2rad(t0);

	schedule_tf_ok(400, t0);
	p = pkt_create();
	h = schedule_rx_ok(350, p);

	/* Inside the slot, well outside the guard around the PTA: a
	 * whole-slot window would receive this frame (the discovery
	 * tests do), the guarded one must not. */
	b_make_buffer();
	b_send(t0r + 5000, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether,
			    t0r + 5000 + FRAME_TICKS(sizeof(pay)) + 2000);

	e = rx_end_of(h);
	zassert_not_null(e, "guarded window did not conclude");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "a slot without the intent received off the guard");
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_RX_END), 1);
}

/*
 * The intent is decisive on the discovery side too, whatever the
 * slot's duration. A short receive slot scheduled with the discovery
 * intent - clear of the tail-plus-guard fit bound, and far shorter
 * than the slots the protocol scans with - is covered whole: a frame
 * transmitted inside the slot but outside the guard is received, and
 * Tref_Sync works from it.
 */
ZTEST(core_exec, test_a_short_slot_with_the_intent_covers_its_slot)
{
	rstx_system_instant_t t0;
	uint64_t t_tx;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x38 };

	set_tu();
	t0 = set_tref_in(100);
	/* 10 TU into a 64 TU slot: 4880 ticks past the PTA, far outside
	 * the 800-tick guard and inside the slot-minus-tail window. */
	t_tx = sys2rad(t0 + 10);
	zassert_true(64u * TU_TICKS - (discovery_hold() + 800u + 640u) >
		     10u * TU_TICKS, "the frame is past the late edge");

	schedule_tf_ok(400, t0);
	p = pkt_create();
	h = schedule_rx_discovery_ok(64, p);

	b_make_buffer();
	b_send(t_tx, 5, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, t_tx + FRAME_TICKS(sizeof(pay)) + 2000);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a short slot with the intent was not covered whole");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));
	zassert_equal(tref_sync_status(h, RSTX_CORE_SUCCESS), t0 + 10 - 5);
}

/*
 * Every reception is armed into its own CorePacket's PacketBuffer with
 * the same `frame_timeout`, whatever its window: the on-air duration
 * past the PTA of the largest complete on-air PSDU that buffer
 * accepts - the pool slot's 175 octets behind a zero
 * `bufferSpaceMargin`, under the simulator's 255-octet maximum, and the
 * two checksum octets the model airs behind a PSDU that counts none,
 * 177 * 128 = 22656 ticks. The recording port reads both off the arm,
 * for a guarded window and a discovery one.
 *
 * What the value does is read on air: a peer frame of 209 octets sent at
 * the guarded window's PTA is not received complete within that
 * duration of `rx_max_at` - one guard past the PTA on an instance that
 * has confirmed no reference - so the RAL ends the reception at that
 * instant with ERROR_FRAME_TIMEOUT, and Core reports ERROR_RX_FAILED with
 * no CorePacket: the frame arrived and is unusable. Read one tick before
 * and at the instant, since a deadline sized from anything shorter cuts
 * earlier and one sized longer later.
 */
ZTEST(core_exec, test_every_reception_is_armed_with_the_largest_frames_airtime)
{
	struct rstx_sim_config cfg;
	static uint8_t pay[200];
	rstx_system_instant_t t0;
	uint64_t slot0;
	uint64_t air;
	uint64_t cut;
	struct rstx_core_packet *p;
	struct rstx_core_packet *q;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	memset(pay, 0x5a, sizeof(pay));
	rstx_sim_config_default(&cfg);
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;
	zassert_equal(cfg.buffer_space_margin, 0u);
	zassert_true(PKT_ROOM < cfg.phy_max_psdu_length,
		     "the CorePacket, not the PHY, must bound the PSDU");
	air = ((uint64_t)PKT_ROOM + cfg.crc_octets) * cfg.ticks_per_octet;
	zassert_equal(air, 22656u);

	set_tu();
	t0 = set_tref_in(100);
	slot0 = sys2rad(t0);
	cut = slot0 + CONFIG_READYSTX_CORE_RX_GUARD_TICKS + air;
	zassert_true(FRAME_TICKS(sizeof(pay)) > cut - slot0,
		     "the peer frame has to outlast the deadline");
	zassert_true(cut < slot0 + 64u * TU_TICKS,
		     "the deadline has to fall inside the slot");
	schedule_tf_ok(256, t0);
	p = pkt_create();
	q = pkt_create();
	b_make_wide_buffer();

	h = schedule_rx_ok(64, p);
	b_send(slot0, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, slot0 - 1u);
	zassert_equal(recorded_rx_arms, 1u, "the reception was not armed");
	zassert_equal(recorded_rx_frame_timeout, air,
		      "a guarded window armed a frame_timeout of %llu",
		      (unsigned long long)recorded_rx_frame_timeout);
	zassert_equal_ptr(recorded_rx_packet, p->pb,
			  "the reception was armed into another buffer");

	rstx_sim_advance_to(&ether, cut - 1u);
	zassert_is_null(rx_end_of(h), "the reception concluded early");
	rstx_sim_advance_to(&ether, cut);
	e = rx_end_of(h);
	zassert_not_null(e, "the reception did not end at its frame deadline");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a frame cut at its deadline was reported as status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a frame cut at its deadline delivered a CorePacket");
	zassert_equal(p->data_len, 0, "the frame was handed up");

	(void)schedule_rx_discovery_ok(64, q);
	rstx_sim_advance_to(&ether, slot0 + 64u * TU_TICKS + 1u);
	zassert_equal(recorded_rx_arms, 2u, "the discovery slot was not armed");
	zassert_equal(recorded_rx_frame_timeout, air,
		      "a discovery window armed a frame_timeout of %llu",
		      (unsigned long long)recorded_rx_frame_timeout);
	zassert_equal_ptr(recorded_rx_packet, q->pb,
			  "the discovery slot was armed into another buffer");
}

/* Cancelling the executing (FIFO head, submitted at the RAL) TX
 * action aborts the underlying RAL TX operation: Cancel End SUCCESS
 * and Schedule_Tx End CANCELLED - the status the RAL reports for the
 * cancellation, mapped - arrive synchronously, nothing appears on the
 * ether in the former slot, and the freed interval degrades to a skip
 * (the next action keeps its TUC position). */
ZTEST(core_exec, test_cancel_submitted_tx)
{
	rstx_system_instant_t t0;
	uint64_t t0r;
	uint64_t t8;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	const struct rstx_core_event *ce;
	const struct rstx_core_event *te;
	const struct rstx_ral_event *rx;
	static const uint8_t pay1[2] = { 0x44, 0x55 };
	static const uint8_t pay2[2] = { 0x66, 0x77 };
	int base;
	int b_base;

	set_tu();
	t0 = set_tref_in(100);
	t0r = sys2rad(t0);
	t8 = t0r + 8 * TU_TICKS;

	schedule_tf_ok(32, t0);
	p1 = pkt_with(pay1, sizeof(pay1));
	h1 = schedule_tx_ok(8, p1); /* FIFO head: submitted at the RAL */

	b_make_buffer();
	b_listen(t0r, GUARD);

	base = core_evt_cnt;
	zassert_ok(rstx_core_cancel(&core, h1));
	zassert_equal(core_evt_cnt, base + 2,
		      "cancel events must be synchronous");
	ce = evt_from(base, RSTX_CORE_EVT_CANCEL_END);
	zassert_not_null(ce);
	zassert_equal(ce->cancel_end.command_status, RSTX_CORE_SUCCESS);
	te = evt_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(te, "cancelled head TX must emit its end event");
	zassert_equal(te->schedule_tx_end.command_handle, h1);
	zassert_equal(te->schedule_tx_end.command_status, RSTX_CORE_CANCELLED);

	/* The RAL operation was aborted: the former slot stays silent. */
	rstx_sim_advance_to(&ether, t0r + 2600);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status,
		      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
		      "cancelled head-TX slot must stay silent on air");

	/* The RAL is released and the next action keeps TUC 8. */
	p2 = pkt_with(pay2, sizeof(pay2));
	h2 = schedule_tx_ok(8, p2);
	b_base = b_evt_cnt;
	b_listen(t8, GUARD);
	rstx_sim_advance_to(&ether, t8 + FRAME_TICKS(sizeof(pay2)) + 500);
	rx = b_evt_from(b_base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx);
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(rx->rx_schedule_end.t_rx, t8,
		      "slot after a cancelled head TX keeps its TUC position");
	b_check_psdu(pay2, sizeof(pay2), 8);

	zassert_not_null(tx_end_of(h2));
	zassert_equal(tx_end_ok(h2)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_equal(evt_count_from(0, RSTX_CORE_EVT_SCHEDULE_TX_END), 2,
		      "exactly one end event per TX invocation");
}

/* Cancelling a queued (not yet submitted) RX dequeues it locally with
 * Schedule_Rx End CANCELLED; the handle is retained without a TUC, so
 * Tref_Sync on it answers ERROR_NOT_SYNCHRONIZABLE rather than
 * ERROR_INVALID_ACTION. */
ZTEST(core_exec, test_cancel_queued_rx_then_tref_sync)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	const struct rstx_core_event *te;
	int base;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(32, t0);
	p1 = pkt_create();
	p2 = pkt_create();
	h1 = schedule_rx_ok(8, p1); /* head, submitted */
	h2 = schedule_rx_ok(8, p2); /* queued locally */

	base = core_evt_cnt;
	cancel_status(h2, RSTX_CORE_SUCCESS);
	te = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(te, "cancelled queued RX must emit its end event");
	zassert_equal(te->schedule_rx_end.command_handle, h2);
	zassert_equal(te->schedule_rx_end.command_status, RSTX_CORE_CANCELLED);

	tref_sync_status(h2, RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE);

	/* The still-armed head RX is unaffected by the local dequeue. */
	cancel_status(h1, RSTX_CORE_SUCCESS);
}

/*
 * A cancelled queued action leaves the upcoming schedule BEFORE its
 * CANCELLED end event reaches the client. That event is where a
 * timer-free client acts, and what it acts on is the schedule: the
 * ordinary answer to a cancelled reception is to schedule the released
 * CorePacket again, and the commitment that packet carries is exactly
 * the entry being cancelled. Retiring the entry after the callback
 * returns hands the client a schedule in which the action it was just
 * told is over still holds its packet, and the reschedule is REJECTED
 * for a conflict with itself. A search of the recorded stream cannot see
 * the difference - both orders emit the same events - so the assertion
 * is on what the client can do from inside the callback.
 */
ZTEST(core_exec, test_cancel_retires_the_entry_before_its_end_event)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p1;
	struct rstx_core_packet *p2;
	rstx_core_handle_t h1;
	rstx_core_handle_t h2;
	rstx_core_handle_t h3;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x6e };
	int base;

	set_tu();
	t0 = set_tref_in(100);

	schedule_tf_ok(32, t0);
	p1 = pkt_with(pay, sizeof(pay));
	p2 = pkt_create();
	h1 = schedule_tx_ok(8, p1); /* TUC 0, head, submitted at the RAL */
	h2 = schedule_rx_ok(8, p2); /* TUC 8, queued: cancelled locally */

	/* The client reschedules p2 from inside its CANCELLED callback. */
	rearm_pkt = p2;
	rearm_tu = 8;

	base = core_evt_cnt;
	cancel_status(h2, RSTX_CORE_SUCCESS);
	zassert_is_null(rearm_pkt,
			"the cancelled RX never reported CANCELLED");
	zassert_equal(core_evt_cnt - base, 3,
		      "expected the end event, the reschedule and the cancel "
		      "end, got %d events", core_evt_cnt - base);

	e = evt_at(base);
	zassert_equal(e->id, RSTX_CORE_EVT_SCHEDULE_RX_END,
		      "event 0: id %d, expected Schedule_Rx End", e->id);
	zassert_equal(e->schedule_rx_end.command_handle, h2);
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_CANCELLED);

	e = evt_at(base + 1);
	zassert_equal(e->id, RSTX_CORE_EVT_COMMAND_STATUS,
		      "event 1: id %d, expected CommandStatus", e->id);
	zassert_equal(e->command_status.command_id, RSTX_CORE_CMD_SCHEDULE_RX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "the cancelled entry still held its CorePacket when the "
		      "client was told the action had ended");
	h3 = e->command_status.command_handle;
	zassert_not_equal(h3, h2, "the reschedule is a new action");

	/* The action the callback scheduled is a real one: it takes TUC 16
	 * (the cancelled interval stays allocated) and concludes there. */
	rstx_sim_advance_to(&ether, sys2rad(t0 + 24) + 3000);
	zassert_not_null(tx_end_of(h1));
	zassert_equal(tx_end_ok(h1)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS);
	zassert_not_null(rx_end_of(h3), "the rescheduled RX did not conclude");
	zassert_equal(rx_end_ok(h3)->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);
}

/* ------------------------------------------------------------------ */
/* Dispatch ordering and re-entrancy                                   */
/* ------------------------------------------------------------------ */

/*
 * The RAL rejecting `RAL_Rx_Schedule_Command` is one of three
 * antecedents of the same consequent, and this test reaches it. The
 * other two are reached by `test_rx_corruption_maps_to_rx_failed`
 * (`ERROR_FRAME_CORRUPTED`) and by
 * `test_rx_rejection_maps_to_rx_failed`, where the RAL rejects a frame
 * that arrived (`ERROR_FRAME_REJECTED`). A receive whose arm the RAL
 * refuses concludes with `ERROR_RX_FAILED` from inside the schedule
 * call, carrying no CorePacket, and nothing goes on air.
 *
 * The refusal is at the RAL's own intake rather than at a channel
 * write, which is what separates this from the rule about a channel
 * the port refuses: there the receive schedule is never issued at all.
 *
 * This is also the only reception that discriminates the order, which
 * is why the reads below are positional rather than searches by event
 * id. The acceptance and the end arrive from inside one schedule call,
 * so a Core that emitted them the other way round would deliver a
 * Schedule_Rx End for a handle the client has not seen yet - and a
 * search by id finds both events whichever order they came in.
 */
ZTEST(core_exec, test_rx_arm_refused_by_the_ral_fails_the_reception)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int base;
	int ral_base;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_create();

	/* The next arm is refused, so the receive fails at RAL intake. The
	 * count is spent by that one attempt, so nothing needs clearing. */
	rstx_sim_node_set_fail_arms(&node_a, 1);

	base = core_evt_cnt;
	ral_base = a_ral_cnt;
	h = schedule_rx_ok(8, p);

	/* Event 0 is the acceptance the client needs in order to recognize
	 * the action; event 1 is the end the refusal produced from inside
	 * the same call. */
	e = evt_at(base);
	zassert_equal(e->id, RSTX_CORE_EVT_COMMAND_STATUS,
		      "event 0: id %d, expected CommandStatus", e->id);
	zassert_equal(e->command_status.command_id, RSTX_CORE_CMD_SCHEDULE_RX);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	zassert_equal(e->command_status.command_handle, h);

	e = evt_at(base + 1);
	zassert_equal(e->id, RSTX_CORE_EVT_SCHEDULE_RX_END,
		      "event 1: id %d, expected Schedule_Rx End", e->id);
	zassert_equal(e->schedule_rx_end.command_handle, h);
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a receive the RAL refused was reported as status %d",
		      (int)e->schedule_rx_end.command_status);
	/* No CorePacket outside SUCCESS. */
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a refused reception delivered a CorePacket");

	/* The receive schedule was ISSUED and refused, which is what makes
	 * this the refused schedule, not the refused channel write: the
	 * RAL answered it with a rejected CommandStatus, and no reception
	 * ever ran. Asserting only that nothing concluded would pass on a
	 * Core that never issued the command at all. */
	zassert_true(a_ral_find(ral_base, RSTX_RAL_EVT_COMMAND_STATUS) >= 0,
		     "the receive schedule never reached the RAL");
	zassert_equal(a_ral_find(ral_base, RSTX_RAL_EVT_RX_SCHEDULE_END), -1,
		      "a refused arm still concluded a reception");
}

/*
 * The RAL rejecting a submission fails the action, a transmission
 * with ERROR_TX_FAILED and a reception with ERROR_RX_FAILED. The port
 * refuses every arm, which the RAL turns into a rejection at its
 * intake, so a schedule on such a RAL fails action by action rather
 * than stalling silently.
 */
ZTEST(core_exec, test_a_ral_rejecting_the_submissions_fails_the_actions)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *ptx;
	struct rstx_core_packet *prx;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int ral_base;
	static const uint8_t pay[1] = { 0x42 };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	ptx = pkt_with(pay, sizeof(pay));
	prx = pkt_create();

	rstx_sim_node_set_fail_arms(&node_a, RSTX_SIM_FAIL_ARMS_ALWAYS);
	ral_base = a_ral_cnt;

	h = schedule_tx_ok(4, ptx);
	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx End");
	zassert_equal(e->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED,
		      "a transmit the RAL rejected reported %d",
		      (int)e->schedule_tx_end.command_status);

	h = schedule_rx_ok(8, prx);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx End");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a receive the RAL rejected reported %d",
		      (int)e->schedule_rx_end.command_status);
	/* No CorePacket outside SUCCESS. */
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a failed reception delivered a CorePacket");

	/* Both submissions were ISSUED and refused at the RAL's intake -
	 * asserting only the conclusions would pass on a Core that held
	 * the submissions back and stalled. Nothing was ever armed. */
	zassert_true(a_ral_find(ral_base, RSTX_RAL_EVT_COMMAND_STATUS) >= 0,
		     "no submission reached the RAL");
	zassert_equal(a_ral_find(ral_base, RSTX_RAL_EVT_TX_SCHEDULE_END), -1,
		      "a rejected transmission still concluded");
	zassert_equal(a_ral_find(ral_base, RSTX_RAL_EVT_RX_SCHEDULE_END), -1,
		      "a rejected reception still concluded");
}

/*
 * An accepted action is reported to the client before its own terminal event,
 * so a client always learns the handle it must use to recognize (or cancel)
 * the action before anything can be said about the action itself. The two
 * orders differ in exactly one case: an action the RAL refuses at intake ends
 * from inside the very schedule call that accepted it, and reporting the
 * acceptance afterwards would deliver a Schedule_Tx End for a handle the
 * client has not seen yet. The assertion is positional; a search by event id
 * passes on either order.
 */
ZTEST(core_exec, test_command_status_precedes_the_end_event)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[1] = { 0x3c };
	int base;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(16, t0);
	p = pkt_with(pay, sizeof(pay));

	/* The next arm is refused, so the action fails at RAL intake. */
	rstx_sim_node_set_fail_arms(&node_a, 1);

	base = core_evt_cnt;
	h = schedule_tx_ok(8, p);

	zassert_equal(core_evt_cnt - base, 2,
		      "expected the acceptance and the end event, got %d events",
		      core_evt_cnt - base);

	e = evt_at(base);
	zassert_equal(e->id, RSTX_CORE_EVT_COMMAND_STATUS,
		      "event 0: id %d, expected CommandStatus", e->id);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED);
	zassert_equal(e->command_status.command_handle, h);

	e = evt_at(base + 1);
	zassert_equal(e->id, RSTX_CORE_EVT_SCHEDULE_TX_END,
		      "event 1: id %d, expected Schedule_Tx End", e->id);
	zassert_equal(e->schedule_tx_end.command_handle, h);
	zassert_equal(e->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED);
}

/*
 * The dispatch loop does not re-enter itself. A client is entitled to
 * schedule from inside an event callback, and a client that answers
 * every failed transmission with another one is the ordinary retry a
 * timer-free Core requires: its only wake-up is the end event of an
 * action it committed, so a node that stops re-scheduling goes deaf.
 * Each such intake would nest one more dispatch inside the callback of
 * the previous one, and the recursion is bounded only by how long the
 * client keeps retrying - a stack overflow, not a wrong event.
 *
 * The event surface cannot express it: a nested dispatch submits the
 * entry the outer loop would have submitted and the outer loop then
 * finds nothing left, so both shapes emit the same sequence. That is
 * why this test asserts both halves - the depth counter
 * (CONFIG_READYSTX_CORE_DISPATCH_DIAG), which is the property, and the
 * event sequence, which says why a counter had to exist at all.
 *
 * A refused submission's entry counts until its TU interval has ended,
 * so the attempts fill the set to its capacity beside the timeframe's
 * marker: one request more is refused for capacity, and once the
 * attempts' intervals have ended the next intake retires them and
 * accepts it.
 */
ZTEST(core_exec, test_dispatch_does_not_reenter)
{
	const int attempts = CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY - 1;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0); /* budget for the one-TU attempts */
	p = pkt_create();

	/* Every arm is refused, so every attempt fails at RAL intake and
	 * the callback answers it with the next one. The first attempt is
	 * the call below; the callback makes the rest. */
	rstx_sim_node_set_fail_arms(&node_a, RSTX_SIM_FAIL_ARMS_ALWAYS);
	reentry_pkt = p;
	reentry_budget = attempts - 1;

	base = core_evt_cnt;
	(void)rstx_core_schedule_tx(&core, 1, p, NULL);

	zassert_equal(reentry_budget, 0,
		      "the callback stopped retrying after %d attempts",
		      attempts - 1 - reentry_budget);
	zassert_equal(core.dispatch_depth_max, 1,
		      "dispatch re-entered itself: depth reached %u",
		      (unsigned int)core.dispatch_depth_max);

	/* The same events the recursion would have produced: one
	 * acceptance and one terminal event per attempt, in that order. */
	zassert_equal(core_evt_cnt - base, 2 * attempts,
		      "expected %d events, got %d", 2 * attempts,
		      core_evt_cnt - base);
	for (int i = 0; i < attempts; i++) {
		const struct rstx_core_event *cse = evt_at(base + 2 * i);
		const struct rstx_core_event *end = evt_at(base + 2 * i + 1);

		zassert_equal(cse->id, RSTX_CORE_EVT_COMMAND_STATUS,
			      "attempt %d: event id %d, expected CommandStatus",
			      i, cse->id);
		zassert_equal(cse->command_status.command_status,
			      RSTX_CORE_ACCEPTED, "attempt %d not accepted", i);
		zassert_equal(end->id, RSTX_CORE_EVT_SCHEDULE_TX_END,
			      "attempt %d: event id %d, expected Schedule_Tx End",
			      i, end->id);
		zassert_equal(end->schedule_tx_end.command_handle,
			      cse->command_status.command_handle,
			      "attempt %d: end event on a foreign handle", i);
		zassert_equal(end->schedule_tx_end.command_status,
			      RSTX_CORE_ERROR_TX_FAILED,
			      "attempt %d did not fail at RAL intake", i);
	}

	/* The refused entries still count: their intervals have not
	 * ended. Once they have, the next intake retires them. */
	schedule_skip_status(1, false, RSTX_CORE_ERROR_SCHEDULE_FULL);
	rstx_sim_advance_to(&ether, sys2rad(t0) + (uint64_t)(attempts + 1) *
					    TU_TICKS);
	schedule_skip_status(1, false, RSTX_CORE_SUCCESS);
}

/*
 * Core computes with the RAL quantities the Configuration Service
 * answered when Core was initialised, and not with the port descriptor
 * fields that RAL serves them from. Each quantity is answered with a
 * value its descriptor field does not carry, one at a time so that
 * answer is the only thing that moved (setup_with_answer), and what is
 * asserted is where Core's own public answers and refusals land:
 *
 * - `phyPtaLead` answered 900 ticks where the descriptor declares
 *   none: the `coreTxOffset` floor is two TU at the 488 tick TU, and
 *   an action at the default offset is refused;
 * - `phyDetectionInterval` answered at sixteen times the descriptor's,
 *   long enough to be what a discovery window holds past its late edge,
 *   and `radioSchedulingLead` at twice it: the stretch a discovery
 *   slot past the whole-slot bound leaves uncovered
 *   (rstx_core_scan_blind_ticks()) is that hold plus the scheduling
 *   lead;
 * - `phyMaxPacketSize` answered 100 where the descriptor declares 255:
 *   the largest `max_data_len` a create accepts is the answered maximum
 *   less the largest header;
 * - `radioTimeCounterWidth` answered 24 over a descriptor of 64: the
 *   widest `coreRxGuard` a Set accepts is a quarter of that counter;
 * - `radioWakeupTime` answered 2000 ticks where the descriptor declares
 *   none: the wake after a slept skip comes that much earlier, rounded
 *   to the system tick it falls in;
 * - `fcsLength` answered 2 where the descriptor declares none: Core
 *   declares a transmission's partition at `psdu_length = H + data_len +
 *   2` with the regions two octets short of it, which the RAL, counting
 *   the descriptor's 0, refuses, so the transmission concludes
 *   ERROR_TX_FAILED behind its ACCEPTED status where the same
 *   transmission on the default platform concludes SUCCESS.
 *
 * Each figure is held against the default platform first, which the
 * fixture initialised Core over, so an answer Core ignored cannot pass
 * by agreeing with the default.
 */
ZTEST(core_exec, test_core_computes_with_what_the_configuration_service_answers)
{
	const uint32_t slot_tu = 64u;
	const rstx_core_conf_value_t quarter_of_24 =
		(rstx_core_conf_value_t)1 << 22;
	struct rstx_sim_config def;
	rstx_system_instant_t t0, w;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *wk;
	int base;
	static const uint8_t wake_pay[1] = { 0x90 };

	rstx_sim_config_default(&def);

	/* The default platform. */
	set_tu();
	zassert_equal(def.pta_air_lead, 0u,
		      "the default platform has a lead, so the floor below "
		      "cannot tell the answer from the descriptor");
	zassert_equal(rstx_core_tx_offset_floor_tu(&core), 0u);
	zassert_equal(rstx_core_scan_blind_ticks(&core, slot_tu, PKT_CAP),
		      discovery_hold() + def.min_schedule_lead,
		      "the default platform's uncovered stretch");
	zassert_equal(def.tick_counter_width, 64u);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_RX_GUARD,
					quarter_of_24 + 1u),
		   "a 64-bit counter admits a guard past a 24-bit one's");
	zassert_equal(def.wake_latency, 0u,
		      "the default platform's wake costs time, so the wake "
		      "below cannot tell the answer from the descriptor");
	zassert_equal(def.psdu_fcs_octets, 0u,
		      "the default platform's PSDU carries a sequence, so the "
		      "declaration below cannot tell the answer from the "
		      "descriptor");
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_with(wake_pay, sizeof(wake_pay));
	h = schedule_tx_ok(4, p);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 8u * TU_TICKS);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS,
		      "the default platform's transmission did not succeed");

	/* `phyPtaLead`. */
	setup_with_answer(RSTX_RAL_ATTR_PHY_PTA_LEAD, 900u);
	set_tu();
	zassert_equal(rstx_core_tx_offset_floor_tu(&core), 2u,
		      "the floor is not the answered lead's");
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_create();
	schedule_tx_rejected(32, p);

	/* `phyDetectionInterval`. */
	setup_with_answer(RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
			  16u * def.detect_interval);
	set_tu();
	zassert_true(16ull * def.detect_interval > discovery_hold(),
		     "the answered interval does not decide the hold");
	zassert_equal(rstx_core_scan_blind_ticks(&core, slot_tu, PKT_CAP),
		      16ull * def.detect_interval + def.min_schedule_lead,
		      "the stretch is not the answered interval's");

	/* `phyMaxPacketSize`, which bounds `max_data_len`: the
	 * descriptor's maximum admits a capacity the answer does not. */
	setup_with_answer(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 100u);
	zassert_true(def.phy_max_psdu_length > 100u);
	base = core_evt_cnt;
	zassert_true(rstx_core_packet_create(&core,
					     100u - RSTX_CORE_HDR_SIZE_MAX +
					     1u) < 0,
		     "the capacity's bound is not the answered maximum's");
	zassert_equal(evt_from(base, RSTX_CORE_EVT_PACKET_CREATE_END)
			      ->packet_create_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE);
	(void)pkt_create_cap(100u - RSTX_CORE_HDR_SIZE_MAX);

	/* `radioSchedulingLead`. */
	setup_with_answer(RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
			  2u * def.min_schedule_lead);
	set_tu();
	zassert_equal(rstx_core_scan_blind_ticks(&core, slot_tu, PKT_CAP),
		      discovery_hold() + 2ull * def.min_schedule_lead,
		      "the stretch is not the answered lead's");

	/* `radioTimeCounterWidth`. */
	setup_with_answer(RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH, 24u);
	base = core_evt_cnt;
	zassert_true(rstx_core_config_set(&core, RSTX_CORE_ATTR_RX_GUARD,
					  quarter_of_24 + 1u) < 0,
		     "the guard's range is not the answered counter's");
	zassert_equal(evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END)
			      ->config_set_end.command_status,
		      RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_RX_GUARD,
					quarter_of_24));

	/* `radioWakeupTime`. */
	setup_with_answer(RSTX_RAL_ATTR_RADIO_WAKEUP_TIME, 2000u);
	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	schedule_skip_status(16, true, RSTX_CORE_SUCCESS);
	p = pkt_with(wake_pay, sizeof(wake_pay));
	h = schedule_tx_ok(4, p);
	w = t0 + 16 - (rstx_system_instant_t)
		((rstx_ral_tx_schedule_lead(&ral_a) + 2000u +
		  def.min_schedule_lead + def.radio_ticks_per_system_tick - 1u) /
		 def.radio_ticks_per_system_tick);
	rstx_sim_advance_to(&ether, sys2rad(t0 + 16));
	wk = evt_from(0, RSTX_CORE_EVT_WAKEUP);
	zassert_not_null(wk, "the permitted skip was not slept");
	zassert_equal(wk->wakeup.command_handle, h);
	zassert_equal(core_evt_tick[wk - core_evts], sys2rad(w),
		      "woken at tick %llu, not at the answered wake time's %llu",
		      (unsigned long long)core_evt_tick[wk - core_evts],
		      (unsigned long long)sys2rad(w));

	/* `fcsLength`. */
	setup_with_answer(RSTX_RAL_ATTR_FCS_LENGTH, 2u);
	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_with(wake_pay, sizeof(wake_pay));
	base = core_evt_cnt;
	h = schedule_tx_ok(4, p);
	zassert_equal(tx_end_ok(h)->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED,
		      "the declaration did not count the answered sequence");
	zassert_true(evt_from(base, RSTX_CORE_EVT_COMMAND_STATUS) <
		     tx_end_of(h), "the failure did not follow ACCEPTED");
}

/* ------------------------------------------------------------------ */
/* The binding's synchrony rule, over the whole command surface        */
/* ------------------------------------------------------------------ */

/* How the binding's synchrony rule classifies each event this Core emits. */
enum core_end_kind {
	CORE_END_SYNC,	/**< emitted before the command function returns */
	CORE_END_RADIO,	/**< the conclusion of a radio operation, not of a call */
	CORE_NOT_AN_END,/**< not a command's terminal event */
};

/*
 * The switch is exhaustive and carries no `default` on purpose. A
 * command added to Core with an end event brings a new
 * `enum rstx_core_event_id` with it, and -Wswitch then stops this file
 * compiling - which every readystx gate reads as a build failure -
 * rather than letting the new command slip past the sweep below
 * unclassified and untested. That is what holds the ordinary edit to
 * the synchrony rule. A command added with no end event at all brings
 * no new event id, so this switch stays exhaustive and nothing here
 * fires.
 */
static enum core_end_kind core_end_kind_of(enum rstx_core_event_id id)
{
	switch (id) {
	case RSTX_CORE_EVT_COMMAND_STATUS:
	case RSTX_CORE_EVT_WAKEUP:
		return CORE_NOT_AN_END;
	case RSTX_CORE_EVT_SCHEDULE_TX_END:
	case RSTX_CORE_EVT_SCHEDULE_RX_END:
		return CORE_END_RADIO;
	case RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END:
	case RSTX_CORE_EVT_SCHEDULE_SKIP_END:
	case RSTX_CORE_EVT_CANCEL_END:
	case RSTX_CORE_EVT_TREF_SET_END:
	case RSTX_CORE_EVT_TREF_GET_END:
	case RSTX_CORE_EVT_TREF_SYNC_END:
	case RSTX_CORE_EVT_CONFIG_SET_END:
	case RSTX_CORE_EVT_CONFIG_GET_END:
	case RSTX_CORE_EVT_PACKET_CREATE_END:
	case RSTX_CORE_EVT_PACKET_DELETE_END:
		return CORE_END_SYNC;
	}

	zassert_true(false, "event id %d is in no synchrony class", (int)id);
	return CORE_NOT_AN_END;
}

/*
 * Exactly one end event of the expected id, emitted before the command
 * function returned. Read at the instant the call returns; no virtual
 * time is advanced anywhere in the test below, so an event that is
 * here is one the command function emitted itself.
 */
#define EXPECT_CORE_SYNC_END(want_id, call) do {			\
	int base_ = core_evt_cnt;					\
	int hits_ = 0;							\
	int i_;								\
									\
	(void)(call);							\
	for (i_ = base_; i_ < core_evt_cnt; i_++) {			\
		if (core_evts[i_].id == (want_id)) {			\
			hits_++;					\
		}							\
	}								\
	zassert_equal(hits_, 1,						\
		      #call ": %d events of the expected id on return "	\
		      "(%d events in all), expected exactly 1",		\
		      hits_, core_evt_cnt - base_);			\
	zassert_equal(core_end_kind_of((want_id)), CORE_END_SYNC,	\
		      #call ": event %d is not a synchronous end event",	\
		      (int)(want_id));					\
	seen[(want_id)] = true;						\
} while (0)

/* Every Core command except the two that schedule a radio action
 * emits its end event synchronously, from inside the command function
 * and before it returns. Driven over the whole command surface rather
 * than per command, and each command is driven in whatever shape
 * reaches it - the rule is about WHEN the end event is emitted, not
 * about the status it carries, so a command refused for an unknown
 * handle proves the same point as one that succeeds. */
ZTEST(core_exec, test_every_command_but_the_two_that_schedule_actions_ends_synchronously)
{
	bool seen[RSTX_CORE_EVT_PACKET_DELETE_END + 1] = { false };
	struct rstx_core_packet *pkt;
	int driven = 0;
	int expected = 0;
	int id;

	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_CONFIG_SET_END,
			     rstx_core_config_set(&core,
						  RSTX_CORE_ATTR_TU_SIZE,
						  TU_TICKS));
	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_CONFIG_GET_END,
			     rstx_core_config_get(&core,
						  RSTX_CORE_ATTR_TU_SIZE));
	/* The same command through the carrier of an octet-string value:
	 * a RAL without a cipher refuses the key, and refuses it
	 * synchronously. */
	{
		static const uint8_t key[16] = { 0 };

		EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_CONFIG_SET_END,
				     rstx_core_config_set_octets(&core,
						RSTX_CORE_ATTR_SECURITY_KEY,
						key, sizeof(key)));
	}

	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_PACKET_CREATE_END,
			     rstx_core_packet_create(&core, PKT_CAP));
	pkt = evt_from_ok(0, RSTX_CORE_EVT_PACKET_CREATE_END)->
		packet_create_end.core_packet;
	zassert_not_null(pkt, "packet_create returned no CorePacket");

	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_TREF_SET_END,
			     rstx_core_tref_set(&core, sys_now() + 4));
	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_TREF_GET_END,
			     rstx_core_tref_get(&core));

	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END,
			     rstx_core_schedule_timeframe(&core, 20));
	/* A skip is a slot rather than an action: it completes at intake,
	 * which is why its end event is a synchronous one. */
	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_SCHEDULE_SKIP_END,
			     rstx_core_schedule_skip(&core, 20, false));

	/* No such action: both are refused, and both refuse
	 * synchronously, which is the rule under test. */
	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_CANCEL_END,
			     rstx_core_cancel(&core,
					      RSTX_CORE_HANDLE_INVALID));
	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_TREF_SYNC_END,
			     rstx_core_tref_sync(&core,
						 RSTX_CORE_HANDLE_INVALID));

	EXPECT_CORE_SYNC_END(RSTX_CORE_EVT_PACKET_DELETE_END,
			     rstx_core_packet_delete(&core, pkt));

	/* Every id the classifier calls synchronous was driven above.
	 * With the exhaustive switch, that is every command whose end
	 * event is synchronous: one added without a line here either
	 * fails to compile (new event id) or fails this count
	 * (classified, undriven). A command added with no end event
	 * at all brings no new event id, so nothing here fires. */
	for (id = 0; id <= (int)RSTX_CORE_EVT_PACKET_DELETE_END; id++) {
		if (core_end_kind_of((enum rstx_core_event_id)id) !=
		    CORE_END_SYNC) {
			continue;
		}
		expected++;
		if (seen[id]) {
			driven++;
		} else {
			zassert_true(false,
				     "event id %d ends synchronously but no "
				     "command above drove it", id);
		}
	}
	zassert_equal(driven, expected,
		      "drove %d of %d synchronous end events",
		      driven, expected);
	zassert_equal(expected, 10,
		      "the Core command surface is %d synchronous commands, "
		      "not 10: the synchrony rule needs rereading",
		      expected);
}

/* ------------------------------------------------------------------ */
/* The timeframe counter and the channel Core hops with                 */
/* ------------------------------------------------------------------ */

/* The channel the node's next arm will latch, read out of the port's
 * own attribute store: what the ether matches on is op_channel, and
 * what a client wrote is this. */
static rstx_ral_conf_value_t a_live_channel(void)
{
	return node_a.conf[RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO];
}

static void set_map(uint64_t map)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_CHANNEL_MAP,
					map));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

static void set_tfc(uint64_t tfc)
{
	int base = core_evt_cnt;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_set(&core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER, tfc));
	e = evt_from(base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal(e->config_set_end.command_status, RSTX_CORE_SUCCESS);
}

/*
 * The counter advances by one at each further timeframe's scheduling,
 * and the FIRST timeframe does not advance it.
 *
 * The two halves are asserted together because they are the same rule
 * read from both ends: a counter that advanced at the first timeframe
 * too would number the network from one, and every node that adopted it
 * would still agree - so the offset is invisible to a flood and visible
 * only here.
 */
ZTEST(core_exec, test_the_timeframe_counter_advances_once_per_timeframe)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);
	set_tfc(7u);

	schedule_tf_ok(16, t0);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 7u,
		      "the first timeframe is the one the counter already "
		      "named");
	schedule_skip_status(16, false, RSTX_CORE_SUCCESS);
	schedule_tf_ok(16, t0 + 16);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 8u,
		      "the transition did not advance the counter");
	schedule_skip_status(16, false, RSTX_CORE_SUCCESS);
	schedule_tf_ok(16, t0 + 32);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 9u,
		      "the counter does not advance once per transition");
}

/*
 * The counter is thirty-two bits wide, the four octets of the TFC field,
 * and advances modulo 2^32, so the timeframe scheduled after the one
 * numbered 2^32 - 1 is numbered zero. The wrap is the counter's own and
 * not a refusal: a frame carries every value of the field.
 */
ZTEST(core_exec, test_the_timeframe_counter_wraps_at_thirty_two_bits)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);
	zassert_equal(RSTX_CORE_TFC_LIMIT, 0x100000000ULL,
		      "the counter is not the TFC field's four octets wide");
	set_tfc(RSTX_CORE_TFC_LIMIT - 1u);

	schedule_tf_ok(16, t0);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		      RSTX_CORE_TFC_LIMIT - 1u,
		      "the first timeframe moved the counter");
	schedule_skip_status(16, false, RSTX_CORE_SUCCESS);
	schedule_tf_ok(16, t0 + 16);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 0u,
		      "the counter did not wrap at thirty-two bits");
}

/*
 * Every frame Core transmits announces a timeframe counter and
 * carries it in four little-endian octets, ahead of the TUC, and a
 * frame no protection covers carries no `Aux Sec` behind them.
 *
 * Read off the octets a peer receives rather than out of the instance,
 * because the claim is about the frame: the value walked has a
 * different octet in each of the four positions, so a write that
 * truncated or byte-swapped it fails here rather than agreeing with a
 * reader that made the same mistake. b_check_psdu holds the Frame
 * Control field and the TUC around it, so the field's OFFSET is checked
 * by its neighbours.
 */
ZTEST(core_exec, test_every_transmitted_frame_carries_the_timeframe_counter)
{
	static const uint8_t pay[2] = { 0x5a, 0xa5 };
	const uint8_t *psdu;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	t0 = set_tref_in(100);
	set_tfc(0x89abcdefULL);
	b_make_buffer();
	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok(8, p);
	b_listen(sys2rad(t0), 4 * TU_TICKS);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 12 * TU_TICKS);

	b_check_psdu(pay, sizeof(pay), 0);
	psdu = b_pb->psdu;
	zassert_equal(psdu[RSTX_CORE_HDR_TFC_OFF + 0], 0xefu,
		      "timeframe counter LE octet 0");
	zassert_equal(psdu[RSTX_CORE_HDR_TFC_OFF + 1], 0xcdu,
		      "timeframe counter LE octet 1");
	zassert_equal(psdu[RSTX_CORE_HDR_TFC_OFF + 2], 0xabu,
		      "timeframe counter LE octet 2");
	zassert_equal(psdu[RSTX_CORE_HDR_TFC_OFF + 3], 0x89u,
		      "timeframe counter LE octet 3");
	zassert_equal(RSTX_CORE_HDR_TUC_OFF,
		      RSTX_CORE_HDR_TFC_OFF + 4u,
		      "the TUC does not follow a four-octet counter");
}

/*
 * A received timeframe counter is read at the width it was written and
 * reported to the layer above.
 *
 * The frame comes from the raw peer rather than from another Core, so
 * the octets are the test's own: a Core that wrote and read four octets
 * consistently would satisfy a round trip between two of itself and
 * fail here, which is what the drafted width has to be checked
 * against. The value has a set bit in its fourth octet, the one a
 * narrower reader loses.
 */
ZTEST(core_exec, test_a_received_timeframe_counter_is_read_at_the_written_width)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(32, t0);
	p = pkt_create();
	h = schedule_rx_ok(16, p);
	base = core_evt_cnt;
	b_send_tfc(sys2rad(t0), 0x89abcdefULL, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 16 * TU_TICKS);

	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "missing rx end event");
	zassert_equal(e->schedule_rx_end.command_handle, h);
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the reception failed, status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_true(e->schedule_rx_end.has_tfc,
		     "the frame announced a timeframe counter and none was "
		     "reported");
	zassert_equal(e->schedule_rx_end.tfc, 0x89abcdefULL,
		      "the counter was read as %llu",
		      (unsigned long long)e->schedule_rx_end.tfc);
	/* And the payload begins behind the field, so the width the
	 * reader used is the width the walk used. */
	zassert_equal_ptr(e->schedule_rx_end.core_packet, p,
			  "the reception delivered no CorePacket");
	zassert_equal(e->schedule_rx_end.core_packet->data_len, sizeof(pay));
	zassert_mem_equal(e->schedule_rx_end.core_packet->data, pay,
			  sizeof(pay), "payload behind the counter");
}

/*
 * `src_addr` is the source address Core writes into the Src Addr field
 * where `src_addr_mode` is SHORT, and a request that gives none airs
 * `coreShortAddress`.
 *
 * Both halves in one test, over one node, because what the rule says is
 * that the two differ: the same instance writes the request's value on
 * one frame and its own attribute on the next, and a Core that ignored
 * the parameter would put the attribute on air twice.
 */
ZTEST(core_exec, test_a_request_may_carry_its_own_source_address)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	struct rstx_core_tx_params carried = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.src_addr = 0x0742u,
		.has_src_addr = true,
	};
	struct rstx_core_tx_params own = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p0, *p1;
	const uint8_t *psdu;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0055u));
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p0 = pkt_with(pay, sizeof(pay));
	p1 = pkt_with(pay, sizeof(pay));

	(void)schedule_tx_ok_with(8, p0, &carried);
	psdu = p0->pb->psdu;
	/* No destination, so no PAN is written and the address follows
	 * the Frame Control field. */
	zassert_equal(le_get(&psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF], 2),
		      0x0742u,
		      "the frame carries source address 0x%04x, not the one "
		      "the request supplied",
		      (unsigned)le_get(&psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF],
				       2));

	(void)schedule_tx_ok_with(8, p1, &own);
	psdu = p1->pb->psdu;
	zassert_equal(le_get(&psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF], 2),
		      0x0055u,
		      "a request supplying no source did not air the "
		      "attribute");
}

/*
 * Core rejects a transmit request giving `src_addr` while
 * `src_addr_mode` is EXTENDED, since the supplied short address does not
 * identify an extended source address, and one giving `aux_sec` while
 * `coreSecurityEnabled` is FALSE, each in `CORE_CommandStatusEvent` with
 * REJECTED. Protection is off in this image, which is where the first
 * refusal holds as well as the second.
 *
 * Each refusal sits beside the request it differs from in one value,
 * accepted: the EXTENDED source without `src_addr`, which airs
 * `coreExtendedAddress`, and the request without `aux_sec`. And
 * `src_addr` alone beside a mode of NONE is accepted, an unprotected
 * relay being allowed to pass it with neither a source field nor
 * `aux_sec` beside it, so the first refusal is the EXTENDED mode's and
 * not every mode but SHORT's.
 */
ZTEST(core_exec, test_the_supplied_values_a_transmission_is_rejected_for)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	struct rstx_core_tx_params extended = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
		.src_addr = 0x0742u,
		.has_src_addr = true,
	};
	const struct rstx_core_tx_params alone = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr = 0x0742u,
		.has_src_addr = true,
	};
	struct rstx_core_tx_params seeded = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.aux_sec = { 0xa5u, 0x5au, 0xc3u, 0x3cu },
		.has_aux_sec = true,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p[3];
	const uint8_t *psdu;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	for (int i = 0; i < 3; i++) {
		p[i] = pkt_with(pay, sizeof(pay));
	}

	schedule_tx_rejected_with(8, p[0], &extended);
	extended.has_src_addr = false;
	(void)schedule_tx_ok_with(8, p[0], &extended);
	psdu = p[0]->pb->psdu;
	zassert_equal(le_get(&psdu[RSTX_CORE_HDR_SIZE_MIN], 8),
		      0x0123456789abcdefULL,
		      "an EXTENDED source without src_addr did not air "
		      "coreExtendedAddress");

	(void)schedule_tx_ok_with(8, p[1], &alone);
	psdu = p[1]->pb->psdu;
	zassert_equal(psdu[1] & 0x30u, 0x00u,
		      "a request with no source mode aired a source field");
	zassert_equal(p[1]->pb->psdu_length,
		      RSTX_CORE_HDR_SIZE_MIN + RSTX_CORE_HDR_TFC_LEN +
		      RSTX_CORE_HDR_TUC_LEN + sizeof(pay),
		      "the frame is %u octets", p[1]->pb->psdu_length);

	schedule_tx_rejected_with(8, p[2], &seeded);
	seeded.has_aux_sec = false;
	(void)schedule_tx_ok_with(8, p[2], &seeded);
}

/*
 * An optional parameter of the transmit command is given only where its
 * marker says so, whatever its value holds. A request holding the short
 * address 0x0742 in `src_addr` with `has_src_addr` clear airs
 * `coreShortAddress` in its SHORT source field, and the same request
 * holding four octets in `aux_sec` with `has_aux_sec` clear is accepted
 * by this Core, whose protection is off and which rejects an `aux_sec`
 * that is given.
 */
ZTEST(core_exec, test_a_value_without_its_marker_is_not_given)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	const struct rstx_core_tx_params unmarked = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.src_addr = 0x0742u,
		.aux_sec = { 0xa5u, 0x5au, 0xc3u, 0x3cu },
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0055u));
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok_with(8, p, &unmarked);
	zassert_equal(le_get(&p->pb->psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF], 2),
		      0x0055u,
		      "a src_addr whose marker is clear went on air as 0x%04x",
		      (unsigned)le_get(&p->pb->psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF],
				       2));
}

/*
 * A reception reports the source addressing mode and the address the
 * received header carried, and reports NONE where the header carried
 * neither.
 *
 * The frame comes from the raw peer, so the octets are the test's own:
 * this is the only route by which a layer above learns who originated a
 * flood, and a Core that reported its own attribute instead would pass
 * a round trip between two of itself.
 */
ZTEST(core_exec, test_a_reception_delivers_the_source_it_carried)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	static const uint8_t addressed[] = {
		/* FC 0x2031: OpenSTX, TFC and TUC present, SHORT source,
		 * no destination and so no PAN, unprotected. */
		0x31u, 0x20u,
		0x42u, 0x07u,              /* Src Addr 0x0742, LE */
		0x01u, 0x00u, 0x00u, 0x00u, /* TFC 1 */
		0x00u, 0x00u, 0x00u,       /* TUC 0 */
		0x11u, 0x22u,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(32, t0);
	p = pkt_create();
	(void)schedule_rx_ok(16, p);
	base = core_evt_cnt;
	b_send_raw(sys2rad(t0), addressed, sizeof(addressed));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 16 * TU_TICKS);

	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "missing rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the reception failed, status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal((int)e->schedule_rx_end.src_addr_mode,
		      (int)RSTX_CORE_ADDR_MODE_SHORT,
		      "the source addressing mode was reported as %d",
		      (int)e->schedule_rx_end.src_addr_mode);
	zassert_equal(e->schedule_rx_end.src_addr, 0x0742u,
		      "the source address was reported as 0x%04x",
		      (unsigned)e->schedule_rx_end.src_addr);

	(void)pay;
}

/*
 * The length a transmission declares counts the frame check sequence the
 * bound PHY counts inside its PSDU, and the buffer has to hold it: on a
 * PHY whose PSDU ends with a two-octet FCS, a payload after which the
 * header and the payload end one octet short of the CorePacket's buffer,
 * leaving the FCS no room, is refused where its partition is declared -
 * where a Core leaving the FCS out of the length would declare a frame
 * the buffer holds and air one it does not. One octet less payload is
 * accepted, so what refused the first is the FCS behind it.
 */
ZTEST(core_exec, test_a_frame_whose_fcs_does_not_fit_the_buffer_is_refused)
{
	static const uint16_t cap = 8u;
	static const struct rstx_core_tx_params narrowest = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
	};
	struct rstx_sim_config cfg;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	int base;

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	core_exec_setup(&cfg);
	zassert_equal(ral_a.port->psdu_fcs_octets, 2);
	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(64, t0);
	p = pkt_create_cap(cap);

	/* The header and the payload end one octet short of the buffer's
	 * room, which is `L + cap + F`, so the FCS does not fit. */
	p->data_len = (uint16_t)(cap + RSTX_CORE_HDR_SIZE_MAX - HDR_OCTETS +
				 1u);
	tx_fails_at_its_declaration(p, &narrowest);

	p->data_len = (uint16_t)(p->data_len - 1u);
	base = core_evt_cnt;
	h = schedule_tx_ok_with(4, p, &narrowest);
	zassert_equal(evt_count_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END), 0,
		      "a frame the buffer holds with its FCS was concluded at "
		      "acceptance");
	zassert_ok(rstx_core_cancel(&core, h));
}

/*
 * A reception reports the source addressing mode in the absent case
 * too, which is the one a relay reads to decline a frame its deployment
 * does not run. A header announcing no source reports the mode NONE
 * rather than leaving the field as whatever the previous reception put
 * there.
 */
ZTEST(core_exec, test_a_reception_with_no_source_reports_none)
{
	static const uint8_t pay[2] = { 0x11, 0x22 };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(32, t0);
	p = pkt_create();
	(void)schedule_rx_ok(16, p);
	base = core_evt_cnt;
	b_send_tfc(sys2rad(t0), 1u, 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + 16 * TU_TICKS);

	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "missing rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the reception failed, status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal((int)e->schedule_rx_end.src_addr_mode,
		      (int)RSTX_CORE_ADDR_MODE_NONE,
		      "an unaddressed frame reported source mode %d",
		      (int)e->schedule_rx_end.src_addr_mode);
}

/*
 * A reception that delivered no header reports no timeframe counter.
 *
 * The frame here is one the header walk refuses, so nothing behind the
 * Frame Control field was ever placed; reporting a counter out of it
 * would be reporting a field read at a guessed offset. A detection
 * timeout is the second shape and is checked in the same test because
 * they are one rule: no header, no field.
 *
 * Its frame type is one this format does not define, so the reception
 * also fixes what a frame of another format reports: `ERROR_RX_FAILED`
 * with no time fields, since a frame Core refuses for its format is
 * still a frame it did not parse.
 */
ZTEST(core_exec, test_a_failed_reception_reports_no_timeframe_counter)
{
	/* Frame type 010, which is not the OpenSTX one, with Security
	 * Enabled and the two presence bits set and enough octets behind
	 * them to hold every field - so what refuses it is the type and
	 * not the length. */
	static const uint8_t bad[] = {
		0x3a, 0x00, 0xef, 0xcd, 0xab, 0x89, 0x00, 0x04, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
	};
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	b_make_buffer();
	schedule_tf_ok(64, t0);
	p = pkt_create();

	(void)schedule_rx_ok(16, p);
	base = core_evt_cnt;
	b_send_raw(sys2rad(t0), bad, sizeof(bad));
	/* Only past the end of the frame, not past the whole slot: the
	 * second window below has to be armed while its own start is
	 * still ahead of the ether. */
	rstx_sim_advance_to(&ether,
			    sys2rad(t0) + FRAME_TICKS(sizeof(bad)) + 500);
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "missing rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a frame this Core does not implement was delivered");
	zassert_false(e->schedule_rx_end.has_tfc,
		      "a counter was reported out of a header that did not "
		      "parse");

	/* Nothing arrived at all: the same rule, reached the other way. */
	base = core_evt_cnt;
	(void)schedule_rx_ok(16, p);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 40 * TU_TICKS);
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "missing rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT);
	zassert_false(e->schedule_rx_end.has_tfc,
		      "a counter was reported out of a window nothing "
		      "arrived in");
}

/*
 * Core writes the channel before every action it submits, and the value
 * is the map member the timeframe counter and the slot's start TUC
 * select.
 *
 * Both halves are read from the port rather than from Core: the live
 * attribute says WHAT was written, and the spy in front of the RAL sink
 * says the write reached the RAL before the schedule command did -
 * which is the whole of what makes the write reach the operation it was
 * computed for.
 */
ZTEST(core_exec, test_the_channel_is_written_before_every_action)
{
	static const uint8_t pay[1] = { 0x7f };
	/* Members 11, 17, 23, 29. Four, so the slot duration below is
	 * not a multiple of the count and consecutive slots differ. */
	const uint64_t map = ((uint64_t)1 << 11) | ((uint64_t)1 << 17) |
			     ((uint64_t)1 << 23) | ((uint64_t)1 << 29);
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	set_map(map);
	set_tfc(1u);
	schedule_tf_ok(64, t0);

	/*
	 * The values are the mixing function's own, computed for this
	 * map, this identifier and these two slots. They are written
	 * out rather than recomputed here on purpose: a test that
	 * re-derived the index from the same function would agree with
	 * any function, including a broken one.
	 */
	base = a_ral_cnt;
	p = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok(6, p);
	zassert_equal(a_live_channel(), 17u,
		      "slot 0 of timeframe 1 ran on channel %u",
		      a_live_channel());
	zassert_true(a_ral_find(base, RSTX_RAL_EVT_CONF_SET_END) >= 0,
		     "no channel write reached the RAL for this action");
	zassert_true(a_ral_find(base, RSTX_RAL_EVT_CONF_SET_END) <
		     a_ral_find(base, RSTX_RAL_EVT_COMMAND_STATUS),
		     "the channel was written after the operation was armed, "
		     "so it cannot have reached it");
	rstx_sim_advance_to(&ether, sys2rad(t0) + 6 * TU_TICKS);

	/* Slot 1 starts at TUC 6 and lands elsewhere: the write happens
	 * per ACTION and not once per timeframe. */
	base = a_ral_cnt;
	(void)schedule_rx_ok(8, p);
	zassert_equal(a_live_channel(), 23u,
		      "slot 1 of timeframe 1 ran on channel %u",
		      a_live_channel());
	zassert_true(a_ral_find(base, RSTX_RAL_EVT_CONF_SET_END) >= 0,
		     "the second action was armed without a channel write");
}

/*
 * A slot still queued when the next timeframe is accepted keeps
 * its OWN timeframe's channel, and its frame carries its own
 * timeframe's number.
 *
 * The two have to move together or a receiver cannot follow the
 * sequence at all: it computes the channel from the counter the frame
 * carries, so a transmitter that armed one timeframe's channel and
 * wrote another's number is heard by nobody and reports SUCCESS. The
 * state is reachable without anything unusual - a timeframe may be
 * accepted as soon as the current one is fully allocated, which is
 * before its slots have run - and the counter advances at that
 * acceptance.
 */
ZTEST(core_exec, test_a_queued_slot_keeps_its_own_timeframes_channel)
{
	static const uint8_t pay[1] = { 0x33 };
	const uint64_t map = ((uint64_t)1 << 11) | ((uint64_t)1 << 17) |
			     ((uint64_t)1 << 23) | ((uint64_t)1 << 29);
	const uint8_t *psdu;
	rstx_system_instant_t t0;
	struct rstx_core_packet *p, *q;

	set_tu();
	t0 = set_tref_in(100);
	set_map(map);
	/*
	 * Timeframe 5 and not timeframe 1, and the choice is the test's
	 * whole discriminating power: the mixed index puts timeframes 1
	 * and 2 on the SAME member at TUC 8, so a reader of the standing
	 * counter would compute what the correct one computes and the
	 * test would pass for both. Timeframes 5 and 6 differ there.
	 */
	set_tfc(5u);
	b_make_buffer();

	/*
	 * Two 8 TU slots fill a 16 TU timeframe. The FIRST is submitted
	 * at once - the RAL is idle - so it occupies the RAL and the
	 * second is accepted and left QUEUED, which is the state this
	 * test is about and which a single action never reaches: with
	 * nothing outstanding, `dispatch` submits an action inside the
	 * command that accepted it and the standing counter and the
	 * slot's own are still the same value.
	 */
	schedule_tf_ok(16, t0);
	p = pkt_with(pay, sizeof(pay));
	q = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok(8, p);
	(void)schedule_tx_ok(8, q);

	/* The timeframe is fully allocated, so the next one is
	 * acceptable - and accepting it advances the counter while the
	 * second slot is still queued. */
	schedule_tf_ok(16, t0 + 16);
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_TIMEFRAME_COUNTER), 6u,
		      "the second timeframe did not advance the counter, so "
		      "this test is not in the state it is about");

	/*
	 * Listen for the QUEUED slot rather than the first: slot 1 of
	 * timeframe 5 starts at TUC 8, and the mixing function puts it on
	 * channel 17 where timeframe 6's same slot would be channel 11.
	 * The two disagree, so both the channel and the octets say which
	 * counter was used. The window is armed before the ether moves,
	 * because a guarded window cannot be armed onto an instant
	 * already past.
	 */
	rstx_sim_node_force_channel(&node_b, 17u);
	b_listen(sys2rad(t0) + 8 * TU_TICKS, 4 * TU_TICKS);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 8 * TU_TICKS);

	zassert_equal(a_live_channel(), 17u,
		      "the queued slot was armed on channel %u, which is the "
		      "channel its timeframe's successor would have given",
		      a_live_channel());

	rstx_sim_advance_to(&ether, sys2rad(t0) + 16 * TU_TICKS);
	zassert_equal(b_rx_delivered(), HDR_OCTETS + sizeof(pay),
		      "the observer heard nothing on the channel the hop "
		      "selected for the queued slot");
	psdu = b_pb->psdu;
	zassert_equal(le_get(&psdu[RSTX_CORE_HDR_TFC_OFF], RSTX_CORE_HDR_TFC_LEN), 5u,
		      "the queued slot's frame carries a timeframe number "
		      "that is not the one it was placed in");
	zassert_equal((uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF] |
		      ((uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF + 1] << 8) |
		      ((uint32_t)psdu[RSTX_CORE_HDR_TUC_OFF + 2] << 16), 8u,
		      "the frame read is not the queued slot's");
}

/*
 * The sequence within a timeframe does not depend on the slot duration,
 * which is the whole reason the index is mixed rather than taken
 * modulo.
 *
 * The configuration is the degenerate one for an arithmetic index: a
 * three-member map and a twelve-TU slot, three dividing twelve. Under
 * `(TFC + start_tuc) mod N` every slot of the timeframe would take the
 * same member and the flood would stop hopping within a timeframe
 * without anything at the interface saying so - and that is not a
 * corner, it is the shape of this tree's own shipped layout, a 66 TU
 * slot over three channels. What the test reads is that all three
 * members are used inside ONE timeframe, which the arithmetic index
 * cannot produce for any slot count at all.
 */
ZTEST(core_exec, test_the_hop_does_not_depend_on_the_slot_duration)
{
	static const uint8_t pay[1] = { 0x7f };
	const uint64_t map = ((uint64_t)1 << 11) | ((uint64_t)1 << 17) |
			     ((uint64_t)1 << 23);
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	bool seen[3] = { false, false, false };
	unsigned int distinct = 0;

	set_tu();
	t0 = set_tref_in(100);
	set_map(map);
	set_tfc(0u);
	schedule_tf_ok(96, t0);
	p = pkt_with(pay, sizeof(pay));

	for (unsigned int slot = 0; slot < 8u; slot++) {
		rstx_ral_conf_value_t ch;

		(void)schedule_rx_ok(12, p);
		ch = a_live_channel();
		zassert_true(ch == 11u || ch == 17u || ch == 23u,
			     "slot %u ran on channel %u, which is not a "
			     "member of the map", slot, ch);
		seen[ch == 11u ? 0 : (ch == 17u ? 1 : 2)] = true;
		rstx_sim_advance_to(&ether,
				    sys2rad(t0) + (slot + 1u) * 12 * TU_TICKS);
	}
	for (unsigned int i = 0; i < 3u; i++) {
		distinct += seen[i] ? 1u : 0u;
	}
	zassert_equal(distinct, 3u,
		      "eight slots of one timeframe used %u of the map's "
		      "three members; an index taken modulo the map would "
		      "have used exactly one, the slot duration being a "
		      "multiple of the size", distinct);
}

/*
 * The sequence is the network's, and `corePanId` is what makes it so.
 *
 * Two networks sharing a map and a grid but not an identifier compute
 * different channels for the same slot, which is what keeps two of them
 * in one room from colliding on every timeframe. The identifier is the
 * seed a JOINING node can hold - it is configuration rather than
 * anything on air - and that is why it is this and not the IV seed the
 * protocol draws at each start.
 */
ZTEST(core_exec, test_the_hop_sequence_follows_the_network_identifier)
{
	static const uint8_t pay[1] = { 0x7f };
	const uint64_t map = ((uint64_t)1 << 11) | ((uint64_t)1 << 17) |
			     ((uint64_t)1 << 23) | ((uint64_t)1 << 29);
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;

	set_tu();
	t0 = set_tref_in(100);
	set_map(map);
	set_tfc(1u);
	schedule_tf_ok(64, t0);
	p = pkt_with(pay, sizeof(pay));

	/* The default identifier, which is what an unconfigured network
	 * holds and what the values above are computed for. */
	zassert_equal(config_get_ok(RSTX_CORE_ATTR_PAN_ID),
		      RSTX_CORE_PAN_ID_BROADCAST,
		      "the fixture is not on the default identifier");
	(void)schedule_rx_ok(8, p);
	zassert_equal(a_live_channel(), 17u,
		      "the default identifier's own value moved");
	rstx_sim_advance_to(&ether, sys2rad(t0) + 8 * TU_TICKS);
	schedule_skip_status(56, false, RSTX_CORE_SUCCESS);

	/*
	 * The SAME slot of the same timeframe under another identifier,
	 * which is what makes this a comparison rather than two
	 * unrelated values: a second timeframe puts the slot back at TUC
	 * 0 and the counter is set back to the one the first used. The
	 * writes are served because no action is scheduled at this
	 * instant, which is also why the identifier needs no latch on the
	 * entry - it cannot move under an accepted action (the boundary
	 * that claim rests on: an action is upcoming until the lifecycle
	 * of the command that scheduled it closes, which
	 * core_conf/test_the_freeze_holds_over_a_slot_not_yet_submitted
	 * drives from the end event of a slot pipelined ahead of another).
	 * The skip running to the end of the timeframe freezes nothing;
	 * the clock is taken to that end, so the second timeframe is the
	 * one running when its slot is submitted. */
	rstx_sim_advance_to(&ether, sys2rad(t0) + 64 * TU_TICKS);
	schedule_tf_ok(64, t0 + 64);
	zassert_ok(rstx_core_config_set(&core, RSTX_CORE_ATTR_PAN_ID,
					0x1234));
	set_tfc(1u);
	(void)schedule_rx_ok(8, p);
	zassert_equal(a_live_channel(), 23u,
		      "a network with its own identifier took the default's "
		      "channel, so the identifier does not reach the "
		      "sequence");
}

/*
 * An empty map writes no channel at all, which is what leaves a node on
 * whatever the application configured through the RAL.
 *
 * Asserted through the RAL sink rather than through the value, because
 * a Core that wrote the application's own channel back would leave the
 * same value behind and differ only in what it issued.
 */
ZTEST(core_exec, test_an_empty_channel_map_writes_no_channel)
{
	static const uint8_t pay[1] = { 0x7f };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	rstx_sim_node_force_channel(&node_a, 42u);
	schedule_tf_ok(64, t0);

	base = a_ral_cnt;
	p = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok(6, p);
	zassert_equal(a_ral_find(base, RSTX_RAL_EVT_CONF_SET_END), -1,
		      "a Core with no channel map wrote a channel anyway");
	zassert_equal(a_live_channel(), 42u,
		      "the application's channel did not survive the action");
}

/*
 * A channel write the RAL refuses concludes the action with its failure
 * status instead of airing it on whatever channel the radio was left
 * on. The refusal is at the channel write, so what this reaches is the
 * intake-rejection path of `dispatch` and not the RAL rejecting a
 * receive schedule - that command is never issued here, and this test
 * claims nothing about it for exactly that reason.
 *
 * The refusal is a channel outside the bound PHY's plan, which is the
 * only one reachable: the RAL is IDLE at the write, so NOT_ALLOWED
 * cannot arise, and what remains is a configuration error, reported on
 * each action selected onto that channel. The simulated PHY is given a
 * plan with a top for this, because an abstract radio that accepts
 * every value makes a client's handling of a refusal unreachable - and
 * an unreachable failure reads as a property the client has.
 */
ZTEST(core_exec, test_a_refused_channel_write_fails_the_action)
{
	static const uint8_t pay[1] = { 0x7f };
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	const struct rstx_core_event *e;
	int base;

	set_tu();
	t0 = set_tref_in(100);
	/* A plan that stops below the map's only member. */
	rstx_sim_node_set_channel_limit(&node_a, 20u);
	set_map((uint64_t)1 << 33);
	schedule_tf_ok(64, t0);

	base = core_evt_cnt;
	p = pkt_with(pay, sizeof(pay));
	(void)schedule_tx_ok(6, p);
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(e, "the action never concluded");
	zassert_equal(e->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED,
		      "an action whose channel was refused was reported as "
		      "status %d", (int)e->schedule_tx_end.command_status);
	/* And nothing was armed: the refusal is what concluded it. */
	zassert_equal(a_ral_find(base, RSTX_RAL_EVT_TX_SCHEDULE_END), -1,
		      "the transmission reached the radio anyway");

	/* A reception the same way, so the rule is the action's and not
	 * the transmit path's. */
	base = core_evt_cnt;
	(void)schedule_rx_ok(8, p);
	e = evt_from(base, RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "the reception never concluded");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a reception whose channel was refused was reported as "
		      "status %d", (int)e->schedule_rx_end.command_status);

	rstx_sim_node_set_channel_limit(&node_a, 0u);
}

/*
 * A map naming a channel the bound PHY does not have fails the actions
 * the selection puts on that member and no others. The refusal is the
 * action's: every other action still writes its own member and is
 * armed there, before and after a refused one, so a map with some
 * members the PHY has goes on hopping over those.
 *
 * What it rules out is the reading that a refused member is a
 * configuration error refusing every action equally: a Core that
 * latched the refusal, failed the rest of the timeframe or stopped
 * hopping at the first refused write would agree with the
 * single-member test above and fail here. The sequence is the one the
 * mixing function gives this map at timeframe 0 under the default
 * identifier, asserted as literal channels: 17, 11, 33, 33, 11, 33, 17,
 * 11 at TUC 0, 12, ... 84. Slot 6 is the one that discriminates a Core
 * that stopped hopping: the last channel written before it is 11 and
 * its own member is 17.
 */
ZTEST(core_exec, test_a_refused_member_fails_only_the_actions_selected_onto_it)
{
	static const uint8_t pay[1] = { 0x7f };
	static const rstx_ral_conf_value_t expect[8] = {
		17u, 11u, 33u, 33u, 11u, 33u, 17u, 11u,
	};
	const uint64_t map = ((uint64_t)1 << 11) | ((uint64_t)1 << 17) |
			     ((uint64_t)1 << 33);
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	unsigned int refused = 0, aired = 0;

	set_tu();
	t0 = set_tref_in(100);
	/* A plan whose top is between the map's members: 11 and 17 are
	 * channels of it, 33 is not. */
	rstx_sim_node_set_channel_limit(&node_a, 20u);
	set_map(map);
	set_tfc(0u);
	schedule_tf_ok(96, t0);
	p = pkt_with(pay, sizeof(pay));

	for (unsigned int slot = 0; slot < 8u; slot++) {
		const struct rstx_core_event *e = NULL;
		int base = core_evt_cnt;
		rstx_core_handle_t h = schedule_rx_ok(12, p);

		/* This slot's own end, if its command concluded it: the
		 * previous slot's reception may conclude inside the same
		 * command, so the event is found by its handle. */
		for (int i = base; i < core_evt_cnt; i++) {
			if (core_evts[i].id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
			    core_evts[i].schedule_rx_end.command_handle == h) {
				e = &core_evts[i];
			}
		}
		if (expect[slot] == 33u) {
			zassert_not_null(e, "slot %u selected a channel the PHY "
					 "does not have and did not conclude",
					 slot);
			zassert_equal(e->schedule_rx_end.command_status,
				      RSTX_CORE_ERROR_RX_FAILED,
				      "slot %u on the refused member was "
				      "reported as status %d", slot,
				      (int)e->schedule_rx_end.command_status);
			zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
				      "slot %u reached the radio on a "
				      "channel the PHY refused", slot);
			refused++;
		} else {
			zassert_is_null(e, "slot %u, on member %u which the "
					"PHY has, concluded at its intake",
					slot, (unsigned int)expect[slot]);
			zassert_equal(node_a.op, RSTX_SIM_OP_RX,
				      "slot %u, on a member the PHY has, was "
				      "not armed", slot);
			zassert_equal(node_a.op_channel, expect[slot],
				      "slot %u was armed on channel %u where "
				      "its member is %u", slot,
				      (unsigned int)node_a.op_channel,
				      (unsigned int)expect[slot]);
			aired++;
		}
		/* Halfway into the slot: an armed reception has concluded
		 * there, and the next slot's window is still far enough
		 * ahead to be armed rather than refused as late. */
		rstx_sim_advance_to(&ether,
				    sys2rad(t0) + slot * 12 * TU_TICKS +
				    6 * TU_TICKS);
	}
	zassert_equal(refused, 3u, "the premise moved: %u refused slots",
		      refused);
	zassert_equal(aired, 5u, "the premise moved: %u armed slots", aired);

	rstx_sim_node_set_channel_limit(&node_a, 0u);
}

#undef EXPECT_CORE_SYNC_END

/*
 * A rate the drift product cannot carry saturates the term at the
 * widest guard the radio counter admits rather than wrapping it to
 * something small. The attribute is carried at the configuration
 * value's own width, so a client may write a rate above anything the
 * arithmetic behind the term can multiply by an interval; what it gets
 * is a window as wide as the term can be, and a frame 40 TU past the
 * expected PTA - far outside the guard - is still inside it and
 * received. A wrapped product would be the silent failure - a term of a
 * few ticks standing for a rate of a thousand parts per thousand, and
 * that frame missed.
 */
ZTEST(core_exec, test_a_rate_the_product_cannot_carry_saturates_the_term)
{
	rstx_system_instant_t t0;
	uint64_t pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	static const uint8_t pay[2] = { 0x93, 0x34 };

	set_tu();
	set_sys_accuracy(1ull << 60);
	t0 = set_tref_in(100);
	schedule_tf_ok(320, t0);
	p = pkt_create();
	b_make_buffer();

	h = schedule_rx_ok(10, p);
	b_send(sys2rad(t0), 0, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) +
					   2000);
	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS);
	(void)tref_sync_status(h, RSTX_CORE_SUCCESS);

	schedule_skip_status(198, false, RSTX_CORE_SUCCESS);

	h = schedule_rx_ok(64, p);
	pta = sys2rad(t0) + 208u * TU_TICKS;
	b_send(pta + 40u * TU_TICKS, 248, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, pta + 40u * TU_TICKS +
					   FRAME_TICKS(sizeof(pay)) + 2000);

	e = rx_end_of(h);
	zassert_not_null(e, "the saturated window did not end with the frame");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "a frame inside a saturated window ended %d",
		      (int)e->schedule_rx_end.command_status);
}

/*
 * Core submits every transmission with packet_implicit_commit = TRUE
 * and issues no RAL_Tx_Data_Commit_Command, the payload being in place
 * at acceptance. Both halves are observable at the RAL and nowhere
 * else: the transmission concludes SUCCESS with no commit command's
 * end event in the stream Core's RAL emitted - under an explicit
 * commit nobody issues, the RAL would abort the operation at its
 * commit deadline and Core would report ERROR_TX_FAILED.
 */
ZTEST(core_exec, test_the_tx_submission_parameter_no_step_names)
{
	rstx_system_instant_t t0;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	int ral_base;
	static const uint8_t pay[2] = { 0x1c, 0x1d };

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p = pkt_with(pay, sizeof(pay));
	ral_base = a_ral_cnt;
	h = schedule_tx_ok(8, p);
	rstx_sim_advance_to(&ether, sys2rad(t0) + FRAME_TICKS(sizeof(pay)) + 500);

	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "a transmission Core submitted reported %d",
		      (int)e->schedule_tx_end.command_status);
	zassert_true(a_ral_find(ral_base, RSTX_RAL_EVT_TX_SCHEDULE_END) >= 0,
		     "the RAL concluded no transmission");
	zassert_equal(a_ral_find(ral_base, RSTX_RAL_EVT_TX_DATA_COMMIT_END), -1,
		      "Core issued a commit command for a transmission it "
		      "submitted with packet_implicit_commit");
}

/*
 * A scheduling intake wakes a RAL in SLEEP before it reads the radio
 * time it judges against, so a timeframe requested while the RAL sleeps
 * is accepted at the reference that stands, and the RAL is IDLE
 * afterwards.
 */
ZTEST(core_exec, test_a_timeframe_requested_while_the_ral_sleeps_wakes_it)
{
	rstx_system_instant_t t0;

	set_tu();
	t0 = set_tref_in(100);
	zassert_ok(rstx_ral_state_sleep(&ral_a), "ral sleep from IDLE");
	zassert_false(node_a.radio_awake, "the radio did not go to sleep");
	schedule_tf_ok(16, t0);
	zassert_true(node_a.radio_awake,
		     "the timeframe was judged without waking the RAL");
}

/*
 * A RAL its client slept after a transmission concluded is woken
 * before the transmission queued behind it is submitted, and that one
 * runs. The client sleeps the RAL from inside the first transmission's
 * end event, which is the instant before Core submits the next slot;
 * the second transmission's success is what says the RAL was IDLE when
 * it was scheduled.
 */
ZTEST(core_exec, test_a_slept_ral_is_woken_for_a_transmission)
{
	rstx_system_instant_t t0;
	static const uint8_t pay[1] = { 0x65 };
	struct rstx_core_packet *p[2];
	rstx_core_handle_t h[2];

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p[0] = pkt_with(pay, sizeof(pay));
	p[1] = pkt_with(pay, sizeof(pay));
	h[0] = schedule_tx_ok(8, p[0]);
	h[1] = schedule_tx_ok(8, p[1]);
	sleep_on_tx_end = h[0];
	rstx_sim_advance_to(&ether, sys2rad(t0) + 20 * TU_TICKS);

	zassert_ok(sleep_on_tx_end_ret,
		   "the client could not sleep the RAL from the end event");
	zassert_not_null(tx_end_of(h[1]), "the second transmission never ended");
	zassert_equal(tx_end_ok(h[1])->schedule_tx_end.command_status,
		      RSTX_CORE_SUCCESS,
		      "the transmission after the sleep ended %d",
		      (int)tx_end_ok(h[1])->schedule_tx_end.command_status);
}

/*
 * The receive twin. A reception queued behind a transmission its
 * client slept the RAL at is submitted to a woken RAL and concludes as
 * a reception with nothing to hear does, rather than as one the RAL
 * refused.
 */
ZTEST(core_exec, test_a_slept_ral_is_woken_for_a_reception)
{
	rstx_system_instant_t t0;
	static const uint8_t pay[1] = { 0x70 };
	struct rstx_core_packet *p[2];
	rstx_core_handle_t h_tx;
	rstx_core_handle_t h_rx;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p[0] = pkt_with(pay, sizeof(pay));
	p[1] = pkt_with(pay, sizeof(pay));
	h_tx = schedule_tx_ok(8, p[0]);
	h_rx = schedule_rx_ok(8, p[1]);
	sleep_on_tx_end = h_tx;
	rstx_sim_advance_to(&ether, sys2rad(t0) + 20 * TU_TICKS);

	zassert_ok(sleep_on_tx_end_ret,
		   "the client could not sleep the RAL from the end event");
	zassert_not_null(rx_end_of(h_rx), "the reception never ended");
	zassert_equal(rx_end_ok(h_rx)->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "the reception after the sleep ended %d",
		      (int)rx_end_ok(h_rx)->schedule_rx_end.command_status);
}

/*
 * A wake the RAL refuses concludes the action as a refused
 * submission does - a transmission with ERROR_TX_FAILED, a reception
 * with ERROR_RX_FAILED - and the same refusal is what the RAL
 * answers at its own intake, so no action is submitted to a RAL
 * still in SLEEP.
 */
ZTEST(core_exec, test_a_refused_wake_fails_the_action)
{
	rstx_system_instant_t t0;
	static const uint8_t pay[1] = { 0x66 };
	struct rstx_core_packet *p[3];
	rstx_core_handle_t h[2];
	rstx_core_handle_t h_rx;

	set_tu();
	t0 = set_tref_in(100);
	schedule_tf_ok(32, t0);
	p[0] = pkt_with(pay, sizeof(pay));
	p[1] = pkt_with(pay, sizeof(pay));
	p[2] = pkt_with(pay, sizeof(pay));
	h[0] = schedule_tx_ok(8, p[0]);
	h[1] = schedule_tx_ok(8, p[1]);
	h_rx = schedule_rx_ok(8, p[2]);
	sleep_on_tx_end = h[0];
	rstx_sim_node_set_fail_wakes(&node_a, RSTX_SIM_FAIL_ARMS_ALWAYS);
	rstx_sim_advance_to(&ether, sys2rad(t0) + 30 * TU_TICKS);

	zassert_ok(sleep_on_tx_end_ret,
		   "the client could not sleep the RAL from the end event");
	zassert_not_null(tx_end_of(h[1]), "the second transmission never ended");
	zassert_equal(tx_end_ok(h[1])->schedule_tx_end.command_status,
		      RSTX_CORE_ERROR_TX_FAILED,
		      "a transmission whose wake was refused ended %d",
		      (int)tx_end_ok(h[1])->schedule_tx_end.command_status);
	zassert_not_null(rx_end_of(h_rx), "the reception never ended");
	zassert_equal(rx_end_ok(h_rx)->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_RX_FAILED,
		      "a reception whose wake was refused ended %d",
		      (int)rx_end_ok(h_rx)->schedule_rx_end.command_status);
	zassert_false(node_a.radio_awake, "the refused wake woke the radio");
}

/*
 * An instant Core derives by adding an interval to its reference is
 * reduced to the counter width where it is formed, so what crosses to
 * the RAL is a RalInstant. The slot below starts ten TU after a
 * reference 2216 ticks short of 2^24, so its target is formed past the
 * top of a 24-bit counter and the reduced value is small.
 *
 * Nothing on air can tell the two apart - the RAL differences the target
 * after discarding the bits above the width, and the simulator reduces
 * it again before it converts it to the medium's time - so the frame
 * lands where it belongs either way, and that half is asserted as the
 * control that the recorded value is the one the transmission used. The
 * rule is the other half: the target node A's RAL hands its port,
 * recorded at the one boundary a suite owns, is exactly the reduced sum.
 */
ZTEST(core_exec, test_a_derived_instant_crosses_to_the_ral_reduced_to_the_counter_width)
{
	struct rstx_sim_config cfg;
	static const uint8_t pay[2] = { 0x21, 0x24 };
	const uint64_t top = (uint64_t)1 << 24;
	const rstx_system_instant_t t0 = 34375u; /* 16775000 radio ticks */
	rstx_system_instant_t tref;
	uint64_t t_formed;
	uint64_t t_pta;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *rx;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 24;
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;

	set_tu();
	rstx_sim_advance_to(&ether, sys2rad(t0 - 100u));
	tref = set_tref_in(100);
	zassert_equal(tref, t0);
	zassert_true(sys2rad(t0) < top, "the reference itself is below 2^24");

	/* Formed as tref_radio + 10 * coreTuSize, past 2^24. */
	t_formed = sys2rad(t0) + 10u * TU_TICKS;
	zassert_true(t_formed >= top, "the target is formed past 2^24");
	t_pta = t_formed & (top - 1u);

	schedule_tf_ok(32, t0);
	schedule_skip_status(10, false, RSTX_CORE_SUCCESS);

	p = pkt_with(pay, sizeof(pay));
	b_make_buffer();
	b_listen(t_pta, GUARD);

	zassert_equal(recorded_tx_arms, 0, "a transmission armed early");
	h = schedule_tx_ok(8, p);
	zassert_equal(recorded_tx_arms, 1,
		      "the transmission was armed %u time(s) at intake",
		      recorded_tx_arms);
	zassert_equal(recorded_tx_at, t_pta,
		      "Core handed its RAL the target 0x%llx, formed as 0x%llx; "
		      "the reduced instant is 0x%llx",
		      (unsigned long long)recorded_tx_at,
		      (unsigned long long)t_formed,
		      (unsigned long long)t_pta);

	rstx_sim_advance_to(&ether, t_formed + FRAME_TICKS(sizeof(pay)) + 500);

	e = tx_end_of(h);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS);
	rx = b_evt_from(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx, "peer RX did not conclude");
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "peer did not receive the frame");
	zassert_equal(rx->rx_schedule_end.t_rx, t_pta,
		      "PTA 0x%llx, expected the reduced target 0x%llx",
		      (unsigned long long)rx->rx_schedule_end.t_rx,
		      (unsigned long long)t_pta);
	b_check_psdu(pay, sizeof(pay), 10);
}


/*
 * The receive twin of the case above. A reception's two window edges
 * are instants Core derives from its slot's target - the early edge by
 * subtracting the guard from it, the late edge by adding the window's
 * span to it - and each is reduced to the counter width where it is
 * formed. The target is itself a reduced instant, so an edge's own
 * reduction is visible only where the edge's arithmetic leaves the
 * counter's range: a late edge past the top of the counter, or an early
 * edge below zero. On a 24-bit counter and a reference 2216 ticks short
 * of 2^24, the slot at TUC 4 has its target 264 ticks below the top and
 * the slot at TUC 5 has it 224 ticks past it, each inside one guard of
 * the wrap, so each test below puts exactly one edge across it.
 *
 * The reference comes from a Set, which confirms nothing, so the late
 * edge carries no drift term and lies exactly one guard past the target;
 * that is what lets both edges be asserted as values. As above, a frame
 * sent at the reduced target is received whichever edges Core formed,
 * and that half is the control that the recorded window is the one the
 * reception used; the rule is the other half.
 */
static void derived_window_case(uint32_t tuc, bool late_edge_crosses)
{
	struct rstx_sim_config cfg;
	static const uint8_t pay[2] = { 0x21, 0x25 };
	const uint64_t top = (uint64_t)1 << 24;
	const uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	const rstx_system_instant_t t0 = 34375u; /* 16775000 radio ticks */
	rstx_system_instant_t tref;
	uint64_t target;
	uint64_t min_formed;
	uint64_t max_formed;
	struct rstx_core_packet *p;
	rstx_core_handle_t h;
	const struct rstx_core_event *e;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 24;
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;

	set_tu();
	rstx_sim_advance_to(&ether, sys2rad(t0 - 100u));
	tref = set_tref_in(100);
	zassert_equal(tref, t0);

	/* The slot target as Core carries it, already reduced, and the
	 * two edges formed from it by the guard to either side. */
	target = (sys2rad(t0) + tuc * TU_TICKS) & (top - 1u);
	min_formed = target - guard;
	max_formed = target + guard;
	if (late_edge_crosses) {
		zassert_true(target >= guard && max_formed >= top,
			     "only the late edge leaves the counter's range");
	} else {
		zassert_true(target < guard && max_formed < top,
			     "only the early edge leaves the counter's range");
	}

	schedule_tf_ok(32, t0);
	schedule_skip_status(tuc, false, RSTX_CORE_SUCCESS);

	p = pkt_create();
	b_make_buffer();

	zassert_equal(recorded_rx_arms, 0, "a reception armed early");
	h = schedule_rx_ok(10, p);
	zassert_equal(recorded_rx_arms, 1,
		      "the reception was armed %u time(s) at intake",
		      recorded_rx_arms);
	zassert_equal(recorded_rx_min_at, min_formed & (top - 1u),
		      "Core handed its RAL the early edge 0x%llx, formed as "
		      "0x%llx; the reduced instant is 0x%llx",
		      (unsigned long long)recorded_rx_min_at,
		      (unsigned long long)min_formed,
		      (unsigned long long)(min_formed & (top - 1u)));
	zassert_equal(recorded_rx_max_at, max_formed & (top - 1u),
		      "Core handed its RAL the late edge 0x%llx, formed as "
		      "0x%llx; the reduced instant is 0x%llx",
		      (unsigned long long)recorded_rx_max_at,
		      (unsigned long long)max_formed,
		      (unsigned long long)(max_formed & (top - 1u)));

	b_send(target, tuc, pay, sizeof(pay));
	rstx_sim_advance_to(&ether, sys2rad(t0) + tuc * TU_TICKS +
					   FRAME_TICKS(sizeof(pay)) + 500);

	e = rx_end_of(h);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the frame at the reduced target was not received");
	zassert_equal(p->data_len, sizeof(pay));
	zassert_mem_equal(p->data, pay, sizeof(pay));
}

/*
 * A reception whose target lies 264 ticks below the top of a 24-bit
 * counter has its late edge formed past the top, and the edge node A's
 * RAL hands its port is the reduced one exactly.
 */
ZTEST(core_exec, test_a_late_edge_past_the_top_crosses_to_the_ral_reduced)
{
	derived_window_case(4u, true);
}

/*
 * A reception whose target lies 224 ticks past the top of a 24-bit
 * counter, and so is reduced to 224, has its early edge formed below
 * zero, and the edge node A's RAL hands its port is the reduced one
 * exactly.
 */
ZTEST(core_exec, test_an_early_edge_below_zero_crosses_to_the_ral_reduced)
{
	derived_window_case(5u, false);
}

/*
 * The target a synchronization moves a queued slot to is an instant
 * Core derives as well - the slot's target plus the reference's
 * correction - and it is reduced to the counter width where it is
 * formed. The correction is itself formed modulo the width, so a sync
 * that moves the grid BACKWARDS corrects every queued slot by a value
 * just short of 2^RAL_TICK_COUNTER_WIDTH, and the sum leaves the
 * counter's range for every slot lying further ahead than the grid
 * moved. That is the ordinary case rather than a corner on every
 * counter narrower than the 64-bit type the sum is carried in, so it
 * needs no counter narrowed for the purpose: 32 bits shows it. At 64
 * bits the type's own wrap is the reduction and nothing distinguishes a
 * site that skipped it.
 *
 * The reception at TUC 0 hears the peer's frame 100 ticks before the
 * instant the reference placed it, and the client synchronizes from
 * inside that reception's end event, the one instant at which the
 * transmission behind it is still queued. The transmission then goes
 * to the RAL at the adopted grid's target, and what node A's RAL hands
 * its port, recorded at the one boundary a suite owns, is that target
 * reduced exactly. As in the cases above, the frame airs at the reduced
 * instant whichever value Core formed, and that half is the control
 * that the recorded value is the one the transmission used.
 */
ZTEST(core_exec, test_a_retargeted_slot_crosses_to_the_ral_reduced)
{
	struct rstx_sim_config cfg;
	static const uint8_t in_pay[2] = { 0x21, 0x26 };
	static const uint8_t out_pay[2] = { 0x21, 0x27 };
	const uint64_t shift = 100u;
	uint64_t top;
	rstx_system_instant_t t0;
	uint64_t rx_pta;
	uint64_t tx_pta;
	uint64_t t_formed;
	struct rstx_core_packet *p_rx;
	struct rstx_core_packet *p_tx;
	rstx_core_handle_t h_rx;
	rstx_core_handle_t h_tx;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *rx;
	int b_base;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 32;
	top = (uint64_t)1 << cfg.tick_counter_width;
	record_a_port = true;
	core_exec_setup(&cfg);
	record_a_port = false;

	set_tu();
	t0 = set_tref_in(100);
	rx_pta = sys2rad(t0);
	/* The queued slot's target on the adopted grid, and the sum Core
	 * forms it as: the old target plus a correction of -shift carried
	 * modulo the width. */
	tx_pta = sys2rad(t0 + 16u) - shift;
	t_formed = sys2rad(t0 + 16u) + (top - shift);
	zassert_true(t_formed >= top,
		     "the moved target is formed past the counter's top");
	zassert_equal(t_formed & (top - 1u), tx_pta);

	schedule_tf_ok(64, t0);
	p_rx = pkt_create();
	p_tx = pkt_with(out_pay, sizeof(out_pay));
	h_rx = schedule_rx_ok(16, p_rx);
	h_tx = schedule_tx_ok(16, p_tx);
	sync_on_rx_end = h_rx;

	b_make_buffer();
	b_send(rx_pta - shift, 0u, in_pay, sizeof(in_pay));
	zassert_equal(recorded_tx_arms, 0, "a transmission armed early");
	rstx_sim_advance_to(&ether, rx_pta + FRAME_TICKS(sizeof(in_pay)) + 500);

	e = rx_end_of(h_rx);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal(e->schedule_rx_end.command_status, RSTX_CORE_SUCCESS,
		      "the early frame was not received");
	zassert_equal(sync_on_rx_end_ret, 0,
		      "the sync from inside the end event returned %d",
		      sync_on_rx_end_ret);
	zassert_equal(recorded_tx_arms, 1,
		      "the queued transmission was armed %u time(s) after "
		      "the reception", recorded_tx_arms);
	zassert_equal(recorded_tx_at, tx_pta,
		      "Core handed its RAL the target 0x%llx, formed as 0x%llx; "
		      "the reduced instant is 0x%llx",
		      (unsigned long long)recorded_tx_at,
		      (unsigned long long)t_formed,
		      (unsigned long long)tx_pta);

	b_base = b_evt_cnt;
	b_listen(tx_pta, GUARD);
	rstx_sim_advance_to(&ether, tx_pta + FRAME_TICKS(sizeof(out_pay)) + 500);

	e = tx_end_of(h_tx);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS);
	rx = b_evt_from(b_base, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(rx, "peer RX did not conclude");
	zassert_equal(rx->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "peer did not receive the frame");
	zassert_equal(rx->rx_schedule_end.t_rx, tx_pta,
		      "PTA 0x%llx, expected the adopted grid's target 0x%llx",
		      (unsigned long long)rx->rx_schedule_end.t_rx,
		      (unsigned long long)tx_pta);
}
