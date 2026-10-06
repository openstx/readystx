/*
 * ReadySTX - RAL Execution Service conformance suite (ral-executor.md)
 *
 * Assertions target the event sequence delivered through the callback
 * registered at rstx_ral_init(), the normative surface of the C
 * binding. Virtual time moves only inside rstx_sim_advance_to().
 *
 * Sim timing model under test (rstx_sim_config_default): 16 MHz ticks,
 * min_schedule_lead 640, 128 ticks per PSDU octet, 2 CRC octets,
 * detection interval 1600 past rx_max_at (its PHY-characteristic
 * part).
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

#define REC_MAX_EVENTS 32

struct evt_rec {
	struct rstx_ral_event evts[REC_MAX_EVENTS];
	int count;
};

static struct rstx_sim_ether ether;
static struct rstx_sim_node node_a;
static struct rstx_sim_node node_b;
static struct rstx_ral ral_a;
static struct rstx_ral ral_b;
/* The port descriptors the two instances are bound to, as the simulated
 * platform hands them to rstx_ral_init(). */
static const struct rstx_ral_port *port_a;
static const struct rstx_ral_port *port_b;
static struct evt_rec rec_a;
static struct evt_rec rec_b;

/* The PSDU trigger indexes a test lists; the request points at it. */
static uint16_t rx_trig[8];
static uint8_t mem_a[300];
static uint8_t mem_b[300];
static uint8_t mem_c[300];
/* Copies taken before a delivery, so what it left alone can be
 * compared against what was there. */
static uint8_t before_b[300];
static uint8_t before_c[300];
/* A receive buffer smaller than a frame the ether can carry, with
 * room behind it that no PacketBuffer names: the delivery writes
 * `buffer_data` directly, so writing past the buffer is only
 * visible from outside it. */
#define SMALL_BUF_SIZE 16
static uint8_t mem_small[64];

static struct rstx_ral_packet_buffer *pb_a;
static struct rstx_ral_packet_buffer *pb_b;

/* ------------------------------------------------------------------ */
/* Event recorder                                                      */
/* ------------------------------------------------------------------ */

/*
 * In-callback command issuance (commands may be issued from the event
 * callback). Armed per test; evt_cb performs the action once,
 * synchronously from inside the recorded event's delivery.
 */
static struct {
	bool cancel_on_tx_accepted;
	bool cancel_on_rx_accepted;
	int cancel_ret;
	bool tx_on_rx_end;
	bool tx_on_cancelled;
	struct rstx_ral_packet_buffer *tx_pb;
	uint64_t tx_at;
	int tx_ret;
} cb_action;

/*
 * The suite's general in-callback probe: one function, run from inside
 * the delivery of the first event of the armed id, with the command
 * function's own return value kept for the test to assert. Every
 * command settles its own state before it reports it, and that order
 * is observable from nowhere else: seen from outside the callback, a
 * state update made before the emission and one made after it look the
 * same.
 */
typedef void (*probe_fn_t)(struct rstx_ral *ral,
			   const struct rstx_ral_event *event);

/* Never a command return value, so "the probe issued no command" is
 * distinguishable from "the command succeeded". */
#define PROBE_RET_UNSET 0x5a5a

static struct {
	probe_fn_t fn;
	enum rstx_ral_event_id on;
	struct rstx_ral *ral; /* the instance the probe is armed for */
	int runs;
	int ret; /* what the command issued from inside returned */
	struct rstx_ral_packet_buffer *pb; /* arguments for the probes below */
	uint64_t at;
	uint16_t until;
	uint32_t channel;
} probe;

static void probe_arm(struct rstx_ral *ral, enum rstx_ral_event_id on,
		      probe_fn_t fn)
{
	probe.fn = fn;
	probe.on = on;
	probe.ral = ral;
	probe.runs = 0;
	probe.ret = PROBE_RET_UNSET;
}

static void probe_expect_ran(void)
{
	zassert_equal(probe.runs, 1, "the in-callback probe ran %d times",
		      probe.runs);
}

/* A schedule command's terminal event reporting CANCELLED, either
 * direction. Used by the in-callback action below, which runs before
 * evt_status() is in scope. */
static bool evt_is_cancelled_end(const struct rstx_ral_event *e)
{
	return (e->id == RSTX_RAL_EVT_TX_SCHEDULE_END &&
		e->tx_schedule_end.command_status == RSTX_RAL_CANCELLED) ||
	       (e->id == RSTX_RAL_EVT_RX_SCHEDULE_END &&
		e->rx_schedule_end.command_status == RSTX_RAL_CANCELLED);
}

static void evt_cb(struct rstx_ral *ral, const struct rstx_ral_event *event,
		   void *user_data)
{
	struct evt_rec *rec = user_data;

	zassert_true(rec->count < REC_MAX_EVENTS, "event recorder overflow");
	rec->evts[rec->count++] = *event;

	if (probe.fn != NULL && probe.ral == ral && event->id == probe.on) {
		probe_fn_t fn = probe.fn;

		probe.fn = NULL; /* one shot, so a probe cannot recurse */
		probe.runs++;
		fn(ral, event);
	}
	if (cb_action.cancel_on_tx_accepted &&
	    event->id == RSTX_RAL_EVT_COMMAND_STATUS &&
	    event->command_status.command_id == RSTX_RAL_CMD_TX_SCHEDULE &&
	    event->command_status.command_status == RSTX_RAL_ACCEPTED) {
		cb_action.cancel_on_tx_accepted = false;
		cb_action.cancel_ret = rstx_ral_cancel(ral);
	}
	if (cb_action.cancel_on_rx_accepted &&
	    event->id == RSTX_RAL_EVT_COMMAND_STATUS &&
	    event->command_status.command_id == RSTX_RAL_CMD_RX_SCHEDULE &&
	    event->command_status.command_status == RSTX_RAL_ACCEPTED) {
		cb_action.cancel_on_rx_accepted = false;
		cb_action.cancel_ret = rstx_ral_cancel(ral);
	}
	if (cb_action.tx_on_rx_end &&
	    event->id == RSTX_RAL_EVT_RX_SCHEDULE_END &&
	    event->rx_schedule_end.command_status == RSTX_RAL_SUCCESS) {
		struct rstx_ral_tx_params p = {
			.packet = cb_action.tx_pb,
			.tx_at = cb_action.tx_at,
			.packet_implicit_commit = true,
		};

		cb_action.tx_on_rx_end = false;
		cb_action.tx_ret = rstx_ral_tx_schedule(ral, &p);
	}
	if (cb_action.tx_on_cancelled && evt_is_cancelled_end(event)) {
		struct rstx_ral_tx_params p = {
			.packet = cb_action.tx_pb,
			.tx_at = cb_action.tx_at,
			.packet_implicit_commit = true,
		};

		cb_action.tx_on_cancelled = false;
		cb_action.tx_ret = rstx_ral_tx_schedule(ral, &p);
	}
}

static void rec_reset(struct evt_rec *rec)
{
	rec->count = 0;
}

static const struct rstx_ral_event *rec_evt(const struct evt_rec *rec, int idx)
{
	zassert_true(idx < rec->count, "event %d missing (count %d)",
		     idx, rec->count);
	return &rec->evts[idx];
}

static enum rstx_ral_status evt_status(const struct rstx_ral_event *e)
{
	switch (e->id) {
	case RSTX_RAL_EVT_COMMAND_STATUS:
		return e->command_status.command_status;
	case RSTX_RAL_EVT_RX_SCHEDULE_END:
		return e->rx_schedule_end.command_status;
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		return e->tx_schedule_end.command_status;
	case RSTX_RAL_EVT_TX_DATA_COMMIT_END:
		return e->tx_data_commit_end.command_status;
	case RSTX_RAL_EVT_PRESCHEDULE_END:
		return e->preschedule_end.command_status;
	case RSTX_RAL_EVT_CANCEL_END:
		return e->cancel_end.command_status;
	case RSTX_RAL_EVT_BUFFER_DELETE_END:
		return e->buffer_delete_end.command_status;
	case RSTX_RAL_EVT_STATE_WAKEUP_END:
		return e->state_wakeup_end.command_status;
	case RSTX_RAL_EVT_STATE_SLEEP_END:
		return e->state_sleep_end.command_status;
	case RSTX_RAL_EVT_STATE_GET_END:
		return e->state_get_end.command_status;
	case RSTX_RAL_EVT_TIME_INSTANT_NOW_END:
		return e->time_instant_now_end.command_status;
	case RSTX_RAL_EVT_CONF_SET_END:
		return e->conf_set_end.command_status;
	case RSTX_RAL_EVT_CONF_GET_END:
		return e->conf_get_end.command_status;
	default:
		zassert_true(false, "unexpected event id %d", e->id);
		return RSTX_RAL_FAILURE;
	}
}

static void expect_count(const struct evt_rec *rec, int count)
{
	zassert_equal(rec->count, count, "expected %d events, got %d",
		      count, rec->count);
}

static void expect_evt(const struct evt_rec *rec, int idx,
		       enum rstx_ral_event_id id, enum rstx_ral_status status)
{
	const struct rstx_ral_event *e = rec_evt(rec, idx);

	zassert_equal(e->id, id, "event %d: id %d, expected %d",
		      idx, e->id, id);
	zassert_equal(evt_status(e), status,
		      "event %d: status %d, expected %d",
		      idx, evt_status(e), status);
}

static void expect_cmd_status(const struct evt_rec *rec, int idx,
			      enum rstx_ral_cmd_id command_id,
			      enum rstx_ral_status status)
{
	const struct rstx_ral_event *e = rec_evt(rec, idx);

	zassert_equal(e->id, RSTX_RAL_EVT_COMMAND_STATUS,
		      "event %d: id %d, expected CommandStatus", idx, e->id);
	zassert_equal(e->command_status.command_id, command_id,
		      "event %d: command_id %d, expected %d",
		      idx, e->command_status.command_id, command_id);
	zassert_equal(e->command_status.command_status, status,
		      "event %d: status %d, expected %d",
		      idx, e->command_status.command_status, status);
}

static void expect_rx_success(const struct evt_rec *rec, int idx,
			      rstx_ral_instant_t t_rx)
{
	const struct rstx_ral_event *e = rec_evt(rec, idx);

	zassert_equal(e->id, RSTX_RAL_EVT_RX_SCHEDULE_END,
		      "event %d: id %d, expected RxEnd", idx, e->id);
	zassert_equal(e->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "event %d: status %d, expected SUCCESS",
		      idx, e->rx_schedule_end.command_status);
	zassert_equal(e->rx_schedule_end.t_rx, t_rx,
		      "event %d: t_rx %llu, expected %llu", idx,
		      (unsigned long long)e->rx_schedule_end.t_rx,
		      (unsigned long long)t_rx);
}

/* What a recorded reception delivered: a reception concluding SUCCESS
 * sets the buffer's `psdu_length` to the PSDU it delivered before its
 * end event. */
static uint16_t rx_delivered(const struct evt_rec *rec, int idx,
			     const struct rstx_ral_packet_buffer *pb)
{
	const struct rstx_ral_event *e = rec_evt(rec, idx);

	zassert_equal(e->id, RSTX_RAL_EVT_RX_SCHEDULE_END,
		      "event %d: id %d, expected RxEnd", idx, e->id);
	return pb->psdu_length;
}

static void expect_rx_data(const struct evt_rec *rec, int idx,
			   uint16_t psdu_index)
{
	const struct rstx_ral_event *e = rec_evt(rec, idx);

	zassert_equal(e->id, RSTX_RAL_EVT_RX_DATA_AVAILABLE,
		      "event %d: id %d, expected RxData", idx, e->id);
	zassert_equal(e->rx_data_available.psdu_index, psdu_index,
		      "event %d: psdu_index %u, expected %u",
		      idx, e->rx_data_available.psdu_index, psdu_index);
}

/* ------------------------------------------------------------------ */
/* Probes and fixtures                                                 */
/* ------------------------------------------------------------------ */

/*
 * RAL_State_Get_Command is the spec's only state observation primitive.
 * The probe validates the event shape and removes its own event so
 * recorded command sequences stay exact.
 */
static enum rstx_ral_state probe_state(struct rstx_ral *ral,
				       struct evt_rec *rec)
{
	int prev = rec->count;
	const struct rstx_ral_event *e;
	enum rstx_ral_state state;

	zassert_ok(rstx_ral_state_get(ral));
	zassert_equal(rec->count, prev + 1, "state_get emitted %d events",
		      rec->count - prev);
	e = &rec->evts[prev];
	zassert_equal(e->id, RSTX_RAL_EVT_STATE_GET_END,
		      "state_get: id %d", e->id);
	zassert_equal(e->state_get_end.command_status, RSTX_RAL_SUCCESS,
		      "state_get: status %d", e->state_get_end.command_status);
	state = e->state_get_end.ral_state;
	rec->count = prev;
	return state;
}

/* Time probe via RAL_Time_Instant_Now; valid outside SLEEP only. */
static rstx_ral_instant_t probe_now(struct rstx_ral *ral, struct evt_rec *rec)
{
	int prev = rec->count;
	const struct rstx_ral_event *e;
	rstx_ral_instant_t instant;

	zassert_ok(rstx_ral_time_instant_now(ral));
	zassert_equal(rec->count, prev + 1, "instant_now emitted %d events",
		      rec->count - prev);
	e = &rec->evts[prev];
	zassert_equal(e->id, RSTX_RAL_EVT_TIME_INSTANT_NOW_END,
		      "instant_now: id %d", e->id);
	zassert_equal(e->time_instant_now_end.command_status, RSTX_RAL_SUCCESS,
		      "instant_now: status %d",
		      e->time_instant_now_end.command_status);
	instant = e->time_instant_now_end.instant;
	rec->count = prev;
	return instant;
}

static void wake(struct rstx_ral *ral, struct evt_rec *rec)
{
	int prev = rec->count;

	zassert_ok(rstx_ral_state_wakeup(ral));
	zassert_equal(rec->count, prev + 1, "wakeup emitted %d events",
		      rec->count - prev);
	expect_evt(rec, prev, RSTX_RAL_EVT_STATE_WAKEUP_END, RSTX_RAL_SUCCESS);
	rec->count = prev;
}

/*
 * Declare the partition a RAL binding no cipher realises: the plain
 * region is the whole PSDU less its frame check sequence, at the
 * buffer's whole room up to the PHY's maximum, the longest PSDU a
 * schedule takes. A schedule on a buffer with no partition is rejected, so
 * every buffer this suite transmits from or receives into carries one; the
 * declaration's length stands in for no frame, since without a cipher nothing
 * translates a boundary against it.
 */
static void plain_partition(struct rstx_ral *ral, struct evt_rec *rec,
			    struct rstx_ral_packet_buffer *pb)
{
	int prev = rec->count;
	uint16_t room = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
	uint16_t fcs = ral->port->psdu_fcs_octets;

	if (room > ral->port->phy_max_psdu_length) {
		room = ral->port->phy_max_psdu_length;
	}
	zassert_ok(rstx_ral_buffer_configure_regions(ral, pb,
						     (uint16_t)(room - fcs), 0,
						     room));
	zassert_equal(rec->count, prev + 1,
		      "configure_regions emitted %d events",
		      rec->count - prev);
	rec->count = prev;
	pb->psdu_length = 0;
}

static struct rstx_ral_packet_buffer *make_buffer(struct rstx_ral *ral,
						  struct evt_rec *rec,
						  uint8_t *mem, uint16_t size)
{
	int prev = rec->count;
	const struct rstx_ral_event *e;
	struct rstx_ral_packet_buffer *pb;

	zassert_ok(rstx_ral_buffer_create(ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  mem, size));
	zassert_equal(rec->count, prev + 1, "buffer_create emitted %d events",
		      rec->count - prev);
	e = &rec->evts[prev];
	zassert_equal(e->id, RSTX_RAL_EVT_BUFFER_CREATE_END,
		      "buffer_create: id %d", e->id);
	zassert_equal(e->buffer_create_end.command_status, RSTX_RAL_SUCCESS,
		      "buffer_create: status %d", e->buffer_create_end.command_status);
	pb = e->buffer_create_end.packet_buffer;
	zassert_not_null(pb, "buffer_create: NULL packet buffer");
	rec->count = prev;
	plain_partition(ral, rec, pb);
	return pb;
}

static void fill_psdu(struct rstx_ral_packet_buffer *pb, uint16_t len,
		      uint8_t seed)
{
	for (uint16_t i = 0; i < len; i++) {
		pb->psdu[i] = (uint8_t)(seed + i);
	}
	pb->psdu_length = len;
}

/* A reception into `pb`, its `psdu_length` at the buffer's whole PSDU
 * room up to the PHY's maximum, which is what the intake measures against
 * that maximum. What the reception accepts is the length the partition
 * was declared at, so a test that wants a smaller one declares it. */
static struct rstx_ral_rx_params mk_rx(struct rstx_ral_packet_buffer *pb,
				       rstx_ral_instant_t rx_min_at,
				       rstx_ral_instant_t rx_max_at)
{
	struct rstx_ral_rx_params p = {
		.packet = pb,
		.rx_min_at = rx_min_at,
		.rx_max_at = rx_max_at,
	};

	if (pb != NULL && pb->buffer_size > (uint16_t)(pb->psdu - pb->buffer_data)) {
		uint16_t room = (uint16_t)(pb->buffer_size -
					   (uint16_t)(pb->psdu - pb->buffer_data));

		/* No more than the PHY carries: a reception declared past
		 * its maximum is rejected. */
		pb->psdu_length = MIN(room, ether.cfg.phy_max_psdu_length);
	}
	return p;
}

/*
 * A scanning reception whose window covers every frame a test sends
 * after rx_min_at. A scan is judged against its window as any reception
 * is, so a frame whose PTA followed rx_max_at would end it
 * ERROR_PTA_TIMEOUT rather than be received. The span is far longer
 * than any test runs.
 */
#define SCAN_SPAN (1ull << 32)

static struct rstx_ral_rx_params mk_scan(struct rstx_ral_packet_buffer *pb,
					 rstx_ral_instant_t rx_min_at)
{
	struct rstx_ral_rx_params p = mk_rx(pb, rx_min_at,
					    rx_min_at + SCAN_SPAN);

	p.scan = true;
	return p;
}

static int tx_schedule(struct rstx_ral *ral, struct rstx_ral_packet_buffer *pb,
		       rstx_ral_instant_t tx_at, bool implicit)
{
	struct rstx_ral_tx_params p = {
		.packet = pb,
		.tx_at = tx_at,
		.packet_implicit_commit = implicit,
	};

	return rstx_ral_tx_schedule(ral, &p);
}

/* End-of-frame instant for a PTA and PSDU length (sim timing model). */
static uint64_t frame_end(uint64_t pta, uint16_t psdu_length)
{
	return pta + ((uint64_t)psdu_length + ether.cfg.crc_octets) *
	       ether.cfg.ticks_per_octet;
}

static uint64_t lead(void)
{
	return ether.cfg.min_schedule_lead;
}

static void env_setup(const struct rstx_sim_config *cfg)
{
	memset(&cb_action, 0, sizeof(cb_action));
	memset(&probe, 0, sizeof(probe));
	rstx_sim_ether_init(&ether, cfg);
	port_a = rstx_sim_node_init(&node_a, &ether);
	zassert_ok(rstx_ral_init(&ral_a, port_a, evt_cb, &rec_a));
	port_b = rstx_sim_node_init(&node_b, &ether);
	zassert_ok(rstx_ral_init(&ral_b, port_b, evt_cb, &rec_b));
	rec_reset(&rec_a);
	rec_reset(&rec_b);
	pb_a = make_buffer(&ral_a, &rec_a, mem_a, sizeof(mem_a));
	pb_b = make_buffer(&ral_b, &rec_b, mem_b, sizeof(mem_b));
}

static void ral_exec_before(void *fixture)
{
	ARG_UNUSED(fixture);
	env_setup(NULL);
}

ZTEST_SUITE(ral_exec, NULL, NULL, ral_exec_before, NULL, NULL);

/* ------------------------------------------------------------------ */
/* States and state commands                                           */
/* ------------------------------------------------------------------ */

/* SLEEP is the initial RAL state; port init leaves the radio
 * hardware asleep. The count and the exclusivity the Overview states
 * beside it are walked by test_state_get_reports_all_states instead,
 * which is where all four states are reachable. */
ZTEST(ral_exec, test_initial_state_is_sleep)
{
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "fresh RAL not in SLEEP");
	zassert_false(node_a.radio_awake, "radio awake after init");
	expect_count(&rec_a, 0);
}

/* State_Get reports each of the four states along the transition
 * chain SLEEP -> IDLE -> PENDING -> RUNNING -> IDLE and never
 * transitions the state itself. */
ZTEST(ral_exec, test_state_get_reports_all_states)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	rec_reset(&rec_a);
	zassert_ok(rstx_ral_state_get(&ral_a));
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_GET_END, RSTX_RAL_SUCCESS);
	zassert_equal(rec_evt(&rec_a, 0)->state_get_end.ral_state,
		      RSTX_RAL_STATE_SLEEP, "state_get: not SLEEP");

	/* Repeated query returns the same state: no transition (085). */
	zassert_ok(rstx_ral_state_get(&ral_a));
	zassert_equal(rec_evt(&rec_a, 1)->state_get_end.ral_state,
		      RSTX_RAL_STATE_SLEEP, "state_get transitioned state");

	wake(&ral_a, &rec_a);
	zassert_ok(rstx_ral_state_get(&ral_a));
	zassert_equal(rec_evt(&rec_a, 2)->state_get_end.ral_state,
		      RSTX_RAL_STATE_IDLE, "not IDLE after wakeup");

	fill_psdu(pb_a, len, 0x20);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	zassert_ok(rstx_ral_state_get(&ral_a));
	zassert_equal(rec_evt(&rec_a, 4)->state_get_end.ral_state,
		      RSTX_RAL_STATE_PENDING, "not PENDING after accept");

	rstx_sim_advance_to(&ether, tx_at - lead());
	zassert_ok(rstx_ral_state_get(&ral_a));
	zassert_equal(rec_evt(&rec_a, 5)->state_get_end.ral_state,
		      RSTX_RAL_STATE_RUNNING, "not RUNNING at ramp-up");

	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	zassert_ok(rstx_ral_state_get(&ral_a));
	zassert_equal(rec_evt(&rec_a, 7)->state_get_end.ral_state,
		      RSTX_RAL_STATE_IDLE, "not IDLE after lifecycle close");
	expect_count(&rec_a, 8);
}

/*
 * Wakeup/sleep transitions and their NOT_ALLOWED rejections in
 * every other state. */
ZTEST(ral_exec, test_state_wakeup_sleep_transitions)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	/* Sleep while already in SLEEP (081). */
	rec_reset(&rec_a);
	zassert_true(rstx_ral_state_sleep(&ral_a) < 0, "sleep ok in SLEEP");
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_SLEEP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "state changed by rejected sleep");

	/* SLEEP -> IDLE (079, 080). */
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_state_wakeup(&ral_a));
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_WAKEUP_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after wakeup");
	zassert_true(node_a.radio_awake, "radio not operational after wakeup");

	/* Wakeup while not in SLEEP (078). */
	rec_reset(&rec_a);
	zassert_true(rstx_ral_state_wakeup(&ral_a) < 0, "wakeup ok in IDLE");
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_WAKEUP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "state changed by rejected wakeup");

	/* IDLE -> SLEEP (082, 083). */
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_state_sleep(&ral_a));
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_SLEEP_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "not SLEEP after sleep");
	zassert_false(node_a.radio_awake, "radio awake after sleep");

	/* Both commands rejected in PENDING and RUNNING (078, 081). */
	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x21);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rec_reset(&rec_a);
	zassert_true(rstx_ral_state_wakeup(&ral_a) < 0, "wakeup ok in PENDING");
	zassert_true(rstx_ral_state_sleep(&ral_a) < 0, "sleep ok in PENDING");
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_WAKEUP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_STATE_SLEEP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);

	rstx_sim_advance_to(&ether, tx_at - lead());
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "not RUNNING at ramp-up");
	zassert_true(rstx_ral_state_wakeup(&ral_a) < 0, "wakeup ok in RUNNING");
	zassert_true(rstx_ral_state_sleep(&ral_a) < 0, "sleep ok in RUNNING");
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_STATE_WAKEUP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_STATE_SLEEP_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);

	/* The rejected state commands did not disturb the active TX. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 5);
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after lifecycle close");
}

static void probe_schedule_tx(struct rstx_ral *ral,
			      const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	probe.ret = tx_schedule(ral, probe.pb, probe.at, true);
}

/* The transition to IDLE is what "making the radio operational and ready
 * for commands" means, and the WakeupEnd event reports a transition that
 * has already happened - so a schedule command issued from inside that
 * callback, the first moment a client learns the radio is up, is
 * ACCEPTED and reaches the air. Only a re-entrant client can see the
 * order at all: from outside the callback, a state written before the
 * emission and one written after it are the same state. */
ZTEST(ral_exec, test_schedule_from_wakeup_callback)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	fill_psdu(pb_a, len, 0x27);
	probe.pb = pb_a;
	probe.at = tx_at;
	probe_arm(&ral_a, RSTX_RAL_EVT_STATE_WAKEUP_END, probe_schedule_tx);

	rec_reset(&rec_a);
	zassert_ok(rstx_ral_state_wakeup(&ral_a));
	probe_expect_ran();
	zassert_ok(probe.ret,
		   "schedule from WakeupEnd rejected: the RAL was still in "
		   "SLEEP at the event announcing it had left it");

	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_WAKEUP_END, RSTX_RAL_SUCCESS);
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* The sleep direction of the same rule, and the one where reporting
 * first would be dangerous rather than merely wrong. The transition to
 * SLEEP precedes the SleepEnd event, so a schedule command issued from
 * inside that callback is REJECTED - the radio's power saving has
 * already been entered by the time the client hears about it, and a
 * command the RAL accepted there would arm a radio that is down. */
ZTEST(ral_exec, test_schedule_from_sleep_callback)
{
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x2B);
	probe.pb = pb_a;
	probe.at = rstx_sim_now(&ether) + 20000;
	probe_arm(&ral_a, RSTX_RAL_EVT_STATE_SLEEP_END, probe_schedule_tx);

	rec_reset(&rec_a);
	zassert_ok(rstx_ral_state_sleep(&ral_a));
	probe_expect_ran();
	zassert_true(probe.ret < 0,
		     "schedule from SleepEnd ACCEPTED: the RAL still read IDLE "
		     "at the event announcing it had left it, and the port's "
		     "sleep() had already run");

	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_STATE_SLEEP_END, RSTX_RAL_SUCCESS);
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_false(node_a.radio_awake, "radio awake after sleep");
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "an operation was armed on a sleeping radio");
}

/* "making the radio operational" is not free on a real part - a
 * frequency reference has to start - and on this oracle it costs
 * whatever the platform says it costs. What the cost buys is that
 * "ready for commands" is dated by a clock that has MOVED: an instant
 * that cleared the intake bound before the wakeup does not clear it
 * afterwards, and the client is not told which side of the wake it
 * computed its target on. A platform whose wake is free (the default)
 * cannot show this at all. */
ZTEST(ral_exec, test_wakeup_costs_time)
{
	struct rstx_sim_config cfg;
	const uint64_t latency = 5000;
	uint64_t before;
	uint64_t inside;

	rstx_sim_config_default(&cfg);
	cfg.wake_latency = latency;
	env_setup(&cfg);

	before = rstx_sim_now(&ether);
	/* Legal for the clock the client can read before it wakes: past
	 * the intake bound, and comfortably so. */
	inside = before + latency / 2u + lead();
	zassert_true(inside > before + lead(), "target not legal before wake");

	wake(&ral_a, &rec_a);
	zassert_equal(rstx_sim_now(&ether), before + latency,
		      "wakeup cost %llu ticks, expected %llu",
		      (unsigned long long)(rstx_sim_now(&ether) - before),
		      (unsigned long long)latency);
	zassert_equal(probe_now(&ral_a, &rec_a),
		      (rstx_ral_instant_t)(before + latency),
		      "radio time does not report the wake's own cost");

	/* The same instant, after the wake it was computed before. */
	fill_psdu(pb_a, 8, 0x51);
	rec_reset(&rec_a);
	zassert_true(tx_schedule(&ral_a, pb_a, inside, true) < 0,
		     "a target the wakeup consumed was still ACCEPTED");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "rejected TX armed a radio operation");

	/* Measured from the clock the wake left behind, it is accepted. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a,
			       (rstx_ral_instant_t)(before + latency + lead() +
						    1000u),
			       true),
		   "a target past the intake bound of the post-wake clock was "
		   "rejected");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
}

/*
 * The tick counter is guaranteed monotonic only while the RAL is NOT
 * in SLEEP, so a platform whose counter stops for the sleep is as
 * conforming as one whose counter runs - and the difference is
 * invisible at the interface. That invisible difference is an obstacle
 * to sleeping the radio, and this runs it in full as two nodes on one
 * medium: the sleeper keeps the grid it had, schedules against it, and
 * every command it issues succeeds while its transmission lands where
 * nobody is listening.
 *
 * The two halves differ in the platform's clock behaviour and in
 * nothing else - same instants, same schedule, same order - which is
 * what makes the miss attributable to the counter rather than to the
 * test.
 */
static void sleep_grid_case(enum rstx_sim_sleep_clock clock, bool expect_rx)
{
	struct rstx_sim_config cfg;
	const uint64_t slept = 100000;
	const uint64_t pta = 200000;
	const uint64_t guard = 800;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	rstx_sim_config_default(&cfg);
	cfg.sleep_clock = clock;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	/* A sleeps through an interval it will never account for. */
	zassert_ok(rstx_ral_state_sleep(&ral_a));
	rstx_sim_advance(&ether, slept);
	rec_reset(&rec_a);
	wake(&ral_a, &rec_a);
	zassert_equal(node_a.clock_lost,
		      (clock == RSTX_SIM_SLEEP_CLOCK_STOPS) ? slept : 0u,
		      "clock ledger %llu after a %llu-tick sleep",
		      (unsigned long long)node_a.clock_lost,
		      (unsigned long long)slept);

	/* B never slept, so its window is where the network expects the
	 * frame. A aims at the same instant, read off its own counter. */
	rx = mk_rx(pb_b, (rstx_ral_instant_t)(pta - guard),
		   (rstx_ral_instant_t)(pta + guard));
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx), "B rx rejected");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	fill_psdu(pb_a, len, 0x62);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, (rstx_ral_instant_t)pta, true),
		   "A tx rejected");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	rstx_sim_advance_to(&ether, pta + slept + 100000u);

	/* Nothing told A. Its transmission concluded normally whichever
	 * platform it was running on, which is the point: a device that
	 * lost the grid has no status that says so. */
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	if (expect_rx) {
		expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
			   RSTX_RAL_SUCCESS);
	} else {
		expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
			   RSTX_RAL_ERROR_DETECTION_TIMEOUT);
	}
}

/*
 * The simulator arm that declares no continuity, which is a platform
 * the counter's monotonicity guarantee - stated only outside SLEEP -
 * does not reach across the sleep. Its counter stops for the sleep, so
 * the grid it keeps is behind the network's by exactly the slept
 * interval and its transmission misses a window nobody moved.
 */
ZTEST(ral_exec, test_stopped_clock_moves_the_grid_a_sleeper_kept)
{
	sleep_grid_case(RSTX_SIM_SLEEP_CLOCK_STOPS, false);
}

/*
 * The other conforming platform, on the same instants, and the
 * simulator arm that declares continuity. Its counter runs across the
 * sleep, so a target derived before the sleep means the same instant
 * after it, the grid survives and the frame is received - which is what
 * makes the miss above attributable to the counter rather than to the
 * schedule.
 */
ZTEST(ral_exec, test_running_clock_carries_the_grid_across_a_sleep)
{
	sleep_grid_case(RSTX_SIM_SLEEP_CLOCK_RUNS, true);
}

/* ------------------------------------------------------------------ */
/* Schedule intake rejection                                           */
/* ------------------------------------------------------------------ */

/* Both schedule commands are rejected in SLEEP with a single
 * synchronous CmdStatus REJECTED. */
ZTEST(ral_exec, test_schedule_rejected_in_sleep)
{
	struct rstx_ral_rx_params rx = mk_rx(pb_a, 10000, 10600);

	fill_psdu(pb_a, 8, 0x30);
	rec_reset(&rec_a);

	zassert_true(tx_schedule(&ral_a, pb_a, 10000, true) < 0,
		     "TX accepted in SLEEP");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "RX accepted in SLEEP");
	expect_count(&rec_a, 2);
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "state changed by rejected schedule");
}

/*
 * An arm the platform refuses is a target the radio could not start at, a
 * rejection at INTAKE and not a failed operation. The port is armed BEFORE
 * ACCEPTED is emitted, so that a cancel issued from the synchronous ACCEPTED
 * callback finds an operation to abort; the price is that the arm can still
 * fail after the intake checks passed (on hardware: the target instant consumed
 * between validation and the arm). It must then leave nothing behind - one
 * CmdStatus REJECTED, no end event, still IDLE - because RxEnd's status range
 * has no value for an operation that never started. The single event per
 * refusal is what grades the order on both commands here: a RAL that emitted
 * ACCEPTED first would have to report the refusal behind it.
 */
ZTEST(ral_exec, test_refused_arm_rejects_at_intake)
{
	const uint64_t tx_at = 10000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_a, tx_at, tx_at + 600);

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x32);
	rec_reset(&rec_a);

	/* One refused RX arm and one refused TX arm. */
	rstx_sim_node_set_fail_arms(&node_a, 2);

	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "RX accepted with a refused arm");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "refused RX arm left a lifecycle open");

	rec_reset(&rec_a);
	zassert_true(tx_schedule(&ral_a, pb_a, tx_at, true) < 0,
		     "TX accepted with a refused arm");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "refused TX arm left a lifecycle open");

	/* Nothing was armed: no event follows either rejection. */
	rstx_sim_advance_to(&ether, tx_at + 2000);
	expect_count(&rec_a, 1);

	/* The refusals were per-arm; the radio works again. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at + 10000, true),
		   "TX rejected after the refusal budget");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	rstx_sim_advance_to(&ether, frame_end(tx_at + 10000, len) + 1);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_a, 2);
}

/*
 * Schedule commands are rejected in PENDING and RUNNING; the single
 * active command runs to completion undisturbed, one CmdStatus per
 * invocation, each naming the command it reports and carrying REJECTED
 * for every refusal, and no rejected invocation is followed by any other
 * event. */
ZTEST(ral_exec, test_schedule_rejected_while_active)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_a, tx_at + 5000, tx_at + 5600);

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x31);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* PENDING: second schedule attempts rejected. */
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "not PENDING");
	zassert_true(tx_schedule(&ral_a, pb_a, tx_at + 5000, true) < 0,
		     "second TX accepted in PENDING");
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "RX accepted in PENDING");
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	expect_cmd_status(&rec_a, 2, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	/* RUNNING: still rejected. */
	rstx_sim_advance_to(&ether, tx_at - lead());
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "not RUNNING");
	zassert_true(tx_schedule(&ral_a, pb_a, tx_at + 5000, true) < 0,
		     "second TX accepted in RUNNING");
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "RX accepted in RUNNING");
	expect_cmd_status(&rec_a, 3, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	expect_cmd_status(&rec_a, 4, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	/* Only the original invocation is closed by a terminal event. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 6);
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/*
 * Targets in the past or closer than now + min_schedule_lead are
 * rejected; the exact bound is accepted. */
ZTEST(ral_exec, test_schedule_rejected_past_or_close)
{
	const uint64_t now = 10000;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, 8, 0x32);
	rstx_sim_advance_to(&ether, now);
	rec_reset(&rec_a);

	/* TX: past target, one tick inside the lead, exactly at bound. */
	zassert_true(tx_schedule(&ral_a, pb_a, now - 100, true) < 0,
		     "past tx_at accepted");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_true(tx_schedule(&ral_a, pb_a, now + lead() - 1, true) < 0,
		     "too-close tx_at accepted");
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "state changed by rejected schedule");
	zassert_ok(tx_schedule(&ral_a, pb_a, now + lead(), true));
	expect_cmd_status(&rec_a, 2, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	/* RX: the same three cases anchored at rx_min_at. */
	rx = mk_rx(pb_a, now - 100, now + 500);
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "past rx_min_at accepted");
	expect_cmd_status(&rec_a, 5, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	rx = mk_rx(pb_a, now + lead() - 1, now + lead() + 500);
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "too-close rx_min_at accepted");
	expect_cmd_status(&rec_a, 6, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	rx = mk_rx(pb_a, now + lead(), now + lead() + 500);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	expect_cmd_status(&rec_a, 7, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_evt(&rec_a, 8, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 9, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_a, 10);
}

/*
 * The PSDU must fit inside the PacketBuffer from psdu_offset onwards,
 * and the bound is the buffer's own end - on a secured transmission
 * too, whose MIC the port airs from its own storage rather than from
 * the buffer. Both ends of it matter. A buffer sized
 * psdu_length + bufferSpaceMargin is what the Buffer Manager tells its
 * caller to allocate, so the PSDU that exactly fills such a buffer MUST
 * be transmittable; one octet more names an octet the buffer does not
 * have, and the intake refuses it before a lifecycle exists - the RAL
 * stays IDLE with no radio operation armed. */
ZTEST(ral_exec, test_tx_psdu_bounded_by_the_buffer)
{
	struct rstx_sim_config cfg;
	const uint64_t tx_at = 20000;
	const uint16_t size = 64;
	struct rstx_ral_packet_buffer *pb;
	uint16_t len;

	/* psdu_offset consumes part of bufferSpaceMargin, so the
	 * exact-fill PSDU is shorter than the buffer. */
	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	pb = make_buffer(&ral_a, &rec_a, mem_c, size);
	len = (uint16_t)(size - (uint16_t)(pb->psdu - pb->buffer_data));
	fill_psdu(pb, len, 0xF4);
	rec_reset(&rec_a);

	/* Exactly fills the buffer: accepted. Cancelled immediately, so
	 * the bound is proven at intake and nothing airs. */
	zassert_ok(tx_schedule(&ral_a, pb, tx_at, true),
		   "a PSDU exactly filling the buffer was rejected");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	/* One octet more ends past the buffer. The octet is never written:
	 * the intake refuses the transmission that would read it. */
	pb->psdu_length = (uint16_t)(len + 1u);
	zassert_true(tx_schedule(&ral_a, pb, tx_at, true) < 0,
		     "a PSDU ending one octet past the buffer was accepted");
	expect_count(&rec_a, 4);
	expect_cmd_status(&rec_a, 3, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "rejected TX armed a radio operation");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "rejected TX opened a lifecycle");
}

/*
 * On a PHY whose PSDU counts its frame check sequence, the sequence is
 * the PSDU's last octets and the port computes them. A transmission
 * shorter than the sequence has no place for it, so the intake REJECTS it
 * before a lifecycle opens - at both lengths below the width - and one of
 * exactly the width transmits. What goes on air in those positions is the
 * field the port computed over the octets ahead of it, not the octets the
 * client left there, and the receiver's PSDU ends with it at the length
 * the transmitter set.
 */
ZTEST(ral_exec, test_a_psdu_counting_its_fcs_ends_with_the_ports_field)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 10;
	const uint8_t *aired;
	uint16_t check = 0;
	uint8_t *rx;

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	env_setup(&cfg);
	zassert_equal(port_a->psdu_fcs_octets, 2);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	for (uint16_t short_len = 0; short_len < 2U; short_len++) {
		fill_psdu(pb_a, short_len, 0x10);
		rec_reset(&rec_a);
		zassert_true(tx_schedule(&ral_a, pb_a, pta, true) < 0,
			     "a %u-octet PSDU has no room for its FCS",
			     (unsigned)short_len);
		expect_count(&rec_a, 1);
		expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
				  RSTX_RAL_REJECTED);
		zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
			      "rejected TX armed a radio operation");
	}
	fill_psdu(pb_a, 2, 0x10);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true),
		   "a PSDU of the FCS alone was rejected");
	zassert_ok(rstx_ral_cancel(&ral_a));

	/* A frame, the client's octets in the FCS positions nonzero. */
	fill_psdu(pb_a, len, 0x60);
	{
		struct rstx_ral_rx_params rx_p =
			mk_rx(pb_b, pta + 100000 - 300, pta + 100000 + 300);

		rec_reset(&rec_b);
		zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx_p));
	}
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 100000, true));
	rstx_sim_advance_to(&ether, pta + 100000 +
				    (uint64_t)len * ether.cfg.ticks_per_octet);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(pb_b->psdu_length, len,
		      "the delivered length counts the FCS");

	zassert_true(rstx_sim_node_last_air_check(&node_a, &check),
		     "nothing aired");
	zassert_equal(rstx_sim_node_last_air(&node_a, &aired, NULL), len);
	zassert_mem_equal(aired, pb_a->psdu,
			  len - 2U, "the octets ahead of the FCS");
	zassert_equal(aired[len - 2U], (uint8_t)(check >> 8));
	zassert_equal(aired[len - 1U], (uint8_t)check);
	zassert_not_equal(aired[len - 2U],
			  pb_a->psdu[len - 2U],
			  "the client's octet went on air in the FCS");
	rx = pb_b->psdu;
	zassert_mem_equal(rx, aired, len, "the receiver's PSDU");
}

/* ------------------------------------------------------------------ */
/* TX lifecycle                                                        */
/* ------------------------------------------------------------------ */

/*
 * Accepted TX emits CmdStatus ACCEPTED synchronously, sits in PENDING,
 * enters RUNNING at ramp-up (readied in advance of tx_at), ends with
 * exactly one TxEnd SUCCESS and returns to IDLE; packet_implicit_commit = TRUE
 * completes without any explicit commit and never reports TX_DATA_LATE. */
ZTEST(ral_exec, test_tx_lifecycle_success)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x40);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));

	/* Intake status is synchronous and the only event so far. */
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "not PENDING after accept");

	rstx_sim_advance_to(&ether, tx_at - lead() - 1);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "left PENDING before ramp-up");
	expect_count(&rec_a, 1);

	rstx_sim_advance_to(&ether, tx_at - lead());
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "not RUNNING at ramp-up");
	expect_count(&rec_a, 1);
	zassert_true(node_a.last_tx_rampup_start < tx_at,
		     "radio not readied in advance of tx_at");

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) - 1);
	expect_count(&rec_a, 1);
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after lifecycle close");

	/* No more than one end event for the command (087): the count
	 * does not move once the lifecycle has closed. */
	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_a, 2);
}

/* ------------------------------------------------------------------ */
/* RX lifecycle and two-node ether                                     */
/* ------------------------------------------------------------------ */

/*
 * Node A transmits, node B receives. B's RxEnd SUCCESS reports t_rx
 * equal to the PTA node A targeted - the one anchor every timestamp the
 * RAL exchanges refers to, on both sides of the link - the octets that
 * go on air are the ones in A's own PacketBuffer, and they land in B's
 * PacketBuffer at psdu_offset AND IN NO OTHER MEMORY: the octets of
 * that buffer on either side of the PSDU, and the whole of a buffer
 * this reception never names, are compared against copies taken before
 * the frame went on air. One accepted command carries one PPDU: both
 * lifecycles close at the first frame and neither re-arms. */
ZTEST(ral_exec, test_rx_two_node_delivery)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	/* Non-zero PSDU offset makes the delivery-position check real.
	 * The margin covers it, which every port holds and the bind
	 * refuses a descriptor without. */
	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);
	zassert_equal((uint16_t)(pb_b->psdu - pb_b->buffer_data), 4, "psdu_offset not adopted");

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	/* What the delivery may NOT touch: every octet of B's own buffer
	 * outside the PSDU it is about to carry, and the whole of a third
	 * buffer no command of this test names. Both are file scope, so a
	 * delivery that scattered lands in one of them. */
	memset(mem_c, 0xC3, sizeof(mem_c));
	memcpy(before_b, mem_b, sizeof(before_b));
	memcpy(before_c, mem_c, sizeof(before_c));

	rx = mk_rx(pb_b, pta - 300, pta + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_count(&rec_b, 1);
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_PENDING,
		      "B not PENDING after accept");

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* Listening begins in advance of rx_min_at (019, 020). */
	zassert_true(node_b.last_listen_start < pta - 300,
		     "listening does not lead rx_min_at");
	rstx_sim_advance_to(&ether, node_b.last_listen_start - 1);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_PENDING,
		      "B left PENDING before listen start");
	rstx_sim_advance_to(&ether, node_b.last_listen_start);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "B not RUNNING at listen ramp-up");

	rstx_sim_advance_to(&ether, frame_end(pta, len) - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	/* B: terminal event only after ACCEPTED (039), t_rx = PTA (040)
	 * placed on air exactly at tx_at (047). */
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* PSDU delivered into B's buffer at psdu_offset, its length
	 * reported on the reception's own terminal event. */
	zassert_equal(rx_delivered(&rec_b, 1, pb_b), len,
		      "the reception did not report the delivered length");
	for (uint16_t i = 0; i < len; i++) {
		zassert_equal(mem_b[4 + i], (uint8_t)(0x50 + i),
			      "PSDU octet %u corrupted in delivery", i);
	}

	/* ... and into no other memory (109). */
	zassert_mem_equal(mem_b, before_b, 4,
			  "delivery wrote ahead of psdu_offset");
	zassert_mem_equal(mem_b + 4 + len, before_b + 4 + len,
			  sizeof(before_b) - 4 - len,
			  "delivery wrote past the PSDU");
	zassert_mem_equal(mem_c, before_c, sizeof(before_c),
			  "delivery reached a buffer it does not name");

	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "A not IDLE after lifecycle close");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "B not IDLE after lifecycle close");

	/* No further events from either closed lifecycle (087). */
	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_a, 2);
	expect_count(&rec_b, 2);
}

/* ------------------------------------------------------------------ */
/* Rmarker calibration                                                 */
/* ------------------------------------------------------------------ */

/*
 * Write a configuration attribute and consume the service's end event,
 * so a recorded command sequence stays exact.
 */
static void set_conf(struct rstx_ral *ral, struct evt_rec *rec,
		     enum rstx_ral_conf_attr attribute, uint32_t value)
{
	int prev = rec->count;
	const struct rstx_ral_event *e;

	zassert_ok(rstx_ral_conf_set(ral, attribute, value));
	zassert_equal(rec->count, prev + 1, "conf_set emitted %d events",
		      rec->count - prev);
	e = &rec->evts[prev];
	zassert_equal(e->id, RSTX_RAL_EVT_CONF_SET_END, "conf_set: id %d",
		      e->id);
	zassert_equal(e->conf_set_end.command_status, RSTX_RAL_SUCCESS,
		      "conf_set: status %d", e->conf_set_end.command_status);
	rec->count = prev;
}

/* A stored phyTxRmarkerOffset moves what goes on air. The correction is
 * applied where the operation is armed, so on a radio with no chain
 * latency of its own a stored value transmits earlier by exactly that
 * many ticks, ramp-up included, and node B - whose own receive
 * calibration is zero - hears the frame there. */
ZTEST(ral_exec, test_tx_rmarker_offset_moves_the_pta)
{
	const uint64_t tx_at = 20000;
	const uint32_t offset = 64;
	const uint64_t pta = tx_at - offset;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, tx_at - 300, tx_at + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x60);
	set_conf(&ral_a, &rec_a, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, offset);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));

	zassert_equal(node_a.last_tx_pta, pta,
		      "PTA %llu, expected tx_at less the stored offset",
		      (unsigned long long)node_a.last_tx_pta);
	zassert_equal(node_a.last_tx_rampup_start, pta - lead(),
		      "ramp-up did not move with the PTA");

	/* The frame ends where the moved PTA puts it, not where tx_at
	 * would have. */
	rstx_sim_advance_to(&ether, frame_end(pta, len) - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* The transmit intake bound carries the stored phyTxRmarkerOffset as an
 * unsigned term. The offset starts the transmission earlier and
 * lengthens the lead a command must give by exactly its value, both
 * edges pinned, and the frame the lengthened lead admits airs where the
 * offset puts it - its ramp-up at the intake instant itself; the
 * receive bound moves with neither. An offset with its top bit set
 * lengthens the lead by its whole value rather than shortening it, so a
 * target the nominal lead admits is refused. And the bound never drops
 * below one tick: on a port declaring no lead, with no offset stored, a
 * tx_at at the intake instant is refused and one a tick later
 * accepted. */
ZTEST(ral_exec, test_the_transmit_bound_carries_the_stored_offset)
{
	const uint64_t now = 10000;
	const uint32_t offset = 64;
	const uint32_t top_bit = 0x80000000u;
	const uint16_t len = 8;
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	uint64_t t;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x33);
	rstx_sim_advance_to(&ether, now);
	set_conf(&ral_a, &rec_a, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, offset);
	rec_reset(&rec_a);

	/* One tick short of the lengthened lead. */
	zassert_true(tx_schedule(&ral_a, pb_a, now + lead() + offset - 1,
				 true) < 0,
		     "a tx_at inside the offset-lengthened lead was accepted");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	/* The receive bound is the nominal lead whatever is stored for
	 * the transmit side. */
	rx = mk_rx(pb_a, now + lead(), now + lead() + 500);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	/* Exactly at the lengthened lead: the frame airs the offset before
	 * tx_at, so it ramps up at the intake instant. The reception above
	 * declared the buffer's whole room, so the frame's length is set
	 * again. */
	pb_a->psdu_length = len;
	zassert_ok(tx_schedule(&ral_a, pb_a, now + lead() + offset, true));
	expect_cmd_status(&rec_a, 4, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_equal(node_a.last_tx_pta, now + lead(),
		      "the PTA did not land the offset before tx_at");
	zassert_equal(node_a.last_tx_rampup_start, now,
		      "the ramp-up did not start at the intake instant");
	rstx_sim_advance_to(&ether, frame_end(now + lead(), len));
	expect_count(&rec_a, 6);
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* The top bit is part of the value, not a sign. */
	set_conf(&ral_a, &rec_a, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, top_bit);
	rec_reset(&rec_a);
	t = rstx_sim_now(&ether);
	zassert_true(tx_schedule(&ral_a, pb_a, t + lead() + offset, true) < 0,
		     "an offset with its top bit set shortened the lead");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "rejected TX armed a radio operation");
	expect_count(&rec_a, 1);

	/* The floor, on a port declaring no lead and no offset stored. */
	rstx_sim_config_default(&cfg);
	cfg.min_schedule_lead = 0;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x34);
	rec_reset(&rec_a);
	t = rstx_sim_now(&ether);
	zassert_true(tx_schedule(&ral_a, pb_a, t, true) < 0,
		     "a tx_at at the intake instant was accepted");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_ok(tx_schedule(&ral_a, pb_a, t + 1, true),
		   "a tx_at one tick ahead was refused under no lead");
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
}

/* The lead the transmit intake admits a target against is served as
 * the intake applies it - the schedule lead increased by the stored
 * phyTxRmarkerOffset, never below one tick - and the figure served is
 * the one the check uses: a tx_at exactly the served lead ahead is
 * accepted and one tick less is refused, with no offset stored, at two
 * stored ones and at the widest one, whose sum with the lead is wider
 * than 32 bits and is served whole - a lead the 64-bit counter can be
 * asked to clear. A port declaring no lead serves one tick. */
ZTEST(ral_exec, test_the_transmit_lead_is_served_as_the_intake_applies_it)
{
	const uint64_t now = 10000;
	const uint32_t offsets[] = { 0, 64, 1000, UINT32_MAX };
	struct rstx_sim_config cfg;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, 8, 0x33);
	rstx_sim_advance_to(&ether, now);

	for (size_t i = 0; i < ARRAY_SIZE(offsets); i++) {
		uint64_t served;

		set_conf(&ral_a, &rec_a, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
			 offsets[i]);
		rec_reset(&rec_a);
		served = rstx_ral_tx_schedule_lead(&ral_a);
		zassert_equal(served, lead() + offsets[i],
			      "offset %u served %llu", offsets[i],
			      (unsigned long long)served);
		zassert_true(tx_schedule(&ral_a, pb_a, now + served - 1,
					 true) < 0,
			     "a tx_at inside the served lead was accepted");
		expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
				  RSTX_RAL_REJECTED);
		zassert_ok(tx_schedule(&ral_a, pb_a, now + served, true),
			   "a tx_at exactly the served lead ahead was refused");
		zassert_ok(rstx_ral_cancel(&ral_a));
	}

	rstx_sim_config_default(&cfg);
	cfg.min_schedule_lead = 0;
	env_setup(&cfg);
	zassert_equal(rstx_ral_tx_schedule_lead(&ral_a), 1u,
		      "a port declaring no lead did not serve one tick");
}

/*
 * The two accuracy bounds a binding declares are promises about its own
 * placement and its own measurement, and this takes each promise from
 * the descriptor of the port the instance is bound to and holds the port
 * to it in the same run. The transmitted PPDU's PTA lands within
 * `TX_PLACEMENT_ACCURACY` of `tx_at`, and the `t_rx` the receiver
 * reports lands within `TRX_MEASUREMENT_ACCURACY` of the instant that
 * PTA was on air. The oracle declares zero for both, which is what makes
 * the assertion exact rather than a bound nothing could miss: it is the
 * same equality the `tx_at` and `t_rx` rules assert, with the tolerance
 * taken from the declared value instead of assumed.
 */
ZTEST(ral_exec, test_the_pta_and_t_rx_land_within_the_bounds_the_port_declares)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, tx_at - 300, tx_at + 300);
	/* The bounds each bound port declares: the transmitter's for the
	 * placement, the receiver's for the measurement. */
	const uint64_t tx_bound = port_a->tx_placement_accuracy;
	const uint64_t rx_bound = port_b->trx_measurement_accuracy;
	uint64_t pta, t_rx, err;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x64);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + lead());

	pta = node_a.last_tx_pta;
	err = (pta > tx_at) ? pta - tx_at : tx_at - pta;
	zassert_true(err <= tx_bound,
		     "PTA %llu against tx_at %llu: %llu ticks off, the port "
		     "declared at most %llu",
		     (unsigned long long)pta, (unsigned long long)tx_at,
		     (unsigned long long)err, (unsigned long long)tx_bound);

	expect_count(&rec_b, 2);
	zassert_equal(rec_evt(&rec_b, 1)->id, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_equal(rec_evt(&rec_b, 1)->rx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS);
	t_rx = rec_evt(&rec_b, 1)->rx_schedule_end.t_rx;
	err = (t_rx > pta) ? t_rx - pta : pta - t_rx;
	zassert_true(err <= rx_bound,
		     "t_rx %llu against the PTA on air %llu: %llu ticks off, "
		     "the port declared at most %llu",
		     (unsigned long long)t_rx, (unsigned long long)pta,
		     (unsigned long long)err, (unsigned long long)rx_bound);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* A stored phyRxRmarkerOffset moves the RAL's determination of the
 * PTA - the reported t_rx, and with it the window's admission - and
 * not the air. Node A transmits uncalibrated, so the frame is on air
 * at tx_at and ends where its length puts it; what moves is B's
 * t_rx, by exactly the value B stored, and the moved determination
 * still falls inside the window B declared. */
ZTEST(ral_exec, test_rx_rmarker_offset_moves_t_rx)
{
	const uint64_t pta = 20000;
	const uint32_t offset = 32;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);
	set_conf(&ral_b, &rec_b, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET, offset);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	zassert_equal(node_a.last_tx_pta, pta,
		      "A stored no transmit calibration, so its PTA moved");

	/* The air did not move: the reception still concludes at the end
	 * of the frame the ether delivered. */
	rstx_sim_advance_to(&ether, frame_end(pta, len) - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta - offset);
}

/* ------------------------------------------------------------------ */
/* The channel an operation goes out on                                */
/* ------------------------------------------------------------------ */

/*
 * Write phyCurrentChannelInfo and consume the service's end event, so
 * a recorded command sequence stays exact. Returns the status the
 * event carried.
 */
static enum rstx_ral_status set_channel(struct rstx_ral *ral,
					struct evt_rec *rec, uint32_t channel)
{
	int prev = rec->count;
	const struct rstx_ral_event *e;
	enum rstx_ral_status status;

	(void)rstx_ral_conf_set(ral, RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				channel);
	zassert_equal(rec->count, prev + 1, "conf_set emitted %d events",
		      rec->count - prev);
	e = &rec->evts[prev];
	zassert_equal(e->id, RSTX_RAL_EVT_CONF_SET_END, "conf_set: id %d",
		      e->id);
	zassert_equal(e->conf_set_end.attribute,
		      RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
		      "conf_set: attribute %d", (int)e->conf_set_end.attribute);
	status = e->conf_set_end.command_status;
	rec->count = prev;
	return status;
}

/* Arm an RX window centred on a PTA, and leave the acceptance event in
 * the record as event 0 (the shape every test below asserts against). */
static void arm_rx_around(struct rstx_ral *ral, struct evt_rec *rec,
			  struct rstx_ral_packet_buffer *pb, uint64_t pta)
{
	struct rstx_ral_rx_params rx = mk_rx(pb, pta - 300, pta + 300);

	rec_reset(rec);
	zassert_ok(rstx_ral_rx_schedule(ral, &rx));
	expect_cmd_status(rec, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
}

/* The instant an unheard window gives up: rx_max_at plus the detection
 * interval (cfg detect_interval 1600). */
static uint64_t miss_deadline(uint64_t pta)
{
	return pta + 300 + ether.cfg.detect_interval;
}

/*
 * The channel is APPLIED, not merely stored. Two nodes agreeing on a
 * channel exchange a frame; the same two with the receiver left
 * behind on the old channel exchange nothing, and that window gives
 * up on its detection deadline having heard no frame at all.
 *
 * This is the test that makes every other claim about channels
 * observable: on an ether that matches no channels, a port that never
 * programs the radio's frequency produces exactly the transcript of one
 * that does.
 */
ZTEST(ral_exec, test_channel_decides_who_hears_the_frame)
{
	const uint64_t heard = 20000;
	const uint64_t unheard = 40000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	zassert_equal(set_channel(&ral_a, &rec_a, 11), RSTX_RAL_SUCCESS,
		      "A refused channel 11");
	zassert_equal(set_channel(&ral_b, &rec_b, 11), RSTX_RAL_SUCCESS,
		      "B refused channel 11");

	arm_rx_around(&ral_b, &rec_b, pb_b, heard);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, heard, true));
	rstx_sim_advance_to(&ether, frame_end(heard, len));

	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, heard);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* Same pair, same window, one channel apart. */
	zassert_equal(set_channel(&ral_b, &rec_b, 12), RSTX_RAL_SUCCESS,
		      "B refused channel 12");
	arm_rx_around(&ral_b, &rec_b, pb_b, unheard);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, unheard, true));

	rstx_sim_advance_to(&ether, frame_end(unheard, len));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_b, 1); /* nothing locked: no frame on 12 */

	rstx_sim_advance_to(&ether, miss_deadline(unheard));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);
}

/* The write that changes channel, issued from the one instant a
 * timer-free stack has for it. */
static void probe_set_channel(struct rstx_ral *ral,
			      const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	probe.ret = rstx_ral_conf_set(
		ral, RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO, probe.channel);
}

/*
 * Where a channel change fits at all. The service refuses a write
 * while the RAL is PENDING or RUNNING, so the only instant at which a
 * running client may change channel is between two operations - and
 * the RAL has already returned to IDLE when it emits a schedule
 * command's end event, so a write issued from INSIDE that callback is
 * served. The value then reaches the next operation armed, and
 * nothing before it.
 *
 * A client that waits for the callback to return instead gets nothing
 * in this stack: Core arms the next action from the same delivery
 * (src/core/core_exec.c), and the RAL is PENDING again by the time
 * control comes back.
 */
ZTEST(ral_exec, test_channel_change_between_operations_reaches_the_next_one)
{
	const uint64_t first = 20000;
	const uint64_t stale = 40000;
	const uint64_t caught_up = 60000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	zassert_equal(set_channel(&ral_a, &rec_a, 11), RSTX_RAL_SUCCESS,
		      "A refused channel 11");
	zassert_equal(set_channel(&ral_b, &rec_b, 11), RSTX_RAL_SUCCESS,
		      "B refused channel 11");

	arm_rx_around(&ral_b, &rec_b, pb_b, first);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, first, true));

	/* The hop rides A's own end event. */
	probe.channel = 12;
	probe_arm(&ral_a, RSTX_RAL_EVT_TX_SCHEDULE_END, probe_set_channel);
	rstx_sim_advance_to(&ether, frame_end(first, len));
	probe_expect_ran();
	zassert_equal(probe.ret, 0,
		      "the channel write inside the end event returned %d",
		      probe.ret);

	/* Accepted, and accepted THERE: the end event of the operation
	 * it followed is still in the record ahead of it. */
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CONF_SET_END, RSTX_RAL_SUCCESS);
	expect_rx_success(&rec_b, 1, first);

	/* B stayed on 11 and hears nothing of A's next frame. */
	arm_rx_around(&ral_b, &rec_b, pb_b, stale);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, stale, true));
	rstx_sim_advance_to(&ether, miss_deadline(stale));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	/* B follows, and the two are back on air together. */
	zassert_equal(set_channel(&ral_b, &rec_b, 12), RSTX_RAL_SUCCESS,
		      "B refused channel 12");
	arm_rx_around(&ral_b, &rec_b, pb_b, caught_up);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, caught_up, true));
	rstx_sim_advance_to(&ether, frame_end(caught_up, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, caught_up);
}

/*
 * The defensive half of the channel rule: an operation goes out on the
 * channel it was ACCEPTED with. This state is UNREACHABLE through the
 * commands, and deliberately so - the service refuses a write while the
 * RAL is PENDING or RUNNING, which is the Configuration Service's own
 * busy rule and is precisely the span
 * an accepted operation occupies, so nothing can compete with one.
 * The latch it pins therefore guards against a relaxation rather than
 * against a defect. No change under consideration performs it, though
 * such a relaxation would oblige a sentence nobody has written. Under
 * such a relaxation a port reading the live attribute rather than the
 * one latched at the arm would move an accepted operation's channel
 * with every status still reporting SUCCESS.
 *
 * rstx_sim_node_force_channel() therefore writes the port's attribute
 * store behind the service that would refuse it: it is the state a
 * relaxed intake rule would produce, and the only way this tree can
 * reach it today. One side moves per phase, never both, so a platform
 * comparing live values instead of latched ones has a mismatch to fail
 * on.
 */
ZTEST(ral_exec, test_armed_channel_survives_a_later_write)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;

	/* Phase 1: the transmitter's attribute moves after its arm. */
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);
	zassert_equal(set_channel(&ral_a, &rec_a, 11), RSTX_RAL_SUCCESS,
		      "A refused channel 11");
	zassert_equal(set_channel(&ral_b, &rec_b, 11), RSTX_RAL_SUCCESS,
		      "B refused channel 11");

	arm_rx_around(&ral_b, &rec_b, pb_b, pta);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_node_force_channel(&node_a, 12);

	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* Phase 2: the receiver's does. */
	env_setup(NULL);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);
	zassert_equal(set_channel(&ral_a, &rec_a, 11), RSTX_RAL_SUCCESS,
		      "A refused channel 11");
	zassert_equal(set_channel(&ral_b, &rec_b, 11), RSTX_RAL_SUCCESS,
		      "B refused channel 11");

	arm_rx_around(&ral_b, &rec_b, pb_b, pta);
	rstx_sim_node_force_channel(&node_b, 12);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/*
 * A zero-span window (rx_max_at equal to rx_min_at) is the window of
 * one instant and ACCEPTED - every span is a window, and this one is
 * its smallest. The shape is not a curiosity: a client with no timing
 * uncertainty asks for exactly this, and a Core built with
 * CONFIG_READYSTX_CORE_RX_GUARD_TICKS of 0 would make it every synced
 * RX. Both window edges are inclusive, so a frame whose PTA lands on
 * the one instant the window has is inside it at both edges at once
 * and the reception succeeds.
 */
ZTEST(ral_exec, test_rx_zero_span_window_accepted)
{
	const uint64_t pta = 60000;
	const uint16_t len = 10;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x60);

	rx = mk_rx(pb_b, pta, pta);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_count(&rec_b, 1);
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	rstx_sim_advance_to(&ether, frame_end(pta, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
}

/*
 * A window whose rx_max_at reads BELOW rx_min_at is accepted and runs
 * across the counter's wrap. Its end is the first instant at or after
 * rx_min_at whose counter reading is rx_max_at - on a 16-bit counter,
 * 2^16 - 600 ticks after rx_min_at for an rx_max_at 600 below it - so
 * a frame whose PTA reads above rx_max_at is inside the window, and an
 * empty window concludes ERROR_DETECTION_TIMEOUT at that end increased
 * by the PHY-characteristic interval and not one tick earlier. At the
 * 64-bit width the ports run on, an rx_max_at one below rx_min_at is
 * the same window, and a frame far past rx_max_at's value is received
 * in it.
 */
ZTEST(ral_exec, test_rx_inverted_window_runs_across_the_wrap)
{
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	const uint16_t len = 10;
	const uint64_t span16 = (1ull << 16) - 600u;
	rstx_ral_instant_t now;
	uint64_t deadline;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x61);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_b, &rec_b);
	zassert_equal(now, 4000, "sim clock moved under the test");

	/* A frame whose PTA reads 1000 ticks above rx_max_at. */
	rx = mk_rx(pb_b, now + 1000u, now + 400u);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "an inverted window was refused");
	expect_count(&rec_b, 1);
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(tx_schedule(&ral_a, pb_a, now + 1400u, true));
	rstx_sim_advance_to(&ether, frame_end(now + 1400u, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, now + 1400u);

	/* An empty one runs to the end the wrap gives it. */
	now = probe_now(&ral_b, &rec_b);
	zassert_equal(now, rstx_sim_now(&ether), "counter and ether apart");
	deadline = rstx_sim_now(&ether) + 1000u + span16 +
		   ether.cfg.detect_interval;
	rx = mk_rx(pb_b, now + 1000u, now + 400u);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_advance_to(&ether, deadline - 1u);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	/* The full counter width the ports run on. */
	env_setup(NULL);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x62);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_b, &rec_b);
	rx = mk_rx(pb_b, now + 1000u, now + 999u);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "a 64-bit inverted window was refused");
	zassert_ok(tx_schedule(&ral_a, pb_a, now + 50000u, true));
	rstx_sim_advance_to(&ether, frame_end(now + 50000u, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, now + 50000u);
}

/* A reception with scan = FALSE and no frame ends with
 * ERROR_DETECTION_TIMEOUT, in one end event, exactly at
 * rx_max_at + detection interval, and the RAL returns to IDLE. The radio
 * operation is back to NONE by then, but on a completion-driven status
 * the oracle cleared it before it reported, so that is the oracle's own
 * bookkeeping rather than evidence of the abort ordering: what carries
 * that ordering is test_schedule_from_cancelled_callback. */
ZTEST(ral_exec, test_rx_detection_timeout)
{
	const uint64_t rx_min = 20000;
	const uint64_t rx_max = 20500;
	const uint64_t deadline = rx_max + 1600; /* cfg detect_interval */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_max);

	wake(&ral_b, &rec_b);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	rstx_sim_advance_to(&ether, deadline - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	/* The platform released the operation. This is the oracle's own
	 * bookkeeping rather than evidence of the abort rule: on a
	 * completion-driven status the simulator clears the operation
	 * before it reports, so nothing the RAL does can leave it
	 * armed. What pins the abort ordering is the client-side test
	 * below (test_schedule_from_cancelled_callback). */
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "radio op still armed");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after detection timeout");

	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_b, 2);
}

/* The detection interval is anchored at rx_min_at, so it reaches the
 * deadline through rx_max_at and the window span enters it exactly
 * once. A window two orders of magnitude wider than the one above
 * therefore concludes at the same offset past its own rx_max_at, not
 * a span later - the difference between bounding a discovery slot and
 * overrunning it. */
ZTEST(ral_exec, test_rx_detection_deadline_ignores_window_span)
{
	const uint64_t rx_min = 20000;
	const uint64_t rx_max = 120000;    /* span 100000, not 500 */
	const uint64_t deadline = rx_max + 1600; /* cfg detect_interval */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_max);

	wake(&ral_b, &rec_b);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	rstx_sim_advance_to(&ether, deadline - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "radio op still armed");
}

/* A scan = TRUE reception keeps listening far past the scan = FALSE
 * detection deadline - no detection interval ends it - and the declared
 * window still bounds the PTA: a frame detected with its PTA past
 * rx_max_at ends the scan ERROR_PTA_TIMEOUT at the instant it is
 * detected, which on this ether is its PTA, with t_rx zero and no data
 * event for the positions it requested, since nothing of the PSDU was
 * received. */
ZTEST(ral_exec, test_rx_scan_survives_detection_deadline)
{
	const uint64_t pta = 60000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, 1000, 1500);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x60);

	rx.scan = true;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 0;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* Way past rx_max_at + detection interval: no timeout event. */
	rstx_sim_advance_to(&ether, 50000);
	expect_count(&rec_b, 1);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "scan gave up listening");

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, pta - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, pta);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_PTA_TIMEOUT);
	zassert_equal(rec_evt(&rec_b, 1)->rx_schedule_end.t_rx, 0,
		      "a PTA timeout reported a timestamp");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "a PTA timeout must end the scan");

	/* The late frame concludes nothing more. */
	rstx_sim_advance_to(&ether, frame_end(pta, len) + 5000);
	expect_count(&rec_b, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* A scan listens indefinitely until a successful or a failed
 * reception, or until the command is cancelled. All three are here,
 * and the last two are what make the sentence a bound rather than a
 * promise of a frame. */
ZTEST(ral_exec, test_rx_scan_terminations)
{
	const uint64_t pta0 = 40000;
	const uint64_t pta = 60000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	/* A successful reception ends the scan with the frame's own
	 * PTA. */
	fill_psdu(pb_a, len, 0x60);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta0, true));
	rstx_sim_advance_to(&ether, frame_end(pta0, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta0);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "a successful reception must end the scan");

	/* A failed reception ends the scan: the frame is corrupted, so it
	 * is a reception the client never gets, and the RAL still leaves
	 * RUNNING for IDLE with the corruption status. */
	fill_psdu(pb_a, len, 0x61);
	rx = mk_scan(pb_b, rstx_sim_now(&ether) + 1000);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_node_corrupt_next_rx(&node_b);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_CORRUPTED);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "a failed reception must end the scan");

	/* A cancel ends the one that hears nothing at all - the only other
	 * way out, since no detection deadline applies to a scan. */
	rec_reset(&rec_b);
	rx = mk_scan(pb_b, rstx_sim_now(&ether) + 1000);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_advance(&ether, 100000);
	expect_count(&rec_b, 1);
	zassert_ok(rstx_ral_cancel(&ral_b));
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_CANCELLED);
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "a cancelled scan must close its lifecycle");
}

/* On a reception the receive window bounds, frame_timeout is a duration
 * measured from rx_max_at. A frame whose end stays within
 * rx_max_at + frame_timeout succeeds even when it exceeds
 * PTA + frame_timeout; one that overruns rx_max_at + frame_timeout ends
 * with ERROR_FRAME_TIMEOUT. Both windows below are scan = FALSE; the
 * scanning case is test_rx_scan_frame_deadline_from_rx_max_at. */
ZTEST(ral_exec, test_rx_frame_timeout_from_rx_max_at)
{
	const uint16_t len = 6; /* frame air time (6 + 2) * 128 = 1024 */
	const uint64_t pta1 = 20000;
	const uint64_t pta2 = 40000;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);

	/* Anchor proof: end = pta + 1024 > pta + 800 but
	 * <= (rx_max_at = pta + 300) + 800: SUCCESS. */
	rx = mk_rx(pb_b, pta1 - 300, pta1 + 300);
	rx.frame_timeout = 800;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta1, true));
	rstx_sim_advance_to(&ether, frame_end(pta1, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta1);

	/* Overrun: end = pta + 1024 > (rx_max_at = pta + 300) + 700. */
	rx = mk_rx(pb_b, pta2 - 300, pta2 + 300);
	rx.frame_timeout = 700;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta2, true));
	rstx_sim_advance_to(&ether, frame_end(pta2, len));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "radio op still armed");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after frame timeout");
}

/*
 * A scanning reception's frame deadline is measured from rx_max_at,
 * as every reception's is - the Description sentence names that one
 * anchor and no scan exception.
 *
 * Both halves run a scan under a budget shorter than the PPDU, so the
 * anchor is the only thing that decides them - and each half is chosen
 * to come out the other way under an anchor at the detected PTA.
 */
ZTEST(ral_exec, test_rx_scan_frame_deadline_from_rx_max_at)
{
	const uint16_t len = 8; /* air time (8 + 2) * 128 = 1280 */
	const uint64_t pta1 = 60000;
	const uint64_t pta2 = 120000;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x81);

	/* Delivered: the PPDU completes at 61280, inside the deadline of
	 * rx_max_at 61000 + 1000. Anchored at the PTA the deadline is
	 * 61000, spent 280 ticks before the frame ends. */
	rx = mk_rx(pb_b, 1200, 61000);
	rx.scan = true;
	rx.frame_timeout = 1000;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta1, true));
	rstx_sim_advance_to(&ether, frame_end(pta1, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta1);

	/* And it is still a deadline: a budget shorter than the PPDU cuts
	 * the same scan short. WHERE it cuts is what says which anchor it
	 * runs from - rx_max_at is 200 ticks behind the PTA and the
	 * deadline 1000 ticks behind the PTA, so octet 6, complete at
	 * pta + 896, is reported. Anchored at the PTA the deadline is
	 * pta + 800 and no octet of this frame could be. */
	rx = mk_rx(pb_b, 62000, pta2 + 200);
	rx.scan = true;
	rx.frame_timeout = 800;
	rx.psdu_trigger_count = 2;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 6;
	rx_trig[1] = 7;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta2, true));
	rstx_sim_advance_to(&ether, frame_end(pta2, len));

	/* cmd status, RxData(6), RxEnd(FRAME_TIMEOUT) - and no RxData(7),
	 * whose octet completes at pta + 1024. */
	expect_count(&rec_b, 3);
	zassert_equal((int)rec_evt(&rec_b, 1)->id,
		      (int)RSTX_RAL_EVT_RX_DATA_AVAILABLE);
	zassert_equal(rec_evt(&rec_b, 1)->rx_data_available.psdu_index, 6);
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
}

/*
 * frame_timeout is an unsigned duration over RalInstant's range, and
 * every value is accepted whatever the window it hangs from, the
 * deadline being the window's end increased by it unwrapped. On a
 * 16-bit counter a frame_timeout of 2^16 - 1 - a deadline that, reduced
 * to the counter, would read one tick before the window's end and so
 * spend a frame's budget before the frame ended - leaves the frame the
 * window admits received whole. The largest value that is not negative,
 * 2^63 - 1, is accepted under the widest window either width allows,
 * and at 64 bits a frame arriving in such a window is received. 0 names
 * no deadline and is accepted under any window.
 */
ZTEST(ral_exec, test_rx_frame_timeout_takes_every_non_negative_value)
{
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	const uint16_t len = 10;
	rstx_ral_instant_t now;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x63);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_b, &rec_b);
	zassert_equal(now, 4000, "sim clock moved under the test");

	rx = mk_rx(pb_b, now + 1000u, now + 1600u);
	rx.frame_timeout = 0xFFFFu;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "a frame_timeout of a whole 16-bit period was refused");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(tx_schedule(&ral_a, pb_a, now + 1400u, true));
	rstx_sim_advance_to(&ether, frame_end(now + 1400u, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, now + 1400u);

	/* The widest window and the largest interval together. */
	now = probe_now(&ral_b, &rec_b);
	rx = mk_rx(pb_b, now + 1000u, now + 999u);
	rx.frame_timeout = (rstx_ral_instant_t)INT64_MAX;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "2^63 - 1 refused under the widest 16-bit window");
	zassert_ok(rstx_ral_cancel(&ral_b));
	rx.frame_timeout = 0;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "frame_timeout 0 refused");
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* The full counter width the ports run on: a window ending half a
	 * period out with the largest interval behind it, and a frame
	 * received inside it. */
	env_setup(NULL);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x64);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_b, &rec_b);
	rx = mk_rx(pb_b, now + 1000u, now + (1ull << 63));
	rx.frame_timeout = (rstx_ral_instant_t)INT64_MAX;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "2^63 - 1 refused under a window half a period long");
	zassert_ok(tx_schedule(&ral_a, pb_a, now + 50000u, true));
	rstx_sim_advance_to(&ether, frame_end(now + 50000u, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, now + 50000u);
}

/*
 * frame_timeout's Valid Range is RalInstant's, and every value of it is
 * a duration: 2^63 and 2^64 - 1, the half of the range a signed interval
 * type would read as negative, are accepted beside 2^63 - 1 under an
 * ordinary window, a zero-span one, on a scan and on a counter narrower
 * than the field, each opening a lifecycle the client then cancels. And
 * the deadline the largest of them names is held rather than wrapped: a
 * frame arriving in the window is received whole, where a deadline
 * reduced to the counter would land before the window's end and spend
 * the frame's budget before it began.
 */
ZTEST(ral_exec, test_rx_frame_timeout_takes_every_value)
{
	static const rstx_ral_instant_t values[] = {
		(rstx_ral_instant_t)INT64_MAX, 1ull << 63, UINT64_MAX,
	};
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	const uint16_t len = 10;
	rstx_ral_instant_t now;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	now = probe_now(&ral_b, &rec_b);

	for (size_t i = 0; i < ARRAY_SIZE(values); i++) {
		for (int shape = 0; shape < 3; shape++) {
			rx = mk_rx(pb_b, now + 1000u,
				   shape == 1 ? now + 1000u : now + 1600u);
			rx.scan = shape == 2;
			rx.frame_timeout = values[i];
			rec_reset(&rec_b);
			zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
				   "frame_timeout %llx refused (shape %d)",
				   (unsigned long long)values[i], shape);
			expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
					  RSTX_RAL_ACCEPTED);
			zassert_ok(rstx_ral_cancel(&ral_b));
		}
	}

	/* The largest value names a deadline held at the last instant the
	 * ether's clock names, so the frame the window admits arrives
	 * inside it. */
	fill_psdu(pb_a, len, 0x65);
	now = probe_now(&ral_b, &rec_b);
	rx = mk_rx(pb_b, now + 1000u, now + 1600u);
	rx.frame_timeout = UINT64_MAX;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, now + 1400u, true));
	rstx_sim_advance_to(&ether, frame_end(now + 1400u, len) + 100);
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, now + 1400u);

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);
	wake(&ral_b, &rec_b);
	now = probe_now(&ral_b, &rec_b);
	rx = mk_rx(pb_b, now + 1000u, now + 1600u);
	rx.frame_timeout = UINT64_MAX;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "a narrow counter refused frame_timeout 2^64 - 1");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_b));
}

/*
 * rx_max_at takes RalInstant's whole range, and the window it ends is
 * run to that end whatever its distance from the instant the command is
 * taken. The detection deadline hangs from the window's end (that end
 * increased by the PHY-characteristic part), so a window ending half a
 * period or more after intake - which a port ordering it as a signed
 * difference from its arm would read as a window already gone,
 * collapsing the deadline to the bare interval - listens to its own
 * end: the longest listen a client can ask for stays the longest.
 * Neither the window's span nor its start is bounded apart from
 * rx_min_at's own rules: a start and a span that are each most of half
 * a period chain to an end past it, and are run too. frame_timeout is 0
 * throughout, since the detection deadline is armed whatever it says,
 * and a scan takes the same range.
 */
ZTEST(ral_exec, test_rx_window_end_takes_the_whole_range)
{
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	const uint64_t half16 = 1ull << 15;
	const uint16_t len = 10;
	rstx_ral_instant_t now;
	uint64_t at;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_b, len, 0x65);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_a, &rec_a);
	zassert_equal(now, 4000, "sim clock moved under the test");

	/* A window ending half a period after intake. */
	rx = mk_rx(pb_a, now + 1000u, now + half16);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "a window ending half a period out was refused");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	at = 4000u + half16 + ether.cfg.detect_interval;
	rstx_sim_advance_to(&ether, at - 1u);
	expect_count(&rec_a, 1);
	rstx_sim_advance_to(&ether, at);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	/* The chain: a start 20000 ticks out and a span as wide end
	 * 40000 ticks after intake, past half a period. */
	now = probe_now(&ral_a, &rec_a);
	zassert_equal(now, rstx_sim_now(&ether), "counter and ether apart");
	at = rstx_sim_now(&ether) + 40000u + ether.cfg.detect_interval;
	rx = mk_rx(pb_a, now + 20000u, now + 40000u);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "a chained start and span were refused");
	rstx_sim_advance_to(&ether, at - 1u);
	expect_count(&rec_a, 1);
	rstx_sim_advance_to(&ether, at);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	/* A scan over the same chain receives a frame late in it. */
	now = probe_now(&ral_a, &rec_a);
	at = rstx_sim_now(&ether);
	rx = mk_rx(pb_a, now + 20000u, now + 40000u);
	rx.scan = true;
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "a scan over a window past half a period was refused");
	rstx_sim_advance_to(&ether, at + 30000u);
	zassert_ok(tx_schedule(&ral_b, pb_b,
			       (rstx_ral_instant_t)(now + 35000u), true));
	rstx_sim_advance_to(&ether, frame_end(at + 35000u, len) + 100);
	expect_count(&rec_a, 2);
	expect_rx_success(&rec_a, 1,
			  (rstx_ral_instant_t)((now + 35000u) & 0xFFFFu));

	/* The full counter width the ports run on: 64 bits. */
	env_setup(NULL);
	wake(&ral_a, &rec_a);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_a, &rec_a);
	rx = mk_rx(pb_a, now + 1000u, now + (1ull << 63));
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "a 64-bit window ending half a period out was refused");
	/* Past the window's start and the bare interval behind it, still
	 * listening. */
	rstx_sim_advance_to(&ether, 4000u + 1000u +
					    ether.cfg.detect_interval + 10u);
	expect_count(&rec_a, 1);
	zassert_ok(rstx_ral_cancel(&ral_a));

	rx = mk_rx(pb_a, now + (1ull << 62), now + (1ull << 63) + 5u);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "a 64-bit chained start and span were refused");
	zassert_ok(rstx_ral_cancel(&ral_a));
	now = probe_now(&ral_a, &rec_a);
	rx = mk_rx(pb_a, now + 1000u, UINT64_MAX);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "the counter's last value refused as a window end");
	zassert_ok(rstx_ral_cancel(&ral_a));
}

/*
 * The far half of the lead bound: "in the past" is the signed
 * difference over the counter's width from one intake sample of now,
 * so a target half a period or more ahead is computed as in the past
 * and refused, and one tick short of that distance is judged against
 * the lead alone. Driven on a narrowed counter where the boundary is
 * reachable and at the full width the ports run on, through both
 * commands: the receive command bounds nothing else about its window,
 * so its rx_min_at meets the same rule.
 */
ZTEST(ral_exec, test_schedule_target_half_a_period_ahead_is_past)
{
	struct rstx_sim_config cfg;
	struct rstx_ral_rx_params rx;
	const uint64_t half16 = 1ull << 15;
	const uint64_t half64 = 1ull << 63;
	rstx_ral_instant_t now;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, 8, 0x5a);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_a, &rec_a);
	zassert_equal(now, 4000, "sim clock moved under the test");

	/* One tick short of half a period is ahead, and further ahead than
	 * any lead. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, now + half16 - 1u, true),
		   "the furthest orderable tx_at was refused");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));

	/* Half a period is the first instant the arithmetic reads as past:
	 * refused, nothing armed, no lifecycle opened. */
	rec_reset(&rec_a);
	zassert_true(tx_schedule(&ral_a, pb_a, now + half16, true) < 0,
		     "a tx_at half a period ahead was accepted");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE, "radio armed by a rejection");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "state changed by a rejected schedule");

	/* The receive twin, on the same edge. */
	rx = mk_rx(pb_a, now + half16 - 1u, now + half16 - 1u);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "the furthest orderable rx_min_at was refused");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	rx = mk_rx(pb_a, now + half16, now + half16);
	rec_reset(&rec_a);
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "an rx_min_at half a period ahead was accepted");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	/* The full counter width the ports run on. */
	env_setup(NULL);
	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, 8, 0x5a);
	rstx_sim_advance_to(&ether, 4000);
	now = probe_now(&ral_a, &rec_a);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, now + half64 - 1u, true),
		   "the furthest orderable 64-bit tx_at was refused");
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	rec_reset(&rec_a);
	zassert_true(tx_schedule(&ral_a, pb_a, now + half64, true) < 0,
		     "a 64-bit tx_at half a period ahead was accepted");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE, "radio armed by a rejection");

	rx = mk_rx(pb_a, now + half64 - 1u, now + half64 - 1u);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx),
		   "the furthest orderable 64-bit rx_min_at was refused");
	zassert_ok(rstx_ral_cancel(&ral_a));
	rx = mk_rx(pb_a, now + half64, now + half64);
	rec_reset(&rec_a);
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) < 0,
		     "a 64-bit rx_min_at half a period ahead was accepted");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
}

/* The deadline reading: the timeout is due AT
 * rx_max_at + frame_timeout, not when the overrunning frame eventually
 * ends. The frame below runs 1024 ticks and its deadline falls 700
 * ticks after a rx_max_at 300 ticks past the PTA, so the RAL owes its
 * end event 24 ticks before the transmission is even over. A
 * retrospective check passes the test above and fails this one. */
ZTEST(ral_exec, test_rx_frame_timeout_concludes_at_the_deadline)
{
	const uint16_t len = 6;
	const uint64_t pta = 20000;
	const uint64_t deadline = pta + 300 + 700;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x72);

	rx.frame_timeout = 700;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	rstx_sim_advance_to(&ether, deadline - 1);
	expect_count(&rec_b, 1); /* still receiving, still RUNNING */
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "concluded before its deadline");

	rec_reset(&rec_b);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 1);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "radio op still armed");

	/* And the operation stays closed: the frame it abandoned ending
	 * later delivers nothing. */
	rec_reset(&rec_b);
	rstx_sim_advance_to(&ether, frame_end(pta, len) + 1000);
	expect_count(&rec_b, 0);
}

/* A trigger position whose octet arrived before the frame deadline is
 * delivered, one whose octet had not is not, and neither follows the
 * end event (the abort reports the positions delivered by the deadline
 * and none past it). The positions are owed while the PSDU is received,
 * however the reception then ends; the hardware port's narrower corner
 * on the same path - a position whose octet arrived while the bit
 * counter was already past its re-arm - has no simulated form. */
ZTEST(ral_exec, test_rx_frame_timeout_truncates_the_trigger_chain)
{
	const uint16_t len = 20; /* air time (20 + 2) * 128 = 2816 */
	const uint64_t pta = 20000;
	/* octet i is complete at pta + (i + 1) * 128: index 2 at +384,
	 * index 9 at +1280, and the deadline (pta + 1000) lands between
	 * them. */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x73);

	rx.frame_timeout = 700;
	rx.psdu_trigger_count = 2;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 2;
	rx_trig[1] = 9;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	/* cmd status, RxData(2), RxEnd(FRAME_TIMEOUT) - and no RxData(9) */
	expect_count(&rec_b, 3);
	zassert_equal((int)rec_evt(&rec_b, 1)->id,
		      (int)RSTX_RAL_EVT_RX_DATA_AVAILABLE);
	zassert_equal(rec_evt(&rec_b, 1)->rx_data_available.psdu_index, 2);
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
}

/* A reception whose frame arrived whole reports every listed position
 * below the frame's length, in ascending order and before the end
 * event, however close to its frame deadline the frame ended. The
 * budget below puts the deadline exactly on the frame's own end - the
 * boundary this oracle decides at the lock - so the deadline is live
 * throughout and what licenses the full sweep is the frame's own
 * length. One tick of budget less abandons the same reception and still
 * delivers these same three positions, every one of them complete
 * before that earlier deadline: what moves is the terminal status, and
 * reading the end event as SUCCESS here is what tells the two apart.
 * The fourth index requested is the first position the PSDU does not
 * have, so what bounds the set is read beside the set itself. */
ZTEST(ral_exec, test_a_complete_frame_reports_every_listed_position_below_its_length)
{
	const uint16_t len = 20; /* air time (20 + 2) * 128 = 2816 */
	const uint64_t pta = 20000;
	const uint32_t tpo = 128; /* cfg ticks_per_octet */
	/* rx_max_at is pta + 300, so a budget of 2516 ticks puts the
	 * deadline at pta + 2816, the instant the frame ends. */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x74);

	rx.frame_timeout = 2516;
	rx.psdu_trigger_count = 4;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 2;
	rx_trig[1] = 9;
	rx_trig[2] = 19;
	rx_trig[3] = 20;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* Every listed position inside the PSDU, at its own octet's
	 * instant and in ascending order: the last of them completes at
	 * pta + 2560, inside a deadline the frame's end lands on. */
	rstx_sim_advance_to(&ether, pta + 3 * tpo);
	expect_count(&rec_b, 2);
	expect_rx_data(&rec_b, 1, 2);
	rstx_sim_advance_to(&ether, pta + 10 * tpo);
	expect_count(&rec_b, 3);
	expect_rx_data(&rec_b, 2, 9);
	rstx_sim_advance_to(&ether, pta + 20 * tpo);
	expect_count(&rec_b, 4);
	expect_rx_data(&rec_b, 3, 19);

	/* The frame ends on its deadline, so it arrived whole: the
	 * reception succeeds and the end event closes the set. */
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 5);
	expect_rx_success(&rec_b, 4, pta);

	/* Index 20 sits at the frame's length and is reported nowhere,
	 * before the end event or after it. */
	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_b, 5);
}

/*
 * A reception owns all of `buffer_data`, and the one route through it
 * is the trigger event - the range it reports becomes readable while
 * the reception still owns the rest. Readable is all it becomes: the
 * octets stay the reception's, so a Mark_Touched over the same reported
 * prefix is refused, which is what separates the read exception from a
 * return of ownership. Driven mid-frame on purpose: after the terminal
 * event every range is served and the exception would assert nothing.
 */
ZTEST(ral_exec, test_a_reported_prefix_is_readable_mid_reception)
{
	const uint16_t len = 20;
	const uint64_t pta = 20000;
	/* octet i completes at pta + (i + 1) * 128, so index 3 is ready at
	 * +512 and the frame runs to +2816. */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);
	int base;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x73);

	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 3;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* Past the reported octet and well short of the frame's end. */
	rstx_sim_advance_to(&ether, pta + 1000);
	zassert_equal((int)rec_evt(&rec_b, 1)->id,
		      (int)RSTX_RAL_EVT_RX_DATA_AVAILABLE);
	zassert_equal(rec_evt(&rec_b, 1)->rx_data_available.psdu_index, 3);

	base = rec_b.count;
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &ral_b, pb_b, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 4));
	zassert_equal((int)rec_evt(&rec_b, base)->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the reported prefix was refused");

	/* One octet past what the event reported is still the RAL's. */
	base = rec_b.count;
	(void)rstx_ral_buffer_ensure_available(
		&ral_b, pb_b, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 5);
	zassert_equal((int)rec_evt(&rec_b, base)->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_DATA_NOT_READY,
		      "a range past the reported prefix was served");

	/* And the reported prefix itself is the reception's for a write. */
	base = rec_b.count;
	(void)rstx_ral_buffer_mark_touched(
		&ral_b, pb_b, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 4);
	zassert_equal((int)rec_evt(&rec_b, base)->buffer_mark_touched_end.command_status,
		      (int)RSTX_RAL_ERROR_DATA_NOT_READY,
		      "a write over the reported prefix was accepted");

	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_evt(&rec_b, rec_b.count - 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_SUCCESS);
}

/* The buffer's `psdu_length` as the end event's own callback reads it. */
static uint16_t len_at_end;

static void probe_len_at_end(struct rstx_ral *ral,
			     const struct rstx_ral_event *event)
{
	ARG_UNUSED(ral);
	ARG_UNUSED(event);
	len_at_end = probe.pb->psdu_length;
}

/*
 * A reception concluding SUCCESS sets the buffer's `psdu_length` to the
 * PSDU it delivered, `W - M` with no MIC here, BEFORE its end event -
 * the event's own callback reads the delivered length - and the last
 * non-empty region of the partition, here the unsecured one, then ends
 * at `psdu_length - F`; any other conclusion leaves the length and the
 * region where they were.
 *
 * The two are driven APART on purpose - the receiver declares a
 * partition at the longest PSDU the PHY carries and the buffer holds,
 * and the sender airs a much shorter frame - because a receiver whose
 * declaration happens to match
 * the frame cannot tell a RAL that sets the delivered length from one
 * that leaves the declaration standing. The failure arm is driven from
 * the same buffer.
 */
ZTEST(ral_exec, test_a_reception_reports_the_length_it_delivered)
{
	const uint64_t pta = 20000;
	const uint16_t len = 12;
	uint16_t declared;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x31);

	declared = (uint16_t)(pb_b->buffer_size - (uint16_t)(pb_b->psdu - pb_b->buffer_data));
	declared = MIN(declared, ether.cfg.phy_max_psdu_length);
	zassert_true(declared > len,
		     "the declaration must be wider than the frame");
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_buffer_configure_regions(&ral_b, pb_b, declared, 0,
						     declared));

	len_at_end = 0;
	probe.pb = pb_b;
	probe_arm(&ral_b, RSTX_RAL_EVT_RX_SCHEDULE_END, probe_len_at_end);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	probe_expect_ran();
	zassert_equal(len_at_end, len,
		      "the end event's callback read %u and the frame was %u",
		      len_at_end, len);
	zassert_equal(pb_b->psdu_length, len,
		      "the buffer holds %u and the frame was %u",
		      pb_b->psdu_length, len);
	zassert_equal(pb_b->psdu_region_unsecured_size, len,
		      "the unsecured region ends at %u and the frame at %u",
		      pb_b->psdu_region_unsecured_size, len);

	/* A window nothing arrives in leaves the length and the region. */
	rx = mk_rx(pb_b, pta + 100000, pta + 100300);
	zassert_equal(pb_b->psdu_length, declared);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_advance(&ether, 200000);
	zassert_equal(rec_evt(&rec_b, rec_b.count - 1)->id,
		      RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_equal(rec_evt(&rec_b, rec_b.count - 1)
				  ->rx_schedule_end.command_status,
			  RSTX_RAL_SUCCESS, "the empty window succeeded");
	zassert_equal(pb_b->psdu_length, declared,
		      "the empty window moved the declared length");
	zassert_equal(pb_b->psdu_region_unsecured_size, len,
		      "the empty window moved the region");
}

/*
 * The `psdu_length` a partition is declared at is the longest PSDU the
 * reception accepts, whatever the client writes into the field after the
 * declaration - here a length past the frame. A frame longer than a
 * declaration narrower than the buffer is stored to the declaration and
 * no further - the octets behind it are left alone - reports no trigger
 * past it, and concludes ERROR_FRAME_REJECTED leaving the field as it
 * stood; the same frame into the same buffer declared wide enough for it
 * is received.
 */
ZTEST(ral_exec, test_a_frame_longer_than_the_declared_length_is_rejected)
{
	const uint64_t pta = 20000;
	const uint16_t len = 20;
	const uint16_t declared = 12;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);
	uint8_t *psdu = pb_b->psdu;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x60);
	memset(psdu, 0xee, len);

	zassert_ok(rstx_ral_buffer_configure_regions(&ral_b, pb_b, declared, 0,
						     declared));
	pb_b->psdu_length = (uint16_t)(len + 10u);
	rx.packet = pb_b;
	rx_trig[0] = (uint16_t)(declared - 1u);
	rx_trig[1] = declared;
	rx.psdu_trigger_indexes = rx_trig;
	rx.psdu_trigger_count = 2;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len) + 1000);

	expect_count(&rec_b, 3);
	expect_rx_data(&rec_b, 1, (uint16_t)(declared - 1u));
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_REJECTED);
	zassert_equal(pb_b->psdu_length, len + 10u,
		      "the refusal moved psdu_length");
	for (uint16_t i = 0; i < declared; i++) {
		zassert_equal(psdu[i], (uint8_t)(0x60 + i),
			      "octet %u was not stored", i);
	}
	for (uint16_t i = declared; i < len; i++) {
		zassert_equal(psdu[i], 0xee,
			      "octet %u past the declaration was written", i);
	}

	/* The same frame, declared wide enough. */
	zassert_ok(rstx_ral_buffer_configure_regions(&ral_b, pb_b, len, 0,
						     len));
	rx = mk_rx(pb_b, pta + 100000 - 300, pta + 100000 + 300);
	pb_b->psdu_length = len;
	rec_reset(&rec_b);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 100000, true));
	rstx_sim_advance_to(&ether, frame_end(pta + 100000, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta + 100000);
	zassert_equal(pb_b->psdu_length, len);
}

/* frame_timeout = 0 disables the frame-timeout check; a frame running
 * long past rx_max_at is still received successfully. */
ZTEST(ral_exec, test_rx_frame_timeout_zero_disabled)
{
	const uint64_t pta = 20000;
	const uint16_t len = 200; /* air time 202 * 128 = 25856 ticks */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x71);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);
	zassert_equal(rx_delivered(&rec_b, 1, pb_b), len,
		      "the reception did not report the delivered length");
}

/* The Valid Range bounds the positions a set names and not how many it
 * names, so a set of every position of a twenty-octet frame - listed
 * highest first, across three octets of the RAL's map - reports all
 * twenty, ascending, each as its octet arrives, before the end
 * event. */
ZTEST(ral_exec, test_rx_every_listed_position_is_reported)
{
	const uint64_t pta = 20000;
	const uint16_t len = 20;
	const uint32_t tpo = 128; /* cfg ticks_per_octet */
	static uint16_t all[20];
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta, pta);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x90);

	for (uint16_t i = 0; i < len; i++) {
		all[i] = (uint16_t)(len - 1u - i);
	}
	rx.psdu_trigger_indexes = all;
	rx.psdu_trigger_count = len;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	for (uint16_t i = 0; i < len; i++) {
		rstx_sim_advance_to(&ether, pta + (i + 1u) * tpo - 1u);
		expect_count(&rec_b, 1 + i);
		rstx_sim_advance_to(&ether, pta + (i + 1u) * tpo);
		expect_count(&rec_b, 2 + i);
		expect_rx_data(&rec_b, 1 + i, i);
	}
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2 + len);
	expect_rx_success(&rec_b, 1 + len, pta);
}

/* RxData fires per trigger index as the octet arrives
 * (pta + (index + 1) octet times), in index order, and never after the
 * RxEnd event. */
ZTEST(ral_exec, test_rx_psdu_triggers_in_order)
{
	const uint64_t pta = 20000;
	const uint16_t len = 12;
	const uint32_t tpo = 128; /* cfg ticks_per_octet */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta, pta);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x80);

	rx_trig[0] = 0;
	rx_trig[1] = 4;
	rx_trig[2] = 9;
	rx.psdu_trigger_count = 3;
	rx.psdu_trigger_indexes = rx_trig;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* First trigger exactly when octet 0 has been delivered. */
	rstx_sim_advance_to(&ether, pta + 1 * tpo - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, pta + 1 * tpo);
	expect_count(&rec_b, 2);
	expect_rx_data(&rec_b, 1, 0);

	/* Every later trigger also fires exactly at its octet's
	 * delivery instant ("as early as possible"): the sim has no
	 * hardware limitation, so the deferral allowance does not
	 * apply and batching triggers at frame end would violate the
	 * trigger rule. */
	rstx_sim_advance_to(&ether, pta + 5 * tpo - 1);
	expect_count(&rec_b, 2);
	rstx_sim_advance_to(&ether, pta + 5 * tpo);
	expect_count(&rec_b, 3);
	expect_rx_data(&rec_b, 2, 4);

	rstx_sim_advance_to(&ether, pta + 10 * tpo - 1);
	expect_count(&rec_b, 3);
	rstx_sim_advance_to(&ether, pta + 10 * tpo);
	expect_count(&rec_b, 4);
	expect_rx_data(&rec_b, 3, 9);

	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 5);
	expect_rx_success(&rec_b, 4, pta);

	/* No trigger event after the end event (033). */
	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_b, 5);
}

/*
 * The trigger indexes are a SET, so the order the client listed them in
 * says nothing about the order the events leave in, and each event is
 * emitted as early as possible while the PSDU is received: at its own
 * octet's instant, which is ascending by psdu_index. The request below is
 * strictly descending, which is what makes the assertion about the rule
 * rather than about the request. What it forbids is any reordering between
 * the arriving frame and the client: on this oracle the ascending order is
 * the ether's own, each trigger firing as its octet arrives, and the RAL
 * passes each report straight through, so what a platform emitting in the
 * listed order would produce here is 9, 4, 0. Each event is read between
 * its predecessor's instant and its own, so the order is asserted in time
 * rather than only in the recorder's sequence.
 */
ZTEST(ral_exec, test_rx_psdu_triggers_ascending_from_an_unsorted_request)
{
	const uint64_t pta = 20000;
	const uint16_t len = 12;
	const uint32_t tpo = 128; /* cfg ticks_per_octet */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta, pta);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x80);

	rx_trig[0] = 9;
	rx_trig[1] = 4;
	rx_trig[2] = 0;
	rx.psdu_trigger_count = 3;
	rx.psdu_trigger_indexes = rx_trig;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* The lowest index was listed LAST and is reported FIRST, and
	 * nothing is reported before its octet has arrived. */
	rstx_sim_advance_to(&ether, pta + 1 * tpo - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, pta + 1 * tpo);
	expect_count(&rec_b, 2);
	expect_rx_data(&rec_b, 1, 0);

	rstx_sim_advance_to(&ether, pta + 5 * tpo - 1);
	expect_count(&rec_b, 2);
	rstx_sim_advance_to(&ether, pta + 5 * tpo);
	expect_count(&rec_b, 3);
	expect_rx_data(&rec_b, 2, 4);

	rstx_sim_advance_to(&ether, pta + 10 * tpo - 1);
	expect_count(&rec_b, 3);
	rstx_sim_advance_to(&ether, pta + 10 * tpo);
	expect_count(&rec_b, 4);
	expect_rx_data(&rec_b, 3, 9);

	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 5);
	expect_rx_success(&rec_b, 4, pta);
}

/*
 * The trigger request is validated at intake against the parameter's
 * Valid Range - "Unique non-negative octet indexes, lower than
 * `PHY_MAX_PSDU_LENGTH - F`" - on the same path the busy-state rejection
 * uses. An index at that bound names no octet of a frame's content, a
 * list naming an index twice is not a set, and a count with no list
 * names nothing; each is REJECTED and opens no lifecycle. The Range
 * bounds the set's members and not its size, so a set of five, and one
 * of every position a frame's content has, is accepted, as is the last
 * index below the bound. Driven where the PSDU counts no FCS and again
 * where it counts two octets of one, whose positions are no client's to
 * list. */
ZTEST(ral_exec, test_rx_trigger_index_range)
{
	const uint16_t max_psdu = ether.cfg.phy_max_psdu_length;
	static uint16_t every[RSTX_RAL_PSDU_POSITIONS];
	struct rstx_ral_rx_params rx;

	wake(&ral_b, &rec_b);

	/* One past the last addressable octet. */
	rx = mk_rx(pb_b, 20000, 20600);
	rx_trig[0] = max_psdu;
	rx.psdu_trigger_indexes = rx_trig;
	rx.psdu_trigger_count = 1;
	rec_reset(&rec_b);
	zassert_true(rstx_ral_rx_schedule(&ral_b, &rx) < 0,
		     "trigger index PHY_MAX_PSDU_LENGTH accepted");
	expect_count(&rec_b, 1);
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "rejected trigger request opened a lifecycle");

	/* One index listed twice. */
	rx_trig[0] = 3;
	rx_trig[1] = 7;
	rx_trig[2] = 3;
	rx.psdu_trigger_count = 3;
	rec_reset(&rec_b);
	zassert_true(rstx_ral_rx_schedule(&ral_b, &rx) < 0,
		     "a trigger set naming an index twice was accepted");
	expect_count(&rec_b, 1);
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "rejected trigger request opened a lifecycle");

	/* A count with no list. */
	rx.psdu_trigger_indexes = NULL;
	rx.psdu_trigger_count = 1;
	rec_reset(&rec_b);
	zassert_true(rstx_ral_rx_schedule(&ral_b, &rx) < 0,
		     "a trigger count with no list was accepted");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);

	/* The last index that exists. */
	rx_trig[0] = (uint16_t)(max_psdu - 1u);
	rx.psdu_trigger_indexes = rx_trig;
	rx.psdu_trigger_count = 1;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "last PSDU index rejected");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* Five indexes: no cap below the PSDU's own size. */
	for (uint16_t i = 0; i < 5u; i++) {
		rx_trig[i] = (uint16_t)(4u - i);
	}
	rx.psdu_trigger_count = 5;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "a set of five trigger indexes was rejected");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* Every position a PSDU has. */
	for (uint16_t i = 0; i < max_psdu; i++) {
		every[i] = i;
	}
	rx.psdu_trigger_indexes = every;
	rx.psdu_trigger_count = max_psdu;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "a trigger set of every PSDU position was rejected");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* A PSDU counting a two-octet FCS: its last two positions are the
	 * FCS, and the bound is two octets lower. */
	{
		struct rstx_sim_config cfg;

		rstx_sim_config_default(&cfg);
		cfg.psdu_fcs_octets = 2;
		env_setup(&cfg);
	}
	wake(&ral_b, &rec_b);
	rx = mk_rx(pb_b, 20000, 20600);
	rx_trig[0] = (uint16_t)(max_psdu - 2u);
	rx.psdu_trigger_indexes = rx_trig;
	rx.psdu_trigger_count = 1;
	rec_reset(&rec_b);
	zassert_true(rstx_ral_rx_schedule(&ral_b, &rx) < 0,
		     "a trigger index on the FCS was accepted");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	rx_trig[0] = (uint16_t)(max_psdu - 3u);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx),
		   "the last index of the frame content was rejected");
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
}

/* A PSDU trigger the platform raises after the end event is dropped
 * rather than emitted. The simulator's own engine cannot produce one -
 * it removes pending triggers at the end event - so the case is
 * injected (rstx_sim_node_trigger_after_next_rx), modelling a
 * bit-counter match that escapes into the context after its
 * operation. */
ZTEST(ral_exec, test_trigger_after_end_is_dropped)
{
	const uint64_t pta = 20000;
	const uint16_t len = 12;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);

	rx_trig[0] = 2;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rstx_sim_node_trigger_after_next_rx(&node_b, 3);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	/* ACCEPTED, the one requested trigger, RxEnd - and nothing the
	 * platform raised afterwards. */
	expect_count(&rec_b, 3);
	expect_rx_data(&rec_b, 1, 2);
	expect_rx_success(&rec_b, 2, pta);

	rstx_sim_advance(&ether, 10000);
	expect_count(&rec_b, 3);
}

/*
 * A frame whose check field arrives damaged ends the reception with
 * ERROR_FRAME_CORRUPTED after aborting the radio operation. The injection
 * flips a bit of the field the frame carries to this listener, so the
 * status is one the model computed over the arriving octets rather than
 * one a test supplied. What this test asserts is the RAL's response to
 * it; the field's own definition and arithmetic are the model's, and
 * either shipped standard's needs evidence from the port and the radio.
 */
ZTEST(ral_exec, test_rx_corrupt_frame)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x90);
	rstx_sim_node_corrupt_next_rx(&node_b);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_CORRUPTED);
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "radio op still armed");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after corrupted frame");

	/* The transmit side is unaffected by the receiver's fault. */
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/*
 * No published standard defines this radio, so the model carries a
 * frame check sequence of its own, computes it over what it airs and
 * carries it outside the PacketBuffer.
 *
 * Three assertions, and the middle one is the one that matters. The
 * descriptor's values against literals hold the declaration, the way
 * nrf52_phy/test_real_ble_descriptor_register_fields holds the shipped
 * tables. The ARITHMETIC is then held to the published check value of
 * the algorithm the descriptor names - CRC-16/CMS over the nine octets
 * "123456789" is 0xaee7 - which is a constant a reader recomputes
 * without this tree, and the only assertion here that a polynomial and
 * an initial value exchanged for each other would not survive, since
 * such a pair is self-consistent in both directions and every other
 * test in this file would pass over it. The aired values then pin the
 * coverage: a stated PSDU, and an empty one, whose field is the initial
 * remainder because nothing is folded in and nothing inverted at the
 * end.
 */
ZTEST(ral_exec, test_the_simulated_phy_carries_its_check_field)
{
	const struct rstx_sim_phy *phy = rstx_sim_phy();
	static const uint8_t vector[] = "123456789";
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	uint16_t aired = 0;

	zassert_equal(phy->standard, RSTX_RAL_PHY_STANDARD_NONE,
		      "no published standard defines this radio");
	zassert_equal(phy->crc_len, 2);
	zassert_equal(phy->crc_poly, 0x8005u, "truncated polynomial");
	zassert_equal(phy->crc_init, 0xffffu);

	wake(&ral_a, &rec_a);

	/* The algorithm, against its own catalogued check value. */
	fill_psdu(pb_a, (uint16_t)(sizeof(vector) - 1), 0);
	memcpy(pb_a->psdu, vector,
	       sizeof(vector) - 1);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, (uint16_t)(sizeof(vector) - 1)));
	zassert_true(rstx_sim_node_last_air_check(&node_a, &aired),
		     "nothing aired");
	zassert_equal(aired, 0xaee7u,
		      "CRC-16/CMS over \"123456789\" is 0xaee7");

	/* A stated PSDU, so the coverage is pinned by a value of this
	 * frame rather than of the vector alone. */
	fill_psdu(pb_a, len, 0x90);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 100000, true));
	rstx_sim_advance_to(&ether, frame_end(pta + 100000, len));
	zassert_true(rstx_sim_node_last_air_check(&node_a, &aired), "no frame");
	zassert_equal(aired, 0xbe42u, "0x90..0x97 folds to 0xbe42");

	/* An empty PSDU folds nothing in, so the field is the initial
	 * remainder - which is also what says nothing is inverted at the
	 * end. */
	fill_psdu(pb_a, 0, 0);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 200000, true));
	rstx_sim_advance_to(&ether, frame_end(pta + 200000, 0));
	zassert_true(rstx_sim_node_last_air_check(&node_a, &aired), "no frame");
	zassert_equal(aired, phy->crc_init,
		      "an empty PSDU airs the initial remainder");
}

/*
 * The model verifies the field it carries over the octets that
 * arrived, so a frame whose octets are altered in flight without
 * the field being recomputed concludes ERROR_FRAME_CORRUPTED.
 *
 * Three positions, because a computation over a prefix of the frame,
 * over a suffix of it, or one octet short at either end is what a wrong
 * coverage looks like, and each of those is caught by exactly one of
 * the first, middle and last octet. The injection is inert at an index
 * past what the reception stored, so each leg asserts that it was not:
 * a green run over an alteration that never landed would say nothing.
 */
ZTEST(ral_exec, test_a_damaged_psdu_fails_the_binding_check)
{
	const uint16_t len = 8;
	const uint16_t at[] = { 0, 3, (uint16_t)(len - 1) };

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	for (size_t i = 0; i < ARRAY_SIZE(at); i++) {
		const uint64_t pta = 20000 + (uint64_t)i * 100000;
		struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

		fill_psdu(pb_a, len, 0x40);
		rec_reset(&rec_b);
		zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
		rstx_sim_node_damage_next_rx(&node_b, at[i], 0x01u);
		rec_reset(&rec_a);
		zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
		rstx_sim_advance_to(&ether, frame_end(pta, len));

		zassert_true(at[i] < len,
			     "the damage must land inside the frame");
		zassert_equal(pb_b->psdu[at[i]],
			      (uint8_t)((0x40 + at[i]) ^ 0x01u),
			      "octet %u was not altered", (unsigned)at[i]);
		expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
			   RSTX_RAL_ERROR_FRAME_CORRUPTED);
		expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END,
			   RSTX_RAL_SUCCESS);
	}
}

/*
 * The field is verified over the PSDU where the port puts it, which on
 * every other host fixture is the start of the buffer. `psdu_offset` is
 * zero by default, so a computation reading from `buffer_data` rather
 * than from `buffer_data + psdu_offset` is invisible to all of them;
 * this one runs both verdicts at an offset a bufferSpaceMargin covers.
 *
 * BOTH verdicts, because neither alone locates the octets. A damaged
 * frame concludes corrupted whatever base the computation reads from,
 * since a wrong one disagrees with the carried value too; what says the
 * base is right is the sound frame beside it concluding SUCCESS. The
 * head of the buffer is filled with octets that are not the PSDU's, so
 * a computation reading from there folds in something this frame never
 * aired.
 */
ZTEST(ral_exec, test_the_check_reads_the_psdu_where_the_port_puts_it)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);
	zassert_equal((uint16_t)(pb_b->psdu - pb_b->buffer_data), 4, "psdu_offset not adopted");

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);
	for (uint16_t i = 0; i < (uint16_t)(pb_b->psdu - pb_b->buffer_data); i++) {
		pb_b->buffer_data[i] = 0xa5u;
	}

	/* Sound: the base is where the PSDU starts, so the field the
	 * sender computed is the field this listener computes. */
	rx = mk_rx(pb_b, pta - 300, pta + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_rx_success(&rec_b, 1, pta);

	/* Damaged at the PSDU's own first octet, which is where a
	 * computation reading the buffer head would not be looking. */
	fill_psdu(pb_a, len, 0x70);
	rx = mk_rx(pb_b, pta + 99700, pta + 100300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_node_damage_next_rx(&node_b, 0, 0x01u);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 100000, true));
	rstx_sim_advance_to(&ether, frame_end(pta + 100000, len));

	zassert_equal(pb_b->psdu[0],
		      (uint8_t)(0x70 ^ 0x01u), "the damage did not land");
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_CORRUPTED);
}

/*
 * The mirror of the damage above. The same octets altered WITH the
 * field recomputed over what they leave conclude SUCCESS and reach the
 * client, which is the adversary a message integrity code exists for
 * and the case that says this is a verification rather than a
 * rejection.
 *
 * Both injections, because the masked twin alters two octets and a
 * recomputation placed between them would leave every double-octet
 * tamper failing at the PHY instead - which is where the constructions
 * that fold one clear octet onto another are tested.
 */
ZTEST(ral_exec, test_a_recomputed_check_reaches_the_client)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	fill_psdu(pb_a, len, 0x60);
	rx = mk_rx(pb_b, pta - 300, pta + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_node_tamper_next_rx(&node_b, 2);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));

	expect_rx_success(&rec_b, 1, pta);
	zassert_equal(pb_b->psdu[2],
		      (uint8_t)((0x60 + 2) ^ 0x01u),
		      "the altered octet must reach the client");

	fill_psdu(pb_a, len, 0x60);
	rx = mk_rx(pb_b, pta + 99700, pta + 100300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_node_tamper_next_rx_masked(&node_b, 1, 0x80u, 5, 0x0fu);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta + 100000, true));
	rstx_sim_advance_to(&ether, frame_end(pta + 100000, len));

	expect_rx_success(&rec_b, 1, pta + 100000);
	zassert_equal(pb_b->psdu[1],
		      (uint8_t)((0x60 + 1) ^ 0x80u), "first octet not altered");
	zassert_equal(pb_b->psdu[5],
		      (uint8_t)((0x60 + 5) ^ 0x0fu), "second octet not altered");
}

/* A previously received PacketBuffer is retransmitted untouched;
 * the on-air octets equal the original PSDU. */
ZTEST(ral_exec, test_tx_reuse_rx_buffer)
{
	const uint64_t pta1 = 20000;
	const uint64_t pta2 = 40000;
	const uint16_t len = 10;
	struct rstx_ral_packet_buffer *pb_back;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xA0);

	/* Leg 1: A -> B into pb_b. */
	rx = mk_rx(pb_b, pta1 - 300, pta1 + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta1, true));
	rstx_sim_advance_to(&ether, frame_end(pta1, len));
	expect_rx_success(&rec_b, 1, pta1);
	zassert_equal(rx_delivered(&rec_b, 1, pb_b), len,
		      "the reception did not report the delivered length");

	/* Leg 2: B retransmits pb_b as received; A receives into a
	 * fresh buffer for comparison. Neither the octets nor the length
	 * are touched: the reception left the length it delivered in the
	 * buffer's `psdu_length`, which is the length a transmission
	 * airs. */
	pb_back = make_buffer(&ral_a, &rec_a, mem_c, sizeof(mem_c));
	rx = mk_rx(pb_back, pta2 - 300, pta2 + 300);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	rec_reset(&rec_b);
	zassert_ok(tx_schedule(&ral_b, pb_b, pta2, true));
	rstx_sim_advance_to(&ether, frame_end(pta2, len));

	expect_rx_success(&rec_a, 1, pta2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(rx_delivered(&rec_a, 1, pb_back), len, "relayed length differs");
	for (uint16_t i = 0; i < len; i++) {
		zassert_equal(mem_c[(uint16_t)(pb_back->psdu - pb_back->buffer_data) + i],
			      (uint8_t)(0xA0 + i),
			      "relayed PSDU octet %u differs", i);
	}
}

/* The replacement instance a delete-then-recreate probe obtains. */
static struct rstx_ral_packet_buffer *probe_replacement;

static void probe_delete_then_recreate(struct rstx_ral *ral,
				       const struct rstx_ral_event *event)
{
	uint16_t len = probe.pb->psdu_length;

	ARG_UNUSED(event);
	probe.ret = rstx_ral_buffer_delete(ral, probe.pb);
	probe_replacement = make_buffer(ral, &rec_a, mem_c, sizeof(mem_c));
	fill_psdu(probe_replacement, len, 0x11);
}

/*
 * The PacketBuffer of an accepted radio operation is not deleted, and
 * the operation airs the octets an implicit commit fixed at
 * scheduling.
 *
 * A client may issue commands from inside the synchronous ACCEPTED
 * callback, which is the earliest instant a delete can name the buffer
 * of an operation the RAL has just taken. The Buffer Manager refuses it
 * there with ERROR_BUFFER_NOT_READY and the instance stays, so a create
 * from the same callback gets a second instance over a second region
 * and the octets on air are the accepted command's rather than the
 * replacement's. Once the operation's end event has closed its
 * lifecycle, the same delete goes through.
 */
ZTEST(ral_exec, test_delete_of_the_active_buffer_leaves_the_operation_its_octets)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	rx = mk_rx(pb_b, pta - 300, pta + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));

	rec_reset(&rec_a);
	probe_replacement = NULL;
	probe_arm(&ral_a, RSTX_RAL_EVT_COMMAND_STATUS,
		  probe_delete_then_recreate);
	probe.pb = pb_a;
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	probe_expect_ran();

	/* The delete is refused on the event surface and in the return
	 * value, and the ACCEPTED it was issued from still stands. */
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_BUFFER_DELETE_END,
		   RSTX_RAL_ERROR_BUFFER_NOT_READY);
	zassert_true(probe.ret < 0, "delete of the active buffer succeeded");

	/* The instance stayed, so the replacement is a second instance
	 * over a second region, and the operation's octets are where it
	 * put them. */
	zassert_not_null(probe_replacement, "no replacement buffer");
	zassert_not_equal(probe_replacement, pb_a,
			  "the active buffer's slot was reused");
	zassert_equal(pb_a->buffer_data, mem_a,
		      "the operation lost its region");
	zassert_equal(pb_a->psdu_length, len,
		      "the operation lost its PSDU length");

	rstx_sim_advance_to(&ether, frame_end(pta, len));

	/* The accepted command's own octets are the ones on air. */
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_rx_success(&rec_b, 1, pta);
	zassert_equal(rx_delivered(&rec_b, 1, pb_b), len,
		      "the reception did not report the delivered length");
	for (uint16_t i = 0; i < len; i++) {
		zassert_equal(mem_b[(uint16_t)(pb_b->psdu - pb_b->buffer_data) + i],
			      (uint8_t)(0x50 + i),
			      "octet %u is not the accepted command's", i);
	}

	/* The lifecycle has closed, so the delete goes through now. */
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_buffer_delete(&ral_a, pb_a));
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_BUFFER_DELETE_END,
		   RSTX_RAL_SUCCESS);
}

/* The PSDU is delivered into the named PacketBuffer and into no other
 * memory, which is a bound on the DELIVERY and not an assumption about
 * the traffic. Two buffers of a live pool may have different
 * capacities, so a frame longer than a receiver's buffer is a frame
 * the ether can be asked to deliver; the octets it cannot hold are not
 * written, and the reception concludes ERROR_FRAME_REJECTED, the frame
 * being longer than the partition the buffer could be declared at,
 * when no earlier condition concludes the reception; this case has no
 * frame timeout. */
ZTEST(ral_exec, test_rx_delivery_is_bounded_by_the_receivers_buffer)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 40;
	struct rstx_ral_packet_buffer *small;
	struct rstx_ral_rx_params rx;
	uint16_t cap;
	uint16_t declared;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	memset(mem_small, 0xee, sizeof(mem_small));
	small = make_buffer(&ral_b, &rec_b, mem_small, SMALL_BUF_SIZE);
	zassert_not_null(small, "the small buffer was refused");
	cap = (uint16_t)(SMALL_BUF_SIZE - (uint16_t)(small->psdu - small->buffer_data));
	zassert_true(cap < len, "the frame is not longer than the buffer");

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	/*
	 * The field is set to the frame's own length, longer than the room
	 * the buffer affords, which the intake measures against the PHY
	 * alone; the partition stays declared at the room, and that is
	 * what the frame is refused against. The clause below - the
	 * refusal MOVES no length field - is then measured against a
	 * length the room does not equal.
	 */
	declared = len;

	rx = mk_rx(small, pta - 300, pta + 300);
	small->psdu_length = declared;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/*
	 * The simulator ends the reception with the TRANSMITTED frame, so
	 * it is still running one tick past the instant a PPDU of the
	 * STORED length would have ended - the octets the buffer took and
	 * the check octets behind them. A radio whose reception ends after
	 * what it stored concludes here instead.
	 */
	rstx_sim_advance_to(&ether, frame_end(pta, cap) + 1);
	expect_count(&rec_b, 1);

	rstx_sim_advance_to(&ether, frame_end(pta, len) + 10000);

	/* Not one octet past the buffer the command named. */
	for (uint16_t i = SMALL_BUF_SIZE; i < sizeof(mem_small); i++) {
		zassert_equal(mem_small[i], 0xee,
			      "octet %u past the PacketBuffer was written", i);
	}
	/* What the buffer could hold IS the frame's own prefix, so the
	 * bound is a truncation rather than a refusal to deliver. */
	for (uint16_t i = 0; i < cap; i++) {
		zassert_equal(mem_small[(uint16_t)(small->psdu - small->buffer_data) + i],
			      (uint8_t)(0x50 + i),
			      "PSDU octet %u was not delivered", i);
	}
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_REJECTED);
	/*
	 * A refused reception delivered no frame, so it reports no length
	 * - the octets it did store are not a frame the client may read a
	 * length off - and it moves no length field of the buffer.
	 */
	zassert_equal(small->psdu_length, declared,
		      "the refusal moved the buffer's length");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "B not IDLE after the truncated reception");
}

/* A reception whose frame did not reach RAM whole is a frame with octets
 * missing, and the verdict is the RECEPTION's and not the conclusion
 * path's. The oracle can hold a concluded outcome and replay it later
 * (the port shape ral_port.h's op_abort forbids and
 * test_outcome_after_the_abort_returned records), and an outcome that
 * dropped the verdict would deliver octets the radio never wrote as a
 * complete frame. The replay lands in a reception declared wide enough
 * for the frame, so no length refuses it there and what decides is the
 * verdict the port carried: ERROR_FRAME_CORRUPTED. What is asserted here
 * is that STATUS; which lifecycle it lands in is the defect that test
 * records. */
ZTEST(ral_exec, test_a_truncated_reception_stays_truncated_when_it_is_replayed)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 40;
	struct rstx_ral_packet_buffer *small;
	struct rstx_ral_rx_params rx;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	memset(mem_small, 0xee, sizeof(mem_small));
	small = make_buffer(&ral_b, &rec_b, mem_small, SMALL_BUF_SIZE);
	zassert_not_null(small, "the small buffer was refused");

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);

	rx = mk_rx(small, pta - 300, pta + 300);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* Past the lock and short of the frame's end, so the reception
	 * has a truncated outcome and has not reported it. */
	rstx_sim_advance_to(&ether, pta + 100);
	zassert_true(node_b.rx_in_frame, "no frame locked into the receiver");

	rstx_sim_node_latch_next_abort(&node_b);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* A replacement reception for the held outcome to land in. */
	rx = mk_rx(pb_b, pta + 100000, pta + 101000);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_true(rstx_sim_node_replay_latched(&node_b),
		     "the abort latched no receive outcome");
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_CORRUPTED);
}

/* The refusal of an overrunning reception is the reception's only
 * where nothing concludes it first, and a frame deadline does: a frame
 * not received within its deadline is not a received PSDU whose length
 * could be measured. The deadline here falls after the last trigger
 * the sixteen-octet buffer can deliver and before the instant its
 * stored octets and the check octets after them would complete. So the
 * verdict asserted does not depend on whether a radio ends a truncated
 * reception where its buffer stops or where the transmitted frame
 * does: either way the deadline comes first. The reception concludes
 * at the deadline with ERROR_FRAME_TIMEOUT and no length; the one
 * in-capacity trigger precedes it and the index at the capacity is
 * never reported; the prefix is stored and nothing past the
 * PacketBuffer is written; and the frame leaving the air, whole on the
 * transmitter's side, produces no second conclusion. */
ZTEST(ral_exec, test_a_frame_deadline_concludes_a_truncated_reception_first)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 40;
	struct rstx_ral_packet_buffer *small;
	struct rstx_ral_rx_params rx;
	uint64_t deadline;
	uint16_t cap;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	memset(mem_small, 0xee, sizeof(mem_small));
	small = make_buffer(&ral_b, &rec_b, mem_small, SMALL_BUF_SIZE);
	zassert_not_null(small, "the small buffer was refused");
	cap = (uint16_t)(SMALL_BUF_SIZE - (uint16_t)(small->psdu - small->buffer_data));
	zassert_true(cap < len, "the frame is not longer than the buffer");

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x50);

	rx = mk_rx(small, pta - 300, pta + 300);
	rx.frame_timeout = 1300;
	rx_trig[0] = (uint16_t)(cap - 1u);
	rx_trig[1] = cap;
	rx.psdu_trigger_count = 2;
	rx.psdu_trigger_indexes = rx_trig;
	deadline = rx.rx_max_at + rx.frame_timeout;
	zassert_true(pta + (uint64_t)cap * ether.cfg.ticks_per_octet < deadline,
		     "the last in-capacity octet must arrive before the deadline");
	zassert_true(deadline < frame_end(pta, cap),
		     "the deadline must precede the stored octets' check octets");

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	rstx_sim_advance_to(&ether, deadline - 1u);
	expect_count(&rec_b, 2);
	expect_rx_data(&rec_b, 1, (uint16_t)(cap - 1u));

	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 3);
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
	zassert_equal(small->psdu_length, cap,
		      "a reception its deadline concluded moved the declared "
		      "length");

	rstx_sim_advance_to(&ether, frame_end(pta, len) + 10000);
	expect_count(&rec_b, 3);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	for (uint16_t i = SMALL_BUF_SIZE; i < sizeof(mem_small); i++) {
		zassert_equal(mem_small[i], 0xee,
			      "octet %u past the PacketBuffer was written", i);
	}
	for (uint16_t i = 0; i < cap; i++) {
		zassert_equal(mem_small[(uint16_t)(small->psdu - small->buffer_data) + i],
			      (uint8_t)(0x50 + i),
			      "PSDU octet %u was not delivered", i);
	}
}

/* ------------------------------------------------------------------ */
/* Cancel                                                              */
/* ------------------------------------------------------------------ */

/* Cancel without an active command (SLEEP and IDLE) reports
 * ERROR_ACTIVE_COMMAND_NOT_FOUND - and the third case is the one a
 * client can be wrong about: a radio operation whose outcome the RAL
 * has already settled is no longer active, so a cancel that arrives
 * after the terminal event is answered the same way and opens no second
 * lifecycle over the concluded one. The state is reached by letting a
 * real reception conclude rather than by never starting one, since it
 * is the case where a caller believes a command is outstanding. */
ZTEST(ral_exec, test_cancel_without_active)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;

	rec_reset(&rec_a);
	zassert_true(rstx_ral_cancel(&ral_a) < 0, "cancel ok in SLEEP");
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_CANCEL_END,
		   RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND);

	wake(&ral_a, &rec_a);
	rec_reset(&rec_a);
	zassert_true(rstx_ral_cancel(&ral_a) < 0, "cancel ok in IDLE");
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_CANCEL_END,
		   RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND);

	/* A reception that ran to completion, then a cancel behind it. */
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x70);
	rx = mk_rx(pb_b, pta - 300, pta + 300);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta);

	rec_reset(&rec_b);
	zassert_true(rstx_ral_cancel(&ral_b) < 0,
		     "cancel ok over a recorded completion");
	expect_count(&rec_b, 1);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_CANCEL_END,
		   RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND);
}

/*
 * Cancelling a PENDING TX aborts the scheduled operation (no frame
 * ever appears on the ether), emits TxEnd CANCELLED then CancelEnd
 * SUCCESS, returns to IDLE, and the cancelled command stays silent
 * past its would-be completion time. */
ZTEST(ral_exec, test_cancel_pending_tx)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xB0);

	/* B scans so a leaked frame would be observable. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rstx_sim_advance_to(&ether, tx_at - lead() - 100);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "not PENDING before ramp-up");

	rec_reset(&rec_a);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE, "TX still armed");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after cancel");

	/* Past the would-be completion: no events from the cancelled op
	 * (077) and nothing on the ether (059). */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_count(&rec_a, 2);
	expect_count(&rec_b, 0);
}

/*
 * Cancelling a RUNNING RX mid-frame aborts the ongoing reception
 * immediately (RxEnd CANCELLED, CancelEnd SUCCESS); no further events
 * arrive even after the frame's end time. */
ZTEST(ral_exec, test_cancel_running_rx_mid_frame)
{
	const uint64_t pta = 20000;
	const uint16_t len = 16; /* frame air time 18 * 128 = 2304 */
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xC0);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* Mid-frame: PTA seen, end still pending. */
	rstx_sim_advance_to(&ether, pta + 300);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "B not RUNNING mid-frame");

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_cancel(&ral_b));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_equal(node_b.op, RSTX_SIM_OP_NONE, "RX still armed");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after cancel");

	/* The frame end passes without any event for B (077); the
	 * transmitter still completes normally. */
	rstx_sim_advance_to(&ether, frame_end(pta, len) + 5000);
	expect_count(&rec_b, 2);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* After a decided cancel, an outcome the platform reports from inside
 * the abort itself is suppressed - only the CANCELLED event may close
 * the lifecycle. The race is the one the spec's cancel note describes
 * and only a radio can lose: the operation completed between the
 * decision to cancel and the abort reaching the hardware
 * (rstx_sim_node_complete_next_abort). Both directions are checked,
 * because the barrier guards one shared path. */
ZTEST(ral_exec, test_cancel_barrier_drops_a_racing_completion)
{
	const uint64_t pta = 20000;
	const uint64_t tx_at = 60000;
	const uint16_t len = 16;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xC4);

	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, pta + 300); /* mid-frame */

	rstx_sim_node_complete_next_abort(&node_b);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_cancel(&ral_b));

	/* The reception that finished under the abort is dropped: exactly
	 * the cancel's own two events, and no RxEnd SUCCESS. */
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after a raced cancel");
	rstx_sim_advance_to(&ether, frame_end(pta, len) + 1000);
	expect_count(&rec_b, 2);

	/* Same barrier on the transmit side. */
	fill_psdu(pb_b, len, 0xC6);
	zassert_ok(tx_schedule(&ral_b, pb_b, tx_at, true));
	rstx_sim_node_complete_next_abort(&node_b);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_cancel(&ral_b));

	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 1000);
	expect_count(&rec_b, 2);
}

/* The barrier covers the other thing a radio can report from inside a
 * decided abort, which is that it had already begun. A ramp-up accepted
 * there would move the cancelled command to RUNNING. On a transmission
 * whose octets the port judges one at a time, as this one's are, the
 * suppressed ramp-up leaves no trace beyond the state the cancel closes
 * anyway, so what this test holds is the event sequence and the state; a
 * protected transmission, whose every octet is judged at the start, is
 * where the two orders differ, and the security suite drives it. */
ZTEST(ral_exec, test_cancel_barrier_drops_a_racing_rampup)
{
	const uint64_t tx_at = 100000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xC2);
	rec_reset(&rec_a);

	/* Explicit commit, nothing committed: ramp-up would abort it. */
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "not PENDING before ramp-up");

	rec_reset(&rec_a);
	rstx_sim_node_start_next_abort(&node_a);
	zassert_ok(rstx_ral_cancel(&ral_a));
	zassert_false(node_a.start_next_abort,
		      "the abort reported no ramp-up: this test would pass "
		      "without exercising the barrier at all");

	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after a cancel that raced its own ramp-up");

	/* Nothing airs afterwards and no further event closes anything. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 1000);
	expect_count(&rec_a, 2);
}

static void probe_schedule_tx_on_cancelled(struct rstx_ral *ral,
					   const struct rstx_ral_event *event)
{
	if (evt_is_cancelled_end(event)) {
		probe.ret = tx_schedule(ral, probe.pb, probe.at, true);
	}
}

/*
 * The cancel rules, and the port contract line they rest on (`op_abort` in
 * readystx/ral_port.h). An outcome the radio latched before the abort landed
 * is dropped inside the abort by the cancel barrier; delivered AFTER the
 * cancel returned it meets a RAL that has closed the lifecycle, and the guard
 * there is what keeps it from emitting a terminal event for a command that
 * already had one.
 *
 * The second half is the reason the contract sentence exists rather than a
 * defence in the RAL: rstx_ral_port_on_*() name no operation, so an outcome
 * arriving while a REPLACEMENT command is armed closes that one instead -
 * shown here on purpose, with a port the contract forbids. Anything that
 * changed this would have to change the contract line with it, which is what
 * this assertion is for.
 */
ZTEST(ral_exec, test_outcome_after_the_abort_returned)
{
	const uint64_t tx_at = 100000;
	const uint64_t rx_min = 200000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx;
	uint64_t reply_at;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xCC);

	/* Leg 1, transmission: nothing is armed when the stale outcome
	 * arrives, so nothing may be emitted and the RAL stays usable. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rstx_sim_node_latch_next_abort(&node_a);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	rec_reset(&rec_a);
	zassert_true(rstx_sim_node_replay_latched(&node_a),
		     "the abort latched no transmit outcome");
	expect_count(&rec_a, 0);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after a stale transmit outcome");

	/* Leg 2, reception: the same, on the other completion path. */
	rx = mk_rx(pb_a, rx_min, rx_min + 600);
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	rstx_sim_node_latch_next_abort(&node_a);
	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	rec_reset(&rec_a);
	zassert_true(rstx_sim_node_replay_latched(&node_a),
		     "the abort latched no receive outcome");
	expect_count(&rec_a, 0);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after a stale receive outcome");

	/*
	 * Leg 3 records a DEFECT, deliberately, under a port the contract
	 * forbids: a replacement command armed from inside the CANCELLED
	 * event is the lifecycle the stale outcome closes, because nothing
	 * in the callback says which operation it belongs to. Everything
	 * asserted below is damage, not desired behavior. A RAL that grew
	 * an operation identity would fail these three assertions, and
	 * that would be the improvement - so it, this leg and the
	 * `op_abort` contract line change together or not at all.
	 */
	reply_at = rstx_sim_now(&ether) + 50000;
	probe.pb = pb_a;
	probe.at = reply_at;
	/* Leg 2 declared the buffer's whole room for its reception. */
	pb_a->psdu_length = len;
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at + 300000, true));
	rstx_sim_node_latch_next_abort(&node_a);
	probe_arm(&ral_a, RSTX_RAL_EVT_TX_SCHEDULE_END,
		  probe_schedule_tx_on_cancelled);
	zassert_ok(rstx_ral_cancel(&ral_a));
	probe_expect_ran();
	expect_count(&rec_a, 4);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_cmd_status(&rec_a, 2, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	zassert_ok(probe.ret,
		   "the replacement transmission was never armed, so this leg "
		   "would record nothing (probe.ret %d)", probe.ret);

	rec_reset(&rec_a);
	zassert_true(rstx_sim_node_replay_latched(&node_a),
		     "the abort latched no outcome for the third leg");
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "DEFECT RECORDED: the cancelled operation's outcome was "
		      "expected to close the replacement's lifecycle, reporting "
		      "SUCCESS for a frame that has not aired yet");

	/*
	 * The second harm, recorded for the same reason: the radio the
	 * replacement armed is still armed, so its REAL outcome arrives
	 * later - and is dropped, because the RAL has nothing open. The
	 * client is never told what became of the frame it sent.
	 */
	rec_reset(&rec_a);
	rstx_sim_advance_to(&ether, frame_end(reply_at, len) + 1000);
	expect_count(&rec_a, 0);
}

/*
 * A schedule naming a buffer for which no partition has been declared is
 * rejected at intake, on both directions of a RAL that binds no cipher:
 * the status event carries REJECTED, no end event follows, nothing is
 * armed and the RAL is IDLE. Declaring the unsecured partition over the
 * same buffer is what makes it schedulable - the transmission and the
 * reception are then accepted - so omitting the declaration yields no
 * unsecured buffer, and the rejection is about the partition and nothing
 * else.
 */
ZTEST(ral_exec, test_a_schedule_without_a_partition_is_rejected)
{
	const uint64_t tx_at = 20000;
	struct rstx_ral_rx_params scan = mk_scan(pb_b, 1000);
	struct rstx_ral_packet_buffer *bare;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	/* B scans so anything a rejected transmission put on air would be
	 * observable. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &scan));
	rec_reset(&rec_b);

	rec_reset(&rec_a);
	zassert_ok(rstx_ral_buffer_create(&ral_a,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  mem_c, sizeof(mem_c)));
	bare = rec_evt(&rec_a, 0)->buffer_create_end.packet_buffer;
	zassert_not_null(bare);
	fill_psdu(bare, 8, 0x5C);

	rec_reset(&rec_a);
	zassert_true(tx_schedule(&ral_a, bare, tx_at, true) != 0,
		     "a transmission without a partition was not rejected");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "a rejected transmission armed the radio");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE);

	rec_reset(&rec_a);
	rx = mk_rx(bare, rstx_sim_now(&ether) + 1000,
		   rstx_sim_now(&ether) + 2000);
	zassert_true(rstx_ral_rx_schedule(&ral_a, &rx) != 0,
		     "a reception without a partition was not rejected");
	expect_count(&rec_a, 1);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_REJECTED);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "a rejected reception armed the radio");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE);

	/* Nothing aired, and no lifecycle opened to close. */
	rec_reset(&rec_a);
	rstx_sim_advance_to(&ether, frame_end(tx_at, 8) + 5000);
	expect_count(&rec_a, 0);
	expect_count(&rec_b, 0);

	/* The unsecured partition declared, the same buffer is scheduled. */
	plain_partition(&ral_a, &rec_a, bare);
	rec_reset(&rec_a);
	rx = mk_rx(bare, rstx_sim_now(&ether) + 1000,
		   rstx_sim_now(&ether) + 2000);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral_a));
	fill_psdu(bare, 8, 0x5C);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, bare, rstx_sim_now(&ether) + 20000,
			       true));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
}

/*
 * ACCEPTED says processing has started, so a cancel issued from inside
 * the synchronously emitted ACCEPTED CommandStatusEvent (a supported
 * pattern) aborts the just-armed radio operation: no frame ever appears
 * on the ether, the RAL is IDLE with no armed op, and a later schedule
 * works normally. Both commands are driven, because a cancel in PENDING
 * aborts the scheduled operation on each: it has something to abort only
 * if the arm precedes the event it is issued from, and a RAL that armed
 * afterwards would leave the radio running on a lifecycle the client has
 * already closed. The transmit leg is the one that can also SHOW the
 * resurrection, since a frame that reaches the air is observable at the
 * second node. */
ZTEST(ral_exec, test_cancel_from_accepted_callback)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xB8);

	/* B scans so a resurrected frame would be observable. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);

	rec_reset(&rec_a);
	cb_action.cancel_on_tx_accepted = true;
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	zassert_false(cb_action.cancel_on_tx_accepted, "callback did not run");
	zassert_ok(cb_action.cancel_ret, "in-callback cancel failed");

	expect_count(&rec_a, 3);
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	/* The scheduled operation was aborted, not resurrected after
	 * the callback returned: IDLE means no radio op is armed. */
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
		      "cancelled op still armed after schedule returned");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after in-callback cancel");

	/* Nothing airs and no further event closes the lifecycle. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_count(&rec_a, 3);
	expect_count(&rec_b, 0);

	/* The RAL is fully reusable. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a,
			       rstx_sim_now(&ether) + 20000, true));
	zassert_ok(rstx_ral_cancel(&ral_a));

	/*
	 * The receive leg of the same rule. A reception is armed before
	 * its own ACCEPTED for the same reason, and the cancel issued
	 * from inside that event must find the listening operation: the
	 * RAL ends up IDLE with the radio released, so the window it was
	 * given passes with nothing delivered and nothing to close.
	 */
	{
		const uint64_t rx_min = rstx_sim_now(&ether) + 20000;
		struct rstx_ral_rx_params rx2 =
			mk_rx(pb_a, rx_min, rx_min + 5000);

		rec_reset(&rec_a);
		cb_action.cancel_on_rx_accepted = true;
		zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx2));
		zassert_false(cb_action.cancel_on_rx_accepted,
			      "callback did not run");
		zassert_ok(cb_action.cancel_ret,
			   "in-callback cancel found no reception to abort");

		expect_count(&rec_a, 3);
		expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_RX_SCHEDULE,
				  RSTX_RAL_ACCEPTED);
		expect_evt(&rec_a, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
			   RSTX_RAL_CANCELLED);
		expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END,
			   RSTX_RAL_SUCCESS);

		zassert_equal(node_a.op, RSTX_SIM_OP_NONE,
			      "cancelled reception still armed");
		zassert_equal(probe_state(&ral_a, &rec_a),
			      RSTX_RAL_STATE_IDLE,
			      "not IDLE after in-callback cancel");

		/* Nothing re-arms behind the cancel: the whole window
		 * and its detection deadline pass in silence. */
		rstx_sim_advance_to(&ether, rx_min + 50000);
		expect_count(&rec_a, 3);
	}
}

/*
 * A cancel unwinds the whole lifecycle - radio operation aborted, state
 * back to IDLE - BEFORE its CANCELLED terminal event goes out, so the
 * callback receiving that event finds a free RAL and a free radio. Each
 * leg below schedules a fresh transmission from inside the CANCELLED
 * callback at the tightest legal target: it must be ACCEPTED, which
 * needs the state already closed, and it must then reach the air, which
 * needs the abort already behind it. Both directions are checked,
 * because the cancel path is one shared unwind. */
ZTEST(ral_exec, test_schedule_from_cancelled_callback)
{
	const uint64_t rx_min = 20000;
	const uint64_t tx_at = 40000;
	const uint64_t cancel_at = tx_at - lead() - 100; /* still PENDING */
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_min + 600);
	uint64_t reply_at;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xC8);
	fill_psdu(pb_b, len, 0xCA);

	/* Leg 1: a RUNNING reception, cancelled while listening. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rstx_sim_advance_to(&ether, node_b.last_listen_start);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "B not RUNNING at listen ramp-up");

	reply_at = rstx_sim_now(&ether) + lead();
	cb_action.tx_on_cancelled = true;
	cb_action.tx_pb = pb_b;
	cb_action.tx_at = reply_at;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_cancel(&ral_b));
	zassert_false(cb_action.tx_on_cancelled, "RxEnd callback did not run");
	zassert_ok(cb_action.tx_ret,
		   "schedule from RxEnd(CANCELLED) rejected: the cancelled "
		   "lifecycle was still open at its own terminal event");

	expect_count(&rec_b, 3);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_cmd_status(&rec_b, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_b, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	/* The operation armed from inside the cancel survives it and
	 * completes on its own schedule: the cancel's abort belongs to
	 * the operation it cancelled, not to the one that replaced it. */
	rstx_sim_advance_to(&ether, frame_end(reply_at, len));
	expect_count(&rec_b, 4);
	expect_evt(&rec_b, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "B not IDLE after the replacement transmission");

	/* Leg 2: a PENDING transmission, cancelled before ramp-up. */
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rstx_sim_advance_to(&ether, cancel_at);

	reply_at = cancel_at + lead();
	cb_action.tx_on_cancelled = true;
	cb_action.tx_pb = pb_a;
	cb_action.tx_at = reply_at;
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_cancel(&ral_a));
	zassert_false(cb_action.tx_on_cancelled, "TxEnd callback did not run");
	zassert_ok(cb_action.tx_ret,
		   "schedule from TxEnd(CANCELLED) rejected: the cancelled "
		   "lifecycle was still open at its own terminal event");

	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_cmd_status(&rec_a, 1, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, frame_end(reply_at, len));
	expect_count(&rec_a, 4);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "A not IDLE after the replacement transmission");
}

/*
 * The lifecycle closes (IDLE) before the terminal event is emitted, so
 * a command issued from inside the RxEnd callback with the tightest
 * legal target (now + min_schedule_lead) is ACCEPTED synchronously and
 * the back-to-back TX airs on time. */
ZTEST(ral_exec, test_schedule_from_rx_end_callback)
{
	const uint64_t pta = 20000;
	const uint16_t len = 8;
	const uint64_t reply_at = frame_end(pta, len) + lead();
	struct rstx_ral_rx_params rx = mk_rx(pb_b, pta - 300, pta + 300);
	struct rstx_ral_packet_buffer *pb_back;
	struct rstx_ral_rx_params rx_a;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x66);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	/* B's callback replies with the received buffer at RxEnd. */
	cb_action.tx_on_rx_end = true;
	cb_action.tx_pb = pb_b;
	cb_action.tx_at = reply_at;

	rstx_sim_advance_to(&ether, frame_end(pta, len));

	/* RxEnd SUCCESS, then - synchronously from inside its delivery -
	 * the reply TX's ACCEPTED CommandStatusEvent. */
	zassert_ok(cb_action.tx_ret, "in-callback schedule rejected");
	expect_count(&rec_b, 3);
	expect_rx_success(&rec_b, 1, pta);
	expect_cmd_status(&rec_b, 2, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* A (IDLE after its TxEnd) listens for the reply. */
	pb_back = make_buffer(&ral_a, &rec_a, mem_c, sizeof(mem_c));
	rx_a = mk_rx(pb_back, rstx_sim_now(&ether) + lead(),
		     rstx_sim_now(&ether) + lead() + 500);
	rx_a.scan = true;
	rec_reset(&rec_a);
	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx_a));

	rstx_sim_advance_to(&ether, frame_end(reply_at, len) + 100);
	expect_count(&rec_b, 4);
	expect_evt(&rec_b, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_a, 2);
	expect_rx_success(&rec_a, 1, reply_at);
}

/* The same order at the end of a SUCCESSFUL transmission, which is
 * the lifecycle every flood spends its time in. The command closes
 * (IDLE) before its terminal event is emitted, so a transmission
 * issued from inside the TxEnd callback - the first moment a client
 * learns the frame went out - is ACCEPTED synchronously and airs.
 *
 * The RX twin above and the two cancelled ones beside it all leave this
 * one uncovered, and it is the arm a relay actually runs: a port that
 * emitted the terminal event with the lifecycle still open would refuse
 * exactly the re-arm a back-to-back flood slot makes, and every test
 * that schedules from OUTSIDE the callback would pass through it.
 */
ZTEST(ral_exec, test_schedule_from_tx_end_callback)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	uint64_t next_at;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0x5B);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));

	next_at = frame_end(tx_at, len) + lead() + 1000;
	probe.pb = pb_a;
	probe.at = next_at;
	probe_arm(&ral_a, RSTX_RAL_EVT_TX_SCHEDULE_END, probe_schedule_tx);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	probe_expect_ran();
	zassert_ok(probe.ret,
		   "the follow-on transmission was rejected: the completed "
		   "lifecycle was still open at its own terminal event "
		   "(probe.ret %d)", probe.ret);

	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_cmd_status(&rec_a, 2, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	rstx_sim_advance_to(&ether, frame_end(next_at, len));
	expect_count(&rec_a, 4);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "A not IDLE after the follow-on transmission");
}

/* On a scan = FALSE window, a frame detected before the detection
 * deadline whose PTA falls after rx_max_at ends the reception
 * ERROR_PTA_TIMEOUT at the instant it is detected - on this ether its
 * PTA - and not at the detection deadline: the window is judged where
 * the frame is detected, not where the interval ends. No data event is
 * emitted for the positions it requested, t_rx is zero, and the late
 * frame concludes nothing more. The second arm is the same frame under a
 * frame deadline already spent at its detection: the PTA timeout is
 * settled at rx_max_at, before any deadline anchored there can be, so it
 * is the status the reception ends with. */
ZTEST(ral_exec, test_rx_pta_after_window_is_a_pta_timeout)
{
	const uint64_t rx_min = 20000;
	const uint64_t rx_max = 20500;
	const uint64_t deadline = rx_max + 1600; /* cfg detect_interval */
	const uint64_t pta = rx_max + 100;       /* inside (rx_max, deadline] */
	const uint64_t rx_min2 = 40000;
	const uint64_t rx_max2 = 40500;
	const uint64_t pta2 = rx_max2 + 100;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_max);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x9C);

	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 0;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

	rstx_sim_advance_to(&ether, pta - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, pta);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_PTA_TIMEOUT);
	zassert_equal(rec_evt(&rec_b, 1)->rx_schedule_end.t_rx, 0,
		      "a PTA timeout reported a timestamp");
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after the PTA timeout");

	/* Neither the detection deadline nor the late frame concludes the
	 * closed lifecycle. */
	rstx_sim_advance_to(&ether, deadline + 5000);
	expect_count(&rec_b, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* The deadline rx_max_at + 50 is spent 50 ticks before the frame
	 * is detected, and the PTA timeout still ends the reception. */
	rx = mk_rx(pb_b, rx_min2, rx_max2);
	rx.frame_timeout = 50;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta2, true));
	rstx_sim_advance_to(&ether, frame_end(pta2, len));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_PTA_TIMEOUT);
}

/* The window's EARLY edge. A scan = FALSE receiver listens ahead of
 * rx_min_at, so a frame whose PTA falls before the window is one it
 * really hears - and it is not a detected frame of this command:
 * nothing is delivered, no event is emitted for it, and the window
 * survives. First arm: the early frame is the only one, and the
 * reception still concludes ERROR_DETECTION_TIMEOUT exactly at its own
 * detection deadline - the disregarded frame neither succeeds nor
 * closes the window early. Second arm: a later frame INSIDE the window
 * succeeds with its own t_rx, which is what "the window survives" means
 * at the interface. The port's half, which takes its radio off a frame
 * it locked and listens again, is judged in its arithmetic (nrf52_phy
 * suite). */
ZTEST(ral_exec, test_rx_pta_before_window_keeps_the_window)
{
	const uint64_t rx_min = 20000;
	const uint64_t rx_max = 20500;
	const uint64_t deadline = rx_max + 1600; /* cfg detect_interval */
	const uint64_t early_pta = rx_min - 100; /* after listen start */
	const uint16_t len = 8;
	const uint64_t rx_min2 = 40000;
	const uint64_t rx_max2 = 41500;
	const uint64_t early2 = rx_min2 - 100;
	const uint64_t pta2 = 41000;
	const uint16_t len2 = 1;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_max);
	struct rstx_ral_rx_params rx2 = mk_rx(pb_b, rx_min2, rx_max2);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x5B);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, early_pta, true));

	/* Listening leads the early PTA, so the refusal below is the
	 * window's and not a not-yet-listening artifact. */
	rstx_sim_advance_to(&ether, early_pta - 1);
	zassert_true(node_b.last_listen_start <= early_pta - 1,
		     "B not listening ahead of the early PTA");

	/* The early frame ends without any event on B. */
	rstx_sim_advance_to(&ether, frame_end(early_pta, len));
	expect_count(&rec_b, 1);

	/* The window concludes at ITS deadline, not the frame's end. */
	rstx_sim_advance_to(&ether, deadline - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* Second arm: an early frame, then one inside the window. */
	fill_psdu(pb_a, len2, 0x21);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx2));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, early2, true));

	rstx_sim_advance_to(&ether, early2 - 1);
	zassert_true(node_b.last_listen_start <= early2 - 1,
		     "B not listening ahead of the second early PTA");
	rstx_sim_advance_to(&ether, frame_end(early2, len2));
	expect_count(&rec_b, 1);

	fill_psdu(pb_a, len, 0x77);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta2, true));
	rstx_sim_advance_to(&ether, frame_end(pta2, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta2);

	/* The stale deadline never concludes the closed lifecycle. */
	rstx_sim_advance_to(&ether, rx_max2 + 1600 + 5000);
	expect_count(&rec_b, 2);
}

/* The window judges the RAL's own determination of the PTA - the
 * instant reported as t_rx - not the raw on-air instant, so a stored
 * phyRxRmarkerOffset moves the window's admission together with the
 * report and the judged and reported instants cannot disagree. First
 * arm: an on-air PTA exactly at rx_min_at whose determination falls
 * one offset before it is refused like any early frame, and the
 * window runs to its detection deadline. Second arm: an on-air PTA
 * one offset inside whose determination sits exactly at the edge is
 * admitted - inclusive - and t_rx is that determination. */
ZTEST(ral_exec, test_rx_window_judges_the_determination)
{
	const uint64_t rx_min = 20000;
	const uint64_t rx_max = 20500;
	const uint64_t deadline = rx_max + 1600; /* cfg detect_interval */
	const uint64_t rx_min2 = 40000;
	const uint64_t rx_max2 = 40500;
	const uint32_t offset = 200;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_min, rx_max);
	struct rstx_ral_rx_params rx2 = mk_rx(pb_b, rx_min2, rx_max2);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	set_conf(&ral_b, &rec_b, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET, offset);
	fill_psdu(pb_a, len, 0x3D);

	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, rx_min, true));
	rstx_sim_advance_to(&ether, deadline - 1);
	expect_count(&rec_b, 1);
	rstx_sim_advance_to(&ether, deadline);
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_DETECTION_TIMEOUT);

	fill_psdu(pb_a, len, 0x3E);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx2));
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, rx_min2 + offset, true));
	rstx_sim_advance_to(&ether, frame_end(rx_min2 + offset, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, rx_min2);
}

/* The window's early edge under scan = TRUE. A scan listens from its
 * intake, so a frame whose PTA precedes rx_min_at is one it hears, and
 * it is no more a detected frame of this command than it is of a
 * scan = FALSE one: nothing is delivered and no event is emitted for
 * it, not even for the position it requested, and the scan goes on
 * listening - here to a frame inside the window, which succeeds with
 * its own t_rx. */
ZTEST(ral_exec, test_rx_scan_pta_before_window_keeps_listening)
{
	const uint64_t rx_min = 30000;
	const uint64_t early_pta = rx_min - 100;
	const uint64_t pta = rx_min + 2000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, rx_min);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x4E);

	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 0;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, early_pta, true));

	/* The scan is listening when the early frame begins, so what
	 * follows is the window's refusal and not a radio that was not
	 * yet on. */
	rstx_sim_advance_to(&ether, early_pta - 1);
	zassert_true(node_b.last_listen_start <= early_pta - 1,
		     "B not listening ahead of the early PTA");
	rstx_sim_advance_to(&ether, frame_end(early_pta, len));
	expect_count(&rec_b, 1);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_RUNNING,
		      "an early frame ended the scan");

	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 3);
	zassert_equal((int)rec_evt(&rec_b, 1)->id,
		      (int)RSTX_RAL_EVT_RX_DATA_AVAILABLE);
	expect_rx_success(&rec_b, 2, pta);
}

/* The late edge judges the RAL's own determination of the PTA - the
 * instant a successful reception reports as t_rx - on a scan as on any
 * reception, so one computation of the PTA decides the judgement and
 * the report alike. The offset is unsigned, so the determination never
 * follows the arrival. First arm: a frame arriving one offset past
 * rx_max_at is determined exactly at it and received - inclusive - with
 * that t_rx; judged on the raw arrival it would be a PTA timeout.
 * Second arm: one tick further, and the determination is past
 * rx_max_at, which a judgement taking the offset twice would still
 * admit. */
ZTEST(ral_exec, test_rx_scan_late_edge_judges_the_determination)
{
	const uint16_t len = 4;
	const uint32_t offset = 500; /* radio ticks */
	const uint64_t rx_max1 = 30000;
	const uint64_t rx_max2 = 60000;
	struct rstx_ral_rx_params rx;

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x5A);
	set_conf(&ral_b, &rec_b, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET, offset);

	rx = mk_rx(pb_b, 1200, rx_max1);
	rx.scan = true;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, rx_max1 + offset, true));
	rstx_sim_advance_to(&ether, frame_end(rx_max1 + offset, len));
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, rx_max1);

	fill_psdu(pb_a, len, 0x5B);
	rx = mk_rx(pb_b, 40000, rx_max2);
	rx.scan = true;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, rx_max2 + offset + 1, true));
	rstx_sim_advance_to(&ether, frame_end(rx_max2 + offset + 1, len));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_PTA_TIMEOUT);
}

/* A frame deadline the calibration puts before the instant the frame
 * locked concludes the reception AT the lock, and never before it, the
 * deadline applying after successful frame detection. The window admits
 * by determination, so a non-zero phyRxRmarkerOffset lets a raw lock
 * land up to that offset past rx_max_at, and a frame_timeout below the
 * excess names an instant already gone: 20000 + 100 against a lock
 * at 20500. What the reception owes is its FRAME_TIMEOUT verdict at the
 * lock, and no octet - the first completes at 20628, past the floored
 * deadline, and none had arrived when the budget ran out. */
ZTEST(ral_exec, test_rx_frame_deadline_never_precedes_the_lock)
{
	const uint16_t len = 4;
	const uint64_t rx_at = 20000;
	const uint64_t pta = 20500;
	const uint32_t offset = 500;
	struct rstx_ral_rx_params rx = mk_rx(pb_b, rx_at, rx_at);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	set_conf(&ral_b, &rec_b, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET, offset);
	fill_psdu(pb_a, len, 0x6D);

	rx.frame_timeout = 100;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx_trig[0] = 0;
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));
	rstx_sim_advance_to(&ether, frame_end(pta, len));
	expect_count(&rec_b, 2);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END,
		   RSTX_RAL_ERROR_FRAME_TIMEOUT);
	zassert_equal(probe_state(&ral_b, &rec_b), RSTX_RAL_STATE_IDLE,
		      "not IDLE after the floored deadline");
}

/* ------------------------------------------------------------------ */
/* Tx_Data_Commit                                                      */
/* ------------------------------------------------------------------ */

/* Commit is NOT_ALLOWED with no active command (SLEEP, IDLE) and while
 * the active command is an RX (which also shows Rx_Schedule became the
 * active command) - and in IDLE after a transmission has closed, where
 * the last command the instance ran was a transmission, so what refuses
 * the commit is the state and nothing else. */
ZTEST(ral_exec, test_commit_not_allowed)
{
	struct rstx_ral_rx_params rx = mk_rx(pb_a, 20000, 20600);
	const uint64_t tx_at = 60000;

	rec_reset(&rec_a);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4) < 0,
		     "commit ok in SLEEP");
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);

	wake(&ral_a, &rec_a);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4) < 0,
		     "commit ok in IDLE");
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);

	zassert_ok(rstx_ral_rx_schedule(&ral_a, &rx));
	expect_cmd_status(&rec_a, 2, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4) < 0,
		     "commit ok while RX active");
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);

	zassert_ok(rstx_ral_cancel(&ral_a));
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_CANCELLED);
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_CANCEL_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_a, 6);

	fill_psdu(pb_a, 8, 0x40);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	rstx_sim_advance_to(&ether, frame_end(tx_at, 8));
	expect_evt(&rec_a, 7, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4) < 0,
		     "commit ok in IDLE after a transmission");
	expect_evt(&rec_a, 8, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
	expect_count(&rec_a, 9);
}

/*
 * The commit position never decreases - a target below it is
 * COMMIT_OUT_OF_ORDER, a target at it the commit that has no effect and
 * completes SUCCESS - and a commit refers to the active transmission,
 * whose fully committed frame completes with SUCCESS.
 *
 * "Never decreases" is asserted on both sides of the radio's start
 * rather than in the PENDING state alone: with the radio ramped up and
 * the frame going out, a target below the position is still refused as
 * out of order, so the octets are still committed; once the lifecycle
 * has closed the same call is refused for want of an active command,
 * which is where the commit position ends. */
ZTEST(ral_exec, test_commit_ordering)
{
	const uint64_t tx_at = 100000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xD0);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	/* Octet 2 is already committed: `t < c`, out of order (065). */
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2) < 0,
		     "backwards commit accepted");
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);

	/* `t = c`: no effect, SUCCESS (251). */
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	/* The radio is up and the frame is on air: the octets committed
	 * before it are committed still (246). */
	rstx_sim_advance_to(&ether, tx_at);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "not RUNNING while the frame is on air");
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2) < 0,
		     "backwards commit accepted mid-transmission");
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);

	/* Fully committed by ramp-up: no TX_DATA_LATE, normal SUCCESS. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 7);
	expect_evt(&rec_a, 6, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	/* And the transmission has ended: the same call no longer meets a
	 * commit position to move at all (246). */
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2) < 0,
		     "commit accepted after the transmission ended");
	expect_evt(&rec_a, 7, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_NOT_ALLOWED);
}

static void probe_commit(struct rstx_ral *ral,
			 const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	probe.ret = rstx_ral_tx_data_commit(ral,
					    RSTX_RAL_BUFFER_REGION_ABSOLUTE, probe.until);
}

/* A commit marks its octets before it reports that it did, so the
 * watermark a second commit is judged against is already the first
 * one's - including when that second commit is issued from inside the
 * first's end event, which is the only place the two orders differ.
 * Without it a client that commits from its own commit callback would
 * be told an already-committed range is still open, and the
 * out-of-order rule would hold everywhere except where a client is
 * fastest to ask. */
ZTEST(ral_exec, test_commit_from_commit_callback)
{
	const uint64_t tx_at = 100000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xD4);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* Commit through octet 6; the probe answers that event by
	 * committing through octet 2, which is behind the watermark the
	 * commit it is answering has just set. */
	probe.until = 2;
	probe_arm(&ral_a, RSTX_RAL_EVT_TX_DATA_COMMIT_END, probe_commit);
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 6));
	probe_expect_ran();
	zassert_true(probe.ret < 0,
		     "a commit behind the watermark was accepted from inside "
		     "the end event of the commit that set it");

	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);

	/* The refused nested commit left the watermark where the accepted
	 * one put it: committing the rest still completes the frame. */
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 5);
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* `until` is an end offset into the PSDU, valid over
 * `[0, psdu_length - F]` under ABSOLUTE and over `[0, S]` under a region
 * value, `S` the size of the named region; past either bound the commit
 * ends ERROR_INVALID_BUFFER_RANGE and the commit position stays where it
 * was.
 *
 * The position is read back through the commit with no effect: after
 * a commit to 4 and the refusals, a commit to 4 again is SUCCESS, which
 * it could not be had a refused commit moved the position anywhere. The
 * fixture's partition is the unsecured one, so its unsecured region is
 * the whole frame content and the regions after it are empty at its
 * end. The commit that does land at the end is what airs, and the node
 * listening across the whole transmission receives exactly the
 * `psdu_length` the packet carries. */
ZTEST(ral_exec, test_an_until_outside_its_valid_range_is_refused)
{
	const uint64_t tx_at = 100000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xD8);

	/* B scans, so the length that aired is read at the receiver. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					     (uint16_t)(len + 1u)) < 0,
		     "a commit past the frame content was accepted");
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_UNSECURED,
					     (uint16_t)(len + 1u)) < 0,
		     "a commit past the unsecured region was accepted");
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ENCRYPTED,
					     1) < 0,
		     "a commit past the empty encrypted region was accepted");
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	/* The position stands where the accepted commit put it. */
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4),
		   "a refused commit moved the commit position");
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	/* The end of the frame content is still a valid offset. */
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 6, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) - 1);
	expect_count(&rec_a, 7);
	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 8);
	expect_evt(&rec_a, 7, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_count(&rec_b, 1);
	expect_rx_success(&rec_b, 0, tx_at);
	zassert_equal(rx_delivered(&rec_b, 0, pb_b), len,
		      "the frame on air is not the PSDU the packet carries "
		      "(%u octets received)",
		      (unsigned int)rx_delivered(&rec_b, 0, pb_b));
}

/* Under packet_implicit_commit = TRUE the commit position is set to `C`,
 * the end of the frame content, when the schedule is accepted, so every
 * frame-content octet is committed already. A commit to an offset inside
 * the frame content names a target below the position and is
 * COMMIT_OUT_OF_ORDER, while `C` itself is the commit with no effect;
 * neither disturbs the transmission the implicit commit already
 * completed. */
ZTEST(ral_exec, test_an_implicit_commit_puts_the_position_at_the_end)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xE8);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4) < 0,
		     "commit inside an implicitly committed frame accepted");
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);

	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 4);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/*
 * packet_implicit_commit = FALSE with a frame-content octet uncommitted
 * at its deadline aborts the transmission with ERROR_TX_DATA_LATE, and no
 * frame ever appears on the ether - not a frame cut to the committed
 * half, which is what undercommitting does NOT do. The second node
 * scanning across the whole frame and past its end is what carries the
 * rule, a negative: an uncommitted octet reaches nobody. The deadline
 * itself is pinned tick by tick here, at the instant this platform places
 * it: the PTA, where the ether composes the frame. The transmission is
 * RUNNING one tick before it. */
ZTEST(ral_exec, test_tx_data_late_at_the_pta)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xE0);

	/* B scans so a partial/late frame would be observable. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4)); /* half the PSDU */

	rstx_sim_advance_to(&ether, tx_at - 1);
	expect_count(&rec_a, 2);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "not RUNNING between ramp-up and the PTA");
	rstx_sim_advance_to(&ether, tx_at);
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END,
		   RSTX_RAL_ERROR_TX_DATA_LATE);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE, "TX still armed");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after TX_DATA_LATE");

	/* Nothing on the air, no further events. */
	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_count(&rec_a, 3);
	expect_count(&rec_b, 0);
}

/* The evaluation is deferred as far as this platform allows, which is
 * the PTA, so a commit completing the PSDU after the transmission
 * started ramping up and before its PTA is in time: the frame airs
 * whole and the scanning node receives it. */
ZTEST(ral_exec, test_a_commit_between_rampup_and_the_pta_is_in_time)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xE3);

	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4)); /* half the PSDU */

	rstx_sim_advance_to(&ether, tx_at - 1);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_RUNNING,
		      "the transmission has not started ramping up");
	zassert_ok(rstx_ral_tx_data_commit(
		&ral_a, RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(pb_b->psdu_length, len);
}

/* What the RAL handed a port's tx_commit, in order. */
static struct rstx_ral_port_ops commit_spy_ops;
static uint16_t commit_spy_seen[4];
static int commit_spy_calls;

static void commit_spy(const struct rstx_ral_port *port,
		       uint16_t commit_pos)
{
	ARG_UNUSED(port);
	if (commit_spy_calls < (int)ARRAY_SIZE(commit_spy_seen)) {
		commit_spy_seen[commit_spy_calls] = commit_pos;
	}
	commit_spy_calls++;
}

/* A port that evaluates each octet at its own deadline is told every
 * move of the commit position, with its value - an offset into the
 * PSDU - once per commit that succeeds, and not for one the RAL
 * refused, which moved nothing. The simulator reads the position where
 * it evaluates and takes no notification, so the notification is
 * watched through a table of its own in front of the node's. */
ZTEST(ral_exec, test_every_commit_reaches_the_port)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	commit_spy_ops = *node_a.port.ops;
	commit_spy_ops.tx_commit = commit_spy;
	node_a.port.ops = &commit_spy_ops;
	commit_spy_calls = 0;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xE5);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 3));
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2) < 0,
		     "a commit below the watermark was accepted");
	zassert_ok(rstx_ral_tx_data_commit(
		&ral_a, RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));

	zassert_equal(commit_spy_calls, 2, "the port was told %d times",
		      commit_spy_calls);
	zassert_equal(commit_spy_seen[0], 3);
	zassert_equal(commit_spy_seen[1], len);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* A frame of no content has no octet a commit deadline could belong
 * to, so it is never late, whatever has been committed - here nothing
 * at all, on an explicit commit: its `C` is 0, which is where the
 * commit position starts. The PSDU starts at a nonzero offset into its
 * buffer, which the position, an offset into the PSDU, does not
 * count. */
ZTEST(ral_exec, test_an_empty_psdu_is_never_late)
{
	struct rstx_sim_config cfg;
	const uint64_t tx_at = 20000;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	zassert_true((uint16_t)(pb_a->psdu - pb_a->buffer_data) > 0u);
	pb_a->psdu_length = 0;
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	rstx_sim_advance_to(&ether, frame_end(tx_at, 0) + 5000);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* Commits that complete before tx_at less the port's scheduling lead
 * are never late. That instant is readable - the attribute serving the
 * lead reads the same descriptor field this test's lead() reads - so
 * it is the safe commit instant a client can derive, whatever later
 * instant a port evaluates at; this one commits the whole PSDU one
 * tick before it, the latest instant the guarantee covers, and the
 * frame airs and is received whole. */
ZTEST(ral_exec, test_commits_before_the_readable_instant_are_never_late)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xE7);

	/* B scans, so the frame's reaching the air is asserted at the
	 * receiver rather than believed from the transmitter. */
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));

	rstx_sim_advance_to(&ether, tx_at - lead() - 1);
	zassert_ok(rstx_ral_tx_data_commit(
		&ral_a, RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* The offset clause is load-bearing - a stored non-zero
 * phyTxRmarkerOffset moves the frame, and every octet's deadline with
 * it, earlier by exactly its value, because the arm subtracts the
 * offset; the intake bound carries the same term, which moves what the
 * intake admits and not where the arm falls. The evaluation is pinned
 * at the moved PTA the way the sibling test above pins the unmoved
 * one: nothing one tick before it, the late abort exactly at it - so a
 * client counting from tx_at alone, ignoring its own stored offset,
 * would miss its budget by the offset. */
ZTEST(ral_exec, test_a_stored_tx_offset_moves_the_readable_instant)
{
	const uint64_t tx_at = 20000;
	const uint32_t offset = 64;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xE8);
	set_conf(&ral_a, &rec_a, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, offset);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4)); /* half the PSDU */

	rstx_sim_advance_to(&ether, tx_at - offset - 1);
	expect_count(&rec_a, 2);
	rstx_sim_advance_to(&ether, tx_at - offset);
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END,
		   RSTX_RAL_ERROR_TX_DATA_LATE);
}

/* The unwind that ends a transmission for a late commit closes the
 * lifecycle before it reports it, like every other terminal event. The
 * client this matters to is the obvious one - answer "your commit was
 * late" by scheduling the transmission again - and it is the only
 * observer, since the state a test reads after the callback has unwound
 * is the same either way. */
ZTEST(ral_exec, test_schedule_from_tx_data_late_callback)
{
	const uint64_t tx_at = 20000;
	const uint64_t retry_at = 60000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xE4);

	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4)); /* half the PSDU */

	probe.pb = pb_a;
	probe.at = retry_at;
	probe_arm(&ral_a, RSTX_RAL_EVT_TX_SCHEDULE_END, probe_schedule_tx);

	rstx_sim_advance_to(&ether, tx_at);
	probe_expect_ran();
	zassert_ok(probe.ret,
		   "the retry was rejected: the transmission ERROR_TX_DATA_LATE "
		   "ends was still RUNNING at its own terminal event");

	expect_count(&rec_a, 4);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END,
		   RSTX_RAL_ERROR_TX_DATA_LATE);
	expect_cmd_status(&rec_a, 3, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* The retry is a full packet_implicit_commit transmission and airs. */
	rstx_sim_advance_to(&ether, frame_end(retry_at, len));
	expect_count(&rec_a, 5);
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* The commit position is an offset into the PSDU, whatever offset into
 * its buffer the PSDU starts at, so `until = psdu_length` commits every
 * frame-content octet of a PSDU placed four octets into its buffer and
 * the transmission airs, and one octet short of it leaves the last
 * octet uncommitted, which the deadline check stops. A RAL counting the
 * position from the start of `buffer_data` answers both the other way:
 * the first short of the frame by the PSDU's offset, the second past
 * it. */
ZTEST(ral_exec, test_the_commit_position_counts_from_the_psdu)
{
	struct rstx_sim_config cfg;
	const uint64_t tx_at = 20000;
	const uint64_t tx_at2 = 40000;
	const uint16_t len = 8;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 4;
	cfg.buffer_space_margin = 4;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	zassert_equal((uint16_t)(pb_a->psdu - pb_a->buffer_data), 4);
	fill_psdu(pb_a, len, 0xE4);
	rec_reset(&rec_a);

	/* One octet short of the frame content: its last octet is late. */
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(len - 1u)));
	rstx_sim_advance_to(&ether, tx_at);
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END,
		   RSTX_RAL_ERROR_TX_DATA_LATE);
	zassert_equal(node_a.op, RSTX_SIM_OP_NONE, "TX still armed");
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "not IDLE after TX_DATA_LATE");

	/* The same PSDU committed through its last octet transmits. */
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at2, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   len));
	rstx_sim_advance_to(&ether, frame_end(tx_at2, len));
	expect_count(&rec_a, 3);
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* On a PHY whose PSDU counts a frame check sequence, the frame content
 * ends `F` octets short of `psdu_length`, and so do the commit
 * position and `until`'s valid range: the FCS is the port's to compute
 * and needs no commit. A frame whose every frame-content octet is
 * committed airs whole, the port's field in its last octets, and an
 * `until` reaching into the FCS lies outside its valid range. */
ZTEST(ral_exec, test_the_fcs_needs_no_commit)
{
	struct rstx_sim_config cfg;
	const uint64_t pta = 20000;
	const uint16_t len = 10;

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	env_setup(&cfg);
	zassert_equal(port_a->psdu_fcs_octets, 2);
	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);

	fill_psdu(pb_a, len, 0x60);
	{
		struct rstx_ral_rx_params rx_p = mk_rx(pb_b, pta - 300,
						       pta + 300);

		rec_reset(&rec_b);
		zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx_p));
	}
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta, false));
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					     (uint16_t)(len - 1u)) < 0,
		     "a commit reaching into the FCS was accepted");
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(len - 2u)));
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_SUCCESS);

	rstx_sim_advance_to(&ether, pta +
				    (uint64_t)len * ether.cfg.ticks_per_octet);
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_b, 1, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(pb_b->psdu_length, len,
		      "the frame did not air whole");
	zassert_mem_equal(pb_b->psdu, pb_a->psdu, len - 2U,
			  "the frame content on air");
}

/* Under a region value the target position is `until` plus the sizes of
 * the regions ahead of the named one, translated through the declared
 * partition. On the unsecured partition this fixture declares, the
 * unsecured region is the whole frame content, so a target inside it is
 * the absolute offset it names; the two regions after it are empty and
 * begin where the frame content ends, so a commit to either at 0 -
 * `until` equal to the size of the region - commits every frame-content
 * octet, and the frame airs. Read back through the commit position: a
 * target below it is out of order and one at it has no effect. */
ZTEST(ral_exec, test_a_region_relative_commit_is_translated_through_the_partition)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	struct rstx_ral_rx_params rx = mk_scan(pb_b, 1000);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0xC4);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	rec_reset(&rec_b);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_UNSECURED, 4));
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					     3) < 0,
		     "the unsecured offset 4 did not commit through octet 3");
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4),
		   "the unsecured offset 4 committed past octet 4");

	/* The empty authenticated region begins at the end of the frame
	 * content: its offset 0 commits every octet before it. */
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
					   0));
	zassert_true(rstx_ral_tx_data_commit(&ral_a,
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					     (uint16_t)(len - 1u)) < 0,
		     "the empty region's offset 0 did not commit the frame");
	expect_evt(&rec_a, 5, RSTX_RAL_EVT_TX_DATA_COMMIT_END,
		   RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER);
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0));

	rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
	expect_evt(&rec_a, 7, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	expect_evt(&rec_b, 0, RSTX_RAL_EVT_RX_SCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(pb_b->psdu_length, len);
}

/* An `addressing_mode` outside the enumeration names no region, so
 * `until` has no valid range at all and the commit ends
 * ERROR_INVALID_BUFFER_RANGE - within the commit's own range of
 * statuses - whatever `until` is, the commit position left where it was:
 * a commit to it is still the one with no effect. */
ZTEST(ral_exec, test_a_mode_that_names_no_region_leaves_until_no_range)
{
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;
	const enum rstx_ral_buffer_region nowhere =
		(enum rstx_ral_buffer_region)0x7F;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xC8);
	rec_reset(&rec_a);

	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2));
	for (uint16_t until = 0; until <= len; until = (uint16_t)(until + 4u)) {
		zassert_true(rstx_ral_tx_data_commit(&ral_a, nowhere, until) < 0,
			     "a mode naming no region committed %u",
			     (unsigned int)until);
		expect_evt(&rec_a, rec_a.count - 1,
			   RSTX_RAL_EVT_TX_DATA_COMMIT_END,
			   RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	}
	zassert_ok(rstx_ral_tx_data_commit(&ral_a,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 2),
		   "a refused commit moved the commit position");
	zassert_ok(rstx_ral_cancel(&ral_a));
}

/* Read back, from inside a transmission's end event, the range it had
 * committed, through both range commands - the read and the report of a
 * write - so the answer is the ownership question and nothing else. */
static void probe_committed_range(struct rstx_ral *ral,
				  const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	probe.ret = rstx_ral_buffer_ensure_available(
		ral, probe.pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, probe.until);
	if (probe.ret == 0) {
		probe.ret = rstx_ral_buffer_mark_touched(
			ral, probe.pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0,
			probe.until);
	}
}

/* The RAL returns all of `buffer_data` to the caller before it emits
 * `RAL_Tx_Schedule_CommandEndEvent`, whatever status it reports - here
 * SUCCESS, CANCELLED and ERROR_TX_DATA_LATE. A client reading the frame
 * back from inside the end event, or reporting a write over it, is
 * answered SUCCESS where the same request before the end, over octets
 * the transmission had committed, is refused. */
ZTEST(ral_exec, test_every_transmit_end_returns_the_buffer_first)
{
	static const struct {
		const char *how;
		uint16_t until;
		enum rstx_ral_status status;
	} arms[] = {
		{ "SUCCESS", 8, RSTX_RAL_SUCCESS },
		{ "CANCELLED", 8, RSTX_RAL_CANCELLED },
		{ "ERROR_TX_DATA_LATE", 4, RSTX_RAL_ERROR_TX_DATA_LATE },
	};
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	for (size_t k = 0; k < ARRAY_SIZE(arms); k++) {
		const uint64_t tx_at = rstx_sim_now(&ether) + 20000;
		int ends = 0;

		fill_psdu(pb_a, len, (uint8_t)(0x70u + k));
		rec_reset(&rec_a);
		zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, false));
		zassert_ok(rstx_ral_tx_data_commit(
			&ral_a, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
			arms[k].until));
		zassert_true(rstx_ral_buffer_ensure_available(
				     &ral_a, pb_a,
				     RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 4) < 0,
			     "%s: the committed octets were the caller's "
			     "while the transmission ran", arms[k].how);

		probe.pb = pb_a;
		probe.until = len;
		probe_arm(&ral_a, RSTX_RAL_EVT_TX_SCHEDULE_END,
			  probe_committed_range);
		if (arms[k].status == RSTX_RAL_CANCELLED) {
			zassert_ok(rstx_ral_cancel(&ral_a));
		} else {
			rstx_sim_advance_to(&ether, frame_end(tx_at, len) + 5000);
		}
		probe_expect_ran();
		zassert_equal(probe.ret, 0,
			      "%s: the buffer was still the RAL's inside the "
			      "end event (%d)", arms[k].how, probe.ret);
		for (int i = 0; i < rec_a.count; i++) {
			if (rec_a.evts[i].id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
				ends++;
				zassert_equal(rec_a.evts[i].tx_schedule_end
						      .command_status,
					      arms[k].status,
					      "%s: the transmission ended %d",
					      arms[k].how,
					      rec_a.evts[i].tx_schedule_end
						      .command_status);
			}
		}
		zassert_equal(ends, 1, "%s: %d end events", arms[k].how, ends);
	}
}

/* ------------------------------------------------------------------ */
/* Preschedule                                                         */
/* ------------------------------------------------------------------ */

/*
 * Preschedule succeeds for a future op_at whichever of the two schedule
 * commands command_id names, fails with ERROR_INVALID_PARAMETER for a
 * past (or present) op_at, never transitions the state and never
 * becomes the active command.
 * Every other assertion here that names the reception command expects a
 * refusal, so without the reception's own success a RAL answering the
 * transmission's hint alone would pass them all. */
ZTEST(ral_exec, test_preschedule)
{
	const uint64_t now = 10000;
	const uint64_t tx_at = 20000;
	const uint16_t len = 8;

	wake(&ral_a, &rec_a);
	fill_psdu(pb_a, len, 0xF0);
	rstx_sim_advance_to(&ether, now);
	rec_reset(&rec_a);

	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					now + 5000));
	expect_count(&rec_a, 1);
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_PRESCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_IDLE,
		      "preschedule transitioned the state");

	/* The reception is the other value in command_id's range, and its
	 * hint is answered as the transmission's is. */
	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_RX_SCHEDULE,
					now + 5000),
		   "preschedule refused the reception command");
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_PRESCHEDULE_END, RSTX_RAL_SUCCESS);

	/* No active command was created. */
	zassert_true(rstx_ral_cancel(&ral_a) < 0, "preschedule became active");
	expect_evt(&rec_a, 2, RSTX_RAL_EVT_CANCEL_END,
		   RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND);

	/* op_at in the past, and exactly now (not in the future). */
	zassert_true(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_RX_SCHEDULE,
					  now - 1000) < 0,
		     "past op_at accepted");
	expect_evt(&rec_a, 3, RSTX_RAL_EVT_PRESCHEDULE_END,
		   RSTX_RAL_ERROR_INVALID_PARAMETER);
	zassert_true(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					  now) < 0,
		     "op_at == now accepted");
	expect_evt(&rec_a, 4, RSTX_RAL_EVT_PRESCHEDULE_END,
		   RSTX_RAL_ERROR_INVALID_PARAMETER);

	/* Preschedule during PENDING leaves the active command intact. */
	zassert_ok(tx_schedule(&ral_a, pb_a, tx_at, true));
	expect_cmd_status(&rec_a, 5, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					tx_at + 10000));
	expect_evt(&rec_a, 6, RSTX_RAL_EVT_PRESCHEDULE_END, RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_PENDING,
		      "preschedule disturbed PENDING");

	rstx_sim_advance_to(&ether, frame_end(tx_at, len));
	expect_count(&rec_a, 8);
	expect_evt(&rec_a, 7, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);
}

/* "op_at is in the future" is a wraparound-safe comparison over the tick
 * counter's width, not a magnitude comparison of two masked instants. On a
 * 16-bit counter the two readings disagree in both directions, and the pair
 * below pins each sign: a hint 1000 ticks ahead across the wrap is
 * numerically far smaller than the counter and must succeed, and one 1000
 * ticks behind from the far side of the wrap is numerically far larger and
 * must fail. */
ZTEST(ral_exec, test_preschedule_across_the_wrap)
{
	struct rstx_sim_config cfg;
	const uint64_t mask = 0xFFFF;
	const uint64_t before = 65000;      /* below 2^16 */
	const uint64_t after = 66000;       /* above it, masks to 464 */

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	rstx_sim_advance_to(&ether, before);
	rec_reset(&rec_a);

	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					after & mask),
		   "op_at past the wrap read as the past");
	expect_evt(&rec_a, 0, RSTX_RAL_EVT_PRESCHEDULE_END, RSTX_RAL_SUCCESS);

	/* Past the wrap, the instant just left behind is the past even
	 * though its raw value exceeds the counter's. */
	rstx_sim_advance_to(&ether, after);
	zassert_true(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_RX_SCHEDULE,
					  before) < 0,
		     "op_at before the wrap read as the future");
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_PRESCHEDULE_END,
		   RSTX_RAL_ERROR_INVALID_PARAMETER);
	expect_count(&rec_a, 2);
}

/* ------------------------------------------------------------------ */
/* Counter wraparound                                                  */
/* ------------------------------------------------------------------ */

/*
 * With a 16-bit tick counter, schedule targets and the reported t_rx are
 * masked RalInstants; a TX/RX pair whose PTA lies beyond the wrap boundary is
 * delivered correctly and t_rx equals the (masked) PTA node A targeted. The
 * counter is monotonic outside SLEEP and wraps to a smaller value after
 * 2^16 - 1. */
ZTEST(ral_exec, test_wraparound_16bit)
{
	struct rstx_sim_config cfg;
	const uint64_t mask = 0xFFFF;
	const uint64_t pta_abs = 66000; /* beyond 2^16 = 65536 */
	const uint16_t len = 8;
	rstx_ral_instant_t t1, t2, t3;
	struct rstx_ral_rx_params rx;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = 16;
	env_setup(&cfg);

	wake(&ral_a, &rec_a);
	wake(&ral_b, &rec_b);
	fill_psdu(pb_a, len, 0x11);

	rstx_sim_advance_to(&ether, 65000);
	t1 = probe_now(&ral_a, &rec_a);
	zassert_equal(t1, 65000, "instant not masked tick count");

	/* Both targets are masked instants past the wrap; the windows
	 * themselves straddle the boundary. */
	rx = mk_rx(pb_b, (pta_abs - 300) & mask, (pta_abs + 300) & mask);
	rec_reset(&rec_b);
	zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
	expect_cmd_status(&rec_b, 0, RSTX_RAL_CMD_RX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);
	rec_reset(&rec_a);
	zassert_ok(tx_schedule(&ral_a, pb_a, pta_abs & mask, true));
	expect_cmd_status(&rec_a, 0, RSTX_RAL_CMD_TX_SCHEDULE,
			  RSTX_RAL_ACCEPTED);

	/* Monotonic while awake, still below the wrap (008). */
	rstx_sim_advance_to(&ether, 65100);
	t2 = probe_now(&ral_a, &rec_a);
	zassert_true(t2 > t1, "counter not monotonic");

	rstx_sim_advance_to(&ether, frame_end(pta_abs, len));

	/* t_rx is the masked PTA the transmitter targeted (040, 047). */
	expect_count(&rec_b, 2);
	expect_rx_success(&rec_b, 1, pta_abs & mask);
	expect_count(&rec_a, 2);
	expect_evt(&rec_a, 1, RSTX_RAL_EVT_TX_SCHEDULE_END, RSTX_RAL_SUCCESS);

	zassert_equal(rx_delivered(&rec_b, 1, pb_b), len,
		      "the reception did not report the delivered length");
	for (uint16_t i = 0; i < len; i++) {
		zassert_equal(mem_b[(uint16_t)(pb_b->psdu - pb_b->buffer_data) + i],
			      (uint8_t)(0x11 + i),
			      "PSDU octet %u corrupted across wrap", i);
	}

	/* The counter wrapped to 0 after 2^16 - 1 (007). */
	t3 = probe_now(&ral_a, &rec_a);
	zassert_equal(t3, frame_end(pta_abs, len) & mask,
		      "instant not masked after wrap");
	zassert_true(t3 < t2, "counter did not wrap");
}

/* ------------------------------------------------------------------ */
/* The bound counter width                                             */
/* ------------------------------------------------------------------ */

/* A port descriptor whose width the test sets. rstx_ral_init reads the
 * descriptor and calls ops->init if it is present, so a table with a
 * clock is the whole platform this needs: the widths under test are
 * bound or refused before any radio operation could be reached, and
 * the sim cannot express all of them anyway (the oracle has the RAL's
 * ceiling and a floor of its own). */
static rstx_ral_instant_t width_now(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	return 0;
}

static const struct rstx_ral_port_ops width_ops = {
	.time_now = width_now,
};

/* The counter width is a bind-time contract, not something an upper
 * layer re-decides. A counter's instants are carried as a RalInstant,
 * 64 bits in this binding, so a wider counter is one no instant could
 * hold; and a width of 0 is not a counter at all - compute_diff can
 * express no difference there, so every instant would compare equal to
 * every other and every schedule would read as "now". Both are refused
 * where the port is bound, so no layer above can run on one; every
 * width between, the 64 both shipped ports declare included, binds. */
ZTEST(ral_exec, test_init_bounds_the_counter_width)
{
	static const uint8_t supported[] = { 1, 8, 16, 24, 32, 33, 63, 64 };
	static const uint8_t refused[] = { 0, 65, 255 };
	struct rstx_ral_port port = {
		.ops = &width_ops,
		.tick_freq_hz = 16000000,
		.min_schedule_lead = 640,
		.phy_max_psdu_length = 127,
		.phy_standard = RSTX_RAL_PHY_STANDARD_NONE,
	};
	static struct rstx_ral width_ral;
	static struct evt_rec width_rec;

	for (unsigned int i = 0; i < ARRAY_SIZE(supported); i++) {
		port.tick_counter_width = supported[i];
		zassert_ok(rstx_ral_init(&width_ral, &port, evt_cb,
					 &width_rec),
			   "width %u refused; the binding accepts 1..64",
			   supported[i]);
	}

	for (unsigned int i = 0; i < ARRAY_SIZE(refused); i++) {
		port.tick_counter_width = refused[i];
		zassert_true(rstx_ral_init(&width_ral, &port, evt_cb,
					   &width_rec) < 0,
			     "width %u bound; must be refused", refused[i]);
	}
}

/* ------------------------------------------------------------------ */
/* The binding's synchrony rule, over the whole command surface        */
/* ------------------------------------------------------------------ */

/* How the binding's synchrony rule classifies each event this RAL emits. */
enum end_kind {
	END_SYNC,	/**< emitted before the command function returns */
	END_RADIO,	/**< the conclusion of a radio operation, not of a call */
	NOT_AN_END,	/**< not a command's terminal event */
};

/*
 * The switch is exhaustive and carries no `default` on purpose. A
 * command added to the RAL with an end event brings a new
 * `enum rstx_ral_event_id` with it, and -Wswitch then stops this file
 * compiling - which every readystx gate reads as a build failure -
 * rather than letting the new command slip past the sweep below
 * unclassified and untested. That is what holds the ordinary edit to
 * the synchrony rule. A command added with no end event at all brings
 * no new event id, so this switch stays exhaustive and nothing here
 * fires.
 */
static enum end_kind end_kind_of(enum rstx_ral_event_id id)
{
	switch (id) {
	case RSTX_RAL_EVT_COMMAND_STATUS:
	case RSTX_RAL_EVT_RX_DATA_AVAILABLE:
	case RSTX_RAL_EVT_TX_BUFFER_RELEASED:
		return NOT_AN_END;
	case RSTX_RAL_EVT_RX_SCHEDULE_END:
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		return END_RADIO;
	case RSTX_RAL_EVT_TX_DATA_COMMIT_END:
	case RSTX_RAL_EVT_PRESCHEDULE_END:
	case RSTX_RAL_EVT_CANCEL_END:
	case RSTX_RAL_EVT_STATE_WAKEUP_END:
	case RSTX_RAL_EVT_STATE_SLEEP_END:
	case RSTX_RAL_EVT_STATE_GET_END:
	case RSTX_RAL_EVT_TIME_INSTANT_NOW_END:
	case RSTX_RAL_EVT_TIME_INSTANT_DIFF_END:
	case RSTX_RAL_EVT_CONF_SET_END:
	case RSTX_RAL_EVT_CONF_GET_END:
	case RSTX_RAL_EVT_BUFFER_CREATE_END:
	case RSTX_RAL_EVT_BUFFER_DELETE_END:
	case RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END:
	case RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END:
	case RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END:
	case RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END:
	case RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END:
	case RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END:
	case RSTX_RAL_EVT_NONCE_COMMIT_END:
	case RSTX_RAL_EVT_CRYPTO_IV_SEED_END:
		return END_SYNC;
	}

	zassert_true(false, "event id %d is in no synchrony class", (int)id);
	return NOT_AN_END;
}

/*
 * The end event a command emitted before returning, and nothing else.
 * Read at the instant the call returns; no virtual time is advanced
 * anywhere in the test below, so an event that is here is one the
 * command function emitted itself.
 */
#define EXPECT_SYNC_END(want_id, call) do {				\
	rec_reset(&rec_a);						\
	(void)(call);							\
	zassert_equal(rec_a.count, 1,					\
		      #call ": %d events on return, expected the end "	\
		      "event and nothing else", rec_a.count);		\
	zassert_equal(rec_a.evts[0].id, (want_id),			\
		      #call ": ended with event %d, expected %d",	\
		      rec_a.evts[0].id, (int)(want_id));		\
	zassert_equal(end_kind_of((want_id)), END_SYNC,			\
		      #call ": event %d is not a synchronous end event", \
		      (int)(want_id));					\
	seen[(want_id)] = true;						\
} while (0)

/* Every RAL command except the two that arm the radio emits its end
 * event synchronously, from inside the command function and before it
 * returns. Driven over the whole command surface rather than per
 * command, and each command is driven in whatever shape reaches it -
 * the rule is about WHEN the end event is emitted, not about the
 * status it carries, so a command refused for want of an active
 * lifecycle proves the same point as one that succeeds. */
ZTEST(ral_exec, test_every_command_but_the_two_that_arm_the_radio_ends_synchronously)
{
	static const uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN] = { 0 };
	uint8_t iv[RSTX_RAL_CRYPTO_IV_LEN];
	bool seen[RSTX_RAL_EVT_CRYPTO_IV_SEED_END + 1] = { false };
	struct rstx_ral_packet_buffer *pb_tmp;
	int driven = 0;
	int expected = 0;
	int id;

	/* SLEEP -> IDLE, so the commands below are reachable; State_Sleep
	 * closes the walk and takes the instance back. */
	EXPECT_SYNC_END(RSTX_RAL_EVT_STATE_WAKEUP_END,
			rstx_ral_state_wakeup(&ral_a));
	EXPECT_SYNC_END(RSTX_RAL_EVT_STATE_GET_END,
			rstx_ral_state_get(&ral_a));

	EXPECT_SYNC_END(RSTX_RAL_EVT_TIME_INSTANT_NOW_END,
			rstx_ral_time_instant_now(&ral_a));
	EXPECT_SYNC_END(RSTX_RAL_EVT_TIME_INSTANT_DIFF_END,
			rstx_ral_time_instant_diff(&ral_a, 0, 100));

	EXPECT_SYNC_END(RSTX_RAL_EVT_CONF_SET_END,
			rstx_ral_conf_set(&ral_a, RSTX_RAL_ATTR_PHY_TX_POWER,
					  0));
	EXPECT_SYNC_END(RSTX_RAL_EVT_CONF_GET_END,
			rstx_ral_conf_get(&ral_a,
					  RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE));

	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_CREATE_END,
			rstx_ral_buffer_create(&ral_a,
				RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
				mem_c, sizeof(mem_c)));
	pb_tmp = rec_a.evts[0].buffer_create_end.packet_buffer;
	zassert_not_null(pb_tmp, "buffer_create returned no buffer");

	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END,
			rstx_ral_buffer_ensure_available(&ral_a, pb_tmp,
				RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 8));
	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END,
			rstx_ral_buffer_mark_touched(&ral_a, pb_tmp,
				RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 8));
	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END,
			rstx_ral_buffer_configure_regions(&ral_a, pb_tmp,
							  0, 0, 8));
	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END,
			rstx_ral_buffer_get_tcpb_available_capacity(&ral_a));
	EXPECT_SYNC_END(RSTX_RAL_EVT_BUFFER_DELETE_END,
			rstx_ral_buffer_delete(&ral_a, pb_tmp));

	EXPECT_SYNC_END(RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END,
			rstx_ral_crypto_configure_key(&ral_a, key,
						      sizeof(key)));
	EXPECT_SYNC_END(RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END,
			rstx_ral_crypto_remove_key(&ral_a));
	EXPECT_SYNC_END(RSTX_RAL_EVT_NONCE_COMMIT_END,
			rstx_ral_nonce_commit(&ral_a));
	EXPECT_SYNC_END(RSTX_RAL_EVT_CRYPTO_IV_SEED_END,
			rstx_ral_crypto_iv_seed(&ral_a, iv, sizeof(iv)));

	EXPECT_SYNC_END(RSTX_RAL_EVT_PRESCHEDULE_END,
			rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					     lead() + 10000));
	/* No active lifecycle: both are refused, and both refuse
	 * synchronously, which is the rule under test. */
	EXPECT_SYNC_END(RSTX_RAL_EVT_TX_DATA_COMMIT_END,
			rstx_ral_tx_data_commit(&ral_a,
						RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0));
	EXPECT_SYNC_END(RSTX_RAL_EVT_CANCEL_END,
			rstx_ral_cancel(&ral_a));

	EXPECT_SYNC_END(RSTX_RAL_EVT_STATE_SLEEP_END,
			rstx_ral_state_sleep(&ral_a));

	/* Every id the classifier calls synchronous was driven above.
	 * With the exhaustive switch, that is every command whose end
	 * event is synchronous: one added without a line here either
	 * fails to compile (new event id) or fails this count
	 * (classified, undriven). A command added with no end event
	 * at all brings no new event id, so nothing here fires. */
	for (id = 0; id <= (int)RSTX_RAL_EVT_CRYPTO_IV_SEED_END; id++) {
		if (end_kind_of((enum rstx_ral_event_id)id) != END_SYNC) {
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
	zassert_equal(expected, 20,
		      "the RAL command surface is %d synchronous commands, "
		      "not 20: the synchrony rule needs rereading",
		      expected);
}

#undef EXPECT_SYNC_END

/*
 * `RAL_Preschedule_Command`, which has no state precondition, is
 * answered in `SLEEP`, against the port's clock, which is the clock
 * `RAL_Time_Instant_Now_Command` serves in the same state. Both are
 * read in one state, on one instant: the service hands the frozen
 * counter over and the hint validates against it.
 *
 * It runs on the stopped-counter platform on purpose. A counter that
 * stops is the configuration in which the two readings of `SLEEP` come
 * apart, and it is where an oracle that served the medium's clock while
 * the radio was down would answer one way mid-sleep and the other after
 * the wake for the same `op_at` - so the assertion is that one target
 * gets one verdict either side of a wake, which is what says the counter
 * was stopped for the whole interval rather than corrected at its end.
 */
ZTEST(ral_exec, test_preschedule_answers_in_sleep_on_a_stopped_clock)
{
	struct rstx_sim_config cfg;
	const uint64_t slept = 100000;
	const uint64_t op_at = 50000;
	int base;

	rstx_sim_config_default(&cfg);
	cfg.sleep_clock = RSTX_SIM_SLEEP_CLOCK_STOPS;
	env_setup(&cfg);
	wake(&ral_a, &rec_a);
	rstx_sim_advance(&ether, 1000);
	zassert_ok(rstx_ral_state_sleep(&ral_a));
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "the node must be asleep for this rule to be about SLEEP");

	/* The Time Service serves the counter in this state, and on this
	 * platform the counter stopped at the sleep. */
	rstx_sim_advance(&ether, slept);
	base = rec_a.count;
	zassert_ok(rstx_ral_time_instant_now(&ral_a),
		   "Instant_Now must be answered in SLEEP");
	expect_evt(&rec_a, base, RSTX_RAL_EVT_TIME_INSTANT_NOW_END,
		   RSTX_RAL_SUCCESS);
	zassert_equal(rec_a.evts[base].time_instant_now_end.instant,
		      rstx_sim_now(&ether) - slept,
		      "Instant_Now in SLEEP did not serve the stopped counter");

	/* The hint answers in the same state, on the same clock. */
	base = rec_a.count;
	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					op_at),
		   "preschedule must be answered in SLEEP");
	expect_evt(&rec_a, base, RSTX_RAL_EVT_PRESCHEDULE_END,
		   RSTX_RAL_SUCCESS);
	zassert_equal(probe_state(&ral_a, &rec_a), RSTX_RAL_STATE_SLEEP,
		      "preschedule transitioned the state");

	/*
	 * The same target, the other side of the wake. The ether has moved
	 * well past op_at meanwhile, so a node reading the medium's clock
	 * would have refused it above and would accept it here; a node
	 * whose counter stopped gives one answer twice.
	 */
	wake(&ral_a, &rec_a);
	zassert_equal(node_a.clock_lost, slept,
		      "the wake must settle the ledger at the slept interval, "
		      "not at some other number: %llu",
		      (unsigned long long)node_a.clock_lost);
	base = rec_a.count;
	zassert_ok(rstx_ral_preschedule(&ral_a, RSTX_RAL_CMD_TX_SCHEDULE,
					op_at),
		   "the same target must survive the wake it was named before");
	expect_evt(&rec_a, base, RSTX_RAL_EVT_PRESCHEDULE_END,
		   RSTX_RAL_SUCCESS);
}
/* ------------------------------------------------------------------ */
/* Owed triggers and settlement                                        */
/* ------------------------------------------------------------------ */

static struct rstx_ral_rx_params decided_followup_rx;
static int decided_cancel_ret;

static void probe_cancel_rearm_decided(struct rstx_ral *ral,
				       const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	decided_cancel_ret = rstx_ral_cancel(ral);
	if (decided_cancel_ret == 0) {
		probe.ret = rstx_ral_rx_schedule(ral, &decided_followup_rx);
	}
}

/*
 * A trigger event a reception owes is emitted before the RAL settles the
 * reception's outcome, while the reception is still the active command -
 * including where the port has already decided that outcome and drains
 * the owed trigger before reporting it, which is the order the held
 * trigger injects for a rejected frame, a frame end and a frame
 * deadline. Left alone, the trigger precedes the decided terminal event.
 * Cancelled from inside the trigger, the reception is aborted and closes
 * CANCELLED ahead of the cancel's SUCCESS, the decided outcome is never
 * reported, and a receive armed from the same callback - a second
 * command issued while the trigger event is being delivered - concludes
 * on its own terms.
 */
ZTEST(ral_exec, test_rx_owed_trigger_precedes_settlement_and_can_cancel)
{
	const uint64_t pta = 20000;
	const uint16_t len = 20;
	/* The fourth PSDU octet, inside the frame deadline below and ahead
	 * of the frame's end. */
	const uint16_t owed = 3;
	static const enum rstx_ral_status decided[] = {
		RSTX_RAL_ERROR_FRAME_REJECTED,
		RSTX_RAL_SUCCESS,
		RSTX_RAL_ERROR_FRAME_TIMEOUT,
	};

	for (unsigned int c = 0; c < ARRAY_SIZE(decided); c++) {
		for (unsigned int cancel = 0; cancel < 2; cancel++) {
			struct rstx_ral_rx_params rx;
			uint64_t decided_at;
			uint64_t later;

			env_setup(NULL);
			wake(&ral_a, &rec_a);
			wake(&ral_b, &rec_b);
			fill_psdu(pb_a, len, 0x30);
			rx = mk_rx(pb_b, pta, pta);
			rx.psdu_trigger_count = 1;
			rx.psdu_trigger_indexes = rx_trig;
			rx_trig[0] = owed;
			if (decided[c] == RSTX_RAL_ERROR_FRAME_REJECTED) {
				/* A declaration short of the frame and past
				 * the owed octet: the frame is refused for
				 * its length at its end. */
				zassert_ok(rstx_ral_buffer_configure_regions(
					&ral_b, pb_b, owed + 4u, 0, owed + 4u));
				decided_at = frame_end(pta, len);
			} else if (decided[c] == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
				decided_at = pta + 8u * ether.cfg.ticks_per_octet;
				rx.frame_timeout = decided_at - pta;
			} else {
				decided_at = frame_end(pta, len);
			}
			later = frame_end(pta, len) + lead() + 10000u;
			decided_followup_rx = mk_rx(pb_b, later, later);
			decided_cancel_ret = PROBE_RET_UNSET;
			rstx_sim_node_defer_trigger_to_outcome(&node_b, owed);
			if (cancel != 0u) {
				probe_arm(&ral_b, RSTX_RAL_EVT_RX_DATA_AVAILABLE,
					  probe_cancel_rearm_decided);
			}
			rec_reset(&rec_b);
			zassert_ok(rstx_ral_rx_schedule(&ral_b, &rx));
			zassert_ok(tx_schedule(&ral_a, pb_a, pta, true));

			/* Held: the octet has arrived and no event says so
			 * until the outcome is decided. */
			rstx_sim_advance_to(&ether, decided_at - 1u);
			expect_count(&rec_b, 1);
			rstx_sim_advance_to(&ether, decided_at);

			if (cancel == 0u) {
				expect_count(&rec_b, 3);
				expect_rx_data(&rec_b, 1, owed);
				if (decided[c] == RSTX_RAL_SUCCESS) {
					expect_rx_success(&rec_b, 2, pta);
				} else {
					expect_evt(&rec_b, 2,
						   RSTX_RAL_EVT_RX_SCHEDULE_END,
						   decided[c]);
				}
				continue;
			}

			probe_expect_ran();
			zassert_ok(decided_cancel_ret,
				   "case %u: a cancel from the owed trigger met "
				   "no active reception", c);
			zassert_ok(probe.ret,
				   "case %u: a receive armed from the owed "
				   "trigger was refused", c);
			expect_count(&rec_b, 5);
			expect_rx_data(&rec_b, 1, owed);
			expect_evt(&rec_b, 2, RSTX_RAL_EVT_RX_SCHEDULE_END,
				   RSTX_RAL_CANCELLED);
			expect_evt(&rec_b, 3, RSTX_RAL_EVT_CANCEL_END,
				   RSTX_RAL_SUCCESS);
			expect_cmd_status(&rec_b, 4, RSTX_RAL_CMD_RX_SCHEDULE,
					  RSTX_RAL_ACCEPTED);
			rstx_sim_advance_to(&ether, frame_end(pta, len) + 1u);
			expect_count(&rec_b, 5);
			rstx_sim_advance_to(&ether, later +
					    ether.cfg.detect_interval);
			expect_count(&rec_b, 6);
			expect_evt(&rec_b, 5, RSTX_RAL_EVT_RX_SCHEDULE_END,
				   RSTX_RAL_ERROR_DETECTION_TIMEOUT);
		}
	}
}

