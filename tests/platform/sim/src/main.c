/*
 * ReadySTX: the simulator's Core port, taken as the subject
 *
 * The one obligation the Core port carries beside its clock is the wake
 * alarm Core takes a skip's permission to sleep through. The simulator
 * is this suite's SUBJECT rather than its oracle: the port's alarm is
 * called directly and its calls recorded, with the ether's tick at each.
 * What is asserted is what the port did, not an event, and nothing about
 * the simulator changes, so no other suite's reference moves.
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
#include <sim/sim_port.h>

#define REC_MAX 16

struct evt_rec {
	struct rstx_ral_event evts[REC_MAX];
	uint64_t tick[REC_MAX];	/* the ether's tick at each */
	int count;
};

static struct rstx_sim_ether ether;
static struct rstx_sim_node node_a;
static struct rstx_ral ral_a;
static struct evt_rec rec_a;
static uint8_t mem_a[300];

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

static void evt_cb(struct rstx_ral *ral, const struct rstx_ral_event *event,
		   void *user_data)
{
	struct evt_rec *rec = user_data;

	ARG_UNUSED(ral);
	zassert_true(rec->count < REC_MAX, "event recorder overflow");
	rec->tick[rec->count] = rstx_sim_now(&ether);
	rec->evts[rec->count++] = *event;
}

/* The last event a command emitted, which every command below emits
 * synchronously. */
static const struct rstx_ral_event *last(const struct evt_rec *rec)
{
	zassert_true(rec->count > 0, "no event recorded");
	return &rec->evts[rec->count - 1];
}

/* A node brought up the way the RAL uses it: the port initialised by
 * rstx_ral_init() and the radio woken, so each operation is called in
 * the state the RAL calls it in. */
static const struct rstx_ral_port *bring_up(struct rstx_sim_node *node,
					    struct rstx_ral *ral,
					    struct evt_rec *rec)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(node, &ether);

	zassert_ok(rstx_ral_init(ral, port, evt_cb, rec));
	zassert_ok(rstx_ral_state_wakeup(ral));
	zassert_equal(last(rec)->id, RSTX_RAL_EVT_STATE_WAKEUP_END);
	zassert_equal(last(rec)->state_wakeup_end.command_status,
		      RSTX_RAL_SUCCESS);
	return port;
}

static struct rstx_ral_packet_buffer *make_buffer(struct rstx_ral *ral,
						  struct evt_rec *rec,
						  uint8_t *mem, uint16_t size)
{
	struct rstx_ral_packet_buffer *pb;
	uint16_t room;

	zassert_ok(rstx_ral_buffer_create(ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  mem, size));
	zassert_equal(last(rec)->id, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal(last(rec)->buffer_create_end.command_status, RSTX_RAL_SUCCESS);
	pb = last(rec)->buffer_create_end.packet_buffer;
	zassert_not_null(pb);
	/* The partition a RAL binding no cipher realises, the whole PSDU
	 * plain at the buffer's whole room up to the PHY's maximum, the
	 * longest PSDU a schedule takes: a schedule on a buffer with
	 * none is rejected. */
	room = (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
	if (room > ral->port->phy_max_psdu_length) {
		room = ral->port->phy_max_psdu_length;
	}
	zassert_ok(rstx_ral_buffer_configure_regions(
		ral, pb, (uint16_t)(room - ral->port->psdu_fcs_octets), 0,
		room));
	zassert_equal(last(rec)->buffer_configure_regions_end.command_status,
		      RSTX_RAL_SUCCESS);
	pb->psdu_length = 0;
	return pb;
}

static void platform_sim_before(void *fixture)
{
	ARG_UNUSED(fixture);
	memset(&rec_a, 0, sizeof(rec_a));
}

ZTEST_SUITE(platform_sim, NULL, NULL, platform_sim_before, NULL, NULL);

/* ------------------------------------------------------------------ */
/* The Core port's wake alarm                                          */
/* ------------------------------------------------------------------ */

/* Every call the alarm made, with its argument, the ether's tick and
 * how many of node A's RAL events had been delivered by then. */
static struct {
	int calls;
	int tag[4];
	uint64_t tick[4];
	int a_events[4];
} alarm_rec;

static void alarm_fn(void *arg)
{
	zassert_true(alarm_rec.calls < 4, "alarm recorder overflow");
	alarm_rec.tag[alarm_rec.calls] = *(const int *)arg;
	alarm_rec.tick[alarm_rec.calls] = rstx_sim_now(&ether);
	alarm_rec.a_events[alarm_rec.calls] = rec_a.count;
	alarm_rec.calls++;
}

/*
 * The simulator's wake alarm calls its function once, at the radio tick
 * its system instant begins at and not before; arming it again replaces
 * an alarm still pending, a cancel leaves nothing to call, and an
 * instant already reached is called at the next advance. Where a radio
 * event falls due at the same tick, the event is delivered first - the
 * simulator's order, which keeps a run deterministic and is not part of
 * the contract - and a transmission is placed to end exactly on an
 * alarm's tick to show it.
 */
ZTEST(platform_sim, test_the_simulators_wake_alarm_fires_once_at_its_instant)
{
	static const int first = 1, second = 2, third = 3, late = 4;
	struct rstx_core_port cport;
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params tx;
	uint64_t ratio;
	uint64_t air;
	int tx_end = -1;

	memset(&alarm_rec, 0, sizeof(alarm_rec));
	rstx_sim_ether_init(&ether, NULL);
	ratio = ether.cfg.radio_ticks_per_system_tick;
	rstx_sim_core_port_init(&cport, &ether);
	zassert_not_null(cport.alarm_set, "the simulator offers no alarm");
	zassert_not_null(cport.alarm_cancel);
	(void)bring_up(&node_a, &ral_a, &rec_a);

	/* Once, at the instant and not before. */
	zassert_ok(cport.alarm_set(&cport, 20, alarm_fn, (void *)&first));
	rstx_sim_advance_to(&ether, 20 * ratio - 1);
	zassert_equal(alarm_rec.calls, 0, "the alarm fired early");
	rstx_sim_advance_to(&ether, 20 * ratio);
	zassert_equal(alarm_rec.calls, 1);
	zassert_equal(alarm_rec.tag[0], first);
	zassert_equal(alarm_rec.tick[0], 20 * ratio);
	rstx_sim_advance_to(&ether, 30 * ratio);
	zassert_equal(alarm_rec.calls, 1, "the alarm fired twice");

	/* Arming again replaces the pending alarm. */
	zassert_ok(cport.alarm_set(&cport, 40, alarm_fn, (void *)&first));
	zassert_ok(cport.alarm_set(&cport, 45, alarm_fn, (void *)&second));
	rstx_sim_advance_to(&ether, 50 * ratio);
	zassert_equal(alarm_rec.calls, 2, "the replaced alarm fired too");
	zassert_equal(alarm_rec.tag[1], second);
	zassert_equal(alarm_rec.tick[1], 45 * ratio);

	/* A cancel leaves nothing to call. */
	zassert_ok(cport.alarm_set(&cport, 55, alarm_fn, (void *)&third));
	cport.alarm_cancel(&cport);
	rstx_sim_advance_to(&ether, 60 * ratio);
	zassert_equal(alarm_rec.calls, 2, "a cancelled alarm fired");

	/* An instant already reached fires at the next advance. */
	zassert_ok(cport.alarm_set(&cport, 58, alarm_fn, (void *)&late));
	zassert_equal(alarm_rec.calls, 2, "the alarm fired inside its arming");
	rstx_sim_advance_to(&ether, 60 * ratio + 1);
	zassert_equal(alarm_rec.calls, 3);
	zassert_equal(alarm_rec.tag[2], late);
	zassert_equal(alarm_rec.tick[2], 60 * ratio);

	/* A transmission ending on the alarm's tick is delivered first. */
	pb = make_buffer(&ral_a, &rec_a, mem_a, sizeof(mem_a));
	pb->psdu_length = 8;
	air = ((uint64_t)pb->psdu_length + ether.cfg.crc_octets) *
	      ether.cfg.ticks_per_octet;
	tx = (struct rstx_ral_tx_params){
		.packet = pb,
		.tx_at = 100 * ratio - air,
		.packet_implicit_commit = true,
	};
	zassert_ok(rstx_ral_tx_schedule(&ral_a, &tx));
	zassert_ok(cport.alarm_set(&cport, 100, alarm_fn, (void *)&third));
	rstx_sim_advance_to(&ether, 101 * ratio);
	for (int i = 0; i < rec_a.count; i++) {
		if (rec_a.evts[i].id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
			tx_end = i;
		}
	}
	zassert_true(tx_end >= 0, "the transmission did not end");
	/* Non-vacuity: the two fall due at one tick. */
	zassert_equal(rec_a.tick[tx_end], 100 * ratio,
		      "the transmission ended at tick %llu",
		      (unsigned long long)rec_a.tick[tx_end]);
	zassert_equal(alarm_rec.calls, 4);
	zassert_equal(alarm_rec.tick[3], 100 * ratio);
	zassert_true(alarm_rec.a_events[3] > tx_end,
		     "the alarm ran before the radio event due at its tick");
}
