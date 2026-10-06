/*
 * ReadySTX spec conformance: two-node end-to-end scenario (driving
 * Core directly, no protocol module).
 *
 * Node A (timesync): Tref_Set, then per timeframe of 1024 TU
 * (coreTuSize 488, 1 TU = 1 sim system tick) a 66 TU TX slot carrying
 * an incrementing beacon octet, then a skip, for 4 timeframes,
 * re-armed from the TX end event.
 *
 * Node B (follower): coarse Tref_Set near now, one timeframe fully
 * allocated by a long scan RX slot; on the first reception Tref_Sync,
 * then mirrored timeframes with a guarded RX in the action slot,
 * re-syncing on every reception.
 *
 * Both nodes share one ether; the virtual clock is advanced in a
 * single loop. All scheduling beyond the initial setup happens from
 * the Core event callbacks.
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

#define TU_SIZE 488u
#define TF_TU 1024u
#define SLOT_TU 66u
#define SKIP_TU (TF_TU - SLOT_TU)
#define BEACONS 4u

/* A's TREF, in system ticks; far enough ahead that B is already
 * scanning and the first TX slot clears the RAL schedule lead. */
#define A_TREF_SYS 20u

struct node_ctx {
	struct rstx_core_packet *pkt;
	rstx_core_handle_t rx_handle;
	unsigned int tx_done;
	unsigned int rx_success;
	unsigned int rx_fail;
	unsigned int sync_success;
	unsigned int sync_fail;
	uint8_t payloads[8];
	uint16_t payload_lens[8];
	rstx_system_instant_t last_tref_get;
	bool tref_get_ok;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;

static struct rstx_sim_node node_a;
static struct rstx_ral a_ral;
static struct rstx_core a_core;
static struct rstx_core_port a_core_port;
static struct node_ctx actx;

static struct rstx_sim_node node_b;
static struct rstx_ral b_ral;
static struct rstx_core b_core;
static struct rstx_core_port b_core_port;
static struct node_ctx bctx;

/* Core takes over RAL event dispatch after rstx_core_init(). */
static void ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		   void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

/* Beacon payload is the beacon index; the CorePacket is reusable
 * because the previous TX lifecycle has closed. */
static void a_schedule_beacon(struct rstx_core *core, struct node_ctx *ctx)
{
	ctx->pkt->data[0] = (uint8_t)ctx->tx_done;
	ctx->pkt->data_len = 1;
	zassert_ok(rstx_core_schedule_timeframe(core, TF_TU), "A timeframe");
	zassert_ok(rstx_core_schedule_tx(core, SLOT_TU, ctx->pkt, NULL), "A tx");
	zassert_ok(rstx_core_schedule_skip(core, SKIP_TU, true), "A skip");
}

static void a_core_cb(struct rstx_core *core,
		      const struct rstx_core_event *event, void *user_data)
{
	struct node_ctx *ctx = user_data;

	switch (event->id) {
	case RSTX_CORE_EVT_PACKET_CREATE_END:
		if (event->packet_create_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			ctx->pkt = event->packet_create_end.core_packet;
		}
		break;
	case RSTX_CORE_EVT_SCHEDULE_TX_END:
		zassert_equal(event->schedule_tx_end.command_status,
			      RSTX_CORE_SUCCESS, "A beacon tx status %d",
			      (int)event->schedule_tx_end.command_status);
		ctx->tx_done++;
		if (ctx->tx_done < BEACONS) {
			a_schedule_beacon(core, ctx);
		}
		break;
	case RSTX_CORE_EVT_TREF_GET_END:
		ctx->tref_get_ok = (event->tref_get_end.command_status ==
				    RSTX_CORE_SUCCESS);
		ctx->last_tref_get = event->tref_get_end.tref;
		break;
	default:
		break;
	}
}

/* Mirrored follower timeframe: guarded RX in the action slot. */
static void b_schedule_mirror(struct rstx_core *core, struct node_ctx *ctx)
{
	zassert_ok(rstx_core_schedule_timeframe(core, TF_TU), "B timeframe");
	zassert_ok(rstx_core_schedule_rx(core, SLOT_TU, ctx->pkt, false, NULL),
		   "B rx");
	zassert_ok(rstx_core_schedule_skip(core, SKIP_TU, true), "B skip");
}

static void b_core_cb(struct rstx_core *core,
		      const struct rstx_core_event *event, void *user_data)
{
	struct node_ctx *ctx = user_data;

	switch (event->id) {
	case RSTX_CORE_EVT_PACKET_CREATE_END:
		if (event->packet_create_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			ctx->pkt = event->packet_create_end.core_packet;
		}
		break;
	case RSTX_CORE_EVT_COMMAND_STATUS:
		if (event->command_status.command_id ==
		    RSTX_CORE_CMD_SCHEDULE_RX &&
		    event->command_status.command_status ==
		    RSTX_CORE_ACCEPTED) {
			ctx->rx_handle = event->command_status.command_handle;
		}
		break;
	case RSTX_CORE_EVT_SCHEDULE_RX_END:
		if (event->schedule_rx_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			const struct rstx_core_packet *p =
				event->schedule_rx_end.core_packet;

			zassert_not_null(p, "rx end CorePacket");
			if (ctx->rx_success < ARRAY_SIZE(ctx->payloads)) {
				ctx->payload_lens[ctx->rx_success] =
					p->data_len;
				ctx->payloads[ctx->rx_success] =
					(p->data_len > 0) ? p->data[0] : 0xFF;
			}
			ctx->rx_success++;
			/* Re-sync TREF on every reception. */
			zassert_ok(rstx_core_tref_sync(core, ctx->rx_handle),
				   "B tref sync");
			if (ctx->rx_success < BEACONS) {
				b_schedule_mirror(core, ctx);
			}
		} else {
			ctx->rx_fail++;
		}
		break;
	case RSTX_CORE_EVT_TREF_SYNC_END:
		if (event->tref_sync_end.command_status == RSTX_CORE_SUCCESS) {
			ctx->sync_success++;
		} else {
			ctx->sync_fail++;
		}
		break;
	case RSTX_CORE_EVT_TREF_GET_END:
		ctx->tref_get_ok = (event->tref_get_end.command_status ==
				    RSTX_CORE_SUCCESS);
		ctx->last_tref_get = event->tref_get_end.tref;
		break;
	default:
		break;
	}
}

ZTEST_SUITE(integration, NULL, NULL, NULL, NULL, NULL);

/*
 * Two nodes on one ether, a timesync node beaconing an incrementing
 * octet each timeframe and a follower that scans, syncs on the first
 * reception and then mirrors the grid with a guarded RX, re-syncing
 * on every reception. What is asserted is the follower's received
 * sequence and the TREF it adopts, so the synchronization, scheduling
 * and packet behaviour it exercises is verified end to end rather
 * than one command at a time.
 */
ZTEST(integration, test_two_node_beacon_follow)
{
	const struct rstx_ral_port *a_port;
	const struct rstx_ral_port *b_port;
	rstx_system_instant_t b_sys_now;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	a_port = rstx_sim_node_init(&node_a, &ether);
	b_port = rstx_sim_node_init(&node_b, &ether);
	rstx_sim_core_port_init(&a_core_port, &ether);
	rstx_sim_core_port_init(&b_core_port, &ether);
	memset(&actx, 0, sizeof(actx));
	memset(&bctx, 0, sizeof(bctx));

	zassert_ok(rstx_ral_init(&a_ral, a_port, ral_cb, NULL), "A ral init");
	zassert_ok(rstx_core_init(&a_core, &a_ral, &a_core_port, a_core_cb,
				  &actx), "A core init");
	zassert_ok(rstx_ral_state_wakeup(&a_ral), "A ral wakeup");

	zassert_ok(rstx_ral_init(&b_ral, b_port, ral_cb, NULL), "B ral init");
	zassert_ok(rstx_core_init(&b_core, &b_ral, &b_core_port, b_core_cb,
				  &bctx), "B core init");
	zassert_ok(rstx_ral_state_wakeup(&b_ral), "B ral wakeup");

	/* Follower B: coarse local TREF a few system ticks ahead (the
	 * eagerly submitted scan RX must clear the RAL schedule
	 * lead), one timeframe fully allocated by a scan RX slot
	 * carrying the discovery intent. */
	b_sys_now = b_core_port.system_time_now(&b_core_port);
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "B tu size");
	zassert_ok(rstx_core_tref_set(&b_core, b_sys_now + 4), "B tref set");
	zassert_ok(rstx_core_packet_create(&b_core, 16u),
		   "B packet create");
	zassert_not_null(bctx.pkt, "B CorePacket");
	zassert_ok(rstx_core_schedule_timeframe(&b_core, TF_TU),
		   "B scan timeframe");
	zassert_ok(rstx_core_schedule_rx(&b_core, TF_TU, bctx.pkt, true, NULL),
		   "B scan rx");

	/* Timesync A: TREF at system tick 20, then 4 beacon
	 * timeframes chained from the TX end events. */
	zassert_ok(rstx_core_config_set(&a_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "A tu size");
	zassert_ok(rstx_core_tref_set(&a_core, A_TREF_SYS), "A tref set");
	zassert_ok(rstx_core_packet_create(&a_core, 16u),
		   "A packet create");
	zassert_not_null(actx.pkt, "A CorePacket");
	a_schedule_beacon(&a_core, &actx);

	/* Everything above runs event-driven from here: one loop,
	 * nothing moves between advances. 2.2e6 ticks covers TREF_A +
	 * 4 timeframes (about 2.01e6) with margin. */
	while (rstx_sim_now(&ether) < 2200000ull) {
		rstx_sim_advance(&ether, 1000);
	}

	zassert_equal(actx.tx_done, BEACONS, "A sent %u beacons",
		      actx.tx_done);

	/* B receives the discovery beacon plus one beacon in each of
	 * the following mirrored timeframes, every reception
	 * successful with the expected payload. */
	zassert_equal(bctx.rx_success, BEACONS, "B received %u beacons",
		      bctx.rx_success);
	zassert_equal(bctx.rx_fail, 0, "B rx failures %u", bctx.rx_fail);
	zassert_equal(bctx.sync_success, BEACONS, "B tref syncs %u",
		      bctx.sync_success);
	zassert_equal(bctx.sync_fail, 0, "B sync failures %u", bctx.sync_fail);
	for (unsigned int i = 0; i < BEACONS; i++) {
		zassert_equal(bctx.payload_lens[i], 1,
			      "beacon %u payload length", i);
		zassert_equal(bctx.payloads[i], (uint8_t)i,
			      "beacon %u payload", i);
	}

	/* After the last reception both nodes agree on the current
	 * TREF (A: set + 3 timeframe advances; B: synced from the
	 * last beacon), within one system tick of conversion error. */
	zassert_ok(rstx_core_tref_get(&a_core), "A tref get");
	zassert_true(actx.tref_get_ok, "A tref get status");
	zassert_ok(rstx_core_tref_get(&b_core), "B tref get");
	zassert_true(bctx.tref_get_ok, "B tref get status");
	zassert_within(actx.last_tref_get,
		       (rstx_system_instant_t)A_TREF_SYS +
		       (BEACONS - 1) * TF_TU, 1, "A TREF after 4 timeframes");
	zassert_within(bctx.last_tref_get, actx.last_tref_get, 1,
		       "A and B agree on TREF");
}
