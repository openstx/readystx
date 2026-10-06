/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * ReadySTX protocol conformance: rstx-bcast end to end on the simulator.
 *
 * Two sim nodes on one ether, each carrying RAL + Core + a bcast
 * instance: one timesync (TS), one follower. Both RALs are woken by the
 * test, then both protocols started; the
 * virtual clock is advanced in one loop, everything else runs from Core
 * event callbacks.
 *
 * Phases (the one-slot layout, so a timeframe is a bare beacon and a
 * dropped reception is a missed frame with nothing else in it):
 *   1. >= 6 timeframes: the follower locks (SYNCED), receives beacons
 *      with consecutive counters, zero resyncs.
 *   2. drop_rx on the follower for > resync_threshold timeframes: the
 *      follower accumulates misses and falls back to SCANNING with
 *      exactly one resync.
 *   3. drop_rx lifted: the pending scan RX catches the next beacon and
 *      the follower re-locks; counters resume consecutively.
 *
 * The flood is one mechanism across the whole range of layouts, and
 * the suite exercises it at four points of that range:
 *   nslots 2, ntx 1  - a single relay behind the beacon. A three-node
 *      ether verifies concurrent retransmission with tick-exact PTA
 *      equality via the sim's last_tx_pta introspection, and a
 *      two-node run verifies that a missed beacon leaves the relay
 *      slot silent without disturbing either grid.
 *   nslots 6, ntx 2  - the one-hop receive-then-transmit alternation
 *      (TS on even slots, followers concurrently on odd slots,
 *      tick-equal PTAs, per-node TX count == ntx, flood_rx and
 *      first_rx_slot accounting).
 *   nslots 12, ntx 6 - the comparison configuration: multiple frames
 *      with stable counters and no schedule wedge.
 *   nslots 4, ntx 1  - the budget cap: every node transmits exactly
 *      once and then listens no further.
 * Plus rstx_bcast_start's geometry validation and its zero-field
 * defaulting.
 *
 * The liveness tests are the contract: a node whose only wake-up is the
 * end event of an action it committed must never leave the Core
 * schedule empty. The simulator refuses arms on demand
 * (rstx_sim_node_set_fail_arms), which is how a rejection at RAL intake
 * is produced deterministically, and the tests pin what the protocol
 * owes: survive a few, keep the grid through a few mid-flood, report a
 * stall rather than spin or go silent when every arm fails - and repair
 * the TU ledger on BOTH schedule paths, flood and scan, so a stalled
 * node leaves its Core schedulable. Two properties of that bound are
 * tested apart from the bound itself, because each has a failure a
 * passing suite would not show. It must not rest on the platform clock:
 * a port whose tick counter runs while its arms fail is conforming
 * (rstx_sim_node_set_fail_arm_advance), and a bound resting on the
 * clock never terminates against one. And the recovery it points at
 * must be repeatable: a CorePacket abandoned per attempt drains the
 * shared RAL buffer pool, so the cycle is run past that pool's capacity
 * and the last pass has to reach the air.
 *
 * The payload-content tests exist because every counter the aggregate
 * assertions see travels in a slot-0 beacon: a flood that relays the
 * wrong octets - or too few of them - would pass every aggregate
 * assertion. They pin the two copies a relay depends on (the received
 * payload, and the TS's fresh beacon, each kept for the relays) and
 * the length every relay is written at, which a third node that locks
 * on the relay itself reads - plus the refusal
 * to parse a counter out of a reception shorter than the payload, and
 * the one start-time refusal a follower's scan window owes: the scan
 * window being the network's timeframe, whose absence is not a
 * failure at all - the node synchronizes and then runs beside the
 * grid it adopted.
 *
 * Discovery is tested over ALL of its phases rather than a chosen one.
 * A scan window is a whole timeframe that Core covers only part of, so
 * a scan grid advancing by exactly one timeframe would repeat the
 * uncovered stretch at one phase forever and a beacon falling there
 * would never be heard. The follower steps its grid instead: one sweep
 * asserts that every start offset across a whole timeframe joins
 * within two discovery windows on a single carrier, which is the scope
 * that bound has, and one measures the walk itself off the simulator's
 * ramp-up record, both ends of the step's permitted range included.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <readystx/core_types.h>
#include <bcast/bcast.h>
#include <sim/sim_port.h>

/* Default protocol grid: 1024 TU per timeframe, 488 radio ticks per TU. */
#define TU_TICKS 488ull
#define TF_TICKS (1024ull * TU_TICKS)
/* Action (beacon/flood) slot: 66 TU. */
#define SLOT_TICKS (66ull * 488ull)

/* The action slot of the two relay-lock checks: wide enough that a
 * follower started just past a beacon opens its first discovery window
 * before the relay of the next slot. That window lies one start
 * headroom and one discovery step past the start call, and at the
 * default 66 TU the relay falls before it and the window meets the next
 * beacon instead. */
#define RELAY_SLOT_TU 128u

/* The payload every node of this suite floods: the length
 * rstx_bcast_config_default() fills, which test_config_defaults holds
 * it to, and the whole of what a frame carries behind its Core header
 * (bcast.h). */
#define PAYLOAD_LEN 4u
#define FRAME_PAYLOAD PAYLOAD_LEN

#define PHASE1_TFS 7u   /* >= 6 timeframes running */
#define PHASE2_TFS 13u  /* > resync_threshold (10) timeframes dropped */
/* Re-lock margin, in timeframes. A rescanning follower opens a
 * discovery window per timeframe PLUS its scan step and may spend two
 * of them on an unlucky phase, so the worst case is a little over four
 * timeframes and the margin has to sit clear of it rather than on
 * it. */
#define PHASE3_TFS 6u

/* A guarded RX opens its listen window one RX guard before the slot
 * start and the sim arms it one min_schedule_lead (default 640 ticks)
 * earlier still: slot start = last_listen_start + LISTEN_LEAD. */
#define LISTEN_LEAD ((uint64_t)CONFIG_READYSTX_CORE_RX_GUARD_TICKS + 640ull)

struct bcast_probe {
	uint64_t counters[64];       /* payload counter per reception */
	unsigned int rx_records;
	unsigned int enter_scanning; /* state transitions observed */
	unsigned int enter_synced;
	unsigned int enter_running;
	uint32_t last_beacons_rx;
	enum rstx_bcast_state last_state;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;

static struct rstx_sim_node node_ts;
static struct rstx_ral ts_ral;
static struct rstx_core ts_core;
static struct rstx_core_port ts_core_port;
static struct rstx_bcast ts;
static struct bcast_probe ts_probe;

static struct rstx_sim_node node_fl;
static struct rstx_ral fl_ral;
static struct rstx_core fl_core;
static struct rstx_core_port fl_core_port;
static struct rstx_bcast fl;
static struct bcast_probe fl_probe;

/* Second follower, used by the flood-relay tests. */
static struct rstx_sim_node node_f2;
static struct rstx_ral f2_ral;
static struct rstx_core f2_core;
static struct rstx_core_port f2_core_port;
static struct rstx_bcast f2;
static struct bcast_probe f2_probe;

/* An application Core sink, so a test can check that rstx_bcast_stop()
 * hands back what rstx_bcast_start() displaced - and that nothing the
 * teardown itself produces is delivered through it. */
static unsigned int spare_sink_calls;

/* The value the last Config_Get the spare sink saw answered. */
static rstx_core_conf_value_t spare_sink_value;

/* Counts through its own user_data, so an event reaching it says both
 * halves of the handback: the sink pointer AND the cookie it was
 * registered with. */
static void spare_sink(struct rstx_core *core,
		       const struct rstx_core_event *event, void *user_data)
{
	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END) {
		spare_sink_value = event->config_get_end.value;
	}
	*(unsigned int *)user_data += 1u;
}

/* Core takes over RAL event dispatch after rstx_core_init(). */
static void ral_cb(struct rstx_ral *ral, const struct rstx_ral_event *event,
		   void *user_data)
{
	ARG_UNUSED(ral);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

/* A skip issued to a Core instance from inside the notification that
 * reports its protocol stalled, before any time has passed: what the
 * schedule holds at the bound is readable only there. */
static struct rstx_core *stall_probe_core;
static uint32_t stall_probe_tu;
static int stall_probe_ret;

static void probe_cb(struct rstx_bcast *bcast, enum rstx_bcast_state state,
		     const struct rstx_bcast_stats *stats, void *user_data)
{
	struct bcast_probe *probe = user_data;

	ARG_UNUSED(bcast);
	if (state == RSTX_BCAST_STATE_STALLED && stall_probe_core != NULL) {
		struct rstx_core *c = stall_probe_core;

		stall_probe_core = NULL;
		stall_probe_ret = rstx_core_schedule_skip(c, stall_probe_tu,
							  false);
	}
	if (state != probe->last_state) {
		switch (state) {
		case RSTX_BCAST_STATE_SCANNING:
			probe->enter_scanning++;
			break;
		case RSTX_BCAST_STATE_SYNCED:
			probe->enter_synced++;
			break;
		case RSTX_BCAST_STATE_RUNNING:
			probe->enter_running++;
			break;
		default:
			break;
		}
		probe->last_state = state;
	}
	if (stats->beacons_rx != probe->last_beacons_rx) {
		probe->last_beacons_rx = stats->beacons_rx;
		if (probe->rx_records < ARRAY_SIZE(probe->counters)) {
			probe->counters[probe->rx_records] = stats->last_counter;
		}
		probe->rx_records++;
	}
}

/* Per-timeframe records, kept in arrival order so the test can assert
 * that every timeframe is reported exactly once. */
struct frame_probe {
	struct rstx_bcast_frame frames[64];
	unsigned int count;
	/* Records handed over while the instance already holds a state it
	 * never leaves. Delivery otherwise rides the next opening, so a
	 * record arriving here is one no opening could have carried. */
	unsigned int terminal;
};

static struct frame_probe fl_frames;
static struct frame_probe ts_frames;

static void frame_cb(struct rstx_bcast *bcast,
		     const struct rstx_bcast_frame *frame, void *user_data)
{
	struct frame_probe *probe = user_data;

	switch (rstx_bcast_state_get(bcast)) {
	case RSTX_BCAST_STATE_STALLED:
	case RSTX_BCAST_STATE_DONE:
		probe->terminal++;
		break;
	default:
		break;
	}
	if (probe->count < ARRAY_SIZE(probe->frames)) {
		probe->frames[probe->count] = *frame;
	}
	probe->count++;
}

/* What the protocol's own Core sink receives, counted on the way
 * through. The sink rstx_bcast_start installs is where the protocol's
 * commands end, so a spy in front of it sees every read, write and
 * timeframe the protocol issues end, and it forwards each event
 * unchanged, so the protocol receives exactly the sequence it would
 * have. Taking over the registration is a reach into the Core instance
 * rather than a call on it, and nothing else reaches that sequence: the
 * protocol holds the application's sink for the whole run and the start
 * contract forbids the application Core commands, so no public call
 * lets a test hear what Core answers the protocol. The pointer is the
 * one core_channel_map() further down borrows for one read; what a test
 * asserts through it is the sequence Core emits. */
struct sink_spy {
	rstx_core_event_cb_t inner;
	void *inner_user;
	unsigned int reads_since_rx;	/* map reads since the last RX intake */
	unsigned int rx_accepted;
	unsigned int rx_unread;	/* RX accepted with no map read before it */
	unsigned int writes;	/* map writes, whatever their outcome */
	unsigned int writes_refused;	/* map writes Core refused */
	unsigned int timeframes;	/* timeframe commands, whatever their outcome */
	unsigned int write_timeframes[4];	/* `timeframes` at each map write */
	/* The id of the event that followed each map write, and whether
	 * the latest write's is still to come. */
	enum rstx_core_event_id after_write[4];
	bool write_pending;
	unsigned int actions;	/* TX and RX commands Core accepted */
};

static void sink_spy_sink(struct rstx_core *core,
			  const struct rstx_core_event *event, void *user_data)
{
	struct sink_spy *spy = user_data;

	if (spy->write_pending) {
		spy->write_pending = false;
		if (spy->writes - 1u < ARRAY_SIZE(spy->after_write)) {
			spy->after_write[spy->writes - 1u] = event->id;
		}
	}
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END &&
	    event->config_get_end.command_status == RSTX_CORE_SUCCESS &&
	    event->config_get_end.attribute == RSTX_CORE_ATTR_CHANNEL_MAP) {
		spy->reads_since_rx++;
	} else if (event->id == RSTX_CORE_EVT_CONFIG_SET_END &&
		   event->config_set_end.attribute ==
		   RSTX_CORE_ATTR_CHANNEL_MAP) {
		if (spy->writes < ARRAY_SIZE(spy->write_timeframes)) {
			spy->write_timeframes[spy->writes] = spy->timeframes;
		}
		spy->writes++;
		spy->write_pending = true;
		if (event->config_set_end.command_status !=
		    RSTX_CORE_SUCCESS) {
			spy->writes_refused++;
		}
	} else if (event->id == RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END) {
		spy->timeframes++;
	} else if (event->id == RSTX_CORE_EVT_COMMAND_STATUS &&
		   event->command_status.command_status ==
		   RSTX_CORE_ACCEPTED &&
		   event->command_status.command_id ==
		   RSTX_CORE_CMD_SCHEDULE_TX) {
		spy->actions++;
	} else if (event->id == RSTX_CORE_EVT_COMMAND_STATUS &&
		   event->command_status.command_status ==
		   RSTX_CORE_ACCEPTED &&
		   event->command_status.command_id ==
		   RSTX_CORE_CMD_SCHEDULE_RX) {
		spy->actions++;
		spy->rx_accepted++;
		if (spy->reads_since_rx == 0u) {
			spy->rx_unread++;
		}
		spy->reads_since_rx = 0u;
	}
	spy->inner(core, event, spy->inner_user);
}

/* Interpose the spy on the sink rstx_bcast_start just installed. */
static void sink_spy_on(struct rstx_core *core, struct sink_spy *spy)
{
	memset(spy, 0, sizeof(*spy));
	spy->inner = core->event_cb;
	spy->inner_user = core->user_data;
	core->event_cb = sink_spy_sink;
	core->user_data = spy;
}

static void advance_tfs(unsigned int timeframes)
{
	uint64_t until = rstx_sim_now(&ether) + (uint64_t)timeframes * TF_TICKS;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 1000);
	}
}

/* Bring up one node's RAL + Core stack on the shared ether and wake
 * the radio. */
/*
 * Every frame of this protocol announces a short source address, and a
 * start refuses a node with none to announce, so each of this suite's
 * Cores is given an address of its own wherever it is initialised. The
 * address is written before the sink is installed, so a sink a test
 * counts calls on sees nothing of it.
 */
static uint16_t node_short_address(const struct rstx_core *core)
{
	return (core == &ts_core) ? 0x0001u :
	       (core == &fl_core) ? 0x0002u : 0x0003u;
}

static int core_init(struct rstx_core *core, struct rstx_ral *ral,
		     struct rstx_core_port *core_port,
		     rstx_core_event_cb_t cb, void *user_data)
{
	int err = rstx_core_init(core, ral, core_port, NULL, NULL);

	if (err == 0) {
		err = rstx_core_config_set(core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					   node_short_address(core));
	}
	core->event_cb = cb;
	core->user_data = user_data;
	return err;
}

static void stack_up(struct rstx_sim_node *node, struct rstx_ral *ral,
		     struct rstx_core *core, struct rstx_core_port *core_port)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(node, &ether);

	rstx_sim_core_port_init(core_port, &ether);
	zassert_ok(rstx_ral_init(ral, port, ral_cb, NULL), "ral init");
	zassert_ok(core_init(core, ral, core_port, NULL, NULL),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(ral), "ral wakeup");
}

/* A Core port offering no wake alarm, so the Core bound to it never
 * takes a skip's sleep permission and every action is submitted as it
 * is committed. For a test whose subject is not the sleep: a node's
 * own counter rate over whole timeframes, or the refusals a commit
 * meets, which a slept off phase would move to the wake. */
static void no_wake_alarm(struct rstx_core_port *core_port)
{
	core_port->alarm_set = NULL;
	core_port->alarm_cancel = NULL;
}

/* Advance in fine steps until the instance records one more reception;
 * false when max_steps elapse without one. */
static bool advance_until_rx(struct rstx_bcast *bcast, unsigned int max_steps,
			     uint32_t step_ticks)
{
	struct rstx_bcast_stats st;
	uint32_t before;

	rstx_bcast_stats_get(bcast, &st);
	before = st.beacons_rx;
	for (unsigned int i = 0; i < max_steps; i++) {
		rstx_sim_advance(&ether, step_ticks);
		rstx_bcast_stats_get(bcast, &st);
		if (st.beacons_rx != before) {
			return true;
		}
	}
	return false;
}

/* When the follower's next discovery window began ramping up, given
 * the last value observed: the simulator records every RX ramp-up
 * start, and a scanning follower opens exactly one window per scan
 * cycle. `prev` is read BEFORE whatever is expected to open the window
 * - rstx_bcast_start arms its first scan RX synchronously, and the
 * record survives an instance's teardown, so a caller that passed a
 * constant would be answered by the previous instance's last window.
 * Zero when no new window appears within four timeframes, which is a
 * failure the caller reports. */
static uint64_t node_window_start(const struct rstx_sim_node *node,
				  uint64_t prev)
{
	uint64_t until = rstx_sim_now(&ether) + 4ull * TF_TICKS;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 1024);
		if (node->last_listen_start != prev) {
			return node->last_listen_start;
		}
	}
	return 0u;
}

static uint64_t scan_window_start(uint64_t prev)
{
	return node_window_start(&node_fl, prev);
}

/* ------------------------------------------------------------------ */
/* A bare RAL peer                                                      */
/* ------------------------------------------------------------------ */

/*
 * A node with no Core above it, so a test can put a Core-shaped frame
 * on air that no Core would build. Everything this protocol receives
 * otherwise comes from another instance of itself, and Core sets both
 * presence bits on every frame it writes, so a header that announces
 * one time field and not the other has no other source in this tree.
 */
static struct rstx_sim_node node_raw;
static struct rstx_ral raw_ral;
static uint8_t raw_mem[128];
static struct rstx_ral_packet_buffer *raw_pb;
static struct rstx_ral_event raw_last;

/* The Frame Control bit that announces a timeframe counter, spelled
 * here because a frame built by hand has to be able to leave the field
 * out and the whole-field constant Core writes carries both bits set. */
#define FC_BIT_TFC 0x0010u
/* The Frame Control bits that announce a SHORT source address (Src
 * Addr Mode, bits 12-13, 0b10), and the address the peer announces. */
#define FC_SRC_SHORT 0x2000u
#define RAW_PEER_ADDR 0x0033u

static void raw_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		       void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);
	raw_last = *event;
}

static void raw_peer_up(void)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(&node_raw,
							     &ether);

	zassert_ok(rstx_ral_init(&raw_ral, port, raw_ral_cb, NULL),
		   "raw ral init");
	zassert_ok(rstx_ral_state_wakeup(&raw_ral), "raw ral wakeup");
	zassert_ok(rstx_ral_buffer_create(&raw_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  raw_mem, sizeof(raw_mem)),
		   "raw buffer create");
	zassert_equal((int)raw_last.id, (int)RSTX_RAL_EVT_BUFFER_CREATE_END);
	raw_pb = raw_last.buffer_create_end.packet_buffer;
	zassert_not_null(raw_pb, "raw packet buffer");
	/* The partition a RAL binding no cipher realises, the whole PSDU
	 * plain: a transmission from a buffer with none is rejected. */
	zassert_ok(rstx_ral_buffer_configure_regions(
			   &raw_ral, raw_pb,
			   (uint16_t)(raw_pb->buffer_size - (uint16_t)(raw_pb->psdu - raw_pb->buffer_data) -
				      port->psdu_fcs_octets),
			   0,
			   (uint16_t)(raw_pb->buffer_size - (uint16_t)(raw_pb->psdu - raw_pb->buffer_data))),
		   "raw plain partition");
}

/* A Core header announcing a SHORT source and a TUC and no timeframe
 * counter, followed by this protocol's own payload length in octets,
 * with the PTA on air at `tx_at`. The source and the payload length are
 * the ones a frame of this protocol carries on purpose: what the
 * receiver must decline it for is the missing counter and nothing else. */
static void raw_send_tuc_only(uint64_t tx_at, uint32_t tuc)
{
	uint8_t *psdu = raw_pb->psdu;
	struct rstx_ral_tx_params params = {
		.packet = raw_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};
	const uint16_t fc = (uint16_t)((RSTX_CORE_HDR_FC_TFC_TUC &
					(uint16_t)~FC_BIT_TFC) |
				       FC_SRC_SHORT);

	psdu[0] = (uint8_t)(fc & 0xffu);
	psdu[1] = (uint8_t)(fc >> 8);
	psdu[2] = (uint8_t)(RAW_PEER_ADDR & 0xffu);
	psdu[3] = (uint8_t)(RAW_PEER_ADDR >> 8);
	psdu[4] = (uint8_t)(tuc & 0xffu);
	psdu[5] = (uint8_t)((tuc >> 8) & 0xffu);
	psdu[6] = (uint8_t)((tuc >> 16) & 0xffu);
	/* An unprotected frame carries no `Aux Sec`: the payload follows
	 * the TUC. */
	memset(&psdu[7], 0, FRAME_PAYLOAD);
	raw_pb->psdu_length = (uint16_t)(7u + FRAME_PAYLOAD);

	zassert_ok(rstx_ral_tx_schedule(&raw_ral, &params), "raw tx schedule");
}

/*
 * A Core header announcing a SHORT source, the timeframe counter `tfc`
 * and the TUC `tuc`, followed by `body` octets of payload, with the PTA
 * on air at `tx_at`: a frame of this protocol in every field but,
 * where `body` is not this protocol's payload length, its length.
 */
static void raw_send_sized(uint64_t tx_at, uint64_t tfc, uint32_t tuc,
			   uint16_t body)
{
	uint8_t *psdu = raw_pb->psdu;
	struct rstx_ral_tx_params params = {
		.packet = raw_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};
	const uint16_t fc = (uint16_t)(RSTX_CORE_HDR_FC_TFC_TUC | FC_SRC_SHORT);
	uint16_t at = 0u;

	psdu[at++] = (uint8_t)(fc & 0xffu);
	psdu[at++] = (uint8_t)(fc >> 8);
	psdu[at++] = (uint8_t)(RAW_PEER_ADDR & 0xffu);
	psdu[at++] = (uint8_t)(RAW_PEER_ADDR >> 8);
	for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
		psdu[at++] = (uint8_t)((tfc >> (8u * i)) & 0xffu);
	}
	psdu[at++] = (uint8_t)(tuc & 0xffu);
	psdu[at++] = (uint8_t)((tuc >> 8) & 0xffu);
	psdu[at++] = (uint8_t)((tuc >> 16) & 0xffu);
	memset(&psdu[at], 0x5a, body);
	raw_pb->psdu_length = (uint16_t)(at + body);

	zassert_ok(rstx_ral_tx_schedule(&raw_ral, &params), "raw tx schedule");
}

/* The control for the frame above: the same peer, the same payload and
 * the same instant, with the counter announced. A receiver that takes
 * this one and declines the other declined it for the missing field;
 * one that declines both declined it for something else - the
 * synchronization Core may refuse for its own reasons, the payload
 * length, the window it landed in. */
static void raw_send_with_counter(uint64_t tx_at, uint64_t tfc, uint32_t tuc)
{
	uint8_t *psdu = raw_pb->psdu;
	struct rstx_ral_tx_params params = {
		.packet = raw_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};

	psdu[0] = (uint8_t)(RSTX_CORE_HDR_FC_TFC_TUC & 0xffu);
	psdu[1] = (uint8_t)(RSTX_CORE_HDR_FC_TFC_TUC >> 8);
	for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
		psdu[RSTX_CORE_HDR_TFC_OFF + i] =
			(uint8_t)((tfc >> (8u * i)) & 0xffu);
	}
	psdu[RSTX_CORE_HDR_TUC_OFF] = (uint8_t)(tuc & 0xffu);
	psdu[RSTX_CORE_HDR_TUC_OFF + 1] = (uint8_t)((tuc >> 8) & 0xffu);
	psdu[RSTX_CORE_HDR_TUC_OFF + 2] = (uint8_t)((tuc >> 16) & 0xffu);
	memset(&psdu[RSTX_CORE_HDR_SIZE_TFC_TUC], 0, FRAME_PAYLOAD);
	raw_pb->psdu_length = (uint16_t)(RSTX_CORE_HDR_SIZE_TFC_TUC +
					 FRAME_PAYLOAD);

	zassert_ok(rstx_ral_tx_schedule(&raw_ral, &params), "raw tx schedule");
}

ZTEST_SUITE(bcast, NULL, NULL, NULL, NULL, NULL);

/*
 * A reception whose Core header announced no timeframe counter is not
 * one of this protocol's frames. Every rule this protocol runs on is
 * indexed by that number - the channel Core hops to, the staleness test
 * a follower applies, the octets the secured build's nonce is built
 * from - so a frame that carries none is one this node cannot follow,
 * and it is declined rather than joined.
 *
 * The frame is legal: `has_tfc` is a field of the receive end event
 * precisely because a header may carry a TUC and no counter, and Core
 * synchronizes from it, adopting nothing. What the protocol must not do
 * is read the counter beside it, which is zero - a scanning node holds
 * none, so nothing is behind anything, and a node that adopted that
 * zero would decline every legitimate counter of the upper half-space
 * until the miss run carried it back here.
 *
 * No instance of this protocol can send such a frame, so the sender is
 * a bare RAL peer.
 */
ZTEST(bcast, test_a_frame_with_no_timeframe_counter_is_not_joined)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	bool caught = false;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 4;
	c.ntx = 1;
	ws = node_fl.last_listen_start;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, probe_cb, &fl_probe),
		   "FL start");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL must be scanning");

	ws = scan_window_start(ws);
	zassert_true(ws != 0u, "FL opened no discovery window");
	raw_send_tuc_only(ws + LISTEN_LEAD + 10ull * TU_TICKS, 10u);
	advance_tfs(3);

	/* The premise, and it has to be readable whichever way the node
	 * decides: a scan window that caught nothing records SCAN, so any
	 * other outcome says the frame reached the window. A window that
	 * missed it would leave the node scanning for the wrong reason. */
	for (unsigned int i = 0; i < fl_frames.count; i++) {
		if (fl_frames.frames[i].nslots == 1 &&
		    fl_frames.frames[i].outcome[0] != RSTX_BCAST_SLOT_SCAN) {
			caught = true;
			break;
		}
	}
	zassert_true(caught,
		     "no discovery window caught anything over %u frame(s), so "
		     "the counterless frame never reached one",
		     fl_frames.count);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL joined a network from a frame carrying no timeframe "
		      "counter");
	zassert_equal(st.beacons_rx, 0u,
		      "FL reported %u join(s) from a counterless frame",
		      st.beacons_rx);
	zassert_equal(fl_probe.enter_synced, 0u,
		      "FL reported entering the synchronized state");

	/* The control: the same peer, the same payload and the same
	 * placement in the window, with the counter announced. It is
	 * joined - so what the node declined above was the missing field
	 * and not the synchronization, the payload or the timing. */
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL opened no further discovery window");
	raw_send_with_counter(ws + LISTEN_LEAD + 10ull * TU_TICKS, 4u, 10u);
	advance_tfs(3);
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.beacons_rx, 1u,
		      "FL declined the control frame too, so the rule under "
		      "test is not what declined the first one");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not join from a frame that announced one");

	rstx_bcast_stop(&fl);
}

/*
 * The same rule on the other receive path, and the reason it needs its
 * own test: the rule holds in either role, and the flood chain owns a
 * synchronized node's receptions while the scan path owns nothing after
 * the join. A node already on the grid that adopted a counterless
 * frame's zero would take the grid backwards, and one that relayed it
 * would air this network's payload on the timing of a frame that is not
 * the network's. The frame is declined on all three counts the rule
 * states: not synchronized from, not relayed, and its timeframe still
 * counts as a miss - and the zero beside the missing field is not
 * reported as the node's position.
 *
 * The synchronization source is stopped once the follower has locked,
 * which is what leaves its flood slots empty for the raw peer's frame
 * to land in; a running source would be transmitting in them. The peer
 * announces a SHORT source and this protocol's payload length, so the
 * missing counter is the one thing that keeps the frame from being
 * relayed.
 */
ZTEST(bcast, test_a_synced_node_declines_a_frame_with_no_timeframe_counter)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats before;
	struct rstx_bcast_stats after;
	unsigned int frames_before;
	unsigned int closed = 0u;
	unsigned int declined = 0u;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 3;
	fl_cfg.nslots = 4;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	for (unsigned int i = 0; i < 8u; i++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL never locked, so there is no flood path to test");
	/* One flood timeframe heard, so the counter the follower holds is
	 * past the network's first. */
	advance_tfs(1);
	rstx_bcast_stop(&ts);
	/* One timeframe more, so that every timeframe the follower closes
	 * from here on opened after the source fell silent and is a miss
	 * unless something in it is taken. */
	advance_tfs(1);

	rstx_bcast_stats_get(&fl, &before);
	frames_before = fl_frames.count;
	zassert_true(before.last_counter != 0u,
		     "FL holds counter zero, so the frame's zero would not "
		     "show in its position whether or not it was taken");
	ws = node_fl.last_listen_start;
	ws = scan_window_start(ws);
	zassert_true(ws != 0u, "FL armed no further reception");
	raw_send_tuc_only(ws + LISTEN_LEAD, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &after);

	/* The premise: the frame reached the window the node had open. */
	zassert_true(after.flood_rx > before.flood_rx,
		     "FL took no further reception, so the counterless frame "
		     "never reached one of its flood slots");

	zassert_true(after.stale_syncs > before.stale_syncs,
		     "FL did not record the reception as declined");
	zassert_equal(after.beacons_rx, before.beacons_rx,
		      "FL re-anchored from a frame carrying no timeframe "
		      "counter");
	zassert_equal(after.relays_tx, before.relays_tx,
		      "FL relayed a frame carrying no timeframe counter");
	zassert_equal(after.last_counter, before.last_counter,
		      "FL reports counter %llu, the zero beside a missing "
		      "field, as its position (it held %llu)",
		      (unsigned long long)after.last_counter,
		      (unsigned long long)before.last_counter);

	/* Every timeframe closed since the snapshot is a miss, the one
	 * that carried the declined frame included: the record of each
	 * says the node ran it synchronized, and the miss total moved by
	 * exactly as many. */
	zassert_true(fl_frames.count <= ARRAY_SIZE(fl_frames.frames),
		     "the record overflowed its log");
	for (unsigned int i = frames_before; i < fl_frames.count; i++) {
		const struct rstx_bcast_frame *f = &fl_frames.frames[i];

		zassert_equal(f->state, RSTX_BCAST_STATE_SYNCED,
			      "record %u was not run synchronized", i);
		for (unsigned int k = 0; k < f->nslots; k++) {
			if (f->outcome[k] == RSTX_BCAST_SLOT_RX_STALE) {
				declined++;
			}
		}
		closed++;
	}
	zassert_equal(declined, 1u,
		      "%u declined reception(s) recorded, not the one sent",
		      declined);
	zassert_equal(after.rx_missed_total - before.rx_missed_total, closed,
		      "%u timeframe(s) closed and %u counted as missed: the "
		      "declined reception kept its timeframe from counting",
		      closed, after.rx_missed_total - before.rx_missed_total);

	/* The control, and the reason this test needs one: the arm that
	 * declines a frame ALSO runs where Core refuses the
	 * synchronization, and a node that took neither frame would pass
	 * every assertion above without ever reading the field. The same
	 * peer, at the same placement, announcing a counter, is taken. */
	before = after;
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL armed no further reception");
	raw_send_with_counter(ws + LISTEN_LEAD, before.last_counter + 4u, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &after);
	zassert_true(after.beacons_rx > before.beacons_rx,
		     "FL declined the control frame too, so the rule under "
		     "test is not what declined the first one");

	rstx_bcast_stop(&fl);
}

/*
 * The payload-length rule on a synchronized follower's flood path: a
 * frame whose payload is one octet longer, or one octet shorter, than
 * this protocol's is declined there as on the scan path - not
 * synchronized from, not relayed, its counter not reported, and its
 * timeframe still a miss. The peer's frame is this protocol's in every
 * other field - a SHORT source, a timeframe counter ahead of the one the
 * follower holds, the TUC its slot starts at - so its length is the one
 * thing that declines it, and the control is the same frame at this
 * protocol's length, which is taken.
 *
 * The synchronization source is stopped once the follower has locked,
 * which is what leaves its flood slots empty for the raw peer's frame
 * to land in.
 */
ZTEST(bcast, test_a_synced_node_declines_a_frame_of_another_length)
{
	for (unsigned int arm = 0; arm < 2u; arm++) {
		const uint16_t len = arm == 0u ? FRAME_PAYLOAD + 1u :
						 FRAME_PAYLOAD - 1u;
		struct rstx_bcast_config ts_cfg;
		struct rstx_bcast_config fl_cfg;
		struct rstx_bcast_stats before;
		struct rstx_bcast_stats after;
		unsigned int frames_before;
		unsigned int closed = 0u;
		unsigned int declined = 0u;
		uint64_t ws;

		rstx_sim_config_default(&cfg);
		rstx_sim_ether_init(&ether, &cfg);
		memset(&ts_probe, 0, sizeof(ts_probe));
		memset(&fl_probe, 0, sizeof(fl_probe));
		memset(&fl_frames, 0, sizeof(fl_frames));

		stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
		stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
		raw_peer_up();

		rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
		rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
		ts_cfg.nslots = 4;
		ts_cfg.ntx = 3;
		fl_cfg.nslots = 4;
		fl_cfg.ntx = 1;

		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe), "FL start");
		rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
		zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
					    &ts_probe), "TS start");
		for (unsigned int i = 0; i < 8u; i++) {
			if (rstx_bcast_state_get(&fl) ==
			    RSTX_BCAST_STATE_SYNCED) {
				break;
			}
			advance_tfs(1);
		}
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SYNCED,
			      "arm %u: FL never locked", arm);
		advance_tfs(1);
		rstx_bcast_stop(&ts);
		advance_tfs(1);

		rstx_bcast_stats_get(&fl, &before);
		frames_before = fl_frames.count;
		ws = scan_window_start(node_fl.last_listen_start);
		zassert_true(ws != 0u, "arm %u: FL armed no reception", arm);
		raw_send_sized(ws + LISTEN_LEAD, before.last_counter + 4u, 0u,
			       len);
		advance_tfs(2);
		rstx_bcast_stats_get(&fl, &after);

		/* The premise: the frame reached the window the node had
		 * open. */
		zassert_true(after.flood_rx > before.flood_rx,
			     "arm %u: the frame of %u octets never reached a "
			     "flood slot", arm, len);
		zassert_true(after.stale_syncs > before.stale_syncs,
			     "arm %u: a frame of %u octets was not declined",
			     arm, len);
		zassert_equal(after.beacons_rx, before.beacons_rx,
			      "arm %u: FL re-anchored from a frame of %u "
			      "octets", arm, len);
		zassert_equal(after.relays_tx, before.relays_tx,
			      "arm %u: FL relayed a frame of %u octets", arm,
			      len);
		zassert_equal(after.last_counter, before.last_counter,
			      "arm %u: a frame of %u octets moved FL's counter "
			      "to %llu", arm, len,
			      (unsigned long long)after.last_counter);
		for (unsigned int i = frames_before; i < fl_frames.count;
		     i++) {
			const struct rstx_bcast_frame *f = &fl_frames.frames[i];

			zassert_equal(f->state, RSTX_BCAST_STATE_SYNCED,
				      "arm %u: record %u not run synchronized",
				      arm, i);
			for (unsigned int k = 0; k < f->nslots; k++) {
				if (f->outcome[k] == RSTX_BCAST_SLOT_RX_STALE) {
					declined++;
				}
			}
			closed++;
		}
		zassert_equal(declined, 1u,
			      "arm %u: %u declined reception(s) recorded", arm,
			      declined);
		zassert_equal(after.rx_missed_total - before.rx_missed_total,
			      closed,
			      "arm %u: %u timeframe(s) closed and %u missed",
			      arm, closed,
			      after.rx_missed_total - before.rx_missed_total);

		/* The control: the same peer, the same placement, the same
		 * header, at this protocol's length - taken. */
		before = after;
		ws = scan_window_start(node_fl.last_listen_start);
		zassert_true(ws != 0u, "arm %u: FL armed no reception", arm);
		raw_send_sized(ws + LISTEN_LEAD, before.last_counter + 4u, 0u,
			       FRAME_PAYLOAD);
		advance_tfs(2);
		rstx_bcast_stats_get(&fl, &after);
		zassert_true(after.beacons_rx > before.beacons_rx,
			     "arm %u: FL declined the control frame too", arm);
		rstx_bcast_stop(&fl);
	}
}

/*
 * The counterless-frame rule in the other role. The rule holds "in
 * either role": a timesync node that took a counterless frame as an
 * echo would set the timeframe's first reception from it and - in
 * Glossy, where the node relays what it heard - relay it, carrying
 * another network's timing into the one it originates.
 */
ZTEST(bcast, test_a_timesync_node_declines_a_frame_with_no_timeframe_counter)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats before;
	struct rstx_bcast_stats after;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	raw_peer_up();

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 2;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(2);
	rstx_bcast_stats_get(&ts, &before);

	/* Its echo slots are the receive half of its own flood; with two
	 * transmissions budgeted it beacons and then listens for the echo
	 * its second would answer. */
	ws = node_window_start(&node_ts, node_ts.last_listen_start);
	zassert_true(ws != 0u, "TS armed no reception");
	raw_send_tuc_only(ws + LISTEN_LEAD, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&ts, &after);

	zassert_true(after.flood_rx > before.flood_rx,
		     "TS took no reception, so the counterless frame never "
		     "reached one of its slots");
	zassert_equal(after.echoes_rx, before.echoes_rx,
		      "TS counted a counterless frame as an echo");
	zassert_true(after.stale_syncs > before.stale_syncs,
		     "TS did not record the reception as declined");

	/* The control: the same peer announcing a counter is echoed. */
	before = after;
	ws = node_window_start(&node_ts, node_ts.last_listen_start);
	zassert_true(ws != 0u, "TS armed no further reception");
	raw_send_with_counter(ws + LISTEN_LEAD, 1u, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&ts, &after);
	zassert_true(after.echoes_rx > before.echoes_rx,
		     "TS declined the control frame too, so the rule under "
		     "test is not what declined the first one");

	rstx_bcast_stop(&ts);
}

/*
 * A reception whose CORE_Tref_Sync_Command Core refuses is SPENT as a
 * declined reception rather than retried. The refusal says only that
 * this reception is not a synchronization source; what the layer above
 * then does with it is this protocol's own, and what it must not do is
 * go on as though the reception had anchored something, because the
 * grid it would go on with is not the one the frame came from. A
 * follower doing that relays this network's payload on timing it never
 * adopted, and a scanning node doing it believes itself on a grid it
 * never adopted.
 *
 * One frame class drives both receive paths, and it is one no instance
 * of this protocol can send, so the sender is the bare RAL peer: a Core
 * header announcing a timeframe counter this node has no reason to
 * decline, and beside it a TUC that reaches the duration of the
 * timeframe the reception lands in. A TUC is a position counted from
 * TREF inside that timeframe, so the value is the first position no
 * timeframe of this node holds and Core refuses the synchronization on
 * it. Both fields are the frame's own, so the reception concludes
 * successfully, neither ground this protocol declines a reception on
 * holds, and the refusal arrives from the command the protocol issues
 * afterwards. That is the whole reason nothing is forced here: the
 * refusal arm is reachable from the public surface.
 *
 * Each clause on the path that carries it. Scanning: the node that
 * offered the reception does not join. Flooding: the reception is
 * counted in stale_syncs, and the timeframe carrying it still counts as
 * a miss, which is asserted against a miss run built beforehand because
 * a node absorbing the refusal as a reception would CLEAR that run
 * rather than lengthen it. And the flood path is the one that records
 * the counter, because it reads the payload before it issues the sync.
 *
 * Each half carries a control: the same peer, the same placement, a
 * counter as good as the other one, and a TUC inside the timeframe. It
 * is joined from and it clears the miss run, so what spent the frames
 * above was the refusal rather than the peer, the counter, the payload
 * or the window.
 *
 * A second rule rides on the scanning half: spending the reception and
 * RECORDING that it was spent are two things, and the record is marked
 * before Core has answered. The control below is what makes the
 * assertion discriminating - it produces a window that IS a join, so a
 * code that never distinguished them would fail on one side or the
 * other.
 */
ZTEST(bcast, test_a_reception_whose_sync_core_refuses_is_spent)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats before;
	struct rstx_bcast_stats after;
	uint32_t bad_tuc;
	uint64_t tfc;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 4;
	c.ntx = 1;
	/* The positions a timeframe of this duration holds are 0 to
	 * duration - 1, so this is the first one it does not hold, and it
	 * is out of range on both paths: a discovery timeframe is this
	 * protocol's own timeframe (cfg.scan_slot_tu) and the step ahead
	 * of it is shorter still. Core refuses a TUC that reaches the
	 * duration of its timeframe, a rule the core_sync suite owns;
	 * what is under test here is what this protocol does with the
	 * refusal. */
	bad_tuc = c.timeframe_tu;

	ws = node_fl.last_listen_start;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, probe_cb, &fl_probe),
		   "FL start");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL must be scanning");
	/* After start, which zeroes the instance. */
	memset(&fl_frames, 0, sizeof(fl_frames));
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);

	/* The scanning path. The frame announces a timeframe counter and
	 * carries this protocol's payload length, so nothing this protocol
	 * tests declines it and the refusal is the only thing left that
	 * can. */
	ws = scan_window_start(ws);
	zassert_true(ws != 0u, "FL opened no discovery window");
	raw_send_with_counter(ws + LISTEN_LEAD + 10ull * TU_TICKS, 40u,
			      bad_tuc);
	advance_tfs(3);
	rstx_bcast_stats_get(&fl, &after);

	zassert_equal(after.stale_syncs, 1u,
		      "FL recorded %u declined reception(s): either the frame "
		      "never reached a discovery window, or the node did not "
		      "spend it", after.stale_syncs);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL joined a network on a synchronization Core refused");
	zassert_equal(after.beacons_rx, 0u,
		      "FL reported %u join(s) from a reception it could not "
		      "synchronize on", after.beacons_rx);
	zassert_equal(fl_probe.enter_synced, 0u,
		      "FL reported entering the synchronized state");

	/* And the RECORD says which it was. The window is marked as a join
	 * before the sync is attempted, because that is the only instant
	 * the frame is in hand, so a record left at that mark would tell a
	 * reader counting joins that this one joined. */
	{
		unsigned int refused = 0u;
		unsigned int joined = 0u;

		for (unsigned int i = 0; i < fl_frames.count; i++) {
			if (fl_frames.frames[i].nslots != 1) {
				continue;
			}
			if (fl_frames.frames[i].outcome[0] ==
			    RSTX_BCAST_SLOT_SCAN_REFUSED) {
				refused++;
			} else if (fl_frames.frames[i].outcome[0] ==
				   RSTX_BCAST_SLOT_SCAN_SYNC) {
				joined++;
			}
		}
		zassert_equal(refused, 1u,
			      "the refused scan window is recorded %u time(s) "
			      "as SCAN_REFUSED", refused);
		zassert_equal(joined, 0u,
			      "a scan window Core refused is recorded as a "
			      "join %u time(s), so a reader counting joins "
			      "out of the record overcounts", joined);
	}

	/* The control for that half, which is also what puts the node on
	 * a grid for the flood half below. */
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL opened no further discovery window");
	raw_send_with_counter(ws + LISTEN_LEAD + 10ull * TU_TICKS, 41u, 10u);
	advance_tfs(3);
	rstx_bcast_stats_get(&fl, &after);
	zassert_equal(after.beacons_rx, 1u,
		      "FL declined the control frame too, so the rule under "
		      "test is not what declined the first one");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not join from a frame it could synchronize on");

	/* The flood path, and the run comes first: the rule is that the
	 * refused reception does not clear it, and a node that absorbed
	 * the refusal would. The peer is silent for these timeframes, so
	 * the run is made of ordinary misses. */
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &before);
	zassert_true(before.rx_missed >= 3u,
		     "FL holds a run of %u miss(es), too short to show a run "
		     "that was not cleared", before.rx_missed);
	zassert_true(before.rx_missed + 2u < c.resync_threshold,
		     "FL holds %u miss(es) of a threshold of %u, so the run "
		     "below reaches it and the node leaves the grid for a "
		     "reason of its own", before.rx_missed,
		     c.resync_threshold);

	tfc = before.last_counter + 4u;
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL armed no further reception");
	raw_send_with_counter(ws + LISTEN_LEAD, tfc, bad_tuc);
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &after);

	/* The premise: the frame reached a slot this node was listening
	 * in, and the counter it announced is ahead of the one the node
	 * holds, so the staleness rule is not what answers. */
	zassert_true(after.flood_rx > before.flood_rx,
		     "FL took no further reception, so the frame never "
		     "reached one of its flood slots");

	zassert_equal(after.stale_syncs, before.stale_syncs + 1u,
		      "FL recorded %u declined reception(s) where it was "
		      "offered one", after.stale_syncs - before.stale_syncs);
	zassert_equal(after.beacons_rx, before.beacons_rx,
		      "FL re-anchored from a reception Core refused to "
		      "synchronize it on");
	/* An exact delta rather than a growth: the two timeframes that
	 * advance afterwards are misses of their own, so `>` is satisfied
	 * by them alone and says only that the run was not cleared. What
	 * the rule states beside that is that the timeframe CARRYING the
	 * refusal counts as a miss too - `first_rx_slot` stays unset - and
	 * only the third increment distinguishes a node that spent the
	 * reception from one that recorded it as received. */
	zassert_equal(after.rx_missed, before.rx_missed + 2u,
		      "FL holds a run of %u miss(es) where it held %u, so "
		      "either the run was cleared or the timeframe carrying "
		      "the refused reception did not count as a miss",
		      after.rx_missed, before.rx_missed);
	/* The one declined reception whose counter is recorded, and the
	 * order of the two reads is why: this path takes the payload
	 * before it issues the sync, so the counter is already recorded
	 * when the refusal arrives. */
	zassert_equal(after.last_counter, tfc,
		      "FL reports position %llu rather than the counter of the "
		      "frame it read before the refusal",
		      (unsigned long long)after.last_counter);

	/* The control for this half: the same peer at the same placement,
	 * a counter ahead of the same held one, a TUC inside the
	 * timeframe. It is taken, and taking it is what clears the run. */
	before = after;
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL armed no further reception");
	raw_send_with_counter(ws + LISTEN_LEAD, tfc + 4u, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &after);
	zassert_true(after.beacons_rx > before.beacons_rx,
		     "FL declined the control frame too, so the rule under "
		     "test is not what spent the first one");
	zassert_true(after.rx_missed < before.rx_missed,
		     "FL did not clear its miss run on a reception it could "
		     "synchronize on, so the run above says nothing");

	rstx_bcast_stop(&fl);
}

/* The configuration defaults are the protocol's own - the timeframe,
 * the action slot, the scan slot equal to the timeframe, the resync
 * threshold, the Kconfig layout and mode - and the scan step is the
 * one field left for rstx_bcast_start to derive. The mode assertion
 * follows the arm this image was built with, so one source holds a
 * build either way; what it pins is what this FUNCTION writes, which
 * is what an application that does not override cfg.mode afterwards
 * transmits with. */
ZTEST(bcast, test_config_defaults)
{
	struct rstx_bcast_config c;

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	zassert_equal(c.role, RSTX_BCAST_ROLE_TS, "TS role");
	zassert_equal(c.timeframe_tu, 1024, "timeframe default");
	zassert_equal(c.action_slot_tu, 66, "action slot default");
	zassert_equal(c.scan_slot_tu, c.timeframe_tu, "scan slot default");
	/* The scan step is the one field this function must NOT fill: its
	 * value is derived from the stretch consecutive discovery windows
	 * of the Core the instance is started against leave uncovered,
	 * which the bound PHY's octet rate, its detection interval and its
	 * scheduling lead decide, so no constant serves every platform.
	 * Zero is how a caller asks rstx_bcast_start for the derived
	 * one. */
	zassert_equal(c.scan_step_tu, 0, "scan step must stay derived");
	zassert_equal(c.resync_threshold, 10, "resync threshold default");
	/* The flood layout is the protocol's own configuration, so the
	 * defaults come from Kconfig rather than from a caller. */
	zassert_equal(c.nslots, CONFIG_READYSTX_BCAST_NSLOTS,
		      "nslots default");
	zassert_equal(c.ntx, CONFIG_READYSTX_BCAST_NTX, "ntx default");
	zassert_true(c.nslots >= 1, "at least one slot");
	zassert_true((uint32_t)c.nslots * c.action_slot_tu <= c.timeframe_tu,
		     "default layout fits the timeframe");
	/* The flooding mode is the same kind of thing one level up: a
	 * runtime field whose DEFAULT the image fixes. Which arm this
	 * build selected is what the assertion follows, so the same
	 * source holds an image built either way - and so that nothing
	 * but the Kconfig choice can decide what an application which
	 * never touches cfg.mode transmits. */
#if defined(CONFIG_READYSTX_BCAST_ROF)
	zassert_equal(c.mode, RSTX_BCAST_ROF, "the image selected RoF");
#else
	zassert_equal(c.mode, RSTX_BCAST_GLOSSY, "Glossy is the default");
#endif
	/* The payload length is filled here and nowhere else: a start
	 * refuses its zero rather than defaulting it, so this function is
	 * where a caller gets a length that starts. The two callbacks are
	 * the application's and begin unset. */
	zassert_equal(c.payload_len, PAYLOAD_LEN, "payload length default");
	/* And the reserved interval, which is refused at zero too: the
	 * longest the field holds, so an application that never sets one
	 * runs inside a finite interval. */
	zassert_equal(c.duration_tu, UINT32_MAX, "reserved interval default");
	zassert_is_null(c.payload_cb, "payload source set by default");
	zassert_is_null(c.data_cb, "data indication set by default");

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_equal(c.role, RSTX_BCAST_ROLE_FOLLOWER, "follower role");
	/* The default scan slot is the timeframe: the reception that
	 * ends it advances TREF by the scan timeframe's duration, so
	 * the mirrored grid lines up only under equality. */
	zassert_equal(c.scan_slot_tu, c.timeframe_tu,
		      "scan slot equals the timeframe");
}

/* What a Configuration Service read answered, for the one attribute
 * this file reads back through the ordinary surface. */
struct off_caps {
	uint32_t tx_offset;
	bool seen;
};

static void off_sink(struct rstx_core *core,
		     const struct rstx_core_event *event, void *user_data)
{
	struct off_caps *caps = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END &&
	    event->config_get_end.command_status == RSTX_CORE_SUCCESS &&
	    event->config_get_end.attribute == RSTX_CORE_ATTR_TX_OFFSET) {
		caps->tx_offset = (uint32_t)event->config_get_end.value;
		caps->seen = true;
	}
}

struct tu_caps {
	uint32_t tu_size;
	bool seen;
};

static void tu_sink(struct rstx_core *core, const struct rstx_core_event *event,
		    void *user_data)
{
	struct tu_caps *caps = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END &&
	    event->config_get_end.command_status == RSTX_CORE_SUCCESS &&
	    event->config_get_end.attribute == RSTX_CORE_ATTR_TU_SIZE) {
		caps->tu_size = (uint32_t)event->config_get_end.value;
		caps->seen = true;
	}
}

/* One arm of the default-TU test below: start an unconfigured Core on a
 * binding declaring `declared_ratio` radio ticks per system tick, and
 * read back what the protocol wrote. */
static void tu_default_arm(uint32_t declared_ratio)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	struct tu_caps caps = { 0 };
	const struct rstx_ral_port *port;

	rstx_sim_config_default(&cfg);
	cfg.radio_ticks_per_system_tick = declared_ratio;
	rstx_sim_ether_init(&ether, &cfg);

	/* stack_up() with a sink of this test's own, since what is read
	 * back below arrives through it. */
	port = rstx_sim_node_init(&node_ts, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	zassert_ok(rstx_ral_init(&ts_ral, port, ral_cb, NULL), "ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, tu_sink,
				  &caps), "core init");
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "ral wakeup");

	/* The antecedent: nothing has written the attribute. */
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE));
	zassert_true(caps.seen, "the read was not answered");
	zassert_equal(caps.tu_size, 0u,
		      "coreTuSize was already %u, so this test says nothing "
		      "about what the protocol writes", caps.tu_size);

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1;
	c.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL), "TS start");
	advance_tfs(2);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx > 0u,
		     "the node never beaconed, so the grid it wrote never ran");
	rstx_bcast_stop(&ts);

	caps.seen = false;
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE));
	zassert_true(caps.seen, "the read was not answered");
	zassert_equal(caps.tu_size, 488u,
		      "the protocol put %u radio ticks in a TU against a port "
		      "declaring %u per system tick, where the value is the "
		      "network's 488 whatever the port declares",
		      caps.tu_size, declared_ratio);
}

/*
 * The one default that is not in the configuration struct.
 * `coreTuSize` has none of its own and must be written before the
 * first timeframe, so a protocol started against a Core nobody
 * configured has to choose the grid, and what this one chooses is the
 * whole radio ticks in one nominal tick of the reference clock the
 * platform keeps running with the radio off - 488, truncated from
 * 488.28125.
 *
 * What the assertion pins is that 488 is a CONSTANT and not a quantity
 * read off the port. The second arm is what says so: a binding
 * declaring half as many radio ticks per system tick gets the same TU,
 * so the value is the network's rather than the node's, which is the
 * rule - a node deriving its own would meet a peer that derived
 * another, and that buys a rate error between them. Asserting against
 * the platform's own ratio cannot tell the two apart, because the
 * shipped simulator declares exactly the constant.
 *
 * Read back after the instance is stopped, because the protocol holds
 * the Core event sink while it runs and the answer to a read is an
 * event: stopping hands the sink back to this test, which is the same
 * surface an application would use.
 */
ZTEST(bcast, test_an_unconfigured_tu_is_one_tick_of_the_reference_clock)
{
	tu_default_arm(488u);
	tu_default_arm(244u);
}

/*
 * What the once-per-timeframe Tref_Sync is FOR, and how much drift it is
 * allowed to absorb. Two nodes on a bench have oscillators that differ,
 * so a follower which anchors its grid once and never again walks out of
 * the guard the transmitter is aiming at; re-anchoring from every
 * reception is what holds it. The simulator's nodes normally share one
 * clock exactly, which makes a protocol that re-anchors
 * indistinguishable from one that does not - the per-node clock skew is
 * what puts the difference back.
 *
 * The rate is DERIVED and not chosen, because the tolerable rate is a
 * property of the protocol rather than of the platform. What bounds it
 * is the longest span the protocol runs OPEN-LOOP - between one anchor
 * and the next reception it has to hit - and the receive guard it has to
 * hit that reception inside. bcast has two such spans and the
 * configuration decides which one binds:
 *
 *   - a run of misses, over which the follower free-runs
 *     resync_threshold whole timeframes (open_loop_span says why the
 *     threshold and not one fewer);
 *   - the RoF blind tail, where a node that has its payload transmits
 *     through the rest of the frame without listening again.
 *
 * On the defaults the first is about fourteen times the second, so it is
 * the one these tests use. That ratio is not a law: shorten the resync
 * threshold or lengthen the frame and the tail takes over, which is why
 * the span is computed here rather than written down. Glossy and RoF
 * come out the same on these numbers only because bcast re-anchors once
 * per timeframe in both modes - a protocol that fell back on a timer
 * instead would have a longer open-loop span and a tighter bound.
 *
 * What the PHYs actually bring is inside this: 100 ppm of pairwise
 * free-running drift on Bluetooth LE and 80 on the O-QPSK PHY. The
 * margin over those is now two things rather than one - what the
 * floor affords over this span, and `coreSystemTimeAccuracy` itself,
 * which the oracle declares at the same 100 ppm the Bluetooth pair
 * brings. A deployment whose parts are worse than it declares is the
 * case neither term covers, and it is the attribute's own to state.
 * All of it is a different quantity from the specification's
 * PHY-dependent bound on one clock's CONVERSION error, which no
 * attribute serves (core-overview.md).
 */
#define RX_GUARD_TICKS ((uint64_t)CONFIG_READYSTX_CORE_RX_GUARD_TICKS)

/*
 * Parts per million at which `span` ticks of drift reach the window the
 * receiver opens. Two terms, and the second is why this is no longer a
 * ratio of the guard alone: the floor buys a rate inversely proportional
 * to the span, and the drift term adds the pairwise rate the receiver
 * DECLARES, which grows with the span and so contributes the same
 * number of ppm whatever the span is.
 */
static uint32_t drift_bound_ppm(uint64_t span_ticks)
{
	return (uint32_t)((RX_GUARD_TICKS * 1000000u) / span_ticks) +
	       (2u * cfg.system_time_accuracy_ppb) / 1000u;
}

/*
 * The span bcast runs open-loop: whichever of its two is longer.
 *
 * The free-run is resync_threshold whole timeframes and not one fewer.
 * The anchor is the last reception; the protocol then tolerates
 * threshold-1 misses, and the reception that has to succeed is in the
 * timeframe AFTER those - so the distance from the anchor to the
 * reception that must land inside the guard is the threshold itself.
 */
static uint64_t open_loop_span(const struct rstx_bcast_config *cfg)
{
	uint64_t free_run = (uint64_t)cfg->resync_threshold *
			    cfg->timeframe_tu * TU_TICKS;
	uint64_t rof_tail = (uint64_t)(cfg->nslots - 1u) *
			    cfg->action_slot_tu * TU_TICKS;

	return (free_run > rof_tail) ? free_run : rof_tail;
}

/*
 * The steady case: a follower drifting at the protocol's own bound
 * receives every timeframe, so it re-anchors every timeframe and never
 * spends the budget the bound is computed from.
 *
 * A drifting node is where the ORDER of the two calls becomes
 * observable, which is why the rule is tested here: the correction a
 * sync applies is the drift accumulated since the last anchor, and it
 * re-anchors what is queued while leaving the slot already handed to
 * the RAL where it was. Refining after the next slot is committed
 * therefore lets that slot keep a target computed from the reference
 * the sync is about to leave, once per timeframe, and the lock the
 * assertions below hold to is what goes.
 *
 * The divergence is asserted before the lock is: a skew that silently
 * did nothing would leave every protocol assertion below passing for
 * the wrong reason.
 */
ZTEST(bcast, test_a_drifting_follower_holds_lock_by_re_anchoring)
{
	const unsigned int tfs = 30u;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t diverged;
	uint32_t ppm;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	/* The subject is not the sleep (no_wake_alarm). */
	no_wake_alarm(&fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	ppm = drift_bound_ppm(open_loop_span(&fl_cfg));
	rstx_sim_node_set_clock_skew(&node_fl, (int32_t)ppm);

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	advance_tfs(tfs);

	/* The premise: the follower's counter really has left the ether's,
	 * by more than the guard the transmitter aims inside. */
	diverged = rstx_sim_node_counter_now(&node_fl) - rstx_sim_now(&ether);
	zassert_true(diverged > RX_GUARD_TICKS,
		     "follower counter diverged by only %llu ticks against a "
		     "%llu-tick guard, so the skew is not the thing under test",
		     (unsigned long long)diverged,
		     (unsigned long long)RX_GUARD_TICKS);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL lost the grid under a drifting clock");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.resyncs, 0, "FL resynced %u time(s) while drifting",
		      st.resyncs);
	zassert_equal(st.rx_missed_total, 0,
		      "FL missed %u timeframe(s) while drifting",
		      st.rx_missed_total);
	zassert_true(st.beacons_rx >= tfs - 2u,
		     "FL received %u of %u beacons while drifting",
		     st.beacons_rx, tfs);
}

/*
 * A drifting follower re-anchors TREF from the FIRST reception of a
 * timeframe and from that one alone. The configuration that can tell
 * that from re-anchoring on every reception is a node with a counter
 * rate of its own AND more than one reception per timeframe: with one
 * reception the two rules are the same rule, and without skew every
 * reception of a timeframe back-computes the reference the node
 * already holds, so the second anchor is the first.
 *
 * The layout gives the follower two receptions: a RoF timesync node
 * transmits in three consecutive slots, and a Glossy follower with a
 * budget of two transmits in slots 1 and 3, so it listens in slots 0
 * and 2 and hears the originator in both.
 */
ZTEST(bcast, test_a_drifting_follower_anchors_on_the_first_reception_only)
{
	const unsigned int tfs = 30u;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t diverged;
	uint32_t ppm;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	/* The subject is not the sleep (no_wake_alarm). */
	no_wake_alarm(&fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 3;
	ts_cfg.mode = RSTX_BCAST_ROF;
	fl_cfg.nslots = 4;
	fl_cfg.ntx = 2;

	ppm = drift_bound_ppm(open_loop_span(&fl_cfg));
	rstx_sim_node_set_clock_skew(&node_fl, (int32_t)ppm);

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	advance_tfs(tfs);

	/* The premise, as in the single-reception case: the follower's
	 * counter really has left the ether's, so the two anchors of one
	 * timeframe are different instants rather than the same one. */
	diverged = rstx_sim_node_counter_now(&node_fl) - rstx_sim_now(&ether);
	zassert_true(diverged > RX_GUARD_TICKS,
		     "follower counter diverged by only %llu ticks against a "
		     "%llu-tick guard, so the skew is not the thing under test",
		     (unsigned long long)diverged,
		     (unsigned long long)RX_GUARD_TICKS);

	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.flood_rx >= 2u * (tfs - 2u),
		     "FL took %u receptions over %u timeframes, so the "
		     "second reception this test turns on did not happen",
		     st.flood_rx, tfs);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL lost the grid under a drifting clock");
	zassert_equal(st.resyncs, 0, "FL resynced %u time(s) while drifting",
		      st.resyncs);
	zassert_equal(st.rx_missed_total, 0,
		      "FL missed %u timeframe(s) while drifting",
		      st.rx_missed_total);
	zassert_equal(st.stale_syncs, 0,
		      "FL recorded %u stale sync(s) while drifting",
		      st.stale_syncs);

	/* The rule's own assertion, and the only one here that
	 * discriminates it. A second synchronization of the same
	 * timeframe is ACCEPTED by Core - it carries the same origin and
	 * the same counter, so it is not stale - which is why none of the
	 * counters above moves when a later reception re-anchors. What
	 * does move is this one: the sync arm is the only site that
	 * increments it, so one per timeframe is the rule and two per
	 * timeframe is the rule broken, over a layout that gives the
	 * follower two receptions of every timeframe. */
	zassert_true(st.beacons_rx <= tfs,
		     "FL synchronized %u time(s) over %u timeframe(s), so a "
		     "reception after the first one of a timeframe issued a "
		     "second CORE_Tref_Sync_Command",
		     st.beacons_rx, tfs);
}

/*
 * The case that BINDS the bound, which the steady one above never
 * reaches: the follower drifts and then hears nothing for a run of
 * timeframes just short of resync_threshold. It spends the whole budget
 * open-loop, and the promise is that the reception which ends the run
 * still lands inside the guard - so it re-anchors and carries on rather
 * than giving up and rescanning.
 *
 * Run at HALF the bound rather than at it. The bound is where the
 * protocol stops working, not where it works: at the defaults the drift
 * over the threshold is 799.5 ticks against an 800-tick guard, so a test
 * sitting on it would be asserting a half-tick. The companion test below
 * takes the other side, which is what makes this a bound rather than a
 * rate that happens to pass.
 */
ZTEST(bcast, test_a_drifting_follower_recovers_across_a_missed_run)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	unsigned int blind;
	uint32_t ppm;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	ppm = drift_bound_ppm(open_loop_span(&fl_cfg)) / 2u;
	rstx_sim_node_set_clock_skew(&node_fl, (int32_t)ppm);
	blind = fl_cfg.resync_threshold - 1u;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	advance_tfs(4);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL never locked");

	/* Deaf for the whole budget, one timeframe short of giving up. */
	rstx_sim_node_set_drop_rx(&node_fl, true);
	advance_tfs(blind);
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.rx_missed, blind,
		      "FL missed %u timeframe(s), expected %u",
		      st.rx_missed, blind);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL gave up before the threshold");

	/* The reception that ends the run has to land inside the guard,
	 * having drifted the whole budget since the last anchor. */
	rstx_sim_node_set_drop_rx(&node_fl, false);
	advance_tfs(3);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.resyncs, 0,
		      "FL rescanned rather than catching the beacon that "
		      "ended a %u-timeframe blind run at %u ppm",
		      blind, ppm);
	zassert_equal(st.rx_missed, 0,
		      "FL still missing %u timeframe(s) after the run",
		      st.rx_missed);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL not synced after the run");
}

/*
 * The other side of the same bound, which is what makes it one. Twice
 * the tolerable rate over the same blind run puts the reception that
 * should end it outside the guard, so the follower misses that one too,
 * reaches resync_threshold and rescans.
 *
 * The pair is the point: neither test alone says anything about the
 * bound, because a rate that works and a rate that does not are only
 * evidence together. A guard, a threshold or a timeframe changed on one
 * side of the derivation moves both.
 */
ZTEST(bcast, test_drift_past_the_bound_ends_a_missed_run_in_a_rescan)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	unsigned int blind;
	uint32_t ppm;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	ppm = drift_bound_ppm(open_loop_span(&fl_cfg)) * 2u;
	rstx_sim_node_set_clock_skew(&node_fl, (int32_t)ppm);
	blind = fl_cfg.resync_threshold - 1u;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	advance_tfs(4);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL never locked");

	rstx_sim_node_set_drop_rx(&node_fl, true);
	advance_tfs(blind);
	rstx_sim_node_set_drop_rx(&node_fl, false);
	advance_tfs(3);

	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.resyncs >= 1u,
		     "FL caught the beacon ending a %u-timeframe blind run at "
		     "%u ppm, which is past the bound the guard sets",
		     blind, ppm);
}

/* Lock, sync loss and re-lock, on the degenerate one-slot layout: a bare
 * beacon per timeframe, so a dropped reception is a missed timeframe
 * with nothing else in it. The follower's blind run reaches
 * resync_threshold, it rescans and relocks, and the source beacons on
 * through it, counting no misses of its own. */
ZTEST(bcast, test_two_node_sync_loss_relock)
{
	const struct rstx_ral_port *ts_port;
	const struct rstx_ral_port *fl_port;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint32_t rx_before_drop;
	unsigned int recs_before_drop;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	ts_port = rstx_sim_node_init(&node_ts, &ether);
	fl_port = rstx_sim_node_init(&node_fl, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	rstx_sim_core_port_init(&fl_core_port, &ether);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	zassert_ok(rstx_ral_init(&ts_ral, ts_port, ral_cb, NULL),
		   "TS ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
				  NULL), "TS core init");
	zassert_ok(rstx_ral_init(&fl_ral, fl_port, ral_cb, NULL),
		   "FL ral init");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
				  NULL), "FL core init");

	/* The RALs are woken here, before the protocol issues its first
	 * schedule command. */
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "TS ral wakeup");
	zassert_ok(rstx_ral_state_wakeup(&fl_ral), "FL ral wakeup");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	/* Follower first: its scan RX is armed before the first beacon. */
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL scanning after start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS running after start");

	/* Phase 1: lock and steady reception. */
	advance_tfs(PHASE1_TFS);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL synced");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 3, "FL received %u beacons",
		     st.beacons_rx);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
	zassert_equal(st.rx_missed, 0, "FL misses %u", st.rx_missed);
	zassert_true(fl_probe.rx_records >= 3, "FL rx callbacks %u",
		     fl_probe.rx_records);
	zassert_equal(fl_probe.rx_records, st.beacons_rx,
		      "one callback per reception");
	for (unsigned int i = 1; i < fl_probe.rx_records; i++) {
		zassert_equal(fl_probe.counters[i],
			      fl_probe.counters[i - 1] + 1,
			      "counter %u not consecutive", i);
	}

	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 6, "TS sent %u beacons", st.beacons_tx);
	zassert_equal(ts_probe.enter_running, 1, "TS entered RUNNING once");

	/* Phase 2: sync loss. Frames become invisible to the follower;
	 * consecutive misses must push it back to SCANNING. */
	rstx_bcast_stats_get(&fl, &st);
	rx_before_drop = st.beacons_rx;
	recs_before_drop = fl_probe.rx_records;
	rstx_sim_node_set_drop_rx(&node_fl, true);

	advance_tfs(PHASE2_TFS);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL rescanning after drop");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.resyncs, 1, "FL resyncs %u", st.resyncs);
	zassert_equal(st.beacons_rx, rx_before_drop,
		      "FL received during drop");
	zassert_equal(st.rx_missed, fl_cfg.resync_threshold,
		      "FL consecutive misses %u", st.rx_missed);
	zassert_true(st.rx_missed_total >= fl_cfg.resync_threshold,
		     "FL total misses %u", st.rx_missed_total);

	/* Phase 3: re-lock. The pending scan RX catches the first beacon
	 * after the drop is lifted. */
	rstx_sim_node_set_drop_rx(&node_fl, false);

	advance_tfs(PHASE3_TFS);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL re-locked");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= rx_before_drop + 2,
		     "FL received %u beacons after re-lock", st.beacons_rx);
	zassert_equal(st.resyncs, 1, "FL resyncs after re-lock %u",
		      st.resyncs);
	zassert_equal(st.rx_missed, 0, "FL misses after re-lock %u",
		      st.rx_missed);
	zassert_equal(fl_probe.enter_synced, 2, "FL synced twice");
	zassert_equal(fl_probe.enter_scanning, 2, "FL scanned twice");

	/* The first counter after re-lock skips at least the dropped
	 * beacons (threshold misses plus the scanning gap)... */
	zassert_true(fl_probe.counters[recs_before_drop] >=
		     fl_probe.counters[recs_before_drop - 1] +
		     fl_cfg.resync_threshold + 1,
		     "counter gap across the drop");
	/* ...and the stream is consecutive again afterwards. */
	for (unsigned int i = recs_before_drop + 1;
	     i < fl_probe.rx_records && i < ARRAY_SIZE(fl_probe.counters);
	     i++) {
		zassert_equal(fl_probe.counters[i],
			      fl_probe.counters[i - 1] + 1,
			      "post-relock counter %u not consecutive", i);
	}

	/* The TS never left RUNNING and kept the grid alive throughout. */
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >=
		     PHASE1_TFS + PHASE2_TFS + PHASE3_TFS - 2,
		     "TS sent %u beacons total", st.beacons_tx);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS still running");
}

/*
 * An originator that restarts numbers its timeframes from zero again, so
 * every beacon it sends carries a counter behind the one a still-synced
 * follower last took. The protocol declines no reception for the counter
 * it carries, and without protection the follower's Core refuses none,
 * so the follower takes the restarted network's numbering from its first
 * beacon: nothing is declined, the follower never returns to scanning,
 * and the counter it reports is the restarted one. The restart is
 * instantaneous, so the follower never stops hearing the originator.
 */
ZTEST(bcast, test_two_node_originator_restart_rejoins)
{
	const struct rstx_ral_port *ts_port;
	const struct rstx_ral_port *fl_port;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t counter_before;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	ts_port = rstx_sim_node_init(&node_ts, &ether);
	fl_port = rstx_sim_node_init(&node_fl, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	rstx_sim_core_port_init(&fl_core_port, &ether);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	zassert_ok(rstx_ral_init(&ts_ral, ts_port, ral_cb, NULL),
		   "TS ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
			     NULL), "TS core init");
	zassert_ok(rstx_ral_init(&fl_ral, fl_port, ral_cb, NULL),
		   "FL ral init");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
			     NULL), "FL core init");
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "TS ral wakeup");
	zassert_ok(rstx_ral_state_wakeup(&fl_ral), "FL ral wakeup");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	/* Long enough that the restarted originator's own counter cannot
	 * climb back past it within the run below, which is what makes the
	 * final comparison mean something. */
	advance_tfs(40u);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL synced before the restart");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.stale_syncs, 0, "FL stale syncs before the restart");
	counter_before = st.last_counter;
	zassert_true(counter_before >= 30u, "FL counter %llu before the restart",
		     (unsigned long long)counter_before);

	/* Restart the originator with no time elapsing, so the follower
	 * hears it again in its very next slot and never misses one. */
	rstx_bcast_stop(&ts);
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
			     NULL), "TS core re-init");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS restart");
	advance_tfs(5u);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL is not on the restarted network's grid");
	zassert_equal(st.stale_syncs, 0u,
		      "FL declined %u reception(s) of the restarted network",
		      st.stale_syncs);
	zassert_equal(st.resyncs, 0u,
		      "FL went back to scanning to take the restarted "
		      "network's numbering");
	zassert_true(st.last_counter < 8u,
		     "FL reports counter %llu, not the restarted network's "
		     "(it held %llu)", (unsigned long long)st.last_counter,
		     (unsigned long long)counter_before);
}

/*
 * A flood addresses no destination, so it carries no PAN at all -
 * the PAN is on air only beside a destination - and the membership
 * rule, which reads the destination PAN, does not reach it. A
 * deployment that announces a source puts that address on air and
 * nothing that names a network: the timesync node's beacon is the
 * addressed header with a SHORT source and no PAN field, and a
 * follower configured with another `corePanId` joins from it. This
 * is the residual the header format leaves; under protection what
 * separates two networks is their keys.
 */
ZTEST(bcast, test_a_flood_names_no_network)
{
	const struct rstx_ral_port *ts_port;
	const struct rstx_ral_port *fl_port;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	const uint8_t *air = NULL;
	uint16_t len;
	uint16_t fc;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	ts_port = rstx_sim_node_init(&node_ts, &ether);
	fl_port = rstx_sim_node_init(&node_fl, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	rstx_sim_core_port_init(&fl_core_port, &ether);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	zassert_ok(rstx_ral_init(&ts_ral, ts_port, ral_cb, NULL),
		   "TS ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
				  NULL), "TS core init");
	zassert_ok(rstx_ral_init(&fl_ral, fl_port, ral_cb, NULL),
		   "FL ral init");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
				  NULL), "FL core init");
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "TS ral wakeup");
	zassert_ok(rstx_ral_state_wakeup(&fl_ral), "FL ral wakeup");

	/* Two networks by configuration, and the originator announces its
	 * short address through the protocol config. */
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_PAN_ID,
					0x5678), "TS pan");
	zassert_ok(rstx_core_config_set(&ts_core,
					RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0001), "TS addr");
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_PAN_ID,
					0x1234), "FL pan");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(PHASE1_TFS);

	/* The beacon on air: the source address and no PAN field, and,
	 * unprotected, no `Aux Sec` behind the time fields. */
	len = rstx_sim_node_last_air(&node_ts, &air, NULL);
	zassert_equal(len, RSTX_CORE_HDR_SIZE_ADDRESSED -
			   RSTX_CORE_HDR_AUX_SEC_LEN + FRAME_PAYLOAD,
		      "the beacon is %u octets on air", len);
	fc = (uint16_t)air[0] | (uint16_t)((uint16_t)air[1] << 8);
	/* RSTX_CORE_HDR_FC_ADDRESSED less Security Enabled and Aux Sec
	 * Present: the same SHORT source and time fields, unprotected. */
	zassert_equal(fc, (uint16_t)(RSTX_CORE_HDR_FC_ADDRESSED & ~0x0088u),
		      "the beacon's Frame Control field is 0x%04x", fc);
	zassert_equal((uint16_t)air[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] |
		      (uint16_t)((uint16_t)air[RSTX_CORE_HDR_ADDRESSED_SRC_OFF +
					       1] << 8),
		      0x0001u, "the beacon does not announce the source");

	/* And a follower of another network joins from it. */
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not join from a frame that names no network");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 3, "FL received %u beacons",
		     st.beacons_rx);
	rstx_bcast_stop(&fl);
	rstx_bcast_stop(&ts);
}

/*
 * Flood relay, three nodes: TS + two flood followers, each relaying in
 * the action after the beacon it heard, one action slot after the
 * beacon's PTA on the shared grid. After both followers lock, every
 * timeframe carries the beacon, two concurrent retransmissions in the
 * flood slot, and the echo at the TS (the ether delivers the first
 * dispatched of the two overlapping transmissions to the TS; the second
 * finds the TS already locked to a frame and is dropped, which is the
 * accepted sim collision model). The TS's budget is two so that it
 * listens in the flood slot: its beacon spends one unit, and a node
 * whose budget is spent listens no further. The two relays' PTAs are
 * read tick-equal as well; with two identical followers that equality
 * follows from the placement and is not a check of its own.
 */
ZTEST(bcast, test_flood_three_node_concurrent_relay)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint32_t fl_relays0, f2_relays0, ts_echoes0;
	unsigned int guard;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&f2_probe, 0, sizeof(f2_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;

	/* Followers first: their scan RX is armed before the first
	 * beacon; both lock on the same beacon. */
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &fl_cfg, probe_cb,
				    &f2_probe), "F2 start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	for (guard = 0; guard < 6; guard++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED &&
		    rstx_bcast_state_get(&f2) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	zassert_equal(rstx_bcast_state_get(&f2), RSTX_BCAST_STATE_SYNCED,
		      "F2 locked");

	rstx_bcast_stats_get(&fl, &st);
	fl_relays0 = st.relays_tx;
	rstx_bcast_stats_get(&f2, &st);
	f2_relays0 = st.relays_tx;
	rstx_bcast_stats_get(&ts, &st);
	ts_echoes0 = st.echoes_rx;

	advance_tfs(4);

	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.relays_tx >= fl_relays0 + 3,
		     "FL relayed %u times in 4 timeframes",
		     st.relays_tx - fl_relays0);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
	rstx_bcast_stats_get(&f2, &st);
	zassert_true(st.relays_tx >= f2_relays0 + 3,
		     "F2 relayed %u times in 4 timeframes",
		     st.relays_tx - f2_relays0);
	zassert_equal(st.resyncs, 0, "F2 resyncs %u", st.resyncs);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.echoes_rx >= ts_echoes0 + 3,
		     "TS heard %u echoes in 4 timeframes",
		     st.echoes_rx - ts_echoes0);

	/* Concurrent transmission: both followers relayed the same last
	 * beacon, and their scheduled PTAs coincide tick-exactly. */
	zassert_true(node_fl.last_tx_pta != 0, "FL armed a relay");
	zassert_equal(node_fl.last_tx_pta, node_f2.last_tx_pta,
		      "relay PTAs differ: %llu vs %llu",
		      (unsigned long long)node_fl.last_tx_pta,
		      (unsigned long long)node_f2.last_tx_pta);
	/* ...and land exactly one action slot after a TS beacon PTA on
	 * the shared grid (the TS beacon pipeline may already have armed
	 * a later beacon, hence the modulo). */
	zassert_equal((node_ts.last_tx_pta + SLOT_TICKS -
		       node_fl.last_tx_pta) % TF_TICKS, 0,
		      "relay PTA off the flood slot boundary");
}

/*
 * A follower whose beacon reception fails keeps its flood slot
 * silent -- no relay TX, no echo at the TS, that frame -- and both
 * nodes keep tracking on their grids afterwards (the miss path fills
 * the timeframe with one skip covering the flood slot and the
 * remainder). The barren timeframe raises three counters from the one
 * decision, and the two `rstx_bcast_stats_get` exposes are read apart
 * here: at one miss both stand at one, and once reception resumes the
 * run is back at zero with the total still at one. The third is the
 * internal run `resync_threshold` reads, which the sync-loss rule
 * owns.
 */
ZTEST(bcast, test_flood_missed_beacon_keeps_flood_slot_silent)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint32_t relays0, echoes0, rx0;
	unsigned int guard;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	/* Two, so the TS listens for the echo in slot 1: its beacon
	 * spends one unit, and a node whose budget is spent listens no
	 * further. */
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	for (guard = 0; guard < 6; guard++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	/* Move to a quiet point of the timeframe: just past a fresh
	 * reception, then past its relay TX end and echo delivery
	 * (both conclude ~ SLOT_TICKS + frame air time after the beacon
	 * RX end), so no relay or echo is in flight at the snapshot. */
	zassert_true(advance_until_rx(&fl, 1200, 500), "no reception");
	rstx_sim_advance(&ether, 40000);

	rstx_bcast_stats_get(&fl, &st);
	relays0 = st.relays_tx;
	rx0 = st.beacons_rx;
	zassert_equal(st.rx_missed, 0, "FL misses before drop");
	rstx_bcast_stats_get(&ts, &st);
	echoes0 = st.echoes_rx;

	/* Exactly the next beacon becomes invisible to the follower. */
	rstx_sim_node_set_drop_rx(&node_fl, true);
	advance_tfs(1);
	rstx_sim_node_set_drop_rx(&node_fl, false);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.beacons_rx, rx0, "FL received during drop");
	zassert_equal(st.relays_tx, relays0, "FL relayed during drop");
	zassert_equal(st.rx_missed, 1, "FL misses %u", st.rx_missed);
	zassert_equal(st.rx_missed_total, 1, "FL total misses %u",
		      st.rx_missed_total);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL still synced after one miss");
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.echoes_rx, echoes0, "TS heard an echo during drop");

	/* Both nodes track on: reception, relaying and echoes resume on
	 * the unchanged grids. */
	advance_tfs(3);

	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= rx0 + 2, "FL resumed receiving");
	zassert_true(st.relays_tx >= relays0 + 2, "FL resumed relaying");
	zassert_equal(st.rx_missed, 0, "FL misses after recovery");
	/* The two counters part company here, which is the whole point of
	 * having both: the consecutive one is back to zero because a
	 * reception cleared it, and every notification a console can print
	 * is emitted from exactly such a reception. Only the cumulative
	 * one still knows a timeframe was lost. */
	zassert_equal(st.rx_missed_total, 1, "FL total misses after recovery %u",
		      st.rx_missed_total);
	zassert_equal(st.resyncs, 0, "FL resyncs after recovery");
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.echoes_rx >= echoes0 + 2, "TS echoes resumed");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS still running");
}

/* Lock helper for the flood tests: advance whole timeframes until every
 * given follower reports SYNCED (bounded, asserted by the caller). */
static void flood_lock_two(struct rstx_bcast *a, struct rstx_bcast *b)
{
	for (unsigned int guard = 0; guard < 6; guard++) {
		if (rstx_bcast_state_get(a) == RSTX_BCAST_STATE_SYNCED &&
		    (b == NULL ||
		     rstx_bcast_state_get(b) == RSTX_BCAST_STATE_SYNCED)) {
			break;
		}
		advance_tfs(1);
	}
}

/*
 * Glossy multi-slot flood, three nodes, nslots 6 / ntx 2. Every relay
 * here answers the action that just concluded in a reception and
 * nothing else - the source relays in slot 2 only after hearing the
 * slot-1 echo of its own beacon, and both followers arm their slot-1
 * relay from the beacon one action behind it. After both followers
 * lock, every timeframe runs the one-hop receive-then-transmit
 * alternation -- TS transmits slots 0 (beacon) and 2 (relay of its
 * own beacon), both followers relay CONCURRENTLY in slots 1 and 3,
 * and nobody listens in slots 4 and 5, every budget being spent - the
 * TS's at slot 2, so it hears the slot-1 echo and not the slot-3 one.
 * Counter deltas are measured over exactly one timeframe by anchoring
 * the window at two consecutive slot-0 receptions; the follower relay
 * PTAs must be IDENTICAL to the tick (same Tref_Sync arithmetic off
 * the same reception) and sit exactly one action slot after the TS
 * transmission they answer.
 */
ZTEST(bcast, test_glossy_three_node_alternation)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats fl0, f20, ts0, st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&f2_probe, 0, sizeof(f2_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 6;
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 6;
	fl_cfg.ntx = 2;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &fl_cfg, probe_cb,
				    &f2_probe), "F2 start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	flood_lock_two(&fl, &f2);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	zassert_equal(rstx_bcast_state_get(&f2), RSTX_BCAST_STATE_SYNCED,
		      "F2 locked");

	/* Settle one full flood timeframe, then anchor the measurement
	 * window just past a slot-0 beacon reception. */
	advance_tfs(1);
	zassert_true(advance_until_rx(&fl, 1200, 500), "no beacon");

	rstx_bcast_stats_get(&fl, &fl0);
	rstx_bcast_stats_get(&f2, &f20);
	rstx_bcast_stats_get(&ts, &ts0);

	/* Both followers armed their slot-1 relay from this beacon:
	 * tick-equal PTAs, one action slot after the TS beacon PTA. */
	zassert_true(node_fl.last_tx_pta != 0, "FL armed a relay");
	zassert_equal(node_fl.last_tx_pta, node_f2.last_tx_pta,
		      "relay PTAs differ: %llu vs %llu",
		      (unsigned long long)node_fl.last_tx_pta,
		      (unsigned long long)node_f2.last_tx_pta);
	zassert_equal(node_fl.last_tx_pta, node_ts.last_tx_pta + SLOT_TICKS,
		      "relay PTA not one slot after the beacon");

	advance_tfs(1);

	/* Per-node TX budget: exactly ntx transmissions per
	 * timeframe (followers: two relays; TS: beacon plus relay). */
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.relays_tx - fl0.relays_tx, 2, "FL relays/frame %u",
		      st.relays_tx - fl0.relays_tx);
	zassert_equal(st.beacons_rx - fl0.beacons_rx, 1, "FL beacons/frame");
	zassert_equal(st.flood_rx - fl0.flood_rx, 2, "FL flood rx/frame %u",
		      st.flood_rx - fl0.flood_rx);
	zassert_equal(st.first_rx_slot, 0, "FL frs %u", st.first_rx_slot);
	zassert_equal(st.rx_missed, 0, "FL misses");
	zassert_equal(st.resyncs, 0, "FL resyncs");
	rstx_bcast_stats_get(&f2, &st);
	zassert_equal(st.relays_tx - f20.relays_tx, 2, "F2 relays/frame %u",
		      st.relays_tx - f20.relays_tx);
	zassert_equal(st.flood_rx - f20.flood_rx, 2, "F2 flood rx/frame");
	zassert_equal(st.first_rx_slot, 0, "F2 frs %u", st.first_rx_slot);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx - ts0.beacons_tx, 1, "TS beacons/frame");
	zassert_equal(st.relays_tx - ts0.relays_tx, 1, "TS relays/frame %u",
		      st.relays_tx - ts0.relays_tx);
	zassert_equal(st.echoes_rx - ts0.echoes_rx, 1, "TS echoes/frame %u",
		      st.echoes_rx - ts0.echoes_rx);
	zassert_equal(st.flood_rx - ts0.flood_rx, 1, "TS flood rx/frame");

	/* Same odd-slot concurrency one frame later. */
	zassert_equal(node_fl.last_tx_pta, node_f2.last_tx_pta,
		      "relay PTAs differ after one frame");
	zassert_equal(node_fl.last_tx_pta, node_ts.last_tx_pta + SLOT_TICKS,
		      "relay PTA off the slot grid after one frame");

	/* The TS's first reception of the running frame is the slot-1
	 * echo (advance past its conclusion, and not past the slot-2 relay
	 * that spends the TS's budget, after which it opens the next frame
	 * and its record with it). */
	rstx_sim_advance(&ether, 3 * SLOT_TICKS / 2);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.first_rx_slot, 1, "TS frs %u", st.first_rx_slot);
}

/*
 * The 12/6 comparison configuration: 12 slots of 66 TU fill 792 of
 * the 1024 TU timeframe. On the one-hop bench every slot is
 * busy -- TS on the six even slots, followers concurrently on the six
 * odd slots -- and the budgets exactly match the slot count. The TS
 * spends its sixth transmission in slot 10 and listens no further, so
 * it hears five of the followers' six relays per timeframe.
 * Multi-frame stability: four measured timeframes with exact counter
 * advances, zero misses, zero resyncs, and the schedule never wedges
 * (beacons keep concluding afterwards).
 */
ZTEST(bcast, test_glossy_12_6_multiframe_stable)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats fl0, f20, ts0, st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&f2_probe, 0, sizeof(f2_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 12;
	ts_cfg.ntx = 6;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 12;
	fl_cfg.ntx = 6;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &fl_cfg, probe_cb,
				    &f2_probe), "F2 start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	flood_lock_two(&fl, &f2);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	zassert_equal(rstx_bcast_state_get(&f2), RSTX_BCAST_STATE_SYNCED,
		      "F2 locked");

	advance_tfs(1);
	zassert_true(advance_until_rx(&fl, 1200, 500), "no beacon");
	rstx_bcast_stats_get(&fl, &fl0);
	rstx_bcast_stats_get(&f2, &f20);
	rstx_bcast_stats_get(&ts, &ts0);

	advance_tfs(4);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.relays_tx - fl0.relays_tx, 24,
		      "FL relays over 4 frames: %u",
		      st.relays_tx - fl0.relays_tx);
	zassert_equal(st.beacons_rx - fl0.beacons_rx, 4, "FL beacons");
	zassert_equal(st.flood_rx - fl0.flood_rx, 24, "FL flood rx %u",
		      st.flood_rx - fl0.flood_rx);
	zassert_equal(st.first_rx_slot, 0, "FL frs %u", st.first_rx_slot);
	zassert_equal(st.rx_missed, 0, "FL misses %u", st.rx_missed);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
	rstx_bcast_stats_get(&f2, &st);
	zassert_equal(st.relays_tx - f20.relays_tx, 24, "F2 relays %u",
		      st.relays_tx - f20.relays_tx);
	zassert_equal(st.rx_missed, 0, "F2 misses %u", st.rx_missed);
	zassert_equal(st.resyncs, 0, "F2 resyncs %u", st.resyncs);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx - ts0.beacons_tx, 4, "TS beacons %u",
		      st.beacons_tx - ts0.beacons_tx);
	zassert_equal(st.relays_tx - ts0.relays_tx, 20, "TS relays %u",
		      st.relays_tx - ts0.relays_tx);
	zassert_equal(st.echoes_rx - ts0.echoes_rx, 20, "TS echoes %u",
		      st.echoes_rx - ts0.echoes_rx);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL still synced");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS still running");

	/* No schedule wedge: the grid keeps producing beacons. */
	advance_tfs(1);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx - ts0.beacons_tx, 5, "TS wedged");
}

/*
 * The budget cap (nslots 4, ntx 1): the TS spends its whole budget on the
 * slot-0 beacon, the follower on its slot-1 relay, and neither listens
 * again: a node whose budget is spent schedules nothing more in the
 * timeframe, under Glossy as under Robust Flooding. Verified by exact
 * per-frame counters - the TS hears no echo - and by both nodes' per-slot
 * records of one timeframe: every slot after a node's transmission reads
 * IDLE, which is what a skip records, and not LISTEN.
 */
ZTEST(bcast, test_glossy_budget_cap_single_tx)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats fl0, ts0, st;
	const struct rstx_bcast_frame *f;
	unsigned int fl_n, ts_n;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));
	memset(&ts_frames, 0, sizeof(ts_frames));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 4;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
	rstx_bcast_frame_cb_set(&ts, frame_cb, &ts_frames);

	flood_lock_two(&fl, NULL);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	advance_tfs(1);
	zassert_true(advance_until_rx(&fl, 1200, 500), "no beacon");
	rstx_bcast_stats_get(&fl, &fl0);
	rstx_bcast_stats_get(&ts, &ts0);
	fl_n = fl_frames.count;
	ts_n = ts_frames.count;

	advance_tfs(1);

	/* Exactly one transmission per node per timeframe, and nothing
	 * heard after it. */
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.relays_tx - fl0.relays_tx, 1, "FL relays/frame %u",
		      st.relays_tx - fl0.relays_tx);
	zassert_equal(st.beacons_rx - fl0.beacons_rx, 1, "FL beacons/frame");
	zassert_equal(st.flood_rx - fl0.flood_rx, 1, "FL flood rx/frame %u",
		      st.flood_rx - fl0.flood_rx);
	zassert_equal(st.rx_missed, 0, "FL misses");
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx - ts0.beacons_tx, 1, "TS beacons/frame");
	zassert_equal(st.relays_tx - ts0.relays_tx, 0, "TS relayed %u",
		      st.relays_tx - ts0.relays_tx);
	zassert_equal(st.echoes_rx - ts0.echoes_rx, 0,
		      "TS heard %u echo(es) after its budget was spent",
		      st.echoes_rx - ts0.echoes_rx);
	zassert_equal(st.flood_rx - ts0.flood_rx, 0, "TS flood rx/frame %u",
		      st.flood_rx - ts0.flood_rx);

	/* The records of the timeframe the snapshot fell in: the slots
	 * after each node's transmission are the one skip that closes the
	 * timeframe, not receptions. */
	zassert_true(fl_frames.count > fl_n && ts_frames.count > ts_n,
		     "no timeframe closed since the snapshot");
	f = &fl_frames.frames[fl_n];
	zassert_equal(f->outcome[0], RSTX_BCAST_SLOT_RX_SYNC, "FL slot 0 %u",
		      f->outcome[0]);
	zassert_equal(f->outcome[1], RSTX_BCAST_SLOT_TX, "FL slot 1 %u",
		      f->outcome[1]);
	for (unsigned int k = 2u; k < 4u; k++) {
		zassert_equal(f->outcome[k], RSTX_BCAST_SLOT_IDLE,
			      "FL slot %u is %u after its budget was spent",
			      k, f->outcome[k]);
	}
	f = &ts_frames.frames[ts_n];
	zassert_equal(f->outcome[0], RSTX_BCAST_SLOT_TX, "TS slot 0 %u",
		      f->outcome[0]);
	for (unsigned int k = 1u; k < 4u; k++) {
		zassert_equal(f->outcome[k], RSTX_BCAST_SLOT_IDLE,
			      "TS slot %u is %u after its budget was spent",
			      k, f->outcome[k]);
	}

	/* The grid carries on across frames. */
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= fl0.beacons_rx + 3, "FL kept receiving");
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
}

/*
 * The per-timeframe record (rstx_bcast_frame_cb_set) describes what
 * each slot of each timeframe was spent on. The aggregate counters
 * cannot: they say a node received, never WHERE in the timeframe, and
 * they say nothing at all about a timeframe in which nothing arrived,
 * because no other callback fires for one.
 *
 * Checked against a two-node 6/2 flood: the follower's steady frames
 * carry RX_SYNC in slot 0 and TX in slot 1 (receive-then-transmit),
 * every frame is reported exactly once and in order, and a beacon
 * dropped for exactly one timeframe turns that frame's slot 0 into
 * LISTEN while the record keeps coming.
 */
ZTEST(bcast, test_frame_record_describes_each_slot)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	unsigned int synced_frames, listened;
	uint32_t drop_index;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 6;
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 6;
	fl_cfg.ntx = 2;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	/* After start, which zeroes the instance. */
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);

	for (unsigned int i = 0; i < 12u; i++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	advance_tfs(4);

	zassert_true(fl_frames.count >= 4, "frames recorded %u",
		     fl_frames.count);
	/* Reported once each and in order: the record's own index is what
	 * a decoder orders a stored console by. */
	for (unsigned int i = 0; i < fl_frames.count; i++) {
		zassert_equal(fl_frames.frames[i].index, i,
			      "frame %u carries index %u", i,
			      fl_frames.frames[i].index);
	}
	/* Scanning frames describe the one whole-timeframe window, not the
	 * flood layout, and say whether it caught anything. */
	zassert_equal(fl_frames.frames[0].nslots, 1, "scan frame width");
	zassert_true(fl_frames.frames[0].outcome[0] == RSTX_BCAST_SLOT_SCAN ||
		     fl_frames.frames[0].outcome[0] ==
		     RSTX_BCAST_SLOT_SCAN_SYNC, "scan frame outcome %u",
		     fl_frames.frames[0].outcome[0]);

	synced_frames = 0u;
	for (unsigned int i = 0; i < fl_frames.count; i++) {
		const struct rstx_bcast_frame *f = &fl_frames.frames[i];

		if (f->state != RSTX_BCAST_STATE_SYNCED) {
			continue;
		}
		synced_frames++;
		zassert_equal(f->nslots, 6, "flood frame width %u", f->nslots);
		zassert_equal(f->outcome[0], RSTX_BCAST_SLOT_RX_SYNC,
			      "frame %u slot 0 outcome %u", i, f->outcome[0]);
		zassert_equal(f->outcome[1], RSTX_BCAST_SLOT_TX,
			      "frame %u slot 1 outcome %u", i, f->outcome[1]);
	}
	zassert_true(synced_frames >= 3, "synced frames %u", synced_frames);

	/* Exactly one beacon becomes invisible: that timeframe must still
	 * be reported, and must say it listened rather than received. */
	drop_index = fl_frames.count;
	rstx_sim_node_set_drop_rx(&node_fl, true);
	advance_tfs(1);
	rstx_sim_node_set_drop_rx(&node_fl, false);
	advance_tfs(2);

	zassert_true(fl_frames.count > drop_index + 1,
		     "no record after the drop (%u)", fl_frames.count);
	listened = 0u;
	for (unsigned int i = drop_index; i < fl_frames.count; i++) {
		if (fl_frames.frames[i].outcome[0] ==
		    RSTX_BCAST_SLOT_LISTEN) {
			listened++;
		}
	}
	zassert_equal(listened, 1, "timeframes reported as listened %u",
		      listened);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL still synced after one miss");
}

/*
 * Run one mode to a synchronized frame and hand back that frame's
 * per-slot record, so the two modes can be read side by side from the
 * same layout and the same pair of nodes.
 */
static unsigned int run_mode(enum rstx_bcast_mode mode, uint8_t fl_ntx,
			     uint8_t *out)
{
	struct rstx_bcast_config ts_cfg, fl_cfg;
	unsigned int found = 0u;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 8;
	ts_cfg.ntx = 4;
	ts_cfg.mode = mode;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 8;
	fl_cfg.ntx = fl_ntx;
	fl_cfg.mode = mode;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);

	for (unsigned int i = 0; i < 12u; i++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	advance_tfs(4);

	/* The first fully synchronized frame is the one to read. */
	for (unsigned int i = 0; i < fl_frames.count; i++) {
		if (fl_frames.frames[i].state == RSTX_BCAST_STATE_SYNCED &&
		    fl_frames.frames[i].outcome[0] ==
		    RSTX_BCAST_SLOT_RX_SYNC) {
			memcpy(out, fl_frames.frames[i].outcome, 8);
			found++;
			break;
		}
	}
	return found;
}

/*
 * The two modes differ in what makes a node transmit, and in both a node
 * whose budget is spent listens no further - and the per-slot record
 * shows both. With the same 8/4 layout and the same two nodes, Glossy
 * alternates (Rx-Tx-Rx-Tx) and RoF does not listen again once it holds
 * the payload (Rx-Tx-Tx-Tx). At THIS layout both spend the same budget
 * and only its placement differs; the alternation has room for four
 * transmissions in eight slots, which is not a property of the modes.
 *
 * The TRAILING slots are what the rest pins: a node that has spent its
 * budget schedules nothing more in that timeframe, in either mode. It
 * has nothing left to relay with what it would hear, so those slots
 * must read IDLE and not LISTEN. IDLE is what a skip records, and one
 * skip covers all of them because breaking the chain leaves the
 * remainder whole. RoF spends its budget of four by slot 4; Glossy at a
 * budget of four spends it in its last slot, so the Glossy half is read
 * at a budget of two, spent by slot 3.
 */
ZTEST(bcast, test_glossy_alternates_and_rof_does_not)
{
	uint8_t glossy[8], rof[8], spent[8];
	unsigned int tx_glossy = 0u, tx_rof = 0u;

	zassert_equal(run_mode(RSTX_BCAST_GLOSSY, 4u, glossy), 1,
		      "no synced Glossy frame");
	zassert_equal(run_mode(RSTX_BCAST_ROF, 4u, rof), 1,
		      "no synced RoF frame");
	zassert_equal(run_mode(RSTX_BCAST_GLOSSY, 2u, spent), 1,
		      "no synced Glossy frame at a budget of two");

	/* Glossy: receive, relay, and listen again - so slot 2 is a
	 * reception, not a transmission. */
	zassert_equal(glossy[0], RSTX_BCAST_SLOT_RX_SYNC, "Glossy slot 0");
	zassert_equal(glossy[1], RSTX_BCAST_SLOT_TX, "Glossy slot 1");
	zassert_equal(glossy[2], RSTX_BCAST_SLOT_RX, "Glossy slot 2 is %u",
		      glossy[2]);
	zassert_equal(glossy[3], RSTX_BCAST_SLOT_TX, "Glossy slot 3 is %u",
		      glossy[3]);

	/* RoF: receive once, then transmit out the budget without
	 * listening again. */
	zassert_equal(rof[0], RSTX_BCAST_SLOT_RX_SYNC, "RoF slot 0");
	/* The follower's whole budget of four, in consecutive slots. */
	for (unsigned int s = 1; s <= 4u; s++) {
		zassert_equal(rof[s], RSTX_BCAST_SLOT_TX,
			      "RoF slot %u is %u, expected a transmission",
			      s, rof[s]);
	}
	/* Budget spent, so the rest of the frame is one skip: every
	 * trailing slot reads IDLE, which is what a slot nobody used
	 * records. */
	for (unsigned int s = 5u; s < 8u; s++) {
		zassert_equal(rof[s], RSTX_BCAST_SLOT_IDLE,
			      "RoF slot %u is %u, expected an unused slot "
			      "after the budget was spent", s, rof[s]);
	}

	/* Glossy at a budget of two: the alternation spends it by slot 3,
	 * and the node then listens no further either. */
	zassert_equal(spent[0], RSTX_BCAST_SLOT_RX_SYNC, "Glossy/2 slot 0");
	zassert_equal(spent[1], RSTX_BCAST_SLOT_TX, "Glossy/2 slot 1");
	zassert_equal(spent[2], RSTX_BCAST_SLOT_RX, "Glossy/2 slot 2 is %u",
		      spent[2]);
	zassert_equal(spent[3], RSTX_BCAST_SLOT_TX, "Glossy/2 slot 3 is %u",
		      spent[3]);
	for (unsigned int s = 4u; s < 8u; s++) {
		zassert_equal(spent[s], RSTX_BCAST_SLOT_IDLE,
			      "Glossy/2 slot %u is %u, expected an unused slot "
			      "after the budget was spent", s, spent[s]);
	}

	for (unsigned int s = 0; s < 8u; s++) {
		tx_glossy += (glossy[s] == RSTX_BCAST_SLOT_TX);
		tx_rof += (rof[s] == RSTX_BCAST_SLOT_TX);
	}
	/* At this layout both shapes place the whole budget, so what
	 * the counts show is placement and not how much was spent. */
	zassert_equal(tx_glossy, tx_rof,
		      "budgets differ: Glossy %u, RoF %u", tx_glossy, tx_rof);
}

/*
 * The per-timeframe record describes `nslots` slots and carries
 * RSTX_BCAST_MAX_SLOTS of them, so a layout wider than the record would
 * hand an observer a record whose own `nslots` tells it to read past
 * `outcome[]`. The width is a build-time constant and `cfg.nslots` is a
 * run-time field, so nothing but this refusal keeps the two in step:
 * the Kconfig range bounds the DEFAULT and not a value a caller
 * supplies.
 *
 * Both edges, with a slot short enough that the layout still fits its
 * timeframe - otherwise the fit bound refuses first and the assertion
 * says nothing about this rule.
 */
ZTEST(bcast, test_a_layout_wider_than_the_record_is_refused)
{
	struct rstx_bcast_config c;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = RSTX_BCAST_MAX_SLOTS + 1;
	c.action_slot_tu = 16;	/* 33 * 16 = 528 <= 1024 TU, so it fits */
	c.ntx = 1;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		      -EINVAL, "a layout wider than the record accepted");

	/* The width itself is accepted: the bound is the record's, not one
	 * slot below it. One successful start per test - it consumes
	 * CorePackets from the pool and nothing releases them. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = RSTX_BCAST_MAX_SLOTS;
	c.action_slot_tu = 16;
	c.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "a layout exactly the record's width refused");
}

/*
 * rstx_bcast_start rejects a layout that does not fit its timeframe,
 * a payload of no octets and one Core's CorePacket cannot be created
 * for, takes the defaults for zero-valued fields, and accepts both
 * the degenerate one-slot layout (a bare beacon) and a two-slot one,
 * and a payload exactly at the capacity Core admits.
 *
 * And the refusal PRECEDES the one resource a start takes, which is
 * the Core event sink. That half is read off the event surface rather
 * than off the instance: a Get issued after each refusal is answered
 * to whoever holds the sink, and the application's counts through the
 * cookie it registered - so an arriving end event names both halves of
 * what the refused start left alone. Without it a start that took the
 * sink on its way into the refusal would leave the application's Core
 * silent, and the refusal's own return value says nothing about that.
 */
ZTEST(bcast, test_flood_start_validation)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port,
				  spare_sink, &spare_sink_calls),
		   "core re-init with an application sink");

	/* An action slot wider than the whole timeframe, which is the
	 * first of the five and a different refusal from the fit bound
	 * below it: one slot that does not fit rather than a layout of
	 * slots that does not. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1;
	c.ntx = 1;
	c.action_slot_tu = 2048; /* > the 1024 TU timeframe */
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		      -EINVAL, "a slot wider than the timeframe accepted");
	spare_sink_calls = 0;
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE),
		   "a Get after the refused start did not succeed");
	zassert_equal(spare_sink_calls, 1,
		      "the refused start took the application's Core sink");

	/* A layout that cannot fit its timeframe is refused before any
	 * resource is taken. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 16; /* 16 * 66 = 1056 > 1024 TU */
	c.ntx = 1;
	zassert_true(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL) < 0,
		     "slot overrun accepted");
	spare_sink_calls = 0;
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE),
		   "a Get after the refused start did not succeed");
	zassert_equal(spare_sink_calls, 1,
		      "the refused start took the application's Core sink");

	/* A payload length of zero is refused rather than defaulted: a
	 * flood carries a payload, and the length is agreed network-wide
	 * and read off every frame, so a node that guessed one would hear
	 * nothing. Refused before anything is written into Core, too: the
	 * TU size the start writes where none is set still reads unset,
	 * where a start that went on to meet Core's own refusal of an
	 * empty CorePacket would have written it first. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.payload_len = 0;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		      -EINVAL, "an empty payload accepted");
	spare_sink_calls = 0;
	spare_sink_value = 1u;
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE),
		   "a Get after the refused start did not succeed");
	zassert_equal(spare_sink_calls, 1,
		      "the refused start took the application's Core sink");
	zassert_equal(spare_sink_value, 0u,
		      "the refused start wrote coreTuSize %llu",
		      (unsigned long long)spare_sink_value);

	/* And a length no CorePacket can be created for: one octet past
	 * the capacity Core admits on this PHY, `PHY_MAX_PSDU_LENGTH - L`
	 * with no cipher and no FCS in the PSDU, which Core's create refuses
	 * ERROR_INVALID_VALUE. The creates follow the sink's taking, so
	 * this one is refused AFTER the sink was taken, and it is given
	 * back. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.payload_len = (uint8_t)(cfg.phy_max_psdu_length -
				  RSTX_CORE_HDR_SIZE_MAX + 1);
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		      -EINVAL, "a payload past Core's capacity accepted");
	spare_sink_calls = 0;
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TU_SIZE),
		   "a Get after the refused start did not succeed");
	zassert_equal(spare_sink_calls, 1,
		      "the refused start kept the application's Core sink");

	/* The bound itself starts. A follower, because its start commits
	 * a scan window and no transmission, so a frame this long is not
	 * then refused by the PHY instead; stopped, which gives back the
	 * CorePackets it took. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.payload_len = (uint8_t)(cfg.phy_max_psdu_length -
				  RSTX_CORE_HDR_SIZE_MAX);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "a payload exactly at Core's capacity refused");
	rstx_bcast_stop(&ts);
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port,
				  spare_sink, &spare_sink_calls),
		   "core re-init after the bound's start");

	/*
	 * Zero-valued fields take the defaults, the layout included, so
	 * a caller that only memsets its config still gets a working
	 * flood. One successful start per test: it consumes CorePackets
	 * from the pool and nothing releases them.
	 *
	 * The started node is alone on the ether, which also pins the
	 * liveness property the flood chain must hold: every slot ends
	 * in a detection timeout, and the grid carries on regardless.
	 */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 0;
	c.ntx = 0;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "zeroed layout rejected");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS running on the default layout");
	advance_tfs(3);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 2, "TS sent %u beacons", st.beacons_tx);
	zassert_equal(st.relays_tx, 0, "TS relayed without receptions");
}

/*
 * The protocol's attributes are configured before scheduling. This
 * binding sets them in `struct rstx_bcast_config` and schedules with
 * `rstx_bcast_start`, and the instance runs the configuration it was
 * started with: a layout written into the caller's structure after the
 * start reaches no timeframe of the run. Read from the per-timeframe
 * record, whose `nslots` is the layout the node ran.
 */
ZTEST(bcast, test_the_attributes_are_those_configured_before_scheduling)
{
	struct rstx_bcast_config ts_cfg;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_frames, 0, sizeof(ts_frames));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");
	rstx_bcast_frame_cb_set(&ts, frame_cb, &ts_frames);

	/* Written after the start: a narrower flood and a wider budget. */
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 2;
	advance_tfs(4);

	zassert_true(ts_frames.count >= 3u, "only %u frames recorded",
		     ts_frames.count);
	for (unsigned int i = 0; i < ts_frames.count &&
	     i < ARRAY_SIZE(ts_frames.frames); i++) {
		zassert_equal(ts_frames.frames[i].nslots, 4u,
			      "frame %u ran %u slots: a write after the start "
			      "reached the run", i,
			      ts_frames.frames[i].nslots);
	}
}

/*
 * The fit bound is not strict, and this is the case that says so. A
 * layout whose slots fill the timeframe EXACTLY is accepted rather
 * than refused for a closing skip it may not need, and the flood
 * runs on the grid like any other.
 *
 * May, not must: what the rule states is the acceptance, and whether
 * anything is left for the closing skip depends on the run. This
 * test's node commits every slot of its own layout, so nothing is;
 * a node whose budget ran out early, or whose degraded slot skip was
 * refused, leaves units on the ledger under the same layout and the
 * closing skip takes them.
 *
 * What this reaches is the acceptance and the running grid. That no
 * skip is issued is the guard in `fill_remainder`, which asks the
 * ledger for more than zero: a skip is silence, so nothing this
 * oracle can observe distinguishes a timeframe closed by a zero-length
 * skip from one closed by no skip at all. That half is the code's to
 * hold and not this test's.
 */
ZTEST(bcast, test_a_flood_that_fills_its_timeframe_exactly_is_accepted)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 8;
	c.ntx = 1;
	c.action_slot_tu = 66u;
	c.timeframe_tu = 8u * 66u;	/* the slots and nothing else */
	c.scan_slot_tu = c.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "an exactly-fitting layout was refused");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS not running on an exactly-fitting layout");

	/* It is not accepted and then stuck: the grid carries on, which
	 * is what would fail if the timeframe were left under-allocated. */
	advance_tfs(3);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 2,
		     "TS sent %u beacons on an exactly-fitting layout",
		     st.beacons_tx);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS left RUNNING state on an exactly-fitting layout");
}

/* ------------------------------------------------------------------ */
/* Liveness: a node must never leave the Core schedule empty            */
/* ------------------------------------------------------------------ */

/*
 * A scanning follower survives refused arms. The port refuses the next
 * few arms, which the RAL turns into rejections at intake; Core
 * concludes each action with ERROR_RX_FAILED from inside the very
 * command that queued it, and the protocol re-opens its scan timeframe
 * from that end event. THE POINT: the node still joins the network
 * afterwards, and says how much it had to repeat (stats.rearms)
 * instead of going quietly deaf. Before the guard, the follower's
 * re-arm chain hung on whatever the dropped return value of
 * scan_schedule() happened to be.
 */
ZTEST(bcast, test_scan_survives_refused_arms)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	/* Two refused arms: the first scan window and the re-arm behind
	 * it. Both are consumed inside rstx_bcast_start, since a refused
	 * arm concludes its action synchronously and no virtual time
	 * passes, and each refused window's entry counts until its
	 * interval has ended, which is what bounds a burst at the
	 * capacity. */
	rstx_sim_node_set_fail_arms(&node_fl, 2);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL scanning after refused arms");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.rearms >= 1, "FL rearms %u", st.rearms);
	zassert_equal(node_fl.fail_arms, 0, "arm budget not consumed");

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	/* Each re-arm cost the follower one timeframe
	 * of TREF, and a scanning one its scan step as well, so it joins
	 * a few frames later than it otherwise would - but it joins. */
	advance_tfs(8);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL joined after refused arms");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 1, "FL received %u beacons",
		     st.beacons_rx);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
}

/*
 * Refused arms in the middle of a flood cost airtime, not the node. The
 * slot chain drives itself from each failed slot's end event, the frame
 * without a reception counts one miss, and the next frame opens
 * normally: a follower that loses a few arms keeps its grid and its
 * SYNCED state (resync_threshold decides when it rescans), rather than
 * stalling on the first one.
 *
 * The re-arm count is what makes this a test of the submission rule and
 * not only of the flood: a refused arm concludes inside the scheduling
 * call, as an end event delivered from the same invocation that issued
 * the command, so the chain has an instant to retry at and the re-arm
 * is that retry - and every one of those commands still reaches the RAL
 * inside the invocation that delivered the flood slot's terminal event.
 * What carries the submission here is the protocol's own call rather
 * than Core's queue, because this protocol schedules from its events;
 * where Core has to carry it alone is core_exec, whose own tests read
 * it there. The refusal answered through the command's own return is a
 * different rule on Core's intake path and is held by
 * bcast/test_rejected_commit_stalls_and_leaves_core_schedulable.
 */
ZTEST(bcast, test_flood_survives_refused_arms)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint32_t rx0;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	/* The subject is not the sleep (no_wake_alarm). */
	no_wake_alarm(&fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	flood_lock_two(&fl, NULL);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	rstx_bcast_stats_get(&fl, &st);
	rx0 = st.beacons_rx;

	/* Three refused arms: both slots of one flood frame and the first
	 * of the next. They cost no virtual time, so the follower runs
	 * through them at once and re-arms ahead on the same grid. Each
	 * refused slot's entry counts until its interval has ended,
	 * so how many refusals a burst may hold is the capacity's: the
	 * frames they belong to and the one re-armed behind them fit
	 * beside them. */
	rstx_sim_node_set_fail_arms(&node_fl, 3);
	advance_tfs(6);

	zassert_equal(node_fl.fail_arms, 0, "arm budget not consumed");
	zassert_not_equal(rstx_bcast_state_get(&fl),
			  RSTX_BCAST_STATE_STALLED, "FL stalled on 3 arms");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.rearms >= 1, "FL rearms %u", st.rearms);
	zassert_true(st.beacons_rx > rx0, "FL receiving again (%u -> %u)",
		     rx0, st.beacons_rx);
	zassert_equal(st.resyncs, 0, "FL resyncs %u", st.resyncs);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL kept its grid");
}

/* The lever this test needs: the follower's slot-0 CorePacket, taken
 * away at the one instant it is free - the record of a timeframe it ran
 * synchronized is handed over after that timeframe's RX has concluded
 * and before the next timeframe's is committed - after which every
 * Schedule_Rx naming it is REJECTED. The scan twin below takes its
 * packet at the same callback, for the same reason. */
static bool packet_stolen;

static void steal_packet_frame_cb(struct rstx_bcast *bcast,
				  const struct rstx_bcast_frame *frame,
				  void *user_data)
{
	ARG_UNUSED(user_data);
	if (frame->state == RSTX_BCAST_STATE_SYNCED && !packet_stolen &&
	    rstx_core_packet_delete(&fl_core, bcast->packet) == 0) {
		packet_stolen = true;
	}
}

/*
 * The other failure shape, and the terminal one: a request rejected by
 * CORE at its own intake returns its status and emits NO end event, so
 * nothing would ever call the protocol again. This is where that rule
 * is read - the refusal answered through the command's own RETURN -
 * because a protocol that drives itself from end events has the return
 * and nothing else to act on here.
 *
 * THE POINT is twofold. The node must report the state instead of going
 * silently deaf, which is what dropping the return value of
 * scan_schedule()/flood_schedule_frame() does. And the Core instance it
 * abandons must be left able to take a timeframe. Each refused
 * reception is skipped inside its own timeframe, which then ends inside
 * the command that opened it and asks for the next; those openings are
 * made at one instant, ahead of the clock, until Core's schedule is
 * full, and every opening after that is refused, repaired with the
 * remainder skip and retried until the bound - which is why this test
 * ends by scheduling a timeframe on the abandoned instance once the
 * timeframes the openings made have run.
 */
ZTEST(bcast, test_rejected_commit_stalls_and_leaves_core_schedulable)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));
	packet_stolen = false;

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	stall_probe_core = &fl_core;
	stall_probe_tu = fl_cfg.timeframe_tu;
	stall_probe_ret = 0;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	rstx_bcast_frame_cb_set(&fl, steal_packet_frame_cb, NULL);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	/* Lock, then run until the first flood timeframe's record hands
	 * the CorePacket over and the callback takes it. */
	advance_tfs(8);

	zassert_true(packet_stolen, "CorePacket never freed for deletion");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL not stalled after rejected commits");
	zassert_equal(fl_probe.last_state, RSTX_BCAST_STATE_STALLED,
		      "stall not reported through the callback");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.rearms >= 2, "FL rearms %u", st.rearms);
	zassert_true(st.beacons_rx >= 1, "FL never locked");

	/* The retries opened timeframes until the set was full, which is
	 * what a skip issued at the bound meets (see the scan twin below
	 * for the ledger this observes). */
	zassert_equal(stall_probe_ret, -ENOSPC,
		      "the set did not hold the timeframes the retries opened "
		      "at the bound (%d)", stall_probe_ret);

	/* The repair: every timeframe the node opened was allocated with
	 * skips while the capacity admitted them. The attempts open
	 * timeframes ahead of the clock and each holds its entry until
	 * its interval has ended, so the last one the capacity admits is
	 * left with its remainder skip refused for capacity too. Once
	 * those timeframes have run, the last one's interval has ended and
	 * it is no longer active, so its remainder is refused for that and
	 * a timeframe opens on the abandoned Core instance as it
	 * stands. */
	advance_tfs(16); /* the openings the guard allows before it stalls */
	zassert_true(rstx_core_schedule_skip(&fl_core, fl_cfg.timeframe_tu,
					     false) < 0,
		     "a skip was placed in a timeframe whose interval ended");
	zassert_ok(rstx_core_schedule_timeframe(&fl_core, fl_cfg.timeframe_tu),
		   "Core left unable to open a timeframe");

	/* The TS is untouched by any of it. */
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS still running");
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 5, "TS sent %u beacons", st.beacons_tx);
}

/*
 * A radio that refuses EVERY arm cannot be recovered from inside the
 * protocol, and the protocol says so. The bound is on progress, not on
 * attempts: sixteen timeframe openings at one system instant is a spin,
 * so the node declares RSTX_BCAST_STATE_STALLED, reports it through the
 * callback and returns the failure from rstx_bcast_start. Without the
 * progress bound this test does not fail, it hangs: Core's dispatch
 * loop re-submits whatever the protocol commits, so a protocol
 * committing unconditionally spins forever.
 *
 * The stall is terminal by design: the node has no wake-up left and
 * commits nothing more, so it stays deaf even after the radio recovers.
 * Recovery is the application's, and it is re-initialization.
 */
/*
 * The bound is on scheduling progress, and the platform clock is
 * not scheduling progress.
 *
 * The port here refuses every arm AND lets its tick counter run while
 * it does, which the RAL permits without qualification - a refused arm
 * is a rejection at intake, and nothing says the counter
 * pauses for one. Against such a port a bound that counts openings "at
 * one system instant" never reaches its limit: every retry observes a
 * new instant, resets the counter, and rstx_bcast_start never returns.
 * The advance below is three system ticks per refused arm, so every
 * single observation sees a different clock.
 *
 * One node, because the clock this knob moves is the whole ether's.
 * The stall must be reported, and stats.rearms must COUNT the repeats:
 * a guard that resets its own counter is silent exactly when its
 * diagnostic is wanted.
 */
ZTEST(bcast, test_stall_guard_does_not_depend_on_the_clock)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	uint64_t before;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	rstx_sim_node_set_fail_arms(&node_ts, RSTX_SIM_FAIL_ARMS_ALWAYS);
	rstx_sim_node_set_fail_arm_advance(&node_ts, 3u * 488u);

	before = rstx_sim_now(&ether);
	zassert_true(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				      &ts_probe) < 0,
		     "TS start reported success with a dead radio");
	/* The premise first: without this the test is a second copy of
	 * test_arm_failure_stalls_then_restarts and would pass with the
	 * knob disabled, proving nothing about the clock. Every arm the
	 * capacity let through advanced the clock three system ticks;
	 * the openings Core refused for capacity advanced nothing, since
	 * a timeframe opened ahead of the clock and a slot whose arm was
	 * refused both hold their entries until their intervals have
	 * ended, so the floor is the arms the capacity admits - half the
	 * capacity, one opening and its refused slot each. */
	zassert_true(rstx_sim_now(&ether) - before >=
		     (uint64_t)(CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY / 2) *
		     3ull * 488ull,
		     "the clock did not run under the refused arms: %llu ticks",
		     (unsigned long long)(rstx_sim_now(&ether) - before));
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_STALLED,
		      "the guard did not terminate on a running clock");
	zassert_equal(ts_probe.last_state, RSTX_BCAST_STATE_STALLED,
		      "stall not reported through the callback");
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.rearms >= 2, "rearms %u: the guard counted nothing "
		     "while it was spinning", st.rearms);
}

/*
 * The last liveness step, the whole recovery: stop, re-init, start -
 * and it must survive being needed repeatedly. The last assertions
 * read the one thing the stop returns that is not a resource of the
 * protocol's at all: the Core event registration goes back to the
 * application, callback and cookie together, and it goes back only
 * after the teardown's own events have reached the null sink instead.
 *
 * A CorePacket holds a RAL PacketBuffer out of a shared pool, and only
 * CORE_Packet_Delete_Command gives one back; rstx_core_init cannot,
 * because it must tolerate an uninitialized object and so memsets away
 * the very bookkeeping that says what is owned. A recovery without
 * rstx_bcast_stop therefore abandons two buffers per follower attempt,
 * and the pool is finite: the fourth start fails
 * ERROR_BUFFER_ALLOC_FAILED on a radio that has just been proved
 * healthy. The loop below runs the cycle well past that point, and the
 * last pass has to reach the air.
 */
ZTEST(bcast, test_stall_recovery_returns_what_it_took)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t beacon_at;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	/* Eight stalled attempts against a four-CorePacket pool: with a
	 * leaking recovery this stops being a stall and starts being an
	 * allocation failure long before the last pass. */
	for (unsigned int i = 0; i < 8u; i++) {
		rstx_sim_node_set_fail_arms(&node_fl,
					    RSTX_SIM_FAIL_ARMS_ALWAYS);
		zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg,
					       probe_cb, &fl_probe), -EIO,
			      "attempt %u did not fail at the liveness bound",
			      i);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_STALLED,
			      "attempt %u not stalled", i);
		rstx_bcast_stop(&fl);
		zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE,
			      "attempt %u not idle after stop", i);
		zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
					  NULL, NULL),
			   "attempt %u core re-init", i);
		advance_tfs(1);
	}

	/* The radio recovers and the follower joins, on the ninth start
	 * out of the same pool the first one drew from.
	 *
	 * Start it half a timeframe before the next beacon: a phase whose
	 * first discovery window catches a beacon, so the four timeframes
	 * below measure what this test is about - a pool that came back
	 * whole - rather than how long discovery takes. Every phase joins
	 * (test_scan_joins_from_every_start_phase); one of them joins
	 * immediately, and that is the one to spend eight stall cycles'
	 * worth of pool on.
	 */
	memset(&fl_probe, 0, sizeof(fl_probe));
	rstx_sim_node_set_fail_arms(&node_fl, 0);
	beacon_at = node_ts.last_tx_pta;
	rstx_sim_advance_to(&ether, beacon_at + TF_TICKS + TF_TICKS / 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL restart after 8 stalls");
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not rejoin after the recovery cycles");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 1, "FL received %u beacons after restart",
		     st.beacons_rx);

	/* The stall's OTHER origin, and the one that matters for the
	 * pool: a node that stalls mid-run reaches STALLED from
	 * frame_open with its CorePackets still held, so the application
	 * is the only thing that can give them back. Three cycles of it,
	 * on top of the eight above. */
	for (unsigned int i = 0; i < 3u; i++) {
		rstx_sim_node_set_fail_arms(&node_fl,
					    RSTX_SIM_FAIL_ARMS_ALWAYS);
		advance_tfs(2);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_STALLED,
			      "mid-run cycle %u did not stall", i);
		rstx_bcast_stop(&fl);
		zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
					  NULL, NULL),
			   "mid-run cycle %u core re-init", i);
		rstx_sim_node_set_fail_arms(&node_fl, 0);
		beacon_at = node_ts.last_tx_pta;
		rstx_sim_advance_to(&ether,
				    beacon_at + TF_TICKS + TF_TICKS / 2u);
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe),
			   "mid-run cycle %u restart", i);
		advance_tfs(4);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SYNCED,
			      "mid-run cycle %u did not rejoin", i);
	}

	/* Stopping a RUNNING instance is the same path with an action
	 * outstanding: it has to be cancelled before its CorePacket can
	 * go, and a start straight afterwards must find the pool whole.
	 * The sink the application held before the start comes back with
	 * it, which nothing else in the suite asks for. */
	rstx_bcast_stop(&fl);
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
				  spare_sink, &spare_sink_calls),
		   "core re-init with an application sink");
	beacon_at = node_ts.last_tx_pta;
	rstx_sim_advance_to(&ether, beacon_at + TF_TICKS + TF_TICKS / 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "start over an application sink");
	advance_tfs(4);
	spare_sink_calls = 0;
	rstx_bcast_stop(&fl);
	zassert_equal(spare_sink_calls, 0,
		      "teardown events reached the application sink");
	/* Where the handback went is read off the event surface rather
	 * than off the instance: a Core command issued after the stop is
	 * answered to whoever holds the sink, and this one counts
	 * through the cookie the application registered - so an arriving
	 * end event names both halves of what was handed back. */
	zassert_ok(rstx_core_config_get(&fl_core, RSTX_CORE_ATTR_TU_SIZE),
		   "a Get after the stop did not succeed");
	zassert_equal(spare_sink_calls, 1,
		      "the application's Core sink was not handed back");
	rstx_bcast_stop(&fl); /* idempotent */
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL, NULL),
		   "core re-init after stopping a running instance");
	memset(&fl_probe, 0, sizeof(fl_probe));
	beacon_at = node_ts.last_tx_pta;
	rstx_sim_advance_to(&ether, beacon_at + TF_TICKS + TF_TICKS / 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "restart after a running stop");
	advance_tfs(4);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not rejoin after a running stop");
}

/* An application that stops the protocol from inside a notification:
 * stop_from_cb says which callback invocation to do it on. */
static unsigned int stop_after_notifications;
static unsigned int notifications_seen;

static void stopping_cb(struct rstx_bcast *bcast, enum rstx_bcast_state state,
			const struct rstx_bcast_stats *stats, void *user_data)
{
	probe_cb(bcast, state, stats, user_data);
	if (++notifications_seen == stop_after_notifications) {
		rstx_bcast_stop(bcast);
	}
}

/*
 * rstx_bcast_stop() from inside a protocol callback.
 *
 * A notification runs in the middle of the slot chain - the handler
 * that called it commits the next slot from the same stack once it
 * returns - so releasing the CorePackets there would pull them out
 * from under the frames below, and the TS's next beacon would be
 * written through a deleted one. The stop is therefore deferred to the
 * unwind of that event handler. What the application must see is only
 * that it worked: the instance ends IDLE, nothing is left outstanding,
 * and the pool is whole enough for a fresh start.
 *
 * Both roles and two different callbacks, because the chain is a
 * different shape under each: a TS is notified from its beacon's TX end
 * with the whole flood still ahead of it, a follower from its first
 * reception with a relay still to commit.
 */
ZTEST(bcast, test_stop_from_inside_a_callback)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 6;
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 6;
	fl_cfg.ntx = 2;

	/* The follower stops itself on its third notification, which is a
	 * reception in the middle of a flood frame. */
	notifications_seen = 0;
	stop_after_notifications = 3;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, stopping_cb,
				    &fl_probe), "FL start");
	advance_tfs(8);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE,
		      "a stop from a reception callback did not take effect");
	zassert_equal(node_fl.op, RSTX_SIM_OP_NONE,
		      "the stopped follower left an operation armed");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "the TS was disturbed by the follower stopping");

	/* And the TS stops itself from a beacon notification, which is the
	 * shape that would write a deleted CorePacket: the flood chain
	 * opens the next timeframe from underneath that callback. */
	rstx_bcast_stop(&ts);
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL, NULL),
		   "TS core re-init");
	notifications_seen = 0;
	stop_after_notifications = 2;
	memset(&ts_probe, 0, sizeof(ts_probe));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, stopping_cb,
				    &ts_probe), "TS restart");
	advance_tfs(8);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_IDLE,
		      "a stop from a beacon callback did not take effect");
	zassert_equal(node_ts.op, RSTX_SIM_OP_NONE,
		      "the stopped TS left an operation armed");

	/* Both instances gave everything back: a fresh pair starts on the
	 * same Cores after a re-init. */
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL, NULL),
		   "TS core re-init after the deferred stop");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL, NULL),
		   "FL core re-init after the deferred stop");
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start after the stops");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start after the stops");
	advance_tfs(6);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "the pair did not run after the deferred stops");
}

/* What a follower that stops itself from one of its callbacks hears of
 * the run after it has asked: every callback reaching it once the stop
 * is asked is counted in `heard_after`. */
static struct {
	bool asked;
	unsigned int synced_seen;
	unsigned int heard_after;
} quiet;

static void quiet_stop_at_reception_cb(struct rstx_bcast *bcast,
				       enum rstx_bcast_state state,
				       const struct rstx_bcast_stats *stats,
				       void *user_data)
{
	ARG_UNUSED(stats);
	ARG_UNUSED(user_data);
	if (quiet.asked) {
		quiet.heard_after++;
		return;
	}
	/* The second report of SYNCED is a reception of a flood frame,
	 * whatever the first was. */
	if (state == RSTX_BCAST_STATE_SYNCED && ++quiet.synced_seen == 2u) {
		quiet.asked = true;
		rstx_bcast_stop(bcast);
	}
}

static void quiet_data_cb(struct rstx_bcast *bcast, const uint8_t *payload,
			  uint8_t len, void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(payload);
	ARG_UNUSED(len);
	ARG_UNUSED(user_data);
	if (quiet.asked) {
		quiet.heard_after++;
	}
}

static void quiet_stop_at_payload_cb(struct rstx_bcast *bcast,
				     const uint8_t *payload, uint8_t len,
				     void *user_data)
{
	ARG_UNUSED(payload);
	ARG_UNUSED(len);
	ARG_UNUSED(user_data);
	if (quiet.asked) {
		quiet.heard_after++;
		return;
	}
	quiet.asked = true;
	rstx_bcast_stop(bcast);
}

static void quiet_frame_cb(struct rstx_bcast *bcast,
			   const struct rstx_bcast_frame *frame,
			   void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	if (quiet.asked) {
		quiet.heard_after++;
	}
}

/* A bare-beacon pair, the follower's callbacks the ones given, so the
 * follower's one reception per timeframe is its timeframe's last
 * action. */
static void quiet_pair_up(rstx_bcast_cb_t fl_cb,
			  rstx_bcast_data_cb_t fl_data_cb)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&quiet, 0, sizeof(quiet));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	fl_cfg.data_cb = fl_data_cb;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, fl_cb, &fl_probe),
		   "FL start");
	rstx_bcast_frame_cb_set(&fl, quiet_frame_cb, NULL);
}

/*
 * A stop a follower asks from the notification of its first reception in
 * a flood timeframe, or from the delivery of that reception's payload,
 * ends the slot chain there, so the application is called back nothing
 * more once it has asked. Each half on a bare-beacon pair, whose one
 * reception per timeframe is the timeframe's last action: what would
 * follow the callback in the same event is the payload's delivery after
 * the notification, and after the delivery the timeframe's close, which
 * hands its record to the frame observer. Neither reaches the
 * application, and the instance ends IDLE.
 */
ZTEST(bcast, test_a_stop_asked_at_an_actions_end_calls_back_nothing_more)
{
	quiet_pair_up(quiet_stop_at_reception_cb, quiet_data_cb);
	advance_tfs(8);
	zassert_true(quiet.asked, "the follower never reported a flood "
		     "reception to stop at");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a stop from a reception's notification did not end "
		      "the run");
	zassert_equal(quiet.heard_after, 0u,
		      "%u callback(s) reached the follower after it asked to "
		      "stop from a reception's notification",
		      quiet.heard_after);
	rstx_bcast_stop(&ts);

	quiet_pair_up(probe_cb, quiet_stop_at_payload_cb);
	advance_tfs(8);
	zassert_true(quiet.asked, "the follower was handed no payload");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a stop from a payload's delivery did not end the run");
	zassert_equal(quiet.heard_after, 0u,
		      "%u callback(s) reached the follower after it asked to "
		      "stop from a payload's delivery", quiet.heard_after);
	rstx_bcast_stop(&ts);
}

/*
 * A stop ends the run before it returns, in a build without a cipher
 * as in one with.
 *
 * A timesync node is stopped from the application while its beacon is
 * on air. At the return the instance is IDLE and the transmitter's
 * operation has ended - the cancel cut the frame - and nothing of the
 * run goes on air after it; the build has no cipher, so the stop writes
 * nothing. The same Core then takes the next start without
 * rstx_core_init(), which a timeframe the stop left partly allocated
 * would refuse for good - and takes it straight away as well: the skip
 * the stop closed the run's last timeframe with is not an action
 * slot, so it freezes nothing the start writes. The restarted run is
 * stopped the same way and started again at once, and it beacons.
 */
ZTEST(bcast, test_a_stopped_run_airs_nothing_and_its_core_takes_a_start)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	const uint8_t *psdu;
	uint32_t seq0 = 0u;
	uint32_t seq = 0u;
	bool on_air = false;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(2);

	/* Into a beacon: a frame of the run on air and its transmission
	 * still under way. */
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq0);
	for (unsigned int i = 0; i < 20000u && !on_air; i++) {
		rstx_sim_advance(&ether, 64);
		(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq);
		on_air = seq != seq0 && node_ts.op == RSTX_SIM_OP_TX;
	}
	zassert_true(on_air, "the timesync node aired no beacon");

	rstx_bcast_stop(&ts);
	zassert_equal((int)rstx_bcast_state_get(&ts),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "the stop returned with the run still going");
	zassert_equal(node_ts.op, RSTX_SIM_OP_NONE,
		      "the stop left the transmission on air");

	advance_tfs(3);
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq0);
	zassert_equal(seq0, seq, "the stopped run aired %u frame(s)",
		      seq0 - seq);

	memset(&ts_probe, 0, sizeof(ts_probe));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe),
		   "the Core a stop ended a run on refused the next start");
	advance_tfs(3);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 1u,
		     "the restarted timesync node aired no beacon");

	/* Stopped again while its beacon is on air, and started again
	 * straight away, with the run's last timeframe still standing. */
	on_air = false;
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq0);
	for (unsigned int i = 0; i < 20000u && !on_air; i++) {
		rstx_sim_advance(&ether, 64);
		(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq);
		on_air = seq != seq0 && node_ts.op == RSTX_SIM_OP_TX;
	}
	zassert_true(on_air, "the restarted timesync node aired no beacon");
	rstx_bcast_stop(&ts);
	zassert_equal(node_ts.op, RSTX_SIM_OP_NONE,
		      "the second stop left the transmission on air");
	memset(&ts_probe, 0, sizeof(ts_probe));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe),
		   "a start straight after the stop was refused");
	advance_tfs(3);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 1u,
		     "the run started straight after the stop aired no "
		     "beacon");
	rstx_bcast_stop(&ts);
}

/*
 * A radio that refuses every arm from the first timeframe on takes
 * the node to the opening bound before the start call returns, the
 * state is reported and the start fails; the node stays there while
 * the radio recovers, because a stalled node has nothing armed to
 * wake it, and the recovery is the application's three calls.
 */
ZTEST(bcast, test_arm_failure_stalls_then_restarts)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	rstx_sim_node_set_fail_arms(&node_fl, RSTX_SIM_FAIL_ARMS_ALWAYS);
	zassert_true(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				      &fl_probe) < 0,
		     "FL start reported success with a dead radio");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL not stalled");
	zassert_equal(fl_probe.last_state, RSTX_BCAST_STATE_STALLED,
		      "stall not reported through the callback");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.rearms >= 2, "FL rearms %u", st.rearms);

	/* The ether is healthy and the radio recovers, but a stalled node
	 * has nothing scheduled and no wake-up: it stays off the air. */
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_sim_node_set_fail_arms(&node_fl, 0);
	advance_tfs(5);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL recovered by itself");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.beacons_rx, 0, "FL received while stalled");
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 3, "TS sent %u beacons", st.beacons_tx);

	/* The documented recovery, in order: the stopped instance gives
	 * its CorePackets back, and only then does a fresh Core on the
	 * same (still IDLE) RAL make sense. Repeating it is
	 * test_stall_recovery_returns_what_it_took's job. */
	memset(&fl_probe, 0, sizeof(fl_probe));
	rstx_bcast_stop(&fl);
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL, NULL),
		   "FL core re-init");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL restart");
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not rejoin after a restart");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 1, "FL received %u beacons after restart",
		     st.beacons_rx);
}

/*
 * The scan path's half of the ledger repair (the flood half is
 * test_rejected_commit_stalls_and_leaves_core_schedulable): a SCANNING
 * follower whose CorePacket disappears has every Schedule_Rx rejected
 * at Core intake, and each rejected attempt must still leave the
 * timeframe fully allocated - the rollback in scan_schedule is what
 * lets the remainder skip cover the window the rejected RX did not
 * take. The lever is the frame-record callback, which fires between a
 * scan window's conclusion and the next window's commit: the one
 * instant the packet is not bound to an action.
 */
static bool scan_packet_stolen;

static void steal_scan_packet_frame_cb(struct rstx_bcast *bcast,
				       const struct rstx_bcast_frame *frame,
				       void *user_data)
{
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	if (!scan_packet_stolen &&
	    rstx_bcast_state_get(bcast) == RSTX_BCAST_STATE_SCANNING &&
	    rstx_core_packet_delete(&fl_core, bcast->packet) == 0) {
		scan_packet_stolen = true;
	}
}

/*
 * The scan path reaches the same opening bound through the same
 * refusal, reports the same state, and leaves its Core schedulable
 * through the same ledger repair - the repair being possible at
 * all because the refused window's units went back on the ledger.
 * The lever and the reason for it are above.
 */
ZTEST(bcast, test_scan_rejected_commit_stalls_and_leaves_core_schedulable)
{
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	scan_packet_stolen = false;

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	/* Alone on the ether: every scan window times out, and each
	 * timeout re-opens the next window through frame_open. */
	stall_probe_core = &fl_core;
	stall_probe_tu = fl_cfg.scan_slot_tu;
	stall_probe_ret = 0;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	rstx_bcast_frame_cb_set(&fl, steal_scan_packet_frame_cb, NULL);

	advance_tfs(4);

	zassert_true(scan_packet_stolen, "CorePacket never freed for deletion");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL not stalled after rejected scan commits");
	zassert_equal(fl_probe.last_state, RSTX_BCAST_STATE_STALLED,
		      "stall not reported through the callback");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.rearms >= 2, "FL rearms %u", st.rearms);

	/* The ledger repair is what let the retries open fresh timeframes
	 * at all: each refused window was closed by its remainder skip
	 * and the next retry opened the next timeframe, until the set
	 * held the capacity's worth of them and refused the last one's
	 * remainder. That is what a skip issued at the bound meets - the
	 * full set, ERROR_SCHEDULE_FULL - where a ledger left open would
	 * have every retry refused with ERROR_TIMEFRAME_ACTIVE, the set
	 * nearly empty, and that skip accepted into the first window. */
	zassert_equal(stall_probe_ret, -ENOSPC,
		      "the set did not hold the timeframes the retries opened "
		      "at the bound (%d)", stall_probe_ret);

	/* Once the timeframes the retries opened ahead of the clock have
	 * run - each holds its entry until its interval has ended -
	 * the last one is no longer active, its remainder is refused for
	 * that, and a timeframe opens on the abandoned Core instance as
	 * it stands, as the flood twin above says. */
	advance_tfs(16);
	zassert_true(rstx_core_schedule_skip(&fl_core, fl_cfg.scan_slot_tu,
					     false) < 0,
		     "a skip was placed in a timeframe whose interval ended");
	zassert_ok(rstx_core_schedule_timeframe(&fl_core, fl_cfg.scan_slot_tu),
		   "Core left unable to open a timeframe");
}

/*
 * The lever is the TS's listening CorePacket. A timesync node in
 * Glossy uses three: bcast->packet for its slot-0 beacon,
 * bcast->flood_packet for a relay, and bcast->flood_packet_alt for a
 * flood RX - and in Glossy it never relays behind its own beacon,
 * having received nothing, so every slot >= 1 is an RX naming the
 * third one. Taking that ONE pointer away leaves slot 0 accepted every
 * timeframe and every later slot refused at Core intake, a Schedule_Rx
 * whose CorePacket is not live being REJECTED, which is the
 * arrangement the bound is over. The mode is set rather than defaulted
 * because RoF relays behind the beacon and would spend its transmit
 * budget on accepted slots.
 *
 * flood_packet_alt is a `@note internal` field of a caller-allocated
 * instance, and nothing else reaches this state. The simulator's
 * refused arms (rstx_sim_node_set_fail_arms) are RAL intake
 * rejections, which Core concludes with an end event, so they are not
 * refusals at this layer at all and they take slot 0 down with them;
 * the one public route to a Core intake refusal is
 * rstx_core_packet_delete, which is one-way, and the clear site needs
 * the packet BACK for exactly one frame. The field holds a CorePacket
 * pointer or none in both positions, which is what it is documented to
 * hold. What is asserted afterwards is the state reported through the
 * notification callback and the counters carried with it.
 */
struct refusal_lever {
	/* The listening CorePacket, held while the instance field that
	 * names it is NULL. */
	struct rstx_core_packet *held;
	uint32_t clean_period;  /* hand it back one frame in this many */
	unsigned int frames;    /* frames reported */
	unsigned int refused;   /* of those, frames carrying a refusal */
	unsigned int clean;     /* of those, frames carrying none */
};

static struct refusal_lever lever;

static void refusal_lever_cb(struct rstx_bcast *bcast,
			     const struct rstx_bcast_frame *frame,
			     void *user_data)
{
	struct refusal_lever *lev = user_data;
	uint32_t next = frame->index + 1u;
	bool refused = false;

	for (unsigned int i = 0; i < frame->nslots &&
	     i < RSTX_BCAST_MAX_SLOTS; i++) {
		if (frame->outcome[i] == RSTX_BCAST_SLOT_REFUSED) {
			refused = true;
		}
	}
	lev->frames++;
	if (refused) {
		lev->refused++;
	} else {
		lev->clean++;
	}

	/* Runs from frame_rotate, before the frame about to open commits
	 * anything, so this decides frame `next` rather than the one
	 * being reported. */
	bcast->flood_packet_alt = (lev->clean_period != 0u &&
				   next % lev->clean_period == 0u) ?
				  lev->held : NULL;
}

/*
 * The bound over refused ACTION requests, and why it is counted in
 * FRAMES rather than in refusals - and, from the other side, the
 * opening bound staying at zero across three hundred timeframes
 * because slot 0's conclusion arrives from the radio every timeframe,
 * which is progress by that bound's definition and what an opening
 * bound that never cleared would turn into a stall on a working radio.
 *
 * A Core intake refusal emits no end event, so the slot degrades to a
 * skip and the chain moves on: the timeframe stays fully allocated,
 * the grid holds, and all that is lost is the slot's airtime. That is
 * what makes the loss invisible, and it is what the bound above cannot
 * see. The opening bound counts timeframe OPENINGS since an
 * action last reached the radio and any action reaching the radio
 * clears it, so a node whose slot 0 is accepted every timeframe holds
 * it at zero forever while every other slot of every timeframe is
 * refused: without a second bound the arrangement below reports
 * RSTX_BCAST_STATE_RUNNING for as long as it is run, with stats.rearms
 * never leaving zero.
 *
 * A run of consecutive REFUSALS cannot outlive one timeframe - a
 * single accepted action ends it - so a threshold counted that way is
 * unreachable above nslots and fires on one transient below it. The
 * unit is the frame, and what clears it is a frame with NO refusal in
 * it rather than any accepted action. Both halves are asserted here,
 * because a bound whose clear site never fires is a bound on the run
 * rather than on a run of failure: fifteen refused frames is the
 * longest stretch that must NOT stall, and the second arm below spends
 * thirty of them one clean frame at a time.
 *
 * It carries one clause of the common skip-allocation rule as well, and
 * not by coincidence: the arrangement refuses every slot of a frame
 * after the first, which is the LATER-slot restore. A node whose later
 * slots were deducted and not put back runs its timeframes
 * under-allocated, every following Schedule_Timeframe answers
 * ERROR_TIMEFRAME_ACTIVE, and the node stalls instead of reporting
 * normal - so the reports this test asserts are unreachable without the
 * restore.
 */
ZTEST(bcast, test_refused_actions_bound_a_node_that_reports_normal)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&lever, 0, sizeof(lever));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 12;
	ts_cfg.ntx = 6;
	ts_cfg.mode = RSTX_BCAST_GLOSSY;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_bcast_frame_cb_set(&ts, refusal_lever_cb, &lever);

	/* Free at this instant: slot 0's beacon is the only committed
	 * action, and it names a different CorePacket. */
	zassert_not_null(ts.flood_packet_alt, "TS has no listening CorePacket");
	lever.held = ts.flood_packet_alt;
	ts.flood_packet_alt = NULL;

	advance_tfs(24u);

	/* The arrangement, before what it proves: sixteen frames, each
	 * putting its beacon on the air and having its eleven listening
	 * slots refused, and the opening bound counting none of it. */
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 16u,
		      "slot 0 reached the air %u times, expected the "
		      "sixteen frames the bound is counted in",
		      st.beacons_tx);
	zassert_equal(st.refusals, 16u * 11u,
		      "%u refused actions over the sixteen frames, "
		      "expected 11 per frame", st.refusals);
	zassert_equal(st.rearms, 0u,
		      "rearms %u: the opening bound saw this, so the run "
		      "does not show what it cannot see", st.rearms);

	/* What it proves: the node reports the state rather than
	 * scheduling correctly and airing nothing. */
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_STALLED,
		      "TS still running on 176 refused actions");
	zassert_equal(ts_probe.last_state, RSTX_BCAST_STATE_STALLED,
		      "stall not reported through the callback");
	zassert_equal(st.refused_frames, 16u, "refused frames %u",
		      st.refused_frames);

	/*
	 * The clear site. The same arrangement with one clean frame in
	 * every fifteen never stalls, however long it runs: the longest
	 * refused stretch it leaves is fifteen frames, one short of the
	 * bound, and the thirty refused frames behind it are what a
	 * cumulative count would have fired on.
	 *
	 * A fresh stack rather than the stop-and-restart recovery cycle
	 * (test_stall_recovery_returns_what_it_took), because this is a
	 * second node's story and not a recovery: the instance, its Core
	 * and its RAL are all rebuilt, so the CorePacket pool the first
	 * arm abandoned is not part of what is being measured.
	 */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&lever, 0, sizeof(lever));

	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS restart");
	rstx_bcast_frame_cb_set(&ts, refusal_lever_cb, &lever);
	zassert_not_null(ts.flood_packet_alt, "TS has no listening CorePacket");
	lever.held = ts.flood_packet_alt;
	lever.clean_period = 15u;
	ts.flood_packet_alt = NULL;

	advance_tfs(45u);

	/* The arrangement again: far more refused frames than the bound,
	 * interrupted by the clean ones the lever hands the packet back
	 * for. */
	zassert_true(lever.refused >= 30u,
		     "only %u refused frames of %u: the second arm did not "
		     "outlast the bound", lever.refused, lever.frames);
	zassert_true(lever.clean >= 2u,
		     "only %u clean frames of %u: nothing interrupted the "
		     "refusals", lever.clean, lever.frames);

	/* What it proves: the bound is over a RUN of refused frames, so
	 * one frame that refuses nothing ends it. */
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS stalled although a clean frame ended every run of "
		      "refused ones");
	zassert_not_equal(ts_probe.last_state, RSTX_BCAST_STATE_STALLED,
			  "a stall was reported: it is terminal, so the "
			  "last state reported is the whole record");
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.refused_frames < 16u,
		     "refused frames %u: the count was not cleared",
		     st.refused_frames);
	zassert_true(st.beacons_tx >= 40u,
		     "TS put %u beacons on the air over 45 timeframes",
		     st.beacons_tx);
}

/* Delete the relay CorePacket at the frame hand-over, where the frame
 * about to open has committed nothing yet, so every relay committed from
 * that frame on names a CorePacket Core no longer holds. */
static bool relay_delete_armed;
/* The count of records handed over before the delete. */
static unsigned int relay_delete_at;
/* What `flood_packet` names once the relay CorePacket is deleted: a
 * CorePacket Core never created, holding octets and no PacketBuffer. */
static uint8_t relay_refused_octets[RSTX_CORE_MAX_DATA_LEN_LIMIT];
static struct rstx_core_packet relay_refused;

static void relay_delete_cb(struct rstx_bcast *bcast,
			    const struct rstx_bcast_frame *frame,
			    void *user_data)
{
	struct frame_probe *probe = user_data;

	frame_cb(bcast, frame, user_data);
	if (relay_delete_armed) {
		relay_delete_armed = false;
		relay_delete_at = probe->count;
		zassert_ok(rstx_core_packet_delete(bcast->core,
						   bcast->flood_packet),
			   "the relay CorePacket was in use at the hand-over");
		/* The protocol writes each relay's payload into the relay
		 * CorePacket before committing it, and the one just deleted
		 * has no octets left to write into. So `flood_packet` -
		 * @note internal, the CorePacket the relays are committed
		 * from - is pointed at one that has octets and that Core
		 * refuses at intake exactly as it refuses the deleted one: no
		 * PacketBuffer behind it and not one Core holds. Nothing
		 * public reaches a relay Core refuses while the rest of the
		 * flood runs, which is why the field is written rather than a
		 * command issued. */
		memset(&relay_refused, 0, sizeof(relay_refused));
		relay_refused.data = relay_refused_octets;
		bcast->flood_packet = &relay_refused;
	}
}

/*
 * A transmission request the Core Layer rejects at its intake spends none
 * of the node's budget, the index advances, and the node goes on with the
 * budget it had. A follower flooding under Robust Flooding with a budget
 * of two and six action slots receives the beacon in the first and
 * transmits in the actions after it; with every relay refused it tries in
 * all five. A refused request that spent the budget would leave it spent
 * after two, and the flood would end there.
 *
 * The refusal is Core's: the relay CorePacket is deleted at a frame
 * hand-over, and Core refuses at intake a request naming a CorePacket it
 * no longer holds. Deleting is the one public route to a Core intake
 * refusal of one node's relay while the rest of its flood keeps running;
 * it is one-way, so the node relays nothing again in this run.
 * `flood_packet` is then pointed at a CorePacket Core refuses the same
 * way and the relay's payload can still be written into (see
 * relay_delete_cb). What is asserted is the per-timeframe record.
 */
ZTEST(bcast, test_a_refused_transmission_spends_no_budget)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	unsigned int from;
	bool found = false;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 6;
	ts_cfg.ntx = 2;
	ts_cfg.mode = RSTX_BCAST_ROF;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 6;
	fl_cfg.ntx = 2;
	fl_cfg.mode = RSTX_BCAST_ROF;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	for (unsigned int i = 0; i < 12u &&
	     rstx_bcast_state_get(&fl) != RSTX_BCAST_STATE_SYNCED; i++) {
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	relay_delete_armed = true;
	rstx_bcast_frame_cb_set(&fl, relay_delete_cb, &fl_frames);
	advance_tfs(4);
	zassert_false(relay_delete_armed, "no frame was handed over");
	from = relay_delete_at;

	for (unsigned int i = from; i < fl_frames.count &&
	     i < ARRAY_SIZE(fl_frames.frames); i++) {
		const struct rstx_bcast_frame *f = &fl_frames.frames[i];
		unsigned int refused = 0;

		if (f->outcome[0] != RSTX_BCAST_SLOT_RX_SYNC) {
			continue;
		}
		for (unsigned int k = 1; k < f->nslots; k++) {
			zassert_not_equal(f->outcome[k], RSTX_BCAST_SLOT_TX,
					  "frame %u: a refused relay went on "
					  "air in slot %u", i, k);
			refused += f->outcome[k] == RSTX_BCAST_SLOT_REFUSED;
		}
		zassert_equal(refused, f->nslots - 1u,
			      "frame %u: %u of %u relays attempted, so a "
			      "refused request spent the budget", i,
			      refused, f->nslots - 1u);
		found = true;
	}
	zassert_true(found, "no frame received its beacon in slot 0 after "
		     "the relay CorePacket was deleted");
}

/* ------------------------------------------------------------------ */
/* Payload content: what a relay actually puts on the air              */
/* ------------------------------------------------------------------ */

/*
 * The originator's payload in the tests that tell one timeframe's payload
 * from another's: a number the application advances at every opening,
 * least significant octet first. With no source the originator floods
 * zeros in every timeframe, and a relay carrying another timeframe's
 * payload then reads exactly like one carrying its own.
 */
static uint32_t payload_seq;

static void seq_payload(struct rstx_bcast *bcast, uint8_t *payload,
			uint8_t len, void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(user_data);
	payload_seq++;
	for (uint8_t k = 0; k < len; k++) {
		payload[k] = (uint8_t)(payload_seq >> (8u * (k % 4u)));
	}
}

/* What a node was handed through `PROTOCOL-DATA.indication`:
 * how often, the last payload read back as the number seq_payload
 * wrote, and whether consecutive ones were consecutive
 * numbers. */
struct delivery {
	unsigned int count;
	uint32_t last;
	unsigned int out_of_step;
};
static struct delivery ts_del, fl_del, f2_del;

static void log_data(struct rstx_bcast *bcast, const uint8_t *payload,
		     uint8_t len, void *user_data)
{
	struct delivery *d = (bcast == &ts) ? &ts_del :
			     (bcast == &fl) ? &fl_del : &f2_del;
	uint32_t value = 0u;

	ARG_UNUSED(user_data);
	zassert_equal(len, PAYLOAD_LEN, "handed %u octets", len);
	for (uint8_t k = 0; k < 4u; k++) {
		value |= (uint32_t)payload[k] << (8u * k);
	}
	if (d->count > 0u && value != d->last + 1u) {
		d->out_of_step++;
	}
	d->count++;
	d->last = value;
}

static void payload_logs_reset(void)
{
	payload_seq = 0u;
	memset(&ts_del, 0, sizeof(ts_del));
	memset(&fl_del, 0, sizeof(fl_del));
	memset(&f2_del, 0, sizeof(f2_del));
}

/*
 * The originator floods the payload its application supplies at each
 * timeframe's opening, a follower is handed that payload once per flood
 * timeframe and the originator never, and a source left unset floods
 * zeros of the configured length.
 *
 * Glossy at the default layout, so a follower receives several frames of
 * every flood - the beacon and the other follower's relays - and each of
 * them is one it takes the payload from: an indication raised per
 * reception rather than per timeframe would be counted here. What a
 * follower is handed is compared across timeframes: the originator
 * advances its number at every opening, so one timeframe's payload
 * handed twice, or a later one skipped, breaks the run of consecutive
 * numbers. A scan window's reception is the one a follower joins on and
 * is handed nothing from, since the node takes the network's time from
 * it and floods from the next timeframe - which is why the count below
 * is receptions less joins.
 */
ZTEST(bcast, test_the_originator_floods_the_applications_payload)
{
	struct rstx_bcast_config ts_cfg, fl_cfg;
	struct rstx_bcast_stats ts_st, fl_st, f2_st;

	for (unsigned int arm = 0; arm < 2u; arm++) {
		const bool sourced = arm == 0u;

		rstx_sim_config_default(&cfg);
		rstx_sim_ether_init(&ether, &cfg);
		memset(&ts_probe, 0, sizeof(ts_probe));
		memset(&fl_probe, 0, sizeof(fl_probe));
		memset(&f2_probe, 0, sizeof(f2_probe));
		payload_logs_reset();
		stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
		stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
		stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

		rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
		ts_cfg.mode = RSTX_BCAST_GLOSSY;
		ts_cfg.payload_cb = sourced ? seq_payload : NULL;
		ts_cfg.data_cb = log_data;
		rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
		fl_cfg.mode = RSTX_BCAST_GLOSSY;
		fl_cfg.data_cb = log_data;
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe), "FL start");
		zassert_ok(rstx_bcast_start(&f2, &f2_core, &fl_cfg, probe_cb,
					    &f2_probe), "F2 start");
		zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
					    &ts_probe), "TS start");
		advance_tfs(12);

		rstx_bcast_stats_get(&ts, &ts_st);
		rstx_bcast_stats_get(&fl, &fl_st);
		rstx_bcast_stats_get(&f2, &f2_st);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SYNCED, "arm %u: FL locked", arm);
		zassert_equal(rstx_bcast_state_get(&f2),
			      RSTX_BCAST_STATE_SYNCED, "arm %u: F2 locked", arm);
		zassert_true(fl_st.flood_rx > fl_st.beacons_rx,
			     "arm %u: FL heard one frame per timeframe, so "
			     "nothing here could deliver twice", arm);
		zassert_true(fl_del.count >= 5u,
			     "arm %u: FL was handed %u payloads", arm,
			     fl_del.count);
		zassert_equal(fl_del.count,
			      fl_st.beacons_rx - fl_probe.enter_synced,
			      "arm %u: FL was handed %u payloads over %u flood "
			      "timeframes it received in", arm, fl_del.count,
			      fl_st.beacons_rx - fl_probe.enter_synced);
		zassert_equal(f2_del.count,
			      f2_st.beacons_rx - f2_probe.enter_synced,
			      "arm %u: F2 was handed %u payloads over %u flood "
			      "timeframes it received in", arm, f2_del.count,
			      f2_st.beacons_rx - f2_probe.enter_synced);
		zassert_equal(ts_del.count, 0u,
			      "arm %u: the originator was handed %u payloads "
			      "of its own flood", arm, ts_del.count);
		if (sourced) {
			/* Asked once per opening, and every opening but the
			 * one still running put a beacon on air. */
			zassert_true(payload_seq == ts_st.beacons_tx ||
				     payload_seq == ts_st.beacons_tx + 1u,
				     "the source was asked %u times over %u "
				     "beacons", payload_seq, ts_st.beacons_tx);
			zassert_equal(fl_del.out_of_step, 0u,
				      "FL was handed %u payloads that were not "
				      "the next timeframe's", fl_del.out_of_step);
			zassert_equal(f2_del.out_of_step, 0u,
				      "F2 was handed %u payloads that were not "
				      "the next timeframe's", f2_del.out_of_step);
			zassert_true(fl_del.last <= payload_seq &&
				     fl_del.last + 1u >= payload_seq,
				     "FL's last payload %u is not the current "
				     "timeframe's %u", fl_del.last, payload_seq);
		} else {
			zassert_equal(fl_del.last, 0u,
				      "an unset source flooded %u", fl_del.last);
		}
		rstx_bcast_stop(&ts);
		rstx_bcast_stop(&fl);
		rstx_bcast_stop(&f2);
	}
}

/*
 * A reception whose source this node does not run is not relayed, and
 * under Glossy it still arms the relay of a payload the node already
 * holds. What the source rule withholds is the frame's octets, not the
 * reception.
 *
 * The follower holds the beacon's payload from slot 0 and relays it in
 * slot 1 with a budget of two; the originator transmits the beacon
 * alone, a payload that differs from timeframe to timeframe and is never
 * zero. In slot 2 a peer of no source airs a frame of this protocol's
 * length and counter and a zero payload, which the follower, whose
 * frames all announce a SHORT source, does not relay the octets of: its
 * slot 3 is its second relay of the beacon's payload, octet for octet -
 * the payload it was handed for the timeframe, which it took from the
 * beacon. The control is the same timeframe shape with slot 2 silent,
 * where slot 3 is a reception.
 */
ZTEST(bcast, test_a_foreign_source_reception_arms_the_held_relay)
{
	struct rstx_bcast_config ts_cfg, fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t ws, prev;
	unsigned int records;
	uint32_t relays;
	bool found_control = false;
	uint8_t handed[FRAME_PAYLOAD];

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_frames, 0, sizeof(fl_frames));
	payload_logs_reset();
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	raw_peer_up();
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0011u), "TS address");
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x0022u), "FL address");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 1;
	ts_cfg.payload_cb = seq_payload;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.mode = RSTX_BCAST_GLOSSY;
	fl_cfg.nslots = 4;
	fl_cfg.ntx = 2;
	fl_cfg.data_cb = log_data;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");
	for (unsigned int i = 0; i < 12u &&
	     rstx_bcast_state_get(&fl) != RSTX_BCAST_STATE_SYNCED; i++) {
		advance_tfs(1);
	}
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
	advance_tfs(3);

	/* The control: nothing in slot 2, so nothing arms slot 3. */
	for (unsigned int i = 0; i < fl_frames.count; i++) {
		const struct rstx_bcast_frame *f = &fl_frames.frames[i];

		if (f->outcome[0] != RSTX_BCAST_SLOT_RX_SYNC) {
			continue;
		}
		zassert_equal(f->outcome[1], RSTX_BCAST_SLOT_TX,
			      "frame %u: FL did not relay the beacon", i);
		zassert_not_equal(f->outcome[3], RSTX_BCAST_SLOT_TX,
				  "frame %u: FL relayed in slot 3 with nothing "
				  "received in slot 2", i);
		found_control = true;
	}
	zassert_true(found_control, "no control frame was recorded");

	/* The next slot-1 relay concludes, and the follower's slot-2
	 * reception is armed after it: the peer's frame goes at that
	 * window's slot start, carrying the counter of the timeframe it
	 * is aired into and the slot-2 TUC. */
	rstx_bcast_stats_get(&fl, &st);
	relays = st.relays_tx;
	prev = node_fl.last_listen_start;
	for (unsigned int spins = 0; spins < 4000u && st.relays_tx == relays;
	     spins++) {
		rstx_sim_advance(&ether, 64);
		rstx_bcast_stats_get(&fl, &st);
		if (st.relays_tx == relays) {
			prev = node_fl.last_listen_start;
		}
	}
	zassert_not_equal(st.relays_tx, relays, "FL never relayed");
	ws = node_window_start(&node_fl, prev);
	zassert_true(ws != 0u, "FL armed no slot-2 reception");
	records = fl_frames.count;
	raw_send_with_counter(ws + LISTEN_LEAD, st.last_counter,
			      2u * fl_cfg.action_slot_tu);
	for (unsigned int spins = 0; spins < 4000u &&
	     fl_frames.count == records; spins++) {
		rstx_sim_advance(&ether, 500);
	}
	zassert_true(fl_frames.count > records, "the timeframe never closed");
	{
		const struct rstx_bcast_frame *f =
			&fl_frames.frames[fl_frames.count - 1u];

		zassert_equal(f->outcome[2], RSTX_BCAST_SLOT_RX,
			      "the peer's frame was not received in slot 2 "
			      "(%u), so nothing below is about it",
			      f->outcome[2]);
		zassert_equal(f->outcome[3], RSTX_BCAST_SLOT_TX,
			      "a reception of a source FL does not run armed "
			      "no relay of the payload it held (slot 3 %u)",
			      f->outcome[3]);
	}
	{
		/* What the slot-3 relay carried: the payload of its own
		 * timeframe's beacon, which is what the follower was handed
		 * for the timeframe, and not the zeros the peer's frame of
		 * no source carried. The originator's buffer is no witness
		 * of it: its beacon spends its budget, so it opens the next
		 * timeframe and writes that one's payload at once. */
		const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED -
				     RSTX_CORE_HDR_AUX_SEC_LEN;
		const uint8_t *relay = NULL;
		uint16_t relay_len = rstx_sim_node_last_air(&node_fl, &relay,
							    NULL);

		for (unsigned int k = 0; k < FRAME_PAYLOAD; k++) {
			handed[k] = (uint8_t)(fl_del.last >> (8u * (k % 4u)));
		}
		zassert_equal(relay_len, hdr + FRAME_PAYLOAD,
			      "the relay is %u octets on air", relay_len);
		zassert_true(fl_del.count > 0u && fl_del.last != 0u,
			     "the follower was handed no payload, or a zero "
			     "one, so the comparison below cannot tell the "
			     "beacon's from the peer's");
		zassert_mem_equal(relay + hdr, handed, FRAME_PAYLOAD,
				  "the slot-3 relay does not carry the "
				  "beacon's payload");
		/* And it announces the originator's address rather than
		 * the follower's own: the relay passes the source of the
		 * frame it relays, unprotected as protected. */
		zassert_equal((uint16_t)relay[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] |
			      (uint16_t)((uint16_t)relay[
				RSTX_CORE_HDR_ADDRESSED_SRC_OFF + 1] << 8),
			      0x0011u, "the relay does not announce the "
			      "originator's address");
	}
}

/*
 * The counter a relay carries is the one the originator transmitted in
 * the same timeframe. The counter travels in the Core header, so what
 * this observes is the header the relaying node's Core wrote from the
 * counter it adopted; what the payload behind it carries is observed
 * where the originator floods a different payload in every timeframe.
 * The observer is the TS's own last_counter: flood_on_rx_end records
 * every successful reception's counter before the role split, so after
 * the slot-1 echo the TS's last_counter is whatever its followers
 * actually relayed - which must equal the counter the TS transmitted in
 * slot 0 of the same timeframe. Checked across two consecutive
 * timeframes, so frozen stale content in the relay CorePacket cannot
 * pass by coincidence: it would have to equal two consecutive counters
 * at once.
 */
ZTEST(bcast, test_relay_carries_the_received_payload)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st, prev;
	unsigned int verified = 0;
	uint64_t beacon_counter = 0;
	bool have_beacon = false;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	/* Two, so the TS listens for the echo in slot 1: its beacon
	 * spends one unit, and a node whose budget is spent listens no
	 * further. */
	ts_cfg.ntx = 2;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	flood_lock_two(&fl, NULL);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	/* Fine steps: a beacon TX end and its echo RX end are a whole
	 * action slot apart, so no 500-tick step contains both and the
	 * poll below sees them in order. */
	rstx_bcast_stats_get(&ts, &prev);
	for (unsigned int i = 0; i < 5000 && verified < 2; i++) {
		rstx_sim_advance(&ether, 500);
		rstx_bcast_stats_get(&ts, &st);
		if (st.beacons_tx != prev.beacons_tx) {
			/* Slot 0 concluded: last_counter is the counter
			 * this timeframe's beacon carried. */
			beacon_counter = st.last_counter;
			have_beacon = true;
		} else if (st.echoes_rx != prev.echoes_rx && have_beacon) {
			zassert_equal(st.last_counter, beacon_counter,
				      "echo carries %llu, beacon carried %llu",
				      (unsigned long long)st.last_counter,
				      (unsigned long long)beacon_counter);
			verified++;
		}
		prev = st;
	}
	zassert_equal(verified, 2, "echoes observed %u", verified);
}

/*
 * The TS's other copy: a committed packet's payload is frozen, so RoF's
 * later transmissions come from the relay CorePacket, which carries
 * the NEW beacon every timeframe only where flood_schedule_frame keeps
 * it for the relays. The observer is a follower that starts scanning
 * between the beacon and the relay: its scan window catches the slot-1 relay
 * first, so its first recorded counter IS the relay's content. Run
 * twice at different beacon counts, so frozen stale content cannot pass
 * by coincidence.
 */
static void rof_ts_relay_check(unsigned int beacons)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t expected;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 2;
	ts_cfg.mode = RSTX_BCAST_ROF;
	ts_cfg.action_slot_tu = RELAY_SLOT_TU;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 2;
	fl_cfg.mode = RSTX_BCAST_ROF;
	fl_cfg.action_slot_tu = RELAY_SLOT_TU;

	/* TS alone: every timeframe is a beacon in slot 0 and its RoF
	 * self-relay in slot 1, from the relay CorePacket. */
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	while (true) {
		rstx_bcast_stats_get(&ts, &st);
		if (st.beacons_tx >= beacons) {
			break;
		}
		rstx_sim_advance(&ether, 500);
	}
	/* Slot 0 just concluded; slot 1's relay is most of an action slot
	 * away, and a follower started NOW arms its whole-timeframe scan
	 * window well before it: the relay is the first frame that window
	 * can catch. */
	expected = st.last_counter;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	advance_tfs(2);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked on the relay");
	zassert_true(fl_probe.rx_records >= 1, "FL recorded no reception");
	zassert_equal(fl_probe.counters[0], expected,
		      "relay carried %llu, beacon carried %llu",
		      (unsigned long long)fl_probe.counters[0],
		      (unsigned long long)expected);
}

/*
 * The reserved interval. A protocol stops scheduling WITHIN the
 * interval it reserves: with duration_tu three timeframes long, the
 * node opens three and not four, then reports RSTX_BCAST_STATE_DONE
 * rather than going quiet - the liveness rule forbids leaving the Core
 * schedule empty silently, not leaving it empty.
 *
 * Two things are asserted beyond the count, because both are what make
 * a declared interval worth anything to whatever would be scheduled
 * next. The last timeframe is fully allocated when the node stops, so
 * the Core instance still accepts a timeframe afterwards; and the node
 * really has stopped - running the ether on for as long again produces
 * no further beacon.
 */
ZTEST(bcast, test_duration_stops_inside_the_reserved_interval)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	uint32_t beacons_at_stop;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(6);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	zassert_equal(ts_probe.last_state, RSTX_BCAST_STATE_DONE,
		      "the terminal state was not reported");

	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 3u,
		      "beacons_tx is %u, expected 3 - the interval is three "
		      "timeframes and a fourth would overrun it",
		      st.beacons_tx);
	beacons_at_stop = st.beacons_tx;

	/* Stopped, not merely quiet for a while. */
	advance_tfs(6);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, beacons_at_stop,
		      "beacons kept coming after the interval elapsed");

	/* The Core instance was left fully allocated: it still takes a
	 * timeframe, which is what the remainder skip exists for. */
	zassert_ok(rstx_core_schedule_timeframe(&ts_core, ts_cfg.timeframe_tu),
		   "Core refused a timeframe after the protocol stopped");
}

/*
 * Once the protocol has terminated, the node schedules no further
 * action for the rest of its interval. Read at the Core boundary rather
 * than from the protocol's own counters: a spy in front of the sink the
 * start installed counts every TX and RX command Core accepts, and the
 * count taken once the terminal state is reported is the count after as
 * long again. Two terminations, because they end the schedule at
 * different sites: the reserved interval running out (DONE) and the
 * bound on refused commits (STALLED). The skip that closes the last
 * timeframe is not an action, and the spy does not count it.
 */
ZTEST(bcast, test_no_action_is_scheduled_after_termination)
{
	struct rstx_bcast_config ts_cfg;
	struct sink_spy spy;
	unsigned int at_stop;

	/* DONE: a reserved interval of three timeframes. */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	sink_spy_on(&ts_core, &spy);
	advance_tfs(4);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state %u, expected DONE", rstx_bcast_state_get(&ts));
	zassert_true(spy.actions > 0u,
		     "no action was accepted before the stop, so the count "
		     "after it proves nothing");
	at_stop = spy.actions;
	advance_tfs(6);
	zassert_equal(spy.actions, at_stop,
		      "%u actions accepted after DONE",
		      spy.actions - at_stop);

	/* STALLED: every listening slot refused until the bound on
	 * refused frames is reached (test_refused_actions_bound_a_node_
	 * that_reports_normal is the arrangement). */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&lever, 0, sizeof(lever));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 12;
	ts_cfg.ntx = 6;
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS restart");
	sink_spy_on(&ts_core, &spy);
	rstx_bcast_frame_cb_set(&ts, refusal_lever_cb, &lever);
	zassert_not_null(ts.flood_packet_alt, "TS has no listening CorePacket");
	lever.held = ts.flood_packet_alt;
	ts.flood_packet_alt = NULL;
	advance_tfs(24u);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_STALLED,
		      "TS state %u, expected STALLED",
		      rstx_bcast_state_get(&ts));
	zassert_true(spy.actions > 0u,
		     "no beacon was accepted before the stall");
	at_stop = spy.actions;
	advance_tfs(8);
	zassert_equal(spy.actions, at_stop,
		      "%u actions accepted after STALLED",
		      spy.actions - at_stop);
	ts.flood_packet_alt = lever.held;
}

/* Every callback an instance runs, told apart by whether a termination
 * had been reported before it. */
struct term_probe {
	unsigned int terminal;	/* state callbacks reporting a terminal state */
	unsigned int after;	/* callbacks of any kind after the first of those */
	enum rstx_bcast_state state;	/* the terminal state reported */
};
static struct term_probe term;

static void term_cb(struct rstx_bcast *bcast, enum rstx_bcast_state state,
		    const struct rstx_bcast_stats *stats, void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(stats);
	ARG_UNUSED(user_data);
	if (term.terminal > 0u) {
		term.after++;
	}
	if (rstx_bcast_term_reason(state) != RSTX_BCAST_TERM_NONE) {
		term.terminal++;
		term.state = state;
	}
}

/* Counts a record handed over after the termination, and works the
 * refusal lever where one is passed. */
static void term_frame_cb(struct rstx_bcast *bcast,
			  const struct rstx_bcast_frame *frame, void *user_data)
{
	if (term.terminal > 0u) {
		term.after++;
	}
	if (user_data != NULL) {
		refusal_lever_cb(bcast, frame, user_data);
	}
}

/*
 * A termination is reported once, as the state callback's invocation
 * with the terminal state, whose `Reason` is rstx_bcast_term_reason()
 * of it - the end of the reserved interval NORMAL_TERMINATION, the
 * protocol's own stops EARLY_TERMINATION - and no callback of the
 * instance runs after it.
 *
 * Both paths here, run past the termination for several more
 * timeframes: the reserved interval running out (DONE), and every
 * listening slot refused until the bound on refused frames (STALLED).
 * The mapping itself is read for every state.
 */
ZTEST(bcast, test_a_termination_is_reported_once_with_its_reason)
{
	struct rstx_bcast_config ts_cfg;

	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_DONE),
		      RSTX_BCAST_TERM_NORMAL, "DONE is not NORMAL_TERMINATION");
	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_STALLED),
		      RSTX_BCAST_TERM_EARLY, "STALLED is not EARLY_TERMINATION");
	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_IDLE),
		      RSTX_BCAST_TERM_NONE, "IDLE terminates");
	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_SCANNING),
		      RSTX_BCAST_TERM_NONE, "SCANNING terminates");
	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_SYNCED),
		      RSTX_BCAST_TERM_NONE, "SYNCED terminates");
	zassert_equal(rstx_bcast_term_reason(RSTX_BCAST_STATE_RUNNING),
		      RSTX_BCAST_TERM_NONE, "RUNNING terminates");

	/* DONE: a reserved interval of three timeframes. */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&term, 0, sizeof(term));
	memset(&lever, 0, sizeof(lever));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, term_cb, NULL),
		   "TS start");
	rstx_bcast_frame_cb_set(&ts, term_frame_cb, NULL);
	advance_tfs(10);
	zassert_equal(term.terminal, 1u, "DONE reported %u times", term.terminal);
	zassert_equal(term.state, RSTX_BCAST_STATE_DONE,
		      "the termination reported was %u", term.state);
	zassert_equal(term.after, 0u,
		      "%u callbacks ran after the termination", term.after);

	/* STALLED: every listening slot refused until the bound on
	 * refused frames (test_refused_actions_bound_a_node_that_reports_
	 * normal is the arrangement). */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&term, 0, sizeof(term));
	memset(&lever, 0, sizeof(lever));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 12;
	ts_cfg.ntx = 6;
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, term_cb, NULL),
		   "TS restart");
	rstx_bcast_frame_cb_set(&ts, term_frame_cb, &lever);
	zassert_not_null(ts.flood_packet_alt, "TS has no listening CorePacket");
	lever.held = ts.flood_packet_alt;
	ts.flood_packet_alt = NULL;
	advance_tfs(30u);
	zassert_equal(term.terminal, 1u, "STALLED reported %u times",
		      term.terminal);
	zassert_equal(term.state, RSTX_BCAST_STATE_STALLED,
		      "the termination reported was %u", term.state);
	zassert_equal(term.after, 0u,
		      "%u callbacks ran after the termination", term.after);
	ts.flood_packet_alt = lever.held;
}

/* What the spy had counted each time a record was handed over. */
struct order_probe {
	const struct sink_spy *spy;
	uint32_t index[16];
	unsigned int timeframes[16];
	unsigned int count;
};

static void order_cb(struct rstx_bcast *bcast,
		     const struct rstx_bcast_frame *frame, void *user_data)
{
	struct order_probe *probe = user_data;

	ARG_UNUSED(bcast);
	if (probe->count < ARRAY_SIZE(probe->index)) {
		probe->index[probe->count] = frame->index;
		probe->timeframes[probe->count] = probe->spy->timeframes;
	}
	probe->count++;
}

/*
 * A frame's record is handed over BEFORE the next timeframe opens,
 * and that is an order no count of records can see: a record
 * delivered once the successor's first command has been issued
 * arrives once per frame too, and before anything of the successor
 * reaches the radio.
 *
 * What does see it is the event sequence. Each frame a lone timesync
 * node opens is one CORE_Schedule_Timeframe_Command, whose end reaches
 * the protocol's own sink, so a spy in front of that sink counts the
 * openings as they happen. The frame the start opened is ahead of the
 * spy, which makes the count at the hand-over of record k the number of
 * frames opened after it - k where the record precedes the opening
 * that follows its frame, k + 1 where it trails it.
 */
ZTEST(bcast, test_a_record_is_handed_over_before_the_next_frame_opens)
{
	struct rstx_bcast_config c;
	struct sink_spy spy;
	struct order_probe order = { .spy = &spy };

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "TS start");
	sink_spy_on(&ts_core, &spy);
	rstx_bcast_frame_cb_set(&ts, order_cb, &order);

	advance_tfs(8);
	zassert_true(order.count >= 6u,
		     "only %u record(s) were handed over", order.count);
	for (unsigned int k = 0; k < order.count &&
	     k < ARRAY_SIZE(order.index); k++) {
		zassert_equal(order.index[k], k,
			      "record %u carries index %u", k,
			      order.index[k]);
		zassert_equal(order.timeframes[k], k,
			      "record %u was handed over with %u frame(s) "
			      "opened after the start, so the frame after it "
			      "had already opened", k, order.timeframes[k]);
	}
	rstx_bcast_stop(&ts);
}

/*
 * The record is delivered once per completed frame "whatever happened
 * in it", and the frame in which the node STOPPED is the one a decoder
 * most wants. Delivery rides the next opening, so every exit that
 * reports a terminal state without opening another timeframe is a place
 * the last record can be lost - and there is more than one of them: the
 * reserved interval elapsing and the counter being spent return out of
 * `frame_open` ahead of the rotation, the opening bound gives up AFTER
 * it, and the refused-frames bound never reaches `frame_open` at all.
 *
 * Asserted through the count and the last record's own index rather
 * than through the count alone: a delivery that fired twice for one
 * timeframe would satisfy a count that only went up.
 */
ZTEST(bcast, test_the_frame_a_node_stops_in_is_reported)
{
	struct rstx_bcast_config ts_cfg;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&ts_frames, 0, sizeof(ts_frames));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	/* The earliest a client can register one: the first record is
	 * opened inside the start and the API takes the callback after
	 * it, so the observer sees every DELIVERY and not every opening. */
	rstx_bcast_frame_cb_set(&ts, frame_cb, &ts_frames);
	advance_tfs(6);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	zassert_equal(ts_frames.count, 3u,
		      "%u records for three completed timeframes: the frame "
		      "the node stopped in was never delivered",
		      ts_frames.count);
	zassert_equal(ts_frames.frames[2].index, 2u,
		      "the last record's index is %u, expected 2",
		      ts_frames.frames[2].index);
	zassert_equal(ts_frames.terminal, 1u,
		      "%u records delivered in the terminal state, expected "
		      "one: the frame the interval ended in",
		      ts_frames.terminal);
	/* The record says what the node was DOING in that timeframe, not
	 * how it ended: the terminal state is what the callback reports
	 * immediately after, and a record that carried it would mean
	 * something different from every other record. */
	zassert_equal(ts_frames.frames[2].state,
		      (uint8_t)RSTX_BCAST_STATE_RUNNING,
		      "the last record's state is %u: it should name the "
		      "condition the timeframe ran under",
		      ts_frames.frames[2].state);
}

/*
 * The second terminal exit: a node that stops because it can commit
 * nothing owes the same last record as one that stops because its
 * interval elapsed. The two are reached from different places - this
 * one never returns to `frame_open` at all - so a rule written at the
 * reserved interval's exit alone would not hold here.
 *
 * The follower locks first, so the stall is post-start and an observer
 * has had somewhere to register: a node that stalls INSIDE
 * `rstx_bcast_start` reports to a frame callback the API does not let
 * a caller install until the call has returned.
 */
ZTEST(bcast, test_the_frame_a_stalled_node_stops_in_is_reported)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	unsigned int before;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_frames, 0, sizeof(fl_frames));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	rstx_bcast_frame_cb_set(&fl, frame_cb, &fl_frames);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	flood_lock_two(&fl, NULL);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	before = fl_frames.count;
	rstx_sim_node_set_fail_arms(&node_fl, RSTX_SIM_FAIL_ARMS_ALWAYS);
	advance_tfs(12);

	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL state is %u, expected STALLED",
		      rstx_bcast_state_get(&fl));
	zassert_true(fl_frames.count > before,
		     "%u records before the stall and %u after: the node "
		     "delivered nothing at all once the arms began failing",
		     before, fl_frames.count);
	/* The discriminating half, and the reason the count above is not
	 * enough: this stall is declared from inside `frame_open`, after
	 * the rotation that opened the record it ends. The rotations
	 * before it deliver records either way, so what says the LAST
	 * one was handed over is that it arrived while the instance
	 * already read STALLED - which no opening can produce. */
	zassert_equal(fl_frames.terminal, 1u,
		      "%u records delivered in the terminal state, expected "
		      "one: the frame the node stalled in", fl_frames.terminal);
	/* Every record this observer saw, in order and once each: the
	 * close runs at a second site now, and a record delivered twice
	 * would raise the count without moving the index. */
	zassert_equal(fl_frames.frames[fl_frames.count - 1u].index,
		      fl_frames.count - 1u,
		      "last index %u against %u records",
		      fl_frames.frames[fl_frames.count - 1u].index,
		      fl_frames.count);
}

/*
 * A timeframe an opening WASTED is charged to the reserved interval
 * like any other. The ledger is charged by every timeframe command,
 * and what this reaches is the path on which the repair is not the
 * retry loop's: an action the RAL refuses at its arm is concluded from
 * inside the command that queued it, and that conclusion runs the slot
 * chain to a fresh `frame_open`, whose own timeframe command charges
 * the timeframe it then opens. The retry loop's path, a refusal
 * returned by Core, is
 * test_a_retried_opening_is_charged_to_the_reserved_interval's.
 *
 * One refused arm separates the two readings. With `duration_tu` three
 * timeframes long `test_duration_stops_inside_the_reserved_interval`
 * puts three beacons on air;
 * here the second timeframe carries none, so the interval holds two -
 * a node whose repairs were free would still send three, over four
 * timeframes of somebody else's grid.
 */
ZTEST(bcast, test_a_wasted_opening_is_charged_to_the_reserved_interval)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	/* The subject is not the sleep (no_wake_alarm). */
	no_wake_alarm(&ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	/* One action per timeframe, so refusing one arm is refusing
	 * everything that timeframe was opened for. */
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	/* The SECOND cycle's only action is refused at the arm. The RAL
	 * refuses at ITS intake, so Core concludes the action from
	 * inside the command that queued it and the slot chain re-enters
	 * frame_open, whose timeframe command charges the timeframe it
	 * then opens - not the outer retry loop, which a refusal
	 * returned by Core would reach. */
	rstx_sim_node_set_fail_arms(&node_ts, 1);
	advance_tfs(8);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.rearms >= 1u,
		     "no opening was repaired, so nothing distinguishes the"
		     " two ledgers");
	zassert_equal(st.beacons_tx, 2u,
		      "beacons_tx is %u, expected 2 - the wasted opening"
		      " spent one of the interval's three timeframes",
		      st.beacons_tx);

	/* And the interval really is over: the node is stopped rather
	 * than quiet, and Core is left able to take a timeframe. */
	advance_tfs(6);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 2u,
		      "beacons kept coming after the interval elapsed");
	zassert_ok(rstx_core_schedule_timeframe(&ts_core, ts_cfg.timeframe_tu),
		   "Core refused a timeframe after the protocol stopped");
}

/* The slot-0 CorePacket swapped out for one attempt: which record's
 * hand-over swaps it, the packet held meanwhile, and one Core refuses -
 * octets for the payload write and no PacketBuffer behind them. */
static uint32_t packet_swap_at;
static struct rstx_core_packet *packet_held;
static uint8_t packet_refused_octets[RSTX_CORE_MAX_DATA_LEN_LIMIT];
static struct rstx_core_packet packet_refused;

static void packet_swap_reset(uint32_t at)
{
	packet_swap_at = at;
	packet_held = NULL;
	memset(&packet_refused, 0, sizeof(packet_refused));
	packet_refused.data = packet_refused_octets;
}

static void packet_swap_frame_cb(struct rstx_bcast *bcast,
				 const struct rstx_bcast_frame *frame,
				 void *user_data)
{
	ARG_UNUSED(user_data);
	if (frame->index == packet_swap_at) {
		packet_held = bcast->packet;
		bcast->packet = &packet_refused;
	}
}

/* Hands the real CorePacket back the moment Core reports the refusal of
 * the request that named the refused one, so the request after it runs
 * on the real one. */
struct refusal_restore {
	rstx_core_event_cb_t inner;
	void *inner_user;
	struct rstx_bcast *bcast;
};
static struct refusal_restore restore;

static void refusal_restore_sink(struct rstx_core *core,
				 const struct rstx_core_event *event,
				 void *user_data)
{
	struct refusal_restore *r = user_data;

	if (event->id == RSTX_CORE_EVT_COMMAND_STATUS &&
	    event->command_status.command_status != RSTX_CORE_ACCEPTED &&
	    r->bcast->packet == &packet_refused) {
		r->bcast->packet = packet_held;
	}
	r->inner(core, event, r->inner_user);
}

static void refusal_restore_on(struct rstx_core *core,
			       struct rstx_bcast *bcast)
{
	restore.inner = core->event_cb;
	restore.inner_user = core->user_data;
	restore.bcast = bcast;
	core->event_cb = refusal_restore_sink;
	core->user_data = &restore;
}

/*
 * An opening retried after Core refused it is charged to the reserved
 * interval like any other, and so is the timeframe it was refused in,
 * which Core accepted.
 *
 * A follower alone on the ether scans: every cycle is its discovery step
 * and its discovery window, two timeframes, and an interval of three
 * cycles holds three of them. In one cycle Core refuses the window's
 * reception at its intake - the one public route to that refusal is a
 * CorePacket Core does not hold, and the window's CorePacket is
 * `packet`, @note internal, so it is pointed at such a CorePacket for
 * exactly one request - and the opening is retried with the window alone,
 * the step already spent. Two arms: the refusal in the LAST cycle the
 * interval holds, where the retry does not fit and the node stops, and
 * in the one before it, where the retry leaves too little for a third
 * cycle. A node that charged its retry nothing opens one more window
 * than the interval holds.
 */
ZTEST(bcast, test_a_retried_opening_is_charged_to_the_reserved_interval)
{
	for (unsigned int arm = 0; arm < 2u; arm++) {
		struct rstx_bcast_config fl_cfg;
		struct rstx_bcast_stats st;
		struct sink_spy spy;
		uint64_t cycle;

		rstx_sim_config_default(&cfg);
		rstx_sim_ether_init(&ether, &cfg);
		stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
		no_wake_alarm(&fl_core_port);
		/* Record k is handed over as cycle k + 2 opens: the third
		 * cycle in the first arm, the second in the other. */
		packet_swap_reset((arm == 0u) ? 1u : 0u);

		rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
		fl_cfg.nslots = 1;
		fl_cfg.ntx = 1;
		zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE,
						(uint32_t)TU_TICKS), "FL tu size");
		fl_cfg.scan_step_tu = (uint32_t)(rstx_core_scan_blind_ticks(
			&fl_core, fl_cfg.scan_slot_tu, FRAME_PAYLOAD) /
			TU_TICKS + 1u);
		cycle = (uint64_t)fl_cfg.scan_step_tu + fl_cfg.scan_slot_tu;
		fl_cfg.duration_tu = (uint32_t)(3u * cycle);
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
			   "arm %u: FL start", arm);
		sink_spy_on(&fl_core, &spy);
		refusal_restore_on(&fl_core, &fl);
		rstx_bcast_frame_cb_set(&fl, packet_swap_frame_cb, NULL);
		advance_tfs(12);

		rstx_bcast_stats_get(&fl, &st);
		zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_DONE,
			      "arm %u: FL state %u, expected DONE", arm,
			      rstx_bcast_state_get(&fl));
		zassert_true(packet_held != NULL && fl.packet == packet_held,
			     "arm %u: the refusal under test did not happen as "
			     "arranged", arm);
		zassert_equal(st.rearms, 1u,
			      "arm %u: %u openings retried", arm, st.rearms);
		/* After the start's cycle: two timeframes a cycle, and the
		 * refused cycle's window once more in the second arm, where
		 * the retry fits. */
		zassert_equal(spy.timeframes, (arm == 0u) ? 4u : 3u,
			      "arm %u: %u timeframes opened after the start's "
			      "cycle, over an interval of three cycles", arm,
			      spy.timeframes);
		rstx_bcast_stop(&fl);
	}
}

/* Records each timeframe and swaps the slot-0 CorePacket at its record. */
static void swap_and_log_frame_cb(struct rstx_bcast *bcast,
				  const struct rstx_bcast_frame *frame,
				  void *user_data)
{
	frame_cb(bcast, frame, user_data);
	packet_swap_frame_cb(bcast, frame, NULL);
}

/*
 * Core's refusal of a flood's FIRST action is taken as a refusal of any
 * later one - the index is allocated with a skip, the request spends
 * none of the budget, and the flood goes on from index 1 inside the
 * same timeframe - rather than as a refused opening that is abandoned
 * and retried. The timeframe stays charged to the reserved interval,
 * since Core accepted it and it runs.
 *
 * The originator floods under Robust Flooding with a budget of two over
 * three slots and an interval of four timeframes. In the last of them
 * its beacon is refused (`packet`, @note internal, pointed for one
 * request at a CorePacket Core does not hold, the one public route to
 * that refusal); it relays its payload in slots 1 and 2, which a budget
 * spent by the refused beacon would not buy twice, counts one refused
 * request and no retried opening, and stops after that timeframe.
 */
ZTEST(bcast, test_a_refused_first_action_is_skipped_and_the_flood_goes_on)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	struct sink_spy spy;
	const struct rstx_bcast_frame *last;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_frames, 0, sizeof(ts_frames));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	no_wake_alarm(&ts_core_port);
	/* Record 2 is handed over as the fourth timeframe opens. */
	packet_swap_reset(2u);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 3;
	ts_cfg.ntx = 2;
	ts_cfg.mode = RSTX_BCAST_ROF;
	ts_cfg.duration_tu = 4u * ts_cfg.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");
	sink_spy_on(&ts_core, &spy);
	refusal_restore_on(&ts_core, &ts);
	rstx_bcast_frame_cb_set(&ts, swap_and_log_frame_cb, &ts_frames);
	advance_tfs(8);

	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state %u, expected DONE", rstx_bcast_state_get(&ts));
	zassert_true(packet_held != NULL && ts.packet == packet_held,
		     "the refusal under test did not happen as arranged");
	zassert_equal(ts_frames.count, 4u, "%u records for four timeframes",
		      ts_frames.count);
	last = &ts_frames.frames[3];
	zassert_equal(last->outcome[0], RSTX_BCAST_SLOT_REFUSED,
		      "the refused beacon's slot reads %u", last->outcome[0]);
	zassert_equal(last->outcome[1], RSTX_BCAST_SLOT_TX,
		      "the flood did not go on at index 1 (%u)", last->outcome[1]);
	zassert_equal(last->outcome[2], RSTX_BCAST_SLOT_TX,
		      "the refused beacon spent the budget (slot 2 %u)",
		      last->outcome[2]);
	zassert_equal(st.refusals, 1u, "%u refused requests counted",
		      st.refusals);
	zassert_equal(st.rearms, 0u,
		      "%u openings retried: the refusal was taken as one of "
		      "the opening", st.rearms);
	zassert_equal(st.beacons_tx, 3u, "%u beacons", st.beacons_tx);
	zassert_equal(spy.timeframes, 3u,
		      "%u timeframes opened after the start's, over an interval "
		      "of four", spy.timeframes);
}

/*
 * Both bounds are the configured `max_refused_timeframes`, the
 * protocol's BCAST_MAX_REFUSED_TIMEFRAMES, and the opening the start
 * makes counts towards the first.
 *
 * At a value of two: a follower whose radio refuses exactly two arms
 * stalls having made two openings in all, the start's and one retry, so
 * its start returns the failure - where the start's opening went
 * uncounted a third would find the radio working and the node would
 * never stall - while one whose radio refuses one recovers before the
 * bound. Two rather than more, because each of these openings is a scan
 * cycle scheduled ahead of the clock, and the third fits the schedule
 * Core holds where a later one would be refused for its capacity and
 * stall the node either way. And at a value of three, an originator
 * whose every listening request Core refuses stalls after three
 * timeframes carrying a refusal (the arrangement of
 * test_refused_actions_bound_a_node_that_reports_normal).
 */
ZTEST(bcast, test_the_refusal_bound_is_the_configured_attribute)
{
	struct rstx_bcast_config fl_cfg, ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_equal(fl_cfg.max_refused_timeframes, 16u,
		      "the default bound is %u", fl_cfg.max_refused_timeframes);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	fl_cfg.max_refused_timeframes = 2;
	rstx_sim_node_set_fail_arms(&node_fl, 2);
	zassert_true(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL) < 0,
		     "FL started through two refused openings at a bound of "
		     "two, so the start's was not counted");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_STALLED,
		      "FL not stalled");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.rearms, 1u,
		      "FL repeated %u openings before stalling", st.rearms);
	rstx_sim_node_set_fail_arms(&node_fl, 0);
	rstx_bcast_stop(&fl);

	/* The control: one refused, and the second opening reaches the
	 * radio before the bound. */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	rstx_sim_node_set_fail_arms(&node_fl, 1);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "FL stalled before the bound");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL state %u after one refused opening",
		      rstx_bcast_state_get(&fl));
	rstx_bcast_stop(&fl);

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&lever, 0, sizeof(lever));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 12;
	ts_cfg.ntx = 6;
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	ts_cfg.max_refused_timeframes = 3;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");
	rstx_bcast_frame_cb_set(&ts, refusal_lever_cb, &lever);
	zassert_not_null(ts.flood_packet_alt, "TS has no listening CorePacket");
	lever.held = ts.flood_packet_alt;
	ts.flood_packet_alt = NULL;
	advance_tfs(8u);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_STALLED,
		      "TS state %u, expected STALLED", rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.refused_frames, 3u,
		      "TS stalled after %u refused timeframes at a bound of "
		      "three", st.refused_frames);
	ts.flood_packet_alt = lever.held;
}

/* The stack depth each record is handed over at, in order. */
static uintptr_t record_depth[24];
static unsigned int record_depths;

static void swap_and_depth_frame_cb(struct rstx_bcast *bcast,
				    const struct rstx_bcast_frame *frame,
				    void *user_data)
{
	packet_swap_frame_cb(bcast, frame, user_data);
	if (record_depths < ARRAY_SIZE(record_depth)) {
		record_depth[record_depths++] =
			(uintptr_t)__builtin_frame_address(0);
	}
}

/*
 * A timeframe whose every action Core refuses at its intake ends inside
 * the schedule command that opened it, and the next timeframe is opened
 * once that command has returned rather than from inside it - one deep
 * however many end that way - and each counts against the bound on
 * refused timeframes as any timeframe carrying a refusal does.
 *
 * The originator floods one slot per timeframe, so its beacon is each
 * timeframe's only action, and from its second timeframe on the
 * beacon's CorePacket, `packet` (@note internal), is one Core does not
 * hold - the one public route to that refusal. At a bound of three the
 * node stalls on its third refused timeframe: these timeframes are all
 * opened at one instant, ahead of the clock, and three of them fit the
 * schedule Core holds, so the bound and not Core's capacity ends the
 * run. Every record handed over as a timeframe opens is handed over at
 * the stack depth of the first: opened from inside the command, each
 * would be one opening's frames deeper than the one before. The last
 * record is the one handed over ahead of the stall's report,
 * from inside the chain, and is not compared.
 */
ZTEST(bcast, test_a_timeframe_refused_whole_opens_the_next_after_its_command)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	packet_swap_reset(0u);
	record_depths = 0u;

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.max_refused_timeframes = 3;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_bcast_frame_cb_set(&ts, swap_and_depth_frame_cb, NULL);
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_STALLED,
		      "TS state %u, expected STALLED", rstx_bcast_state_get(&ts));
	zassert_true(packet_held != NULL,
		     "the refusal under test did not happen as arranged");
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 1u, "%u beacons on air", st.beacons_tx);
	zassert_equal(st.refused_frames, 3u,
		      "stalled after %u refused timeframes at a bound of three",
		      st.refused_frames);
	zassert_equal(record_depths, st.refused_frames + 1u,
		      "%u records for %u refused timeframes and the one before",
		      record_depths, st.refused_frames);
	for (unsigned int i = 1; i + 1u < record_depths; i++) {
		zassert_equal(record_depth[i], record_depth[0],
			      "record %u handed over %ld octets from the "
			      "first's: the timeframe was opened from inside "
			      "its predecessor's command", i,
			      (long)(record_depth[0] - record_depth[i]));
	}
	ts.packet = packet_held;
	rstx_bcast_stop(&ts);
}

/* The last record handed over, whether one carrying a refused first
 * action has been, and what the node's report of scanning again found. */
static uint32_t lock_last_record;
static bool lock_refused_seen;
static unsigned int lock_scan_reports;
static bool lock_scan_after_record;

static void lock_loss_frame_cb(struct rstx_bcast *bcast,
			       const struct rstx_bcast_frame *frame,
			       void *user_data)
{
	packet_swap_frame_cb(bcast, frame, user_data);
	if (frame->outcome[0] == RSTX_BCAST_SLOT_REFUSED) {
		lock_refused_seen = true;
	}
	lock_last_record = frame->index;
}

static void lock_loss_cb(struct rstx_bcast *bcast, enum rstx_bcast_state state,
			 const struct rstx_bcast_stats *stats, void *user_data)
{
	probe_cb(bcast, state, stats, user_data);
	if (state == RSTX_BCAST_STATE_SCANNING && packet_held != NULL) {
		if (lock_scan_reports++ == 0u) {
			lock_scan_after_record = lock_refused_seen;
		}
	}
}

/*
 * A follower that loses its lock at the end of a timeframe Core refused
 * whole - inside the schedule command that opened it - returns to
 * scanning and reports the transition once the scan cycle it asked for
 * is open, as it does where the lock is lost at an end event.
 *
 * The follower floods one slot per timeframe and gives up its lock
 * after one timeframe without a reception. Once it has locked, the
 * reception opening its next timeframe is refused at Core's intake
 * (`packet`, @note internal, pointed for that one request at a
 * CorePacket Core does not hold, the one public route to that refusal),
 * so that timeframe ends inside its opening's command having received
 * nothing. The record of it is handed over as the scan cycle opens, so
 * a report of SCANNING made before that cycle was opened arrives ahead
 * of the record; made once it is open, the record is in hand.
 */
ZTEST(bcast, test_a_lock_lost_inside_a_refused_opening_is_reported_after_it)
{
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	packet_swap_reset(UINT32_MAX);
	lock_last_record = 0u;
	lock_refused_seen = false;
	lock_scan_reports = 0u;
	lock_scan_after_record = false;

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	fl_cfg.resync_threshold = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, lock_loss_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_bcast_frame_cb_set(&fl, lock_loss_frame_cb, NULL);
	advance_tfs(8);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not lock (state %u)", rstx_bcast_state_get(&fl));

	/* The record handed over next is handed over as the timeframe
	 * whose reception is refused opens. */
	refusal_restore_on(&fl_core, &fl);
	packet_swap_at = lock_last_record + 1u;
	advance_tfs(4);

	zassert_true(packet_held != NULL && fl.packet == packet_held,
		     "the refusal under test did not happen as arranged");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.resyncs, 1u, "FL gave up its lock %u times",
		      st.resyncs);
	zassert_equal(lock_scan_reports, 1u,
		      "the return to scanning was reported %u times",
		      lock_scan_reports);
	zassert_true(lock_scan_after_record,
		     "SCANNING was reported before the refused timeframe's "
		     "record was handed over, so before the scan cycle it "
		     "asked for was opened");
	rstx_bcast_stop(&fl);
	rstx_bcast_stop(&ts);
}

/*
 * The first cycle is charged before any action in it is requested, so
 * the one cycle `frame_open` never opens is counted by the time a
 * refusal drives the chain back into the bound.
 *
 * `rstx_bcast_start` opens its own cycle and issues the first schedule
 * command itself. A request the RAL refuses at its arm is concluded
 * from inside that command, and that conclusion runs the slot chain to
 * a fresh `frame_open` before the command returns. The bound there
 * reads the ledger, so a ledger charged after the command is read as
 * empty by the very call the refusal drove to it and admits a second
 * cycle - which, where the declared interval is exactly one cycle wide,
 * begins at the reservation's own end instant and puts a beacon's whole
 * airtime outside it.
 *
 * The refusal is injected BEFORE the start call, which is what separates
 * this from `test_a_wasted_opening_is_charged_to_the_reserved_interval`
 * above: that one refuses the SECOND cycle's arm, reached from inside
 * the running chain, where the timeframe re-entered from was charged by
 * the timeframe command that opened it.
 *
 * The oracle is the air. An interval one cycle wide whose only opening
 * is wasted terminates having transmitted nothing, which is what the
 * interval declared; the control arm below runs the same configuration
 * without the refusal and does put its beacon on air inside the
 * reservation, so the zero is the refusal's doing rather than the
 * configuration's.
 */
ZTEST(bcast, test_a_refused_first_arm_stays_inside_the_reserved_interval)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	uint64_t anchor;
	uint64_t reserved_end;

	/* Control: the same configuration, nothing refused. The bound is
	 * anchored on the instant the start call READ, which is before
	 * the reservation opens - so comparing the beacon against it is
	 * a question about the beacon and not an identity. */
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = ts_cfg.timeframe_tu;
	anchor = rstx_sim_now(&ether);
	reserved_end = anchor + (uint64_t)ts_cfg.duration_tu * TU_TICKS;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start (control)");
	advance_tfs(4);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 1u,
		      "control put %u beacons on air, expected 1 - without"
		      " one the refusal arms below assert nothing",
		      st.beacons_tx);
	/* The reservation opens at the TREF the start anchors, which is
	 * the start headroom past the instant above, so this bound is
	 * loose by exactly that headroom and the beacon is inside it by
	 * more. A beacon armed at the first instant of the cycle AFTER
	 * the interval fails it, which is the case the refusal arms are
	 * about. */
	zassert_true(node_ts.last_tx_pta < reserved_end,
		     "the control's beacon at %llu is not inside a"
		     " reservation ending at %llu",
		     (unsigned long long)node_ts.last_tx_pta,
		     (unsigned long long)reserved_end);
	rstx_bcast_stop(&ts);

	/* One slot per timeframe: refusing one arm exhausts the first
	 * timeframe from inside the start call. */
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = ts_cfg.timeframe_tu;
	rstx_sim_node_set_fail_arms(&node_ts, 1);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start (one slot)");
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 0u,
		      "beacons_tx is %u, expected 0 - the interval held one"
		      " cycle and that cycle's only opening was wasted",
		      st.beacons_tx);
	zassert_equal(node_ts.last_tx_pta, 0ull,
		      "a transmission was armed at %llu; the reservation ends"
		      " at %llu and the protocol owed it nothing",
		      (unsigned long long)node_ts.last_tx_pta,
		      (unsigned long long)reserved_end);
	/* The interval is over rather than merely quiet, and the Core
	 * instance is left able to take a timeframe. */
	advance_tfs(6);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 0u, "beacons came after the interval");
	zassert_ok(rstx_core_schedule_timeframe(&ts_core, ts_cfg.timeframe_tu),
		   "Core refused a timeframe after the protocol stopped");
	rstx_bcast_stop(&ts);

	/* The shipped layout reaches the same seam when the whole first
	 * timeframe's slot chain is refused: the threshold is the number
	 * of slots, not the transmission budget. */
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.duration_tu = ts_cfg.timeframe_tu;
	rstx_sim_node_set_fail_arms(&node_ts, ts_cfg.nslots);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start (shipped layout)");
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE at the shipped layout",
		      rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 0u,
		      "beacons_tx is %u at the shipped layout, expected 0",
		      st.beacons_tx);
	zassert_equal(node_ts.last_tx_pta, 0ull,
		      "a transmission was armed at %llu at the shipped"
		      " layout; the reservation ends at %llu",
		      (unsigned long long)node_ts.last_tx_pta,
		      (unsigned long long)reserved_end);
	rstx_bcast_stop(&ts);
}

/*
 * The ledger is asked as a REMAINING SPAN and not as a sum, because the
 * reserved interval and the tally of it are both 32 bits: a declared
 * interval near the type's end carries the sum past it, and a node that
 * asked the question that way would open the very cycle the bound
 * refuses.
 *
 * The state that separates the two forms is not one this suite can
 * drive to. It needs a `duration_tu` within one cycle span of the type's
 * maximum, and `elapsed_tu` is only ever advanced one cycle span at a
 * time by `frame_open` itself, so walking the ledger there is roughly
 * 2^32 TU of simulated time. This test therefore WRITES `elapsed_tu`,
 * which the header documents as internal and describes as the TU of the
 * reserved interval already opened: one short of the declared interval
 * is a value the field really takes, and nothing but this assignment
 * reaches it here. What is asserted afterwards is the state the protocol
 * reports and what it put on air, never the field.
 */
ZTEST(bcast, test_the_duration_ledger_refuses_a_cycle_that_would_wrap)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	uint32_t beacons_at_stop;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	/* An interval at the end of the type, so the sum a naive ledger
	 * would form is the one that carries past it. */
	ts_cfg.duration_tu = UINT32_MAX;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(2);

	/* One TU short of the interval: the next cycle cannot fit, and a
	 * ledger that added would wrap instead of noticing. The timeframe
	 * already open is not touched by this - the bound is asked when
	 * the NEXT one would open - so the beacon it owes still flies. */
	ts.elapsed_tu = UINT32_MAX - 1u;
	advance_tfs(4);

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE - a cycle that cannot "
		      "fit in what remains of the interval was opened",
		      rstx_bcast_state_get(&ts));
	zassert_equal(ts_probe.last_state, RSTX_BCAST_STATE_DONE,
		      "the terminal state was not reported");

	/* Stopped, not merely quiet: a ledger that wrapped would keep
	 * opening cycles, since every sum after the first is small. */
	rstx_bcast_stats_get(&ts, &st);
	beacons_at_stop = st.beacons_tx;
	advance_tfs(8);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, beacons_at_stop,
		      "beacons_tx is %u against %u at the stop: cycles past "
		      "the interval kept going on air",
		      st.beacons_tx, beacons_at_stop);
}

/*
 * The start headroom's terms beyond the lead, in system ticks: the
 * start's own work (17), the margin (3) and the clock's own tick (1),
 * literal here so the figures the protocol carries are pinned rather
 * than read back. The simulator declares an integer ratio of 488
 * radio ticks per system tick, so Core anchors a reference at the
 * system tick's start and the arithmetic below is exact.
 */
#define START_TERMS_SYS 21ull
#define SYS_TICKS 488ull

/* The derived headroom in radio ticks for a transmit lead of `lead`:
 * the lead in whole system ticks rounded up, plus the terms above. */
static uint64_t start_headroom_ticks(uint64_t lead)
{
	return ((lead + SYS_TICKS - 1ull) / SYS_TICKS + START_TERMS_SYS) *
	       SYS_TICKS;
}

/* Ticks the payload source moves the clock by at its first call, which
 * is inside the start's window: after the clock read, before the
 * beacon's intake. The application's callback stands in for the
 * start's own work, of which the part spends some and this oracle none. */
static uint64_t start_work_ticks;
static bool start_work_spent;

static void start_work_payload(struct rstx_bcast *b, uint8_t *payload,
			       uint8_t len, void *user)
{
	ARG_UNUSED(b);
	ARG_UNUSED(user);
	memset(payload, 0, len);
	if (!start_work_spent) {
		start_work_spent = true;
		/* Nothing is armed on this one-node ether yet, so the
		 * advance moves the clock and dispatches nothing. */
		rstx_sim_advance(&ether, start_work_ticks);
	}
}

/*
 * Start a lone timesync node against a RAL serving `lead`, with `cal`
 * ticks of transmit calibration stored and `work` ticks spent inside
 * the start's window, and report whether its first beacon reached the
 * air in the first timeframe. Where it did, its PTA is held to the
 * derived anchor exactly; either way the next timeframe's beacon arms,
 * a whole timeframe further out.
 */
static bool start_lead_check(uint32_t lead, uint32_t cal, uint64_t work)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;
	uint64_t t0;
	uint64_t anchor;
	uint64_t pta;
	bool aired;

	rstx_sim_config_default(&cfg);
	cfg.min_schedule_lead = lead;
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	if (cal != 0u) {
		zassert_ok(rstx_ral_conf_set(&ts_ral,
					     RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
					     cal), "calibration %u", cal);
	}
	start_work_ticks = work;
	start_work_spent = false;

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.payload_cb = start_work_payload;
	t0 = rstx_sim_now(&ether);
	anchor = t0 / SYS_TICKS * SYS_TICKS +
		 start_headroom_ticks((uint64_t)lead + cal);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start at lead %u", lead);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS state %u at lead %u", rstx_bcast_state_get(&ts),
		      lead);
	zassert_true(start_work_spent, "the start asked for no payload, so "
		     "no work was spent inside its window");
	/* Read here, before the clock runs on: the first beacon is armed
	 * inside the start call, and the next timeframe's is armed before
	 * a timeframe has passed wherever the lead is long. */
	pta = node_ts.last_tx_pta;

	advance_tfs(1);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx <= 1u, "%u beacons in one timeframe",
		     st.beacons_tx);
	aired = st.beacons_tx == 1u;
	if (aired) {
		/* The simulator's PTA lead is zero, so the floor of
		 * `coreTxOffset` the start writes adds nothing and the
		 * beacon's `tx_at` is the anchor itself; the radio starts
		 * a stored calibration earlier than that, which is where
		 * the simulator records the PTA. */
		zassert_equal(pta, anchor - cal,
			      "lead %u, calibration %u: the first beacon at "
			      "%llu, the derived anchor at %llu", lead, cal,
			      (unsigned long long)pta,
			      (unsigned long long)(anchor - cal));
	}
	advance_tfs(1);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, aired ? 2u : 1u,
		      "%u beacons after two timeframes at lead %u",
		      st.beacons_tx, lead);
	rstx_bcast_stop(&ts);
	return aired;
}

/*
 * A starting node anchors its initial TREF the start headroom ahead of
 * the instant the start call reads, and the headroom is derived from the
 * lead the RAL serves: the transmit intake's lead, `radioSchedulingLead`
 * with the stored transmit calibration in it, read from the RAL when the
 * start runs, plus the start's own work, a margin and the clock's own
 * tick. So the first beacon arms whatever lead the port serves - the
 * simulator's default, the eight system ticks a fixed headroom carried,
 * one tick past them, a lead longer than every term together - and with
 * a calibration stored, at exactly the derived anchor each time. The
 * count is the observer for whether it aired: the first timeframe's
 * record is rotated inside the start call itself, before any record
 * observer can attach.
 */
ZTEST(bcast, test_start_anchors_clear_of_the_port_lead)
{
	zassert_true(start_lead_check(640u, 0u, 0u), "default lead");
	zassert_true(start_lead_check(8u * 488u, 0u, 0u),
		     "eight system ticks of lead");
	zassert_true(start_lead_check(8u * 488u + 1u, 0u, 0u),
		     "one tick past eight system ticks of lead");
	zassert_true(start_lead_check(20000u, 0u, 0u), "a long lead");
	zassert_true(start_lead_check(640u, 5000u, 0u),
		     "a calibration stored");
}

/*
 * The headroom holds the start's own work, and no more than its terms
 * say. Work spent inside the start's window - after the clock read and
 * before the first beacon's intake - up to what the anchor leaves over
 * the lead still arms the first beacon, at its intake's exact bound,
 * and one tick more leaves the RAL refusing it as too close, so the
 * first timeframe's slot 0 fails and the next timeframe's beacon arms.
 * Read from both sides at a lead that is not a whole number of system
 * ticks, which is where the lead's rounding shows, and again with a
 * transmit calibration stored, which the intake adds to the lead and
 * the headroom therefore has to carry.
 */
ZTEST(bcast, test_start_headroom_holds_the_start_work)
{
	const uint32_t lead = 8u * 488u + 1u;
	const uint32_t cal = 5000u;
	uint64_t slack;

	slack = start_headroom_ticks(lead) - lead;
	zassert_true(start_lead_check(lead, 0u, slack),
		     "work of %llu ticks inside the window",
		     (unsigned long long)slack);
	zassert_false(start_lead_check(lead, 0u, slack + 1u),
		      "work of %llu ticks inside the window armed the first "
		      "beacon: the headroom is wider than its terms",
		      (unsigned long long)(slack + 1u));

	slack = start_headroom_ticks(640u + cal) - (640u + cal);
	zassert_true(start_lead_check(640u, cal, slack),
		     "work of %llu ticks with a calibration stored",
		     (unsigned long long)slack);
	zassert_false(start_lead_check(640u, cal, slack + 1u),
		      "work of %llu ticks with a calibration stored armed "
		      "the first beacon", (unsigned long long)(slack + 1u));
}

/*
 * Every instance reserves an interval, and the interval bounds the FIRST
 * cycle too. Every later cycle is opened by `frame_open`, which asks
 * whether the cycle about to open would run past the declared interval;
 * the first one is opened by the start command itself, so without this the
 * one cycle the bound never reached was the one that always runs. A node
 * declaring a single TU would open a whole timeframe before anything could
 * decide it was done, which is the opposite of what declaring an interval
 * buys.
 *
 * Refused at configuration rather than concluded DONE at once: an
 * interval too short to hold one cycle is a statement about the
 * configuration, and a node that reported DONE without having sent
 * anything would be indistinguishable from one that had completed.
 *
 * Both roles, because they are two different spans and only one of
 * them is a single field. A timesync node's first cycle is a
 * timeframe; a follower's is its scan step followed by its discovery
 * window, so its bound is a sum of two configuration values and an
 * arm that drove only the timesync role would pass with the follower
 * expression narrowed to either term.
 */
ZTEST(bcast, test_a_duration_shorter_than_the_first_cycle_is_refused)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	uint32_t cycle;
	uint64_t blind;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;

	/* No interval at all: a protocol reserves one, so zero is refused
	 * like any interval its first cycle overruns, rather than read as
	 * no bound. */
	ts_cfg.duration_tu = 0u;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EINVAL, "a node started with no reserved interval");

	/* One TU against a whole timeframe of first cycle. */
	ts_cfg.duration_tu = 1u;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EINVAL,
		      "a node accepted an interval its first cycle overruns");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_IDLE,
		      "a refused start left the instance running");

	/* One TU short of the first cycle is still short. */
	ts_cfg.duration_tu = ts_cfg.timeframe_tu - 1u;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EINVAL,
		      "the bound is not being read against the whole cycle");

	/* Exactly one cycle is enough, and is the boundary the test
	 * above would pass by refusing everything. */
	ts_cfg.duration_tu = ts_cfg.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "an interval of exactly one cycle was refused");
	rstx_bcast_stop(&ts);

	/* The follower's cycle is the step plus the window, so its bound
	 * is neither term alone. The step is configured rather than left
	 * to the derivation, since a bound this asserts against has to be
	 * a value the test knows: the largest one the range admits, which
	 * the step-range test holds to that range from both sides. */
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	/* The stretch is measured in a configured Core: the offset that
	 * displaces a window's PTA is held in TU, so `coreTuSize` has to
	 * be the one the protocol will run on. rstx_bcast_start writes
	 * the same default into an instance that carries none. */
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE,
					(uint32_t)TU_TICKS), "FL tu size");
	blind = rstx_core_scan_blind_ticks(&fl_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	fl_cfg.scan_step_tu = (uint32_t)((TF_TICKS - blind) / TU_TICKS);
	cycle = fl_cfg.scan_step_tu + fl_cfg.scan_slot_tu;

	/* Each term alone is short of the cycle, which is what an
	 * expression narrowed to one of them would accept. */
	fl_cfg.duration_tu = fl_cfg.scan_slot_tu;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL,
		      "a follower accepted an interval holding the window "
		      "and not the step before it");
	fl_cfg.duration_tu = fl_cfg.scan_step_tu;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL,
		      "a follower accepted an interval holding the step "
		      "and not the window after it");

	fl_cfg.duration_tu = cycle - 1u;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL,
		      "one TU short of a follower's first cycle was accepted");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE,
		      "a refused follower start left the instance running");

	fl_cfg.duration_tu = cycle;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "a follower's interval of exactly one cycle was refused");
	rstx_bcast_stop(&fl);
}

/*
 * The protocol raises `coreTxOffset` to the floor the bound PHY's
 * on-air lead implies rather than leaving it where it found it.
 *
 * The default simulated PHY publishes no lead, so the floor is zero
 * and a write of zero cannot be told from a write of the floor - which
 * is why this test gives the oracle a PHY that has one. What the ether
 * cannot show is the on-air consequence, since it airs nothing ahead
 * of the PTA and a PPDU overhanging its slot is not a state it has.
 * What it does show is the value the protocol writes, and a value
 * below the floor is what Core's intake refuses.
 */
ZTEST(bcast, test_the_tx_offset_the_protocol_writes_covers_the_phy_lead)
{
	struct rstx_bcast_config ts_cfg;
	const struct rstx_ral_port *port;
	struct off_caps caps = { 0 };
	uint32_t floor;

	rstx_sim_config_default(&cfg);
	cfg.pta_air_lead = 900u;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node_ts, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	zassert_ok(rstx_ral_init(&ts_ral, port, ral_cb, NULL), "ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, off_sink,
				  &caps), "core init");
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "ral wakeup");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");

	floor = rstx_core_tx_offset_floor_tu(&ts_core);
	zassert_true(floor > 0u,
		     "this PHY's lead gives no floor, so the assertion "
		     "below cannot tell the floor from zero");

	rstx_bcast_stop(&ts);
	zassert_ok(rstx_core_config_get(&ts_core, RSTX_CORE_ATTR_TX_OFFSET));
	zassert_true(caps.seen, "the read was not answered");
	zassert_equal(caps.tx_offset, floor,
		      "coreTxOffset is %u where the bound PHY's lead makes "
		      "the floor %u", caps.tx_offset, floor);
}

/*
 * The timeframe is the period, and a timeframe longer than its flood
 * has an OFF phase - the skip that closes it - in which nothing is on
 * the air. What this test shows of the off phase is the schedule, and
 * that the radio sleeps across it is
 * test_every_off_phase_is_slept_on_both_roles's: consecutive beacons
 * stand one period apart, the last transmission of every period is the
 * follower's relay one slot after the beacon, and the follower keeps
 * the grid across the interval with nothing to re-anchor on but the
 * next beacon. What the interval costs a port - power, crystal, clock -
 * is measured on the bench and not here.
 *
 * Both nodes run the same period, because it is a network constant;
 * test_the_period_is_a_network_constant holds the other half.
 */
ZTEST(bcast, test_a_timeframe_longer_than_its_flood_is_an_off_phase)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t pta[4];
	unsigned int n = 0;
	uint32_t seen = 0;
	const uint32_t period_tu = 2048u;
	const uint64_t period_ticks = (uint64_t)period_tu * TU_TICKS;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.timeframe_tu = period_tu;
	ts_cfg.scan_slot_tu = period_tu;

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;
	fl_cfg.timeframe_tu = period_tu;
	fl_cfg.scan_slot_tu = period_tu;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");

	/* Sample the beacon PTA each time the counter moves. */
	for (unsigned int i = 0; i < 20000u && n < 4u; i++) {
		rstx_sim_advance(&ether, 1000);
		rstx_bcast_stats_get(&ts, &st);
		if (st.beacons_tx != seen) {
			seen = st.beacons_tx;
			pta[n++] = node_ts.last_tx_pta;
		}
	}
	zassert_equal(n, 4u, "only %u beacons observed, expected 4", n);

	/* One period between beacons: the flood and then the off phase,
	 * with no second timeframe reserved anywhere. */
	for (unsigned int i = 1; i < n; i++) {
		zassert_equal(pta[i] - pta[i - 1], period_ticks,
			      "beacon %u stands %llu ticks after its "
			      "predecessor, expected %llu (one period)",
			      i, (unsigned long long)(pta[i] - pta[i - 1]),
			      (unsigned long long)period_ticks);
	}

	/* beacons_tx counts at the COMMIT and last_tx_pta is the ARMED
	 * instant, so the fourth beacon is still in its off phase here.
	 * Run to two slots past it: the follower's relay is the last
	 * transmission of every period, one slot after the beacon, and
	 * each node's budget is spent on it, so nothing else reaches the
	 * air before the next TREF. */
	rstx_sim_advance_to(&ether, pta[n - 1] + 3u * SLOT_TICKS);
	zassert_equal(node_fl.last_tx_pta, pta[n - 1] + SLOT_TICKS,
		      "the follower's last relay is %llu ticks after the last "
		      "beacon, expected one slot (%llu): something other "
		      "than the flood was on the air",
		      (unsigned long long)(node_fl.last_tx_pta - pta[n - 1]),
		      (unsigned long long)SLOT_TICKS);

	/* The grid survived every off phase: the follower is on the
	 * network, relayed once per beacon it heard after the one that
	 * ended its scan (that reception is never relayed - the follower's
	 * first flood opens at the next TREF), and never rescanned. */
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx > 1u,
		     "the follower received nothing across the off phases");
	zassert_equal(st.relays_tx + 1u, st.beacons_rx,
		      "%u relays for %u beacons: a transmission outside the "
		      "flood, or a beacon not relayed", st.relays_tx,
		      st.beacons_rx);
	zassert_equal(st.resyncs, 0u,
		      "the follower lost the grid %u times across the off "
		      "phases, so the interval moved its phase", st.resyncs);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "follower state is %u, expected SYNCED",
		      rstx_bcast_state_get(&fl));
}

/*
 * The remainder that closes a flood timeframe carries the sleep
 * permission, and Core takes it on both roles. At the middle of every
 * off phase each node's radio is in power saving, and at every beacon
 * both are awake - the TS sending, the follower receiving - while the
 * flood runs as it does without the sleep: one relay per beacon, no
 * resync, the grid kept.
 */
ZTEST(bcast, test_every_off_phase_is_slept_on_both_roles)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	struct rstx_bcast_stats fl_st;
	uint64_t pta;
	const uint32_t period_tu = 2048u;
	const uint64_t period_ticks = (uint64_t)period_tu * TU_TICKS;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.timeframe_tu = period_tu;
	ts_cfg.scan_slot_tu = period_tu;
	fl_cfg = ts_cfg;
	fl_cfg.role = RSTX_BCAST_ROLE_FOLLOWER;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");

	/* Until the follower floods, and then the next beacon, which is
	 * armed when Core wakes the TS for it. */
	for (unsigned int i = 0; i < 40000u; i++) {
		rstx_bcast_stats_get(&fl, &fl_st);
		if (fl_st.relays_tx >= 1u) {
			break;
		}
		rstx_sim_advance(&ether, 500);
	}
	zassert_true(fl_st.relays_tx >= 1u, "the follower never flooded");
	pta = node_ts.last_tx_pta;
	while (node_ts.last_tx_pta == pta) {
		rstx_sim_advance(&ether, 500);
	}
	pta = node_ts.last_tx_pta;
	rstx_bcast_stats_get(&fl, &fl_st);

	for (unsigned int k = 0; k < 3u; k++) {
		uint64_t beacon = pta + k * period_ticks;

		rstx_sim_advance_to(&ether, beacon);
		zassert_true(node_ts.radio_awake,
			     "period %u: the TS is asleep at its beacon", k);
		zassert_true(node_fl.radio_awake,
			     "period %u: the follower is asleep at the beacon",
			     k);
		rstx_sim_advance_to(&ether, beacon + period_ticks / 2u);
		zassert_false(node_ts.radio_awake,
			      "period %u: the TS's off phase was not slept", k);
		zassert_false(node_fl.radio_awake,
			      "period %u: the follower's off phase was not "
			      "slept", k);
	}

	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(node_ts.last_tx_pta, pta + 2u * period_ticks,
		      "the third beacon moved by %lld ticks",
		      (long long)(node_ts.last_tx_pta -
				  (pta + 2u * period_ticks)));
	{
		uint32_t rx0 = fl_st.beacons_rx;
		uint32_t tx0 = fl_st.relays_tx;

		rstx_bcast_stats_get(&fl, &fl_st);
		zassert_equal(fl_st.beacons_rx - rx0, 3u,
			      "the follower heard %u of three beacons",
			      fl_st.beacons_rx - rx0);
		zassert_equal(fl_st.relays_tx - tx0, 3u,
			      "the follower relayed %u of three beacons",
			      fl_st.relays_tx - tx0);
	}
	zassert_equal(fl_st.resyncs, 0u, "the follower lost the grid");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED);
}

/*
 * The remainder of a timeframe none of whose actions ran carries no
 * sleep permission, so its off phase is spent awake and the next
 * timeframe's first action is armed as it is committed - it stands
 * armed in the middle of that off phase rather than at a wake - and a
 * timeframe that ran is slept after. A TS alone with one slot, so the
 * one refused arm is the whole of its timeframe, and a period long
 * enough to find the middle of each off phase.
 */
ZTEST(bcast, test_the_off_phase_after_a_timeframe_that_never_ran_is_awake)
{
	struct rstx_bcast_config ts_cfg;
	uint64_t pta;
	const uint32_t period_tu = 2048u;
	const uint64_t period_ticks = (uint64_t)period_tu * TU_TICKS;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	ts_cfg.timeframe_tu = period_tu;
	ts_cfg.scan_slot_tu = period_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");

	/* Past the first beacon, to one armed at a wake. */
	pta = node_ts.last_tx_pta;
	while (node_ts.last_tx_pta == pta) {
		rstx_sim_advance(&ether, 500);
	}
	pta = node_ts.last_tx_pta;
	while (node_ts.last_tx_pta == pta) {
		rstx_sim_advance(&ether, 500);
	}
	pta = node_ts.last_tx_pta;

	/* The control: a timeframe that ran is slept after. */
	rstx_sim_advance_to(&ether, pta + period_ticks / 2u);
	zassert_false(node_ts.radio_awake, "the off phase was not slept");

	/* The next beacon's arm is refused at its wake: that timeframe
	 * never ran, and its off phase is awake. */
	rstx_sim_node_set_fail_arms(&node_ts, 1);
	rstx_sim_advance_to(&ether, pta + period_ticks + period_ticks / 2u);
	zassert_equal(node_ts.fail_arms, 0u, "the refusal was not spent");
	zassert_true(node_ts.radio_awake,
		     "the off phase after a timeframe that never ran was "
		     "slept");
	zassert_equal(node_ts.last_tx_pta, pta + 2u * period_ticks,
		      "the next beacon was held back for a wake: it stands "
		      "%lld ticks from the one after the refused",
		      (long long)(node_ts.last_tx_pta -
				  (pta + 2u * period_ticks)));

	/* The timeframe after it runs, and is slept after. */
	rstx_sim_advance_to(&ether, pta + 2u * period_ticks +
					   period_ticks / 2u);
	zassert_false(node_ts.radio_awake,
		      "the off phase after a timeframe that ran was not slept");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING);
}

/*
 * The period is a network constant that nothing on air carries, and a
 * mismatch is SILENT. A follower running a different period meets the
 * network only where the two periods' multiples coincide, hears that
 * fraction of the beacons, and never runs its consecutive misses to
 * resync_threshold - so it reports itself synchronized while missing
 * most of what is sent. Pinned here so that the period is never
 * documented as a local choice.
 *
 * 1536 against 1280 TU: the grids coincide every 7680 TU, five timesync
 * periods and six follower periods, so over sixty default timeframes
 * the follower hears eight of forty beacons, opens about forty flood
 * timeframes in which nothing arrives (one fewer or more with the phase
 * its scan ended at), and never sees five consecutive misses turn into
 * the ten that would send it scanning.
 */
ZTEST(bcast, test_the_period_is_a_network_constant)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st_ts;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.timeframe_tu = 1536u;
	ts_cfg.scan_slot_tu = 1536u;

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;
	fl_cfg.timeframe_tu = 1280u;
	fl_cfg.scan_slot_tu = 1280u;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	advance_tfs(60);

	rstx_bcast_stats_get(&ts, &st_ts);
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st_ts.beacons_tx, 40u, "beacons_tx is %u, expected 40",
		      st_ts.beacons_tx);
	zassert_equal(st.beacons_rx, 8u,
		      "the follower heard %u of %u beacons, expected the 8 "
		      "coincidences of the two periods", st.beacons_rx,
		      st_ts.beacons_tx);
	zassert_true(st.rx_missed_total >= 4u * st.beacons_rx,
		     "%u timeframes without a reception for %u heard: the "
		     "mismatch should leave four empty timeframes for every "
		     "beacon", st.rx_missed_total, st.beacons_rx);
	zassert_equal(st.resyncs, 0u,
		      "the follower rescanned %u times: a mismatch that "
		      "resynchronizes is one a node can see, and this one "
		      "cannot", st.resyncs);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "follower state is %u, expected SYNCED - the failure "
		      "is silent", rstx_bcast_state_get(&fl));
}

/*
 * The duty cycle this stack takes, end to end. Core owns no timer and
 * nothing sits above the protocol, so the wake is the application's, on
 * the application's clock; what is left to check is the HANDOVER -
 * whether the state each step ends in is the state the next one needs.
 * A device that ran the protocol through its reserved interval, stopped
 * it, slept with the radio counter STOPPED and woke starts the protocol
 * again on the same Core: the protocol's one Set establishes a fresh
 * reference from system time, which is readable while the radio sleeps,
 * and moves the grid the first run left standing, and the second run
 * puts the same three beacons on air.
 */
ZTEST(bcast, test_a_stopped_protocol_starts_again_on_the_same_core)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_stats st;

	rstx_sim_config_default(&cfg);
	cfg.sleep_clock = RSTX_SIM_SLEEP_CLOCK_STOPS;
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.duration_tu = 3u * ts_cfg.timeframe_tu;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(6);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "TS state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 3u, "beacons_tx is %u, expected 3",
		      st.beacons_tx);

	/* The interval is over and the radio has nothing armed, so the
	 * RAL is IDLE - the only state a sleep is reachable from, and the
	 * reason the reserved interval is where this stack can sleep at
	 * all. */
	rstx_bcast_stop(&ts);
	zassert_ok(rstx_ral_state_sleep(&ts_ral),
		   "the RAL refused to sleep after the reserved interval");
	zassert_false(node_ts.radio_awake, "radio awake after sleep");

	/* The off half of the cycle: nothing scheduled, nothing
	 * listening, and this node's radio counter not counting. */
	rstx_sim_advance(&ether, 20u * (uint64_t)cfg.tick_freq_hz / 1000u);

	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "wakeup after the sleep");
	zassert_true(node_ts.radio_awake, "radio not operational after wakeup");
	/* Read after the wake, which is when the sleep's length is known
	 * and the ledger settles. A zero here would mean the counter ran
	 * through the sleep and this test never exercised the platform a
	 * real part produces. */
	zassert_true(node_ts.clock_lost > 0u,
		     "the slept interval cost the counter nothing");

	/* The same Core, started again. */
	memset(&ts_probe, 0, sizeof(ts_probe));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe),
		   "the protocol did not start again on the same Core");
	advance_tfs(6);
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_DONE,
		      "second run state is %u, expected DONE",
		      rstx_bcast_state_get(&ts));
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 3u,
		      "the second run put %u beacons on air, expected 3",
		      st.beacons_tx);
}

/* The originator's relays carry the counter it put on air in the same
 * timeframe, read off the relay by a third node that locks on it; the
 * helper above says how. Payload content is observed where the
 * originator floods a different payload in every timeframe. */
ZTEST(bcast, test_ts_relay_carries_its_own_fresh_beacon)
{
	rof_ts_relay_check(3);
	rof_ts_relay_check(6);
}

/*
 * The relayed frame itself as evidence, read by a third node: a
 * follower that starts scanning between the beacon and the first
 * relay locks on the RELAY, so its first recorded counter is the
 * relay's own payload - length and octets both, since a relay short
 * of a whole counter leaves the joining node's counter at zero. This
 * is what the TS-side echo observation cannot see: the TS counts an
 * echo whatever its length, and a zero-length relay leaves its
 * last_counter holding the beacon value it already had. Run twice at
 * different beacon counts, so frozen stale content cannot pass by
 * coincidence.
 */
/* Past an armed beacon's PTA and past the completion that follows it:
 * `last_tx_pta` is the instant the transmission is ARMED for, and the
 * counter a node reports moves when its transmit end event is
 * dispatched. Well inside the action slot that carries the relay,
 * which is RELAY_SLOT_TU away. */
#define BEACON_SETTLE_TICKS 4000ull

static void relay_lock_check(unsigned int beacons)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint64_t expected;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&f2_probe, 0, sizeof(f2_probe));

	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 1;
	ts_cfg.action_slot_tu = RELAY_SLOT_TU;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 2;
	fl_cfg.ntx = 1;
	fl_cfg.action_slot_tu = RELAY_SLOT_TU;

	/* F1 joins and relays every timeframe. */
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	flood_lock_two(&fl, NULL);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL locked");

	/* Beacon number `beacons`, and F2 started just past its PTA: F1's
	 * relay of that beacon is most of an action slot away, and a
	 * follower started there opens its whole-timeframe scan window
	 * well before the relay, so the relay is the first frame the
	 * window can catch.
	 *
	 * Anchored on the beacon's own instant rather than on however
	 * much time F1's join consumed. A follower floods from the
	 * timeframe AFTER the one it synchronized in, so a window opened
	 * in F1's joining timeframe meets the next beacon instead of a
	 * relay - and which timeframe that is moves with the discovery
	 * step, which is a property of the bound port rather than of this
	 * test. So the wait is for a timeframe in which F1 has already
	 * transmitted, and the beacon taken is the one after it. */
	while (true) {
		struct rstx_bcast_stats fl_st;

		rstx_bcast_stats_get(&ts, &st);
		rstx_bcast_stats_get(&fl, &fl_st);
		if (st.beacons_tx >= beacons && fl_st.relays_tx >= 1u) {
			break;
		}
		rstx_sim_advance(&ether, 500);
	}
	/* The next beacon is armed only when Core wakes the radio for it
	 * at the end of the slept off phase, so its PTA is read once it
	 * has been armed. */
	{
		uint64_t pta = node_ts.last_tx_pta;

		while (node_ts.last_tx_pta == pta) {
			rstx_sim_advance(&ether, 500);
		}
	}
	rstx_sim_advance_to(&ether, node_ts.last_tx_pta + BEACON_SETTLE_TICKS);
	rstx_bcast_stats_get(&ts, &st);
	expected = st.last_counter;
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &fl_cfg, probe_cb,
				    &f2_probe), "F2 start");
	advance_tfs(2);

	zassert_equal(rstx_bcast_state_get(&f2), RSTX_BCAST_STATE_SYNCED,
		      "F2 locked on the relay");
	zassert_true(f2_probe.rx_records >= 1, "F2 recorded no reception");
	zassert_equal(f2_probe.counters[0], expected,
		      "the relay carried %llu, the beacon carried %llu",
		      (unsigned long long)f2_probe.counters[0],
		      (unsigned long long)expected);
}

/* A node that locks on a RELAY rather than on the beacon adopts the
 * originator's counter, because the relaying node's header carries
 * the counter it adopted; the helper above says how a third node
 * reads it. */
ZTEST(bcast, test_relay_locks_a_scanning_node_on_the_beacon_counter)
{
	relay_lock_check(3);
	relay_lock_check(6);
}

/*
 * A Core client with no protocol above it, for a frame rstx-bcast
 * itself cannot send: the CorePacket it creates is the one it reports.
 */
struct aux_caps {
	struct rstx_core_packet *pkt;
};

static void aux_core_sink(struct rstx_core *core,
			  const struct rstx_core_event *event, void *user_data)
{
	struct aux_caps *caps = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_PACKET_CREATE_END &&
	    event->packet_create_end.command_status == RSTX_CORE_SUCCESS) {
		caps->pkt = event->packet_create_end.core_packet;
	}
}

/*
 * A reception whose payload is not exactly this protocol's length is
 * not one of its frames, so a scanning follower does not join from it:
 * it is not synchronized from, its counter is not reported, and the
 * node goes on scanning. Two arms, one octet LONGER than the payload
 * and one octet shorter, since the rule is an exact length and not a
 * floor; the longer frame still fits the reception the node declared,
 * so it is the protocol and not the RAL that refuses it. The counter
 * each carries is one this network could not have produced, so a
 * reader that took it would show.
 */
ZTEST(bcast, test_a_frame_of_another_length_synchronizes_nothing)
{
	for (unsigned int arm = 0; arm < 2u; arm++) {
		const uint16_t len = arm == 0u ? FRAME_PAYLOAD + 1u :
						 FRAME_PAYLOAD - 1u;
		struct rstx_bcast_config fl_cfg;
		struct rstx_bcast_stats st;
		struct aux_caps caps = { 0 };
		const struct rstx_ral_port *aux_port;

		rstx_sim_config_default(&cfg);
		rstx_sim_ether_init(&ether, &cfg);
		memset(&fl_probe, 0, sizeof(fl_probe));

		stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

		/* The transmitter: RAL + Core, no protocol, since rstx-bcast
		 * itself cannot send a frame of another length. */
		aux_port = rstx_sim_node_init(&node_f2, &ether);
		rstx_sim_core_port_init(&f2_core_port, &ether);
		zassert_ok(rstx_ral_init(&f2_ral, aux_port, ral_cb, NULL),
			   "aux ral");
		zassert_ok(core_init(&f2_core, &f2_ral, &f2_core_port,
				     aux_core_sink, &caps), "aux core");
		zassert_ok(rstx_ral_state_wakeup(&f2_ral), "aux wakeup");
		zassert_ok(rstx_core_config_set(&f2_core,
						RSTX_CORE_ATTR_TU_SIZE, 488),
			   "aux tu size");
		zassert_ok(rstx_core_packet_create(&f2_core, len),
			   "aux packet");
		zassert_not_null(caps.pkt, "aux packet missing");

		rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
		fl_cfg.nslots = 1;
		fl_cfg.ntx = 1;
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe), "FL start");

		/* The transmitter below transmits ONCE, so it has to
		 * transmit into the follower's discovery window rather than
		 * at its anchor: that window opens one scan step past the
		 * anchor (scan_schedule) and covers all of a timeframe but
		 * the stretch between windows. Half a timeframe in is inside
		 * it for the derived step this configuration takes, which is
		 * five TU against a 1024 TU timeframe - not for any step a
		 * caller could configure, and this configures none. */
		rstx_sim_advance(&ether, TF_TICKS / 2u);

		memset(caps.pkt->data, 0x7F, len);
		caps.pkt->data_len = len;
		zassert_ok(rstx_core_config_set(&f2_core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
					0x5a5au),
			   "aux timeframe counter");
		zassert_ok(rstx_core_tref_set(&f2_core,
					rstx_core_system_now(&f2_core) + 8),
			   "aux tref");
		zassert_ok(rstx_core_schedule_timeframe(&f2_core, 1024),
			   "aux tf");
		zassert_ok(rstx_core_schedule_tx(&f2_core, 66, caps.pkt, NULL),
			   "aux tx");

		advance_tfs(2);

		rstx_bcast_stats_get(&fl, &st);
		/* The premise: the frame reached a window and was heard. */
		zassert_equal(st.stale_syncs, 1u,
			      "arm %u: %u declined reception(s), so the frame "
			      "of %u octets was not heard as one declined",
			      arm, st.stale_syncs, len);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SCANNING,
			      "arm %u: FL joined from a frame of %u octets",
			      arm, len);
		zassert_equal(st.beacons_rx, 0u,
			      "arm %u: FL synchronized from a frame of %u octets",
			      arm, len);
		zassert_equal(st.last_counter, 0u,
			      "arm %u: a frame of %u octets produced counter "
			      "%llu", arm, len,
			      (unsigned long long)st.last_counter);
		rstx_bcast_stop(&fl);
	}
}

/*
 * A follower's scan slot has no duration floor of its own. The
 * whole-slot detection window is asked for through the discovery intent
 * rather than selected by the slot's length, so the only lower bound
 * the protocol sets on a scan timeframe is the step range: a valid step
 * needs the window past twice the stretch consecutive windows leave
 * uncovered, and that stretch is measured from whichever window form
 * Core would place, so a slot too short for the whole-slot one is held
 * to the range the guarded one needs rather than accepted against the
 * wrong number, and is then refused at the start where Core cannot run
 * its window. A 320 TU timeframe at a 500-tick TU is accepted, and the
 * short window really is covered whole: a beacon landing at an
 * arbitrary phase inside it is received and the follower joins within
 * the two-window bound. The application-configured coreTuSize is read
 * back after the run, because the join alone would survive an
 * overwritten one: both nodes' grids move together, whichever value
 * they run on. That read-back is the other half of the TU default: the
 * protocol writes its own value only where nobody has written one, and
 * 500 survives a whole run beside a default of 488.
 */
ZTEST(bcast, test_a_short_scan_timeframe_is_accepted_and_joins)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	struct tu_caps caps = { 0 };
	const struct rstx_ral_port *fl_port;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	fl_port = rstx_sim_node_init(&node_fl, &ether);
	rstx_sim_core_port_init(&fl_core_port, &ether);
	zassert_ok(rstx_ral_init(&fl_ral, fl_port, ral_cb, NULL), "FL ral");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, tu_sink,
				  &caps), "FL core");
	zassert_ok(rstx_ral_state_wakeup(&fl_ral), "FL wakeup");
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);

	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE, 500),
		   "FL tu size set");
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_TU_SIZE, 500),
		   "TS tu size set");

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.timeframe_tu = 320;
	fl_cfg.scan_slot_tu = 320;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.timeframe_tu = 320;
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;

	/* Follower first: its scan RX is armed before the first beacon. */
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "a short scan timeframe was refused");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL scanning after the accepted start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");

	/* Twelve short timeframes is several scan cycles; the guarded
	 * window covers about one per cent of a 160000-tick slot, so a
	 * follower that joins here joined through the whole-slot form. */
	rstx_sim_advance(&ether, 12u * 320u * 500u);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not join inside the short scan window");
	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx >= 1, "FL received %u beacons",
		     st.beacons_rx);

	/* The witness that the configured TU survived the start. */
	rstx_bcast_stop(&fl);
	caps.seen = false;
	zassert_ok(rstx_core_config_get(&fl_core, RSTX_CORE_ATTR_TU_SIZE));
	zassert_true(caps.seen, "the TU read was not answered");
	zassert_equal(caps.tu_size, 500,
		      "rstx_bcast_start replaced the configured coreTuSize");
}

/*
 * A start whose receive slots Core would not run is refused before
 * anything is committed, so the same Core takes the corrected start.
 * Core refuses a receive slot no longer than `coreTxOffset`, and the
 * start writes the offset at the floor the bound PHY's on-air lead
 * sets: on a port whose PHY puts 3000 ticks of lead on air, at a
 * 100-tick TU, the floor is 30 TU. A 30 TU timeframe and scan slot
 * passes the protocol's own step range - the stretch is the guarded
 * form's, the slot less two guards - but not Core. A scan slot long
 * enough for the whole-slot window and a step, 600 TU, with a 30 TU
 * action slot fails the same way through the action slot, which a
 * follower receives in. Each refusal is -EINVAL with the instance idle,
 * and a corrected configuration then starts scanning on the Core the
 * refused ones were tried on.
 */
ZTEST(bcast, test_a_receive_slot_core_would_not_run_refuses_the_start)
{
	struct rstx_bcast_config fl_cfg;
	const uint32_t tu = 100u;
	uint64_t guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	uint64_t blind;

	rstx_sim_config_default(&cfg);
	cfg.pta_air_lead = 30u * tu;
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE, tu),
		   "FL tu size set");
	zassert_equal(rstx_core_tx_offset_floor_tu(&fl_core), 30u,
		      "the offset floor is not 30 TU");
	blind = rstx_core_scan_blind_ticks(&fl_core, 30,
					   FRAME_PAYLOAD);
	zassert_equal(blind, 30u * tu - 2u * guard,
		      "the stretch is not the guarded form's");
	zassert_true(blind / tu + 1u <= 30u - blind / tu - 1u,
		     "the protocol's range must admit a step, or the start "
		     "is refused for that instead");

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.timeframe_tu = 30;
	fl_cfg.scan_slot_tu = 30;
	fl_cfg.action_slot_tu = 30;
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL, "a scan slot Core would not run was not refused");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE,
		      "the refused start left the instance in state %d",
		      (int)rstx_bcast_state_get(&fl));

	fl_cfg.timeframe_tu = 600;
	fl_cfg.scan_slot_tu = 600;
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TX_OFFSET,
					rstx_core_tx_offset_floor_tu(&fl_core)));
	blind = rstx_core_scan_blind_ticks(&fl_core, 600,
					   FRAME_PAYLOAD);
	zassert_true(blind / tu + 1u <= 600u - blind / tu - 1u,
		     "a 600 TU scan must admit a step, or the start below is "
		     "refused for that instead of the action slot");
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL,
		      "an action slot Core would not run was not refused");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE);

	fl_cfg.action_slot_tu = 40;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "the corrected start was refused on the Core the refused "
		   "ones were tried on");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "the corrected start is not scanning");
}

/* A fresh ether with the TS stack alone on it, at a written TU, on a
 * port whose PHY puts `lead` ticks on air ahead of the PTA. */
static void ts_fresh_at_tu(uint32_t tu, uint32_t lead)
{
	rstx_sim_config_default(&cfg);
	cfg.pta_air_lead = lead;
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_TU_SIZE, tu),
		   "TS tu size set");
}

/*
 * The start asks Core about a TS's receive slots only where it
 * receives. A Glossy TS listens in the slots it does not transmit in
 * until its budget is spent, and the beacon spends one unit, so a
 * layout with a second slot and a budget of two puts a guarded
 * reception in its action slot. On a port whose PHY puts 3000 ticks of
 * lead on air, at a 100-tick TU, the offset floor the start writes is
 * 30 TU and a 30 TU slot is one Core does not run, so that layout is
 * refused at the check, -EINVAL. A Glossy TS with a budget of one, a
 * bare beacon and a RoF TS that spends its budget in the slots after
 * the beacon receive nothing and pass the check. What each of those
 * meets instead is Core refusing its first transmission at the commit,
 * the slot being no longer than the offset for a transmission as well,
 * which the start reports as the stall it is, -EIO, rather than as the
 * check's refusal. That refusal ends the first timeframe inside the
 * start's own schedule command, so the -EIO is the deferred openings'
 * report: each is made after the command returns and refused the same
 * way until the recovery chain gives up, and a start that never made
 * them would return success over an empty schedule.
 */
ZTEST(bcast, test_a_ts_is_held_to_the_receive_check_only_where_it_receives)
{
	struct rstx_bcast_config ts_cfg;

	ts_fresh_at_tu(100u, 3000u);
	zassert_false(rstx_core_rx_slot_admissible(&ts_core, 30),
		      "a 30 TU slot must be one Core would not run");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	ts_cfg.timeframe_tu = 120;
	ts_cfg.action_slot_tu = 30;
	ts_cfg.nslots = 2;
	ts_cfg.ntx = 2;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EINVAL, "a Glossy TS receiving in a slot Core would "
		      "not run was not refused");
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_IDLE);

	ts_cfg.ntx = 1;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EIO, "a Glossy TS whose beacon spends its budget was "
		      "held to the receive check");

	/* A started instance leaves its timeframes in Core, so each start
	 * after one that got past the check gets a fresh stack. */
	ts_fresh_at_tu(100u, 3000u);
	ts_cfg.nslots = 1;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EIO, "a bare beacon was held to the receive check");

	ts_fresh_at_tu(100u, 3000u);
	ts_cfg.mode = RSTX_BCAST_ROF;
	ts_cfg.nslots = 4;
	ts_cfg.ntx = 2;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		      -EIO, "a RoF TS that never receives was held to the "
		      "receive check");
}

/*
 * The other half of the scan-window contract (bcast.h): the scan slot
 * must be the network's timeframe, because the reception that ends it
 * re-anchors TREF and Core then advances TREF by the duration of the
 * timeframe that was actually scheduled. An unequal one is not a
 * start-time failure of any kind - the follower synchronizes, relays
 * and runs - it simply runs beside the grid it adopted, which reads on
 * a bench like a weak link rather than like a misconfiguration. So the
 * check is the contract itself, at start, and neither direction is
 * exempt.
 *
 * A TS is unaffected: it scans not at all, and its scan_slot_tu means
 * nothing.
 */
ZTEST(bcast, test_start_rejects_a_scan_slot_that_is_not_the_timeframe)
{
	struct rstx_bcast_config c;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 1;
	c.ntx = 1;

	/* Longer by two TU: a window Core would serve, and wrong. */
	c.scan_slot_tu = c.timeframe_tu + 2u;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL), -EINVAL,
		      "a scan slot longer than the timeframe was accepted");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_IDLE,
		      "a refused start left the instance running");

	/* And shorter, still far above the step range's floor. */
	c.scan_slot_tu = c.timeframe_tu - 2u;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL), -EINVAL,
		      "a scan slot shorter than the timeframe was accepted");

	/* Equal is the contract, and the refusals above cost nothing:
	 * they precede the event-sink swap, so the same stack starts. */
	c.scan_slot_tu = c.timeframe_tu;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL),
		   "the documented configuration was refused");
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL scanning after the accepted start");

	/* A TS never scans; the field is not its contract. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1;
	c.ntx = 1;
	c.scan_slot_tu = c.timeframe_tu + 2u;
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "a TS was refused for a scan slot it never uses");
}

/*
 * The scan window's phase, swept across a whole timeframe.
 *
 * This is the measurement that found the defect it now guards. A
 * discovery window is a whole timeframe, but Core does not cover all
 * of it: the window ends before the slot does and the next one opens
 * one RX guard before an expected PTA that sits `coreTxOffset` past
 * its own slot's start, so a stretch of every scan cycle is uncovered
 * - `rstx_core_scan_blind_ticks()` is that stretch. A
 * follower whose scan grid advanced by exactly one timeframe - as it
 * did before the scan step existed - put that stretch at the same
 * phase of every timeframe, so a beacon falling in it was missed by
 * the first window and by every window after it: on a drift-free
 * simulator the node scans forever, rstx_bcast_start having returned
 * success, and the liveness guard never fires because the node is
 * committing perfectly well. Only a real oscillator walked the phase
 * out, and the simulator is the oracle the suites believe.
 *
 * So the property is about ALL phases, not about a chosen one: from
 * every start offset across a whole timeframe, in one-TU steps, the
 * follower joins within two discovery windows - on one carrier, which
 * is the scope that bound has and the configuration this sweep runs.
 * Two is the bound the
 * step's range gives (see rstx_bcast_config::scan_step_tu): a step
 * longer than the stretch moves any blind phase out of it, and a step
 * no longer than a timeframe less the stretch keeps the moved phase
 * inside the next window. One TU is a fine enough sweep to land
 * in the stretch several times over - it was 2240 ticks against this
 * platform's 488-tick TU when the defect was measured, and the sweep
 * found exactly five consecutive offsets that never joined.
 *
 * This platform places no sync header ahead of a PTA, so its
 * `coreTxOffset` floor is zero and the stretch here is the whole of
 * what the window's late edge leaves. The companion sweep below runs
 * the same property on a PHY that has one, which is where the two
 * quantities part company.
 *
 * The follower is torn down and restarted per offset, so the sweep is
 * also a thousand start/stop cycles through the same CorePacket pool.
 */

/* One TU of the default grid: fine enough to land inside any blind
 * stretch this platform's discovery windows can leave. */
#define PHASE_SWEEP_STEP 488ull

/* rstx_bcast_start anchors TREF the start headroom ahead of the
 * instant it reads, and the bound below is measured from the start CALL
 * rather than from an anchor the test cannot see: the headroom derived
 * from the configured lead, which neither sweep calibrates. */
#define START_ANCHOR_TICKS start_headroom_ticks(cfg.min_schedule_lead)

/* The two-window join bound, asserted over every phase rather than a
 * chosen one - which is the property the derived step exists for, and
 * the reason the comment above calls it a measurement.
 *
 * On one carrier, which is the scope the bound has: this configuration
 * sets no channel map, so every action of the timeframe runs on the
 * channel the RAL was left on and a window that covers the phase meets
 * the beacon. Where a map holds several members a window still covers
 * the phase and meets nothing unless the transmission landed on the
 * parked member, which is the parking rule's property and not this
 * one. */
ZTEST(bcast, test_scan_joins_from_every_start_phase)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	uint64_t blind;
	uint64_t step;
	uint64_t deadline;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	memset(&ts_probe, 0, sizeof(ts_probe));

	/* The bare-beacon layout: one action slot per timeframe, so the
	 * TS's last_tx_pta is unambiguously the beacon the follower is
	 * hunting and the phase arithmetic below is the protocol's. */
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	/* The step rstx_bcast_start derives for a zeroed field: the
	 * smallest whole TU exceeding the stretch consecutive discovery
	 * windows of this Core leave uncovered. */
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE,
					(uint32_t)TU_TICKS), "FL tu size");
	blind = rstx_core_scan_blind_ticks(&fl_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	step = (blind / 488ull + 1ull) * 488ull;
	zassert_true(step > blind,
		     "derived step %llu does not clear the stretch %llu",
		     (unsigned long long)step, (unsigned long long)blind);
	deadline = 2ull * (TF_TICKS + step) + START_ANCHOR_TICKS;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	rstx_sim_advance(&ether, 2ull * TF_TICKS);

	for (uint64_t off = 0; off < TF_TICKS; off += PHASE_SWEEP_STEP) {
		/* The TS beacon grid runs throughout, so the phase of this
		 * follower's start is `off` past a beacon whatever the
		 * previous offsets consumed. */
		uint64_t start_at = node_ts.last_tx_pta + TF_TICKS + off;

		memset(&fl_probe, 0, sizeof(fl_probe));
		rstx_sim_advance_to(&ether, start_at);
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe),
			   "FL start at offset %llu",
			   (unsigned long long)off);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SCANNING,
			      "FL not scanning at offset %llu",
			      (unsigned long long)off);

		/* One jump: the simulator dispatches every event up to the
		 * target, so the state at the deadline is the state at any
		 * moment up to it. */
		rstx_sim_advance_to(&ether, start_at + deadline);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SYNCED,
			      "start offset %llu did not join within two "
			      "discovery windows", (unsigned long long)off);

		rstx_bcast_stop(&fl);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_IDLE,
			      "FL not idle after stop at offset %llu",
			      (unsigned long long)off);
		zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
					  NULL, NULL),
			   "FL core re-init at offset %llu",
			   (unsigned long long)off);
	}

	/* The TS was never asked to do anything but hold the grid. */
	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS left RUNNING during the sweep");
}

/*
 * The same property on a PHY whose PPDU begins before the PTA.
 *
 * The sweep above cannot see the rule it is asserting. This
 * simulator's `pta_air_lead` is zero, so `coreTxOffset`'s floor is
 * zero, so a window's expected PTA sits at its slot's own start and
 * the stretch between windows is exactly what the late edge leaves at
 * the end of the slot. On a PHY with a sync header the two part
 * company: the window still opens one guard before the PTA, but the
 * PTA is now an offset into the slot, so the head of every slot is
 * uncovered as well as its tail and a step measured against the tail
 * alone is short by the difference. A follower built that way joins
 * from most phases and not from all of them, which is the same shape
 * of defect the sweep above was written for and one the default
 * platform is blind to.
 *
 * Six TU of lead rather than a plausible one, because what this pins
 * is the arithmetic and not a PHY: at six the tail-derived step is one
 * TU against a stretch of seven and a half, so the failure is
 * unmistakable rather than marginal. The shipped PHYs sit between the
 * two - two TU of offset on Bluetooth LE and seven on IEEE 802.15.4.
 */
ZTEST(bcast, test_scan_joins_from_every_phase_on_a_phy_with_a_sync_header)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	uint64_t blind;
	uint64_t step;
	uint64_t deadline;

	rstx_sim_config_default(&cfg);
	/* A sync header ahead of the PTA, which is what gives the slot a
	 * head as well as a tail. */
	cfg.pta_air_lead = 6ull * TU_TICKS;
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	memset(&ts_probe, 0, sizeof(ts_probe));

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	/* The stretch is read AFTER a start has written the offset floor:
	 * `coreTxOffset` is what displaces the PTA, and an instance that
	 * has not been started yet still holds zero. */
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	blind = rstx_core_scan_blind_ticks(&fl_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	rstx_bcast_stop(&fl);
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
				  NULL), "FL core re-init before the sweep");

	/* The offset really did move the stretch past what the late edge
	 * alone leaves, so this platform is exercising the case. */
	zassert_true(blind > 6ull * TU_TICKS,
		     "the PHY lead did not widen the stretch: %llu",
		     (unsigned long long)blind);

	step = (blind / TU_TICKS + 1ull) * TU_TICKS;
	deadline = 2ull * (TF_TICKS + step) + START_ANCHOR_TICKS;
	rstx_sim_advance(&ether, 2ull * TF_TICKS);

	for (uint64_t off = 0; off < TF_TICKS; off += PHASE_SWEEP_STEP) {
		uint64_t start_at = node_ts.last_tx_pta + TF_TICKS + off;

		memset(&fl_probe, 0, sizeof(fl_probe));
		rstx_sim_advance_to(&ether, start_at);
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
					    &fl_probe),
			   "FL start at offset %llu",
			   (unsigned long long)off);
		rstx_sim_advance_to(&ether, start_at + deadline);
		zassert_equal(rstx_bcast_state_get(&fl),
			      RSTX_BCAST_STATE_SYNCED,
			      "start offset %llu did not join within two "
			      "discovery windows", (unsigned long long)off);
		rstx_bcast_stop(&fl);
		zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
					  NULL, NULL),
			   "FL core re-init at offset %llu",
			   (unsigned long long)off);
	}
}

/*
 * The step is owed by a RESCAN as much as by a first scan.
 *
 * A follower that loses sync returns to SCANNING on the grid it was
 * holding - which is the network's grid exactly, since it was synced to
 * it - so the phase it rescans at is the phase of its old flood slot.
 * That is the case a blind stretch traps hardest: without a step the
 * node would reopen a window at the same phase forever, having been on
 * the air a moment earlier. So the walk is asserted where the protocol
 * re-enters scanning, not only where it starts there, and the
 * assertion is the same one - consecutive discovery windows a timeframe
 * plus the step apart.
 *
 * The lever is the simulator's drop_rx, which is how the suite makes a
 * synced follower miss resync_threshold timeframes in a row without
 * touching the TS.
 */
ZTEST(bcast, test_the_rescan_steps_the_grid_too)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	uint64_t blind;
	uint64_t derived;
	uint64_t first;
	uint64_t second;
	uint64_t before;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE,
					(uint32_t)TU_TICKS), "FL tu size");
	blind = rstx_core_scan_blind_ticks(&fl_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	derived = (blind / 488ull + 1ull) * 488ull;

	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, probe_cb,
				    &ts_probe), "TS start");
	advance_tfs(PHASE1_TFS);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not lock before the drop");

	/* Lose sync: the follower falls back to SCANNING holding the very
	 * grid it was synced to. Keep dropping, so the windows it opens
	 * next are rescans rather than a re-lock. */
	rstx_sim_node_set_drop_rx(&node_fl, true);
	advance_tfs(PHASE2_TFS);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SCANNING,
		      "FL did not fall back to scanning");

	before = node_fl.last_listen_start;
	first = scan_window_start(before);
	zassert_true(first != 0u, "no rescan window");
	second = scan_window_start(first);
	zassert_true(second != 0u, "no second rescan window");
	zassert_equal(second - first, TF_TICKS + derived,
		      "a rescan advanced by %llu, not %llu",
		      (unsigned long long)(second - first),
		      (unsigned long long)(TF_TICKS + derived));

	rstx_sim_node_set_drop_rx(&node_fl, false);
	advance_tfs(PHASE3_TFS);
	zassert_equal(rstx_bcast_state_get(&fl), RSTX_BCAST_STATE_SYNCED,
		      "FL did not re-lock after the rescan");
}

/*
 * The scan step itself - what it does to the grid, the range
 * rstx_bcast_start holds it to, and the Core query both ends of that
 * range are read from.
 *
 * The sweep above proves the consequence; this proves the mechanism,
 * which is a different failure to catch. A step that stepped by the
 * wrong amount, or by nothing at all on the second cycle, would still
 * let most phases join and would only show as a defect at the handful
 * of phases the sweep pins - so the walk is measured directly, off the
 * simulator's record of when each discovery window's ramp-up began.
 *
 * Nothing transmits here: a lone follower scans, which is exactly the
 * state the walk exists for.
 */
ZTEST(bcast, test_scan_step_walks_the_grid_by_its_own_step)
{
	struct rstx_bcast_config fl_cfg;
	uint64_t blind;
	uint64_t starts[4];
	uint64_t derived;
	uint64_t before;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	memset(&fl_probe, 0, sizeof(fl_probe));

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_core_config_set(&fl_core, RSTX_CORE_ATTR_TU_SIZE,
					(uint32_t)TU_TICKS), "FL tu size");
	blind = rstx_core_scan_blind_ticks(&fl_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	derived = (blind / 488ull + 1ull) * 488ull;

	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;
	before = node_fl.last_listen_start;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");

	/* Four consecutive discovery windows, by when their ramp-up
	 * began. Each cycle is one skip-only step timeframe plus one
	 * scan timeframe, so consecutive windows are exactly a timeframe
	 * plus the step apart - and the step here is the DERIVED one,
	 * which is how the derivation rule is pinned without reading the
	 * protocol's own copy of its configuration. */
	for (unsigned int i = 0; i < ARRAY_SIZE(starts); i++) {
		starts[i] = scan_window_start(i == 0 ? before : starts[i - 1]);
		zassert_true(starts[i] != 0u, "no discovery window %u", i);
	}
	for (unsigned int i = 1; i < ARRAY_SIZE(starts); i++) {
		zassert_equal(starts[i] - starts[i - 1], TF_TICKS + derived,
			      "window %u advanced by %llu, not %llu", i,
			      (unsigned long long)(starts[i] - starts[i - 1]),
			      (unsigned long long)(TF_TICKS + derived));
	}
	rstx_bcast_stop(&fl);

	/* The range, both ends. One Core re-init serves all three starts
	 * below: each refusal precedes the CorePacket creates, so it
	 * costs nothing and cannot be mistaken for exhaustion of what an
	 * earlier one took. A step no longer than the
	 * stretch leaves a blind phase blind - the defect with a different
	 * period - and a step longer than a timeframe less the stretch
	 * carries the moved phase past the next window instead of into
	 * it. */
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
				  NULL), "core re-init");
	fl_cfg.scan_step_tu = (uint32_t)(blind / 488ull); /* <= the stretch */
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL,
		      "a step inside the uncovered stretch was accepted");

	/* The upper end, at its exact edge and on both sides of it: the
	 * largest step whose moved phase still lands inside the next
	 * window is `(timeframe - stretch) / coreTuSize` whole TU, and one
	 * TU
	 * more is refused. Both halves, because an off-by-one here reads
	 * as the same rule and admits a step that carries the phase past
	 * the window instead of into it. */
	fl_cfg.scan_step_tu =
		(uint32_t)((TF_TICKS - blind) / 488ull);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		   "the largest step that fits was refused");
	rstx_bcast_stop(&fl);
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port, NULL,
				  NULL), "core re-init after the edge");

	fl_cfg.scan_step_tu += 1u;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL, "one TU past the largest step was accepted");

	fl_cfg.scan_step_tu = fl_cfg.timeframe_tu;      /* well past it */
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL),
		      -EINVAL, "a step past the next window was accepted");

	/* And a configured step inside the range is honoured, walking the
	 * grid by itself rather than by the derived value. */
	fl_cfg.scan_step_tu = (uint32_t)(derived / 488ull) * 3u;
	before = node_fl.last_listen_start;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "a valid configured step");
	starts[0] = scan_window_start(before);
	zassert_true(starts[0] != 0u, "no window on the configured step");
	starts[1] = scan_window_start(starts[0]);
	zassert_equal(starts[1] - starts[0],
		      TF_TICKS + (uint64_t)fl_cfg.scan_step_tu * 488ull,
		      "the configured step was not the one walked");
	rstx_bcast_stop(&fl);
}

/* ------------------------------------------------------------------ */
/* The channel map                                                      */
/* ------------------------------------------------------------------ */

/*
 * The channels the hopping tests run over, as the map Core hops across.
 * More than two so a wrong sequence is wrong in more than one
 * direction.
 *
 * FOUR and not three for a margin rather than a necessity, and the
 * reason is what the index IS. Core mixes the network identifier, the
 * timeframe counter and the slot's own TUC, so consecutive slots land
 * independently: at two members, two slots sharing a channel is a coin
 * toss and the counting assertions below would be reading noise; at
 * four, a pair agreeing is one in four. Three would work and leave less
 * room.
 *
 * The slot duration does NOT enter, and saying so is the point: under
 * an arithmetic index the step between two slots would be the slot
 * duration modulo N, and a map whose size divided the slot duration
 * would stop hopping within a timeframe entirely. Mixing is what
 * removes that dependency, which is why the hop mixes and what
 * core_exec/test_the_hop_does_not_depend_on_the_slot_duration measures.
 * There is no step, and no bound on how long a parked node waits: what
 * ends a join is that a scanning window covers a whole timeframe, so
 * any one of its slots landing on the parked member ends it.
 */
/* Capture for the map read below: the instance's own sink belongs to
 * the protocol, so the read borrows it for the duration of one
 * synchronous command. */
struct map_cap {
	uint64_t map;
	bool seen;
};

static void map_cap_sink(struct rstx_core *core,
			 const struct rstx_core_event *event, void *user_data)
{
	struct map_cap *cap = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END &&
	    event->config_get_end.command_status == RSTX_CORE_SUCCESS &&
	    event->config_get_end.attribute == RSTX_CORE_ATTR_CHANNEL_MAP) {
		cap->map = event->config_get_end.value;
		cap->seen = true;
	}
}

#define HOP_N 4u
#define HOP_MAP (((uint64_t)1 << 11) | ((uint64_t)1 << 17) | \
		 ((uint64_t)1 << 23) | ((uint64_t)1 << 29))

static void config_hopping(struct rstx_bcast_config *c,
			   enum rstx_bcast_role role, uint8_t nslots)
{
	rstx_bcast_config_default(c, role);
	c->nslots = nslots;
	c->ntx = 1u;
	c->channel_map = HOP_MAP;
}

/* The channel map a Core instance holds, read through the
 * Configuration Service: the map is what Core hops over, and a Get is
 * the command that answers for it. */
static uint64_t core_channel_map(struct rstx_core *core)
{
	struct map_cap cap = { 0 };
	rstx_core_event_cb_t saved_cb = core->event_cb;
	void *saved_user = core->user_data;

	core->event_cb = map_cap_sink;
	core->user_data = &cap;
	zassert_ok(rstx_core_config_get(core, RSTX_CORE_ATTR_CHANNEL_MAP),
		   "channel map get");
	core->event_cb = saved_cb;
	core->user_data = saved_user;
	zassert_true(cap.seen, "no Config_Get end event for the channel map");
	return cap.map;
}

/* Bring up a fresh ether and the three stacks the flood tests use. */
static void hop_network_up(void)
{
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&ts_probe, 0, sizeof(ts_probe));
	memset(&fl_probe, 0, sizeof(fl_probe));
	memset(&f2_probe, 0, sizeof(f2_probe));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port);
}

/*
 * A flood over a channel list still delivers, which it can only do if
 * every node computed the same channel for every slot from what it
 * already holds.
 *
 * The assertion is the flood itself and that is the point: the
 * simulator's ether hands a frame only to receivers whose latched
 * channel equals the transmitter's, so two nodes that disagree about
 * the sequence do not exchange a degraded flood, they exchange
 * nothing. A relay in slot 1 is the stronger half - it proves the
 * followers followed the hop between slot 0 and slot 1 rather than
 * merely starting on the right channel.
 */
ZTEST(bcast, test_a_hopping_flood_delivers_the_payload)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats a, b;

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_TS, 2u);
	/* Two, so the timesync node listens in slot 1: its beacon spends
	 * one unit, and a node whose budget is spent listens no further. */
	c.ntx = 2u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL));

	advance_tfs(4u * HOP_N);

	rstx_bcast_stats_get(&fl, &a);
	rstx_bcast_stats_get(&f2, &b);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "follower 1 never joined a hopping network");
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "follower 2 never joined a hopping network");
	zassert_true(a.beacons_rx > 1u, "follower 1 heard %u beacons",
		     a.beacons_rx);
	zassert_true(b.beacons_rx > 1u, "follower 2 heard %u beacons",
		     b.beacons_rx);
	/* The relay slot: a follower that hopped with the beacon is heard
	 * by the timesync node in the slot after it. */
	rstx_bcast_stats_get(&ts, &a);
	zassert_true(a.echoes_rx > 0u,
		     "no relay was heard, so nobody followed the hop out of "
		     "slot 0");
}

/*
 * And the channel really moves - between two slots of one timeframe, and
 * between two timeframes.
 *
 * A flood that works proves the nodes AGREE; it does not prove they
 * moved, and a sequence that hops per timeframe only would pass every
 * other test here. Both halves are read off the latched channel the
 * ether matches on: the beacon and the relay that answers it in the
 * next slot must differ, and slot 0 of two consecutive timeframes must
 * differ too.
 */
ZTEST(bcast, test_the_channel_moves_every_slot_and_every_timeframe)
{
	struct rstx_bcast_config c;
	struct {
		uint8_t node;
		rstx_ral_conf_value_t ch;
	} air[24];
	unsigned int n = 0;
	unsigned int slot_pairs = 0, frame_pairs = 0;
	uint64_t until;
	struct rstx_sim_node *nodes[] = { &node_ts, &node_fl };

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_TS, 2u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));

	/* One record per transmission, in the order they go out: node 0
	 * is the beacon's, node 1 the relay's. */
	until = rstx_sim_now(&ether) + (uint64_t)(3u * HOP_N) * TF_TICKS;
	while (rstx_sim_now(&ether) < until && n < ARRAY_SIZE(air)) {
		rstx_sim_advance(&ether, 64);
		for (unsigned int i = 0; i < ARRAY_SIZE(nodes); i++) {
			if (nodes[i]->op != RSTX_SIM_OP_TX ||
			    !nodes[i]->op_started) {
				continue;
			}
			if (n > 0 && air[n - 1].node == i &&
			    air[n - 1].ch == nodes[i]->op_channel) {
				continue;   /* same transmission, still on air */
			}
			air[n].node = (uint8_t)i;
			air[n].ch = nodes[i]->op_channel;
			n++;
		}
	}
	zassert_true(n >= 4u, "only %u transmissions observed", n);

	/*
	 * What is asserted is that the sequence MOVES, not that every
	 * adjacent pair differs. The index is a mixing function, so two
	 * slots landing on one member is an ordinary outcome with
	 * probability 1/N and a test demanding otherwise would be
	 * demanding a permutation the construction does not provide. The
	 * counting form is what a mixed sequence can be held to: some
	 * relay took a channel its beacon did not, and some beacon took a
	 * channel the previous beacon did not.
	 */
	for (unsigned int i = 0; i + 1 < n; i++) {
		/* A relay answering a beacon: two slots of one timeframe. */
		if (air[i].node == 0u && air[i + 1].node == 1u &&
		    air[i].ch != air[i + 1].ch) {
			slot_pairs++;
		}
	}
	/*
	 * Beacons are compared to each OTHER rather than to their
	 * neighbour in this list, because a relay answers every one of
	 * them: two beacon records are never adjacent, so a test reading
	 * adjacent pairs alone would never check the per-timeframe half
	 * at all - and a sequence that hopped per slot and repeated every
	 * timeframe would pass it.
	 */
	for (unsigned int i = 0; i < n; i++) {
		unsigned int j;

		if (air[i].node != 0u) {
			continue;
		}
		for (j = i + 1; j < n && air[j].node != 0u; j++) {
		}
		if (j >= n) {
			break;
		}
		if (air[i].ch != air[j].ch) {
			frame_pairs++;
		}
	}
	zassert_true(slot_pairs > 0,
		     "no relay took a channel its own beacon did not, so the "
		     "sequence never moved within a timeframe");
	zassert_true(frame_pairs > 0,
		     "no beacon took a channel the previous beacon did not, "
		     "so the sequence never moved between timeframes");

	/* Every value is a member of the map, so the sequence walks the
	 * configuration rather than wandering. */
	for (unsigned int i = 0; i < n; i++) {
		zassert_true(air[i].ch < 64u &&
			     ((HOP_MAP >> air[i].ch) & 1u) != 0u,
			     "channel %u is not a member of the configured "
			     "map", air[i].ch);
	}
}

/*
 * A scanning node's map has exactly one member, and a synchronized
 * one's is the configured map - the park and its twin, the restore a
 * joining node makes.
 *
 * Read through the Configuration Service rather than out of the
 * instance, because the map is what Core hops over and a Get is the
 * command that answers for it. The rule is asserted directly here and
 * not only through its consequence, and the reason is what the join
 * tests cannot separate: a node that kept the whole map while scanning
 * still JOINS - its scan grid steps by a timeframe plus a scan step,
 * so it is not in lockstep with the network and the two phases
 * eventually coincide - it simply joins on a schedule nothing bounds.
 * The bound is the property, the joining is not, and a test that read
 * only the joining would agree with a node that had lost the bound.
 */
ZTEST(bcast, test_a_scanning_node_parks_on_one_member)
{
	struct rstx_bcast_config c;
	uint64_t map;
	unsigned int members;

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "a follower with no network to hear did not scan");

	map = core_channel_map(&fl_core);
	members = 0;
	for (unsigned int b = 0; b < 64u; b++) {
		members += (unsigned int)((map >> b) & 1u);
	}
	zassert_equal(members, 1u,
		      "a scanning node hops over %u channels; Core can move "
		      "it, and a node that has heard nothing must not move",
		      members);
	zassert_equal(map, HOP_MAP & (~HOP_MAP + UINT64_C(1)),
		      "the parked member is not the map's lowest");

	/* And the network's own map comes back when it joins, or the
	 * node would sit on one channel while the flood moved. */
	config_hopping(&c, RSTX_BCAST_ROLE_TS, 1u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	advance_tfs(6u * HOP_N);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower never joined, so the map it holds now "
		      "says nothing about joining");
	zassert_equal(core_channel_map(&fl_core), HOP_MAP,
		      "a joined node did not get the network's whole map "
		      "back, so it is parked on one channel while the flood "
		      "hops");
}

/*
 * The network's map is restored AFTER the CORE_Tref_Sync_Command that
 * adopts the network's counter, and the order is observable only where
 * the sync is refused. Both commands are issued from one end event with
 * nothing reaching the radio between them, so a join that succeeds
 * reads the same either way round. A node that restored first and was
 * then refused has not joined, and has written the network's whole map
 * all the same: it holds a map naming channels it does not listen on
 * until its next scan cycle's opening writes the park back, two writes
 * for a reception that changed nothing. So what this reads is the
 * sequence Core answers the protocol with, through the sink spy: a
 * reception whose synchronization Core refused issues no map write at
 * all, and the map the node holds after it is the parked one.
 *
 * The refusal is the one test_a_reception_whose_sync_core_refuses_is_spent
 * stages - a header whose TUC reaches the duration of the timeframe it
 * lands in, from the bare RAL peer - in a follower that hops, with the
 * peer on the parked member because that is the only channel a
 * scanning node listens on. The spy is interposed after the start,
 * whose park is written before it. The control is the same peer, the
 * same placement and a TUC inside the timeframe: it joins with one map
 * write, the restore, and the map then standing is the network's, so
 * what wrote nothing above was the refusal rather than a frame nobody
 * heard.
 */
ZTEST(bcast, test_a_refused_sync_leaves_the_map_parked)
{
	const uint64_t parked = HOP_MAP & (~HOP_MAP + UINT64_C(1));
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	struct sink_spy spy;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();
	zassert_ok(rstx_ral_conf_set(&raw_ral,
				     RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				     11u),
		   "the peer could not take the parked channel");
	zassert_equal((int)raw_last.id, (int)RSTX_RAL_EVT_CONF_SET_END);
	zassert_equal((int)raw_last.conf_set_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the peer is not on the parked channel");

	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	ws = node_fl.last_listen_start;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));
	zassert_equal(core_channel_map(&fl_core), parked,
		      "the follower did not start parked");
	sink_spy_on(&fl_core, &spy);

	ws = scan_window_start(ws);
	zassert_true(ws != 0u, "FL opened no discovery window");
	raw_send_with_counter(ws + LISTEN_LEAD + 10ull * TU_TICKS, 40u,
			      c.timeframe_tu);
	advance_tfs(3);
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.stale_syncs, 1u,
		      "FL recorded %u declined reception(s): either the frame "
		      "never reached a discovery window, or the node did not "
		      "spend it", st.stale_syncs);
	zassert_equal(spy.writes, 0u,
		      "FL wrote its channel map %u time(s) around a "
		      "synchronization Core refused: the network's map was "
		      "restored ahead of the sync, so a node that did not "
		      "join was handed it", spy.writes);
	zassert_equal(core_channel_map(&fl_core), parked,
		      "FL does not hold its parked map after a "
		      "synchronization Core refused");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "FL is not scanning after a synchronization Core "
		      "refused");

	/* The control. */
	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "FL opened no further discovery window");
	raw_send_with_counter(ws + LISTEN_LEAD + 10ull * TU_TICKS, 41u, 10u);
	advance_tfs(3);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "FL did not join on the control frame, so the frame "
		      "above may never have been heard");
	zassert_equal(spy.writes, 1u,
		      "FL joined with %u map write(s) where the restore is "
		      "one", spy.writes);
	zassert_equal(core_channel_map(&fl_core), HOP_MAP,
		      "FL joined without the network's map");
	rstx_bcast_stop(&fl);
}

/*
 * Parking writes a map of exactly ONE member at every width the map
 * can take, the top bit included, so Core cannot move a node that has
 * not joined.
 *
 * WHICH member is not the rule's and not the specification's. The rule
 * requires a map of one; the lowest is the choice this protocol makes
 * and not the requirement, so a binding parking on the highest would
 * satisfy both and fail every assertion below. The expected patterns
 * here are that choice, and what they are here for is that the choice
 * be a single member reached the same way at every width - not that it
 * be the low one rather than the high one.
 *
 * The top bit is the case worth a test of its own. `coreChannelMap` is
 * a 64-bit set in which every bit pattern is a legal map - Core states
 * so where it accepts the write, because the whole carrier is the
 * channel set - so bit 63 is an ordinary member reachable through this
 * protocol's own configuration, and isolating the lowest member of
 * that map is arithmetic on the set's widest value rather than a case
 * no caller produces.
 *
 * What that case is and is NOT: it is a SHAPE control, not a guard on
 * the signed overflow the expression avoids. Nothing here can be a
 * guard on that. The one input where negating the map as a signed
 * value would be undefined is bit 63 alone, and every compiler this
 * tree builds with yields the same bit pattern there anyway, so the
 * assertion cannot separate the defined expression from the undefined
 * one. Only a build with -fsanitize=signed-integer-overflow could, and
 * no gate here runs one. What the case does assert is that a map whose
 * only member is the widest bit still parks on that member, and the
 * mixed case below it that the LOWEST member is chosen rather than the
 * highest.
 *
 * The empty map is here for the boundary the other three cannot show:
 * a node with no map to hop over parks on nothing and must not be left
 * writing one.
 */
ZTEST(bcast, test_parking_isolates_the_lowest_member_at_every_width)
{
	static const struct {
		uint64_t map;
		uint64_t parked;
		const char *what;
	} cases[] = {
		{ (uint64_t)1 << 0, (uint64_t)1 << 0, "bit 0 alone" },
		{ (uint64_t)1 << 63, (uint64_t)1 << 63, "bit 63 alone" },
		{ ((uint64_t)1 << 63) | ((uint64_t)1 << 7),
		  (uint64_t)1 << 7, "bits 7 and 63" },
		{ HOP_MAP, HOP_MAP & (~HOP_MAP + UINT64_C(1)),
		  "the hopping map" },
	};

	for (unsigned int i = 0; i < ARRAY_SIZE(cases); i++) {
		struct rstx_bcast_config c;

		hop_network_up();
		config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
		c.channel_map = cases[i].map;
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL),
			   "a follower refused to start on %s",
			   cases[i].what);
		zassert_equal(core_channel_map(&fl_core), cases[i].parked,
			      "parking %s wrote 0x%llx, expected 0x%llx",
			      cases[i].what,
			      (unsigned long long)core_channel_map(&fl_core),
			      (unsigned long long)cases[i].parked);
		rstx_bcast_stop(&fl);
	}

	/* An empty map is no hopping at all, so nothing is written and
	 * whatever the application configured stands. A fresh Core holds
	 * a zero map, and a parked zero map is zero too, so the
	 * assertion has to be made against a map somebody else put
	 * there: this writes one through the Configuration Service
	 * before the start and asserts THAT value comes back. */
	{
		struct rstx_bcast_config c;

		hop_network_up();
		zassert_ok(rstx_core_config_set(&fl_core,
						RSTX_CORE_ATTR_CHANNEL_MAP,
						HOP_MAP),
			   "the application could not configure a map");
		config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
		c.channel_map = 0u;
		zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL),
			   "a follower refused to start without a map");
		zassert_equal(core_channel_map(&fl_core), HOP_MAP,
			      "an empty map wrote 0x%llx over the map the "
			      "application had configured",
			      (unsigned long long)core_channel_map(&fl_core));
	}
}

/*
 * A node that is not on the network's sequence hears nothing at all.
 *
 * This is the property every other hopping test rests on, and it is
 * the one the oracle can state outright: the ether hands a frame only
 * to receivers whose latched channel equals the transmitter's, so a
 * node computing another sequence is not a node with a worse link - it
 * is a node with none. The fault injected is a channel list that
 * shares no value with the network's, which is what a misconfigured
 * node has and what nothing in the protocol can repair, since a node
 * off the sequence cannot be told.
 *
 * A wrong PREDICTION is deliberately not what this injects. It cannot
 * be made to last: every reception re-anchors the index, and the index
 * advances once per timeframe opened, so a node merely one step out is
 * corrected by the next beacon it is still in time to hear. That is
 * the recovery rule working rather than a case a test has to force.
 */
ZTEST(bcast, test_a_node_on_another_sequence_hears_nothing)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_TS, 1u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));

	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	c.channel_map = ((uint64_t)1 << 31) | ((uint64_t)1 << 37) |
			((uint64_t)1 << 41) | ((uint64_t)1 << 43);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));

	advance_tfs(6u * HOP_N);

	/* The network must actually have been transmitting, or the two
	 * assertions below would hold for a silent ether. */
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx > 0u, "nothing was on air to miss");

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.beacons_rx, 0u,
		      "a node on another sequence heard %u beacons",
		      st.beacons_rx);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "a node that heard nothing joined anyway");
}

/*
 * How a joiner is met, which is the whole recovery rule.
 *
 * A joiner parks on the map's lowest member and the flood comes to it.
 * What brings it is not a walk any more - the index is mixed, so the
 * opening slot lands on a member with probability 1/N and no bound -
 * but the fact that a scanning node's window covers a whole TIMEFRAME
 * rather than one slot. With the flood's slots spread across the map,
 * the chance that at least one of them falls on the parked channel is
 * 1 - (1 - 1/N)^n, which for a real layout is most of the way to
 * certainty per timeframe.
 *
 * So this asserts that the joiner is met and stays, not that it is met
 * within N: the arithmetic index's bound is gone and putting a number
 * here would be asserting this configuration's luck as though it were
 * the rule. What the wait is for a shipped layout is measured on the
 * bench rather than claimed here.
 */
ZTEST(bcast, test_a_joiner_parked_on_a_member_is_met_and_stays)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_TS, 1u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	/* Let the network run first, so the joiner arrives at an
	 * arbitrary point of the sequence rather than at its start. */
	advance_tfs(2u * HOP_N + 1u);

	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));
	advance_tfs(4u * HOP_N + 4u);

	rstx_bcast_stats_get(&fl, &st);
	zassert_true(st.beacons_rx > 0u,
		     "a joiner parked on the map's lowest member was never "
		     "met by the flood");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the joiner heard the network but did not join it");
	/*
	 * And it STAYS on the sequence, which is the half that says the
	 * frame it joined on told it where the network was. A node that
	 * joined without adopting the index predicts from zero, goes deaf
	 * on the next timeframe, and comes back only by scanning again -
	 * so it would be synced here too, having rejoined, and only the
	 * resync count tells the two apart.
	 */
	zassert_equal(st.resyncs, 0u,
		      "the joiner lost the network %u time(s) after joining, "
		      "so it did not adopt the network's place in the "
		      "sequence", st.resyncs);
	zassert_true(st.beacons_rx >= HOP_N,
		     "the joiner heard %u beacons, too few to have stayed "
		     "with the sequence", st.beacons_rx);
}

/*
 * A node that has LOST the network rejoins by parking on the first
 * channel, not by chasing the sequence it can no longer predict.
 *
 * This is the case a fresh joiner cannot show: its predicted index is
 * zero, which is the parking channel by accident. A node that was
 * synced carries whatever index it had reached, and the rule is that
 * scanning ignores it - the network's place is exactly what a node
 * that lost it does not know.
 */
ZTEST(bcast, test_a_node_that_lost_the_network_parks_rather_than_chases)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats st;
	uint32_t resyncs;

	hop_network_up();
	config_hopping(&ts_cfg, RSTX_BCAST_ROLE_TS, 1u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));
	config_hopping(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL));

	advance_tfs(2u * HOP_N);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");

	/* The network goes away for longer than the follower tolerates. */
	rstx_bcast_stop(&ts);
	advance_tfs(fl_cfg.resync_threshold + 2u);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "the follower did not give up on a network that stopped");

	/*
	 * Put its stale timeframe counter somewhere the parking channel
	 * is not, so a node that scanned on its own prediction would be
	 * looking in the wrong place. The counter is Core's now and the
	 * forced value is one the field really takes; the reach is
	 * argued at the top of this file.
	 */
	fl_core.tf_counter = 1u;

	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
				  NULL));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));
	rstx_bcast_stats_get(&fl, &st);
	resyncs = st.resyncs;
	advance_tfs(6u * HOP_N);

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower never found the network again");
	/*
	 * Once, and it stayed. This is where the stale index has to be
	 * replaced by the network's rather than merely advanced from: a
	 * node that joined on the beacon it heard but kept predicting
	 * from what it had is deaf again on the next timeframe, and comes
	 * back only by scanning again - which is synced at the end too,
	 * and tells itself apart only here.
	 */
	zassert_equal(st.resyncs, resyncs,
		      "the follower lost the network again after rejoining, "
		      "so it did not take the network's place in the "
		      "sequence from the frame it rejoined on");
}


/*
 * A channel map write is issued only where the map asked for differs
 * from the one Core holds, which this protocol reads back rather than
 * mirroring.
 *
 * The scan cycle asks for the same parked map at every window it opens,
 * and Core's configuration window is SHUT for most of a cycle: a
 * discovery step is a timeframe filled by a skip, and a skip is a future
 * slot. A protocol that issued the write anyway would be refused at
 * every cycle, and a cycle that cannot open its window is a timeframe
 * opening no action of this protocol's reached the radio through -
 * enough of those in a row and the node reports a stall rather than
 * going on looking for a network that has simply not started yet.
 *
 * So the assertion is that a follower left alone for many cycles is
 * still scanning, has taken no refused frame, and is still parked where
 * a scanning node has to be.
 *
 * Those three hold for a protocol that mirrors the map as well, so long
 * as the mirror stays right, and no conforming application makes it
 * wrong: the application issues no Core command once the protocol has
 * started (rstx_bcast_start), and outside the protocol's own callbacks
 * Core refuses a map write at every instant of a scan cycle anyway,
 * because the discovery RX runs the whole window and the step's skip
 * stands ahead of the next one. What separates a read-back from a
 * mirror is therefore the event sequence: every window this node opens
 * is opened on a map it has just read back from Core, and no write
 * reaches its sink at all.
 */
ZTEST(bcast, test_a_scan_cycle_repeats_without_rewriting_its_map)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	struct sink_spy spy;

	hop_network_up();
	config_hopping(&c, RSTX_BCAST_ROLE_FOLLOWER, 2u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, NULL, NULL));
	sink_spy_on(&fl_core, &spy);

	advance_tfs(12u * HOP_N);

	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "a follower with no network to find must go on "
		      "scanning rather than give up");
	rstx_bcast_stats_get(&fl, &st);
	zassert_equal(st.refused_frames, 0u,
		      "%u frame(s) were refused with nothing on air to "
		      "refuse them, which is a write the cycle did not "
		      "need being issued anyway", st.refused_frames);
	zassert_equal(core_channel_map(&fl_core), (uint64_t)1 << 11,
		      "a scanning node parks on the map's lowest member");

	/* One window per cycle of a timeframe plus a step, so a run this
	 * long opens well over half as many as it spans timeframes. */
	zassert_true(spy.rx_accepted >= 6u * HOP_N,
		     "only %u discovery window(s) opened, so the sequence "
		     "below describes too few cycles to say anything",
		     spy.rx_accepted);
	zassert_equal(spy.rx_unread, 0u,
		      "%u of %u discovery window(s) opened on a map the "
		      "protocol did not read back from Core first, which is "
		      "a copy of the map standing in for Core's own",
		      spy.rx_unread, spy.rx_accepted);
	zassert_equal(spy.writes, 0u,
		      "%u map write(s) reached the protocol while the map "
		      "Core held was already the parked one", spy.writes);
	rstx_bcast_stop(&fl);
}


/* Refuse the arms of exactly one flood timeframe: the one that will
 * complete the follower's miss run. Set from inside the frame observer,
 * which runs as a timeframe opens and before any of its actions is
 * scheduled, so the count covers that timeframe's slots and no other;
 * the records the observer is handed after that are kept, the refused
 * timeframe's first. */
struct refuse_probe {
	struct rstx_sim_node *node;
	uint32_t run_before;	/* misses the run holds when it is set */
	uint32_t arms;
	bool done;
	unsigned int records;	/* records handed over since it was set */
	struct rstx_bcast_frame frames[2];
};

static void refuse_next_frame_cb(struct rstx_bcast *bcast,
				 const struct rstx_bcast_frame *frame,
				 void *user_data)
{
	struct refuse_probe *probe = user_data;
	struct rstx_bcast_stats st;

	if (!probe->done) {
		rstx_bcast_stats_get(bcast, &st);
		if (st.rx_missed == probe->run_before) {
			probe->done = true;
			rstx_sim_node_set_fail_arms(probe->node, probe->arms);
		}
		return;
	}
	if (probe->records < ARRAY_SIZE(probe->frames)) {
		probe->frames[probe->records] = *frame;
	}
	probe->records++;
}

/*
 * A node whose miss run completes in a timeframe the RAL refused
 * whole parks its map at the end of that timeframe and leaves the
 * flood there, as it does from any other.
 *
 * A RAL that refuses its arms (rstx_sim_node_set_fail_arms, a rejection
 * at intake a conforming port may make) has Core conclude an action
 * inside the command that scheduled it, so a timeframe NONE of whose
 * arms reached the radio has its last action end at the instant it was
 * opened, with the remainder skip the timeframe BEFORE it placed still
 * ahead. A skip is not an action slot, so Core admits the park
 * there. So the network goes silent, the arms of exactly the timeframe
 * that completes the follower's miss run are refused, and the record
 * handed over after that timeframe's own is a discovery window: the
 * node left at its end, with no write refused and the parked member in
 * force.
 */
ZTEST(bcast, test_a_timeframe_the_ral_refused_whole_parks_at_its_end)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct sink_spy spy;
	struct refuse_probe refuse = { .node = &node_fl };

	hop_network_up();
	config_hopping(&ts_cfg, RSTX_BCAST_ROLE_TS, 2u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));
	config_hopping(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER, 2u);
	fl_cfg.resync_threshold = 3u;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL));
	sink_spy_on(&fl_core, &spy);

	advance_tfs(2u * HOP_N);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	zassert_equal(spy.writes, 1u, "the join wrote the map %u time(s)",
		      spy.writes);

	/* Silence, then the refusal on the timeframe that completes the
	 * run: two slots, both armed, since a node hearing nothing relays
	 * nothing. */
	refuse.run_before = fl_cfg.resync_threshold - 1u;
	refuse.arms = fl_cfg.nslots;
	rstx_bcast_frame_cb_set(&fl, refuse_next_frame_cb, &refuse);
	rstx_bcast_stop(&ts);
	advance_tfs(fl_cfg.resync_threshold + 3u);

	zassert_true(refuse.done, "the miss run never reached the timeframe "
		     "the refusal was aimed at");
	zassert_true(refuse.records >= 2u,
		     "%u record(s) after the refusal, so the timeframe after "
		     "the refused one never ended", refuse.records);
	/* The premise: the refused timeframe ran as a flood frame and
	 * nothing in it reached the radio. */
	zassert_equal(refuse.frames[0].state, (uint8_t)RSTX_BCAST_STATE_SYNCED,
		      "the refused timeframe ran in state %u",
		      refuse.frames[0].state);
	zassert_equal(refuse.frames[0].outcome[0],
		      (uint8_t)RSTX_BCAST_SLOT_RX_ERROR,
		      "the refused timeframe's first slot reads %u",
		      refuse.frames[0].outcome[0]);
	zassert_equal(refuse.frames[0].outcome[1],
		      (uint8_t)RSTX_BCAST_SLOT_RX_ERROR,
		      "the refused timeframe's second slot reads %u",
		      refuse.frames[0].outcome[1]);
	zassert_equal(refuse.frames[1].state,
		      (uint8_t)RSTX_BCAST_STATE_SCANNING,
		      "the timeframe after the refused one ran in state %u, "
		      "so the node did not leave the flood at its end",
		      refuse.frames[1].state);
	zassert_equal(spy.writes_refused, 0u,
		      "%u map write(s) were refused", spy.writes_refused);
	zassert_equal(spy.writes, 2u,
		      "%u map write(s) after the join, where the park is one",
		      spy.writes - 1u);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "the follower is not scanning after its park");
	zassert_equal(core_channel_map(&fl_core),
		      HOP_MAP & (~HOP_MAP + UINT64_C(1)),
		      "the follower is not parked on the map's lowest member");
	rstx_bcast_stop(&fl);
}

/*
 * A node leaving the flood for the discovery scan parks its map from
 * the end event of its last flood action, before the timeframe's
 * remainder is allocated.
 *
 * The instant is what this pins beyond the parked value itself, and it
 * is read in the order of what Core answers the node: the park's
 * end event is followed by the remainder's, where a write deferred to
 * where the scan cycle opens would follow the discovery timeframe and
 * its step and be followed by the discovery window's acceptance. The
 * state is asserted first, and the map read after it is the value the
 * park left.
 */
ZTEST(bcast, test_leaving_the_flood_parks_before_the_remainder)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct sink_spy spy;

	hop_network_up();
	config_hopping(&ts_cfg, RSTX_BCAST_ROLE_TS, 1u);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));
	config_hopping(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER, 1u);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL));
	sink_spy_on(&fl_core, &spy);

	advance_tfs(2u * HOP_N);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	zassert_equal(core_channel_map(&fl_core), HOP_MAP,
		      "a synced node hops over the network's whole map");

	/* The network goes away for longer than the follower tolerates. */
	rstx_bcast_stop(&ts);
	advance_tfs(fl_cfg.resync_threshold + 2u);

	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "the follower is not scanning after the network stopped "
		      "(state %d)", (int)rstx_bcast_state_get(&fl));
	zassert_equal(core_channel_map(&fl_core), (uint64_t)1 << 11,
		      "the map was not parked as the node left the flood");
	zassert_equal(spy.writes, 2u,
		      "%u map write(s), where the join and the park are two",
		      spy.writes);
	zassert_equal((int)spy.after_write[1],
		      (int)RSTX_CORE_EVT_SCHEDULE_SKIP_END,
		      "the park was followed by event %d rather than by the "
		      "remainder's allocation", (int)spy.after_write[1]);
}

/*
 * The test below writes `scan_step_spent` on a
 * caller-allocated instance before advancing the ether, and that is a
 * reach INTO the instance rather than a call on it. That is allowed
 * under two conditions, and both hold here.
 *
 * The state forged is one the implementation documents. The field's
 * own comment in bcast.h says what it holds - "the step is already
 * spent" - and `true` is a value it really takes, written by the very function under test
 * one cycle earlier.
 *
 * And nothing else reaches it. The flag is set and cleared inside one
 * scheduling call, and survives that call only when a commit BETWEEN
 * the two is refused by Core at INTAKE and the node then recovers. That
 * is a TRANSIENT Core intake rejection and this simulator has none to
 * offer: rstx_sim_node_set_fail_arms refuses RAL arms, which Core
 * concludes as an action error rather than returning a refusal to the
 * protocol, and the one Core-level refusal a test can stage - deleting
 * the CorePacket from the frame callback - is permanent, so the node
 * reaches STALLED before a second cycle exists. Forging the state such
 * a rejection would have left is what reaches the guard, and it needs
 * no seam in shipped code to do it.
 *
 * What is asserted afterwards is the ordinary surface: the interval
 * between beacons on the air, and the timeframe counter read through
 * the Configuration Service.
 */

/* coreTimeframeCounter through the public surface, the way
 * core_channel_map() reads the channel map. */
struct tfc_cap {
	uint64_t value;
	bool seen;
};

static void tfc_cap_sink(struct rstx_core *core,
			 const struct rstx_core_event *event, void *user_data)
{
	struct tfc_cap *cap = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END &&
	    event->config_get_end.command_status == RSTX_CORE_SUCCESS &&
	    event->config_get_end.attribute ==
		    RSTX_CORE_ATTR_TIMEFRAME_COUNTER) {
		cap->value = event->config_get_end.value;
		cap->seen = true;
	}
}

static uint64_t core_tf_counter(struct rstx_core *core)
{
	struct tfc_cap cap = { 0 };
	rstx_core_event_cb_t saved_cb = core->event_cb;
	void *saved_user = core->user_data;

	core->event_cb = tfc_cap_sink;
	core->user_data = &cap;
	zassert_ok(rstx_core_config_get(core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER),
		   "timeframe counter get");
	core->event_cb = saved_cb;
	core->user_data = saved_user;
	zassert_true(cap.seen, "no Config_Get end event for the counter");
	return cap.value;
}

/*
 * The two-window join bound, and the scan step's half of it: one step
 * per discovery window. Any rejection between the step and the window
 * sends frame_open round its repair loop and back into scan_schedule,
 * and the retry must commit the window the step was made for rather than
 * stepping again - two steps would move a blind phase by twice what the
 * two-window join bound is argued for.
 *
 * A scanning node puts nothing on the air, so what is read here is the
 * number of timeframes Core opened, through the Configuration Service.
 * A cycle whose step is already spent opens ONE timeframe, the window;
 * a cycle that steps again opens two.
 */
ZTEST(bcast, test_a_retried_scan_cycle_does_not_step_twice)
{
	struct rstx_bcast_config fl_cfg;
	uint32_t before, after = 0;
	bool moved = false;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&fl_probe, 0, sizeof(fl_probe));
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);

	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, probe_cb,
				    &fl_probe), "FL start");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "a follower with no network to hear did not scan");

	/* Settle into a steady scan, so the count below covers one cycle
	 * and not the opening of the first. */
	advance_tfs(4u);

	before = core_tf_counter(&fl_core);
	/* Where a rejection between the step and the window would have
	 * left it: the step of the cycle about to open is already spent.
	 * See the note above for why nothing else reaches this state. */
	fl.scan_step_spent = true;

	for (unsigned int i = 0; i < 40000u; i++) {
		rstx_sim_advance(&ether, 256);
		after = core_tf_counter(&fl_core);
		if (after != before) {
			moved = true;
			break;
		}
	}
	zassert_true(moved, "the scanning node opened no further timeframe");
	zassert_equal(after - before, 1u,
		      "the retried cycle opened %u timeframes, expected 1: "
		      "it stepped the discovery grid again on a retry, "
		      "which moves a blind phase by two steps where the "
		      "join bound is argued for one",
		      (unsigned int)(after - before));
}

static struct rstx_core_packet *pool_caps_pkt;

static void pool_sink(struct rstx_core *core,
		      const struct rstx_core_event *event, void *user_data)
{
	ARG_UNUSED(core);
	ARG_UNUSED(user_data);
	if (event->id == RSTX_CORE_EVT_PACKET_CREATE_END &&
	    event->packet_create_end.command_status == RSTX_CORE_SUCCESS) {
		pool_caps_pkt = event->packet_create_end.core_packet;
	}
}

/*
 * The frame budget is taken at START and given back if the start
 * fails.
 *
 * Every CorePacket this protocol will ever hold is created before it
 * establishes a time reference: the flood reuses one transmit packet at
 * every commit, and a timesync node needs one more for the reception it
 * makes inside its own flood - three for TS, two for a follower, out of
 * the pool the Core instance carries. Taking them there is what turns a
 * pool too small into a refusal the caller sees, rather than a create
 * that fails in the middle of a timeframe where a timer-free layer has
 * no useful way to report it.
 *
 * The pool is a build-time size, so the test does not shrink it: it
 * CONSUMES it through the same public command the protocol uses, down
 * to one slot short of what the role needs, which reaches the identical
 * state without a seam.
 *
 * Giving them back is the half a refusal alone cannot show. After the
 * failed start the pool must hold exactly what it held before the
 * attempt, and the assertion that discriminates is a create that must
 * still succeed: the follower below takes one packet and fails on its
 * second, so a start that kept the first would leave nothing free and
 * that create would fail. Repeated recovery is the case it protects -
 * the documented answer to a stall is to start again.
 */
ZTEST(bcast, test_start_refuses_a_pool_that_cannot_hold_the_role)
{
	struct rstx_bcast_config c;
	struct rstx_core_packet *held[RSTX_CORE_PACKET_POOL];
	unsigned int n = 0;
	const struct rstx_ral_port *port;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);

	port = rstx_sim_node_init(&node_fl, &ether);
	rstx_sim_core_port_init(&fl_core_port, &ether);
	zassert_ok(rstx_ral_init(&fl_ral, port, ral_cb, NULL), "ral init");
	zassert_ok(core_init(&fl_core, &fl_ral, &fl_core_port,
				  pool_sink, NULL), "core init");
	zassert_ok(rstx_ral_state_wakeup(&fl_ral), "ral wakeup");

	/* A follower needs two. Leave one, which is one short. */
	while (n + 1u < RSTX_CORE_PACKET_POOL) {
		pool_caps_pkt = NULL;
		zassert_ok(rstx_core_packet_create(&fl_core, FRAME_PAYLOAD),
			   "consuming pool slot %u", n);
		zassert_not_null(pool_caps_pkt, "pool slot %u not reported", n);
		held[n++] = pool_caps_pkt;
	}

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 4;
	c.ntx = 1;
	zassert_equal(rstx_bcast_start(&fl, &fl_core, &c, probe_cb, &fl_probe),
		      -ENOMEM,
		      "a start with one CorePacket free must refuse, not run "
		      "on a budget it cannot hold");
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a refused start left the instance running");

	/* The one it took on the way to failing came back, so this
	 * create finds the slot the refusal released. */
	pool_caps_pkt = NULL;
	zassert_ok(rstx_core_packet_create(&fl_core, FRAME_PAYLOAD),
		   "the failed start kept a CorePacket, so a recovery that "
		   "starts again drains the pool one attempt at a time");
	zassert_not_null(pool_caps_pkt, "the recovered slot was not reported");
	held[n++] = pool_caps_pkt;

	/* The control: give the slots back and the same configuration
	 * starts, so what refused it was the budget and not the layout. */
	for (unsigned int i = 0; i < n; i++) {
		zassert_ok(rstx_core_packet_delete(&fl_core, held[i]),
			   "returning slot %u", i);
	}
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &c, probe_cb, &fl_probe),
		   "the same configuration did not start with the pool free");
	rstx_bcast_stop(&fl);

	/* The originator's budget is one larger, and it is the half a
	 * follower cannot show: TWO free slots start a follower and must
	 * refuse a timesync node. On its own node, so the pool above is
	 * not what decides it. */
	port = rstx_sim_node_init(&node_ts, &ether);
	rstx_sim_core_port_init(&ts_core_port, &ether);
	zassert_ok(rstx_ral_init(&ts_ral, port, ral_cb, NULL), "ts ral init");
	zassert_ok(core_init(&ts_core, &ts_ral, &ts_core_port,
				  pool_sink, NULL), "ts core init");
	zassert_ok(rstx_ral_state_wakeup(&ts_ral), "ts ral wakeup");

	n = 0;
	while (n + 2u < RSTX_CORE_PACKET_POOL) {
		pool_caps_pkt = NULL;
		zassert_ok(rstx_core_packet_create(&ts_core, FRAME_PAYLOAD),
			   "consuming ts pool slot %u", n);
		held[n++] = pool_caps_pkt;
	}

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 4;
	c.ntx = 1;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, probe_cb, &ts_probe),
		      -ENOMEM,
		      "a timesync node started on two free CorePackets; its "
		      "budget is three, and the third is the reception it "
		      "makes inside its own flood");
	/* The same two slots DO start a follower, so what refused the
	 * originator was its own extra packet and not the pool as such. */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 4;
	c.ntx = 1;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, probe_cb, &ts_probe),
		   "two free CorePackets did not start a follower either, so "
		   "the refusal above was not the originator's extra one");
	rstx_bcast_stop(&ts);
}

/*
 * A start refuses a node whose `coreShortAddress` holds no assigned
 * value, without a cipher as with one.
 *
 * Every frame of this protocol announces a short source, and Core takes
 * a commit whose attribute holds the unassigned value and airs that
 * value, so the start is where the node is told: started, it would
 * announce on every frame an address no node has.
 */
ZTEST(bcast, test_a_start_refuses_an_unassigned_source_address)
{
	struct rstx_bcast_config c;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					RSTX_CORE_SHORT_ADDRESS_NONE),
		   "unassign the address");

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL), -EINVAL,
		      "a node announcing an address it does not have started");

	/* The instance is where it began: the same start succeeds once
	 * the attribute is assigned, so the refusal was unwound rather
	 * than leaving the protocol holding the Core event sink. */
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					0x00a5u));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the same configuration with an address was refused");
	rstx_bcast_stop(&ts);
}

/*
 * The protocol declines no reception for the counter it carries, so a
 * network runs through the end of the thirty-two-bit counter as through
 * any other timeframe: the counter after the last one is zero, and a
 * follower locked to the network goes on synchronizing from and relaying
 * its frames across the wrap. Without protection a follower's Core
 * refuses no frame for its TFC either, so a counter from before the wrap
 * offered after it - a replay - is taken too: what refuses it is a
 * protected reception's Core, which holds the TFC it synchronized from,
 * and a build without a cipher has none.
 *
 * Reached through the public surface with nothing forged.
 * coreTimeframeCounter is Core configuration the application may write
 * before the protocol starts, so the timesync node's is seeded a few
 * timeframes short of the wrap, a follower joins through an ordinary
 * reception, and the network runs through it. No instance of this
 * protocol sends a counter from before the wrap once its network has run
 * through it, so the replay's sender is the bare RAL peer, transmitting
 * into the flood slots the stopped timesync node leaves empty.
 */
ZTEST(bcast, test_a_network_runs_through_the_counter_wrap)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats joined;
	struct rstx_bcast_stats st;
	struct rstx_bcast_stats before;
	struct rstx_bcast_stats after;
	uint64_t ws;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();
	zassert_ok(rstx_core_config_set(&ts_core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
					RSTX_CORE_TFC_LIMIT - 8u),
		   "the application could not seed the counter");

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));

	for (unsigned int i = 0; i < 6u; i++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	rstx_bcast_stats_get(&fl, &joined);
	zassert_true(joined.last_counter > RSTX_CORE_TFC_LIMIT - 8u,
		     "the follower joined on counter %llu, which is not the "
		     "seeded run up to the wrap",
		     (unsigned long long)joined.last_counter);

	advance_tfs(12);
	zassert_true(core_tf_counter(&ts_core) < 12u,
		     "the network's counter is %llu, so it never wrapped and "
		     "nothing below is about the wrap",
		     (unsigned long long)core_tf_counter(&ts_core));

	rstx_bcast_stats_get(&fl, &st);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower lost the network at the wrap");
	zassert_equal(st.stale_syncs, joined.stale_syncs,
		      "%u reception(s) of the network's own successor epoch "
		      "were declined across the wrap",
		      st.stale_syncs - joined.stale_syncs);
	zassert_equal(st.resyncs, joined.resyncs,
		      "the follower went back to scanning across the wrap");
	zassert_true(st.last_counter < 12u,
		     "the follower's counter is %llu after the wrap",
		     (unsigned long long)st.last_counter);
	zassert_true(st.relays_tx > joined.relays_tx,
		     "the follower stopped relaying across the wrap");

	/* The replay. Stopping the timesync node leaves the follower's
	 * flood slots empty for the peer's frame, and one timeframe
	 * drains whatever it still had on air before the statistics are
	 * read. */
	rstx_bcast_stop(&ts);
	advance_tfs(1);
	rstx_bcast_stats_get(&fl, &before);
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower left the grid before the replay");
	zassert_true(before.last_counter < 12u,
		     "the follower holds counter %llu, which is not one from "
		     "after the wrap", (unsigned long long)before.last_counter);
	zassert_true(before.rx_missed + 2u < fl_cfg.resync_threshold,
		     "the follower holds %u miss(es) of a threshold of %u, "
		     "so the run below reaches it and the node leaves the "
		     "grid for a reason of its own", before.rx_missed,
		     fl_cfg.resync_threshold);

	ws = scan_window_start(node_fl.last_listen_start);
	zassert_true(ws != 0u, "the follower armed no further reception");
	/* A counter this network ran through before the wrap: the
	 * timesync node's was seeded eight short of it. */
	raw_send_with_counter(ws + LISTEN_LEAD, RSTX_CORE_TFC_LIMIT - 3u, 0u);
	advance_tfs(2);
	rstx_bcast_stats_get(&fl, &after);

	/* The premise: the frame reached a slot the node was listening in. */
	zassert_equal(after.flood_rx, before.flood_rx + 1u,
		      "the follower took %u reception(s) where the peer sent "
		      "one, so the replay never reached one of its flood "
		      "slots", after.flood_rx - before.flood_rx);
	zassert_equal(after.stale_syncs, before.stale_syncs,
		      "the follower declined a frame for the counter it "
		      "carried");
	zassert_equal(after.beacons_rx, before.beacons_rx + 1u,
		      "the follower re-anchored %u time(s) on the one frame",
		      after.beacons_rx - before.beacons_rx);
	zassert_equal(after.last_counter, RSTX_CORE_TFC_LIMIT - 3u,
		      "the follower reports counter %llu, where the frame "
		      "carried %llu", (unsigned long long)after.last_counter,
		      (unsigned long long)(RSTX_CORE_TFC_LIMIT - 3u));
	rstx_bcast_stop(&fl);
}

/*
 * A reception after the first one of a timeframe issues no
 * `CORE_Tref_Sync_Command`, whatever counter it carries. A second
 * synchronization from a later reception of the network's own counter
 * re-derives what the node already holds, so the reception that tells
 * the rule apart is one carrying another counter: Core takes the counter
 * of the frame it synchronizes from as the timeframe's. Without a cipher
 * such a frame reaches the protocol - refusing a frame of another
 * counter is a protected reception's rule - and the protocol declines no
 * reception for the counter it carries, so it is a later reception like
 * any other.
 *
 * The follower synchronizes from the timesync node's beacon in slot 0,
 * relays it in slot 1 and listens in slot 2, where the bare RAL peer
 * airs a frame of this protocol's length carrying a counter four ahead,
 * at the slot's own TUC, so that a synchronization from it would move
 * the counter and not the grid. What is read once that reception has
 * ended is the follower's `coreTimeframeCounter`, through the
 * Configuration Service: the timeframe's, which the beacon set.
 */
ZTEST(bcast, test_a_later_reception_of_another_counter_moves_no_counter)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	struct rstx_bcast_stats before;
	struct rstx_bcast_stats st;
	uint64_t held;
	uint64_t ws;
	bool heard = false;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port);
	stack_up(&node_fl, &fl_ral, &fl_core, &fl_core_port);
	raw_peer_up();

	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	ts_cfg.nslots = 4u;
	ts_cfg.ntx = 1u;
	ts_cfg.mode = RSTX_BCAST_GLOSSY;
	fl_cfg.nslots = 4u;
	fl_cfg.ntx = 2u;
	fl_cfg.mode = RSTX_BCAST_GLOSSY;
	zassert_ok(rstx_bcast_start(&fl, &fl_core, &fl_cfg, NULL, NULL));
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL));

	for (unsigned int i = 0; i < 6u; i++) {
		if (rstx_bcast_state_get(&fl) == RSTX_BCAST_STATE_SYNCED) {
			break;
		}
		advance_tfs(1);
	}
	zassert_equal((int)rstx_bcast_state_get(&fl),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	advance_tfs(1);

	/* The first reception of the next timeframe: the beacon. The
	 * network's counter is the one the beacon carried, which the
	 * timesync node reports; its Core may already be numbering the
	 * timeframe after, since a node whose budget is spent opens it at
	 * once. */
	zassert_true(advance_until_rx(&fl, 40000u, 64u),
		     "the follower took no further beacon");
	held = core_tf_counter(&fl_core);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(held, st.last_counter,
		      "the follower's Core holds counter %llu where the "
		      "beacon carried %llu, so the beacon did not set it",
		      (unsigned long long)held,
		      (unsigned long long)st.last_counter);
	rstx_bcast_stats_get(&fl, &before);

	/* Slot 2's window, the first one after the relay in slot 1. */
	ws = node_window_start(&node_fl, node_fl.last_listen_start);
	zassert_true(ws != 0u, "the follower armed no further reception");
	raw_send_with_counter(ws + LISTEN_LEAD, held + 4u,
			      2u * fl_cfg.action_slot_tu);
	for (unsigned int spins = 0; spins < 40000u; spins++) {
		rstx_sim_advance(&ether, 64);
		rstx_bcast_stats_get(&fl, &st);
		if (st.flood_rx != before.flood_rx) {
			heard = true;
			break;
		}
	}
	zassert_true(heard, "the peer's frame never reached the follower's "
		     "listen slot, so nothing below is about it");
	/* The premise: the frame was taken as one of this protocol's, of
	 * its length and not declined, so it reached the site the rule is
	 * about. */
	zassert_equal(st.stale_syncs, before.stale_syncs,
		      "the follower declined the peer's frame");
	zassert_equal(st.last_counter, held + 4u,
		      "the follower reports counter %llu where the peer's "
		      "frame carried %llu", (unsigned long long)st.last_counter,
		      (unsigned long long)(held + 4u));

	zassert_equal(core_tf_counter(&fl_core), held,
		      "the follower's Core holds counter %llu, the later "
		      "reception's, where the timeframe's first reception set "
		      "%llu: a reception after the first one synchronized it",
		      (unsigned long long)core_tf_counter(&fl_core),
		      (unsigned long long)held);
	zassert_equal(st.beacons_rx, before.beacons_rx,
		      "the follower synchronized %u time(s) more in the "
		      "timeframe it had synchronized",
		      st.beacons_rx - before.beacons_rx);
	rstx_bcast_stop(&ts);
	rstx_bcast_stop(&fl);
}
