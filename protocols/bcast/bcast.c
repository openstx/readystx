/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * ReadySTX - toy broadcast protocol (rstx-bcast)
 *
 * Every timeframe is a flood. It carries cfg.nslots action slots of
 * cfg.action_slot_tu each - slot 0 the timesync (TS) node's beacon -
 * plus one remainder skip. Whoever
 * holds the payload re-transmits it in the next slot within a
 * per-timeframe budget of cfg.ntx transmissions (the TS included),
 * everyone else listens with a guarded RX.
 *
 * Two modes, cfg.mode, differing in what makes a node transmit;
 * in both a node whose budget is spent listens no further:
 *   GLOSSY  relays what it JUST received (Rx-Tx-Rx-Tx), so no two
 *           consecutive actions of one flood are both transmissions
 *           and a node listens in every slot it does not transmit in
 *           until its budget is spent.
 *           The scope is the flood: the next flood opens with slot 0,
 *           so a TS on a layout that leaves no action between them
 *           beacons in consecutive actions across the boundary.
 *           On a one-hop bench with room for the alternation that
 *           puts the TS on even slots and the followers concurrently
 *           on odd ones.
 *   ROF     keeps transmitting once the payload is in hand
 *           (Rx-Tx-Tx-Tx), spending the budget on consecutive slots
 *           and listening no further.
 * A network agrees on the mode: wherever the layout leaves the
 * alternation room the two put transmissions in different slots, so a
 * mixed one transmits into its own receive slots. At a budget of one
 * they run the same flood.
 *
 * The layout is one mechanism with no special cases: nslots 1 is a
 * bare beacon and nslots 2 with ntx 1 is a single relay behind it.
 *
 * A follower scans until any frame arrives, adopts its grid via
 * CORE_Tref_Sync and joins the flood; after resync_threshold
 * timeframes without a single reception it returns to scanning. Its
 * scan grid STEPS while it scans - one skip-only timeframe of
 * cfg.scan_step_tu ahead of each discovery window - because Core
 * leaves a tail of every discovery window uncovered and a grid
 * advancing by exactly one timeframe would leave that tail at one
 * phase forever (scan_schedule). Every transmission carries its own
 * slot-start TUC in the Core header, so ANY reception is
 * synchronizable: a follower re-anchors once per timeframe, on its
 * FIRST reception, recording the slot in stats.first_rx_slot.
 *
 * The chain is callback-driven: slot k+1 is committed from slot k's
 * end event on BOTH outcome paths, so every slot is allocated as an
 * action (or, defensively, a skip) and the remainder skip closes the
 * TU ledger before the next Schedule_Timeframe (which would otherwise
 * end with ERROR_TIMEFRAME_ACTIVE).
 *
 * Pure Core consumer: commands are issued from rstx_bcast_start and
 * from Core event callbacks only; the protocol owns no timers, no
 * threads, and never blocks. Which is exactly why frame_open()
 * exists: the protocol's only wake-up is an event about an action it
 * committed, so a node whose next timeframe fails to commit has no
 * wake-up left, so every commit is checked, repaired and retried,
 * and a node that cannot commit anything says so
 * (RSTX_BCAST_STATE_STALLED) instead of going quietly deaf.
 *
 * TREF sequencing: once a timeframe has been scheduled the protocol
 * re-anchors only through synchronization, so a follower re-enters
 * scanning on its free-running grid; refinement happens exclusively
 * through CORE_Tref_Sync, issued after a reception and before the next
 * timeframe is scheduled, so the TREF advance of Schedule_Timeframe
 * builds on the synced value.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <readystx/core.h>
#include <readystx/core_types.h>

#include "bcast.h"

/* Defaults; the timeframe length is this protocol's own pick. */
#define RSTX_BCAST_TIMEFRAME_TU_DEFAULT 1024u
#define RSTX_BCAST_ACTION_SLOT_TU_DEFAULT 66u
#define RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT 10u
/* The payload length rstx_bcast_config_default() fills. Any length a
 * CorePacket carries serves the protocol equally, since the content is
 * the application's; four octets is room for a sequence number, which
 * is the least an application floods to tell one timeframe's payload
 * from the next. */
#define RSTX_BCAST_PAYLOAD_LEN_DEFAULT 4u
/* The reserved interval rstx_bcast_config_default() fills: the longest
 * the field holds, 2^32 - 1 TU, which at this tree's 30.5 us TU is 36.4
 * hours. Every instance reserves an interval and terminates inside it; a
 * default that is a finite value rather than a sentinel keeps that true
 * of an application that never sets one, and the longest one keeps such
 * an application running as long as the binding can let it. */
#define RSTX_BCAST_DURATION_TU_DEFAULT 0xffffffffu

/* coreTuSize applied when the application has not set the attribute: a
 * network constant rather than a quantity read off the port, whose
 * value is the whole radio ticks in one nominal tick of the always-on
 * reference clock - 16 MHz over 32768 Hz, truncated from 488.28125,
 * since the attribute carries whole ticks. Constant because
 * `coreTuSize` is what a network agrees on: a node deriving its own
 * from its own clocks would meet a peer that derived another, which is
 * a rate error rather than a calibration. */
#define RSTX_BCAST_TU_SIZE_DEFAULT 488u

/* The start's own work, in system ticks: the longest the part takes
 * from the instant rstx_bcast_start() reads the clock to the instant
 * the RAL's intake samples radio time for the first action - Core's
 * Tref_Set, the map write to Core, the first timeframe's opening, the
 * beacon's payload, and Core's acceptance and submission of the
 * beacon, the IV seed it draws for a protected one and its channel
 * write included - measured on the nRF52840 in every configuration
 * that adds work inside the window, on both PHYs, the most of it with
 * a cipher. A term of the start headroom, and a measured one. */
#define RSTX_BCAST_START_WORK_SYS 17u

/* The start headroom's margin over the lead and the work, in system
 * ticks: what the measurement cannot hold fixed - an interrupt taken
 * inside the window, the same code timed differently in another image. */
#define RSTX_BCAST_START_MARGIN_SYS 3u

/* stats.first_rx_slot value while no reception has arrived in the
 * current timeframe (mirrors the bcast.h field documentation). */
#define RSTX_BCAST_NO_RX_SLOT 0xffu

/* The value `max_refused_timeframes` takes where the configuration
 * leaves it zero: the protocol's BCAST_MAX_REFUSED_TIMEFRAMES, which
 * bounds both of the counts below.
 *
 * The first count is timeframe openings frame_open may make without a
 * single action reaching the radio, before the node declares itself
 * stalled; the opening rstx_bcast_start makes is among them, so a start
 * into a dead radio stalls after that many openings in all. It is a
 * spin bound and not a retry budget: each opening advances TREF by at
 * least one timeframe - by a timeframe plus the scan step while the
 * node is scanning - so sixteen give the next target roughly half a
 * second of headroom at the default timeframe, far more lateness than
 * the work-item handoff can produce, and cost microseconds when the
 * radio is simply refusing every arm.
 *
 * The second is consecutive timeframes carrying at least one REFUSED
 * action request, and it is a separate bound because the first cannot
 * reach this state. `commit_attempts` counts timeframe OPENINGS since
 * an action last reached the radio, and it is cleared by any end event
 * that arrives with no commit on the stack - so a node with one action
 * accepted every timeframe clears it every timeframe while every other
 * action of that timeframe is refused, forever, and reports NORMAL
 * throughout. A refused action degrades to a skip, which keeps the TU
 * ledger complete and the schedule legal, and that is exactly what
 * makes the loss invisible: the node is scheduling correctly and
 * airing nothing. Counted in FRAMES rather than in refusals because a
 * run of consecutive refusals is bounded by the slots of one timeframe
 * - one accepted action ends it - so any threshold above `nslots` would
 * be unreachable and any threshold below it would fire on a single
 * transient. One attribute serves both, because both measure how long
 * a node may go on scheduling what the radio never airs. */
#define RSTX_BCAST_MAX_REFUSED_TIMEFRAMES_DEFAULT 16u

/* Fallbacks keep the source parseable outside a Kconfig build. */
#ifndef CONFIG_READYSTX_BCAST_NSLOTS
#define CONFIG_READYSTX_BCAST_NSLOTS 12
#endif
#ifndef CONFIG_READYSTX_BCAST_NTX
#define CONFIG_READYSTX_BCAST_NTX 6
#endif
/*
 * Which flooding mode the image selected, as a value rather than as a
 * pair of exclusive arms. What the form buys is that both halves of
 * the mapping COMPILE in every build, so the build that does not
 * select RoF still compiles the RoF half and a suite can hold the
 * mapping to the arm its own image was built with
 * (bcast/test_config_defaults). It does not make a fault in the arm
 * the image did not select observable - this is a literal, so that
 * arm is never evaluated - and the build that took neither Kconfig
 * symbol, the source read outside a Kconfig build, takes Glossy with
 * the rest of the defaults above.
 */
#if defined(CONFIG_READYSTX_BCAST_ROF)
#define RSTX_BCAST_ROF_SELECTED 1
#else
#define RSTX_BCAST_ROF_SELECTED 0
#endif

/* ------------------------------------------------------------------ */
/* The beacon payload, and the nonce built from it                      */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* The channel map                                                      */
/* ------------------------------------------------------------------ */

/*
 * This protocol computes no channel. Core selects one per action from
 * `coreChannelMap`, indexed by its own timeframe counter and the slot's
 * start TUC, so what is owned here is WHICH map is written and when.
 *
 * Two values only. Synchronized, the configured map, and Core hops over
 * it. Scanning, a map of the lowest member alone, which is a truthful
 * statement of which channels the node is using and stops Core moving
 * it: a node that has not heard the network would otherwise advance at
 * the network's rate and could stay one step away forever.
 *
 * The write is a Core command and its instant is the Configuration
 * Service's: no action slot upcoming. map_apply states where this
 * protocol writes.
 */
static uint64_t map_park(const struct rstx_bcast *bcast)
{
	uint64_t map = bcast->cfg.channel_map;

	/* The lowest member alone, which is the `channels[0]` of any
	 * ascending map. An empty map parks on nothing, because there is
	 * no hopping to stop.
	 *
	 * The two's complement is taken in the unsigned type: the map is
	 * a 64-bit set whose highest member is bit 63, and negating that
	 * one through a signed type overflows it. */
	return map & (~map + UINT64_C(1));
}

/* The map Core is hopping over, read the same way and for the same
 * reason. */
static uint64_t core_channel_map(struct rstx_bcast *bcast)
{
	bcast->map_seen = 0u;
	(void)rstx_core_config_get(bcast->core, RSTX_CORE_ATTR_CHANNEL_MAP);
	return bcast->map_seen;
}

/*
 * Two rules, and they are this function's whole content.
 *
 * A write Core's held value already matches is not issued. It would
 * change nothing, so it is answered from the read-back instead - which
 * is what lets every scan cycle go on saying which member it parks on
 * without writing it.
 *
 * A write that DOES change the map is issued only from an instant at
 * which no action of the run is upcoming, which is where Core admits it,
 * and the callers sit in it: before the first timeframe at start, from
 * the end event of a timeframe's last action before its remainder is
 * allocated, and from the reception that ends a discovery window, whose
 * command's lifecycle closes with the end event carrying that
 * reception. A timeframe NONE of whose actions reached the radio is no
 * exception: a RAL that refuses every arm has Core conclude them inside
 * the commands that scheduled them, and what stands ahead of the last
 * one's end is the remainder of the timeframe before it, a skip, which
 * freezes nothing.
 *
 * The outcome is checked all the same, for the liveness rule: a map
 * write that did not land leaves the node hopping where the network is
 * not, which is silence, and silence is what this protocol's every
 * other dropped return value was going to be too. The scan cycle and
 * the start treat it as they treat a refused commit - the repair loop,
 * a refused start - and the join as a join refused; the departure's
 * park leaves its outcome to the scan cycle that follows it, which
 * asks again. On this Core none of them meets a refusal.
 *
 * Returns 0 when the map Core will hop over is the one asked for.
 */
static int map_apply(struct rstx_bcast *bcast, uint64_t map)
{
	if (bcast->cfg.channel_map == 0u) {
		return 0;
	}
	if (core_channel_map(bcast) == map) {
		return 0;
	}
	return rstx_core_config_set(bcast->core, RSTX_CORE_ATTR_CHANNEL_MAP,
				    map);
}

/*
 * The number of the timeframe now open, read from Core rather than
 * mirrored: Core advances it per timeframe and adopts the network's at
 * every sync, so a copy here would be a second counter to keep right.
 * Answered synchronously into the capture below.
 */
static uint64_t core_timeframe_counter(struct rstx_bcast *bcast)
{
	bcast->tfc_seen = 0u;
	(void)rstx_core_config_get(bcast->core,
				   RSTX_CORE_ATTR_TIMEFRAME_COUNTER);
	return bcast->tfc_seen;
}

/*
 * A follower leaving the grid releases the TFC its Core holds, so that
 * the synchronization it rejoins from can set it from any received frame:
 * a Core holding a TFC takes its own TFC and TUC into a protected
 * reception's nonce and refuses a frame carrying others, and a scanning
 * node's windows hear the network's frames at positions of the network's,
 * not its own. The release is a `CORE_Tref_Set_Command` at the TREF the
 * node already holds, read through `CORE_Tref_Get_Command`, so the node
 * goes on scanning on the reference it had.
 */
static void release_the_held_tfc(struct rstx_bcast *bcast)
{
	bcast->tref_seen_valid = false;
	(void)rstx_core_tref_get(bcast->core);
	if (bcast->tref_seen_valid) {
		(void)rstx_core_tref_set(bcast->core, bcast->tref_seen);
	}
}

/*
 * Would a relay of this reception announce a source this protocol airs?
 *
 * Every frame of this protocol announces a SHORT source address,
 * so a reception announcing no source or another mode, or the
 * unassigned short address, synchronizes the node and is not relayed:
 * the frame is good enough to take a clock from and not good enough to
 * put this network's octets behind. What it is NOT is a path by which
 * frame content gets a relay refused: the reception still counts, the
 * node goes on flooding, and a payload it already holds is relayed on
 * it as on any other reception.
 */
static bool relay_source_ok(enum rstx_core_addr_mode mode, uint64_t addr)
{
	if (mode != RSTX_CORE_ADDR_MODE_SHORT) {
		return false;
	}
	return (uint16_t)addr != RSTX_CORE_SHORT_ADDRESS_NONE;
}

/*
 * The octets one of this protocol's frames carries behind the Core
 * header: the application's `payload_len`, and nothing of the
 * protocol's own. A reception of any other length is not one of this
 * protocol's frames.
 */
static uint16_t frame_len(const struct rstx_bcast *bcast)
{
	return (uint16_t)bcast->cfg.payload_len;
}

/*
 * Keep the plaintext of the payload this timeframe's relays carry, from
 * the octets it was written or received in and before anything seals
 * them.
 */
static void payload_keep(struct rstx_bcast *bcast, const uint8_t *data)
{
	memcpy(bcast->flood_payload, data, frame_len(bcast));
}

/*
 * Write the kept plaintext into a CorePacket about to be committed. The
 * packet a relay is committed from is not the one the payload arrived
 * in, so without this a relay airs whatever that packet last held,
 * which is the previous timeframe's payload.
 */
static void payload_put_kept(struct rstx_core_packet *packet,
			     const struct rstx_bcast *bcast)
{
	memcpy(packet->data, bcast->flood_payload, frame_len(bcast));
	packet->data_len = frame_len(bcast);
}

/*
 * Turn Core's frame protection on for this start: the network key written
 * to `coreSecurityKey`, then `TRUE` to `coreSecurityEnabled`, which is how
 * the layer above Core turns protection on.
 *
 * The protocol does it rather than leaving it to the application,
 * because a protocol whose frames cannot be protected must refuse to
 * start: either write Core refuses ends this start with the status Core
 * reported. The IV seed is Core's: the timesync node's Core draws one
 * at the first beacon it transmits, and a follower's relays are sealed
 * under the seed of the frame each relays, passed as `aux_sec`, so a
 * follower holds no IV state of its own and has nothing to
 * resynchronize when the originator starts again. An image built
 * without a cipher writes neither, and its frames go unprotected.
 */
#ifdef CONFIG_READYSTX_SECURITY

static int bcast_crypto_start(struct rstx_bcast *bcast, struct rstx_core *core)
{
	static const char key_hex[] = CONFIG_READYSTX_SECURITY_KEY;
	uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN];
	int err;

	/* The build refuses a key string that is not 32 hexadecimal
	 * characters (zephyr/readystx/CMakeLists.txt), so this parse
	 * cannot meet one; it is written not to run off the end anyway,
	 * because a constant that reaches here wrong is one nothing else
	 * would report. */
	for (size_t i = 0; i < sizeof(key); i++) {
		unsigned int hi, lo;

		if (key_hex[2 * i] == '\0' || key_hex[2 * i + 1] == '\0') {
			return -EINVAL;
		}
		hi = (unsigned int)key_hex[2 * i];
		lo = (unsigned int)key_hex[2 * i + 1];
		hi = (hi >= 'a') ? (hi - 'a' + 10u) :
		     (hi >= 'A') ? (hi - 'A' + 10u) : (hi - '0');
		lo = (lo >= 'a') ? (lo - 'a' + 10u) :
		     (lo >= 'A') ? (lo - 'A' + 10u) : (lo - '0');
		if (hi > 15u || lo > 15u) {
			return -EINVAL;
		}
		key[i] = (uint8_t)((hi << 4) | lo);
	}
	err = rstx_core_config_set_octets(core, RSTX_CORE_ATTR_SECURITY_KEY,
					  key, sizeof(key));
	if (err != 0) {
		return err;
	}
	/* From here a refused start owes Core the key back (bcast_detach). */
	bcast->key_written = true;
	return rstx_core_config_set(core, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u);
}

#else

static int bcast_crypto_start(struct rstx_bcast *bcast, struct rstx_core *core)
{
	(void)bcast;
	(void)core;
	return 0;
}

#endif /* CONFIG_READYSTX_SECURITY */

void rstx_bcast_config_default(struct rstx_bcast_config *cfg,
			       enum rstx_bcast_role role)
{
	/* Whole-struct default, so a caller-local config never carries
	 * stack garbage into a field this function does not set. */
	memset(cfg, 0, sizeof(*cfg));
	cfg->role = role;
	cfg->timeframe_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	cfg->action_slot_tu = RSTX_BCAST_ACTION_SLOT_TU_DEFAULT;
	cfg->scan_slot_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	cfg->resync_threshold = RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT;
	cfg->nslots = CONFIG_READYSTX_BCAST_NSLOTS;
	cfg->ntx = CONFIG_READYSTX_BCAST_NTX;
	cfg->mode = RSTX_BCAST_ROF_SELECTED ? RSTX_BCAST_ROF
					    : RSTX_BCAST_GLOSSY;
	cfg->payload_len = RSTX_BCAST_PAYLOAD_LEN_DEFAULT;
	cfg->duration_tu = RSTX_BCAST_DURATION_TU_DEFAULT;
	cfg->max_refused_timeframes = RSTX_BCAST_MAX_REFUSED_TIMEFRAMES_DEFAULT;
}

/*
 * The `Reason` of the termination a state reports: the end of the
 * reserved interval is the normal one, and the stop this protocol
 * specifies for itself - no commit possible - is an early one.
 */
enum rstx_bcast_term_reason rstx_bcast_term_reason(enum rstx_bcast_state state)
{
	switch (state) {
	case RSTX_BCAST_STATE_DONE:
		return RSTX_BCAST_TERM_NORMAL;
	case RSTX_BCAST_STATE_STALLED:
		return RSTX_BCAST_TERM_EARLY;
	default:
		return RSTX_BCAST_TERM_NONE;
	}
}

/*
 * Is this a state the instance never leaves? The two that terminate
 * it, each for its own reason and both documented as terminal at
 * `enum rstx_bcast_state`: one definition of what terminates, so the
 * indication and the record cannot disagree about it. What the
 * predicate is FOR is the frame record: delivery rides the next
 * opening, so a state after which nothing opens again is the one place
 * a completed timeframe can be lost.
 */
static bool state_is_terminal(enum rstx_bcast_state state)
{
	return rstx_bcast_term_reason(state) != RSTX_BCAST_TERM_NONE;
}

static void frame_close(struct rstx_bcast *bcast);

/*
 * Report the instance's condition, and hand over the timeframe it was
 * reached in where that condition is terminal.
 *
 * The close sits HERE rather than at each terminal transition because
 * the transitions are not alike and a rule written per site is one the
 * next site does not inherit: the reserved interval returns out of
 * `frame_open` ahead of the rotation, the opening bound gives up after
 * it, and the refused-frames bound never
 * reaches `frame_open` at all. Written here the condition is the one
 * thing they share, which is that the state they report is terminal -
 * so a transition added later is covered by having a state rather than
 * by anybody remembering this. It runs
 * BEFORE the state callback: the record describes a timeframe that has
 * already happened, while the state describes what the node did at the
 * end of it, and a client that tears down on a terminal report would
 * otherwise never see the frame it stopped in.
 *
 * The report of a terminal state is this binding's
 * `PROTOCOL-MGMT-TERM.indication`. Each terminal transition reports
 * once, and a terminal state leaves nothing of this instance
 * scheduled, so no end event arrives to run a callback of the instance
 * after it.
 */
static void notify(struct rstx_bcast *bcast)
{
	if (state_is_terminal(bcast->state)) {
		frame_close(bcast);
	}
	if (bcast->cb != NULL) {
		bcast->cb(bcast, bcast->state, &bcast->stats, bcast->user_data);
	}
}

/* ------------------------------------------------------------------ */
/* Commit sites: every Core schedule command the protocol issues       */
/* ------------------------------------------------------------------ */

/*
 * The protocol issues every ACTION-scheduling command through these
 * three wrappers and nowhere else, so that `commit_depth` marks exactly
 * the window in which an end event cannot mean an action ran.
 * `CORE_Schedule_Skip_Command` needs none: a skip completes at intake
 * and solicits no end event at all, so no action can be concluded
 * inside it.
 *
 * A RAL intake rejection concludes the action from inside the command
 * that queued it: Core's dispatch loop submits, the port refuses the
 * arm, and Core emits the end event and moves to the next queued
 * entry - all still inside the outermost schedule command, because the
 * loop is reentrancy-guarded and every command issued from the handlers
 * it calls merely queues. So an end event that arrives with no commit
 * on the stack came from the RAL sink, which only a radio operation
 * that actually ran can reach; one that arrives with a commit on the
 * stack did not. That is the distinction the liveness bound needs, and
 * it is structural: nothing in it is a clock, a status or a count.
 *
 * What it does rest on is the port contract (ral_port.h): an arm only
 * arms, and reports its outcome later through
 * rstx_ral_port_on_tx_done / on_rx_done, after the ramp-up the same
 * contract promises. A port concluding an accepted operation from
 * inside the arm would be reporting a completion before a start it
 * still owes.
 *
 * The depth is a counter rather than a flag because commits nest -
 * the handler Core calls from inside the loop commits the next slot
 * before returning - and it is the OUTERMOST one that spans the storm.
 * A plain counter is enough because the protocol runs in ONE
 * cooperative context: commands are issued from rstx_bcast_start and
 * from Core event callbacks, and no interrupt of this stack ever
 * touches the instance.
 */
static int commit_timeframe(struct rstx_bcast *bcast, uint32_t duration_tu)
{
	int err;

	/* The reserved interval is charged for every timeframe this
	 * protocol opens, and before the command that opens it: an action
	 * the RAL refuses at its arm concludes from inside the chain this
	 * timeframe starts, which can run back into frame_open before the
	 * command returns, and that call has to measure the interval
	 * against this timeframe already counted. Given back where Core
	 * refuses the timeframe itself, which allocates nothing - the same
	 * discipline the TU ledger keeps. Every caller has measured the
	 * cycle against the interval first, so the charge cannot carry the
	 * tally past it. */
	bcast->elapsed_tu += duration_tu;
	bcast->commit_depth++;
	err = rstx_core_schedule_timeframe(bcast->core, duration_tu);
	bcast->commit_depth--;
	if (err != 0) {
		bcast->elapsed_tu -= duration_tu;
	}
	return err;
}

static int commit_tx(struct rstx_bcast *bcast, uint32_t duration_tu,
		     struct rstx_core_packet *packet)
{
	/*
	 * This protocol addresses no destination, because a flood is
	 * for whoever hears it and the carrier is the network boundary.
	 * With no destination a frame names no PAN, so the membership rule
	 * Core holds a reception to does not reach it. Every frame
	 * announces a SHORT source, in every build, so that with the
	 * counter, the TUC and, where protected, `Aux Sec` it is
	 * self-contained: a node that holds no TFC can synchronize from it
	 * and, holding the key, verify it. The start refuses a node with no
	 * short address to announce.
	 *
	 * What a RELAY announces is the ORIGINATOR's address rather than
	 * its own, because a receiver in a contention slot learns who it
	 * would answer from this field and a forwarder that overwrote it
	 * would make every flood look like it came from the last hop: it
	 * passes the reception's source as `src_addr`, protected or not.
	 * The beacon carries no value, so Core writes this node's
	 * attribute exactly as it does for every caller that supplies
	 * none.
	 */
	struct rstx_core_tx_params params = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.src_addr = bcast->relay_src_addr,
		.has_src_addr = bcast->cfg.role != RSTX_BCAST_ROLE_TS &&
				bcast->has_payload,
		/* A protected frame carries the IV seed it is sealed under,
		 * so every frame of a flood carries the originator's seed
		 * and a node that has the key checks any of them. Core adds
		 * no `Aux Sec` to an unprotected frame whatever this
		 * says. */
		.aux_sec_present = RSTX_BCAST_SECURED != 0,
		/* A follower's relay is sealed under the seed of the frame
		 * it relays, passed as `aux_sec`, so it airs the octets the
		 * originator and every other relay of the slot air; the
		 * beacon, and the originator's relay of it, take Core's own
		 * seed. Only a protected frame carries one, so an
		 * unprotected reception gives none to pass. */
		.has_aux_sec = bcast->cfg.role != RSTX_BCAST_ROLE_TS &&
			       bcast->has_payload && bcast->relay_has_aux_sec,
	};
	int err;

	memcpy(params.aux_sec, bcast->relay_aux_sec, sizeof(params.aux_sec));

	bcast->commit_depth++;
	err = rstx_core_schedule_tx(bcast->core, duration_tu, packet,
				    &params);
	bcast->commit_depth--;
	return err;
}

static int commit_rx(struct rstx_bcast *bcast, uint32_t duration_tu,
		     struct rstx_core_packet *packet, bool discovery)
{
	/* The Frame Control field of every protected frame this protocol
	 * sends - no destination, a SHORT source, both time fields and
	 * `Aux Sec` - which is what a protected reception expects and
	 * what Core reads the header it authenticates from. Core uses it
	 * only while `coreSecurityEnabled` is TRUE. */
	static const struct rstx_core_rx_params expect = {
		.frame_control = RSTX_CORE_HDR_FC_ADDRESSED,
	};
	int err;

	bcast->commit_depth++;
	err = rstx_core_schedule_rx(bcast->core, duration_tu, packet,
				    discovery, &expect);
	bcast->commit_depth--;
	return err;
}


/* ------------------------------------------------------------------ */
/* Per-timeframe record: what this node did with each action slot      */
/* ------------------------------------------------------------------ */

/* Record one slot's outcome. The bound is defence rather than policy:
 * a layout wider than the record is refused at `rstx_bcast_start`,
 * so no slot index a running flood produces reaches it, and what it
 * guards against is a caller of this function rather than a
 * configuration. */
static void frame_mark(struct rstx_bcast *bcast, uint8_t slot,
		       enum rstx_bcast_slot outcome)
{
	if (slot < RSTX_BCAST_MAX_SLOTS) {
		bcast->frame.outcome[slot] = (uint8_t)outcome;
	}
}

/*
 * Hand the standing record to the observer, and open no successor.
 *
 * Every timeframe ends in one of two ways and this is what both go
 * through: another opens, or the instance reports a state it never
 * leaves. So the record is delivered whatever happened in the
 * timeframe - including one in which nothing was received, which no
 * other callback reports and which is exactly the interesting case,
 * and including the one a node stopped in. A scanning cycle is one
 * record of one slot.
 */
static void frame_close(struct rstx_bcast *bcast)
{
	if (!bcast->frame_started) {
		return;
	}
	/* The counter is what the node knew when the timeframe ENDED;
	 * the shape the opening set is what it committed to when the
	 * timeframe began, which is what says whether this was a scan
	 * window or a flood frame. */
	bcast->frame.counter = bcast->stats.last_counter;
	if (bcast->frame_cb != NULL) {
		bcast->frame_cb(bcast, &bcast->frame, bcast->frame_user);
	}
	bcast->frame.index++;
	/* Cleared so nothing delivers this record twice. The two callers
	 * can both reach one timeframe: an exit that reports a terminal
	 * state from inside `frame_open` runs after the rotation that
	 * opened the record it closes. */
	bcast->frame_started = false;
}

/*
 * Close the timeframe that ended and open the one that follows it.
 * Called from frame_open and from rstx_bcast_start, which between them
 * are every opening a node makes.
 */
static void frame_rotate(struct rstx_bcast *bcast)
{
	frame_close(bcast);
	bcast->frame_started = true;
	bcast->frame.state = (uint8_t)bcast->state;
	bcast->frame.nslots = (bcast->state == RSTX_BCAST_STATE_SCANNING) ?
			      1u : bcast->cfg.nslots;
	memset(bcast->frame.outcome, 0, sizeof(bcast->frame.outcome));
	bcast->frame_refusals = 0u;
	bcast->frame_ran = false;
}

static int flood_schedule_frame(struct rstx_bcast *bcast);
static void flood_on_slot_end(struct rstx_bcast *bcast, bool received,
			    const struct rstx_core_packet *pkt,
			    enum rstx_core_addr_mode src_mode,
			    uint64_t src_addr, const uint8_t *aux_sec);

/* ------------------------------------------------------------------ */
/* Scanning: how a follower joins                                      */
/* ------------------------------------------------------------------ */

/*
 * Complete the current timeframe with one skip covering everything not
 * yet allocated. The timeframe must be fully allocated before the next
 * Schedule_Timeframe (ERROR_TIMEFRAME_ACTIVE otherwise); after the
 * last flood slot this one skip spans the remainder, and that remainder
 * is the timeframe's OFF phase: nothing can be placed inside it, and
 * the next flood's first action lands at the next TREF.
 *
 * The permission is the caller's and is not the same at every call
 * site: it says which of this protocol's idle intervals is one a
 * device is free to spend with its radio off, and the remainder that
 * closes a flood timeframe is the only one. Core takes it: it sleeps
 * the radio across the remainder and wakes it for the next flood's
 * first action, which it holds back until then.
 */
static void fill_remainder(struct rstx_bcast *bcast, bool allow_sleep)
{
	if (bcast->tf_remaining_tu > 0u &&
	    rstx_core_schedule_skip(bcast->core, bcast->tf_remaining_tu,
				    allow_sleep) == 0) {
		bcast->tf_remaining_tu = 0u;
	}
}

/* One timeframe fully occupied by a single RX slot, committed with the
 * discovery intent, so Core covers it with a whole-slot detection
 * window instead of the guarded one and the platform's detection
 * deadline concludes an empty dwell at the slot boundary.
 *
 * Whole-slot is not whole: Core ends the detection window before the
 * slot end, and the next window opens one RX guard before an expected
 * PTA that sits `coreTxOffset` past its own slot's start, so
 * consecutive discovery windows leave a stretch uncovered between them
 * - rstx_core_scan_blind_ticks(), which measures both ends of it. The
 * network's grid
 * advances by exactly one timeframe; a scan grid that did the same
 * would hold that stretch at one phase of the timeframe forever, and a
 * transmitter falling in it would be missed by every window this node
 * ever opens - a node scanning forever while committing perfectly
 * well, which the liveness guard cannot see and a drift-free simulator
 * never walks out of.
 *
 * So the follower steps its own grid: one skip-only timeframe of
 * cfg.scan_step_tu opens ahead of each discovery window, and the
 * TREF advance of the window's own Schedule_Timeframe carries the step.
 * The step is longer than that stretch and no longer than timeframe
 * minus the stretch (both checked at start - see bcast.h), which is
 * what makes one step land any blind phase inside the next window
 * rather than past it: from any starting phase a follower joins within
 * two windows, on a network that uses one carrier for every action of
 * a timeframe. A window is one receive action and listens on one
 * channel, so where the map holds several members the range is
 * enforced unchanged and the bound is not a bound - what meets a
 * scanning node there is its window covering a whole timeframe rather
 * than one slot.
 *
 * The skip-only timeframe is a step, not a frame: it holds no action,
 * completes at intake and is not reported to the frame observer, so
 * what a scan cycle costs is one timeframe plus the step rather than
 * a second record to interpret.
 *
 * The scan window itself is untouched - still exactly one timeframe,
 * so the reception that ends it still advances TREF by exactly one
 * timeframe and the mirrored flood grid still lines up (bcast.h). The
 * repair the fix needed is entirely on the path that missed.
 */
static int scan_schedule(struct rstx_bcast *bcast)
{
	int err;

	if (!bcast->scan_step_spent) {
		err = commit_timeframe(bcast, bcast->cfg.scan_step_tu);
		if (err != 0) {
			return err;
		}
		bcast->scan_step_spent = true;
		/* Ledger before the skip that closes it, as below. A
		 * refused skip needs no branch of its own: the step
		 * timeframe stays under-allocated, the scan timeframe
		 * below is rejected with ERROR_TIMEFRAME_ACTIVE, and
		 * frame_open repairs the ledger and retries - the same
		 * repair every other under-allocation takes.
		 *
		 * No sleep permission: the step is the interval the
		 * two-window join bound is measured in, and a node that
		 * has not joined has no reception whose absence would tell
		 * it that its phase moved by anything other than one step. */
		bcast->tf_remaining_tu = bcast->cfg.scan_step_tu;
		fill_remainder(bcast, false);
	}

	err = commit_timeframe(bcast, bcast->cfg.scan_slot_tu);
	if (err != 0) {
		return err;
	}
	/* Ledger before the command and rolled back on rejection, like the
	 * flood's (see flood_schedule_frame): the scan RX allocates the
	 * whole timeframe, and a nested handler must see that. A Core
	 * intake rejection emits no END event but leaves the timeframe
	 * open and EMPTY, which only the restored remainder makes
	 * repairable. */
	bcast->tf_remaining_tu = 0u;
	/* A scanning node uses one channel and says so, which is what
	 * stops Core hopping it. By this point the map is already the
	 * parked one - a node that left the flood parked it as it left
	 * (see flood_finish_frame) and a node that never joined has been
	 * parked since it started - so this asks rather than writes.
	 * Where the map is not the parked one the write is issued here,
	 * where no action of the run is upcoming, and a refusal of it
	 * refuses the cycle the way a refused commit is: by the loop
	 * above this one, on the next timeframe. */
	err = map_apply(bcast, map_park(bcast));
	if (err == 0) {
		/* The discovery intent is what arms the whole-slot
		 * window; a scanning node has no grid a guarded window
		 * could be centred on. */
		err = commit_rx(bcast, bcast->cfg.scan_slot_tu,
				bcast->packet, true);
	}
	if (err != 0) {
		bcast->tf_remaining_tu = bcast->cfg.scan_slot_tu;
		return err;
	}
	/* The step is spent on the window that now exists, so the NEXT
	 * cycle owes a fresh one. Cleared here rather than at the
	 * timeframe above because a rejected RX sends frame_open round the
	 * repair loop, and a retry that stepped again would move a blind
	 * phase by two steps where the two-window bound is argued for one.
	 * A retried cycle costs a wasted timeframe, which is a whole
	 * number of them and so no phase at all. */
	bcast->scan_step_spent = false;
	return 0;
}

/*
 * Open the node's next timeframe - a scan window while unsynced, a
 * flood frame while on the grid - and do not return until something is
 * committed or the node is declared stalled. This is the protocol's
 * liveness guard: a node's only wake-up is the Core end event of an
 * action it committed itself, so leaving an event handler with an empty
 * schedule is terminal, silently.
 *
 * Two failure shapes arrive here and they behave differently:
 *   - a CORE intake rejection returns its status from the command and
 *     emits no end event, so nothing would continue the chain. The one
 *     repairable cause is an under-allocated timeframe, which the
 *     remainder skip closes; the loop then retries.
 *   - a RAL intake rejection is ACCEPTED by Core, which then concludes
 *     the action with ERROR_RX_FAILED / ERROR_TX_FAILED from inside the
 *     command. That end event re-enters this function through the
 *     normal chain - flat, not nested, since Core's dispatch is
 *     reentrancy-guarded - so this call returns success and the retry
 *     happens on the next entry. The spec closes the RX end status set
 *     (SUCCESS, ERROR_DETECTION_TIMEOUT, ERROR_RX_FAILED, CANCELLED),
 *     so the protocol cannot tell that outcome from a corrupted frame
 *     and must not stall on the status.
 *
 * Hence the bound counts PROGRESS, and progress is an action that
 * reached the radio: `commit_attempts` is cleared by an end event
 * arriving with no commit on the stack (note_action_end) and by
 * nothing else, so a node hearing nothing but corruption starts every
 * timeframe from zero while a radio refusing every arm accumulates all
 * sixteen.
 *
 * Elapsed time is NOT progress and cannot be substituted for it. A port
 * whose tick counter advances while its arms fail is conforming - the
 * RAL calls a refused arm a rejection at intake, not a pause - so a
 * bound that counts attempts sharing one clock reading resets on every
 * attempt against such a port and never reaches its limit.
 */
/*
 * How much of the reserved interval the next cycle of this state opens.
 * A flood cycle is one timeframe; a scanning cycle is two - the
 * skip-only step and the discovery window - and both are the protocol's
 * own reserved time, less a step already opened for a window a retry is
 * repeating (scan_schedule).
 *
 * A scanning cycle is two 32-bit configuration fields, and Core bounds
 * neither below the width of their sum, so the sum is formed in 64
 * bits.
 */
static uint64_t cycle_span_tu(const struct rstx_bcast *bcast)
{
	if (bcast->state != RSTX_BCAST_STATE_SCANNING) {
		return bcast->cfg.timeframe_tu;
	}
	return (bcast->scan_step_spent ? 0u : (uint64_t)bcast->cfg.scan_step_tu) +
	       bcast->cfg.scan_slot_tu;
}

/*
 * Whether the reserved interval still holds the next cycle.
 *
 * Asked as a remaining span rather than as a sum, because the ledger and
 * the bound are both 32-bit: a declared interval near the type's end
 * would carry the sum past it and admit the cycle the bound refuses.
 * `elapsed_tu` never exceeds `duration_tu`, so the subtraction holds:
 * every charge is made by commit_timeframe for a cycle this has
 * admitted, or by the start for one `first_cycle_fits` has.
 */
static bool cycle_fits(const struct rstx_bcast *bcast)
{
	return bcast->elapsed_tu < bcast->cfg.duration_tu &&
	       cycle_span_tu(bcast) <=
	       (uint64_t)(bcast->cfg.duration_tu - bcast->elapsed_tu);
}


/*
 * Whether the declared interval holds the cycle rstx_bcast_start opens.
 *
 * Asked as a remaining span rather than as a sum, which is the rule
 * frame_open states about the same question one cycle later and for
 * the same reason: a follower's first cycle is its step plus its scan
 * slot, both 32-bit configuration fields, so forming that sum at the
 * field width would accept an interval the first cycle runs far past
 * wherever the sum wraps. `scan_slot_tu` is the larger of the two,
 * the step being bounded below the slot above, so it is the term the
 * subtraction takes first.
 */
static bool first_cycle_fits(const struct rstx_bcast *bcast)
{
	if (bcast->cfg.role == RSTX_BCAST_ROLE_TS) {
		return bcast->cfg.duration_tu >= bcast->cfg.timeframe_tu;
	}
	return bcast->cfg.duration_tu >= bcast->cfg.scan_slot_tu &&
	       bcast->cfg.duration_tu - bcast->cfg.scan_slot_tu >=
	       bcast->cfg.scan_step_tu;
}

static void frame_open_once(struct rstx_bcast *bcast)
{
	/* The reserved interval, checked before anything is opened: a
	 * protocol that declares one must terminate WITHIN it, so the
	 * test is whether the timeframe about to be opened would run
	 * past the bound rather than whether the bound has been passed.
	 * A scanning cycle opens two Core timeframes - the step and the
	 * discovery window - and both are the protocol's time.
	 *
	 * Stopping here leaves the Core schedule empty on purpose. That
	 * is the liveness rule's one sanctioned exit and not a breach
	 * of it: the rule forbids leaving the schedule empty SILENTLY,
	 * and this state is reported. The timeframe that just ended was
	 * closed by its remainder skip before this runs, so the Core
	 * instance is left fully allocated and schedulable - except
	 * where Core refused that skip for capacity, which the repair
	 * loop below would have taken and these exits return ahead of.
	 * Such an instance is recoverable through the application's
	 * re-initialization rather than schedulable as it stands, which
	 * is the same state the opening bound leaves. */
	if (!cycle_fits(bcast)) {
		bcast->state = RSTX_BCAST_STATE_DONE;
		notify(bcast);
		return;
	}

	frame_rotate(bcast);

	for (;;) {
		int err;

		/* The opening bound: openings since an action last
		 * reached the radio, which note_action_end clears. */
		if (bcast->commit_attempts >= bcast->cfg.max_refused_timeframes) {
			break;
		}
		if (bcast->commit_attempts++ > 0u) {
			bcast->stats.rearms++;
		}
		/* A retried opening is measured against the interval like
		 * the first: the timeframe it replaces was accepted and
		 * charged, so the retry opens further time the interval has
		 * to hold. The first attempt passed the same question
		 * above, with nothing charged since. */
		if (!cycle_fits(bcast)) {
			bcast->state = RSTX_BCAST_STATE_DONE;
			notify(bcast);
			return;
		}

		err = (bcast->state == RSTX_BCAST_STATE_SCANNING) ?
		      scan_schedule(bcast) : flood_schedule_frame(bcast);
		if (err == 0) {
			return;
		}
		/* Close the TU ledger so the next Schedule_Timeframe is not
		 * rejected with ERROR_TIMEFRAME_ACTIVE forever. This closes
		 * whatever the ledger still holds, which is the timeframe
		 * the refused request was for and equally a flood timeframe
		 * whose own closing skip Core refused. No sleep permission
		 * in either case: the schedule request that would have
		 * filled this timeframe was just refused and the retry
		 * after it may be refused too, so nothing is armed beyond
		 * the interval and a device off across it has nothing left
		 * to bring it back - which is why a flood remainder
		 * reaching this path carries no permission where the one
		 * `flood_finish_frame` placed would have had it. A skip
		 * refused for capacity leaves the ledger open: every
		 * opening made here at one instant is a timeframe scheduled
		 * ahead of the clock, whose entry stands until it has run,
		 * and only the clock frees it - which the stall at the
		 * bound leaves to the application's re-initialization. */
		fill_remainder(bcast, false);
	}

	/* The opening bound is the one exit of the loop, and it leaves the
	 * schedule empty and reports it: a node that could not commit. */
	bcast->state = RSTX_BCAST_STATE_STALLED;
	notify(bcast);
}

/*
 * Open the next cycle, and never from underneath the opening of the
 * one before it.
 *
 * A timeframe whose every action Core refuses at its intake ends inside
 * the schedule command that opened it: the refused first action is
 * skipped and the chain runs on from index 1, each later index is
 * skipped the same way, and the frame's end asks for the next opening
 * before that command has returned. Made there, every such timeframe
 * would stand one more copy of the opening's frames on the stack, up to
 * the configured refusal bound, where a timeframe whose arms the RAL
 * refuses ends through Core's dispatch loop, whose later commands only
 * queue. So the call is recorded and made by the opening in progress
 * once its command returns: the same openings in the same order, one
 * deep, and counted against the same bounds, since no action reached
 * the radio in between.
 *
 * The transition that asked for a cycle is reported here, once that
 * cycle is open, because a deferred opening leaves its caller nothing to
 * read the outcome from: a node that locks is SYNCED, one that loses its
 * lock is SCANNING, and an opening that ended the instance has reported
 * that instead, which is the last report it makes.
 */
static void frame_open(struct rstx_bcast *bcast)
{
	if (bcast->chain_inline) {
		bcast->reopen = true;
		return;
	}
	do {
		bcast->reopen = false;
		frame_open_once(bcast);
	} while (bcast->reopen);
	if (bcast->announce) {
		bcast->announce = false;
		if (!state_is_terminal(bcast->state)) {
			notify(bcast);
		}
	}
}

/*
 * The scan RX concluded. This runs only while the node is SCANNING:
 * once it is on the grid the flood chain owns its RX end events.
 * A reception locks the node - adopt the sender's grid and open the
 * first flood timeframe - and anything else keeps scanning on the
 * free-running grid, since the protocol re-anchors only through
 * synchronization once a timeframe has been scheduled.
 */
static void scan_on_rx_end(struct rstx_bcast *bcast,
			   const struct rstx_core_event *event)
{
	if (bcast->state != RSTX_BCAST_STATE_SCANNING) {
		return;
	}

	if (event->schedule_rx_end.command_status != RSTX_CORE_SUCCESS) {
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN);
		frame_open(bcast);
		return;
	}
	frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_SYNC);

	const struct rstx_core_packet *pkt = event->schedule_rx_end.core_packet;

	/* The same rule the flood site applies, on two grounds. A header
	 * that announced no timeframe counter carries none, and `tfc`
	 * beside it is zero rather than a number; every rule this protocol
	 * runs on is indexed by that number, so such a frame is not one of
	 * this protocol's. A payload of any other length than this
	 * protocol's is not one of its frames either: one network runs one
	 * configuration, and reading a counter or a clock out of a frame
	 * of another length is taking them from a frame nothing of this
	 * network put on air. Either is declined here rather than joined.
	 * A counter is declined for nothing else: which frame a node may
	 * synchronize from is its Core's, and a scanning node's Core holds
	 * no TFC, so it takes whatever it is offered. */
	if (!event->schedule_rx_end.has_tfc ||
	    pkt->data_len != frame_len(bcast)) {
		bcast->stats.stale_syncs++;
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_RX_STALE);
		frame_open(bcast);
		return;
	}
	/* Refine TREF from this reception before the next timeframe is
	 * scheduled: the concluded RX handle stays valid via the
	 * retention ring and the scan timeframe is fully allocated at
	 * this point. What a scanning node cannot do is join on a sync
	 * Core refused for one of its other rules: it would believe it
	 * was on a grid it never adopted, so it stays scanning and is met
	 * by the flood again, the same recovery a refused channel map
	 * takes below. */
	if (rstx_core_tref_sync(bcast->core, bcast->rx_handle) != 0) {
		/* The window was marked SCAN_SYNC before the sync was
		 * attempted, because that is the only instant at which the
		 * frame is in hand. It did not become a join, so the record
		 * says which it was: a reader counting joins out of a stored
		 * record must not count a window whose sync Core refused. */
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		bcast->stats.stale_syncs++;
		frame_open(bcast);
		return;
	}
	/* Reported only once the join took, for the reason the flood site
	 * gives: a refused sync leaves this node where it was. */
	bcast->stats.last_counter = event->schedule_rx_end.tfc;
	bcast->stats.beacons_rx++;
	bcast->stats.rx_missed = 0u;
	bcast->misses = 0u;
	/* That sync is also what put this node into the sequence: it
	 * adopts the network's timeframe counter for the same reason it
	 * adopts its TREF, and from the same frame. So the full map goes
	 * back now - after the sync and before the first flood slot is
	 * committed, which is where the Configuration Service admits a
	 * write. */
	if (map_apply(bcast, bcast->cfg.channel_map) != 0) {
		/* The node would join a network it cannot follow, so it
		 * does not join: it stays scanning on the parked map and
		 * is met by the flood again, which is the recovery it
		 * already has. The mixed index bounds that wait at
		 * nothing - it is geometric - but a scan window covers a
		 * whole timeframe rather than one slot, so any one of
		 * the twelve landing on the parked member ends it. */
		frame_open(bcast);
		return;
	}
	/* On the grid BEFORE the first flood frame is opened, so
	 * frame_open opens the right kind of timeframe and a synchronous
	 * rejection of its slot 0 is handled by the flood chain. */
	bcast->state = RSTX_BCAST_STATE_SYNCED;
	bcast->announce = true;
	frame_open(bcast);
}

/* ------------------------------------------------------------------ */
/* The flood: every timeframe, every node, receive-then-transmit       */
/* ------------------------------------------------------------------ */

/*
 * CorePacket budget, reasoned against the packet manager in-use rule
 * (a CorePacket bound to an open TX/RX action lifecycle cannot back a
 * second action): the slot chain keeps AT MOST ONE action committed
 * per node at any time -- slot k+1 is committed only from slot k's
 * end event, after the Core closed slot k's action and released its
 * CorePacket -- so ONE flood TX CorePacket (payload copied fresh at
 * each commit) and ONE RX CorePacket suffice. Nothing is pipelined
 * one-ahead; back-to-back RX slots committed one-ahead would bind two
 * RX CorePackets at once and need an alternating pair. Totals
 * against the default four-slot pool
 * (CONFIG_READYSTX_PACKET_POOL_SIZE): TS 3 (beacon TX 'packet', flood
 * TX 'flood_packet', flood RX 'flood_packet_alt'); follower 2
 * (scan/flood RX 'packet', flood TX 'flood_packet').
 */

/* The flood chain owns every slot while the node is on the grid; an
 * unsynced follower is scanning and owns its own RX. */
static bool on_grid(const struct rstx_bcast *bcast)
{
	return bcast->state == RSTX_BCAST_STATE_RUNNING ||
	       bcast->state == RSTX_BCAST_STATE_SYNCED;
}

/*
 * Index of the flood slot whose end event is being handled, recovered
 * from the TU ledger: every committed flood slot subtracts
 * action_slot_tu from tf_remaining_tu and the remainder skip is only
 * issued after the last slot, so the count of committed slots is
 * (timeframe_tu - tf_remaining_tu) / action_slot_tu.
 */
static uint8_t flood_slot(const struct rstx_bcast *bcast)
{
	uint32_t alloc_tu = bcast->cfg.timeframe_tu - bcast->tf_remaining_tu;

	return (uint8_t)(alloc_tu / bcast->cfg.action_slot_tu - 1u);
}

/*
 * Open the next flood timeframe and commit its slot-0 action: the TS
 * transmits the new beacon (its first budget unit), a synced follower
 * listens with a guarded RX. Slots 1..nslots-1 are deliberately
 * NOT allocated here: flood_on_slot_end commits each next slot from the
 * current slot's end event, so a transmission can carry the payload
 * received one slot earlier.
 *
 * All bookkeeping consumed by the event handlers (TU ledger, budget,
 * beacon counter) is updated BEFORE the schedule command and rolled
 * back on intake rejection: a RAL-level rejection concludes the
 * action with a synchronous end event from inside the command,
 * and the nested handler must observe consistent frame state.
 */
static int flood_schedule_frame(struct rstx_bcast *bcast)
{
	int err;

	err = commit_timeframe(bcast, bcast->cfg.timeframe_tu);
	if (err != 0) {
		return err;
	}
	bcast->tf_remaining_tu = bcast->cfg.timeframe_tu;
	/* Per-frame state: in flood mode tx_pending counts the TX budget
	 * consumed in the current timeframe (the legacy beacon-pipeline
	 * meaning does not apply -- the flood never commits two beacons
	 * at once). */
	bcast->tx_pending = 0u;
	/* A follower starts every frame without the payload and earns it
	 * by receiving; the timesync node starts every frame WITH it,
	 * since the payload is its own beacon. */
	bcast->has_payload = false;
	bcast->stats.first_rx_slot = RSTX_BCAST_NO_RX_SLOT;

	bcast->tf_remaining_tu -= bcast->cfg.action_slot_tu;
	if (bcast->cfg.role == RSTX_BCAST_ROLE_TS) {
		struct rstx_core_packet *pkt = bcast->packet;

		/* The application's octets for this timeframe, asked for
		 * here because this is where the timeframe opens: the
		 * originator's payload is the application's per timeframe
		 * and not a value fixed at start. A source left unset floods
		 * zeros, which is still a payload of the configured length,
		 * and the protocol writes nothing of its own beside it. */
		if (bcast->cfg.payload_cb != NULL) {
			bcast->cfg.payload_cb(bcast, pkt->data,
					      bcast->cfg.payload_len,
					      bcast->user_data);
		} else {
			memset(pkt->data, 0, bcast->cfg.payload_len);
		}
		pkt->data_len = frame_len(bcast);
		/* The relays carry the same octets, and they cannot be read
		 * back out of the beacon's CorePacket: once committed its
		 * payload is frozen to this node, and the commit below can
		 * submit it and seal it in place. So the plaintext is kept
		 * here, as written, and every relay writes it into the relay
		 * CorePacket before its own commit. */
		payload_keep(bcast, pkt->data);
		bcast->has_payload = true;
		bcast->tx_pending = 1u;
		err = commit_tx(bcast, bcast->cfg.action_slot_tu, pkt);
		if (err != 0) {
			bcast->tx_pending = 0u;
		}
	} else {
		err = commit_rx(bcast, bcast->cfg.action_slot_tu,
				bcast->packet, false);
	}
	if (err != 0) {
		/* Core refused the first action at its own intake. The
		 * timeframe stands - Core accepted it and it is charged -
		 * so the refused action's index is allocated with a skip,
		 * as a later slot's is, and the flood goes on from index 1:
		 * a rejected request spends no budget and the procedure
		 * proceeds to the next index. No sleep permission, since
		 * the skip stands in for an action inside an open
		 * timeframe. Counted as a refused action request, not as a
		 * refused opening. Only a skip Core refuses as well leaves
		 * nothing to go on from, and that returns the opening's
		 * refusal to the loop that repairs it. The chain runs
		 * inside this command, so a timeframe it ends asks for the
		 * next opening from underneath this one, which frame_open
		 * defers to the opening in progress. */
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_REFUSED);
		bcast->stats.refusals++;
		bcast->frame_refusals++;
		if (rstx_core_schedule_skip(bcast->core,
					    bcast->cfg.action_slot_tu,
					    false) != 0) {
			bcast->tf_remaining_tu += bcast->cfg.action_slot_tu;
			return err;
		}
		bcast->chain_inline = true;
		flood_on_slot_end(bcast, false, NULL,
				  RSTX_CORE_ADDR_MODE_NONE, 0u, NULL);
		bcast->chain_inline = false;
	}
	return 0;
}

/*
 * Every flood slot of the frame has concluded: close the TU ledger
 * with the remainder skip, account a frame without a single reception
 * as one miss (follower), and open the next frame. Runs before the
 * next Schedule_Timeframe on every outcome path, so the timeframe is
 * always fully allocated (ERROR_TIMEFRAME_ACTIVE otherwise).
 *
 * This is the one skip this protocol grants the sleep permission on:
 * the timeframe's actions have all concluded, nothing else is placed
 * inside the remainder, and the next timeframe's first action is
 * committed before the interval opens - except where the protocol
 * stops here instead, which it reports rather than scheduling anything
 * at all - and only after a timeframe whose radio ran.
 */
static void flood_finish_frame(struct rstx_bcast *bcast)
{
	bool missed = bcast->cfg.role == RSTX_BCAST_ROLE_FOLLOWER &&
		      bcast->stats.first_rx_slot == RSTX_BCAST_NO_RX_SLOT;
	bool to_scanning = missed &&
			   bcast->misses + 1u >= bcast->cfg.resync_threshold;

	/*
	 * The map the cycle after this one hops over, written HERE, where
	 * the departure is decided: the timeframe's actions have concluded
	 * and nothing further of the run is committed, so no action of it
	 * is upcoming and Core admits the write - a timeframe the RAL
	 * refused whole included, whose actions Core concluded inside the
	 * commands that scheduled them, the remainder of the timeframe
	 * before it being a skip, which freezes nothing. Its outcome is read
	 * where the scan cycle opens: that cycle asks for the parked map
	 * before every window, writes it where Core holds another and
	 * refuses its cycle where the write is refused (`scan_schedule`), so
	 * the node leaves here whatever the write answered.
	 */
	if (to_scanning) {
		(void)map_apply(bcast, map_park(bcast));
	}

	/*
	 * The off phase is permitted to be slept only after a timeframe in
	 * which the radio ran: an action concluded with an outcome nothing
	 * but a running radio reports. A timeframe whose every action
	 * failed may be a radio refusing its arms, and Core holds the
	 * first action after a slept remainder until it wakes the radio,
	 * so a refusal there would be met at the wake rather than at this
	 * protocol's commit - outside the commit stack, where it reads as
	 * progress and the opening bound would never be reached. Awake,
	 * the next timeframe's arms are submitted as they are committed.
	 */
	fill_remainder(bcast, bcast->frame_ran);

	/*
	 * The bound over refused ACTION requests, evaluated here because
	 * this is where a whole frame's worth of them is known and
	 * because a frame that had none is the only thing that clears it.
	 * Clearing on an accepted action instead is what
	 * `commit_attempts` does, and it is why that bound cannot see
	 * this state: one accepted slot per timeframe is enough to hold
	 * it at zero forever.
	 */
	if (bcast->frame_refusals != 0u) {
		bcast->stats.refused_frames++;
		if (bcast->stats.refused_frames >=
		    bcast->cfg.max_refused_timeframes) {
			bcast->state = RSTX_BCAST_STATE_STALLED;
			notify(bcast);
			return;
		}
	} else {
		bcast->stats.refused_frames = 0u;
	}

	if (missed) {
		bcast->misses++;
		bcast->stats.rx_missed++;
		bcast->stats.rx_missed_total++;
		if (to_scanning) {
			bcast->misses = 0u;
			bcast->stats.resyncs++;
			/* Off the grid, the node's Core is released from the
			 * TFC it holds, so a scanning node synchronizes from
			 * whatever it is offered, which is how a network
			 * whose originator restarted is rejoined. */
			release_the_held_tfc(bcast);
			bcast->state = RSTX_BCAST_STATE_SCANNING;
			bcast->announce = true;
			frame_open(bcast);
			return;
		}
	}
	frame_open(bcast);
}

/*
 * Slot flood_slot(bcast) concluded: commit the next slot per
 * receive-then-transmit. pkt carries the reception that ended the
 * slot (NULL when it ended without one): a node that received and
 * still has budget relays the payload, everyone else with budget left
 * keeps listening, and a node whose budget is spent schedules nothing
 * more in the timeframe.
 * The ledger is decremented BEFORE each schedule command (see
 * flood_schedule_frame on nested end events); a Core intake rejection
 * emits no end event to drive the chain, so such a slot degrades to a
 * skip and the loop moves on.
 */
static void flood_on_slot_end(struct rstx_bcast *bcast, bool received,
			    const struct rstx_core_packet *pkt,
			    enum rstx_core_addr_mode src_mode,
			    uint64_t src_addr, const uint8_t *aux_sec)
{
	uint32_t slot_tu = bcast->cfg.action_slot_tu;
	uint8_t next = (uint8_t)(flood_slot(bcast) + 1u);

	/* A stop asked from the notification this slot's end raised ends
	 * the slot chain here: the action that raised it has concluded, so
	 * the run holds none, and the application that asked is called
	 * back nothing more of the run - not the payload this reception
	 * carries, nor the record of a timeframe this slot closes - and
	 * nothing more is committed, which the unwind would only cancel.
	 * The same holds after the payload is delivered below. */
	if (bcast->stop_pending) {
		return;
	}

	if (pkt != NULL && relay_source_ok(src_mode, src_addr) &&
	    bcast->cfg.role != RSTX_BCAST_ROLE_TS) {
		/* Hold the payload for the rest of the frame. Glossy only
		 * ever needs the reception that just ended; RoF transmits
		 * from this after it has stopped listening. What a relay
		 * airs is these octets at this length, which is this
		 * protocol's, since a reception of any other length was
		 * declined before it reached here. A reception whose source
		 * this deployment does not run is not kept, and it is not a
		 * decline: under Glossy the reception still arms the relay
		 * of a payload this node already holds, which is the
		 * reception's rather than the payload's.
		 *
		 * The first payload a follower takes in a timeframe is the
		 * one the application is handed, and the only one: every
		 * device relaying one flood transmits the same octets, so a
		 * later reception of the timeframe carries the payload
		 * already delivered. Delivered after it is kept, from the
		 * kept copy, so what the application sees is exactly what
		 * this node's relays will air. */
		bool first = !bcast->has_payload;

		payload_keep(bcast, pkt->data);
		bcast->relay_src_addr = (uint16_t)src_addr;
		bcast->relay_has_aux_sec = aux_sec != NULL;
		if (aux_sec != NULL) {
			memcpy(bcast->relay_aux_sec, aux_sec,
			       sizeof(bcast->relay_aux_sec));
		}
		bcast->has_payload = true;
		if (first && bcast->cfg.data_cb != NULL) {
			bcast->cfg.data_cb(bcast, bcast->flood_payload,
					   bcast->cfg.payload_len,
					   bcast->user_data);
			if (bcast->stop_pending) {
				return;
			}
		}
	}
	/* The originator keeps the beacon it wrote and hears nothing it
	 * would relay instead: its relays carry what it transmitted.
	 * A frame it hears under its own address and counter can still
	 * hold other octets - one recorded before a restart, which begins
	 * the counter again below what the previous run carried - and
	 * keeping it would put a frame of the previous run back on air. It
	 * still buys the Glossy relay below, which is the reception's, not
	 * the payload's. */

	for (; next < bcast->cfg.nslots; next++) {
		/* The relay condition, which is what the mode selects;
		 * the break below, where a spent budget stops the node, is
		 * both modes'. Glossy relays what it JUST received, so no
		 * two consecutive actions of one flood are both
		 * transmissions and a layout with room for it alternates
		 * (Rx-Tx-Rx-Tx). RoF stops listening once it has the
		 * payload and spends the whole budget on consecutive
		 * transmissions (Rx-Tx-Tx-Tx), which is more airtime per
		 * node and no second chance to hear a neighbour. */
		bool relay = bcast->has_payload &&
			     (bcast->cfg.mode == RSTX_BCAST_ROF || received);

		/* A node that has spent its budget listens no further, in
		 * either mode: it has nothing left to relay with what it
		 * would hear, so the receive arm would cost it the dwell
		 * and buy the flood nothing. This is the spec's default
		 * termination, `tx_count >= AscNumTx`.
		 *
		 * Breaking rather than skipping per slot is what leaves
		 * `tf_remaining_tu` whole, so the remainder skip allocates
		 * the rest of the timeframe in ONE skip carrying the sleep
		 * permission. The frame record needs nothing here: a slot
		 * nobody marks is already IDLE, which is what a skip is. */
		if (bcast->tx_pending >= bcast->cfg.ntx) {
			break;
		}

		bcast->tf_remaining_tu -= slot_tu;
		if (relay) {
			struct rstx_core_packet *fp = bcast->flood_packet;

			/* Before EVERY transmission of the relay CorePacket
			 * and not once per payload: this chain commits the
			 * same CorePacket again later in the timeframe, and
			 * the payload it must carry is its OWN timeframe's
			 * rather than what that packet last held. */
			payload_put_kept(fp, bcast);
			bcast->tx_pending++;
			if (commit_tx(bcast, slot_tu, fp) == 0) {
				return;
			}
			bcast->tx_pending--;
		} else {
			struct rstx_core_packet *rp =
				(bcast->cfg.role == RSTX_BCAST_ROLE_TS) ?
				bcast->flood_packet_alt : bcast->packet;

			if (commit_rx(bcast, slot_tu, rp, false) == 0) {
				return;
			}
		}
		/* Core intake rejection: no end event will continue the
		 * chain for this slot; keep the TUC ledger complete with a
		 * skip and try to keep listening in the following slot.
		 * Counted here because this is the only site at which a
		 * flood action request is refused, and because nothing
		 * downstream of it is evidence that it happened: the skip
		 * keeps the ledger complete and the chain advances, so an
		 * uncounted refusal is airtime lost silently. */
		frame_mark(bcast, next, RSTX_BCAST_SLOT_REFUSED);
		bcast->stats.refusals++;
		/* Bounded by the loop above, which runs at most nslots
		 * times and nslots is itself an octet, so the counter
		 * cannot wrap inside one frame. */
		bcast->frame_refusals++;
		bcast->tf_remaining_tu += slot_tu;
		/* No sleep permission: this skip stands in for an action of
		 * the flood rather than closing the timeframe it sits
		 * inside, so the timeframe is still open and an action may
		 * yet be placed after it, which is not an off phase. */
		if (rstx_core_schedule_skip(bcast->core, slot_tu, false) != 0) {
			break;
		}
		bcast->tf_remaining_tu -= slot_tu;
		received = false;
	}
	flood_finish_frame(bcast);
}

/* A flood TX concluded: slot 0 is the TS beacon, slots >= 1 are
 * relays, the TS's own included. The budget was consumed at commit
 * time; the counters record on-air successes only. */
static void flood_on_tx_end(struct rstx_bcast *bcast,
			  enum rstx_core_status status)
{
	frame_mark(bcast, flood_slot(bcast),
		   status == RSTX_CORE_SUCCESS ? RSTX_BCAST_SLOT_TX :
						 RSTX_BCAST_SLOT_TX_ERROR);
	if (status == RSTX_CORE_SUCCESS) {
		if (flood_slot(bcast) == 0u) {
			/* Read here rather than carried from the commit:
			 * the timeframe has not closed, so Core still
			 * holds the number the beacon went out with, and
			 * a value stashed at the commit would be
			 * overwritten by the next frame's opening before
			 * a reader of the statistics could see it. */
			bcast->stats.beacons_tx++;
			bcast->stats.last_counter =
				core_timeframe_counter(bcast);
			notify(bcast);
		} else {
			bcast->stats.relays_tx++;
		}
	}
	flood_on_slot_end(bcast, false, NULL,
			  RSTX_CORE_ADDR_MODE_NONE, 0u, NULL);
}

/*
 * A flood RX concluded. Every successful reception counts in flood_rx
 * (the TS's additionally as an echo). The FIRST reception of the
 * timeframe re-anchors a follower's TREF -- one re-anchor per frame
 * keeps the grid stable, and later receptions of the same frame would
 * re-derive the same instant anyway -- and is the one reported
 * through the callback, its slot recorded in stats.first_rx_slot.
 */
static void flood_on_rx_end(struct rstx_bcast *bcast,
			  const struct rstx_core_event *event)
{
	bool ok = event->schedule_rx_end.command_status == RSTX_CORE_SUCCESS;
	const struct rstx_core_packet *pkt = ok ?
		event->schedule_rx_end.core_packet : NULL;
	bool first = bcast->stats.first_rx_slot == RSTX_BCAST_NO_RX_SLOT;
	/* A reception this node will not take the network's position
	 * from, on either of two grounds and whatever this node's role: a
	 * header that announced no timeframe counter, because the number
	 * it lacks is what selects the channel, orders the grid and
	 * enters the nonce, and a payload of any other length than this
	 * protocol's. Nothing else about the counter declines a
	 * reception: which frame a node may synchronize from is its
	 * Core's. */
	bool stale = ok && (!event->schedule_rx_end.has_tfc ||
			    pkt->data_len != frame_len(bcast));

	/* A follower's FIRST reception is the one that re-anchors TREF, so
	 * it is worth a code of its own; the spec's RX end status set
	 * cannot separate a corrupted frame from a submission the RAL
	 * refused, so both read as RX_ERROR here and say so. */
	frame_mark(bcast, flood_slot(bcast),
		   !ok ? (event->schedule_rx_end.command_status ==
			  RSTX_CORE_ERROR_DETECTION_TIMEOUT ?
			  RSTX_BCAST_SLOT_LISTEN : RSTX_BCAST_SLOT_RX_ERROR) :
		   stale ? RSTX_BCAST_SLOT_RX_STALE :
		   (first && bcast->cfg.role != RSTX_BCAST_ROLE_TS) ?
		   RSTX_BCAST_SLOT_RX_SYNC : RSTX_BCAST_SLOT_RX);

	if (ok) {
		bcast->stats.flood_rx++;
		if (stale) {
			/* Heard, and unusable: a frame that announced no
			 * counter, or whose payload is not this protocol's
			 * length, is not this protocol's. The timeframe is
			 * left counting as a miss - first_rx_slot stays
			 * unset and the miss run is not cleared - because a
			 * node that can hear frames and not use them is as
			 * far off the grid as one that hears nothing, and
			 * the miss run is what carries it back to scanning.
			 * Nothing is relayed either: this node is not on any
			 * sequence this frame belongs to. */
			bcast->stats.stale_syncs++;
			flood_on_slot_end(bcast, false, NULL,
					  RSTX_CORE_ADDR_MODE_NONE, 0u, NULL);
			return;
		}
		/* Not reported for a reception the `stale` arm above
		 * declined. The statistic is what an operator reads as
		 * the node's position, and such a frame carries no
		 * counter of this network's - the zero beside a missing
		 * field, or a number read out of a frame of another
		 * length - so it would show the grid jumping while
		 * nothing had moved. It reaches the per-timeframe record
		 * through frame_rotate, so the same would be true there.
		 * The one declined reception recorded here even so is a
		 * follower's first reception of a timeframe whose
		 * `CORE_Tref_Sync_Command` Core then refuses: the counter
		 * is recorded before that refusal is known. */
		bcast->stats.last_counter = event->schedule_rx_end.tfc;
		if (bcast->cfg.role == RSTX_BCAST_ROLE_TS) {
			bcast->stats.echoes_rx++;
			if (bcast->stats.first_rx_slot ==
			    RSTX_BCAST_NO_RX_SLOT) {
				bcast->stats.first_rx_slot = flood_slot(bcast);
			}
		} else if (bcast->stats.first_rx_slot ==
			   RSTX_BCAST_NO_RX_SLOT) {
			/* Re-anchor before the relay is committed, so every
			 * follower relaying this payload derives the same
			 * PTA (the concurrent-transmission property). A
			 * refusal here is not a miss to be absorbed: the
			 * grid this node would relay on is not the one the
			 * frame came from, so the reception is spent the
			 * same way a frame carrying no counter is. */
			if (rstx_core_tref_sync(bcast->core,
						bcast->rx_handle) != 0) {
				bcast->stats.stale_syncs++;
				frame_mark(bcast, flood_slot(bcast),
					   RSTX_BCAST_SLOT_RX_STALE);
				flood_on_slot_end(bcast, false, NULL,
						  RSTX_CORE_ADDR_MODE_NONE,
						  0u, NULL);
				return;
			}
			bcast->stats.first_rx_slot = flood_slot(bcast);
			bcast->stats.beacons_rx++;
			bcast->stats.rx_missed = 0u;
			bcast->misses = 0u;
			notify(bcast);
		}
	}
	flood_on_slot_end(bcast, ok, pkt,
			  event->schedule_rx_end.src_addr_mode,
			  event->schedule_rx_end.src_addr,
			  event->schedule_rx_end.has_aux_sec ?
			  event->schedule_rx_end.aux_sec : NULL);
}

/* ------------------------------------------------------------------ */
/* Core event sinks                                                    */
/* ------------------------------------------------------------------ */

/*
 * Give back everything rstx_bcast_start() took: the action the run holds,
 * the protection it turned on, the CorePackets, and the Core event sink.
 *
 * Order is the whole content of this function. The sink goes first, so
 * that the cancelled action's end event and the end events of the
 * commands below cannot re-enter handlers whose state is being
 * dismantled; NULL rather than the displaced sink, because none of the
 * three parties that could be holding the sink at this point may be
 * handed these events - not the layer above, which issued none of these
 * commands; not this protocol's steady-state handler, whose state is
 * being dismantled under it; and not the start-time sink a start still
 * holds when it fails before the steady-state one is installed, whose
 * state is a frame of the failing call.
 *
 * The cancel goes next. `CORE_Cancel_Command` ends an active TX or RX
 * command whatever its state, a transmission already on air included,
 * which Core aborts through `RAL_Cancel_Command`. This protocol holds
 * at most one such command at a time - each slot is committed from the
 * end event of the one before it, and a timeframe's first from the
 * opening that follows the last - so the one cancel ends every action
 * the run scheduled, and nothing of the run goes on air after it. What
 * the run scheduled beside its actions, the skips and the start of a
 * timeframe, allocates no handle and is no active command, so nothing
 * cancels it and nothing of it is aired.
 *
 * The FALSE write comes after the cancel: Core refuses a configuration
 * write while an upcoming action slot stands, which the cancel is what
 * ends, and what stands of the run after it - the remainder of the slot
 * it ended, a skip of the run ahead - is skips, which freeze nothing. A
 * run that wrote the network key gives protection back as it found it,
 * off, and the key it wrote removed - Core removes it through
 * `RAL_Crypto_RemoveKey_Command`, and the RAL sets every copy to zero
 * before it reports the removal - on a start's own failure path and at
 * a stop alike. Where Core refuses the write anyway - a RAL busy with
 * another client's operation - nothing below depends on it: protection
 * and the key stay as Core holds them, and a start on that Core is
 * refused until protection is off.
 *
 * Only then can the packets go, and with them the RAL PacketBuffers
 * behind them - which is the whole point: abandoning a CorePacket
 * abandons a slot of a pool the RAL shares with every other client, and
 * `rstx_core_init` cannot release a CorePacket it has memset away: the
 * packets are Core's own state and only their holder can give them back.
 *
 * Leaves bcast->state alone: a start that fails at the liveness bound
 * reports STALLED, and this runs on that path too.
 */
static void bcast_detach(struct rstx_bcast *bcast)
{
	struct rstx_core_packet **owned[] = {
		&bcast->packet, &bcast->flood_packet, &bcast->flood_packet_alt,
	};
	struct rstx_core *core = bcast->core;

	core->event_cb = NULL;
	core->user_data = NULL;

	if (bcast->open_handle != RSTX_CORE_HANDLE_INVALID) {
		/* An ERROR_ACTIVE_COMMAND_NOT_FOUND here names an action that
		 * has concluded, which leaves nothing to end. */
		(void)rstx_core_cancel(core, bcast->open_handle);
		bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
	}
	if (bcast->key_written) {
		(void)rstx_core_config_set(core, RSTX_CORE_ATTR_SECURITY_ENABLED,
					   0u);
	}
	bcast->key_written = false;
	/* The run's last timeframe, closed by a skip over what its slots
	 * left: a protocol that stops requesting actions before a
	 * timeframe's end allocates the rest of it, and a timeframe left
	 * partly allocated is one after which Core accepts no further
	 * timeframe, which would refuse the next start on this Core.
	 * Without the sleep permission, since no action follows it to wake
	 * the radio for. */
	fill_remainder(bcast, false);
	for (size_t i = 0; i < sizeof(owned) / sizeof(owned[0]); i++) {
		if (*owned[i] != NULL) {
			/* The result is dropped because it is SUCCESS: the
			 * cancel above closed every action Core holds, so
			 * no CorePacket is in use, and a delete that is not
			 * refused as in use releases its buffer and
			 * succeeds. */
			(void)rstx_core_packet_delete(core, *owned[i]);
			*owned[i] = NULL;
		}
	}

	core->event_cb = bcast->prev_cb;
	core->user_data = bcast->prev_user_data;
	bcast->attached = false;
}

/*
 * The stop, performed where no frame of this protocol is on the stack:
 * at the call, or at the unwind of the event a callback asked it from.
 * It gives back what the run holds (bcast_detach) and leaves the
 * instance IDLE, so the stop returns with nothing of the run going on
 * air and, where Core admits the write, protection off and the key gone.
 */
static void stop_run(struct rstx_bcast *bcast)
{
	if (bcast->attached) {
		bcast_detach(bcast);
	}
	/* Reached whether or not there was anything to give back - a start
	 * that failed has already unwound itself, and a second stop is not
	 * an error - because what this call promises the caller is the
	 * state, not the bookkeeping. The counters stay readable: a stall
	 * is evidence. */
	bcast->state = RSTX_BCAST_STATE_IDLE;
}


/*
 * An action lifecycle closed: nothing is outstanding for
 * rstx_bcast_stop() to cancel, and - if no commit is on the stack -
 * the radio ran an operation, which is the progress the liveness
 * bound counts (see frame_open and the commit wrappers).
 */
static void note_action_end(struct rstx_bcast *bcast)
{
	bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
	if (bcast->commit_depth == 0u) {
		bcast->commit_attempts = 0u;
	}
}

static void bcast_core_event(struct rstx_core *core,
			     const struct rstx_core_event *event,
			     void *user_data)
{
	struct rstx_bcast *bcast = user_data;

	(void)core;
	/*
	 * Depth of this protocol's own frames on the stack, kept for
	 * rstx_bcast_stop(): the application is called back from inside
	 * the slot chain, which commits the next slot from the same stack
	 * after the callback returns, so a stop asked from there is
	 * recorded and performed at the unwind below - the first moment
	 * nothing underneath can still be holding the instance.
	 */
	bcast->event_depth++;
	switch (event->id) {
	case RSTX_CORE_EVT_COMMAND_STATUS:
		if (event->command_status.command_status !=
		    RSTX_CORE_ACCEPTED) {
			break;
		}
		/* The action Core has accepted and not yet concluded, which
		 * is what rstx_bcast_stop() has to cancel before the
		 * CorePacket bound to it can be deleted. */
		if (event->command_status.command_id ==
		    RSTX_CORE_CMD_SCHEDULE_RX ||
		    event->command_status.command_id ==
		    RSTX_CORE_CMD_SCHEDULE_TX) {
			bcast->open_handle =
				event->command_status.command_handle;
		}
		/* The RX handle arrives at intake; Tref_Sync consumes
		 * it after the slot concludes, so it outlives
		 * open_handle. */
		if (event->command_status.command_id ==
		    RSTX_CORE_CMD_SCHEDULE_RX) {
			bcast->rx_handle = event->command_status.command_handle;
		}
		break;
	case RSTX_CORE_EVT_SCHEDULE_TX_END:
		note_action_end(bcast);
		if (event->schedule_tx_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			bcast->frame_ran = true;
		}
		/* Both roles transmit in the flood; a scanning node never
		 * does. */
		if (on_grid(bcast)) {
			flood_on_tx_end(bcast,
					event->schedule_tx_end.command_status);
		}
		break;
	case RSTX_CORE_EVT_SCHEDULE_RX_END:
		note_action_end(bcast);
		if (event->schedule_rx_end.command_status ==
			    RSTX_CORE_SUCCESS ||
		    event->schedule_rx_end.command_status ==
			    RSTX_CORE_ERROR_DETECTION_TIMEOUT) {
			bcast->frame_ran = true;
		}
		/* On the grid every slot is the flood's; off it, the only
		 * RX a node has is its scan. */
		if (on_grid(bcast)) {
			flood_on_rx_end(bcast, event);
		} else {
			scan_on_rx_end(bcast, event);
		}
		break;
	case RSTX_CORE_EVT_TREF_GET_END:
		/* The answer to the one TREF read this protocol makes
		 * (release_the_held_tfc). */
		if (event->tref_get_end.command_status == RSTX_CORE_SUCCESS) {
			bcast->tref_seen = event->tref_get_end.tref;
			bcast->tref_seen_valid = true;
		}
		break;
	case RSTX_CORE_EVT_CONFIG_GET_END:
		/* The answers to this protocol's own two reads, and no
		 * others: the check says which rather than assuming that
		 * a read in flight is the one it wanted. */
		if (event->config_get_end.command_status !=
		    RSTX_CORE_SUCCESS) {
			break;
		}
		if (event->config_get_end.attribute ==
		    RSTX_CORE_ATTR_TIMEFRAME_COUNTER) {
			bcast->tfc_seen =
				(uint64_t)event->config_get_end.value;
		} else if (event->config_get_end.attribute ==
			   RSTX_CORE_ATTR_CHANNEL_MAP) {
			bcast->map_seen =
				(uint64_t)event->config_get_end.value;
		}
		break;
	default:
		break;
	}
	if (--bcast->event_depth == 0u && bcast->stop_pending) {
		bcast->stop_pending = false;
		stop_run(bcast);
	}
}

/* Captures for the synchronously answered start-time commands; lives
 * on the rstx_bcast_start stack, valid for the duration of the calls
 * it observes. */
struct bcast_start_caps {
	rstx_core_conf_value_t tu_size;
	bool tu_size_valid;
	/* `coreShortAddress`, read once so a node with no address to
	 * announce is refused by the start rather than airing the
	 * unassigned value in every frame. */
	rstx_core_conf_value_t src_addr;
	bool src_addr_valid;
	/* `coreSecurityEnabled` as the start found it, which a start with a
	 * cipher compiled in needs off. */
	rstx_core_conf_value_t protection;
	bool protection_valid;
	struct rstx_core_packet *pkt;
};

static void bcast_start_sink(struct rstx_core *core,
			     const struct rstx_core_event *event,
			     void *user_data)
{
	struct bcast_start_caps *caps = user_data;

	(void)core;
	switch (event->id) {
	case RSTX_CORE_EVT_CONFIG_GET_END:
		if (event->config_get_end.command_status != RSTX_CORE_SUCCESS) {
			break;
		}
		if (event->config_get_end.attribute == RSTX_CORE_ATTR_TU_SIZE) {
			caps->tu_size = event->config_get_end.value;
			caps->tu_size_valid = true;
		} else if (event->config_get_end.attribute ==
			   RSTX_CORE_ATTR_SHORT_ADDRESS) {
			caps->src_addr = event->config_get_end.value;
			caps->src_addr_valid = true;
		} else if (event->config_get_end.attribute ==
			   RSTX_CORE_ATTR_SECURITY_ENABLED) {
			caps->protection = event->config_get_end.value;
			caps->protection_valid = true;
		}
		break;
	case RSTX_CORE_EVT_PACKET_CREATE_END:
		if (event->packet_create_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			caps->pkt = event->packet_create_end.core_packet;
		}
		break;
	default:
		break;
	}
}

/*
 * How far ahead of the instant it reads the clock the start anchors
 * TREF, in system ticks: the lead the RAL's transmit intake applies to
 * the first beacon, read from the RAL through Core, the start's own
 * work between its clock read and that intake, the margin, and one tick
 * for the clock's own. The instant read may lie anywhere inside the
 * tick the read returns, so a reference placed H ticks after it is
 * placed more than H - 1 ticks after now.
 *
 * Every term but the work and the margin is read when the start runs,
 * so the headroom follows the port the RAL is bound to and a
 * transmit calibration stored on it. The `coreTxOffset` the start
 * writes puts the first slot's PTA further out still, and is not
 * counted: it is the slot's head, which the PHY's own lead fills.
 */
static rstx_system_instant_t start_headroom(const struct rstx_core *core)
{
	return rstx_core_tx_lead_sys(core) + RSTX_BCAST_START_WORK_SYS +
	       RSTX_BCAST_START_MARGIN_SYS + 1u;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

int rstx_bcast_start(struct rstx_bcast *bcast, struct rstx_core *core,
		     const struct rstx_bcast_config *config,
		     rstx_bcast_cb_t cb, void *user_data)
{
	struct bcast_start_caps caps = { 0 };
	rstx_system_instant_t headroom;
	uint32_t tu_size;
	int err;

	if (bcast == NULL || core == NULL || config == NULL) {
		return -EINVAL;
	}
	if (config->role != RSTX_BCAST_ROLE_TS &&
	    config->role != RSTX_BCAST_ROLE_FOLLOWER) {
		return -EINVAL;
	}

	memset(bcast, 0, sizeof(*bcast));
	bcast->core = core;
	bcast->cfg = *config;
	bcast->cb = cb;
	bcast->user_data = user_data;
	bcast->rx_handle = RSTX_CORE_HANDLE_INVALID;
	bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
	bcast->stats.first_rx_slot = RSTX_BCAST_NO_RX_SLOT;

	/* Zero-valued fields take the defaults. */
	if (bcast->cfg.timeframe_tu == 0u) {
		bcast->cfg.timeframe_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	}
	if (bcast->cfg.action_slot_tu == 0u) {
		bcast->cfg.action_slot_tu = RSTX_BCAST_ACTION_SLOT_TU_DEFAULT;
	}
	if (bcast->cfg.scan_slot_tu == 0u) {
		bcast->cfg.scan_slot_tu = bcast->cfg.timeframe_tu;
	}
	if (bcast->cfg.resync_threshold == 0u) {
		bcast->cfg.resync_threshold = RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT;
	}
	if (bcast->cfg.nslots == 0u) {
		bcast->cfg.nslots = CONFIG_READYSTX_BCAST_NSLOTS;
	}
	if (bcast->cfg.ntx == 0u) {
		bcast->cfg.ntx = CONFIG_READYSTX_BCAST_NTX;
	}
	if (bcast->cfg.max_refused_timeframes == 0u) {
		bcast->cfg.max_refused_timeframes =
			RSTX_BCAST_MAX_REFUSED_TIMEFRAMES_DEFAULT;
	}
	/* The start-time layout refusals: a slot wider than the
	 * timeframe, a follower's scan window that is not the network's
	 * timeframe, and a flood that does not fit. */
	if (bcast->cfg.action_slot_tu > bcast->cfg.timeframe_tu) {
		return -EINVAL;
	}
	if (bcast->cfg.role == RSTX_BCAST_ROLE_FOLLOWER &&
	    bcast->cfg.scan_slot_tu != bcast->cfg.timeframe_tu) {
		/* The scan window IS a timeframe: the reception that ends it
		 * re-anchors TREF to the sender's grid, and Core then
		 * advances TREF by the duration of the timeframe that was
		 * scheduled. Anything but the network's timeframe duration
		 * puts the first mirrored flood grid that far off the grid
		 * it just adopted, which is the contract this header states.
		 * Rejected here, before the event sink is taken, so a
		 * refused configuration costs nothing to unwind. */
		return -EINVAL;
	}
	if (bcast->cfg.ntx == 0u ||
	    (uint64_t)bcast->cfg.nslots * bcast->cfg.action_slot_tu >
	    bcast->cfg.timeframe_tu) {
		/* Every node needs a transmission budget, and every slot
		 * of the layout must fit the timeframe (bcast.h). */
		return -EINVAL;
	}
	if (bcast->cfg.nslots > RSTX_BCAST_MAX_SLOTS) {
		/* The per-timeframe record advertises `nslots` slots and
		 * carries RSTX_BCAST_MAX_SLOTS of them, so a wider layout
		 * would tell an observer to read past `outcome[]`.
		 * The width is a build-time constant and this is a
		 * run-time field, so the Kconfig range bounds the default
		 * and not a value a caller supplies. Refused here rather
		 * than clamped in the writer, which would answer a caller
		 * who asked for one layout with a record of another. */
		return -EINVAL;
	}
	if (bcast->cfg.payload_len == 0u) {
		/* A flood carries a payload: the originator starts every
		 * timeframe holding one, which an empty payload is not.
		 * Refused rather than defaulted, unlike the layout's
		 * zeroes, because the length is agreed network-wide and
		 * read off every frame, so a node that guessed it would
		 * be a node that hears nothing. */
		return -EINVAL;
	}
	/* The protocol is the Core event consumer from here on; sink
	 * registration belongs to the layer directly above (the same
	 * contract Core applies to the RAL). Start-time commands
	 * answer synchronously into a temporary capture sink. */
	bcast->prev_cb = core->event_cb;
	bcast->prev_user_data = core->user_data;
	bcast->attached = true;
	core->event_cb = bcast_start_sink;
	core->user_data = &caps;

	/* coreTuSize is the protocol's job: apply the default unless the
	 * application configured the attribute (it has no default and
	 * must be set before the first timeframe). */
	err = rstx_core_config_get(core, RSTX_CORE_ATTR_TU_SIZE);
	if (err != 0 || !caps.tu_size_valid) {
		err = (err != 0) ? err : -EIO;
		goto fail;
	}
	/* A node with no short address to announce. Every frame of this
	 * protocol announces one, and Core takes a commit whose attribute
	 * holds the unassigned value and airs it as the address, so the
	 * start is where the deployment is told rather than every frame
	 * naming a node that does not exist. Read here rather than before
	 * the sink because the attribute is Core's and this is the first
	 * instant a Get answers into this instance's own capture; the
	 * `fail` path unwinds it the way the start's other steps are
	 * unwound. */
	err = rstx_core_config_get(core, RSTX_CORE_ATTR_SHORT_ADDRESS);
	if (err != 0 || !caps.src_addr_valid) {
		err = (err != 0) ? err : -EIO;
		goto fail;
	}
	if ((uint16_t)caps.src_addr == RSTX_CORE_SHORT_ADDRESS_NONE) {
		err = -EINVAL;
		goto fail;
	}

	tu_size = caps.tu_size;
	if (tu_size == 0u) {
		tu_size = RSTX_BCAST_TU_SIZE_DEFAULT;
		err = rstx_core_config_set(core, RSTX_CORE_ATTR_TU_SIZE,
					   tu_size);
		if (err != 0) {
			goto fail;
		}
	}

	/* The head of every slot, which is the PHY's and not this
	 * protocol's: on a PHY whose PPDU begins before the PTA, an
	 * offset that does not cover the span leaves the start of every
	 * transmission outside its slot and Core refuses the action.
	 * Zero on the simulator, so this is a no-op there and a per-PHY
	 * constant on hardware. Written after coreTuSize, because the
	 * floor is stated in TU. */
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_TX_OFFSET,
				   rstx_core_tx_offset_floor_tu(core));
	if (err != 0) {
		goto fail;
	}

	/* Before the first action: whether a partition asks for
	 * protection is `coreSecurityEnabled`, and a write of it Core
	 * refuses ends this start. And before the scan step is derived
	 * below, because the stretch it is measured against is that of
	 * the windows as they will run, whose late edge holds the
	 * integrity code a protected frame airs once Core declares
	 * protected partitions. */
	if (RSTX_BCAST_SECURED) {
		/* Protection this start did not turn on - a previous run's,
		 * which rstx_core_init() turns off, or one the application
		 * turned on with a key of its own - is refused before
		 * anything is written, so the start leaves it as it found
		 * it. */
		err = rstx_core_config_get(core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED);
		if (err != 0 || !caps.protection_valid) {
			err = (err != 0) ? err : -EIO;
			goto fail;
		}
		if (caps.protection != 0u) {
			err = -EALREADY;
			goto fail;
		}
	}
	err = bcast_crypto_start(bcast, core);
	if (err != 0) {
		goto fail;
	}

	if (bcast->cfg.role == RSTX_BCAST_ROLE_FOLLOWER) {
		uint64_t blind = rstx_core_scan_blind_ticks(
			core, bcast->cfg.scan_slot_tu, frame_len(bcast));
		uint64_t window = (uint64_t)bcast->cfg.scan_slot_tu * tu_size;
		uint64_t step;

		/*
		 * The step that slides the scan grid past its own blind
		 * stretch (scan_schedule). Its bounds are the stretch
		 * itself: consecutive discovery windows leave it
		 * uncovered, so a step longer than the stretch clears
		 * what is left between them, and a step no longer than
		 * the window minus the stretch puts the moved phase back
		 * INSIDE the window rather than past its far end.
		 * Between those two one step suffices from any phase,
		 * which is the property the sweep tests assert.
		 *
		 * The stretch is asked of Core rather than derived from
		 * the tail it leaves at the slot's end, and the two are
		 * not the same number. The window opens one RX guard
		 * before an expected PTA that sits `coreTxOffset` past
		 * the slot's own start, so where that offset exceeds the
		 * guard the head of every slot is uncovered as well as
		 * its tail - and a step measured against the tail alone
		 * is then short by the difference, which leaves a blind
		 * phase blind for exactly the reason the step exists.
		 *
		 * Derived rather than defaulted when the caller leaves it
		 * zero, because the stretch is a property of the bound
		 * port, the PHY, the RAL's stored transmit calibration
		 * and two Core attributes: the smallest
		 * whole TU that exceeds it. A configured value is held to
		 * the same range - a step inside the blind stretch would
		 * move a blind phase to another blind phase, which is the
		 * defect with an extra timeframe of latency.
		 *
		 * The range needs no separate check that the scan slot
		 * gets the whole-slot window form it asks for: the
		 * stretch is measured from the window Core will actually
		 * place, so a slot Core would cover with the guarded
		 * form reports the guarded form's stretch and is held to
		 * the range that form needs. Whether Core runs the slot
		 * at all the start asks Core below, before anything is
		 * committed.
		 */
		if (bcast->cfg.scan_step_tu == 0u) {
			bcast->cfg.scan_step_tu =
				(uint32_t)(blind / tu_size + 1u);
		}
		step = (uint64_t)bcast->cfg.scan_step_tu * tu_size;
		if (step <= blind || step + blind > window) {
			/* Also the answer for a timeframe shorter than
			 * twice the stretch, where no step exists at
			 * all. */
			err = -EINVAL;
			goto fail;
		}
	}

	/*
	 * Every receive slot this role will commit has to be one Core can
	 * run, and that is asked of Core before anything is committed
	 * rather than learned from a refused commit: the first scan window
	 * is committed by this call, after the timeframes ahead of it, so a
	 * refusal there leaves a schedule behind that a retry on the same
	 * Core cannot get past. The follower's scan slot asks for the
	 * discovery window, and the action slot is a guarded reception
	 * wherever this role receives in one - a follower always, and a
	 * Glossy TS wherever the layout has a second slot and its budget a
	 * second transmission, since the beacon spends one unit and a node
	 * whose budget is spent listens no further, while a RoF TS spends
	 * the rest in the slots after the beacon and never receives.
	 * Whether a slot can be run is Core's arithmetic over the bound
	 * port, which is why it is asked rather than restated here.
	 */
	if ((bcast->cfg.role == RSTX_BCAST_ROLE_FOLLOWER &&
	     !rstx_core_rx_slot_admissible(core, bcast->cfg.scan_slot_tu)) ||
	    ((bcast->cfg.role == RSTX_BCAST_ROLE_FOLLOWER ||
	      (bcast->cfg.mode == RSTX_BCAST_GLOSSY &&
	       bcast->cfg.nslots > 1u && bcast->cfg.ntx > 1u)) &&
	     !rstx_core_rx_slot_admissible(core,
					   bcast->cfg.action_slot_tu))) {
		err = -EINVAL;
		goto fail;
	}

	if (!first_cycle_fits(bcast)) {
		/* A declared interval the first cycle already runs past,
		 * zero included: every instance reserves an interval, and
		 * an empty one holds nothing. `frame_open` asks this of
		 * every later cycle, but the first one is opened by this
		 * command and would therefore be the one cycle the bound
		 * does not reach - a node declaring one TU would open a
		 * whole timeframe before anything could decide it was
		 * done. Refused here rather than concluded DONE at once,
		 * because an interval that cannot hold a single cycle is
		 * a statement about the configuration and not an outcome
		 * of running it. */
		err = -EINVAL;
		goto fail;
	}

	err = rstx_core_packet_create(core, frame_len(bcast));
	if (err != 0 || caps.pkt == NULL) {
		err = (err != 0) ? err : -ENOMEM;
		goto fail;
	}
	bcast->packet = caps.pkt;
	/* The flood TX CorePacket (both roles) plus the TS's flood RX
	 * CorePacket; see the budget note atop the flood section (TS 3,
	 * follower 2, of the default four-slot pool). */
	caps.pkt = NULL;
	err = rstx_core_packet_create(core, frame_len(bcast));
	if (err != 0 || caps.pkt == NULL) {
		err = (err != 0) ? err : -ENOMEM;
		goto fail;
	}
	bcast->flood_packet = caps.pkt;
	if (bcast->cfg.role == RSTX_BCAST_ROLE_TS) {
		caps.pkt = NULL;
		err = rstx_core_packet_create(core, frame_len(bcast));
		if (err != 0 || caps.pkt == NULL) {
			err = (err != 0) ? err : -ENOMEM;
			goto fail;
		}
		bcast->flood_packet_alt = caps.pkt;
	}

	/* Local TREF the start headroom ahead of now, so the first slot's
	 * target clears the lead the RAL's intake applies once the start's
	 * own work is done; Core wakes a RAL in SLEEP for the radio-time
	 * sample. The headroom is read before the clock, so reading it
	 * costs the window nothing. The follower's value is coarse and
	 * replaced by the first Tref_Sync. */
	headroom = start_headroom(core);
	err = rstx_core_tref_set(core, rstx_core_system_now(core) + headroom);
	if (err != 0) {
		goto fail;
	}

	/* Steady-state sink before the first schedule command, and
	 * before the first map write below: the RX intake handle must
	 * arrive through it, and so must the answer to the read
	 * map_apply makes before it decides whether to write at all.
	 * Installing it later would leave that read unanswered and
	 * every map write unconditional. */
	core->event_cb = bcast_core_event;
	core->user_data = bcast;

	/* The map Core hops over, before the first timeframe is
	 * scheduled. A timesync node starts the network and is on the
	 * sequence from its first frame; a follower has heard nothing
	 * yet, so it parks - and scan_schedule writes the same value at
	 * every scan window it opens after this one.
	 *
	 * Written before the state moves off IDLE rather than after, so
	 * a refused write unwinds to the state the instance started in:
	 * a start that returns an error leaves nothing running, and the
	 * one exception is the deliberate STALLED report below. */
	if (map_apply(bcast, bcast->cfg.role == RSTX_BCAST_ROLE_TS ?
		      bcast->cfg.channel_map : map_park(bcast)) != 0) {
		err = -EIO;
		goto fail;
	}
	bcast->state = (bcast->cfg.role == RSTX_BCAST_ROLE_TS) ?
		       RSTX_BCAST_STATE_RUNNING : RSTX_BCAST_STATE_SCANNING;
	/* Open the first timeframe's record before the command below can
	 * conclude anything into it: every later timeframe is opened by
	 * frame_open, but the first one is scheduled here, and a refused
	 * arm concludes from inside the command. Its timeframes are
	 * charged to the reserved interval by commit_timeframe, ahead of
	 * each command, which `first_cycle_fits` has measured. And it is
	 * an opening like any other to the bound on openings without
	 * progress, so it counts there. */
	frame_rotate(bcast);
	bcast->commit_attempts = 1u;
	if (bcast->cfg.role == RSTX_BCAST_ROLE_TS) {
		/* One timeframe at a time: the flood chain refills the
		 * schedule from every slot end event, and an eager second
		 * timeframe would commit a second slot-0 action at once
		 * and defeat the one-action CorePacket budget. */
		err = flood_schedule_frame(bcast);
	} else {
		err = scan_schedule(bcast);
	}
	if (err != 0) {
		bcast->state = RSTX_BCAST_STATE_IDLE;
		goto fail;
	}
	/* A first timeframe whose every action Core refused ended inside
	 * the command above, and the opening it asked for is made here,
	 * as frame_open makes one deferred under its own. */
	if (bcast->reopen) {
		frame_open(bcast);
	}
	if (rstx_bcast_term_reason(bcast->state) == RSTX_BCAST_TERM_EARLY) {
		/* Core accepted the first timeframe and nothing behind it
		 * reached the radio - every arm refused, or every action
		 * refused at Core's intake - so the recovery chain gave up
		 * before this call returned. It has reported the state
		 * through the callback; the caller gets it as an error
		 * too. */
		err = -EIO;
		goto fail;
	}
	/* A start whose chain spent the whole reserved interval before
	 * returning has reported the termination already, and it is
	 * reported once. */
	if (!state_is_terminal(bcast->state)) {
		notify(bcast);
	}
	return 0;

fail:
	/* Every CorePacket this call created goes back, with the RAL
	 * PacketBuffer behind it: a start that fails and keeps them
	 * drains the shared pool one attempt at a time, and the caller's
	 * documented answer to a stall is to start again. */
	bcast_detach(bcast);
	return err;
}

void rstx_bcast_stop(struct rstx_bcast *bcast)
{
	if (bcast == NULL) {
		return;
	}
	if (bcast->event_depth > 0u) {
		/* Asked from underneath the slot chain: the application was
		 * called back from an event handler that goes on using this
		 * instance after the callback returns, and releasing the
		 * CorePackets here would pull them out from under the
		 * frames below. Recorded instead and performed as the
		 * handler unwinds, which is the first moment no frame of
		 * this protocol is on the stack (bcast_core_event). */
		bcast->stop_pending = true;
		return;
	}
	stop_run(bcast);
}

enum rstx_bcast_state rstx_bcast_state_get(const struct rstx_bcast *bcast)
{
	return (bcast == NULL) ? RSTX_BCAST_STATE_IDLE : bcast->state;
}

void rstx_bcast_frame_cb_set(struct rstx_bcast *bcast,
			     rstx_bcast_frame_cb_t cb, void *user_data)
{
	if (bcast == NULL) {
		return;
	}
	bcast->frame_cb = cb;
	bcast->frame_user = user_data;
}

void rstx_bcast_stats_get(const struct rstx_bcast *bcast,
			  struct rstx_bcast_stats *out)
{
	if (bcast == NULL || out == NULL) {
		return;
	}
	*out = bcast->stats;
}
