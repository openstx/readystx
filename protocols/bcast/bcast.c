/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */
/**
 * @file
 * @brief ReadySTX - toy broadcast protocol (rstx-bcast).
 *
 * Every timeframe is a flood. It carries cfg.nslots action slots of
 * cfg.action_slot_tu each - slot 0 the timesync (TS) node's beacon -
 * plus one remainder skip. Whoever
 * holds the payload re-transmits it in the next slot within a
 * per-timeframe budget of cfg.ntx transmissions (the TS included),
 * everyone else listens with a guarded RX.
 *
 * Two modes, cfg.mode, differing in what makes a node transmit; in
 * both a node whose budget is spent listens no further:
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
 * Pure Core consumer (cooperative context): commands are issued from
 * rstx_bcast_start and from Core event callbacks only; the protocol
 * owns no timers, no threads, and never blocks. Which is exactly why
 * frame_open() exists: the protocol's only wake-up is an event about
 * an action it committed, so a node whose next timeframe fails to
 * commit has no wake-up left, so every commit is checked, repaired
 * and retried, and a node that cannot commit anything says so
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

/* The defaults rstx_bcast_config_default() fills, each picked for a
 * reason of its own. */
/** Default `timeframe_tu`. */
#define RSTX_BCAST_TIMEFRAME_TU_DEFAULT 1024u
/** Default `resync_threshold`. */
#define RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT 10u
/** The payload length rstx_bcast_config_default() fills. Any length a
 * CorePacket carries serves the protocol equally, since the content is
 * the application's; four octets is room for a sequence number, which
 * is the least an application floods to tell one timeframe's payload
 * from the next. */
#define RSTX_BCAST_PAYLOAD_LEN_DEFAULT 4u
/** The reserved interval rstx_bcast_config_default() fills: the longest
 * the field holds, 2^32 - 1 TU, which at this tree's 30.5 us TU is 36.4
 * hours. Every instance reserves an interval and terminates inside it; a
 * default that is a finite value rather than a sentinel keeps that true
 * of an application that never sets one, and the longest one keeps such
 * an application running as long as the binding can let it. */
#define RSTX_BCAST_DURATION_TU_DEFAULT 0xffffffffu

/** The start's own work, in system ticks: what the part takes from the
 * instant rstx_bcast_start() reads the clock to the instant the RAL's
 * intake samples radio time for the first action - Core's Tref_Set, the
 * first timeframe's opening, the beacon's payload, and Core's
 * acceptance and submission of the beacon, its channel write included.
 * Measured on the nRF52840 in eight configurations, four on each PHY,
 * at the ceiling slot, that window is at most 298.6 us, and the twelve
 * ticks' 366 us stand 67.6 us above it.
 * Core's draw of a protected beacon's IV seed is not in it: Core draws
 * the seed when the start turns protection on, before the clock read,
 * and only a start whose draw there failed draws at the beacon, inside
 * the window. A term of the start headroom, and a measured one. */
#define RSTX_BCAST_START_WORK_SYS 12u

/** The start headroom's margin over the lead and the work, in system
 * ticks: what the measurement cannot hold fixed - an interrupt taken
 * inside the window, the same code timed differently in another
 * image. */
#define RSTX_BCAST_START_MARGIN_SYS 3u

/** stats.first_rx_slot value while no reception has arrived in the
 * current timeframe (mirrors the bcast.h field documentation). */
#define RSTX_BCAST_NO_RX_SLOT 0xffu

/** One, in the parts per billion a clock accuracy is given in. */
#define RSTX_BCAST_PPB_ONE 1000000000ull

/** Nanoseconds in a second. */
#define RSTX_BCAST_NS_PER_S 1000000000ull

/** The timeframes a discovery cycle opens: its step and its window. */
#define RSTX_BCAST_DISCOVERY_CYCLE_TIMEFRAMES 2u

/** The discovery windows the drift a discovery step clears is counted
 * over, beside the step between them: the window that missed and the
 * next. */
#define RSTX_BCAST_DISCOVERY_DRIFT_WINDOWS 2u

/** The value rstx_bcast_config_default() gives `max_refused_timeframes`:
 * the protocol's BCAST_MAX_REFUSED_TIMEFRAMES, which bounds both of the
 * counts below.
 *
 * The first count is the cycles frame_open may open, a flood timeframe
 * or a discovery cycle each counting once, since Core last reported the
 * conclusion of one of this protocol's actions other than in processing
 * one of its requests, before the node declares itself stalled; the
 * opening rstx_bcast_start makes is among them, so a start whose every
 * arm finds its target too close stalls after that many openings in all. It is a spin bound and
 * not a retry budget: each opening advances TREF by at least one
 * timeframe - by a timeframe plus the scan step while the node is
 * scanning - so sixteen give the next target roughly half a second of
 * headroom at the default timeframe, far more lateness than the
 * work-item handoff can produce, and cost microseconds when every arm
 * finds its target too close all the same.
 *
 * The second is consecutive flood timeframes carrying at least one
 * REFUSED action request, a discovery cycle neither advancing nor
 * clearing it, and it is a separate bound because the first cannot
 * reach this state. `commit_attempts` counts those openings, and it is
 * cleared by any end event that arrives with no commit on the stack - so a node with one action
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
/** Default `nslots` outside a Kconfig build. */
#define CONFIG_READYSTX_BCAST_NSLOTS 12
#endif
#ifndef CONFIG_READYSTX_BCAST_NTX
/** Default `ntx` outside a Kconfig build. */
#define CONFIG_READYSTX_BCAST_NTX 6
#endif
#ifndef CONFIG_READYSTX_BCAST_CLOCK_ACCURACY_PPB
/** Default `clock_accuracy_ppb` outside a Kconfig build. */
#define CONFIG_READYSTX_BCAST_CLOCK_ACCURACY_PPB 120000
#endif
#ifndef CONFIG_READYSTX_BCAST_HANDLING_NS
/** This protocol's own time inside an end event outside a Kconfig build. */
#define CONFIG_READYSTX_BCAST_HANDLING_NS 0
#endif
/**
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

/**
 * @brief The map of the lowest member of the configured channel map.
 *
 * This protocol computes no channel. Core selects one per action from
 * `coreChannelMap`, indexed by its own timeframe counter and the slot's
 * start TUC, so what is owned here is WHICH map is written and when.
 *
 * Two values only. Synchronized, the configured map, and Core hops over
 * it. Scanning, a map of the lowest member alone, which is a truthful
 * statement of which channels the node is using and stops Core moving
 * it: a node that has not heard the network would otherwise advance at
 * the network's rate and could stay one step away forever. An empty map
 * is written as any other, and its parked map is empty too: the network
 * hops over nothing, whatever map an earlier run or the application
 * left in Core.
 *
 * The write is a Core command and its instant is the Configuration
 * Service's: no action slot upcoming. map_apply states where this
 * protocol writes.
 *
 * @param bcast The protocol instance.
 * @return The configured map with every member but its lowest cleared; zero for
 *         the empty map.
 */
static uint64_t map_park(const struct rstx_bcast *bcast)
{
	uint64_t map = bcast->cfg.channel_map;

	/* The lowest member alone, which is the `channels[0]` of any
	 * ascending map, and the empty map for an empty one: no
	 * hopping.
	 *
	 * The two's complement is taken in the unsigned type: the map is
	 * a 64-bit set whose highest member is bit 63, and negating that
	 * one through a signed type overflows it. */
	return map & (~map + UINT64_C(1));
}

/**
 * @brief Read `coreChannelMap` from Core.
 *
 * The map Core is hopping over, read the same way and for the same
 * reason.
 *
 * @param bcast The protocol instance.
 * @return The map Core answered, or 0, the empty map, where the read
 *         answered nothing.
 */
static uint64_t core_channel_map(struct rstx_bcast *bcast)
{
	bcast->map_seen = 0u;
	(void)rstx_core_config_get(bcast->core, RSTX_CORE_ATTR_CHANNEL_MAP);
	return bcast->map_seen;
}

/**
 * @brief Make the map Core hops over the one asked for.
 *
 * The Configuration Service's write window is narrow and this protocol
 * keeps its schedule full, so the two have to be made to meet: Core
 * admits a write only while no future slot stands, a skip included.
 * Two rules do it, and they are this function's whole content.
 *
 * A write Core's held value already matches is not issued. It would
 * change nothing and it would need the window, so it is answered from
 * the read-back instead - which is what lets every scan cycle go on
 * saying which member it parks on without every scan cycle needing an
 * open window.
 *
 * A write that DOES change the map is issued only from an instant at
 * which no future slot stands where the cycle ran, and the callers sit
 * in it: before the first timeframe at start, from the end event of a
 * timeframe's last action before its remainder is allocated, and from
 * the reception that ends a discovery window, whose slot is the last one
 * accepted and whose command's lifecycle closes with the end event
 * carrying that reception. The second fails in two cases. Where NONE of
 * the timeframe's actions reached the radio: a RAL that refuses every
 * arm has Core conclude them inside the commands that scheduled them, so
 * the last one ends at the instant the timeframe was opened, with the
 * remainder of the timeframe before it still ahead. And where Core
 * refused the request of the timeframe's last action at its intake: the
 * skip standing in for it is allocated from the end of the action before
 * it and is still ahead when the flood ends there. The write is refused
 * in both.
 *
 * The outcome IS checked, then, and that departure is where a refusal
 * is reachable; at the other sites the reason is the liveness rule: a
 * map write that did not land leaves the node hopping where the network
 * is not, which is silence, and silence is what this protocol's every
 * other dropped return value was going to be too. Each caller treats it
 * as it treats a refused commit - the repair loop, a deferred
 * transition, or a refused start - and the join as a join refused.
 *
 * Returns 0 when the map Core will hop over is the one asked for.
 *
 * @param bcast The protocol instance.
 * @param map The channel map to hold.
 * @return 0 where Core holds `map`, or the status of Core's refused Set.
 */
static int map_apply(struct rstx_bcast *bcast, uint64_t map)
{
	if (core_channel_map(bcast) == map) {
		return 0;
	}
	return rstx_core_config_set(bcast->core, RSTX_CORE_ATTR_CHANNEL_MAP,
				    map);
}

/**
 * @brief Read `coreTimeframeCounter` from Core.
 *
 * One above the timeframe Core scheduled last, read from Core rather
 * than mirrored: Core advances it per timeframe and adopts the
 * network's at every sync, so a copy here would be a second counter to
 * keep right. Through Core's `coreTimeframeCounter`, read the way the
 * map is: a read nothing answered leaves the value past every counter a
 * frame can carry, which cycle_wraps_the_tfc reads, protected or not, as
 * a cycle that would wrap.
 *
 * @param bcast The protocol instance.
 * @return The counter Core answered, or a value past the counter's end
 *         where the read answered nothing.
 */
static uint64_t core_timeframe_counter(struct rstx_bcast *bcast)
{
	bcast->tfc_seen = UINT64_MAX;
	(void)rstx_core_config_get(bcast->core,
				   RSTX_CORE_ATTR_TIMEFRAME_COUNTER);
	return bcast->tfc_seen;
}

/**
 * @brief Release the TFC the follower's Core holds as it leaves the grid.
 *
 * A follower leaving the grid releases the TFC its Core holds, so that the
 * synchronization it rejoins from can set it from any received frame: a
 * Core holding a TFC takes its own TFC and TUC into a protected
 * reception's nonce and refuses a frame carrying others, and a scanning
 * node's windows hear the network's frames at positions of the network's,
 * not its own. The release is a `CORE_Tref_Set_Command` at the TREF the
 * node already holds, read through `CORE_Tref_Get_Command`, so the node
 * goes on scanning on the reference it had. A release the Core does not
 * accept leaves the TFC held, so it is owed, and issued again before each
 * discovery window until one is accepted (scan_schedule).
 *
 * @param bcast The protocol instance.
 */
static void release_the_held_tfc(struct rstx_bcast *bcast)
{
	bcast->tref_seen_valid = false;
	(void)rstx_core_tref_get(bcast->core);
	bcast->tfc_release_owed = !bcast->tref_seen_valid ||
		rstx_core_tref_set(bcast->core, bcast->tref_seen) != 0;
}

/**
 * @brief Whether a relay of a reception announces a source this protocol airs.
 *
 * Would a relay of this reception announce a source this protocol
 * airs?
 *
 * Every frame of this protocol announces a SHORT source address, so a
 * reception announcing no source or another mode, or the unassigned
 * short address, synchronizes the node and is not relayed: the frame is
 * good enough to take a clock from and not good enough to put this
 * network's octets behind. What it is NOT is a path by which frame
 * content gets a relay refused: the reception still counts, the node
 * goes on flooding, and a payload it already holds is relayed on it as
 * on any other reception.
 *
 * @param mode The source addressing mode the reception announced.
 * @param addr The source address it announced.
 * @return True where the source is a short address other than the
 *         unassigned one.
 */
static bool relay_source_ok(enum rstx_core_addr_mode mode, uint64_t addr)
{
	if (mode != RSTX_CORE_ADDR_MODE_SHORT) {
		return false;
	}
	return (uint16_t)addr != RSTX_CORE_SHORT_ADDRESS_NONE;
}

/**
 * @brief The octets one of this protocol's frames carries behind the Core
 *        header.
 *
 * The octets one of this protocol's frames carries behind the Core
 * header: the application's `payload_len`, and nothing of the
 * protocol's own. A reception of any other length is not one of this
 * protocol's frames.
 *
 * @param bcast The protocol instance.
 * @return The configured `payload_len`.
 */
static uint16_t frame_len(const struct rstx_bcast *bcast)
{
	return (uint16_t)bcast->cfg.payload_len;
}

/**
 * @brief Keep the plaintext of the payload this timeframe's relays carry.
 *
 * Keep the plaintext of the payload this timeframe's relays carry, from
 * the octets it was written or received in and before anything seals
 * them.
 *
 * @param bcast The protocol instance.
 * @param data The payload as it was written or received.
 */
static void payload_keep(struct rstx_bcast *bcast, const uint8_t *data)
{
	memcpy(bcast->flood_payload, data, frame_len(bcast));
}

/**
 * @brief Write the kept plaintext into a CorePacket about to be committed.
 *
 * Write the kept plaintext into a CorePacket about to be committed. The
 * packet a relay is committed from is not the one the payload arrived
 * in, so without this a relay airs whatever that packet last held,
 * which is the previous timeframe's payload.
 *
 * @param packet The CorePacket to write.
 * @param bcast The protocol instance.
 */
static void payload_put_kept(struct rstx_core_packet *packet,
			     const struct rstx_bcast *bcast)
{
	memcpy(packet->data, bcast->flood_payload, frame_len(bcast));
	packet->data_len = frame_len(bcast);
}

/**
 * @brief Turn Core's frame protection on for this start where the configuration
 *        selects it.
 *
 * Turn Core's frame protection on for this start where the
 * configuration selects it (`protect`, the BCAST section's
 * `BCAST_PROTECTION`): the network key it carries written to
 * `coreSecurityKey`, then `TRUE` to `coreSecurityEnabled`, which is
 * how the layer above Core turns protection on.
 *
 * The protocol does it rather than leaving it to the application,
 * because a protocol whose frames cannot be protected must refuse to
 * start: either write Core refuses ends this start with the status Core
 * reported, a Core whose RAL has no cipher refusing the key. The IV seed
 * is Core's, drawn by the write of TRUE below: the timesync node's
 * frames are sealed under it, and a follower's relays under the seed of
 * the frame each relays, passed as `aux_sec`, so the seed a follower's
 * Core draws seals nothing it airs and a follower has nothing to
 * resynchronize when the originator starts again. A run that does not
 * select protection writes neither, and its frames go unprotected.
 *
 * The key is written from what the caller gave the start, and the
 * instance keeps no copy of it: the run needs it for nothing after this
 * write.
 *
 * @param bcast The protocol instance.
 * @param core The Core instance.
 * @param sched What the start was given, the network key among it.
 * @return 0 where protection is as the configuration selects, or the status of
 *         Core's refused Set.
 */
static int bcast_crypto_start(struct rstx_bcast *bcast, struct rstx_core *core,
			      const struct rstx_bcast_sched *sched)
{
	int err;

	if (!bcast->cfg.protect) {
		return 0;
	}
	err = rstx_core_config_set_octets(core, RSTX_CORE_ATTR_SECURITY_KEY,
					  sched->network_key,
					  sizeof(sched->network_key));
	if (err != 0) {
		return err;
	}
	/* From here a refused start owes Core the key back
	 * (bcast_detach). */
	bcast->key_written = true;
	return rstx_core_config_set(core, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u);
}

void rstx_bcast_config_default(struct rstx_bcast_config *cfg)
{
	/* Whole-struct default, so a caller-local config never carries
	 * stack garbage into a field this function does not set. */
	memset(cfg, 0, sizeof(*cfg));
	cfg->timeframe_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	/* Zero: the start derives the slot from the Core it runs
	 * on, which this function is given none of. */
	cfg->action_slot_tu = 0u;
	cfg->scan_slot_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	cfg->resync_threshold = RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT;
	cfg->clock_accuracy_ppb = CONFIG_READYSTX_BCAST_CLOCK_ACCURACY_PPB;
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
 * reserved interval is the normal one where the ASC of the last flood
 * timeframe ran its whole duration, and an early one where that ASC
 * terminated early, the protocol then dictating no further action; the
 * stops this protocol specifies for itself - no commit possible, and a
 * cycle its Core's TFC would number past its last value - are early
 * ones, and so is a request the device does not execute.
 */
enum rstx_bcast_term_reason rstx_bcast_term_reason(enum rstx_bcast_state state)
{
	switch (state) {
	case RSTX_BCAST_STATE_DONE:
		return RSTX_BCAST_TERM_NORMAL;
	case RSTX_BCAST_STATE_REFUSED:
	case RSTX_BCAST_STATE_DONE_EARLY:
	case RSTX_BCAST_STATE_STALLED:
	case RSTX_BCAST_STATE_TFC_SPENT:
		return RSTX_BCAST_TERM_EARLY;
	default:
		return RSTX_BCAST_TERM_NONE;
	}
}

/**
 * @brief Whether a state is one the instance never leaves.
 *
 * Is this a state the instance never leaves? The states that terminate
 * it, each for its own reason and each documented as terminal at
 * `enum rstx_bcast_state`, are the ones a termination `Reason` is
 * given for: one definition of what terminates, so the indication and
 * the record cannot disagree about it. What the predicate is FOR is
 * the frame record: delivery rides the next opening, so a state after
 * which nothing opens again is the one place a completed timeframe can
 * be lost.
 *
 * @param state The state asked about.
 * @return True for the terminal states.
 */
static bool state_is_terminal(enum rstx_bcast_state state)
{
	return rstx_bcast_term_reason(state) != RSTX_BCAST_TERM_NONE;
}

static void frame_close(struct rstx_bcast *bcast);
static int tfc_record(struct rstx_bcast *bcast, uint64_t tfc);
static bool close_on_stopping(struct rstx_bcast *bcast);

/**
 * @brief Report the instance's condition to the state callback.
 *
 * Report the instance's condition, and hand over the timeframe it was
 * reached in where that condition is terminal.
 *
 * The close sits HERE rather than at each terminal transition because
 * the transitions are not alike and a rule written per site is one the
 * next site does not inherit: the reserved interval returns out of
 * `frame_open` ahead of the rotation, the opening bound gives up after
 * it, and the refused-frames bound never reaches `frame_open` at all.
 * Written here the condition is the one thing they share, which is
 * that the state they report is terminal - so a transition added later
 * is covered by having a state rather than by anybody remembering
 * this. It runs BEFORE the state callback: the record describes a
 * timeframe that has already happened, while the state describes what
 * the node did at the end of it, and a client that tears down on a
 * terminal report would otherwise never see the frame it stopped in.
 *
 * The report of a terminal state is this binding's
 * `PROTOCOL-MGMT-TERM.indication`. Each terminal transition reports
 * once, and a terminal state leaves nothing of this instance
 * scheduled, so no end event arrives to run a callback of the instance
 * after it.
 *
 * @param bcast The protocol instance.
 */
static void notify(struct rstx_bcast *bcast)
{
	/* A termination reported with the timeframe not fully allocated
	 * leaves a Core that schedules no timeframe again, so the skip Core
	 * refused is requested once more before anything is reported, and
	 * where Core refuses that request too the protocol has not closed
	 * its timeframe and terminates stalled, whichever end it reached:
	 * the end of the interval, an early stop or the TFC's last value
	 * are reported only where the timeframe they end in is closed.
	 * Here for the reason the record is: every terminal transition
	 * passes through it. */
	if (state_is_terminal(bcast->state) && !close_on_stopping(bcast)) {
		bcast->state = RSTX_BCAST_STATE_STALLED;
	}
	if (state_is_terminal(bcast->state)) {
		frame_close(bcast);
	}
	if (bcast->cb != NULL) {
		bcast->cb(bcast, bcast->state, &bcast->stats, bcast->user_data);
	}
}

/**
 * @brief Report a start the device does not execute.
 *
 * Report a `PROTOCOL-MGMT-SCHED.request` the device does not execute,
 * on a condition other than an execution it already holds:
 * `PROTOCOL-MGMT-TERM.indication` with `EARLY_TERMINATION`, as the state
 * callback's invocation with RSTX_BCAST_STATE_REFUSED, once and as the
 * last callback of the request, after the record of a first timeframe
 * the refused start had opened. The instance is IDLE before the callback
 * runs, since the device holds no execution, so a start the application
 * makes from the callback is taken as any other.
 *
 * @param bcast The protocol instance the refused start was asked of.
 */
static void notify_refused(struct rstx_bcast *bcast)
{
	frame_close(bcast);
	bcast->state = RSTX_BCAST_STATE_IDLE;
	if (bcast->cb != NULL) {
		bcast->cb(bcast, RSTX_BCAST_STATE_REFUSED, &bcast->stats,
			  bcast->user_data);
	}
}

/* ------------------------------------------------------------------ */
/* Commit sites: every Core schedule command the protocol issues       */
/* ------------------------------------------------------------------ */

/**
 * @brief Issue `CORE_Schedule_Timeframe_Command` for the next timeframe.
 *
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
 * it calls merely queues. So an end event that arrives with a commit on
 * the stack is a conclusion Core reported in processing one of this
 * protocol's requests, and the opening bound does not take it as
 * progress; one that arrives with none was reported outside them, and
 * clears the count. That is structural: nothing in it is a clock, a
 * status or a count.
 *
 * An end event with no commit on the stack is not proof that the radio
 * ran. Core's wake alarm submits the action it woke the radio for, and
 * every action queued behind it, from a dispatch of its own, so an arm
 * the RAL refuses there concludes with no request of this protocol in
 * processing - as does the action whose wake the RAL refuses. Such a
 * node is bounded by Core's capacity instead: each timeframe the chain
 * opens inside that dispatch is ahead of the clock and holds its entry
 * until its interval has ended, so the openings fill the upcoming set,
 * and the openings Core then refuses are refused openings with no
 * conclusion between them to clear the count.
 *
 * Outside the alarm, what the distinction rests on is the port contract
 * (ral_port.h): an arm only arms, and every report of the operation -
 * its ramp-up where it starts, its conclusion through the port's report
 * functions - comes later, never from inside the arm. A port concluding
 * an accepted operation from inside the arm would be reporting a
 * completion before a start it still owes.
 *
 * The depth is a counter rather than a flag because commits nest - the
 * handler Core calls from inside the loop commits the next slot before
 * returning - and it is the OUTERMOST one that spans the storm. A plain
 * counter is enough because the protocol runs in ONE cooperative
 * context: commands are issued from rstx_bcast_start and from Core
 * event callbacks, and no interrupt of this stack ever touches the
 * instance.
 *
 * @param bcast The protocol instance.
 * @param duration_tu The timeframe's duration in TU.
 * @param tfc The TFC the timeframe takes, as the opening read it.
 * @return 0, or the status of Core's refusal.
 */
static int commit_timeframe(struct rstx_bcast *bcast, uint32_t duration_tu,
			    uint64_t tfc)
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
	/* The TFC the timeframe takes goes to the store before Core is
	 * asked for it, and on the timesync node a store that cannot keep
	 * it ends the run: no timeframe whose TFC its store did not keep is
	 * scheduled, so none of its actions is committed (frame_open_once).
	 * A follower relays on, its TFC the network's. */
	if (tfc_record(bcast, tfc) != 0 &&
	    bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		bcast->tfc_frame_spent = true;
		return -EPERM;
	}
	bcast->elapsed_tu += duration_tu;
	bcast->commit_depth++;
	err = rstx_core_schedule_timeframe(bcast->core, duration_tu);
	bcast->commit_depth--;
	if (err != 0) {
		bcast->elapsed_tu -= duration_tu;
	} else {
		/* A timeframe Core accepted is the cycle opened last, whose
		 * ASC has not yet terminated, early or otherwise; a discovery
		 * cycle's has none. */
		bcast->asc_early = false;
	}
	return err;
}

/**
 * @brief Issue `CORE_Schedule_TX_Command` for the next action slot.
 *
 * @param bcast The protocol instance.
 * @param duration_tu The slot's duration in TU.
 * @param packet The CorePacket to transmit.
 * @return 0, or the status of Core's refusal.
 */
static int commit_tx(struct rstx_bcast *bcast, uint32_t duration_tu,
		     struct rstx_core_packet *packet)
{
	/*
	 * This protocol addresses no destination, because a flood is for
	 * whoever hears it and the carrier is the network boundary. With no
	 * destination a frame names no PAN, so the membership rule Core
	 * holds a reception to does not reach it. Every frame announces a
	 * SHORT source, in every build, so that with the counter, the TUC
	 * and, where protected, `Aux Sec` it is self-contained: a node that
	 * holds no TFC can synchronize from it and, holding the key, verify
	 * it. The start refuses a node with no short address to announce.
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
		.has_src_addr = bcast->sched.role != RSTX_BCAST_ROLE_TS &&
				bcast->has_payload,
		/* A protected frame carries the IV seed it is sealed under,
		 * so every frame of a flood carries the originator's seed
		 * and a node that has the key checks any of them. Core adds
		 * no `Aux Sec` to an unprotected frame whatever this says. */
		.aux_sec_present = bcast->cfg.protect,
		/* A follower's relay is sealed under the seed of the frame
		 * it relays, passed as `aux_sec`, so it airs the octets the
		 * originator and every other relay of the slot air; the
		 * beacon, and the originator's relay of it, take Core's own
		 * seed. A run without protection passes none, whatever the
		 * reception carried: Core reports the `Aux Sec` field of an
		 * unprotected frame that announces one, and refuses an
		 * `aux_sec` while protection is off. */
		.has_aux_sec = bcast->cfg.protect &&
			       bcast->sched.role != RSTX_BCAST_ROLE_TS &&
			       bcast->has_payload && bcast->relay_has_aux_sec,
		/* Every frame carries the TFC and the TUC, so a node that
		 * holds no TFC can synchronize from it and build its nonce;
		 * the command carries them only where it asks for them. */
		.tfc_present = true,
		.tuc_present = true,
	};
	int err;

	memcpy(params.aux_sec, bcast->relay_aux_sec, sizeof(params.aux_sec));

	bcast->commit_depth++;
	err = rstx_core_schedule_tx(bcast->core, duration_tu, packet,
				    &params);
	bcast->commit_depth--;
	return err;
}

/**
 * @brief Issue `CORE_Schedule_RX_Command` for the next action slot.
 *
 * @param bcast The protocol instance.
 * @param duration_tu The slot's duration in TU.
 * @param packet The CorePacket to receive into.
 * @param discovery Whether the slot is committed with the discovery intent.
 * @return 0, or the status of Core's refusal.
 */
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

/**
 * @brief Record one slot's outcome in the per-timeframe record.
 *
 * Record one slot's outcome. The bound is defence rather than policy:
 * a layout wider than the record is refused at `rstx_bcast_start`, so
 * no slot index a running flood produces reaches it, and what it
 * guards against is a caller of this function rather than a
 * configuration.
 *
 * @param bcast The protocol instance.
 * @param slot The slot's index in its timeframe.
 * @param outcome What the slot did.
 */
static void frame_mark(struct rstx_bcast *bcast, uint8_t slot,
		       enum rstx_bcast_slot outcome)
{
	if (slot < RSTX_BCAST_MAX_SLOTS) {
		bcast->frame.outcome[slot] = (uint8_t)outcome;
	}
}

/**
 * @brief Hand the standing per-timeframe record to the observer.
 *
 * Hand the standing record to the observer, and open no successor.
 *
 * Every timeframe ends in one of two ways and this is what both go
 * through: another opens, or the instance reports a state it never
 * leaves. So the record is delivered whatever happened in the
 * timeframe - including one in which nothing was received, which no
 * other callback reports and which is exactly the interesting case,
 * and including the one a node stopped in. A scanning cycle is one
 * record of one slot.
 *
 * @param bcast The protocol instance.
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

/**
 * @brief Close the timeframe that ended and open the record of the next.
 *
 * Close the timeframe that ended and open the one that follows it.
 * Called from frame_open and from rstx_bcast_start, which between them
 * are every opening a node makes.
 *
 * @param bcast The protocol instance.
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

static int flood_schedule_frame(struct rstx_bcast *bcast, uint64_t tfc);
static void flood_finish_frame(struct rstx_bcast *bcast);
static void flood_on_slot_end(struct rstx_bcast *bcast, bool received,
			    const struct rstx_core_packet *pkt,
			    enum rstx_core_addr_mode src_mode,
			    uint64_t src_addr, const uint8_t *aux_sec);

/* ------------------------------------------------------------------ */
/* Scanning: how a follower joins                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Request the skip that ends the ASC at a refused action request.
 *
 * The skip covers the refused slot and every later slot of the ASC, and
 * carries no sleep permission, since it stands in for actions of the
 * flood rather than for the off phase. Where the rest of the timeframe
 * is not allocated apart from it - it carries no permission either and
 * no reception paces the opening after it (flood_pace_commit) - the one
 * skip allocates the rest of the timeframe as well.
 *
 * @param bcast The protocol instance.
 * @param apart Whether the rest of the timeframe is allocated apart from
 *        the skip: it carries the sleep permission, or a reception paces
 *        the opening after the refusal.
 * @return 0 where Core accepted the skip, or the status of its refusal,
 *         which leaves the skip owed.
 */
static int asc_skip_commit(struct rstx_bcast *bcast, bool apart)
{
	uint32_t tu = apart ? bcast->asc_skip_tu : bcast->tf_remaining_tu;
	int err;

	err = rstx_core_schedule_skip(bcast->core, tu, false);
	if (err != 0) {
		return err;
	}
	bcast->tf_remaining_tu -= tu;
	bcast->asc_skip_tu = 0u;
	return 0;
}

/**
 * @brief Complete the current timeframe with one skip over what is not yet
 *        allocated.
 *
 * Complete the current timeframe with one skip covering everything not
 * yet allocated. The timeframe must be fully allocated before the next
 * Schedule_Timeframe (ERROR_TIMEFRAME_ACTIVE otherwise); after the last
 * flood slot this one skip spans the remainder, and that remainder is
 * the timeframe's OFF phase: nothing can be placed inside it, and the
 * next flood's first action lands at the next TREF.
 *
 * The permission is the caller's and is not the same at every call
 * site: it says which of this protocol's idle intervals is one a
 * device is free to spend with its radio off, and the remainder that
 * closes a flood timeframe is the only one. Core takes it: it sleeps
 * the radio across the remainder and wakes it for the next flood's
 * first action, which it holds back until then.
 *
 * @param bcast The protocol instance.
 * @param allow_sleep Whether the skip carries the sleep permission.
 */
static void fill_remainder(struct rstx_bcast *bcast, bool allow_sleep)
{
	/* A skip ending the ASC at a refused action request that Core
	 * refused where the refusal requested it is requested again here,
	 * first, and where Core refuses it again nothing after it is
	 * requested and the ledger stays open. */
	if (bcast->asc_skip_tu > 0u &&
	    asc_skip_commit(bcast, allow_sleep) != 0) {
		return;
	}
	if (bcast->tf_remaining_tu > 0u &&
	    rstx_core_schedule_skip(bcast->core, bcast->tf_remaining_tu,
				    allow_sleep) == 0) {
		bcast->tf_remaining_tu = 0u;
	}
}

/**
 * @brief Whether the current timeframe holds TU no accepted request allocates.
 *
 * @param bcast The protocol instance.
 * @return True where a skip the timeframe needs is still owed.
 */
static bool ledger_open(const struct rstx_bcast *bcast)
{
	return bcast->asc_skip_tu > 0u || bcast->tf_remaining_tu > 0u;
}

/**
 * @brief Request once more, at once, the skips Core refused a protocol that
 *        stops requesting.
 *
 * Where the protocol requests nothing further of a run - it
 * terminates, the application stops it, or a start it does not execute
 * unwinds - no action of it is outstanding and no end event follows, so
 * a skip Core refused is requested again here, at once, once and
 * without the sleep permission, since no action follows it to wake the
 * radio for. Whether Core accepts it is Core's; the caller reports what
 * the answer leaves.
 *
 * @param bcast The protocol instance.
 * @return True where the timeframe is fully allocated afterwards.
 */
static bool close_on_stopping(struct rstx_bcast *bcast)
{
	if (ledger_open(bcast)) {
		fill_remainder(bcast, false);
	}
	return !ledger_open(bcast);
}

/**
 * @brief Open the next scan cycle: the step and the discovery window.
 *
 * One timeframe fully occupied by a single RX slot, committed with the
 * discovery intent, so Core covers it with a whole-slot detection
 * window instead of the guarded one and the platform's detection
 * deadline concludes an empty dwell at the slot boundary.
 *
 * Whole-slot is not whole: Core ends the detection window before the
 * slot end, and the next window opens one RX guard before an expected
 * PTA that sits `coreTxOffset` past its own slot's start, so
 * back-to-back discovery windows of one timeframe's duration leave a
 * stretch uncovered between them - rstx_core_scan_blind_ticks(), which
 * measures both ends of it, and the part of its own timeframe each
 * window leaves uncovered. The network's grid advances by exactly one
 * timeframe; a scan grid that did the same would hold that stretch at
 * one phase of the timeframe forever, and a transmitter falling in it
 * would be missed by every window this node ever opens - a node
 * scanning forever while committing perfectly well, which the
 * liveness guard cannot see and a drift-free simulator never walks out
 * of.
 *
 * So the follower steps its own grid: one skip-only timeframe of
 * cfg.scan_step_tu opens ahead of each discovery window, and the TREF
 * advance of the window's own Schedule_Timeframe carries the step. The
 * step is longer than that stretch and no longer than timeframe minus
 * the stretch (both checked at start - see bcast.h), which is what
 * makes one step land any blind phase inside the next window rather
 * than past it: from any starting phase a follower joins within two
 * windows, on a network that uses one carrier for every action of a
 * timeframe. A window is one receive action and listens on one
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
 * The scan window is exactly one timeframe, so the reception that ends
 * it advances TREF by exactly one timeframe and the mirrored flood grid
 * lines up (bcast.h); the step changes only the cycles that miss.
 *
 * @param bcast The protocol instance.
 * @param tfc The TFC the cycle's first timeframe takes, as the opening
 *            read it.
 * @return 0 where the window is committed, or the status of Core's refusal.
 */
static int scan_schedule(struct rstx_bcast *bcast, uint64_t tfc)
{
	int err;

	/* A release of the held TFC the Core refused is issued again
	 * before each discovery window until the Core accepts one: a Core
	 * holding the TFC refuses every protected frame of the network
	 * this node is scanning for. */
	if (bcast->tfc_release_owed) {
		release_the_held_tfc(bcast);
	}

	if (!bcast->scan_step_spent) {
		err = commit_timeframe(bcast, bcast->cfg.scan_step_tu, tfc);
		if (err != 0) {
			return err;
		}
		bcast->scan_step_spent = true;
		tfc = (tfc + 1u) & (RSTX_CORE_TFC_LIMIT - 1u);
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

	err = commit_timeframe(bcast, bcast->cfg.scan_slot_tu, tfc);
	if (err != 0) {
		return err;
	}
	/* Ledger before the command and rolled back on rejection, like the
	 * flood's (see flood_schedule_frame): the scan RX allocates the
	 * whole timeframe, and a nested handler must see that. A Core intake
	 * rejection emits no END event but leaves the timeframe open and
	 * EMPTY, which only the restored remainder makes repairable. */
	bcast->tf_remaining_tu = 0u;
	/* A scanning node uses one channel and says so, which is what stops
	 * Core hopping it. By this point the map is already the parked
	 * one - a node that left the flood parked it as it left (see
	 * flood_finish_frame) and a node that never joined has been parked
	 * since it started - so this asks rather than writes, and carries
	 * on only if the answer is right. Where it is not, the write issued
	 * here meets the step's skip standing ahead and the window this
	 * cycle would open cannot find the network, so the cycle is refused
	 * the way a refused commit is: by the loop above this one, on the
	 * next timeframe. */
	err = map_apply(bcast, map_park(bcast));
	if (err == 0) {
		/* The step is spent on the window this request opens, so
		 * the NEXT cycle owes a fresh one, and it is owed before the
		 * request is made: a window Core accepts and whose arm the
		 * RAL refuses concludes from inside the request, and the
		 * cycle its end event opens there is a new cycle, not a
		 * retry of a refused opening. Only Core's refusal of the
		 * request puts the mark back, since a rejected RX sends
		 * frame_open round the repair loop, and a retry that stepped
		 * again would move a blind phase by two steps where the
		 * two-window bound is argued for one. A retried cycle costs
		 * a wasted timeframe, which is a whole number of them and so
		 * no phase at all.
		 *
		 * The discovery intent is what arms the whole-slot
		 * window; a scanning node has no grid a guarded window
		 * could be centred on. */
		bcast->scan_step_spent = false;
		err = commit_rx(bcast, bcast->cfg.scan_slot_tu,
				bcast->packet, true);
		if (err != 0) {
			bcast->scan_step_spent = true;
		}
	}
	if (err != 0) {
		bcast->tf_remaining_tu = bcast->cfg.scan_slot_tu;
		return err;
	}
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
 * Hence the bound counts PROGRESS, and progress is a conclusion Core
 * reports other than in processing one of this protocol's requests:
 * `commit_attempts` is cleared by an end event arriving with no commit
 * on the stack (note_action_end) and by nothing else, so a node hearing
 * nothing but corruption starts every timeframe from zero while a RAL
 * finding every target too close at this protocol's commits accumulates
 * all sixteen, and one finding the targets of the arms Core's wake
 * dispatch submits too close is bounded by Core's capacity instead.
 *
 * Elapsed time is NOT progress and cannot be substituted for it. A port
 * whose tick counter advances while its arms fail is conforming - the
 * RAL calls a refused arm a rejection at intake, not a pause - so a
 * bound that counts attempts sharing one clock reading resets on every
 * attempt against such a port and never reaches its limit.
 */
/**
 * @brief How much of the reserved interval the next cycle opens.
 *
 * How much of the reserved interval the next cycle of this state opens.
 * A flood cycle is one timeframe; a scanning cycle is two - the
 * skip-only step and the discovery window - and both are the protocol's
 * own reserved time, less a step already opened for a window a retry is
 * repeating (scan_schedule).
 *
 * A scanning cycle is two 32-bit configuration fields, and Core bounds
 * neither below the width of their sum, so the sum is formed in 64
 * bits.
 *
 * @param bcast The protocol instance.
 * @param scanning Whether the cycle is a discovery cycle.
 * @return The cycle's span in TU.
 */
static uint64_t cycle_span_tu(const struct rstx_bcast *bcast, bool scanning)
{
	if (!scanning) {
		return bcast->cfg.timeframe_tu;
	}
	return (bcast->scan_step_spent ? 0u : (uint64_t)bcast->cfg.scan_step_tu) +
	       bcast->cfg.scan_slot_tu;
}

/**
 * @brief Whether the reserved interval still holds the next cycle.
 *
 * Whether the reserved interval still holds the next cycle, a discovery
 * cycle where `scanning` and a flood timeframe otherwise.
 *
 * Asked as a remaining span rather than as a sum, because the ledger and
 * the bound are both 32-bit: a declared interval near the type's end
 * would carry the sum past it and admit the cycle the bound refuses.
 * `elapsed_tu` never exceeds `duration_tu`, so the subtraction holds:
 * every charge is made by commit_timeframe for a cycle this has
 * admitted, or by the start for one `first_cycle_fits` has.
 *
 * @param bcast The protocol instance.
 * @param scanning Whether the cycle is a discovery cycle.
 * @return True where it does.
 */
static bool cycle_fits_as(const struct rstx_bcast *bcast, bool scanning)
{
	return bcast->elapsed_tu < bcast->cfg.duration_tu &&
	       cycle_span_tu(bcast, scanning) <=
	       (uint64_t)(bcast->cfg.duration_tu - bcast->elapsed_tu);
}

/**
 * @brief Whether the reserved interval holds the cycle the node's state opens
 *        next.
 *
 * The same question for the cycle the node's state opens next.
 *
 * @param bcast The protocol instance.
 * @return True where it does.
 */
static bool cycle_fits(const struct rstx_bcast *bcast)
{
	return cycle_fits_as(bcast, bcast->state == RSTX_BCAST_STATE_SCANNING);
}

/**
 * @brief The timeframes the next cycle opens.
 *
 * The timeframes the next cycle opens: a flood cycle one, a discovery
 * cycle its step and its window, less a step a retry has already opened
 * (scan_schedule).
 *
 * @param bcast The protocol instance.
 * @param scanning Whether the cycle is a discovery cycle.
 * @return 1 or 2.
 */
static uint64_t cycle_timeframes(const struct rstx_bcast *bcast, bool scanning)
{
	return (scanning && !bcast->scan_step_spent) ? RSTX_BCAST_DISCOVERY_CYCLE_TIMEFRAMES : 1u;
}

/**
 * @brief Whether the next cycle would number a timeframe 2^32 - 1 or past
 *        it.
 *
 * Whether the next cycle, a discovery cycle where `scanning`, would
 * number a timeframe 2^32 - 1, the last value the TFC's four octets
 * hold, or one past it. `coreTimeframeCounter` is the TFC of the next
 * timeframe Core schedules, and Core numbers each one past the last,
 * modulo 2^32, so a cycle of n timeframes opened on a counter at c
 * numbers c to c + n - 1 and leaves the counter at c + n. No node whose
 * run protects its frames opens a timeframe numbered 2^32 - 1, in
 * either role: after it the counter would read 0, a value a network
 * has carried and the one a Core nothing has written reads after
 * initialisation, so neither a later opening nor a later start on the
 * same Core could tell the counter spent. A run that protects nothing
 * wraps the counter as Core does and runs on. A counter past 2^32, the
 * value a read nothing answered leaves (core_timeframe_counter), reads
 * as a cycle that would wrap on every run; the one after a frame's TFC
 * is at most 2^32.
 *
 * @param bcast The protocol instance.
 * @param counter The TFC of the timeframe the cycle opens first.
 * @param scanning Whether the cycle is a discovery cycle.
 * @return True where it would.
 */
static bool cycle_wraps_the_tfc(const struct rstx_bcast *bcast,
				uint64_t counter, bool scanning)
{
	if (counter > RSTX_CORE_TFC_LIMIT) {
		return true;
	}
	if (!bcast->cfg.protect) {
		return false;
	}
	return counter + cycle_timeframes(bcast, scanning) >
	       RSTX_CORE_TFC_LIMIT - 1u;
}


/**
 * @brief Whether a protected start of the timesync node keeps the TFC from
 *        coming back under its key.
 *
 * A timesync node whose run protects its frames starts only where the
 * TFC its first timeframe can take lies above every value the device
 * carried under the key, or where the key is declared fresh. What the
 * device carried is the TFC store's answer (`tfc_load`): no store, or a
 * store that cannot say, refuses the start. The TFC the first timeframe
 * takes is `coreTimeframeCounter`, the TFC of the next timeframe Core
 * schedules. A Core initialised again reads 0 unless the binding raised
 * it before the start, so after a restart this admits a start only under
 * a key declared fresh, a store that holds nothing, or a counter the
 * binding raised past what the store holds.
 *
 * @param bcast The protocol instance.
 * @param tfc   The counter Core answered at the start.
 * @return True where the start is taken.
 */
static bool tfc_floor_holds(const struct rstx_bcast *bcast, uint64_t tfc)
{
	enum rstx_bcast_tfc_record rec = RSTX_BCAST_TFC_UNKNOWN;
	uint32_t last = 0u;

	if (bcast->sched.role != RSTX_BCAST_ROLE_TS || !bcast->cfg.protect ||
	    bcast->sched.key_fresh) {
		return true;
	}
	if (bcast->sched.tfc_load != NULL) {
		rec = bcast->sched.tfc_load(bcast->sched.tfc_user, &last);
	}
	if (rec == RSTX_BCAST_TFC_NONE) {
		return true;
	}
	return rec == RSTX_BCAST_TFC_LAST && tfc > last;
}

/**
 * @brief Hand the TFC store the TFC of the timeframe about to be scheduled.
 *
 * On a protected run, before every timeframe the node asks its Core to
 * schedule - on the timesync node every one, on a follower every flood
 * timeframe, whose TFC is the network's - so the store holds every value
 * the device carries under the key before any is aired. A discovering
 * follower records nothing: its Core numbers its steps and windows by
 * its own count, which no frame of the network carried. The value is
 * `coreTimeframeCounter` as the opening read it, the TFC of the next
 * timeframe Core schedules, so the value kept is the one the opening
 * held to the counter's end; a timeframe Core then does not accept
 * leaves it unused and handed down all the same. What the store keeps is
 * the greatest of them: a follower takes the TFC of the network it
 * joins, which can lie below one the device carried before, so a value
 * is handed down only where it lies above the one the store gives, or
 * where the store gives none. The first value of a run whose key is
 * declared fresh is handed down whatever the store gives, since what it
 * gives was carried under another key. A store that answers that it
 * did not keep the value fails the record.
 *
 * @param bcast The protocol instance.
 * @param tfc The TFC the timeframe takes, as the opening read it.
 * @return 0 where the value is kept or nothing is to be kept, non-zero
 *         where it is not.
 */
static int tfc_record(struct rstx_bcast *bcast, uint64_t tfc)
{
	enum rstx_bcast_tfc_record rec = RSTX_BCAST_TFC_UNKNOWN;
	uint32_t last = 0u;

	/* A follower records only the network's TFC, which it took from
	 * a reception its Core authenticated: none while it discovers, its
	 * Core then numbering its steps and windows by its own count. */
	if (!bcast->cfg.protect || bcast->sched.tfc_save == NULL ||
	    (bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER &&
	     bcast->state == RSTX_BCAST_STATE_SCANNING)) {
		return 0;
	}
	if (bcast->sched.tfc_load != NULL) {
		rec = bcast->sched.tfc_load(bcast->sched.tfc_user, &last);
	}
	if (rec != RSTX_BCAST_TFC_LAST || tfc > last ||
	    (bcast->sched.key_fresh && !bcast->tfc_recorded)) {
		if (bcast->sched.tfc_save(bcast->sched.tfc_user,
					  (uint32_t)tfc) != 0) {
			return -EPERM;
		}
		bcast->tfc_recorded = true;
	}
	return 0;
}

/**
 * @brief Whether the declared interval holds the cycle rstx_bcast_start opens.
 *
 * Whether the declared interval holds the cycle rstx_bcast_start
 * opens.
 *
 * Asked as a remaining span rather than as a sum, which is the rule
 * frame_open states about the same question one cycle later and for
 * the same reason: a follower's first cycle is its step plus its scan
 * slot, both 32-bit configuration fields, so forming that sum at the
 * field width would accept an interval the first cycle runs far past
 * wherever the sum wraps. `scan_slot_tu` is the larger of the two,
 * the step being bounded below the slot above, so it is the term the
 * subtraction takes first.
 *
 * @param bcast The protocol instance.
 * @return True where it does.
 */
static bool first_cycle_fits(const struct rstx_bcast *bcast)
{
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		return bcast->cfg.duration_tu >= bcast->cfg.timeframe_tu;
	}
	return bcast->cfg.duration_tu >= bcast->cfg.scan_slot_tu &&
	       bcast->cfg.duration_tu - bcast->cfg.scan_slot_tu >=
	       bcast->cfg.scan_step_tu;
}

/**
 * @brief The terminal state at the end of the reserved interval.
 *
 * The terminal state at the end of the reserved interval: the protocol
 * terminates normally where the ASC of the last flood timeframe ran its
 * whole duration, or the last cycle was a discovery cycle, and early where
 * that ASC terminated early, since an ASC that terminates early where the
 * protocol dictates no further action terminates the protocol early.
 *
 * @param bcast The protocol instance.
 * @return RSTX_BCAST_STATE_DONE_EARLY where the last flood's ASC terminated
 *         early, RSTX_BCAST_STATE_DONE otherwise.
 */
static enum rstx_bcast_state done_state(const struct rstx_bcast *bcast)
{
	return bcast->asc_early ? RSTX_BCAST_STATE_DONE_EARLY :
				  RSTX_BCAST_STATE_DONE;
}

/**
 * @brief Open the next cycle once, with no deferral.
 *
 * @param bcast The protocol instance.
 */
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
	 * of it: the rule forbids leaving the schedule empty
	 * SILENTLY, and this state is reported. The timeframe that just
	 * ended was closed by its remainder skip before this runs, so
	 * the Core instance is left fully allocated and schedulable;
	 * where Core refused that skip, the report requests it once more
	 * and turns into the stall where Core refuses that too (`notify`),
	 * an instance recoverable through the application's
	 * re-initialization rather than schedulable as it stands, which is
	 * the state the opening bound leaves. */
	if (!cycle_fits(bcast)) {
		bcast->state = done_state(bcast);
		notify(bcast);
		return;
	}

	frame_rotate(bcast);

	for (;;) {
		uint64_t tfc;
		int err;

		/* The ends an opening can meet, taken in one order at every
		 * attempt: the reserved interval's first, then the node's
		 * counter, then the opening bound, so a node whose interval
		 * cannot hold the cycle terminates at the interval's end
		 * whatever a count stands at. The second count is not asked
		 * here: a refused opening carries no action request, and the
		 * close of every flood timeframe asks it before the opening
		 * after it is made (flood_finish_frame). A retried opening is
		 * measured against the interval like the first: the timeframe
		 * it replaces was accepted and charged, so the retry opens
		 * further time the interval has to hold. The first attempt
		 * passed the same question above, with nothing charged since.
		 */
		if (!cycle_fits(bcast)) {
			bcast->state = done_state(bcast);
			notify(bcast);
			return;
		}
		/* No node whose run protects its frames opens a cycle that
		 * would number a timeframe 2^32 - 1 or past it
		 * (cycle_wraps_the_tfc), and a follower that declined to synchronize from a frame for the
		 * same reason opens nothing either: an early stop, after the
		 * interval's end and before the opening bound. */
		if (bcast->tfc_frame_spent) {
			bcast->state = RSTX_BCAST_STATE_TFC_SPENT;
			notify(bcast);
			return;
		}
		tfc = core_timeframe_counter(bcast);
		if (cycle_wraps_the_tfc(bcast, tfc,
					bcast->state == RSTX_BCAST_STATE_SCANNING)) {
			bcast->state = RSTX_BCAST_STATE_TFC_SPENT;
			notify(bcast);
			return;
		}
		/* The opening bound: cycles opened since Core last
		 * reported the conclusion of one of this protocol's
		 * actions outside its requests, which note_action_end
		 * clears. */
		if (bcast->commit_attempts >= bcast->cfg.max_refused_timeframes) {
			break;
		}
		if (bcast->commit_attempts++ > 0u) {
			bcast->stats.rearms++;
		}

		err = (bcast->state == RSTX_BCAST_STATE_SCANNING) ?
		      scan_schedule(bcast, tfc) :
		      flood_schedule_frame(bcast, tfc);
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

	/* The opening bound is the loop's exit, and it leaves the
	 * schedule empty and reports it: a node that could not commit, or
	 * whose requests Core went on refusing. */
	bcast->state = RSTX_BCAST_STATE_STALLED;
	notify(bcast);
}

/**
 * @brief Open the next cycle, never from underneath the opening of the one
 *        before it.
 *
 * Open the next cycle, and never from underneath the opening of the
 * one before it.
 *
 * A timeframe whose first action Core refuses at its intake, and whose
 * pacing skip or reception Core refuses too (flood_pace_commit), ends
 * inside the schedule command that opened it: the refusal ends the
 * ASC, one skip allocates the rest of the timeframe, and the frame's
 * close asks for the next opening before that command has returned; so
 * does one whose pacing reception the RAL refuses at its request. Made there, every such timeframe
 * would stand one more copy of the opening's frames on the stack, up to
 * the configured refusal bound, where a timeframe whose arms the RAL
 * refuses ends through Core's dispatch loop, whose later commands only
 * queue. So the call is recorded and made by the opening in progress
 * once its command returns: the same openings in the same order, one
 * deep, and counted against the same bounds, since no conclusion Core
 * reported outside this protocol's requests came between them.
 *
 * The transition that asked for a cycle is reported here, once that
 * cycle is open, because a deferred opening leaves its caller nothing to
 * read the outcome from: a node that locks is SYNCED, one that loses its
 * lock is SCANNING, and an opening that ended the instance has reported
 * that instead, which is the last report it makes.
 *
 * @param bcast The protocol instance.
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

/**
 * @brief Handle the end of a scan reception.
 *
 * The scan RX concluded. This runs only while the node is SCANNING:
 * once it is on the grid the flood chain owns its RX end events. A
 * reception locks the node - adopt the sender's grid and open the
 * first flood timeframe - and anything else keeps scanning on the
 * free-running grid, since the protocol re-anchors only through
 * synchronization once a timeframe has been scheduled.
 *
 * @param bcast The protocol instance.
 * @param event The Core event.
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
	 * The length is held exact although only a shorter payload reaches
	 * here: the CorePacket is created for this protocol's payload, and
	 * Core refuses a longer one as past its `max_data_len`, so the
	 * longer half is the rule as BCAST states it, for a Core Layer
	 * that delivers such a frame, and this tree's Core never does.
	 * A counter is declined for nothing else: which frame a node may
	 * synchronize from is its Core's, and a scanning node's Core holds
	 * no TFC, so it takes whatever it is offered. The window is
	 * recorded as a declined scan window rather than as a declined
	 * flood reception: it is a whole cycle and not a network timeframe. */
	if (!event->schedule_rx_end.has_tfc ||
	    pkt->data_len != frame_len(bcast)) {
		bcast->stats.stale_syncs++;
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_STALE);
		frame_open(bcast);
		return;
	}
	/* A frame from whose TFC the flood timeframe that would follow a
	 * join leaves no room on the counter, on a run that protects its
	 * frames: the node does not synchronize from it and terminates at
	 * the next opening (frame_open_once). */
	if (cycle_wraps_the_tfc(bcast, event->schedule_rx_end.tfc + 1u,
				false)) {
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		bcast->stats.stale_syncs++;
		bcast->tfc_frame_spent = true;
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
	/* That sync is also what put this node into the sequence: it
	 * adopts the network's timeframe counter for the same reason it
	 * adopts its TREF, and from the same frame. So the full map goes
	 * back now - after the sync, so a node whose sync Core refused
	 * never holds a map its scan cycle could not park again, and
	 * before the first flood slot is committed, which is where the
	 * Configuration Service admits a write. */
	if (map_apply(bcast, bcast->cfg.channel_map) != 0) {
		/* The node would join a network it cannot follow, so it does
		 * not join: it stays scanning on the parked map and is met
		 * by the flood again, which is the recovery it already has.
		 * The mixed index bounds that wait at nothing - it is
		 * geometric - but a scan window covers a whole timeframe
		 * rather than one slot, so any one of the twelve landing on
		 * the parked member ends it. The window is no join, so the
		 * record says it was refused; and the synchronization did
		 * take, so the Core holds the TFC it set, which the node
		 * releases as a return to discovery does - a Core holding it
		 * refuses the protected frames of the network once this
		 * node's own timeframes have moved it on. */
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		bcast->stats.stale_syncs++;
		release_the_held_tfc(bcast);
		frame_open(bcast);
		return;
	}
	/* Recorded only once the join has taken - the sync and the restore
	 * both accepted - for the reason the flood site gives: a node Core
	 * refused either leaves where it was, and a statistic counting the
	 * reception would report a join that did not happen. */
	bcast->stats.last_counter = event->schedule_rx_end.tfc;
	bcast->stats.beacons_rx++;
	bcast->stats.rx_missed = 0u;
	bcast->misses = 0u;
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

/**
 * @brief Whether the flood chain owns this node's slots.
 *
 * The flood chain owns every slot while the node is on the grid; an
 * unsynced follower is scanning and owns its own RX.
 *
 * @param bcast The protocol instance.
 * @return True while the node is on the grid.
 */
static bool on_grid(const struct rstx_bcast *bcast)
{
	return bcast->state == RSTX_BCAST_STATE_RUNNING ||
	       bcast->state == RSTX_BCAST_STATE_SYNCED;
}

/**
 * @brief Index of the flood slot whose end event is being handled.
 *
 * Index of the flood slot whose end event is being handled, recovered
 * from the TU ledger: every committed flood slot subtracts
 * action_slot_tu from tf_remaining_tu and the remainder skip is only
 * issued after the last slot, so the count of committed slots is
 * (timeframe_tu - tf_remaining_tu) / action_slot_tu.
 *
 * @param bcast The protocol instance.
 * @return The slot's index.
 */
static uint8_t flood_slot(const struct rstx_bcast *bcast)
{
	uint32_t alloc_tu = bcast->cfg.timeframe_tu - bcast->tf_remaining_tu;

	return (uint8_t)(alloc_tu / bcast->cfg.action_slot_tu - 1u);
}

/**
 * @brief Request the reception that paces the opening after a refused
 *        action request.
 *
 * The skip that ends the ASC at a refused request stands. The rest of
 * the timeframe but its last action is allocated as one skip without
 * the sleep permission, and a reception is requested in that last
 * action, whose conclusion, whatever its status, opens the next
 * timeframe (bcast_core_event): the opening after a refusal is made on
 * an event one timeframe later, in real time, and not at once ahead of
 * the clock. The reception yields no time reference, no payload and no
 * indication. Both are requested from inside the opening or the end
 * event that met the refusal, so the reception is submitted at its
 * request and a refusal of it by the RAL concludes it there, where the
 * opening bound counts it.
 *
 * @param bcast The protocol instance.
 * @return 0 where the reception is requested; nonzero where the skip
 *         that ends the ASC is owed, or Core refused the skip or the
 *         reception, which leaves the rest of the timeframe to its close
 *         and the next opening to be made at once.
 */
static int flood_pace_commit(struct rstx_bcast *bcast)
{
	uint32_t slot_tu = bcast->cfg.action_slot_tu;
	struct rstx_core_packet *rp =
		(bcast->sched.role == RSTX_BCAST_ROLE_TS) ?
		bcast->flood_packet_alt : bcast->packet;

	if (bcast->asc_skip_tu > 0u) {
		return -EAGAIN;
	}
	if (bcast->tf_remaining_tu > slot_tu) {
		if (rstx_core_schedule_skip(bcast->core,
					    bcast->tf_remaining_tu - slot_tu,
					    false) != 0) {
			return -EAGAIN;
		}
		bcast->tf_remaining_tu = slot_tu;
	}
	/* Set before the request: a reception the RAL refuses concludes
	 * from inside it, and that conclusion is the one that closes the
	 * timeframe. */
	bcast->tf_remaining_tu = 0u;
	bcast->pace_rx = true;
	if (commit_rx(bcast, slot_tu, rp, false) != 0) {
		bcast->pace_rx = false;
		bcast->tf_remaining_tu = slot_tu;
		return -EAGAIN;
	}
	return 0;
}

/**
 * @brief End the ASC at a refused action request.
 *
 * Core refused the action request of index `index` at its own intake.
 * The ASC requests nothing more in this timeframe and terminates early:
 * one skip, without the sleep permission, allocates the refused slot and
 * every later slot of the ASC, requested here, at the refusal, so it is
 * a future slot from then on (`asc_skip_commit`). Where Core refuses
 * that skip too it is owed, and `fill_remainder` requests it again with
 * the rest of the timeframe. The request is counted as one refused
 * action request; the slots after it are not requested, so the frame
 * record leaves them IDLE.
 *
 * Where the refused request is the timeframe's first and the rest of
 * the timeframe holds a further action, a reception in its last action
 * paces the next opening (flood_pace_commit), and the timeframe closes
 * at that reception's conclusion. Where it holds none, or Core refuses
 * the skip before that reception or the reception itself, the caller
 * closes the timeframe at once, inside the opening, and the next
 * opening is made at once and counted against the opening bound. A
 * later request is refused from inside the end event of the action
 * before it, so its timeframe closes there and the next opening is
 * made on that event already.
 *
 * @param bcast The protocol instance.
 * @param index The index of the refused request.
 * @return true where a reception paces the next opening, false where
 *         the caller closes the timeframe.
 */
static bool flood_refuse(struct rstx_bcast *bcast, uint8_t index)
{
	bool paced;

	frame_mark(bcast, index, RSTX_BCAST_SLOT_REFUSED);
	bcast->stats.refusals++;
	/* At most one per frame, since the refusal ends the ASC. */
	bcast->frame_refusals++;
	bcast->asc_early = true;
	bcast->asc_skip_tu = (uint32_t)(bcast->cfg.nslots - index) *
			     bcast->cfg.action_slot_tu;
	paced = index == 0u &&
		bcast->tf_remaining_tu - bcast->asc_skip_tu >=
		bcast->cfg.action_slot_tu;
	/* The rest of the timeframe is allocated apart from this skip
	 * where a reception paces the opening after it, or where it
	 * carries the permission, which it does exactly where an action of
	 * it ran on the radio (flood_close_remainder), no action of it
	 * running after this refusal. A skip Core refuses here stays owed
	 * in `asc_skip_tu`, which `fill_remainder` requests first at the
	 * frame's close. */
	(void)asc_skip_commit(bcast, paced || bcast->frame_ran);
	return paced && flood_pace_commit(bcast) == 0;
}

/**
 * @brief Open the next flood timeframe and commit its first action.
 *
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
 *
 * @param bcast The protocol instance.
 * @param tfc The TFC the timeframe takes, as the opening read it.
 * @return 0 where the timeframe is committed, its first action refused
 *         or not, or the status of Core's refusal of the timeframe.
 */
static int flood_schedule_frame(struct rstx_bcast *bcast, uint64_t tfc)
{
	int err;

	err = commit_timeframe(bcast, bcast->cfg.timeframe_tu, tfc);
	if (err != 0) {
		return err;
	}
	bcast->tf_remaining_tu = bcast->cfg.timeframe_tu;
	bcast->asc_skip_tu = 0u;
	bcast->pace_rx = false;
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
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		struct rstx_core_packet *pkt = bcast->packet;

		/* The payload of the latest PROTOCOL-DATA.request, written
		 * here because this is the last point before the timeframe's
		 * first action is committed: the latest request made before
		 * this point is this timeframe's payload, and one made after
		 * the commit is the next timeframe's, the relays of this one
		 * carrying the copy kept below. Where none is held, or the one
		 * held is of another length than this run's, which is the
		 * payload of no timeframe, the timeframe carries zeros, which
		 * is still a payload of the configured length, and the
		 * protocol writes nothing of its own beside it. */
		if (bcast->data_req_len == bcast->cfg.payload_len) {
			memcpy(pkt->data, bcast->data_req,
			       bcast->cfg.payload_len);
		} else {
			memset(pkt->data, 0, bcast->cfg.payload_len);
		}
		pkt->data_len = frame_len(bcast);
		/* The relays carry the same octets, and they cannot be read
		 * back out of the beacon's CorePacket: once committed its
		 * payload is frozen to this node. So the plaintext is kept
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
		 * timeframe stands - Core accepted it and it is charged - and
		 * the refusal ends the ASC at its first index: one skip
		 * allocates every slot of the ASC and the frame closes, early.
		 * A rejected request spends no budget. Counted as a refused
		 * action request, not as a refused opening. Where a reception
		 * in the timeframe's last action paces the next opening, the
		 * frame closes at its conclusion; otherwise it closes inside
		 * this command, so the next opening it asks for comes from
		 * underneath this one, which frame_open defers to the opening
		 * in progress, and so does the close a reception the RAL
		 * refuses at its request makes. */
		bcast->tf_remaining_tu += bcast->cfg.action_slot_tu;
		bcast->chain_inline = true;
		if (!flood_refuse(bcast, 0u)) {
			flood_finish_frame(bcast);
		}
		bcast->chain_inline = false;
	}
	return 0;
}

/**
 * @brief Count a follower's flood timeframe without a reception it synchronized
 *        from.
 *
 * A follower's flood timeframe without a reception it synchronized
 * from: the miss run that returns it to discovery, and the two counters
 * it reports.
 *
 * @param bcast The protocol instance.
 */
static void count_miss(struct rstx_bcast *bcast)
{
	/* The run stops counting at the largest value its field holds,
	 * which is no smaller than any threshold the configuration carries,
	 * so a run a refused park lengthens stays past the threshold
	 * until a reception or the return to discovery ends it, and the
	 * park is tried at the end of every further timeframe. */
	if (bcast->misses < UINT8_MAX) {
		bcast->misses++;
	}
	bcast->stats.rx_missed++;
	bcast->stats.rx_missed_total++;
}

/**
 * @brief Allocate the rest of a flood timeframe whose slots have concluded.
 *
 * The one skip this protocol grants the sleep permission on, and only
 * after a timeframe in which the radio ran.
 *
 * @param bcast The protocol instance.
 */
static void flood_close_remainder(struct rstx_bcast *bcast)
{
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
}

/**
 * @brief End the protocol at the close of a flood timeframe.
 *
 * The rest of the timeframe is allocated before the end is reported,
 * so a timeframe the node stops in is one after which Core accepts the
 * next start's.
 *
 * @param bcast The protocol instance.
 * @param state The terminal state the node ends in.
 */
static void flood_finish_ends(struct rstx_bcast *bcast,
			      enum rstx_bcast_state state)
{
	flood_close_remainder(bcast);
	bcast->state = state;
	notify(bcast);
}

/**
 * @brief Close a flood timeframe whose every slot has concluded and open the
 *        next.
 *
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
 *
 * @param bcast The protocol instance.
 */
static void flood_finish_frame(struct rstx_bcast *bcast)
{
	bool missed = bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER &&
		      bcast->stats.first_rx_slot == RSTX_BCAST_NO_RX_SLOT;
	bool to_scanning = missed &&
			   bcast->misses + 1u >= bcast->cfg.resync_threshold;

	/*
	 * The map the cycle after this one hops over, written HERE and not
	 * where that cycle is opened. Unless NONE of this timeframe's
	 * actions reached the radio, or Core refused the request of one of
	 * them, this is the one instant of it at which
	 * the schedule holds no future slot: the actions have concluded,
	 * the remainder before this timeframe has run out and the one below
	 * is not allocated yet, and Core refuses a configuration write
	 * while a future slot stands, a skip included. Every later instant
	 * of the cycle has one - this remainder, the discovery step's own
	 * skip, the next frame's first action - so a node returning to the
	 * scan would otherwise carry the network's whole map into a scan
	 * cycle that can never park it again. Where the RAL refused every
	 * arm, Core concluded the actions at the instant this timeframe was
	 * opened, the remainder of the one before it still stands ahead,
	 * and the write is refused; where Core refused an action's request,
	 * the skip `flood_refuse` requested for the rest of the ASC stands
	 * ahead, and the write is refused alike - except where a reception
	 * in the last action paced this close (flood_pace_commit), at whose
	 * conclusion nothing of the timeframe stands ahead.
	 */
	if (to_scanning && map_apply(bcast, map_park(bcast)) != 0) {
		/*
		 * The park did not land. A node leaving for the scan now
		 * would carry the whole map into a cycle that asks rather
		 * than writes, the step's skip standing ahead of every
		 * write it could make, so every cycle would be refused and
		 * the node would stall at its opening bound. It floods one
		 * more timeframe and tries again instead, which is the
		 * repair every other refused write of this protocol takes;
		 * the miss below still counts, so the retry comes at the
		 * next frame and not at the next threshold. A reception in
		 * that frame clears the run as any reception does, and then
		 * nothing is retried and nothing left: a node hearing the
		 * network again has no miss run to leave on.
		 */
		to_scanning = false;
	}

	/*
	 * The bound over refused ACTION requests, counted here because
	 * this is where a whole frame's worth of them is known and
	 * because a frame that had none is the only thing that clears it.
	 * Clearing on an accepted action instead is what
	 * `commit_attempts` does, and it is why that bound cannot see
	 * this state: one accepted slot per timeframe is enough to hold
	 * it at zero forever.
	 */
	if (bcast->frame_refusals != 0u) {
		bcast->stats.refused_frames++;
	} else {
		bcast->stats.refused_frames = 0u;
	}

	/*
	 * The ends this timeframe's close can bring, in the order every
	 * opening takes them (frame_open_once): the reserved interval's
	 * first, measured against the cycle the node opens next - a
	 * discovery cycle where it would return to discovery - then, where
	 * it would return, the counter that cycle would number past
	 * 2^32 - 1, and then the two counts. A node whose miss run would
	 * return it to discovery and which terminates here instead, for any
	 * of them, has parked as a return does and issues no
	 * CORE_Tref_Set_Command: the release below is the return's, and it
	 * does not return. The miss is counted wherever the interval or the
	 * counter ends the run and not where the second count stalls it.
	 */
	if (!cycle_fits_as(bcast, to_scanning)) {
		if (missed) {
			count_miss(bcast);
		}
		flood_finish_ends(bcast, done_state(bcast));
		return;
	}
	if (to_scanning &&
	    cycle_wraps_the_tfc(bcast, core_timeframe_counter(bcast), true)) {
		count_miss(bcast);
		flood_finish_ends(bcast, RSTX_BCAST_STATE_TFC_SPENT);
		return;
	}
	if (bcast->stats.refused_frames >=
	    bcast->cfg.max_refused_timeframes) {
		flood_finish_ends(bcast, RSTX_BCAST_STATE_STALLED);
		return;
	}

	if (missed) {
		count_miss(bcast);
		if (to_scanning) {
			if (bcast->commit_attempts >=
			    bcast->cfg.max_refused_timeframes) {
				/* The opening bound would refuse the discovery
				 * cycle's opening: the node terminates here,
				 * as above. */
				flood_finish_ends(bcast,
						  RSTX_BCAST_STATE_STALLED);
				return;
			}
			bcast->misses = 0u;
			bcast->stats.resyncs++;
			/* Off the grid, the node's Core is released from the
			 * TFC it holds, so a scanning node synchronizes from
			 * whatever it is offered, which is how a network
			 * whose originator restarted is rejoined. Released
			 * before the rest of the timeframe is allocated: no
			 * slot of the run stands, so the Set moves none, and
			 * the remainder's skip has not yet let Core put the
			 * radio to sleep, so the Set's radio time is captured
			 * at the command rather than after the remainder. */
			release_the_held_tfc(bcast);
			flood_close_remainder(bcast);
			bcast->state = RSTX_BCAST_STATE_SCANNING;
			bcast->announce = true;
			frame_open(bcast);
			return;
		}
	}
	flood_close_remainder(bcast);
	frame_open(bcast);
}

/**
 * @brief Commit the next flood slot after a slot concluded.
 *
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
 *
 * @param bcast The protocol instance.
 * @param received Whether the slot ended with a reception.
 * @param pkt The reception's CorePacket, or NULL.
 * @param src_mode The source addressing mode the reception announced.
 * @param src_addr The source address it announced.
 * @param aux_sec The reception's `Aux Sec`, or NULL.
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
	    bcast->sched.role != RSTX_BCAST_ROLE_TS) {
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
		 * kept copy, so what the application sees is what this
		 * node's relays air until a later reception of the
		 * timeframe carrying other octets replaces it. */
		bool first = !bcast->has_payload;

		payload_keep(bcast, pkt->data);
		bcast->relay_src_addr = (uint16_t)src_addr;
		bcast->relay_has_aux_sec = aux_sec != NULL;
		if (aux_sec != NULL) {
			memcpy(bcast->relay_aux_sec, aux_sec,
			       sizeof(bcast->relay_aux_sec));
		}
		bcast->has_payload = true;
		if (first && bcast->sched.data_cb != NULL) {
			bcast->sched.data_cb(bcast, bcast->flood_payload,
					   bcast->cfg.payload_len,
					   bcast->user_data);
			if (bcast->stop_pending) {
				return;
			}
		}
	}
	/* The originator keeps the beacon it wrote and hears nothing it
	 * would relay instead: its relays carry what it transmitted. A
	 * frame it hears under its own address and counter can still hold
	 * other octets - one recorded before a restart, which begins the
	 * counter again below what the previous run carried - and keeping
	 * it would put a frame of the previous run back on air. It still
	 * buys the Glossy relay below, which is the reception's, not the
	 * payload's. */

	for (; next < bcast->cfg.nslots; next++) {
		/* The relay condition, which is what the mode selects; the
		 * break below, where a spent budget stops the node, is both
		 * modes'. Glossy relays what it JUST received, so no two
		 * consecutive actions of one flood are both transmissions
		 * and a layout with room for it alternates (Rx-Tx-Rx-Tx).
		 * RoF stops listening once it has the payload and spends
		 * the whole budget on consecutive transmissions
		 * (Rx-Tx-Tx-Tx), which costs less airtime than Glossy's
		 * alternation and leaves no second chance to hear a
		 * neighbour. */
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

			/* Before every transmission of the relay CorePacket:
			 * it is not the CorePacket the payload arrived in, and
			 * what it must carry is the payload the node took last
			 * in its own timeframe, which a later reception of the
			 * timeframe replaces between two relays of one
			 * timeframe, and which an earlier timeframe's relay
			 * left the CorePacket without. */
			payload_put_kept(fp, bcast);
			bcast->tx_pending++;
			if (commit_tx(bcast, slot_tu, fp) == 0) {
				return;
			}
			bcast->tx_pending--;
		} else {
			struct rstx_core_packet *rp =
				(bcast->sched.role == RSTX_BCAST_ROLE_TS) ?
				bcast->flood_packet_alt : bcast->packet;

			if (commit_rx(bcast, slot_tu, rp, false) == 0) {
				return;
			}
		}
		/* Core intake rejection: no end event will continue the
		 * chain for this slot, and the ASC ends at it: one skip
		 * allocates this slot and the rest of the ASC, without the
		 * sleep permission, since it stands in for actions of the
		 * flood rather than for the off phase. Counted here because
		 * this is the only site at which a later flood action
		 * request is refused, and because nothing downstream of it
		 * is evidence that it happened, so an uncounted refusal is
		 * airtime lost silently. */
		bcast->tf_remaining_tu += slot_tu;
		flood_refuse(bcast, next);
		break;
	}
	/* The flood's actions end here, at its last index or before it: a
	 * spent budget or a refused request with actions left terminates
	 * the ASC early. */
	bcast->asc_early = next < bcast->cfg.nslots;
	flood_finish_frame(bcast);
}

/**
 * @brief Handle the end of a flood transmission.
 *
 * A flood TX concluded: slot 0 is the TS beacon, slots >= 1 are
 * relays, the TS's own included. The budget was consumed at commit
 * time; the counters record on-air successes only.
 *
 * @param bcast The protocol instance.
 * @param status The transmission's end status.
 */
static void flood_on_tx_end(struct rstx_bcast *bcast,
			  enum rstx_core_status status)
{
	frame_mark(bcast, flood_slot(bcast),
		   status == RSTX_CORE_SUCCESS ? RSTX_BCAST_SLOT_TX :
						 RSTX_BCAST_SLOT_TX_ERROR);
	if (status == RSTX_CORE_SUCCESS) {
		if (flood_slot(bcast) == 0u) {
			/* Read here rather than carried from the commit:
			 * the timeframe has not closed, so Core's counter
			 * still names the one after the beacon's, and a
			 * value stashed at the commit would be overwritten
			 * by the next frame's opening before a reader of
			 * the statistics could see it. */
			bcast->stats.beacons_tx++;
			/* `coreTimeframeCounter` is the TFC of the timeframe
			 * after this one, modulo 2^32. */
			bcast->stats.last_counter =
				core_timeframe_counter(bcast) - 1u;
			bcast->stats.last_counter &= RSTX_CORE_TFC_LIMIT - 1u;
			notify(bcast);
		} else {
			bcast->stats.relays_tx++;
		}
	}
	flood_on_slot_end(bcast, false, NULL,
			  RSTX_CORE_ADDR_MODE_NONE, 0u, NULL);
}

/**
 * @brief Handle the end of a flood reception.
 *
 * A flood RX concluded. Every successful reception counts in flood_rx
 * (the TS's additionally as an echo). The FIRST reception of the
 * timeframe re-anchors a follower's TREF -- one re-anchor per frame
 * keeps the grid stable, and later receptions of the same frame would
 * re-derive the same instant anyway -- and is the one reported
 * through the callback, its slot recorded in stats.first_rx_slot.
 *
 * @param bcast The protocol instance.
 * @param event The Core event.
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
	 * protocol's, held exact as the scan site holds it, though only a
	 * shorter payload reaches here past Core's `max_data_len` bound.
	 * Nothing else about the counter declines a reception: which frame
	 * a node may synchronize from is its Core's. */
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
		   (first && bcast->sched.role != RSTX_BCAST_ROLE_TS) ?
		   RSTX_BCAST_SLOT_RX_SYNC : RSTX_BCAST_SLOT_RX);

	if (ok) {
		bcast->stats.flood_rx++;
		if (stale) {
			/* Heard, and unusable: a frame that announced no
			 * counter, or whose payload is shorter than this
			 * protocol's, is not this protocol's. The timeframe is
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
		if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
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
			 * same way a frame carrying no counter is. So is a
			 * frame from whose TFC the next flood timeframe would
			 * leave no room on the counter, on a run that protects
			 * its frames: the node does not
			 * synchronize from it, relays nothing and terminates
			 * at the opening after the timeframe (frame_open_once).
			 */
			if (cycle_wraps_the_tfc(bcast,
					event->schedule_rx_end.tfc + 1u,
					false)) {
				bcast->tfc_frame_spent = true;
				bcast->stats.stale_syncs++;
				frame_mark(bcast, flood_slot(bcast),
					   RSTX_BCAST_SLOT_RX_STALE);
				flood_on_slot_end(bcast, false, NULL,
						  RSTX_CORE_ADDR_MODE_NONE,
						  0u, NULL);
				return;
			}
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

/**
 * @brief Give back everything rstx_bcast_start() took.
 *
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
 * ends. A run that wrote the network key gives protection back as it
 * found it, off, and the key it wrote removed - Core removes it through
 * `RAL_Crypto_RemoveKey_Command`, and the RAL sets every copy to zero
 * before it reports the removal - on a start's own failure path and at
 * a stop alike. Core refuses the write as well while any slot of the
 * run is future, a skip included: the remainder of the slot the cancel
 * ended, or a skip of the run ahead, stands until its interval has
 * ended, so a stop the application asks for between a run's actions
 * meets one, as does a start refused with a slot it scheduled still
 * ahead, and only a stop at an action's end, where the slot chain
 * committed nothing after it, a stop once the run's last timeframe has
 * ended, and a start refused before it scheduled a slot meet none.
 * Nothing below depends on the write: where Core refuses it, protection
 * and the key stay as Core holds them, and a start on that Core is
 * refused until protection is off, which the application's own FALSE
 * write does once the run's last timeframe has ended.
 *
 * Only then can the packets go, and with them the RAL PacketBuffers
 * behind them - which is the whole point: abandoning a CorePacket
 * abandons a slot of a pool the RAL shares with every other client, and
 * `rstx_core_init` cannot release a CorePacket it has memset away: the
 * packets are Core's own state and only their holder can give them back.
 *
 * Leaves bcast->state alone: the stop and each refusal of the start set
 * the state they return with themselves.
 *
 * @param bcast The protocol instance.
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
		 * has concluded, and an ERROR_ACTIVE_COMMAND_CLOSED one whose
		 * RAL command closed and whose end event concludes it, so
		 * neither leaves anything to end. */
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
	/* Where Core refuses it, it is requested once more, at once: the
	 * cancel above leaves no action outstanding, so no end event
	 * follows to request it from. A stop, and a start the device does
	 * not execute, report as they otherwise do. */
	(void)close_on_stopping(bcast);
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

/**
 * @brief Perform the stop where no frame of this protocol is on the stack.
 *
 * The stop, performed where no frame of this protocol is on the stack:
 * at the call, at the unwind of the event a callback asked it from, or
 * as rstx_bcast_start returns where the callback ran inside the start.
 * It gives back what the run holds (bcast_detach) and leaves the
 * instance IDLE, so the stop returns with nothing of the run going on
 * air and, where Core admits the write, protection off and the key gone.
 *
 * @param bcast The protocol instance.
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


/**
 * @brief Note that an action lifecycle closed.
 *
 * An action lifecycle closed: nothing is outstanding for
 * rstx_bcast_stop() to cancel, and - if no commit is on the stack -
 * Core reported the conclusion outside this protocol's requests, which
 * is the progress the liveness bound counts (see frame_open and the
 * commit wrappers).
 *
 * @param bcast The protocol instance.
 */
static void note_action_end(struct rstx_bcast *bcast)
{
	bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
	if (bcast->commit_depth == 0u) {
		bcast->commit_attempts = 0u;
	}
}

/**
 * @brief The Core event sink of a running instance.
 *
 * @param core The Core instance.
 * @param event The Core event.
 * @param user_data The protocol instance.
 */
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
		/* The reception that paces the opening after a refused
		 * action request: its conclusion, whatever its status, closes
		 * the timeframe, whose every TU is allocated, and opens the
		 * next. Nothing it received is taken. */
		if (bcast->pace_rx) {
			bcast->pace_rx = false;
			flood_finish_frame(bcast);
			break;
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
		/* The answer to this protocol's own read, and no other:
		 * the check says which rather than assuming that a read in
		 * flight is the one it wanted. */
		if (event->config_get_end.command_status !=
		    RSTX_CORE_SUCCESS) {
			break;
		}
		if (event->config_get_end.attribute ==
		    RSTX_CORE_ATTR_CHANNEL_MAP) {
			bcast->map_seen =
				(uint64_t)event->config_get_end.value;
		} else if (event->config_get_end.attribute ==
			   RSTX_CORE_ATTR_TIMEFRAME_COUNTER) {
			bcast->tfc_seen =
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

/** Captures for the synchronously answered start-time commands; lives
 * on the rstx_bcast_start stack, valid for the duration of the calls
 * it observes. */
struct bcast_start_caps {
	rstx_core_conf_value_t tu_size;	/**< `coreTuSize` as Core answered it. */
	bool tu_size_valid;	/**< Whether Core answered `coreTuSize`. */
	/** `coreShortAddress`, read once so a node with no address to
	 * announce is refused by the start rather than airing the
	 * unassigned value in every frame. */
	rstx_core_conf_value_t src_addr;
	bool src_addr_valid;	/**< Whether Core answered `coreShortAddress`. */
	/** `coreSecurityEnabled` as the start found it, which every start
	 * needs off, whether or not it selects protection. */
	rstx_core_conf_value_t protection;
	bool protection_valid;	/**< Whether Core answered `coreSecurityEnabled`. */
	/** The one attribute start_get() is reading, and what it answered:
	 * the airtimes and the offset's terms are read through Core's
	 * Configuration Service like every other attribute the start
	 * reads. */
	enum rstx_core_conf_attr got_attr;
	rstx_core_conf_value_t got_value;	/**< The value Core answered for `got_attr`. */
	bool got;	/**< Whether Core answered `got_attr`. */
	struct rstx_core_packet *pkt;	/**< The CorePacket a create answered. */
};

/**
 * @brief The Core event sink the start reads Core's answers through.
 *
 * @param core The Core instance.
 * @param event The Core event.
 * @param user_data The start's capture.
 */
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
		if (event->config_get_end.attribute == caps->got_attr) {
			caps->got_value = event->config_get_end.value;
			caps->got = true;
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

/**
 * @brief Read one Core configuration attribute through the start's capture
 *        sink.
 *
 * One Core configuration attribute, read through the start's capture
 * sink: 0 and the value it answered, the Get's own refusal, or -EIO
 * where it answered none. Core emits a Get's end event before the call
 * returns, so on a Core keeping that rule no read here, nor the start's
 * reads of `coreTuSize`, `coreShortAddress` and `coreSecurityEnabled`,
 * goes unanswered, and -EIO is only the C shape of the case; the read
 * of `coreTimeframeCounter` is the one whose outcome the protocol
 * states where it does go unanswered, and the read of `coreChannelMap`
 * (core_channel_map()) reads one as the empty map.
 *
 * @param core The Core instance.
 * @param caps The start's capture of Core's answers.
 * @param attribute The attribute to read.
 * @param value Set to the value Core answered.
 * @return 0, the Get's own refusal, or -EIO where it answered none.
 */
static int start_get(struct rstx_core *core, struct bcast_start_caps *caps,
		     enum rstx_core_conf_attr attribute,
		     rstx_core_conf_value_t *value)
{
	int err;

	caps->got_attr = attribute;
	caps->got = false;
	err = rstx_core_config_get(core, attribute);
	caps->got_attr = RSTX_CORE_ATTR_COUNT;
	if (err != 0) {
		return err;
	}
	if (!caps->got) {
		return -EIO;
	}
	*value = caps->got_value;
	return 0;
}

/**
 * @brief The on-air duration past the PTA of the largest frame this protocol
 *        accepts.
 *
 * The on-air duration past the PTA of the largest frame this protocol's
 * CorePackets accept, from the Core Layer's attributes: the largest Core
 * header the frame format allows, the payload and, where `protect`, the
 * MIC, `coreOctetDuration` each, and `coreTrailerDuration`, which counts
 * the frame check sequence and what the PHY airs after the RSDU. With
 * `protect` as `coreSecurityEnabled` stands it is what
 * rstx_core_rx_frame_air_ticks() answers for such a CorePacket, no
 * shorter than the `frame_timeout` Core arms a reception into it with;
 * the slot's derivation asks it with protection as the start will leave
 * it, before the start turns it on.
 *
 * @param bcast The protocol instance.
 * @param core The Core instance.
 * @param caps The start's capture of Core's answers.
 * @param protect Whether the frame carries a MIC.
 * @param air Set to the duration in radio ticks.
 * @return 0, or the status of a refused read.
 */
static int start_frame_air(const struct rstx_bcast *bcast,
			   struct rstx_core *core,
			   struct bcast_start_caps *caps, bool protect,
			   uint64_t *air)
{
	rstx_core_conf_value_t octet;
	rstx_core_conf_value_t trailer;
	rstx_core_conf_value_t mic = 0u;
	int err;

	err = start_get(core, caps, RSTX_CORE_ATTR_OCTET_DURATION, &octet);
	if (err == 0) {
		err = start_get(core, caps, RSTX_CORE_ATTR_TRAILER_DURATION,
				&trailer);
	}
	if (err == 0 && protect) {
		err = start_get(core, caps, RSTX_CORE_ATTR_MIC_SIZE, &mic);
	}
	if (err != 0) {
		return err;
	}
	*air = ((uint64_t)RSTX_CORE_HDR_SIZE_MAX + frame_len(bcast) + mic) *
	       octet + trailer;
	return 0;
}

/**
 * @brief How far ahead of its clock read the start anchors TREF.
 *
 * How far ahead of the instant it reads the clock the start anchors
 * TREF, in system ticks: the lead the RAL's transmit intake applies to
 * the first beacon - the BCAST section's input `BCAST_TX_LEAD`, which
 * the binding states in the configuration (`tx_lead_sys`) - the start's
 * own work between its clock read and that intake, the margin, and one
 * tick for the clock's own. The instant read may lie anywhere inside
 * the tick the read returns, so a reference placed H ticks after it is
 * placed more than H - 1 ticks after now.
 *
 * The `coreTxOffset` the start writes puts the first slot's PTA further
 * out still, and is not counted: it is the slot's head, which the PHY's
 * own lead fills.
 *
 * @param bcast The protocol instance.
 * @return The headroom in system ticks.
 */
static rstx_system_instant_t start_headroom(const struct rstx_bcast *bcast)
{
	return (rstx_system_instant_t)bcast->cfg.tx_lead_sys +
	       RSTX_BCAST_START_WORK_SYS + RSTX_BCAST_START_MARGIN_SYS + 1u;
}

/**
 * @brief Add two durations in radio ticks, saturating at the type's width.
 *
 * @param a A duration.
 * @param b A duration.
 * @return Their sum, or UINT64_MAX where it does not fit.
 */
static uint64_t start_sum(uint64_t a, uint64_t b)
{
	return (b > UINT64_MAX - a) ? UINT64_MAX : a + b;
}

/**
 * @brief The drift a clock-rate bound allows over a span.
 *
 * `span` radio ticks times `ppb` parts per billion, rounded up, in radio
 * ticks: the most two clocks within the bound move apart over the span.
 *
 * @param ppb  The bound, in parts per billion.
 * @param span The span, in radio ticks.
 * @return The drift in radio ticks, rounded up, or UINT64_MAX where it
 *         does not fit.
 */
static uint64_t start_ppb_room(uint64_t ppb, uint64_t span)
{
	/* The room is span * ppb / 10^9 rounded up, and it is the room that
	 * has to fit the type rather than the product: both factors are
	 * split at 10^9, span = sq 10^9 + sr and ppb = pq 10^9 + pr, so the
	 * room is sq pq 10^9 + sq pr + sr pq + sr pr / 10^9 rounded up,
	 * whose last product is below 10^18, and only a sum the type cannot
	 * carry saturates. */
	{
		const uint64_t one = RSTX_BCAST_PPB_ONE;
		uint64_t sq = span / one, sr = span % one;
		uint64_t pq = ppb / one, pr = ppb % one;
		uint64_t room = (sr * pr + (one - 1ull)) / one;

		if (sq != 0u && pq != 0u) {
			if (pq > UINT64_MAX / one / sq) {
				return UINT64_MAX;
			}
			room = start_sum(room, sq * pq * one);
		}
		if (sq != 0u && pr > UINT64_MAX / sq) {
			return UINT64_MAX;
		}
		room = start_sum(room, sq * pr);
		if (pq != 0u && sr > UINT64_MAX / pq) {
			return UINT64_MAX;
		}
		return start_sum(room, sr * pq);
	}
}

/**
 * @brief Whether the configured discovery step fails to clear the gap and
 *        the drift over two discovery windows and the step.
 *
 * True where `scan_step_tu` is no longer than `BCAST_DISCOVERY_GAP`,
 * `blind`, plus the drift `clock_accuracy_ppb` allows over two discovery
 * windows of `window` and the step between them (start_ppb_room): a
 * window opens a cycle away from the last, and covers that window's
 * length less the gap, on the follower's clock, so a beacon period of the
 * network's clock moves against it twice.
 *
 * @param bcast   The protocol instance.
 * @param blind   `BCAST_DISCOVERY_GAP`, in radio ticks.
 * @param window  The discovery window, in radio ticks.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @return True where the step is too short.
 */
static bool scan_step_short(const struct rstx_bcast *bcast, uint64_t blind,
			    uint64_t window, uint32_t tu_size)
{
	uint64_t step = (uint64_t)bcast->cfg.scan_step_tu * tu_size;
	uint64_t span = start_sum(step,
				  RSTX_BCAST_DISCOVERY_DRIFT_WINDOWS * window);

	return step <= start_sum(blind,
				 start_ppb_room(bcast->cfg.clock_accuracy_ppb,
						span));
}

/**
 * @brief Whether the configured discovery step and the drift over two
 *        discovery windows and the step carry a phase past the next window.
 *
 * True where `scan_step_tu` plus the drift `clock_accuracy_ppb` allows
 * over two discovery windows of `window` and the step between them
 * (start_ppb_room), exceeds the window less `BCAST_DISCOVERY_GAP`,
 * `blind`: a phase moved by that much lands past the next window.
 *
 * @param bcast   The protocol instance.
 * @param blind   `BCAST_DISCOVERY_GAP`, in radio ticks.
 * @param window  The discovery window, in radio ticks.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @return True where the step is too long.
 */
static bool scan_step_long(const struct rstx_bcast *bcast, uint64_t blind,
			   uint64_t window, uint32_t tu_size)
{
	uint64_t step = (uint64_t)bcast->cfg.scan_step_tu * tu_size;
	uint64_t span = start_sum(step,
				  RSTX_BCAST_DISCOVERY_DRIFT_WINDOWS * window);

	return start_sum(start_sum(step, blind),
			 start_ppb_room(bcast->cfg.clock_accuracy_ppb,
					span)) > window;
}

/**
 * @brief How far ahead of its expected PTA a frame may arrive at a follower.
 *
 * How far ahead of its expected PTA a frame of the network may arrive at
 * a follower still on the time reference it last derived, in radio ticks
 * rounded up: the clock deviation `BCAST_CLOCK_ACCURACY` allows, in parts
 * per billion, over the longest interval a follower runs on that
 * reference before Synchronization returns it to discovery -
 * `resync_threshold` timeframes and the flood's actions. The offset the
 * start writes leaves this much room ahead of the guard and the PHY's
 * head, so a window Core opens early by the deviation it charges a
 * reception with is not cut back at its early edge while the follower
 * holds its lock, and every action slot holds it again past the window's
 * late edge, ahead of the time the layers above take inside the end event
 * (start_slot_floor).
 *
 * The accuracy is the BCAST section's network-wide attribute, the
 * configuration's `clock_accuracy_ppb`, one value on every node of the
 * network, and not the bound Core charges this node's own receptions
 * with: a figure each device took from its own clock would give two
 * devices of one network different offsets. The room is formed
 * without an intermediate product past the type's width, so a room the
 * type carries is the one returned whatever the interval times the bound
 * comes to; a room, or an interval in ticks, the type cannot carry
 * saturates, and the offset it asks for is then one Core's Set refuses.
 *
 * @param bcast The protocol instance.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @return The drift room in radio ticks, rounded up, or UINT64_MAX where it
 *         does not fit.
 */
static uint64_t start_drift_room(const struct rstx_bcast *bcast,
				 uint32_t tu_size)
{
	uint64_t ppb = bcast->cfg.clock_accuracy_ppb;
	uint64_t span_tu =
		(uint64_t)bcast->cfg.resync_threshold * bcast->cfg.timeframe_tu +
		(uint64_t)bcast->cfg.nslots * bcast->cfg.action_slot_tu;
	uint64_t span;

	/* Neither divisor is zero: Core holds no TU of zero ticks, and the
	 * start has refused a flood of no actions or of actions of no
	 * duration. */
	if (span_tu > UINT64_MAX / tu_size) {
		return UINT64_MAX;
	}
	span = span_tu * tu_size;
	return start_ppb_room(ppb, span);
}

/**
 * @brief The `coreTxOffset` the start writes, in whole TU.
 *
 * The `coreTxOffset` the start writes, in whole TU: `head`, which is
 * `coreRxGuard` and `corePrePtaDuration` together as Core serves them,
 * and the drift room of the configuration as it stands, rounded up. A
 * sum the type cannot carry saturates, and Core's Set refuses the offset
 * it asks for. The slot's derivation asks it for each slot it tries,
 * since the room counts the flood's actions.
 *
 * @param bcast The protocol instance.
 * @param head `coreRxGuard` and `corePrePtaDuration` together, in radio ticks.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @return The offset in TU, saturated where the sum does not fit.
 */
static uint64_t start_offset_tu(const struct rstx_bcast *bcast,
				uint64_t head, uint32_t tu_size)
{
	uint64_t drift;
	uint64_t offset_tu;

	/* And past them the room a follower's window opens early by while
	 * it holds its lock (start_drift_room). */
	drift = start_drift_room(bcast, tu_size);
	head = (drift > UINT64_MAX - head) ? UINT64_MAX : head + drift;
	offset_tu = head / tu_size + (head % tu_size != 0u);
	return offset_tu;
}

/**
 * @brief The time the layers above Core take inside an end event, in radio
 *        ticks.
 *
 * The time the layers above Core take inside the end event of an action
 * before the request of the action after it, in radio ticks rounded up:
 * this protocol's own, the BCAST section's input `BCAST_HANDLING_TIME`,
 * which this binding fills from the part it is built for
 * (CONFIG_READYSTX_BCAST_HANDLING_NS), and the application's
 * callbacks', `BCAST_ORCHESTRATION_TIME`, which the application
 * declares (`callback_ns`), at Core's `coreRadioTimeFrequency`. Core's
 * `coreActionLead` counts neither: the binding's issue path it counts
 * is the interval apart from what the layer above takes between an end
 * event's delivery and its request, so each layer bounds what it owns.
 * The product is taken in whole seconds and the rest, which carries it
 * in 64 bits at any frequency a RAL serves in its 32.
 *
 * @param bcast The protocol instance.
 * @param core The Core instance.
 * @param caps The start's capture of Core's answers.
 * @param ticks Set to the time in radio ticks, rounded up.
 * @return 0, or the status of a refused read.
 */
static int start_handling(const struct rstx_bcast *bcast,
			  struct rstx_core *core,
			  struct bcast_start_caps *caps, uint64_t *ticks)
{
	uint64_t ns = (uint64_t)CONFIG_READYSTX_BCAST_HANDLING_NS +
		      (uint64_t)bcast->cfg.callback_ns;
	rstx_core_conf_value_t freq;
	int err;

	err = start_get(core, caps, RSTX_CORE_ATTR_RADIO_TIME_FREQUENCY, &freq);
	if (err != 0) {
		return err;
	}
	*ticks = (ns / RSTX_BCAST_NS_PER_S) * freq +
		 ((ns % RSTX_BCAST_NS_PER_S) * freq + (RSTX_BCAST_NS_PER_S - 1ull)) / RSTX_BCAST_NS_PER_S;
	return 0;
}

/**
 * @brief The least duration an action slot holds past an offset.
 *
 * The least duration, in radio ticks, an action slot holds past an
 * offset of `offset_tu` TU: the offset, `coreRxGuard`, the longer of
 * `coreDetectionInterval` and the airtime past the PTA of the largest
 * frame increased by `coreRxRmarkerOffset`, by which a reception that
 * receives a frame ends after its end on air, the part of the next action's arm, `coreActionLead`, the offset
 * does not cover, the drift room `drift` past the window's late edge,
 * and after all of them the time the layers above Core take inside the
 * end event before they request that action (start_handling). The start
 * holds a slot it is given to it, and derives one where it is given
 * none. The offset the start's Set accepts fits 32 bits, so the product
 * does not wrap there; the derivation tries no offset past that width.
 * The drift room can take most of the width (start_drift_room), so a
 * sum the type cannot carry saturates, and no action slot of 32-bit TU
 * of a 32-bit TU size holds the floor it then reads.
 *
 * @param offset_tu The offset in TU.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @param guard `coreRxGuard` in radio ticks.
 * @param detect `coreDetectionInterval` in radio ticks.
 * @param frame_air The largest frame's airtime past the PTA.
 * @param rmarker `coreRxRmarkerOffset` in radio ticks.
 * @param arm `coreActionLead` in radio ticks.
 * @param drift The drift room in radio ticks.
 * @param handling The handling time in radio ticks.
 * @return The floor in radio ticks.
 */
static uint64_t start_slot_floor(uint64_t offset_tu, uint32_t tu_size,
				 uint64_t guard, uint64_t detect,
				 uint64_t frame_air, uint64_t rmarker,
				 uint64_t arm, uint64_t drift,
				 uint64_t handling)
{
	uint64_t frame = start_sum(frame_air, rmarker);
	uint64_t held;

	held = offset_tu * tu_size;
	held = start_sum(held, guard);
	held = start_sum(held, (detect > frame) ? detect : frame);
	/* The action after it is requested no earlier than this one
	 * concludes, so the slot also leaves the part of that action's arm
	 * the offset does not cover: Core's `coreActionLead`, read as the
	 * other figures are. */
	if (arm > (uint64_t)offset_tu * tu_size) {
		held = start_sum(held, arm - (uint64_t)offset_tu * tu_size);
	}
	/* A follower's guarded window opens early by the drift term Core
	 * charges it with since the reference was confirmed, which the
	 * offset leaves room for, and closes late by the same term, which
	 * Core holds short of the slot's end and of the next action's arm
	 * and of nothing else, no Core figure counting the time below. So
	 * the slot holds the same room past the late edge, and the term a
	 * follower carries while it holds its lock spends none of what
	 * the layers above take. */
	held = start_sum(held, drift);
	/* And what the layers above take inside the end event before that
	 * request, which no Core figure counts. */
	held = start_sum(held, handling);
	return held;
}

/** The passes start_derive_slot() takes at most to find the slot. */
#define RSTX_BCAST_SLOT_PASSES 32u

/**
 * @brief Derive the action slot where the configuration leaves it zero.
 *
 * The action slot a start derives where it is given none: the least
 * whole number of TU whose duration holds the floor the start holds
 * every slot to (start_slot_floor) with the offset it writes for that
 * slot (start_offset_tu), the airtime counting the integrity code where
 * the run selects protection, which the start turns on once the offset
 * is written. The offset grows with the slot, its drift room counting
 * the flood's actions, and the floor with it twice, the room held again
 * past the late edge, so the slot is found from below: each pass takes
 * the floor at the slot the pass before found, and the first slot that
 * holds its own floor is the least that does, every shorter slot being
 * short of its floor at the offset it would write. A drift room growing
 * nearly half as fast as the slot it is charged over would take a pass
 * per TU, so the passes are bounded, and the slot the last pass tried,
 * short of its floor at the bound, is refused by that floor once
 * protection is on. An offset wider than the attribute ends the search:
 * Core's Set refuses it whatever slot is run. A derived slot whose flood
 * does not fit the timeframe is refused here, before the offset is
 * written, as a configured one is before the sink is taken.
 *
 * @param bcast The protocol instance.
 * @param core The Core instance.
 * @param caps The start's capture of Core's answers.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @param head `coreRxGuard` and `corePrePtaDuration` together, in radio ticks.
 * @param guard `coreRxGuard` in radio ticks.
 * @param handling The handling time in radio ticks.
 * @return 0 where a slot is derived, -EINVAL where none fits, or the status of
 *         a refused read.
 */
static int start_derive_slot(struct rstx_bcast *bcast,
			     struct rstx_core *core,
			     struct bcast_start_caps *caps, uint32_t tu_size,
			     uint64_t head, uint64_t guard, uint64_t handling)
{
	rstx_core_conf_value_t detect;
	rstx_core_conf_value_t rmarker;
	rstx_core_conf_value_t arm;
	uint64_t frame_air;
	uint64_t offset_tu;
	uint64_t need;
	uint64_t slot = 1u;
	int err;

	err = start_frame_air(bcast, core, caps, bcast->cfg.protect,
			      &frame_air);
	if (err == 0) {
		err = start_get(core, caps, RSTX_CORE_ATTR_DETECTION_INTERVAL,
				&detect);
	}
	if (err == 0) {
		err = start_get(core, caps, RSTX_CORE_ATTR_RX_RMARKER_OFFSET,
				&rmarker);
	}
	if (err == 0) {
		err = start_get(core, caps, RSTX_CORE_ATTR_ACTION_LEAD, &arm);
	}
	if (err != 0) {
		return err;
	}
	for (unsigned int pass = 0u; pass < RSTX_BCAST_SLOT_PASSES; pass++) {
		bcast->cfg.action_slot_tu = (uint32_t)slot;
		offset_tu = start_offset_tu(bcast, head, tu_size);
		if (offset_tu > UINT32_MAX) {
			break;
		}
		need = start_slot_floor(offset_tu, tu_size, guard, detect,
					frame_air, rmarker, arm,
					start_drift_room(bcast, tu_size),
					handling);
		need = need / tu_size + (need % tu_size != 0u);
		if (need <= slot) {
			break;
		}
		slot = need;
		/* A slot wider than the field holds no flood of the 32-bit
		 * timeframe, which the check below refuses. */
		if (slot > UINT32_MAX) {
			break;
		}
	}
	if (slot > bcast->cfg.timeframe_tu ||
	    (uint64_t)bcast->cfg.nslots * slot > bcast->cfg.timeframe_tu) {
		return -EINVAL;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * @brief The start of an IDLE instance, from clearing it to its first cycle.
 *
 * Everything rstx_bcast_start() does once the request is one the binding
 * can read and the instance holds no execution: the start's checks, its
 * Core commands and its first opening.
 *
 * @param bcast     The protocol instance, IDLE.
 * @param core      The Core instance.
 * @param sched     What the start was given, of a known role; the
 *                  attributes are those the instance holds.
 * @param cb        The state callback.
 * @param user_data Its opaque pointer.
 * @return 0 where the device executes the protocol, negative where it
 *         does not.
 */
static int start_body(struct rstx_bcast *bcast, struct rstx_core *core,
		      const struct rstx_bcast_sched *sched,
		      rstx_bcast_cb_t cb, void *user_data)
{
	struct bcast_start_caps caps = { .got_attr = RSTX_CORE_ATTR_COUNT };
	rstx_system_instant_t headroom;
	rstx_core_conf_value_t head;
	rstx_core_conf_value_t guard;
	rstx_core_conf_value_t offset_tu;
	rstx_core_conf_value_t detect;
	rstx_core_conf_value_t rmarker;
	rstx_core_conf_value_t protection;
	uint64_t frame_air;
	rstx_core_conf_value_t arm;
	rstx_core_conf_value_t tfc;
	rstx_core_conf_value_t capacity;
	uint64_t handling;
	uint64_t held;
	uint32_t least_slot;
	uint32_t tu_size;
	int err;

	/* Cleared but for the record callback, the configured attributes
	 * and the latest request: the callback, which an observer may have
	 * registered before the start so that the records the start's own
	 * chain closes reach it, and the attributes, which
	 * PROTOCOL-MGMT-SET.request writes before scheduling and which
	 * every later start of the instance runs until the next configure. */
	{
		rstx_bcast_frame_cb_t frame_cb = bcast->frame_cb;
		void *frame_user = bcast->frame_user;
		struct rstx_bcast_config conf = bcast->conf;
		uint8_t start_depth = bcast->start_depth;
		uint8_t data_req[RSTX_CORE_MAX_DATA_LEN_LIMIT];
		uint8_t data_req_len = bcast->data_req_len;

		memcpy(data_req, bcast->data_req, sizeof(data_req));
		memset(bcast, 0, sizeof(*bcast));
		bcast->frame_cb = frame_cb;
		bcast->frame_user = frame_user;
		bcast->conf = conf;
		bcast->start_depth = start_depth;
		/* The latest PROTOCOL-DATA.request stays the latest until
		 * a later one is made, whether or not the instance has been
		 * stopped and started since, so it is kept whatever this
		 * start's length and whether or not the start is taken: one
		 * of this run's length is the payload of the first timeframe
		 * it opens, and one of another length is the payload of none
		 * of its timeframes (flood_schedule_frame) and is still held
		 * for a later run of its own length. */
		memcpy(bcast->data_req, data_req, sizeof(data_req));
		bcast->data_req_len = data_req_len;
	}
	bcast->core = core;
	bcast->cfg = bcast->conf;
	bcast->sched = *sched;
	/* The key is written from `sched` and kept nowhere in the
	 * instance (bcast_crypto_start). */
	memset(bcast->sched.network_key, 0, sizeof(bcast->sched.network_key));
	bcast->cb = cb;
	bcast->user_data = user_data;
	bcast->rx_handle = RSTX_CORE_HANDLE_INVALID;
	bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
	bcast->stats.first_rx_slot = RSTX_BCAST_NO_RX_SLOT;

	/* A zero is refused rather than read as unset: every count and
	 * every duration the BCAST section's Primitives give this protocol
	 * but the discovery step and the action duration is greater than 0,
	 * and rstx_bcast_config_default() is where a default comes from;
	 * the action duration's zero selects the one the start derives
	 * below. A zero timeframe is refused by the slot bound below, an
	 * action being at least one TU, a derived one included. The scan
	 * slot alone, a field of this binding and no attribute, takes the
	 * timeframe where it is zero. */
	if (bcast->cfg.duration_tu == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.nslots == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.resync_threshold == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.max_refused_timeframes == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.scan_slot_tu == 0u) {
		bcast->cfg.scan_slot_tu = bcast->cfg.timeframe_tu;
	}
	/* The start-time layout refusals: a slot wider than the timeframe,
	 * a follower's scan window that is not the network's timeframe,
	 * and a flood that does not fit - each at the least slot a derived
	 * one can be where the slot is derived, and again at the derived
	 * slot once the start has read Core. */
	least_slot = (bcast->cfg.action_slot_tu != 0u) ?
		     bcast->cfg.action_slot_tu : 1u;
	if (least_slot > bcast->cfg.timeframe_tu) {
		return -EINVAL;
	}
	if (bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER &&
	    bcast->cfg.scan_slot_tu != bcast->cfg.timeframe_tu) {
		/* The scan window IS a timeframe: the reception that ends it
		 * re-anchors TREF to the sender's grid, and Core then
		 * advances TREF by the duration of the timeframe that was
		 * scheduled. Anything but the network's timeframe duration
		 * puts the first mirrored flood grid that far off the grid
		 * it just adopted, which is the contract this header
		 * states. Rejected here, before the event sink is
		 * taken, so a refused configuration costs nothing to unwind. */
		return -EINVAL;
	}
	if (bcast->cfg.ntx == 0u ||
	    (uint64_t)bcast->cfg.nslots * least_slot >
	    bcast->cfg.timeframe_tu) {
		/* Every node needs a transmission budget, and every slot
		 * of the layout must fit the timeframe (bcast.h). */
		return -EINVAL;
	}
	if (bcast->cfg.nslots > RSTX_BCAST_MAX_SLOTS) {
		/* The per-timeframe record advertises `nslots` slots and
		 * carries RSTX_BCAST_MAX_SLOTS of them, so a wider layout
		 * would tell an observer to read past `outcome[]`. The
		 * width is a build-time constant and this is a run-time
		 * field, so the Kconfig range bounds the default and not a
		 * value a caller supplies. The refusal is the start
		 * condition on the actions a timeframe the device holds,
		 * and what this binding holds is the record's width rather
		 * than more with the record clamped, which would answer a
		 * caller who asked for one layout with a record of another. */
		return -EINVAL;
	}
	if (bcast->cfg.payload_len == 0u) {
		/* A flood carries a payload: the originator starts every
		 * timeframe holding one, which an empty payload is not. The
		 * length is agreed network-wide and read off every frame, so
		 * a node that guessed it would be a node that hears nothing. */
		return -EINVAL;
	}
	if (rstx_core_system_time_accuracy_get(core) >
	    bcast->cfg.clock_accuracy_ppb) {
		/* A node whose own clock-rate bound is wider than the
		 * network's: the bound its Core charges a guarded
		 * reception's drift term with, which the binding fills from
		 * the figure its port declares for the device's oscillators.
		 * The room the offset leaves ahead of the guard, and every
		 * slot holds again past the late edge, is the network's
		 * bound over the run a follower holds its lock for, so this
		 * node would carry a term that room does not cover; the
		 * network's bound is set for its least accurate pair of
		 * clocks, and a node outside it is refused as a layout that
		 * cannot run is. */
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

	/* A node whose first cycle - a timesync node's flood timeframe, a
	 * follower's discovery step and window - would number a timeframe
	 * 2^32 - 1, its Core's TFC then reading 0: that is the wrap the
	 * openings after the first stop ahead of (cycle_wraps_the_tfc,
	 * frame_open_once). The counter is Core's `coreTimeframeCounter`,
	 * read into the capture sink just installed, and a start that
	 * protects its frames is refused before anything is written, in
	 * either role, so a node that ended for its counter is refused again
	 * on the same Core rather than restarting its numbering under the
	 * same key; one that protects nothing wraps it; rstx_core_init() is
	 * the restart, and the return of the TFC it begins is what the TFC
	 * store's floor below holds a protected timesync start against. A
	 * read nothing answers refuses the start in either kind of run. */
	err = start_get(core, &caps, RSTX_CORE_ATTR_TIMEFRAME_COUNTER, &tfc);
	if (err != 0) {
		goto fail;
	}
	if (cycle_wraps_the_tfc(bcast, tfc,
				bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER)) {
		err = -EOVERFLOW;
		goto fail;
	}
	/* A protected start of the timesync node on a Core whose TFC would
	 * come back to a value the device carried under the key, or where
	 * the device cannot say what it carried and the key is not declared
	 * fresh (tfc_floor_holds), refused before anything is written. */
	if (!tfc_floor_holds(bcast, tfc)) {
		err = -EPERM;
		goto fail;
	}
	/* A Core whose upcoming schedule cannot hold the entries an
	 * execution may hold at once, refused before anything is written
	 * rather than stalled at the opening that meets its capacity. */
	err = start_get(core, &caps, RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY,
			&capacity);
	if (err != 0) {
		goto fail;
	}
	if (capacity < RSTX_BCAST_SCHEDULE_ENTRIES) {
		err = -ENOSPC;
		goto fail;
	}

	/* coreTuSize as Core holds it, whether the application wrote it or
	 * Core's own initial value stands: the protocol runs on the grid
	 * it finds and writes none of its own. */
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

	/* The head of every slot. The operation an action slot contains is
	 * the whole of it: a transmission from the start of what the PHY
	 * airs ahead of the PTA, `corePrePtaDuration`, and a reception from
	 * the start on air of a frame whose PTA is at its window's early
	 * edge, `coreRxGuard` ahead of the expected PTA - the headers the
	 * RAL listens for ahead of that edge, which the PHY airs for
	 * `corePrePtaDuration` too - and earlier still by the drift term
	 * Core adds for the interval since the reference was confirmed,
	 * whose early share it cuts back to what the offset leaves. An
	 * offset short of the guard and the headers together leaves the
	 * start of a reception outside its slot, so the protocol writes the
	 * smallest whole TU covering the two, as Core serves both, and the
	 * drift room past them, which covers a transmission's head as well.
	 * Written after coreTuSize is read, because the offset is stated in
	 * TU. */
	err = start_get(core, &caps, RSTX_CORE_ATTR_PRE_PTA_DURATION, &head);
	if (err == 0) {
		err = start_get(core, &caps, RSTX_CORE_ATTR_RX_GUARD, &guard);
	}
	if (err != 0) {
		goto fail;
	}
	head += guard;
	/* The time the layers above take inside an end event, which every
	 * slot holds beside Core's figures. */
	err = start_handling(bcast, core, &caps, &handling);
	if (err != 0) {
		goto fail;
	}
	/* The slot, where the configuration leaves it to the start: the
	 * least that holds the floor every slot is held to, at the offset
	 * written for it, and the flood of such slots refused where it does
	 * not fit the timeframe, before the offset is written. */
	if (bcast->cfg.action_slot_tu == 0u) {
		err = start_derive_slot(bcast, core, &caps, tu_size, head,
					guard, handling);
		if (err != 0) {
			goto fail;
		}
	}
	/* Carried at its full width and never truncated: an offset the
	 * attribute's 32-bit field cannot hold reaches 2^24 TU, so the check
	 * below ends the start before Core's Set, which refuses such an
	 * offset rather than taking a truncated one, is asked for it. */
	offset_tu = start_offset_tu(bcast, head, tu_size);
	/* A flood whose actions reach 2^24 TU past the timeframe's start at
	 * that offset is refused before the offset is written: the TUC a
	 * frame carries is its slot's TUC plus `coreTxOffset` modulo 2^24,
	 * so a frame of such an action would place the timeframe's start a
	 * multiple of 2^24 TU from where its sender holds it, and a device
	 * derives its time reference from any frame of a flood. */
	if (offset_tu + (uint64_t)bcast->cfg.nslots * bcast->cfg.action_slot_tu >=
	    RSTX_CORE_TUC_LIMIT) {
		err = -EINVAL;
		goto fail;
	}
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_TX_OFFSET, offset_tu);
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
	/* Protection this start did not turn on - a previous run's, which
	 * rstx_core_init() turns off, or one the application turned on with
	 * a key of its own - is refused before the network key is written,
	 * so the start leaves protection as it found it. A run that selects
	 * no protection is refused it as well: Core would protect its frames
	 * under a key the run did not write, and without the `Aux Sec` its
	 * receivers form the nonce from. */
	err = rstx_core_config_get(core, RSTX_CORE_ATTR_SECURITY_ENABLED);
	if (err != 0 || !caps.protection_valid) {
		err = (err != 0) ? err : -EIO;
		goto fail;
	}
	if (caps.protection != 0u) {
		err = -EALREADY;
		goto fail;
	}
	err = bcast_crypto_start(bcast, core, sched);
	if (err != 0) {
		goto fail;
	}

	/*
	 * Every action slot holds one of this protocol's receptions past the
	 * offset written above - the window's late edge `coreRxGuard` after
	 * the expected PTA, and past that edge the later of the conclusion
	 * of a reception of the largest frame whose PTA is there,
	 * `coreRxRmarkerOffset` past that frame's end, and the detection
	 * deadline an empty window concludes at - and the next action's arm
	 * behind it, whether the role transmits or receives in it, which
	 * containing it in its slot is this layer's: the guard, the frame's
	 * airtime, the receive offset and the detection interval are Core's
	 * attributes, and the airtime is read
	 * once protection is on, so it counts the integrity code; the drift
	 * room the offset leaves, held again past the late edge; and the time
	 * the layers above take inside the end event before the next request.
	 * A follower's scan slot is its timeframe, which no accepted action
	 * slot exceeds. A slot the start derived holds it by construction,
	 * and is held to it all the same.
	 */
	err = start_get(core, &caps, RSTX_CORE_ATTR_SECURITY_ENABLED,
			&protection);
	if (err == 0) {
		err = start_frame_air(bcast, core, &caps, protection != 0u,
				      &frame_air);
	}
	if (err == 0) {
		err = start_get(core, &caps, RSTX_CORE_ATTR_DETECTION_INTERVAL,
				&detect);
	}
	if (err == 0) {
		err = start_get(core, &caps, RSTX_CORE_ATTR_RX_RMARKER_OFFSET,
				&rmarker);
	}
	if (err != 0) {
		goto fail;
	}
	err = start_get(core, &caps, RSTX_CORE_ATTR_ACTION_LEAD, &arm);
	if (err != 0) {
		goto fail;
	}
	held = start_slot_floor(offset_tu, tu_size, guard, detect, frame_air,
				rmarker, arm, start_drift_room(bcast, tu_size),
				handling);
	if (held > (uint64_t)bcast->cfg.action_slot_tu * tu_size) {
		err = -EINVAL;
		goto fail;
	}

	if (bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER) {
		uint64_t blind = rstx_core_scan_blind_ticks(
			core, bcast->cfg.scan_slot_tu, frame_len(bcast));
		uint64_t window = (uint64_t)bcast->cfg.scan_slot_tu * tu_size;

		/*
		 * The step that slides the scan grid past its own blind
		 * stretch (scan_schedule). The stretch is the BCAST
		 * section's input `BCAST_DISCOVERY_GAP`, which this binding
		 * fills here from Core. Its bounds are the stretch itself:
		 * consecutive discovery windows leave it uncovered, so a
		 * step longer than the stretch clears what is left between
		 * them, and a step no longer than the window minus the
		 * stretch puts the moved phase back INSIDE the window
		 * rather than past its far end. Between those two one step
		 * suffices from any phase, which is the property the sweep
		 * tests assert.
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
		 * port, the PHY, the RAL's stored calibrations and two
		 * Core attributes: the smallest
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
		 * the range that form needs.
		 */
		/* The step also clears the most two clocks within
		 * `clock_accuracy_ppb` move apart over two discovery windows
		 * and the step between them, and stops that much short of the
		 * window less the gap (scan_step_short, scan_step_long). */
		if (bcast->cfg.scan_step_tu == 0u) {
			bcast->cfg.scan_step_tu =
				(uint32_t)(blind / tu_size + 1u);
			while (scan_step_short(bcast, blind, window, tu_size) &&
			       (uint64_t)bcast->cfg.scan_step_tu * tu_size <
			       window) {
				bcast->cfg.scan_step_tu++;
			}
		}
		if (scan_step_short(bcast, blind, window, tu_size) ||
		    scan_step_long(bcast, blind, window, tu_size)) {
			/* Also the answer for a timeframe shorter than
			 * twice the stretch, where no step exists at
			 * all. */
			err = -EINVAL;
			goto fail;
		}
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
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		caps.pkt = NULL;
		err = rstx_core_packet_create(core, frame_len(bcast));
		if (err != 0 || caps.pkt == NULL) {
			err = (err != 0) ? err : -ENOMEM;
			goto fail;
		}
		bcast->flood_packet_alt = caps.pkt;
	}

	/* Steady-state sink before the first map write below and the
	 * first schedule command: the answer to the read map_apply makes
	 * before it decides whether to write at all must arrive through
	 * it, and so must the RX intake handle. Installing it later
	 * would leave that read unanswered and every map write
	 * unconditional. */
	core->event_cb = bcast_core_event;
	core->user_data = bcast;

	/* The map Core hops over, before the first timeframe is
	 * scheduled. A timesync node starts the network and is on the
	 * sequence from its first frame; a follower has heard nothing
	 * yet, so it parks - and scan_schedule asks for the same value at
	 * every scan window it opens after this one.
	 *
	 * Before the time reference is set, because the Set moves the
	 * grid a stopped run left behind, and with it the skip the stop
	 * closed that run's last timeframe with, to the new reference:
	 * that skip is a future slot again there, and Core refuses a
	 * configuration write while one stands. Written before the state
	 * moves off IDLE rather than after, so a refused write unwinds to
	 * the state the instance started in: a start that returns an
	 * error leaves nothing running. */
	err = map_apply(bcast, bcast->sched.role == RSTX_BCAST_ROLE_TS ?
			bcast->cfg.channel_map : map_park(bcast));
	if (err != 0) {
		goto fail;
	}

	/* Local TREF the start headroom ahead of now, so the first slot's
	 * target clears the lead the RAL's intake applies once the start's
	 * own work is done. Core does not wake a RAL in SLEEP for the Set:
	 * radio time is captured at the first submission's wake. The
	 * headroom is read before the clock, so reading it costs the window
	 * nothing. The follower's value is coarse and
	 * replaced by the first Tref_Sync. */
	headroom = start_headroom(bcast);
	err = rstx_core_tref_set(core, rstx_core_system_now(core) + headroom);
	if (err != 0) {
		goto fail;
	}
	bcast->state = (bcast->sched.role == RSTX_BCAST_ROLE_TS) ?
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
	/* The callbacks the chain below makes - the records and the
	 * termination of first timeframes that end the instance - run
	 * with this call still on the stack and still using the instance, so
	 * a stop asked from one is recorded and performed as the call
	 * returns, as one asked from underneath an event handler is. */
	bcast->event_depth++;
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		/* One timeframe at a time: the flood chain refills the
		 * schedule from every slot end event, and an eager second
		 * timeframe would commit a second slot-0 action at once
		 * and defeat the one-action CorePacket budget. */
		err = flood_schedule_frame(bcast, tfc);
	} else {
		err = scan_schedule(bcast, tfc);
	}
	if (err != 0) {
		bcast->event_depth--;
		bcast->stop_pending = false;
		bcast->state = RSTX_BCAST_STATE_IDLE;
		goto fail;
	}
	/* A first timeframe whose every action Core refused ended inside
	 * the command above, and the opening it asked for is made here, as
	 * frame_open makes one deferred under its own, unless a stop has
	 * been asked. */
	if (bcast->reopen && !bcast->stop_pending) {
		frame_open(bcast);
	}
	bcast->event_depth--;
	/* The stop asked from one of those callbacks: the protocol has
	 * executed, so the call returns 0, and the stop is the last thing
	 * it does, no callback of the instance following it. */
	if (bcast->stop_pending) {
		bcast->stop_pending = false;
		stop_run(bcast);
		return 0;
	}
	/* The protocol executes from here, so the call returns 0 and raises
	 * no refusal, whatever its first timeframes went on to do. A
	 * start whose chain ended the instance before returning - every
	 * action of its first timeframes refused until a bound stalled it,
	 * or the whole reserved interval spent - has reported that
	 * termination through the callback already, and it is reported
	 * once; a stalled instance holds what it created until
	 * rstx_bcast_stop(), as after any stall. */
	if (!state_is_terminal(bcast->state)) {
		notify(bcast);
	}
	return 0;

fail:
	/* Every CorePacket this call created goes back, with the RAL
	 * PacketBuffer behind it: a start that fails and keeps them
	 * drains the shared pool one attempt at a time, and the caller's
	 * answer to a refused start is a corrected one. */
	bcast_detach(bcast);
	return err;
}

int rstx_bcast_start(struct rstx_bcast *bcast, struct rstx_core *core,
		     const struct rstx_bcast_sched *sched,
		     rstx_bcast_cb_t cb, void *user_data)
{
	int err;

	/* A call the binding cannot read as a request - no instance, Core
	 * or parameters, or a role that is neither of the two - is no
	 * `PROTOCOL-MGMT-SCHED.request` and is answered by its return
	 * alone. */
	if (bcast == NULL || core == NULL || sched == NULL) {
		return -EINVAL;
	}
	/* Only an instance in IDLE is started: one running owns actions in
	 * Core's schedule that clearing it would orphan, so it is refused
	 * before anything is touched. The device already executes the
	 * protocol, so the request raises no indication and the execution
	 * goes on. */
	if (bcast->state != RSTX_BCAST_STATE_IDLE) {
		return -EBUSY;
	}
	if (sched->role != RSTX_BCAST_ROLE_TS &&
	    sched->role != RSTX_BCAST_ROLE_FOLLOWER) {
		return -EINVAL;
	}
	/* Every other refusal is a request the device does not execute
	 * while it holds no execution: EARLY_TERMINATION, once, after the
	 * start has unwound what it wrote. */
	/* The attributes are those rstx_bcast_configure() wrote, and an
	 * instance it never configured holds every one of them zero, which
	 * start_body refuses before anything is written. They stay those for
	 * the whole call: the instance reads IDLE until the start schedules
	 * its first cycle, and the application's callbacks reached before
	 * that - the TFC store's read, a refusal's report - see a configure
	 * refused all the same. */
	bcast->start_depth++;
	err = start_body(bcast, core, sched, cb, user_data);
	if (err != 0) {
		notify_refused(bcast);
	}
	bcast->start_depth--;
	return err;
}

int rstx_bcast_configure(struct rstx_bcast *bcast,
			 const struct rstx_bcast_config *config)
{
	if (bcast == NULL || config == NULL) {
		return -EINVAL;
	}
	/* The attributes of a run are those configured before it was
	 * scheduled, so an instance executing the protocol, terminated or
	 * not until it is stopped, takes none, and neither does one a start
	 * is in progress on, from a callback that start makes: its run and
	 * the attributes it holds stay as they were. */
	if (bcast->state != RSTX_BCAST_STATE_IDLE ||
	    bcast->start_depth != 0u) {
		return -EBUSY;
	}
	bcast->conf = *config;
	return 0;
}

void rstx_bcast_stop(struct rstx_bcast *bcast)
{
	if (bcast == NULL) {
		return;
	}
	if (bcast->event_depth > 0u) {
		/* Asked from underneath the slot chain, or from a callback
		 * rstx_bcast_start makes: the application was called back
		 * from a frame that goes on using this instance after the
		 * callback returns, and releasing the CorePackets here would
		 * pull them out from under the frames below. Recorded
		 * instead and performed as the handler unwinds, or as the
		 * start returns where the callback ran inside it, which is
		 * the first moment no frame of this protocol is on the stack
		 * (bcast_core_event, rstx_bcast_start). */
		bcast->stop_pending = true;
		return;
	}
	stop_run(bcast);
}

int rstx_bcast_data_request(struct rstx_bcast *bcast, const uint8_t *payload,
			    uint8_t len)
{
	if (bcast == NULL || payload == NULL || len == 0u ||
	    len > RSTX_CORE_MAX_DATA_LEN_LIMIT) {
		return -EINVAL;
	}
	/* A `Payload` is `BCAST_PAYLOAD_LENGTH` octets, the value
	 * configured when the request is made, in every state of the
	 * instance; one never configured holds a zero length, which no
	 * request has, and so refuses every one. */
	if (len != bcast->conf.payload_len) {
		return -EINVAL;
	}
	/* The latest request replaces whatever an earlier one left. */
	memcpy(bcast->data_req, payload, len);
	bcast->data_req_len = len;
	return 0;
}

enum rstx_bcast_state rstx_bcast_state_get(const struct rstx_bcast *bcast)
{
	return (bcast == NULL) ? RSTX_BCAST_STATE_IDLE : bcast->state;
}

uint32_t rstx_bcast_action_slot_tu_get(const struct rstx_bcast *bcast)
{
	return (bcast == NULL) ? 0u : bcast->cfg.action_slot_tu;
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
