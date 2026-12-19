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
 * A follower scans until a frame it does not decline arrives - one
 * of the configured payload length - adopts its grid via
 * CORE_Tref_Sync and joins the flood; after resync_threshold
 * timeframes without a reception it synchronized from it returns to
 * scanning. Its
 * scan grid STEPS while it scans - one skip-only timeframe of
 * cfg.scan_step_tu ahead of each discovery window - because Core
 * leaves a tail of every discovery window uncovered and a grid
 * advancing by exactly one timeframe would leave that tail at one
 * phase forever (scan_schedule). Every transmission carries the TUC
 * of its own PTA in the Core header, so any reception it does not
 * decline is synchronizable: a follower re-anchors once per timeframe,
 * on its FIRST such reception, recording the slot in first_rx_slot.
 *
 * The chain is callback-driven: slot k+1 is committed from slot k's
 * end event on BOTH outcome paths, so every slot is allocated as an
 * action (or, defensively, a skip) and the remainder skip closes the
 * TU ledger before the next Schedule_Timeframe (which would otherwise
 * end with ERROR_TIMEFRAME_ACTIVE).
 *
 * Pure Core consumer (cooperative context): commands are issued from
 * rstx_bcast_start and from Core event callbacks only; the protocol
 * owns no timers, no threads, and never blocks. Its only wake-up is an
 * event about an action it committed, so a node whose next commit
 * fails has no wake-up left: every command is checked, and one Core
 * does not accept ends the run with an early termination
 * (RSTX_BCAST_STATE_DONE_EARLY, end_early) instead of leaving it
 * quietly deaf.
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
 * Measured at the ceiling slot on both parts, in twelve configurations,
 * that window is at most 285.9 us, and the twelve ticks' 366 us stand
 * 80.3 us above it.
 * Core's draw of a protected beacon's IV seed is not in it: Core draws
 * the seed when the start turns protection on, before the clock read,
 * and only a start whose draw there failed draws at the beacon, inside
 * the window. A term of the start headroom, and a measured one. */
#define RSTX_BCAST_START_WORK_SYS 12u

/** The short address BCAST assigns to no device, which a node that
 * has not written `coreShortAddress` holds: a timesync node is refused
 * on it, and a relay announcing it is refused. */
#define RSTX_BCAST_SHORT_ADDRESS_NONE RSTX_CORE_SHORT_ADDRESS_INITIAL

/** The start headroom's margin over the lead and the work, in system
 * ticks: what the measurement cannot hold fixed - an interrupt taken
 * inside the window, the same code timed differently in another
 * image. */
#define RSTX_BCAST_START_MARGIN_SYS 3u

/**
 * @brief A statement of the diagnostics, compiled only where
 *        CONFIG_READYSTX_BCAST_DIAG builds them.
 *
 * The per-timeframe record and the counters are diagnostics: a bench
 * image builds them for the console readers, and an image without them
 * runs every other rule of the protocol as one with them, issuing the
 * same Core commands: no command is issued for a counter alone.
 */
#if defined(CONFIG_READYSTX_BCAST_DIAG)
#define BCAST_DIAG(...) __VA_ARGS__
#else
#define BCAST_DIAG(...)
#endif

/** first_rx_slot value while no reception has arrived in the
 * current timeframe (mirrors the bcast.h field documentation). */
#define RSTX_BCAST_NO_RX_SLOT 0xffu

/** One, in the parts per billion a clock accuracy is given in. */
#define RSTX_BCAST_PPB_ONE 1000000000ull

/** The timeframes a discovery cycle opens: its step and its window. */
#define RSTX_BCAST_DISCOVERY_CYCLE_TIMEFRAMES 2u

/** The discovery windows the drift a discovery step clears is counted
 * over, beside the step between them: the window that missed and the
 * next. */
#define RSTX_BCAST_DISCOVERY_DRIFT_WINDOWS 2u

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
#ifndef CONFIG_READYSTX_CORE_RX_GUARD_TICKS
/** Default `rx_guard_ticks` outside a Kconfig build. */
#define CONFIG_READYSTX_CORE_RX_GUARD_TICKS 800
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
 * The map Core is hopping over, read the way `coreTimeframeCounter` is
 * (core_timeframe_counter) and for the same reason.
 *
 * @param bcast The protocol instance.
 * @return The map Core answered.
 */
static uint64_t core_channel_map(struct rstx_bcast *bcast)
{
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
 * carrying that reception. The second fails where NONE of the
 * timeframe's actions reached the radio: a RAL that refuses every arm
 * has Core conclude them inside the commands that scheduled them, so the
 * last one ends at the instant the timeframe was opened, with the
 * remainder of the timeframe before it still ahead, and the write is
 * refused there. A request Core refuses at its intake reaches no write:
 * it ends the run (flood_refuse).
 *
 * The outcome IS checked, then, and that departure is where a refusal
 * is reachable: a map write that did not land leaves the node hopping
 * where the network is not, which is silence. A start takes it as a
 * refused start, and a running node as any command Core does not
 * accept: it ends the run early (end_early).
 *
 * Returns 0 when the map Core will hop over is the one asked for.
 *
 * @param bcast The protocol instance.
 * @param map The channel map to hold.
 * @return 0 where Core holds `map`, or the status of Core's refused
 *         Set.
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
 * keep right. Through Core's `coreTimeframeCounter`, whose Get Core
 * answers before the call returns.
 *
 * @param bcast The protocol instance.
 * @return The counter Core answered.
 */
static uint64_t core_timeframe_counter(struct rstx_bcast *bcast)
{
	(void)rstx_core_config_get(bcast->core,
				   RSTX_CORE_ATTR_TIMEFRAME_COUNTER);
	return bcast->tfc_seen;
}

/**
 * @brief Read `coreTimeframeCounter` after a synchronization Core accepted.
 *
 * Read right after Core accepts the `CORE_Tref_Sync_Command` a
 * reception was offered to, before anything else is scheduled: the
 * reception's timeframe is then the one Core scheduled last, so the
 * counter reads one past the TFC of the frame the node synchronized
 * from, modulo 2^32, the synchronization having set it, or, where the
 * frame carries no TFC and the synchronization sets none, one past the
 * TFC the node's own numbering gave that timeframe. A read of 0
 * is the counter past a frame numbered 2^32 - 1, and is answered as
 * 2^32, which cycle_wraps_the_tfc counts as spent on a run that protects
 * its frames and passes on one that protects nothing: no node of a
 * protected run opens a timeframe numbered 2^32 - 1, so 0 is not a
 * counter its own network's numbering leaves there, and a node taking it
 * would open timeframe 0 again under the key.
 *
 * @param bcast The protocol instance.
 * @return The counter Core answered, or 2^32 for a 0.
 */
static uint64_t synced_counter(struct rstx_bcast *bcast)
{
	uint64_t next = core_timeframe_counter(bcast);

	return (next == 0u) ? RSTX_CORE_TFC_LIMIT : next;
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
 * accept leaves the TFC held, and the caller ends the run early on it
 * (end_early).
 *
 * @param bcast The protocol instance.
 * @return 0 where Core accepted the release, or the status of its refusal.
 */
static int release_the_held_tfc(struct rstx_bcast *bcast)
{
	(void)rstx_core_tref_get(bcast->core);
	return rstx_core_tref_set(bcast->core, bcast->tref_seen);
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
	return (uint16_t)addr != RSTX_BCAST_SHORT_ADDRESS_NONE;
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
	/* None: the action duration and the offset are the network's to
	 * supply, and a start refuses a zero action duration. */
	cfg->action_slot_tu = 0u;
	cfg->tx_offset_tu = 0u;
	cfg->scan_slot_tu = RSTX_BCAST_TIMEFRAME_TU_DEFAULT;
	cfg->resync_threshold = RSTX_BCAST_RESYNC_THRESHOLD_DEFAULT;
	cfg->clock_accuracy_ppb = CONFIG_READYSTX_BCAST_CLOCK_ACCURACY_PPB;
	cfg->rx_guard_ticks = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	cfg->nslots = CONFIG_READYSTX_BCAST_NSLOTS;
	cfg->ntx = CONFIG_READYSTX_BCAST_NTX;
	cfg->mode = RSTX_BCAST_ROF_SELECTED ? RSTX_BCAST_ROF
					    : RSTX_BCAST_GLOSSY;
	cfg->payload_len = RSTX_BCAST_PAYLOAD_LEN_DEFAULT;
	cfg->duration_tu = RSTX_BCAST_DURATION_TU_DEFAULT;
}

/*
 * The `Reason` of the termination a state reports: the end of the
 * reserved interval is the normal one where the ASC of the last flood
 * timeframe ran its whole duration, and an early one where that ASC
 * terminated early, the protocol then dictating no further action; the
 * stops this protocol specifies for itself - a command Core does not
 * accept, and a cycle its Core's TFC would number past its last value -
 * are early ones, and so is a request the device does not execute.
 */
enum rstx_bcast_term_reason rstx_bcast_term_reason(enum rstx_bcast_state state)
{
	switch (state) {
	case RSTX_BCAST_STATE_DONE:
		return RSTX_BCAST_TERM_NORMAL;
	case RSTX_BCAST_STATE_REFUSED:
	case RSTX_BCAST_STATE_DONE_EARLY:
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

/**
 * @brief The counters the state callback is handed.
 *
 * @param bcast The protocol instance.
 * @return The instance's counters, `first_rx_slot` brought up to date,
 *         where CONFIG_READYSTX_BCAST_DIAG builds them; NULL otherwise.
 */
static const struct rstx_bcast_stats *diag_stats(struct rstx_bcast *bcast)
{
#if defined(CONFIG_READYSTX_BCAST_DIAG)
	bcast->stats.first_rx_slot = bcast->first_rx_slot;
	return &bcast->stats;
#else
	(void)bcast;
	return NULL;
#endif
}

/**
 * @brief Report the instance's condition to the state callback.
 *
 * Report the instance's condition, and hand over the timeframe it was
 * reached in where that condition is terminal.
 *
 * The close sits HERE rather than at each terminal transition because
 * the transitions are not alike and a rule written per site is one the
 * next site does not inherit: the reserved interval returns out of
 * `frame_open` ahead of the rotation, a refused opening ends after it,
 * and a refused action request never reaches `frame_open` at all.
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
	if (state_is_terminal(bcast->state)) {
		frame_close(bcast);
	}
	if (bcast->cb != NULL) {
		bcast->cb(bcast, bcast->state, diag_stats(bcast),
			  bcast->user_data);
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
	bcast->start_open = false;
	if (bcast->cb != NULL) {
		bcast->cb(bcast, RSTX_BCAST_STATE_REFUSED, diag_stats(bcast),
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
 * three wrappers and nowhere else.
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
	 * against this timeframe already counted. Every caller has measured
	 * the cycle against the interval first, so the charge cannot carry
	 * the tally past it. */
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
	err = rstx_core_schedule_timeframe(bcast->core, duration_tu);
	if (err == 0) {
		/* The skips of a timeframe Core accepted have not been
		 * refused yet. */
		bcast->skip_refused = false;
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

	memcpy(params.aux_sec, bcast->relay_aux_sec, sizeof(params.aux_sec));

	return rstx_core_schedule_tx(bcast->core, duration_tu, packet,
				     &params);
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

	return rstx_core_schedule_rx(bcast->core, duration_tu, packet,
				     discovery, &expect);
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
#if defined(CONFIG_READYSTX_BCAST_DIAG)
	if (slot < RSTX_BCAST_MAX_SLOTS) {
		bcast->frame.outcome[slot] = (uint8_t)outcome;
	}
#else
	(void)bcast;
	(void)slot;
	(void)outcome;
#endif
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
#if !defined(CONFIG_READYSTX_BCAST_DIAG)
	(void)bcast;
#else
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
#endif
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
#if defined(CONFIG_READYSTX_BCAST_DIAG)
	bcast->frame_started = true;
	bcast->frame.state = (uint8_t)bcast->state;
	bcast->frame.nslots = (bcast->state == RSTX_BCAST_STATE_SCANNING) ?
			      1u : bcast->cfg.nslots;
	memset(bcast->frame.outcome, 0, sizeof(bcast->frame.outcome));
#endif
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
 * A skip Core does not accept is requested no further: the caller ends
 * the run early on it (end_early), and the end requests nothing more
 * of the timeframe, so a later call requests nothing either.
 *
 * @param bcast The protocol instance.
 * @param allow_sleep Whether the skip carries the sleep permission.
 * @return 0 where the timeframe is fully allocated, or the status of
 *         Core's refusal of the skip, now or earlier in the timeframe.
 */
static int fill_remainder(struct rstx_bcast *bcast, bool allow_sleep)
{
	int err;

	if (bcast->skip_refused) {
		return -EAGAIN;
	}
	if (bcast->tf_remaining_tu == 0u) {
		return 0;
	}
	err = rstx_core_schedule_skip(bcast->core, bcast->tf_remaining_tu,
				      allow_sleep);
	if (err != 0) {
		bcast->skip_refused = true;
		return err;
	}
	bcast->tf_remaining_tu = 0u;
	return 0;
}

/**
 * @brief End the run in a terminal state, the current timeframe closed.
 *
 * The protocol requests nothing further of the run: one skip, without
 * the sleep permission, allocates what the current timeframe still
 * lacks, where no skip of that timeframe was refused, and the terminal
 * state is reported. Whether Core accepts the skip is Core's: a refused
 * one is requested no further and the state is reported all the same.
 *
 * @param bcast The protocol instance.
 * @param state The terminal state.
 */
static void end_run(struct rstx_bcast *bcast, enum rstx_bcast_state state)
{
	/* Only the refusals end a run here; the interval's end after an
	 * ASC that terminated early is reported by done_state's callers. */
	bcast->refused_end = (state == RSTX_BCAST_STATE_DONE_EARLY);
	(void)fill_remainder(bcast, false);
	bcast->state = state;
	notify(bcast);
}

/**
 * @brief End the run early where Core does not accept a command of it.
 *
 * A command of the run Core does not accept - the opening of a cycle,
 * an action request, a skip, a `coreChannelMap` write or the release of
 * the held TFC - ends the run: the protocol dictates no
 * further action after it, so it terminates early, with
 * `EARLY_TERMINATION`, as RSTX_BCAST_STATE_DONE_EARLY. Nothing is
 * retried: a node whose next commit fails has no wake-up left, so a
 * refusal it rode out would be a run that goes quietly deaf, and the
 * application restarts a run that ended.
 *
 * @param bcast The protocol instance.
 */
static void end_early(struct rstx_bcast *bcast)
{
	end_run(bcast, RSTX_BCAST_STATE_DONE_EARLY);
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
 * scanning forever with every request accepted, which no refusal ends
 * and a drift-free simulator never walks out of.
 *
 * So the follower steps its own grid: one skip-only timeframe of
 * cfg.scan_step_tu opens ahead of each discovery window, and the TREF
 * advance of the window's own Schedule_Timeframe carries the step. The
 * step is longer than that stretch and no longer than timeframe minus
 * the stretch (the step the start derives - see bcast.h), which is what
 * makes one step land any blind phase inside the next window rather
 * than past it: from any starting phase a follower joins within two
 * windows, on a network that uses one carrier for every action of a
 * timeframe. A window is one receive action and listens on one
 * channel, so where the map holds several members the bound is not a
 * bound - what meets a scanning node there is its window covering a
 * whole timeframe rather than one slot.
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

	err = commit_timeframe(bcast, bcast->cfg.scan_step_tu, tfc);
	if (err != 0) {
		return err;
	}
	tfc = (tfc + 1u) & (RSTX_CORE_TFC_LIMIT - 1u);
	/* Ledger before the skip that closes it, as below. No sleep
	 * permission: the step is the interval the two-window join bound
	 * is measured in, and a node that has not joined has no reception
	 * whose absence would tell it that its phase moved by anything
	 * other than one step. A refused skip is a refused opening. */
	bcast->tf_remaining_tu = bcast->cfg.scan_step_tu;
	err = fill_remainder(bcast, false);
	if (err != 0) {
		return err;
	}

	err = commit_timeframe(bcast, bcast->cfg.scan_slot_tu, tfc);
	if (err != 0) {
		return err;
	}
	/* Ledger before the command and rolled back on rejection, like the
	 * flood's (see flood_schedule_frame): the scan RX allocates the
	 * whole timeframe, and a nested handler must see that. A Core intake
	 * rejection emits no END event but leaves the timeframe open and
	 * EMPTY, which the end of the run closes (end_early). */
	bcast->tf_remaining_tu = 0u;
	/* A scanning node uses one channel and says so, which is what stops
	 * Core hopping it. By this point the map is already the parked
	 * one - a node that left the flood parked it as it left (see
	 * flood_finish_frame) and a node that never joined has been parked
	 * since it started - so this asks rather than writes, and carries
	 * on only if the answer is right. Where it is not, the write issued
	 * here meets the step's skip standing ahead, and the cycle is a
	 * refused opening. */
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
	return 0;
}

/*
 * Open the node's next timeframe - a scan window while unsynced, a
 * flood frame while on the grid. A node's only wake-up is the Core end
 * event of an action it committed itself, so leaving an event handler
 * with an empty schedule is terminal; this protocol does it only where
 * it reports a termination.
 *
 * Two failure shapes arrive here and they behave differently:
 *   - a CORE intake rejection returns its status from the command and
 *     emits no end event, so nothing would continue the chain: the run
 *     ends early (end_early).
 *   - a RAL intake rejection is ACCEPTED by Core, which then concludes
 *     the action with ERROR_RX_FAILED / ERROR_TX_FAILED from inside the
 *     command. That end event re-enters the chain through the normal
 *     path, so this call returns success and the chain goes on. The
 *     spec closes the RX end status set (SUCCESS,
 *     ERROR_DETECTION_TIMEOUT, ERROR_RX_FAILED, CANCELLED), so the
 *     protocol cannot tell that outcome from a corrupted frame and does
 *     not end on the status.
 */
/**
 * @brief How much of the reserved interval the next cycle opens.
 *
 * How much of the reserved interval the next cycle of this state opens.
 * A flood cycle is one timeframe; a scanning cycle is two - the
 * skip-only step and the discovery window - and both are the protocol's
 * own reserved time.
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
	return (uint64_t)bcast->cfg.scan_step_tu + bcast->cfg.scan_slot_tu;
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
 * cycle its step and its window.
 *
 * @param scanning Whether the cycle is a discovery cycle.
 * @return 1 or 2.
 */
static uint64_t cycle_timeframes(bool scanning)
{
	return scanning ? RSTX_BCAST_DISCOVERY_CYCLE_TIMEFRAMES : 1u;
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
 * wraps the counter as Core does and runs on. The counter is at most
 * 2^32, the one after a frame's TFC included.
 *
 * @param bcast The protocol instance.
 * @param counter The TFC of the timeframe the cycle opens first.
 * @param scanning Whether the cycle is a discovery cycle.
 * @return True where it would.
 */
static bool cycle_wraps_the_tfc(const struct rstx_bcast *bcast,
				uint64_t counter, bool scanning)
{
	if (!bcast->cfg.protect) {
		return false;
	}
	return counter + cycle_timeframes(scanning) >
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
 * wherever the sum wraps. Neither term bounds the other, a configured
 * step being taken as configured, so the slot is subtracted first and
 * the step only from what is left.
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
 * @brief Open the next cycle, or end the run where it cannot be opened.
 *
 * @param bcast The protocol instance.
 */
static void frame_open_once(struct rstx_bcast *bcast)
{
	uint64_t tfc;
	int err;

	/* The reserved interval, checked before anything is opened: a
	 * protocol that declares one must terminate WITHIN it, so the
	 * test is whether the timeframe about to be opened would run
	 * past the bound rather than whether the bound has been passed.
	 * A scanning cycle opens two Core timeframes - the step and the
	 * discovery window - and both are the protocol's time.
	 *
	 * Stopping here leaves the Core schedule empty on purpose, and
	 * reported. The timeframe that just ended was closed by its
	 * remainder skip before this runs, so the Core instance is left
	 * fully allocated, schedulable as RSTX_BCAST_STATE_DONE states. */
	if (!cycle_fits(bcast)) {
		bcast->state = done_state(bcast);
		notify(bcast);
		return;
	}

	frame_rotate(bcast);

	/* No node whose run protects its frames opens a cycle that would
	 * number a timeframe 2^32 - 1 or past it (cycle_wraps_the_tfc), and
	 * a follower whose synchronization left its counter no room for one
	 * (tfc_frame_spent) opens nothing either: an early stop, after the
	 * interval's end. */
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
	} else {
		err = (bcast->state == RSTX_BCAST_STATE_SCANNING) ?
		      scan_schedule(bcast, tfc) :
		      flood_schedule_frame(bcast, tfc);
		/* An opening Core refuses - the timeframe, a discovery
		 * window, the skip of its step or the map write ahead of its
		 * window, `ERROR_START_PASSED` included - ends the run early,
		 * and a timesync node whose TFC store did not keep the
		 * timeframe's TFC ends at the counter's end instead. */
		if (err != 0) {
			end_run(bcast, bcast->tfc_frame_spent ?
				RSTX_BCAST_STATE_TFC_SPENT :
				RSTX_BCAST_STATE_DONE_EARLY);
		}
	}
}

/**
 * @brief Open the next cycle, and report the transition that asked for it.
 *
 * The transition that asked for a cycle is reported here, once that
 * cycle is open: a node that locks is SYNCED, one that loses its lock
 * is SCANNING, and an opening that ended the instance has reported
 * that instead, which is the last report it makes.
 *
 * @param bcast The protocol instance.
 */
static void frame_open(struct rstx_bcast *bcast)
{
	frame_open_once(bcast);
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
	uint64_t next;

	/* The same rule the flood site applies. A payload of any other
	 * length than this protocol's is not one of its frames: one network
	 * runs one configuration, and reading a counter or a clock out of a
	 * frame of another length is taking them from a frame nothing of
	 * this network put on air. It is declined here rather than joined.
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
	if (pkt->data_len != frame_len(bcast)) {
		BCAST_DIAG(bcast->stats.stale_syncs++);
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_STALE);
		frame_open(bcast);
		return;
	}
	/* Refine TREF from this reception before the next timeframe is
	 * scheduled: the concluded RX handle stays valid via the
	 * retention ring and the scan timeframe is fully allocated at
	 * this point. What a scanning node cannot do is join on a sync
	 * Core refused for one of its other rules: it would believe it
	 * was on a grid it never adopted, so it stays scanning and is met
	 * by the flood again: a declined reception, where a refused
	 * channel map below ends the run. */
	if (rstx_core_tref_sync(bcast->core, bcast->rx_handle) != 0) {
		/* The window was marked SCAN_SYNC before the sync was
		 * attempted, because that is the only instant at which the
		 * frame is in hand. It did not become a join, so the record
		 * says which it was: a reader counting joins out of a stored
		 * record must not count a window whose sync Core refused. */
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		BCAST_DIAG(bcast->stats.stale_syncs++);
		frame_open(bcast);
		return;
	}
	/* That sync is also what put this node into the sequence: from
	 * the same frame it adopts its TREF and, where the frame carries
	 * one, the network's timeframe counter, a frame carrying none
	 * leaving the numbering of its timeframes as it was. So the full
	 * map goes back now - after the sync, so a node whose sync Core
	 * refused never holds a map its scan cycle could not park again,
	 * and before the first flood slot is committed, which is where
	 * the Configuration Service admits a write.
	 *
	 * Before it, the counter after the synchronization is read: on a
	 * run that protects its frames, where the flood timeframe the join
	 * would open next leaves no room on the counter, the node does not
	 * join, restores no map and terminates at the next opening
	 * (frame_open_once). */
	next = synced_counter(bcast);
	if (cycle_wraps_the_tfc(bcast, next, false)) {
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		BCAST_DIAG(bcast->stats.stale_syncs++);
		bcast->tfc_frame_spent = true;
		frame_open(bcast);
		return;
	}
	if (map_apply(bcast, bcast->cfg.channel_map) != 0) {
		/* The node would join a network it cannot follow, so it does
		 * not join, and a write Core does not accept ends the run
		 * early. The window is no join, so the record says it was
		 * refused. */
		frame_mark(bcast, 0u, RSTX_BCAST_SLOT_SCAN_REFUSED);
		BCAST_DIAG(bcast->stats.stale_syncs++);
		end_early(bcast);
		return;
	}
	/* Recorded only once the join has taken - the sync and the restore
	 * both accepted - for the reason the flood site gives: a node Core
	 * refused either leaves where it was, and a statistic counting the
	 * reception would report a join that did not happen. The counter
	 * reported is the TFC of the frame joined on, or the node's own
	 * where the frame carries none, one below the counter read after the
	 * synchronization. */
	BCAST_DIAG(bcast->stats.last_counter =
		   (next - 1u) & (RSTX_CORE_TFC_LIMIT - 1u));
	BCAST_DIAG(bcast->stats.beacons_rx++);
	BCAST_DIAG(bcast->stats.rx_missed = 0u);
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
 * @brief End the ASC, and the run, at a refused action request.
 *
 * Core refused the action request of index `index` at its own intake.
 * The ASC requests nothing more and terminates early: one skip, without
 * the sleep permission, allocates the refused slot, every later slot of
 * the ASC and the rest of the timeframe after them (end_run), and the
 * protocol, which dictates no further action after a refusal,
 * terminates early. The slots after the refused one are not requested,
 * so the frame record leaves them IDLE.
 *
 * @param bcast The protocol instance.
 * @param index The index of the refused request.
 */
static void flood_refuse(struct rstx_bcast *bcast, uint8_t index)
{
	frame_mark(bcast, index, RSTX_BCAST_SLOT_REFUSED);
	end_early(bcast);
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
	/* Per-frame state: in flood mode tx_pending counts the TX budget
	 * consumed in the current timeframe (the legacy beacon-pipeline
	 * meaning does not apply -- the flood never commits two beacons
	 * at once). */
	bcast->tx_pending = 0u;
	/* A follower starts every frame without the payload and earns it
	 * by receiving; the timesync node starts every frame WITH it,
	 * since the payload is its own beacon. */
	bcast->has_payload = false;
	bcast->first_rx_slot = RSTX_BCAST_NO_RX_SLOT;

	bcast->tf_remaining_tu -= bcast->cfg.action_slot_tu;
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		struct rstx_core_packet *pkt = bcast->packet;

		/* The beacon carries the TFC the timeframe takes, which the
		 * opening read: the counter it reports once sent, so no
		 * command is issued for the counter alone. */
		BCAST_DIAG(bcast->beacon_tfc = tfc);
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
		 * the refusal ends the ASC at its first index and the run
		 * with it (flood_refuse). A rejected request spends no
		 * budget. A refused action request, not a refused opening:
		 * the opening returns 0. */
		bcast->tf_remaining_tu += bcast->cfg.action_slot_tu;
		flood_refuse(bcast, 0u);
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
	/* The run never passes the threshold: the timeframe that reaches
	 * it returns the node to discovery or ends the run. */
	bcast->misses++;
	BCAST_DIAG(bcast->stats.rx_missed++);
	BCAST_DIAG(bcast->stats.rx_missed_total++);
}

/**
 * @brief Allocate the rest of a flood timeframe whose slots have concluded.
 *
 * The one skip this protocol grants the sleep permission on.
 *
 * @param bcast The protocol instance.
 * @return 0, or the status of Core's refusal of the skip.
 */
static int flood_close_remainder(struct rstx_bcast *bcast)
{
	return fill_remainder(bcast, true);
}

/**
 * @brief End the protocol at the close of a flood timeframe.
 *
 * The rest of the timeframe is allocated before the end is reported,
 * so a timeframe the node stops in is one after which Core accepts the
 * next start's. Where Core refuses that skip the end is reported as it
 * otherwise is, and the skip is requested no further.
 *
 * @param bcast The protocol instance.
 * @param state The terminal state the node ends in.
 */
static void flood_finish_ends(struct rstx_bcast *bcast,
			      enum rstx_bcast_state state)
{
	(void)flood_close_remainder(bcast);
	bcast->state = state;
	notify(bcast);
}

/**
 * @brief Close a flood timeframe whose every slot has concluded and open the
 *        next.
 *
 * Every flood slot of the frame has concluded: account a frame without
 * a single reception as one miss (follower), close the TU ledger with
 * the remainder skip, and open the next frame. Runs before the next
 * Schedule_Timeframe on every outcome path, so the timeframe is always
 * fully allocated (ERROR_TIMEFRAME_ACTIVE otherwise).
 *
 * This is the one skip this protocol grants the sleep permission on:
 * the timeframe's actions have all concluded, nothing else is placed
 * inside the remainder, and the next timeframe's first action is
 * committed before the interval opens - except where the protocol
 * stops here instead, which it reports rather than scheduling anything
 * at all.
 *
 * @param bcast The protocol instance.
 */
static void flood_finish_frame(struct rstx_bcast *bcast)
{
	bool missed = bcast->sched.role == RSTX_BCAST_ROLE_FOLLOWER &&
		      bcast->first_rx_slot == RSTX_BCAST_NO_RX_SLOT;
	bool to_scanning = missed &&
			   bcast->misses + 1u >= bcast->cfg.resync_threshold;

	if (missed) {
		count_miss(bcast);
	}
	/*
	 * The map the cycle after this one hops over, written HERE and not
	 * where that cycle is opened. Unless NONE of this timeframe's
	 * actions reached the radio, this is the one instant of it at which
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
	 * and the write is refused, which ends the run early.
	 */
	if (to_scanning && map_apply(bcast, map_park(bcast)) != 0) {
		end_early(bcast);
		return;
	}

	/*
	 * The ends this timeframe's close can bring, in the order every
	 * opening takes them (frame_open_once): the reserved interval's
	 * first, measured against the cycle the node opens next - a
	 * discovery cycle where it would return to discovery - then, where
	 * it would return, the counter that cycle would number past
	 * 2^32 - 1. A node whose miss run would return it to discovery and
	 * which terminates here instead has parked as a return does and
	 * issues no CORE_Tref_Set_Command: the release below is the
	 * return's, and it does not return.
	 */
	if (!cycle_fits_as(bcast, to_scanning)) {
		flood_finish_ends(bcast, done_state(bcast));
		return;
	}
	if (to_scanning) {
		if (cycle_wraps_the_tfc(bcast, core_timeframe_counter(bcast),
					true)) {
			flood_finish_ends(bcast, RSTX_BCAST_STATE_TFC_SPENT);
			return;
		}
		/* Off the grid, the node's Core is released from the TFC it
		 * holds, so a scanning node synchronizes from whatever it is
		 * offered, which is how a network whose originator restarted
		 * is rejoined. Released before the rest of the timeframe is
		 * allocated: no slot of the run stands, so the Set moves none,
		 * and the remainder's skip has not yet let Core put the radio
		 * to sleep, so the Set's radio time is captured at the command
		 * rather than after the remainder. A release Core does not
		 * accept ends the run early. */
		if (release_the_held_tfc(bcast) != 0) {
			end_early(bcast);
			return;
		}
		bcast->misses = 0u;
		BCAST_DIAG(bcast->stats.resyncs++);
		bcast->state = RSTX_BCAST_STATE_SCANNING;
		bcast->announce = true;
	}
	/* A remainder Core does not accept ends the run early. */
	if (flood_close_remainder(bcast) != 0) {
		bcast->announce = false;
		end_early(bcast);
		return;
	}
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
 * emits no end event to drive the chain, so it ends the ASC and the run
 * (flood_refuse).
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
		 * chain for this slot, and the ASC ends at it, and the run
		 * with it (flood_refuse). */
		bcast->tf_remaining_tu += slot_tu;
		flood_refuse(bcast, next);
		return;
	}
	/* The flood's actions end here, at its last index or before it: a
	 * spent budget with actions left terminates the ASC early. */
	bcast->asc_early = next < bcast->cfg.nslots;
	flood_finish_frame(bcast);
}

/**
 * @brief Handle the end of a flood transmission.
 *
 * A flood TX concluded: slot 0 is the TS beacon, slots >= 1 are
 * relays, the TS's own included. The budget was consumed at commit
 * time; `beacons_tx` and `relays_tx` record on-air successes, and
 * `tx_failed` every other status, beacon or relay.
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
			BCAST_DIAG(bcast->stats.beacons_tx++);
			/* Taken as the beacon is sent rather than at its
			 * commit, so a reader of the statistics sees no
			 * counter of a beacon not yet aired. */
			BCAST_DIAG(bcast->stats.last_counter = bcast->beacon_tfc);
			notify(bcast);
		} else {
			BCAST_DIAG(bcast->stats.relays_tx++);
		}
	} else {
		BCAST_DIAG(bcast->stats.tx_failed++);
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
 * through the callback, its slot recorded in first_rx_slot.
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
	bool first = bcast->first_rx_slot == RSTX_BCAST_NO_RX_SLOT;
	uint64_t next;
	/* A reception this node will not take the network's position
	 * from, whatever this node's role: a payload of any other length
	 * than this protocol's, held exact as the scan site holds it,
	 * though only a shorter payload reaches here past Core's
	 * `max_data_len` bound. Nothing about the counter declines a
	 * reception before it is synchronized from: which frame a node may
	 * synchronize from is its Core's. */
	bool stale = ok && pkt->data_len != frame_len(bcast);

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
		BCAST_DIAG(bcast->stats.flood_rx++);
		if (stale) {
			/* Heard, and unusable: a frame whose payload is
			 * shorter than this protocol's is not this
			 * protocol's. The timeframe is
			 * left counting as a miss - first_rx_slot stays
			 * unset and the miss run is not cleared - because a
			 * node that can hear frames and not use them is as
			 * far off the grid as one that hears nothing, and
			 * the miss run is what carries it back to scanning.
			 * Nothing is relayed either: this node is not on any
			 * sequence this frame belongs to. */
			BCAST_DIAG(bcast->stats.stale_syncs++);
			flood_on_slot_end(bcast, false, NULL,
					  RSTX_CORE_ADDR_MODE_NONE, 0u, NULL);
			return;
		}
		if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
			BCAST_DIAG(bcast->stats.echoes_rx++);
			/* The network's synchronization source takes no time
			 * reference from an echo. */
			if (bcast->first_rx_slot ==
			    RSTX_BCAST_NO_RX_SLOT) {
				bcast->first_rx_slot = flood_slot(bcast);
			}
		} else if (bcast->first_rx_slot ==
			   RSTX_BCAST_NO_RX_SLOT) {
			/* Re-anchor before the relay is committed, so every
			 * follower relaying this payload derives the same
			 * PTA (the concurrent-transmission property). A
			 * refusal here is not a miss to be absorbed: the
			 * grid this node would relay on is not the one the
			 * frame came from, so the reception is spent the
			 * same way a frame of another length is. */
			if (rstx_core_tref_sync(bcast->core,
						bcast->rx_handle) != 0) {
				BCAST_DIAG(bcast->stats.stale_syncs++);
				frame_mark(bcast, flood_slot(bcast),
					   RSTX_BCAST_SLOT_RX_STALE);
				flood_on_slot_end(bcast, false, NULL,
						  RSTX_CORE_ADDR_MODE_NONE,
						  0u, NULL);
				return;
			}
			/* The counter after the synchronization, read before
			 * the relay is committed, and the TFC of the reception
			 * reported: on a run that protects its frames, where
			 * the next flood timeframe would leave no room on the
			 * counter, the node relays nothing and terminates at
			 * the opening after the timeframe (frame_open_once). */
			next = synced_counter(bcast);
			BCAST_DIAG(bcast->stats.last_counter =
				   (next - 1u) & (RSTX_CORE_TFC_LIMIT - 1u));
			if (cycle_wraps_the_tfc(bcast, next, false)) {
				/* The time reference is derived from this
				 * reception all the same, so it is the
				 * timeframe's first: a later reception of the
				 * timeframe derives nothing and is taken and
				 * relayed as any later one is, under the TFC
				 * of this timeframe. */
				bcast->tfc_frame_spent = true;
				bcast->first_rx_slot = flood_slot(bcast);
				BCAST_DIAG(bcast->stats.stale_syncs++);
				frame_mark(bcast, flood_slot(bcast),
					   RSTX_BCAST_SLOT_RX_STALE);
				flood_on_slot_end(bcast, false, NULL,
						  RSTX_CORE_ADDR_MODE_NONE,
						  0u, NULL);
				return;
			}
			bcast->first_rx_slot = flood_slot(bcast);
			BCAST_DIAG(bcast->stats.beacons_rx++);
			BCAST_DIAG(bcast->stats.rx_missed = 0u);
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
 * and the key stay as Core holds them, and the instance records the
 * write as owed, which its next stop and its next start on that Core
 * make again (unprotect_owed_write): no event reaches a stopped
 * protocol when its run's last timeframe ends, so its next request is
 * the first instant it has at which Core can take the write.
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
		bcast->unprotect_owed =
			rstx_core_config_set(core,
					     RSTX_CORE_ATTR_SECURITY_ENABLED,
					     0u) != 0;
		bcast->owed_epoch = rstx_core_security_epoch(core);
	}
	bcast->key_written = false;
	/* The run's last timeframe, closed by a skip over what its slots
	 * left: a protocol that stops requesting actions before a
	 * timeframe's end allocates the rest of it, and a timeframe left
	 * partly allocated is one after which Core accepts no further
	 * timeframe, which would refuse the next start on this Core.
	 * Without the sleep permission, since no action follows it to wake
	 * the radio for. Where Core refuses it, a stop and a start the
	 * device does not execute complete as they otherwise do. */
	(void)fill_remainder(bcast, false);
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
 * @brief Whether the protection an owed FALSE write is for is still the
 *        protection the instance's run left on.
 *
 * The debt is owed to the protection the run turned on, and to nothing
 * else: where any writer has written `coreSecurityEnabled` or
 * `coreSecurityKey` since - the application turning protection off, or
 * on again for a use of its own, or initialising Core again - the
 * protection on Core is no longer the run's, and the debt is dropped
 * unwritten. Core's protection epoch is the observable: it moves at
 * every such write Core accepts and at an initialisation, and at
 * nothing else, so an epoch still the one the refused write left says
 * nobody has written protection since. A refused write of the debt
 * itself moves nothing.
 *
 * @param bcast The protocol instance, which owes a write.
 * @return True where the debt still stands.
 */
static bool owed_protection_stands(const struct rstx_bcast *bcast)
{
	return rstx_core_security_epoch(bcast->core) == bcast->owed_epoch;
}

/**
 * @brief Write the FALSE `coreSecurityEnabled` an earlier stop or refused
 *        start of the instance owed Core, where it owes one.
 *
 * Where Core refused the FALSE write of a stop or of a refused start
 * (bcast_detach) - a slot of the run standing ahead of it - protection
 * and the key stay on the Core the instance last ran on, and no event
 * reaches the stopped protocol when that slot ends. So the instance
 * writes FALSE again at its next request: a stop of an instance that
 * holds no execution makes the write and nothing else, and a start
 * makes it right after the skip over what an earlier run's last
 * timeframe lacks, before its TFC read and its writes to Core
 * (start_body). Neither makes it where the protection on Core is no
 * longer the run's (owed_protection_stands), and the debt is then
 * dropped unwritten. A write Core takes removes the key and clears the
 * debt; one Core refuses again, the run's last timeframe still
 * standing, leaves it owed for the request after.
 *
 * The write's end event reaches no sink: the instance holds no execution
 * whose handler could take it, and the layer above issued no command it
 * answers, so the sink in place is set aside for the write as
 * bcast_detach sets it aside for the commands it issues.
 *
 * @param bcast The protocol instance.
 */
static void unprotect_owed_write(struct rstx_bcast *bcast)
{
	struct rstx_core *core = bcast->core;
	rstx_core_event_cb_t cb;
	void *user_data;

	if (!bcast->unprotect_owed || core == NULL) {
		return;
	}
	if (!owed_protection_stands(bcast)) {
		bcast->unprotect_owed = false;
		return;
	}
	cb = core->event_cb;
	user_data = core->user_data;
	core->event_cb = NULL;
	core->user_data = NULL;
	if (rstx_core_config_set(core, RSTX_CORE_ATTR_SECURITY_ENABLED,
				 0u) == 0) {
		bcast->unprotect_owed = false;
	}
	core->event_cb = cb;
	core->user_data = user_data;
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
	} else {
		unprotect_owed_write(bcast);
	}
	/* Reached whether or not there was anything to give back - a start
	 * that failed has already unwound itself, and a second stop is not
	 * an error - because what this call promises the caller is the
	 * state, not the bookkeeping. The counters stay readable. */
	bcast->state = RSTX_BCAST_STATE_IDLE;
}


/**
 * @brief Note that an action lifecycle closed.
 *
 * An action lifecycle closed: nothing is outstanding for
 * rstx_bcast_stop() to cancel.
 *
 * @param bcast The protocol instance.
 */
static void note_action_end(struct rstx_bcast *bcast)
{
	bcast->open_handle = RSTX_CORE_HANDLE_INVALID;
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
		/* Both roles transmit in the flood; a scanning node never
		 * does. */
		if (on_grid(bcast)) {
			flood_on_tx_end(bcast,
					event->schedule_tx_end.command_status);
		}
		break;
	case RSTX_CORE_EVT_SCHEDULE_RX_END:
		note_action_end(bcast);
		/* On the grid every slot is the flood's; off it, the only
		 * RX a node has is its scan. */
		if (on_grid(bcast)) {
			flood_on_rx_end(bcast, event);
		} else {
			scan_on_rx_end(bcast, event);
		}
		break;
	case RSTX_CORE_EVT_TREF_GET_END:
		/* The answer to the TREF read this protocol makes
		 * (release_the_held_tfc). */
		bcast->tref_seen = event->tref_get_end.tref;
		break;
	case RSTX_CORE_EVT_CONFIG_GET_END:
		/* The answer to this protocol's own read, and no other:
		 * the check says which rather than assuming that a read in
		 * flight is the one it wanted. */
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
	rstx_core_conf_value_t got;	/**< What Core answered the attribute start_get() reads. */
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
		caps->got = event->config_get_end.value;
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
 * One Core configuration attribute, whose Get Core answers into the
 * start's capture sink before the call returns.
 *
 * @param core The Core instance.
 * @param caps The start's capture of Core's answers.
 * @param attribute The attribute to read.
 * @return The value Core answered.
 */
static rstx_core_conf_value_t start_get(struct rstx_core *core,
					struct bcast_start_caps *caps,
					enum rstx_core_conf_attr attribute)
{
	(void)rstx_core_config_get(core, attribute);
	return caps->got;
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
 * @brief Whether a discovery step fails to clear the gap and the drift over
 *        two discovery windows and the step.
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
 * @brief Derive the discovery step a start is configured to derive.
 *
 * The least whole TU above the stretch and the drift (scan_step_short),
 * with no other bound: where that step lies
 * outside the range the join bound rests on, it runs and voids the bound,
 * as a configured step does. A step's shortfall does not grow as the step
 * does, since the drift grows by less than a TU per TU while the bound is
 * below one in one, so the least one is found by halving the field's
 * range. Where no step of the field's width clears them - a bound of one
 * in one or more, or a stretch past the field - the step is the field's
 * largest, which no interval holds a first cycle of, and the start is
 * refused for that (first_cycle_fits).
 *
 * @param bcast The protocol instance, its `scan_step_tu` set.
 * @param blind The stretch of a timeframe the window leaves uncovered.
 * @param window The window's span, in radio ticks.
 * @param tu_size Radio ticks per TU.
 */
static void derive_scan_step(struct rstx_bcast *bcast, uint64_t blind,
			     uint64_t window, uint32_t tu_size)
{
	uint64_t lo = blind / tu_size + 1u;
	uint64_t hi = UINT32_MAX;

	if (lo > hi) {
		bcast->cfg.scan_step_tu = UINT32_MAX;
		return;
	}
	bcast->cfg.scan_step_tu = (uint32_t)hi;
	if (scan_step_short(bcast, blind, window, tu_size)) {
		return;
	}
	while (lo < hi) {
		uint64_t mid = lo + (hi - lo) / 2u; /* bare: round 2u */

		bcast->cfg.scan_step_tu = (uint32_t)mid;
		if (scan_step_short(bcast, blind, window, tu_size)) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	bcast->cfg.scan_step_tu = (uint32_t)lo;
}

/**
 * @brief How far ahead of its expected PTA a frame may arrive at a follower.
 *
 * How far ahead of its expected PTA a frame of the network may arrive at
 * a follower still on the time reference it last derived, in radio ticks
 * rounded up: the clock deviation `BCAST_CLOCK_ACCURACY` allows, in parts
 * per billion, over the longest interval a follower runs on that
 * reference before Synchronization returns it to discovery -
 * `resync_threshold` timeframes and the flood's actions. The guard the
 * start writes carries this much room past the network's own
 * (start_guard), so every Core listens across that deviation while the
 * follower holds its lock.
 *
 * The accuracy is the BCAST section's network-wide attribute, the
 * configuration's `clock_accuracy_ppb`, one value on every node of the
 * network, and not the bound Core charges this node's own receptions
 * with: a figure each device took from its own clock would give two
 * devices of one network different guards. The room is formed
 * without an intermediate product past the type's width, so a room the
 * type carries is the one returned whatever the interval times the bound
 * comes to; a room, or an interval in ticks, the type cannot carry
 * saturates, and the guard it asks for is then one Core's Set refuses.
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
 * @brief The `coreRxGuard` the start writes, in radio ticks.
 *
 * The `coreRxGuard` the start writes: the network's `BCAST_RX_GUARD`, the
 * configuration's `rx_guard_ticks`, increased by the drift room of the
 * configuration as it stands (start_drift_room), so a follower's Core
 * listens across the deviation the run admits under its guard rule,
 * whatever drift term it charges its own receptions with. A sum the type
 * cannot carry saturates, and Core's Set refuses it.
 *
 * @param bcast The protocol instance.
 * @param tu_size `coreTuSize`, in radio ticks per TU.
 * @return The guard in radio ticks, saturated where the sum does not fit.
 */
static uint64_t start_guard(const struct rstx_bcast *bcast, uint32_t tu_size)
{
	return start_sum(bcast->cfg.rx_guard_ticks,
			 start_drift_room(bcast, tu_size));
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
	struct bcast_start_caps caps = { 0 };
	rstx_system_instant_t headroom;
	rstx_core_conf_value_t guard_held;
	uint64_t guard;
	rstx_core_conf_value_t tfc;
	uint32_t tu_size;
	int err;

	/* Cleared but for the record callback, the configured attributes
	 * and the latest request: the callback, which an observer may have
	 * registered before the start so that the records the start's own
	 * chain closes reach it, and the attributes, which
	 * PROTOCOL-MGMT-SET.request writes before scheduling and which
	 * every later start of the instance runs until the next configure. */
	{
#if defined(CONFIG_READYSTX_BCAST_DIAG)
		rstx_bcast_frame_cb_t frame_cb = bcast->frame_cb;
		void *frame_user = bcast->frame_user;
#endif
		struct rstx_bcast_config conf = bcast->conf;
		uint8_t start_depth = bcast->start_depth;
		bool start_open = bcast->start_open;
		uint8_t data_req[RSTX_CORE_MAX_DATA_LEN_LIMIT];
		uint8_t data_req_len = bcast->data_req_len;
		uint32_t owed_tu = (bcast->core == core) ?
				   bcast->tf_remaining_tu : 0u;
		bool unprotect_owed = bcast->unprotect_owed;
		uint64_t owed_epoch = bcast->owed_epoch;

		memcpy(data_req, bcast->data_req, sizeof(data_req));
		memset(bcast, 0, sizeof(*bcast));
#if defined(CONFIG_READYSTX_BCAST_DIAG)
		bcast->frame_cb = frame_cb;
		bcast->frame_user = frame_user;
#endif
		bcast->conf = conf;
		bcast->start_depth = start_depth;
		bcast->start_open = start_open;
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
		/* What the last timeframe this instance scheduled on this
		 * Core still lacks, where Core refused the skip over it: the
		 * start closes it before anything else (below), and a start
		 * that unwinds before that keeps it for the next. */
		bcast->tf_remaining_tu = owed_tu;
		/* And the FALSE write an earlier stop or refused start owed,
		 * which the start makes again (below) and a start that
		 * unwinds before it keeps for the next request. Kept whatever
		 * Core this start is given: the epoch it is checked against
		 * is the one Core the write was refused on answered, which no
		 * other Core answers, so on another Core the debt is dropped
		 * unwritten (owed_protection_stands). */
		bcast->unprotect_owed = unprotect_owed;
		bcast->owed_epoch = owed_epoch;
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
	bcast->first_rx_slot = RSTX_BCAST_NO_RX_SLOT;

	/* A role BCAST gives no device, `RECEIVER` or `CONTROLLER`: a
	 * request the device does not execute, reported as every other one
	 * is, after the check for an execution the instance holds. */
	if (bcast->sched.role != RSTX_BCAST_ROLE_TS &&
	    bcast->sched.role != RSTX_BCAST_ROLE_FOLLOWER) {
		return -ENOTSUP;
	}

	/* A zero is refused rather than read as unset: every count and
	 * every duration the BCAST section's Primitives give this protocol
	 * but the discovery step and the offset is greater than 0, the
	 * action duration included, which the network supplies, and
	 * rstx_bcast_config_default() is where a default comes from. A zero
	 * timeframe is refused by the slot bound below, an action being at
	 * least one TU. The scan slot alone, a field of this binding and no
	 * attribute, takes the timeframe where it is zero. */
	if (bcast->cfg.duration_tu == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.nslots == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.resync_threshold == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.action_slot_tu == 0u) {
		return -EINVAL;
	}
	if (bcast->cfg.scan_slot_tu == 0u) {
		bcast->cfg.scan_slot_tu = bcast->cfg.timeframe_tu;
	}
	/* The start-time layout refusals: a slot wider than the timeframe,
	 * a follower's scan window that is not the network's timeframe,
	 * and a flood that does not fit. */
	if (bcast->cfg.action_slot_tu > bcast->cfg.timeframe_tu) {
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
	    (uint64_t)bcast->cfg.nslots * bcast->cfg.action_slot_tu >
	    bcast->cfg.timeframe_tu) {
		/* Every node needs a transmission budget, and every slot
		 * of the layout must fit the timeframe (bcast.h). */
		return -EINVAL;
	}
#if defined(CONFIG_READYSTX_BCAST_DIAG)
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
#endif
	if (bcast->cfg.payload_len == 0u) {
		/* A flood carries a payload: the originator starts every
		 * timeframe holding one, which an empty payload is not. The
		 * length is agreed network-wide and read off every frame, so
		 * a node that guessed it would be a node that hears nothing. */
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
	/* The callbacks the start makes from here - the TFC store's read
	 * and save, the records and the termination of first timeframes
	 * that end the instance - run with this call still on the stack and
	 * still using the instance, so a stop asked from one is recorded and
	 * performed as the call returns, as one asked from underneath an
	 * event handler is; a start refused unwinds it with its own. */
	bcast->event_depth++;

	/* The timeframe the instance's last run on this Core left short of
	 * full, Core having refused the skip over it, is closed first, with
	 * one skip without the sleep permission: until it is fully allocated
	 * Core accepts no further timeframe and no write of `coreTxOffset`,
	 * so a run that ended on a refused skip could not be started again.
	 * Whether Core accepts it is Core's, and the start goes on either
	 * way: a Core that has no such timeframe - initialised again since -
	 * refuses it, and one that still lacks it refuses the start's own
	 * writes and opening, which refuse the start. */
	(void)fill_remainder(bcast, false);
	/* Then the FALSE write an earlier stop or refused start of the
	 * instance owed this Core, before the TFC read and every write the
	 * start makes to Core, so a start once the earlier run's last
	 * timeframe has ended finds protection off; where the protection on
	 * Core is no longer the run's (owed_protection_stands), the debt is
	 * dropped unwritten. Its end event goes into the capture sink, which
	 * keeps nothing of it. */
	if (bcast->unprotect_owed && !owed_protection_stands(bcast)) {
		bcast->unprotect_owed = false;
	}
	if (bcast->unprotect_owed &&
	    rstx_core_config_set(core, RSTX_CORE_ATTR_SECURITY_ENABLED,
				 0u) == 0) {
		bcast->unprotect_owed = false;
	}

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
	 * store's floor below holds a protected timesync start against. */
	tfc = start_get(core, &caps, RSTX_CORE_ATTR_TIMEFRAME_COUNTER);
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
	/* coreTuSize as Core holds it, whether the application wrote it or
	 * Core's own initial value stands: the protocol runs on the grid
	 * it finds and writes none of its own. */
	tu_size = (uint32_t)start_get(core, &caps, RSTX_CORE_ATTR_TU_SIZE);
	/* A timesync node with no short address to announce. Every beacon
	 * announces the originator's address, and Core takes a commit whose
	 * attribute holds the unassigned value and airs it as the address,
	 * so the start is where the deployment is told rather than every
	 * flood naming a node that does not exist. A follower's relays
	 * carry the originator's address, so its own is read by nothing.
	 * Read here rather than before the sink because the attribute is
	 * Core's and this is the first instant a Get answers into this
	 * instance's own capture; the `fail` path unwinds it the way the
	 * start's other steps are unwound. */
	if (bcast->sched.role == RSTX_BCAST_ROLE_TS) {
		if ((uint16_t)start_get(core, &caps,
					RSTX_CORE_ATTR_SHORT_ADDRESS) ==
		    RSTX_BCAST_SHORT_ADDRESS_NONE) {
			err = -EINVAL;
			goto fail;
		}
	}

	/* The guard every reception of the run is placed with, and the
	 * network's offset. The guard is the network's `rx_guard_ticks`
	 * and the drift room (start_guard), so a follower's Core listens
	 * across the deviation a follower accumulates while it holds its
	 * lock under its guard rule, whatever drift term it charges its own
	 * receptions with. The offset is the configuration's `tx_offset_tu`,
	 * the network's `BCAST_TX_OFFSET`: a node whose offset differs from
	 * its peers' arms its windows around another instant, and sizing it
	 * and the action slot so that a slot contains its operation is the
	 * configuration's, Core refusing no slot for it. Whatever either attribute held
	 * is overwritten, and a value Core's Set refuses ends the start.
	 * Written after coreTuSize is read, because the guard's drift room
	 * is stated in ticks of it, and before the scan step is derived
	 * below, since the windows Core places follow the guard. The guard
	 * Core holds is read first, so a start refused before the offset is
	 * written leaves it as it found it. */
	guard_held = start_get(core, &caps, RSTX_CORE_ATTR_RX_GUARD);
	guard = start_guard(bcast, tu_size);
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_RX_GUARD, guard);
	if (err != 0) {
		goto fail;
	}
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_TX_OFFSET,
				   bcast->cfg.tx_offset_tu);
	if (err != 0) {
		goto unguard;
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
	if (start_get(core, &caps, RSTX_CORE_ATTR_SECURITY_ENABLED) != 0u) {
		err = -EALREADY;
		goto fail;
	}
	err = bcast_crypto_start(bcast, core, sched);
	if (err != 0) {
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
		 * whole TU that exceeds it. A configured step is the
		 * configuration's, and is taken as it is configured.
		 *
		 * The stretch is measured from the window Core will
		 * actually place, so a slot Core would cover with the
		 * guarded form reports the guarded form's stretch.
		 */
		/* The derived step also clears the most two clocks within
		 * `clock_accuracy_ppb` move apart over two discovery windows
		 * and the step between them (scan_step_short). */
		if (bcast->cfg.scan_step_tu == 0u) {
			derive_scan_step(bcast, blind, window, tu_size);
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
	 * it, and so must the RX intake handle. Installed later, that
	 * read's answer would not reach it. */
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
	 * closed that run's last timeframe with where that skip has not
	 * yet ended, to the new reference, which can lie further ahead:
	 * Core refuses a configuration write while a future slot stands.
	 * Written before the state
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
	bcast->start_open = false;
	/* Open the first timeframe's record before the command below can
	 * conclude anything into it: every later timeframe is opened by
	 * frame_open, but the first one is scheduled here, and a refused
	 * arm concludes from inside the command. Its timeframes are
	 * charged to the reserved interval by commit_timeframe, ahead of
	 * each command, which `first_cycle_fits` has measured. And it is
	 * an opening like any other. */
	frame_rotate(bcast);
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
		bcast->state = RSTX_BCAST_STATE_IDLE;
		bcast->start_open = true;
		goto fail;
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
	 * start whose chain ended the instance before returning - an action
	 * request of its first timeframe refused, or the whole reserved
	 * interval spent - has reported that termination through the
	 * callback already, and it is reported once; the ended instance
	 * holds what it created until rstx_bcast_stop(), as after any
	 * termination. */
	if (!state_is_terminal(bcast->state)) {
		notify(bcast);
	}
	return 0;

unguard:
	/* A start whose offset write Core refuses after it took the guard
	 * writes back the guard it read, so a start refused before the
	 * offset is written leaves `coreRxGuard` as it found it; a refused
	 * guard write changed nothing and writes nothing back. */
	(void)rstx_core_config_set(core, RSTX_CORE_ATTR_RX_GUARD, guard_held);
fail:
	/* A stop asked from a callback of a start that is refused has
	 * nothing left to stop: the refusal unwinds what the start wrote. */
	bcast->event_depth--;
	bcast->stop_pending = false;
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
	 * or parameters, or a role that is none of the four protocol
	 * roles - is no `PROTOCOL-MGMT-SCHED.request` and is answered by its
	 * return alone. */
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
	/* Nor one a start is in progress on while it still reads IDLE -
	 * asked from the TFC store's read, or from the record of a first
	 * timeframe a refused start had opened, which that start goes on
	 * using after the callback returns; a start asked from a refusal's
	 * report, the last callback of its start, is taken. */
	if (bcast->start_open) {
		return -EBUSY;
	}
	if (sched->role != RSTX_BCAST_ROLE_TS &&
	    sched->role != RSTX_BCAST_ROLE_FOLLOWER &&
	    sched->role != RSTX_BCAST_ROLE_RECEIVER &&
	    sched->role != RSTX_BCAST_ROLE_CONTROLLER) {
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
	bcast->start_open = true;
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
	/* A request past the storage the instance holds the latest one in,
	 * the longest payload a CorePacket of this binding carries, is
	 * refused whatever length is configured: a configured length past
	 * it is one whose start Core refuses anyway. */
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

bool rstx_bcast_ended_on_refusal(const struct rstx_bcast *bcast)
{
	return (bcast != NULL) &&
	       (bcast->state == RSTX_BCAST_STATE_DONE_EARLY) &&
	       bcast->refused_end;
}

#if defined(CONFIG_READYSTX_BCAST_DIAG)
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
	out->first_rx_slot = bcast->first_rx_slot;
}
#endif
