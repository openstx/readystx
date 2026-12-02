/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - toy broadcast protocol (rstx-bcast).
 *
 * Minimal protocol exercising the Core layer end to end: every
 * timeframe is a flood. One timesync (TS) node starts it with a beacon
 * in slot 0; every node then runs receive-then-transmit
 * across the remaining slots within a transmission budget, so what a
 * node hears in one slot it relays in the next. Followers scan until
 * they hear a frame Core will synchronize from - any frame on the
 * carrier that carries a TUC - synchronize their TREF to it
 * (CORE_Tref_Sync) and re-sync on their first reception of each
 * timeframe. No destination addressing and no provisioning - every
 * frame announces a short source address, a relay the originator's;
 * frame protection is an attribute of the run, under which the start
 * writes the network key and turns Core's protection on, and every
 * frame carries the seed its nonce is formed from in the Core
 * header's `Aux Sec`.
 *
 * The API is the C binding of the Protocol Layer primitives the
 * Protocol layer draft gives a protocol, bound the way every RAL and
 * Core primitive is: rstx_bcast_start() is `PROTOCOL-MGMT-SCHED.request`,
 * rstx_bcast_configure() is `PROTOCOL-MGMT-SET.request`, writing the
 * attributes the fields of struct rstx_bcast_config carry, the network
 * key excepted, which the start is given, RSTX_BCAST_ROLE_TS and
 * RSTX_BCAST_ROLE_FOLLOWER are the roles INITIATOR and FORWARDER, the
 * state callback's terminal invocation is `PROTOCOL-MGMT-TERM.indication`
 * and the data callback is `PROTOCOL-DATA.indication`. The rest -
 * rstx_bcast_stop(), the counters and the per-timeframe record - is
 * implementation-level, not an OpenSTX primitive. So is the binding's
 * shape: rstx_bcast_config_default() is where a default comes from, a
 * zero attribute being refused rather than read as unset, and the record
 * describes at most #RSTX_BCAST_MAX_SLOTS slots. rstx-bcast is offered to
 * the Protocol layer draft as a specified protocol; some of its rules
 * are offered there and the rest stay local.
 *
 * The protocol is a pure consumer of the Core API: it issues commands
 * from Core event callbacks only and owns no timers. That is also
 * why it never leaves the Core schedule empty: a node's only
 * wake-up is the end event of an action it committed, so a failed
 * commit is retried at the failing intake and, if nothing can be
 * committed at all, reported as RSTX_BCAST_STATE_STALLED rather than
 * left silent.
 */

#ifndef READYSTX_BCAST_H_
#define READYSTX_BCAST_H_

#include <readystx/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Role of a node in the rstx-bcast network: the `Role` of
 *        `PROTOCOL-MGMT-SCHED.request`.
 */
enum rstx_bcast_role {
	RSTX_BCAST_ROLE_TS = 0,	/**< INITIATOR, the timesync node: starts the network, transmits beacons. */
	RSTX_BCAST_ROLE_FOLLOWER,	/**< FORWARDER, a follower: scans, syncs, receives and relays. */
};

/**
 * @brief Protocol state, reported through the notification callback.
 */
enum rstx_bcast_state {
	RSTX_BCAST_STATE_IDLE = 0,	/**< Not started. */
	RSTX_BCAST_STATE_SCANNING,	/**< Follower: waiting for the first beacon. */
	RSTX_BCAST_STATE_SYNCED,	/**< Follower: locked to the TS grid. */
	RSTX_BCAST_STATE_RUNNING,	/**< TS: beaconing. */
	/**
	 * Nothing is committed to the Core schedule and nothing could be:
	 * the node has no wake-up left and stays deaf. Also the state of
	 * any termination at which Core refused the skip closing the
	 * current timeframe and the one further request of it, whatever
	 * ended the instance, since that timeframe is left short of full
	 * and Core schedules no timeframe after it. Terminal for the
	 * instance, and reported as `PROTOCOL-MGMT-TERM.indication` with
	 * `EARLY_TERMINATION`. Recovery is the application's, and it is
	 * three calls in this order: rstx_bcast_stop(), rstx_core_init() on
	 * the same RAL, rstx_bcast_start() on the result. Skipping the stop
	 * abandons the instance's CorePackets and the RAL PacketBuffers
	 * behind them, which no later call can recover.
	 */
	RSTX_BCAST_STATE_STALLED,
	/**
	 * The protocol's reserved interval has elapsed and the instance
	 * stopped scheduling deliberately, the ASC of its last flood
	 * timeframe having run to its last action, or its last cycle a
	 * discovery cycle. Terminal and REPORTED, as
	 * `PROTOCOL-MGMT-TERM.indication` with `NORMAL_TERMINATION`,
	 * which is what separates it from going deaf: the liveness rule
	 * forbids leaving the Core schedule empty silently, not leaving
	 * it empty. The last timeframe is fully allocated before the
	 * instance stops, so the Core instance is left schedulable: a skip
	 * Core refused there is requested once more before the end is
	 * reported, and where Core refuses that request too the instance
	 * reports RSTX_BCAST_STATE_STALLED instead.
	 *
	 * Every instance that no early stop ends reaches it or
	 * RSTX_BCAST_STATE_DONE_EARLY at the end of the interval it
	 * reserves, and every protocol of the Protocol layer draft reserves
	 * one and terminates within it.
	 */
	RSTX_BCAST_STATE_DONE,
	/**
	 * The reserved interval has elapsed as for RSTX_BCAST_STATE_DONE,
	 * and the ASC of the last flood timeframe the instance opened
	 * terminated early: its budget was spent, or a skip standing in for
	 * a refused action was refused, with actions of the flood left. The
	 * protocol then dictates no further action, so it terminates early:
	 * terminal, and reported as `PROTOCOL-MGMT-TERM.indication` with
	 * `EARLY_TERMINATION`. The Core instance is left as
	 * RSTX_BCAST_STATE_DONE leaves it.
	 */
	RSTX_BCAST_STATE_DONE_EARLY,
	/**
	 * Either role, on a run that protects its frames: the cycle it
	 * would open next - a flood timeframe, or a discovery cycle's step
	 * and window - would number a timeframe 2^32 - 1, after which its
	 * Core's TFC would read 0, a value a network has carried, so it
	 * terminates before it opens it rather than let the TFC come back
	 * under the same key; a follower at the end of the flood timeframe
	 * after which it would return to discovery terminates there instead
	 * of returning, and one that received a frame from whose TFC its
	 * next cycle would number 2^32 - 1 terminates without synchronizing
	 * from it. The timesync node of such a run also terminates so where
	 * its TFC store did not keep the TFC of the timeframe it is to
	 * schedule, an end of the store's rather than of the counter's. A run
	 * that protects nothing wraps the counter as Core does and does not
	 * end for its value; a node of either kind of run ends so where its
	 * read of the counter goes unanswered. Terminal,
	 * and reported as `PROTOCOL-MGMT-TERM.indication` with
	 * `EARLY_TERMINATION`. Its last timeframe is fully allocated, so the
	 * Core instance is left schedulable.
	 */
	RSTX_BCAST_STATE_TFC_SPENT,
	/**
	 * Reported, never held: a start the device does not execute, on a
	 * condition other than an execution the instance already holds,
	 * reports it once through the callback it was given, as
	 * `PROTOCOL-MGMT-TERM.indication` with `EARLY_TERMINATION`, after
	 * the start has unwound what it wrote; the instance is
	 * RSTX_BCAST_STATE_IDLE when the callback runs and after it.
	 */
	RSTX_BCAST_STATE_REFUSED,
};

/**
 * @brief The `Reason` of `PROTOCOL-MGMT-TERM.indication` (protocols.md,
 *        Termination).
 */
enum rstx_bcast_term_reason {
	RSTX_BCAST_TERM_NONE = 0,	/**< Not a termination: the state is not terminal. */
	RSTX_BCAST_TERM_NORMAL,	/**< `NORMAL_TERMINATION`: the reserved interval ended after a last flood whose ASC ran whole, or after a discovery cycle. */
	RSTX_BCAST_TERM_EARLY,	/**< `EARLY_TERMINATION`: a protocol-specific early stop, or the last flood's ASC ended early. */
};

/**
 * @brief The termination `Reason` a reported state carries.
 *
 * The state callback's invocation with a terminal state is this binding's
 * `PROTOCOL-MGMT-TERM.indication`: the protocol is the instance the
 * callback was registered for, and the `Reason` is this function of the
 * state - `NORMAL_TERMINATION` for RSTX_BCAST_STATE_DONE, the end of the
 * reserved interval after a last flood timeframe whose ASC ran its whole
 * duration or after a discovery cycle, and `EARLY_TERMINATION` for
 * RSTX_BCAST_STATE_DONE_EARLY, the end of the interval after one whose
 * ASC terminated early, and for RSTX_BCAST_STATE_STALLED and
 * RSTX_BCAST_STATE_TFC_SPENT, the early stops this protocol specifies,
 * and for RSTX_BCAST_STATE_REFUSED, a request the device does not
 * execute. Each termination is reported once, and no callback of the
 * instance runs after it. rstx_bcast_stop() reports none, since the
 * application ends the instance, and neither does a start refused with
 * -EBUSY because the instance already holds an execution, which goes on.
 *
 * @param state A state the callback reported.
 * @return The `Reason`, or RSTX_BCAST_TERM_NONE where the state is not
 *         terminal.
 */
enum rstx_bcast_term_reason rstx_bcast_term_reason(enum rstx_bcast_state state);

/**
 * @brief Which synchronous-flooding mode the network runs.
 *
 * The two differ in what makes a node transmit. Both are given the same
 * budget of `ntx` transmissions across the same `nslots` action slots,
 * both spend it in full wherever the layout has room for it - which
 * under Glossy means room for the alternation - and in both a node
 * whose budget is spent listens no further. A network agrees on this or
 * does not interoperate: wherever a node's budget and its layout
 * together let it place more than one transmission, the two lay them in
 * different slots, so a mixed network transmits into its own receive
 * slots. At a budget of one they run the same flood.
 *
 * Implementation-level, not an OpenSTX primitive. The two names are the
 * STX community's, and the OpenSTX architecture lists both among the
 * techniques a Protocols layer would offer; the glossary reserves
 * "primitive" for the command/event sense, which is why the field is
 * called a mode.
 */
enum rstx_bcast_mode {
	/**
	 * Glossy: relay what was JUST received, so no two consecutive
	 * actions of one flood are both transmissions and a layout with
	 * room for it alternates (Rx-Tx-Rx-Tx) until its budget is
	 * spent, listening no further.
	 * Every transmission is a fresh reception's echo, so a node keeps
	 * hearing its neighbours for as long as it transmits.
	 */
	RSTX_BCAST_GLOSSY = 0,
	/**
	 * Robust Flooding: once the payload is in hand, transmit it in
	 * every following slot until the budget is spent (Rx-Tx-Tx-Tx),
	 * listening no further. The same airtime is concentrated behind
	 * one reception, which is what makes it robust where receiving
	 * again is the unreliable part - and blind for the rest of the
	 * frame, which is the trade.
	 */
	RSTX_BCAST_ROF = 1,
};

/**
 * @brief Protocol counters, readable via rstx_bcast_stats_get().
 */
struct rstx_bcast_stats {
	uint32_t beacons_tx;	/**< TS: beacons transmitted. */
	uint32_t beacons_rx;	/**< Follower: beacons received. */
	/**
	 * Follower: the current run of flood timeframes that ended
	 * without a reception this node synchronized from. Cleared by
	 * the next such reception and by nothing else - a reception
	 * this node declines leaves it standing.
	 */
	uint32_t rx_missed;
	/**
	 * Follower: the same timeframes rx_missed counts, totalled over
	 * the life of this started instance - a return to discovery and a
	 * re-lock included, since nothing but a fresh start clears it.
	 * rx_missed is the current run of them, and it is the EXPOSED run
	 * rather than the internal one `resync_threshold` reads: the two
	 * part company between a resync and the re-lock, which is why the
	 * threshold belongs to the sync-loss rule. The distinction is not
	 * cosmetic: a notification reporting a node SYNCHRONIZED is only
	 * ever emitted from a reception this node synchronized from, and
	 * such a reception has just cleared the run, so a console driven
	 * by the callback reads zero there however much the node has
	 * lost. The reports NOT emitted from such a reception carry
	 * whatever the run stands at, and they are the ones in which a
	 * callback-driven console can see a loss: the return to
	 * discovery, which carries it at the threshold or above it where
	 * the park write had to be retried, and the terminal reports - a
	 * declared interval run out, a stall - which carry it wherever it
	 * happened to be.
	 */
	uint32_t rx_missed_total;
	uint32_t resyncs;	/**< Follower: scan re-entries after sync loss. */
	/**
	 * Last beacon counter this node SENT or ACCEPTED. A reception
	 * declined for carrying no counter, or for a payload of another
	 * length, Core's refusal of a longer one included, does not move it: the field is what an operator reads as
	 * the node's position on the network's numbering, and such a frame
	 * carries no number of this network's, so reporting it would show
	 * the grid jumping while nothing had moved. `stale_syncs` is where
	 * a declined reception is counted, and the one declined reception
	 * whose counter is recorded here even so is a flood reception
	 * whose `CORE_Tref_Sync_Command` Core then refuses: the counter is
	 * recorded before that refusal is known. Reaches the per-timeframe
	 * record as `rstx_bcast_frame.counter`.
	 */
	uint64_t last_counter;
	uint32_t relays_tx;	/**< Follower: flood-slot retransmissions. */
	uint32_t echoes_rx;	/**< TS: flood-slot echoes received. */
	uint32_t flood_rx;	/**< Receptions inside flood slots (all roles). */
	/**
	 * Timeframe openings that had to be repeated, because the opening
	 * before them put nothing on the air. It counts openings and not
	 * refusals: a refused slot inside a timeframe degrades to a skip
	 * and the chain moves on, which costs airtime and no opening.
	 * Nonzero on a running node means it is losing airtime without
	 * failing; a node that cannot recover ends in
	 * RSTX_BCAST_STATE_STALLED, and the counter says how many
	 * openings that took.
	 */
	uint32_t rearms;
	/**
	 * Flood action requests the Core refused at intake after the
	 * timeframe was opened, its first action's included, over the
	 * whole run. A refused request costs the network the airtime of
	 * the slot it was for, and nothing else reports it: the slot
	 * degrades to a skip and the chain continues, so a node whose
	 * every flood slot is refused looks, in every other counter
	 * here, like one that simply heard nothing. `refused_frames` is
	 * what bounds it.
	 *
	 * A refusal that meets the OPENING instead - the timeframe itself,
	 * a discovery window or the map write ahead of one - is not
	 * counted here: the opening is abandoned and retried, and `rearms`
	 * counts the retry. A refused first action is not a refused
	 * opening but one of the requests counted here, and a skip Core
	 * refuses, the one ending an ASC included, is neither: it leaves
	 * the timeframe short of full, so the next opening is refused.
	 */
	uint32_t refusals;
	/**
	 * Consecutive timeframes in which at least one action request was
	 * refused. This is the unit the bound is in, and it is not the
	 * one a reader expects: a run of consecutive REFUSALS cannot
	 * exceed the slots of one timeframe, because a single accepted
	 * action ends it, so a node whose slot 0 is accepted every
	 * timeframe and whose every other slot is refused forever would
	 * never reach any threshold counted that way.
	 */
	uint32_t refused_frames;
	/**
	 * Receptions this node heard and did not synchronize from, on any
	 * of five grounds this one counter does not separate: a protected
	 * follower's frame from whose TFC its next cycle would number
	 * 2^32 - 1, which ends it; the frame's
	 * Core header announced no timeframe counter at all, or its payload
	 * is shorter than this protocol's length, either of which makes it
	 * not one of this protocol's frames; Core refused the
	 * `CORE_Tref_Sync_Command` the reception was offered to, on grounds
	 * of its own; or, on a scanning node, Core refused the restore of
	 * the network's map after a synchronization it accepted, which the
	 * node then undoes. On the flood path a declined reception leaves
	 * the timeframe counting as a miss, and a run of misses is what
	 * drives the node back to scanning, where releasing the TFC its
	 * Core holds, issued again before each window until Core accepts
	 * one, lets it synchronize from any frame; a scanning node keeps
	 * scanning and is met by the flood again. Nonzero on a running node
	 * means the node is hearing frames and not using them. A frame whose
	 * payload is longer than this protocol's is not counted here: Core
	 * refuses it as past its CorePacket's `max_data_len`, and it reads
	 * as a failed reception (RSTX_BCAST_SLOT_RX_ERROR).
	 */
	uint32_t stale_syncs;
	uint8_t first_rx_slot;	/**< Slot index of the first reception in the
				 *   most recent timeframe (0xFF = none). */
};

struct rstx_bcast;

/**
 * @brief Notification callback type.
 *
 * Invoked on state changes and on every received beacon
 * (follower) / transmitted beacon (TS). Its invocation with a terminal
 * state is the binding of `PROTOCOL-MGMT-TERM.indication`, whose
 * `Reason` is rstx_bcast_term_reason() of that state: raised once per
 * termination, and the last invocation of any of the instance's
 * callbacks. The other invocations are implementation-level, not an
 * OpenSTX primitive. Runs from Core event context: cooperative, no
 * blocking.
 *
 * @param bcast     Protocol instance.
 * @param state     Current protocol state.
 * @param stats     Current counters; valid for the callback duration.
 * @param user_data Opaque pointer registered at rstx_bcast_start().
 */
typedef void (*rstx_bcast_cb_t)(struct rstx_bcast *bcast,
				enum rstx_bcast_state state,
				const struct rstx_bcast_stats *stats,
				void *user_data);

/**
 * @brief Data indication callback type: the binding of
 *        `PROTOCOL-DATA.indication` (protocols.md).
 *
 * Invoked on a follower, which is this protocol's FORWARDER, once per
 * flood timeframe: on the first reception of that timeframe it takes a
 * payload from, with the application's octets of it, and on no later
 * reception of the timeframe, since every device relaying one flood
 * transmits the same octets. The timesync node raises none - what
 * reaches it in its own flood is the payload it originated - and
 * neither does a discovery window, whose reception gives a follower
 * the network's time and not a flood to take part in. Runs from Core
 * event context: cooperative, no blocking.
 *
 * Implementation-level binding of an OpenSTX primitive.
 *
 * @param bcast     Protocol instance.
 * @param payload   The payload; valid for the callback duration.
 * @param len       The configured `payload_len`.
 * @param user_data Opaque pointer registered at rstx_bcast_start().
 */
typedef void (*rstx_bcast_data_cb_t)(struct rstx_bcast *bcast,
				     const uint8_t *payload, uint8_t len,
				     void *user_data);

/**
 * @brief What a device's TFC store knows of the TFC values it carried
 *        under the network key.
 *
 * Implementation-level, not an OpenSTX primitive: the answer of the
 * state that survives a restart which a protected start of the timesync
 * node is held to, so that the TFC of its network does not come back to
 * a value it has taken under the same key.
 */
enum rstx_bcast_tfc_record {
	/** The store cannot say what the device carried: no floor. */
	RSTX_BCAST_TFC_UNKNOWN = 0,
	/** The device carried no TFC under the key. */
	RSTX_BCAST_TFC_NONE,
	/** The greatest TFC the device carried under the key is the one
	 *  given. */
	RSTX_BCAST_TFC_LAST,
};

/**
 * @brief TFC store read: what the device carried under the network key.
 *
 * Implementation-level, not an OpenSTX primitive: the binding of the
 * stored TFC the Security Overview names among the state that survives
 * a restart. Asked by rstx_bcast_start() of a timesync node whose run
 * protects its frames and whose key is not declared fresh (`key_fresh`),
 * before the start writes anything; a store that answers
 * RSTX_BCAST_TFC_UNKNOWN, or none registered, refuses that start.
 *
 * @param user The `tfc_user` the start was given.
 * @param last Where the store writes the greatest TFC carried, where it
 *             answers RSTX_BCAST_TFC_LAST.
 * @return What the store knows.
 */
typedef enum rstx_bcast_tfc_record (*rstx_bcast_tfc_load_t)(void *user,
							     uint32_t *last);

/**
 * @brief TFC store write: the TFC the device is about to carry under the
 *        network key.
 *
 * Implementation-level, not an OpenSTX primitive. Called on a node
 * whose run protects its frames before it asks its Core to schedule a
 * timeframe - on the timesync node every one, on a follower every flood
 * timeframe and none of its discovery steps and windows - with the TFC
 * that timeframe takes,
 * `coreTimeframeCounter`, where that TFC lies above the one the store
 * gives, where it gives none, and at the first timeframe of a run whose
 * key is declared fresh (`key_fresh`); what the store answers a later
 * read is the greatest value it was given, until the key changes. A
 * store that cannot keep the value answers non-zero: the timesync node
 * then schedules no timeframe and terminates
 * (`RSTX_BCAST_STATE_TFC_SPENT`), so it opens no timeframe whose TFC its
 * store did not keep, and a follower schedules it and relays on, the
 * store's read answering from then on that it cannot say. Since every
 * value handed down lies above the one the store gives, or starts a key
 * declared fresh, no write lowers the floor a kept value set. It runs at
 * the opening, inside the end event that opens it, with the store's read
 * before it, so its time is counted in `callback_ns`.
 *
 * @param user The `tfc_user` the start was given.
 * @param tfc  The TFC of the timeframe about to be scheduled.
 * @return 0 where the store keeps it, non-zero where it cannot.
 */
typedef int (*rstx_bcast_tfc_save_t)(void *user, uint32_t tfc);

/** @brief Flood slots a frame record can describe, matching the upper
 *         bound of CONFIG_READYSTX_BCAST_NSLOTS. */
#define RSTX_BCAST_MAX_SLOTS 32

/** @brief Upcoming schedule entries an execution may hold at once, which
 *         `rstx_bcast_start` requires `coreUpcomingScheduleCapacity` to
 *         reach.
 *
 * A device opens its next cycle from inside the end event of the last
 * action of a timeframe, so the end of that timeframe - its start, that
 * action and the skip after it, three entries - stands beside the cycle
 * opened behind it, of at most four: a discovery cycle's step and window
 * (two timeframe starts, the step's skip and the reception), a flood
 * timeframe's start, a concluded action, the next action and the skip
 * after it, or a flood timeframe whose first action Core rejected at its
 * intake - its start, the skip that ends its ASC, the skip before its
 * last action and the reception in it. The cycle after a rejected first
 * action is opened at that reception's conclusion, by which the
 * timeframe before it has ended, so a run of such rejections holds no
 * more. A timeframe holds no more, whatever `BCAST_ACTION_COUNT`,
 * because each action is requested from the end of the one before it.
 * What this does not bound is an opening made again at once - after a
 * refused opening, after a rejected skip or reception standing in for a
 * rejected first action, or after arms the RAL refuses - which books a
 * timeframe ahead of the clock each time and ends, at Core's capacity or
 * at a count, in a reported stall.
 */
#define RSTX_BCAST_SCHEDULE_ENTRIES 7

/**
 * @brief What one node did with one action slot.
 *
 * The protocol's own view of a slot, recorded as the slot concludes.
 * Aggregate counters say how much a node received; this says WHERE in
 * the timeframe it received, relayed or heard nothing, which is what
 * makes a flood's propagation visible per hop rather than per node.
 *
 * Implementation-level, not an OpenSTX primitive: it is the protocol
 * describing itself. The codes are stable, because a decoder reading a
 * stored console has no other definition of them - append, never
 * renumber.
 */
enum rstx_bcast_slot {
	RSTX_BCAST_SLOT_IDLE = 0,	/**< Not used by this node: a skip, or the remainder. */
	RSTX_BCAST_SLOT_TX = 1,		/**< Transmitted (beacon or relay). */
	RSTX_BCAST_SLOT_RX = 2,		/**< Received a frame. */
	RSTX_BCAST_SLOT_RX_SYNC = 3,	/**< Received the timeframe's FIRST frame, so
					 *   this is the one that re-anchored TREF.
					 */
	RSTX_BCAST_SLOT_LISTEN = 4,	/**< Listened to the deadline; nothing arrived. */
	RSTX_BCAST_SLOT_RX_ERROR = 5,	/**< Reception failed (corrupt frame, one cut
					 *   at its frame deadline, or a
					 *   submission the RAL refused - the spec's
					 *   RX end status set cannot tell them apart),
					 *   and a frame Core read as another system's,
					 *   or whose payload is longer than this
					 *   protocol's, which this protocol records
					 *   the same way.
					 */
	RSTX_BCAST_SLOT_TX_ERROR = 6,	/**< Transmission did not complete. */
	RSTX_BCAST_SLOT_REFUSED = 7,	/**< Core refused the action at intake, so the
					 *   ASC ended there with a skip.
					 */
	RSTX_BCAST_SLOT_SCAN = 8,	/**< Whole-timeframe scan window: nothing arrived, or the reception failed. */
	RSTX_BCAST_SLOT_SCAN_SYNC = 9,	/**< Scan window that caught a frame,
					 *   offered it to Core as a
					 *   synchronization source, and JOINED on
					 *   it. A window whose frame was delivered
					 *   and not joined on is
					 *   RSTX_BCAST_SLOT_SCAN_REFUSED or
					 *   RSTX_BCAST_SLOT_SCAN_STALE. */
	RSTX_BCAST_SLOT_RX_STALE = 10,	/**< Received a frame in a flood slot that
					 *   this node declined as a
					 *   synchronization source, so it was not
					 *   synchronized from and not relayed: its
					 *   header announced no timeframe counter,
					 *   or its payload is shorter than this
					 *   protocol's, or Core refused the sync
					 *   it was offered to. Counted in
					 *   rstx_bcast_stats.stale_syncs.
					 */
	RSTX_BCAST_SLOT_SCAN_REFUSED = 11, /**< Scan window that caught one of
					 *   this protocol's frames and did not
					 *   join on it: Core refused its
					 *   `CORE_Tref_Sync_Command`, or the
					 *   restore of the network's map after
					 *   that synchronization, which the node
					 *   then released - it stays scanning and
					 *   is met by the flood again - or, on a
					 *   run that protects its frames, the
					 *   frame's timeframe counter leaves no
					 *   room for the flood timeframe after
					 *   it, and the node terminates at its
					 *   next opening. Separate from SCAN_SYNC
					 *   because a reader counting joins out of
					 *   a stored record would otherwise count
					 *   this one. Counted in
					 *   rstx_bcast_stats.stale_syncs like
					 *   every other declined reception.
					 */
	RSTX_BCAST_SLOT_SCAN_STALE = 12, /**< Scan window that caught a frame
					 *   this node declined as not one of this
					 *   protocol's: its header announced no
					 *   timeframe counter, or its payload is
					 *   not this protocol's length. The node
					 *   did not join and stays scanning.
					 *   Separate from RX_STALE because a
					 *   scan window is a whole cycle and not a
					 *   network timeframe, and a reader
					 *   placing stored records on the
					 *   network's clock tells the two apart by
					 *   this code. Counted in
					 *   rstx_bcast_stats.stale_syncs.
					 */
};

/**
 * @brief One completed protocol frame, as this node executed it.
 *
 * A frame is what the node did between one opening of its schedule and
 * the next: a flood timeframe while on the grid, and a whole scan cycle
 * while off it - one discovery window plus the skip-only timeframe that
 * steps the scan grid ahead of it. So a record is one NETWORK timeframe
 * for a synced node and a timeframe plus the scan step for a scanning
 * one, which is why a scanning record cannot be placed on the network's
 * clock by counting.
 *
 * Implementation-level, not an OpenSTX primitive.
 */
struct rstx_bcast_frame {
	/** Frames this node has completed since rstx_bcast_start().
	 *  Monotonic and local, so it orders a node's own record even
	 *  across the timeframes it spent unsynchronized - but it counts
	 *  frames, not network timeframes, and a scanning node's frame is
	 *  longer than one (see above). */
	uint32_t index;
	/** Beacon counter known at the end of this timeframe - the
	 *  network's clock, and the only field that aligns one node's
	 *  record with another's. Stale while nothing is being received,
	 *  which the outcomes themselves show. */
	uint64_t counter;
	uint8_t nslots;		/**< Slots described in outcome[]. */
	/** enum rstx_bcast_state this node held while the timeframe ran,
	 *  written when the record opened. It is the condition the frame
	 *  was executed UNDER rather than the one the node ended in, and
	 *  it matters wherever a timeframe changes the node's condition:
	 *  a scan cycle that joins reads SCANNING and a flood frame that
	 *  falls back to discovery reads SYNCED, each naming what the
	 *  slots in that record actually were. The frame a node STOPS in
	 *  is the same: it reads RUNNING or SYNCED, and the terminal
	 *  state is what the state callback carries immediately after the
	 *  record rather than anything inside it. */
	uint8_t state;
	uint8_t outcome[RSTX_BCAST_MAX_SLOTS];	/**< enum rstx_bcast_slot per slot. */
};

/**
 * @brief Per-frame record callback type.
 *
 * Invoked once per completed frame in the sense struct rstx_bcast_frame
 * defines - a flood timeframe, or a whole scan cycle - whatever
 * happened in it, including one in which nothing was received, which no
 * other callback reports. The skip-only timeframe that steps the scan
 * grid is part of its cycle's record and never gets one of its own.
 * Runs from Core event context: cooperative, no blocking, so an
 * implementation formats and queues rather than writes.
 *
 * @param bcast     Protocol instance.
 * @param frame     The completed timeframe; valid for the callback duration.
 * @param user_data Opaque pointer registered at rstx_bcast_frame_cb_set().
 */
typedef void (*rstx_bcast_frame_cb_t)(struct rstx_bcast *bcast,
				      const struct rstx_bcast_frame *frame,
				      void *user_data);

/**
 * @brief Protocol configuration: the attributes rstx_bcast_configure()
 *        writes.
 *
 * The protocol's attributes, the ones `PROTOCOL-MGMT-SET.request` writes
 * before the protocol is scheduled, written to an instance together by
 * rstx_bcast_configure() and held by it across every start and stop
 * until the next configure. Every attribute is stated:
 * rstx_bcast_config_default() fills the defaults, and rstx_bcast_start()
 * refuses a zero where the protocol's attribute is a count or a duration
 * other than the discovery step, as the BCAST section's Primitives
 * require them to be greater than 0. `BCAST_NETWORK_KEY` is the one
 * attribute not written here: it is given to the start that writes it
 * to Core (struct rstx_bcast_sched), so that the instance holds no copy
 * of it. `tx_lead_sys` and `scan_slot_tu` are carried here and are no
 * attribute: the first is the binding's `BCAST_TX_LEAD`, the second a
 * field of this binding.
 *
 * Defaults (rstx_bcast_config_default): duration_tu 2^32 - 1,
 * timeframe_tu 1024, action_slot_tu 0, which the start derives,
 * scan_slot_tu = timeframe_tu, resync_threshold 10, clock_accuracy_ppb,
 * nslots and ntx from Kconfig, max_refused_timeframes 16, payload_len 4,
 * and mode from the Kconfig choice. 1024 TU is this protocol's own pick
 * and not a departure from anything: no OpenSTX document fixes a
 * timeframe duration, and a short one lets a host test cover many
 * timeframes cheaply. The action slot is not a constant of this
 * protocol: the start derives the least that holds what an action slot
 * has to on the Core and the build it runs on. A zero is refused at
 * rstx_bcast_start in every count and duration but `scan_step_tu`, whose
 * zero derives the step, `action_slot_tu`, whose zero derives the slot,
 * and `scan_slot_tu`, whose zero takes `timeframe_tu`. In the other
 * fields a zero is a legal value: `mode` takes it as one of its own,
 * `channel_map`'s is the empty map, `clock_accuracy_ppb`'s two clocks
 * that agree exactly, `protect`'s no protection, and `callback_ns`'s
 * callbacks that take no time inside an end event.
 *
 * Constraints: scan_slot_tu must equal timeframe_tu for the follower's
 * grid to line up after synchronization (the TREF advance of the first
 * mirrored timeframe equals the scan timeframe's duration);
 * rstx_bcast_start rejects a follower configuration that breaks it,
 * which is one of the refusals the start makes; the record's width and
 * the discovery step's own range are two more. The scan RX slot is
 * committed with the discovery intent, which is what arms it as a whole-slot detection window; the
 * step range below is measured against the stretch of the window Core
 * will place, so a slot Core would cover with the guarded form is held
 * to the range that form needs and no check of the form is owed.
 * scan_step_tu must be longer than the stretch of a timeframe_tu
 * timeframe its discovery window leaves uncovered - what back-to-back
 * windows of that duration leave between them - read from Core, plus the
 * drift clock_accuracy_ppb allows over two discovery windows and the
 * step between them, so that one step clears it, and, with that drift,
 * no longer than timeframe_tu less that
 * stretch, so the moved phase lands inside the next window (see the
 * field); rstx_bcast_start derives it from the bound Core when it is
 * zero and rejects a value outside that range. The flood layout must
 * fit its timeframe (nslots * action_slot_tu <= timeframe_tu);
 * rstx_bcast_start rejects a configuration that does not.
 */
struct rstx_bcast_config {
	/**
	 * Protocol duration in TU: the protocol's `BCAST_DURATION`, the
	 * interval this instance reserves. Every timeframe it opens is
	 * charged to the interval, a retried opening's included, and the
	 * instance opens no cycle that would run past it: it stops
	 * scheduling, enters RSTX_BCAST_STATE_DONE, or
	 * RSTX_BCAST_STATE_DONE_EARLY after a last flood whose ASC
	 * terminated early, and reports it. Zero is refused at start,
	 * and so is any interval shorter than the first cycle;
	 * rstx_bcast_config_default() fills the longest the field holds,
	 * 2^32 - 1 TU.
	 *
	 * A protocol that declares its interval is what lets anything
	 * else be scheduled around it, which is the whole reason the
	 * quantity is worth carrying even where nothing else is
	 * scheduled yet.
	 */
	uint32_t duration_tu;
	/**
	 * Timeframe duration in TU (default 1024), which is this protocol's
	 * PERIOD: a flood is one timeframe, its slots occupy the head of it,
	 * and whatever they leave is one skip, the only skip this protocol
	 * grants the sleep permission on, which is the timeframe's off
	 * phase. A duty cycle is therefore a timeframe longer than its
	 * flood, and nothing is reserved beside it: the next flood's first
	 * action is anchored at the next TREF and held in Core across the
	 * gap until Core wakes the radio for it. The layout must fit
	 * (`nslots * action_slot_tu <= timeframe_tu`, checked at start, and
	 * the bound is not strict because an exact fit needs no closing skip
	 * where every action of it is committed - where the run leaves units
	 * on the ledger the closing skip takes them, at that layout like any
	 * other); how much of the period is left off is the configuration's
	 * to declare.
	 *
	 * ALL nodes of a network must agree on it, and nothing on air carries
	 * it: a follower whose period differs meets the network only where
	 * the two periods' multiples coincide - hearing a fraction of the
	 * beacons, or all of them and nothing in between - and never runs its
	 * misses to `resync_threshold`, so the failure is silent.
	 */
	uint32_t timeframe_tu;
	/**
	 * Duration in TU of every action slot of a flood, the beacon's
	 * included: the protocol's `BCAST_ACTION_DURATION`. It must hold a
	 * reception of the largest frame past the offset the start writes,
	 * the next action's arm, the drift room the offset leaves, again
	 * past the window's late edge, and the time this protocol and the
	 * application's callbacks take inside the end event of the action
	 * before it, or the start refuses it.
	 *
	 * Zero, the default, derives it: the start runs the least whole
	 * number of TU that holds all of that on the Core and the build it
	 * runs on, with the offset it writes for that duration, and
	 * rstx_bcast_action_slot_tu_get() answers it. The figures it is
	 * derived from are each node's own - the RAL's leads, the binding's
	 * issue path, this protocol's handling time and `callback_ns` - so
	 * a network whose nodes may derive different slots, built for other
	 * parts, bindings or callbacks, sets the same value on every node
	 * instead: two nodes running different slots share no action
	 * boundary but the first.
	 */
	uint32_t action_slot_tu;
	uint32_t scan_slot_tu;	/**< Follower scan RX slot duration in TU (default timeframe_tu). */
	/**
	 * How far a follower steps its scan grid between one discovery
	 * window and the next, in TU. Zero derives it from the bound
	 * Core at rstx_bcast_start, which is what a caller wants unless
	 * it is testing the rule itself.
	 *
	 * A scan window is a whole timeframe and Core covers only part of
	 * it - `rstx_core_scan_blind_ticks()` is what is left over, the
	 * BCAST section's input `BCAST_DISCOVERY_GAP`, which the start
	 * fills from that query - so a follower whose scan grid advanced
	 * by exactly one timeframe would put the uncovered stretch at the
	 * same phase forever: a beacon falling in it would be missed by
	 * every window, not just by one. The follower therefore inserts
	 * one skip-only timeframe of this length before each discovery
	 * window, which slides the whole scan grid against the network's.
	 *
	 * The range is what makes one step enough, and it is the stretch
	 * at both ends, with the drift `clock_accuracy_ppb` allows over two
	 * discovery windows and the step between them: a step longer than
	 * the stretch and the drift clears it, and a step that with the
	 * drift is no longer than `timeframe - stretch` lands the new phase
	 * inside the window rather than past it. The enforced range is
	 * exactly that one. It is asked of Core rather than computed
	 * here, because the stretch runs from a window's late edge to the
	 * next window's early one and those sit at `coreTxOffset` and
	 * `coreRxGuard` from their slots' own ends - quantities a
	 * protocol does not hold. A configuration with no such step, a
	 * timeframe leaving no whole TU inside the range, is refused:
	 * scanning it could never be made to join.
	 *
	 * Purely local, unlike the flood layout and the period: no other
	 * node can see this and no node need share it.
	 */
	uint32_t scan_step_tu;
	/** Consecutive misses before rescanning (default 10): the protocol's
	 *  `BCAST_RESYNC_THRESHOLD`. ALL nodes of a network must agree on
	 *  it, the timesync node included, since it sizes the drift room of
	 *  the `coreTxOffset` the start writes. */
	uint8_t resync_threshold;
	/**
	 * The bound on the deviation between the clock rates of two devices
	 * of the network, in parts per billion: the protocol's
	 * `BCAST_CLOCK_ACCURACY` (default
	 * CONFIG_READYSTX_BCAST_CLOCK_ACCURACY_PPB). ALL nodes of a network
	 * must agree on it, the timesync node included, since with
	 * `resync_threshold` it sizes the drift room of the `coreTxOffset`
	 * the start writes. It is the network's figure, set for the least
	 * accurate pair of clocks the network holds, and not one a node
	 * takes from its own clock: Core's pairwise bound, which a node's
	 * receive windows widen by, is not written here and sizes nothing
	 * the start writes, and the start reads it only to refuse a node
	 * whose bound is wider than this one. Zero is a legal value, clocks
	 * that agree exactly, and leaves the offset no drift room. It also
	 * widens a follower's discovery step range by the drift over two
	 * discovery windows and the step between them, which lengthens the
	 * derived step and refuses a configured one outside the range
	 * (`scan_step_tu`).
	 */
	uint64_t clock_accuracy_ppb;
	/**
	 * The protocol's `BCAST_MAX_REFUSED_TIMEFRAMES` (default 16): how
	 * many consecutive flood timeframes may carry a refused action
	 * request, a discovery cycle neither advancing nor clearing that
	 * count, and how many cycles may be opened since Core last reported
	 * the conclusion of one of the protocol's actions other than in
	 * processing one of its requests, before the node stops scheduling
	 * and reports RSTX_BCAST_STATE_STALLED, an EARLY_TERMINATION. The
	 * opening rstx_bcast_start makes counts. Zero is refused at start.
	 */
	uint8_t max_refused_timeframes;
	/**
	 * Action slots per timeframe, slot 0 being the TS-initiated
	 * beacon. What a node does across them is `mode`'s: under
	 * Glossy it transmits in the slot after each successful
	 * reception it does not decline and listens in the others,
	 * under Robust Flooding it transmits from the payload it holds,
	 * and in either mode it stops once its budget is spent. Either
	 * way it transmits at most `ntx` times per timeframe. On a
	 * one-hop bench with room for the alternation this puts the TS
	 * on even slots and the followers concurrently on odd slots
	 * until the budgets are spent, which is the synchronous
	 * transmission this protocol exists to exercise; a layout that
	 * leaves the alternation fewer actions than the budget asks for
	 * places fewer of them under Glossy. Whether an action stands
	 * between one flood's last transmission and the next flood's
	 * beacon is a question about the last SLOT rather than about
	 * the budget: a flood whose last slot is a transmission is
	 * followed by the next flood's beacon with nothing in between.
	 *
	 * The layout has no special cases: 1 is a bare beacon, 2 with
	 * `ntx` 1 puts a single relay behind it, and the default comes
	 * from CONFIG_READYSTX_BCAST_NSLOTS. Requirements: at least one
	 * slot, `nslots * action_slot_tu` must fit `timeframe_tu` -
	 * exactly filling it is allowed, and the skip that closes the
	 * timeframe then carries whatever the actions left, which may be
	 * nothing - and `nslots` must not exceed #RSTX_BCAST_MAX_SLOTS,
	 * since that is how many slots the per-timeframe record can
	 * describe. ALL nodes of a network must agree.
	 *
	 * Every transmission carries its own slot-start TUC in the Core
	 * header, so ANY reception is synchronizable: a follower
	 * re-anchors its TREF on its first reception of each timeframe
	 * and records the slot in stats.first_rx_slot.
	 */
	uint8_t nslots;
	/** Per-node transmission budget within a timeframe (the N of both
	 *  modes); at least 1, default CONFIG_READYSTX_BCAST_NTX.
	 *  The TS spends one unit on the beacon. */
	uint8_t ntx;
	/** Which mode the network runs; the Kconfig choice selects
	 *  the default and Glossy is it, CONFIG_READYSTX_BCAST_ROF
	 *  (samples/bcast/rof.conf) the other. Agreed network-wide: the
	 *  two put transmissions in different slots wherever a node's
	 *  budget and its layout let it place more than one. */
	enum rstx_bcast_mode mode;
	/**
	 * Channels the flood hops over - the protocol's
	 * `BCAST_CHANNEL_MAP` - as a set: bit `n` means channel `n` is in
	 * use. Zero is the empty map and the default: no hopping at all. It
	 * is written as any other map, so Core holds it whatever an earlier
	 * run or the application left there and selects no channel: every
	 * action is carried on the channel the RAL holds, the application's
	 * or the last one Core selected in an earlier hopping run, and the
	 * network meets only where every node's RAL holds the same one.
	 *
	 * This protocol computes no channel. It writes the map to
	 * `coreChannelMap` and Core selects a member per action, mixing
	 * `corePanId`, its own timeframe counter and the slot's start TUC.
	 * What this protocol owns is WHICH map is written: the configured
	 * one while it is synchronized, and a map of the lowest member
	 * alone while it is scanning, because a node that has not heard
	 * the network must not move.
	 *
	 * A network agrees on this map AND on `corePanId`, or it does not
	 * interoperate, exactly as it agrees on the flood mode: two nodes
	 * differing in either compute different channels for the same slot
	 * and stop hearing each other. The join is NOT bounded by the
	 * number of members - the mixed index gives no such guarantee.
	 * What meets a scanning node is that its window covers a whole
	 * timeframe rather than one slot, so any one of the slots landing
	 * on the parked member ends the wait.
	 */
	uint64_t channel_map;
	/**
	 * Length in octets of the payload every flood carries: the
	 * protocol's `BCAST_PAYLOAD_LENGTH`. ALL nodes of a network must
	 * agree on it, and unlike the layout a disagreement is visible,
	 * since the length is in the frame: a reception of any other
	 * length is not one of this protocol's frames, so it is neither
	 * joined, synchronized from nor relayed. Its content is the
	 * application's (rstx_bcast_data_request()), and the frame carries nothing
	 * else behind the Core header but, where the run is protected
	 * (`protect`), the integrity code the seal appends.
	 *
	 * Zero is refused at start, because a flood with no payload is not
	 * one this protocol runs. The start creates its CorePackets with
	 * this length as their `max_data_len`, so a length the bound PHY
	 * cannot carry behind the largest Core header ends Core's create
	 * with ERROR_INVALID_VALUE and the start with it.
	 * rstx_bcast_config_default() fills 4.
	 */
	uint8_t payload_len;
	/**
	 * Whether the network's frames are protected: the protocol's
	 * `BCAST_PROTECTION`. Every start checks that `coreSecurityEnabled`
	 * is off; where true, it writes the network key it is given
	 * (struct rstx_bcast_sched) to `coreSecurityKey`
	 * and then TRUE to `coreSecurityEnabled`, and a stop gives protection
	 * back; a Core whose RAL has no cipher refuses the key write, and the
	 * start with Core's status. ALL nodes of a network must agree on it,
	 * since a protected frame carries an integrity code an unprotected
	 * reception reads as payload. rstx_bcast_config_default() fills
	 * false.
	 */
	bool protect;
	/**
	 * The longest the application's callbacks take inside one Core end
	 * event, in nanoseconds: the protocol's
	 * `BCAST_ORCHESTRATION_TIME`. The callbacks run inside the end
	 * events Core delivers to this instance, and the request of the
	 * action after an end follows what they do there, so the start
	 * holds every action slot to this as well as to this protocol's
	 * own time there, CONFIG_READYSTX_BCAST_HANDLING_NS, neither of
	 * which Core's `coreActionLead` counts. Zero, the default,
	 * declares callbacks that take no time, which is what a node with
	 * none declares; an application whose callbacks do work declares
	 * the longest it measured, as samples/bcast does for its report
	 * line.
	 */
	uint32_t callback_ns;
	/**
	 * The interval by which the RAL the Core instance is bound to
	 * requires a transmission's request to precede its `tx_at`, in
	 * whole system time ticks rounded up: the protocol's
	 * `BCAST_TX_LEAD`, a value the binding states and the protocol
	 * reads from no layer. For a RAL whose transmit intake applies
	 * `radioSchedulingLead` increased by `phyTxRmarkerOffset`, L radio
	 * time ticks at a radio time frequency of Fr hertz, under a system
	 * time source of Fs hertz, the value is L * Fs / Fr rounded up, so
	 * that an instant this many system ticks after another lies at
	 * least L after it in radio time; samples/bcast writes that
	 * conversion for the PHY and the calibration it is built with. The
	 * start anchors its time reference this far ahead of its clock
	 * read, with its own work and margin. Zero, the default, states a
	 * RAL that requires no lead: a stated lead shorter than the RAL's
	 * has the first beacon refused as too close and the first
	 * timeframe skipped, and the next one commits as any other.
	 */
	uint32_t tx_lead_sys;
};

/**
 * @brief What a start is given beside the configured attributes.
 *
 * The `Role` of `PROTOCOL-MGMT-SCHED.request`, the network key, the
 * declaration about it, and the callbacks the start registers, which
 * rstx_bcast_start() takes on every call: nothing here is held by the
 * instance from one run to the next. The network key is the binding of
 * `PROTOCOL-MGMT-SET.request(BCAST_NETWORK_KEY)` and is given here rather
 * than to rstx_bcast_configure(), because the start writes it to Core and
 * the instance keeps no copy of it.
 *
 * Implementation-level binding of an OpenSTX primitive's parameters.
 */
struct rstx_bcast_sched {
	enum rstx_bcast_role role;	/**< Node role: the `Role`. */
	/**
	 * The network key, sixteen octets in order: the protocol's
	 * `BCAST_NETWORK_KEY`, which the start writes to `coreSecurityKey`
	 * where the configured `protect` is true and reads nowhere else. One
	 * per network, and what separates networks whose frames are
	 * protected, since no frame names its network. The start writes it
	 * from this structure and the instance keeps no copy of it. This tree
	 * provisions no key, so a deployment's key is the application's to
	 * supply.
	 */
	uint8_t network_key[RSTX_RAL_CRYPTO_KEY_LEN];
	/**
	 * Whether the network key has carried no TFC on this device: the
	 * application's declaration that `network_key` is a new key, which
	 * admits a protected start of the timesync node without asking the
	 * store, and has the run's first TFC replace whatever the store
	 * gives, which is a value carried under another key. The caller
	 * owes the declaration's truth: declared for a key that has already
	 * protected frames on air, it lowers the store's floor below values
	 * carried under that key, and the TFC can repeat under it. False
	 * holds that start to the store.
	 */
	bool key_fresh;
	/** A follower's `PROTOCOL-DATA.indication`, or NULL. Not an
	 *  attribute but the binding of the primitive
	 *  (rstx_bcast_data_cb_t). The timesync node never calls it. */
	rstx_bcast_data_cb_t data_cb;
	/** The TFC store's read (rstx_bcast_tfc_load_t), or NULL, which
	 *  answers RSTX_BCAST_TFC_UNKNOWN. */
	rstx_bcast_tfc_load_t tfc_load;
	/** The TFC store's write (rstx_bcast_tfc_save_t), or NULL. */
	rstx_bcast_tfc_save_t tfc_save;
	/** Opaque pointer handed to `tfc_load` and `tfc_save`. */
	void *tfc_user;
};

/**
 * @brief Fill cfg with the protocol's defaults.
 *
 * Implementation-level, not an OpenSTX primitive (toy protocol). Each
 * value is picked for a reason of its own, and every field it does not
 * name is zero. The defaults are the same in either role.
 *
 * `scan_slot_tu` is filled with the default `timeframe_tu`, not left
 * to track it: a caller that changes `timeframe_tu` afterwards must
 * change `scan_slot_tu` with it, or clear it and let
 * rstx_bcast_start() apply the same rule. The two must be equal
 * (see struct rstx_bcast_config) and a follower start refuses them
 * otherwise.
 *
 * `scan_step_tu` and `action_slot_tu` are left ZERO, which is not the
 * same choice. Neither default is a constant of this protocol: the
 * step is derived from the discovery tail of the Core the instance is
 * started against and the slot from what an action slot has to hold
 * there, and this function is given no Core. Zero is how a caller asks
 * for the derived value, so leaving the fields alone is the right
 * thing rather than an omission.
 *
 * @param cfg  Configuration to initialize.
 */
void rstx_bcast_config_default(struct rstx_bcast_config *cfg);

/**
 * @brief Write the protocol's attributes to an idle instance.
 *
 * The binding of `PROTOCOL-MGMT-SET.request` for every attribute of
 * struct rstx_bcast_config at once. The instance holds a copy of
 * `config`, so nothing written to the caller's structure afterwards
 * reaches it, and holds it across every rstx_bcast_start() and
 * rstx_bcast_stop() until the next call replaces it: each start runs
 * the attributes held when it is made. The values are judged by the
 * start, which refuses one it cannot run; this call refuses only an
 * instance that is executing the protocol.
 *
 * An instance that has never been configured - zero-initialised, as
 * static storage is - holds every attribute zero, so it refuses every
 * rstx_bcast_data_request(), no request being of length zero, and every
 * rstx_bcast_start(), which refuses a zero reserved interval and reports
 * the refusal as any other start the device does not execute. A request held when the instance is
 * configured again stays held: it is the payload of no timeframe of a
 * run whose `payload_len` it does not match, and is replaced by the next
 * request, which is held to the `payload_len` configured.
 *
 * @param bcast  Protocol instance.
 * @param config The attributes; copied before the call returns.
 *
 * @return 0 where the attributes are held, -EINVAL where `bcast` or
 *         `config` is NULL, and -EBUSY where the instance is not in
 *         RSTX_BCAST_STATE_IDLE - started and not stopped, whether or not
 *         its run has terminated - or a rstx_bcast_start() of it is in
 *         progress, as it is in every callback that start makes, the TFC
 *         store's read and a refusal's report included; either leaves the
 *         attributes it holds and the run as they were.
 */
int rstx_bcast_configure(struct rstx_bcast *bcast,
			 const struct rstx_bcast_config *config);

/**
 * @brief Bind the protocol to an initialized Core instance and start
 *        it.
 *
 * The protocol becomes the Core event consumer: the application must
 * not issue Core commands after this call. TS nodes establish a local
 * TREF and start beaconing; followers start scanning.
 *
 * Core wakes the RAL bound to it wherever it needs radio time, so the
 * RAL may be in SLEEP when this is called. The protocol writes no
 * coreTuSize: it runs on the value Core holds, the application's where
 * one was written and Core's initial value otherwise.
 *
 * coreTxOffset is handled the other way round and deliberately: the
 * protocol WRITES it, to the smallest whole TU covering a reception's
 * guard ahead of the PTA, `coreRxGuard`, what the bound PHY airs ahead
 * of a PTA, `corePrePtaDuration` - the headers of a frame at the
 * window's early edge, which the radio listens for ahead of that edge -
 * and the drift room: the deviation the network's clock-rate bound,
 * `clock_accuracy_ppb`, allows over `resync_threshold` timeframes and
 * the flood's actions, which keeps a follower's window whole at its
 * early edge while it holds its lock. A value the application
 * configured beforehand is overwritten. The offset is a network
 * constant rather than a local setting - a node whose value differs
 * from its peers' arms its receive windows around a different instant
 * and hears nothing - so it belongs to whoever owns the grid, which
 * here is the protocol; for the same reason every node of a network
 * runs one `coreRxGuard`, one `resync_threshold` and one
 * `clock_accuracy_ppb`, whatever its own clock: a node's offset does
 * not follow Core's bound for its own crystal. On the simulator, whose
 * PTA appears on air with nothing ahead of it, the guard and the room
 * set it: three TU at the build's 800-tick guard, the default 120000
 * ppb bound and the default threshold and timeframe. On the nRF52 at
 * that guard, the default 488-tick TU, the same bound and the sample's
 * layout - its 64 TU slot and 1024 TU timeframe on Bluetooth LE 1M, its
 * 128 TU slot and 2048 TU timeframe on IEEE 802.15.4 - it is five TU on
 * Bluetooth LE 1M, whose 896 ticks of headers precede the PTA, on either
 * part, and eleven on IEEE 802.15.4, whose 3072 do, each protected or not.
 * The sample's doubled periods grow the room: seven TU on
 * Bluetooth LE 1M at 2048 TU and fourteen on IEEE 802.15.4 at 4096 TU.
 *
 * The binding of `PROTOCOL-MGMT-SCHED.request`: the start runs the
 * attributes rstx_bcast_configure() wrote to the instance beforehand,
 * the binding of `PROTOCOL-MGMT-SET.request`, and `sched->role` is the
 * `Role`. The return value is the binding's C
 * shape for whether the device executes the protocol: 0 wherever it
 * does, negative where it does not. A request it does not execute
 * raises `PROTOCOL-MGMT-TERM.indication` with `EARLY_TERMINATION`
 * through `cb`, once and as the last callback of the request - the
 * state reported being RSTX_BCAST_STATE_REFUSED and the instance left
 * RSTX_BCAST_STATE_IDLE - whether it was refused before its first
 * timeframe was scheduled or at that timeframe's opening; except a
 * start refused with -EBUSY because the instance already holds an
 * execution, which raises nothing and leaves that execution going on,
 * and a call with a NULL `bcast`, `core` or `sched` or a `role` that is
 * neither of the two, which is no request and is answered by its return
 * alone. One whose first timeframes end the instance before it returns
 * has executed, returns 0, and has reported that termination through
 * `cb`, once.
 *
 * The instance must be in RSTX_BCAST_STATE_IDLE - zero-initialised, as
 * static storage is, or returned there by rstx_bcast_stop() - and any
 * other is refused with -EBUSY before anything is touched, the running
 * instance and its Core left as they were: a start over a live run would
 * clear the state that owns its actions in Core's schedule. An instance
 * allocated on the stack holds whatever the stack held, so its caller
 * zeroes it first. The start clears the instance but for the record
 * callback rstx_bcast_frame_cb_set() registered on it, the attributes
 * rstx_bcast_configure() wrote and the latest rstx_bcast_data_request().
 * An instance never configured holds every attribute zero, and is
 * refused with -EINVAL as a zeroed configuration is.
 *
 * @param bcast     Caller-allocated protocol instance.
 * @param core      Initialized Core instance the protocol drives.
 * @param sched     The role, the network key and the callbacks;
 *                  required, and copied before the call returns. A
 *                  zero `role` is RSTX_BCAST_ROLE_TS. Of the configured
 *                  attributes a zero is refused in every count and
 *                  duration but `scan_step_tu`, whose zero derives the
 *                  step, `action_slot_tu`, whose zero derives the slot,
 *                  and `scan_slot_tu`, whose zero takes `timeframe_tu`,
 *                  so a zeroed configuration does not start at all;
 *                  `mode` takes zero as the legal value
 *                  RSTX_BCAST_GLOSSY. Fill the configuration through
 *                  rstx_bcast_config_default().
 * @param cb        Notification callback; may be NULL.
 * @param user_data Opaque pointer passed to each cb invocation, and to
 *                  `sched->data_cb`.
 *
 * @return 0 on success, negative on invalid arguments, an instance
 *         rstx_bcast_configure() never configured (-EINVAL), a node whose
 *         own clock-rate bound, Core's
 *         rstx_core_system_time_accuracy_get(), is wider than the
 *         configuration's `clock_accuracy_ppb` (-EINVAL, before the Core event sink is taken),
 *         a follower
 *         scan slot that is not the timeframe duration, a scan step
 *         outside its range, an action slot too short to hold a
 *         reception of one of its frames past the offset it writes and
 *         the receive guard - the frame whose PTA is at the window's
 *         late edge and Core's `coreRxRmarkerOffset` behind it, or the
 *         detection deadline where that is later -
 *         the part of Core's `coreActionLead` the offset does not
 *         cover, and the time this protocol and the
 *         application's callbacks take inside an end event,
 * whether the role
 *         transmits or
 *         receives in it, a derived action slot
 *         whose flood does not fit the timeframe, when the
 *         initial Core commands fail -
 *         where `protect` is set, the network key's write to
 *         `coreSecurityKey` and the `TRUE` written to
 *         `coreSecurityEnabled` among them, each returning what Core
 *         reported, which on a Core whose RAL has no cipher is the key
 *         write's refusal - or when the first timeframe could not be
 *         committed at all. An instance not in RSTX_BCAST_STATE_IDLE
 *         is refused with -EBUSY before anything is touched.
 * A start that finds Core's
 *         `coreSecurityEnabled` already `TRUE` is refused with
 *         -EALREADY before it writes the network key, whether or not
 *         `protect` is set. A start
 *         whose first cycle - a timesync node's flood timeframe, a
 *         follower's discovery step and window - would number a
 *         timeframe past the last value its Core's TFC holds, taking
 *         it back to 0, is refused with -EOVERFLOW before it writes
 *         anything, in either role, where `protect` is set; one that
 *         protects nothing is started and wraps it. A start whose
 *         read of `coreTimeframeCounter` Core leaves unanswered is
 *         refused with -EIO before it writes anything, whether or not
 *         `protect` is set. A start on a Core whose `coreUpcomingScheduleCapacity`
 *         is less than #RSTX_BCAST_SCHEDULE_ENTRIES is refused with
 *         -ENOSPC before it writes anything, in either role.
 *         Every failure returns the CorePackets the call created, and
 *         one found before the first commit leaves nothing scheduled,
 *         and protection off with its key removed where the start had
 *         written the key, so the same Core takes a corrected start. A
 *         first opening Core refuses - the timeframe, or the skip
 *         standing in for a first action it refused - leaves the instance
 *         RSTX_BCAST_STATE_IDLE and leaves in Core the timeframes
 *         committed ahead of the refusal, and rstx_core_init() is what
 *         clears them, as after a stall. Where `protect` is set and a
 *         slot the start scheduled stands ahead, it also leaves
 *         protection on and the network key installed: the `FALSE` the
 *         refusal writes meets that slot, which freezes Core's
 *         configuration, and it is not written again, so
 *         protection stays on until the application writes `FALSE` once
 *         the slot has ended, or until rstx_core_init().
 * A start whose first timeframes end the
 *         instance before the call returns has executed and returns 0:
 *         with the instance RSTX_BCAST_STATE_STALLED where none of their
 *         actions reached the radio until a bound stopped it,
 *         the instance then holding its CorePackets until
 *         rstx_bcast_stop() as after any stall, and, where `protect` is
 *         set, protection on with the network key installed until a
 *         `FALSE` is taken, which Core refuses while a slot the start
 *         scheduled stands ahead; and
 *         RSTX_BCAST_STATE_DONE or RSTX_BCAST_STATE_DONE_EARLY where they
 *         spend the whole reserved interval.
 */
int rstx_bcast_start(struct rstx_bcast *bcast, struct rstx_core *core,
		     const struct rstx_bcast_sched *sched,
		     rstx_bcast_cb_t cb, void *user_data);

/**
 * @brief Stop the protocol and return everything it holds.
 *
 * Cancels the action the run holds through `CORE_Cancel_Command` - one
 * at most, each slot being committed from the end of the one before
 * it - so nothing of the run goes on air after the stop, and a
 * transmission on air at the stop is cut; closes the run's last
 * timeframe with a skip over what its slots left; deletes every
 * CorePacket the instance created, releasing the RAL PacketBuffers
 * behind them; and hands the Core event sink back to the layer that
 * owned it before rstx_bcast_start(). The instance is
 * RSTX_BCAST_STATE_IDLE when the call returns, and its counters stay
 * readable.
 *
 * Where the run turned Core's protection on (`protect`), the stop gives
 * it back: after the cancel it writes `FALSE` to `coreSecurityEnabled`,
 * and where Core takes the write it removes the key, the RAL setting
 * every copy of it to zero before it reports the removal. Core refuses a
 * configuration write while a future slot stands, a skip included, and
 * after the cancel the remainder of the slot it ended, or a skip of the
 * run still ahead, stands until its interval has ended. So a stop called
 * from the application while the run's last timeframe stands returns
 * with protection on and the key installed, and a start on that Core is
 * refused until protection is off, which the application's own `FALSE`
 * write does once that timeframe has ended; a stop asked at an action's
 * end, which commits nothing more, or once the run's last timeframe has
 * ended, returns with the key gone. A run without protection cancels the
 * same way and writes nothing.
 *
 * The same Core takes the next rstx_bcast_start() once the stopped run's
 * last timeframe has ended and protection is off, without
 * rstx_core_init(): the skip the stop
 * scheduled leaves no timeframe of the run partly allocated, and it
 * freezes the start's configuration writes until it has ended. Where Core
 * refuses that skip, the stop requests it once more at once; where Core
 * refuses that request too, the stop still returns with the instance
 * IDLE and reports nothing, and the Core is recovered as after a stall.
 *
 * This is the first half of the documented recovery from a stall:
 * stop, `rstx_core_init` on the same still-IDLE RAL, then
 * rstx_bcast_start again. The Core re-init is what clears the
 * timeframes the stopped instance committed ahead of the clock, whose
 * entries stand until they have run, and this call is what keeps the
 * RAL buffer pool from draining one restart at a time.
 *
 * Safe on an instance that was never started, on one whose start
 * failed, and twice in a row.
 *
 * Safe from inside a protocol callback as well, and there it is
 * DEFERRED: a callback runs in the middle of the slot chain, which goes
 * on using the instance after the callback returns, so releasing
 * anything at that point would pull the ground out from under the chain
 * that called it. Asked from there, the release happens as that event
 * handler unwinds - the first moment no frame of the protocol is on the
 * stack - and the state reads IDLE from then on. Asked from the
 * notification of a beacon sent or of a first reception, or from a
 * payload's delivery, it also ends the slot chain there: nothing further
 * is committed, so the stop at the unwind finds the run holding no
 * action and nothing of it ahead, which in a protected run is where Core
 * takes the FALSE write and the key goes. Asked from a callback
 * rstx_bcast_start() makes before it returns - the first beacon's
 * payload, or the termination of first timeframes that ended the
 * instance - it is deferred the same way, to the moment the start
 * returns, and the start then runs no further callback of the instance.
 * Everywhere else the call is immediate, the report of the running or
 * scanning state the start makes as the last thing before it returns
 * included.
 *
 * What it does NOT do is clear the timeframes a stalled instance
 * committed ahead of the clock, which stand in Core until they have
 * run, so the recovery from a stall runs rstx_core_init() between the
 * stop and the next start.
 *
 * Implementation-level, not an OpenSTX primitive: the draft gives
 * the layer above no primitive that ends a protocol, and the stop is
 * not one of the protocol's terminations, so it reports none.
 *
 * @param bcast Protocol instance.
 */
void rstx_bcast_stop(struct rstx_bcast *bcast);

/**
 * @brief Hand the protocol the payload of the floods that follow.
 *
 * The binding of `PROTOCOL-DATA.request(Payload)`, with which the
 * Orchestration Layer of the `INITIATOR` provides the payload of its
 * floods. The instance holds the `Payload` of the latest request, and the
 * timesync node writes it into the first action of every flood timeframe
 * it opens, before that action is committed to Core: a timeframe carries
 * the latest request made before its first action was committed, its
 * relays the same octets, and a request made after that commit is the
 * payload of the next timeframe opened. Where no request has been made,
 * or the one held is of another length than the running configuration's
 * `payload_len`, the timeframe carries `payload_len` zero octets. The
 * protocol neither reads the content nor adds to it.
 *
 * A request is held to the `payload_len` rstx_bcast_configure() last
 * wrote, in every state of the instance: one of another length is
 * refused and leaves the request held before it, and an instance never
 * configured refuses every request. The request may be made before
 * rstx_bcast_start(), which keeps it, so that the first timeframe the
 * start opens carries it; rstx_bcast_stop() keeps it too, and so does a
 * configure, after which a request held at a length other than the new
 * `payload_len` is the payload of no timeframe until a request of that
 * length replaces it. A follower holds it and transmits nothing of it,
 * its `AscInitialPayload` being empty. Call it from the context Core's
 * events run in, which is where the opening that reads it runs.
 *
 * @param bcast   Protocol instance.
 * @param payload The `Payload`; copied before the call returns.
 * @param len     Its length in octets: the configured `payload_len`.
 *
 * @return 0 where the request is held, -EINVAL where `bcast` or
 *         `payload` is NULL, the instance has never been configured, or
 *         `len` is 0, exceeds the largest a CorePacket holds or is not
 *         the configured `payload_len`; a refused request leaves the one
 *         held before it.
 */
int rstx_bcast_data_request(struct rstx_bcast *bcast, const uint8_t *payload,
			    uint8_t len);

/**
 * @brief Read the current protocol state.
 *
 * Implementation-level, not an OpenSTX primitive (toy protocol).
 *
 * @param bcast Protocol instance.
 *
 * @return Current state.
 */
enum rstx_bcast_state rstx_bcast_state_get(const struct rstx_bcast *bcast);

/**
 * @brief Read the action slot the instance runs.
 *
 * The configuration's `action_slot_tu` as the last rstx_bcast_start()
 * that returned 0 took it, or, where that was 0, the slot the start
 * derived: the least whole number of TU holding what an action slot
 * has to on the Core and the build it runs on. 0 on an instance never
 * started.
 *
 * Implementation-level, not an OpenSTX primitive.
 *
 * @param bcast Protocol instance.
 *
 * @return The action slot duration in TU.
 */
uint32_t rstx_bcast_action_slot_tu_get(const struct rstx_bcast *bcast);

/**
 * @brief Copy the current protocol counters.
 *
 * Implementation-level, not an OpenSTX primitive (toy protocol).
 *
 * @param bcast Protocol instance.
 * @param out   Destination for the counter snapshot.
 */
void rstx_bcast_stats_get(const struct rstx_bcast *bcast,
			  struct rstx_bcast_stats *out);

/**
 * @brief Register a per-timeframe record callback, or clear it.
 *
 * Optional and separate from rstx_bcast_start(), because it observes
 * rather than configures: a build that does not trace pays for one
 * NULL check per timeframe. Recording itself is unconditional, so the
 * behaviour a trace shows is the behaviour every other build runs.
 *
 * It may be called before rstx_bcast_start() or after it: the start
 * keeps the registration the instance holds, so the records the start's
 * own chain closes before it returns - a first timeframe Core refused
 * whole, a stall inside the start - reach a callback registered before
 * it, which one registered after it misses. A registration before the
 * first start is made on a zero-initialised instance, which is the IDLE
 * one the start takes. A stop keeps it too, so an application that
 * restarts the protocol need not register again.
 *
 * Implementation-level, not an OpenSTX primitive (toy protocol).
 *
 * @param bcast     Protocol instance.
 * @param cb        Callback, or NULL to stop reporting.
 * @param user_data Opaque pointer handed back to cb.
 */
void rstx_bcast_frame_cb_set(struct rstx_bcast *bcast,
			     rstx_bcast_frame_cb_t cb, void *user_data);

/* ------------------------------------------------------------------ */
/* Instance definition (allocate, do not poke)                         */
/* ------------------------------------------------------------------ */

/**
 * @brief Protocol instance state.
 *
 * All fields are implementation-internal: allocate an instance and
 * pass it around, never poke. Defined here only so instances can live
 * in static storage.
 *
 * @note internal (every field)
 */
struct rstx_bcast {
	struct rstx_core *core;	/**< Driven Core instance. @note internal */
	/** The attributes the run executes: `conf` as the start took it,
	 *  with the slot and the scan window it derived. @note internal */
	struct rstx_bcast_config cfg;
	/** The attributes rstx_bcast_configure() last wrote, which the
	 *  start and stop keep; all zero on an instance never configured.
	 *  @note internal */
	struct rstx_bcast_config conf;
	/** Calls of rstx_bcast_start() on this instance in progress, a start
	 *  made from a callback of one included; a configure is refused
	 *  while it is nonzero. @note internal */
	uint8_t start_depth;
	/** What the start was given, its network key set to zero where it
	 *  is taken. @note internal */
	struct rstx_bcast_sched sched;
	rstx_bcast_cb_t cb;	/**< Notification callback. @note internal */
	void *user_data;	/**< Opaque pointer for cb. @note internal */

	enum rstx_bcast_state state;	/**< Current protocol state. @note internal */
	struct rstx_bcast_stats stats;	/**< Live counters. @note internal */

	/**
	 * Slot-0 CorePacket: the TS's beacon TX, a follower's scan and
	 * slot-0 RX. NULL before rstx_bcast_start() creates it and after a
	 * stop deletes it. @note internal
	 */
	struct rstx_core_packet *packet;
	/**
	 * Flood TX CorePacket (both roles): the payload the relays carry
	 * is written into it before each relay is committed, because the
	 * bound RX CorePacket cannot back a second action. One
	 * suffices - the chain keeps at most one action committed per
	 * node. NULL before rstx_bcast_start() creates it and after a
	 * stop deletes it.
	 * @note internal
	 */
	struct rstx_core_packet *flood_packet;
	/** TS: the CorePacket its listening slots use, kept apart from
	 *  the beacon's. NULL on a follower, and before rstx_bcast_start()
	 *  creates it and after a stop deletes it. @note internal */
	struct rstx_core_packet *flood_packet_alt;
	/** Capture for the synchronously answered `coreChannelMap` read:
	 * Core emits the end event into this instance's own sink,
	 *  so the value is taken there; a map write that would change
	 *  nothing is not issued at all.
	 *  @note internal */
	uint64_t map_seen;
	/** Capture for the synchronously answered `coreTimeframeCounter`
	 *  read, taken the way `map_seen` is; set past
	 *  every counter a frame can carry before each read, so a read
	 *  nothing answered reads as a cycle that would wrap.
	 *  @note internal */
	uint64_t tfc_seen;
	/** Capture for the synchronously answered `CORE_Tref_Get_Command`,
	 * taken the way `map_seen` is: the TREF a follower returning
	 *  to scanning sets again to release the TFC its Core holds.
	 * Valid iff `tref_seen_valid`. @note internal */
	rstx_system_instant_t tref_seen;
	/** The last `CORE_Tref_Get_Command` answered SUCCESS. @note internal */
	bool tref_seen_valid;
	/** A release of the held TFC the Core did not accept, owed until a
	 *  `CORE_Tref_Set_Command` issued for it is accepted and issued
	 *  again before each discovery window.
	 *  @note internal */
	bool tfc_release_owed;
	/**
	 * Short source address of the node that ORIGINATED the payload this
	 * timeframe's relays carry, taken from the reception that supplied
	 * it and passed as `src_addr` with every relay of it, so a flood
	 * carries one identity however many hops it takes. Meaningful only
	 * on a follower while `has_payload`.
	 * @note internal
	 */
	uint16_t relay_src_addr;
	/**
	 * The `Aux Sec` of the reception that supplied the payload this
	 * timeframe's relays carry, which every relay of it passes to Core
	 * as `aux_sec`: a relay is sealed under the seed of the frame it
	 * relays and airs that seed, so every frame of a flood carries the
	 * originator's. Meaningful only while `has_payload` and
	 * `relay_has_aux_sec`.
	 * @note internal
	 */
	uint8_t relay_aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
	/** The reception that supplied the payload carried `Aux Sec`.
	 *  @note internal */
	bool relay_has_aux_sec;
	/** The plaintext of the payload this timeframe's relays carry, as
	 *  it goes on air, kept where a reception supplied it or, on the TS,
	 *  where the beacon was written and before the beacon's commit,
	 *  and written into flood_packet before every relay is committed:
	 *  that packet is not the one the payload arrived in, so between
	 *  relays it holds what the node's last relay carried - the
	 *  previous timeframe's payload, or this timeframe's before a later
	 *  reception replaced it. Sized to the most a
	 *  CorePacket can hold on any PHY, which bounds every length a start
	 *  creates its CorePackets for. @note internal */
	uint8_t flood_payload[RSTX_CORE_MAX_DATA_LEN_LIMIT];
	uint8_t tx_pending;	/**< Transmissions spent in this timeframe, against cfg.ntx. @note internal */
	rstx_core_handle_t rx_handle;	/**< Follower: handle of the outstanding RX. @note internal */
	uint32_t tf_remaining_tu;	/**< TU left to allocate in the current timeframe. @note internal */
	uint32_t elapsed_tu;	/**< TU of the reserved interval already opened, against cfg.duration_tu. @note internal */
	uint8_t misses;	/**< Follower: consecutive missed receptions, held at UINT8_MAX once there. @note internal */
	/** Whether this run has handed its TFC store a value. @note internal */
	bool tfc_recorded;
	/** A reception carried a TFC from which the follower's next cycle
	 *  would number the counter's last value or past it, so the node
	 *  did not synchronize from it, or the TFC store did not keep the
	 *  TFC of the timeframe the node was to schedule: either way it
	 *  terminates at the next opening. @note internal */
	bool tfc_frame_spent;
	/** Protocol-issued Core schedule commands currently on the stack.
	 *  An end event emitted while this is nonzero concludes an action
	 *  the RAL refused at intake, not one the radio ran, so it is not
	 *  progress. @note internal */
	uint8_t commit_depth;
	/** Cycles opened since Core last reported the conclusion of one
	 *  of this protocol's actions other than in processing one of its
	 *  requests, the start's own included; the node stalls when it
	 *  reaches `cfg.max_refused_timeframes`.
	 *  @note internal */
	uint8_t commit_attempts;
	/** The flood chain is running inside the schedule command of the
	 *  opening that started it: Core refused the timeframe's first
	 *  action at its intake and the chain goes on from index 1 from
	 *  there. A timeframe whose every action Core refuses ends inside
	 *  that command, and the next opening it asks for is recorded in
	 *  `reopen` rather than made underneath it. @note
	 *  internal */
	bool chain_inline;
	/** An opening asked for while `chain_inline` held, made by the
	 *  opening in progress once its command has returned.
	 *  @note internal */
	bool reopen;
	/** The ASC of the flood timeframe opened last terminated early: the
	 *  budget spent or an action request refused with actions of the
	 *  flood left. Cleared by every
	 *  timeframe Core accepts, so a discovery cycle clears it; read where
	 *  the reserved interval ends. @note internal */
	bool asc_early;
	/** TU of the skip that ends the ASC at a refused action request,
	 *  covering the refused slot and the rest of the ASC, that Core
	 *  refused where the refusal requested it: it is requested again
	 *  first when the rest of the timeframe is. 0 where none is owed.
	 *  @note internal */
	uint32_t asc_skip_tu;
	/** A reception requested in the last action of a timeframe whose
	 *  ASC a refused action request ended is outstanding, and its
	 *  conclusion, whatever its status, closes that timeframe and opens
	 *  the next (flood_pace_commit). Cleared at that conclusion and by
	 *  every timeframe opened.
	 *  @note internal */
	bool pace_rx;
	/** A transition that opens a cycle - a lock to SYNCED, a return to
	 *  SCANNING - is reported once that cycle is open, and not where
	 *  the opening ended the instance.
	 *  @note internal */
	bool announce;
	/** Action requests this timeframe's flood chain has had refused.
	 *  Reset when a timeframe opens, so it counts within a frame and
	 *  not across the run; what crosses frames is `refused_frames`.
	 * @note internal */
	uint8_t frame_refusals;
	/** An action of this timeframe concluded with an outcome only a
	 *  radio that ran reports - a transmission's SUCCESS, a
	 *  reception's SUCCESS or ERROR_DETECTION_TIMEOUT. Reset when a
	 *  timeframe opens; the remainder closing the timeframe carries
	 *  the sleep permission only where it is set.
	 *  @note internal */
	bool frame_ran;
	/** The payload is held for the relays and may be transmitted. Set by
	 *  a reception, and for the TS by its own beacon; cleared when a
	 *  timeframe opens. It is what RoF keeps transmitting from after
	 *  it has stopped listening. @note internal */
	bool has_payload;
	/** The `Payload` of the latest `PROTOCOL-DATA.request`
	 *  (rstx_bcast_data_request()), which the timesync node writes into
	 *  the first action of every flood timeframe of its length it opens.
	 *  Kept by the start, at any length and refused or not, by the stop
	 *  and by a configure, as frame_cb is. @note internal */
	uint8_t data_req[RSTX_CORE_MAX_DATA_LEN_LIMIT];
	/** Octets in data_req; 0 where no request is held. @note internal */
	uint8_t data_req_len;
	rstx_bcast_frame_cb_t frame_cb;	/**< Per-timeframe record callback, or NULL. @note internal */
	void *frame_user;	/**< Opaque pointer for frame_cb. @note internal */
	/** The timeframe being executed; reported and cleared as the next
	 *  one opens, which is the one place every timeframe passes
	 *  through (frame_open). @note internal */
	struct rstx_bcast_frame frame;
	bool frame_started;	/**< frame holds a timeframe that has begun. @note internal */
	/**
	 * This scan cycle's grid step has been made and the discovery
	 * window it was made for is not committed yet. @note internal
	 *
	 * The step is what slides the discovery grid (scan_step_tu) and
	 * the two-window join bound rests on ONE step per window. Any
	 * rejection between the step and the window - the scan timeframe,
	 * the receive action, or the skip that closes the step timeframe -
	 * sends frame_open round its repair loop and back into
	 * scan_schedule; this says the step is already spent, so the retry
	 * commits the window it was made for instead of stepping twice.
	 * The retry costs a wasted timeframe, which is a whole number of
	 * timeframes and therefore no phase at all.
	 */
	bool scan_step_spent;
	/** Handle of the action Core has accepted and not yet concluded,
	 *  RSTX_CORE_HANDLE_INVALID when none; what rstx_bcast_stop()
	 *  cancels so the CorePackets behind it can be deleted.
	 *  @note internal */
	rstx_core_handle_t open_handle;
	/** Core event sink displaced by rstx_bcast_start(), restored by
	 *  rstx_bcast_stop(). @note internal */
	rstx_core_event_cb_t prev_cb;
	void *prev_user_data;	/**< Opaque pointer that went with prev_cb. @note internal */
	/** The instance holds the Core event sink and possibly
	 *  CorePackets, so rstx_bcast_stop() has something to return.
	 *  @note internal */
	bool attached;
	/** This start wrote the network key to `coreSecurityKey`, so a
	 *  refusal of the start, and the stop, owe Core a FALSE
	 *  `coreSecurityEnabled` write. @note internal */
	bool key_written;
	/** Frames of this protocol currently on the stack, counted at the
	 *  Core event sink and across rstx_bcast_start's first cycle. The
	 *  slot chain goes on using the instance
	 *  after an application callback returns, so a stop asked from
	 *  underneath it is deferred to the unwind. @note internal */
	uint8_t event_depth;
	/** A deferred rstx_bcast_stop() is owed, and is performed as
	 *  event_depth reaches zero. @note internal */
	bool stop_pending;
};

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_BCAST_H_ */
