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
 * in slot 0; every node then runs receive-then-transmit across the
 * remaining slots within a transmission budget, so what a node hears in
 * one slot it relays in the next. Followers scan until they hear a
 * frame Core will synchronize from - any frame on the carrier whose TUC
 * is a position inside the scan window's timeframe - synchronize their
 * TREF to it (CORE_Tref_Sync) and re-sync on their first reception of
 * each timeframe. No destination addressing and no provisioning - every
 * frame announces a short source address, a relay the originator's;
 * frame security is a build-time option, under which the start turns
 * Core's protection on and every frame carries the seed its nonce is
 * formed from in the Core header's `Aux Sec`.
 *
 * The API is the C binding of the Protocol Layer primitives the Protocol
 * layer draft gives a protocol, bound the way every RAL and Core
 * primitive is: rstx_bcast_start() is `PROTOCOL-MGMT-SCHED.request`, the
 * fields of struct rstx_bcast_config are the attributes
 * `PROTOCOL-MGMT-SET.request` writes, RSTX_BCAST_ROLE_TS and
 * RSTX_BCAST_ROLE_FOLLOWER are the roles INITIATOR and FORWARDER, the
 * state callback's terminal invocation is `PROTOCOL-MGMT-TERM.indication`
 * and the data callback is `PROTOCOL-DATA.indication`. The rest -
 * rstx_bcast_stop(), the counters and the per-timeframe record - is
 * implementation-level, not an OpenSTX primitive. So is the binding's
 * shape: a zeroed configuration field takes a default, which is how an
 * attribute left unset reads, and the record describes at most
 * #RSTX_BCAST_MAX_SLOTS slots. rstx-bcast is offered to the Protocol
 * layer draft as a specified protocol; some of its rules are offered
 * there and the rest stay local.
 *
 * The protocol is a pure consumer of the Core API: it issues commands
 * from Core event callbacks only and owns no timers. That is also why
 * it never leaves the Core schedule empty: a node's only wake-up is
 * the end event of an action it committed, so a failed commit is
 * retried at the failing intake and, if nothing can be committed at
 * all, reported as RSTX_BCAST_STATE_STALLED rather than left silent.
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
	 * the node has no wake-up left and stays deaf. Terminal for the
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
	 * stopped scheduling deliberately. Terminal and REPORTED, as
	 * `PROTOCOL-MGMT-TERM.indication` with `NORMAL_TERMINATION`,
	 * which is what separates it from going deaf: the liveness rule
	 * forbids leaving the Core schedule empty silently, not leaving
	 * it empty. The last timeframe is fully allocated before the
	 * instance stops, so the Core instance is left schedulable.
	 *
	 * Every instance reaches it at the end of the interval it
	 * reserves, and every protocol of the Protocol layer draft
	 * reserves one and terminates within it.
	 */
	RSTX_BCAST_STATE_DONE,
};

/**
 * @brief The `Reason` of `PROTOCOL-MGMT-TERM.indication` (protocols.md,
 *        Termination).
 */
enum rstx_bcast_term_reason {
	RSTX_BCAST_TERM_NONE = 0,	/**< Not a termination: the state is not terminal. */
	RSTX_BCAST_TERM_NORMAL,	/**< `NORMAL_TERMINATION`: the reserved interval ended. */
	RSTX_BCAST_TERM_EARLY,	/**< `EARLY_TERMINATION`: a protocol-specific early stop. */
};

/**
 * @brief The termination `Reason` a reported state carries.
 *
 * The state callback's invocation with a terminal state is this
 * binding's `PROTOCOL-MGMT-TERM.indication`: the protocol is the instance
 * the callback was registered for, and the `Reason` is this function of
 * the state - `NORMAL_TERMINATION` for RSTX_BCAST_STATE_DONE, the end of
 * the reserved interval, and `EARLY_TERMINATION` for
 * RSTX_BCAST_STATE_STALLED, the early stop this protocol specifies. Each
 * termination is reported
 * once, and no callback of the instance runs after it.
 * rstx_bcast_stop() and a start refused before its first timeframe is
 * scheduled report none, since neither is the termination of a protocol
 * that ran.
 *
 * @param state A state the callback reported.
 * @return The `Reason`, or RSTX_BCAST_TERM_NONE where the state is not
 *         terminal.
 */
enum rstx_bcast_term_reason rstx_bcast_term_reason(enum rstx_bcast_state state);

#ifdef CONFIG_READYSTX_SECURITY
/** @brief 1 in an image with the cipher compiled in, 0 without: the
 *         build condition the protocol's secured rules test. */
#define RSTX_BCAST_SECURED 1
#else
/** @brief 1 in an image with the cipher compiled in, 0 without. */
#define RSTX_BCAST_SECURED 0
#endif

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
	 * the life of this started instance - a return to discovery and
	 * a re-lock included, since nothing but a fresh start clears it.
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
	 * discovery, which carries it at the threshold, and the terminal
	 * reports - a declared interval run out, a stall - which carry it
	 * wherever it happened to be.
	 */
	uint32_t rx_missed_total;
	uint32_t resyncs;	/**< Follower: scan re-entries after sync loss. */
	/**
	 * Last beacon counter this node SENT or ACCEPTED. A reception
	 * declined for carrying no counter, or for a payload of another
	 * length, does not move it: the field is what an operator reads as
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
	 * whole run. A refused request
	 * costs the network the airtime of the slot it was for, and
	 * nothing else reports it: the slot degrades to a skip and the
	 * chain continues, so a node whose every flood slot is refused
	 * looks, in every other counter here, like one that simply heard
	 * nothing. `refused_frames` is what bounds it.
	 *
	 * A refusal that meets the OPENING instead - the timeframe itself,
	 * the skip standing in for a refused first action, a discovery
	 * window or the map write ahead of one - is not counted here: the
	 * opening is abandoned and retried, and `rearms` counts the retry.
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
	 * Receptions this node heard and did not synchronize from, on
	 * any of three grounds this one counter does not separate: the
	 * frame's Core header announced no timeframe counter at all,
	 * or its payload is not this protocol's length, either of which
	 * makes it not one of this protocol's frames; or Core refused the
	 * `CORE_Tref_Sync_Command` the reception was offered to, on
	 * grounds of its own. On the flood path a declined reception
	 * leaves the timeframe counting as a miss, and a run of misses is
	 * what drives the node back to scanning, where its Core holds no
	 * TFC and synchronizes from any frame; a scanning node keeps
	 * scanning and is met by the flood again. Nonzero on a running
	 * node means the node is hearing frames and not using them.
	 */
	uint32_t stale_syncs;
	uint8_t first_rx_slot;	/**< Slot index of the first reception in the
				 *   most recent timeframe (0xFF = none). */
};

struct rstx_bcast;

/**
 * @brief Notification callback type.
 *
 * Invoked on state changes and on every received beacon (follower) /
 * transmitted beacon (TS). Its invocation with a terminal state is the
 * binding of `PROTOCOL-MGMT-TERM.indication`, whose `Reason` is
 * rstx_bcast_term_reason() of that state: raised once per termination,
 * and the last invocation of any of the instance's callbacks.
 * The other invocations are implementation-level, not an OpenSTX
 * primitive. Runs from Core event context: cooperative, no blocking.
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
 * @brief Payload source callback type: the binding of the INITIATOR's
 *        `AscInitialPayload` (protocols.md, ASC Procedure).
 *
 * Invoked on the timesync node, which is this protocol's INITIATOR, at
 * the opening of every flood timeframe and before that timeframe's first
 * action is committed, to write the `len` octets the timeframe floods.
 * Their content is the application's and the protocol neither reads it
 * nor adds to it. A NULL source floods `len` zero octets. Runs from Core
 * event context, and from inside rstx_bcast_start() for the first
 * timeframe: cooperative, no blocking. Inside the start it runs between
 * the start's clock read and the first beacon's intake, so what it takes
 * is spent from the headroom the start anchored TREF by.
 *
 * Implementation-level binding of an OpenSTX parameter.
 *
 * @param bcast     Protocol instance.
 * @param payload   Where the timeframe's payload is written.
 * @param len       The configured `payload_len`: how many octets.
 * @param user_data Opaque pointer registered at rstx_bcast_start().
 */
typedef void (*rstx_bcast_payload_cb_t)(struct rstx_bcast *bcast,
					uint8_t *payload, uint8_t len,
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

/** @brief Flood slots a frame record can describe, matching the upper
 *         bound of CONFIG_READYSTX_BCAST_NSLOTS. */
#define RSTX_BCAST_MAX_SLOTS 32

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
					 *   this is the one that re-anchored TREF. */
	RSTX_BCAST_SLOT_LISTEN = 4,	/**< Listened to the deadline; nothing arrived. */
	RSTX_BCAST_SLOT_RX_ERROR = 5,	/**< Reception failed (corrupt frame, one cut
					 *   at its frame deadline, or a
					 *   submission the RAL refused - the spec's
					 *   RX end status set cannot tell them apart),
					 *   and a frame Core read as another system's,
					 *   which this protocol records
					 *   the same way. */
	RSTX_BCAST_SLOT_TX_ERROR = 6,	/**< Transmission did not complete. */
	RSTX_BCAST_SLOT_REFUSED = 7,	/**< Core refused the action at intake, so the
					 *   slot degraded to a skip. */
	RSTX_BCAST_SLOT_SCAN = 8,	/**< Whole-timeframe scan window, nothing arrived. */
	RSTX_BCAST_SLOT_SCAN_SYNC = 9,	/**< Scan window that caught a frame,
					 *   offered it to Core as a
					 *   synchronization source, and JOINED on
					 *   it. A window whose sync Core refused
					 *   is RSTX_BCAST_SLOT_SCAN_REFUSED, and
					 *   a scan reception this node itself
					 *   declined - on the counter it carries,
					 *   or for carrying none - is
					 *   RSTX_BCAST_SLOT_RX_STALE. */
	RSTX_BCAST_SLOT_SCAN_REFUSED = 11, /**< Scan window that caught a frame and
					 *   offered it, and whose
					 *   `CORE_Tref_Sync_Command` Core refused
					 *   for a rule of its own. The node
					 *   did NOT join: it stays scanning on
					 *   the counter it already held and is
					 *   met by the flood again. Separate
					 *   from SCAN_SYNC because a reader
					 *   counting joins out of a stored
					 *   record would otherwise count this
					 *   one, and separate from RX_STALE
					 *   because what declined it was Core
					 *   and not this node. Counted in
					 *   rstx_bcast_stats.stale_syncs like
					 *   every other declined reception. */
	RSTX_BCAST_SLOT_RX_STALE = 10,	/**< Received a frame this node declined as
					 *   a synchronization source, so it was not
					 *   synchronized from and not relayed: its
					 *   header announced no timeframe
					 *   counter, or its payload is not
					 *   this protocol's length, or - on a
					 *   flood reception - Core refused the
					 *   sync it was offered to. Counted in
					 *   rstx_bcast_stats.stale_syncs. */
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
 * @brief Protocol configuration.
 *
 * The protocol's attributes, the ones `PROTOCOL-MGMT-SET.request` writes
 * before the protocol is scheduled, with the two callbacks the
 * procedure's points of contact bind. A field left zero takes its
 * default, which is how this binding reads an attribute left unset:
 * binding shape rather than a rule of the protocol.
 *
 * Defaults (rstx_bcast_config_default): duration_tu 2^32 - 1,
 * timeframe_tu 1024, action_slot_tu 66, scan_slot_tu = timeframe_tu,
 * resync_threshold 10, max_refused_timeframes 16, payload_len 4, and
 * mode from the Kconfig choice. 1024 TU is this protocol's own pick
 * and not a departure from anything: no OpenSTX document fixes a
 * timeframe duration, and a short one lets the test suites cover many
 * timeframes cheaply. Zero-valued fields are replaced by the defaults
 * at rstx_bcast_start, except `duration_tu` and `payload_len`, whose
 * zeroes are refused.
 *
 * Constraints: scan_slot_tu must equal timeframe_tu for the follower's
 * grid to line up after synchronization (the TREF advance of the first
 * mirrored timeframe equals the scan timeframe's duration);
 * rstx_bcast_start rejects a follower configuration that breaks it,
 * which is one of the refusals the start makes; the record's width and
 * the discovery step's own range are two more. The scan RX slot is
 * committed with the discovery intent, which is what arms it as a
 * whole-slot detection window; the step range below is what keeps the
 * slot past that window's fit bound. scan_step_tu must be longer than
 * the tail Core leaves at the end of that slot, so that one step
 * clears the stretch the tail leaves uncovered, and no longer than
 * timeframe_tu less that tail, so the moved phase lands inside the
 * next window (see the field); rstx_bcast_start derives it from the
 * bound Core when it is zero and rejects a value outside that range.
 * The flood layout must fit its timeframe
 * (nslots * action_slot_tu <= timeframe_tu); rstx_bcast_start rejects
 * a configuration that does not.
 */
struct rstx_bcast_config {
	enum rstx_bcast_role role;	/**< Node role. */
	/**
	 * Protocol duration in TU: the protocol's `BCAST_DURATION`, the
	 * interval this instance reserves. Every timeframe it opens is
	 * charged to the interval, a retried opening's included, and the
	 * instance opens no cycle that would run past it: it stops
	 * scheduling, enters RSTX_BCAST_STATE_DONE and reports it.
	 * Zero is refused at start, and so is any interval shorter than
	 * the first cycle; rstx_bcast_config_default() fills the longest
	 * the field holds, 2^32 - 1 TU.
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
	 * beacons, or all of them and nothing in between - and never runs
	 * its misses to `resync_threshold`, so the failure is silent.
	 */
	uint32_t timeframe_tu;
	uint32_t action_slot_tu;	/**< Beacon slot duration in TU (default 66). */
	uint32_t scan_slot_tu;	/**< Follower scan RX slot duration in TU (default timeframe_tu). */
	/**
	 * How far a follower steps its scan grid between one discovery
	 * window and the next, in TU. Zero derives it from the bound
	 * Core at rstx_bcast_start, which is what a caller wants unless
	 * it is testing the rule itself.
	 *
	 * A scan window is a whole timeframe and Core covers only part of
	 * it - `rstx_core_scan_blind_ticks()` is what is left over - so a
	 * follower whose
	 * scan grid advanced by exactly one timeframe would put the
	 * uncovered stretch at the same phase forever: a beacon falling
	 * in it would be missed by every window, not just by one. The
	 * follower therefore inserts one skip-only timeframe of this
	 * length before each discovery window, which slides the whole
	 * scan grid against the network's.
	 *
	 * The range is what makes one step enough, and it is the stretch
	 * at both ends: a step longer than the stretch clears it, and a
	 * step no longer than `timeframe - stretch` lands the new phase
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
	uint8_t resync_threshold;	/**< Consecutive misses before rescanning (default 10). */
	/**
	 * The protocol's `BCAST_MAX_REFUSED_TIMEFRAMES` (default 16): how
	 * many consecutive timeframes may carry a refused action request,
	 * and how many timeframes may be opened with no action reaching the
	 * radio, before the node stops scheduling and reports
	 * RSTX_BCAST_STATE_STALLED, an EARLY_TERMINATION. The opening
	 * rstx_bcast_start makes counts. Zero takes the default, which is
	 * how this binding reads an attribute left unset.
	 */
	uint8_t max_refused_timeframes;
	/**
	 * Action slots per timeframe, slot 0 being the TS-initiated
	 * beacon. What a node does across them is `mode`'s: under
	 * Glossy it transmits in the slot after each reception it
	 * synchronized from and listens in the rest, under Robust
	 * Flooding it transmits from the payload it holds until its
	 * budget is spent and then stops. Either way it transmits at
	 * most `ntx` times per timeframe. On a one-hop bench with room
	 * for the alternation this puts the TS on even slots and the
	 * followers concurrently on odd slots until the budgets are
	 * spent, which is the synchronous transmission this protocol
	 * exists to exercise; a layout that leaves the alternation
	 * fewer actions than the budget asks for places fewer of them
	 * under Glossy. Whether an action stands between one flood's
	 * last transmission and the next flood's beacon is a question
	 * about the last SLOT rather than about the budget: a flood
	 * whose last slot is a transmission is followed by the next
	 * flood's beacon with nothing in between.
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
	 * Channels the flood hops over, as a set: bit `n` means channel
	 * `n` is in use. Zero is no hopping at all, which is the default
	 * and leaves the radio on whatever channel the application
	 * configured through the RAL.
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
	 * application's (`payload_cb`), and the frame carries nothing
	 * else behind the Core header but, where a cipher is compiled in,
	 * the integrity code the seal appends.
	 *
	 * Zero is refused at start rather than defaulted, because a flood
	 * with no payload is not one this protocol runs. The start creates
	 * its CorePackets with this length as their `max_data_len`, so a
	 * length the bound PHY cannot carry behind the largest Core header
	 * ends Core's create with ERROR_INVALID_VALUE and the start with
	 * it. rstx_bcast_config_default() fills 4.
	 */
	uint8_t payload_len;
	/** The timesync node's payload source, asked at every flood
	 *  opening; NULL floods zeros. Not an attribute but the binding of
	 *  `AscInitialPayload` (rstx_bcast_payload_cb_t). A follower
	 *  originates nothing and never calls it. */
	rstx_bcast_payload_cb_t payload_cb;
	/** A follower's `PROTOCOL-DATA.indication`, or NULL. Not an
	 *  attribute but the binding of the primitive
	 *  (rstx_bcast_data_cb_t). The timesync node never calls it. */
	rstx_bcast_data_cb_t data_cb;
};

/**
 * @brief Fill cfg with the defaults for the given role.
 *
 * Implementation-level, not an OpenSTX primitive.
 *
 * `scan_slot_tu` is filled with the default `timeframe_tu`, not left
 * to track it: a caller that changes `timeframe_tu` afterwards must
 * change `scan_slot_tu` with it, or clear it and let
 * rstx_bcast_start() apply the same rule. The two must be equal
 * (see struct rstx_bcast_config) and a follower start refuses them
 * otherwise.
 *
 * `scan_step_tu` is left ZERO, which is not the same choice. Its
 * default is not a constant of this protocol: it is derived from the
 * discovery tail of the Core the instance is started against, and this
 * function is given no Core. Zero is how a caller asks for the derived
 * value, so leaving the field alone is the right thing rather than an
 * omission.
 *
 * @param cfg  Configuration to initialize.
 * @param role Role to configure for.
 */
void rstx_bcast_config_default(struct rstx_bcast_config *cfg,
			       enum rstx_bcast_role role);

/**
 * @brief Bind the protocol to an initialized Core instance and start
 *        it.
 *
 * The protocol becomes the Core event consumer: the application must
 * not issue Core commands after this call. TS nodes establish a local
 * TREF and start beaconing; followers start scanning.
 *
 * Core wakes the RAL bound to it wherever it needs radio time, so the
 * RAL may be in SLEEP when this is called. coreTuSize handling is
 * the protocol's job: if the attribute is still unset (reads 0), the
 * protocol sets 488 radio ticks per TU (16 MHz / 32768 Hz); a value the
 * application configured beforehand is kept.
 *
 * coreTxOffset is handled the other way round and deliberately: the
 * protocol WRITES it, to the floor the bound PHY imposes
 * (rstx_core_tx_offset_floor_tu()), and a value the application
 * configured beforehand is overwritten. The offset is a network
 * constant rather than a local setting - a node whose value differs
 * from its peers' arms its receive windows around a different instant
 * and hears nothing - so it belongs to whoever owns the grid, which
 * here is the protocol. Zero on a platform whose PTA appears on air
 * with nothing ahead of it, so this changes nothing on the simulator.
 *
 * The binding of `PROTOCOL-MGMT-SCHED.request`: `config` carries the
 * attributes `PROTOCOL-MGMT-SET.request` would have written beforehand,
 * and `config->role` the `Role`. A start refused before its first
 * timeframe is scheduled reports no termination, having scheduled
 * nothing; one whose first timeframes end the instance before it
 * returns has reported that termination through `cb`, once.
 *
 * The instance must not already be running: this call zeroes it before
 * it reads anything, because a caller-allocated instance may hold
 * nothing but stack garbage, so it cannot tell a fresh one from a live
 * one. Starting over a live instance abandons its CorePackets;
 * rstx_bcast_stop() first.
 *
 * @param bcast     Caller-allocated protocol instance.
 * @param core      Initialized Core instance the protocol drives.
 * @param config    Configuration; required. Zeroed fields select the
 *                  defaults, except `role` and `mode`, whose zeroes
 *                  are legal values this call cannot tell from unset:
 *                  zero is RSTX_BCAST_ROLE_TS, so a zeroed config
 *                  starts a timesync node, and zero is
 *                  RSTX_BCAST_GLOSSY, so it floods Glossy whichever
 *                  mode the image was built for - and except
 *                  `duration_tu` and `payload_len`, whose zeroes are
 *                  refused, so a zeroed config does not start at all.
 *                  Fill the struct through
 *                  rstx_bcast_config_default().
 * @param cb        Notification callback; may be NULL.
 * @param user_data Opaque pointer passed to each cb invocation, and to
 *                  the config's `payload_cb` and `data_cb`.
 *
 * @return 0 on success, negative on invalid arguments, a follower
 *         scan slot that is not the timeframe duration, a scan step
 *         outside its range, a receive slot Core would not run,
 *         when the initial Core commands fail - in a build with a cipher,
 *         the network key's write to `coreSecurityKey` and the `TRUE`
 *         written to `coreSecurityEnabled` among them, each returning
 *         what Core reported - or when the first timeframe could not be
 *         committed at all. In a build with a cipher a start that finds
 *         Core's `coreSecurityEnabled` already `TRUE` is refused with
 *         -EALREADY before it writes anything. Every failure returns the
 *         CorePackets the call created, and one found before the first
 *         commit leaves nothing scheduled, and protection off with its
 *         key removed where the start had written the key, so the same
 *         Core takes a corrected start. A first opening Core refuses -
 *         the timeframe, or the skip standing in for a first action it
 *         refused - leaves the instance RSTX_BCAST_STATE_IDLE, and first
 *         timeframes none of whose actions reached the radio until the
 *         bound leave it RSTX_BCAST_STATE_STALLED; each leaves in Core
 *         the timeframes committed ahead of the refusal, and
 *         rstx_core_init() is what clears them, as after a stall. Where
 *         those timeframes spend the whole reserved interval instead, the
 *         call returns 0 with the instance RSTX_BCAST_STATE_DONE.
 */
int rstx_bcast_start(struct rstx_bcast *bcast, struct rstx_core *core,
		     const struct rstx_bcast_config *config,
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
 * In a build with a cipher the run turned Core's protection on, and the
 * stop turns it off: after the cancel it writes `FALSE` to
 * `coreSecurityEnabled`, Core removes the key, and the RAL sets every
 * copy of it to zero before it reports the removal. Core refuses a
 * configuration write only while an action slot is upcoming, and the
 * cancel leaves none of the run's: the remainder of the slot it ended,
 * and a skip of the run still ahead, are skips, which freeze nothing.
 * So the stop returns with protection off and the key gone, in every
 * phase of the run. Where Core refuses the write anyway - a RAL busy
 * with another client's operation - the stop returns all the same,
 * protection stays on with the key installed, and a start on that Core
 * is refused until protection is off. A build without a cipher cancels
 * the same way and writes nothing.
 *
 * The same Core takes the next rstx_bcast_start() straight away,
 * without rstx_core_init(): the skip the stop scheduled leaves no
 * timeframe of the run partly allocated and freezes nothing the start
 * writes, and the next run's first timeframe follows the stopped run's
 * last.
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
 * DEFERRED: a callback runs in the middle of the slot chain, which
 * goes on using the instance after the callback returns, so releasing
 * anything at that point would pull the ground out from under the
 * chain that called it. Asked from there, the release happens as that
 * event handler unwinds - the first moment no frame of the protocol is
 * on the stack - and the state reads IDLE from then on. Asked from the
 * notification of a beacon sent or of a first reception, or from a
 * payload's delivery, it also ends the slot chain there: nothing
 * further is committed, so the stop at the unwind finds the run holding
 * no action and nothing of it ahead, which in a build with a cipher is
 * where Core takes the FALSE write and the key goes. Everywhere else
 * the call is immediate. It is not legal from inside
 * rstx_bcast_start(), which has not finished taking what this would
 * give back.
 *
 * What it does NOT do is clear the timeframes a stalled instance
 * committed ahead of the clock, which stand in Core until they have run,
 * so the recovery from a stall runs rstx_core_init() between the stop
 * and the next start.
 *
 * Implementation-level, not an OpenSTX primitive: the draft gives
 * the layer above no primitive that ends a protocol, and the stop is
 * not one of the protocol's terminations, so it reports none.
 *
 * @param bcast Protocol instance.
 */
void rstx_bcast_stop(struct rstx_bcast *bcast);

/**
 * @brief Read the current protocol state.
 *
 * Implementation-level, not an OpenSTX primitive.
 *
 * @param bcast Protocol instance.
 *
 * @return Current state.
 */
enum rstx_bcast_state rstx_bcast_state_get(const struct rstx_bcast *bcast);

/**
 * @brief Copy the current protocol counters.
 *
 * Implementation-level, not an OpenSTX primitive.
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
 * Call it AFTER rstx_bcast_start(), which zeroes the instance - it
 * cannot read a registration out of memory the caller has not
 * initialized. Nothing is missed by doing so: the first record is
 * reported when the SECOND timeframe opens. A stall's documented
 * recovery is a stop and a re-init (rstx_bcast_stop), so an application
 * that restarts the protocol registers again.
 *
 * Implementation-level, not an OpenSTX primitive.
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
	struct rstx_bcast_config cfg;	/**< Effective configuration. @note internal */
	rstx_bcast_cb_t cb;	/**< Notification callback. @note internal */
	void *user_data;	/**< Opaque pointer for cb. @note internal */

	enum rstx_bcast_state state;	/**< Current protocol state. @note internal */
	struct rstx_bcast_stats stats;	/**< Live counters. @note internal */

	/**
	 * Slot-0 CorePacket: the TS's beacon TX, a follower's scan and
	 * slot-0 RX. @note internal
	 */
	struct rstx_core_packet *packet;
	/**
	 * Flood TX CorePacket (both roles): the payload the relays carry
	 * is written into it before each relay is committed, because the
	 * bound RX CorePacket cannot back a second action.
	 * One suffices - the chain keeps at most one action committed
	 * per node. @note internal
	 */
	struct rstx_core_packet *flood_packet;
	/** TS: the CorePacket its listening slots use, kept apart from
	 *  the beacon's. @note internal */
	struct rstx_core_packet *flood_packet_alt;
	/** Capture for the synchronously answered `coreTimeframeCounter`
	 *  read: Core emits the end event into this instance's own sink,
	 *  so the value is taken there and returned by
	 *  core_timeframe_counter. @note internal */
	uint64_t tfc_seen;
	/** Capture for the synchronously answered `coreChannelMap` read,
	 *  taken the way `tfc_seen` is: a map write that would change
	 *  nothing is not issued at all. @note internal */
	uint64_t map_seen;
	/** Capture for the synchronously answered `CORE_Tref_Get_Command`,
	 *  taken the way `tfc_seen` is: the TREF a follower returning to
	 *  scanning sets again to release the TFC its Core holds. Valid iff
	 *  `tref_seen_valid`. @note internal */
	rstx_system_instant_t tref_seen;
	/** The last `CORE_Tref_Get_Command` answered SUCCESS. @note internal */
	bool tref_seen_valid;
	/**
	 * Short source address of the node that ORIGINATED the payload
	 * this timeframe's relays carry, taken from the reception that
	 * supplied it and passed as `src_addr` with every relay of it, so a
	 * flood carries one identity however many hops it takes.
	 * Meaningful only on a follower while `has_payload`. @note internal
	 */
	uint16_t relay_src_addr;
	/**
	 * The `Aux Sec` of the reception that supplied the payload this
	 * timeframe's relays carry, which every relay of it passes to Core
	 * as `aux_sec`: a relay is sealed under the seed of the frame it
	 * relays and airs that seed, so every frame of a flood carries the
	 * originator's. Meaningful only while `has_payload` and
	 * `relay_has_aux_sec`. @note internal
	 */
	uint8_t relay_aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
	/** The reception that supplied the payload carried `Aux Sec`.
	 *  @note internal */
	bool relay_has_aux_sec;
	/** The plaintext of the payload this timeframe's relays carry, as
	 *  it goes on air, kept where a reception supplied it or, on the TS,
	 *  where the beacon was written and before the beacon's commit,
	 *  and written into flood_packet before every relay is committed:
	 *  that packet is not the one the payload arrived in, so what it
	 *  holds between relays is the previous timeframe's payload rather
	 *  than this one's. Sized to the most a CorePacket can hold on any
	 *  PHY, which bounds every length a start creates its CorePackets
	 *  for. @note internal */
	uint8_t flood_payload[RSTX_CORE_MAX_DATA_LEN_LIMIT];
	uint8_t tx_pending;	/**< Transmissions spent in this timeframe, against cfg.ntx. @note internal */
	rstx_core_handle_t rx_handle;	/**< Follower: handle of the outstanding RX. @note internal */
	uint32_t tf_remaining_tu;	/**< TU left to allocate in the current timeframe. @note internal */
	uint32_t elapsed_tu;	/**< TU of the reserved interval already opened, against cfg.duration_tu. @note internal */
	uint8_t misses;	/**< Follower: consecutive missed receptions. @note internal */
	/** Protocol-issued Core schedule commands currently on the stack.
	 *  An end event emitted while this is nonzero concludes an action
	 *  the RAL refused at intake, not one the radio ran, so it is not
	 *  progress. @note internal */
	uint8_t commit_depth;
	/** Timeframe openings since the last action that reached the
	 *  radio, the start's own included; the node stalls when it
	 *  reaches `cfg.max_refused_timeframes`. @note internal */
	uint8_t commit_attempts;
	/** The flood chain is running inside the schedule command of the
	 *  opening that started it: Core refused the timeframe's first
	 *  action at its intake and the chain goes on from index 1 from
	 *  there. A timeframe whose every action Core refuses ends inside
	 *  that command, and the next opening it asks for is recorded in
	 *  `reopen` rather than made underneath it. @note internal */
	bool chain_inline;
	/** An opening asked for while `chain_inline` held, made by the
	 *  opening in progress once its command has returned.
	 *  @note internal */
	bool reopen;
	/** A transition that opens a cycle - a lock to SYNCED, a return to
	 *  SCANNING - is reported once that cycle is open, and not where
	 *  the opening ended the instance. @note internal */
	bool announce;
	/** Action requests this timeframe's flood chain has had refused.
	 *  Reset when a timeframe opens, so it counts within a frame and
	 *  not across the run; what crosses frames is `refused_frames`.
	 *  @note internal */
	uint8_t frame_refusals;
	/** An action of this timeframe concluded with an outcome only a
	 *  radio that ran reports - a transmission's SUCCESS, a
	 *  reception's SUCCESS or ERROR_DETECTION_TIMEOUT. Reset when a
	 *  timeframe opens; the remainder closing the timeframe carries
	 *  the sleep permission only where it is set. @note internal */
	bool frame_ran;
	/** The payload is held for the relays and may be transmitted. Set by
	 *  a reception, and for the TS by its own beacon; cleared when a
	 *  timeframe opens. It is what RoF keeps transmitting from after
	 *  it has stopped listening. @note internal */
	bool has_payload;
	rstx_bcast_frame_cb_t frame_cb;	/**< Per-timeframe record callback, or NULL. @note internal */
	void *frame_user;	/**< Opaque pointer for frame_cb. @note internal */
	/** The timeframe being executed; reported and cleared as the next
	 *  one opens, which is the one place every timeframe passes
	 *  through. @note internal */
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
	 *  Core event sink. The slot chain goes on using the instance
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
