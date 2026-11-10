/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core instance definition.
 *
 * Defines struct rstx_core so applications and tests can allocate Core
 * instances in static storage. The behavioral API lives in
 * readystx/core.h, which keeps the type opaque; include this header
 * only where an instance is defined. Fields are internal: allocate and
 * pass around, never poke (same contract as struct rstx_ral in
 * readystx/ral_port.h).
 *
 * Everything in this header is implementation-level, not an OpenSTX
 * primitive surface.
 */

#ifndef READYSTX_CORE_TYPES_H_
#define READYSTX_CORE_TYPES_H_

#include <readystx/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fallbacks keep this header parseable outside a Kconfig build. */
#ifndef CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY
/** @brief Kconfig fallback for the upcoming schedule capacity. */
#define CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY 8
#endif
#ifndef CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY
/** @brief Kconfig fallback for the expired retention capacity. */
#define CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY 2
#endif
#ifndef CONFIG_READYSTX_PACKET_POOL_SIZE
/** @brief Kconfig fallback for the CorePacket pool size. */
#define CONFIG_READYSTX_PACKET_POOL_SIZE 4
#endif

/** @brief `coreUpcomingScheduleCapacity` (core-overview.md "Schedule
 *         capacity"): maximum not-yet-completed schedule entries. */
#define RSTX_CORE_UPCOMING_CAP CONFIG_READYSTX_UPCOMING_SCHEDULE_CAPACITY
/** @brief `coreExpiredScheduleCapacity` (core-overview.md "Schedule
 *         capacity"): completed receive commands retained for
 *         `CORE_Tref_Sync_Command`. */
#define RSTX_CORE_EXPIRED_CAP  CONFIG_READYSTX_EXPIRED_SCHEDULE_CAPACITY
/** @brief Number of CorePacket pool slots per Core instance.
 *         Implementation-level, not an OpenSTX primitive: Core provides
 *         the `buffer_data` of every CorePacket's PacketBuffer, and
 *         this binding takes it from a fixed pool inside the Core
 *         instance, so Core allocates nothing at run time. A build
 *         reaches at most `RSTX_RAL_BUFFER_POOL_SIZE` of these,
 *         whatever this is set to. */
#define RSTX_CORE_PACKET_POOL  CONFIG_READYSTX_PACKET_POOL_SIZE

/** @brief The largest `max_data_len` a `CORE_Packet_Create_Command` of
 *         this binding can succeed for, on any PHY the RAL accepts:
 *         `RSTX_RAL_PSDU_POSITIONS`, the largest `PHY_MAX_PSDU_LENGTH` a
 *         port may declare, less `RSTX_CORE_HDR_SIZE_MAX`, the `L` the
 *         Valid Range subtracts with `M` and `F`. A client sizes a copy
 *         of a CorePacket's payload by it. Implementation-level, not an
 *         OpenSTX primitive. */
#define RSTX_CORE_MAX_DATA_LEN_LIMIT \
	(RSTX_RAL_PSDU_POSITIONS - RSTX_CORE_HDR_SIZE_MAX)

/** @brief Octets of a pool slot reserved beyond the largest PSDU, for the
 *         RAL's `bufferSpaceMargin`. Implementation-level, not an OpenSTX
 *         primitive: Core does not choose the margin and reads it at
 *         initialisation, so a slot is sized for a margin of up to this
 *         many octets, and a create whose region needs more is one Core
 *         cannot allocate. */
#define RSTX_CORE_PACKET_BUF_MARGIN 32
/** @brief Octet region backing one pool slot: the largest PSDU any PHY
 *         the RAL accepts carries, `RSTX_RAL_PSDU_POSITIONS`, plus the
 *         margin reserve. A CorePacket's `buffer_data` is the first
 *         `L + max_data_len + F + bufferSpaceMargin` octets of its
 *         slot, and the Valid Range of `max_data_len` keeps
 *         `L + max_data_len + F` within the PHY's maximum, so every
 *         `max_data_len` in that range fits a slot while the margin
 *         fits the reserve. */
#define RSTX_CORE_PACKET_BUF_SIZE \
	(RSTX_RAL_PSDU_POSITIONS + RSTX_CORE_PACKET_BUF_MARGIN)

/**
 * @brief Kind of an upcoming schedule entry.
 *
 * Skips have no representation: they complete at intake and later
 * slot targets are precomputed absolute radio times, so removal
 * cannot affect execution.
 *
 * @note internal
 */
enum rstx_core_entry_kind {
	RSTX_CORE_ENTRY_TIMEFRAME = 0,	/**< Timeframe start marker. */
	RSTX_CORE_ENTRY_TX,		/**< TX action slot. */
	RSTX_CORE_ENTRY_RX,		/**< RX action slot. */
};

/**
 * @brief Upcoming schedule ring entry.
 *
 * @note internal (every field)
 */
struct rstx_core_entry {
	uint8_t kind;	/**< enum rstx_core_entry_kind. @note internal */
	bool submitted;	/**< Entry holds the one outstanding RAL command. @note internal
	 */
	/** The RAL took the slot's command, so it ran the slot on the grid
	 *  it was armed on and the end of its interval stays there, through
	 *  every move a synchronization or a Set makes, until the entry
	 *  retires, whether its action concluded before the move or after.
	 *  @note internal */
	bool off_grid;
	/** The action is ready to submit: a reception from its acceptance,
	 *  a transmission once the accepting call has declared its
	 *  partition, written its header and marked it, which it does after
	 *  the status that accepts it.
	 *  @note internal */
	bool prepared;
	/** The action's partition asks for protection - a transmission's
	 *  declared at its acceptance, a reception's at its submission -
	 *  so its submission supplies a nonce, and a reception's frame is
	 *  held to `Security Enabled` set, where an unprotected one is
	 *  held to it clear.
	 *  @note internal */
	bool secured;
	/** Core refused this reception's frame itself, at the data event of
	 *  its header - the header check refused it, or Core could not read
	 *  the header or commit the nonce - by cancelling its RAL command, so
	 *  the `CANCELLED` that command ends with concludes the action
	 *  `ERROR_RX_FAILED` rather than `CANCELLED`. Meaningless for a
	 *  transmission. @note internal */
	bool refused;
	/** The window of permitted skips accepted since the previous
	 *  action, which this action is the next scheduled after: Core may
	 *  sleep the radio across it and wakes it for this action. Cleared
	 *  once the window has been slept or passed. @note internal */
	bool has_sleep;
	/** System instant the window begins at: the first permitted
	 *  skip's slot start. Moved with the grid.
	 *  @note internal */
	rstx_system_instant_t sleep_s_sys;
	/** System instant the window ends at: the last permitted skip's
	 *  slot end. Moved with the grid. @note internal */
	rstx_system_instant_t sleep_e_sys;
	/** The window's end in radio time, the same grid instant.
	 *  @note internal */
	rstx_ral_instant_t sleep_e_radio;
	/**
	 * The action's lifecycle has closed but the TU interval its slot
	 * was allocated has not ended: the entry counts against
	 * `coreUpcomingScheduleCapacity` until it has, judged at the next
	 * scheduling command's intake as every grid instant is. Never set
	 * on a timeframe start.
	 * @note internal
	 */
	bool concluded;
	/**
	 * A timeframe start whose timeframe a later one has been
	 * scheduled after; with its interval ended and no action of its
	 * timeframe still open, the marker has run to completion.
	 * Meaningless for a slot. @note internal
	 */
	bool superseded;
	/**
	 * Absolute radio instant at which the entry's TU interval ends:
	 * the slot's own, or the timeframe's for a start marker. Moved
	 * with the grid by a synchronization or a Set unless the RAL has
	 * taken the slot's operation (`off_grid`), and by the difference
	 * a measured sleep finds while the entry is not submitted.
	 * @note internal
	 */
	rstx_ral_instant_t end_radio;
	/**
	 * The same instant in system time, against which a scheduling
	 * intake asks whether the entry has run to completion and the
	 * configuration freeze asks whether the remainder of a
	 * cancelled slot has ended, each compared as every grid
	 * instant is. Moved with the grid as `end_radio` is.
	 * @note internal
	 */
	rstx_system_instant_t end_sys;
	rstx_core_handle_t handle;	/**< Command handle; TX/RX only. @note internal */
	uint32_t duration_tu;	/**< Slot duration in TU. @note internal */
	uint32_t start_tuc;	/**< Slot start TUC within its timeframe. @note internal */
	/**
	 * Generation of the timeframe this slot belongs to, taken when
	 * the slot was accepted. A later timeframe may be accepted
	 * while this slot is still pending, which advances TREF, so
	 * the generation standing when the slot completes is not
	 * necessarily its own. @note internal
	 */
	uint32_t tf_gen;
	/**
	 * The radio TREF of the timeframe this slot belongs to, on this
	 * node's grid: taken when the slot was accepted and moved with
	 * every correction of that grid afterwards, submitted or not, so a
	 * synchronization from the reception it becomes can say how far the
	 * sender's timeframe sits from this node's. For a timeframe's start
	 * marker it is that timeframe's own TREF, which TREF refers to once
	 * the timeframe begins.
	 * @note internal
	 */
	rstx_ral_instant_t tf_tref_radio;
	/**
	 * A timeframe start marker's TREF in system time, expressed when
	 * the timeframe was scheduled as TREF is and moved with the grid,
	 * and re-expressed by a synchronization; what
	 * `CORE_Tref_Get_Command` answers once that timeframe has begun.
	 * Meaningless for a slot.
	 * @note internal
	 */
	rstx_system_instant_t tf_tref_sys;
	/**
	 * The NETWORK's number of the timeframe this slot belongs to: its
	 * TFC (thirty-two bits). A transmission takes it when it is
	 * accepted and keeps it: the header it writes then carries it, a
	 * later change of the TFC rewrites nothing of that header, and
	 * the channel is selected from the number the frame airs. A
	 * reception takes it when it is submitted, as Core numbers the
	 * reception's timeframe then, for its channel and for a nonce
	 * committed with the command, and again where its nonce is built
	 * and its header checked later. Kept beside `tf_gen` and for the
	 * same reason: a later timeframe may be accepted while this slot
	 * is still queued, so the counter standing when the slot is armed
	 * is not necessarily its own.
	 * @note internal
	 */
	uint64_t tfc;
	/**
	 * The nonce of a protected transmission, fixed at its acceptance:
	 * built from `src_addr` or `coreShortAddress`, from `aux_sec` or the
	 * IV seed Core held then, from the slot's TFC and from its TUC, and
	 * supplied as the transmission's `nonce` at its submission.
	 * Meaningless for an unprotected transmission and for any other
	 * entry kind.
	 * @note internal
	 */
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	rstx_ral_instant_t target_radio;	/**< Absolute PTA target in radio time. @note internal
	 */
	struct rstx_core_packet *packet;	/**< Bound CorePacket; TX/RX only. @note internal */
	/**
	 * The receive intent of an RX slot: TRUE where the client
	 * scheduled the slot to find a network rather than to receive a
	 * transmission it expects, which selects the whole-slot
	 * detection window. Always false for a TX entry. @note internal
	 */
	bool discovery;
	/**
	 * The `frame_control` of an RX slot's command: the Frame Control
	 * field of the protected frame the reception expects, whose header
	 * is the authenticated region of the partition it declares while
	 * `coreSecurityEnabled` is TRUE. 0 where the command gave none;
	 * meaningless for a TX entry.
	 * @note internal
	 */
	uint16_t frame_control;
	/** The `src_addr` an RX slot's command gave, valid iff
	 *  `rx_has_src_addr`: the short source address its nonce takes where
	 *  the frame carries none. @note internal */
	uint16_t rx_src_addr;
	/** The RX slot's command gave `src_addr`. @note internal */
	bool rx_has_src_addr;
	/** The `aux_sec` an RX slot's command gave, valid iff
	 *  `rx_has_aux_sec`: the IV seed its nonce takes where the frame
	 *  carries no `Aux Sec`. @note internal */
	uint8_t rx_aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
	/** The RX slot's command gave `aux_sec`. @note internal */
	bool rx_has_aux_sec;
	/** A protected reception's nonce takes Core's own TFC and TUC - the
	 *  slot's `tfc` and `pta_tuc` - and its frame is held to them, Core
	 *  holding a TFC: read when the reception is submitted, for a nonce
	 *  committed with the command, and again where the nonce is built
	 *  and the header checked later.
	 *  @note internal */
	bool rx_own_time;
	/** A protected reception's nonce was committed with its command,
	 *  every value of it being known before the frame arrived, so its
	 *  header is checked after the RAL reports SUCCESS rather than at a
	 *  data event. @note internal */
	bool rx_implicit;
	/**
	 * The slot's start TUC plus coreTxOffset, the position of the PTA
	 * rather than of the slot, held modulo 2^32: the header of a
	 * transmitted frame and its nonce carry its low 24 bits, and
	 * target_radio was computed from the sum unreduced.
	 * @note internal
	 */
	uint32_t pta_tuc;
};

/**
 * @brief Completed RX action retained for CORE_Tref_Sync_Command.
 *
 * @note internal (every field)
 */
struct rstx_core_expired {
	bool valid;	/**< Slot holds a retained action. @note internal */
	bool has_tuc;	/**< Received Core header carried a TUC. @note internal */
	bool has_tfc;	/**< Received Core header carried a timeframe counter. @note internal */
	rstx_core_handle_t handle;	/**< Handle of the retained RX action. @note internal */
	uint32_t tuc;	/**< Received header TUC; valid iff has_tuc. @note internal */
	/** Received header timeframe counter, adopted by Tref_Sync;
	 *  valid iff has_tfc. @note internal */
	uint64_t tfc;
	/** Generation of the timeframe the reception was received in,
	 *  carried over from its schedule entry: Tref_Sync adopts the
	 *  frame's counter advanced by the timeframes scheduled
	 *  since. @note internal */
	uint32_t tf_gen;
	/** The radio TREF of that timeframe on this node's grid, moved
	 *  with every correction of the grid since.
	 *  @note internal */
	rstx_ral_instant_t tf_tref_radio;
	/** The received TUC times `coreTuSize` as it stood in that
	 *  timeframe, taken at retention, which falls inside it: the
	 *  attribute is writable again once a timeframe has ended, so the
	 *  standing value need not be the one the frame's TUC counts in.
	 *  Valid iff has_tuc. @note internal */
	uint64_t tuc_ticks;
	rstx_ral_instant_t t_rx;	/**< PTA radio timestamp of the reception. @note internal */
};

/**
 * @brief Core instance state.
 *
 * All fields are implementation-internal: allocate an instance and
 * pass it around, never poke. Defined here (rather than kept opaque)
 * only so instances can live in static storage.
 *
 * @note internal (every field)
 */
struct rstx_core {
	struct rstx_ral *ral;	/**< Driven RAL instance. @note internal */
	const struct rstx_core_port *port;	/**< System time binding. @note internal
	 */
	rstx_core_event_cb_t event_cb;	/**< Registered event callback. @note internal
	 */
	void *user_data;	/**< Opaque pointer for event_cb. @note internal */

	uint32_t radio_freq_hz;	/**< radioTimeFrequency captured at init. @note internal */
	uint8_t radio_tick_width;	/**< radioTimeCounterWidth captured at init. @note internal
	 */
	rstx_ral_instant_t radio_mask;	/**< Mask to the radio counter width. @note internal */
	/** radioSchedulingLead captured at init, in radio ticks: the
	 *  interval a scheduling command must precede the instant it
	 *  targets by, a transmission's while `phyTxRmarkerOffset`
	 *  is 0. @note internal */
	uint32_t sched_lead;
	/** phyTxRmarkerOffset captured at init, in radio ticks: the RAL
	 *  instance's own transmit calibration, by which a transmission
	 *  starts earlier and its command must precede `tx_at` beyond
	 *  `sched_lead`.
	 *  @note internal */
	uint32_t tx_rmarker;
	/** phyDetectionInterval captured at init, in radio ticks past
	 *  `rx_max_at`. @note internal */
	uint32_t rx_detect;
	/** radioWakeupTime captured at init, in radio ticks: the interval
	 *  the RAL needs to leave SLEEP, which a wake Core times itself
	 *  is placed ahead of.
	 *  @note internal */
	uint32_t wakeup_ticks;
	/** phyOctetDuration captured at init, in radio ticks per octet:
	 *  the rate the complete on-air PSDU and its MIC air at, which a
	 *  reception's frame deadline is computed with. @note internal */
	uint32_t octet_air;
	/** phyTrailerDuration captured at init, in radio ticks: what the
	 *  PHY airs after the complete on-air PSDU, which a reception's
	 *  frame deadline adds. @note internal */
	uint32_t trailer_air;
	/** phyPrePtaDuration captured at init, in radio ticks: what the PHY
	 *  airs ahead of the PTA, which the `coreTxOffset` floor covers.
	 *  @note internal */
	uint32_t pre_pta_air;
	/** phyMaxPacketSize captured at init: what bounds the PSDU a
	 *  reception's frame deadline is sized for and a CorePacket's
	 *  capacity. @note internal */
	uint16_t phy_max_psdu;
	/** bufferSpaceMargin captured at init: what a buffer holds beyond
	 *  its PSDU.
	 *  @note internal */
	uint16_t buffer_margin;
	/** nonceSize captured at init: 0 on a RAL that has no cipher and
	 *  13 on one that has, which is how Core learns which it is.
	 *  @note internal */
	uint16_t nonce_size;
	/** `coreMicSize`: octets of the MIC in the frames Core protects, 4,
	 *  8 or 16, and 4 until written. Core writes it to the RAL's
	 *  `micSize` when security is turned on and refuses a write of it
	 *  while security is on, so while `security_enabled` it is the MIC
	 *  every protected frame carries, which a protected reception's
	 *  frame deadline counts and the PHY's maximum bounds beside the
	 *  PSDU.
	 *  @note internal */
	uint16_t mic_size;
	/** fcsLength captured at init: `F`, the octets of frame check
	 *  sequence the bound PHY's PSDU carries, which Core counts in
	 *  the `psdu_length` it declares for a transmission and takes out
	 *  of the payload a reception delivers. @note internal */
	uint16_t fcs_len;
	/** `coreSecurityEnabled`: whether Core protects the frames it
	 *  transmits and accepts only protected frames, and so whether the
	 *  partitions it declares ask for protection; FALSE until written.
	 *  @note internal */
	bool security_enabled;
	/** The last key written to `coreSecurityKey` since security was
	 *  last turned off was installed, which a write of TRUE to
	 *  `coreSecurityEnabled` needs; false where none was written or
	 *  the last write ended other than SUCCESS.
	 *  @note internal */
	bool key_written;
	/** Exact radio ticks per system tick; 0 = scale by
	 *  frequencies. @note internal */
	uint32_t rad_per_sys;

	uint32_t tu_size;	/**< coreTuSize: radio ticks per TU. @note internal */
	/** coreTxOffset: TU between a transmit slot's start and the PTA
	 *  of its PPDU. @note internal */
	uint32_t tx_offset_tu;
	uint16_t short_address;	/**< coreShortAddress; 0xffff = none. @note internal
	 */
	uint16_t pan_id;	/**< corePanId. @note internal */
	uint64_t extended_address;	/**< coreExtendedAddress; 0 = none. @note internal
	 */

	bool tref_valid;	/**< A TREF is established. @note internal */
	/** The TREF the grid is placed from, in system time: the instant
	 *  tref_radio names, expressed from a pair sampled when it was
	 *  established or last advanced. It is the start of the most
	 *  recently scheduled timeframe, or the TREF a Set or a
	 *  synchronization established where none is scheduled; TREF
	 *  refers to it once that timeframe begins, a running timeframe's
	 *  start staying TREF until then (`rstx_core_tref_current`).
	 *  @note internal */
	rstx_system_instant_t tref_sys;
	/** The same TREF in radio time, which every slot of the most
	 *  recently scheduled timeframe is placed from. @note internal */
	rstx_ral_instant_t tref_radio;
	/** A grid stands on this instance. Written at the first timeframe
	 *  accepted and held across every later one, so it reads as ever
	 *  rather than as currently: a timeframe scheduled after it
	 *  starts the span of the one before on, while whether a
	 *  timeframe is ACTIVE is its end's question (`tf_span_ticks`).
	 *  Cleared only by initialising Core. @note internal */
	bool tf_open;
	/**
	 * Counts timeframe transitions, so a schedule entry can say
	 * which timeframe's grid it was placed on. Wrapping aliases a
	 * reception retained across 2^32 later transitions, which one
	 * survives only where no later reception evicts it
	 * (`coreExpiredScheduleCapacity`): at a 100 ms timeframe, some
	 * thirteen years of transmitting and receiving nothing.
	 * @note internal
	 */
	uint32_t tf_gen;
	/**
	 * The TFC of the most recently scheduled timeframe, initially 0,
	 * written into the `TFC` field of every transmitted frame from
	 * the value standing at the action's intake, and adopted from a
	 * peer at Tref_Sync. Advances beside tf_gen and is deliberately
	 * not the same field: this one is the NETWORK's number and jumps
	 * when a node joins, where tf_gen counts this node's own
	 * transitions, which a synchronization from a reception retained
	 * across a later timeframe advances an adopted counter by.
	 * Thirty-two bits, advancing modulo 2^32, the width of the `TFC`
	 * field and of the nonce's counter octets. Read by
	 * rstx_core_timeframe_counter() and `coreTimeframeCounter`; no
	 * attribute writes it. @note internal
	 */
	uint64_t tf_counter;
	/**
	 * Core holds a TFC (core-overview.md, Nonce): set where
	 * `CORE_Tref_Sync_Command` sets `tf_counter` from a received frame
	 * and at the acceptance of a protected transmission, released by a
	 * `CORE_Tref_Set_Command` that establishes TREF. While it is set a
	 * protected reception takes its own TFC and TUC into its nonce and
	 * refuses a frame whose TFC or TUC differs from them.
	 * @note internal
	 */
	bool tfc_held;
	/**
	 * coreChannelMap: the channels this node uses, bit `n` set
	 * meaning channel `n`. Zero is no hopping and writes no
	 * channel at all. @note internal
	 */
	uint64_t channel_map;
	/**
	 * coreRxGuard: the FLOOR, in radio ticks, of the half-width a
	 * synced receive window takes to each side of the expected PTA.
	 * What the floor holds is the placement residual alone - the
	 * back-computation's rounding, the port's arm granularity, the
	 * receive chain's own variation - because the drift since the
	 * reference was last confirmed is added on top per action.
	 * Initialised from `CONFIG_READYSTX_CORE_RX_GUARD_TICKS` and
	 * clamped to the quarter of the bound port's counter a Set is
	 * bounded by, which at the 64-bit counter both shipped ports
	 * declare is 2^62.
	 * @note internal
	 */
	uint64_t rx_guard;
	/**
	 * The PAIRWISE bound on two devices' clock rates in parts per
	 * billion, which is the rate the drift term scales the elapsed
	 * interval by, set through
	 * rstx_core_system_time_accuracy_set(). Initialised from the
	 * bound port's one-device figure doubled, which assumes the
	 * peer is a part like this one; 0 disables the term and leaves
	 * the window at its floor. Every 64-bit value is one it holds;
	 * a rate the drift product cannot carry saturates the term at
	 * its cap.
	 * @note internal
	 */
	uint64_t sys_accuracy_ppb;
	/**
	 * System instant at which TREF was last confirmed, which is the
	 * completion of a successful `CORE_Tref_Sync_Command` and
	 * nothing else. The drift term measures its elapsed interval
	 * from here. @note internal
	 */
	rstx_system_instant_t confirm_sys;
	/**
	 * Whether `confirm_sys` holds a confirmation. An instance that
	 * has never synchronized reads the elapsed interval as zero
	 * rather than as unbounded, so a window it places is the floor
	 * and not the whole slot. @note internal
	 */
	bool confirm_valid;
	uint32_t tf_duration_tu;	/**< Current timeframe duration in TU. @note internal */
	/** The span of the most recently scheduled timeframe in radio
	 *  ticks, as it was scheduled: its duration times the
	 *  `coreTuSize` standing then. Its end is its start,
	 *  `tref_radio`, plus this span; the next timeframe starts that
	 *  span on, and the most recently scheduled timeframe is active
	 *  until it is fully allocated and that end has passed.
	 *  @note internal */
	uint64_t tf_span_ticks;
	uint32_t tf_alloc_tuc;	/**< First unallocated TU of the timeframe. @note internal */
	/** A skip Core accepted, or the remainder of an action slot it
	 *  cancelled, which is a skip, may still be ahead:
	 *  `last_skip_end_sys` and `last_skip_end_radio` hold the end of the
	 *  latest one, the instant until which the Configuration Service's
	 *  freeze holds for skips. Moved with the grid by a new TREF and
	 *  with the counter across a sleep.
	 *  @note internal */
	bool skip_pending;
	/** End of the latest skip, in system time. @note internal */
	rstx_system_instant_t last_skip_end_sys;
	/** The same instant in radio time. @note internal */
	rstx_ral_instant_t last_skip_end_radio;
	/** A window of permitted skips waits for the next action to be
	 *  scheduled, which it is attached to. @note internal */
	bool sleep_pending;
	rstx_system_instant_t sleep_s_sys;	/**< Pending window's start. @note internal */
	rstx_system_instant_t sleep_e_sys;	/**< Pending window's end. @note internal */
	rstx_ral_instant_t sleep_e_radio;	/**< Pending window's end in radio time. @note internal */
	/** Where Core stands in the window it is taking: 0 none, 1 the
	 *  alarm is armed for the window's start, 2 the RAL is in SLEEP
	 *  and the alarm is armed for the wake. @note internal */
	uint8_t sleep_state;
	/** The RAL in SLEEP for the window being taken is one its client
	 *  slept, which Core found in SLEEP once the window had begun and
	 *  holds to W without a sleep of its own, so its wake there emits
	 *  no `CORE_Wakeup_Event`. @note internal */
	bool sleep_adopted;
	/** Handle of the action the window being taken belongs to.
	 *  @note internal */
	rstx_core_handle_t sleep_handle;

	/** Upcoming schedule ring, FIFO. @note internal */
	struct rstx_core_entry upcoming[RSTX_CORE_UPCOMING_CAP];
	uint8_t up_head;	/**< Ring head index. @note internal */
	uint8_t up_count;	/**< Occupied ring entries. @note internal */

	/** Expired retention ring, evicted oldest-first.
	 *  @note internal */
	struct rstx_core_expired expired[RSTX_CORE_EXPIRED_CAP];
	uint8_t ex_next;	/**< Next retention slot to (re)use. @note internal */

	/** The system and radio instants Core sampled when it saw the RAL
	 *  enter SLEEP, against which the wake that follows measures how
	 *  much of the sleep the radio counter did not count. Meaningful
	 *  only while `sleep_seen`.
	 *  @note internal */
	rstx_system_instant_t sleep_sys;
	rstx_ral_instant_t sleep_radio;	/**< See `sleep_sys`. @note internal */
	/** A sleep has been observed and its wake not yet. @note internal */
	bool sleep_seen;

	bool ral_busy;	/**< At most one RAL command outstanding. @note internal
	 */
	bool in_dispatch;	/**< Dispatch loop re-entrancy guard. @note internal */

#ifdef CONFIG_READYSTX_CORE_DISPATCH_DIAG
	/**
	 * Diagnostics for the one property the event surface cannot carry:
	 * the call DEPTH of the dispatch loop. The re-entrancy guard bounds
	 * it at 1 - a nested dispatch submits the entry the outer loop would
	 * have submitted and the outer loop then finds the RAL busy - so an
	 * unbounded client/Core recursion is invisible in the emitted events
	 * and visible only here. Present under
	 * CONFIG_READYSTX_CORE_DISPATCH_DIAG, which no production build
	 * sets. @note internal
	 */
	uint8_t dispatch_depth;
	uint8_t dispatch_depth_max;	/**< Highest depth seen since init. @note internal */
#endif

	/** Capture slot for RAL events Core consumes synchronously.
	 *  @note internal */
	struct {
		bool armed;	/**< Capture requested. @note internal */
		bool got;	/**< Wanted event captured. @note internal */
		enum rstx_ral_event_id want;	/**< Event id to capture. @note internal */
		struct rstx_ral_event evt;	/**< Captured event value. @note internal */
	} cap;

	rstx_core_handle_t next_handle;	/**< Next handle to allocate. @note internal
	 */

	/** The IV seed Core holds, the four octets it drew, which every
	 *  protected frame it transmits with no `aux_sec` supplied is sealed
	 *  under and carries where it carries `Aux Sec`; valid iff
	 *  `seed_held`. Nothing but a draw sets it - the one a write of
	 *  `TRUE` to `coreSecurityEnabled` makes and the one a transmission
	 *  needs - and a synchronization takes no seed.
	 *  @note internal */
	uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN];
	/** A seed is held. @note internal */
	bool seed_held;
	/** Core has used the seed it holds for a frame, whose TFC and TUC
	 *  as the nonce holds them are `seed_tfc` and `seed_tuc`: the
	 *  previous frame the draw condition compares the next one with.
	 *  Cleared wherever the seed is drawn or discarded, a seed no
	 *  frame used having no previous one.
	 *  @note internal */
	bool seed_used;
	/** The TFC of the previous frame Core used its seed for, as the
	 *  nonce holds it; valid iff `seed_used`. @note internal */
	uint32_t seed_tfc;
	/** The TUC of the previous frame Core used its seed for, as the
	 *  nonce holds it, modulo `RSTX_CORE_TUC_LIMIT`; valid iff
	 *  `seed_used`. @note internal */
	uint32_t seed_tuc;
	/** The nonce of the protected operation Core has submitted, which
	 *  its `nonce` parameter references: a transmission's built from the
	 *  values its frame was accepted with, a reception's out of the
	 *  received header at the data event of its last octet, and left
	 *  unchanged from its commit until that operation's end event, which
	 *  is the caller's half of the commit. One area for the one RAL
	 *  command Core has outstanding. @note internal */
	uint8_t op_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

	/** CorePacket pool; each live slot is associated with a RAL
	 *  PacketBuffer its create made over the start of the matching
	 *  packet_data region. @note internal */
	struct rstx_core_packet packets[RSTX_CORE_PACKET_POOL];
	/** Octet regions backing the pool slots. @note internal */
	uint8_t packet_data[RSTX_CORE_PACKET_POOL][RSTX_CORE_PACKET_BUF_SIZE];
};

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_CORE_TYPES_H_ */
