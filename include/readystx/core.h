/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - OpenSTX Core layer public API.
 *
 * C binding of the OpenSTX Core primitives defined by the OpenSTX
 * Core specification, at the revision this tree implements (the
 * snapshot):
 *   - Execution Service       (core-execution-service.md)
 *   - Synchronization Service (core-synchronization-service.md)
 *   - Packet Manager Service  (core-packet-manager-service.md)
 *   - Configuration Service   (core-configuration-service.md)
 *
 * The primitive-to-C mapping follows the same rules as the RAL binding.
 * Core is implemented as an event-driven state machine on top of the RAL:
 * slot actions are submitted to the RAL with absolute radio-time targets
 * derived from TREF and the TUC, and the only timer it uses is the
 * system-time wake alarm its binding offers, for a skip it sleeps the
 * radio in.
 *
 * @note Calling contract, and it is a correctness precondition rather
 *       than a style rule. Core inherits the RAL's contract unchanged,
 *       because a Core command reaches the RAL inside the calling
 *       context and a Core action concludes inside the RAL event that
 *       concluded it. No command function here takes a lock. Every
 *       command of one instance MUST be issued either from that
 *       instance's own event callback or from a single application
 *       context externally serialized against the context the platform
 *       port delivers radio events from - on the nRF52 port, a k_work
 *       handler on the system workqueue. See the same note in
 *       <readystx/ral.h> for what the race costs.
 */

#ifndef READYSTX_CORE_H_
#define READYSTX_CORE_H_

#include <readystx/ral.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* System time (core-overview.md "System time")                        */
/* ------------------------------------------------------------------ */

/**
 * @brief A point in system time, in system ticks.
 *
 * Bound to the platform system time source through
 * struct rstx_core_port; on Zephyr this is k_uptime_ticks() with
 * SYSTEM_TIME_FREQUENCY = CONFIG_SYS_CLOCK_TICKS_PER_SEC.
 *
 * @par Specification
 * Binds `SystemInstant` (core-overview.md "System time");
 * width and frequency come from the binding.
 */
typedef uint64_t rstx_system_instant_t;

/**
 * @brief Command handle identifying a scheduled TX/RX action.
 *
 * Allocated when a TX or RX scheduling command is accepted and
 * reported in `CORE_CommandStatusEvent`. Monotonically increasing,
 * wrapping, never reusing the reserved invalid value.
 *
 * @par Specification
 * Binds the command handle concept (core-overview.md "Command
 * handles").
 */
typedef uint16_t rstx_core_handle_t;

/** @brief Reserved handle value that never identifies an active
 *         command. */
#define RSTX_CORE_HANDLE_INVALID ((rstx_core_handle_t)0xFFFF)

/* ------------------------------------------------------------------ */
/* Status values (union of all Core per-command status enums)          */
/* ------------------------------------------------------------------ */

/**
 * @brief Core command status values.
 *
 * C-side union of the per-command status enumerations the Core spec
 * defines separately for each command/event (folded into one enum for
 * the tagged-union event binding). Each event carries only the subset
 * of values listed in its spec definition.
 */
enum rstx_core_status {
	/** `SUCCESS`: command or action concluded successfully. */
	RSTX_CORE_SUCCESS = 0,
	/** `ACCEPTED`: TX/RX scheduling command passed intake validation
	 *  (CORE_CommandStatusEvent only). */
	RSTX_CORE_ACCEPTED,
	/** `REJECTED`: TX/RX scheduling command failed intake validation
	 *  (CORE_CommandStatusEvent only; also used for zero durations). */
	RSTX_CORE_REJECTED,
	/** `CANCELLED`: action terminated by CORE_Cancel_Command. */
	RSTX_CORE_CANCELLED,
	/** `ERROR_TIMEFRAME_ACTIVE`: a timeframe is active and not fully
	 *  allocated (timeframe scheduling). */
	RSTX_CORE_ERROR_TIMEFRAME_ACTIVE,
	/** `ERROR_TREF_NOT_SET`: no TREF established. */
	RSTX_CORE_ERROR_TREF_NOT_SET,
	/** `ERROR_SCHEDULE_FULL`: coreUpcomingScheduleCapacity reached. */
	RSTX_CORE_ERROR_SCHEDULE_FULL,
	/** `ERROR_NO_TIMEFRAME`: no timeframe active for a skip. */
	RSTX_CORE_ERROR_NO_TIMEFRAME,
	/** `ERROR_OVERRUN`: skip duration would overrun the remaining
	 *  timeframe. */
	RSTX_CORE_ERROR_OVERRUN,
	/** `ERROR_TX_FAILED`: the underlying RAL TX operation failed or
	 *  was rejected at RAL intake. Like every other conclusion it
	 *  leaves the CorePacket's payload as the caller wrote it;
	 *  rstx_core_schedule_tx states what a client may rely on
	 *  there. */
	RSTX_CORE_ERROR_TX_FAILED,
	/** `ERROR_DETECTION_TIMEOUT`: no frame was received in the
	 *  window; maps the RAL's ERROR_DETECTION_TIMEOUT and
	 *  ERROR_PTA_TIMEOUT. */
	RSTX_CORE_ERROR_DETECTION_TIMEOUT,
	/** `ERROR_RX_FAILED`: a frame arrived and was unusable, or the
	 *  window was never armed; maps the RAL's ERROR_FRAME_TIMEOUT,
	 *  ERROR_FRAME_REJECTED, ERROR_FRAME_CORRUPTED,
	 *  ERROR_NONCE_REQUIRED, ERROR_NOT_AUTHENTICATED and
	 *  ERROR_DECRYPTION_FAILED statuses, a RAL intake rejection, a
	 *  reception Core refused, and a refusal of the receive procedure
	 *  after the RAL reported SUCCESS. */
	RSTX_CORE_ERROR_RX_FAILED,
	/** `ERROR_ACTIVE_COMMAND_NOT_FOUND`: the cancel handle does not
	 *  identify an active TX or RX command. */
	RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND,
	/** `ERROR_INVALID_VALUE`: value failed validation (config write,
	 *  a Tref_Set instant whose radio time extrapolation a signed
	 *  64-bit difference cannot carry, zero timeframe/skip duration),
	 *  or a Tref_Sync this node cannot carry out: the radio refused
	 *  the wake the correspondence pair needs. */
	RSTX_CORE_ERROR_INVALID_VALUE,
	/** `ERROR_INVALID_ACTION`: Tref_Sync handle does not identify a
	 *  closed RX action. */
	RSTX_CORE_ERROR_INVALID_ACTION,
	/** `ERROR_NOT_SYNCHRONIZABLE`: referenced reception carries no
	 *  TUC in its Core header, or one that is not a position inside
	 *  the timeframe it arrived in. */
	RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE,
	/** `ERROR_NOT_ALLOWED`: command not permitted now (config write
	 *  with upcoming actions or read-only attribute; timeframe
	 *  scheduling without coreTuSize). */
	RSTX_CORE_ERROR_NOT_ALLOWED,
	/** `ERROR_UNSUPPORTED`: unknown configuration attribute. */
	RSTX_CORE_ERROR_UNSUPPORTED,
	/** `ERROR_PACKET_NOT_FOUND`: core_packet is not a valid
	 *  CorePacket. */
	RSTX_CORE_ERROR_PACKET_NOT_FOUND,
	/** `ERROR_PACKET_IN_USE`: CorePacket is bound to an open TX/RX
	 *  action lifecycle. */
	RSTX_CORE_ERROR_PACKET_IN_USE,
	/** `ERROR_BUFFER_ALLOC_FAILED`: Core could not allocate the
	 *  octets of a CorePacket's PacketBuffer, or the RAL could not
	 *  create it. */
	RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED,
};

/* ------------------------------------------------------------------ */
/* CorePacket (core-overview.md "The CorePacket object")               */
/* ------------------------------------------------------------------ */

/**
 * @brief Core object for data exchange with the upper layer.
 *
 * The upper layer exchanges frame data with Core exclusively through
 * CorePackets and never touches a RAL PacketBuffer directly. data and
 * data_len are read and written directly by the upper layer; a
 * CorePacket committed to an accepted TX action is immutable until
 * that action's lifecycle closes (core-packet-manager-service.md).
 * That binds the upper layer's contents and Core's alike: Core writes
 * the header at the acceptance and nothing of the frame afterwards, a
 * later change of the TFC rewriting none of it. What the payload
 * holds once a transmission of it has concluded is stated at
 * rstx_core_schedule_tx.
 *
 * @par Specification
 * Binds `CorePacket` (core-overview.md "The CorePacket object");
 * the public fields mirror the spec's parameter table.
 */
struct rstx_core_packet {
	/** `data` (core-overview.md): memory region hosting the payload;
	 *  a sub-portion of the associated PacketBuffer's buffer_data,
	 *  starting after the Core header. */
	uint8_t *data;
	/** `data_len` (core-overview.md): number of octets carrying
	 *  information in data. */
	uint16_t data_len;
	/** The associated RAL PacketBuffer. @note internal */
	struct rstx_ral_packet_buffer *pb;
	/** `max_data_len` of the `CORE_Packet_Create_Command` that created
	 *  the CorePacket: the most payload octets it holds, which a
	 *  protected reception into it declares its PSDU from.
	 *  @note internal */
	uint16_t max_data_len;
	/** Lifecycle bookkeeping flags. @note internal */
	uint8_t flags;
};

/* ------------------------------------------------------------------ */
/* Configuration attributes (core-configuration-service.md)            */
/* ------------------------------------------------------------------ */

/**
 * @brief Core configuration attributes.
 *
 * @par Specification
 * Binds the attribute set of core-configuration-service.md "Core
 * Configuration Attributes".
 */
enum rstx_core_conf_attr {
	/** `coreTuSize`: duration of one TU in radio ticks, read/write.
	 *  No default; reads 0 until first set. A Set is rejected while a
	 *  timeframe is active, which is until the TU interval of the
	 *  most recently scheduled one has ended. */
	RSTX_CORE_ATTR_TU_SIZE = 0,
	/** `coreTxOffset`: distance in TU between the start of a
	 *  transmit slot and the PTA of the transmitted PPDU,
	 *  read/write, default 0. Bounded from both sides by one rule,
	 *  that a slot contains its operation: a slot no longer than the
	 *  offset is refused, and an action is refused while the offset
	 *  does not cover the octets the bound PHY puts on air ahead of
	 *  the PTA. That floor is the action's refusal and not the
	 *  write's: a Set below it succeeds. The default covers no lead,
	 *  so on a PHY with a sync header a client sets this from
	 *  rstx_core_tx_offset_floor_tu() before scheduling. */
	RSTX_CORE_ATTR_TX_OFFSET,
	/** `coreShortAddress`: the short address the local node uses in
	 *  the network, read/write. `0xffff` means none is assigned,
	 *  which is what a fresh instance holds. */
	RSTX_CORE_ATTR_SHORT_ADDRESS,
	/** `coreExtendedAddress`: the extended address assigned to the
	 *  local node, read/write, default 0 meaning none. */
	RSTX_CORE_ATTR_EXTENDED_ADDRESS,
	/** `corePanId`: local PAN ID, read/write, default `0xffff`: the
	 *  `Src PAN` of a transmitted frame whose destination PAN is this
	 *  one, and the PAN a received destination PAN is compared with. */
	RSTX_CORE_ATTR_PAN_ID,
	/** `coreUpcomingScheduleCapacity` (read-only, constant): maximum
	 *  schedule entries not yet run to completion. */
	RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY,
	/** `coreExpiredScheduleCapacity` (read-only, constant): maximum
	 *  completed slots retained for handle validity. */
	RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY,
	/** `coreTimeframeCounter`: the number of the most recently
	 *  scheduled timeframe, read/write, initial value 0, counted in
	 *  thirty-two bits: a write of 2^32 or more is refused
	 *  `ERROR_INVALID_VALUE`. It advances by one, modulo 2^32, at
	 *  each further timeframe's scheduling, is written into the
	 *  four-octet `TFC` field of every transmitted frame, and is adopted from a peer by
	 *  `CORE_Tref_Sync_Command`. A Set establishes a network's
	 *  numbering, as `CORE_Tref_Set_Command` establishes TREF.
	 *  Implementation-level, not an OpenSTX primitive: the Core
	 *  documents carry the quantity on air as the `TFC` header
	 *  field and define no attribute for it; this project proposes
	 *  the attribute upstream. */
	RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
	/** `coreChannelMap`: the channels this node uses, as a set -
	 *  bit `n` set means channel `n` is in use. Read/write, default
	 *  0, which is no hopping and leaves the radio on whatever
	 *  channel the application configured through the RAL. Where
	 *  the map has members, Core selects one per action and writes
	 *  `phyCurrentChannelInfo` with it. Every value of the carrier
	 *  is accepted: which channels exist is what the bound PHY
	 *  reports, so Core holds no set to check a member against and
	 *  one the PHY does not have is refused by the RAL at that
	 *  per-action write. Implementation-level, not an OpenSTX
	 *  primitive: no normative sentence of the Core service
	 *  documents mentions a channel and no attribute of either
	 *  service carries a set; this project proposes the attribute
	 *  upstream. */
	RSTX_CORE_ATTR_CHANNEL_MAP,
	/** `coreRxGuard`: the FLOOR of the intervals in radio ticks by
	 *  which Core places `rx_min_at` before the instant it expects
	 *  the PTA of a receive action and `rx_max_at` after it - both
	 *  edges additionally carry the drift accumulated since the
	 *  reference was last confirmed, the early edge's share limited
	 *  to what the RAL can still arm once the command is issued,
	 *  so the two edges are the floor exactly only on an instance
	 *  that has confirmed none. Read/write; valid range 0 to
	 *  `2^(RAL_TICK_COUNTER_WIDTH - 2)`, the quarter of the bound
	 *  port's counter that keeps the floor alone from exhausting the
	 *  half-wraparound every interval check compares against.
	 *  Initialised from `CONFIG_READYSTX_CORE_RX_GUARD_TICKS`,
	 *  clamped to that range. Not an attribute of the snapshot, which
	 *  leaves the width of the receive window to the maximum expected
	 *  anticipation and delay of the transmitter and defines nothing
	 *  that carries it; this project proposes the attribute upstream
	 *  and leaves its default to the binding, admitting 0 only where
	 *  a binding places its receive windows on a calibrated grid,
	 *  which no build here can assert - so the build-time value is
	 *  the width this project sized. */
	RSTX_CORE_ATTR_RX_GUARD,
	/** `coreSystemTimeAccuracy`: a bound, in parts per billion, on
	 *  the deviation between the system time sources of TWO devices
	 *  over an interval - the quantity a receive window has to
	 *  absorb, which is why the attribute is pairwise where a
	 *  device's own datasheet figure is not. Read/write, initialised
	 *  from the bound port's one-device figure doubled. Core scales
	 *  it by the interval since the reference was last confirmed and
	 *  widens the receive window by the product. It is not
	 *  read-only, because how far a PEER's clock may sit from this
	 *  one is a property of the deployment rather than of either
	 *  part. Doubling the local figure is this binding's default for
	 *  a fleet of like parts, which is a default and not a
	 *  derivation, so a client that knows its fleet writes what it
	 *  knows. Every value of the configuration carrier is a legal
	 *  rate, which is the range this project proposes; a rate the
	 *  drift product cannot carry saturates the term at its cap
	 *  rather than being refused at the write. Not an attribute of
	 *  the snapshot: no OpenSTX document names a pairwise clock
	 *  bound anywhere. */
	RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY,
	/** `coreSecurityEnabled`: whether Core protects the frames it
	 *  transmits and accepts only protected frames, read/write, `FALSE`
	 *  until written. Carried as 0 for `FALSE` and 1 for `TRUE`; any
	 *  other value fails validation. A write of `TRUE` needs a RAL that
	 *  has a cipher and a key written and installed since security was
	 *  last turned off, and writes `coreMicSize` to the RAL's `micSize`;
	 *  a write of `FALSE` removes the key. While it is `TRUE` every
	 *  partition Core declares is protected. */
	RSTX_CORE_ATTR_SECURITY_ENABLED,
	/** `coreSecurityKey`: the key of the network, 16 octets for AES-128
	 *  or 32 for AES-256 where the RAL supports it, write-only.
	 *  Its value is an octet string, which this binding carries through
	 *  rstx_core_config_set_octets(); a write installs it in the RAL
	 *  and Core keeps no copy of it, and a Get of it is refused
	 *  `ERROR_NOT_ALLOWED`. */
	RSTX_CORE_ATTR_SECURITY_KEY,
	/** `coreMicSize`: octets of the MIC in the frames Core protects, 4,
	 *  8 or 16, read/write, 4 until written; a write of any other value
	 *  fails validation, and a write while `coreSecurityEnabled` is
	 *  `TRUE` changes nothing and is refused `ERROR_NOT_ALLOWED`. Nodes
	 *  that exchange protected frames need the same value. */
	RSTX_CORE_ATTR_MIC_SIZE,
	/** Number of attribute identifiers; not an attribute itself. */
	RSTX_CORE_ATTR_COUNT,
};

/**
 * @brief Carrier type for Core configuration attribute values.
 *
 * Sixty-four bits rather than the RAL service's thirty-two, because
 * the Core attribute set contains an eight-octet one:
 * `coreExtendedAddress` does not fit a narrower carrier and the
 * specification types the `value` parameter only as "Various". The one
 * attribute whose value is an octet string, `coreSecurityKey`, is
 * carried by rstx_core_config_set_octets() instead, and a Boolean
 * attribute as 0 and 1.
 */
typedef uint64_t rstx_core_conf_value_t;

/* ------------------------------------------------------------------ */
/* Command identifiers and events                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Core command identifiers.
 *
 * Tags a command invocation in CORE_CommandStatusEvent. Each
 * enumerator stands for the OpenSTX Core command of the corresponding
 * name.
 */
enum rstx_core_cmd_id {
	RSTX_CORE_CMD_SCHEDULE_TIMEFRAME = 0,	/**< `CORE_Schedule_Timeframe_Command` (core-execution-service.md) */
	RSTX_CORE_CMD_SCHEDULE_TX,	/**< `CORE_Schedule_Tx_Command` (core-execution-service.md) */
	RSTX_CORE_CMD_SCHEDULE_RX,	/**< `CORE_Schedule_Rx_Command` (core-execution-service.md) */
	RSTX_CORE_CMD_SCHEDULE_SKIP,	/**< `CORE_Schedule_Skip_Command` (core-execution-service.md) */
	RSTX_CORE_CMD_CANCEL,		/**< `CORE_Cancel_Command` (core-execution-service.md) */
	RSTX_CORE_CMD_TREF_SET,		/**< `CORE_Tref_Set_Command` (core-synchronization-service.md) */
	RSTX_CORE_CMD_TREF_GET,		/**< `CORE_Tref_Get_Command` (core-synchronization-service.md) */
	RSTX_CORE_CMD_TREF_SYNC,	/**< `CORE_Tref_Sync_Command` (core-synchronization-service.md) */
	RSTX_CORE_CMD_CONFIG_SET,	/**< `CORE_Config_Set_Command` (core-configuration-service.md) */
	RSTX_CORE_CMD_CONFIG_GET,	/**< `CORE_Config_Get_Command` (core-configuration-service.md) */
	RSTX_CORE_CMD_PACKET_CREATE,	/**< `CORE_Packet_Create_Command` (core-packet-manager-service.md) */
	RSTX_CORE_CMD_PACKET_DELETE,	/**< `CORE_Packet_Delete_Command` (core-packet-manager-service.md) */
};

/**
 * @brief Addressing mode of a Core frame's destination or source
 *        address field.
 *
 * @par Specification
 * Binds the `dst_addr_mode` enumeration of `CORE_Schedule_Tx_Command`
 * and the `Dest Addr Mode` / `Src Addr Mode` subfields of the Frame
 * Control field (core-overview.md "Frame format").
 * The values are the on-air encodings, so a cast into the Frame
 * Control field is the identity.
 */
enum rstx_core_addr_mode {
	/** `NONE`: no address field, which the command calls broadcast. */
	RSTX_CORE_ADDR_MODE_NONE = 0,
	/** `SHORT`: a two-octet address. */
	RSTX_CORE_ADDR_MODE_SHORT = 2,
	/** `EXTENDED`: an eight-octet address. */
	RSTX_CORE_ADDR_MODE_EXTENDED = 3,
};

/**
 * @brief Core event identifiers.
 *
 * Discriminator of the tagged event union. Each enumerator names
 * the OpenSTX Core event it stands for; the matching union member
 * of struct rstx_core_event carries the event's parameters.
 */
enum rstx_core_event_id {
	RSTX_CORE_EVT_COMMAND_STATUS = 0,	/**< `CORE_CommandStatusEvent` (core-execution-service.md) */
	RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END,	/**< `CORE_Schedule_Timeframe_CommandEndEvent` (core-execution-service.md) */
	RSTX_CORE_EVT_SCHEDULE_TX_END,	/**< `CORE_Schedule_Tx_CommandEndEvent` (core-execution-service.md) */
	RSTX_CORE_EVT_SCHEDULE_RX_END,	/**< `CORE_Schedule_Rx_CommandEndEvent` (core-execution-service.md) */
	RSTX_CORE_EVT_SCHEDULE_SKIP_END,	/**< `CORE_Schedule_Skip_CommandEndEvent` (core-execution-service.md) */
	RSTX_CORE_EVT_CANCEL_END,	/**< `CORE_Cancel_CommandEndEvent` (core-execution-service.md) */
	/** `CORE_Wakeup_Event` (core-execution-service.md), unsolicited:
	 *  the radio Core slept during a skip has woken for the next
	 *  action. */
	RSTX_CORE_EVT_WAKEUP,
	RSTX_CORE_EVT_TREF_SET_END,	/**< `CORE_Tref_Set_CommandEndEvent` (core-synchronization-service.md) */
	RSTX_CORE_EVT_TREF_GET_END,	/**< `CORE_Tref_Get_CommandEndEvent` (core-synchronization-service.md) */
	RSTX_CORE_EVT_TREF_SYNC_END,	/**< `CORE_Tref_Sync_CommandEndEvent` (core-synchronization-service.md) */
	RSTX_CORE_EVT_CONFIG_SET_END,	/**< `CORE_Config_Set_CommandEndEvent` (core-configuration-service.md) */
	RSTX_CORE_EVT_CONFIG_GET_END,	/**< `CORE_Config_Get_CommandEndEvent` (core-configuration-service.md) */
	RSTX_CORE_EVT_PACKET_CREATE_END,	/**< `CORE_Packet_Create_CommandEndEvent` (core-packet-manager-service.md) */
	RSTX_CORE_EVT_PACKET_DELETE_END,	/**< `CORE_Packet_Delete_CommandEndEvent` (core-packet-manager-service.md) */
};

/**
 * @brief A Core event, as delivered to the registered event callback.
 *
 * Tagged-union C binding of the OpenSTX Core events: @ref id
 * selects the union member that carries the event's parameters.
 * Member and field names follow the spec event definitions cited on
 * each member.
 */
struct rstx_core_event {
	/** Discriminator: which spec event this value carries. */
	enum rstx_core_event_id id;
	union {
		/** `CORE_CommandStatusEvent` (core-execution-service.md):
		 *  intake status of a TX/RX scheduling command. */
		struct {
			enum rstx_core_cmd_id command_id;	/**< Command invocation being reported. */
			enum rstx_core_status command_status;	/**< ACCEPTED or REJECTED. */
			rstx_core_handle_t command_handle;	/**< Allocated command handle; present only when ACCEPTED, and its value is unspecified otherwise. */
		} command_status;
		/** `CORE_Schedule_Timeframe_CommandEndEvent`
		 *  (core-execution-service.md): outcome of a timeframe
		 *  scheduling request. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the request. */
			rstx_system_instant_t tref;	/**< TREF the timeframe starts at; valid iff SUCCESS. */
		} schedule_timeframe_end;
		/** `CORE_Schedule_Tx_CommandEndEvent`
		 *  (core-execution-service.md): final outcome of a
		 *  transmit action. */
		struct {
			rstx_core_handle_t command_handle;	/**< Handle of the transmit action. */
			enum rstx_core_status command_status;	/**< Final execution status. */
		} schedule_tx_end;
		/** `CORE_Schedule_Rx_CommandEndEvent`
		 *  (core-execution-service.md): final outcome of a
		 *  receive action. */
		struct {
			rstx_core_handle_t command_handle;	/**< Handle of the receive action. */
			enum rstx_core_status command_status;	/**< Final execution status. */
			struct rstx_core_packet *core_packet;	/**< CorePacket with the received payload; valid iff SUCCESS. */
			/** Timeframe counter the received Core header
			 *  carried; valid iff `has_tfc`. Implementation
			 *  level, not an OpenSTX primitive: the field is
			 *  a property of the FRAME rather than of this
			 *  node, so a layer above that wants to know
			 *  which timeframe a frame was sent in has
			 *  nowhere else to read it, and reading behind
			 *  the payload pointer would put Core header
			 *  knowledge in a protocol. Thirty-two bits, the
			 *  field's four octets. */
			uint64_t tfc;
			bool has_tfc;	/**< The received header carried a timeframe counter. */
			/** Source addressing mode the received Core header
			 *  carried, `RSTX_CORE_ADDR_MODE_NONE` where it
			 *  carried no source; valid iff SUCCESS. */
			enum rstx_core_addr_mode src_addr_mode;
			/** Source address the received Core header carried,
			 *  in the width `src_addr_mode` implies; valid iff
			 *  that mode is not `NONE`. Implementation level,
			 *  not an OpenSTX primitive: the header is Core's to
			 *  parse and the payload behind it is the protocol's,
			 *  so a relay that must air the ORIGINATOR's address
			 *  has nowhere else to read it. This project proposes
			 *  the pair upstream beside the timeframe counter. */
			uint64_t src_addr;
			/** `aux_sec`: `Aux Sec` the received Core header held,
			 *  four octets; valid iff `has_aux_sec`. */
			uint8_t aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
			/** `aux_sec` is present: set only when `command_status`
			 *  is SUCCESS and the header carried `Aux Sec`. */
			bool has_aux_sec;
		} schedule_rx_end;
		/** `CORE_Schedule_Skip_CommandEndEvent`
		 *  (core-execution-service.md): outcome of a skip
		 *  scheduling request (emitted at intake; a skip is a
		 *  slot, not an action). */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the request. */
		} schedule_skip_end;
		/** `CORE_Cancel_CommandEndEvent`
		 *  (core-execution-service.md): outcome of a cancellation
		 *  request. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the request. */
		} cancel_end;
		/** `CORE_Wakeup_Event` (core-execution-service.md),
		 *  unsolicited: the radio, which Core put to sleep during a
		 *  skip, has woken for the next action, whose handle it
		 *  carries. Not emitted for a wake Core makes only to read
		 *  radio time or to end a cancelled action's window, where a
		 *  client woke the radio itself, nor for the radio's first
		 *  bring-up. */
		struct {
			rstx_core_handle_t command_handle;	/**< Handle of the action the radio woke for. */
		} wakeup;
		/** `CORE_Tref_Set_CommandEndEvent`
		 *  (core-synchronization-service.md): outcome of a TREF
		 *  update request. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the request. */
			rstx_system_instant_t tref;	/**< New TREF in system time; valid iff SUCCESS. */
		} tref_set_end;
		/** `CORE_Tref_Get_CommandEndEvent`
		 *  (core-synchronization-service.md): the current TREF. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the read request. */
			rstx_system_instant_t tref;	/**< Current TREF in system time; valid iff SUCCESS. */
		} tref_get_end;
		/** `CORE_Tref_Sync_CommandEndEvent`
		 *  (core-synchronization-service.md): outcome of a
		 *  sync-to-reception request. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the sync request. */
			rstx_system_instant_t tref;	/**< New TREF in system time; valid iff SUCCESS. */
		} tref_sync_end;
		/** `CORE_Config_Set_CommandEndEvent`
		 *  (core-configuration-service.md): outcome of a
		 *  configuration write. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the update request. */
			enum rstx_core_conf_attr attribute;	/**< Echo of the targeted attribute. */
		} config_set_end;
		/** `CORE_Config_Get_CommandEndEvent`
		 *  (core-configuration-service.md): outcome of a
		 *  configuration read. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the read request. */
			enum rstx_core_conf_attr attribute;	/**< Echo of the targeted attribute. */
			rstx_core_conf_value_t value;	/**< Attribute value; valid iff SUCCESS. */
		} config_get_end;
		/** `CORE_Packet_Create_CommandEndEvent`
		 *  (core-packet-manager-service.md): result of creating a
		 *  CorePacket. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the create request. */
			struct rstx_core_packet *core_packet;	/**< Created CorePacket; valid iff SUCCESS. */
		} packet_create_end;
		/** `CORE_Packet_Delete_CommandEndEvent`
		 *  (core-packet-manager-service.md): result of a delete
		 *  request. */
		struct {
			enum rstx_core_status command_status;	/**< Outcome of the delete request. */
		} packet_delete_end;
	};
};

struct rstx_core;

/**
 * @brief Core event callback type.
 *
 * Receives every event the Core instance emits (single registered
 * callback). Invoked synchronously: intake and immediate terminal
 * events from within the command function, action end events from the
 * RAL event context that concluded the action. Treat as cooperative
 * context: no blocking, no long-running work. Commands MAY be issued
 * from within the callback, which is the serialized context the
 * calling contract at the top of this file requires.
 *
 * @param core      Instance emitting the event.
 * @param event     Event value; storage is only valid for the
 *                  duration of the callback.
 * @param user_data Opaque pointer registered at rstx_core_init().
 */
typedef void (*rstx_core_event_cb_t)(struct rstx_core *core,
				     const struct rstx_core_event *event,
				     void *user_data);

/* ------------------------------------------------------------------ */
/* Core platform port: system time source binding                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Core platform port: the system time source binding.
 *
 * Implementation-level, not an OpenSTX primitive: the spec explicitly
 * leaves the binding of Core to a concrete system time source
 * unspecified (core-overview.md "System time"); this struct is that
 * binding, with the exact-ratio field and the system-time wake alarm
 * Core takes a skip's sleep permission through.
 */
struct rstx_core_port {
	/** `SYSTEM_TIME_FREQUENCY` (core-overview.md "SystemInstant") in
	 *  Hz. */
	uint32_t system_time_freq_hz;
	/**
	 * Exact radio-ticks-per-system-tick ratio when the system clock is
	 * an epoch-aligned integer division of the radio clock (simulator
	 * binding); 0 when no exact integer ratio exists, in which case
	 * Core scales intervals by the frequency quotient.
	 */
	uint32_t radio_ticks_per_system_tick;
	/** Read the always-on system time counter (readable while the
	 *  radio sleeps, per core-overview.md "System time"). */
	rstx_system_instant_t (*system_time_now)(const struct rstx_core_port *port);
	/**
	 * Bound on this ONE device's clock rate, in parts per billion,
	 * over an interval that begins and ends with the radio on, or 0
	 * where the binding characterises none. Core doubles it into
	 * `coreSystemTimeAccuracy`, the pairwise bound a receive window
	 * absorbs.
	 */
	uint32_t system_time_accuracy_ppb;
	/**
	 * Arm the one wake alarm this binding offers Core: once system
	 * time has reached `at`, the binding calls `fn(arg)` once, in the
	 * context Core's events are delivered in. Arming again replaces
	 * an alarm still pending; an `at` already reached fires at the
	 * binding's next opportunity. Returns 0, or negative where the
	 * alarm cannot be armed. The alarm runs on the system clock,
	 * which keeps counting while the radio sleeps, and it is the only
	 * timer Core uses. NULL where the binding offers none, and Core
	 * then never takes a skip's permission to sleep the radio, which
	 * the permission leaves it free not to.
	 */
	int (*alarm_set)(const struct rstx_core_port *port,
			 rstx_system_instant_t at, void (*fn)(void *arg),
			 void *arg);
	/** Disarm the wake alarm; nothing is called for it afterwards.
	 *  NULL exactly where `alarm_set` is. */
	void (*alarm_cancel)(const struct rstx_core_port *port);
	/**
	 * The longest interval, in system time ticks, by which the call
	 * `alarm_set` arranges can follow the instant it was armed for:
	 * the binding's own delivery, from the alarm's expiry to the
	 * context Core's events run in. Core wakes the radio that much
	 * earlier ahead of an action it slept for; 0 for a binding that
	 * calls at the instant.
	 */
	uint32_t alarm_delivery_ticks;
	/** Platform private data. @note internal */
	void *ctx;
};

/* ------------------------------------------------------------------ */
/* Instance lifecycle (implementation-level, not a spec primitive)     */
/* ------------------------------------------------------------------ */

/**
 * @brief Initialize a Core instance over a RAL instance and a system
 *        time port.
 *
 * Reads `radioTimeFrequency`, `radioTimeCounterWidth`,
 * `radioSchedulingLead`, `radioWakeupTime`, `phyDetectionInterval`,
 * `phyPtaLead`, `phyMaxPacketSize`, `bufferSpaceMargin`, `nonceSize`
 * and `fcsLength` through the RAL Configuration Service and keeps them
 * for the instance's life, and registers the single event callback. Every
 * attribute of the instance takes its initial value,
 * `coreSecurityEnabled` `FALSE` and `coreMicSize` 4 among them, no key
 * counts as written, and no IV seed is held. On a RAL that has a cipher
 * it removes the key the RAL holds, last and through
 * `RAL_Crypto_RemoveKey_Command`, so the RAL holds no key while
 * `coreSecurityEnabled` reads `FALSE`. It releases nothing else of the
 * RAL's: the cipher engine and the arming are the RAL's own lifecycle,
 * and the PacketBuffers a previous Core created for its CorePackets are
 * NOT released either - initialisation loses the pointers to them, so an
 * instance whose packets are still live is stopped through
 * rstx_core_packet_delete rather than initialised over. The RAL must
 * already be bound to a platform port: Core takes its tick domain from
 * that port and never chooses one, so an unbound RAL is refused rather
 * than given a domain the radio does not share. Does not wake the radio:
 * initialization works on a RAL in SLEEP. Core wakes a RAL in SLEEP
 * itself wherever it needs one - before it reads radio time and before it
 * submits an action - and re-anchors the radio instants it holds against
 * a sleep it saw begin, so an application may sleep the RAL whenever
 * nothing is submitted to it. Disarms any wake alarm the binding holds
 * for a previous instance.
 *
 * Implementation-level, not an OpenSTX primitive: instance lifecycle
 * is outside the spec's primitive model. The function realizes the
 * RAL's C binding rules and attaches the system time binding.
 *
 * @param core      Caller-allocated instance (defined in
 *                  readystx/core_types.h so it can live in static
 *                  storage).
 * @param ral       Initialized RAL instance Core drives (at most one
 *                  outstanding RAL command; Core is the RAL's event
 *                  sink, and a client that interposes on the
 *                  registration owes Core every event it takes).
 * @param port      System time source binding.
 * @param event_cb  Callback receiving every event this instance emits.
 * @param user_data Opaque pointer passed to each event_cb invocation.
 *
 * @return 0 on success, negative on invalid arguments, when the RAL
 *         Configuration Service refuses one of the reads, when
 *         `radioTimeFrequency` reads 0, or when the RAL refuses the key's
 *         removal; a refused initialisation gives the RAL's registration
 *         back and removes nothing.
 */
int rstx_core_init(struct rstx_core *core, struct rstx_ral *ral,
		   const struct rstx_core_port *port,
		   rstx_core_event_cb_t event_cb, void *user_data);

/* ------------------------------------------------------------------ */
/* Execution Service commands (core-execution-service.md)              */
/* ------------------------------------------------------------------ */

/**
 * @brief Schedule a timeframe of a given TU duration, starting at the
 *        current TREF.
 *
 * @par Specification
 * Binds `CORE_Schedule_Timeframe_Command` (core-execution-service.md).
 * Solicits `CORE_Schedule_Timeframe_CommandEndEvent` (synchronous
 * terminal at intake: SUCCESS with the updated TREF,
 * ERROR_TIMEFRAME_ACTIVE, ERROR_TREF_NOT_SET, ERROR_SCHEDULE_FULL;
 * additionally ERROR_NOT_ALLOWED while coreTuSize is unset and
 * ERROR_INVALID_VALUE for duration 0). On success TREF advances by
 * the previous timeframe's duration and the TUC restarts at 0: the
 * end event carries the start the scheduled timeframe will have,
 * every slot of it is placed from that start, and TREF refers to it
 * once the timeframe begins, the running timeframe's start being TREF
 * until then.
 *
 * @param core        Core instance.
 * @param duration_tu Timeframe duration in TU, greater than 0.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_schedule_timeframe(struct rstx_core *core, uint32_t duration_tu);

/**
 * @brief The per-frame header parameters of
 *        `CORE_Schedule_Tx_Command`.
 *
 * @par Specification
 * Binds the `dst_addr_mode`, `dst_addr`, `dst_pan_id`, `src_addr_mode`,
 * `aux_sec_present`, `src_addr` and `aux_sec` parameters of
 * `CORE_Schedule_Tx_Command` (core-execution-service.md).
 * The two optional parameters, `src_addr` and `aux_sec`, each carry a
 * marker saying whether they are given, which is how this binding spells
 * an optional parameter: a value whose marker is clear is not given,
 * whatever it holds. Grouped into a struct rather than spread across the
 * call so that a frame's addressing travels as one thing, and so that a
 * caller wanting the broadcast default passes NULL.
 */
struct rstx_core_tx_params {
	/** `dst_addr_mode`: destination addressing mode for this frame.
	 *  `RSTX_CORE_ADDR_MODE_NONE` indicates broadcast. */
	enum rstx_core_addr_mode dst_addr_mode;
	/** `dst_addr`: destination address, in the width `dst_addr_mode`
	 *  implies. Ignored when the mode is `NONE`. */
	uint64_t dst_addr;
	/** `dst_pan_id`: destination PAN ID; `0xffff` is the broadcast
	 *  PAN accepted by all PANs. Written only when `dst_addr_mode`
	 *  is not `NONE`, which is this binding's reading of a diagram
	 *  that gives the field a zero width and a parameter that has no
	 *  absent value. */
	uint16_t dst_pan_id;
	/** `src_addr_mode`: source addressing mode for this frame. `NONE`
	 *  indicates no source address. A `SHORT` source is `src_addr`
	 *  where it is given and `coreShortAddress` otherwise, and an
	 *  `EXTENDED` one `coreExtendedAddress`. */
	enum rstx_core_addr_mode src_addr_mode;
	/** `src_addr`: a short address, read only while `has_src_addr` is
	 *  set. The source address to use in the Src Addr field where
	 *  `src_addr_mode` is `SHORT`, regardless of whether security is
	 *  enabled; on a protected frame it also supplies the short source
	 *  address in the nonce, even when the header omits it.
	 *  A relay may pass the address of the frame it relays. Given
	 *  while `src_addr_mode` is `EXTENDED`, the command is
	 *  rejected. */
	uint16_t src_addr;
	/** `has_src_addr`: whether `src_addr` is given. Cleared, the frame's
	 *  short source address, on air and in the nonce, is
	 *  `coreShortAddress`. */
	bool has_src_addr;
	/** `aux_sec_present`: whether the frame carries the `Aux Sec`
	 *  field. On a protected frame Core adds the field, with the
	 *  `Aux Sec Present` bit, where this is set, and on an unprotected
	 *  frame it adds none whatever this holds. Cleared, a protected
	 *  frame goes without the field, which protection does not
	 *  require. */
	bool aux_sec_present;
	/** `aux_sec`: an IV seed, read only while `has_aux_sec` is set. The
	 *  IV seed to use in the nonce and, where `aux_sec_present` is set,
	 *  in the `Aux Sec` field; Core does not check where it comes from.
	 *  A relay may pass the seed of the frame it relays. Given, Core
	 *  draws no seed for the frame, and its own IV seed state is neither
	 *  replaced nor advanced; given while `coreSecurityEnabled` is
	 *  `FALSE`, the command is rejected. */
	uint8_t aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
	/** `has_aux_sec`: whether `aux_sec` is given. Cleared, a protected
	 *  frame is sealed under the IV seed Core holds. */
	bool has_aux_sec;
};

/**
 * @brief Schedule a TX action of a given TU duration, bound to a
 *        CorePacket holding the data to transmit.
 *
 * @par Specification
 * Binds `CORE_Schedule_Tx_Command` (core-execution-service.md).
 * Solicits `CORE_CommandStatusEvent` (synchronous at intake) with ACCEPTED
 * plus the allocated handle, or REJECTED (no active timeframe, timeframe
 * overrun, schedule full, zero duration, `src_addr` given while
 * `src_addr_mode` is `EXTENDED` or `aux_sec` given while
 * `coreSecurityEnabled` is `FALSE`, or, while `coreSecurityEnabled` is
 * `TRUE`, a draw of a new IV seed the command needs that fails, after which
 * Core holds no seed). A protected transmission otherwise admitted with no
 * `aux_sec` has a new IV seed drawn through `RAL_Crypto_Iv_Seed_Command`
 * before it is accepted where Core holds none, or where the frame's TFC and
 * TUC, as the nonce holds them and compared TFC first, are not greater than
 * those of the previous frame Core used its seed for; a supplied `aux_sec`
 * draws nothing and neither replaces nor advances that state. The TUC a
 * frame airs is the slot's TUC plus `coreTxOffset` modulo
 * `RSTX_CORE_TUC_LIMIT`, in the header and in the nonce alike. At
 * acceptance Core fixes a protected frame's nonce - built from `src_addr`
 * or `coreShortAddress`, `aux_sec` or Core's own seed, the slot's TFC and
 * its TUC - and a Core that holds no TFC, no synchronization having set
 * one, holds one from that acceptance on; and it allocates the slot at the
 * first unallocated TU, determines the Core header and its size `H` -
 * `Security Enabled` set exactly while `coreSecurityEnabled` is `TRUE`, and
 * `Aux Sec` on a protected frame whose `aux_sec_present` asks for it -
 * declares the frame's region partition with
 * `psdu_length = H + data_len + F`, the header authenticated and the
 * payload encrypted on a protected frame and the whole frame unsecured on
 * any other, and then writes the header and reports the PSDU touched; a
 * declaration or mark the RAL refuses concludes the action with
 * ERROR_TX_FAILED behind its ACCEPTED status, and nothing of the frame is
 * written into a partition the RAL refused - which is what a frame the
 * CorePacket's PacketBuffer does not hold meets, `data_len` past
 * `max_data_len` behind the largest header. The slot is translated to
 * `RAL_Tx_Schedule_Command(tx_at = the slot's PTA,
 * packet_implicit_commit = true)`, and upon conclusion Core emits
 * `CORE_Schedule_Tx_CommandEndEvent` (terminal, from the RAL event context:
 * SUCCESS, ERROR_TX_FAILED or CANCELLED), closing the lifecycle. The
 * CorePacket is committed (immutable) from acceptance until then
 * (core-packet-manager-service.md), and Core writes nothing of it either:
 * the header written at the acceptance, and a protected frame's nonce fixed
 * there, stay as they are when a later synchronization changes the TFC, and
 * the channel is selected from the TFC the frame carries.
 *
 * What the CorePacket holds once the lifecycle has closed is what the
 * caller wrote, whatever status concludes the action and whether or not
 * a cipher is compiled in: the RAL beneath Core enciphers a protected
 * frame out of the caller's buffer rather than in it, so a caller may
 * schedule the same CorePacket again without rewriting its payload.
 * That guarantee is the RAL's and Core adds none of its own - it
 * restores nothing and reports nothing, the end event carrying a handle
 * and a status.
 *
 * @param core        Core instance.
 * @param duration_tu Slot duration in TU, greater than 0.
 * @param core_packet CorePacket carrying the payload to transmit.
 * @param params      Per-frame header parameters, or NULL for the
 *                    broadcast default (`dst_addr_mode = NONE`,
 *                    `src_addr_mode = NONE`, `aux_sec_present = FALSE`),
 *                    which is the only shape a frame with no addressing
 *                    and no `Aux Sec` takes.
 *
 * @return 0 if the synchronously emitted intake status was ACCEPTED,
 *         negative if it was REJECTED.
 */
int rstx_core_schedule_tx(struct rstx_core *core, uint32_t duration_tu,
			  struct rstx_core_packet *core_packet,
			  const struct rstx_core_tx_params *params);

/**
 * @brief The parameters of `CORE_Schedule_Rx_Command` beyond its
 *        duration and its CorePacket.
 *
 * @par Specification
 * Binds the `frame_control`, `src_addr` and `aux_sec` parameters of
 * `CORE_Schedule_Rx_Command` (core-execution-service.md).
 * Grouped into a struct the way the transmit command's per-frame
 * parameters are, and passed by reference, so a caller that gives none
 * passes NULL, which reads as `frame_control` 0 and neither optional
 * parameter given. The two optional parameters each carry a marker
 * saying whether they are given: a value whose marker is clear is not
 * given, whatever it holds.
 */
struct rstx_core_rx_params {
	/** `frame_control`: the Frame Control field of the protected frame
	 *  this action expects. Used only while `coreSecurityEnabled` is
	 *  `TRUE`, when the header it describes, of size `H`, is the
	 *  authenticated and not encrypted region of the reception's
	 *  partition, and a received frame whose own Frame Control field
	 *  differs from it is refused. */
	uint16_t frame_control;
	/** `src_addr`: a short address, read only while `has_src_addr` is
	 *  set. The short address to use in the nonce when the expected
	 *  frame carries no short source address. */
	uint16_t src_addr;
	/** `has_src_addr`: whether `src_addr` is given. */
	bool has_src_addr;
	/** `aux_sec`: an IV seed, read only while `has_aux_sec` is set. The
	 *  IV seed to use in the nonce when the expected frame carries no
	 *  `Aux Sec` field. */
	uint8_t aux_sec[RSTX_RAL_CRYPTO_IV_LEN];
	/** `has_aux_sec`: whether `aux_sec` is given. */
	bool has_aux_sec;
};

/**
 * @brief Schedule an RX action of a given TU duration, bound to a
 *        CorePacket that receives the payload.
 *
 * @par Specification
 * Binds `CORE_Schedule_Rx_Command` (core-execution-service.md).
 * Solicits `CORE_CommandStatusEvent` (synchronous at intake) with ACCEPTED
 * plus the allocated handle, or REJECTED (no active timeframe, timeframe
 * overrun, schedule full, a slot no longer than `coreTxOffset`, which zero
 * duration is, or an offset under the bound PHY's lead). On acceptance Core
 * allocates the slot, and before it issues `RAL_Rx_Schedule_Command` it
 * declares the partition of the CorePacket's PacketBuffer: while
 * `coreSecurityEnabled` is `FALSE` the unsecured partition at the largest
 * PSDU the PacketBuffer accepts, and while it is `TRUE` the header
 * `frame_control` describes, of size `H`, authenticated and not encrypted
 * and the payload authenticated and encrypted, with
 * `psdu_length = H + max_data_len + F`; a declaration the RAL refuses
 * concludes the action ERROR_RX_FAILED behind its ACCEPTED status, with no
 * `RAL_Rx_Schedule_Command` issued. Core then translates the slot to
 * `RAL_Rx_Schedule_Command` around the slot start with the configured
 * guard, the action's own CorePacket's PacketBuffer as its `packet` and, as
 * its `frame_timeout`, the on-air duration past the PTA of the largest
 * complete on-air PSDU that buffer accepts, the MIC included where the
 * frame is protected; how long a slot has to be to contain that is the
 * caller's to size. A slot scheduled with the discovery intent is submitted
 * as a detection window over the slot instead - one guard before the
 * expected PTA to one scan tail before the slot's end as that PTA displaces
 * it, and no later than the last instant an empty window's own conclusion
 * stays inside the slot - where that window is wider than the guarded one,
 * the slot exceeding its scan tail plus the guard. That cap is not floored
 * at the guarded width, so a discovery slot in that band takes a narrower
 * late edge than one scheduled without the intent. That is never the RAL's
 * `scan` parameter, which Core issues for no operation at all: a timer-free
 * Core has no instant at which to bound an unbounded listen. Upon
 * conclusion Core emits `CORE_Schedule_Rx_CommandEndEvent` (terminal, from
 * the RAL event context: SUCCESS with the CorePacket,
 * ERROR_DETECTION_TIMEOUT, ERROR_RX_FAILED, or CANCELLED; a reception whose
 * Core header Core refuses - another format, or a destination PAN naming
 * another network - is ERROR_RX_FAILED like any other frame it could not
 * use, closing the lifecycle. The reception radio timestamp is retained
 * internally for rstx_core_tref_sync() via the handle; radio time is never
 * exposed.
 *
 * @param core        Core instance.
 * @param duration_tu Slot duration in TU, greater than 0.
 * @param core_packet CorePacket into which the received payload is
 *                    delivered.
 * @param discovery   The receive intent: TRUE where the slot is
 *                    scheduled to find a network rather than to
 *                    receive a transmission the device expects, which
 *                    selects the whole-slot detection window.
 *                    The parameter is this project's own until
 *                    adopted: `CORE_Schedule_Rx_Command` defines no
 *                    parameter that could carry the intent, and this
 *                    project proposes it upstream.
 * @param params      The command's other parameters, or NULL for none
 *                    given, which reads as `frame_control` 0.
 *
 * @return 0 if the synchronously emitted intake status was ACCEPTED,
 *         negative if it was REJECTED.
 */
int rstx_core_schedule_rx(struct rstx_core *core, uint32_t duration_tu,
			  struct rstx_core_packet *core_packet,
			  bool discovery,
			  const struct rstx_core_rx_params *params);

/**
 * @brief Schedule a skip: a slot reserving an idle interval.
 *
 * @par Specification
 * Binds `CORE_Schedule_Skip_Command` (core-execution-service.md).
 * Solicits `CORE_Schedule_Skip_CommandEndEvent` (synchronous terminal
 * at intake, since a skip is a slot, not an action: SUCCESS,
 * ERROR_NO_TIMEFRAME, ERROR_OVERRUN, ERROR_SCHEDULE_FULL, or
 * ERROR_INVALID_VALUE for duration 0). A skip allocates no handle.
 * With `allow_sleep` set the skip's interval is the window Core may
 * sleep the radio in, and Core takes it where the binding offers a
 * wake alarm: once the RAL is idle and the window has begun, Core
 * sends the RAL to SLEEP and wakes it at the latest instant that still
 * leaves the next action the RAL's wake-up time and scheduling lead
 * ahead of its target, emitting `CORE_Wakeup_Event` with that action's
 * handle before submitting it. Consecutive permitted skips make one
 * window; a window too short to sleep and wake in is not slept.
 *
 * @param core        Core instance.
 * @param duration_tu Slot duration in TU, greater than 0.
 * @param allow_sleep If true, Core is allowed to sleep the radio during
 *                    the skip.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_schedule_skip(struct rstx_core *core, uint32_t duration_tu,
			    bool allow_sleep);

/**
 * @brief Cancel the action identified by its handle.
 *
 * @par Specification
 * Binds `CORE_Cancel_Command` (core-execution-service.md).
 * Solicits `CORE_Cancel_CommandEndEvent` (synchronous terminal: SUCCESS, or
 * ERROR_ACTIVE_COMMAND_NOT_FOUND for an unknown handle). On success the
 * underlying RAL operation (if submitted) is aborted through
 * `RAL_Cancel_Command` and the cancelled action's own end event is emitted
 * with command_status = CANCELLED. The remainder of the cancelled slot is
 * treated as a skip; its TU interval is not reused (core-overview.md "Slot
 * order").
 *
 * @param core           Core instance.
 * @param command_handle Handle of the action to cancel, from
 *                       `CORE_CommandStatusEvent`.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_cancel(struct rstx_core *core, rstx_core_handle_t command_handle);

/* ------------------------------------------------------------------ */
/* Synchronization Service commands (core-synchronization-service.md)  */
/* ------------------------------------------------------------------ */

/**
 * @brief Set or modify TREF from a system time instant.
 *
 * @par Specification
 * Binds `CORE_Tref_Set_Command` (core-synchronization-service.md).
 * Solicits `CORE_Tref_Set_CommandEndEvent` (synchronous terminal:
 * SUCCESS with the new TREF; ERROR_INVALID_VALUE when the RAL refuses
 * the wake the correspondence pair needs, or when the instant is not a
 * valid SystemInstant, which this binding reads as an instant whose
 * radio time extrapolation a signed 64-bit radio time difference
 * cannot carry). Core captures the corresponding radio time and
 * associates TUC 0 with the instant; the correspondence capture and
 * extrapolation follow the port binding. The new TREF takes effect
 * immediately: under a standing schedule every slot not yet submitted
 * to the RAL moves with it and keeps its TUC, and the next timeframe
 * starts where the moved one ends. The timeframe counter and the
 * confirmation the receive window's drift term is measured from are
 * left as they are; the TFC Core holds is released, so the next
 * synchronization can set it from any received frame.
 *
 * @param core                Core instance.
 * @param system_time_instant System time instant to become TUC 0.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_tref_set(struct rstx_core *core,
		       rstx_system_instant_t system_time_instant);

/**
 * @brief Read the current TREF as a system time value.
 *
 * @par Specification
 * Binds `CORE_Tref_Get_Command` (core-synchronization-service.md).
 * Solicits `CORE_Tref_Get_CommandEndEvent` (synchronous terminal:
 * SUCCESS with the current TREF, or ERROR_TREF_NOT_SET when no
 * TREF is established).
 *
 * @param core Core instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_tref_get(struct rstx_core *core);

/**
 * @brief Set TREF from the reception timestamp of a completed RX
 *        action.
 *
 * @par Specification
 * Binds `CORE_Tref_Sync_Command` (core-synchronization-service.md).
 * Solicits `CORE_Tref_Sync_CommandEndEvent` (synchronous terminal:
 * SUCCESS with the new TREF; ERROR_INVALID_ACTION if the handle does
 * not identify an RX action whose lifecycle has closed;
 * ERROR_NOT_SYNCHRONIZABLE if the received Core header carries no TUC
 * or a TUC that is not a position inside the timeframe the frame
 * arrived in; ERROR_INVALID_VALUE if the RAL refuses the wake the
 * correspondence pair needs). Core back-computes the sender's start of
 * the reception's timeframe as the retained PTA radio timestamp minus
 * received TUC times coreTuSize, avoiding system-time quantization, and
 * moves the current TREF by how far that lies from where this node's
 * grid put the same timeframe - which is the back-computation itself
 * for a reception of the current timeframe. The TFC set is the frame's
 * for the timeframe it was received in, advanced by the timeframes
 * scheduled since, and Core holds a TFC from then on; a reception
 * already queued takes the TFC of its timeframe when it is submitted,
 * and a transmission already accepted keeps the header and the channel
 * it was accepted with. The new TREF takes effect immediately.
 *
 * The TUC refusal is this binding's: a node that checks no identity
 * can still refuse a frame whose claim its own schedule contradicts.
 *
 * @param core           Core instance.
 * @param command_handle Handle of the receive action whose reception
 *                       sets the new TREF.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_tref_sync(struct rstx_core *core,
			rstx_core_handle_t command_handle);

/**
 * @brief Read the bound system time source.
 *
 * Implementation-level, not an OpenSTX primitive: upper layers need
 * "now" to seed rstx_core_tref_set() without owning the platform
 * port, and the Core port is the only system time binding the stack
 * has.
 *
 * @param core Core instance.
 *
 * @return Current SystemInstant of the bound source.
 */
rstx_system_instant_t rstx_core_system_now(const struct rstx_core *core);

/**
 * @brief The lead the RAL's transmit intake applies, in whole system
 *        time ticks.
 *
 * Implementation-level, not an OpenSTX primitive:
 * `radioSchedulingLead` increased by the stored `phyTxRmarkerOffset`,
 * which is the interval a transmission's `tx_at` must lie ahead of the
 * intake's sample of radio time, read from the RAL when this is called
 * and expressed in the clock rstx_core_tref_set() takes, rounded up so
 * that an instant placed this many system ticks ahead of another lies
 * at least the lead ahead of it in radio time.
 *
 * Core knows both clocks and the layer above knows neither ratio, so
 * the conversion is served here rather than restated there. What reads
 * it is a protocol anchoring a reference ahead of "now" for an action
 * it commits at once: rstx_bcast_start() derives its start headroom
 * from it.
 *
 * @param core Initialised Core instance.
 *
 * @return The transmit intake's lead, in system time ticks.
 */
rstx_system_instant_t rstx_core_tx_lead_sys(const struct rstx_core *core);

/**
 * @brief Ticks that consecutive discovery receive slots of one duration
 *        leave uncovered between them.
 *
 * Implementation-level, not an OpenSTX primitive: a receive slot
 * scheduled with the discovery intent is covered from `coreRxGuard`
 * before its expected PTA to the late edge Core places, and the slot
 * holds more time than that. What is left over is this quantity, and it
 * is nothing an upper layer sets directly, though a write of
 * `coreRxGuard`, of `coreTxOffset` or of the RAL's `phyTxRmarkerOffset`
 * moves it, and so does the capacity of the CorePacket the windows
 * receive into: the late edge holds the airtime of the largest PSDU
 * that CorePacket's PacketBuffer accepts.
 *
 * It is something an upper layer has to KNOW. A protocol whose
 * discovery window is a whole timeframe AND whose grid advances by
 * exactly one timeframe puts the uncovered stretch at the same phase of
 * every timeframe, so a transmitter that falls in it falls in it
 * forever. Stepping the grid past it is the protocol's answer, and the
 * step has to clear this stretch and to stay inside the covered one
 * (rstx-bcast does exactly that).
 *
 * The stretch is NOT the tail Core leaves at the end of the slot: the
 * window opens `coreRxGuard` before a PTA that sits `coreTxOffset` past
 * the slot's own start, so the head of the next slot is uncovered too
 * where that offset exceeds the guard, and covered beyond the slot's
 * own start where it does not. Both ends are measured here, from the
 * same arithmetic that places the window, because a layer above can
 * compute neither: its terms are the port's, the RAL's stored transmit
 * calibration and two Core attributes, and their effect on the window's
 * edges is Core's to know.
 *
 * A duration too short for the whole-slot form keeps the guarded
 * window, and is answered from it: the slot less two `coreRxGuard`, or
 * 0 where the slot holds no more, before any drift term a confirmed
 * instance adds to that window's late edge.
 *
 * Measured in a configured instance: the offset is held in TU, so an
 * instance whose `coreTuSize` has never been written has no slot
 * duration in ticks yet and this answers 0. A caller deriving a step
 * writes the size it will run on first, which is what
 * rstx_bcast_start() does.
 *
 * @param core         Core instance.
 * @param slot_tu      Duration of the discovery slot in TU, which is
 *                     also the period the windows repeat at wherever
 *                     Core accepts a slot of that duration.
 * @param max_data_len The `max_data_len` the windows' CorePacket was
 *                     created with.
 *
 * @return Uncovered stretch in radio ticks.
 */
uint64_t rstx_core_scan_blind_ticks(const struct rstx_core *core,
				    uint32_t slot_tu, uint16_t max_data_len);

/**
 * @brief Whether a receive slot of a duration would be admitted, as far
 *        as its own geometry goes.
 *
 * Implementation-level, not an OpenSTX primitive: it answers, without
 * scheduling anything, the refusals rstx_core_schedule_rx() makes from
 * the slot's duration alone - a slot longer than `coreTxOffset` and
 * `coreTxOffset` over the bound PHY's lead - computed as intake computes
 * them. It says nothing about a schedule: an open timeframe, the room
 * left in it, a free entry and a live CorePacket are checked at the
 * command.
 *
 * It is the counterpart of rstx_core_scan_blind_ticks() and
 * rstx_core_tx_offset_floor_tu(): whether a duration can be run is
 * nothing a protocol chooses and something it has to know before it
 * commits a layout, since a refusal that arrives at a commit arrives
 * after the schedule ahead of it was taken.
 *
 * @param core        Core instance. Reads `coreTuSize` and
 *                    `coreTxOffset` as they stand.
 * @param duration_tu Duration of the receive slot in TU.
 *
 * @return true where the slot would be admitted, false otherwise.
 */
bool rstx_core_rx_slot_admissible(const struct rstx_core *core,
				  uint32_t duration_tu);

/**
 * @brief Smallest `coreTxOffset`, in TU, that keeps a slot's operation
 *        inside the slot on the bound PHY.
 *
 * Implementation-level, not an OpenSTX primitive: the PTA is the
 * beginning of the PSDU on air, so a PHY's sync header and PHY header
 * are transmitted BEFORE the instant Core anchors a slot to. An offset
 * that does not cover that span leaves the beginning of every
 * transmission outside its slot, which the Slots section forbids, so
 * Core refuses an action while the offset is below this floor.
 *
 * It is the head of the slot, and it is the counterpart of
 * rstx_core_scan_blind_ticks(): nothing about it is a protocol's to
 * choose, and the size of it is a protocol's to know. The RAL serves
 * the PHY span it is computed from as `phyPtaLead`, which Core reads
 * when it is initialised.
 *
 * Zero on a platform whose PTA appears on air with nothing ahead of it,
 * which is what the simulator models.
 *
 * @param core Core instance. Reads `coreTuSize`, so the value is 0
 *             until that attribute has been written.
 *
 * @return Floor in TU.
 */
uint32_t rstx_core_tx_offset_floor_tu(const struct rstx_core *core);

/* ------------------------------------------------------------------ */
/* Configuration Service commands (core-configuration-service.md)      */
/* ------------------------------------------------------------------ */

/**
 * @brief Update a Core configuration attribute.
 *
 * @par Specification
 * Binds `CORE_Config_Set_Command` (core-configuration-service.md).
 * Solicits `CORE_Config_Set_CommandEndEvent` (synchronous terminal:
 * SUCCESS; ERROR_NOT_ALLOWED while the schedule holds an upcoming
 * action slot - an action until the lifecycle of the command that
 * scheduled it closes, a skip freezing nothing - for read-only
 * attributes, or for a coreTuSize write while a timeframe is active;
 * ERROR_UNSUPPORTED for unknown attributes; ERROR_INVALID_VALUE when
 * validation fails, which a `coreSecurityKey` written through this
 * carrier does).
 *
 * The security attributes take effect through the RAL Security Service
 * and answer as their rules give, after the refusals above:
 * a write of `TRUE` to `coreSecurityEnabled` is refused ERROR_NOT_ALLOWED
 * where it is already `TRUE`, ERROR_UNSUPPORTED where the RAL reported
 * `nonceSize` 0 and ERROR_NOT_ALLOWED where no key was written and
 * installed since security was last turned off, and then writes
 * `coreMicSize` to the RAL's `micSize`, staying `FALSE` with
 * ERROR_NOT_ALLOWED where the RAL is busy and ERROR_INVALID_VALUE
 * otherwise; a write of `FALSE` issues `RAL_Crypto_RemoveKey_Command` on
 * a RAL that has a cipher and keeps the attribute with ERROR_NOT_ALLOWED
 * where the RAL refuses it busy; a write of `coreMicSize` while
 * `coreSecurityEnabled` is `TRUE` is refused ERROR_NOT_ALLOWED.
 *
 * The write window is narrow, and where a skip is what holds it
 * closed nothing reports when it opens: a skip completes at intake and
 * emits no event when its interval ends, so a caller refused for one
 * retries at its next scheduling command rather than waking on
 * anything. A client that keeps its schedule full - which a Core
 * owning no timers obliges - therefore has at most one instant per
 * cycle at which a write is admissible, the end event of a timeframe's
 * last action, before it allocates the remainder. A timeframe none of
 * whose actions reached the radio has none: its actions conclude inside
 * the commands that scheduled them, so the last one ends at the
 * instant the timeframe was opened, with the previous timeframe's
 * remainder skip still ahead.
 *
 * @param core      Core instance.
 * @param attribute Attribute to update.
 * @param value     New value.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_config_set(struct rstx_core *core,
			 enum rstx_core_conf_attr attribute,
			 rstx_core_conf_value_t value);

/**
 * @brief Update a Core configuration attribute whose value is an octet
 *        string.
 *
 * @par Specification
 * Binds `CORE_Config_Set_Command` (core-configuration-service.md)
 * for the one attribute whose `value` is an octet string,
 * `coreSecurityKey`: the command's `value` is carried as `value_len`
 * octets at `value` rather than in the integer carrier. Solicits the same
 * `CORE_Config_Set_CommandEndEvent` rstx_core_config_set() does, after
 * the same refusals in the same order, and a value this carrier cannot
 * hold for the attribute fails validation: an attribute whose value is
 * not an octet string, and a key that is not 16 or 32 octets, end
 * ERROR_INVALID_VALUE. A key is installed through
 * `RAL_Crypto_ConfigureKey_Command`, whose refusal ends ERROR_UNSUPPORTED
 * where the RAL has no cipher, ERROR_NOT_ALLOWED where it is busy and
 * ERROR_INVALID_VALUE otherwise, a key length the RAL does not support
 * included. The octets are read during the call and Core keeps no copy of
 * them.
 *
 * @param core      Core instance.
 * @param attribute Attribute to update.
 * @param value     The value's octets; not retained.
 * @param value_len Octets of `value`.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_config_set_octets(struct rstx_core *core,
				enum rstx_core_conf_attr attribute,
				const uint8_t *value, size_t value_len);

/**
 * @brief Read a Core configuration attribute.
 *
 * @par Specification
 * Binds `CORE_Config_Get_Command` (core-configuration-service.md).
 * Solicits `CORE_Config_Get_CommandEndEvent` (synchronous terminal:
 * SUCCESS with the value, ERROR_UNSUPPORTED for unknown attributes, or
 * ERROR_NOT_ALLOWED for the write-only `coreSecurityKey`). Core state is
 * not modified. coreTuSize reads 0 until first set.
 *
 * @param core      Core instance.
 * @param attribute Attribute to read.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_config_get(struct rstx_core *core,
			 enum rstx_core_conf_attr attribute);

/* ------------------------------------------------------------------ */
/* Frame security                                                      */
/* ------------------------------------------------------------------ */

/*
 * Whether Core protects its frames is `coreSecurityEnabled`, which the
 * layer above turns on by writing a key to `coreSecurityKey` and then
 * `TRUE` to the attribute; a RAL that has a cipher carries unprotected
 * frames until then. While it is on, every frame Core transmits sets
 * `Security Enabled` and carries `Aux Sec` where `aux_sec_present` asks
 * for it, whatever shape its header takes; its header is the authenticated
 * and not encrypted region and its payload the authenticated and encrypted
 * one; and it is scheduled with the thirteen octets of Core's nonce as its
 * `nonce`, committed with the command, fixed with the header at its
 * acceptance, under the `aux_sec` the transmission supplies or else the IV
 * seed Core holds - drawn where Core holds none or where the frame's TFC
 * and TUC do not follow those of the previous frame it used its seed for,
 * a synchronization taking none. Each protected reception checks the
 * header its `frame_control` describes and commits the nonce built from
 * the values the receive procedure names - Core's own TFC and TUC where it
 * holds a TFC and otherwise the frame's, and the frame's seed and short
 * source address or else the `aux_sec` and `src_addr` it was given - at
 * the data event of the header's last octet, or with the command where
 * every value is known before the frame. A received frame whose
 * `Security Enabled` bit is not what Core's protection asks for is
 * refused.
 *
 * The Core header's shape, published for the clients that read a frame
 * behind it: a client finding a payload behind a header, a protocol
 * bounding a quantity by a field's width, and a tool decoding frames -
 * and a client reading these values is better than a client repeating
 * them, because a repeated literal is one that stops matching.
 */

/** @brief Core header size in octets when the header carries both time
 *         fields and nothing else, which is what an unprotected frame
 *         addressing nobody and announcing no source has: the
 *         two-octet Frame Control field, the four-octet timeframe
 *         counter and the three-octet TUC. This tree's protocol
 *         transmits it while it announces no source, its default with
 *         protection off. Implementation level, not an OpenSTX
 *         primitive. */
#define RSTX_CORE_HDR_SIZE_TFC_TUC 9

/** @brief The value of `coreShortAddress` that means no short address
 *         is assigned, and the value a fresh instance holds.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_SHORT_ADDRESS_NONE 0xffffu

/** @brief The broadcast PAN ID, accepted by all PANs, and the value a
 *         fresh instance's `corePanId` holds. Implementation level,
 *         not an OpenSTX primitive. */
#define RSTX_CORE_PAN_ID_BROADCAST 0xffffu

/** @brief Smallest Core header in octets: the Frame Control field
 *         alone, which is what a frame carrying neither addressing nor
 *         a TUC has. Implementation level, not an OpenSTX
 *         primitive. */
#define RSTX_CORE_HDR_SIZE_MIN 2

/** @brief Width in octets of the TUC field of a Core header.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TUC_LEN 3

/** @brief The number of values the three octets of
 *         `RSTX_CORE_HDR_TUC_LEN` carry: the TUC a frame airs - its
 *         slot's TUC plus `coreTxOffset` - is that sum modulo this, in
 *         the header and in the nonce, which is the TUC's known
 *         wraparound. Implementation level, not an OpenSTX
 *         primitive. */
#define RSTX_CORE_TUC_LIMIT 0x1000000u

/** @brief Width in octets of the timeframe counter field of a Core
 *         header, which is the width `coreTimeframeCounter` counts in.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TFC_LEN 4

/** @brief The number of values the four octets of
 *         `RSTX_CORE_HDR_TFC_LEN` carry: `coreTimeframeCounter` counts
 *         modulo this and a write of this or more is refused.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_TFC_LIMIT 0x100000000ull

/** @brief Width in octets of the auxiliary security field `Aux Sec`: the
 *         four octets of the IV seed used for the frame, which a frame
 *         carries where its `Aux Sec Present` bit is set and Core writes
 *         into a protected frame whose `aux_sec_present` asks for it.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_AUX_SEC_LEN 4

/** @brief `L` of `CORE_Packet_Create_Command`: the size in octets of the
 *         largest Core header this binding's frame format allows - the
 *         Frame Control field, a destination PAN and an EXTENDED
 *         destination address, a source PAN and an EXTENDED source
 *         address (the PAN ID Compression bit set, the two PANs equal),
 *         both time fields and `Aux Sec` (core-packet-manager-service.md,
 *         core-overview.md "Frame format"). Written from the field
 *         widths, so it follows them. Implementation level, not an
 *         OpenSTX primitive. */
#define RSTX_CORE_HDR_SIZE_MAX                                          \
	(RSTX_CORE_HDR_SIZE_MIN + 2 + 8 + 2 + 8 + RSTX_CORE_HDR_TFC_LEN + \
	 RSTX_CORE_HDR_TUC_LEN + RSTX_CORE_HDR_AUX_SEC_LEN)

/** @brief The value `coreMicSize` holds until it is written: the octets
 *         of MIC in the frames Core protects (core-configuration-service.md
 *         "Core Configuration Attributes"). Implementation level, not an
 *         OpenSTX primitive. */
#define RSTX_CORE_MIC_SIZE_DEFAULT 4

/** @brief Offset in octets of the timeframe counter field within a Core
 *         header that carries no addressing. The counter precedes the
 *         TUC in the drafted field order. Implementation level, not
 *         an OpenSTX primitive. */
#define RSTX_CORE_HDR_TFC_OFF 2

/** @brief Offset in octets of the TUC field within a Core header that
 *         carries both time fields and no addressing.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TUC_OFF 6

/** @brief The Frame Control field of an unprotected Core header
 *         addressing nobody and carrying both time fields: Frame Type
 *         `001`, TFC Present and TUC Present set, every other bit clear.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_FC_TFC_TUC 0x0031u

/** @brief Core header size in octets of the protected frame this tree's
 *         protocol transmits and names as the `frame_control` its
 *         receptions expect: the Frame Control field, a two-octet SHORT
 *         source address, both time fields and `Aux Sec`, which is every
 *         value a node without the TFC needs to check the frame. With no
 *         destination the PAN ID Compression bit is clear and no source
 *         PAN is carried. Implementation level, not an OpenSTX
 *         primitive. */
#define RSTX_CORE_HDR_SIZE_ADDRESSED 15

/** @brief Width in octets of a SHORT address on air.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_SHORT_ADDR_LEN 2

/** @brief Offset in octets of the source address field within the
 *         header `RSTX_CORE_HDR_SIZE_ADDRESSED` measures.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_ADDRESSED_SRC_OFF 2

/** @brief Offset in octets of the timeframe counter within the header
 *         `RSTX_CORE_HDR_SIZE_ADDRESSED` measures. Implementation level,
 *         not an OpenSTX primitive. */
#define RSTX_CORE_HDR_ADDRESSED_TFC_OFF 4

/** @brief Offset in octets of the TUC within the header
 *         `RSTX_CORE_HDR_SIZE_ADDRESSED` measures. Implementation level,
 *         not an OpenSTX primitive. */
#define RSTX_CORE_HDR_ADDRESSED_TUC_OFF 8

/** @brief Offset in octets of `Aux Sec` within the header
 *         `RSTX_CORE_HDR_SIZE_ADDRESSED` measures. Implementation level,
 *         not an OpenSTX primitive. */
#define RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF 11

/** @brief The Frame Control field of the header
 *         `RSTX_CORE_HDR_SIZE_ADDRESSED` measures, protected:
 *         `RSTX_CORE_HDR_FC_TFC_TUC` with Security Enabled and Aux Sec
 *         Present set and the source addressing mode SHORT, no
 *         destination. Implementation level, not an OpenSTX
 *         primitive. */
#define RSTX_CORE_HDR_FC_ADDRESSED 0x20b9u

/* ------------------------------------------------------------------ */
/* Packet Manager Service commands (core-packet-manager-service.md)    */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a CorePacket and its associated RAL PacketBuffer.
 *
 * @par Specification
 * Binds `CORE_Packet_Create_Command` (core-packet-manager-service.md).
 * Solicits `CORE_Packet_Create_CommandEndEvent` (synchronous terminal):
 * SUCCESS with the created CorePacket, whose data_len is 0;
 * ERROR_INVALID_VALUE where `max_data_len` is 0 or past
 * `PHY_MAX_PSDU_LENGTH - L - M - F` - `L` being `RSTX_CORE_HDR_SIZE_MAX`,
 * `M` `coreMicSize` on a RAL that has a cipher and 0 otherwise, `F` the
 * RAL's `fcsLength`; or ERROR_BUFFER_ALLOC_FAILED where Core cannot
 * allocate `L + max_data_len + F + bufferSpaceMargin` octets for
 * `buffer_data` or the RAL cannot create the PacketBuffer. The checks run
 * in that order, so a refused `max_data_len` allocates nothing.
 *
 * The PacketBuffer is created through `RAL_Buffer_Create_Command` as a
 * GeneralPurposePacketBuffer over exactly
 * `L + max_data_len + F + bufferSpaceMargin` octets of a pool slot
 * inside this Core instance, so the CorePacket holds `max_data_len`
 * payload octets behind the largest header and a frame its buffer does
 * not hold is refused where its partition is declared. `data` starts `L`
 * octets into the PSDU, where a payload of `max_data_len` octets reaches
 * no octet past the buffer whatever header a transmission writes ahead
 * of it. No region partition is declared here; each action declares its
 * own, a protected reception from the `max_data_len` given here. The
 * created packet stays associated with its PacketBuffer until it is
 * deleted. The pool is a member of the caller-allocated Core instance,
 * so Core allocates nothing at run time and the party that allocates the
 * instance owns the frame octets.
 *
 * @param core         Core instance.
 * @param max_data_len `max_data_len`: the most payload octets the
 *                     CorePacket can hold.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_packet_create(struct rstx_core *core, uint16_t max_data_len);

/**
 * @brief Delete a CorePacket and release its associated PacketBuffer.
 *
 * @par Specification
 * Binds `CORE_Packet_Delete_Command` (core-packet-manager-service.md).
 * Solicits `CORE_Packet_Delete_CommandEndEvent` (synchronous
 * terminal: SUCCESS, ERROR_PACKET_NOT_FOUND for an invalid
 * CorePacket, or ERROR_PACKET_IN_USE while the packet is bound to an
 * open TX/RX action lifecycle). After deletion the octets behind
 * CorePacket data are no longer guaranteed valid.
 *
 * @param core        Core instance.
 * @param core_packet CorePacket to delete.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_packet_delete(struct rstx_core *core,
			    struct rstx_core_packet *core_packet);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_CORE_H_ */
