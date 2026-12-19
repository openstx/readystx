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
 * The primitive-to-C mapping follows the same rules as the RAL binding,
 * but for the int a command returns: 0 where the synchronously emitted
 * intake or terminal status was ACCEPTED or SUCCESS, and otherwise a
 * negative errno value standing for that status, several statuses
 * sharing one. The status itself is the end event's, which remains the
 * normative interface.
 * Core is implemented as an event-driven state machine on top of the RAL:
 * slot actions are submitted to the RAL with absolute radio-time targets
 * derived from TREF and the TUC, and the only timer it uses is the
 * system-time wake alarm its binding offers, for a skip it sleeps the
 * radio in and for an action whose radio time lies beyond half the
 * radio counter's period.
 *
 * @note Calling contract, and it is a correctness precondition rather
 *       than a style rule. Core inherits the RAL's contract
 *       unchanged, because a Core command reaches the RAL inside the
 *       calling context and a Core action concludes inside the RAL event
 *       that concluded it. No command function here takes a lock. Every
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
 * Bound to the platform system time source through struct
 * rstx_core_port; on Zephyr this is k_uptime_ticks() with
 * SYSTEM_TIME_FREQUENCY = CONFIG_SYS_CLOCK_TICKS_PER_SEC.
 *
 * @par Specification Binds `SystemInstant` (core-overview.md "System time");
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
 * @par Specification Binds the command handle concept
 * (core-overview.md "Command handles").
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
	 *  (CORE_CommandStatusEvent only). */
	RSTX_CORE_REJECTED,
	/** `CANCELLED`: action terminated by CORE_Cancel_Command. */
	RSTX_CORE_CANCELLED,
	/** `ERROR_TIMEFRAME_ACTIVE`: a timeframe is active and not fully
	 *  allocated (timeframe scheduling). */
	RSTX_CORE_ERROR_TIMEFRAME_ACTIVE,
	/** `ERROR_TREF_NOT_SET`: no TREF established. */
	RSTX_CORE_ERROR_TREF_NOT_SET,
	/** `ERROR_SCHEDULE_FULL`: coreUpcomingScheduleCapacity
	 *  reached. */
	RSTX_CORE_ERROR_SCHEDULE_FULL,
	/** `ERROR_NO_TIMEFRAME`: no timeframe active for a skip. */
	RSTX_CORE_ERROR_NO_TIMEFRAME,
	/** `ERROR_OVERRUN`: skip duration would overrun the remaining
	 *  timeframe. */
	RSTX_CORE_ERROR_OVERRUN,
	/** `ERROR_TX_FAILED`: the underlying RAL TX operation failed or
	 *  was rejected at RAL intake. Like every other conclusion it
	 *  leaves the CorePacket's payload as the caller wrote it;
	 *  rstx_core_schedule_tx states what a client may rely on there. */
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
	/** `ERROR_ACTIVE_COMMAND_CLOSED`: the RAL command Core had issued
	 *  for the command a cancel identifies closed its lifecycle before
	 *  the RAL cancelled it. */
	RSTX_CORE_ERROR_ACTIVE_COMMAND_CLOSED,
	/** `ERROR_INVALID_VALUE`: value failed validation (config write,
	 *  a Tref_Set instant whose radio time extrapolation a signed
	 *  64-bit difference cannot carry). No Tref_Sync ends with it. */
	RSTX_CORE_ERROR_INVALID_VALUE,
	/** `ERROR_INVALID_ACTION`: Tref_Sync handle does not identify a
	 *  closed RX action. */
	RSTX_CORE_ERROR_INVALID_ACTION,
	/** `ERROR_NOT_SYNCHRONIZABLE`: referenced reception carries no
	 *  TUC in its Core header, or did not end SUCCESS. */
	RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE,
	/** `ERROR_NOT_ALLOWED`: command not permitted now (config write
	 *  with upcoming actions or read-only attribute). */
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
	/** `ERROR_START_PASSED`: the start of the timeframe a timeframe
	 *  scheduling request asks for, the end of the previous
	 *  timeframe's TU interval, has passed. */
	RSTX_CORE_ERROR_START_PASSED,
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
 * Its contents are `data` and `data_len`, the payload, and Core writes
 * none of them either. The Core header lies outside them: Core writes it
 * at the acceptance and, on an unprotected frame, the TFC field again
 * before the frame's command is issued where a synchronization has
 * numbered the frame's timeframe since. What the payload
 * holds once a transmission of it has concluded is stated at
 * rstx_core_schedule_tx. While a CorePacket is bound to an RX action
 * whose lifecycle has not closed, the upper layer does not write data
 * or data_len: a reception that ends SUCCESS sets them to the payload
 * received, and one that ends otherwise leaves where data begins and
 * data_len as they were, the octets not guaranteed.
 *
 * @par Specification Binds `CorePacket` (core-overview.md "The
 * CorePacket object"); the public fields mirror the spec's
 * parameter table.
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
	 *  protected reception into it declares its RSDU from and no
	 *  reception into it delivers more than.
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
 * @par Specification Binds the attribute set of
 * core-configuration-service.md "Core Configuration Attributes".
 */
enum rstx_core_conf_attr {
	/** `coreTuSize`: duration of one TU in radio ticks, read/write.
	 *  Reads, until written, the whole radio ticks in one period of a
	 *  32.768 kHz clock - `radioTimeFrequency` over 32768, truncated,
	 *  and 1 for a slower radio clock - so the first timeframe's
	 *  precondition holds from initialisation. A Set is rejected while
	 *  a timeframe is active, which is until the most recently
	 *  scheduled one is fully allocated with slots and its TU interval
	 *  has ended. */
	RSTX_CORE_ATTR_TU_SIZE = 0,
	/** `coreTxOffset`: distance in TU between the start of a transmit
	 *  slot and the PTA of the transmitted PPDU, read/write. Until
	 *  written it is the least whole number of TU no shorter than
	 *  `coreRxGuard` and the RAL's `phyPrePtaDuration` together, as
	 *  Core holds them when it is initialised: a reception's window opens one
	 *  guard ahead of the PTA and the headers of a frame at that edge
	 *  are on air ahead of it, so the default holds both inside the
	 *  slot. Core places every PTA this far past its slot's start and
	 *  refuses no slot for its length against it: a client that
	 *  contains its operations in their slots sizes the slots past it,
	 *  and writes it past its own drift room where it has one. A Set is
	 *  rejected while a timeframe is active, as one of `coreTuSize` is,
	 *  and a transmission or a reception whose slot's TUC plus this
	 *  offset is `RSTX_CORE_TUC_LIMIT` or more is rejected. */
	RSTX_CORE_ATTR_TX_OFFSET,
	/** `coreShortAddress`: the short address the local node uses in
	 *  the network, read/write. A fresh instance holds `0xffff`,
	 *  which Core gives no meaning of its own. */
	RSTX_CORE_ATTR_SHORT_ADDRESS,
	/** `coreExtendedAddress`: the extended address assigned to the
	 *  local node, read/write, default 0, which Core gives no meaning
	 *  of its own. */
	RSTX_CORE_ATTR_EXTENDED_ADDRESS,
	/** `corePanId`: local PAN ID, read/write, default `0xffff`: the
	 *  `Src PAN` of a transmitted frame whose destination PAN is this
	 *  one, and the PAN a received destination PAN is compared with. */
	RSTX_CORE_ATTR_PAN_ID,
	/** `coreUpcomingScheduleCapacity` (read-only, constant): maximum
	 *  schedule entries not yet run to completion, an entry being a
	 *  slot (including skips) or a timeframe start. */
	RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY,
	/** `coreExpiredScheduleCapacity` (read-only, constant, at least 1):
	 *  maximum number of RX actions Core retains after the lifecycles
	 *  of the commands that scheduled them have closed, so that their
	 *  handles stay valid for `CORE_Tref_Sync_Command`. */
	RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY,
	/** `coreChannelMap`: the channels this node uses, as a set - bit
	 *  `n` set means channel `n` is in use. Read/write, default 0,
	 *  which is no hopping: Core writes no channel, and the radio stays
	 *  on the channel the RAL holds - the application's, or the last
	 *  one Core wrote while the map had members. Where the map has
	 *  members, Core selects one per action and writes
	 *  `phyCurrentChannelInfo` with it. Every value of the carrier is
	 *  accepted: which channels exist is what the bound PHY reports, so
	 *  Core holds no set to check a member against and one the PHY does
	 *  not have is refused by the RAL at that per-action write.
	 *  Implementation-level, not an OpenSTX primitive: no normative
	 *  sentence of the Core service documents mentions a channel and no
	 *  attribute of either service carries a set; proposed upstream,
	 *  beside the selection it feeds. */
	RSTX_CORE_ATTR_CHANNEL_MAP,
	/** `coreRxGuard`: the FLOOR of the intervals in radio ticks by
	 *  which Core places `rx_min_at` before the instant it expects the
	 *  PTA of a receive action and `rx_max_at` after it - both edges
	 *  additionally carry the drift accumulated since the reference was
	 *  last confirmed, the early edge's share limited to what the RAL
	 *  can still arm once the command is issued and each share to what
	 *  keeps the reception inside its slot and, on the late edge, clear
	 *  of the part of the next slot's arm the offset does not cover, so
	 *  the two edges are the floor exactly only on an instance that has
	 *  confirmed none. Read/write; valid range 0 to
	 *  `2^(radioTimeCounterWidth - 2)`, the quarter of the bound
	 *  port's counter that keeps the floor alone from exhausting the
	 *  half-wraparound every interval check compares against.
	 *  Initialised from `CONFIG_READYSTX_CORE_RX_GUARD_TICKS`, clamped
	 *  to that range. Not an attribute of the snapshot, which leaves
	 *  the width of the receive window to the maximum expected
	 *  anticipation and delay of the transmitter and defines nothing
	 *  that carries it; the attribute is proposed upstream with its
	 *  default left to the binding, so the build-time value is the
	 *  width ReadySTX sized. */
	RSTX_CORE_ATTR_RX_GUARD,
	/** `coreSecurityEnabled`: whether Core protects the frames it
	 *  transmits and accepts only protected frames, read/write, `FALSE`
	 *  until written. Carried as 0 for `FALSE` and 1 for `TRUE`; any
	 *  other value fails validation. A write of `TRUE` needs a RAL that
	 *  has a cipher and the last key written since security was last
	 *  turned off installed, writes `coreMicSize` to the RAL's
	 *  `micSize`, and then draws the IV seed Core seals its own frames
	 *  under, a draw that fails refusing nothing; a write of `FALSE`
	 *  removes the key. While it is `TRUE` every partition Core declares
	 *  is protected. */
	RSTX_CORE_ATTR_SECURITY_ENABLED,
	/** `coreSecurityKey`: the key of the network, 16 octets for AES-128
	 *  or 32 for AES-256 where the RAL supports it, write-only. Its
	 *  value is an octet string, which this binding carries through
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
	/** `coreTimeframeCounter`: the TFC of the next timeframe Core
	 *  schedules, the number a frame of that timeframe carries in its
	 *  `TFC` field where its Core header has one. Core gives each
	 *  timeframe it schedules the number the counter holds and then
	 *  steps the counter one above it, modulo 2^32, and a synchronization sets the TFC of the timeframe a frame was
	 *  received in, so the counter then reads one above it; on a fresh
	 *  instance it reads 0. A Set is accepted only before Core
	 *  schedules its first timeframe, ERROR_NOT_ALLOWED after; the
	 *  first timeframe takes the value written. The
	 *  upper layer SHOULD NOT let the TFC of a network come back to a
	 *  value it has taken under the same key, which it cannot keep
	 *  without the number, so Core serves it and lets the upper layer
	 *  start above what it carried, on an instance initialised for that
	 *  start where one has run before; `protocols/bcast` reads
	 *  it for its stop before the TFC wraps. Implementation-level, not an
	 *  OpenSTX primitive: no attribute of the Core Configuration Service
	 *  carries it; proposed upstream. */
	RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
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
 * @par Specification Binds the `dst_addr_mode` enumeration of
 * `CORE_Schedule_Tx_Command` and the
 * `Dest Addr Mode` / `Src Addr Mode` subfields of the Frame Control
 * field (core-overview.md "Frame format"). The values are the on-air
 * encodings, so a cast into the Frame Control field is the identity.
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
	 *  the radio, which Core put to sleep during a skip, has woken for
	 *  the next action: at W, or within the skip command that wakes it. */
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
			rstx_core_handle_t command_handle;	/**< Allocated command handle; present only when ACCEPTED, and its value is unspecified otherwise.
			 */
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
			/** `src_addr_mode`: source addressing mode the
			 *  received Core header held,
			 *  `RSTX_CORE_ADDR_MODE_NONE` where it held no
			 *  source; valid iff SUCCESS. */
			enum rstx_core_addr_mode src_addr_mode;
			/** `src_addr`: source address the received Core
			 *  header held, in the width `src_addr_mode`
			 *  implies; valid iff SUCCESS and that mode is not
			 *  `NONE`. The header is Core's to parse, so a
			 *  relay that must air the ORIGINATOR's address
			 *  reads it here. */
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
		 *  carries, once for each such sleep. Not emitted for a wake
		 *  Core makes only to read
		 *  radio time or to end a cancelled action's window, where a
		 *  client woke the radio itself, for the wake at W of a radio
		 *  a client put to sleep, which Core held to W without a
		 *  sleep of its own, nor for the radio's first bring-up. */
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
	 *  Hz: the constant the binding provides, which holds from
	 *  rstx_core_init() for as long as the instance is bound to this
	 *  port. Core reduces it against `radioTimeFrequency` at
	 *  rstx_core_init() and reads it again wherever it converts, so a
	 *  binding that changed it afterwards would convert by two
	 *  frequencies at once. */
	uint32_t system_time_freq_hz;
	/**
	 * Exact radio-ticks-per-system-tick ratio when the system clock is
	 * an epoch-aligned integer division of the radio clock (simulator
	 * binding); 0 when no exact integer ratio exists, in which case
	 * Core scales intervals by the frequency quotient. A radio clock
	 * that drifts against the system clock is no such division, so a
	 * binding over one declares 0.
	 */
	uint32_t radio_ticks_per_system_tick;
	/** Read the always-on system time counter (readable while the
	 *  radio sleeps, per core-overview.md "System time"). */
	rstx_system_instant_t (*system_time_now)(const struct rstx_core_port *port);
	/**
	 * Bound on this ONE device's clock rate, in parts per billion,
	 * over an interval that begins and ends with the radio on, or 0
	 * where the binding characterises none. Core doubles it into the
	 * pairwise bound a receive window absorbs, which
	 * rstx_core_system_time_accuracy_set() replaces.
	 */
	uint32_t system_time_accuracy_ppb;
	/**
	 * Arm the one wake alarm this binding offers Core: once system
	 * time has reached `at`, the binding calls `fn(arg)` once, in the
	 * context Core's events are delivered in. Arming again replaces
	 * an alarm still pending - one whose call has not been made,
	 * whether or not its instant has passed; an `at` already reached
	 * fires at the binding's next opportunity. Core arms it from
	 * inside `fn` too, and an alarm armed there is called like any
	 * other, its instant passing before `fn` returns included.
	 * Returns 0, or negative where the alarm cannot be armed. The
	 * alarm runs on the system clock, which keeps counting while the
	 * radio sleeps, and it is the only timer Core uses. NULL where
	 * the binding offers none, and Core then never takes a skip's
	 * permission to sleep the radio, which the permission leaves it
	 * free not to, and concludes an action whose radio time (`tx_at`,
	 * `rx_min_at`) lies half the radio counter's period or more ahead
	 * rather than holding it.
	 */
	int (*alarm_set)(const struct rstx_core_port *port,
			 rstx_system_instant_t at, void (*fn)(void *arg),
			 void *arg);
	/** Disarm the wake alarm; nothing is called for it afterwards. NULL
	 *  exactly where `alarm_set` is. Core calls it at an initialisation
	 *  that succeeds, so an alarm a previous instance left armed never
	 *  reaches the state that initialisation cleared. */
	void (*alarm_cancel)(const struct rstx_core_port *port);
	/**
	 * The longest interval, in system time ticks, by which the call
	 * `alarm_set` arranges can follow the instant it was armed for:
	 * the binding's own delivery to the context Core's events run in,
	 * whatever that context runs ahead of the call. Core wakes the
	 * radio that much earlier ahead of an action it slept for; 0 for
	 * a binding that calls at the instant.
	 */
	uint32_t alarm_delivery_ticks;
	/**
	 * An interval, in radio time ticks, no shorter than the longest
	 * from the conclusion of an action - for a reception that detects
	 * no frame, the moment its radio stops listening - to the instant
	 * the RAL processes the command Core
	 * issues for the action after it, apart from what the layer above
	 * takes between the delivery of the concluded action's end event
	 * and its request of that action: the binding's handoff of the
	 * conclusion to the context Core's events run in, Core's
	 * processing of the conclusion up to that delivery, and Core's
	 * intake of the request, its issue of the command and the RAL's
	 * processing up to the RAL's own sample of radio time. A layer
	 * above that requests the next action from inside the end event
	 * bounds what it takes there itself and sizes its slots past it.
	 * Core counts it in the room a discovery window's tail and a guarded window's late drift share keep for
	 * the next action, and holds a widened window's early edge that
	 * much further past `radioSchedulingLead` after its own sample of
	 * radio time; 0 for a binding in which no time passes between the
	 * two.
	 */
	uint32_t issue_path_ticks;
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
 * `radioSchedulingLead`, `phyTxRmarkerOffset`, `phyRxRmarkerOffset`,
 * `wakeupDuration`, `phyDetectionInterval`, `phyPrePtaDuration`,
 * `rsduMaxLength`, `bufferSpaceMargin` and `nonceSize` through the RAL Configuration
 * Service, and keeps them for the
 * instance's life - but for `phyTxRmarkerOffset`, `phyRxRmarkerOffset`
 * and `phyDetectionInterval`, read again before it judges or submits each
 * action - a refused read of either offset standing as a calibration of
 * zero, and registers the single event
 * callback. Every attribute of the instance takes its initial value,
 * `coreSecurityEnabled` `FALSE` and `coreMicSize` 4 among them, no key
 * counts as written, and no IV seed is held. It releases nothing of the
 * RAL's: the installed key, the cipher engine and the arming are the
 * RAL's own lifecycle,
 * and the PacketBuffers a previous Core created for its CorePackets are
 * NOT released either - initialisation loses the pointers to them, so an
 * instance whose packets are still live is stopped through
 * rstx_core_packet_delete rather than initialised over, and one with an
 * action whose RAL command is outstanding is initialised over only once
 * that action has concluded, since the RAL's end event for it would
 * reach an instance that holds nothing of it. Where `core` is the
 * instance the RAL's events go to, with a RAL command outstanding, the
 * initialisation is refused before it changes anything, the instance
 * included, so that end event still reaches the action; so is one over
 * that instance while it holds the RAL in SLEEP for a sleep window,
 * Core's own sleep or a client's sleep it holds to the window's wake,
 * so the wake still reaches the action; over a running
 * instance bound to another RAL, or registered behind an interposing
 * client's context, the guard does not see it and avoiding the call is
 * the caller's, as is keeping no RAL registered to an instance whose
 * storage has been reused. Does not wake
 * the radio: initialization otherwise works on a RAL in SLEEP. Core
 * wakes a RAL in SLEEP itself before it submits an action, and pairs
 * TREF with radio time again after every wake, so an application may
 * sleep the RAL whenever nothing is submitted to it. Disarms any wake alarm the binding holds for a
 * previous instance.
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
 * @return 0 on success, negative on invalid arguments - a RAL no
 *         platform port is bound to among them, and a `port` carrying no
 *         `system_time_now()` or declaring a `system_time_freq_hz` of 0,
 *         which is how the binding holds the first timeframe's
 *         preconditions - when the RAL
 *         Configuration Service refuses one of the reads other than
 *         `phyTxRmarkerOffset`, when
 *         `radioTimeFrequency` reads 0, when half the radio counter's
 *         period is shorter than two system ticks, or when `core` is
 *         the instance the RAL's events go to and has a RAL command
 *         outstanding or holds the RAL in SLEEP for a sleep window;
 *         each of those is -EIO, and a refused
 *         initialisation gives the RAL's registration back and removes
 *         nothing. An initialisation refused for a read or for the
 *         counter's half period leaves an instance that processes no
 *         command, until it is initialised again: each function binding
 *         a command - the schedule commands, rstx_core_cancel(), the
 *         three TREF commands, the configuration Set, Set of octets and
 *         Get, and the two CorePacket commands - returns -EIO, emits no
 *         end event and issues nothing to the RAL;
 *         rstx_core_scan_blind_ticks() answers 0 and issues nothing to
 *         the RAL; and an event the RAL or the binding's alarm still
 *         delivers to it is dropped. rstx_core_system_now(),
 *         rstx_core_system_time_accuracy_set() and _get() and
 *         rstx_core_security_epoch() are not guarded: they read or
 *         write the instance and its binding alone and reach neither
 *         the RAL nor an event. One refused for invalid arguments or
 *         for an outstanding RAL command leaves the instance as it
 *         was.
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
 * @par Specification Binds `CORE_Schedule_Timeframe_Command`
 * (core-execution-service.md). Solicits
 * `CORE_Schedule_Timeframe_CommandEndEvent` (synchronous terminal at
 * intake: SUCCESS with the updated TREF, ERROR_TIMEFRAME_ACTIVE,
 * ERROR_TREF_NOT_SET, ERROR_SCHEDULE_FULL or ERROR_START_PASSED, and no
 * other status). ERROR_START_PASSED (-ETIME) refuses a timeframe whose
 * start, the end of the previous timeframe's TU interval, has passed;
 * the first timeframe is never refused for it, and once the previous
 * timeframe has ended, a timeframe opens again only after
 * rstx_core_tref_set() places TREF at least the previous timeframe's
 * duration before a start that has not passed. A
 * duration of 0, which the parameter's range bars the caller from
 * passing, schedules a timeframe of no TU, fully allocated as it
 * opens. On success TREF advances by the previous timeframe's
 * duration and the TUC restarts at 0: the end
 * event carries the start the scheduled timeframe will have, every
 * slot of it is placed from that start, and TREF refers to it once
 * the timeframe begins, the running timeframe's start being TREF
 * until then.
 *
 * @param core        Core instance.
 * @param duration_tu Timeframe duration in TU; its range is greater
 *                    than 0.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_core_schedule_timeframe(struct rstx_core *core, uint32_t duration_tu);

/**
 * @brief The per-frame header parameters of
 *        `CORE_Schedule_Tx_Command`.
 *
 * @par Specification Binds the `dst_addr_mode`, `dst_addr`,
 * `dst_pan_id`, `src_addr_mode`, `aux_sec_present`, `tfc_present`,
 * `tuc_present`, `src_addr` and `aux_sec` parameters of
 * `CORE_Schedule_Tx_Command` (core-execution-service.md). The two
 * optional parameters, `src_addr` and `aux_sec`, each carry a marker
 * saying whether they are given, which is how this binding spells an
 * optional parameter: a value whose marker is clear is not given,
 * whatever it holds. Grouped into a struct rather than spread across the
 * call so that a frame's addressing travels as one thing. Every member
 * reads as its zero value where the caller leaves it so, and a caller
 * passing NULL gives every member its zero value: no destination, no
 * source, no `Aux Sec`, and, since `tfc_present` and `tuc_present` are
 * then `FALSE`, neither time field. The parameters have no default of
 * the specification's, so a caller that wants a frame to carry the TFC
 * or the TUC sets the member that asks for it.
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
	 *  address in the nonce, even when the header omits it. A relay
	 *  may pass the address of the frame it relays. Given while
	 *  `src_addr_mode` is `EXTENDED`, the command is rejected. */
	uint16_t src_addr;
	/** `has_src_addr`: whether `src_addr` is given. Cleared, the frame's
	 *  short source address, on air and in the nonce, is
	 *  `coreShortAddress`. */
	bool has_src_addr;
	/** `aux_sec_present`: whether the frame carries the `Aux Sec`
	 *  field. On a protected frame Core adds the field, with the
	 *  `Aux Sec Present` bit, where this is set, and on an unprotected
	 *  frame it adds none whatever this holds. Cleared, a protected
	 *  frame goes without the field, which protection does not require. */
	bool aux_sec_present;
	/** `tfc_present`: whether the frame carries the TFC. Set, Core
	 *  writes the `TFC` field with `TFC Present`; cleared, the TFC is
	 *  absent for the transmission, and the frame carries neither. A
	 *  protected frame's nonce takes the TFC of the timeframe either
	 *  way. */
	bool tfc_present;
	/** `tuc_present`: whether the frame carries the TUC. Set, Core
	 *  writes the `TUC` field with `TUC Present`; cleared, the TUC is
	 *  absent for the transmission, and the frame carries neither. A
	 *  protected frame's nonce takes the frame's TUC,
	 *  `TUC_slot + coreTxOffset`, either way. */
	bool tuc_present;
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
 * @par Specification Binds `CORE_Schedule_Tx_Command`
 * (core-execution-service.md). Solicits `CORE_CommandStatusEvent`
 * (synchronous at intake) with ACCEPTED plus the allocated handle, or
 * REJECTED (no active timeframe, timeframe overrun, schedule full, a
 * slot whose TUC plus `coreTxOffset` is `RSTX_CORE_TUC_LIMIT` or more, a
 * CorePacket that is not live or is bound to a pending action, `src_addr`
 * given while `src_addr_mode` is `EXTENDED` or `aux_sec` given while
 * `coreSecurityEnabled` is `FALSE`; or, while `coreSecurityEnabled` is `TRUE`,
 * a draw of a new IV seed the command needs that fails, after which Core
 * holds no seed). A protected transmission otherwise admitted with no
 * `aux_sec` has a new IV seed drawn through `RAL_Crypto_Iv_Seed_Command`
 * before it is accepted where Core holds none, or where the frame's TFC and
 * TUC, as the nonce holds them and compared TFC first, are not greater than
 * those of the previous frame Core used its seed for, Core holding none
 * only where its draw when protection was turned on, or a later one,
 * failed; a supplied `aux_sec` draws nothing and neither replaces nor
 * advances that state. The TUC a frame airs is the slot's TUC plus
 * `coreTxOffset`, in the header and in the nonce alike, and a command
 * whose sum is `RSTX_CORE_TUC_LIMIT` or more is rejected. At acceptance Core fixes a protected frame's nonce - built
 * from `src_addr` or `coreShortAddress`, `aux_sec` or Core's own seed, the
 * slot's TFC and its TUC - and a Core that holds no TFC, no synchronization
 * having set one, holds one from that acceptance on; and it allocates the
 * slot at the first unallocated TU, determines the Core header and its size
 * `H` - `Security Enabled` set exactly while `coreSecurityEnabled` is
 * `TRUE`, and `Aux Sec` on a protected frame whose `aux_sec_present` asks
 * for it - declares the frame's region partition with
 * `rsdu_length = H + data_len`, the header authenticated and the
 * payload encrypted on a protected frame and the whole frame unsecured on
 * any other, and then writes the header and reports the RSDU touched; a
 * `data_len` past the CorePacket's `max_data_len`, which is declared
 * nothing, and a declaration or mark the RAL refuses conclude the action
 * with ERROR_TX_FAILED behind its ACCEPTED status, and nothing of the
 * frame is written into a partition the RAL refused. The slot is translated to
 * `RAL_Tx_Schedule_Command(tx_at = the slot's PTA,
 * packet_implicit_commit = true)`, and upon conclusion Core emits
 * `CORE_Schedule_Tx_CommandEndEvent` (terminal, from the RAL event context:
 * SUCCESS, ERROR_TX_FAILED or CANCELLED), closing the lifecycle. The
 * CorePacket is committed (immutable) from acceptance until then
 * (core-packet-manager-service.md), and Core changes the value of no
 * payload octet of it: where the payload does not begin immediately after
 * the header Core writes, Core moves it there and points `data` at it.
 * A protected frame's header, written at the acceptance, and its
 * nonce, fixed there, stay as they are when a later synchronization
 * changes the TFC,
 * while an unprotected frame's TFC is written again, before its command is
 * issued, with the number its timeframe has then; the channel is selected
 * from the TFC the frame carries.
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
 * @param duration_tu Slot duration in TU, greater than 0; a duration of 0
 *        is rejected (CORE_CommandStatusEvent REJECTED).
 * @param core_packet CorePacket carrying the payload to transmit.
 * @param params      Per-frame header parameters, or NULL for every
 *                    member at its zero value (`dst_addr_mode = NONE`,
 *                    `src_addr_mode = NONE`, `aux_sec_present = FALSE`,
 *                    `tfc_present = FALSE`, `tuc_present = FALSE`): a
 *                    frame whose Core header is its Frame Control field
 *                    alone. Read as the call is issued:
 *                    Core takes a copy at the intake, so a change the
 *                    caller makes to the struct afterwards, from inside
 *                    the command's own `CORE_CommandStatusEvent`
 *                    included, reaches nothing of the frame.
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
 * @par Specification Binds the `frame_control`, `src_addr` and `aux_sec`
 * parameters of `CORE_Schedule_Rx_Command` (core-execution-service.md).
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
 * @par Specification Binds `CORE_Schedule_Rx_Command`
 * (core-execution-service.md). Solicits `CORE_CommandStatusEvent`
 * (synchronous at intake) with ACCEPTED plus the allocated handle, or
 * REJECTED (no active timeframe, timeframe overrun, schedule full, a
 * slot whose TUC plus `coreTxOffset` is `RSTX_CORE_TUC_LIMIT` or more, or a
 * CorePacket that is not live or is bound to a pending action). A duration
 * of 0, which the parameter's range bars the caller from passing, allocates
 * no TU. On acceptance Core allocates the slot, and before it issues
 * `RAL_Rx_Schedule_Command` it declares the partition of the CorePacket's
 * PacketBuffer: while `coreSecurityEnabled` is `FALSE` the unsecured
 * partition at `L + max_data_len`, the largest RSDU the PacketBuffer
 * accepts, and while it is
 * `TRUE` the header `frame_control` describes, of size `H`, authenticated
 * and not encrypted and the payload authenticated and encrypted, with
 * `rsdu_length = H + max_data_len`; a declaration the RAL refuses, and
 * while protection is on one whose `frame_control` describes a
 * malformed header - NULL parameters read as `frame_control` 0 - which
 * is judged after receive step 2's wake and before any channel is
 * written, concludes the action ERROR_RX_FAILED behind its ACCEPTED
 * status, with no `RAL_Rx_Schedule_Command` issued. Core then translates the slot to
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
 * ERROR_DETECTION_TIMEOUT, ERROR_RX_FAILED or CANCELLED), closing the
 * lifecycle. A reception whose Core header Core refuses - another format,
 * or a destination PAN naming another network - or whose payload is longer
 * than the CorePacket's `max_data_len`, is ERROR_RX_FAILED like any other
 * frame it could not use. The reception radio timestamp is retained
 * internally for rstx_core_tref_sync() via the handle; radio time is never
 * exposed.
 *
 * @param core        Core instance.
 * @param duration_tu Slot duration in TU, greater than 0; a duration of 0
 *        is rejected (CORE_CommandStatusEvent REJECTED).
 * @param core_packet CorePacket into which the received payload is
 *                    delivered.
 * @param discovery   The receive intent: TRUE where the slot is
 *                    scheduled to find a network rather than to
 *                    receive a transmission the device expects, which
 *                    selects the whole-slot detection window.
 *                    The parameter is ReadySTX's
 *                    own, not yet specified: `CORE_Schedule_Rx_Command`
 *                    defines no parameter that could carry the
 *                    intent, and it is proposed upstream.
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
 * @par Specification Binds `CORE_Schedule_Skip_Command`
 * (core-execution-service.md). Solicits
 * `CORE_Schedule_Skip_CommandEndEvent` (synchronous terminal at
 * intake, since a skip is a slot, not an action: SUCCESS,
 * ERROR_NO_TIMEFRAME, ERROR_OVERRUN or ERROR_SCHEDULE_FULL). A
 * duration of 0, which the parameter's range bars the caller from
 * passing, allocates no TU and ends SUCCESS. A skip allocates no
 * handle. With `allow_sleep` set the skip's interval is the window
 * Core may sleep the radio in, and Core takes it where the binding
 * offers a wake alarm: once the RAL is idle and the window has begun,
 * Core sends the RAL to SLEEP and wakes it at the latest instant that
 * still leaves the next action the RAL's wake-up time and scheduling
 * lead ahead of its target, emitting `CORE_Wakeup_Event` with that
 * action's handle before submitting it. Consecutive permitted skips
 * of one timeframe make one window, so a window never spans a
 * timeframe start: one ending where a timeframe starts is woken ahead
 * of that start, and the action held for it is held for each window
 * since the previous action in turn. A window too short to sleep and
 * wake in is not slept.
 *
 * @param core        Core instance.
 * @param duration_tu Slot duration in TU; its range is greater than 0.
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
 * @par Specification Binds `CORE_Cancel_Command`
 * (core-execution-service.md). Solicits `CORE_Cancel_CommandEndEvent`
 * (synchronous terminal: SUCCESS, ERROR_ACTIVE_COMMAND_NOT_FOUND for a
 * handle that identifies no active TX or RX command, or
 * ERROR_ACTIVE_COMMAND_CLOSED). An action whose RAL command Core has not
 * yet issued is ceased: its own end event is emitted with
 * command_status = CANCELLED, and the cancel ends SUCCESS. For one whose
 * RAL command Core has issued, Core issues `RAL_Cancel_Command`: where
 * the RAL cancels it, the action's end event carries the status the RAL
 * reports, CANCELLED, and the cancel ends SUCCESS; where the lifecycle of
 * that RAL command closed before the RAL cancelled it, the cancel ends
 * ERROR_ACTIVE_COMMAND_CLOSED and the action concludes with the status
 * of the RAL end event that closed it. The remainder of a cancelled slot
 * is treated as a skip; its TU interval is not reused (core-overview.md
 * "Slot order").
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
 * @par Specification Binds `CORE_Tref_Set_Command`
 * (core-synchronization-service.md). Solicits
 * `CORE_Tref_Set_CommandEndEvent` (synchronous terminal: SUCCESS with
 * the new TREF; ERROR_INVALID_VALUE when the instant is not a valid
 * SystemInstant, which this binding reads as an instant whose radio
 * time extrapolation a signed 64-bit radio time difference cannot
 * carry). Core records the instant and associates TUC 0 with it; it
 * captures the corresponding radio time where it can read it at the
 * command, and otherwise leaves TREF unpaired until the pairing it makes
 * before it next issues radio time, which wakes nothing and refuses
 * nothing; the correspondence capture and extrapolation follow the port
 * binding. The new TREF takes effect immediately: under a standing
 * schedule every slot not yet submitted to the RAL that has not run to
 * completion moves with it and keeps its TUC, a slot that has stays
 * where it ran, and the next timeframe starts where the moved one ends;
 * a timeframe no longer active stays so. The timeframe counter and the confirmation the receive
 * window's drift term is measured from are left as they are; the TFC
 * Core holds is released, so the next synchronization can set it from
 * any received frame.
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
 * @par Specification Binds `CORE_Tref_Get_Command`
 * (core-synchronization-service.md). Solicits
 * `CORE_Tref_Get_CommandEndEvent` (synchronous terminal: SUCCESS
 * with the current TREF, or ERROR_TREF_NOT_SET when no TREF is
 * established).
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
 * @par Specification Binds `CORE_Tref_Sync_Command`
 * (core-synchronization-service.md). Solicits
 * `CORE_Tref_Sync_CommandEndEvent` (synchronous terminal: SUCCESS with
 * the new TREF; ERROR_INVALID_ACTION if the handle does not identify an
 * RX action Core retains whose lifecycle has closed;
 * ERROR_NOT_SYNCHRONIZABLE if the reception did not end SUCCESS, the
 * received Core header carries no TUC, or it took place outside
 * the most recently scheduled timeframe or before the RAL last entered
 * SLEEP). Core back-computes TREF as the retained PTA radio timestamp
 * minus received TUC times coreTuSize as it stands at the command,
 * avoiding system-time quantization,
 * and expresses it in system time from a pair it reads at the command,
 * or from the most recent pair where it cannot read one, which refuses
 * nothing. Where the received header carries a TFC, the TFC set is the
 * frame's, and Core holds a TFC from then on; from a header
 * carrying none it sets the TFC of no timeframe and begins no hold; a
 * reception already queued takes the TFC of its timeframe where its
 * nonce is built and its header checked, a protected transmission
 * already accepted keeps the header and the channel it was accepted
 * with, and an unprotected one whose command Core has not yet issued
 * takes the TFC of its timeframe in its header and its channel. The
 * new TREF takes effect immediately and moves the schedule as
 * rstx_core_tref_set() does.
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
 * Implementation-level, not an OpenSTX primitive: upper layers need "now" to seed rstx_core_tref_set() without
 * owning the platform port, and the Core port is the only system time
 * binding the stack has.
 *
 * @param core Core instance.
 *
 * @return Current SystemInstant of the bound source.
 */
rstx_system_instant_t rstx_core_system_now(const struct rstx_core *core);

/**
 * @brief Ticks that consecutive discovery receive slots of one duration
 *        leave uncovered between them.
 *
 * Implementation-level, not an OpenSTX primitive: a receive slot scheduled with the discovery intent is
 * covered from `coreRxGuard` before its expected PTA to the late edge
 * Core places, and the slot holds more time than that. What is left
 * over is this quantity, and it is nothing an upper layer sets
 * directly, though a write of `coreRxGuard`, of `coreTxOffset` or of
 * the RAL's `phyTxRmarkerOffset` moves it, and so does the capacity of
 * the CorePacket the windows receive into: the late edge holds the
 * airtime of the largest frame that CorePacket accepts.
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
 * compute neither: its terms are the port's, the RAL's stored
 * calibrations and two Core attributes, and their effect on the window's
 * edges is Core's to know.
 *
 * A duration too short for the whole-slot form keeps the guarded
 * window, and is answered from it: the slot less two `coreRxGuard`, or
 * 0 where the slot holds no more, before any drift term a confirmed
 * instance adds to that window's late edge.
 *
 * Measured at the `coreTuSize` the instance holds when called, its
 * initial value where nothing has written one, so a caller deriving
 * a step writes the size it will run on first.
 *
 * Answered from the `phyDetectionInterval`, `phyRxRmarkerOffset` and
 * `phyTxRmarkerOffset` Core reads again here, as it does before each
 * action it submits, so a calibration written since Core last read them
 * is the one answered, and the value read last where the RAL refuses a
 * read. Where the RAL refuses the airtime of the largest frame the
 * CorePacket accepts, Core schedules no reception into it, and the
 * whole slot is answered.
 *
 * A Core whose initialisation failed answers 0 and reads nothing from
 * the RAL.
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
uint64_t rstx_core_scan_blind_ticks(struct rstx_core *core,
				    uint32_t slot_tu, uint16_t max_data_len);

/**
 * @brief Set the pairwise clock-rate bound a guarded receive window's
 *        drift term scales by.
 *
 * A bound, in parts per billion, on the deviation between the clock
 * rates of TWO devices over an interval that begins and ends with the
 * radio on: what a receive window placed from a synchronized TREF has
 * to absorb is the offset between the sender's clock and this one. Core
 * widens both edges of such a window past `coreRxGuard` by this bound
 * times the interval since the reference was last confirmed, reading it
 * when the reception is submitted, so a value set reaches every
 * reception Core has not yet submitted. Every value is a legal rate: 0
 * turns the term off, and a rate whose term is past the widest guard
 * the radio counter admits saturates it there.
 *
 * Implementation-level, not an OpenSTX primitive: no OpenSTX document
 * names a clock-rate bound, and the drift term it serves is this
 * binding's own widening of the receive window, which the receive
 * procedure leaves to each Core; it is therefore no Core configuration
 * attribute, whose set the specification and its proposals name.
 *
 * @param core Core instance.
 * @param ppb  The bound, in parts per billion.
 */
void rstx_core_system_time_accuracy_set(struct rstx_core *core, uint64_t ppb);

/**
 * @brief The pairwise clock-rate bound a guarded receive window's drift
 *        term scales by.
 *
 * Until rstx_core_system_time_accuracy_set() writes one, the bound
 * port's one-device figure doubled, which assumes the peer is a part
 * like this one.
 *
 * Implementation-level, not an OpenSTX primitive, for the reason its
 * setter gives.
 *
 * @param core Core instance.
 *
 * @return The bound, in parts per billion.
 */
uint64_t rstx_core_system_time_accuracy_get(const struct rstx_core *core);

/**
 * @brief The instance's protection epoch.
 *
 * A value that changes at every write of `coreSecurityEnabled` or
 * `coreSecurityKey` the instance accepts and at its initialisation, and
 * never returns to one any Core instance of the image has answered
 * before; a write the instance refuses leaves it as it was. Two equal
 * answers of one instance therefore say that nothing has written its
 * protection between them, which protocols/bcast uses to tell protection
 * its run left on from protection another writer has set since: it pays
 * a refused FALSE write it owes only while the epoch is the one it
 * recorded.
 *
 * Implementation-level, not an OpenSTX primitive: several writers of one
 * Core's protection are this C binding's shape, and the specification
 * reads protection through `coreSecurityEnabled` alone.
 *
 * @param core Core instance.
 *
 * @return The protection epoch.
 */
uint64_t rstx_core_security_epoch(const struct rstx_core *core);

/* ------------------------------------------------------------------ */
/* Configuration Service commands (core-configuration-service.md)      */
/* ------------------------------------------------------------------ */

/**
 * @brief Update a Core configuration attribute.
 *
 * @par Specification Binds `CORE_Config_Set_Command`
 * (core-configuration-service.md). Solicits
 * `CORE_Config_Set_CommandEndEvent` (synchronous terminal:
 * SUCCESS; ERROR_NOT_ALLOWED while a future slot is scheduled - an
 * action until the lifecycle of the command that scheduled it closes,
 * a skip until its TU interval has ended - for read-only attributes,
 * for a coreTuSize or coreTxOffset write while a timeframe is active,
 * or for a coreTimeframeCounter write once Core has scheduled its first
 * timeframe;
 * ERROR_UNSUPPORTED for unknown attributes; ERROR_INVALID_VALUE when
 * validation fails, which a `coreSecurityKey` written through this
 * carrier does).
 *
 * The security attributes take effect through the RAL Security Service
 * and answer as their rules give, after the refusals above: a write of
 * `TRUE` to `coreSecurityEnabled` is refused ERROR_NOT_ALLOWED where it
 * is already `TRUE`, ERROR_UNSUPPORTED where the RAL reported `nonceSize`
 * 0 and ERROR_NOT_ALLOWED where no key has been written since security
 * was last turned off or the last one written was not installed, whether
 * the RAL or Core refused it, and then writes `coreMicSize` to the RAL's
 * `micSize`, staying `FALSE` with ERROR_NOT_ALLOWED where the RAL is busy
 * and ERROR_INVALID_VALUE otherwise; one none of those refuse draws the
 * IV seed through `RAL_Crypto_Iv_Seed_Command` and is taken whether or
 * not the draw succeeds, a failed draw leaving Core holding no seed; a
 * write of `FALSE` issues `RAL_Crypto_RemoveKey_Command` on a RAL that
 * has a cipher and keeps the attribute with ERROR_NOT_ALLOWED where the
 * RAL refuses it busy; a write of `coreMicSize` while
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
 * @par Specification Binds `CORE_Config_Set_Command`
 * (core-configuration-service.md) for the one attribute whose `value` is
 * an octet string, `coreSecurityKey`: the command's `value` is carried as
 * `value_len` octets at `value` rather than in the integer carrier.
 * Solicits the same `CORE_Config_Set_CommandEndEvent`
 * rstx_core_config_set() does, after the same refusals in the same order,
 * and a value this carrier cannot hold for the attribute fails
 * validation: an attribute whose value is not an octet string, and a key
 * that is not 16 or 32 octets, end ERROR_INVALID_VALUE. A key is
 * installed through `RAL_Crypto_ConfigureKey_Command`, whose refusal ends
 * ERROR_UNSUPPORTED where the RAL has no cipher, ERROR_NOT_ALLOWED where
 * it is busy and ERROR_INVALID_VALUE otherwise, a key length the RAL does
 * not support included. The octets are read during the call and Core
 * keeps no copy of them.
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
 * @par Specification Binds `CORE_Config_Get_Command`
 * (core-configuration-service.md). Solicits
 * `CORE_Config_Get_CommandEndEvent` (synchronous terminal: SUCCESS with
 * the value, ERROR_UNSUPPORTED for unknown attributes, or
 * ERROR_NOT_ALLOWED for the write-only `coreSecurityKey`). Core state is
 * not modified. coreTuSize reads its initial value until first set.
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
/* Frame security */
/* ------------------------------------------------------------------ */

/*
 * Whether Core protects its frames is `coreSecurityEnabled`, which the
 * layer above turns on by writing a key to `coreSecurityKey` and then
 * `TRUE` to the attribute; a RAL that has a cipher carries unprotected
 * frames until then. While it is on, every frame Core transmits sets
 * `Security Enabled` and carries `Aux Sec` where `aux_sec_present` asks
 * for it, whatever shape its header takes; its header is the
 * authenticated and not encrypted region and its payload the
 * authenticated and encrypted one; and it is scheduled with the thirteen
 * octets of Core's nonce as its `nonce`, committed with the command,
 * fixed with the header at its acceptance, under the `aux_sec` the
 * transmission supplies or else the IV seed Core holds - drawn when
 * protection is turned on, and again where Core holds none or where the
 * frame's TFC and TUC do not follow those of the previous frame it used
 * its seed for, a synchronization taking none. Each protected reception
 * checks the header its `frame_control` describes and commits the nonce
 * built from the values the receive procedure names - Core's own TFC and
 * TUC where it holds a TFC and otherwise the frame's, and the frame's
 * seed and short source address or else the `aux_sec` and `src_addr` it
 * was given - at the data event of the header's last octet, or with the
 * command where every value is known before the frame. A received frame
 * whose `Security Enabled` bit is not what Core's protection asks for is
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
 *         counter and the three-octet TUC. Implementation level, not
 *         an OpenSTX primitive.
 */
#define RSTX_CORE_HDR_SIZE_TFC_TUC 9

/** @brief The value a fresh instance holds in `coreShortAddress`,
 *         which Core gives no meaning of its own.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_SHORT_ADDRESS_INITIAL 0xffffu

/** @brief The broadcast PAN ID, accepted by all PANs, and the value a
 *         fresh instance's `corePanId` holds. Implementation level,
 *         not an OpenSTX primitive. */
#define RSTX_CORE_PAN_ID_BROADCAST 0xffffu

/** @brief Smallest Core header in octets: the Frame Control field
 *         alone, which is what a frame carrying neither addressing nor
 *         a TUC has. Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_SIZE_MIN 2

/** @brief Width in octets of the TUC field of a Core header.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TUC_LEN 3

/** @brief The number of values the three octets of
 *         `RSTX_CORE_HDR_TUC_LEN` carry: a transmission or a reception
 *         whose TUC - its slot's TUC plus `coreTxOffset` - is this or
 *         more is rejected, so the header and the nonce carry every TUC
 *         whole. Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_TUC_LIMIT 0x1000000u

/** @brief Width in octets of the timeframe counter field of a Core
 *         header, which is the width Core's TFC counts in.
 *         Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TFC_LEN 4

/** @brief The number of values the four octets of
 *         `RSTX_CORE_HDR_TFC_LEN` carry: Core's TFC counts modulo
 *         this. Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_TFC_LIMIT 0x100000000ull

/** @brief Width in octets of the auxiliary security field `Aux Sec`: the
 *         four octets of the IV seed used for the frame, which a frame
 *         carries where its `Aux Sec Present` bit is set and Core writes
 *         into a protected frame whose `aux_sec_present` asks for it.
 *         Implementation level, not an OpenSTX primitive.
 */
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

/** @brief The value `coreMicSize` holds until it is written: the octets of
 *         MIC in the frames Core protects (core-configuration-service.md
 *         "Core Configuration Attributes"). Implementation level, not an
 *         OpenSTX primitive. */
#define RSTX_CORE_MIC_SIZE_DEFAULT 4

/** @brief Offset in octets of the timeframe counter field within a Core
 *         header that carries no addressing. The counter precedes the
 *         TUC in the drafted field order. Implementation level, not an
 *         OpenSTX primitive. */
#define RSTX_CORE_HDR_TFC_OFF 2

/** @brief Offset in octets of the TUC field within a Core header that
 *         carries both time fields and no addressing. Implementation
 *         level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_TUC_OFF 6

/** @brief The Frame Control field of an unprotected Core header
 *         addressing nobody and carrying both time fields: Frame Type
 *         `001`, TFC Present and TUC Present set, every other bit clear.
 *         Implementation level, not an OpenSTX primitive.
 */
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
 *         destination. Implementation level, not an OpenSTX primitive. */
#define RSTX_CORE_HDR_FC_ADDRESSED 0x20b9u

/* ------------------------------------------------------------------ */
/* Packet Manager Service commands (core-packet-manager-service.md)    */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a CorePacket and its associated RAL PacketBuffer.
 *
 * @par Specification Binds `CORE_Packet_Create_Command`
 * (core-packet-manager-service.md). Solicits
 * `CORE_Packet_Create_CommandEndEvent` (synchronous terminal): SUCCESS
 * with the created CorePacket, whose data_len is 0; ERROR_INVALID_VALUE
 * where `max_data_len` is 0 or past `rsduMaxLength - L - M` - `L` being
 * `RSTX_CORE_HDR_SIZE_MAX`, `M` `coreMicSize` on a RAL that has a cipher
 * and 0 otherwise; or ERROR_BUFFER_ALLOC_FAILED where Core cannot
 * allocate `L + max_data_len + bufferSpaceMargin` octets for
 * `buffer_data` or
 * the RAL cannot create the PacketBuffer. The checks run in that order,
 * so a refused `max_data_len` allocates nothing.
 *
 * The PacketBuffer is created through `RAL_Buffer_Create_Command` as a
 * GeneralPurposePacketBuffer over exactly
 * `L + max_data_len + bufferSpaceMargin` octets of a pool slot
 * inside this Core instance, so the CorePacket holds `max_data_len`
 * payload octets behind the largest header and a frame its buffer does
 * not hold is refused where its partition is declared. `data` starts `L`
 * octets into the RSDU, where a payload of `max_data_len` octets reaches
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
 * @par Specification Binds `CORE_Packet_Delete_Command`
 * (core-packet-manager-service.md). Solicits
 * `CORE_Packet_Delete_CommandEndEvent` (synchronous terminal:
 * SUCCESS, ERROR_PACKET_NOT_FOUND for an invalid CorePacket, or
 * ERROR_PACKET_IN_USE while the packet is bound to an open TX/RX
 * action lifecycle). After deletion the octets behind CorePacket data
 * are no longer guaranteed valid.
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
