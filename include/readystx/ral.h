/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - OpenSTX Radio Abstraction Layer (RAL) public API.
 *
 * C binding of the OpenSTX RAL primitives defined by the OpenSTX RAL
 * specification, at the revision this tree implements (the snapshot):
 *   - Execution Service      (ral-execution-service.md)
 *   - Time Service           (ral-time-service.md)
 *   - Configuration Service  (ral-config-service.md)
 *   - Buffer Manager         (ral-buffer-manager-service.md)
 *   - Security Service       (ral-security-service.md)
 *
 * Mapping of the abstract command/event primitives onto C:
 *   - Each spec Command is a C function taking the RAL instance first.
 *   - Each spec Event is delivered through the single registered event
 *     callback as a tagged union (struct rstx_ral_event).
 *   - A command emits its end event synchronously, from within the command
 *     function and before it returns. The two that arm the radio (TX/RX
 *     schedule) are the exception: they emit RAL_CommandStatusEvent
 *     synchronously at intake, and their *_CommandEndEvent is the
 *     conclusion of a radio operation, emitted from the RAL execution
 *     context.
 *   - As a convenience, command functions also return an int that mirrors
 *     the synchronously emitted intake/terminal status: 0 on
 *     ACCEPTED/SUCCESS, and otherwise the negated status value,
 *     `-(int)command_status` of that end event. The events remain the
 *     normative interface; tests assert on emitted events.
 *
 * @note Calling contract, and it is a correctness precondition rather
 *       than a style rule. No command function here takes a lock.
 *       Every command of one instance MUST be issued either from that
 *       instance's own event callback (the delivery context) or from a
 *       single application context that is externally serialized against
 *       the context the platform port delivers radio events from. The
 *       two contexts preempt each other, and the direction that bites
 *       is the one an application does not expect: on the nRF52 port the
 *       delivery context is a k_work handler on the system workqueue,
 *       which Zephyr runs cooperatively by default, so it preempts an
 *       application thread part-way through a command rather than the
 *       other way round. Either way a state machine is entered while it
 *       is mid-update - a cancel issued against an operation the port
 *       has already concluded, with the concluding event and the
 *       cancel's own event each reporting an outcome the other
 *       contradicts.
 *       An application with more than one such context must supply its
 *       own serialization. This is separate from, and additional to, the
 *       cooperative-context latency rule on the callback below.
 */

#ifndef READYSTX_RAL_H_
#define READYSTX_RAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Radio time (ral-overview.md "Radio Time")                           */
/* ------------------------------------------------------------------ */

/**
 * @brief A point in radio time, in radio ticks.
 *
 * Unsigned, valid range [0, 2^radioTimeCounterWidth - 1]. The counter
 * width and tick frequency are properties of the platform port (see
 * struct rstx_ral_port); bits above the counter width are 0.
 *
 * @par Specification Binds `RalInstant` (ral-overview.md
 * "RalInstant").
 */
typedef uint64_t rstx_ral_instant_t;

/**
 * @brief Signed tick-count difference between two radio timestamps.
 *
 * @par Specification Binds `RalInstantDiff`
 * (ral-overview.md "RalInstantDiff").
 */
typedef int64_t rstx_ral_instant_diff_t;

/* ------------------------------------------------------------------ */
/* RAL states (ral-overview.md "RAL States")                           */
/* ------------------------------------------------------------------ */

/**
 * @brief RAL operating states.
 *
 * @par Specification Binds the RAL state machine
 * (ral-overview.md "RAL States" and "State Transitions").
 */
enum rstx_ral_state {
	/** Initial state; the radio may be in power saving. Commands that
	 *  schedule receptions or transmissions are not accepted. */
	RSTX_RAL_STATE_SLEEP = 0,
	/** Radio operational; no radio operation scheduled or ongoing. */
	RSTX_RAL_STATE_IDLE,
	/** The RAL tracks an active command, whose radio operation is
	 *  either scheduled to run in the future or in progress (including
	 *  ramp-up time, transmission or reception, and ramp-down time).
	 *  Entered when a TX/RX schedule command is accepted, left when its
	 *  lifecycle closes; the radio beginning ramp-up is no transition. */
	RSTX_RAL_STATE_ACTIVE,
};

/* ------------------------------------------------------------------ */
/* Command identifiers (used in RAL_CommandStatusEvent etc.)           */
/* ------------------------------------------------------------------ */

/**
 * @brief RAL command identifiers.
 *
 * Tags a command invocation in RAL_CommandStatusEvent and names the
 * forthcoming command in rstx_ral_preschedule(). Each enumerator
 * stands for the OpenSTX RAL command of the corresponding name.
 */
enum rstx_ral_cmd_id {
	RSTX_RAL_CMD_RX_SCHEDULE = 0,	/**< `RAL_Rx_Schedule_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_TX_SCHEDULE,	/**< `RAL_Tx_Schedule_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_TX_DATA_COMMIT,	/**< `RAL_Tx_Data_Commit_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_PRESCHEDULE,	/**< `RAL_Preschedule_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_CANCEL,		/**< `RAL_Cancel_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_STATE_WAKEUP,	/**< `RAL_State_Wakeup_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_STATE_SLEEP,	/**< `RAL_State_Sleep_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_STATE_GET,		/**< `RAL_State_Get_Command` (ral-execution-service.md) */
	RSTX_RAL_CMD_TIME_INSTANT_NOW,	/**< `RAL_Time_Instant_Now_Command` (ral-time-service.md) */
	RSTX_RAL_CMD_TIME_INSTANT_DIFF,	/**< `RAL_Time_Instant_Diff_Command` (ral-time-service.md) */
	RSTX_RAL_CMD_CONF_SET,		/**< `RAL_Conf_Set_Cmd` (ral-config-service.md) */
	RSTX_RAL_CMD_CONF_GET,		/**< `RAL_Conf_Get_Cmd` (ral-config-service.md) */
	RSTX_RAL_CMD_BUFFER_CREATE,	/**< `RAL_Buffer_Create_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_BUFFER_DELETE,	/**< `RAL_Buffer_Delete_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_BUFFER_ENSURE_AVAILABLE,	/**< `RAL_Buffer_Ensure_Available_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_BUFFER_MARK_TOUCHED,	/**< `RAL_Buffer_Mark_Touched_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_BUFFER_CONFIGURE_REGIONS,	/**< `RAL_Buffer_Configure_Regions_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_BUFFER_GET_TCPB_CAPACITY,	/**< `RAL_Buffer_Get_TCPB_Available_Capacity_Command` (ral-buffer-manager-service.md) */
	RSTX_RAL_CMD_CRYPTO_CONFIGURE_KEY,	/**< `RAL_Crypto_ConfigureKey_Command` (ral-security-service.md) */
	RSTX_RAL_CMD_CRYPTO_REMOVE_KEY,	/**< `RAL_Crypto_RemoveKey_Command` (ral-security-service.md) */
	RSTX_RAL_CMD_CRYPTO_IV_SEED,	/**< `RAL_Crypto_Iv_Seed_Command` (ral-security-service.md) */
};

/* ------------------------------------------------------------------ */
/* Command status values (union of all per-command status enums)       */
/* ------------------------------------------------------------------ */

/**
 * @brief RAL command status values.
 *
 * C-side union of the per-command status enumerations that the spec
 * defines separately for each command/event (folded into one enum for
 * the tagged-union event binding). Each event carries only the subset
 * of values listed in its spec definition. A value the snapshot's own
 * enumerations do not carry says so in its own comment: the two buffer
 * statuses ride ral-buffer-manager-service.md's "or any RAL-specific
 * error status" permission.
 */
enum rstx_ral_status {
	/** `SUCCESS`: command or radio operation concluded successfully. */
	RSTX_RAL_SUCCESS = 0,
	/** `ACCEPTED`: scheduling command passed intake validation
	 *  (RAL_CommandStatusEvent only). */
	RSTX_RAL_ACCEPTED,
	/** `REJECTED`: scheduling command failed intake validation
	 *  (RAL_CommandStatusEvent only). */
	RSTX_RAL_REJECTED,
	/** `CANCELLED`: active command terminated by RAL_Cancel_Command. */
	RSTX_RAL_CANCELLED,
	/** A status no RAL command of this binding ends with.
	 *  Implementation-level, not an OpenSTX primitive: Core
	 *  returns it where it captured no end event for a command it
	 *  issued. */
	RSTX_RAL_FAILURE,
	/** `ERROR_DETECTION_TIMEOUT`: no incoming frame detected by the
	 *  detection deadline of a scan = false RX - rx_max_at plus the
	 *  port's rx_detect_ticks, which is the spec's detection
	 *  interval measured from rx_min_at. */
	RSTX_RAL_ERROR_DETECTION_TIMEOUT,
	/** `ERROR_PTA_TIMEOUT`: a frame was detected and its PTA - the
	 *  RAL's determination of it, the one a successful reception
	 *  reports as t_rx - falls after rx_max_at, with scan set or
	 *  not. Emitted when the frame is detected, ahead of a frame
	 *  deadline the same reception has spent. */
	RSTX_RAL_ERROR_PTA_TIMEOUT,
	/** `ERROR_FRAME_TIMEOUT`: PPDU not fully received within the
	 *  frame_timeout duration, measured from rx_max_at with scan set
	 *  or not. */
	RSTX_RAL_ERROR_FRAME_TIMEOUT,
	/** `ERROR_FRAME_REJECTED`: the received frame is of a length the
	 *  reception does not accept: it is too short to hold the FCS and,
	 *  on a protected partition, the MIC, its RSDU is longer than the
	 *  declared `rsdu_length`, or on a protected partition its RSDU is
	 *  shorter than the two clear regions. */
	RSTX_RAL_ERROR_FRAME_REJECTED,
	/** `ERROR_FRAME_CORRUPTED`: uncorrectable data errors in the
	 *  received PSDU (CRC failure maps here). */
	RSTX_RAL_ERROR_FRAME_CORRUPTED,
	/** `ERROR_TX_DATA_LATE`: a frame-content octet was not committed
	 *  by its commit deadline, which the port evaluates for each octet
	 *  as late as its radio allows, whether or not a protected
	 *  transmission's nonce was committed too; or a protected
	 *  transmission's cipher, started by a commit of the frame content
	 *  that came after the nonce, did not produce an octet by its
	 *  deadline. */
	RSTX_RAL_ERROR_TX_DATA_LATE,
	/** `ERROR_NOT_ALLOWED` / `NOT_ALLOWED`: command not permitted in
	 *  the current RAL state, or attribute unsupported. */
	RSTX_RAL_ERROR_NOT_ALLOWED,
	/** `ERROR_COMMIT_OUT_OF_ORDER`: a RAL_Tx_Data_Commit_Command's
	 *  target position lies before the commit position, which never
	 *  decreases. */
	RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER,
	/** `ERROR_INVALID_PARAMETER`: a parameter no other status
	 *  describes. The RAL emits it from a preschedule op_at not in the
	 *  future, from a Buffer_Create whose type names no specialization
	 *  or whose buffer, of either type, is shorter than
	 *  `bufferSpaceMargin` where TCPB rule 1 has not refused it, from
	 *  a Buffer_Configure_Regions whose region sizes describe no
	 *  partition of the RSDU they are given, judged after the buffer
	 *  fit and before the partitions a RAL supports, and from a region
	 *  value that names no region on a buffer whose partition is
	 *  declared - answered by both range commands before the range is
	 *  judged, and where no partition is declared they answer
	 *  ERROR_REGION_NOT_CONFIGURED instead. */
	RSTX_RAL_ERROR_INVALID_PARAMETER,
	/** `ERROR_ACTIVE_COMMAND_NOT_FOUND`: cancel issued with no
	 *  active command. */
	RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND,
	/** `INVALID_VALUE`: configuration value failed validation. */
	RSTX_RAL_ERROR_INVALID_VALUE,
	/** `ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE`: TCPB creation
	 *  failed for lack of radio buffer space. Emitted for every TCPB
	 *  request here, this RAL providing GPPBs only. */
	RSTX_RAL_ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE,
	/** `ERROR_INVALID_BUFFER_RANGE`: a range command's to < from, or its
	 *  from or to past the bound S of the parameters' Valid Range [0,
	 *  S] - rsdu_length under absolute addressing, the named region's configured size
	 *  otherwise - the length read from the PacketBuffer's field as it
	 *  stands, or from the partition in effect while a reception into it
	 *  is active, a region's configured size being its size among the
	 *  regions the declared partition fixes, so a region-relative range
	 *  past its region is refused with it too; a range ending past the
	 *  octets buffer_data holds from the rsdu reference on; a data
	 *  commit's `until` past its Valid Range; or a
	 *  partition refused by one of the numbered conditions of
	 *  `RAL_Buffer_Configure_Regions_Command` - sizes the RSDU cannot
	 *  hold, an rsdu_length past rsduMaxLength, a protected one past
	 *  rsduMaxLength less micSize, or one past buffer_size less
	 *  bufferSpaceMargin - the partition standing at the time remaining
	 *  in effect. */
	RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
	/** RAL-specific (permitted by ral-buffer-manager-service.md): the
	 *  PacketBuffer instance pool is exhausted. */
	RSTX_RAL_ERROR_BUFFER_POOL_EXHAUSTED,
	/** RAL-specific (permitted by ral-buffer-manager-service.md): the given
	 *  PacketBuffer is not a live instance of this RAL. */
	RSTX_RAL_ERROR_BUFFER_NOT_FOUND,
	/** `ERROR_BUFFER_NOT_READY`: a partition was declared over a
	 *  PacketBuffer an accepted radio operation still owns octets of
	 *  (ral-buffer-manager-service.md "Ownership of Buffer Data"), the
	 *  partition standing at the time remaining in effect; or a delete
	 *  named the PacketBuffer an active `RAL_Rx_Schedule_Command` or
	 *  `RAL_Tx_Schedule_Command` uses, which is left as it was. */
	RSTX_RAL_ERROR_BUFFER_NOT_READY,
	/** `ERROR_DATA_NOT_READY`: the requested range covers octets the
	 *  RAL owns - all of `buffer_data` for the life of a reception,
	 *  the committed extent of a transmission - and whose contents are
	 *  therefore neither valid nor stable. A range a
	 *  `RAL_Rx_Data_Available_CommandEvent` has already reported is
	 *  the exception for a read and is served; a write reported over
	 *  it is refused. */
	RSTX_RAL_ERROR_DATA_NOT_READY,
	/** `ERROR_UNSUPPORTED_PARTITION`: the requested region partition is
	 *  not one this RAL supports. A RAL with no cipher backend bound
	 *  supports only the partitions whose authenticated and encrypted
	 *  regions are empty, whether or not a key would be installed; a
	 *  RAL that has one supports every partition and never answers with
	 *  it. The partition standing at the time remains in effect. */
	RSTX_RAL_ERROR_UNSUPPORTED_PARTITION,
	/** `ERROR_REGION_NOT_CONFIGURED`: a range was given, in either
	 *  addressing mode, for a PacketBuffer with no declared
	 *  partition. */
	RSTX_RAL_ERROR_REGION_NOT_CONFIGURED,
	/** `ERROR_NOT_AUTHENTICATED`: a protected reception's
	 *  authentication check failed - the MIC did not verify over
	 *  `BUFFER_REGION_AUTHENTICATED` and `BUFFER_REGION_ENCRYPTED`.
	 *  Carried by `RAL_Rx_Schedule_CommandEndEvent`, and no octet the
	 *  RAL decrypted is left in `buffer_data`. */
	RSTX_RAL_ERROR_NOT_AUTHENTICATED,
	/** `ERROR_UNSUPPORTED`: a command of the RAL Security Service
	 *  issued to a RAL that has no cipher, which ends every one of
	 *  them with this status whatever its state. */
	RSTX_RAL_ERROR_UNSUPPORTED,
	/** `ERROR_UNSUPPORTED_KEY_LENGTH`: a key of a length this RAL does
	 *  not support, which is every length but the 16 octets of an
	 *  AES-128 key; the installed key is kept as it is. */
	RSTX_RAL_ERROR_UNSUPPORTED_KEY_LENGTH,
	/** `ERROR_KEY_INSTALL_FAILED`: the network key could not be
	 *  installed - the backend refused it, the cipher failed the
	 *  self-test the install runs under it, or no key was given (a
	 *  NULL `key`) - and any key installed before is withdrawn. */
	RSTX_RAL_ERROR_KEY_INSTALL_FAILED,
	/** `ERROR_CSPRNG_UNAVAILABLE`: no IV seed could be drawn, because
	 *  the platform has no cryptographic random source or it failed.
	 *  No fixed or zero value is returned instead. */
	RSTX_RAL_ERROR_CSPRNG_UNAVAILABLE,
	/** `ERROR_DECRYPTION_FAILED`: the cipher failed on a protected
	 *  reception - an engine that refused, at the conclusion or at a
	 *  data event deciphering the octets it reports. Carried by
	 *  `RAL_Rx_Schedule_CommandEndEvent`, and no octet the RAL
	 *  decrypted is left in `buffer_data`. */
	RSTX_RAL_ERROR_DECRYPTION_FAILED,
	/** `ERROR_ENCRYPTION_FAILED`: the cipher failed on a protected
	 *  transmission - an RSDU its declared partition does not describe,
	 *  or an engine that refused. The RAL aborts the scheduled or
	 *  ongoing transmission at once, and the status is carried by
	 *  `RAL_Tx_Schedule_CommandEndEvent` once the event with which the
	 *  command whose run of the cipher failed reports its outcome -
	 *  `ACCEPTED`, a data commit's end event or the nonce commit's - has
	 *  been delivered, whether or not the radio had started; a failure
	 *  before the first RSDU octet is on air leaves no RSDU octet
	 *  transmitted. */
	RSTX_RAL_ERROR_ENCRYPTION_FAILED,
	/** `ERROR_NONCE_REQUIRED`: a protected transmission or reception
	 *  was scheduled with its `nonce` undefined, which this binding
	 *  passes as a null reference. Carried by
	 *  `RAL_Tx_Schedule_CommandEndEvent` and
	 *  `RAL_Rx_Schedule_CommandEndEvent` once `ACCEPTED` has been
	 *  delivered, with nothing armed. */
	RSTX_RAL_ERROR_NONCE_REQUIRED,
	/** `ERROR_NONCE_LATE`: a protected transmission's port reached the
	 *  deadline of a committed octet the cipher has to produce with its
	 *  nonce not committed - the nonce commit deadline, which the port
	 *  evaluates as late as its radio allows - or with the cipher the
	 *  nonce's commit started still running. Carried by
	 *  `RAL_Tx_Schedule_CommandEndEvent`; nothing of the frame from that
	 *  octet on goes on air. */
	RSTX_RAL_ERROR_NONCE_LATE,
	/** `ERROR_NONCE_ALREADY_COMMITTED`: `RAL_Nonce_Commit_Command`
	 *  issued while the nonce of the active scheduling command is
	 *  already committed, implicitly or by an earlier
	 *  `RAL_Nonce_Commit_Command`. */
	RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED,
	/** `ERROR_WAKEUP_FAILED`: `RAL_State_Wakeup_Command` issued in
	 *  `SLEEP` where the radio cannot be made operational - the bound
	 *  port's wakeup op answered nonzero. Carried by
	 *  `RAL_State_Wakeup_CommandEndEvent`, and the RAL stays in `SLEEP`. */
	RSTX_RAL_ERROR_WAKEUP_FAILED,
};

/* ------------------------------------------------------------------ */
/* Frame security (ral-security-service.md)                            */
/* ------------------------------------------------------------------ */

/** @brief Octets of an AES-128 network key, the one key length this RAL
 *         supports: `RAL_Crypto_ConfigureKey_Command` refuses every other
 *         with ERROR_UNSUPPORTED_KEY_LENGTH, a 32-octet AES-256 key
 *         included (ral-security-service.md "The Cipher").
 */
#define RSTX_RAL_CRYPTO_KEY_LEN   16
/** @brief Octets of the per-frame CCM nonce: the `nonceSize` a RAL that
 *         has a cipher reports (ral-config-service.md). */
#define RSTX_RAL_CRYPTO_NONCE_LEN 13
/** @brief Octets of the IV seed `RAL_Crypto_Iv_Seed_Command` draws: the
 *         four the RAL Security Service fixes. Every site sized from a
 *         seed takes this width, and the RAL enforces it exactly. */
#define RSTX_RAL_CRYPTO_IV_LEN    4

/* ------------------------------------------------------------------ */
/* PacketBuffer (ral-overview.md "PacketBuffer")                       */
/* ------------------------------------------------------------------ */

/**
 * @brief PacketBuffer specializations.
 *
 * @par Specification Binds the `buffer_type` enumeration
 * (ral-overview.md "Buffer Specializations").
 */
enum rstx_ral_buffer_type {
	/** `BUFFER_TYPE_GENERAL_PURPOSE`: GeneralPurposePacketBuffer
	 *  (GPPB), data accessed directly through buffer_data. Mandatory
	 *  for all RAL implementations. */
	RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE = 0,
	/** `BUFFER_TYPE_TIGHTLY_COUPLED`: TightlyCoupledPacketBuffer
	 *  (TCPB), buffer_data is a staging region for a radio-close
	 *  buffer. Optional; not supported here. */
	RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED,
};

/**
 * @brief How an octet range names the octets it addresses.
 *
 * @par Specification Binds the `addressing_mode` parameter of
 * `RAL_Buffer_Ensure_Available_Command` and
 * `RAL_Buffer_Mark_Touched_Command` (ral-buffer-manager-service.md,
 * "RSDU Partitioning and Region Addressing"). The three named
 * regions and the protection each carries are that section's table,
 * and the cipher that protects them is ral-security-service.md "The
 * Cipher".
 */
enum rstx_ral_buffer_region {
	/** `ABSOLUTE`: from and to are offsets into the RSDU, offset 0 its
	 *  first octet, bounded by `rsdu_length`, and unchecked against
	 *  region boundaries. */
	RSTX_RAL_BUFFER_REGION_ABSOLUTE = 0,
	/** `BUFFER_REGION_UNSECURED`: the first region, neither
	 *  authenticated nor encrypted. With no cipher bound it is the
	 *  whole frame content and the only region of non-zero size;
	 *  with one it is whatever its client declared clear and
	 *  unauthenticated - an unprotected Core frame's whole content -
	 *  and the partition is protected wherever the regions after it
	 *  are not both empty. */
	RSTX_RAL_BUFFER_REGION_UNSECURED,
	/** `BUFFER_REGION_AUTHENTICATED`: the second region, authenticated
	 *  and not encrypted. Empty on every partition a RAL with no
	 *  cipher accepts, and of any width on every PHY on a RAL with a
	 *  cipher. Sent in clear, so a received frame's octets of it are
	 *  plain as they arrive. */
	RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
	/** `BUFFER_REGION_ENCRYPTED`: the third region, authenticated and
	 *  encrypted. Empty with no cipher bound; with one it carries the
	 *  body the cipher transforms. A reception deciphers it at a data
	 *  event that reports one of its octets and at its conclusion, so
	 *  what a client reads of it is plain. */
	RSTX_RAL_BUFFER_REGION_ENCRYPTED,
};

/**
 * @brief Memory space for the RSDU of a single transmission unit.
 *
 * TCPBs are not supported by this implementation (GPPB only);
 * bufferCapacityTCPB reads as 0 and TCPB creation fails with
 * ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE.
 *
 * @par Specification Binds `PacketBuffer` (ral-overview.md
 * "PacketBuffer"); the field set mirrors the spec's parameter table.
 * Instances are created and deleted exclusively through the Buffer
 * Manager commands (ral-buffer-manager-service.md).
 */
struct rstx_ral_packet_buffer {
	/** `buffer_type` (ral-overview.md "PacketBuffer"): one of
	 *  enum rstx_ral_buffer_type. */
	uint8_t buffer_type;
	/** `buffer_data` (ral-overview.md "PacketBuffer"): caller-provided
	 *  octet region holding the RSDU plus RAL headroom/tailroom.
	 *
	 *  On a GeneralPurposePacketBuffer this region IS the radio's
	 *  buffer on every path but the protected transmit one, where
	 *  the port transmits the sealed frame from storage of its own.
	 *  So a transmission transforms no octet of it: the seal reads
	 *  the caller's plaintext as an input and writes none of it
	 *  back, whatever its engine does or fails to do, and the octets
	 *  a reader finds here are the caller's own at every instant of
	 *  the lifecycle. Nor does `rsdu_length` move: the integrity
	 *  code the RAL airs after the RSDU is not counted in it.
	 *
	 *  Deleting the buffer is the one other instant the RAL writes
	 *  here, and it is image-dependent: where a cipher backend is
	 *  bound, `rstx_ral_buffer_delete` sets every octet of the
	 *  region to zero before releasing it, on every release,
	 *  because a reception may have left recovered plaintext in
	 *  it. An image with no cipher leaves the octets alone. */
	uint8_t *buffer_data;
	/** `buffer_size` (ral-overview.md "PacketBuffer"): octets in
	 *  buffer_data. */
	uint16_t buffer_size;
	/** `rsdu` (ral-overview.md "PacketBuffer"): reference to the RSDU
	 *  within buffer_data, bound as a pointer to its first octet; its
	 *  length is `rsdu_length`. `Buffer_Create` sets it where the port
	 *  places the RSDU and nothing changes it for the buffer's
	 *  lifetime. The binding carries no offset member beside it: where
	 *  the RSDU begins inside buffer_data is `rsdu - buffer_data`. */
	uint8_t *rsdu;
	/** `rsdu_length`, the `rsdu_length` of ral-overview.md
	 *  "PacketBuffer": length of the RSDU, as defined in "RSDU Length",
	 *  at most `rsduMaxLength`.
	 *
	 *  On a transmission it is the final RSDU length, set by the client
	 *  before `RAL_Tx_Schedule_Command` is issued and not changed while
	 *  the RAL is ACTIVE; the transmission writes no
	 *  value into it. The MIC a RAL with a cipher applies is in none of
	 *  the three regions and is not counted here: it goes on air after
	 *  the RSDU, and the port counts it in the PHY header it derives at
	 *  the arm. The complete on-air PSDU - this length and the
	 *  `micSize` of a protected frame's MIC together - may not exceed
	 *  the PHY's maximum on any PHY, and the transmit intake rejects
	 *  one that does.
	 *
	 *  Declaring a region partition sets this field to the `rsdu_length`
	 *  the partition was declared at, which is the Buffer Manager's own
	 *  rule for it. On a reception the declared value is the longest
	 *  RSDU the reception accepts, not counting the MIC, and it is the
	 *  declared value rather than this field that the frame is measured
	 *  and stored against, whatever a client writes here after the
	 *  declaration. The receive intake reads this field as the client
	 *  set it before the command, capped at the RSDU the buffer holds
	 *  (`buffer_size` less `bufferSpaceMargin`), and bounds it with the
	 *  MIC by `rsduMaxLength`; the trigger indexes it lists are bounded
	 *  by the field too. A reception that concludes `SUCCESS` sets the
	 *  field to the length of the received RSDU, neither the MIC the RAL
	 *  removed nor the FCS counted, before it emits the end event; any other conclusion leaves it as
	 *  it was.
	 */
	uint16_t rsdu_length;
	/** Pool-slot occupancy flag, not part of the spec surface.
	 *  @note internal */
	bool in_use;
	/** Whether a region partition has been declared for this instance
	 *  (`RAL_Buffer_Configure_Regions_Command`). Both range commands
	 *  answer ERROR_REGION_NOT_CONFIGURED, in any addressing mode,
	 *  until it has.
	 *  @note internal */
	bool region_configured;
	/** `rsdu_region_unsecured` (ral-buffer-manager-service.md
	 *  `RAL_Buffer_Configure_Regions_Command`): the position of
	 *  `BUFFER_REGION_UNSECURED` inside buffer_data, which is where the
	 *  RSDU begins. The document defines it only where a non-zero size
	 *  for the region has been declared, and so leaves it undefined
	 *  until a partition is declared and for a zero-length region. Set
	 *  by `rstx_ral_buffer_configure_regions` and by nothing else.
	 *
	 *  A region reference conveys the POSITION of a region and not
	 *  the validity of its contents: only a range a client asked for
	 *  through `rstx_ral_buffer_ensure_available` is guaranteed
	 *  coherent. */
	uint8_t *rsdu_region_unsecured;
	/** `rsdu_region_unsecured_size`: octets of
	 *  `BUFFER_REGION_UNSECURED`. Equals `rsdu_length` less the frame
	 *  check sequence a PHY counts inside its PSDU in every partition
	 *  a RAL binding no cipher accepts; one binding a cipher also
	 *  accepts a shorter one, which is what leaves room for the
	 *  protected regions. Where it is the last non-empty region, a
	 *  successful reception reduces it by the difference between the
	 *  declared and the received length. */
	uint16_t rsdu_region_unsecured_size;
	/** `rsdu_region_authenticated`: the position of
	 *  `BUFFER_REGION_AUTHENTICATED`, where `BUFFER_REGION_UNSECURED`
	 *  ends; defined only where a non-zero size for the region has been
	 *  declared. */
	uint8_t *rsdu_region_authenticated;
	/** `rsdu_region_authenticated_size`: octets of
	 *  `BUFFER_REGION_AUTHENTICATED`: 0 in every partition a RAL with no
	 *  cipher accepts, any width on a RAL with a cipher. */
	uint16_t rsdu_region_authenticated_size;
	/** `rsdu_region_encrypted`: the position of
	 *  `BUFFER_REGION_ENCRYPTED`, where the two regions ahead of it
	 *  end; defined only where a non-zero size for the region has been
	 *  declared. */
	uint8_t *rsdu_region_encrypted;
	/** `rsdu_region_encrypted_size`: octets of
	 *  `BUFFER_REGION_ENCRYPTED`, which is what the declared partition
	 *  leaves between the end of `BUFFER_REGION_AUTHENTICATED` and its
	 *  own rsdu_length. Where it is the last non-empty region, a
	 *  successful reception reduces it by the difference between the
	 *  declared and the received length.
	 *
	 *  The sizes are what the declaration, or a successful reception,
	 *  wrote; the RAL addresses no region by them. The regions a range
	 *  command or a data commit addresses are the partition
	 *  `Buffer_Configure_Regions` declared, ending at the lower of the
	 *  declared `rsdu_length` and the one the field holds when the
	 *  command is processed - for a data commit, the field as
	 *  its transmission was accepted, and for a range command over a
	 *  buffer a reception is active in, the declared length alone - a
	 *  boundary past that end standing at it. A client that lengthens
	 *  the field past the declaration adds its extra octets to no
	 *  region, and writing these size fields moves no boundary. A
	 *  region-relative offset is bounded by the size its region has
	 *  among those regions rather than by the size field. */
	uint16_t rsdu_region_encrypted_size;
	/** The `rsdu_length` the partition was declared at, whatever a
	 *  client writes into the field afterwards: the longest RSDU a
	 *  reception into this partition accepts, which a received RSDU is
	 *  measured against, and the furthest the regions reach, whatever longer
	 *  length the field holds. Written by
	 *  `Buffer_Configure_Regions` alone.
	 *  @note internal */
	uint16_t partition_rsdu_len;
	/** The three region sizes as `Buffer_Configure_Regions` declared
	 *  them, which the three public sizes above equal until a
	 *  successful reception ends the last non-empty region at the
	 *  frame it delivered, or a client writes them. Whether the
	 *  partition is protected, where the cipher's regions lie, which
	 *  region is the last non-empty one and where a region-relative
	 *  position lies are read from these, the declaration being what
	 *  every rule keyed on the partition is stated over, and a
	 *  reception is laid over them whatever the last one left.
	 *  @note internal */
	uint16_t partition_unsecured_size;
	/** See partition_unsecured_size. @note internal */
	uint16_t partition_authenticated_size;
	/** See partition_unsecured_size. @note internal */
	uint16_t partition_encrypted_size;
};

/* ------------------------------------------------------------------ */
/* Configuration attributes (ral-config-service.md)                    */
/* ------------------------------------------------------------------ */

/**
 * @brief Radio configuration attributes.
 *
 * @par Specification Binds the attribute namespace of
 * ral-config-service.md "Configuration Attributes". The first
 * group matches the IEEE 802.15.4 PHY PIB attributes of the same
 * name; the second group are OpenSTX additions. UWB attributes are
 * unsupported (non-UWB PHY, NOT_ALLOWED).
 */
enum rstx_ral_conf_attr {
	/** `phyBroadcastTxPower`: not supported on this binding, so Get
	 *  and Set both end with `NOT_ALLOWED`. */
	RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER = 0,
	/** `phyCurrentChannelInfo`: the channel number within the
	 *  channel plan of the PHY the RAL instance runs (IEEE defines
	 *  the attribute as a PHY-specific structure, and the PHY is bound
	 *  by the platform port rather than by this attribute). */
	RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
	/** `phyMaxPacketSize`: the maximum PSDU size the standard defining
	 *  the bound PHY gives it, which the port declares
	 *  (`phy_max_packet_size`): as IEEE 802.15.4-2024 Table 12-2 gives
	 *  it on that standard's PHYs and on a PHY no standard defines, 127
	 *  on the 2450 MHz O-QPSK PHY and the simulator's, and 251 on a
	 *  Bluetooth LE PHY, the largest Payload field of a Data Physical
	 *  Channel PDU. The bound PHY's maximum RSDU length is
	 *  `rsduMaxLength`'s. The snapshot lists the
	 *  attribute without the read-only mark, so a Set is validated
	 *  against its value: that value ends with `SUCCESS` and changes
	 *  nothing, and any other value ends with `INVALID_VALUE`. */
	RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE,
	RSTX_RAL_ATTR_PHY_MAX_TX_POWER,		/**< `phyMaxTxPower` (read-only) */
	/** `phyRxRmarkerOffset`: unsigned count of radio ticks, the
	 *  propagation time from the receive antenna to the RAL's
	 *  determination of the PTA, which the platform subtracts from
	 *  that determination when it reports `t_rx`. A reception waits
	 *  it out past its detection interval and `phyDetectionInterval`
	 *  counts it, so a value that attribute cannot carry is refused. */
	RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
	/** `phyTxPower`: upper bound on the transmit power, in dBm,
	 *  signed two's complement, and at most `phyMaxTxPower`. A Get
	 *  reads back the value written; which power the radio then
	 *  transmits at, not above it, is the port's. */
	RSTX_RAL_ATTR_PHY_TX_POWER,
	/** `phyTxRmarkerOffset`: unsigned count of radio ticks, the
	 *  propagation time from the start of a transmission to the
	 *  transmit antenna beyond the PHY-characteristic offset the
	 *  platform arms with. The platform starts each transmission
	 *  that much earlier, and the transmit intake increases its lead
	 *  by the same value, so a target the intake admits arms under
	 *  any stored value. */
	RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
	/** `phyCurrentCode`: IEEE's preamble and spreading-code selector
	 *  for the HRP UWB and CSS PHYs, which the same standard gives the
	 *  value zero on every other PHY (Table 12-14 of 12.3.12, the
	 *  clause ral-config-service.md imports). A Get reads 0 on every
	 *  PHY this tree binds and is refused on none: the imported clause
	 *  supplies that value for every PHY but the HRP UWB and CSS PHYs,
	 *  whether or not IEEE 802.15.4-2024 defines the bound PHY. The
	 *  item under the attribute makes it read-only on those PHYs, so
	 *  every Set fails validation and ends with `INVALID_VALUE`, a Set
	 *  of 0 included. A port
	 *  binding an HRP UWB or CSS PHY has a real code to select and is
	 *  the case this tree does not carry. */
	RSTX_RAL_ATTR_PHY_CURRENT_CODE,
	/** `bufferCapacityTCPB` (read-only): total octets available for
	 *  TCPB allocation; 0 here, GPPB only. */
	RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB,
	/** `bufferSpaceMargin` (read-only): octets to add to the RSDU when
	 *  sizing a PacketBuffer, so that a buffer of
	 *  `rsdu_length + bufferSpaceMargin` can carry an RSDU of that
	 *  length. Headroom and tailroom, plus whatever else the bound PHY
	 *  needs the buffer to afford; wherever a cipher backend is bound it
	 *  includes 16 octets for the MIC, the largest `micSize`, whether or
	 *  not a key is installed and whatever width `micSize` reads, since
	 *  whether a RAL has a cipher is the image's. The FCS is not among
	 *  them: `rsdu_length` counts it. */
	RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN,
	/** `radioTimeFrequency` (read-only): the frequency, in hertz, at
	 *  which the radio time tick counter increments, served from the
	 *  port descriptor. */
	RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY,
	/** `radioTimeCounterWidth` (read-only): width in bits of the radio
	 *  time tick counter, served from the port descriptor. */
	RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH,
	/** `phyDetectionInterval` (read-only): the interval, in radio
	 *  ticks, after a receive window's late edge within which this RAL
	 *  concludes a reception that never began - the port's worst-case
	 *  deadline, not the instant the conclusion lands on - served from
	 *  the port descriptor, increased by the stored
	 *  `phyRxRmarkerOffset`, which a reception waits out since a frame
	 *  is detected at the PTA the RAL determines. Not an attribute of the snapshot: the
	 *  quantity decides when every empty receive ends and when a
	 *  whole-slot discovery window has to close, and no attribute of
	 *  either service carries it, so a client cannot evaluate the
	 *  window the receive procedure derives.
	 *  The attribute is proposed upstream and this binding runs it. */
	RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
	/** `wakeupDuration` (read-only, ral-config-service.md): the
	 *  maximum time from when the upper layer issues
	 *  `RAL_State_Wakeup_Command` until the emission of
	 *  `RAL_State_Wakeup_CommandEndEvent`, expressed in radio time
	 *  ticks. Served from the bound port. */
	RSTX_RAL_ATTR_WAKEUP_DURATION,
	/** `phyBleAccessAddress` (read/write): the Bluetooth link layer's
	 *  access address the bound PHY transmits and correlates against.
	 *  No OpenSTX document defines this attribute; it is served ahead
	 *  of the Bluetooth LE group proposed upstream, from the bound
	 *  port, and only where that port declares
	 *  `RSTX_RAL_PHY_STANDARD_BLUETOOTH` - elsewhere a Get and a Set
	 *  both end `NOT_ALLOWED`. A write is applied by the port and takes
	 *  effect on the next operation; every 32-bit value is a valid
	 *  access address, and the attribute reads
	 *  `RSTX_RAL_BLE_ACCESS_ADDRESS_INITIAL` until written. */
	RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
	/** `phyBleCrcInit` (read/write): the Bluetooth link layer's
	 *  checksum initialization value. Same origin, same group gate and
	 *  same write semantics as `phyBleAccessAddress`; every 24-bit
	 *  value is valid and a wider one ends `INVALID_VALUE` rather than
	 *  the group gate's `NOT_ALLOWED`: the attribute is served on this
	 *  binding and it is the VALUE that failed, which is the
	 *  difference between a write the caller can correct and one it
	 *  may not make at all; it reads `RSTX_RAL_BLE_CRC_INIT_INITIAL`
	 *  until written. */
	RSTX_RAL_ATTR_PHY_BLE_CRC_INIT,
	/** `radioSchedulingLead` (read-only): the minimum interval, in
	 *  radio time ticks, by which a scheduling command must reach the
	 *  RAL ahead of the instant it targets for the radio to start the
	 *  operation at that instant. Served from the port descriptor. Not
	 *  an attribute of the snapshot: the Executor enforces the bound
	 *  as a rejection - it is the "too close in the future" refusal
	 *  both schedule commands make - and no attribute of either
	 *  service publishes it, so a client can discover the number only
	 *  by being refused.
	 *  The attribute is proposed upstream and this binding runs it.
	 *
	 *  Per-PHY and not a constant of the interface: it is ramp-up
	 *  plus the sync header the PHY puts on air before the PTA plus
	 *  whatever arming margin the port needs, so a client reads it
	 *  rather than assuming one. The bound the transmit intake
	 *  enforces is this interval increased by the stored
	 *  `phyTxRmarkerOffset`, so the value is the one in effect with
	 *  no transmit calibration stored. A Set fails validation on every
	 *  binding. */
	RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
	/** `micSize` (read/write): octets of the MIC the RAL's cipher
	 *  computes - 4, 8 or 16 where a cipher backend is bound, reading 4
	 *  until written, and 0 where none is. A write of any other value,
	 *  and every write where no cipher backend is bound, ends with
	 *  `INVALID_VALUE`. The cipher computes the MIC at the width it
	 *  holds, which no Set can change while a command is active. */
	RSTX_RAL_ATTR_MIC_SIZE,
	/** `nonceSize` (read-only): octets of the nonce the cipher uses,
	 *  `RSTX_RAL_CRYPTO_NONCE_LEN` where a cipher backend is bound and 0
	 *  where none is, so it is how a client learns whether the RAL has a
	 *  cipher. */
	RSTX_RAL_ATTR_NONCE_SIZE,
	/** `phyPrePtaDuration` (read-only): the on-air duration, in radio
	 *  time ticks, of the part of a PPDU the bound PHY transmits ahead
	 *  of the PTA - its synchronization header and PHY header - served
	 *  from the port descriptor's `pta_air_lead`. Zero on a PHY that
	 *  transmits nothing ahead of the PTA, which is what the simulator
	 *  models. */
	RSTX_RAL_ATTR_PHY_PRE_PTA_DURATION,
	/** `radioTxPlacementAccuracy` (read-only): the largest absolute
	 *  difference, in radio time ticks, between the instant `tx_at`
	 *  expresses and the instant the PTA of the transmitted PPDU is on
	 *  air (ral-config-service.md), served from the port descriptor's
	 *  `tx_placement_accuracy`. */
	RSTX_RAL_ATTR_RADIO_TX_PLACEMENT_ACCURACY,
	/** `radioRxMeasurementTolerance` (read-only): the largest absolute
	 *  difference, in radio time ticks, between the instant the PTA of a
	 *  received PPDU is on air and the `t_rx` the RAL reports for it
	 *  (ral-config-service.md), served from the port descriptor's
	 *  `rx_measurement_tolerance`. */
	RSTX_RAL_ATTR_RADIO_RX_MEASUREMENT_TOLERANCE,
	/** `rsduMaxLength` (read-only): the maximum RSDU length of an
	 *  unprotected partition on the bound PHY, the bound
	 *  `rsduMaxLength - micSize` being a protected partition's
	 *  (ral-overview.md "RSDU Length"), served from the descriptor field
	 *  the schedule intakes and the partition declaration compare
	 *  against (`rsdu_max_length`): 125 on IEEE 802.15.4, whose
	 *  127-octet PSDU ends with a 2-octet FCS, and 251 on Bluetooth LE. */
	RSTX_RAL_ATTR_RSDU_MAX_LENGTH,
	/** Number of attribute identifiers; not an attribute itself. */
	RSTX_RAL_ATTR_COUNT,
};

/**
 * @brief Carrier type for configuration attribute values.
 *
 * All attribute values are carried as uint32.
 */
typedef uint32_t rstx_ral_conf_value_t;

/* ------------------------------------------------------------------ */
/* Events                                                              */
/* ------------------------------------------------------------------ */

/**
 * @brief RAL event identifiers.
 *
 * Discriminator of the tagged event union. Each enumerator names
 * the OpenSTX RAL event it stands for; the matching union member
 * of struct rstx_ral_event carries the event's parameters.
 */
enum rstx_ral_event_id {
	RSTX_RAL_EVT_COMMAND_STATUS = 0,	/**< `RAL_CommandStatusEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_RX_SCHEDULE_END,		/**< `RAL_Rx_Schedule_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_TX_SCHEDULE_END,		/**< `RAL_Tx_Schedule_CommandEndEvent` (ral-execution-service.md) */
	/** `RAL_Tx_Buffer_Released_CommandEvent`
	 *  (ral-execution-service.md): the active transmission's
	 *  `buffer_data` has returned to the caller before the
	 *  transmission concluded. Solicited by `RAL_Tx_Schedule_Command`
	 *  and carrying no parameters, so no union member. Emitted for a
	 *  protected transmission once a run of its cipher has composed
	 *  the whole frame where the port transmits from, once the event
	 *  with which the command that ran it reports its own outcome -
	 *  ACCEPTED, or the data commit's or the nonce commit's end
	 *  event - has been delivered. A plain transmission airs from
	 *  `buffer_data` to its last octet and returns it at
	 *  `RAL_Tx_Schedule_CommandEndEvent`. */
	RSTX_RAL_EVT_TX_BUFFER_RELEASED,
	RSTX_RAL_EVT_RX_DATA_AVAILABLE,		/**< `RAL_Rx_Data_Available_CommandEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_TX_DATA_COMMIT_END,	/**< `RAL_Tx_Data_Commit_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_PRESCHEDULE_END,		/**< `RAL_Preschedule_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_CANCEL_END,		/**< `RAL_Cancel_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_STATE_WAKEUP_END,		/**< `RAL_State_Wakeup_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_STATE_SLEEP_END,		/**< `RAL_State_Sleep_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_STATE_GET_END,		/**< `RAL_State_Get_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_TIME_INSTANT_NOW_END,	/**< `RAL_Time_Instant_Now_CommandEndEvent` (ral-time-service.md) */
	RSTX_RAL_EVT_TIME_INSTANT_DIFF_END,	/**< `RAL_Time_Instant_Diff_CommandEndEvent` (ral-time-service.md) */
	RSTX_RAL_EVT_TIME_AIRTIME_END,	/**< `RAL_Time_Airtime_CommandEndEvent` (ral-time-service.md) */
	RSTX_RAL_EVT_CONF_SET_END,		/**< `RAL_Conf_Set_CmdEndEvt` (ral-config-service.md) */
	RSTX_RAL_EVT_CONF_GET_END,		/**< `RAL_Conf_Get_CmdEndEvt` (ral-config-service.md) */
	RSTX_RAL_EVT_BUFFER_CREATE_END,		/**< `RAL_Buffer_Create_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_BUFFER_DELETE_END,		/**< `RAL_Buffer_Delete_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END,	/**< `RAL_Buffer_Ensure_Available_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END,	/**< `RAL_Buffer_Mark_Touched_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END,	/**< `RAL_Buffer_Configure_Regions_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END,	/**< `RAL_Buffer_Get_TCPB_Available_Capacity_CommandEndEvent` (ral-buffer-manager-service.md) */
	RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END,	/**< `RAL_Crypto_ConfigureKey_CommandEndEvent` (ral-security-service.md) */
	RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END,	/**< `RAL_Crypto_RemoveKey_CommandEndEvent` (ral-security-service.md) */
	RSTX_RAL_EVT_NONCE_COMMIT_END,	/**< `RAL_Nonce_Commit_CommandEndEvent` (ral-execution-service.md) */
	RSTX_RAL_EVT_CRYPTO_IV_SEED_END,	/**< `RAL_Crypto_Iv_Seed_CommandEndEvent` (ral-security-service.md) */
};

/**
 * @brief A RAL event, as delivered to the registered event callback.
 *
 * Tagged-union C binding of the OpenSTX RAL events: @ref id selects
 * the union member that carries the event's parameters. Member and
 * field names follow the spec event definitions cited on each
 * member.
 */
struct rstx_ral_event {
	/** Discriminator: which spec event this value carries. */
	enum rstx_ral_event_id id;
	union {
		/** `RAL_CommandStatusEvent` (ral-execution-service.md): intake
		 *  status of a scheduling command. */
		struct {
			enum rstx_ral_cmd_id command_id;	/**< Command invocation being reported. */
			enum rstx_ral_status command_status;	/**< ACCEPTED or REJECTED. */
		} command_status;
		/** `RAL_Rx_Schedule_CommandEndEvent` (ral-execution-service.md):
		 *  final outcome of a scheduled receive operation. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
			rstx_ral_instant_t t_rx;	/**< PTA reception timestamp; valid iff SUCCESS. */
		} rx_schedule_end;
		/** `RAL_Tx_Schedule_CommandEndEvent` (ral-execution-service.md):
		 *  final outcome of a scheduled transmit operation. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
		} tx_schedule_end;
		/** `RAL_Rx_Data_Available_CommandEvent` (ral-execution-service.md):
		 *  a requested RSDU trigger octet has been delivered. */
		struct {
			uint16_t rsdu_index;	/**< Octet index whose reception is reported. */
		} rx_data_available;
		/** `RAL_Tx_Data_Commit_CommandEndEvent` (ral-execution-service.md):
		 *  outcome of a data commit request. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the commit request. */
		} tx_data_commit_end;
		/** `RAL_Preschedule_CommandEndEvent` (ral-execution-service.md):
		 *  preschedule hint acknowledged or rejected. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the preschedule request. */
		} preschedule_end;
		/** `RAL_Cancel_CommandEndEvent` (ral-execution-service.md): outcome
		 *  of an abort request. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the abort request. */
		} cancel_end;
		/** `RAL_State_Wakeup_CommandEndEvent` (ral-execution-service.md):
		 *  outcome of the SLEEP -> IDLE transition request. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the request. */
		} state_wakeup_end;
		/** `RAL_State_Sleep_CommandEndEvent` (ral-execution-service.md):
		 *  outcome of the IDLE -> SLEEP transition request. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the request. */
		} state_sleep_end;
		/** `RAL_State_Get_CommandEndEvent` (ral-execution-service.md): the
		 *  current RAL state. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the state query. */
			enum rstx_ral_state ral_state;	/**< Current RAL state. */
		} state_get_end;
		/** `RAL_Time_Instant_Now_CommandEndEvent`
		 *  (ral-time-service.md): the current RalInstant. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the request: SUCCESS, or ERROR_NOT_ALLOWED in SLEEP and where the port reports radio time lost.
			 */
			rstx_ral_instant_t instant;	/**< Current RalInstant; valid iff SUCCESS, 0 with ERROR_NOT_ALLOWED. */
		} time_instant_now_end;
		/** `RAL_Time_Instant_Diff_CommandEndEvent`
		 *  (ral-time-service.md): the computed difference. */
		struct {
			rstx_ral_instant_diff_t diff;	/**< Wraparound-safe t2 - t1. */
		} time_instant_diff_end;
		/** `RAL_Time_Airtime_CommandEndEvent`
		 *  (ral-time-service.md): the on-air duration of a frame. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the command: SUCCESS, or ERROR_INVALID_VALUE for an `rsdu_length` outside its valid range.
			 */
			uint64_t duration;	/**< On-air duration in radio time ticks, from the PTA to the end of the PPDU; present iff SUCCESS, 0 otherwise. */
		} time_airtime_end;
		/** `RAL_Conf_Set_CmdEndEvt` (ral-config-service.md):
		 *  outcome of a configuration write. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the update request. */
			enum rstx_ral_conf_attr attribute;	/**< Echo of the targeted attribute. */
		} conf_set_end;
		/** `RAL_Conf_Get_CmdEndEvt` (ral-config-service.md):
		 *  outcome of a configuration read. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the read request. */
			enum rstx_ral_conf_attr attribute;	/**< Echo of the targeted attribute. */
			rstx_ral_conf_value_t value;	/**< Attribute value; valid iff SUCCESS. */
		} conf_get_end;
		/** `RAL_Buffer_Create_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): result of creating a
		 *  PacketBuffer. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
			struct rstx_ral_packet_buffer *packet_buffer;	/**< Created instance; valid iff SUCCESS. */
		} buffer_create_end;
		/** `RAL_Buffer_Delete_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): result of deleting a
		 *  PacketBuffer. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
		} buffer_delete_end;
		/** `RAL_Buffer_Configure_Regions_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): whether the requested region
		 *  partition was accepted. */
		struct {
			enum rstx_ral_status command_status;	/**< Outcome of the partition request. */
		} buffer_configure_regions_end;
		/** `RAL_Buffer_Ensure_Available_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): result of an availability
		 *  request. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
		} buffer_ensure_available_end;
		/** `RAL_Buffer_Mark_Touched_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): result of a touched-range
		 *  notification. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status. */
		} buffer_mark_touched_end;
		/** `RAL_Buffer_Get_TCPB_Available_Capacity_CommandEndEvent`
		 *  (ral-buffer-manager-service.md): the available TCPB capacity. */
		struct {
			enum rstx_ral_status command_status;	/**< Final execution status (always SUCCESS). */
			uint32_t capacity;	/**< Octets allocatable to TCPBs; 0 here.
			 */
		} buffer_get_tcpb_capacity_end;
		/** `RAL_Crypto_ConfigureKey_CommandEndEvent`
		 *  (ral-security-service.md): whether the network key was
		 *  installed. */
		struct {
			/** SUCCESS, ERROR_UNSUPPORTED, ERROR_NOT_ALLOWED,
			 *  ERROR_UNSUPPORTED_KEY_LENGTH or
			 *  ERROR_KEY_INSTALL_FAILED; SUCCESS if and only if the
			 *  key was installed. */
			enum rstx_ral_status command_status;
		} crypto_configure_key_end;
		/** `RAL_Crypto_RemoveKey_CommandEndEvent`
		 *  (ral-security-service.md): whether the network key was
		 *  removed. */
		struct {
			/** SUCCESS, ERROR_UNSUPPORTED or ERROR_NOT_ALLOWED;
			 *  SUCCESS exactly where the removal was carried
			 *  out, after which no key is installed, a refusal
			 *  keeping its status whether or not a key is
			 *  installed. */
			enum rstx_ral_status command_status;
		} crypto_remove_key_end;
		/** `RAL_Nonce_Commit_CommandEndEvent` (ral-execution-service.md):
		 *  outcome of a nonce commit request. */
		struct {
			enum rstx_ral_status command_status; /**< SUCCESS,
			 * ERROR_NOT_ALLOWED or
			 * ERROR_NONCE_ALREADY_COMMITTED. */
		} nonce_commit_end;
		/** `RAL_Crypto_Iv_Seed_CommandEndEvent`
		 *  (ral-security-service.md): the drawn IV seed, or the
		 *  refusal to substitute one. */
		struct {
			enum rstx_ral_status command_status;	/**< SUCCESS, ERROR_UNSUPPORTED or ERROR_CSPRNG_UNAVAILABLE. */
			const uint8_t *iv;	/**< The drawn seed, present only when SUCCESS and NULL otherwise; points at the caller's destination.
			 */
			uint8_t iv_len;	/**< Octets of iv, RSTX_RAL_CRYPTO_IV_LEN; 0 where iv is absent. */
		} crypto_iv_seed_end;
	};
};

struct rstx_ral;

/**
 * @brief RAL event callback type.
 *
 * Receives every event the RAL instance emits (single registered
 * callback). Invoked synchronously from whatever context drives the
 * RAL: intake and immediate terminal events arrive from within the
 * command function, radio-driven events from the context in which the
 * platform port reports completion. Treat as cooperative context: no
 * blocking, no long-running work. Commands MAY be issued from within
 * the callback, which is the serialized context the calling contract at
 * the top of this file requires.
 *
 * @param ral       Instance emitting the event.
 * @param event     Event value; storage is only valid for the
 *                  duration of the callback.
 * @param user_data Opaque pointer registered at rstx_ral_init().
 */
typedef void (*rstx_ral_event_cb_t)(struct rstx_ral *ral,
				    const struct rstx_ral_event *event,
				    void *user_data);

/* ------------------------------------------------------------------ */
/* Command parameter blocks                                            */
/* ------------------------------------------------------------------ */

/**
 * @brief Largest `rsduMaxLength` a port may declare to this RAL.
 *
 * Implementation-level, not an OpenSTX primitive: the RAL keeps the octet
 * positions a reception lists in `rsdu_trigger_indexes` as a map of this
 * many positions, so every subset of the positions an RSDU can have is
 * carried whatever its size. Both PHYs this module binds are under it
 * (251 octets on Bluetooth LE, 125 on IEEE 802.15.4), and rstx_ral_init()
 * refuses a port that declares more.
 */
#define RSTX_RAL_RSDU_POSITIONS 256

/**
 * @brief Parameters of a receive schedule request.
 *
 * @par Specification Binds the parameter block of
 * `RAL_Rx_Schedule_Command` (ral-execution-service.md).
 */
struct rstx_ral_rx_params {
	/** `packet`: PacketBuffer into which the received RSDU is
	 *  delivered: a live instance this RAL's rstx_ral_buffer_create()
	 *  returned. Any other pointer - another RAL's instance, a deleted
	 *  one - is rejected at intake. */
	struct rstx_ral_packet_buffer *packet;
	/** `rx_min_at`: earliest point in radio time at which the PTA is
	 *  expected on air. */
	rstx_ral_instant_t rx_min_at;
	/**
	 * `rx_max_at`: latest point in radio time at which the PTA is
	 * expected on air. Any value of the counter's range is accepted:
	 * the window ends at the first instant at or after rx_min_at
	 * whose counter reading is this value, so every span modulo the
	 * counter's width is a window, the zero span included, and a
	 * value below rx_min_at names a window that runs across the
	 * counter's wrap. A detected frame whose PTA falls after the
	 * window's end, however far after, ends the reception with
	 * ERROR_PTA_TIMEOUT, with scan set or not. The detection
	 * deadline - the window's end plus the port's PHY-characteristic
	 * interval - and the frame deadline are both measured from that
	 * end, and a port computes them in time extended over the
	 * operation, so a window ending half a period or more after the
	 * command is taken is not read as one already gone. The window's
	 * end and that order are ReadySTX's, not yet the specification's.
	 */
	rstx_ral_instant_t rx_max_at;
	/**
	 * `frame_timeout`: an interval in radio ticks; 0 = ignore. Its
	 * Valid Range is RalInstant's, and every value of it is accepted
	 * and read as an unsigned duration, whatever the window. It is
	 * measured from the window's end (rx_max_at), with scan set or
	 * not, and added to it unwrapped and exact, a sum past 2^64 ticks
	 * included, so a scanning client that wants no deadline on the
	 * frame it hears passes 0.
	 * The spec never says when the RAL must act on it: ReadySTX
	 * concludes the reception AT the deadline rather than reporting
	 * after a late frame ends.
	 */
	rstx_ral_instant_t frame_timeout;
	/** `scan`: if true, listen indefinitely until a successful or
	 *  failed reception, or until the command is cancelled: no
	 *  detection deadline applies. The declared window is judged as
	 *  on any reception - a PPDU whose PTA precedes rx_min_at is not
	 *  a detected frame and the radio keeps listening, and one whose
	 *  PTA follows rx_max_at ends the command with
	 *  ERROR_PTA_TIMEOUT - and the frame deadline is measured from
	 *  rx_max_at. */
	bool scan;
	/** `rsdu_trigger_indexes`: the octet positions in the frame content
	 *  whose delivery solicits `RAL_Rx_Data_Available_CommandEvent`, in
	 *  any order. Any set the spec's Valid Range admits is carried -
	 *  unique non-negative positions, each lower than the `packet`'s
	 *  `rsdu_length` as the field stands when the command is issued, as
	 *  many as there are - and a set listing a position twice or one at
	 *  or past that bound is REJECTED at intake. At each event the range up to
	 *  the position is plain, a protected frame's encrypted octets in
	 *  it deciphered. The RAL reads the list during the call and keeps
	 *  its own record of it, so the storage need live only as long as
	 *  the call. May be NULL when rsdu_trigger_count is 0. */
	const uint16_t *rsdu_trigger_indexes;
	/** Number of entries in rsdu_trigger_indexes; 0 lists none. */
	uint16_t rsdu_trigger_count;
	/** `nonce`: the memory space holding the nonce value - `nonceSize`
	 *  octets, `RSTX_RAL_CRYPTO_NONCE_LEN` on a RAL that has a cipher -
	 *  used to authenticate and decrypt the packet's secured regions.
	 *  NULL is the undefined nonce, with which a protected reception
	 *  ends ERROR_NONCE_REQUIRED. The RAL reads it at the commit and
	 *  not before, and the caller does not modify it from the commit to
	 *  the end event. */
	const uint8_t *nonce;
	/** `nonce_implicit_commit`: if true, the nonce value is implicitly
	 *  committed immediately; otherwise it MUST be committed via
	 *  rstx_ral_nonce_commit(), and a protected reception whose frame
	 *  arrives before that commit awaits it with its lifecycle open. */
	bool nonce_implicit_commit;
};

/**
 * @brief Parameters of a transmit schedule request.
 *
 * @par Specification Binds the parameter block of
 * `RAL_Tx_Schedule_Command` (ral-execution-service.md).
 */
struct rstx_ral_tx_params {
	/** `packet`: PacketBuffer containing the RSDU to transmit: a live
	 *  instance this RAL's rstx_ral_buffer_create() returned. Any other
	 *  pointer - another RAL's instance, a deleted one - is rejected at
	 *  intake. */
	struct rstx_ral_packet_buffer *packet;
	/** `tx_at`: point in radio time at which the PTA of the
	 *  transmitted PPDU MUST appear on air. */
	rstx_ral_instant_t tx_at;
	/** `packet_implicit_commit`: if true, the packet data is implicitly
	 *  committed immediately; otherwise data MUST be committed via
	 *  rstx_ral_tx_data_commit(). */
	bool packet_implicit_commit;
	/** `nonce`: the memory space holding the nonce value - `nonceSize`
	 *  octets, `RSTX_RAL_CRYPTO_NONCE_LEN` on a RAL that has a cipher -
	 *  used to authenticate and encrypt the packet's secured regions.
	 *  NULL is the undefined nonce, with which a protected transmission
	 *  ends ERROR_NONCE_REQUIRED. The RAL reads it at the commit and
	 *  not before, and the caller does not modify it from the commit to
	 *  the end event. */
	const uint8_t *nonce;
	/** `nonce_implicit_commit`: if true, the nonce value is implicitly
	 *  committed immediately; otherwise it MUST be committed via
	 *  rstx_ral_nonce_commit(). */
	bool nonce_implicit_commit;
};

/* ------------------------------------------------------------------ */
/* Instance lifecycle (implementation-level, not a spec primitive)     */
/* ------------------------------------------------------------------ */

struct rstx_ral_port; /* platform binding, see readystx/ral_port.h */

/**
 * @brief Initialize a RAL instance over a platform port.
 *
 * Binds the instance to its platform port, registers the single event
 * callback, and brings the instance (and the radio, through the port)
 * to the SLEEP state, the spec's initial state.
 *
 * Implementation-level, not an OpenSTX primitive: instance lifecycle
 * is outside the spec's primitive model. The function realizes the C
 * binding rules (commands as functions on an instance handle, events
 * through one registered callback per instance).
 *
 * Whether the RAL has a cipher is a property of the binding rather
 * than of the build: the build chooses which port is bound, and a port
 * that offers no cipher backend makes a RAL that has no cipher, which
 * reports `nonceSize` and `micSize` 0 whatever
 * `CONFIG_READYSTX_SECURITY` selected. An instance starts with no key
 * installed, and where a backend is bound the instance sets every copy
 * of a key it holds to zero, so a key installed through an earlier
 * instance over the same port is not left behind.
 *
 * @param ral       Caller-allocated instance (defined in
 *                  readystx/ral_port.h so it can live in static
 *                  storage).
 * @param port      Platform port to bind, e.g. from
 *                  rstx_nrf52_ble_port_get() or rstx_sim_node_init().
 *                  On a platform serving several PHYs, the port is
 *                  what selects the PHY, and the binding is
 *                  fixed for the instance's lifetime: no command and no
 *                  configuration write changes it.
 *                  Where those PHYs share one radio, as on the nRF52,
 *                  an init over any of its ports ends every instance
 *                  initialised earlier over any of them: that
 *                  instance's operation ends with no end event, every
 *                  later outcome is the new instance's, and a client
 *                  does not use the earlier instance again.
 * @param event_cb  Callback receiving every event this instance emits.
 * @param user_data Opaque pointer passed to each event_cb invocation.
 *
 * @return 0 on success, negative on invalid arguments or port init
 *         failure. A port declaring a tick_counter_width of 0 or more
 *         than 64 is an invalid argument: the width is a bind-time
 *         contract, 0 is not a counter and 64 is the width of the
 *         RalInstant this binding carries.
 *         A port declaring a `rsdu_offset` past its own
 *         bufferSpaceMargin is one for the same reason: the margin is
 *         what a caller ADDS to an RSDU, so the relation is what makes
 *         this RAL's Buffer_Create floor mean one RSDU octet. So is a
 *         port binding a cipher backend whose own margin leaves no room
 *         for the MIC's 16 octets in the margin's width, since the RAL
 *         serves the two together. So, last, is a port whose initial
 *         `phyRxRmarkerOffset`, added to its detection interval, is past
 *         what `phyDetectionInterval` carries: that refusal is made after
 *         the port's own init, which leaves the port bound to this
 *         unusable instance where the port did not refuse first.
 */
int rstx_ral_init(struct rstx_ral *ral, const struct rstx_ral_port *port,
		  rstx_ral_event_cb_t event_cb, void *user_data);

/* ------------------------------------------------------------------ */
/* Execution Service commands (ral-execution-service.md)              */
/* ------------------------------------------------------------------ */

/**
 * @brief Schedule the reception of a single PPDU expected on air
 *        within a specified time range.
 *
 * @par Specification Binds `RAL_Rx_Schedule_Command`
 * (ral-execution-service.md). Solicits `RAL_CommandStatusEvent` (synchronous
 * at intake) with ACCEPTED or REJECTED. On acceptance the RAL transitions
 * IDLE -> ACTIVE and, from the RAL execution context, emits zero or more
 * `RAL_Rx_Data_Available_CommandEvent` (one per requested RSDU trigger
 * index, while the RSDU is being received) and exactly one
 * `RAL_Rx_Schedule_CommandEndEvent` (terminal: SUCCESS with the PTA
 * timestamp, ERROR_DETECTION_TIMEOUT, ERROR_PTA_TIMEOUT,
 * ERROR_FRAME_TIMEOUT, ERROR_FRAME_REJECTED, ERROR_FRAME_CORRUPTED or
 * CANCELLED, and the nonce and cipher statuses below), closing the lifecycle
 * and returning the RAL to IDLE. A frame too short to hold the FCS and, on a
 * protected partition, the MIC, or whose RSDU is longer than the declared
 * `rsdu_length`, ends ERROR_FRAME_REJECTED; a successful one sets
 * `rsdu_length` to the received RSDU's length and reduces the last
 * non-empty region by the difference between the declared and the
 * received length. The command is REJECTED while ACTIVE, when
 * rx_min_at is in the past or closer than the port's PHY-characteristic
 * scheduling lead - in the past as the signed difference over the tick
 * counter's width computes it, so half a period or more ahead of intake is
 * in the past. Neither rx_max_at nor frame_timeout is refused: the window
 * ends at the first instant at or after rx_min_at carrying rx_max_at, and
 * every frame_timeout is an unsigned duration. frame_timeout is an interval
 * AND a deadline - the end event is due at the window's
 * end + frame_timeout, with the reception aborted there; the detection
 * interval, and what a PTA before rx_min_at ends, are this binding's
 * picks; a PTA after rx_max_at ends the reception with ERROR_PTA_TIMEOUT,
 * scan set or not. A reception naming a buffer with no declared partition is
 * REJECTED, on every RAL, and so is one whose partition is protected - its
 * `BUFFER_REGION_AUTHENTICATED` or `BUFFER_REGION_ENCRYPTED` non-empty -
 * while no key is installed; a reception over the unsecured partition needs
 * no key and is verified by no cipher. A protected reception whose `nonce`
 * is NULL is ACCEPTED and ends ERROR_NONCE_REQUIRED before the command
 * returns, with nothing armed. Its nonce is committed with the command where
 * nonce_implicit_commit is true and through rstx_ral_nonce_commit()
 * otherwise - from a requested data event, for instance, once the octets it
 * is built from have arrived - and the RAL reads `nonce` at that commit and
 * uses no value before it. A protected frame that arrives complete before
 * its nonce is committed is held with the lifecycle open, the reception
 * ACTIVE and no event emitted, until rstx_ral_nonce_commit() releases it -
 * its end event first, then the reception's - or rstx_ral_cancel() ends it;
 * a frame the length rules refuse concludes ERROR_FRAME_REJECTED without
 * waiting. The protected octets are checked and decrypted under the
 * committed nonce before the end event: a tag that does not verify ends
 * ERROR_NOT_AUTHENTICATED and a cipher that fails ERROR_DECRYPTION_FAILED,
 * and no reception that does not end SUCCESS leaves an octet the RAL
 * decrypted in `buffer_data`. A data event whose range reaches the encrypted
 * region deciphers it through the reported octet before it is emitted, and
 * one whose nonce is not committed yet is deferred to the commit; where the
 * cipher fails there on a frame the length rules refuse, that event and
 * every later one go unemitted and the reception ends ERROR_FRAME_REJECTED
 * at its end report, wherever the port reported the position.
 *
 * @param ral    RAL instance.
 * @param params Receive parameters; copied internally, but
 *               params->packet must stay valid until the terminal
 *               event.
 *
 * @return 0 if the synchronously emitted intake status was ACCEPTED,
 *         negative if it was REJECTED (the events are the
 *         normative interface).
 */
int rstx_ral_rx_schedule(struct rstx_ral *ral,
			 const struct rstx_ral_rx_params *params);

/**
 * @brief Schedule the transmission of a single PPDU at a specified
 *        point in time.
 *
 * @par Specification Binds `RAL_Tx_Schedule_Command`
 * (ral-execution-service.md). Solicits `RAL_CommandStatusEvent`
 * (synchronous at intake) with ACCEPTED or REJECTED; on acceptance the
 * RAL transitions IDLE -> ACTIVE and later emits exactly one
 * `RAL_Tx_Schedule_CommandEndEvent` (terminal: SUCCESS,
 * ERROR_TX_DATA_LATE or CANCELLED, and the nonce and cipher statuses
 * below), closing the lifecycle and returning the RAL to IDLE. The
 * command is REJECTED while ACTIVE, or when tx_at is in the past
 * or closer than the port's PHY-characteristic scheduling lead increased
 * by the stored `phyTxRmarkerOffset` - in the past as the signed
 * difference over the tick counter's width computes it, so a tx_at half a
 * period or more ahead of intake is in the past and refused. With
 * packet_implicit_commit false, every frame-content octet must be
 * committed by its commit deadline, which the port evaluates for each
 * octet as late as its radio allows, a protected transmission's as an
 * unprotected one's; the frame check sequence a PHY counts inside its
 * PSDU needs no commit. A transmission naming a buffer with no declared
 * partition is REJECTED, on every RAL, and so is one whose partition is
 * protected while no key is installed, or protected with a
 * `rsdu_length` past the length the partition was declared at; a
 * transmission over the unsecured partition needs no key, is sealed by
 * nothing and airs its RSDU with no MIC. A protected transmission whose `nonce` is NULL is ACCEPTED and
 * ends ERROR_NONCE_REQUIRED before the command returns, with nothing
 * armed. Its nonce is committed with the command where
 * nonce_implicit_commit is true and through rstx_ral_nonce_commit()
 * otherwise, and the RAL reads `nonce` at that commit. The RAL runs the
 * cipher at every command that commits part of a protected transmission's
 * inputs - this intake, a data commit that moves the commit position, the
 * nonce commit - over what that command made available: the clear octets
 * committed go where the port transmits from as written, and once the
 * nonce is committed the encrypted octets committed are enciphered there
 * and the integrity code is taken when the frame content and the nonce
 * are both committed. The port puts on air only what it holds final, so
 * the cipher may still be running when the radio starts, and a
 * transmission whose radio reaches an octet the port does not hold final
 * is aborted there and ends ERROR_TX_DATA_LATE or ERROR_NONCE_LATE by the
 * deadline missed. A cipher that could not run ends the transmission with
 * ERROR_ENCRYPTION_FAILED immediately after the event with which the
 * command that ran it reports its outcome, `ACCEPTED` included, has been
 * delivered, with the radio disarmed; one ending at acceptance closes
 * CANCELLED instead where the client cancels it from inside its ACCEPTED
 * status. An arm refused at intake is reported as REJECTED and nothing
 * else, and the intake runs no cipher for it. A protected transmission
 * whose cipher has composed its whole frame where the port transmits from
 * returns `buffer_data` ahead of its end event, with
 * RAL_Tx_Buffer_Released_CommandEvent right after the event of the
 * command whose run composed it - ACCEPTED where both inputs came with
 * this command - and owns no octet of it from then on; every other
 * transmission returns it at its end event.
 *
 * @param ral    RAL instance.
 * @param params Transmit parameters; copied internally, but
 *               params->packet must stay valid until the terminal
 *               event.
 *
 * @return 0 if the synchronously emitted intake status was ACCEPTED,
 *         negative if it was REJECTED.
 */
int rstx_ral_tx_schedule(struct rstx_ral *ral,
			 const struct rstx_ral_tx_params *params);

/**
 * @brief The lead a transmit scheduling command must give its target.
 *
 * Implementation-level, not an OpenSTX primitive: it answers, without an
 * event, the bound rstx_ral_tx_schedule() admits a `tx_at` against -
 * `min_schedule_lead` increased by the stored `phyTxRmarkerOffset`, and
 * never below one tick. Both terms are readable as configuration
 * attributes (`radioSchedulingLead` and `phyTxRmarkerOffset`); this
 * serves their combination as the intake applies it, so a client of the
 * RAL that has to leave a following transmission room to be scheduled
 * reserves the figure the check uses rather than a second statement of
 * it. While an operation is active it serves the calibration the RAL
 * read at that operation's intake, the port's reader being called only
 * while none is. Core computes the same sum from the two attributes as
 * it read them at initialisation.
 *
 * @param ral RAL instance.
 *
 * @return The lead in radio ticks, at least one: the whole sum, which
 *         both terms being 32-bit leaves inside the result.
 */
uint64_t rstx_ral_tx_schedule_lead(const struct rstx_ral *ral);

/**
 * @brief Commit frame-content octets of the active transmission up to a
 *        position.
 *
 * @par Specification Binds `RAL_Tx_Data_Commit_Command`
 * (ral-execution-service.md). The command refers to the PacketBuffer
 * of the active `RAL_Tx_Schedule_Command`, whose commit position `c`
 * is an offset into the RSDU: every frame-content octet before it is
 * committed, and it lies between 0 and `C = rsdu_length`, the end
 * of the three regions. The target position `t` is `until` under
 * `ABSOLUTE`, and otherwise `until` plus the sizes of the regions
 * ahead of the named one. Solicits
 * `RAL_Tx_Data_Commit_CommandEndEvent` (synchronous terminal), whose
 * status is decided by the first of the command's numbered conditions
 * that applies, none of them moving `c`: ERROR_NOT_ALLOWED if no
 * `RAL_Tx_Schedule_Command` is active, ERROR_INVALID_BUFFER_RANGE if
 * `until` lies outside its valid range, ERROR_COMMIT_OUT_OF_ORDER if
 * `t < c`; otherwise SUCCESS, having committed `[c, t)` and set
 * `c = t`, `t = c` having no effect. The frame check sequence a PHY
 * counts inside its PSDU is no frame-content octet and needs no
 * commit.
 *
 * On a protected transmission a commit that moves `c` runs the cipher
 * over the octets it committed: their clear octets are placed where the
 * port transmits from, and where the nonce is committed their encrypted
 * octets are enciphered there, the commit that brings `c` to `C` taking
 * the integrity code. The commit marks its octets and reports SUCCESS
 * whatever the cipher decides; a cipher that could not run ends the
 * transmission with ERROR_ENCRYPTION_FAILED on
 * `RAL_Tx_Schedule_CommandEndEvent` once this command's end event has
 * been delivered, and no later commit runs it. Each octet is judged at
 * its own deadline, protected or not. Committed octets are the RAL's
 * until the transmission returns its buffer, which the caller may not
 * modify until then: at its end event, or, for a protected transmission
 * whose frame a commit's run of the cipher composed, at
 * RAL_Tx_Buffer_Released_CommandEvent once that commit's end event has
 * been delivered.
 *
 * @param ral             RAL instance.
 * @param addressing_mode `addressing_mode`: how `until` is read -
 *                        RSTX_RAL_BUFFER_REGION_ABSOLUTE addresses the
 *                        RSDU directly, a region value the named region
 *                        of the partition the transmission was accepted
 *                        with. A value
 *                        outside the enumeration leaves `until` no valid
 *                        range.
 * @param until           `until`: end offset (exclusive) of the range to
 *                        be committed, in `[0, rsdu_length]` under
 *                        `ABSOLUTE` and in `[0, S]` otherwise, `S` the
 *                        configured size of the named region - its size
 *                        among the regions the declared partition
 *                        fixes, ending at the lower of the declared
 *                        `rsdu_length` and the one the field held when
 *                        the transmission was accepted.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_tx_data_commit(struct rstx_ral *ral,
			    enum rstx_ral_buffer_region addressing_mode,
			    uint16_t until);

/**
 * @brief Hint that a radio operation will be scheduled in the near
 *        future.
 *
 * @par Specification Binds `RAL_Preschedule_Command`
 * (ral-execution-service.md). Solicits
 * `RAL_Preschedule_CommandEndEvent` (synchronous terminal:
 * ERROR_NOT_ALLOWED in SLEEP; otherwise SUCCESS, or
 * ERROR_INVALID_PARAMETER if op_at is not in the future). Does not
 * transition the RAL state. Beyond validation the hint is unused by
 * this implementation (a spec MAY).
 *
 * @param ral        RAL instance.
 * @param command_id Forthcoming command: RSTX_RAL_CMD_RX_SCHEDULE or
 *                   RSTX_RAL_CMD_TX_SCHEDULE.
 * @param op_at      Point in radio time the next operation is planned
 *                   to start (tx_at for TX, rx_min_at for RX).
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_preschedule(struct rstx_ral *ral, enum rstx_ral_cmd_id command_id,
			 rstx_ral_instant_t op_at);

/**
 * @brief Cancel the active command and abort its radio operation.
 *
 * @par Specification Binds `RAL_Cancel_Command`
 * (ral-execution-service.md). Solicits
 * `RAL_Cancel_CommandEndEvent` (synchronous terminal: SUCCESS,
 * or ERROR_ACTIVE_COMMAND_NOT_FOUND when no command is active).
 * On success the cancelled active command's own terminal event
 * (`RAL_Rx_Schedule_CommandEndEvent` or
 * `RAL_Tx_Schedule_CommandEndEvent` with
 * command_status = CANCELLED) is emitted first, then the cancel
 * end event; both synchronously from this call. After a successful cancel no further events of the
 * cancelled command are emitted.
 *
 * @param ral RAL instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_cancel(struct rstx_ral *ral);

/**
 * @brief Transition the RAL from SLEEP to IDLE.
 *
 * @par Specification Binds `RAL_State_Wakeup_Command`
 * (ral-execution-service.md). Solicits
 * `RAL_State_Wakeup_CommandEndEvent` (synchronous terminal: SUCCESS,
 * ERROR_NOT_ALLOWED or ERROR_WAKEUP_FAILED). On success the radio is made
 * operational and ready for scheduling commands. ERROR_NOT_ALLOWED
 * reports a state other than SLEEP; ERROR_WAKEUP_FAILED a radio the bound
 * port could not make operational, which leaves the RAL in SLEEP.
 *
 * @param ral RAL instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_state_wakeup(struct rstx_ral *ral);

/**
 * @brief Transition the RAL from IDLE to SLEEP.
 *
 * @par Specification Binds `RAL_State_Sleep_Command`
 * (ral-execution-service.md). Solicits
 * `RAL_State_Sleep_CommandEndEvent` (synchronous terminal: SUCCESS
 * from IDLE, ERROR_NOT_ALLOWED from any other state). From IDLE the
 * RAL enters SLEEP and reports SUCCESS whatever the bound port's
 * sleep op answers, because power saving is a permission and not an
 * obligation. In SLEEP the radio hardware may enter power saving
 * and the tick counter is no longer guaranteed to run.
 *
 * @param ral RAL instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_state_sleep(struct rstx_ral *ral);

/**
 * @brief Query the current RAL state.
 *
 * @par Specification Binds `RAL_State_Get_Command`
 * (ral-execution-service.md). Solicits
 * `RAL_State_Get_CommandEndEvent` (synchronous terminal)
 * carrying the current state in ral_state. Does not transition
 * the RAL state.
 *
 * @param ral RAL instance.
 *
 * @return 0 (the terminal status is always SUCCESS; the state itself
 *         is carried by the event).
 */
int rstx_ral_state_get(struct rstx_ral *ral);

/* ------------------------------------------------------------------ */
/* Time Service commands (ral-time-service.md)                         */
/* ------------------------------------------------------------------ */

/**
 * @brief Request the current RAL timestamp.
 *
 * @par Specification Binds `RAL_Time_Instant_Now_Command`
 * (ral-time-service.md). Solicits
 * `RAL_Time_Instant_Now_CommandEndEvent` (immediate, synchronous
 * terminal) carrying the current RalInstant with bits above
 * radioTimeCounterWidth - 1 forced to 0, or, in SLEEP and where the
 * port reports radio time lost, ERROR_NOT_ALLOWED and the instant 0.
 *
 * @param ral RAL instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative on ERROR_NOT_ALLOWED.
 */
int rstx_ral_time_instant_now(struct rstx_ral *ral);

/**
 * @brief Request the signed tick-count difference between two RAL
 *        timestamps.
 *
 * @par Specification Binds `RAL_Time_Instant_Diff_Command`
 * (ral-time-service.md). Solicits
 * `RAL_Time_Instant_Diff_CommandEndEvent` (immediate, synchronous
 * terminal) carrying diff = t2 - t1 as RalInstantDiff, computed by
 * the normative compute_diff procedure (see rstx_ral_compute_diff()).
 * Bits of t1 and t2 above radioTimeCounterWidth - 1 are discarded
 * first. The result cannot be reliably interpreted as a duration
 * unless the real time between capturing t1 and t2 is less than half
 * the wraparound period and the RAL was not in SLEEP at any time
 * between the two captures.
 *
 * @param ral RAL instance.
 * @param t1  First RAL instant.
 * @param t2  Second RAL instant.
 *
 * @return 0 always (the event defines no failure status; positive
 *         diff means t1 happened before t2).
 */
int rstx_ral_time_instant_diff(struct rstx_ral *ral, rstx_ral_instant_t t1,
			       rstx_ral_instant_t t2);

/**
 * @brief Request the on-air duration of a frame carrying an RSDU of a given
 *        length.
 *
 * @par Specification Binds `RAL_Time_Airtime_Command`
 * (ral-time-service.md). Solicits `RAL_Time_Airtime_CommandEndEvent`
 * (immediate, synchronous terminal) carrying the duration, in radio time
 * ticks, from the PTA to the end of a PPDU that carries an RSDU of
 * `rsdu_length`: the RSDU, the MIC of `micSize` octets where
 * `protected_frame` is set, the FCS and the octets the PHY airs after
 * it, computed for the configuration attributes in effect when the
 * command is issued and rounded up to a whole number of ticks. An
 * `rsdu_length` past its valid range - `rsduMaxLength`, and
 * `rsduMaxLength - micSize` for a protected frame - ends the command
 * ERROR_INVALID_VALUE with no duration.
 *
 * @param ral             RAL instance.
 * @param rsdu_length     Length of the RSDU.
 * @param protected_frame TRUE where the frame is protected with the
 *                        RAL's cipher (the parameter `protected`).
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_time_airtime(struct rstx_ral *ral, uint16_t rsdu_length,
			  bool protected_frame);

/**
 * @brief Wraparound-safe difference between two radio timestamps.
 *
 * Pure helper: u_diff = (t2 - t1) mod 2^counter_width, sign-extended
 * to the full data type width. Exposed separately so the spec's
 * numeric examples are directly unit-testable.
 *
 * Implementation-level, not an OpenSTX primitive: it implements the
 * normative compute_diff procedure of `RAL_Time_Instant_Diff_Command`
 * (ral-time-service.md), which the bound primitive
 * rstx_ral_time_instant_diff() defers to.
 *
 * A `counter_width` of 0 is no counter, and the helper returns 0 for
 * it; rstx_ral_init() refuses a port declaring that width, so the bound
 * primitive never passes it. A width of 64 or more takes the whole
 * 64-bit difference; rstx_ral_init() refuses a width above 64.
 *
 * @param t1            First RAL instant.
 * @param t2            Second RAL instant.
 * @param counter_width radioTimeCounterWidth in bits.
 *
 * @return Signed difference t2 - t1; positive means t1 happened
 *         before t2.
 */
rstx_ral_instant_diff_t rstx_ral_compute_diff(rstx_ral_instant_t t1,
					      rstx_ral_instant_t t2,
					      uint8_t counter_width);

/* ------------------------------------------------------------------ */
/* Configuration Service commands (ral-config-service.md)              */
/* ------------------------------------------------------------------ */

/**
 * @brief Update a radio configuration attribute.
 *
 * @par Specification Binds `RAL_Conf_Set_Cmd`
 * (ral-config-service.md). Solicits `RAL_Conf_Set_CmdEndEvt`
 * (synchronous terminal: SUCCESS; NOT_ALLOWED while the RAL is
 * ACTIVE, or for an unsupported attribute; INVALID_VALUE when
 * validation fails, as it does for every write of a read-only
 * attribute). The single-active-command
 * rule holds trivially in this synchronous binding.
 *
 * @param ral       RAL instance.
 * @param attribute Attribute to update.
 * @param value     New value, in the attribute's uint32 encoding.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_conf_set(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute,
		      rstx_ral_conf_value_t value);

/**
 * @brief Read a radio configuration attribute.
 *
 * @par Specification Binds `RAL_Conf_Get_Cmd`
 * (ral-config-service.md). Solicits `RAL_Conf_Get_CmdEndEvt`
 * (synchronous terminal: SUCCESS with the value; NOT_ALLOWED while
 * the RAL is ACTIVE, or for an unsupported attribute).
 *
 * @param ral       RAL instance.
 * @param attribute Attribute to read.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_conf_get(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute);

/* ------------------------------------------------------------------ */
/* Buffer Manager commands (ral-buffer-manager-service.md)            */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a PacketBuffer instance over a caller-provided octet
 *        region.
 *
 * @par Specification Binds `RAL_Buffer_Create_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Create_CommandEndEvent` (immediate, synchronous terminal)
 * carrying the created instance on SUCCESS. The refusals come in one
 * order: a TCPB request of an octet or more fails with
 * ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE, rule 1 at the TCPB
 * capacity 0 this GPPB-only implementation reports; then a buffer of
 * either type shorter than `bufferSpaceMargin` fails with the
 * RAL-specific ERROR_INVALID_PARAMETER; then a TCPB request still
 * standing fails with the TCPB status, and a `buffer_type` naming no
 * specialization or a NULL `buffer_data` with ERROR_INVALID_PARAMETER;
 * then metadata pool exhaustion reports the RAL-specific
 * ERROR_BUFFER_POOL_EXHAUSTED.
 *
 * @param ral         RAL instance.
 * @param buffer_type Requested specialization (GPPB or TCPB).
 * @param buffer_data Caller-provided octet region; must cover the
 *                    RSDU plus the bufferSpaceMargin this RAL serves
 *                    (the image's MIC included) and stay valid until
 *                    the buffer is deleted.
 * @param buffer_size Number of octets in buffer_data.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_buffer_create(struct rstx_ral *ral,
			   enum rstx_ral_buffer_type buffer_type,
			   uint8_t *buffer_data, uint16_t buffer_size);

/**
 * @brief Delete a PacketBuffer instance.
 *
 * @par Specification Binds `RAL_Buffer_Delete_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Delete_CommandEndEvent` (immediate, synchronous
 * terminal): ERROR_BUFFER_NOT_READY, the instance left as it was, for
 * the PacketBuffer an active `RAL_Rx_Schedule_Command` or
 * `RAL_Tx_Schedule_Command` uses; otherwise SUCCESS, the instance
 * deleted and its pool slot released before the event reports it; and
 * the RAL-specific ERROR_BUFFER_NOT_FOUND for an instance this RAL
 * does not own. The scheduling command is active until its end event
 * and its lifecycle is closed when that event is delivered, so the
 * buffer an operation used is deleted from inside the operation's
 * terminal event. After completion, buffer_data content is no longer
 * guaranteed valid - and where a cipher backend is bound the RAL has
 * WRITTEN it: every octet is set to zero at the release, because a
 * reception may have left recovered plaintext there. An image with no
 * cipher leaves the caller's octets as they were.
 *
 * @param ral           RAL instance.
 * @param packet_buffer Instance to delete, as returned in
 *                      `RAL_Buffer_Create_CommandEndEvent`.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_buffer_delete(struct rstx_ral *ral,
			   struct rstx_ral_packet_buffer *packet_buffer);

/**
 * @brief Ensure the octet range [from, to) is readable, addressed
 *        absolutely or within a region.
 *
 * @par Specification Binds `RAL_Buffer_Ensure_Available_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Ensure_Available_CommandEndEvent` (immediate, synchronous
 * terminal). The command's numbered conditions are taken in their order,
 * the first that applies deciding: ERROR_REGION_NOT_CONFIGURED while no
 * partition is declared, whatever the addressing mode;
 * ERROR_INVALID_BUFFER_RANGE if to < from or to exceeds the bound -
 * `rsdu_length` under absolute addressing, the
 * named region's size otherwise, among the regions the declared
 * partition fixes, ending at the lower of the declared `rsdu_length` and
 * the field's - the declared one alone while a reception into the buffer
 * is active - and a range ending past the octets `buffer_data`
 * holds from the `rsdu` reference on;
 * ERROR_DATA_NOT_READY for a range an accepted operation owns, a prefix a
 * reception has reported early excepted. This RAL adds
 * ERROR_INVALID_PARAMETER for a region value that names no region, judged
 * after the partition and before the range, and the RAL-specific
 * ERROR_BUFFER_NOT_FOUND for a stale instance. Otherwise the RAL makes
 * the range available and answers SUCCESS: for a GPPB the command
 * validates and succeeds as a no-op, as the spec prescribes; data is
 * already authoritative in RAM. No range is refused for what a reception
 * has or has not verified, a range of a protected region included: a
 * reception that succeeded has deciphered its encrypted region, a range a
 * data event released is plain at that event, and a reception that did
 * not succeed left no octet it decrypted in the buffer.
 *
 * An absolute offset is an offset into the RSDU, 0 being its first
 * octet, and a region offset is measured from where the partition puts
 * the region, since the partition is of the RSDU.
 *
 * @param ral           RAL instance.
 * @param packet_buffer Referenced PacketBuffer instance.
 * @param addressing_mode        Addressing mode: ABSOLUTE, or the region the
 *                      offsets are relative to.
 * @param from          Start offset (inclusive).
 * @param to            End offset (exclusive).
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_buffer_ensure_available(struct rstx_ral *ral,
				     struct rstx_ral_packet_buffer *packet_buffer,
				     enum rstx_ral_buffer_region addressing_mode,
				     uint16_t from, uint16_t to);

/**
 * @brief Report that an octet range was modified, addressed absolutely
 *        or within a region.
 *
 * @par Specification Binds `RAL_Buffer_Mark_Touched_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Mark_Touched_CommandEndEvent` (immediate, synchronous
 * terminal). The command's numbered conditions are taken in their order,
 * the first that applies deciding: ERROR_REGION_NOT_CONFIGURED while no
 * partition is declared, whatever the addressing mode;
 * ERROR_INVALID_BUFFER_RANGE if to < from or from or to lies past the
 * bound - `rsdu_length` under absolute addressing, the named
 * region's size otherwise, among the regions the
 * declared partition fixes, ending at the lower of the declared
 * `rsdu_length` and the field's - the declared one alone while a
 * reception into the buffer is active - and a range ending past
 * the octets `buffer_data` holds from the `rsdu` reference on;
 * ERROR_DATA_NOT_READY for a range any octet of which an accepted
 * operation owns, a prefix a reception has reported early included. This
 * RAL adds ERROR_INVALID_PARAMETER for a region value that names no
 * region, judged after the partition and before the range, and the
 * RAL-specific ERROR_BUFFER_NOT_FOUND for a stale instance. Otherwise
 * SUCCESS: for a GPPB no write-back is required; the touched bookkeeping
 * feeding `RAL_Tx_Schedule_Command`'s reuse rule is trivial because GPPB
 * data is authoritative in place.
 *
 * Naming a region is how a client states what protection the octets
 * require. A range past the named region's size is refused rather than
 * truncated, which is what keeps an octet's protection the one the
 * client asked for. An absolute offset is an offset into the RSDU.
 *
 * @param ral           RAL instance.
 * @param packet_buffer Referenced PacketBuffer instance.
 * @param addressing_mode        Addressing mode: ABSOLUTE, or the region the
 *                      offsets are relative to.
 * @param from          Start offset (inclusive).
 * @param to            End offset (exclusive).
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_buffer_mark_touched(struct rstx_ral *ral,
				 struct rstx_ral_packet_buffer *packet_buffer,
				 enum rstx_ral_buffer_region addressing_mode,
				 uint16_t from, uint16_t to);

/**
 * @brief Declare the three-region partition of a PacketBuffer's RSDU.
 *
 * @par Specification Binds `RAL_Buffer_Configure_Regions_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Configure_Regions_CommandEndEvent` (immediate, synchronous
 * terminal). The refusals are taken in the order the command's
 * description states them, the first that applies deciding:
 * ERROR_BUFFER_NOT_READY while an accepted operation owns any octet of
 * the buffer; ERROR_INVALID_BUFFER_RANGE for a rsdu_length past
 * buffer_size less bufferSpaceMargin, the four numbered conditions
 * of the snapshot; then ERROR_UNSUPPORTED_PARTITION for a partition
 * this RAL does not support. This RAL adds the RAL-specific
 * ERROR_BUFFER_NOT_FOUND for a stale instance, answered first. Otherwise
 * SUCCESS.
 *
 * `region_unsecured_size` and `region_authenticated_size` fix the first
 * two boundaries and `rsdu_length` fixes the end of the third region,
 * so any region may be zero-length. What this RAL supports depends on whether the image
 * binds a cipher.
 *
 * With no cipher compiled in, the only partitions supported are the
 * ones whose authenticated and encrypted regions are empty: accepting
 * a request for protection would mean transmitting unprotected octets
 * a client asked to be protected. Whether a key is installed does not
 * change which partitions are supported.
 *
 * With a cipher, every partition is supported on every PHY - an
 * authenticated region of any width, beside a plain region or alone,
 * and an encrypted region of any width - whatever the key state. A
 * partition whose authenticated or encrypted region is non-empty is
 * a protected one: the operations over it are sealed and verified,
 * and the scheduling commands require the key for them. The
 * partition whose two protected regions are empty is an unsecured
 * buffer on every RAL: nothing seals or verifies it and its frame
 * carries no MIC.
 *
 * A refused request leaves any partition already in effect untouched. An
 * accepted one issued for the buffer of an accepted transmission that
 * has committed nothing yet, and so owns no octet of it, sets the
 * buffer's fields and applies to the operations scheduled after it: the
 * transmission is protected, translated and aired according to the
 * partition declared before it was issued. One at another `rsdu_length`
 * changes the field while the transmission is ACTIVE, which the
 * specification leaves unspecified; the transmission commits and airs
 * the length it was accepted with all the same.
 *
 * @param ral           RAL instance.
 * @param packet_buffer Referenced PacketBuffer instance.
 * @param region_unsecured_size   Octets of the first region, `BUFFER_REGION_UNSECURED`.
 * @param region_authenticated_size   Octets of the second region, `BUFFER_REGION_AUTHENTICATED`.
 * @param rsdu_length      Total RSDU length (`rsdu_length`) the
 *                      partition is declared against; the third region
 *                      runs from the end of `BUFFER_REGION_AUTHENTICATED`
 *                      to `rsdu_length`.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_buffer_configure_regions(struct rstx_ral *ral,
				      struct rstx_ral_packet_buffer *packet_buffer,
				      uint16_t region_unsecured_size, uint16_t region_authenticated_size,
				      uint16_t rsdu_length);

/**
 * @brief Query the octet capacity currently allocatable to TCPBs.
 *
 * @par Specification
 * Binds `RAL_Buffer_Get_TCPB_Available_Capacity_Command`
 * (ral-buffer-manager-service.md). Solicits
 * `RAL_Buffer_Get_TCPB_Available_Capacity_CommandEndEvent`
 * (immediate, synchronous terminal) with status SUCCESS and the
 * capacity value; the capacity is always 0 because TCPBs are
 * unsupported.
 *
 * @param ral RAL instance.
 *
 * @return 0 (the terminal status is always SUCCESS; the capacity is
 *         carried by the event).
 */
int rstx_ral_buffer_get_tcpb_available_capacity(struct rstx_ral *ral);

/* ------------------------------------------------------------------ */
/* RAL Security Service commands (ral-security-service.md)             */
/* ------------------------------------------------------------------ */

/**
 * @brief Install the network key.
 *
 * @par Specification Binds `RAL_Crypto_ConfigureKey_Command`
 * (ral-security-service.md). Solicits
 * `RAL_Crypto_ConfigureKey_CommandEndEvent` (immediate, synchronous
 * terminal), whose status is decided in the order the command's
 * paragraphs give:
 * - ERROR_UNSUPPORTED on a RAL that has no cipher, whatever its
 *   state;
 * - ERROR_NOT_ALLOWED while the RAL is ACTIVE, the installed
 *   key kept as it is;
 * - ERROR_UNSUPPORTED_KEY_LENGTH for a key of any length but
 *   RSTX_RAL_CRYPTO_KEY_LEN, the installed key kept as it is: this RAL
 *   supports AES-128 and not AES-256;
 * - ERROR_KEY_INSTALL_FAILED where the key cannot be installed, which
 *   withdraws any key installed before;
 * - SUCCESS otherwise, the key installed and the RAL keeping its own copy
 *   of it, so the caller may reuse or clear its storage as soon as the
 *   command returns.
 *
 * The new key replaces any installed before, and every copy of the key
 * it replaces or withdraws is set to zero before the end event is
 * emitted, and so is every copy the backend took of a key that could not
 * be installed. A key cannot be installed where the cipher fails the
 * self-test the install runs under it: the construction against a
 * published vector, and a frame sealed and opened under the new key.
 *
 * A key installed or removed changes no partition the RAL supports:
 * what it changes is whether a scheduling command over a protected
 * partition is accepted.
 *
 * @param ral     RAL instance.
 * @param key     The key octets; copied, not retained. A NULL `key` is a
 *                key that cannot be installed: the command ends
 *                ERROR_KEY_INSTALL_FAILED and withdraws any key
 *                installed before.
 * @param key_len Octets of `key`: the binding of the `key` octet
 *                string's length.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_crypto_configure_key(struct rstx_ral *ral, const uint8_t *key,
				  uint8_t key_len);

/**
 * @brief Remove the network key.
 *
 * @par Specification Binds `RAL_Crypto_RemoveKey_Command`
 * (ral-security-service.md). Solicits
 * `RAL_Crypto_RemoveKey_CommandEndEvent` (immediate, synchronous
 * terminal): ERROR_UNSUPPORTED on a RAL that has no cipher, whatever its
 * state; ERROR_NOT_ALLOWED while the RAL is ACTIVE, the
 * installed key kept as it is; and SUCCESS otherwise, with no key
 * installed afterwards whether or not one was. The two refusals are
 * decided by the cipher and the state and not by the key, so a removal
 * refused with no key installed ends with the refusal's status. Every
 * copy of the removed key is set to zero before the end event is
 * emitted. Without a key, every scheduling command whose partition is
 * protected is rejected at intake until a key is installed again.
 *
 * @param ral RAL instance.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_crypto_remove_key(struct rstx_ral *ral);

/**
 * @brief Draw an IV seed from the platform's random source.
 *
 * @par Specification Binds `RAL_Crypto_Iv_Seed_Command`
 * (ral-security-service.md). Solicits
 * `RAL_Crypto_Iv_Seed_CommandEndEvent` (immediate, synchronous
 * terminal): ERROR_UNSUPPORTED on a RAL that has no cipher, whatever its
 * state; ERROR_CSPRNG_UNAVAILABLE where the source is unavailable or
 * fails, no fixed or zero value returned instead; and SUCCESS otherwise,
 * with the drawn four octets in `iv`. A source that works is drawn from
 * within the command, which waits for the octets its generator is still
 * producing, at most the port's draw bound, past which the source fails,
 * so the end event comes before the command returns. The source is the
 * platform's cryptographically secure random number generator.
 *
 * The command itself has no parameters: `iv_out` and `iv_len` are where
 * this binding delivers the event's `iv`, so a refused draw, whose
 * event carries no `iv`, writes no octet of them. A destination that is
 * NULL or not RSTX_RAL_CRYPTO_IV_LEN octets is one no seed can be
 * delivered to, and is answered as a source that could not serve the
 * draw.
 *
 * Every bit of the drawn material reaches the destination: this RAL
 * masks or fixes no bit of it for any engine's nonce layout.
 *
 * @param ral    RAL instance.
 * @param iv_out Destination for RSTX_RAL_CRYPTO_IV_LEN octets, written
 *               only when the terminal status is SUCCESS.
 * @param iv_len Octets of iv_out; must be RSTX_RAL_CRYPTO_IV_LEN.
 *
 * @return 0 if the synchronously emitted terminal status was SUCCESS,
 *         negative otherwise.
 */
int rstx_ral_crypto_iv_seed(struct rstx_ral *ral, uint8_t *iv_out,
			    uint8_t iv_len);

/**
 * @brief Declare the nonce referenced by the active scheduling command
 *        as committed.
 *
 * @par Specification Binds `RAL_Nonce_Commit_Command`
 * (ral-execution-service.md), which has no parameters. Solicits
 * `RAL_Nonce_Commit_CommandEndEvent` (immediate, synchronous terminal):
 * ERROR_NOT_ALLOWED where neither `RAL_Tx_Schedule_Command` nor
 * `RAL_Rx_Schedule_Command` is active, ERROR_NONCE_ALREADY_COMMITTED
 * where the active command's nonce is already committed, implicitly or
 * by an earlier call, and SUCCESS in every other case: the command fails
 * for no other reason.
 *
 * On SUCCESS the nonce stays committed until the active command's end
 * event, and nothing of it outlives that command. A transmission's
 * `nonce` is read here and not before, and the RAL runs the
 * transmission's cipher here over everything committed before it, taking
 * the integrity code where the frame content is committed in full; a
 * cipher that could not run ends the transmission
 * ERROR_ENCRYPTION_FAILED once this command's end event, which reports
 * SUCCESS, has been delivered, and one that composed the whole frame
 * returns the transmission's `buffer_data` with
 * RAL_Tx_Buffer_Released_CommandEvent once it has been delivered. A
 * reception's `nonce` is read here too, and a reception whose frame has
 * arrived and is awaiting this commit is checked and decrypted here:
 * this command's end event is emitted first and the reception's after
 * it.
 *
 * @param ral RAL instance.
 * @return 0 on SUCCESS, negative status otherwise.
 */
int rstx_ral_nonce_commit(struct rstx_ral *ral);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_RAL_H_ */
