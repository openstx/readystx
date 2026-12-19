/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core layer internals shared by the core_*.c sources
 */

#ifndef READYSTX_SRC_CORE_PRIVATE_H_
#define READYSTX_SRC_CORE_PRIVATE_H_

#include <errno.h>

#include <readystx/core.h>
#include <readystx/core_types.h>
#include <readystx/ral_port.h>

/* Fallbacks keep the sources buildable outside a Kconfig build. */
#ifndef CONFIG_READYSTX_CORE_RX_GUARD_TICKS
/** The build-time default of `coreRxGuard`, in radio ticks. */
#define CONFIG_READYSTX_CORE_RX_GUARD_TICKS 800
#endif

/*
 * Core header wire format. The layout is the drawn Frame format
 * section's (core-overview.md), in the order its figure draws; that
 * order, the octet order and the significance of a multi-bit FC value,
 * which the section's sentences leave open, are ReadySTX's own rule,
 * stated over the fields this Core writes - the figure's order,
 * little-endian, low FC bits in the first octet on air, a multi-bit FC
 * value's least significant bit at its lowest bit number:
 *
 *   FC       2      Frame Control, always present
 *   Dst PAN  0/2    present iff Dest Addr Mode is not NONE
 *   Dst Addr 0/2/8  width from Dest Addr Mode
 *   Src PAN  0/2    present iff PAN ID Compression is set, which is
 *                   set iff both addressing modes are not NONE and the
 *                   two PANs are the same
 *   Src Addr 0/2/8  width from Src Addr Mode
 *   TFC      0/4    present iff TFC Present
 *   TUC      0/3    present iff TUC Present
 *   Aux Sec  0/4    present iff Aux Sec Present, which Core sets on a
 *                   protected frame whose `aux_sec_present` asks for
 *                   it: the IV seed used for the frame
 *   payload         immediately after the header
 *
 * `Security Enabled` says whether the frame is protected, and Core sets
 * it exactly while `coreSecurityEnabled` is TRUE. The MIC of a
 * protected frame and the FCS the diagram draws after the payload are
 * not Core's to write: the RAL airs the first and computes the second.
 */
/** Frame Control bit fields. The BITs the parser masks with are named
 * apart from RSTX_CORE_HDR_FC_TFC_TUC (readystx/core.h) because they
 * are different things: these are fields inside the FC, that is the
 * whole FC an unaddressed header carrying both time fields carries.
 * Core WRITES the field and TESTS the bits. */
#define RSTX_CORE_HDR_FC_TYPE_MASK 0x0007u ///< The Frame Type field.
#define RSTX_CORE_HDR_FC_TYPE_OPENSTX 0x0001u /**< The Frame Type of a Core frame. */
#define RSTX_CORE_HDR_FC_BIT_SECURITY 0x0008u /**< Security Enabled. */
#define RSTX_CORE_HDR_FC_BIT_TFC 0x0010u /**< TFC Present. */
#define RSTX_CORE_HDR_FC_BIT_TUC 0x0020u /**< TUC Present. */
#define RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION 0x0040u /**< PAN ID Compression. */
#define RSTX_CORE_HDR_FC_BIT_AUX_SEC 0x0080u /**< Aux Sec Present. */
/** Bits 8 and 9 are reserved by the drafted format and carry no meaning
 * yet, so a frame setting one was built by something this Core does
 * not implement - the same argument the Frame Version field makes,
 * one field over. */
#define RSTX_CORE_HDR_FC_RESERVED_MASK 0x0300u
#define RSTX_CORE_HDR_FC_DST_MODE_SHIFT 10 /**< Where Dest Addr Mode starts. */
#define RSTX_CORE_HDR_FC_SRC_MODE_SHIFT 12 /**< Where Src Addr Mode starts. */
#define RSTX_CORE_HDR_FC_MODE_MASK 0x0003u /**< The width of an addressing mode field. */
/** The one value of the two-bit addressing mode field that names no
 * address width. */
#define RSTX_CORE_HDR_FC_MODE_RESERVED 0x0001u
#define RSTX_CORE_HDR_FC_VERSION_MASK 0xc000u /**< The Frame Version field. */
/* RSTX_CORE_HDR_SIZE_MIN and RSTX_CORE_HDR_SIZE_TFC_TUC, the offsets
 * and widths of both time fields and of `Aux Sec`, and the FC an
 * unaddressed header carrying them carries are public
 * (readystx/core.h): a reception's nonce is read out of the header in
 * them, and a client reading a payload behind a header reads them
 * too. */

/** CorePacket.flags: slot is allocated to the upper layer. */
#define RSTX_CORE_PACKET_F_LIVE 0x01

/** The clock whose period a TU corresponds to in most cases
 * (core-overview.md, Time unit), from which `coreTuSize` takes its
 * value until written. */
#define RSTX_CORE_TU_REFERENCE_HZ 32768u

/** Width in octets of a PAN identifier on air, `Dst PAN` and `Src PAN`. */
#define RSTX_CORE_HDR_PAN_ID_LEN 2

/** Width in octets of an EXTENDED address on air. */
#define RSTX_CORE_HDR_EXT_ADDR_LEN 8

/** The largest value `coreShortAddress` and `corePanId` take: what the
 * two octets they are carried in on air hold. */
#define RSTX_CORE_ATTR_TWO_OCTET_MAX 0xffffu

/** The largest value `coreTuSize` and `coreTxOffset` take: what the
 * 32-bit field Core holds each of them in carries. */
#define RSTX_CORE_ATTR_FIELD32_MAX 0xffffffffu

/** The three values of `coreMicSize`, smallest first. */
#define RSTX_CORE_MIC_SIZE_SMALL 4u
/** The middle value of `coreMicSize`. */
#define RSTX_CORE_MIC_SIZE_MIDDLE 8u
/** The largest value of `coreMicSize`. */
#define RSTX_CORE_MIC_SIZE_LARGE 16u

/** The length in octets of an AES-128 `coreSecurityKey`. */
#define RSTX_CORE_KEY_LEN_AES128 16u
/** The length in octets of an AES-256 `coreSecurityKey`. */
#define RSTX_CORE_KEY_LEN_AES256 32u

/** The shift that takes the radio counter's span to the widest
 * `coreRxGuard`, a quarter of the counter. */
#define RSTX_CORE_RX_GUARD_MAX_SHIFT 2u

/** The width in bits of the carrier a radio instant is held in, which
 * the widest radio counter fills. */
#define RSTX_CORE_INSTANT_BITS 64u

/** The system ticks within which, at the nominal ratio, the difference
 * of two grid instants' system-time expressions - or of one and now -
 * lies of their radio difference: the period of the radio counter Core
 * orders them in is named by it, so the counter's half period must
 * reach them. */
#define RSTX_CORE_GRID_BAND_SYS_TICKS 2u

/** The devices whose clocks' deviation the drift bound covers, the
 * sender's and the receiver's, each characterised by the port's figure. */
#define RSTX_CORE_ACCURACY_DEVICES 2ull

/** One, in the parts per billion an accuracy is held in. */
#define RSTX_CORE_PPB_ONE 1000000000ull

/**
 * @brief Deliver one Core event to the registered callback.
 *
 * core_exec.c
 *
 * @param core The Core instance.
 * @param event The event, read for the duration of the call.
 */
void rstx_core_emit(struct rstx_core *core,
		    const struct rstx_core_event *event);
/**
 * @brief Read the radio's current instant through the RAL.
 *
 * @param core The Core instance.
 * @param now Set to the instant read.
 * @return 0, or -EIO where the RAL refused the reading.
 */
int rstx_core_radio_now(struct rstx_core *core, rstx_ral_instant_t *now);
/* core_exec.c: the (system, radio) pair read together with interrupts
 * locked, its radio reading taken inside the system tick it is paired
 * with - system time read on both sides of it and the pair kept only
 * where both are that tick, up to RSTX_CORE_PAIR_ATTEMPTS attempts -
 * bounding the pairing error to the system tick. -EIO where the RAL
 * refused the reading, -EAGAIN where no attempt's two system readings
 * agreed. */
#define RSTX_CORE_PAIR_ATTEMPTS 3u /**< Attempts at a pair inside one system tick. */
/* core_exec.c: where the binding declares no exact ratio, how many
 * system time reads an attempt at a pair makes waiting for the tick to
 * turn before it reads radio time, so the reading is taken at the start
 * of the tick it is paired with rather than anywhere inside it. Many
 * more than a tick holds on the parts this tree binds; a system clock
 * that does not turn within them - the simulator's, which no read
 * advances - is read as the attempt finds it. */
#define RSTX_CORE_PAIR_EDGE_POLLS 256u /**< System time reads an attempt makes waiting for its tick to turn. */
/**
 * @brief Read the (system, radio) pair inside one system tick.
 *
 * @param core The Core instance.
 * @param sys_now Set to the system instant of the pair.
 * @param radio_now Set to the radio instant of the pair.
 * @return 0, -EIO where the RAL refused the reading, or -EAGAIN where no
 *         attempt's two system readings agreed.
 */
int rstx_core_time_pair(struct rstx_core *core,
			rstx_system_instant_t *sys_now,
			rstx_ral_instant_t *radio_now);
/**
 * @brief Bring a RAL in SLEEP back before Core needs it.
 *
 * core_exec.c: bring a RAL in SLEEP back before Core needs it: 0 when
 * the RAL is outside SLEEP on return, -EIO when it refused the wake.
 *
 * @param core The Core instance.
 * @return 0 when the RAL is outside SLEEP on return, -EIO when it refused the
 *         wake.
 */
int rstx_core_ral_awake(struct rstx_core *core);
/**
 * @brief Whether the RAL is in SLEEP, asked without changing its state.
 *
 * @param core The Core instance.
 * @return True where the RAL reports SLEEP; false where it reports another
 *         state or the query fails.
 */
bool rstx_core_ral_asleep(struct rstx_core *core);
/**
 * @brief Record a pairing made at a correspondence pair.
 *
 * core_exec.c: TREF is paired with radio time at the pair (sys_now,
 * radio_now), which the caller read while the RAL was not in SLEEP and
 * from which it placed TREF.
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 */
void rstx_core_pairing_record(struct rstx_core *core,
			      rstx_system_instant_t sys_now,
			      rstx_ral_instant_t radio_now);
/**
 * @brief Pair TREF with radio time where it is not paired.
 *
 * core_exec.c: where TREF is not paired since the RAL last left SLEEP,
 * capture the radio time that corresponds to TREF from the system time
 * elapsed since TREF, and move every radio instant Core derived from
 * TREF to the new pairing.
 *
 * @param core The Core instance.
 * @return 0 where TREF is paired on return, nonzero where Core could not
 *         read a pair, as in SLEEP, where the RAL refuses the read and
 *         nothing is paired.
 */
int rstx_core_tref_pair(struct rstx_core *core);
/**
 * @brief Capture TREF's radio time from a pair read now, and move by it.
 *
 * core_exec.c: the capture `rstx_core_tref_pair` makes after a wake, and
 * the one a Set makes where no pairing holds, from a pair the caller
 * read: TREF's radio time is the value to which the pair Core holds
 * extrapolates TREF's system time, and every radio instant Core derived from TREF moves
 * by what TREF's radio time moved - the interval end of a slot the RAL
 * ran included - while a slot whose operation is submitted keeps its
 * own. Records no pairing; the caller does.
 *
 * @param core The Core instance, holding a TREF.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 * @return What TREF's radio time moved by, modulo the counter's period.
 */
uint64_t rstx_core_tref_correct(struct rstx_core *core,
				rstx_system_instant_t sys_now,
				rstx_ral_instant_t radio_now);
/**
 * @brief Find the retained expired entry of a handle.
 *
 * @param core The Core instance.
 * @param handle The handle looked for.
 * @return The entry, or NULL where none is retained.
 */
struct rstx_core_expired *rstx_core_expired_find(struct rstx_core *core,
						 rstx_core_handle_t handle);
/**
 * @brief Whether the schedule holds a future slot.
 *
 * The schedule holds a future slot: an action whose command's lifecycle
 * is open, or a skip whose interval Core cannot establish to have
 * ended.
 *
 * @param core The Core instance.
 * @return True where an action's lifecycle is open or a skip's interval may not
 *         have ended.
 */
bool rstx_core_schedule_has_future_slot(struct rstx_core *core);

/**
 * @brief Re-evaluate the sleep window the first action holds.
 *
 * Re-evaluate the sleep window the first action holds at the end of a
 * command: re-arm a window that has not begun for its start as a moved
 * grid leaves it, and hold a slept one to its moved W or, where the move
 * puts its start ahead again, wake it and sleep it from there.
 *
 * @param core The Core instance.
 */
void rstx_core_sleep_resume(struct rstx_core *core);

/**
 * @brief The action lead, in radio ticks.
 *
 * core_exec.c: the interval Core needs between an
 * action's conclusion and the expected PTA of the action after it to
 * issue that action's RAL command, as the discovery tail and the late
 * drift share reserve it.
 *
 * @param core The Core instance.
 * @return The interval in radio ticks.
 */
uint64_t rstx_core_action_lead(const struct rstx_core *core);

/**
 * @brief The widest `coreRxGuard` the bound port's counter admits.
 *
 * core_conf.c: the widest `coreRxGuard` the bound port's counter
 * admits, which is what a Set is bounded by and what the build-time
 * default is clamped to at init.
 *
 * @param core The Core instance.
 * @return The widest guard in radio ticks.
 */
uint64_t rstx_core_rx_guard_max(const struct rstx_core *core);
/**
 * @brief Re-anchor the queued slot targets after a TREF change.
 *
 * Re-anchor queued (not yet submitted) slot targets after a TREF
 * change of delta_radio masked radio ticks: a move of the grid where
 * `grid_move`, a correction of the radio counter alone otherwise.
 *
 * @param core The Core instance.
 * @param delta_radio The change in masked radio ticks.
 * @param delta_sys The change in system ticks.
 * @param grid_move Whether the grid moves, rather than the radio counter alone.
 */
void rstx_core_retarget_queued(struct rstx_core *core, uint64_t delta_radio,
			       int64_t delta_sys, bool grid_move);
/**
 * @brief Whether the most recently scheduled timeframe is active.
 *
 * core_exec.c: the most recently scheduled timeframe is active until it
 * is fully allocated and its end has passed, compared as a skip's end
 * is, and one that was not active when a Set or a synchronization
 * succeeded stays so.
 *
 * @param core The Core instance.
 * @return True until it is fully allocated and its end has passed.
 */
bool rstx_core_timeframe_active(struct rstx_core *core);

/**
 * @brief Leave where it ran what has run to completion, before a new
 *        TREF moves the grid.
 *
 * core_exec.c: a timeframe no longer active is marked ended, the latest
 * skip's end is forgotten once it has passed, and the entries that have
 * run to completion, a timeframe start before the current one among
 * them, keep their ends, so the move shifts none of them.
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair the command read.
 * @param radio_now The radio instant of that pair.
 * @param measured Whether that pair was read now.
 */
void rstx_core_grid_settle(struct rstx_core *core,
			   rstx_system_instant_t sys_now,
			   rstx_ral_instant_t radio_now, bool measured);

/* Read the RAL's calibration-dependent quantities again; documented at
 * its definition in core_exec.c. */
void rstx_core_calibration_refresh(struct rstx_core *core);

/**
 * @brief Drop the radio time an intake read for its grid instants.
 *
 * The next question about a grid instant reads radio time again: called
 * at the start of each intake that asks one, where the RAL enters SLEEP
 * and where TREF is paired again.
 *
 * @param core The Core instance.
 */
static inline void rstx_core_grid_now_drop(struct rstx_core *core)
{
	core->grid_now_taken = false;
}
/**
 * @brief TREF, the start of the current timeframe, in both clocks.
 *
 * core_exec.c: TREF, the start of the current timeframe, in both clocks,
 * and the start marker it is read from, NULL where none is scheduled.
 *
 * @param core The Core instance.
 * @param radio Set to TREF in radio time.
 * @param sys Set to TREF in system time.
 * @return The start marker TREF is read from, or NULL where none is scheduled.
 */
struct rstx_core_entry *rstx_core_tref_current(struct rstx_core *core,
					       rstx_ral_instant_t *radio,
					       rstx_system_instant_t *sys);

/**
 * @brief Declare the partition of a frame about to be transmitted.
 *
 * core_packet.c: declare the partition of the frame about to be
 * transmitted from this buffer, `rsdu_length` being `H + data_len`
 * and `hdr` its header's `H`.
 *
 * @param core The Core instance.
 * @param pb The buffer transmitted from.
 * @param rsdu_length `H + data_len`.
 * @param hdr `H`, the octets of the frame's header.
 * @param secured Set to whether the partition is protected.
 * @return True where the RAL accepted the declaration.
 */
bool rstx_core_regions_declare_tx(struct rstx_core *core,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t rsdu_length, uint16_t hdr,
				  bool *secured);

/**
 * @brief The RSDU a CorePacket created with `max_data_len` holds.
 *
 * core_packet.c: the RSDU a CorePacket created with `max_data_len` holds
 * behind bufferSpaceMargin, `L + max_data_len` - its buffer_data less
 * the margin.
 *
 * @param max_data_len The CorePacket's `max_data_len`.
 * @return `L + max_data_len`.
 */
uint32_t rstx_core_packet_room(uint16_t max_data_len);

/**
 * @brief What a PacketBuffer holds behind bufferSpaceMargin.
 *
 * core_packet.c: what a PacketBuffer holds behind bufferSpaceMargin, the
 * longest RSDU the Buffer Manager's fit admits for it.
 *
 * @param core The Core instance.
 * @param pb The PacketBuffer.
 * @return The longest RSDU the Buffer Manager's fit admits for it.
 */
uint32_t rstx_core_buffer_room(const struct rstx_core *core,
			       const struct rstx_ral_packet_buffer *pb);

/**
 * @brief The longest RSDU a PacketBuffer accepts on air.
 *
 * core_packet.c: the longest RSDU a PacketBuffer accepts on air, given
 * the room it holds behind bufferSpaceMargin: that room, and where the
 * frame is protected no more than rsduMaxLength less the MIC the
 * frame carries behind the RSDU - what the largest frame a CorePacket
 * accepts is reckoned from.
 *
 * @param core The Core instance.
 * @param room The room the buffer holds behind bufferSpaceMargin.
 * @return The longest RSDU in octets.
 */
uint16_t rstx_core_rx_rsdu_bound(const struct rstx_core *core, uint32_t room);

/**
 * @brief Declare the partition of a reception into a CorePacket.
 *
 * core_packet.c: declare the partition of a reception into `packet`
 * before its RAL_Rx_Schedule_Command: unsecured at the buffer behind
 * bufferSpaceMargin, or protected with the `hdr`-octet header its
 * frame_control describes authenticated and
 * `rsdu_length = H + max_data_len`.
 *
 * @param core The Core instance.
 * @param packet The CorePacket received into.
 * @param hdr `H`, the octets of the header its frame_control describes.
 * @param secured Set to whether the partition is protected.
 * @param rsdu_length Set to the `rsdu_length` declared.
 * @return True where the RAL accepted the declaration.
 */
bool rstx_core_regions_declare_rx(struct rstx_core *core,
				  const struct rstx_core_packet *packet,
				  uint16_t hdr, bool *secured,
				  uint16_t *rsdu_length);

/**
 * @brief Build Core's thirteen-octet nonce.
 *
 * core_packet.c: Core's thirteen-octet nonce from the four values it is
 * built from - the IV seed, the short source address, the TFC and the
 * TUC - which a transmission takes from the values its frame was
 * accepted with and supplies as its `nonce`, and a reception from the
 * values the receive procedure names, at the data event of its header.
 *
 * @param seed The IV seed.
 * @param src The short source address.
 * @param tfc The TFC.
 * @param tuc The TUC.
 * @param nonce Set to the nonce.
 */
void rstx_core_nonce_build(const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN],
			   uint16_t src, uint32_t tfc, uint32_t tuc,
			   uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN]);

/**
 * @brief Draw a new IV seed through the RAL.
 *
 * core_exec.c: draw a new IV seed through `RAL_Crypto_Iv_Seed_Command`
 * and hold it as Core's own, a seed no frame has used yet; false where
 * the RAL drew none, which leaves Core holding no seed.
 *
 * @param core The Core instance.
 * @return False where the RAL drew none, which leaves Core holding no seed.
 */
bool rstx_core_seed_draw(struct rstx_core *core);

/**
 * @brief Whether a CorePacket is bound to an open TX or RX action.
 *
 * core_packet.c: a CorePacket bound to an open TX/RX action is in use.
 *
 * @param core The Core instance.
 * @param packet The CorePacket.
 * @return True while it is in use.
 */
bool rstx_core_packet_in_use(struct rstx_core *core,
			     const struct rstx_core_packet *packet);

/**
 * @brief Whether a pointer is one of this instance's CorePacket pool slots.
 *
 * core_packet.c: `packet` is one of this instance's pool slots, whether
 * or not a CorePacket is live in it. Together with the slot's live flag
 * it is what identifies a valid CorePacket, for a delete and for a
 * scheduling command alike.
 *
 * @param core The Core instance.
 * @param packet The pointer.
 * @return True where it names a pool slot, live or not.
 */
bool rstx_core_packet_of(const struct rstx_core *core,
			 const struct rstx_core_packet *packet);

/**
 * @brief Arm the capture slot for a RAL command's terminal event.
 *
 * Arm/collect the capture slot around a RAL command whose terminal
 * event is emitted synchronously. Core is the RAL event sink; the
 * sink stores the first matching event and consumes it.
 *
 * @param core The Core instance.
 * @param want The event the slot captures.
 */
static inline void rstx_core_cap_arm(struct rstx_core *core,
				     enum rstx_ral_event_id want)
{
	core->cap.want = want;
	core->cap.armed = true;
	core->cap.got = false;
}

/**
 * @brief Collect the event the capture slot holds.
 *
 * @param core The Core instance.
 * @param out Set to the captured event.
 * @return False where no matching event arrived.
 */
static inline bool rstx_core_cap_take(struct rstx_core *core,
				      struct rstx_ral_event *out)
{
	core->cap.armed = false;
	if (!core->cap.got) {
		return false;
	}
	core->cap.got = false;
	*out = core->cap.evt;
	return true;
}

/**
 * @brief The entry at a logical position of the upcoming schedule.
 *
 * Entry at logical position idx (0 = head) of the upcoming schedule,
 * the slot `up_order` names there. The one accessor of the schedule's
 * order.
 *
 * @param core The Core instance.
 * @param idx The position, 0 being the head, below `up_count`.
 * @return The entry.
 */
static inline struct rstx_core_entry *rstx_core_up_at(struct rstx_core *core,
						      uint8_t idx)
{
	return &core->upcoming[core->up_order[idx]];
}

/**
 * @brief Reduce a tick value to the RAL tick counter range.
 *
 * Reduce a 64-bit tick value to the RAL tick counter range.
 *
 * @param core The Core instance.
 * @param t The tick value.
 * @return @p t masked to the counter width.
 */
static inline rstx_ral_instant_t rstx_core_mask_radio(const struct rstx_core *core,
						      uint64_t t)
{
	return t & core->radio_mask;
}

/**
 * @brief Convert a signed tick count between clock domains, rounding to
 *        nearest.
 *
 * Convert a signed tick count between clock domains, rounding to
 * nearest. The magnitude is split at the divisor before it is scaled,
 * so no intermediate leaves 64 bits unless the result itself would:
 * the remainder's product is a remainder times a frequency, both below
 * 2^32, and the quotient's product is a part of the result, which is
 * tested against the widest value before it is formed. That holds for
 * every interval a 64-bit counter can express rather than for the half
 * window of a narrow one. The quotient term is exact, so the result
 * equals |ticks| * num / den rounded to nearest wherever that fits the
 * result, and a result that does not is held at the widest value
 * rather than wrapped.
 *
 * The result depends on the ratio num : den alone and not on its terms:
 * it is floor((|ticks| * num + floor(den / 2)) / den), and scaling both
 * terms by g adds to that numerator at most floor(g / 2), which is
 * below the gap of g to the next multiple of g * den; so a caller
 * passes the ratio in its lowest terms (`ratio_rad`, `ratio_sys`).
 * Where the magnitude fits 32 bits and both terms 16, every
 * intermediate of the same computation fits 32 bits but the quotient's
 * product, and it is formed so: the same value, without a 64-bit
 * division.
 *
 * @param ticks The tick count.
 * @param num The target frequency, or its side of the ratio.
 * @param den The source frequency, or its side of the ratio.
 * @return The converted count, held at the widest value where it does not fit.
 */
static inline int64_t rstx_core_scale_round(int64_t ticks, uint64_t num,
					    uint64_t den)
{
	uint64_t mag = (ticks < 0) ? -(uint64_t)ticks : (uint64_t)ticks;

	if ((mag >> 32) == 0u && (num >> 16) == 0u && /* bare: shift 32, shift 16 */
	    den != 0u && (den >> 16) == 0u) { /* bare: shift 16 */
		uint32_t m = (uint32_t)mag;
		uint32_t d = (uint32_t)den;
		uint32_t n = (uint32_t)num;
		uint64_t fit = (uint64_t)(m / d) * n +
			       ((m % d) * n + d / 2u) / d; /* bare: round 2u */

		return (ticks < 0) ? -(int64_t)fit : (int64_t)fit;
	}
	uint64_t whole = mag / den;
	uint64_t part = ((mag % den) * num + den / 2) / den; /* bare: round 2 */
	uint64_t scaled;

	if (num != 0u && whole > ((uint64_t)INT64_MAX - part) / num) {
		scaled = (uint64_t)INT64_MAX;
	} else {
		scaled = whole * num + part;
	}
	return (ticks < 0) ? -(int64_t)scaled : (int64_t)scaled;
}

/**
 * @brief Floor division for a signed numerator and a positive denominator.
 *
 * Floor division for signed numerator, positive denominator.
 *
 * @param num The numerator.
 * @param den The denominator.
 * @return The quotient rounded toward negative infinity.
 */
static inline int64_t rstx_core_floordiv(int64_t num, int64_t den)
{
	if (num >= 0) {
		return num / den;
	}
	return -((-num + den - 1) / den);
}

/**
 * @brief Half the radio counter wraparound period.
 *
 * Half the radio counter wraparound period: the interval within which
 * compute_diff answers exactly.
 *
 * @param core The Core instance.
 * @return The half period in radio ticks.
 */
static inline int64_t rstx_core_half_window(const struct rstx_core *core)
{
	if (core->radio_tick_width >= RSTX_CORE_INSTANT_BITS) {
		return INT64_MAX;
	}
	return (int64_t)1 << (core->radio_tick_width - 1);
}

/**
 * @brief One system tick in radio ticks.
 *
 * One system tick in radio ticks: the exact ratio where the port declares
 * one, else the frequency quotient rounded up, so an interval judged
 * against it errs toward the longer tick.
 *
 * @param core The Core instance.
 * @return The ticks, rounded up where the ratio is not exact.
 */
static inline uint64_t rstx_core_sys_tick_ticks(const struct rstx_core *core)
{
	if (core->rad_per_sys != 0) {
		return core->rad_per_sys;
	}
	return ((uint64_t)core->radio_freq_hz +
		core->port->system_time_freq_hz - 1u) /
	       core->port->system_time_freq_hz;
}

/**
 * @brief Convert a signed system-tick interval to radio ticks.
 *
 * Signed system-tick interval to radio ticks. Exact when the port
 * declares an integer radio-per-system-tick ratio; otherwise scaled
 * by the frequency quotient, rounded to nearest, a half away from zero.
 * A TREF extrapolated from a reading takes the later tick at a half
 * instead, through rstx_core_sys_to_rad_later().
 *
 * The product of the integer ratio is formed in the unsigned domain,
 * modulo 2^64: a distance from an instant left behind grows without
 * bound, a signed product past the 64-bit range is undefined in C, and
 * every caller that can be handed such a distance reduces the result
 * modulo the counter's period, where the wrapped product is the right
 * one. The quotient path saturates at the 64-bit range instead
 * (rstx_core_scale_round), so there a distance that far gives a defined
 * value and not that one.
 *
 * @param core The Core instance.
 * @param dsys The interval in system ticks.
 * @return The interval in radio ticks.
 */
static inline int64_t rstx_core_sys_to_rad(const struct rstx_core *core,
					   int64_t dsys)
{
	if (core->rad_per_sys != 0) {
		return (int64_t)((uint64_t)dsys * core->rad_per_sys);
	}
	return rstx_core_scale_round(dsys, core->ratio_rad, core->ratio_sys);
}

/**
 * @brief Convert the system-tick distance from a reading to TREF to
 * radio ticks, the later tick at a half.
 *
 * As rstx_core_sys_to_rad(), except that on the frequency quotient a
 * distance whose conversion lies exactly halfway between two radio
 * ticks takes the later one, whichever side of the reading TREF lies:
 * rstx_core_scale_round() rounds a half away from zero, which is the
 * later tick ahead of the reading and the earlier one behind it, so a
 * half behind it is moved one tick on. With an integer ratio the
 * conversion is exact and there is no half.
 *
 * @param core The Core instance.
 * @param dsys The distance from the reading's system time to TREF's, in
 *        system ticks.
 * @return The distance in radio ticks.
 */
static inline int64_t rstx_core_sys_to_rad_later(const struct rstx_core *core,
						 int64_t dsys)
{
	int64_t dradio = rstx_core_sys_to_rad(core, dsys);
	uint64_t mag;

	if (core->rad_per_sys == 0 && dsys < 0) {
		mag = -(uint64_t)dsys;
		if (2u * ((mag % core->ratio_sys) * core->ratio_rad % /* bare: round 2u */
			  core->ratio_sys) == core->ratio_sys) {
			dradio += 1;
		}
	}
	return dradio;
}

/**
 * @brief Convert the system time a capture spans to radio ticks, taking
 *        up the previous capture's rounding.
 *
 * Exact where the port declares an integer ratio. On the frequency
 * quotient the interval is scaled less the fraction of a radio tick
 * @p rem says TREF's radio time as stored lies before the instant the
 * previous capture's conversion gave, rounded to nearest, and @p rem
 * becomes what this rounding leaves: so the fractions the captures
 * round away do not sum, and TREF's radio time lies within half a
 * radio tick of the conversion of all the system time the captures
 * spanned. An interval that runs backwards is converted as
 * rstx_core_sys_to_rad() converts it and leaves no remainder.
 *
 * @param core The Core instance.
 * @param dsys The system time the capture spans, in system ticks.
 * @param rem The remainder, in units of 1/system_time_freq_hz of a
 *        radio tick, within half a radio tick; updated.
 * @return The interval in radio ticks.
 */
static inline int64_t rstx_core_capture_rad(const struct rstx_core *core,
					    int64_t dsys, int64_t *rem)
{
	uint64_t fr = core->radio_freq_hz;
	uint64_t fs = core->port->system_time_freq_hz;
	uint64_t whole, part, pq;
	int64_t t, frac;

	if (core->rad_per_sys != 0 || dsys < 0) {
		*rem = 0;
		return rstx_core_sys_to_rad(core, dsys);
	}
	whole = (uint64_t)dsys / fs;
	part = (uint64_t)dsys % fs * fr;
	pq = part / fs;
	t = (int64_t)(part % fs) - *rem;
	frac = rstx_core_floordiv(2 * t + (int64_t)fs, 2 * (int64_t)fs); /* bare: round 2 */
	if (whole > ((uint64_t)INT64_MAX - pq - 1u) / fr) {
		*rem = 0;
		return INT64_MAX;
	}
	*rem = frac * (int64_t)fs - t;
	return (int64_t)(whole * fr + pq) + frac;
}

/**
 * @brief Convert a system-tick age to radio ticks, saturating.
 *
 * Saturating conversion of a system-tick age to radio ticks. Shared:
 * the Tref_Sync compute_diff window guard and the receive window's
 * drift term measure the same kind of interval and must convert it
 * the same way.
 *
 * @param core The Core instance.
 * @param age_sys The age in system ticks.
 * @return The age in radio ticks, UINT64_MAX where it does not fit.
 */
static inline uint64_t rstx_core_age_radio(const struct rstx_core *core,
					   uint64_t age_sys)
{
	if (core->rad_per_sys != 0) {
		if (age_sys > UINT64_MAX / core->rad_per_sys) {
			return UINT64_MAX;
		}
		return age_sys * core->rad_per_sys;
	}
	/* The divisor is widened before the addend is applied: the
	 * frequency is a uint32_t and every nonzero value of it is one a
	 * port may declare, so a 32-bit sum would fold to zero at the
	 * top of that range. */
	if (age_sys > (uint64_t)INT64_MAX /
		      ((uint64_t)core->radio_freq_hz + 1u)) {
		return UINT64_MAX;
	}
	return (uint64_t)rstx_core_scale_round((int64_t)age_sys,
					       core->ratio_rad,
					       core->ratio_sys);
}

/**
 * @brief Convert a signed radio-tick interval to system ticks.
 *
 * Signed radio-tick interval to system ticks, rounded to nearest, an
 * exact half away from zero. That is the later tick for a TREF ahead of
 * the pair it is expressed from, and rstx_core_tref_sys_at moves one
 * behind it on, so every TREF ties to the later tick; the other users
 * convert intervals to system-time hints - a target's period, a hold's
 * release, a reception's instant - which name a tick within the
 * conversion's two and report nothing, and keep the half away from
 * zero.
 *
 * @param core The Core instance.
 * @param dradio The interval in radio ticks.
 * @return The interval in system ticks, rounded to nearest.
 */
static inline int64_t rstx_core_rad_to_sys(const struct rstx_core *core,
					   int64_t dradio)
{
	if (core->rad_per_sys != 0) {
		return rstx_core_scale_round(dradio, 1, core->rad_per_sys);
	}
	return rstx_core_scale_round(dradio, core->ratio_sys, core->ratio_rad);
}

/**
 * @brief The radio instant at which the current system tick began.
 *
 * Radio instant at which the current system tick began. With an exact
 * epoch-aligned ratio this is the boundary correction that makes
 * system-to-radio correspondences exact (a SystemInstant denotes the
 * start of its system tick); without one, radio_now is the best
 * available anchor and the pairing error stays below one system tick,
 * since a pair's radio reading lies inside the tick it is paired
 * with.
 *
 * The boundary is computed in the unmasked domain from sys_now (the
 * epoch-aligned ratio contract): mask(sys_now * ratio) is the masked
 * image of the true tick boundary in every wrap epoch. Taking
 * radio_now % ratio instead would be wrong after the first counter
 * wrap whenever the ratio does not divide 2^width (2^32 mod 488 != 0).
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 * @return The radio instant of the tick boundary, or @p radio_now without an
 *         exact ratio.
 */
static inline rstx_ral_instant_t rstx_core_sys_tick_anchor(const struct rstx_core *core,
							   rstx_system_instant_t sys_now,
							   rstx_ral_instant_t radio_now)
{
	if (core->rad_per_sys != 0) {
		return rstx_core_mask_radio(core,
				(uint64_t)sys_now * core->rad_per_sys);
	}
	return radio_now;
}

/**
 * @brief The radio difference between two instants, in the period a
 *        system-time distance names.
 *
 * The distance from @p from to @p to in radio ticks, taken in the
 * wraparound period of the counter that lies nearest @p near_sys, a
 * system-time distance Core holds for it within half a period: the
 * distance converted at the nominal ratio, and the signed difference
 * over the counter's width from @p from advanced by it to @p to. A
 * signed difference alone places a distance of half a period or more
 * in the wrong period. A counter of the full 64 bits has no other
 * period an interval Core forms can reach, and a hint farther than a
 * signed radio difference beside the half window can carry is one no
 * instant Core holds lies at, so neither takes it.
 *
 * @param core The Core instance.
 * @param from The radio instant the distance is taken from.
 * @param to The radio instant the distance is taken to.
 * @param near_sys The distance in system ticks, within half a
 *        wraparound period of it.
 * @return The distance in radio ticks.
 */
static inline int64_t rstx_core_radio_diff_near(const struct rstx_core *core,
						rstx_ral_instant_t from,
						rstx_ral_instant_t to,
						int64_t near_sys)
{
	int64_t dnear = 0;

	if (core->radio_tick_width < RSTX_CORE_INSTANT_BITS) {
		int64_t reach = INT64_MAX - rstx_core_half_window(core);

		/* Saturating: the exact ratio scaled as the quotient is. */
		dnear = (core->rad_per_sys != 0) ?
			rstx_core_scale_round(near_sys, core->rad_per_sys, 1u) :
			rstx_core_sys_to_rad(core, near_sys);
		if (dnear > reach || dnear < -reach) {
			dnear = 0;
		}
	}
	return dnear + rstx_ral_compute_diff(
		rstx_core_mask_radio(core, from + (uint64_t)dnear),
		to, core->radio_tick_width);
}

/**
 * @brief A radio interval past a system instant, at the nominal ratio.
 *
 * The system instant `ticks` radio ticks past `base`, which lies `frac`
 * past the start of its system time tick, converted at the nominal ratio
 * and floored to a tick; `*rem`, where non-NULL, receives the part of a
 * tick the floor drops, in the units `frac` is given in (radio ticks
 * where the binding declares an integer ratio, otherwise radio ticks
 * times the system time frequency). An advance at the nominal ratio
 * carries it to the next, so successive advances convert their spans
 * together.
 *
 * The quotient path splits `ticks` at the radio frequency before it
 * scales them, so no intermediate leaves 64 bits unless the instant
 * itself would.
 *
 * @param core The Core instance.
 * @param base The system instant the interval starts at.
 * @param frac The part of a tick `base` carries.
 * @param ticks The interval in radio ticks.
 * @param rem Where non-NULL, receives the part of a tick left over.
 * @return The instant in system time.
 */
static inline rstx_system_instant_t rstx_core_nominal_sys(
	const struct rstx_core *core, rstx_system_instant_t base,
	uint64_t frac, uint64_t ticks, uint64_t *rem)
{
	uint64_t whole, num, den;

	if (core->rad_per_sys != 0) {
		whole = 0u;
		num = ticks;
		den = core->rad_per_sys;
	} else {
		den = core->radio_freq_hz;
		whole = ticks / den * core->port->system_time_freq_hz;
		num = ticks % den * core->port->system_time_freq_hz;
	}
	num += frac;
	if (rem != NULL) {
		*rem = num % den;
	}
	return base + (rstx_system_instant_t)(whole + num / den);
}

/**
 * @brief A radio instant expressed in system time from a correspondence pair.
 *
 * A radio instant expressed in system time from a correspondence pair
 * sampled at (sys_now, radio_now): the system time tick that contains
 * it where the binding declares an integer ratio, since that path has
 * a tick boundary to floor from, and the tick nearest the
 * extrapolation through the frequency quotient where it declares none,
 * the later of two where the extrapolation lies halfway between them.
 * Every TREF Core establishes from a radio instant is expressed this
 * way - by a synchronization, with the start of every timeframe
 * scheduled behind it, and at the accept of every timeframe advancing
 * it - so the two
 * expressions of one TREF differ by the conversion of the interval
 * from the pair to it and never by an error carried from an earlier
 * timeframe.
 *
 * A radio instant names one moment in every wraparound period of its
 * counter, and the TREF it expresses is one of them: the previous
 * timeframe's start advanced by its span, or the instant a reception
 * gives. So the moment is taken in the period that lies nearest to
 * @p near_sys, a system instant Core holds for that moment within half
 * a period of it, and the pair corrects it inside that period; the pair
 * alone would place an instant more than half a period from it in the
 * wrong period. A counter of the full 64 bits has no other period an
 * interval Core forms can reach, and a hint farther from the pair than
 * a signed radio difference beside the half window can carry is one no
 * TREF Core holds lies at, so neither takes it.
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 * @param tref_radio The radio instant expressed.
 * @param near_sys A system instant within half a wraparound period of
 *        the moment expressed.
 * @return The system instant.
 */
static inline rstx_system_instant_t rstx_core_tref_sys_at(
	const struct rstx_core *core, rstx_system_instant_t sys_now,
	rstx_ral_instant_t radio_now, rstx_ral_instant_t tref_radio,
	rstx_system_instant_t near_sys)
{
	rstx_ral_instant_t anchor = rstx_core_sys_tick_anchor(core, sys_now,
							      radio_now);
	int64_t dradio = rstx_core_radio_diff_near(core, anchor, tref_radio,
				(int64_t)(near_sys - sys_now));

	int64_t dsys;

	if (core->rad_per_sys != 0) {
		return sys_now + (rstx_system_instant_t)
			rstx_core_floordiv(dradio, (int64_t)core->rad_per_sys);
	}
	dsys = rstx_core_rad_to_sys(core, dradio);
	/*
	 * An instant exactly half a system time tick from the two nearest
	 * ticks is expressed as the later one. The conversion rounds a half
	 * away from the pair, which is the later tick for an instant after
	 * the pair and the earlier one for an instant before it, so the
	 * second is moved one tick on: the fraction is exactly a half where
	 * the remainder of the distance, scaled to system ticks, is half the
	 * radio frequency.
	 */
	if (dradio < 0) {
		uint64_t mag = -(uint64_t)dradio;
		uint64_t rem = ((mag % core->radio_freq_hz) *
				core->port->system_time_freq_hz) %
			       core->radio_freq_hz;

		if (2u * rem == core->radio_freq_hz) { /* bare: round 2u */
			dsys += 1;
		}
	}
	return sys_now + (rstx_system_instant_t)dsys;
}

/**
 * @brief Start a new protection epoch on the instance
 *        (rstx_core_security_epoch).
 *
 * @param core The Core instance.
 */
void rstx_core_security_epoch_next(struct rstx_core *core);

/**
 * @brief Whether the instance processes no command.
 *
 * A Core whose initialisation failed after it cleared the instance holds
 * none of the RAL's values a command is judged or placed with, so it
 * processes no command: the command returns -EIO, the code
 * rstx_core_init() reported the failure with, emits no end event and
 * issues nothing to the RAL. No status of any end event fits every
 * command, so the binding's return is the only report.
 *
 * @param core The Core instance.
 * @return True where the instance's initialisation failed.
 */
static inline bool rstx_core_unprocessed(const struct rstx_core *core)
{
	return core->init_failed;
}

/**
 * @brief The int a command returns for the status its end event carried.
 *
 * Convenience int mirror of the synchronously emitted status; the
 * emitted events remain the normative interface.
 *
 * @param status The status the command emitted.
 * @return 0 for SUCCESS or ACCEPTED, otherwise a negative errno value.
 */
static inline int rstx_core_status_ret(enum rstx_core_status status)
{
	switch (status) {
	case RSTX_CORE_SUCCESS:
	case RSTX_CORE_ACCEPTED:
		return 0;
	case RSTX_CORE_CANCELLED:
		return -ECANCELED;
	case RSTX_CORE_REJECTED:
	case RSTX_CORE_ERROR_TIMEFRAME_ACTIVE:
	case RSTX_CORE_ERROR_PACKET_IN_USE:
		return -EBUSY;
	case RSTX_CORE_ERROR_SCHEDULE_FULL:
		return -ENOSPC;
	case RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED:
		return -ENOMEM;
	case RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND:
	case RSTX_CORE_ERROR_PACKET_NOT_FOUND:
		return -ENOENT;
	case RSTX_CORE_ERROR_ACTIVE_COMMAND_CLOSED:
		return -EALREADY;
	case RSTX_CORE_ERROR_TREF_NOT_SET:
	case RSTX_CORE_ERROR_NO_TIMEFRAME:
	case RSTX_CORE_ERROR_NOT_ALLOWED:
		return -EPERM;
	case RSTX_CORE_ERROR_START_PASSED:
		return -ETIME;
	case RSTX_CORE_ERROR_UNSUPPORTED:
		return -ENOTSUP;
	case RSTX_CORE_ERROR_OVERRUN:
	case RSTX_CORE_ERROR_INVALID_VALUE:
	case RSTX_CORE_ERROR_INVALID_ACTION:
	case RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE:
		return -EINVAL;
	default:
		return -EIO;
	}
}

#endif /* READYSTX_SRC_CORE_PRIVATE_H_ */
