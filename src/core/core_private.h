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
 * section's (core-overview.md); the octet order, which the section
 * leaves open, is ReadySTX's own rule, stated over the fields this
 * Core writes - little-endian, low FC bits in the first octet on
 * air:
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

/** The system ticks around a grid instant inside which Core decides in
 * radio time whether the instant has passed, so the radio counter's half
 * period must reach them. */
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
 * @brief Re-anchor after a wake against the sleep Core saw begin.
 *
 * core_exec.c: re-anchor after a wake against the sleep Core saw
 * begin.
 *
 * @param core The Core instance.
 */
void rstx_core_wake_observed(struct rstx_core *core);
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

/* The smallest coreTxOffset that covers the bound PHY's on-air lead
 * ahead of the PTA, in TU. */
uint32_t rstx_core_tx_offset_floor_tu(const struct rstx_core *core);

/**
 * @brief Re-evaluate the sleep window the first action holds.
 *
 * Re-evaluate the sleep window the first action holds at the end of a
 * command: take it again where an intake woke the RAL only to read
 * radio time, and re-arm a window that has not begun for its start as
 * a moved grid leaves it.
 *
 * @param core The Core instance.
 */
void rstx_core_sleep_resume(struct rstx_core *core);

/**
 * @brief `coreActionLead`, in radio ticks.
 *
 * core_exec.c: `coreActionLead`, the interval Core needs between an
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
 * is.
 *
 * @param core The Core instance.
 * @return True until it is fully allocated and its end has passed.
 */
bool rstx_core_timeframe_active(struct rstx_core *core);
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
 * transmitted from this buffer, `psdu_length` being `H + data_len + F`
 * and `hdr` its header's `H`.
 *
 * @param core The Core instance.
 * @param pb The buffer transmitted from.
 * @param psdu_length `H + data_len + F`.
 * @param hdr `H`, the octets of the frame's header.
 * @param secured Set to whether the partition is protected.
 * @return True where the RAL accepted the declaration.
 */
bool rstx_core_regions_declare_tx(struct rstx_core *core,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t psdu_length, uint16_t hdr,
				  bool *secured);

/**
 * @brief The PSDU a CorePacket created with `max_data_len` holds.
 *
 * core_packet.c: the PSDU a CorePacket created with `max_data_len` holds
 * behind bufferSpaceMargin, `L + max_data_len + F` - its buffer_data
 * less the margin.
 *
 * @param core The Core instance.
 * @param max_data_len The CorePacket's `max_data_len`.
 * @return `L + max_data_len + F`.
 */
uint32_t rstx_core_packet_room(const struct rstx_core *core,
			       uint16_t max_data_len);

/**
 * @brief What a PacketBuffer holds behind bufferSpaceMargin.
 *
 * core_packet.c: what a PacketBuffer holds behind bufferSpaceMargin, the
 * longest PSDU the Buffer Manager's fit admits for it.
 *
 * @param core The Core instance.
 * @param pb The PacketBuffer.
 * @return The longest PSDU the Buffer Manager's fit admits for it.
 */
uint32_t rstx_core_buffer_room(const struct rstx_core *core,
			       const struct rstx_ral_packet_buffer *pb);

/**
 * @brief The longest PSDU a PacketBuffer accepts on air.
 *
 * core_packet.c: the longest PSDU a PacketBuffer accepts on air, given
 * the room it holds behind bufferSpaceMargin: that room, and where the
 * frame is protected no more than phyMaxPacketSize less the MIC the
 * frame carries behind the PSDU - what a reception's frame_timeout is
 * sized for.
 *
 * @param core The Core instance.
 * @param room The room the buffer holds behind bufferSpaceMargin.
 * @return The longest PSDU in octets.
 */
uint16_t rstx_core_rx_psdu_bound(const struct rstx_core *core, uint32_t room);

/**
 * @brief Declare the partition of a reception into a CorePacket.
 *
 * core_packet.c: declare the partition of a reception into `packet`
 * before its RAL_Rx_Schedule_Command: unsecured at the buffer behind
 * bufferSpaceMargin, or protected with the `hdr`-octet header its
 * frame_control describes authenticated and
 * `psdu_length = H + max_data_len + F`.
 *
 * @param core The Core instance.
 * @param packet The CorePacket received into.
 * @param hdr `H`, the octets of the header its frame_control describes.
 * @param secured Set to whether the partition is protected.
 * @return True where the RAL accepted the declaration.
 */
bool rstx_core_regions_declare_rx(struct rstx_core *core,
				  const struct rstx_core_packet *packet,
				  uint16_t hdr, bool *secured);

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
 * @brief The entry at a logical position of the upcoming ring.
 *
 * Entry at logical position idx (0 = head) of the upcoming ring.
 *
 * @param core The Core instance.
 * @param idx The position, 0 being the head.
 * @return The entry.
 */
static inline struct rstx_core_entry *rstx_core_up_at(struct rstx_core *core,
						      uint8_t idx)
{
	return &core->upcoming[(core->up_head + idx) % RSTX_CORE_UPCOMING_CAP];
}

/**
 * @brief `F`, the octets of frame check sequence the PSDU carries.
 *
 * `F`, the octets of frame check sequence the bound PHY's PSDU carries
 * as its last octets: the RAL computes them and no client supplies them,
 * so Core counts them in the `psdu_length` it declares for a
 * transmission and takes them out of the payload a reception delivers.
 * The RAL serves the width as `fcsLength`, which Core read through the
 * Configuration Service when it was initialised.
 *
 * @param core The Core instance.
 * @return The `fcsLength` Core read at initialisation.
 */
static inline uint16_t rstx_core_psdu_fcs_len(const struct rstx_core *core)
{
	return core->fcs_len;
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
 * @param ticks The tick count.
 * @param num The target frequency.
 * @param den The source frequency.
 * @return The converted count, held at the widest value where it does not fit.
 */
static inline int64_t rstx_core_scale_round(int64_t ticks, uint64_t num,
					    uint64_t den)
{
	uint64_t mag = (ticks < 0) ? -(uint64_t)ticks : (uint64_t)ticks;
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

/*
 * The difference, in radio ticks, at which the comparison that measures
 * a sleep moves what Core holds: one system tick, Core's own rounding of
 * the slept interval it converts, and the reading error the binding
 * declares (`sleep_reading_error_ticks`). Core converts to nearest
 * (rstx_core_sys_to_rad), so its rounding is half a radio tick where a
 * system tick is not a whole number of radio ticks and none where it
 * is - through an exact ratio, or through a frequency quotient the
 * system frequency divides - and the threshold is the least whole number
 * of radio ticks at or above the sum: an integer difference reaches that
 * exactly where it reaches the sum.
 */
static inline int64_t
/**
 * @brief The difference at which a measured sleep moves what Core holds.
 *
 * @param core The Core instance.
 * @return The threshold in radio ticks.
 */
rstx_core_sleep_threshold_ticks(const struct rstx_core *core)
{
	uint64_t tick = core->rad_per_sys;

	if (tick == 0u) {
		uint64_t fs = core->port->system_time_freq_hz;
		uint64_t r = core->radio_freq_hz;

		if (r % fs == 0u) {
			tick = r / fs;
		} else {
			tick = (2u * r + fs + 2u * fs - 1u) / (2u * fs); /* bare: round 2u */
		}
	}
	return (int64_t)(tick + core->port->sleep_reading_error_ticks);
}

/**
 * @brief Convert a signed system-tick interval to radio ticks.
 *
 * Signed system-tick interval to radio ticks. Exact when the port
 * declares an integer radio-per-system-tick ratio; otherwise scaled
 * by the frequency quotient, rounded to nearest.
 *
 * @param core The Core instance.
 * @param dsys The interval in system ticks.
 * @return The interval in radio ticks.
 */
static inline int64_t rstx_core_sys_to_rad(const struct rstx_core *core,
					   int64_t dsys)
{
	if (core->rad_per_sys != 0) {
		return dsys * (int64_t)core->rad_per_sys;
	}
	return rstx_core_scale_round(dsys, core->radio_freq_hz,
				     core->port->system_time_freq_hz);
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
					       core->radio_freq_hz,
					       core->port->system_time_freq_hz);
}

/**
 * @brief Convert a signed radio-tick interval to system ticks.
 *
 * Signed radio-tick interval to system ticks, rounded to nearest.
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
	return rstx_core_scale_round(dradio, core->port->system_time_freq_hz,
				     core->radio_freq_hz);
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
 * @brief A radio instant expressed in system time from a correspondence pair.
 *
 * A radio instant expressed in system time from a correspondence pair
 * sampled at (sys_now, radio_now): the system time tick that contains
 * it where the binding declares an integer ratio, since that path has
 * a tick boundary to floor from, and the tick nearest the
 * extrapolation through the frequency quotient where it declares none.
 * Every TREF Core establishes from a radio instant is expressed this
 * way - by a synchronization, with the start of every timeframe
 * scheduled behind it, and at every timeframe transition - so the two
 * expressions of one TREF differ by the conversion of the interval
 * from the pair to it and never by an error carried from an earlier
 * timeframe.
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 * @param tref_radio The radio instant expressed.
 * @return The system instant.
 */
static inline rstx_system_instant_t rstx_core_tref_sys_at(
	const struct rstx_core *core, rstx_system_instant_t sys_now,
	rstx_ral_instant_t radio_now, rstx_ral_instant_t tref_radio)
{
	int64_t dradio = rstx_ral_compute_diff(
		rstx_core_sys_tick_anchor(core, sys_now, radio_now),
		tref_radio, core->radio_tick_width);

	if (core->rad_per_sys != 0) {
		return sys_now + (rstx_system_instant_t)
			rstx_core_floordiv(dradio, (int64_t)core->rad_per_sys);
	}
	return sys_now + (rstx_system_instant_t)rstx_core_rad_to_sys(core,
								     dradio);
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
	case RSTX_CORE_ERROR_TREF_NOT_SET:
	case RSTX_CORE_ERROR_NO_TIMEFRAME:
	case RSTX_CORE_ERROR_NOT_ALLOWED:
		return -EPERM;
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
