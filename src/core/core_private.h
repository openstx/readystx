/*
 * ReadySTX - Core layer internals shared by the core_*.c sources
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_SRC_CORE_PRIVATE_H_
#define READYSTX_SRC_CORE_PRIVATE_H_

#include <errno.h>

#include <readystx/core.h>
#include <readystx/core_types.h>
#include <readystx/ral_port.h>

/* Fallbacks keep the sources buildable outside a Kconfig build. */
#ifndef CONFIG_READYSTX_CORE_RX_GUARD_TICKS
#define CONFIG_READYSTX_CORE_RX_GUARD_TICKS 800
#endif

/*
 * Core header wire format. The layout is the drawn Frame format
 * section's (core-overview.md); the octet order is this
 * project's own rule, stated over the fields this Core writes -
 * little-endian, low FC bits in the first octet on air:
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
/* Frame Control bit fields. The BITs the parser masks with are named
 * apart from RSTX_CORE_HDR_FC_TFC_TUC (readystx/core.h) because they
 * are different things: these are fields inside the FC, that is the
 * whole FC an unaddressed header carrying both time fields carries.
 * Core WRITES the field and TESTS the bits. */
#define RSTX_CORE_HDR_FC_TYPE_MASK 0x0007u
#define RSTX_CORE_HDR_FC_TYPE_OPENSTX 0x0001u
#define RSTX_CORE_HDR_FC_BIT_SECURITY 0x0008u
#define RSTX_CORE_HDR_FC_BIT_TFC 0x0010u
#define RSTX_CORE_HDR_FC_BIT_TUC 0x0020u
#define RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION 0x0040u
#define RSTX_CORE_HDR_FC_BIT_AUX_SEC 0x0080u
/* Bits 8 and 9 are reserved by the drafted format and carry no meaning
 * yet, so a frame setting one was built by something this Core does
 * not implement - the same argument the Frame Version field makes,
 * one field over. */
#define RSTX_CORE_HDR_FC_RESERVED_MASK 0x0300u
#define RSTX_CORE_HDR_FC_DST_MODE_SHIFT 10
#define RSTX_CORE_HDR_FC_SRC_MODE_SHIFT 12
#define RSTX_CORE_HDR_FC_MODE_MASK 0x0003u
/* The one value of the two-bit addressing mode field that names no
 * address width. */
#define RSTX_CORE_HDR_FC_MODE_RESERVED 0x0001u
#define RSTX_CORE_HDR_FC_VERSION_MASK 0xc000u
/* RSTX_CORE_HDR_SIZE_MIN and RSTX_CORE_HDR_SIZE_TFC_TUC, the offsets
 * and widths of both time fields and of `Aux Sec`, and the FC an
 * unaddressed header carrying them carries are public
 * (readystx/core.h): a reception's nonce is read out of the header in
 * them, and a client reading a payload behind a header reads them
 * too. */

/* CorePacket.flags: slot is allocated to the upper layer. */
#define RSTX_CORE_PACKET_F_LIVE 0x01

/* core_exec.c */
void rstx_core_emit(struct rstx_core *core,
		    const struct rstx_core_event *event);
int rstx_core_radio_now(struct rstx_core *core, rstx_ral_instant_t *now);
/* core_exec.c: the (system, radio) pair read together with interrupts
 * locked, bounding the pairing error to the system tick. */
int rstx_core_time_pair(struct rstx_core *core,
			rstx_system_instant_t *sys_now,
			rstx_ral_instant_t *radio_now);
/* core_exec.c: bring a RAL in SLEEP back before Core needs it: 0 when
 * the RAL is outside SLEEP on return, -EIO when it refused the wake. */
int rstx_core_ral_awake(struct rstx_core *core);
/* core_exec.c: re-anchor after a wake against the sleep Core saw begin. */
void rstx_core_wake_observed(struct rstx_core *core);
struct rstx_core_expired *rstx_core_expired_find(struct rstx_core *core,
						 rstx_core_handle_t handle);
/* The schedule holds an upcoming action slot: an action whose command's
 * lifecycle is open. */
bool rstx_core_upcoming_has_action(struct rstx_core *core);

/* The bound PHY's on-air lead ahead of the PTA, in ticks, and the
 * smallest coreTxOffset that covers it, in TU. */
uint32_t rstx_core_pta_air_lead(const struct rstx_core *core);
uint32_t rstx_core_tx_offset_floor_tu(const struct rstx_core *core);

/* Take the sleep window the first action holds again where an intake
 * woke the RAL only to read radio time. */
void rstx_core_sleep_resume(struct rstx_core *core);

/* core_conf.c: the widest `coreRxGuard` the bound port's counter
 * admits, which is what a Set is bounded by and what the build-time
 * default is clamped to at init. */
uint64_t rstx_core_rx_guard_max(const struct rstx_core *core);
/* Re-anchor queued (not yet submitted) slot targets after a TREF
 * change of delta_radio masked radio ticks. */
void rstx_core_retarget_queued(struct rstx_core *core, uint64_t delta_radio,
			       int64_t delta_sys);
/* core_exec.c: a timeframe is active until the end of the most recently
 * scheduled one has passed, compared as a skip's end is. */
bool rstx_core_timeframe_active(struct rstx_core *core);
/* core_exec.c: TREF, the start of the current timeframe, in both clocks,
 * and the start marker it is read from, NULL where none is scheduled. */
struct rstx_core_entry *rstx_core_tref_current(struct rstx_core *core,
					       rstx_ral_instant_t *radio,
					       rstx_system_instant_t *sys);

/* core_packet.c: declare the partition of the frame about to be
 * transmitted from this buffer, `psdu_length` being `H + data_len + F`
 * and `hdr` its header's `H`. */
bool rstx_core_regions_declare_tx(struct rstx_core *core,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t psdu_length, uint16_t hdr,
				  bool *secured);

/* core_packet.c: the PSDU a CorePacket created with `max_data_len` holds
 * behind bufferSpaceMargin, `L + max_data_len + F` - its buffer_data
 * less the margin. */
uint32_t rstx_core_packet_room(const struct rstx_core *core,
			       uint16_t max_data_len);

/* core_packet.c: what a PacketBuffer holds behind bufferSpaceMargin, the
 * longest PSDU the Buffer Manager's fit admits for it. */
uint32_t rstx_core_buffer_room(const struct rstx_core *core,
			       const struct rstx_ral_packet_buffer *pb);

/* core_packet.c: the longest PSDU a PacketBuffer accepts on air, given
 * the room it holds behind bufferSpaceMargin: that room, and where the
 * frame is protected no more than phyMaxPacketSize less the MIC the
 * frame carries behind the PSDU - what a reception's frame_timeout is
 * sized for. */
uint16_t rstx_core_rx_psdu_bound(const struct rstx_core *core, uint32_t room);

/* core_packet.c: declare the partition of a reception into `packet`
 * before its RAL_Rx_Schedule_Command: unsecured at the buffer behind
 * bufferSpaceMargin, or protected with the `hdr`-octet header its
 * frame_control describes authenticated and
 * `psdu_length = H + max_data_len + F`. */
bool rstx_core_regions_declare_rx(struct rstx_core *core,
				  const struct rstx_core_packet *packet,
				  uint16_t hdr, bool *secured);

/* core_packet.c: Core's thirteen-octet nonce from the four values it is
 * built from - the IV seed, the short source address, the TFC and the
 * TUC - which a transmission takes from the values its frame was
 * accepted with and supplies as its `nonce`, and a reception from the
 * values the receive procedure names, at the data event of its
 * header. */
void rstx_core_nonce_build(const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN],
			   uint16_t src, uint32_t tfc, uint32_t tuc,
			   uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN]);

/* core_packet.c: a CorePacket bound to an open TX/RX action is in use. */
bool rstx_core_packet_in_use(struct rstx_core *core,
			     const struct rstx_core_packet *packet);

/*
 * Arm/collect the capture slot around a RAL command whose terminal
 * event is emitted synchronously. Core is the RAL event sink; the
 * sink stores the first matching event and consumes it.
 */
static inline void rstx_core_cap_arm(struct rstx_core *core,
				     enum rstx_ral_event_id want)
{
	core->cap.want = want;
	core->cap.armed = true;
	core->cap.got = false;
}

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

/* Entry at logical position idx (0 = head) of the upcoming ring. */
static inline struct rstx_core_entry *rstx_core_up_at(struct rstx_core *core,
						      uint8_t idx)
{
	return &core->upcoming[(core->up_head + idx) % RSTX_CORE_UPCOMING_CAP];
}

/*
 * `F`, the octets of frame check sequence the bound PHY's PSDU carries
 * as its last octets: the RAL computes them and no client supplies them,
 * so Core counts them in the `psdu_length` it declares for a
 * transmission and takes them out of the payload a reception delivers.
 * The RAL serves the width as `fcsLength`, which Core read through the
 * Configuration Service when it was initialised.
 */
static inline uint16_t rstx_core_psdu_fcs_len(const struct rstx_core *core)
{
	return core->fcs_len;
}

/* Reduce a 64-bit tick value to the RAL tick counter range. */
static inline rstx_ral_instant_t rstx_core_mask_radio(const struct rstx_core *core,
						      uint64_t t)
{
	return t & core->radio_mask;
}

/*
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
 */
static inline int64_t rstx_core_scale_round(int64_t ticks, uint64_t num,
					    uint64_t den)
{
	uint64_t mag = (ticks < 0) ? -(uint64_t)ticks : (uint64_t)ticks;
	uint64_t whole = mag / den;
	uint64_t part = ((mag % den) * num + den / 2) / den;
	uint64_t scaled;

	if (num != 0u && whole > ((uint64_t)INT64_MAX - part) / num) {
		scaled = (uint64_t)INT64_MAX;
	} else {
		scaled = whole * num + part;
	}
	return (ticks < 0) ? -(int64_t)scaled : (int64_t)scaled;
}

/* Floor division for signed numerator, positive denominator. */
static inline int64_t rstx_core_floordiv(int64_t num, int64_t den)
{
	if (num >= 0) {
		return num / den;
	}
	return -((-num + den - 1) / den);
}

/* Half the radio counter wraparound period: the interval within which
 * compute_diff answers exactly. */
static inline int64_t rstx_core_half_window(const struct rstx_core *core)
{
	if (core->radio_tick_width >= 64) {
		return INT64_MAX;
	}
	return (int64_t)1 << (core->radio_tick_width - 1);
}

/*
 * Signed system-tick interval to radio ticks. Exact when the port
 * declares an integer radio-per-system-tick ratio; otherwise scaled
 * by the frequency quotient, rounded to nearest.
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

/* Saturating conversion of a system-tick age to radio ticks. Shared:
 * the Tref_Sync compute_diff window guard and the receive window's
 * drift term measure the same kind of interval and must convert it
 * the same way. */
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

/* Signed radio-tick interval to system ticks, rounded to nearest. */
static inline int64_t rstx_core_rad_to_sys(const struct rstx_core *core,
					   int64_t dradio)
{
	if (core->rad_per_sys != 0) {
		return rstx_core_scale_round(dradio, 1, core->rad_per_sys);
	}
	return rstx_core_scale_round(dradio, core->port->system_time_freq_hz,
				     core->radio_freq_hz);
}

/*
 * Radio instant at which the current system tick began. With an exact
 * epoch-aligned ratio this is the boundary correction that makes
 * system-to-radio correspondences exact (a SystemInstant denotes the
 * start of its system tick); without one, radio_now is the best
 * available anchor and the pairing error stays below one system tick.
 *
 * The boundary is computed in the unmasked domain from sys_now (the
 * epoch-aligned ratio contract): mask(sys_now * ratio) is the masked
 * image of the true tick boundary in every wrap epoch. Taking
 * radio_now % ratio instead would be wrong after the first counter
 * wrap whenever the ratio does not divide 2^width (2^32 mod 488 != 0).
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

/*
 * A radio instant expressed in system time from a correspondence pair
 * sampled at (sys_now, radio_now): the system time tick that contains
 * it where the binding declares an integer ratio, since that path has
 * a tick boundary to floor from, and the tick nearest the
 * extrapolation through the frequency quotient where it declares none.
 * Every TREF Core establishes from a radio instant is expressed this
 * way - by a synchronization, and at every timeframe transition - so
 * the two expressions of one TREF differ by the conversion of the
 * interval from the pair to it and never by an error carried from an
 * earlier timeframe.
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

/*
 * Convenience int mirror of the synchronously emitted status; the
 * emitted events remain the normative interface.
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
