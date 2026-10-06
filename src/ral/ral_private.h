/*
 * ReadySTX - RAL internals shared by the portable service sources
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_SRC_RAL_PRIVATE_H_
#define READYSTX_SRC_RAL_PRIVATE_H_

#include <readystx/ral.h>
#include <readystx/ral_port.h>

/* Deliver one event to the callback registered at rstx_ral_init(). */
static inline void rstx_ral_emit(struct rstx_ral *ral,
				 const struct rstx_ral_event *event)
{
	ral->event_cb(ral, event, ral->user_data);
}

/* Zero all bits above position width - 1 (ral-overview.md "RalInstant"). */
static inline rstx_ral_instant_t rstx_ral_instant_trunc(rstx_ral_instant_t t,
							uint8_t width)
{
	if (width >= 64U) {
		return t;
	}
	return t & ((((rstx_ral_instant_t)1U) << width) - 1U);
}

/* Convenience int mirror of the synchronously emitted status. */
static inline int rstx_ral_status_ret(enum rstx_ral_status status)
{
	if (status == RSTX_RAL_SUCCESS || status == RSTX_RAL_ACCEPTED) {
		return 0;
	}
	return -(int)status;
}

/*
 * A RAL in PENDING or RUNNING always tracks an active command, and it
 * always tracks the buffer that command names: both intakes reject a
 * null packet before they assign `active_packet`, and `close_active`
 * clears the state before the pointer. Neither window admits a call
 * out of this translation unit, so no callback can move the field in
 * between.
 *
 * That pairing is what the null checks scattered through the crypto
 * and executor paths are: belt and braces over a pointer those paths
 * write through, not a rule anybody stated. It is instance
 * representation rather than specification - the primitives model has
 * no notion of a command whose PacketBuffer is absent - so it is
 * recorded here once instead of argued at each guard.
 */
static inline bool rstx_ral_has_active(const struct rstx_ral *ral)
{
	return ral->state == RSTX_RAL_STATE_PENDING ||
	       ral->state == RSTX_RAL_STATE_RUNNING;
}

/*
 * How many octets `buffer_data` holds from the `psdu` reference on: the
 * room a PSDU has in its buffer, `Buffer_Create` having fixed where the
 * reference points. Every position this RAL computes is an offset into
 * the PSDU, as every range command and the data commit address it; this
 * is the one quantity that still measures the buffer, for the questions
 * that are about the buffer's end - whether a PSDU fits behind the
 * reference, and which octets of a range lie inside `buffer_data` at
 * all.
 */
static inline uint16_t rstx_ral_psdu_room(const struct rstx_ral_packet_buffer *pb)
{
	return (uint16_t)(pb->buffer_size - (uint16_t)(pb->psdu - pb->buffer_data));
}

/*
 * `C = psdu_length - F`: the end of the three regions, which cover the
 * frame content and not the frame check sequence the port computes
 * (ral-overview.md "PSDULength"). A `psdu_length` shorter than `F`
 * leaves no frame content at all; the transmit intake rejects one, and
 * the range commands answer it as the empty extent it is.
 */
static inline uint16_t rstx_ral_frame_content_len(
	const struct rstx_ral *ral, const struct rstx_ral_packet_buffer *pb)
{
	const uint16_t fcs = ral->port->psdu_fcs_octets;

	return pb->psdu_length > fcs ? (uint16_t)(pb->psdu_length - fcs) : 0U;
}

/*
 * Octets in a named region and where it starts, as offsets into the
 * PSDU, or false if the value names no region.
 *
 * The partition is of the PSDU rather than of buffer_data, so a
 * region-relative offset is measured from the `psdu` reference
 * (ral-buffer-manager.md "PSDU Partitioning and Region Addressing"),
 * and each region begins where the ones before it end - which is
 * region order and, on both of this tree's PHYs, on-air order too.
 * Two sizes fix the boundaries and `psdu_length - F` fixes the end of
 * the third region, so the three regions cover exactly the frame
 * content `psdu_length` states, whatever length the client has written
 * into the field since it declared them: the third region ends at `C`,
 * and a boundary the field now puts past `C` is taken as `C`. The data
 * commit translates its target through the same regions as both range
 * commands do.
 */
static inline bool rstx_ral_region_span(uint32_t from, uint32_t to,
					uint16_t end, uint16_t *base,
					uint16_t *len)
{
	*base = (uint16_t)(from < end ? from : end);
	*len = (uint16_t)((to < end ? to : end) - *base);
	return true;
}

static inline bool rstx_ral_region_at(const struct rstx_ral *ral,
				      const struct rstx_ral_packet_buffer *pb,
				      enum rstx_ral_buffer_region addressing_mode,
				      uint16_t *base, uint16_t *len)
{
	const uint16_t end = rstx_ral_frame_content_len(ral, pb);
	const uint32_t unsecured = pb->psdu_region_unsecured_size;
	const uint32_t clear = unsecured + pb->psdu_region_authenticated_size;

	switch (addressing_mode) {
	case RSTX_RAL_BUFFER_REGION_ABSOLUTE:
		/* Offsets into the PSDU itself, which name no region of
		 * the partition. */
		return false;
	case RSTX_RAL_BUFFER_REGION_UNSECURED:
		return rstx_ral_region_span(0U, unsecured, end, base, len);
	case RSTX_RAL_BUFFER_REGION_AUTHENTICATED:
		return rstx_ral_region_span(unsecured, clear, end, base, len);
	case RSTX_RAL_BUFFER_REGION_ENCRYPTED:
		return rstx_ral_region_span(clear, end, end, base, len);
	}
	/*
	 * A value outside the enumeration, which no case can name. The
	 * switch is exhaustive over the enumeration so that a region added
	 * to it fails the build here rather than arriving at this line,
	 * which is the one the range commands and the data commit refuse
	 * from.
	 */
	return false;
}

/*
 * Whether the RAL owns any octet of a range a caller is asking about
 * (ral-buffer-manager.md "Ownership of Buffer Data"). A reception owns
 * all of `buffer_data` from the instant its schedule is accepted until
 * its terminal event; a transmission owns what it has committed, the
 * frame-content octets before its commit position, which under
 * `packet_implicit_commit` is all of them from intake. Both hand the
 * buffer back by releasing it, ahead of their terminal event: the
 * operation names its buffer exactly while it is PENDING or RUNNING
 * (rstx_ral_has_active).
 *
 * `reading` is whether the caller asks in order to READ the range.
 * Octets a `RAL_Rx_Data_Available_CommandEvent` has already reported
 * stay the reception's, and the section makes them available "for
 * reading" before the terminal event: `RAL_Buffer_Ensure_Available_Command`
 * states them as the exception to its ownership refusal, and
 * `RAL_Buffer_Mark_Touched_Command`'s refusal states none.
 * `rx_available_until` is how far that report reaches.
 *
 * The range is a half-open extent of offsets into the PSDU, as every
 * caller resolves it before asking.
 */
static inline bool rstx_ral_buffer_owned(const struct rstx_ral *ral,
					 const struct rstx_ral_packet_buffer *pb,
					 uint16_t from, uint16_t to, bool reading)
{
	if (ral->active_packet != pb || to <= from) {
		return false;
	}
	if (ral->active_cmd == RSTX_RAL_CMD_RX_SCHEDULE) {
		/* All of buffer_data; a read of the prefix already reported
		 * is the one exception. */
		return !reading || to > ral->rx_available_until;
	}
	return from < ral->commit_pos;
}

/*
 * Whether this RAL's cipher can run: a backend bound, and a key
 * installed into it. What a RAL secures is decided by the partition
 * (`rstx_ral_port_secured`); this decides whether the operation over a
 * secured buffer can go ahead - a schedule whose partition is protected
 * is rejected at intake without it. It holds from the schedule to the
 * cipher, since no key is installed, removed or withdrawn while the RAL
 * is PENDING or RUNNING.
 */
static inline bool rstx_ral_crypto_armed(const struct rstx_ral *ral)
{
	return ral->port->crypto != NULL && ral->key_installed;
}

/*
 * `F`: octets of frame check sequence the bound PHY's standard counts
 * inside its PSDU, as the PSDU's last octets (the port's
 * `psdu_fcs_octets`), which the Configuration Service serves as
 * `fcsLength`. The port computes them and no client supplies them, so
 * they lie outside the three regions, which cover `psdu_length - F`
 * octets, and a PSDU shorter than them describes no frame of the PHY.
 */
static inline uint16_t rstx_ral_psdu_fcs_len(const struct rstx_ral *ral)
{
	return ral->port->psdu_fcs_octets;
}

/* `micSize` on a RAL that has a cipher until a Set writes it
 * (ral-config-service.md): the width every protected frame carries until
 * a client chooses another. */
#define RSTX_RAL_MIC_SIZE_INITIAL 4U
/* The largest `micSize`, which is the MIC's share of `bufferSpaceMargin`
 * on a RAL that has a cipher (ral-config-service.md). */
#define RSTX_RAL_MIC_SIZE_LARGEST 16U

/*
 * `micSize` as this RAL serves it: the width the instance holds where a
 * cipher backend is bound, and 0 where none is. "Has a cipher" is read
 * off the IMAGE, as every rule keyed on it is: whether a RAL has a
 * cipher is fixed when the image is built and cannot change at runtime,
 * so the value does not wait on the backend coming up or on a key.
 */
static inline uint16_t rstx_ral_mic_size(const struct rstx_ral *ral)
{
	return ral->port->crypto != NULL ? ral->mic_size : 0U;
}

/*
 * `bufferSpaceMargin` as this RAL serves it (ral-config-service.md):
 * the port's own headroom and tailroom and, where a cipher backend is
 * bound, 16 octets for the MIC - the largest `micSize` rather than the
 * current one, so a buffer a caller sized by the attribute stays wide
 * enough across a `micSize` write, and counted by the image rather than
 * by an arming that has not happened yet. The FCS is not in it,
 * `psdu_length` counting it. One number for the three places that read
 * it - the attribute, the `Buffer_Create` floor and the
 * Configure_Regions fit - so a buffer a caller sized by the attribute is
 * one the other two accept.
 */
static inline uint16_t rstx_ral_buffer_space_margin(const struct rstx_ral *ral)
{
	return (uint16_t)(ral->port->buffer_space_margin +
			  (ral->port->crypto != NULL ?
				   RSTX_RAL_MIC_SIZE_LARGEST : 0U));
}


/* ral_buffer.c: release a PacketBuffer instance's pool slot, setting
 * its octets to zero first in an image with a cipher. */
void rstx_ral_buffer_release(struct rstx_ral *ral,
			     struct rstx_ral_packet_buffer *packet_buffer);
/* ral_buffer.c: a successful reception's delivered length: `psdu_length`
 * becomes `W - M`, and the last non-empty region of the partition as
 * declared ends at `psdu_length - F`. */
void rstx_ral_buffer_rx_delivered(struct rstx_ral *ral,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t psdu_length);
/* ral_crypto.c: run the active transmission's cipher over what is
 * committed now - the clear octets committed since the last run, and
 * once the nonce is committed the frame content committed since and the
 * integrity code once it is whole; SUCCESS where nothing new is
 * committed or nothing is protected. */
enum rstx_ral_status rstx_ral_crypto_seal(struct rstx_ral *ral);
/* ral_crypto.c: end a transmission's cipher state. The seal wrote no
 * octet and no field of the caller's buffer, so there is nothing of it
 * to give back. */
void rstx_ral_crypto_close(struct rstx_ral *ral);
/* ral_crypto.c: check and decrypt a reception the length rules admitted,
 * under its committed nonce, before its end event: SUCCESS,
 * ERROR_NOT_AUTHENTICATED or ERROR_DECRYPTION_FAILED, and the PSDU
 * length `W - M` the frame leaves once its MIC is off. */
enum rstx_ral_status rstx_ral_crypto_verify(struct rstx_ral *ral,
					    struct rstx_ral_packet_buffer *pb,
					    uint16_t air_len,
					    uint16_t *plain_len);

/* What a data event's range needs before the event may be emitted. */
enum rstx_ral_rx_reveal {
	/* The range is plain: it reaches no octet of the encrypted region
	 * not yet deciphered, or the RAL has just deciphered them. */
	RSTX_RAL_RX_PLAIN,
	/* It reaches octets of the encrypted region and the nonce they
	 * need is not committed yet. */
	RSTX_RAL_RX_NEEDS_NONCE,
	/* The cipher failed deciphering them. */
	RSTX_RAL_RX_CIPHER_FAILED,
};
/* ral_crypto.c: make the range [0, psdu_index] of the active reception
 * plain, deciphering its encrypted octets through `psdu_index` and no
 * further, of a frame announced as `air_len` octets. */
enum rstx_ral_rx_reveal rstx_ral_crypto_rx_reveal(struct rstx_ral *ral,
						  uint16_t psdu_index,
						  uint16_t air_len);
/* ral_crypto.c: set to zero every octet of the reception's encrypted
 * region the RAL deciphered, for a reception that does not end
 * SUCCESS. A no-op where it deciphered none. */
void rstx_ral_crypto_rx_erase(struct rstx_ral *ral,
			      struct rstx_ral_packet_buffer *pb);
/* ral_crypto.c: set every copy of a key the bound cipher backend holds
 * to zero and leave no key installed, so an instance starts with none.
 * A no-op where no cipher is bound. */
void rstx_ral_crypto_reset_key(struct rstx_ral *ral);

#endif /* READYSTX_SRC_RAL_PRIVATE_H_ */
