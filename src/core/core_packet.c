/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core Packet Manager Service (core-packet-manager-service.md)
 *
 * Static pool of CorePackets. A create associates a pool slot with a
 * RAL GeneralPurposePacketBuffer made over the start of the slot's
 * octet region, sized for the `max_data_len` it was given; a successful
 * delete releases the associated PacketBuffer back to the RAL pool (the
 * spec MUST), and the next create of the slot allocates a fresh one.
 */

#include <string.h>

#include "core_private.h"

/**
 * @brief Create the RAL PacketBuffer of a CorePacket slot.
 *
 * @param core The Core instance.
 * @param data The slot's octet region.
 * @param size Octets of the buffer created over @p data.
 * @return The PacketBuffer, or NULL where the RAL created none.
 */
static struct rstx_ral_packet_buffer *slot_buffer_create(struct rstx_core *core,
							 uint8_t *data,
							 uint16_t size)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_BUFFER_CREATE_END);
	(void)rstx_ral_buffer_create(core->ral,
				     RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
				     data, size);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.buffer_create_end.command_status != RSTX_RAL_SUCCESS) {
		return NULL;
	}
	return evt.buffer_create_end.packet_buffer;
}

/**
 * @brief Declare the region partition of a slot's PacketBuffer.
 *
 * Declare the region partition of a slot's PacketBuffer.
 *
 * While `coreSecurityEnabled` is FALSE the frame is unprotected and its
 * `Security Enabled` bit is clear, so the whole PSDU less its frame
 * check sequence is `BUFFER_REGION_UNSECURED`, the unsecured partition
 * the transmit and receive procedures name, on a RAL that has a cipher
 * as on one that has none. While it is TRUE the frame is protected: the
 * Core header of `hdr` octets is `BUFFER_REGION_AUTHENTICATED` and
 * `BUFFER_REGION_ENCRYPTED` is the rest, the whole of
 * `CorePacket.data` - `region_unsecured_size = 0` and
 * `region_authenticated_size = H` - on every PHY, so the integrity code
 * covers every octet of the header and a receiver still reads it before
 * the frame is checked. A RAL that has a cipher supports every
 * partition.
 *
 * The length declared is the caller's, and the two paths pass
 * different ones. A transmission declares the frame it is about to
 * send, because the sender built it. A reception declares the longest
 * PSDU it accepts, because there the length is what the reception
 * discovers: only the third region's END moves with it, and nothing
 * addresses that region by an offset from its end, so the declaration
 * is exact for whatever arrives.
 *
 * @param core The Core instance.
 * @param pb The slot's PacketBuffer.
 * @param psdu_length The PSDU length declared.
 * @param hdr `H`, the octets of the Core header.
 * @return The status the RAL's declaration ended with, FAILURE where it emitted
 *         none.
 */
static enum rstx_ral_status slot_regions_try(struct rstx_core *core,
					     struct rstx_ral_packet_buffer *pb,
					     uint16_t psdu_length, uint16_t hdr)
{
	/*
	 * What the three regions cover: the PSDU less a frame check
	 * sequence the PHY counts inside it, which lies in none of
	 * them. A length too short to hold it covers nothing, and the
	 * partition below refuses it.
	 */
	const uint16_t fcs = rstx_core_psdu_fcs_len(core);
	const uint16_t extent =
		(psdu_length > fcs) ? (uint16_t)(psdu_length - fcs) : 0U;

	struct rstx_ral_event evt;

	/* While security is on the authenticated region is the protected
	 * header, which every PSDU Core declares holds: a transmission's
	 * because Core built that header inside it, a reception's because
	 * its length is that header's `H` and more. */
	rstx_core_cap_arm(core, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	(void)rstx_ral_buffer_configure_regions(core->ral, pb,
						core->security_enabled ?
						0U : extent,
						core->security_enabled ?
						hdr : 0U,
						psdu_length);
	if (!rstx_core_cap_take(core, &evt)) {
		return RSTX_RAL_FAILURE;
	}
	return evt.buffer_configure_regions_end.command_status;
}

/*
 * Declare the partition of the frame this buffer is about to transmit,
 * at the `psdu_length` the transmit procedure names, `H + data_len + F`,
 * which the RAL then sets as the buffer's own, the frame's own header of
 * `hdr` octets being the authenticated region where the frame is
 * protected. One request: a refusal here is a partition this Core cannot
 * realise, and the transmission concludes ERROR_TX_FAILED.
 */
bool rstx_core_regions_declare_tx(struct rstx_core *core,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t psdu_length, uint16_t hdr,
				  bool *secured)
{
	bool ok = slot_regions_try(core, pb, psdu_length, hdr) ==
		  RSTX_RAL_SUCCESS;

	*secured = ok && core->security_enabled;
	return ok;
}

uint32_t rstx_core_packet_room(const struct rstx_core *core,
			       uint16_t max_data_len)
{
	return (uint32_t)RSTX_CORE_HDR_SIZE_MAX + max_data_len +
	       rstx_core_psdu_fcs_len(core);
}

uint32_t rstx_core_buffer_room(const struct rstx_core *core,
			       const struct rstx_ral_packet_buffer *pb)
{
	return (pb->buffer_size > core->buffer_margin) ?
	       (uint32_t)(pb->buffer_size - core->buffer_margin) : 0U;
}

/*
 * The longest PSDU a PacketBuffer accepts on air, given the `room` it
 * holds behind the RAL's `bufferSpaceMargin`: that room, which the create
 * kept within the bound PHY's `phyMaxPacketSize` less `M` and the frame
 * check sequence, and for a protected frame no more than
 * `phyMaxPacketSize` less the MIC of `coreMicSize` octets it carries
 * behind its PSDU, since the PSDU and the MIC together are what the PHY's
 * maximum bounds. `coreMicSize` is what the RAL's `micSize` was written
 * from when security was turned on, and neither can move while it is on.
 * What a reception's `frame_timeout` is sized for.
 */
uint16_t rstx_core_rx_psdu_bound(const struct rstx_core *core, uint32_t room)
{
	uint32_t phy = core->phy_max_psdu;

	if (core->security_enabled) {
		phy = (phy > core->mic_size) ? phy - core->mic_size : 0U;
		if (room > phy) {
			room = phy;
		}
	}
	return (uint16_t)room;
}

/*
 * Declare the partition of a reception, before Core issues its
 * `RAL_Rx_Schedule_Command`, in the form the receive procedure gives.
 * While `coreSecurityEnabled` is FALSE it is the unsecured partition at
 * the largest PSDU the PacketBuffer accepts: what the buffer holds
 * behind the RAL's own `bufferSpaceMargin`, which the Buffer Manager's
 * fit admits and the create kept inside the PHY's maximum. While it is
 * TRUE the header of `hdr` octets that the reception's `frame_control`
 * describes is the authenticated and not encrypted region and the
 * payload the authenticated and encrypted one, at
 * `psdu_length = H + max_data_len + F`, `max_data_len` being the
 * CorePacket's: the most this CorePacket delivers behind that header.
 * One request and no retry: a declaration the RAL refuses - a protected
 * PSDU whose MIC the PHY's maximum leaves no room for - fails the
 * reception, which is then not scheduled.
 */
bool rstx_core_regions_declare_rx(struct rstx_core *core,
				  const struct rstx_core_packet *packet,
				  uint16_t hdr, bool *secured)
{
	uint32_t psdu = core->security_enabled ?
			(uint32_t)hdr + packet->max_data_len +
			rstx_core_psdu_fcs_len(core) :
			rstx_core_buffer_room(core, packet->pb);
	bool ok = slot_regions_try(core, packet->pb, (uint16_t)psdu, hdr) ==
		  RSTX_RAL_SUCCESS;

	*secured = ok && core->security_enabled;
	return ok;
}

/* The four values fill the nonce: the IV seed, a short address, the
 * TFC's four octets and the TUC's three. */
_Static_assert(RSTX_CORE_HDR_AUX_SEC_LEN + RSTX_CORE_HDR_SHORT_ADDR_LEN +
	       RSTX_CORE_HDR_TFC_LEN + RSTX_CORE_HDR_TUC_LEN ==
	       RSTX_RAL_CRYPTO_NONCE_LEN,
	       "the nonce layout does not fill the nonce");

/**
 * @brief Store a value little-endian.
 *
 * Little-endian store of `len` octets of `value`.
 *
 * @param at Where the octets go.
 * @param value The value stored.
 * @param len Octets of @p value stored.
 * @return The octet after the last one stored.
 */
static uint8_t *nonce_put_le(uint8_t *at, uint32_t value, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		at[i] = (uint8_t)(value >> (8u * i)); /* bare: shift 8u */
	}
	return at + len;
}

void rstx_core_nonce_build(const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN],
			   uint16_t src, uint32_t tfc, uint32_t tuc,
			   uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN])
{
	/*
	 * The IV seed as its four octets in order, then the short source
	 * address, the TFC and the TUC, each least significant octet first -
	 * the table of the snapshot's Nonce section. The three counters
	 * enter whole, so every value the header's time fields can carry is
	 * one the nonce separates; one function serves both directions, so a
	 * transmission and a reception cannot disagree about which octets
	 * enter in which order, and the RAL uses the thirteen octets as it
	 * is given them.
	 */
	uint8_t *at = nonce;

	memcpy(at, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
	at += RSTX_CORE_HDR_AUX_SEC_LEN;
	at = nonce_put_le(at, src, RSTX_CORE_HDR_SHORT_ADDR_LEN);
	at = nonce_put_le(at, tfc, RSTX_CORE_HDR_TFC_LEN);
	(void)nonce_put_le(at, tuc, RSTX_CORE_HDR_TUC_LEN);
}

/* A CorePacket bound to an open TX/RX action is in use. */
bool rstx_core_packet_in_use(struct rstx_core *core,
			     const struct rstx_core_packet *packet)
{
	for (uint8_t i = 0; i < core->up_count; i++) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    entry->packet == packet) {
			return true;
		}
	}
	return false;
}

bool rstx_core_packet_of(const struct rstx_core *core,
			 const struct rstx_core_packet *packet)
{
	for (uint8_t i = 0; i < RSTX_CORE_PACKET_POOL; i++) {
		if (packet == &core->packets[i]) {
			return true;
		}
	}
	return false;
}

int rstx_core_packet_create(struct rstx_core *core, uint16_t max_data_len)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_PACKET_CREATE_END };
	struct rstx_core_packet *packet = NULL;
	enum rstx_core_status status = RSTX_CORE_SUCCESS;
	/*
	 * `M` of the Valid Range: `coreMicSize` on a RAL that has a cipher,
	 * which reports a `nonceSize` other than 0, and 0 on one that has
	 * none.
	 */
	const uint32_t mic = (core->nonce_size != 0U) ?
			     (uint32_t)core->mic_size : 0U;
	const uint32_t fixed = (uint32_t)RSTX_CORE_HDR_SIZE_MAX + mic +
			       rstx_core_psdu_fcs_len(core);
	/* `L + max_data_len + F + bufferSpaceMargin`, the octets Core
	 * provides for `buffer_data`. */
	const uint32_t need = rstx_core_packet_room(core, max_data_len) +
			      core->buffer_margin;
	uint8_t i;

	if (max_data_len == 0U || fixed >= core->phy_max_psdu ||
	    max_data_len > core->phy_max_psdu - fixed) {
		/* Outside the Valid Range: greater than 0 and at most
		 * `PHY_MAX_PSDU_LENGTH - L - M - F`, judged before
		 * anything is allocated. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else {
		for (i = 0; i < RSTX_CORE_PACKET_POOL; i++) {
			if ((core->packets[i].flags &
			     RSTX_CORE_PACKET_F_LIVE) == 0) {
				packet = &core->packets[i];
				break;
			}
		}
		if (packet == NULL || need > RSTX_CORE_PACKET_BUF_SIZE) {
			/* No pool slot free, or one too short for the
			 * region: Core cannot allocate it, and the RAL is
			 * asked for nothing. */
			packet = NULL;
			status = RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED;
		} else {
			packet->pb = slot_buffer_create(core,
							core->packet_data[i],
							(uint16_t)need);
			if (packet->pb == NULL) {
				status = RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED;
			} else {
				/* Behind the largest header, so a payload
				 * of `max_data_len` octets written here
				 * ends inside the buffer whatever header a
				 * transmission writes ahead of it;
				 * `tx_build_header` moves it behind the
				 * frame's own. */
				packet->data = packet->pb->psdu +
					       RSTX_CORE_HDR_SIZE_MAX;
				packet->data_len = 0;
				packet->max_data_len = max_data_len;
				packet->flags |= RSTX_CORE_PACKET_F_LIVE;
			}
		}
	}
	evt.packet_create_end.command_status = status;
	evt.packet_create_end.core_packet =
		(status == RSTX_CORE_SUCCESS) ? packet : NULL;
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(status);
}

int rstx_core_packet_delete(struct rstx_core *core,
			    struct rstx_core_packet *core_packet)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_PACKET_DELETE_END };
	enum rstx_core_status status;

	if (!rstx_core_packet_of(core, core_packet) ||
	    (core_packet->flags & RSTX_CORE_PACKET_F_LIVE) == 0) {
		status = RSTX_CORE_ERROR_PACKET_NOT_FOUND;
	} else if (rstx_core_packet_in_use(core, core_packet)) {
		status = RSTX_CORE_ERROR_PACKET_IN_USE;
	} else {
		/*
		 * The release is what this command is. The Buffer Manager
		 * refuses only the buffer an active schedule uses, and an
		 * action Core submitted stays open until the RAL's end event
		 * closes it, so the in-use test above has refused every such
		 * packet first. A buffer the RAL answers as one it does not
		 * hold has nothing left to give back, so the CorePacket goes
		 * either way.
		 */
		(void)rstx_ral_buffer_delete(core->ral, core_packet->pb);
		core_packet->flags &= (uint8_t)~RSTX_CORE_PACKET_F_LIVE;
		core_packet->pb = NULL;
		core_packet->data = NULL;
		status = RSTX_CORE_SUCCESS;
	}
	evt.packet_delete_end.command_status = status;
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(status);
}
