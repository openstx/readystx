/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL Buffer Manager (ral-buffer-manager-service.md)
 *
 * GPPB only: PacketBuffer instances are metadata slots in a static
 * pool inside struct rstx_ral; the octet regions are always
 * caller-provided. Ensure_Available and Mark_Touched move no octets,
 * TCPB creation fails and TCPB capacity reads 0.
 *
 * The three-region partition is declared here and produced by the
 * cipher one file over. Which partitions are accepted follows from
 * whether the image binds a cipher at all: with none the only partition
 * accepted is the unsecured one; with one, every partition is accepted
 * on every PHY, whatever the key state - the key is checked by the
 * schedules, for a partition that protects a region - and a buffer is
 * secured exactly where its partition protects a region. Either way the
 * two range commands validate rather than merely succeed, and what they
 * validate is not GPPB-specific; a range that passes their numbered
 * conditions is served, a protected one included, because what a
 * reception leaves in a protected region is plaintext it verified or
 * deciphered at a data event, and no octet it decrypted outlives a
 * reception that failed.
 */

#include <string.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#include "ral_private.h"

/**
 * @brief Find a free slot of the PacketBuffer pool.
 *
 * A slot is free when no live instance occupies it. An instance an
 * active operation uses is never deleted, so a live instance is
 * the only thing that holds a slot.
 *
 * @param ral The RAL instance.
 * @return The first slot no live instance occupies, or NULL where every slot is
 *         taken.
 */
static struct rstx_ral_packet_buffer *pool_find_free(struct rstx_ral *ral)
{
	for (int i = 0; i < RSTX_RAL_BUFFER_POOL_SIZE; i++) {
		struct rstx_ral_packet_buffer *pb = &ral->buffer_pool[i];

		if (!pb->in_use) {
			return pb;
		}
	}
	return NULL;
}

/**
 * @brief Whether a pointer is a live PacketBuffer instance of this RAL.
 *
 * Only pointers to live pool slots are valid PacketBuffer instances.
 *
 * @param ral The RAL instance.
 * @param packet_buffer The pointer a command was given.
 * @return True where it names a pool slot a live instance occupies.
 */
static bool pool_member_live(const struct rstx_ral *ral,
			     const struct rstx_ral_packet_buffer *packet_buffer)
{
	for (int i = 0; i < RSTX_RAL_BUFFER_POOL_SIZE; i++) {
		if (&ral->buffer_pool[i] == packet_buffer) {
			return packet_buffer->in_use;
		}
	}
	return false;
}

/**
 * @brief Clip an offset into the PSDU to the room `buffer_data` holds.
 *
 * Where an offset into the PSDU lies against the room `buffer_data`
 * holds behind the `psdu` reference, where the ownership question is
 * asked: the octets an operation owns are octets of `buffer_data`,
 * so the question is asked over that room alone.
 *
 * @param pb The PacketBuffer.
 * @param at The offset into the PSDU.
 * @return @p at, or the room where @p at lies past it.
 */
static uint16_t room_at(const struct rstx_ral_packet_buffer *pb, uint32_t at)
{
	const uint16_t room = rstx_ral_psdu_room(pb);

	return at > room ? room : (uint16_t)at;
}

/**
 * @brief The status a range command's conditions give a range.
 *
 * The conditions both range commands evaluate before they complete -
 * each command's numbered list in the Buffer Manager - taken in the
 * order the list numbers them, the first that applies deciding the
 * status:
 *
 * 1. no partition declared, whatever the addressing mode;
 * 2. `to < from`, or `to` past the bound `S` of the parameters' Valid
 *    Range `[0, S]` - `psdu_length - F` under absolute addressing, `F`
 *    being the FCS the PSDU carries, the named region's configured size
 *    otherwise, which is its size among the regions `rstx_ral_region_at`
 *    places - both read off the PacketBuffer as it stands, or, while a
 *    reception into it is active, off the partition that reception is
 *    measured against and delivered into. A region-relative range past
 *    its region is refused rather than truncated or spilled into the
 *    next one, and `from = to = S` lies inside both ranges and is well
 *    formed;
 * 3. any octet of the range the RAL's. `reading` carries the
 *    exception a read of an early-reported prefix takes, which a
 *    report of a write does not.
 *
 * Two refusals are this RAL's and sit outside the list. A stale
 * instance names no PacketBuffer and is answered first. A mode value
 * outside the parameter's Valid Range names no region, so there is no
 * `S` to judge the range against: it is refused for the parameter,
 * below the missing partition and ahead of the range.
 * `rstx_ral_region_at`'s switch is exhaustive over the enumeration, so
 * a region added to it fails the build rather than arriving there.
 *
 * @param ral The RAL instance.
 * @param pb The PacketBuffer the command names.
 * @param addressing_mode The region the range is relative to, or absolute
 *                        addressing.
 * @param from The first offset of the range.
 * @param to The last offset of the range.
 * @param reading Whether the command asks in order to read the range.
 * @return SUCCESS where no condition applies, otherwise the status of the first
 *         that does.
 */
static enum rstx_ral_status range_status(const struct rstx_ral *ral,
					 const struct rstx_ral_packet_buffer *pb,
					 enum rstx_ral_buffer_region addressing_mode,
					 uint16_t from, uint16_t to, bool reading)
{
	uint16_t base = 0U;
	uint16_t bound = 0U;
	uint32_t origin;
	/*
	 * The length and the region sizes the range is judged against. While
	 * a reception into the buffer is active they are the partition that
	 * reception is measured against and delivers into, as declared - the
	 * record its acceptance took - and not what a client or an earlier
	 * reception has written into the fields since, so a prefix a data
	 * event reports is a range this command serves. Otherwise the fields
	 * as they stand. Where the octets lie, and whose they are, is the
	 * buffer's own either way.
	 */
	const struct rstx_ral_packet_buffer *rec =
		(ral->active_packet == pb &&
		 ral->active_cmd == RSTX_RAL_CMD_RX_SCHEDULE) ?
		&ral->rx_packet : pb;

	if (!pool_member_live(ral, pb)) {
		return RSTX_RAL_ERROR_BUFFER_NOT_FOUND;
	}
	if (!pb->region_configured) {
		return RSTX_RAL_ERROR_REGION_NOT_CONFIGURED;
	}
	if (addressing_mode == RSTX_RAL_BUFFER_REGION_ABSOLUTE) {
		/* The PSDU directly: offset 0 is its first octet and the
		 * bound is the frame content's end, `psdu_length - F`,
		 * whatever region an octet falls in - the FCS is no octet a
		 * client addresses. A `psdu_length` a client set below `F`
		 * leaves `[0, S]` empty, so no range is well formed. */
		const uint16_t fcs = rstx_ral_psdu_fcs_len(ral);

		if (rec->psdu_length < fcs) {
			return RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
		}
		bound = (uint16_t)(rec->psdu_length - fcs);
	} else if (!rstx_ral_region_at(ral, rec, addressing_mode, &base,
				       &bound)) {
		return RSTX_RAL_ERROR_INVALID_PARAMETER;
	}
	if (to < from || to > bound) {
		return RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	}
	/* An absolute offset is measured from the `psdu` reference, a
	 * region-relative one from where the partition puts the region,
	 * and ownership is asked of the offsets into the PSDU that
	 * result. */
	origin = base;
	if (rstx_ral_buffer_owned(ral, pb, room_at(pb, origin + from),
				  room_at(pb, origin + to), reading)) {
		return RSTX_RAL_ERROR_DATA_NOT_READY;
	}
	return RSTX_RAL_SUCCESS;
}

int rstx_ral_buffer_create(struct rstx_ral *ral,
			   enum rstx_ral_buffer_type buffer_type,
			   uint8_t *buffer_data, uint16_t buffer_size)
{
	enum rstx_ral_status status;
	struct rstx_ral_packet_buffer *pb = NULL;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_CREATE_END,
	};

	if (buffer_type == RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED &&
	    buffer_size > 0U) {
		/* TCPB rule 1, judged first, against the capacity this RAL
		 * reports, which is 0: a TCPB of an octet or more has no
		 * radio buffer space. */
		status = RSTX_RAL_ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE;
	} else if ((buffer_type == RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED ||
		    buffer_type == RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE) &&
		   buffer_size < rstx_ral_buffer_space_margin(ral)) {
		/* A buffer of either type that cannot hold the
		 * bufferSpaceMargin this RAL serves, the image's MIC
		 * included, with a PSDU of any length behind it - no
		 * octets being one of them, so the margin alone is the
		 * minimal buffer - where rule 1 has not refused it. */
		status = RSTX_RAL_ERROR_INVALID_PARAMETER;
	} else if (buffer_type == RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED) {
		/* A TCPB neither refusal above reaches - size 0 where the
		 * margin is 0 - is still one a RAL providing GPPBs only does
		 * not create. */
		status = RSTX_RAL_ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE;
	} else if (buffer_type != RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE ||
		   buffer_data == NULL) {
		/* A type naming no specialization or no octets at all.
		 * Every refusal comes before the pool is consulted, so
		 * nothing is taken. */
		status = RSTX_RAL_ERROR_INVALID_PARAMETER;
	} else {
		pb = pool_find_free(ral);
		if (pb == NULL) {
			status = RSTX_RAL_ERROR_BUFFER_POOL_EXHAUSTED;
		} else {
			pb->buffer_type =
				(uint8_t)RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE;
			pb->buffer_data = buffer_data;
			pb->buffer_size = buffer_size;
			/* Where the port places the PSDU, fixed for the
			 * PacketBuffer's lifetime. */
			pb->psdu = buffer_data + ral->port->psdu_offset;
			pb->psdu_length = 0;
			/*
			 * The three region references have no partition
			 * behind them until one is declared, which the
			 * Buffer Manager leaves undefined; the declaration
			 * is their only writer.
			 */
			pb->psdu_region_unsecured = NULL;
			pb->psdu_region_authenticated = NULL;
			pb->psdu_region_encrypted = NULL;
			pb->psdu_region_unsecured_size = 0;
			pb->psdu_region_authenticated_size = 0;
			pb->psdu_region_encrypted_size = 0;
			pb->partition_unsecured_size = 0;
			pb->partition_authenticated_size = 0;
			pb->partition_encrypted_size = 0;
			pb->in_use = true;
			status = RSTX_RAL_SUCCESS;
		}
	}

	evt.buffer_create_end.command_status = status;
	evt.buffer_create_end.packet_buffer =
		(status == RSTX_RAL_SUCCESS) ? pb : NULL;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

void rstx_ral_buffer_release(struct rstx_ral *ral,
			     struct rstx_ral_packet_buffer *packet_buffer)
{
	/*
	 * The octets first, while the buffer still says where they
	 * are: a RAL that has a cipher sets every octet of
	 * `buffer_data` to zero before releasing it, because a
	 * reception that verified its frame leaves the plaintext
	 * it recovered in `buffer_data`. The region is the
	 * caller's, and a Core hands the same pool slot to the
	 * next CorePacket it creates. Where no cipher is bound
	 * nothing was ever decrypted and the octets are left as
	 * they are.
	 *
	 * "Has a cipher" is read off the IMAGE - a cipher backend
	 * is linked or it is not - and deliberately not off the
	 * `rstx_ral_crypto_armed` the rest of this file asks.
	 * Armed is run-time state that can go false again, and a
	 * rule about not handing back a decryption may not have
	 * an order in which the buffer holding one is released
	 * unswept.
	 */
	if (ral->port->crypto != NULL &&
	    packet_buffer->buffer_data != NULL) {
		memset(packet_buffer->buffer_data, 0,
		       packet_buffer->buffer_size);
	}
	/* Clears the region partition with everything else, which
	 * is what the pool slot's next holder needs: a re-created
	 * buffer must arrive unconfigured rather than carrying the
	 * boundaries of one that no longer exists. */
	memset(packet_buffer, 0, sizeof(*packet_buffer));
}

/*
 * The record an accepted reception's range commands read: the client's
 * instance with the length and the three region sizes the partition was
 * declared with, which the reception is measured against and delivers
 * into whatever the fields hold. Taken at the acceptance; no
 * declaration reaches the buffer while the reception owns it, so it
 * stays the partition in effect until the reception's terminal event,
 * from which the fields as they stand - the delivered frame's, after a
 * SUCCESS - are read again.
 */
void rstx_ral_buffer_rx_record(struct rstx_ral *ral,
			       const struct rstx_ral_packet_buffer *pb)
{
	ral->rx_packet = *pb;
	ral->rx_packet.psdu_length = pb->partition_psdu_len;
	ral->rx_packet.psdu_region_unsecured_size = pb->partition_unsecured_size;
	ral->rx_packet.psdu_region_authenticated_size =
		pb->partition_authenticated_size;
	ral->rx_packet.psdu_region_encrypted_size =
		pb->partition_encrypted_size;
}

/*
 * A successful reception's length, and the boundary it moves. The RAL
 * sets `psdu_length` to `W - M`, the frame less the MIC it removed, and
 * the last non-empty region of the partition as declared then ends at
 * `psdu_length - F`, the regions ahead of it keeping their declared
 * sizes. The length rules held the frame to at most the declaration on
 * every partition and, on a protected one, to at least its clear regions
 * and its FCS, so the end lies inside the declared last region; an
 * authenticated region that is the last is then the whole frame content
 * after the unsecured one, and its end does not move. A partition whose
 * three regions are empty has no last region to end.
 */
void rstx_ral_buffer_rx_delivered(struct rstx_ral *ral,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t psdu_length)
{
	const uint16_t end = (uint16_t)(psdu_length - rstx_ral_psdu_fcs_len(ral));
	uint16_t unsecured = pb->partition_unsecured_size;
	uint16_t authenticated = pb->partition_authenticated_size;
	uint16_t encrypted = pb->partition_encrypted_size;

	pb->psdu_length = psdu_length;
	if (encrypted != 0U) {
		encrypted = (uint16_t)(end - unsecured - authenticated);
	} else if (authenticated != 0U) {
		authenticated = (uint16_t)(end - unsecured);
	} else if (unsecured != 0U) {
		unsecured = end;
	}
	pb->psdu_region_unsecured_size = unsecured;
	pb->psdu_region_authenticated_size = authenticated;
	pb->psdu_region_encrypted_size = encrypted;
}

int rstx_ral_buffer_delete(struct rstx_ral *ral,
			   struct rstx_ral_packet_buffer *packet_buffer)
{
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_DELETE_END,
	};

	if (!pool_member_live(ral, packet_buffer)) {
		status = RSTX_RAL_ERROR_BUFFER_NOT_FOUND;
	} else if (rstx_ral_has_active(ral) &&
		   ral->active_packet == packet_buffer) {
		/*
		 * The buffer an active Rx_Schedule or Tx_Schedule uses is
		 * refused and stays exactly as it is. The command is
		 * active from its acceptance until its end event, and the
		 * lifecycle closes before that event is emitted, so a
		 * delete issued from inside the terminal event is not
		 * refused.
		 */
		status = RSTX_RAL_ERROR_BUFFER_NOT_READY;
	} else {
		rstx_ral_buffer_release(ral, packet_buffer);
		status = RSTX_RAL_SUCCESS;
	}

	evt.buffer_delete_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_buffer_configure_regions(struct rstx_ral *ral,
				      struct rstx_ral_packet_buffer *packet_buffer,
				      uint16_t region_unsecured_size, uint16_t region_authenticated_size,
				      uint16_t psdu_length)
{
	enum rstx_ral_status status;
	/*
	 * The frame check sequence a PHY counts inside its PSDU, which is
	 * the PSDU's last octets and lies in none of the three regions: the
	 * port computes it and no client supplies it, so the third region
	 * ends that many octets short of `psdu_length`.
	 */
	const uint16_t fcs = rstx_ral_psdu_fcs_len(ral);
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END,
	};

	/*
	 * The refusal paragraphs are taken in the order the command's
	 * description states them, the first that applies deciding:
	 * ownership, then the buffer fit, then the partitions a RAL
	 * supports, then the PHY's bound on a protected partition and its
	 * MIC. A stale instance names no PacketBuffer and is answered
	 * ahead of all of them. Sizes that describe no partition are this
	 * RAL's refusal and sit where the first paragraph needing a
	 * partition is: the fit reads `psdu_length` alone, and what a RAL
	 * supports is judged over the regions the sizes describe.
	 */
	if (!pool_member_live(ral, packet_buffer)) {
		status = RSTX_RAL_ERROR_BUFFER_NOT_FOUND;
	} else if (rstx_ral_buffer_owned(ral, packet_buffer, 0,
					 packet_buffer->buffer_size, false)) {
		/*
		 * A partition declared over octets an accepted operation owns
		 * would reinterpret a frame the RAL is in the middle of
		 * writing, so it is refused and the partition standing at the
		 * time keeps working (ral-buffer-manager-service.md
		 * "Ownership of Buffer Data"). The extent asked is every
		 * offset into the PSDU the buffer could hold, which reaches
		 * whatever a transmission has committed and is non-empty for
		 * the reception that owns all of it. A transmission that has
		 * committed nothing owns nothing, so a declaration for its
		 * buffer is accepted below; it applies to the operations
		 * scheduled after it, the transmission running from the
		 * record its intake took.
		 */
		status = RSTX_RAL_ERROR_BUFFER_NOT_READY;
	} else if ((uint32_t)psdu_length + rstx_ral_buffer_space_margin(ral) >
		   packet_buffer->buffer_size) {
		/*
		 * The PSDU a declaration names has to fit the buffer less
		 * the bufferSpaceMargin this RAL serves. The margin holds
		 * the headroom ahead of the `psdu` reference - a port whose
		 * PSDU starts past its own margin is refused at the bind -
		 * and the tailroom a MIC takes behind the PSDU wherever a
		 * cipher backend is bound, so a partition accepted here is
		 * one a frame of it arrives into whole.
		 */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if ((uint32_t)region_unsecured_size + region_authenticated_size +
		   fcs > psdu_length) {
		/* The two sizes have to fit inside the PSDU that contains
		 * them, or they describe no partition at all. The document
		 * states that as a parameter range and gives the command no
		 * status for breaking it, so this binding's status answers
		 * it. Nor may they reach the frame check sequence at the
		 * PSDU's end, which no region holds: sizes reaching into it
		 * describe no partition of this PHY's PSDU either. One
		 * comparison holds both, since the second bound contains the
		 * first. */
		status = RSTX_RAL_ERROR_INVALID_PARAMETER;
	} else if (ral->port->crypto == NULL &&
		   (uint32_t)region_unsecured_size + fcs != psdu_length) {
		/*
		 * A RAL that has no cipher supports only the partitions
		 * whose authenticated and encrypted regions are empty: it
		 * can produce neither authentication nor encryption, and
		 * accepting a request for either would mean transmitting
		 * unprotected octets a client asked to be protected. The
		 * encrypted region is what the declared length leaves after
		 * the two sized regions and a frame check sequence the PSDU
		 * counts, so it is empty exactly where the unsecured region
		 * runs to that sequence. A RAL that binds one supports
		 * every partition, a non-empty authenticated region on
		 * every PHY included, whatever its key state: the
		 * scheduling commands check the key.
		 */
		status = RSTX_RAL_ERROR_UNSUPPORTED_PARTITION;
	} else if ((uint32_t)region_unsecured_size + fcs != psdu_length &&
		   (uint32_t)psdu_length + rstx_ral_mic_size(ral) >
		   ral->port->phy_max_psdu_length) {
		/*
		 * A partition with a non-empty authenticated or encrypted
		 * region puts a MIC of `micSize` octets on air behind the
		 * PSDU, and the two together may not exceed the PHY's
		 * maximum. The two protected regions together are what the
		 * PSDU leaves after the unsecured region and the frame check
		 * sequence, so one of them is non-empty exactly where the
		 * unsecured region does not run to that sequence, as for the
		 * refusal above. An unprotected partition is not measured
		 * against the maximum here: the schedule commands' item 4
		 * bounds its frame. The width is the one `micSize` holds now;
		 * the schedule commands measure the frame again at their
		 * intake against the width it holds then.
		 */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else {
		uint8_t *psdu;

		packet_buffer->psdu_region_unsecured_size = region_unsecured_size;
		packet_buffer->psdu_region_authenticated_size = region_authenticated_size;
		packet_buffer->psdu_region_encrypted_size =
			(uint16_t)(psdu_length - fcs - region_unsecured_size -
				   region_authenticated_size);
		/* The partition as declared, which a successful reception's
		 * moved boundary leaves alone. */
		packet_buffer->partition_unsecured_size = region_unsecured_size;
		packet_buffer->partition_authenticated_size =
			region_authenticated_size;
		packet_buffer->partition_encrypted_size =
			packet_buffer->psdu_region_encrypted_size;
		packet_buffer->partition_psdu_len = psdu_length;
		/*
		 * The field the Buffer Manager gives this command to
		 * write. It is set here rather than at intake because a
		 * refused declaration leaves the partition standing at
		 * whatever it was, and a length written ahead of the
		 * refusal would describe a partition that is not there.
		 * The two sizes above fix the boundaries and the field
		 * fixes the end of the third region, whatever length the
		 * client writes into it afterwards; only a reception is
		 * measured against the length declared here.
		 */
		packet_buffer->psdu_length = psdu_length;
		packet_buffer->region_configured = true;
		/*
		 * Where each declared region starts, so a client can parse
		 * one without arithmetic on the `psdu` reference. The
		 * declaration is the only writer, and a reference states a
		 * POSITION the partition fixes, not that the octets under it
		 * are valid. The Buffer Manager defines a reference only
		 * where its region is non-empty; a zero-length region's holds
		 * what the same arithmetic gives, which it leaves undefined.
		 * What makes the CONTENT coherent is
		 * `rstx_ral_buffer_ensure_available`.
		 */
		psdu = packet_buffer->psdu;
		packet_buffer->psdu_region_unsecured = psdu;
		packet_buffer->psdu_region_authenticated =
			psdu + region_unsecured_size;
		packet_buffer->psdu_region_encrypted =
			psdu + region_unsecured_size + region_authenticated_size;
		status = RSTX_RAL_SUCCESS;
	}

	evt.buffer_configure_regions_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_buffer_ensure_available(struct rstx_ral *ral,
				     struct rstx_ral_packet_buffer *packet_buffer,
				     enum rstx_ral_buffer_region addressing_mode,
				     uint16_t from, uint16_t to)
{
	/*
	 * The numbered conditions decide, and otherwise the range is made
	 * available and the command answers SUCCESS, whatever region it
	 * names: a range of a protected region is plaintext the reception
	 * verified or deciphered at the data event that released it, and a
	 * reception that did not end SUCCESS left no octet it decrypted
	 * behind it. The range a data event released is read before its
	 * frame is verified, which the RAL guarantees nothing about and
	 * does not refuse.
	 */
	enum rstx_ral_status status = range_status(ral, packet_buffer,
						   addressing_mode, from, to,
						   true);
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END,
	};

	evt.buffer_ensure_available_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_buffer_mark_touched(struct rstx_ral *ral,
				 struct rstx_ral_packet_buffer *packet_buffer,
				 enum rstx_ral_buffer_region addressing_mode,
				 uint16_t from, uint16_t to)
{
	/*
	 * Naming a region is how a client states what protection the
	 * octets require. The command reports a write, so its
	 * ownership refusal takes no exception for a prefix a
	 * reception has reported early: the report makes those octets
	 * readable, and they stay the reception's.
	 */
	enum rstx_ral_status status = range_status(ral, packet_buffer,
						   addressing_mode, from, to,
						   false);
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END,
		.buffer_mark_touched_end = {
			.command_status = status,
		},
	};

	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_buffer_get_tcpb_available_capacity(struct rstx_ral *ral)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END,
		.buffer_get_tcpb_capacity_end = {
			.command_status = RSTX_RAL_SUCCESS,
			.capacity = 0, /* No TCPB support */
		},
	};

	rstx_ral_emit(ral, &evt);
	return 0;
}
