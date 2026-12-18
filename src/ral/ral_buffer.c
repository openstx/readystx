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

/*
 * A schedule command's `packet` is held to the same membership the
 * Buffer Manager's commands are: a live instance of THIS RAL's pool,
 * since a PacketBuffer belongs to the instance that created it.
 */
bool rstx_ral_buffer_live(const struct rstx_ral *ral,
			  const struct rstx_ral_packet_buffer *packet_buffer)
{
	return pool_member_live(ral, packet_buffer);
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
 *    Range `[0, S]` - `rsdu_length` under absolute addressing, the
 *    named region's configured size otherwise, which is its size among the regions `rstx_ral_region_at`
 *    places over the declared partition - the length read off the
 *    PacketBuffer as it stands, or, while a reception into it is
 *    active, off the partition that reception is measured against and
 *    delivered into. A region-relative range past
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
	/*
	 * The length the range is judged against. While a reception into the
	 * buffer is active it is the length the partition that reception is
	 * measured against was declared at - the record its acceptance took -
	 * and not what a client or an earlier reception has written into the
	 * field since, so a prefix a data event reports is a range this
	 * command serves. Otherwise the field as it stands. The regions are
	 * the declared partition's either way, and where the octets lie, and
	 * whose they are, is the buffer's own.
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
		/* The RSDU directly: offset 0 is its first octet and the
		 * bound is `rsdu_length`, whatever region an octet falls in. */
		bound = rec->rsdu_length;
	} else if (!rstx_ral_region_at(ral, rec, addressing_mode, &base,
				       &bound)) {
		return RSTX_RAL_ERROR_INVALID_PARAMETER;
	}
	if (to < from || to > bound) {
		return RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	}
	/* An absolute offset is measured from the `rsdu` reference, a
	 * region-relative one from where the partition puts the region,
	 * and ownership is asked of the offsets into the RSDU that
	 * result. A region lies inside the declared length, so the sum
	 * stays within `rsdu_length`. */
	if (rstx_ral_buffer_owned(ral, pb, (uint16_t)(base + from),
				  (uint16_t)(base + to), reading)) {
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
		 * included, with an RSDU of any length behind it - no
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
			pb->buffer_data_octets = buffer_size;
			/* Where the port places the RSDU, fixed for the
			 * PacketBuffer's lifetime: within the headroom the
			 * margin includes, so a declaration condition 4
			 * admits ends inside `buffer_data`. */
			pb->rsdu = buffer_data + ral->port->rsdu_offset;
			pb->rsdu_length = 0;
			/*
			 * The three region references have no partition
			 * behind them until one is declared, which the
			 * Buffer Manager leaves undefined; the declaration
			 * is their only writer.
			 */
			pb->rsdu_region_unsecured = NULL;
			pb->rsdu_region_authenticated = NULL;
			pb->rsdu_region_encrypted = NULL;
			pb->rsdu_region_unsecured_size = 0;
			pb->rsdu_region_authenticated_size = 0;
			pb->rsdu_region_encrypted_size = 0;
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
	uint16_t octets = packet_buffer->buffer_data_octets;

	/*
	 * The octets first, while the buffer still says where they
	 * are: a RAL that has a cipher sets every octet of
	 * `buffer_data` to zero before releasing it, because a
	 * reception that verified its frame leaves the plaintext
	 * it recovered in `buffer_data`. The caller is free to write
	 * `buffer_size`, the size of `buffer_data`, so those octets
	 * are the most of what the buffer was created with, what any
	 * reception since was accepted into and what the field holds
	 * now. The region is the caller's, and a Core hands the same
	 * pool slot to the next CorePacket it creates. Where no cipher
	 * is bound nothing was ever decrypted and the octets are left
	 * as they are.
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
		if (packet_buffer->buffer_size > octets) {
			octets = packet_buffer->buffer_size;
		}
		memset(packet_buffer->buffer_data, 0, octets);
	}
	/* Clears the region partition with everything else, which
	 * is what the pool slot's next holder needs: a re-created
	 * buffer must arrive unconfigured rather than carrying the
	 * boundaries of one that no longer exists. */
	memset(packet_buffer, 0, sizeof(*packet_buffer));
}

/*
 * The record an accepted reception's range commands read: the client's
 * instance with the length the partition was declared at, which the
 * reception is measured against whatever the field holds, the regions
 * being the declared partition's in every record. Taken at the
 * acceptance; no declaration reaches the buffer while the reception
 * owns it, whatever the caller writes into `buffer_size`, so it stays the partition in effect until the reception's
 * terminal event, from which the field as it stands - the delivered
 * frame's, after a SUCCESS - is read again.
 */
void rstx_ral_buffer_rx_record(struct rstx_ral *ral,
			       const struct rstx_ral_packet_buffer *pb)
{
	ral->rx_packet = *pb;
	ral->rx_packet.rsdu_length = pb->partition_rsdu_len;
}

/*
 * A successful reception's length, and the boundary it moves. The RAL
 * sets `rsdu_length` to the length of the received RSDU, and the last
 * non-empty region of the partition as declared is reduced by the
 * difference between the declared and the received length, the regions
 * ahead of it keeping their declared sizes. The length rules held the
 * RSDU to at most the declaration on every partition and, on a protected
 * one, to at least its clear regions, so the end lies inside the
 * declared last region; an authenticated region that is the last is
 * then the whole RSDU after the unsecured one, and its end does not
 * move. A partition whose three regions are empty has no last region to
 * end.
 */
void rstx_ral_buffer_rx_delivered(struct rstx_ral *ral,
				  struct rstx_ral_packet_buffer *pb,
				  uint16_t rsdu_length)
{
	const uint16_t end = rsdu_length;
	uint16_t unsecured = pb->partition_unsecured_size;
	uint16_t authenticated = pb->partition_authenticated_size;
	uint16_t encrypted = pb->partition_encrypted_size;

	(void)ral;
	pb->rsdu_length = rsdu_length;
	if (encrypted != 0U) {
		encrypted = (uint16_t)(end - unsecured - authenticated);
	} else if (authenticated != 0U) {
		authenticated = (uint16_t)(end - unsecured);
	} else if (unsecured != 0U) {
		unsecured = end;
	}
	pb->rsdu_region_unsecured_size = unsecured;
	pb->rsdu_region_authenticated_size = authenticated;
	pb->rsdu_region_encrypted_size = encrypted;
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
				      uint16_t rsdu_length)
{
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END,
	};

	/*
	 * The refusals are taken in the order the command's description
	 * states them, the first that applies deciding: ownership, then the
	 * numbered conditions of ERROR_INVALID_BUFFER_RANGE, then the
	 * partitions a RAL supports. A stale instance names no PacketBuffer
	 * and is answered ahead of all of them. The numbered conditions all
	 * end with the one status, so their own order decides nothing.
	 */
	const bool sizes_held = (uint32_t)region_unsecured_size +
				region_authenticated_size <= rsdu_length;
	/* A partition is protected where its authenticated or encrypted
	 * region is non-empty (ral-overview.md "RSDU Length"); the
	 * encrypted region is what `rsdu_length` leaves after the two sized
	 * regions, so one of them is non-empty exactly where the unsecured
	 * region does not run to `rsdu_length`. */
	const bool protected_partition =
		(uint32_t)region_unsecured_size != rsdu_length;

	if (!pool_member_live(ral, packet_buffer)) {
		status = RSTX_RAL_ERROR_BUFFER_NOT_FOUND;
	} else if (rstx_ral_buffer_owned(ral, packet_buffer, 0, UINT16_MAX,
					 false)) {
		/*
		 * A partition declared over octets an accepted operation owns
		 * would reinterpret a frame the RAL is in the middle of
		 * writing, so it is refused and the partition standing at the
		 * time keeps working (ral-buffer-manager-service.md
		 * "Ownership of Buffer Data"). The extent asked is every
		 * offset into an RSDU there is, whatever the caller has
		 * written into `buffer_size` since the operation's
		 * acceptance: it reaches whatever a transmission has
		 * committed and is non-empty for the reception that owns all
		 * of the buffer from its acceptance. A transmission that has
		 * committed nothing owns nothing, so a declaration for its
		 * buffer is accepted below; it applies to the operations
		 * scheduled after it, the transmission running from the
		 * record its intake took.
		 */
		status = RSTX_RAL_ERROR_BUFFER_NOT_READY;
	} else if (!sizes_held) {
		/* Condition 1: `rsdu_length` less than
		 * `region_unsecured_size + region_authenticated_size`. */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if (rsdu_length > ral->port->rsdu_max_length) {
		/* Condition 2: `rsdu_length` past `rsduMaxLength`, on every
		 * partition. */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if (protected_partition &&
		   (uint32_t)rsdu_length + rstx_ral_mic_size(ral) >
		   ral->port->rsdu_max_length) {
		/*
		 * Condition 3: a protected partition past
		 * `rsduMaxLength - micSize`. The width is the one `micSize`
		 * holds now; the schedule commands measure the frame again at
		 * their intake against the width it holds then.
		 */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if ((uint32_t)rsdu_length + rstx_ral_buffer_space_margin(ral) >
		   packet_buffer->buffer_size) {
		/*
		 * Condition 4: the RSDU a declaration names has to fit the
		 * buffer less the bufferSpaceMargin this RAL serves. The
		 * margin holds the headroom ahead of the `rsdu` reference - a
		 * port whose RSDU starts past its own margin is refused at the
		 * bind - and the tailroom a MIC takes behind the RSDU wherever
		 * a cipher backend is bound, so a partition accepted here is
		 * one a frame of it arrives into whole.
		 */
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if (ral->port->crypto == NULL && protected_partition) {
		/*
		 * A RAL that has no cipher supports only the partitions
		 * whose authenticated and encrypted regions are empty: it
		 * can produce neither authentication nor encryption, and
		 * accepting a request for either would mean transmitting
		 * unprotected octets a client asked to be protected. A RAL
		 * that binds one supports every partition, a non-empty
		 * authenticated region on every PHY included, whatever its
		 * key state: the scheduling commands check the key. The
		 * paragraph stating it follows the numbered list, so a
		 * protected partition past a bound on a cipherless RAL is
		 * refused for its range.
		 */
		status = RSTX_RAL_ERROR_UNSUPPORTED_PARTITION;
	} else {
		uint8_t *rsdu;

		packet_buffer->rsdu_region_unsecured_size = region_unsecured_size;
		packet_buffer->rsdu_region_authenticated_size = region_authenticated_size;
		packet_buffer->rsdu_region_encrypted_size =
			(uint16_t)(rsdu_length - region_unsecured_size -
				   region_authenticated_size);
		/* The partition as declared, which a successful reception's
		 * moved boundary leaves alone. */
		packet_buffer->partition_unsecured_size = region_unsecured_size;
		packet_buffer->partition_authenticated_size =
			region_authenticated_size;
		packet_buffer->partition_encrypted_size =
			packet_buffer->rsdu_region_encrypted_size;
		packet_buffer->partition_rsdu_len = rsdu_length;
		/*
		 * The field the Buffer Manager gives this command to
		 * write. It is set here rather than at intake because a
		 * refused declaration leaves the partition standing at
		 * whatever it was, and a length written ahead of the
		 * refusal would describe a partition that is not there.
		 * The two sizes above fix the boundaries and the field
		 * fixes the end of the third region, wherever the client
		 * writes it afterwards, while a reception is measured
		 * against the length declared here.
		 */
		packet_buffer->rsdu_length = rsdu_length;
		packet_buffer->region_configured = true;
		/*
		 * Where each declared region starts, so a client can parse
		 * one without arithmetic on the `rsdu` reference. The
		 * declaration is the only writer, and a reference states a
		 * POSITION the partition fixes, not that the octets under it
		 * are valid. The Buffer Manager defines a reference only
		 * where its region is non-empty; a zero-length region's holds
		 * what the same arithmetic gives, which it leaves undefined.
		 * What makes the CONTENT coherent is
		 * `rstx_ral_buffer_ensure_available`.
		 */
		rsdu = packet_buffer->rsdu;
		packet_buffer->rsdu_region_unsecured = rsdu;
		packet_buffer->rsdu_region_authenticated =
			rsdu + region_unsecured_size;
		packet_buffer->rsdu_region_encrypted =
			rsdu + region_unsecured_size + region_authenticated_size;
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
