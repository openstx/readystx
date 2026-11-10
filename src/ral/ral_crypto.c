/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL frame security (ral-security-service.md)
 *
 * The RAL Security Service's commands and the cipher sites: the point of
 * commit on the way out (ral-buffer-manager-service.md "Coherence and the
 * point of commit"), and on the way in the data events whose range
 * reaches the encrypted region and the close of the reception. Everything
 * hardware-specific is behind struct rstx_ral_crypto_backend; a port that
 * binds none makes a RAL that has no cipher, which ends every command of
 * the service ERROR_UNSUPPORTED.
 */

#include <stdint.h>
#include <string.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#include "ral_private.h"

/**
 * @brief Octets of the two clear regions of the declared partition.
 *
 * The clear regions of the partition as declared: what the cipher
 * authenticates without enciphering and what it leaves alone, ahead of
 * the encrypted region it transforms.
 *
 * @param pb The PacketBuffer.
 * @return The unsecured and authenticated sizes together.
 */
static uint16_t clear_of(const struct rstx_ral_packet_buffer *pb)
{
	return (uint16_t)(pb->partition_unsecured_size +
			  pb->partition_authenticated_size);
}

/**
 * @brief Place the authenticated and encrypted regions of a PSDU.
 *
 * The three regions of a PSDU of `len` octets, as the declared
 * partition places them. The MIC is not one of them and `len` does not
 * count it: it follows the third region on air. `fcs` is the frame
 * check sequence the PHY counts inside its PSDU, which `len` does
 * count and which is the PSDU's last octets and in no region, so the
 * third region ends that many octets short of `len`.
 *
 * Returns false for a length that cannot hold the two regions the
 * partition fixes by size and that sequence, which is a frame this
 * partition does not describe rather than a frame that failed to
 * verify.
 *
 * @param pb The PacketBuffer whose partition is read.
 * @param len The PSDU length, not counting the MIC.
 * @param fcs Octets of frame check sequence the PSDU ends with.
 * @param tail Octets `buffer_data` must hold past @p len.
 * @param aad Set to the authenticated region.
 * @param aad_len Set to its octets.
 * @param body Set to the encrypted region.
 * @param body_len Set to its octets.
 * @return False for a length the partition does not describe or the buffer
 *         cannot hold.
 */
static bool regions_of(const struct rstx_ral_packet_buffer *pb, uint16_t len,
		       uint16_t fcs, uint16_t tail, uint8_t **aad,
		       uint16_t *aad_len, uint8_t **body, uint16_t *body_len)
{
	uint8_t *psdu = pb->psdu;
	uint32_t clear = clear_of(pb);

	if (clear + fcs > len) {
		return false;
	}
	/*
	 * The cipher reads these octets and, on the way in, writes over
	 * them, which is what makes this check different from the ones
	 * the Executor already does on the same lengths. On the way out
	 * `len` is the `psdu_length` of the record the intake took, which
	 * the transmit intake bounded by the buffer and nothing moves
	 * after it; on the way in it is the received length, which
	 * belongs to the port and is not re-checked between the length
	 * rules that validated it and the cipher. `tail` is what
	 * `buffer_data` holds past `len`: nothing on the way out, where
	 * the seal leaves the MIC where the port transmits from, and the
	 * received MIC on the way in.
	 */
	if ((uint32_t)len + tail > rstx_ral_psdu_room(pb)) {
		return false;
	}
	*aad = psdu + pb->partition_unsecured_size;
	*aad_len = pb->partition_authenticated_size;
	*body = psdu + clear;
	*body_len = (uint16_t)(len - fcs - clear);
	return true;
}

/**
 * @brief The PSDU's first octet.
 *
 * The PSDU's first octet, which is where the frame's clear region
 * begins and what a port composing the frame is handed.
 *
 * @param pb The PacketBuffer.
 * @return The `psdu` reference.
 */
static uint8_t *psdu_of(const struct rstx_ral_packet_buffer *pb)
{
	return pb->psdu;
}

/*
 * Run the active transmission's cipher over what is committed now:
 * encrypt the octets of `BUFFER_REGION_ENCRYPTED` committed so far,
 * authenticate them and `BUFFER_REGION_AUTHENTICATED` as far as they are
 * committed, and place the frame and, once it is whole, the MIC where
 * the port transmits from.
 *
 * Called at every command that commits part of a protected
 * transmission's inputs: the `RAL_Tx_Schedule_Command` intake, every
 * `RAL_Tx_Data_Commit_Command` that moves the commit position, and the
 * `RAL_Nonce_Commit_Command`. Each call places the clear octets
 * committed since the last, which go on air as written and need no
 * nonce; and once the nonce is committed it runs the cipher over the
 * frame content committed since the last run - the command that commits
 * the nonce over everything committed before it - since the RAL MUST
 * NOT use a nonce that is not yet committed. The command that completes
 * the frame content with the nonce committed, or the nonce with the
 * frame content committed in full, is the one whose run takes the tag.
 * So each frame-content octet is protected at the command that
 * completes its pair, and no octet is read before it is committed: the
 * caller may still write those.
 *
 * It writes no octet of the caller's PSDU and does not write
 * `psdu_length`: the MIC is not one of the three regions and the field
 * does not count it, so the PSDU the port airs is the one the client set
 * and the MIC follows it. What the port does not hold final when its
 * radio reaches it is a deadline missed, judged there.
 */
enum rstx_ral_status rstx_ral_crypto_seal(struct rstx_ral *ral,
					  bool *composed)
{
	/* The transmission's record of its buffer, taken at its acceptance:
	 * the partition the cipher runs over is the one the intake judged,
	 * whatever has been declared for the client's instance since. */
	const struct rstx_ral_packet_buffer *pb = &ral->tx_packet;
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	/* What the cipher covers is the PSDU `psdu_length` states, less a
	 * frame check sequence its PHY counts inside it, which the port
	 * computes after the MIC. */
	const uint16_t plain_len = pb->psdu_length;
	const uint16_t fcs = rstx_ral_psdu_fcs_len(ral);
	uint8_t *aad, *body;
	uint16_t aad_len, body_len;
	uint16_t clear_len;
	uint16_t clear_to;
	const uint16_t committed = ral->commit_pos;

	*composed = false;
	if (!rstx_ral_port_secured(pb)) {
		/* An unsecured buffer: its partition's authenticated and
		 * encrypted regions are both empty, so no octet is protected,
		 * no MIC is computed and none goes on air, on a RAL that has
		 * a cipher as on one that has none. */
		return RSTX_RAL_SUCCESS;
	}
	/*
	 * Both failure arms are the cipher failing - a length the
	 * declared partition does not describe and an engine that refused
	 * - and report ERROR_ENCRYPTION_FAILED, which keeps them apart
	 * from the ERROR_NOT_ALLOWED a misordered call is answered with.
	 * The caller ends the transmission with it immediately after the
	 * event of the command that ran the cipher has been delivered.
	 * The key is not a question here: the schedule rejected a
	 * protected transmission issued without one, the partition this
	 * reads is the one that schedule judged, which no later
	 * declaration reaches, and no key is installed, removed or
	 * withdrawn while the transmission is PENDING or RUNNING.
	 */
	if (!regions_of(pb, plain_len, fcs, 0u, &aad, &aad_len,
			&body, &body_len)) {
		return RSTX_RAL_ERROR_ENCRYPTION_FAILED;
	}
	clear_len = clear_of(pb);
	/*
	 * The clear octets committed since the last call go where the port
	 * transmits from first, nonce or none: the radio reads the frame
	 * front to back, and a clear octet airs as the client wrote it, so
	 * it is final the moment it is in place and due at its own
	 * deadline.
	 */
	clear_to = (committed < clear_len) ? committed : clear_len;
	if (clear_to > ral->tx_clear_staged) {
		cr->seal_clear(ral->port, psdu_of(pb), ral->tx_clear_staged,
			       clear_to);
		ral->tx_clear_staged = clear_to;
	}
	/*
	 * The cipher runs once the nonce is committed - the run at the
	 * nonce's commit covers everything committed before it - and again
	 * at each command that commits more. The tag is `micSize` octets,
	 * the width the instance holds now: no Set reaches it while this
	 * transmission is active, so it is the width the intake measured the
	 * frame against and the port armed the PHY length for. The nonce is
	 * the one read at its commit, used as it was given. The backend
	 * issues no RAL command from inside a run (`struct
	 * rstx_ral_crypto_backend`), so what is committed when the run
	 * starts is what it covers.
	 */
	if (!ral->nonce_valid ||
	    (ral->tx_ciphered && ral->tx_ciphered_to == committed)) {
		return RSTX_RAL_SUCCESS;
	}
	ral->tx_ciphered = true;
	ral->tx_ciphered_to = committed;
	if (cr->seal(ral->port, ral->op_nonce, aad_len ? aad : NULL, aad_len,
		     body, body_len, clear_len, ral->mic_size, committed,
		     &ral->tx_seal) != 0) {
		/*
		 * Refused, with the client's buffer exactly as the client
		 * wrote it: the cipher reads the body as an input and writes
		 * its output where the port transmits from, so an engine that
		 * stopped part-way left its half-work in the port's storage
		 * and nothing of the caller's. There is no residue to report
		 * and no latch: the transmission ends with this refusal, and
		 * the next one from this buffer runs the cipher from the same
		 * input and builds the same frame.
		 */
		return RSTX_RAL_ERROR_ENCRYPTION_FAILED;
	}

	/*
	 * A run over the whole frame content that returned completes the
	 * frame where the port transmits from - its integrity code taken
	 * behind the body - and nothing of `buffer_data` is read again, so
	 * this run makes the return due, for the command that ran it to
	 * emit after its own event. A run that failed composed nothing and
	 * makes nothing due; there is one such run per transmission, since
	 * a command that commits nothing new runs none.
	 */
	if (committed == rstx_ral_frame_content_len(ral, pb)) {
		ral->tx_release_due = true;
		*composed = true;
	}

	/*
	 * Neither `psdu_length` nor the commit position moves. The MIC is
	 * no frame-content octet, so it is not one a client commit has to
	 * reach: the commit position is set at the transmission's
	 * acceptance and moved by a successful commit, and by nothing
	 * else. What the commit deadline compares against is the end of
	 * the frame content, which the port reads where it judges it.
	 */
	return RSTX_RAL_SUCCESS;
}

/*
 * Close the transmit lifecycle's cipher state.
 *
 * Nothing here can fail, and that is most of what the out-of-place seal
 * buys. The cipher transforms no octet of the caller's PSDU - it reads
 * the client's plaintext and leaves the sealed frame where the port
 * transmits from - and writes no field of the caller's buffer, so there
 * is nothing to undo and no engine to ask. What is left is the record
 * of how far it got, so the next transmission from any buffer runs it
 * afresh; its keystream block and its chain are secret material and
 * belong to the operation closing here, so the next operation's cipher,
 * under another nonce, starts from nothing.
 */
void rstx_ral_crypto_close(struct rstx_ral *ral)
{
	ral->tx_clear_staged = 0U;
	ral->tx_ciphered = false;
	ral->tx_ciphered_to = 0U;
	ral->tx_nonce_pos = 0U;
	ral->tx_nonce_explicit = false;
	memset(&ral->tx_seal, 0, sizeof(ral->tx_seal));
	/* The reception's carried keystream block is secret material and
	 * belongs to the operation closing here. */
	memset(&ral->rx_keystream, 0, sizeof(ral->rx_keystream));
}

/**
 * @brief Octets of the encrypted region a received frame carries.
 *
 * Octets of the encrypted region a frame of `air_len` octets on air
 * carries: its frame content, `W - M - F`, less the clear regions, and
 * never past the region the partition declared. The octets behind them
 * on air are the MIC and the FCS, which no keystream touches.
 *
 * @param ral The RAL instance.
 * @param pb The reception's PacketBuffer.
 * @param air_len The frame's length on air.
 * @return The octets, at most the declared encrypted region.
 */
static uint16_t rx_body_len(const struct rstx_ral *ral,
			    const struct rstx_ral_packet_buffer *pb,
			    uint16_t air_len)
{
	uint32_t ahead = (uint32_t)clear_of(pb) + ral->mic_size +
			 rstx_ral_psdu_fcs_len(ral);
	uint32_t body;

	if (air_len <= ahead) {
		return 0U;
	}
	body = air_len - ahead;
	if (body > pb->partition_encrypted_size) {
		body = pb->partition_encrypted_size;
	}
	return (uint16_t)body;
}

/*
 * Make the range [0, psdu_index] of the active reception plain before
 * the data event that reports it is emitted.
 *
 * The clear regions arrive as they were sent, so only the encrypted
 * region has anything to recover: its octets in the range are
 * deciphered in place with the cipher's counter stage, the keystream
 * the conclusion would apply to them, ahead of the integrity check,
 * which needs the whole frame and stays the conclusion's. Through the
 * reported octet and NO FURTHER, because every octet past it is one the
 * radio may not have written yet: a keystream applied to an octet the
 * radio then writes over is lost, the frame's own octet stands
 * enciphered where the conclusion counts it deciphered, and a sound
 * frame fails its tag. Each octet is deciphered once: the count of
 * those already recovered carries from one event to the next, and to
 * the conclusion and the erasure (`rx_deciphered`).
 *
 * The nonce has to be committed, since the RAL uses no value that is not;
 * where it is not, the range cannot be made plain yet and the caller
 * holds the event back.
 */
enum rstx_ral_rx_reveal rstx_ral_crypto_rx_reveal(struct rstx_ral *ral,
						  uint16_t psdu_index,
						  uint16_t air_len)
{
	struct rstx_ral_packet_buffer *pb = ral->active_packet;
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	const uint32_t clear = clear_of(pb);
	uint32_t to;

	/*
	 * A RAL that has no cipher secures nothing, and an unsecured
	 * buffer's octets are not protected, so their range is plain as
	 * it arrives.
	 */
	if (cr == NULL || !rstx_ral_port_secured(pb)) {
		return RSTX_RAL_RX_PLAIN;
	}
	if ((uint32_t)psdu_index + 1U <= clear) {
		return RSTX_RAL_RX_PLAIN;
	}
	to = (uint32_t)psdu_index + 1U - clear;
	if (to > rx_body_len(ral, pb, air_len)) {
		to = rx_body_len(ral, pb, air_len);
	}
	if (to <= ral->rx_deciphered) {
		return RSTX_RAL_RX_PLAIN;
	}
	if (!ral->nonce_valid) {
		return RSTX_RAL_RX_NEEDS_NONCE;
	}
	/*
	 * Whatever the engine did, the octets up to `to` are ones it was
	 * asked to transform, so the erasure a failed reception owes
	 * covers them either way.
	 */
	if (cr->decipher(ral->port, ral->op_nonce, pb->psdu + clear,
			 ral->rx_deciphered, (uint16_t)to,
			 &ral->rx_keystream) != 0) {
		ral->rx_deciphered = (uint16_t)to;
		return RSTX_RAL_RX_CIPHER_FAILED;
	}
	ral->rx_deciphered = (uint16_t)to;
	return RSTX_RAL_RX_PLAIN;
}

/*
 * Verify and decrypt a completed reception in place, reporting how the
 * cipher fared and what the PSDU length is once the tag is off.
 *
 * The cipher runs under the nonce the reception's client committed, as
 * read from the memory its `nonce` parameter referenced at the commit,
 * and the RAL forms no octet of it from the received frame. A frame this
 * runs the cipher over has a committed nonce by construction: the
 * conclusion holds such a frame until its nonce is committed
 * (rstx_ral_port_on_rx_done), and a protected reception given no nonce
 * ended at its acceptance. It is a frame of a length the reception
 * accepts as well: the length rules refused every other ahead of the
 * cipher.
 *
 * The octets of the encrypted region a data event already deciphered
 * are plaintext, and the backend runs the counter stage over the rest
 * alone before it takes the integrity code over the whole of it. A tag
 * that does not verify is ERROR_NOT_AUTHENTICATED and an engine that
 * fails ERROR_DECRYPTION_FAILED, and the two stay apart because they
 * call for different responses.
 */
enum rstx_ral_status rstx_ral_crypto_verify(struct rstx_ral *ral,
					    struct rstx_ral_packet_buffer *pb,
					    uint16_t air_len,
					    uint16_t *plain_len)
{
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	uint8_t *aad, *body;
	const uint8_t *mic;
	uint16_t aad_len, body_len, body_plain;
	int rc;

	*plain_len = air_len;
	if (cr == NULL || !rstx_ral_port_secured(pb)) {
		/* An unsecured buffer, on a RAL that has a cipher as on one
		 * that has none: no MIC was computed over it, so none is
		 * verified and the frame is delivered as it arrived. */
		return RSTX_RAL_SUCCESS;
	}
	/*
	 * The tag comes off and nothing else does, so what is left is the
	 * PSDU the sender sealed. It is `micSize` octets, the `M` the
	 * Executor subtracts from the received length and the width the
	 * instance holds while this reception is active, since no Set
	 * reaches it then.
	 */
	*plain_len = (uint16_t)(air_len - ral->mic_size);
	if (!regions_of(pb, *plain_len, rstx_ral_psdu_fcs_len(ral),
			ral->mic_size, &aad, &aad_len, &body, &body_len)) {
		/* Every received length the length rules admitted holds
		 * the regions, so this guards the region arithmetic and no
		 * reception ends here. */
		return RSTX_RAL_ERROR_DECRYPTION_FAILED;
	}
	/*
	 * The tag is where the port delivers it, behind the PSDU: right
	 * after the third region, or after the frame check sequence a PHY
	 * counts inside its PSDU, which the port places ahead of the tag
	 * whatever order the two had on air.
	 */
	mic = body + body_len + rstx_ral_psdu_fcs_len(ral);
	body_plain = (ral->rx_deciphered < body_len) ? ral->rx_deciphered :
						       body_len;
	rc = cr->unseal(ral->port, ral->op_nonce, aad_len ? aad : NULL,
			aad_len, body, body_len, body_plain, mic,
			ral->mic_size);
	/* The counter stage has been asked of the whole body, whatever the
	 * verdict, so a reception ending here unverified erases all of it. */
	ral->rx_deciphered = body_len;
	if (rc == 0) {
		return RSTX_RAL_SUCCESS;
	}
	return (rc == -1) ? RSTX_RAL_ERROR_NOT_AUTHENTICATED :
			    RSTX_RAL_ERROR_DECRYPTION_FAILED;
}

/*
 * A reception that does not end SUCCESS leaves no octet the RAL
 * decrypted in `buffer_data`: every octet of the encrypted region it
 * deciphered - at a data event, or at the conclusion - is set to zero
 * before the end event. The octets it received and did not decipher
 * stay as they are, the frame content being undefined there, and both
 * ports receive into `buffer_data` itself, so the RAL holds no
 * received octet anywhere else - but for the keystream block a data
 * event's decipher carried to the next one, which is not a received
 * octet and is secret all the same, and goes with the octets it
 * deciphered. Erasing at once rather than later declines the
 * permission to defer it.
 */
void rstx_ral_crypto_rx_erase(struct rstx_ral *ral,
			      struct rstx_ral_packet_buffer *pb)
{
	uint32_t from;
	uint32_t to;

	memset(&ral->rx_keystream, 0, sizeof(ral->rx_keystream));
	if (ral->rx_deciphered == 0U) {
		return;
	}
	from = clear_of(pb);
	to = from + ral->rx_deciphered;
	if (to > rstx_ral_psdu_room(pb)) {
		to = rstx_ral_psdu_room(pb);
	}
	if (to > from) {
		memset(pb->psdu + from, 0, to - from);
	}
	ral->rx_deciphered = 0U;
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

/**
 * @brief Set every copy of the installed key to zero and leave none installed.
 *
 * Every copy of the installed key set to zero and no key left
 * installed: the one step removing, replacing and withdrawing a key
 * share, taken before the event that reports the change, and the one
 * an instance starts with.
 *
 * @param ral The RAL instance.
 */
static void key_clear(struct rstx_ral *ral)
{
	ral->port->crypto->clear_key(ral->port);
	ral->key_installed = false;
}

void rstx_ral_crypto_reset_key(struct rstx_ral *ral)
{
	if (ral->port->crypto != NULL) {
		key_clear(ral);
	}
}

int rstx_ral_crypto_configure_key(struct rstx_ral *ral, const uint8_t *key,
				  uint8_t key_len)
{
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END,
	};

	/* The command's paragraphs in their order, which is the order its
	 * statuses are decided in: no cipher whatever the state, then the
	 * state, then the length, then the install. */
	if (cr == NULL) {
		status = RSTX_RAL_ERROR_UNSUPPORTED;
	} else if (rstx_ral_has_active(ral)) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else if (key_len != RSTX_RAL_CRYPTO_KEY_LEN) {
		/* AES-128 is the one key this RAL supports. */
		status = RSTX_RAL_ERROR_UNSUPPORTED_KEY_LENGTH;
	} else {
		/*
		 * The key installed before is replaced or withdrawn from
		 * here on whatever the outcome, so its copies go first. A
		 * key the backend refuses, or one the cipher fails its
		 * self-test under, cannot be installed, and whatever the
		 * backend took of it goes too, before the event reports the
		 * failure.
		 */
		key_clear(ral);
		if (key == NULL || cr->set_key(ral->port, key) != 0 ||
		    cr->self_test(ral->port) != 0) {
			key_clear(ral);
			status = RSTX_RAL_ERROR_KEY_INSTALL_FAILED;
		} else {
			ral->key_installed = true;
			status = RSTX_RAL_SUCCESS;
		}
	}

	evt.crypto_configure_key_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_crypto_remove_key(struct rstx_ral *ral)
{
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END,
	};

	/* The refusals are read off the cipher and the state, never off the
	 * key: a removal they refuse ends with their status whether or not
	 * a key is installed, and SUCCESS is the removal carried out. */
	if (cr == NULL) {
		status = RSTX_RAL_ERROR_UNSUPPORTED;
	} else if (rstx_ral_has_active(ral)) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		/* With a key installed or none. */
		key_clear(ral);
		status = RSTX_RAL_SUCCESS;
	}

	evt.crypto_remove_key_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_crypto_iv_seed(struct rstx_ral *ral, uint8_t *iv_out,
			    uint8_t iv_len)
{
	const struct rstx_ral_crypto_backend *cr = ral->port->crypto;
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CRYPTO_IV_SEED_END,
	};

	if (cr == NULL) {
		status = RSTX_RAL_ERROR_UNSUPPORTED;
	} else if (iv_out == NULL || iv_len != RSTX_RAL_CRYPTO_IV_LEN ||
		   cr->random(ral->port, iv_out, iv_len) != 0) {
		/* No fixed or zero value instead: the event carries no
		 * `iv`, and the destination it would have been delivered to
		 * is left as it was, the source being bound to write
		 * nothing when it fails. */
		status = RSTX_RAL_ERROR_CSPRNG_UNAVAILABLE;
	} else {
		/*
		 * Every drawn bit reaches the caller: nothing here masks
		 * or fixes a bit of it for a backend's nonce layout.
		 */
		status = RSTX_RAL_SUCCESS;
	}

	evt.crypto_iv_seed_end.command_status = status;
	if (status == RSTX_RAL_SUCCESS) {
		evt.crypto_iv_seed_end.iv = iv_out;
		evt.crypto_iv_seed_end.iv_len = iv_len;
	}
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}
