/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - the CCM construction, over whichever AES-128 block
 *        the platform provides.
 *
 * CCM (NIST SP 800-38C, RFC 3610) with a 13-octet nonce, which leaves
 * two octets for the length field, and the tag width each call names -
 * the RAL's `micSize`, 4, 8 or 16 octets.
 * Everything here is arithmetic over
 * a block cipher, so it is the same code on every machine; the block
 * itself comes through `crypto/rstx_aes.h`, whose provider is chosen
 * at build time. That is what lets a part with an AES engine put the
 * same octets on air as one without.
 *
 * The block cipher is used in one direction only. CCM authenticates
 * with CBC-MAC and encrypts with counter mode, and both call the
 * forward cipher, so no provider owes an inverse - which is also why
 * decrypting is the same keystream that encrypted.
 */

#include <stdbool.h>
#include <string.h>

#include <crypto/rstx_aes.h>
#include <crypto/rstx_sw_ccm.h>

/** @brief Octets of one AES block. */
#define AES_BLOCK RSTX_AES_BLOCK_LEN

/*
 * Installing a key is the provider's business and nothing else here
 * touches the key state, so this is a pass-through rather than a layer.
 */
void rstx_sw_ccm_set_key(struct rstx_sw_ccm *ctx,
			 const uint8_t key[RSTX_SW_CCM_KEY_LEN])
{
	rstx_aes_set_key(&ctx->key, key);
}

void rstx_sw_ccm_clear_key(struct rstx_sw_ccm *ctx)
{
	rstx_aes_clear_key(&ctx->key);
}

/**
 * @brief XOR src into the running CBC-MAC block and re-encrypt it.
 *
 * Every function from here up to the two entry points returns the
 * block provider's verdict rather than swallowing it. A provider that
 * cannot compute a block leaves its octets alone (`crypto/rstx_aes.h`),
 * so an operation that ignored the failure would carry a MAC over a
 * half-computed chain and a keystream of whatever the caller's buffer
 * already held - which under counter mode is the payload itself.
 *
 * @param ctx Context holding the installed key.
 * @param mac The running chain, AES_BLOCK octets, updated.
 * @param src Octets to absorb.
 * @param len Octets of src, at most AES_BLOCK.
 * @return The block provider's verdict: 0 when the block was computed.
 */
static int mac_block(const struct rstx_sw_ccm *ctx, uint8_t mac[AES_BLOCK],
		     const uint8_t *src, uint16_t len)
{
	for (uint16_t i = 0; i < len; i++) {
		mac[i] ^= src[i];
	}
	return rstx_aes_encrypt(&ctx->key, mac);
}

/**
 * @brief Whether a tag width is one the construction does not define.
 *
 * The tag widths the construction defines: an even number of octets
 * from 4 to 16 (SP 800-38C Appendix A.1). B0 carries (t - 2) / 2 in
 * three bits, so a width outside them would format a flags octet that
 * names some other width, and the answer would be a tag of that width
 * truncated or padded - a value no implementation of the construction
 * computes. The RAL asks for 4, 8 or 16.
 *
 * @param mic_len Octets of tag asked for.
 * @return true when the width is refused.
 */
static bool mic_len_bad(uint8_t mic_len)
{
	return mic_len < RSTX_SW_CCM_MIC_MIN || mic_len > RSTX_SW_CCM_MIC_MAX ||
	       (mic_len & 1u) != 0u;
}

/*
 * The CBC-MAC of one message is B0, then the length-prefixed additional
 * data, then the plaintext, each zero-padded to a block boundary
 * (SP 800-38C section 6.1 formatting, with this tree's parameters).
 * The tag's width is one of the inputs B0 formats, so a tag of one
 * width is not a truncation of a tag of another: each width is its own
 * MAC.
 *
 * It is taken a block at a time as the message's octets become
 * available, which is what lets a caller absorb a frame as it is
 * committed and be left only the blocks committed last when the frame is
 * whole: B0 by itself, then every block of the formatted message
 * after it whose octets are all present. The one-shot MAC below is the
 * same walk over a message present in full, so the published vectors
 * grade the walk a caller runs in pieces.
 */

/* bare-fixed: NIST SP 800-38C: ccm_aad_hdr, ccm_fmt_block, rstx_sw_ccm_mac_start, ccm_ctr_block; RFC 3610: rstx_sw_ccm_selftest */

/**
 * @brief Octets of the additional data's length prefix.
 *
 * None where there is no
 * additional data, two for a length below 2^16 - 2^8 and six from that
 * bound upwards, the last four of which carry the value (SP 800-38C
 * section A.2.2). Both forms are written because both lie inside what
 * these widths express: the short one alone would compute, for the
 * widest authenticated input this interface admits, a tag no other
 * implementation of the construction agrees with.
 *
 * The lengths here are 32-bit because the walk runs past the last block
 * of the widest input the parameters express: a counter of the
 * parameters' own width cannot hold the offset that ENDS a message
 * within a block of that width's ceiling, and the walk would never end.
 *
 * @param ad_len Octets of additional data.
 * @return Octets of its length prefix: 0, 2 or 6.
 */
static uint32_t ccm_aad_hdr(uint32_t ad_len)
{
	uint8_t hdr = (uint8_t)((ad_len < 0xff00u) ? 2 : 6);

	return (ad_len == 0u) ? 0u : hdr;
}

/**
 * @brief A part of the formatted message padded to whole blocks.
 *
 * @param len Octets of the part.
 * @return len rounded up to a multiple of the block length.
 */
static uint32_t ccm_padded(uint32_t len)
{
	return (len + (AES_BLOCK - 1u)) & ~(uint32_t)(AES_BLOCK - 1u);
}

/**
 * @brief Octets of the formatted message after B0 that can be absorbed.
 *
 * Octets of the formatted message after B0 that can be absorbed when the
 * first `present` octets of the message - the additional data, then the
 * body - are: a part is padded only once it is whole, so a block whose
 * octets are not all present is never absorbed.
 *
 * @param ad_len   Octets of additional data.
 * @param body_len Octets of body.
 * @param present  Octets of the message available.
 * @return Octets of the formatted message after B0 that may be absorbed.
 */
static uint32_t ccm_fmt_present(uint32_t ad_len, uint32_t body_len,
				uint32_t present)
{
	const uint32_t hdr = ccm_aad_hdr(ad_len);

	if (present < ad_len) {
		return hdr + present;
	}
	present -= ad_len;
	return ccm_padded(hdr + ad_len) +
	       ((present < body_len) ? present : ccm_padded(body_len));
}

/**
 * @brief The block of the formatted message after B0 that starts at
 *        `f`, a multiple of the block length.
 *
 * @param b        Written with the block.
 * @param f        Its offset in the formatted message after B0.
 * @param aad      Additional authenticated data.
 * @param ad_len   Octets of aad.
 * @param body     The plaintext body.
 * @param body_len Octets of body.
 */
static void ccm_fmt_block(uint8_t b[AES_BLOCK], uint32_t f,
			  const uint8_t *aad, uint32_t ad_len,
			  const uint8_t *body, uint32_t body_len)
{
	const uint32_t hdr = ccm_aad_hdr(ad_len);
	const uint32_t a_fmt = ccm_padded(hdr + ad_len);
	uint32_t at = 0u;
	uint32_t n;

	memset(b, 0, AES_BLOCK);
	if (f < a_fmt) {
		uint32_t a;

		if (f < hdr) {
			/* The prefix opens the first block. A 16-bit length
			 * leaves the first two of the six-octet form's four
			 * value octets zero, which the cleared block already
			 * holds. */
			if (hdr == 6u) {
				b[0] = 0xffu;
				b[1] = 0xfeu;
			}
			b[hdr - 2u] = (uint8_t)((ad_len >> 8) & 0xffu);
			b[hdr - 1u] = (uint8_t)(ad_len & 0xffu);
			at = hdr;
			a = 0u;
		} else {
			a = f - hdr;
		}
		n = (a < ad_len) ? ad_len - a : 0u;
		if (n > AES_BLOCK - at) {
			n = AES_BLOCK - at;
		}
		memcpy(b + at, aad + a, n);
		return;
	}
	f -= a_fmt;
	n = body_len - f;
	if (n > AES_BLOCK) {
		n = AES_BLOCK;
	}
	memcpy(b, body + f, n);
}

int rstx_sw_ccm_mac_start(const struct rstx_sw_ccm *ctx,
			  const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			  uint16_t aad_len, uint16_t body_len,
			  uint8_t mic_len, uint8_t mac[RSTX_SW_CCM_BLOCK_LEN])
{
	uint8_t b[AES_BLOCK];

	if (ctx == NULL || nonce == NULL || mac == NULL ||
	    mic_len_bad(mic_len)) {
		return -1;
	}
	/* B0 flags: Adata, then (t-2)/2 in bits 5..3, then q-1 in bits
	 * 2..0. A 13-octet nonce leaves q = 2, so bits 2..0 are 1. */
	b[0] = (uint8_t)(((aad_len > 0u) ? 0x40u : 0x00u) |
			 (uint8_t)((((uint8_t)(mic_len - 2)) / 2u) << 3) | 1u);
	memcpy(b + 1, nonce, RSTX_SW_CCM_NONCE_LEN);
	b[14] = (uint8_t)(body_len >> 8);
	b[15] = (uint8_t)(body_len & 0xffu);

	memset(mac, 0, AES_BLOCK);
	return (mac_block(ctx, mac, b, AES_BLOCK) != 0) ? -1 : 0;
}

int rstx_sw_ccm_mac_feed(const struct rstx_sw_ccm *ctx,
			 uint8_t mac[RSTX_SW_CCM_BLOCK_LEN], uint32_t *fed,
			 const uint8_t *aad, uint16_t aad_len,
			 const uint8_t *body, uint16_t body_len,
			 uint32_t present)
{
	const uint32_t whole = (uint32_t)aad_len + body_len;
	uint8_t b[AES_BLOCK];
	uint32_t avail;

	if (ctx == NULL || mac == NULL || fed == NULL ||
	    (aad == NULL && aad_len > 0) || (body == NULL && body_len > 0) ||
	    present > whole) {
		return -1;
	}
	avail = ccm_fmt_present(aad_len, body_len, present);
	while (*fed + AES_BLOCK <= avail) {
		ccm_fmt_block(b, *fed, aad, aad_len, body, body_len);
		if (mac_block(ctx, mac, b, AES_BLOCK) != 0) {
			return -1;
		}
		*fed += AES_BLOCK;
	}
	return 0;
}

/**
 * @brief The CBC-MAC of a message present in full: the walk a caller
 *        runs in pieces, run once.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad.
 * @param body     The plaintext body.
 * @param body_len Octets of body.
 * @param mic_len  Octets of tag.
 * @param mac      Written with the chain.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
static int ccm_mac(const struct rstx_sw_ccm *ctx,
		   const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		   const uint8_t *aad, uint16_t aad_len,
		   const uint8_t *body, uint16_t body_len,
		   uint8_t mic_len, uint8_t mac[AES_BLOCK])
{
	uint32_t fed = 0u;

	if (rstx_sw_ccm_mac_start(ctx, nonce, aad_len, body_len, mic_len,
				  mac) != 0) {
		return -1;
	}
	return rstx_sw_ccm_mac_feed(ctx, mac, &fed, aad, aad_len, body,
				    body_len, (uint32_t)aad_len + body_len);
}

/**
 * @brief One counter-mode keystream block.
 *
 * Block 0 masks the tag and blocks 1.. cover
 * the body, which is what makes encryption its own inverse here.
 *
 * @param ctx     Context holding the installed key.
 * @param nonce   13 octets, unique per frame under this key.
 * @param counter The block's counter.
 * @param out     Written with the keystream block.
 * @return The block provider's verdict: 0 when the block was computed.
 */
static int ccm_ctr_block(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 uint16_t counter, uint8_t out[AES_BLOCK])
{
	out[0] = 1u; /* flags: q - 1, with the reserved bits clear */
	memcpy(out + 1, nonce, RSTX_SW_CCM_NONCE_LEN);
	out[14] = (uint8_t)(counter >> 8);
	out[15] = (uint8_t)(counter & 0xffu);
	return rstx_aes_encrypt(&ctx->key, out);
}

/**
 * @brief The counter stage over a run of a body's octets.
 *
 * The counter stage over octets `from` up to `to` (exclusive) of a body,
 * read from `src` and written to `dst`, which are the same buffer for a
 * stage run in place. Octet `k` of the body takes octet `k mod 16` of
 * keystream block `1 + k / 16`, so a run that starts or ends inside a
 * block takes the part of that block's keystream that falls on it, and
 * the stage over a body split into runs is the stage over the whole
 * body.
 *
 * `carry`, where given, is one keystream block kept from one run to the
 * next with the counter it was computed for, 0 holding none - the body's
 * keystream counts from 1. A run that starts inside the block the carry
 * holds takes it from there rather than computing it again, and every
 * block a run computes is left in it, so runs of a few octets each
 * through one block cost one block between them rather than one each.
 *
 * @param ctx           Context holding the installed key.
 * @param nonce         13 octets, unique per frame under this key.
 * @param src           The body the offsets index, read.
 * @param dst           Where the result goes, at the same offsets.
 * @param from          First octet of the run.
 * @param to            One past its last octet.
 * @param carry         The carried keystream block, or NULL.
 * @param carry_counter Its counter, 0 for none, or NULL.
 * @return 0 on success, -1 if the block provider failed.
 */
static int ccm_ctr_crypt_range(const struct rstx_sw_ccm *ctx,
			       const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			       const uint8_t *src, uint8_t *dst,
			       uint16_t from, uint16_t to,
			       uint8_t *carry, uint16_t *carry_counter)
{
	uint8_t s[AES_BLOCK];

	/* Wide for the reason the MAC's walk is (ccm_aad_hdr); the block
	 * COUNTER beside it is not, because a 16-bit length is 4096 blocks
	 * at most. */
	for (uint32_t off = from; off < to;) {
		uint16_t counter = (uint16_t)(1U + off / AES_BLOCK);
		uint32_t at = off % AES_BLOCK;
		uint32_t n = AES_BLOCK - at;
		const uint8_t *ks = s;

		if (n > to - off) {
			n = to - off;
		}
		if (carry_counter != NULL && *carry_counter == counter) {
			ks = carry;
		} else {
			if (ccm_ctr_block(ctx, nonce, counter, s) != 0) {
				return -1;
			}
			if (carry_counter != NULL) {
				memcpy(carry, s, AES_BLOCK);
				*carry_counter = counter;
			}
		}
		for (uint32_t i = 0; i < n; i++) {
			dst[off + i] = (uint8_t)(src[off + i] ^ ks[at + i]);
		}
		off += n;
	}
	return 0;
}

/**
 * @brief The counter stage over a whole body, in place.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param body     The body, enciphered or deciphered in place.
 * @param body_len Octets of body.
 * @return 0 on success, -1 if the block provider failed.
 */
static int ccm_ctr_crypt(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 uint8_t *body, uint16_t body_len)
{
	return ccm_ctr_crypt_range(ctx, nonce, body, body, 0, body_len, NULL,
				   NULL);
}

/**
 * @brief The tag: the CBC-MAC masked by keystream block 0, truncated.
 *
 * @param ctx     Context holding the installed key.
 * @param nonce   13 octets, unique per frame under this key.
 * @param mac     The chain, the whole message absorbed.
 * @param mic_len Octets of tag.
 * @param tag     Written with the `mic_len`-octet tag.
 * @return 0 on success, -1 if the block provider failed.
 */
static int ccm_tag(const struct rstx_sw_ccm *ctx,
		   const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		   const uint8_t mac[AES_BLOCK], uint8_t mic_len,
		   uint8_t *tag)
{
	uint8_t s0[AES_BLOCK];

	if (ccm_ctr_block(ctx, nonce, 0, s0) != 0) {
		return -1;
	}
	for (uint8_t i = 0; i < mic_len; i++) {
		tag[i] = (uint8_t)(mac[i] ^ s0[i]);
	}
	return 0;
}

int rstx_sw_ccm_mac_finish(const struct rstx_sw_ccm *ctx,
			   const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			   const uint8_t mac[RSTX_SW_CCM_BLOCK_LEN],
			   uint8_t mic_len, uint8_t *mic)
{
	if (ctx == NULL || nonce == NULL || mac == NULL || mic == NULL ||
	    mic_len_bad(mic_len)) {
		return -1;
	}
	return (ccm_tag(ctx, nonce, mac, mic_len, mic) != 0) ? -1 : 0;
}

/**
 * @brief Whether the message arguments are unusable: no nonce, or a
 *        null pointer beside a non-zero length.
 *
 * @param nonce    The nonce.
 * @param aad      Additional authenticated data.
 * @param aad_len  Octets of aad.
 * @param body     The body.
 * @param body_len Octets of body.
 * @return Nonzero when they are unusable.
 */
static int args_bad(const uint8_t *nonce, const uint8_t *aad,
		    uint16_t aad_len, const uint8_t *body, uint16_t body_len)
{
	return nonce == NULL || (aad == NULL && aad_len > 0) ||
	       (body == NULL && body_len > 0);
}

/**
 * @brief Whether two runs of `len` octets share one.
 *
 * The out-of-place seal
 * enciphers before it authenticates, so an output overlapping its input
 * would overwrite plaintext the MAC has yet to read; the result would be
 * a tag over a body nobody sent, and is refused rather than computed.
 *
 * @param a   One run.
 * @param b   The other.
 * @param len Octets of each.
 * @return true when they overlap.
 */
static bool overlap(const uint8_t *a, const uint8_t *b, uint16_t len)
{
	uintptr_t pa = (uintptr_t)a;
	uintptr_t pb = (uintptr_t)b;

	return len > 0u && a != NULL && b != NULL && pa < pb + len &&
	       pb < pa + len;
}

/**
 * @brief The in-place seal, shared by `rstx_sw_ccm_seal` and the
 *        known-answer test, which runs a published vector at its own tag
 *        width through the same path.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad.
 * @param body     Body to encrypt in place.
 * @param body_len Octets of body.
 * @param mic_len  Octets of tag.
 * @param mic      Destination for the tag.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
static int ccm_seal_at(const struct rstx_sw_ccm *ctx, const uint8_t *nonce,
		       const uint8_t *aad, uint16_t aad_len,
		       uint8_t *body, uint16_t body_len,
		       uint8_t mic_len, uint8_t *mic)
{
	uint8_t mac[AES_BLOCK];

	if (ctx == NULL || mic == NULL || mic_len_bad(mic_len) ||
	    args_bad(nonce, aad, aad_len, body, body_len)) {
		return -1;
	}
	/*
	 * In place, the MAC and the tag have to come before the body is
	 * enciphered, since the MAC reads the plaintext the counter stage
	 * overwrites; a provider that fails during either leaves the
	 * caller's plaintext as it was. One that fails inside the counter
	 * stage leaves the body partly enciphered, and that is the honest
	 * cost of sealing in place: what the caller gets back is a refusal
	 * and a buffer it has to rewrite before anything transmits it
	 * again, rather than a frame - which is why every port seals out
	 * of place, through rstx_sw_ccm_encipher and the rstx_sw_ccm_mac_
	 * entries, into its own storage and never the RAL client's buffer.
	 */
	if (ccm_mac(ctx, nonce, aad, aad_len, body, body_len, mic_len,
		    mac) != 0 ||
	    ccm_tag(ctx, nonce, mac, mic_len, mic) != 0 ||
	    ccm_ctr_crypt(ctx, nonce, body, body_len) != 0) {
		return -1;
	}
	return 0;
}

int rstx_sw_ccm_seal(const struct rstx_sw_ccm *ctx,
		     const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		     const uint8_t *aad, uint16_t aad_len,
		     uint8_t *body, uint16_t body_len,
		     uint8_t mic_len, uint8_t *mic)
{
	return ccm_seal_at(ctx, nonce, aad, aad_len, body, body_len,
			   mic_len, mic);
}

/*
 * Out of place and counter mode FIRST, which is the order that keeps
 * the destination free of plaintext at every instant: each octet `out`
 * receives is the ciphertext of the octet it stands for, and the
 * CBC-MAC that follows reads the plaintext from `body`, which nothing
 * here writes. The in-place seal cannot take that order, since its
 * counter stage would overwrite the plaintext its MAC still has to
 * read, and that is the difference between the two entry points.
 */
int rstx_sw_ccm_seal_to(const struct rstx_sw_ccm *ctx,
			const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			const uint8_t *aad, uint16_t aad_len,
			const uint8_t *body, uint8_t *out, uint16_t body_len,
			uint8_t mic_len, uint8_t *mic)
{
	if (ctx == NULL || mic == NULL || mic_len_bad(mic_len) ||
	    args_bad(nonce, aad, aad_len, body, body_len) ||
	    (out == NULL && body_len > 0) ||
	    overlap(body, out, body_len)) {
		return -1;
	}
	if (rstx_sw_ccm_encipher(ctx, nonce, body, out, 0, body_len, NULL,
				 NULL) != 0 ||
	    rstx_sw_ccm_tag(ctx, nonce, aad, aad_len, body, body_len, mic_len,
			    mic) != 0) {
		return -1;
	}
	return 0;
}

int rstx_sw_ccm_encipher(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 const uint8_t *src, uint8_t *dst, uint16_t from,
			 uint16_t to, uint8_t carry[RSTX_SW_CCM_BLOCK_LEN],
			 uint16_t *carry_counter)
{
	if (ctx == NULL || nonce == NULL || from > to ||
	    ((src == NULL || dst == NULL) && to > from) ||
	    (carry == NULL && carry_counter != NULL)) {
		return -1;
	}
	return (ccm_ctr_crypt_range(ctx, nonce, src, dst, from, to, carry,
				    carry_counter) != 0) ? -1 : 0;
}

int rstx_sw_ccm_tag(const struct rstx_sw_ccm *ctx,
		    const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		    const uint8_t *aad, uint16_t aad_len,
		    const uint8_t *body, uint16_t body_len,
		    uint8_t mic_len, uint8_t *mic)
{
	uint8_t mac[AES_BLOCK];

	if (ctx == NULL || mic == NULL || mic_len_bad(mic_len) ||
	    args_bad(nonce, aad, aad_len, body, body_len)) {
		return -1;
	}
	if (ccm_mac(ctx, nonce, aad, aad_len, body, body_len, mic_len,
		    mac) != 0 ||
	    ccm_tag(ctx, nonce, mac, mic_len, mic) != 0) {
		return -1;
	}
	return 0;
}

int rstx_sw_ccm_decipher(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 uint8_t *body, uint16_t from, uint16_t to,
			 uint8_t carry[RSTX_SW_CCM_BLOCK_LEN],
			 uint16_t *carry_counter)
{
	if (ctx == NULL || nonce == NULL || from > to ||
	    (body == NULL && to > from) ||
	    (carry == NULL && carry_counter != NULL)) {
		return RSTX_SW_CCM_ERR_PARAM;
	}
	return (ccm_ctr_crypt_range(ctx, nonce, body, body, from, to, carry,
				    carry_counter) != 0) ? RSTX_SW_CCM_ERR_PARAM : 0;
}

int rstx_sw_ccm_open(const struct rstx_sw_ccm *ctx,
		     const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		     const uint8_t *aad, uint16_t aad_len,
		     uint8_t *body, uint16_t body_len,
		     uint8_t mic_len, const uint8_t *mic)
{
	return rstx_sw_ccm_open_from(ctx, nonce, aad, aad_len, body, body_len,
				     0, mic_len, mic);
}

int rstx_sw_ccm_open_from(const struct rstx_sw_ccm *ctx,
			  const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			  const uint8_t *aad, uint16_t aad_len,
			  uint8_t *body, uint16_t body_len, uint16_t plain,
			  uint8_t mic_len, const uint8_t *mic)
{
	uint8_t mac[AES_BLOCK];
	uint8_t want[RSTX_SW_CCM_MIC_MAX];
	uint8_t diff = 0;

	if (ctx == NULL || mic == NULL || mic_len_bad(mic_len) ||
	    args_bad(nonce, aad, aad_len, body, body_len) || plain > body_len) {
		return RSTX_SW_CCM_ERR_PARAM;
	}
	/*
	 * Decrypt first: the MAC is taken over the PLAINTEXT, so the order
	 * is the reverse of the sealing one. The first `plain` octets are
	 * plaintext already, so the counter stage runs over the rest
	 * alone. A block the provider could not compute is reported as -2,
	 * the parameter status, and not as -1: a failure of the engine and
	 * a tag that did not verify are different things, and the RAL
	 * reports them apart.
	 */
	if (ccm_ctr_crypt_range(ctx, nonce, body, body, plain, body_len, NULL,
				NULL) != 0 ||
	    ccm_mac(ctx, nonce, aad, aad_len, body, body_len,
		    mic_len, mac) != 0 ||
	    ccm_tag(ctx, nonce, mac, mic_len, want) != 0) {
		return RSTX_SW_CCM_ERR_PARAM;
	}

	/* Constant time in the tag, and over every octet of it: an early
	 * exit tells a sender who can time the refusal how many octets it
	 * guessed right, and a comparison over fewer octets than the width
	 * is a shorter tag than the one the frame was sealed at. */
	for (uint8_t i = 0; i < mic_len; i++) {
		diff |= (uint8_t)(want[i] ^ mic[i]);
	}
	return (diff == 0) ? 0 : -1;
}

/**
 * @brief The second half of the self-test: a frame sealed and opened
 *        under the key just installed.
 * No answer is known for a key nobody published, so
 * what is checked is what any working cipher under any key does - the
 * body changes, the frame comes back whole, and a tag with one bit
 * moved is refused - at the widest tag, which every narrower one is
 * formatted beside.
 *
 * @param installed The context the key was just installed into.
 * @return 0 if every check passed, -1 otherwise.
 */
static int ccm_selftest_installed(const struct rstx_sw_ccm *installed)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x52, 0x53, 0x54, 0x58, 0x00, 0x01, 0x02, 0x03,
		0x04, 0x05, 0x06, 0x07, 0x08,
	};
	static const uint8_t aad[4] = { 0xa0, 0xa1, 0xa2, 0xa3 };
	static const uint8_t plain[16] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	uint8_t body[sizeof(plain)];
	uint8_t sealed[sizeof(plain)];
	uint8_t tag[RSTX_SW_CCM_MIC_MAX];

	if (installed == NULL) {
		return -1;
	}
	/* Sealed out of place, counter mode first, as every port seals. */
	if (rstx_sw_ccm_seal_to(installed, nonce, aad, sizeof(aad), plain,
				sealed, sizeof(sealed), sizeof(tag),
				tag) != 0 ||
	    memcmp(sealed, plain, sizeof(plain)) == 0) {
		return -1;
	}
	memcpy(body, sealed, sizeof(body));
	if (rstx_sw_ccm_open(installed, nonce, aad, sizeof(aad), body,
			     sizeof(body), sizeof(tag), tag) != 0 ||
	    memcmp(body, plain, sizeof(plain)) != 0) {
		return -1;
	}
	memcpy(body, sealed, sizeof(body));
	tag[0] ^= 0x01u;
	if (rstx_sw_ccm_open(installed, nonce, aad, sizeof(aad), body,
			     sizeof(body), sizeof(tag), tag) != -1) {
		return -1;
	}
	return 0;
}

int rstx_sw_ccm_selftest(const struct rstx_sw_ccm *installed)
{
	/*
	 * RFC 3610 Packet Vector #1, which is an AES-CCM vector at this
	 * cipher's own nonce length: a 13-octet nonce, 8 octets of
	 * additional authenticated data and 23 of payload. Its tag is 8
	 * octets, one of the widths `micSize` takes, and running it at its
	 * own length is the point - a published answer checks the block
	 * cipher, the formatting of B0, the length-prefixed additional
	 * data and the counter construction all at once, which is
	 * everything a tag length can then be truncated out of.
	 */
	static const uint8_t key[RSTX_SW_CCM_KEY_LEN] = {
		0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
		0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
	};
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
		0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
	};
	static const uint8_t aad[8] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	};
	static const uint8_t plain[23] = {
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
	};
	static const uint8_t want_ct[23] = {
		0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2,
		0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9, 0x89, 0x80,
		0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84,
	};
	static const uint8_t want_tag[8] = {
		0x17, 0xe8, 0xd1, 0x2c, 0xfd, 0xf9, 0x26, 0xe0,
	};
	/*
	 * The same vector's inputs at the 4 octets `micSize` reads until
	 * written. A shorter tag changes B0's flags octet and therefore
	 * the whole MAC, so this is not a truncation of the answer above
	 * and has to be checked in its own right; the ciphertext is
	 * unchanged, since counter mode does not see the tag length. It is
	 * produced by the out-of-place seal, so the published answer
	 * grades that order as well as the in-place one above.
	 */
	static const uint8_t want_tag4[4] = {
		0x50, 0x19, 0x8b, 0xbc,
	};
	struct rstx_sw_ccm ctx;
	uint8_t body[sizeof(plain)];
	uint8_t tag[8];

	rstx_sw_ccm_set_key(&ctx, key);

	memcpy(body, plain, sizeof(plain));
	if (ccm_seal_at(&ctx, nonce, aad, sizeof(aad), body, sizeof(body),
			8, tag) != 0) {
		return -1;
	}
	if (memcmp(body, want_ct, sizeof(want_ct)) != 0 ||
	    memcmp(tag, want_tag, sizeof(want_tag)) != 0) {
		return -1;
	}

	memset(body, 0, sizeof(body));
	if (rstx_sw_ccm_seal_to(&ctx, nonce, aad, sizeof(aad), plain, body,
				sizeof(body), sizeof(want_tag4), tag) != 0) {
		return -1;
	}
	if (memcmp(body, want_ct, sizeof(want_ct)) != 0 ||
	    memcmp(tag, want_tag4, sizeof(want_tag4)) != 0) {
		return -1;
	}

	/* And the verifying direction, on the answer just produced: a
	 * tag that verifies, and the same tag with one bit moved. */
	if (rstx_sw_ccm_open(&ctx, nonce, aad, sizeof(aad), body,
			     sizeof(body), sizeof(want_tag4), tag) != 0 ||
	    memcmp(body, plain, sizeof(plain)) != 0) {
		return -1;
	}
	tag[0] ^= 0x01u;
	if (rstx_sw_ccm_open(&ctx, nonce, aad, sizeof(aad), body,
			     sizeof(body), sizeof(want_tag4), tag) != -1) {
		return -1;
	}

	return ccm_selftest_installed(installed);
}
