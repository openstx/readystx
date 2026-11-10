/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - the AES-CCM cipher, over a platform's AES-128
 *        block.
 *
 * Implementation-level, not an OpenSTX primitive: the specification
 * requires a RAL that has a cipher to protect frames with AES-CCM as
 * NIST SP 800-38C specifies it, with a nonce of `nonceSize` octets and
 * a MIC of `micSize` octets, and to support a `micSize` of 4, 8 and 16
 * octets (ral-security-service.md, "The Cipher"); it says nothing about
 * how a RAL obtains the construction. This is the cipher every port in
 * this tree binds behind `struct rstx_ral_crypto_backend` in
 * <readystx/ral_port.h>. It is a library a port LINKS rather than a
 * port of its own: the same code on every machine.
 *
 * CCM (NIST SP 800-38C, RFC 3610) with a 13-octet nonce, so the length
 * field is two octets, and a tag of the width each call names: the
 * RAL passes its current `micSize`. The AES-128 block
 * underneath comes through `crypto/rstx_aes.h`, whose provider is
 * chosen at build time - the portable one in `rstx_sw_aes.c`, or a
 * part's own engine. The construction is the same either way, which is
 * what makes the octets the same either way. Encryption only: CCM uses
 * the block cipher in one direction for both operations, so no inverse
 * is compiled.
 *
 * @par One construction
 * `rstx_sw_ccm_seal`, `rstx_sw_ccm_seal_to` and `rstx_sw_ccm_open` are
 * CCM at those parameters and nothing beside it, which is what the
 * published vectors grade and what a cipher backend runs over a frame:
 * the additional data is the `AE+-` octets and nothing else, and the
 * body is the `AE++` octets. The two seals differ in
 * where the ciphertext goes and therefore in their order, never in
 * what they compute: in place the MAC has to come first, and out of
 * place the counter stage comes first, so the destination never holds
 * a plaintext octet of the body. `rstx_sw_ccm_encipher`
 * and `rstx_sw_ccm_tag` are the out-of-place seal's two halves, for a
 * caller that has to say how far its output has got while it runs, and
 * `rstx_sw_ccm_mac_start`, `rstx_sw_ccm_mac_feed` and
 * `rstx_sw_ccm_mac_finish` are the tag taken a block at a time, for a
 * caller whose message becomes available in pieces: a transmission
 * whose frame is committed in parts runs the counter stage over each
 * part and absorbs it into the MAC as it is committed, and is left the
 * blocks committed last when the frame is whole. Every entry
 * computes the one construction, so the pieces together are the seal.
 *
 * Nothing here allocates, blocks or touches the OS, so it is callable
 * from the contexts a radio outcome is replayed in.
 *
 * @par Lengths
 * Every length the parameters express is computed, and no length is
 * refused: `aad_len` and `body_len` are 16-bit, so each covers 0 to
 * 65535 octets, and 65535 is also what this parameter set defines -
 * a 13-octet nonce leaves a two-octet length field, whose ceiling is
 * the type's own. The additional data's length is written in the
 * two-octet form below 2^16 - 2^8 and in the six-octet form from
 * there up, so a tag over the widest additional data is the
 * construction's answer rather than the short form's (SP 800-38C,
 * A.2.2). That is the library's own domain and no rule of the RAL
 * above, which bounds a FRAME by the PHY and the buffer far below it.
 * The tag's width is the one
 * parameter that is refused outside its range: SP 800-38C defines a
 * tag of 4, 6, 8, 10, 12, 14 or 16 octets and no other, and a width it
 * does not define has no answer to compute.
 */

#ifndef READYSTX_SW_CCM_H_
#define READYSTX_SW_CCM_H_

#include <stdint.h>

#include <crypto/rstx_aes.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief AES-128 key length in octets. */
#define RSTX_SW_CCM_KEY_LEN   RSTX_AES_KEY_LEN
/**
 * @brief CCM nonce length in octets: the `nonceSize` a RAL that has a
 *        cipher reports (ral-config-service.md).
 */
#define RSTX_SW_CCM_NONCE_LEN 13
/** @brief Shortest authentication tag the construction defines, in
 *         octets (NIST SP 800-38C, Appendix A.1). */
#define RSTX_SW_CCM_MIC_MIN   4
/** @brief Longest authentication tag the construction defines, in
 *         octets, which is also the largest `micSize`
 *         (ral-config-service.md): what a caller sizes a tag's storage
 *         by when the width is chosen at run time. */
#define RSTX_SW_CCM_MIC_MAX   16
/** @brief Octets of one keystream block: what a caller carrying one
 *         from one decipher to the next sizes its storage by. */
#define RSTX_SW_CCM_BLOCK_LEN RSTX_AES_BLOCK_LEN
/** @brief What a call returns for a parameter it cannot use (each call's
 *         -2). */
#define RSTX_SW_CCM_ERR_PARAM (-2)

/**
 * @brief One installed AES-128 key.
 *
 * Implementation-level, not an OpenSTX primitive. Holds the key
 * material for as long as the cipher needs it: the RAL's own copy of
 * the key `RAL_Crypto_ConfigureKey_Command` installs. What form it is
 * in is the block provider's business (`crypto/rstx_aes.h`): a
 * round-key schedule for the portable one, a key an engine will expand
 * for itself otherwise.
 */
struct rstx_sw_ccm {
	/** The block provider's key state. @note internal */
	struct rstx_aes_key key;
};

/**
 * @brief Install a 128-bit key.
 *
 * Implementation-level, not an OpenSTX primitive: the backend half of
 * `RAL_Crypto_ConfigureKey_Command`. Handed straight to the block
 * provider, which decides what to keep.
 *
 * @param ctx Context to write the key state into.
 * @param key 16 octets of key material, copied.
 */
void rstx_sw_ccm_set_key(struct rstx_sw_ccm *ctx,
			 const uint8_t key[RSTX_SW_CCM_KEY_LEN]);

/**
 * @brief Set an installed key to zero, with every copy of it the block
 *        provider keeps.
 *
 * Implementation-level, not an OpenSTX primitive: the backend half of
 * setting to zero every copy of a key the RAL withdraws, replaces or
 * removes. Handed straight to the block provider, which knows where
 * its copies are (`rstx_aes_clear_key`).
 *
 * @param ctx Context whose key state is cleared.
 */
void rstx_sw_ccm_clear_key(struct rstx_sw_ccm *ctx);

/**
 * @brief Encrypt a body in place and produce its authentication tag.
 *
 * Implementation-level, not an OpenSTX primitive: what the RAL runs
 * over `BUFFER_REGION_ENCRYPTED` at the point of commit, with
 * `BUFFER_REGION_AUTHENTICATED` as the additional authenticated data
 * and nothing else.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad; any value of the type (see Lengths).
 * @param body     Body to encrypt in place; may be NULL iff body_len
 *                 is 0.
 * @param body_len Octets of body; any value of the type (see Lengths).
 * @param mic_len  Octets of tag: the RAL's `micSize` (4, 8 or 16), or
 *                 any other width the construction defines.
 * @param mic      Destination for the `mic_len`-octet tag.
 * @return 0 on success, -1 if a parameter is unusable. A data length is
 *         never that: only a null pointer beside a non-zero length,
 *         a null context, a null destination or a tag width the
 *         construction does not define is.
 */
int rstx_sw_ccm_seal(const struct rstx_sw_ccm *ctx,
		     const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		     const uint8_t *aad, uint16_t aad_len,
		     uint8_t *body, uint16_t body_len,
		     uint8_t mic_len, uint8_t *mic);

/**
 * @brief Encrypt a body into separate storage, counter mode first, and
 *        produce its authentication tag.
 *
 * Implementation-level, not an OpenSTX primitive: what a cipher backend
 * runs to compose a protected frame where its port transmits from,
 * from the caller's body, which it reads and never writes. The
 * counter stage runs first, from `body` into `out`, and the CBC-MAC
 * second, over `body`, so `out` holds, at every instant of the call,
 * nothing but what it held before and the ciphertext of the octets the
 * counter stage has reached - never a plaintext octet of the body. The
 * answer is the one `rstx_sw_ccm_seal` gives in place: the same
 * ciphertext and the same tag.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad; any value of the type (see Lengths).
 * @param body     Plaintext to encrypt, read only; may be NULL iff
 *                 body_len is 0.
 * @param out      Destination of the ciphertext, `body_len` octets that
 *                 share none with `body`; may be NULL iff body_len is 0.
 * @param body_len Octets of body; any value of the type (see Lengths).
 * @param mic_len  Octets of tag: the RAL's `micSize` (4, 8 or 16), or
 *                 any other width the construction defines.
 * @param mic      Destination for the `mic_len`-octet tag.
 * @return 0 on success, -1 if a parameter is unusable - a null pointer
 *         beside a non-zero length, a null context or destination, a
 *         tag width the construction does not define, or an `out` that
 *         overlaps `body` - or the block provider failed.
 */
int rstx_sw_ccm_seal_to(const struct rstx_sw_ccm *ctx,
			const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			const uint8_t *aad, uint16_t aad_len,
			const uint8_t *body, uint8_t *out, uint16_t body_len,
			uint8_t mic_len, uint8_t *mic);

/**
 * @brief Run the counter stage over part of a body, from one buffer
 *        into another.
 *
 * Implementation-level, not an OpenSTX primitive: the first half of
 * `rstx_sw_ccm_seal_to`, for a backend that makes the ciphertext final
 * a run at a time and says how far it has got between runs.
 * Octets `from` up to `to` (exclusive) of `dst` receive those of `src`
 * under the keystream they take in the whole body's counter stage, so a
 * body enciphered in runs is the body the seal would have enciphered.
 * `src` and `dst` may be the same buffer.
 *
 * `carry` and `carry_counter` keep one keystream block from one run to
 * the next, as `rstx_sw_ccm_decipher`'s do: a run starting inside the
 * block they hold uses it rather than computing it again, and leaves in
 * them the last block it computed, so a body committed a few octets at a
 * time costs each block once. The block is keystream and so secret
 * material; the caller zeroes both when the frame is done. Both NULL
 * runs without a carry.
 *
 * @param ctx           Context holding the installed key.
 * @param nonce         13 octets, unique per frame under this key.
 * @param src           The body the offsets index, read; may be NULL iff
 *                      to == from.
 * @param dst           Where the ciphertext goes, at the same offsets;
 *                      may be NULL iff to == from.
 * @param from          First octet to encipher.
 * @param to            One past the last octet to encipher, at least
 *                      from.
 * @param carry         RSTX_SW_CCM_BLOCK_LEN octets of carried
 *                      keystream, or NULL with `carry_counter` NULL.
 * @param carry_counter The counter of the block `carry` holds, 0 for
 *                      none; written with the last block computed.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_encipher(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 const uint8_t *src, uint8_t *dst, uint16_t from,
			 uint16_t to, uint8_t carry[RSTX_SW_CCM_BLOCK_LEN],
			 uint16_t *carry_counter);

/**
 * @brief Compute the authentication tag of a plaintext body.
 *
 * Implementation-level, not an OpenSTX primitive: the second half of
 * `rstx_sw_ccm_seal_to`, the CBC-MAC over the additional data and the
 * PLAINTEXT body masked by keystream block 0 and cut to `mic_len`
 * octets.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad; any value of the type (see Lengths).
 * @param body     The plaintext body, read only; may be NULL iff
 *                 body_len is 0.
 * @param body_len Octets of body; any value of the type (see Lengths).
 * @param mic_len  Octets of tag, as for `rstx_sw_ccm_seal_to`.
 * @param mic      Destination for the `mic_len`-octet tag.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_tag(const struct rstx_sw_ccm *ctx,
		    const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		    const uint8_t *aad, uint16_t aad_len,
		    const uint8_t *body, uint16_t body_len,
		    uint8_t mic_len, uint8_t *mic);

/**
 * @brief Start the integrity code of one message: absorb its first
 *        block.
 *
 * Implementation-level, not an OpenSTX primitive: the tag of
 * `rstx_sw_ccm_tag` taken a block at a time, for a caller whose message
 * becomes available in pieces. The first block formats the nonce,
 * the tag's width and the body's length, all of which are known before
 * any octet of the message is, so it can be absorbed first and on its
 * own. `mac` holds the chain from here on; every other block follows
 * through `rstx_sw_ccm_mac_feed`, and the tag comes from
 * `rstx_sw_ccm_mac_finish`.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, unique per frame under this key.
 * @param aad_len  Octets of additional authenticated data the message
 *                 carries.
 * @param body_len Octets of body the message carries.
 * @param mic_len  Octets of tag, as for `rstx_sw_ccm_seal_to`.
 * @param mac      RSTX_SW_CCM_BLOCK_LEN octets, written with the chain.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_mac_start(const struct rstx_sw_ccm *ctx,
			  const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			  uint16_t aad_len, uint16_t body_len,
			  uint8_t mic_len, uint8_t mac[RSTX_SW_CCM_BLOCK_LEN]);

/**
 * @brief Absorb into a running integrity code every block of the
 *        message whose octets are all available.
 *
 * Implementation-level, not an OpenSTX primitive. The message is
 * the additional data, then the body, and `present` says how many of its
 * octets, counted from the additional data's first, are available. Each
 * part is formatted as the construction formats it - the additional data
 * behind its length prefix - and zero-padded to a whole block, and a
 * block is absorbed once every octet of it is available, the padded last
 * block of a part once the part is whole. `fed` counts what has been
 * absorbed, so successive calls with `present` growing absorb each block
 * once and in order, and a call that finds no new whole block absorbs
 * nothing. Once `present` covers the whole message the chain is the
 * construction's CBC-MAC over it.
 *
 * @param ctx      Context holding the installed key.
 * @param mac      The chain `rstx_sw_ccm_mac_start` began.
 * @param fed      Octets of the formatted message after its first block
 *                 absorbed so far: 0 after the start, advanced here.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad, as given to the start.
 * @param body     The plaintext body, read only; may be NULL iff
 *                 body_len is 0.
 * @param body_len Octets of body, as given to the start.
 * @param present  Octets of the message available, at most
 *                 aad_len + body_len.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_mac_feed(const struct rstx_sw_ccm *ctx,
			 uint8_t mac[RSTX_SW_CCM_BLOCK_LEN], uint32_t *fed,
			 const uint8_t *aad, uint16_t aad_len,
			 const uint8_t *body, uint16_t body_len,
			 uint32_t present);

/**
 * @brief Produce the tag from a chain that has absorbed its whole
 *        message.
 *
 * Implementation-level, not an OpenSTX primitive: the CBC-MAC masked by
 * keystream block 0 and cut to `mic_len` octets.
 *
 * @param ctx     Context holding the installed key.
 * @param nonce   13 octets, as given to the start.
 * @param mac     The chain, the whole message absorbed.
 * @param mic_len Octets of tag, as given to the start.
 * @param mic     Destination for the `mic_len`-octet tag.
 * @return 0 on success, -1 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_mac_finish(const struct rstx_sw_ccm *ctx,
			   const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			   const uint8_t mac[RSTX_SW_CCM_BLOCK_LEN],
			   uint8_t mic_len, uint8_t *mic);

/**
 * @brief Verify a tag and decrypt a body in place.
 *
 * Implementation-level, not an OpenSTX primitive: what the RAL runs
 * over a received frame before it closes the receive lifecycle.
 * The body is left decrypted whether or not the tag verified; the
 * caller is what removes a failed one, and the RAL erases every octet
 * it decrypted of a reception that does not end SUCCESS before it
 * reports it. `rstx_sw_ccm_open_from` with a deciphered prefix of 0.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, the sender's.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad; any value of the type (see Lengths).
 * @param body     Body to decrypt in place; may be NULL iff body_len
 *                 is 0.
 * @param body_len Octets of body; any value of the type (see Lengths).
 * @param mic_len  Octets of tag, as for `rstx_sw_ccm_seal`: the width
 *                 the frame was sealed at, which the tag is checked at
 *                 in full.
 * @param mic      The `mic_len`-octet tag received with the frame.
 * @return 0 if the tag verified, -1 if it did not, -2 if a parameter
 *         is unusable; a data length is never that, and a tag width the
 *         construction does not define is.
 */
int rstx_sw_ccm_open(const struct rstx_sw_ccm *ctx,
		     const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
		     const uint8_t *aad, uint16_t aad_len,
		     uint8_t *body, uint16_t body_len,
		     uint8_t mic_len, const uint8_t *mic);

/**
 * @brief Verify a tag and decrypt the rest of a body whose first octets
 *        are plaintext already.
 *
 * Implementation-level, not an OpenSTX primitive: what the RAL runs at a
 * reception's conclusion where data events deciphered a prefix of the
 * encrypted region with `rstx_sw_ccm_decipher`.
 * The counter stage runs over octets `plain` up to `body_len` only, and
 * the tag is then checked over the whole plaintext, so the answer is
 * the one `rstx_sw_ccm_open` gives over the whole ciphertext.
 *
 * @param ctx      Context holding the installed key.
 * @param nonce    13 octets, the sender's.
 * @param aad      Additional authenticated data, or NULL when empty.
 * @param aad_len  Octets of aad; any value of the type (see Lengths).
 * @param body     Body, its first `plain` octets plaintext and the rest
 *                 ciphertext, decrypted in place; may be NULL iff
 *                 body_len is 0.
 * @param body_len Octets of body; any value of the type (see Lengths).
 * @param plain    Octets at the start of body already deciphered, at
 *                 most body_len.
 * @param mic_len  Octets of tag, as for `rstx_sw_ccm_open`.
 * @param mic      The `mic_len`-octet tag received with the frame.
 * @return 0 if the tag verified, -1 if it did not, -2 if a parameter
 *         is unusable or the block provider failed.
 */
int rstx_sw_ccm_open_from(const struct rstx_sw_ccm *ctx,
			  const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			  const uint8_t *aad, uint16_t aad_len,
			  uint8_t *body, uint16_t body_len, uint16_t plain,
			  uint8_t mic_len, const uint8_t *mic);

/**
 * @brief Run the counter stage over part of a body, in place.
 *
 * Implementation-level, not an OpenSTX primitive: what the RAL runs at a
 * data event whose range reaches the encrypted region of a reception
 * still arriving, to make the reported octets plain ahead of the
 * integrity check. Octets `from` up to `to`
 * (exclusive) of the body take the keystream they take in the whole
 * body's counter stage, so a body deciphered in runs is the body
 * `rstx_sw_ccm_open` would have deciphered, and no tag is checked: the
 * tag is over the whole frame and `rstx_sw_ccm_open_from` checks it.
 *
 * A data event reports one octet position, so successive calls over one
 * reception often take a few octets each out of one keystream block.
 * `carry` and `carry_counter` keep one block from one call to the next:
 * a call starting inside the block they hold uses it rather than
 * computing it again, and leaves in them the last block it computed, so
 * any number of calls through one block cost that block once.
 * `*carry_counter` 0 holds no block, the body's
 * keystream counting from 1. The block is keystream and so secret
 * material; the caller zeroes both when the reception ends. Both NULL
 * runs without a carry.
 *
 * @param ctx           Context holding the installed key.
 * @param nonce         13 octets, the sender's.
 * @param body          The body the offsets index; may be NULL iff
 *                      to == from.
 * @param from          First octet to decipher.
 * @param to            One past the last octet to decipher, at least
 *                      from.
 * @param carry         RSTX_SW_CCM_BLOCK_LEN octets of carried
 *                      keystream, or NULL with `carry_counter` NULL.
 * @param carry_counter The counter of the block `carry` holds, 0 for
 *                      none; written with the last block computed.
 * @return 0 on success, -2 if a parameter is unusable or the block
 *         provider failed.
 */
int rstx_sw_ccm_decipher(const struct rstx_sw_ccm *ctx,
			 const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			 uint8_t *body, uint16_t from, uint16_t to,
			 uint8_t carry[RSTX_SW_CCM_BLOCK_LEN],
			 uint16_t *carry_counter);

/**
 * @brief Prove the cipher under a key just installed.
 *
 * Implementation-level, not an OpenSTX primitive: the check
 * `RAL_Crypto_ConfigureKey_Command` runs before it reports a key
 * installed, so a cipher that computes the wrong ciphertext, or cannot
 * compute under the key it was given, is caught before a frame is built
 * from it rather than after. Two halves:
 * - a known-answer test of the construction against a published vector
 *   (RFC 3610), under the vector's own key, at the vector's tag width
 *   and at the 4 octets `micSize` reads until written, in both
 *   directions;
 * - a frame sealed under `installed` and opened under it again, which
 *   must change the body, come back whole and refuse a tag with one bit
 *   moved, at the widest tag.
 *
 * It grades whichever block provider the image links, which is what
 * makes it a hardware engine's acceptance test as well as the portable
 * cipher's. The vector's key is a published one and the probe frame
 * holds no key material, so the test leaves no copy of a network key
 * behind.
 *
 * @param installed The context the key was just installed into.
 * @return 0 if every check passed, -1 otherwise.
 */
int rstx_sw_ccm_selftest(const struct rstx_sw_ccm *installed);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_SW_CCM_H_ */
