/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - the AES-128 block the CCM construction runs on.
 *
 * Implementation-level, not an OpenSTX primitive: the specification
 * requires a RAL that has a cipher to protect frames with AES-CCM and
 * to support AES-128 (ral-security-service.md, "The Cipher") and says
 * nothing about how the block underneath it is computed. This header
 * is the seam between the two halves of that cipher.
 *
 * The CCM construction above it - the B0 block, the CBC-MAC chain, the
 * counter mode and the tag - is arithmetic and is the same on every
 * machine, so it is portable code in `rstx_sw_ccm.c`. The block cipher
 * is the half a part can do in hardware, so it is chosen at build
 * time: `rstx_sw_aes.c` is the portable provider, and a port with an
 * AES engine provides these two functions instead of linking it.
 * Exactly one provider is linked into an image.
 *
 * Putting the seam here rather than at `struct rstx_ral_crypto_backend`
 * is what makes a hardware cipher produce the same octets as a
 * software one rather than merely intending to: a provider supplies a
 * block and cannot change what a frame looks like, because every octet
 * of difference a cipher can produce comes from the construction above
 * it. The known-answer test that `RAL_Crypto_ConfigureKey_Command`
 * runs under every key it installs therefore grades whichever provider
 * the image carries.
 *
 * No function here may block, allocate or touch the OS: they run from
 * the contexts a radio outcome is replayed in.
 */

#ifndef READYSTX_AES_H_
#define READYSTX_AES_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief AES-128 key length in octets. */
#define RSTX_AES_KEY_LEN 16
/** @brief AES block length in octets. */
#define RSTX_AES_BLOCK_LEN 16

/**
 * @brief Octets of provider-private key state.
 *
 * Sized for the largest provider rather than negotiated, so that the
 * construction above the seam has one context layout whichever
 * provider is linked. The portable provider needs all of it (eleven
 * 16-octet round keys); an engine that expands the key itself needs
 * only the key, and leaves the rest alone.
 */
#define RSTX_AES_KEY_STATE_LEN 176

/**
 * @brief One installed AES-128 key, in whatever form its provider
 *        wants it.
 *
 * Implementation-level, not an OpenSTX primitive. Opaque above the
 * seam: nothing outside a provider may read `state`.
 */
struct rstx_aes_key {
	/** Provider-private. @note internal */
	uint8_t state[RSTX_AES_KEY_STATE_LEN];
};

/**
 * @brief Install a 128-bit key.
 *
 * Implementation-level, not an OpenSTX primitive: the block half of
 * `RAL_Crypto_ConfigureKey_Command`. The caller's storage is not
 * referenced afterwards.
 *
 * @param ks  Key state to write.
 * @param key 16 octets of key material, copied.
 */
void rstx_aes_set_key(struct rstx_aes_key *ks,
		      const uint8_t key[RSTX_AES_KEY_LEN]);

/**
 * @brief Set an installed key to zero, with every copy of it the
 *        provider keeps.
 *
 * Implementation-level, not an OpenSTX primitive: the block half of
 * setting to zero every copy of a key the RAL withdraws, replaces or
 * removes (ral-security-service.md, "The Cipher"). The key state is
 * zeroed whole, and so is any copy of the key a provider keeps outside
 * it - an engine's own data area, where the key travels with each
 * block. The writes are made through volatile storage, so a compiler
 * cannot drop them as dead.
 *
 * @param ks Key state to clear.
 */
void rstx_aes_clear_key(struct rstx_aes_key *ks);

/**
 * @brief Encrypt one block in place under an installed key.
 *
 * Implementation-level, not an OpenSTX primitive. The forward cipher
 * only: CCM authenticates with CBC-MAC and encrypts with counter mode
 * and both call this direction, so no provider owes an inverse.
 *
 * A provider that cannot compute the block reports it and leaves
 * `block` alone, and the construction above fails the whole operation.
 * There is no substitute value a provider may write instead, and the
 * reason is counter mode: the keystream is XORed with the payload, so
 * a block of zeroes would put the plaintext on air under a header
 * claiming it was encrypted. A cipher that cannot run must refuse, not
 * approximate.
 *
 * @param ks    Key state holding the installed key.
 * @param block 16 octets, encrypted in place on success and untouched
 *              otherwise.
 * @return 0 when the block was computed, nonzero when it was not.
 */
int rstx_aes_encrypt(const struct rstx_aes_key *ks,
		     uint8_t block[RSTX_AES_BLOCK_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_AES_H_ */
