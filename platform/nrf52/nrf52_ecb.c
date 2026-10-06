/*
 * ReadySTX - the nRF52 AES block, from the part's ECB engine.
 *
 * The provider side of `lib/crypto/rstx_aes.h` for this family: the
 * CCM construction above it is unchanged portable code, and this file
 * only answers the question "what is AES-128 of this block under this
 * key". That is what makes an image built with the engine put the
 * same octets on air as one built without it, and it is why the whole
 * crypto suite is this file's conformance test whenever it runs on a
 * board.
 *
 * The engine is worth binding because the block is what costs: the
 * peripheral answers in a few microseconds where the portable provider
 * spends tens of them per block on this core, and the cipher runs at
 * the point of commit inside a slot.
 *
 * The part's other cipher engine, CCM, is a whole construction rather
 * than a block, so what it computes is chosen apart from what this
 * file provides and this file answers for neither choice. The octet
 * it forces into every tag - the first of its input packet, whether
 * the caller declared additional data or not - is the construction's
 * own header, which every backend in this tree authenticates, so a
 * tag it computes and a tag computed over this block are one tag over
 * one frame.
 *
 * ReadySTX owns NRF_ECB for the life of the image. Nothing else in
 * this tree touches it, and no cipher call here can preempt another:
 * the RAL runs the cipher at the point of commit and in the replayed
 * radio outcome, both of which are the same context. That ownership
 * is also what makes a busy AES core a refusal below rather than
 * something to retry - on this family ECB, CCM and AAR share one
 * core, and this image drives only the first.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <string.h>

#include <zephyr/toolchain.h>

#include <nrfx.h>

#include <crypto/rstx_aes.h>

/*
 * The engine's data area, addressed by ECBDATAPTR: the key, the block
 * going in and the block coming out, in that order and packed. The
 * nRF52 Product Specification fixes both the layout and the 48-octet
 * size, so the asserts below are the contract rather than tidiness -
 * padding here would point the peripheral's DMA at the wrong octets.
 */
struct nrf52_ecb_data {
	uint8_t key[RSTX_AES_KEY_LEN];
	uint8_t cleartext[RSTX_AES_BLOCK_LEN];
	uint8_t ciphertext[RSTX_AES_BLOCK_LEN];
};

BUILD_ASSERT(sizeof(struct nrf52_ecb_data) == 48,
	     "nRF52 ECB data area must pack to 48 octets");
BUILD_ASSERT(offsetof(struct nrf52_ecb_data, key) == 0,
	     "nRF52 ECB data area: the key is first");
BUILD_ASSERT(offsetof(struct nrf52_ecb_data, cleartext) == 16,
	     "nRF52 ECB data area: the input block follows the key");
BUILD_ASSERT(offsetof(struct nrf52_ecb_data, ciphertext) == 32,
	     "nRF52 ECB data area: the output block follows the input");

/* EasyDMA addresses it, so it is word-aligned and in RAM. One area
 * serves every key state, because the key travels with each call. */
static struct nrf52_ecb_data ecb_data __aligned(4);

/*
 * Iterations the completion spin is allowed. The block itself is a few
 * hundred core cycles and each iteration is several, so this is three
 * orders of magnitude past any legitimate wait: it can only be reached
 * by an engine that is not going to answer. Bounding it is what turns
 * a silent hang inside a slot into a command this stack can refuse,
 * which is the failure mode a timer-free layer can actually report.
 */
#define NRF52_ECB_SPIN_LIMIT 200000u

/*
 * The engine expands the key itself, so a key state here is the key
 * and the provider needs none of the room the seam reserves for a
 * round-key schedule.
 */
void rstx_aes_set_key(struct rstx_aes_key *ks,
		      const uint8_t key[RSTX_AES_KEY_LEN])
{
	memcpy(ks->state, key, RSTX_AES_KEY_LEN);
}

/*
 * Two copies of a key live in this provider: the key state, which here
 * is the key itself, and the engine's data area, which holds the key of
 * the last block computed until the next one overwrites it. Clearing a
 * key clears both, the data area whatever key it holds, since one area
 * serves every key state.
 */
void rstx_aes_clear_key(struct rstx_aes_key *ks)
{
	volatile uint8_t *at = ks->state;

	for (size_t i = 0; i < sizeof(ks->state); i++) {
		at[i] = 0;
	}
	at = ecb_data.key;
	for (size_t i = 0; i < sizeof(ecb_data.key); i++) {
		at[i] = 0;
	}
}

int rstx_aes_encrypt(const struct rstx_aes_key *ks,
		     uint8_t block[RSTX_AES_BLOCK_LEN])
{
	/*
	 * The key is written per call rather than at install time so
	 * that two key states can exist in one image without one of them
	 * silently encrypting under the other's key. It is sixteen
	 * octets against a block that costs microseconds.
	 */
	memcpy(ecb_data.key, ks->state, RSTX_AES_KEY_LEN);
	memcpy(ecb_data.cleartext, block, RSTX_AES_BLOCK_LEN);

	NRF_ECB->ECBDATAPTR = (uint32_t)&ecb_data;
	NRF_ECB->EVENTS_ENDECB = 0;
	NRF_ECB->EVENTS_ERRORECB = 0;
	/*
	 * The staging above is ordinary memory and the task below is a
	 * peripheral register, and this core may let the first sit in a
	 * write buffer while the second goes out. EasyDMA would then read
	 * the previous call's block. The barrier is the same rule the
	 * radio arm path obeys for the same reason, and it is the one
	 * line here that is not obviously needed and cannot be removed.
	 */
	__DMB();
	NRF_ECB->TASKS_STARTECB = 1;

	/*
	 * A spin, because the seam is a call that returns with the block
	 * computed and because the block is shorter than the work of
	 * getting off the CPU and back. Bounded, because an unbounded one
	 * would hang a slot instead of failing it.
	 *
	 * ERRORECB means the shared AES core was busy or the operation
	 * was stopped, and neither can happen in this image: nothing else
	 * here drives that core and nothing issues STOPECB. It is watched
	 * rather than assumed away, because the cost of watching is one
	 * comparison and the cost of being wrong is the slot.
	 */
	for (uint32_t spin = 0; spin < NRF52_ECB_SPIN_LIMIT; spin++) {
		if (NRF_ECB->EVENTS_ENDECB != 0) {
			memcpy(block, ecb_data.ciphertext,
			       RSTX_AES_BLOCK_LEN);
			return 0;
		}
		if (NRF_ECB->EVENTS_ERRORECB != 0) {
			break;
		}
	}

	/*
	 * A block that did not happen is refused rather than
	 * approximated, and the caller's octets are left as they were.
	 * Counter mode is why: every substitute a provider could write is
	 * a keystream, and a predictable keystream - zeroes above all -
	 * would put the payload on air under a header saying it was
	 * encrypted. So the failure travels up, the cipher call fails,
	 * and the command that asked for it is refused.
	 */
	return -1;
}
