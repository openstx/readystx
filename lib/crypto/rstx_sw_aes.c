/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - portable AES-128 block cipher.
 *
 * AES-128 (FIPS 197) and nothing else: the provider side of
 * `lib/crypto/rstx_aes.h`, linked into an image whose platform has no
 * AES engine of its own. The CCM construction that calls it is
 * `rstx_sw_ccm.c` and is portable either way.
 *
 * The block cipher is used in one direction only. CCM authenticates
 * with CBC-MAC and encrypts with counter mode, and both call the
 * forward cipher, so no inverse cipher and no inverse S-box are
 * compiled - which is also why decrypting is the same keystream that
 * encrypted, the property the RAL uses to put a transmitted buffer's
 * plaintext back.
 */

#include <string.h>

#include <crypto/rstx_aes.h>

/** @brief Octets of one AES block. */
#define AES_BLOCK  RSTX_AES_BLOCK_LEN
/** @brief Rounds of AES-128 (FIPS 197, section 5). */
#define AES_ROUNDS 10

/* The seam sizes its key state for the largest provider, and this is
 * that provider: eleven round keys. Asserting it here is what turns a
 * future shrink of the seam's constant into a build failure rather than
 * a write past the caller's context. */
_Static_assert((AES_ROUNDS + 1) * AES_BLOCK <= RSTX_AES_KEY_STATE_LEN,
	       "the AES key state is too small for the round-key schedule");

/** @brief The forward S-box (FIPS 197, Figure 7). */
static const uint8_t aes_sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
	0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
	0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
	0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
	0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
	0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
	0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
	0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
	0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
	0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
	0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
	0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
	0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
	0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
	0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
	0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
	0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

/* bare-fixed: FIPS 197: xtime, rstx_aes_set_key, rstx_aes_encrypt */

/**
 * @brief Multiply by x in GF(2^8) with the AES reduction polynomial.
 *
 * @param a The field element.
 * @return a times x.
 */
static uint8_t xtime(uint8_t a)
{
	return (uint8_t)((a << 1) ^ ((a & 0x80u) ? 0x1bu : 0x00u));
}

void rstx_aes_set_key(struct rstx_aes_key *ks,
		      const uint8_t key[RSTX_AES_KEY_LEN])
{
	uint8_t rcon = 1;

	memcpy(ks->state, key, AES_BLOCK);
	for (int i = 1; i <= AES_ROUNDS; i++) {
		uint8_t *prev = ks->state + (i - 1) * AES_BLOCK;
		uint8_t *cur = ks->state + i * AES_BLOCK;

		cur[0] = (uint8_t)(prev[0] ^ aes_sbox[prev[13]] ^ rcon);
		cur[1] = (uint8_t)(prev[1] ^ aes_sbox[prev[14]]);
		cur[2] = (uint8_t)(prev[2] ^ aes_sbox[prev[15]]);
		cur[3] = (uint8_t)(prev[3] ^ aes_sbox[prev[12]]);
		for (int j = 4; j < AES_BLOCK; j++) {
			cur[j] = (uint8_t)(prev[j] ^ cur[j - 4]);
		}
		rcon = xtime(rcon);
	}
}

void rstx_aes_clear_key(struct rstx_aes_key *ks)
{
	/* The schedule is the key and ten keys derived from it, and this
	 * provider keeps no other copy. */
	volatile uint8_t *at = ks->state;

	for (size_t i = 0; i < sizeof(ks->state); i++) {
		at[i] = 0;
	}
}

int rstx_aes_encrypt(const struct rstx_aes_key *ks,
		     uint8_t s[RSTX_AES_BLOCK_LEN])
{
	for (int j = 0; j < AES_BLOCK; j++) {
		s[j] ^= ks->state[j];
	}
	for (int r = 1; r <= AES_ROUNDS; r++) {
		uint8_t t[AES_BLOCK];

		/* SubBytes and ShiftRows: row n rotates left by n, which
		 * over the column-major state is a fixed permutation. */
		t[0]  = aes_sbox[s[0]];   t[1]  = aes_sbox[s[5]];
		t[2]  = aes_sbox[s[10]];  t[3]  = aes_sbox[s[15]];
		t[4]  = aes_sbox[s[4]];   t[5]  = aes_sbox[s[9]];
		t[6]  = aes_sbox[s[14]];  t[7]  = aes_sbox[s[3]];
		t[8]  = aes_sbox[s[8]];   t[9]  = aes_sbox[s[13]];
		t[10] = aes_sbox[s[2]];   t[11] = aes_sbox[s[7]];
		t[12] = aes_sbox[s[12]];  t[13] = aes_sbox[s[1]];
		t[14] = aes_sbox[s[6]];   t[15] = aes_sbox[s[11]];

		if (r != AES_ROUNDS) {
			/* MixColumns, per column of four octets. */
			for (int c = 0; c < AES_BLOCK; c += 4) {
				uint8_t a0 = t[c], a1 = t[c + 1];
				uint8_t a2 = t[c + 2], a3 = t[c + 3];
				uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);

				t[c]     = (uint8_t)(a0 ^ x ^ xtime(a0 ^ a1));
				t[c + 1] = (uint8_t)(a1 ^ x ^ xtime(a1 ^ a2));
				t[c + 2] = (uint8_t)(a2 ^ x ^ xtime(a2 ^ a3));
				t[c + 3] = (uint8_t)(a3 ^ x ^ xtime(a3 ^ a0));
			}
		}
		for (int j = 0; j < AES_BLOCK; j++) {
			s[j] = (uint8_t)(t[j] ^ ks->state[r * AES_BLOCK + j]);
		}
	}
	/* Arithmetic over an array: there is no step here that can fail,
	 * so the seam's failure return is always 0 on this provider. */
	return 0;
}
