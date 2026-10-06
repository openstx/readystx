/*
 * ReadySTX cipherprobe - what this part's cipher engines compute, and
 * what each way of computing AES-CCM-128 costs on it.
 *
 * The RAL takes its cipher from the platform port, so which engine
 * backs it is a port question and not a specification one. This part
 * has two engines and neither is obviously the answer, so the probe
 * asks both the same two questions a backend has to pass:
 *
 *   Does it compute the frame this tree transmits?  A backend that
 *   computes a different MIC over the same octets is not a faster
 *   backend, it is a second network. So the probe runs each engine
 *   against `lib/crypto/`, which is the reference every published
 *   vector is checked through.
 *
 *   What does it cost?  The cipher runs at the point of commit, inside
 *   the slot, before the port arms the radio. A backend pays for
 *   itself in that window or not at all.
 *
 * There is no RAL here and no radio: nothing this file measures needs
 * either, and a probe that armed an operation would be measuring the
 * port instead. Costs are read off the cycle counter
 * (CONFIG_TIMING_FUNCTIONS), which on this family is the CPU's own at
 * 64 MHz; the kernel clock is the 32.768 kHz RTC and its tick is
 * longer than every quantity here.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/timing/timing.h>

#include <nrfx.h>

#include <crypto/rstx_sw_ccm.h>

LOG_MODULE_REGISTER(cipherprobe, LOG_LEVEL_INF);

/*
 * The two body sizes worth timing, and why these two.
 *
 * SHORT is the payload rstx-bcast floods by default, four octets,
 * which it seals in `BUFFER_REGION_ENCRYPTED` behind the Core header.
 * It is the smallest interesting case and the one the bench flies.
 *
 * LONG is the other end of the same arithmetic: the largest
 * `BUFFER_REGION_ENCRYPTED` a Bluetooth PHY frame carries behind the
 * header a protected frame of rstx-bcast carries,
 * `RSTX_CORE_HDR_SIZE_ADDRESSED`, fifteen octets, and the four-octet
 * tag: 251 - 15 - 4 of the 251 octets the PHY carries. Nothing in
 * this tree sends one; a client may, and the cost of a cipher grows
 * with the body where the cost of arming a radio does not.
 */
#define BODY_SHORT 4
#define BODY_LONG  232

/*
 * The same arithmetic on the other PHY this tree binds: 127 octets of
 * PSDU, less the two-octet FCS the PSDU ends with, the fifteen-octet
 * header and the four-octet tag. It is the largest
 * `BUFFER_REGION_ENCRYPTED` an 802.15.4 frame of that header carries,
 * and it is here because the start rule's fourth corner is the one whose
 * residual nothing has timed - the other three are decryptions this
 * probe already makes, and interpolating the fourth from them would be
 * arithmetic offered as a measurement.
 */
#define BODY_IEEE_LONG 106

/* Iterations each cost is averaged over. Large enough that the counter
 * read either side is noise, small enough that the whole probe is over
 * before a console reader wonders. */
#define ITERATIONS 512

/* The published key the suite's vectors use, so a run that disagrees
 * with the host suite disagrees about the part rather than the key. */
static const uint8_t probe_key[RSTX_SW_CCM_KEY_LEN] = {
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

/*
 * A nonce with the top bit of octet 4 SET: that bit is the Bluetooth
 * CCM nonce's direction flag, which is part of the nonce and which the
 * engine takes from a field software writes per operation, so a nonce
 * carrying it is one both backends must agree on.
 */
static const uint8_t probe_nonce[RSTX_SW_CCM_NONCE_LEN] = {
	0x11, 0x22, 0x33, 0x44, 0xd5, 0x66, 0x77, 0x88,
	0x99, 0xaa, 0xbb, 0xcc, 0xdd,
};

static struct rstx_sw_ccm sw;

/* ------------------------------------------------------------------ */
/* The part's AES-CCM engine                                          */
/* ------------------------------------------------------------------ */

/*
 * The CCM peripheral's configuration blob, addressed by CNFPTR. The
 * nRF52840 Product Specification lays it out as the key, a nine-octet
 * packet-counter field and an eight-octet IV; the counter's first five
 * octets and the IV are together the thirteen octets of a Bluetooth
 * CCM nonce, which is why a nonce maps onto it at all.
 */
struct ccm_cnf {
	uint8_t key[16];
	uint8_t pktctr[9];
	uint8_t iv[8];
} __packed;

BUILD_ASSERT(sizeof(struct ccm_cnf) == 33, "CCM CNFPTR blob is 33 octets");

/*
 * The peripheral reads and writes Link Layer packets rather than bare
 * bodies: three octets of header, then the body, then the tag it
 * appends. The first of those three is the octet it authenticates.
 */
#define CCM_PREFIX_LEN 3
#define CCM_MIC_LEN    4
#define CCM_BODY_MAX   251

/* The keystream area the peripheral is given for its own working
 * state: the largest body plus one AES block, which is the sizing
 * Nordic's own Link Layer uses. Undersizing it is a silent DMA
 * overrun into whatever follows in BSS. */
static uint8_t ccm_scratch[CCM_BODY_MAX + 16] __aligned(4);

/* A whole Link Layer packet either way: the three-octet header, the
 * largest body and the tag the engine appends. */
#define CCM_PACKET_MAX (CCM_PREFIX_LEN + CCM_BODY_MAX + CCM_MIC_LEN)

static struct ccm_cnf ccm_cnf __aligned(4);
static uint8_t ccm_in[CCM_PACKET_MAX] __aligned(4);
static uint8_t ccm_out[CCM_PACKET_MAX] __aligned(4);

/*
 * The keystream length an operation over this body programs. The
 * register is only defined over [0x1b, 0xfb], so a shorter operation
 * still asks for the floor and over-generates, which costs time and not
 * correctness; and the length it is clamped against is the WIRE length,
 * the body and the tag together, because that is the packet the engine
 * decrypts. The distinction is four octets and reaches a figure only
 * where it crosses a block, but a probe programming a neighbouring
 * value would be measuring a different configuration of the engine.
 */
static uint16_t ccm_maxpacketsize(uint16_t body_len)
{
	uint16_t wire = (uint16_t)(body_len + CCM_MIC_LEN);

	return wire < 0x1bu ? 0x1bu : wire;
}

static void ccm_bring_up(void)
{
	NRF_CCM->ENABLE = CCM_ENABLE_ENABLE_Disabled;
	NRF_CCM->ENABLE = CCM_ENABLE_ENABLE_Enabled;
	NRF_CCM->INTENCLR = ~0u;
	NRF_CCM->SHORTS = 0;
	NRF_CCM->CNFPTR = (uint32_t)&ccm_cnf;
	NRF_CCM->SCRATCHPTR = (uint32_t)ccm_scratch;
	NRF_CCM->INPTR = (uint32_t)ccm_in;
	NRF_CCM->OUTPTR = (uint32_t)ccm_out;
}

/*
 * Load one nonce into the blob.
 *
 * The engine's first five nonce octets are a 39-bit counter and a
 * one-bit direction flag, and the blob keeps them in two fields: the
 * counter in the eight octets after the key, the flag in the one after
 * that. So the nonce's octet 4 splits - its low seven bits are the
 * counter's last, its top bit is the direction - and BOTH reach the
 * engine. Dropping the top bit would make this backend compute a
 * different nonce than a software one over the same thirteen octets.
 */
static void ccm_load_nonce(const uint8_t *nonce)
{
	memcpy(ccm_cnf.key, probe_key, sizeof(ccm_cnf.key));
	memcpy(ccm_cnf.pktctr, nonce, 5);
	ccm_cnf.pktctr[4] &= 0x7fu;
	memset(&ccm_cnf.pktctr[5], 0, 3);
	ccm_cnf.pktctr[8] = (uint8_t)(nonce[4] >> 7);
	memcpy(ccm_cnf.iv, nonce + 5, 8);
}

/*
 * Encrypt one body with the peripheral and wait for it. The RAL's
 * backend contract is a call that returns with the work done
 * (`struct rstx_ral_crypto_backend`), so a spin is what a backend
 * built on this engine would owe, and timing anything else would
 * flatter it.
 *
 * `hdr` is the octet the engine authenticates. It is not a parameter
 * of the operation in any useful sense: the engine takes it from the
 * input packet whether a caller has one to give or not.
 */
static void ccm_seal(const uint8_t *nonce, uint8_t hdr, const uint8_t *body,
		     uint16_t body_len)
{
	ccm_load_nonce(nonce);

	ccm_in[0] = hdr;
	ccm_in[1] = (uint8_t)body_len;
	ccm_in[2] = 0;
	memcpy(&ccm_in[CCM_PREFIX_LEN], body, body_len);

	NRF_CCM->MODE = (CCM_MODE_MODE_Encryption << CCM_MODE_MODE_Pos) |
			(CCM_MODE_DATARATE_2Mbit << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = ccm_maxpacketsize(body_len);
#endif
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;
	__DMB();
	NRF_CCM->TASKS_KSGEN = 1;

	while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
	}
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;
}

/* ------------------------------------------------------------------ */
/* The part's AES block engine                                        */
/* ------------------------------------------------------------------ */

/*
 * ECB's data area, addressed by ECBDATAPTR: key, one block in, one
 * block out. The peripheral is an AES-128 block and nothing more,
 * which is why it can stand under the same CCM construction the
 * portable cipher runs and produce the same octets.
 */
struct ecb_data {
	uint8_t key[16];
	uint8_t cleartext[16];
	uint8_t ciphertext[16];
};

BUILD_ASSERT(sizeof(struct ecb_data) == 48, "ECB data area is 48 octets");

static struct ecb_data ecb_data __aligned(4);

static void ecb_bring_up(void)
{
	NRF_ECB->INTENCLR = ~0u;
	NRF_ECB->ECBDATAPTR = (uint32_t)&ecb_data;
	memcpy(ecb_data.key, probe_key, sizeof(ecb_data.key));
}

/* One AES-128 block through the peripheral, synchronously: the same
 * shape the CCM construction calls its block cipher in. The barrier is
 * the port's rule and not decoration - the staged block is ordinary
 * memory and the task is a register, so without it the engine can read
 * the previous call's octets. */
static void ecb_block(const uint8_t in[16], uint8_t out[16])
{
	memcpy(ecb_data.cleartext, in, 16);
	NRF_ECB->EVENTS_ENDECB = 0;
	NRF_ECB->EVENTS_ERRORECB = 0;
	__DMB();
	NRF_ECB->TASKS_STARTECB = 1;
	while (NRF_ECB->EVENTS_ENDECB == 0 && NRF_ECB->EVENTS_ERRORECB == 0) {
	}
	memcpy(out, ecb_data.ciphertext, 16);
}

/* ------------------------------------------------------------------ */
/* What each engine computes                                          */
/* ------------------------------------------------------------------ */

static uint8_t plain[CCM_BODY_MAX];
static uint8_t work_a[CCM_BODY_MAX];
static uint8_t work_b[CCM_BODY_MAX];
static uint8_t mic_a[CCM_MIC_LEN];
static uint8_t mic_b[CCM_MIC_LEN];

static void fill_plain(void)
{
	for (int i = 0; i < CCM_BODY_MAX; i++) {
		plain[i] = (uint8_t)(0xa0 + i);
	}
}

/*
 * Octets on the console are evidence rather than debugging, so the
 * first sixteen are logged and the rest is left to the comparisons
 * below: a run that agrees on a prefix and a tag and disagrees
 * somewhere in the middle would be a defect this probe could not
 * produce, since every comparison here is over the whole body.
 */
static void log_octets(const char *tag, const uint8_t *p, uint16_t n)
{
	char line[3 * 16 + 1];
	uint16_t chunk = (uint16_t)MIN(16, n);
	int used = 0;

	for (uint16_t i = 0; i < chunk; i++) {
		used += snprintk(&line[used], sizeof(line) - used, "%02x ",
				 p[i]);
	}
	LOG_INF("%-24s %s%s", tag, line, n > chunk ? "..." : "");
}

/*
 * The comparison that decides what an engine backing this RAL has to
 * compute.
 *
 * The construction authenticates the octets a client declares in
 * `BUFFER_REGION_AUTHENTICATED` and nothing else, and a protected
 * frame's Core header is that region on every PHY, so a backend's tag
 * covers the whole header. This part's CCM engine authenticates one
 * masked octet of its own packet's header and no more, and the
 * question for it is what that forced octet does to a tag. The three
 * answers below separate that: what the construction computes over no
 * authenticated input at all, what it computes over the one masked
 * octet the engine takes from its packet, and what the engine itself
 * computes. The engine matching the second and neither the first nor
 * the declared header is why this part's CCM engine does not back the
 * RAL.
 */
static void probe_computes(uint16_t body_len)
{
	const uint8_t hdr = 0x1fu;
	const uint8_t hdr_masked = (uint8_t)(hdr & 0xe3u);
	bool ct_same;
	bool mic_same;

	LOG_INF("--- what each engine computes, body %u octets ---", body_len);

	/* The construction over no authenticated input at all, which is
	 * what a peer that authenticates no header of its own computes. */
	memcpy(work_a, plain, body_len);
	(void)rstx_sw_ccm_seal(&sw, probe_nonce, NULL, 0, work_a, body_len,
			       CCM_MIC_LEN,
			       mic_a);
	log_octets("cipher, aad 0, ct", work_a, body_len);
	log_octets("cipher, aad 0, mic", mic_a, CCM_MIC_LEN);

	/* The same body through the part's CCM engine. */
	ccm_seal(probe_nonce, hdr, plain, body_len);
	log_octets("ccm engine, ct      ", &ccm_out[CCM_PREFIX_LEN], body_len);
	log_octets("ccm engine, mic     ",
		   &ccm_out[CCM_PREFIX_LEN + body_len], CCM_MIC_LEN);

	ct_same = memcmp(work_a, &ccm_out[CCM_PREFIX_LEN], body_len) == 0;
	mic_same = memcmp(mic_a, &ccm_out[CCM_PREFIX_LEN + body_len],
			  CCM_MIC_LEN) == 0;
	LOG_INF("ccm engine vs no authenticated input: ct %s, mic %s",
		ct_same ? "same" : "DIFFERS", mic_same ? "same" : "DIFFERS");

	/*
	 * The same body again, with the one octet the engine takes from
	 * the packet offered to the portable cipher as additional data.
	 * If this is the comparison that matches, the engine's AAD is
	 * not optional: it authenticates an octet whether the partition
	 * declares one or not.
	 */
	memcpy(work_b, plain, body_len);
	(void)rstx_sw_ccm_seal(&sw, probe_nonce, &hdr_masked, 1, work_b,
			       body_len, CCM_MIC_LEN, mic_b);
	ct_same = memcmp(work_b, &ccm_out[CCM_PREFIX_LEN], body_len) == 0;
	mic_same = memcmp(mic_b, &ccm_out[CCM_PREFIX_LEN + body_len],
			  CCM_MIC_LEN) == 0;
	LOG_INF("ccm engine vs one masked octet of aad: ct %s, mic %s",
		ct_same ? "same" : "DIFFERS", mic_same ? "same" : "DIFFERS");

	/* And what the two portable runs say about each other, which is
	 * the same statement with no hardware in it. */
	LOG_INF("cipher aad 0 vs aad 1: ct %s, mic %s",
		memcmp(work_a, work_b, body_len) == 0 ? "same" : "DIFFERS",
		memcmp(mic_a, mic_b, CCM_MIC_LEN) == 0 ? "same" :
								 "DIFFERS");

	/*
	 * Whether the engine will work in the buffer it was handed. It
	 * decides where a backend's seal may write: the transmit
	 * direction cannot be in place, so a seal composes its frame in
	 * the port's own storage, and the receive direction can.
	 */
	ccm_load_nonce(probe_nonce);
	ccm_in[0] = hdr;
	ccm_in[1] = (uint8_t)body_len;
	ccm_in[2] = 0;
	memcpy(&ccm_in[CCM_PREFIX_LEN], plain, body_len);
	NRF_CCM->OUTPTR = (uint32_t)ccm_in;
	NRF_CCM->MODE = (CCM_MODE_MODE_Encryption << CCM_MODE_MODE_Pos) |
			(CCM_MODE_DATARATE_2Mbit << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = ccm_maxpacketsize(body_len);
#endif
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;
	__DMB();
	NRF_CCM->TASKS_KSGEN = 1;
	while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
	}
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->OUTPTR = (uint32_t)ccm_out;

	LOG_INF("ccm engine in place (INPTR == OUTPTR) vs out of place: "
		"ct %s, mic %s",
		memcmp(&ccm_in[CCM_PREFIX_LEN], &ccm_out[CCM_PREFIX_LEN],
		       body_len) == 0 ?
			"same" :
			"DIFFERS",
		memcmp(&ccm_in[CCM_PREFIX_LEN + body_len],
		       &ccm_out[CCM_PREFIX_LEN + body_len], CCM_MIC_LEN) == 0 ?
			"same" :
			"DIFFERS");

}

/*
 * Whether the block engine is the same AES the portable cipher runs.
 *
 * It has no frame format to disagree about, so the only question is
 * the block, and the portable cipher hands one over without exporting
 * it. CCM encrypts in counter mode: the ciphertext of a body of zeroes
 * IS the keystream, and the keystream's first block is AES over the
 * counter block A1, which is the flags octet the two-octet length
 * field fixes at 1, the nonce, and the counter as two octets
 * big-endian (NIST SP 800-38C). So the probe builds A1, asks the
 * engine for AES over it, and asks the portable cipher for sixteen
 * octets of keystream. Two answers to one question.
 */
static void probe_same_aes(void)
{
	uint8_t a1[16];
	uint8_t hw[16];
	uint8_t zero[16] = { 0 };
	uint8_t mic[CCM_MIC_LEN];

	a1[0] = 0x01u;
	memcpy(&a1[1], probe_nonce, RSTX_SW_CCM_NONCE_LEN);
	a1[14] = 0x00u;
	a1[15] = 0x01u;

	ecb_block(a1, hw);
	(void)rstx_sw_ccm_seal(&sw, probe_nonce, NULL, 0, zero, sizeof(zero),
			       CCM_MIC_LEN,
			       mic);

	log_octets("ecb engine, aes(A1)", hw, 16);
	log_octets("cipher, keystream", zero, 16);
	LOG_INF("the block engine computes the linked cipher's AES: %s",
		memcmp(hw, zero, 16) == 0 ? "yes" : "NO");
}

/* ------------------------------------------------------------------ */
/* What each engine costs                                             */
/* ------------------------------------------------------------------ */

static uint32_t ns_per_call(timing_t start, timing_t end, uint32_t calls)
{
	uint64_t cycles = timing_cycles_get(&start, &end);

	return (uint32_t)(timing_cycles_to_ns(cycles) / calls);
}

static void probe_costs(uint16_t body_len)
{
	timing_t t0, t1;
	uint8_t block[16] = { 0 };

	LOG_INF("--- what each engine costs, body %u octets ---", body_len);

	memcpy(work_a, plain, body_len);
	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		(void)rstx_sw_ccm_seal(&sw, probe_nonce, NULL, 0, work_a,
				       body_len, CCM_MIC_LEN, mic_a);
	}
	t1 = timing_counter_get();
	LOG_INF("cipher seal        %8u ns", ns_per_call(t0, t1, ITERATIONS));

	/*
	 * The same construction in the other direction, because the
	 * comparison it feeds is across directions and was one-sided.
	 * An engine started ahead of the octets it reads is priced by the
	 * RESIDUAL a decryption leaves after the frame's last octet, set
	 * beside this construction's cost - so a seal alone compares a
	 * measured decryption with a measured seal and leaves the reader
	 * to assume the two agree. They should: counter mode and the
	 * CBC-MAC run the same stages over the same lengths whichever
	 * end they start from, and the only asymmetry is the tag, built
	 * in one direction and compared in the other. That is an
	 * argument, and this row is the run.
	 *
	 * The verdict is reported from a sealed body opened ONCE, which
	 * is the only call here whose tag can verify: the loop leaves the
	 * body alternating between ciphertext and plaintext, exactly as
	 * the seal loop above re-seals what it sealed, and every call
	 * runs the same stages over the same lengths whether its tag
	 * verifies or not (`rstx_sw_ccm_open` decrypts either way).
	 */
	memcpy(work_b, plain, body_len);
	(void)rstx_sw_ccm_seal(&sw, probe_nonce, NULL, 0, work_b, body_len,
			       CCM_MIC_LEN,
			       mic_b);
	LOG_INF("cipher open, the sealed body: mic %s",
		rstx_sw_ccm_open(&sw, probe_nonce, NULL, 0, work_b, body_len,
				 CCM_MIC_LEN,
				 mic_b) == 0 ? "passes" : "FAILS");
	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		(void)rstx_sw_ccm_open(&sw, probe_nonce, NULL, 0, work_b,
				       body_len, CCM_MIC_LEN, mic_b);
	}
	t1 = timing_counter_get();
	LOG_INF("cipher open        %8u ns", ns_per_call(t0, t1, ITERATIONS));

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		ccm_seal(probe_nonce, 0x1fu, plain, body_len);
	}
	t1 = timing_counter_get();
	LOG_INF("ccm engine seal    %8u ns", ns_per_call(t0, t1, ITERATIONS));

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		ecb_block(block, block);
	}
	t1 = timing_counter_get();
	LOG_INF("ecb engine block   %8u ns", ns_per_call(t0, t1, ITERATIONS));

	/*
	 * The block count the construction runs over this body, printed
	 * because it is what relates the two measured rows above and not
	 * because their product is one of them. Multiplying it by the
	 * block is a HYPOTHESIS about what an engine-backed cipher costs,
	 * and it is a wrong one - the construction's own work outside the
	 * blocks is a third of the seal at this body size. The measured
	 * answer is the `cipher seal` row of an engine.conf run.
	 */
	LOG_INF("blocks this body runs %5u", 2u + 2u * ((body_len + 15u) / 16u));
}

/* ------------------------------------------------------------------ */
/* When the engine reads its input                                    */
/* ------------------------------------------------------------------ */

/*
 * A cipher that starts while the frame is still arriving rests on one
 * property of the engine and nothing else: that it READS its input as
 * it works rather than taking a copy when the task fires. Everything a
 * design could compute about where to start the cipher is arithmetic
 * over that property, and nothing in this tree, in the part's
 * specification or in the donor codebase states it - the on-the-fly
 * mode states a completion guarantee under three preconditions, which
 * is a different claim.
 *
 * So the probe asks the engine directly, with no radio in it. Fire the
 * cipher over a body, wait a measured interval, overwrite one block of
 * the INPUT, and see which octets came out. If the output carries the
 * overwritten block the engine had not read it yet; if it carries the
 * original the engine had. Sweeping the interval finds the instant
 * each block is read, and the slope of those instants is the rate at
 * which the engine consumes a frame.
 *
 * Two answers are possible and both are informative. A transition that
 * moves later as the block index rises is an engine that streams, and
 * the sequence IS its read schedule. A transition at zero for every
 * block is an engine that has already taken the whole input by the
 * time the first store lands, and a cipher started mid-frame would
 * read octets the radio has not written.
 */

/* The interval sweep: how far past the CRYPT trigger the overwrite is
 * placed, and in what steps. The ceiling is above the longest whole
 * seal this part measures, so a block whose read is never observed is
 * a result rather than a truncation. */
#define READ_SWEEP_MAX_NS   400000u
#define READ_SWEEP_STEP_NS    1000u

/* Consecutive steps that must agree before a transition is believed.
 * One step either way is the store landing inside the block the engine
 * is reading, which is neither before nor after it. */
#define READ_SWEEP_SETTLE 3u

/* The pattern an overwritten block carries. It differs from `plain` in
 * every octet, so a block read after the store cannot coincide with
 * one read before it. */
#define READ_MARK 0x5au

/* The other edge of a sweep's bracket: the last delay at which the
 * disturbance still reached the output, which is one step below the
 * first at which it did not. Clamped at zero rather than subtracted,
 * because a read the engine makes before the first store lands
 * reports a first delay of zero, and an unsigned step taken off that
 * would print four thousand million nanoseconds for an engine that
 * read immediately - the one reading this sweep exists to be able to
 * report. */
static uint32_t sweep_lower(uint32_t first, uint32_t step)
{
	return first > step ? first - step : 0u;
}

static uint8_t ccm_ref[CCM_PACKET_MAX];
/* The sealed frame a decrypting run starts from, kept apart from
 * `ccm_ref` because a decrypt's reference output is its plaintext and
 * its input is the ciphertext - one buffer cannot be both. */
static uint8_t ccm_seed_frame[CCM_PACKET_MAX];

static void spin_ns(uint32_t ns)
{
	timing_t t0 = timing_counter_get();
	timing_t now;

	do {
		now = timing_counter_get();
	} while ((uint32_t)timing_cycles_to_ns(timing_cycles_get(&t0, &now)) <
		 ns);
}

/*
 * One sealing run whose input is disturbed `delay_ns` after the cipher
 * is triggered. `blk` is the 16-octet block of the body to disturb;
 * `delay_ns` of UINT32_MAX disturbs it before the trigger instead,
 * which is the control: the store is then unambiguously ahead of every
 * read the engine could make, so an output equal to the reference
 * would say the disturbance is not observable at all and the whole
 * sweep means nothing.
 *
 * `maxpkt` is the keystream length the operation programs, passed
 * rather than derived because the two quantities the sweep separates
 * are the body's length and the keystream's, and every run this tree
 * makes has them different: the register's own floor is 27 and the
 * body this protocol seals is four.
 */
static void ccm_run_disturbed(const uint8_t *nonce, uint8_t hdr,
			      const uint8_t *body, uint16_t body_len,
			      uint16_t maxpkt, uint16_t blk, uint32_t delay_ns,
			      bool decrypt, uint32_t datarate)
{
	bool disturb = blk != UINT16_MAX;
	uint16_t off = disturb ? (uint16_t)(CCM_PREFIX_LEN + blk * 16u) : 0u;
	uint16_t span = disturb ?
		(uint16_t)MIN(16, (int)(CCM_PREFIX_LEN + body_len) - (int)off) : 0u;

	ccm_load_nonce(nonce);

	if (decrypt) {
		/* A frame this part sealed, so the octets disturbed below
		 * are ciphertext the engine is about to recover. */
		memcpy(ccm_in, ccm_seed_frame,
		       CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
		ccm_in[1] = (uint8_t)(body_len + CCM_MIC_LEN);
	} else {
		ccm_in[0] = hdr;
		ccm_in[1] = (uint8_t)body_len;
		ccm_in[2] = 0;
		memcpy(&ccm_in[CCM_PREFIX_LEN], body, body_len);
	}

	NRF_CCM->MODE = ((decrypt ? CCM_MODE_MODE_Decryption :
				    CCM_MODE_MODE_Encryption)
			 << CCM_MODE_MODE_Pos) |
			(datarate << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = maxpkt;
#else
	ARG_UNUSED(maxpkt);
#endif
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;

	if (disturb && delay_ns == UINT32_MAX) {
		memset(&ccm_in[off], READ_MARK, span);
	}
	__DMB();
	NRF_CCM->TASKS_KSGEN = 1;

	if (disturb && delay_ns != UINT32_MAX) {
		spin_ns(delay_ns);
		memset(&ccm_in[off], READ_MARK, span);
		/* The store is ordinary memory and the engine reads it
		 * by DMA, so it has to be pushed before the wait below
		 * can mean anything. */
		__DMB();
	}

	while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
	}
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;
}

/* Whether the output of the run just made carries the disturbance.
 * Only the disturbed block is compared: counter mode keeps every other
 * block identical, and the tag would report a disturbance anywhere. */
static bool disturbance_took(uint16_t blk, uint16_t body_len)
{
	uint16_t off = (uint16_t)(CCM_PREFIX_LEN + blk * 16u);
	uint16_t span = (uint16_t)MIN(16u, CCM_PREFIX_LEN + body_len - off);

	return memcmp(&ccm_out[off], &ccm_ref[off], span) != 0;
}

/*
 * The instant one block of one operation is first read, or UINT32_MAX
 * where the sweep reached its ceiling without the reads settling.
 * `*measurable` says whether the per-block control reached the output
 * at all; a block whose control does not is one this sweep says
 * nothing about, and that is a result rather than a missing row.
 *
 * The reference instant is the CIPHER TASK, `TASKS_KSGEN`, which is
 * the one an early cipher would fire, the instant the start rule
 * calls `T`. It is not the CRYPT task: CRYPT is started by the
 * ENDKSGEN short, so every instant reported here carries the key
 * generation stage inside it, which is between 11 and 43 us of the
 * figure depending on the keystream length. A reader taking these as
 * offsets from CRYPT would under-state the engine's reach by that
 * much, in the direction that matters.
 *
 * One implementation of the sweep, used by both the schedule over the
 * blocks of one operation and the sweep of the first read over the
 * keystream length: two would be two methods, and the two consoles
 * would be comparable only by argument.
 */
static uint32_t probe_block_first_read(uint16_t blk, uint16_t body_len,
				       uint16_t maxpkt, bool decrypt,
				       uint32_t datarate, uint32_t ceiling,
				       uint32_t step, bool *measurable)
{
	/*
	 * What comes back is the first delay at which the disturbance no
	 * longer reached the output, so the read happened at or BEFORE
	 * it and one step earlier it had not happened yet: the read is
	 * in (`return` - `step`, `return`]. Which edge a caller wants is
	 * not a detail. A rule that must not let the engine read ahead
	 * of the radio needs a LOWER bound on this offset, and the
	 * returned value is the upper one - taking it for the floor
	 * over-states the engine's patience by a whole step, before the
	 * sweep's own resolution is counted (`probe_sweep_resolution`,
	 * which is why a store at a nominal zero delay is not at zero).
	 */
	const uint8_t hdr = 0x1fu;
	uint32_t settled = 0;
	uint32_t first_quiet = UINT32_MAX;
	uint32_t ns;

	/*
	 * The control, and it runs per block rather than once: a
	 * disturbance placed before the trigger must reach the output. If
	 * it does not, this block's sweep says nothing about the engine.
	 */
	ccm_run_disturbed(probe_nonce, hdr, plain, body_len, maxpkt, blk,
			  UINT32_MAX, decrypt, datarate);
	*measurable = disturbance_took(blk, body_len);
	if (!*measurable) {
		return UINT32_MAX;
	}

	for (ns = 0; ns <= ceiling; ns += step) {
		ccm_run_disturbed(probe_nonce, hdr, plain, body_len, maxpkt,
				  blk, ns, decrypt, datarate);
		if (disturbance_took(blk, body_len)) {
			settled = 0;
			first_quiet = UINT32_MAX;
			continue;
		}
		if (first_quiet == UINT32_MAX) {
			first_quiet = ns;
		}
		if (++settled >= READ_SWEEP_SETTLE) {
			return first_quiet;
		}
	}
	return UINT32_MAX;
}

/* The reference run every disturbed comparison of `body_len` is made
 * against, left in `ccm_ref` with the sealed frame in
 * `ccm_seed_frame`. Decrypting, the reference first has to BE the
 * sealed frame the disturbed runs start from, so the seal is taken,
 * kept, and then run through undisturbed. */
static void probe_reference_run(uint16_t body_len, uint16_t maxpkt,
				bool decrypt, uint32_t datarate)
{
	ccm_seal(probe_nonce, 0x1fu, plain, body_len);
	memcpy(ccm_seed_frame, ccm_out, sizeof(ccm_seed_frame));
	memcpy(ccm_ref, ccm_out, sizeof(ccm_ref));
	if (decrypt) {
		ccm_run_disturbed(probe_nonce, 0x1fu, plain, body_len, maxpkt,
				  UINT16_MAX, 0u, true, datarate);
		memcpy(ccm_ref, ccm_out, sizeof(ccm_ref));
	}
}

/* The sweep's reach and its step follow the direction rather than a
 * constant: a paced decrypt of the long body runs an order of
 * magnitude longer than an unpaced encrypt of it. */
static uint32_t probe_sweep_ceiling(bool decrypt)
{
	return decrypt ? 16u * READ_SWEEP_MAX_NS : READ_SWEEP_MAX_NS;
}

static uint32_t probe_sweep_step(bool decrypt)
{
	return decrypt ? 10u * READ_SWEEP_STEP_NS : READ_SWEEP_STEP_NS;
}

static void probe_read_schedule(uint16_t body_len, bool decrypt,
				uint32_t datarate, const char *rate_name)
{
	uint16_t blocks = (uint16_t)((body_len + 15u) / 16u);
	uint16_t maxpkt = ccm_maxpacketsize(body_len);
	uint16_t probe_blk[5];
	uint8_t count = 0;
	uint32_t ceiling = probe_sweep_ceiling(decrypt);
	uint32_t step = probe_sweep_step(decrypt);

	LOG_INF("--- when the engine reads its input, %s at datarate %s, "
		"body %u octets, keystream %u, %u blocks ---",
		decrypt ? "decrypting" : "encrypting", rate_name, body_len,
		maxpkt, blocks);

	probe_reference_run(body_len, maxpkt, decrypt, datarate);

	/* First, last, and three spread between them: enough to say
	 * whether the reads are ordered and at what rate, without a
	 * console page per block. */
	probe_blk[count++] = 0;
	if (blocks > 4u) {
		probe_blk[count++] = (uint16_t)(blocks / 4u);
		probe_blk[count++] = (uint16_t)(blocks / 2u);
		probe_blk[count++] = (uint16_t)((3u * blocks) / 4u);
	}
	if (blocks > 1u) {
		probe_blk[count++] = (uint16_t)(blocks - 1u);
	}

	for (uint8_t i = 0; i < count; i++) {
		uint16_t blk = probe_blk[i];
		bool measurable;
		uint32_t first_read = probe_block_first_read(
			blk, body_len, maxpkt, decrypt, datarate, ceiling,
			step, &measurable);

		if (!measurable) {
			LOG_INF("block %2u: the control did not reach the "
				"output; this block is not measurable", blk);
		} else if (first_read == UINT32_MAX) {
			LOG_INF("block %2u: still disturbable at %u ns; the "
				"engine had not read it by then", blk,
				ceiling);
		} else {
			LOG_INF("block %2u: read in (%6u, %6u] ns after the "
				"cipher task", blk,
				sweep_lower(first_read, step), first_read);
		}
	}
}

/* ------------------------------------------------------------------ */
/* The offset to the first read, as a function of what it is given    */
/* ------------------------------------------------------------------ */

/*
 * `F` in the start rule: the engine's offset from its cipher task to
 * the read of its first input octet. The rule that decides where a
 * receiver may fire the cipher subtracts `F` from the requirement, so
 * a figure too LARGE would let the engine start reading ahead of the
 * radio - the one failure this whole mechanism exists to avoid, and a
 * silent one, since it presents as a sound frame that did not
 * authenticate.
 *
 * A port starting this engine early would therefore carry a bound
 * BELOW the floor rather than a figure. Two sweeps are what say which
 * quantity `F` moves with, and neither on its own says it: the
 * schedule above varies the body and the keystream length together,
 * as an operation does, so a crossing that moves between two of its
 * rows could be either.
 *
 *   over the keystream length, body fixed:  what generating more
 *       keystream costs before the first read, with the operation's
 *       own length held still. This is the regime this protocol runs
 *       in, where the body is four octets and the register's floor is
 *       27.
 *   over the body, keystream following it:  `F` as an operation
 *       meets it, both quantities moving the way `ccm_maxpacketsize`
 *       moves them.
 *
 * Read together they separate the two: the crossing this sweep reports
 * is the read of the LAST octet of the span it disturbs, which is
 * `min(16, body)` octets long, so a per-octet schedule puts a rise of
 * the engine's own rate in the first sweep's rows and a flat run after
 * sixteen octets - and what is left moving is the keystream's own
 * stage.
 *
 * Decrypting at the 1 Mbit setting throughout, because that is the
 * operation the rule is about and the setting `ccm_stage` programs:
 * the early cipher runs on a RECEPTION, and a figure taken sealing or
 * at the other setting would be a different engine's.
 */
static void probe_offset_sweep(void)
{
	static const uint16_t keystreams[] = {
		0x1bu, 40u, 60u, 80u, 103u, 130u, 160u, 190u, 229u, 233u,
		251u,
	};
	/*
	 * Down to one octet, which is the shortest body the engine can
	 * be asked for - an EMPTY one is what it refuses. A floor read at
	 * four octets is a floor only if it holds at the three lengths
	 * below it, and the region between four and sixteen is sampled
	 * because that is where the first read moves most.
	 */
	static const uint16_t bodies[] = {
		1u, 2u, 3u, BODY_SHORT, 5u, 8u, 12u, 16u, 32u, 64u,
		BODY_IEEE_LONG, 128u, 160u, 200u, BODY_LONG,
	};
	/*
	 * The fine step rather than the decrypting one, because this is
	 * the sweep whose SHAPE decides whether one constant can serve
	 * every operation: an early cipher would carry one figure and
	 * this says over what range it would have to hold.
	 *
	 * What the fine step does not buy is absolute precision, and the
	 * distinction matters because a constant was once read off this
	 * probe. `probe_sweep_resolution` prints what the spin costs -
	 * a nominal interval of zero is not at zero, and one pass of
	 * that loop is several microseconds - so the store lands on a
	 * staircase whose tread is wider than this step. A figure below
	 * is therefore where the NOMINAL sweep crossed; differences
	 * between two of them are sound, because both carry the same
	 * overhead, and that is what every reading of this block rests
	 * on.
	 *
	 * The ceiling is the whole of the decrypting reach, since the
	 * longest body here is the longest one there.
	 */
	const uint32_t ceiling = probe_sweep_ceiling(true);
	const uint32_t step = READ_SWEEP_STEP_NS;

	LOG_INF("--- the offset to the first read, over the keystream "
		"length, decrypting at datarate 1 Mbit, body %u octets ---",
		BODY_SHORT);
	for (uint8_t i = 0; i < ARRAY_SIZE(keystreams); i++) {
		bool measurable;
		uint32_t first_read;

		probe_reference_run(BODY_SHORT, keystreams[i], true,
				    CCM_MODE_DATARATE_1Mbit);
		first_read = probe_block_first_read(
			0u, BODY_SHORT, keystreams[i], true,
			CCM_MODE_DATARATE_1Mbit, ceiling, step, &measurable);
		if (!measurable) {
			LOG_INF("keystream %3u: the control did not reach the "
				"output", keystreams[i]);
		} else if (first_read == UINT32_MAX) {
			LOG_INF("keystream %3u: still disturbable at %u ns",
				keystreams[i], ceiling);
		} else {
			LOG_INF("keystream %3u: first read in (%6u, %6u] ns "
				"after the cipher task", keystreams[i],
				sweep_lower(first_read, step), first_read);
		}
	}

	LOG_INF("--- the offset to the first read, over the body with the "
		"keystream the port programs for it, decrypting at datarate "
		"1 Mbit ---");
	for (uint8_t i = 0; i < ARRAY_SIZE(bodies); i++) {
		uint16_t maxpkt = ccm_maxpacketsize(bodies[i]);
		bool measurable;
		uint32_t first_read;

		probe_reference_run(bodies[i], maxpkt, true,
				    CCM_MODE_DATARATE_1Mbit);
		first_read = probe_block_first_read(
			0u, bodies[i], maxpkt, true, CCM_MODE_DATARATE_1Mbit,
			ceiling, step, &measurable);
		if (!measurable) {
			LOG_INF("body %3u, keystream %3u: the control did not "
				"reach the output", bodies[i], maxpkt);
		} else if (first_read == UINT32_MAX) {
			LOG_INF("body %3u, keystream %3u: still disturbable "
				"at %u ns", bodies[i], maxpkt, ceiling);
		} else {
			LOG_INF("body %3u, keystream %3u: first read in "
				"(%6u, %6u] ns after the cipher task",
				bodies[i], maxpkt,
				sweep_lower(first_read, step), first_read);
		}
	}
}

/* ------------------------------------------------------------------ */
/* When the engine reads the TAG                                      */
/* ------------------------------------------------------------------ */

/*
 * The sweep above disturbs BODY octets, so what it reports is when the
 * engine reads the body. The start rule counts the tag inside the
 * cipher region it calls `N` and takes its requirement from the
 * region's LAST octet, which is the tag's last - so what has to be
 * measured is whether the engine really reaches the tag after the
 * body rather than with it. On a short cipher region those are
 * different instants: a one-octet body puts its body octet 8 us into
 * the region on Bluetooth 1M and its last tag octet 40 us in.
 *
 * Nothing measured it, because a disturbed tag does not change a
 * decrypt's OUTPUT at all - counter mode never reads it - so the
 * comparison the body sweep makes reports nothing here. The verdict
 * does: overwrite the received tag `delay_ns` after the cipher task,
 * and MICSTATUS says which side of the engine's read the store landed
 * on. A tag still verifying means the engine had already taken the
 * sound one; a tag failing means it took the overwritten one.
 *
 * The control is the same disturbance placed BEFORE the trigger, which
 * must fail: if it does not, the store is not observable and the sweep
 * says nothing.
 */
static bool ccm_tag_verified(uint16_t body_len, uint32_t delay_ns,
			     uint32_t datarate)
{
	uint16_t off = (uint16_t)(CCM_PREFIX_LEN + body_len);

	ccm_load_nonce(probe_nonce);
	memcpy(ccm_in, ccm_seed_frame,
	       CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
	ccm_in[1] = (uint8_t)(body_len + CCM_MIC_LEN);

	NRF_CCM->MODE = (CCM_MODE_MODE_Decryption << CCM_MODE_MODE_Pos) |
			(datarate << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = ccm_maxpacketsize(body_len);
#endif
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;

	if (delay_ns == UINT32_MAX) {
		memset(&ccm_in[off], READ_MARK, CCM_MIC_LEN);
	}
	__DMB();
	NRF_CCM->TASKS_KSGEN = 1;
	if (delay_ns != UINT32_MAX) {
		spin_ns(delay_ns);
		memset(&ccm_in[off], READ_MARK, CCM_MIC_LEN);
		__DMB();
	}
	while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
	}
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	return NRF_CCM->MICSTATUS != 0U;
}

static void probe_tag_read(void)
{
	static const uint16_t bodies[] = {
		1u, 2u, BODY_SHORT, 16u, BODY_IEEE_LONG, BODY_LONG,
	};
	const uint32_t ceiling = probe_sweep_ceiling(true);
	const uint32_t step = READ_SWEEP_STEP_NS;

	LOG_INF("--- when the engine reads the tag, decrypting at datarate "
		"1 Mbit ---");
	for (uint8_t i = 0; i < ARRAY_SIZE(bodies); i++) {
		uint16_t body_len = bodies[i];
		uint32_t settled = 0;
		uint32_t first_sound = UINT32_MAX;
		uint32_t ns;

		/* The reference frame the disturbed runs start from. */
		ccm_seal(probe_nonce, 0x1fu, plain, body_len);
		memcpy(ccm_seed_frame, ccm_out, sizeof(ccm_seed_frame));

		if (ccm_tag_verified(body_len, UINT32_MAX,
				     CCM_MODE_DATARATE_1Mbit)) {
			LOG_INF("body %3u: the control verified; a tag "
				"overwritten before the task is not "
				"observable", body_len);
			continue;
		}
		if (!ccm_tag_verified(body_len, ceiling,
				      CCM_MODE_DATARATE_1Mbit)) {
			LOG_INF("body %3u: still failing at %u ns; the engine "
				"had not read the tag by then", body_len,
				ceiling);
			continue;
		}

		for (ns = 0; ns <= ceiling; ns += step) {
			if (!ccm_tag_verified(body_len, ns,
					      CCM_MODE_DATARATE_1Mbit)) {
				settled = 0;
				first_sound = UINT32_MAX;
				continue;
			}
			if (first_sound == UINT32_MAX) {
				first_sound = ns;
			}
			if (++settled >= READ_SWEEP_SETTLE) {
				break;
			}
		}
		if (settled >= READ_SWEEP_SETTLE) {
			LOG_INF("body %3u: tag read in (%6u, %6u] ns after "
				"the cipher task", body_len,
				sweep_lower(first_sound, step), first_sound);
		} else {
			LOG_INF("body %3u: no settled transition below %u ns",
				body_len, ceiling);
		}
	}
}

/* ------------------------------------------------------------------ */
/* What each stage of the engine costs, separately                    */
/* ------------------------------------------------------------------ */

/*
 * The seal timed above is one number over two stages, and a cipher
 * that starts early spends them at different instants: key generation
 * needs the nonce and no frame octet, the cipher proper needs the
 * body. Which of the two carries the cost decides whether starting
 * early is worth a mechanism, so they are timed apart here.
 *
 * MAXPACKETSIZE is swept independently of the body because it is the
 * KEYSTREAM's length rather than the body's, and the register has a
 * floor of 27 octets - so a four-octet body generates keystream for
 * twenty-seven, and a cost read against the body over-attributes.
 */
static void probe_stage_costs(uint16_t body_len, uint16_t maxpkt,
			      bool decrypt)
{
	timing_t t0, t1;
	uint32_t ks_ns;
	uint32_t crypt_ns;

	if (decrypt) {
		/* Time the direction this port would run: a frame this
		 * part sealed, decrypted back. */
		ccm_seal(probe_nonce, 0x1fu, plain, body_len);
		memcpy(ccm_in, ccm_out,
		       CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
		ccm_in[1] = (uint8_t)(body_len + CCM_MIC_LEN);
	} else {
		ccm_in[0] = 0x1fu;
		ccm_in[1] = (uint8_t)body_len;
		ccm_in[2] = 0;
		memcpy(&ccm_in[CCM_PREFIX_LEN], plain, body_len);
	}
	ccm_load_nonce(probe_nonce);

	NRF_CCM->MODE = ((decrypt ? CCM_MODE_MODE_Decryption :
				    CCM_MODE_MODE_Encryption)
			 << CCM_MODE_MODE_Pos) |
			(CCM_MODE_DATARATE_2Mbit << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = maxpkt;
#else
	(void)maxpkt;
#endif

	/* No short: the two stages are triggered and waited on apart,
	 * which is the whole point of this row. */
	NRF_CCM->SHORTS = 0;

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		NRF_CCM->EVENTS_ENDKSGEN = 0;
		__DMB();
		NRF_CCM->TASKS_KSGEN = 1;
		while (NRF_CCM->EVENTS_ENDKSGEN == 0) {
		}
	}
	t1 = timing_counter_get();
	ks_ns = ns_per_call(t0, t1, ITERATIONS);

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		NRF_CCM->EVENTS_ENDKSGEN = 0;
		__DMB();
		NRF_CCM->TASKS_KSGEN = 1;
		while (NRF_CCM->EVENTS_ENDKSGEN == 0) {
		}
		NRF_CCM->EVENTS_ENDCRYPT = 0;
		__DMB();
		NRF_CCM->TASKS_CRYPT = 1;
		while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
		}
	}
	t1 = timing_counter_get();
	crypt_ns = ns_per_call(t0, t1, ITERATIONS);

	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;

	LOG_INF("%s, body %3u, maxpacketsize %3u: ksgen %6u ns, ksgen+crypt "
		"%6u ns, crypt %6u ns", decrypt ? "decrypting" : "encrypting",
		body_len, maxpkt, ks_ns, crypt_ns,
		crypt_ns > ks_ns ? crypt_ns - ks_ns : 0u);
}

/* ------------------------------------------------------------------ */
/* Decryption: in place, and what the wire length octet decides        */
/* ------------------------------------------------------------------ */

/*
 * One decryption, with the pointers the caller names. `wire_len` is
 * the octet the engine reads at INPTR[1] and is what decides how many
 * octets it covers and where it looks for the tag - on a received
 * frame that octet came off the air. Returns the peripheral's own
 * verdict.
 */
static bool ccm_decrypt(const uint8_t *nonce, uint8_t *in, uint8_t *out,
			uint8_t wire_len, uint16_t maxpkt)
{
	ccm_load_nonce(nonce);

	NRF_CCM->INPTR = (uint32_t)in;
	NRF_CCM->OUTPTR = (uint32_t)out;
	in[1] = wire_len;

	NRF_CCM->MODE = (CCM_MODE_MODE_Decryption << CCM_MODE_MODE_Pos) |
			(CCM_MODE_DATARATE_2Mbit << CCM_MODE_DATARATE_Pos) |
			(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
	NRF_CCM->MAXPACKETSIZE = maxpkt < 0x1bu ? 0x1bu : maxpkt;
#else
	(void)maxpkt;
#endif
	NRF_CCM->EVENTS_ENDKSGEN = 0;
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;
	__DMB();
	NRF_CCM->TASKS_KSGEN = 1;

	while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
	}
	NRF_CCM->EVENTS_ENDCRYPT = 0;
	NRF_CCM->EVENTS_ENDKSGEN = 0;

	NRF_CCM->INPTR = (uint32_t)ccm_in;
	NRF_CCM->OUTPTR = (uint32_t)ccm_out;
	return NRF_CCM->MICSTATUS != 0u;
}

static uint8_t ccm_dec_in[CCM_PACKET_MAX] __aligned(4);
static uint8_t ccm_dec_out[CCM_PACKET_MAX] __aligned(4);

/*
 * The other half of the in-place question. The seal was measured to
 * come out wrong with the pointers equal, and that measurement is of
 * the ENCRYPT direction: counter mode writes over the message before
 * the authentication stage reads it. Decrypting, the counter stage
 * writes the plaintext the authentication stage then reads, so the
 * ordering the encrypt result complains about is the ordering a
 * decrypt wants. Whether the part agrees is not something either
 * direction's result can be read off the other, so it is run.
 */
static void probe_decrypt(uint16_t body_len)
{
	const uint8_t hdr = 0x1fu;
	uint8_t wire_len = (uint8_t)(body_len + CCM_MIC_LEN);
	bool mic_ok;
	bool plain_ok;

	LOG_INF("--- decryption, body %u octets ---", body_len);

	/* A frame this part sealed itself, so a failure below is the
	 * decrypt and not a disagreement about the construction. */
	ccm_seal(probe_nonce, hdr, plain, body_len);

	memcpy(ccm_dec_in, ccm_out, CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
	memset(ccm_dec_out, 0, sizeof(ccm_dec_out));
	mic_ok = ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_out, wire_len,
			     body_len);
	plain_ok = memcmp(&ccm_dec_out[CCM_PREFIX_LEN], plain, body_len) == 0;
	LOG_INF("out of place: mic %s, plaintext %s",
		mic_ok ? "passes" : "FAILS", plain_ok ? "recovered" : "WRONG");

	memcpy(ccm_dec_in, ccm_out, CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
	mic_ok = ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_in, wire_len,
			     body_len);
	plain_ok = memcmp(&ccm_dec_in[CCM_PREFIX_LEN], plain, body_len) == 0;
	LOG_INF("in place (INPTR == OUTPTR): mic %s, plaintext %s",
		mic_ok ? "passes" : "FAILS", plain_ok ? "recovered" : "WRONG");
}

/*
 * What the wire length octet buys an attacker.
 *
 * `INPTR[1]` is not a register the driver writes on a received frame:
 * it is an octet that came off the air, and the engine uses it to
 * decide how many octets the tag covers and where the tag sits. The
 * part's specification says a packet whose length is zero is moved
 * through unmodified and always passes the integrity check, and that
 * lengths of one to four report a failure. If that holds here, a frame
 * carrying a zero length authenticates under any key, or none, and a
 * backend that reads the verdict without gating the octet first is
 * reporting an attacker's choice as an authentication.
 */
static void probe_wire_len(uint16_t body_len)
{
	uint8_t wire_len = (uint8_t)(body_len + CCM_MIC_LEN);
	static const uint8_t lens[] = { 0u, 1u, 4u, 5u };
	uint8_t tampered[CCM_PACKET_MAX];
	uint8_t sound[CCM_PACKET_MAX];
	uint16_t span = (uint16_t)(CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);

	LOG_INF("--- what the wire length octet decides, body %u octets ---",
		body_len);

	/*
	 * A frame this key really sealed, and the same frame with one
	 * body octet flipped afterwards. The tampered one carries a tag
	 * computed over octets it no longer holds, so nothing should
	 * authenticate it at any length.
	 */
	ccm_seal(probe_nonce, 0x1fu, plain, body_len);
	memcpy(sound, ccm_out, span);
	memcpy(tampered, ccm_out, span);
	tampered[CCM_PREFIX_LEN] ^= 0xffu;

	/*
	 * Each case is preceded by a decryption that PASSES, so the
	 * verdict read afterwards cannot be the previous operation's
	 * left standing. That distinction is the whole measurement: a
	 * length the engine declines to act on and a length it accepts
	 * are the same octet to a backend that reads MICSTATUS without
	 * knowing which happened, and a frame the engine passed through
	 * unmodified would carry the preceding frame's verdict.
	 */
	for (uint8_t i = 0; i < ARRAY_SIZE(lens); i++) {
		bool primed;
		bool mic_ok;

		memcpy(ccm_dec_in, sound, span);
		primed = ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_out,
				     wire_len, body_len);

		memset(ccm_dec_out, 0, sizeof(ccm_dec_out));
		memcpy(ccm_dec_in, tampered, span);
		mic_ok = ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_out,
				     lens[i], body_len);

		LOG_INF("after a frame that %s, a tampered frame at wire len "
			"%3u: mic %s, output %s", primed ? "passes" : "FAILED",
			lens[i], mic_ok ? "PASSES" : "fails",
			ccm_dec_out[CCM_PREFIX_LEN] == 0u ? "untouched" :
							    "written");
	}

	/* The two controls, in the order that makes each unambiguous. */
	memcpy(ccm_dec_in, sound, span);
	LOG_INF("control: the sound frame at its own wire len %3u: mic %s",
		wire_len, ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_out,
				      wire_len, body_len) ? "passes" : "FAILS");
	memcpy(ccm_dec_in, tampered, span);
	LOG_INF("control: the tampered frame at its own wire len %3u: mic %s",
		wire_len, ccm_decrypt(probe_nonce, ccm_dec_in, ccm_dec_out,
				      wire_len, body_len) ? "PASSES" : "fails");
}

/*
 * What the sweep above can resolve. The interval is spun on the cycle
 * counter and the store that follows it is ordinary code, so a read
 * instant is reported no finer than one pass of that loop plus the
 * store. Printed rather than assumed, because every figure in the
 * schedule is an interval measured by it.
 */
static void probe_sweep_resolution(void)
{
	timing_t t0, t1;

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		spin_ns(0);
	}
	t1 = timing_counter_get();
	LOG_INF("sweep resolution: an interval of 0 ns costs %u ns",
		ns_per_call(t0, t1, ITERATIONS));

	t0 = timing_counter_get();
	for (uint32_t i = 0; i < ITERATIONS; i++) {
		spin_ns(READ_SWEEP_STEP_NS);
	}
	t1 = timing_counter_get();
	LOG_INF("sweep resolution: an interval of %u ns costs %u ns",
		READ_SWEEP_STEP_NS, ns_per_call(t0, t1, ITERATIONS));
}

/*
 * What `MODE.DATARATE` paces, which the donor states and does not
 * measure: "MODE.DATARATE only paces the CCM's internal byte clock for
 * the on-the-fly streaming use case; it does not affect the cipher
 * result", and, because its own header sits between PACKETPTR and the
 * cipher region, "INPTR != PACKETPTR and the ADDRESS-paced on-the-fly
 * mode is unavailable ... the cipher is a pure RAM block op, NOT paced
 * against the radio's byte stream".
 *
 * This tree's cipher region is offset from PACKETPTR for the same
 * reason, so if that is right the setting is a free choice here and
 * the fastest one wins. If it is wrong, the setting is how a receiver
 * makes the engine track the radio rather than overtake it, and it is
 * the whole of a cipher that runs while the frame arrives. One
 * register, two readings, and a stopwatch decides.
 */
static void probe_datarate(uint16_t body_len, bool decrypt)
{
	static const struct {
		uint32_t v;
		const char *name;
	} rates[] = {
		{ CCM_MODE_DATARATE_1Mbit, "1 Mbit" },
		{ CCM_MODE_DATARATE_2Mbit, "2 Mbit" },
	};

	for (uint8_t i = 0; i < ARRAY_SIZE(rates); i++) {
		timing_t t0, t1;
		uint32_t ns;

		if (decrypt) {
			ccm_seal(probe_nonce, 0x1fu, plain, body_len);
			memcpy(ccm_in, ccm_out,
			       CCM_PREFIX_LEN + body_len + CCM_MIC_LEN);
			ccm_in[1] = (uint8_t)(body_len + CCM_MIC_LEN);
		} else {
			ccm_in[0] = 0x1fu;
			ccm_in[1] = (uint8_t)body_len;
			ccm_in[2] = 0;
			memcpy(&ccm_in[CCM_PREFIX_LEN], plain, body_len);
		}
		ccm_load_nonce(probe_nonce);

		NRF_CCM->MODE = ((decrypt ? CCM_MODE_MODE_Decryption :
					    CCM_MODE_MODE_Encryption)
				 << CCM_MODE_MODE_Pos) |
				(rates[i].v << CCM_MODE_DATARATE_Pos) |
				(CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
#if defined(CCM_MAXPACKETSIZE_MAXPACKETSIZE_Msk)
		NRF_CCM->MAXPACKETSIZE = ccm_maxpacketsize(body_len);
#endif
		NRF_CCM->SHORTS = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;

		t0 = timing_counter_get();
		for (uint32_t k = 0; k < 64u; k++) {
			NRF_CCM->EVENTS_ENDKSGEN = 0;
			NRF_CCM->EVENTS_ENDCRYPT = 0;
			__DMB();
			NRF_CCM->TASKS_KSGEN = 1;
			while (NRF_CCM->EVENTS_ENDCRYPT == 0) {
			}
		}
		t1 = timing_counter_get();
		ns = ns_per_call(t0, t1, 64u);
		NRF_CCM->EVENTS_ENDCRYPT = 0;
		NRF_CCM->EVENTS_ENDKSGEN = 0;

		LOG_INF("%s at datarate %s, body %3u: %7u ns, %u ns per "
			"octet, mic %s",
			decrypt ? "decrypt" : "encrypt", rates[i].name,
			body_len, ns, ns / body_len,
			decrypt ? (NRF_CCM->MICSTATUS ? "passes" : "FAILS") :
				  "n/a");
	}
}

int main(void)
{
	LOG_INF("ReadySTX cipherprobe on %s", CONFIG_BOARD_TARGET);
	/*
	 * On the record because the portable cipher's cost depends on it
	 * and the shipped default is not the fast one: a number read off
	 * this console means nothing without the flags that produced it.
	 */
	LOG_INF("compiled for %s",
		IS_ENABLED(CONFIG_SPEED_OPTIMIZATIONS) ? "speed (-O2)" :
		IS_ENABLED(CONFIG_SIZE_OPTIMIZATIONS) ? "size (-Os)" :
							"the default flags");
	/*
	 * And which block the CIPHER rows below ran on, which is the one
	 * thing about this probe that can be misread: the engines are
	 * addressed directly either way, but the rows labelled `cipher`
	 * are whichever provider the image linked. On the default build
	 * that is the portable one, so the comparison has two sides.
	 */
	LOG_INF("the cipher's AES block: %s",
		IS_ENABLED(CONFIG_READYSTX_NRF52_AES_ECB) ?
			"this part's ECB engine (engine.conf)" :
			"the portable provider");

	rstx_sw_ccm_set_key(&sw, probe_key);
	if (rstx_sw_ccm_selftest(&sw) != 0) {
		LOG_ERR("the linked cipher fails its own vectors; nothing "
			"below means anything");
		return -1;
	}
	LOG_INF("the linked cipher passes its published vectors");

	fill_plain();
	ccm_bring_up();
	ecb_bring_up();

	timing_init();
	timing_start();

	probe_same_aes();
	probe_computes(BODY_SHORT);
	probe_computes(BODY_LONG);
	probe_costs(BODY_SHORT);
	probe_costs(BODY_LONG);
	probe_costs(BODY_IEEE_LONG);
	probe_stage_costs(BODY_SHORT, 0x1bu, false);
	probe_stage_costs(BODY_LONG, BODY_LONG, false);
	probe_stage_costs(BODY_LONG, 0x1bu, false);
	probe_stage_costs(BODY_SHORT, 0x1bu, true);
	probe_stage_costs(BODY_LONG, BODY_LONG, true);
	LOG_INF("--- what the data rate setting paces ---");
	probe_datarate(BODY_LONG, false);
	probe_datarate(BODY_LONG, true);
	probe_datarate(BODY_SHORT, true);
	/* The start rule's fourth corner: the largest cipher region an
	 * 802.15.4 frame of this header carries, decrypted, which is the
	 * one whose residual was interpolated from nothing. */
	probe_datarate(BODY_IEEE_LONG, true);
	probe_sweep_resolution();
	probe_read_schedule(BODY_LONG, false, CCM_MODE_DATARATE_2Mbit,
			    "2 Mbit");
	probe_read_schedule(BODY_SHORT, false, CCM_MODE_DATARATE_2Mbit,
			    "2 Mbit");
	probe_read_schedule(BODY_LONG, true, CCM_MODE_DATARATE_2Mbit,
			    "2 Mbit");
	probe_read_schedule(BODY_LONG, true, CCM_MODE_DATARATE_1Mbit,
			    "1 Mbit");
	probe_read_schedule(BODY_SHORT, true, CCM_MODE_DATARATE_1Mbit,
			    "1 Mbit");
	probe_read_schedule(BODY_IEEE_LONG, true, CCM_MODE_DATARATE_1Mbit,
			    "1 Mbit");
	probe_offset_sweep();
	probe_tag_read();
	probe_decrypt(BODY_SHORT);
	probe_decrypt(BODY_LONG);
	probe_decrypt(BODY_IEEE_LONG);
	probe_wire_len(BODY_SHORT);

	timing_stop();
	LOG_INF("cipherprobe done");
	return 0;
}
