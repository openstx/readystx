/*
 * ReadySTX spec conformance: RAL frame security
 *
 * This suite is an image whose RAL has a cipher: whether a RAL has one
 * is fixed when the image is built, so the cipher's behavior can only
 * be asserted by a build that carries one, and the no-cipher refusals
 * can only be asserted by a build that does not. Every suite here but
 * this one, core_execsec and bcastsec is the other half of that pair.
 *
 * Two nodes share one ether, so a frame this suite transmits is a frame
 * it can receive: the cipher's two ends are the same test rather than
 * two tests that agree by construction. Events are recorded from the
 * synchronous callback.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <crypto/rstx_aes.h>
#include <crypto/rstx_sw_ccm.h>
#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

/* Deep enough for the longest test here, which draws a run of IV
 * seeds: an overflow inside the recorder aborts from a callback
 * and is a defect in this file rather than in what it tests. */
#define REC_MAX 64
/* Room for a PSDU plus the tag, with the psdu_offset below on top. */
#define BUF_LEN 96
/* Frame shape the suite transmits: a clear region a nonce can be built
 * from, then octets to encrypt. */
#define CLEAR_LEN 8
#define BODY_LEN  12
/* The width `micSize` reads until written (ral-config-service.md),
 * which is the MIC every frame of this suite carries unless a test
 * writes another width. */
#define MIC_LEN   4U

static struct rstx_sim_ether ether;
static struct rstx_sim_node tx_node;
static struct rstx_sim_node rx_node;
static struct rstx_ral tx_ral;
static struct rstx_ral rx_ral;

/* The PSDU trigger indexes a test lists; the request points at it. */
static uint16_t rx_trig[8];
static uint8_t tx_buf[BUF_LEN];
static uint8_t rx_buf[BUF_LEN];
/* Wide enough that a frame at the PHY's own PSDU maximum and its tag
 * both fit inside it, so a refusal for the buffer is not a refusal for
 * the PHY. */
static uint8_t big_buf[300];
/* Additional data as long as the first length the six-octet form
 * encodes, which is what the test of the bound between the two forms
 * needs and nothing else here does: no PHY carries a frame this long,
 * so the forms are asserted at the cipher rather than through the RAL.
 * This suite runs on a board as well as on the host, and these octets
 * are the larger part of what the nRF52840 image for it links. */
static uint8_t wide_buf[0xff00];

static const uint8_t test_key[RSTX_RAL_CRYPTO_KEY_LEN] = {
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

static struct {
	struct rstx_ral_event events[REC_MAX];
	/* What the watched buffer's `psdu_length` read at the instant each
	 * event was delivered. A client can only look from inside a
	 * synchronous callback or between two of them, so this is the
	 * whole of what the field's lifetime looks like from outside. */
	uint16_t psdu_len_at[REC_MAX];
	/* What the watched buffer's PSDU READ at that same instant, for
	 * the octets this suite's frame occupies. The length column above
	 * says how much of the buffer is the client's; this says what is
	 * in it, which is the only way a test can ask whether the octets
	 * were plaintext BEFORE the RAL closed the lifecycle rather than
	 * by the time the simulator returned. */
	uint8_t psdu_body_at[REC_MAX][CLEAR_LEN + BODY_LEN];
	/* The ether instant each event was delivered at. What a frame
	 * occupies on air is fixed by the length the radio was armed
	 * under, so a transmitter and a receiver of one frame conclude at
	 * the same instant only when the octets that went out are the
	 * octets the arm was given. */
	uint64_t at[REC_MAX];
	/* Whether the node's cipher backend held any octet of a key at the
	 * instant each event was delivered, which is the only instant a
	 * rule about what precedes an event can be read at. */
	bool key_held_at[REC_MAX];
	/* How many AES blocks the image had computed when each event was
	 * delivered (`aes_calls`), so a test can count the blocks one data
	 * event's decipher cost against the next. */
	uint32_t aes_at[REC_MAX];
	int count;
} rec[2];

/*
 * The AES block every cipher in this image computes through, counted
 * and watched on its way to the provider. Reached through a link-time
 * wrap of rstx_aes_encrypt() in this image alone (CMakeLists.txt):
 * nothing shipped links through it, and with no watch armed each block
 * is the provider's own.
 *
 * `aes_calls` is how many blocks have been computed, which is what a
 * cipher costs on any machine. The watch reads a seal's destination at
 * every block it computes, which are the instants inside an
 * out-of-place seal: `stage_watch_worst` is the most octets of
 * `stage_watch_out` that held the plaintext at the same position at any
 * of them.
 */
static uint32_t aes_calls;
static const uint8_t *stage_watch_out;
static const uint8_t *stage_watch_plain;
static uint16_t stage_watch_len;
static uint16_t stage_watch_worst;

int __real_rstx_aes_encrypt(const struct rstx_aes_key *ks,
			    uint8_t block[RSTX_AES_BLOCK_LEN]);
int __wrap_rstx_aes_encrypt(const struct rstx_aes_key *ks,
			    uint8_t block[RSTX_AES_BLOCK_LEN]);

int __wrap_rstx_aes_encrypt(const struct rstx_aes_key *ks,
			    uint8_t block[RSTX_AES_BLOCK_LEN])
{
	aes_calls++;
	if (stage_watch_out != NULL) {
		uint16_t same = 0;

		for (uint16_t i = 0; i < stage_watch_len; i++) {
			same += (stage_watch_out[i] == stage_watch_plain[i]) ?
				1u : 0u;
		}
		if (same > stage_watch_worst) {
			stage_watch_worst = same;
		}
	}
	return __real_rstx_aes_encrypt(ks, block);
}

/* Set by a test that wants the column above filled; NULL otherwise. */
static const struct rstx_ral_packet_buffer *watched_pb;

/*
 * A read of the encrypted region from inside a data event, which is the
 * only instant the range that event releases can be read while the
 * reception still runs: `early_pb` arms it, `early_at` is the PSDU index
 * whose event it runs from, and `early_status` is what the read was
 * answered with, over the encrypted octets that event released.
 * `early_cancel` cancels the reception from that event instead.
 */
static const struct rstx_ral_packet_buffer *early_pb;
static uint16_t early_at;
static int early_status;
static bool early_ran;
static bool early_cancel;

/*
 * One command issued from inside an event, which is the only place a
 * client can issue one while the RAL is reporting: `inside_on` names the
 * event, `inside_do` issues the command - a cancel, a data commit up to
 * `inside_until`, a nonce commit, or a schedule of `inside_params` whose
 * nonce is committed with it - and `inside_status` is what the command
 * returned.
 */
static bool inside_armed;
static enum rstx_ral_event_id inside_on;
static int (*inside_do)(struct rstx_ral *r);
static uint16_t inside_until;
static struct rstx_ral_tx_params inside_params;
static int inside_status;

static int inside_cancel(struct rstx_ral *r)
{
	return rstx_ral_cancel(r);
}

static int inside_commit(struct rstx_ral *r)
{
	return rstx_ral_tx_data_commit(r,
				       RSTX_RAL_BUFFER_REGION_ABSOLUTE, inside_until);
}

static int commit_nonce(struct rstx_ral *r, const uint8_t *nonce);

/* A key other than the suite's, which a command issued from inside an
 * event installs where it is allowed to. */
static const uint8_t inside_key[RSTX_RAL_CRYPTO_KEY_LEN] = {
	0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
};

static int inside_configure_key(struct rstx_ral *r)
{
	return rstx_ral_crypto_configure_key(r, inside_key,
					     sizeof(inside_key));
}

static int inside_remove_key(struct rstx_ral *r)
{
	return rstx_ral_crypto_remove_key(r);
}

static int inside_schedule(struct rstx_ral *r)
{
	return rstx_ral_tx_schedule(r, &inside_params);
}

static int inside_state(struct rstx_ral *r)
{
	return rstx_ral_state_get(r);
}

static int ral_index(const struct rstx_ral *r)
{
	return (r == &tx_ral) ? 0 : 1;
}

typedef int (*fixture_nonce_fn)(void *, const uint8_t *, uint16_t,
				uint8_t *);
static fixture_nonce_fn fixture_nonce_builder[2];
static void *fixture_nonce_context[2];
static struct rstx_ral_packet_buffer *fixture_rx_packet[2];
static bool fixture_nonce_called[2];
/* The partition tx_frame() and arm_receive() declare: the frame's
 * CLEAR_LEN clear octets split between the plain region and the
 * authenticated one. All plain unless world_split() moves some. */
static uint16_t fixture_plain, fixture_auth;
/* A literal tx_frame() transmits under in place of the one it derives
 * from the frame's clear octets, or NULL for the derived one. */
static const uint8_t *fixture_tx_nonce;
/* The nonce memory tx_frame() hands a transmission: unchanged from its
 * commit until the transmission's end event. */
static uint8_t fixture_tx_nonce_mem[RSTX_RAL_CRYPTO_NONCE_LEN];
/* The nonce memory fixture_rx_schedule() hands each node's reception,
 * written by commit_nonce() before the commit that has the RAL read it. */
static uint8_t fixture_rx_nonce_mem[2][RSTX_RAL_CRYPTO_NONCE_LEN];

/* Commit the nonce of the reception `r` has accepted, which the caller
 * already holds: written into the memory the reception references, then
 * `RAL_Nonce_Commit_Command`. */
static int commit_nonce(struct rstx_ral *r, const uint8_t *nonce)
{
	memcpy(fixture_rx_nonce_mem[ral_index(r)], nonce,
	       RSTX_RAL_CRYPTO_NONCE_LEN);
	return rstx_ral_nonce_commit(r);
}

/* Schedule `params` as a protected transmission under `nonce`, committed
 * with the command. */
static int tx_schedule_under(struct rstx_ral *r,
			     struct rstx_ral_tx_params *params,
			     const uint8_t *nonce)
{
	params->nonce = nonce;
	params->nonce_implicit_commit = true;
	return rstx_ral_tx_schedule(r, params);
}

static void fixture_nonce_set(struct rstx_ral *r, fixture_nonce_fn fn,
			      void *ctx)
{
	int i = ral_index(r);

	fixture_nonce_builder[i] = fn;
	fixture_nonce_context[i] = ctx;
}

/* The octets of a partition ahead of `BUFFER_REGION_ENCRYPTED`: what a
 * client may build a reception's nonce from at a data event, the
 * authenticated region being released by one as the plain region is. */
static uint16_t clear_of(const struct rstx_ral_packet_buffer *pb)
{
	return (uint16_t)(pb->psdu_region_unsecured_size +
			  pb->psdu_region_authenticated_size);
}

/* Schedule a reception whose nonce, unless `params` names one, is the
 * node's fixture memory, to be committed through the command - by
 * commit_nonce(), or by the builder at the data event of the clear
 * region's last octet. */
static int fixture_rx_schedule(struct rstx_ral *r,
			       const struct rstx_ral_rx_params *params)
{
	struct rstx_ral_rx_params rx = *params;
	int i = ral_index(r);
	uint16_t clear = clear_of(params->packet);

	fixture_rx_packet[i] = params->packet;
	fixture_nonce_called[i] = false;
	if (rx.nonce == NULL) {
		rx.nonce = fixture_rx_nonce_mem[i];
		rx.nonce_implicit_commit = false;
	}
	if (fixture_nonce_builder[i] != NULL && clear > 0U) {
		bool present = false;

		static uint16_t with_clear[RSTX_RAL_PSDU_POSITIONS];

		for (uint16_t j = 0; j < rx.psdu_trigger_count; j++) {
			present |= rx.psdu_trigger_indexes[j] == clear - 1U;
		}
		if (!present) {
			zassert_true(rx.psdu_trigger_count <
				     RSTX_RAL_PSDU_POSITIONS);
			for (uint16_t j = 0; j < rx.psdu_trigger_count; j++) {
				with_clear[j] = rx.psdu_trigger_indexes[j];
			}
			with_clear[rx.psdu_trigger_count++] = clear - 1U;
			rx.psdu_trigger_indexes = with_clear;
		}
	}
	return rstx_ral_rx_schedule(r, &rx);
}

static void record_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		      void *user_data)
{
	int i = ral_index(r);

	ARG_UNUSED(user_data);
	zassert_true(rec[i].count < REC_MAX, "event recorder overflow");
	rec[i].psdu_len_at[rec[i].count] =
		(watched_pb != NULL) ? watched_pb->psdu_length : 0;
	if (watched_pb != NULL && watched_pb->buffer_data != NULL &&
	    (uint32_t)(watched_pb->psdu - watched_pb->buffer_data) +
		    sizeof(rec[i].psdu_body_at[0]) <=
		    watched_pb->buffer_size) {
		memcpy(rec[i].psdu_body_at[rec[i].count],
		       watched_pb->psdu,
		       sizeof(rec[i].psdu_body_at[0]));
	} else {
		memset(rec[i].psdu_body_at[rec[i].count], 0,
		       sizeof(rec[i].psdu_body_at[0]));
	}
	rec[i].at[rec[i].count] = rstx_sim_now(&ether);
	rec[i].key_held_at[rec[i].count] =
		rstx_sim_node_key_held(i == 0 ? &tx_node : &rx_node);
	rec[i].aes_at[rec[i].count] = aes_calls;
	rec[i].events[rec[i].count++] = *event;
	if (inside_armed && event->id == inside_on) {
		inside_armed = false;
		inside_status = inside_do(r);
		return;
	}
	if (event->id == RSTX_RAL_EVT_RX_DATA_AVAILABLE &&
	    early_pb != NULL && !early_ran &&
	    event->rx_data_available.psdu_index == early_at) {
		int base = rec[i].count;

		/* Raised before the read, because the read emits and
		 * re-enters this callback. */
		early_ran = true;
		if (early_cancel) {
			zassert_ok(rstx_ral_cancel(r));
			return;
		}
		(void)rstx_ral_buffer_ensure_available(r,
			(struct rstx_ral_packet_buffer *)early_pb,
			RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			(uint16_t)(early_at + 1U - clear_of(early_pb)));
		early_status = (int)rec[i].events[base]
				       .buffer_ensure_available_end.command_status;
	}
	if (event->id == RSTX_RAL_EVT_RX_DATA_AVAILABLE &&
	    fixture_nonce_builder[i] != NULL && !fixture_nonce_called[i]) {
		struct rstx_ral_packet_buffer *pb = fixture_rx_packet[i];
		uint16_t clear = clear_of(pb);
		uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

		if ((uint32_t)event->rx_data_available.psdu_index + 1U < clear) {
			return;
		}
		fixture_nonce_called[i] = true;
		if (pb->psdu_region_unsecured_size != 0U) {
			zassert_ok(rstx_ral_buffer_ensure_available(r, pb,
				RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
				pb->psdu_region_unsecured_size));
		}
		if (pb->psdu_region_authenticated_size != 0U) {
			zassert_ok(rstx_ral_buffer_ensure_available(r, pb,
				RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0,
				pb->psdu_region_authenticated_size));
		}
		if (fixture_nonce_builder[i](fixture_nonce_context[i],
			pb->psdu, clear, nonce) == 0) {
			zassert_ok(commit_nonce(r, nonce));
		}
	}
}

static void rec_reset(void)
{
	rec[0].count = 0;
	rec[1].count = 0;
	watched_pb = NULL;
}

static void early_reset(void)
{
	early_pb = NULL;
	early_at = 0;
	early_status = -1;
	early_ran = false;
	early_cancel = false;
}

/* The last event of the given id a node emitted, or NULL. */
static const struct rstx_ral_event *last_of(int node,
					    enum rstx_ral_event_id id)
{
	for (int i = rec[node].count - 1; i >= 0; i--) {
		if (rec[node].events[i].id == id) {
			return &rec[node].events[i];
		}
	}
	return NULL;
}

/* The sealed frame the transmitter last put on air - the clear region,
 * the ciphertext and the tag - copied out, so a test can tell an octet
 * the receiver deciphered from one it left as it arrived. */
static void last_air_copy(uint8_t *out, uint16_t len)
{
	const uint8_t *air = NULL;

	zassert_true(rstx_sim_node_last_air(&tx_node, &air, NULL) >= len,
		     "the frame on air was shorter than the one asked for");
	memcpy(out, air, len);
}

/* The index, in `rec[1]`, of the data event of `psdu_index`, or -1. */
static int data_event_at(uint16_t psdu_index)
{
	for (int i = 0; i < rec[1].count; i++) {
		if (rec[1].events[i].id == RSTX_RAL_EVT_RX_DATA_AVAILABLE &&
		    rec[1].events[i].rx_data_available.psdu_index ==
			    psdu_index) {
			return i;
		}
	}
	return -1;
}

/*
 * A schedule rejected at intake, read from `base`: its status event
 * carries REJECTED and nothing follows it - no lifecycle was opened, so
 * there is no end event to report anything.
 */
static void expect_rejected(int node, int base, enum rstx_ral_cmd_id cmd)
{
	const struct rstx_ral_event *e;

	zassert_equal(rec[node].count, base + 1,
		      "the schedule emitted %d events, not its rejection",
		      rec[node].count - base);
	e = &rec[node].events[base];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)e->command_status.command_id, (int)cmd);
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_RAL_REJECTED,
		      "the schedule was accepted rather than rejected at "
		      "intake");
}

/*
 * The lifecycle of a transmission that ends at its acceptance - its
 * nonce undefined, or a seal that could not run - read from `base`:
 * ACCEPTED on the command's status event and then, before the command
 * returns, its end event carrying that status and nothing else.
 */
static void expect_closed_at_once(int node, int base,
				  enum rstx_ral_event_id end_id,
				  enum rstx_ral_status status)
{
	const struct rstx_ral_event *e;

	zassert_equal(rec[node].count, base + 2,
		      "the schedule emitted %d events, not its status and "
		      "its end", rec[node].count - base);
	e = &rec[node].events[base];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED,
		      "the transmission was rejected at intake instead of "
		      "being accepted and ended");
	e = &rec[node].events[base + 1];
	zassert_equal((int)e->id, (int)end_id, "the end event did not follow");
	if (end_id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
		zassert_equal((int)e->tx_schedule_end.command_status,
			      (int)status, "the transmission ended %d",
			      (int)e->tx_schedule_end.command_status);
	} else {
		zassert_equal((int)e->rx_schedule_end.command_status,
			      (int)status, "the reception ended %d",
			      (int)e->rx_schedule_end.command_status);
	}
}

/*
 * The covering commit whose seal could not run, read as the sequence it
 * emits: the commit's own end event with SUCCESS - its octets are
 * marked, which is the whole of that event's range - and then, before
 * the command returns, the transmission's end event with
 * ERROR_ENCRYPTION_FAILED and nothing after it. The transmission is
 * closed from there, so a later commit finds nothing to commit to.
 */
static void commit_ends_encryption_failed(struct rstx_ral *r, uint16_t until)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *e;

	zassert_ok(rstx_ral_tx_data_commit(r,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, until),
		   "the covering commit did not report its own SUCCESS");
	zassert_equal(rec[node].count, base + 2,
		      "the commit emitted %d events, not its end and the "
		      "transmission's", rec[node].count - base);
	e = &rec[node].events[base];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_DATA_COMMIT_END);
	zassert_equal((int)e->tx_data_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	e = &rec[node].events[base + 1];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END,
		      "the transmission did not end after the commit");
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_ENCRYPTION_FAILED,
		      "the transmission ended %d",
		      (int)e->tx_schedule_end.command_status);
	zassert_equal(rstx_ral_tx_data_commit(r,
					      RSTX_RAL_BUFFER_REGION_ABSOLUTE, until),
		      -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "a commit found the ended transmission still active");
}

/* ---------------------------------------------------------------- */
/* The nonce this suite builds, and the ones it deliberately does not */
/* ---------------------------------------------------------------- */

/*
 * A stand-in for the layer above that builds a nonce's octets:
 * thirteen octets derived from the frame's own clear region, so both
 * ends commit the same ones from the same octets and nothing per
 * transmitter enters them.
 */
static int nonce_from_clear(void *ctx, const uint8_t *ae_none,
			    uint16_t region_unsecured_size, uint8_t *nonce)
{
	ARG_UNUSED(ctx);
	if (region_unsecured_size < CLEAR_LEN) {
		return -1;
	}
	memset(nonce, 0, RSTX_RAL_CRYPTO_NONCE_LEN);
	memcpy(nonce, ae_none, CLEAR_LEN);
	return 0;
}

/* The clear region's nonce with a POSITION in the order written into
 * the last four octets, which the clear region does not reach - eight
 * octets of it leave five. Those are the ordering values a nonce
 * carries, and position zero writes what nonce_from_clear alone
 * produces: a frame this suite transmits is secured at position zero,
 * and a receiver naming any other position names a different nonce
 * over the same octets. */
static int nonce_at_position(void *ctx, const uint8_t *ae_none,
			     uint16_t region_unsecured_size, uint8_t *nonce)
{
	const uint32_t *position = ctx;

	if (nonce_from_clear(NULL, ae_none, region_unsecured_size, nonce) != 0) {
		return -1;
	}
	nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 4] = (uint8_t)(*position >> 24);
	nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 3] = (uint8_t)(*position >> 16);
	nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 2] = (uint8_t)(*position >> 8);
	nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 1] = (uint8_t)(*position);
	return 0;
}

/* ---------------------------------------------------------------- */
/* A backend that counts the cipher's runs                            */
/* ---------------------------------------------------------------- */

/*
 * `port->crypto` is a plug the platform fills and `rstx_ral_init` never
 * inspects, so a suite may fill it with a backend of its own - the same
 * licence tests/ral/conf uses to supply whole ports, and no seam in
 * anything shipped. This one delegates every operation to the
 * platform's cipher and counts the runs of `seal` on the way through,
 * which is what reached the platform's cipher, as the nonce suite's
 * backend counts them. It issues no RAL command: no backend operation
 * may (`struct rstx_ral_crypto_backend`).
 */
static const struct rstx_ral_crypto_backend *real_crypto;
static struct rstx_ral_crypto_backend spy_crypto;
static int spy_seals;

static int spy_seal(const struct rstx_ral_port *port, const uint8_t *nonce,
		    const uint8_t *aad, uint16_t aad_len,
		    const uint8_t *body, uint16_t body_len, uint16_t body_off,
		    uint8_t mic_len, uint16_t committed,
		    struct rstx_ral_seal_progress *progress)
{
	spy_seals++;
	return real_crypto->seal(port, nonce, aad, aad_len, body, body_len,
				 body_off, mic_len, committed, progress);
}

/* Put the spy in front of a node's own cipher. Installed before the
 * security commands are issued, so the key and the seed reach the
 * platform's backend exactly as they otherwise would. */
static void spy_install(struct rstx_sim_node *node)
{
	/* A second install would capture the spy as the backend it
	 * delegates to, which is unbounded recursion rather than a
	 * failed assertion. */
	zassert_true(node->port.crypto != &spy_crypto,
		     "the spy is already in front of this node's cipher");
	real_crypto = node->port.crypto;
	zassert_not_null(real_crypto, "this image binds no cipher to watch");
	spy_crypto = *real_crypto;
	spy_crypto.seal = spy_seal;
	node->port.crypto = &spy_crypto;
	spy_seals = 0;
}

/* ---------------------------------------------------------------- */
/* Command helpers                                                    */
/* ---------------------------------------------------------------- */

/* The index, in `rec[node]`, of the event `key_len_expect`,
 * `key_expect` or `remove_expect` checked last, so a caller can read
 * what the oracle saw at that event's instant (`key_held_at`). */
static int last_key_event;

static const struct rstx_ral_event *key_len_expect(struct rstx_ral *r,
						   const uint8_t *key,
						   uint8_t key_len,
						   enum rstx_ral_status status)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;
	int ret;

	ret = rstx_ral_crypto_configure_key(r, key, key_len);
	zassert_equal(rec[node].count, base + 1,
		      "ConfigureKey emitted %d events, expected exactly one",
		      rec[node].count - base);
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id,
		      (int)RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END);
	zassert_equal((int)evt->crypto_configure_key_end.command_status,
		      (int)status, "ConfigureKey of %u octets ended %d",
		      key_len,
		      (int)evt->crypto_configure_key_end.command_status);
	zassert_equal(ret == 0, status == RSTX_RAL_SUCCESS);
	last_key_event = base;
	return evt;
}

static const struct rstx_ral_event *key_expect(struct rstx_ral *r,
					       const uint8_t *key,
					       enum rstx_ral_status status)
{
	return key_len_expect(r, key, RSTX_RAL_CRYPTO_KEY_LEN, status);
}

static const struct rstx_ral_event *remove_expect(struct rstx_ral *r,
						  enum rstx_ral_status status)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;
	int ret;

	ret = rstx_ral_crypto_remove_key(r);
	zassert_equal(rec[node].count, base + 1,
		      "RemoveKey emitted %d events, expected exactly one",
		      rec[node].count - base);
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END);
	zassert_equal((int)evt->crypto_remove_key_end.command_status,
		      (int)status, "RemoveKey ended %d",
		      (int)evt->crypto_remove_key_end.command_status);
	zassert_equal(ret == 0, status == RSTX_RAL_SUCCESS);
	last_key_event = base;
	return evt;
}

static const struct rstx_ral_event *iv_expect(struct rstx_ral *r,
					      uint8_t *out, uint8_t len,
					      enum rstx_ral_status status)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;

	(void)rstx_ral_crypto_iv_seed(r, out, len);
	zassert_equal(rec[node].count, base + 1,
		      "Iv_Seed emitted %d events, expected exactly one",
		      rec[node].count - base);
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_CRYPTO_IV_SEED_END);
	zassert_equal((int)evt->crypto_iv_seed_end.command_status,
		      (int)status);
	return evt;
}

static const struct rstx_ral_event *configure_expect(
	struct rstx_ral *r, struct rstx_ral_packet_buffer *pb,
	uint16_t region_unsecured_size, uint16_t region_authenticated_size, uint16_t psdu_length,
	enum rstx_ral_status status)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;

	(void)rstx_ral_buffer_configure_regions(r, pb, region_unsecured_size,
						region_authenticated_size, psdu_length);
	zassert_true(rec[node].count > base, "no configure end event");
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id,
		      (int)RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_equal((int)evt->buffer_configure_regions_end.command_status,
		      (int)status, "configure(%u, %u, %u)", region_unsecured_size,
		      region_authenticated_size, psdu_length);
	return evt;
}

static struct rstx_ral_packet_buffer *create_gppb(struct rstx_ral *r,
						  uint8_t *data, uint16_t size)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_buffer_create(r,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  data, size));
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status, (int)RSTX_RAL_SUCCESS);
	return evt->buffer_create_end.packet_buffer;
}

/* Bring a node's cipher to the state everything else in this suite
 * starts from: key installed, fixture client ready to commit RX nonces. */
static void arm_crypto(struct rstx_ral *r)
{
	(void)key_expect(r, test_key, RSTX_RAL_SUCCESS);
	fixture_nonce_set(r, nonce_from_clear, NULL);
}

/* A PSDU with a readable prefix and a body to encrypt. */
static void fill_frame(uint8_t *psdu)
{
	for (uint16_t i = 0; i < CLEAR_LEN + BODY_LEN; i++) {
		psdu[i] = (uint8_t)(0xa0u + i);
	}
}

static uint8_t *psdu_of(struct rstx_ral_packet_buffer *pb)
{
	return pb->psdu;
}

/* The octets `bufferSpaceMargin` counts for the MIC on a RAL that has a
 * cipher: 16, the largest `micSize`, whatever width `micSize` reads.
 * A literal rather than a tree symbol, since it is the quantity the
 * margin tests pin. */
#define MARGIN_MIC_SHARE 16u

/* The longest PSDU a declaration on `pb` fits in this image: the
 * buffer less the bufferSpaceMargin the RAL serves, which is the port's
 * own and the MIC's share. Both nodes run the same port
 * configuration. */
static uint16_t fit_of(const struct rstx_ral_packet_buffer *pb)
{
	return (uint16_t)(pb->buffer_size - tx_node.port.buffer_space_margin -
			  MARGIN_MIC_SHARE);
}

static uint64_t tx_target(void)
{
	return rstx_sim_now(&ether) + ether.cfg.min_schedule_lead * 2u;
}

/*
 * Transmit one frame from tx_node with a partition that protects its
 * body, and run the ether far enough for it to complete. Returns the
 * buffer so a caller can inspect what is left in it.
 */
static struct rstx_ral_packet_buffer *tx_frame_len(bool packet_implicit,
						   uint8_t *nonce_out,
						   uint16_t len)
{
	struct rstx_ral_packet_buffer *pb = create_gppb(&tx_ral, tx_buf,
							sizeof(tx_buf));
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_tx_params params;

	zassert_not_null(pb);
	(void)configure_expect(&tx_ral, pb, fixture_plain, fixture_auth,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	for (uint16_t i = CLEAR_LEN + BODY_LEN; i < len; i++) {
		psdu_of(pb)[i] = (uint8_t)(0xa0u + i);
	}
	pb->psdu_length = len;
	zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN, nonce));
	if (nonce_out != NULL) {
		memcpy(nonce_out, nonce, sizeof(nonce));
	}

	memcpy(fixture_tx_nonce_mem, fixture_tx_nonce != NULL ?
				     fixture_tx_nonce : nonce,
	       sizeof(fixture_tx_nonce_mem));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = packet_implicit;
	zassert_ok(tx_schedule_under(&tx_ral, &params, fixture_tx_nonce_mem));
	return pb;
}

static struct rstx_ral_packet_buffer *tx_frame(bool packet_implicit,
					       uint8_t *nonce_out)
{
	return tx_frame_len(packet_implicit, nonce_out, CLEAR_LEN + BODY_LEN);
}

/* The PSDU length arm_receive declares: the longest the buffer fits. */
static uint16_t rx_declared(const struct rstx_ral_packet_buffer *pb)
{
	return fit_of(pb);
}

/* Arm rx_node for the frame tx_frame() is about to send, with a
 * partition matching the sender's. */
static struct rstx_ral_packet_buffer *arm_receive(void)
{
	struct rstx_ral_packet_buffer *pb = create_gppb(&rx_ral, rx_buf,
							sizeof(rx_buf));
	struct rstx_ral_rx_params rx;

	zassert_not_null(pb);
	(void)configure_expect(&rx_ral, pb, fixture_plain, fixture_auth,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	return pb;
}

static void *suite_setup(void)
{
	return NULL;
}

static void suite_before(void *fixture)
{
	struct rstx_sim_config cfg;
	const struct rstx_ral_port *port;

	ARG_UNUSED(fixture);

	/* First, because everything below emits: a wakeup reported into
	 * a recorder still holding the previous test's events would fail
	 * the next test inside its own setup. */
	rec_reset();
	memset(fixture_nonce_builder, 0, sizeof(fixture_nonce_builder));
	memset(fixture_rx_packet, 0, sizeof(fixture_rx_packet));
	memset(fixture_rx_nonce_mem, 0, sizeof(fixture_rx_nonce_mem));

	rstx_sim_config_default(&cfg);
	/* Nontrivial PSDU placement, so nothing here can pass by
	 * confusing a buffer offset with a PSDU one. */
	cfg.psdu_offset = 2;
	cfg.buffer_space_margin = 4;

	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&tx_node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&tx_ral, port, record_cb, NULL));
	port = rstx_sim_node_init(&rx_node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&rx_ral, port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&tx_ral));
	zassert_ok(rstx_ral_state_wakeup(&rx_ral));
	memset(tx_buf, 0, sizeof(tx_buf));
	memset(rx_buf, 0, sizeof(rx_buf));
	rec_reset();
	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	rstx_sim_node_set_crypto_faults(&rx_node, 0);
	/* rstx_sim_node_init above put each node's own cipher back, so
	 * only the counters outlive a test that aborted inside one. */
	inside_armed = false;
	spy_seals = 0;
	real_crypto = NULL;
	early_reset();
	fixture_plain = CLEAR_LEN;
	fixture_auth = 0;
	fixture_tx_nonce = NULL;
	stage_watch_out = NULL;
}

ZTEST_SUITE(ral_crypto, NULL, suite_setup, suite_before, NULL, NULL);

/*
 * Rebuild both nodes and have the fixture's frames declare `plain` of
 * their CLEAR_LEN clear octets plain and the rest authenticated, which a
 * RAL that has a cipher supports on every PHY.
 */
static void world_split(uint16_t plain)
{
	struct rstx_sim_config cfg = ether.cfg;

	rstx_sim_ether_init(&ether, &cfg);
	zassert_ok(rstx_ral_init(&tx_ral, rstx_sim_node_init(&tx_node, &ether),
				 record_cb, NULL));
	zassert_ok(rstx_ral_init(&rx_ral, rstx_sim_node_init(&rx_node, &ether),
				 record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&tx_ral));
	zassert_ok(rstx_ral_state_wakeup(&rx_ral));
	rec_reset();
	fixture_plain = plain;
	fixture_auth = (uint16_t)(CLEAR_LEN - plain);
}

/* A protected transmission whose `nonce` is undefined - a null
 * reference - is accepted and ends ERROR_NONCE_REQUIRED before the
 * command returns, with nothing armed and nothing on air, whatever its
 * commit form and its PSDU: a full PSDU committed with the command, and
 * an empty one on the explicit path, which has no octet left to commit
 * and so is committed in full at acceptance wherever it sits in its
 * buffer (driven at offset zero and at the simulator's own placement),
 * and which a nonce committed with the command would therefore seal at
 * once. The partition is a protected one - an encrypted region of
 * BODY_LEN octets - and the empty PSDU is set to no octets after it: a
 * partition whose regions are all empty is an unsecured buffer, which
 * takes no nonce. */
ZTEST(ral_crypto, test_a_protected_transmission_without_a_nonce_ends_at_acceptance)
{
	static const struct {
		bool at_zero;
		bool packet_implicit;
		uint16_t psdu_length;
	} arms[] = {
		{ true, false, 0 },
		{ false, false, 0 },
		{ false, true, BODY_LEN },
	};

	for (size_t k = 0; k < ARRAY_SIZE(arms); k++) {
		struct rstx_sim_config cfg;
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_tx_params params = { 0 };
		const uint8_t *air;
		int base;

		rstx_sim_config_default(&cfg);
		if (arms[k].at_zero) {
			cfg.psdu_offset = 0;
		}
		rstx_sim_ether_init(&ether, &cfg);
		zassert_ok(rstx_ral_init(&tx_ral,
			rstx_sim_node_init(&tx_node, &ether), record_cb, NULL));
		zassert_ok(rstx_ral_state_wakeup(&tx_ral));
		arm_crypto(&tx_ral);
		pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
		(void)configure_expect(&tx_ral, pb, 0, 0, BODY_LEN,
				       RSTX_RAL_SUCCESS);
		pb->psdu_length = arms[k].psdu_length;
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = arms[k].packet_implicit;
		params.nonce = NULL;
		params.nonce_implicit_commit = true;
		base = rec[0].count;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
		expect_closed_at_once(0, base, RSTX_RAL_EVT_TX_SCHEDULE_END,
				      RSTX_RAL_ERROR_NONCE_REQUIRED);
		rstx_sim_advance(&ether, 100000);
		zassert_equal(rec[0].count, base + 2,
			      "the ended transmission emitted more events");
		zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
			      "a transmission with no nonce went on air");
	}
}

/* ---------------------------------------------------------------- */
/* The cipher backend                                                 */
/* ---------------------------------------------------------------- */

/* The backend answers the published vectors, run on whatever compiler
 * and part this suite was built for, and seals and opens a frame under
 * a key installed into it. This is the same check
 * `RAL_Crypto_ConfigureKey_Command` runs before it reports a key
 * installed; asserting it here as well is what says the check has
 * something to catch rather than merely being called - and an engine
 * that writes nothing, or a context holding no key, is what it must
 * refuse. */
ZTEST(ral_crypto, test_ccm_matches_the_published_vectors)
{
	struct rstx_sw_ccm ctx;

	rstx_sw_ccm_set_key(&ctx, test_key);
	zassert_ok(rstx_sw_ccm_selftest(&ctx),
		   "the cipher does not answer RFC 3610 Packet Vector #1, or "
		   "does not seal and open under an installed key");
	zassert_true(rstx_sw_ccm_selftest(NULL) != 0,
		     "the self-test passed with no key installed to test");
	rstx_sw_ccm_clear_key(&ctx);
}

/* The block cipher is the platform seam, so this is where an image
 * says which AES it linked. The vector is FIPS 197's own (appendix
 * C.1), and it is asserted apart from the CCM vectors above because a
 * wrong block and a wrong construction are different defects and the
 * construction cannot be checked past a broken block. Built for the
 * host this grades the portable provider; built for an nRF52 board it
 * grades the part's ECB engine, which is how that engine's claim to
 * compute the same octets is verified rather than asserted. */
ZTEST(ral_crypto, test_the_block_cipher_answers_the_published_aes_vector)
{
	static const uint8_t key[RSTX_AES_KEY_LEN] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	};
	static const uint8_t expect[RSTX_AES_BLOCK_LEN] = {
		0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
		0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
	};
	uint8_t block[RSTX_AES_BLOCK_LEN] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	struct rstx_aes_key ks;

	rstx_aes_set_key(&ks, key);
	rstx_aes_encrypt(&ks, block);
	zassert_mem_equal(block, expect, sizeof(expect),
			  "the linked AES block is not FIPS 197's");
}

/* A backend authenticates the `BUFFER_REGION_AUTHENTICATED` octets and
 * NOTHING ELSE, and this is what that rule costs an implementation that
 * reaches for one octet more. The same body under the same key and
 * nonce, sealed once with the empty additional data this tree's
 * partition declares and once with a single octet, yields the same
 * ciphertext and a different tag: counter mode does not read the
 * authenticated input, and the MIC is the whole of what a receiver
 * checks. An engine that authenticated an octet of its own - a Link
 * Layer CCM engine takes one from its input packet whether a caller
 * declared one or not - fails this rule the way one authenticating none
 * of the declared octets would, and both failures look the same from a
 * receiver: right ciphertext, wrong tag, every frame. */
ZTEST(ral_crypto, test_undeclared_authenticated_data_changes_the_mic)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd,
	};
	const uint8_t extra = 0x23;
	/*
	 * Both answers are pinned rather than only compared, and they
	 * were computed by an implementation that is not this one. A
	 * test that only asserted the two tags differ would pass for a
	 * cipher that had the whole formatting wrong in the same way
	 * twice, which is exactly the failure an engine with its own
	 * idea of additional data produces.
	 */
	static const uint8_t expect_ct[BODY_LEN] = {
		0xc3, 0xe3, 0x73, 0xe0, 0xb4, 0xb7,
		0x40, 0x10, 0x1a, 0x9f, 0x54, 0x12,
	};
	static const uint8_t expect_mic_none[MIC_LEN] = {
		0x84, 0xab, 0xde, 0x11,
	};
	static const uint8_t expect_mic_one[MIC_LEN] = {
		0x52, 0xa4, 0x31, 0xc5,
	};
	struct rstx_sw_ccm ctx;
	uint8_t none[BODY_LEN];
	uint8_t one[BODY_LEN];
	uint8_t mic_none[MIC_LEN];
	uint8_t mic_one[MIC_LEN];

	for (int i = 0; i < BODY_LEN; i++) {
		none[i] = one[i] = (uint8_t)(0x40 + i);
	}
	rstx_sw_ccm_set_key(&ctx, test_key);
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, NULL, 0, none, sizeof(none),
				    MIC_LEN,
				    mic_none));
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, &extra, 1, one, sizeof(one),
				    MIC_LEN,
				    mic_one));

	zassert_mem_equal(none, expect_ct, sizeof(expect_ct),
			  "the keystream is not AES-CCM's");
	zassert_mem_equal(one, expect_ct, sizeof(expect_ct),
			  "additional data must not reach the keystream");
	zassert_mem_equal(mic_none, expect_mic_none, sizeof(mic_none),
			  "the tag over an empty BUFFER_REGION_AUTHENTICATED is "
			  "not the one CCM computes over no additional data");
	zassert_mem_equal(mic_one, expect_mic_one, sizeof(mic_one),
			  "the tag over one authenticated octet is wrong");
	zassert_true(memcmp(mic_none, mic_one, sizeof(mic_none)) != 0,
		     "an undeclared authenticated octet left the tag alone");
}

/*
 * The integrity code over a frame whose `BUFFER_REGION_AUTHENTICATED`
 * is empty is AES-CCM's over the encrypted region alone - no octet of
 * the construction's own is authenticated ahead of the declared ones.
 * This is the library half: the construction's answer over the frame
 * the RAL seals below.
 *
 * Both answers are pinned rather than only compared, and both were
 * computed by an implementation that is not this one. The pinned tag
 * is the SAME vector test_the_tag_on_air_covers_the_declared_regions_alone
 * pins on the other side of the RAL: if the construction and the frame
 * on air ever stop agreeing, exactly one of the two fails and says
 * which side moved. The second answer is the tag over one zero octet
 * authenticated ahead of the body, which is what a construction adding
 * a header of its own computes, and it must neither be produced nor
 * verify.
 */
ZTEST(ral_crypto, test_the_tag_covers_the_declared_regions_alone)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
		0x00, 0x00, 0x00, 0x00, 0x00,
	};
	static const uint8_t expect_ct[BODY_LEN] = {
		0x09, 0xb1, 0x2f, 0x1e, 0xb0, 0x40, 0x74, 0xb5,
		0x6a, 0x94, 0x39, 0xde,
	};
	static const uint8_t expect_mic[MIC_LEN] = {
		0xd2, 0x54, 0x90, 0x31,
	};
	static const uint8_t headered_mic[MIC_LEN] = {
		0x06, 0xa7, 0x7f, 0x2e,
	};
	struct rstx_sw_ccm ctx;
	uint8_t body[BODY_LEN];
	uint8_t mic[MIC_LEN];

	for (int i = 0; i < BODY_LEN; i++) {
		body[i] = (uint8_t)(0xa0u + CLEAR_LEN + i);
	}
	rstx_sw_ccm_set_key(&ctx, test_key);
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, NULL, 0, body, sizeof(body),
				    MIC_LEN,
				    mic));
	zassert_mem_equal(body, expect_ct, sizeof(expect_ct),
			  "the keystream is not AES-CCM's");
	zassert_mem_equal(mic, expect_mic, sizeof(mic),
			  "the tag covers something beside the declared "
			  "regions");

	/* And the verifying half answers over the same input: the tag
	 * verifies, and the one a header-adding construction computes
	 * over the same frame does not. */
	zassert_equal(rstx_sw_ccm_open(&ctx, nonce, NULL, 0, body,
				       sizeof(body), MIC_LEN, headered_mic), -1,
		      "a tag over an octet nobody declared verified");
	for (int i = 0; i < BODY_LEN; i++) {
		body[i] = expect_ct[i];
	}
	zassert_ok(rstx_sw_ccm_open(&ctx, nonce, NULL, 0, body, sizeof(body),
				    MIC_LEN,
				    expect_mic),
		   "the construction did not verify its own tag");
}

/*
 * And the octets that actually go on air carry it - the encrypted
 * region enciphered, the tag over the declared regions. The library
 * test above says what the construction computes; this says that the
 * frame a client's transmission puts on the ether is that
 * construction's output, which is the only form of the claim a peer
 * can check.
 *
 * Pinned to the same vector and not recomputed here, deliberately: a
 * test that sealed the body a second time through the same code and
 * compared would agree with itself on a tree whose construction had
 * moved. What is asserted is the frame, so a backend that seals
 * correctly and airs something else fails too.
 */
ZTEST(ral_crypto, test_the_tag_on_air_covers_the_declared_regions_alone)
{
	static const uint8_t expect_ct[BODY_LEN] = {
		0x09, 0xb1, 0x2f, 0x1e, 0xb0, 0x40, 0x74, 0xb5,
		0x6a, 0x94, 0x39, 0xde,
	};
	static const uint8_t expect_mic[MIC_LEN] = {
		0xd2, 0x54, 0x90, 0x31,
	};
	uint8_t clear[CLEAR_LEN];
	const uint8_t *air = NULL;
	uint16_t air_len;

	arm_crypto(&tx_ral);
	for (uint16_t i = 0; i < CLEAR_LEN; i++) {
		clear[i] = (uint8_t)(0xa0u + i);
	}
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN,
		      "the frame on air was not the sealed one");
	zassert_mem_equal(air, clear, CLEAR_LEN,
			  "the clear region on air is not the client's");
	zassert_mem_equal(air + CLEAR_LEN, expect_ct, sizeof(expect_ct),
			  "the enciphered body on air is not AES-CCM's");
	zassert_mem_equal(air + CLEAR_LEN + BODY_LEN, expect_mic,
			  sizeof(expect_mic),
			  "the integrity code on air covers something beside "
			  "the declared regions");
}

/* What the CIPHER does with additional authenticated data, which is not the
 * same question as which partitions the RAL supports - the cipher underneath
 * them has the property the region model is defined by. Asserted against
 * octets rather than against the interface: the additional data comes back
 * unchanged, the body does not, and a tag computed over one differs from a
 * tag computed over neither. */
ZTEST(ral_crypto, test_authenticated_data_is_authenticated_and_not_encrypted)
{
	static const uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = {
		0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
		0x07, 0x07, 0x07, 0x07, 0x07,
	};
	static const uint8_t plain[4] = { 1, 2, 3, 4 };
	static const uint8_t aad[3] = { 0xaa, 0xbb, 0xcc };
	struct rstx_sw_ccm ctx;
	uint8_t body[4], copy[4];
	uint8_t mic_plain[MIC_LEN];
	uint8_t mic_aad[MIC_LEN];
	uint8_t aad_copy[3];

	rstx_sw_ccm_set_key(&ctx, test_key);

	memcpy(body, plain, sizeof(plain));
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, NULL, 0, body, sizeof(body),
				    MIC_LEN,
				    mic_plain));
	memcpy(copy, body, sizeof(body));

	memcpy(body, plain, sizeof(plain));
	memcpy(aad_copy, aad, sizeof(aad));
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, aad_copy, sizeof(aad_copy),
				    body, sizeof(body), MIC_LEN, mic_aad));

	zassert_mem_equal(aad_copy, aad, sizeof(aad),
			  "the authenticated region was encrypted");
	zassert_mem_equal(body, copy, sizeof(body),
			  "the encrypted region depends on the AAD");
	zassert_true(memcmp(mic_plain, mic_aad, sizeof(mic_aad)) != 0,
		     "the tag does not cover the authenticated region");
}

/*
 * The CBC-MAC of `blocks` all-zero blocks, continued from the chaining
 * value `x`. A zero block XORs nothing into the chain, so each one is
 * the block cipher applied once more.
 *
 * This and the counter block below are a second statement of the
 * construction's formatting, written from SP 800-38C section 6.1 and
 * RFC 3610 section 2 rather than from the cipher under test: the two
 * tests that follow assert lengths for which no published vector
 * exists, so the answer they compare against has to be computed some
 * other way than by running the code that produced it.
 */
static void ref_mac_zero_blocks(const struct rstx_aes_key *ks,
				uint8_t x[RSTX_AES_BLOCK_LEN], uint32_t blocks)
{
	int rc = 0;

	for (uint32_t i = 0; i < blocks; i++) {
		rc |= rstx_aes_encrypt(ks, x);
	}
	zassert_ok(rc, "the block cipher refused inside the reference MAC");
}

/* Keystream block `counter` under this cipher's parameters: the flags
 * octet carries q - 1 with the reserved bits clear, then the nonce,
 * then the counter in the two octets q leaves. */
static void ref_ctr_block(const struct rstx_aes_key *ks,
			  const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN],
			  uint16_t counter, uint8_t out[RSTX_AES_BLOCK_LEN])
{
	out[0] = 0x01u;
	memcpy(out + 1, nonce, RSTX_SW_CCM_NONCE_LEN);
	out[14] = (uint8_t)(counter >> 8);
	out[15] = (uint8_t)(counter & 0xffu);
	zassert_ok(rstx_aes_encrypt(ks, out),
		   "the block cipher refused inside the reference keystream");
}

/* The bound where the additional data's length changes form, SP
 * 800-38C Appendix A's, driven one octet apart. A threshold written
 * one run of lengths off is a tree that computes, over exactly those
 * lengths, a tag that verifies against itself and against no other
 * implementation of the construction - which is the failure with
 * nothing about the call to report it.
 *
 * Both expected tags are built here from the block cipher, each
 * carrying its own length form explicitly, and the data is all zeros
 * so the MAC past the first additional-data block is the block cipher
 * applied once per block. The two lengths take the SAME number of
 * those - fourteen octets of data ride in the first block under the
 * short form and ten under the long one, and each leaves 4080 whole
 * blocks behind it - so the length form is the only thing the two
 * answers differ by. */
ZTEST(ral_crypto, test_the_additional_data_length_form_changes_at_its_own_bound)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45,
		0x23, 0x53, 0x60, 0x28, 0x74,
	};
	/* The last length the two-octet form covers, and the first the
	 * six-octet form does. */
	const uint16_t short_len = 0xfeffu;
	const uint16_t long_len = 0xff00u;
	const uint32_t blocks = 4080;
	struct rstx_sw_ccm ctx;
	struct rstx_aes_key ks;
	uint8_t mic[MIC_LEN];
	uint8_t x[RSTX_AES_BLOCK_LEN];
	uint8_t s0[RSTX_AES_BLOCK_LEN];
	uint8_t want_short[MIC_LEN];
	uint8_t want_long[MIC_LEN];

	zassert_equal(long_len, short_len + 1,
		      "the two lengths do not straddle one bound");
	memset(wide_buf, 0, sizeof(wide_buf));
	rstx_sw_ccm_set_key(&ctx, test_key);
	rstx_aes_set_key(&ks, test_key);
	ref_ctr_block(&ks, nonce, 0, s0);

	/* B0 for both: the additional-data flag, a 4-octet tag and q - 1,
	 * the nonce, and a payload of no octets in the two octets q
	 * leaves. Then the first additional-data block under the short
	 * form: the length in two octets and fourteen octets of data. */
	memset(x, 0, sizeof(x));
	x[0] = 0x49u;
	memcpy(x + 1, nonce, sizeof(nonce));
	zassert_ok(rstx_aes_encrypt(&ks, x));
	x[0] ^= (uint8_t)(short_len >> 8);
	x[1] ^= (uint8_t)(short_len & 0xffu);
	zassert_ok(rstx_aes_encrypt(&ks, x));
	ref_mac_zero_blocks(&ks, x, blocks);
	for (int i = 0; i < MIC_LEN; i++) {
		want_short[i] = (uint8_t)(x[i] ^ s0[i]);
	}

	/* And under the long form one octet further on: 0xff 0xfe, then
	 * the length in the four octets that follow, of which a 16-bit
	 * length reaches the last two, and ten octets of data. */
	memset(x, 0, sizeof(x));
	x[0] = 0x49u;
	memcpy(x + 1, nonce, sizeof(nonce));
	zassert_ok(rstx_aes_encrypt(&ks, x));
	x[0] ^= 0xffu;
	x[1] ^= 0xfeu;
	x[4] ^= (uint8_t)(long_len >> 8);
	x[5] ^= (uint8_t)(long_len & 0xffu);
	zassert_ok(rstx_aes_encrypt(&ks, x));
	ref_mac_zero_blocks(&ks, x, blocks);
	for (int i = 0; i < MIC_LEN; i++) {
		want_long[i] = (uint8_t)(x[i] ^ s0[i]);
	}

	/* The two forms are different answers over the same octets, which
	 * is what leaves the assertions below able to tell them apart. */
	zassert_true(memcmp(want_short, want_long, sizeof(want_short)) != 0,
		     "the two length forms produced the same tag");

	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, wide_buf, short_len, NULL, 0,
				    MIC_LEN,
				    mic),
		   "the last length the two-octet form covers was refused");
	zassert_mem_equal(mic, want_short, sizeof(want_short),
			  "the last length below the bound was not written in "
			  "the two-octet form");

	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, wide_buf, long_len, NULL, 0,
				    MIC_LEN,
				    mic),
		   "the first length the six-octet form covers was refused");
	zassert_mem_equal(mic, want_long, sizeof(want_long),
			  "the first length at the bound was not written in "
			  "the six-octet form");
}

/* ---------------------------------------------------------------- */
/* The RAL Security Service's commands                                */
/* ---------------------------------------------------------------- */

/* The installed key's state, as one exchange from tx_node to rx_node
 * reports it: whether a frame sealed now verifies at a receiver holding
 * `rx_key`. The transmission is an implicit one, so it seals at its
 * acceptance under whatever key the transmitter then holds. */
static bool exchange_verifies_under(const uint8_t *rx_key)
{
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	bool verified;

	(void)key_expect(&rx_ral, rx_key, RSTX_RAL_SUCCESS);
	fixture_nonce_set(&rx_ral, nonce_from_clear, NULL);
	rx_pb = arm_receive();
	pb = tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the listener heard nothing");
	verified = evt->rx_schedule_end.command_status == RSTX_RAL_SUCCESS;
	zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
	return verified;
}

/* A transmission on tx_node over a protected partition, which a RAL
 * that has a cipher and no installed key rejects at intake.
 * With `keyed` it is the transmission after a key was installed
 * again, which the same RAL accepts. */
static void transmit_over_a_protected_partition(bool keyed)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params tx;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0 };
	int base;

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
	pb->psdu_length = 32;
	memset(&tx, 0, sizeof(tx));
	tx.packet = pb;
	tx.tx_at = tx_target();
	tx.packet_implicit_commit = true;
	tx.nonce = nonce;
	tx.nonce_implicit_commit = true;
	base = rec[0].count;
	if (keyed) {
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &tx),
			   "a protected transmission was rejected with a key "
			   "installed");
		zassert_ok(rstx_ral_cancel(&tx_ral));
	} else {
		zassert_true(rstx_ral_tx_schedule(&tx_ral, &tx) != 0,
			     "a protected transmission was accepted with no "
			     "key installed");
		expect_rejected(0, base, RSTX_RAL_CMD_TX_SCHEDULE);
	}
	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
}

static void transmit_finds_no_key(void)
{
	transmit_over_a_protected_partition(false);
}

/* A 16-octet AES-128 key installs and the command reports it with
 * exactly one end event, emitted before it returns. */
ZTEST(ral_crypto, test_configure_key_installs_the_network_key)
{
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	zassert_true(rec[0].key_held_at[last_key_event],
		     "the RAL reported a key installed and holds none");
}

/* The RAL keeps its own copy of the key rather than the caller's: the
 * caller's storage is overwritten after the install and the frame still
 * verifies under the key that was given. */
ZTEST(ral_crypto, test_the_key_is_snapshotted_not_referenced)
{
	uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx;

	memcpy(key, test_key, sizeof(key));
	(void)key_expect(&tx_ral, key, RSTX_RAL_SUCCESS);
	fixture_nonce_set(&tx_ral, nonce_from_clear, NULL);
	memset(key, 0xff, sizeof(key)); /* the caller reuses its storage */

	arm_crypto(&rx_ral);
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0,
			       fit_of(rx_pb),
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));

	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the RAL kept the caller's key storage rather than a copy");
}

/* A second install replaces the first. What the transmitter seals after
 * it verifies under the second key and not under the first, and the
 * replacement itself is what sets the first key's copies to zero: this
 * oracle's backend refuses an install over a key it still holds, so a
 * replacement that skipped the zeroing would end
 * ERROR_KEY_INSTALL_FAILED here. */
ZTEST(ral_crypto, test_a_second_key_replaces_the_first)
{
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	(void)key_expect(&tx_ral, inside_key, RSTX_RAL_SUCCESS);
	zassert_true(exchange_verifies_under(inside_key),
		     "a frame sealed after the replacement did not verify "
		     "under the key that replaced the first");
	zassert_false(exchange_verifies_under(test_key),
		      "a frame sealed after the replacement verified under "
		      "the key it replaced");
}

/* A key that cannot be installed withdraws the key installed before it.
 * Two causes, a key the backend refuses and a key that is not there:
 * each ends ERROR_KEY_INSTALL_FAILED with no key copy left at its
 * event, and the protected transmission after it finds no key - the
 * earlier key has gone with the failed install rather than staying in
 * force. A good key installs again afterwards. */
ZTEST(ral_crypto, test_configure_key_reports_an_install_failure)
{
	for (int cause = 0; cause < 2; cause++) {
		(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
		zassert_true(rec[0].key_held_at[last_key_event]);

		if (cause == 0) {
			rstx_sim_node_set_crypto_faults(
				&tx_node, RSTX_SIM_CRYPTO_FAIL_KEY);
			(void)key_expect(&tx_ral, test_key,
					 RSTX_RAL_ERROR_KEY_INSTALL_FAILED);
			rstx_sim_node_set_crypto_faults(&tx_node, 0);
		} else {
			(void)key_expect(&tx_ral, NULL,
					 RSTX_RAL_ERROR_KEY_INSTALL_FAILED);
		}
		zassert_false(rec[0].key_held_at[last_key_event],
			      "cause %d: a failed install left a key copy "
			      "behind at its event", cause);
		transmit_finds_no_key();
	}
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
}

/*
 * The install proves the cipher under the key it is installing, and a
 * cipher that fails that self-test cannot be given the key. The install
 * ends ERROR_KEY_INSTALL_FAILED and withdraws the key installed before
 * it, the copy the backend took of the new one set to zero by its event,
 * so the node holds none: a transmission and a reception over a
 * protected partition are each rejected at intake and nothing reaches
 * the air. Once the cipher passes, the key installs. */
ZTEST(ral_crypto, test_a_key_the_cipher_fails_its_self_test_under_is_withdrawn)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params tx;
	struct rstx_ral_rx_params rx;
	const uint8_t *air = NULL;
	int base;

	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	rstx_sim_node_set_crypto_faults(&tx_node,
					RSTX_SIM_CRYPTO_FAIL_SELF_TEST);
	(void)key_expect(&tx_ral, test_key,
			 RSTX_RAL_ERROR_KEY_INSTALL_FAILED);
	zassert_false(rec[0].key_held_at[last_key_event],
		      "a key the cipher failed its self-test under was left "
		      "behind");

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
	pb->psdu_length = 32;

	memset(&tx, 0, sizeof(tx));
	tx.packet = pb;
	tx.tx_at = tx_target();
	tx.packet_implicit_commit = true;
	base = rec[0].count;
	zassert_true(rstx_ral_tx_schedule(&tx_ral, &tx) != 0);
	expect_rejected(0, base, RSTX_RAL_CMD_TX_SCHEDULE);

	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	rx.rx_min_at = tx_target();
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	base = rec[0].count;
	zassert_true(fixture_rx_schedule(&tx_ral, &rx) != 0);
	expect_rejected(0, base, RSTX_RAL_CMD_RX_SCHEDULE);

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "a rejected operation armed the radio anyway");
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
		      "a node with no key transmitted");

	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
}

/* AES-128 is the one key this RAL supports, so a key of any other
 * length - the 32 octets of an AES-256 key among them - ends
 * ERROR_UNSUPPORTED_KEY_LENGTH and the installed key stays as it is:
 * still held at each refusal's event, and what the transmitter seals
 * after the refusals verifies under it. */
ZTEST(ral_crypto, test_a_key_of_an_unsupported_length_is_refused_and_kept)
{
	static const uint8_t lengths[] = { 32, 24, 17, 15, 0 };
	uint8_t wide[32];

	memset(wide, 0x5c, sizeof(wide));
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	for (size_t i = 0; i < sizeof(lengths); i++) {
		(void)key_len_expect(&tx_ral, wide, lengths[i],
				     RSTX_RAL_ERROR_UNSUPPORTED_KEY_LENGTH);
		zassert_true(rec[0].key_held_at[last_key_event],
			     "a key of %u octets withdrew the installed key",
			     lengths[i]);
	}
	zassert_true(exchange_verifies_under(test_key),
		     "a refused key length moved the installed key");
}

/* A key install while the RAL is PENDING is not allowed, and the
 * installed key stays as it is. Asked on both directions, each where the
 * key would still matter: under an explicit transmission, whose cipher
 * runs over its frame content at its covering commit after the refusal,
 * and from inside a reception's own `ACCEPTED`, which verifies at its
 * conclusion. Both frames go through under the key installed before. The
 * refusal is decided ahead of the key's length, in the order the
 * command's paragraphs give: a key no RAL of this binding supports is
 * refused for the state while one is pending. */
ZTEST(ral_crypto, test_a_key_install_under_an_operation_is_not_allowed)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	uint8_t wide[32];
	uint16_t end;

	memset(wide, 0x5c, sizeof(wide));
	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	inside_on = RSTX_RAL_EVT_COMMAND_STATUS;
	inside_do = inside_configure_key;
	inside_armed = true;
	(void)arm_receive();
	zassert_false(inside_armed, "the reception was never accepted");
	zassert_equal(inside_status,
		      -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "a key install inside a pending reception was %d",
		      inside_status);

	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	(void)key_expect(&tx_ral, inside_key, RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_true(rec[0].key_held_at[last_key_event]);
	(void)key_len_expect(&tx_ral, wide, sizeof(wide),
			     RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the listener heard nothing");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "a refused install moved the key a frame was sealed or "
		      "verified under");
}

/*
 * The key is removed and the command reports it with exactly one end
 * event; no copy of it is left at that event, and the protected
 * transmission after it is rejected at intake for want of a key. A
 * removal with no key installed succeeds too, since no key is
 * installed afterwards, and the rejection lasts until a key is
 * installed again: the same transmission is then accepted. */
ZTEST(ral_crypto, test_remove_key_removes_the_installed_key)
{
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	(void)remove_expect(&tx_ral, RSTX_RAL_SUCCESS);
	zassert_false(rec[0].key_held_at[last_key_event],
		      "a removed key was still held at the event reporting it");
	transmit_finds_no_key();
	(void)remove_expect(&tx_ral, RSTX_RAL_SUCCESS);
	transmit_finds_no_key();
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	transmit_over_a_protected_partition(true);
}

/* A key removal while the RAL is PENDING is not allowed, and the
 * installed key stays as it is - asked from inside a reception's
 * `ACCEPTED` and under an explicit transmission, and both frames go
 * through under it. */
ZTEST(ral_crypto, test_a_key_removal_under_an_operation_is_not_allowed)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	uint16_t end;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	inside_on = RSTX_RAL_EVT_COMMAND_STATUS;
	inside_do = inside_remove_key;
	inside_armed = true;
	(void)arm_receive();
	zassert_false(inside_armed, "the reception was never accepted");
	zassert_equal(inside_status,
		      -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "a key removal inside a pending reception was %d",
		      inside_status);

	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	(void)remove_expect(&tx_ral, RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_true(rec[0].key_held_at[last_key_event],
		     "a refused removal took the key's copies");
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the listener heard nothing");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "a refused removal moved the key a frame was sealed or "
		      "verified under");
}

/* Every copy of a key is set to zero whenever it stops being installed,
 * before the event that reports it - read off the backend at the
 * instant each event is delivered. Held after an install; gone at a
 * removal's event and at a failed install's; gone after an instance is
 * brought up again over the same port, since a new instance starts with
 * no key installed. */
ZTEST(ral_crypto, test_every_copy_of_a_key_is_zeroed_before_the_event_reports_it)
{
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	zassert_true(rec[0].key_held_at[last_key_event]);
	(void)remove_expect(&tx_ral, RSTX_RAL_SUCCESS);
	zassert_false(rec[0].key_held_at[last_key_event],
		      "a removal left a key copy at its event");

	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_KEY);
	(void)key_expect(&tx_ral, test_key,
			 RSTX_RAL_ERROR_KEY_INSTALL_FAILED);
	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	zassert_false(rec[0].key_held_at[last_key_event],
		      "a withdrawal left a key copy at its event");

	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	zassert_true(rstx_sim_node_key_held(&tx_node));
	zassert_ok(rstx_ral_init(&tx_ral, &tx_node.port, record_cb, NULL));
	zassert_false(rstx_sim_node_key_held(&tx_node),
		      "a new instance left the last one's key behind");
	zassert_ok(rstx_ral_state_wakeup(&tx_ral));
	transmit_finds_no_key();
}

/* The seed is drawn at the four octets the command fixes, delivered
 * in `iv` with exactly one end event, and two draws differ - which
 * is the only sense in which a test can call a value fresh. */
ZTEST(ral_crypto, test_iv_seed_draws_a_fresh_seed)
{
	uint8_t a[RSTX_RAL_CRYPTO_IV_LEN];
	uint8_t b[RSTX_RAL_CRYPTO_IV_LEN];
	const struct rstx_ral_event *evt;

	zassert_equal(sizeof(a), 4u, "the seed is not four octets");
	evt = iv_expect(&tx_ral, a, sizeof(a), RSTX_RAL_SUCCESS);
	zassert_equal(evt->crypto_iv_seed_end.iv_len, 4u);
	zassert_equal_ptr(evt->crypto_iv_seed_end.iv, a);

	(void)iv_expect(&tx_ral, b, sizeof(b), RSTX_RAL_SUCCESS);
	zassert_true(memcmp(a, b, sizeof(a)) != 0,
		     "two draws returned the same seed");
}

/* The drawn seed carries every bit of its width. Asserted over a run of
 * draws and over the OR of every octet, because the claim is that
 * nothing is masked rather than that one draw set one bit: a mask
 * anywhere leaves that bit clear in all of them. */
ZTEST(ral_crypto, test_iv_seed_masks_no_bit_of_the_drawn_material)
{
	uint8_t seed[RSTX_RAL_CRYPTO_IV_LEN];
	uint8_t seen[RSTX_RAL_CRYPTO_IV_LEN] = { 0 };

	for (int i = 0; i < 64; i++) {
		/* The recorder holds one run of events, and this test
		 * draws more seeds than it has room for; each draw is
		 * checked as it happens and the record is then spent. */
		rec[ral_index(&tx_ral)].count = 0;
		(void)iv_expect(&tx_ral, seed, sizeof(seed), RSTX_RAL_SUCCESS);
		for (size_t k = 0; k < sizeof(seed); k++) {
			seen[k] |= seed[k];
		}
	}
	for (size_t k = 0; k < sizeof(seen); k++) {
		zassert_equal(seen[k], 0xffu,
			      "octet %u never carried bits 0x%02x",
			      (unsigned)k, (unsigned)(0xffu & ~seen[k]));
	}
}

/* An unavailable random source refuses, and no fixed or zero value is
 * returned instead: the event carries no seed, and the destination it
 * would have been delivered to is left as it was - every octet of the
 * pattern written before the draw survives it, so a refusal cannot be
 * mistaken for a seed that looks drawn, nor for zeros. */
ZTEST(ral_crypto, test_iv_seed_reports_an_unavailable_source)
{
	uint8_t seed[RSTX_RAL_CRYPTO_IV_LEN];
	const struct rstx_ral_event *evt;

	memset(seed, 0x5a, sizeof(seed));
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_RANDOM);

	evt = iv_expect(&tx_ral, seed, sizeof(seed),
			RSTX_RAL_ERROR_CSPRNG_UNAVAILABLE);
	zassert_is_null(evt->crypto_iv_seed_end.iv,
			"a refused draw reported a seed");
	for (size_t i = 0; i < sizeof(seed); i++) {
		zassert_equal(seed[i], 0x5au,
			      "a refused draw wrote octet %u", (unsigned)i);
	}
}

/* ---------------------------------------------------------------- */
/* The partition a cipher makes realisable                            */
/* ---------------------------------------------------------------- */

/* With a backend bound, a protected partition is supported. The
 * protection here is the third region; the second is
 * test_a_ral_with_a_cipher_supports_every_partition's, which makes the
 * request this test does not. */
ZTEST(ral_crypto, test_configure_regions_realises_a_protected_partition)
{
	struct rstx_ral_packet_buffer *pb;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, CLEAR_LEN);
	zassert_equal(pb->psdu_region_encrypted_size,
		      (uint16_t)(32 - CLEAR_LEN - tx_node.port.psdu_fcs_octets));
}

/*
 * A partition protecting its authenticated region alone, its encrypted
 * region empty, is a protected partition, so the cipher runs over it:
 * the frame that reaches the air is the authenticated octets under a
 * tag, `psdu_length` and the MIC together, and the receiver that
 * declared the same partition verifies it and delivers the octets with
 * the tag taken off. Both ends hold one literal nonce, so the tag is
 * about the authenticated octets and nothing else.
 */
ZTEST(ral_crypto, test_a_partition_protecting_the_authenticated_region_alone_is_sealed)
{
	static const uint8_t fixed[RSTX_RAL_CRYPTO_NONCE_LEN] = {
		0x3c, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
	};
	struct rstx_ral_packet_buffer *tx_pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	uint8_t plain[CLEAR_LEN];

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, 0, CLEAR_LEN, CLEAR_LEN,
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	zassert_ok(commit_nonce(&rx_ral, fixed));

	tx_pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, tx_pb, 0, CLEAR_LEN, CLEAR_LEN,
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(tx_pb));
	memcpy(plain, psdu_of(tx_pb), sizeof(plain));
	tx_pb->psdu_length = CLEAR_LEN;
	memset(&params, 0, sizeof(params));
	params.packet = tx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, fixed));
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
		      CLEAR_LEN + MIC_LEN,
		      "the authenticated octets went on air with no tag");
	zassert_mem_equal(air, plain, sizeof(plain),
			  "the authenticated octets were not sent in clear");
	zassert_equal(tx_pb->psdu_length, CLEAR_LEN,
		      "the seal moved the PSDU length");

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the receiver verified nothing over a frame that "
		      "carried a tag");
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN,
		      "the delivered PSDU still carries the tag");
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, CLEAR_LEN));
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain));
}

/*
 * A partition protecting its authenticated region alone is a protected
 * one - it carries an integrity code - so a reception into it is
 * checked, and the outcomes are the protected list's.
 *
 * Two arms. An authenticated octet altered in flight fails the tag,
 * there being no encrypted region to alter, and the reception ends
 * ERROR_NOT_AUTHENTICATED; nothing was decrypted, so its authenticated
 * octets are read back as any range is, with no verdict to wait for,
 * and `psdu_length` stays as it was. A frame shorter than the clear
 * regions, the MIC and the FCS together - here one an unsecured
 * partition airs with no tag - ends ERROR_FRAME_REJECTED, without the
 * cipher.
 */
ZTEST(ral_crypto, test_a_partition_protecting_the_authenticated_region_alone_is_checked)
{
	static const uint8_t fixed[RSTX_RAL_CRYPTO_NONCE_LEN] = {
		0x3d, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
	};
	struct rstx_ral_packet_buffer *tx_pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, 0, CLEAR_LEN, CLEAR_LEN,
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	zassert_ok(commit_nonce(&rx_ral, fixed));

	tx_pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, tx_pb, 0, CLEAR_LEN, CLEAR_LEN,
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(tx_pb));
	tx_pb->psdu_length = CLEAR_LEN;
	memset(&params, 0, sizeof(params));
	params.packet = tx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, fixed));
	/* An authenticated octet altered in flight: the tag covers it. */
	rstx_sim_node_tamper_next_rx(&rx_node, 0);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "the altered authenticated octet ended %d",
		      (int)evt->rx_schedule_end.command_status);
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN,
		      "a reception that failed moved the declared length");
	base = rec[1].count;
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, CLEAR_LEN));
	zassert_equal((int)rec[1].events[base].buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "a range of the authenticated region was refused");

	/* Second arm: the same partition and a frame shorter than the
	 * tag, which the transmitter's unsecured partition airs with no
	 * tag of its own. */
	rec_reset();
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, 0, CLEAR_LEN, CLEAR_LEN,
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	zassert_ok(commit_nonce(&rx_ral, fixed));

	tx_pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, tx_pb, MIC_LEN - 1u, 0,
			       MIC_LEN - 1u, RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(tx_pb));
	tx_pb->psdu_length = MIC_LEN - 1u;
	memset(&params, 0, sizeof(params));
	params.packet = tx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame shorter than its clear regions and MIC ended %d",
		      (int)evt->rx_schedule_end.command_status);
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN,
		      "a refused frame moved the declared length");
}

/* A RAL that has a cipher supports every partition - an authenticated
 * region beside a plain one, a clear prefix authenticated whole, the
 * unsecured partition and the wholly encrypted one - with a key
 * installed or none, and a partition it supports is reported SUCCESS
 * with the region sizes as asked. */
ZTEST(ral_crypto, test_a_ral_with_a_cipher_supports_every_partition)
{
	static const struct {
		uint16_t unsecured, authenticated;
	} partitions[] = {
		{ CLEAR_LEN, 4 },
		{ 0, CLEAR_LEN },
		{ 32, 0 },
		{ 0, 0 },
	};

	rec_reset();
	for (int keyed = 0; keyed < 2; keyed++) {
		struct rstx_ral_packet_buffer *pb;

		if (keyed) {
			arm_crypto(&tx_ral);
		}
		pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
		for (size_t k = 0; k < ARRAY_SIZE(partitions); k++) {
			(void)configure_expect(&tx_ral, pb,
				partitions[k].unsecured,
				partitions[k].authenticated, 32,
				RSTX_RAL_SUCCESS);
			zassert_equal(pb->psdu_region_unsecured_size,
				      partitions[k].unsecured);
			zassert_equal(pb->psdu_region_authenticated_size,
				      partitions[k].authenticated);
		}
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
	}
}

/*
 * `BUFFER_REGION_AUTHENTICATED` is the additional authenticated data,
 * covered by the integrity code and left readable. Both ends here hold
 * one literal nonce, so no octet of the frame reaches the nonce and an
 * altered octet can be refused only by what the tag covers: one of the
 * authenticated region altered in flight fails the MIC, while the same
 * octet declared plain passes - the pair is what locates the refusal in
 * the region rather than anywhere else. The unaltered frame verifies and
 * reads back whole, the authenticated octets included.
 */
ZTEST(ral_crypto, test_the_authenticated_region_is_covered_by_the_integrity_code)
{
	static const uint8_t fixed[RSTX_RAL_CRYPTO_NONCE_LEN] = {
		0x5a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
	};
	static const struct {
		uint16_t plain;
		bool tamper;
		enum rstx_ral_status status;
	} arms[] = {
		{ 0, false, RSTX_RAL_SUCCESS },
		{ 0, true, RSTX_RAL_ERROR_NOT_AUTHENTICATED },
		{ CLEAR_LEN, true, RSTX_RAL_SUCCESS },
	};

	for (size_t k = 0; k < ARRAY_SIZE(arms); k++) {
		struct rstx_ral_packet_buffer *rx_pb;
		const struct rstx_ral_event *evt;
		uint8_t sent[CLEAR_LEN + BODY_LEN];

		world_split(arms[k].plain);
		arm_crypto(&tx_ral);
		arm_crypto(&rx_ral);
		fixture_nonce_set(&rx_ral, NULL, NULL);
		fixture_tx_nonce = fixed;
		rx_pb = arm_receive();
		zassert_ok(commit_nonce(&rx_ral, fixed));
		(void)tx_frame(true, NULL);
		fill_frame(sent);
		if (arms[k].tamper) {
			rstx_sim_node_tamper_next_rx(&rx_node, 1);
		}
		rstx_sim_advance(&ether, 100000);

		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt);
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)arms[k].status, "arm %u concluded %d",
			      (unsigned int)k,
			      (int)evt->rx_schedule_end.command_status);
		if (arms[k].status != RSTX_RAL_SUCCESS ||
		    arms[k].tamper) {
			continue;
		}
		zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
			RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, CLEAR_LEN));
		zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
			RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, BODY_LEN));
		zassert_mem_equal(psdu_of(rx_pb), sent, sizeof(sent),
				  "the verified frame does not read back as "
				  "it was sent");
	}
}

/* Which partitions a RAL supports is a matter of whether it has a
 * cipher - one that has none produces no protection - and not of the
 * key: a RAL that has a cipher supports a protected partition before
 * its key is installed as after it, because the scheduling commands
 * check the key. */
ZTEST(ral_crypto, test_configure_regions_realises_protection_before_a_key)
{
	struct rstx_ral_packet_buffer *pb;

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);

	/* And the key arriving changes nothing about it. */
	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
}

/* In an image with a cipher the bufferSpaceMargin the fit reads counts 16
 * octets for the tag behind the PSDU, the largest `micSize`, so a
 * declaration that leaves the port's margin and less than that share is
 * refused ERROR_INVALID_BUFFER_RANGE - the current width's room alone
 * included - and one the share shorter, what a caller sizing by
 * `bufferSpaceMargin` declares, is accepted. */
ZTEST(ral_crypto, test_configure_regions_leaves_room_for_the_tag)
{
	struct rstx_ral_packet_buffer *pb;
	uint16_t capacity;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	capacity = (uint16_t)(sizeof(tx_buf) - tx_node.port.buffer_space_margin);

	/* The port's margin alone leaves no room for the tag, and room for
	 * the width the cipher computes is not the share either. */
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, capacity,
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       (uint16_t)(capacity - MIC_LEN),
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       (uint16_t)(capacity - MARGIN_MIC_SHARE + 1u),
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	/* The share shorter fits exactly. */
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       (uint16_t)(capacity - MARGIN_MIC_SHARE),
			       RSTX_RAL_SUCCESS);
}

/* ---------------------------------------------------------------- */
/* Transmitting                                                       */
/* ---------------------------------------------------------------- */

/* A packet committed with the command says the content was committed
 * immediately, so with its nonce committed with it too intake is the
 * point of commit - the frame is sealed before the radio is armed. That
 * is also where this binding satisfies the Buffer Manager's demand that
 * the data be authenticated or encrypted by the time the commit
 * completes: on a RAL that has a cipher the seal runs at the commit, and
 * the assertions below are what say so. The MIC is not one of the three
 * regions: it goes on air after the PSDU, `psdu_length` does not count
 * it, and the seal writes neither it nor anything else into
 * `buffer_data` - the tailroom behind the PSDU holds what the caller left
 * there. */
ZTEST(ral_crypto, test_transmit_encrypts_at_intake_under_an_implicit_commit)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t tail[MIC_LEN];
	struct rstx_ral_packet_buffer *pb;
	const uint8_t *air = NULL;
	uint16_t air_len;

	arm_crypto(&tx_ral);
	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}
	/* What the octets behind the PSDU hold before the transmission,
	 * set to a pattern no tag computed here is likely to be. */
	memset(tail, 0x5a, sizeof(tail));
	memcpy(tx_buf + 2 + CLEAR_LEN + BODY_LEN, tail, sizeof(tail));

	pb = tx_frame(true, NULL);
	zassert_equal((uint16_t)(pb->psdu - pb->buffer_data), 2, "the suite's PSDU offset moved");
	zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the seal moved the PSDU length");
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the seal wrote the caller's buffer");
	zassert_mem_equal(psdu_of(pb) + CLEAR_LEN + BODY_LEN, tail,
			  sizeof(tail), "the seal wrote the tailroom");

	/* What the seal produced is on air rather than in the buffer,
	 * so that is where the two halves are read: the clear region
	 * as written, and a body that is not the plaintext. */
	rstx_sim_advance(&ether, 100000);
	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN,
		      "the frame on air was not the sealed one");
	zassert_mem_equal(air, plain, CLEAR_LEN,
			  "the clear region was encrypted");
	zassert_true(memcmp(air + CLEAR_LEN, plain + CLEAR_LEN,
			    BODY_LEN) != 0,
		     "the encrypted region went out in plaintext");
}

/*
 * A RAL that has a cipher sets every octet of `buffer_data` to zero
 * before releasing it, whether or not a reception ever reached the
 * buffer.
 *
 * What this drives is a buffer only ever written by its own holder,
 * which no reception touched, released in an image whose cipher is
 * bound: the region comes back zeroed there too. The case the sentence
 * gives as its reason - a buffer holding what a cipher recovered - is
 * driven through the reception path by
 * test_delete_does_not_release_recovered_plaintext.
 *
 * Asserted over the whole region rather than the body alone, because
 * the rule is about `buffer_data` and the clear prefix is as much of
 * the frame as the encrypted part.
 */
ZTEST(ral_crypto, test_delete_overwrites_a_buffer_no_reception_touched)
{
	struct rstx_ral_packet_buffer *pb;
	uint8_t *data;
	uint16_t size;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	zassert_not_null(pb);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, fit_of(pb),
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	pb->psdu_length = CLEAR_LEN + BODY_LEN;

	data = pb->buffer_data;
	size = pb->buffer_size;
	zassert_not_null(data);
	zassert_true(size > 0u, "the buffer has no region to release");

	/* It really is holding frame octets before the release, or the
	 * assertion after it would pass on an already-empty region. */
	zassert_true(data[(uint16_t)(pb->psdu - pb->buffer_data)] != 0u,
		     "the frame was not in the buffer to begin with");

	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));

	for (uint16_t i = 0; i < size; i++) {
		zassert_equal(data[i], 0u,
			      "octet %u survived the release as 0x%02x",
			      i, data[i]);
	}
}

/* On the explicit path, with the nonce committed with the command, each
 * commit is a point of commit for the octets it commits: a partial
 * commit enciphers what it committed where the port transmits from and
 * nothing past it, and the commit that covers the frame content
 * completes the frame and its MIC, which is the same obligation this
 * binding meets at the implicit point. The commit covers the client's
 * PSDU and no more, and the frame that airs carries the MIC after it:
 * the MIC is not a PSDU octet, so no commit has to reach it. */
ZTEST(ral_crypto, test_transmit_encrypts_at_an_explicit_commit)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *pb;
	const uint8_t *air = NULL;
	uint16_t air_len;
	uint16_t end;

	arm_crypto(&tx_ral);
	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);

	/* A partial commit enciphers what it committed and no more. */
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, (uint16_t)(end - 1)));
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "a partial commit wrote the caller's buffer");
	zassert_equal(rstx_sim_node_staged_frame(&tx_node, &air),
		      (uint16_t)(end - 1),
		      "a partial commit did not leave exactly its octets "
		      "where the port transmits from");
	zassert_true(memcmp(air + CLEAR_LEN, plain + CLEAR_LEN,
			    BODY_LEN - 1u) != 0,
		     "a partial commit placed its body octets in clear");

	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the covering commit wrote the caller's buffer");
	zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the covering commit moved the PSDU length");

	/* The covering commit completed what the partial one began, the
	 * rest of the body and the tag, and the frame it produced is on air. */
	rstx_sim_advance(&ether, 100000);
	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN,
		      "the covering commit did not encrypt");
	zassert_true(memcmp(air + CLEAR_LEN, plain + CLEAR_LEN,
			    BODY_LEN) != 0,
		     "the covering commit did not encrypt");
}

/* The seal leaves the commit position where the client's own commit put
 * it, at `C`, the end of the frame content, and the MIC it airs after
 * the frame content is no octet a commit has to reach - it is no
 * frame-content octet - so the transmission airs rather than aborting
 * for it, the commit deadline judged against the frame content the
 * client set rather than against the frame the MIC lengthens on air.
 *
 * The sequence below is the one a seal moving the position refuses:
 * with the position raised over the MIC, the commit at `C` - `t = c`
 * for the client, the commit that has no effect - is
 * ERROR_COMMIT_OUT_OF_ORDER against a position no command of the
 * client's ever set. One past `C` is no position at all: `until` lies
 * outside its valid range. */
ZTEST(ral_crypto, test_the_seal_leaves_the_commit_position_alone)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *end_evt;
	const struct rstx_ral_event *e;
	const uint8_t *air = NULL;
	uint16_t end;
	int base;

	arm_crypto(&tx_ral);
	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	zassert_equal(pb->psdu_length, end,
		      "the fixture's frame content is not its whole PSDU");

	/* The covering commit is the point of commit, so it seals. */
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));

	/* The client's own end is still where the position stands, so a
	 * commit to it is the one with no effect and not an ordering
	 * error. */
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end),
		   "the seal moved the position past the client's commit");
	base = rec[0].count;
	zassert_equal(rstx_ral_tx_data_commit(&tx_ral,
					      RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					      (uint16_t)(end + 1u)),
		      -(int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
		      "a commit past the frame content was not out of range");
	e = &rec[0].events[base];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_DATA_COMMIT_END);

	/* And what the deadline demands is the PSDU the client wrote, so
	 * the transmission runs instead of aborting as late, and what
	 * goes out is the sealed frame with its MIC after the PSDU. */
	rstx_sim_advance(&ether, 100000);
	end_evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(end_evt, "the transmission never concluded");
	zassert_equal((int)end_evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the transmission was aborted as late");
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
		      CLEAR_LEN + BODY_LEN + MIC_LEN,
		      "the covering commit did not seal");
}

/*
 * Two sizes fix the region boundaries and `psdu_length - F` fixes the
 * end of the third region, so the three regions cover the frame content
 * the field states whatever length the client writes into it after
 * declaring them.
 *
 * Here a frame four octets LONGER than the partition it was declared
 * against: the third region ends at the frame's end, before the
 * transmission and inside it, so the region-relative range a client may
 * state reaches the frame's last octet and no further, and a commit to
 * the third region at its size - the frame's - commits every
 * frame-content octet, which seals and airs the frame. A RAL keeping
 * the declared size would refuse the empty range at the frame's end and
 * leave the commit four octets short.
 *
 * `Mark_Touched` is the command driven because it is region-relative
 * and reports a write: what a client states it wrote is not what a
 * reception delivered. Inside the window the transmission owns the
 * committed frame, and a range over it is refused for that before
 * anything else would answer, so the boundary is read with the two
 * probes ownership does not reach: the empty range at the region's end,
 * which holds no octet and is served, and a range one octet past it,
 * which the range condition refuses ahead of the ownership one.
 *
 * And a field written shorter than the regions the two sizes fix: the
 * regions still cover no more than the frame content, so the first
 * region ends where the frame content does.
 */
ZTEST(ral_crypto, test_the_third_region_ends_where_the_transmitted_length_does)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const uint16_t frame = CLEAR_LEN + BODY_LEN;
	const uint16_t declared = frame - 4u;
	const uint16_t third = frame - CLEAR_LEN;
	const uint8_t *air = NULL;
	int base;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	zassert_not_null(pb);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, declared,
			       RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_encrypted_size, declared - CLEAR_LEN,
		      "the declaration did not size the third region");

	/* Shorter than the clear region: the first region ends with the
	 * frame content. */
	pb->psdu_length = CLEAR_LEN - 2u;
	base = rec[0].count;
	zassert_ok(rstx_ral_buffer_mark_touched(
			   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
			   CLEAR_LEN - 2u));
	(void)rstx_ral_buffer_mark_touched(
		&tx_ral, pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
		CLEAR_LEN - 1u);
	zassert_equal((int)rec[0].events[base + 1]
			      .buffer_mark_touched_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
		      "the first region reached past the frame content");

	fill_frame(psdu_of(pb));
	pb->psdu_length = frame;

	for (int inside = 0; inside < 2; inside++) {
		if (inside) {
			/* Transmit under an explicit commit, the third
			 * region committed at its size, so that commit is
			 * the point of commit and the seal runs there, and
			 * read again inside the window. */
			zassert_ok(nonce_from_clear(NULL, psdu_of(pb),
						    CLEAR_LEN, nonce));
			memset(&params, 0, sizeof(params));
			params.packet = pb;
			params.tx_at = tx_target();
			params.packet_implicit_commit = false;
			zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
			zassert_ok(rstx_ral_tx_data_commit(
				&tx_ral, RSTX_RAL_BUFFER_REGION_ENCRYPTED,
				third));
		}
		/* The third region ends where the frame does. */
		base = rec[0].count;
		zassert_ok(rstx_ral_buffer_mark_touched(
				   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED,
				   third, third));
		zassert_equal((int)rec[0].events[base]
				      .buffer_mark_touched_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "%s: the frame's own width was refused",
			      inside ? "inside" : "before");
		base = rec[0].count;
		(void)rstx_ral_buffer_mark_touched(
			&tx_ral, pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			(uint16_t)(third + 1u));
		zassert_equal((int)rec[0].events[base]
				      .buffer_mark_touched_end.command_status,
			      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
			      "%s: a range past the frame was accepted",
			      inside ? "inside" : "before");
	}

	/* And the frame that went out is the one the field states, sealed
	 * by the region-relative commit of its third region. */
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
		      frame + MIC_LEN,
		      "the frame on air is not the PSDU the client set");
}

/*
 * On a partition with all three regions non-empty - three octets
 * unsecured, five authenticated, twelve encrypted - a region-relative
 * `until` is translated through the partition: the target position is
 * `until` plus the sizes of the regions ahead of the named one. A target
 * inside a region commits every octet of the regions ahead of it, so the
 * regions are committed in their order and a target in an earlier region
 * is then out of order; and the third region committed at its size
 * commits every frame-content octet, which seals the frame, and the
 * receiver verifies it. Each translation is read back through the commit
 * with no effect, at the absolute offset it should have produced, and
 * the octets it committed through the ownership a range command asks
 * about, which the Buffer Manager translates through the same regions:
 * authenticated offset 0 is committed and offset 1 is not.
 */
ZTEST(ral_crypto, test_a_commit_to_a_region_is_translated_through_the_partition)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;

	world_split(3);
	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	(void)arm_receive();
	pb = tx_frame(false, NULL);

	/* Authenticated offset 1 is absolute 4. */
	zassert_ok(rstx_ral_tx_data_commit(
		&tx_ral, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 1));
	zassert_ok(rstx_ral_tx_data_commit(
			   &tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4),
		   "authenticated offset 1 is not absolute 4");
	zassert_equal(rstx_ral_buffer_ensure_available(
			      &tx_ral, pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
			      0, 1),
		      -(int)RSTX_RAL_ERROR_DATA_NOT_READY,
		      "the committed authenticated octet was the caller's");
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
			   1, 2),
		   "an uncommitted authenticated octet was the RAL's");
	/* Every unsecured octet is committed with it. */
	zassert_equal(rstx_ral_tx_data_commit(
			      &tx_ral, RSTX_RAL_BUFFER_REGION_UNSECURED, 3),
		      -(int)RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER,
		      "the unsecured region was not committed ahead of the "
		      "authenticated one");

	/* Encrypted offset 2 is absolute 3 + 5 + 2. */
	zassert_ok(rstx_ral_tx_data_commit(
		&tx_ral, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 2));
	zassert_ok(rstx_ral_tx_data_commit(
			   &tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 10),
		   "encrypted offset 2 is not absolute 10");
	zassert_is_null(last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END),
			"a partial commit ended the transmission");

	/* The third region at its size: every frame-content octet. */
	zassert_ok(rstx_ral_tx_data_commit(
		&tx_ral, RSTX_RAL_BUFFER_REGION_ENCRYPTED, BODY_LEN));
	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the transmission ended %d",
		      (int)evt->tx_schedule_end.command_status);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing was received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame did not arrive sealed and whole");
}

/*
 * The data commit takes its numbered conditions in the order the list
 * numbers them, the first that applies deciding. With every
 * frame-content octet committed with the command, a commit to unsecured
 * offset 4 - one past that region's three octets - is both outside its
 * valid range (the second condition) and a target below the commit
 * position (the third): it ends ERROR_INVALID_BUFFER_RANGE, and it moves
 * nothing - the commit at the frame content's end is still the one with
 * no effect.
 */
ZTEST(ral_crypto, test_the_commit_conditions_are_taken_in_their_numbered_order)
{
	world_split(3);
	arm_crypto(&tx_ral);
	(void)tx_frame(true, NULL);

	zassert_equal(rstx_ral_tx_data_commit(
			      &tx_ral, RSTX_RAL_BUFFER_REGION_UNSECURED, 4),
		      -(int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
		      "an until past its region below the commit position "
		      "was answered for the order");
	zassert_equal(rstx_ral_tx_data_commit(
			      &tx_ral, RSTX_RAL_BUFFER_REGION_UNSECURED, 3),
		      -(int)RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER,
		      "the control: a target below the position in range");
	zassert_ok(rstx_ral_tx_data_commit(
			   &tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
			   (uint16_t)(CLEAR_LEN + BODY_LEN)),
		   "a refused commit moved the commit position");
	zassert_ok(rstx_ral_cancel(&tx_ral));
}

/* Read back, from inside an event, the range [0, inside_until) of
 * `inside_pb` through both range commands - the read and the report of
 * a write - so the answer is the ownership question and nothing else. */
static struct rstx_ral_packet_buffer *inside_pb;

static int inside_read_back(struct rstx_ral *r)
{
	int ret = rstx_ral_buffer_ensure_available(
		r, inside_pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, inside_until);

	if (ret == 0) {
		ret = rstx_ral_buffer_mark_touched(
			r, inside_pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0,
			inside_until);
	}
	return ret;
}

/*
 * A protected transmission hands all of `buffer_data` back to the caller
 * before its end event too, whatever status that event reports: a
 * transmission given no nonce ends ERROR_NONCE_REQUIRED at its
 * acceptance, one whose cipher could not run ends
 * ERROR_ENCRYPTION_FAILED after the commit that ran it, and one whose
 * nonce was never committed ends ERROR_NONCE_LATE at its deadline. From
 * inside each end event the frame the transmission had committed is read
 * back, and a write over it reported, with SUCCESS.
 */
ZTEST(ral_crypto, test_a_protected_transmission_returns_its_buffer_first)
{
	static const char *const how[] = {
		"ERROR_NONCE_REQUIRED",
		"ERROR_ENCRYPTION_FAILED",
		"ERROR_NONCE_LATE",
	};
	static const enum rstx_ral_status want[] = {
		RSTX_RAL_ERROR_NONCE_REQUIRED,
		RSTX_RAL_ERROR_ENCRYPTION_FAILED,
		RSTX_RAL_ERROR_NONCE_LATE,
	};
	const uint16_t end = CLEAR_LEN + BODY_LEN;

	arm_crypto(&tx_ral);
	for (int k = 0; k < 3; k++) {
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_tx_params params;
		const struct rstx_ral_event *evt;
		uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

		rec_reset();
		pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
		zassert_not_null(pb);
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, end,
				       RSTX_RAL_SUCCESS);
		fill_frame(psdu_of(pb));
		zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN,
					    nonce));
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = k != 1;
		params.nonce = (k == 0) ? NULL : nonce;
		params.nonce_implicit_commit = k != 2;

		inside_pb = pb;
		inside_until = end;
		inside_on = RSTX_RAL_EVT_TX_SCHEDULE_END;
		inside_do = inside_read_back;
		inside_status = 0x5a5a;
		inside_armed = true;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
		if (k == 1) {
			/* The engine refuses from the covering commit on: the
			 * intake's run, which held the nonce and no octet, has
			 * passed. */
			rstx_sim_node_set_crypto_faults(
				&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);
			zassert_ok(rstx_ral_tx_data_commit(
				&tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
			rstx_sim_node_set_crypto_faults(&tx_node, 0);
		} else if (k == 2) {
			rstx_sim_advance(&ether, 100000);
		}
		zassert_false(inside_armed, "%s: no end event", how[k]);
		zassert_equal(inside_status, 0,
			      "%s: the buffer was still the RAL's inside the "
			      "end event (%d)", how[k], inside_status);
		evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
		zassert_not_null(evt);
		zassert_equal((int)evt->tx_schedule_end.command_status,
			      (int)want[k], "%s: the transmission ended %d",
			      how[k], (int)evt->tx_schedule_end.command_status);
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
	}
}

/* A covering commit whose cipher refuses reports its own SUCCESS,
 * which is the whole of its range, and the transmission ends right
 * after it with the cipher's failure: ERROR_ENCRYPTION_FAILED on the
 * transmission's end event, before the command returns. No later
 * commit reaches it, the buffer still holds what the client wrote,
 * and no octet of the PSDU reaches the air.
 *
 * A second node listens across the same instant, so what is asserted is
 * what reached the ether and not only what the transmitter said about
 * itself. */
ZTEST(ral_crypto, test_a_commit_whose_cipher_refuses_ends_the_transmission)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	uint16_t end;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0,
			       fit_of(rx_pb),
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));

	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	memcpy(plain, psdu_of(pb), sizeof(plain));
	/* The comparisons below are against real octets, or an empty
	 * receive buffer would satisfy them on its own. */
	zassert_true(plain[0] != 0u, "the frame was never written");

	/* The engine refuses from here on as a runtime error rather than
	 * as a bad tag. */
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);

	commit_ends_encryption_failed(&tx_ral, end);

	/* Nothing was sealed, so the buffer still holds what the client
	 * wrote - which is exactly why it must not be transmitted. */
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "a refused commit encrypted the buffer anyway");

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	for (int i = base; i < rec[0].count; i++) {
		zassert_true(rec[0].events[i].id != RSTX_RAL_EVT_TX_SCHEDULE_END,
			     "the transmission ended a second time");
	}

	/* And nothing of it reached the other end, which is the half the
	 * transmitter cannot answer for. */
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the reception never concluded");
	zassert_true(evt->rx_schedule_end.command_status != RSTX_RAL_SUCCESS,
		     "a frame arrived from a transmission that ended");
	zassert_true(memcmp(rx_pb->psdu, plain,
			    sizeof(plain)) != 0,
		     "the client's plaintext reached the other end");
}

/* The transmission a failed seal ends is still the client's to cancel
 * from inside the commit's end event, which is the one instant it can
 * act before the end follows. The cancel closes it CANCELLED and nothing
 * closes it again: the lifecycle has the one closing event every
 * accepted command has. */
ZTEST(ral_crypto, test_a_cancel_inside_the_failing_commit_closes_it_once)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *e;
	uint16_t end;
	int base;

	arm_crypto(&tx_ral);
	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);

	inside_on = RSTX_RAL_EVT_TX_DATA_COMMIT_END;
	inside_do = inside_cancel;
	inside_armed = true;
	base = rec[0].count;
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
	zassert_false(inside_armed, "the commit's end event never came");
	zassert_ok(inside_status, "the cancel found no active command");
	zassert_equal(rec[0].count, base + 3,
		      "the commit emitted %d events, not its end, the "
		      "cancelled transmission's and the cancel's",
		      rec[0].count - base);
	e = &rec[0].events[base];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_DATA_COMMIT_END);
	zassert_equal((int)e->tx_data_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	e = &rec[0].events[base + 1];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_CANCELLED);
	e = &rec[0].events[base + 2];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_CANCEL_END);

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "the cancelled transmission emitted more events");
}

/* The covering commit marks the octets it names before it reports,
 * whatever its seal decides - its end event says the octets are
 * committed, and a commit issued from inside that event is judged
 * against them: one below them is out of order. The transmission then
 * ends with the cipher's failure. */
ZTEST(ral_crypto, test_the_failing_commit_marks_its_octets_before_it_reports)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *e;
	uint16_t end;
	int base;

	arm_crypto(&tx_ral);
	pb = tx_frame(false, NULL);
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);

	inside_on = RSTX_RAL_EVT_TX_DATA_COMMIT_END;
	inside_do = inside_commit;
	inside_until = (uint16_t)(CLEAR_LEN);
	inside_armed = true;
	base = rec[0].count;
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end));
	zassert_equal(inside_status, -(int)RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER,
		      "a commit below the covering one was judged against an "
		      "unmarked boundary (%d)", inside_status);
	zassert_equal(rec[0].count, base + 3);
	e = &rec[0].events[base + 2];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_ENCRYPTION_FAILED);
}

/* A protected explicit transmission airs the frame its cipher produced,
 * each octet judged at its own deadline against what the port holds
 * final - on this oracle every octet's deadline is the PTA, where its
 * ether composes the frame. One whose PSDU is committed only in part by
 * then ends ERROR_TX_DATA_LATE, and nothing of it reaches the air -
 * neither the octets committed nor a frame the cipher did not
 * complete. */
ZTEST(ral_crypto, test_a_protected_psdu_short_of_its_commit_is_late)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	const uint8_t *air;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	(void)arm_receive();
	pb = tx_frame(false, NULL);
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
		(uint16_t)(CLEAR_LEN + BODY_LEN - 1)));
	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_TX_DATA_LATE,
		      "a PSDU one octet short of its commit ended %d",
		      (int)evt->tx_schedule_end.command_status);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
		      "a transmission short of its commit went on air");
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the reception never concluded");
	zassert_true(evt->rx_schedule_end.command_status != RSTX_RAL_SUCCESS,
		     "a frame arrived from a transmission that was late");
}

/* The cancel barrier covers the other thing a radio can report from
 * inside a decided abort, which is that it had already begun, and the
 * abort a cipher's refusal decides is one: the radio is disarmed before
 * the commit's end event is emitted, and a ramp-up the port reports from
 * inside that abort is dropped rather than moving the transmission to
 * RUNNING. A client reading the state from inside the commit's end event
 * finds it PENDING, and the transmission ends ERROR_ENCRYPTION_FAILED
 * right after that event and nothing closes it again. */
ZTEST(ral_crypto, test_a_rampup_racing_a_refused_cipher_is_dropped)
{
	const struct rstx_ral_event *e;
	int base;

	arm_crypto(&tx_ral);
	(void)tx_frame(false, NULL);
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);
	rstx_sim_node_start_next_abort(&tx_node);
	inside_on = RSTX_RAL_EVT_TX_DATA_COMMIT_END;
	inside_do = inside_state;
	inside_armed = true;
	base = rec[0].count;
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN + BODY_LEN)));
	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	zassert_false(tx_node.start_next_abort,
		      "the abort reported no ramp-up: this test would pass "
		      "without exercising the barrier at all");
	zassert_false(inside_armed, "the commit's end event never came");
	zassert_equal(rec[0].count, base + 3,
		      "the commit emitted %d events, not its end, the state "
		      "read inside it and the transmission's end",
		      rec[0].count - base);
	e = &rec[0].events[base + 1];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_STATE_GET_END);
	zassert_equal((int)e->state_get_end.ral_state,
		      (int)RSTX_RAL_STATE_PENDING,
		      "a ramp-up reported from inside the decided abort moved "
		      "the transmission to %d", (int)e->state_get_end.ral_state);
	e = &rec[0].events[base + 2];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_ENCRYPTION_FAILED);
	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "the refused transmission closed a second time");
}

/* The protected transmission a late commit ends is closed before it is
 * reported, like every other terminal event, so a client answering
 * ERROR_TX_DATA_LATE by scheduling the transmission again from inside
 * that event is accepted. The client is the only observer: the state
 * read after the callback has unwound is the same either way. */
ZTEST(ral_crypto, test_a_schedule_from_a_protected_late_end_is_accepted)
{
	struct rstx_ral_packet_buffer *pb;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const struct rstx_ral_event *e;

	arm_crypto(&tx_ral);
	pb = tx_frame(false, nonce);
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
		(uint16_t)(CLEAR_LEN)));
	/* The one the callback schedules is committed in full at its
	 * acceptance with its nonce committed with it, so it seals there:
	 * the ending transmission has released its own nonce by then. */
	memset(&inside_params, 0, sizeof(inside_params));
	inside_params.packet = pb;
	inside_params.tx_at = tx_target() + 100000;
	inside_params.packet_implicit_commit = true;
	inside_params.nonce = nonce;
	inside_params.nonce_implicit_commit = true;
	inside_on = RSTX_RAL_EVT_TX_SCHEDULE_END;
	inside_do = inside_schedule;
	inside_armed = true;
	rstx_sim_advance(&ether, 100000);
	zassert_false(inside_armed, "the transmission never ended");
	zassert_ok(inside_status,
		   "the schedule from inside ERROR_TX_DATA_LATE was refused: "
		   "the transmission it ends was still open at its own end");
	rstx_sim_advance(&ether, 200000);
	e = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(e);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the transmission scheduled from the late end did not air");
}

/* A transmission closing with the refusal of a seal that could not run
 * at its acceptance is sealed by no commit. The PSDU of no octets an
 * explicit transmission names is committed in full at acceptance, so its
 * seal runs there, and the engine refuses it. A covering commit issued
 * from inside the ACCEPTED status marks its octets and reports SUCCESS,
 * and the transmission then closes with the seal's refusal. Whether a
 * second seal ran is read off the cipher itself: the suite's own backend
 * sits in front of the platform's and counts what reached it, one run at
 * the acceptance and none from the commit. */
ZTEST(ral_crypto, test_a_commit_inside_a_refused_acceptance_seals_nothing)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0 };
	const struct rstx_ral_event *e;
	int base;

	spy_install(&tx_node);
	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, 0, 0, BODY_LEN,
			       RSTX_RAL_SUCCESS);
	pb->psdu_length = 0;
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = false;
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);

	inside_on = RSTX_RAL_EVT_COMMAND_STATUS;
	inside_do = inside_commit;
	inside_until = 0U;
	inside_armed = true;
	base = rec[0].count;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	zassert_false(inside_armed, "the schedule reported no status");
	zassert_ok(inside_status, "the commit inside ACCEPTED was refused");
	zassert_equal(spy_seals, 1,
		      "the cipher ran %d times, not once at the acceptance",
		      spy_seals);
	zassert_equal(rec[0].count, base + 3,
		      "the schedule emitted %d events, not its status, the "
		      "commit's end and its own end", rec[0].count - base);
	e = &rec[0].events[base];
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	e = &rec[0].events[base + 1];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_DATA_COMMIT_END);
	zassert_equal((int)e->tx_data_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	e = &rec[0].events[base + 2];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_ENCRYPTION_FAILED,
		      "the transmission closed with %d rather than the "
		      "seal's refusal",
		      (int)e->tx_schedule_end.command_status);
}

/* A transmission whose seal could not run at its acceptance is accepted,
 * has what its intake armed aborted, and ends with the seal's refusal
 * unless its client cancels it from inside that ACCEPTED status: the
 * cancel closes it CANCELLED with nothing left to abort, and the refusal
 * is not reported behind it - an accepted command has one closing
 * event. */
ZTEST(ral_crypto, test_a_cancel_inside_a_refused_acceptance_closes_it_once)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0 };
	const struct rstx_ral_event *e;
	const uint8_t *air = NULL;
	int base;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       CLEAR_LEN + BODY_LEN, RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	rstx_sim_node_set_crypto_faults(&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);

	inside_on = RSTX_RAL_EVT_COMMAND_STATUS;
	inside_do = inside_cancel;
	inside_armed = true;
	base = rec[0].count;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	zassert_false(inside_armed, "the schedule reported no status");
	zassert_ok(inside_status, "the cancel inside ACCEPTED was refused");
	zassert_equal(rec[0].count, base + 3,
		      "the schedule emitted %d events, not its status, its "
		      "cancelled end and the cancel's end",
		      rec[0].count - base);
	e = &rec[0].events[base];
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	e = &rec[0].events[base + 1];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)e->tx_schedule_end.command_status,
		      (int)RSTX_RAL_CANCELLED);
	e = &rec[0].events[base + 2];
	zassert_equal((int)e->id, (int)RSTX_RAL_EVT_CANCEL_END);
	zassert_equal((int)e->cancel_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "the cancelled transmission closed again");
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
		      "a transmission whose seal could not run went on air");
}

/* The cipher's other way to fail - a PSDU length the declared partition
 * does not describe - ends the transmission with the same status, and it
 * does so at the first command that runs the cipher, which is the
 * intake: every protected transmission's intake runs it over what came
 * with the command, and a frame the partition does not describe is one
 * it cannot be run over at all. The transmission is accepted and ends
 * ERROR_ENCRYPTION_FAILED before the schedule returns, on either form of
 * its nonce, and a commit issued afterwards finds nothing to commit to.
 *
 * The length in question is the one the schedule was ACCEPTED under. The
 * intake's rejection rules measure a PSDU against the PHY and the buffer
 * and not against the partition's own prefix, and the Executor has the
 * client leave the field alone while the command is live, so a frame
 * shorter than the region the partition declares is admitted at the
 * schedule and met by the cipher's refusal inside it. The frame is
 * therefore shortened before the schedule and not after it. */
ZTEST(ral_crypto, test_a_psdu_shorter_than_its_partition_ends_the_transmission)
{
	struct rstx_ral_packet_buffer *pb;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	zassert_not_null(pb);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	pb->psdu_length = CLEAR_LEN - 1;

	for (int implicit = 0; implicit < 2; implicit++) {
		uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
		struct rstx_ral_tx_params params;
		int base = rec[0].count;

		zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN,
					    nonce));
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = false;
		params.nonce = nonce;
		params.nonce_implicit_commit = implicit != 0;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params),
			   "the intake rejected the PSDU against the partition, "
			   "which no rejection rule measures");
		expect_closed_at_once(0, base, RSTX_RAL_EVT_TX_SCHEDULE_END,
				      RSTX_RAL_ERROR_ENCRYPTION_FAILED);
		zassert_equal(rstx_ral_tx_data_commit(
				      &tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				      (uint16_t)(CLEAR_LEN - 1)),
			      -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
			      "a commit found the refused transmission open");
	}
}

/*
 * What `buffer_data` holds across one protected transmission, read at
 * the two instants a client has - inside the window the commit opens,
 * and after the terminal event - and that nothing moves across it, the
 * length included.
 *
 * The first read is the decisive one. A seal that enciphered where the
 * client wrote would be caught by it: what the window holds is the
 * caller's own octets, all of them, for the whole of it.
 *
 * `tx_frame` returns with the transmission scheduled and not yet
 * concluded, so the read below is inside the window rather than after
 * it - which the record beside it proves: the command was accepted and
 * its terminal event has not been delivered.
 */
ZTEST(ral_crypto, test_transmit_leaves_the_plaintext_behind_it)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *pb;
	bool accepted = false;

	arm_crypto(&tx_ral);
	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	pb = tx_frame(true, NULL);
	for (int i = 0; i < rec[0].count; i++) {
		accepted |= rec[0].events[i].id == RSTX_RAL_EVT_COMMAND_STATUS &&
			    rec[0].events[i].command_status.command_id ==
				    RSTX_RAL_CMD_TX_SCHEDULE &&
			    rec[0].events[i].command_status.command_status ==
				    RSTX_RAL_ACCEPTED;
	}
	zassert_true(accepted && last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END) ==
				       NULL,
		     "the read below is not inside the live window");
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the octets the caller wrote did not survive the "
			  "commit");
	zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the commit moved the PSDU length");

	rstx_sim_advance(&ether, 100000);
	zassert_not_null(last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END));
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the octets the caller wrote did not survive the "
			  "lifecycle");
	zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the lifecycle moved the PSDU length");
}

/*
 * A port's `tx_arm` with a probe in front of it, which records the
 * `psdu_length` the RAL hands the port. `port->ops` is a plug the
 * platform fills and `rstx_ral_init` keeps no copy of, so a suite may
 * put its own table there - the licence the cipher spy above uses, and
 * no seam in anything shipped. The arm is the one instant a client
 * cannot read the field from, since it sits inside the intake, and it
 * is the instant a port with hardware-timed ramp-up derives the PHY
 * header at.
 */
static const struct rstx_ral_port_ops *arm_real_ops;
static struct rstx_ral_port_ops arm_spy_ops;
static uint16_t arm_psdu_len;
static int arm_calls;

static int arm_spy_tx_arm(const struct rstx_ral_port *port,
			  const struct rstx_ral_packet_buffer *packet,
			  rstx_ral_instant_t tx_at)
{
	arm_psdu_len = packet->psdu_length;
	arm_calls++;
	return arm_real_ops->tx_arm(port, packet, tx_at);
}

/* Put the probe in front of a node's own port operations. The node's
 * next rstx_sim_node_init puts its own table back. */
static void arm_spy_install(struct rstx_sim_node *node)
{
	arm_real_ops = node->port.ops;
	arm_spy_ops = *arm_real_ops;
	arm_spy_ops.tx_arm = arm_spy_tx_arm;
	node->port.ops = &arm_spy_ops;
	arm_psdu_len = 0;
	arm_calls = 0;
}

/*
 * The PSDU length a secured transmission carries is the one the client set
 * before issuing the command, at every instant of the lifecycle and on BOTH
 * commit forms, and the MIC goes on air after that PSDU without being counted
 * in it.
 *
 * The two commit forms put the point of commit at different instants -
 * the schedule intake under an implicit commit, the covering
 * `RAL_Tx_Data_Commit_Command` under an explicit one - and the arm sits
 * between them. Neither moves the field. It is read at every instant a
 * client has - just before issuing, from inside the synchronous ACCEPTED
 * callback, from the client's own stack between commands, from inside
 * every end event the lifecycle delivers and from inside the terminal
 * callback - and at the one it has not, the port's arm, through the
 * probe above.
 *
 * What went out is read from the other end, because the field alone
 * cannot say it. A second node on the same ether receives the frame,
 * authenticates it and reports the plaintext length, and both nodes
 * conclude at the instant a frame of the PSDU and its MIC ends. That
 * instant is what a port that left the MIC out of the PHY header it
 * derives at the arm would get wrong: the oracle latches the aired
 * length when it arms, as a port with hardware-timed ramp-up must, so
 * such a transmitter concludes early over a frame its receiver cannot
 * verify.
 */
ZTEST(ral_crypto, test_the_psdu_length_is_the_clients_on_both_commit_forms)
{
	const uint16_t plain_len = CLEAR_LEN + BODY_LEN;
	const uint16_t air_len = plain_len + MIC_LEN;
	uint8_t plain[CLEAR_LEN + BODY_LEN];

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);
	arm_spy_install(&tx_node);

	for (int form = 0; form < 2; form++) {
		const bool implicit = (form == 0);
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_packet_buffer *rx_pb;
		const struct rstx_ral_event *rx_evt;
		const uint8_t *air = NULL;
		uint64_t pta;
		uint64_t frame_end;
		int accepted = -1;
		int terminal = -1;
		int rx_terminal = -1;

		pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
		zassert_not_null(pb);
		rx_pb = arm_receive();
		pta = tx_target();

		/* Reset after the two buffers exist and arm the watch
		 * before the schedule, so the record holds this frame's
		 * events and the column beside them is this buffer's own
		 * field. */
		rec_reset();
		watched_pb = pb;
		arm_calls = 0;
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
				       fit_of(pb),
				       RSTX_RAL_SUCCESS);
		memcpy(psdu_of(pb), plain, sizeof(plain));
		pb->psdu_length = plain_len;

		{
			uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
			struct rstx_ral_tx_params params;

			zassert_ok(nonce_from_clear(NULL, psdu_of(pb),
						    CLEAR_LEN, nonce));
			memset(&params, 0, sizeof(params));
			params.packet = pb;
			params.tx_at = (rstx_ral_instant_t)pta;
			params.packet_implicit_commit = implicit;
			/* At issue: the final length, set by the client. */
			zassert_equal(pb->psdu_length, plain_len);
			zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
				   "form %d: the schedule was refused", form);
		}

		/* At the arm, where the port derives the PHY header. */
		zassert_equal(arm_calls, 1, "form %d: the port was armed %d "
			      "times", form, arm_calls);
		zassert_equal(arm_psdu_len, plain_len,
			      "form %d: the port was armed under %u and not "
			      "the client's %u", form, arm_psdu_len, plain_len);

		/* From the client's own stack, with the command PENDING
		 * and before any commit it still owes. */
		zassert_equal(pb->psdu_length, plain_len,
			      "form %d: an accepted command reported %u and "
			      "not the client's %u", form, pb->psdu_length,
			      plain_len);

		if (!implicit) {
			zassert_ok(rstx_ral_tx_data_commit(
					   &tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(plain_len)),
				   "the covering commit was refused");
			zassert_equal(pb->psdu_length, plain_len,
				      "the point of commit moved the length");
		}

		rstx_sim_advance(&ether, 100000);

		for (int i = 0; i < rec[0].count; i++) {
			const struct rstx_ral_event *evt = &rec[0].events[i];

			if (evt->id == RSTX_RAL_EVT_COMMAND_STATUS &&
			    evt->command_status.command_id ==
				    RSTX_RAL_CMD_TX_SCHEDULE &&
			    evt->command_status.command_status ==
				    RSTX_RAL_ACCEPTED) {
				accepted = i;
			}
			if (evt->id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
				terminal = i;
			}
		}
		for (int i = 0; i < rec[1].count; i++) {
			if (rec[1].events[i].id ==
			    RSTX_RAL_EVT_RX_SCHEDULE_END) {
				rx_terminal = i;
			}
		}
		zassert_true(accepted >= 0,
			     "form %d: no ACCEPTED for the transmission",
			     form);
		zassert_true(terminal > accepted,
			     "form %d: no terminal event after it", form);
		zassert_true(rx_terminal >= 0,
			     "form %d: the receiver never concluded", form);

		/* Every instant the lifecycle delivers, from the one that
		 * accepts it to the terminal event. */
		for (int i = accepted; i <= terminal; i++) {
			zassert_equal(rec[0].psdu_len_at[i], plain_len,
				      "form %d: event %d read %u and not the "
				      "client's %u", form, i,
				      rec[0].psdu_len_at[i], plain_len);
		}
		zassert_equal(pb->psdu_length, plain_len,
			      "form %d: the length moved after the terminal "
			      "event", form);
		zassert_equal((int)rec[0].events[terminal]
				      .tx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "form %d: the frame did not go out", form);

		/* What the ether carried: the PSDU, then the MIC. */
		zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
			      air_len, "form %d: the frame on air is not the "
			      "PSDU and its MIC", form);
		frame_end = pta + (uint64_t)(air_len + ether.cfg.crc_octets) *
				  ether.cfg.ticks_per_octet;
		zassert_equal(rec[0].at[terminal], frame_end,
			      "form %d: the transmitter concluded at %llu and "
			      "a frame of %u octets ends at %llu", form,
			      (unsigned long long)rec[0].at[terminal],
			      air_len, (unsigned long long)frame_end);
		zassert_equal(rec[1].at[rx_terminal], frame_end,
			      "form %d: the receiver concluded at %llu and "
			      "the frame ends at %llu", form,
			      (unsigned long long)rec[1].at[rx_terminal],
			      (unsigned long long)frame_end);

		rx_evt = &rec[1].events[rx_terminal];
		zassert_equal((int)rx_evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "form %d: the frame on air carried no MIC its "
			      "PHY header counted", form);
		zassert_equal(rx_pb->psdu_length, plain_len,
			      "form %d: the receiver concluded a PSDU of %u "
			      "octets", form, rx_pb->psdu_length);
		zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
				  "the frame did not arrive as it was written");

		/* Both buffers go back to the pool, so the next form
		 * starts from a buffer nothing here has used. */
		watched_pb = NULL;
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}

/* The same rule on the cancellation path, which closes the
 * lifecycle without the radio ever finishing. What is read is the
 * caller's own octets and its own length: a close is a length and
 * nothing else, so a cancellation owes exactly what a completion
 * does. */
ZTEST(ral_crypto, test_a_cancelled_transmission_leaves_the_plaintext_behind_it)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *pb;

	arm_crypto(&tx_ral);
	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	pb = tx_frame(true, NULL);
	zassert_ok(rstx_ral_cancel(&tx_ral));
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "a cancelled transmission wrote the caller's "
			  "octets");
	zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN);
}

/*
 * An engine that refused a seal ends the transmission it refused and
 * latches nothing: the next transmission from the same buffer, under
 * the same nonce, seals and airs, and the MIC its seal places after
 * the PSDU reaches the air with the frame although no commit of the
 * client's reaches it, since the listener authenticates it.
 *
 * The seal reads the caller's plaintext every time and writes where the
 * port transmits from, so the refused seal left the buffer as the
 * client wrote it and the next one has the same input the first had -
 * which is why this is asserted on air rather than in the buffer alone:
 * a listener authenticates the frame the second seal produced.
 */
ZTEST(ral_crypto, test_a_transmission_after_an_engine_refusal_seals_and_airs)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	uint16_t end;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);

	rx_pb = arm_receive();
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	pb->psdu_length = CLEAR_LEN + BODY_LEN;
	end = (uint16_t)(CLEAR_LEN + BODY_LEN);
	zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = false;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));

	rstx_sim_node_set_crypto_faults(&tx_node,
					RSTX_SIM_CRYPTO_FAIL_CIPHER);
	commit_ends_encryption_failed(&tx_ral, end);
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the refused seal wrote the caller's octets");

	rstx_sim_node_set_crypto_faults(&tx_node, 0);
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, end),
		   "a covering commit after an engine refusal was refused");

	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the second transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the refusal latched onto the next transmission");
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the listener heard nothing");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame the second seal produced did not verify");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the frame on air was not the one the caller wrote");
}

/* One buffer transmitted twice puts the same octets on air both times,
 * which is what concurrent relays of a flood depend on: the buffer is
 * back as its caller wrote it at the first end event, and the seal
 * writes none of its fields, so the second seal reads the same input as
 * the first; a buffer left encrypted would be encrypted again and the
 * second frame would differ, and so would one whose length a
 * transmission had moved. */
ZTEST(ral_crypto, test_two_transmissions_of_one_buffer_put_identical_octets_on_air)
{
	struct rstx_ral_packet_buffer *pb;
	uint8_t first[CLEAR_LEN + BODY_LEN + MIC_LEN];
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_tx_params params;
	const uint8_t *air = NULL;
	uint16_t air_len;

	arm_crypto(&tx_ral);
	pb = tx_frame(true, nonce);
	rstx_sim_advance(&ether, 100000);
	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN,
		      "the first transmission aired no sealed frame");
	memcpy(first, air, air_len);

	/* No rewrite between them: the buffer still holds what the
	 * client wrote, so the second seal reads the same input as the
	 * first. */
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), air_len);
	zassert_mem_equal(air, first, air_len,
			  "the second transmission of one buffer differs");
}

/* A RAL that has a cipher and no key installed rejects at intake a
 * transmission whose partition is protected - the encrypted region
 * non-empty, and the authenticated region alone non-empty as well -
 * and nothing reaches the air. The key is checked over the partition
 * and not over the node: the unsecured partition needs none and
 * transmits, its PSDU on air as written and no MIC behind it. A
 * buffer with no partition is rejected too, which is the partition's
 * rejection and not the key's. */
ZTEST(ral_crypto, test_transmit_before_a_key_is_rejected)
{
	static const struct {
		uint16_t unsecured, authenticated;
	} protected_partitions[] = {
		{ CLEAR_LEN, 0 },	/* the encrypted region non-empty */
		{ 24, 8 },		/* the authenticated region alone */
	};
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *bare;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	int base;

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.packet_implicit_commit = true;
	for (size_t k = 0; k < ARRAY_SIZE(protected_partitions); k++) {
		(void)configure_expect(&tx_ral, pb,
				       protected_partitions[k].unsecured,
				       protected_partitions[k].authenticated,
				       32, RSTX_RAL_SUCCESS);
		pb->psdu_length = 32;
		params.tx_at = tx_target();
		base = rec[0].count;
		zassert_true(rstx_ral_tx_schedule(&tx_ral, &params) != 0,
			     "partition %u: a protected transmission was "
			     "accepted with no key installed", (unsigned)k);
		expect_rejected(0, base, RSTX_RAL_CMD_TX_SCHEDULE);
	}

	/* No partition: rejected on that ground, key or none. */
	bare = create_gppb(&tx_ral, big_buf, sizeof(big_buf));
	bare->psdu_length = 16;
	params.packet = bare;
	params.tx_at = tx_target();
	base = rec[0].count;
	zassert_true(rstx_ral_tx_schedule(&tx_ral, &params) != 0);
	expect_rejected(0, base, RSTX_RAL_CMD_TX_SCHEDULE);

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "a rejected transmission armed the radio anyway");
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
		      "a protected transmission went on air with no key");

	/* The unsecured partition needs no key. */
	(void)configure_expect(&tx_ral, pb, 32, 0, 32, RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < 32; i++) {
		psdu_of(pb)[i] = (uint8_t)(0x30u + i);
	}
	pb->psdu_length = 32;
	params.packet = pb;
	params.tx_at = tx_target();
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params),
		   "an unsecured transmission was rejected for want of a key");
	rstx_sim_advance(&ether, 200000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the unsecured transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 32,
		      "the unsecured frame went on air with a tag");
	zassert_mem_equal(air, psdu_of(pb), 32,
			  "the unsecured frame did not go on air as written");
}

/*
 * On a RAL that has a cipher and a key, the partition whose
 * authenticated and encrypted regions are both empty is an unsecured
 * buffer. Its schedule names no nonce and is not refused for want of
 * one. Its frame goes on air as the client wrote it, at `psdu_length`
 * and with no MIC behind it, and a receiver that declared the same
 * partition delivers it as it arrived: SUCCESS, the octets the sender
 * wrote, `psdu_length` the length on air and `authenticated` false, no
 * MIC having been checked. On the explicit path every octet is judged at
 * its own commit deadline, as on a RAL that has no cipher: a frame
 * committed in one call after its acceptance airs, where a protected one
 * would have had to be sealed by its start. */
ZTEST(ral_crypto, test_an_unsecured_partition_is_neither_sealed_nor_verified)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	static const bool implicit[] = { true, false };

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	for (size_t k = 0; k < ARRAY_SIZE(implicit); k++) {
		rec_reset();
		(void)configure_expect(&tx_ral, pb, 32, 0, 32,
				       RSTX_RAL_SUCCESS);
		(void)configure_expect(&rx_ral, rx_pb, 32, 0, 32,
				       RSTX_RAL_SUCCESS);
		memset(&rx, 0, sizeof(rx));
		rx.packet = rx_pb;
		rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
		rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
		zassert_ok(fixture_rx_schedule(&rx_ral, &rx));

		for (uint16_t i = 0; i < 32; i++) {
			psdu_of(pb)[i] = (uint8_t)(0x30u + i + k);
		}
		pb->psdu_length = 32;
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = implicit[k];
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
		if (!implicit[k]) {
			zassert_ok(rstx_ral_tx_data_commit(
				&tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, (uint16_t)32U));
		}
		rstx_sim_advance(&ether, 200000);

		evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
		zassert_not_null(evt, "the transmission never concluded");
		zassert_equal((int)evt->tx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "implicit %d: the transmission ended %d",
			      (int)implicit[k],
			      (int)evt->tx_schedule_end.command_status);
		zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 32,
			      "the unsecured frame went on air with a tag");
		zassert_mem_equal(air, psdu_of(pb), 32,
				  "the unsecured frame did not go on air as "
				  "written");

		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "the reception never concluded");
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "the reception answered %d",
			      (int)evt->rx_schedule_end.command_status);
		zassert_equal(rx_pb->psdu_length, 32,
			      "the reception took octets off an unsecured frame");
		zassert_mem_equal(psdu_of(rx_pb), psdu_of(pb), 32,
				  "the unsecured frame was not delivered as "
				  "it arrived");
	}
}

/* No partition, no transmission, on a RAL that has a cipher and a
 * key - the RAL cannot say where the buffer's regions are. The
 * transmission is rejected at intake and nothing goes on air. */
ZTEST(ral_crypto, test_transmit_without_a_partition_is_rejected)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0 };
	const uint8_t *air = NULL;
	int base;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	pb->psdu_length = 16;

	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	base = rec[0].count;
	zassert_true(tx_schedule_under(&tx_ral, &params, nonce) != 0);
	expect_rejected(0, base, RSTX_RAL_CMD_TX_SCHEDULE);

	base = rec[0].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[0].count, base,
		      "a rejected transmission armed the radio anyway");
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL), 0,
		      "a buffer with no partition went on air");
}

/* An attribute as a client reads it, from the terminal event of the Get
 * that asks for it. */
static rstx_ral_conf_value_t attr_read(struct rstx_ral *r,
				       enum rstx_ral_conf_attr attribute)
{
	int node = ral_index(r);
	int base = rec[node].count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_conf_get(r, attribute));
	zassert_equal(rec[node].count, base + 1);
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal((int)evt->conf_get_end.attribute, (int)attribute);
	return evt->conf_get_end.value;
}

/* `bufferSpaceMargin` as a client reads it. */
static rstx_ral_conf_value_t margin_read(struct rstx_ral *r)
{
	return attr_read(r, RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN);
}

/* A Set, expecting the status its terminal event carries. */
static void attr_write_expect(struct rstx_ral *r,
			      enum rstx_ral_conf_attr attribute,
			      rstx_ral_conf_value_t value,
			      enum rstx_ral_status status)
{
	int node = ral_index(r);
	int base = rec[node].count;
	int ret = rstx_ral_conf_set(r, attribute, value);
	const struct rstx_ral_event *evt;

	zassert_equal(rec[node].count, base + 1);
	evt = &rec[node].events[base];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_CONF_SET_END);
	zassert_equal((int)evt->conf_set_end.command_status, (int)status,
		      "Set of attribute %d to %u", (int)attribute,
		      (unsigned int)value);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
}

/*
 * A RAL that has a cipher - this image binds one - reports `nonceSize` 13
 * and `micSize` 4 until written, before the backend is up and after the
 * key alike, since both are the image's. A `micSize` write of 8, 16 or 4
 * is applied and read back; a write of any other width ends INVALID_VALUE
 * with the width written last standing. `nonceSize` is read-only.
 */
ZTEST(ral_crypto, test_a_ral_with_a_cipher_reports_its_nonce_and_mic_sizes)
{
	static const rstx_ral_conf_value_t applied[] = { 8, 16, 4 };
	static const rstx_ral_conf_value_t refused[] = { 0, 5, 12, 32 };

	zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_NONCE_SIZE), 13);
	zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE), 4);
	arm_crypto(&tx_ral);
	zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_NONCE_SIZE), 13);
	zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE), 4);
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_NONCE_SIZE, 12,
			  RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_NONCE_SIZE), 13);

	for (size_t i = 0; i < ARRAY_SIZE(applied); i++) {
		attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, applied[i],
				  RSTX_RAL_SUCCESS);
		zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE),
			      applied[i]);
	}
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, 16,
			  RSTX_RAL_SUCCESS);
	for (size_t i = 0; i < ARRAY_SIZE(refused); i++) {
		attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, refused[i],
				  RSTX_RAL_ERROR_INVALID_VALUE);
		zassert_equal(attr_read(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE), 16,
			      "a refused width of %u moved micSize",
			      (unsigned int)refused[i]);
	}
	/* The other instance was never written. */
	zassert_equal(attr_read(&rx_ral, RSTX_RAL_ATTR_MIC_SIZE), 4);
}

/*
 * A buffer a caller sizes the way the Buffer Manager tells it to - the
 * PSDU plus `bufferSpaceMargin` - carries a secured frame, and the
 * tailroom the MIC takes is counted by the IMAGE rather than by whether a
 * key has been installed yet.
 *
 * Three things are read. The margin this RAL serves is the port's own
 * headroom and tailroom plus 16 octets for the MIC, the largest
 * `micSize`, before the cipher is brought up and after the key is
 * installed alike, and whatever width `micSize` reads. A buffer of
 * exactly the PSDU
 * plus that margin passes Configure_Regions and a transmission, whose
 * MIC goes on air after the PSDU. And the two bounds that margin feeds
 * are exact at the octet: Configure_Regions refuses a `psdu_length`
 * past the buffer less that margin, before a key as after one;
 * the transmit intake does not count the margin, because the seal writes
 * the MIC where the port transmits from and not into `buffer_data`, so a
 * PSDU that ends at the buffer's last octet transmits and one octet more
 * is refused.
 */
ZTEST(ral_crypto, test_a_buffer_sized_by_the_margin_carries_a_secured_frame)
{
	const uint16_t psdu_len = CLEAR_LEN + BODY_LEN;
	const rstx_ral_conf_value_t margin = 4u + MARGIN_MIC_SHARE;
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	uint16_t capacity;

	/* The suite's port declares a margin of 4 with its PSDU at 2. */
	zassert_equal(margin_read(&tx_ral), margin,
		      "the margin before the cipher is up is not the port's "
		      "plus the MIC's 16");
	/* The share is the largest width, not the current one. */
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, 8,
			  RSTX_RAL_SUCCESS);
	zassert_equal(margin_read(&tx_ral), margin,
		      "the margin followed a micSize write");
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, 4,
			  RSTX_RAL_SUCCESS);

	/* Before the key the fit reads the same margin, the MIC's room
	 * included. */
	zassert_equal(margin_read(&tx_ral), margin);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	capacity = (uint16_t)(sizeof(tx_buf) - (uint16_t)(pb->psdu - pb->buffer_data));
	(void)configure_expect(&tx_ral, pb,
			       (uint16_t)(sizeof(tx_buf) - margin + 1u), 0,
			       (uint16_t)(sizeof(tx_buf) - margin + 1u),
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	(void)configure_expect(&tx_ral, pb,
			       (uint16_t)(sizeof(tx_buf) - margin), 0,
			       (uint16_t)(sizeof(tx_buf) - margin),
			       RSTX_RAL_SUCCESS);
	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));

	(void)key_expect(&tx_ral, test_key, RSTX_RAL_SUCCESS);
	zassert_equal(margin_read(&tx_ral), margin,
		      "the margin moved when the key was installed");

	/* A buffer of exactly the PSDU plus the margin. */
	pb = create_gppb(&tx_ral, tx_buf, (uint16_t)(psdu_len + margin));
	zassert_not_null(pb);
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, psdu_len,
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	zassert_equal(pb->psdu_length, psdu_len);
	zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
		   "a buffer sized by the margin did not transmit");
	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
		      psdu_len + MIC_LEN,
		      "the frame on air is not the PSDU and its MIC");
	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));

	/* The intake bound is the buffer's own end, with no room for the
	 * MIC behind it: the whole capacity transmits. */
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       (uint16_t)(sizeof(tx_buf) - margin),
			       RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	pb->psdu_length = (uint16_t)(capacity + 1u);
	zassert_true(tx_schedule_under(&tx_ral, &params, nonce) < 0,
		     "a PSDU past the buffer's end was accepted");
	zassert_equal((int)rec[0].events[rec[0].count - 1]
			      .command_status.command_status,
		      (int)RSTX_RAL_REJECTED);
	pb->psdu_length = capacity;
	params.tx_at = tx_target();
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
		   "a PSDU ending at the buffer's last octet was refused");
	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
		      capacity + MIC_LEN,
		      "the whole-capacity frame did not air with its MIC");
}

/* The three widths a RAL that has a cipher supports. */
static const uint8_t mic_sizes[] = { 4, 8, 16 };

/* Write `micSize` on both nodes, as a client of each RAL would. */
static void mic_size_set(rstx_ral_conf_value_t width)
{
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, width,
			  RSTX_RAL_SUCCESS);
	attr_write_expect(&rx_ral, RSTX_RAL_ATTR_MIC_SIZE, width,
			  RSTX_RAL_SUCCESS);
}

/* The status the last command status event a node recorded carries. */
static enum rstx_ral_status last_command_status(int node)
{
	const struct rstx_ral_event *e = last_of(node,
						 RSTX_RAL_EVT_COMMAND_STATUS);

	zassert_not_null(e, "no command status was recorded");
	return e->command_status.command_status;
}

/*
 * At each `micSize` a RAL that has a cipher supports - 4, 8 and 16
 * octets - the tag is AES-CCM's at that width and not a truncation of
 * another one. The construction formats the width into its first block,
 * so the three tags over one frame are three different MACs, while the
 * ciphertext, which counter mode computes without the width, is the same
 * at all three.
 *
 * Every answer is pinned rather than compared, computed by an
 * implementation that is not this one (OpenSSL's AES-CCM) over the frame
 * test_the_tag_covers_the_declared_regions_alone seals, and each tag is
 * verified at its own width IN FULL: the widest tag with its last octet
 * moved is refused, which a check over fewer octets than the width would
 * pass. RFC 3610's Packet Vector #1 is the published answer at 8, run
 * through the same entry point. Built for a board this grades the part's
 * AES block under the portable construction, which is the cipher the
 * nRF52 port binds.
 */
ZTEST(ral_crypto, test_the_cipher_computes_the_tag_at_every_mic_size)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
		0x00, 0x00, 0x00, 0x00, 0x00,
	};
	static const uint8_t expect_ct[BODY_LEN] = {
		0x09, 0xb1, 0x2f, 0x1e, 0xb0, 0x40, 0x74, 0xb5,
		0x6a, 0x94, 0x39, 0xde,
	};
	static const uint8_t expect_mic[3][RSTX_SW_CCM_MIC_MAX] = {
		{ 0xd2, 0x54, 0x90, 0x31 },
		{ 0x8e, 0x8f, 0xa2, 0x06, 0x5b, 0xa5, 0x79, 0x2f },
		{ 0x84, 0x79, 0xe5, 0x8f, 0xf4, 0x3c, 0xc0, 0x0c,
		  0x2d, 0x2d, 0x1a, 0xb9, 0xb7, 0xd4, 0x05, 0x38 },
	};
	/* RFC 3610, Packet Vector #1: a 13-octet nonce, 8 octets of
	 * additional data, 23 of payload and an 8-octet tag. */
	static const uint8_t rfc_key[RSTX_SW_CCM_KEY_LEN] = {
		0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
		0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
	};
	static const uint8_t rfc_nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
		0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
	};
	static const uint8_t rfc_aad[8] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	};
	static const uint8_t rfc_ct[23] = {
		0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2,
		0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9, 0x89, 0x80,
		0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84,
	};
	static const uint8_t rfc_mic[8] = {
		0x17, 0xe8, 0xd1, 0x2c, 0xfd, 0xf9, 0x26, 0xe0,
	};
	struct rstx_sw_ccm ctx;
	uint8_t body[BODY_LEN];
	uint8_t rfc_body[sizeof(rfc_ct)];
	uint8_t mic[RSTX_SW_CCM_MIC_MAX];

	rstx_sw_ccm_set_key(&ctx, test_key);
	for (size_t k = 0; k < ARRAY_SIZE(mic_sizes); k++) {
		const uint8_t w = mic_sizes[k];

		for (int i = 0; i < BODY_LEN; i++) {
			body[i] = (uint8_t)(0xa0u + CLEAR_LEN + i);
		}
		memset(mic, 0xee, sizeof(mic));
		zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, NULL, 0, body,
					    sizeof(body), w, mic),
			   "the cipher refused a micSize of %u", w);
		zassert_mem_equal(body, expect_ct, sizeof(expect_ct),
				  "the keystream moved with the tag width %u",
				  w);
		zassert_mem_equal(mic, expect_mic[k], w,
				  "the %u-octet tag is not AES-CCM's", w);
		for (size_t i = w; i < sizeof(mic); i++) {
			zassert_equal(mic[i], 0xee,
				      "a %u-octet tag wrote octet %u", w,
				      (unsigned int)i);
		}
		zassert_ok(rstx_sw_ccm_open(&ctx, nonce, NULL, 0, body,
					    sizeof(body), w, expect_mic[k]),
			   "the %u-octet tag did not verify", w);
	}

	/* The widest tag is checked to its last octet. */
	memcpy(mic, expect_mic[2], sizeof(mic));
	mic[RSTX_SW_CCM_MIC_MAX - 1] ^= 0x01u;
	memcpy(body, expect_ct, sizeof(body));
	zassert_equal(rstx_sw_ccm_open(&ctx, nonce, NULL, 0, body,
				       sizeof(body), 16u, mic), -1,
		      "a 16-octet tag was checked short of its last octet");

	/* The published answer at 8. */
	rstx_sw_ccm_set_key(&ctx, rfc_key);
	for (uint8_t i = 0; i < sizeof(rfc_body); i++) {
		rfc_body[i] = (uint8_t)(0x08u + i);
	}
	zassert_ok(rstx_sw_ccm_seal(&ctx, rfc_nonce, rfc_aad, sizeof(rfc_aad),
				    rfc_body, sizeof(rfc_body), 8u, mic));
	zassert_mem_equal(rfc_body, rfc_ct, sizeof(rfc_ct),
			  "the ciphertext is not RFC 3610's");
	zassert_mem_equal(mic, rfc_mic, sizeof(rfc_mic),
			  "the 8-octet tag is not RFC 3610's");
}

/*
 * The MIC a frame carries is the width `micSize` holds when the frame is
 * sealed, and a receiver holding the same width takes that many octets
 * off and verifies them. At each of 4, 8 and 16 the transmission airs
 * the PSDU and a tag of that width - the one AES-CCM computes at that
 * width over this suite's frame, pinned in
 * test_the_cipher_computes_the_tag_at_every_mic_size - the PHY length
 * counting it, and the receiver delivers the plaintext PSDU verified,
 * the tag removed. A RAL that sealed at a width of its own, or a
 * receiver taking a fixed width off, fails at the widths it does not
 * hold.
 */
ZTEST(ral_crypto, test_a_frame_carries_the_mic_at_the_width_mic_size_holds)
{
	static const uint8_t expect_mic[3][RSTX_SW_CCM_MIC_MAX] = {
		{ 0xd2, 0x54, 0x90, 0x31 },
		{ 0x8e, 0x8f, 0xa2, 0x06, 0x5b, 0xa5, 0x79, 0x2f },
		{ 0x84, 0x79, 0xe5, 0x8f, 0xf4, 0x3c, 0xc0, 0x0c,
		  0x2d, 0x2d, 0x1a, 0xb9, 0xb7, 0xd4, 0x05, 0x38 },
	};
	uint8_t plain[CLEAR_LEN + BODY_LEN];

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);
	for (size_t k = 0; k < ARRAY_SIZE(mic_sizes); k++) {
		const uint8_t w = mic_sizes[k];
		struct rstx_ral_packet_buffer *rx_pb;
		struct rstx_ral_packet_buffer *pb;
		const struct rstx_ral_event *evt;
		const uint8_t *air = NULL;

		mic_size_set(w);
		rec_reset();
		rx_pb = arm_receive();
		pb = tx_frame(true, NULL);
		rstx_sim_advance(&ether, 100000);

		zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
			      CLEAR_LEN + BODY_LEN + w,
			      "the frame on air does not carry a %u-octet MIC",
			      w);
		zassert_mem_equal(air + CLEAR_LEN + BODY_LEN, expect_mic[k], w,
				  "the %u-octet MIC on air is not AES-CCM's", w);
		zassert_equal(pb->psdu_length, CLEAR_LEN + BODY_LEN,
			      "the transmission counted the MIC into the PSDU");

		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "the reception never concluded");
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "the %u-octet frame was not received", w);
		zassert_equal(rx_pb->psdu_length, CLEAR_LEN + BODY_LEN,
			      "the receiver did not take %u octets off", w);
		zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
				  "the %u-octet frame was not decrypted", w);
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}

/*
 * A partition with a non-empty authenticated or encrypted region is
 * refused where `psdu_length` plus `micSize` exceeds
 * `PHY_MAX_PSDU_LENGTH`, with ERROR_INVALID_BUFFER_RANGE and the
 * previously configured partition standing; one with neither region is
 * not measured with a MIC. Driven at each width `micSize` takes, on this
 * suite's ether - its maximum 255 - in a buffer wide enough that the
 * buffer's own fit says nothing: the PSDU the PHY carries under the MIC
 * is declared, one octet more is refused and leaves that declaration in
 * effect, a `psdu_length` past the maximum by itself is refused with the
 * same status, and an all-unsecured partition of the whole maximum is
 * declared. Then a partition protecting the authenticated region alone
 * is measured the same way, so neither protected region is the only one
 * the bound reads.
 */
ZTEST(ral_crypto, test_configure_regions_bounds_a_protected_psdu_and_its_mic)
{
	const uint16_t phy_max = ether.cfg.phy_max_psdu_length;
	struct rstx_ral_packet_buffer *pb;

	pb = create_gppb(&tx_ral, big_buf, sizeof(big_buf));
	zassert_true(fit_of(pb) > phy_max,
		     "the buffer would refuse this partition before the PHY");
	for (size_t k = 0; k < ARRAY_SIZE(mic_sizes); k++) {
		const uint8_t w = mic_sizes[k];
		const uint16_t fits = (uint16_t)(phy_max - w);

		attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, w,
				  RSTX_RAL_SUCCESS);
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, fits,
				       RSTX_RAL_SUCCESS);
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
				       (uint16_t)(fits + 1u),
				       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
		zassert_equal(pb->psdu_length, fits,
			      "a refused declaration moved the PSDU length");
		zassert_equal(pb->psdu_region_encrypted_size,
			      (uint16_t)(fits - CLEAR_LEN),
			      "a refused declaration moved the partition");
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
				       (uint16_t)(phy_max + 1u),
				       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
		/* No protected region: the MIC is not measured. */
		(void)configure_expect(&tx_ral, pb, phy_max, 0, phy_max,
				       RSTX_RAL_SUCCESS);
	}

	world_split(CLEAR_LEN);
	pb = create_gppb(&tx_ral, big_buf, sizeof(big_buf));
	attr_write_expect(&tx_ral, RSTX_RAL_ATTR_MIC_SIZE, 16u,
			  RSTX_RAL_SUCCESS);
	(void)configure_expect(&tx_ral, pb, 0, (uint16_t)(phy_max - 16u),
			       (uint16_t)(phy_max - 16u), RSTX_RAL_SUCCESS);
	(void)configure_expect(&tx_ral, pb, 0, (uint16_t)(phy_max - 15u),
			       (uint16_t)(phy_max - 15u),
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_equal(pb->psdu_region_authenticated_size,
		      (uint16_t)(phy_max - 16u),
		      "a refused declaration moved the partition");
}

/*
 * The complete on-air PSDU - `psdu_length` and, on a protected
 * partition, the MIC of `micSize` octets - may not exceed
 * `PHY_MAX_PSDU_LENGTH`, and both schedule commands reject one that
 * does at their intake, before any lifecycle opens. The ether is
 * rebuilt with the Bluetooth LE Data Physical Channel PDU's payload
 * bound, 251, where the MIC counts inside the bound as on every PHY. At
 * each width `micSize` takes, the client lengthens a declared PSDU to
 * one octet past what the PHY carries under the MIC and both commands
 * are REJECTED; at the bound itself the transmission airs exactly the
 * PHY's maximum and the reception delivers the PSDU verified.
 *
 * A width written AFTER the declaration is caught the same way: a
 * partition declared under 4 and a `micSize` of 16 written before the
 * schedule is rejected at the intake, which measures the width standing
 * when the schedule is issued.
 */
ZTEST(ral_crypto, test_a_schedule_bounds_the_psdu_and_its_mic_by_the_phy)
{
	static uint8_t rx_big[300];
	struct rstx_sim_config cfg;
	const struct rstx_ral_port *tx_port;
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const uint8_t *air = NULL;
	const uint16_t phy_max = 251U;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 2;
	cfg.buffer_space_margin = 2;
	cfg.phy_max_psdu_length = phy_max;
	rstx_sim_ether_init(&ether, &cfg);
	tx_port = rstx_sim_node_init(&tx_node, &ether);
	zassert_ok(rstx_ral_init(&tx_ral, tx_port, record_cb, NULL));
	zassert_ok(rstx_ral_init(&rx_ral, rstx_sim_node_init(&rx_node, &ether),
				 record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&tx_ral));
	zassert_ok(rstx_ral_state_wakeup(&rx_ral));
	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rec_reset();

	for (size_t k = 0; k < ARRAY_SIZE(mic_sizes); k++) {
		const uint8_t w = mic_sizes[k];
		const uint16_t fits = (uint16_t)(phy_max - w);

		mic_size_set(w);
		pb = create_gppb(&tx_ral, big_buf, sizeof(big_buf));
		zassert_true(fit_of(pb) > fits,
			     "the buffer would refuse this frame before the "
			     "PHY did");
		(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, fits,
				       RSTX_RAL_SUCCESS);
		for (uint16_t i = 0; i <= fits; i++) {
			psdu_of(pb)[i] = (uint8_t)(0x30u + i);
		}
		zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN,
					    nonce));
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.packet_implicit_commit = true;

		/* Transmit: one octet past what the PHY carries under the
		 * MIC is rejected at the intake. */
		pb->psdu_length = (uint16_t)(fits + 1u);
		params.tx_at = tx_target();
		zassert_true(tx_schedule_under(&tx_ral, &params, nonce) < 0,
			     "a PSDU and %u-octet MIC past the PHY's maximum "
			     "was accepted", w);
		zassert_equal((int)last_command_status(0),
			      (int)RSTX_RAL_REJECTED);
		zassert_is_null(last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END),
				"a rejected transmission opened a lifecycle");

		/* Receive: the same length declared for a reception. */
		rx_pb = create_gppb(&rx_ral, rx_big, sizeof(rx_big));
		(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, fits,
				       RSTX_RAL_SUCCESS);
		memset(&rx, 0, sizeof(rx));
		rx.packet = rx_pb;
		rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
		rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
		rx_pb->psdu_length = (uint16_t)(fits + 1u);
		zassert_true(fixture_rx_schedule(&rx_ral, &rx) < 0,
			     "a reception declared past the PHY's maximum "
			     "under a %u-octet MIC was accepted", w);
		zassert_equal((int)last_command_status(1),
			      (int)RSTX_RAL_REJECTED);

		/* At the bound both are accepted, and the frame on air is
		 * exactly the PHY's maximum. */
		rx_pb->psdu_length = fits;
		zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
		pb->psdu_length = fits;
		params.tx_at = tx_target();
		zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
			   "the widest PSDU under a %u-octet MIC was "
			   "refused", w);
		rstx_sim_advance(&ether, 100000);
		evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
		zassert_not_null(evt);
		zassert_equal((int)evt->tx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS);
		zassert_equal(rstx_sim_node_last_air(&tx_node, &air, NULL),
			      phy_max,
			      "the frame under a %u-octet MIC is not the PHY's "
			      "maximum", w);
		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "the reception never concluded");
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS);
		zassert_equal(rx_pb->psdu_length, fits);
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
		rec_reset();
	}

	/* A width written after the declaration: the partition stands, and
	 * the schedule measures the width it finds. */
	mic_size_set(4u);
	pb = create_gppb(&tx_ral, big_buf, sizeof(big_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       (uint16_t)(phy_max - 4u), RSTX_RAL_SUCCESS);
	mic_size_set(16u);
	params.packet = pb;
	params.tx_at = tx_target();
	zassert_true(tx_schedule_under(&tx_ral, &params, nonce) < 0,
		     "a partition declared under a 4-octet MIC was "
		     "transmitted under a 16-octet one past the maximum");
	zassert_equal((int)last_command_status(0), (int)RSTX_RAL_REJECTED);
	rstx_sim_advance(&ether, 100000);
	zassert_is_null(last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END),
			"the rejected transmission opened a lifecycle");
}

/* The transmission's `nonce` - the thirteen octets its parameter
 * references - is the nonce the cipher uses, all of it: a transmission
 * of the same buffer under a nonce differing in its last octet alone
 * puts a different body on air. */
ZTEST(ral_crypto, test_the_transmit_nonce_is_used_verbatim)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params = { 0 };
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0 };
	uint8_t first[BODY_LEN];
	const uint8_t *air = NULL;
	uint16_t air_len;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
	pb->psdu_length = CLEAR_LEN + BODY_LEN;
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	fill_frame(psdu_of(pb));
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_advance(&ether, 100000);
	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN);
	memcpy(first, air + CLEAR_LEN, BODY_LEN);

	nonce[12] ^= 0x01u;
	params.tx_at = tx_target();
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_advance(&ether, 100000);
	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, CLEAR_LEN + BODY_LEN + MIC_LEN);
	zassert_true(memcmp(air + CLEAR_LEN, first, BODY_LEN) != 0,
		     "the nonce did not reach the cipher");
}

/* ---------------------------------------------------------------- */
/* Receiving                                                          */
/* ---------------------------------------------------------------- */

/* A frame is checked and decrypted under the nonce its client committed
 * before the lifecycle closes, the terminal event carries the verdict
 * as its status, and the PSDU the client sees is the one without the
 * tag - the length the RAL reports is the plaintext PSDU, so the layer
 * above subtracts a header and nothing else. The three regions are then
 * read back through the command a client reads them with, the encrypted
 * one as plaintext.
 *
 * The INSTANT is what the recorder's body column is for. A client of a
 * timer-free stack reads its payload from inside the terminal callback,
 * so "before the lifecycle closes" is a claim about what the buffer
 * holds when that event is delivered, not about what it holds once the
 * simulator returns. Asserting it only afterwards leaves the decryption
 * free to land after the event with nothing here to see it. */
ZTEST(ral_crypto, test_receive_decrypts_before_its_end_event)
{
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	int terminal = -1;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	rx_pb = arm_receive();
	watched_pb = rx_pb;
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	watched_pb = NULL;

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_not_equal(evt->rx_schedule_end.t_rx, 0);
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the delivered PSDU still carries the tag");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the received frame was not decrypted");

	for (int i = 0; i < rec[1].count; i++) {
		if (rec[1].events[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			terminal = i;
		}
	}
	zassert_true(terminal >= 0, "the reception never concluded");
	zassert_mem_equal(rec[1].psdu_body_at[terminal], plain,
			  sizeof(plain),
			  "the body was still ciphertext when the lifecycle "
			  "closed");

	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_UNSECURED, 0, CLEAR_LEN));
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 0));
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, BODY_LEN));
	zassert_mem_equal(rx_pb->psdu_region_encrypted, plain + CLEAR_LEN,
			  BODY_LEN,
			  "the encrypted region does not read back plain");
}

/* An octet of the encrypted region is authenticated as well as
 * encrypted, so a frame whose body was altered in flight fails its tag,
 * and the reception ends ERROR_NOT_AUTHENTICATED. Nothing then refuses a
 * read of the buffer: a range of every region is served, the clear
 * region holding the frame's own octets - it carries no authentication
 * guarantee by construction - and the references to the regions still
 * standing, since a reference states a position rather than a
 * permission. What keeps the plaintext the cipher recovered from the
 * client is that the reception erased it, which is the next test's. */
ZTEST(ral_crypto, test_a_frame_whose_mic_fails_ends_not_authenticated)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	/*
	 * One octet of the encrypted region changes in flight, with the
	 * checksum intact - which is the case the tag exists for. A
	 * checksum failure would conclude the reception before any cipher
	 * saw it, and would assert nothing about the MIC.
	 */
	rstx_sim_node_tamper_next_rx(&rx_node, CLEAR_LEN + 1);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "a body altered in flight ended %d",
		      (int)evt->rx_schedule_end.command_status);

	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, 1),
		"a range of the encrypted region was refused");
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 0),
		"a range of the authenticated region was refused");
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_UNSECURED, 0, CLEAR_LEN));
	zassert_mem_equal(rx_pb->psdu_region_unsecured, plain, CLEAR_LEN,
			  "the clear region is not the frame's own");
	zassert_not_null(rx_pb->psdu_region_encrypted);
}

/*
 * The FCS is checked before security processing on reception. The same
 * octet of the encrypted region is altered in flight twice. With the
 * check field recomputed over the altered frame, the FCS passes and the
 * cipher's check refuses the frame, ending it ERROR_NOT_AUTHENTICATED -
 * which is what that check says about this alteration. With the field
 * left computed over the octet it replaced, the FCS fails, and the
 * reception ends ERROR_FRAME_CORRUPTED, the FCS's verdict, rather than
 * the cipher's: the frame did not reach the check. Neither reception
 * lists a trigger position, so no data event deciphers any of the body
 * before the frame has ended.
 */
ZTEST(ral_crypto, test_a_protected_frame_is_checked_against_its_fcs_first)
{
	const struct rstx_ral_event *evt;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	(void)arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_node_tamper_next_rx(&rx_node, CLEAR_LEN + 1);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "a body altered with its check field recomputed ended %d",
		      (int)evt->rx_schedule_end.command_status);

	rec_reset();
	(void)arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_node_damage_next_rx(&rx_node, CLEAR_LEN + 1, 0x01u);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_CORRUPTED,
		      "a body altered under its check field ended %d, not the "
		      "FCS's verdict",
		      (int)evt->rx_schedule_end.command_status);
}

/*
 * A transmission committed at its intake owns the buffer from that
 * intake until its end event. A received frame is read back plain, then
 * transmitted from the same buffer under `packet_implicit_commit`, which
 * commits every octet with the command: a read of the encrypted region
 * is refused ERROR_DATA_NOT_READY while the transmission holds it, and
 * served again once its end event has handed the buffer back.
 */
ZTEST(ral_crypto, test_an_implicit_commit_owns_the_buffer_until_the_end)
{
	struct rstx_ral_packet_buffer *rx_pb;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	base = rec[1].count;
	(void)rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
					       RSTX_RAL_BUFFER_REGION_ENCRYPTED,
					       0, 1);
	zassert_equal((int)rec[1].events[base].buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the received frame was not readable before the transmission");

	zassert_ok(nonce_from_clear(NULL, psdu_of(rx_pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = rx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&rx_ral, &params, nonce));

	base = rec[1].count;
	(void)rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
					       RSTX_RAL_BUFFER_REGION_ENCRYPTED,
					       0, 1);
	zassert_equal((int)rec[1].events[base].buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_DATA_NOT_READY,
		      "a committed range was served while the RAL owned it");

	rstx_sim_advance(&ether, 1000000);
	evt = last_of(1, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission did not conclude");
	base = rec[1].count;
	(void)rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
					       RSTX_RAL_BUFFER_REGION_ENCRYPTED,
					       0, 1);
	zassert_equal((int)rec[1].events[base].buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the buffer did not come back at the end event");
}

/*
 * A reception whose integrity code does not verify leaves no octet it
 * decrypted in `buffer_data`. CCM takes its tag over the plaintext, so
 * the body is decrypted before anything can say the frame was forged;
 * the RAL sets every octet of the body it deciphered to zero before it
 * reports the reception, so the buffer the client gets back holds none
 * of the plaintext the cipher recovered, and the clear region - which
 * carries no authentication guarantee by construction and was never
 * decrypted - holds the frame's own octets.
 */
ZTEST(ral_crypto, test_a_dropped_reception_leaves_no_recovered_octet)
{
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *psdu;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);

	/* Bit 0 of one encrypted octet, flipped in flight with the
	 * checksum intact: the case the tag exists for. */
	rstx_sim_node_tamper_next_rx(&rx_node, CLEAR_LEN + 1);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "the frame was not refused for its integrity code");

	psdu = rx_pb->psdu;
	for (uint16_t j = 0; j < CLEAR_LEN; j++) {
		zassert_equal(psdu[j], (uint8_t)(0xa0u + j),
			      "clear octet %u did not survive the failure", j);
	}
	for (uint16_t j = CLEAR_LEN; j < CLEAR_LEN + BODY_LEN; j++) {
		zassert_equal(psdu[j], 0u,
			      "decrypted octet %u is 0x%02x after the failure",
			      j, psdu[j]);
	}
}

/*
 * A released buffer does not still hold what the cipher recovered
 * into it.
 *
 * The sentence gives a received frame's decrypted payload as the reason
 * for the zeroing, so the delete is reached through a reception that
 * left one, and the plaintext is asserted before the release rather
 * than described. The frame verifies, which is the one state that
 * leaves plaintext in the buffer at all: a reception that does not
 * end SUCCESS erases what it decrypted before it is reported.
 *
 * The buffer's octets are the caller's and the RAL allocates none of
 * them, so releasing the PacketBuffer hands the region back with
 * whatever the reception left there, while a Core hands the same pool
 * slot to the next CorePacket it creates.
 *
 * Asserted over the whole region rather than the body alone, because
 * the sentence is about `buffer_data` and the clear prefix is as much
 * of the frame as the encrypted part.
 */
ZTEST(ral_crypto, test_delete_does_not_release_recovered_plaintext)
{
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *body;
	uint8_t *data;
	uint16_t size;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the frame did not verify");

	data = rx_pb->buffer_data;
	size = rx_pb->buffer_size;
	zassert_not_null(data);
	zassert_true(size > 0u, "the buffer has no region to release");

	/* The rule's antecedent, asserted rather than assumed: the body
	 * the reception recovered is the sender's plaintext. Without this
	 * the assertion after the release would hold on a buffer no cipher
	 * ever wrote into. */
	body = data + (uint16_t)(rx_pb->psdu - rx_pb->buffer_data) + CLEAR_LEN;
	for (uint16_t j = 0; j < BODY_LEN; j++) {
		uint8_t want = (uint8_t)(0xa0u + CLEAR_LEN + j);

		zassert_equal(body[j], want,
			      "body octet %u is 0x%02x before the release, "
			      "expected 0x%02x - the buffer does not hold "
			      "the plaintext this reception recovered",
			      j, body[j], want);
	}

	zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));

	for (uint16_t i = 0; i < size; i++) {
		zassert_equal(data[i], 0u,
			      "octet %u survived the release as 0x%02x",
			      i, data[i]);
	}
}

/* A reception is checked under the nonce its client committed, and
 * nothing authenticates the plain region directly, so what protects a
 * plain octet is the nonce the client built from it - a flipped bit
 * there costs the MIC. The receiver here builds its nonce from the
 * clear region it received, at the data event of the region's last
 * octet, and commits it: the octet altered in flight enters the nonce,
 * and the frame fails its tag. What this test flips is offset zero,
 * because the stand-in copies the clear region whole, so no offset of
 * it reaches a branch another does not. The universal half - any octet
 * the shipped construction builds from, at any offset - is swept an
 * octet at a time under the shipped route by
 * bcastsec/test_every_clear_octet_is_bound_to_the_frame. */
ZTEST(ral_crypto, test_an_altered_clear_region_fails_the_mic)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	pb = tx_frame(true, NULL);
	/* One octet of the CLEAR region changes in flight, checksum
	 * intact. Nothing covers it directly - it is neither encrypted
	 * nor additional authenticated data - so the only thing that can
	 * catch it is the nonce it was committed to. */
	rstx_sim_node_tamper_next_rx(&rx_node, 0);
	rstx_sim_advance(&ether, 100000);
	(void)pb;

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED);
	(void)rx_pb;
}

/*
 * The cipher protects a frame using the installed key, so a frame
 * secured under one key does not verify under another. It is asserted
 * from the receive path's terminal event, which is where a client
 * learns the verdict.
 *
 * It also verifies the key-installation rule, because the two arms
 * differ only in the key `RAL_Crypto_ConfigureKey_Command` was handed,
 * so it is the one place the SUPPLIED key is observable: a service
 * that reported SUCCESS and then dropped or substituted the key would
 * put both peers on the same key and the second arm would verify. The
 * command's own end event cannot show this, which is why the status
 * alone is not the installation's witness.
 *
 * The refusal is paired with the sound case over the SAME OCTETS,
 * because a refusal on its own locates nothing: a malformed frame, a
 * nonce the receiver could not build and a wrong key all conclude
 * without delivering. The frame the second arm receives is asserted
 * identical on air to the first arm's, so the installed key is the only
 * thing that moved between them.
 *
 * What a verification does not give is the identity of a node, and no
 * assertion here could supply it: the key is one every node of a
 * network carries, so a frame that verifies shows it was protected by a
 * node that has the key and not which one (security-overview.md,
 * Possible Conclusions from Successful Reception of Secured Frames).
 */
ZTEST(ral_crypto, test_a_frame_secured_under_another_key_does_not_verify)
{
	/* Any key but the transmitter's: the octets have no significance
	 * beyond differing from test_key. */
	static const uint8_t other_key[RSTX_RAL_CRYPTO_KEY_LEN] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
	};
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t first[CLEAR_LEN + BODY_LEN + MIC_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	uint16_t air_len;

	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	/* The transmitter holds the network key; the receiver holds
	 * another one and is otherwise the receiver every test here
	 * arms. */
	arm_crypto(&tx_ral);
	(void)key_expect(&rx_ral, other_key, RSTX_RAL_SUCCESS);
	fixture_nonce_set(&rx_ral, nonce_from_clear, NULL);

	(void)arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, sizeof(first),
		      "the frame on air was not the sealed one");
	memcpy(first, air, sizeof(first));

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "a frame secured under another key was not refused for "
		      "its integrity code");

	/* And the same octets under the key they were secured with verify
	 * and are delivered, which is what makes the refusal above a
	 * statement about the key rather than about the frame. */
	rec_reset();
	(void)key_expect(&rx_ral, test_key, RSTX_RAL_SUCCESS);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, sizeof(first));
	zassert_mem_equal(air, first, sizeof(first),
			  "the two arms did not receive the same frame");

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame did not verify under the key it was secured "
		      "with");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the delivered frame is not the one the transmitter "
			  "wrote");
}

/*
 * The cipher protects a frame using a nonce of `nonceSize` octets, so a
 * frame is bound to the ordering values its nonce carries: a receiver
 * naming another position in the order names a different nonce over the
 * same octets, and the tag those octets carry is not the one that nonce
 * produces.
 *
 * The two arms differ in the ordering values and in nothing else: the
 * nonce the transmitter committed is asserted to be this builder's own
 * answer at position zero, the receiver's nonce is asserted to agree
 * with it outside the ordering octets, and the octets on air are
 * asserted identical across the arms. The sound case is what makes the
 * refusal discriminating - under the nonce the frame was secured with,
 * the same octets verify and are delivered - since a refusal alone
 * passes equally for a frame nothing could have verified.
 *
 * What this deliberately does not show is a frame re-presented at its
 * OWN position being refused: the RAL records no position it has
 * accepted and compares none, so that case is the replay in the same
 * slot the Security Overview names among its residual risks, and the
 * freshness it would need is the layer above's.
 */
ZTEST(ral_crypto, test_a_frame_does_not_verify_under_another_nonce)
{
	uint32_t position = 1;
	uint32_t secured_at = 0;
	uint8_t clear[CLEAR_LEN];
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t first[CLEAR_LEN + BODY_LEN + MIC_LEN];
	uint8_t secured_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint8_t want[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint8_t other[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *air = NULL;
	uint16_t air_len;

	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}
	memcpy(clear, plain, sizeof(clear));

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	/* The receiver names one position past the frame's own. */
	fixture_nonce_set(&rx_ral, nonce_at_position, &position);
	(void)arm_receive();
	(void)tx_frame(true, secured_nonce);
	rstx_sim_advance(&ether, 100000);

	zassert_ok(nonce_at_position(&secured_at, clear, sizeof(clear), want));
	zassert_ok(nonce_at_position(&position, clear, sizeof(clear), other));
	zassert_mem_equal(secured_nonce, want, sizeof(want),
			  "the frame was not secured at position zero");
	zassert_mem_equal(other, want, RSTX_RAL_CRYPTO_NONCE_LEN - 4,
			  "the receiver's nonce differs outside the ordering "
			  "values");
	zassert_true(memcmp(other + RSTX_RAL_CRYPTO_NONCE_LEN - 4,
			    want + RSTX_RAL_CRYPTO_NONCE_LEN - 4, 4) != 0,
		     "the receiver named the position the frame was secured "
		     "at");

	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, sizeof(first),
		      "the frame on air was not the sealed one");
	memcpy(first, air, sizeof(first));

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "a frame presented at another position was not refused "
		      "for its integrity code");

	/* And the same octets under the nonce they were secured with
	 * verify and are delivered. */
	rec_reset();
	position = secured_at;
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	air_len = rstx_sim_node_last_air(&tx_node, &air, NULL);
	zassert_equal(air_len, sizeof(first));
	zassert_mem_equal(air, first, sizeof(first),
			  "the two arms did not receive the same frame");

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame did not verify under the nonce it was secured "
		      "with");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the delivered frame is not the one the transmitter "
			  "wrote");
}

/* A reception that succeeded leaves its regions ready to be read plain:
 * the encrypted one read through the command a client reads it with is
 * served, its reference is where the declaration put it, and what it
 * addresses is recovered plaintext - the octets the transmitter wrote,
 * not the ciphertext that carried them. */
ZTEST(ral_crypto, test_the_regions_read_back_plain_after_a_successful_reception)
{
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	base = rec[1].count;
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &rx_ral, rx_pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			   BODY_LEN));
	evt = &rec[1].events[base];
	zassert_equal((int)evt->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal_ptr(rx_pb->psdu_region_encrypted,
			  psdu_of(rx_pb) + CLEAR_LEN);
	/*
	 * What the pointer addresses, which is the half a pointer check
	 * cannot make: `fill_frame` writes 0xa0 + i across the whole
	 * PSDU, so the body begins at 0xa0 + CLEAR_LEN. Reading those
	 * octets back means the receive path put the plaintext where
	 * the region says it is, rather than leaving the ciphertext
	 * that carried them.
	 */
	{
		uint8_t expect[BODY_LEN];

		for (uint16_t i = 0; i < BODY_LEN; i++) {
			expect[i] = (uint8_t)(0xa0u + CLEAR_LEN + i);
		}
		zassert_mem_equal(rx_pb->psdu_region_encrypted,
				  expect, sizeof(expect),
				  "BUFFER_REGION_ENCRYPTED does not read back as plaintext");
	}
}

/*
 * On the receive path the declared `psdu_length` is the largest PSDU the
 * reception accepts, and a successful reception moves the end of the
 * last non-empty region to the frame it delivered. The receiver declares
 * its whole PSDU room and the transmitter sends a frame far shorter than
 * it; afterwards the buffer's `psdu_length` reads the delivered
 * plaintext, `W - M`, and the encrypted region - the last non-empty
 * one - ends at `psdu_length - F`: a region-relative range to that end
 * is well-formed and one octet past it is refused. A second frame into
 * the same partition, longer than the first, is then received whole,
 * because what a frame is measured against is the declaration and not
 * the frame that arrived before it, and the region ends with that frame
 * in turn.
 */
ZTEST(ral_crypto, test_a_successful_reception_ends_its_last_region_with_the_frame)
{
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	uint16_t declared;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	declared = fit_of(rx_pb);
	zassert_true(CLEAR_LEN + BODY_LEN + 4u < declared,
		     "the frames must be shorter than the declaration");
	zassert_equal(rx_pb->psdu_region_encrypted_size,
		      (uint16_t)(declared - CLEAR_LEN),
		      "the declaration did not size the encrypted region");
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN + BODY_LEN,
		      "the buffer does not hold the delivered length");
	zassert_equal(rx_pb->psdu_region_encrypted_size, BODY_LEN,
		      "the last region does not end with the frame");
	zassert_equal(rx_pb->psdu_region_unsecured_size, CLEAR_LEN,
		      "a region ahead of the last one moved");

	/* The region ends where the frame did. */
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &rx_ral, rx_pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			   BODY_LEN));
	zassert_equal_ptr(rx_pb->psdu_region_encrypted,
			  psdu_of(rx_pb) + CLEAR_LEN);

	/* And not one octet further. */
	base = rec[1].count;
	zassert_true(rstx_ral_buffer_ensure_available(
			     &rx_ral, rx_pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			     (uint16_t)(BODY_LEN + 1u)) < 0);
	evt = &rec[1].events[base];
	zassert_equal((int)evt->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	/* A second frame into the same partition, longer than the first,
	 * is received whole and the region ends with it. */
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	(void)tx_frame_len(true, NULL, CLEAR_LEN + BODY_LEN + 4u);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "a longer frame was refused against the first one");
	zassert_equal(rx_pb->psdu_length, CLEAR_LEN + BODY_LEN + 4u);
	zassert_equal(rx_pb->psdu_region_encrypted_size, BODY_LEN + 4u,
		      "the second frame's region does not end with it");
}

/* No range is refused for what the buffer's receptions did or did not
 * verify. The buffer here has a protected partition and has never been
 * received into, and every well-formed range over it is served: an
 * absolute range overlapping the encrypted region, a region-relative
 * one of the encrypted region, and the empty read of an authenticated
 * region - what a reception leaves in a protected region is either a
 * frame it verified or nothing it decrypted, so there is no verdict for
 * a read to wait on. The control is a range the numbered conditions DO
 * refuse, one past the PSDU's frame content, which says the command
 * still judges what it is asked. */
ZTEST(ral_crypto, test_a_protected_range_is_served_with_no_verdict_to_wait_on)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	int base;

	arm_crypto(&tx_ral);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN - 2u, 2u, 32,
			       RSTX_RAL_SUCCESS);

	base = rec[0].count;
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
			   (uint16_t)(CLEAR_LEN - 1), (uint16_t)(CLEAR_LEN + 1)),
		   "an absolute range over the protected regions was refused");
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			   pb->psdu_region_encrypted_size),
		   "the encrypted region was refused");
	zassert_ok(rstx_ral_buffer_ensure_available(
			   &tx_ral, pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 0),
		   "an empty read of the authenticated region was refused");
	for (int i = base; i < rec[0].count; i++) {
		evt = &rec[0].events[i];
		zassert_equal((int)evt->buffer_ensure_available_end.command_status,
			      (int)RSTX_RAL_SUCCESS);
	}

	base = rec[0].count;
	zassert_true(rstx_ral_buffer_ensure_available(
			     &tx_ral, pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0,
			     (uint16_t)(pb->psdu_length + 1u)) < 0);
	evt = &rec[0].events[base];
	zassert_equal((int)evt->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
}

/* A protected reception whose `W - M` - the frame less its MIC - is
 * longer than the declared `psdu_length` ends ERROR_FRAME_REJECTED,
 * ahead of the cipher, so nothing of it is decrypted: the body the
 * buffer holds is the ciphertext that arrived, as far as the
 * declaration let the reception store it.
 *
 * The control is the same frame under a declaration wide enough for
 * it - it verifies - so the refusal is the declaration's and not the
 * harness's. */
ZTEST(ral_crypto, test_a_reception_longer_than_its_partition_is_refused)
{
	static const uint16_t long_len = 64;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_packet_buffer *tx_pb;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint8_t air[32];
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	rx_pb = create_gppb(&rx_ral, big_buf, sizeof(big_buf));
	zassert_not_null(rx_pb);
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, 32,
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));

	tx_pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	zassert_not_null(tx_pb);
	(void)configure_expect(&tx_ral, tx_pb, CLEAR_LEN, 0, long_len,
			       RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < long_len; i++) {
		psdu_of(tx_pb)[i] = (uint8_t)(0xc0u + i);
	}
	tx_pb->psdu_length = long_len;
	zassert_ok(nonce_from_clear(NULL, psdu_of(tx_pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = tx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));

	rstx_sim_advance(&ether, 200000);
	last_air_copy(air, sizeof(air));

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the reception never concluded");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame longer than the declaration answered %d",
		      (int)evt->rx_schedule_end.command_status);
	zassert_mem_equal(psdu_of(rx_pb), air, sizeof(air),
			  "a frame refused for its length was decrypted");

	/* The control: the same frame under a declaration wide enough
	 * for it verifies, so the refusal above is the declaration's. */
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, long_len,
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));

	for (uint16_t i = 0; i < long_len; i++) {
		psdu_of(tx_pb)[i] = (uint8_t)(0xc0u + i);
	}
	tx_pb->psdu_length = long_len;
	params.tx_at = tx_target();
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	rstx_sim_advance(&ether, 200000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the control reception never concluded");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the control frame answered %d",
		      (int)evt->rx_schedule_end.command_status);
}

/* The key on the receive path. A partition is declared here, so the
 * partition rejection beside it is the next test's and not this one's.
 * With no key installed a reception whose partition is protected - the
 * encrypted region non-empty, or the authenticated region alone - is
 * rejected at intake and arms nothing, as its transmit twin is; the
 * unsecured partition needs no key, and its reception is accepted and
 * receives a frame. */
ZTEST(ral_crypto, test_receive_before_a_key_is_rejected)
{
	static const struct {
		uint16_t unsecured, authenticated;
	} protected_partitions[] = {
		{ CLEAR_LEN, 0 },
		{ 24, 8 },
	};
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *tx_pb;
	struct rstx_ral_rx_params rx;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	int base;

	pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	for (size_t k = 0; k < ARRAY_SIZE(protected_partitions); k++) {
		(void)configure_expect(&rx_ral, pb,
				       protected_partitions[k].unsecured,
				       protected_partitions[k].authenticated,
				       32, RSTX_RAL_SUCCESS);
		rx.rx_min_at = tx_target();
		rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
		base = rec[1].count;
		zassert_true(fixture_rx_schedule(&rx_ral, &rx) != 0,
			     "partition %u: a protected reception was "
			     "accepted with no key installed", (unsigned)k);
		expect_rejected(1, base, RSTX_RAL_CMD_RX_SCHEDULE);
	}
	base = rec[1].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[1].count, base,
		      "a rejected reception armed the radio anyway");

	/* The unsecured partition needs no key, on either node. */
	(void)configure_expect(&rx_ral, pb, 32, 0, 32, RSTX_RAL_SUCCESS);
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx),
		   "an unsecured reception was rejected for want of a key");
	tx_pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, tx_pb, 32, 0, 32, RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < 32; i++) {
		psdu_of(tx_pb)[i] = (uint8_t)(0x50u + i);
	}
	tx_pb->psdu_length = 32;
	memset(&params, 0, sizeof(params));
	params.packet = tx_pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rstx_sim_advance(&ether, 200000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the unsecured reception never concluded");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_mem_equal(psdu_of(pb), psdu_of(tx_pb), 32,
			  "the unsecured frame was not delivered");
}

/*
 * A receive with no declared partition has nowhere to put the
 * regions - the partition is what locates the encrypted region and the
 * MIC - so on a RAL that has a cipher and a key it is rejected at
 * intake and arms nothing.
 */
ZTEST(ral_crypto, test_receive_without_a_partition_is_rejected)
{
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_rx_params rx;
	int base;

	arm_crypto(&rx_ral);
	pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	rx.rx_min_at = tx_target();
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	base = rec[1].count;
	zassert_true(fixture_rx_schedule(&rx_ral, &rx) != 0);
	expect_rejected(1, base, RSTX_RAL_CMD_RX_SCHEDULE);
	base = rec[1].count;
	rstx_sim_advance(&ether, 100000);
	zassert_equal(rec[1].count, base,
		      "a rejected reception armed the radio anyway");
}

/* A cipher that fails over a frame - a backend refusing mid-operation -
 * ends the reception ERROR_DECRYPTION_FAILED, apart from the tag that
 * does not verify: nothing was verified, as opposed to something
 * failing to verify. What the engine may have recovered of the body
 * before it failed is erased with the rest. */
ZTEST(ral_crypto, test_a_cipher_failure_ends_decryption_failed)
{
	const struct rstx_ral_event *evt;
	struct rstx_ral_packet_buffer *rx_pb;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_node_set_crypto_faults(&rx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_DECRYPTION_FAILED,
		      "a cipher that failed ended %d",
		      (int)evt->rx_schedule_end.command_status);
	for (uint16_t j = CLEAR_LEN; j < CLEAR_LEN + BODY_LEN; j++) {
		zassert_equal(psdu_of(rx_pb)[j], 0u,
			      "body octet %u is 0x%02x after the cipher failed",
			      j, psdu_of(rx_pb)[j]);
	}
}

/* ---------------------------------------------------------------- */
/* What a reception the cipher never ran over reports                 */
/* ---------------------------------------------------------------- */

/*
 * A protected reception whose complete on-air PSDU is shorter than its
 * clear regions, its MIC and its FCS together ends ERROR_FRAME_REJECTED,
 * before any cipher runs. Two frames reach it and neither is hostile
 * input: a partition whose clear region is wider than the plaintext that
 * arrived, and a frame shorter than the integrity value itself.
 *
 * The short frame is put on air by a transmission over the unsecured
 * partition, which carries no tag on a RAL that has a cipher as on one
 * that has none: a protected partition's frame always has its tag behind
 * it.
 */
ZTEST(ral_crypto, test_a_frame_shorter_than_its_clear_regions_and_mic_is_rejected)
{
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx;
	struct rstx_ral_tx_params params;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);

	/* A clear prefix one octet wider than the plaintext the sender
	 * airs: the tag comes off and what is left holds no such prefix. */
	pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, pb, CLEAR_LEN + BODY_LEN + 1, 0,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame short of its clear region ended %d",
		      (int)evt->rx_schedule_end.command_status);

	/* The same frame verifies under a partition that describes it,
	 * so what failed above was the declaration and not the frame. */
	rec_reset();
	(void)arm_receive();
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame itself does not verify, so the first "
		      "verdict says nothing about the declaration");

	/* A frame shorter than the tag, from a partition that carries none. */
	rec_reset();
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, MIC_LEN - 1u, 0,
			       MIC_LEN - 1u, RSTX_RAL_SUCCESS);
	fill_frame(psdu_of(pb));
	pb->psdu_length = MIC_LEN - 1u;
	(void)arm_receive();
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "a frame shorter than the tag ended %d",
		      (int)evt->rx_schedule_end.command_status);
}

/* ---------------------------------------------------------------- */
/* A backend whose seal fails inside the counter stage                */
/* ---------------------------------------------------------------- */

/*
 * The one failure a backend can have that the platform's fault
 * injection cannot show: an engine that stops answering late, having
 * already written its output. The simulator's own cipher fault refuses
 * before the cipher writes anything at all, so every test under it is
 * consistent with a refused seal that never started.
 *
 * Where such an engine's work lands is the whole point. The contract
 * has it write its output in the port's own storage and no octet of the
 * caller's buffer, so a refusal leaves nothing of the CALLER's behind.
 * This one runs the platform's seal to completion, so the port's
 * storage holds a whole sealed frame, and then refuses: what the tests
 * below read back is a buffer nothing touched and an ether that carried
 * none of it, on a path no end event reports anything about.
 */
#define PARTIAL_BLOCK 16u

static const struct rstx_ral_crypto_backend *partial_under;
static struct rstx_ral_crypto_backend partial_crypto;

static int partial_seal(const struct rstx_ral_port *port,
			const uint8_t *nonce, const uint8_t *aad,
			uint16_t aad_len, const uint8_t *body,
			uint16_t body_len, uint16_t body_off, uint8_t mic_len,
			uint16_t committed,
			struct rstx_ral_seal_progress *progress)
{
	int rc = partial_under->seal(port, nonce, aad, aad_len, body,
				     body_len, body_off, mic_len, committed,
				     progress);

	/* The run that completes the frame refuses once it has done so;
	 * the runs ahead of it, over a frame still being committed, are
	 * answered as the platform answers them. */
	return progress->tagged ? -2 : rc;
}

static void partial_install(struct rstx_sim_node *node)
{
	zassert_true(node->port.crypto != &partial_crypto,
		     "the partial backend is already in front of this cipher");
	partial_under = node->port.crypto;
	zassert_not_null(partial_under, "this image binds no cipher to fail");
	partial_crypto = *partial_under;
	partial_crypto.seal = partial_seal;
	node->port.crypto = &partial_crypto;
}

/* What the caller wrote, which is what it gets back on every arm: the
 * backend's work went into the port's storage and no octet of the
 * caller's. */
static void expect_as_the_caller_wrote_it(const uint8_t *psdu,
					  const uint8_t *plain, uint16_t len,
					  const char *when)
{
	for (uint16_t i = 0; i < len; i++) {
		zassert_equal(psdu[i], plain[i],
			      "%s: octet %u holds %02x, expected %02x", when,
			      i, psdu[i], plain[i]);
	}
}

/*
 * A seal that could not run leaves the buffer as the CALLER wrote it,
 * on every path that closes over it, and the buffer is schedulable
 * again without a rewrite.
 *
 * The backend in front is what makes that discriminating: it completes
 * its work and then refuses, so an engine that wrote its output anywhere
 * but the port's storage would be read here rather than argued about.
 * The transmission ends with the cipher's failure and no octet of the
 * PSDU reaches the air either way.
 *
 * Both seal sites: the explicit commit, whose transmission ends right
 * after the commit's own end event, and the implicit one at intake,
 * whose transmission ends right after its ACCEPTED status.
 *
 * The explicit site is driven twice, the second time with a partial
 * commit ahead of the failing one: the octets the close returns
 * ownership over are then octets a point of commit had handed to the
 * RAL, which is the arm the Buffer Manager's restoration sentence
 * reaches squarely. This binding answers both the same way, and that
 * the two are the same answer is the fact worth asserting.
 *
 * The LENGTH is read beside the octets and it is the client's
 * throughout: no seal writes it, whatever the seal does. What says
 * nothing reached the caller's buffer is the octets, which
 * expect_as_the_caller_wrote_it reads.
 */
ZTEST(ral_crypto, test_a_seal_that_could_not_run_leaves_the_buffer_as_the_caller_wrote_it)
{
	const uint16_t body = 40;
	const uint16_t len = CLEAR_LEN + body;
	uint8_t plain[CLEAR_LEN + 40];
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_tx_params params;
	int base;

	partial_install(&tx_node);
	arm_crypto(&tx_ral);

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < len; i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}

	/* The explicit path: the cipher runs over the frame content at the
	 * covering commit. */
	memcpy(psdu_of(pb), plain, len);
	pb->psdu_length = len;
	zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = false;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	commit_ends_encryption_failed(&tx_ral, (uint16_t)(len));
	zassert_equal(pb->psdu_length, len,
		      "the refused seal moved the client's length");
	expect_as_the_caller_wrote_it(psdu_of(pb), plain, len,
				      "after the transmission ended");

	/* The implicit path: the seal runs at intake and the transmission
	 * ends right after its ACCEPTED status. */
	rec_reset();
	memcpy(psdu_of(pb), plain, len);
	pb->psdu_length = len;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	base = rec[0].count;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	expect_closed_at_once(0, base, RSTX_RAL_EVT_TX_SCHEDULE_END,
			      RSTX_RAL_ERROR_ENCRYPTION_FAILED);
	zassert_equal(pb->psdu_length, len);
	expect_as_the_caller_wrote_it(psdu_of(pb), plain, len,
				     "after the implicit transmission ended");
	rstx_sim_advance(&ether, 1000000);
	zassert_equal(rec[0].count, base + 2,
		      "the ended transmission emitted more events");
	expect_as_the_caller_wrote_it(psdu_of(pb), plain, len,
				     "once the ether has run on");

	/*
	 * The explicit path again, with the block the engine enciphers
	 * already in the RAL's ownership: a commit that names it moves
	 * the boundary over it before the covering commit's seal fails,
	 * so the octets the close returns are octets a point of commit
	 * had handed over. What this binding does is the same on both
	 * arms; what differs is whether the Buffer Manager's restoration
	 * sentence reaches them at all.
	 */
	rec_reset();
	memcpy(psdu_of(pb), plain, len);
	pb->psdu_length = len;
	params.tx_at = tx_target();
	params.packet_implicit_commit = false;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce));
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN +
						      PARTIAL_BLOCK)),
		   "the partial commit over the block the engine reaches was "
		   "refused");
	commit_ends_encryption_failed(&tx_ral, (uint16_t)(len));
	expect_as_the_caller_wrote_it(psdu_of(pb), plain, len,
				     "after a close over committed octets");
}

/* ---------------------------------------------------------------- */
/* What a seal does to the caller's buffer, and what it does not      */
/* ---------------------------------------------------------------- */

/*
 * The seal writes no octet of the caller's buffer, and what goes on air
 * is the protected octets encrypted and authenticated under the
 * transmission's nonce all the same.
 *
 * Both halves are needed and neither is enough. That the buffer is
 * unchanged is consistent with a cipher that never ran, so a listener
 * reads the frame back and authenticates it; that a listener
 * authenticates is consistent with a seal that enciphered in place, so
 * the caller's octets are compared against what it wrote.
 */
ZTEST(ral_crypto, test_the_seal_writes_no_octet_of_the_callers_buffer)
{
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *staged = NULL;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);

	rx_pb = arm_receive();
	pb = tx_frame(true, NULL);
	zassert_true(rstx_sim_node_staged_frame(&tx_node, &staged) != 0,
		     "no seal ran");
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the seal wrote the caller's octets");

	rstx_sim_advance(&ether, 100000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never concluded");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
			  "the close wrote the caller's octets");

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "the listener heard nothing");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "what went on air was not sealed");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the frame on air was not the one the caller wrote");
}

/*
 * Any region may be zero-length, so a clear region of no octets and one
 * of two is sealed: the buffer reads back exactly as the client wrote it,
 * the frame airs, and a receiver declaring the same partition verifies it
 * and delivers the body. Both ends use the nonce as a literal, since a
 * clear region of no octets has nothing to build one from. The receiver
 * asks for the data event of the first body octet at either width, and
 * that octet is plain when the event reports it, which needs no octet
 * ahead of the body.
 */
ZTEST(ral_crypto, test_a_clear_region_of_any_width_is_sealed_and_verified)
{
	static const uint16_t widths[] = {
		0u, 2u,
	};
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

	memset(nonce, 0x11, sizeof(nonce));
	for (size_t n = 0; n < ARRAY_SIZE(widths); n++) {
		const uint16_t w = widths[n];
		const uint16_t len = (uint16_t)(w + BODY_LEN);
		struct rstx_ral_packet_buffer *rx_pb;
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params params;
		const struct rstx_ral_event *evt;
		uint8_t sent[sizeof(tx_buf)];
		int base;
		int k;

		suite_before(NULL);
		arm_crypto(&tx_ral);
		arm_crypto(&rx_ral);
		fixture_nonce_set(&rx_ral, NULL, NULL);

		rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
		(void)configure_expect(&rx_ral, rx_pb, w, 0, rx_declared(rx_pb),
				       RSTX_RAL_SUCCESS);
		memset(&rx, 0, sizeof(rx));
		rx.packet = rx_pb;
		rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
		rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
		rx_trig[0] = w;
		rx.psdu_trigger_count = 1;
		rx.psdu_trigger_indexes = rx_trig;
		zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
		zassert_ok(commit_nonce(&rx_ral, nonce));

		pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
		(void)configure_expect(&tx_ral, pb, w, 0,
				       fit_of(pb),
				       RSTX_RAL_SUCCESS);
		for (uint16_t i = 0; i < len; i++) {
			psdu_of(pb)[i] = (uint8_t)(0xa0u + i);
		}
		pb->psdu_length = len;
		memcpy(sent, tx_buf, sizeof(sent));
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = true;
		zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
			   "a clear region of %u octets was not sealed", w);
		zassert_mem_equal(tx_buf, sent, sizeof(sent),
				  "the seal wrote the caller's buffer at a "
				  "clear region of %u octets", w);
		watched_pb = rx_pb;
		rstx_sim_advance(&ether, 100000);
		watched_pb = NULL;

		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "width %u: nothing received", w);
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "width %u: the frame did not verify", w);
		k = data_event_at(w);
		zassert_true(k >= 0, "width %u: no data event at the body", w);
		zassert_equal(rec[1].psdu_body_at[k][w], (uint8_t)(0xa0u + w),
			      "width %u: the first body octet was not plain at "
			      "its data event", w);
		zassert_equal(rx_pb->psdu_length, len);
		base = rec[1].count;
		zassert_ok(rstx_ral_buffer_ensure_available(
			&rx_ral, rx_pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			BODY_LEN));
		zassert_equal(
			(int)rec[1].events[base].buffer_ensure_available_end.command_status,
			(int)RSTX_RAL_SUCCESS);
		for (uint16_t i = 0; i < BODY_LEN; i++) {
			zassert_equal(rx_pb->psdu_region_encrypted[i],
				      (uint8_t)(0xa0u + w + i),
				      "width %u: body octet %u", w, i);
		}
	}
}

/*
 * A client may build a reception's nonce from the octets of its
 * authenticated region, which a data event releases as it does the plain
 * region's - the released range is read before any verdict - and commit
 * it from inside that event. A later data event releases octets of the
 * encrypted region, deciphered under that nonce, and a read of them from
 * inside it is served: they are plain by then. The frame verifies and
 * its body reads back.
 */
ZTEST(ral_crypto, test_an_authenticated_range_is_read_at_its_data_event)
{
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	int k;

	world_split(0);
	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, 0, CLEAR_LEN,
			       rx_declared(rx_pb), RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	rx_trig[0] = CLEAR_LEN + 1u;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	early_pb = rx_pb;
	early_at = CLEAR_LEN + 1u;
	watched_pb = rx_pb;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	watched_pb = NULL;

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_true(fixture_nonce_called[1],
		     "no data event released the authenticated region");
	zassert_true(early_ran, "no data event released the body");
	zassert_equal(early_status, (int)RSTX_RAL_SUCCESS,
		      "a released range of the encrypted region was refused: "
		      "%d", early_status);
	k = data_event_at(CLEAR_LEN + 1u);
	zassert_true(k >= 0);
	zassert_equal(rec[1].psdu_body_at[k][CLEAR_LEN + 1u],
		      (uint8_t)(0xa0u + CLEAR_LEN + 1u),
		      "the released body octet was not plain at its event");
	zassert_ok(rstx_ral_buffer_ensure_available(&rx_ral, rx_pb,
		RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, BODY_LEN));
	for (uint16_t i = 0; i < BODY_LEN; i++) {
		zassert_equal(rx_pb->psdu_region_encrypted[i],
			      (uint8_t)(0xa0u + CLEAR_LEN + i),
			      "body octet %u", i);
	}
}

/*
 * A transmit intake whose cipher ran and whose transmission then did
 * not open or ended at once returns the caller's PSDU as the caller
 * wrote it, with nothing to repair.
 *
 * Two shapes reach it. A seal that completed followed by an arm the
 * radio refused is REJECTED and no end event follows, because no
 * lifecycle opened. An implicit seal the engine refused is ACCEPTED and
 * ends ERROR_ENCRYPTION_FAILED before the command returns.
 * Either way the octets are the caller's, which is what makes a status
 * with no report about the buffer the right answer rather than a missing
 * one.
 */
ZTEST(ral_crypto, test_a_refused_intake_returns_the_buffer_as_the_caller_wrote_it)
{
	const uint16_t len = CLEAR_LEN + BODY_LEN;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);

	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0,
			       fit_of(pb),
			       RSTX_RAL_SUCCESS);

	for (int shape = 0; shape < 2; shape++) {
		rec_reset();
		fill_frame(psdu_of(pb));
		pb->psdu_length = len;
		zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN,
					    nonce));
		memset(&params, 0, sizeof(params));
		params.packet = pb;
		params.tx_at = tx_target();
		params.packet_implicit_commit = true;
		if (shape == 0) {
			rstx_sim_node_set_crypto_faults(
				&tx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);
		} else {
			rstx_sim_node_set_fail_arms(&tx_node, 1u);
		}
		if (shape == 0) {
			int base = rec[0].count;

			zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
				   "a transmission whose seal was refused "
				   "was refused at intake");
			expect_closed_at_once(0, base,
					      RSTX_RAL_EVT_TX_SCHEDULE_END,
					      RSTX_RAL_ERROR_ENCRYPTION_FAILED);
		} else {
			zassert_true(tx_schedule_under(&tx_ral, &params, nonce) < 0,
				     "a refused arm was accepted");
			evt = &rec[0].events[rec[0].count - 1];
			zassert_equal((int)evt->id,
				      (int)RSTX_RAL_EVT_COMMAND_STATUS,
				      "the refusal was not the last event");
			zassert_equal((int)evt->command_status.command_id,
				      (int)RSTX_RAL_CMD_TX_SCHEDULE);
			zassert_equal((int)evt->command_status.command_status,
				      (int)RSTX_RAL_REJECTED);
		}
		rstx_sim_node_set_crypto_faults(&tx_node, 0);
		rstx_sim_node_set_fail_arms(&tx_node, 0u);
		zassert_equal(pb->psdu_length, len,
			      "shape %d: the length is not the caller's",
			      shape);
		zassert_mem_equal(psdu_of(pb), plain, sizeof(plain),
				  "shape %d: the octets are not the caller's",
				  shape);
		{
			int settled = rec[0].count;

			rstx_sim_advance(&ether, 1000000);
			zassert_equal(rec[0].count, settled,
				      "shape %d: the closed intake emitted "
				      "more events", shape);
		}
	}

	/* And the buffer is schedulable again with no rewrite at all. */
	rec_reset();
	rx_pb = arm_receive();
	pb->psdu_length = len;
	zassert_ok(nonce_from_clear(NULL, psdu_of(pb), CLEAR_LEN, nonce));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_target();
	params.packet_implicit_commit = true;
	zassert_ok(tx_schedule_under(&tx_ral, &params, nonce),
		   "a buffer two closed intakes had touched was refused");
	rstx_sim_advance(&ether, 1000000);
	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "no receiver concluded over the frame");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_mem_equal(psdu_of(rx_pb), plain, len,
			  "the frame on air was not the one the caller wrote");
}

/* ------------------------------------------------------------------ */
/* The encrypted region made plain while the frame arrives             */
/* ------------------------------------------------------------------ */

/*
 * A data event whose range reaches the encrypted region is emitted
 * with that range plain - the octets of the body it reports
 * deciphered, ahead of the integrity check the conclusion takes - and
 * a read of them from inside the event is served, with no guarantee
 * and no refusal. The conclusion then deciphers the rest and the
 * frame verifies, so the prefix was not deciphered twice.
 */
ZTEST(ral_crypto, test_a_data_event_releases_its_range_plain)
{
	const uint16_t at = CLEAR_LEN + 2u;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	int k;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fill_frame(plain);

	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, rx_declared(rx_pb),
			       RSTX_RAL_SUCCESS);
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	rx_trig[0] = at;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	early_pb = rx_pb;
	early_at = at;
	watched_pb = rx_pb;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	watched_pb = NULL;

	k = data_event_at(at);
	zassert_true(k >= 0, "no data event reported the encrypted octet");
	zassert_mem_equal(rec[1].psdu_body_at[k], plain, at + 1u,
			  "the range the event reported was not plain at it");
	zassert_true(early_ran, "no read was taken from inside the event");
	zassert_equal(early_status, (int)RSTX_RAL_SUCCESS,
		      "a released range of the encrypted region was refused: %d",
		      early_status);

	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame did not verify over its deciphered prefix");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the body does not read back as the transmitter "
			  "wrote it");
}

/*
 * A data event whose range reaches the encrypted region while the nonce
 * is not committed is held back - the RAL uses no nonce it has not been
 * given, so the range cannot be made plain yet - and the commit emits
 * it: the commit's end event, then the held data event with its range
 * deciphered, then the reception it released. A reception that ends
 * with the nonce never committed emits the held event never, since its
 * range was never plain and nothing of the reception follows its end
 * event.
 */
ZTEST(ral_crypto, test_an_encrypted_range_waits_for_its_nonce)
{
	const uint16_t at = CLEAR_LEN + 2u;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_packet_buffer *tx_pb;
	struct rstx_ral_rx_params rx;
	int base;
	int k;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);
	fill_frame(plain);

	for (int arm = 0; arm < 2; arm++) {
		rec_reset();
		rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
		(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0,
				       rx_declared(rx_pb), RSTX_RAL_SUCCESS);
		memset(&rx, 0, sizeof(rx));
		rx.packet = rx_pb;
		rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
		rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
		rx_trig[0] = at;
		rx.psdu_trigger_count = 1;
		rx.psdu_trigger_indexes = rx_trig;
		zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
		tx_pb = tx_frame(true, nonce);
		watched_pb = rx_pb;
		rstx_sim_advance(&ether, 100000);

		zassert_is_null(last_of(1, RSTX_RAL_EVT_RX_DATA_AVAILABLE),
				"arm %d: the encrypted range was reported before "
				"its nonce was committed", arm);
		zassert_is_null(last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END),
				"arm %d: the frame was not held for its nonce", arm);

		base = rec[1].count;
		if (arm == 0) {
			zassert_ok(commit_nonce(&rx_ral, nonce));
			zassert_equal(rec[1].count, base + 3,
				      "the commit emitted %d events, not its end, "
				      "the held data event and the reception's",
				      rec[1].count - base);
			zassert_equal((int)rec[1].events[base].id,
				      (int)RSTX_RAL_EVT_NONCE_COMMIT_END);
			k = data_event_at(at);
			zassert_equal(k, base + 1,
				      "the held data event did not follow the "
				      "commit's end event");
			zassert_mem_equal(rec[1].psdu_body_at[k], plain, at + 1u,
					  "the held range was not plain when it "
					  "was reported");
			zassert_equal((int)rec[1].events[base + 2].id,
				      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
			zassert_equal((int)rec[1].events[base + 2]
					      .rx_schedule_end.command_status,
				      (int)RSTX_RAL_SUCCESS);
		} else {
			zassert_ok(rstx_ral_cancel(&rx_ral));
			zassert_is_null(last_of(1, RSTX_RAL_EVT_RX_DATA_AVAILABLE),
					"a reception that never committed its nonce "
					"reported the range it could not decipher");
			zassert_equal((int)last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END)
					      ->rx_schedule_end.command_status,
				      (int)RSTX_RAL_CANCELLED);
		}
		watched_pb = NULL;
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, tx_pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}

/* Schedule a reception into `pb` whose nonce is committed with the
 * command, listing `at` as its one trigger position. */
static void rx_committed_at(struct rstx_ral_packet_buffer *pb,
			    const uint8_t *nonce, uint16_t at)
{
	struct rstx_ral_rx_params rx;

	memset(&rx, 0, sizeof(rx));
	rx.packet = pb;
	rx.rx_min_at = tx_target() - ether.cfg.min_schedule_lead;
	rx.rx_max_at = tx_target() + ether.cfg.min_schedule_lead;
	rx_trig[0] = at;
	rx.psdu_trigger_count = 1;
	rx.psdu_trigger_indexes = rx_trig;
	rx.nonce = nonce;
	rx.nonce_implicit_commit = true;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
}

/*
 * A reception that does not end SUCCESS leaves no octet it decrypted
 * in `buffer_data`, whichever way it ends - here after a data event
 * deciphered part of the body. A cancellation from inside that event,
 * and a frame longer than its declaration refused at its end, both
 * leave the deciphered octets zero, the octets the RAL never
 * deciphered as they arrived, and the clear region the frame's own.
 */
ZTEST(ral_crypto, test_a_reception_that_fails_erases_what_it_deciphered)
{
	const uint16_t at = CLEAR_LEN + 5u;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint8_t air[CLEAR_LEN + BODY_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	const uint8_t *psdu;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	/* Cancelled from the data event, after its range was deciphered. */
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, rx_declared(rx_pb),
			       RSTX_RAL_SUCCESS);
	fill_frame(air);
	zassert_ok(nonce_from_clear(NULL, air, CLEAR_LEN, nonce));
	rx_committed_at(rx_pb, nonce, at);
	early_pb = rx_pb;
	early_at = at;
	early_cancel = true;
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	last_air_copy(air, sizeof(air));

	zassert_true(early_ran, "the reception was never cancelled");
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_CANCELLED);
	psdu = psdu_of(rx_pb);
	zassert_mem_equal(psdu, air, CLEAR_LEN,
			  "the clear region did not survive the cancellation");
	for (uint16_t j = CLEAR_LEN; j <= at; j++) {
		zassert_equal(psdu[j], 0u,
			      "deciphered octet %u is 0x%02x after the "
			      "cancellation", j, psdu[j]);
	}
	zassert_mem_equal(psdu + at + 1u, air + at + 1u,
			  sizeof(air) - at - 1u,
			  "an octet the RAL never deciphered was changed");

	/* Refused at its end for a length past the declaration, after the
	 * same data event deciphered part of the body. */
	early_reset();
	rec_reset();
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0,
			       CLEAR_LEN + BODY_LEN - 2u, RSTX_RAL_SUCCESS);
	rx_committed_at(rx_pb, nonce, at);
	watched_pb = rx_pb;
	(void)tx_frame(true, NULL);
	rstx_sim_advance(&ether, 100000);
	watched_pb = NULL;

	zassert_true(data_event_at(at) >= 0,
		     "no data event deciphered part of the body");
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED);
	psdu = psdu_of(rx_pb);
	for (uint16_t j = CLEAR_LEN; j <= at; j++) {
		zassert_equal(psdu[j], 0u,
			      "deciphered octet %u is 0x%02x after the "
			      "refusal", j, psdu[j]);
	}
}

/*
 * A cipher that fails deciphering a data event's range ends the
 * reception ERROR_DECRYPTION_FAILED there, the event it could not
 * make plain unemitted and the radio operation aborted, and nothing
 * it was asked to decipher is left behind.
 */
ZTEST(ral_crypto, test_a_cipher_failing_at_a_data_event_ends_decryption_failed)
{
	const uint16_t at = CLEAR_LEN + 2u;
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	const struct rstx_ral_event *evt;
	int ends = 0;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);
	{
		uint8_t plain[CLEAR_LEN + BODY_LEN];

		fill_frame(plain);
		zassert_ok(nonce_from_clear(NULL, plain, CLEAR_LEN, nonce));
	}

	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0, rx_declared(rx_pb),
			       RSTX_RAL_SUCCESS);
	rx_committed_at(rx_pb, nonce, at);
	(void)tx_frame(true, NULL);
	rstx_sim_node_set_crypto_faults(&rx_node, RSTX_SIM_CRYPTO_FAIL_CIPHER);
	rstx_sim_advance(&ether, 100000);
	rstx_sim_node_set_crypto_faults(&rx_node, 0);

	zassert_equal(data_event_at(at), -1,
		      "a range the cipher could not make plain was reported");
	for (int i = 0; i < rec[1].count; i++) {
		ends += rec[1].events[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END;
	}
	zassert_equal(ends, 1, "the reception ended %d times", ends);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_DECRYPTION_FAILED,
		      "the reception ended %d",
		      (int)evt->rx_schedule_end.command_status);
	for (uint16_t j = CLEAR_LEN; j <= at; j++) {
		zassert_equal(psdu_of(rx_pb)[j], 0u,
			      "octet %u the cipher was asked to decipher is "
			      "0x%02x", j, psdu_of(rx_pb)[j]);
	}
}

/* ------------------------------------------------------------------ */
/* The transmission armed before its seal, and a seal that takes time  */
/* ------------------------------------------------------------------ */

/* A protected frame of `len` octets, the suite's clear region with its
 * last octet moved by `tweak` - which moves the nonce built from it -
 * then the body, scheduled from tx_node at `tx_at` under the nonce of
 * its clear region; how its inputs are committed is the caller's. */
static struct rstx_ral_packet_buffer *outpace_frame(
	struct rstx_ral_tx_params *params, uint8_t *plain, uint16_t len,
	uint8_t tweak, uint64_t tx_at)
{
	struct rstx_ral_packet_buffer *pb = create_gppb(&tx_ral, tx_buf,
							sizeof(tx_buf));

	(void)configure_expect(&tx_ral, pb, CLEAR_LEN, 0, fit_of(pb),
			       RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < len; i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}
	plain[CLEAR_LEN - 1u] ^= tweak;
	memcpy(psdu_of(pb), plain, len);
	pb->psdu_length = len;
	zassert_ok(nonce_from_clear(NULL, plain, CLEAR_LEN,
				    fixture_tx_nonce_mem));
	memset(params, 0, sizeof(*params));
	params->packet = pb;
	params->tx_at = tx_at;
	params->nonce = fixture_tx_nonce_mem;
	return pb;
}

/* A reception on rx_node for the PTA `tx_at`, its nonce the one the
 * frame's clear region builds, committed with the command, listing
 * `count` trigger positions from `trig`. */
static struct rstx_ral_packet_buffer *outpace_receive(
	const uint8_t *plain, uint64_t tx_at, const uint16_t *trig,
	uint16_t count, uint8_t *nonce)
{
	struct rstx_ral_packet_buffer *rx_pb = create_gppb(&rx_ral, rx_buf,
							   sizeof(rx_buf));
	struct rstx_ral_rx_params rx;

	(void)configure_expect(&rx_ral, rx_pb, CLEAR_LEN, 0,
			       rx_declared(rx_pb), RSTX_RAL_SUCCESS);
	zassert_ok(nonce_from_clear(NULL, plain, CLEAR_LEN, nonce));
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_at;
	rx.rx_max_at = tx_at;
	for (uint16_t i = 0; i < count; i++) {
		rx_trig[i] = trig[i];
	}
	rx.psdu_trigger_count = count;
	rx.psdu_trigger_indexes = count > 0u ? rx_trig : NULL;
	rx.nonce = nonce;
	rx.nonce_implicit_commit = true;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	return rx_pb;
}

/*
 * `radioSchedulingLead` is the lead for a protected partition too - a
 * protected transmission whose packet and nonce are both committed with
 * the command, and whose `tx_at` lies exactly the readable scheduling
 * lead ahead of the intake, is accepted whatever its seal costs, and
 * goes out sealed.
 *
 * The seal is given half the lead here (rstx_sim_node_set_seal_ticks),
 * so a seal that spent the lead before the transmission is armed would
 * have the arm find a target its lead no longer covers and refuse it as
 * a radio's own late check does - a protected frame refused for the
 * size of its frame, at a lead the attribute promises.
 */
ZTEST(ral_crypto, test_a_protected_transmission_at_the_scheduling_lead_is_accepted)
{
	const uint64_t lead = rstx_ral_tx_schedule_lead(&tx_ral);
	const uint64_t tx_at = rstx_sim_now(&ether) + lead;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	int base;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);
	zassert_true(lead / 2u > 0u, "the oracle serves no scheduling lead");
	rstx_sim_node_set_seal_ticks(&tx_node, (uint32_t)(lead / 2u));

	(void)outpace_frame(&params, plain, sizeof(plain), 0u, tx_at);
	params.packet_implicit_commit = true;
	params.nonce_implicit_commit = true;
	base = rec[0].count;
	(void)rstx_ral_tx_schedule(&tx_ral, &params);
	zassert_true(rec[0].count > base, "the schedule emitted nothing");
	zassert_equal((int)rec[0].events[base].command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED,
		      "a protected transmission at the scheduling lead was "
		      "refused");

	rx_pb = outpace_receive(plain, tx_at, NULL, 0u, rx_nonce);
	watched_pb = rx_pb;
	rstx_sim_advance(&ether, 100000);
	watched_pb = NULL;

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never ended");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the transmission ended %d",
		      (int)evt->tx_schedule_end.command_status);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing was received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame did not arrive sealed and whole");
	zassert_mem_equal(psdu_of(rx_pb), plain, sizeof(plain),
			  "the frame on air was not the one the caller wrote");
}

/*
 * A protected transmission's cipher may still be running when its radio
 * starts, and one the radio would outrun is a deadline missed rather
 * than a frame sent: the port puts on air no octet the seal has not made
 * final, aborts the transmission where the radio would reach one, and
 * the transmission ends ERROR_NONCE_LATE where RAL_Nonce_Commit_Command
 * completed its inputs and ERROR_TX_DATA_LATE where its PSDU did or both
 * came with the command. Nothing of the frame reaches the receiver
 * listening for it.
 *
 * Three arms, the cipher outlasting the PTA in each. In the first both
 * inputs come with a command scheduled at the lead, so the cipher starts
 * before the ramp-up and ends after the PTA. In the other two the input
 * that completes the pair is committed one tick before the ramp-up by a
 * command whose cipher ends one tick after the PTA, so the transmission
 * starts with its cipher running and is outpaced by its own radio; on
 * this oracle every octet is due at the PTA, so the octets that run
 * produces are the ones due and not final there.
 */
ZTEST(ral_crypto, test_a_seal_the_radio_outpaces_ends_late)
{
	static const char *const what[] = {
		"both inputs with the command",
		"the nonce committed last",
		"the PSDU committed last",
	};

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	for (int arm = 0; arm < 3; arm++) {
		const uint64_t lead = rstx_ral_tx_schedule_lead(&tx_ral);
		const uint64_t tx_at = rstx_sim_now(&ether) +
				       (arm == 0 ? lead : 8u * lead);
		const enum rstx_ral_status want = (arm == 1) ?
			RSTX_RAL_ERROR_NONCE_LATE : RSTX_RAL_ERROR_TX_DATA_LATE;
		uint8_t plain[CLEAR_LEN + BODY_LEN];
		uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_packet_buffer *rx_pb;
		struct rstx_ral_tx_params params;
		const struct rstx_ral_event *evt;

		rec_reset();
		rstx_sim_node_set_seal_ticks(&tx_node, (uint32_t)(2u * lead));
		pb = outpace_frame(&params, plain, sizeof(plain), 0u, tx_at);
		params.packet_implicit_commit = arm != 2;
		params.nonce_implicit_commit = arm != 1;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params),
			   "%s: the transmission was not accepted", what[arm]);
		rx_pb = outpace_receive(plain, tx_at, NULL, 0u, rx_nonce);
		if (arm != 0) {
			rstx_sim_advance_to(&ether, tx_at -
					    ether.cfg.min_schedule_lead - 1u);
			rstx_sim_node_set_seal_ticks(&tx_node,
						     (uint32_t)(lead + 2u));
			if (arm == 1) {
				zassert_ok(rstx_ral_nonce_commit(&tx_ral));
			} else {
				zassert_ok(rstx_ral_tx_data_commit(
					&tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					(uint16_t)sizeof(plain)));
			}
			zassert_is_null(last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END),
					"%s: the transmission ended at the "
					"commit", what[arm]);
		}
		rstx_sim_advance(&ether, 100000);

		evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
		zassert_not_null(evt, "%s: the transmission never ended",
				 what[arm]);
		zassert_equal((int)evt->tx_schedule_end.command_status,
			      (int)want, "%s: the transmission ended %d",
			      what[arm],
			      (int)evt->tx_schedule_end.command_status);
		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "%s: the reception never ended",
				 what[arm]);
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_ERROR_DETECTION_TIMEOUT,
			      "%s: the receiver heard something (%d)",
			      what[arm],
			      (int)evt->rx_schedule_end.command_status);
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}

/*
 * The out-of-place seal every backend runs never puts a plaintext octet
 * of the body where it writes. It enciphers counter mode first, from the
 * caller's octets into the destination, and takes the integrity code
 * over the caller's octets afterwards, so at every block the cipher
 * computes the destination holds what it held before and ciphertext -
 * which a radio already reading it would put on air - and never the body
 * as written. The watch reads the destination at each of those blocks;
 * the order the in-place seal has to take, the plaintext copied in,
 * authenticated there and enciphered last, holds the whole body through
 * the MAC. Ciphertext matches its plaintext at an octet where the
 * keystream is zero, so the bound is a handful of coincidences rather
 * than none.
 *
 * What it computes is the construction's: the same ciphertext and tag
 * the in-place seal gives the same input. And an output that overlaps
 * its input is refused, since enciphering first would overwrite octets
 * the MAC has yet to read.
 */
ZTEST(ral_crypto, test_the_seal_never_stages_plaintext)
{
	static const uint8_t nonce[RSTX_SW_CCM_NONCE_LEN] = {
		0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
		0x23, 0x84, 0x62, 0x64, 0x33,
	};
	struct rstx_sw_ccm ctx;
	uint8_t aad[CLEAR_LEN];
	uint8_t plain[64];
	uint8_t out[sizeof(plain)];
	uint8_t inplace[sizeof(plain)];
	uint8_t mic[RSTX_SW_CCM_MIC_MAX];
	uint8_t mic_inplace[RSTX_SW_CCM_MIC_MAX];

	for (uint16_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (uint8_t)(0x5au ^ (i * 7u));
		out[i] = (uint8_t)~plain[i];
	}
	for (uint16_t i = 0; i < sizeof(aad); i++) {
		aad[i] = (uint8_t)(0xc0u + i);
	}
	rstx_sw_ccm_set_key(&ctx, test_key);

	aes_calls = 0;
	stage_watch_plain = plain;
	stage_watch_len = sizeof(plain);
	stage_watch_worst = 0;
	stage_watch_out = out;
	zassert_ok(rstx_sw_ccm_seal_to(&ctx, nonce, aad, sizeof(aad), plain,
				       out, sizeof(out), sizeof(mic), mic));
	stage_watch_out = NULL;
	zassert_true(aes_calls > 0u, "the watch saw no block computed");
	zassert_true(stage_watch_worst <= 2u,
		     "the destination held %u plaintext octets of %u at a "
		     "block the seal computed", stage_watch_worst,
		     (unsigned int)sizeof(plain));

	memcpy(inplace, plain, sizeof(inplace));
	zassert_ok(rstx_sw_ccm_seal(&ctx, nonce, aad, sizeof(aad), inplace,
				    sizeof(inplace), sizeof(mic_inplace),
				    mic_inplace));
	zassert_mem_equal(out, inplace, sizeof(out),
			  "the out-of-place ciphertext is not the "
			  "construction's");
	zassert_mem_equal(mic, mic_inplace, sizeof(mic),
			  "the out-of-place tag is not the construction's");

	zassert_equal(rstx_sw_ccm_seal_to(&ctx, nonce, aad, sizeof(aad),
					  plain, plain, sizeof(plain),
					  sizeof(mic), mic), -1,
		      "an output over its own input was sealed");
}

/* ------------------------------------------------------------------ */
/* The cipher run at every commit                                      */
/* ------------------------------------------------------------------ */

/*
 * A protected transmission's cipher runs at every commit, over what that
 * commit made available and nothing past it. The frame - a clear region
 * of plain and authenticated octets and a body of 40 - is committed in
 * four steps with its nonce committed with the command: into the clear
 * region, past it into the body, further into the body, and to its end.
 * After each commit the port holds exactly the octets committed, the
 * clear ones as written and the body's as ciphertext, and the tag only
 * after the last. Before each commit the client rewrites every octet it
 * has not committed yet, which is its own to write. The frame that airs
 * carries each octet as it stood at its commit, under a tag over those
 * values, so the receiver verifies it and reads them back; a cipher that
 * read an octet before its commit would have put the earlier value on
 * air, or taken the tag over it, and the receiver would refuse the frame
 * or read back what the client overwrote.
 */
ZTEST(ral_crypto, test_each_commit_seals_what_it_commits_and_nothing_after)
{
	const uint16_t len = CLEAR_LEN + 40u;
	const uint16_t steps[] = {
		CLEAR_LEN - 3u, CLEAR_LEN + 5u, CLEAR_LEN + 21u, CLEAR_LEN + 40u,
	};
	uint8_t plain[CLEAR_LEN + 40u];
	uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	struct rstx_ral_rx_params rx;
	const struct rstx_ral_event *evt;
	const uint8_t *staged = NULL;
	uint64_t tx_at;
	uint16_t done = 0u;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);
	pb = create_gppb(&tx_ral, tx_buf, sizeof(tx_buf));
	(void)configure_expect(&tx_ral, pb, 2u, CLEAR_LEN - 2u, fit_of(pb),
			       RSTX_RAL_SUCCESS);
	rx_pb = create_gppb(&rx_ral, rx_buf, sizeof(rx_buf));
	(void)configure_expect(&rx_ral, rx_pb, 2u, CLEAR_LEN - 2u,
			       rx_declared(rx_pb), RSTX_RAL_SUCCESS);
	for (uint16_t i = 0; i < len; i++) {
		plain[i] = (uint8_t)(0xa0u + i);
	}
	memcpy(psdu_of(pb), plain, len);
	pb->psdu_length = len;
	zassert_ok(nonce_from_clear(NULL, plain, CLEAR_LEN,
				    fixture_tx_nonce_mem));
	memcpy(rx_nonce, fixture_tx_nonce_mem, sizeof(rx_nonce));

	tx_at = tx_target();
	memset(&rx, 0, sizeof(rx));
	rx.packet = rx_pb;
	rx.rx_min_at = tx_at;
	rx.rx_max_at = tx_at;
	rx.nonce = rx_nonce;
	rx.nonce_implicit_commit = true;
	zassert_ok(fixture_rx_schedule(&rx_ral, &rx));
	memset(&params, 0, sizeof(params));
	params.packet = pb;
	params.tx_at = tx_at;
	params.packet_implicit_commit = false;
	params.nonce = fixture_tx_nonce_mem;
	params.nonce_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));

	for (size_t k = 0; k < ARRAY_SIZE(steps); k++) {
		uint16_t want;

		for (uint16_t i = done; i < len; i++) {
			plain[i] = (uint8_t)(plain[i] ^ (0x5au + k));
			psdu_of(pb)[i] = plain[i];
		}
		zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
						   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
						   steps[k]));
		done = steps[k];
		want = (done == len) ? (uint16_t)(len + MIC_LEN) : done;
		zassert_equal(rstx_sim_node_staged_frame(&tx_node, &staged),
			      want, "after the commit to %u the port holds %u "
			      "octets", done,
			      rstx_sim_node_staged_frame(&tx_node, &staged));
		zassert_mem_equal(staged, plain, MIN(done, CLEAR_LEN),
				  "the clear octets committed to %u are not "
				  "as written", done);
		if (done > CLEAR_LEN) {
			zassert_true(memcmp(staged + CLEAR_LEN,
					    plain + CLEAR_LEN,
					    done - CLEAR_LEN) != 0,
				     "the body committed to %u is in clear",
				     done);
		}
	}
	rstx_sim_advance(&ether, 100000);

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt, "the transmission never ended");
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the transmission ended %d",
		      (int)evt->tx_schedule_end.command_status);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing was received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame does not verify over the octets as committed "
		      "(%d)", (int)evt->rx_schedule_end.command_status);
	zassert_mem_equal(psdu_of(rx_pb), plain, len,
			  "the frame on air is not the one committed");
}

/*
 * A protected transmission's octets are judged at their own deadline,
 * as an unprotected transmission's are, and not all at the instant its
 * radio starts. On this oracle every octet's deadline is the PTA, where
 * its ether composes the frame, so octets committed after the radio has
 * started and before the PTA are in time, and so is the integrity code
 * their commit completes. Three arms, the nonce committed with the
 * command: the whole frame content committed just after the ramp-up has
 * begun, and its first half before the ramp-up with the rest one tick
 * before the PTA, each frame airing whole and verifying; and the rest
 * one tick after the PTA, which finds the transmission ended
 * ERROR_TX_DATA_LATE with nothing on air and is refused for want of an
 * active command.
 */
ZTEST(ral_crypto, test_protected_octets_committed_after_the_start_are_in_time)
{
	static const char *const what[] = {
		"all of it just after the start",
		"the rest one tick before the PTA",
		"the rest one tick after the PTA",
	};

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	for (int arm = 0; arm < 3; arm++) {
		const uint16_t len = CLEAR_LEN + BODY_LEN;
		const uint64_t lead = ether.cfg.min_schedule_lead;
		const uint64_t tx_at = tx_target();
		uint8_t plain[CLEAR_LEN + BODY_LEN];
		uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_packet_buffer *rx_pb;
		struct rstx_ral_tx_params params;
		const struct rstx_ral_event *evt;
		int base;

		rec_reset();
		pb = outpace_frame(&params, plain, len, 0u, tx_at);
		params.packet_implicit_commit = false;
		params.nonce_implicit_commit = true;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
		rx_pb = outpace_receive(plain, tx_at, NULL, 0u, rx_nonce);
		if (arm == 0) {
			rstx_sim_advance_to(&ether, tx_at - lead + 1u);
			base = rec[0].count;
			zassert_ok(rstx_ral_state_get(&tx_ral));
			zassert_equal((int)rec[0].events[base].state_get_end
					      .ral_state,
				      (int)RSTX_RAL_STATE_RUNNING,
				      "the commit is not after the start");
			zassert_ok(rstx_ral_tx_data_commit(
				&tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
		} else {
			rstx_sim_advance_to(&ether, tx_at - lead - 1u);
			zassert_ok(rstx_ral_tx_data_commit(
				&tx_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				(uint16_t)(len / 2u)));
			rstx_sim_advance_to(&ether, arm == 1 ? tx_at - 1u :
							       tx_at + 1u);
			zassert_equal(rstx_ral_tx_data_commit(
					      &tx_ral,
					      RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					      len),
				      arm == 1 ? 0 :
						 -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
				      "%s: the last commit answered otherwise",
				      what[arm]);
		}
		rstx_sim_advance(&ether, 100000);

		evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
		zassert_not_null(evt, "%s: the transmission never ended",
				 what[arm]);
		zassert_equal((int)evt->tx_schedule_end.command_status,
			      (int)(arm == 2 ? RSTX_RAL_ERROR_TX_DATA_LATE :
					       RSTX_RAL_SUCCESS),
			      "%s: the transmission ended %d", what[arm],
			      (int)evt->tx_schedule_end.command_status);
		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "%s: the reception never ended",
				 what[arm]);
		if (arm == 2) {
			zassert_equal((int)evt->rx_schedule_end.command_status,
				      (int)RSTX_RAL_ERROR_DETECTION_TIMEOUT,
				      "%s: the receiver heard something (%d)",
				      what[arm],
				      (int)evt->rx_schedule_end.command_status);
		} else {
			zassert_equal((int)evt->rx_schedule_end.command_status,
				      (int)RSTX_RAL_SUCCESS,
				      "%s: the frame did not arrive sealed and "
				      "whole (%d)", what[arm],
				      (int)evt->rx_schedule_end.command_status);
			zassert_mem_equal(psdu_of(rx_pb), plain, len, "%s",
					  what[arm]);
		}
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}

/*
 * How far a transmission's cipher got - the integrity code's chain, the
 * body octets enciphered, the tag, and the keystream block carried from
 * one run to the next - belongs to that transmission and is gone at its
 * close. A transmission committed part of the way into its body,
 * mid-block, so that a chain and a keystream block are carried, is
 * cancelled; the next transmission, of a frame whose clear region and so
 * whose nonce differ, airs a frame the receiver verifies and reads back
 * as written. Carried into it, the chain would be one begun under the
 * other nonce and the keystream block one computed under it, and the
 * frame would not verify.
 */
ZTEST(ral_crypto, test_a_transmission_starts_its_cipher_from_nothing)
{
	const uint16_t len = CLEAR_LEN + BODY_LEN;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *pb;
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	const uint8_t *staged = NULL;
	uint64_t tx_at;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	pb = outpace_frame(&params, plain, len, 0u, tx_target());
	params.packet_implicit_commit = false;
	params.nonce_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN + 5u)));
	zassert_equal(rstx_sim_node_staged_frame(&tx_node, &staged),
		      (uint16_t)(CLEAR_LEN + 5u),
		      "the first transmission's cipher did not run part-way");
	zassert_ok(rstx_ral_cancel(&tx_ral));
	zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));

	tx_at = tx_target();
	pb = outpace_frame(&params, plain, len, 0x3cu, tx_at);
	params.packet_implicit_commit = true;
	params.nonce_implicit_commit = true;
	rx_pb = outpace_receive(plain, tx_at, NULL, 0u, rx_nonce);
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the second transmission ended %d",
		      (int)evt->tx_schedule_end.command_status);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing was received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the second frame did not verify (%d): it was sealed "
		      "with what the first one left",
		      (int)evt->rx_schedule_end.command_status);
	zassert_mem_equal(psdu_of(rx_pb), plain, len);
}

/*
 * Commits a few octets apart inside one keystream block of the encrypted
 * region compute that block once between them. With the nonce committed
 * with the command, the frame is committed three octets, six and nine
 * octets into its body: the first commit computes the body's first
 * keystream block, and the two after it take it from the block the
 * transmission carries, so they cost no block of their own - where
 * computing it again per commit costs one each - and none of the three
 * completes a block of the integrity code's input. The frame then
 * completes, airs and verifies.
 */
ZTEST(ral_crypto, test_commits_through_one_keystream_block_compute_it_once)
{
	const uint16_t len = CLEAR_LEN + BODY_LEN;
	uint8_t plain[CLEAR_LEN + BODY_LEN];
	uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	uint64_t tx_at = tx_target();
	uint32_t first;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);
	(void)outpace_frame(&params, plain, len, 0u, tx_at);
	params.packet_implicit_commit = false;
	params.nonce_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rx_pb = outpace_receive(plain, tx_at, NULL, 0u, rx_nonce);

	first = aes_calls;
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN + 3u)));
	zassert_equal(aes_calls - first, 1u,
		      "the first commit into the block computed %u blocks, "
		      "not its keystream block alone", aes_calls - first);
	first = aes_calls;
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN + 6u)));
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
					   (uint16_t)(CLEAR_LEN + 9u)));
	zassert_equal(aes_calls - first, 0u,
		      "the commits after the first computed %u blocks between "
		      "them inside a block the transmission carried",
		      aes_calls - first);
	zassert_ok(rstx_ral_tx_data_commit(&tx_ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, len));
	rstx_sim_advance(&ether, 100000);

	evt = last_of(0, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the transmission ended %d",
		      (int)evt->tx_schedule_end.command_status);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt);
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the frame did not verify (%d)",
		      (int)evt->rx_schedule_end.command_status);
	zassert_mem_equal(psdu_of(rx_pb), plain, len);
}

/* ------------------------------------------------------------------ */
/* The keystream block a reception carries between its data events    */
/* ------------------------------------------------------------------ */

/*
 * Data events reporting octets of one keystream block of the encrypted
 * region compute that block once between them. Four events, at body
 * octets 14 and 15 of the first block and 16 and 17 of the second: the
 * first computes the first block, which the second takes from the
 * carry, and the third computes the second block, which the fourth
 * takes from the carry - one block computed between the first event
 * and the last, where recomputing a block per event costs three. The
 * frame still verifies and reads back as it was written.
 */
ZTEST(ral_crypto, test_data_events_through_one_block_compute_it_once)
{
	const uint16_t len = CLEAR_LEN + 32u;
	const uint16_t trig[] = {
		CLEAR_LEN + 14u, CLEAR_LEN + 15u, CLEAR_LEN + 16u,
		CLEAR_LEN + 17u,
	};
	uint8_t plain[CLEAR_LEN + 32u];
	uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_packet_buffer *rx_pb;
	struct rstx_ral_tx_params params;
	const struct rstx_ral_event *evt;
	int first, last;

	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	(void)outpace_frame(&params, plain, len, 0u, tx_target());
	rx_pb = outpace_receive(plain, params.tx_at, trig, ARRAY_SIZE(trig),
				rx_nonce);
	params.packet_implicit_commit = true;
	params.nonce_implicit_commit = true;
	zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
	rstx_sim_advance(&ether, 100000);

	first = data_event_at(trig[0]);
	last = data_event_at(trig[ARRAY_SIZE(trig) - 1u]);
	zassert_true(first >= 0 && last > first,
		     "the data events were not reported (%d, %d)", first,
		     last);
	zassert_equal(rec[1].aes_at[last] - rec[1].aes_at[first], 1u,
		      "the events after the first computed %u blocks between "
		      "them, not 1",
		      rec[1].aes_at[last] - rec[1].aes_at[first]);
	evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_not_null(evt, "nothing was received");
	zassert_equal((int)evt->rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS, "the frame did not verify");
	zassert_mem_equal(psdu_of(rx_pb), plain, len,
			  "the frame does not read back as it was written");
}

/*
 * The carried block belongs to the reception it was computed for and
 * goes when that reception closes. Two receptions in a row under two
 * nonces, each with a data event inside the body's first block: the
 * second takes nothing from the first's carry, so its range is plain
 * under its own nonce at its event and its frame verifies. A block left
 * over from the first reception has the counter the second one asks for
 * and the first nonce's keystream, so it would decipher the second
 * frame's range into octets nobody wrote.
 */
ZTEST(ral_crypto, test_a_carried_block_does_not_outlive_its_reception)
{
	arm_crypto(&tx_ral);
	arm_crypto(&rx_ral);
	fixture_nonce_set(&rx_ral, NULL, NULL);

	for (int f = 0; f < 2; f++) {
		const uint16_t at = (uint16_t)(CLEAR_LEN + 2u + f);
		uint8_t plain[CLEAR_LEN + BODY_LEN];
		uint8_t rx_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
		struct rstx_ral_packet_buffer *pb;
		struct rstx_ral_packet_buffer *rx_pb;
		struct rstx_ral_tx_params params;
		const struct rstx_ral_event *evt;
		int k;

		rec_reset();
		pb = outpace_frame(&params, plain, sizeof(plain),
				   f == 0 ? 0u : 0x5au, tx_target());
		rx_pb = outpace_receive(plain, params.tx_at, &at, 1u,
					rx_nonce);
		params.packet_implicit_commit = true;
		params.nonce_implicit_commit = true;
		zassert_ok(rstx_ral_tx_schedule(&tx_ral, &params));
		watched_pb = rx_pb;
		rstx_sim_advance(&ether, 100000);
		watched_pb = NULL;

		k = data_event_at(at);
		zassert_true(k >= 0, "frame %d: no data event", f);
		zassert_mem_equal(rec[1].psdu_body_at[k], plain, at + 1u,
				  "frame %d: the range was not plain under its "
				  "own nonce", f);
		evt = last_of(1, RSTX_RAL_EVT_RX_SCHEDULE_END);
		zassert_not_null(evt, "frame %d: nothing was received", f);
		zassert_equal((int)evt->rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "frame %d: the frame did not verify", f);
		zassert_ok(rstx_ral_buffer_delete(&tx_ral, pb));
		zassert_ok(rstx_ral_buffer_delete(&rx_ral, rx_pb));
	}
}
