/*
 * Nonce conformance: the `nonce` parameter of a transmission and of a
 * reception, its commit through `RAL_Nonce_Commit_Command`, and the
 * reception that awaits that commit (ral-executor.md). Assertions read
 * public command events, buffer data and radio outcomes.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include <zephyr/ztest.h>
#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

#define NONCE_CLEAR 8
#define NONCE_BODY 12
#define NONCE_PLAIN (NONCE_CLEAR + NONCE_BODY)
/* Ticks from a schedule to its transmission's PTA, and the simulator's
 * default scheduling lead the ramp-up starts that far ahead of it: the
 * radio starts NONCE_TX_AHEAD - NONCE_LEAD ticks after the schedule. */
#define NONCE_TX_AHEAD 1000u
#define NONCE_LEAD 640u

static struct rstx_sim_ether nonce_ether;
static struct rstx_sim_node nonce_nodes[2];
static struct rstx_ral nonce_rals[2];
static struct rstx_ral_packet_buffer *nonce_packets[2];
/* The PSDU trigger indexes a test lists; the request points at it. */
static uint16_t rx_trig[8];
static uint8_t nonce_buffers[2][64];
/* The nonce a transmission and a reception reference: memory the RAL
 * reads at the nonce's commit, unchanged from there to the operation's
 * end event unless a test says otherwise. */
static uint8_t nonce_value[RSTX_RAL_CRYPTO_NONCE_LEN];
/* A reception's own nonce memory, for a test whose receiver writes it
 * at a different instant from the transmitter's. */
static uint8_t nonce_rx_mem[RSTX_RAL_CRYPTO_NONCE_LEN];
static const uint8_t nonce_key[RSTX_RAL_CRYPTO_KEY_LEN] = { 1, 2, 3, 4 };
static const struct rstx_ral_crypto_backend *nonce_backend;
static struct rstx_ral_crypto_backend nonce_spy;
static unsigned int nonce_seals, nonce_verifies;
/* At the reception's next data event, write `nonce_value` into
 * nonce_rx_mem and commit it: the order a client building the nonce
 * out of the octets that event announces has. */
static bool nonce_commit_on_data;
static bool nonce_tx_from_end, nonce_cancel_on_commit;
static struct rstx_ral_port_ops nonce_intake_spy_ops;
static const struct rstx_ral_port_ops *nonce_intake_real_ops;
static bool nonce_intake_armed;
static int nonce_intake_commit_status;
static struct {
	struct rstx_ral_event last;
	struct rstx_ral_event rx_end;
	struct rstx_ral_event tx_end;
	struct rstx_ral_event commit_end;
	unsigned int rx_count, tx_count, data_count, commit_count;
	/* Every event this node emitted, so a test can read that a call
	 * emitted none. */
	unsigned int events;
	/* The order the last nonce commit's end event and the
	 * operation end after it arrived in. */
	unsigned int commit_seq, tx_seq, rx_seq;
} nonce_record[2];

static int nonce_node_index(const struct rstx_ral *ral)
{
	return ral == &nonce_rals[0] ? 0 : 1;
}

/* One `RAL_Nonce_Commit_Command`, whose end event carries `status`. */
static void nonce_commit_expect(int node, enum rstx_ral_status status)
{
	unsigned int commits = nonce_record[node].commit_count;
	int result = rstx_ral_nonce_commit(&nonce_rals[node]);

	zassert_equal(nonce_record[node].commit_count, commits + 1U,
		      "the nonce commit emitted no end event");
	zassert_equal(nonce_record[node].commit_end.nonce_commit_end.command_status,
		      status, "the nonce commit ended %d",
		      nonce_record[node].commit_end.nonce_commit_end.command_status);
	zassert_equal(result, status == RSTX_RAL_SUCCESS ? 0 : -(int)status);
}

/* A protected transmission of the node's buffer under `nonce_value`,
 * committed with the command unless a test clears the flag. */
static struct rstx_ral_tx_params nonce_tx_params(int node, bool implicit)
{
	struct rstx_ral_tx_params params = {
		.packet = nonce_packets[node],
		.tx_at = rstx_sim_now(&nonce_ether) + NONCE_TX_AHEAD,
		.packet_implicit_commit = implicit,
		.nonce = nonce_value,
		.nonce_implicit_commit = true,
	};

	return params;
}

/* A protected reception of the node's buffer under `nonce_value`,
 * committed with the command unless a test clears the flag. */
static struct rstx_ral_rx_params nonce_rx_params(int node)
{
	struct rstx_ral_rx_params params = {
		.packet = nonce_packets[node],
		.rx_min_at = rstx_sim_now(&nonce_ether) + 800,
		.rx_max_at = rstx_sim_now(&nonce_ether) + 2000,
		.frame_timeout = 10000,
		.nonce = nonce_value,
		.nonce_implicit_commit = true,
	};

	return params;
}

static void nonce_record_event(struct rstx_ral *ral,
			       const struct rstx_ral_event *event, void *unused)
{
	int node = nonce_node_index(ral);

	ARG_UNUSED(unused);
	nonce_record[node].last = *event;
	nonce_record[node].events++;
	if (event->id == RSTX_RAL_EVT_NONCE_COMMIT_END) {
		nonce_record[node].commit_end = *event;
		nonce_record[node].commit_count++;
		nonce_record[node].commit_seq = nonce_record[node].events;
		if (nonce_cancel_on_commit) {
			nonce_cancel_on_commit = false;
			zassert_ok(rstx_ral_cancel(ral));
		}
	}
	if (event->id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
		nonce_record[node].rx_end = *event;
		nonce_record[node].rx_count++;
		nonce_record[node].rx_seq = nonce_record[node].events;
	} else if (event->id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
		nonce_record[node].tx_end = *event;
		nonce_record[node].tx_count++;
		nonce_record[node].tx_seq = nonce_record[node].events;
		if (nonce_tx_from_end) {
			struct rstx_ral_tx_params tx = nonce_tx_params(node, true);

			/* The next transmission, from inside the end of the
			 * last: its nonce is its own to commit. */
			nonce_tx_from_end = false;
			tx.nonce_implicit_commit = false;
			zassert_ok(rstx_ral_tx_schedule(ral, &tx));
			nonce_commit_expect(node, RSTX_RAL_SUCCESS);
		}
	} else if (event->id == RSTX_RAL_EVT_RX_DATA_AVAILABLE) {
		nonce_record[node].data_count++;
		if (nonce_commit_on_data) {
			/* The client has been told the octets are there, builds
			 * the nonce into the memory the reception references
			 * and commits it from this callback. */
			nonce_commit_on_data = false;
			zassert_equal(nonce_verifies, 0,
				      "the cipher ran before the nonce commit");
			memcpy(nonce_rx_mem, nonce_value, sizeof(nonce_rx_mem));
			nonce_commit_expect(node, RSTX_RAL_SUCCESS);
		}
	}
}

/* The port's clock, with one nonce commit issued from inside the first
 * call a schedule's intake makes to it. */
static rstx_ral_instant_t nonce_intake_time_now(const struct rstx_ral_port *port)
{
	if (nonce_intake_armed) {
		nonce_intake_armed = false;
		nonce_intake_commit_status =
			rstx_ral_nonce_commit(&nonce_rals[0]);
	}
	return nonce_intake_real_ops->time_now(port);
}

static int nonce_spy_seal(const struct rstx_ral_port *port, const uint8_t *nonce,
	const uint8_t *aad, uint16_t aad_len, const uint8_t *body,
	uint16_t body_len, uint16_t body_off, uint8_t mic_len,
	uint16_t committed, struct rstx_ral_seal_progress *progress)
{
	nonce_seals++;
	return nonce_backend->seal(port, nonce, aad, aad_len, body, body_len,
				   body_off, mic_len, committed, progress);
}

static int nonce_spy_unseal(const struct rstx_ral_port *port, const uint8_t *nonce,
	const uint8_t *aad, uint16_t aad_len, uint8_t *body, uint16_t body_len,
	uint16_t body_plain, const uint8_t *mic, uint8_t mic_len)
{
	if (port->ctx == &nonce_nodes[1]) {
		nonce_verifies++;
	}
	return nonce_backend->unseal(port, nonce, aad, aad_len, body, body_len,
				     body_plain, mic, mic_len);
}

/* Every test starts here at a PSDU offset of zero; one starts again at a
 * nonzero offset, so the octets are filled where the PSDU sits and the
 * octets before it are set apart from every PSDU octet. The frame's
 * NONCE_CLEAR clear octets are `plain` octets of plain region and the
 * rest authenticated, which a RAL that has a cipher supports on every
 * PHY. */
static void nonce_setup_on(uint16_t psdu_offset, uint16_t plain)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = psdu_offset;
	cfg.buffer_space_margin = psdu_offset;
	rstx_sim_ether_init(&nonce_ether, &cfg);
	memset(nonce_record, 0, sizeof(nonce_record));
	memset(nonce_buffers, 0, sizeof(nonce_buffers));
	memset(nonce_value, 0, sizeof(nonce_value));
	memset(nonce_rx_mem, 0, sizeof(nonce_rx_mem));
	nonce_seals = nonce_verifies = 0;
	nonce_commit_on_data = false;
	nonce_tx_from_end = nonce_cancel_on_commit = false;
	nonce_intake_armed = false;
	for (int i = 0; i < 2; i++) {
		struct rstx_sim_node *node = &nonce_nodes[i];

		(void)rstx_sim_node_init(node, &nonce_ether);
		if (i == 0) {
			nonce_backend = node->port.crypto;
			nonce_spy = *nonce_backend;
			nonce_spy.seal = nonce_spy_seal;
			nonce_spy.unseal = nonce_spy_unseal;
		}
		node->port.crypto = &nonce_spy;
		zassert_ok(rstx_ral_init(&nonce_rals[i], &node->port,
			nonce_record_event, NULL));
		zassert_ok(rstx_ral_crypto_configure_key(&nonce_rals[i], nonce_key,
							 sizeof(nonce_key)));
		zassert_ok(rstx_ral_buffer_create(&nonce_rals[i],
			RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
			nonce_buffers[i], sizeof(nonce_buffers[i])));
		nonce_packets[i] = nonce_record[i].last.buffer_create_end.packet_buffer;
		zassert_not_null(nonce_packets[i]);
		zassert_ok(rstx_ral_buffer_configure_regions(&nonce_rals[i],
			nonce_packets[i], plain, NONCE_CLEAR - plain,
			NONCE_PLAIN));
		for (int j = 0; j < psdu_offset; j++) {
			nonce_buffers[i][j] = (uint8_t)(0xa0 + j);
		}
		for (int j = 0; j < NONCE_PLAIN; j++) {
			nonce_buffers[i][psdu_offset + j] = (uint8_t)(0x40 + j);
		}
		zassert_ok(rstx_ral_state_wakeup(&nonce_rals[i]));
	}
	memcpy(nonce_value, nonce_buffers[0] + psdu_offset, NONCE_CLEAR);
}

static void nonce_setup(uint16_t psdu_offset)
{
	nonce_setup_on(psdu_offset, NONCE_CLEAR);
}

static void nonce_before(void *unused)
{
	ARG_UNUSED(unused);
	nonce_setup(0);
}

/* A covering commit whose seal could not run: the commit marks its
 * octets and reports SUCCESS, and the transmission then ends
 * ERROR_ENCRYPTION_FAILED as the last event before the command returns. */
static void nonce_commit_ends_encryption_failed(int node, uint16_t until)
{
	unsigned int ends = nonce_record[node].tx_count;

	zassert_ok(rstx_ral_tx_data_commit(&nonce_rals[node],
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, until),
		   "the covering commit did not report its own SUCCESS");
	zassert_equal(nonce_record[node].tx_count, ends + 1U,
		      "the transmission did not end at its covering commit");
	zassert_equal(nonce_record[node].last.id,
		      RSTX_RAL_EVT_TX_SCHEDULE_END,
		      "the transmission's end did not follow the commit's");
	zassert_equal(nonce_record[node].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_ERROR_ENCRYPTION_FAILED);
	zassert_true(rstx_ral_tx_data_commit(&nonce_rals[node],
					     RSTX_RAL_BUFFER_REGION_ABSOLUTE, until) < 0,
		     "a commit found the ended transmission still active");
}

/* A transmission whose PSDU is committed with the command and whose
 * nonce is to be committed through `RAL_Nonce_Commit_Command`, never
 * committed: it is armed, reaches its deadline with its nonce not
 * committed, and ends ERROR_NONCE_LATE with no engine run.
 * This is how a test reads that a nonce an earlier command committed
 * was not carried into this one. */
static void nonce_tx_ends_late(int node)
{
	struct rstx_ral_tx_params tx = nonce_tx_params(node, true);
	unsigned int ends = nonce_record[node].tx_count;
	unsigned int seals = nonce_seals;

	tx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[node], &tx));
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_record[node].tx_count, ends + 1U,
		      "the transmission never ended");
	zassert_equal(nonce_record[node].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_ERROR_NONCE_LATE,
		      "a transmission whose nonce was never committed ended %d",
		      nonce_record[node].tx_end.tx_schedule_end.command_status);
	zassert_equal(nonce_seals, seals,
		      "a transmission with no committed nonce reached the engine");
}

/* A reception on node 1 under `nonce_value`, committed with the
 * command, and a transmission on node 0 under the same nonce, committed
 * with the command; the ether runs past both. */
static void nonce_run_pair(void)
{
	struct rstx_ral_rx_params rx = nonce_rx_params(1);
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);

	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	rstx_sim_advance(&nonce_ether, 20000);
}

ZTEST_SUITE(ral_nonce, NULL, NULL, nonce_before, NULL, NULL);

/* ---------------------------------------------------------------- */
/* RAL_Nonce_Commit_Command                                           */
/* ---------------------------------------------------------------- */

/*
 * With neither scheduling command active the nonce commit is
 * ERROR_NOT_ALLOWED - in SLEEP, in IDLE, and after a transmission and a
 * reception have each ended - and it commits nothing in advance: a
 * transmission scheduled after it, whose nonce is to be committed
 * through the command, still owes its own commit, which succeeds, and
 * one that never makes it ends ERROR_NONCE_LATE.
 */
ZTEST(ral_nonce, test_a_nonce_commit_with_no_scheduling_command_is_not_allowed)
{
	struct rstx_ral_tx_params tx;

	zassert_ok(rstx_ral_state_sleep(&nonce_rals[0]));
	nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_ok(rstx_ral_state_wakeup(&nonce_rals[0]));
	nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);

	nonce_run_pair();
	zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);
	nonce_commit_expect(1, RSTX_RAL_ERROR_NOT_ALLOWED);

	nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);
	tx = nonce_tx_params(0, true);
	tx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	nonce_commit_expect(0, RSTX_RAL_SUCCESS);
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS);

	nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);
	nonce_tx_ends_late(0);
}

/*
 * A nonce committed with the command is committed from the acceptance, so
 * a nonce commit finds it ERROR_NONCE_ALREADY_COMMITTED, PENDING and
 * RUNNING alike; one to be committed through the command is committed by
 * the first, which reports SUCCESS, and the second finds it already
 * committed. A reception's nonce is committed the same two ways.
 */
ZTEST(ral_nonce, test_a_committed_nonce_stays_committed_until_the_end)
{
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);
	struct rstx_ral_rx_params rx;

	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	nonce_commit_expect(0, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	rstx_sim_advance(&nonce_ether, NONCE_TX_AHEAD - NONCE_LEAD + 1u);
	zassert_ok(rstx_ral_state_get(&nonce_rals[0]));
	zassert_equal(nonce_record[0].last.state_get_end.ral_state,
		      RSTX_RAL_STATE_RUNNING);
	nonce_commit_expect(0, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS);

	tx = nonce_tx_params(0, true);
	tx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	nonce_commit_expect(0, RSTX_RAL_SUCCESS);
	nonce_commit_expect(0, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	zassert_ok(rstx_ral_cancel(&nonce_rals[0]));

	rx = nonce_rx_params(1);
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	nonce_commit_expect(1, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
	rx = nonce_rx_params(1);
	rx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	nonce_commit_expect(1, RSTX_RAL_SUCCESS);
	nonce_commit_expect(1, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
}

/*
 * The nonce commit fails for no reason but the two the command names.
 * A transmission over the unsecured partition, which takes no nonce,
 * and one given no nonce at all are committed by it as any other is,
 * SUCCESS; so is a reception over the unsecured partition given no
 * nonce.
 */
ZTEST(ral_nonce, test_a_nonce_commit_fails_for_no_other_reason)
{
	struct rstx_ral_tx_params tx;
	struct rstx_ral_rx_params rx;

	zassert_ok(rstx_ral_buffer_configure_regions(&nonce_rals[0],
		nonce_packets[0], NONCE_PLAIN, 0, NONCE_PLAIN));
	for (int given = 0; given < 2; given++) {
		tx = nonce_tx_params(0, true);
		tx.nonce = given ? nonce_value : NULL;
		tx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		nonce_commit_expect(0, RSTX_RAL_SUCCESS);
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS,
			      "an unsecured transmission given %s nonce ended %d",
			      given ? "a" : "no",
			      nonce_record[0].tx_end.tx_schedule_end.command_status);
	}

	zassert_ok(rstx_ral_buffer_configure_regions(&nonce_rals[1],
		nonce_packets[1], NONCE_PLAIN, 0, NONCE_PLAIN));
	rx = nonce_rx_params(1);
	rx.nonce = NULL;
	rx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	nonce_commit_expect(1, RSTX_RAL_SUCCESS);
	zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
}

/* ---------------------------------------------------------------- */
/* A transmission's nonce                                             */
/* ---------------------------------------------------------------- */

/*
 * A nonce to be committed through `RAL_Nonce_Commit_Command` is not
 * used before it: until it is committed the cipher is never asked to
 * run, and what the port holds is the frame's clear octets committed so
 * far - which air as written and need no nonce - and no octet of
 * ciphertext and no tag. The frame is complete where the port transmits
 * from at the command that completes the pair, whichever comes second.
 * Three orders are driven: the PSDU committed with the command and then
 * the nonce; on the explicit path the covering data commit first, its
 * clear octets placed and nothing enciphered, then the nonce; and the
 * nonce first, whose commit runs the cipher over the nothing committed
 * yet, then the covering commit, which completes the frame. Each frame
 * airs and verifies.
 */
ZTEST(ral_nonce, test_a_transmission_waits_for_its_nonce_commit)
{
	/* The frame and the 4-octet tag `micSize` reads until written. */
	const uint16_t whole = NONCE_PLAIN + 4u;

	for (int order = 0; order < 3; order++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;
		const uint8_t *staged = NULL;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, order == 0);
		tx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
			zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		zassert_equal(nonce_seals, 0,
			      "order %d: a nonce not yet committed was used", order);
		zassert_equal(rstx_sim_node_staged_frame(&nonce_nodes[0], &staged),
			      order == 0 ? NONCE_CLEAR : 0,
			      "order %d: the port holds what no commit made "
			      "available", order);
		if (order == 1) {
			zassert_ok(rstx_ral_tx_data_commit(&nonce_rals[0],
							   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
							   NONCE_PLAIN));
			zassert_equal(nonce_seals, 0,
				      "the covering commit ran the cipher with "
				      "the nonce uncommitted");
			zassert_equal(rstx_sim_node_staged_frame(
					      &nonce_nodes[0], &staged),
				      NONCE_CLEAR,
				      "the covering commit placed more than "
				      "its clear octets with the nonce "
				      "uncommitted");
		}
		nonce_commit_expect(0, RSTX_RAL_SUCCESS);
		if (order == 2) {
			zassert_true(rstx_sim_node_staged_frame(&nonce_nodes[0],
								&staged) <
				     whole,
				     "the nonce commit completed a frame not "
				     "committed in full");
			zassert_ok(rstx_ral_tx_data_commit(&nonce_rals[0],
							   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
							   NONCE_PLAIN));
		}
		zassert_equal(rstx_sim_node_staged_frame(&nonce_nodes[0],
							 &staged),
			      whole,
			      "order %d: the commit completing the pair did not "
			      "complete the frame", order);
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS, "order %d", order);
		zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "order %d", order);
	}
}

/*
 * The memory the `nonce` parameter references is the caller's until the
 * nonce is committed, and the RAL reads it at the commit and not before.
 * It holds octets no receiver uses when the transmission is scheduled,
 * and the client writes the nonce into it afterwards: the frame is sealed
 * under what the memory holds at the commit, which the receiver verifies.
 * A RAL reading the memory at the schedule would seal under the octets it
 * held then.
 */
ZTEST(ral_nonce, test_the_nonce_is_read_at_its_commit)
{
	static uint8_t late[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_ral_rx_params rx = nonce_rx_params(1);
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);

	memset(late, 0x5c, sizeof(late));
	tx.nonce = late;
	tx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	memcpy(late, nonce_value, sizeof(late));
	nonce_commit_expect(0, RSTX_RAL_SUCCESS);
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame was not sealed under the nonce as it stood "
		      "at the commit");
}

/*
 * A protected transmission's nonce is due where its port judges the first
 * octet the cipher has to produce, which on this oracle is the PTA, every
 * octet's deadline being there. One whose PSDU is committed in full and
 * whose nonce is not by then ends ERROR_NONCE_LATE, on both commit forms
 * of its PSDU; one whose PSDU is short of its commit as well ends
 * ERROR_TX_DATA_LATE, the data deadline's status where both are missed.
 * Nothing reaches the air in any of them: the listener times out.
 */
ZTEST(ral_nonce, test_a_nonce_not_committed_by_its_deadline_is_late)
{
	static const struct {
		bool packet_implicit;
		uint16_t until;
		enum rstx_ral_status status;
	} arms[] = {
		{ true, 0, RSTX_RAL_ERROR_NONCE_LATE },
		{ false, NONCE_PLAIN, RSTX_RAL_ERROR_NONCE_LATE },
		{ false, NONCE_PLAIN - 1u, RSTX_RAL_ERROR_TX_DATA_LATE },
		{ false, 0, RSTX_RAL_ERROR_TX_DATA_LATE },
	};

	for (size_t k = 0; k < ARRAY_SIZE(arms); k++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, arms[k].packet_implicit);
		tx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
			zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		if (arms[k].until != 0u) {
			zassert_ok(rstx_ral_tx_data_commit(&nonce_rals[0],
							   RSTX_RAL_BUFFER_REGION_ABSOLUTE,
							   arms[k].until));
		}
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_count, 1U);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      arms[k].status, "arm %u ended %d", (unsigned int)k,
			      nonce_record[0].tx_end.tx_schedule_end.command_status);
		zassert_equal(nonce_seals, 0, "arm %u reached the engine",
			      (unsigned int)k);
		zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
			      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
			      "arm %u: something went on air", (unsigned int)k);
	}
}

/*
 * The nonce deadline is evaluated as late as the port allows - where it
 * judges the first octet the cipher has to produce, which on this oracle
 * is the PTA - and at no earlier instant, so a nonce committed after the
 * transmission is armed is in time ahead of the radio's start and after
 * it alike, up to the PTA, and the frame airs; the same commit just
 * after the PTA finds the transmission already ended ERROR_NONCE_LATE,
 * and is refused for want of an active command.
 */
ZTEST(ral_nonce, test_a_nonce_committed_by_its_deadline_is_in_time)
{
	static const struct {
		uint64_t at; /* ticks after the schedule */
		bool late;
	} arms[] = {
		{ NONCE_TX_AHEAD - NONCE_LEAD - 2u, false },
		{ NONCE_TX_AHEAD - NONCE_LEAD + 2u, false },
		{ NONCE_TX_AHEAD - 2u, false },
		{ NONCE_TX_AHEAD + 2u, true },
	};

	for (size_t k = 0; k < ARRAY_SIZE(arms); k++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;
		uint64_t scheduled;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, true);
		tx.nonce_implicit_commit = false;
		scheduled = rstx_sim_now(&nonce_ether);
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_advance_to(&nonce_ether, scheduled + arms[k].at);
		if (arms[k].late) {
			zassert_equal(nonce_record[0].tx_end.tx_schedule_end
					      .command_status,
				      RSTX_RAL_ERROR_NONCE_LATE,
				      "a transmission passed its PTA without "
				      "its nonce");
			nonce_commit_expect(0, RSTX_RAL_ERROR_NOT_ALLOWED);
			continue;
		}
		zassert_equal(nonce_record[0].tx_count, 0U,
			      "arm %u: the transmission ended before its "
			      "deadline", (unsigned int)k);
		nonce_commit_expect(0, RSTX_RAL_SUCCESS);
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS,
			      "arm %u: a nonce committed by its deadline was "
			      "judged late", (unsigned int)k);
		zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end
				      .command_status,
			      (int)RSTX_RAL_SUCCESS, "arm %u", (unsigned int)k);
	}
}

/*
 * A nonce commit that completes the pair seals, and reports its own
 * SUCCESS whatever the seal decides: a seal the engine refuses ends the
 * transmission ERROR_ENCRYPTION_FAILED on its end event, which comes
 * right after the nonce commit's own, and nothing goes on air. Cancelled
 * from inside the nonce commit's end event, the same transmission closes
 * CANCELLED and nothing closes it again.
 */
ZTEST(ral_nonce, test_a_seal_at_the_nonce_commit_that_fails_ends_the_transmission)
{
	for (int cancel = 0; cancel < 2; cancel++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;
		unsigned int events;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, true);
		tx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
			zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_node_set_crypto_faults(&nonce_nodes[0],
						RSTX_SIM_CRYPTO_FAIL_CIPHER);
		nonce_cancel_on_commit = cancel != 0;
		events = nonce_record[0].events;
		nonce_commit_expect(0, RSTX_RAL_SUCCESS);
		rstx_sim_node_set_crypto_faults(&nonce_nodes[0], 0);
		zassert_false(nonce_cancel_on_commit);
		zassert_equal(nonce_record[0].tx_count, 1U,
			      "the transmission did not end, or ended twice");
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      cancel ? RSTX_RAL_CANCELLED :
				       RSTX_RAL_ERROR_ENCRYPTION_FAILED);
		zassert_equal(nonce_record[0].commit_seq, events + 1U,
			      "the nonce commit's end event was not first");
		zassert_equal(nonce_record[0].tx_seq, events + 2U,
			      "the transmission's end did not follow the nonce "
			      "commit's");
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_count, 1U,
			      "the ended transmission closed again");
		zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
			      RSTX_RAL_ERROR_DETECTION_TIMEOUT,
			      "a transmission whose seal failed went on air");
	}
}

/*
 * The nonce committed to a pending explicit transmission stays committed
 * until it ends, and a covering commit whose seal could not run ends it
 * and takes the nonce with it: the next transmission, whose nonce is to
 * be committed through the command, has nothing of the last one's to
 * seal under and ends ERROR_NONCE_LATE.
 */
ZTEST(ral_nonce, test_a_failed_explicit_seal_releases_its_bound_nonce)
{
	struct rstx_ral_tx_params tx = nonce_tx_params(0, false);
	unsigned int seals;

	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	nonce_commit_expect(0, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED);
	zassert_equal(nonce_record[0].tx_count, 0);
	seals = nonce_seals;
	rstx_sim_node_set_crypto_faults(&nonce_nodes[0],
					RSTX_SIM_CRYPTO_FAIL_CIPHER);
	nonce_commit_ends_encryption_failed(0, NONCE_PLAIN);
	rstx_sim_node_set_crypto_faults(&nonce_nodes[0], 0);
	zassert_equal(nonce_seals, seals + 1U,
		      "the covering commit did not run the cipher");
	nonce_tx_ends_late(0);
}

/*
 * No nonce outlives the command it was committed for: after a
 * cancellation, a timeout, the data commit deadline and a success, the
 * next transmission whose nonce is to be committed through the command
 * ends ERROR_NONCE_LATE rather than sealing under the last one's, on
 * both directions of the operation that ended.
 */
ZTEST(ral_nonce, test_unsuccessful_operations_release_their_nonce)
{
	for (int mode = 0; mode < 5; mode++) {
		struct rstx_ral_tx_params tx = nonce_tx_params(0, mode != 1);
		struct rstx_ral_rx_params rx = nonce_rx_params(0);

		if (mode < 2 || mode == 4) {
			zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		} else {
			zassert_ok(rstx_ral_rx_schedule(&nonce_rals[0], &rx));
		}
		if (mode == 0 || mode == 2) {
			zassert_ok(rstx_ral_cancel(&nonce_rals[0]));
		} else {
			rstx_sim_advance(&nonce_ether, 20000);
		}
		nonce_tx_ends_late(0);
	}
}

/*
 * A transmission scheduled from inside the end event of the last starts
 * with its own nonce uncommitted - the ending transmission's was
 * released before its end event - so its nonce commit, issued from the
 * same callback, succeeds rather than finding it already committed, and
 * the transmission it completes airs.
 */
ZTEST(ral_nonce, test_a_transmission_from_a_terminal_callback_commits_its_own_nonce)
{
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);

	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	nonce_tx_from_end = true;
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_false(nonce_tx_from_end, "the first transmission never ended");
	zassert_equal(nonce_record[0].commit_count, 1U,
		      "the callback issued no nonce commit");
	zassert_equal(nonce_record[0].tx_count, 2U);
	zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS,
		      "the transmission scheduled from the end event ended %d",
		      nonce_record[0].tx_end.tx_schedule_end.command_status);
	zassert_equal(nonce_seals, 2);
}

/*
 * An empty PSDU has no octet left to commit, so an explicit transmission
 * of one is committed in full at its acceptance and, its nonce committed
 * with the command, sealed there: the engine has run before the schedule
 * returns and before any data commit, a later commit seals nothing again,
 * and the receiver verifies an empty plaintext. That holds wherever the
 * PSDU sits in its buffer, so it is driven at offset zero and at a
 * nonzero one. The partition both ends declare is a protected one - an
 * encrypted region of NONCE_PLAIN octets - and the transmission's PSDU is
 * then set to no octets: a partition whose regions are all empty is an
 * unsecured buffer, which nothing seals.
 */
ZTEST(ral_nonce, test_an_empty_explicit_transmission_is_sealed_at_acceptance)
{
	static const uint16_t offsets[] = { 0, 5 };

	for (size_t k = 0; k < ARRAY_SIZE(offsets); k++) {
		struct rstx_ral_tx_params tx;
		struct rstx_ral_rx_params rx;

		nonce_setup(offsets[k]);
		tx = nonce_tx_params(0, false);
		rx = nonce_rx_params(1);
		for (int i = 0; i < 2; i++) {
			zassert_ok(rstx_ral_buffer_configure_regions(
				&nonce_rals[i], nonce_packets[i], 0, 0,
				NONCE_PLAIN));
		}
		nonce_packets[0]->psdu_length = 0;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
			zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		zassert_equal(nonce_seals, 1,
			      "an empty PSDU was not sealed at its acceptance "
			      "(offset %u)", offsets[k]);
		zassert_equal(nonce_record[0].tx_count, 0U);
		zassert_ok(rstx_ral_tx_data_commit(&nonce_rals[0],
						   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0));
		zassert_equal(nonce_seals, 1, "a later commit sealed again");
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS, "offset %u", offsets[k]);
		zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "offset %u", offsets[k]);
		zassert_equal(nonce_packets[1]->psdu_length, 0);
	}
}

/* ---------------------------------------------------------------- */
/* A reception's nonce                                                */
/* ---------------------------------------------------------------- */

/*
 * A protected reception whose `nonce` is undefined - a null
 * reference - is accepted and ends ERROR_NONCE_REQUIRED before the
 * command returns, right after its ACCEPTED status, whether its
 * nonce was to be committed with the command or through it: nothing
 * is armed, the RAL is IDLE again, and the frame aired for it is not
 * received. A reception over the unsecured partition given no nonce
 * is accepted and goes on listening.
 */
ZTEST(ral_nonce, test_a_protected_reception_without_a_nonce_ends_at_acceptance)
{
	for (int implicit = 0; implicit < 2; implicit++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;
		unsigned int events;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		rx.nonce = NULL;
		rx.nonce_implicit_commit = implicit != 0;
		events = nonce_record[1].events;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx),
			   "a reception with no nonce was not accepted");
		zassert_equal(nonce_record[1].events, events + 2U,
			      "implicit %d: the reception did not end inside "
			      "its command", implicit);
		zassert_equal(nonce_record[1].rx_count, 1U);
		zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
			      RSTX_RAL_ERROR_NONCE_REQUIRED,
			      "implicit %d: the reception ended %d", implicit,
			      nonce_record[1].rx_end.rx_schedule_end.command_status);
		zassert_ok(rstx_ral_state_get(&nonce_rals[1]));
		zassert_equal(nonce_record[1].last.state_get_end.ral_state,
			      RSTX_RAL_STATE_IDLE);
		tx = nonce_tx_params(0, true);
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS);
		zassert_equal(nonce_record[1].rx_count, 1U,
			      "the ended reception concluded again");
		zassert_equal(nonce_verifies, 0, "a frame was received for it");
	}

	nonce_setup(0);
	zassert_ok(rstx_ral_buffer_configure_regions(&nonce_rals[1],
		nonce_packets[1], NONCE_PLAIN, 0, NONCE_PLAIN));
	{
		struct rstx_ral_rx_params rx = nonce_rx_params(1);

		rx.nonce = NULL;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
		zassert_equal(nonce_record[1].rx_count, 0U,
			      "an unsecured reception ended for want of a nonce");
		zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
		zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
			      RSTX_RAL_CANCELLED);
	}
}

/*
 * A protected reception whose frame arrives before its nonce is
 * committed, a frame the cipher would run over, holds it with its
 * lifecycle open: no end event and no cipher, the reception still
 * RUNNING however long the ether runs past the frame. The nonce commit
 * releases it - the commit's own end event first, the reception's after
 * it, the frame checked and decrypted under the nonce the commit read.
 */
ZTEST(ral_nonce, test_a_reception_awaits_its_nonce_commit)
{
	struct rstx_ral_rx_params rx = nonce_rx_params(1);
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);
	unsigned int events;

	rx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS, "no frame went on air");
	rstx_sim_advance(&nonce_ether, 200000);
	zassert_equal(nonce_record[1].rx_count, 0U,
		      "a reception ended with its nonce not committed");
	zassert_equal(nonce_verifies, 0,
		      "the cipher ran under a nonce not committed");
	zassert_ok(rstx_ral_state_get(&nonce_rals[1]));
	zassert_equal(nonce_record[1].last.state_get_end.ral_state,
		      RSTX_RAL_STATE_RUNNING);

	events = nonce_record[1].events;
	nonce_commit_expect(1, RSTX_RAL_SUCCESS);
	zassert_equal(nonce_record[1].rx_count, 1U,
		      "the nonce commit did not release the reception");
	zassert_equal(nonce_record[1].commit_seq, events + 1U,
		      "the nonce commit's end event was not first");
	zassert_equal(nonce_record[1].rx_seq, events + 2U,
		      "the reception's end did not follow the nonce commit's");
	zassert_equal(nonce_verifies, 1);
	zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
		      RSTX_RAL_SUCCESS);
	zassert_mem_equal(nonce_packets[1]->psdu, nonce_packets[0]->psdu,
			  NONCE_PLAIN, "the held frame was not decrypted");
}

/*
 * Nothing but the nonce commit or a cancel ends a reception holding its
 * frame. A cancel ends it CANCELLED with no cipher run, and a nonce
 * commit after it finds no active command. A cancel issued from inside
 * the end event of the nonce commit that would have released it ends it
 * CANCELLED too, and nothing ends it again.
 */
ZTEST(ral_nonce, test_an_awaiting_reception_ends_at_its_cancel)
{
	for (int inside = 0; inside < 2; inside++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;

		nonce_setup(0);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, true);
		rx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_advance(&nonce_ether, 200000);
		zassert_equal(nonce_record[1].rx_count, 0U);
		if (inside) {
			nonce_cancel_on_commit = true;
			nonce_commit_expect(1, RSTX_RAL_SUCCESS);
			zassert_false(nonce_cancel_on_commit);
		} else {
			zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
			nonce_commit_expect(1, RSTX_RAL_ERROR_NOT_ALLOWED);
		}
		zassert_equal(nonce_record[1].rx_count, 1U,
			      "inside %d: the reception ended %u times", inside,
			      nonce_record[1].rx_count);
		zassert_equal(nonce_record[1].rx_end.rx_schedule_end.command_status,
			      RSTX_RAL_CANCELLED);
		zassert_equal(nonce_verifies, 0,
			      "inside %d: a cancelled reception was checked",
			      inside);
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[1].rx_count, 1U);
	}
}

/*
 * The memory a reception's `nonce` references is the caller's until the
 * nonce is committed, and the RAL reads it at the commit and not before.
 * It holds octets no transmitter sealed under when the reception is
 * scheduled and when its frame arrives, and the client writes the nonce
 * into it afterwards: the frame is checked under what the memory holds
 * at the commit, and verifies. A RAL reading the memory at the schedule,
 * or at the frame's arrival, would check it under the octets it held
 * then.
 */
ZTEST(ral_nonce, test_the_receive_nonce_is_read_at_its_commit)
{
	struct rstx_ral_rx_params rx = nonce_rx_params(1);
	struct rstx_ral_tx_params tx = nonce_tx_params(0, true);

	memset(nonce_rx_mem, 0x5c, sizeof(nonce_rx_mem));
	rx.nonce = nonce_rx_mem;
	rx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_record[1].rx_count, 0U);
	memcpy(nonce_rx_mem, nonce_value, sizeof(nonce_rx_mem));
	nonce_commit_expect(1, RSTX_RAL_SUCCESS);
	zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the frame was not checked under the nonce as it stood "
		      "at the commit");
}

/*
 * The flow a client building the nonce out of the frame has. The
 * reception asks for a data event at the last octet the nonce is built
 * from, and the client writes the nonce into the memory the reception
 * references and commits it from inside that event, before the frame has
 * finished arriving: no cipher has run before the commit, and the
 * reception then concludes on its own with the frame verified, the
 * commit having come before the frame did. The same at a nonzero PSDU
 * offset.
 */
ZTEST(ral_nonce, test_a_reception_commits_its_nonce_from_a_data_event)
{
	static const uint16_t offsets[] = { 0, 2 };

	for (size_t k = 0; k < ARRAY_SIZE(offsets); k++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;

		nonce_setup(offsets[k]);
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, true);
		rx.nonce = nonce_rx_mem;
		rx.nonce_implicit_commit = false;
		rx.psdu_trigger_count = 1;
		rx.psdu_trigger_indexes = rx_trig;
		rx_trig[0] = NONCE_CLEAR - 1;
		nonce_commit_on_data = true;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_false(nonce_commit_on_data,
			      "offset %u: the data event never came", offsets[k]);
		zassert_equal(nonce_record[1].commit_count, 1U);
		zassert_true(nonce_record[1].commit_seq <
			     nonce_record[1].rx_seq,
			     "offset %u: the commit came after the reception "
			     "ended", offsets[k]);
		zassert_equal(nonce_record[1].rx_count, 1U);
		zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
			      (int)RSTX_RAL_SUCCESS,
			      "offset %u: the frame did not verify under the "
			      "nonce committed at its data event", offsets[k]);
	}
}

/*
 * A reception awaits its nonce only for a frame of a length it accepts.
 * A frame shorter than the receiver's clear regions, the MIC and the FCS
 * together, and one whose `W - M` is longer than the `psdu_length` the
 * receiver declared, conclude ERROR_FRAME_REJECTED as they arrive, with
 * no nonce committed, no cipher run and nothing held.
 */
ZTEST(ral_nonce, test_a_frame_the_partition_does_not_describe_does_not_wait)
{
	static const struct {
		uint16_t clear;
		uint16_t len;
	} sent[] = {
		{ 4, 4 },
		{ NONCE_CLEAR, NONCE_PLAIN + 4u },
	};

	for (size_t k = 0; k < ARRAY_SIZE(sent); k++) {
		struct rstx_ral_rx_params rx;
		struct rstx_ral_tx_params tx;

		nonce_setup(0);
		zassert_ok(rstx_ral_buffer_configure_regions(&nonce_rals[0],
			nonce_packets[0], sent[k].clear, 0, sent[k].len));
		rx = nonce_rx_params(1);
		tx = nonce_tx_params(0, true);
		rx.nonce_implicit_commit = false;
		zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
		zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
		rstx_sim_advance(&nonce_ether, 20000);
		zassert_equal(nonce_record[0].tx_end.tx_schedule_end.command_status,
			      RSTX_RAL_SUCCESS, "frame %u did not go on air",
			      (unsigned int)k);
		zassert_equal(nonce_record[1].rx_count, 1U,
			      "frame %u waited for a nonce no cipher needs",
			      (unsigned int)k);
		zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
			      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
			      "frame %u ended %d", (unsigned int)k,
			      (int)nonce_record[1].rx_end.rx_schedule_end.command_status);
		zassert_equal(nonce_record[1].commit_count, 0U);
		zassert_equal(nonce_verifies, 0,
			      "frame %u reached the cipher", (unsigned int)k);
	}
}

/* A reception's intake, before it is accepted - while it asks the port
 * for the time - refuses a nonce commit: no scheduling command is
 * active yet, so there is no nonce to commit, and the commit the
 * accepted reception takes afterwards is its first. */
ZTEST(ral_nonce, test_a_commit_inside_schedule_intake_is_refused)
{
	struct rstx_ral_rx_params rx = nonce_rx_params(0);

	/* The port's operation table is replaced for this one schedule:
	 * the window is inside the RAL's own intake, between the call and
	 * the buffer being taken, and only a port call is issued from it,
	 * so a port that answers with a command is the only way in. What
	 * is asserted is each command's status. */
	rx.nonce_implicit_commit = false;
	nonce_intake_spy_ops = *nonce_nodes[0].port.ops;
	nonce_intake_real_ops = nonce_nodes[0].port.ops;
	nonce_intake_spy_ops.time_now = nonce_intake_time_now;
	nonce_nodes[0].port.ops = &nonce_intake_spy_ops;
	nonce_intake_armed = true;
	nonce_intake_commit_status = 0;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[0], &rx));
	nonce_nodes[0].port.ops = nonce_intake_real_ops;
	zassert_false(nonce_intake_armed, "the intake never asked for the time");
	zassert_equal(nonce_intake_commit_status,
		      -(int)RSTX_RAL_ERROR_NOT_ALLOWED,
		      "a nonce was committed during intake: %d",
		      nonce_intake_commit_status);
	nonce_commit_expect(0, RSTX_RAL_SUCCESS);
	zassert_ok(rstx_ral_cancel(&nonce_rals[0]));
}

/* A reception after one that verified starts with no nonce: scheduled
 * with its nonce to be committed through the command and never
 * committed, it holds its frame rather than checking it under the last
 * reception's. */
ZTEST(ral_nonce, test_receive_nonce_is_not_reused)
{
	struct rstx_ral_rx_params rx;
	struct rstx_ral_tx_params tx;

	nonce_run_pair();
	zassert_equal((int)nonce_record[1].rx_end.rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	rx = nonce_rx_params(1);
	tx = nonce_tx_params(0, true);
	rx.nonce_implicit_commit = false;
	zassert_ok(rstx_ral_rx_schedule(&nonce_rals[1], &rx));
	zassert_ok(rstx_ral_tx_schedule(&nonce_rals[0], &tx));
	rstx_sim_advance(&nonce_ether, 20000);
	zassert_equal(nonce_verifies, 1,
		      "the second frame was checked under the first's nonce");
	zassert_equal(nonce_record[1].rx_count, 1U);
	zassert_ok(rstx_ral_cancel(&nonce_rals[1]));
	zassert_equal(nonce_record[1].rx_count, 2U);
}
