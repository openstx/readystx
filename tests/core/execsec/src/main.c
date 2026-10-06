/*
 * ReadySTX spec conformance: the Core over a RAL that has a cipher - the
 * Execution Service's protected actions and the security attributes of
 * the Configuration Service - driving Core directly with the suite's own
 * event sink.
 *
 * The cipher half of the Core pair. tests/core/exec runs the Core over
 * a RAL with no cipher compiled in and owns every rule the cipher does
 * not touch; this suite owns the ones only a RAL with a cipher reaches,
 * and it is a separate IMAGE because whether the RAL has a cipher is
 * fixed at build time. The other image with a cipher carrying a Core is
 * the protocol's (tests/protocols/bcastsec), where the protocol owns
 * the Core event sink and a test sees only the consequence of a refused
 * frame; here the sink is the suite's, so what is asserted is the
 * status the Core reports.
 *
 * Two nodes on one ether, a Core over a RAL with a cipher on each, the
 * same key written to both and protection turned on. The transmitting
 * Core draws a seed at its first protected transmission, writes it into
 * `Aux Sec` where the frame asks for the field, supplies its nonce and
 * seals a frame the way any protocol's would; the receiving Core holds
 * none, since it builds its nonce from the received header's own
 * `Aux Sec`, and what it reports is read off its own events. Every test
 * carries a clean reception beside the failed one, so a status the
 * failed reception gets is separable from a harness that delivers
 * nothing.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <readystx/core_types.h>
#include <sim/sim_port.h>

/* coreTuSize equal to the sim default of 488 radio ticks per system
 * tick, so 1 TU == 1 system tick and the conversions are exact. */
#define TU_SIZE 488u
#define TF_TU 1024u
#define SLOT_TU 64u
#define SKIP_TU (TF_TU - 2u * SLOT_TU)

/* Both TREFs, in system ticks ahead of now: far enough that the first
 * action clears the RAL scheduling lead. */
#define TREF_AHEAD 20u

/* The payload, every octet of which the cipher encrypts: a protected
 * frame's partition places the whole of `CorePacket.data` in the
 * encrypted region and the header in the authenticated one. */
#define PAYLOAD_LEN 8u

/* The width of the MIC every protected frame of this suite carries:
 * `coreMicSize` as it reads until written, which the security write
 * hands the RAL's `micSize`; a test that writes another says so. */
#define MIC_LEN 4u

/* The identity every frame of this suite carries: the frames are of the
 * shape this suite's receptions expect, no destination, a
 * SHORT source and `Aux Sec`, so the node has an address to put there. */
#define TX_ADDR  0x0011u
#define RX_ADDR  0x0022u


static const struct rstx_core_tx_params tx_params = {
	.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
	.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	.aux_sec_present = true,
};

/* What a reception of this suite expects: the Frame Control field the
 * frames `tx_params` lays out carry while protection is on, whose header
 * is the authenticated region the reception declares. */
static const struct rstx_core_rx_params rx_params = {
	.frame_control = RSTX_CORE_HDR_FC_ADDRESSED,
};

/* An octet inside the encrypted region: past the Core header. Flipping
 * a bit of it leaves the checksum valid and costs the frame its
 * integrity code. */
#define TAMPER_INDEX (RSTX_CORE_HDR_SIZE_ADDRESSED + 1u)

/* The instant the header of a frame sent at the first slot's PTA has
 * arrived. */
#define HEADER_AT \
	((uint64_t)TREF_AHEAD * TU_SIZE + \
	 (uint64_t)RSTX_CORE_HDR_SIZE_ADDRESSED * cfg.ticks_per_octet)

#define MAX_EVTS 48

static const uint8_t test_key[RSTX_RAL_CRYPTO_KEY_LEN] = {
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

static const uint8_t payload_a[PAYLOAD_LEN] = {
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
};
static const uint8_t payload_b[PAYLOAD_LEN] = {
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
};

struct node {
	struct rstx_sim_node sim;
	struct rstx_ral ral;
	struct rstx_core core;
	struct rstx_core_port core_port;
	struct rstx_core_event evts[MAX_EVTS];
	int count;
	/* The sink Core installed on the RAL, behind the seed spy. */
	rstx_ral_event_cb_t core_sink;
	/* The IV seed this node's Core last drew, as `Aux Sec` carries it -
	 * the four octets the RAL reported drawn - and how many draws the
	 * RAL has served it. */
	uint8_t drawn[RSTX_CORE_HDR_AUX_SEC_LEN];
	int draws;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;
static struct node tx;
static struct node rx;

/* Core owns the RAL event sink after rstx_core_init(). */
static void ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		   void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

/* One test issues a command from inside a transmission's end event; the
 * hook is defined beside it. */
static void clear_probe_run(struct rstx_core *c);
static void clear_probe_disarm(void);

/* A reception the receiver synchronizes from inside its own end event,
 * which is where an event-driven client issues the sync and the only
 * instant at which a transmission queued behind it is still unsent. */
static rstx_core_handle_t sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
static int sync_on_rx_end_ret;

static void core_cb(struct rstx_core *c, const struct rstx_core_event *e,
		    void *user_data)
{
	struct node *n = user_data;

	zassert_true(n->count < MAX_EVTS, "core event overflow");
	n->evts[n->count++] = *e;
	if (n == &tx && e->id == RSTX_CORE_EVT_SCHEDULE_TX_END) {
		clear_probe_run(c);
	}
	if (n == &rx && e->id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
	    e->schedule_rx_end.command_handle == sync_on_rx_end) {
		sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
		sync_on_rx_end_ret = rstx_core_tref_sync(c, e->schedule_rx_end
							    .command_handle);
	}
}

/* The seed the transmitting node's Core drew, which Core writes into the
 * `Aux Sec` of every frame it protects. */
#define tx_seed (tx.drawn)

/*
 * Every IV seed a node's Core draws, read off the Iv_Seed end event the
 * RAL reports on the sink Core installed: the public surface a
 * co-resident observer sees the draw on, since Core holds the seed
 * rather than handing it back. The event is passed on to Core's sink
 * unchanged. Installed behind each initialisation of a node's Core,
 * which installs the sink it wraps.
 */
static void seed_spy(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	struct node *n = (r == &tx.ral) ? &tx : &rx;

	if (event->id == RSTX_RAL_EVT_CRYPTO_IV_SEED_END &&
	    event->crypto_iv_seed_end.command_status == RSTX_RAL_SUCCESS) {
		zassert_equal(event->crypto_iv_seed_end.iv_len,
			      RSTX_RAL_CRYPTO_IV_LEN);
		memcpy(n->drawn, event->crypto_iv_seed_end.iv,
		       RSTX_RAL_CRYPTO_IV_LEN);
		n->draws++;
	}
	n->core_sink(r, event, user_data);
}

static void seed_spy_install(struct node *n)
{
	n->core_sink = n->ral.event_cb;
	n->ral.event_cb = seed_spy;
	memset(n->drawn, 0, sizeof(n->drawn));
	n->draws = 0;
}

/*
 * Turn a node's frame protection on through Core the way a protocol
 * would: the key written to `coreSecurityKey`, then `TRUE` to
 * `coreSecurityEnabled`. Returns the second write's return, the first
 * having to succeed.
 */
static int enable_security(struct node *n)
{
	zassert_ok(rstx_core_config_set_octets(&n->core,
					       RSTX_CORE_ATTR_SECURITY_KEY,
					       test_key, sizeof(test_key)),
		   "the key was not installed");
	return rstx_core_config_set(&n->core, RSTX_CORE_ATTR_SECURITY_ENABLED,
				    1u);
}

/*
 * The nonce Core's layout forms for a frame of this suite under `seed`:
 * the seed's four octets, then the header's source address, its four
 * timeframe counter octets and its three TUC octets, each least
 * significant octet first as the header carries them (the snapshot's
 * Nonce table). A header with a SHORT source and no destination
 * carries the three at the same offsets with or without `Aux Sec`
 * behind them.
 */
static void seeded_nonce(const uint8_t *seed, const uint8_t *psdu,
			 uint8_t *nonce)
{
	uint8_t *at = nonce;

	memcpy(at, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
	at += RSTX_CORE_HDR_AUX_SEC_LEN;
	memcpy(at, psdu + RSTX_CORE_HDR_ADDRESSED_SRC_OFF,
	       RSTX_CORE_HDR_SHORT_ADDR_LEN);
	at += RSTX_CORE_HDR_SHORT_ADDR_LEN;
	memcpy(at, psdu + RSTX_CORE_HDR_ADDRESSED_TFC_OFF,
	       RSTX_CORE_HDR_TFC_LEN);
	at += RSTX_CORE_HDR_TFC_LEN;
	memcpy(at, psdu + RSTX_CORE_HDR_ADDRESSED_TUC_OFF,
	       RSTX_CORE_HDR_TUC_LEN);
}

/* The timeframe counter a frame of this suite's shape carries, its four
 * octets least significant first. */
static uint32_t le_counter(const uint8_t *psdu)
{
	const uint8_t *at = psdu + RSTX_CORE_HDR_ADDRESSED_TFC_OFF;

	return (uint32_t)at[0] | ((uint32_t)at[1] << 8) |
	       ((uint32_t)at[2] << 16) | ((uint32_t)at[3] << 24);
}

/* The same under the seed the frame's own `Aux Sec` carries. A
 * co-resident RAL client holding these octets verifies what Core sent. */
static void frame_nonce(const uint8_t *psdu, uint8_t *nonce)
{
	seeded_nonce(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, psdu, nonce);
}

/* The co-resident RAL client's own event sink: Core owns the RAL's
 * sink, so a client sharing the RAL takes it back around its own commands -
 * the pattern core_packet/test_delete_returns_the_buffer_to_the_ral already
 * uses. */
static struct {
	struct rstx_ral_event evts[16];
	int count;
} bare_rec;

static void bare_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
			void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);
	zassert_true(bare_rec.count < 16, "bare RAL event overflow");
	bare_rec.evts[bare_rec.count++] = *event;
}

static const struct rstx_core_event *evt_from(const struct node *n, int base,
					      enum rstx_core_event_id id)
{
	for (int i = base; i < n->count; i++) {
		if (n->evts[i].id == id) {
			return &n->evts[i];
		}
	}
	return NULL;
}

static const struct rstx_core_event *rx_end_of(const struct node *n,
					       rstx_core_handle_t handle)
{
	for (int i = 0; i < n->count; i++) {
		if (n->evts[i].id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
		    n->evts[i].schedule_rx_end.command_handle == handle) {
			return &n->evts[i];
		}
	}
	return NULL;
}

/* The reception's end for a caller about to read it: one that never
 * arrived fails the test rather than crashing the suite and every
 * verdict after it. */
static const struct rstx_core_event *rx_end_ok(const struct node *n,
					       rstx_core_handle_t handle)
{
	const struct rstx_core_event *e = rx_end_of(n, handle);

	zassert_not_null(e, "no Schedule_Rx end for handle %u",
			 (unsigned int)handle);
	return e;
}

static const struct rstx_core_event *tx_end_of(const struct node *n,
					       rstx_core_handle_t handle)
{
	for (int i = 0; i < n->count; i++) {
		if (n->evts[i].id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
		    n->evts[i].schedule_tx_end.command_handle == handle) {
			return &n->evts[i];
		}
	}
	return NULL;
}

/* The handle the one CommandStatusEvent since `base` carried. */
static rstx_core_handle_t accepted_handle(const struct node *n, int base)
{
	const struct rstx_core_event *e =
		evt_from(n, base, RSTX_CORE_EVT_COMMAND_STATUS);

	zassert_not_null(e, "missing CommandStatusEvent");
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_CORE_ACCEPTED, "action not accepted: %d",
		      (int)e->command_status.command_status);
	return e->command_status.command_handle;
}

/* The `max_data_len` the suite's CorePackets are created with. */
#define PKT_CAP 64u

static struct rstx_core_packet *pkt_create_cap(struct node *n, uint16_t cap)
{
	int base = n->count;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_packet_create(&n->core, cap));
	e = evt_from(n, base, RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_not_null(e, "missing Packet_Create end event");
	zassert_equal((int)e->packet_create_end.command_status,
		      (int)RSTX_CORE_SUCCESS);
	zassert_not_null(e->packet_create_end.core_packet);
	return e->packet_create_end.core_packet;
}

static struct rstx_core_packet *pkt_create(struct node *n)
{
	return pkt_create_cap(n, PKT_CAP);
}

static struct rstx_core_packet *pkt_with(struct node *n, const uint8_t *payload)
{
	struct rstx_core_packet *p = pkt_create(n);

	memcpy(p->data, payload, PAYLOAD_LEN);
	p->data_len = PAYLOAD_LEN;
	return p;
}

/*
 * Bring a node up the way a protocol would: RAL woken, then Core's
 * protection turned on - the key installed and `coreSecurityEnabled`
 * written TRUE - before any packet exists, TU size set and TREF at
 * `tref`. No seed is drawn yet: a node's Core draws one at its first
 * protected transmission, and a receiver draws none, which is a
 * follower's configuration: it verifies each frame under the seed
 * that frame carries.
 */
/* Whether node_up turns protection on, which every test but the ones
 * about the attribute itself wants; and the `coreMicSize` it writes
 * before it does, or 0 to leave the attribute's own 4. */
static bool node_secured = true;
static uint8_t core_mic_before_enable;

static void node_up(struct node *n, rstx_system_instant_t tref)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(&n->sim, &ether);

	n->count = 0;
	rstx_sim_core_port_init(&n->core_port, &ether);
	zassert_ok(rstx_ral_init(&n->ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(&n->core, &n->ral, &n->core_port, core_cb,
				  n), "core init");
	seed_spy_install(n);
	zassert_ok(rstx_ral_state_wakeup(&n->ral), "ral wakeup");
	if (core_mic_before_enable != 0u) {
		zassert_ok(rstx_core_config_set(&n->core,
						RSTX_CORE_ATTR_MIC_SIZE,
						core_mic_before_enable),
			   "coreMicSize");
	}
	if (node_secured) {
		zassert_ok(enable_security(n), "protection on");
	}
	zassert_ok(rstx_core_config_set(&n->core,
					RSTX_CORE_ATTR_SHORT_ADDRESS,
					n == &tx ? TX_ADDR : RX_ADDR),
		   "short address");
	zassert_ok(rstx_core_config_set(&n->core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size");
	zassert_ok(rstx_core_tref_set(&n->core, tref), "tref set");
	n->count = 0;
}

/*
 * Both nodes up, afresh: a protected frame's Core header is the
 * authenticated region on every PHY, so one world serves every test, and
 * a test that needs a clean start begins again.
 */
static void world_up(void)
{
	rstx_system_instant_t t0;

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	/* One system clock for both nodes: the ether's. */
	rstx_sim_core_port_init(&tx.core_port, &ether);
	t0 = tx.core_port.system_time_now(&tx.core_port) + TREF_AHEAD;
	node_up(&tx, t0);
	node_up(&rx, t0);
	clear_probe_disarm();
	sync_on_rx_end = RSTX_CORE_HANDLE_INVALID;
	sync_on_rx_end_ret = 1;
}

static void suite_before(void *fixture)
{
	ARG_UNUSED(fixture);
	node_secured = true;
	core_mic_before_enable = 0u;
	world_up();
}

ZTEST_SUITE(core_execsec, NULL, NULL, suite_before, NULL, NULL);

/*
 * One timeframe on both nodes with two action slots and a skip: the
 * transmitter sends `payload_a` in the first and `payload_b` in the
 * second, the receiver listens in both with the guarded window (both
 * TREFs are the same instant, so the windows line up by construction).
 * Returns the receiver's two handles through `h`, and the transmitter's
 * through `th`.
 */
static void two_slot_exchange(rstx_core_handle_t h[2],
			      rstx_core_handle_t th[2])
{
	struct rstx_core_packet *tp[2];
	struct rstx_core_packet *rp[2];
	int base;

	tp[0] = pkt_with(&tx, payload_a);
	tp[1] = pkt_with(&tx, payload_b);
	rp[0] = pkt_create(&rx);
	rp[1] = pkt_create(&rx);

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[0],
					 false, &rx_params),
		   "rx slot 0");
	h[0] = accepted_handle(&rx, base);
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[1],
					 false, &rx_params),
		   "rx slot 1");
	h[1] = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, SKIP_TU, false),
		   "rx skip");

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU), "tx tf");
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, tp[0], &tx_params),
		   "tx slot 0");
	th[0] = accepted_handle(&tx, base);
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, tp[1], &tx_params),
		   "tx slot 1");
	th[1] = accepted_handle(&tx, base);
	zassert_ok(rstx_core_schedule_skip(&tx.core, SKIP_TU, false),
		   "tx skip");
}

/* Run the ether past the end of the timeframe both nodes scheduled. */
static void run_timeframe(void)
{
	uint64_t until = rstx_sim_now(&ether) +
			 (uint64_t)(TREF_AHEAD + TF_TU + SLOT_TU) * TU_SIZE;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 500);
	}
}

/* Run the ether to the boundary between the two action slots: the
 * first frame's unseal is one frame's airtime behind slot 0's start
 * and the second's the same distance behind slot 1's, so a cipher
 * fault lifted here has ended the first and not begun the second. */
static void run_to_second_slot(void)
{
	uint64_t until = rstx_sim_now(&ether) +
			 (uint64_t)(TREF_AHEAD + SLOT_TU) * TU_SIZE;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 500);
	}
}

static void expect_tx_done(const rstx_core_handle_t th[2])
{
	for (int i = 0; i < 2; i++) {
		const struct rstx_core_event *e = tx_end_of(&tx, th[i]);

		zassert_not_null(e, "slot %d: missing Schedule_Tx end", i);
		zassert_equal((int)e->schedule_tx_end.command_status,
			      (int)RSTX_CORE_SUCCESS,
			      "slot %d: nothing was transmitted to refuse", i);
	}
}

/* The clean reception: delivered, with the payload the sender wrote,
 * which is what says the key, the nonce and the windows all agree and
 * a failed twin failed for the reason the test injected. */
static void expect_delivered(rstx_core_handle_t h, const uint8_t *payload)
{
	const struct rstx_core_event *e = rx_end_of(&rx, h);

	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_SUCCESS, "clean reception status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_not_null(e->schedule_rx_end.core_packet);
	zassert_equal(e->schedule_rx_end.core_packet->data_len, PAYLOAD_LEN);
	zassert_mem_equal(e->schedule_rx_end.core_packet->data, payload,
			  PAYLOAD_LEN, "delivered payload differs");
}

static void expect_failed(rstx_core_handle_t h)
{
	const struct rstx_core_event *e = rx_end_of(&rx, h);

	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_ERROR_RX_FAILED,
		      "failed reception status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a frame that failed its check was delivered");
}

/* Submit one Core frame; its header is written before this returns. */
static struct rstx_core_packet *single_tx(void)
{
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &tx_params));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	return packet;
}

/* A co-resident client owns the RAL sink for its own reception, which
 * it schedules under `nonce`, committed with the command, its first
 * `hdr` octets the authenticated region a protected Core header is. */
static void bare_receive_hdr(const uint8_t *nonce, uint16_t hdr)
{
	static uint8_t mem[64];
	struct rstx_ral_packet_buffer *packet;
	uint64_t now = rstx_sim_now(&ether);

	rx.ral.event_cb = bare_ral_cb;
	rx.ral.user_data = NULL;
	bare_rec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&rx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	packet = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(packet);
	zassert_ok(rstx_ral_buffer_configure_regions(&rx.ral, packet, 0,
		hdr, 40));
	struct rstx_ral_rx_params params = {
		.packet = packet,
		.rx_min_at = now + 2U * cfg.min_schedule_lead,
		.rx_max_at = now + (uint64_t)(TREF_AHEAD + SLOT_TU) * TU_SIZE,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_rx_schedule(&rx.ral, &params));
}

/* The same for the header this suite's receptions expect. */
static void bare_receive(const uint8_t *nonce)
{
	bare_receive_hdr(nonce, RSTX_CORE_HDR_SIZE_ADDRESSED);
}

static const struct rstx_ral_event *bare_rx_end(void)
{
	for (int i = 0; i < bare_rec.count; i++) {
		if (bare_rec.evts[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			return &bare_rec.evts[i];
		}
	}
	zassert_unreachable("the co-resident reception never concluded");
	return NULL;
}

/*
 * The RAL events the receiving node's Core consumed, in the order the RAL
 * emitted them: what Core committed and scheduled, and how the RAL
 * concluded each reception, read at the one boundary a client of the RAL
 * has. `seen_sink` is the sink Core installed, and every event is handed
 * to it unchanged.
 */
static rstx_ral_event_cb_t seen_sink;
static struct rstx_ral_event seen[MAX_EVTS];
static int seen_count;

static void seen_spy(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	if (seen_count < MAX_EVTS) {
		seen[seen_count++] = *event;
	}
	seen_sink(r, event, user_data);
}

static void seen_install_on(struct node *n)
{
	seen_sink = n->ral.event_cb;
	n->ral.event_cb = seen_spy;
	seen_count = 0;
}

static void seen_uninstall_on(struct node *n)
{
	n->ral.event_cb = seen_sink;
}

static void seen_install(void)
{
	seen_install_on(&rx);
}

/* The index of the n-th event of `id` the receiver's RAL emitted, or -1. */
static int seen_at(enum rstx_ral_event_id id, int n)
{
	for (int i = 0; i < seen_count; i++) {
		if (seen[i].id == id && n-- == 0) {
			return i;
		}
	}
	return -1;
}

/* The first reception the RAL concluded verified its frame, so what
 * refused it afterwards was Core's parse and not the cipher. */
static void expect_first_reception_verified(void)
{
	int end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, 0);

	zassert_true(end >= 0, "the receiver's RAL concluded no reception");
	zassert_equal((int)seen[end].rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS,
		      "the RAL refused the frame (%d), so the parse was not "
		      "what refused it",
		      (int)seen[end].rx_schedule_end.command_status);
}

/* The first reception the RAL concluded failed its integrity code, so
 * what refused it was the cipher and not Core's parse. */
static void expect_first_reception_failed_mic(void)
{
	int end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, 0);

	zassert_true(end >= 0, "the receiver's RAL concluded no reception");
	zassert_equal((int)seen[end].rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "the RAL concluded the frame %d, so the tag was not "
		      "what refused it",
		      (int)seen[end].rx_schedule_end.command_status);
}

/*
 * A refused Core initialisation gives back the event sink and
 * preserves the pending radio operation's nonce. Its own client
 * receives a successful authenticated frame afterwards.
 */
ZTEST(core_execsec, test_a_failed_init_preserves_the_active_nonce)
{
	static struct rstx_core failed_core;
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_core_packet *packet = single_tx();
	const struct rstx_ral_event *event;

	frame_nonce(packet->pb->psdu, nonce);
	bare_receive(nonce);
	zassert_equal(rstx_core_init(&failed_core, &rx.ral, &rx.core_port,
		core_cb, &rx), -EIO);
	run_timeframe();
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS);
}

/*
 * A frame received with a failed authentication check is reported as
 * ERROR_RX_FAILED. The frame is altered in the encrypted region with its
 * checksum left valid, so the radio delivers it and the RAL refuses it
 * with ERROR_NOT_AUTHENTICATED; what the Core's end event then carries
 * is ERROR_RX_FAILED, and no CorePacket. The clean frame in the next
 * slot is delivered, so the failure is the tampering's and not the
 * harness's.
 */
ZTEST(core_execsec, test_a_frame_that_fails_its_integrity_code_is_reported_failed)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	two_slot_exchange(h, th);
	rstx_sim_node_tamper_next_rx(&rx.sim, TAMPER_INDEX);
	run_timeframe();

	expect_tx_done(th);
	expect_failed(h[0]);
	expect_delivered(h[1], payload_b);
}

/* The TREF Core holds, read through `CORE_Tref_Get_Command`. */
static rstx_system_instant_t rx_tref(void)
{
	int base = rx.count;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_tref_get(&rx.core), "Tref_Get");
	e = evt_from(&rx, base, RSTX_CORE_EVT_TREF_GET_END);
	zassert_not_null(e, "Tref_Get emitted no end event");
	return e->tref_get_end.tref;
}

/* The status of a synchronization from the reception `h`. */
static enum rstx_core_status rx_sync_status(rstx_core_handle_t h)
{
	int base = rx.count;
	const struct rstx_core_event *e;

	(void)rstx_core_tref_sync(&rx.core, h);
	e = evt_from(&rx, base, RSTX_CORE_EVT_TREF_SYNC_END);
	zassert_not_null(e, "Tref_Sync emitted no end event");
	return e->tref_sync_end.command_status;
}

/*
 * While `coreSecurityEnabled` is TRUE, a synchronization from a
 * reception that did not end SUCCESS is refused
 * ERROR_NOT_SYNCHRONIZABLE and TREF is not moved. The frame the first
 * reception receives is altered in its encrypted region and fails its
 * integrity code, so the reception ends ERROR_RX_FAILED although its
 * header, which carries a TUC, arrived whole; the second is delivered.
 * A synchronization from the first is refused and leaves TREF where it
 * was, and one from the second, the sound case beside the refusal,
 * succeeds.
 */
ZTEST(core_execsec, test_a_protected_reception_that_did_not_succeed_cannot_synchronize)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	rstx_system_instant_t before;

	two_slot_exchange(h, th);
	rstx_sim_node_tamper_next_rx(&rx.sim, TAMPER_INDEX);
	run_timeframe();
	expect_tx_done(th);
	expect_failed(h[0]);
	expect_delivered(h[1], payload_b);

	before = rx_tref();
	zassert_equal((int)rx_sync_status(h[0]),
		      (int)RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE,
		      "a reception that failed its integrity code was not "
		      "refused for a synchronization");
	zassert_equal(rx_tref(), before, "a refused synchronization moved TREF");
	zassert_equal((int)rx_sync_status(h[1]), (int)RSTX_CORE_SUCCESS,
		      "the delivered reception did not synchronize");
}

/*
 * The other way a secured reception fails. A cipher that fails reports
 * ERROR_DECRYPTION_FAILED at the RAL rather than ERROR_NOT_AUTHENTICATED,
 * and the Core reports that reception as ERROR_RX_FAILED too: the rule is
 * about a check that did not pass, whichever way it did not. The fault is
 * lifted before the second slot, whose reception is delivered.
 */
ZTEST(core_execsec, test_a_frame_the_cipher_cannot_open_is_reported_failed)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	two_slot_exchange(h, th);
	rstx_sim_node_set_crypto_faults(&rx.sim, RSTX_SIM_CRYPTO_FAIL_CIPHER);
	run_to_second_slot();
	rstx_sim_node_set_crypto_faults(&rx.sim, 0);
	run_timeframe();

	expect_tx_done(th);
	expect_failed(h[0]);
	expect_delivered(h[1], payload_b);
}

/*
 * Which region Core names when it reports what it wrote.
 *
 * A secured frame's PSDU is longer than the clear region its partition
 * declares, so the whole of it cannot be reported through `BUFFER_REGION_UNSECURED` at
 * all: Core splits the report at the partition's own boundary, naming
 * `BUFFER_REGION_UNSECURED` for the octets that carry no protection and `BUFFER_REGION_ENCRYPTED` for the
 * ones that do, which is how a client states what protection each
 * range requires. The end event carries a status and no range, so the
 * region is not readable off it - what makes the naming observable is
 * that the wrong name does not fit: a report of the whole PSDU through
 * the clear region runs past that region's end, the RAL refuses it,
 * and the transmission is concluded before anything reaches the air.
 *
 * Which is why this is the Mode 1 suite's test and could not be the
 * Mode 0 one's: with no cipher there is no protected region for the
 * boundary to fall inside, the clear region is the whole PSDU, and
 * both readings mark the same range.
 */
ZTEST(core_execsec, test_a_secured_transmission_names_a_region_per_protection)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	two_slot_exchange(h, th);
	run_timeframe();

	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
}

/*
 * On a PHY whose PSDU counts its frame check sequence, a secured
 * exchange still delivers every payload verified, and the frame on air
 * is the regions, the MIC and the FCS in that order. The seal covers the
 * PSDU less its FCS; the MIC airs after the third region and the port
 * computes the FCS over both; and the receiver's PSDU ends with that
 * FCS, the MIC behind the PSDU where the RAL verifies it. A seal
 * covering the FCS positions, or a verification reading the tag right
 * after the third region, fails the exchange; a Core leaving the FCS out
 * of the frame it composes fails the length on air.
 */
ZTEST(core_execsec, test_a_secured_frame_airs_its_mic_ahead_of_the_fcs)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	rstx_system_instant_t t0;
	const uint8_t *aired;
	const uint8_t *psdu;
	uint16_t n;
	uint16_t check = 0;
	uint16_t len;

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	rstx_sim_ether_init(&ether, &cfg);
	rstx_sim_core_port_init(&tx.core_port, &ether);
	t0 = tx.core_port.system_time_now(&tx.core_port) + TREF_AHEAD;
	node_up(&tx, t0);
	node_up(&rx, t0);
	zassert_equal(tx.ral.port->psdu_fcs_octets, 2);

	two_slot_exchange(h, th);
	run_timeframe();

	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);

	/* The second frame on air: header and payload, MIC, FCS. */
	n = rstx_sim_node_last_air(&tx.sim, &aired, NULL);
	len = (uint16_t)(RSTX_CORE_HDR_SIZE_ADDRESSED + PAYLOAD_LEN + 2U);
	zassert_equal(n, len + MIC_LEN,
		      "the frame airs its PSDU, FCS included, and its MIC");
	zassert_true(rstx_sim_node_last_air_check(&tx.sim, &check));
	zassert_equal(aired[n - 2U], (uint8_t)(check >> 8),
		      "the FCS is the frame's last octets on air");
	zassert_equal(aired[n - 1U], (uint8_t)check);

	/* At the receiver: the PSDU ends with the FCS, the MIC behind it. */
	psdu = rx_end_ok(&rx, h[1])->schedule_rx_end.core_packet->pb->psdu;
	zassert_mem_equal(&psdu[len - 2U], &aired[n - 2U], 2U,
			  "the PSDU's last octets are its FCS");
	zassert_mem_equal(&psdu[len], &aired[len - 2U], MIC_LEN,
			  "the MIC follows the PSDU");
}

/*
 * How many requests the completion path issues for one reception, and
 * nothing else about them: the end event carries a status and no range,
 * so which region each named is not readable off it. Counted only while
 * the reception's own end event is being dispatched, which is where
 * `rx_make_readable` runs.
 */
static rstx_ral_event_cb_t region_sink;
static unsigned int region_asks;
static bool region_counting;
static bool region_seen;

static void region_spy(struct rstx_ral *r, const struct rstx_ral_event *event,
		       void *user_data)
{
	if (event->id == RSTX_RAL_EVT_RX_SCHEDULE_END && !region_seen) {
		region_seen = true;
		region_counting = true;
		region_sink(r, event, user_data);
		region_counting = false;
		return;
	}
	if (region_counting &&
	    event->id == RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END) {
		region_asks++;
	}
	region_sink(r, event, user_data);
}

/*
 * The receive twin of the rule above. A secured frame's PSDU is longer
 * than the clear region its partition declares, so Core cannot make the
 * whole of it readable through one request: it asks region by region,
 * which is how a client states what protection each range requires.
 *
 * Two observables, because either alone is weak. The COUNT separates
 * region-by-region from one request for everything, and it is a count
 * the Mode 0 suite cannot take: with no cipher the clear region is the
 * whole PSDU and one request is the correct number. The DELIVERY says
 * the requests were the right ones - a single request for the whole
 * PSDU through the clear region runs past that region's end, the RAL
 * refuses it, and the reception concludes ERROR_RX_FAILED with nothing
 * delivered, which is this rule's failure arm reached from the only
 * side that reaches it.
 */
ZTEST(core_execsec, test_a_secured_reception_is_made_readable_by_region)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	region_sink = rx.ral.event_cb;
	rx.ral.event_cb = region_spy;
	region_asks = 0u;
	region_counting = false;
	region_seen = false;

	two_slot_exchange(h, th);
	run_timeframe();

	zassert_true(region_seen, "no reception concluded at the receiver");
	zassert_equal(region_asks, 2u,
		      "the completion path issued %u requests for a PSDU "
		      "that spans two regions", region_asks);
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
}

/*
 * Every value of a protected reception's nonce comes from the frame, so
 * Core commits none with the command. It asks for the data event of the
 * header's last octet, and at that event reads the header with
 * `RAL_Buffer_Ensure_Available_Command`, builds the nonce and commits it
 * through `RAL_Nonce_Commit_Command`: the receiver's RAL emits, in this
 * order, the reception's ACCEPTED, the data event at `H - 1`, the read's
 * end event, the commit's and the reception's own, which concludes
 * SUCCESS. Reading the header is all Core does with the unverified
 * octets: nothing is delivered for the slot once the header has arrived,
 * and the payload is delivered at the conclusion.
 */
ZTEST(core_execsec, test_a_secured_reception_commits_its_nonce_at_the_header_data_event)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	int status;
	int data;
	int read;
	int commit;
	int end;

	seen_install();
	two_slot_exchange(h, th);
	status = seen_at(RSTX_RAL_EVT_COMMAND_STATUS, 0);
	zassert_true(status >= 0, "the reception was never scheduled");
	zassert_equal((int)seen[status].command_status.command_id,
		      (int)RSTX_RAL_CMD_RX_SCHEDULE);
	zassert_equal((int)seen[status].command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	zassert_equal(seen_at(RSTX_RAL_EVT_NONCE_COMMIT_END, 0), -1,
		      "Core committed the nonce before the frame arrived");
	rstx_sim_advance_to(&ether, HEADER_AT);
	zassert_is_null(rx_end_of(&rx, h[0]), "candidate header was delivered");
	run_timeframe();
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);

	data = seen_at(RSTX_RAL_EVT_RX_DATA_AVAILABLE, 0);
	read = seen_at(RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END, 0);
	commit = seen_at(RSTX_RAL_EVT_NONCE_COMMIT_END, 0);
	end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, 0);
	zassert_true(data > status, "no data event reached Core");
	zassert_equal(seen[data].rx_data_available.psdu_index,
		      RSTX_CORE_HDR_SIZE_ADDRESSED - 1u,
		      "the data event was not the header's last octet");
	zassert_true(read > data && commit > read && end > commit,
		     "the header was not read, the nonce committed and the "
		     "reception concluded in that order: %d %d %d %d",
		     data, read, commit, end);
	zassert_equal((int)seen[read].buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal((int)seen[commit].nonce_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal((int)seen[end].rx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
}

/*
 * Commit the reception's nonce from inside the data event of its
 * header's last octet before passing the event on to Core, so the commit
 * Core then issues finds the nonce committed already and is answered
 * ERROR_NONCE_ALREADY_COMMITTED. The only way to have the commit refused:
 * Core issues it inside the one data event it asked for, of a reception
 * the RAL holds active, so nothing Core does reaches either refusal.
 */
static bool commit_first_armed;

static void commit_first_spy(struct rstx_ral *r,
			     const struct rstx_ral_event *event,
			     void *user_data)
{
	if (seen_count < MAX_EVTS) {
		seen[seen_count++] = *event;
	}
	if (commit_first_armed &&
	    event->id == RSTX_RAL_EVT_RX_DATA_AVAILABLE) {
		commit_first_armed = false;
		zassert_ok(rstx_ral_nonce_commit(r));
	}
	seen_sink(r, event, user_data);
}

/*
 * Where Core cannot commit a protected reception's nonce at the header's
 * data event, it refuses the frame by issuing `RAL_Cancel_Command`, and
 * the reception, which the RAL ends CANCELLED, ends ERROR_RX_FAILED with
 * no CorePacket. The first slot's commit is refused; the second slot is
 * submitted after it and its frame is delivered, so the refusal
 * concluded the action rather than leaving the reception to hold its
 * frame for a commit nobody would issue.
 */
ZTEST(core_execsec, test_a_nonce_core_cannot_commit_refuses_the_frame)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	int end;

	seen_sink = rx.ral.event_cb;
	rx.ral.event_cb = commit_first_spy;
	seen_count = 0;
	commit_first_armed = true;
	two_slot_exchange(h, th);
	run_timeframe();
	zassert_false(commit_first_armed, "no data event came to commit at");
	expect_tx_done(th);
	expect_failed(h[0]);
	expect_delivered(h[1], payload_b);
	end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, 0);
	zassert_true(end >= 0);
	zassert_equal((int)seen[end].rx_schedule_end.command_status,
		      (int)RSTX_RAL_CANCELLED,
		      "Core did not refuse the frame by cancelling it");
}

/* The RAL events the transmitting node's Core consumed, the twin of
 * `seen` on the other node. */
static rstx_ral_event_cb_t tx_seen_sink;
static struct rstx_ral_event tx_seen[MAX_EVTS];
static int tx_seen_count;

static void tx_seen_spy(struct rstx_ral *r, const struct rstx_ral_event *event,
			void *user_data)
{
	if (tx_seen_count < MAX_EVTS) {
		tx_seen[tx_seen_count++] = *event;
	}
	tx_seen_sink(r, event, user_data);
}

/*
 * Core supplies a protected transmission's nonce as the `nonce` parameter
 * and commits it with the command. Both transmissions end SUCCESS at the
 * RAL - a protected one given no nonce would end ERROR_NONCE_REQUIRED at
 * its acceptance, and one whose nonce was left to a commit nobody issues
 * ERROR_NONCE_LATE at its start - the receiver verifies both frames under
 * the nonce it builds from the header, and no `RAL_Nonce_Commit_Command`
 * appears among the transmitter's RAL events.
 */
ZTEST(core_execsec, test_a_secured_transmission_commits_its_nonce_with_the_command)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	int ends = 0;

	tx_seen_sink = tx.ral.event_cb;
	tx.ral.event_cb = tx_seen_spy;
	tx_seen_count = 0;
	two_slot_exchange(h, th);
	run_timeframe();
	tx.ral.event_cb = tx_seen_sink;
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
	zassert_true(tx_seen_count < MAX_EVTS, "the RAL event record overflowed");
	for (int i = 0; i < tx_seen_count; i++) {
		zassert_true(tx_seen[i].id != RSTX_RAL_EVT_NONCE_COMMIT_END,
			     "Core issued a nonce commit for a transmission");
		if (tx_seen[i].id == RSTX_RAL_EVT_TX_SCHEDULE_END) {
			zassert_equal((int)tx_seen[i].tx_schedule_end.command_status,
				      (int)RSTX_RAL_SUCCESS,
				      "a secured transmission ended %d at the RAL",
				      (int)tx_seen[i].tx_schedule_end.command_status);
			ends++;
		}
	}
	zassert_equal(ends, 2, "the RAL concluded %d transmissions, not 2",
		      ends);
}

/*
 * A protected frame of this suite's shape is the addressed header with
 * `Security Enabled` and `Aux Sec Present` set and the drawn seed in its
 * `Aux Sec`.
 *
 * Read off the octets rather than off a width, because a width alone
 * would pass for any header of fifteen octets: the Frame Control field
 * is the one value these parameters lay out, the source address is the
 * node's own and `Aux Sec` is the seed, each at the offset the constants
 * name, with the two time fields between them. The region boundary is
 * read beside them, since what the header has to agree with is the
 * partition Core declares: the header is the authenticated region and
 * every payload octet is the encrypted region's.
 */
ZTEST(core_execsec, test_a_secured_transmission_airs_the_addressed_header)
{
	struct rstx_core_packet *packet = single_tx();
	const uint8_t *psdu = packet->pb->psdu;
	uint16_t fc = (uint16_t)((uint16_t)psdu[0] | ((uint16_t)psdu[1] << 8));

	zassert_equal(fc, (uint16_t)RSTX_CORE_HDR_FC_ADDRESSED,
		      "the Frame Control field is 0x%04x", (unsigned)fc);
	/* Bit 3 Security Enabled and bit 7 Aux Sec Present, read as bits
	 * so a constant moved with the writer does not hide them. */
	zassert_equal(fc & 0x0088u, 0x0088u,
		      "a protected frame with Aux Sec clears bit 3 or 7");
	zassert_equal((uint16_t)((uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] |
		      ((uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF + 1] << 8)),
		      (uint16_t)TX_ADDR,
		      "the source address is not coreShortAddress");
	zassert_mem_equal(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF,
			  tx_seed, RSTX_CORE_HDR_AUX_SEC_LEN,
			  "Aux Sec does not carry the drawn seed");
	/* The PSDU is the header and the payload; the integrity code the
	 * RAL airs after it at the commit is not counted in it. */
	zassert_equal(packet->pb->psdu_length,
		      RSTX_CORE_HDR_SIZE_ADDRESSED + PAYLOAD_LEN,
		      "the frame is %u octets", packet->pb->psdu_length);
	zassert_equal(packet->pb->psdu_region_unsecured_size, 0u,
		      "the plain region is %u octets",
		      packet->pb->psdu_region_unsecured_size);
	zassert_equal(packet->pb->psdu_region_authenticated_size,
		      RSTX_CORE_HDR_SIZE_ADDRESSED,
		      "the authenticated region is %u octets",
		      packet->pb->psdu_region_authenticated_size);
	zassert_equal(packet->pb->psdu_region_encrypted_size, PAYLOAD_LEN,
		      "the encrypted region is %u octets",
		      packet->pb->psdu_region_encrypted_size);
}

/*
 * Protection takes no header shape of its own. While it is on, a
 * transmission with a destination, one with no source, one with an
 * EXTENDED source and one without `Aux Sec` are each accepted, and each
 * frame is the shape its parameters lay out with `Security Enabled` set:
 * its whole header the authenticated region, whatever its width, the
 * payload the encrypted one behind it, and `Aux Sec Present` set exactly
 * where `aux_sec_present` asks for the field.
 */
ZTEST(core_execsec, test_a_protected_frame_takes_any_header_shape)
{
	static const struct {
		struct rstx_core_tx_params params;
		uint16_t hdr;
	} shapes[] = {
		/* A SHORT destination with its PAN and a SHORT source, the
		 * PANs apart: 2 + 2 + 2 + 2 + 4 + 3 + 4. */
		{ { .dst_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		    .dst_addr = 0x0042u, .dst_pan_id = 0xabcdu,
		    .src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		    .aux_sec_present = true }, 19u },
		/* No source at all: 2 + 4 + 3 + 4. */
		{ { .dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		    .src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		    .aux_sec_present = true }, 13u },
		/* An EXTENDED source: 2 + 8 + 4 + 3 + 4. */
		{ { .dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		    .src_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
		    .aux_sec_present = true }, 21u },
		/* No `Aux Sec`: 2 + 2 + 4 + 3. */
		{ { .dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		    .src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		    .aux_sec_present = false }, 11u },
	};

	zassert_ok(rstx_core_config_set(&tx.core,
					RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	for (size_t k = 0; k < ARRAY_SIZE(shapes); k++) {
		struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
		const uint8_t *psdu = packet->pb->psdu;
		uint16_t fc;
		int base = tx.count;

		zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet,
						 &shapes[k].params),
			   "shape %u was refused while protection is on",
			   (unsigned int)k);
		(void)accepted_handle(&tx, base);
		fc = (uint16_t)((uint16_t)psdu[0] | ((uint16_t)psdu[1] << 8));
		zassert_equal(fc & 0x0008u, 0x0008u,
			      "shape %u: Security Enabled clear on a protected "
			      "frame", (unsigned int)k);
		zassert_equal((fc & 0x0080u) != 0u,
			      shapes[k].params.aux_sec_present,
			      "shape %u: Aux Sec Present is not what the "
			      "request asked for", (unsigned int)k);
		zassert_equal(packet->pb->psdu_length,
			      shapes[k].hdr + PAYLOAD_LEN,
			      "shape %u: the frame is %u octets", (unsigned int)k,
			      packet->pb->psdu_length);
		zassert_equal_ptr(packet->data, psdu + shapes[k].hdr,
				  "shape %u: the payload is not behind the "
				  "header", (unsigned int)k);
		zassert_equal(packet->pb->psdu_region_unsecured_size, 0u,
			      "shape %u: a plain region of %u octets",
			      (unsigned int)k,
			      packet->pb->psdu_region_unsecured_size);
		zassert_equal(packet->pb->psdu_region_authenticated_size,
			      shapes[k].hdr,
			      "shape %u: the authenticated region is %u "
			      "octets", (unsigned int)k,
			      packet->pb->psdu_region_authenticated_size);
		zassert_equal(packet->pb->psdu_region_encrypted_size,
			      PAYLOAD_LEN, "shape %u: the encrypted region is "
			      "%u octets", (unsigned int)k,
			      packet->pb->psdu_region_encrypted_size);
	}
}

/*
 * While protection is on, a reception declares the header its
 * `frame_control` describes, of size `H`, as the authenticated and not
 * encrypted region and the payload as the authenticated and encrypted
 * one, at `psdu_length = H + max_data_len + F`, `max_data_len` being the
 * CorePacket's. Read for five Frame Control fields - a SHORT destination
 * with its PAN and a SHORT source, no source, an EXTENDED source, no
 * `Aux Sec`, and the largest header the format allows - and for NULL,
 * which gives no `frame_control` and so describes the Frame Control field
 * alone. Each reception is read once Core has submitted it, which is
 * after its declaration, and then cancelled, so the next one is submitted
 * in turn.
 */
ZTEST(core_execsec, test_a_protected_reception_authenticates_the_header_its_frame_control_describes)
{
	static const struct {
		uint16_t fc;
		uint16_t hdr;
	} shapes[] = {
		/* 2 + 2 + 2 + 2 + 4 + 3 + 4. */
		{ 0x28b9u, 19u },
		/* 2 + 4 + 3 + 4. */
		{ 0x00b9u, 13u },
		/* 2 + 8 + 4 + 3 + 4. */
		{ 0x30b9u, 21u },
		/* 2 + 2 + 4 + 3. */
		{ 0x2039u, 11u },
		/* Both addresses EXTENDED, one PAN compressed away:
		 * 2 + 2 + 8 + 2 + 8 + 4 + 3 + 4. */
		{ 0x3cf9u, RSTX_CORE_HDR_SIZE_MAX },
		/* NULL: the Frame Control field alone. */
		{ 0u, RSTX_CORE_HDR_SIZE_MIN },
	};
	struct rstx_core_packet *into = pkt_create(&rx);
	const uint16_t fcs = cfg.psdu_fcs_octets;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	for (size_t k = 0; k < ARRAY_SIZE(shapes); k++) {
		const struct rstx_core_rx_params expect = {
			.frame_control = shapes[k].fc,
		};
		const struct rstx_ral_packet_buffer *pb = into->pb;
		rstx_core_handle_t h;
		int base = rx.count;

		zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into, false,
						 shapes[k].fc != 0u ?
						 &expect : NULL),
			   "shape %u was refused", (unsigned int)k);
		h = accepted_handle(&rx, base);
		zassert_is_null(rx_end_of(&rx, h),
				"shape %u: the reception concluded at once",
				(unsigned int)k);
		zassert_equal(pb->psdu_region_unsecured_size, 0u,
			      "shape %u: a plain region of %u octets",
			      (unsigned int)k, pb->psdu_region_unsecured_size);
		zassert_equal(pb->psdu_region_authenticated_size, shapes[k].hdr,
			      "shape %u: the authenticated region is %u octets",
			      (unsigned int)k,
			      pb->psdu_region_authenticated_size);
		zassert_equal(pb->psdu_region_encrypted_size, PKT_CAP,
			      "shape %u: the encrypted region is %u octets",
			      (unsigned int)k, pb->psdu_region_encrypted_size);
		zassert_equal(pb->psdu_length, shapes[k].hdr + PKT_CAP + fcs,
			      "shape %u: the reception was declared for %u "
			      "octets", (unsigned int)k, pb->psdu_length);
		zassert_ok(rstx_core_cancel(&rx.core, h));
		zassert_not_null(rx_end_of(&rx, h),
				 "shape %u: the cancelled reception did not "
				 "conclude", (unsigned int)k);
	}
}

/*
 * A protected frame that carries no `Aux Sec` is sealed under the seed
 * Core holds all the same, its nonce built from the values the frame
 * was accepted with rather than from the header it carries. A
 * co-resident receiver that knows the seed - the one the transmitting
 * Core drew - and reads the source, the counter and the TUC off the
 * eleven-octet header verifies it; the header carries
 * `Security Enabled` and no `Aux Sec Present`.
 */
ZTEST(core_execsec, test_a_frame_without_aux_sec_is_sealed_under_the_held_seed)
{
	static const struct rstx_core_tx_params no_aux = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
		.aux_sec_present = false,
	};
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED -
			     RSTX_CORE_HDR_AUX_SEC_LEN;
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	const struct rstx_ral_event *event;
	const uint8_t *psdu = packet->pb->psdu;

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &no_aux));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	zassert_equal(tx.draws, 1, "the transmission drew %d seeds", tx.draws);
	zassert_equal(packet->pb->psdu_region_authenticated_size, hdr,
		      "the header is not the authenticated region");
	zassert_equal(psdu[0] & 0x88u, 0x08u,
		      "the frame is not protected without Aux Sec: 0x%02x",
		      psdu[0]);
	seeded_nonce(tx_seed, psdu, nonce);
	bare_receive_hdr(nonce, hdr);
	run_timeframe();
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "a frame without Aux Sec did not verify under the "
		      "seed its sender holds: status %d",
		      (int)event->rx_schedule_end.command_status);
	zassert_mem_equal(psdu + hdr, payload_a, PAYLOAD_LEN);
}

/*
 * Up to four action slots on both nodes, the frames laid out by `tp` sent
 * in them and received under `rp`: the transmitter's timeframe is
 * scheduled first, so the IV seed it draws is known when the receptions
 * are given their parameters. Each pair is filled in by the caller;
 * `payloads[k]` is what slot `k` carries. Returns the receptions'
 * handles through `h`.
 */
#define MAX_PAIRS 4u

static void tx_slots(const struct rstx_core_tx_params *const tp[], size_t n,
		     const uint8_t *const payloads[])
{
	zassert_true(n <= MAX_PAIRS);
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU), "tx tf");
	for (size_t k = 0; k < n; k++) {
		struct rstx_core_packet *p = pkt_with(&tx, payloads[k]);
		int base = tx.count;

		zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, p, tp[k]),
			   "tx slot %u", (unsigned int)k);
		(void)accepted_handle(&tx, base);
	}
	zassert_ok(rstx_core_schedule_skip(&tx.core,
					   TF_TU - (uint32_t)n * SLOT_TU, false));
}

static void rx_slots(const struct rstx_core_rx_params *const rp[], size_t n,
		     rstx_core_handle_t h[])
{
	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	for (size_t k = 0; k < n; k++) {
		int base = rx.count;

		zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU,
						 pkt_create(&rx), false, rp[k]),
			   "rx slot %u", (unsigned int)k);
		h[k] = accepted_handle(&rx, base);
	}
	zassert_ok(rstx_core_schedule_skip(&rx.core,
					   TF_TU - (uint32_t)n * SLOT_TU, false));
}

/* The reception `n`-th to conclude at the receiver's RAL, and how. */
static enum rstx_ral_status ral_rx_end(int n)
{
	int end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, n);

	zassert_true(end >= 0, "the receiver's RAL concluded no reception %d",
		     n);
	return seen[end].rx_schedule_end.command_status;
}

/* No nonce was committed between the receiver's RAL's `n`-th reception
 * end and the one before it, which is the reception it closes. */
static bool committed_in(int n)
{
	int from = n == 0 ? 0 : seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, n - 1);
	int to = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, n);

	for (int i = from; i < to; i++) {
		if (seen[i].id == RSTX_RAL_EVT_NONCE_COMMIT_END) {
			return true;
		}
	}
	return false;
}

/*
 * A protected reception builds its nonce from the short source address
 * and the IV seed the frame carries, and otherwise from the `src_addr`
 * and `aux_sec` it was given.
 *
 * The transmitter sends three frames, sealed under the seed it draws and
 * its `coreShortAddress`: one with no source and no `Aux Sec`, the same
 * again, and one with an EXTENDED source and `Aux Sec`, which carries no
 * short source address. The first reception expects the compact frame
 * and is given both values, the right ones, and delivers it; the second
 * is given a seed one octet off, and its frame fails the integrity code,
 * so the seed it was given is the one the nonce took; the third is given
 * only the short address, which the nonce takes beside the frame's own
 * seed, and delivers the frame.
 */
ZTEST(core_execsec, test_a_reception_takes_the_values_its_frame_omits_from_its_parameters)
{
	static const struct rstx_core_tx_params compact = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
	};
	static const struct rstx_core_tx_params extended = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_EXTENDED,
		.aux_sec_present = true,
	};
	const struct rstx_core_tx_params *const tp[] = {
		&compact, &compact, &extended,
	};
	const uint8_t *const pay[] = { payload_a, payload_b, payload_a };
	struct rstx_core_rx_params rp[3] = {
		{ .frame_control = 0x0039u, .src_addr = TX_ADDR,
		  .has_src_addr = true, .has_aux_sec = true },
		{ .frame_control = 0x0039u, .src_addr = TX_ADDR,
		  .has_src_addr = true, .has_aux_sec = true },
		{ .frame_control = 0x30b9u, .src_addr = TX_ADDR,
		  .has_src_addr = true },
	};
	const struct rstx_core_rx_params *const rpp[] = {
		&rp[0], &rp[1], &rp[2],
	};
	rstx_core_handle_t h[3];

	zassert_ok(rstx_core_config_set(&tx.core,
					RSTX_CORE_ATTR_EXTENDED_ADDRESS,
					0x0123456789abcdefULL));
	seen_install();
	tx_slots(tp, 3, pay);
	zassert_equal(tx.draws, 1, "the transmitter drew %d seeds", tx.draws);
	memcpy(rp[0].aux_sec, tx_seed, sizeof(rp[0].aux_sec));
	memcpy(rp[1].aux_sec, tx_seed, sizeof(rp[1].aux_sec));
	rp[1].aux_sec[0] ^= 0x01u;
	rx_slots(rpp, 3, h);
	run_timeframe();

	expect_delivered(h[0], payload_a);
	expect_failed(h[1]);
	zassert_equal((int)ral_rx_end(1), (int)RSTX_RAL_ERROR_NOT_AUTHENTICATED,
		      "the frame under the wrong seed ended %d at the RAL",
		      (int)ral_rx_end(1));
	expect_delivered(h[2], payload_a);
}

/*
 * Where the frame carries the short source address and the IV seed, the
 * nonce takes them from the frame, whatever the reception was given.
 * Both receptions expect the protocol's header and are given a source
 * address and a seed the transmitter never used, and both deliver their
 * frames.
 */
ZTEST(core_execsec, test_a_reception_takes_the_values_its_frame_carries_over_its_parameters)
{
	static const struct rstx_core_rx_params wrong = {
		.frame_control = RSTX_CORE_HDR_FC_ADDRESSED,
		.src_addr = 0x0999u,
		.has_src_addr = true,
		.aux_sec = { 0xde, 0xad, 0xbe, 0xef },
		.has_aux_sec = true,
	};
	const struct rstx_core_tx_params *const tp[] = {
		&tx_params, &tx_params,
	};
	const struct rstx_core_rx_params *const rpp[] = { &wrong, &wrong };
	const uint8_t *const pay[] = { payload_a, payload_b };
	rstx_core_handle_t h[2];

	tx_slots(tp, 2, pay);
	rx_slots(rpp, 2, h);
	run_timeframe();
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
}

/*
 * At the data event of its header, a protected reception refuses a frame
 * whose Frame Control field differs from its `frame_control`, by
 * cancelling the reception, which ends ERROR_RX_FAILED with no CorePacket
 * and no nonce committed. The first frame carries no `Aux Sec` where the
 * reception expects the protocol's header; the second is the protocol's
 * and is delivered.
 */
ZTEST(core_execsec, test_a_frame_whose_frame_control_differs_is_refused_at_its_data_event)
{
	static const struct rstx_core_tx_params no_aux = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	};
	const struct rstx_core_tx_params *const tp[] = { &no_aux, &tx_params };
	const struct rstx_core_rx_params *const rpp[] = {
		&rx_params, &rx_params,
	};
	const uint8_t *const pay[] = { payload_a, payload_b };
	rstx_core_handle_t h[2];

	seen_install();
	tx_slots(tp, 2, pay);
	rx_slots(rpp, 2, h);
	run_timeframe();

	expect_failed(h[0]);
	zassert_equal((int)ral_rx_end(0), (int)RSTX_RAL_CANCELLED,
		      "the frame of another Frame Control ended %d at the RAL "
		      "rather than being refused by a cancel",
		      (int)ral_rx_end(0));
	zassert_false(committed_in(0), "a nonce was committed for the frame");
	zassert_true(seen_at(RSTX_RAL_EVT_RX_DATA_AVAILABLE, 0) >= 0,
		     "no data event came to refuse the frame at");
	expect_delivered(h[1], payload_b);
}

/*
 * A protected reception refuses a frame where a value its nonce needs is
 * neither in the frame nor given. Both frames carry no `Aux Sec`. The
 * first reception is given the transmitter's seed with its marker clear,
 * which gives no seed: the frame is refused at the data event, by a
 * cancel, with no nonce committed. The second is given the same seed
 * with the marker set and delivers its frame.
 */
ZTEST(core_execsec, test_a_value_the_nonce_needs_and_nothing_gives_refuses_the_frame)
{
	static const struct rstx_core_tx_params no_aux = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	};
	const struct rstx_core_tx_params *const tp[] = { &no_aux, &no_aux };
	struct rstx_core_rx_params rp[2] = {
		{ .frame_control = 0x2039u },
		{ .frame_control = 0x2039u, .has_aux_sec = true },
	};
	const struct rstx_core_rx_params *const rpp[] = { &rp[0], &rp[1] };
	const uint8_t *const pay[] = { payload_a, payload_b };
	rstx_core_handle_t h[2];

	seen_install();
	tx_slots(tp, 2, pay);
	memcpy(rp[0].aux_sec, tx_seed, sizeof(rp[0].aux_sec));
	memcpy(rp[1].aux_sec, tx_seed, sizeof(rp[1].aux_sec));
	rx_slots(rpp, 2, h);
	run_timeframe();

	expect_failed(h[0]);
	zassert_equal((int)ral_rx_end(0), (int)RSTX_RAL_CANCELLED,
		      "the frame no seed was given for ended %d at the RAL",
		      (int)ral_rx_end(0));
	zassert_false(committed_in(0), "a nonce was committed for the frame");
	expect_delivered(h[1], payload_b);
}

/*
 * While security is enabled Core accepts only protected frames. A
 * co-resident client on the sending node, holding the network's key,
 * seals a frame whose Frame Control field is the protected one with
 * `Security Enabled` cleared: the integrity code covers the field as it
 * was sent, so the frame verifies at the receiving RAL, and the
 * receiving Core refuses it at the parse as a frame that says it is not
 * protected. The reception's `frame_control` is the field the frame
 * carries, so the header check at the data event passes it and the parse
 * is what is read. The same frame with the bit set, sealed the same way,
 * is delivered, so the refusal is the bit's.
 */
ZTEST(core_execsec, test_a_protected_reception_refuses_a_frame_without_security_enabled)
{
	for (unsigned int clear = 0; clear < 2; clear++) {
		static uint8_t mem[64];
		static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
		const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED;
		const uint16_t fc = clear ?
				    (uint16_t)(RSTX_CORE_HDR_FC_ADDRESSED &
					       ~0x0008u) :
				    (uint16_t)RSTX_CORE_HDR_FC_ADDRESSED;
		const struct rstx_core_rx_params expect = {
			.frame_control = fc,
		};
		struct rstx_core_packet *received;
		struct rstx_ral_packet_buffer *sent;
		rstx_core_handle_t handle;
		uint8_t *psdu;
		int base;

		world_up();
		seen_install();
		received = pkt_create(&rx);
		zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
		base = rx.count;
		zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, received,
						 false, &expect));
		handle = accepted_handle(&rx, base);
		zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - SLOT_TU,
						   false));

		tx.ral.event_cb = bare_ral_cb;
		tx.ral.user_data = NULL;
		bare_rec.count = 0;
		memset(mem, 0, sizeof(mem));
		zassert_ok(rstx_ral_buffer_create(&tx.ral,
			RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
		sent = bare_rec.evts[bare_rec.count - 1]
			       .buffer_create_end.packet_buffer;
		zassert_not_null(sent);
		zassert_ok(rstx_ral_buffer_configure_regions(&tx.ral, sent, 0u,
			hdr, hdr + PAYLOAD_LEN));
		psdu = sent->psdu;
		psdu[0] = (uint8_t)fc;
		psdu[1] = (uint8_t)(fc >> 8);
		psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] = (uint8_t)TX_ADDR;
		psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF + 1] =
			(uint8_t)(TX_ADDR >> 8);
		memset(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, 0x5a,
		       RSTX_CORE_HDR_AUX_SEC_LEN);
		memcpy(psdu + hdr, payload_a, PAYLOAD_LEN);
		frame_nonce(psdu, nonce);
		struct rstx_ral_tx_params params = {
			.packet = sent,
			.tx_at = (uint64_t)TREF_AHEAD * TU_SIZE,
			.packet_implicit_commit = true,
			.nonce = nonce,
			.nonce_implicit_commit = true,
		};

		zassert_ok(rstx_ral_tx_schedule(&tx.ral, &params));
		run_timeframe();
		expect_first_reception_verified();
		if (clear) {
			expect_failed(handle);
		} else {
			expect_delivered(handle, payload_a);
		}
	}
}

/*
 * A protected frame whose payload is empty is still a protected frame.
 * Its header is the authenticated region and the encrypted region is
 * empty, so the partition asks for protection, the frame airs its MIC
 * behind the header, and the receiver verifies it and delivers a
 * CorePacket of no octets.
 */
ZTEST(core_execsec, test_a_protected_frame_with_no_payload_carries_its_mic)
{
	struct rstx_core_packet *empty = pkt_create(&tx);
	struct rstx_core_packet *into = pkt_create(&rx);
	const struct rstx_core_event *e;
	const uint8_t *aired;
	rstx_core_handle_t heard;
	int base;

	empty->data_len = 0;
	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 false, &rx_params));
	heard = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - SLOT_TU, false));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, empty, &tx_params));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	zassert_equal(empty->pb->psdu_region_unsecured_size, 0u);
	zassert_equal(empty->pb->psdu_region_authenticated_size,
		      RSTX_CORE_HDR_SIZE_ADDRESSED,
		      "the header of an empty protected frame is not "
		      "authenticated");
	zassert_equal(empty->pb->psdu_region_encrypted_size, 0u);
	run_timeframe();
	zassert_equal(rstx_sim_node_last_air(&tx.sim, &aired, NULL),
		      RSTX_CORE_HDR_SIZE_ADDRESSED + MIC_LEN,
		      "an empty protected frame aired no MIC");
	e = rx_end_ok(&rx, heard);
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_SUCCESS,
		      "the empty protected frame ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(e->schedule_rx_end.core_packet->data_len, 0u);
}

/*
 * The nonce carries the TUC's three octets, so a protected transmission
 * whose aired TUC is 2^16 or later is accepted and sealed under a nonce
 * that keeps its third octet. The transmission sits at TUC 2^16 behind a
 * skip, and a co-resident receiver holding the nonce read off the frame's
 * own fields - the third TUC octet 1 - verifies it; a nonce that dropped
 * that octet would not.
 */
ZTEST(core_execsec, test_a_protected_frame_past_two_tuc_octets_keeps_the_third)
{
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	const struct rstx_ral_event *event;
	struct rstx_ral_packet_buffer *listen;
	static uint8_t mem[64];
	const rstx_system_instant_t tref =
		tx.core_port.system_time_now(&tx.core_port) + TREF_AHEAD;
	uint64_t pta;
	int base;

	/* A timeframe long enough to hold a slot past 2^16 TU, at a TU
	 * short enough to keep the whole of it inside the interval
	 * arithmetic every scheduling command is bounded by. */
	zassert_ok(rstx_core_config_set(&tx.core, RSTX_CORE_ATTR_TU_SIZE, 4));
	zassert_ok(rstx_core_tref_set(&tx.core, tref));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, 0x10000u + 8u));
	zassert_ok(rstx_core_schedule_skip(&tx.core, 0x10000u, false));
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, 4u, packet, &tx_params),
		   "a protected transmission at TUC 2^16 was refused");
	(void)accepted_handle(&tx, base);
	frame_nonce(packet->pb->psdu, nonce);
	zassert_equal(nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 1u], 1u,
		      "the frame's TUC is not 2^16, so the third octet is "
		      "not exercised");

	/* TREF in radio time, the simulator's system tick being an exact
	 * number of radio ticks, and the slot's PTA 2^16 TU of 4 ticks
	 * behind it. */
	pta = (uint64_t)tref * cfg.radio_ticks_per_system_tick +
	      0x10000ull * 4u;
	rx.ral.event_cb = bare_ral_cb;
	rx.ral.user_data = NULL;
	bare_rec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&rx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	listen = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(listen);
	zassert_ok(rstx_ral_buffer_configure_regions(&rx.ral, listen, 0,
		RSTX_CORE_HDR_SIZE_ADDRESSED, 40));
	struct rstx_ral_rx_params params = {
		.packet = listen,
		.rx_min_at = pta - 1000u,
		.rx_max_at = pta + 1000u,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_rx_schedule(&rx.ral, &params));
	while (rstx_sim_now(&ether) < pta + 20000u) {
		rstx_sim_advance(&ether, 500);
	}
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the frame at TUC 2^16 did not verify under the nonce "
		      "carrying the TUC's three octets: status %d",
		      (int)event->rx_schedule_end.command_status);
}

/*
 * Core writes a protected frame's header in the authenticated region, so
 * the integrity code covers every octet of it. The Frame Control field's
 * two octets are the header's only octets the nonce does not carry, so
 * they are what the tag alone answers for: altered in flight, each fails
 * the tag and the RAL refuses the frame before Core's parse reads it.
 * The reception is given the altered field as its `frame_control`, so
 * the header check at the data event passes it and the tag is what
 * refuses; each bit altered leaves every field where it was. The second
 * slot's frame, unaltered and received under the field it carries, is
 * delivered each time, which is the sound case beside each refusal.
 */
ZTEST(core_execsec, test_an_authenticated_header_is_covered_by_the_tag)
{
	for (uint16_t off = 0; off < RSTX_CORE_HDR_SIZE_MIN; off++) {
		const struct rstx_core_rx_params altered = {
			.frame_control = (uint16_t)(RSTX_CORE_HDR_FC_ADDRESSED ^
						    (0x01u << (8u * off))),
		};
		const struct rstx_core_tx_params *const tp[] = {
			&tx_params, &tx_params,
		};
		const struct rstx_core_rx_params *const rpp[] = {
			&altered, &rx_params,
		};
		const uint8_t *const pay[] = { payload_a, payload_b };
		rstx_core_handle_t h[2];

		world_up();
		seen_install();
		tx_slots(tp, 2, pay);
		rx_slots(rpp, 2, h);
		rstx_sim_node_tamper_next_rx_masked(&rx.sim, off, 0x01u,
						    RSTX_SIM_TAMPER_NONE, 0);
		run_timeframe();
		expect_first_reception_failed_mic();
		expect_failed(h[0]);
		zassert_true(committed_in(0),
			     "the altered frame was refused before its nonce "
			     "was committed, so the tag did not refuse it");
		expect_delivered(h[1], payload_b);
	}
}

/*
 * On a secured image a frame naming another format ends
 * `ERROR_RX_FAILED` and retains no time fields, so
 * `CORE_Tref_Sync_Command` cannot adopt a reference from it. The Frame
 * Type bits are moved in flight to a value this Core does not
 * implement, which the header check refuses at the data event, the
 * field no longer being the reception's `frame_control`.
 */
ZTEST(core_execsec, test_a_refused_secured_frame_ends_rx_failed_and_yields_no_tref)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	const struct rstx_core_event *e;

	two_slot_exchange(h, th);
	/* Another FORMAT: a Frame Type bit this Core does not implement. */
	rstx_sim_node_tamper_next_rx_masked(&rx.sim, 0, 0x02u,
					    RSTX_SIM_TAMPER_NONE, 0);
	run_timeframe();
	expect_tx_done(th);
	e = rx_end_of(&rx, h[0]);
	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_ERROR_RX_FAILED,
		      "a frame of another format ended %d on a secured image",
		      (int)e->schedule_rx_end.command_status);
	zassert_false(e->schedule_rx_end.has_tfc,
		      "a refused reception carried a timeframe counter");
	zassert_is_null(e->schedule_rx_end.core_packet,
			"a refused frame was delivered");
	/* And no reference can be taken from it, which is what the
	 * retained time fields would have made possible. */
	zassert_true(rstx_core_tref_sync(&rx.core, h[0]) != 0,
		     "a refused reception yielded a time reference");
	expect_delivered(h[1], payload_b);
}

/*
 * A frame that claims this format and this network and then fails its
 * protection ends `ERROR_RX_FAILED` as well, which is what a failed integrity
 * check must end with on a secured image. The octet moved is inside the
 * encrypted body, so every header check passes and only the tag refuses.
 */
ZTEST(core_execsec, test_a_secured_frame_that_fails_its_tag_stays_rx_failed)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	two_slot_exchange(h, th);
	rstx_sim_node_tamper_next_rx(&rx.sim, TAMPER_INDEX);
	run_timeframe();
	expect_tx_done(th);
	expect_failed(h[0]);
	expect_delivered(h[1], payload_b);
}

/*
 * A PPDU ending before the header Core builds the reception's nonce from
 * is not delivered. The sender is a bare RAL client because Core does not
 * write a truncated header. The data event of the header's last octet
 * never comes, so Core commits no nonce, and a frame shorter than the
 * clear region its receiver declared, the MIC and the FCS together is one
 * the RAL refuses for its length, ERROR_FRAME_REJECTED, without waiting
 * for a nonce: the cipher never runs over it and the reception fails.
 */
ZTEST(core_execsec, test_a_frame_shorter_than_the_header_is_not_delivered)
{
	static uint8_t mem[32];
	static const uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN] = { 0x35 };
	struct rstx_core_packet *received = pkt_create(&rx);
	struct rstx_ral_packet_buffer *sent;
	rstx_core_handle_t handle;
	int base;
	int end;

	seen_install();
	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, received,
					 false, &rx_params));
	handle = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - SLOT_TU, false));

	/* This client's eight plain octets plus four MIC octets do not
	 * reach the receiving Core's fifteen-octet authenticated region. */
	tx.ral.event_cb = bare_ral_cb;
	tx.ral.user_data = NULL;
	bare_rec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&tx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	sent = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(sent);
	zassert_ok(rstx_ral_buffer_configure_regions(&tx.ral, sent, 8, 0, 8));
	memset(sent->psdu, 0x35, 8);
	struct rstx_ral_tx_params params = {
		.packet = sent,
		.tx_at = (uint64_t)TREF_AHEAD * TU_SIZE,
		.packet_implicit_commit = true,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_tx_schedule(&tx.ral, &params));
	run_timeframe();
	expect_failed(handle);
	end = seen_at(RSTX_RAL_EVT_RX_SCHEDULE_END, 0);
	zassert_true(end >= 0, "the receiver's RAL concluded no reception");
	zassert_equal((int)seen[end].rx_schedule_end.command_status,
		      (int)RSTX_RAL_ERROR_FRAME_REJECTED,
		      "the short frame ended %d at the RAL",
		      (int)seen[end].rx_schedule_end.command_status);
	zassert_equal(seen_at(RSTX_RAL_EVT_NONCE_COMMIT_END, 0), -1,
		      "a nonce was committed for a frame refused for its "
		      "length");
}

/*
 * The nonce Core commits is the IV seed the frame's `Aux Sec` carries
 * followed by its source address, its four timeframe counter octets and
 * its three TUC octets. A co-resident receiver holding exactly those
 * octets, in that order, authenticates the frame Core sent. The frame
 * goes in the second slot, so its TUC is not zero and a layout that
 * moved the header fields against each other forms a different nonce.
 */
ZTEST(core_execsec, test_the_default_layout_is_the_seed_then_the_counters)
{
	static uint8_t mem[64];
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	struct rstx_ral_packet_buffer *listen;
	const struct rstx_ral_event *event;
	uint64_t now = rstx_sim_now(&ether);
	uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_skip(&tx.core, SLOT_TU, false));
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &tx_params));
	zassert_ok(rstx_core_schedule_skip(&tx.core, SKIP_TU, false));
	frame_nonce(packet->pb->psdu, nonce);
	zassert_true(nonce[RSTX_CORE_HDR_AUX_SEC_LEN +
			   RSTX_CORE_HDR_SHORT_ADDR_LEN +
			   RSTX_CORE_HDR_TFC_LEN] != 0U ||
		     nonce[RSTX_CORE_HDR_AUX_SEC_LEN +
			   RSTX_CORE_HDR_SHORT_ADDR_LEN +
			   RSTX_CORE_HDR_TFC_LEN + 1U] != 0U,
		     "the frame's TUC is zero, so the order is not exercised");

	rx.ral.event_cb = bare_ral_cb;
	rx.ral.user_data = NULL;
	bare_rec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&rx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	listen = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(listen);
	zassert_ok(rstx_ral_buffer_configure_regions(&rx.ral, listen, 0,
		RSTX_CORE_HDR_SIZE_ADDRESSED, 40));
	struct rstx_ral_rx_params params = {
		.packet = listen,
		.rx_min_at = now + (uint64_t)(TREF_AHEAD + SLOT_TU) * TU_SIZE -
			     2U * cfg.min_schedule_lead,
		.rx_max_at = now + (uint64_t)(TREF_AHEAD + 2U * SLOT_TU) * TU_SIZE,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_rx_schedule(&rx.ral, &params));
	run_timeframe();
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the layout is not Aux Sec, source, counter, TUC: "
		      "status %d",
		      (int)event->rx_schedule_end.command_status);
}

/*
 * The exchange a follower relays in: the transmitter sends `payload_a`
 * in the first slot, which the receiver synchronizes from inside its
 * end event, and the receiver sends `payload_b` in the second slot,
 * accepted before the sync, which the transmitter receives. Returns the
 * receiver's queued CorePacket and the handle under which the
 * transmitter received it.
 */
static struct rstx_core_packet *relay_exchange(rstx_core_handle_t *heard)
{
	struct rstx_core_packet *sent = pkt_with(&tx, payload_a);
	struct rstx_core_packet *into = pkt_create(&rx);
	struct rstx_core_packet *relay = pkt_with(&rx, payload_b);
	struct rstx_core_packet *back = pkt_create(&tx);
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 false, &rx_params),
		   "rx slot 0");
	sync_on_rx_end = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_tx(&rx.core, SLOT_TU, relay, &tx_params),
		   "rx relay slot 1");
	zassert_ok(rstx_core_schedule_skip(&rx.core, SKIP_TU, false), "rx skip");

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU), "tx tf");
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, sent, &tx_params),
		   "tx slot 0");
	base = tx.count;
	zassert_ok(rstx_core_schedule_rx(&tx.core, SLOT_TU, back,
					 false, &rx_params),
		   "tx listens in slot 1");
	*heard = accepted_handle(&tx, base);
	zassert_ok(rstx_core_schedule_skip(&tx.core, SKIP_TU, false), "tx skip");
	return relay;
}

/* What the transmitter received in the second slot, delivered. */
static const uint8_t *relay_heard(rstx_core_handle_t heard)
{
	const struct rstx_core_event *e = rx_end_of(&tx, heard);
	const struct rstx_core_packet *p;

	zassert_not_null(e, "the relay was not heard");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_SUCCESS, "the relay was heard with %d",
		      (int)e->schedule_rx_end.command_status);
	p = e->schedule_rx_end.core_packet;
	zassert_equal(p->data_len, PAYLOAD_LEN);
	zassert_mem_equal(p->data, payload_b, PAYLOAD_LEN,
			  "the relay's payload differs");
	return p->pb->psdu;
}

/* The sink and its argument a co-resident client displaced from a node's
 * RAL, so it can hand the RAL back to Core between its own commands. */
static rstx_ral_event_cb_t bare_prev_cb;
static void *bare_prev_ud;

static void bare_take(struct node *n)
{
	bare_prev_cb = n->ral.event_cb;
	bare_prev_ud = n->ral.user_data;
	n->ral.event_cb = bare_ral_cb;
	n->ral.user_data = NULL;
	bare_rec.count = 0;
}

static void bare_give_back(struct node *n)
{
	n->ral.event_cb = bare_prev_cb;
	n->ral.user_data = bare_prev_ud;
}

/* A frame of the protected shape Core writes, aired by a co-resident
 * client on the transmitter's RAL at the first slot's PTA, carrying
 * `seed` in its `Aux Sec` and sealed under the nonce Core's layout forms
 * from it: what a node with another seed sends. */
static void bare_send_seeded(const uint8_t *seed)
{
	static uint8_t mem[64];
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED;
	struct rstx_ral_packet_buffer *sent;
	uint8_t *psdu;

	bare_take(&tx);
	memset(mem, 0, sizeof(mem));
	zassert_ok(rstx_ral_buffer_create(&tx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	sent = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(sent);
	zassert_ok(rstx_ral_buffer_configure_regions(&tx.ral, sent, 0u, hdr,
						     hdr + PAYLOAD_LEN));
	psdu = sent->psdu;
	psdu[0] = (uint8_t)RSTX_CORE_HDR_FC_ADDRESSED;
	psdu[1] = (uint8_t)(RSTX_CORE_HDR_FC_ADDRESSED >> 8);
	psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] = (uint8_t)TX_ADDR;
	psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF + 1] = (uint8_t)(TX_ADDR >> 8);
	memcpy(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, seed,
	       RSTX_CORE_HDR_AUX_SEC_LEN);
	memcpy(psdu + hdr, payload_a, PAYLOAD_LEN);
	frame_nonce(psdu, nonce);
	struct rstx_ral_tx_params params = {
		.packet = sent,
		.tx_at = (uint64_t)TREF_AHEAD * TU_SIZE,
		.packet_implicit_commit = true,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_tx_schedule(&tx.ral, &params));
}

/*
 * The `Aux Sec` a node's Core writes into the header of the transmission
 * it accepts next, in the timeframe after the current one, `slots` slots
 * in. Read off the header written at acceptance, since that is where the
 * seed the frame is sealed under is fixed.
 */
static const uint8_t *next_frame_aux_sec(struct node *n,
					 struct rstx_core_packet *p,
					 unsigned int slots)
{
	zassert_ok(rstx_core_schedule_timeframe(&n->core, TF_TU));
	if (slots != 0u) {
		zassert_ok(rstx_core_schedule_skip(&n->core, slots * SLOT_TU,
						   false));
	}
	zassert_ok(rstx_core_schedule_tx(&n->core, SLOT_TU, p, &tx_params),
		   "the next transmission was refused");
	return p->pb->psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF;
}

/* The first synchronization of the exchange a follower relays in: the
 * receiver synchronizes from a frame a co-resident client airs under
 * `seed` in its first timeframe, inside the reception's end event, and
 * so holds the TFC 0 that frame carried. */
static void sync_from_seeded(const uint8_t *seed)
{
	struct rstx_core_packet *into = pkt_create(&rx);
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 false, &rx_params),
		   "rx slot 0");
	sync_on_rx_end = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - SLOT_TU, false),
		   "rx skip");
	bare_send_seeded(seed);
	run_to_second_slot();
	bare_give_back(&tx);
	zassert_equal(sync_on_rx_end_ret, 0,
		      "the first sync returned %d", sync_on_rx_end_ret);
}

/*
 * A synchronization takes no IV seed. The receiver synchronizes from a
 * frame a co-resident client airs under a seed of its own in
 * `Aux Sec`, and so holds that frame's TFC and no seed; the protected
 * transmission it accepts next, supplying no `aux_sec`, finds Core
 * holding none and draws one, and its header carries the drawn seed
 * rather than the one the frame it synchronized from carried. A relay
 * passes the seed of the frame it relays as `aux_sec` instead.
 */
ZTEST(core_execsec, test_a_synchronization_takes_no_seed)
{
	static const uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0xa5, 0x5a, 0xc3, 0x3c,
	};
	const uint8_t *aired;

	sync_from_seeded(first);
	zassert_equal(rx.draws, 0, "the receiver drew a seed to synchronize");
	aired = next_frame_aux_sec(&rx, pkt_with(&rx, payload_a), 0u);
	zassert_equal(rx.draws, 1, "the receiver drew %d seeds for its first "
		      "protected transmission", rx.draws);
	zassert_true(memcmp(rx.drawn, first, sizeof(first)) != 0,
		     "the receiver drew the frame's seed, so the test cannot "
		     "tell which one it holds");
	zassert_mem_equal(aired, rx.drawn, RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the transmission does not carry the seed its Core "
			  "drew");
}

/*
 * While protection is on, Core fixes the header and the nonce of
 * a transmission when it accepts it, and a later change of the
 * TFC changes neither.
 *
 * The receiver holds the TFC 0 it synchronized from, and releases it
 * with a `CORE_Tref_Set_Command` at the reference it holds,
 * which is what lets a later synchronization set another; it then
 * queues a protected relay in its second timeframe, under that
 * timeframe's counter, 1, and the seed it draws for it. The
 * transmitter, whose counter is established at 7, sends under a seed of
 * its own, and the receiver synchronizes from that frame inside the end
 * event of the reception ahead of the relay, setting the counter 7 -
 * read off that reception. The relay still goes on air with the counter
 * and the seed it was accepted with, and the transmitter verifies it
 * under the nonce those build, so the nonce did not follow the counter
 * either: a header and a nonce that moved apart would fail the tag. The
 * transmitter holds the TFC 7 from its own protected transmission and
 * would refuse a frame carrying another, which is what the Security
 * Overview says such a relay meets; it releases it with a Set at the
 * reference it holds before its reception is submitted, so it reads the
 * relay under the values the relay carries.
 */
ZTEST(core_execsec, test_a_queued_protected_frame_keeps_its_header_and_nonce_across_a_sync)
{
	static const uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0xa5, 0x5a, 0xc3, 0x3c,
	};
	rstx_system_instant_t t0 = rx.core.tref_sys;
	const struct rstx_core_event *e = NULL;
	struct rstx_core_packet *relay;
	rstx_core_handle_t heard;
	const uint8_t *psdu;

	sync_from_seeded(first);
	zassert_ok(rstx_core_tref_set(&rx.core, rx.core.tref_sys),
		   "the receiver's release");
	zassert_ok(rstx_core_tref_set(&tx.core, t0 + TF_TU), "tx tref");
	zassert_ok(rstx_core_config_set(&tx.core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER, 7u),
		   "the transmitter's counter");
	relay = relay_exchange(&heard);
	zassert_equal(le_counter(relay->pb->psdu), 1u,
		      "the relay was accepted under counter %u",
		      (unsigned int)le_counter(relay->pb->psdu));
	zassert_ok(rstx_core_tref_set(&tx.core, t0 + TF_TU),
		   "the transmitter's release");
	run_timeframe();

	zassert_equal(sync_on_rx_end_ret, 0,
		      "the sync from inside the end event returned %d",
		      sync_on_rx_end_ret);
	for (int i = 0; i < rx.count; i++) {
		if (rx.evts[i].id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
		    rx.evts[i].schedule_rx_end.command_status ==
		    RSTX_CORE_SUCCESS) {
			e = &rx.evts[i];
		}
	}
	zassert_not_null(e, "the receiver heard nothing in its second "
			 "timeframe");
	zassert_true(e->schedule_rx_end.has_tfc &&
		     e->schedule_rx_end.tfc == 7u,
		     "the frame the receiver synchronized from did not carry "
		     "counter 7, so the sync moved nothing");
	psdu = relay_heard(heard);
	zassert_equal(le_counter(psdu), 1u,
		      "the relay aired counter %u, not the one it was "
		      "accepted under", (unsigned int)le_counter(psdu));
	zassert_mem_equal(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, rx.drawn,
			  RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the relay aired a seed it was not accepted with");
}

/*
 * A Core that drew a seed of its own keeps it across a synchronization,
 * which takes none, so a network's originator is never re-seeded by a
 * frame it hears. The receiver holds no seed when it queues its relay,
 * so it draws one there; the frame it sends after syncing from the
 * transmitter carries that seed and is verified under it, and so does
 * the frame it accepts after the sync, with no draw: its TFC is past
 * the relay's.
 */
ZTEST(core_execsec, test_a_node_with_its_own_seed_keeps_it_across_a_sync)
{
	rstx_core_handle_t heard;
	const uint8_t *psdu;

	(void)relay_exchange(&heard);
	zassert_equal(rx.draws, 1, "the receiver drew %d seeds for its relay",
		      rx.draws);
	zassert_true(memcmp(rx.drawn, tx_seed, sizeof(rx.drawn)) != 0,
		     "the two nodes drew one seed, so the test cannot tell "
		     "which one the relay airs");
	run_timeframe();

	zassert_equal(sync_on_rx_end_ret, 0,
		      "the sync from inside the end event returned %d",
		      sync_on_rx_end_ret);
	psdu = relay_heard(heard);
	zassert_mem_equal(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, rx.drawn,
			  RSTX_CORE_HDR_AUX_SEC_LEN,
			  "a node's own seed was replaced by the one it heard");
	zassert_mem_equal(next_frame_aux_sec(&rx, pkt_with(&rx, payload_a), 3u),
			  rx.drawn, RSTX_CORE_HDR_AUX_SEC_LEN,
			  "a frame accepted after the sync does not carry the "
			  "node's own seed");
	zassert_equal(rx.draws, 1, "the receiver drew %d seeds", rx.draws);
}

/*
 * A frame a co-resident key holder airs on the transmitter's RAL at
 * `tx_at`: no destination, the Frame Control field `fc` with the fields
 * it announces - a SHORT source TX_ADDR, the counter `tfc`, the TUC `tuc`
 * and `Aux Sec` `seed` - and `payload_a` behind the header, sealed under
 * the nonce built from `seed`, TX_ADDR, `nonce_tfc` and `nonce_tuc`.
 * The buffer the previous call aired from is given back to the RAL first,
 * its frame being on air no longer. `auth` is the authenticated region it
 * is sealed with, 0 for the header `fc` lays out, which is what any
 * sender of that header seals; a key holder forging a frame for a
 * receiver that expects a shorter header seals under that receiver's.
 */
static struct rstx_ral_packet_buffer *bare_air_pb;

static void bare_air_as(uint64_t tx_at, uint16_t fc, uint16_t auth,
			uint32_t tfc, uint32_t tuc, uint32_t nonce_tfc,
			uint32_t nonce_tuc, const uint8_t *seed)
{
	static uint8_t mem[64];
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint16_t hdr = RSTX_CORE_HDR_SIZE_MIN;
	uint8_t *psdu;

	bare_take(&tx);
	if (bare_air_pb != NULL) {
		zassert_ok(rstx_ral_buffer_delete(&tx.ral, bare_air_pb));
	}
	memset(mem, 0, sizeof(mem));
	zassert_ok(rstx_ral_buffer_create(&tx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	bare_air_pb = bare_rec.evts[bare_rec.count - 1]
			      .buffer_create_end.packet_buffer;
	zassert_not_null(bare_air_pb);
	psdu = bare_air_pb->psdu;
	psdu[0] = (uint8_t)fc;
	psdu[1] = (uint8_t)(fc >> 8);
	if (((fc >> 12) & 0x3u) == (uint16_t)RSTX_CORE_ADDR_MODE_SHORT) {
		psdu[hdr++] = (uint8_t)TX_ADDR;
		psdu[hdr++] = (uint8_t)(TX_ADDR >> 8);
	}
	if ((fc & 0x0010u) != 0u) {
		for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
			psdu[hdr++] = (uint8_t)(tfc >> (8u * i));
		}
	}
	if ((fc & 0x0020u) != 0u) {
		for (unsigned int i = 0; i < RSTX_CORE_HDR_TUC_LEN; i++) {
			psdu[hdr++] = (uint8_t)(tuc >> (8u * i));
		}
	}
	if ((fc & 0x0080u) != 0u) {
		memcpy(psdu + hdr, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
		hdr += RSTX_CORE_HDR_AUX_SEC_LEN;
	}
	memcpy(nonce, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
	nonce[4] = (uint8_t)TX_ADDR;
	nonce[5] = (uint8_t)(TX_ADDR >> 8);
	for (unsigned int i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
		nonce[6 + i] = (uint8_t)(nonce_tfc >> (8u * i));
	}
	for (unsigned int i = 0; i < RSTX_CORE_HDR_TUC_LEN; i++) {
		nonce[10 + i] = (uint8_t)(nonce_tuc >> (8u * i));
	}
	memcpy(psdu + hdr, payload_a, PAYLOAD_LEN);
	zassert_ok(rstx_ral_buffer_configure_regions(&tx.ral, bare_air_pb, 0u,
						     auth != 0u ? auth : hdr,
						     hdr + PAYLOAD_LEN));
	struct rstx_ral_tx_params params = {
		.packet = bare_air_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_tx_schedule(&tx.ral, &params));
	bare_give_back(&tx);
}

static void bare_air(uint64_t tx_at, uint16_t fc, uint32_t tfc, uint32_t tuc,
		     uint32_t nonce_tfc, uint32_t nonce_tuc, const uint8_t *seed)
{
	bare_air_as(tx_at, fc, 0u, tfc, tuc, nonce_tfc, nonce_tuc, seed);
}

/* The PTA of the receiver's `slot`-th action slot of the timeframe it
 * scheduled last, in radio time: TREF in radio time, the offset being 0
 * and the slots `SLOT_TU` long. */
static uint64_t rx_slot_pta(unsigned int slot)
{
	return rx.core.tref_radio + (uint64_t)slot * SLOT_TU * TU_SIZE;
}

/* The receiver synchronized from a frame of TFC 0 aired at its first
 * timeframe's first slot, so it holds a TFC, and its next timeframe
 * scheduled - TFC 1 - with `n` receptions given `rp`. */
static void held_then_slots(const struct rstx_core_rx_params *const rp[],
			    size_t n, rstx_core_handle_t h[])
{
	static const uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0xa5, 0x5a, 0xc3, 0x3c,
	};

	bare_air_pb = NULL;
	sync_from_seeded(first);
	rx_slots(rp, n, h);
}

/*
 * A receiver that holds a TFC refuses a frame whose TFC or TUC differs
 * from its own, and builds its nonce from its own: a frame replayed in
 * another slot or timeframe does not pass the check (core-overview.md,
 * Nonce).
 *
 * The receiver synchronizes from a frame of TFC 0, and so holds a TFC; its
 * next timeframe is TFC 1. A key holder airs, at that timeframe's first
 * slot, a frame carrying TFC 1 and TUC 0, which is the receiver's own and
 * is delivered; at the second slot the same frame again, its TUC 0 where
 * the receiver's is 64; and at the third a frame carrying TFC 0 and the
 * receiver's TUC 128. Each of the last two is refused at the data event,
 * by a cancel, with no nonce committed.
 */
ZTEST(core_execsec, test_a_receiver_holding_a_tfc_refuses_a_frame_of_another_position)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	const struct rstx_core_rx_params *const rpp[] = {
		&rx_params, &rx_params, &rx_params,
	};
	const uint16_t fc = RSTX_CORE_HDR_FC_ADDRESSED;
	rstx_core_handle_t h[3];

	held_then_slots(rpp, 3, h);
	seen_install();
	bare_air(rx_slot_pta(0), fc, 1u, 0u, 1u, 0u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(1) - 2000u);
	bare_air(rx_slot_pta(1), fc, 1u, 0u, 1u, 0u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(2) - 2000u);
	bare_air(rx_slot_pta(2), fc, 0u, 128u, 0u, 128u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(3));

	expect_delivered(h[0], payload_a);
	for (int k = 1; k < 3; k++) {
		expect_failed(h[k]);
		zassert_equal((int)ral_rx_end(k), (int)RSTX_RAL_CANCELLED,
			      "slot %d: the frame of another position ended %d "
			      "at the RAL", k, (int)ral_rx_end(k));
		zassert_false(committed_in(k),
			      "slot %d: a nonce was committed for it", k);
	}
}

/*
 * A `CORE_Tref_Set_Command` releases the TFC Core holds, so a reception
 * after it takes the TFC and TUC the frame carries. A key holder airs a
 * frame of TFC 9 at the first slot of the receiver's next timeframe,
 * sealed under the values it carries. The receiver that still holds the
 * TFC it synchronized from refuses it; the one that set its TREF again
 * at the reference it holds, which moves nothing else, delivers it.
 */
ZTEST(core_execsec, test_a_set_releases_the_tfc_so_a_frame_of_another_numbering_verifies)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	static const uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0xa5, 0x5a, 0xc3, 0x3c,
	};
	const struct rstx_core_rx_params *const rpp[] = { &rx_params };

	for (unsigned int set = 0; set < 2u; set++) {
		rstx_core_handle_t h[1];

		world_up();
		bare_air_pb = NULL;
		sync_from_seeded(first);
		if (set) {
			zassert_ok(rstx_core_tref_set(&rx.core,
						      rx.core.tref_sys),
				   "the Set was refused");
		}
		rx_slots(rpp, 1, h);
		seen_install();
		bare_air(rx_slot_pta(0), RSTX_CORE_HDR_FC_ADDRESSED, 9u, 0u,
			 9u, 0u, seed);
		rstx_sim_advance_to(&ether, rx_slot_pta(1));
		if (set) {
			expect_delivered(h[0], payload_a);
		} else {
			expect_failed(h[0]);
			zassert_equal((int)ral_rx_end(0),
				      (int)RSTX_RAL_CANCELLED,
				      "the frame of another numbering ended %d "
				      "at the RAL", (int)ral_rx_end(0));
		}
	}
}

/*
 * A `CORE_Tref_Set_Command` Core refuses establishes no TREF and
 * releases no TFC. The receiver synchronizes from a frame of TFC 0, so
 * it holds that TFC, and issues a Set at an instant it cannot place, far
 * enough off that its radio time extrapolation leaves the signed 64-bit
 * difference the conversion forms, which Core refuses. A key holder's
 * frame of TFC 9 at the first slot of the receiver's next timeframe is
 * refused at the data event all the same; in the other arm the Set is
 * one Core accepts, at the reference the receiver holds, and the frame
 * is delivered.
 */
ZTEST(core_execsec, test_a_refused_set_releases_nothing)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	static const uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0xa5, 0x5a, 0xc3, 0x3c,
	};
	const struct rstx_core_rx_params *const rpp[] = { &rx_params };

	for (unsigned int accepted = 0; accepted < 2u; accepted++) {
		rstx_core_handle_t h[1];
		const struct rstx_core_event *e;
		rstx_system_instant_t at;
		int base;

		world_up();
		bare_air_pb = NULL;
		sync_from_seeded(first);
		base = rx.count;
		zassert_ok(rstx_core_tref_get(&rx.core), "Tref_Get");
		e = evt_from(&rx, base, RSTX_CORE_EVT_TREF_GET_END);
		zassert_not_null(e, "Tref_Get emitted no end event");
		at = accepted != 0u ? e->tref_get_end.tref :
		     rx.core_port.system_time_now(&rx.core_port) +
		     (1ull << 60);
		base = rx.count;
		(void)rstx_core_tref_set(&rx.core, at);
		e = evt_from(&rx, base, RSTX_CORE_EVT_TREF_SET_END);
		zassert_not_null(e, "the Set emitted no end event");
		zassert_equal((int)e->tref_set_end.command_status,
			      accepted != 0u ? (int)RSTX_CORE_SUCCESS :
			      (int)RSTX_CORE_ERROR_INVALID_VALUE,
			      "the Set ended %d",
			      (int)e->tref_set_end.command_status);
		rx_slots(rpp, 1, h);
		seen_install();
		bare_air(rx_slot_pta(0), RSTX_CORE_HDR_FC_ADDRESSED, 9u, 0u,
			 9u, 0u, seed);
		rstx_sim_advance_to(&ether, rx_slot_pta(1));
		if (accepted != 0u) {
			expect_delivered(h[0], payload_a);
		} else {
			expect_failed(h[0]);
			zassert_equal((int)ral_rx_end(0),
				      (int)RSTX_RAL_CANCELLED,
				      "the frame of another numbering ended %d "
				      "at the RAL", (int)ral_rx_end(0));
		}
	}
}

/*
 * The receiver's first timeframe, numbered 0, on a node that has never
 * synchronized: a protected transmission of `payload_b` in slot 0 where
 * `first_tx` asks for one, and a skip there otherwise, then receptions
 * given `rx_params` in slots 1 and 2 and the rest skipped. Returns the
 * transmission's handle through `th` and the receptions' through `h`.
 */
static void originate_then_listen(bool first_tx, rstx_core_handle_t *th,
				  rstx_core_handle_t h[2])
{
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	if (first_tx) {
		base = rx.count;
		zassert_ok(rstx_core_schedule_tx(&rx.core, SLOT_TU,
						 pkt_with(&rx, payload_b),
						 &tx_params),
			   "rx transmission in slot 0");
		*th = accepted_handle(&rx, base);
	} else {
		zassert_ok(rstx_core_schedule_skip(&rx.core, SLOT_TU, false),
			   "rx skip in slot 0");
	}
	for (int k = 0; k < 2; k++) {
		base = rx.count;
		zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU,
						 pkt_create(&rx), false,
						 &rx_params),
			   "rx slot %d", k + 1);
		h[k] = accepted_handle(&rx, base);
	}
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - 3u * SLOT_TU,
					   false), "rx skip");
}

/* A key holder's frame of TFC 9 at the receiver's slot 1 and one of its
 * own TFC 0 at slot 2, each sealed under the TFC and the TUC it carries,
 * and the ether run to the end of slot 2. */
static void air_another_numbering_then_the_own(void)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	const uint16_t fc = RSTX_CORE_HDR_FC_ADDRESSED;

	bare_air_pb = NULL;
	bare_air(rx_slot_pta(1), fc, 9u, SLOT_TU, 9u, SLOT_TU, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(2) - 2000u);
	bare_air(rx_slot_pta(2), fc, 0u, 2u * SLOT_TU, 0u, 2u * SLOT_TU, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(3));
}

/*
 * A Core that holds no TFC, because no `CORE_Tref_Sync_Command` has set
 * one, holds one from its first protected transmission - the node that
 * originates a network's TFC values (core-overview.md, Nonce). From then
 * on its protected receptions take its own TFC and TUC and refuse a
 * frame carrying others.
 *
 * Two receivers that never synchronized, each listening in slots 1 and 2
 * of its first timeframe, TFC 0. A key holder airs a frame of TFC 9 in
 * slot 1 and one of TFC 0 in slot 2, each sealed under the values it
 * carries. The receiver that has transmitted nothing holds no TFC, takes
 * each frame's own and delivers both. The one whose slot 0 is its first
 * protected transmission refuses the frame of TFC 9 at the data event,
 * by a cancel and with no nonce committed, and delivers the frame of its
 * own TFC and TUC.
 */
ZTEST(core_execsec, test_the_originator_holds_its_tfc_from_its_first_protected_transmission)
{
	for (unsigned int originates = 0; originates < 2u; originates++) {
		rstx_core_handle_t th = RSTX_CORE_HANDLE_INVALID;
		rstx_core_handle_t h[2];
		const struct rstx_core_event *e;

		world_up();
		originate_then_listen(originates != 0u, &th, h);
		seen_install();
		air_another_numbering_then_the_own();

		expect_delivered(h[1], payload_a);
		if (originates == 0u) {
			expect_delivered(h[0], payload_a);
			continue;
		}
		e = tx_end_of(&rx, th);
		zassert_not_null(e, "the first transmission never ended");
		zassert_equal((int)e->schedule_tx_end.command_status,
			      (int)RSTX_CORE_SUCCESS,
			      "the first transmission ended %d",
			      (int)e->schedule_tx_end.command_status);
		expect_failed(h[0]);
		zassert_equal((int)ral_rx_end(0), (int)RSTX_RAL_CANCELLED,
			      "the frame of another numbering ended %d at the "
			      "RAL", (int)ral_rx_end(0));
		zassert_false(committed_in(0),
			      "a nonce was committed for the frame of another "
			      "numbering");
	}
}

/*
 * The hold begins at the ACCEPTANCE of the first protected transmission,
 * where Core fixes the frame's TFC with its header and nonce, and not
 * when the frame goes on air: a first transmission cancelled before its
 * PTA, which never airs, leaves Core holding the TFC all the same. The
 * receiver's first timeframe carries a protected transmission in slot 0,
 * cancelled at once, and receptions in slots 1 and 2: the frame of TFC 9
 * is refused at the data event and the frame of the receiver's own TFC 0
 * and TUC is delivered.
 */
ZTEST(core_execsec, test_a_first_transmission_cancelled_unsent_still_holds_the_tfc)
{
	rstx_core_handle_t th = RSTX_CORE_HANDLE_INVALID;
	rstx_core_handle_t h[2];
	const struct rstx_core_event *e;

	originate_then_listen(true, &th, h);
	seen_install();
	zassert_ok(rstx_core_cancel(&rx.core, th), "the cancel was refused");
	e = tx_end_of(&rx, th);
	zassert_not_null(e, "the cancelled transmission never ended");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_CANCELLED,
		      "the cancelled transmission ended %d",
		      (int)e->schedule_tx_end.command_status);
	air_another_numbering_then_the_own();

	expect_failed(h[0]);
	zassert_equal((int)ral_rx_end(0), (int)RSTX_RAL_CANCELLED,
		      "the frame of another numbering ended %d at the RAL",
		      (int)ral_rx_end(0));
	expect_delivered(h[1], payload_a);
}

/*
 * A reception queued in a timeframe scheduled after the one a
 * synchronization's frame was received in takes the TFC that
 * synchronization gives its timeframe - the frame's advanced by the
 * timeframes scheduled since - and not the one its timeframe was accepted
 * under, because Core takes a reception's TFC when it submits it.
 *
 * A receiver that never synchronized schedules its first timeframe, TFC
 * 0, with a reception in slot 0, and its second, TFC 1, with a reception
 * in slot 0, before either runs. A key holder airs a frame of TFC 7 into
 * the first, which the receiver synchronizes from inside the reception's
 * end event: the first timeframe's TFC is 7, the second's 8, and Core
 * holds a TFC. Into the second reception the key holder airs a frame of
 * TFC 8, which is delivered, and in the other arm one of TFC 1, the
 * number the second timeframe was accepted under, which is refused at
 * the data event.
 */
ZTEST(core_execsec, test_a_reception_queued_across_a_sync_takes_the_tfc_it_sets)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	const uint16_t fc = RSTX_CORE_HDR_FC_ADDRESSED;

	for (unsigned int arm = 0; arm < 2u; arm++) {
		const uint32_t second = arm == 0u ? 8u : 1u;
		rstx_core_handle_t h[2];
		uint64_t pta[2];
		int base;

		world_up();
		for (int k = 0; k < 2; k++) {
			zassert_ok(rstx_core_schedule_timeframe(&rx.core,
								TF_TU),
				   "rx tf %d", k);
			pta[k] = rx_slot_pta(0);
			base = rx.count;
			zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU,
							 pkt_create(&rx), false,
							 &rx_params),
				   "rx slot in timeframe %d", k);
			h[k] = accepted_handle(&rx, base);
			zassert_ok(rstx_core_schedule_skip(&rx.core,
							   TF_TU - SLOT_TU,
							   false),
				   "rx skip %d", k);
		}
		sync_on_rx_end = h[0];
		seen_install();
		bare_air_pb = NULL;
		bare_air(pta[0], fc, 7u, 0u, 7u, 0u, seed);
		rstx_sim_advance_to(&ether, pta[1] - 2000u);
		zassert_equal(sync_on_rx_end_ret, 0,
			      "arm %u: the sync from the first reception "
			      "returned %d", arm, sync_on_rx_end_ret);
		bare_air(pta[1], fc, second, 0u, second, 0u, seed);
		rstx_sim_advance_to(&ether, pta[1] + (uint64_t)SLOT_TU * TU_SIZE);

		expect_delivered(h[0], payload_a);
		if (arm == 0u) {
			expect_delivered(h[1], payload_a);
		} else {
			expect_failed(h[1]);
			zassert_equal((int)ral_rx_end(1),
				      (int)RSTX_RAL_CANCELLED,
				      "the frame of the accepted numbering "
				      "ended %d at the RAL", (int)ral_rx_end(1));
		}
	}
}

/*
 * Core reads whether it holds a TFC, and the TFC of a reception's
 * timeframe, when it submits the reception, the instant the reception's
 * channel is selected, and a command that changes either while the
 * reception is submitted reaches only the receptions submitted after it.
 *
 * A receiver that never synchronized schedules, in its first timeframe,
 * TFC 0, a reception in slot 0, a protected transmission in slot 1 and a
 * reception in slot 2. The first reception is submitted at once, holding
 * no TFC; the transmission's acceptance after it makes Core hold one.
 * A key holder's frame of TFC 9 reaches the first reception, which takes
 * the frame's TFC and TUC, as it was submitted holding none, and delivers
 * it. Once the transmission has flown and the second reception is
 * submitted, holding TFC 0, the receiver synchronizes from the first
 * reception, which sets its TFC to 9; the key holder's frame of TFC 0 in
 * slot 2 is delivered under the TFC the second reception was submitted
 * with.
 */
ZTEST(core_execsec, test_a_reception_reads_the_hold_and_its_tfc_when_it_is_submitted)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	const uint16_t fc = RSTX_CORE_HDR_FC_ADDRESSED;
	rstx_core_handle_t h[2];
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, pkt_create(&rx),
					 false, &rx_params), "rx slot 0");
	h[0] = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_tx(&rx.core, SLOT_TU,
					 pkt_with(&rx, payload_b), &tx_params),
		   "rx transmission in slot 1");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, pkt_create(&rx),
					 false, &rx_params), "rx slot 2");
	h[1] = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - 3u * SLOT_TU,
					   false), "rx skip");

	bare_air_pb = NULL;
	bare_air(rx_slot_pta(0), fc, 9u, 0u, 9u, 0u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(2) - 2000u);
	expect_delivered(h[0], payload_a);
	zassert_ok(rstx_core_tref_sync(&rx.core, h[0]),
		   "the sync from the first reception was refused");
	zassert_ok(rstx_core_config_get(&rx.core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER));
	zassert_equal(rx.evts[rx.count - 1].config_get_end.value, 9u,
		      "the sync did not set the TFC 9");
	bare_air(rx_slot_pta(2), fc, 0u, 2u * SLOT_TU, 0u, 2u * SLOT_TU, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(3));
	expect_delivered(h[1], payload_a);
}

/*
 * A frame that carries neither a TFC nor a TUC is checked under the
 * receiver's own where it holds a TFC, and refused where it holds none.
 * The frame carries the Frame Control field, the source and `Aux Sec`,
 * eight octets, and is sealed under TFC 1 and TUC 0. A receiver holding a
 * TFC receives it at its timeframe 1's first slot and delivers it; a
 * receiver that never synchronized receives it at its first slot and
 * refuses it at the data event, no nonce committed.
 */
ZTEST(core_execsec, test_a_frame_without_time_fields_is_checked_under_the_receivers_own)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	static const struct rstx_core_rx_params untimed = {
		.frame_control = 0x2089u,
	};
	const struct rstx_core_rx_params *const rpp[] = { &untimed };

	for (unsigned int held = 0; held < 2u; held++) {
		rstx_core_handle_t h[1];

		world_up();
		if (held) {
			held_then_slots(rpp, 1, h);
		} else {
			bare_air_pb = NULL;
			rx_slots(rpp, 1, h);
		}
		seen_install();
		bare_air(rx_slot_pta(0), untimed.frame_control, 0u, 0u, held,
			 0u, seed);
		rstx_sim_advance_to(&ether, rx_slot_pta(1));
		if (held) {
			expect_delivered(h[0], payload_a);
		} else {
			expect_failed(h[0]);
			zassert_equal((int)ral_rx_end(0),
				      (int)RSTX_RAL_CANCELLED,
				      "the untimed frame ended %d at a receiver "
				      "holding no TFC", (int)ral_rx_end(0));
			zassert_false(committed_in(0),
				      "a nonce was committed with no TFC to "
				      "build it from");
		}
	}
}

/*
 * Where Core knows every value of a protected reception's nonce before
 * the frame arrives - it holds a TFC, and the reception's `frame_control`
 * announces neither `Aux Sec` nor a short source address, whose values it
 * was given - it commits the nonce with the command, requests no data
 * event and checks the header once the RAL reports SUCCESS.
 *
 * Two receptions of frames with neither field, given the seed and the
 * source a key holder seals under. The first frame carries the
 * receiver's own TFC 1 and TUC 0 and is delivered. The second is sealed
 * under the receiver's own values for its slot, TFC 1 and TUC 64, so it
 * verifies, and carries TUC 65: the RAL reports SUCCESS and Core refuses
 * it. No data event and no nonce commit reach the receiver for either.
 */
ZTEST(core_execsec, test_a_reception_knowing_every_value_commits_its_nonce_with_the_command)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	static const struct rstx_core_rx_params compact = {
		.frame_control = 0x0039u,
		.src_addr = TX_ADDR,
		.has_src_addr = true,
		.aux_sec = { 0x11, 0x22, 0x33, 0x44 },
		.has_aux_sec = true,
	};
	const struct rstx_core_rx_params *const rpp[] = { &compact, &compact };
	rstx_core_handle_t h[2];

	held_then_slots(rpp, 2, h);
	seen_install();
	bare_air(rx_slot_pta(0), compact.frame_control, 1u, 0u, 1u, 0u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(1) - 2000u);
	bare_air(rx_slot_pta(1), compact.frame_control, 1u, 65u, 1u, 64u,
		 seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(2));

	expect_delivered(h[0], payload_a);
	expect_failed(h[1]);
	zassert_equal((int)ral_rx_end(1), (int)RSTX_RAL_SUCCESS,
		      "the frame sealed under the receiver's own values ended "
		      "%d at the RAL", (int)ral_rx_end(1));
	zassert_equal(seen_at(RSTX_RAL_EVT_RX_DATA_AVAILABLE, 0), -1,
		      "a reception knowing every value asked for a data event");
	zassert_equal(seen_at(RSTX_RAL_EVT_NONCE_COMMIT_END, 0), -1,
		      "a nonce was committed after the command");
}

/*
 * `CORE_Schedule_Rx_CommandEndEvent` carries the `Aux Sec` the
 * received header held, present only when the reception ends SUCCESS
 * and the header carried the field.
 *
 * Three frames from the transmitter's Core: one carrying `Aux Sec`,
 * altered in flight so its integrity code fails; one carrying it; and one
 * without it, received under the seed it was sealed with. Only the second
 * reception's end carries `aux_sec`, the seed the transmitter drew. Then
 * a receiver holding a TFC that commits its nonce with the command
 * receives a frame a key holder sealed under that receiver's own header
 * and values while its Frame Control field announces `Aux Sec`: it
 * verifies, its walk reads an `Aux Sec`, and the header check after
 * SUCCESS refuses it, so its end carries none.
 */
ZTEST(core_execsec, test_a_reception_end_carries_aux_sec_only_on_success)
{
	static const uint8_t seed[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x11, 0x22, 0x33, 0x44,
	};
	static const struct rstx_core_tx_params no_aux = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_SHORT,
	};
	static const struct rstx_core_rx_params compact = {
		.frame_control = 0x0039u,
		.src_addr = TX_ADDR,
		.has_src_addr = true,
		.aux_sec = { 0x11, 0x22, 0x33, 0x44 },
		.has_aux_sec = true,
	};
	const struct rstx_core_tx_params *const tp[] = {
		&tx_params, &tx_params, &no_aux,
	};
	const uint8_t *const pay[] = { payload_a, payload_b, payload_a };
	struct rstx_core_rx_params rp[3] = {
		rx_params,
		rx_params,
		{ .frame_control = 0x2039u, .has_aux_sec = true },
	};
	const struct rstx_core_rx_params *const rpp[] = {
		&rp[0], &rp[1], &rp[2],
	};
	const struct rstx_core_rx_params *const forged[] = { &compact };
	const struct rstx_core_event *e;
	rstx_core_handle_t h[3];

	tx_slots(tp, 3, pay);
	memcpy(rp[2].aux_sec, tx_seed, sizeof(rp[2].aux_sec));
	rx_slots(rpp, 3, h);
	rstx_sim_node_tamper_next_rx(&rx.sim, TAMPER_INDEX);
	run_timeframe();
	expect_failed(h[0]);
	zassert_false(rx_end_ok(&rx, h[0])->schedule_rx_end.has_aux_sec,
		      "a failed reception's end carried aux_sec");
	expect_delivered(h[1], payload_b);
	e = rx_end_ok(&rx, h[1]);
	zassert_true(e->schedule_rx_end.has_aux_sec,
		     "a reception whose header carried Aux Sec ended without it");
	zassert_mem_equal(e->schedule_rx_end.aux_sec, tx_seed,
			  RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the end carried another seed than the header's");
	expect_delivered(h[2], payload_a);
	zassert_false(rx_end_ok(&rx, h[2])->schedule_rx_end.has_aux_sec,
		      "a header without Aux Sec ended with aux_sec");

	world_up();
	held_then_slots(forged, 1, h);
	seen_install();
	bare_air_as(rx_slot_pta(0), 0x00b9u, 9u, 1u, 0u, 1u, 0u, seed);
	rstx_sim_advance_to(&ether, rx_slot_pta(1));
	expect_failed(h[0]);
	zassert_equal((int)ral_rx_end(0), (int)RSTX_RAL_SUCCESS,
		      "the forged frame ended %d at the RAL, so the header check "
		      "after SUCCESS is not what refused it", (int)ral_rx_end(0));
	zassert_false(rx_end_ok(&rx, h[0])->schedule_rx_end.has_aux_sec,
		      "a frame the header check refused ended with aux_sec");
}

/*
 * While `coreSecurityEnabled` is TRUE, a Core holding no IV seed
 * draws one through `RAL_Crypto_Iv_Seed_Command` before it accepts a
 * transmission, and writes it into that frame's `Aux Sec`; turning
 * protection on draws none, a second transmission draws none, and a
 * reception draws none. Read off the Iv_Seed end events each node's
 * RAL reports.
 */
ZTEST(core_execsec, test_the_first_protected_transmission_draws_the_seed)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	zassert_equal(tx.draws, 0, "turning protection on drew a seed");
	two_slot_exchange(h, th);
	zassert_equal(tx.draws, 1, "two transmissions drew %d seeds",
		      tx.draws);
	run_timeframe();
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
	zassert_equal(rx.draws, 0, "a node that only received drew a seed");
	zassert_mem_equal(rx_end_ok(&rx, h[0])->schedule_rx_end.core_packet->pb
				  ->psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF,
			  tx_seed, RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the frame did not carry the seed its sender drew");
}

/*
 * A draw the RAL cannot serve rejects the transmission that needed it,
 * in `CORE_CommandStatusEvent` with REJECTED, and leaves Core holding no
 * seed, rather than a fixed or zero one. A reception needs no draw and
 * is accepted beside it; the same transmission once the random source
 * serves draws a seed then and goes on air.
 */
ZTEST(core_execsec, test_a_draw_the_ral_cannot_serve_rejects_the_transmission)
{
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	struct rstx_core_packet *into = pkt_create(&tx);
	const struct rstx_core_event *e;
	rstx_core_handle_t handle;
	int base;

	rstx_sim_node_set_crypto_faults(&tx.sim, RSTX_SIM_CRYPTO_FAIL_RANDOM);
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	base = tx.count;
	zassert_true(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet,
					   &tx_params) < 0,
		     "a transmission was accepted with no seed to draw");
	e = evt_from(&tx, base, RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_not_null(e, "missing CommandStatusEvent");
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_CORE_REJECTED);
	zassert_is_null(evt_from(&tx, base, RSTX_CORE_EVT_SCHEDULE_TX_END),
			"a rejected command emitted an end event");
	base = tx.count;
	zassert_ok(rstx_core_schedule_rx(&tx.core, SLOT_TU, into,
					 false, &rx_params),
		   "a reception was refused for want of a seed");
	(void)accepted_handle(&tx, base);

	rstx_sim_node_set_crypto_faults(&tx.sim, 0);
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &tx_params));
	handle = accepted_handle(&tx, base);
	zassert_equal(tx.draws, 1, "the served draw was not the first");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 2u * SLOT_TU,
					   false));
	run_timeframe();
	e = tx_end_of(&tx, handle);
	zassert_not_null(e, "missing Schedule_Tx end event");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS,
		      "the transmission after a served draw ended %d",
		      (int)e->schedule_tx_end.command_status);
}

/* Run the ether past the end of `n` timeframes of `TF_TU`, the first
 * beginning TREF_AHEAD ahead. */
static void run_timeframes(unsigned int n)
{
	uint64_t until = rstx_sim_now(&ether) +
			 (uint64_t)(TREF_AHEAD + n * TF_TU + SLOT_TU) * TU_SIZE;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 500);
	}
}

/*
 * Open a node's next timeframe of `TF_TU` under the number `tfc`, its
 * TREF TREF_AHEAD ahead of now, with no action of the node's schedule
 * still to come, which a configuration write needs: the counter is
 * written one short of `tfc`, since a timeframe scheduled behind another
 * advances it by one, and the reference a timeframe earlier, since such
 * a timeframe begins where the previous one's span ends.
 */
static void next_timeframe_numbered(struct node *n, uint32_t tfc)
{
	rstx_system_instant_t now = n->core_port.system_time_now(&n->core_port);

	zassert_ok(rstx_core_config_set(&n->core,
					RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
					(uint32_t)(tfc - 1u)),
		   "the counter could not be written");
	zassert_ok(rstx_core_tref_set(&n->core, now + TREF_AHEAD - TF_TU),
		   "tref");
	zassert_ok(rstx_core_schedule_timeframe(&n->core, TF_TU), "tf %u",
		   (unsigned int)tfc);
}

/* A protected transmission of this suite's shape at the next unallocated
 * TU, accepted, and the `Aux Sec` its header was written with. */
static const uint8_t *tx_accepted(struct rstx_core_packet *p,
				  const struct rstx_core_tx_params *params)
{
	int base = tx.count;

	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, p, params),
		   "a protected transmission was refused");
	(void)accepted_handle(&tx, base);
	return p->pb->psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF;
}

/*
 * Core draws a new IV seed before a frame whose TFC and TUC, as the nonce
 * holds them and compared TFC first, are not greater than those of the
 * previous frame it used its seed for, and draws none before one whose
 * are.
 *
 * In timeframe 0 the frames at TUC 64 and 128 follow each other: one
 * draw, both under it. Timeframe 1's frame at TUC 0 follows (0, 128) as
 * well, the TFC being compared first, so a comparison taking the TUC
 * first would draw where Core draws none. The counter is then written
 * back, so the next timeframe is numbered 0 again: its frame at TUC 192
 * does not follow (1, 0), however its TUC compares, and Core draws.
 * The last frame repeats (0, 192) exactly, which is not greater either,
 * and Core draws again. Each frame carries the seed it is sealed under.
 */
ZTEST(core_execsec, test_a_frame_whose_counters_do_not_follow_draws_a_new_seed)
{
	struct rstx_core_packet *p[3];
	uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN];
	uint8_t second[RSTX_CORE_HDR_AUX_SEC_LEN];

	for (int i = 0; i < 3; i++) {
		p[i] = pkt_with(&tx, payload_a);
	}
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_skip(&tx.core, SLOT_TU, false));
	zassert_mem_equal(tx_accepted(p[0], &tx_params), tx_seed,
			  RSTX_CORE_HDR_AUX_SEC_LEN, "(0, 64)");
	memcpy(first, tx_seed, sizeof(first));
	zassert_mem_equal(tx_accepted(p[1], &tx_params), first,
			  RSTX_CORE_HDR_AUX_SEC_LEN, "(0, 128)");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 3u * SLOT_TU,
					   false));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_mem_equal(tx_accepted(p[2], &tx_params), first,
			  RSTX_CORE_HDR_AUX_SEC_LEN, "(1, 0)");
	zassert_equal(le_counter(p[2]->pb->psdu), 1u,
		      "the second timeframe is not numbered 1");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	zassert_equal(tx.draws, 1,
		      "%d draws for frames that follow each other", tx.draws);
	run_timeframes(2u);

	next_timeframe_numbered(&tx, 0u);
	zassert_ok(rstx_core_schedule_skip(&tx.core, 3u * SLOT_TU, false));
	(void)tx_accepted(p[0], &tx_params);
	zassert_equal(le_counter(p[0]->pb->psdu), 0u,
		      "the timeframe is not numbered 0 again");
	zassert_equal(tx.draws, 2, "a frame at (0, 192) after one at (1, 0) "
		      "drew %d seeds in all", tx.draws);
	zassert_mem_equal(p[0]->pb->psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF,
			  tx_seed, RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the frame does not carry the seed drawn for it");
	zassert_true(memcmp(tx_seed, first, sizeof(first)) != 0,
		     "the new draw repeated the first seed");
	memcpy(second, tx_seed, sizeof(second));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 4u * SLOT_TU,
					   false));
	run_timeframes(1u);

	next_timeframe_numbered(&tx, 0u);
	zassert_ok(rstx_core_schedule_skip(&tx.core, 3u * SLOT_TU, false));
	(void)tx_accepted(p[0], &tx_params);
	zassert_equal(tx.draws, 3, "a frame repeating (0, 192) drew %d seeds "
		      "in all", tx.draws);
	zassert_true(memcmp(tx_seed, second, sizeof(second)) != 0,
		     "the new draw repeated the previous seed");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 4u * SLOT_TU,
					   false));
}

/*
 * The TUC a frame airs is `TUC_slot + coreTxOffset` modulo 2^24, the
 * known wraparound of its three octets, in the header and in the nonce
 * alike, and no transmission is refused for it.
 *
 * One timeframe longer than 2^24 TU, at a TU short enough to keep it
 * inside the interval arithmetic every scheduling command is bounded by.
 * A frame at TUC 8 draws the first seed; the frame at TUC 2^24 + 4 is
 * accepted and airs TUC 4. As the nonce holds them, its TFC and TUC are
 * (0, 4), which do not follow (0, 8), so Core draws a new seed before
 * it - the redraw that keeps a wrapped TUC from repeating a nonce. A
 * co-resident receiver holding the nonce built from the new seed and
 * the TUC's three octets 4, 0, 0 verifies it.
 */
ZTEST(core_execsec, test_the_aired_tuc_wraps_and_draws_a_new_seed)
{
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	static uint8_t mem[64];
	const uint32_t far = RSTX_CORE_TUC_LIMIT + 4u;
	struct rstx_core_packet *near_pkt = pkt_with(&tx, payload_a);
	struct rstx_core_packet *far_pkt = pkt_with(&tx, payload_b);
	const struct rstx_ral_event *event;
	struct rstx_ral_packet_buffer *listen;
	uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN];
	const rstx_system_instant_t tref =
		tx.core_port.system_time_now(&tx.core_port) + TREF_AHEAD;
	const uint8_t *psdu = far_pkt->pb->psdu;
	uint64_t pta;

	zassert_ok(rstx_core_config_set(&tx.core, RSTX_CORE_ATTR_TU_SIZE, 4));
	zassert_ok(rstx_core_tref_set(&tx.core, tref));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core,
						RSTX_CORE_TUC_LIMIT + 64u),
		   "a timeframe longer than 2^24 TU was refused");
	zassert_ok(rstx_core_schedule_skip(&tx.core, 8u, false));
	zassert_ok(rstx_core_schedule_tx(&tx.core, 8u, near_pkt, &tx_params));
	zassert_equal(tx.draws, 1, "the first frame drew %d seeds", tx.draws);
	memcpy(first, tx_seed, sizeof(first));
	zassert_ok(rstx_core_schedule_skip(&tx.core, far - 16u, false));
	zassert_ok(rstx_core_schedule_tx(&tx.core, 8u, far_pkt, &tx_params),
		   "a transmission airing a TUC past 2^24 was refused");
	zassert_ok(rstx_core_schedule_skip(&tx.core, 64u - 4u - 8u, false));

	zassert_equal(psdu[RSTX_CORE_HDR_ADDRESSED_TUC_OFF], 4u,
		      "the TUC field does not carry 2^24 + 4 modulo 2^24");
	zassert_equal(psdu[RSTX_CORE_HDR_ADDRESSED_TUC_OFF + 1u], 0u);
	zassert_equal(psdu[RSTX_CORE_HDR_ADDRESSED_TUC_OFF + 2u], 0u);
	zassert_equal(tx.draws, 2, "a frame whose TUC wrapped behind the "
		      "previous one drew %d seeds in all", tx.draws);
	zassert_true(memcmp(tx_seed, first, sizeof(first)) != 0,
		     "the new draw repeated the first seed");
	zassert_mem_equal(psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, tx_seed,
			  RSTX_CORE_HDR_AUX_SEC_LEN,
			  "the wrapped frame does not carry the new seed");
	seeded_nonce(tx_seed, psdu, nonce);
	zassert_equal(nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 3u], 4u);
	zassert_equal(nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 2u], 0u);
	zassert_equal(nonce[RSTX_RAL_CRYPTO_NONCE_LEN - 1u], 0u);

	/* TREF in radio time, the simulator's system tick being an exact
	 * number of radio ticks, and the frame's PTA 2^24 + 4 TU of 4
	 * ticks behind it. */
	pta = (uint64_t)tref * cfg.radio_ticks_per_system_tick +
	      (uint64_t)far * 4u;
	bare_take(&rx);
	zassert_ok(rstx_ral_buffer_create(&rx.ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, mem, sizeof(mem)));
	listen = bare_rec.evts[bare_rec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(listen);
	zassert_ok(rstx_ral_buffer_configure_regions(&rx.ral, listen, 0,
		RSTX_CORE_HDR_SIZE_ADDRESSED, 40));
	struct rstx_ral_rx_params params = {
		.packet = listen,
		.rx_min_at = pta - 1000u,
		.rx_max_at = pta + 1000u,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	zassert_ok(rstx_ral_rx_schedule(&rx.ral, &params));
	rstx_sim_advance_to(&ether, pta - 20000u);
	while (rstx_sim_now(&ether) < pta + 20000u) {
		rstx_sim_advance(&ether, 500);
	}
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the frame at TUC 2^24 + 4 did not verify under the "
		      "nonce carrying TUC 4 and the new seed: status %d",
		      (int)event->rx_schedule_end.command_status);
}

/*
 * A supplied `aux_sec` is the IV seed the frame's nonce takes and its
 * `Aux Sec` carries, wherever it came from, and Core draws nothing for
 * the frame; it neither replaces nor advances Core's own IV seed state.
 *
 * Timeframe 0 opens with a frame under a supplied seed on a Core holding
 * none: no draw, the field carries the supplied octets, and a
 * co-resident receiver verifies the frame under the nonce built from
 * them. The next frame supplies none and is the first Core seals under
 * its own seed, so it draws: the supplied seed did not become Core's.
 * Timeframe 1 opens with another supplied seed at (1, 0). The counter is
 * then written back, so the next timeframe is numbered 0: Core's own
 * frame at (0, 128) follows its own previous one at (0, 64) and draws
 * nothing, which it would not if the frame at (1, 0) had advanced the
 * state the draw condition reads.
 */
ZTEST(core_execsec, test_a_supplied_seed_seals_the_frame_and_leaves_cores_own_alone)
{
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	struct rstx_core_tx_params supplied = tx_params;
	struct rstx_core_packet *p[3];
	const struct rstx_ral_event *event;
	uint8_t own[RSTX_CORE_HDR_AUX_SEC_LEN];
	static const uint8_t a[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x5a, 0xa5, 0x3c, 0xc3,
	};
	static const uint8_t b[RSTX_CORE_HDR_AUX_SEC_LEN] = {
		0x01, 0x02, 0x03, 0x04,
	};

	for (int i = 0; i < 3; i++) {
		p[i] = pkt_with(&tx, payload_a);
	}
	supplied.has_aux_sec = true;
	memcpy(supplied.aux_sec, a, sizeof(a));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_mem_equal(tx_accepted(p[0], &supplied), a, sizeof(a),
			  "the field does not carry the supplied seed");
	zassert_equal(tx.draws, 0, "a supplied seed drew one");
	frame_nonce(p[0]->pb->psdu, nonce);
	bare_receive(nonce);
	zassert_mem_equal(tx_accepted(p[1], &tx_params), tx_seed,
			  RSTX_CORE_HDR_AUX_SEC_LEN,
			  "Core's own frame does not carry the seed it drew");
	zassert_equal(tx.draws, 1, "Core's first own frame drew %d seeds: the "
		      "supplied seed became its own", tx.draws);
	memcpy(own, tx_seed, sizeof(own));
	zassert_true(memcmp(own, a, sizeof(a)) != 0,
		     "the draw repeated the supplied seed");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 2u * SLOT_TU,
					   false));
	memcpy(supplied.aux_sec, b, sizeof(b));
	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_mem_equal(tx_accepted(p[2], &supplied), b, sizeof(b));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	run_timeframes(2u);
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the frame did not verify under the nonce built from "
		      "the supplied seed: status %d",
		      (int)event->rx_schedule_end.command_status);

	next_timeframe_numbered(&tx, 0u);
	zassert_ok(rstx_core_schedule_skip(&tx.core, 2u * SLOT_TU, false));
	zassert_mem_equal(tx_accepted(p[0], &tx_params), own, sizeof(own),
			  "Core's own seed changed under the supplied ones");
	zassert_equal(tx.draws, 1, "a frame following Core's own previous one "
		      "drew: the supplied seed advanced its state");
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 3u * SLOT_TU,
					   false));
}

/*
 * On a protected frame `src_addr` supplies the short source address in
 * the nonce even when the header omits it. A frame with no source
 * field, thirteen octets of header - Frame Control, TFC, TUC and
 * `Aux Sec` - and `src_addr` 0x0742 is verified by a co-resident
 * receiver holding the nonce built from 0x0742, which is not the
 * node's `coreShortAddress`.
 */
ZTEST(core_execsec, test_a_supplied_source_enters_the_nonce_without_a_source_field)
{
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	const struct rstx_core_tx_params relay = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr = 0x0742u,
		.has_src_addr = true,
		.aux_sec_present = true,
	};
	const uint16_t hdr = RSTX_CORE_HDR_SIZE_MIN + RSTX_CORE_HDR_TFC_LEN +
			     RSTX_CORE_HDR_TUC_LEN + RSTX_CORE_HDR_AUX_SEC_LEN;
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	const struct rstx_ral_event *event;
	const uint8_t *psdu = packet->pb->psdu;
	uint8_t *at = nonce;

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &relay));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false));
	zassert_equal(packet->pb->psdu_region_authenticated_size, hdr,
		      "the header is %u octets, so it carries a source",
		      packet->pb->psdu_region_authenticated_size);
	memcpy(at, psdu + hdr - RSTX_CORE_HDR_AUX_SEC_LEN,
	       RSTX_CORE_HDR_AUX_SEC_LEN);
	at += RSTX_CORE_HDR_AUX_SEC_LEN;
	*at++ = 0x42u;
	*at++ = 0x07u;
	memcpy(at, psdu + RSTX_CORE_HDR_SIZE_MIN,
	       RSTX_CORE_HDR_TFC_LEN + RSTX_CORE_HDR_TUC_LEN);
	bare_receive_hdr(nonce, hdr);
	run_timeframe();
	event = bare_rx_end();
	zassert_equal(event->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "the frame did not verify under the nonce carrying the "
		      "supplied source: status %d",
		      (int)event->rx_schedule_end.command_status);
}

/*
 * Where the draw of a new IV seed a transmission needs fails, Core
 * rejects the command and discards the seed it held. Core seals a frame
 * at (0, 64) under a seed it draws; the counter is written back so the
 * next timeframe is numbered 0, and a frame at (0, 0) there needs a new
 * seed, which the random source cannot serve: REJECTED. Once the source
 * serves, a frame at (0, 128) - which follows (0, 64) and would need no
 * draw had Core kept the seed - draws one, since Core holds none.
 */
ZTEST(core_execsec, test_a_failed_draw_discards_the_seed_core_held)
{
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	const struct rstx_core_event *e;
	uint8_t first[RSTX_CORE_HDR_AUX_SEC_LEN];
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_skip(&tx.core, SLOT_TU, false));
	(void)tx_accepted(packet, &tx_params);
	memcpy(first, tx_seed, sizeof(first));
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 2u * SLOT_TU,
					   false));
	run_timeframe();

	next_timeframe_numbered(&tx, 0u);
	rstx_sim_node_set_crypto_faults(&tx.sim, RSTX_SIM_CRYPTO_FAIL_RANDOM);
	base = tx.count;
	zassert_true(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet,
					   &tx_params) < 0,
		     "a frame at (0, 0) was accepted with no seed to draw");
	e = evt_from(&tx, base, RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_not_null(e, "missing CommandStatusEvent");
	zassert_equal((int)e->command_status.command_status,
		      (int)RSTX_CORE_REJECTED);
	rstx_sim_node_set_crypto_faults(&tx.sim, 0);
	zassert_ok(rstx_core_schedule_skip(&tx.core, 2u * SLOT_TU, false));
	(void)tx_accepted(packet, &tx_params);
	zassert_equal(tx.draws, 2, "a frame after the failed draw drew %d "
		      "seeds in all: Core kept the seed", tx.draws);
	zassert_true(memcmp(tx_seed, first, sizeof(first)) != 0,
		     "the new draw repeated the first seed");
	zassert_mem_equal(packet->pb->psdu + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF,
			  tx_seed, RSTX_CORE_HDR_AUX_SEC_LEN);
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - 3u * SLOT_TU,
					   false));
}

/* A Config_Set of an integer attribute on a node, expecting a status. */
static void sec_set_expect(struct node *n, enum rstx_core_conf_attr attr,
			   rstx_core_conf_value_t value,
			   enum rstx_core_status want)
{
	int base = n->count;
	const struct rstx_core_event *e;

	(void)rstx_core_config_set(&n->core, attr, value);
	e = evt_from(n, base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal((int)e->config_set_end.attribute, (int)attr);
	zassert_equal((int)e->config_set_end.command_status, (int)want,
		      "a Set of attribute %d to %llu ended %d, not %d",
		      (int)attr, (unsigned long long)value,
		      (int)e->config_set_end.command_status, (int)want);
}

/* A key written to `coreSecurityKey`, expecting a status. */
static void sec_key_expect(struct node *n, const uint8_t *key, size_t len,
			   enum rstx_core_status want)
{
	int base = n->count;
	const struct rstx_core_event *e;

	(void)rstx_core_config_set_octets(&n->core,
					  RSTX_CORE_ATTR_SECURITY_KEY, key,
					  len);
	e = evt_from(n, base, RSTX_CORE_EVT_CONFIG_SET_END);
	zassert_not_null(e, "missing Config_Set end event");
	zassert_equal((int)e->config_set_end.command_status, (int)want,
		      "a key write of %u octets ended %d, not %d",
		      (unsigned int)len,
		      (int)e->config_set_end.command_status, (int)want);
}

/* An attribute read through Config_Get, which must succeed. */
static rstx_core_conf_value_t sec_get(struct node *n,
				      enum rstx_core_conf_attr attr)
{
	int base = n->count;
	const struct rstx_core_event *e;

	zassert_ok(rstx_core_config_get(&n->core, attr));
	e = evt_from(n, base, RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	return e->config_get_end.value;
}

/* The bring-up again with protection left off. */
static void world_up_unprotected(void)
{
	node_secured = false;
	world_up();
	node_secured = true;
}

/*
 * A RAL that has a cipher carries unprotected frames until the layer
 * above turns protection on. `coreSecurityEnabled` reads FALSE on two
 * fresh Cores, each partition either declares is the unprotected one -
 * the whole frame `BUFFER_REGION_UNSECURED` - the frame airs with
 * `Security Enabled` clear, no `Aux Sec` although its request asks for
 * one, and no MIC, no seed is drawn, and the payload is delivered.
 */
ZTEST(core_execsec, test_a_ral_with_a_cipher_carries_unprotected_frames_until_protection_is_on)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	const uint8_t *aired;

	world_up_unprotected();
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u);
	zassert_equal(sec_get(&rx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u);
	two_slot_exchange(h, th);
	run_timeframe();
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
	zassert_equal(tx.draws, 0, "an unprotected transmission drew a seed");
	zassert_equal(rstx_sim_node_last_air(&tx.sim, &aired, NULL),
		      RSTX_CORE_HDR_SIZE_ADDRESSED - RSTX_CORE_HDR_AUX_SEC_LEN +
		      PAYLOAD_LEN,
		      "an unprotected frame aired Aux Sec or a MIC");
	zassert_equal(aired[0] & 0x88u, 0u,
		      "an unprotected frame set Security Enabled or Aux Sec "
		      "Present: 0x%02x", aired[0]);
	{
		const struct rstx_ral_packet_buffer *pb =
			rx_end_ok(&rx, h[1])->schedule_rx_end.core_packet->pb;

		zassert_equal(pb->psdu_region_authenticated_size, 0u);
		zassert_equal(pb->psdu_region_encrypted_size, 0u,
			      "an unprotected reception declared an encrypted "
			      "region");
	}
}

/*
 * A write of TRUE to `coreSecurityEnabled` needs a key written and
 * installed since security was last turned off. On a fresh Core it ends
 * ERROR_NOT_ALLOWED; a key written and installed lets it succeed and the
 * attribute reads TRUE; a Get of the key itself is refused, write-only.
 * A write of FALSE removes the key through
 * `RAL_Crypto_RemoveKey_Command`, and TRUE is refused again until a new
 * key is written.
 */
ZTEST(core_execsec, test_protection_needs_a_key_installed_since_it_was_last_off)
{
	const struct rstx_core_event *e;
	int base;

	world_up_unprotected();
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u);

	seen_install_on(&tx);
	sec_key_expect(&tx, test_key, sizeof(test_key), RSTX_CORE_SUCCESS);
	zassert_true(seen_at(RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END, 0) >= 0,
		     "the key was not installed through the RAL");
	base = tx.count;
	zassert_true(rstx_core_config_get(&tx.core,
					  RSTX_CORE_ATTR_SECURITY_KEY) < 0);
	e = evt_from(&tx, base, RSTX_CORE_EVT_CONFIG_GET_END);
	zassert_not_null(e, "missing Config_Get end event");
	zassert_equal((int)e->config_get_end.command_status,
		      (int)RSTX_CORE_ERROR_NOT_ALLOWED,
		      "a Get of the write-only key ended %d",
		      (int)e->config_get_end.command_status);
	zassert_equal(e->config_get_end.value, 0u,
		      "a refused Get of the key reported a value");

	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_SUCCESS);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 1u);

	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 0u,
		       RSTX_CORE_SUCCESS);
	zassert_true(seen_at(RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END, 0) >= 0,
		     "turning protection off removed no key");
	zassert_equal(seen[seen_at(RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END, 0)]
			      .crypto_remove_key_end.command_status,
		      RSTX_RAL_SUCCESS);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u);
	seen_uninstall_on(&tx);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	sec_key_expect(&tx, test_key, sizeof(test_key), RSTX_CORE_SUCCESS);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_SUCCESS);
}

/*
 * A write of TRUE while `coreSecurityEnabled` is already TRUE leaves it
 * and the RAL as they are and ends ERROR_NOT_ALLOWED: no RAL command is
 * issued, the attribute still reads TRUE, and protected frames still go
 * on air and verify.
 */
ZTEST(core_execsec, test_a_second_true_leaves_core_and_the_ral_as_they_are)
{
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];

	seen_install_on(&tx);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(seen_count, 0,
		      "a refused second TRUE issued %d RAL commands",
		      seen_count);
	seen_uninstall_on(&tx);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 1u);
	two_slot_exchange(h, th);
	run_timeframe();
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
}

/*
 * A key the RAL does not install ends the write ERROR_INVALID_VALUE - a
 * 32-octet key this RAL answers ERROR_UNSUPPORTED_KEY_LENGTH for,
 * supporting AES-128 alone; a key its install fails for; and one its
 * cipher fails the self-test under - and leaves protection off: TRUE is
 * refused, the last key not having been installed, even where one was
 * installed before it.
 */
ZTEST(core_execsec, test_a_key_the_ral_does_not_install_leaves_protection_off)
{
	static const uint8_t wide[32] = { 0x5a };
	static const uint32_t faults[] = {
		0u, RSTX_SIM_CRYPTO_FAIL_KEY, RSTX_SIM_CRYPTO_FAIL_SELF_TEST,
	};

	world_up_unprotected();
	for (size_t i = 0; i < ARRAY_SIZE(faults); i++) {
		sec_key_expect(&tx, test_key, sizeof(test_key),
			       RSTX_CORE_SUCCESS);
		rstx_sim_node_set_crypto_faults(&tx.sim, faults[i]);
		if (faults[i] == 0u) {
			sec_key_expect(&tx, wide, sizeof(wide),
				       RSTX_CORE_ERROR_INVALID_VALUE);
		} else {
			sec_key_expect(&tx, test_key, sizeof(test_key),
				       RSTX_CORE_ERROR_INVALID_VALUE);
		}
		rstx_sim_node_set_crypto_faults(&tx.sim, 0u);
		sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
			       RSTX_CORE_ERROR_NOT_ALLOWED);
		zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED),
			      0u, "case %u: protection went on", (unsigned)i);
	}
	sec_key_expect(&tx, test_key, sizeof(test_key), RSTX_CORE_SUCCESS);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_SUCCESS);
}

/*
 * A co-resident client holds the node's RAL PENDING with a reception
 * armed far ahead, and lets it go again. Core has nothing scheduled, so
 * its own freeze does not answer first, and the RAL is busy for every
 * command of its Security Service and Configuration Service that Core
 * issues meanwhile.
 */
static uint8_t busy_mem[64];
static struct rstx_ral_packet_buffer *busy_pb;

static void ral_busy(struct node *n)
{
	uint64_t now = rstx_sim_now(&ether);

	bare_take(n);
	zassert_ok(rstx_ral_buffer_create(&n->ral,
		RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, busy_mem,
		sizeof(busy_mem)));
	busy_pb = bare_rec.evts[bare_rec.count - 1]
			  .buffer_create_end.packet_buffer;
	zassert_not_null(busy_pb);
	zassert_ok(rstx_ral_buffer_configure_regions(&n->ral, busy_pb, 20u,
						     0u, 20u));
	struct rstx_ral_rx_params params = {
		.packet = busy_pb,
		.rx_min_at = now + 1000u * TU_SIZE,
		.rx_max_at = now + 1100u * TU_SIZE,
	};

	zassert_ok(rstx_ral_rx_schedule(&n->ral, &params));
	bare_give_back(n);
}

static void ral_free(struct node *n)
{
	bare_take(n);
	zassert_ok(rstx_ral_cancel(&n->ral));
	zassert_ok(rstx_ral_buffer_delete(&n->ral, busy_pb));
	bare_give_back(n);
}

/*
 * A RAL busy with an operation refuses each security write with
 * ERROR_NOT_ALLOWED, and each refusal leaves the attribute as it was. A
 * FALSE whose key removal the RAL refuses leaves protection on; a TRUE
 * whose `micSize` write the RAL refuses - a key installed, so nothing
 * else refuses it - leaves protection off; a key write the RAL refuses
 * is a last key not installed, so TRUE is refused once the RAL is free,
 * until a key is written again.
 */
ZTEST(core_execsec, test_a_busy_ral_refuses_each_security_write)
{
	ral_busy(&tx);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 0u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	ral_free(&tx);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 1u,
		      "a refused removal turned protection off");

	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 0u,
		       RSTX_CORE_SUCCESS);
	sec_key_expect(&tx, test_key, sizeof(test_key), RSTX_CORE_SUCCESS);
	ral_busy(&tx);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u,
		      "a refused micSize write left protection on");
	sec_key_expect(&tx, test_key, sizeof(test_key),
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	ral_free(&tx);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	sec_key_expect(&tx, test_key, sizeof(test_key), RSTX_CORE_SUCCESS);
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_SUCCESS);
}

/* The node's RAL `micSize`, read by a co-resident client. */
static rstx_ral_conf_value_t ral_mic_size(struct node *n)
{
	rstx_ral_conf_value_t v;

	bare_take(n);
	zassert_ok(rstx_ral_conf_get(&n->ral, RSTX_RAL_ATTR_MIC_SIZE));
	v = bare_rec.evts[bare_rec.count - 1].conf_get_end.value;
	bare_give_back(n);
	return v;
}

/*
 * Initialising Core over a RAL that has a cipher removes the key the
 * RAL holds. The node holds the network key with protection on; an
 * initialisation over it leaves the RAL holding no octet of the key,
 * `coreSecurityEnabled` reading FALSE, and `TRUE` refused until a key
 * is written again.
 *
 * The control comes first: the same initialisation over the RAL while it
 * runs an operation is refused, at the reads a busy RAL refuses,
 * and the key stays installed - so the key goes with an initialisation
 * that is taken. The refused one is made on an instance of its own, since
 * a refused initialisation leaves its instance unusable.
 */
ZTEST(core_execsec, test_initialisation_removes_the_key_the_ral_holds)
{
	static struct rstx_core refused;

	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 1u,
		      "the node is not protected");
	zassert_true(rstx_sim_node_key_held(&tx.sim),
		     "the node's RAL holds no key to remove");

	ral_busy(&tx);
	zassert_equal(rstx_core_init(&refused, &tx.ral, &tx.core_port,
				     core_cb, &tx), -EIO,
		      "an initialisation over a busy RAL was taken");
	zassert_true(rstx_sim_node_key_held(&tx.sim),
		     "a refused initialisation removed the key");
	ral_free(&tx);

	tx.count = 0;
	zassert_ok(rstx_core_init(&tx.core, &tx.ral, &tx.core_port, core_cb,
				  &tx), "core re-init");
	zassert_false(rstx_sim_node_key_held(&tx.sim),
		      "the initialisation left a copy of the key in the RAL");
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED), 0u,
		      "a fresh instance reads protection on");
	sec_set_expect(&tx, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
}

/*
 * `coreMicSize` reads 4 until written. While protection is on a write of
 * it changes nothing and ends ERROR_NOT_ALLOWED - one of a value the
 * attribute does not take ends ERROR_INVALID_VALUE, validation being
 * stated first. Turned off, it takes 8, and turning protection on again
 * writes it to the RAL's `micSize`: the frames both nodes exchange then
 * air an eight-octet MIC and verify.
 */
ZTEST(core_execsec, test_core_mic_size_reaches_the_ral_when_protection_turns_on)
{
	struct node *nodes[] = { &tx, &rx };
	rstx_core_handle_t h[2];
	rstx_core_handle_t th[2];
	const uint8_t *aired;

	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_MIC_SIZE), 4u);
	zassert_equal(ral_mic_size(&tx), 4u);
	sec_set_expect(&tx, RSTX_CORE_ATTR_MIC_SIZE, 8u,
		       RSTX_CORE_ERROR_NOT_ALLOWED);
	sec_set_expect(&tx, RSTX_CORE_ATTR_MIC_SIZE, 5u,
		       RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_equal(sec_get(&tx, RSTX_CORE_ATTR_MIC_SIZE), 4u,
		      "a refused write moved coreMicSize");
	zassert_equal(ral_mic_size(&tx), 4u);

	for (size_t i = 0; i < ARRAY_SIZE(nodes); i++) {
		sec_set_expect(nodes[i], RSTX_CORE_ATTR_SECURITY_ENABLED, 0u,
			       RSTX_CORE_SUCCESS);
		sec_set_expect(nodes[i], RSTX_CORE_ATTR_MIC_SIZE, 8u,
			       RSTX_CORE_SUCCESS);
		zassert_ok(enable_security(nodes[i]));
		zassert_equal(sec_get(nodes[i], RSTX_CORE_ATTR_MIC_SIZE), 8u);
		zassert_equal(ral_mic_size(nodes[i]), 8u,
			      "turning protection on left the RAL's micSize");
	}
	two_slot_exchange(h, th);
	run_timeframe();
	expect_tx_done(th);
	expect_delivered(h[0], payload_a);
	expect_delivered(h[1], payload_b);
	zassert_equal(rstx_sim_node_last_air(&tx.sim, &aired, NULL),
		      RSTX_CORE_HDR_SIZE_ADDRESSED + PAYLOAD_LEN + 8u,
		      "the frame does not air an eight-octet MIC");
}

/*
 * A discovery window holds past its late edge the whole of the largest
 * frame its CorePacket accepts, and while protection is on that frame airs
 * its integrity code behind the PSDU. The PSDU such a window accepts is the
 * CorePacket's `L + max_data_len + F`, the RAL's 16 MIC octets in
 * `bufferSpaceMargin` being room the buffer keeps beyond it, while the
 * frame on air carries the code the cipher computes: a hold that left the
 * code out would end four octets before the largest sealed frame does, and
 * cut it at the slot's end.
 *
 * Read the way the unprotected image's capped discovery window is:
 * 3 TU of `coreTxOffset` puts the late edge on the cap, the hold before
 * the slot's end, so an EMPTY window concludes one detection interval
 * after that edge - read from both sides, since a shorter hold concludes
 * later and a longer one earlier.
 */
ZTEST(core_execsec, test_a_secured_discovery_window_holds_the_sealed_frame)
{
	const uint64_t psdu = (uint64_t)RSTX_CORE_HDR_SIZE_MAX + PKT_CAP +
			      cfg.psdu_fcs_octets;
	const uint64_t hold = (psdu + (cfg.psdu_fcs_octets != 0u ? 0u :
				       cfg.crc_octets) +
			       MIC_LEN) * cfg.ticks_per_octet;
	const uint64_t at = (uint64_t)(TREF_AHEAD + SLOT_TU) * TU_SIZE -
			    (hold - cfg.detect_interval);
	struct rstx_core_packet *into = pkt_create(&rx);
	const struct rstx_core_event *e;
	rstx_core_handle_t h;
	int base;

	zassert_true(hold > cfg.detect_interval,
		     "the largest frame, not the interval, decides the hold");
	zassert_ok(rstx_core_config_set(&rx.core, RSTX_CORE_ATTR_TX_OFFSET, 3));
	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 true, &rx_params));
	h = accepted_handle(&rx, base);

	rstx_sim_advance_to(&ether, at - 1u);
	zassert_is_null(rx_end_of(&rx, h),
			"the discovery window concluded before its cap");
	rstx_sim_advance_to(&ether, at + 1u);
	e = rx_end_of(&rx, h);
	zassert_not_null(e, "the empty discovery window had not concluded "
			    "at its cap");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "the empty discovery window ended %d",
		      (int)e->schedule_rx_end.command_status);
}

/*
 * The receiving node's port with its `rx_arm` recording the frame
 * deadline it is handed and then arming as the simulator would: a
 * `frame_timeout` longer than every frame sent decides nothing on the
 * ether, so the operation table the RAL is bound with is the one place
 * the value shows (the same instrument as tests/core/exec's recording
 * port, applied after the node is up).
 */
static const struct rstx_ral_port_ops *rx_real_ops;
static struct rstx_ral_port_ops rx_rec_ops;
static rstx_ral_instant_t rx_rec_frame_timeout;
static unsigned int rx_rec_arms;

static int rx_rec_arm(const struct rstx_ral_port *port,
		      struct rstx_ral_packet_buffer *packet,
		      const struct rstx_ral_rx_params *params)
{
	rx_rec_frame_timeout = params->frame_timeout;
	rx_rec_arms++;
	return rx_real_ops->rx_arm(port, packet, params);
}

/*
 * A protected reception's `frame_timeout` is the on-air duration past
 * the PTA of the largest complete on-air PSDU its PacketBuffer accepts,
 * the MIC included: the CorePacket's `L + max_data_len + F`, behind
 * which the buffer keeps the `bufferSpaceMargin` that counts 16 MIC
 * octets on a RAL with a cipher, then the MIC of `micSize` octets the
 * frame airs behind it and the checksum behind both. Read off the arm,
 * where a value that left the MIC out would be four octets of airtime
 * short.
 */
ZTEST(core_execsec, test_a_protected_receptions_frame_timeout_counts_the_mic)
{
	const uint64_t psdu = (uint64_t)RSTX_CORE_HDR_SIZE_MAX + PKT_CAP +
			      cfg.psdu_fcs_octets;
	const uint64_t air = (psdu + MIC_LEN +
			      (cfg.psdu_fcs_octets != 0u ? 0u :
			       cfg.crc_octets)) * cfg.ticks_per_octet;
	struct rstx_core_packet *into = pkt_create(&rx);

	rx_real_ops = rx.sim.port.ops;
	rx_rec_ops = *rx_real_ops;
	rx_rec_ops.rx_arm = rx_rec_arm;
	rx.sim.port.ops = &rx_rec_ops;
	rx_rec_arms = 0;
	rx_rec_frame_timeout = 0;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 false, &rx_params));
	rstx_sim_advance_to(&ether, (uint64_t)TREF_AHEAD * TU_SIZE);
	rx.sim.port.ops = rx_real_ops;

	zassert_equal(rx_rec_arms, 1u, "the protected reception was not armed");
	zassert_equal(rx_rec_frame_timeout, air,
		      "a protected reception armed a frame_timeout of %llu "
		      "where the largest sealed frame airs %llu",
		      (unsigned long long)rx_rec_frame_timeout,
		      (unsigned long long)air);
}

/*
 * The world a protected reception's PHY bound is read in: a PHY whose
 * maximum PSDU is 60 octets, CorePackets created as large as it admits
 * under the `coreMicSize` of 4 they are created at - `max_data_len` 23
 * behind the largest header - and protection then turned on again on
 * both nodes at a `coreMicSize` of 16, which Core hands the RAL's
 * `micSize`. The transmitter's CorePacket carries `payload_a`; the
 * receiver's two are returned through `rp`.
 */
#define BOUND_PHY 60u
#define BOUND_CAP (BOUND_PHY - RSTX_CORE_HDR_SIZE_MAX - \
		   RSTX_CORE_MIC_SIZE_DEFAULT)

static struct rstx_core_packet *bound_tp;

static void bound_world(struct rstx_core_packet *rp[2])
{
	struct node *nodes[] = { &tx, &rx };
	rstx_system_instant_t t0;

	rstx_sim_config_default(&cfg);
	cfg.phy_max_psdu_length = BOUND_PHY;
	rstx_sim_ether_init(&ether, &cfg);
	rstx_sim_core_port_init(&tx.core_port, &ether);
	t0 = tx.core_port.system_time_now(&tx.core_port) + TREF_AHEAD;
	node_up(&tx, t0);
	node_up(&rx, t0);
	bound_tp = pkt_create_cap(&tx, BOUND_CAP);
	memcpy(bound_tp->data, payload_a, PAYLOAD_LEN);
	bound_tp->data_len = PAYLOAD_LEN;
	rp[0] = pkt_create_cap(&rx, BOUND_CAP);
	rp[1] = pkt_create_cap(&rx, BOUND_CAP);
	for (size_t i = 0; i < ARRAY_SIZE(nodes); i++) {
		zassert_ok(rstx_core_config_set(&nodes[i]->core,
				RSTX_CORE_ATTR_SECURITY_ENABLED, 0u));
		zassert_ok(rstx_core_config_set(&nodes[i]->core,
				RSTX_CORE_ATTR_MIC_SIZE, 16u));
		zassert_ok(enable_security(nodes[i]));
	}
}

/* The transmitter's frame of `payload_a` in its second action slot,
 * behind a skip over the first. */
static rstx_core_handle_t bound_send_second(void)
{
	rstx_core_handle_t th;
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU));
	zassert_ok(rstx_core_schedule_skip(&tx.core, SLOT_TU, false));
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, bound_tp,
					 &tx_params));
	th = accepted_handle(&tx, base);
	zassert_ok(rstx_core_schedule_skip(&tx.core, SKIP_TU, false));
	return th;
}

/*
 * A protected reception is declared at `H + max_data_len + F` whatever
 * the PHY's maximum would leave room for, and its `frame_timeout` is
 * sized for the largest complete on-air PSDU its PacketBuffer accepts,
 * which the PHY's maximum bounds less the MIC of `coreMicSize` octets.
 *
 * Read in the bound world: the reception in the first slot hears
 * nothing and concludes with the length it was declared for standing,
 * which is the fifteen-octet header its `frame_control` describes, the
 * CorePacket's 23 and the FCS, where the PHY's maximum less the MIC
 * would be 44 and the buffer's room 56. The reception in the second
 * slot delivers the frame sent there verified. Both arm a
 * `frame_timeout` for a PSDU of 44 octets and the 16 MIC octets behind
 * it: the 56 the buffer holds would exceed the maximum beside that MIC.
 */
ZTEST(core_execsec, test_a_protected_reception_is_declared_for_its_header_and_max_data_len)
{
	const uint64_t air = ((uint64_t)BOUND_PHY +
			      (cfg.psdu_fcs_octets != 0u ? 0u :
			       cfg.crc_octets)) * cfg.ticks_per_octet;
	struct rstx_core_packet *rp[2];
	rstx_core_handle_t h[2];
	rstx_core_handle_t th;
	const struct rstx_core_event *e;
	int base;

	bound_world(rp);
	rx_real_ops = rx.sim.port.ops;
	rx_rec_ops = *rx_real_ops;
	rx_rec_ops.rx_arm = rx_rec_arm;
	rx.sim.port.ops = &rx_rec_ops;
	rx_rec_arms = 0;
	rx_rec_frame_timeout = 0;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[0],
					 false, &rx_params));
	h[0] = accepted_handle(&rx, base);
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[1],
					 false, &rx_params));
	h[1] = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, SKIP_TU, false));
	th = bound_send_second();
	run_timeframe();
	rx.sim.port.ops = rx_real_ops;

	e = tx_end_of(&tx, th);
	zassert_not_null(e, "missing Schedule_Tx end");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS);
	e = rx_end_ok(&rx, h[0]);
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "the empty slot ended %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_equal(rp[0]->pb->psdu_length,
		      RSTX_CORE_HDR_SIZE_ADDRESSED + BOUND_CAP +
		      cfg.psdu_fcs_octets,
		      "the reception was declared for %u octets",
		      rp[0]->pb->psdu_length);
	expect_delivered(h[1], payload_a);
	zassert_equal(rx_rec_arms, 2u, "%u receptions were armed",
		      rx_rec_arms);
	zassert_equal(rx_rec_frame_timeout, air,
		      "a protected reception armed a frame_timeout of %llu "
		      "where the largest frame the PHY carries airs %llu",
		      (unsigned long long)rx_rec_frame_timeout,
		      (unsigned long long)air);
}

/*
 * If the declaration fails, Core does not issue
 * `RAL_Rx_Schedule_Command`, and the reception ends ERROR_RX_FAILED
 * behind its ACCEPTED status, closing its lifecycle.
 *
 * In the bound world a reception whose `frame_control` describes the
 * largest header, 33 octets, is declared at 33 + 23 octets, which with
 * the 16 MIC octets exceeds the PHY's 60: the RAL refuses the partition.
 * That reception ends ERROR_RX_FAILED with no CorePacket and the RAL
 * accepts no reception for it; the next one, expecting the fifteen-octet
 * header, is declared and scheduled and delivers the frame sent in its
 * slot, which is the sound case beside the refusal.
 */
ZTEST(core_execsec, test_a_declaration_the_ral_refuses_leaves_the_reception_unscheduled)
{
	static const struct rstx_core_rx_params largest = {
		.frame_control = 0x3cf9u,
	};
	struct rstx_core_packet *rp[2];
	rstx_core_handle_t h[2];
	int base;
	int refused;
	int scheduled = 0;

	bound_world(rp);
	seen_install();
	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU));
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[0],
					 false, &largest));
	h[0] = accepted_handle(&rx, base);
	expect_failed(h[0]);
	refused = seen_at(RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END, 0);
	zassert_true(refused >= 0, "no partition was declared");
	zassert_equal((int)seen[refused].buffer_configure_regions_end
			      .command_status,
		      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE,
		      "the RAL answered the declaration %d",
		      (int)seen[refused].buffer_configure_regions_end
			      .command_status);
	zassert_equal(seen_at(RSTX_RAL_EVT_COMMAND_STATUS, 0), -1,
		      "a reception was scheduled behind a refused declaration");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, rp[1],
					 false, &rx_params));
	h[1] = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, SKIP_TU, false));
	(void)bound_send_second();
	run_timeframe();
	expect_delivered(h[1], payload_a);
	for (int i = 0; i < seen_count; i++) {
		if (seen[i].id == RSTX_RAL_EVT_COMMAND_STATUS &&
		    seen[i].command_status.command_id ==
		    RSTX_RAL_CMD_RX_SCHEDULE) {
			scheduled++;
		}
	}
	zassert_equal(scheduled, 1, "the RAL saw %d receptions scheduled",
		      scheduled);
}

/*
 * On a RAL that has a cipher, `M` in the Valid Range of `max_data_len` is
 * `coreMicSize`, so the range ends at
 * `PHY_MAX_PSDU_LENGTH - L - coreMicSize - F`: one octet past ends
 * ERROR_INVALID_VALUE and the bound opens a CorePacket, at each of the
 * three widths the attribute takes, written with protection off as a
 * write of it has to be. The bound is the same where the RAL's own
 * `micSize` reads 16 and `coreMicSize` 4, since the range reads Core's
 * attribute and not the RAL's.
 */
ZTEST(core_execsec, test_max_data_len_leaves_core_mic_size_inside_the_phy)
{
	static const uint16_t mics[] = { 4u, 8u, 16u };
	const struct rstx_core_event *e;
	int base;

	zassert_ok(rstx_core_config_set(&rx.core,
					RSTX_CORE_ATTR_SECURITY_ENABLED, 0u));
	for (size_t i = 0; i <= ARRAY_SIZE(mics); i++) {
		/* The last arm: `coreMicSize` 4, the RAL's own 16. */
		const uint16_t mic = (i < ARRAY_SIZE(mics)) ? mics[i] : 4u;
		const uint16_t bound = (uint16_t)(cfg.phy_max_psdu_length -
						  RSTX_CORE_HDR_SIZE_MAX - mic -
						  cfg.psdu_fcs_octets);
		struct rstx_core_packet *p;

		zassert_ok(rstx_core_config_set(&rx.core,
						RSTX_CORE_ATTR_MIC_SIZE, mic));
		if (i == ARRAY_SIZE(mics)) {
			bare_take(&rx);
			zassert_ok(rstx_ral_conf_set(&rx.ral,
						     RSTX_RAL_ATTR_MIC_SIZE,
						     16u));
			bare_give_back(&rx);
		}
		base = rx.count;
		zassert_true(rstx_core_packet_create(&rx.core,
						     (uint16_t)(bound + 1u)) < 0,
			     "mic %u: a capacity past the range opened", mic);
		e = evt_from(&rx, base, RSTX_CORE_EVT_PACKET_CREATE_END);
		zassert_not_null(e, "mic %u: missing Packet_Create end", mic);
		zassert_equal((int)e->packet_create_end.command_status,
			      (int)RSTX_CORE_ERROR_INVALID_VALUE,
			      "mic %u: the capacity past the range ended %d",
			      mic, (int)e->packet_create_end.command_status);
		p = pkt_create_cap(&rx, bound);
		zassert_ok(rstx_core_packet_delete(&rx.core, p));
	}
}

/*
 * A seal the engine refuses once. Under this contract a refusing engine
 * writes no octet of the caller's buffer, whatever stage it stopped in,
 * so this is the shape that says what a client holds after a refused
 * seal.
 */
static const struct rstx_ral_crypto_backend *seal_real;
static struct rstx_ral_crypto_backend seal_refusing;
static bool seal_refused;

static int seal_refusing_seal(const struct rstx_ral_port *port,
			      const uint8_t *nonce, const uint8_t *aad,
			      uint16_t aad_len, const uint8_t *body,
			      uint16_t body_len, uint16_t body_off,
			      uint8_t mic_len, uint16_t committed,
			      struct rstx_ral_seal_progress *progress)
{
	if (seal_refused) {
		seal_refused = false;
		return -2;
	}
	return seal_real->seal(port, nonce, aad, aad_len, body, body_len,
			       body_off, mic_len, committed, progress);
}

/* The end event of `handle` among the events a node recorded since
 * `base`, so a handle a later timeframe reuses is not read twice. */
static const struct rstx_core_event *end_since(const struct node *n, int base,
					       enum rstx_core_event_id id,
					       rstx_core_handle_t handle)
{
	for (int i = base; i < n->count; i++) {
		const struct rstx_core_event *e = &n->evts[i];

		if (e->id != id) {
			continue;
		}
		if (id == RSTX_CORE_EVT_SCHEDULE_TX_END &&
		    e->schedule_tx_end.command_handle == handle) {
			return e;
		}
		if (id == RSTX_CORE_EVT_SCHEDULE_RX_END &&
		    e->schedule_rx_end.command_handle == handle) {
			return e;
		}
	}
	return NULL;
}

/* One timeframe on both nodes: `packet` is transmitted in its first
 * action slot, which `into` receives, and a skip closes the rest. */
static void one_slot_exchange(struct rstx_core_packet *packet,
			      struct rstx_core_packet *into,
			      rstx_core_handle_t *rh, rstx_core_handle_t *th)
{
	int base;

	zassert_ok(rstx_core_schedule_timeframe(&rx.core, TF_TU), "rx tf");
	base = rx.count;
	zassert_ok(rstx_core_schedule_rx(&rx.core, SLOT_TU, into,
					 false, &rx_params),
		   "rx slot");
	*rh = accepted_handle(&rx, base);
	zassert_ok(rstx_core_schedule_skip(&rx.core, TF_TU - SLOT_TU, false),
		   "rx skip");

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU), "tx tf");
	base = tx.count;
	zassert_ok(rstx_core_schedule_tx(&tx.core, SLOT_TU, packet, &tx_params),
		   "tx slot");
	*th = accepted_handle(&tx, base);
	zassert_ok(rstx_core_schedule_skip(&tx.core, TF_TU - SLOT_TU, false),
		   "tx skip");
}

static void expect_delivered_since(int base, rstx_core_handle_t h,
				   const uint8_t *payload)
{
	const struct rstx_core_event *e =
		end_since(&rx, base, RSTX_CORE_EVT_SCHEDULE_RX_END, h);

	zassert_not_null(e, "missing Schedule_Rx end event");
	zassert_equal((int)e->schedule_rx_end.command_status,
		      (int)RSTX_CORE_SUCCESS, "reception status %d",
		      (int)e->schedule_rx_end.command_status);
	zassert_not_null(e->schedule_rx_end.core_packet);
	zassert_equal(e->schedule_rx_end.core_packet->data_len, PAYLOAD_LEN);
	zassert_mem_equal(e->schedule_rx_end.core_packet->data, payload,
			  PAYLOAD_LEN, "delivered payload differs");
}

/*
 * A transmission that went on air leaves the CorePacket's payload
 * as the client wrote it, and Core promises that of itself for
 * nothing - what holds is the RAL's own restoration, read through
 * the CorePacket the client handed Core.
 *
 * The same CorePacket is scheduled again with NO rewrite and delivers
 * the identical payload, which is the half a client can act on: nothing
 * of the transmission is left in the packet to displace what it wrote.
 * The rewrite arm follows, because Core adopting what a client writes
 * after a conclusion is the other half and neither is enough alone.
 */
ZTEST(core_execsec, test_a_payload_a_concluded_transmission_leaves_is_the_clients_own)
{
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	struct rstx_core_packet *into = pkt_create(&rx);
	const struct rstx_core_event *e;
	rstx_core_handle_t rh;
	rstx_core_handle_t th;
	int rx_base;
	int tx_base;

	rx_base = rx.count;
	tx_base = tx.count;
	one_slot_exchange(packet, into, &rh, &th);
	run_to_second_slot();

	e = end_since(&tx, tx_base, RSTX_CORE_EVT_SCHEDULE_TX_END, th);
	zassert_not_null(e, "the first transmission never concluded");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS, "first transmission status %d",
		      (int)e->schedule_tx_end.command_status);
	expect_delivered_since(rx_base, rh, payload_a);
	zassert_equal(packet->data_len, PAYLOAD_LEN);
	zassert_mem_equal(packet->data, payload_a, PAYLOAD_LEN,
			  "the payload did not come back as written");

	/* Again, with no rewrite: the same octets arrive. */
	rx_base = rx.count;
	tx_base = tx.count;
	one_slot_exchange(packet, into, &rh, &th);
	run_timeframe();
	e = end_since(&tx, tx_base, RSTX_CORE_EVT_SCHEDULE_TX_END, th);
	zassert_not_null(e, "the unrewritten transmission never concluded");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS,
		      "an unrewritten CorePacket concluded %d",
		      (int)e->schedule_tx_end.command_status);
	expect_delivered_since(rx_base, rh, payload_a);
}

/*
 * The seal arm. A seal the cipher engine refused rejects the RAL
 * intake and Core concludes the transmission ERROR_TX_FAILED - and
 * the CorePacket's payload is what the client wrote, all of it,
 * because a seal writes no octet of it.
 *
 * The RAL ends that transmission with the seal's status before its
 * schedule command returns, so the end event reaches Core from inside
 * its own submission, and Core maps that status, as every status but
 * SUCCESS and CANCELLED, to ERROR_TX_FAILED.
 *
 * Nothing reaches the receiver. The same CorePacket scheduled again
 * WITHOUT a rewrite delivers what the client wrote the first time,
 * which is the assertion the rule turns on: a client owes no repair
 * after a refused seal. The rewrite arm follows it, because a client is
 * still free to write and a rule about what it need not do is only
 * worth stating beside one that shows writing still works.
 */
ZTEST(core_execsec, test_a_payload_a_refused_seal_left_is_the_clients_own)
{
	struct rstx_core_packet *packet = pkt_with(&tx, payload_a);
	struct rstx_core_packet *into = pkt_create(&rx);
	const struct rstx_core_event *e;
	rstx_core_handle_t rh;
	rstx_core_handle_t th;
	int rx_base;
	int tx_base;

	seal_real = tx.sim.port.crypto;
	zassert_not_null(seal_real, "this image binds no cipher to refuse");
	seal_refusing = *seal_real;
	seal_refusing.seal = seal_refusing_seal;
	tx.sim.port.crypto = &seal_refusing;

	rx_base = rx.count;
	tx_base = tx.count;
	seal_refused = true;
	one_slot_exchange(packet, into, &rh, &th);
	run_to_second_slot();
	zassert_false(seal_refused, "the transmission never reached the cipher");

	e = end_since(&tx, tx_base, RSTX_CORE_EVT_SCHEDULE_TX_END, th);
	zassert_not_null(e, "the first transmission never concluded");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_ERROR_TX_FAILED,
		      "a refused seal concluded with status %d",
		      (int)e->schedule_tx_end.command_status);
	e = end_since(&rx, rx_base, RSTX_CORE_EVT_SCHEDULE_RX_END, rh);
	zassert_not_null(e, "the first reception never concluded");
	zassert_true(e->schedule_rx_end.command_status != RSTX_CORE_SUCCESS,
		     "a frame arrived from a transmission whose seal was "
		     "refused");
	zassert_equal(packet->data_len, PAYLOAD_LEN);
	zassert_mem_equal(packet->data, payload_a, PAYLOAD_LEN,
			  "the payload did not come back as written");

	/* Scheduled again with no rewrite at all: what arrives is what
	 * the client wrote before the refusal. */
	rx_base = rx.count;
	tx_base = tx.count;
	one_slot_exchange(packet, into, &rh, &th);
	run_timeframe();
	e = end_since(&tx, tx_base, RSTX_CORE_EVT_SCHEDULE_TX_END, th);
	zassert_not_null(e, "the unrewritten transmission never concluded");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS,
		      "an unrewritten CorePacket concluded %d",
		      (int)e->schedule_tx_end.command_status);
	expect_delivered_since(rx_base, rh, payload_a);

	memcpy(packet->data, payload_b, PAYLOAD_LEN);
	packet->data_len = PAYLOAD_LEN;
	rx_base = rx.count;
	tx_base = tx.count;
	one_slot_exchange(packet, into, &rh, &th);
	run_timeframe();

	e = end_since(&tx, tx_base, RSTX_CORE_EVT_SCHEDULE_TX_END, th);
	zassert_not_null(e, "the second transmission never concluded");
	zassert_equal((int)e->schedule_tx_end.command_status,
		      (int)RSTX_CORE_SUCCESS, "second transmission status %d",
		      (int)e->schedule_tx_end.command_status);
	expect_delivered_since(rx_base, rh, payload_b);
}

/*
 * The pipeline the queued-transmission test runs: two action slots whose
 * first closes after the second has begun, which is arithmetic on the
 * simulator's own figures - at 488 ticks per TU, 128 ticks an octet, two
 * octets of check field and a 640-tick scheduling lead, a 10 TU slot
 * carrying this suite's sealed 29-octet frame at a 3 TU offset closes
 * 552 ticks into the second slot with the second PTA 912 ticks further
 * on.
 */
#define PIPE_SLOT_TU 10u
#define PIPE_OFFSET_TU 3u

static struct {
	bool armed;
	int rc;
} clear_probe;

static void clear_probe_disarm(void)
{
	clear_probe.armed = false;
}

/* One shot, from the first transmission's end event. */
static void clear_probe_run(struct rstx_core *c)
{
	if (!clear_probe.armed) {
		return;
	}
	clear_probe.armed = false;
	clear_probe.rc = rstx_core_config_set(c, RSTX_CORE_ATTR_CHANNEL_MAP,
					      0x30u);
}

/* Records of what the transmitter actually PUT on air. A sealed frame is
 * composed in the port's own storage rather than in the caller's buffer,
 * so reading the PacketBuffer here would read plaintext and say nothing
 * about the partition a transmission was accepted under. */
static struct {
	uint8_t psdu[4][64];
	uint16_t len[4];
	unsigned int count;
	uint32_t seen;
} pipe_air;

static void pipe_advance(uint64_t ticks)
{
	uint64_t until = rstx_sim_now(&ether) + ticks;

	while (rstx_sim_now(&ether) < until) {
		const uint8_t *air = NULL;
		uint32_t seq = 0;
		uint16_t len;

		rstx_sim_advance(&ether, 64);
		if (tx.sim.op != RSTX_SIM_OP_TX || !tx.sim.op_started ||
		    pipe_air.count >= 4) {
			continue;
		}
		len = rstx_sim_node_last_air(&tx.sim, &air, &seq);
		/* One record per transmission: the port reports its last
		 * frame until it airs another. */
		if (len == 0 || len > 64 || seq == pipe_air.seen) {
			continue;
		}
		pipe_air.seen = seq;
		memcpy(pipe_air.psdu[pipe_air.count], air, len);
		pipe_air.len[pipe_air.count] = len;
		pipe_air.count++;
	}
}

/* Run the pipeline with one Set of `coreChannelMap` from the first
 * transmission's end event, and answer what became of it and of the
 * second frame. */
static void pipeline_with_a_set(void)
{
	struct rstx_core_packet *p[2];
	const uint8_t *body;
	int ends = 0;
	int sets = 0;

	memset(&pipe_air, 0, sizeof(pipe_air));
	clear_probe.armed = true;
	clear_probe.rc = 1;

	zassert_ok(rstx_core_config_set(&tx.core, RSTX_CORE_ATTR_TX_OFFSET,
					PIPE_OFFSET_TU), "tx offset");
	p[0] = pkt_with(&tx, payload_a);
	p[1] = pkt_with(&tx, payload_b);

	zassert_ok(rstx_core_schedule_timeframe(&tx.core, TF_TU), "tf");
	zassert_ok(rstx_core_schedule_tx(&tx.core, PIPE_SLOT_TU, p[0], &tx_params),
		   "tx 0");
	zassert_ok(rstx_core_schedule_tx(&tx.core, PIPE_SLOT_TU, p[1], &tx_params),
		   "tx 1");

	pipe_advance((uint64_t)(TREF_AHEAD + 4u * PIPE_SLOT_TU) * TU_SIZE);

	zassert_false(clear_probe.armed,
		      "no transmission closed, so the Set never ran");
	zassert_true(clear_probe.rc < 0,
		     "the channel-map Set from the first transmission's end "
		     "event was admitted while the second slot was queued");
	for (int i = 0; i < tx.count; i++) {
		if (tx.evts[i].id == RSTX_CORE_EVT_CONFIG_SET_END &&
		    tx.evts[i].config_set_end.attribute ==
			    RSTX_CORE_ATTR_CHANNEL_MAP) {
			zassert_equal((int)tx.evts[i].config_set_end.command_status,
				      (int)RSTX_CORE_ERROR_NOT_ALLOWED,
				      "the Set from the end event concluded "
				      "%d, not the freeze's refusal",
				      (int)tx.evts[i].config_set_end.command_status);
			sets++;
			continue;
		}
		if (tx.evts[i].id != RSTX_CORE_EVT_SCHEDULE_TX_END) {
			continue;
		}
		zassert_equal((int)tx.evts[i].schedule_tx_end.command_status,
			      (int)RSTX_CORE_SUCCESS,
			      "transmission %d ended %d: what it was accepted "
			      "under was rewritten from the previous slot's end "
			      "event", ends,
			      (int)tx.evts[i].schedule_tx_end.command_status);
		ends++;
	}
	zassert_equal(sets, 1, "%d Set(s) concluded where one was issued",
		      sets);
	zassert_equal(ends, 2, "the pipeline closed %d transmissions", ends);
	zassert_equal(pipe_air.count, 2u,
		      "the pipeline put %u frames on air", pipe_air.count);

	/* The second frame: sealed, so it is the header, the enciphered
	 * payload and the integrity code - and the payload octets are not
	 * the ones the client wrote. */
	zassert_equal(pipe_air.len[1],
		      RSTX_CORE_HDR_SIZE_ADDRESSED + PAYLOAD_LEN + 4u,
		      "the second frame is %u octets, not a sealed one",
		      pipe_air.len[1]);
	body = pipe_air.psdu[1] + RSTX_CORE_HDR_SIZE_ADDRESSED;
	zassert_true(memcmp(body, payload_b, PAYLOAD_LEN) != 0,
		     "the second frame carries the client's payload in "
		     "plaintext");
}

/*
 * A transmission Core has accepted and not yet submitted is an upcoming
 * action slot, so the configuration freeze covers it and it airs as it
 * was accepted. Core emits a transmission's end event before it submits
 * the next accepted action - so a client that pipelines two slots, and
 * whose first closes after the second has begun, reaches a Set from
 * that end event while the second is still queued. The Set of
 * `coreChannelMap` is refused, both transmissions close, and the second
 * frame airs sealed: the freeze is over the whole configuration and not
 * over the attributes a queued frame happens to read.
 */
ZTEST(core_execsec, test_a_queued_transmission_keeps_the_partition_it_was_accepted_under)
{
	pipeline_with_a_set();
}
