/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * ReadySTX protocol conformance: rstx-bcast under Security Mode 1.
 *
 * The Mode 1 half of the bcast pair. tests/protocols/bcast runs the
 * same protocol with no cipher compiled in and owns every property the
 * cipher does not touch; this suite owns the ones only a secured image
 * has, and it is a separate IMAGE because the security mode is fixed at
 * build time.
 *
 * Three nodes on one ether - one timesync, two followers - so the flood
 * is a real flood: slot 0 carries the beacon and the followers relay it
 * concurrently in slot 1, which is where identical octets on air stop
 * being a claim and start being a measurement.
 *
 * What this suite is for, and it is narrower than it looks. A secured
 * flood that works proves the cipher does not break the protocol; it
 * does not prove the cipher ran. So every test here asserts something a
 * plaintext flood would fail: octets on air that are not the payload,
 * a distinct nonce per frame, a frame that a tampered bit costs, and
 * the two refusals a secured node owes at start.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <readystx/core_types.h>
#include <bcast/bcast.h>
#include <sim/sim_port.h>

/* Default protocol grid: 1024 TU per timeframe, 488 radio ticks per TU. */
#define TF_TICKS (1024ull * 488ull)

/* A short flood: beacon plus one relay slot, which is the layout that
 * puts two followers on air at once. */
#define NSLOTS 2u
#define NTX    1u

/* The payload every node of this suite floods: the length
 * rstx_bcast_config_default() fills, and the whole of what a frame of
 * this protocol carries behind its Core header (bcast.h). */
#define PAYLOAD_LEN 4u
#define FRAME_PAYLOAD PAYLOAD_LEN

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;

static struct rstx_sim_node node_ts;
static struct rstx_ral ts_ral;
static struct rstx_core ts_core;
static struct rstx_core_port ts_core_port;
static struct rstx_bcast ts;

static struct rstx_sim_node node_f1;
static struct rstx_ral f1_ral;
static struct rstx_core f1_core;
static struct rstx_core_port f1_core_port;
static struct rstx_bcast f1;

static struct rstx_sim_node node_f2;
static struct rstx_ral f2_ral;
static struct rstx_core f2_core;
static struct rstx_core_port f2_core_port;
static struct rstx_bcast f2;

/*
 * What the ether carried, captured from the transmitting node's buffer
 * at the instant the frame went out. A sniffer would see these octets;
 * nothing else in this tree does.
 */
#define AIR_MAX 32
#define AIR_LEN 32
static struct {
	uint8_t psdu[AIR_MAX][AIR_LEN];
	uint16_t len[AIR_MAX];
	uint8_t node[AIR_MAX];
	unsigned int count;
	/* The last frame count read off each node, so one transmission
	 * is recorded once. Reset with the rest of this record. */
	uint32_t seen[3];
} air;

static void ral_cb(struct rstx_ral *ral, const struct rstx_ral_event *event,
		   void *user_data)
{
	ARG_UNUSED(ral);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

static void advance_tfs(unsigned int timeframes)
{
	uint64_t until = rstx_sim_now(&ether) + (uint64_t)timeframes * TF_TICKS;

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 1000);
	}
}

/*
 * Advance the ether in fine steps, snapshotting what any node PUT on
 * air.
 *
 * A sealed frame is composed in the port's own storage rather than in
 * the caller's buffer, so reading the PacketBuffer here would read the
 * plaintext a client wrote and say nothing about what a peer would
 * hear. The port is asked instead.
 */
static void advance_capturing(unsigned int timeframes)
{
	uint64_t until = rstx_sim_now(&ether) + (uint64_t)timeframes * TF_TICKS;
	struct rstx_sim_node *nodes[] = { &node_ts, &node_f1, &node_f2 };

	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 64);
		for (unsigned int i = 0; i < ARRAY_SIZE(nodes); i++) {
			struct rstx_sim_node *n = nodes[i];
			const uint8_t *psdu = NULL;
			uint32_t seq = 0;
			uint16_t len;

			if (n->op != RSTX_SIM_OP_TX || !n->op_started ||
			    air.count >= AIR_MAX) {
				continue;
			}
			len = rstx_sim_node_last_air(n, &psdu, &seq);
			/* One record per transmission, in the order the
			 * frames were aired: the guard above keeps a node's
			 * record inside its own transmission, and the count
			 * separates a second look at one frame from the next
			 * frame. */
			if (len == 0 || len > AIR_LEN || seq == air.seen[i]) {
				continue;
			}
			air.seen[i] = seq;
			memcpy(air.psdu[air.count], psdu, len);
			air.len[air.count] = len;
			air.node[air.count] = (uint8_t)i;
			air.count++;
		}
	}
}

/*
 * The last state the notification callback reported. A terminal state
 * is only worth anything if the application is told about it, and
 * reading the LAST report says two things at once: that it arrived,
 * and that nothing came after it.
 */
static enum rstx_bcast_state probe_state;

static void probe_cb(struct rstx_bcast *bcast, enum rstx_bcast_state state,
		     const struct rstx_bcast_stats *stats, void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(stats);
	ARG_UNUSED(user_data);

	probe_state = state;
}

/*
 * The timeframe counter a captured frame carries. It is a field of the
 * Core header rather than of the payload, and a protected frame has
 * the addressed header, so it sits at that header's own offset from
 * the start of the PSDU.
 */
static uint64_t air_counter(unsigned int i)
{
	const uint8_t *tfc = air.psdu[i] + RSTX_CORE_HDR_ADDRESSED_TFC_OFF;
	uint64_t value = 0u;

	for (unsigned int k = 0; k < RSTX_CORE_HDR_TFC_LEN; k++) {
		value |= (uint64_t)tfc[k] << (8u * k);
	}
	return value;
}

/*
 * The originator's payload in the tests that tell one timeframe's payload
 * from another's: a number the application advances at every opening,
 * least significant octet first. With no source the originator floods
 * zeros in every timeframe, and a relay carrying another timeframe's
 * payload then reads exactly like one carrying its own - which is the
 * one fault those tests exist to see.
 */
static uint32_t payload_seq;

static void seq_payload(struct rstx_bcast *bcast, uint8_t *payload,
			uint8_t len, void *user_data)
{
	ARG_UNUSED(bcast);
	ARG_UNUSED(user_data);
	payload_seq++;
	for (uint8_t k = 0; k < len; k++) {
		payload[k] = (uint8_t)(payload_seq >> (8u * (k % 4u)));
	}
}

/* What a follower was handed through `PROTOCOL-DATA.indication`:
 * how often, and the last payload read back as the number seq_payload
 * wrote. */
struct delivery {
	unsigned int count;
	uint32_t last;
};
static struct delivery f1_del, f2_del;

static void log_data(struct rstx_bcast *bcast, const uint8_t *payload,
		     uint8_t len, void *user_data)
{
	struct delivery *d = (bcast == &f1) ? &f1_del : &f2_del;
	uint32_t value = 0u;

	ARG_UNUSED(user_data);
	zassert_equal(len, PAYLOAD_LEN, "handed %u octets", len);
	for (uint8_t k = 0; k < 4u; k++) {
		value |= (uint32_t)payload[k] << (8u * k);
	}
	d->count++;
	d->last = value;
}

/* The network's identity. Every secured frame carries a source, so
 * each node needs an address of its own, and the three share one PAN,
 * which selects the channel sequence a hopping node follows and is on
 * air in no frame of this protocol. The addresses differ per node,
 * which is what a nonce separating two originators needs. */
#define TEST_PAN  0x1234u
#define TS_ADDR   0x0001u
#define F1_ADDR   0x0002u
#define F2_ADDR   0x0003u

static void stack_up(struct rstx_sim_node *node, struct rstx_ral *ral,
		     struct rstx_core *core, struct rstx_core_port *core_port,
		     uint16_t addr)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(node, &ether);

	rstx_sim_core_port_init(core_port, &ether);
	zassert_ok(rstx_ral_init(ral, port, ral_cb, NULL), "ral init");
	zassert_ok(rstx_core_init(core, ral, core_port, NULL, NULL),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(ral), "ral wakeup");
	zassert_ok(rstx_core_config_set(core, RSTX_CORE_ATTR_PAN_ID,
					TEST_PAN), "pan id");
	zassert_ok(rstx_core_config_set(core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					addr), "short address");
}

static void config_flood(struct rstx_bcast_config *c, enum rstx_bcast_role role)
{
	rstx_bcast_config_default(c, role);
	c->nslots = NSLOTS;
	c->ntx = NTX;
}

static void *suite_setup(void)
{
	return NULL;
}

static void suite_before(void *fixture)
{
	ARG_UNUSED(fixture);

	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	memset(&air, 0, sizeof(air));
	probe_state = RSTX_BCAST_STATE_IDLE;
	payload_seq = 0u;
	memset(&f1_del, 0, sizeof(f1_del));
	memset(&f2_del, 0, sizeof(f2_del));
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port, TS_ADDR);
	stack_up(&node_f1, &f1_ral, &f1_core, &f1_core_port, F1_ADDR);
	stack_up(&node_f2, &f2_ral, &f2_core, &f2_core_port, F2_ADDR);
}

static void suite_after(void *fixture)
{
	ARG_UNUSED(fixture);
	rstx_bcast_stop(&ts);
	rstx_bcast_stop(&f1);
	rstx_bcast_stop(&f2);
}

ZTEST_SUITE(bcastsec, NULL, suite_setup, suite_before, suite_after, NULL);

/* Start the three-node network and run it until both followers have
 * locked onto the grid. */
static void start_network(void)
{
	struct rstx_bcast_config c;

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL));
}

/* The whole point of the suite: a secured network floods. The followers
 * lock, receive the beacon and relay it, which they can only do if every
 * frame decrypted and verified - with the Core header the authenticated
 * region. */
ZTEST(bcastsec, test_a_secured_flood_delivers_the_payload)
{
	struct rstx_bcast_stats a, b;

	start_network();
	advance_tfs(8);

	rstx_bcast_stats_get(&f1, &a);
	rstx_bcast_stats_get(&f2, &b);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "follower 1 did not lock with protection on");
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "follower 2 did not lock with protection on");
	zassert_true(a.beacons_rx >= 4u,
		     "follower 1 heard %u beacons", a.beacons_rx);
	zassert_true(b.beacons_rx >= 4u,
		     "follower 2 heard %u beacons", b.beacons_rx);
	/* The counters a follower reports come out of the decrypted
	 * payload, so they advance only if the cipher round-tripped. */
	zassert_true(a.last_counter > 0u, "no counter reached follower 1");
}

/*
 * A follower that hears a RELAY of a timeframe and not its beacon is
 * handed the payload of THAT timeframe, which it can only be if the relay
 * carried the payload the relaying node took this timeframe.
 *
 * `mode` picks which relay: in Glossy with a budget of one the timesync
 * node transmits slot 0 alone, so the only relays are the followers';
 * in Robust Flooding with a budget of two it transmits slots 0 and 1,
 * so slot 1 is the timesync node's OWN relay as well. The two arms
 * therefore reach the two copies the protocol makes - the follower's in
 * `flood_on_slot_end` and the originator's in `flood_schedule_frame`.
 *
 * The originator writes a different payload in every timeframe
 * (seq_payload), so a relay carrying an earlier timeframe's reads as a
 * different number, and in Robust Flooding the two relays of slot 1 are
 * no longer identical - either way the listener is not handed this
 * timeframe's payload.
 */
static void relay_carries_check(enum rstx_bcast_mode mode, uint8_t ntx)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	unsigned int handed;
	uint32_t beacons;
	uint32_t expected;
	unsigned int spins;

	/* A fresh network per arm, since the two arms are two different
	 * layouts and a node started twice is refused. */
	rstx_bcast_stop(&ts);
	rstx_bcast_stop(&f1);
	rstx_bcast_stop(&f2);
	suite_before(NULL);

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.mode = mode;
	c.ntx = ntx;
	c.payload_cb = seq_payload;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.mode = mode;
	c.ntx = ntx;
	c.data_cb = log_data;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL));
	advance_tfs(8);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED, "follower 1 never joined");
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED, "follower 2 never joined");

	/* Just past a beacon, deafen the listener until the NEXT beacon
	 * has concluded, so the first frame it hears in that timeframe is
	 * a relay. */
	rstx_bcast_stats_get(&ts, &st);
	beacons = st.beacons_tx;
	for (spins = 0u; spins < 4000u && st.beacons_tx == beacons; spins++) {
		rstx_sim_advance(&ether, 500);
		rstx_bcast_stats_get(&ts, &st);
	}
	zassert_not_equal(st.beacons_tx, beacons, "no beacon concluded");
	rstx_sim_node_set_drop_rx(&node_f2, true);
	handed = f2_del.count;
	beacons = st.beacons_tx;
	expected = payload_seq;
	for (spins = 0u; spins < 4000u && st.beacons_tx == beacons; spins++) {
		/* What the originator wrote at the opening of the timeframe
		 * whose beacon the step below concludes: that opening came a
		 * timeframe's actions earlier, while the NEXT opening can
		 * come in the same step, the originator opening it as soon
		 * as its budget is spent. So it is the value standing before
		 * the step. */
		expected = payload_seq;
		rstx_sim_advance(&ether, 500);
		rstx_bcast_stats_get(&ts, &st);
	}
	zassert_not_equal(st.beacons_tx, beacons, "the next beacon never "
			  "concluded");
	zassert_equal(f2_del.count, handed,
		      "the listener was handed a payload while deaf");
	rstx_sim_node_set_drop_rx(&node_f2, false);

	for (spins = 0u; spins < 4000u && f2_del.count == handed; spins++) {
		rstx_sim_advance(&ether, 500);
	}
	zassert_equal(f2_del.count, handed + 1u,
		      "the listener was handed nothing from the relays of the "
		      "timeframe it missed the beacon of");
	zassert_equal(f2_del.last, expected,
		      "the relay the listener heard carried payload %u where "
		      "its own timeframe's is %u", f2_del.last, expected);
}

/*
 * A relay carries the current timeframe's payload, both when a
 * follower relays what it RECEIVED and when the originator relays what
 * it transmitted, and it carries it through the cipher: the payload is
 * sealed at every transmission and decrypted at every reception.
 */
ZTEST(bcastsec, test_a_relay_carries_the_payload_it_received)
{
	relay_carries_check(RSTX_BCAST_GLOSSY, 1u);
	relay_carries_check(RSTX_BCAST_ROF, 2u);
}

/* What is on air is not the payload. The Core header is readable, the
 * encrypted payload is not, and the frame is longer than its plaintext by
 * exactly the tag. A plaintext flood passes every other test in this file
 * and fails this one. */
ZTEST(bcastsec, test_the_frame_on_air_is_encrypted_and_carries_a_tag)
{
	unsigned int checked = 0;

	start_network();
	advance_capturing(6);
	zassert_true(air.count > 0, "no frame was captured on air");

	for (unsigned int i = 0; i < air.count; i++) {
		/* Core header, then the encrypted payload, then the tag. */
		const uint8_t *psdu = air.psdu[i];
		/* The header's own width, stated. Deriving it from the
		 * observed length instead - that length less what is
		 * expected behind it - makes the comparison below an
		 * identity: it holds of any frame long enough to subtract
		 * from, so a tag that never reached the air passes it. The
		 * TAG's width stays a literal, and the other two terms are
		 * tree symbols deliberately: the rules it verifies are
		 * about the tag, so the RAL's `micSize` read here would
		 * move with the very quantity this exists to pin, while a
		 * header or a payload width moving is not what this
		 * asserts. */
		const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED;
		const uint8_t plain[FRAME_PAYLOAD] = { 0 };

		zassert_equal(air.len[i], hdr + FRAME_PAYLOAD + 4u,
			      "frame %u is %u octets", i, air.len[i]);
		/* The application's octets, which this network's
		 * originator leaves at zeros, are encrypted, so on air they
		 * must NOT read as themselves. */
		zassert_true(memcmp(psdu + hdr, plain, FRAME_PAYLOAD) != 0,
			     "frame %u carries its payload in plaintext", i);
		checked++;
	}
	zassert_true(checked > 0);
}

/*
 * Two followers relaying one payload in the same slot put IDENTICAL
 * octets on air, tag included - the received payload at its received
 * length, which is what the two can only agree on by carrying what
 * they got. Nothing per transmitter enters the nonce, which is what a
 * flood requires and what the region model's placement was chosen to
 * allow. */
ZTEST(bcastsec, test_relays_put_identical_octets_on_air)
{
	unsigned int pairs = 0;

	start_network();
	advance_capturing(8);

	for (unsigned int i = 0; i + 1 < air.count; i++) {
		/* Two records from the two different followers, adjacent in
		 * time, are the concurrent relay of one beacon. */
		if (air.node[i] == 0 || air.node[i + 1] == 0 ||
		    air.node[i] == air.node[i + 1]) {
			continue;
		}
		zassert_equal(air.len[i], air.len[i + 1],
			      "concurrent relays differ in length");
		zassert_mem_equal(air.psdu[i], air.psdu[i + 1], air.len[i],
				  "concurrent relays put different octets on air");
		pairs++;
	}
	zassert_true(pairs > 0, "no concurrent relay was captured");
}

/*
 * Every frame of a flood airs the ORIGINATOR's IV seed in its
 * `Aux Sec`, the relays included, and at the length a secured frame
 * has. The test above reads the two concurrent relays against EACH
 * OTHER, which is what the slot needs; this one reads every frame
 * against the beacon, which two relays agreeing cannot show - a
 * transform every relay applies alike leaves them identical to one
 * another and unlike the frame they are carrying.
 *
 * Only the originator draws a seed; a follower draws none and passes
 * the `Aux Sec` of the frame it relays as the relay's `aux_sec`, which
 * Core seals the relay under and writes into its `Aux Sec`. So a relay
 * writing anything of its own - zeros, a constant, a seed it drew -
 * shows here and nowhere else. The seed is per start rather than per
 * timeframe, so the first beacon captured is the reference for every
 * frame after it.
 */
ZTEST(bcastsec, test_every_frame_of_a_flood_carries_the_originators_seed)
{
	static const uint8_t blank[RSTX_CORE_HDR_AUX_SEC_LEN] = { 0 };
	const uint16_t hdr = RSTX_CORE_HDR_SIZE_ADDRESSED;
	const uint8_t *seed;
	unsigned int relays = 0;

	start_network();
	advance_capturing(8);

	zassert_true(air.count > 1u, "no flood was captured on air");
	zassert_equal(air.node[0], 0u,
		      "the first frame captured came from node %u rather than "
		      "the originator, so it is not the beacon this reference "
		      "needs", air.node[0]);
	seed = air.psdu[0] + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF;

	/*
	 * Non-vacuity, on air: the octets a relay must carry are a drawn
	 * value and not a blank, so a relay that wrote its own reads
	 * differently from one that carried the beacon's.
	 */
	zassert_true(memcmp(seed, blank, RSTX_CORE_HDR_AUX_SEC_LEN) != 0,
		     "the beacon's Aux Sec is all zero, so this comparison "
		     "would pass a relay that carried none of it");

	for (unsigned int i = 0; i < air.count; i++) {
		zassert_equal(air.len[i], hdr + FRAME_PAYLOAD + 4u,
			      "frame %u from node %u is %u octets", i,
			      air.node[i], air.len[i]);
		zassert_mem_equal(air.psdu[i] +
				  RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF, seed,
				  RSTX_CORE_HDR_AUX_SEC_LEN,
				  "frame %u from node %u does not carry the "
				  "originator's seed", i, air.node[i]);
		if (air.node[i] != 0u) {
			relays++;
		}
	}
	zassert_true(relays > 0u, "no relay was captured");
}

/* The nonce is distinct per frame. A test cannot read the nonce, but
 * it can read what the nonce separates - two frames whose plaintext
 * is the same length and whose ciphertext differs were encrypted
 * under different nonces. Timeframes differ by the counter; slots of
 * one timeframe differ by the TUC. */
ZTEST(bcastsec, test_every_frame_of_a_flood_carries_a_distinct_nonce)
{
	unsigned int compared = 0;

	start_network();
	advance_capturing(8);
	zassert_true(air.count >= 3, "only %u frames captured", air.count);

	for (unsigned int i = 0; i < air.count; i++) {
		for (unsigned int j = i + 1; j < air.count; j++) {
			uint16_t hdr = air.len[i] - FRAME_PAYLOAD - 4u;
			const uint8_t *a = air.psdu[i] + hdr;
			const uint8_t *b = air.psdu[j] + hdr;

			/* Two records of the SAME transmission (concurrent
			 * relays) are meant to match; anything else is a
			 * different frame. */
			if (air.node[i] != 0 && air.node[j] != 0 &&
			    j == i + 1) {
				continue;
			}
			if (memcmp(air.psdu[i], air.psdu[j], air.len[i]) == 0) {
				continue; /* the identical relay pair */
			}
			zassert_true(memcmp(a, b, 4) != 0,
				     "frames %u and %u share a keystream", i, j);
			compared++;
		}
	}
	zassert_true(compared > 0);
}

/* The JOINING case, which is the one the tampered-frame test below
 * does not reach - it tampers with a follower that has already
 * synchronised, where this one never lets it synchronise at all.
 *
 * It is the shape of a node whose key is not the network's: every
 * frame it hears fails its message integrity code. What the bench pair
 * shows with two different keys, this shows with tampering, because
 * both arrive at the same place - a reception the RAL refuses. The
 * assertion that matters is not that nothing is delivered but that
 * nothing is ADOPTED: a Core that parsed the header of a frame it
 * could not verify would place the node on a grid an attacker chose.
 */
ZTEST(bcastsec, test_a_node_that_cannot_verify_never_joins)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	/* The same octet the tampered-frame test moves: inside the
	 * encrypted payload, past the Core header. Named from the header
	 * constant rather than typed, so a header that moves takes this
	 * index with it. */
	const uint16_t body = RSTX_CORE_HDR_SIZE_ADDRESSED + 1u;

	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1u;
	c.ntx = 1u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 1u;
	c.ntx = 1u;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));

	/* Tamper from the very first reception, so the follower never has
	 * a verified frame to join on. */
	for (unsigned int i = 0; i < 12u; i++) {
		rstx_sim_node_tamper_next_rx(&node_f1, body);
		advance_tfs(1);
	}

	/*
	 * The timesync node must actually have beaconed, or the two
	 * assertions below would hold for a silent ether and say nothing.
	 * The tampering flips an octet of the encrypted body and leaves
	 * the checksum valid, so these frames ARRIVE and are refused by
	 * the code rather than lost by the radio.
	 */
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx > 0u, "nothing was transmitted to refuse");

	rstx_bcast_stats_get(&f1, &st);
	zassert_equal(st.beacons_rx, 0u,
		      "a frame that failed its code reached the protocol");
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "the node left the scan for a grid it could not verify");
}

/* One TU of the default grid: fine enough to land inside any blind
 * stretch this platform's discovery windows can leave. */
#define PHASE_SWEEP_STEP 488ull

/* rstx_bcast_start anchors TREF the start headroom ahead of the
 * instant it reads, and the bound below is measured from the start CALL
 * rather than from an anchor the test cannot see. At the simulator's
 * default lead of 640 ticks that is two system ticks of lead and the
 * twenty-one of the headroom's other terms, at 488 radio ticks per
 * system tick. */
#define START_ANCHOR_TICKS (23ull * 488ull)

/*
 * The two-window join bound holds under a cipher, asserted over every
 * phase of the timeframe.
 *
 * It is the secured image's own sweep because its beacon is the longer
 * one - the header, the encrypted payload and the tag - and a discovery
 * window that held only its detection interval past its late edge would
 * cut a beacon detected there short. The window holds the largest frame
 * it can deliver instead, so the stretch the step is derived from is
 * the whole of what a repeating window misses, and a follower joins from
 * any phase within two windows. One carrier, which is the scope the
 * bound has. The range the step is held to is that protected stretch
 * too: a configured step inside it is refused at start.
 */
ZTEST(bcastsec, test_scan_joins_from_every_start_phase)
{
	struct rstx_bcast_config ts_cfg;
	struct rstx_bcast_config fl_cfg;
	uint64_t blind;
	uint64_t step;
	uint64_t deadline;

	/* The bare-beacon layout: one action slot per timeframe, so the
	 * TS's last_tx_pta is unambiguously the beacon the follower is
	 * hunting. */
	rstx_bcast_config_default(&ts_cfg, RSTX_BCAST_ROLE_TS);
	ts_cfg.nslots = 1;
	ts_cfg.ntx = 1;
	rstx_bcast_config_default(&fl_cfg, RSTX_BCAST_ROLE_FOLLOWER);
	fl_cfg.nslots = 1;
	fl_cfg.ntx = 1;

	/* The step rstx_bcast_start derives for a zeroed field: the
	 * smallest whole TU exceeding the stretch consecutive discovery
	 * windows of this Core leave uncovered. Protection is turned on
	 * first, since what the window holds counts the tag only once
	 * Core protects the frames it receives, and off again after, so
	 * the start below turns it on with the network's key; the key
	 * here is any key. */
	static const uint8_t any_key[RSTX_RAL_CRYPTO_KEY_LEN] = { 0 };

	zassert_ok(rstx_core_config_set_octets(&f1_core,
					       RSTX_CORE_ATTR_SECURITY_KEY,
					       any_key, sizeof(any_key)),
		   "FL key");
	zassert_ok(rstx_core_config_set(&f1_core,
					RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		   "FL protection on");
	zassert_ok(rstx_core_config_set(&f1_core, RSTX_CORE_ATTR_TU_SIZE,
					488u), "FL tu size");
	blind = rstx_core_scan_blind_ticks(&f1_core, fl_cfg.scan_slot_tu,
					   FRAME_PAYLOAD);
	zassert_ok(rstx_core_config_set(&f1_core,
					RSTX_CORE_ATTR_SECURITY_ENABLED, 0u),
		   "FL protection off");
	step = (blind / 488ull + 1ull) * 488ull;
	zassert_true(step > blind,
		     "derived step %llu does not clear the stretch %llu",
		     (unsigned long long)step, (unsigned long long)blind);
	deadline = 2ull * (TF_TICKS + step) + START_ANCHOR_TICKS;

	/* The range is the protected window's: the largest whole TU inside
	 * that stretch is refused as a configured step. The tag's four
	 * octets are 512 ticks, more than one TU, so this step clears the
	 * stretch a window without the tag leaves, and a start that
	 * measured the stretch before turning protection on would take it.
	 * The refused start leaves protection off and no key installed,
	 * so the starts below begin as this one did. */
	fl_cfg.scan_step_tu = (uint32_t)(blind / 488ull);
	zassert_equal(rstx_bcast_start(&f1, &f1_core, &fl_cfg, NULL, NULL),
		      -EINVAL, "a step of %u TU inside the stretch %llu was "
		      "taken", (unsigned int)fl_cfg.scan_step_tu,
		      (unsigned long long)blind);
	fl_cfg.scan_step_tu = 0u;

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &ts_cfg, NULL, NULL),
		   "TS start");
	rstx_sim_advance(&ether, 2ull * TF_TICKS);

	for (uint64_t off = 0; off < TF_TICKS; off += PHASE_SWEEP_STEP) {
		uint64_t start_at = node_ts.last_tx_pta + TF_TICKS + off;

		rstx_sim_advance_to(&ether, start_at);
		zassert_ok(rstx_bcast_start(&f1, &f1_core, &fl_cfg, NULL,
					    NULL),
			   "FL start at offset %llu",
			   (unsigned long long)off);
		zassert_equal(rstx_bcast_state_get(&f1),
			      RSTX_BCAST_STATE_SCANNING,
			      "FL not scanning at offset %llu",
			      (unsigned long long)off);

		rstx_sim_advance_to(&ether, start_at + deadline);
		zassert_equal(rstx_bcast_state_get(&f1),
			      RSTX_BCAST_STATE_SYNCED,
			      "start offset %llu did not join within two "
			      "discovery windows", (unsigned long long)off);

		/* The stop ends the run at its return, protection off and
		 * the key gone, and the Core is re-initialised straight
		 * after it, so every offset's start begins on a Core in the
		 * same state. */
		rstx_bcast_stop(&f1);
		zassert_ok(rstx_core_init(&f1_core, &f1_ral, &f1_core_port,
					  NULL, NULL),
			   "FL core re-init at offset %llu",
			   (unsigned long long)off);
		/* The identity the re-initialisation cleared: a secured
		 * start needs one. */
		zassert_ok(rstx_core_config_set(&f1_core,
						RSTX_CORE_ATTR_PAN_ID,
						TEST_PAN));
		zassert_ok(rstx_core_config_set(&f1_core,
						RSTX_CORE_ATTR_SHORT_ADDRESS,
						F1_ADDR));
	}

	zassert_equal(rstx_bcast_state_get(&ts), RSTX_BCAST_STATE_RUNNING,
		      "TS left RUNNING during the sweep");
}

/*
 * One timesync node and one follower, freshly built.
 *
 * The sweep below wants a network per offset rather than one network
 * swept: a refused reception advances the follower's miss run, so
 * eighteen offsets in a row would grade the later ones against a node
 * the earlier ones had pushed towards a resync.
 */
static void two_node_network(void)
{
	struct rstx_bcast_config c;

	rstx_bcast_stop(&ts);
	rstx_bcast_stop(&f1);
	rstx_bcast_stop(&f2);
	rstx_sim_config_default(&cfg);
	rstx_sim_ether_init(&ether, &cfg);
	stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port, TS_ADDR);
	stack_up(&node_f1, &f1_ral, &f1_core, &f1_core_port, F1_ADDR);

	/*
	 * A bare beacon per timeframe, so the follower listens exactly
	 * once and one tampering covers that timeframe. The three-node
	 * flood recovers from a lost beacon by design - the second
	 * follower's relay carries it - so it would hide the refusal
	 * this test is about.
	 */
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1u;
	c.ntx = 1u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	rstx_bcast_config_default(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 1u;
	c.ntx = 1u;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
}

/*
 * Tamper one or two octets of the follower's next reception and assert
 * the frame reaches no protocol. `b` is RSTX_SIM_TAMPER_NONE to move a
 * single octet.
 *
 * Three assertions, and they are not redundant. `beacons_rx` counts
 * every delivery, so unchanged means nothing arrived. `rx_missed` only
 * advances on a slot that ended without a reception, so an increase
 * means the frame was REFUSED rather than delivered and quietly
 * ignored - which is the difference between a code that works and a
 * protocol that happens not to care. `last_counter` is the protocol's
 * own view, and it must not move on a frame nobody accepted.
 */
static void expect_tamper_masked_refused(uint16_t a, uint8_t mask_a,
					 uint16_t b, uint8_t mask_b,
					 const char *what);

static void expect_tamper_refused(uint16_t a, uint16_t b, const char *what)
{
	expect_tamper_masked_refused(a, 0x01u, b, 0x01u, what);
}

static void expect_tamper_masked_refused(uint16_t a, uint8_t mask_a,
					 uint16_t b, uint8_t mask_b,
					 const char *what)
{
	struct rstx_bcast_stats before, after;
	unsigned int spins = 0;

	two_node_network();
	advance_tfs(6);
	rstx_bcast_stats_get(&f1, &before);
	zassert_true(before.beacons_rx > 0u,
		     "%s: the follower never joined, so there was nothing "
		     "to tamper with", what);

	/*
	 * The checksum stays valid, which is what makes this the MIC's
	 * case rather than the radio's. Advance until the tampering has
	 * been spent on a reception: a refused frame costs that
	 * timeframe's beacon, so the follower's next listen is a
	 * timeframe away.
	 */
	rstx_sim_node_tamper_next_rx_masked(&node_f1, a, mask_a, b, mask_b);
	while (node_f1.tamper_next_rx && spins < 12u) {
		advance_tfs(1);
		spins++;
	}
	zassert_false(node_f1.tamper_next_rx,
		      "%s: no reception took the tampering", what);

	rstx_bcast_stats_get(&f1, &after);
	zassert_equal(after.beacons_rx, before.beacons_rx,
		      "%s: the tampered frame reached the protocol", what);
	zassert_true(after.rx_missed > before.rx_missed,
		     "%s: the frame was refused without the follower "
		     "counting the miss, so the resync path cannot see it",
		     what);
	zassert_equal(after.last_counter, before.last_counter,
		      "%s: the tampered frame moved the follower's counter",
		      what);
	/*
	 * And refused BELOW the protocol rather than declined by it. The
	 * protocol declines receptions of its own, and one it declined
	 * would leave the beacon uncounted and the miss run intact
	 * exactly as a refused frame does, so the three assertions above
	 * do not separate a frame Core refused from one the protocol
	 * threw away. `stale_syncs` is what separates them: a frame the
	 * tag or Core's parse refused never reaches the protocol at all.
	 */
	zassert_equal(after.stale_syncs, before.stale_syncs,
		      "%s: the tampered frame reached the protocol and was "
		      "declined there, rather than being refused by "
		      "Core before it", what);
}

/* A frame a bit of which moved in flight reaches no protocol: an octet of
 * the encrypted payload is authenticated as well as encrypted. The
 * follower's reception fails and its counter does not advance, which is
 * the protocol-level shape of the MIC refusing. */
ZTEST(bcastsec, test_a_tampered_frame_is_not_delivered)
{
	/* An octet of the encrypted payload: past the Core header. */
	expect_tamper_refused(RSTX_CORE_HDR_SIZE_ADDRESSED + 1u,
			      RSTX_SIM_TAMPER_NONE,
			      "an octet of the encrypted body");
}

/*
 * Every octet of a protected frame's Core header is bound to the frame,
 * so altering any one of the fifteen costs the frame: the header is the
 * authenticated region, which the integrity code covers, and its source,
 * counter, TUC and `Aux Sec` enter the nonce besides.
 *
 * The sweep is the point and a chosen offset is not. Two of the fifteen
 * octets - the Core header's frame control field - are constants of a
 * well-formed frame and enter no nonce, so a test aimed at the fields
 * that carry information grades every octet that varies and none of the
 * ones that do not, while an octet nothing binds is covered by nothing
 * at all.
 */
ZTEST(bcastsec, test_every_clear_octet_is_bound_to_the_frame)
{
	/* The Core header, which is what the protected partition
	 * declares authenticated and not encrypted. */
	const uint16_t clear = RSTX_CORE_HDR_SIZE_ADDRESSED;

	for (uint16_t off = 0; off < clear; off++) {
		expect_tamper_refused(off, RSTX_SIM_TAMPER_NONE,
				      "an authenticated header octet");
	}
}

/*
 * The frame control field is bound to the frame by the integrity code,
 * which covers the header it is part of, and not only by the parser.
 *
 * Most alterations of those two octets are refused by the parser's own
 * format checks, because they make a frame this Core does not implement
 * - a frame type it does not carry, a version it does not know, a
 * reserved bit something else gave a meaning. The ones that matter are
 * the alterations that PARSE. Setting the destination addressing mode
 * is one: the frame stays well formed, the header grows by four octets,
 * and the payload boundary moves with it, so a receiver that took the
 * frame would hand its protocol four octets of header and read the
 * counter out of the wrong place. Clearing the TUC Present bit is
 * another: the receiver then parses a header three octets shorter than
 * the one on air.
 *
 * Neither reaches the nonce, which the field does not enter; what
 * refuses them is the integrity code over the authenticated header.
 */
ZTEST(bcastsec, test_a_frame_control_field_that_still_parses_is_refused)
{
	/* Destination addressing mode SHORT: frame control bit 11. */
	expect_tamper_masked_refused(1u, 0x08u, RSTX_SIM_TAMPER_NONE, 0x01u,
				     "a destination addressing mode the "
				     "parser accepts");
	/* Source addressing mode CLEARED: frame control bit 13, which the
	 * addressed header carries set, so flipping it leaves a legal
	 * value and a thirteen-octet parse where fifteen octets of header
	 * are on air. */
	expect_tamper_masked_refused(1u, 0x20u, RSTX_SIM_TAMPER_NONE, 0x01u,
				     "a source addressing mode the parser "
				     "accepts");
	/* TUC Present cleared: a legal frame the parser reads as a
	 * twelve-octet header, since the timeframe counter's presence
	 * bit is still set, so its payload boundary is three octets out. */
	expect_tamper_masked_refused(0u, 0x20u, RSTX_SIM_TAMPER_NONE, 0x01u,
				     "a cleared TUC Present bit");
}

/*
 * A start refuses a node that announces a source it does not
 * have.
 *
 * Core takes a source mode whose attribute holds the unassigned value
 * and airs that value, so the start is where the node is told. Read
 * after the event sink is taken and unwound through `bcast_detach`, so
 * the instance is left where it began.
 */
ZTEST(bcastsec, test_a_secured_start_refuses_an_unassigned_address)
{
	struct rstx_bcast_config c;

	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					RSTX_CORE_SHORT_ADDRESS_NONE),
		   "unassign the address");
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL), -EINVAL,
		      "a secured flood started with no address to announce");

	/* The instance is where it began: the Core event sink was given
	 * back, so a Core command answers into nothing of this protocol's
	 * and the same start succeeds once the address is assigned. */
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					TS_ADDR), "assign the address");
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the same flood with an address was refused");
}

/* The restart the stop documents: give the instance back, re-initialise
 * the Core on the same RAL - which is what makes TREF settable again -
 * and restore the identity the re-initialisation clears, which a
 * secured start needs. The SAME identity, so what two runs' frames
 * differ by is the seed and the counter rather than the source
 * octets. */
static void ts_reinit(void)
{
	rstx_bcast_stop(&ts);
	zassert_ok(rstx_core_init(&ts_core, &ts_ral, &ts_core_port, NULL,
				  NULL));
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_PAN_ID,
					TEST_PAN));
	zassert_ok(rstx_core_config_set(&ts_core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					TS_ADDR));
}

/* A node whose cipher cannot be given the key does not start.
 * Fail-closed at the layer that owns the slot loop: the protocol refuses
 * rather than running its flood with no key, and Core's protection is
 * never turned on.
 *
 * The refusal is asserted by its CAUSE and not only by its existence:
 * the start returns what Core's key write answers under the fault,
 * taken from the command itself rather than written here as a
 * constant, and the same start on the same Core succeeds once the
 * cipher works, which a refusal for any other reason would not.
 */
ZTEST(bcastsec, test_start_is_refused_when_the_cipher_cannot_start)
{
	static const uint8_t any_key[RSTX_RAL_CRYPTO_KEY_LEN] = { 0 };
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	int install;

	rstx_sim_node_set_crypto_faults(&node_ts,
					RSTX_SIM_CRYPTO_FAIL_SELF_TEST);
	install = rstx_core_config_set_octets(&ts_core,
					      RSTX_CORE_ATTR_SECURITY_KEY,
					      any_key, sizeof(any_key));
	zassert_true(install != 0,
		     "the fault did not make the key write fail, so the "
		     "assertion below compares two successes");

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL), install,
		      "a node whose cipher failed its self-test either "
		      "started, or was refused for a reason other than the "
		      "key write it observed");
	zassert_equal(rstx_core_config_set(&ts_core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		      -EPERM, "protection could be turned on without a key");

	/* Nothing reached the air, and the Core it was given is left
	 * schedulable rather than half-configured. */
	advance_tfs(2);
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.beacons_tx, 0u, "a refused start transmitted");

	rstx_sim_node_set_crypto_faults(&node_ts, 0);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the same Core could not be started once the cipher worked");
}

/* And the other fail-closed rule, on the node whose Core draws the
 * seed. A timesync node whose random source cannot serve does not fall
 * back to a static seed: Core rejects the beacon that needs the draw,
 * so every opening the start makes has nothing that reaches the radio,
 * and at the bound on such openings the start reports the stall and
 * returns its refusal rather than opening again. Nothing the node
 * sends reaches the air afterwards either. */
ZTEST(bcastsec, test_a_node_with_no_seed_to_draw_puts_nothing_on_air)
{
	struct rstx_bcast_config c;

	rstx_sim_node_set_crypto_faults(&node_ts, RSTX_SIM_CRYPTO_FAIL_RANDOM);
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 1u;
	c.ntx = 1u;
	zassert_equal(rstx_bcast_start(&ts, &ts_core, &c, probe_cb, NULL),
		      -EIO, "a timesync node with no seed to draw started");
	zassert_equal((int)probe_state, (int)RSTX_BCAST_STATE_STALLED,
		      "the node reported %u, not the stall",
		      (unsigned int)probe_state);
	advance_capturing(4u);
	zassert_equal(air.count, 0u, "a node with no seed to draw aired %u "
		      "frames", air.count);

	/* A follower's Core draws none - each relay passes the seed of the
	 * frame it relays - and is unaffected, which is what makes the seed
	 * travel rather than be held. */
	rstx_sim_node_set_crypto_faults(&node_f1, RSTX_SIM_CRYPTO_FAIL_RANDOM);
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL),
		   "a follower was refused for want of a seed it never draws");
}

/* The Core's partition while protection is on is the Core header
 * authenticated and not encrypted, the whole payload encrypted - the
 * header in `BUFFER_REGION_AUTHENTICATED` with
 * `BUFFER_REGION_UNSECURED` empty - and the length it is declared
 * against is the ACTION's. What a transmitting node has standing is the
 * beacon it built, which only the transmission's own declaration puts
 * there; what a listening node has standing is a protected reception's,
 * the header the protocol's `frame_control` describes and the
 * CorePacket's `max_data_len` behind it. That CorePacket's buffer is
 * `L + max_data_len + F` behind `bufferSpaceMargin`, which in an image
 * with a cipher counts 16 octets for the tag, the largest `micSize`, so
 * the encrypted region ends that share and the largest header `L` short
 * of what the buffer affords behind the PSDU's start, `F` being 0 on
 * this PHY.
 *
 * The partition is asserted through the RAL's own commands rather than
 * through the instance's fields: an unconfigured buffer refuses every
 * range and a configured one refuses a range past a region's end, so an
 * accepted and a refused Mark_Touched bracket every boundary. Each node
 * has its action standing, which owns the buffer, so the accepted half
 * is the empty range at the region's end - it holds no octet and is
 * nobody's - and the refused half a range one octet past it, which is
 * refused for its range ahead of any ownership question.
 */
ZTEST(bcastsec, test_a_secured_packet_declares_the_split_partition)
{
	struct rstx_bcast_config c;
	uint16_t clear = RSTX_CORE_HDR_SIZE_ADDRESSED;
	uint16_t capacity;
	uint16_t frame;
	uint16_t enc;

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));

	zassert_not_null(ts.packet);
	zassert_not_null(ts.packet->pb);
	/* The beacon is standing, and the partition standing with it was
	 * declared against the frame Core built: the buffer's length,
	 * which the seal at the transmit intake left as it was - the tag
	 * goes on air after the PSDU and is not counted in it.
	 * The bracket below is what says so. */
	frame = ts.packet->pb->psdu_length;

	/* The header's region is the header, and not one octet more. */
	zassert_ok(rstx_ral_buffer_mark_touched(&ts_ral, ts.packet->pb,
						RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
						clear, clear),
		   "the header's region is not declared");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &ts_ral, ts.packet->pb,
			     RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0,
			     (uint16_t)(clear + 1)) < 0,
		     "the header's region is not the header");

	/* The unsecured region is empty, so one octet overruns it, and
	 * `BUFFER_REGION_ENCRYPTED` carries what is left of the BEACON:
	 * the node has a transmission standing, and the partition
	 * standing with it is that frame's. */
	zassert_true(rstx_ral_buffer_mark_touched(
			     &ts_ral, ts.packet->pb,
			     RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 1) < 0,
		     "the header is in both clear regions");
	enc = (uint16_t)(frame - clear);
	zassert_ok(rstx_ral_buffer_mark_touched(&ts_ral, ts.packet->pb,
				RSTX_RAL_BUFFER_REGION_ENCRYPTED, enc, enc),
		   "the encrypted region stops short of the frame");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &ts_ral, ts.packet->pb,
			     RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			     (uint16_t)(enc + 1)) < 0,
		     "the encrypted region runs past the frame");

	/* A follower's first action is a reception, so its partition is
	 * the one a protected reception is declared at: the header, and the
	 * CorePacket's `max_data_len` behind it. */
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	zassert_not_null(f1.packet);
	zassert_not_null(f1.packet->pb);
	capacity = (uint16_t)(f1.packet->pb->buffer_size -
			      (uint16_t)(f1.packet->pb->psdu -
					 f1.packet->pb->buffer_data));
	enc = (uint16_t)(capacity - 16u - RSTX_CORE_HDR_SIZE_MAX);
	zassert_ok(rstx_ral_buffer_mark_touched(&f1_ral, f1.packet->pb,
				RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
				clear, clear),
		   "the reception's header region is not declared");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &f1_ral, f1.packet->pb,
			     RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0,
			     (uint16_t)(clear + 1)) < 0,
		     "the reception's header region is not the header");
	zassert_ok(rstx_ral_buffer_mark_touched(&f1_ral, f1.packet->pb,
				RSTX_RAL_BUFFER_REGION_ENCRYPTED, enc, enc),
		   "the encrypted region stops short of max_data_len");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &f1_ral, f1.packet->pb,
			     RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			     (uint16_t)(enc + 1)) < 0,
		     "the encrypted region runs past max_data_len");
}

/*
 * What one capture window said about the counters on air, folded across
 * windows.
 *
 * The buffer holds thirty-two frames and the run below is longer than
 * that, so the grading is done window by window and only this carries
 * over: the counter the ORIGINATOR's most recent frame carried, which
 * is the value every follower frame after it must repeat, and the last
 * counter each node put on air, which is what "never backwards" is
 * measured against.
 */
struct relay_grade {
	uint64_t ts_counter;
	bool ts_seen;
	uint64_t last_tx[3];
	bool tx_seen[3];
	unsigned int relays[3];
};

/*
 * Grade the capture and empty it. Ordering carries the "at that
 * instant" of the rule: the originator's frame holds slot 0 of its
 * timeframe and every relay of that timeframe holds a later slot, so
 * the last node-0 record before a follower's record is the frame the
 * follower is relaying.
 */
static void grade_relayed_counters(struct relay_grade *g)
{
	for (unsigned int i = 0; i < air.count; i++) {
		unsigned int n = air.node[i];
		uint64_t c = air_counter(i);

		if (n == 0u) {
			g->ts_counter = c;
			g->ts_seen = true;
			continue;
		}
		zassert_true(g->ts_seen,
			     "a follower transmitted before the originator "
			     "had put anything on air");
		zassert_equal(c, g->ts_counter,
			      "follower %u put counter %llu on air while the "
			      "originator held %llu, so the network's nonce "
			      "space is not bounded by the originator's stop",
			      n, (unsigned long long)c,
			      (unsigned long long)g->ts_counter);
		if (g->tx_seen[n]) {
			zassert_true(c >= g->last_tx[n],
				     "follower %u transmitted counter %llu "
				     "after counter %llu, so it re-used a nonce "
				     "this seed had already spent",
				     n, (unsigned long long)c,
				     (unsigned long long)g->last_tx[n]);
		}
		g->last_tx[n] = c;
		g->tx_seen[n] = true;
		g->relays[n]++;
	}
	memset(&air, 0, sizeof(air));
}

/*
 * A follower puts no timeframe counter on air that the originator did
 * not hold at that instant, which is what makes arming the
 * nonce-exhaustion guard at the originator alone bound the whole
 * network's nonce space.
 *
 * The guard lives in `role == TS` and nothing else in this tree says
 * why that is enough. Two facts make it enough and this is the test of
 * both: a follower transmits only in a timeframe it RECEIVED in, and
 * the reception that lets it transmit has already re-adopted the
 * network's timeframe number before the relay is committed. So every
 * counter a follower radiates is a counter the originator radiated
 * first, and a counter of its own never reaches the air.
 *
 * The interesting case is the one where the two numbers differ, and
 * they do not differ on their own: every node advances its counter once
 * per timeframe, so a node that is merely deaf keeps step with the
 * network it cannot hear. This test therefore separates them by hand -
 * see the reach argued at the injection below - and then runs the node
 * through loss, a return to scanning and a rejoin. Without the
 * adoption, the value that follows the rejoin onto the air is the
 * free-running one; with it, it is the originator's.
 *
 * The rejoin is a protected one, so it needs the follower's Core
 * released from the TFC it held. Holding it, the Core would take its
 * own free-running TFC into the nonce of every reception and refuse
 * every frame of the network; the follower returning to scanning sets
 * its TREF again at the reference it holds, which releases the TFC, and
 * the scan synchronizes from a frame of the network's numbering.
 *
 * Everything asserted is on the air: the counter octets of the Core
 * header of every frame captured from a transmitting node's buffer.
 */
ZTEST(bcastsec, test_a_followers_relayed_counter_is_always_the_originators)
{
	/* Far enough from anything the network reaches in this run that a
	 * single free-running frame on air is unmistakable, and far
	 * enough from UINT32_MAX that no node stops on it. */
	const uint32_t free_run = 0x40000000u;
	struct rstx_bcast_config c;
	struct relay_grade g = { 0 };
	unsigned int relays_before;
	unsigned int spins;

	/* A short miss run, so the deaf follower reaches SCANNING inside
	 * a test-sized number of timeframes rather than ten. */
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.resync_threshold = 4u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.resync_threshold = 4u;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL));

	/* A working flood first: both followers on the grid and relaying,
	 * or the loss below removes nothing. */
	advance_capturing(6);
	grade_relayed_counters(&g);
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower under test never joined");
	zassert_true(g.relays[2] > 0u,
		     "the follower under test relayed nothing before the "
		     "loss, so there is no relay for the loss to interrupt");

	/*
	 * Deafen it and set its counter running ahead of the network's.
	 *
	 * This writes `f2_core.tf_counter`, which is a reach into the
	 * instance rather than a call on it, and that is allowed on two
	 * conditions that both hold. The state forged is one the
	 * implementation documents - the field is the number of the
	 * most recently scheduled timeframe, and 0x40000000 is a number
	 * a timeframe takes. And nothing else reaches it: a node's
	 * counter advances exactly once per timeframe on its own grid,
	 * so a deafened node tracks the network it cannot hear, and the
	 * only road to a divergence is a clock error large enough to
	 * gain or lose whole
	 * timeframes - hundreds of thousands of timeframes at any skew
	 * this port admits. The write is what a long absence would leave;
	 * what is asserted afterwards is the air.
	 *
	 * It is written while the node is still SYNCED and deaf, because
	 * that is the first of the two facts under test: a follower in
	 * flood mode with no reception must transmit nothing at all. A
	 * value injected after it has given up would only test the
	 * second.
	 */
	rstx_sim_node_set_drop_rx(&node_f2, true);
	f2_core.tf_counter = free_run;

	for (spins = 0; spins < 16u; spins++) {
		advance_capturing(2);
		grade_relayed_counters(&g);
		if (rstx_bcast_state_get(&f2) == RSTX_BCAST_STATE_SCANNING) {
			break;
		}
	}
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SCANNING,
		      "the deafened follower never gave up the grid, so its "
		      "counter never free-ran on a node off the sequence");
	zassert_true(g.ts_seen && g.ts_counter < free_run,
		     "the originator's counter reached the injected one, so "
		     "the two were never apart and the rejoin below proves "
		     "nothing");

	/* Let it hear the network again and rejoin. */
	relays_before = g.relays[2];
	rstx_sim_node_set_drop_rx(&node_f2, false);
	for (spins = 0; spins < 16u; spins++) {
		advance_capturing(2);
		grade_relayed_counters(&g);
		if (g.relays[2] > relays_before) {
			break;
		}
	}

	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower never rejoined");
	zassert_true(g.relays[2] > relays_before,
		     "the rejoined follower put nothing on air, so nothing "
		     "was graded against the originator's counter");
	/* The other follower never lost the grid and must have gone on
	 * relaying throughout, or the run graded one node's frames and
	 * called it a network. */
	zassert_true(g.relays[1] > 0u,
		     "the follower that stayed on the grid relayed nothing");
}

/* The last per-timeframe record a node delivered, and how many it has. */
struct frame_log {
	struct rstx_bcast_frame last;
	unsigned int count;
};

static void frame_log_cb(struct rstx_bcast *bcast,
			 const struct rstx_bcast_frame *frame, void *user_data)
{
	struct frame_log *log = user_data;

	ARG_UNUSED(bcast);
	log->last = *frame;
	log->count++;
}

static uint32_t first_action_count(const struct rstx_bcast_stats *st,
				   bool originator)
{
	return originator ? st->beacons_tx : st->beacons_rx;
}

/*
 * One timeframe in which `victim` transmits its relay CorePacket twice,
 * heard by a listener that hears the SECOND transmission and nothing
 * else.
 *
 * The listener is deafened for the timeframe's first two actions, so
 * the frame it synchronizes from - and the payload it is handed - is the
 * relay this rule is about. The originator writes a different payload in
 * every timeframe (seq_payload), so what the listener is handed says
 * whether that relay carried THIS timeframe's. A relay CorePacket still
 * holding a PREVIOUS timeframe's payload is sealed afresh under its own
 * slot's nonce, so it authenticates and decrypts to the previous
 * number - which is what this reads, and what the write before every
 * relay prevents.
 */
static void own_payload_check(struct rstx_bcast *victim, bool originator,
			      struct frame_log *victim_log,
			      struct rstx_sim_node *listener_node,
			      struct frame_log *listener_log,
			      struct delivery *listener_del)
{
	struct rstx_bcast_stats st;
	unsigned int victim_frames = victim_log->count;
	unsigned int listener_frames = listener_log->count;
	unsigned int handed;
	uint32_t first_done;
	uint32_t relays;
	uint32_t expected;
	unsigned int spins;

	/* A boundary both nodes have passed: the timeframe before has
	 * closed on each, and the next one's first action is most of a
	 * timeframe away. */
	for (spins = 0u; spins < 4000u; spins++) {
		if (victim_log->count > victim_frames &&
		    listener_log->count > listener_frames) {
			break;
		}
		rstx_sim_advance(&ether, 500);
	}
	zassert_true(victim_log->count > victim_frames &&
		     listener_log->count > listener_frames,
		     "no timeframe boundary was passed on both nodes");
	rstx_sim_node_set_drop_rx(listener_node, true);

	/* The victim's first action concludes: the beacon on the
	 * originator, the reception that supplies the payload on a
	 * relay. */
	rstx_bcast_stats_get(victim, &st);
	first_done = first_action_count(&st, originator);
	relays = st.relays_tx;
	for (spins = 0u; spins < 4000u; spins++) {
		rstx_sim_advance(&ether, 500);
		rstx_bcast_stats_get(victim, &st);
		if (first_action_count(&st, originator) != first_done) {
			break;
		}
	}
	zassert_not_equal(first_action_count(&st, originator), first_done,
			  "the victim's first action never concluded");
	zassert_equal(st.relays_tx, relays,
		      "the victim relayed before its first action concluded");
	/* The payload the originator wrote at this timeframe's opening:
	 * the next opening is a whole timeframe away. */
	expected = payload_seq;
	handed = listener_del->count;

	/* Its first relay goes on air, still unheard. */
	for (spins = 0u; spins < 4000u; spins++) {
		rstx_sim_advance(&ether, 500);
		rstx_bcast_stats_get(victim, &st);
		if (st.relays_tx != relays) {
			break;
		}
	}
	zassert_equal(st.relays_tx, relays + 1u,
		      "the victim's first relay never went on air");
	rstx_sim_node_set_drop_rx(listener_node, false);

	/* The listener's record for this timeframe arrives as its next
	 * timeframe opens. */
	listener_frames = listener_log->count;
	for (spins = 0u; spins < 4000u; spins++) {
		if (listener_log->count > listener_frames) {
			break;
		}
		rstx_sim_advance(&ether, 500);
	}
	zassert_true(listener_log->count > listener_frames,
		     "the listener's timeframe never closed");
	zassert_equal(listener_log->last.outcome[2], RSTX_BCAST_SLOT_RX_SYNC,
		      "the listener did not synchronize from the second "
		      "transmission in slot 2 (outcomes %u %u %u)",
		      listener_log->last.outcome[0],
		      listener_log->last.outcome[1],
		      listener_log->last.outcome[2]);
	zassert_equal(listener_del->count, handed + 1u,
		      "the listener was handed %u payloads in a timeframe it "
		      "heard one frame of", listener_del->count - handed);
	zassert_equal(listener_del->last, expected,
		      "the second relay carried payload %u where its own "
		      "timeframe's is %u: the relay CorePacket went on air "
		      "holding a payload this timeframe did not put there",
		      listener_del->last, expected);
}

/*
 * A node's second relay of a timeframe carries THAT timeframe's
 * payload, because the protocol writes its own copy into the relay
 * CorePacket before every relay.
 *
 * The CorePacket a relay is committed from is not the one the payload
 * arrived in, so without that write it would go on air holding whatever
 * it last held, which is the previous timeframe's payload. Both roles
 * are driven: the originator, whose payload is its own beacon, and a
 * follower, whose payload is the reception that supplied it.
 *
 * The originator arm is Robust Flooding at a budget of three - the
 * beacon and then two relays from one CorePacket in consecutive
 * actions. The listener is Glossy at a budget of one: it relays in slot
 * 1 where it heard the beacon and listens in slot 2, so in a timeframe
 * it is deaf for until slot 1 has closed it hears the second relay and
 * nothing else.
 */
ZTEST(bcastsec, test_a_relay_carries_its_own_timeframes_payload)
{
	struct rstx_bcast_config c;
	struct frame_log ts_log = { 0 };
	struct frame_log f1_log = { 0 };
	struct frame_log f2_log = { 0 };

	/* The originator arm. */
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 3u;
	c.mode = RSTX_BCAST_ROF;
	c.payload_cb = seq_payload;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	rstx_bcast_frame_cb_set(&ts, frame_log_cb, &ts_log);
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 3u;
	c.ntx = 1u;
	c.mode = RSTX_BCAST_GLOSSY;
	c.data_cb = log_data;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	rstx_bcast_frame_cb_set(&f1, frame_log_cb, &f1_log);
	advance_tfs(8);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED, "the listener never joined");
	own_payload_check(&ts, true, &ts_log, &node_f1, &f1_log, &f1_del);

	/* The follower arm, on a second listener: the originator beacons
	 * and only listens after it, the follower under test relays under
	 * Robust Flooding at a budget of two. */
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 3u;
	c.ntx = 1u;
	c.mode = RSTX_BCAST_GLOSSY;
	c.data_cb = log_data;
	zassert_ok(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL));
	rstx_bcast_frame_cb_set(&f2, frame_log_cb, &f2_log);
	advance_tfs(8);
	zassert_equal((int)rstx_bcast_state_get(&f2),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the second listener never joined");
	own_payload_check(&f1, false, &f1_log, &node_f2, &f2_log, &f2_del);
}

/* What a Core reports to the test's own sink: the last Config_Get. */
struct conf_probe {
	bool got;
	enum rstx_core_status status;
	rstx_core_conf_value_t value;
};

static void conf_probe_sink(struct rstx_core *core,
			    const struct rstx_core_event *event, void *user_data)
{
	struct conf_probe *probe = user_data;

	ARG_UNUSED(core);
	if (event->id == RSTX_CORE_EVT_CONFIG_GET_END) {
		probe->got = true;
		probe->status = event->config_get_end.command_status;
		probe->value = event->config_get_end.value;
	}
}

/* `coreSecurityEnabled` as the Core reports it to the test's sink. */
static rstx_core_conf_value_t protection_of(struct rstx_core *core,
					    struct conf_probe *probe)
{
	probe->got = false;
	zassert_ok(rstx_core_config_get(core, RSTX_CORE_ATTR_SECURITY_ENABLED));
	zassert_true(probe->got, "the Get did not reach the test's sink");
	return probe->value;
}

/* `coreSecurityEnabled` read while an instance holds the Core's sink:
 * the Get is answered to the test's sink for its duration, and the
 * instance's is put back, so the run sees nothing of it. */
static rstx_core_conf_value_t protection_under(struct rstx_core *core,
					       struct conf_probe *probe)
{
	rstx_core_event_cb_t saved_cb = core->event_cb;
	void *saved_user = core->user_data;
	rstx_core_conf_value_t value;

	core->event_cb = conf_probe_sink;
	core->user_data = probe;
	value = protection_of(core, probe);
	core->event_cb = saved_cb;
	core->user_data = saved_user;
	return value;
}

/*
 * A run gives Core's protection back as it found it - off, and with no
 * key, so `TRUE` is refused until a key is written again - where a
 * start is refused after it turned protection on, and where a stop ends
 * the run; a start that finds protection on is refused before it writes
 * anything, and leaves it on. The refused start is a follower's whose
 * scan step lies inside the stretch its windows leave uncovered, a
 * refusal found after the security writes and before anything is
 * scheduled; the same Core then takes the corrected start.
 *
 * The stop is read on a timesync node whose reserved interval ran out a
 * timeframe before it, which holds no action to cancel. At the stop's
 * return protection is off, the RAL holds no octet of the key, and the
 * same Core takes the next start.
 */
ZTEST(bcastsec, test_a_run_gives_protection_back_as_it_found_it)
{
	static const uint8_t other_key[RSTX_RAL_CRYPTO_KEY_LEN] = {
		0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
		0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
	};
	struct conf_probe probe = { 0 };
	struct rstx_bcast_config c;

	f1_core.event_cb = conf_probe_sink;
	f1_core.user_data = &probe;
	zassert_equal(protection_of(&f1_core, &probe), 0u,
		      "a fresh Core reads protection on");

	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.scan_step_tu = 1u;
	zassert_equal(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL), -EINVAL,
		      "the start was not refused for its scan step");
	zassert_equal(f1_core.event_cb, conf_probe_sink,
		      "the refused start kept the Core event sink");
	zassert_equal(protection_of(&f1_core, &probe), 0u,
		      "a refused start left protection on");
	zassert_false(rstx_sim_node_key_held(&node_f1),
		      "a refused start left a copy of the key");
	zassert_equal(rstx_core_config_set(&f1_core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		      -EPERM, "a refused start left a key installed");

	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL),
		   "the same Core could not take the corrected start");
	zassert_equal(protection_under(&f1_core, &probe), 1u,
		      "the corrected start did not turn protection on");

	/* A start that finds protection on: another holder's key and TRUE
	 * on a Core of its own. */
	f2_core.event_cb = conf_probe_sink;
	f2_core.user_data = &probe;
	zassert_ok(rstx_core_config_set_octets(&f2_core,
					       RSTX_CORE_ATTR_SECURITY_KEY,
					       other_key, sizeof(other_key)));
	zassert_ok(rstx_core_config_set(&f2_core,
					RSTX_CORE_ATTR_SECURITY_ENABLED, 1u));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_equal(rstx_bcast_start(&f2, &f2_core, &c, NULL, NULL),
		      -EALREADY, "a start took over protection it did not "
		      "turn on");
	zassert_equal(protection_of(&f2_core, &probe), 1u,
		      "a start refused for protection already on turned it "
		      "off");

	/* A timesync node whose reserved interval has run out, stopped a
	 * timeframe after it did: the stop returns with protection off and
	 * the key gone. */
	ts_core.event_cb = conf_probe_sink;
	ts_core.user_data = &probe;
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.duration_tu = 3u * c.timeframe_tu;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	advance_tfs(6);
	zassert_equal((int)rstx_bcast_state_get(&ts), (int)RSTX_BCAST_STATE_DONE,
		      "the timesync node did not run out its interval");
	zassert_true(rstx_sim_node_key_held(&node_ts),
		     "the run held no key to give back");
	rstx_bcast_stop(&ts);
	zassert_equal((int)rstx_bcast_state_get(&ts),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a stop with nothing scheduled did not end the run");
	zassert_equal(protection_of(&ts_core, &probe), 0u,
		      "a stop with nothing scheduled left protection on");
	zassert_false(rstx_sim_node_key_held(&node_ts),
		      "a stop left a copy of the key");
	zassert_equal(rstx_core_config_set(&ts_core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		      -EPERM, "a stop left a key installed");
	advance_tfs(1);
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the Core a stop ended a run on refused the next start");
	zassert_equal(protection_under(&ts_core, &probe), 1u,
		      "the restarted run did not turn protection on");
}

/* Advance until `node` is transmitting a frame it has put on air, or
 * `max_steps` fine steps have passed: the instant a stop finds a
 * transmission under way. */
static bool advance_into_a_transmission(struct rstx_sim_node *node,
					unsigned int max_steps)
{
	const uint8_t *psdu;
	uint32_t seq = 0u;
	uint32_t seq0 = 0u;

	(void)rstx_sim_node_last_air(node, &psdu, &seq0);
	for (unsigned int i = 0; i < max_steps; i++) {
		rstx_sim_advance(&ether, 64);
		(void)rstx_sim_node_last_air(node, &psdu, &seq);
		if (seq != seq0 && node->op == RSTX_SIM_OP_TX) {
			return true;
		}
	}
	return false;
}

/*
 * A stop ends the run before it returns, and protection and the key with
 * it.
 *
 * A timesync node is stopped from the application while its beacon is
 * on air. At the return the instance is IDLE, the transmitter's
 * operation has ended - the cancel cut the frame - protection is off and
 * the RAL holds no octet of the key, so `TRUE` is refused for want of
 * one: the cancel closed the action the run held, and what stands of the
 * run after it - the remainder of the cancelled slot and the skip that
 * closes its last timeframe - is not an action slot, so Core takes
 * the write. Nothing of the run goes on air after the stop, and the same
 * Core takes the next start straight away, without rstx_core_init(),
 * which a timeframe the stop left partly allocated would refuse.
 *
 * A scanning follower stopped from the application is IDLE at the
 * return with its discovery window ended, and its key gone the same
 * way.
 */
ZTEST(bcastsec, test_a_stop_ends_the_run_at_its_return)
{
	struct conf_probe probe = { 0 };
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	const uint8_t *psdu;
	uint32_t seq_at_stop = 0u;
	uint32_t seq = 0u;

	ts_core.event_cb = conf_probe_sink;
	ts_core.user_data = &probe;
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	advance_tfs(2);
	zassert_true(advance_into_a_transmission(&node_ts, 20000u),
		     "the timesync node aired no beacon");
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq_at_stop);

	rstx_bcast_stop(&ts);
	zassert_equal((int)rstx_bcast_state_get(&ts),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "the stop returned with the run still going");
	zassert_equal(node_ts.op, RSTX_SIM_OP_NONE,
		      "the stop left the transmission on air");
	zassert_equal(ts_core.event_cb, conf_probe_sink,
		      "the stop kept the Core event sink");
	zassert_equal(protection_of(&ts_core, &probe), 0u,
		      "the stop returned with protection on");
	zassert_false(rstx_sim_node_key_held(&node_ts),
		      "the stop returned with a copy of the key");
	zassert_equal(rstx_core_config_set(&ts_core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		      -EPERM, "the stop left a key installed");

	advance_tfs(3);
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq);
	zassert_equal(seq, seq_at_stop, "the stopped run aired %u frame(s)",
		      seq - seq_at_stop);

	/* Stopped again at a beacon and started again at once, with the
	 * run's last timeframe still standing. */
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the Core a stop ended a run on refused the next start");
	advance_tfs(2);
	zassert_true(advance_into_a_transmission(&node_ts, 20000u),
		     "the restarted timesync node aired no beacon");
	rstx_bcast_stop(&ts);
	zassert_false(rstx_sim_node_key_held(&node_ts),
		      "the second stop returned with a copy of the key");
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "a start straight after the stop was refused");
	zassert_equal(protection_under(&ts_core, &probe), 1u,
		      "the restarted run did not turn protection on");
	advance_tfs(3);
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.beacons_tx >= 1u,
		     "the run started straight after the stop aired no beacon");

	/* A scanning follower, stopped while its window stands. */
	f1_core.event_cb = conf_probe_sink;
	f1_core.user_data = &probe;
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	rstx_sim_advance(&ether, TF_TICKS / 2u);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SCANNING, "the follower is not "
		      "scanning");
	rstx_bcast_stop(&f1);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "the stop returned with the follower still scanning");
	zassert_equal(node_f1.op, RSTX_SIM_OP_NONE,
		      "the stop left the discovery window open");
	zassert_equal(protection_of(&f1_core, &probe), 0u,
		      "the follower's stop returned with protection on");
	zassert_false(rstx_sim_node_key_held(&node_f1),
		      "the follower's stop returned with a copy of the key");
}

/*
 * A stop from the application ends the run with protection off and the
 * key gone at every phase of a timeframe. A running timesync node and a
 * synchronized follower, each stopped at 64 phases of a timeframe on a
 * network built afresh for each phase: at the return the instance is
 * IDLE, protection reads FALSE and the RAL holds no octet of the key,
 * and over the two timeframes after the stop the stopped node airs
 * nothing.
 *
 * The phases are what the stop's order is held to. Wherever the run
 * holds an action - a beacon or a relay on air, a reception open, a slot
 * accepted and not yet begun - the cancel has to close it before the
 * FALSE write, and wherever it holds none, what stands of the run ahead
 * is a remainder, which freezes nothing.
 */
ZTEST(bcastsec, test_a_stop_removes_the_key_at_every_phase)
{
	struct conf_probe probe = { 0 };
	struct rstx_bcast_config c;

	for (unsigned int role = 0; role < 2; role++) {
		for (unsigned int k = 0; k < 64u; k++) {
			struct rstx_sim_node *n = role ? &node_f1 : &node_ts;
			struct rstx_core *co = role ? &f1_core : &ts_core;
			struct rstx_bcast *b = role ? &f1 : &ts;
			const uint8_t *psdu;
			uint32_t seq0 = 0u;
			uint32_t seq = 0u;

			rstx_bcast_stop(&ts);
			rstx_bcast_stop(&f1);
			rstx_sim_config_default(&cfg);
			rstx_sim_ether_init(&ether, &cfg);
			stack_up(&node_ts, &ts_ral, &ts_core, &ts_core_port,
				 TS_ADDR);
			stack_up(&node_f1, &f1_ral, &f1_core, &f1_core_port,
				 F1_ADDR);
			/* The sink the stop hands back, so what the stop left
			 * is read through Core afterwards. */
			co->event_cb = conf_probe_sink;
			co->user_data = &probe;
			config_flood(&c, RSTX_BCAST_ROLE_TS);
			zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL,
						    NULL));
			config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
			zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL,
						    NULL));
			rstx_sim_advance(&ether, 4ull * TF_TICKS +
					 (uint64_t)k * (TF_TICKS / 64u));
			zassert_equal((int)rstx_bcast_state_get(b),
				      role ? (int)RSTX_BCAST_STATE_SYNCED :
					     (int)RSTX_BCAST_STATE_RUNNING,
				      "the %s was not running at phase %u/64",
				      role ? "follower" : "timesync node", k);

			(void)rstx_sim_node_last_air(n, &psdu, &seq0);
			rstx_bcast_stop(b);
			zassert_equal((int)rstx_bcast_state_get(b),
				      (int)RSTX_BCAST_STATE_IDLE,
				      "the %s's stop at phase %u/64 returned "
				      "with the run going",
				      role ? "follower" : "timesync node", k);
			zassert_equal(protection_of(co, &probe), 0u,
				      "the %s's stop at phase %u/64 returned "
				      "with protection on",
				      role ? "follower" : "timesync node", k);
			zassert_false(rstx_sim_node_key_held(n),
				      "the %s's stop at phase %u/64 returned "
				      "with a copy of the key",
				      role ? "follower" : "timesync node", k);

			rstx_sim_advance(&ether, 2ull * TF_TICKS);
			(void)rstx_sim_node_last_air(n, &psdu, &seq);
			zassert_equal(seq, seq0,
				      "the %s stopped at phase %u/64 aired %u "
				      "frame(s) after its stop",
				      role ? "follower" : "timesync node", k,
				      seq - seq0);
		}
	}
}

/* What a stop asked from the application's callbacks needs: which of
 * the timesync node's reports it is asked at, and what the node had put
 * on air by then. */
static unsigned int notices_seen;
static unsigned int stop_at_notice;
static uint32_t air_seq_at_stop;
static bool stopped_from_payload;

static void stop_at_notice_cb(struct rstx_bcast *bcast,
			      enum rstx_bcast_state state,
			      const struct rstx_bcast_stats *stats,
			      void *user_data)
{
	const uint8_t *psdu;

	ARG_UNUSED(state);
	ARG_UNUSED(stats);
	ARG_UNUSED(user_data);
	if (++notices_seen == stop_at_notice) {
		(void)rstx_sim_node_last_air(&node_ts, &psdu,
					     &air_seq_at_stop);
		rstx_bcast_stop(bcast);
	}
}

static void stop_at_payload(struct rstx_bcast *bcast, const uint8_t *payload,
			    uint8_t len, void *user_data)
{
	ARG_UNUSED(payload);
	ARG_UNUSED(len);
	ARG_UNUSED(user_data);
	if (!stopped_from_payload) {
		stopped_from_payload = true;
		rstx_bcast_stop(bcast);
	}
}

/*
 * A stop asked from the notification an action's end raises, or from a
 * payload's delivery, commits nothing more, and the stop at the unwind
 * takes the FALSE write, so the key is gone when control comes back to
 * the application.
 *
 * A timesync node stops itself from its first beacon's notification:
 * once that event has unwound the instance is IDLE, protection is off,
 * the RAL holds no octet of the key and `TRUE` is refused for want of
 * one, nothing of the run airs after the beacon, and the same Core
 * takes the next start. A
 * follower stops itself from the delivery of the network's payload,
 * ahead of the relay that payload would have armed, and its key goes
 * the same way, nothing of its run having gone on air.
 */
ZTEST(bcastsec, test_a_stop_at_an_actions_end_removes_the_key)
{
	struct conf_probe probe = { 0 };
	struct rstx_bcast_config c;
	const uint8_t *psdu;
	uint32_t seq = 0u;

	ts_core.event_cb = conf_probe_sink;
	ts_core.user_data = &probe;
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	notices_seen = 0u;
	/* The start's own report, then the first beacon's. */
	stop_at_notice = 2u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, stop_at_notice_cb,
				    NULL));
	advance_tfs(2);
	zassert_equal(notices_seen, 2u, "the timesync node reported %u times",
		      notices_seen);
	zassert_true(air_seq_at_stop > 0u, "no beacon went out before the stop");
	zassert_equal((int)rstx_bcast_state_get(&ts),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a stop from the beacon's notification did not end the run");
	zassert_equal(ts_core.event_cb, conf_probe_sink,
		      "the stop kept the Core event sink");
	zassert_equal(protection_of(&ts_core, &probe), 0u,
		      "a stop at the end of an action left protection on");
	zassert_false(rstx_sim_node_key_held(&node_ts),
		      "a stop at the end of an action left a copy of the key");
	zassert_equal(rstx_core_config_set(&ts_core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 1u),
		      -EPERM, "a stop left a key installed");
	(void)rstx_sim_node_last_air(&node_ts, &psdu, &seq);
	zassert_equal(seq, air_seq_at_stop,
		      "the stopped run aired %u frame(s) after its stop",
		      seq - air_seq_at_stop);
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL),
		   "the Core a stop ended a run on refused the next start");
	zassert_equal(protection_under(&ts_core, &probe), 1u,
		      "the restarted run did not turn protection on");

	/* A follower of that network, stopping itself from the delivery
	 * of its first payload. */
	f1_core.event_cb = conf_probe_sink;
	f1_core.user_data = &probe;
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.data_cb = stop_at_payload;
	stopped_from_payload = false;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	advance_tfs(4);
	zassert_true(stopped_from_payload, "the follower was handed no payload");
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_IDLE,
		      "a stop from the payload's delivery did not end the run");
	zassert_equal(protection_of(&f1_core, &probe), 0u,
		      "a stop at a payload's delivery left protection on");
	zassert_false(rstx_sim_node_key_held(&node_f1),
		      "a stop at a payload's delivery left a copy of the key");
	/* The port reports no sequence for a node that has aired nothing,
	 * so the count is read from zero. */
	seq = 0u;
	(void)rstx_sim_node_last_air(&node_f1, &psdu, &seq);
	zassert_equal(seq, 0u, "the stopped follower aired %u frame(s)", seq);
}

/*
 * A node with no protocol above it, so a test can put a frame this
 * network really aired back on air in a later timeframe. Nothing else
 * in this tree can: every frame a node here receives comes from another
 * instance of the protocol, which only ever transmits the timeframe it
 * is in.
 */
static struct rstx_sim_node node_raw;
static struct rstx_ral raw_ral;
static uint8_t raw_mem[128];
static struct rstx_ral_packet_buffer *raw_pb;
static struct rstx_ral_event raw_last;

static void raw_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		       void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);
	raw_last = *event;
}

static void raw_peer_up(void)
{
	const struct rstx_ral_port *port = rstx_sim_node_init(&node_raw,
							     &ether);

	zassert_ok(rstx_ral_init(&raw_ral, port, raw_ral_cb, NULL),
		   "raw ral init");
	zassert_ok(rstx_ral_state_wakeup(&raw_ral), "raw ral wakeup");
	zassert_ok(rstx_ral_buffer_create(&raw_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  raw_mem, sizeof(raw_mem)),
		   "raw buffer create");
	zassert_equal((int)raw_last.id, (int)RSTX_RAL_EVT_BUFFER_CREATE_END);
	raw_pb = raw_last.buffer_create_end.packet_buffer;
	zassert_not_null(raw_pb, "raw packet buffer");

	/* The network's key, read the way the protocol reads it. */
	static const char key_hex[] = CONFIG_READYSTX_SECURITY_KEY;
	uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN];

	for (size_t i = 0; i < sizeof(key); i++) {
		unsigned int hi = (unsigned int)key_hex[2 * i];
		unsigned int lo = (unsigned int)key_hex[2 * i + 1];

		hi = (hi >= 'a') ? (hi - 'a' + 10u) :
		     (hi >= 'A') ? (hi - 'A' + 10u) : (hi - '0');
		lo = (lo >= 'a') ? (lo - 'a' + 10u) :
		     (lo >= 'A') ? (lo - 'A' + 10u) : (lo - '0');
		key[i] = (uint8_t)((hi << 4) | lo);
	}
	zassert_ok(rstx_ral_crypto_configure_key(&raw_ral, key, sizeof(key)),
		   "raw key");
}

/*
 * Seal and schedule, on the raw peer, the frame whose Core header is
 * `hdr`: the plaintext this protocol puts behind the header is the
 * application's payload, which the networks these tests replay leave at
 * zeros, `body` octets in all, and the nonce is the one Core's layout
 * forms from the header's own fields - the IV seed its `Aux Sec`
 * carries, the source address, the counter's four octets and the TUC's
 * three.
 *
 * A simulated radio here is a RAL, and a RAL built with a cipher
 * seals every buffer it transmits and closes a transmission issued
 * without a key, so the peer cannot push captured octets through it. What it does instead is REBUILD a frame - the same header, the
 * same plaintext, the same nonce, the same key - and the seal then
 * produces the octets the network would have aired. The key is the
 * harness's road to the frame, not a premise of what a test attacks.
 */
static void raw_seal(uint64_t tx_at, const uint8_t *hdr, uint16_t body)
{
	const uint16_t clear = RSTX_CORE_HDR_SIZE_ADDRESSED;
	const uint16_t plain_len = clear + body;
	uint8_t *out = raw_pb->psdu;
	/* Unchanged from its commit, at the schedule, until the
	 * transmission's end event. */
	static uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	uint8_t *at = nonce;
	struct rstx_ral_tx_params params = {
		.packet = raw_pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
		.nonce = nonce,
		.nonce_implicit_commit = true,
	};

	memcpy(out, hdr, clear);
	memset(&out[clear], 0, body);
	raw_pb->psdu_length = plain_len;

	memcpy(at, hdr + RSTX_CORE_HDR_ADDRESSED_AUX_SEC_OFF,
	       RSTX_CORE_HDR_AUX_SEC_LEN);
	at += RSTX_CORE_HDR_AUX_SEC_LEN;
	memcpy(at, hdr + RSTX_CORE_HDR_ADDRESSED_SRC_OFF,
	       RSTX_CORE_HDR_SHORT_ADDR_LEN);
	at += RSTX_CORE_HDR_SHORT_ADDR_LEN;
	memcpy(at, hdr + RSTX_CORE_HDR_ADDRESSED_TFC_OFF,
	       RSTX_CORE_HDR_TFC_LEN);
	at += RSTX_CORE_HDR_TFC_LEN;
	memcpy(at, hdr + RSTX_CORE_HDR_ADDRESSED_TUC_OFF,
	       RSTX_CORE_HDR_TUC_LEN);
	/* The header authenticated and not encrypted, the protected
	 * partition every protected frame declares. */
	zassert_ok(rstx_ral_buffer_configure_regions(&raw_ral, raw_pb, 0,
						     clear, plain_len),
		   "raw partition");
	zassert_ok(rstx_ral_tx_schedule(&raw_ral, &params), "raw tx schedule");

	/* A packet and a nonce both committed with the command seal at
	 * intake, after the arm, so the frame the radio will put on air
	 * is composed now - in the port's own storage rather than in this
	 * buffer, which still holds the plaintext written above. */
	zassert_equal(raw_pb->psdu_length, plain_len,
		      "the seal moved the rebuilt PSDU to %u octets",
		      raw_pb->psdu_length);
}

/*
 * Put a frame a network really aired back on air, with the PTA at
 * `tx_at`, and check that what goes out is that frame octet for octet.
 *
 * A replay needs no key: an attacker re-airs the octets it captured.
 * The rebuild is `raw_seal`'s, and the comparison below is what says
 * the rebuilt frame is the captured one.
 */
static void raw_replay(uint64_t tx_at, const uint8_t *psdu, uint16_t len)
{
	const uint8_t *staged = NULL;
	uint16_t staged_len;

	zassert_equal(len, RSTX_CORE_HDR_SIZE_ADDRESSED + FRAME_PAYLOAD + 4u,
		      "captured frame is %u octets", len);
	raw_seal(tx_at, psdu, FRAME_PAYLOAD);
	staged_len = rstx_sim_node_staged_frame(&node_raw, &staged);
	zassert_equal(staged_len, len,
		      "the port composed %u octets, not %u", staged_len, len);
	zassert_mem_equal(staged, psdu, len,
			  "the rebuilt frame is not the one that was captured");
}

/* Advance until this node's radio is putting a frame on air, and answer
 * the instant it placed the PTA at. */
static uint64_t wait_for_tx(struct rstx_sim_node *n)
{
	for (unsigned int spins = 0; spins < 40000u; spins++) {
		if (n->op == RSTX_SIM_OP_TX && n->op_started) {
			return n->op_tx_at;
		}
		rstx_sim_advance(&ether, 64);
	}
	zassert_unreachable("no transmission in a whole run");
	return 0;
}

/*
 * The nonce a frame of this protocol is sealed under is the header's
 * `Aux Sec` - the IV seed - followed by its source address, the low
 * four octets of its timeframe counter and the low two of its TUC, in
 * that ORDER, and the integrity value is four octets on air after the
 * PSDU that `psdu_length` does not count.
 *
 * Every RELATIVE comparison over this network's own frames is blind to
 * the order. A permutation of the map that every node applies alike
 * leaves two relays of one payload byte-identical and leaves the frames
 * of one flood as distinct from each other as they were, so the two
 * tests that assert those properties cannot see it. What is not blind
 * to it is a KNOWN ANSWER, which is what `raw_replay` is: it rebuilds
 * the nonce from a captured frame's own octets, in the order this rule
 * states, inside a peer that never asked Core for a layout, and the
 * seal then has to reproduce the captured frame octet for octet - the
 * four tag octets at the end of it included, at the length the field
 * counts. A tree whose map permuted two fields sealed that capture
 * under a different nonce and cannot.
 */
ZTEST(bcastsec, test_the_nonce_map_is_the_seed_then_the_header_in_order)
{
	struct rstx_bcast_config c;
	uint8_t captured[AIR_LEN];
	uint16_t captured_len;
	uint64_t beacon_pta;

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 2u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	raw_peer_up();

	/* A genuine frame of this network. */
	advance_capturing(4);
	zassert_true(air.count > 1u, "no frame was captured to rebuild");
	captured_len = air.len[air.count - 1u];
	zassert_true(captured_len <= AIR_LEN);
	memcpy(captured, air.psdu[air.count - 1u], captured_len);

	/* What is compared is the octets the PORT composed for the air:
	 * an implicit commit seals at intake, so the frame exists in the
	 * port's own storage as soon as the schedule is accepted and
	 * nothing here has to advance the ether to read it. `tx_at` is
	 * simply a schedulable instant in the slot a replay would use. */
	beacon_pta = wait_for_tx(&node_ts);
	raw_replay(beacon_pta + (uint64_t)c.action_slot_tu * 488ull,
		   captured, captured_len);
}

/*
 * A payload that came under another timeframe's counter is not one this
 * node can relay - it would seal a SECOND plaintext under the nonce this
 * network spends on that slot, which is the one thing the nonce's
 * uniqueness rule forbids - and on the timesync node it never arrives as
 * a payload at all. That node originates the network's numbering, so its
 * Core holds its TFC from its first protected transmission, the first
 * beacon, and refuses a reception carrying another TFC or TUC at the data
 * event of the header, before anything of it reaches the protocol. A
 * verbatim replay of a frame the network really aired is such a
 * reception: it carries the counter of the timeframe it was recorded in.
 *
 * One node on the ether, so nothing but the replay can reach its receive
 * slot and the relay it makes is unambiguous. Its budget is two
 * transmissions over three slots: slot 0 is the beacon, slot 1 listens,
 * and slot 2 is a relay it makes only if slot 1 gave it a payload. With
 * nothing else transmitting it never relays, which is the control the
 * run below starts from. The replay reaches slot 1 and fails there, which
 * the per-timeframe record says, and no relay follows.
 */
ZTEST(bcastsec, test_a_relay_declines_a_payload_the_counter_disowns)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	struct frame_log ts_log = { 0 };
	uint8_t replay[AIR_LEN];
	uint16_t replay_len;
	uint64_t replay_counter;
	uint64_t beacon_pta;
	unsigned int records;

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 2u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	raw_peer_up();

	/* A genuine frame of this network, the most recent one it aired
	 * before the timeframe the replay goes into. */
	advance_capturing(4);
	zassert_true(air.count > 1u, "no beacon was captured to replay");
	replay_len = air.len[air.count - 1u];
	replay_counter = air_counter(air.count - 1u);
	zassert_true(replay_counter > 0u, "the network never left counter 0");
	zassert_true(replay_len <= AIR_LEN);
	memcpy(replay, air.psdu[air.count - 1u], replay_len);

	/* Alone on the ether this node relays nothing: the control. */
	rstx_bcast_stats_get(&ts, &st);
	zassert_equal(st.relays_tx, 0u,
		      "the node relayed %u frames with nothing on air",
		      st.relays_tx);
	zassert_equal(st.echoes_rx, 0u,
		      "the node received %u frames with nothing on air",
		      st.echoes_rx);

	/* The next beacon fixes the grid: slot 1's PTA is one action slot
	 * past slot 0's, and that is where the replay goes. */
	rstx_bcast_frame_cb_set(&ts, frame_log_cb, &ts_log);
	beacon_pta = wait_for_tx(&node_ts);
	records = ts_log.count;
	raw_replay(beacon_pta + (uint64_t)c.action_slot_tu * 488ull,
		   replay, replay_len);
	for (unsigned int spins = 0; spins < 4000u &&
	     ts_log.count == records; spins++) {
		rstx_sim_advance(&ether, 500);
	}
	zassert_true(ts_log.count > records,
		     "the timeframe the replay went into never closed");
	zassert_equal(ts_log.last.outcome[1], RSTX_BCAST_SLOT_RX_ERROR,
		      "the replay was not refused by the node's Core in slot "
		      "1 (%u), so this test would pass on any implementation",
		      ts_log.last.outcome[1]);
	advance_capturing(2);

	rstx_bcast_stats_get(&ts, &st);
	zassert_true(air_counter(air.count - 1u) > replay_counter,
		     "the replay carried counter %llu and the network has not "
		     "moved past it", (unsigned long long)replay_counter);
	zassert_equal(st.relays_tx, 0u,
		      "the node relayed the payload of a frame of timeframe "
		      "%llu inside a later one",
		      (unsigned long long)replay_counter);
}

/*
 * Air a captured frame with another SOURCE ADDRESS, sealed so that it
 * verifies, in the timeframe numbered `tfc` and at the slot-start TUC
 * `tuc`, with `body` octets behind its header.
 *
 * The source address is in the nonce, so nothing rewrites it on a
 * captured frame - it changes the nonce and the tag refuses. What CAN
 * produce such a frame is a holder of the network key, which is what
 * this rebuilds: the same header with the address replaced, the same
 * plaintext, and a nonce carrying the new address. The frame therefore
 * verifies at every member, which is what makes it a test of the
 * protocol's own rule rather than of the cipher. It carries the counter
 * of the timeframe it is aired into, because a reception carrying
 * another timeframe's counter is refused for that by the receiver's Core
 * before its source is read, and the TUC of the slot it is aired in,
 * because a node that synchronizes from it takes its position from that
 * field.
 */
static void raw_resource(uint64_t tx_at, const uint8_t *psdu, uint16_t len,
			 uint16_t new_src, uint64_t tfc, uint32_t tuc,
			 uint16_t body)
{
	uint8_t hdr[RSTX_CORE_HDR_SIZE_ADDRESSED];

	zassert_equal(len, RSTX_CORE_HDR_SIZE_ADDRESSED + FRAME_PAYLOAD + 4u,
		      "captured frame is %u octets", len);
	memcpy(hdr, psdu, sizeof(hdr));
	hdr[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] = (uint8_t)(new_src & 0xffu);
	hdr[RSTX_CORE_HDR_ADDRESSED_SRC_OFF + 1] = (uint8_t)(new_src >> 8);
	for (unsigned int k = 0; k < RSTX_CORE_HDR_TFC_LEN; k++) {
		hdr[RSTX_CORE_HDR_ADDRESSED_TFC_OFF + k] =
			(uint8_t)((tfc >> (8u * k)) & 0xffu);
	}
	for (unsigned int k = 0; k < RSTX_CORE_HDR_TUC_LEN; k++) {
		hdr[RSTX_CORE_HDR_ADDRESSED_TUC_OFF + k] =
			(uint8_t)((tuc >> (8u * k)) & 0xffu);
	}
	raw_seal(tx_at, hdr, body);
}

/* The timeframe counter of the frame a node is putting on air now,
 * read out of the octets its port sealed for it: between the commit
 * and the PTA those are the only place the frame exists (sim_port.h). */
static uint64_t on_air_counter(struct rstx_sim_node *n)
{
	const uint8_t *psdu = NULL;
	uint64_t value = 0u;

	zassert_true(rstx_sim_node_staged_frame(n, &psdu) >
		     RSTX_CORE_HDR_ADDRESSED_TFC_OFF + RSTX_CORE_HDR_TFC_LEN,
		     "no frame staged to read a counter from");
	for (unsigned int k = 0; k < RSTX_CORE_HDR_TFC_LEN; k++) {
		value |= (uint64_t)psdu[RSTX_CORE_HDR_ADDRESSED_TFC_OFF + k]
			 << (8u * k);
	}
	return value;
}

/*
 * The originator's relay carries the payload it originated in that
 * timeframe, whatever it hears in between.
 *
 * A key holder's frame of the same timeframe, source and network,
 * carrying other octets, reaches the originator in slot 1 - a frame that
 * passes every rule a reception is judged by, so nothing but the
 * originator's own rule keeps its payload out of the relay. The
 * originator relays in slot 2, and a follower deaf until then hears that
 * relay first and is handed what it carries: the number the originator's
 * application wrote at this timeframe's opening, not the forged frame's
 * zeros.
 */
ZTEST(bcastsec, test_the_originators_relay_carries_its_own_payload)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats before, st;
	uint8_t frame[AIR_LEN];
	uint16_t frame_len;
	uint64_t beacon_pta;
	uint32_t expected;
	unsigned int handed;

	raw_peer_up();
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 2u;
	c.payload_cb = seq_payload;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 3u;
	c.ntx = 1u;
	c.data_cb = log_data;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	advance_capturing(8);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	zassert_true(air.count > 0u, "the network aired nothing");
	frame_len = air.len[air.count - 1u];
	zassert_true(frame_len <= AIR_LEN);
	memcpy(frame, air.psdu[air.count - 1u], frame_len);

	beacon_pta = wait_for_tx(&node_ts);
	expected = payload_seq;
	rstx_sim_node_set_drop_rx(&node_f1, true);
	raw_resource(beacon_pta + (uint64_t)c.action_slot_tu * 488ull, frame,
		     frame_len, TS_ADDR, on_air_counter(&node_ts),
		     c.action_slot_tu, FRAME_PAYLOAD);
	rstx_bcast_stats_get(&ts, &before);
	st = before;
	for (unsigned int spins = 0; spins < 4000u &&
	     st.echoes_rx == before.echoes_rx; spins++) {
		rstx_sim_advance(&ether, 64);
		rstx_bcast_stats_get(&ts, &st);
	}
	zassert_true(st.echoes_rx > before.echoes_rx,
		     "the forged frame never reached the originator, so this "
		     "test would pass on any implementation");
	handed = f1_del.count;
	rstx_sim_node_set_drop_rx(&node_f1, false);

	for (unsigned int spins = 0; spins < 4000u && f1_del.count == handed;
	     spins++) {
		rstx_sim_advance(&ether, 64);
	}
	rstx_bcast_stats_get(&ts, &st);
	zassert_true(st.relays_tx > before.relays_tx,
		     "the originator did not relay after the forged frame");
	zassert_equal(f1_del.count, handed + 1u,
		      "the follower was handed nothing from the originator's "
		      "relay");
	zassert_equal(f1_del.last, expected,
		      "the originator relayed payload %u where the one it "
		      "originated this timeframe is %u", f1_del.last, expected);
}

/*
 * A reception whose source address is the UNASSIGNED value is not
 * relayed, however well it verifies.
 *
 * This is the half a mode mismatch cannot reach, and it needs a frame
 * that verifies: the source is in the nonce, so only a key holder can
 * produce one carrying `0xffff`. A follower deaf to one timeframe's
 * beacon hears that frame first instead: it synchronizes from it - a
 * frame good enough to take a clock from - and takes no payload from
 * it, so with nothing else heard it has nothing to relay behind it. A
 * follower that kept it would relay it under the originator's address
 * it carries, which is the unassigned one, and that is what is looked
 * for on air. The originator beacons alone, so the slot after the
 * forged frame is the follower's to fill or to leave.
 */
ZTEST(bcastsec, test_a_relay_declines_an_unassigned_source)
{
	struct rstx_bcast_config c;
	struct rstx_bcast_stats st;
	struct frame_log f1_log = { 0 };
	uint8_t frame[AIR_LEN];
	uint16_t frame_len;
	uint64_t beacon_pta;
	uint32_t beacons;
	unsigned int records;
	unsigned int from;

	raw_peer_up();
	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 1u;
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
	config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
	c.nslots = 3u;
	c.ntx = 2u;
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
	advance_capturing(8);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED, "the follower never joined");
	rstx_bcast_frame_cb_set(&f1, frame_log_cb, &f1_log);
	zassert_true(air.count > 0u, "the network aired nothing");
	frame_len = air.len[air.count - 1u];
	zassert_true(frame_len <= AIR_LEN);
	memcpy(frame, air.psdu[air.count - 1u], frame_len);

	/* Deaf for the next beacon, which is on its way to the air, and the
	 * forged frame in the slot after it. */
	beacon_pta = wait_for_tx(&node_ts);
	rstx_sim_node_set_drop_rx(&node_f1, true);
	raw_resource(beacon_pta + (uint64_t)c.action_slot_tu * 488ull, frame,
		     frame_len, RSTX_CORE_SHORT_ADDRESS_NONE,
		     on_air_counter(&node_ts), c.action_slot_tu, FRAME_PAYLOAD);
	rstx_bcast_stats_get(&ts, &st);
	beacons = st.beacons_tx;
	for (unsigned int spins = 0; spins < 4000u && st.beacons_tx == beacons;
	     spins++) {
		rstx_sim_advance(&ether, 64);
		rstx_bcast_stats_get(&ts, &st);
	}
	zassert_not_equal(st.beacons_tx, beacons, "the beacon never concluded");
	rstx_sim_node_set_drop_rx(&node_f1, false);
	records = f1_log.count;
	from = air.count;
	for (unsigned int k = 0; k < 3u && f1_log.count == records; k++) {
		advance_capturing(1);
	}

	zassert_equal(f1_log.count, records + 1u,
		      "the follower's timeframe never closed");
	zassert_equal(f1_log.last.outcome[1], RSTX_BCAST_SLOT_RX_SYNC,
		      "the follower did not synchronize from the forged frame "
		      "(%u), so nothing below is about it",
		      f1_log.last.outcome[1]);
	/* Nothing to relay behind it: a follower that had kept the frame
	 * would relay it under the unassigned address, so the slot would
	 * read a transmission rather than a reception window that heard
	 * nothing, and the frame would be on air below. */
	zassert_equal(f1_log.last.outcome[2], RSTX_BCAST_SLOT_LISTEN,
		      "the follower did something with slot 2 (%u) other than "
		      "listen, so it took a payload from the forged frame",
		      f1_log.last.outcome[2]);
	zassert_equal((int)rstx_bcast_state_get(&f1),
		      (int)RSTX_BCAST_STATE_SYNCED,
		      "the follower left the grid on the forged frame");
	for (unsigned int i = from; i < air.count; i++) {
		const uint8_t *psdu = air.psdu[i];
		uint16_t src = (uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] |
			(uint16_t)((uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF
						  + 1] << 8);

		zassert_not_equal(src, RSTX_CORE_SHORT_ADDRESS_NONE,
				  "node %u relayed a frame announcing the "
				  "unassigned address", (unsigned)air.node[i]);
	}
}

/*
 * A follower that has synchronized holds the TFC it synchronized from,
 * so its Core refuses a reception carrying another timeframe's counter,
 * whatever its length, at the data event of the header, before anything
 * of it reaches the protocol, which records a failed reception.
 *
 * The protocol declines no reception for the counter it carries, so the
 * refusal is the hold's alone. The follower relays the beacon in
 * slot 1 with a budget of two and listens in slot 2, where a key
 * holder's frame of the next timeframe lands; under Glossy a reception
 * there that it did not decline would arm its second relay in slot 3.
 * The reception fails, so the protocol records a failed reception. Two
 * arms: the frame at this protocol's length, and one octet shorter,
 * which is not one of this protocol's frames and is refused all the
 * same. A frame longer than this protocol's is not one a reception
 * accepts at all: the partition it is declared with ends at the
 * CorePacket's `max_data_len`, which is this protocol's length.
 */
ZTEST(bcastsec, test_a_follower_declines_another_timeframes_frame)
{
	for (unsigned int arm = 0; arm < 2u; arm++) {
		const uint16_t body = FRAME_PAYLOAD - arm;
		struct rstx_bcast_config c;
		struct frame_log f1_log = { 0 };
		uint8_t frame[AIR_LEN];
		uint16_t frame_len;
		uint64_t beacon_pta;
		unsigned int records;

		suite_before(NULL);
		raw_peer_up();
		config_flood(&c, RSTX_BCAST_ROLE_TS);
		c.nslots = 4u;
		c.ntx = 1u;
		zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, NULL, NULL));
		config_flood(&c, RSTX_BCAST_ROLE_FOLLOWER);
		c.nslots = 4u;
		c.ntx = 2u;
		zassert_ok(rstx_bcast_start(&f1, &f1_core, &c, NULL, NULL));
		advance_capturing(8);
		zassert_equal((int)rstx_bcast_state_get(&f1),
			      (int)RSTX_BCAST_STATE_SYNCED,
			      "arm %u: the follower never joined", arm);
		zassert_true(air.count > 0u, "arm %u: nothing aired", arm);
		frame_len = air.len[air.count - 1u];
		zassert_true(frame_len <= AIR_LEN);
		memcpy(frame, air.psdu[air.count - 1u], frame_len);
		rstx_bcast_frame_cb_set(&f1, frame_log_cb, &f1_log);

		beacon_pta = wait_for_tx(&node_ts);
		raw_resource(beacon_pta +
			     2ull * c.action_slot_tu * 488ull, frame,
			     frame_len, TS_ADDR, on_air_counter(&node_ts) + 1u,
			     2u * c.action_slot_tu, body);
		records = f1_log.count;
		for (unsigned int spins = 0; spins < 4000u &&
		     f1_log.count == records; spins++) {
			rstx_sim_advance(&ether, 500);
		}
		zassert_true(f1_log.count > records,
			     "arm %u: the follower's timeframe never closed", arm);

		zassert_equal(f1_log.last.outcome[0], RSTX_BCAST_SLOT_RX_SYNC,
			      "arm %u: the follower did not synchronize from "
			      "the beacon", arm);
		zassert_equal(f1_log.last.outcome[2], RSTX_BCAST_SLOT_RX_ERROR,
			      "arm %u: the frame of the next timeframe was not "
			      "refused by the follower's Core in slot 2 (%u)",
			      arm, f1_log.last.outcome[2]);
		zassert_not_equal(f1_log.last.outcome[3], RSTX_BCAST_SLOT_TX,
				  "arm %u: a frame of another timeframe armed "
				  "the follower's relay", arm);
	}
}

/*
 * A relay airs the ORIGINATOR's source address rather than its own.
 *
 * A receiver in a contention slot learns who it would answer from this
 * field, so a forwarder that overwrote it would make every flood look
 * like it came from the last hop. Read off the octets the followers put
 * on air: every frame of the flood carries the timesync node's address,
 * and each follower's Core holds a different one - which is what makes
 * this an assertion about the per-frame value rather than about a
 * network of one identity.
 */
ZTEST(bcastsec, test_a_relay_airs_the_originators_address)
{
	unsigned int relays = 0;

	start_network();
	advance_capturing(8);
	zassert_true(air.count > 2u, "only %u frames captured", air.count);

	for (unsigned int i = 0; i < air.count; i++) {
		const uint8_t *psdu = air.psdu[i];
		uint16_t src = (uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF] |
			(uint16_t)((uint16_t)psdu[RSTX_CORE_HDR_ADDRESSED_SRC_OFF
						  + 1] << 8);

		zassert_equal(src, (uint16_t)TS_ADDR,
			      "frame %u from node %u carries source 0x%04x, "
			      "not the originator's 0x%04x",
			      i, (unsigned)air.node[i], (unsigned)src,
			      (unsigned)TS_ADDR);
		if (air.node[i] != 0u) {
			relays++;
		}
	}
	zassert_true(relays > 0u,
		     "no follower relayed, so nothing above says what a relay "
		     "airs");
}

/*
 * The originator relays the beacon it wrote, even where it hears a
 * frame that carries other octets under its own address and counter. A
 * restart begins the counter again where Core's initialisation leaves
 * it, under a fresh seed, so the timeframe numbers of an earlier run
 * come round again, and a frame recorded in the earlier run verifies
 * again in its own slot, because the receiver takes the seed from the
 * frame and the counter it carries is the one the node holds. A node
 * that kept what it heard would relay that frame, octet for octet, and
 * so put a frame of the previous run back on air.
 *
 * Run one records a follower's relay at some counter N; the originator
 * restarts alone, and when it listens after its beacon at counter N
 * again the recorded relay is replayed into that window. Its own frames
 * repeat none of the first run's, whose counters they share, because
 * the seed was drawn again.
 */
ZTEST(bcastsec, test_a_replay_after_a_restart_leaves_the_originators_beacon)
{
	struct rstx_bcast_config c, cf;
	struct rstx_bcast_stats before, after;
	struct rstx_sim_node *nodes[] = { &node_ts, &node_f1, &node_f2 };
	uint8_t rec[AIR_LEN];
	uint16_t rec_len;
	unsigned int run1, run2_start, injected_at = 0u;
	bool injected = false, relayed_after = false;
	uint64_t until;
	uint64_t n;
	int pick = -1;

	config_flood(&c, RSTX_BCAST_ROLE_TS);
	c.nslots = 3u;
	c.ntx = 2u;
	config_flood(&cf, RSTX_BCAST_ROLE_FOLLOWER);
	cf.nslots = 3u;
	cf.ntx = 2u;
	raw_peer_up();

	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, probe_cb, NULL));
	zassert_ok(rstx_bcast_start(&f1, &f1_core, &cf, NULL, NULL));
	advance_capturing(6);
	run1 = air.count;
	for (unsigned int i = 0; i < run1 && pick < 0; i++) {
		if (air.node[i] == 1u) {
			pick = (int)i;
		}
	}
	zassert_true(pick >= 0, "the follower never relayed in the first run");
	n = air_counter((unsigned int)pick);
	rec_len = air.len[pick];
	memcpy(rec, air.psdu[pick], rec_len);

	/* A restart, the follower gone. */
	rstx_bcast_stop(&f1);
	ts_reinit();
	zassert_ok(rstx_bcast_start(&ts, &ts_core, &c, probe_cb, NULL));
	rstx_bcast_stats_get(&ts, &before);

	/* The capture loop of advance_capturing, stopping to replay once
	 * the originator is listening after its beacon at counter n. */
	run2_start = air.count;
	until = rstx_sim_now(&ether) + (uint64_t)(n + 4u) * TF_TICKS;
	while (rstx_sim_now(&ether) < until) {
		rstx_sim_advance(&ether, 64);
		for (unsigned int i = 0; i < ARRAY_SIZE(nodes); i++) {
			struct rstx_sim_node *node = nodes[i];
			const uint8_t *psdu = NULL;
			uint32_t seq = 0;
			uint16_t len;

			if (node->op != RSTX_SIM_OP_TX || !node->op_started ||
			    air.count >= AIR_MAX) {
				continue;
			}
			len = rstx_sim_node_last_air(node, &psdu, &seq);
			if (len == 0 || len > AIR_LEN || seq == air.seen[i]) {
				continue;
			}
			air.seen[i] = seq;
			memcpy(air.psdu[air.count], psdu, len);
			air.len[air.count] = len;
			air.node[air.count] = (uint8_t)i;
			air.count++;
		}
		if (!injected && ts_core.tf_counter == n &&
		    node_ts.op == RSTX_SIM_OP_RX && air.count > run2_start &&
		    air_counter(air.count - 1u) == n) {
			uint64_t at = node_ts.op_rx.rx_min_at +
				      (node_ts.op_rx.rx_max_at -
				       node_ts.op_rx.rx_min_at) / 2u;

			zassert_true(at > rstx_sim_now(&ether) +
					  ether.cfg.min_schedule_lead);
			zassert_ok(rstx_ral_conf_set(&raw_ral,
				RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				(uint32_t)node_ts.op_channel));
			raw_replay(at, rec, rec_len);
			injected = true;
			injected_at = air.count;
		}
	}
	zassert_true(injected,
		     "the originator never listened at counter %llu again",
		     (unsigned long long)n);

	rstx_bcast_stats_get(&ts, &after);
	zassert_true(after.echoes_rx > before.echoes_rx,
		     "the replayed frame never reached the originator, so this "
		     "test would pass on any implementation");
	for (unsigned int i = injected_at; i < air.count; i++) {
		relayed_after = relayed_after ||
			(air.node[i] == 0u && air_counter(i) == n);
	}
	zassert_true(relayed_after,
		     "the originator did not relay after the replay, so the "
		     "comparison below would pass on any implementation");

	for (unsigned int i = run2_start; i < air.count; i++) {
		if (air.node[i] != 0u) {
			continue;
		}
		for (unsigned int j = 0; j < run1; j++) {
			zassert_false(air.len[i] == air.len[j] &&
				      memcmp(air.psdu[i], air.psdu[j],
					     air.len[i]) == 0,
				      "restarted originator frame %u repeats "
				      "frame %u of the first run", i, j);
		}
	}
}
