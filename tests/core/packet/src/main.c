/*
 * ReadySTX spec conformance: Core Packet Manager Service.
 *
 * Node "b" runs the Core under test; node "a" is a bare RAL peer on
 * the same simulated ether, used to observe raw PSDU octets of Core
 * transmissions.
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

#define REC_MAX 32

/* TU size used by the tests: 488 radio ticks = 1 sim system tick. */
#define TU_SIZE 488u

/*
 * PSDU offsets the fixtures give the simulated port. A port places the
 * PSDU behind its PHY header (2 octets on Bluetooth, 1 on IEEE
 * 802.15.4), so the oracle runs behind one too: at offset 0 the
 * psdu_offset term of the payload placement is unobservable. The
 * fixtures give the port a bufferSpaceMargin equal to that offset, so
 * it is also the margin a create's region holds.
 *
 * DEEP_PSDU_OFFSET is a margin past which the largest CorePacket the
 * default PHY admits no longer fits a pool slot.
 */
#define TEST_PSDU_OFFSET 8u
#define DEEP_PSDU_OFFSET 40u

/* The `max_data_len` the suite's CorePackets are created with. */
#define TEST_MAX_DATA_LEN 64u

/* `L + M + F` on the default fixture's PHY, which has no cipher and no
 * frame check sequence inside its PSDU: the Valid Range of `max_data_len`
 * ends at the PHY maximum less this. */
#define DEFAULT_FIXED ((uint16_t)RSTX_CORE_HDR_SIZE_MAX)

BUILD_ASSERT(DEEP_PSDU_OFFSET + RSTX_CORE_HDR_SIZE_MAX + TEST_MAX_DATA_LEN <=
	     RSTX_CORE_PACKET_BUF_SIZE,
	     "the deep fixture must still open the suite's CorePackets");

struct evt_rec {
	struct rstx_core_event evt[REC_MAX];
	unsigned int count;
};

struct ral_rec {
	struct rstx_ral_event evt[REC_MAX];
	unsigned int count;
};

static struct rstx_sim_config cfg;
static struct rstx_sim_ether ether;

static struct rstx_sim_node node_b;
static struct rstx_ral b_ral;
static struct rstx_core b_core;
static struct rstx_core_port b_core_port;
static struct evt_rec rec;

static struct rstx_sim_node node_a;
static struct rstx_ral a_ral;
static struct ral_rec arec;
static uint8_t a_buf[64];

/*
 * In-callback probe: one function run from inside the delivery of the
 * first event of the armed id. Every command settles its own state
 * before it reports it, and a client that issues a command from inside
 * the event is the only observer of that order - from outside the
 * callback, a pool slot claimed before the emission and one claimed
 * after it look the same.
 */
typedef void (*probe_fn_t)(struct rstx_core *core,
			   const struct rstx_core_event *event);

static struct {
	probe_fn_t fn;
	enum rstx_core_event_id on;
	int runs;
	struct rstx_core_packet *pkt; /* what the probe's create got */
	enum rstx_core_status status;
} probe;

static void probe_arm(enum rstx_core_event_id on, probe_fn_t fn)
{
	probe.fn = fn;
	probe.on = on;
	probe.runs = 0;
	probe.pkt = NULL;
	probe.status = RSTX_CORE_REJECTED; /* never a Packet_Create status */
}

static void probe_expect_ran(void)
{
	zassert_equal(probe.runs, 1, "the in-callback probe ran %d times",
		      probe.runs);
}

static void core_cb(struct rstx_core *c, const struct rstx_core_event *event,
		    void *user_data)
{
	struct evt_rec *r = user_data;

	zassert_true(r->count < REC_MAX, "core event recorder overflow");
	r->evt[r->count++] = *event;

	if (probe.fn != NULL && event->id == probe.on) {
		probe_fn_t fn = probe.fn;

		probe.fn = NULL; /* one shot, so a probe cannot recurse */
		probe.runs++;
		fn(c, event);
	}
}

/* Core takes over RAL event dispatch after rstx_core_init(). */
static void b_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(event);
	ARG_UNUSED(user_data);
}

static void a_ral_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		     void *user_data)
{
	struct ral_rec *rr = user_data;

	ARG_UNUSED(r);
	zassert_true(rr->count < REC_MAX, "ral event recorder overflow");
	rr->evt[rr->count++] = *event;
}

/*
 * A sink interposed on the one Core owns, forwarding every event on and
 * keeping the PacketBuffer of the last successful Buffer_Create. It is
 * how a co-resident RAL client learns which buffer a CorePacket wraps:
 * the RAL announces it in the create's end event, and `pb` is Core's
 * own field. Nothing here reads that field.
 *
 * It also counts the region commands' end events, with the status of
 * the last one, which is how the same client learns whether Core issued
 * a `RAL_Buffer_Configure_Regions` at all: every command the RAL runs
 * ends with an event through this sink, and a command never issued ends
 * with none.
 */
static rstx_ral_event_cb_t core_ral_sink;
static struct rstx_ral_packet_buffer *spied_pb;
static unsigned int spied_regions;
static enum rstx_ral_status spied_regions_status;

static void b_ral_spy(struct rstx_ral *r, const struct rstx_ral_event *event,
		      void *user_data)
{
	if (event->id == RSTX_RAL_EVT_BUFFER_CREATE_END &&
	    event->buffer_create_end.command_status == RSTX_RAL_SUCCESS) {
		spied_pb = event->buffer_create_end.packet_buffer;
	} else if (event->id == RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END) {
		spied_regions++;
		spied_regions_status =
			event->buffer_configure_regions_end.command_status;
	}
	core_ral_sink(r, event, user_data);
}

static void rec_clear(void)
{
	rec.count = 0;
}

/* Exactly one Core event since the last clear, of the given id. */
static const struct rstx_core_event *rec_only(enum rstx_core_event_id id)
{
	zassert_equal(rec.count, 1, "expected exactly one event, got %u",
		      rec.count);
	zassert_equal(rec.evt[0].id, id, "unexpected event id %d",
		      (int)rec.evt[0].id);
	return &rec.evt[0];
}

static const struct rstx_core_event *rec_last(enum rstx_core_event_id id)
{
	for (int i = (int)rec.count - 1; i >= 0; i--) {
		if (rec.evt[i].id == id) {
			return &rec.evt[i];
		}
	}
	return NULL;
}

static rstx_system_instant_t sys_now(void)
{
	return b_core_port.system_time_now(&b_core_port);
}

static struct rstx_core_packet *packet_create_cap(uint16_t max_data_len)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_ok(rstx_core_packet_create(&b_core, max_data_len),
		   "packet create failed");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status, RSTX_CORE_SUCCESS,
		      "packet create status %d",
		      (int)e->packet_create_end.command_status);
	zassert_not_null(e->packet_create_end.core_packet,
			 "created CorePacket");
	return e->packet_create_end.core_packet;
}

static struct rstx_core_packet *packet_create_ok(void)
{
	return packet_create_cap(TEST_MAX_DATA_LEN);
}

/* A create the Core under test refuses, with the status it ends with and
 * no CorePacket. */
static void packet_create_refused(uint16_t max_data_len,
				  enum rstx_core_status status)
{
	const struct rstx_core_event *e;

	rec_clear();
	zassert_true(rstx_core_packet_create(&b_core, max_data_len) < 0,
		     "a create of %u octets succeeded", max_data_len);
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status, status,
		      "a create of %u octets ended %d, expected %d",
		      max_data_len,
		      (int)e->packet_create_end.command_status, (int)status);
	zassert_is_null(e->packet_create_end.core_packet,
			"a refused create delivered a CorePacket");
}

/* Interpose the spy on the sink Core owns, so the RAL's buffer events are
 * seen by the test as a co-resident client would see them. */
static void spy_on(void)
{
	core_ral_sink = b_ral.event_cb;
	b_ral.event_cb = b_ral_spy;
	spied_pb = NULL;
}

static void spy_off(void)
{
	b_ral.event_cb = core_ral_sink;
}

static void packet_delete_expect(struct rstx_core_packet *pkt,
				 enum rstx_core_status status)
{
	const struct rstx_core_event *e;
	int ret;

	rec_clear();
	ret = rstx_core_packet_delete(&b_core, pkt);
	if (status == RSTX_CORE_SUCCESS) {
		zassert_ok(ret, "packet delete failed");
	} else {
		zassert_true(ret < 0, "packet delete return must be negative");
	}
	e = rec_only(RSTX_CORE_EVT_PACKET_DELETE_END);
	zassert_equal(e->packet_delete_end.command_status, status,
		      "packet delete status %d, expected %d",
		      (int)e->packet_delete_end.command_status, (int)status);
}

/* coreTuSize + TREF + one open timeframe; TREF 10 system ticks ahead
 * so the first slot start clears the RAL min_schedule_lead. */
static void b_open_timeframe(uint32_t duration_tu)
{
	zassert_ok(rstx_core_config_set(&b_core, RSTX_CORE_ATTR_TU_SIZE,
					TU_SIZE), "tu size set");
	zassert_ok(rstx_core_tref_set(&b_core, sys_now() + 10), "tref set");
	zassert_ok(rstx_core_schedule_timeframe(&b_core, duration_tu),
		   "schedule timeframe");
	rec_clear();
}

/*
 * Fresh ether, Core node "b" and bare RAL peer "a", with the simulated
 * port placing every PSDU at the given offset. The head room is also
 * the port's bufferSpaceMargin, as on a real port
 * (bufferSpaceMargin >= psdu_offset).
 */
/*
 * `psdu_fcs` is the frame check sequence the simulated PHY counts inside
 * its PSDU: 0 in every fixture but the one that asks what the create
 * floor makes of such a sequence, and otherwise the binding's whole
 * check field (rstx_sim_config::psdu_fcs_octets).
 */
/* A PHY maximum for the next world_init to bind, or 0 for the default. */
static uint16_t phy_max_override;

static void world_init_fcs(uint16_t psdu_offset, bool psdu_fcs)
{
	const struct rstx_ral_port *b_port;
	const struct rstx_ral_port *a_port;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = psdu_offset;
	cfg.buffer_space_margin = psdu_offset;
	cfg.psdu_fcs_octets = psdu_fcs ? cfg.crc_octets : 0U;
	if (phy_max_override != 0U) {
		cfg.phy_max_psdu_length = phy_max_override;
		phy_max_override = 0U;
	}
	rstx_sim_ether_init(&ether, &cfg);
	b_port = rstx_sim_node_init(&node_b, &ether);
	a_port = rstx_sim_node_init(&node_a, &ether);
	rstx_sim_core_port_init(&b_core_port, &ether);

	zassert_ok(rstx_ral_init(&b_ral, b_port, b_ral_cb, NULL), "b ral init");
	zassert_ok(rstx_core_init(&b_core, &b_ral, &b_core_port, core_cb, &rec),
		   "core init");
	zassert_ok(rstx_ral_state_wakeup(&b_ral), "b ral wakeup");

	arec.count = 0;
	zassert_ok(rstx_ral_init(&a_ral, a_port, a_ral_cb, &arec), "a ral init");
	zassert_ok(rstx_ral_state_wakeup(&a_ral), "a ral wakeup");

	rec_clear();
	arec.count = 0;
}

static void world_init(uint16_t psdu_offset)
{
	world_init_fcs(psdu_offset, false);
}

static void before_fn(void *fixture)
{
	ARG_UNUSED(fixture);

	memset(&probe, 0, sizeof(probe));
	world_init(TEST_PSDU_OFFSET);
}

ZTEST_SUITE(core_packet, NULL, NULL, before_fn, NULL, NULL);

/*
 * A create allocates a RAL PacketBuffer and associates it with the
 * CorePacket, one synchronous end event with SUCCESS and the
 * CorePacket; data_len starts at 0; data is a usable pointer inside the
 * associated buffer region (zero copy), placed where a payload of
 * `max_data_len` octets ends inside the buffer.
 */
ZTEST(core_packet, test_create_initial_state)
{
	struct rstx_core_packet *pkt;

	pkt = packet_create_ok();

	zassert_equal(pkt->data_len, 0, "created packet data_len %u",
		      pkt->data_len);
	zassert_not_null(pkt->data, "created packet data pointer");

	/* Usable payload region: write and read back. */
	for (int i = 0; i < 8; i++) {
		pkt->data[i] = (uint8_t)(0xA0 + i);
	}
	for (int i = 0; i < 8; i++) {
		zassert_equal(pkt->data[i], (uint8_t)(0xA0 + i),
			      "payload octet %d readback", i);
	}

	/* The `data` pointer is a sub-portion of the associated
	 * PacketBuffer memory. */
	zassert_not_null(pkt->pb, "associated PacketBuffer");
	zassert_true(pkt->data >= pkt->pb->buffer_data &&
		     pkt->data < pkt->pb->buffer_data + pkt->pb->buffer_size,
		     "data must lie inside the associated buffer region");

	/* And it begins within the PSDU, behind the LARGEST Core header
	 * the frame format allows (`L`), so a payload of `max_data_len`
	 * octets written through it reaches no octet past the buffer
	 * whatever header a transmission writes ahead of it; the
	 * transmission moves it behind its own header. The offset is the
	 * port's, not zero: the PSDU start is where the port put it, and a
	 * payload placed relative to the buffer start instead would land
	 * inside the head room a real PHY reserves. */
	zassert_true((uint16_t)(pkt->pb->psdu - pkt->pb->buffer_data) > 0,
		     "fixture must place the PSDU at a non-zero offset");
	zassert_equal_ptr(pkt->data, pkt->pb->psdu + RSTX_CORE_HDR_SIZE_MAX,
			  "payload must start one largest header past the "
			  "PSDU");
	zassert_true(pkt->data + TEST_MAX_DATA_LEN <=
		     pkt->pb->buffer_data + pkt->pb->buffer_size,
		     "a payload of max_data_len octets runs past the buffer");
}

/*
 * `max_data_len` is greater than 0 and at most
 * `PHY_MAX_PSDU_LENGTH - L - M - F`, and a create outside that range
 * ends with ERROR_INVALID_VALUE and no CorePacket before anything is
 * allocated: a co-resident client interposed on Core's RAL sink sees no
 * PacketBuffer created for it. Both ends of the range are read, the
 * bound itself opening a CorePacket. The default fixture's RAL has no
 * cipher, so `M` is 0, and its PSDU carries no frame check sequence, so
 * `F` is 0; `L` is the largest header the frame format allows, so a Core
 * computing the range from a narrower one accepts the octet past it.
 * That header is the drawn widths' sum - the Frame Control field's 2, a
 * destination PAN's 2 and an EXTENDED address's 8, the source's 2 and 8,
 * the TFC's 4, the TUC's 3 and `Aux Sec`'s 4 - which is 33 octets, so
 * the bound is read at 255 - 33.
 */
ZTEST(core_packet, test_create_refuses_a_max_data_len_outside_its_range)
{
	const uint16_t bound = (uint16_t)(b_ral.port->phy_max_psdu_length -
					  DEFAULT_FIXED);

	zassert_equal(DEFAULT_FIXED, 2U + 2U + 8U + 2U + 8U + 4U + 3U + 4U,
		      "L is not the largest header the drawn widths give");
	zassert_equal(b_ral.port->psdu_fcs_octets, 0);
	zassert_true(b_ral.port->crypto == NULL,
		     "the default fixture binds no cipher");
	spy_on();
	packet_create_refused(0U, RSTX_CORE_ERROR_INVALID_VALUE);
	packet_create_refused((uint16_t)(bound + 1U),
			      RSTX_CORE_ERROR_INVALID_VALUE);
	packet_create_refused(UINT16_MAX, RSTX_CORE_ERROR_INVALID_VALUE);
	zassert_is_null(spied_pb,
			"a create refused for its max_data_len asked the RAL "
			"for a PacketBuffer");
	(void)packet_create_cap(bound);
	zassert_not_null(spied_pb, "the bound did not open a CorePacket");
	spy_off();
}

/*
 * Core provides `L + max_data_len + F + bufferSpaceMargin` octets for
 * `buffer_data`, from a pool slot of `RSTX_CORE_PACKET_BUF_SIZE`
 * octets, and a region that does not fit the slot is space Core cannot
 * allocate: the create ends with ERROR_BUFFER_ALLOC_FAILED and no
 * CorePacket, and asks the RAL for nothing. Behind a margin of
 * DEEP_PSDU_OFFSET octets the largest region that fits opens a
 * CorePacket and one octet more is refused, although both capacities
 * are inside the Valid Range - so the margin is counted in the region
 * and the refusal is the slot's.
 */
ZTEST(core_packet, test_create_refuses_a_region_the_slot_cannot_hold)
{
	const uint16_t fits = (uint16_t)(RSTX_CORE_PACKET_BUF_SIZE -
					 RSTX_CORE_HDR_SIZE_MAX -
					 DEEP_PSDU_OFFSET);

	world_init(DEEP_PSDU_OFFSET);
	zassert_true(fits + 1U <= b_ral.port->phy_max_psdu_length -
				  DEFAULT_FIXED,
		     "the refused capacity must be inside the Valid Range");
	spy_on();
	packet_create_refused((uint16_t)(fits + 1U),
			      RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED);
	zassert_is_null(spied_pb,
			"the RAL was asked for a PacketBuffer Core could not "
			"provide the octets of");
	(void)packet_create_cap(fits);
	zassert_not_null(spied_pb, "the largest region did not open");
	spy_off();
}

/*
 * The frame check sequence a PHY counts inside its PSDU is `F` in both
 * the Valid Range and the region. On a PHY whose PSDU ends with a
 * two-octet FCS, `max_data_len` stops two octets short of where it stops
 * on one without, and behind the deep margin the largest region that fits
 * the slot is two octets less payload: at that capacity the create
 * succeeds and one octet more ends ERROR_BUFFER_ALLOC_FAILED, a capacity
 * a PSDU carrying no FCS still opens a CorePacket for.
 */
ZTEST(core_packet, test_the_create_counts_the_fcs_the_psdu_carries)
{
	const uint16_t fits = (uint16_t)(RSTX_CORE_PACKET_BUF_SIZE -
					 RSTX_CORE_HDR_SIZE_MAX - 2U -
					 DEEP_PSDU_OFFSET);
	const uint16_t bound = (uint16_t)(255U - DEFAULT_FIXED - 2U);

	world_init_fcs(TEST_PSDU_OFFSET, true);
	zassert_equal(b_ral.port->psdu_fcs_octets, 2);
	zassert_equal(b_ral.port->phy_max_psdu_length, 255U);
	packet_create_refused((uint16_t)(bound + 1U),
			      RSTX_CORE_ERROR_INVALID_VALUE);
	(void)packet_create_cap(bound);

	world_init_fcs(DEEP_PSDU_OFFSET, true);
	packet_create_refused((uint16_t)(fits + 1U),
			      RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED);
	(void)packet_create_cap(fits);

	/* The control: the same capacity opens where the PSDU carries no
	 * FCS. */
	world_init_fcs(DEEP_PSDU_OFFSET, false);
	(void)packet_create_cap((uint16_t)(fits + 1U));
}

/*
 * Creates succeed until the CorePacket pool
 * (CONFIG_READYSTX_PACKET_POOL_SIZE) is exhausted; the next create
 * ends with ERROR_BUFFER_ALLOC_FAILED.
 */
ZTEST(core_packet, test_pool_exhaustion)
{
	struct rstx_core_packet *pkt[CONFIG_READYSTX_PACKET_POOL_SIZE];
	const struct rstx_core_event *e;

	for (int i = 0; i < CONFIG_READYSTX_PACKET_POOL_SIZE; i++) {
		pkt[i] = packet_create_ok();
		for (int j = 0; j < i; j++) {
			zassert_true(pkt[i] != pkt[j],
				     "distinct CorePacket objects");
		}
	}

	rec_clear();
	zassert_true(rstx_core_packet_create(&b_core, TEST_MAX_DATA_LEN) < 0,
		     "create beyond pool size must fail");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status,
		      RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED,
		      "exhausted pool status %d",
		      (int)e->packet_create_end.command_status);
}

static void probe_packet_create(struct rstx_core *c,
				const struct rstx_core_event *event)
{
	ARG_UNUSED(event);
	(void)rstx_core_packet_create(c, TEST_MAX_DATA_LEN);
	zassert_true(rec.count > 0, "nested create emitted no event");
	zassert_equal(rec.evt[rec.count - 1].id,
		      RSTX_CORE_EVT_PACKET_CREATE_END,
		      "nested create emitted the wrong event");
	probe.status = rec.evt[rec.count - 1].packet_create_end.command_status;
	probe.pkt = rec.evt[rec.count - 1].packet_create_end.core_packet;
}

/*
 * A create claims its pool slot before it reports the CorePacket, so a
 * create issued from inside the create end event - the first moment a
 * client holds the object - gets a DIFFERENT one. Reporting first hands
 * one slot to two owners, and the second create re-initializes the
 * payload region the first owner is already writing into.
 */
ZTEST(core_packet, test_create_from_create_callback)
{
	const struct rstx_core_event *outer;
	struct rstx_core_packet *pkt;

	probe_arm(RSTX_CORE_EVT_PACKET_CREATE_END, probe_packet_create);

	rec_clear();
	zassert_ok(rstx_core_packet_create(&b_core, TEST_MAX_DATA_LEN),
		   "packet create failed");
	probe_expect_ran();
	zassert_equal(rec.count, 2,
		      "expected the outer and the nested create end event");

	outer = &rec.evt[0];
	zassert_equal(outer->id, RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(outer->packet_create_end.command_status,
		      RSTX_CORE_SUCCESS);
	pkt = outer->packet_create_end.core_packet;
	zassert_not_null(pkt);

	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "nested create status %d", (int)probe.status);
	zassert_not_null(probe.pkt);
	zassert_true(pkt != probe.pkt,
		     "one pool slot handed out twice: the create reported its "
		     "CorePacket before claiming the slot");
	zassert_true(pkt->data != probe.pkt->data,
		     "two CorePackets sharing one payload region");
}

/*
 * The delete releases the slot before it reports that it did, so a
 * create issued from inside the delete end event gets the released
 * CorePacket back. Exhausting the pool first is what makes the release
 * observable: with every slot live, the only slot a create can succeed
 * on is the one this delete just gave up.
 */
ZTEST(core_packet, test_create_from_delete_callback)
{
	struct rstx_core_packet *pkt[CONFIG_READYSTX_PACKET_POOL_SIZE];
	const struct rstx_core_event *e;

	for (int i = 0; i < CONFIG_READYSTX_PACKET_POOL_SIZE; i++) {
		pkt[i] = packet_create_ok();
	}
	rec_clear();
	zassert_true(rstx_core_packet_create(&b_core, TEST_MAX_DATA_LEN) < 0,
		     "create succeeded with every pool slot live");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status,
		      RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED);

	probe_arm(RSTX_CORE_EVT_PACKET_DELETE_END, probe_packet_create);

	rec_clear();
	zassert_ok(rstx_core_packet_delete(&b_core, pkt[1]), "delete failed");
	probe_expect_ran();
	zassert_equal(rec.count, 2,
		      "expected the delete and the nested create end event");
	zassert_equal(rec.evt[0].id, RSTX_CORE_EVT_PACKET_DELETE_END);
	zassert_equal(rec.evt[0].packet_delete_end.command_status,
		      RSTX_CORE_SUCCESS);

	zassert_equal(probe.status, RSTX_CORE_SUCCESS,
		      "the deleted slot was still live at the delete's own end "
		      "event (nested create status %d)", (int)probe.status);
	zassert_equal_ptr(probe.pkt, pkt[1],
			  "a slot other than the deleted one came back");
	zassert_equal(probe.pkt->data_len, 0,
		      "the reused CorePacket kept a stale data_len");
}

/*
 * Delete succeeds with one synchronous end event and releases the
 * underlying buffer so the slot is reusable (create/delete cycles
 * beyond the pool capacity keep succeeding); delete of a pointer that
 * is not a live CorePacket of this instance ends with
 * ERROR_PACKET_NOT_FOUND.
 */
ZTEST(core_packet, test_delete_reuse_and_not_found)
{
	struct rstx_core_packet *pkt[CONFIG_READYSTX_PACKET_POOL_SIZE];
	struct rstx_core_packet *fresh;
	struct rstx_core_packet never_created;

	for (int i = 0; i < CONFIG_READYSTX_PACKET_POOL_SIZE; i++) {
		pkt[i] = packet_create_ok();
	}

	/* Released slot is immediately reusable. */
	packet_delete_expect(pkt[1], RSTX_CORE_SUCCESS);
	fresh = packet_create_ok();
	zassert_not_null(fresh, "create after delete");

	/* Already-deleted and never-created pointers are not valid
	 * CorePackets. */
	packet_delete_expect(fresh, RSTX_CORE_SUCCESS);
	packet_delete_expect(fresh, RSTX_CORE_ERROR_PACKET_NOT_FOUND);
	memset(&never_created, 0, sizeof(never_created));
	packet_delete_expect(&never_created, RSTX_CORE_ERROR_PACKET_NOT_FOUND);

	/* Create/delete cycles beyond the total pool capacity keep
	 * succeeding: the RAL buffer space is really released. */
	for (int i = 0; i < 2 * CONFIG_READYSTX_PACKET_POOL_SIZE; i++) {
		struct rstx_core_packet *p = packet_create_ok();

		packet_delete_expect(p, RSTX_CORE_SUCCESS);
	}
}

/*
 * When the RAL itself cannot allocate the PacketBuffer - a
 * co-resident RAL client on the Core's own RAL instance holds enough
 * of the shared GPPB pool - the create end event carries
 * ERROR_BUFFER_ALLOC_FAILED with no CorePacket, although the
 * Core-level pool still has free slots. Releasing one RAL buffer
 * makes create succeed again.
 */
ZTEST(core_packet, test_create_ral_alloc_failure)
{
	static uint8_t bare_mem[3][40];
	struct rstx_ral_packet_buffer *bare[3];
	rstx_ral_event_cb_t prev_cb = b_ral.event_cb;
	void *prev_ud = b_ral.user_data;
	const struct rstx_core_event *e;

	BUILD_ASSERT(CONFIG_READYSTX_PACKET_POOL_SIZE == 4,
		     "test sized against the default pool of 4 vs 6 RAL slots");

	/* A co-resident RAL client occupies 3 of the 6 RAL pool slots
	 * (recording sink swapped in for the direct RAL calls, the same
	 * pattern the bcast start sequence uses at the Core level). */
	b_ral.event_cb = a_ral_cb;
	b_ral.user_data = &arec;
	for (int i = 0; i < 3; i++) {
		arec.count = 0;
		zassert_ok(rstx_ral_buffer_create(&b_ral,
					RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					bare_mem[i], sizeof(bare_mem[i])),
			   "bare buffer create %d", i);
		zassert_equal(arec.evt[arec.count - 1].id,
			      RSTX_RAL_EVT_BUFFER_CREATE_END, "create end %d", i);
		bare[i] = arec.evt[arec.count - 1].buffer_create_end.packet_buffer;
		zassert_not_null(bare[i], "bare packet buffer %d", i);
	}
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;

	/* Three Core creates take the remaining RAL slots. */
	for (int i = 0; i < 3; i++) {
		(void)packet_create_ok();
	}

	/* Core slot 4 is free, but the RAL cannot allocate. */
	rec_clear();
	zassert_true(rstx_core_packet_create(&b_core, TEST_MAX_DATA_LEN) < 0,
		     "create must fail when the RAL pool is exhausted");
	e = rec_only(RSTX_CORE_EVT_PACKET_CREATE_END);
	zassert_equal(e->packet_create_end.command_status,
		      RSTX_CORE_ERROR_BUFFER_ALLOC_FAILED,
		      "RAL allocation failure status %d",
		      (int)e->packet_create_end.command_status);
	zassert_is_null(e->packet_create_end.core_packet,
			"no CorePacket on allocation failure");

	/* Releasing one RAL buffer unblocks the create. */
	b_ral.event_cb = a_ral_cb;
	b_ral.user_data = &arec;
	arec.count = 0;
	zassert_ok(rstx_ral_buffer_delete(&b_ral, bare[0]),
		   "bare buffer delete");
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;

	(void)packet_create_ok();
}

/*
 * Read strictly, delete releases the PacketBuffer back to the RAL, not
 * merely back to the CorePacket that held it. The distinction is
 * invisible to Core alone - a slot that keeps its buffer serves its
 * own next create just as well - and shows only against a co-resident
 * RAL client: with the shared GPPB pool full, deleting one CorePacket
 * must let that client allocate.
 */
ZTEST(core_packet, test_delete_returns_the_buffer_to_the_ral)
{
	static uint8_t bare_mem[2][40];
	struct rstx_ral_packet_buffer *bare[2];
	rstx_ral_event_cb_t prev_cb = b_ral.event_cb;
	void *prev_ud = b_ral.user_data;
	struct rstx_core_packet *pkt[CONFIG_READYSTX_PACKET_POOL_SIZE];

	BUILD_ASSERT(CONFIG_READYSTX_PACKET_POOL_SIZE == 4,
		     "test sized against the default pool of 4 vs 6 RAL slots");

	/* Four CorePackets and two bare buffers fill the RAL pool. */
	for (int i = 0; i < CONFIG_READYSTX_PACKET_POOL_SIZE; i++) {
		pkt[i] = packet_create_ok();
	}
	b_ral.event_cb = a_ral_cb;
	b_ral.user_data = &arec;
	for (int i = 0; i < 2; i++) {
		arec.count = 0;
		zassert_ok(rstx_ral_buffer_create(&b_ral,
					RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					bare_mem[i], sizeof(bare_mem[i])),
			   "bare buffer create %d", i);
		bare[i] = arec.evt[arec.count - 1].buffer_create_end.packet_buffer;
		zassert_not_null(bare[i], "bare packet buffer %d", i);
	}

	/* The pool is full: the co-resident client cannot allocate. */
	arec.count = 0;
	zassert_true(rstx_ral_buffer_create(&b_ral,
					    RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					    bare_mem[0], sizeof(bare_mem[0])) < 0,
		     "RAL pool must be exhausted here");
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;

	packet_delete_expect(pkt[2], RSTX_CORE_SUCCESS);

	/* The released slot is the RAL's again. */
	b_ral.event_cb = a_ral_cb;
	b_ral.user_data = &arec;
	arec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&b_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  bare_mem[0], sizeof(bare_mem[0])),
		   "deleted CorePacket did not release its PacketBuffer");
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;
}

/*
 * The delete releases the PacketBuffer through the Buffer Manager and
 * reports SUCCESS whatever the Buffer Manager answers. One that answers
 * ERROR_BUFFER_NOT_FOUND holds nothing to give back, so the CorePacket
 * goes and the command succeeds; keeping it alive would make it
 * permanently undeletable, since no later attempt can make a buffer the
 * RAL has forgotten reappear.
 *
 * The state is reached through the co-resident client the create's end
 * event told about the buffer: it deletes the buffer at the RAL, which
 * this binding permits, and Core's own in-use test reads Core's schedule
 * and so says nothing about it.
 *
 * Two things discriminate it: the status, and that the CorePacket is
 * GONE afterwards - a second delete is answered PACKET_NOT_FOUND rather
 * than repeating the success.
 */
ZTEST(core_packet, test_delete_the_ral_does_not_know_completes)
{
	rstx_ral_event_cb_t prev_cb = b_ral.event_cb;
	void *prev_ud = b_ral.user_data;
	struct rstx_core_packet *pkt;

	core_ral_sink = b_ral.event_cb;
	spied_pb = NULL;
	b_ral.event_cb = b_ral_spy;
	pkt = packet_create_ok();
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;
	zassert_not_null(spied_pb, "the create must announce its buffer");

	/* The co-resident client deletes the buffer out from under Core.
	 * Nothing holds an operation on it, so the RAL deletes it and
	 * the next release Core asks for finds no such instance. */
	b_ral.event_cb = a_ral_cb;
	b_ral.user_data = &arec;
	arec.count = 0;
	zassert_ok(rstx_ral_buffer_delete(&b_ral, spied_pb),
		   "the co-resident client's own delete must succeed");
	b_ral.event_cb = prev_cb;
	b_ral.user_data = prev_ud;

	packet_delete_expect(pkt, RSTX_CORE_SUCCESS);

	/* Gone: the slot went back, so the same packet is now unknown. */
	packet_delete_expect(pkt, RSTX_CORE_ERROR_PACKET_NOT_FOUND);
}

/*
 * A CorePacket associated to an accepted TX action is in use; delete
 * during the open TX lifecycle ends with ERROR_PACKET_IN_USE, and
 * succeeds once the TX end event closed the lifecycle (the commit is
 * released). Nothing else ends the CorePacket's association with its
 * PacketBuffer: a completed action leaves the packet live and reusable
 * until it is deleted.
 *
 * Both the submitted action and one queued behind it: Core's own test
 * reads Core's schedule and reaches every accepted action, submitted to
 * the RAL or not, and it alone decides both refusals - the Buffer
 * Manager would delete either buffer at once.
 */
ZTEST(core_packet, test_delete_in_use_tx)
{
	struct rstx_core_packet *pkt;
	struct rstx_core_packet *queued;
	const struct rstx_core_event *e;

	b_open_timeframe(1024);
	pkt = packet_create_ok();
	pkt->data[0] = 0x5A;
	pkt->data_len = 1;

	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&b_core, 66, pkt, NULL), "schedule tx");
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "tx action accepted");

	/* A second action, behind the head and so not submitted: the RAL
	 * has never seen its buffer. */
	queued = packet_create_ok();
	queued->data[0] = 0xA5;
	queued->data_len = 1;
	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&b_core, 66, queued, NULL),
		   "schedule queued tx");
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "queued tx action accepted");
	packet_delete_expect(queued, RSTX_CORE_ERROR_PACKET_IN_USE);

	packet_delete_expect(pkt, RSTX_CORE_ERROR_PACKET_IN_USE);

	/* TX slot starts at TREF (radio ~4880); frame of 6 PSDU octets
	 * plus CRC is off the air well before 10000 ticks. */
	rec_clear();
	rstx_sim_advance(&ether, 10000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(e, "tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "tx end status %d",
		      (int)e->schedule_tx_end.command_status);

	packet_delete_expect(pkt, RSTX_CORE_SUCCESS);
}

/*
 * A CorePacket bound to a pending RX action is in use; delete ends with
 * ERROR_PACKET_IN_USE until the RX lifecycle closes (here by detection
 * timeout), then succeeds - and the close itself releases nothing: the
 * association lasts until the deletion.
 */
ZTEST(core_packet, test_delete_in_use_rx)
{
	struct rstx_core_packet *pkt;
	const struct rstx_core_event *e;

	b_open_timeframe(1024);
	pkt = packet_create_ok();

	rec_clear();
	zassert_ok(rstx_core_schedule_rx(&b_core, 66, pkt, false, NULL),
		   "schedule rx");
	e = rec_only(RSTX_CORE_EVT_COMMAND_STATUS);
	zassert_equal(e->command_status.command_status, RSTX_CORE_ACCEPTED,
		      "rx action accepted");

	packet_delete_expect(pkt, RSTX_CORE_ERROR_PACKET_IN_USE);

	/* Nothing on the ether: the guarded RX times out at
	 * slot start + guard + detection interval (< 10000 ticks). */
	rec_clear();
	rstx_sim_advance(&ether, 10000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "rx end event");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "rx end status %d",
		      (int)e->schedule_rx_end.command_status);

	packet_delete_expect(pkt, RSTX_CORE_SUCCESS);
}

/*
 * The transmitted PSDU is the Core header followed by the payload: the
 * Frame Control field of an unprotected, unaddressed frame carrying both
 * time fields, a four-octet LE timeframe counter, a three-octet LE TUC
 * equal to the slot's PTA position, no `Aux Sec`, which an unprotected
 * frame does not carry, and the payload at psdu_offset + 9, which is
 * where it can only be if no destination PAN was written for a frame
 * that names no destination - the absent half of that field's rule,
 * whose present half is core_exec/test_tx_addressed_short. The
 * octet-by-octet assertions are what pins the serialization order: the
 * Frame Control field's low bits in the first octet on air, and the TUC
 * least significant octet first at a value that tells the two orders
 * apart. The asserted Frame Control value also pins Security Enabled and
 * Aux Sec Present clear on a frame no protection covers. The PTA appears
 * on air at TREF + slot_start_TUC * coreTuSize (slot timing governed by
 * coreTuSize), verified by a raw RAL-level RX on peer node "a".
 */
ZTEST(core_packet, test_tx_wire_format)
{
	struct rstx_core_packet *pkt;
	struct rstx_ral_packet_buffer *a_pb = NULL;
	struct rstx_ral_rx_params rxp;
	const struct rstx_core_event *e;
	const struct rstx_ral_event *re;
	const uint8_t *psdu;
	uint64_t exp_pta;

	/* Peer node "a": raw scan RX at RAL level. */
	arec.count = 0;
	zassert_ok(rstx_ral_buffer_create(&a_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  a_buf, sizeof(a_buf)),
		   "a buffer create");
	zassert_equal(arec.evt[arec.count - 1].id,
		      RSTX_RAL_EVT_BUFFER_CREATE_END, "a buffer create end");
	a_pb = arec.evt[arec.count - 1].buffer_create_end.packet_buffer;
	zassert_not_null(a_pb, "a packet buffer");
	/* The partition a RAL binding no cipher realises, the whole PSDU
	 * plain: a reception into a buffer with none is rejected. */
	zassert_ok(rstx_ral_buffer_configure_regions(
			   &a_ral, a_pb,
			   (uint16_t)(a_pb->buffer_size - (uint16_t)(a_pb->psdu - a_pb->buffer_data) -
				      a_ral.port->psdu_fcs_octets),
			   0,
			   (uint16_t)(a_pb->buffer_size - (uint16_t)(a_pb->psdu - a_pb->buffer_data))),
		   "a plain partition");

	/* The window covers the frame: a scan's PTA is judged against it
	 * as any reception's is. */
	memset(&rxp, 0, sizeof(rxp));
	rxp.packet = a_pb;
	/* Declared at the buffer's whole PSDU room, the largest PSDU the
	 * reception may deliver. */
	a_pb->psdu_length = (uint16_t)(a_pb->buffer_size - (uint16_t)(a_pb->psdu - a_pb->buffer_data));
	rxp.rx_min_at = rstx_sim_now(&ether) + 1000;
	rxp.rx_max_at = rxp.rx_min_at + (1ull << 32);
	rxp.frame_timeout = 0;
	rxp.scan = true;
	zassert_ok(rstx_ral_rx_schedule(&a_ral, &rxp), "a scan rx schedule");

	/* Core node "b": skip 66 TU, then TX 66 TU. The TX slot starts
	 * at TUC 66, so the header must carry TUC 66. */
	b_open_timeframe(1024);
	zassert_ok(rstx_core_schedule_skip(&b_core, 66, false), "skip");
	pkt = packet_create_ok();
	pkt->data[0] = 0xDE;
	pkt->data[1] = 0xAD;
	pkt->data_len = 2;
	rec_clear();
	zassert_ok(rstx_core_schedule_tx(&b_core, 66, pkt, NULL), "schedule tx");

	rstx_sim_advance(&ether, 60000);

	e = rec_last(RSTX_CORE_EVT_SCHEDULE_TX_END);
	zassert_not_null(e, "tx end event");
	zassert_equal(e->schedule_tx_end.command_status, RSTX_CORE_SUCCESS,
		      "tx end status");

	re = NULL;
	for (int i = (int)arec.count - 1; i >= 0; i--) {
		if (arec.evt[i].id == RSTX_RAL_EVT_RX_SCHEDULE_END) {
			re = &arec.evt[i];
			break;
		}
	}
	zassert_not_null(re, "a rx end event");
	zassert_equal(re->rx_schedule_end.command_status, RSTX_RAL_SUCCESS,
		      "a rx status %d",
		      (int)re->rx_schedule_end.command_status);

	/* Slot timing: PTA at TREF + 66 * coreTuSize. TREF was set 10
	 * system ticks ahead of system 0; the capture is accurate to
	 * one system tick (488 radio ticks). */
	exp_pta = (uint64_t)10 * cfg.radio_ticks_per_system_tick +
		  66ull * TU_SIZE;
	zassert_within(re->rx_schedule_end.t_rx, exp_pta,
		       cfg.radio_ticks_per_system_tick,
		       "PTA within one system tick of the slot start");

	/* Wire format. */
	zassert_equal(a_pb->psdu_length, RSTX_CORE_HDR_SIZE_TFC_TUC + 2,
		      "psdu length %u", a_pb->psdu_length);
	psdu = a_pb->psdu;
	zassert_equal(psdu[0], RSTX_CORE_HDR_FC_TFC_TUC & 0xffu,
		      "frame control LE octet 0");
	zassert_equal(psdu[1], RSTX_CORE_HDR_FC_TFC_TUC >> 8,
		      "frame control LE octet 1");
	/* Bit 3 Security Enabled and bit 7 Aux Sec Present, both clear on
	 * a frame no protection covers. */
	zassert_equal(psdu[0] & 0x88u, 0u,
		      "an unprotected frame sets Security Enabled or Aux Sec "
		      "Present: 0x%02x", psdu[0]);
	zassert_equal(psdu[2], 0, "timeframe counter LE octet 0");
	zassert_equal(psdu[3], 0, "timeframe counter LE octet 1");
	zassert_equal(psdu[4], 0, "timeframe counter LE octet 2");
	zassert_equal(psdu[5], 0, "timeframe counter LE octet 3");
	zassert_equal(psdu[6], 66, "TUC LE octet 0");
	zassert_equal(psdu[7], 0, "TUC LE octet 1");
	zassert_equal(psdu[8], 0, "TUC LE octet 2");
	zassert_equal(psdu[9], 0xDE, "payload octet 0");
	zassert_equal(psdu[10], 0xAD, "payload octet 1");
}

/* Where a Core packet's first region ends: the largest PSDU a reception
 * may deliver, less a frame check sequence the PHY counts inside it. */
static uint16_t declared_plain(const struct rstx_core_packet *pkt)
{
	const struct rstx_ral_port *port = b_ral.port;
	uint16_t room = (uint16_t)(pkt->pb->buffer_size -
				   port->buffer_space_margin);
	uint16_t psdu = (room < port->phy_max_psdu_length) ?
				room : port->phy_max_psdu_length;

	return (uint16_t)(psdu - port->psdu_fcs_octets);
}

/* A reception on the packet that concludes with nothing detected: its
 * declaration is the partition standing afterwards. */
static void receive_nothing(struct rstx_core_packet *pkt)
{
	const struct rstx_core_event *e;

	b_open_timeframe(1024);
	rec_clear();
	zassert_ok(rstx_core_schedule_rx(&b_core, 66, pkt, false, NULL),
		   "schedule rx");
	rstx_sim_advance(&ether, 10000);
	e = rec_last(RSTX_CORE_EVT_SCHEDULE_RX_END);
	zassert_not_null(e, "the reception did not conclude");
	zassert_equal(e->schedule_rx_end.command_status,
		      RSTX_CORE_ERROR_DETECTION_TIMEOUT,
		      "the reception ended %d",
		      (int)e->schedule_rx_end.command_status);
}

/* The first region ends exactly at `plain`, and nothing is claimed to be
 * protected: the other two regions are empty. Asserted through the RAL's
 * own commands rather than through the instance's fields: an
 * unconfigured buffer refuses region-relative addressing, so a command
 * that succeeds is the declaration being there. */
static void expect_clear_partition(struct rstx_core_packet *pkt,
				   uint16_t plain)
{
	zassert_ok(rstx_ral_buffer_mark_touched(&b_ral, pkt->pb,
						RSTX_RAL_BUFFER_REGION_UNSECURED,
						0, plain),
		   "the reception left the packet without a partition");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &b_ral, pkt->pb, RSTX_RAL_BUFFER_REGION_UNSECURED,
			     0, (uint16_t)(plain + 1)) < 0,
		     "BUFFER_REGION_UNSECURED reaches past the declared PSDU");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &b_ral, pkt->pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
			     0, 1) < 0,
		     "a Core packet claims authenticated octets");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &b_ral, pkt->pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED,
			     0, 1) < 0,
		     "a Core packet claims encrypted octets");
}

/*
 * A CorePacket arrives with no partition declared, and a reception on
 * it declares the wholly plain one, at the largest PSDU the reception
 * may deliver - what the buffer holds behind the RAL's
 * `bufferSpaceMargin`, which is `L + max_data_len + F` and not a pool
 * slot's room: the PSDU a CorePacket created for `max_data_len` octets
 * accepts. Declaring it is how this stack states at the interface that
 * no octet of a Core PSDU is authenticated or encrypted, and declaring
 * it before the action is what the Buffer Manager's ordering asks.
 */
ZTEST(core_packet, test_a_reception_declares_an_unprotected_partition)
{
	struct rstx_core_packet *pkt = packet_create_ok();

	zassert_not_null(pkt->pb, "associated PacketBuffer");
	zassert_true((uint16_t)(pkt->pb->psdu - pkt->pb->buffer_data) > 0,
		     "fixture must place the PSDU at a non-zero offset");
	zassert_true(rstx_ral_buffer_mark_touched(
			     &b_ral, pkt->pb, RSTX_RAL_BUFFER_REGION_UNSECURED,
			     0, 1) < 0,
		     "the create declared a partition");
	receive_nothing(pkt);
	expect_clear_partition(pkt, declared_plain(pkt));
	zassert_equal(declared_plain(pkt),
		      (uint16_t)(RSTX_CORE_HDR_SIZE_MAX + TEST_MAX_DATA_LEN),
		      "the reception was declared for %u octets",
		      declared_plain(pkt));
}

/*
 * The PHY term of the `max_data_len` range. A PHY whose maximum PSDU
 * is short bounds `max_data_len` by itself less `L`: one octet past
 * ends ERROR_INVALID_VALUE, and the largest CorePacket it admits
 * declares a reception of exactly the PHY's maximum - what its buffer
 * holds behind the margin, which the range kept inside the PHY.
 */
ZTEST(core_packet, test_a_short_phy_bounds_max_data_len)
{
	struct rstx_core_packet *pkt;
	const uint16_t phy = (uint16_t)(RSTX_CORE_HDR_SIZE_MAX + 5U);

	phy_max_override = phy;
	world_init(TEST_PSDU_OFFSET);
	zassert_equal(b_ral.port->phy_max_psdu_length, phy);
	packet_create_refused(6U, RSTX_CORE_ERROR_INVALID_VALUE);
	pkt = packet_create_cap(5U);
	receive_nothing(pkt);
	expect_clear_partition(pkt, phy);
}
