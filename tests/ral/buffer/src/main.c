/*
 * ReadySTX spec conformance: RAL Buffer Manager and PacketBuffer
 *
 * GPPB-only binding: TCPB creation fails, TCPB capacity is 0, and
 * Ensure_Available and Mark_Touched move no octets. Their VALIDATION is
 * not a no-op: the range bounds, the region a range names and the
 * ownership of the octets it covers decide the terminal status. Events
 * are recorded from the synchronous callback.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

#define REC_MAX 32

static struct rstx_sim_ether ether;
static struct rstx_sim_node node;
static struct rstx_ral ral;

static struct {
	struct rstx_ral_event events[REC_MAX];
	int count;
} rec;

/*
 * In-callback probe: one function run from inside the delivery of the
 * first event of the armed id. Every command settles its own state
 * before it reports it, and a re-entrant client is the only observer of
 * that order - from outside the callback, a pool slot taken before the
 * emission and one taken after it look the same.
 */
typedef void (*probe_fn_t)(struct rstx_ral *ral,
			   const struct rstx_ral_event *event);

static struct {
	probe_fn_t fn;
	enum rstx_ral_event_id on;
	int runs;
	struct rstx_ral_packet_buffer *pb; /* what the probe's command got */
	enum rstx_ral_status status;
	uint8_t *data; /* region the probe creates over */
	uint16_t size;
} probe;

static void probe_arm(enum rstx_ral_event_id on, probe_fn_t fn)
{
	probe.fn = fn;
	probe.on = on;
	probe.runs = 0;
	probe.pb = NULL;
	probe.status = RSTX_RAL_FAILURE;
}

static void probe_expect_ran(void)
{
	zassert_equal(probe.runs, 1, "the in-callback probe ran %d times",
		      probe.runs);
}

static void record_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		      void *user_data)
{
	ARG_UNUSED(user_data);

	zassert_true(rec.count < REC_MAX, "event recorder overflow");
	rec.events[rec.count++] = *event;

	if (probe.fn != NULL && event->id == probe.on) {
		probe_fn_t fn = probe.fn;

		probe.fn = NULL; /* one shot, so a probe cannot recurse */
		probe.runs++;
		fn(r, event);
	}
}

/* Create a GPPB and keep what the RAL handed back, without asserting:
 * the tests that arm this are about what the nested create RECEIVES. */
static void probe_create(struct rstx_ral *r, const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	(void)rstx_ral_buffer_create(r, RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
				     probe.data, probe.size);
	zassert_true(rec.count > 0, "nested create emitted no event");
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_BUFFER_CREATE_END,
		      "nested create emitted the wrong event");
	probe.status = rec.events[rec.count - 1].buffer_create_end.command_status;
	probe.pb = rec.events[rec.count - 1].buffer_create_end.packet_buffer;
}

static const struct rstx_ral_event *expect_only(int base,
						enum rstx_ral_event_id id)
{
	zassert_equal(rec.count, base + 1, "expected exactly one event, got %d",
		      rec.count - base);
	zassert_equal((int)rec.events[base].id, (int)id, "unexpected event id");
	return &rec.events[base];
}

/* Buffer_Create (GPPB) expecting SUCCESS; returns the instance.
 * End event synchronous, SUCCESS, carries the instance. */
static struct rstx_ral_packet_buffer *create_gppb(uint8_t *data, uint16_t size)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_buffer_create(&ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  data, size));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status, (int)RSTX_RAL_SUCCESS);
	zassert_not_null(evt->buffer_create_end.packet_buffer);
	return evt->buffer_create_end.packet_buffer;
}

/*
 * The longest PSDU a declaration on this buffer fits: its size less the
 * bufferSpaceMargin this RAL serves. Read through the Configuration
 * Service, so it asks an idle RAL.
 */
static uint16_t fit_of(const struct rstx_ral_packet_buffer *pb)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN));
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_true(evt->conf_get_end.value <= pb->buffer_size);
	return (uint16_t)(pb->buffer_size - evt->conf_get_end.value);
}

/*
 * Declare the partition a RAL binding no cipher realises: the plain
 * region is the whole PSDU less its frame check sequence, at the
 * longest PSDU the buffer fits. A schedule on a buffer with no
 * partition is rejected, so a test that schedules one declares it
 * first; the declared length stands in for no frame, since without a
 * cipher nothing translates a boundary against it.
 */
static void plain_partition(struct rstx_ral_packet_buffer *pb)
{
	uint16_t room = fit_of(pb);
	int base = rec.count;
	const struct rstx_ral_event *evt;

	/* No schedule takes a PSDU past the PHY's maximum, so no
	 * partition a test schedules on names one. */
	if (room > ral.port->phy_max_psdu_length) {
		room = ral.port->phy_max_psdu_length;
	}
	zassert_ok(rstx_ral_buffer_configure_regions(
		&ral, pb, (uint16_t)(room - ral.port->psdu_fcs_octets), 0,
		room));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_equal((int)evt->buffer_configure_regions_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	pb->psdu_length = 0;
}

/* A GPPB carrying that partition, for a test that schedules on it. */
static struct rstx_ral_packet_buffer *create_plain(uint8_t *data,
						  uint16_t size)
{
	struct rstx_ral_packet_buffer *pb = create_gppb(data, size);

	plain_partition(pb);
	return pb;
}

static void ensure_region_expect(struct rstx_ral_packet_buffer *pb,
				 enum rstx_ral_buffer_region addressing_mode,
				 uint16_t from, uint16_t to,
				 enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_buffer_ensure_available(&ral, pb, addressing_mode, from, to);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal((int)evt->buffer_ensure_available_end.command_status, (int)status,
		      "ensure addressing_mode %d [%u, %u)", (int)addressing_mode, from, to);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
}

static void ensure_expect(struct rstx_ral_packet_buffer *pb, uint16_t from,
			  uint16_t to, enum rstx_ral_status status)
{
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, from, to,
			     status);
}

static void touch_region_expect(struct rstx_ral_packet_buffer *pb,
				enum rstx_ral_buffer_region addressing_mode,
				uint16_t from, uint16_t to,
				enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_buffer_mark_touched(&ral, pb, addressing_mode, from, to);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_MARK_TOUCHED_END);
	zassert_equal((int)evt->buffer_mark_touched_end.command_status, (int)status,
		      "touch addressing_mode %d [%u, %u)", (int)addressing_mode, from, to);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
}

static void touch_expect(struct rstx_ral_packet_buffer *pb, uint16_t from,
			 uint16_t to, enum rstx_ral_status status)
{
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, from, to,
			    status);
}

static void delete_expect(struct rstx_ral_packet_buffer *pb,
			  enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_buffer_delete(&ral, pb);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_DELETE_END);
	zassert_equal((int)evt->buffer_delete_end.command_status, (int)status);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
}

/* Configure_Regions expecting a given status; returns the end event. */
static const struct rstx_ral_event *
configure_expect(struct rstx_ral_packet_buffer *pb, uint16_t region_unsecured_size,
		 uint16_t region_authenticated_size, uint16_t psdu_length,
		 enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_buffer_configure_regions(&ral, pb, region_unsecured_size,
						    region_authenticated_size, psdu_length);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CONFIGURE_REGIONS_END);
	zassert_equal((int)evt->buffer_configure_regions_end.command_status,
		      (int)status, "configure(%u, %u, %u)", region_unsecured_size,
		      region_authenticated_size, psdu_length);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
	return evt;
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

	rstx_sim_config_default(&cfg);
	/* nontrivial PSDU placement: headroom 2 of a 4-octet margin */
	cfg.psdu_offset = 2;
	cfg.buffer_space_margin = 4;

	memset(&probe, 0, sizeof(probe));
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&ral, port, record_cb, NULL));
	/* a fresh RAL is in SLEEP; scheduling requires IDLE */
	zassert_ok(rstx_ral_state_wakeup(&ral));
	rec.count = 0;
}

ZTEST_SUITE(ral_buffer, NULL, suite_setup, suite_before, NULL, NULL);

/*
 * Creating a GPPB succeeds and the returned instance carries the
 * PacketBuffer members, its `psdu` reference a pointer to where the
 * port places the PSDU inside `buffer_data`, which lies within the
 * bufferSpaceMargin contract. */
ZTEST(ral_buffer, test_create_gppb)
{
	static uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));

	zassert_equal(pb->buffer_type,
		      (uint8_t)RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE);
	/* GPPB data is held in RAM, directly accessible via buffer_data */
	zassert_equal_ptr(pb->buffer_data, data);
	zassert_equal(pb->buffer_size, sizeof(data));
	zassert_equal_ptr(pb->psdu, data + node.port.psdu_offset,
			  "the psdu reference is where the port places the PSDU");
	zassert_true((uint16_t)(pb->psdu - pb->buffer_data) <=
		     node.port.buffer_space_margin,
		     "headroom must fit inside bufferSpaceMargin");
	zassert_true((uint32_t)(pb->psdu - pb->buffer_data) + pb->psdu_length <=
		     pb->buffer_size);
}

/*
 * bufferSpaceMargin is the RAL's own headroom plus tailroom inside the
 * region, and a PSDU of no octets is one of the lengths the RAL
 * supports, so a buffer of exactly the margin is the minimal buffer for
 * it and is created. One octet less cannot hold the RAL's own overhead
 * and is refused ERROR_INVALID_PARAMETER, as a region of no octets is.
 * This fixture's margin is 4 (headroom 2). */
ZTEST(ral_buffer, test_create_takes_the_minimal_buffer)
{
	static uint8_t data[64];
	const uint16_t margin = node.port.buffer_space_margin;
	const struct rstx_ral_event *evt;
	struct rstx_ral_packet_buffer *pb;
	int base;

	zassert_true(margin > 0, "fixture must exercise a nonzero margin");

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					    data, (uint16_t)(margin - 1u)) < 0,
		     "a buffer below bufferSpaceMargin was accepted");
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_PARAMETER);
	zassert_is_null(evt->buffer_create_end.packet_buffer);

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					    data, 0) < 0,
		     "empty buffer accepted");
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_PARAMETER);

	/* Exactly the margin: the minimal buffer of a zero-length PSDU,
	 * whose PSDU starts inside it. */
	pb = create_gppb(data, margin);
	zassert_equal(pb->buffer_size, margin);
	zassert_true((uint16_t)(pb->psdu - pb->buffer_data) <= margin);
}

/* "if the implementation permits concurrent access, Buffer_Create is
 * atomic". ReadySTX permits exactly one kind of concurrent access, and
 * it is not the one the sentence reads as - commands may be issued from
 * inside an event callback, so a create can re-enter the allocator
 * through its own end event. Atomic there means the pool slot is taken
 * before the instance is reported, and the test is that the nested
 * create gets a different instance: reporting first hands the same slot
 * out twice, and the second caller overwrites the first caller's region
 * binding. */
ZTEST(ral_buffer, test_create_from_create_callback)
{
	static uint8_t data_outer[64];
	static uint8_t data_nested[64];
	const struct rstx_ral_event *outer;
	struct rstx_ral_packet_buffer *pb;
	int base = rec.count;

	probe.data = data_nested;
	probe.size = sizeof(data_nested);
	probe_arm(RSTX_RAL_EVT_BUFFER_CREATE_END, probe_create);

	zassert_ok(rstx_ral_buffer_create(&ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  data_outer, sizeof(data_outer)));
	probe_expect_ran();
	zassert_equal(rec.count, base + 2,
		      "expected the outer and the nested create end event");

	outer = &rec.events[base];
	zassert_equal((int)outer->id, (int)RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)outer->buffer_create_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	pb = outer->buffer_create_end.packet_buffer;

	zassert_equal((int)probe.status, (int)RSTX_RAL_SUCCESS,
		      "nested create failed with status %d", probe.status);
	zassert_not_null(probe.pb);
	zassert_true(pb != probe.pb,
		     "one pool slot handed out twice: the create reported its "
		     "instance before the slot was taken");
	zassert_equal_ptr(pb->buffer_data, data_outer);
	zassert_equal_ptr(probe.pb->buffer_data, data_nested);
}

/* The delete releases the instance before it reports that it did, so
 * the slot is available to a create issued from inside the delete's own
 * end event. Exhausting the pool first is what makes the release
 * observable: with every slot taken, the only slot a create can succeed
 * on is the one this delete just gave back. */
ZTEST(ral_buffer, test_create_from_delete_callback)
{
	static uint8_t data[RSTX_RAL_BUFFER_POOL_SIZE][32];
	static uint8_t fresh[32];
	struct rstx_ral_packet_buffer *pbs[RSTX_RAL_BUFFER_POOL_SIZE];
	const struct rstx_ral_event *evt;
	int base;

	for (int i = 0; i < RSTX_RAL_BUFFER_POOL_SIZE; i++) {
		pbs[i] = create_gppb(data[i], sizeof(data[i]));
	}

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					    fresh, sizeof(fresh)) < 0,
		     "create succeeded with every pool slot taken");
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_BUFFER_POOL_EXHAUSTED);

	probe.data = fresh;
	probe.size = sizeof(fresh);
	probe_arm(RSTX_RAL_EVT_BUFFER_DELETE_END, probe_create);

	base = rec.count;
	zassert_ok(rstx_ral_buffer_delete(&ral, pbs[2]));
	probe_expect_ran();
	zassert_equal(rec.count, base + 2,
		      "expected the delete and the nested create end event");
	zassert_equal((int)rec.events[base].id,
		      (int)RSTX_RAL_EVT_BUFFER_DELETE_END);
	zassert_equal((int)rec.events[base].buffer_delete_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	zassert_equal((int)probe.status, (int)RSTX_RAL_SUCCESS,
		      "the deleted slot was still taken at the delete's own "
		      "end event (nested create status %d)", probe.status);
	zassert_equal_ptr(probe.pb, pbs[2], "a slot other than the deleted "
			  "one came back");
	zassert_equal_ptr(probe.pb->buffer_data, fresh);
}

/* TCPB creation fails with ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE
 * for every size. The specification's rule reaches every size above
 * zero; a RAL providing GPPBs only creates no TCPB at all, and answers
 * size 0 in the same branch. */
ZTEST(ral_buffer, test_create_tcpb_no_space)
{
	static uint8_t data[64];
	const struct rstx_ral_event *evt;
	int base;

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED,
					    data, sizeof(data)) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE);
	zassert_is_null(evt->buffer_create_end.packet_buffer);

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_TIGHTLY_COUPLED,
					    data, 0) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_BUFFER_CREATE_TCPB_NO_SPACE_AVAILABLE);
	zassert_is_null(evt->buffer_create_end.packet_buffer);
}

/* Get_TCPB_Available_Capacity always ends with SUCCESS and reports
 * 0 (no TCPB support), in agreement with the bufferCapacityTCPB
 * attribute. */
ZTEST(ral_buffer, test_tcpb_capacity_zero)
{
	const struct rstx_ral_event *evt;
	int base;

	base = rec.count;
	zassert_ok(rstx_ral_buffer_get_tcpb_available_capacity(&ral));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_GET_TCPB_CAPACITY_END);
	zassert_equal((int)evt->buffer_get_tcpb_capacity_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->buffer_get_tcpb_capacity_end.capacity, 0);

	base = rec.count;
	zassert_ok(rstx_ral_conf_get(&ral, RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB));
	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal(evt->conf_get_end.value, 0);
}

/* The instance pool holds RSTX_RAL_BUFFER_POOL_SIZE distinct
 * PacketBuffers; exhaustion fails with the RAL-specific pool status;
 * Delete frees a slot that a subsequent Create can reuse. */
ZTEST(ral_buffer, test_pool_exhaustion_and_reuse)
{
	static uint8_t data[RSTX_RAL_BUFFER_POOL_SIZE + 1][16];
	struct rstx_ral_packet_buffer *pbs[RSTX_RAL_BUFFER_POOL_SIZE];
	const struct rstx_ral_event *evt;
	int base;

	for (int i = 0; i < RSTX_RAL_BUFFER_POOL_SIZE; i++) {
		pbs[i] = create_gppb(data[i], sizeof(data[i]));
		for (int j = 0; j < i; j++) {
			zassert_true(pbs[i] != pbs[j],
				     "instances must be distinct");
		}
	}

	base = rec.count;
	zassert_true(rstx_ral_buffer_create(&ral,
					    RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					    data[RSTX_RAL_BUFFER_POOL_SIZE],
					    sizeof(data[0])) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	zassert_equal((int)evt->buffer_create_end.command_status,
		      (int)RSTX_RAL_ERROR_BUFFER_POOL_EXHAUSTED);
	zassert_is_null(evt->buffer_create_end.packet_buffer);

	delete_expect(pbs[2], RSTX_RAL_SUCCESS);
	pbs[2] = create_gppb(data[RSTX_RAL_BUFFER_POOL_SIZE], sizeof(data[0]));
}

/*
 * Ensure_Available succeeds as a no-op on every absolute range inside
 * `[0, S]`, `S` being `psdu_length - F` and so the buffer's `psdu_length`
 * on this fixture, whose PSDU carries no FCS - `to == S` included,
 * and the empty range at that bound - and fails with
 * ERROR_INVALID_BUFFER_RANGE when to < from or to > S; buffer_data
 * content is never altered. The PSDU is declared shorter than the room
 * behind the `psdu` reference, so a range one octet past `psdu_length`
 * still ends inside the buffer and only the PSDU's length can refuse
 * it. */
ZTEST(ral_buffer, test_ensure_available_ranges)
{
	static uint8_t data[32];
	uint8_t shadow[32];
	struct rstx_ral_packet_buffer *pb;
	const uint16_t len = 24;

	for (unsigned int i = 0; i < sizeof(data); i++) {
		data[i] = (uint8_t)(i * 7U + 1U);
	}
	memcpy(shadow, data, sizeof(data));
	pb = create_gppb(data, sizeof(data));
	(void)configure_expect(pb, len, 0, len, RSTX_RAL_SUCCESS);
	zassert_true((uint32_t)(pb->psdu - pb->buffer_data) + len + 2u <=
		     pb->buffer_size,
		     "the refused ranges below must end inside the buffer");

	ensure_expect(pb, 0, len, RSTX_RAL_SUCCESS);  /* to == psdu_length */
	ensure_expect(pb, 5, 5, RSTX_RAL_SUCCESS);   /* empty range */
	ensure_expect(pb, (uint16_t)(len - 1), len, RSTX_RAL_SUCCESS);
	/* from = to = S: inside both parameters' Valid Range [0, S]. */
	ensure_expect(pb, len, len, RSTX_RAL_SUCCESS);

	ensure_expect(pb, 8, 4, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, 0, (uint16_t)(len + 1),
		      RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, (uint16_t)(len + 1), (uint16_t)(len + 2),
		      RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	zassert_mem_equal(data, shadow, sizeof(data),
			  "GPPB Ensure_Available must not modify buffer_data");
}

/*
 * Mark_Touched succeeds as a no-op on valid ranges, including repeated
 * and overlapping ones and the empty range at the bound, and fails
 * with ERROR_INVALID_BUFFER_RANGE when to < from, or when `from` or
 * `to` lies outside `[0, S]`, `S` being `psdu_length - F`, the buffer's
 * `psdu_length` on this fixture, whose PSDU carries no FCS -
 * which is declared short of the room behind the `psdu` reference, so
 * the refused ranges still end inside the buffer. */
ZTEST(ral_buffer, test_mark_touched_ranges)
{
	static uint8_t data[32];
	uint8_t shadow[32];
	struct rstx_ral_packet_buffer *pb;
	const uint16_t len = 24;

	for (unsigned int i = 0; i < sizeof(data); i++) {
		data[i] = (uint8_t)(0xA0U + i);
	}
	pb = create_gppb(data, sizeof(data));
	(void)configure_expect(pb, len, 0, len, RSTX_RAL_SUCCESS);
	zassert_true((uint32_t)(pb->psdu - pb->buffer_data) + len + 2u <=
		     pb->buffer_size,
		     "the refused ranges below must end inside the buffer");

	/* caller modifies the PSDU directly, then reports the range */
	pb->psdu[3] = 0x5A;
	memcpy(shadow, data, sizeof(data));

	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);   /* repeat allowed */
	touch_expect(pb, 4, 12, RSTX_RAL_SUCCESS);  /* overlap allowed */
	touch_expect(pb, 0, len, RSTX_RAL_SUCCESS); /* to == psdu_length */
	/* the same empty range at the bound Ensure_Available accepts */
	touch_expect(pb, len, len, RSTX_RAL_SUCCESS);

	touch_expect(pb, 8, 4, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, (uint16_t)(len + 1),
		     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* `from` outside its range, with `to` there too. */
	touch_expect(pb, (uint16_t)(len + 1), (uint16_t)(len + 2),
		     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	zassert_mem_equal(data, shadow, sizeof(data),
			  "GPPB Mark_Touched must not modify buffer_data");
}

/* Delete completes with SUCCESS; commands on the deleted instance fail
 * with the RAL-specific BUFFER_NOT_FOUND status (the spec defines no
 * Delete failure status). */
ZTEST(ral_buffer, test_delete_and_stale_instance)
{
	static uint8_t data[16];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));

	delete_expect(pb, RSTX_RAL_SUCCESS);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_FOUND);
	ensure_expect(pb, 0, 4, RSTX_RAL_ERROR_BUFFER_NOT_FOUND);
	touch_expect(pb, 0, 4, RSTX_RAL_ERROR_BUFFER_NOT_FOUND);
}

/* The `psdu` reference stays fixed across Ensure_Available,
 * Mark_Touched and a complete TX cycle that reads the PSDU directly
 * from buffer_data. The one command separately forbidden to move it is
 * `Buffer_Configure_Regions`, and it is driven where the partition
 * helpers are in scope. */
ZTEST(ral_buffer, test_psdu_offset_fixed_across_use)
{
	static uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	uint8_t *const psdu = pb->psdu;
	const struct rstx_ral_event *evt;
	uint64_t tx_at;
	int base;

	for (uint16_t i = 0; i < 8; i++) {
		psdu[i] = (uint8_t)(0xC0U + i);
	}
	pb->psdu_length = 8;
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
	zassert_equal_ptr(pb->psdu, psdu);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
	zassert_equal_ptr(pb->psdu, psdu);

	tx_at = rstx_sim_now(&ether) + 1000;
	const struct rstx_ral_tx_params tx = {
		.packet = pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};

	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	zassert_equal_ptr(pb->psdu, psdu);

	/* frame airtime: (psdu_length + crc_octets) * ticks_per_octet */
	base = rec.count;
	rstx_sim_advance_to(&ether, tx_at + (8 + ether.cfg.crc_octets) *
					    ether.cfg.ticks_per_octet);
	evt = expect_only(base, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	zassert_equal_ptr(pb->psdu, psdu,
			  "the psdu reference must stay fixed for the buffer's lifetime");
}

/* psdu_length is bounded by PHY_MAX_PSDU_LENGTH; the Buffer Manager
 * stores the field, the Executor's schedule intake is the enforcement
 * point. This image has no cipher, so `micSize` is 0 and no partition
 * carries a MIC: the bound is the PSDU's alone, for a transmission and
 * for the longest PSDU a reception is declared for, one octet past it
 * rejected before any lifecycle opens and the bound itself accepted. */
ZTEST(ral_buffer, test_psdu_length_phy_bound)
{
	static uint8_t data[300];
	static uint8_t rx_data[300];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	struct rstx_ral_packet_buffer *rx_pb = create_plain(rx_data,
							    sizeof(rx_data));
	const struct rstx_ral_event *evt;
	int base;

	const struct rstx_ral_tx_params tx = {
		.packet = pb,
		.tx_at = rstx_sim_now(&ether) + 1000,
		.packet_implicit_commit = true,
	};
	const struct rstx_ral_rx_params rx = {
		.packet = rx_pb,
		.rx_min_at = rstx_sim_now(&ether) + 1000,
		.rx_max_at = rstx_sim_now(&ether) + 2000,
	};

	/* A reception declared one past the bound: rejected. */
	rx_pb->psdu_length = 256;
	base = rec.count;
	zassert_true(rstx_ral_rx_schedule(&ral, &rx) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_id,
		      (int)RSTX_RAL_CMD_RX_SCHEDULE);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_REJECTED);
	/* At the bound: accepted, and cancelled before the transmission
	 * below needs the radio. */
	rx_pb->psdu_length = 255;
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	zassert_ok(rstx_ral_cancel(&ral));

	/* one above the sim's PHY_MAX_PSDU_LENGTH of 255: rejected */
	pb->psdu_length = 256;
	base = rec.count;
	zassert_true(rstx_ral_tx_schedule(&ral, &tx) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_id,
		      (int)RSTX_RAL_CMD_TX_SCHEDULE);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_REJECTED);

	/* exactly at the bound: accepted */
	pb->psdu_length = 255;
	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
}

/* Delete the buffer the probe names from inside the armed event, and
 * keep the status the nested delete reported. */
static void probe_delete(struct rstx_ral *r, const struct rstx_ral_event *event)
{
	ARG_UNUSED(event);
	(void)rstx_ral_buffer_delete(r, probe.pb);
	zassert_true(rec.count > 0, "nested delete emitted no event");
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_BUFFER_DELETE_END,
		      "nested delete emitted the wrong event");
	probe.status = rec.events[rec.count - 1].buffer_delete_end.command_status;
}

/*
 * The PacketBuffer an active RAL_Rx_Schedule_Command or
 * RAL_Tx_Schedule_Command uses is not deleted. The delete is refused
 * with ERROR_BUFFER_NOT_READY and the instance stays live, so a second
 * delete is refused the same way rather than answered as a stale
 * instance. A command is active from its acceptance to its end event, so
 * the refusal holds PENDING and RUNNING, over a transmission before its
 * first commit - which owns no octet of the buffer yet and still uses
 * it - and over a reception, while a buffer no operation uses is deleted
 * meanwhile. The lifecycle is closed when its terminal event is
 * delivered, so the reception's buffer is deleted from inside that event
 * and the transmission's once it has closed.
 */
ZTEST(ral_buffer, test_a_buffer_an_active_operation_uses_is_not_deleted)
{
	static uint8_t data[64];
	static uint8_t other[64];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	struct rstx_ral_packet_buffer *spare = create_gppb(other,
							   sizeof(other));
	uint64_t tx_at = rstx_sim_now(&ether) + 1000;
	struct rstx_ral_tx_params tx = {
		.packet = pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};
	struct rstx_ral_rx_params rx = { 0 };
	const struct rstx_ral_event *evt;
	int base;

	/* An implicitly committed transmission, PENDING. */
	pb->psdu_length = 8;
	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);

	/* A buffer no operation uses is deleted while this one runs. */
	delete_expect(spare, RSTX_RAL_SUCCESS);

	/* RUNNING: refused alike, and the operation's octets and length
	 * are where it left them. */
	rstx_sim_advance_to(&ether, tx_at);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);
	zassert_equal(pb->buffer_data, data,
		      "the operation's octets moved at the refused delete");
	zassert_equal(pb->psdu_length, 8,
		      "the operation's length moved at the refused delete");

	base = rec.count;
	rstx_sim_advance_to(&ether, tx_at + (8 + ether.cfg.crc_octets) *
					    ether.cfg.ticks_per_octet);
	evt = expect_only(base, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	/* The lifecycle has closed, so the delete goes through and the
	 * instance is gone. */
	delete_expect(pb, RSTX_RAL_SUCCESS);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_FOUND);

	/* An explicitly committed transmission before its first commit. */
	pb = create_plain(data, sizeof(data));
	pb->psdu_length = 8;
	tx.packet = pb;
	tx.tx_at = rstx_sim_now(&ether) + 1000;
	tx.packet_implicit_commit = false;
	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);
	base = rec.count;
	rstx_sim_advance_to(&ether, tx.tx_at + 100000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_TX_SCHEDULE_END);

	/* A reception, refused PENDING; its buffer is deleted from inside
	 * its own terminal event, which here carries no frame. */
	rx.packet = pb;
	rx.rx_min_at = rstx_sim_now(&ether) + 1000;
	rx.rx_max_at = rx.rx_min_at + 1000;
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_READY);

	probe_arm(RSTX_RAL_EVT_RX_SCHEDULE_END, probe_delete);
	probe.pb = pb;
	rstx_sim_advance_to(&ether, rx.rx_max_at + 8000);
	probe_expect_ran();
	zassert_equal((int)probe.status, (int)RSTX_RAL_SUCCESS,
		      "the buffer was still refused inside the reception's "
		      "terminal event (status %d)", probe.status);
	delete_expect(pb, RSTX_RAL_ERROR_BUFFER_NOT_FOUND);
}

/* ---------------------------------------------------------------- */
/* The three-region partition                                        */
/* ---------------------------------------------------------------- */

/* The three commands of the RAL Security Service, each issued once on a
 * RAL with no cipher and each answered with exactly one end event,
 * emitted before it returns, carrying ERROR_UNSUPPORTED. The seed's
 * destination is left as it was. */
static void security_service_unsupported(void)
{
	static const uint8_t key[RSTX_RAL_CRYPTO_KEY_LEN] = { 0 };
	uint8_t seed[RSTX_RAL_CRYPTO_IV_LEN];
	const struct rstx_ral_event *evt;
	int base;

	base = rec.count;
	zassert_true(rstx_ral_crypto_configure_key(&ral, key,
						   sizeof(key)) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END);
	zassert_equal((int)evt->crypto_configure_key_end.command_status,
		      (int)RSTX_RAL_ERROR_UNSUPPORTED);

	/* A key of a length no RAL of this binding supports, too: the
	 * missing cipher is answered whatever the key. */
	base = rec.count;
	(void)rstx_ral_crypto_configure_key(&ral, key, 8);
	evt = expect_only(base, RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END);
	zassert_equal((int)evt->crypto_configure_key_end.command_status,
		      (int)RSTX_RAL_ERROR_UNSUPPORTED);

	base = rec.count;
	zassert_true(rstx_ral_crypto_remove_key(&ral) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END);
	zassert_equal((int)evt->crypto_remove_key_end.command_status,
		      (int)RSTX_RAL_ERROR_UNSUPPORTED);

	base = rec.count;
	memset(seed, 0x5a, sizeof(seed));
	zassert_true(rstx_ral_crypto_iv_seed(&ral, seed, sizeof(seed)) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_CRYPTO_IV_SEED_END);
	zassert_equal((int)evt->crypto_iv_seed_end.command_status,
		      (int)RSTX_RAL_ERROR_UNSUPPORTED);
	zassert_is_null(evt->crypto_iv_seed_end.iv);
	zassert_equal(seed[0], 0x5au, "a refused draw wrote the destination");
}

/*
 * A RAL that has no cipher - which this suite's image is - reports
 * `nonceSize` and `micSize` 0 and ends every command of the RAL
 * Security Service ERROR_UNSUPPORTED, whatever its state. Whether a RAL
 * has a cipher is fixed when the image is built, so only an image with
 * none can assert it. The commands are issued in IDLE and again while a
 * transmission is PENDING, where a RAL that has a cipher would refuse
 * the key commands ERROR_NOT_ALLOWED: the missing cipher is answered
 * first.
 */
ZTEST(ral_buffer, test_a_ral_without_a_cipher_answers_every_security_command_unsupported)
{
	static const enum rstx_ral_conf_attr attrs[] = {
		RSTX_RAL_ATTR_NONCE_SIZE, RSTX_RAL_ATTR_MIC_SIZE,
	};
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	struct rstx_ral_tx_params tx;
	int base;

	for (size_t i = 0; i < ARRAY_SIZE(attrs); i++) {
		base = rec.count;
		zassert_ok(rstx_ral_conf_get(&ral, attrs[i]));
		evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
		zassert_equal(evt->conf_get_end.value, 0u,
			      "attribute %d reads %u on a RAL with no cipher",
			      (int)attrs[i],
			      (unsigned int)evt->conf_get_end.value);
	}

	security_service_unsupported();

	pb = create_plain(data, sizeof(data));
	pb->psdu_length = 8;
	memset(&tx, 0, sizeof(tx));
	tx.packet = pb;
	tx.tx_at = rstx_sim_now(&ether) + 1000;
	tx.packet_implicit_commit = false;
	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	security_service_unsupported();

	/* And none of it moved what this RAL realises: a protected
	 * partition is still refused and the unprotected one declared. */
	zassert_ok(rstx_ral_cancel(&ral));
	{
		uint8_t small[32];
		struct rstx_ral_packet_buffer *other = create_gppb(small,
								   sizeof(small));

		(void)configure_expect(other, 8, 0, 16,
				       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);
		(void)configure_expect(other, 16, 0, 16, RSTX_RAL_SUCCESS);
	}
}

/*
 * The partition a stack without cryptography declares is the one whose second
 * and third regions are empty, and declaring it is what says at the interface
 * that no octet is authenticated or encrypted.
 */
ZTEST(ral_buffer, test_configure_regions_accepts_the_unprotected_partition)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t psdu_length = fit_of(pb);

	(void)configure_expect(pb, psdu_length, 0, psdu_length, RSTX_RAL_SUCCESS);

	/* Any region may be zero-length, including all three: a partition
	 * over an empty PSDU is still a partition. */
	(void)configure_expect(pb, 0, 0, 0, RSTX_RAL_SUCCESS);

	/* The sizes have to describe a partition at all: the first two
	 * regions cannot outrun the PSDU that contains them. */
	(void)configure_expect(pb, 8, 0, 4, RSTX_RAL_ERROR_INVALID_PARAMETER);
}

/*
 * Rebuild the suite's world on a PHY whose standard counts its frame
 * check sequence inside the PSDU, as IEEE 802.15.4 does: the simulator's
 * 2-octet check field becomes the PSDU's last octets, `F` = 2.
 * The PSDU placement is the suite's.
 */
static void fcs_world(void)
{
	struct rstx_sim_config cfg;
	const struct rstx_ral_port *port;

	rstx_sim_config_default(&cfg);
	cfg.psdu_offset = 2;
	cfg.buffer_space_margin = 4;
	cfg.psdu_fcs_octets = cfg.crc_octets;
	rstx_sim_ether_init(&ether, &cfg);
	port = rstx_sim_node_init(&node, &ether);
	zassert_equal(port->psdu_fcs_octets, 2);
	zassert_ok(rstx_ral_init(&ral, port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral));
	rec.count = 0;
}

/*
 * On a PHY whose PSDU counts its frame check sequence, the sequence is
 * the PSDU's last octets and lies in no region, so the three regions
 * cover `psdu_length - F` octets. The wholly plain partition is the
 * one whose plain region runs to there and leaves the third region
 * empty; sizes reaching into the FCS describe no partition and are
 * refused as sizes outrunning the PSDU are, a PSDU too short to hold
 * its FCS with them; and a protection this RAL cannot produce is
 * refused.
 */
ZTEST(ral_buffer, test_the_regions_end_short_of_an_fcs_the_psdu_counts)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb;

	fcs_world();
	pb = create_gppb(data, sizeof(data));

	(void)configure_expect(pb, 14, 0, 16, RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, 14);
	zassert_equal(pb->psdu_region_encrypted_size, 0,
		      "the FCS is in no region");
	zassert_equal(pb->psdu_length, 16, "the PSDU counts it");
	(void)configure_expect(pb, 16, 0, 16,
			       RSTX_RAL_ERROR_INVALID_PARAMETER);
	(void)configure_expect(pb, 15, 0, 16,
			       RSTX_RAL_ERROR_INVALID_PARAMETER);
	(void)configure_expect(pb, 0, 0, 1, RSTX_RAL_ERROR_INVALID_PARAMETER);
	(void)configure_expect(pb, 0, 0, 2, RSTX_RAL_SUCCESS);

	(void)configure_expect(pb, 4, 0, 16,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);
}

/*
 * On a PHY whose PSDU counts its frame check sequence, the absolute bound
 * `S` of both range commands is `psdu_length - F`, where the frame
 * content ends. A range to there and the empty range at it are served; a
 * range reaching one or both FCS octets is refused
 * ERROR_INVALID_BUFFER_RANGE though it ends inside `psdu_length`, and so
 * is the empty range at `psdu_length`. The bound follows the length the
 * client sets, and a length below the FCS leaves `[0, S]` empty, so not
 * even the empty range at 0 is well formed while one of exactly the FCS
 * makes it so. The partition named region-relative ends at the same
 * octet.
 */
ZTEST(ral_buffer, test_an_absolute_range_ends_short_of_the_fcs)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb;

	fcs_world();
	pb = create_gppb(data, sizeof(data));
	(void)configure_expect(pb, 14, 0, 16, RSTX_RAL_SUCCESS);

	ensure_expect(pb, 0, 14, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 14, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 14, 14, RSTX_RAL_SUCCESS);
	touch_expect(pb, 14, 14, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 0, 15, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 15, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, 14, 16, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 14, 16, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, 16, 16, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 16, 16, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 14,
			     RSTX_RAL_SUCCESS);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 15,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	/* The frame the client sends: ten octets of content and the FCS. */
	pb->psdu_length = 12;
	ensure_expect(pb, 0, 10, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 10, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 0, 11, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 11, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	pb->psdu_length = 1;
	ensure_expect(pb, 0, 0, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 0, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	pb->psdu_length = 2;
	ensure_expect(pb, 0, 0, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 0, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 0, 1, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 1, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
}

/*
 * A protection this RAL cannot produce is refused before any content
 * is written, with ERROR_UNSUPPORTED_PARTITION and nothing else, and
 * the partition in effect keeps deciding: the wholly clear partition
 * at the buffer's room is then accepted. This image binds no cipher,
 * so every partition with a non-empty authenticated or encrypted
 * region is refused - authenticated octets beside plain ones, a
 * clear prefix authenticated whole, and an encrypted remainder; what
 * a RAL that has a cipher supports is ral_crypto's.
 */
ZTEST(ral_buffer, test_configure_regions_refuses_a_protection_it_cannot_produce)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t psdu_length = 16;

	/* Authenticated octets. */
	(void)configure_expect(pb, 4, 4, psdu_length,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);
	/* No partition stands: a region-relative read has none. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 0,
			     RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	/* Encrypted octets: BUFFER_REGION_ENCRYPTED is what psdu_length leaves over, so a short
	 * BUFFER_REGION_UNSECURED with no BUFFER_REGION_AUTHENTICATED is a request to encrypt the remainder. */
	(void)configure_expect(pb, 4, 0, psdu_length,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);

	/* The wholly clear partition at the longest PSDU the buffer fits
	 * is realised. */
	{
		uint16_t affords = fit_of(pb);

		(void)configure_expect(pb, affords, 0, affords,
				       RSTX_RAL_SUCCESS);
	}

	/* A clear prefix authenticated whole. */
	(void)configure_expect(pb, 0, psdu_length, psdu_length,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);
}

/*
 * A declaration whose psdu_length exceeds buffer_size less the
 * bufferSpaceMargin this RAL serves is refused
 * ERROR_INVALID_BUFFER_RANGE, exact at the octet, and the partition in
 * effect stays. This fixture's port places the PSDU 2 octets in with a
 * margin of 4, so the refused length is one the room behind the `psdu`
 * reference would still hold: the bound is the margin and not the
 * PSDU's position. This image binds no cipher, so the margin is the
 * port's; a cipher image's MIC share of it is ral_crypto's.
 */
ZTEST(ral_buffer, test_configure_regions_refuses_a_partition_past_the_buffer_end)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t fits = fit_of(pb);
	uint16_t room = (uint16_t)(pb->buffer_size -
				   (uint16_t)(pb->psdu - pb->buffer_data));

	zassert_true(fits < room,
		     "this test needs a margin wider than the PSDU's offset");

	(void)configure_expect(pb, fits, 0, fits, RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, fits);

	/* One octet more is refused, though the room behind the psdu
	 * reference would still hold it, and the partition in effect
	 * keeps deciding. */
	(void)configure_expect(pb, (uint16_t)(fits + 1), 0,
			       (uint16_t)(fits + 1),
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_equal(pb->psdu_region_unsecured_size, fits,
		      "a refused declaration moved the standing partition");
	zassert_equal(pb->psdu_length, fits);
	(void)configure_expect(pb, room, 0, room,
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
}

/*
 * Configure_Regions takes its refusal paragraphs in the order its
 * description states them, the first that applies deciding - ownership,
 * the buffer fit, the partitions the RAL supports, the PHY's bound on a
 * protected partition and its MIC - and sizes that describe no
 * partition between the fit and the partitions supported. Each adjacent
 * pair is driven with both conditions true, on this image with no
 * cipher: a declaration over a buffer a reception owns that also
 * overruns the buffer, an unsupported partition that overruns it,
 * malformed sizes that overrun it, malformed sizes that also claim
 * authenticated octets, and an unsupported partition past the PHY's
 * maximum in a buffer wide enough for it.
 */
ZTEST(ral_buffer, test_configure_regions_takes_its_refusals_in_document_order)
{
	static uint8_t wide[300];
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	struct rstx_ral_packet_buffer *wide_pb = create_gppb(wide, sizeof(wide));
	uint16_t fits = fit_of(pb);
	uint16_t over = (uint16_t)(fits + 1);
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	/* Each condition alone, for the status it gives. */
	(void)configure_expect(pb, over, 0, over,
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	(void)configure_expect(pb, 4, 0, 8,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);
	(void)configure_expect(pb, 8, 0, 4, RSTX_RAL_ERROR_INVALID_PARAMETER);

	/* The fit before the partitions supported: an encrypted request
	 * past the buffer. */
	(void)configure_expect(pb, 4, 0, over,
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* The fit before malformed sizes. */
	(void)configure_expect(pb, (uint16_t)(over + 4), 0, over,
			       RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* Malformed sizes before the partitions supported: authenticated
	 * octets, and more of them than the PSDU has. */
	(void)configure_expect(pb, 4, 8, 8, RSTX_RAL_ERROR_INVALID_PARAMETER);
	/* The partitions supported before the PHY's bound: an encrypted
	 * request past the maximum, which the buffer fits. */
	zassert_true(fit_of(wide_pb) > ral.port->phy_max_psdu_length);
	(void)configure_expect(wide_pb, 4, 0,
			       (uint16_t)(ral.port->phy_max_psdu_length + 1u),
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);

	/* Ownership before the fit: a reception owns the buffer. */
	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	(void)configure_expect(pb, over, 0, over,
			       RSTX_RAL_ERROR_BUFFER_NOT_READY);
	zassert_equal(pb->psdu_region_unsecured_size, 8,
		      "a refused declaration moved the standing partition");
	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
}

/*
 * A region-relative offset is measured from the PSDU's own start, the
 * octets it addresses are unchanged by addressing them, and the empty
 * range at the region's own end is accepted there as it is under
 * absolute addressing.
 *
 * That every range command takes either addressing is the half this
 * drives, by using BOTH addressings on the same octet:
 * `Buffer_Ensure_Available` and `Buffer_Mark_Touched` are each called
 * region-relative, and each is then called absolutely for the octet one
 * past the region, so every range command the service offers is shown
 * to take either form. For that the client sets `psdu_length` to a
 * frame longer than the partition, which is its to set after a
 * declaration: the absolute bound is the PSDU's length and the
 * region-relative one the region's size, and the octet past the region
 * is inside the first and outside the second. The OWNERSHIP block
 * drives the absolute offset's origin too, which is the first PSDU
 * octet and not `buffer_data[0]`. The other half is what the RAL does
 * with the region-relative form: it translates it through the
 * partition.
 *
 * The partition is deliberately SHORTER than the room behind
 * `psdu_offset`, because a region as long as the whole affordable PSDU
 * makes both halves untestable: every range that is legal in the buffer
 * is then also legal in the region, so a RAL that ignored the
 * translation and read the offsets absolutely answers every call the
 * same way. With a short partition the two readings part company on
 * both halves - the ORIGIN, which the reported
 * `BUFFER_REGION_UNSECURED` pointer places where the `psdu` reference
 * points and not at `buffer_data`, and the BOUND, which refuses one
 * octet past the region while that octet is still well inside
 * `buffer_size`.
 *
 * Those two are not the whole rule, and the third part is what the
 * OWNERSHIP block at the end drives. The reported pointer is written
 * by `Buffer_Configure_Regions` and the bound is `range_status`
 * comparing against the region's own size; neither is where a range
 * command computes an absolute position. That happens in `owned_base`,
 * whose result decides whether a range is the RAL's or the caller's,
 * and a binding that got the declaration pointer right and measured
 * ownership from `buffer_data` would answer every assertion above
 * identically.
 */
ZTEST(ral_buffer, test_region_relative_range_is_translated_to_the_psdu)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t psdu_length = fit_of(pb);
	const uint16_t part_len = 8;
	uint8_t before[32];
	const struct rstx_ral_event *evt;
	int base;

	zassert_true((uint16_t)(pb->psdu - pb->buffer_data) > 0,
		     "a PSDU at buffer_data[0] makes the translation invisible");
	zassert_true(part_len < psdu_length,
		     "the partition must be shorter than the affordable PSDU");
	(void)configure_expect(pb, part_len, 0, part_len, RSTX_RAL_SUCCESS);

	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = (uint8_t)(i + 1);
	}
	memcpy(before, data, sizeof(data));

	/* The ORIGIN: the region starts where the PSDU starts. */
	base = rec.count;
	zassert_ok(rstx_ral_buffer_ensure_available(
		&ral, pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, part_len));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal_ptr(pb->psdu_region_unsecured,
			  pb->psdu,
			  "BUFFER_REGION_UNSECURED does not start at the PSDU");

	/* The last octet of BUFFER_REGION_UNSECURED is the last octet of the partition. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED,
			     (uint16_t)(part_len - 1), part_len,
			     RSTX_RAL_SUCCESS);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED,
			    (uint16_t)(part_len - 1), part_len,
			    RSTX_RAL_SUCCESS);
	/* The whole region, and the empty range at its end. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, part_len,
			     RSTX_RAL_SUCCESS);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, part_len,
			     part_len, RSTX_RAL_SUCCESS);

	/* The BOUND: one octet past the region is refused, and the same
	 * octet addressed absolutely is served - so what refused it was
	 * the region's own size and not the buffer's. The frame the client
	 * transmits is longer than the partition it declared. */
	pb->psdu_length = (uint16_t)(part_len + 4);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
			     (uint16_t)(part_len + 1),
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
			    (uint16_t)(part_len + 1),
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, 0, (uint16_t)(part_len + 1), RSTX_RAL_SUCCESS);
	/* And the same for the other range command, so "every
	 * command that takes a range" is driven both ways for both
	 * of them rather than for one. */
	touch_expect(pb, 0, (uint16_t)(part_len + 1), RSTX_RAL_SUCCESS);

	/* The OWNERSHIP half of the translation. A commit at
	 * psdu_offset + 4 makes the octets below it the RAL's and leaves
	 * the rest the caller's, so a region-relative range is answered
	 * from an absolute position rather than from the region's size. */
	{
		rstx_ral_instant_t tx_at = rstx_sim_now(&ether) + 1000;
		struct rstx_ral_tx_params tx = {
			.packet = pb,
			.tx_at = tx_at,
			.packet_implicit_commit = false,
		};

		base = rec.count;
		zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
		(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);

		base = rec.count;
		zassert_ok(rstx_ral_tx_data_commit(
			&ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
		evt = expect_only(base, RSTX_RAL_EVT_TX_DATA_COMMIT_END);
		zassert_equal((int)evt->tx_data_commit_end.command_status,
			      (int)RSTX_RAL_SUCCESS);

		/* Non-vacuity: something IS the RAL's, so the pair below
		 * cannot pass on a binding that owns nothing. */
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 1,
				     RSTX_RAL_ERROR_DATA_NOT_READY);
		/* The discriminating one. Region-relative 4 is
		 * `buffer_data` index psdu_offset + 4, which is the
		 * watermark itself, so the tail is the caller's and serves.
		 * Measured from `buffer_data` instead it is index 4, below
		 * the watermark, and the RAL would call it its own. */
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 4,
				     part_len, RSTX_RAL_SUCCESS);
		/* An absolute offset has the same origin, the first PSDU
		 * octet: offset 4 onwards is the caller's and offset 3 is
		 * the RAL's. */
		ensure_expect(pb, 4, part_len, RSTX_RAL_SUCCESS);
		ensure_expect(pb, 3, 4, RSTX_RAL_ERROR_DATA_NOT_READY);

		rstx_sim_advance_to(&ether, tx_at + 100000);
	}

	zassert_mem_equal(data, before, sizeof(data),
			  "addressing the PSDU changed it");
}

/*
 * A read of a region this RAL's partition left empty - and with no
 * cipher bound both protected regions are - is read as a read of any
 * region is: the empty range is well-formed and holds no octet, so it is
 * served, and a range past the region answers for its shape. Nothing
 * refuses a read for what a reception did or did not verify.
 *
 * And what wins where the same read is ALSO of octets the RAL owns:
 * the range, which is the second of the numbered conditions while
 * ownership is the third, so a one-octet read past an empty protected
 * region answers for its shape while an accepted reception holds the
 * buffer. The region is re-declared short of the buffer first, which
 * puts that octet inside `buffer_data` where the reception owns it:
 * the answer is the range's and not ownership's because of the order,
 * not because nothing owns the octet. The empty read of the same region
 * holds no octet, so nobody owns it and it is served.
 */
ZTEST(ral_buffer, test_an_empty_protected_region_is_read_as_any_region_is)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t psdu_length = fit_of(pb);

	(void)configure_expect(pb, psdu_length, 0, psdu_length, RSTX_RAL_SUCCESS);

	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 0,
			     RSTX_RAL_SUCCESS);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, 0,
			     RSTX_RAL_SUCCESS);
	/* One past its region, or inverted, answers for its shape. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 4,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 1, 0,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, psdu_length,
			     RSTX_RAL_SUCCESS);

	/* The same reads while an accepted reception owns the buffer. The
	 * partition is re-declared shorter first, so the empty protected
	 * regions begin inside `buffer_data` and a one-octet read of one
	 * names an octet the reception owns. */
	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);

	{
		rstx_ral_instant_t now = rstx_sim_now(&ether);
		struct rstx_ral_rx_params rx = {
			.packet = pb,
			.rx_min_at = now + 1000,
			.rx_max_at = now + 2000,
		};
		const struct rstx_ral_event *evt;
		int base = rec.count;

		zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
		evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
		zassert_equal((int)evt->command_status.command_status,
			      (int)RSTX_RAL_ACCEPTED);

		/* Both one-octet ranges run past their empty region and
		 * name an owned octet: the range is the earlier condition
		 * and it decides. */
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
				     0, 1, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED,
				     0, 1, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
		/* A well-formed read of the clear region is owned. */
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED,
				     0, 1, RSTX_RAL_ERROR_DATA_NOT_READY);
		/* The empty read holds no octet, so it is nobody's. */
		ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED,
				     0, 0, RSTX_RAL_SUCCESS);

		/* Let the reception conclude, so the octets are the
		 * caller's again before the buffer goes out of scope. */
		base = rec.count;
		rstx_sim_advance_to(&ether, now + 8000);
		zassert_true(rec.count > base);
		zassert_equal((int)rec.events[rec.count - 1].id,
			      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
	}
}

/*
 * An offset beyond the named region's configured size is invalid, and
 * both range commands refuse such a range outright with
 * ERROR_INVALID_BUFFER_RANGE rather than truncating it or spilling it
 * into the neighbouring region - the one status both commands' second
 * condition names, for an overrun as for an inverted range.
 */
ZTEST(ral_buffer, test_region_write_past_the_region_is_refused)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));

	/* A PSDU shorter than the buffer, so a range past the region is
	 * still inside buffer_size: the region check is the only thing
	 * that can refuse it. */
	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);

	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			    RSTX_RAL_SUCCESS);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 8, 9,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 8, 9,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* An inverted range is the same condition and the same status. */
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 6, 4,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* A write into an empty region is bounded by that region, not by
	 * the PSDU it sits in. */
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 1,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 0,
			    RSTX_RAL_SUCCESS);
	/* The third region is what psdu_length leaves over, so under this
	 * partition it is empty too - not the whole PSDU. */
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, 1,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0, 0,
			    RSTX_RAL_SUCCESS);
}

/*
 * Absolute addressing names PSDU offsets and is not checked against
 * region boundaries, which is what makes the two modes non-equivalent:
 * only `psdu_length - F` bounds an absolute range, the buffer's
 * `psdu_length` on this fixture, whose PSDU carries no FCS. The
 * partition is declared at 8 and the client then sets `psdu_length` to
 * the 12-octet frame it transmits, which is the client's to set after a
 * declaration: the declared regions end at 8, an absolute range crossing
 * that end is served up to 12, and the same end named region-relative is
 * past the region.
 */
ZTEST(ral_buffer, test_absolute_range_is_not_checked_against_region_boundaries)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	pb->psdu_length = 12;
	zassert_true((uint32_t)(pb->psdu - pb->buffer_data) + 13u <=
		     pb->buffer_size,
		     "the refused ranges below must end inside the buffer");

	ensure_expect(pb, 0, 12, RSTX_RAL_SUCCESS);
	touch_expect(pb, 4, 12, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 0, 13, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 13, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 12,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
}

/*
 * A PacketBuffer with no partition declared refuses both range commands
 * with ERROR_REGION_NOT_CONFIGURED whatever the addressing mode - a
 * region-relative range names boundaries nothing has declared, and an
 * absolute one is refused alike. The absolute ranges are driven over a
 * `psdu_length` the client set, so they are well formed and the missing
 * partition is the only thing that refuses them; once one is declared,
 * the same ranges are served.
 */
ZTEST(ral_buffer, test_region_addressing_needs_a_partition)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));

	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 4,
			     RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 4,
			    RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	/* Whatever region is named: the missing partition is the first
	 * of the numbered conditions, and it is the one reported. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_AUTHENTICATED, 0, 4,
			     RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	pb->psdu_length = 8;
	ensure_expect(pb, 0, 4, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	touch_expect(pb, 0, 4, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	ensure_expect(pb, 0, 4, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 4, RSTX_RAL_SUCCESS);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 4,
			     RSTX_RAL_SUCCESS);
}

/*
 * Each range command evaluates the conditions its Description numbers,
 * completes at once where one applies - the end event is the only
 * event the call produces and it is emitted before the call returns -
 * and takes them in the order the list numbers them, so where two
 * apply to one request the earlier one decides.
 *
 * The first before the second: a malformed absolute range on a buffer
 * with no partition, whose `psdu_length` gives the range a bound it
 * breaks, is refused for the missing partition. The second before the
 * third: with an accepted reception owning every octet, a range that is
 * inverted or runs past its bound is refused for its shape, and only a
 * well-formed one reaches the ownership refusal. Both commands are
 * driven through both pairs, in both addressing modes, and the same
 * ranges succeed once nothing applies.
 */
ZTEST(ral_buffer, test_the_numbered_conditions_are_evaluated_in_order)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	/* 1 before 2. */
	pb->psdu_length = 8;
	ensure_expect(pb, 4, 2, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	ensure_expect(pb, 0, 9, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	touch_expect(pb, 4, 2, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	touch_expect(pb, 0, 9, RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);

	/* 2 before 3: every octet below is the reception's. */
	ensure_expect(pb, 4, 2, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_expect(pb, 0, 9, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 4, 2, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_expect(pb, 0, 9, RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	/* The same ranges well formed reach the third. */
	ensure_expect(pb, 0, 8, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			     RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, 0, 8, RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			    RSTX_RAL_ERROR_DATA_NOT_READY);

	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);

	/* Nothing applies. */
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
}

/*
 * Mark_Touched over any octet the RAL owns ends ERROR_DATA_NOT_READY -
 * every octet of a buffer an accepted reception holds, and the committed
 * extent of a transmission - while a range the transmission has not
 * committed is the caller's and succeeds. The ranges are well formed and
 * the same ones succeed once each operation has concluded, so what
 * refuses them is ownership alone. An empty range holds no octet and is
 * nobody's.
 */
ZTEST(ral_buffer, test_mark_touched_refuses_what_the_ral_owns)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	struct rstx_ral_tx_params tx = {
		.packet = pb,
		.packet_implicit_commit = false,
	};
	int base;

	pb->psdu_length = 8;
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);

	/* A reception owns every octet. */
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	touch_expect(pb, 0, 8, RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, 7, 8, RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 2, 3,
			    RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, 4, 4, RSTX_RAL_SUCCESS);
	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);

	/* A transmission owns what it has committed. */
	pb->psdu_length = 8;
	tx.tx_at = rstx_sim_now(&ether) + 1000;
	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
	base = rec.count;
	zassert_ok(rstx_ral_tx_data_commit(&ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
	evt = expect_only(base, RSTX_RAL_EVT_TX_DATA_COMMIT_END);
	zassert_equal((int)evt->tx_data_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);
	touch_expect(pb, 0, 1, RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, 3, 4, RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, 4, 8, RSTX_RAL_SUCCESS);
	base = rec.count;
	rstx_sim_advance_to(&ether, tx.tx_at + 100000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	touch_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
}

/*
 * The declaration sets the `PacketBuffer`'s `psdu_length` to the
 * length it was declared at.
 *
 * The field is driven off the declared value first - the buffer carries
 * a `psdu_length` of its own before the declaration and the declaration
 * asks for a different one - because a RAL that never wrote the field
 * is indistinguishable from one that did wherever the two are already
 * equal. What says the declared length reached the PARTITION as well is
 * a region boundary, which is the only place it is observable from
 * outside: a range up to the declared end is well formed and one octet
 * past it is not. The boundary driven here is the first region's,
 * because the partition an image with no cipher realises claims neither
 * protection and leaves the other two empty.
 *
 * A refused declaration is driven too, because the write belongs to the
 * accepted path: a refusal leaves the standing partition in effect,
 * so a field written before the parameters were judged would describe a
 * partition that is not there.
 */
ZTEST(ral_buffer, test_a_declaration_writes_psdu_length)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	const uint16_t declared = 16;
	const uint16_t carried = 8;

	zassert_equal(pb->psdu_length, 0,
		      "Buffer_Create leaves no length behind");
	pb->psdu_length = carried;

	(void)configure_expect(pb, declared, 0, declared, RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_length, declared,
		      "the declaration did not write psdu_length");

	/* The declared length also reached the partition: the first
	 * region ends where the declaration put it, so a range up to that
	 * end is well formed and one octet past it is not. */
	zassert_equal(pb->psdu_region_unsecured_size, declared);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, declared,
			     RSTX_RAL_SUCCESS);
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
			     (uint16_t)(declared + 1),
			     RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);

	/* A second declaration at another length moves the region and the
	 * field together. */
	(void)configure_expect(pb, (uint16_t)(declared + 8), 0,
			       (uint16_t)(declared + 8), RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, declared + 8);
	zassert_equal(pb->psdu_length, declared + 8);

	/* A refusal writes neither: the sizes do not describe a partition
	 * of that PSDU, so the one standing keeps working. */
	(void)configure_expect(pb, (uint16_t)(declared + 1), 0, declared,
			       RSTX_RAL_ERROR_INVALID_PARAMETER);
	zassert_equal(pb->psdu_length, declared + 8,
		      "a refused declaration wrote psdu_length");
	zassert_equal(pb->psdu_region_unsecured_size, declared + 8);
}

/*
 * A successful declaration writes where each region starts and how
 * long it is. A reference is the declaration's to write and no later
 * command withdraws one, which the refused read at the end asserts.
 */
ZTEST(ral_buffer, test_region_pointers_report_the_partition)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint16_t offset = (uint16_t)(pb->psdu - pb->buffer_data);
	int base;
	const struct rstx_ral_event *evt;

	/* No partition: nothing to point at, and a read is refused. */
	base = rec.count;
	zassert_true(rstx_ral_buffer_ensure_available(
			     &ral, pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 0) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal((int)evt->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	/* The declaration moves the region boundaries and is separately
	 * forbidden to move the PSDU placement they are measured from. */
	zassert_equal((uint16_t)(pb->psdu - pb->buffer_data), offset,
		      "a region declaration moved the PSDU");

	base = rec.count;
	zassert_ok(rstx_ral_buffer_ensure_available(
		&ral, pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal_ptr(pb->psdu_region_unsecured,
			  pb->psdu,
			  "BUFFER_REGION_UNSECURED does not start at the PSDU");
	/* The three sizes are the other half of what the declaration
	 * writes: two are its own parameters and the third is what
	 * psdu_length leaves over. */
	zassert_equal(pb->psdu_region_unsecured_size, 8);
	zassert_equal(pb->psdu_region_authenticated_size, 0);
	zassert_equal(pb->psdu_region_encrypted_size, 0);

	/* The report is about the partition and not about how the range
	 * was addressed, so an absolute request carries it too. */
	base = rec.count;
	zassert_ok(rstx_ral_buffer_ensure_available(
		&ral, pb, RSTX_RAL_BUFFER_REGION_ABSOLUTE, 0, 4));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal_ptr(pb->psdu_region_unsecured,
			  pb->psdu);

	/*
	 * A failed read does not withdraw a reference: the declaration is
	 * what sets one and a reference states a POSITION rather than the
	 * outcome of any later command. The overrun is reported with the
	 * range status both commands name for it.
	 */
	base = rec.count;
	zassert_true(rstx_ral_buffer_ensure_available(
			     &ral, pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0,
			     9) < 0);
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_ENSURE_AVAILABLE_END);
	zassert_equal((int)evt->buffer_ensure_available_end.command_status,
		      (int)RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_equal_ptr(pb->psdu_region_unsecured,
			  pb->psdu,
			  "a refused read withdrew a region reference");

	/* The same overrun through Mark_Touched is the same status. */
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_equal_ptr(pb->psdu_region_unsecured, pb->psdu,
			  "a refused write withdrew a region reference");
}

/*
 * A reception owns all of `buffer_data` from the instant its schedule
 * is accepted, so a read of any range of the PSDU is refused while the
 * reception is live and served once its terminal event has returned the
 * octets. The first octet, a range from inside, the last octet and the
 * whole PSDU are driven. The reception is one over the unsecured
 * partition on a RAL with no cipher and no key ever installed, which
 * needs none: hold it to the key and no reception is ever accepted, so
 * nothing is owned.
 */
ZTEST(ral_buffer, test_a_reception_owns_the_buffer_while_it_runs)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	/* Before the schedule the octets are the caller's. The whole
	 * PSDU the declaration affords is addressable. */
	pb->psdu_length = pb->psdu_region_unsecured_size;
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);

	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);

	ensure_expect(pb, 0, 1, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 4, 8, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, (uint16_t)(pb->psdu_length - 1), pb->psdu_length,
		      RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 0, pb->psdu_length, RSTX_RAL_ERROR_DATA_NOT_READY);

	/* An empty range reaches no octet and is nobody's. */
	ensure_expect(pb, 4, 4, RSTX_RAL_SUCCESS);

	/* The deadline passes with no frame; ownership returns with the
	 * terminal event whatever it reports. */
	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
}

/*
 * Once a client has set `psdu_length` past the room behind the `psdu`
 * reference, a well-formed absolute range can name octets past
 * `buffer_data`, and ownership is judged over the octets inside it. Idle,
 * both commands serve a range straddling the buffer's end and one wholly
 * past it, the no-op they are on a GPPB. Under an accepted reception,
 * which owns all of `buffer_data`, the straddling range is refused
 * ERROR_DATA_NOT_READY for its octets inside, and the range wholly past
 * the buffer is served, since no operation owns an octet it names. The
 * length is written after the reception is accepted as well as before,
 * because a transmission cannot reach this state - its intake refuses a
 * PSDU past the buffer and the client may not move the field while it
 * runs - and a reception is the operation that owns what the range
 * straddles.
 */
ZTEST(ral_buffer, test_a_range_past_the_buffer_is_judged_by_its_octets_inside_it)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	const uint16_t room =
		(uint16_t)(sizeof(data) - (uint16_t)(pb->psdu - pb->buffer_data));
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	pb->psdu_length = (uint16_t)(room + 8u);
	ensure_expect(pb, (uint16_t)(room - 2u), (uint16_t)(room + 2u),
		      RSTX_RAL_SUCCESS);
	touch_expect(pb, (uint16_t)(room - 2u), (uint16_t)(room + 2u),
		     RSTX_RAL_SUCCESS);
	ensure_expect(pb, room, (uint16_t)(room + 4u), RSTX_RAL_SUCCESS);
	touch_expect(pb, room, (uint16_t)(room + 4u), RSTX_RAL_SUCCESS);

	pb->psdu_length = 0;
	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);
	pb->psdu_length = (uint16_t)(room + 8u);

	ensure_expect(pb, (uint16_t)(room - 2u), (uint16_t)(room + 2u),
		      RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_expect(pb, (uint16_t)(room - 2u), (uint16_t)(room + 2u),
		     RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, room, (uint16_t)(room + 4u), RSTX_RAL_SUCCESS);
	touch_expect(pb, room, (uint16_t)(room + 4u), RSTX_RAL_SUCCESS);

	/* The window passes with no frame and the reception concludes. */
	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
}

/*
 * A value of `addressing_mode` outside the parameter's Valid Range
 * names no region, and both range commands refuse it with
 * ERROR_INVALID_PARAMETER before its range is judged, and so before the
 * ownership of the range is asked about.
 *
 * Three states are driven because the rule is about which refusal is
 * nearer in each: with no partition declared the missing boundaries
 * are the nearer answer and both commands report them; with a
 * partition and nothing owning the buffer the parameter is the only
 * answer, whatever the range, an inverted one included; and with an
 * accepted reception owning every octet the parameter still is, which
 * is the state that separates this rule from the ownership one. The
 * in-enumeration controls are driven in that last state too, since a
 * test that drove only the unlisted value would also pass on a RAL
 * that refused every range there: a region-relative range is refused
 * for ownership through both commands, an absolute range of the PSDU
 * likewise, and an absolute empty range is served.
 *
 * The empty range is driven in both declared states for the reason it
 * is driven beside the ownership assertions: it reaches no octet and
 * is owned by nobody, so a binding that translated an unresolvable
 * mode into a range of its own choosing would answer it differently
 * from the one the caller passed.
 */
ZTEST(ral_buffer, test_a_mode_that_names_no_region_is_refused_before_ownership)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	const enum rstx_ral_buffer_region no_region =
		(enum rstx_ral_buffer_region)99;
	const uint16_t part_len = 8;
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	/* No partition: the boundaries are missing before the mode is. */
	ensure_region_expect(pb, no_region, 0, 4,
			     RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
	touch_region_expect(pb, no_region, 0, 4,
			    RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);

	(void)configure_expect(pb, part_len, 0, part_len, RSTX_RAL_SUCCESS);

	/* Declared, nothing owning: the parameter is the answer, and the
	 * range it was passed with does not change it. */
	ensure_region_expect(pb, no_region, 0, 4,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	ensure_region_expect(pb, no_region, 0, 0,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	ensure_region_expect(pb, no_region, 4, 4,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	ensure_region_expect(pb, no_region, 4, 2,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	touch_region_expect(pb, no_region, 0, 4,
			    RSTX_RAL_ERROR_INVALID_PARAMETER);
	touch_region_expect(pb, no_region, 4, 4,
			    RSTX_RAL_ERROR_INVALID_PARAMETER);
	touch_region_expect(pb, no_region, 4, 2,
			    RSTX_RAL_ERROR_INVALID_PARAMETER);

	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);

	/* Owned: still the parameter, from both commands and whatever the
	 * range. */
	ensure_region_expect(pb, no_region, 0, 4,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	ensure_region_expect(pb, no_region, 0, 0,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	ensure_region_expect(pb, no_region, 4, 4,
			     RSTX_RAL_ERROR_INVALID_PARAMETER);
	touch_region_expect(pb, no_region, 0, 4,
			    RSTX_RAL_ERROR_INVALID_PARAMETER);

	/* The controls, in the same state: a listed value reaches the
	 * ownership question the unlisted one never gets to. */
	ensure_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 4,
			     RSTX_RAL_ERROR_DATA_NOT_READY);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 4,
			    RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 0, 4, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 4, 4, RSTX_RAL_SUCCESS);

	/* Let the reception conclude, so the octets are the caller's
	 * again before the buffer goes out of scope. */
	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_RX_SCHEDULE_END);
}

/*
 * A partition declared over a PacketBuffer an accepted operation owns
 * octets of is refused, and the partition standing at the time keeps
 * deciding - which is what the second half asserts, by reading back a
 * size the refused declaration would have moved.
 */
ZTEST(ral_buffer, test_a_partition_is_refused_while_the_ral_owns_the_buffer)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	rstx_ral_instant_t now = rstx_sim_now(&ether);
	const struct rstx_ral_event *evt;
	struct rstx_ral_rx_params rx = {
		.packet = pb,
		.rx_min_at = now + 1000,
		.rx_max_at = now + 2000,
	};
	int base;

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, 8);

	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &rx));
	(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);

	(void)configure_expect(pb, 4, 0, 4, RSTX_RAL_ERROR_BUFFER_NOT_READY);
	zassert_equal(pb->psdu_region_unsecured_size, 8,
		      "a refused declaration moved the standing partition");

	base = rec.count;
	rstx_sim_advance_to(&ether, now + 8000);
	zassert_true(rec.count > base);
	evt = &rec.events[rec.count - 1];
	zassert_equal((int)evt->id, (int)RSTX_RAL_EVT_RX_SCHEDULE_END);

	/* Ownership back, so the same declaration is accepted. */
	(void)configure_expect(pb, 4, 0, 4, RSTX_RAL_SUCCESS);
	zassert_equal(pb->psdu_region_unsecured_size, 4);
}

/*
 * A transmission owns what it has COMMITTED and nothing else, so on the
 * explicit path the octets are the caller's until the commit reaches
 * them and the RAL's afterwards. The schedule this drives is one over
 * the unsecured partition on a RAL with no cipher and no key ever
 * installed, which needs none: hold it to the key and the intake rejects
 * it before a watermark can move. Driven with
 * `packet_implicit_commit = false`, which is the only way to observe the
 * watermark move; the shipped path commits the whole buffer at intake.
 */
ZTEST(ral_buffer, test_a_transmission_owns_what_it_committed)
{
	uint8_t data[64];
	struct rstx_ral_packet_buffer *pb = create_plain(data, sizeof(data));
	rstx_ral_instant_t tx_at = rstx_sim_now(&ether) + 1000;
	const struct rstx_ral_event *evt;
	struct rstx_ral_tx_params tx = {
		.packet = pb,
		.tx_at = tx_at,
		.packet_implicit_commit = false,
	};
	uint16_t psdu = (uint16_t)(pb->psdu - pb->buffer_data);
	int base;

	pb->psdu_length = 8;
	for (uint16_t i = 0; i < 8; i++) {
		data[psdu + i] = (uint8_t)(0xC0U + i);
	}

	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	(void)expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);

	/* Nothing committed yet, so nothing is the RAL's. */
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);

	base = rec.count;
	zassert_ok(rstx_ral_tx_data_commit(&ral,
					   RSTX_RAL_BUFFER_REGION_ABSOLUTE, 4));
	evt = expect_only(base, RSTX_RAL_EVT_TX_DATA_COMMIT_END);
	zassert_equal((int)evt->tx_data_commit_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	/* The committed prefix is the RAL's; the tail is still the
	 * caller's, which is the half a whole-buffer rule would lose. */
	ensure_expect(pb, 0, 1, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 3, 4, RSTX_RAL_ERROR_DATA_NOT_READY);
	ensure_expect(pb, 4, 8, RSTX_RAL_SUCCESS);

	base = rec.count;
	rstx_sim_advance_to(&ether, tx_at + 100000);
	zassert_true(rec.count > base);
	zassert_equal((int)rec.events[rec.count - 1].id,
		      (int)RSTX_RAL_EVT_TX_SCHEDULE_END);
	ensure_expect(pb, 0, 8, RSTX_RAL_SUCCESS);
}

/*
 * A refused reconfiguration leaves the partition already in effect
 * working, and neither outcome touches the content.
 */
ZTEST(ral_buffer, test_a_refused_partition_leaves_the_previous_one_in_effect)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	uint8_t before[32];

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = (uint8_t)(0xa0 + i);
	}
	memcpy(before, data, sizeof(data));

	(void)configure_expect(pb, 4, 4, 16,
			       RSTX_RAL_ERROR_UNSUPPORTED_PARTITION);

	/* The old boundary still decides: 8 is inside it and 9 is not. */
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			    RSTX_RAL_SUCCESS);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
			    RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_mem_equal(data, before, sizeof(data),
			  "a refused partition changed the content");

	/* An accepted one moves the boundary and still keeps the octets. */
	(void)configure_expect(pb, 12, 0, 12, RSTX_RAL_SUCCESS);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 12,
			    RSTX_RAL_SUCCESS);
	zassert_mem_equal(data, before, sizeof(data),
			  "a reconfigured partition discarded content");
}

/*
 * Delete discards the partition, so a pool slot handed to the next
 * create arrives unconfigured rather than carrying the boundaries of a
 * buffer that no longer exists.
 */
ZTEST(ral_buffer, test_delete_discards_the_partition)
{
	uint8_t data[32];
	struct rstx_ral_packet_buffer *pb = create_gppb(data, sizeof(data));
	struct rstx_ral_packet_buffer *again;

	(void)configure_expect(pb, 8, 0, 8, RSTX_RAL_SUCCESS);
	touch_region_expect(pb, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			    RSTX_RAL_SUCCESS);

	delete_expect(pb, RSTX_RAL_SUCCESS);

	again = create_gppb(data, sizeof(data));
	zassert_equal_ptr(again, pb, "the pool did not reuse the slot");
	touch_region_expect(again, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
			    RSTX_RAL_ERROR_REGION_NOT_CONFIGURED);
}

static void state_get_expect(enum rstx_ral_state expected)
{
	int base = rec.count;
	const struct rstx_ral_event *event;

	zassert_ok(rstx_ral_state_get(&ral));
	event = expect_only(base, RSTX_RAL_EVT_STATE_GET_END);
	zassert_equal(event->state_get_end.command_status, RSTX_RAL_SUCCESS);
	zassert_equal(event->state_get_end.ral_state, expected);
}

/* One `RAL_Nonce_Commit_Command`, read as the one end event it emits
 * with `status`, leaving the packet's octets as they were. */
static void nonce_commit_expect(struct rstx_ral_packet_buffer *packet,
				enum rstx_ral_status status,
				const uint8_t *before)
{
	int base = rec.count;
	int rc = rstx_ral_nonce_commit(&ral);
	const struct rstx_ral_event *event =
		expect_only(base, RSTX_RAL_EVT_NONCE_COMMIT_END);

	zassert_equal(event->nonce_commit_end.command_status, status,
		      "the nonce commit ended %d",
		      (int)event->nonce_commit_end.command_status);
	zassert_equal(rc == 0, status == RSTX_RAL_SUCCESS);
	zassert_mem_equal(packet->buffer_data, before, packet->buffer_size,
			  "the nonce commit changed the packet's octets");
}

/*
 * A RAL that has no cipher answers `RAL_Nonce_Commit_Command` exactly as
 * one that has: ERROR_NOT_ALLOWED in SLEEP and in IDLE, where no
 * scheduling command is active; SUCCESS for the active reception, whose
 * nonce is then committed and stays so until its end event, so a second
 * commit, PENDING or RUNNING, is ERROR_NONCE_ALREADY_COMMITTED; and
 * ERROR_NOT_ALLOWED again once the reception has ended. No cipher is not
 * a failure of the command. Packet octets, the declared boundary and the
 * reception remain unchanged: it still reaches its detection deadline.
 */
ZTEST(ral_buffer, test_a_ral_without_a_cipher_commits_a_nonce_as_any_ral_does)
{
	uint8_t data[32];
	uint8_t before[sizeof(data)];
	struct rstx_ral_packet_buffer *packet = create_gppb(data, sizeof(data));
	const struct rstx_ral_event *event;
	rstx_ral_instant_t now;
	int base;

	(void)configure_expect(packet, 8, 0, 8, RSTX_RAL_SUCCESS);
	memset(data, 0xa6, sizeof(data));
	memcpy(before, data, sizeof(before));
	zassert_ok(rstx_ral_state_sleep(&ral));
	rec.count = 0;
	nonce_commit_expect(packet, RSTX_RAL_ERROR_NOT_ALLOWED, before);
	state_get_expect(RSTX_RAL_STATE_SLEEP);
	zassert_ok(rstx_ral_state_wakeup(&ral));
	rec.count = 0;
	nonce_commit_expect(packet, RSTX_RAL_ERROR_NOT_ALLOWED, before);
	state_get_expect(RSTX_RAL_STATE_IDLE);

	now = rstx_sim_now(&ether);
	struct rstx_ral_rx_params params = {
		.packet = packet,
		.rx_min_at = now + 1000U,
		.rx_max_at = now + 5000U,
	};

	base = rec.count;
	zassert_ok(rstx_ral_rx_schedule(&ral, &params));
	event = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal(event->command_status.command_status, RSTX_RAL_ACCEPTED);
	rec.count = 0;
	nonce_commit_expect(packet, RSTX_RAL_SUCCESS, before);
	state_get_expect(RSTX_RAL_STATE_PENDING);
	nonce_commit_expect(packet, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED,
			    before);
	rstx_sim_advance_to(&ether, now + 1500U);
	rec.count = 0;
	state_get_expect(RSTX_RAL_STATE_RUNNING);
	nonce_commit_expect(packet, RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED,
			    before);

	rec.count = 0;
	rstx_sim_advance_to(&ether, now + 8000U);
	event = expect_only(0, RSTX_RAL_EVT_RX_SCHEDULE_END);
	zassert_equal(event->rx_schedule_end.command_status,
		RSTX_RAL_ERROR_DETECTION_TIMEOUT);
	zassert_equal(packet->psdu_length, 8);
	rec.count = 0;
	nonce_commit_expect(packet, RSTX_RAL_ERROR_NOT_ALLOWED, before);
	state_get_expect(RSTX_RAL_STATE_IDLE);
	ensure_region_expect(packet, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 8,
		RSTX_RAL_SUCCESS);
	ensure_region_expect(packet, RSTX_RAL_BUFFER_REGION_UNSECURED, 0, 9,
		RSTX_RAL_ERROR_INVALID_BUFFER_RANGE);
	zassert_mem_equal(data, before, sizeof(data));
}
