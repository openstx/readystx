/*
 * ReadySTX spec conformance: RAL Configuration Service
 *
 * Quirk resolutions: read-only writes answer NOT_ALLOWED, Get emits
 * the Get end event (spec typo), "action ACTIVE or PENDING" is read as
 * RAL state PENDING or RUNNING. Events are recorded from the
 * synchronous callback.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <sim/sim_port.h>

#define REC_MAX 32

static struct rstx_sim_ether ether;
static struct rstx_sim_node node;
static struct rstx_ral ral;

/* The instance the command helpers below drive. It is the simulator's
 * RAL for every test but the permissive-port one, which needs a second
 * platform to show that the refusals are the service's own. */
static struct rstx_ral *ral_under_test = &ral;

static struct {
	struct rstx_ral_event events[REC_MAX];
	int count;
} rec;

static void record_cb(struct rstx_ral *r, const struct rstx_ral_event *event,
		      void *user_data)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user_data);

	zassert_true(rec.count < REC_MAX, "event recorder overflow");
	rec.events[rec.count++] = *event;
}

/* Fresh ether + node + RAL; a fresh RAL is in SLEEP, so wake it. */
static void world_init(const struct rstx_sim_config *cfg)
{
	const struct rstx_ral_port *port;

	rstx_sim_ether_init(&ether, cfg);
	port = rstx_sim_node_init(&node, &ether);
	zassert_not_null(port);
	zassert_ok(rstx_ral_init(&ral, port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral));
	ral_under_test = &ral;
	rec.count = 0;
}

/* The same world, behind a port the suite declares to stand in for one
 * a named standard defines. Which standard defines the simulated PHY is
 * that PHY's own (rstx_sim_phy), so a test that needs another says so in
 * a COPY of the port's descriptor and binds the copy: the oracle grows
 * no framing from it, the declaration is only what tells the
 * Configuration Service which imported PHY PIB definitions reach this
 * PHY, and the model asserts that it carries no PPDU for such a port.
 * The RAL holds the copy, so nothing may write `node.port` once one is
 * bound. */
static void world_init_declared(const struct rstx_sim_config *cfg,
				struct rstx_ral_port *copy,
				struct rstx_ral *target,
				enum rstx_ral_phy_standard standard)
{
	const struct rstx_ral_port *port;

	rstx_sim_ether_init(&ether, cfg);
	port = rstx_sim_node_init(&node, &ether);
	zassert_not_null(port);
	*copy = *port;
	copy->phy_standard = standard;
	zassert_ok(rstx_ral_init(target, copy, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(target));
	ral_under_test = target;
	rec.count = 0;
}

static void world_init_phy(enum rstx_ral_phy_standard standard)
{
	static struct rstx_ral_port phy_port;
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	world_init_declared(&cfg, &phy_port, &ral, standard);
}

/* The same world with a different wake cost. */
static void world_init_wake(uint32_t ticks)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.wake_latency = ticks;
	world_init(&cfg);
}

/* The same world with a different detection interval, for the same
 * reason the width helper below exists. */
static void world_init_detect(uint32_t ticks)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.detect_interval = ticks;
	world_init(&cfg);
}

/* The same world with a different scheduling lead, so the attribute
 * reporting it can be shown to follow the port. The value is also what
 * the Executor's intake compares a target against, which is what makes
 * a moved lead observable twice over. */
static void world_init_lead(uint32_t ticks)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.min_schedule_lead = ticks;
	world_init(&cfg);
}

/* The same world with a different on-air lead ahead of the PTA, for the
 * same reason the lead helper exists. */
static void world_init_pta_lead(uint32_t ticks)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.pta_air_lead = ticks;
	world_init(&cfg);
}

/* The same world with a different tick counter width, so an attribute
 * that reports one can be shown to follow the port rather than a
 * constant the service holds. */
static void world_init_width(uint8_t width)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.tick_counter_width = width;
	world_init(&cfg);
}

static const struct rstx_ral_event *expect_only(int base,
						enum rstx_ral_event_id id)
{
	zassert_equal(rec.count, base + 1, "expected exactly one event, got %d",
		      rec.count - base);
	zassert_equal((int)rec.events[base].id, (int)id, "unexpected event id");
	return &rec.events[base];
}

/* Conf_Set expecting the given terminal status.
 * Exactly one Set end event per Set command. The end event
 * echoes the targeted attribute. */
static void conf_set_expect(enum rstx_ral_conf_attr attribute,
			    rstx_ral_conf_value_t value,
			    enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_conf_set(ral_under_test, attribute, value);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_CONF_SET_END);
	zassert_equal((int)evt->conf_set_end.command_status, (int)status);
	zassert_equal((int)evt->conf_set_end.attribute, (int)attribute);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
}

/* Conf_Get expecting the given terminal status; returns the value.
 * Exactly one Get end event per Get command. The end event echoes
 * the targeted attribute. */
static rstx_ral_conf_value_t conf_get_expect(enum rstx_ral_conf_attr attribute,
					     enum rstx_ral_status status)
{
	int base = rec.count;
	int ret = rstx_ral_conf_get(ral_under_test, attribute);
	const struct rstx_ral_event *evt;

	evt = expect_only(base, RSTX_RAL_EVT_CONF_GET_END);
	zassert_equal((int)evt->conf_get_end.command_status, (int)status);
	zassert_equal((int)evt->conf_get_end.attribute, (int)attribute);
	if (status == RSTX_RAL_SUCCESS) {
		zassert_ok(ret);
	} else {
		zassert_true(ret < 0);
	}
	return evt->conf_get_end.value;
}

static rstx_ral_conf_value_t conf_get_ok(enum rstx_ral_conf_attr attribute)
{
	return conf_get_expect(attribute, RSTX_RAL_SUCCESS);
}

static void assert_ral_state(enum rstx_ral_state expected)
{
	int base = rec.count;
	const struct rstx_ral_event *evt;

	zassert_ok(rstx_ral_state_get(ral_under_test));
	evt = expect_only(base, RSTX_RAL_EVT_STATE_GET_END);
	zassert_equal((int)evt->state_get_end.ral_state, (int)expected);
}

static void *suite_setup(void)
{
	return NULL;
}

static void suite_before(void *fixture)
{
	ARG_UNUSED(fixture);
	world_init(NULL);
}

ZTEST_SUITE(ral_conf, NULL, suite_setup, suite_before, NULL, NULL);

/*
 * Set on a writable attribute applies the value and ends with SUCCESS;
 * subsequent Gets return it without modifying state.
 *
 * "Without modifying the radio state" is asserted as the radio state
 * and not only as the value: a Get is taken with the RAL in each of the
 * two states a Get is answered in, and the state afterwards is the one
 * it was in before. A repeated Get returning the same value says the
 * ATTRIBUTE did not move, which is the other half. */
ZTEST(ral_conf, test_set_get_roundtrip)
{
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 5, RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5);
	/* A repeated Get returns the identical value */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5);

	/* The radio-state half. */
	assert_ral_state(RSTX_RAL_STATE_IDLE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5);
	assert_ral_state(RSTX_RAL_STATE_IDLE);

	zassert_ok(rstx_ral_state_sleep(ral_under_test));
	assert_ral_state(RSTX_RAL_STATE_SLEEP);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5);
	assert_ral_state(RSTX_RAL_STATE_SLEEP);
}

/* A value failing validation ends the Set with INVALID_VALUE and
 * leaves the previous value in place, and the constraint that fails it
 * is the one every port enforces. */
ZTEST(ral_conf, test_set_invalid_value)
{
	/* phyTxPower must not exceed the phyMaxTxPower the bound port
	 * serves, on every port and not just this one */
	rstx_ral_conf_value_t max = conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_TX_POWER);

	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 5, RSTX_RAL_SUCCESS);
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, max + 1,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5,
		      "rejected Set must not change the attribute");
	/* The bound is where the port put it and not one step below it:
	 * the advertised maximum is ACCEPTED, so a ceiling off by one
	 * cannot pass for the right one. */
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, max, RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), max,
		      "the advertised maximum must be writable");
}

/* A `phyCurrentChannelInfo` the bound PHY cannot name is refused with
 * `INVALID_VALUE` and leaves the radio on the channel it was on. The
 * port's own parser tests show which values a PHY descriptor rejects;
 * what they cannot show is the composition - the status a client is
 * told and the value it reads back afterwards - and that is what this
 * asserts. The simulated PHY is given a plan with a top for it, because
 * an abstract radio that accepts every value leaves the refusal
 * unreachable, and an unreachable refusal reads as a property the
 * service has. */
ZTEST(ral_conf, test_a_channel_outside_the_plan_is_refused)
{
	rstx_sim_node_set_channel_limit(&node, 20u);

	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO, 11,
			RSTX_RAL_SUCCESS);
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO, 21,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO), 11,
		      "a refused channel write changed the channel");
}

/*
 * The attributes the snapshot marks read-only reject Set with
 * NOT_ALLOWED and keep serving the port-derived value through Get - for
 * radioTimeFrequency, the port's declared RAL_TICK_FREQ_HZ, and for
 * fcsLength and nonceSize the zero of a PSDU that carries no FCS and of
 * an image that binds no cipher. */
ZTEST(ral_conf, test_readonly_attributes)
{
	static const struct {
		enum rstx_ral_conf_attr attribute;
		bool check_value;
		rstx_ral_conf_value_t expected;
	} ro[] = {
		{ RSTX_RAL_ATTR_PHY_MAX_TX_POWER, false, 0 },
		/* constant 0, consistent with a RAL without TCPBs */
		{ RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB, true, 0 },
		/* port buffer_space_margin, configured below */
		{ RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN, true, 6 },
		/* RAL_TICK_FREQ_HZ = port tick_freq_hz */
		{ RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY, true, 16000000 },
		/* the default simulated PSDU carries no FCS */
		{ RSTX_RAL_ATTR_FCS_LENGTH, true, 0 },
		/* this image binds no cipher */
		{ RSTX_RAL_ATTR_NONCE_SIZE, true, 0 },
	};
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.buffer_space_margin = 6;
	world_init(&cfg);

	for (size_t i = 0; i < ARRAY_SIZE(ro); i++) {
		rstx_ral_conf_value_t before = conf_get_ok(ro[i].attribute);

		if (ro[i].check_value) {
			zassert_equal(before, ro[i].expected, "attr %d value",
				      (int)ro[i].attribute);
		}
		conf_set_expect(ro[i].attribute, before + 1,
				RSTX_RAL_ERROR_NOT_ALLOWED);
		zassert_equal(conf_get_ok(ro[i].attribute), before,
			      "attr %d changed by rejected Set",
			      (int)ro[i].attribute);
	}
}

/* Set and Get on an unsupported attribute end immediately with
 * NOT_ALLOWED and perform no other activity. Both end events echo the
 * attribute the command carried, which on this path is outside the
 * parameter's own valid range - `conf_set_expect` and `conf_get_expect`
 * assert that echo for every outcome, and the attribute here is beyond
 * the implemented set. */
ZTEST(ral_conf, test_unsupported_attribute)
{
	/* UWB attributes (phyHrpUwb*) are unsupported on this PHY and
	 * have no enum value; an id beyond the implemented set stands in
	 * for them. */
	enum rstx_ral_conf_attr uwb =
		(enum rstx_ral_conf_attr)(RSTX_RAL_ATTR_COUNT + 3);

	conf_set_expect(uwb, 1, RSTX_RAL_ERROR_NOT_ALLOWED);
	conf_get_expect(uwb, RSTX_RAL_ERROR_NOT_ALLOWED);
	/* no other activity: the service keeps answering normally */
	conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER);
}

/*
 * The generic attribute ReadySTX does not implement answers NOT_ALLOWED to
 * both commands whatever the bound PHY is, and a Get after a rejected Set does
 * not report a stored value - the refusal is the whole behavior. It is the
 * service's refusal rather than a platform's, which keeps the oracle and the
 * port from answering differently.
 */
ZTEST(ral_conf, test_named_unsupported_attribute)
{
	static const enum rstx_ral_phy_standard standards[] = {
		RSTX_RAL_PHY_STANDARD_NONE,
		RSTX_RAL_PHY_STANDARD_IEEE_802_15_4,
		RSTX_RAL_PHY_STANDARD_BLUETOOTH,
	};

	for (size_t i = 0; i < ARRAY_SIZE(standards); i++) {
		world_init_phy(standards[i]);

		conf_get_expect(RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER,
				RSTX_RAL_ERROR_NOT_ALLOWED);
		conf_set_expect(RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER, 3,
				RSTX_RAL_ERROR_NOT_ALLOWED);
		conf_get_expect(RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER,
				RSTX_RAL_ERROR_NOT_ALLOWED);

		/* No other activity: the implemented attributes still
		 * answer, and the one power this RAL does have is
		 * untouched. */
		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 0);
	}
}

/* The executed instance of the IEEE-match sentence: where the bound PHY
 * is one IEEE 802.15.4-2024 defines, phyCurrentCode is not
 * inapplicable - Table 12-14 of the clause ral-config-service.md imports
 * gives it the value zero on every PHY that standard defines except the
 * HRP UWB and CSS PHYs, so a Get answers SUCCESS with 0. The snapshot
 * lists the attribute without the read-only mark, so a Set is validated
 * against that value rather than refused: a Set of zero ends SUCCESS and
 * a Get still reads zero, and any other value fails validation with
 * INVALID_VALUE and changes nothing. */
ZTEST(ral_conf, test_current_code_is_zero_on_an_ieee_phy)
{
	world_init_phy(RSTX_RAL_PHY_STANDARD_IEEE_802_15_4);

	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "an IEEE-defined PHY answers the standard's value");

	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 0, RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "a write of the value served reads back");
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 1,
			RSTX_RAL_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 7,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "a refused Set must not change the value served");

	/* No other activity either way. */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 0);
}

/*
 * The two Bluetooth link layer parameters are writable where the bound
 * PHY declares that standard, and the write reaches the port rather
 * than being stored by the service.
 *
 * That last part is what the test is for, and what makes the read-back
 * discriminating is the read PATH rather than a counter beside it:
 * `rstx_ral_conf_get` serves this group through `conf_read_from_port`,
 * so what comes back is the port's own value. A service that swallowed
 * the write and answered a copy of its own would fail here, which is
 * the failure a client otherwise cannot see - it reads correctly and
 * nothing goes on air.
 *
 * The upper bound on the checksum is asserted because it is the one
 * constraint a RAL may impose: the Link Layer's rules about an address
 * it generates are not constraints on one a client supplies, but a
 * 24-bit register cannot hold a wider value.
 *
 * Both ends of each domain are then written and read back, because the
 * domain is the port's rather than the service's: `rstx_ral_conf_set`
 * hands the value to the port's `conf_apply` unexamined, so a port that
 * narrowed either space would answer every interior value correctly and
 * be seen only at an end. The checksum's highest accepted value sits one
 * below the refused one, so the bound is pinned from both sides.
 *
 * Its STATUS is asserted beside the off-group refusal for the same
 * reason the two are in one test: they are the two different answers
 * this attribute can give, and a port that returned one refusal for
 * both would tell a client it may not write an attribute it may. The
 * width failure is a permitted write failing validation
 * (`INVALID_VALUE`); the off-group write names an attribute the
 * bound PHY does not have (`NOT_ALLOWED`).
 */
ZTEST(ral_conf, test_the_bluetooth_pair_is_writable)
{
	world_init_phy(RSTX_RAL_PHY_STANDARD_BLUETOOTH);

	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS, 0x8e89bed6UL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS),
		      0x8e89bed6UL, "a written access address reads back");

	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT, 0x555555UL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT), 0x555555UL,
		      "a written checksum initialisation reads back");

	/* Wider than the register the standard defines. */
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT, 0x1000000UL,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT), 0x555555UL,
		      "a refused write leaves the value alone");

	/* Both ends of each domain. Each read-back differs from the value
	 * standing before its write, so a port that accepted and dropped
	 * the value fails as surely as one that refused it. */
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT, 0x000000UL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT), 0x000000UL,
		      "the lowest 24-bit checksum initialisation is valid");
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT, 0xffffffUL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT), 0xffffffUL,
		      "the highest 24-bit checksum initialisation is valid");
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS, 0x00000000UL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS),
		      0x00000000UL, "the lowest 32-bit access address is valid");
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS, 0xffffffffUL,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS),
		      0xffffffffUL, "the highest 32-bit access address is valid");

	/* Off the group, a write is refused for the same reason a read
	 * is: the bound PHY is not one the group describes. */
	world_init_phy(RSTX_RAL_PHY_STANDARD_IEEE_802_15_4);
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS, 1,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT, 1,
			RSTX_RAL_ERROR_NOT_ALLOWED);
}

/*
 * `radioWakeupTime` reads the bound port's wake interval and refuses a
 * write.
 *
 * Read against a port the test changes, for the reason the two
 * attributes above are: a constant would pass the default. Zero is
 * asserted as a legal answer rather than an absent one - a platform
 * whose radio is operational the instant it is asked for is what the
 * simulator's default models, and a client reading zero has been told
 * something.
 *
 * A Core rule rests on this too: the Core sentence promising a
 * read-only wake interval is satisfied by the attribute this asserts,
 * so what verifies it there is the attribute being served here.
 */
ZTEST(ral_conf, test_radio_wakeup_time_is_the_ports)
{
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_WAKEUP_TIME), 0,
		      "the simulator wakes instantly by default, and says so");

	conf_set_expect(RSTX_RAL_ATTR_RADIO_WAKEUP_TIME, 100,
			RSTX_RAL_ERROR_NOT_ALLOWED);

	world_init_wake(2048);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_WAKEUP_TIME), 2048,
		      "the interval follows the port that is bound");
}

/*
 * `phyDetectionInterval` reads the bound port's detection interval and
 * refuses a write.
 *
 * Asserted against a port the test changes, for the same reason the
 * width beside it is: a service answering any constant would pass the
 * default. The quantity is the one a client needs to evaluate the
 * receive procedure's own derivation of a discovery window, so what the
 * test pins is that the number a client reads is the number the
 * platform will actually act on.
 */
ZTEST(ral_conf, test_phy_detection_interval_is_the_ports)
{
	struct rstx_sim_config def;
	rstx_ral_conf_value_t got;

	rstx_sim_config_default(&def);
	got = conf_get_ok(RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL);
	zassert_equal(got, def.detect_interval,
		      "the interval is the bound port's");

	conf_set_expect(RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL, 99,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL), got,
		      "a refused write leaves the interval alone");

	world_init_detect(4321);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL), 4321,
		      "the interval follows the port that is bound");
}

/*
 * `phyPtaLead` reads the bound port's on-air lead ahead of the PTA and
 * refuses a write.
 *
 * Asserted against a port the test moves, for the reason every served
 * attribute here is: the simulator's default is zero - a true value for
 * a model whose PTA appears on air with nothing ahead of it - so a
 * service answering the constant zero would pass the default, and the
 * third step is the discriminating one.
 */
ZTEST(ral_conf, test_phy_pta_lead_is_the_ports)
{
	struct rstx_sim_config def;
	rstx_ral_conf_value_t got;

	rstx_sim_config_default(&def);
	got = conf_get_ok(RSTX_RAL_ATTR_PHY_PTA_LEAD);
	zassert_equal(got, def.pta_air_lead,
		      "the lead ahead of the PTA is the bound port's");

	conf_set_expect(RSTX_RAL_ATTR_PHY_PTA_LEAD, 99,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_PTA_LEAD), got,
		      "a refused write leaves the lead alone");

	world_init_pta_lead(3072);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_PTA_LEAD), 3072,
		      "the lead follows the port that is bound");
}

/*
 * `radioSchedulingLead` reads the bound port's minimum scheduling
 * lead and refuses a write.
 *
 * Asserted against a port the test moves, for the same reason the
 * detection interval beside it is: a service answering any constant
 * would pass the default. What makes the number worth serving is that
 * it is the SAME field the intake compares a target against
 * (`schedule_target_ok`), so the attribute cannot report
 * one bound while the Executor enforces another; the intake's own side
 * of that is the exec suite's, which arms at the tightest legal target.
 * A neighbouring descriptor field served here instead is the fault this
 * test catches.
 */
ZTEST(ral_conf, test_radio_scheduling_lead_is_the_bound_the_intake_uses)
{
	struct rstx_sim_config def;
	rstx_ral_conf_value_t got;

	rstx_sim_config_default(&def);
	got = conf_get_ok(RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD);
	zassert_equal(got, def.min_schedule_lead,
		      "the lead is the bound port's");

	conf_set_expect(RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD, 99,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD), got,
		      "a refused write leaves the lead alone");

	world_init_lead(1024);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD), 1024,
		      "the lead follows the port that is bound");
}

/*
 * `radioTimeCounterWidth` reads the bound port's counter width and
 * refuses a write, and the simulator's default port declares the 64
 * bits the nRF52 port does.
 *
 * The value is asserted against a port the test CHANGES rather than
 * against the default, because a service that returned any constant
 * would pass the default. What the attribute is for is the pair: with
 * the frequency beside it a client computes the wraparound period, so
 * the test reads both.
 */
ZTEST(ral_conf, test_radio_time_counter_width_is_the_ports)
{
	rstx_ral_conf_value_t width;
	rstx_ral_conf_value_t hz;

	struct rstx_sim_config def;

	rstx_sim_config_default(&def);
	width = conf_get_ok(RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH);
	hz = conf_get_ok(RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY);
	zassert_equal(width, def.tick_counter_width,
		      "the width is the bound port's");
	zassert_equal(width, 64u, "the default port does not declare 64 bits");
	zassert_true(hz > 0, "the frequency is served beside it");

	conf_set_expect(RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH, 24,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH),
		      width, "a refused write leaves the width alone");

	/* A different port, so the answer is not a constant this service
	 * happens to hold. */
	world_init_width(20);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH), 20,
		      "the width follows the port that is bound");
}

/* Where the bound PHY is one IEEE 802.15.4-2024 does not define, the
 * imported definition reaches nothing - a Bluetooth LE PHY has no entry
 * in Table 12-14, and neither has the simulator's invented radio - so
 * the value is this project's pick rather than the standard's. The pick
 * is zero and the Get is NOT refused, which is the value this project
 * proposes for such a PHY, run here rather than only proposed.
 *
 * The WRITE is validated against that value as it is on an IEEE-defined
 * PHY: zero is accepted and changes nothing, any other value fails
 * validation. The IEEE-defined half is
 * test_current_code_is_zero_on_an_ieee_phy, and it answers the same
 * zero for a different reason - there the standard supplies it. */
ZTEST(ral_conf, test_phy_current_code_reads_zero_off_the_standards_reach)
{
	static const enum rstx_ral_phy_standard standards[] = {
		RSTX_RAL_PHY_STANDARD_BLUETOOTH,
		RSTX_RAL_PHY_STANDARD_NONE,
	};

	/* The default world first: the simulated PHY declares NONE
	 * (rstx_sim_phy), which is what every other suite binds, so it is
	 * asserted rather than assumed; a test reaching another
	 * declaration binds a copy of the descriptor. */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "the simulator's declared NONE answers zero, not a "
		      "refusal");

	for (size_t i = 0; i < ARRAY_SIZE(standards); i++) {
		world_init_phy(standards[i]);

		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
			      "a read off the standard's reach answers zero");
		conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 0,
				RSTX_RAL_SUCCESS);
		conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 1,
				RSTX_RAL_ERROR_INVALID_VALUE);
		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
			      "a refused write leaves the value alone");

		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 0);
	}
}

/* phyTxPower is signed dBm in two's complement, so a negative power
 * is a legal value and not a huge unsigned one; the bound that
 * rejects is phyMaxTxPower. */
ZTEST(ral_conf, test_tx_power_is_signed_dbm)
{
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER,
			(rstx_ral_conf_value_t)(int32_t)-20, RSTX_RAL_SUCCESS);
	zassert_equal((int32_t)conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), -20);
}

/* One-event rejection paths: while the RAL is PENDING or RUNNING both
 * Set and Get end immediately with NOT_ALLOWED and change nothing. The
 * Get half emits the Get command's own terminal event, which is this
 * project's rule and not the sentence the snapshot writes: that one
 * names the Set command's event and a field it does not have. */
ZTEST(ral_conf, test_rejected_while_pending_or_running)
{
	static uint8_t data[32];
	struct rstx_ral_packet_buffer *pb;
	const struct rstx_ral_event *evt;
	uint64_t tx_at;
	int base;

	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 3, RSTX_RAL_SUCCESS);

	base = rec.count;
	zassert_ok(rstx_ral_buffer_create(&ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  data, sizeof(data)));
	evt = expect_only(base, RSTX_RAL_EVT_BUFFER_CREATE_END);
	pb = evt->buffer_create_end.packet_buffer;
	zassert_not_null(pb);
	/* The partition a RAL binding no cipher realises, the whole PSDU
	 * plain: a transmission from a buffer with none is rejected. */
	zassert_ok(rstx_ral_buffer_configure_regions(
		&ral, pb,
		(uint16_t)(sizeof(data) - (uint16_t)(pb->psdu - pb->buffer_data) -
			   ral.port->psdu_fcs_octets),
		0, (uint16_t)(sizeof(data) - (uint16_t)(pb->psdu - pb->buffer_data))));
	pb->psdu_length = 4;

	tx_at = rstx_sim_now(&ether) + 1000;
	const struct rstx_ral_tx_params tx = {
		.packet = pb,
		.tx_at = tx_at,
		.packet_implicit_commit = true,
	};

	base = rec.count;
	zassert_ok(rstx_ral_tx_schedule(&ral, &tx));
	evt = expect_only(base, RSTX_RAL_EVT_COMMAND_STATUS);
	zassert_equal((int)evt->command_status.command_id,
		      (int)RSTX_RAL_CMD_TX_SCHEDULE);
	zassert_equal((int)evt->command_status.command_status,
		      (int)RSTX_RAL_ACCEPTED);

	assert_ral_state(RSTX_RAL_STATE_PENDING);
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 7,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	conf_get_expect(RSTX_RAL_ATTR_PHY_TX_POWER,
			RSTX_RAL_ERROR_NOT_ALLOWED);

	/* ramp-up starts min_schedule_lead before the PTA */
	rstx_sim_advance_to(&ether, tx_at - ether.cfg.min_schedule_lead);
	assert_ral_state(RSTX_RAL_STATE_RUNNING);
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 7,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	conf_get_expect(RSTX_RAL_ATTR_PHY_TX_POWER,
			RSTX_RAL_ERROR_NOT_ALLOWED);

	/* frame airtime: (psdu_length + crc_octets) * ticks_per_octet */
	base = rec.count;
	rstx_sim_advance_to(&ether, tx_at + (4 + ether.cfg.crc_octets) *
					    ether.cfg.ticks_per_octet);
	evt = expect_only(base, RSTX_RAL_EVT_TX_SCHEDULE_END);
	zassert_equal((int)evt->tx_schedule_end.command_status,
		      (int)RSTX_RAL_SUCCESS);

	assert_ral_state(RSTX_RAL_STATE_IDLE);
	/* the rejected Sets performed no other activity */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 3);
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 7, RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 7);
}

/* ------------------------------------------------------------------ */
/* A platform that would answer everything                             */
/* ------------------------------------------------------------------ */

/*
 * This project asks every platform to refuse the read-only attributes and
 * `phyBroadcastTxPower`, and the service refuses them itself so that no
 * future port can quietly answer differently; it validates the writes of
 * `phyCurrentCode` and `phyMaxPacketSize` itself for the same reason.
 * That is a property of the code rather than of an event sequence: with
 * a conforming port beneath it, routing an attribute to the port and
 * refusing it in the service are indistinguishable. This port is the
 * missing half of the experiment - it accepts every attribute of both
 * commands - so a service that delegated instead of refusing would
 * report SUCCESS here.
 */
static struct {
	int applies;	/* conf_apply calls the service let through */
	int reads;	/* conf_read calls the service let through */
} lax;

/* The value the port would serve, chosen so it cannot be mistaken for
 * a descriptor constant. */
#define LAX_PORT_VALUE 0x5au

static rstx_ral_instant_t lax_time_now(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	return 0;
}

static int lax_conf_apply(const struct rstx_ral_port *port,
			  enum rstx_ral_conf_attr attribute,
			  rstx_ral_conf_value_t value)
{
	ARG_UNUSED(port);
	ARG_UNUSED(attribute);
	ARG_UNUSED(value);
	lax.applies++;
	return 0;
}

static int lax_conf_read(const struct rstx_ral_port *port,
			 enum rstx_ral_conf_attr attribute,
			 rstx_ral_conf_value_t *value)
{
	ARG_UNUSED(port);
	ARG_UNUSED(attribute);
	lax.reads++;
	*value = LAX_PORT_VALUE;
	return 0;
}

/* No radio operations: this suite issues configuration commands only,
 * so the executor entry points are never reached. */
static const struct rstx_ral_port_ops lax_ops = {
	.time_now = lax_time_now,
	.conf_apply = lax_conf_apply,
	.conf_read = lax_conf_read,
};

static const struct rstx_ral_port lax_port = {
	.ops = &lax_ops,
	.tick_counter_width = 32,
	.tick_freq_hz = 32000000,
	.buffer_space_margin = 2,
	.psdu_offset = 2,
	.phy_max_psdu_length = 127,
	/* A PHY IEEE 802.15.4-2024 does not define, so phyCurrentCode has
	 * no imported value here either. */
	.phy_standard = RSTX_RAL_PHY_STANDARD_BLUETOOTH,
	.min_schedule_lead = 640,
};

/* The same permissive platform, declaring the standard that DOES define
 * its PHY: the one port where phyCurrentCode has a value to serve. */
static const struct rstx_ral_port lax_ieee_port = {
	.ops = &lax_ops,
	.tick_counter_width = 32,
	.tick_freq_hz = 32000000,
	.buffer_space_margin = 2,
	.psdu_offset = 2,
	.phy_max_psdu_length = 127,
	.psdu_fcs_octets = 2,
	.phy_standard = RSTX_RAL_PHY_STANDARD_IEEE_802_15_4,
	.min_schedule_lead = 640,
};

/*
 * The refusals belong to the service, not to the platform. Against a
 * port that accepts everything, a read-only attribute, an unimplemented
 * generic attribute and an unknown id still answer NOT_ALLOWED, a write
 * of `phyCurrentCode` or `phyMaxPacketSize` is validated by the service
 * against the one value the attribute has and never reaches the port's
 * setter, the locally served attributes still come from the port
 * DESCRIPTOR rather than from the port's reader - radioTimeFrequency
 * answering this port's 32 MHz, not a baked-in rate, is what shows that
 * radioTimeFrequency reports the port's RAL_TICK_FREQ_HZ - and the one
 * read-only attribute that has no descriptor field still reaches that
 * reader. The attributes the snapshot keys on the FCS and the cipher are
 * the service's alike: `fcsLength` and `nonceSize` refuse a Set and
 * answer from the descriptor and the image, and `micSize` on a RAL with
 * no cipher - which this port binds - ends a write INVALID_VALUE and
 * reads 0, the port asked neither time. */
ZTEST(ral_conf, test_service_refuses_what_a_port_would_accept)
{
	static struct rstx_ral lax_ral;
	static const enum rstx_ral_conf_attr refused_both[] = {
		/* read-only */
		RSTX_RAL_ATTR_PHY_MAX_TX_POWER,
		RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY,
		RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN,
		RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB,
		RSTX_RAL_ATTR_FCS_LENGTH,
		RSTX_RAL_ATTR_NONCE_SIZE,
		/* named but unimplemented */
		RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER,
		/* the UWB group and any unknown id */
		(enum rstx_ral_conf_attr)(RSTX_RAL_ATTR_COUNT + 3),
	};
	int reads;

	zassert_ok(rstx_ral_init(&lax_ral, &lax_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&lax_ral));
	ral_under_test = &lax_ral;
	rec.count = 0;
	lax.applies = 0;
	lax.reads = 0;

	/* Control: the port is reachable, so every refusal below is the
	 * service declining and not a port that was never asked. */
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 5, RSTX_RAL_SUCCESS);
	zassert_equal(lax.applies, 1, "a PHY attribute must reach the port");
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER),
		      LAX_PORT_VALUE, "a PHY attribute must be read from the port");
	zassert_equal(lax.reads, 1);

	for (size_t i = 0; i < ARRAY_SIZE(refused_both); i++) {
		conf_set_expect(refused_both[i], 1, RSTX_RAL_ERROR_NOT_ALLOWED);
		zassert_equal(lax.applies, 1,
			      "attr %d was offered to the port",
			      (int)refused_both[i]);
	}

	/* The two writable attributes that hold one value on the bound
	 * PHY are validated by the service: the value is accepted, any
	 * other fails validation, and neither reaches the port's setter.
	 * This port declares no IEEE-defined PHY, so phyCurrentCode's
	 * value is the zero this project picks; phyMaxPacketSize's is
	 * the descriptor's. */
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 0, RSTX_RAL_SUCCESS);
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 1,
			RSTX_RAL_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 127,
			RSTX_RAL_SUCCESS);
	conf_set_expect(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 128,
			RSTX_RAL_ERROR_INVALID_VALUE);
	/* No cipher is bound, so every micSize write fails validation,
	 * the widths a cipher takes included. */
	conf_set_expect(RSTX_RAL_ATTR_MIC_SIZE, 4,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(lax.applies, 1,
		      "a validated write was offered to the port");

	/* Read-only is a rule about the WRITE, and the reads split two
	 * ways. The attributes that are constants the port DECLARES -
	 * `phyMaxPacketSize` beside three read-only ones - have their Get
	 * succeed with the descriptor's value, and never call the port's
	 * reader. */
	reads = lax.reads;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE), 127);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY), 32000000);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN), 2);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB), 0);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 0);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_NONCE_SIZE), 0);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_MIC_SIZE), 0);
	zassert_equal(lax.reads, reads,
		      "locally served attributes must not reach the port");

	/* phyMaxTxPower is the other half: read-only, but a measured
	 * property of the hardware that no descriptor field carries, so
	 * its Get goes to the port's reader like a writable PHY
	 * attribute's does. The refusal above is what the service owns for
	 * it; the value is not. Asserting the routing here is what keeps
	 * the split from collapsing either way - serving it locally would
	 * invent a constant, and refusing the read would make an attribute
	 * the spec lists unreadable. */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_TX_POWER),
		      LAX_PORT_VALUE,
		      "a read-only attribute with no descriptor field must "
		      "still be read from the port");
	zassert_equal(lax.reads, reads + 1,
		      "phyMaxTxPower must reach the port's reader");
	reads = lax.reads;

	/* The unimplemented and unknown ids are refused on Get as well. */
	conf_get_expect(RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	conf_get_expect((enum rstx_ral_conf_attr)(RSTX_RAL_ATTR_COUNT + 3),
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(lax.reads, reads,
		      "a refused Get must not reach the port");

	/* `phyCurrentCode` is read from the service rather than from this
	 * port - which is a lax port that would have answered something
	 * else. */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "a read is served, not refused, off the standard's "
		      "reach");
	zassert_equal(lax.reads, reads,
		      "and it is the service that answers, not the port");
}

/* The value an IEEE-defined PHY answers is the service's reading of the
 * imported clause, not something a platform supplies. Against the same
 * port that accepts every attribute - and would answer LAX_PORT_VALUE
 * if it were asked - the Get reports the standard's zero without
 * calling the port's reader, and a Set is validated against that zero
 * without reaching the port's setter. */
ZTEST(ral_conf, test_current_code_is_served_by_the_service)
{
	static struct rstx_ral ieee_ral;

	zassert_ok(rstx_ral_init(&ieee_ral, &lax_ieee_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ieee_ral));
	ral_under_test = &ieee_ral;
	rec.count = 0;
	lax.applies = 0;
	lax.reads = 0;

	/* Control: this port is reachable, so what follows is the service
	 * answering and not a port that was never asked. */
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER),
		      LAX_PORT_VALUE);
	zassert_equal(lax.reads, 1);

	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0,
		      "phyCurrentCode must be the standard's value, not the "
		      "port's");
	zassert_equal(lax.reads, 1, "a served attribute must not reach the "
		      "port's reader");

	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 0, RSTX_RAL_SUCCESS);
	conf_set_expect(RSTX_RAL_ATTR_PHY_CURRENT_CODE, 3,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(lax.applies, 0,
		      "a validated Set must not reach the port's setter");
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CODE), 0);
}

/* `fcsLength` reads the octets of frame check sequence the bound PHY's
 * PSDU carries - none where the check field follows the PSDU, as on the
 * default simulated PHY, and two where the standard counts it inside, as
 * IEEE 802.15.4 does - and a Set of either PHY's value is refused as
 * read-only and changes nothing. It is the service's answer from the
 * port's declaration: against a port whose reader would answer every
 * attribute, the Get reports the declared 2 without that reader being
 * asked. */
ZTEST(ral_conf, test_fcs_length_is_the_psdus_own)
{
	static struct rstx_ral ieee_ral;
	struct rstx_sim_config cfg;

	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 0);
	conf_set_expect(RSTX_RAL_ATTR_FCS_LENGTH, 2,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 0);

	rstx_sim_config_default(&cfg);
	cfg.psdu_fcs_octets = cfg.crc_octets;
	world_init(&cfg);
	zassert_equal(cfg.crc_octets, 2);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 2);
	conf_set_expect(RSTX_RAL_ATTR_FCS_LENGTH, 0,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 2);

	zassert_ok(rstx_ral_init(&ieee_ral, &lax_ieee_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ieee_ral));
	ral_under_test = &ieee_ral;
	rec.count = 0;
	lax.applies = 0;
	lax.reads = 0;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_FCS_LENGTH), 2);
	conf_set_expect(RSTX_RAL_ATTR_FCS_LENGTH, 0,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	zassert_equal(lax.reads, 0, "fcsLength was read from the port");
	zassert_equal(lax.applies, 0, "fcsLength was written to the port");
}

/*
 * A RAL that has no cipher - this image binds none - reports
 * `nonceSize` and `micSize` 0. `nonceSize` is read-only, and every
 * `micSize` write ends INVALID_VALUE, the widths a RAL with a cipher
 * accepts included, with the attribute still reading 0 after each. */
ZTEST(ral_conf, test_a_ral_without_a_cipher_reports_no_nonce_and_no_mic)
{
	static const rstx_ral_conf_value_t widths[] = { 4, 8, 16, 0, 5 };

	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_NONCE_SIZE), 0);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_MIC_SIZE), 0);
	conf_set_expect(RSTX_RAL_ATTR_NONCE_SIZE, 13,
			RSTX_RAL_ERROR_NOT_ALLOWED);
	for (size_t i = 0; i < ARRAY_SIZE(widths); i++) {
		conf_set_expect(RSTX_RAL_ATTR_MIC_SIZE, widths[i],
				RSTX_RAL_ERROR_INVALID_VALUE);
		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_MIC_SIZE), 0,
			      "micSize moved after a write of %u",
			      (unsigned int)widths[i]);
	}
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_NONCE_SIZE), 0);
}

/* The RAL records the positions a reception lists as a map of
 * RSTX_RAL_PSDU_POSITIONS, so a port whose PHY_MAX_PSDU_LENGTH
 * exceeds it is refused by rstx_ral_init() rather than bound with
 * positions no trigger request could name. A PSDU of exactly that
 * many positions is accepted. */
ZTEST(ral_conf, test_init_refuses_a_psdu_the_trigger_map_cannot_hold)
{
	static struct rstx_ral bind_ral;
	static struct rstx_ral_port port;

	port = lax_port;

	port.phy_max_psdu_length = RSTX_RAL_PSDU_POSITIONS + 1U;
	zassert_true(rstx_ral_init(&bind_ral, &port, record_cb, NULL) < 0,
		     "a PSDU longer than the trigger map must be refused");

	port.phy_max_psdu_length = RSTX_RAL_PSDU_POSITIONS;
	zassert_ok(rstx_ral_init(&bind_ral, &port, record_cb, NULL),
		   "a PSDU the trigger map holds exactly was refused");
}

/* Where the PSDU starts inside a PacketBuffer and how much a caller must
 * add to a PSDU to size one are two declarations of the same port, and
 * the second bounds the first. `bufferSpaceMargin` is what a caller
 * ADDS, so the RAL's own create floor - a buffer must exceed the
 * margin - means "one PSDU octet" only while
 * `psdu_offset <= bufferSpaceMargin`. A port that declares otherwise is
 * refused at the bind rather than met later by an arithmetic refusal the
 * caller would read as its own mistake.
 *
 * The relation is exact at the octet in both directions: equality is
 * the shipped Bluetooth port's own declaration and is accepted, one
 * beyond it is refused. Neither shipped platform can witness this,
 * which is why the discriminating descriptor is built here. */
ZTEST(ral_conf, test_init_needs_a_margin_that_covers_the_psdu_offset)
{
	static struct rstx_ral bind_ral;
	static struct rstx_ral_port port;

	port = lax_port;

	port.buffer_space_margin = 4;
	port.psdu_offset = 5;
	zassert_true(rstx_ral_init(&bind_ral, &port, record_cb, NULL) < 0,
		     "a port whose PSDU starts past its own margin must be "
		     "refused");

	port.psdu_offset = 4;
	zassert_ok(rstx_ral_init(&bind_ral, &port, record_cb, NULL),
		   "an offset equal to the margin is the Bluetooth port's own "
		   "declaration and must bind");

	port.psdu_offset = 0;
	zassert_ok(rstx_ral_init(&bind_ral, &port, record_cb, NULL));

	/* A port that reserves nothing at all is the simulator's default
	 * and binds, so the refusal is the relation rather than a floor
	 * on either number. */
	port.buffer_space_margin = 0;
	zassert_ok(rstx_ral_init(&bind_ral, &port, record_cb, NULL));
}

/* The Bluetooth group is the bound PHY's, and which PHY is bound is the
 * port's declaration rather than the build's. Against two ports that
 * are identical except for that declaration - both permissive, both
 * answering LAX_PORT_VALUE to anything the service asks them - the two
 * attributes are served on the Bluetooth one and refused on the IEEE
 * one, and the refusal is the service's: the port's reader is never
 * called for them. */
ZTEST(ral_conf, test_the_bluetooth_group_is_served_only_on_a_bluetooth_binding)
{
	static const enum rstx_ral_conf_attr group[] = {
		RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
		RSTX_RAL_ATTR_PHY_BLE_CRC_INIT,
	};
	static struct rstx_ral ble_ral;
	static struct rstx_ral ieee_ral;

	zassert_ok(rstx_ral_init(&ble_ral, &lax_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ble_ral));
	ral_under_test = &ble_ral;
	rec.count = 0;
	lax.reads = 0;

	for (size_t i = 0; i < ARRAY_SIZE(group); i++) {
		zassert_equal(conf_get_ok(group[i]), LAX_PORT_VALUE,
			      "attribute %d must be read from the bound port",
			      (int)group[i]);
	}
	zassert_equal(lax.reads, (int)ARRAY_SIZE(group),
		      "each Get must reach the port exactly once");

	zassert_ok(rstx_ral_init(&ieee_ral, &lax_ieee_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ieee_ral));
	ral_under_test = &ieee_ral;
	rec.count = 0;
	lax.reads = 0;

	for (size_t i = 0; i < ARRAY_SIZE(group); i++) {
		(void)conf_get_expect(group[i], RSTX_RAL_ERROR_NOT_ALLOWED);
	}
	zassert_equal(lax.reads, 0,
		      "a group the bound PHY does not belong to is refused by "
		      "the service, so the port is never asked");
}

/*
 * The read-only attributes this project proposes refuse a Set, and the
 * refusal is the service's rather than the platform's - the permissive
 * port would accept any of them if it were asked.
 *
 * The two Bluetooth attributes are deliberately NOT in this list: this
 * project proposes neither as read-only, so they are writable where
 * the bound PHY belongs to the group, and what they refuse instead is
 * a write off that group, which test_the_bluetooth_pair_is_writable
 * asserts. */
ZTEST(ral_conf, test_the_proposed_attributes_refuse_a_set)
{
	static const enum rstx_ral_conf_attr proposed[] = {
		RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH,
		RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
		RSTX_RAL_ATTR_PHY_PTA_LEAD,
		RSTX_RAL_ATTR_RADIO_WAKEUP_TIME,
		RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
	};
	static struct rstx_ral ble_ral;

	zassert_ok(rstx_ral_init(&ble_ral, &lax_port, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ble_ral));
	ral_under_test = &ble_ral;
	rec.count = 0;
	lax.applies = 0;

	for (size_t i = 0; i < ARRAY_SIZE(proposed); i++) {
		conf_set_expect(proposed[i], 1, RSTX_RAL_ERROR_NOT_ALLOWED);
	}
	zassert_equal(lax.applies, 0,
		      "a read-only attribute must not reach the port's setter");
}

/*
 * A RAL instance is bound to exactly one PHY - the one the port passed
 * to rstx_ral_init() binds - and the binding outlives every command. Two
 * instances are bound to two ports that differ in every quantity a
 * binding fixes, `fcsLength` among them; each answers its own, every
 * write the service accepts and every write it refuses is driven on
 * both, and the bound set reads back unchanged on both afterwards - a
 * command on one instance moves nothing on the other.
 */
ZTEST(ral_conf, test_the_binding_is_the_ports_and_outlives_every_command)
{
	/* The quantities the binding fixes, as the service serves them,
	 * and what a Set of anything but the value served answers: the
	 * read-only ones are refused, and the two the snapshot lists
	 * without the read-only mark fail validation. */
	enum {
		B_MAX_PACKET_SIZE,
		B_SPACE_MARGIN,
		B_CAPACITY_TCPB,
		B_TIME_FREQUENCY,
		B_COUNTER_WIDTH,
		B_SCHEDULING_LEAD,
		B_DETECTION_INTERVAL,
		B_PTA_LEAD,
		B_WAKEUP_TIME,
		B_CURRENT_CODE,
		B_FCS_LENGTH,
		B_COUNT,
	};
	static const struct {
		enum rstx_ral_conf_attr attribute;
		enum rstx_ral_status other_value;
	} bound[B_COUNT] = {
		[B_MAX_PACKET_SIZE] = { RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE,
					RSTX_RAL_ERROR_INVALID_VALUE },
		[B_SPACE_MARGIN] = { RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN,
				     RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_CAPACITY_TCPB] = { RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB,
				      RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_TIME_FREQUENCY] = { RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY,
				       RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_COUNTER_WIDTH] = { RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH,
				      RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_SCHEDULING_LEAD] = { RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
					RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_DETECTION_INTERVAL] = { RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
					   RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_PTA_LEAD] = { RSTX_RAL_ATTR_PHY_PTA_LEAD,
				 RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_WAKEUP_TIME] = { RSTX_RAL_ATTR_RADIO_WAKEUP_TIME,
				    RSTX_RAL_ERROR_NOT_ALLOWED },
		[B_CURRENT_CODE] = { RSTX_RAL_ATTR_PHY_CURRENT_CODE,
				     RSTX_RAL_ERROR_INVALID_VALUE },
		[B_FCS_LENGTH] = { RSTX_RAL_ATTR_FCS_LENGTH,
				   RSTX_RAL_ERROR_NOT_ALLOWED },
	};
	/* The writes the service accepts on any binding. */
	static const enum rstx_ral_conf_attr writable[] = {
		RSTX_RAL_ATTR_PHY_TX_POWER,
		RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
		RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
		RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
	};
	/* One value per writable attribute per instance: powers inside
	 * the bound the oracle serves as phyMaxTxPower, channels the two
	 * instances are told apart by below, offsets at both ends of their
	 * unsigned range. */
	static const rstx_ral_conf_value_t values[2][ARRAY_SIZE(writable)] = {
		{ 3, 4, 5, 6 },
		{ (rstx_ral_conf_value_t)(int32_t)-3, 14, 0xFFFFFFF1u, 16 },
	};
	static struct rstx_sim_ether ether_b;
	static struct rstx_sim_node node_b;
	static struct rstx_ral ral_b;
	static struct rstx_ral_port port_a;
	static struct rstx_ral_port port_b;
	rstx_ral_conf_value_t a_before[B_COUNT];
	rstx_ral_conf_value_t b_before[B_COUNT];
	struct rstx_sim_config cfg;
	const struct rstx_ral_port *port;

	/* Instance A: an IEEE-declared radio with one set of numbers.
	 * The declaration is the suite's, in a copy of the port's own
	 * descriptor, because which standard defines the simulated PHY
	 * is that PHY's and not a setting of the ether. Two live copies,
	 * one per instance, since what this test turns on is the two
	 * bindings declaring differently. */
	rstx_sim_config_default(&cfg);
	cfg.phy_max_psdu_length = 200;
	cfg.buffer_space_margin = 6;
	cfg.psdu_offset = 2;
	cfg.tick_freq_hz = 16000000;
	cfg.tick_counter_width = 32;
	cfg.min_schedule_lead = 640;
	cfg.detect_interval = 1600;
	cfg.pta_air_lead = 0;
	cfg.wake_latency = 0;
	cfg.psdu_fcs_octets = cfg.crc_octets;
	world_init_declared(&cfg, &port_a, &ral,
			    RSTX_RAL_PHY_STANDARD_IEEE_802_15_4);

	/* Instance B: a Bluetooth-declared radio with another set, in an
	 * ether of its own so the two ports share no configuration. */
	rstx_sim_config_default(&cfg);
	cfg.phy_max_psdu_length = 100;
	cfg.buffer_space_margin = 2;
	cfg.psdu_offset = 1;
	cfg.tick_freq_hz = 32000000;
	cfg.tick_counter_width = 24;
	cfg.min_schedule_lead = 1280;
	cfg.detect_interval = 3200;
	cfg.pta_air_lead = 640;
	cfg.wake_latency = 500;
	rstx_sim_ether_init(&ether_b, &cfg);
	port = rstx_sim_node_init(&node_b, &ether_b);
	zassert_not_null(port);
	port_b = *port;
	port_b.phy_standard = RSTX_RAL_PHY_STANDARD_BLUETOOTH;
	zassert_ok(rstx_ral_init(&ral_b, &port_b, record_cb, NULL));
	zassert_ok(rstx_ral_state_wakeup(&ral_b));
	rec.count = 0;

	/* Each instance answers its own port, and the two differ in every
	 * quantity the configurations set apart. */
	ral_under_test = &ral;
	for (size_t i = 0; i < B_COUNT; i++) {
		rec.count = 0;
		a_before[i] = conf_get_ok(bound[i].attribute);
	}
	ral_under_test = &ral_b;
	for (size_t i = 0; i < B_COUNT; i++) {
		rec.count = 0;
		b_before[i] = conf_get_ok(bound[i].attribute);
	}
	zassert_equal(a_before[B_MAX_PACKET_SIZE], 200);
	zassert_equal(b_before[B_MAX_PACKET_SIZE], 100);
	zassert_equal(a_before[B_SPACE_MARGIN], 6);
	zassert_equal(b_before[B_SPACE_MARGIN], 2);
	zassert_equal(a_before[B_TIME_FREQUENCY], 16000000);
	zassert_equal(b_before[B_TIME_FREQUENCY], 32000000);
	zassert_equal(a_before[B_COUNTER_WIDTH], 32);
	zassert_equal(b_before[B_COUNTER_WIDTH], 24);
	zassert_equal(a_before[B_SCHEDULING_LEAD], 640);
	zassert_equal(b_before[B_SCHEDULING_LEAD], 1280);
	zassert_equal(a_before[B_DETECTION_INTERVAL], 1600);
	zassert_equal(b_before[B_DETECTION_INTERVAL], 3200);
	zassert_equal(a_before[B_PTA_LEAD], 0);
	zassert_equal(b_before[B_PTA_LEAD], 640);
	zassert_equal(a_before[B_WAKEUP_TIME], 0);
	zassert_equal(b_before[B_WAKEUP_TIME], 500);
	zassert_equal(a_before[B_FCS_LENGTH], 2);
	zassert_equal(b_before[B_FCS_LENGTH], 0);

	/* Every command the service accepts or refuses, on both. The
	 * Bluetooth pair is the one write whose answer depends on the
	 * binding, and it is driven on both for that reason. A write of
	 * the value a bound quantity already has is accepted where the
	 * attribute is writable, and changes nothing either. */
	for (int inst = 0; inst < 2; inst++) {
		const rstx_ral_conf_value_t *before =
			inst == 0 ? a_before : b_before;

		ral_under_test = inst == 0 ? &ral : &ral_b;
		for (size_t i = 0; i < ARRAY_SIZE(writable); i++) {
			rec.count = 0;
			conf_set_expect(writable[i], values[inst][i],
					RSTX_RAL_SUCCESS);
		}
		rec.count = 0;
		conf_set_expect(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
				0x8e89bed6u,
				inst == 0 ? RSTX_RAL_ERROR_NOT_ALLOWED
					  : RSTX_RAL_SUCCESS);
		for (size_t i = 0; i < B_COUNT; i++) {
			rec.count = 0;
			conf_set_expect(bound[i].attribute, before[i] + 1,
					bound[i].other_value);
			if (bound[i].other_value ==
			    RSTX_RAL_ERROR_INVALID_VALUE) {
				rec.count = 0;
				conf_set_expect(bound[i].attribute, before[i],
						RSTX_RAL_SUCCESS);
			}
		}
		rec.count = 0;
		conf_get_expect(RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER,
				RSTX_RAL_ERROR_NOT_ALLOWED);
	}

	/* The bound set is what it was, on both instances. */
	ral_under_test = &ral;
	for (size_t i = 0; i < B_COUNT; i++) {
		rec.count = 0;
		zassert_equal(conf_get_ok(bound[i].attribute), a_before[i],
			      "instance A: bound quantity %d moved",
			      (int)bound[i].attribute);
	}
	ral_under_test = &ral_b;
	for (size_t i = 0; i < B_COUNT; i++) {
		rec.count = 0;
		zassert_equal(conf_get_ok(bound[i].attribute), b_before[i],
			      "instance B: bound quantity %d moved",
			      (int)bound[i].attribute);
	}

	/* And the writes each instance accepted landed on that instance
	 * alone: the channel A wrote is A's, and B's is B's. */
	ral_under_test = &ral;
	rec.count = 0;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO), 4,
		      "instance A's channel is not the one it wrote");
	ral_under_test = &ral_b;
	rec.count = 0;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO), 14,
		      "instance B's channel is not the one it wrote");
}

/*
 * A Get of a supported port-owned attribute reports a value whether or
 * not the attribute has been written since init, and before the first
 * write the value is the bound port's own. On the oracle every stored
 * attribute comes up at zero, on both standards a port may declare the
 * Bluetooth pair on; against a port whose reader answers a value of
 * its own, the first read is that value and it reaches the reader -
 * the service neither refuses an unwritten attribute nor answers for
 * the port - in SLEEP as after the wake. The first write is then
 * followed like any other.
 */
ZTEST(ral_conf, test_a_get_before_any_set_reports_the_ports_own_value)
{
	static const enum rstx_ral_conf_attr writable[] = {
		RSTX_RAL_ATTR_PHY_TX_POWER,
		RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
		RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
		RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
	};
	static struct rstx_ral fresh_ral;

	for (size_t i = 0; i < ARRAY_SIZE(writable); i++) {
		zassert_equal(conf_get_ok(writable[i]), 0,
			      "attribute %d has no value before its first "
			      "write", (int)writable[i]);
	}

	world_init_phy(RSTX_RAL_PHY_STANDARD_BLUETOOTH);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS), 0,
		      "the access address has no value before its first write");
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_CRC_INIT), 0,
		      "the checksum seed has no value before its first write");

	/* The port's, not the service's: a fresh instance over a port
	 * whose reader answers its own value reports that value on the
	 * very first read, and the read reaches the reader. Before the
	 * wake as well, since a value exists from initialization. */
	zassert_ok(rstx_ral_init(&fresh_ral, &lax_port, record_cb, NULL));
	ral_under_test = &fresh_ral;
	rec.count = 0;
	lax.reads = 0;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), LAX_PORT_VALUE,
		      "the first read is not the port's own value");
	zassert_equal(lax.reads, 1, "the first read did not reach the port");
	zassert_ok(rstx_ral_state_wakeup(&fresh_ral));
	rec.count = 0;
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS),
		      LAX_PORT_VALUE,
		      "the group's first read is not the port's own value");
	zassert_equal(lax.reads, 2, "the first read did not reach the port");

	/* The first write is followed like any other. */
	world_init(NULL);
	conf_set_expect(RSTX_RAL_ATTR_PHY_TX_POWER, 5, RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_TX_POWER), 5);
}

/*
 * phyMaxPacketSize reports PHY_MAX_PSDU_LENGTH for the bound PHY - the
 * descriptor field the transmit intake compares against - and follows
 * the port rather than a constant the service holds: three bindings
 * declaring three bounds each read their own back.
 */
ZTEST(ral_conf, test_phy_max_packet_size_is_the_bound_phys_psdu_bound)
{
	static const uint16_t bounds[] = { 200, 100, 31 };
	struct rstx_sim_config cfg;

	for (size_t i = 0; i < ARRAY_SIZE(bounds); i++) {
		rstx_sim_config_default(&cfg);
		cfg.phy_max_psdu_length = bounds[i];
		world_init(&cfg);
		zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE),
			      bounds[i],
			      "phyMaxPacketSize is not the bound PHY's %u",
			      bounds[i]);
	}
}

/*
 * The snapshot lists phyMaxPacketSize without the read-only mark, so a
 * Set is validated rather than refused, against the one value the
 * attribute has for the bound PHY - its PHY_MAX_PSDU_LENGTH. A Set of
 * that value ends SUCCESS and a Get reads it back; a Set of any other
 * value, on either side of it, fails validation and changes nothing.
 */
ZTEST(ral_conf, test_phy_max_packet_size_takes_its_one_value)
{
	struct rstx_sim_config cfg;

	rstx_sim_config_default(&cfg);
	cfg.phy_max_psdu_length = 100;
	world_init(&cfg);

	conf_set_expect(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 100,
			RSTX_RAL_SUCCESS);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE), 100,
		      "a write of the bound PHY's value reads back");
	conf_set_expect(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 99,
			RSTX_RAL_ERROR_INVALID_VALUE);
	conf_set_expect(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, 101,
			RSTX_RAL_ERROR_INVALID_VALUE);
	zassert_equal(conf_get_ok(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE), 100,
		      "a refused write must not change the value served");
}
