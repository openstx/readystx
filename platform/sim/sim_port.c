/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - simulated radio platform (test harness backbone)
 *
 * Deterministic event-driven radio simulation behind the contract in
 * sim_port.h. All activity happens inside rstx_sim_advance(_to): the
 * engine repeatedly picks the earliest due event, moves the virtual
 * clock to it and dispatches it. Dispatch runs RAL callbacks (and
 * through them upper layers) synchronously, which may arm new
 * operations; the engine therefore re-scans the event list after
 * every dispatch instead of iterating a snapshot.
 *
 * The simulator tracks time as unmasked uint64 ticks (ether->now).
 * Masked RalInstants crossing the port boundary are converted to the
 * unmasked domain on arm (forward, wraparound-safe) so all internal
 * comparisons are plain integer comparisons.
 */

#include <errno.h>
#include <string.h>

#include <sim/sim_port.h>

#ifdef __ZEPHYR__
#include <zephyr/sys/__assert.h>
/** @brief Assert an invariant of the simulation, through Zephyr's assert. */
#define RSTX_SIM_ASSERT(cond) __ASSERT_NO_MSG(cond)
#else
#include <assert.h>
/** @brief Assert an invariant of the simulation, through the C library's assert. */
#define RSTX_SIM_ASSERT(cond) assert(cond)
#endif

/* ------------------------------------------------------------------ */
/* The PHY this binding models, and the field it specifies             */
/* ------------------------------------------------------------------ */

/**
 * No published standard defines this radio, so the model carries a
 * frame check sequence of its own. CRC-16/CMS: the truncated polynomial
 * 0x8005 from an initial remainder of 0xffff, reflected in neither
 * direction and not inverted at the end. The parameters belong to
 * neither shipped binding, so nothing here reads as an implementation
 * of Bluetooth's checksum or 802.15.4's.
 */
static const struct rstx_sim_phy sim_phy = {
	.standard = RSTX_RAL_PHY_STANDARD_NONE,
	.max_packet_size = RSTX_SIM_PHY_MAX_PACKET_SIZE,
	.crc_len = 2,
	.crc_poly = 0x8005u,
	.crc_init = 0xffffu,
};

const struct rstx_sim_phy *rstx_sim_phy(void)
{
	return &sim_phy;
}

/*
 * One accumulator for all three readers - the transmitter over what it
 * airs, the listener over what arrived, and the suite over a vector -
 * so no second statement of the arithmetic can drift from this one. A
 * listener's input is in two pieces where its buffer held less than the
 * frame, which is why this takes a running remainder rather than a
 * whole frame: the octets past the truncation were still on air, so the
 * field verifies over the frame as it arrived, and the truncation is
 * concluded by the rule that concludes it, the frame's length.
 */
static uint16_t sim_rx_check(const struct rstx_ral_packet_buffer *pkt,
			     uint16_t stored, const uint8_t *on_air,
			     uint16_t len);

/**
 * @brief Run the check field's CRC over a run of octets.
 *
 * @param crc The running remainder: the initial remainder for the first run,
 *            the previous run's result otherwise.
 * @param p The octets.
 * @param len The number of octets at @p p.
 * @return The remainder after the octets.
 */
static uint16_t sim_frame_check(uint16_t crc, const uint8_t *p, uint16_t len)
{
	for (uint16_t i = 0; i < len; i++) {
		crc ^= (uint16_t)((uint16_t)p[i] << 8); /* bare: shift 8 */
		for (uint8_t b = 0; b < 8; b++) { /* bare: size 8 */
			crc = (crc & 0x8000u) ? /* bare: mask 0x8000u */
				      (uint16_t)((crc << 1) ^ sim_phy.crc_poly) :
				      (uint16_t)(crc << 1);
		}
	}
	return crc;
}

/**
 * @brief The check field a listener computes over a frame as it arrived.
 *
 * What a listener computes: the octets that ARRIVED, which is what it
 * holds plus what was still on air past the room its buffer afforded.
 * Covering the stored prefix alone would fail every truncated
 * reception at the check, a verdict about octets this listener never
 * stored rather than about the ones it did.
 *
 * @param pkt The listener's PacketBuffer, whose RSDU holds the stored octets.
 * @param stored Octets the listener stored, the first of the frame.
 * @param on_air The frame as it was aired, read past @p stored.
 * @param len Octets of the frame the field is computed over.
 * @return The field computed over the stored octets followed by the rest of the
 *         aired ones.
 */
static uint16_t sim_rx_check(const struct rstx_ral_packet_buffer *pkt,
			     uint16_t stored, const uint8_t *on_air,
			     uint16_t len)
{
	uint16_t crc = sim_frame_check(sim_phy.crc_init,
				       pkt->rsdu,
				       stored);

	return sim_frame_check(crc, on_air + stored, (uint16_t)(len - stored));
}

/**
 * @brief Octets a frame airs after its PTA.
 *
 * Octets a frame airs after its PTA whose stated length is `len` - the
 * RSDU, a protected frame's MIC and, where the ether's length field
 * counts it (rstx_sim_config::psdu_fcs_octets), the check field: those,
 * and the check field behind them where the length does not count it.
 *
 * @param ether The ether.
 * @param len The stated length: the RSDU, a protected frame's MIC and
 *            any check field octets the length field counts.
 * @return @p len, plus the check field's octets where the PSDU does not count
 *         them.
 */
static uint32_t sim_air_octets(const struct rstx_sim_ether *ether,
			       uint32_t len)
{
	return len + (ether->cfg.psdu_fcs_octets != 0u ?
			      0u : (uint32_t)ether->cfg.crc_octets);
}

/* ------------------------------------------------------------------ */
/* Event engine                                                        */
/* ------------------------------------------------------------------ */

/**
 * Same-instant events dispatch in enum order: ramp-ups before on-air
 * starts (op_started precedes any delivery at the same tick), a frame
 * arriving exactly at the detection deadline still counts as detected,
 * the detection interval being closed at its end, and RSDU triggers
 * never fire after their end event. The frame deadline sorts last for
 * the same reason the detection one does: an octet delivered at that
 * instant was delivered. A frame that ends exactly at its deadline was
 * received within the interval and is given no deadline event at all:
 * sim_deliver_frame decides the deadline at the lock, where the whole
 * frame is known. The PTA timeout is concluded at the lock that detects
 * it, so nothing of its reception is due at that instant but the
 * conclusion.
 */
enum sim_event_kind {
	SIM_EV_TX_RAMPUP = 0, /**< A transmission's ramp-up starts. */
	SIM_EV_RX_LISTEN_START, /**< A reception starts listening. */
	SIM_EV_TX_PTA, /**< A transmission's PTA is on air. */
	SIM_EV_RX_TRIGGER, /**< An RSDU trigger position of a reception is reached. */
	SIM_EV_TX_END, /**< A transmission's frame has ended on air. */
	SIM_EV_RX_END, /**< A received frame has ended. */
	SIM_EV_RX_PTA_TIMEOUT, /**< A locked frame's PTA fell past the window. */
	SIM_EV_RX_DETECTION_DEADLINE, /**< A reception's detection interval has ended. */
	SIM_EV_RX_FRAME_DEADLINE, /**< A received frame has passed its deadline. */
};

/** @brief One pending event of the engine's pool. */
struct sim_event {
	bool used; /**< Whether this pool entry holds an event. */
	uint8_t kind;         /**< enum sim_event_kind */
	uint16_t rsdu_index;  /**< SIM_EV_RX_TRIGGER only */
	uint64_t at;          /**< unmasked virtual ticks */
	struct rstx_sim_node *node; /**< The node the event belongs to. */
};

/**
 * One static pool for all ethers in the process: every event belongs
 * to a node, and node->ether keys it to its ether, so concurrent
 * ethers coexist as long as their combined load fits the pool.
 */
static struct sim_event sim_events[RSTX_SIM_MAX_EVENTS];

/**
 * @brief The node a RAL port descriptor belongs to.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @return The node.
 */
static struct rstx_sim_node *sim_node(const struct rstx_ral_port *port)
{
	return port->ctx;
}

/**
 * @brief The mask of the tick counter's width.
 *
 * @param ether The ether.
 * @return A mask with the low tick_counter_width bits set, all bits at 64 or
 *         more.
 */
static uint64_t sim_time_mask(const struct rstx_sim_ether *ether)
{
	uint8_t width = ether->cfg.tick_counter_width;

	return (width >= RSTX_SIM_COUNTER_WIDTH_MAX) ? UINT64_MAX : ((1ULL << width) - 1);
}

/**
 * @brief Ticks a node's counter has gained or lost against the ether by an
 *        ether instant.
 *
 * Ticks this node's counter has gained or lost against the ether by
 * ether instant `at`, from its rate skew. Absolute rather than
 * incremental, which is what makes two nodes diverge without bound: at
 * 100 ppm two counters are 3 ticks apart after one timeframe and 3000
 * after a thousand, and nothing inside the simulator hides it.
 *
 * Zero is the default and an exact identity - every conversion below
 * reduces to the ether's own arithmetic when no test asks for skew - so
 * this models a fault rather than changing the oracle.
 *
 * The drift is returned modulo 2^64, as the counter arithmetic it is
 * added to is carried: the ticks gained for a node that runs fast, and
 * 2^64 less the ticks lost for one that runs slow, so every sum and
 * difference of counter readings is unsigned arithmetic, defined at
 * every instant the ether's clock names, and a reading the counter's
 * 64 bits hold is never formed through a signed sum that does not.
 *
 * @param node The node.
 * @param at The ether instant, unmasked ticks.
 * @return The drift in ticks modulo 2^64; 0 without skew.
 */
static uint64_t sim_clock_drift(const struct rstx_sim_node *node, uint64_t at)
{
	uint64_t ppm;
	uint64_t gained;

	if (node->clock_skew_ppm == 0) {
		return 0u;
	}
	ppm = (uint64_t)(node->clock_skew_ppm < 0 ? -node->clock_skew_ppm :
						    node->clock_skew_ppm);
	/* floor(at * ppm / 1e6) taken by parts, which is exact and cannot
	 * overflow for any instant the ether's clock names: the whole
	 * millions of `at` times ppm stay below 2^64 for every ppm under
	 * a million, and the remainder's product below 2^40. */
	gained = (at / RSTX_SIM_PPM_ONE) * ppm +
		 ((at % RSTX_SIM_PPM_ONE) * ppm) / RSTX_SIM_PPM_ONE;
	return (node->clock_skew_ppm < 0) ? 0u - gained : gained;
}

/** @brief The most ticks sim_ether_at() corrects its rate estimate by: the
 *         counter's phase moves the estimate a tick or two either way,
 *         and a longer correction is a conversion gone wrong. */
#define SIM_PHASE_STEPS_MAX 4u

/**
 * @brief The ether ticks a span counted by the node takes, estimated.
 *
 * An ether SPAN as this node counts it, inverted at the node's rate
 * alone: a span the node counts as `d` takes about d * 1e6 / (1e6 + ppm)
 * ether ticks, rounded up. It ignores the phase the counter is at, which
 * moves the answer by up to a tick either way, so it is the estimate
 * sim_ether_at() starts from and corrects, and never an instant itself.
 * Taken by parts - whole multiples of the rate, then the remainder - so
 * it is exact for every span 64 bits hold, and held at UINT64_MAX where
 * the span on the ether's clock would pass what that clock can name.
 *
 * @param node The node.
 * @param d The span in the node's ticks.
 * @return The span in ether ticks, rounded up, or UINT64_MAX past the
 *         clock's range; @p d itself without skew.
 */
static uint64_t sim_ether_span(const struct rstx_sim_node *node, uint64_t d)
{
	uint64_t rate;
	uint64_t whole;

	if (node->clock_skew_ppm == 0) {
		return d;
	}
	rate = (uint64_t)((int32_t)RSTX_SIM_PPM_ONE + node->clock_skew_ppm);
	whole = d / rate;
	if (whole > (UINT64_MAX - RSTX_SIM_PPM_ONE) / RSTX_SIM_PPM_ONE) {
		return UINT64_MAX;
	}
	return whole * RSTX_SIM_PPM_ONE +
	       ((d % rate) * RSTX_SIM_PPM_ONE + rate - 1u) / rate;
}

/**
 * @brief Ticks a fast node's counter gains over a span of its own.
 *
 * The ticks a node whose counter runs fast gains, rounded up, over a
 * span of `d` of its own: the most a target its RAL admitted `d` ahead
 * on that counter can lie short of `d` on the ether's clock. Zero on a
 * node that runs at the ether's rate or slower, whose targets lie at
 * least as far ahead on the ether as on its counter.
 *
 * @param node The node.
 * @param d The span in the node's ticks.
 * @return The gain in ticks, rounded up; 0 for a node not running fast.
 */
static uint64_t sim_skew_gain(const struct rstx_sim_node *node, uint64_t d)
{
	uint64_t ppm;

	if (node->clock_skew_ppm <= 0) {
		return 0u;
	}
	ppm = (uint64_t)node->clock_skew_ppm;
	RSTX_SIM_ASSERT(d <= (UINT64_MAX - RSTX_SIM_PPM_ONE) / ppm);
	return (d * ppm + (RSTX_SIM_PPM_ONE - 1u)) / RSTX_SIM_PPM_ONE;
}

/**
 * @brief The node's counter at an ether instant, unmasked, while awake.
 *
 * What this node's counter reads at ether instant `at` while its radio
 * is up: the ether's clock, less what the counter did not count while it
 * slept, plus what its own rate has gained or lost. Every instant an
 * operation names is on this one function of the ether's clock, which is
 * why a node's operations are judged, scheduled and reported through it
 * and through its inverse, sim_ether_at(), and nowhere else.
 *
 * @param node The node, its radio awake.
 * @param at The ether instant, unmasked ticks.
 * @return The counter's reading at @p at, unmasked.
 */
static uint64_t sim_counter_at(const struct rstx_sim_node *node, uint64_t at)
{
	return (at - node->clock_lost) + sim_clock_drift(node, at);
}

/**
 * @brief The node's radio time, unmasked.
 *
 * The node's own radio time: the ether's clock, less whatever its
 * counter did not count while it slept, plus whatever its own rate has
 * gained or lost. All three are the same number on a node that has
 * never slept with RSTX_SIM_SLEEP_CLOCK_STOPS and runs at the ether's
 * rate, which is why the ether keeps one timeline and only the
 * conversions here are node-scoped.
 *
 * A counter that STOPS is stopped for the whole interval and not only
 * afterwards. `clock_lost` is settled at the wake, because that is when
 * the interval's length is known, so reading the ether's clock while the
 * radio is down would report a counter that ran through the sleep and
 * then jumped backwards at the wake - which is neither of the two
 * behaviours this port offers and is observable to a caller of the
 * port's `time_now` in SLEEP; the RAL refuses the read there, so only
 * a direct port caller sees it.
 * While the radio is down the frozen instant IS the sleep's start, and
 * it is the same number the wake settles to, so the counter is
 * continuous across the wake rather than corrected at it, and it runs
 * again once the wake returns, before the RAL reports it.
 *
 * @param node The node.
 * @return The node's counter reading in unmasked ticks.
 */
static uint64_t sim_radio_now(const struct rstx_sim_node *node)
{
	uint64_t at = node->ether->now;

	if (!node->radio_awake) {
		/*
		 * Asleep, the counter is carried on the always-on clock
		 * where it runs at all (RSTX_SIM_SLEEP_CLOCK_RUNS, the
		 * port's bridge), and the simulator's always-on clock is
		 * the ether's: the node's own rate is its crystal's, which
		 * is off. So it advances from where the sleep began at the
		 * ether's rate, and not at all where it stops.
		 */
		uint64_t held = (node->sleep_at - node->clock_lost) +
				sim_clock_drift(node, node->sleep_at);

		if (node->ether->cfg.sleep_clock == RSTX_SIM_SLEEP_CLOCK_STOPS) {
			return held;
		}
		return held + (at - node->sleep_at);
	}
	return sim_counter_at(node, at);
}

/**
 * @brief An exact sum of a counter reading and a distance.
 *
 * The reading `a` increased by `b`, exact: true with the sum where it is
 * a reading the node's unmasked 64-bit counter takes, false where it
 * lies 2^64 or more past that counter's origin. A receive window's end
 * and the deadlines hung from it are placed at their whole distance from
 * rx_min_at, never reduced and never held short, so one this far out is
 * an instant no reading of the counter reaches in a run, and no event
 * is scheduled for it.
 *
 * @param a The reading.
 * @param b The distance added to it.
 * @param sum Where the sum is written; written either way, modulo 2^64.
 * @return True where @p a + @p b is below 2^64.
 */
static bool sim_reading_sum(uint64_t a, uint64_t b, uint64_t *sum)
{
	*sum = a + b;
	return *sum >= a;
}

/**
 * @brief The reading at which an armed reception's window end, increased
 *        by a span, falls.
 *
 * The window's end lies the window's span past rx_min_at, and the
 * deadline hung from it `b` past that: exact, the span and `b` each a
 * 64-bit count, so their sum and the reading it names are formed without
 * reducing either (sim_reading_sum).
 *
 * @param node The node, a reception armed.
 * @param b The span past the window's end: the detection interval's
 *          PHY-characteristic part, or frame_timeout.
 * @param reading Where the reading is written.
 * @return True where the reading is one the counter takes, false where it
 *         lies past the counter's range and no run reaches it.
 */
static bool sim_rx_end_sum(const struct rstx_sim_node *node, uint64_t b,
			   uint64_t *reading)
{
	uint64_t dist;

	return sim_reading_sum(node->op_rx.rx_max_at - node->op_rx.rx_min_at,
			       b, &dist) &&
	       sim_reading_sum(node->op_rx.rx_min_at, dist, reading);
}

/**
 * @brief An ether instant or span increased by a span, on the ether's
 *        clock.
 *
 * The ether's own 64-bit clock is the simulator's machine: an instant
 * past what it names is one no run reaches, and is its last instant.
 *
 * @param a The ether instant or span.
 * @param b The span added to it.
 * @return @p a + @p b, or UINT64_MAX past the ether's clock.
 */
static uint64_t sim_ether_add(uint64_t a, uint64_t b)
{
	return (b > UINT64_MAX - a) ? UINT64_MAX : a + b;
}

/**
 * @brief A masked counter value as the node's counter next reaches it.
 *
 * The unmasked reading of THIS node's counter at which it next reads
 * `masked_at`: the counter now, increased by the forward distance to the
 * value modulo the counter's width. Callers guarantee the target is not
 * in the past (RAL intake validation), so the forward interpretation is
 * the correct one.
 *
 * @param node The node, its radio awake.
 * @param masked_at The masked counter reading, not in the past.
 * @return The unmasked reading.
 */
static uint64_t sim_reading_ahead(const struct rstx_sim_node *node,
				  uint64_t masked_at)
{
	uint64_t rnow = sim_radio_now(node);
	uint64_t reading;
	bool named = sim_reading_sum(rnow, (masked_at - rnow) &
					   sim_time_mask(node->ether),
				     &reading);

	/* A target past the counter's last unmasked reading is one no run
	 * reaches (sim_ether_at). */
	RSTX_SIM_ASSERT(named &&
			"sim_reading_ahead: a target past the counter's range");
	return reading;
}

/**
 * @brief The first ether instant at which the node's counter has reached a
 *        reading.
 *
 * The first ether instant, at or after the ether's clock, at which THIS
 * node's counter reads `reading` or more - the inverse of
 * sim_counter_at(), phase included. A counter running at another rate
 * than the ether's is sampled on the ether's ticks, so one running fast
 * passes a reading now and then without reading it, and one running slow
 * reads one value at two ticks; either way the counter has reached the
 * reading here and had not at the tick before, so the moment it names
 * lies in the tick ending here, which is the finest instant this ether
 * has. A reading already reached is the ether's clock itself. The
 * conversion reaches every reading 64 bits hold: a transmission's target,
 * a window's start and end and the deadlines formed from them all pass
 * through here at their whole distance, and one past that range
 * (sim_reading_sum) never reaches here. A reading at the counter's last
 * unmasked value, and one whose instant would lie past the ether's own
 * range, are the ether's last instant, which no run reaches;
 * an arm whose operation would start there is refused by assertion
 * (sim_port_tx_arm, sim_port_rx_arm), since no run can be asked to reach
 * it and an operation placed there could only wrap into the past.
 *
 * @param node The node, its radio awake.
 * @param reading The unmasked counter reading.
 * @return The ether instant, unmasked ticks.
 */
static uint64_t sim_ether_at(const struct rstx_sim_node *node,
			     uint64_t reading)
{
	const uint64_t now = node->ether->now;
	const uint64_t rnow = sim_radio_now(node);
	uint64_t at;

	RSTX_SIM_ASSERT(node->radio_awake);
	if (reading <= rnow) {
		return now;
	}
	if (node->clock_skew_ppm == 0) {
		return sim_ether_add(now, reading - rnow);
	}
	if (reading == UINT64_MAX) {
		return UINT64_MAX;
	}
	at = sim_ether_add(now, sim_ether_span(node, reading - rnow));
	if (at == UINT64_MAX) {
		return UINT64_MAX;
	}
	/* The estimate ignores the counter's phase, which is worth at most
	 * a tick or two either way; a correction longer than that is a
	 * conversion gone wrong rather than a phase. */
	for (unsigned int n = 0u; sim_counter_at(node, at) < reading; n++) {
		RSTX_SIM_ASSERT(n < SIM_PHASE_STEPS_MAX && at < UINT64_MAX &&
				"sim_ether_at: estimate further than a phase off");
		at++;
	}
	for (unsigned int n = 0u;
	     at > now && sim_counter_at(node, at - 1u) >= reading; n++) {
		RSTX_SIM_ASSERT(n < SIM_PHASE_STEPS_MAX &&
				"sim_ether_at: estimate further than a phase off");
		at--;
	}
	return at;
}

/**
 * @brief The ether instant at which a deadline closed on the node's
 *        counter has passed.
 *
 * The last ether instant at which THIS node's counter reads `reading`,
 * where it reads it at all, and otherwise the first at which it has
 * passed it. A deadline is closed on the counter, so everything that
 * arrives, ends or completes while the counter reads the deadline is
 * within it, and the deadline is concluded at the last tick that reading
 * holds: on a counter running slow that is the second of the two ticks
 * reading it, and on one running fast that passes it without reading it,
 * the tick at which it passes it (sim_ether_at). On a counter at the
 * ether's rate it is the one tick reading it.
 *
 * @param node The node, its radio awake.
 * @param reading The unmasked counter reading.
 * @return The ether instant, unmasked ticks.
 */
static uint64_t sim_ether_closed_at(const struct rstx_sim_node *node,
				    uint64_t reading)
{
	const uint64_t first = sim_ether_at(node, reading);
	uint64_t past;

	if (first == UINT64_MAX || reading == UINT64_MAX) {
		return first;
	}
	past = sim_ether_at(node, reading + 1u);
	/* Where the counter passes `reading` only beyond the ether's range,
	 * no tick within the range reads past it, and the deadline is
	 * concluded at the first tick reading it rather than at the range's
	 * end. */
	if (past == UINT64_MAX) {
		return first;
	}
	return (past > first + 1u) ? past - 1u : first;
}

/**
 * @brief An ether instant as the node's counter reports it.
 *
 * An ether instant as this node's counter reports it.
 *
 * @param node The node.
 * @param ether_at The ether instant, unmasked ticks.
 * @return The masked counter reading at @p ether_at.
 */
static rstx_ral_instant_t sim_radio_instant(const struct rstx_sim_node *node,
					    uint64_t ether_at)
{
	return sim_counter_at(node, ether_at) & sim_time_mask(node->ether);
}

/**
 * @brief The instant a reception reports as its PTA.
 *
 * The instant a reception reports as its PTA. Both rmarker offsets are
 * unsigned radio-tick counts carried in a uint32, and a port applies
 * them where it schedules or timestamps an edge rather than where the
 * client writes them: on hardware phyRxRmarkerOffset holds how far the
 * capture lags the on-air marker, so it is subtracted from what would
 * otherwise be reported. This radio has no chain latency of its own,
 * which is why the whole correction is visible here as a shift of the
 * reported instant, and why at the default 0 the report is the
 * counter's own reading of the PTA. The subtraction is modular and the
 * mask takes the counter's width, so a calibration wider than the
 * reading wraps as the counter does.
 *
 * @param node The node.
 * @param ether_at The ether instant the PTA arrived at.
 * @return The node's masked reading of @p ether_at less its phyRxRmarkerOffset.
 */
static rstx_ral_instant_t sim_rx_report_instant(const struct rstx_sim_node *node,
						uint64_t ether_at)
{
	return (sim_radio_instant(node, ether_at) -
		node->conf[RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET]) &
	       sim_time_mask(node->ether);
}

/**
 * @brief Add an event to the pool.
 *
 * @param node The node the event belongs to.
 * @param kind The event's kind.
 * @param at When it is due, unmasked ether ticks.
 * @param rsdu_index The RSDU index of a SIM_EV_RX_TRIGGER, 0 for every other
 *                   kind.
 */
static void sim_event_add(struct rstx_sim_node *node, enum sim_event_kind kind,
			  uint64_t at, uint16_t rsdu_index)
{
	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		struct sim_event *e = &sim_events[i];

		if (!e->used) {
			e->used = true;
			e->kind = (uint8_t)kind;
			e->rsdu_index = rsdu_index;
			e->at = at;
			e->node = node;
			return;
		}
	}
	RSTX_SIM_ASSERT(false); /* RSTX_SIM_MAX_EVENTS exceeded */
}

/**
 * @brief Remove every pending event of a node.
 *
 * @param node The node.
 */
static void sim_events_remove_node(struct rstx_sim_node *node)
{
	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		if (sim_events[i].used && sim_events[i].node == node) {
			sim_events[i].used = false;
		}
	}
}

/**
 * @brief Remove a node's pending events of one kind.
 *
 * @param node The node.
 * @param kind The kind removed.
 */
static void sim_events_remove_kind(struct rstx_sim_node *node,
				   enum sim_event_kind kind)
{
	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		if (sim_events[i].used && sim_events[i].node == node &&
		    sim_events[i].kind == (uint8_t)kind) {
			sim_events[i].used = false;
		}
	}
}

/**
 * @brief The ether's earliest pending event due by a limit.
 *
 * @param ether The ether.
 * @param limit The latest due instant considered, unmasked ticks.
 * @return The event, ties broken in kind order, or NULL where none is due.
 */
static struct sim_event *sim_event_next_due(struct rstx_sim_ether *ether,
					    uint64_t limit)
{
	struct sim_event *best = NULL;

	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		struct sim_event *e = &sim_events[i];

		if (!e->used || e->node->ether != ether || e->at > limit) {
			continue;
		}
		if (best == NULL || e->at < best->at ||
		    (e->at == best->at && e->kind < best->kind)) {
			best = e;
		}
	}
	return best;
}

/**
 * @brief Clear the node's operation state.
 *
 * @param node The node.
 */
static void sim_op_clear(struct rstx_sim_node *node)
{
	node->op = RSTX_SIM_OP_NONE;
	node->op_started = false;
	node->op_packet = NULL;
	/*
	 * A sealed frame belongs to the operation that sealed it, so it
	 * dies with the operation. That is what keeps a stage a cancelled
	 * transmission left behind from reaching the air under the next
	 * one - the fault the arrangement exists against, since what tells
	 * a staged frame from an unstaged one at the PTA is the partition
	 * rather than a flag the RAL passes down. The octets themselves are
	 * zeroed as well as the length, since the radio reads that storage
	 * whatever the length says.
	 */
	if (node->air_frame == node->tx_frame) {
		/* The record of what went on air outlives the operation
		 * (rstx_sim_node_last_air), so it keeps its own copy. */
		memcpy(node->air_composed, node->tx_frame, node->air_len);
		node->air_frame = node->air_composed;
	}
	memset(node->tx_frame, 0, sizeof(node->tx_frame));
	node->tx_frame_len = 0;
	node->tx_frame_unready = false;
	node->tx_frame_unready_from = 0;
	node->rx_in_frame = false;
	node->rx_truncated = false;
	node->rx_corrupt = false;
	node->rx_source = NULL;
	node->rx_trigger_skip = false;
	node->rx_trigger_edge = UINT64_MAX;
	node->rx_detect_edge = UINT64_MAX;
	node->tx_on_air = false;
	node->damage_next_rx = false;
	node->deferred_trigger_owed = false;
}

/* ------------------------------------------------------------------ */
/* Event dispatch                                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Whether the transmission reaches its PTA holding an octet not final.
 *
 * Whether a transmission reaches its PTA holding an octet this port does
 * not hold final, and which: `*octet` is the first such octet, as an
 * offset into the PSDU, a protected frame's integrity code counted from
 * the end of its frame content on. The ether composes the whole frame at
 * the PTA, so that is the latest instant this platform can place any of
 * its octets on air, and every octet's deadline is there; nothing of the
 * frame is on air before it, so the abort puts none of it there. A frame
 * of no content has no octet that could be late, and the check field the
 * PSDU counts is computed here and needs no commit. An unprotected frame
 * airs from the caller's buffer, so what it holds final is what is
 * committed. A protected one airs the frame this port composed, so what
 * it holds final is what the cipher has placed there - clear octets as
 * committed, the rest as the cipher produced them once the nonce was
 * committed - and a run still going at the PTA has been outpaced by the
 * radio; the RAL names the deadline missed.
 *
 * @param node The node.
 * @param octet Set to the first octet not final, as an offset into the PSDU.
 * @return True where the transmission is late at its PTA.
 */
static bool sim_tx_late(const struct rstx_sim_node *node, uint16_t *octet)
{
	const struct rstx_ral_packet_buffer *pkt = node->op_packet;
	uint16_t first;

	if (node->op != RSTX_SIM_OP_TX || pkt == NULL) {
		return false;
	}
	if (rstx_ral_port_secured(pkt)) {
		const uint16_t whole = (uint16_t)(node->armed_air_len -
						  node->port.psdu_fcs_octets);

		first = node->tx_frame_len;
		if (node->tx_frame_unready &&
		    node->tx_frame_unready_from < first) {
			first = node->tx_frame_unready_from;
		}
		*octet = first;
		return first < whole;
	}
	first = rstx_ral_port_tx_first_uncommitted(
		rstx_ral_port_tx_commit_position(node->ral), pkt);
	*octet = first;
	return first < pkt->rsdu_length;
}

/**
 * @brief Schedule the next listed position a locked reception delivers.
 *
 * The listed position at or after `from` whose octet reaches RAM - one
 * the reception stores, completing no later than `rx_trigger_until` -
 * is given its trigger event, and only that one: each trigger schedules
 * the next as it fires, so a reception may list every position the RAL
 * admits whatever the event pool holds. Positions ascend with their
 * instants, so the first that fails the bound ends the chain. An octet
 * the abort precedes never reached RAM, and neither did one past what
 * the buffer holds.
 *
 * @param node The listener.
 * @param from The first position considered.
 */
static void sim_rx_trigger_schedule(struct rstx_sim_node *node, uint16_t from)
{
	const uint64_t tpo = node->ether->cfg.ticks_per_octet;

	for (uint16_t idx = rstx_ral_port_rx_trigger_next(node->ral, from);
	     idx < RSTX_RAL_RSDU_POSITIONS;
	     idx = rstx_ral_port_rx_trigger_next(node->ral, idx + 1U)) {
		uint64_t at = node->rx_pta + ((uint64_t)idx + 1) * tpo;

		if (idx >= node->rx_len || at > node->rx_trigger_until ||
		    sim_counter_at(node, at) > node->rx_trigger_edge) {
			return;
		}
		if (node->rx_trigger_skip && idx == node->defer_trigger_index) {
			continue;
		}
		sim_event_add(node, SIM_EV_RX_TRIGGER, at, idx);
		return;
	}
}

/**
 * @brief Leave a transmission's frame unfinished at every listener.
 *
 * The transmission is cancelled while its frame is on air: the radio
 * stops, and the octets of the frame that had not left the air by now
 * never do. Every listener holding that frame keeps receiving it - its
 * radio has decoded a length and counts the frame's airtime to the end
 * that length announces, announcing the listed positions it passes -
 * but from the first octet not on air by now it holds what the medium
 * carried instead of the frame, and the check field the frame would
 * have carried never arrives, so the reception ends
 * ERROR_FRAME_CORRUPTED at the frame's end. What the medium carries
 * instead is modelled as the complement of each unsent octet, which
 * differs from it in every bit.
 *
 * @param tx_node The transmitting node.
 */
static void sim_tx_cut(const struct rstx_sim_node *tx_node)
{
	struct rstx_sim_ether *ether = tx_node->ether;

	for (uint8_t i = 0; i < ether->node_count; i++) {
		struct rstx_sim_node *rx_node = ether->nodes[i];
		uint64_t sent;

		if (rx_node == tx_node || rx_node->op != RSTX_SIM_OP_RX ||
		    !rx_node->rx_in_frame || rx_node->rx_source != tx_node ||
		    rx_node->rx_source_seq != tx_node->air_seq) {
			continue;
		}
		sent = (ether->now - rx_node->rx_pta) /
		       ether->cfg.ticks_per_octet;
		/* A frame whose every octet is on air has nothing left to
		 * lose. Nothing in the tree reaches it today: the frame is
		 * on air until the tick it ends, where its transmission's
		 * end event clears the operation, so only an abort issued
		 * at that tick ahead of that event - from another node's
		 * event, cancelling a RAL its layer does not own - would
		 * find every octet sent. */
		if (sent >= sim_air_octets(ether, rx_node->rx_air_len)) {
			continue;
		}
		for (uint64_t k = sent; k < rx_node->rx_len; k++) {
			rx_node->op_packet->rsdu[k] ^= 0xffu; /* bare: mask 0xffu */
		}
		rx_node->rx_corrupt = true;
	}
}

/**
 * @brief Deliver a transmission's frame at its PTA.
 *
 * A TX frame's PTA appeared on air: lock every eligible listener.
 *
 * @param tx_node The transmitting node.
 */
static void sim_deliver_frame(struct rstx_sim_node *tx_node)
{
	struct rstx_sim_ether *ether = tx_node->ether;
	uint64_t pta = ether->now;
	const struct rstx_ral_packet_buffer *tx_pkt = tx_node->op_packet;
	const uint8_t *on_air;
	uint16_t len;
	/* The check field's octets the PSDU counts, and the aired octets
	 * ahead of them that the field is computed over. */
	const uint16_t fcs = ether->cfg.psdu_fcs_octets;
	uint16_t covered;

	RSTX_SIM_ASSERT(tx_node->op == RSTX_SIM_OP_TX && tx_pkt != NULL);
	RSTX_SIM_ASSERT(pta == tx_node->op_tx_at);
	/*
	 * Which octets go on air. A seal writes none of the caller's, so a
	 * protected transmission airs the frame this port composed and every
	 * other one airs the PacketBuffer itself. The partition is what
	 * tells them apart rather than a flag the RAL passes down, on the
	 * ground that a protected frame is whole where the port transmits
	 * from by the time its PTA is delivered: one that is not has ended
	 * at the cipher that could not run, or at this PTA, late
	 * (sim_tx_late).
	 *
	 * That ground always holds here: a protected frame's whole length
	 * counts its MIC, so a frame with nothing staged is late at its PTA
	 * and sim_tx_late ends it before this delivery is reached.
	 */
	if (rstx_ral_port_secured(tx_pkt)) {
		RSTX_SIM_ASSERT(tx_node->tx_frame_len != 0u);
		on_air = tx_node->tx_frame;
	} else {
		on_air = tx_pkt->rsdu;
	}
	/* What the radio was ARMED under: a port with hardware-timed
	 * ramp-up reads the length once and cannot be told afterwards
	 * (see armed_air_len). */
	len = tx_node->armed_air_len;
	/*
	 * Where the length field counts the check field, the field is the
	 * frame's last octets and the port computes them over what goes on
	 * air ahead of them - the RSDU and a protected frame's MIC - and
	 * airs them behind those; no octet of the buffer holds them. The
	 * frame is composed where the ether reads it, most significant
	 * octet of the field first, as this binding carries it.
	 */
	covered = (uint16_t)(len - fcs);
	if (fcs != 0u) {
		RSTX_SIM_ASSERT(len >= fcs &&
				len <= sizeof(tx_node->air_composed));
		memcpy(tx_node->air_composed, on_air, covered);
		on_air = tx_node->air_composed;
	}
	tx_node->air_frame = on_air;
	tx_node->air_len = len;
	tx_node->air_seq++;
	tx_node->tx_on_air = true;
	/* The field this binding specifies, over the octets that go on
	 * air ahead of it. One frame on one medium, so it is computed
	 * once rather than per listener. */
	tx_node->air_check = sim_frame_check(sim_phy.crc_init, on_air,
					     covered);
	if (fcs != 0u) {
		tx_node->air_composed[covered] =
			(uint8_t)(tx_node->air_check >> 8); /* bare: shift 8 */
		tx_node->air_composed[covered + 1u] =
			(uint8_t)tx_node->air_check;
	}

	for (uint8_t i = 0; i < ether->node_count; i++) {
		struct rstx_sim_node *rx_node = ether->nodes[i];
		struct rstx_ral_packet_buffer *rx_pkt;
		uint64_t offset;
		uint64_t reading;
		uint64_t det;
		uint64_t edge;
		uint64_t end_at;
		uint64_t deadline;
		uint16_t stored;
		/* Of the octets the field covers, how many reached RAM. */
		uint16_t held;
		bool tampering;
		bool damaging;
		bool corrupting;
		uint16_t carried;
		uint16_t computed;
		bool deferring;
		bool timeout = false;

		if (rx_node == tx_node || rx_node->op != RSTX_SIM_OP_RX ||
		    rx_node->rx_in_frame || rx_node->drop_rx) {
			continue;
		}
		/*
		 * A radio hears one channel at a time, and the channel an
		 * operation runs on is the one it was ARMED with, not the
		 * attribute's current value. Comparing the latched values
		 * is what lets a suite tell a port that programs the
		 * frequency from one that only stores it, and a hop both
		 * nodes took from one only the transmitter took.
		 */
		if (rx_node->op_channel != tx_node->op_channel) {
			continue;
		}
		if (rx_node->last_listen_start > pta) {
			continue; /* not yet listening */
		}
		/* The window is judged at the lock, with scan set or not,
		 * and what it judges is the RAL's own determination of the
		 * PTA - the instant the report will carry - so a stored
		 * phyRxRmarkerOffset moves the judgement together with
		 * t_rx. The determination is this node's counter at the
		 * arrival less the offset, which is what
		 * sim_rx_report_instant reports, and op_rx.rx_min_at holds
		 * that counter's unmasked reading and rx_max_at the window's
		 * end at its distance from it, so the judgement and the
		 * report are one number on a node whose counter runs at any
		 * rate. Each edge is compared with the offset moved to the
		 * other side: a determination the calibration would put
		 * before the counter's origin then precedes every window
		 * rather than wrapping past it, and the late edge is the
		 * determination's distance from rx_min_at against the
		 * window's span, exact however far the end lies.
		 *
		 * A PTA ahead of rx_min_at is not a detected frame of this
		 * command: the frame is not delivered, no event is emitted
		 * for it, and the window stays open behind it. */
		offset = rx_node->conf[RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET];
		reading = sim_counter_at(rx_node, pta);
		if (!sim_reading_sum(rx_node->op_rx.rx_min_at, offset, &edge) ||
		    reading < edge) {
			continue;
		}
		/* A frame arriving at a reading past the detection deadline
		 * is not detected, though it shares the deadline's ether
		 * tick: the deadline is closed on this node's counter, and a
		 * counter running fast passes it within the tick. */
		if (reading > rx_node->rx_detect_edge) {
			continue;
		}
		det = reading - offset;
		/* A PTA past rx_max_at on a frame detected in time - before
		 * the detection deadline, or at any time under scan - ends
		 * the reception ERROR_PTA_TIMEOUT at the lock that detects
		 * it, whatever its check field: the frame is locked so
		 * nothing else lands on this receiver, and nothing of it is
		 * delivered, its PTA not having been reached by rx_max_at.
		 * The injections armed for the next frame are this frame's
		 * and are consumed by it, as a delivery consumes them. */
		if (det - rx_node->op_rx.rx_min_at >
		    rx_node->op_rx.rx_max_at - rx_node->op_rx.rx_min_at) {
			rx_node->corrupt_next_rx = false;
			rx_node->tamper_next_rx = false;
			rx_node->damage_next_rx = false;
			rx_node->rx_pta = pta;
			rx_node->rx_len = 0;
			rx_node->rx_in_frame = true;
			sim_events_remove_kind(rx_node,
					       SIM_EV_RX_DETECTION_DEADLINE);
			sim_event_add(rx_node, SIM_EV_RX_PTA_TIMEOUT, pta, 0);
			continue;
		}

		rx_pkt = rx_node->op_packet;
		RSTX_SIM_ASSERT(rx_pkt != NULL && rx_pkt->buffer_data != NULL);
		/*
		 * What this reception can store is what the buffer afforded
		 * behind `rsdu_offset` at the arm, and the two PacketBuffers of one
		 * ether are sized independently - so a frame longer than
		 * the receiver's buffer is one this ether can be asked to
		 * carry. It is truncated rather than written past the
		 * PacketBuffer the command named, and the port reports it
		 * as a frame whose check could not be taken, with the
		 * length it had on air, which the RAL refuses as longer
		 * than the reception accepts unless an earlier condition
		 * concludes the reception.
		 *
		 * The AIRTIME is the transmitter's throughout: a receiver
		 * that can store fewer octets does not shorten the frame
		 * on air, so `len` still sizes the frame's physical end
		 * while `stored` sizes everything that reaches RAM - the
		 * copy, the reported length and the trigger positions,
		 * which is the capacity conjunct of a delivered position.
		 */
		stored = rx_node->op_rx_capacity;
		/* And none of the check field: the FCS is no RSDU octet,
		 * and a port checks it and places none of it in
		 * buffer_data (ral-overview.md "RSDU"). */
		if (stored > covered) {
			stored = covered;
		}
		rx_node->rx_truncated = (stored < covered);
		held = stored;
		/* The corruption injection is consumed by the frame it was
		 * armed for, whether or not that frame concludes: one that
		 * outlived a cancelled reception would corrupt an
		 * unrelated later one, which is the rule the abort's own
		 * injections already keep. What it does is below, once the
		 * octets are here to compute over. */
		corrupting = rx_node->corrupt_next_rx;
		rx_node->corrupt_next_rx = false;
		memcpy(rx_pkt->rsdu, on_air,
		       stored);
		/* Consumed by the delivery that decides it, whether or not
		 * it fires - the rule the abort's own injections keep: an
		 * armed request that quietly outlived the frame it was
		 * armed for would go off at an unrelated one later. What
		 * it can reach is what reached RAM, so an index past the
		 * truncation is one this frame never delivered. */
		tampering = rx_node->tamper_next_rx;
		rx_node->tamper_next_rx = false;
		if (tampering && rx_node->tamper_index < stored) {
			/* An adversary who altered the frame and recomputed
			 * the checksum: the radio reports a clean reception
			 * of octets the sender did not send, which is the
			 * case a message integrity code exists for.
			 *
			 * A SECOND octet is offered because one is not the
			 * interesting adversary. Where a construction folds
			 * one clear octet onto another, altering either
			 * alone is caught and altering both together is
			 * not, so a harness that can only move one octet
			 * reports such a construction as sound.
			 *
			 * The MASK is offered for the same reason one
			 * more octet is. Flipping the low bit is the
			 * cheapest alteration and not always a reachable
			 * one: where the layer above refuses a value
			 * outright, the low bit lands on a frame that is
			 * rejected before anything downstream is asked,
			 * and a construction downstream then reports as
			 * sound because nothing ever reached it. A
			 * caller that knows which bit its own parser
			 * accepts names it. */
			rx_pkt->rsdu[rx_node->tamper_index] ^=
				rx_node->tamper_mask;
			if (rx_node->tamper_index2 < stored) {
				rx_pkt->rsdu[rx_node->tamper_index2] ^=
					rx_node->tamper_mask2;
			}
		}
		/*
		 * The field this frame carries to THIS listener, and the
		 * one the listener computes over what arrived. A tamper
		 * recomputes the carried value over what it left, which
		 * is the adversary its comment describes and what keeps a
		 * message integrity code the thing that catches it; the
		 * recomputation is taken after BOTH of the masked twin's
		 * alterations, since one placed between them would leave
		 * every double-octet tamper failing at the PHY instead.
		 */
		carried = tx_node->air_check;
		if (tampering) {
			carried = sim_rx_check(rx_pkt, held, on_air,
					       covered);
		}
		/*
		 * Damage alters the octets and leaves the field computed
		 * over the ones it replaced, which is the only injection
		 * that can tell a model computing the field over the frame
		 * from one computing it over nothing. Consumed by the
		 * delivery that decides it, as the others are.
		 */
		damaging = rx_node->damage_next_rx;
		rx_node->damage_next_rx = false;
		if (damaging && rx_node->damage_index < stored) {
			rx_pkt->rsdu[rx_node->damage_index] ^=
				rx_node->damage_mask;
		}
		computed = sim_rx_check(rx_pkt, held, on_air, covered);
		/* Interference in the field rather than in the RSDU, taken
		 * last so it decides a frame that is also tampered. */
		if (corrupting) {
			carried ^= 1u;
		}
		/*
		 * The verdict is the model's own, and it is recorded where
		 * the injected one used to be: `sim_port_op_abort` reads
		 * the same field to decide what an injected completion and
		 * a replayed latch report, and neither has to learn a
		 * second way to ask.
		 */
		rx_node->rx_corrupt = (computed != carried);
		/*
		 * The octets are the platform's to deliver; the
		 * PacketBuffer's rsdu_length is not. A radio writes RAM
		 * and reports a length, and the RAL writes it into the
		 * field at a successful conclusion - the nRF52 port
		 * never touches the field either. Until then it holds
		 * the declaration the reception is bounded by, so a
		 * port writing it here would overwrite what a client
		 * declared and hide whether the RAL sets it at all.
		 */

		rx_node->rx_pta = pta;
		rx_node->rx_len = stored;
		rx_node->rx_air_len = len;
		rx_node->rx_in_frame = true;
		rx_node->rx_source = tx_node;
		rx_node->rx_source_seq = tx_node->air_seq;
		sim_events_remove_kind(rx_node, SIM_EV_RX_DETECTION_DEADLINE);

		/*
		 * frame_timeout is a deadline, not a verdict on a finished
		 * frame. Where the frame ends is known here - its length
		 * announces it, and a cancel of its transmission changes what
		 * arrives rather than when it ends (sim_tx_cut) - so the choice between
		 * concluding it and cutting it short is made once, at the
		 * lock, instead of being re-derived at every event.
		 *
		 * The anchor is rx_max_at, with scan set or not, and a
		 * deadline at the frame's end is no timeout, the interval
		 * being closed at its end.
		 *
		 * The frame's end is located as its PTA is, its arrival on
		 * the ether less a stored phyRxRmarkerOffset
		 * (sim_rx_report_instant), so the deadline lies that offset
		 * past rx_max_at increased by frame_timeout on this node's
		 * counter: a frame whose PTA the reception determines at
		 * rx_max_at and whose part after the PTA lasts frame_timeout
		 * is received within its interval, the same placement the
		 * hardware port gives the part's captures
		 * (rstx_nrf52_phy_frame_deadline_captured). Placed so, a
		 * deadline with any budget at all lies past the lock of the
		 * frames the window admits.
		 */
		end_at = pta + (uint64_t)sim_air_octets(ether, len) *
			       ether->cfg.ticks_per_octet;
		deadline = end_at;

		/* The deadline is on this node's counter, as rx_max_at is,
		 * and lies on the ether where the counter reaches it. */
		if (rx_node->op_rx.frame_timeout > 0 &&
		    sim_rx_end_sum(rx_node, rx_node->op_rx.frame_timeout,
				   &edge) &&
		    sim_reading_sum(edge,
				    rx_node->conf[RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET],
				    &edge)) {
			uint64_t d = sim_ether_closed_at(rx_node, edge);

			/* The deadline is closed on the counter, so the frame
			 * is judged by the reading at its end: a counter
			 * running fast passes the deadline within the tick
			 * the deadline lies on, and one running slow reads
			 * it at the tick after. A timed-out reception is
			 * concluded at the last tick reading the deadline,
			 * so an octet completing there is within it. */
			if (sim_counter_at(rx_node, end_at) > edge) {
				deadline = d;
				timeout = true;
			}
		}

		/* Consumed by the frame that decides it, whether or not it
		 * fires, as the injections above are: a held trigger belongs
		 * to this reception and to no later one. */
		deferring = rx_node->defer_trigger;
		rx_node->defer_trigger = false;
		rx_node->deferred_trigger_owed = false;
		rx_node->rx_trigger_until = deadline;
		rx_node->rx_trigger_edge = timeout ? edge : UINT64_MAX;
		rx_node->rx_trigger_skip = deferring;
		if (deferring) {
			const uint16_t idx = rx_node->defer_trigger_index;
			const uint64_t at = pta + ((uint64_t)idx + 1) *
					    ether->cfg.ticks_per_octet;

			/* Owed, and raised by the context that decides the
			 * outcome (sim_rx_deliver_deferred_trigger). */
			if (idx < RSTX_RAL_RSDU_POSITIONS &&
			    rstx_ral_port_rx_trigger_next(rx_node->ral, idx) ==
				    idx &&
			    idx < stored && at <= deadline &&
			    sim_counter_at(rx_node, at) <=
				    rx_node->rx_trigger_edge) {
				rx_node->deferred_trigger_owed = true;
				rx_node->deferred_trigger_at = at;
			}
		}
		sim_rx_trigger_schedule(rx_node, 0u);
		sim_event_add(rx_node,
			      timeout ? SIM_EV_RX_FRAME_DEADLINE : SIM_EV_RX_END,
			      deadline, 0);
	}
}

/**
 * @brief Raise a deferred RSDU trigger that is owed and due.
 *
 * A trigger held back by rstx_sim_node_defer_trigger_to_outcome(),
 * raised from the context that has decided this reception's outcome and
 * before that outcome is reported: the order a port produces whose
 * interrupt records an outcome and whose work item drains the owed
 * triggers before reporting it. The RAL settles an outcome only when
 * the port reports it, so the reception is still the active command
 * here and a cancel issued from inside the trigger aborts it. A
 * position whose octet completed after the decision was never delivered
 * and is not raised.
 *
 * Returns false when raising the trigger ended the operation: op_abort
 * has returned by then, and nothing more of the aborted operation may
 * be reported (the op_abort contract in ral_port.h).
 *
 * @param node The node.
 * @return False where raising the trigger ended the operation, true otherwise.
 */
static bool sim_rx_deliver_deferred_trigger(struct rstx_sim_node *node)
{
	if (!node->deferred_trigger_owed ||
	    node->deferred_trigger_at > node->ether->now) {
		return true;
	}
	node->deferred_trigger_owed = false;
	rstx_ral_port_on_rx_data(node->ral, node->defer_trigger_index,
				 node->rx_air_len);
	/* An abort cleared the operation, and a replacement armed from
	 * inside the same callback has locked no frame yet. */
	return node->op == RSTX_SIM_OP_RX && node->rx_in_frame;
}

/**
 * @brief Conclude a reception at the end of its frame.
 *
 * @param node The node.
 */
static void sim_rx_end(struct rstx_sim_node *node)
{
	struct rstx_ral *ral = node->ral;
	uint64_t t_rx = sim_rx_report_instant(node, node->rx_pta);
	uint16_t len = node->rx_air_len;
	enum rstx_ral_status status;

	RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && node->rx_in_frame);

	/* Reached only at an eligible END; an expired deadline has its
	 * own event. A frame whose tail never reached RAM has no check
	 * field this port could take, as a radio stopped short of the
	 * frame has none; it is reported with its on-air length, which
	 * the RAL refuses. */
	if (node->rx_corrupt || node->rx_truncated) {
		status = RSTX_RAL_ERROR_FRAME_CORRUPTED;
	} else {
		status = RSTX_RAL_SUCCESS;
	}

	if (!sim_rx_deliver_deferred_trigger(node)) {
		return;
	}

	/* Clear op state before the callback: it may arm the next op. */
	sim_events_remove_node(node);
	sim_op_clear(node);

	/*
	 * A corrupted frame reports the PTA the radio captured, which is
	 * what hardware does: the timestamp is latched at the address
	 * match, long before the checksum has a verdict. The port contract
	 * leaves t_rx undefined for a failing status, so this is a
	 * conforming port that does not hand back zero. Both report the
	 * frame's on-air length, which the RAL measures against the
	 * declaration ahead of either.
	 */
	rstx_ral_port_on_rx_done(ral, status, t_rx, len);

	/*
	 * Fault injection: an RSDU trigger the radio raises after its own
	 * operation ended - on hardware, a bit-counter match that escapes
	 * into the next context. A trigger event may not come after the end
	 * event, so the RAL must drop it; the oracle otherwise cannot
	 * produce a late trigger at all, because its event engine removes
	 * the pending ones at the end event.
	 */
	if (node->late_trigger) {
		node->late_trigger = false;
		rstx_ral_port_on_rx_data(ral, node->late_trigger_index, len);
	}
}

/**
 * @brief Dispatch one due event.
 *
 * @param node The node the event belongs to.
 * @param kind The event's kind, an enum sim_event_kind value.
 * @param rsdu_index The RSDU index of a SIM_EV_RX_TRIGGER.
 */
static void sim_dispatch(struct rstx_sim_node *node, uint8_t kind,
			 uint16_t rsdu_index)
{
	struct rstx_ral *ral = node->ral;

	switch (kind) {
	case SIM_EV_TX_RAMPUP:
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_TX && !node->op_started);
		node->op_started = true;
		rstx_ral_port_on_op_started(ral);
		break;
	case SIM_EV_RX_LISTEN_START:
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && !node->op_started);
		node->op_started = true;
		rstx_ral_port_on_op_started(ral);
		break;
	case SIM_EV_TX_PTA: {
		uint16_t octet = 0u;

		if (sim_tx_late(node, &octet)) {
			/* Every octet's deadline is the PTA here, so every
			 * octet from the first not final to the frame's end
			 * was due, and the commit position is the one standing
			 * at the PTA, the instant this radio stops. */
			uint16_t due_end = (uint16_t)(node->armed_air_len -
						      node->port.psdu_fcs_octets);
			uint16_t commit_pos =
				rstx_ral_port_tx_commit_position(ral);

			sim_events_remove_node(node);
			sim_op_clear(node);
			rstx_ral_port_on_tx_late(ral, octet, due_end,
						 commit_pos);
			break;
		}
		sim_deliver_frame(node);
		break;
	}
	case SIM_EV_RX_TRIGGER:
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && node->rx_in_frame);
		/* The next one first: a cancel from inside the callback
		 * removes it with the reception's other events. */
		sim_rx_trigger_schedule(node, (uint16_t)(rsdu_index + 1U));
		rstx_ral_port_on_rx_data(ral, rsdu_index, node->rx_air_len);
		break;
	case SIM_EV_TX_END:
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_TX);
		sim_events_remove_node(node);
		sim_op_clear(node);
		rstx_ral_port_on_tx_done(ral, RSTX_RAL_SUCCESS);
		break;
	case SIM_EV_RX_END:
		sim_rx_end(node);
		break;
	case SIM_EV_RX_PTA_TIMEOUT:
		/* Scheduled at the lock of a frame whose PTA fell past
		 * rx_max_at: nothing of it was delivered. */
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && node->rx_in_frame);
		sim_events_remove_node(node);
		sim_op_clear(node);
		rstx_ral_port_on_rx_done(ral, RSTX_RAL_ERROR_PTA_TIMEOUT, 0, 0);
		break;
	case SIM_EV_RX_DETECTION_DEADLINE:
		/* removed on frame lock, so a fire means nothing arrived */
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && !node->rx_in_frame);
		sim_events_remove_node(node);
		sim_op_clear(node);
		rstx_ral_port_on_rx_done(ral, RSTX_RAL_ERROR_DETECTION_TIMEOUT,
					 0, 0);
		break;
	case SIM_EV_RX_FRAME_DEADLINE:
		/* Only scheduled for a frame that would end past its
		 * deadline - the anchor increased by frame_timeout and by
		 * the stored phyRxRmarkerOffset (sim_deliver_frame): the
		 * RAL stops the reception here and reports nothing about
		 * the octets it had.
		 *
		 * It reports the length the PHY header stated: this ether
		 * airs no header ahead of the frame content, so the length
		 * is received with the PTA, and every frame deadline lies
		 * past the lock (sim_deliver_frame), so the header was
		 * received by it. The RAL measures the length against the
		 * declaration ahead of the deadline. */
		RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_RX && node->rx_in_frame);
		if (!sim_rx_deliver_deferred_trigger(node)) {
			break;
		}
		sim_events_remove_node(node);
		sim_op_clear(node);
		rstx_ral_port_on_rx_done(ral, RSTX_RAL_ERROR_FRAME_TIMEOUT, 0,
					 node->rx_air_len);
		break;
	default:
		RSTX_SIM_ASSERT(false);
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Clock control                                                       */
/* ------------------------------------------------------------------ */

uint64_t rstx_sim_now(const struct rstx_sim_ether *ether)
{
	return ether->now;
}

/**
 * @brief Find the earliest armed Core wake alarm due by a limit.
 *
 * The earliest armed Core wake alarm due by `limit`, or NULL.
 *
 * @param ether The ether.
 * @param limit The latest due instant considered, unmasked ticks.
 * @return The alarm, or NULL where none is due.
 */
static struct rstx_sim_core_alarm *sim_alarm_next_due(struct rstx_sim_ether *ether,
						      uint64_t limit)
{
	struct rstx_sim_core_alarm *best = NULL;

	for (unsigned int i = 0; i < RSTX_SIM_MAX_CORE_ALARMS; i++) {
		struct rstx_sim_core_alarm *a = &ether->core_alarms[i];

		if (!a->armed || a->at > limit) {
			continue;
		}
		if (best == NULL || a->at < best->at) {
			best = a;
		}
	}
	return best;
}

void rstx_sim_advance_to(struct rstx_sim_ether *ether, uint64_t abs_ticks)
{
	/* A target already reached is nothing to do. Fault injection can
	 * move the clock from under a caller that computed its target
	 * beforehand (rstx_sim_node_set_fail_arm_advance), and the clock
	 * only ever runs forward. */
	if (abs_ticks <= ether->now) {
		return;
	}

	for (;;) {
		struct sim_event *e = sim_event_next_due(ether, abs_ticks);
		struct rstx_sim_core_alarm *a = sim_alarm_next_due(ether,
								   abs_ticks);
		struct rstx_sim_node *node;
		uint16_t rsdu_index;
		uint8_t kind;

		/* A radio event due at the alarm's instant goes first, so
		 * an alarm sees the outcome of everything the radio did by
		 * then. */
		if (a != NULL && (e == NULL || a->at < e->at)) {
			void (*fn)(void *arg) = a->fn;
			void *arg = a->arg;

			if (a->at > ether->now) {
				ether->now = a->at;
			}
			a->armed = false;
			a->port = NULL;
			fn(arg);
			continue;
		}
		if (e == NULL) {
			break;
		}
		/* Free the slot before dispatch: the callback may arm new
		 * events, and an abort from the callback must not find the
		 * event being handled. */
		node = e->node;
		kind = e->kind;
		rsdu_index = e->rsdu_index;
		RSTX_SIM_ASSERT(e->at >= ether->now);
		ether->now = e->at;
		e->used = false;
		/* Whatever a seal spent belongs to the command it ran in,
		 * and that command ended before this dispatch. */
		for (uint8_t i = 0; i < ether->node_count; i++) {
			ether->nodes[i]->seal_spent = 0;
		}

		sim_dispatch(node, kind, rsdu_index);
	}

	if (abs_ticks > ether->now) {
		ether->now = abs_ticks;
	}
}

void rstx_sim_advance(struct rstx_sim_ether *ether, uint64_t ticks)
{
	rstx_sim_advance_to(ether, ether->now + ticks);
}

/* ------------------------------------------------------------------ */
/* RAL port ops                                                        */
/* ------------------------------------------------------------------ */

/**
 * @brief The port's init op: bind the node to a RAL instance with the radio
 *        asleep.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param ral The RAL instance.
 * @return 0.
 */
static int sim_port_init(const struct rstx_ral_port *port, struct rstx_ral *ral)
{
	struct rstx_sim_node *node = sim_node(port);

	sim_events_remove_node(node);
	sim_op_clear(node);
	/* A held outcome is a report the port owes its OLD RAL, not a
	 * request the caller made, so binding a new RAL drops it. */
	node->latched_op = (uint8_t)RSTX_SIM_OP_NONE;
	node->start_next_abort = false;
	node->latch_next_abort = false;
	node->complete_next_abort = false;
	node->report_next_abort = (uint8_t)RSTX_SIM_ABORT_REPORT_NONE;
	node->ral = ral;
	node->radio_awake = false; /* hardware starts in SLEEP */
	/* The ledger starts here, at zero. Under
	 * RSTX_SIM_SLEEP_CLOCK_STOPS the interval before the first wake
	 * is a stopped one like any other - the radio is down for it -
	 * so radio time is frozen through it and the first wake charges
	 * it like any other. */
	node->clock_lost = 0;
	node->clock_skew_ppm = 0;
	node->sleep_at = node->ether->now;
	return 0;
}

/**
 * @brief The port's time_now op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @return The node's counter reading, masked to the counter width.
 */
static rstx_ral_instant_t sim_port_time_now(const struct rstx_ral_port *port)
{
	struct rstx_sim_node *node = sim_node(port);

	/* Readable regardless of radio_awake. What a sleep costs the
	 * counter is this port's, and is configured. */
	return sim_radio_now(node) & sim_time_mask(node->ether);
}

/**
 * @brief Whether an injected arm failure refuses this arm, spending one of its
 *        count.
 *
 * Fault injection: refuse this arm and leave the node untouched, so the
 * RAL sees the failure its own contract describes (arm failure is a
 * rejection at intake, no lifecycle opened). Checked before anything
 * else an arm does.
 *
 * @param node The node.
 * @return True where the arm is refused.
 */
static bool sim_arm_refused(struct rstx_sim_node *node)
{
	if (node->fail_arms == 0u) {
		return false;
	}
	if (node->fail_arms != RSTX_SIM_FAIL_ARMS_ALWAYS) {
		node->fail_arms--;
	}
	/*
	 * Optional, and off by default: a port whose tick counter keeps
	 * running while its arms fail is as conforming as one whose does
	 * not (rstx_sim_node_set_fail_arm_advance). Clamped at the next
	 * event due anywhere on the ether, because moving the clock past
	 * one would run the ether backwards for whoever owns it - the
	 * refused arm costs time, it does not skip somebody else's
	 * reception.
	 */
	if (node->fail_arm_advance > 0u) {
		struct rstx_sim_ether *ether = node->ether;
		uint64_t want = ether->now + node->fail_arm_advance;
		struct sim_event *next = sim_event_next_due(ether, want);

		ether->now = (next != NULL) ? next->at : want;
	}
	return true;
}

/**
 * @brief The port's tx_arm op: schedule a transmission's ramp-up, PTA and end.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param packet The RAL's record of the PacketBuffer transmitted.
 * @param tx_at The masked radio instant the PTA is due at.
 * @return 0 when armed, -1 when refused: an injected arm failure, or a ramp-up
 *         already behind the ether's clock.
 */
static int sim_port_tx_arm(const struct rstx_ral_port *port,
			   const struct rstx_ral_packet_buffer *packet,
			   rstx_ral_instant_t tx_at)
{
	struct rstx_sim_node *node = sim_node(port);
	struct rstx_sim_ether *ether = node->ether;
	const uint64_t target = sim_reading_ahead(node, tx_at);
	const uint64_t offset = node->conf[RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET];
	uint64_t pta;

	if (sim_arm_refused(node)) {
		return -1;
	}
	RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_NONE);
	/*
	 * This model carries the field its own PHY specifies, so it
	 * carries a PPDU only for a binding that declares what that PHY
	 * declares. A suite may still bind a copy of this descriptor
	 * declaring a standard, to show the Configuration Service
	 * answers alike whatever is declared; what it may not do is
	 * put a frame on air under a standard whose field this model
	 * does not implement.
	 */
	RSTX_SIM_ASSERT(port->phy_standard == sim_phy.standard);

	/*
	 * Rmarker calibration: phyTxRmarkerOffset is applied where the
	 * operation is armed, so a stored value transmits that much
	 * EARLIER - the same direction the nRF52 port pulls its compare
	 * target in. An ideal radio has no chain latency for the
	 * correction to cancel, so the whole of it lands on the air: the
	 * ramp-up, the PTA and the end of the frame move together, and
	 * at the attribute's default of 0 none of them moves. The offset is
	 * in the node's ticks, as `tx_at` is, so it is taken off the
	 * counter's reading, and the PTA is the first ether instant at
	 * which the counter has reached what is left: the counter the
	 * command names its instant on is the one that places it.
	 */
	pta = sim_ether_at(node, (target > offset) ? target - offset : 0u);
	/*
	 * The RAL only arms validated future targets, and what it validated
	 * is this CORRECTED instant: the intake bound carries the same
	 * offset the arm subtracts, so `at` lay at least the nominal lead
	 * plus the offset ahead when the intake looked and the guarantee
	 * holds for every stored value. The one thing that can have moved
	 * the clock since is a seal this command ran ahead of the arm
	 * (rstx_sim_node_set_seal_ticks), and a target that has left the
	 * lead that way is refused as a radio's own late check refuses
	 * one - a late transmission is dropped, never clamped. So is a
	 * target on a node whose counter runs fast enough to gain a tick or
	 * more over the lead: the RAL judged the lead on that counter, and
	 * the lead it admitted is shorter on the ether's clock by that
	 * gain. Behind the lead by more than the seal's ticks and that gain
	 * together, the RAL asked for a ramp-up that is already behind it,
	 * which no ideal radio can start.
	 */
	if (pta < ether->now + ether->cfg.min_schedule_lead) {
		RSTX_SIM_ASSERT(pta + node->seal_spent +
				sim_skew_gain(node,
					      (uint64_t)ether->cfg.min_schedule_lead +
					      offset) >=
				ether->now + ether->cfg.min_schedule_lead);
		return -1;
	}

	node->op = RSTX_SIM_OP_TX;
	node->op_started = false;
	node->op_packet = (struct rstx_ral_packet_buffer *)packet;
	node->op_tx_at = pta;
	node->op_channel = node->conf[RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO];
	node->last_tx_rampup_start = pta - ether->cfg.min_schedule_lead;
	node->last_tx_pta = pta;
	/* The RSDU, and the MIC after it where the partition claims
	 * protection. */
	node->armed_air_len = rstx_ral_port_tx_air_len(node->ral, packet);

	/* A target whose frame would end past the ether's last instant is
	 * one no run reaches, and its end would wrap into the past: refused
	 * loudly rather than armed (sim_ether_at). */
	RSTX_SIM_ASSERT(pta < UINT64_MAX -
				(uint64_t)sim_air_octets(ether,
							 node->armed_air_len) *
				ether->cfg.ticks_per_octet &&
			"sim_port_tx_arm: a target past the ether's range");
	sim_event_add(node, SIM_EV_TX_RAMPUP,
		      pta - ether->cfg.min_schedule_lead, 0);
	sim_event_add(node, SIM_EV_TX_PTA, pta, 0);
	sim_event_add(node, SIM_EV_TX_END,
		      pta + (uint64_t)sim_air_octets(ether,
						     node->armed_air_len) *
			   ether->cfg.ticks_per_octet, 0);
	return 0;
}

/**
 * @brief The port's rx_arm op: schedule a reception's listening start and
 *        detection deadline.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param packet The PacketBuffer received into.
 * @param params The reception's window and scan setting.
 * @return 0 when armed, -1 when refused: an injected arm failure, or a
 *         listening start already behind the ether's clock.
 */
static int sim_port_rx_arm(const struct rstx_ral_port *port,
			   struct rstx_ral_packet_buffer *packet,
			   const struct rstx_ral_rx_params *params)
{
	struct rstx_sim_node *node = sim_node(port);
	struct rstx_sim_ether *ether = node->ether;
	/* The window as this node's counter reads it, unmasked: rx_min_at
	 * forward of the counter, and the window's end the first reading
	 * at or after it whose value is rx_max_at, so the span is the two
	 * values' difference modulo the counter's width and every span is
	 * a window, the zero span included.
	 * The end is held as lmin increased by the span modulo 2^64, its
	 * distance from lmin being the span itself (sim_rx_end_sum). */
	const uint64_t lmin = sim_reading_ahead(node, params->rx_min_at);
	const uint64_t lmax = lmin + ((params->rx_max_at - params->rx_min_at) &
				      sim_time_mask(ether));
	/* Where the window opens on the ether: the first instant at which
	 * the counter has reached rx_min_at. */
	const uint64_t umin = sim_ether_at(node, lmin);
	uint64_t listen;
	uint64_t deadline;

	if (sim_arm_refused(node)) {
		return -1;
	}
	RSTX_SIM_ASSERT(node->op == RSTX_SIM_OP_NONE);
	RSTX_SIM_ASSERT(packet != NULL && packet->buffer_data != NULL);
	/* A window opening at the ether's last instant is one no run
	 * reaches (sim_ether_at). */
	RSTX_SIM_ASSERT(umin < UINT64_MAX &&
			"sim_port_rx_arm: a window start past the ether's range");
	/* The receive half of the transmit arm's rule: this model
	 * verifies the field its own PHY specifies, so it receives a
	 * PPDU only for a binding declaring that PHY. */
	RSTX_SIM_ASSERT(port->phy_standard == sim_phy.standard);
	/* A target its scheduling lead no longer covers on the ether's
	 * clock is refused as the transmit arm refuses one: the RAL
	 * judged the lead on this node's own counter, and where that
	 * counter runs fast enough to gain a tick or more over the lead,
	 * the lead it admitted is shorter on the ether by that gain. A
	 * late reception is rejected at intake, never started late.
	 * Short of the lead by more than that gain, the RAL asked for a
	 * listening start already behind it, which no ideal radio can
	 * begin. */
	if (umin < ether->now + ether->cfg.min_schedule_lead) {
		RSTX_SIM_ASSERT(umin + sim_skew_gain(node,
						     ether->cfg.min_schedule_lead) >=
				ether->now + ether->cfg.min_schedule_lead);
		return -1;
	}

	node->op = RSTX_SIM_OP_RX;
	node->op_started = false;
	node->op_packet = packet;
	/* What the reception can store is what the buffer affords behind
	 * its `rsdu` reference as `buffer_size` stands at the arm, taken
	 * once: the reception keeps the buffer it was issued with. */
	node->op_rx_capacity =
		((uint16_t)(packet->rsdu - packet->buffer_data) < packet->buffer_size)
			? (uint16_t)(packet->buffer_size -
				     (uint16_t)(packet->rsdu - packet->buffer_data))
			: 0U;
	node->op_channel = node->conf[RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO];
	node->op_rx = *params;
	node->op_rx.packet = packet;
	/* The stored window bounds are unmasked readings of this node's
	 * counter (sim-internal), which is what the ether's delivery
	 * judges a PTA against. */
	node->op_rx.rx_min_at = lmin;
	node->op_rx.rx_max_at = lmax;
	node->rx_in_frame = false;
	node->rx_truncated = false;
	node->rx_corrupt = false;

	/* A lead ahead of rx_min_at, with scan set or not: what scan
	 * removes is the detection deadline below. */
	listen = umin - ether->cfg.min_schedule_lead;
	node->last_listen_start = listen;

	sim_event_add(node, SIM_EV_RX_LISTEN_START, listen, 0);
	node->rx_detect_edge = UINT64_MAX;
	if (!params->scan) {
		/* The spec's detection interval - the PHY-characteristic
		 * part increased by the window span - measured from
		 * rx_min_at, i.e. lmin + (P + (lmax - lmin)), on this
		 * node's counter. The window span is already in lmax, so it
		 * must not be added a second time. The deadline is closed on
		 * the counter, so it is concluded on the ether at the last
		 * tick at which the counter reads it (sim_ether_closed_at).
		 *
		 * A frame is detected at its PTA as the RAL determines it,
		 * phyRxRmarkerOffset before the frame reaches this node, so
		 * a frame determined at the interval's end arrives that
		 * offset after it: the deadline waits the offset out, and a
		 * delivery at the same instant precedes it. */
		if (sim_rx_end_sum(node, ether->cfg.detect_interval,
				   &deadline) &&
		    sim_reading_sum(deadline,
				    node->conf[RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET],
				    &deadline)) {
			node->rx_detect_edge = deadline;
			sim_event_add(node, SIM_EV_RX_DETECTION_DEADLINE,
				      sim_ether_closed_at(node, deadline), 0);
		}
	}
	return 0;
}

/**
 * @brief Report an operation's outcome from inside an abort.
 *
 * A completion injected into the cancellation barrier, in the order
 * the port-to-RAL callbacks take it. Shared by the abort-race injection
 * and its delayed twin; it is not the ordinary END decision.
 *
 * @param node The node.
 * @param op The operation reported.
 * @param in_frame Whether a reception had locked a frame.
 * @param spoiled Whether that frame was truncated or corrupted.
 * @param t_rx The PTA the reception reports.
 * @param len The frame's aired length.
 */
static void sim_report_outcome(struct rstx_sim_node *node, enum rstx_sim_op op,
			       bool in_frame, bool spoiled, uint64_t t_rx,
			       uint16_t len)
{
	struct rstx_ral *ral = node->ral;

	if (op == RSTX_SIM_OP_TX) {
		rstx_ral_port_on_tx_done(ral, RSTX_RAL_SUCCESS);
	} else if (in_frame) {
		/* The injected completion preserves the storage bound: a
		 * frame the buffer could not hold is reported as the
		 * truncated frame it is, with its on-air length. A held
		 * outcome that dropped the verdict would deliver octets the
		 * radio never wrote as a complete frame. */
		rstx_ral_port_on_rx_done(ral,
					 spoiled ?
					 RSTX_RAL_ERROR_FRAME_CORRUPTED :
					 RSTX_RAL_SUCCESS,
					 t_rx, len);
	} else {
		rstx_ral_port_on_rx_done(ral, RSTX_RAL_ERROR_DETECTION_TIMEOUT,
					 0, 0);
	}
}

/**
 * @brief The port's op_abort op.
 *
 * Fault injection, three shapes of the same race: the radio moved
 * between the upper layer's decision to cancel and the abort reaching
 * it. Only a real radio can lose that race.
 *
 * An RSDU trigger, a deadline stop and completion reported from INSIDE
 * op_abort() are what the cancel barrier exists for
 * (ral-execution-service.md cancel note): each is dropped and only the
 * CANCELLED terminal event closes the lifecycle. A ramp-up reported
 * there moves no state, the ACTIVE state including the ramp-up. Latching the outcome
 * for a later replay is the shape the port contract forbids instead of
 * the RAL defending against it (ral_port.h op_abort), because by then
 * the callback would be attributed to whatever lifecycle is open.
 *
 * @param port The RAL port descriptor, whose context is the node.
 */
static void sim_port_op_abort(const struct rstx_ral_port *port)
{
	struct rstx_sim_node *node = sim_node(port);
	enum rstx_sim_op op = node->op;
	uint64_t t_rx = sim_rx_report_instant(node, node->rx_pta);
	uint16_t len = node->rx_air_len;
	bool in_frame = node->rx_in_frame;
	bool spoiled = node->rx_truncated || node->rx_corrupt;
	bool started = node->op_started;
	bool trigger_due = false;
	uint16_t trigger_index = 0u;
	uint16_t late_from = 0u;
	uint16_t late_to = 0u;
	uint16_t late_commit = 0u;

	/* What a report the injection makes reads of the operation, taken
	 * before the abort clears it: the reception's next RSDU trigger
	 * still to come, and the transmission's first octet not committed
	 * with every octet after it due. */
	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		const struct sim_event *e = &sim_events[i];

		if (e->used && e->node == node &&
		    e->kind == (uint8_t)SIM_EV_RX_TRIGGER &&
		    (!trigger_due || e->at < sim_events[trigger_index].at)) {
			trigger_due = true;
			trigger_index = (uint16_t)i;
		}
	}
	trigger_index = trigger_due ? sim_events[trigger_index].rsdu_index :
				      0u;
	if (op == RSTX_SIM_OP_TX && node->ral != NULL) {
		late_commit = rstx_ral_port_tx_commit_position(node->ral);
		late_from = late_commit;
		late_to = (uint16_t)(node->armed_air_len -
				     node->port.psdu_fcs_octets);
	}

	/* A transmission the abort reports complete - from inside it, or
	 * held for a later replay - is one whose frame finished on air as
	 * the abort reached the radio, so its listeners receive it whole;
	 * only one the abort really stops is left unfinished. */
	if (op == RSTX_SIM_OP_TX && node->tx_on_air &&
	    !node->complete_next_abort && !node->latch_next_abort) {
		sim_tx_cut(node);
	}
	sim_events_remove_node(node);
	sim_op_clear(node);

	/*
	 * Each injection is consumed by the abort that decides it, whether
	 * or not it fires: an armed request that quietly outlives the abort
	 * it was armed for would go off at an unrelated one later.
	 */
	bool start = node->start_next_abort;
	bool latch = node->latch_next_abort;
	bool complete = node->complete_next_abort;
	enum rstx_sim_abort_report report =
		(enum rstx_sim_abort_report)node->report_next_abort;

	node->start_next_abort = false;
	node->latch_next_abort = false;
	node->complete_next_abort = false;
	node->report_next_abort = (uint8_t)RSTX_SIM_ABORT_REPORT_NONE;

	if (op == RSTX_SIM_OP_NONE) {
		return;
	}
	if (start && !started) {
		node->abort_reports++;
		rstx_ral_port_on_op_started(node->ral);
	}
	if (report == RSTX_SIM_ABORT_REPORT_TRIGGER && op == RSTX_SIM_OP_RX &&
	    in_frame && trigger_due) {
		node->abort_reports++;
		rstx_ral_port_on_rx_data(node->ral, trigger_index, len);
	} else if (report == RSTX_SIM_ABORT_REPORT_LATE &&
		   op == RSTX_SIM_OP_TX) {
		node->abort_reports++;
		rstx_ral_port_on_tx_late(node->ral, late_from, late_to,
					 late_commit);
	}
	if (latch) {
		/* Held for rstx_sim_node_replay_latched(); a completion
		 * cannot also be reported here, since the operation has
		 * only one outcome to report. */
		node->latched_op = (uint8_t)op;
		node->latched_t_rx = t_rx;
		node->latched_len = len;
		node->latched_in_frame = in_frame;
		node->latched_truncated = spoiled;
		return;
	}
	if (complete) {
		node->abort_reports++;
		sim_report_outcome(node, op, in_frame, spoiled, t_rx, len);
	}
}

/**
 * @brief The port's sleep op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @return 0.
 */
static int sim_port_sleep(const struct rstx_ral_port *port)
{
	struct rstx_sim_node *node = sim_node(port);

	if (!node->radio_awake) {
		return 0;
	}
	node->sleep_at = node->ether->now;
	node->radio_awake = false;
	return 0;
}

/**
 * @brief The port's wakeup op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @return 0 when the radio is awake, -1 for an injected wake failure.
 */
static int sim_port_wakeup(const struct rstx_ral_port *port)
{
	struct rstx_sim_node *node = sim_node(port);
	struct rstx_sim_ether *ether = node->ether;

	if (node->radio_awake) {
		return 0;
	}
	if (node->fail_wakes != 0u) {
		if (node->fail_wakes != RSTX_SIM_FAIL_ARMS_ALWAYS) {
			node->fail_wakes--;
		}
		return -1;
	}
	/*
	 * A wakeup costs time, and the cost is charged the way a refused
	 * arm's is: clamped at the next event due anywhere on the ether,
	 * because moving the clock past one would run the medium
	 * backwards for whoever owns it. This node's radio is slow to
	 * come up; that does not skip another node's reception.
	 */
	if (ether->cfg.wake_latency > 0u) {
		uint64_t want = ether->now + ether->cfg.wake_latency;
		struct sim_event *next = sim_event_next_due(ether, want);

		ether->now = (next != NULL) ? next->at : want;
	}
	/*
	 * The counter is guaranteed only outside SLEEP, so a platform
	 * whose counter stopped comes back that far behind the medium
	 * and says nothing about it. The wake latency is part of the
	 * sleep for this purpose: the counter is no more running while
	 * the radio comes up than it was while it was down.
	 */
	if (ether->cfg.sleep_clock == RSTX_SIM_SLEEP_CLOCK_STOPS) {
		/*
		 * What the counter did not count is the interval in the
		 * NODE's ticks and not the ether's, which differ by the
		 * node's own rate. Charging the ether's span instead
		 * would leave the settled value a skew's worth away from
		 * the value served during the sleep, so the counter would
		 * step at the wake by however far the node's rate had
		 * carried it - the same shape as not stopping it at all,
		 * scaled by parts per million instead of by the whole
		 * interval.
		 */
		node->clock_lost += (ether->now - node->sleep_at) +
				    sim_clock_drift(node, ether->now) -
				    sim_clock_drift(node, node->sleep_at);
	} else {
		/*
		 * A counter carried across the sleep on the always-on
		 * clock counted the interval at that clock's rate, the
		 * ether's, and not at the node's own: what the node's rate
		 * would have added over it is taken back, so the counter
		 * resumes at the value it was served at during the sleep
		 * rather than stepping at the wake.
		 */
		node->clock_lost += sim_clock_drift(node, ether->now) -
				    sim_clock_drift(node, node->sleep_at);
	}
	node->radio_awake = true;
	return 0;
}

/**
 * @brief The port's conf_apply op.
 *
 * The oracle answers exactly the attributes it models, and nothing
 * else. A port that stored whatever it was handed would accept on the
 * host what the nRF52 port rejects on hardware, which is a divergence
 * no host suite could see.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param attribute The attribute written.
 * @param value The value written.
 * @return 0 on success, -1 for an attribute this port does not model, -2 for a
 *         value out of range.
 */
static int sim_port_conf_apply(const struct rstx_ral_port *port,
			       enum rstx_ral_conf_attr attribute,
			       rstx_ral_conf_value_t value)
{
	struct rstx_sim_node *node = sim_node(port);

	switch (attribute) {
	case RSTX_RAL_ATTR_PHY_TX_POWER:
		/* dBm, signed two's complement, bounded above by
		 * phyMaxTxPower. Signed like every other port: a legal
		 * negative power is not a huge unsigned one. */
		if ((int32_t)value >
		    (int32_t)node->conf[RSTX_RAL_ATTR_PHY_MAX_TX_POWER]) {
			return RSTX_RAL_PORT_CONF_INVALID_VALUE;
		}
		break;
	case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER:
		/* dBm, signed, as phyTxPower is. The RAL has already
		 * refused a value above phyTxPower; this model has no
		 * lowest level to refuse below and no power on air, so the
		 * value is stored and read back. */
		break;
	case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		/* One abstract PHY, whose channel plan has no top unless
		 * a test gives it one: the per-PHY rejection rules live
		 * in the nRF52 port, and this bound is what lets a suite
		 * reach a client's handling of a refused channel at all.
		 * Legal is not inert: the value is latched by the next
		 * arm and decides who hears the frame, so this port
		 * APPLIES the attribute as much as a radio does. */
		if (node->channel_limit != 0u && value > node->channel_limit) {
			return RSTX_RAL_PORT_CONF_INVALID_VALUE;
		}
		break;
	case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
	case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
		/* Every unsigned tick count the RAL passes is a legal
		 * calibration, so there is nothing to refuse here. Both
		 * are applied
		 * where the port schedules, timestamps or judges an
		 * edge and not at the write, so what a value does is in
		 * sim_port_tx_arm, sim_rx_report_instant and the
		 * ether's window filter, which judges the determination
		 * the report will carry. */
		break;
	default:
		return -1;
	}

	node->conf[attribute] = value;
	return 0;
}

/**
 * @brief The port's conf_read op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param attribute The attribute read.
 * @param value Set to the attribute's value on success.
 * @return 0 on success, -1 for an attribute this port does not model.
 */
static int sim_port_conf_read(const struct rstx_ral_port *port,
			      enum rstx_ral_conf_attr attribute,
			      rstx_ral_conf_value_t *value)
{
	struct rstx_sim_node *node = sim_node(port);

	switch (attribute) {
	case RSTX_RAL_ATTR_PHY_TX_POWER:
	case RSTX_RAL_ATTR_PHY_MAX_TX_POWER:
	case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER:
	case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
	case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
	case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
		*value = node->conf[attribute];
		return 0;
	default:
		return -1;
	}
}

/* ------------------------------------------------------------------ */
/* Cipher backend                                                      */
/* ------------------------------------------------------------------ */

/*
 * The simulator binds the cipher in lib/crypto/, which is what every
 * port here binds; having no AES engine, it also takes that library's
 * portable block rather than a part's. What the simulator adds is the
 * ability to fail: the rules of ral-security-service.md are written
 * against a key that would not install, a cipher that fails and a
 * random source that is not there, and none of those can be asserted
 * against a backend that always works.
 */
#ifdef CONFIG_READYSTX_SECURITY

/**
 * @brief The cipher backend's set_key op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param key The network key's octets.
 * @return 0 when installed, -1 for an injected failure or a key already held.
 */
static int sim_crypto_set_key(const struct rstx_ral_port *port,
			      const uint8_t *key)
{
	struct rstx_sim_node *node = port->ctx;

	if (node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_KEY) {
		return -1;
	}
	/*
	 * The contract hands this op a backend clear_key has just set to
	 * zero, and this backend refuses one that is not: an install over
	 * a key still held is a replacement that skipped the zeroing, and
	 * refusing it is what lets a host suite see that from the event
	 * the install reports.
	 */
	if (rstx_sim_node_key_held(node)) {
		return -1;
	}
	rstx_sw_ccm_set_key(&node->ccm, key);
	return 0;
}

/**
 * @brief The cipher backend's clear_key op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 */
static void sim_crypto_clear_key(const struct rstx_ral_port *port)
{
	struct rstx_sim_node *node = port->ctx;

	rstx_sw_ccm_clear_key(&node->ccm);
}

/**
 * @brief Whether an injected refusal refuses this issue of a command.
 *
 * Fault injection: whether this issue of `command` is one a test asked
 * the node's RAL to refuse (rstx_sim_node_refuse_commands), spending one
 * of the count where it is. The one command it refuses is the IV seed
 * draw, which a RAL without a cipher never issues to the platform.
 *
 * @param node The node.
 * @param command The command issued.
 * @return True where the command is refused.
 */
static bool sim_command_refused(struct rstx_sim_node *node,
				enum rstx_sim_refusal command)
{
	if (node->refuse_left[command] == 0u) {
		return false;
	}
	node->refuse_left[command]--;
	return true;
}

/**
 * @brief The cipher backend's random op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param out Set to the drawn octets on success.
 * @param len The number of octets drawn.
 * @return 0 on success, -1 for an injected failure, with @p out
 *         untouched.
 */
static int sim_crypto_random(const struct rstx_ral_port *port, uint8_t *out,
			     uint8_t len)
{
	struct rstx_sim_node *node = port->ctx;

	if ((node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_RANDOM) ||
	    sim_command_refused(node, RSTX_SIM_REFUSE_CRYPTO_IV_SEED)) {
		/* Fail-closed: the destination is left as it was, so a
		 * caller cannot mistake a refusal for a drawn seed. */
		return -1;
	}
	/*
	 * Counted rather than random, which is what an oracle needs: two
	 * draws differ, every run draws the same sequence, and the node
	 * index separates two nodes of one ether so their seeds do not
	 * collide by construction.
	 */
	for (uint8_t i = 0; i < len; i++) {
		node->random_counter = node->random_counter * RSTX_SIM_RANDOM_MUL +
				       RSTX_SIM_RANDOM_INC;
		out[i] = (uint8_t)(node->random_counter >> 24); /* bare: shift 24 */
	}
	return 0;
}

/**
 * @brief The cipher backend's seal op.
 *
 * Run the cipher into this port's own storage, which is what the
 * contract asks of every backend: the caller's octets are read and never
 * written, and the frame the ether reads is `tx_frame`. Each run takes
 * up where the last stopped (`progress`): the counter stage first, over
 * the body octets committed since, so the storage holds the body's
 * ciphertext and never its plaintext, then every block of the integrity
 * code's input whose octets are committed, and the tag once the whole
 * frame content is. A run takes `seal_ticks`, and one that ends after
 * the PTA leaves what it produced short of final when the ether composes
 * the frame; a cost moves the clock as it runs, as far as the next event
 * due on the ether allows (rstx_sim_node_set_seal_ticks).
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param nonce The nonce.
 * @param aad The authenticated-only octets, which end where the body begins.
 * @param aad_len Octets at @p aad.
 * @param body The caller's plaintext body.
 * @param body_len Octets of the body.
 * @param body_off Where the body sits in the frame.
 * @param mic_len The integrity code's width in octets.
 * @param committed The commit position.
 * @param progress Where the last run stopped, updated to where this one stops.
 * @return 0 on success; nonzero where the engine could not run: -1 for a
 *         failure of the cipher, RSTX_RAL_PORT_CIPHER_FAILED for an
 *         injected engine failure and at the storage's own bound, which no
 *         frame the intake admits reaches.
 */
static int sim_crypto_seal(const struct rstx_ral_port *port,
			   const uint8_t *nonce, const uint8_t *aad,
			   uint16_t aad_len, const uint8_t *body,
			   uint16_t body_len, uint16_t body_off,
			   uint8_t mic_len, uint16_t committed,
			   struct rstx_ral_seal_progress *progress)
{
	struct rstx_sim_node *node = port->ctx;
	struct rstx_sim_ether *ether = node->ether;
	uint8_t *out = node->tx_frame + body_off;
	const uint32_t whole = (uint32_t)aad_len + body_len;
	const uint16_t staged = node->tx_frame_len;
	uint64_t began = ether->now;
	uint32_t present;
	uint16_t body_to;

	RSTX_SIM_ASSERT(aad_len <= body_off);
	if (node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_CIPHER) {
		return RSTX_RAL_PORT_CIPHER_FAILED;
	}
	if ((uint32_t)body_off + body_len + mic_len > sizeof(node->tx_frame)) {
		/* A frame this port cannot compose: the storage holds the
		 * widest RSDU a test may configure with the widest MIC
		 * behind it, and the seal is handed the record of the packet
		 * the intake measured, so no frame reaches past that. The
		 * storage's own bound all the same, reported as an engine
		 * that could not run rather than written past the storage. */
		return RSTX_RAL_PORT_CIPHER_FAILED;
	}
	/* What of the authenticated input - the `aad` octets, which end
	 * where the body begins, then the body - the commit position
	 * covers. */
	present = (committed > body_off - aad_len) ?
		  (uint32_t)committed - (body_off - aad_len) : 0u;
	if (present > whole) {
		present = whole;
	}
	body_to = (present > aad_len) ? (uint16_t)(present - aad_len) : 0u;
	if (body_to > progress->enciphered) {
		if (rstx_sw_ccm_encipher(&node->ccm, nonce, body, out,
					 progress->enciphered, body_to,
					 progress->keystream.block,
					 &progress->keystream.counter) != 0) {
			return -1;
		}
		progress->enciphered = body_to;
		node->tx_frame_len = (uint16_t)(body_off + body_to);
	}
	if (!progress->mac_started) {
		if (rstx_sw_ccm_mac_start(&node->ccm, nonce, aad_len, body_len,
					  mic_len, progress->mac) != 0) {
			return -1;
		}
		progress->mac_started = true;
	}
	if (rstx_sw_ccm_mac_feed(&node->ccm, progress->mac, &progress->mac_fed,
				 aad_len ? aad : NULL, aad_len,
				 body_len ? body : NULL, body_len,
				 present) != 0) {
		return -1;
	}
	if (present == whole && !progress->tagged) {
		if (rstx_sw_ccm_mac_finish(&node->ccm, nonce, progress->mac,
					   mic_len, out + body_len) != 0) {
			return -1;
		}
		progress->tagged = true;
		node->tx_frame_len = (uint16_t)(body_off + body_len + mic_len);
	}
	if (node->seal_ticks > 0u) {
		uint64_t want = began + node->seal_ticks;
		struct sim_event *next = sim_event_next_due(ether, want);

		/* Stopped at the next event due anywhere on the ether, as a
		 * refused arm's cost is: the clock runs forward only, and
		 * jumping past an event would run it backwards for whoever
		 * owns that event. */
		if (next != NULL && next->at < want) {
			want = (next->at > began) ? next->at : began;
		}
		ether->now = want;
		node->seal_spent += want - began;
		if (began + node->seal_ticks > node->op_tx_at &&
		    node->tx_frame_len > staged &&
		    (!node->tx_frame_unready ||
		     staged < node->tx_frame_unready_from)) {
			node->tx_frame_unready = true;
			node->tx_frame_unready_from = staged;
		}
	}
	return 0;
}

/**
 * @brief The cipher backend's seal_clear op.
 *
 * The frame's clear octets the commits made available, the half of the
 * frame the cipher does not produce, put in place and final as they
 * come. The RAL hands them over in order from the region's first, so
 * what is final grows from the frame's start.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param clear The frame's clear region.
 * @param from The first octet copied.
 * @param to One past the last octet copied.
 */
static void sim_crypto_seal_clear(const struct rstx_ral_port *port,
				  const uint8_t *clear, uint16_t from,
				  uint16_t to)
{
	struct rstx_sim_node *node = port->ctx;

	RSTX_SIM_ASSERT(from <= to && to <= sizeof(node->tx_frame));
	memcpy(node->tx_frame + from, clear + from, to - from);
	if (from <= node->tx_frame_len && to > node->tx_frame_len) {
		node->tx_frame_len = to;
	}
}

/**
 * @brief The cipher backend's unseal op.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param nonce The nonce.
 * @param aad The authenticated-only octets.
 * @param aad_len Octets at @p aad.
 * @param body The body, decrypted in place.
 * @param body_len Octets of the body.
 * @param body_plain Leading octets of the body already plaintext.
 * @param mic The received integrity code.
 * @param mic_len The integrity code's width in octets.
 * @return 0 when the tag verified, -1 when it did not, -2 for an injected
 *         engine failure.
 */
static int sim_crypto_unseal(const struct rstx_ral_port *port,
			     const uint8_t *nonce, const uint8_t *aad,
			     uint16_t aad_len, uint8_t *body,
			     uint16_t body_len, uint16_t body_plain,
			     const uint8_t *mic, uint8_t mic_len)
{
	struct rstx_sim_node *node = port->ctx;

	if (node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_CIPHER) {
		return RSTX_RAL_PORT_CIPHER_FAILED;
	}
	/* Refuses once and clears itself, so the next call is answered - a
	 * shape the standing bit above cannot produce, since it stands
	 * until a test clears it. The body is left untouched, as this
	 * backend's refusal always is. */
	if (node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_UNSEAL_ONCE) {
		node->crypto_faults &= ~RSTX_SIM_CRYPTO_FAIL_UNSEAL_ONCE;
		return RSTX_RAL_PORT_CIPHER_FAILED;
	}
	return rstx_sw_ccm_open_from(&node->ccm, nonce, aad, aad_len, body,
				     body_len, body_plain, mic_len, mic);
}

/**
 * @brief The cipher backend's decipher op.
 *
 * The counter stage over the run of a body a data event reports, in
 * place. This oracle's ether delivers the whole frame before it raises
 * a trigger, so it could decipher past the reported octet as readily
 * as up to it; the RAL asks for none past it.
 *
 * @param port The RAL port descriptor, whose context is the node.
 * @param nonce The nonce.
 * @param body The body, deciphered in place.
 * @param from The first octet deciphered.
 * @param to One past the last octet deciphered.
 * @param carry The keystream block carried between calls.
 * @return 0 on success, nonzero for a failure of the engine, -2 for an injected
 *         one.
 */
static int sim_crypto_decipher(const struct rstx_ral_port *port,
			       const uint8_t *nonce, uint8_t *body,
			       uint16_t from, uint16_t to,
			       struct rstx_ral_keystream *carry)
{
	struct rstx_sim_node *node = port->ctx;

	if (node->crypto_faults & RSTX_SIM_CRYPTO_FAIL_CIPHER) {
		return RSTX_RAL_PORT_CIPHER_FAILED;
	}
	return rstx_sw_ccm_decipher(&node->ccm, nonce, body, from, to,
				    carry->block, &carry->counter);
}

/** @brief The cipher backend every node binds by default. */
static const struct rstx_ral_crypto_backend sim_crypto_default = {
	.set_key = sim_crypto_set_key,
	.clear_key = sim_crypto_clear_key,
	.random = sim_crypto_random,
	.seal = sim_crypto_seal,
	.seal_clear = sim_crypto_seal_clear,
	.unseal = sim_crypto_unseal,
	.decipher = sim_crypto_decipher,
};

#endif /* CONFIG_READYSTX_SECURITY */

/** @brief The RAL port operations every node's descriptor carries. */
static const struct rstx_ral_port_ops sim_port_ops = {
	.init = sim_port_init,
	.time_now = sim_port_time_now,
	.tx_arm = sim_port_tx_arm,
	.rx_arm = sim_port_rx_arm,
	.op_abort = sim_port_op_abort,
	.sleep = sim_port_sleep,
	.wakeup = sim_port_wakeup,
	.conf_apply = sim_port_conf_apply,
	.conf_read = sim_port_conf_read,
};

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

void rstx_sim_config_default(struct rstx_sim_config *cfg)
{
	cfg->tick_freq_hz = RSTX_SIM_DEFAULT_TICK_FREQ_HZ;
	/* The width the nRF52 port declares too: a counter no schedule
	 * wraps, so the default oracle is the shipped one and a
	 * wraparound test narrows it on purpose. */
	cfg->tick_counter_width = RSTX_SIM_DEFAULT_TICK_COUNTER_WIDTH;
	cfg->min_schedule_lead = RSTX_SIM_DEFAULT_MIN_SCHEDULE_LEAD;
	/* 50 ppm for one device, half the 100 ppm pair the Bluetooth LE
	 * standard allows, so a host run exercises the receive window's
	 * drift term at a deployment's width rather than at zero. The
	 * simulator's own edges are exact, so this is a number the oracle
	 * is TOLD rather than one it has. */
	cfg->system_time_accuracy_ppb = RSTX_SIM_DEFAULT_SYSTEM_TIME_ACCURACY_PPB;
	/* Nothing precedes a simulated PTA on air, so the honest value
	 * is zero and a test that wants a PHY with a sync header says
	 * so. */
	cfg->pta_air_lead = 0;
	cfg->rx_rmarker_offset = 0;
	cfg->tx_rmarker_offset = 0;
	cfg->rsdu_offset = 0;
	cfg->buffer_space_margin = 0;
	cfg->rsdu_max_length = RSTX_SIM_DEFAULT_RSDU_MAX_LENGTH;
	cfg->psdu_fcs_octets = 0;
	cfg->ticks_per_octet = RSTX_SIM_DEFAULT_TICKS_PER_OCTET;
	cfg->crc_octets = sim_phy.crc_len;
	cfg->detect_interval = RSTX_SIM_DEFAULT_DETECT_INTERVAL;
	/* Zero in both directions is this model's truth rather than an
	 * omission: the ether places and timestamps exact PTAs, so the
	 * declared bounds are genuinely zero. */
	cfg->tx_placement_accuracy = 0;
	cfg->rx_measurement_tolerance = 0;
	cfg->radio_ticks_per_system_tick = RSTX_SIM_DEFAULT_RADIO_TICKS_PER_SYSTEM_TICK;
	cfg->wake_latency = 0;
	cfg->sleep_clock = RSTX_SIM_SLEEP_CLOCK_RUNS;
}

void rstx_sim_ether_init(struct rstx_sim_ether *ether,
			 const struct rstx_sim_config *cfg)
{
	memset(ether, 0, sizeof(*ether));
	if (cfg != NULL) {
		ether->cfg = *cfg;
	} else {
		rstx_sim_config_default(&ether->cfg);
	}

	/* The ceiling is the RAL's bind-time contract, so no width the
	 * oracle accepts is one rstx_ral_init would refuse for its own
	 * sake; the floor is the oracle's own, where its wraparound
	 * tests live. Whether a narrow width holds the longest airtime
	 * is left to the RAL's refusal, which a test then sees. */
	RSTX_SIM_ASSERT(ether->cfg.tick_counter_width >= RSTX_SIM_COUNTER_WIDTH_MIN &&
			ether->cfg.tick_counter_width <= RSTX_SIM_COUNTER_WIDTH_MAX);
	RSTX_SIM_ASSERT(ether->cfg.ticks_per_octet > 0);
	/* The extent a frame's duration charges for the check field is
	 * the width of the field this model carries, so no
	 * configuration can make the two disagree. It joins the
	 * bind-time contracts above rather than the settings: one
	 * legal value, asserted rather than overwritten. */
	RSTX_SIM_ASSERT(ether->cfg.crc_octets == sim_phy.crc_len);
	/* Where the length field counts the check field, it counts the
	 * whole of it, and no split between counted and uncounted octets of
	 * one field is a frame of any PHY. */
	RSTX_SIM_ASSERT(ether->cfg.psdu_fcs_octets == 0u ||
			ether->cfg.psdu_fcs_octets == ether->cfg.crc_octets);
	/* And the third of that bind's descriptor contracts: the margin
	 * is what a caller adds to an RSDU, so it covers the offset the
	 * RSDU starts at. A test that wants to see that refusal builds
	 * its own descriptor rather than one of these nodes. */
	RSTX_SIM_ASSERT(ether->cfg.rsdu_offset <=
			ether->cfg.buffer_space_margin);
	/* And the RAL's trigger map: an RSDU with more positions than it
	 * records is refused at the bind. */
	RSTX_SIM_ASSERT(ether->cfg.rsdu_max_length <=
			RSTX_RAL_RSDU_POSITIONS);

	/* Purge events left over from a previous run of this ether. */
	for (unsigned int i = 0; i < RSTX_SIM_MAX_EVENTS; i++) {
		if (sim_events[i].used && sim_events[i].node->ether == ether) {
			sim_events[i].used = false;
		}
	}
}

const struct rstx_ral_port *rstx_sim_node_init(struct rstx_sim_node *node,
					       struct rstx_sim_ether *ether)
{
	const struct rstx_sim_config *cfg = &ether->cfg;

	sim_events_remove_node(node);
	memset(node, 0, sizeof(*node));
	node->ether = ether;

	node->port.ops = &sim_port_ops;
	node->port.tick_counter_width = cfg->tick_counter_width;
	node->port.tick_freq_hz = cfg->tick_freq_hz;
	node->port.buffer_space_margin = cfg->buffer_space_margin;
	node->port.rsdu_offset = cfg->rsdu_offset;
	node->port.rsdu_max_length = cfg->rsdu_max_length;
	node->port.psdu_fcs_octets = cfg->psdu_fcs_octets;
	node->port.phy_standard = sim_phy.standard;
	node->port.phy_max_packet_size = sim_phy.max_packet_size;
	node->port.min_schedule_lead = cfg->min_schedule_lead;
	node->port.pta_air_lead = cfg->pta_air_lead;
	node->port.rx_detect_ticks = cfg->detect_interval;
	node->port.tx_placement_accuracy = cfg->tx_placement_accuracy;
	node->port.rx_measurement_tolerance = cfg->rx_measurement_tolerance;
	/* The wake cost the test asked for: a declaration rather than a
	 * measurement, which is what the oracle can honestly offer. */
	node->port.wakeup_ticks = cfg->wake_latency;
	node->port.ctx = node;
#ifdef CONFIG_READYSTX_SECURITY
	/* Bound at build time and never at runtime, which is what makes
	 * the security mode a property of the image. The copy is per
	 * node so a suite can vary what this node's modelled
	 * construction declares. */
	node->crypto = sim_crypto_default;
	node->port.crypto = &node->crypto;
#endif
	/* The rate every octet after the PTA airs at, and the checksum
	 * this model appends outside a PSDU that counts none, which is
	 * what sim_air_octets adds. */
	node->port.octet_air_ticks = cfg->ticks_per_octet;
	node->port.air_trailer_octets =
		(uint8_t)(cfg->psdu_fcs_octets != 0u ? 0u : cfg->crc_octets);

	/* +8 dBm, the nRF52840's highest level, and a start at 0 dBm, as
	 * the nRF52 port starts on both parts. */
	node->conf[RSTX_RAL_ATTR_PHY_TX_POWER] = 0;
	node->conf[RSTX_RAL_ATTR_PHY_MAX_TX_POWER] = RSTX_SIM_MAX_TX_POWER_DBM;
	/* phyBroadcastTxPower until written: phyMaxTxPower, as the nRF52
	 * port starts, so a node writing phyTxPower alone transmits at it. */
	node->conf[RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER] =
		RSTX_SIM_MAX_TX_POWER_DBM;
	/* The calibration the binding gives the node, carried from the
	 * RAL instance's initialisation. */
	node->conf[RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET] = cfg->rx_rmarker_offset;
	node->conf[RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET] = cfg->tx_rmarker_offset;
	for (uint8_t i = 0; i < ether->node_count; i++) {
		if (ether->nodes[i] == node) {
			node->random_counter = RSTX_SIM_RANDOM_SEED + i;
			return &node->port; /* re-init, already attached */
		}
	}
	RSTX_SIM_ASSERT(ether->node_count < RSTX_SIM_MAX_NODES);
	/* Seeding the simulated random source by ether index separates
	 * two nodes' draws by construction, so the IV seeds of one run
	 * cannot collide, and keeps every run identical. */
	node->random_counter = RSTX_SIM_RANDOM_SEED + ether->node_count;
	ether->nodes[ether->node_count++] = node;
	return &node->port;
}

/* ------------------------------------------------------------------ */
/* Core system-time port                                               */
/* ------------------------------------------------------------------ */

void rstx_sim_core_port_attach(const struct rstx_core_port *port,
			       const struct rstx_sim_node *node)
{
	struct rstx_sim_ether *ether = port->ctx;
	unsigned int free_slot = RSTX_SIM_MAX_CORE_ALARMS;

	RSTX_SIM_ASSERT(node->ether == ether);
	for (unsigned int i = 0; i < RSTX_SIM_MAX_CORE_ALARMS; i++) {
		if (ether->core_nodes[i].port == port) {
			ether->core_nodes[i].node = node;
			return;
		}
		if (ether->core_nodes[i].port == NULL &&
		    free_slot == RSTX_SIM_MAX_CORE_ALARMS) {
			free_slot = i;
		}
	}
	RSTX_SIM_ASSERT(free_slot < RSTX_SIM_MAX_CORE_ALARMS);
	ether->core_nodes[free_slot].port = port;
	ether->core_nodes[free_slot].node = node;
}

bool rstx_sim_core_port_declaration_holds(const struct rstx_core_port *port)
{
	const struct rstx_sim_ether *ether = port->ctx;

	if (port->radio_ticks_per_system_tick == 0u) {
		return true;
	}
	for (unsigned int i = 0; i < RSTX_SIM_MAX_CORE_ALARMS; i++) {
		if (ether->core_nodes[i].port == port) {
			return ether->core_nodes[i].node->clock_skew_ppm == 0;
		}
	}
	for (uint8_t i = 0; i < ether->node_count; i++) {
		if (ether->nodes[i]->clock_skew_ppm != 0) {
			return false;
		}
	}
	return true;
}

/**
 * @brief The Core port's system time.
 *
 * @param port The Core port, whose context is the ether.
 * @return The ether's clock in system ticks.
 */
static rstx_system_instant_t sim_system_time_now(const struct rstx_core_port *port)
{
	const struct rstx_sim_ether *ether = port->ctx;

	/* A declared integer ratio states an epoch-aligned division of the
	 * system clock, which a skewed counter is not. */
	RSTX_SIM_ASSERT(rstx_sim_core_port_declaration_holds(port));
	return ether->now / ether->cfg.radio_ticks_per_system_tick;
}

/**
 * @brief Arm the Core port's wake alarm.
 *
 * The Core port's wake alarm: an entry of the ether's table, placed
 * at the radio tick the system instant begins at. An instant
 * already passed fires at the next advance.
 *
 * @param port The Core port, whose context is the ether.
 * @param at The system instant the alarm fires at.
 * @param fn The function the alarm calls.
 * @param arg The argument @p fn is called with.
 * @return 0.
 */
static int sim_core_alarm_set(const struct rstx_core_port *port,
			      rstx_system_instant_t at, void (*fn)(void *arg),
			      void *arg)
{
	struct rstx_sim_ether *ether = port->ctx;
	struct rstx_sim_core_alarm *slot = NULL;
	uint64_t ticks;

	for (unsigned int i = 0; i < RSTX_SIM_MAX_CORE_ALARMS; i++) {
		struct rstx_sim_core_alarm *a = &ether->core_alarms[i];

		if (a->port == port) {
			slot = a;
			break;
		}
		if (slot == NULL && a->port == NULL) {
			slot = a;
		}
	}
	RSTX_SIM_ASSERT(slot != NULL); /* RSTX_SIM_MAX_CORE_ALARMS exceeded */
	ticks = (at + ether->core_alarm_delay) *
		ether->cfg.radio_ticks_per_system_tick;
	slot->port = port;
	slot->armed = true;
	slot->at = ticks > ether->now ? ticks : ether->now;
	slot->fn = fn;
	slot->arg = arg;
	return 0;
}

/**
 * @brief Disarm the Core port's wake alarm.
 *
 * @param port The Core port, whose context is the ether.
 */
static void sim_core_alarm_cancel(const struct rstx_core_port *port)
{
	struct rstx_sim_ether *ether = port->ctx;

	for (unsigned int i = 0; i < RSTX_SIM_MAX_CORE_ALARMS; i++) {
		if (ether->core_alarms[i].port == port) {
			ether->core_alarms[i].armed = false;
			ether->core_alarms[i].port = NULL;
		}
	}
}

void rstx_sim_core_port_init(struct rstx_core_port *port,
			     struct rstx_sim_ether *ether)
{
	RSTX_SIM_ASSERT(ether->cfg.radio_ticks_per_system_tick > 0);

	/* Truncating division: the default 488 does not divide 16 MHz
	 * exactly (16000000 / 488 = 32786.88...), and the served
	 * frequency is the floor, inside the per-device bound
	 * declared below. The exact epoch-aligned ratio travels
	 * alongside so Core time conversions are exact (both virtual
	 * clocks start at 0). */
	port->system_time_freq_hz = ether->cfg.tick_freq_hz /
				    ether->cfg.radio_ticks_per_system_tick;
	/* The ratio is declared exact only while the radio counter stays
	 * epoch-aligned with the system clock, which a counter that stops
	 * in SLEEP is not after its first sleep: such an ether declares
	 * none, and Core converts through the two frequencies from a
	 * sampled pair, as it does on hardware. */
	port->radio_ticks_per_system_tick =
		(ether->cfg.sleep_clock == RSTX_SIM_SLEEP_CLOCK_STOPS) ? 0u :
		ether->cfg.radio_ticks_per_system_tick;
	port->system_time_now = sim_system_time_now;
	port->system_time_accuracy_ppb = ether->cfg.system_time_accuracy_ppb;
	port->alarm_set = sim_core_alarm_set;
	port->alarm_cancel = sim_core_alarm_cancel;
	/* The alarm is called at its instant; a delivery a test injects
	 * with rstx_sim_set_core_alarm_delay() is the test's to declare. */
	port->alarm_delivery_ticks = 0u;
	/* No simulated time passes in code, so a conclusion and the RAL's
	 * sample at the next command's intake are one instant. */
	port->issue_path_ticks = 0u;
	port->ctx = ether;
}

void rstx_sim_set_core_alarm_delay(struct rstx_sim_ether *ether,
				   uint32_t sys_ticks)
{
	ether->core_alarm_delay = sys_ticks;
}

/* ------------------------------------------------------------------ */
/* Fault injection                                                     */
/* ------------------------------------------------------------------ */

void rstx_sim_node_corrupt_next_rx(struct rstx_sim_node *node)
{
	node->corrupt_next_rx = true;
}

void rstx_sim_node_set_drop_rx(struct rstx_sim_node *node, bool drop)
{
	node->drop_rx = drop;
}

void rstx_sim_node_tamper_next_rx(struct rstx_sim_node *node,
				  uint16_t rsdu_index)
{
	rstx_sim_node_tamper_next_rx_masked(node, rsdu_index, 0x01u,
					    RSTX_SIM_TAMPER_NONE, 0x01u);
}

void rstx_sim_node_damage_next_rx(struct rstx_sim_node *node,
				  uint16_t rsdu_index, uint8_t mask)
{
	node->damage_next_rx = true;
	node->damage_index = rsdu_index;
	node->damage_mask = mask;
}

void rstx_sim_node_tamper_next_rx_masked(struct rstx_sim_node *node,
					 uint16_t rsdu_index_a, uint8_t mask_a,
					 uint16_t rsdu_index_b, uint8_t mask_b)
{
	node->tamper_next_rx = true;
	node->tamper_index = rsdu_index_a;
	node->tamper_mask = mask_a;
	node->tamper_index2 = rsdu_index_b;
	node->tamper_mask2 = mask_b;
}

void rstx_sim_node_set_crypto_faults(struct rstx_sim_node *node,
				     uint32_t faults)
{
	node->crypto_faults = faults;
}

bool rstx_sim_node_key_held(const struct rstx_sim_node *node)
{
	/* The key state is the one place this backend keeps a key: the
	 * portable block keeps no copy outside it. */
	for (size_t i = 0; i < sizeof(node->ccm.key.state); i++) {
		if (node->ccm.key.state[i] != 0U) {
			return true;
		}
	}
	return false;
}

uint16_t rstx_sim_node_staged_frame(const struct rstx_sim_node *node,
				    const uint8_t **out)
{
	if (node->tx_frame_len == 0u) {
		return 0;
	}
	*out = node->tx_frame;
	return node->tx_frame_len;
}

uint16_t rstx_sim_node_last_air(const struct rstx_sim_node *node,
				const uint8_t **out, uint32_t *seq)
{
	if (node->air_frame == NULL) {
		return 0;
	}
	*out = node->air_frame;
	if (seq != NULL) {
		*seq = node->air_seq;
	}
	return node->air_len;
}

bool rstx_sim_node_last_air_check(const struct rstx_sim_node *node,
				  uint16_t *out)
{
	if (node->air_frame == NULL) {
		return false;
	}
	*out = node->air_check;
	return true;
}

void rstx_sim_node_force_channel(struct rstx_sim_node *node,
				 rstx_ral_conf_value_t channel)
{
	node->conf[RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO] = channel;
}

void rstx_sim_node_set_channel_limit(struct rstx_sim_node *node,
				     rstx_ral_conf_value_t limit)
{
	node->channel_limit = limit;
}

void rstx_sim_node_set_fail_arms(struct rstx_sim_node *node, uint32_t count)
{
	node->fail_arms = count;
}

void rstx_sim_node_set_fail_wakes(struct rstx_sim_node *node, uint32_t count)
{
	node->fail_wakes = count;
}

uint64_t rstx_sim_node_counter_now(const struct rstx_sim_node *node)
{
	return sim_radio_now(node);
}

void rstx_sim_node_set_clock_skew(struct rstx_sim_node *node, int32_t ppm)
{
	RSTX_SIM_ASSERT(ppm > -RSTX_SIM_SKEW_PPM_BOUND && ppm < RSTX_SIM_SKEW_PPM_BOUND);
	node->clock_skew_ppm = ppm;
}

void rstx_sim_node_set_seal_ticks(struct rstx_sim_node *node, uint32_t ticks)
{
	node->seal_ticks = ticks;
}

void rstx_sim_node_set_fail_arm_advance(struct rstx_sim_node *node,
					uint32_t ticks)
{
	node->fail_arm_advance = ticks;
}

void rstx_sim_node_refuse_commands(struct rstx_sim_node *node,
				   enum rstx_sim_refusal command,
				   uint32_t count)
{
	RSTX_SIM_ASSERT((unsigned int)command <
			sizeof(node->refuse_left) / sizeof(node->refuse_left[0]));
	node->refuse_left[command] = count;
}

void rstx_sim_node_complete_next_abort(struct rstx_sim_node *node)
{
	node->complete_next_abort = true;
}

void rstx_sim_node_start_next_abort(struct rstx_sim_node *node)
{
	node->start_next_abort = true;
}

void rstx_sim_node_latch_next_abort(struct rstx_sim_node *node)
{
	node->latch_next_abort = true;
}

void rstx_sim_node_report_next_abort(struct rstx_sim_node *node,
				     enum rstx_sim_abort_report report)
{
	node->report_next_abort = (uint8_t)report;
}

bool rstx_sim_node_replay_latched(struct rstx_sim_node *node)
{
	enum rstx_sim_op op = (enum rstx_sim_op)node->latched_op;

	if (op == RSTX_SIM_OP_NONE) {
		return false;
	}
	node->latched_op = (uint8_t)RSTX_SIM_OP_NONE;
	sim_report_outcome(node, op, node->latched_in_frame,
			   node->latched_truncated, node->latched_t_rx,
			   node->latched_len);
	return true;
}

void rstx_sim_node_trigger_after_next_rx(struct rstx_sim_node *node,
					 uint16_t rsdu_index)
{
	node->late_trigger = true;
	node->late_trigger_index = rsdu_index;
}

void rstx_sim_node_defer_trigger_to_outcome(struct rstx_sim_node *node,
					    uint16_t rsdu_index)
{
	node->defer_trigger = true;
	node->defer_trigger_index = rsdu_index;
}
