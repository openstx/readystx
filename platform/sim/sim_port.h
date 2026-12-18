/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - simulated radio platform (test harness backbone).
 *
 * A deterministic, manually-clocked radio simulation:
 *   - a virtual radio tick clock advanced explicitly by the test
 *     (rstx_sim_advance/advance_to); nothing moves between calls, and
 *     inside one only where a test gives a refused arm, a wake or a
 *     seal a cost of its own,
 *   - an in-process "ether" connecting up to RSTX_SIM_MAX_NODES nodes:
 *     a TX whose PTA falls inside another node's armed RX window is
 *     delivered into that node's PacketBuffer, to what that buffer
 *     affords behind rsdu_offset and what the declaration accepts, and
 *     no further - a longer frame is stored to that bound and reported
 *     with its on-air length, which the RAL refuses
 *     ERROR_FRAME_REJECTED unless another condition concludes the
 *     reception first; the nRF52 radio stops a truncated reception
 *     sooner and its port judges the frame deadline against where the
 *     announced frame ends, so the two conclude alike, and the frame's
 *     airtime stays the transmitter's,
 *   - fault injection (frame corruption, silent drop),
 *   - introspection used by spec-conformance tests (when did the radio
 *     enter listening, when did ramp-up start).
 *
 * Each node exposes a struct rstx_ral_port for rstx_ral_init() and a
 * struct rstx_core_port whose system time is derived from the same
 * virtual clock, so RAL, Core and two-node protocol tests all run on
 * one deterministic timeline (host native_sim or target, no hardware).
 *
 * The whole simulator API is implementation-level, not an OpenSTX
 * primitive surface: it implements the RAL platform port contract of
 * readystx/ral_port.h (reporting completions as plain function calls
 * from rstx_sim_advance()) with the executor timing semantics of
 * ral-execution-service.md, the system time binding, and a frame check
 * sequence of its own, which no published standard defines and which
 * it carries as oracle machinery.
 *
 * Timing model (kept simple and documented rather than realistic):
 *   - PTA of a TX appears on air at tx_at less the calibration
 *     phyTxRmarkerOffset carries, which is zero unless a client wrote
 *     one,
 *   - the frame occupies the air until
 *     pta + (rsdu_length + mic + crc_octets) * ticks_per_octet, where
 *     mic is the integrity value a protected partition airs after the
 *     RSDU (zero otherwise) and crc_octets is the width of the check
 *     field this binding specifies rather than a duration term on its
 *     own,
 *   - RX completes (rx_done) at end-of-frame unless another condition
 *     concludes it first; a successful reception reports the PTA less
 *     phyRxRmarkerOffset; rx trigger indexes fire at
 *     pta + (index + 1) * ticks_per_octet,
 *   - a frame locks at its PTA, and the window is judged there on the
 *     PTA less phyRxRmarkerOffset, scan or not: one ahead of rx_min_at
 *     is not delivered and the listener keeps listening, and one past
 *     rx_max_at ends the reception ERROR_PTA_TIMEOUT at that instant,
 *   - two transmissions that overlap in time do not interfere: each is
 *     delivered to every listener whose window contains its own PTA,
 *     independently of the other, and a listener already holding a
 *     locked reception keeps it,
 *   - a transmission cancelled after its PTA, and not reported
 *     complete by the abort, leaves its frame unfinished: a listener that locked it holds as sent only the
 *     octets that left the air before the cancel, the complement of
 *     each one after, announces its listed positions as their octet
 *     times pass, and ends ERROR_FRAME_CORRUPTED at the end the
 *     frame's length announces,
 *   - every listed position a locked frame delivers is announced,
 *     whatever the number listed: one trigger per reception is
 *     pending, the next due, so RSTX_SIM_MAX_EVENTS bounds nothing a
 *     reception lists,
 *   - every instant a node's operation names - a transmission's
 *     target, a window's two ends, the detection and frame deadlines
 *     formed from them - is a reading of that node's own counter, and
 *     lies on the ether at the first tick at which the counter has
 *     reached it, never before; a received PTA is judged against the
 *     window by the counter's reading at its arrival less
 *     phyRxRmarkerOffset, the value the reception reports, so on a
 *     node whose counter runs fast or slow the judgement, the deadlines
 *     and the report are on one clock; each deadline is closed on the
 *     counter, and a reception ends at one at the last tick at which
 *     the counter reads it, after what arrives or completes there,
 *   - an arm whose target the scheduling lead no longer covers on the
 *     ether's clock - on a node whose counter gains a tick or more over
 *     the lead, one the RAL admitted at exactly its lead - is refused,
 *     the receive arm as the transmit arm, so the operation is rejected
 *     at intake and never started late,
 *   - the ether's clock moves only where a test advances it, so no time
 *     passes inside a call: two samples one call takes of a clock read
 *     one instant,
 *   - there is no placement error: a frame's PTA is asserted equal to
 *     the instant its operation was armed for, which on a node whose
 *     counter runs at another rate is the tick in which that counter
 *     reaches it, the finest instant the ether has. So nothing here tells a
 *     transmission a stack drops for being late from one it places
 *     correctly, which is the limit behind the rule that a late TX is
 *     dropped rather than clamped - what a late one corrupts is a
 *     concurrent flood, and this ether models none.
 *
 * One more limit of the same kind, outside the timing model: nothing is
 * ever put back on air. rstx_sim_node_replay_latched() delivers a held
 * OPERATION OUTCOME through the port-to-RAL callbacks, so no recorded
 * frame - authenticated, and complete with the octets its sender chose
 * - can be re-aired at an instant or under a timeframe counter a test picks.
 *
 * No published standard defines this radio, so the model carries a
 * frame check sequence of its own, and computes and verifies it as the
 * RAL verifies any PHY's. rstx_sim_phy() carries its parameters: the
 * transmitter computes the field over what it airs and each listener
 * over what arrived, at the instant the octets arrive. Declaring a
 * standard-defined PHY on a copy of this port's descriptor, which a
 * suite does to show what the Configuration Service answers for the PHY
 * declared, adds that standard's framing to nothing - the arm stops
 * the run rather than carry a PPDU for such a port.
 *
 * These limits bound what this platform PRODUCES rather than what a
 * suite can reach through it: a test supplies its own port and its own
 * crypto backend, so a fault this model does not produce may still be
 * reachable at the interface. Every suite is measured against this
 * model, so an edit here moves the reference rather than the code
 * under test.
 *
 * The non-interference limit hides a CONSEQUENCE rather than a cause:
 * what each of two overlapping transmissions carries and when it
 * starts is observable here frame by frame, so a fault that puts the
 * wrong octets or the wrong instant on air is caught in the ordinary
 * way, and only what the collision would do to a listener is out of
 * reach.
 */

#ifndef READYSTX_SIM_PORT_H_
#define READYSTX_SIM_PORT_H_

#include <crypto/rstx_sw_ccm.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Maximum nodes attachable to one simulated ether. */
#define RSTX_SIM_MAX_NODES 4
/** @brief Capacity of the simulator's internal timed-event queue. */
#define RSTX_SIM_MAX_EVENTS 32
/** @brief Widest RSDU this port stages a sealed frame for, which is the
 *         widest `rsdu_max_length` a test may configure. A
 *         protected RSDU and its MIC together stay inside that maximum,
 *         and the seal and the arm read the record of the packet the
 *         intake measured, so no frame reaches past it; the staging
 *         holds the widest MIC behind the widest RSDU all the same, its
 *         own bound refusing rather than writing past it. */
#define RSTX_SIM_MAX_PSDU 255

/** @brief The widest radio counter the simulator runs: the 64 bits a
 *         radio instant is carried in, the RAL's bind-time ceiling. */
#define RSTX_SIM_COUNTER_WIDTH_MAX 64
/** @brief The narrowest radio counter the simulator runs, the floor its
 *         wraparound tests live at. The RAL binds a node on a narrow
 *         counter only at a rate and longest RSDU whose airtime the
 *         counter holds. */
#define RSTX_SIM_COUNTER_WIDTH_MIN 8
/** @brief Parts per million of one: what a skew in ppm is a fraction of. */
#define RSTX_SIM_PPM_ONE 1000000u
/** @brief The magnitude a node's clock skew stays below, in ppm: a
 *         whole million would stop the node's clock or double it. */
#define RSTX_SIM_SKEW_PPM_BOUND 1000000
/** @brief The multiplier of the counted random source's linear
 *         congruential step, the generator Numerical Recipes gives. */
#define RSTX_SIM_RANDOM_MUL 1664525u
/** @brief The increment of the counted random source's linear
 *         congruential step. */
#define RSTX_SIM_RANDOM_INC 1013904223u
/** @brief What a node's counted random source starts from before its
 *         ether index is added. */
#define RSTX_SIM_RANDOM_SEED 0x5eed0000u
/** @brief The highest transmit power a node serves as phyMaxTxPower, in
 *         dBm. */
#define RSTX_SIM_MAX_TX_POWER_DBM 8

/** @brief The radio counter's rate rstx_sim_config_default() gives a node. */
#define RSTX_SIM_DEFAULT_TICK_FREQ_HZ 16000000
/** @brief The radio counter's width rstx_sim_config_default() gives a
 *         node. */
#define RSTX_SIM_DEFAULT_TICK_COUNTER_WIDTH 32
/** @brief The scheduling lead rstx_sim_config_default() declares, in
 *         radio ticks. */
#define RSTX_SIM_DEFAULT_MIN_SCHEDULE_LEAD 640
/** @brief The system time accuracy rstx_sim_config_default() declares
 *         for one device, in parts per billion. */
#define RSTX_SIM_DEFAULT_SYSTEM_TIME_ACCURACY_PPB 50000u
/** @brief The longest RSDU the PHY of rstx_sim_config_default() carries,
 *         in octets: its rsduMaxLength. */
#define RSTX_SIM_DEFAULT_RSDU_MAX_LENGTH 255
/** @brief `phyMaxPacketSize` of the simulated PHY: the 127 IEEE
 *         802.15.4-2024 Table 12-2 (printed page 601) gives every PHY it
 *         does not list, no standard defining this one. */
#define RSTX_SIM_PHY_MAX_PACKET_SIZE 127u
/** @brief The radio ticks one octet takes on air under
 *         rstx_sim_config_default(). */
#define RSTX_SIM_DEFAULT_TICKS_PER_OCTET 128
/** @brief The detection interval rstx_sim_config_default() declares, in
 *         radio ticks. */
#define RSTX_SIM_DEFAULT_DETECT_INTERVAL 1600
/** @brief The radio ticks per system tick rstx_sim_config_default()
 *         declares. */
#define RSTX_SIM_DEFAULT_RADIO_TICKS_PER_SYSTEM_TICK 488

/**
 * @brief What a node's radio tick counter does across the `SLEEP` state.
 *
 * Implementation-level, not an OpenSTX primitive. The specification
 * guarantees the counter readable and monotonic only while the RAL is
 * NOT in `SLEEP` (ral-overview.md, "Radio Time"), so both values below
 * are conforming platforms and the oracle has to be able to be either:
 * a fault it cannot represent is a fault no suite can catch. The first
 * value is a counter that keeps counting across `SLEEP` and the second
 * one that stops; the upper layer may rely on neither, since a pairing
 * of TREF with radio time holds only until the RAL next enters `SLEEP`
 * (core-overview.md, Radio time). The setting belongs to the ether,
 * one for every node on it, and is fixed when the ether is initialized;
 * the comment on each value below says what it does to a pair of
 * instants captured either side of a sleep.
 */
enum rstx_sim_sleep_clock {
	/** The counter is unaffected by `SLEEP`, the arm whose counter
	 *  keeps counting: the platform the tree's other suites are
	 *  written against, and what a port that CARRIES its frequency
	 *  reference across the sleep has - which the nRF52 port does, to
	 *  within its two crystals' frequency mismatch over the interval
	 *  and one low-frequency tick, by releasing the crystal and
	 *  bridging the counter over the interval on the always-on one,
	 *  so this enumerator rather than the third is the one that
	 *  models it. That third behavior - the counter running on at a
	 *  degraded rate, which is what releasing the reference and
	 *  changing nothing else produces - is conforming, is the
	 *  dangerous one, and is not modelled here: it fails the same way
	 *  this enumerator's opposite does, by a grid offset nothing
	 *  reports, and no platform in this tree has it. */
	RSTX_SIM_SLEEP_CLOCK_RUNS = 0,
	/** The counter stops for the duration of the sleep, wake latency
	 *  included, so afterwards this node's radio time lags the
	 *  medium by exactly the slept interval: the arm whose counter
	 *  stops. A device that keeps its pre-sleep grid then schedules
	 *  everything that much late while every command it issues still
	 *  succeeds, which is the failure this tree refuses on hardware. */
	RSTX_SIM_SLEEP_CLOCK_STOPS,
};

/**
 * @brief The parameters of the simulated PHY, as this binding defines
 *        them.
 *
 * Implementation-level, not an OpenSTX primitive. A descriptor of the
 * shape platform/nrf52/nrf52_phy.h carries, and it is here rather than
 * in rstx_sim_config for the reason that shape exists: these are what
 * the PHY IS, not what a run is configured to do.
 *
 * No published standard defines this radio, so the model carries a
 * frame check sequence of its own. The field is CRC-16/CMS over the
 * PSDU octets in transmission order, carried in the two octets after
 * them most significant first, inside the frame's modelled airtime and
 * never in the PacketBuffer. It shares its parameters with neither
 * shipped binding, so nothing here can be read as an implementation of
 * either standard's checksum.
 */
struct rstx_sim_phy {
	/** The standard that defines this PHY, served as the port's
	 *  `phy_standard` (ral_port.h). None does: this radio has no
	 *  framing, no channel plan and no standard behind it, which is
	 *  what makes the field below this binding's own to specify. */
	enum rstx_ral_phy_standard standard;
	/** `phyMaxPacketSize`, served as the port's `phy_max_packet_size`:
	 *  no standard defines this radio, so the attribute is the one
	 *  ral-config-service.md imports, which IEEE 802.15.4-2024 Table
	 *  12-2 gives as 127 for every PHY it does not list, whatever this
	 *  radio's own PSDU bound. */
	uint16_t max_packet_size;
	/** Octets of check field after the PSDU. Asserted equal to
	 *  rstx_sim_config::crc_octets at rstx_sim_ether_init(), so the
	 *  extent in the modelled duration and the field cannot
	 *  disagree. */
	uint8_t crc_len;
	/** TRUNCATED generator polynomial, the implicit x^16 term
	 *  omitted - the convention the algorithm's own catalogue entry
	 *  states, and not the nRF52 descriptor's, whose crc_poly is a
	 *  CRCPOLY register value carrying that term. */
	uint16_t crc_poly;
	/** Initial remainder. */
	uint16_t crc_init;
};

/**
 * @brief The simulated PHY's descriptor.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @return The one descriptor every ether of this port binds.
 */
const struct rstx_sim_phy *rstx_sim_phy(void);

/**
 * @brief Simulated radio parameters, shared by all nodes of an ether.
 *
 * Implementation-level, not an OpenSTX primitive. Defaults mirror the
 * nRF52 port's tick parameters: the value each field's comment names
 * as its default is the one rstx_sim_config_default() writes. Nothing
 * overlays a default onto a field left at zero, so a caller supplying
 * a configuration starts from that call and overrides the fields it
 * wants - a value rstx_ral_init() would refuse is ASSERTED against at
 * rstx_sim_ether_init() where assertions are enabled. The two are not
 * the same answer: the RAL returns a status a caller can test, while
 * this aborts where the assertion is compiled in and does nothing
 * where it is not. Which standard defines this PHY is not among these
 * settings at all; it belongs to rstx_sim_phy().
 */
struct rstx_sim_config {
	uint32_t tick_freq_hz;	/**< radioTimeFrequency; default 16000000, the nRF52 port's.
	 */
	uint8_t tick_counter_width;	/**< radioTimeCounterWidth, 8 to 64; default 32, the width the nRF52 port declares; lower to reach wraparound sooner, 64 for a counter with no other period.
	 */
	uint32_t min_schedule_lead;	/**< Scheduling lead in ticks; default 640 (40 us ramp-up). Served as `radioSchedulingLead`.
	 */
	/** Octets of PPDU on air ahead of the PTA, in ticks. Default 0,
	 *  which is what this model really does: a simulated PTA appears
	 *  on air exactly at `tx_at` with no sync header before it. A
	 *  test raises it to give the oracle a PHY that has one, which is
	 *  how what Core computes from the head - the `coreTxOffset` it
	 *  starts with - is exercised without a radio. */
	uint32_t pta_air_lead;
	/** The node's rmarker calibration, in radio ticks: the values
	 *  `phyRxRmarkerOffset` and `phyTxRmarkerOffset` hold from the RAL
	 *  instance's initialisation, which is where a calibration enters
	 *  on a port that has one - the binding's, not a primitive's - and
	 *  what a Set writes over afterwards; Core reads the transmit one
	 *  with the rest when it is initialised and both again before it
	 *  schedules an action. Default 0. */
	uint32_t rx_rmarker_offset;
	uint32_t tx_rmarker_offset;	/**< See `rx_rmarker_offset`. */
	uint16_t rsdu_offset;	/**< RSDU offset inside buffer_data; default 0.
	 */
	uint16_t buffer_space_margin;	/**< bufferSpaceMargin served by the port; default 0.
	 */
	uint16_t rsdu_max_length;	/**< rsduMaxLength; default 255. */
	/** Octets of this binding's check field that the simulated PHY
	 *  header's length counts, the port's `psdu_fcs_octets`. Default 0:
	 *  the field follows the RSDU and any MIC on air and no length a
	 *  frame states counts it. A test sets it to crc_octets to give the
	 *  oracle a PHY whose length field counts its frame check sequence,
	 *  as the IEEE 802.15.4 PHR does: the length a reception reports then
	 *  counts the field, which the RAL refuses a frame too short to
	 *  hold. Either way the field is in no PacketBuffer: this port
	 *  computes it over the octets aired ahead of it on transmit and
	 *  checks it on receive, and a protected frame's MIC airs between
	 *  the third region and it. Asserted to be 0 or crc_octets at
	 *  rstx_sim_ether_init(). */
	uint8_t psdu_fcs_octets;
	uint32_t ticks_per_octet;	/**< Air time per octet; default 128 (BLE 1M at 16 MHz).
	 */
	/** Frame-check extent in modelled octets; default 2. The field
	 *  that occupies it is the one rstx_sim_phy() specifies, so this
	 *  is a setting with exactly one legal value: it is asserted
	 *  equal to that descriptor's crc_len at rstx_sim_ether_init(). */
	uint8_t crc_octets;
	/** PHY-characteristic part of the scan = false detection
	 *  interval: the deadline is rx_max_at + this value, which is
	 *  the spec's interval - this value increased by rx_max_at -
	 *  rx_min_at - measured from rx_min_at. Served as the port's
	 *  rx_detect_ticks. Default 1600 (100 us). */
	uint32_t detect_interval;
	/** Declared transmit placement bound, the port's
	 *  `radioTxPlacementAccuracy`. Default 0, declared with both rmarker
	 *  offsets 0, which is what this model really does: with no
	 *  `phyTxRmarkerOffset` stored the ether places a transmitted PTA
	 *  on air exactly at `tx_at`, and a stored one moves it earlier
	 *  by exactly its value, so zero is a true bound under the
	 *  offsets it is declared with rather than an absent one, and the
	 *  RAL serves it widened by a stored offset. On a node
	 *  whose counter runs at another rate the PTA is in the ether tick
	 *  in which that counter reaches `tx_at`, which is exact to the
	 *  counter's resolution. */
	uint32_t tx_placement_accuracy;
	/** Declared t_rx measurement bound, the port's
	 *  `radioRxMeasurementTolerance`. Default 0 on the same ground:
	 *  with no `phyRxRmarkerOffset` stored the reported t_rx IS the
	 *  on-air PTA in this model, as the receiving node's own counter
	 *  reads it at the PTA's tick. */
	uint32_t rx_measurement_tolerance;
	/** System time: one system tick per this many radio ticks
	 *  (exact-ratio binding). Default 488 (~32.768 kHz from 16
	 *  MHz). */
	uint32_t radio_ticks_per_system_tick;
	/** Bound on ONE simulated device's clock rate, in parts per
	 *  billion, offered to Core as the figure it doubles into the
	 *  pairwise clock-rate bound. Default 50000, half the 100 ppm
	 *  pair the Bluetooth LE standard allows, so the drift term runs
	 *  at a deployment's width on every host run; 0 leaves the term
	 *  off and every guarded window at its floor, which is what a
	 *  test comparing against the floor wants. */
	uint32_t system_time_accuracy_ppb;
	/** Radio ticks a wakeup costs, charged to the virtual clock from
	 *  inside the wakeup and clamped at the next event due anywhere
	 *  on the ether. Default 0, which is a platform whose radio is
	 *  operational the instant it is asked for. A nonzero value is
	 *  what makes "ready for commands" cost something, so a client
	 *  that schedules straight out of a wakeup meets the intake
	 *  bound from a clock that has moved. */
	uint32_t wake_latency;
	/** What every node's tick counter on this ether does while its radio
	 *  is in `SLEEP`, fixed for the ether's life. Default
	 *  RSTX_SIM_SLEEP_CLOCK_RUNS. */
	enum rstx_sim_sleep_clock sleep_clock;
};

/**
 * @brief Fill cfg with the documented defaults.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param cfg Configuration to initialize.
 */
void rstx_sim_config_default(struct rstx_sim_config *cfg);

struct rstx_sim_node;

/** @brief How many Core ports of one ether can hold a wake alarm at
 *         once: one per Core instance the tests run on it. A slot is
 *         held from the arm until the alarm fires or is cancelled. */
#define RSTX_SIM_MAX_CORE_ALARMS 8

/**
 * @brief A Core port's wake alarm, fired in the virtual timeline.
 *        @note internal (every field)
 */
struct rstx_sim_core_alarm {
	const struct rstx_core_port *port;	/**< Owning port while armed, or NULL. @note internal */
	bool armed;	/**< Pending. @note internal */
	uint64_t at;	/**< Virtual radio ticks it fires at. @note internal */
	void (*fn)(void *arg);	/**< Called once at `at`. @note internal */
	void *arg;	/**< Passed to `fn`. @note internal */
};

/**
 * @brief The shared medium connecting simulated nodes, plus the
 *        virtual clock.
 *
 * Implementation-level test harness state; treat fields as internal
 * except for read-only inspection in tests.
 */
struct rstx_sim_ether {
	struct rstx_sim_config cfg;	/**< Parameters shared by all nodes. */
	uint64_t now;	/**< Virtual radio ticks, unmasked. @note internal */
	struct rstx_sim_node *nodes[RSTX_SIM_MAX_NODES];	/**< Attached nodes. @note internal */
	uint8_t node_count;	/**< Number of attached nodes. @note internal */
	/** The Core ports' wake alarms: fired by rstx_sim_advance_to()
	 *  in virtual-time order, after any radio event due at the same
	 *  instant. @note internal */
	struct rstx_sim_core_alarm core_alarms[RSTX_SIM_MAX_CORE_ALARMS];
	/** Fault injection: system ticks every Core alarm is delivered
	 *  after the instant it is armed for
	 *  (rstx_sim_set_core_alarm_delay()). @note internal */
	uint32_t core_alarm_delay;
	/** The node each Core port drives, where a harness named it
	 *  (rstx_sim_core_port_attach()). @note internal */
	struct {
		const struct rstx_core_port *port;	/**< The Core port. @note internal */
		const struct rstx_sim_node *node;	/**< The node whose RAL its Core drives. @note internal */
	} core_nodes[RSTX_SIM_MAX_CORE_ALARMS];
};

/** @brief Kind of the radio operation a simulated node has armed. */
enum rstx_sim_op {
	RSTX_SIM_OP_NONE = 0,	/**< No operation armed. */
	RSTX_SIM_OP_TX,		/**< Transmission armed. */
	RSTX_SIM_OP_RX,		/**< Reception armed. */
};

/** @brief Second-index sentinel: tamper with one octet only. */
#define RSTX_SIM_TAMPER_NONE 0xffffu

/**
 * @brief One simulated radio node.
 *
 * Implements the RAL platform port contract (readystx/ral_port.h)
 * against the ether. Fields are internal simulator state except the
 * introspection and fault-injection groups used by conformance tests.
 */
struct rstx_sim_node {
	struct rstx_sim_ether *ether;	/**< Ether this node is attached to. @note internal */
	struct rstx_ral_port port;	/**< Port descriptor handed to rstx_ral_init(). @note internal */
	struct rstx_ral *ral;	/**< Bound RAL instance (set at port init). @note internal */

	enum rstx_sim_op op;	/**< Armed operation kind. @note internal */
	bool op_started;	/**< Ramp-up reported to the RAL. @note internal */
	struct rstx_ral_packet_buffer *op_packet;	/**< PacketBuffer of the armed operation. @note internal */
	/** The octets the armed reception can store behind its `rsdu`
	 *  reference, taken from `buffer_size` at the arm: a value the
	 *  client writes into the field afterwards does not change what
	 *  the reception stores. @note internal */
	uint16_t op_rx_capacity;
	struct rstx_ral_rx_params op_rx;	/**< Armed RX parameters: rx_min_at held as an unmasked reading of this node's counter, and rx_max_at as that reading increased by the window's span modulo 2^64, the end's distance from rx_min_at being the difference of the two. @note internal
	 */
	uint64_t op_tx_at;	/**< Instant this node's transmission puts its PTA on air: the armed target less phyTxRmarkerOffset. @note internal
	 */
	rstx_ral_conf_value_t op_channel;	/**< `phyCurrentChannelInfo` latched when this operation was armed; what the ether matches transmitter against receiver on, never the live attribute. @note internal
	 */
	/** Highest channel number this node's PHY has, or 0 for a plan
	 *  with no upper bound - which is the default and the abstract
	 *  radio's own answer. Set by rstx_sim_node_set_channel_limit.
	 *  @note internal */
	rstx_ral_conf_value_t channel_limit;
	uint64_t rx_pta;	/**< PTA of the frame being received. @note internal */
	/** Octets of the frame being received that reached RAM, which is
	 *  the frame's PSDU length bounded by what the receiving buffer
	 *  affords behind `rsdu_offset`.
	 *  @note internal */
	uint16_t rx_len;
	/** The frame's complete on-air PSDU length, `W`, which is what the
	 *  port reports whether or not it stored that many octets.
	 *  @note internal */
	uint16_t rx_air_len;
	bool rx_in_frame;	/**< A frame is currently on air into this node. @note internal */
	/** The frame being received is longer than the reception may
	 *  store, so its tail never reached RAM, no check field over it
	 *  can be taken, and the port reports it ERROR_FRAME_CORRUPTED
	 *  with its on-air length, which the RAL refuses for that
	 *  length. @note internal */
	bool rx_truncated;
	/** The transmitter of the frame being received, and that
	 *  transmitter's `air_seq` for it, so a cancel of that transmission
	 *  reaches the listeners holding its frame and no others.
	 *  @note internal */
	const struct rstx_sim_node *rx_source;
	/** `air_seq` of the frame being received. @note internal */
	uint32_t rx_source_seq;
	/** Ether instant past which no octet of the frame being received is
	 *  delivered: its end, or its frame deadline where that comes first.
	 *  A listed position whose octet completes after it is not
	 *  announced. @note internal */
	uint64_t rx_trigger_until;
	/** The frame deadline of the frame being received as an unmasked
	 *  reading of this node's counter, or UINT64_MAX where the frame
	 *  ends inside it: a listed position whose octet completes at a
	 *  reading past it is not announced, whatever ether tick it shares
	 *  with `rx_trigger_until`. @note internal */
	uint64_t rx_trigger_edge;
	/** The detection deadline of the armed reception as an unmasked
	 *  reading of this node's counter, or UINT64_MAX where the reception
	 *  has none: a frame arriving at a reading past it is not detected,
	 *  whatever ether tick it shares with the deadline. @note internal */
	uint64_t rx_detect_edge;
	/** Whether the trigger chain passes over `defer_trigger_index`,
	 *  which rstx_sim_node_defer_trigger_to_outcome() hands to the
	 *  outcome instead. @note internal */
	bool rx_trigger_skip;
	/** This node's operation has put its frame on air, so a cancel of
	 *  it leaves the frame unfinished. @note internal */
	bool tx_on_air;

	/** Introspection for conformance tests: when RX ramp-up began. */
	uint64_t last_listen_start;
	/** Introspection for conformance tests: when TX ramp-up began. */
	uint64_t last_tx_rampup_start;
	/** Introspection for conformance tests: the instant the most
	 *  recently armed TX puts its PTA on air - the target it was
	 *  armed with, less the phyTxRmarkerOffset correction this port
	 *  applies at the arm, which is zero unless a client wrote
	 *  one - in unmasked virtual ticks. Unlike op_tx_at it survives
	 *  operation completion, so concurrent-transmission tests can
	 *  compare the scheduled PTAs of several nodes after the fact
	 *  (flood relay).
	 *
	 *  This and the two instants above it are on the ETHER's
	 *  timeline, which is what makes comparing two nodes meaningful.
	 *  On a node that has slept with its counter stopped that is not
	 *  the instant the node's own RAL would report - `clock_lost`
	 *  below is the difference - so a test comparing one of these
	 *  against an instant a client scheduled must add it back. */
	uint64_t last_tx_pta;
	/** The octets this node's radio was ARMED to put on air - the
	 *  RSDU, and the MIC after it where the partition claims
	 *  protection - which is also how long the frame occupies the
	 *  ether. Latched at the arm because that is the only instant a
	 *  port with hardware-timed ramp-up has: `nrf52_port_tx_arm`
	 *  writes the PHY header octet before TASKS_TXEN and the first
	 *  software instant afterwards is already inside the frame.
	 *  Reading `rsdu_length` at the PTA instead would model a radio no
	 *  port can build. @note internal */
	uint16_t armed_air_len;
	/** Introspection: radio not in power saving. */
	bool radio_awake;
	/** Introspection: ether ticks this node's radio clock has not
	 *  counted, accumulated over every sleep taken under
	 *  RSTX_SIM_SLEEP_CLOCK_STOPS. Radio time reported to the RAL is
	 *  the ether's clock less this. Settled at the wake, since that is
	 *  when the sleep's length is known; while the radio is down the
	 *  clock is read from `sleep_at` instead, so the counter is
	 *  stopped for the whole interval rather than corrected at its
	 *  end. That is observable: `RAL_Preschedule_Command` validates
	 *  against this clock in every state. */
	uint64_t clock_lost;
	/** Ether time at which the current sleep began. @note internal */
	uint64_t sleep_at;
	/** Fault injection: this node's counter rate against the ether's,
	 *  in parts per million, signed (set via
	 *  rstx_sim_node_set_clock_skew()). Zero, the default, makes every
	 *  conversion the ether's own arithmetic exactly; non-zero is what
	 *  gives two nodes clocks that diverge without bound, which no
	 *  amount of scheduling inside one node can show. */
	int32_t clock_skew_ppm;

	/** Fault injection: corrupt the next received frame (set via
	 *  rstx_sim_node_corrupt_next_rx()). */
	bool corrupt_next_rx;
	/** Fault injection: alter one delivered octet and leave the check
	 *  field computed over what it replaced (set via
	 *  rstx_sim_node_damage_next_rx()). @note internal */
	bool damage_next_rx;
	/** Octet the damage lands on. @note internal */
	uint16_t damage_index;
	/** Bits it flips there. @note internal */
	uint8_t damage_mask;
	/** Fault injection: frames are invisible to this node (set via
	 *  rstx_sim_node_set_drop_rx()). */
	bool drop_rx;
	/** Fault injection: flip one bit of the next frame this node
	 *  locks, WITHOUT failing the checksum (set via
	 *  rstx_sim_node_tamper_next_rx()); a frame whose PTA falls past
	 *  the window consumes it undelivered. */
	bool tamper_next_rx;
	/** RSDU index whose bits the tampering flips. @note internal */
	uint16_t tamper_index;
	/** Bits the tampering flips at tamper_index. @note internal */
	uint8_t tamper_mask;
	/** Bits the tampering flips at tamper_index2. @note internal */
	uint8_t tamper_mask2;
	/** Second RSDU index the tampering flips, or
	 *  #RSTX_SIM_TAMPER_NONE. @note internal */
	uint16_t tamper_index2;
	/** Fault injection: remaining arm attempts to refuse as targets
	 *  found too close (set via rstx_sim_node_set_fail_arms());
	 *  RSTX_SIM_FAIL_ARMS_ALWAYS refuses until cleared. */
	uint32_t fail_arms;
	/** Fault injection: remaining wakes to refuse (set via
	 *  rstx_sim_node_set_fail_wakes()); RSTX_SIM_FAIL_ARMS_ALWAYS
	 *  refuses until cleared. */
	uint32_t fail_wakes;
	/** Fault injection: radio ticks the virtual clock advances on
	 *  each refused arm (set via
	 *  rstx_sim_node_set_fail_arm_advance()). */
	uint32_t fail_arm_advance;
	/** Fault injection: report the armed operation as completed from
	 *  inside the next op_abort() (set via
	 *  rstx_sim_node_complete_next_abort()). */
	bool complete_next_abort;
	/** Fault injection: report the armed operation's ramp-up from
	 *  inside the next op_abort() (set via
	 *  rstx_sim_node_start_next_abort()). */
	bool start_next_abort;
	/** Fault injection: hold the next abort's outcome back for
	 *  rstx_sim_node_replay_latched() (set via
	 *  rstx_sim_node_latch_next_abort()). */
	bool latch_next_abort;
	/** Fault injection: the report the next op_abort() makes from
	 *  inside itself, an `enum rstx_sim_abort_report` (set via
	 *  rstx_sim_node_report_next_abort()). */
	uint8_t report_next_abort;
	/** How many reports the abort injections have made from inside an
	 *  op_abort() - a ramp-up, a completion or a report
	 *  rstx_sim_node_report_next_abort() asked for - so a test can say
	 *  the race it arranged was run. */
	uint32_t abort_reports;
	/** Held outcome of a latched abort, RSTX_SIM_OP_NONE when empty.
	 *  @note internal */
	uint8_t latched_op;
	/** PTA of the held outcome. @note internal */
	uint64_t latched_t_rx;
	/** The held outcome's on-air length, the same quantity
	 *  `rx_air_len` holds. @note internal */
	uint16_t latched_len;
	/** Whether the held reception had locked a frame. @note internal */
	bool latched_in_frame;
	/** The frame this listener received did not verify against the
	 *  field it carried, decided at the delivery over the octets that
	 *  arrived. An armed `corrupt_next_rx` is consumed by that same
	 *  delivery, or by the lock of a frame whose PTA falls past the
	 *  window, so an injection cannot outlive the frame it was armed
	 *  for. @note internal */
	bool rx_corrupt;
	/** Whether the held reception would have been reported corrupted -
	 *  truncated by what the reception stores, or failing its frame
	 *  check - so the replay reports what sim_rx_end would have.
	 *  @note internal */
	bool latched_truncated;
	/** Fault injection: raise one more RSDU trigger after the next
	 *  reception has ended (set via
	 *  rstx_sim_node_trigger_after_next_rx()). */
	bool late_trigger;
	/** RSDU index of the injected late trigger. @note internal */
	uint16_t late_trigger_index;
	/** Fault injection: hold the next reception's RSDU trigger at one
	 *  index until its outcome is decided (set via
	 *  rstx_sim_node_defer_trigger_to_outcome()). */
	bool defer_trigger;
	/** RSDU index of the held trigger. @note internal */
	uint16_t defer_trigger_index;
	/** Whether the reception being received delivered the held
	 *  trigger's octet, so the trigger is owed. @note internal */
	bool deferred_trigger_owed;
	/** Instant the held trigger's octet completed, in unmasked
	 *  virtual ticks. @note internal */
	uint64_t deferred_trigger_at;

	/** PHY configuration attribute store backing conf_apply/read.
	 *  @note internal */
	rstx_ral_conf_value_t conf[RSTX_RAL_ATTR_COUNT];

	/** Cipher state, when the image binds a backend
	 *  (CONFIG_READYSTX_SECURITY). @note internal */
	struct rstx_sw_ccm ccm;
	/** This node's own copy of the cipher contract, so a suite can
	 *  wrap one of its entries without reaching the other nodes.
	 *  @note internal */
	struct rstx_ral_crypto_backend crypto;
	/** Where this port transmits a SEALED frame from. A seal writes
	 *  no octet of the caller's buffer, so the frame it produces is
	 *  composed here and the ether reads it from here rather than
	 *  from the PacketBuffer. One area for the one operation a RAL
	 *  holds, sized for the widest RSDU and the MIC after it, and
	 *  zeroed at every operation's end.
	 *  @note internal */
	uint8_t tx_frame[RSTX_SIM_MAX_PSDU + RSTX_SW_CCM_MIC_MAX];
	/** Octets of `tx_frame`, from its first, this port holds final:
	 *  the clear octets `seal_clear` placed, then the body's
	 *  ciphertext and the tag as the cipher's runs produced them, and
	 *  zero where the active transmission has none - which is what
	 *  tells the ether which of the two to read. @note internal */
	uint16_t tx_frame_len;
	/** Radio ticks a run of this node's cipher takes (set via
	 *  rstx_sim_node_set_seal_ticks()); 0, the default, runs it in no
	 *  time at all. */
	uint32_t seal_ticks;
	/** Whether a run of the active transmission's cipher ends after its
	 *  PTA - the clock when the run began, plus `seal_ticks`, whether
	 *  or not the clock could be moved that far - so the octets it
	 *  produced are not final when the ether composes the frame.
	 *  @note internal */
	bool tx_frame_unready;
	/** The first octet such a run produced: how much of `tx_frame`
	 *  was final when the earliest run ending after the PTA began.
	 *  @note internal */
	uint16_t tx_frame_unready_from;
	/** Ticks this node's seals have moved the clock since the ether
	 *  last dispatched anything: the time a seal spent inside the
	 *  command that is still running, which is the one way an arm can
	 *  find a target the RAL validated behind its lead.
	 *  @note internal */
	uint64_t seal_spent;
	/** The frame this node airs where its length field counts the check
	 *  field (rstx_sim_config::psdu_fcs_octets): the octets the port read,
	 *  then the field it computed over them, which is what the ether
	 *  carries in place of the storage it read from. @note internal */
	uint8_t air_composed[RSTX_SIM_MAX_PSDU + RSTX_SW_CCM_MIC_MAX];
	/** The octets this node last put on air, recorded where the ether
	 *  reads them. @note internal */
	const uint8_t *air_frame;
	/** How many of them. @note internal */
	uint16_t air_len;
	/** Frames this node has aired, so a reader can tell one
	 *  transmission from the next. @note internal */
	uint32_t air_seq;
	/** The check field the last aired frame carried, computed over
	 *  those octets. @note internal */
	uint16_t air_check;

	/** Counter behind the simulated random source: two draws made
	 *  within one initialized lifetime differ, and every run draws
	 *  the same sequence. rstx_sim_node_init() rewinds it to this
	 *  node's starting value, so the boot boundary a platform CSPRNG
	 *  separates is one this source does not model. @note internal */
	uint32_t random_counter;
	/** Fault injection: which cipher operations this node's backend
	 *  refuses, as RSTX_SIM_CRYPTO_FAIL_* bits (set via
	 *  rstx_sim_node_set_crypto_faults()). */
	uint32_t crypto_faults;
	/** Fault injection: issues of each RAL command this node's RAL
	 *  still refuses, indexed by enum rstx_sim_refusal (set via
	 *  rstx_sim_node_refuse_commands()). */
	uint32_t refuse_left[1];
};

/** @brief Cipher fault: key installation refuses. */
#define RSTX_SIM_CRYPTO_FAIL_KEY    0x2u
/** @brief Cipher fault: the random source is missing or fails, the one
 *         state a draw from it is refused in; without it the source
 *         works and every draw succeeds. */
#define RSTX_SIM_CRYPTO_FAIL_RANDOM 0x4u
/** @brief Cipher fault: seal, unseal and decipher fail as the engine
 *         itself would, which is a cipher failure and not a bad tag. */
#define RSTX_SIM_CRYPTO_FAIL_CIPHER 0x8u
/** @brief Cipher fault: the NEXT opening refuses, once, and the bit
 *         clears itself when it fires.
 *
 * An engine that declines one call and answers the next is a fault
 * class RSTX_SIM_CRYPTO_FAIL_CIPHER cannot express, because that bit
 * governs the seal as well and stands until it is cleared: a standing
 * fault refuses the next transmission's seal rather than one
 * reception's opening. This bit separates the two. */
#define RSTX_SIM_CRYPTO_FAIL_UNSEAL_ONCE 0x10u

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

/**
 * @brief Initialize an ether with the given (or default)
 *        configuration.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param ether Ether to initialize.
 * @param cfg   Configuration; NULL selects the defaults.
 */
void rstx_sim_ether_init(struct rstx_sim_ether *ether,
			 const struct rstx_sim_config *cfg);

/**
 * @brief Attach a node to the ether.
 *
 * Implementation-level test harness API, not an OpenSTX primitive:
 * the returned descriptor is the RAL platform port binding
 * (readystx/ral_port.h) of this node.
 *
 * @param node  Node to initialize and attach.
 * @param ether Ether to attach to.
 *
 * @return The node's port descriptor to pass to rstx_ral_init(), or
 *         NULL if the ether is full.
 */
const struct rstx_ral_port *rstx_sim_node_init(struct rstx_sim_node *node,
					       struct rstx_sim_ether *ether);

/**
 * @brief Initialize a Core system-time port backed by the same
 *        virtual clock.
 *
 * Implementation-level, not an OpenSTX primitive: simulator side of
 * the system time binding, using the exact
 * radio_ticks_per_system_tick ratio so TREF arithmetic is bit-exact
 * in tests - declared on an ether whose counters run in `SLEEP` and
 * withheld on one whose counters stop, where radio time leaves the
 * system clock's epoch at the first sleep - and offering the wake
 * alarm, fired in the virtual timeline after any radio event due at
 * the same tick.
 *
 * @param port  Core port to initialize (see struct rstx_core_port).
 * @param ether Ether providing the virtual clock.
 */
void rstx_sim_core_port_init(struct rstx_core_port *port,
			     struct rstx_sim_ether *ether);

/**
 * @brief Name the node whose RAL a Core port's Core drives.
 *
 * A Core port names the ether and not the node, so whether the integer
 * ratio it declares holds of the counter its Core reads is known only
 * where a harness names that node; rstx_sim_core_port_declaration_holds()
 * then judges that node alone, and otherwise every node of the ether.
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param port A port rstx_sim_core_port_init() filled.
 * @param node The node of the same ether whose RAL the Core drives.
 */
void rstx_sim_core_port_attach(const struct rstx_core_port *port,
			       const struct rstx_sim_node *node);

/**
 * @brief Whether a Core port's integer ratio holds of the counter read.
 *
 * True where the port declares no integer ratio, or where the counter
 * of the node it is attached to - every node of its ether where none is
 * attached - runs at the ether's rate: a skewed counter is no
 * epoch-aligned division of the system clock, which a declared ratio
 * states. The port's system time asserts it at every read, so a harness
 * cannot run a Core over a binding no port may declare.
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param port A port rstx_sim_core_port_init() filled.
 * @return Whether the declaration holds.
 */
bool rstx_sim_core_port_declaration_holds(const struct rstx_core_port *port);

/* ------------------------------------------------------------------ */
/* Clock control                                                       */
/* ------------------------------------------------------------------ */

/**
 * @brief Read the virtual clock.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param ether Ether whose clock to read.
 *
 * @return Current virtual time in radio ticks (unmasked).
 */
uint64_t rstx_sim_now(const struct rstx_sim_ether *ether);

/**
 * @brief Advance the virtual clock by a relative number of ticks.
 *
 * Fires all due radio events in time order (ramp-ups, TX starts/ends,
 * deliveries, timeouts). Callbacks into the RAL (and through it,
 * upper layers) run synchronously from here (the simulator side of
 * the context contract).
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param ether Ether to advance.
 * @param ticks Radio ticks to advance by.
 */
void rstx_sim_advance(struct rstx_sim_ether *ether, uint64_t ticks);

/**
 * @brief Advance the virtual clock to an absolute tick count.
 *
 * Same event semantics as rstx_sim_advance(); no-op if abs_ticks is
 * not in the future.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param ether     Ether to advance.
 * @param abs_ticks Absolute virtual time to advance to (unmasked).
 */
void rstx_sim_advance_to(struct rstx_sim_ether *ether, uint64_t abs_ticks);

/* ------------------------------------------------------------------ */
/* Fault injection                                                     */
/* ------------------------------------------------------------------ */

/**
 * @brief Damage the check field of the next frame this node receives.
 *
 * One bit of the field the frame carries to THIS listener is flipped,
 * so the value the model computes over the arriving octets disagrees
 * with it and the reception concludes with ERROR_FRAME_CORRUPTED
 * (exercising the ral-execution-service.md corruption path). No
 * delivered octet changes: what this models is interference in the
 * field rather than in the RSDU, which rstx_sim_node_damage_next_rx()
 * models. It is applied after any recomputation, so it decides a frame
 * that is also tampered.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose next reception is corrupted.
 */
void rstx_sim_node_corrupt_next_rx(struct rstx_sim_node *node);

/**
 * @brief Make frames on the ether (in)visible to this node.
 *
 * While set, this node receives nothing: armed RX windows run into
 * their timeout paths.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node to configure.
 * @param drop true to drop all receptions, false to restore.
 */
void rstx_sim_node_set_drop_rx(struct rstx_sim_node *node, bool drop);

/**
 * @brief Alter one octet of the next frame this node locks, and
 *        recompute the check field over what it leaves.
 *
 * Distinct from rstx_sim_node_corrupt_next_rx(), which damages the
 * field and concludes the reception before any cipher sees it, and from
 * rstx_sim_node_damage_next_rx(), which alters the octets and leaves
 * the field alone. This one models the case a message integrity code
 * exists for: an adversary who changed the frame and recomputed the
 * check, so the radio reports a clean reception carrying octets the
 * sender did not send. A frame whose PTA falls past the window consumes
 * the injection and is not delivered.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node       Node whose next reception is altered.
 * @param rsdu_index Octet of the received RSDU whose low bit flips.
 */
void rstx_sim_node_tamper_next_rx(struct rstx_sim_node *node,
				  uint16_t rsdu_index);

/**
 * @brief The same injection over a chosen set of bits rather than the
 *        low one.
 *
 * Implementation-level, not an OpenSTX primitive. Flipping the low bit
 * is the cheapest alteration and not always a reachable one: where the
 * layer above refuses a value outright, an altered octet is rejected
 * before anything downstream is asked, and a construction downstream
 * then reports as sound because nothing ever reached it. A caller that
 * knows which bits its own parser accepts names them here.
 *
 * @param node          Simulated node that will receive.
 * @param rsdu_index_a  First RSDU index to alter.
 * @param mask_a        Bits to flip at that index.
 * @param rsdu_index_b  Second RSDU index, or RSTX_SIM_TAMPER_NONE.
 * @param mask_b        Bits to flip at the second index.
 */
void rstx_sim_node_tamper_next_rx_masked(struct rstx_sim_node *node,
					 uint16_t rsdu_index_a, uint8_t mask_a,
					 uint16_t rsdu_index_b,
					 uint8_t mask_b);

/**
 * @brief Alter one octet of the next frame this node locks and
 *        leave the check field computed over the octets it replaced.
 *
 * Implementation-level, not an OpenSTX primitive. Interference in the
 * RSDU rather than in the field, which is the one injection that can
 * tell a model computing the field over the frame from one computing it
 * over nothing: the value the listener computes moves and the value the
 * frame carries does not, so the frame is not delivered as received:
 * the reception concludes with ERROR_FRAME_CORRUPTED, the status of a
 * failed check.
 *
 * Inert at an index past what the reception stored, the way the tamper
 * pair is, so a caller that means to alter something asserts that it
 * did. A frame whose PTA falls past the window consumes the injection
 * and is not delivered.
 *
 * @param node       Node whose next reception is damaged.
 * @param rsdu_index Octet of the received RSDU to alter.
 * @param mask       Bits to flip at that index.
 */
void rstx_sim_node_damage_next_rx(struct rstx_sim_node *node,
				  uint16_t rsdu_index, uint8_t mask);

/**
 * @brief Make this node's cipher backend refuse the named operations.
 *
 * A cipher that fails is a state the specification writes rules
 * against - a key that would not install, a cipher that fails, a
 * random source that is not there - and a
 * fault a platform cannot represent is a fault no suite can catch.
 * Under an image that binds no backend this has nothing to act on.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node  Node to configure.
 * @param faults Bitwise OR of RSTX_SIM_CRYPTO_FAIL_*; 0 clears them.
 */
void rstx_sim_node_set_crypto_faults(struct rstx_sim_node *node,
				     uint32_t faults);

/**
 * @brief The octets this node last put on air.
 *
 * What a protected transmission airs is the frame its port composed
 * rather than the caller's buffer, so a suite that reads the caller's
 * buffer to see what a cipher produced reads plaintext and says
 * nothing. This is where the aired octets are, and it is the only place
 * a host oracle can see them: a receiver deciphers them before it
 * reports.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * The octets stay reported until this node airs another frame, so a
 * reader that wants ONE record per transmission needs `seq`: it counts
 * the frames this node has aired, and it is what separates a second
 * look at one frame from the next frame.
 *
 * What it reports is the RSDU and a protected frame's MIC, in the order
 * they went on air. The check field this binding specifies follows
 * those octets on air and is in neither the length nor the pointer,
 * because it is in no PacketBuffer either;
 * rstx_sim_node_last_air_check() is where it is read. Where the ether's
 * length field counts the field (rstx_sim_config::psdu_fcs_octets) it
 * is the reported octets' last ones instead, after a protected frame's
 * MIC.
 *
 * @param node Node whose last transmission to report.
 * @param out  Set to the aired octets; untouched where none were aired.
 * @param seq  Set to the count of frames aired, or NULL.
 * @return octets aired, or 0 where this node has transmitted nothing.
 */
uint16_t rstx_sim_node_last_air(const struct rstx_sim_node *node,
				const uint8_t **out, uint32_t *seq);

/**
 * @brief The check field the last frame this node aired carried.
 *
 * Implementation-level test harness API, not an OpenSTX primitive. The
 * field never occupies a PacketBuffer and is not among the octets
 * rstx_sim_node_last_air() reports, so this is the only place a suite
 * can read what the model computed - except on an ether whose length
 * field counts the field (rstx_sim_config::psdu_fcs_octets), where it is
 * also those octets' last ones, most significant octet first.
 *
 * @param node Node whose last transmission to report.
 * @param out  Set to the field this node aired.
 * @return true where this node has aired a frame, false otherwise.
 */
bool rstx_sim_node_last_air_check(const struct rstx_sim_node *node,
				  uint16_t *out);

/**
 * @brief What of a protected frame this port holds final and has not
 *        yet aired.
 *
 * The cipher leaves the frame where the port transmits from, a commit
 * at a time, so between the commits and the PTA the octets a
 * transmission WILL air are here and nowhere a test can otherwise read:
 * the clear octets committed, then the body's ciphertext as far as the
 * cipher has produced it, then the tag once the frame content is whole.
 * It is what lets a suite check the cipher's output before it flies;
 * after the PTA `rstx_sim_node_last_air` answers the same octets.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose staged frame to report.
 * @param out  Set to the composed octets; untouched where none exist.
 * @return octets final from the frame's first, or 0 where this node's
 *         active transmission has none.
 */
uint16_t rstx_sim_node_staged_frame(const struct rstx_sim_node *node,
				    const uint8_t **out);

/**
 * @brief Whether this node's cipher backend holds any octet of a key.
 *
 * Every copy of a key the RAL withdraws, replaces or removes is set to
 * zero before the event that reports the change, and the copies are
 * the backend's: no event a client sees carries them. This is the
 * oracle reading the memory the simulated backend keeps a key in,
 * which is the only witness that rule has - the way the frame on air
 * is the only witness of what a seal produced. Read from inside an
 * event's callback, it answers for the instant that event was emitted.
 * False under an image that binds no backend.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node to read.
 * @return Whether a non-zero octet of key state is held.
 */
bool rstx_sim_node_key_held(const struct rstx_sim_node *node);


/**
 * @brief Write the node's channel attribute behind the Configuration
 *        Service's back.
 *
 * The service refuses a `phyCurrentChannelInfo` write while the RAL is
 * `ACTIVE`, so no sequence of commands reaches the state
 * in which an operation is armed and the attribute moves afterwards.
 * This produces that state directly - it is what a relaxed intake rule
 * would produce - and lets a suite assert the rule that has to survive
 * it: an operation runs on the channel it was ACCEPTED with, never on
 * the attribute's current value.
 *
 * It deliberately does NOT reach the channel of an operation already
 * armed, which the port latched at the arm. That is the whole point.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose channel attribute is written.
 * @param channel Value to store.
 */
void rstx_sim_node_force_channel(struct rstx_sim_node *node,
				 rstx_ral_conf_value_t channel);

/**
 * @brief Give this node's PHY a channel plan with a top.
 *
 * The abstract radio has no channel plan, so every value of
 * `phyCurrentChannelInfo` is legal on it and no write can be refused -
 * which makes a client's handling of a refusal unreachable on the
 * oracle, and an unreachable failure reads as a property the client
 * has. A real port has a plan and refuses a channel outside it; this
 * gives the simulated one the same edge.
 *
 * `limit` is the highest legal channel number; 0 restores the
 * unbounded plan, which is what a fresh node has and what every test
 * that does not care about the edge runs on.
 *
 * @param node  Node whose PHY gains a bound.
 * @param limit Highest legal channel number, or 0 for no bound.
 */
void rstx_sim_node_set_channel_limit(struct rstx_sim_node *node,
				     rstx_ral_conf_value_t limit);

/**
 * @brief Run this node's radio counter at a rate other than the ether's.
 *
 * The one fault two nodes have on a bench and none have in a simulator:
 * every node here reads one shared timeline, so a grid derived once
 * stays exact forever and a protocol that never re-anchors is
 * indistinguishable from one that does. A skew makes the counters
 * diverge at a fixed rate, so what a protocol does about drift becomes
 * observable through ordinary receptions.
 *
 * The skew is a property of the COUNTER and not of the medium: frames
 * still travel on the ether's timeline, and what moves is when this
 * node believes an instant has arrived. Zero, the default, is an exact
 * identity. The counter reads the ether's clock, less what it did not
 * count while asleep, plus what its rate gained or less what it lost,
 * modulo 2^64 at every instant the ether's clock names, and the RAL is
 * served that reading reduced to the counter's width.
 *
 * A skewed counter is no epoch-aligned integer division of the system
 * clock, which is what a Core binding declaring an integer ratio states
 * (`radio_ticks_per_system_tick` in include/readystx/core.h), so a Core
 * over a skewed node is bound with that field 0: the ratio
 * rstx_sim_core_port_init() fills is the ether's, which holds for an
 * unskewed node only. A Core port names the ether and not the node whose
 * RAL the Core drives, so the port's system time asserts the declaration
 * against the node a harness attaches it to, or against every node of
 * the ether where it attaches none (rstx_sim_core_port_attach()).
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose counter rate is set.
 * @param ppm Parts per million, signed; must be within +-1000000.
 */
void rstx_sim_node_set_clock_skew(struct rstx_sim_node *node, int32_t ppm);

/**
 * @brief What this node's radio counter reads now, unmasked.
 *
 * Introspection for conformance tests. Against rstx_sim_now() it is the
 * divergence a node has accumulated from the ether - through a stopped
 * sleep, a rate skew, or both - which is what lets a test assert that
 * the fault it injected is actually present before asserting what the
 * stack does about it.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node to read.
 * @return The node's counter in virtual radio ticks, unmasked.
 */
uint64_t rstx_sim_node_counter_now(const struct rstx_sim_node *node);

/** @brief rstx_sim_node_set_fail_arms() count meaning "until cleared". */
#define RSTX_SIM_FAIL_ARMS_ALWAYS UINT32_MAX

/**
 * @brief Refuse the node's next `count` radio arms.
 *
 * The port's tx_arm/rx_arm report failure without touching the radio,
 * which the RAL turns into a rejection at intake: no lifecycle is
 * opened and the command answers REJECTED. Each refused arm is the one
 * refusal a port makes, a target found too close at the arm, reproduced
 * without arranging the timing that consumes the lead; a count of
 * several, or RSTX_SIM_FAIL_ARMS_ALWAYS, is a node that finds every
 * target too close, as one whose processor reaches each arm late does.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node  Node to configure.
 * @param count Arms to refuse; 0 restores normal arming,
 *              RSTX_SIM_FAIL_ARMS_ALWAYS refuses until cleared.
 */
void rstx_sim_node_set_fail_arms(struct rstx_sim_node *node, uint32_t count);

/**
 * @brief Refuse the node's next `count` wakes.
 *
 * The port's wakeup op reports that the radio could not be made
 * operational, which the RAL answers with `ERROR_WAKEUP_FAILED` and the
 * RAL staying in SLEEP. What a layer above does with a refused wake
 * is what this reaches.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node  Node to configure.
 * @param count Wakes to refuse; 0 restores normal waking,
 *              RSTX_SIM_FAIL_ARMS_ALWAYS refuses until cleared.
 */
void rstx_sim_node_set_fail_wakes(struct rstx_sim_node *node, uint32_t count);

/**
 * @brief Deliver every Core wake alarm this many system ticks after the
 *        instant it is armed for.
 *
 * A binding's alarm reaches Core through the platform's own machinery -
 * an interrupt, a work queue and whatever that queue runs ahead of it -
 * and so after the instant it was armed for, where the simulator
 * otherwise calls at the instant exactly. This is what lets a test hold
 * Core's wake to the delivery bound a binding declares in
 * `alarm_delivery_ticks`. Zero, the default, is an exact alarm.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param ether Ether whose Core alarms are delayed.
 * @param sys_ticks The delay, in system time ticks.
 */
void rstx_sim_set_core_alarm_delay(struct rstx_sim_ether *ether,
				   uint32_t sys_ticks);

/**
 * @brief Let the virtual clock run while this node's arms are refused.
 *
 * A conforming port's tick counter does not stop because an arm
 * failed, and the RAL's contract says nothing that would make it: a
 * refused arm is a rejection at intake, not a pause. By default the
 * simulator refuses an arm without spending any time at all, which
 * is one legal port among many; this knob supplies the others,
 * moving the clock `ticks` radio ticks forward on every arm
 * rstx_sim_node_set_fail_arms() refuses.
 *
 * It exists so an upper layer's liveness bound can be held to
 * something other than the clock: a bound that counts attempts "at one
 * instant" never reaches its limit on a port that behaves this way.
 *
 * The clock moves without dispatching events, so it stops at the next
 * event due anywhere on the ether rather than jumping over it: a
 * refused arm costs time, it does not skip somebody else's reception.
 * A refused arm can therefore move the clock past a target a caller
 * computed beforehand, which is why rstx_sim_advance_to() treats a
 * target already reached as nothing to do.
 *
 * @param node  Node whose refused arms cost time.
 * @param ticks Radio ticks per refused arm; 0 restores the default.
 */
void rstx_sim_node_set_fail_arm_advance(struct rstx_sim_node *node,
					uint32_t ticks);

/**
 * @brief Make each run of this node's cipher take time.
 *
 * Every other step of this oracle is instantaneous, and a cipher that is
 * cannot tell where a RAL runs it: before the transmission is armed,
 * where it would spend the lead the schedule gave, or after, where it
 * spends nothing the intake checked, nor whether a cipher still running
 * when the frame is due is caught. With a cost set, each run moves the
 * clock by that many ticks while it runs, clamped at the next event due
 * anywhere on the ether as a refused arm's cost is, and the octets it
 * produces are final only that many ticks after the run began, whether
 * or not the clock could be moved that far. The arm refuses a target its
 * lead no longer covers once a run inside the same command has moved the
 * clock, as a radio's own late check does, and a protected transmission
 * with octets not final at its PTA is stopped there with nothing on air
 * and reported late from the first of them.
 *
 * @param node  Node whose cipher runs cost time.
 * @param ticks Radio ticks per run; 0 restores the default.
 */
void rstx_sim_node_set_seal_ticks(struct rstx_sim_node *node, uint32_t ticks);

/** @brief A RAL command rstx_sim_node_refuse_commands() makes a node's
 *         RAL refuse. */
enum rstx_sim_refusal {
	/** `RAL_Crypto_Iv_Seed_Command`: the random source declines the
	 *  draw, which the RAL answers `ERROR_CSPRNG_UNAVAILABLE`. A RAL
	 *  with no cipher answers the command without reaching the source,
	 *  so nothing is spent there. */
	RSTX_SIM_REFUSE_CRYPTO_IV_SEED = 0,
};

/**
 * @brief Make this node's RAL refuse the next `count` issues of one
 *        command.
 *
 * Each issue of `command` that reaches the platform while the count is
 * not spent - the seed's draw - is refused there, as a random source
 * that fails refuses it, and spends one of the count. An issue
 * the RAL refuses before it reaches the platform, or one this node's
 * cipher faults (rstx_sim_node_set_crypto_faults()) refuse first,
 * spends none, and every other command, and every issue after the count
 * is spent, is served as usual. That is what lets a test reach a rule
 * of a layer above for a transmission Core rejects at its intake
 * because the IV seed it needs could not be drawn, with nothing forged
 * and no Core command of the test's own issued in the protocol's place.
 *
 * It exists for three rules of the protocol layer - a refused
 * transmission spends none of the flood's budget, a refused first action
 * is skipped rather than retried, and the refused index's slot permits
 * no sleep - and for nothing else: it refuses only what a conforming
 * platform can refuse, and no test cites a requirement for this
 * simulator's own refusal behaviour.
 *
 * Implementation-level test harness API, not an OpenSTX primitive. No
 * image but a simulator's links it.
 *
 * @param node    Node to configure.
 * @param command The command to refuse.
 * @param count   Issues to refuse; 0 restores normal service.
 */
void rstx_sim_node_refuse_commands(struct rstx_sim_node *node,
				   enum rstx_sim_refusal command,
				   uint32_t count);

/**
 * @brief Let the next abort race the operation it aborts.
 *
 * The port reports the armed operation as completed from inside
 * op_abort(), which is what a radio does when the operation finished
 * between the upper layer's decision to cancel and the abort reaching
 * the hardware. The RAL owes that outcome the cancel barrier: it is
 * dropped, and only the CANCELLED terminal event closes the lifecycle.
 * One-shot; a TX reports SUCCESS, a reception in a frame reports
 * SUCCESS and one that never locked reports ERROR_DETECTION_TIMEOUT.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose next abort completes the operation.
 */
void rstx_sim_node_complete_next_abort(struct rstx_sim_node *node);

/**
 * @brief Let the next abort race the ramp-up of the operation it
 *        aborts.
 *
 * The port reports ramp-up from inside op_abort(), which is what a
 * radio does when the operation started between the upper layer's
 * decision to cancel and the abort reaching the hardware. The RAL owes
 * that report what it owes a completion from inside the abort: it closes
 * nothing, and the cancelled command concludes as the cancel decided,
 * ACTIVE until then, the ramp-up being no state transition. Nothing of
 * a transmission is judged at its ramp-up; its octets are judged at the
 * PTA. One-shot: the next abort consumes it
 * whether or not it fires, so a request that finds nothing to report
 * cannot go off at an unrelated abort later. It fires only for an
 * operation whose ramp-up has not already been reported, and counts in
 * `abort_reports` when it does, which is how a test says that it did.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose next abort reports ramp-up.
 */
void rstx_sim_node_start_next_abort(struct rstx_sim_node *node);

/** What rstx_sim_node_report_next_abort() has the next abort report. */
enum rstx_sim_abort_report {
	/** Nothing. */
	RSTX_SIM_ABORT_REPORT_NONE = 0,
	/** The armed reception's next RSDU trigger, through
	 *  rstx_ral_port_on_rx_data(), where a frame is on air into the
	 *  node and a trigger of it is still to come. */
	RSTX_SIM_ABORT_REPORT_TRIGGER,
	/** The armed transmission stopped at its first octet not
	 *  committed, through rstx_ral_port_on_tx_late(), every octet from
	 *  there to the frame's end due. */
	RSTX_SIM_ABORT_REPORT_LATE,
};

/**
 * @brief Let the next abort race a report the radio makes before its
 *        outcome.
 *
 * The port makes `report` about the armed operation from inside
 * op_abort(), which is what a radio does when an RSDU trigger fires, or
 * a deadline the port judges at the radio's start stops the
 * transmission, between the upper layer's decision to cancel and the
 * abort reaching the hardware. The RAL owes it the same barrier as a
 * ramp-up or a completion: it is dropped, and only the CANCELLED
 * terminal event closes the lifecycle. One-shot, and consumed by the
 * next abort whether or not it fires; it fires only where it applies -
 * a trigger for a reception with a frame on air and a trigger still to
 * come, the other two for a transmission - and counts in
 * `abort_reports` when it does.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node   Node whose next abort makes the report.
 * @param report The report to make.
 */
void rstx_sim_node_report_next_abort(struct rstx_sim_node *node,
				     enum rstx_sim_abort_report report);

/**
 * @brief Hold the next abort's outcome back instead of dropping it.
 *
 * The next op_abort() records what the aborted operation would have
 * reported and returns without reporting it;
 * rstx_sim_node_replay_latched() then delivers it at a moment the test
 * chooses. This is the ONE thing the port contract forbids
 * (`op_abort` in readystx/ral_port.h): a conforming port stops
 * reporting an operation at the latest when its abort returns, because
 * the completion callbacks carry no operation identity, so an outcome
 * arriving later closes whatever lifecycle is open by then. The
 * injection exists to make that consequence reproducible rather than
 * argued. One-shot.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose next abort holds its outcome back.
 */
void rstx_sim_node_latch_next_abort(struct rstx_sim_node *node);

/**
 * @brief Deliver an outcome held back by
 *        rstx_sim_node_latch_next_abort().
 *
 * Reports it through the ordinary port-to-RAL callbacks, from the
 * caller's context. Nothing is held after the call.
 *
 * The node's own armed operation, if any, is left alone: the held
 * outcome belongs to the operation the abort ended, and a replacement
 * armed since then is a separate one that still owes its own report.
 * That is what makes the misattribution visible - the RAL closes the
 * replacement's lifecycle while the replacement is still on air - and
 * the oracle's arm assertions are what catch a client that answers the
 * bogus terminal event by arming yet another operation.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node Node whose held outcome to deliver.
 *
 * @return true if an outcome was held and delivered, false otherwise.
 */
bool rstx_sim_node_replay_latched(struct rstx_sim_node *node);

/**
 * @brief Raise one RSDU trigger after the next reception has ended.
 *
 * Models a bit-counter match that escapes into the context after its
 * own operation. A trigger event may not come later than the end
 * event, so the RAL must drop it; the simulator's event engine removes
 * pending triggers at the end event and cannot produce a late one by
 * itself. One-shot.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node       Node whose next reception raises the late trigger.
 * @param rsdu_index RSDU index the injected trigger carries.
 */
void rstx_sim_node_trigger_after_next_rx(struct rstx_sim_node *node,
					 uint16_t rsdu_index);

/**
 * @brief Hold one RSDU trigger of the next reception until its outcome
 *        is decided.
 *
 * The trigger at @p rsdu_index is not raised when its octet arrives.
 * Where the reception delivered that octet, the trigger is raised from
 * the context that decides the outcome - the end of the frame or the
 * frame deadline - after that decision and before the outcome is
 * reported to the RAL. That is the order a port produces whose
 * interrupt records an outcome and whose work item drains the owed
 * triggers before reporting it; the simulator's own engine raises
 * every trigger before the event that decides the outcome and cannot
 * produce that order by itself. The RAL settles an outcome only when
 * the port reports it, so a command issued from inside the held
 * trigger meets a reception that is still the active command. An abort
 * drops the held trigger with the rest of the operation. One-shot,
 * consumed by the next frame the node locks whether or not that frame
 * lists the index.
 *
 * Implementation-level test harness API, not an OpenSTX primitive.
 *
 * @param node       Node whose next reception holds the trigger back.
 * @param rsdu_index RSDU index of the trigger to hold; only an index
 *                   the reception lists in `rsdu_trigger_indexes` is
 *                   raised at all.
 */
void rstx_sim_node_defer_trigger_to_outcome(struct rstx_sim_node *node,
					    uint16_t rsdu_index);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_SIM_PORT_H_ */
