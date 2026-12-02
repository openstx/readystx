/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL Execution Service (ral-execution-service.md)
 *
 * Portable command/event state machine; all radio access goes through
 * struct rstx_ral_port. Events are emitted synchronously from the
 * calling context.
 */

#include <string.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#include "ral_private.h"

static void rx_conclude(struct rstx_ral *ral, enum rstx_ral_status status,
			rstx_ral_instant_t t_rx, uint16_t rsdu_length);
static void rx_release_deferred(struct rstx_ral *ral);

/**
 * @brief Emit a command status event.
 *
 * @param ral The RAL instance.
 * @param command_id The command the event reports on.
 * @param status The status it carries.
 */
static void emit_command_status(struct rstx_ral *ral,
				enum rstx_ral_cmd_id command_id,
				enum rstx_ral_status status)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_COMMAND_STATUS,
		.command_status = {
			.command_id = command_id,
			.command_status = status,
		},
	};

	rstx_ral_emit(ral, &evt);
}

/**
 * @brief Emit the transmission's end event.
 *
 * The transmission's own outcome, and nothing beside it.
 *
 * The event carries one fact because there is only one: a seal writes no
 * octet of the caller's buffer, so no closing path leaves the client
 * anything it would have to be told about and none of them can fail.
 * Emitted after close_active(), so the lifecycle is closed when a client
 * receives it.
 *
 * @param ral The RAL instance.
 * @param status The transmission's outcome.
 */
static void emit_tx_end(struct rstx_ral *ral, enum rstx_ral_status status)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TX_SCHEDULE_END,
		.tx_schedule_end = {
			.command_status = status,
		},
	};

	rstx_ral_emit(ral, &evt);
}

/**
 * @brief Emit the reception's end event.
 *
 * The reception's outcome and the PTA it locked on: the event carries
 * `command_status` and `t_rx` and nothing beside them, the cipher's
 * verdict being one of the statuses.
 *
 * @param ral The RAL instance.
 * @param status The reception's outcome.
 * @param t_rx The PTA the reception locked on.
 */
static void emit_rx_end(struct rstx_ral *ral, enum rstx_ral_status status,
			rstx_ral_instant_t t_rx)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_RX_SCHEDULE_END,
		.rx_schedule_end = {
			.command_status = status,
			.t_rx = t_rx,
		},
	};

	rstx_ral_emit(ral, &evt);
}

/**
 * @brief Start a schedule's intake from IDLE with no nonce.
 *
 * A schedule is taken into intake only from IDLE: one issued while a
 * command is active is rejected for the state, and so is one issued
 * while the instance sleeps. The operation starts with no nonce: nothing
 * of an earlier command's is carried into it. Nor with anything
 * deciphered or held back of an earlier reception's frame.
 *
 * @param ral The RAL instance.
 * @return False where the RAL is not IDLE, and the schedule is rejected for the
 *         state.
 */
static bool nonce_begin(struct rstx_ral *ral)
{
	if (ral->state != RSTX_RAL_STATE_IDLE) {
		return false;
	}
	ral->nonce_committed = false;
	ral->nonce_valid = false;
	ral->nonce_ref = NULL;
	ral->rx_awaiting = false;
	ral->rx_deciphered = 0U;
	ral->rx_deferring = false;
	ral->rx_reveal_spent = false;
	return true;
}

/**
 * @brief Release the operation's nonce.
 *
 * The operation's nonce is released before its terminal event and after
 * its last cipher use, so it stays committed until that event; what it
 * committed is no command's after it, because every intake starts from
 * none (nonce_begin). The nonce's octets are not left behind in the
 * instance either.
 *
 * @param ral The RAL instance.
 */
static void nonce_release(struct rstx_ral *ral)
{
	memset(ral->op_nonce, 0, sizeof(ral->op_nonce));
}

/**
 * @brief Commit the active scheduling command's nonce.
 *
 * Commit the active scheduling command's nonce, implicitly at its intake
 * or through `RAL_Nonce_Commit_Command`: the memory its `nonce`
 * parameter references is read here and not before, and what is read is
 * the value the cipher uses, on a transmission and on a reception alike.
 * A RAL that has no cipher has a `nonceSize` of zero and reads nothing,
 * and an operation given no nonce commits none - one whose partition is
 * protected ended ERROR_NONCE_REQUIRED at its acceptance.
 *
 * @param ral The RAL instance.
 */
static void nonce_commit_read(struct rstx_ral *ral)
{
	ral->nonce_committed = true;
	if (ral->nonce_ref != NULL && ral->port->crypto != NULL) {
		memcpy(ral->op_nonce, ral->nonce_ref, sizeof(ral->op_nonce));
		ral->nonce_valid = true;
	}
}

/**
 * @brief Return the active transmission's buffer where its frame is composed.
 *
 * Return the active transmission's buffer ahead of its end event where
 * the octets are no longer required for it: a protected transmission
 * whose cipher has run over the whole frame content with its nonce
 * committed, so the frame and its integrity code are composed where the
 * port transmits from and nothing of `buffer_data` is read again. A
 * plain transmission airs from `buffer_data` to its last octet and has
 * no such instant, and a run that failed composed nothing.
 *
 * Called once the event with which a command that ran the cipher
 * reports its own outcome - the schedule's ACCEPTED, or the data
 * commit's or the nonce commit's end event - has been delivered, a
 * command issued from inside it answered first, with `composed` saying
 * whether that command's own run completed the frame, so the return
 * follows the command that composed it and no other: a command issued
 * from inside that event runs no cipher over a frame already composed,
 * and returns nothing. The return is due from that run until it is
 * emitted or the transmission closes, so a cancel issued from inside
 * the event ends it with the transmission, and a transmission scheduled
 * there and composed by its own intake has emitted its own before this
 * one is read. Emitted once; from it on the transmission owns no octet
 * (rstx_ral_buffer_owned).
 *
 * @param ral The RAL instance.
 * @param composed Whether the command just reported completed the frame.
 */
static void tx_release_if_composed(struct rstx_ral *ral, bool composed)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TX_BUFFER_RELEASED,
	};

	if (!composed || !ral->tx_release_due) {
		return;
	}
	ral->tx_release_due = false;
	ral->tx_released = true;
	rstx_ral_emit(ral, &evt);
}

/**
 * @brief Release the active command's internal state.
 *
 * Release the active command's internal state: ACTIVE -> IDLE.
 * The lifecycle closes for a CLIENT at the terminal event this
 * precedes: the RAL emits nothing of its own from here, and the one
 * caller that does run here is the cipher backend the port supplies,
 * which can date this release rather than a closed lifecycle.
 *
 * A transmission's hold on its buffer ends here, before the packet is
 * let go and before the terminal event a client may inspect it from.
 * There is nothing of the body to undo: the seal read the client's
 * plaintext and wrote where the port transmits from, so the octets a
 * client wrote are the octets it reads back on every path, and one
 * CorePacket transmitted again in the next slot is enciphered from the
 * same input as the first. Nothing here can fail, which is why no
 * closing path reports anything about them. Nor is there a length to
 * put back: the seal never writes `rsdu_length`, which holds the
 * length the client set for the whole lifecycle.
 *
 * @param ral The RAL instance.
 */
static void close_active(struct rstx_ral *ral)
{
	ral->state = RSTX_RAL_STATE_IDLE;
	ral->refusal = RSTX_RAL_SUCCESS;
	ral->tx_release_due = false;
	ral->tx_released = false;
	ral->rx_awaiting = false;
	/* Data events a reception held back for its nonce are not emitted
	 * after it closes: their range was never made plain, and nothing
	 * of the reception follows its end event. */
	ral->rx_deferring = false;
	ral->rx_reveal_spent = false;
	rstx_ral_crypto_close(ral);
	ral->active_packet = NULL;
}

/**
 * @brief Abort the armed or running radio operation.
 *
 * Abort the armed or running radio operation. The barrier drops any
 * outcome callback the port raises synchronously from op_abort(): after
 * a decided abort, only the caller-chosen terminal event may close the
 * lifecycle (ral-execution-service.md cancel note).
 *
 * @param ral The RAL instance.
 */
static void abort_op(struct rstx_ral *ral)
{
	ral->cancel_pending = true;
	ral->port->ops->op_abort(ral->port);
	ral->cancel_pending = false;
}

/**
 * @brief End the active transmission whose cipher failed at a command.
 *
 * A run of the active transmission's cipher that a commit issued has
 * failed, so the RAL aborts the scheduled or ongoing transmission at
 * once: the radio is disarmed, or stopped where it has started, and the
 * failure is held in `refusal`, and the transmission ends
 * ERROR_ENCRYPTION_FAILED once the command's own event has been
 * delivered. A cipher that fails before the first RSDU octet is on air
 * leaves no RSDU octet transmitted; the port transmits from storage the
 * failed run left unfinished, and the abort ends its operation.
 *
 * @param ral The RAL instance.
 * @param seal The failed run's status.
 * @return @p seal, the status the command ends the transmission with
 *         after its own event.
 */
static enum rstx_ral_status tx_cipher_failed(struct rstx_ral *ral,
					     enum rstx_ral_status seal)
{
	abort_op(ral);
	ral->refusal = seal;
	return seal;
}

/**
 * @brief The stored transmit calibration.
 *
 * The stored transmit calibration, the unsigned term the transmit
 * intake bound carries: the port starts the transmission that much
 * earlier where it arms, so the bound that admits a target has to
 * account for it too. A port serving no such attribute applies none,
 * so the term is zero where the read is refused, whatever the
 * refusing reader wrote.
 *
 * @param ral The RAL instance.
 * @return The port's transmit offset, or 0 where it serves none.
 */
static uint32_t tx_calibration(const struct rstx_ral *ral)
{
	const struct rstx_ral_port *port = ral->port;
	rstx_ral_conf_value_t value = 0;

	if (port->ops->conf_read == NULL ||
	    port->ops->conf_read(port, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
				 &value) != 0) {
		return 0;
	}
	return value;
}

/**
 * @brief The lead a schedule's target must lie ahead of now.
 *
 * Intake timing rule for both schedule commands: the target instant
 * must lie at or beyond now + min_schedule_lead, wraparound-safe ("too
 * close in the future" bound), the transmit lead increased by the
 * calibration the port will apply at the arm - a stored transmit offset
 * starts the transmission earlier and lengthens the lead a command must
 * give by exactly its value - and the receive command carries no such
 * term. The bound never drops below one tick, so a target not strictly
 * ahead of this sample is refused even where the port declares no lead:
 * "in the past" is the signed difference over the counter's width from
 * this one sample of now, so a target half a period or more ahead is
 * computed as in the past and refused with the rest (the far half of
 * the bound).
 *
 * @param ral The RAL instance.
 * @param calibration The transmit calibration, 0 for a reception.
 * @return The lead in ticks, at least 1.
 */
static rstx_ral_instant_diff_t intake_lead(const struct rstx_ral *ral,
					   uint32_t calibration)
{
	const struct rstx_ral_port *port = ral->port;
	rstx_ral_instant_diff_t bound =
		(rstx_ral_instant_diff_t)port->min_schedule_lead + calibration;

	if (bound < 1) {
		bound = 1;
	}
	return bound;
}

/**
 * @brief Whether a schedule's target meets the intake timing rule.
 *
 * @param ral The RAL instance.
 * @param target The target instant.
 * @param calibration The transmit calibration, 0 for a reception.
 * @return True where the target lies at least the intake lead ahead of now.
 */
static bool schedule_target_ok(const struct rstx_ral *ral,
			       rstx_ral_instant_t target, uint32_t calibration)
{
	const struct rstx_ral_port *port = ral->port;
	rstx_ral_instant_t now = port->ops->time_now(port);
	rstx_ral_instant_diff_t diff =
		rstx_ral_compute_diff(now, target, port->tick_counter_width);

	/* A count of the counter lost places no target, so the second
	 * condition rejects every one. */
	if (port->ops->time_lost != NULL && port->ops->time_lost(port)) {
		return false;
	}
	return diff >= intake_lead(ral, calibration);
}

/*
 * The lead the transmit intake above admits a target against, served
 * without an event so a layer placing a transmission after an operation
 * of its own can leave it that much room. It is the intake's own
 * arithmetic rather than a second statement of it, so the figure a
 * caller reserves is the one the check applies.
 */
uint64_t rstx_ral_tx_schedule_lead(const struct rstx_ral *ral)
{
	/* The port's reader is called while no operation is active, as its
	 * contract states (`conf_read`, ral_port.h); while one is, the
	 * calibration is the one read at that operation's intake, which no
	 * Set can have changed since, a Set being refused while an
	 * operation is active. */
	uint32_t calibration = rstx_ral_has_active(ral) ?
			       ral->tx_calibration : tx_calibration(ral);
	rstx_ral_instant_diff_t lead = intake_lead(ral, calibration);

	/* Both terms are 32-bit, so the whole sum fits the result: a
	 * stored offset near the top of its range is served as the lead
	 * the intake applies, which a counter as wide as the 64 bits
	 * both ports declare can be asked to clear. */
	return (uint64_t)lead;
}

/*
 * Nothing about the window or the frame deadline is refused beyond
 * `rx_min_at`'s own rules. `rx_max_at` takes `RalInstant`'s whole range:
 * the window ends at the first instant at or after `rx_min_at` carrying
 * that value, so every span is a window, the zero span included.
 * `frame_timeout` takes the same range, every value an unsigned duration
 * from the window's end. A port computes the detection and frame
 * deadlines in time extended over the operation rather than as signed
 * differences that half a period would invert.
 */
/**
 * @brief Record the positions a reception lists as a map.
 *
 * The positions a reception lists, recorded as a map and held to the
 * parameter's Valid Range - "Unique non-negative octet indexes, each
 * lower than the `packet`'s `rsdu_length`": the `rsdu_length` read is
 * the `packet`'s field as it stands at intake, which the client sets
 * before it issues the command, and a position at or past it, or one
 * listed twice, is rejection item 5. A position the field admits is
 * recorded whether or not a reception can reach it: one at or past the
 * length the partition was declared at names no octet a reception
 * delivers, since a longer frame is refused, and the readable range
 * bounds every data event, so it is owed no event. A field written past every position the map holds admits
 * positions no PHY carries; those are held to the set's uniqueness and
 * carried in no map, which costs a search only where the field is that
 * long. An index of this binding is unsigned, so every one is
 * non-negative. Any number of positions is carried; the map is built in
 * the caller's frame so a refused set leaves the active reception's
 * record alone.
 *
 * @param params The reception's parameters.
 * @param map Set to the map of the listed positions.
 * @return False where the list is outside the parameter's Valid Range.
 */
static bool rx_triggers_take(const struct rstx_ral_rx_params *params,
			     uint8_t map[RSTX_RAL_RSDU_POSITIONS / RSTX_RAL_TRIGGER_MAP_BITS])
{
	const uint16_t bound = params->packet->rsdu_length;

	memset(map, 0, RSTX_RAL_RSDU_POSITIONS / RSTX_RAL_TRIGGER_MAP_BITS);
	if (params->rsdu_trigger_count != 0U &&
	    params->rsdu_trigger_indexes == NULL) {
		return false;
	}
	for (uint16_t i = 0; i < params->rsdu_trigger_count; i++) {
		uint16_t idx = params->rsdu_trigger_indexes[i];
		uint8_t bit = (uint8_t)(1U << (idx % RSTX_RAL_TRIGGER_MAP_BITS));

		if (idx >= bound) {
			return false;
		}
		if (idx >= RSTX_RAL_RSDU_POSITIONS) {
			for (uint16_t j = 0; j < i; j++) {
				if (params->rsdu_trigger_indexes[j] == idx) {
					return false;
				}
			}
			continue;
		}
		if ((map[idx / RSTX_RAL_TRIGGER_MAP_BITS] & bit) != 0U) {
			return false;
		}
		map[idx / RSTX_RAL_TRIGGER_MAP_BITS] |= bit;
	}
	return true;
}

/**
 * @brief The length rejection item 4 of Rx_Schedule bounds.
 *
 * The `packet`'s `rsdu_length` as the client set it before the command,
 * capped at the RSDU the buffer holds, `buffer_size` less
 * `bufferSpaceMargin` (rstx_ral_buffer_space_margin), which every
 * buffer meets (`Buffer_Create` refuses one below the margin).
 *
 * @param ral The RAL instance.
 * @param packet The reception's PacketBuffer.
 * @return The smaller of the field and the RSDU the buffer holds.
 */
static uint32_t rx_intake_length(const struct rstx_ral *ral,
				 const struct rstx_ral_packet_buffer *packet)
{
	const uint32_t margin = rstx_ral_buffer_space_margin(ral);
	const uint32_t holds = (packet->buffer_size > margin) ?
		(uint32_t)packet->buffer_size - margin : 0U;

	return (packet->rsdu_length < holds) ? packet->rsdu_length : holds;
}

/**
 * @brief Whether the port's initial receive offset fits the detection
 *        interval served.
 *
 * @param port The RAL port descriptor, its operation initialised.
 * @return False where the port serves a phyRxRmarkerOffset whose sum with
 *         its detection interval phyDetectionInterval cannot carry.
 */
static bool init_rx_offset_fits(const struct rstx_ral_port *port)
{
	rstx_ral_conf_value_t offset;

	return port->ops->conf_read == NULL ||
	       port->ops->conf_read(port, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
				    &offset) != 0 ||
	       (uint64_t)port->rx_detect_ticks + offset <= (uint64_t)UINT32_MAX;
}

/* Called from the RADIO ISR, which must chain its next checkpoint
 * within an octet's airtime, so an empty map octet is passed in one
 * step rather than bit by bit. */
uint16_t rstx_ral_port_rx_trigger_next(const struct rstx_ral *ral,
				       uint16_t from)
{
	uint16_t idx = from;

	while (idx < RSTX_RAL_RSDU_POSITIONS) {
		uint8_t bits = (uint8_t)(ral->rx_trigger_map[idx / RSTX_RAL_TRIGGER_MAP_BITS] >>
					 (idx % RSTX_RAL_TRIGGER_MAP_BITS));

		if (bits != 0U) {
			while ((bits & 1U) == 0U) {
				bits >>= 1;
				idx++;
			}
			return idx;
		}
		idx = (uint16_t)((idx / RSTX_RAL_TRIGGER_MAP_BITS + 1U) * RSTX_RAL_TRIGGER_MAP_BITS);
	}
	return RSTX_RAL_RSDU_POSITIONS;
}

int rstx_ral_init(struct rstx_ral *ral, const struct rstx_ral_port *port,
		  rstx_ral_event_cb_t event_cb, void *user_data)
{
	if (ral == NULL || port == NULL || port->ops == NULL ||
	    event_cb == NULL) {
		return -1;
	}

	/* The counter width is a bind-time contract: a counter's instants
	 * are carried as a RalInstant, which this binding binds to 64
	 * bits, so a wider counter is one no instant could hold, and a
	 * width of 0 is not a counter at all - compute_diff can express
	 * no difference there. Refusing here is what lets every layer
	 * above take the width as given. */
	if (port->tick_counter_width == 0U ||
	    port->tick_counter_width > RSTX_RAL_INSTANT_BITS) {
		return -1;
	}

	/* Where the RSDU starts and what a caller must ADD to an RSDU to
	 * size a buffer are two declarations of one port, and the second
	 * bounds the first. `Buffer_Create`'s own floor is
	 * `buffer_size >= bufferSpaceMargin`, and what makes that floor
	 * mean room for an RSDU of no octets is this relation: a port
	 * declaring an offset past its margin gets a buffer accepted whose
	 * RSDU starts past its end, so the RAL would confirm a size the caller
	 * sized by the attribute this service told it to size by. Refused
	 * here, where the contradiction is the descriptor's; every later
	 * refusal reads to the client as its own arithmetic. */
	if (port->rsdu_offset > port->buffer_space_margin) {
		return -1;
	}
	/* The margin this RAL serves is the port's figure plus the MIC's
	 * share where a cipher backend is bound
	 * (rstx_ral_buffer_space_margin), and it has the attribute's
	 * width: a port figure leaving no room for that share declares a
	 * total no served value states, and refused here it is never
	 * served wrapped below the offset it bounds. */
	if (port->crypto != NULL &&
	    port->buffer_space_margin > UINT16_MAX - RSTX_RAL_MIC_SIZE_LARGEST) {
		return -1;
	}
	/* The RAL records a reception's trigger positions as a map of
	 * RSTX_RAL_RSDU_POSITIONS, so it carries every subset of the
	 * positions an RSDU can have only for a port whose RSDU fits that
	 * map; a larger declaration is refused where it is made. */
	if (port->rsdu_max_length > RSTX_RAL_RSDU_POSITIONS) {
		return -1;
	}

	memset(ral, 0, sizeof(*ral));
	ral->port = port;
	ral->event_cb = event_cb;
	ral->user_data = user_data;
	ral->state = RSTX_RAL_STATE_SLEEP;
	/* "On a RAL that has a cipher, it reads 4 until written"; the
	 * service answers 0 for it where no cipher is bound. */
	ral->mic_size = RSTX_RAL_MIC_SIZE_INITIAL;

	if (port->ops->init != NULL) {
		int err = port->ops->init(port, ral);

		if (err != 0) {
			return err;
		}
	}
	/* phyDetectionInterval serves the port's interval increased by the
	 * stored receive offset, which a Set past what the attribute
	 * carries is refused (rstx_ral_conf_set); an initial offset the
	 * port holds is held to the same sum here, where the contradiction
	 * is the port's, so the interval is never served wrapped. It is
	 * read through the port, which holds it only once initialised, so
	 * this is the one refusal made after the port's init: the port is
	 * then bound to this instance, which is unusable, and a client
	 * initialises again with a smaller offset. The nRF52 port refuses
	 * the same calibration in its own init, before it touches anything
	 * (nrf52_port_init). */
	if (!init_rx_offset_fits(port)) {
		return -1;
	}

	/*
	 * An instance starts with no key installed, and the backend is
	 * the port's rather than the instance's: a key an earlier
	 * instance over the same port installed is set to zero here, so
	 * no copy of it outlives the instance that held it.
	 */
	rstx_ral_crypto_reset_key(ral);

	return 0;
}

int rstx_ral_rx_schedule(struct rstx_ral *ral,
			 const struct rstx_ral_rx_params *params)
{
	const struct rstx_ral_port *port = ral->port;
	bool nonce_attempt = nonce_begin(ral);
	uint8_t trig_map[RSTX_RAL_RSDU_POSITIONS / RSTX_RAL_TRIGGER_MAP_BITS];

	if (!nonce_attempt || params == NULL || params->packet == NULL) {
		goto reject;
	}
	/* A `packet` that is no live instance of this RAL - another RAL's
	 * instance, or one deleted - is refused as the Buffer Manager's
	 * commands refuse it. */
	if (!rstx_ral_buffer_live(ral, params->packet) ||
	    params->packet->buffer_data == NULL) {
		goto reject;
	}
	/* The transmit calibration as the port holds it, read while no
	 * operation is active, for the lead query to serve while this one
	 * is. */
	ral->tx_calibration = tx_calibration(ral);
	/*
	 * Rejection item 3: a reception names a buffer whose partition was
	 * declared, on every RAL, an unsecured buffer included - the
	 * declaration is what an unsecured buffer is, and omitting it
	 * yields none.
	 */
	if (!params->packet->region_configured) {
		goto reject;
	}
	/*
	 * Rejection item 4, the receive twin of the transmit one: the
	 * `packet`'s `rsdu_length`, together with the MIC of `micSize`
	 * octets a protected frame carries behind it, may not exceed the
	 * PHY's maximum. The length is the field as the client set it
	 * before the command, which item 5 reads too, capped at the RSDU
	 * the buffer holds - `buffer_size` less `bufferSpaceMargin`, the
	 * bound Buffer_Configure_Regions holds a declaration to - since no
	 * reception delivers past it. Whether the partition is protected
	 * is the declaration's, as the reception is measured against the
	 * declared length (rx_length_refused).
	 */
	if (rx_intake_length(ral, params->packet) +
	    rstx_ral_port_mic_len(ral, params->packet) >
	    port->rsdu_max_length) {
		goto reject;
	}
	if (!rx_triggers_take(params, trig_map)) {
		goto reject;
	}
	if (!schedule_target_ok(ral, params->rx_min_at, 0)) {
		goto reject;
	}
	/*
	 * The first item of the protected list: a reception whose
	 * partition is protected is rejected at intake while no key is
	 * installed, as for the conditions above, and one whose partition
	 * is not needs no key.
	 */
	if (rstx_ral_port_secured(params->packet) &&
	    !rstx_ral_crypto_armed(ral)) {
		goto reject;
	}

	ral->state = RSTX_RAL_STATE_ACTIVE;
	ral->active_cmd = RSTX_RAL_CMD_RX_SCHEDULE;
	ral->active_packet = params->packet;
	/* The partition the frame is measured against and delivered into,
	 * which the range commands read for this buffer until the terminal
	 * event. */
	rstx_ral_buffer_rx_record(ral, params->packet);
	/* All of buffer_data is the RAL's from here until the terminal
	 * event, and nothing has been reported ready yet
	 * (ral-buffer-manager-service.md "Ownership of Buffer Data"). */
	ral->rx_available_until = 0U;
	ral->rx_params = *params;
	/* The set lives on as the RAL's map; the caller's list is read
	 * nowhere after this call returns. */
	ral->rx_params.rsdu_trigger_indexes = NULL;
	ral->rx_params.rsdu_trigger_count = 0U;
	memcpy(ral->rx_trigger_map, trig_map, sizeof(ral->rx_trigger_map));
	/* Referenced and not read: the memory is the caller's until the
	 * nonce is committed. */
	ral->nonce_ref = params->nonce;

	/*
	 * The second item of the protected list: a protected reception whose
	 * `nonce` is undefined - a null reference in this binding - ends
	 * ERROR_NONCE_REQUIRED, and it ends at once, after ACCEPTED and before
	 * the command returns, with nothing armed: no later command can supply
	 * the parameter, so a frame received for it could never be checked. A
	 * cancel from inside ACCEPTED closes it CANCELLED and clears
	 * `refusal`, which is what the check after the emission reads, so
	 * ERROR_NONCE_REQUIRED is then not emitted; a reception over the
	 * unsecured partition is not refused for want of a nonce it does not
	 * use.
	 */
	if (rstx_ral_port_secured(params->packet) && params->nonce == NULL) {
		ral->refusal = RSTX_RAL_ERROR_NONCE_REQUIRED;
		emit_command_status(ral, RSTX_RAL_CMD_RX_SCHEDULE,
				    RSTX_RAL_ACCEPTED);
		if (ral->refusal == RSTX_RAL_ERROR_NONCE_REQUIRED) {
			close_active(ral);
			nonce_release(ral);
			emit_rx_end(ral, RSTX_RAL_ERROR_NONCE_REQUIRED, 0);
		}
		return rstx_ral_status_ret(RSTX_RAL_ACCEPTED);
	}
	/*
	 * Otherwise a nonce committed with the command is committed here,
	 * before the arm and before ACCEPTED, so it is committed for the
	 * whole of the lifecycle a client can reach; one to be committed
	 * through the command is not, and nothing is used under it until it
	 * is.
	 */
	if (params->nonce_implicit_commit) {
		nonce_commit_read(ral);
	}

	/*
	 * Arm the radio operation BEFORE emitting ACCEPTED: the upper
	 * layer may issue rstx_ral_cancel() from inside the synchronous
	 * ACCEPTED callback, and a cancel of an ACTIVE command aborts its
	 * operation, so the operation has to be armed by then. An arm
	 * failure (e.g. the target was missed between intake validation
	 * and the arm on hardware) is the target too close to arm,
	 * rejected at intake: no lifecycle was opened, so RxEnd's closed
	 * status range (which has no FAILURE value) is never violated.
	 */
	if (port->ops->rx_arm(port, params->packet, &ral->rx_params) != 0) {
		close_active(ral);
		goto reject;
	}
	emit_command_status(ral, RSTX_RAL_CMD_RX_SCHEDULE, RSTX_RAL_ACCEPTED);
	return rstx_ral_status_ret(RSTX_RAL_ACCEPTED);

reject:
	if (nonce_attempt) {
		nonce_release(ral);
	}
	emit_command_status(ral, RSTX_RAL_CMD_RX_SCHEDULE, RSTX_RAL_REJECTED);
	return rstx_ral_status_ret(RSTX_RAL_REJECTED);
}

int rstx_ral_tx_schedule(struct rstx_ral *ral,
			 const struct rstx_ral_tx_params *params)
{
	const struct rstx_ral_port *port = ral->port;
	const struct rstx_ral_packet_buffer *packet;
	enum rstx_ral_status refusal;
	bool composed = false;
	bool nonce_attempt = nonce_begin(ral);

	if (!nonce_attempt || params == NULL ||
	    params->packet == NULL) {
		goto reject;
	}
	/* The membership the reception's intake holds its `packet` to. */
	if (!rstx_ral_buffer_live(ral, params->packet)) {
		goto reject;
	}
	/* The calibration the intake bound below applies, read while no
	 * operation is active and kept for the lead query. */
	ral->tx_calibration = tx_calibration(ral);
	packet = params->packet;
	/*
	 * Rejection item 3: a transmission names a buffer whose partition
	 * was declared, on every RAL, an unsecured buffer included.
	 */
	if (!packet->region_configured) {
		goto reject;
	}
	/*
	 * Rejection item 4: `rsdu_length` and, for a protected partition,
	 * the MIC of `micSize` octets the port airs after it, may not exceed
	 * `rsduMaxLength`, on every PHY.
	 * `micSize` cannot change while the RAL is ACTIVE,
	 * so this is the length the port arms for and the seal produces.
	 * Rejection item 6 bounds the same length by the octets
	 * `buffer_data` holds from the `rsdu` reference on: the tailroom
	 * is where a MIC can be accommodated, so a protected RSDU leaves
	 * `micSize` octets of it, although this RAL's seal writes the MIC
	 * where the port transmits from rather than into `buffer_data`.
	 * A protected RSDU no longer than its declaration leaves that much
	 * while `buffer_size` stands as the declaration was sized against;
	 * the MIC term decides where a client has written the field lower
	 * since.
	 */
	if (packet->buffer_data == NULL ||
	    (uint32_t)packet->rsdu_length +
	    rstx_ral_port_mic_len(ral, packet) > port->rsdu_max_length ||
	    (uint32_t)packet->rsdu_length + rstx_ral_port_mic_len(ral, packet) >
	    rstx_ral_rsdu_room(packet)) {
		goto reject;
	}
	/*
	 * Rejection item 7: a protected partition gives a protection class
	 * to the octets it was declared over and to no others, so a
	 * `rsdu_length` written past the declared one would put octets on
	 * air in no declared region, enciphered and authenticated by a
	 * cipher that covers the frame content to its end. The receive
	 * twin refuses a frame longer than the declaration. An unprotected
	 * partition sends every octet in the clear, so its frame may run
	 * past the declaration.
	 */
	if (rstx_ral_port_secured(packet) &&
	    packet->rsdu_length > packet->partition_rsdu_len) {
		goto reject;
	}
	if (!schedule_target_ok(ral, params->tx_at, ral->tx_calibration)) {
		goto reject;
	}
	/*
	 * The first item of the protected list: a transmission whose
	 * partition is protected is rejected at intake while no key is
	 * installed, and one whose partition is not needs no key.
	 */
	if (rstx_ral_port_secured(packet) && !rstx_ral_crypto_armed(ral)) {
		goto reject;
	}

	ral->active_cmd = RSTX_RAL_CMD_TX_SCHEDULE;
	ral->active_packet = params->packet;
	/*
	 * The transmission's own record of its buffer, as the rejection list
	 * just judged it. The Buffer Manager still accepts a declaration for
	 * the buffer until its first commit, an operation owning only what it
	 * has committed, and that declaration sets the client's fields; the
	 * transmission is protected according to the partition declared
	 * before the command was issued, so everything that serves it from
	 * here on - the port, the cipher, the commit's translation, the late
	 * status - reads this record and not the client's instance, and so
	 * does a `rsdu_length` the client writes into its instance meanwhile,
	 * directly or by a declaration at another length, which leaves the
	 * command unspecified and which this RAL answers with the length it
	 * accepted. Ownership and the delete refusal still name the client's
	 * instance through `active_packet`.
	 */
	ral->tx_packet = *packet;
	packet = &ral->tx_packet;
	/*
	 * The commit position at acceptance: 0, or `C` - every RSDU octet -
	 * where the packet is committed with the command. Set before the arm, which a port that arms each
	 * octet's deadline in hardware reads it at (`tx_arm`).
	 */
	ral->commit_pos = params->packet_implicit_commit ?
			  rstx_ral_frame_content_len(ral, packet) : (uint16_t)0;
	/* Referenced and not read: the memory is the caller's until the
	 * nonce is committed. */
	ral->nonce_ref = params->nonce;

	/*
	 * The second item of the protected list: a protected transmission
	 * whose `nonce` is undefined - a null reference in this binding -
	 * ends ERROR_NONCE_REQUIRED, and it ends at once, after ACCEPTED
	 * and before the command returns, with nothing armed: no later
	 * command can supply the parameter. Otherwise a nonce committed
	 * with the command is committed here.
	 *
	 * Then the transmission is armed - before emitting ACCEPTED, an arm
	 * failure rejecting at intake (see rx_schedule above) - and only
	 * then does the intake run the cipher over what came with the
	 * command: the clear octets of a frame content committed with it,
	 * and, where the nonce is committed with it too, the cipher over
	 * that frame content - the whole frame under
	 * `packet_implicit_commit`, which says the content was committed
	 * immediately, and only the integrity code's first block where the
	 * content is to be committed explicitly. Armed FIRST, because the
	 * cipher takes time and the arm is due at the instant the target
	 * leaves it: a cipher ahead of the arm would spend the lead the
	 * schedule gave, and a transmission given exactly the lead the
	 * transmit intake requires - with no transmit calibration stored,
	 * `radioSchedulingLead`, the lead the attribute states for every
	 * partition - would be refused for the size of its frame. The cipher
	 * runs while the transmission is ACTIVE, before its ramp-up, and the port puts on air
	 * only what it holds final where it transmits from, so the cipher
	 * may still be running when the radio starts. What is still to be
	 * committed is enciphered by the command that commits it.
	 *
	 * The cipher writes nothing the client owns, `rsdu_length` included:
	 * the field is the final RSDU length the client set before issuing
	 * this command, and the MIC the port airs after it is not counted in
	 * it.
	 *
	 * A transmission ending here - its nonce required, or a cipher that
	 * could not run - is one the RAL accepted and may not put on air:
	 * what was armed for it is aborted before anything else, it reports
	 * ACCEPTED and - unless the client cancelled it from inside that
	 * status - ends at once with that status, so its lifecycle has the
	 * one closing event every accepted command has. A cancel from
	 * inside ACCEPTED closes it CANCELLED and clears `refusal`, and so
	 * does a nested schedule's own closing, which is what the check
	 * after the emission reads; the refusal's status is then not
	 * emitted. The intake's run of the cipher precedes the radio's start
	 * - the arm only arms, and its target lies at least the scheduling
	 * lead ahead - so a cipher failing here is the snapshot's failure,
	 * with nothing of the RSDU on air.
	 */
	if (rstx_ral_port_secured(packet) && params->nonce == NULL) {
		refusal = RSTX_RAL_ERROR_NONCE_REQUIRED;
	} else {
		if (params->nonce_implicit_commit) {
			nonce_commit_read(ral);
		}
		ral->state = RSTX_RAL_STATE_ACTIVE;
		if (port->ops->tx_arm(port, packet,
				      params->tx_at) != 0) {
			close_active(ral);
			goto reject;
		}
		refusal = rstx_ral_crypto_seal(ral, &composed);
		if (refusal != RSTX_RAL_SUCCESS) {
			abort_op(ral);
		}
	}
	if (refusal != RSTX_RAL_SUCCESS) {
		close_active(ral);
		ral->state = RSTX_RAL_STATE_ACTIVE;
		ral->active_packet = params->packet;
		ral->refusal = refusal;
		emit_command_status(ral, RSTX_RAL_CMD_TX_SCHEDULE,
				    RSTX_RAL_ACCEPTED);
		if (ral->refusal == refusal) {
			close_active(ral);
			nonce_release(ral);
			emit_tx_end(ral, refusal);
		}
		return rstx_ral_status_ret(RSTX_RAL_ACCEPTED);
	}

	emit_command_status(ral, RSTX_RAL_CMD_TX_SCHEDULE, RSTX_RAL_ACCEPTED);
	/* Both inputs came with the command: the intake's run of the cipher
	 * composed the whole frame, and the buffer goes back once the
	 * acceptance has been delivered. */
	tx_release_if_composed(ral, composed);
	return rstx_ral_status_ret(RSTX_RAL_ACCEPTED);

reject:
	if (nonce_attempt) {
		nonce_release(ral);
	}
	emit_command_status(ral, RSTX_RAL_CMD_TX_SCHEDULE, RSTX_RAL_REJECTED);
	return rstx_ral_status_ret(RSTX_RAL_REJECTED);
}

/**
 * @brief Translate a data commit's target into an offset into the RSDU.
 *
 * The target position `t` of a data commit, and whether `until` lies
 * inside its valid range. Under `ABSOLUTE` `t = until`, and `until`
 * ranges over `[0, rsdu_length]`; under a region value it ranges over
 * `[0, S]`, `S` the configured size of the named region, and `t` is
 * `until` plus the sizes of the regions ahead of it, translated through,
 * and `S` read from, the same regions the range commands translate
 * through, as they stood when the transmission was accepted: a
 * declaration accepted since does not apply to it. A value outside the
 * enumeration names no region and leaves `until` no valid range at all.
 *
 * @param ral The RAL instance.
 * @param addressing_mode The region the target is relative to, or absolute
 *                        addressing.
 * @param until The target the command was given.
 * @param target Set to the offset into the RSDU.
 * @return False where @p until is outside its valid range or the mode names no
 *         region.
 */
static bool commit_target(const struct rstx_ral *ral,
			  enum rstx_ral_buffer_region addressing_mode,
			  uint16_t until, uint16_t *target)
{
	const struct rstx_ral_packet_buffer *pb = &ral->tx_packet;
	uint16_t base = 0U;
	uint16_t size = 0U;
	bool named = true;

	if (addressing_mode == RSTX_RAL_BUFFER_REGION_ABSOLUTE) {
		size = rstx_ral_frame_content_len(ral, pb);
	} else {
		named = rstx_ral_region_at(ral, pb, addressing_mode, &base,
					   &size);
	}
	*target = (uint16_t)(base + until);
	return named && until <= size;
}

int rstx_ral_tx_data_commit(struct rstx_ral *ral,
			    enum rstx_ral_buffer_region addressing_mode,
			    uint16_t until)
{
	enum rstx_ral_status status;
	enum rstx_ral_status seal = RSTX_RAL_SUCCESS;
	bool composed = false;
	uint16_t target = 0U;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TX_DATA_COMMIT_END,
	};

	/*
	 * The command's numbered conditions, taken in the order the list
	 * numbers them, the first that applies deciding the status, and
	 * none of them moving the commit position: no transmission active,
	 * `until` outside its valid range, `t < c`. The command refers to
	 * the active transmission's packet, which is the one it names: the
	 * RAL is never ACTIVE with a transmission and no
	 * packet.
	 */
	if (!rstx_ral_has_active(ral) ||
	    ral->active_cmd != RSTX_RAL_CMD_TX_SCHEDULE) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else if (!commit_target(ral, addressing_mode, until, &target)) {
		status = RSTX_RAL_ERROR_INVALID_BUFFER_RANGE;
	} else if (target < ral->commit_pos) {
		status = RSTX_RAL_ERROR_COMMIT_OUT_OF_ORDER;
	} else {
		/* `[c, t)` committed and `c = t`, before the end event
		 * reports it. With `t = c` nothing moves and nothing below
		 * changes anything: the command has no effect. */
		ral->commit_pos = target;
		status = RSTX_RAL_SUCCESS;
		/*
		 * On a protected transmission every commit that moves the
		 * position runs the cipher over the octets it committed:
		 * their clear octets go where the port transmits from, and
		 * where the nonce is committed already their encrypted
		 * octets are enciphered there and the blocks they complete
		 * absorbed into the integrity code, the commit that brings
		 * the position to `C` taking the tag; where it is not, the
		 * nonce commit runs the cipher over them. So the window
		 * between this command and the transmission is where the RAL
		 * applies security to these octets
		 * (ral-buffer-manager-service.md "Coherence and the point of
		 * commit"), and each is ready by the deadline it is judged
		 * at.
		 *
		 * The commit marks its octets and reports SUCCESS whatever
		 * the cipher decides, which is the whole of its range. A
		 * cipher that could not run is the transmission's outcome
		 * rather than the commit's: the transmission is aborted
		 * here, the cipher's status is held in `refusal` as an
		 * intake's is, and the transmission ends with it once this
		 * command's end event has been delivered
		 * (tx_cipher_failed).
		 *
		 * A transmission already holding a refusal - one whose end
		 * event is still being reported, at its acceptance or at
		 * the command whose cipher refused - is closing with it:
		 * nothing is armed for it and no commit runs its cipher, so
		 * one issued from inside those events marks its octets and
		 * nothing else, and a cancel there closes it CANCELLED with
		 * nothing to abort.
		 */
		if (ral->refusal == RSTX_RAL_SUCCESS) {
			seal = rstx_ral_crypto_seal(ral, &composed);
			if (seal != RSTX_RAL_SUCCESS) {
				seal = tx_cipher_failed(ral, seal);
			}
			if (seal == RSTX_RAL_SUCCESS &&
			    ral->port->ops->tx_commit != NULL) {
				/* Each octet is judged at its own deadline,
				 * which the port evaluates; a port arming
				 * that deadline in hardware moves it here. */
				ral->port->ops->tx_commit(ral->port,
							  ral->commit_pos);
			}
		}
	}

	evt.tx_data_commit_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	/* After the command's own end event, what its run of the cipher
	 * caused: the buffer's return where the run completed the
	 * frame, or the transmission's end where it failed - never
	 * both, a failed run having composed nothing. */
	tx_release_if_composed(ral, composed);
	if (seal != RSTX_RAL_SUCCESS && ral->refusal == seal) {
		close_active(ral);
		nonce_release(ral);
		emit_tx_end(ral, seal);
	}
	return rstx_ral_status_ret(status);
}

int rstx_ral_nonce_commit(struct rstx_ral *ral)
{
	enum rstx_ral_status status;
	enum rstx_ral_status seal = RSTX_RAL_SUCCESS;
	bool composed = false;
	bool release = false;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_NONCE_COMMIT_END,
	};

	/*
	 * The command's paragraphs in their order, the first that applies
	 * deciding: a nonce already committed - implicitly or by an earlier
	 * commit - then no scheduling command active, and SUCCESS otherwise.
	 * A nonce is committed only for the operation of the command that is
	 * active: it is not retained in committed state across commands, and
	 * `nonce_committed` is cleared only when the next schedule is taken
	 * in, so it is read only while a command is active. It fails for no
	 * other reason: a protected partition is not a condition of it, nor
	 * is a RAL that has a cipher, nor a nonce the operation was given.
	 * "Active" is the state the data commit reads.
	 */
	if (rstx_ral_has_active(ral) && ral->nonce_committed) {
		status = RSTX_RAL_ERROR_NONCE_ALREADY_COMMITTED;
	} else if (!rstx_ral_has_active(ral)) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		status = RSTX_RAL_SUCCESS;
		nonce_commit_read(ral);
		if (ral->active_cmd != RSTX_RAL_CMD_TX_SCHEDULE) {
			/*
			 * A reception whose frame arrived before this commit
			 * has been held for it, and this is the commit that
			 * releases it.
			 */
			release = ral->rx_awaiting;
		} else {
			/*
			 * The commit position at this instant: the octets
			 * before it had their pair completed by this nonce,
			 * and those after it will have theirs completed by
			 * the commit of each - which decides whose deadline
			 * a cipher outpaced by the radio has missed.
			 */
			ral->tx_nonce_pos = ral->commit_pos;
			ral->tx_nonce_explicit = true;
			/*
			 * The nonce's commit runs the cipher over everything
			 * committed before it, taking the tag where the frame
			 * content is committed in full. It reports SUCCESS
			 * whatever the cipher decides, as a data commit does:
			 * a cipher that could not run is the transmission's
			 * outcome (tx_cipher_failed): it is held in `refusal`
			 * with the transmission aborted and reported on the
			 * transmission's end event once this command's has
			 * been delivered. A transmission already closing with
			 * a refusal runs no cipher.
			 */
			if (ral->refusal == RSTX_RAL_SUCCESS &&
			    ral->active_packet != NULL) {
				seal = rstx_ral_crypto_seal(ral, &composed);
				if (seal != RSTX_RAL_SUCCESS) {
					seal = tx_cipher_failed(ral, seal);
				}
			}
		}
	}

	evt.nonce_commit_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	/* The nonce completed a frame committed in full: the buffer goes
	 * back once this command's end event has been delivered; a run
	 * that failed composed nothing and ends the transmission
	 * instead. */
	tx_release_if_composed(ral, composed);
	if (seal != RSTX_RAL_SUCCESS && ral->refusal == seal) {
		close_active(ral);
		nonce_release(ral);
		emit_tx_end(ral, seal);
	}
	/*
	 * What this commit lets a reception report comes after the commit's
	 * own end event, the order the transmission's end keeps above: the
	 * command is answered before anything it caused is reported. First
	 * the data events held back for the nonce, their ranges deciphered
	 * now, then the frame held for it, checked and concluded. A client
	 * may have cancelled the reception from inside any of those events,
	 * and the cipher may have failed on a range one of them reports,
	 * which ends the reception there; either closed it and cleared the
	 * hold, so the hold is read again rather than assumed.
	 */
	if (status == RSTX_RAL_SUCCESS &&
	    ral->active_cmd == RSTX_RAL_CMD_RX_SCHEDULE) {
		rx_release_deferred(ral);
	}
	if (release && ral->rx_awaiting) {
		ral->rx_awaiting = false;
		rx_conclude(ral, RSTX_RAL_SUCCESS, ral->rx_await_t_rx,
			    ral->rx_await_len);
	}
	return rstx_ral_status_ret(status);
}

int rstx_ral_preschedule(struct rstx_ral *ral, enum rstx_ral_cmd_id command_id,
			 rstx_ral_instant_t op_at)
{
	const struct rstx_ral_port *port = ral->port;
	enum rstx_ral_status status = RSTX_RAL_SUCCESS;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_PRESCHEDULE_END,
	};

	/* The state is judged before op_at: in SLEEP the hint is refused
	 * whatever op_at is. */
	if (ral->state == RSTX_RAL_STATE_SLEEP) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else if (rstx_ral_compute_diff(port->ops->time_now(port), op_at,
					 port->tick_counter_width) <= 0) {
		status = RSTX_RAL_ERROR_INVALID_PARAMETER;
	}

	/* The hint itself is unused, whichever command it names, one
	 * outside the parameter's range included; no state transition. */
	(void)command_id;
	evt.preschedule_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_cancel(struct rstx_ral *ral)
{
	enum rstx_ral_cmd_id active;
	struct rstx_ral_packet_buffer *packet;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CANCEL_END,
	};

	if (!rstx_ral_has_active(ral)) {
		evt.cancel_end.command_status =
			RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND;
		rstx_ral_emit(ral, &evt);
		return rstx_ral_status_ret(
			RSTX_RAL_ERROR_ACTIVE_COMMAND_NOT_FOUND);
	}

	active = ral->active_cmd;
	packet = ral->active_packet;
	/* An operation closing with a refusal has nothing armed: one ending
	 * at acceptance armed nothing, and a command whose seal could not
	 * run disarmed the radio before it reported. */
	if (ral->refusal == RSTX_RAL_SUCCESS) {
		abort_op(ral);
	}
	close_active(ral);
	nonce_release(ral);

	if (active == RSTX_RAL_CMD_TX_SCHEDULE) {
		emit_tx_end(ral, RSTX_RAL_CANCELLED);
	} else {
		/* A cancelled reception does not end SUCCESS, so what a data
		 * event deciphered of its frame goes before its end event. */
		rstx_ral_crypto_rx_erase(ral, packet);
		emit_rx_end(ral, RSTX_RAL_CANCELLED, 0);
	}

	evt.cancel_end.command_status = RSTX_RAL_SUCCESS;
	rstx_ral_emit(ral, &evt);
	return 0;
}

int rstx_ral_state_wakeup(struct rstx_ral *ral)
{
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_STATE_WAKEUP_END,
	};

	if (ral->state != RSTX_RAL_STATE_SLEEP) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else if (ral->port->ops->wakeup != NULL &&
		   ral->port->ops->wakeup(ral->port) != 0) {
		/* The radio cannot be made operational: the RAL stays in
		 * SLEEP and the end event says so. */
		status = RSTX_RAL_ERROR_WAKEUP_FAILED;
	} else {
		ral->state = RSTX_RAL_STATE_IDLE;
		status = RSTX_RAL_SUCCESS;
	}

	evt.state_wakeup_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_state_sleep(struct rstx_ral *ral)
{
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_STATE_SLEEP_END,
	};

	if (ral->state != RSTX_RAL_STATE_IDLE) {
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		/* Power saving is a permission and not an obligation ("The
		 * RAL may cause the radio hardware to enter a power-saving
		 * mode", ral-overview.md), so a radio the port keeps powered
		 * does not stop the transition. */
		if (ral->port->ops->sleep != NULL) {
			(void)ral->port->ops->sleep(ral->port);
		}
		ral->state = RSTX_RAL_STATE_SLEEP;
		status = RSTX_RAL_SUCCESS;
	}

	evt.state_sleep_end.command_status = status;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

int rstx_ral_state_get(struct rstx_ral *ral)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_STATE_GET_END,
		.state_get_end = {
			.command_status = RSTX_RAL_SUCCESS,
			.ral_state = ral->state,
		},
	};

	rstx_ral_emit(ral, &evt);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Port-to-RAL completion interface                                    */
/* ------------------------------------------------------------------ */

void rstx_ral_port_on_op_started(struct rstx_ral *ral)
{
	/*
	 * The ACTIVE state includes the ramp-up: the radio beginning it is
	 * no state transition, so the report changes nothing the RAL
	 * tracks, whether or not a decided abort raised it.
	 *
	 * Nothing of a transmission is judged here either. Each frame-content
	 * octet is judged at its own commit deadline, which the port
	 * evaluates as late as its radio allows - on a protected
	 * transmission against what the cipher has made final where it
	 * transmits from, the nonce's deadline being that of the first
	 * octet the cipher has to produce - and the port reports a miss
	 * through rstx_ral_port_on_tx_late().
	 */
	(void)ral;
}

uint16_t rstx_ral_port_tx_commit_position(const struct rstx_ral *ral)
{
	return ral->commit_pos;
}

/**
 * @brief Whether a status is in the receive end event's Valid Range.
 *
 * The Valid Ranges of the two schedule commands' end events. A port is
 * no part of the specification, so what it reports is held to them
 * rather than trusted to them: an outcome a range does not carry is
 * collapsed onto one it does.
 *
 * @param status The status a port reported.
 * @return True where the range carries it.
 */
static bool rx_end_in_range(enum rstx_ral_status status)
{
	switch (status) {
	case RSTX_RAL_SUCCESS:
	case RSTX_RAL_CANCELLED:
	case RSTX_RAL_ERROR_DETECTION_TIMEOUT:
	case RSTX_RAL_ERROR_PTA_TIMEOUT:
	case RSTX_RAL_ERROR_FRAME_TIMEOUT:
	case RSTX_RAL_ERROR_FRAME_REJECTED:
	case RSTX_RAL_ERROR_FRAME_CORRUPTED:
	case RSTX_RAL_ERROR_NONCE_REQUIRED:
	case RSTX_RAL_ERROR_NOT_AUTHENTICATED:
	case RSTX_RAL_ERROR_DECRYPTION_FAILED:
		return true;
	default:
		return false;
	}
}

/**
 * @brief Whether a status is in the transmit end event's Valid Range.
 *
 * @param status The status a port reported.
 * @return True where the range carries it.
 */
static bool tx_end_in_range(enum rstx_ral_status status)
{
	switch (status) {
	case RSTX_RAL_SUCCESS:
	case RSTX_RAL_CANCELLED:
	case RSTX_RAL_ERROR_TX_DATA_LATE:
	case RSTX_RAL_ERROR_NONCE_REQUIRED:
	case RSTX_RAL_ERROR_NONCE_LATE:
	case RSTX_RAL_ERROR_ENCRYPTION_FAILED:
		return true;
	default:
		return false;
	}
}

void rstx_ral_port_on_tx_done(struct rstx_ral *ral, enum rstx_ral_status status)
{
	if (ral->cancel_pending || !rstx_ral_has_active(ral) ||
	    ral->active_cmd != RSTX_RAL_CMD_TX_SCHEDULE) {
		return;
	}
	/* A frame that did not go on air whole at its instant, which is
	 * what the transmit range's ERROR_TX_DATA_LATE says. */
	if (!tx_end_in_range(status)) {
		status = RSTX_RAL_ERROR_TX_DATA_LATE;
	}
	close_active(ral);
	nonce_release(ral);
	emit_tx_end(ral, status);
}

/**
 * @brief The status of a transmission its port stopped late.
 *
 * The status of a transmission its port stopped with the octets from
 * `octet` up to `due_end` due and not final, holding the commit position
 * `commit_pos` when it did (rstx_ral_port_on_tx_late).
 *
 * Each due octet missed one input's deadline. One not committed missed
 * the data commit's, whether or not the nonce was committed; on a
 * protected transmission the integrity code behind the frame content is
 * committed once the whole frame content is. A committed clear octet
 * needs no nonce, and one not final was being placed by the commit that
 * committed it, so that commit was late. A committed octet the cipher
 * produces needs the nonce, and with none committed it missed the
 * nonce's deadline. With the nonce committed the cipher was outpaced,
 * which is a deadline missed by the input that completed the octet's
 * pair last: the nonce's where the octet was committed before the nonce,
 * the data commit's where it was committed after it or both came with
 * the command. Where the due octets missed both the nonce's deadline and
 * an octet's commit deadline, the status is ERROR_TX_DATA_LATE, which the
 * document states first, ahead of the protected list. Which octets are clear is the accepted
 * partition's, the one the cipher ran over.
 *
 * @param ral The RAL instance.
 * @param octet The first octet due and not final.
 * @param due_end The end of the due octets.
 * @param commit_pos The commit position when the port stopped.
 * @return ERROR_TX_DATA_LATE or ERROR_NONCE_LATE.
 */
static enum rstx_ral_status tx_late_status(const struct rstx_ral *ral,
					   uint16_t octet, uint16_t due_end,
					   uint16_t commit_pos)
{
	const struct rstx_ral_packet_buffer *pb = &ral->tx_packet;
	const uint16_t end = rstx_ral_frame_content_len(ral, pb);
	uint16_t clear;
	uint16_t from;

	/* An unprotected transmission airs from the caller's buffer, so the
	 * octets its port holds final are the committed ones and every
	 * octet it reports is decided here. */
	if (commit_pos < end && due_end > commit_pos) {
		return RSTX_RAL_ERROR_TX_DATA_LATE;
	}
	clear = (uint16_t)(pb->partition_unsecured_size +
			   pb->partition_authenticated_size);
	if (octet < clear) {
		return RSTX_RAL_ERROR_TX_DATA_LATE;
	}
	if (!ral->nonce_committed) {
		return RSTX_RAL_ERROR_NONCE_LATE;
	}
	if (due_end > end &&
	    (!ral->tx_nonce_explicit || ral->tx_nonce_pos < end)) {
		/* The integrity code was due, and the frame content's last
		 * commit came after the nonce or with it, in the command - a
		 * frame of no content being committed in full at its
		 * acceptance. */
		return RSTX_RAL_ERROR_TX_DATA_LATE;
	}
	from = (octet > ral->tx_nonce_pos) ? octet : ral->tx_nonce_pos;
	if (from < due_end && from < end) {
		/* A due octet of the encrypted region committed after the
		 * nonce. */
		return RSTX_RAL_ERROR_TX_DATA_LATE;
	}
	return RSTX_RAL_ERROR_NONCE_LATE;
}

void rstx_ral_port_on_tx_late(struct rstx_ral *ral, uint16_t octet,
			      uint16_t due_end, uint16_t commit_pos)
{
	enum rstx_ral_status status;

	if (ral->cancel_pending || !rstx_ral_has_active(ral) ||
	    ral->active_cmd != RSTX_RAL_CMD_TX_SCHEDULE) {
		return;
	}
	/*
	 * The port has stopped the radio at the octet's deadline, so
	 * nothing of the frame from that octet on is on air: the abort is
	 * done, and what is left is the end event with the deadline it
	 * missed.
	 */
	status = tx_late_status(ral, octet, due_end, commit_pos);
	close_active(ral);
	nonce_release(ral);
	emit_tx_end(ral, status);
}

void rstx_ral_port_on_time_lost(struct rstx_ral *ral)
{
	enum rstx_ral_cmd_id active;
	struct rstx_ral_packet_buffer *packet;

	if (ral->cancel_pending || !rstx_ral_has_active(ral) ||
	    ral->refusal != RSTX_RAL_SUCCESS) {
		return;
	}
	/*
	 * The port reports an operation not started, which the radio can no
	 * longer start at a requested time it cannot place: aborted as a
	 * cancel aborts it, and ended as an operation the radio can no
	 * longer start, nothing of it started later.
	 */
	active = ral->active_cmd;
	packet = ral->active_packet;
	abort_op(ral);
	close_active(ral);
	nonce_release(ral);
	if (active == RSTX_RAL_CMD_TX_SCHEDULE) {
		emit_tx_end(ral, RSTX_RAL_ERROR_TX_DATA_LATE);
	} else {
		rstx_ral_crypto_rx_erase(ral, packet);
		emit_rx_end(ral, RSTX_RAL_ERROR_DETECTION_TIMEOUT, 0);
	}
}

void rstx_ral_port_on_tx_unstarted(struct rstx_ral *ral)
{
	if (ral->cancel_pending || !rstx_ral_has_active(ral) ||
	    ral->active_cmd != RSTX_RAL_CMD_TX_SCHEDULE) {
		return;
	}
	/*
	 * The port can no longer start the transmission in time for its
	 * PTA to be on air at `tx_at`, and a late transmission is never
	 * started: nothing of the frame is on air, and the end event names
	 * the commit deadline every octet then missed.
	 */
	close_active(ral);
	nonce_release(ral);
	emit_tx_end(ral, RSTX_RAL_ERROR_TX_DATA_LATE);
}

/**
 * @brief The RSDU and MIC octets of a frame whose PHY header stated `W`.
 *
 * What a received frame of `W` octets after its PHY header carries ahead
 * of the frame check sequence octets the PHY's length field counts: the
 * RSDU and, on a protected partition, the MIC behind it. The FCS is no
 * RSDU octet (ral-overview.md "RSDU"), and a frame too short to hold it
 * is refused for its length before anything reads this.
 *
 * @param ral The RAL instance.
 * @param air_len `W`, the length the frame's PHY header stated.
 * @return `W` less the FCS octets the length field counts, or 0.
 */
static uint16_t rx_air_body(const struct rstx_ral *ral, uint16_t air_len)
{
	const uint16_t fcs = rstx_ral_psdu_fcs_len(ral);

	return (air_len > fcs) ? (uint16_t)(air_len - fcs) : 0U;
}

/**
 * @brief Conclude the active reception with its outcome.
 *
 * Conclude the active reception with the outcome its port reported: at
 * the port's report, or at the nonce commit that releases a frame held
 * for it.
 *
 * @param ral The RAL instance.
 * @param status The outcome.
 * @param t_rx The PTA the reception locked on.
 * @param rsdu_length The PSDU length on air.
 */
static void rx_conclude(struct rstx_ral *ral, enum rstx_ral_status status,
			rstx_ral_instant_t t_rx, uint16_t rsdu_length)
{
	struct rstx_ral_packet_buffer *packet = ral->active_packet;
	rstx_ral_instant_t t_rx_out = 0;

	close_active(ral);

	if (status == RSTX_RAL_SUCCESS) {
		uint16_t plain_len;

		/*
		 * The cipher runs before the terminal event, which is the
		 * instant the lifecycle closes for a client: close_active
		 * above released the internal state and emitted nothing of
		 * the RAL's own, so no client can date an instant at which
		 * the lifecycle is closed and the verification is still
		 * outstanding: the cipher backend is the one caller running
		 * there, and it issues no RAL command (`struct
		 * rstx_ral_crypto_backend`). That is what leaves the
		 * terminal event carrying a verdict rather than a promise,
		 * and the three regions plain when a client reads them from
		 * inside it.
		 */
		status = rstx_ral_crypto_verify(ral, packet,
						rx_air_body(ral, rsdu_length),
						&plain_len);
		if (status == RSTX_RAL_SUCCESS) {
			t_rx_out = rstx_ral_instant_trunc(
				t_rx, ral->port->tick_counter_width);
			/*
			 * The PacketBuffer names the RSDU's length, and a
			 * reception that delivered one sets it to the
			 * length of the received RSDU before the event that
			 * hands the buffer back, neither the tag the RAL
			 * consumed nor the FCS being part of it, and its last
			 * non-empty region is reduced by the difference
			 * between the declared and the received length.
			 */
			rstx_ral_buffer_rx_delivered(ral, packet, plain_len);
		}
	}
	/*
	 * Every other conclusion leaves `rsdu_length` and the regions as
	 * they were, and no octet it decrypted.
	 */
	if (status != RSTX_RAL_SUCCESS) {
		rstx_ral_crypto_rx_erase(ral, packet);
	}
	nonce_release(ral);
	emit_rx_end(ral, status, t_rx_out);
}

/**
 * @brief Whether a reception refuses a frame for its length.
 *
 * The lengths a reception does not accept, which end it
 * ERROR_FRAME_REJECTED: a frame too short to hold the FCS and, on a
 * protected partition, the MIC - `W` less than `M + F` - or one whose
 * received RSDU, `W - M - F`, is longer than the declared `rsdu_length`;
 * and on a protected partition a received RSDU shorter than its two
 * clear regions. `W` is the length the frame's PHY header stated, `F`
 * the FCS octets that length counts (`psdu_fcs_octets`), and `M` the
 * `micSize` a protected partition's frame carries and zero on any other
 * (rstx_ral_port_mic_len). The declared length is the one
 * `Buffer_Configure_Regions` declared, whatever a client wrote into the
 * field since (`partition_rsdu_len`).
 *
 * @param ral The RAL instance.
 * @param packet The reception's PacketBuffer.
 * @param air_len `W`, the length the frame's PHY header stated.
 * @return True where a length rule refuses the frame.
 */
static bool rx_length_refused(const struct rstx_ral *ral,
			      const struct rstx_ral_packet_buffer *packet,
			      uint16_t air_len)
{
	const uint32_t mic = rstx_ral_port_mic_len(ral, packet);
	const uint32_t fcs = rstx_ral_psdu_fcs_len(ral);
	uint32_t rsdu;

	/* The paragraph's first clause, which also keeps the subtraction
	 * below from wrapping. */
	if (air_len < mic + fcs) {
		return true;
	}
	rsdu = air_len - mic - fcs;
	if (rsdu > packet->partition_rsdu_len) {
		return true;
	}
	return rstx_ral_port_secured(packet) &&
	       rsdu < (uint32_t)packet->partition_unsecured_size +
			      packet->partition_authenticated_size;
}

void rstx_ral_port_on_rx_done(struct rstx_ral *ral, enum rstx_ral_status status,
			      rstx_ral_instant_t t_rx, uint16_t rsdu_length)
{
	if (ral->cancel_pending || !rstx_ral_has_active(ral) ||
	    ral->active_cmd != RSTX_RAL_CMD_RX_SCHEDULE || ral->rx_awaiting) {
		return;
	}

	/*
	 * A frame that ended - whole, or with a check field that failed -
	 * is measured against the declaration first: a frame a length rule
	 * refuses ends ERROR_FRAME_REJECTED whatever its check field, its
	 * authentication check or its cipher would find; and one longer
	 * than the declaration is stored no further than it, so no check
	 * field over it could be taken at all (rstx_ral_port_rx_bound).
	 */
	if ((status == RSTX_RAL_SUCCESS ||
	     status == RSTX_RAL_ERROR_FRAME_CORRUPTED) &&
	    rx_length_refused(ral, ral->active_packet, rsdu_length)) {
		status = RSTX_RAL_ERROR_FRAME_REJECTED;
	}
	/*
	 * An outcome the receive range does not carry ends the reception as
	 * one whose frame no client may read, delivering nothing.
	 */
	if (!rx_end_in_range(status)) {
		status = RSTX_RAL_ERROR_FRAME_CORRUPTED;
	}
	/*
	 * The fourth item of the protected list: the RAL uses no nonce that
	 * is not committed, and awaits the commit where it needs one,
	 * keeping the lifecycle open. It needs one only for a frame the
	 * cipher will run over: one that arrived whole, with a valid check
	 * field, of a length the reception accepts. A conclusion carrying no
	 * frame, a frame whose check field is not valid, and a frame the
	 * length rules refuse, conclude now, without waiting. The held frame
	 * is in the buffer the reception still owns, and the port has ended
	 * its operation, so the reception stays ACTIVE with nothing armed
	 * until the nonce commit releases it or a cancel ends it.
	 */
	if (status == RSTX_RAL_SUCCESS && !ral->nonce_committed &&
	    rstx_ral_port_secured(ral->active_packet)) {
		ral->rx_awaiting = true;
		ral->rx_await_t_rx = t_rx;
		ral->rx_await_len = rsdu_length;
		return;
	}
	rx_conclude(ral, status, t_rx, rsdu_length);
}

/**
 * @brief Emit the data event of a position whose range is plain.
 *
 * Emit the data event of `rsdu_index`, whose range is plain by now. The
 * event makes the RSDU range [0, rsdu_index] readable while the
 * reception still owns the rest, so the mark is raised BEFORE the event
 * is emitted: a client may call `rstx_ral_buffer_ensure_available` from
 * inside the callback, and a mark raised after the emission would refuse
 * the very range the event announced.
 *
 * @param ral The RAL instance.
 * @param rsdu_index The position the event reports.
 */
static void rx_emit_data(struct rstx_ral *ral, uint16_t rsdu_index)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_RX_DATA_AVAILABLE,
		.rx_data_available = {
			.rsdu_index = rsdu_index,
		},
	};
	uint32_t until = (uint32_t)rsdu_index + 1U;

	if (until > rstx_ral_rsdu_room(ral->active_packet)) {
		until = rstx_ral_rsdu_room(ral->active_packet);
	}
	if (until > ral->rx_available_until) {
		ral->rx_available_until = (uint16_t)until;
	}
	rstx_ral_emit(ral, &evt);
}

/**
 * @brief End the reception where its cipher failed at a data event.
 *
 * A cipher that failed deciphering a data event's range ends the
 * reception ERROR_DECRYPTION_FAILED there, the event it could not make
 * plain unemitted. The radio operation is aborted before the end event,
 * as every end other than SUCCESS is preceded by, unless the frame is
 * already held for its nonce, the port's operation having ended then;
 * and what was deciphered goes.
 *
 * @param ral The RAL instance.
 */
static void rx_cipher_failed(struct rstx_ral *ral)
{
	struct rstx_ral_packet_buffer *packet = ral->active_packet;

	if (!ral->rx_awaiting) {
		abort_op(ral);
	}
	close_active(ral);
	rstx_ral_crypto_rx_erase(ral, packet);
	nonce_release(ral);
	emit_rx_end(ral, RSTX_RAL_ERROR_DECRYPTION_FAILED, 0);
}

/**
 * @brief Settle a cipher that failed at a data event.
 *
 * A cipher that failed deciphering a data event's range, of a frame
 * whose announced length `W` the received-length rule refuses, ends
 * nothing there: the event it could not make plain is not emitted, nor
 * is any later one, and the reception runs on to its port's report,
 * where the length rule decides ERROR_FRAME_REJECTED for a frame the
 * window and the deadline admit, whether the failure fell while the
 * frame arrived or at a position a port drained after it ended. Any
 * other frame's reception ends ERROR_DECRYPTION_FAILED there.
 *
 * @param ral The RAL instance.
 * @param air_len `W`, the frame's length on air.
 */
static void rx_reveal_failed(struct rstx_ral *ral, uint16_t air_len)
{
	if (rx_length_refused(ral, ral->active_packet, air_len)) {
		ral->rx_reveal_spent = true;
		ral->rx_deferring = false;
		return;
	}
	rx_cipher_failed(ral);
}

/**
 * @brief Emit the data events a reception held back for its nonce.
 *
 * Emit the data events a reception held back for its nonce, now that it
 * is committed: every listed position from the first held back to the
 * last the port reported, each deciphered through and then emitted, in
 * order. A client may cancel the reception from inside any of them, and
 * a cipher that fails ends it, so whether the reception still holds
 * them back is read again before each.
 *
 * @param ral The RAL instance.
 */
static void rx_release_deferred(struct rstx_ral *ral)
{
	uint16_t idx;

	for (idx = rstx_ral_port_rx_trigger_next(ral, ral->rx_deferred_from);
	     ral->rx_deferring && idx <= ral->rx_deferred_to;
	     idx = rstx_ral_port_rx_trigger_next(ral, (uint16_t)(idx + 1U))) {
		if (rstx_ral_crypto_rx_reveal(ral, idx,
					      rx_air_body(ral, ral->rx_deferred_len)) !=
		    RSTX_RAL_RX_PLAIN) {
			rx_reveal_failed(ral, ral->rx_deferred_len);
			return;
		}
		rx_emit_data(ral, idx);
	}
	ral->rx_deferring = false;
}

/**
 * @brief Where the RSDU of the frame being received ends.
 *
 * The RSDU of the frame an active reception receives ends at `L`, the
 * smaller of `W - M - F`, the RSDU the reception delivers, and the
 * `rsdu_length` its partition was declared at (`rx_packet`). A position
 * at or past it is no RSDU position - an octet of the MIC or the FCS, or
 * of a frame longer than the declaration - and gets no data event.
 *
 * @param ral The RAL instance.
 * @param air_len `W`, the length the frame's PHY header stated.
 * @return The end of the received RSDU, or 0 where there is none.
 */
static uint16_t rx_content_end(const struct rstx_ral *ral, uint16_t air_len)
{
	const uint32_t mic = rstx_ral_port_mic_len(ral, ral->active_packet);
	const uint32_t body = rx_air_body(ral, air_len);
	uint32_t rsdu = (body > mic) ? body - mic : 0U;

	if (rsdu > ral->rx_packet.rsdu_length) {
		rsdu = ral->rx_packet.rsdu_length;
	}
	return (uint16_t)rsdu;
}

void rstx_ral_port_on_rx_data(struct rstx_ral *ral, uint16_t rsdu_index,
			      uint16_t rsdu_length)
{
	/* A reception holding its arrived frame for the nonce commit has
	 * no octet left to deliver: its port's operation has ended. Whether
	 * the port reported the ramp-up first is not read here. */
	if (ral->cancel_pending || ral->state != RSTX_RAL_STATE_ACTIVE ||
	    ral->active_cmd != RSTX_RAL_CMD_RX_SCHEDULE || ral->rx_awaiting) {
		return;
	}
	/* A reception whose cipher failed at a data event of a frame the
	 * length rule refuses reports no further position. */
	if (ral->rx_reveal_spent) {
		return;
	}

	/*
	 * A listed position is announced only inside the frame content of
	 * the frame being received (rx_content_end): never at its MIC or
	 * its FCS, and never past the frame content the declaration bounds,
	 * where Ensure_Available would refuse the prefix the event reports.
	 */
	if (rsdu_index >= rx_content_end(ral, rsdu_length)) {
		return;
	}

	/*
	 * The range the event reports has to be plain when it is emitted.
	 * Where it reaches the encrypted region and the nonce that
	 * deciphering it needs is not committed yet, the event is held
	 * back for the commit, and so is every later one, so the events
	 * keep their order.
	 */
	if (ral->rx_deferring) {
		ral->rx_deferred_to = rsdu_index;
		ral->rx_deferred_len = rsdu_length;
		return;
	}
	switch (rstx_ral_crypto_rx_reveal(ral, rsdu_index,
					  rx_air_body(ral, rsdu_length))) {
	case RSTX_RAL_RX_PLAIN:
		rx_emit_data(ral, rsdu_index);
		return;
	case RSTX_RAL_RX_NEEDS_NONCE:
		ral->rx_deferring = true;
		ral->rx_deferred_from = rsdu_index;
		ral->rx_deferred_to = rsdu_index;
		ral->rx_deferred_len = rsdu_length;
		return;
	case RSTX_RAL_RX_CIPHER_FAILED:
		rx_reveal_failed(ral, rsdu_length);
		return;
	}
}
