/*
 * ReadySTX ralprobe: a direct RAL client for the on-air checks the
 * protocol stack cannot make.
 *
 * The controlled fixtures exercise:
 * RAL_Rx_Data_Available, a PSDU of the advertised PHY_MAX_PSDU_LENGTH
 * against PCNF1.MAXLEN under PCNF0.CRCINC, and the receive frame
 * deadline. It binds the RAL alone - not Core, whose init takes over
 * the event sink - and runs on two boards:
 *
 *   tx.conf   transmits one frame per period, each chained from the end
 *             event of the last (nothing here owns a timer).
 *   default   listens with scan = true under a window that covers the
 *             transmitter's frames, requests trigger indexes and
 *             checks every reception against what the port owes it.
 *
 * The variants of the receive role are .conf fragments beside this file
 * (maxframe.conf, deadline-spent.conf, deadline-slack.conf); each says
 * in its own header what a good run looks like.
 *
 * overflow-rx.conf is a receive role of its own kind: every reception is
 * armed into a PacketBuffer shorter than the frames overflow-tx.conf
 * sends, and every conclusion is reported beside the instants the port's
 * clock captured for it, which is what says where this port ends such a
 * reception relative to the frame on air.
 *
 * One variant of the TRANSMIT role is here for a fourth reason, and it
 * is a bench sequence rather than a normative behavior: hop.conf makes
 * the transmitter change channel between frames, from the one instant a
 * timer-free client has for it, so that a switch gets EXECUTED on
 * hardware between two transmissions. The receiver stays put and
 * reports the sequence through the steps of the transmitter's frame
 * counter, which is what says the switch reached the air.
 *
 * aa-swap.conf is the same shape for the Bluetooth access address: the
 * transmitter writes phyBleAccessAddress from its own end event, two
 * frames per address, and the receiver stays on the served address.
 * The port keeps the radio powered and programmed beneath every armed
 * operation, so the new address reaches the air only if the port
 * applies it at the write, at the default period and at aa-near.conf's
 * 3 ms alike.
 *
 * Outside the buffer-overrun fixture, the receiver alternates two
 * PacketBuffers: one sized exactly PSDU
 * plus bufferSpaceMargin, the RAL's minimum contract, and one four
 * octets larger. BOTH must receive every frame. That pair is the
 * MAXLEN experiment - a register asking for octets a contract-sized
 * buffer does not fund rejects exactly the frames that buffer was sized
 * for - so a tight-buffer failure here is a regression in the margin or
 * in the MAXLEN arithmetic, not an open question.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <string.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <nrf52/nrf52_port.h>

#if IS_ENABLED(CONFIG_READYSTX_PROBE_OVERFLOW)
/* The overrun fixture reads what the port's radio clock captured for a
 * reception and the RADIO registers that describe its truncation, none of
 * which the RAL serves. That is bench instrumentation of this platform
 * rather than anything a RAL client does, and nothing here writes them
 * (overflow-rx.conf). */
#include <hal/nrf_radio.h>
#include <nrf52/nrf52_phy.h>
#include <nrf52/nrf52_private.h>
#endif

LOG_MODULE_REGISTER(ralprobe, CONFIG_READYSTX_LOG_LEVEL);

#define PROBE_IS_TX IS_ENABLED(CONFIG_READYSTX_PROBE_ROLE_TX)
#define PROBE_OVERFLOW IS_ENABLED(CONFIG_READYSTX_PROBE_OVERFLOW)
/* The PSDU octet carrying the frame counter. */
#define PROBE_FRAME_INDEX 0U

/* Octets the slack buffer carries beyond the RAL's minimum. */
#define PROBE_SLACK_OCTETS 4U

/* Widest buffer any PHY of this platform needs: a PSDU of up to 255
 * octets, the widest margin a port of it serves - two octets of its own
 * and, in a secured image, the 16 the RAL counts for the MIC -
 * and the slack. The sizes actually used are computed from the
 * attributes the RAL serves. */
#define PROBE_BUF_CAP (255U + 2U + 16U + PROBE_SLACK_OCTETS)

static struct rstx_ral ral;
static uint8_t buf_tight[PROBE_BUF_CAP];
#if !PROBE_OVERFLOW
static uint8_t buf_slack[PROBE_BUF_CAP];
#endif
static struct rstx_ral_packet_buffer *pkt_tight;
static struct rstx_ral_packet_buffer *pkt_slack;

/* Frame shape, resolved at start-up from the served attributes. */
static uint16_t psdu_length;
static uint16_t on_air_length;
static uint16_t phy_max_psdu;
static uint16_t space_margin;
/* The frame check sequence the bound PHY counts in the PSDU's last
 * octets, from the port: the radio computes it and the port delivers the
 * received one there, so no pattern describes those octets. */
static uint16_t psdu_fcs;

/* Command results arrive as events, not as return values. */
static rstx_ral_conf_value_t conf_value;
static bool conf_ok;
static rstx_ral_instant_t now_value;
static bool now_ok;


/*
 * The fixture's octets past the first are a function of their position
 * AND the frame counter in octet 0. Both halves matter: position, so a receiver can check any octet without holding
 * the whole frame, and the counter, so consecutive frames differ. A
 * pattern fixed per position would be satisfied by whatever the last
 * reception left in the buffer, which is exactly what this check
 * exists to catch - a trigger reported for an octet that has not
 * landed yet.
 */
static uint8_t probe_octet(uint32_t frame, uint16_t index)
{
	if (index == 0U) {
		return frame;
	}
	return (uint8_t)(0x5AU ^ (index * 7U) ^ (frame * 31U));
}

static int probe_conf_get(enum rstx_ral_conf_attr attribute, uint32_t *out)
{
	conf_ok = false;
	(void)rstx_ral_conf_get(&ral, attribute);
	if (!conf_ok) {
		return -1;
	}
	*out = conf_value;
	return 0;
}

static int probe_now(rstx_ral_instant_t *out)
{
	now_ok = false;
	(void)rstx_ral_time_instant_now(&ral);
	if (!now_ok) {
		return -1;
	}
	*out = now_value;
	return 0;
}

/*
 * The partition an image binding no cipher realises: the whole PSDU
 * plain, less a frame check sequence the PHY counts inside it.
 * A schedule on a buffer with no partition is rejected, on a RAL
 * that has a cipher as on one that has none.
 */
static __unused int probe_plain_partition(struct rstx_ral_packet_buffer *pkt,
					  uint16_t psdu)
{
	uint16_t fcs = ral.port->psdu_fcs_octets;

	if (psdu < fcs) {
		return -EINVAL;
	}
	return rstx_ral_buffer_configure_regions(&ral, pkt,
						 (uint16_t)(psdu - fcs), 0U,
						 psdu);
}

/* ------------------------------------------------------------------ */
/* Transmit role                                                       */
/* ------------------------------------------------------------------ */

#if PROBE_IS_TX

static uint32_t counter;
static uint32_t stat_tx_ok;
static uint32_t stat_tx_err;
static uint32_t tx_period_ticks;

#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
/* Where the bench sequence stands: how many frames have gone out on
 * the current channel, and which of the pair that is. */
static uint8_t hop_sent;
static bool hop_on_second;
static uint32_t stat_hops;
static uint32_t stat_hop_err;
#endif

#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
/* Frames per address. Fixed at the value hop.conf defaults to, so the
 * receiver's frame-counter steps read the same way for both fixtures. */
#define PROBE_AA_SWAP_EVERY 2U
/* The pair: the address the bound port served at start-up, and the
 * configured second one. Where the sequence stands, as for the hop. */
static uint32_t aa_swap_pair[2];
static uint8_t aa_swap_sent;
static bool aa_swap_on_second;
static uint32_t stat_aa_swaps;
static uint32_t stat_aa_swap_err;
#endif

static int probe_tx_fill(void)
{
	uint8_t *psdu = pkt_tight->psdu;

	for (uint16_t i = 0; i < psdu_length; i++) {
		psdu[i] = probe_octet((uint8_t)counter, i);
	}
	pkt_tight->psdu_length = psdu_length;
	return 0;
}


/*
 * Schedule the next transmission. In a stack with no timers a layer
 * only wakes on the end event of an action it committed, so a dropped
 * return value here is a silent stop: every rejection is reported,
 * retried with a wider lead, and said out loud if even that fails.
 */
static void probe_tx_next(void)
{
	for (unsigned int attempt = 1U; attempt <= 3U; attempt++) {
		/* An explicit commit, issued as soon as the schedule is
		 * accepted and covering every frame-content octet - the PSDU
		 * less the frame check sequence the radio computes, which
		 * needs no commit: the path a client that streams octets
		 * into a running transmission takes, with every octet
		 * committed long before its deadline, so the frame on air
		 * is the one an implicit commit airs. */
		struct rstx_ral_tx_params tx = {
			.packet = pkt_tight,
			.packet_implicit_commit = false,
		};
		rstx_ral_instant_t now;

		if (probe_now(&now) != 0) {
			LOG_ERR("radio time unavailable");
			return;
		}
		if (probe_tx_fill() != 0) {
			LOG_ERR("STALLED: plaintext write refused");
			return;
		}
		tx.tx_at = now + (rstx_ral_instant_t)tx_period_ticks * attempt;
		if (rstx_ral_tx_schedule(&ral, &tx) == 0) {
			/* A refused commit leaves the transmission to end
			 * ERROR_TX_DATA_LATE at its first octet's deadline,
			 * which the end event counts and answers. */
			if (rstx_ral_tx_data_commit(
				    &ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				    (uint16_t)(pkt_tight->psdu_length -
					       psdu_fcs)) != 0) {
				LOG_ERR("tx commit refused");
			}
			return;
		}
		stat_tx_err++;
	}
	LOG_ERR("STALLED: nothing could be scheduled (tx=%u err=%u)",
		stat_tx_ok, stat_tx_err);
}

#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
/*
 * Move the bench sequence on, from inside the end event of the
 * transmission that just finished. That instant is the whole of the
 * reachable behavior: the Configuration Service refuses a write while
 * the RAL is PENDING or RUNNING, which is exactly the span an accepted
 * operation occupies, and the RAL has already returned to IDLE when it
 * emits a schedule command's end event. A client that waited for this
 * callback to return would find the next frame armed and the write
 * refused.
 *
 * The pair of channels is a bench sequence and not a proposal: no layer
 * of the specification owns one.
 */
static void probe_hop(void)
{
	bool next;
	uint32_t channel;
	int err;

	if (hop_sent + 1U < CONFIG_READYSTX_PROBE_HOP_EVERY) {
		hop_sent++;
		return;
	}

	next = !hop_on_second;
	channel = next ? CONFIG_READYSTX_PROBE_HOP_CHANNEL :
			 CONFIG_READYSTX_PROBE_CHANNEL;
	err = rstx_ral_conf_set(&ral, RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				channel);
	if (err != 0) {
		/*
		 * The refusal this write is placed to avoid, and it has
		 * to be loud: a sequence that silently stopped moving
		 * produces the same console as a radio that ignores the
		 * attribute. The state is left where it was, so the next
		 * end event tries the same step again.
		 */
		stat_hop_err++;
		LOG_ERR("channel %u refused (%d) after %u frames", channel,
			err, stat_tx_ok);
		return;
	}
	hop_on_second = next;
	hop_sent = 0;
	stat_hops++;
}
#endif /* CONFIG_READYSTX_PROBE_HOP */

#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
/*
 * Move the address sequence on, from inside the end event of the
 * transmission that just finished: the instant probe_hop writes from,
 * and for its reason. probe_tx_next arms the next frame right after
 * this returns, so that frame is the next operation the write has to
 * reach. No radio setup lies between the two at any period: the port
 * keeps the radio powered and programmed beneath every armed
 * operation.
 */
static void probe_aa_swap(void)
{
	bool next;
	uint32_t address;
	int err;

	if (aa_swap_sent + 1U < PROBE_AA_SWAP_EVERY) {
		aa_swap_sent++;
		return;
	}

	next = !aa_swap_on_second;
	address = aa_swap_pair[next ? 1 : 0];
	err = rstx_ral_conf_set(&ral, RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
				address);
	if (err != 0) {
		/* As loud as a refused hop, for the same reason: a sequence
		 * that stopped moving reads on the receiver exactly like a
		 * port that never applied it. The step is retried at the
		 * next end event. */
		stat_aa_swap_err++;
		LOG_ERR("access address %08x refused (%d) after %u frames",
			address, err, stat_tx_ok);
		return;
	}
	aa_swap_on_second = next;
	aa_swap_sent = 0;
	stat_aa_swaps++;
}
#endif /* CONFIG_READYSTX_PROBE_AA_SWAP */

static void probe_tx_end(enum rstx_ral_status status)
{
	if (status == RSTX_RAL_SUCCESS) {
		stat_tx_ok++;
		counter++;
#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
		/* Channel steps count transmissions that happened. This runs
		 * BEFORE the
		 * report below, which is why that line names the channel
		 * the NEXT frame will use rather than the last one's. */
		probe_hop();
#endif
#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
		/* Before the report as well, so its address is the one
		 * the NEXT frame goes out on. */
		probe_aa_swap();
#endif
		if (stat_tx_ok % CONFIG_READYSTX_PROBE_REPORT_EVERY == 0U) {
			LOG_INF("tx %u frames of %u octets (err=%u)"
#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
				" | hops=%u hop_err=%u next on channel %d"
#endif
#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
				" | swaps=%u swap_err=%u next on %08x"
#endif
				,
				stat_tx_ok, psdu_length, stat_tx_err
#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
				, stat_hops, stat_hop_err,
				hop_on_second ?
					CONFIG_READYSTX_PROBE_HOP_CHANNEL :
					CONFIG_READYSTX_PROBE_CHANNEL
#endif
#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
				, stat_aa_swaps, stat_aa_swap_err,
				aa_swap_pair[aa_swap_on_second ? 1 : 0]
#endif
				);
		}
	} else {
		stat_tx_err++;
	}
	probe_tx_next();
}

#else /* receive role */

/* The probe asks for at most four positions of its own choosing. */
#define PROBE_TRIGGERS 4U

/* Requested trigger indexes, ascending; the first trig_inside of them
 * lie within the frame the transmitter sends. */
static uint16_t trig_req[PROBE_TRIGGERS];
static uint8_t trig_req_count;
static uint8_t trig_inside;

/* Per-reception state. */
static uint16_t trig_seen[PROBE_TRIGGERS];
static uint8_t trig_seen_count;
static bool rx_active;
static bool rx_on_tight;
static bool rx_last_ok;
static bool trig_data_bad;

/* Aggregates: the actual evidence. */
static uint32_t stat_rx_ok;
static uint32_t stat_rx_err;
static uint32_t stat_tight_ok;
static uint32_t stat_tight_err;
static uint32_t stat_slack_ok;
static uint32_t stat_slack_err;
static uint32_t stat_trig_seen;
static uint32_t stat_trig_missing;
static uint32_t stat_trig_spurious;
static uint32_t stat_trig_extra;
static uint32_t stat_trig_disordered;
static uint32_t stat_trig_late;
static uint32_t stat_trig_data_bad;
static uint32_t stat_foreign;
static uint32_t stat_frame_timeout;
static uint32_t stat_pta_timeout;
#if PROBE_OVERFLOW
/* Every octet of buf_tight is set to this before each arm, so what the
 * radio stored and what it left alone can be told apart after the
 * conclusion, inside the PacketBuffer and past its end alike. */
#define PROBE_GUARD 0xEEU
/* An END capture further than this after the ADDRESS capture belongs to
 * no PPDU of either PHY: one second of radio ticks, far longer than any
 * frame and far shorter than half the counter's range. */
#define PROBE_END_SPAN_MAX 16000000
/* The PSDU room the port stores for the overrun fixture's buffer, how
 * far after the ADDRESS capture the port puts the PTA it reports, and the
 * rx_max_at the reception was armed with, which its frame deadline is
 * measured from. */
static uint16_t ovf_room;
static int32_t ovf_pta_span;
static rstx_ral_instant_t ovf_rx_max_at;
/* Where the port's PHY stores its LENGTH octet in the head reservation
 * (rstx_nrf52_phy_len_index): behind Bluetooth's LLID octet, and ahead
 * of the 802.15.4 PHR's Reserved-bit octet. */
static uint8_t ovf_len_index;
static uint32_t stat_ovf_n;
static uint32_t stat_ovf_guard_bad;
static uint32_t stat_ovf_trig_bad;
#endif

/*
 * How far the transmitter's frame counter steps between the frames this
 * receiver actually hears. Octet 0 carries that counter, it advances
 * once per transmission that happened, and this side sees the steps and
 * not the frames - so the histogram says what a count of receptions
 * cannot: whether the frames missing from it were sent at all.
 *
 * A receiver hearing everything reports d1 alone. A transmitter walking
 * a bench sequence of two channels (hop.conf) reports the signature of
 * the sequence instead, because the frames on the other channel are
 * sent and not heard: every other frame at
 * READYSTX_PROBE_HOP_EVERY = 1, so the counter steps by 2, and pairs at
 * 2, so it alternates 1 and 3. That distribution is the difference
 * between a switch that reached the air and an attribute that was only
 * stored, and it is a stronger statement than the ratio of the two
 * boards' totals: a lossy link halves a count too, but it does not
 * produce one phase and never the other.
 */
static uint8_t seq_prev;
static bool seq_have;
static uint32_t stat_seq_d1;
static uint32_t stat_seq_d2;
static uint32_t stat_seq_d3;
static uint32_t stat_seq_dother;

/*
 * The indexes to request. Three lie inside the transmitted frame - the
 * first octet, the midpoint and the last, which on 802.15.4 is an FCS octet the port delivers at
 * the conclusion - and the fourth is the
 * sharp one: an index the PSDU does NOT have, which on Bluetooth the
 * RADIO's bit counter answers from inside the CRC behind the PSDU unless
 * the port filters it against the frame's length. A maximal-frame run
 * has no room for that index and says so.
 */
static void probe_triggers_build(void)
{
	uint8_t n = 0;

#if PROBE_OVERFLOW
	/* Around the edge of what the buffer stores: a position well inside
	 * it, the last one it holds, and the first two past it. The last
	 * stored position's bit-counter match marks when that octet arrived,
	 * and neither position past it may ever be reported. A position the
	 * PHY cannot carry is not requested, which leaves the full-size
	 * control with the first two. */
	const uint16_t want[] = {
		3U, (uint16_t)(ovf_room - 1U), ovf_room,
		(uint16_t)(ovf_room + 1U),
	};

	for (uint8_t i = 0U; i < ARRAY_SIZE(want); i++) {
		if (want[i] < phy_max_psdu &&
		    (n == 0U || want[i] > trig_req[n - 1U])) {
			trig_req[n++] = want[i];
		}
	}
	trig_inside = n;
	trig_req_count = n;
	return;
#endif
	trig_req[n++] = 0U;
	if (on_air_length > 2U) {
		trig_req[n++] = (uint16_t)(on_air_length / 2U);
	}
	if (on_air_length > 1U) {
		trig_req[n++] = (uint16_t)(on_air_length - 1U);
	}
	trig_inside = n;

	if (on_air_length < phy_max_psdu) {
		/* The first octet past the PSDU - on Bluetooth the CRC's
		 * first, inside the PPDU - and never a PSDU trigger. */
		trig_req[n++] = on_air_length;
	}
	trig_req_count = n;
}

static void probe_rx_arm(void)
{
	struct rstx_ral_rx_params rx = {
		.scan = true,
		/* A duration, 0 = no deadline, which is what every other
		 * client in the tree passes. It runs from rx_max_at, scan
		 * or not. The deadline fragments give it a value the port
		 * has to act on - see the Kconfig for the values the
		 * fragments give it and why each is useful. */
		.frame_timeout = CONFIG_READYSTX_PROBE_FRAME_TIMEOUT,
		.psdu_trigger_count = trig_req_count,
	};
	rstx_ral_instant_t now;
	int err;

	/* Alternate the two buffers: the tight one is the RAL's minimum
	 * contract and must receive exactly as the slack one does, since a
	 * buffer of PSDU plus bufferSpaceMargin affords the MAXLEN a PHR
	 * needs. */
#if PROBE_OVERFLOW
	/* The overrun fixture has one buffer, and its whole backing array is
	 * reset to PROBE_GUARD before the radio may write any of it. */
	rx_on_tight = true;
	memset(buf_tight, PROBE_GUARD, sizeof(buf_tight));
#else
	rx_on_tight = !rx_on_tight;
#endif
	rx.packet = rx_on_tight ? pkt_tight : pkt_slack;
	rx.psdu_trigger_indexes = trig_req;
	/* The largest PSDU this reception may deliver is the length its
	 * partition was declared at - the buffer's whole room in the
	 * overrun fixture, the frame both ends agree on otherwise, which
	 * the slack buffer has room to spare beyond and which never passes
	 * the PHY's maximum the intake holds it to. A successful reception
	 * leaves the length it delivered in the field, so the declaration
	 * is written again at every arm. */
#if PROBE_OVERFLOW
	rx.packet->psdu_length =
		(uint16_t)(rx.packet->buffer_size - (uint16_t)(rx.packet->psdu - rx.packet->buffer_data));
#else
	rx.packet->psdu_length = psdu_length;
#endif

	/* scan = true listens immediately and indefinitely, and the
	 * window is judged as on any reception: a frame whose PTA
	 * precedes rx_min_at is disregarded and one whose PTA follows
	 * rx_max_at ends the scan ERROR_PTA_TIMEOUT. So the window
	 * covers the frames the transmitter sends
	 * (READYSTX_PROBE_RX_SPAN_TICKS), and it still has to pass
	 * intake validation. */
	if (probe_now(&now) != 0) {
		LOG_ERR("radio time unavailable");
		return;
	}
	rx.rx_min_at = now + CONFIG_READYSTX_PROBE_RX_LEAD_TICKS;
	rx.rx_max_at = rx.rx_min_at + CONFIG_READYSTX_PROBE_RX_SPAN_TICKS;
#if PROBE_OVERFLOW
	ovf_rx_max_at = rx.rx_max_at;
#endif

	trig_seen_count = 0;
	trig_data_bad = false;
	/* Before the command, not after: with scan = true the radio
	 * listens immediately, and the first arm comes from main() while
	 * every later one comes from the workqueue that delivers the
	 * events - so a frame can be reported before this call returns. */
	rx_active = true;

	err = rstx_ral_rx_schedule(&ral, &rx);
	if (err != 0) {
		rx_active = false;
		LOG_ERR("rx schedule rejected (%d): the probe is now deaf",
			err);
	}
}

/* What the port owed this reception, against what it delivered. */
static void probe_rx_check(uint16_t len)
{
	uint8_t owed = 0;

	for (uint8_t i = 0; i < trig_req_count; i++) {
		if (trig_req[i] < len) {
			owed++;
		}
	}
	stat_trig_seen += trig_seen_count;
	if (trig_seen_count < owed) {
		stat_trig_missing += (uint32_t)(owed - trig_seen_count);
	} else if (trig_seen_count > owed) {
		/* Over-delivery, which is how a trigger leaking past its own
		 * end event shows up here: the probe re-arms from inside the
		 * end callback, so a late event lands in the NEXT reception
		 * rather than in a window this side can label "late". */
		stat_trig_extra += (uint32_t)(trig_seen_count - owed);
	}

	for (uint8_t i = 0; i < trig_seen_count; i++) {
		bool requested = false;

		for (uint8_t j = 0; j < trig_req_count; j++) {
			if (trig_seen[i] == trig_req[j]) {
				requested = true;
				break;
			}
		}
		/* Spurious = never asked for, or asked for but outside the
		 * PSDU that actually arrived. */
		if (!requested || trig_seen[i] >= len) {
			stat_trig_spurious++;
		}
		if (i > 0U && trig_seen[i] <= trig_seen[i - 1U]) {
			stat_trig_disordered++;
		}
	}
	if (trig_data_bad) {
		stat_trig_data_bad++;
	}
}

/* One step of the transmitter's frame counter, over the frames this
 * receiver heard. Called for own-length successful receptions only:
 * a foreign frame's octets are not this counter, and a failed
 * reception publishes no PSDU length. */
static void probe_seq_track(void)
{
	const struct rstx_ral_packet_buffer *pkt =
		rx_on_tight ? pkt_tight : pkt_slack;
	uint8_t frame = pkt->psdu[PROBE_FRAME_INDEX];
	uint8_t delta;

	if (!seq_have) {
		seq_have = true;
		seq_prev = frame;
		return;
	}
	delta = (uint8_t)(frame - seq_prev);
	seq_prev = frame;
	switch (delta) {
	case 1:
		stat_seq_d1++;
		break;
	case 2:
		stat_seq_d2++;
		break;
	case 3:
		stat_seq_d3++;
		break;
	default:
		/* Every step a hop sequence of one or two frames per
		 * channel cannot produce, which is where a LOST frame
		 * lands: missing one of a pair turns a 1 and a 3 into a
		 * single 4. Zero is here too, and it means the counter
		 * did not advance between two receptions - which a
		 * healthy run does not produce at all, and which a
		 * sequence of more than 127 frames per channel produces
		 * once per block, since the counter is one octet and a
		 * step of 256 is indistinguishable from none. */
		stat_seq_dother++;
		break;
	}
}

/* Receptions of every kind, including frames that are not this
 * probe's: the report cadence counts them so a mismatched pair or a
 * neighbour-only ether still prints. */
static uint32_t probe_rx_total(void)
{
	return stat_rx_ok + stat_rx_err + stat_foreign;
}

static void probe_rx_report(uint16_t len)
{
	char list[48];
	int pos = 0;

	for (uint8_t i = 0; i < trig_seen_count && pos < (int)sizeof(list) - 8;
	     i++) {
		pos += snprintk(&list[pos], sizeof(list) - (size_t)pos, "%u ",
				trig_seen[i]);
	}
	if (pos > 0) {
		list[pos - 1] = '\0';
	} else {
		list[0] = '\0';
	}

	/* Failed reception publishes length zero. The buffer's declared
	 * length is not this operation's result. */
	if (rx_last_ok) {
		LOG_INF("rx len=%u buf=%s trig=[%s] of %u requested, %u inside",
			len, rx_on_tight ? "tight" : "slack", list,
			trig_req_count, trig_inside);
	} else {
		LOG_INF("rx FAILED buf=%s trig=[%s] of %u requested",
			rx_on_tight ? "tight" : "slack", list, trig_req_count);
	}
	LOG_INF("  totals rx=%u err=%u ftimeout=%u ptimeout=%u foreign=%u | "
		"tight=%u/%u slack=%u/%u | trig seen=%u missing=%u extra=%u "
		"spurious=%u disordered=%u late=%u data_bad=%u | seq d1=%u "
		"d2=%u d3=%u dother=%u",
		stat_rx_ok, stat_rx_err, stat_frame_timeout, stat_pta_timeout,
		stat_foreign,
		stat_tight_ok, stat_tight_ok + stat_tight_err, stat_slack_ok,
		stat_slack_ok + stat_slack_err, stat_trig_seen,
		stat_trig_missing, stat_trig_extra, stat_trig_spurious,
		stat_trig_disordered, stat_trig_late, stat_trig_data_bad,
		stat_seq_d1, stat_seq_d2, stat_seq_d3, stat_seq_dother);
}


#if PROBE_OVERFLOW
static const char *probe_status_name(enum rstx_ral_status status)
{
	switch (status) {
	case RSTX_RAL_SUCCESS:
		return "SUCCESS";
	case RSTX_RAL_CANCELLED:
		return "CANCELLED";
	case RSTX_RAL_ERROR_DETECTION_TIMEOUT:
		return "ERROR_DETECTION_TIMEOUT";
	case RSTX_RAL_ERROR_PTA_TIMEOUT:
		return "ERROR_PTA_TIMEOUT";
	case RSTX_RAL_ERROR_FRAME_TIMEOUT:
		return "ERROR_FRAME_TIMEOUT";
	case RSTX_RAL_ERROR_FRAME_REJECTED:
		return "ERROR_FRAME_REJECTED";
	case RSTX_RAL_ERROR_FRAME_CORRUPTED:
		return "ERROR_FRAME_CORRUPTED";
	default:
		return "OTHER";
	}
}

/*
 * One line per conclusion of the overrun fixture (overflow-rx.conf).
 * Every instant is the radio clock's, in ticks after this reception's
 * ADDRESS capture, so a span on the console and the span between the same
 * two edges on a logic analyzer are one quantity measured twice: with
 * rstx-debug-cutoff, ADDRESS toggles P1.02 and END clears P1.01.
 *
 *   seq       octet 0, the transmitter's frame counter
 *   own       octets 1 to 3 hold the pattern octet 0 keys, so the frame
 *             is the transmitter's rather than a neighbour's
 *   lenoct    the LENGTH octet the radio stored
 *   pta       where the port puts the PTA it reports
 *   deadline  rx_max_at increased by frame_timeout, or none
 *   end       the END capture, or none where the capture is not this
 *             reception's: a reception the port stopped before the radio
 *             ended it leaves an earlier frame's END in the register
 *   done      when this end event reached the probe, which bounds the
 *             conclusion from above
 *   stored    leading octets of the frame found in RAM, counted on past
 *             the PacketBuffer's end
 *   guard     whether every octet past the PacketBuffer is as the arm
 *             left it
 *   trig      the positions reported; tbad says one of them lay past the
 *             stored room or did not yet hold its octet
 *   maxlen    PCNF1.MAXLEN as the reception left it
 *   pdustat   PDUSTAT, 1 where the radio saw a payload longer than
 *             MAXLEN; -1 on a part without the register
 *   crc       CRCSTATUS, which describes this frame only where end is not
 *             none
 *
 * The captures and the registers still hold this reception's values: the
 * end event is delivered before anything re-arms the radio.
 */
static void probe_overflow_end(enum rstx_ral_status status, uint16_t len)
{
	const uint8_t *psdu = pkt_tight->psdu;
	const uint16_t reach =
		(uint16_t)(sizeof(buf_tight) - (uint16_t)(pkt_tight->psdu - pkt_tight->buffer_data));
	rstx_ral_instant_t now = 0;
	bool now_valid = probe_now(&now) == 0;
	uint32_t t_addr = rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS);
	int32_t end_span = (int32_t)(rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_END) -
				     t_addr);
	uint32_t maxlen = (NRF_RADIO->PCNF1 & RADIO_PCNF1_MAXLEN_Msk) >>
			  RADIO_PCNF1_MAXLEN_Pos;
	int pdustat = -1;
	uint16_t stored = 1U;
	bool guard_ok = true;
	char end_text[16];
	char deadline_text[16];
	char list[32];
	int pos = 0;

#if defined(RADIO_PDUSTAT_PDUSTAT_Msk)
	pdustat = nrf_radio_pdustat_get(NRF_RADIO);
#endif
	while (stored < reach && psdu[stored] == probe_octet(psdu[0], stored)) {
		stored++;
	}
	for (size_t i = pkt_tight->buffer_size; i < sizeof(buf_tight); i++) {
		if (buf_tight[i] != PROBE_GUARD) {
			guard_ok = false;
		}
	}
	if (end_span > 0 && end_span < PROBE_END_SPAN_MAX) {
		snprintk(end_text, sizeof(end_text), "+%d", end_span);
	} else {
		snprintk(end_text, sizeof(end_text), "none");
	}
	if (CONFIG_READYSTX_PROBE_FRAME_TIMEOUT > 0) {
		int32_t deadline_span = (int32_t)((uint32_t)(ovf_rx_max_at +
			CONFIG_READYSTX_PROBE_FRAME_TIMEOUT) - t_addr);

		snprintk(deadline_text, sizeof(deadline_text), "%s%d",
			 deadline_span >= 0 ? "+" : "", deadline_span);
	} else {
		snprintk(deadline_text, sizeof(deadline_text), "none");
	}
	for (uint8_t i = 0; i < trig_seen_count && pos < (int)sizeof(list) - 8;
	     i++) {
		pos += snprintk(&list[pos], sizeof(list) - (size_t)pos, "%u ",
				trig_seen[i]);
	}
	if (pos > 0) {
		list[pos - 1] = '\0';
	} else {
		list[0] = '\0';
	}

	stat_ovf_n++;
	if (!guard_ok) {
		stat_ovf_guard_bad++;
	}
	if (trig_data_bad) {
		stat_ovf_trig_bad++;
	}
	LOG_INF("overflow rx n=%u seq=%u own=%u status=%s(%u) len=%u "
		"lenoct=%u addr=%u pta=+%d deadline=%s end=%s done=+%u "
		"stored=%u guard=%s trig=[%s] tbad=%u maxlen=%u pdustat=%d "
		"crc=%u | guard_bad=%u tbad=%u",
		stat_ovf_n, psdu[0], stored >= 4U, probe_status_name(status),
		(unsigned int)status, len,
		pkt_tight->buffer_data[ovf_len_index], t_addr,
		ovf_pta_span, deadline_text, end_text,
		now_valid ? (uint32_t)(now - t_addr) : 0U, stored,
		guard_ok ? "ok" : "BAD", list, trig_data_bad, maxlen, pdustat,
		nrf_radio_crc_status_check(NRF_RADIO), stat_ovf_guard_bad,
		stat_ovf_trig_bad);
}
#endif

static void probe_rx_end(enum rstx_ral_status status, uint16_t len)
{
	rx_active = false;
#if PROBE_OVERFLOW
	probe_overflow_end(status, len);
	probe_rx_arm();
	return;
#endif

	rx_last_ok = status == RSTX_RAL_SUCCESS;

	if (status == RSTX_RAL_SUCCESS && len != psdu_length) {
		/* Somebody else's frame. The scan accepts any PPDU inside
		 * its window with a valid checksum on this carrier, and on
		 * 802.15.4 the SFD is
		 * the standard's, so a neighbouring network is a normal
		 * thing to receive on that PHY. Its
		 * triggers are correct behavior for a frame this probe knows
		 * nothing about, so they are counted apart rather than
		 * scored. */
		stat_foreign++;
		if (probe_rx_total() <= 2U ||
		    probe_rx_total() % CONFIG_READYSTX_PROBE_REPORT_EVERY <=
			    1U) {
			LOG_INF("rx len=%u buf=%s: not this probe's frame "
				"(expected %u octets), foreign=%u",
				len, rx_on_tight ? "tight" : "slack", psdu_length,
				stat_foreign);
		}
		probe_rx_arm();
		return;
	}

	if (status == RSTX_RAL_SUCCESS) {
		stat_rx_ok++;
		if (rx_on_tight) {
			stat_tight_ok++;
		} else {
			stat_slack_ok++;
		}
		probe_rx_check(len);
		probe_seq_track();
	} else {
		stat_rx_err++;
		if (status == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
			/* Counted apart from other failures: with a
			 * frame_timeout configured this status is the
			 * expected outcome and its COUNT is the result,
			 * while one appearing without a configured budget
			 * would be a port bug. */
			stat_frame_timeout++;
		} else if (status == RSTX_RAL_ERROR_PTA_TIMEOUT) {
			/* Apart for the same reason: under a window that
			 * ends ahead of the frames it is every reception's
			 * outcome, and under one that covers them it is a
			 * frame the window did not cover. */
			stat_pta_timeout++;
		}
		if (rx_on_tight) {
			stat_tight_err++;
		} else {
			stat_slack_err++;
		}
	}

	/*
	 * Report on two consecutive receptions per interval, so both
	 * buffers appear: they alternate, and a cadence landing on one
	 * parity would only ever show one of them. The first reception is
	 * reported too - on a bench, "it works at all" and "it still
	 * works" are different questions - and the count includes foreign
	 * frames, so a receiver hearing only somebody else's traffic says
	 * so instead of going silent.
	 */
	if (probe_rx_total() <= 2U ||
	    probe_rx_total() % CONFIG_READYSTX_PROBE_REPORT_EVERY <= 1U) {
		probe_rx_report(len);
	}

	probe_rx_arm();
}

/*
 * A trigger event: record the index and read the octet it reports. The
 * read is the point - it is what an upper layer would do with an
 * early-data event, and it is sound only because the event is delivered
 * from the work handler rather than from the ISR.
 */
static void probe_rx_data(uint16_t index)
{
	struct rstx_ral_packet_buffer *pkt =
		rx_on_tight ? pkt_tight : pkt_slack;

	if (!rx_active) {
		/* After the end event of its own reception: the one thing
		 * the spec forbids outright. */
		stat_trig_late++;
		return;
	}
	if (trig_seen_count >= PROBE_TRIGGERS) {
		stat_trig_spurious++;
		return;
	}
	trig_seen[trig_seen_count++] = index;

#if PROBE_OVERFLOW
	/* A reported position must lie inside what the buffer stores and
	 * already hold the octet sent there, whose value octet 0 of the same
	 * frame keys - unless it is where the PSDU of a frame the room holds
	 * carries its FCS, which no pattern describes. */
	if (index >= ovf_room ||
	    (index > 0U && index + psdu_fcs < ovf_room &&
	     pkt->psdu[index] !=
		probe_octet(pkt->psdu[0], index))) {
		trig_data_bad = true;
	}
	return;
#endif



	/* The fixture's sequence octet determines its pattern, so the
	 * check is against THIS frame's pattern and a
	 * buffer still holding the previous one fails it. */
	if (index > 0U && index < pkt->buffer_size - (uint16_t)(pkt->psdu - pkt->buffer_data) &&
	    index + psdu_fcs < psdu_length &&
	    pkt->psdu[index] !=
		    probe_octet(pkt->psdu[PROBE_FRAME_INDEX],
				index)) {
		trig_data_bad = true;
	}
}

#endif /* PROBE_IS_TX */

/* ------------------------------------------------------------------ */
/* Event sink                                                          */
/* ------------------------------------------------------------------ */

static void probe_event(struct rstx_ral *r, const struct rstx_ral_event *evt,
			void *user)
{
	ARG_UNUSED(r);
	ARG_UNUSED(user);

	switch (evt->id) {
	case RSTX_RAL_EVT_CONF_GET_END:
		conf_ok = evt->conf_get_end.command_status == RSTX_RAL_SUCCESS;
		conf_value = evt->conf_get_end.value;
		break;
	case RSTX_RAL_EVT_TIME_INSTANT_NOW_END:
		now_ok = evt->time_instant_now_end.command_status ==
			 RSTX_RAL_SUCCESS;
		now_value = evt->time_instant_now_end.instant;
		break;
	case RSTX_RAL_EVT_BUFFER_CREATE_END:
		if (evt->buffer_create_end.command_status == RSTX_RAL_SUCCESS) {
			if (pkt_tight == NULL) {
				pkt_tight = evt->buffer_create_end.packet_buffer;
			} else {
				pkt_slack = evt->buffer_create_end.packet_buffer;
			}
		}
		break;
#if PROBE_IS_TX
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		probe_tx_end(evt->tx_schedule_end.command_status);
		break;
#else
	case RSTX_RAL_EVT_RX_DATA_AVAILABLE:
		probe_rx_data(evt->rx_data_available.psdu_index);
		break;
	case RSTX_RAL_EVT_RX_SCHEDULE_END:
		/* A successful reception leaves the plaintext length it
		 * delivered in the buffer's `psdu_length`; any other
		 * conclusion delivered nothing. */
		probe_rx_end(evt->rx_schedule_end.command_status,
			     evt->rx_schedule_end.command_status ==
					     RSTX_RAL_SUCCESS
				     ? (rx_on_tight ? pkt_tight : pkt_slack)
					       ->psdu_length
				     : 0U);
		break;
#endif
	default:
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Start-up                                                            */
/* ------------------------------------------------------------------ */

static const struct rstx_ral_port *probe_port(void)
{
#ifdef CONFIG_READYSTX_NRF52_PHY_IEEE
	return rstx_nrf52_ieee_port_get();
#else
	return rstx_nrf52_ble_port_get();
#endif
}

#if PROBE_OVERFLOW
/* The PHY descriptor of the port probe_port() binds, for the arithmetic
 * that port applies to a receive buffer and to its ADDRESS capture. */
static const struct rstx_nrf52_phy *probe_phy(void)
{
#ifdef CONFIG_READYSTX_NRF52_PHY_IEEE
	return rstx_nrf52_phy_ieee();
#else
	return rstx_nrf52_phy_ble();
#endif
}
#endif

int main(void)
{
	uint32_t value;
	uint32_t ble_access_address;
	uint16_t tight_size;
	int err;

	LOG_INF("ReadySTX ralprobe, role: %s",
		PROBE_IS_TX ? "transmit" : "receive");

	/* The RAL alone: rstx_core_init() would replace the event sink
	 * this probe needs, and there is no timeframe here. */
	err = rstx_ral_init(&ral, probe_port(), probe_event, NULL);
	if (err != 0) {
		LOG_ERR("ral init failed: %d", err);
		return err;
	}
	err = rstx_ral_state_wakeup(&ral);
	if (err != 0) {
		LOG_ERR("wakeup failed: %d", err);
		return err;
	}


	err = rstx_ral_conf_set(&ral, RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				CONFIG_READYSTX_PROBE_CHANNEL);
	if (err != 0) {
		LOG_ERR("channel %d rejected", CONFIG_READYSTX_PROBE_CHANNEL);
		return err;
	}

	if (probe_conf_get(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE, &value) != 0) {
		LOG_ERR("phyMaxPacketSize unavailable");
		return -1;
	}
	phy_max_psdu = (uint16_t)value;
	if (probe_conf_get(RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN, &value) != 0) {
		LOG_ERR("bufferSpaceMargin unavailable");
		return -1;
	}
	space_margin = (uint16_t)value;
	psdu_fcs = probe_port()->psdu_fcs_octets;

	/* 0 means the longest frame this PHY advertises, which is the
	 * maximal frame the MAXLEN question is about: the schedule
	 * rejects a PSDU past it. */
	psdu_length = CONFIG_READYSTX_PROBE_PSDU_LEN == 0 ?
			   phy_max_psdu :
			   (uint16_t)CONFIG_READYSTX_PROBE_PSDU_LEN;
	if (psdu_length > phy_max_psdu) {
		psdu_length = phy_max_psdu;
	}
	on_air_length = psdu_length;


#if PROBE_OVERFLOW
	/* The overrun fixture's one PacketBuffer (overflow-rx.conf): short
	 * enough that the transmitter's frames overrun it, or, in the control
	 * that takes the truncation out, sized for the PHY's own maximum. The
	 * frame's length does not enter it, since the receiver recognizes
	 * frames by their pattern. */
	tight_size = CONFIG_READYSTX_PROBE_OVERFLOW_BUF_SIZE != 0 ?
		(uint16_t)CONFIG_READYSTX_PROBE_OVERFLOW_BUF_SIZE :
		(uint16_t)(phy_max_psdu + space_margin);
	if (tight_size > PROBE_BUF_CAP ||
	    rstx_ral_buffer_create(&ral, RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
				   buf_tight, tight_size) != 0 ||
	    pkt_tight == NULL) {
		LOG_ERR("overflow buffer of %u octets refused", tight_size);
		return -1;
	}
	if (probe_plain_partition(pkt_tight, (uint16_t)(tight_size -
				  (uint16_t)(pkt_tight->psdu - pkt_tight->buffer_data))) != 0) {
		LOG_ERR("plain partition refused");
		return -EINVAL;
	}
	{
		const struct rstx_nrf52_phy *phy = probe_phy();
		/* The room and MAXLEN the port's receive arm computes for this
		 * buffer (rstx_nrf52_phy_rx_capacity, rstx_nrf52_phy_maxlen),
		 * and the PTA it derives from the ADDRESS capture: one PHY
		 * header of airtime later, less phyRxRmarkerOffset. */
		uint16_t capacity = rstx_nrf52_phy_rx_capacity(
			phy, tight_size, (uint16_t)(pkt_tight->psdu - pkt_tight->buffer_data));
		uint32_t rmarker;

		ovf_room = MIN(phy_max_psdu, capacity);
		ovf_len_index = rstx_nrf52_phy_len_index(phy);
		if (ovf_room < 5U) {
			LOG_ERR("overflow buffer leaves %u octets of PSDU room, "
				"fewer than the fixture's positions need",
				ovf_room);
			return -1;
		}
		if (probe_conf_get(RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
				   &rmarker) != 0) {
			LOG_ERR("phyRxRmarkerOffset unavailable");
			return -1;
		}
		/* The port's sum is modular over the counter, so the
		 * span is read the same way: an unsigned offset past the
		 * header airtime puts the PTA ahead of the capture. */
		ovf_pta_span = (int32_t)(phy->hdr_air_ticks - rmarker);
		LOG_INF("channel %d, max %u, margin %u; overflow buffer %u, "
			"PSDU room %u, MAXLEN %u, frame_timeout %d ticks, PTA %d "
			"ticks after ADDRESS", CONFIG_READYSTX_PROBE_CHANNEL,
			phy_max_psdu, space_margin, tight_size, ovf_room,
			rstx_nrf52_phy_maxlen(phy, ovf_room, capacity),
			CONFIG_READYSTX_PROBE_FRAME_TIMEOUT, ovf_pta_span);
	}
#else
	/* The RAL's minimum contract is the PSDU plus bufferSpaceMargin
	 * and nothing more - the served margin already counts the MIC's
	 * tailroom in a secured image; the second buffer adds slack on
	 * top. */
	tight_size = (uint16_t)(psdu_length + space_margin);
	if ((uint32_t)tight_size + PROBE_SLACK_OCTETS > PROBE_BUF_CAP) {
		LOG_ERR("psdu %u does not fit the probe buffers", psdu_length);
		return -1;
	}

	err = rstx_ral_buffer_create(&ral, RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
				     buf_tight, tight_size);
	if (err == 0) {
		err = rstx_ral_buffer_create(
			&ral, RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE, buf_slack,
			(uint16_t)(tight_size + PROBE_SLACK_OCTETS));
	}
	if (err != 0 || pkt_tight == NULL || pkt_slack == NULL) {
		LOG_ERR("buffer create failed: %d", err);
		return -1;
	}
	if (probe_plain_partition(pkt_tight, psdu_length) != 0 ||
	    probe_plain_partition(pkt_slack, psdu_length) != 0) {
		LOG_ERR("plain partition refused");
		return -EINVAL;
	}

	LOG_INF("channel %d, psdu %u of max %u, margin %u, buffers %u/%u",
		CONFIG_READYSTX_PROBE_CHANNEL, psdu_length, phy_max_psdu,
		space_margin, tight_size,
		(uint16_t)(tight_size + PROBE_SLACK_OCTETS));
#endif

	/* Which standard the bound port declares, read back through the
	 * one attribute group whose answer depends on it: a Bluetooth
	 * binding serves `phyBleAccessAddress` and every other binding
	 * refuses it. The declaration is a compile-time constant of the
	 * port descriptor and no host suite links that file, so this line
	 * is where the shipped ports say on the record which PHY they are.
	 * What it separates is a Bluetooth binding from one that is not,
	 * which across the two ports shipped here is the whole
	 * distinction.
	 *
	 * `phyCurrentCode` is read beside it because the service answers
	 * that one itself, zero on every bound PHY and refused on none:
	 * the imported IEEE clause supplies the value where it reaches
	 * the bound PHY and this binding picks the same one where it does
	 * not, so a refusal here is a defect rather than a PHY this probe
	 * was not built for. */
	if (probe_conf_get(RSTX_RAL_ATTR_PHY_CURRENT_CODE, &value) != 0) {
		LOG_ERR("phyCurrentCode refused: no bound PHY leaves it "
			"unanswered");
		return -1;
	}
	if (probe_conf_get(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
			   &ble_access_address) == 0) {
		LOG_INF("phyCurrentCode %u, phyBleAccessAddress %08x "
			"(a Bluetooth PHY)", value, ble_access_address);
	} else {
		LOG_INF("phyCurrentCode %u, phyBleAccessAddress refused "
			"(not a Bluetooth PHY)", value);
	}

#if PROBE_IS_TX
	if (probe_conf_get(RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY, &value) != 0) {
		LOG_ERR("radioTimeFrequency unavailable");
		return -1;
	}
	tx_period_ticks = (uint32_t)((uint64_t)value *
				     CONFIG_READYSTX_PROBE_PERIOD_MS / 1000U);
	LOG_INF("period %d ms = %u ticks", CONFIG_READYSTX_PROBE_PERIOD_MS,
		tx_period_ticks);
#if IS_ENABLED(CONFIG_READYSTX_PROBE_HOP)
	/* On the record in the console, because the receiver's numbers
	 * mean nothing without it: which pair, and how often. */
	LOG_INF("bench sequence: channels %d and %d, %d frame(s) each",
		CONFIG_READYSTX_PROBE_CHANNEL,
		CONFIG_READYSTX_PROBE_HOP_CHANNEL,
		CONFIG_READYSTX_PROBE_HOP_EVERY);
#endif
#if IS_ENABLED(CONFIG_READYSTX_PROBE_AA_SWAP)
	/* The first half of the pair is whatever the bound port serves
	 * before any write, so the receiver - which writes nothing - is
	 * on it. A pair of one address would make every run look like a
	 * port that applied nothing. */
	if (probe_conf_get(RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS,
			   &aa_swap_pair[0]) != 0) {
		LOG_ERR("phyBleAccessAddress refused: no address to swap");
		return -1;
	}
	aa_swap_pair[1] = (uint32_t)CONFIG_READYSTX_PROBE_AA_SWAP_ADDRESS;
	if (aa_swap_pair[1] == aa_swap_pair[0]) {
		LOG_ERR("second access address %08x is the served one",
			aa_swap_pair[1]);
		return -1;
	}
	LOG_INF("bench sequence: access addresses %08x and %08x, %u frames "
		"each", aa_swap_pair[0], aa_swap_pair[1],
		(unsigned int)PROBE_AA_SWAP_EVERY);
#endif
	probe_tx_next();
#else
	probe_triggers_build();
#if PROBE_OVERFLOW
	LOG_INF("triggers: %u requested about a PSDU room of %u",
		trig_req_count, ovf_room);
#else
	LOG_INF("triggers: %u requested, %u inside the frame%s",
		trig_req_count, trig_inside,
		trig_req_count > trig_inside ?
			", one past the PSDU" :
			" (maximal frame: no index past it exists)");
#endif
	probe_rx_arm();
#endif

	/* Everything else runs from the RAL event context. */
	return 0;
}
