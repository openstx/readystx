/*
 * ReadySTX bcast sample: one timesync node starts a flood per
 * timeframe, every node relays what it hears, followers synchronize on
 * whichever transmission reaches them first.
 *
 * The variants are .conf fragments next to this file, applied with
 * -Dbcast_EXTRA_CONF_FILE=<name>.conf: ts.conf makes the image the
 * timesync node, calibrated.conf applies the bench rmarker values of
 * whichever PHY and part the image binds on a board that does not
 * apply them by default (the two DKs the bench measured do, through
 * their board fragments), maxpower.conf transmits at the
 * part's TXPOWER ceiling instead of 0 dBm, testbed.conf reports
 * periodically instead of per timeframe, for a run whose consoles are
 * collected by a testbed rather than read on a desk.
 * They are sample configuration, so they live here; what the radio
 * does - which PHY, the debug pins, the timing diagnostic - is a
 * ReadySTX snippet, and the flood layout itself is the protocol's
 * (CONFIG_READYSTX_BCAST_NSLOTS / _NTX).
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
/* The part's own identifier, which a secured node's short address is
 * derived from in every build and which the trace header also
 * carries. */
#include <zephyr/drivers/hwinfo.h>
#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
#include <zephyr/sys/base64.h>
#include <zephyr/sys/byteorder.h>
#endif

#include <readystx/readystx.h>

LOG_MODULE_REGISTER(bcast_sample, CONFIG_READYSTX_LOG_LEVEL);

static struct rstx_stack stack;
static struct rstx_bcast bcast;

#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
/*
 * Per-slot trace (trace.conf): what every node did with every slot of
 * every timeframe, which is what makes a flood's propagation visible
 * per hop instead of per node.
 *
 * It cannot be a line per timeframe. A collected console carries about
 * 65 characters of collector timestamp and log prefix BEFORE anything
 * this sample writes, so at one line per 31 ms timeframe the overhead
 * alone is some 2 kB/s per node and the line RATE - which is what a
 * serial collection actually drops under - is 32/s. So records are
 * packed into a block and the block is emitted as one base64 line:
 * same information, one line per second per node, and the prefix is
 * paid once per block rather than once per timeframe.
 *
 * Block layout, little-endian, versioned because a decoder reading a
 * stored console has no other definition of it:
 *
 *     0      format version
 *     1      slots per record (the flood layout's)
 *     2      records in this block
 *     3      flags, bit 0 = this node is the timesync node
 *     4-7    frame index of the first record
 *     8-11   beacon counter of the first record
 *     12..   per record: one counter-delta octet, then the slot
 *            outcomes packed two per octet, low nibble first
 *
 * A record's outcomes are enum rstx_bcast_slot. Every record is the
 * same width, so a decoder never has to guess where the next one
 * starts; a scan window simply leaves slots 1.. idle. Losing a whole
 * block to the collection costs those timeframes and nothing else,
 * since the next block carries its own index and counter.
 */
#define TRACE_VERSION 1

/* 4 base64 characters per 3 octets, plus the terminator. */
#define TRACE_B64_LEN (((CONFIG_READYSTX_SAMPLE_TRACE_BYTES + 2) / 3) * 4 + 1)

static uint8_t trace_buf[CONFIG_READYSTX_SAMPLE_TRACE_BYTES];
static size_t trace_len;
static uint8_t trace_count;
static uint32_t trace_last_counter;
/* The LAYOUT's slot count, not the record's: a scan window describes
 * one slot and a flood frame describes nslots, and a block whose
 * records differed in width would leave a decoder guessing where the
 * next one begins. Every record is packed to this width, so a scan
 * window is one outcome followed by idle slots. */
static uint8_t trace_slots;

#define TRACE_HDR 12u

static void trace_flush(void)
{
	uint8_t out[TRACE_B64_LEN];
	size_t olen;

	if (trace_count == 0u) {
		return;
	}
	trace_buf[2] = trace_count;
	if (base64_encode(out, sizeof(out), &olen, trace_buf,
			  trace_len) == 0) {
		out[olen] = '\0';
		LOG_INF("trc %s", (const char *)out);
	}
	trace_len = 0u;
	trace_count = 0u;
}

/*
 * One completed timeframe. Runs in Core event context: cooperative
 * and non-blocking, so this only packs octets and hands the
 * finished block to the deferred logger, which does the writing
 * from its own thread.
 */
static void trace_frame(struct rstx_bcast *b,
			const struct rstx_bcast_frame *frame, void *user)
{
	size_t width = ((size_t)trace_slots + 1u) / 2u;
	/* Worst case for one record: the counter escape plus the slots. */
	size_t need = 5u + width;
	uint32_t delta;

	ARG_UNUSED(b);
	ARG_UNUSED(user);

	if (trace_len != 0u && trace_len + need > sizeof(trace_buf)) {
		trace_flush();
	}
	if (trace_len == 0u) {
		if (TRACE_HDR + need > sizeof(trace_buf)) {
			return;	/* one record cannot fit: nothing to say */
		}
		trace_buf[0] = TRACE_VERSION;
		trace_buf[1] = trace_slots;
		trace_buf[3] = IS_ENABLED(CONFIG_READYSTX_SAMPLE_ROLE_TS) ?
			       0x01u : 0x00u;
		sys_put_le32(frame->index, &trace_buf[4]);
		/* The trace carries the counter's low thirty-two bits,
		 * which is what its record format has room for. */
		sys_put_le32((uint32_t)frame->counter, &trace_buf[8]);
		trace_len = TRACE_HDR;
		trace_last_counter = (uint32_t)frame->counter;
	}

	/* The beacon counter advances by one per timeframe and stands
	 * still while nothing is being received, so one octet carries it;
	 * 255 escapes to the full value, which is what a rejoin after a
	 * long gap needs. */
	delta = (uint32_t)frame->counter - trace_last_counter;
	if (delta < 255u) {
		trace_buf[trace_len++] = (uint8_t)delta;
	} else {
		trace_buf[trace_len++] = 255u;
		sys_put_le32((uint32_t)frame->counter, &trace_buf[trace_len]);
		trace_len += 4u;
	}
	trace_last_counter = (uint32_t)frame->counter;

	for (size_t i = 0; i < width; i++) {
		uint8_t lo = (2u * i < frame->nslots) ?
			     frame->outcome[2u * i] : 0u;
		uint8_t hi = (2u * i + 1u < frame->nslots) ?
			     frame->outcome[2u * i + 1u] : 0u;

		trace_buf[trace_len++] = (uint8_t)(lo | (hi << 4));
	}
	trace_count++;
}
#endif /* CONFIG_READYSTX_SAMPLE_TRACE */

/*
 * How often a repeated state gets a line. One per notification is
 * what a desk console wants; a testbed collects tens of consoles at
 * once and drops lines under load, so testbed.conf raises the period
 * and the repetition is what it throws away.
 *
 * A state CHANGE always reports, whatever the period: the first
 * synchronization IS the join measurement, and a rescan or a stall is
 * the event a long run exists to catch. What a periodic line replaces
 * costs nothing, because every counter it carries is cumulative.
 */
static bool report_due(enum rstx_bcast_state state)
{
	static enum rstx_bcast_state last = RSTX_BCAST_STATE_IDLE;
	static unsigned int since;

	if (state != last) {
		last = state;
		since = 0u;
		return true;
	}
	if (++since >= CONFIG_READYSTX_SAMPLE_REPORT_EVERY) {
		since = 0u;
		return true;
	}
	return false;
}

/*
 * One line per notification, subject to report_due(). The protocol
 * reports a follower's FIRST reception of each timeframe (frs = the
 * slot it arrived in, fx = the running count of flood receptions) and
 * the timesync node's beacon.
 *
 * The loss figure is stats->rx_missed_total, the cumulative one. A
 * SYNCED notification is only ever emitted from a reception this node
 * synchronized from, and such a reception clears the consecutive
 * counter beside it, so that field is zero at every instant this line
 * can be printed. It is the exposed run rather than the internal one
 * `resync_threshold` reads, which parts company with it between a
 * resync and the re-lock.
 *
 * rearms is on the steady-state lines too, not only on the scanning
 * and stall ones: it counts repeated timeframe openings, which a node
 * that joins once and never rescans can still be paying for
 * continuously - and a fleet that never rescans would otherwise never
 * report the airtime the liveness guard is repairing.
 */
/*
 * The short address this node announces.
 *
 * `READYSTX_SAMPLE_SHORT_ADDR` is an override: any value but `0xffff`
 * is written as it stands, which is what the netid fragments use to put
 * two known identities on the bench. At the default the address is
 * DERIVED from the part, because every frame announces a source and
 * needs one that is the node's own - placeholder identities shared
 * across a fleet would, on a secured image, put two nodes' frames under
 * one nonce.
 *
 * The fold is the exclusive-or of the device identifier's four 16-bit
 * words, which uses every bit the part supplies and is collision-free
 * over every board of this bench and of the 48-node testbed. `0xffff`
 * is the unassigned value and `0xfffe` is reserved beside it, so a node
 * that folded to either takes `0xfffd` rather than reading as
 * unassigned; no board measured folds there, and the substitution is
 * what stops a part that did from announcing nothing to a start that
 * requires an address. A part with no identifier at all leaves
 * the address unassigned, and the start then refuses - which says so at
 * the console rather than airing frames nobody can attribute.
 */
static uint16_t sample_short_addr(void)
{
	uint8_t id[8];
	uint16_t fold = 0;
	int got;

	if (CONFIG_READYSTX_SAMPLE_SHORT_ADDR != 0xffff) {
		return (uint16_t)CONFIG_READYSTX_SAMPLE_SHORT_ADDR;
	}
	got = (int)hwinfo_get_device_id(id, sizeof(id));
	if (got < (int)sizeof(id)) {
		return 0xffffu;
	}
	for (size_t i = 0; i < sizeof(id); i += 2u) {
		fold ^= (uint16_t)((uint16_t)id[i] |
				   (uint16_t)((uint16_t)id[i + 1u] << 8));
	}
	if (fold == 0xffffu || fold == 0xfffeu) {
		fold = 0xfffdu;
	}
	return fold;
}

/*
 * The channel map CONFIG_READYSTX_SAMPLE_HOP_CHANNELS names, built at
 * compile time. The list is parsed and judged once, by this sample's
 * CMakeLists.txt, which refuses a list that is not channel numbers and
 * one naming a channel the bound PHY's plan does not have, and passes
 * the numbers it accepted as SAMPLE_HOP_MEMBERS. An empty list passes
 * nothing and leaves the flood on the one channel the application
 * configured, which is the default.
 *
 * The map is a SET, so the order the numbers are written in makes no
 * difference and a repeated number names one channel; the sequence runs
 * them in ascending order whatever the string says. Every node of a
 * network must carry the same map, which is why a list that would apply
 * only in part is a build that fails rather than a node that runs.
 */
#if defined(SAMPLE_HOP_MEMBERS)
#define SAMPLE_HOP_BIT(ch) | ((uint64_t)1u << (ch))
#define SAMPLE_HOP_MAP \
	((uint64_t)0u FOR_EACH(SAMPLE_HOP_BIT, (), SAMPLE_HOP_MEMBERS))
#else
#define SAMPLE_HOP_MAP ((uint64_t)0u)
#endif

static void sample_hop_map(struct rstx_bcast_config *cfg)
{
	const uint64_t map = SAMPLE_HOP_MAP;
	unsigned int n = 0;

	if (map == 0u) {
		return;
	}
	cfg->channel_map = map;
	for (unsigned int bit = 0; bit < 64u; bit++) {
		n += (unsigned int)((map >> bit) & 1u);
	}
	/* Name the members rather than only counting them. A console log is
	 * the evidence a bench run leaves behind, and "hopping over 1
	 * channels" beside the base channel this image was built for does
	 * not say WHICH member a node is on - which is the whole question
	 * for a node parked on one. */
	LOG_INF("hopping over %u channels: %s", n,
		CONFIG_READYSTX_SAMPLE_HOP_CHANNELS);
}

/*
 * What this node floods and what it is handed. The timesync node's
 * application supplies every timeframe's payload - here a number
 * advanced at each opening, the least an application floods to tell one
 * timeframe's payload from the next - and a follower is handed it once
 * per timeframe. Neither is reported on the lines a console reader
 * parses: the delivery is logged at debug level, which a default build
 * compiles out.
 */
static uint32_t payload_seq;

static void sample_payload(struct rstx_bcast *b, uint8_t *payload,
			   uint8_t len, void *user)
{
	ARG_UNUSED(b);
	ARG_UNUSED(user);

	payload_seq++;
	for (uint8_t k = 0; k < len; k++) {
		payload[k] = (uint8_t)(payload_seq >> (8u * (k % 4u)));
	}
}

static void sample_data(struct rstx_bcast *b, const uint8_t *payload,
			uint8_t len, void *user)
{
	uint32_t seq = 0u;

	ARG_UNUSED(b);
	ARG_UNUSED(user);

	for (uint8_t k = 0; k < len && k < 4u; k++) {
		seq |= (uint32_t)payload[k] << (8u * k);
	}
	LOG_DBG("payload %u (%u octets)", seq, len);
}

static void bcast_event(struct rstx_bcast *b, enum rstx_bcast_state state,
			const struct rstx_bcast_stats *stats, void *user)
{
	ARG_UNUSED(b);
	ARG_UNUSED(user);

	if (!report_due(state)) {
		return;
	}

	switch (state) {
	case RSTX_BCAST_STATE_SCANNING:
		LOG_INF("scanning (resyncs=%u rearms=%u)",
			stats->resyncs, stats->rearms);
		break;
	case RSTX_BCAST_STATE_SYNCED:
		/* `stale` is the count of receptions this node HEARD and
		 * could not use as a synchronization source, on whichever
		 * of the grounds behind rstx_bcast_stats.stale_syncs
		 * declined them: a header carrying no counter at all, or
		 * a sync Core refused. It belongs on the line an operator reads:
		 * nonzero on a running node means the node is hearing the
		 * network and not using it, and a run of them is what
		 * sends the node back to scanning. */
		LOG_INF("rx beacon %llu (total=%u lost=%u frs=%u fx=%u "
			"stale=%u rearms=%u)",
			(unsigned long long)stats->last_counter, stats->beacons_rx,
			stats->rx_missed_total, stats->first_rx_slot,
			stats->flood_rx, stats->stale_syncs,
			stats->rearms);
		break;
	case RSTX_BCAST_STATE_RUNNING:
		LOG_INF("tx beacon %llu (echoes=%u rearms=%u)",
			(unsigned long long)stats->last_counter,
			stats->echoes_rx, stats->rearms);
		break;
	case RSTX_BCAST_STATE_STALLED:
		/* Nothing is committed to the Core schedule and nothing
		 * could be: this node is off the air until it is restarted.
		 * The sample deliberately does NOT restart it - a stalled
		 * bench node is evidence, and re-initializing the stack
		 * erases it. */
		LOG_ERR("STALLED after %u rearms: no timeframe could be "
			"committed, node is off the air", stats->rearms);
		break;
	default:
		break;
	}
}

#if defined(CONFIG_READYSTX_SAMPLE_STOP)
/*
 * The stop cycle (stop.conf, which says what each line checks): run,
 * rstx_bcast_stop(), observe what the stop left on Core, stay stopped,
 * start again. One delayable work item alternates the two halves, on
 * the system workqueue - the queue the radio's outcomes are replayed
 * through, so its commands are serialized with the slot chain.
 */
static struct rstx_bcast_config stop_cfg;
static struct k_work_delayable stop_work;
static bool stop_stopped;
static unsigned int stop_cycles;
static int64_t stop_at_ms;
static enum rstx_bcast_state stop_state;
static int stop_mic_write;
static int stop_keyless_enable;

/* Core's initial coreMicSize (rstx_core_init), which nothing in this
 * image writes, so writing it changes no value. */
#define STOP_MIC_SIZE 4u

/* How long run `k` lasts: a restart anchors the grid afresh, so a fixed
 * length would stop the node at one phase of its own timeframe every
 * time, and the spread walks the stop across it
 * (CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS). */
static k_timeout_t stop_run_length(unsigned int k)
{
	return K_MSEC(CONFIG_READYSTX_SAMPLE_STOP_RUN_MS +
		      (7u * k) % CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS);
}

static const char *stop_key_word(void)
{
	if (!IS_ENABLED(CONFIG_READYSTX_SECURITY)) {
		return "no cipher";
	}
	return stop_keyless_enable != 0 ? "gone" : "HELD";
}

static void stop_cycle(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct rstx_core *core = rstx_stack_core(&stack);
	int err;

	if (!stop_stopped) {
		stop_at_ms = k_uptime_get();
		rstx_bcast_stop(&bcast);
		stop_state = rstx_bcast_state_get(&bcast);
		stop_mic_write = rstx_core_config_set(core,
						      RSTX_CORE_ATTR_MIC_SIZE,
						      STOP_MIC_SIZE);
		stop_keyless_enable = rstx_core_config_set(
			core, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u);
		if (stop_keyless_enable == 0) {
			/* Enabled without a key: the key was still held.
			 * Reported, and undone so the restart can run. */
			(void)rstx_core_config_set(
				core, RSTX_CORE_ATTR_SECURITY_ENABLED, 0u);
		}
		stop_stopped = true;
		k_work_schedule(dwork,
				K_MSEC(CONFIG_READYSTX_SAMPLE_STOP_PAUSE_MS));
		return;
	}
	stop_stopped = false;
	stop_cycles++;
	err = rstx_bcast_start(&bcast, core, &stop_cfg, bcast_event, NULL);
	LOG_INF("stop %u: stopped at %u ms %s, protection %s, key %s, "
		"restarted at %u ms: %d", stop_cycles,
		(unsigned int)stop_at_ms,
		stop_state == RSTX_BCAST_STATE_IDLE ? "idle" : "NOT IDLE",
		stop_mic_write == 0 ? "off" : "ON", stop_key_word(),
		(unsigned int)k_uptime_get(), err);
	if (err == 0) {
		k_work_schedule(dwork, stop_run_length(stop_cycles));
	} else {
		LOG_ERR("stop %u: the restart failed, the cycle ends",
			stop_cycles);
	}
}
#endif

int main(void)
{
	struct rstx_bcast_config cfg;
	enum rstx_bcast_role role =
		IS_ENABLED(CONFIG_READYSTX_SAMPLE_ROLE_TS) ?
		RSTX_BCAST_ROLE_TS : RSTX_BCAST_ROLE_FOLLOWER;
	int err;

	LOG_INF("ReadySTX bcast, role: %s",
		role == RSTX_BCAST_ROLE_TS ? "timesync" : "follower");

	/* Platform ports, RAL, Core, radio awake -- one call. */
	err = rstx_stack_init(&stack);
	if (err != 0) {
		LOG_ERR("stack init failed: %d", err);
		return err;
	}

	/* Carrier: the number of a channel within the bound PHY's own
	 * plan. Applied while IDLE, before any scheduling, which is the
	 * rule and not a habit: the service refuses the write once an
	 * operation is outstanding, and the value an operation uses is
	 * fixed when it is accepted. */
	err = rstx_ral_conf_set(&stack.ral,
				RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				CONFIG_READYSTX_SAMPLE_CHANNEL);
	if (err != 0) {
		LOG_ERR("channel %d rejected", CONFIG_READYSTX_SAMPLE_CHANNEL);
		return err;
	}
	LOG_INF("channel %d", CONFIG_READYSTX_SAMPLE_CHANNEL);

	/* phyTxPower: signed dBm, written unconditionally even for the 0
	 * dBm default, because an image that never writes the attribute
	 * transmits at whatever the port happens to start with and no log
	 * line says which it was. maxpower.conf raises it to the part's
	 * ceiling. The value is an upper bound and not the power itself:
	 * the port transmits at the highest level its part has that is not
	 * above it, which is the value only where the value is one of
	 * those levels, so the log line says it is a bound. The port
	 * refuses a value above phyMaxTxPower or below the part's lowest
	 * level, so a rejection here is a misconfigured node, and the
	 * sample stops rather than running at the power the port starts
	 * with, which nobody chose. */
	err = rstx_ral_conf_set(&stack.ral, RSTX_RAL_ATTR_PHY_TX_POWER,
				(rstx_ral_conf_value_t)
					(int32_t)CONFIG_READYSTX_SAMPLE_TX_POWER);
	if (err != 0) {
		LOG_ERR("tx power %d dBm rejected: outside the levels this "
			"part has", CONFIG_READYSTX_SAMPLE_TX_POWER);
		return err;
	}
	LOG_INF("tx power %d dBm (upper bound)",
		CONFIG_READYSTX_SAMPLE_TX_POWER);

	/* Network identity: corePanId names this node's network, which a
	 * flood carries nowhere on air - it addresses no destination, so
	 * no PAN accompanies its frames - and which selects the channel
	 * sequence. Every frame announces the node's short address as its
	 * source, so the sample writes one in every build - the
	 * fragment's, or one it DERIVES from the part. */
#if CONFIG_READYSTX_SAMPLE_PAN_ID != 0xffff
	err = rstx_core_config_set(rstx_stack_core(&stack),
				   RSTX_CORE_ATTR_PAN_ID,
				   CONFIG_READYSTX_SAMPLE_PAN_ID);
	if (err != 0) {
		LOG_ERR("corePanId 0x%04x rejected",
			CONFIG_READYSTX_SAMPLE_PAN_ID);
		return err;
	}
	LOG_INF("corePanId 0x%04x", CONFIG_READYSTX_SAMPLE_PAN_ID);
#endif
	if (sample_short_addr() != 0xffffu) {
		err = rstx_core_config_set(rstx_stack_core(&stack),
					   RSTX_CORE_ATTR_SHORT_ADDRESS,
					   sample_short_addr());
		if (err != 0) {
			LOG_ERR("coreShortAddress 0x%04x rejected",
				sample_short_addr());
			return err;
		}
		LOG_INF("coreShortAddress 0x%04x, frames carry it as source",
			sample_short_addr());
	}

#if CONFIG_READYSTX_SAMPLE_RX_RMARKER != 0 || \
	CONFIG_READYSTX_SAMPLE_TX_RMARKER != 0
	/* Bench calibration (READYSTX_SAMPLE_CALIBRATED): rmarker offsets are
	 * unsigned tick counts, the receive one stored ADDRESS-anchored.
	 * Applied while IDLE, before any scheduling. */
	rstx_ral_conf_set(&stack.ral, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
			  (rstx_ral_conf_value_t)CONFIG_READYSTX_SAMPLE_RX_RMARKER);
	rstx_ral_conf_set(&stack.ral, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
			  (rstx_ral_conf_value_t)CONFIG_READYSTX_SAMPLE_TX_RMARKER);
	LOG_INF("rmarker calibration: rx=%d tx=%d ticks",
		CONFIG_READYSTX_SAMPLE_RX_RMARKER,
		CONFIG_READYSTX_SAMPLE_TX_RMARKER);
#endif

#if CONFIG_READYSTX_SAMPLE_REPORT_EVERY != 1
	/* Said at boot because it changes what every later line means: a
	 * run collected from this image reports steady state periodically,
	 * so a reader counting lines is counting reports and not
	 * timeframes. A desk image reports every timeframe and says
	 * nothing here. */
	LOG_INF("report every %d timeframes",
		CONFIG_READYSTX_SAMPLE_REPORT_EVERY);
#endif

	/* The flood layout comes from the protocol's own Kconfig
	 * defaults; the sample does not second-guess it. The mode is
	 * named beside it because a collected console is all a run leaves
	 * behind, and Glossy and RoF differ in which slots carry a
	 * transmission at all - a difference no other line of this log
	 * reports. */
	rstx_bcast_config_default(&cfg, role);
#if CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU != 0
	cfg.timeframe_tu = CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU;
	/* The scan window is a whole period, so it moves with it. */
	cfg.scan_slot_tu = CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU;
#endif
	sample_hop_map(&cfg);
	cfg.payload_cb = sample_payload;
	cfg.data_cb = sample_data;
	LOG_INF("flood: %u slots, %u tx per node, %s", cfg.nslots, cfg.ntx,
		cfg.mode == RSTX_BCAST_ROF ? "rof" : "glossy");
	/* The length is agreed network-wide and read off every frame, so a
	 * node whose console says otherwise hears none of its network's
	 * payloads. */
	LOG_INF("payload: %u octets", cfg.payload_len);
	/* The interval every instance reserves and stops at: the
	 * protocol's default, the longest the field holds, so a desk or
	 * testbed run ends DONE only after some 36 hours. */
	LOG_INF("reserved interval: %u TU", (unsigned int)cfg.duration_tu);
	/* Said at boot because it is what every later line's spacing
	 * means: the period, of which the flood is the head and the rest
	 * the off phase, so a reader timing the beacons is timing a duty
	 * cycle whenever this exceeds the flood (duty.conf). */
	LOG_INF("period: %u TU, flood %u TU, off %u TU",
		(unsigned int)cfg.timeframe_tu,
		(unsigned int)cfg.nslots * cfg.action_slot_tu,
		(unsigned int)(cfg.timeframe_tu -
			       cfg.nslots * cfg.action_slot_tu));

	err = rstx_bcast_start(&bcast, rstx_stack_core(&stack), &cfg,
			       bcast_event, NULL);
	if (err != 0) {
		LOG_ERR("bcast start failed: %d", err);
		return err;
	}

#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
	/* After the start that zeroes the instance. Announced at boot
	 * because it tells a decoder what the `trc` lines below are. */
	trace_slots = cfg.nslots;
	rstx_bcast_frame_cb_set(&bcast, trace_frame, NULL);
	LOG_INF("trace v%d: %u slots per record, %d octet blocks",
		TRACE_VERSION, cfg.nslots,
		CONFIG_READYSTX_SAMPLE_TRACE_BYTES);
#endif

#if defined(CONFIG_READYSTX_SAMPLE_STOP)
	/* After the first start, which the cycle repeats with the same
	 * configuration. */
	stop_cfg = cfg;
	k_work_init_delayable(&stop_work, stop_cycle);
	k_work_schedule(&stop_work, stop_run_length(0u));
	LOG_INF("stop cycle: run %d ms plus up to %d, stopped %d ms",
		CONFIG_READYSTX_SAMPLE_STOP_RUN_MS,
		CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS - 1,
		CONFIG_READYSTX_SAMPLE_STOP_PAUSE_MS);
#endif

	/* Everything runs from radio/work context; main just idles. */
	return 0;
}
