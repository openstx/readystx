/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX bcast sample: one timesync node starts a flood per
 * timeframe, every node relays what it hears, followers synchronize on
 * whichever transmission reaches them first.
 *
 * The variants are .conf fragments next to this file, applied with
 * `-Dbcast_EXTRA_CONF_FILE=<name>.conf`: ts.conf makes the image the
 * timesync node, calibrated.conf applies the measured rmarker values of
 * whichever PHY and part the image binds on a board that does not
 * apply them by default (the nRF52840 DK and the nRF52 DK do, through
 * their board fragments), maxpower.conf transmits at the
 * part's TXPOWER ceiling instead of 0 dBm, and
 * READYSTX_SAMPLE_TESTBED reports periodically instead of per
 * timeframe, for a run whose consoles are collected together.
 * They are sample configuration, so they live here; what the radio
 * does - which PHY, the debug pins - is a
 * ReadySTX snippet, and the flood layout itself is the protocol's
 * (CONFIG_READYSTX_BCAST_NSLOTS / _NTX).
 */

#include <stddef.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
/* The part's own identifier, which every node's short address is
 * derived from in every build and which the trace header also
 * carries. */
#include <zephyr/drivers/hwinfo.h>
#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
#include <zephyr/sys/base64.h>
#include <zephyr/sys/byteorder.h>
#endif

#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
#include <zephyr/settings/settings.h>
#include <zephyr/kvss/nvs.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/crc.h>

#include "tfc_turn.h"
#endif

#include <readystx/readystx.h>
#include <nrf52/nrf52_port.h>
#include <nrf52/nrf52_phy.h>

LOG_MODULE_REGISTER(bcast_sample, CONFIG_READYSTX_LOG_LEVEL);

/** What an image built without CONFIG_READYSTX_BCAST_DIAG prints where a
 *  bench image prints its counters, which every console reader refuses
 *  by: diag.conf and trace.conf build them. */
#define SAMPLE_NO_DIAG "diagnostics not built"

/** The bound PHY's `radioSchedulingLead`, in radio ticks: the port
 * descriptor's scheduling lead for the PHY this image binds. */
#if defined(CONFIG_READYSTX_NRF52_PHY_IEEE)
#define SAMPLE_SCHEDULE_LEAD RSTX_NRF52_IEEE_SCHEDULE_LEAD
#else
#define SAMPLE_SCHEDULE_LEAD RSTX_NRF52_BLE_SCHEDULE_LEAD
#endif

/**
 * `BCAST_TX_LEAD` as this binding states it: the bound PHY's
 * `radioSchedulingLead`, increased by the transmit calibration the
 * sample gives the port (`phyTxRmarkerOffset`), radio ticks at
 * RSTX_NRF52_TICK_FREQ_HZ, expressed in ticks of the system clock the
 * port binds Core to, CONFIG_SYS_CLOCK_TICKS_PER_SEC, and rounded up,
 * so that an instant this many system ticks after another lies at least
 * the lead after it in radio time.
 */
#define SAMPLE_TX_LEAD_SYS                                              \
	((uint32_t)DIV_ROUND_UP(((uint64_t)SAMPLE_SCHEDULE_LEAD +           \
				 CONFIG_READYSTX_SAMPLE_TX_RMARKER) *       \
					CONFIG_SYS_CLOCK_TICKS_PER_SEC,     \
				RSTX_NRF52_TICK_FREQ_HZ))

/** The stack this sample brings up. */
static struct rstx_stack stack;
/** The protocol instance. */
static struct rstx_bcast bcast;

#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
/**
 * Per-slot trace (READYSTX_SAMPLE_TRACE): what every node did with every slot of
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

/** 4 base64 characters per 3 octets, plus the terminator. */
#define TRACE_B64_LEN (((CONFIG_READYSTX_SAMPLE_TRACE_BYTES + 2) / 3) * 4 + 1)

/** The block being packed. */
static uint8_t trace_buf[CONFIG_READYSTX_SAMPLE_TRACE_BYTES];
/** Octets of trace_buf in use. */
static size_t trace_len;
/** Records in the block. */
static uint8_t trace_count;
/** The beacon counter of the block's last record. */
static uint32_t trace_last_counter;
/** The LAYOUT's slot count, not the record's: a scan window describes
 * one slot and a flood frame describes nslots, and a block whose
 * records differed in width would leave a decoder guessing where the
 * next one begins. Every record is packed to this width, so a scan
 * window is one outcome followed by idle slots. */
static uint8_t trace_slots;

/** Octets of the block header. */
#define TRACE_HDR 12u

/**
 * @brief Emit the standing trace block as one base64 `trc` line and empty it.
 */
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

/**
 * @brief The frame observer: pack one completed timeframe into the trace block.
 *
 * One completed timeframe. Runs in Core event context: cooperative
 * and non-blocking, so this only packs octets and hands the
 * finished block to the deferred logger, which does the writing
 * from its own thread.
 *
 * @param b The protocol instance (unused).
 * @param frame The completed timeframe's record.
 * @param user The callback's user data (unused).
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

/**
 * @brief Whether a notification of this state gets a console line.
 *
 * How often a repeated state gets a line. One per notification is
 * what a console read on its own wants; a collection of tens of
 * consoles at once drops lines under load, so READYSTX_SAMPLE_TESTBED
 * raises the period and the repetition is what it throws away.
 *
 * A state CHANGE always reports, whatever the period: the first
 * synchronization IS the join measurement, and a rescan or an early termination is
 * the event a long run exists to catch. What a periodic line replaces
 * costs nothing, because every counter it carries is cumulative.
 *
 * @param state The state notified.
 * @return True for a change of state and for every
 *         CONFIG_READYSTX_SAMPLE_REPORT_EVERY-th repetition of one.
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

 */
/**
 * @brief The address a deployment assigns this node after the image is
 *        built.
 *
 * One word each node's copy of the image carries: a deployment's
 * tooling writes a distinct value into it per node, and the image as
 * built holds 0xffff, unassigned. Read through a volatile so the word in flash is
 * the word used, the compiler folding in no value of its own.
 * Implementation-level, not an OpenSTX primitive.
 */
__attribute__((used, section(".rodata.rstx_node_addr")))
const volatile uint16_t rstx_sample_node_addr = 0xffffu;

/**
 * @brief The short address this node announces.
 *
 * The short address this node announces.
 *
 * `READYSTX_SAMPLE_SHORT_ADDR` is an override: any value but `0xffff`
 * is written as it stands, which is what the netid fragments use to put
 * two known identities on the air. Without it, the address a deployment
 * wrote into the image (`rstx_sample_node_addr`) is used. A protected
 * image takes no other: the upper layer of a protected network gives
 * every node an address no other node uses, which a
 * fold of the part's identifier does not guarantee, so without an
 * assigned address the address stays unassigned and bring-up refuses.
 * An unprotected image without one has its address
 * DERIVED from the part, because every frame announces a source and
 * needs one that is the node's own rather than a placeholder a fleet
 * shares.
 *
 * The fold is the exclusive-or of the device identifier's four 16-bit
 * words, which uses every bit the part supplies and folded without a
 * collision over every board it was read on (51 of them). `0xffff`
 * is the unassigned value and `0xfffe` is reserved beside it, so a node
 * that folded to either takes `0xfffd` rather than reading as
 * unassigned; no board measured folds there, and the substitution is
 * what stops a part that did from announcing nothing to a start that
 * requires an address. A part with no identifier at all leaves
 * the address unassigned, and the start then refuses - which says so at
 * the console rather than airing frames nobody can attribute.
 *
 * @return The configured override, the assigned address, the fold of
 *         the part's device identifier on an unprotected image, or 0xffff
 *         where none of them applies.
 */
static uint16_t sample_short_addr(void)
{
	uint8_t id[8];
	uint16_t fold = 0;
	int got;

	if (CONFIG_READYSTX_SAMPLE_SHORT_ADDR != 0xffff) {
		return (uint16_t)CONFIG_READYSTX_SAMPLE_SHORT_ADDR;
	}
	if (rstx_sample_node_addr != 0xffffu) {
		return rstx_sample_node_addr;
	}
	if (IS_ENABLED(CONFIG_READYSTX_SECURITY)) {
		return 0xffffu;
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
/** One member's bit of the map. */
#define SAMPLE_HOP_BIT(ch) | ((uint64_t)1u << (ch))
/** The map the build names. */
#define SAMPLE_HOP_MAP \
	((uint64_t)0u FOR_EACH(SAMPLE_HOP_BIT, (), SAMPLE_HOP_MEMBERS))
#else
/** The empty map: no list was built in. */
#define SAMPLE_HOP_MAP ((uint64_t)0u)
#endif

/**
 * @brief Give the configuration the channel map the build names.
 *
 * @param cfg The configuration to write.
 */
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
	 * the evidence a run leaves behind, and "hopping over 1
	 * channels" beside the base channel this image was built for does
	 * not say WHICH member a node is on - which is the whole question
	 * for a node parked on one. */
	LOG_INF("hopping over %u channels: %s", n,
		CONFIG_READYSTX_SAMPLE_HOP_CHANNELS);
}

/**
 * @brief Give the configuration the protection and network key the build
 *        selects.
 *
 * The protocol's protection and network key, which an image built with a
 * cipher sets on and to the key it was built with: every node of the
 * network takes the same fragment and the same key. The build has
 * refused a key string that is not 32 hexadecimal characters
 * (CMakeLists.txt), so the parse below meets none; it is written not to
 * run off the end anyway, because a constant that reaches here wrong is
 * one nothing else would report.
 *
 * @param cfg   The configuration to write.
 * @param sched What the start is given, which carries the key.
 * @return 0, or -EINVAL where the key string is not 32 hexadecimal characters.
 */
static int sample_protection(struct rstx_bcast_config *cfg,
			     struct rstx_bcast_sched *sched)
{
#if defined(CONFIG_READYSTX_SECURITY)
	static const char key_hex[] = CONFIG_READYSTX_SAMPLE_NETWORK_KEY;

	for (size_t i = 0; i < sizeof(sched->network_key); i++) {
		unsigned int hi;
		unsigned int lo;

		if (key_hex[2 * i] == '\0' || key_hex[2 * i + 1] == '\0') {
			return -EINVAL;
		}
		hi = (unsigned int)key_hex[2 * i];
		lo = (unsigned int)key_hex[2 * i + 1];
		hi = (hi >= 'a') ? (hi - 'a' + 10u) :
		     (hi >= 'A') ? (hi - 'A' + 10u) : (hi - '0');
		lo = (lo >= 'a') ? (lo - 'a' + 10u) :
		     (lo >= 'A') ? (lo - 'A' + 10u) : (lo - '0');
		if (hi > 15u || lo > 15u) {
			return -EINVAL;
		}
		sched->network_key[i] = (uint8_t)((hi << 4) | lo);
	}
	cfg->protect = true;
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	/* The store kept in flash holds what the device carried under the
	 * key across a reboot, so the key is not fresh. */
	sched->key_fresh = false;
#else
	/* The key is installed at every boot, and a key installed after
	 * the Core is initialised is treated as fresh; this binding keeps
	 * no TFC store (sample_tfc_load). The key is compiled in, so a
	 * reboot installs the same octets and the timesync node's TFC
	 * comes back under them, its nonces kept apart only by the IV seed
	 * its Core draws anew at the enable. */
	sched->key_fresh = true;
#endif
#else
	ARG_UNUSED(cfg);
	ARG_UNUSED(sched);
#endif
	return 0;
}

/**
 * @brief A duration in TU, in microseconds.
 *
 * Core's TU is its initial one, the whole radio ticks of the nRF52's
 * 16 MHz clock in one 32.768 kHz period, 488 ticks or 30.5 us, which
 * this sample does not change.
 *
 * @param tu The duration in TU.
 * @return The duration in us.
 */
static uint64_t sample_tu_us(uint32_t tu)
{
	return (uint64_t)tu * (16000000u / 32768u) / 16u; /* bare: TU in us */
}

#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
/** The settings subtree the TFC record is kept under. */
#define SAMPLE_TFC_SUBTREE "rstx"
/** The name of the record below the subtree. */
#define SAMPLE_TFC_NAME "tfc"
/** The full settings key: the subtree and the name. */
#define SAMPLE_TFC_KEY SAMPLE_TFC_SUBTREE "/" SAMPLE_TFC_NAME
/** R, the TFC values one written base reserves. */
#define SAMPLE_TFC_RESERVE ((uint64_t)CONFIG_READYSTX_SAMPLE_TFC_PERSIST_RESERVE)
/** K, the writes the active NVS sector holds between two boots. */
#define SAMPLE_TFC_WRITES ((size_t)CONFIG_READYSTX_SAMPLE_TFC_PERSIST_WRITES)
/** One write's room in an NVS sector: an allocation table entry and the
 *  record's sixteen octets. */
#define SAMPLE_TFC_ENTRY_OCTETS 24u /* bare: size of one NVS entry */
/** The least interval between a write's end and the next arm, in us. */
#define SAMPLE_TFC_ARM_CLEAR_US 1000u /* bare: 1 ms clear of the next arm */

/** The record's states. */
enum tfc_state {
	/** No TFC the device carried reaches the base plus R. */
	TFC_CLEAN = 0,
	/** The store cannot say what the device carried, until a key is
	 *  declared fresh. */
	TFC_UNKNOWN = 1,
};

/** The record flash holds: a base, its state and their check. */
struct tfc_rec {
	uint64_t base;	/**< No TFC the device carried reaches base + R. */
	uint32_t state;	/**< enum tfc_state. */
	uint32_t check;	/**< tfc_rec_check() of the octets before it. */
};

/** The octets of a record its check covers: the base and the state. */
#define SAMPLE_TFC_CHECKED_OCTETS offsetof(struct tfc_rec, check) /* bare: size */

/* A record write is four flash words, which the write budget prices,
 * with the check after the twelve octets it covers. */
BUILD_ASSERT(sizeof(struct tfc_rec) == 16u, /* bare: size */
	     "a record is four words");
BUILD_ASSERT(offsetof(struct tfc_rec, check) == 12u, /* bare: offset */
	     "the check follows base and state");

/** The partition the settings subsystem keeps its NVS on, as settings
 *  names it. */
#if DT_HAS_CHOSEN(zephyr_settings_partition)
#define SAMPLE_TFC_PARTITION DT_PARTITION_ID(DT_CHOSEN(zephyr_settings_partition))
#else
#define SAMPLE_TFC_PARTITION PARTITION_ID(storage_partition)
#endif
/** The octets read at a time when the partition is checked for writes. */
#define SAMPLE_TFC_SCAN_OCTETS 64u /* bare: size of the scan buffer */

/** Guards the store's state between the protocol and the writer. */
static struct k_spinlock tfc_lock;
/** The record flash holds, as last written. */
static struct tfc_rec tfc_flash;
/** Whether a record was read at boot. */
static bool tfc_read_any;
/** A base the next clean write is to store, 0 where none is due. */
static uint64_t tfc_base_due;
/** The greatest TFC kept since boot, or below the boot's base. */
static uint32_t tfc_kept;
/** Whether `tfc_kept` holds a value. */
static bool tfc_kept_any;
/** Whether the store cannot say what the device carried: latched, and
 *  written to flash as TFC_UNKNOWN where it can be. */
static bool tfc_unknown;
/** Whether the unknown state is still to be written to flash. */
static bool tfc_mark_due;
/** Whether the reserve's end has been reported. */
static bool tfc_end_said;
/** Whether the active sector has refused a base since the store's last
 *  step: no base is due until the next step, and the run is held below
 *  the reserve. */
static bool tfc_full;
/** The settings partition's NVS instance, for its room. */
static struct nvs_fs *tfc_fs;
/** The off phase after a flood, less the arm's clearance, in us. */
static uint32_t tfc_window_us;
/** The uptime, in system ticks, at which the last flood ended. */
static int64_t tfc_flood_end;
/** The TFCs the store's write was handed in this run (tfc_turn.h). */
static struct sample_tfc_turn tfc_turns;

/** The writer's queue's priority: below the protocol's work queue and
 *  the main thread, and one above the lowest application priority, where
 *  the deferred log thread runs by default, so a log burst does not hold
 *  a due write past the off phase it was handed. */
#define SAMPLE_TFC_QUEUE_PRIO (K_LOWEST_APPLICATION_THREAD_PRIO - 1)
/* The port's CryptoCell seed helper runs a handed-over draw one
 * priority above this queue, so a write does not hold a draw past its
 * bound (READYSTX_NRF52_IV_SEED_CC310). */
/** The writer's queue, below the protocol's. */
static struct k_work_q tfc_queue;
K_THREAD_STACK_DEFINE(tfc_queue_stack,
		      CONFIG_READYSTX_SAMPLE_TFC_PERSIST_STACK_SIZE);
/** Writes the due base on `tfc_queue`. */
static struct k_work tfc_write_work;

/**
 * @brief The check a record carries: the CRC-32 of its base and state.
 *
 * A flash cell fails towards a cleared bit, and a record whose base
 * lost bits is otherwise a well-formed clean record with a lower base,
 * TFC_CLEAN being 0; the check makes it one that fails, so the store
 * reads it as corrupt.
 *
 * @param rec The record.
 * @return The CRC-32 of its first SAMPLE_TFC_CHECKED_OCTETS octets.
 */
static uint32_t tfc_rec_check(const struct tfc_rec *rec)
{
	return crc32_ieee((const uint8_t *)rec, SAMPLE_TFC_CHECKED_OCTETS);
}

/**
 * @brief Read the stored record, from settings_load_subtree_direct().
 *
 * A record of another length, unreadable, whose check fails, or naming
 * no state this store writes is corrupt, and the store then cannot say
 * what the device carried.
 *
 * @param key     The name below the subtree.
 * @param len     The stored value's length.
 * @param read_cb The settings read.
 * @param cb_arg  Its argument.
 * @param param   Unused.
 * @return 0.
 */
static int tfc_base_load(const char *key, size_t len,
			 settings_read_cb read_cb, void *cb_arg, void *param)
{
	struct tfc_rec rec;

	ARG_UNUSED(param);
	if (!settings_name_steq(key, SAMPLE_TFC_NAME, NULL)) {
		return 0;
	}
	tfc_read_any = true;
	if (len != sizeof(rec) ||
	    read_cb(cb_arg, &rec, sizeof(rec)) != (ssize_t)sizeof(rec) ||
	    rec.check != tfc_rec_check(&rec) || rec.state > TFC_UNKNOWN) {
		tfc_unknown = true;
		return 0;
	}
	tfc_flash = rec;
	return 0;
}

/**
 * @brief Whether the active NVS sector holds `writes` more writes.
 *
 * @param writes How many.
 * @return True where it does.
 */
static bool tfc_room_for(size_t writes)
{
	return tfc_fs != NULL &&
	       nvs_sector_max_data_size(tfc_fs) >= writes * SAMPLE_TFC_ENTRY_OCTETS;
}

/**
 * @brief Write a record, where the active sector takes it without an erase.
 *
 * A clean record is written only where the sector also holds the unknown
 * mark after it, so a store that latches after any clean write has room
 * to say so.
 *
 * @param base  The base.
 * @param state The state.
 * @return 0; -ENOSPC where the active sector cannot take it, and the
 *         mark after a clean one, without an erase, so it is not made;
 *         -EIO where the write fails.
 */
static int tfc_rec_write(uint64_t base, enum tfc_state state)
{
	struct tfc_rec rec = { .base = base, .state = (uint32_t)state };

	rec.check = tfc_rec_check(&rec);
	if (!tfc_room_for((state == TFC_CLEAN) ? 2u : 1u)) {
		return -ENOSPC;
	}
	if (settings_save_one(SAMPLE_TFC_KEY, &rec, sizeof(rec)) != 0) {
		return -EIO;
	}
	tfc_flash = rec;
	return 0;
}

/**
 * @brief Latch the store unknown; its mark is due in flash.
 */
static void tfc_latch_unknown(void)
{
	k_spinlock_key_t key = k_spin_lock(&tfc_lock);

	tfc_unknown = true;
	tfc_base_due = 0u;
	tfc_mark_due = true;
	k_spin_unlock(&tfc_lock, key);
}

/**
 * @brief Write the unknown mark, where flash takes it.
 *
 * Where the write fails, a boot reading the record that stands answers
 * from it: one of the residuals READYSTX_SAMPLE_TFC_PERSIST states.
 */
static void tfc_mark_write(void)
{
	tfc_mark_due = false;
	(void)tfc_rec_write(tfc_flash.base, TFC_UNKNOWN);
}

/**
 * @brief Whether a write begun now ends the window's budget before the
 *        next arm's clearance.
 *
 * @param since The uptime, in system ticks, at which the window opened.
 * @return True where it does.
 */
static bool tfc_window_holds(int64_t since)
{
	return k_ticks_to_us_floor64(k_uptime_ticks() - since) +
	       CONFIG_READYSTX_SAMPLE_TFC_PERSIST_WRITE_US <= tfc_window_us;
}

/**
 * @brief Write the due base or the unknown mark, on the writer's queue,
 *        between two floods.
 *
 * Runs after a flood whose next cycle is a flood, inside the off phase:
 * with the scheduler locked, the time since the flood ended is checked
 * against the window that leaves the next arm a millisecond clear past
 * the write's budget before each write, and the write follows at once,
 * so no thread runs between the two; an interrupt can, and is the
 * residual. A base the active sector cannot take without an erase is
 * not made: the store stays clean, no base is due again until its next
 * step, and the run is held below the reserve the last base gave it,
 * where the timesync node's run ends and starts again behind the step
 * (restart_run). A write that fails latches the store unknown, its mark
 * written at once where the window still holds a write and otherwise at
 * the first later flood whose window check admits it. A write the window
 * check refuses stays due and is tried again after each later flood
 * whose next cycle is a flood (tfc_turn), so it lands at the first one
 * whose window admits it, which need not be the next.
 *
 * @param work Unused.
 */
static void tfc_base_write(struct k_work *work)
{
	k_spinlock_key_t key = k_spin_lock(&tfc_lock);
	uint64_t value = tfc_unknown ? 0u : tfc_base_due;
	bool mark = tfc_mark_due;
	int64_t since = tfc_flood_end;
	int err = 0;

	k_spin_unlock(&tfc_lock, key);
	ARG_UNUSED(work);
	if (value == 0u && !mark) {
		return;
	}
	k_sched_lock();
	if (!tfc_window_holds(since)) {
		k_sched_unlock();
		LOG_DBG("tfc store: write skipped for its window");
		return;
	}
	if (value != 0u) {
		err = tfc_rec_write(value, TFC_CLEAN);
		if (err == 0 || err == -ENOSPC) {
			key = k_spin_lock(&tfc_lock);
			tfc_base_due = 0u;
			tfc_full = (err == -ENOSPC);
			k_spin_unlock(&tfc_lock, key);
		} else {
			tfc_latch_unknown();
			mark = tfc_window_holds(since);
		}
	}
	if (mark) {
		tfc_mark_write();
	}
	k_sched_unlock();
	if (err == -ENOSPC) {
		LOG_WRN("tfc store: sector full, base %llu not made; held "
			"below %llu until the store's step", (unsigned long long)value,
			(unsigned long long)(tfc_flash.base + SAMPLE_TFC_RESERVE));
	} else if (err != 0) {
		LOG_ERR("tfc store: base %llu not written; held below %llu",
			(unsigned long long)value,
			(unsigned long long)(tfc_flash.base + SAMPLE_TFC_RESERVE));
	}
}

/**
 * @brief After a flood, the writer's turn: from the store's write of the
 *        next flood timeframe's TFC.
 *
 * The protocol hands its store the TFC of a flood timeframe at that
 * timeframe's opening, which runs in the end event of the last action of
 * the cycle before it, so where that cycle was a flood
 * of this run - the TFC handed before it this one less one - the flood
 * has ended and its off phase lies ahead, which the write's window is
 * measured against. The first TFC of a run, handed inside the start, and
 * the first after a discovery window, whose cycle leaves no off phase it
 * could use, give no turn.
 *
 * @param tfc The TFC handed to the store's write.
 */
static void tfc_turn(uint32_t tfc)
{
	k_spinlock_key_t key;
	bool turn;
	bool due;

	key = k_spin_lock(&tfc_lock);
	turn = sample_tfc_turn_take(&tfc_turns, tfc) && tfc_window_us != 0u;
	due = turn && (tfc_base_due != 0u || tfc_mark_due);
	if (due) {
		tfc_flood_end = k_uptime_ticks();
	}
	k_spin_unlock(&tfc_lock, key);
	if (due) {
		(void)k_work_submit_to_queue(&tfc_queue, &tfc_write_work);
	}
}

/**
 * @brief A run begins: the next TFC handed to the store gives no turn.
 */
static void tfc_turn_reset(void)
{
	k_spinlock_key_t key = k_spin_lock(&tfc_lock);

	sample_tfc_turn_reset(&tfc_turns);
	k_spin_unlock(&tfc_lock, key);
}

static void sample_tfc_rotate(void);

/**
 * @brief Whether the settings partition holds anything but erased flash.
 *
 * Read before the partition is mounted, since a mount writes to an
 * erased one. Only an erased partition says that the device carried
 * nothing under the key; one holding writes and no record the store
 * reads - a name entry or a value lost to damage, or writes of another
 * kind - cannot say.
 *
 * @return 0 where every octet reads erased, 1 where one does not, and a
 *         negative errno where the partition cannot be read.
 */
static int tfc_partition_written(void)
{
	const struct flash_area *fa;
	uint8_t buf[SAMPLE_TFC_SCAN_OCTETS];
	uint8_t erased;
	int rc = flash_area_open(SAMPLE_TFC_PARTITION, &fa);

	if (rc != 0) {
		return rc;
	}
	erased = flash_area_erased_val(fa);
	for (size_t off = 0u; off < fa->fa_size && rc == 0; off += sizeof(buf)) {
		size_t n = MIN(sizeof(buf), fa->fa_size - off);

		rc = flash_area_read(fa, (off_t)off, buf, n);
		for (size_t i = 0u; i < n && rc == 0; i++) {
			if (buf[i] != erased) {
				rc = 1;
			}
		}
	}
	flash_area_close(fa);
	return rc;
}

/**
 * @brief The store's flash at boot, before the network is brought up.
 *
 * A binding requirement of this store: everything here runs before the
 * RAL and Core are initialised, so its erases - an NVS mount's, and the
 * rotation of sample_tfc_rotate - fall where no radio operation can be
 * late.
 *
 * The invariant: no TFC the device carried under the key reaches what
 * the store answers, but for the residuals READYSTX_SAMPLE_TFC_PERSIST
 * states: the unknown mark unwritten, its write failing or its turn not
 * yet come, and a damaged entry header. The writer's queue is started,
 * the partition checked for writes, mounted and the record loaded; a
 * record that is unknown stays so, one in any state but clean, corrupt
 * or unreadable is read as unknown, and so is a partition that holds
 * writes and no record (tfc_partition_written). The rotation and the
 * new base are sample_tfc_rotate's, the step a start after a reserved
 * interval takes too. An
 * erased partition holds no record: the device then counts from 0 under
 * a key it may have carried TFC values under, its nonces apart only by
 * its IV seed. The unknown store is left by declaring a key fresh, or
 * by erasing the partition, which also forgets what was carried.
 */
static void sample_tfc_boot(void)
{
	void *storage = NULL;
	int written = tfc_partition_written();

	k_work_queue_start(&tfc_queue, tfc_queue_stack,
			   K_THREAD_STACK_SIZEOF(tfc_queue_stack),
			   SAMPLE_TFC_QUEUE_PRIO, NULL);
	k_work_init(&tfc_write_work, tfc_base_write);
	if (settings_subsys_init() != 0 ||
	    settings_load_subtree_direct(SAMPLE_TFC_SUBTREE, tfc_base_load,
					 NULL) != 0 ||
	    settings_storage_get(&storage) != 0 || storage == NULL) {
		tfc_unknown = true;
	}
	tfc_fs = storage;
	if (tfc_read_any && tfc_flash.state != TFC_CLEAN) {
		tfc_unknown = true;
	}
	if (written < 0 || (written > 0 && !tfc_read_any)) {
		LOG_ERR("tfc store: the settings partition %s",
			(written < 0) ? "cannot be read" :
			"holds writes and no record");
		tfc_unknown = true;
	}
	sample_tfc_rotate();
}

/**
 * @brief The store's step between two runs: a fresh sector and a new base.
 *
 * Taken at boot, and before the start after a reserved interval, both
 * while no radio operation is pending, so the erase a rotation makes
 * falls where none can be late. Where the active sector cannot take K
 * more writes and the unknown mark it is rotated, and its room checked
 * again; a clean base S then becomes S + R, written before anything
 * airs, which bounds every TFC carried below it, so the run that
 * follows has at least K writes and a reserve of its own. An unknown
 * store is written so where flash takes it.
 */
static void sample_tfc_rotate(void)
{
	k_spinlock_key_t key;
	uint64_t boot;

	key = k_spin_lock(&tfc_lock);
	tfc_base_due = 0u;
	tfc_end_said = false;
	tfc_full = false;
	k_spin_unlock(&tfc_lock, key);
	if (!tfc_room_for(SAMPLE_TFC_WRITES + 1u) &&
	    (tfc_fs == NULL || nvs_sector_use_next(tfc_fs) != 0 ||
	     !tfc_room_for(SAMPLE_TFC_WRITES + 1u))) {
		LOG_ERR("tfc store: no room for %u writes",
			(unsigned int)SAMPLE_TFC_WRITES);
		tfc_unknown = true;
	}
	if (tfc_unknown) {
		LOG_ERR("tfc store: cannot say what was carried; a start as "
			"the timesync node needs a key declared fresh");
		tfc_latch_unknown();
		tfc_mark_write();
		return;
	}
	boot = tfc_read_any ? tfc_flash.base + SAMPLE_TFC_RESERVE : 0u;
	if (tfc_rec_write(boot, TFC_CLEAN) != 0) {
		LOG_ERR("tfc store: boot write failed");
		tfc_latch_unknown();
		tfc_mark_write();
		return;
	}
	if (boot > 0u) {
		tfc_kept = (boot - 1u > UINT32_MAX) ? UINT32_MAX :
			   (uint32_t)(boot - 1u);
		tfc_kept_any = true;
	}
	LOG_INF("tfc store: %s, resuming at %llu",
		tfc_read_any ? "record loaded" : "no record",
		(unsigned long long)boot);
	tfc_read_any = true;
}

/**
 * @brief Whether the node raises Core's counter to the store's base.
 *
 * The timesync node does, where its store can say what it carried and
 * holds a base; a follower takes its TFC from the network.
 *
 * @param role The role the build gives the node.
 * @return true where sample_tfc_raise() writes the counter.
 */
static bool sample_tfc_raises(enum rstx_bcast_role role)
{
	return !tfc_unknown && role == RSTX_BCAST_ROLE_TS &&
	       tfc_flash.base != 0u;
}

/**
 * @brief Raise Core's counter to the boot TFC on the timesync node.
 *
 * The timesync node originates the network's TFC, so its first timeframe
 * takes the boot TFC; a follower takes its TFC from the network. Core
 * takes the write only before it schedules its first timeframe, so the
 * Core it is made on is one that has scheduled none: at boot, or
 * initialised again at a restart (sample_core_again).
 *
 * @param core The Core the protocol starts on.
 * @param role The role the build gives the node.
 * @return 0, or the refusal of the counter's write.
 */
static int sample_tfc_raise(struct rstx_core *core, enum rstx_bcast_role role)
{
	int err;

	if (!sample_tfc_raises(role)) {
		return 0;
	}
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_TIMEFRAME_COUNTER,
				   (tfc_flash.base < RSTX_CORE_TFC_LIMIT) ?
				   tfc_flash.base : RSTX_CORE_TFC_LIMIT - 1u);
	if (err != 0) {
		LOG_ERR("coreTimeframeCounter %llu rejected",
			(unsigned long long)tfc_flash.base);
	}
	return err;
}

/**
 * @brief The off phase a write may use, from the run's layout.
 *
 * Read before the start from the network's slot. The run's layout is
 * fixed while it runs, and the store's write the window is measured from
 * is handed in the chain at the conclusion of the flood's last action
 * (tfc_turn), so the window runs from that conclusion to the next
 * timeframe's start, less the clearance (sample_tu_us).
 *
 * @param off_tu The TU from a flood's end to the next timeframe's start.
 */
static void sample_tfc_window(uint32_t off_tu)
{
	uint64_t off_us = sample_tu_us(off_tu);

	tfc_window_us = (off_us > SAMPLE_TFC_ARM_CLEAR_US) ?
			(uint32_t)(off_us - SAMPLE_TFC_ARM_CLEAR_US) : 0u;
	if (tfc_window_us <= CONFIG_READYSTX_SAMPLE_TFC_PERSIST_WRITE_US) {
		tfc_window_us = 0u;
		LOG_ERR("tfc store: an off phase of %u TU leaves no write "
			"window; the run is held below %llu", off_tu,
			(unsigned long long)(tfc_flash.base + SAMPLE_TFC_RESERVE));
	}
}

/**
 * @brief The TFC store's read: the greatest TFC the device carried.
 *
 * Unknown where the store is latched so; otherwise the greatest kept since boot, or below the boot TFC, or no
 * record.
 *
 * @param user Unused.
 * @param last Where the greatest TFC goes.
 * @return The record.
 */
static enum rstx_bcast_tfc_record sample_tfc_load(void *user, uint32_t *last)
{
	ARG_UNUSED(user);
	if (tfc_unknown) {
		return RSTX_BCAST_TFC_UNKNOWN;
	}
	if (!tfc_kept_any) {
		return RSTX_BCAST_TFC_NONE;
	}
	*last = tfc_kept;
	return RSTX_BCAST_TFC_LAST;
}

/**
 * @brief The TFC store's write: keep the TFC below the flash's reserve.
 *
 * Called with the TFC of every timeframe the protocol is about to
 * schedule. A TFC below the base's reserve, base + R, is kept. Once half
 * the reserve is spent a new base, the TFC itself, is due, and the writer
 * stores it after the first later flood whose window check admits it,
 * unless the active sector has refused a base since the store's last
 * step. On the timesync node a TFC at or above
 * the reserve is not kept, and the protocol ends before that timeframe.
 * A follower handed a TFC its base does not cover - a network numbered
 * past it - writes that TFC as its base before returning, and keeps it
 * where the write lands; where it does not, the store is latched unknown
 * and the follower relays on.
 *
 * @param user Unused.
 * @param tfc  The TFC of the timeframe about to be scheduled.
 * @return 0 where it is kept, -ENOSPC where it is not.
 */
static int sample_tfc_save(void *user, uint32_t tfc)
{
	k_spinlock_key_t key;
	bool end = false;
	bool lag = false;
	int err = 0;

	ARG_UNUSED(user);
	key = k_spin_lock(&tfc_lock);
	if (tfc_unknown && !IS_ENABLED(CONFIG_READYSTX_SAMPLE_ROLE_TS)) {
		/* A follower's latched store keeps nothing more. The
		 * timesync node's reserve still stands: it runs to it. */
		err = -ENOSPC;
	} else if ((uint64_t)tfc >= tfc_flash.base + SAMPLE_TFC_RESERVE) {
		err = -ENOSPC;
		if (IS_ENABLED(CONFIG_READYSTX_SAMPLE_ROLE_TS)) {
			end = !tfc_end_said;
			tfc_end_said = true;
		} else {
			lag = true;
		}
	} else {
		if (!tfc_kept_any || tfc > tfc_kept) {
			tfc_kept = tfc;
			tfc_kept_any = true;
		}
		if ((uint64_t)tfc >= tfc_flash.base + SAMPLE_TFC_RESERVE / 2u &&
		    tfc_base_due == 0u && !tfc_unknown && !tfc_full) {
			tfc_base_due = tfc;
		}
	}
	k_spin_unlock(&tfc_lock, key);
	if (end) {
		LOG_ERR("tfc store: reserve reached at %u; the run ends and "
			"starts again behind the store's step", tfc);
	}
	if (lag) {
		/* A follower handed a TFC its base does not cover - a network
		 * numbered past it - writes the covering base before the
		 * timeframe is scheduled, at the opening, at least an off
		 * phase before the next timeframe's first arm, where the
		 * layout's off phase holds the write's budget: no TFC it airs
		 * passes a clean record flash holds. One the sector cannot
		 * take, or that fails, latches the store unknown, its mark
		 * written at the first later flood whose window check admits
		 * it, where the sector holds it,
		 * since every clean write left room for it, and the follower
		 * relays on. A layout with no write window does not reach
		 * here: a persisting follower's start is refused on one
		 * (main). */
		if (tfc_window_us != 0u && tfc_rec_write(tfc, TFC_CLEAN) == 0) {
			key = k_spin_lock(&tfc_lock);
			tfc_kept = tfc;
			tfc_kept_any = true;
			tfc_base_due = 0u;
			k_spin_unlock(&tfc_lock, key);
			err = 0;
		} else {
			tfc_latch_unknown();
			LOG_ERR("tfc store: a follower's base %u not written",
				tfc);
		}
	}
	tfc_turn(tfc);
	return err;
}

/**
 * @brief Whether the run ended at the store's reserve.
 *
 * True where the timesync node's store answered at its reserve that it
 * did not keep a TFC since the store's last step: the run's
 * `RSTX_BCAST_STATE_TFC_SPENT` is then the store's end, which the
 * store's next step lifts, and not the counter's, which stays final.
 *
 * @return Whether the store's reserve was reached.
 */
static bool sample_tfc_store_ended(void)
{
	k_spinlock_key_t key = k_spin_lock(&tfc_lock);
	bool ended = tfc_end_said;

	k_spin_unlock(&tfc_lock, key);
	return ended;
}
#else
/**
 * @brief The TFC store's read on this binding: no floor.
 *
 * The default image keeps nothing across a restart, so it cannot say
 * which TFC values the device carried under the key, and answers so: a
 * protected start of the timesync node is taken only under a key
 * declared fresh.
 *
 * @param user Unused.
 * @param last Unused.
 * @return RSTX_BCAST_TFC_UNKNOWN.
 */
static enum rstx_bcast_tfc_record sample_tfc_load(void *user, uint32_t *last)
{
	ARG_UNUSED(user);
	ARG_UNUSED(last);
	return RSTX_BCAST_TFC_UNKNOWN;
}

/**
 * @brief The TFC store's write on this binding: nothing is kept.
 *
 * @param user Unused.
 * @param tfc  Unused.
 * @return 0: nothing is asked of it, the read answering no floor.
 */
static int sample_tfc_save(void *user, uint32_t tfc)
{
	ARG_UNUSED(user);
	ARG_UNUSED(tfc);
	return 0;
}

/**
 * @brief Whether the run ended at the store's reserve: never, on this
 *        binding, whose store keeps nothing and refuses nothing.
 *
 * @return False.
 */
static bool sample_tfc_store_ended(void)
{
	return false;
}
#endif

/**
 * @brief Zero a key's octets so that the compiler keeps the stores.
 *
 * A plain memset of an object whose lifetime ends right after it is a
 * dead store the optimiser may drop, which would leave the octets on
 * the stack; writes through a volatile pointer are kept.
 *
 * @param key The octets to zero.
 * @param len Their number.
 */
static void sample_key_wipe(uint8_t *key, size_t len)
{
	volatile uint8_t *v = key;

	for (size_t i = 0; i < len; i++) {
		v[i] = 0u;
	}
}


/*
 * What this node floods and what it is handed. The timesync node's
 * application hands down the payload of the floods that follow - here a number
 * advanced once per timeframe, the least an application floods to tell one
 * timeframe's payload from the next - and a follower is handed it once
 * per timeframe. Neither is reported on the lines a console reader
 * parses: the delivery is logged at debug level, which a default build
 * compiles out.
 */
/** The number the timesync node floods, advanced once per timeframe. */
static uint32_t payload_seq;
/** The configured payload length, which every request is made at. */
static uint8_t payload_len;

/**
 * @brief Hand the protocol the payload of the floods that follow.
 *
 * Advances the number and makes it the latest `PROTOCOL-DATA.request`,
 * least significant octet first over the configured length: once before
 * the start, for the first timeframe, and from every beacon the
 * timesync node reports sent, which follows that timeframe's first
 * commit, so each request is the next timeframe's payload. A stop between a
 * beacon's airing and the report that it was sent - the stop cycle's
 * (READYSTX_SAMPLE_STOP) - leaves that timeframe's payload as the request a restart
 * floods first, so its number is flooded in two runs.
 */
static void sample_payload_next(void)
{
	uint8_t payload[RSTX_CORE_MAX_DATA_LEN_LIMIT];

	payload_seq++;
	for (uint8_t k = 0; k < payload_len; k++) {
		payload[k] = (uint8_t)(payload_seq >> (8u * (k % 4u)));
	}
	(void)rstx_bcast_data_request(&bcast, payload, payload_len);
}

/**
 * @brief The data callback: log the payload a follower is handed.
 *
 * @param b The protocol instance (unused).
 * @param payload The payload.
 * @param len Its length in octets.
 * @param user The callback's user data (unused).
 */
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
			const struct rstx_bcast_stats *stats, void *user);

/** Whether the run's start has made its own report: every RUNNING
 *  report after it is a beacon sent. */
static bool run_reported;

/**
 * @brief A start is about to be made: its own report comes next.
 */
static void sample_run_begins(void)
{
	run_reported = false;
}

/** What the first start was given, which every start after the reserved
 *  interval is given again; its key octets are zero, parsed anew for
 *  each start, so no copy of them stays in RAM across the run. */
static struct rstx_bcast_sched run_sched;
/** The run's timeframe, as the configure took it, in TU. */
static uint32_t run_timeframe_tu;
/** Starts the protocol again once its reserved interval has ended. */
static struct k_work_delayable restart_work;

/**
 * @brief Write the node's network identity to its Core.
 *
 * corePanId names this node's network, which a flood carries nowhere on
 * air - it addresses no destination, so no PAN accompanies its frames -
 * and which selects the channel sequence. Every frame announces the
 * node's short address as its source, so the sample writes one in every
 * build - the fragment's, or one it DERIVES from the part. Written at
 * boot, and again on a Core initialised again at a restart, whose
 * initialisation cleared both (sample_core_again).
 *
 * @param core The stack's Core.
 * @param say Whether to log the values written.
 * @return 0, or the refusal of a write.
 */
static int sample_identity(struct rstx_core *core, bool say)
{
	int err;

#if CONFIG_READYSTX_SAMPLE_PAN_ID != 0xffff
	err = rstx_core_config_set(core, RSTX_CORE_ATTR_PAN_ID,
				   CONFIG_READYSTX_SAMPLE_PAN_ID);
	if (err != 0) {
		LOG_ERR("corePanId 0x%04x rejected",
			CONFIG_READYSTX_SAMPLE_PAN_ID);
		return err;
	}
	if (say) {
		LOG_INF("corePanId 0x%04x", CONFIG_READYSTX_SAMPLE_PAN_ID);
	}
#endif
	if (IS_ENABLED(CONFIG_READYSTX_SECURITY) &&
	    sample_short_addr() == 0xffffu) {
		/* A protected network needs an address per node that no
		 * other node of it uses, which the part's identifier does not
		 * guarantee, so a protected image runs only on an address
		 * assigned to it. */
		LOG_ERR("no coreShortAddress assigned: a protected network "
			"needs one per node (READYSTX_SAMPLE_SHORT_ADDR, or "
			"one written into this node's copy of the image)");
		return -EADDRNOTAVAIL;
	}
	if (sample_short_addr() != 0xffffu) {
		err = rstx_core_config_set(core, RSTX_CORE_ATTR_SHORT_ADDRESS,
					   sample_short_addr());
		if (err != 0) {
			LOG_ERR("coreShortAddress 0x%04x rejected",
				sample_short_addr());
			return err;
		}
		if (say) {
			LOG_INF("coreShortAddress 0x%04x, frames carry it as "
				"source", sample_short_addr());
		}
	}
	return 0;
}

#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
/**
 * @brief Initialise the stack's Core again over the RAL it ran on.
 *
 * Made at a restart before the timesync node raises its counter, which
 * Core takes only before it schedules its first timeframe: the stopped
 * run's last timeframe has ended, the protocol's stop has cancelled what
 * it held and deleted its CorePackets, so no action of the run is
 * submitted to the RAL and no CorePacket is live, which is what an
 * initialisation over a RAL asks (rstx_core_init()). The initialisation
 * turns protection off and clears the identity, which is written
 * again; the protocol's start writes its map, its offset and its key,
 * which replaces the one the RAL holds.
 *
 * @return 0, or the refusal of the initialisation or of an identity write.
 */
static int sample_core_again(void)
{
	int err = rstx_core_init(rstx_stack_core(&stack), &stack.ral,
				 rstx_nrf52_core_port_get(), NULL, NULL);

	if (err == 0) {
		err = sample_identity(rstx_stack_core(&stack), false);
	}
	if (err != 0) {
		LOG_ERR("Core not initialised again: %d", err);
	}
	return err;
}
#endif

/**
 * @brief Start the protocol again after its reserved interval.
 *
 * Runs on the system workqueue two timeframes after the run reported
 * DONE or DONE_EARLY, so the run's last cycle - a timeframe, or a step
 * and a window - has ended and Core takes the stop's write turning
 * protection off. The instance is stopped and started on the same Core
 * with what its first start was given, no protocol attribute written:
 * Core's counter is kept across both, so the run's first TFC lies above
 * every one the run before it carried, and on a secured image the
 * start's enable draws a fresh IV seed. A persisting image takes its
 * store's step between the two, as a boot does, and the timesync node
 * initialises its Core again (sample_core_again) and raises its counter
 * to the new base before that Core's first timeframe; where that step
 * fails the store is unknown, the timesync node's start is refused, and
 * the node stays idle until a reboot. A timesync node's TFC_SPENT at its store's
 * reserve is restarted the same way, the store's step lifting that end
 * (sample_tfc_store_ended); REFUSED and a TFC_SPENT at the counter's
 * end are not (bcast_event). DONE_EARLY is also how a run ends where
 * Core did not accept one of its commands, so such a run is started
 * again the same way.
 *
 * @param work Unused.
 */
static void restart_run(struct k_work *work)
{
	enum rstx_bcast_state state = rstx_bcast_state_get(&bcast);
	struct rstx_bcast_config cfg;
	struct rstx_bcast_sched sched = run_sched;
	int err;

	ARG_UNUSED(work);
	if (state != RSTX_BCAST_STATE_DONE &&
	    state != RSTX_BCAST_STATE_DONE_EARLY &&
	    !(state == RSTX_BCAST_STATE_TFC_SPENT && sample_tfc_store_ended())) {
		return;
	}
	rstx_bcast_stop(&bcast);
	err = sample_protection(&cfg, &sched);
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	sample_tfc_rotate();
	tfc_turn_reset();
	if (err == 0 && sample_tfc_raises(sched.role)) {
		err = sample_core_again();
	}
	if (err == 0) {
		err = sample_tfc_raise(rstx_stack_core(&stack), sched.role);
	}
#endif
	sample_run_begins();
	if (err == 0) {
		err = rstx_bcast_start(&bcast, rstx_stack_core(&stack), &sched,
				       bcast_event, NULL);
	}
	sample_key_wipe(sched.network_key, sizeof(sched.network_key));
	if (err != 0) {
		LOG_ERR("start after the run's end failed: %d", err);
	}
}

/**
 * @brief The state callback: one console line per notification report_due()
 *        admits.
 *
 * An image built without CONFIG_READYSTX_BCAST_DIAG has no counters to
 * print, and says so on every line that would carry them, so a reader
 * of the counters refuses its console rather than reading it as a node
 * that heard nothing.
 *
 * @param b The protocol instance (unused).
 * @param state The state notified.
 * @param stats The instance's counters, NULL without the diagnostics.
 * @param user The callback's user data (unused).
 */
static void bcast_event(struct rstx_bcast *b, enum rstx_bcast_state state,
			const struct rstx_bcast_stats *stats, void *user)
{
	ARG_UNUSED(user);

	/* A beacon sent hands down the next timeframe's payload; the
	 * start's own report, which no beacon of the run precedes, hands
	 * down nothing, the request held across the start being the first
	 * timeframe's. */
	if (state == RSTX_BCAST_STATE_RUNNING) {
		if (run_reported) {
			sample_payload_next();
		}
		run_reported = true;
	}
	if (state == RSTX_BCAST_STATE_DONE ||
	    state == RSTX_BCAST_STATE_DONE_EARLY ||
	    (state == RSTX_BCAST_STATE_TFC_SPENT && sample_tfc_store_ended())) {
		(void)k_work_schedule(&restart_work,
				      K_USEC(sample_tu_us(2u * run_timeframe_tu)));
	}
	if (!report_due(state)) {
		return;
	}

	switch (state) {
	case RSTX_BCAST_STATE_DONE:
		/* The reserved interval has ended: the protocol is started
		 * again (restart_run). */
		LOG_INF("reserved interval ended; starting again");
		break;
	case RSTX_BCAST_STATE_DONE_EARLY:
		/* An early termination, its cause named: the interval
		 * ended after a last flood whose ASC ended early, its budget
		 * spent with actions left - how a timesync node ends every
		 * interval at the default layout - or Core did not accept a
		 * command of the run. Started again all the same
		 * (restart_run). */
		if (rstx_bcast_ended_on_refusal(b)) {
			LOG_INF("terminated early (command refused); "
				"starting again");
		} else {
			LOG_INF("terminated early (budget spent); "
				"starting again");
		}
		break;
#if !defined(CONFIG_READYSTX_BCAST_DIAG)
	case RSTX_BCAST_STATE_SCANNING:
	case RSTX_BCAST_STATE_SYNCED:
	case RSTX_BCAST_STATE_RUNNING:
		ARG_UNUSED(stats);
		LOG_INF("%s (" SAMPLE_NO_DIAG ")",
			(state == RSTX_BCAST_STATE_SCANNING) ? "scanning" :
			(state == RSTX_BCAST_STATE_SYNCED) ? "synced" : "running");
		break;
#else
	case RSTX_BCAST_STATE_SCANNING:
		LOG_INF("scanning (resyncs=%u)", stats->resyncs);
		break;
	case RSTX_BCAST_STATE_SYNCED:
		/* `stale` is the count of receptions this node HEARD and
		 * could not use as a synchronization source, on whichever
		 * of the grounds behind rstx_bcast_stats.stale_syncs
		 * declined them: a payload of another length, a sync Core
		 * refused, or on a protected run a counter with no room
		 * left. It belongs on the line a console reader sees:
		 * nonzero on a running node means the node is hearing the
		 * network and not using it, and a run of them is what
		 * sends the node back to scanning.
		 *
		 * `relays` is this node's own transmissions inside flood
		 * slots, beside `fx`, its receptions there: every other
		 * field counts what the node heard, so without it a
		 * follower that never transmits reads like one that does
		 * wherever another node's relays reach the same receivers.
		 *
		 * `txfail` is the node's transmissions whose end event
		 * reported a failure, last on both report lines so that a
		 * reader of the earlier lines parses these unchanged. */
		LOG_INF("rx beacon %llu (total=%u lost=%u frs=%u fx=%u "
			"relays=%u stale=%u txfail=%u)",
			(unsigned long long)stats->last_counter, stats->beacons_rx,
			stats->rx_missed_total, stats->first_rx_slot,
			stats->flood_rx, stats->relays_tx, stats->stale_syncs,
			stats->tx_failed);
		break;
	case RSTX_BCAST_STATE_RUNNING:
		/* `last_counter` is the TFC of the last beacon the node
		 * sent, so before its first one - the start's report, on a
		 * Core whose counter may have been raised - it names no
		 * beacon, and the line says so rather than print a TFC
		 * that never went on air. */
		if (stats->beacons_tx == 0u) {
			LOG_INF("running, no beacon sent yet");
			break;
		}
		LOG_INF("tx beacon %llu (echoes=%u txfail=%u)",
			(unsigned long long)stats->last_counter,
			stats->echoes_rx, stats->tx_failed);
		break;
#endif
	default:
		break;
	}
}

#if defined(CONFIG_READYSTX_SAMPLE_STOP)
/*
 * The stop cycle (READYSTX_SAMPLE_STOP): run,
 * rstx_bcast_stop(), stay stopped, observe what the stop left on Core,
 * start again. One delayable work item alternates the two halves, on
 * the system workqueue - the queue the radio's outcomes are replayed
 * through, so its commands are serialized with the slot chain. What the
 * stop left is observed after the pause and not at the stop: until the
 * stopped run's last timeframe has ended Core refuses every
 * configuration write for the skips of the run still standing, so a
 * write there would answer the freeze rather than the protection it
 * probes.
 */
/** What every restart is given, the key parsed again for each start
 *  and zeroed after it as run_sched's is; the instance holds the
 *  attributes the first start ran, which every restart runs too. */
static struct rstx_bcast_sched stop_sched;
/** The work item that alternates the cycle's halves. */
static struct k_work_delayable stop_work;
/** Whether the run is stopped. */
static bool stop_stopped;
/** Cycles completed. */
static unsigned int stop_cycles;
/** Uptime of the last stop, in ms. */
static int64_t stop_at_ms;
/** The state the last stop left. */
static enum rstx_bcast_state stop_state;
/** The status of the coreMicSize write after the pause. */
static int stop_mic_write;
/** The status of the keyless TRUE write after the pause. */
static int stop_keyless_enable;

/** Core's initial coreMicSize (rstx_core_init), which nothing in this
 * image writes, so writing it changes no value. */
#define STOP_MIC_SIZE 4u

/**
 * @brief How long run `k` of the stop cycle lasts.
 *
 * How long run `k` lasts: a restart anchors the grid afresh, so a fixed
 * length would stop the node at one phase of its own timeframe every
 * time, and the spread walks the stop across it
 * (CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS).
 *
 * @param k The cycle's number.
 * @return The run's length.
 */
static k_timeout_t stop_run_length(unsigned int k)
{
	return K_MSEC(CONFIG_READYSTX_SAMPLE_STOP_RUN_MS +
		      (7u * k) % CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS);
}

/**
 * @brief The word the stop line reports for the key.
 *
 * @return "no cipher", "gone" or "HELD".
 */
static const char *stop_key_word(void)
{
	if (!IS_ENABLED(CONFIG_READYSTX_SECURITY)) {
		return "no cipher";
	}
	return stop_keyless_enable != 0 ? "gone" : "HELD";
}

/**
 * @brief One half of the stop cycle: stop the run, or observe what the stop
 *        left and start again.
 *
 * @param work The cycle's work item.
 */
static void stop_cycle(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct rstx_core *core = rstx_stack_core(&stack);
	struct rstx_bcast_config cfg;
	struct rstx_bcast_sched sched = stop_sched;
	int err;

	if (!stop_stopped) {
		stop_at_ms = k_uptime_get();
		rstx_bcast_stop(&bcast);
		stop_state = rstx_bcast_state_get(&bcast);
		stop_stopped = true;
		k_work_schedule(dwork,
				K_MSEC(CONFIG_READYSTX_SAMPLE_STOP_PAUSE_MS));
		return;
	}
	stop_stopped = false;
	stop_cycles++;
	stop_mic_write = rstx_core_config_set(core, RSTX_CORE_ATTR_MIC_SIZE,
					      STOP_MIC_SIZE);
	if (stop_mic_write != 0) {
		/* The stop's FALSE write met a slot of its run standing
		 * ahead and was refused; with that run's last timeframe
		 * ended, the application turns protection off itself, which
		 * removes the key. */
		(void)rstx_core_config_set(core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 0u);
	}
	stop_keyless_enable = rstx_core_config_set(
		core, RSTX_CORE_ATTR_SECURITY_ENABLED, 1u);
	if (stop_keyless_enable == 0) {
		/* Enabled without a key: the key was still held. Reported,
		 * and undone so the restart can run. */
		(void)rstx_core_config_set(core,
					   RSTX_CORE_ATTR_SECURITY_ENABLED, 0u);
	}
	err = sample_protection(&cfg, &sched);
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	tfc_turn_reset();
#endif
	sample_run_begins();
	if (err == 0) {
		err = rstx_bcast_start(&bcast, core, &sched, bcast_event, NULL);
	}
	sample_key_wipe(sched.network_key, sizeof(sched.network_key));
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

/* The measured pair the calibrated image runs is the port's own
 * (RSTX_NRF52_RMARKER_*), the one its accuracy bounds are declared
 * under: a re-measurement edits the port header, and a Kconfig default
 * left behind fails here rather than running the old pair. */
BUILD_ASSERT(!IS_ENABLED(CONFIG_READYSTX_SAMPLE_CALIBRATED) ||
		     (CONFIG_READYSTX_SAMPLE_RX_RMARKER ==
			      RSTX_NRF52_RMARKER_RX_MEASURED(
				      IS_ENABLED(CONFIG_READYSTX_NRF52_PHY_IEEE),
				      IS_ENABLED(CONFIG_SOC_NRF52832)) &&
		      CONFIG_READYSTX_SAMPLE_TX_RMARKER ==
			      RSTX_NRF52_RMARKER_TX_MEASURED(
				      IS_ENABLED(CONFIG_READYSTX_NRF52_PHY_IEEE),
				      IS_ENABLED(CONFIG_SOC_NRF52832))),
	     "READYSTX_SAMPLE_CALIBRATED: the Kconfig pair is not the "
	     "port's measured pair for this part and PHY");

/**
 * @brief Bring the stack up, configure the protocol and start it.
 *
 * @return 0 once the protocol is started; the status of the step that failed
 *         otherwise.
 */
int main(void)
{
	struct rstx_bcast_config cfg;
	struct rstx_bcast_sched sched = { 0 };
	enum rstx_bcast_role role =
		IS_ENABLED(CONFIG_READYSTX_SAMPLE_ROLE_TS) ?
		RSTX_BCAST_ROLE_TS : RSTX_BCAST_ROLE_FOLLOWER;
	uint32_t slot_tu;
	int err;

	LOG_INF("ReadySTX bcast, role: %s",
		role == RSTX_BCAST_ROLE_TS ? "timesync" : "follower");
#if !defined(CONFIG_READYSTX_BCAST_DIAG)
	LOG_INF(SAMPLE_NO_DIAG ": no counters, no per-timeframe record");
#endif

	/* The rmarker offsets this image runs (READYSTX_SAMPLE_CALIBRATED
	 * selects the measured pair, and without it both are 0, the
	 * uncalibrated port, whose accuracy bounds the RAL serves wider by
	 * the measured pair): unsigned tick counts, the receive one stored
	 * ADDRESS-anchored. Given to the port before the stack is brought
	 * up, always, so the RAL instance carries them from its
	 * initialisation, the transmit lead below counts the transmit one,
	 * and Core reads it with the rest of the RAL's quantities. */
	rstx_nrf52_port_calibration_set(CONFIG_READYSTX_SAMPLE_RX_RMARKER,
					CONFIG_READYSTX_SAMPLE_TX_RMARKER);
	LOG_INF("rmarker calibration: rx=%d tx=%d ticks",
		CONFIG_READYSTX_SAMPLE_RX_RMARKER,
		CONFIG_READYSTX_SAMPLE_TX_RMARKER);

	/* Platform ports, RAL, Core, radio awake -- one call. No Core
	 * callback: the protocol started below registers its own sink. */
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	/* The store's flash before the network: its mount, its boot write
	 * and a rotation of the active sector fall where no radio operation
	 * is pending (sample_tfc_boot). */
	sample_tfc_boot();
#endif
	err = rstx_stack_init(&stack, NULL, NULL);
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

	/* Network identity (sample_identity). */
	err = sample_identity(rstx_stack_core(&stack), true);
	if (err != 0) {
		return err;
	}

#if CONFIG_READYSTX_SAMPLE_REPORT_EVERY != 1
	/* Said at boot because it changes what every later line means: a
	 * run collected from this image reports steady state periodically,
	 * so a reader counting lines is counting reports and not
	 * timeframes. An image read on its own reports every timeframe
	 * and says nothing here. */
	LOG_INF("report every %d timeframes",
		CONFIG_READYSTX_SAMPLE_REPORT_EVERY);
#endif

	/* The flood layout comes from the protocol's own Kconfig
	 * defaults; the sample does not second-guess it. The mode is
	 * named beside it because a collected console is all a run leaves
	 * behind, and Glossy and RoF differ in which slots carry a
	 * transmission at all - a difference no other line of this log
	 * reports. */
	rstx_bcast_config_default(&cfg);
	sched.role = role;
#if CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU != 0
	cfg.timeframe_tu = CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU;
	/* The scan window is a whole period, so it moves with it. */
	cfg.scan_slot_tu = CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU;
#endif
	/* The network's action slot and offset: every node of a flood
	 * carries the same, since no frame says what they are, and they are
	 * sized to contain every node's frames, which the start does not
	 * check. */
	cfg.action_slot_tu = CONFIG_READYSTX_SAMPLE_SLOT_TU;
	cfg.tx_offset_tu = CONFIG_READYSTX_SAMPLE_TX_OFFSET_TU;
	sample_hop_map(&cfg);
	err = sample_protection(&cfg, &sched);
	if (err != 0) {
		sample_key_wipe(sched.network_key, sizeof(sched.network_key));
		LOG_ERR("network key unreadable: %d", err);
		return err;
	}
	sched.data_cb = sample_data;
	sched.tfc_load = sample_tfc_load;
	sched.tfc_save = sample_tfc_save;
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	err = sample_tfc_raise(rstx_stack_core(&stack), role);
	if (err != 0) {
		sample_key_wipe(sched.network_key, sizeof(sched.network_key));
		return err;
	}
#endif
	/* The lead the RAL this sample binds requires ahead of a
	 * transmission, which the start anchors its first beacon past. */
	cfg.tx_lead_sys = SAMPLE_TX_LEAD_SYS;
	LOG_INF("flood: %u slots, %u tx per node, %s", cfg.nslots, cfg.ntx,
		cfg.mode == RSTX_BCAST_ROF ? "rof" : "glossy");
	/* The length is agreed network-wide and read off every frame, so a
	 * node whose console says otherwise hears none of its network's
	 * payloads. */
	LOG_INF("payload: %u octets", cfg.payload_len);
	/* The interval every instance reserves and stops at: the protocol's
	 * default, the longest the field holds, so a run of any length
	 * reaches its end - DONE, or DONE_EARLY where the last flood's ASC
	 * ended early, as a timesync node's does at the default layout
	 * where it hears its followers' relays in that timeframe - only
	 * after some 36 hours, and is started again then (restart_run). */
	LOG_INF("reserved interval: %u TU", (unsigned int)cfg.duration_tu);
	/* The attributes, written before the first request, which is held
	 * to the payload length they carry, and before the start, which
	 * runs them. */
	err = rstx_bcast_configure(&bcast, &cfg);
	if (err != 0) {
		sample_key_wipe(sched.network_key, sizeof(sched.network_key));
		LOG_ERR("bcast configure failed: %d", err);
		return err;
	}
	/* The first timeframe's payload, held across the start; a
	 * follower holds it and floods nothing of it. */
	payload_len = cfg.payload_len;
	if (role == RSTX_BCAST_ROLE_TS) {
		sample_payload_next();
	}
#if defined(CONFIG_READYSTX_SAMPLE_TFC_PERSIST)
	/* The store's write window, from the network's slot, before the
	 * start, so no record the start's chain hands in meets a window
	 * not yet known. A follower writes a covering base at an opening,
	 * which needs a window: on a layout with none its start is
	 * refused rather than let a covering write latch a mark no window
	 * can write. */
	{
		uint32_t flood_tu = (uint32_t)cfg.nslots * cfg.action_slot_tu;

		sample_tfc_window((cfg.timeframe_tu > flood_tu) ?
				  cfg.timeframe_tu - flood_tu : 0u);
	}
	if (role != RSTX_BCAST_ROLE_TS && tfc_window_us == 0u) {
		sample_key_wipe(sched.network_key, sizeof(sched.network_key));
		LOG_ERR("tfc store: a persisting follower needs a write "
			"window and a slot of the network's; start refused");
		return -EINVAL;
	}
#endif
	run_sched = sched;
	memset(run_sched.network_key, 0, sizeof(run_sched.network_key));
	run_timeframe_tu = cfg.timeframe_tu;
	k_work_init_delayable(&restart_work, restart_run);
	sample_run_begins();
	err = rstx_bcast_start(&bcast, rstx_stack_core(&stack), &sched,
			       bcast_event, NULL);
	if (err != 0) {
		sample_key_wipe(sched.network_key, sizeof(sched.network_key));
		LOG_ERR("bcast start failed: %d", err);
		return err;
	}
	/* Said at boot because it is what every later line's spacing
	 * means: the period, of which the flood is the head and the rest
	 * the off phase, so a reader timing the beacons is timing a duty
	 * cycle whenever this exceeds the flood (duty.conf), whose action
	 * slot is the one the configuration carries. */
	slot_tu = cfg.action_slot_tu;
	LOG_INF("period: %u TU, flood %u TU, off %u TU",
		(unsigned int)cfg.timeframe_tu,
		(unsigned int)cfg.nslots * slot_tu,
		(unsigned int)(cfg.timeframe_tu - cfg.nslots * slot_tu));

#if defined(CONFIG_READYSTX_SAMPLE_TRACE)
	rstx_bcast_frame_cb_set(&bcast, trace_frame, NULL);
	/* Announced at boot because it tells a decoder what the `trc`
	 * lines below are. */
	trace_slots = cfg.nslots;
	LOG_INF("trace v%d: %u slots per record, %d octet blocks",
		TRACE_VERSION, cfg.nslots,
		CONFIG_READYSTX_SAMPLE_TRACE_BYTES);
#endif

#if defined(CONFIG_READYSTX_SAMPLE_STOP)
	/* After the first start, which the cycle repeats on the attributes
	 * the instance holds. */
	stop_sched = sched;
	memset(stop_sched.network_key, 0, sizeof(stop_sched.network_key));
	k_work_init_delayable(&stop_work, stop_cycle);
	k_work_schedule(&stop_work, stop_run_length(0u));
	LOG_INF("stop cycle: run %d ms plus up to %d, stopped %d ms",
		CONFIG_READYSTX_SAMPLE_STOP_RUN_MS,
		CONFIG_READYSTX_SAMPLE_STOP_SPREAD_MS - 1,
		CONFIG_READYSTX_SAMPLE_STOP_PAUSE_MS);
#endif

	sample_key_wipe(sched.network_key, sizeof(sched.network_key));
	/* Everything runs from radio/work context; main just idles. */
	return 0;
}
