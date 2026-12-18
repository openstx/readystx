/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - hardware-routed radio debug pins (CONFIG_READYSTX_DEBUG_GPIO)
 *
 * Routes RADIO and schedule events to logic-analyzer probe pins purely in
 * hardware: GPIOTE tasks fired over PPI, wired once at port init.
 *
 * On-air neutrality: a debug build is on-air identical to a plain
 * build. Everything here happens at init time - the additions are
 * FORK task endpoints on the port's existing PPI channels plus
 * dedicated READY, BCMATCH and optional DISABLED channels; the arm
 * paths, timing constants and ISRs are
 * untouched, and after init there is ZERO CPU involvement (no ISR
 * code, no software pin toggling).
 *
 * Pin map: devicetree, not this file. A node with the
 * `readystx,debug-pins` compatible names one pin per event
 * (dts/bindings/readystx,debug-pins.yaml), because which pins carry
 * them is a property of the board and of the probes clipped to it. The
 * rstx-debug-pins snippet ships a four-channel convention for the nRF52840
 * DK - P1.01 txrx, P1.02 addr, P1.03 txen, P1.04 rxen - and for the
 * nRF52 DK (nRF52832) - P0.03 txrx, P0.04 addr, P0.28 txen, P0.11 rxen
 * - and any other board or probe layout supplies its own overlay.
 *
 * What each pin carries, which IS this file's business:
 *
 *   txrx    SET on RADIO EVENTS_READY, CLR on EVENTS_END. An operation
 *           that concludes without an END event (RX detection timeout,
 *           abort) leaves the pin high until the next operation's END
 *           edge.
 *   addr    toggle on EVENTS_ADDRESS (TX and RX alike). This is the
 *           ADDRESS anchor, the end of the sync header: the end of the
 *           access address on Bluetooth, the end of the SFD on
 *           802.15.4. The spec PTA is one PHY header of airtime
 *           later - 16 us at BLE 1M (S0 plus LENGTH, two octets) and
 *           32 us at IEEE 802.15.4 250K (the single PHR octet) - so
 *           all pin deltas measured here are ADDRESS-anchored, and the
 *           correction is the bound PHY's own.
 *   txen    toggle when COMPARE[SCHEDULE] fires TASKS_TXEN.
 *   rxen    toggle when COMPARE[SCHEDULE] fires TASKS_RXEN.
 *   bcmatch toggle on EVENTS_BCMATCH, the RSDU trigger edge of a
 *           receive and the missed commit deadline of a transmit.
 *           Optional: without a pin of its own it shares txen. A
 *           receive never fires TASKS_TXEN, and a transmit matches the
 *           bit counter only where it reaches an octet not committed
 *           in time, which stops the radio: such a transmit toggles
 *           the pin twice, at its arm and at the missed deadline. rxen
 *           tells a capture which kind of operation it is looking at.
 *           The bit counter runs on every operation, and what keeps it
 *           from matching otherwise is the port parking its compare out
 *           of reach whenever no index is armed and no transmit deadline
 *           is watched, in the static configuration as well as at
 *           teardown.
 *
 *           Against the addr edge of the same board it measures what
 *           no serial log can: where the bit counter actually anchors.
 *           A trigger at RSDU index i must land (hdr_octets + i + 1)
 *           octets of airtime after addr, 8 us per octet on Bluetooth
 *           LE 1M and 32 us on 802.15.4, and one octet of error there
 *           is the difference between reporting an octet and promising
 *           one still on air.
 *   disabled toggle on EVENTS_DISABLED, after either TX or RX ramp-down.
 *           Optional and separate from txrx: an aborted reception has
 *           no END edge, so this is the hardware cutoff witness.
 *
 * PPI channel / fork map after init. Verified against nrf52_hw_init
 * (nrf52_port.c): each of the port's eight channels carries exactly
 * one event and one primary task endpoint, and every FORK slot but
 * ch_tx_late's, which carries the port's own capture of a commit stop,
 * is free for a pin task; events with no port channel get their own
 * route:
 *
 *   channel          EEP                      TEP (primary)         FORK (added here)
 *   ch_txen          TIMER COMPARE[SCHEDULE]  RADIO TASKS_TXEN      GPIOTE OUT -> txen
 *   ch_rxen          TIMER COMPARE[SCHEDULE]  RADIO TASKS_RXEN      GPIOTE OUT -> rxen
 *   ch_addr_capture  RADIO EVENTS_ADDRESS     TIMER CAPTURE[2]      GPIOTE OUT -> addr
 *   ch_end_capture   RADIO EVENTS_END         TIMER CAPTURE[3]      GPIOTE CLR -> txrx
 *   ch_bridge        RTC COMPARE (user chan)  TIMER CAPTURE[4]      - (free)
 *   ch_tx_late       RADIO EVENTS_BCMATCH     RADIO TASKS_DISABLE   TIMER CAPTURE[3] (the port's)
 *   ch_detect_stop   TIMER COMPARE[DEADLINE]  RADIO TASKS_DISABLE   - (free)
 *   ch_detect_disarm RADIO EVENTS_ADDRESS     PPI TASKS_CHG[n].DIS  - (free)
 *   ch_ready (new)   RADIO EVENTS_READY       GPIOTE SET -> txrx    -
 *   ch_bcmatch (new) RADIO EVENTS_BCMATCH     GPIOTE OUT -> bcmatch -
 *   ch_disabled(new) RADIO EVENTS_DISABLED   GPIOTE OUT -> disabled -
 *
 * The END fork can carry only ONE task: it serves the P1.01 clear
 * because the CAPTURE[3] capture is the channel's primary endpoint
 * and the fork was free. EVENTS_END is the frame-end event on both
 * PHYs - after the CRC on Bluetooth, after the FCS on 802.15.4 - so
 * the txrx falling edge means the same thing whichever PHY the
 * image binds. Should a future change occupy a fork this
 * file needs, allocate an extra PPI channel instead (nRF52 has 20;
 * with ch_ready and ch_bcmatch the port uses 10, or 11 when DISABLED is
 * also exposed). The txen/rxen forks
 * ride the per-arm enable/disable of their channels, so they pulse
 * exactly when the schedule compare actually starts a ramp-up.
 *
 * GPIOTE channels (4, plus optional bcmatch and disabled pins, of 8) are allocated
 * through the nrfx allocator
 * shared with the Zephyr gpio driver. Any allocation failure fails
 * the whole port init (fail loudly) - a partial pin set is never
 * silently accepted.
 *
 * Implementation-level diagnostics, not an OpenSTX primitive surface;
 * feeds the rmarker calibration.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>
#include <soc_nrf_common.h>

#include <hal/nrf_gpio.h>
#include <hal/nrf_gpiote.h>
#include <hal/nrf_radio.h>
#include <helpers/nrfx_gppi.h>
#include <gpiote_nrfx.h>

#include "nrf52_private.h"

/**
 * @brief The devicetree node naming the debug pins.
 *
 * The pins come from the board, through a node the application's
 * devicetree provides (the rstx-debug-pins snippet ships one for the
 * nRF52840 DK and one for the nRF52 DK). Absolute pin numbers are what the GPIOTE task
 * configuration wants, which is exactly what NRF_DT_GPIOS_TO_PSEL
 * produces from a `<&gpioN pin flags>` specifier. The flags cell is
 * not read: what a pin does is decided by the event routed to it.
 */
#define RSTX_DBG_NODE DT_COMPAT_GET_ANY_STATUS_OKAY(readystx_debug_pins)

BUILD_ASSERT(DT_HAS_COMPAT_STATUS_OKAY(readystx_debug_pins),
	     "READYSTX_DEBUG_GPIO needs a readystx,debug-pins devicetree "
	     "node naming the pins to route radio events to; the "
	     "rstx-debug-pins snippet carries one for the boards it knows");

/**
 * @brief What an unnamed pin expands to.
 *
 * A pin named in devicetree is a pin routed, and one that is not named
 * builds no code at all. That is the whole enable mechanism: there is
 * no per-pin Kconfig, because which events an analyzer can watch is a
 * property of how many probes are clipped to the board and of nothing
 * else. A two-channel analyzer names two pins and gets two.
 *
 * PIN_ABSENT is what an unnamed pin expands to. Nothing compares
 * against it - every use is guarded by the matching HAS macro - so it
 * only has to be a value the expansion can carry.
 */
#define RSTX_DBG_PIN_ABSENT 0xffffffffu

#if DT_HAS_COMPAT_STATUS_OKAY(readystx_debug_pins)
/** Whether the board names a txrx window pin. */
#define RSTX_DBG_HAS_TXRX DT_NODE_HAS_PROP(RSTX_DBG_NODE, txrx_gpios)
/** Whether the board names an ADDRESS pin. */
#define RSTX_DBG_HAS_ADDR DT_NODE_HAS_PROP(RSTX_DBG_NODE, addr_gpios)
/** Whether the board names a TXEN pin. */
#define RSTX_DBG_HAS_TXEN DT_NODE_HAS_PROP(RSTX_DBG_NODE, txen_gpios)
/** Whether the board names a RXEN pin. */
#define RSTX_DBG_HAS_RXEN DT_NODE_HAS_PROP(RSTX_DBG_NODE, rxen_gpios)
/** BCMATCH shares the txen pin unless the board gives it one of its
 * own: a receive never arms TXEN, and a transmit matches the bit
 * counter only where it misses an octet's commit deadline, the second
 * toggle of that operation (see the map above), so a four-channel
 * analyzer loses nothing by sharing. That rests on the port parking the
 * bit-counter compare out of reach whenever no trigger index is armed
 * and no transmit deadline is watched - including in the configuration
 * replayed after a power cycle, since BCC resets to zero with the
 * block and a zero compare fires at ADDRESS. */
#define RSTX_DBG_HAS_BCM  DT_NODE_HAS_PROP(RSTX_DBG_NODE, bcmatch_gpios)
/** Whether the board names a DISABLED pin. */
#define RSTX_DBG_HAS_DIS  DT_NODE_HAS_PROP(RSTX_DBG_NODE, disabled_gpios)
/** The power pin is written by software rather than routed: a power
 * transition is not a RADIO event, so there is no edge to fork. */
#define RSTX_DBG_HAS_PWR  DT_NODE_HAS_PROP(RSTX_DBG_NODE, power_gpios)
#else
/** No node: the assertion above is the whole diagnosis, so the rest of
 * the file stays compilable rather than burying it under expansions of
 * macros that cannot resolve. */
#define RSTX_DBG_HAS_TXRX 0
/** Whether the board names an ADDRESS pin: no node, so no. */
#define RSTX_DBG_HAS_ADDR 0
/** Whether the board names a TXEN pin: no node, so no. */
#define RSTX_DBG_HAS_TXEN 0
/** Whether the board names a RXEN pin: no node, so no. */
#define RSTX_DBG_HAS_RXEN 0
/** Whether the board names a BCMATCH pin: no node, so no. */
#define RSTX_DBG_HAS_BCM  0
/** Whether the board names a DISABLED pin: no node, so no. */
#define RSTX_DBG_HAS_DIS  0
/** Whether the board names a power pin: no node, so no. */
#define RSTX_DBG_HAS_PWR  0
#endif

#if RSTX_DBG_HAS_TXRX
/** The absolute number of the txrx window pin. */
#define RSTX_DBG_PIN_TXRX NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, txrx_gpios)
#else
/** The txrx window pin, which the board does not name. */
#define RSTX_DBG_PIN_TXRX RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_ADDR
/** The absolute number of the ADDRESS pin. */
#define RSTX_DBG_PIN_ADDR NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, addr_gpios)
#else
/** The ADDRESS pin, which the board does not name. */
#define RSTX_DBG_PIN_ADDR RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_TXEN
/** The absolute number of the TXEN pin. */
#define RSTX_DBG_PIN_TXEN NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, txen_gpios)
#else
/** The TXEN pin, which the board does not name. */
#define RSTX_DBG_PIN_TXEN RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_RXEN
/** The absolute number of the RXEN pin. */
#define RSTX_DBG_PIN_RXEN NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, rxen_gpios)
#else
/** The RXEN pin, which the board does not name. */
#define RSTX_DBG_PIN_RXEN RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_BCM
/** The absolute number of the BCMATCH pin. */
#define RSTX_DBG_PIN_BCM NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, bcmatch_gpios)
#else
/** The BCMATCH pin, which the board does not name. */
#define RSTX_DBG_PIN_BCM RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_DIS
/** The absolute number of the DISABLED pin. */
#define RSTX_DBG_PIN_DIS NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, disabled_gpios)
#else
/** The DISABLED pin, which the board does not name. */
#define RSTX_DBG_PIN_DIS RSTX_DBG_PIN_ABSENT
#endif
#if RSTX_DBG_HAS_PWR
/** The absolute number of the power pin. */
#define RSTX_DBG_PIN_PWR NRF_DT_GPIOS_TO_PSEL(RSTX_DBG_NODE, power_gpios)
#else
/** The power pin, which the board does not name. */
#define RSTX_DBG_PIN_PWR RSTX_DBG_PIN_ABSENT
#endif

/*
 * Two events on one pin is a decision (bcmatch, above), two events on
 * one pin by accident is an overlay typo that produces a capture
 * nobody can read - and the numbers are far enough apart in the source
 * (a port and a pin cell, per event) for that to be easy.
 */
/**
 * @brief Whether two debug pins are distinct.
 *
 * Two pins collide only if BOTH are named; an absent one carries the
 * same sentinel as every other absent one, so the presence flags are
 * part of the comparison rather than something checked beside it.
 *
 * @param a The first pin's event name, as in RSTX_DBG_HAS_<a>.
 * @param b The second pin's event name.
 */
#define RSTX_DBG_DISTINCT(a, b)                                        \
	(!(RSTX_DBG_HAS_##a && RSTX_DBG_HAS_##b) ||                    \
	 RSTX_DBG_PIN_##a != RSTX_DBG_PIN_##b)

BUILD_ASSERT(RSTX_DBG_DISTINCT(TXRX, ADDR) &&
		     RSTX_DBG_DISTINCT(TXRX, TXEN) &&
		     RSTX_DBG_DISTINCT(TXRX, RXEN) &&
		     RSTX_DBG_DISTINCT(ADDR, TXEN) &&
		     RSTX_DBG_DISTINCT(ADDR, RXEN) &&
		     RSTX_DBG_DISTINCT(TXEN, RXEN),
	     "each readystx,debug-pins event needs a pin of its own");
#if RSTX_DBG_HAS_BCM
BUILD_ASSERT(RSTX_DBG_DISTINCT(BCM, TXRX) && RSTX_DBG_DISTINCT(BCM, ADDR) &&
		     RSTX_DBG_DISTINCT(BCM, TXEN) &&
		     RSTX_DBG_DISTINCT(BCM, RXEN),
	     "bcmatch-gpios names a pin of its own, or is omitted to share "
	     "the txen pin");
#endif
#if RSTX_DBG_HAS_PWR
BUILD_ASSERT(RSTX_DBG_DISTINCT(PWR, TXRX) && RSTX_DBG_DISTINCT(PWR, ADDR) &&
		     RSTX_DBG_DISTINCT(PWR, TXEN) &&
		     RSTX_DBG_DISTINCT(PWR, RXEN) &&
		     RSTX_DBG_DISTINCT(PWR, BCM),
	     "power-gpios names a pin of its own");
#endif
#if RSTX_DBG_HAS_DIS
BUILD_ASSERT(RSTX_DBG_DISTINCT(DIS, TXRX) && RSTX_DBG_DISTINCT(DIS, ADDR) &&
		     RSTX_DBG_DISTINCT(DIS, TXEN) &&
		     RSTX_DBG_DISTINCT(DIS, RXEN) &&
		     RSTX_DBG_DISTINCT(DIS, BCM) &&
		     RSTX_DBG_DISTINCT(DIS, PWR),
	     "disabled-gpios names a pin of its own");
#endif

/** The GPIOTE devicetree node the pin tasks are allocated from. */
#define RSTX_DBG_GPIOTE_NODE DT_NODELABEL(gpiote)
BUILD_ASSERT(DT_NODE_HAS_STATUS_OKAY(RSTX_DBG_GPIOTE_NODE),
	     "READYSTX_DEBUG_GPIO needs the gpiote devicetree node enabled");

/** True when at least one pin is routed over PPI. The power pin does
 * not count: it is written by software and needs no GPIOTE task. */
#define RSTX_DBG_ANY_ROUTED                                            \
	(RSTX_DBG_HAS_TXRX || RSTX_DBG_HAS_ADDR || RSTX_DBG_HAS_TXEN || \
	 RSTX_DBG_HAS_RXEN || RSTX_DBG_HAS_BCM || RSTX_DBG_HAS_DIS)

#if RSTX_DBG_ANY_ROUTED
/**
 * @brief Configure one GPIOTE channel as a task output on a pin.
 *
 * Configure one GPIOTE channel as a PPI-driven task output on pin.
 * polarity selects what TASKS_OUT does; TASKS_SET/CLR always work.
 *
 * @param reg The GPIOTE registers.
 * @param te The GPIOTE channel.
 * @param pin The absolute pin number.
 * @param polarity What the channel's TASKS_OUT does to the pin.
 */
static void dbg_pin_task_setup(NRF_GPIOTE_Type *reg, uint8_t te, uint32_t pin,
			       nrf_gpiote_polarity_t polarity)
{
	nrf_gpio_cfg_output(pin);
	nrf_gpiote_task_configure(reg, te, pin, polarity,
				  NRF_GPIOTE_INITIAL_VALUE_LOW);
	nrf_gpiote_task_enable(reg, te);
}

/** The most GPIOTE channels the init takes: one for each pin a GPIOTE
 * task drives, txrx, addr, txen, rxen, bcmatch and disabled. */
#define RSTX_DBG_TE_MOST 6

/** The most PPI channels of its own the init takes: one for each radio
 * event no port channel carries, READY, BCMATCH and DISABLED. */
#define RSTX_DBG_CH_MOST 3

/** What the init has taken so far: the GPIOTE channels and the PPI
 * channels of its own, each with the endpoints it attached. */
struct dbg_taken {
	/** The GPIOTE channels taken. */
	uint8_t te[RSTX_DBG_TE_MOST];
	/** How many GPIOTE channels are taken. */
	size_t te_n;
	/** The PPI channels taken. */
	uint8_t ch[RSTX_DBG_CH_MOST];
	/** The event endpoint attached to each PPI channel. */
	uint32_t eep[RSTX_DBG_CH_MOST];
	/** The task endpoint attached to each PPI channel. */
	uint32_t tep[RSTX_DBG_CH_MOST];
	/** How many PPI channels are taken. */
	size_t ch_n;
};

/**
 * @brief Give back what a failed init took.
 *
 * A failed init gives back what it took, the PPI channels disabled and
 * cleared, so an init retried once what made it fail is gone can take
 * them again. The forks it attached to the port's channels go with
 * those channels, which the port gives back.
 *
 * @param gpiote The GPIOTE instance the channels are allocated from.
 * @param t What the init has taken so far.
 * @return -1, the init's failure.
 */
static int dbg_fail(nrfx_gpiote_t *gpiote, struct dbg_taken *t)
{
	uint32_t domain = nrfx_gppi_domain_id_get((uint32_t)NRF_RADIO);

	while (t->ch_n > 0U) {
		t->ch_n--;
		nrfx_gppi_channels_disable(domain, BIT(t->ch[t->ch_n]));
		nrfx_gppi_conn_free(t->eep[t->ch_n], t->tep[t->ch_n],
				    (nrfx_gppi_handle_t)t->ch[t->ch_n]);
	}
	while (t->te_n > 0U) {
		t->te_n--;
		nrf_gpiote_te_default(gpiote->p_reg, t->te[t->te_n]);
		(void)nrfx_gpiote_channel_free(gpiote, t->te[t->te_n]);
	}
	return -1;
}

/**
 * @brief Allocate one GPIOTE channel and record it.
 *
 * Take one GPIOTE channel into `t`.
 *
 * @param gpiote The GPIOTE instance the channels are allocated from.
 * @param t What the init has taken so far.
 * @param te Set to the channel allocated.
 * @return 0, or -1 when the allocation fails.
 */
static int dbg_te_alloc(nrfx_gpiote_t *gpiote, struct dbg_taken *t,
			uint8_t *te)
{
	if (nrfx_gpiote_channel_alloc(gpiote, te) != 0) {
		return -1;
	}
	t->te[t->te_n++] = *te;
	return 0;
}

/**
 * @brief Allocate one PPI channel, record it and attach an event and a task
 *        endpoint to it.
 *
 * Take one PPI channel into `t` and route `eep` to `tep` over it.
 *
 * @param t What the init has taken so far.
 * @param domain The PPI domain the channel is allocated in.
 * @param eep The event endpoint's address.
 * @param tep The task endpoint's address.
 * @param ch Set to the channel allocated, or to the allocator's negative
 *           result.
 * @return 0, or -1 when the allocation or an attach fails.
 */
static int dbg_ch_route(struct dbg_taken *t, uint32_t domain, uint32_t eep,
			uint32_t tep, int *ch)
{
	*ch = nrfx_gppi_channel_alloc(domain);
	if (*ch < 0) {
		return -1;
	}
	t->ch[t->ch_n] = (uint8_t)*ch;
	t->eep[t->ch_n] = eep;
	t->tep[t->ch_n] = tep;
	t->ch_n++;
	if (nrfx_gppi_ep_to_ch_attach(eep, (uint8_t)*ch) != 0 ||
	    nrfx_gppi_ep_to_ch_attach(tep, (uint8_t)*ch) != 0) {
		return -1;
	}
	return 0;
}
#endif /* RSTX_DBG_ANY_ROUTED */

/**
 * @brief Route the radio events to the debug pins the board names.
 *
 * @param ch_txen The port's PPI channel that starts TXEN from the schedule
 *                compare.
 * @param ch_rxen The port's PPI channel that starts RXEN from the schedule
 *                compare.
 * @param ch_addr_capture The port's PPI channel that captures RADIO
 *                        EVENTS_ADDRESS into CC[ADDRESS].
 * @param ch_end_capture The port's PPI channel that captures RADIO EVENTS_END
 *                       into CC[END].
 * @return 0 on success, -1 when a GPIOTE or PPI allocation fails.
 */
int rstx_nrf52_debug_pins_init(uint8_t ch_txen, uint8_t ch_rxen,
			       uint8_t ch_addr_capture, uint8_t ch_end_capture)
{
	nrfx_gpiote_t *gpiote = &GPIOTE_NRFX_INST_BY_NODE(RSTX_DBG_GPIOTE_NODE);
	NRF_GPIOTE_Type *reg = gpiote->p_reg;
	uint32_t domain = nrfx_gppi_domain_id_get((uint32_t)NRF_RADIO);
#if RSTX_DBG_HAS_TXRX
	uint8_t te_txrx;
	int ch_ready;
#endif
#if RSTX_DBG_HAS_ADDR
	uint8_t te_addr;
#endif
#if RSTX_DBG_HAS_TXEN
	uint8_t te_txen;
#endif
#if RSTX_DBG_HAS_RXEN
	uint8_t te_rxen;
#endif
#if RSTX_DBG_HAS_BCM || RSTX_DBG_HAS_TXEN
	uint8_t te_bcm;
	int ch_bcmatch;
#endif
#if RSTX_DBG_HAS_DIS
	uint8_t te_disabled;
	int ch_disabled;
#endif
#if RSTX_DBG_ANY_ROUTED
	struct dbg_taken taken = { .te_n = 0U, .ch_n = 0U };
#endif

	/* A board that named no pin for one of these routes nothing for
	 * it, so the channel it would have taken is not allocated and
	 * the port channel it would have forked from is not touched.
	 * Unused here means unused on this board, not unused in the
	 * file. */
	(void)reg;
	(void)domain;
#if !RSTX_DBG_HAS_TXEN
	(void)ch_txen;
#endif
#if !RSTX_DBG_HAS_RXEN
	(void)ch_rxen;
#endif
#if !RSTX_DBG_HAS_ADDR
	(void)ch_addr_capture;
#endif
#if !RSTX_DBG_HAS_TXRX
	(void)ch_end_capture;
#endif

	/* GPIOTE channels are scarce and shared with the application
	 * (the Zephyr gpio driver draws from the same nrfx pool);
	 * allocation goes through the common allocator, and
	 * exhaustion fails the port init. */
#if RSTX_DBG_HAS_TXRX
	if (dbg_te_alloc(gpiote, &taken, &te_txrx) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_ADDR
	if (dbg_te_alloc(gpiote, &taken, &te_addr) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_TXEN
	if (dbg_te_alloc(gpiote, &taken, &te_txen) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_RXEN
	if (dbg_te_alloc(gpiote, &taken, &te_rxen) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_TXEN
	te_bcm = te_txen;
#endif
#if RSTX_DBG_HAS_BCM
	if (dbg_te_alloc(gpiote, &taken, &te_bcm) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_DIS
	if (dbg_te_alloc(gpiote, &taken, &te_disabled) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif

#if RSTX_DBG_HAS_TXRX
	dbg_pin_task_setup(reg, te_txrx, RSTX_DBG_PIN_TXRX,
			   NRF_GPIOTE_POLARITY_NONE); /* SET/CLR only */
#endif
#if RSTX_DBG_HAS_ADDR
	dbg_pin_task_setup(reg, te_addr, RSTX_DBG_PIN_ADDR,
			   NRF_GPIOTE_POLARITY_TOGGLE);
#endif
#if RSTX_DBG_HAS_TXEN
	dbg_pin_task_setup(reg, te_txen, RSTX_DBG_PIN_TXEN,
			   NRF_GPIOTE_POLARITY_TOGGLE);
#endif
#if RSTX_DBG_HAS_RXEN
	dbg_pin_task_setup(reg, te_rxen, RSTX_DBG_PIN_RXEN,
			   NRF_GPIOTE_POLARITY_TOGGLE);
#endif
#if RSTX_DBG_HAS_BCM
	dbg_pin_task_setup(reg, te_bcm, RSTX_DBG_PIN_BCM,
			   NRF_GPIOTE_POLARITY_TOGGLE);
#endif
#if RSTX_DBG_HAS_DIS
	dbg_pin_task_setup(reg, te_disabled, RSTX_DBG_PIN_DIS,
			   NRF_GPIOTE_POLARITY_TOGGLE);
#endif
#if RSTX_DBG_HAS_PWR
	/* Written by software, so it is a plain output rather than a
	 * GPIOTE task: nothing forks onto it. Low, because this runs from
	 * the port's init and the block is powered down at the end of it -
	 * the pin has to start at the state the radio is about to be in,
	 * or a capture opens on a claim the port then never contradicts.
	 * Every write to POWER marks the pin, so a low stretch on a
	 * capture is `SLEEP`, the one state in which the port powers the
	 * block down. */
	nrf_gpio_cfg_output(RSTX_DBG_PIN_PWR);
	nrf_gpio_pin_clear(RSTX_DBG_PIN_PWR);
#endif

	/* FORK endpoints on the port's channels (map in the header):
	 * each channel already carries its event and primary task
	 * endpoint, so the second task endpoint attached here lands
	 * in the channel's FORK slot. */
#if RSTX_DBG_HAS_TXEN
	if (nrfx_gppi_ep_to_ch_attach(
		    nrf_gpiote_task_address_get(
			    reg, nrf_gpiote_out_task_get(te_txen)),
		    ch_txen) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_RXEN
	if (nrfx_gppi_ep_to_ch_attach(
		    nrf_gpiote_task_address_get(
			    reg, nrf_gpiote_out_task_get(te_rxen)),
		    ch_rxen) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_ADDR
	if (nrfx_gppi_ep_to_ch_attach(
		    nrf_gpiote_task_address_get(
			    reg, nrf_gpiote_out_task_get(te_addr)),
		    ch_addr_capture) != 0) {
		return dbg_fail(gpiote, &taken);
	}
#endif
#if RSTX_DBG_HAS_TXRX
	if (nrfx_gppi_ep_to_ch_attach(
		    nrf_gpiote_task_address_get(
			    reg, nrf_gpiote_clr_task_get(te_txrx)),
		    ch_end_capture) != 0) {
		return dbg_fail(gpiote, &taken);
	}

	/* EVENTS_READY has no port channel: one new, always-enabled
	 * PPI channel opens the txrx window pin. */
	if (dbg_ch_route(&taken, domain,
			 nrf_radio_event_address_get(NRF_RADIO,
						     NRF_RADIO_EVENT_READY),
			 nrf_gpiote_task_address_get(
				 reg, nrf_gpiote_set_task_get(te_txrx)),
			 &ch_ready) != 0) {
		return dbg_fail(gpiote, &taken);
	}
	nrfx_gppi_channels_enable(domain, BIT((unsigned int)ch_ready));
#endif

	/* EVENTS_BCMATCH takes a channel of its own as well: the port's
	 * channel on it, ch_tx_late, stops the radio only at a watched
	 * transmission's commit deadline, the compare being parked beyond
	 * every frame otherwise, so a fork on it would pulse only then, and
	 * its fork is the port's own capture of the stop. Where the
	 * board named no pin for it, te_bcm IS the txen task - two PPI
	 * channels may point at the same task endpoint, and what that pin
	 * carries of each is the map above's to say. With
	 * neither pin named there is nothing to drive and the channel is
	 * not allocated at all. */
#if RSTX_DBG_HAS_BCM || RSTX_DBG_HAS_TXEN
	if (dbg_ch_route(&taken, domain,
			 nrf_radio_event_address_get(NRF_RADIO,
						     NRF_RADIO_EVENT_BCMATCH),
			 nrf_gpiote_task_address_get(
				 reg, nrf_gpiote_out_task_get(te_bcm)),
			 &ch_bcmatch) != 0) {
		return dbg_fail(gpiote, &taken);
	}
	nrfx_gppi_channels_enable(domain, BIT((unsigned int)ch_bcmatch));
#endif

#if RSTX_DBG_HAS_DIS
	/* DISABLED follows ramp-down even when a cutoff prevented END.
	 * A separate hardware route preserves the existing END witness. */
	if (dbg_ch_route(&taken, domain,
			 nrf_radio_event_address_get(NRF_RADIO,
						     NRF_RADIO_EVENT_DISABLED),
			 nrf_gpiote_task_address_get(
				 reg, nrf_gpiote_out_task_get(te_disabled)),
			 &ch_disabled) != 0) {
		return dbg_fail(gpiote, &taken);
	}
	nrfx_gppi_channels_enable(domain, BIT((unsigned int)ch_disabled));
#endif

	return 0;
}

/**
 * @brief Mark the RADIO block's power state on the power debug pin.
 *
 * @param powered Whether the RADIO block is powered.
 */
void rstx_nrf52_debug_power_mark(bool powered)
{
#if RSTX_DBG_HAS_PWR
	if (powered) {
		nrf_gpio_pin_set(RSTX_DBG_PIN_PWR);
	} else {
		nrf_gpio_pin_clear(RSTX_DBG_PIN_PWR);
	}
#else
	(void)powered;
#endif
}
