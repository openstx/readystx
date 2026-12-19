/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 RAL platform port (RADIO + dedicated TIMER + PPI)
 *
 * Mechanics: absolute-time TX/RX via a TIMER COMPARE routed to
 * TASKS_TXEN/RXEN over PPI, and PTA timestamping via a PPI capture of
 * EVENTS_ADDRESS. The ADDRESS event is anchored at the end of the bound
 * PHY's sync header - the access address on Bluetooth, the SFD on
 * 802.15.4; the spec PTA (start of the RSDU on air) sits the PHY
 * header's airtime later, a structural conversion this port performs on
 * both the RX timestamp and the TX/RX arm lead.
 *
 * One PHY per RAL instance
 * ------------------------
 * Everything a PHY defines - RADIO mode, packet shell, CRC, access
 * address or SFD, channel plan, sync-header airtime, PSDU bound - lives
 * in a descriptor (nrf52_phy.c); this file programs the hardware from
 * the descriptor its port names. The PHY is chosen by which port the
 * application binds (rstx_nrf52_ble_port_get(),
 * rstx_nrf52_ieee_port_get()), not by a runtime attribute: switching
 * radio standards changes the framing, the buffer layout and the
 * scheduling lead together, which is why every field of the port
 * descriptor stays constant for its lifetime. The value of
 * phyCurrentChannelInfo is the number of a channel within the bound
 * PHY's own plan and nothing else, and any other value is refused,
 * since the structure IEEE defines for that attribute is PHY-specific
 * and the PHY is already bound here.
 *
 * PacketBuffer layout (rsdu_offset = the PHY header as stored)
 * -----------------------------------------------------------
 * Each PHY puts its own header on air ahead of the PSDU, and EasyDMA
 * expects that shell in RAM at PACKETPTR, one octet per field present
 * (S0, LENGTH, S1) whatever the field's width on air: the header octets
 * are DMA-read on TX and DMA-written on RX, and what follows is exactly
 * the spec RSDU. The RAL PacketBuffer RSDU must exclude the PHY
 * header, so the port reserves it as headroom and points PACKETPTR at
 * buffer_data[0]. Bluetooth LE 1M, two header octets:
 *
 *   buffer_data[0]   S0: the BLE LLID octet - port-owned, keyed on
 *                    the LENGTH it precedes
 *   buffer_data[1]   on-air LENGTH octet - port-owned, written from
 *                    rsdu_length and the MIC behind the RSDU on TX,
 *                    holds the received RSDU length and that MIC
 *                    after RX
 *   buffer_data[2..] the RSDU (RAL-owned), then the MIC of a
 *                    protected reception
 *
 * IEEE 802.15.4 250K, one header octet on air stored as two, and no S0:
 *
 *   buffer_data[0]   the PHR's Frame Length (LFLEN 7) - port-owned. The
 *                    standard's PHR is the PSDU's length and the PSDU
 *                    ends with the FCS (PCNF0.CRCINC = Include), so it
 *                    is rsdu_length, the MIC behind the third region on
 *                    a protected frame and the FCS on TX
 *                    (rstx_ral_port_tx_air_len), and the received
 *                    length after RX
 *   buffer_data[1]   the S1 octet (S1LEN 1) - port-owned: the PHR's
 *                    Reserved bit on TX, written 0; on RX the length
 *                    is read through the LFLEN mask, which keeps the
 *                    Reserved bit out of it wherever the RADIO stores
 *                    that bit
 *   buffer_data[2..] the RSDU (RAL-owned), then the MIC of a protected
 *                    frame. The FCS is in no octet of buffer_data: on
 *                    TX the radio computes it and airs it behind them;
 *                    on RX the radio checks it (CRCSTATUS) and writes a
 *                    link-quality octet where it begins, behind the
 *                    RSDU and the MIC, or the check field into the
 *                    two octets it occupies where MAXLEN truncates
 *
 * buffer_space_margin is what a caller ADDS to the RSDU when sizing
 * buffer_data, which is how ral-buffer-manager-service.md has the
 * caller size it. Bluetooth: 2, the PDU header and nothing else. IEEE:
 * 4, the PHR as stored and the two octets the FCS occupies behind the
 * RSDU and the MIC, which the radio fills with the link-quality octet
 * or, on a frame it truncates, the check field: PCNF1.MAXLEN is
 * compared against the Frame Length (measured), which counts the FCS,
 * so a buffer of rsdu_length + margin affords a MAXLEN of its RSDU
 * bound and the FCS, and the radio writes MAXLEN octets at most behind
 * the PHR. The RX length bound below keeps EasyDMA inside it either
 * way.
 *
 * Completion contract
 * -------------------
 * The RADIO ISR runs at NVIC priority 1 and only accumulates outcome
 * flags (plus CRC status, certified RSDU indexes and the outcome of a
 * reception the ADDRESS capture cut short) into a per-port record, then submits one static k_work; the work
 * handler on the system workqueue replays the record as the ordered
 * rstx_ral_port_on_*() sequence. On nRF52 all of READY, ADDRESS and
 * END can latch before the work runs; accumulation lets a single pass
 * emit the full ordered sequence. On-air timing is unaffected by any
 * of this: TX start and both timestamps are PPI-hardware-timed.
 *
 * RSDU trigger indexes
 * --------------------
 * The RADIO's bit counter reports octet positions as they arrive: the
 * ADDRESS_BCSTART short starts it at the end of the sync header and
 * EVENTS_BCMATCH fires BCC bits later, so the octet at RSDU index i is
 * complete at (hdr_octets + i + 1) * 8 bits
 * (rstx_nrf52_phy_trigger_bcc). One BCC register makes a set of
 * indexes a chain re-armed from the ISR, and two rules follow from
 * that: a re-arm the counter has already passed simply never matches,
 * so anything the chain owes is emitted from the conclude path instead
 * (the spec's deferral MAY, never later than the end event), and every
 * index is filtered against the frame's own LENGTH octet, because the
 * counter keeps running through the checksum and would otherwise
 * report a CRC octet of a short frame as an RSDU octet.
 *
 * Where the receive window is judged
 * ----------------------------------
 * The arm BRACKETS the window rather than reproducing it: the radio
 * listens from rx_min_at - PHY lead, a scan as any reception, and the
 * detection deadline, where the reception has one, is set after
 * rx_max_at, because the hardware locks a frame whenever one correlates
 * and cannot be told to ignore one that is early. So the edges are
 * judged at the lock, on the ADDRESS capture that detects the frame,
 * which calibrates the PTA it locates and tests both inclusive edges,
 * with scan set or not: a PTA past rx_max_at concludes
 * ERROR_PTA_TIMEOUT there, and a PTA ahead of rx_min_at is
 * disregarded - the radio is taken off the frame without a report and
 * put back to listening under the detection deadline it was armed with.
 *
 * v1 limitations (deliberate, documented):
 *  - The ramp-up's start is recorded from the interrupt of the schedule
 *    compare whose PPI route starts the ramp-up: the instant the
 *    ramp-up begins, reported some microseconds after it.
 *  - The rmarker calibration attributes phyRxRmarkerOffset and
 *    phyTxRmarkerOffset start at the pair measured for the part and
 *    PHY on the bench's boards. Given 0 by a binding, t_rx is the
 *    ADDRESS capture plus the structural PHY-header airtime, so the
 *    ADDRESS-anchored RX-chain detection latency is not subtracted,
 *    and a transmission's PTA airs after tx_at by the part of its
 *    compare-to-PTA span the transmit lead leaves out; the RAL then
 *    serves the accuracy bounds wider by both.
 *  - The RX detection deadline (scan = false) and the frame deadline
 *    (frame_timeout > 0) run on the radio TIMER's CC5, in
 *    radio ticks, under the schedule compare's arm discipline
 *    (rstx_nrf52_timer_arm_deadline): the compare fires at the
 *    deadline's own tick, and no kernel timeout lies on its path. The
 *    RADIO ISR moves the compare from the first to the second at the
 *    frame lock, so the two are never armed together; a deadline the
 *    counter reaches before its write holds is reported once the
 *    counter is there and not before, so neither can fire inside the
 *    interval it bounds. The handoff from the compare's interrupt to
 *    the end event is not in the interval the port serves
 *    (RSTX_NRF52_DETECT_SLACK_TICKS); a frame that DOES end is judged
 *    on its exact END capture instead.
 *
 * Power
 * -----
 * Whenever the RAL is outside `SLEEP` the RADIO block stays powered,
 * the HF crystal held and the radio clock TIMER counting: an accepted
 * operation is programmed into the radio at its arm and nothing is
 * switched off beneath it, because a transmission it accepted has to
 * start in time and its end event has no status for one that never
 * did, and the counter increments at `radioTimeFrequency`. The crystal
 * is released and the TIMER stopped in `SLEEP` only, and the radio
 * clock is bridged across that interval on the always-on 32.768 kHz
 * crystal, so radio time is carried across it to within the two
 * crystals' frequency mismatch over the interval and one
 * low-frequency tick.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/irq.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/onoff.h>
#include <zephyr/sys/util.h>
#include <zephyr/drivers/clock_control/nrf_clock_control.h>
#include <zephyr/drivers/timer/nrf_rtc_timer.h>
#if defined(CONFIG_NRF_802154_RADIO_DRIVER)
/* That driver drives the RADIO this port owns, and asks for the RTC
 * compare channels this port takes (zephyr/Kconfig). */
#error "the nRF52 port and the 802.15.4 radio driver cannot share an image"
#endif
#ifdef CONFIG_READYSTX_SECURITY
#include <zephyr/device.h>
#include <zephyr/drivers/entropy.h>
#include <zephyr/random/random.h>
#include <crypto/rstx_sw_ccm.h>
#endif

#include <hal/nrf_radio.h>
#include <hal/nrf_rtc.h>
#include <helpers/nrfx_gppi.h>

#include <readystx/os.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <nrf52/nrf52_port.h>

#include "nrf52_alarm.h"
#include "nrf52_bridge.h"
#include "nrf52_phy.h"
#include "nrf52_private.h"

/**
 * The bound on this part's clock rate, in parts per billion, for an
 * interval that begins and ends with the radio on. Radio time rides the
 * 32 MHz crystal while this port holds it and is reconstructed from the
 * always-on 32.768 kHz one across every `SLEEP`, where it lets it go, so
 * the rate over such an interval is a mix of the two and the worse of
 * them bounds it. Neither is a number the part reports: the low-frequency
 * half comes from the band Zephyr's clock driver was configured for and
 * the high-frequency half from the integrator. The Core port descriptor
 * offers it as the per-device figure Core doubles into the pairwise
 * clock-rate bound its receive windows absorb.
 */
#define RSTX_NRF52_CLOCK_ACCURACY_PPB                                     \
	((CONFIG_READYSTX_NRF52_HFXO_ACCURACY_PPM >                       \
	  CONFIG_CLOCK_CONTROL_NRF_ACCURACY                               \
		  ? CONFIG_READYSTX_NRF52_HFXO_ACCURACY_PPM               \
		  : CONFIG_CLOCK_CONTROL_NRF_ACCURACY) *                  \
	 1000u)

#ifdef CONFIG_READYSTX_NRF52_BRIDGE_DIAG
/** Implementation diagnostics outside the primitive surface: the port's
 * one log module registration, under the opt-in so the default build
 * stays log-free. */
RSTX_LOG_MODULE_REGISTER(readystx_nrf52, CONFIG_READYSTX_LOG_LEVEL);
#endif

/* The bridge needs one compare channel on the kernel's always-on
 * counter and Core's wake alarm a second, and the count is a build-time
 * constant, so an image that leaves fewer is a build error rather than
 * an init failure at the first sleep. The module's own Kconfig defaults
 * this; an application that overrides it has to leave readystx both. */
BUILD_ASSERT(CONFIG_NRF_RTC_TIMER_USER_CHAN_COUNT >= RSTX_NRF52_RTC_CHANNELS_TAKEN,
	     "readystx: the nRF52 port takes two compare channels of the "
	     "always-on counter, the crystal bridge's pin and Core's wake "
	     "alarm; raise CONFIG_NRF_RTC_TIMER_USER_CHAN_COUNT to 2");


/* ------------------------------------------------------------------ */
/* PHY constants                                                       */
/* ------------------------------------------------------------------ */

/*
 * PHY parameters live in the descriptor of nrf52_phy.c: PTA anchor
 * conversion, arm lead, detection interval, packet shell, CRC, access
 * address and channel plan are all read from the bound descriptor.
 * What remains here is PHY-independent.
 *
 * PTA anchor conversion. The spec PTA is the beginning of the RSDU on
 * air (spec-ral-services/introduction.md), but the RADIO's
 * EVENTS_ADDRESS - the port's capture and detection anchor - fires at
 * the end of the sync header, the PHY header's airtime before the PTA:
 * the end of the access address on Bluetooth, the end of the SFD on
 * 802.15.4 (where it is also the standard's RMARKER). That gap
 * (phy->hdr_air_ticks) is STRUCTURAL, a property of the framing, not
 * calibration: the port adds it to the ADDRESS capture when reporting
 * t_rx and includes it in both arm leads so the RSDU, not the sync
 * header, is what rx_min_at and tx_at name. The receive CC therefore
 * fires rstx_nrf52_phy_lead() ticks before rx_min_at and the transmit
 * CC rstx_nrf52_phy_tx_lead() ticks before tx_at (the transmit lead is
 * a lower bound of the measured span, the silicon residuals are the
 * rmarker attributes).
 *
 * End of an operation. EVENTS_END concludes a frame on both PHYs: in
 * 802.15.4 mode it fires once the FCS has been sent (TX) or received
 * and CRC-checked (RX), which is why the END_DISABLE short cannot
 * clip the FCS off the air and why CRCSTATUS is settled when the port
 * reads it (CRCOK/CRCERROR precede END by a few cycles). EVENTS_PHYEND
 * exists but nRF52840 documents it for the transmit direction only,
 * so this port does not use it - the same choice Nordic's own
 * 802.15.4 driver makes for the nRF52 series.
 *
 * Anomalies this port is clear of by construction (nRF52840): 245
 * (CRC wrong with whitening AND the address inside the checksum) -
 * neither PHY combines those, Bluetooth skips the address and
 * 802.15.4 runs unwhitened with the IEEE CRC mode; 204 (emissions
 * when switching TX to RX without DISABLE) - every operation ends
 * DISABLED here; 248 (MODECNF0.DTX reads back wrong) - the register
 * is only ever written whole, never read-modify-written; 191 (the
 * Long Range workaround) - ReadySTX enables no coded PHY, so the bit
 * it clears was never set. DEVICE-CONFIG-254 is a front-end-module
 * trim: revisit it if a FEM is ever added to a board.
 */

/* ------------------------------------------------------------------ */
/* Port state                                                          */
/* ------------------------------------------------------------------ */

/** @brief The kind of operation the port has armed. */
enum nrf52_op {
	NRF52_OP_NONE = 0, /**< No operation armed. */
	NRF52_OP_TX, /**< A transmission. */
	NRF52_OP_RX, /**< A reception. */
};

/* ISR -> work outcome record flags */
/** @brief The ADDRESS event was consumed. */
#define NRF52_EVT_ADDRESS BIT(1)
/** @brief The END event was consumed. */
#define NRF52_EVT_END     BIT(2)
/** @brief The detection deadline expired. */
#define NRF52_EVT_DETECT  BIT(3) /* detection deadline expired */
/** @brief An RSDU trigger index arrived. */
#define NRF52_EVT_TRIGGER BIT(4) /* an RSDU trigger index arrived */
/** @brief The frame deadline expired. */
#define NRF52_EVT_FRAME   BIT(5) /* frame deadline expired */
/** @brief The ISR ended the reception. */
#define NRF52_EVT_RX_CUTOFF BIT(6) /* the ISR ended the reception */
/** @brief The operation began ramping up. */
#define NRF52_EVT_STARTED BIT(7) /* the operation began ramping up */
/** @brief The transmission met a deadline at an octet not final. */
#define NRF52_EVT_TX_LATE BIT(8) /* an octet not committed, or not sealed,
				  * met its deadline */

/**
 * @brief One record the transmit watch has written.
 *
 * The compare it arms, the octet that compare is the deadline of, the
 * octets due with it, the commit position the watch held when it wrote
 * it, and the instant it takes effect (nrf52_tx_watch): what a stop in
 * force under it reports.
 */
struct nrf52_tx_mark {
	/** The TIMER's raw count the watch captured right after writing
	 * the compare, which is when it takes effect; the arm's own for the
	 * record it starts from (rstx_nrf52_timer_raw). */
	uint32_t t;
	/** The bit count the compare holds: 0 for an octet due by the
	 * instant the radio starts, UINT32_MAX for none. */
	uint32_t bcc;
	uint16_t at; /**< The octet whose deadline it is. */
	/** One past the last octet whose deadline it is too
	 * (rstx_nrf52_phy_tx_due_end): all of them are due when the radio
	 * is stopped there. */
	uint16_t end;
	uint16_t committed; /**< The commit position the watch held with it. */
};

/** @brief State of the one radio this port drives. */
struct nrf52_port_data {
	struct rstx_ral *ral; /**< The RAL instance this port serves. */
	bool hw_ready; /**< one-time hardware bring-up done */
	bool awake;    /**< HFXO held + RADIO powered */

	/* PPI channels (nRF52: single PPI domain) */
	uint8_t ch_txen; /**< PPI channel COMPARE[SCHEDULE] -> TASKS_TXEN. */
	uint8_t ch_rxen; /**< PPI channel COMPARE[SCHEDULE] -> TASKS_RXEN. */
	uint8_t ch_addr_capture; /**< PPI channel EVENTS_ADDRESS -> the ADDRESS capture. */
	uint8_t ch_end_capture; /**< PPI channel EVENTS_END -> the END capture. */
	/** EVENTS_BCMATCH -> TASKS_DISABLE, its fork capturing the TIMER
	 * into the END capture, enabled from the first frame-content octet
	 * not held final whose deadline the bit counter watches until
	 * nrf52_op_finish; once none is left the compare is parked beyond
	 * every frame and the route stays enabled, so a deadline met
	 * before the parking is still recorded (nrf52_tx_watch). */
	uint8_t ch_tx_late;
	/** COMPARE[DEADLINE] -> TASKS_DISABLE, enabled while the deadline
	 * compare holds a detection deadline: the radio stops listening at
	 * the deadline's own radio tick, whatever the work item waits on
	 * (nrf52_deadline_arm). */
	uint8_t ch_detect_stop;
	/** EVENTS_ADDRESS -> the disable task of grp_detect_stop, always
	 * enabled: a frame the radio captures disarms the detection stop in
	 * hardware, ahead of the interrupt that judges it, so a frame
	 * detected within the interval is never cut by the deadline. */
	uint8_t ch_detect_disarm;
	/** The PPI group holding ch_detect_stop alone, which
	 * ch_detect_disarm disables. */
	nrfx_gppi_group_handle_t grp_detect_stop;

	/* Armed operation; written under irq_lock. arm_seq changes on
	 * every arm so the work handler can detect that its snapshot
	 * belongs to a superseded operation. */
	/** The armed operation, an enum nrf52_op value. */
	uint8_t op; /* enum nrf52_op */
	uint32_t arm_seq; /**< Changes on every arm. */
	struct rstx_ral_packet_buffer *rx_packet; /**< The PacketBuffer the armed reception receives into. */
	uint16_t rx_maxlen; /**< Octets the armed reception may store. */
	/** The window, in time extended from the arm, judged at the ADDRESS
	 * capture and hung with both deadlines (struct
	 * rstx_nrf52_phy_window). */
	struct rstx_nrf52_phy_window rx_window;
	uint64_t rx_frame_timeout; /**< ticks from the window's end; 0 = ignore */
	/** The reception was armed with scan set, so it has no detection
	 * interval. */
	bool rx_scan;
	/** A frame the ADDRESS capture let through is locked: the detection
	 * deadline no longer concludes the reception. */
	bool addr_seen;

	/* ISR -> work outcome record */
	uint32_t evt_flags; /**< NRF52_EVT_ flags the ISRs recorded. */
	bool crc_ok; /**< CRCSTATUS as END left it. */

	/*
	 * RSDU trigger chain of the armed RX. The RAL holds the listed
	 * positions (rstx_ral_port_rx_trigger_next); the port keeps three
	 * cursors over them: the listed position whose BCC is programmed
	 * (RSTX_RAL_RSDU_POSITIONS when none is left), how many RSDU
	 * octets are certified in RAM (ISR), and the position below which
	 * listed positions have been replayed to the RAL (work handler). A
	 * position is emitted exactly once, in ascending order.
	 */
	uint16_t trig_armed; /**< The listed position whose BCC is programmed. */
	uint16_t trig_certified; /**< RSDU octets certified in RAM. */
	uint16_t trig_emitted; /**< Position below which listed positions were replayed. */
	/** RSDU octets on air by the frame deadline, set where it expires
	 *  (rstx_nrf52_phy_rx_octets_by_deadline), UINT16_MAX before: no
	 *  position at or past it is replayed, whatever the chain, the cut
	 *  or the conclusion certified after the deadline. */
	uint16_t trig_cap;

	/** The listed position whose compare BCC holds, UINT16_MAX for none. */
	uint16_t bcc_index;
	enum rstx_ral_status rx_cutoff_status; /**< SUCCESS means no cutoff */
	bool frame_ended; /**< The ISR consumed the frame's END. */

	struct k_work work; /**< The work item the ISR outcomes are replayed through. */
	/** Which deadline the deadline compare (CC5) holds: a reception is
	 * under one of the two at a time - the detection deadline from the
	 * arm, the frame deadline from the lock - and the compare is parked
	 * and its event cleared between them, in the RADIO ISR, which the
	 * TIMER ISR at the same priority cannot interleave; so the
	 * interrupt it raises records the role armed when it fired, and an
	 * expiry of the detection role is never read as the frame's. */
	uint8_t dl_role;
	/* What nrf52_radio_program writes into the radio for the armed
	 * operation, at its arm: the transmitted packet, and the RAM a
	 * reception's MAXLEN is clamped to (rstx_nrf52_phy_maxlen). */
	const struct rstx_ral_packet_buffer *tx_packet; /**< The PacketBuffer the armed transmission sends. */
	uint16_t rx_capacity; /**< RAM the armed reception's MAXLEN is clamped to. */
	/* The armed transmission's commit position as the RAL last told it
	 * (rstx_ral_port_tx_commit_position, the tx_commit op), and whether
	 * its first uncommitted octet is due by the instant the radio
	 * starts rather than at a bit count; written under irq_lock and
	 * read by the TIMER ISR. */
	uint16_t tx_committed; /**< The armed transmission's commit position. */
	/** An ISR recorded the transmission late; the watch leaves the
	 * radio where that left it. */
	bool tx_late_seen;
	/** The TIMER's raw count at the arm, before its schedule compare
	 * can have started the radio: every instant of the transmission is
	 * ordered as an offset from it (rstx_nrf52_raw_at_or_before). */
	uint32_t tx_raw_origin;
	/** The record the watch wrote last (nrf52_tx_watch): kept where
	 * the watch returns early or finds nothing changed. */
	struct nrf52_tx_mark tx_watch;
	/** The record `tx_watch` replaced, which the commit-stop
	 * interrupt reports where the stop's own instant puts it there
	 * (nrf52_tx_stopped_mark). */
	struct nrf52_tx_mark tx_watch_prev;
	/* What the ISR that stopped the radio latched of the instant it
	 * did: the octet, the octets due with it and the commit position
	 * the watch held for that deadline, which the RAL names the missed
	 * deadline from (rstx_ral_port_on_tx_late). Taken in the ISR
	 * because a commit arriving before the work item reports is late
	 * all the same. */
	uint16_t tx_late_at; /**< The octet the radio was stopped at. */
	uint16_t tx_late_end; /**< One past the last octet due when it was stopped. */
	uint16_t tx_late_committed; /**< The commit position when the radio was stopped. */

	struct onoff_manager *hfxo_mgr; /**< The clock driver's HF crystal manager. */
	struct onoff_client hfxo_cli; /**< This port's request on the HF crystal. */

	/*
	 * The crystal bridge across `SLEEP`. `crystal_off` is a physical
	 * state and `awake` is the RAL's: a release that could not take
	 * its pin keeps the crystal while the RAL sleeps. While it is off
	 * the radio clock is served from the always-on counter, because
	 * the TIMER is stopped.
	 *
	 * rtc_chan is a compare channel on the kernel's own always-on
	 * counter, requested through nrf_rtc_timer.h so that instance
	 * need not be seized; ch_bridge routes its COMPARE event into
	 * CAPTURE[BRIDGE], which is what relates the two clocks at an
	 * exact tick edge rather than at a software read - the edge of the
	 * tick the pin booked, since it never asks for one the driver
	 * moves (rstx_nrf52_bridge_pin_target).
	 */
	int32_t rtc_chan; /**< The bridge's compare channel on the always-on counter. */
	uint8_t ch_bridge; /**< PPI channel RTC COMPARE -> CAPTURE[BRIDGE]. */
	uint64_t open_lf; /**< the tick the open interval was pinned at */
	bool crystal_off; /**< The crystal is released and the interval open. */
	/** Whether THIS port holds a request on the crystal. Distinct
	 * from crystal_off, which is also true before the first request
	 * was ever made: releasing a request that was never taken is
	 * what the onoff service counts wrong. */
	bool hfxo_held;
	/* Written by the compare handler, read by the thread waiting on
	 * it: the low-frequency tick the pin was actually taken at, which
	 * the driver reports and does not necessarily grant. */
	volatile bool pin_done; /**< The pin's compare handler ran. */
	volatile uint64_t pin_lf; /**< The low-frequency tick the pin was taken at. */
	/** Closing pins whose compare fired with its handler still not run
	 * at the pin's allowance, taken from the counter instead. */
	uint32_t pin_late;
	/** Closing pins closed on the software capture, their compare not
	 * fired within the allowance. */
	uint32_t pin_soft;

	/** PHY configuration, re-applied at wakeup / next arm. phy is the
	 * descriptor of the bound port: set once by the port getter and
	 * never changed afterwards. */
	const struct rstx_nrf52_phy *phy;
	/* phyTxPower and phyBroadcastTxPower as written, which is what a
	 * Get reads, and the level the radio transmits at for them: the
	 * highest one the part has that is above neither
	 * (rstx_nrf52_phy_tx_level_under), each value accepted through
	 * rstx_nrf52_phy_tx_power_parse. */
	int8_t tx_power_dbm; /**< phyTxPower as written, in dBm. */
	int8_t broadcast_power_dbm; /**< phyBroadcastTxPower as written, in dBm. */
	const struct rstx_nrf52_tx_level *tx_level; /**< The level the radio transmits at. */
	uint16_t channel; /**< The channel number the last accepted write stored. */
	/** The channel the operation in flight was ACCEPTED with. The
	 * radio half of an arm programs THIS, never `channel`, so an
	 * operation's frequency is the one latched at its arm whatever a
	 * later write stores. */
	uint16_t op_channel;

	/* Rmarker calibration: unsigned radio-tick counts, stored as the
	 * uint32 attribute values. rx is subtracted from the structurally
	 * corrected ADDRESS capture when reporting t_rx (it holds the
	 * ADDRESS-anchored chain latency - the capture's lag behind the
	 * on-air end of the sync header, ~10.6 us on BLE 1M and ~43.4 us
	 * on 802.15.4, both measured on an nRF52840); tx is subtracted from
	 * the TX arm CC target beside the transmit lead, so the
	 * transmission starts that much earlier. Both start, at each port
	 * init, at the calibration the binding gave the port
	 * (rstx_nrf52_port_calibration_set), and where it gave none at the
	 * pair measured for the part and the bound PHY, which the
	 * descriptor declares its accuracy bounds under; a given 0 is the
	 * uncalibrated behavior, bit-exact. */
	uint32_t rx_rmarker_offset; /**< phyRxRmarkerOffset, in radio ticks. */
	uint32_t tx_rmarker_offset; /**< phyTxRmarkerOffset, in radio ticks. */
#ifdef CONFIG_READYSTX_SECURITY
	/** Where this port transmits a SEALED frame from. A seal writes no
	 * octet of the caller's buffer, so the frame it produces is
	 * composed here and EasyDMA reads it from here. The layout is the
	 * PacketBuffer's own - the PHY header shell, then the RSDU, then
	 * the MIC - with the RSDU at RSTX_NRF52_TX_HDR_MAX so both PHYs'
	 * shells fit immediately ahead of it, and room for the widest MIC
	 * behind the widest RSDU. The RAL keeps a protected RSDU and its
	 * MIC inside the PHY's bound, and the seal and the arm read the
	 * record of the packet the intake measured, so a frame of this
	 * binding never reaches that far; the cipher's storage check stays
	 * as the storage's own bound rather than letting one be written
	 * past it. One area for the one operation a RAL holds, which is
	 * what refusing a whole PSDU per in-flight packet leaves
	 * available.
	 *
	 * What it ever holds is the clear region, the body's ciphertext,
	 * the tag and zeroes: the cipher writes the ciphertext counter mode
	 * first from the caller's octets and never the plaintext, and
	 * nrf52_op_finish zeroes what an operation left here, so nothing of
	 * one transmission reaches the air under the next. The radio may
	 * read it while the commits and the cipher are still writing it,
	 * since the RAL arms before its intake runs the cipher and a commit
	 * may run it while the frame is on air; `tx_staged` is how far it
	 * is final, and the deadline nrf52_tx_watch arms is the first octet
	 * past that. */
	uint8_t tx_frame[RSTX_NRF52_TX_HDR_MAX + RSTX_NRF52_TX_MAX_PSDU +
			 RSTX_SW_CCM_MIC_MAX];
	/** Octets of the frame after the PHY header, from the RSDU's first,
	 * that are final in tx_frame: written under irq_lock and read by
	 * nrf52_tx_watch. Zero from the end of every operation until a
	 * commit places the first. */
	uint16_t tx_staged;
	/** How far into tx_frame the operation in flight has written, the
	 * header included, which is what its end zeroes. */
	uint16_t tx_stage_used;
#endif
};

/** @brief The data block of the one radio. */
static struct nrf52_port_data port_data;

/**
 * The Core wake alarm, whose logic is nrf52_alarm.h: an exact compare on
 * an RTC channel this port allocates at its init, whose handler submits
 * a work item to the queue every RAL outcome is replayed through, and
 * which calls the function stored with it only once system time has
 * reached the instant stored beside it. One alarm serves the one Core
 * this port carries.
 */
static struct rstx_nrf52_alarm nrf52_alarm;

/* The rmarker calibration the binding gave the port, which each port
 * init starts the RAL instance's pair of attributes at; until one is
 * given, each init starts it at the pair measured for the part and the
 * bound PHY, the calibration the placement and measurement bounds the
 * port serves hold under. */
/** @brief The binding's initial phyRxRmarkerOffset, in radio ticks. */
static uint32_t nrf52_cal_rx_rmarker;
/** @brief The binding's initial phyTxRmarkerOffset, in radio ticks. */
static uint32_t nrf52_cal_tx_rmarker;
/** @brief Whether the binding gave a calibration. */
static bool nrf52_cal_given;

void rstx_nrf52_port_calibration_set(uint32_t rx_rmarker_offset,
				     uint32_t tx_rmarker_offset)
{
	nrf52_cal_rx_rmarker = rx_rmarker_offset;
	nrf52_cal_tx_rmarker = tx_rmarker_offset;
	nrf52_cal_given = true;
}

/** @brief The phyRxRmarkerOffset the init in progress starts its instance at. */
static uint32_t nrf52_init_rx_rmarker;
/** @brief The phyTxRmarkerOffset the init in progress starts its instance at. */
static uint32_t nrf52_init_tx_rmarker;

/**
 * @brief Resolve the rmarker pair an init starts its instance at.
 *
 * The binding's pair where it gave one, else the pair the descriptor
 * declares its bounds under, measured for this part and the bound PHY,
 * into the two variables above rather than onto the init's frame, the
 * deepest on the bring-up chain.
 *
 * @param port The port descriptor the instance is bound over.
 */
static void nrf52_cal_resolve(const struct rstx_ral_port *port)
{
	if (nrf52_cal_given) {
		nrf52_init_rx_rmarker = nrf52_cal_rx_rmarker;
		nrf52_init_tx_rmarker = nrf52_cal_tx_rmarker;
	} else {
		nrf52_init_rx_rmarker = port->bound_rx_rmarker_offset;
		nrf52_init_tx_rmarker = port->bound_tx_rmarker_offset;
	}
}

/**
 * What a port descriptor points at. There is one radio and therefore
 * one data block, but the PHY is a property of the PORT, so it lives
 * here rather than being stamped into the data block by the getter:
 * binding happens in init, from the descriptor the application
 * actually passed to rstx_ral_init(). An application that takes both
 * getters and binds one of them therefore cannot end up running the
 * other one's registers.
 */
struct nrf52_port_ctx {
	struct nrf52_port_data *data; /**< The data block of the one radio. */
	const struct rstx_nrf52_phy *(*phy_get)(void); /**< The getter of the PHY descriptor this port binds. */
};

/**
 * @brief The data block a port descriptor's context points at.
 *
 * @param port The port descriptor the RAL calls through.
 * @return The port's data block.
 */
static struct nrf52_port_data *nrf52_data(const struct rstx_ral_port *port)
{
	return ((const struct nrf52_port_ctx *)port->ctx)->data;
}

/* ------------------------------------------------------------------ */
/* Receive deadlines on the deadline compare (CC5)                     */
/* ------------------------------------------------------------------ */

static uint32_t nrf52_gppi_domain(void);

/* The role the deadline compare holds (dl_role). */
/** @brief The deadline compare holds no deadline. */
#define NRF52_DL_NONE   0U
/** @brief The deadline compare holds the detection deadline. */
#define NRF52_DL_DETECT 1U /* the detection deadline, scan = false */
/** @brief The deadline compare holds the frame deadline. */
#define NRF52_DL_FRAME  2U /* the frame deadline, after the lock */

/**
 * @brief Record an expiry of the deadline compare for the work item.
 *
 * The deadline the compare holds has expired: record it for the work
 * item under the role it was armed for, from the TIMER ISR, from the
 * periodic reading that wrote it, or from the arm that found it reached
 * before its write held. A detection deadline the work item finds behind
 * a frame lock concludes nothing (addr_seen), and a frame deadline the
 * work item finds behind the frame's END is judged on the END capture.
 *
 * @param d The port's data block.
 */
static void nrf52_deadline_expired(struct nrf52_port_data *d)
{
	unsigned int key = irq_lock();
	uint8_t role = d->dl_role;

	d->dl_role = NRF52_DL_NONE;
	if (role == NRF52_DL_DETECT) {
		d->evt_flags |= NRF52_EVT_DETECT;
	} else if (role == NRF52_DL_FRAME) {
		d->evt_flags |= NRF52_EVT_FRAME;
		/* What the reception may still announce is what was on air
		 * by the deadline, fixed here, at the deadline, before the
		 * work item that stops the radio runs. */
		d->trig_cap = rstx_nrf52_phy_rx_octets_by_deadline(
			d->phy, &d->rx_window,
			rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
			d->rx_frame_timeout, d->rx_rmarker_offset);
	}
	irq_unlock(key);
	if (role != NRF52_DL_NONE) {
		k_work_submit(&d->work);
	}
}

/**
 * @brief Arm the deadline compare (CC5) for a role.
 *
 * Arm the deadline compare for `role`, `dt` radio ticks after `now`, the
 * radio time `dt` was computed at. A deadline the counter reached before
 * the write held is reported here, once the counter is there.
 *
 * @param d The port's data block.
 * @param role The role armed, NRF52_DL_DETECT or NRF52_DL_FRAME.
 * @param now The radio time `dt` was computed at, in ticks.
 * @param dt Radio ticks from `now` to the deadline.
 */
static void nrf52_deadline_arm(struct nrf52_port_data *d, uint8_t role,
			       uint64_t now, struct rstx_nrf52_ticks dt)
{
	d->dl_role = role;
	if (rstx_nrf52_timer_arm_deadline(now, dt) ==
	    RSTX_NRF52_TIMER_REACHED) {
		nrf52_deadline_expired(d);
	}
	/* A detection deadline the compare holds stops the radio through
	 * PPI at its own radio tick, so the moment the radio stops
	 * listening is the compare's and not the work item's; the route is
	 * enabled once the compare holds this deadline, and only for the
	 * detection role, the frame deadline's cut staying the work item's
	 * (nrf52_rx_certify_cut). One the counter reached before its write
	 * held has no compare left to fire and is stopped by the work item. */
	if (d->dl_role == NRF52_DL_DETECT) {
		nrfx_gppi_channels_enable(nrf52_gppi_domain(),
					  BIT(d->ch_detect_stop));
	}
}

/**
 * @brief Park the deadline compare and clear its role.
 *
 * No deadline: the compare parked, its interrupt off and its event
 * cleared, so nothing it latched before reaches the next role.
 *
 * @param d The port's data block.
 */
static void nrf52_deadline_stop(struct nrf52_port_data *d)
{
	d->dl_role = NRF52_DL_NONE;
	nrfx_gppi_channels_disable(nrf52_gppi_domain(),
				   BIT(d->ch_detect_stop));
	rstx_nrf52_timer_park_deadline();
}

/* ------------------------------------------------------------------ */
/* TX power mapping                                                    */
/* ------------------------------------------------------------------ */

/**
 * The levels this part's TXPOWER register has, descending, so entry 0
 * is what the port serves as phyMaxTxPower: +8 dBm on an nRF52840, +4
 * dBm on an nRF52832, whichever the MDK of the part being built
 * defines. The MDK's Neg30dBm enumerator is not listed: every nRF52
 * MDK describes it as a deprecated enumerator selecting -40 dBm, so it
 * is not a level of its own.
 */
static const struct rstx_nrf52_tx_level nrf52_tx_power_table[] = {
#if defined(RADIO_TXPOWER_TXPOWER_Pos8dBm)
	{ 8, (uint8_t)NRF_RADIO_TXPOWER_POS8DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos7dBm)
	{ 7, (uint8_t)NRF_RADIO_TXPOWER_POS7DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos6dBm)
	{ 6, (uint8_t)NRF_RADIO_TXPOWER_POS6DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos5dBm)
	{ 5, (uint8_t)NRF_RADIO_TXPOWER_POS5DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos4dBm)
	{ 4, (uint8_t)NRF_RADIO_TXPOWER_POS4DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos3dBm)
	{ 3, (uint8_t)NRF_RADIO_TXPOWER_POS3DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Pos2dBm)
	{ 2, (uint8_t)NRF_RADIO_TXPOWER_POS2DBM },
#endif
	{ 0, (uint8_t)NRF_RADIO_TXPOWER_0DBM },
#if defined(RADIO_TXPOWER_TXPOWER_Neg4dBm)
	{ -4, (uint8_t)NRF_RADIO_TXPOWER_NEG4DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Neg8dBm)
	{ -8, (uint8_t)NRF_RADIO_TXPOWER_NEG8DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Neg12dBm)
	{ -12, (uint8_t)NRF_RADIO_TXPOWER_NEG12DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Neg16dBm)
	{ -16, (uint8_t)NRF_RADIO_TXPOWER_NEG16DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Neg20dBm)
	{ -20, (uint8_t)NRF_RADIO_TXPOWER_NEG20DBM },
#endif
#if defined(RADIO_TXPOWER_TXPOWER_Neg40dBm)
	{ -40, (uint8_t)NRF_RADIO_TXPOWER_NEG40DBM },
#endif
};

/* ------------------------------------------------------------------ */
/* PPI plumbing                                                        */
/* ------------------------------------------------------------------ */

/**
 * @brief The PPI domain every channel of this port is allocated in.
 *
 * @return The domain id nrfx_gppi_domain_id_get gives for the RADIO.
 */
static uint32_t nrf52_gppi_domain(void)
{
	/* nRF52 PPI is single-domain; the address argument is unused. */
	return nrfx_gppi_domain_id_get((uint32_t)NRF_RADIO);
}

/**
 * @brief Allocate a PPI channel routing an event to a task.
 *
 * A PPI channel routing `eep` to `tep`, or -1 with nothing taken: a
 * channel whose endpoints cannot be attached is cleared and given back.
 * A channel is cleared whenever it is given back (nrfx_gppi_conn_free
 * clears its event, task and fork endpoints), because attaching an
 * endpoint to a channel whose own is still written fails, so a channel
 * given back uncleared could not be routed again.
 *
 * @param eep Address of the event endpoint.
 * @param tep Address of the task endpoint.
 * @param channel Set to the channel allocated, on success only.
 * @return 0 on success, -1 with no channel taken.
 */
static int nrf52_gppi_route_alloc(uint32_t eep, uint32_t tep,
				  uint8_t *channel)
{
	int ch = nrfx_gppi_channel_alloc(nrf52_gppi_domain());

	if (ch < 0) {
		return -1;
	}
	if (nrfx_gppi_ep_to_ch_attach(eep, (uint8_t)ch) != 0 ||
	    nrfx_gppi_ep_to_ch_attach(tep, (uint8_t)ch) != 0) {
		nrfx_gppi_conn_free(eep, tep, (nrfx_gppi_handle_t)ch);
		return -1;
	}
	*channel = (uint8_t)ch;
	return 0;
}

/* ------------------------------------------------------------------ */
/* RADIO helpers                                                       */
/* ------------------------------------------------------------------ */

/**
 * @brief Write the selected transmit level to the TXPOWER register.
 *
 * @param d The port's data block.
 */
static void nrf52_apply_tx_power(const struct nrf52_port_data *d)
{
	nrf_radio_txpower_set(NRF_RADIO,
			      (nrf_radio_txpower_t)d->tx_level->code);
}

/**
 * @brief Write the CRC initialisation and the access address to the RADIO.
 *
 * The bound profile's checksum preset, and on a PHY with an access
 * address the profile's split of it, written to the registers that
 * check and correlate them at every radio setup.
 *
 * @param d The port's data block.
 */
static void nrf52_apply_address_and_crc(const struct nrf52_port_data *d)
{
	nrf_radio_crcinit_set(NRF_RADIO, d->phy->crc_init);
	if (d->phy->balen > 0U) {
		nrf_radio_base0_set(NRF_RADIO, d->phy->base0);
		nrf_radio_prefix0_set(NRF_RADIO, d->phy->prefix0);
	}
}

/**
 * @brief Tune the RADIO to a channel of the bound PHY.
 *
 * @param d The port's data block.
 * @param channel The channel number within the bound PHY's plan.
 */
static void nrf52_apply_channel(const struct nrf52_port_data *d,
				uint16_t channel)
{
	uint8_t freq_offset;
	uint8_t whiten_iv;

	rstx_nrf52_phy_tune(d->phy, channel, &freq_offset, &whiten_iv);
	nrf_radio_frequency_set(NRF_RADIO, RSTX_NRF52_RADIO_BASE_MHZ + freq_offset);
	if (d->phy->whiteen) {
		/* BLE data whitening: 7-bit IV with bit 6 forced to 1.
		 * A PHY without whitening (802.15.4) has no IV and the
		 * register is left alone. */
		nrf_radio_datawhiteiv_set(NRF_RADIO,
					  (uint16_t)(whiten_iv | RSTX_NRF52_DATAWHITEIV_FIXED_BIT));
	}
}

/**
 * @brief The largest value the bound PHY's length field may state.
 *
 * What this PHY's length field may state in a frame of this binding:
 * the PSDU bound, a protected frame's MIC counted inside it
 * (rstx_nrf52_phy_air_max).
 *
 * @param d The port's data block.
 * @return rstx_nrf52_phy_air_max() of the bound PHY.
 */
static uint16_t nrf52_air_max(const struct nrf52_port_data *d)
{
	return rstx_nrf52_phy_air_max(d->phy);
}

/**
 * @brief Octets of MIC the armed reception's frame carries.
 *
 * The MIC the armed reception's frame carries behind its RSDU: the RAL's
 * `micSize` where it secures the reception, and 0 otherwise - the
 * receive twin of what rstx_ral_port_tx_air_len adds on transmit
 * (rstx_ral_port_mic_len).
 *
 * @param d The port's data block.
 * @return The RAL's `micSize` where it secures the reception, else 0.
 */
static uint16_t nrf52_rx_mic_len(const struct nrf52_port_data *d)
{
	const struct rstx_ral_packet_buffer *pb = d->rx_packet;

	return (pb != NULL) ? rstx_ral_port_mic_len(d->ral, pb) : 0U;
}

/**
 * @brief PCNF1.MAXLEN for a transmission and for the idle configuration.
 *
 * PCNF1.MAXLEN for a transmit and for the idle configuration: what the
 * length field may state (see rstx_nrf52_phy_maxlen). The RAL has
 * already validated the RSDU against both the PHY bound and the buffer,
 * so RAM is not the constraint here and the register's range is.
 *
 * @param d The port's data block.
 * @return The MAXLEN value, bounded by the register's range.
 */
static uint8_t nrf52_tx_maxlen(const struct nrf52_port_data *d)
{
	return rstx_nrf52_phy_maxlen(d->phy, nrf52_air_max(d), UINT8_MAX);
}

/**
 * @brief Write PCNF0 and PCNF1 from the bound PHY descriptor.
 *
 * PCNF0/PCNF1 from the active PHY descriptor; maxlen is per-arm (RX
 * caps it at the buffer capacity so EasyDMA cannot overrun).
 *
 * @param d The port's data block.
 * @param maxlen The MAXLEN value to program.
 */
static void nrf52_apply_packet_conf(const struct nrf52_port_data *d,
				    uint8_t maxlen)
{
	nrf_radio_packet_conf_t conf = {
		.lflen = d->phy->lflen,
		.s0len = d->phy->s0len,
		/* A header bit after LENGTH that is not the length's:
		 * the 802.15.4 PHR's Reserved bit. */
		.s1len = d->phy->s1len,
#if defined(RADIO_PCNF0_S1INCL_Msk)
		/* Automatic: the S1 octet is in RAM exactly where S1LEN
		 * is not 0, which is what ram_hdr_octets counts. */
		.s1incl = false,
#endif
#if defined(RADIO_PCNF0_CILEN_Msk)
		.cilen = 0,
#endif
#if defined(RADIO_PCNF0_PLEN_Msk)
		.plen = (nrf_radio_preamble_length_t)d->phy->plen,
#endif
#if defined(RADIO_PCNF0_CRCINC_Msk)
		/* Whether the on-air LENGTH octet counts the CRC: the
		 * 802.15.4 PHR does, the BLE PDU header does not. */
		.crcinc = d->phy->crc_in_length,
#endif
#if defined(RADIO_PCNF0_TERMLEN_Msk)
		.termlen = 0,
#endif
		.maxlen = maxlen,
		.statlen = 0,
		.balen = d->phy->balen,
		.big_endian = d->phy->big_endian,
		.whiteen = d->phy->whiteen,
	};

	nrf_radio_packet_configure(NRF_RADIO, &conf);
}

/**
 * @brief Where EasyDMA reads a transmission's octets from.
 *
 * Where EasyDMA reads this transmission's octets from.
 *
 * On every path but the protected one that is `buffer_data`: the head
 * reservation is exactly the PHY header as the radio stores it
 * (rsdu_offset == ram_hdr_octets, see the layout at the top of this
 * file), so the shell the radio expects and the region the RAL reserved
 * are the same octets. A protected transmission is the exception,
 * because the seal writes no octet of the caller's buffer and composes
 * the frame in this port's own storage instead; that storage carries
 * the same layout, with the RSDU at a fixed offset wide enough for
 * either PHY's shell, so the base is that offset less this PHY's own
 * header.
 *
 * @param d The port's data block.
 * @param packet The PacketBuffer transmitted.
 * @return The start of the PHY header shell the RADIO transmits from.
 */
static uint8_t *nrf52_tx_air_base(struct nrf52_port_data *d,
				  const struct rstx_ral_packet_buffer *packet)
{
#ifdef CONFIG_READYSTX_SECURITY
	if (rstx_ral_port_secured(packet)) {
		return &d->tx_frame[RSTX_NRF52_TX_HDR_MAX -
				    d->phy->ram_hdr_octets];
	}
#endif
	return packet->buffer_data;
}

/**
 * @brief The LENGTH octet of a received frame in its head reservation.
 *
 * The LENGTH octet of a received frame in the PacketBuffer's own head
 * reservation, where the RADIO stores it: behind the S0 octet, and ahead
 * of the S1 octet where the PHY has one (rstx_nrf52_phy_len_index). A
 * transmission's header is written whole where the port transmits from
 * (rstx_nrf52_phy_hdr_encode, nrf52_tx_air_base).
 *
 * @param d The port's data block.
 * @param packet The PacketBuffer received into.
 * @return A pointer to the LENGTH octet.
 */
static uint8_t *nrf52_length_octet(const struct nrf52_port_data *d,
				   const struct rstx_ral_packet_buffer *packet)
{
	return &packet->buffer_data[rstx_nrf52_phy_len_index(d->phy)];
}

/**
 * @brief What a reception its frame deadline ends reports.
 *
 * What a reception the frame deadline ends reports, the radio stopped:
 * where the PHY header of the locked frame was on air by the deadline
 * (rstx_nrf52_phy_rx_header_by_deadline), the conditions the header
 * meets were met first - a header that refuses the frame concludes
 * ERROR_FRAME_REJECTED, reporting no frame, and any other reports
 * ERROR_FRAME_TIMEOUT with the length it stated, which the RAL measures
 * against the declaration ahead of the deadline; where it was not, the
 * deadline concludes ERROR_FRAME_TIMEOUT with RSTX_RAL_PORT_RX_LEN_NONE.
 * Read once the radio has stopped, so the octets the header ended with
 * have reached RAM.
 *
 * @param d The port's data block.
 * @param len Set to `W`, RSTX_RAL_PORT_RX_LEN_NONE or 0.
 * @return ERROR_FRAME_TIMEOUT or ERROR_FRAME_REJECTED.
 */
static enum rstx_ral_status nrf52_rx_timeout_report(
	const struct nrf52_port_data *d, uint16_t *len)
{
	if (d->rx_packet == NULL || !d->addr_seen ||
	    !rstx_nrf52_phy_rx_header_by_deadline(
		    d->phy, &d->rx_window,
		    rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
		    d->rx_frame_timeout, d->rx_rmarker_offset, 0U)) {
		*len = RSTX_RAL_PORT_RX_LEN_NONE;
		return RSTX_RAL_ERROR_FRAME_TIMEOUT;
	}
	/* A refusing header ends behind its CTEInfo field, so its refusal
	 * is met only where that octet was on air by the deadline too. */
	if (rstx_nrf52_phy_rx_header_refused(d->phy,
					     d->rx_packet->buffer_data) &&
	    rstx_nrf52_phy_rx_header_by_deadline(
		    d->phy, &d->rx_window,
		    rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
		    d->rx_frame_timeout, d->rx_rmarker_offset,
		    rstx_nrf52_phy_rx_header_ext_octets(
			    d->phy, d->rx_packet->buffer_data))) {
		*len = 0U;
		return RSTX_RAL_ERROR_FRAME_REJECTED;
	}
	*len = rstx_nrf52_phy_len_field(d->phy,
					*nrf52_length_octet(d, d->rx_packet));
	return RSTX_RAL_ERROR_FRAME_TIMEOUT;
}

/**
 * @brief Clear the RADIO events an operation uses.
 */
static void nrf52_radio_clear_op_events(void)
{
	nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_READY);
	nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_ADDRESS);
	nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_END);
	nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_DISABLED);
	/* The bit counter runs on every operation (the ADDRESS_BCSTART
	 * short is static), so its event is cleared with the rest even
	 * when nothing asked for triggers. */
	nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_BCMATCH);
}

/**
 * @brief Trigger TASKS_DISABLE where the RADIO is not DISABLED, and clear its
 *        events.
 *
 * Guarded disable: TASKS_DISABLE on an already DISABLED radio never
 * re-fires EVENTS_DISABLED, so any wait would always run its full bound;
 * only touch a radio that is not DISABLED. Does not spin. A caller that
 * needs the radio DISABLED before it continues waits for it: an abort and
 * the arm-lost, detection-timeout and frame-timeout conclusions call
 * nrf52_radio_wait_disabled() straight after this, the ISR's early
 * receive cutoff leaves that wait to the work handler before it delivers
 * a data event or concludes, and every arm waits before it touches the
 * radio.
 */
static void nrf52_radio_disable(void)
{
	if (nrf_radio_state_get(NRF_RADIO) != NRF_RADIO_STATE_DISABLED) {
		nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_DISABLED);
		nrf_radio_task_trigger(NRF_RADIO, NRF_RADIO_TASK_DISABLE);
	}
	nrf52_radio_clear_op_events();
}

/**
 * Bounded wait for DISABLED before an arm or an aborted buffer handback. A
 * radio already parked by END_DISABLE falls through at once; otherwise
 * this spins for the ramp-down, which the nRF52840 Product Specification's
 * radio timing table gives as 6 us for a Bluetooth LE 1M transmitter
 * (tTXDIS,BLE,1M), 21 us for an IEEE 802.15.4 transmitter (tTXDIS,IEEE
 * 802.15.4), and 0 and 0.5 us for the two receivers (tRXDIS,BLE,1M and
 * tRXDIS,IEEE 802.15.4); an IEEE 802.15.4 transmission aborted in TX ramps
 * down somewhat longer than the table's figure. The bound is
 * NRF52_DISABLE_WAIT_US busy waits of 1 us, the state read before each and
 * once more after the last, so the radio is given at least that many
 * microseconds of waiting whatever each call costs beyond the microsecond
 * it asks for: 24 us, past both figures, which the bound reaches without
 * counting on that cost. An image built with CONFIG_ASSERT asserts where
 * the radio is still not DISABLED then.
 */
#define NRF52_DISABLE_WAIT_US 24U

/**
 * @brief Wait, bounded, for the RADIO to reach DISABLED.
 */
static void nrf52_radio_wait_disabled(void)
{
	for (unsigned int i = 0U;; i++) {
		if (nrf_radio_state_get(NRF_RADIO) ==
		    NRF_RADIO_STATE_DISABLED) {
			return;
		}
		if (i == NRF52_DISABLE_WAIT_US) {
			break;
		}
		k_busy_wait(1);
	}
	__ASSERT(false, "radio stuck outside DISABLED");
}

/**
 * @brief Program the full RADIO configuration after a power-up.
 *
 * Full RADIO configuration; must run after every POWER 0 -> 1 cycle
 * (POWER off resets the peripheral).
 *
 * @param d The port's data block.
 */
static void nrf52_radio_configure(const struct nrf52_port_data *d)
{
	nrf_radio_mode_set(NRF_RADIO, (nrf_radio_mode_t)d->phy->mode);
	nrf52_apply_packet_conf(d, nrf52_tx_maxlen(d));
	/* Where the checksum starts: after the access address on
	 * Bluetooth (which computes its CRC over the PDU only), at the
	 * first octet after the PHR on 802.15.4 (the IEEE address mode),
	 * which is exactly what the standard's FCS covers. The Reserved
	 * bit the port programs as S1 is the PHR's last bit, so the
	 * first octet after the PHR is also the first after S1; that the
	 * IEEE mode starts there with S1 configured is an observation
	 * still owed on the part. */
	nrf_radio_crc_configure(NRF_RADIO, d->phy->crc_len,
				(nrf_radio_crc_addr_t)d->phy->crc_addr_mode,
				d->phy->crc_poly);
	nrf52_apply_address_and_crc(d);

	if (d->phy->balen > 0U) {
		nrf_radio_txaddress_set(NRF_RADIO, 0);
		nrf_radio_rxaddresses_set(NRF_RADIO, BIT(0));
	}
#if defined(RADIO_SFD_SFD_Msk)
	if (d->phy->sfd != 0U) {
		/* 802.15.4 has no access address: the SFD delimits, and
		 * the address registers above are inert. */
		nrf_radio_sfd_set(NRF_RADIO, (uint8_t)d->phy->sfd);
	}
#endif

	/* Fast ramp-up: TXEN/RXEN -> READY in 40 us. DTX must be Center
	 * on the 802.15.4 and Long Range PHYs (PS MODECNF0 note) and is
	 * harmless on the Bluetooth one, so it is unconditional; the
	 * register is written whole, never read back (anomaly 248). */
	nrf_radio_modecnf0_set(NRF_RADIO, true, RADIO_MODECNF0_DTX_Center);

	/* ADDRESS_BCSTART anchors the bit counter at the end of the sync
	 * header, which is what makes an RSDU trigger index a bit count.
	 * It is static, so the counter runs on every operation; what
	 * costs nothing when unused is the COMPARE, parked below.
	 */
	nrf_radio_shorts_set(NRF_RADIO,
			     RADIO_SHORTS_READY_START_Msk |
			     RADIO_SHORTS_END_DISABLE_Msk |
			     RADIO_SHORTS_ADDRESS_RSSISTART_Msk |
			     RADIO_SHORTS_ADDRESS_BCSTART_Msk);

	/* Park the bit-counter compare where no frame can reach it, the
	 * same place nrf52_op_finish leaves it. It belongs HERE and not
	 * only in the teardown because this configuration is replayed
	 * after a power cycle and BCC resets to zero with the block: a
	 * zero compare is reached at the instant ADDRESS_BCSTART starts
	 * the counter, so an operation that programs no trigger index
	 * would raise EVENTS_BCMATCH at its own ADDRESS - harmless to the
	 * interface, since the interrupt is off and the event is cleared
	 * before any arm enables it, but the event still latches and the
	 * debug pin forked off it still toggles.
	 *
	 * The compare is written here and the BCMATCH interrupt is not,
	 * unlike the pair in nrf52_op_finish, and the asymmetry is
	 * deliberate: this runs only on a block that has just been
	 * powered up, never on a live one, so INTEN is the reset value
	 * and masking here would write what the reset already did. The
	 * compare is different because its reset value is REACHABLE. */
	nrf_radio_bcc_set(NRF_RADIO, UINT32_MAX);

	nrf52_apply_tx_power(d);
	nrf52_apply_channel(d, d->channel);

	nrf52_radio_clear_op_events();
	nrf_radio_int_enable(NRF_RADIO, NRF_RADIO_INT_ADDRESS_MASK |
					NRF_RADIO_INT_END_MASK);
}

/* ------------------------------------------------------------------ */
/* Operation record teardown                                           */
/* ------------------------------------------------------------------ */

/**
 * @brief Program BCC for the next listed position of the reception.
 *
 * Arm the compare of the earliest listed position this reception can
 * store, or park it beyond every frame where none is left.
 *
 * @param d The port's data block.
 * @param len The bound below which a listed position can be armed.
 */
static void nrf52_rx_bcc_program(struct nrf52_port_data *d, uint16_t len)
{
	uint32_t bcc = UINT32_MAX;

	d->bcc_index = UINT16_MAX;
	if (d->trig_armed < len) {
		d->bcc_index = d->trig_armed;
		bcc = rstx_nrf52_phy_trigger_bcc(d->phy, d->trig_armed);
	}
	nrf_radio_bcc_set(NRF_RADIO, bcc);
	if (bcc != UINT32_MAX) {
		nrf_radio_int_enable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
	} else {
		nrf_radio_int_disable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
	}
}

/**
 * @brief The record a commit stop is reported from.
 *
 * The record in force when the commit-stop route stopped the armed
 * transmission. A commit takes effect at the TIMER count the watch
 * captures right after writing the compare (nrf52_tx_watch), which
 * bounds the write from above, and a stop is ordered against it by the
 * instant the radio met its deadline. A stop at a zero compare, which is
 * met at the ADDRESS of a radio already started, is the start deadline's,
 * ordered by the schedule compare whichever interrupt delivers it: the
 * compare is zero whenever the record in force at the start holds an
 * octet due by it, and that record is then the one the watch wrote last,
 * no watch replacing it after the start (nrf52_tx_watch), so the path
 * below gives it - its instant is before the start and the stop's after,
 * and no compare lies below zero, so the bit count is not taken. At
 * any other compare the instant is the stop's own capture - the route's
 * fork captures the TIMER into the END capture at the stop, and a
 * transmission stopped there raises no END - where the compare met is
 * the one the watch wrote last, and a time before that write where it is
 * the one the write replaced, which the stop's bit count names: the
 * capture less the ADDRESS capture over the PHY's bit time, two compares
 * the watch moves between lying one octet of air apart or more
 * (rstx_nrf52_phy_tx_deadline_bcc), and the stop being the one whose
 * count lies nearer. A stop at or before the last record's instant is
 * the record before it; past it, a record that left the compare where it
 * was is in force, and one that moved it is in force unless the bit
 * count names the compare it replaced. Two records are enough wherever
 * the stop's event latches within half an octet of air of its match - 4
 * us on Bluetooth LE 1M, 16 us on IEEE 802.15.4 - and before the entry
 * read of the next watch, which returns on a latched BCMATCH, so no
 * record replaces the two after the event however many watches follow.
 * Counts are ordered as offsets from the arm's
 * (rstx_nrf52_raw_at_or_before). Runs in the RADIO interrupt.
 *
 * @param d The port's data block.
 * @return The record of the deadline the radio was stopped at.
 */
static const struct nrf52_tx_mark *nrf52_tx_stopped_mark(
	const struct nrf52_port_data *d)
{
	const struct nrf52_tx_mark *cur = &d->tx_watch;
	const struct nrf52_tx_mark *prev = &d->tx_watch_prev;
	uint32_t stop = rstx_nrf52_timer_raw_of(RSTX_NRF52_CC_END);
	uint64_t ticks;

	if (rstx_nrf52_raw_at_or_before(stop, cur->t, d->tx_raw_origin)) {
		return prev;
	}
	if (prev->bcc >= cur->bcc) {
		return cur;
	}
	ticks = (uint32_t)(stop - rstx_nrf52_timer_raw_of(
					  RSTX_NRF52_CC_ADDRESS));
	/* The stop's bit count, ticks * 8 / octet_ticks, below the midpoint
	 * of the two compares. */
	return ((ticks << 1U) * RSTX_NRF52_OCTET_BITS <
		((uint64_t)prev->bcc + cur->bcc) * d->phy->octet_ticks) ?
		       prev : cur;
}

/**
 * @brief Arm or park the commit deadline of the armed transmission.
 *
 * Arm the commit deadline of the armed transmission's first uncommitted
 * RSDU octet, or park it where every one is committed, the frame check
 * sequence the radio computes needing no commit. The
 * deadline is hardware: BCC holds the bit count
 * (rstx_nrf52_phy_tx_deadline_bcc) and a PPI route from BCMATCH stops
 * the radio there, so no software latency stands between the deadline
 * and the abort, and the BCMATCH interrupt records what the route did. An
 * octet due by the instant the radio starts is judged at the start of
 * ramp-up as well (nrf52_timer_isr).
 *
 * What a stop reports is the record in force at the stop's own instant.
 * A commit takes effect at the TIMER count the watch captures right
 * after writing the compare, which bounds the write from above, and each
 * record - the compare, the octet, the octets due with it and the commit
 * position - carries it. A stop is ordered against it by the instant
 * the radio met its deadline: the schedule compare, at the radio's start
 * and for a commit stop at a zero compare - met at the ADDRESS of a
 * radio already started, and the compare in force whenever the record in
 * force at the schedule compare holds an octet due at the start -
 * whichever interrupt delivers it; at any other commit deadline, the
 * stop's own capture where the compare met is the one the watch wrote
 * last, and a time before that write where it is the one the write
 * replaced, which the stop's bit count names. A start between a write
 * and its capture is so judged late, and a deadline the write moved off
 * is not met. While the record in force at the schedule compare holds
 * an octet due at the start, no watch replaces it once the compare has
 * fired: a watch entering after the compare returns, and one the
 * compare's firing overtakes - its capture finding the compare at or
 * before it - writes the zero compare back and replaces nothing, however
 * many watches run before the TIMER interrupt, so that record stays the
 * one written last,
 * which both stopping interrupts report (nrf52_timer_isr,
 * nrf52_tx_stopped_mark); where it holds a compare past the start, every
 * later record does too, the compares only moving later. The record a
 * write replaced is kept for a commit stop at the compare it replaced.
 * Where nothing is left to watch the compare is parked beyond every
 * frame, a record like any other, while the route and the interrupt stay
 * enabled until the operation ends, so a match of the compare it
 * replaced is recorded however late its event latches.
 *
 * A protected transmission airs the sealed frame from this port's own
 * storage, and the octet watched there is the first this port does not
 * hold final (`tx_staged`): the commits place its clear octets and the
 * cipher its ciphertext and tag as they make them available, and a radio
 * that reaches an octet not yet placed - not committed, or committed and
 * not yet produced - is stopped there, before it reads it, the same way
 * and by the same route. Where it stopped, and the octets due with it
 * there - every one sharing its deadline, which past the first few is
 * that octet alone (rstx_nrf52_phy_tx_due_end) - is latched for the RAL,
 * which names the deadline missed. Interrupts locked.
 *
 * @param d The port's data block.
 */
static void nrf52_tx_watch(struct nrf52_port_data *d)
{
	const struct rstx_ral_packet_buffer *pkt = d->tx_packet;
	struct nrf52_tx_mark next;
	uint16_t k = UINT16_MAX;
	uint16_t limit = 0U;

	/* A deadline met and not yet recorded: the route has stopped the
	 * radio, and the interrupt pending on the lock this runs under
	 * records it from the records as they stand. At the arm the event
	 * is clear, nrf52_radio_program having cleared it on a radio
	 * disabled, whose counter does not run. */
	if (d->tx_late_seen ||
	    nrf_radio_event_check(NRF_RADIO, NRF_RADIO_EVENT_BCMATCH)) {
		return;
	}
	/* The schedule compare has fired while the record in force at it,
	 * the one written last, holds an octet due at the start: the TIMER
	 * interrupt pending on the lock stops the radio from that record,
	 * and its zero compare stops it at ADDRESS should that interrupt not
	 * run by then. A watch entering after the compare writes nothing:
	 * one that wrote a compare past the start and then the zero back
	 * could have the radio reach ADDRESS between the two writes, and the
	 * zero compare then stops it only at the write back, which the part
	 * showed landing within the first bit past ADDRESS, rather than at
	 * ADDRESS. */
	if (d->tx_watch.bcc == 0U && rstx_nrf52_timer_schedule_fired()) {
		return;
	}
#ifdef CONFIG_READYSTX_SECURITY
	if (pkt != NULL && rstx_ral_port_secured(pkt)) {
		/* What the radio reads of the stage after the PHY header:
		 * the RSDU and the MIC, the check field the header also
		 * counts being the radio's own (rstx_ral_port_tx_air_len). */
		k = d->tx_staged;
		limit = (uint16_t)(rstx_ral_port_tx_air_len(d->ral, pkt) -
				   d->phy->psdu_fcs_octets);
		if (k >= limit) {
			k = UINT16_MAX;
		}
	} else
#endif
	if (pkt != NULL) {
		k = rstx_ral_port_tx_first_uncommitted(d->tx_committed, pkt);
		limit = pkt->rsdu_length;
		if (k >= pkt->rsdu_length) {
			k = UINT16_MAX;
		}
	}
	next.committed = d->tx_committed;
	if (k == UINT16_MAX) {
		/* Nothing left to watch: the compare is parked at 2^32 bits,
		 * which no frame reaches, and the route and the interrupt are
		 * left as they stand - END masks the interrupt and
		 * nrf52_op_finish disables the route. The counter runs while
		 * this does, so the compare being replaced may already have
		 * been met: the route has then stopped the radio, and its
		 * event, however long after the match it latches, still
		 * reaches an interrupt that records the deadline it met.
		 * Tearing them down here would leave that radio stopped with
		 * nothing to record it and no end. */
		next.bcc = UINT32_MAX;
		next.at = d->tx_watch.at;
		next.end = d->tx_watch.end;
	} else {
		next.bcc = rstx_nrf52_phy_tx_deadline_bcc(d->phy, k);
		next.at = k;
		next.end = rstx_nrf52_phy_tx_due_end(d->phy, k, limit);
	}
	/* The compare, then the instant this record takes effect, a
	 * commit's instant at the port: the capture right after the write,
	 * so a stop at the compare it replaces, which can only have been met
	 * before the write, is never later than it. */
	nrf_radio_bcc_set(NRF_RADIO, next.bcc);
	next.t = rstx_nrf52_timer_raw();
	/* The schedule compare is at or before this capture - it has fired,
	 * the counter being past it - while the record in force holds an
	 * octet due at the start: the compare's firing overtook this watch,
	 * which entered before it (the entry returns otherwise). That record
	 * stays the one in force, and so does its zero compare, which stops
	 * the radio at its ADDRESS should the TIMER interrupt not run by
	 * then: the radio is still ramping up, ramp-up alone
	 * (RSTX_NRF52_RAMPUP_FAST_TICKS) being longer than this watch's own
	 * code under its lock since its entry, so ADDRESS cannot precede the
	 * write back, as the part showed with a wait inside the watch.
	 * Ordering the compare against the capture needs no read of its
	 * event: one not yet fired lies past the capture, and a TIMER
	 * interrupt that has taken it with such a record stopped the radio,
	 * the entry returning on that. */
	if (d->tx_watch.bcc == 0U &&
	    rstx_nrf52_raw_at_or_before(
		    rstx_nrf52_timer_raw_of(RSTX_NRF52_CC_SCHEDULE), next.t,
		    d->tx_raw_origin)) {
		nrf_radio_bcc_set(NRF_RADIO, 0U);
		return;
	}
	if (next.bcc != UINT32_MAX) {
		nrf_radio_int_enable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
		nrfx_gppi_channels_enable(nrf52_gppi_domain(),
					  BIT(d->ch_tx_late));
	}
	/* A record that changes nothing replaces none, so the one before
	 * it stays for a stop it may still be in force for. */
	if (next.bcc != d->tx_watch.bcc || next.at != d->tx_watch.at ||
	    next.end != d->tx_watch.end ||
	    next.committed != d->tx_watch.committed) {
		d->tx_watch_prev = d->tx_watch;
		d->tx_watch = next;
	}
}

/**
 * @brief Program the RADIO for the armed operation.
 *
 * Program the RADIO for the operation recorded in `d`, at its arm, on a
 * radio that stays powered until the operation concludes. The schedule
 * compare is already armed and is not changed here.
 *
 * @param d The port's data block.
 */
static void nrf52_radio_program(struct nrf52_port_data *d)
{
	if (d->op == NRF52_OP_TX) {
		nrf52_apply_packet_conf(d, nrf52_tx_maxlen(d));
		nrf_radio_packetptr_set(NRF_RADIO,
					nrf52_tx_air_base(d, d->tx_packet));
		nrf52_apply_channel(d, d->op_channel);
		nrf52_radio_clear_op_events();
		return;
	}

	nrf52_apply_packet_conf(d, rstx_nrf52_phy_maxlen(d->phy, d->rx_maxlen,
							 d->rx_capacity));
	nrf_radio_packetptr_set(NRF_RADIO, d->rx_packet->buffer_data);
	nrf52_apply_channel(d, d->op_channel);
	nrf52_radio_clear_op_events();
	nrf52_rx_bcc_program(d, d->rx_maxlen);
}

/* ------------------------------------------------------------------ */
/* The HF crystal, and the bridge across SLEEP                         */
/* ------------------------------------------------------------------ */

/**
 * @brief Request the HF crystal and wait, bounded, until it runs.
 *
 * Hold HFXO and block until the crystal actually runs: absolute-time
 * scheduling needs the accurate clock from the first armed op.
 * Idempotent through the caller's state.
 *
 * The clock driver completes the request only from the crystal's started
 * interrupt and has no timeout of its own, so a crystal that never
 * starts would hold this wait - and with it the work queue every RAL
 * outcome is replayed through - for good. The wait is bounded instead: a
 * crystal that has not started within
 * CONFIG_READYSTX_NRF52_HFXO_START_TIMEOUT_US of the request is one this
 * port cannot make operational, so the request is withdrawn and the wake
 * fails. The bound counts the busy-waits alone, so the time actually
 * waited is at least it.
 *
 * @param d The port's data block.
 * @return 0 once the crystal runs, -ETIMEDOUT where it did not start in time,
 *         or the negative error of the request.
 */
static int nrf52_hfxo_acquire(struct nrf52_port_data *d)
{
	uint32_t waited_us = 0U;
	int res = 0;
	int err;

	if (d->hfxo_held) {
		return 0;
	}
	sys_notify_init_spinwait(&d->hfxo_cli.notify);
	err = onoff_request(d->hfxo_mgr, &d->hfxo_cli);
	if (err < 0) {
		return err;
	}
	while (sys_notify_fetch_result(&d->hfxo_cli.notify, &res) ==
	       -EAGAIN) {
		if (waited_us >= CONFIG_READYSTX_NRF52_HFXO_START_TIMEOUT_US) {
			/* A request that completed since the last fetch is
			 * released rather than cancelled, so the manager's
			 * count stays balanced either way. */
			(void)onoff_cancel_or_release(d->hfxo_mgr,
						      &d->hfxo_cli);
			return -ETIMEDOUT;
		}
		k_busy_wait(RSTX_NRF52_HFXO_POLL_STEP_US);
		waited_us += RSTX_NRF52_HFXO_POLL_STEP_US;
	}
	if (res < 0) {
		return res;
	}
	d->hfxo_held = true;
	return 0;
}

/**
 * @brief Compare handler of the bridge's RTC channel.
 *
 * The compare that pins the two clocks. The driver reports the tick the
 * compare was ASKED for, not the one its register fired at, so the
 * value is the arithmetic's only where the two are the same tick, which
 * is what the pin's choice of target keeps true
 * (rstx_nrf52_bridge_pin_target).
 *
 * @param id The RTC channel, unused.
 * @param expire_time The low-frequency tick the driver reports for the compare.
 * @param user_data The port's data block.
 */
static void nrf52_pin_handler(int32_t id, uint64_t expire_time,
			      void *user_data)
{
	struct nrf52_port_data *d = user_data;

	ARG_UNUSED(id);
	d->pin_lf = expire_time;
	d->pin_done = true;
}

/**
 * @brief Pin the radio clock against the always-on counter.
 *
 * Pin the radio clock against the always-on counter, returning the
 * low-frequency tick it was pinned at. The COMPARE event is routed into
 * CAPTURE[BRIDGE] in hardware, so the two clocks are related at an
 * exact tick edge and to the TIMER's own 62.5 ns; a software read of
 * that counter would know the instant only to its own 30.5 us tick,
 * which is most of the receive guard it would be spent against.
 *
 * Costs three to five ticks of the always-on counter, 91.6 to 152.6 us,
 * of waiting, so it runs in a thread and never in the ISR of the counter
 * it is waiting on. `false` means the compare did not fire, which leaves
 * the clocks unrelated - what the callers do about that is the
 * interesting half, and it is at each of them.
 *
 * The closing pin runs inside the wakeup, whose whole interval the port
 * serves as `wakeupDuration`, so its wait is bounded by the radio TIMER,
 * which counts again from rstx_nrf52_timer_bridge_resume(), to
 * RSTX_NRF52_BRIDGE_CLOSE_PIN_TICKS. What expires there is the wait for
 * the compare's HANDLER, and the compare itself is already captured in
 * hardware where it fired: a counter read before the abort that has
 * reached the target says so, since the RTC raises COMPARE as the counter
 * is incremented to the value it holds and the abort's EVTENCLR is what
 * stops that event reaching the TIMER, and the pin is then the target,
 * exact. Only a compare
 * that has not fired is aborted for the caller's software capture.
 * The opening pin runs inside the sleep command and keeps the spin
 * budget alone, since a release that cannot pin keeps the crystal.
 *
 * @param d The port's data block.
 * @param lf Set to the low-frequency tick of the pin, on success only.
 * @param bounded True for the closing pin, whose wait the TIMER bounds.
 * @return True where the compare arrived, false where it did not in time.
 */
static bool nrf52_bridge_pin(struct nrf52_port_data *d, uint64_t *lf,
			     bool bounded)
{
	int tries = RSTX_NRF52_BRIDGE_PIN_TRIES;
	const uint32_t start = bounded ? rstx_nrf52_timer_raw() : 0U;

	__ASSERT_NO_MSG(!k_is_in_isr());

	while (tries-- > 0) {
		/* The compare is three to five ticks out, 91.6 to 152.6
		 * us, so the opening pin's spin budget is generous by a
		 * factor of about three and no more than that ON PURPOSE:
		 * the pin is spent inside the sleep command its caller is
		 * waiting on, and a missing compare has an answer - the
		 * release keeps the crystal - so waiting longer buys nothing
		 * but a longer command. Exhausting it there means the
		 * counter's own interrupt is not running, which is a broken
		 * kernel clock rather than a broken bridge - but a radio
		 * stack may not hang on it. The closing pin is bounded
		 * sooner, by the TIMER. */
		uint32_t spins = RSTX_NRF52_BRIDGE_PIN_SPINS;
		uint64_t target;

		if (bounded && rstx_nrf52_timer_raw() - start >=
				       RSTX_NRF52_BRIDGE_CLOSE_PIN_TICKS) {
			z_nrf_rtc_timer_abort(d->rtc_chan);
			return false;
		}
		d->pin_done = false;
		/*
		 * exact_set, never the ordinary set. The ordinary one
		 * ADJUSTS a compare value it cannot guarantee - it moves
		 * the register on to a later tick and tries again - while
		 * still reporting the tick that was ASKED for. The capture
		 * would then come from one tick and its timestamp from
		 * another, which is a whole low-frequency tick of error,
		 * 30.5 us, injected into the one number this bridge exists
		 * to get right. exact_set refuses a value it cannot
		 * guarantee, and a refusal costs only a retry from a fresh
		 * read. It does not refuse the one move the driver makes on
		 * every path, the compare on the wrap of a counter it runs
		 * narrower than the RTC, where the nRF52832's image runs 15
		 * bits: the target is chosen never to be one
		 * (rstx_nrf52_bridge_pin_target).
		 */
		target = rstx_nrf52_bridge_pin_target(
			z_nrf_rtc_timer_read(), CONFIG_NRF_RTC_COUNTER_BIT_WIDTH);
		if (z_nrf_rtc_timer_exact_set(d->rtc_chan, target,
					      nrf52_pin_handler, d) != 0) {
			continue;
		}
		while (!d->pin_done && spins-- > 0u &&
		       !(bounded && rstx_nrf52_timer_raw() - start >=
					    RSTX_NRF52_BRIDGE_CLOSE_PIN_TICKS)) {
			k_busy_wait(1);
		}
		if (!d->pin_done) {
			/* The counter is read BEFORE the abort: the abort
			 * clears the compare's event routing, so a target the
			 * counter reaches after it is one the TIMER never
			 * captured, while one reached before it was. */
			const uint64_t seen = rstx_nrf52_lf_now();

			z_nrf_rtc_timer_abort(d->rtc_chan);
			if (d->pin_done) {
				/* The handler ran before the abort took. */
				*lf = d->pin_lf;
				return true;
			}
			if (bounded && rstx_nrf52_bridge_pin_fired(seen, target)) {
				d->pin_late++;
				*lf = target;
				return true;
			}
			return false;
		}
		*lf = d->pin_lf;
		return true;
	}
	z_nrf_rtc_timer_abort(d->rtc_chan);
	return false;
}

/**
 * @brief Release the HF crystal and open the bridged interval.
 *
 * Give the crystal up for the RAL's `SLEEP`, and at port init, which
 * leaves the RAL there. The pin comes first, because it is the last
 * instant at which the TIMER can be believed, and the schedule compare
 * is parked because its target is expressed in a radio time the closing
 * correction is about to move - no operation is armed in `SLEEP`, so
 * parking it loses nothing.
 *
 * A pin that could not be taken simply keeps the crystal: the interval
 * is an optimization and the grid is not.
 *
 * @param d The port's data block.
 */
static void nrf52_crystal_release(struct nrf52_port_data *d)
{
	unsigned int key;
	uint64_t lf;

	if (d->crystal_off) {
		return;
	}
	if (!nrf52_bridge_pin(d, &lf, false)) {
		return;
	}
	key = irq_lock();
	rstx_nrf52_timer_park_schedule();
	rstx_nrf52_timer_bridge_open(lf);
	d->open_lf = lf;
	if (d->hfxo_held) {
		(void)onoff_release(d->hfxo_mgr);
		d->hfxo_held = false;
	}
	d->crystal_off = true;
	irq_unlock(key);
}

/**
 * @brief Hold the HF crystal again and close the bridged interval.
 *
 * Take it back and close the interval. Order is the mirror image: the
 * crystal has to be running and the TIMER counting again before the
 * closing pin, or the pin would relate the always-on counter to a
 * frozen value.
 *
 * Unlike the release, this one cannot decline. If the hardware pin does
 * not arrive within its allowance (nrf52_bridge_pin) the interval is
 * closed on a software capture instead,
 * which is accurate only to the always-on counter's own tick - the same
 * 30.5 us the coarse service has been serving all along, and bounded,
 * where leaving the interval open would be neither.
 *
 * @param d The port's data block.
 * @return 0 on success, or the negative error of the crystal request.
 */
static int nrf52_crystal_hold(struct nrf52_port_data *d)
{
	uint64_t lf;
	int64_t drift;
	int err;

	/* Both conditions, and the second is the one that bites: a
	 * release DECLINES when its pin cannot be taken, leaving the
	 * crystal held and no interval open - but at port init there was
	 * no request to begin with, so a declined release there means
	 * nothing has ever asked for the crystal. Gating on the interval
	 * alone would then run the radio on the internal oscillator for
	 * the life of the port, reporting success throughout, which is
	 * the exact failure this file exists to make impossible. */
	if (!d->crystal_off && d->hfxo_held) {
		return 0;
	}
	err = nrf52_hfxo_acquire(d);
	if (err < 0) {
		return err;
	}
	if (!d->crystal_off) {
		/* Nothing was opened, so there is nothing to close and no
		 * correction to make. The crystal is what mattered. */
		return 0;
	}
	/* The clock was stopped with the crystal; it counts again from
	 * here, on the crystal, and unconditionally before either pin
	 * below - the hardware one and the software fallback both capture
	 * the counter, and a frozen one would close the interval on the
	 * value it stopped at. */
	rstx_nrf52_timer_bridge_resume();
	if (!nrf52_bridge_pin(d, &lf, true)) {
		/* The counter is read, the capture taken and the counter
		 * read again, so the capture lies after the first reading's
		 * instant and ahead of the second's. Each reading is on the
		 * counter's own view (rstx_nrf52_lf_now): through a narrow
		 * counter's last tick before its wrap the driver reports the
		 * next tick, which would book a tick after the capture's,
		 * and the view the register gives cannot. Where both
		 * readings name one tick the pair is kept on it, the capture
		 * lying in it whatever ran between the reads: the tick is at
		 * or before the capture, so the interval reads short and the
		 * clock comes back slow by under a tick, the way the coarse
		 * service errs. Where they are one tick apart the pair is
		 * taken again before the last attempt, and from the last
		 * attempt on it is kept, paired with the second reading,
		 * whose tick opens at an edge between the two readings: the
		 * clock comes back slow where the capture fell after that
		 * edge and fast where it fell before it, by under one tick
		 * and under the attempt's length either way. A wider
		 * bracket, or one going back, is never kept
		 * (rstx_nrf52_bridge_soft_capture_keep). That second reading
		 * is what bounds the error under one tick PER OCCURRENCE,
		 * and the error is inherited by the next interval's pin, so
		 * this is a degradation to be counted, not a correction. The
		 * interrupt lock keeps each attempt a few microseconds long
		 * against the 30.5 us tick, so an attempt meets two tick
		 * edges only where the core is held past a tick under the
		 * lock, and the loop takes such an attempt again; it ends at
		 * the last attempt at the latest whenever the core runs
		 * through it. */
		unsigned int key = irq_lock();
		unsigned int attempt = 1U;

		d->pin_soft++;

		for (;;) {
			uint64_t before = rstx_nrf52_lf_now();
			uint64_t after;

			rstx_nrf52_timer_bridge_capture();
			after = rstx_nrf52_lf_now();
			if (rstx_nrf52_bridge_soft_capture_keep(
				    before, after,
				    attempt >= RSTX_NRF52_SOFT_CAPTURE_ATTEMPTS,
				    &lf)) {
				break;
			}
			if (attempt < RSTX_NRF52_SOFT_CAPTURE_ATTEMPTS) {
				attempt++;
			}
		}
		irq_unlock(key);
	}
	/* The correction is the point of the interval and is taken here,
	 * once, on its own line: a logging macro may not evaluate its
	 * arguments, so nothing the diagnostics below want may be
	 * computed inside one. */
	drift = rstx_nrf52_timer_bridge_close(lf);
	d->crystal_off = false;

#ifdef CONFIG_READYSTX_NRF52_BRIDGE_DIAG
	/* Diagnostics (CONFIG_READYSTX_NRF52_BRIDGE_DIAG): how long the
	 * interval was, in ticks of the always-on counter, and what the
	 * correction moved the radio clock by, in signed radio ticks. With
	 * the clock stopped across the interval the second number is the
	 * interval less the ticks the TIMER counted between the two
	 * captures - from the opening capture to its stop and from its
	 * restart to the closing capture - so a run on a board reads it as the
	 * witness that the clock was stopped; on a port whose clock ran
	 * through the interval it was the internal oscillator's drift. */
	RSTX_LOG_INF("bridge lf=%u moved=%lld late=%u soft=%u",
		     (unsigned int)(lf - d->open_lf), (long long)drift,
		     (unsigned int)d->pin_late, (unsigned int)d->pin_soft);
#else
	ARG_UNUSED(drift);
#endif
	return 0;
}

/**
 * @brief Tear down the record of the operation in flight.
 *
 * @param d The port's data block.
 */
static void nrf52_op_finish(struct nrf52_port_data *d)
{
	unsigned int key = irq_lock();
#ifdef CONFIG_READYSTX_SECURITY
	uint16_t stage_used = d->tx_stage_used;

	d->tx_staged = 0U;
	d->tx_stage_used = 0U;
#endif

	nrf52_deadline_stop(d);
	d->tx_packet = NULL;
	d->tx_late_seen = false;
	d->tx_watch = (struct nrf52_tx_mark){ .bcc = UINT32_MAX };
	d->tx_watch_prev = d->tx_watch;
	d->tx_late_at = 0U;
	d->tx_late_end = 0U;
	d->tx_late_committed = 0U;
	rstx_nrf52_timer_schedule_irq(false);
	rstx_nrf52_timer_park_schedule();
	nrfx_gppi_channels_disable(nrf52_gppi_domain(),
				   BIT(d->ch_txen) | BIT(d->ch_rxen) |
				   BIT(d->ch_tx_late));
	/* The trigger chain belongs to the operation that armed it: a
	 * BCMATCH must never reach the next one. Masking the interrupt is
	 * not enough, because the event still latches and the debug pin
	 * that forks off it still toggles, so the compare is parked
	 * where no frame can reach it - 2^32 bits is four orders of
	 * magnitude past the longest PPDU either PHY can carry. */
	nrf_radio_int_disable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
	nrf_radio_bcc_set(NRF_RADIO, UINT32_MAX);
	d->trig_armed = RSTX_RAL_RSDU_POSITIONS;
	d->trig_certified = 0U;
	d->trig_emitted = 0U;
	d->trig_cap = UINT16_MAX;
	d->rx_cutoff_status = RSTX_RAL_SUCCESS;
	d->frame_ended = false;
	d->bcc_index = UINT16_MAX;
	d->op = NRF52_OP_NONE;
	d->rx_packet = NULL;
	d->addr_seen = false;
	d->evt_flags = 0;
	irq_unlock(key);
#ifdef CONFIG_READYSTX_SECURITY
	/*
	 * The sealed frame belongs to the operation that sealed it. What it
	 * left is zeroed rather than only marked stale: the radio reads
	 * this storage whatever the mark says, so a transmission that
	 * reached its start with nothing composed would put the previous
	 * frame on air, verbatim and with a valid checksum, until something
	 * stopped it. Outside the lock, since nothing is armed to read it
	 * any more.
	 */
	memset(d->tx_frame, 0, stage_used);
#endif
}

/* ------------------------------------------------------------------ */
/* RADIO ISR (NVIC priority 1) and completion work */
/* ------------------------------------------------------------------ */

/**
 * @brief Certify the RSDU prefix the radio wrote before a frame-deadline cut.
 *
 * A reception cut short at its frame deadline owes a trigger for every
 * listed position the radio wrote to RAM before the cut and had on air
 * by the deadline, before its end event; the deadline's half is
 * trig_cap, which the drain applies. What the radio wrote is counted
 * from the ADDRESS capture and the airtime
 * (rstx_nrf52_phy_rx_octets_by), bounded by the decoded length and
 * what the reception stores; `t_cut` is sampled before the disable, so the
 * count errs short rather than long. Only the frame deadline's cut calls
 * it: a cut at the ADDRESS capture reports nothing (nrf52_rx_cutoff).
 *
 * @param d The port's data block.
 * @param t_cut Radio time sampled before the disable, in ticks.
 */
static void nrf52_rx_certify_cut(struct nrf52_port_data *d, uint64_t t_cut)
{
	uint16_t len;
	uint16_t n;
	unsigned int key;

	if (d->rx_packet == NULL || !d->addr_seen) {
		return;
	}
	if (!rstx_nrf52_phy_len_decode(d->phy,
				       *nrf52_length_octet(d, d->rx_packet),
				       &len)) {
		len = 0U;
	}
	len = MIN(len, d->rx_maxlen);
	n = rstx_nrf52_phy_rx_octets_by(
		d->phy, t_cut - rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
		rstx_nrf52_phy_rx_arrival_bound(d->phy, len,
						nrf52_rx_mic_len(d)));
	key = irq_lock();
	if (n > d->trig_certified) {
		d->trig_certified = n;
	}
	irq_unlock(key);
}

/**
 * @brief Stop a reception's radio from the RADIO ISR.
 *
 * The trigger chain stops with it, and what the frame latched on the way
 * out is cleared, so this pass of the ISR consumes none of it.
 *
 * @param d The port's data block.
 */
static void nrf52_rx_cut(struct nrf52_port_data *d)
{
	nrf_radio_int_disable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
	nrf_radio_bcc_set(NRF_RADIO, UINT32_MAX);
	d->bcc_index = UINT16_MAX;
	nrf52_radio_disable();
}

/**
 * @brief End the locked reception from the RADIO ISR with a status.
 *
 * End the reception the radio is locked on, from the RADIO ISR, with a
 * status established there: what the ADDRESS capture found. The ISR cuts
 * the reception while the work item retains the public callback context,
 * and the work item concludes it with `status` whatever else the record
 * then carries. The trigger chain stops here, and no listed position is
 * reported: every status established at the capture is due at the
 * frame's detection, before the RSDU's first octet, so the reception
 * receives no RSDU. The radio does not stop at the capture but when this
 * ISR runs, which can follow the capture by more than the airtime of
 * octet 0, so what the radio wrote before the stop is of a frame this
 * reception does not receive, and counting it (nrf52_rx_certify_cut)
 * would report a position only the interrupt's latency made. A cut at a
 * locked frame's deadline is the one that reports what the radio wrote
 * by it.
 *
 * @param d The port's data block.
 * @param status The status the work item concludes the reception with.
 * @return NRF52_EVT_RX_CUTOFF.
 */
static uint32_t nrf52_rx_cutoff(struct nrf52_port_data *d,
				enum rstx_ral_status status)
{
	nrf52_deadline_stop(d);
	d->rx_cutoff_status = status;
	nrf52_rx_cut(d);
	return NRF52_EVT_RX_CUTOFF;
}

/**
 * @brief Handle a BCMATCH of the reception's trigger chain.
 *
 * The bit counter reached a listed position of the reception. The
 * RADIO ISR certifies the delivered prefix and chains the next
 * compare. It returns the trigger flag to replay.
 *
 * The frame's own LENGTH octet is the filter. It sits inside the
 * header the counter counts, so it has arrived before any RSDU octet
 * can; an index at or past the length it decodes is a CRC octet of a
 * shorter frame, and reporting it would claim an octet the RSDU never
 * had. A length octet that decodes to nothing this PHY could have sent
 * ends the chain the same way - no octet of it is the frame's, and the
 * RAL refuses the length it states at the conclusion. Where the length
 * field counts the FCS, the RADIO stores the RSDU and a protected
 * frame's MIC as they arrive and none of the FCS, writing the
 * link-quality octet where the FCS begins, so the chain stops ahead of
 * the FCS (rstx_nrf52_phy_rx_arrival_bound).
 *
 * The buffer bounds it too, and for the same reason. PCNF1.MAXLEN stops
 * EasyDMA at rx_maxlen, so a frame that announces more octets than this
 * reception can store is truncated there, its last two stored octets
 * the check field the radio writes at the truncation and none of the
 * frame's: the counter would still reach the frame's later bit
 * positions on air, and reporting one would hand the client an index
 * into RAM holding no octet of the frame. The reported
 * length is clamped there as well (see nrf52_rx_conclude), so one bound
 * serves both. This is the capacity conjunct of a delivered position;
 * the bound's arithmetic is rstx_nrf52_phy_rx_capacity, which the host
 * suite executes.
 *
 * @param d The port's data block.
 * @return NRF52_EVT_TRIGGER where a listed position was certified, else 0.
 */
static uint32_t nrf52_trigger_bcmatch(struct nrf52_port_data *d)
{
	uint16_t len;
	uint16_t arrived;
	uint16_t index = d->bcc_index;
	uint32_t flags = 0U;

	if (d->op != NRF52_OP_RX || d->rx_packet == NULL ||
	    index == UINT16_MAX) {
		return 0U;
	}
	if (!rstx_nrf52_phy_len_decode(d->phy,
				       *nrf52_length_octet(d, d->rx_packet),
				       &len)) {
		len = 0U;
	}
	len = MIN(len, d->rx_maxlen);
	arrived = rstx_nrf52_phy_rx_arrival_bound(d->phy, len,
						  nrf52_rx_mic_len(d));

	/* A compare certifies the complete prefix, including a listed
	 * position whose own compare was missed. */
	{
		uint16_t reach = MIN((uint16_t)(index + 1U), arrived);

		if (reach > d->trig_certified) {
			if (rstx_ral_port_rx_trigger_next(d->ral,
							  d->trig_certified) <
			    reach) {
				flags |= NRF52_EVT_TRIGGER;
			}
			d->trig_certified = reach;
		}
		if (d->trig_armed <= index) {
			d->trig_armed = rstx_ral_port_rx_trigger_next(
				d->ral, (uint16_t)(index + 1U));
		}
	}

	nrf52_rx_bcc_program(d, arrived);
	return flags;
}

/**
 * @brief The PTA of the reception currently locked.
 *
 * The PTA of the reception currently locked: the ADDRESS capture
 * anchors at the end of the bound PHY's sync header, and the spec PTA
 * (start of the RSDU) is that PHY's header airtime later, with
 * phyRxRmarkerOffset subtracting the calibrated ADDRESS-anchored chain
 * latency. The sum is taken on the port's count, where the window it
 * is judged against is measured, and reported to the RAL as its low 32
 * bits, the counter's width: the RAL reduces `t_rx` to
 * tick_counter_width before it reports it.
 *
 * Computed in one place because two things read it and they must
 * agree: what the RAL is told the reception arrived at, and the window
 * judgement at the lock. One computation is the single determination
 * of the PTA both need. Valid from the ADDRESS capture until the
 * operation is re-armed.
 *
 * @param d The port's data block.
 * @return The PTA in radio ticks.
 */
static inline uint64_t nrf52_rx_pta(const struct nrf52_port_data *d)
{
	return rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS) +
	       d->phy->hdr_air_ticks - d->rx_rmarker_offset;
}

/**
 * @brief Drop a disregarded PPDU and put the radio back to listening.
 *
 * Take the radio off a PPDU the ADDRESS capture disregarded and put it
 * back to listening, from the RADIO ISR: the PPDU is not a detected
 * frame of this command, so nothing about it is reported - no trigger
 * event, no end event - the detection deadline the arm set keeps
 * running, and the trigger chain starts over for the next frame.
 *
 * The bit counter is stopped with the frame: its compare is re-armed
 * for the next one below, and ADDRESS_BCSTART restarts the count at
 * that frame's own capture. What the frame latched on the way out -
 * END, BCMATCH, DISABLED - is cleared once the radio is DISABLED, so
 * this pass of the ISR consumes none of it. RXEN then ramps the radio
 * up again, and no start is reported for it: the operation's own start was.
 *
 * @param d The port's data block.
 */
static void nrf52_rx_relisten(struct nrf52_port_data *d)
{
	nrf_radio_task_trigger(NRF_RADIO, NRF_RADIO_TASK_BCSTOP);
	nrf52_radio_disable();
	nrf52_radio_wait_disabled();
	nrf52_radio_clear_op_events();
	d->addr_seen = false;
	d->trig_armed = rstx_ral_port_rx_trigger_next(d->ral, 0U);
	nrf52_rx_bcc_program(d, d->rx_maxlen);
	/* The disregarded frame's ADDRESS disarmed the detection stop
	 * (ch_detect_disarm); the detection deadline still runs, so its
	 * stop is armed again before the radio listens. */
	if (d->dl_role == NRF52_DL_DETECT) {
		nrfx_gppi_channels_enable(nrf52_gppi_domain(),
					  BIT(d->ch_detect_stop));
	}
	nrf_radio_task_trigger(NRF_RADIO, NRF_RADIO_TASK_RXEN);
}

/**
 * @brief Judge a reception's ADDRESS capture against its window.
 *
 * The ADDRESS capture of a reception, from the RADIO ISR: the radio has
 * detected a frame, and the PTA the capture locates is judged against
 * the window here, with scan set or not.
 *
 *  - A PTA ahead of rx_min_at is disregarded.
 *  - A PTA past a scan = FALSE reception's detection interval is of no
 *    detected frame: the radio is stopped, and the detection deadline
 *    concludes the reception.
 *  - Otherwise the capture judges what it can know, in the order every
 *    conclusion takes (rstx_nrf52_phy_end_status): a PTA past rx_max_at
 *    concludes ERROR_PTA_TIMEOUT here, ahead of a frame deadline that
 *    is already spent on a frame still on air, which concludes
 *    ERROR_FRAME_TIMEOUT here, at the lock and not before it, the
 *    deadline applying after successful frame detection. A frame whose
 *    END has latched by then has ended and is judged on its END
 *    capture instead (rstx_nrf52_phy_lock_deadline_spent). The frame's
 *    own verdicts are not known yet and are passed as holding. Neither
 *    conclusion arms the frame deadline.
 *  - A frame inside the window is locked: the detection deadline no
 *    longer applies, and the frame deadline takes over where the client
 *    asked for one. Started here rather than at the arm because it is
 *    the reception that it bounds, on the compare the detection
 *    deadline leaves, at the radio tick the part captures a frame
 *    ending at the deadline, phyRxRmarkerOffset past the deadline's own
 *    (rstx_nrf52_phy_frame_deadline_captured), and reported no
 *    earlier where the counter reaches it before the write holds
 *    (rstx_nrf52_timer_arm_deadline), so while radio time is counted it
 *    never fires inside the client's budget.
 *
 * Returns the flags the pass records.
 *
 * @param d The port's data block.
 * @return The flags the pass records: 0 for a PPDU that is no detected
 *         frame, otherwise NRF52_EVT_ADDRESS and/or NRF52_EVT_RX_CUTOFF.
 */
static uint32_t nrf52_rx_lock(struct nrf52_port_data *d)
{
	uint64_t t_rx;
	uint64_t now = 0U;
	struct rstx_nrf52_ticks dt = { 0U, 0U };
	enum rstx_ral_status status;
	struct rstx_nrf52_phy_end_judgement j = {
		.crc_ok = true,
	};

	t_rx = nrf52_rx_pta(d);
	if (rstx_nrf52_phy_lock_disregards(&d->rx_window, t_rx)) {
		nrf52_rx_relisten(d);
		return 0U;
	}
	/* A frame is detected at its PTA as the reception determines it.
	 * Detected after a scan = FALSE reception's detection interval has
	 * ended - its ADDRESS within a PHY header's airtime ahead of the
	 * deadline compare, which stops the radio at once past it - it is
	 * no frame detected within the interval, and the reception ends
	 * ERROR_DETECTION_TIMEOUT rather than by its PTA's place against
	 * the window. Its ADDRESS disarmed the compare's stop
	 * (ch_detect_disarm), so the cut below stops the radio, from this
	 * interrupt and not from the work item. Nothing of the frame is
	 * reported: it is not locked, and the detection deadline, which
	 * still runs or has expired, concludes the reception as one that
	 * detected nothing, so no end event precedes the instant it is
	 * due at. */
	if (!d->rx_scan &&
	    rstx_nrf52_phy_lock_detected_late(d->phy, &d->rx_window, t_rx)) {
		nrf52_rx_cut(d);
		return 0U;
	}
	d->addr_seen = true;
	j.pta_late = rstx_nrf52_phy_pta_past_window(&d->rx_window, t_rx);
	if (d->rx_frame_timeout > 0U) {
		/* A frame whose END latched before this interrupt ran has
		 * ended, and is judged on its END capture: the deadline
		 * armed below reports at once where it is spent, and the
		 * conclusion compares the capture with it. END is read
		 * after the sample, so a frame it finds unfinished ends
		 * after the sample. */
		now = rstx_nrf52_timer_now();
		dt = rstx_nrf52_phy_frame_dt(&d->rx_window, now,
					     d->rx_frame_timeout,
					     d->rx_rmarker_offset);
		j.deadline_past = rstx_nrf52_phy_lock_deadline_spent(
			dt, nrf_radio_event_check(NRF_RADIO,
						  NRF_RADIO_EVENT_END));
	}
	status = rstx_nrf52_phy_end_status(&j);
	if (status != RSTX_RAL_SUCCESS) {
		return NRF52_EVT_ADDRESS | nrf52_rx_cutoff(d, status);
	}
	nrf52_deadline_stop(d);
	if (d->rx_frame_timeout > 0U) {
		nrf52_deadline_arm(d, NRF52_DL_FRAME, now, dt);
	}
	return NRF52_EVT_ADDRESS;
}

/**
 * @brief Fold every enabled and set RADIO event into the record.
 *
 * One consume pass: fold every enabled-and-set event into the record.
 * Returns the flags consumed by this pass.
 *
 * @param d The port's data block.
 * @param enabled The RADIO interrupt mask enabled at ISR entry.
 * @return The NRF52_EVT_ flags this pass consumed.
 */
static uint32_t nrf52_isr_consume(struct nrf52_port_data *d,
				  uint32_t enabled)
{
	uint32_t flags = 0;

	if ((enabled & NRF_RADIO_INT_ADDRESS_MASK) != 0U &&
	    nrf_radio_event_check(NRF_RADIO, NRF_RADIO_EVENT_ADDRESS)) {
		nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_ADDRESS);
		if (d->op == NRF52_OP_RX) {
			flags |= nrf52_rx_lock(d);
		} else {
			flags |= NRF52_EVT_ADDRESS;
			d->addr_seen = true;
		}
	}
	/* Before END, so a trigger octet that arrived in the same pass is
	 * recorded ahead of the conclusion that must not precede it. */
	if ((enabled & NRF_RADIO_INT_BCMATCH_MASK) != 0U &&
	    nrf_radio_event_check(NRF_RADIO, NRF_RADIO_EVENT_BCMATCH)) {
		nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_BCMATCH);
		if (d->op == NRF52_OP_TX) {
			/* A transmit commit deadline met with its octet
			 * not final: the PPI route has already stopped the
			 * radio (nrf52_tx_watch), and this records the
			 * deadline its capture says it met. */
			const struct nrf52_tx_mark *m =
				nrf52_tx_stopped_mark(d);

			nrf_radio_int_disable(NRF_RADIO,
					      NRF_RADIO_INT_BCMATCH_MASK);
			d->tx_late_seen = true;
			d->tx_late_at = m->at;
			d->tx_late_end = m->end;
			d->tx_late_committed = m->committed;
			flags |= NRF52_EVT_TX_LATE;
		} else {
			flags |= nrf52_trigger_bcmatch(d);
		}
	}
	if ((enabled & NRF_RADIO_INT_END_MASK) != 0U &&
	    nrf_radio_event_check(NRF_RADIO, NRF_RADIO_EVENT_END)) {
		nrf_radio_event_clear(NRF_RADIO, NRF_RADIO_EVENT_END);
		flags |= NRF52_EVT_END;
		d->frame_ended = true;
		d->crc_ok = nrf_radio_crc_status_check(NRF_RADIO);
		/* The frame is over: no further octet can be delivered, so
		 * the chain stops here rather than matching on whatever the
		 * counter does during ramp-down. */
		nrf_radio_int_disable(NRF_RADIO, NRF_RADIO_INT_BCMATCH_MASK);
	}
	return flags;
}

/**
 * @brief RADIO interrupt handler.
 *
 * @param arg Unused.
 */
static void nrf52_radio_isr(const void *arg)
{
	struct nrf52_port_data *d = &port_data;
	uint32_t enabled;
	uint32_t flags;
	uint32_t more;

	ARG_UNUSED(arg);

	enabled = nrf_radio_int_enable_check(NRF_RADIO,
					     NRF_RADIO_INT_ADDRESS_MASK |
					     NRF_RADIO_INT_BCMATCH_MASK |
					     NRF_RADIO_INT_END_MASK);
	flags = nrf52_isr_consume(d, enabled);

	/*
	 * Tail guard: an enabled event that latched after its check
	 * above would keep the line pended forever if it were merely
	 * cleared, and would be lost if only cleared. Re-consume until
	 * no enabled event is left set - each of ADDRESS/END fires at
	 * most once per listen and BCMATCH at most once per requested
	 * trigger index (every match advances or ends the chain), or
	 * once per transmission, whose match masks it. A disregarded
	 * early frame starts a new listen (nrf52_rx_relisten), but it
	 * clears what that frame latched and the new listen's ADDRESS is
	 * a ramp-up away, so no pass finds it set and this terminates.
	 * The event_clear read-back inside the HAL retires before
	 * exception return, so the NVIC cannot re-latch.
	 */
	while ((more = nrf52_isr_consume(d, enabled)) != 0U) {
		flags |= more;
	}

	if (flags != 0U) {
		unsigned int key = irq_lock();

		d->evt_flags |= flags;
		irq_unlock(key);
		k_work_submit(&d->work);
	}
}

/**
 * @brief Interrupt handler of the radio clock's TIMER.
 *
 * COMPARE[SCHEDULE] (NVIC priority 1, as the RADIO's): the PPI route
 * has just started the radio's ramp-up, the instant the port reports
 * as the operation's start; the work handler replays it ahead of anything the
 * operation reports afterwards. A transmission whose first uncommitted
 * octet - or, protected, the first octet this port does not hold
 * final - is due by the instant the radio starts is stopped here,
 * before anything of it is on air (nrf52_tx_watch).
 *
 * @param arg Unused.
 */
static void nrf52_timer_isr(const void *arg)
{
	struct nrf52_port_data *d = &port_data;
	uint32_t flags = NRF52_EVT_STARTED;
	unsigned int key;

	ARG_UNUSED(arg);

	/* The receive deadline (CC5), on the same line: its compare has
	 * reached the deadline the role it holds was armed for. */
	if (rstx_nrf52_timer_deadline_take()) {
		nrf52_deadline_expired(d);
	}
	if (!rstx_nrf52_timer_schedule_take() || d->op == NRF52_OP_NONE) {
		return;
	}
	/* The compare has started the operation, so its start routes are
	 * done with. Left enabled, the compare would match again a whole
	 * TIMER period later and trigger the start task on a radio already
	 * running, which the RADIO does not prevent (nRF52840 Product
	 * Specification, RADIO, radio states). */
	nrfx_gppi_channels_disable(nrf52_gppi_domain(),
				   BIT(d->ch_txen) | BIT(d->ch_rxen));
	if (d->op == NRF52_OP_TX && !d->tx_late_seen) {
		/* The record in force at the start's own instant, the one
		 * the watch wrote last: where that record holds an octet due
		 * at the start no watch has replaced it since (nrf52_tx_watch),
		 * and where it holds a compare past the start, every later
		 * record does too. */
		const struct nrf52_tx_mark *m = &d->tx_watch;

		if (m->bcc == 0U) {
			nrf52_radio_disable();
			d->tx_late_seen = true;
			d->tx_late_at = m->at;
			d->tx_late_end = m->end;
			d->tx_late_committed = m->committed;
			flags |= NRF52_EVT_TX_LATE;
		}
	}
	key = irq_lock();
	d->evt_flags |= flags;
	irq_unlock(key);
	k_work_submit(&d->work);
}

/* A receive deadline the timer reports expired off its compare
 * (nrf52_timer.c): the periodic reading wrote a deferred one and found it
 * reached. */
void rstx_nrf52_port_deadline(void)
{
	nrf52_deadline_expired(&port_data);
}

/**
 * @brief Replay the certified listed positions the RAL has not seen.
 *
 * Replay every listed position below the certified prefix that the RAL
 * has not seen yet, lowest first. Returns false if the operation this
 * record belongs to is gone - a client may cancel from inside the
 * event callback, and everything after that belongs to no operation.
 *
 * @param d The port's data block.
 * @param seq The arm_seq of the operation the record belongs to.
 * @return True where every certified position was replayed, false where the
 *         operation is gone.
 */
static bool nrf52_trigger_drain(struct nrf52_port_data *d, uint32_t seq)
{
	struct rstx_ral *ral = d->ral;

	for (;;) {
		unsigned int key = irq_lock();
		uint16_t index = rstx_ral_port_rx_trigger_next(ral,
							       d->trig_emitted);

		if (index >= d->trig_certified || index >= d->trig_cap) {
			irq_unlock(key);
			return true;
		}
		d->trig_emitted = (uint16_t)(index + 1U);
		irq_unlock(key);
		if (d->rx_cutoff_status != RSTX_RAL_SUCCESS) {
			/* No END settled EasyDMA on an early cutoff. Wait for
			 * DISABLED before a callback can cancel and reuse RAM. */
			nrf52_radio_wait_disabled();
		}

		/* A frame its stored header refuses reports no position:
		 * the S0 octet is stored ahead of the LENGTH octet read
		 * below, so it is in RAM wherever that one is. */
		if (rstx_nrf52_phy_rx_header_refused(
			    d->phy, d->rx_packet->buffer_data)) {
			continue;
		}
		rstx_ral_port_on_rx_data(ral, index,
					 rstx_nrf52_phy_len_field(d->phy,
						*nrf52_length_octet(d, d->rx_packet)));

		if (d->op == NRF52_OP_NONE || d->arm_seq != seq) {
			return false;
		}
	}
}

/**
 * @brief Conclude a reception at its END capture.
 *
 * Conclude a reception at its END capture. Returns false where the
 * reception is left open for the frame deadline to conclude (a truncated
 * frame announced past a deadline not yet reached), true otherwise -
 * including where a trigger callback cancelled it, since then nothing
 * is left to conclude.
 *
 * @param d The port's data block.
 * @param crc_ok Whether CRCSTATUS reported the checksum good.
 * @param seq The arm_seq of the operation the record belongs to.
 * @return False where the reception is left for the frame deadline to conclude,
 *         true otherwise.
 */
static bool nrf52_rx_conclude(struct nrf52_port_data *d, bool crc_ok,
			      uint32_t seq)
{
	struct rstx_ral *ral = d->ral;
	/* t_rx: the PTA the ADDRESS capture locates (nrf52_rx_pta), the
	 * one the lock judged inside the window. t_end stays the raw
	 * capture: the frame deadline it is judged against is placed where
	 * the part captures an end on air at it, phyRxRmarkerOffset after
	 * it, as the PTA is located from its capture
	 * (rstx_nrf52_phy_frame_deadline_captured). */
	uint64_t t_rx = nrf52_rx_pta(d);
	uint64_t t_end = rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_END);
	uint16_t len;
	uint16_t admitted = rstx_nrf52_phy_rx_admitted(d->phy, d->rx_maxlen,
						       d->rx_capacity);
	uint16_t air_len;
	uint16_t heard;
	uint16_t sweep;
	bool len_ok;
	bool whole;
	bool deadline_reached_at_end;
	enum rstx_ral_status status;
	/* The window was judged at the lock: a reception that reached its
	 * END had its PTA inside it (nrf52_rx_lock). */
	struct rstx_nrf52_phy_end_judgement j = { .pta_late = false };

	/* The stored LENGTH octet is the PHY's own header field: the octets
	 * the frame aired after it, which on 802.15.4 is the RSDU, any MIC
	 * and the FCS, read through the LFLEN mask, which keeps the PHR's Reserved
	 * bit out of it wherever the RADIO stores that bit. That is `W`,
	 * which the conclusion reports whatever it states: a length the
	 * reception does not accept is the RAL's to refuse. A value too
	 * small to contain the FCS a PSDU of the PHY ends with, or one
	 * above what the field may state in a frame of this binding - the
	 * RSDU bound and the FCS, a protected frame's MIC counted inside
	 * it - describes
	 * no frame this PHY could have sent, and the port reads no octet of
	 * it as the frame's. */
	air_len = rstx_nrf52_phy_len_field(d->phy,
					   *nrf52_length_octet(d, d->rx_packet));
	len_ok = rstx_nrf52_phy_len_decode(
		d->phy,
		*nrf52_length_octet(d, d->rx_packet), &len);
	/* Whether the radio stored the frame whole, which is what makes
	 * the octets it stored the frame's own and RXCRC its field. */
	whole = len_ok && len <= admitted;
	/* The same deadline the deadline compare enforces, judged
	 * against where the frame ends. A frame that ends between the
	 * deadline and its report reaches this point, because the capture
	 * dates the frame where the report only follows the deadline; and a
	 * frame the buffer truncated ends where its header said, after the
	 * octets the radio stopped at (rstx_nrf52_phy_frame_end). */
	j.deadline_past = d->rx_frame_timeout > 0U &&
		rstx_nrf52_phy_end_past_deadline(&d->rx_window,
			rstx_nrf52_phy_frame_end(d->phy, t_end,
				rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
				len, admitted),
			d->rx_frame_timeout, d->rx_rmarker_offset);
	deadline_reached_at_end = d->rx_frame_timeout > 0U &&
		rstx_nrf52_phy_end_past_deadline(&d->rx_window, t_end,
						 d->rx_frame_timeout,
						 d->rx_rmarker_offset);

	/* MAXLEN truncated any longer reception (and its CRC check
	 * fails); the stored LENGTH octet may still hold the larger
	 * on-air value, so the trigger sweep never reaches past the
	 * buffer. The end report carries the on-air length (air_len),
	 * which the RAL measures against the declaration. */
	if (len > d->rx_maxlen) {
		len = d->rx_maxlen;
	}
	j.crc_ok = crc_ok;
	j.header_refused = rstx_nrf52_phy_rx_header_refused(
		d->phy, d->rx_packet->buffer_data);
	j.header_late = j.deadline_past &&
		!rstx_nrf52_phy_rx_header_by_deadline(
			d->phy, &d->rx_window,
			rstx_nrf52_timer_cc_get(RSTX_NRF52_CC_ADDRESS),
			d->rx_frame_timeout, d->rx_rmarker_offset,
			rstx_nrf52_phy_rx_header_ext_octets(
				d->phy, d->rx_packet->buffer_data));
	/* Which of those concludes the reception is an order, and the
	 * order is the rule: rstx_nrf52_phy_end_status, which the host
	 * suite executes. */
	status = rstx_nrf52_phy_end_status(&j);

	/*
	 * What the trigger chain still owes. A chain the bit counter
	 * outran reported nothing, and this is the last instant the spec
	 * allows those events: deferral is permitted, emission after the
	 * end event is not. The length swept is the decoded one already
	 * clamped to rx_maxlen above, so the sweep reports no position
	 * past what the reception stores - and on a PHY whose length field
	 * counts its FCS, the sweep stops short of the FCS the radio does
	 * not store, whether the frame arrived whole or was truncated
	 * (rstx_nrf52_phy_rx_sweep_bound). The positions the chain
	 * deferred to here are reported now that they hold the frame's
	 * octets; the RAL emits an event only for those in the received
	 * RSDU, which is none of the MIC positions.
	 *
	 * The sweep does not ask how the reception ended. Those octets
	 * were delivered whatever the checksum then said about them, and
	 * the simulator emits them for a corrupted frame too - a status
	 * the port decided its trigger set by would be a divergence
	 * between the two platforms, and a MUST with an escape clause the
	 * spec does not offer. An unusable length octet needs no special
	 * case: it decodes to 0, and no index is below 0. What withholds
	 * positions is the stored header and not the status: the drain
	 * reports none of a frame its header refuses, a corrupted one
	 * included.
	 */
	sweep = rstx_nrf52_phy_rx_sweep_bound(d->phy, len, whole);
	{
		unsigned int key = irq_lock();

		if (sweep > d->trig_certified) {
			d->trig_certified = sweep;
		}
		irq_unlock(key);
	}
	if (!nrf52_trigger_drain(d, seq)) {
		/* Cancelled from a trigger callback: that lifecycle is
		 * already closed and this conclusion has no owner. */
		return true;
	}

	if (rstx_nrf52_phy_end_waits_for_the_deadline(status,
						      deadline_reached_at_end)) {
		/* The frame outlasts a deadline that has not come yet. The
		 * radio has stopped (END disables it), the positions it
		 * delivered are reported above, and the timer armed at the
		 * lock concludes the reception after the deadline. */
		return false;
	}

	heard = 0U;
	if (status == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
		status = nrf52_rx_timeout_report(d, &heard);
	}
	nrf52_op_finish(d);

	/* A frame that ended reports the length its header stated, which
	 * the RAL measures against the declaration ahead of the checksum's
	 * verdict; a deadline reports that length where the header was on
	 * air by it (nrf52_rx_timeout_report), and a frame its header refuses
	 * reports no frame. */
	if (status == RSTX_RAL_SUCCESS) {
		rstx_ral_port_on_rx_done(ral, status,
					 rstx_nrf52_radio_serve(t_rx), air_len);
	} else if (status == RSTX_RAL_ERROR_FRAME_CORRUPTED) {
		rstx_ral_port_on_rx_done(ral, status, 0, air_len);
	} else if (status == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
		rstx_ral_port_on_rx_done(ral, status, 0, heard);
	} else {
		rstx_ral_port_on_rx_done(ral, status, 0, 0);
	}
	return true;
}

/**
 * @brief Replay the ISR outcome record to the RAL.
 *
 * @param d The port's data block.
 */
static void nrf52_work_replay(struct nrf52_port_data *d)
{
	struct rstx_ral *ral = d->ral;
	unsigned int key;
	uint32_t flags;
	uint32_t seq;
	uint8_t op;
	bool crc_ok;
	bool addr_seen;

	key = irq_lock();
	flags = d->evt_flags;
	d->evt_flags = 0;
	op = d->op;
	seq = d->arm_seq;
	crc_ok = d->crc_ok;
	addr_seen = d->addr_seen;
	irq_unlock(key);

	if (op == NRF52_OP_NONE || flags == 0U) {
		return; /* stale record of an aborted operation */
	}

	if ((flags & NRF52_EVT_STARTED) != 0U) {
		/* The operation's start, recorded where the radio began its
		 * ramp-up (nrf52_timer_isr). */
		rstx_ral_port_on_op_started(ral);
		if (d->op == NRF52_OP_NONE || d->arm_seq != seq) {
			/* The operation was aborted while the record waited
			 * - a cancel from another context - and the upper
			 * layer may already have armed a new op. The rest of
			 * this record is dead. */
			return;
		}
	}

	if (op == NRF52_OP_TX && (flags & NRF52_EVT_TX_LATE) != 0U) {
		/* An octet met its deadline uncommitted, or, on a protected
		 * transmission, before the cipher had made it final, and the
		 * radio was stopped there (nrf52_tx_watch, nrf52_timer_isr).
		 * What the stopping ISR latched is read before the teardown
		 * clears it. */
		uint16_t at;
		uint16_t end;
		uint16_t committed;

		key = irq_lock();
		at = d->tx_late_at;
		end = d->tx_late_end;
		committed = d->tx_late_committed;
		irq_unlock(key);
		nrf52_radio_wait_disabled();
		nrf52_op_finish(d);
		/* Every octet whose deadline the radio was stopped at was
		 * due: the octet it stopped at alone past the first few,
		 * and every one of those from it on where it stopped at the
		 * radio's start (rstx_nrf52_phy_tx_due_end). */
		rstx_ral_port_on_tx_late(ral, at, end, committed);
		return;
	}

	if (op == NRF52_OP_RX && !nrf52_trigger_drain(d, seq)) {
		/* Trigger events come before the end event of the same
		 * reception, and a client that cancelled from one of
		 * them left nothing to conclude. */
		return;
	}

	if (op == NRF52_OP_RX && d->rx_cutoff_status != RSTX_RAL_SUCCESS) {
		enum rstx_ral_status status = d->rx_cutoff_status;
		uint16_t heard;

		/* The ISR established the outcome: what the ADDRESS capture
		 * found - a PTA past the window or a deadline already passed
		 * at the lock.
		 * Workqueue delay does not change it, and it outranks an END
		 * or a detection deadline this record also carries. Read the
		 * sticky result, since the ISR can establish it after this
		 * work pass took its flag snapshot. The cut reported no
		 * position: each of these is due at the frame's detection,
		 * before the RSDU's first octet (nrf52_rx_cutoff). */
		nrf52_radio_wait_disabled();
		/* The cutoff can have arrived after the first drain returned.
		 * RADIO is now quiescent, so this second drain closes what the
		 * trigger chain certified before teardown clears the record. */
		if (!nrf52_trigger_drain(d, seq)) {
			return;
		}
		/* A deadline already spent at the lock came before the
		 * header, which nrf52_rx_timeout_report finds and reports as
		 * the port contract asks (rstx_ral_port_on_rx_done). */
		heard = 0U;
		if (status == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
			status = nrf52_rx_timeout_report(d, &heard);
		}
		nrf52_op_finish(d);
		rstx_ral_port_on_rx_done(ral, status, 0, heard);
		return;
	}

	if ((flags & NRF52_EVT_END) != 0U) {
		if (op == NRF52_OP_TX) {
			nrf52_op_finish(d);
			rstx_ral_port_on_tx_done(ral, RSTX_RAL_SUCCESS);
			return;
		}
		if (nrf52_rx_conclude(d, crc_ok, seq) ||
		    (flags & NRF52_EVT_FRAME) == 0U) {
			return;
		}
		/* Left to the frame deadline, whose report this same pass
		 * already carries: it is consumed below rather than lost
		 * with the snapshot this pass took. */
	}

	if (op == NRF52_OP_RX && (flags & NRF52_EVT_DETECT) != 0U &&
	    !addr_seen) {
		/* Deadline passed without a frame lock. */
		nrf52_radio_disable();
		nrf52_radio_wait_disabled();
		if (!nrf52_trigger_drain(d, seq)) {
			return;
		}
		nrf52_op_finish(d);
		rstx_ral_port_on_rx_done(ral,
					 RSTX_RAL_ERROR_DETECTION_TIMEOUT,
					 0, 0);
		return;
	}

	if (op == NRF52_OP_RX && (flags & NRF52_EVT_FRAME) != 0U) {
		enum rstx_ral_status status;
		uint16_t heard;

		/*
		 * The frame did not end within its deadline, the anchor
		 * increased by frame_timeout: stop the radio and close the
		 * lifecycle here rather than waiting for an end that is
		 * already late. Where an END record reached this pass or an
		 * earlier one, nrf52_rx_conclude judged it and left the
		 * reception here because its frame was announced past the
		 * deadline, and the positions it delivered were swept there.
		 * Otherwise there is no END record and no settled CRC
		 * status, but the octets the radio wrote before the cut are
		 * known from the ADDRESS capture and the airtime, and every
		 * listed position among them is owed before the end event,
		 * as on the oracle. A reception that reached its own end is
		 * the other half (the conclude path's sweep). Of either, the
		 * drain replays only what was on air by the deadline
		 * (trig_cap): the cut is sampled when this work item runs,
		 * which can follow the deadline by more octets, and the chain
		 * and an END in between certify those too.
		 */
		{
			uint64_t t_cut = rstx_nrf52_timer_now();

			nrf52_radio_disable();
			nrf52_rx_certify_cut(d, t_cut);
		}
		nrf52_radio_wait_disabled();
		/* The cut certified a prefix after the first drain ran, and
		 * it is owed before the terminal event. */
		if (!nrf52_trigger_drain(d, seq)) {
			return;
		}
		/* The ADDRESS capture can establish its own outcome after
		 * the check above read none; it outranks the deadline, as
		 * rstx_nrf52_phy_end_status orders the two. */
		status = d->rx_cutoff_status != RSTX_RAL_SUCCESS ?
			d->rx_cutoff_status : RSTX_RAL_ERROR_FRAME_TIMEOUT;
		/* The deadline's own conclusion reports what the header met
		 * where it was on air by the deadline, read from RAM now that
		 * the radio has stopped (nrf52_rx_timeout_report). */
		heard = 0U;
		if (status == RSTX_RAL_ERROR_FRAME_TIMEOUT) {
			status = nrf52_rx_timeout_report(d, &heard);
		}
		nrf52_op_finish(d);
		rstx_ral_port_on_rx_done(ral, status, 0, heard);
	}
}

/**
 * @brief Work item that replays the ISR outcome record to the RAL.
 *
 * @param work The work item embedded in the port's data block.
 */
static void nrf52_work_handler(struct k_work *work)
{
	struct nrf52_port_data *d =
		CONTAINER_OF(work, struct nrf52_port_data, work);

	nrf52_work_replay(d);
}

/* ------------------------------------------------------------------ */
/* Port ops                                                            */
/* ------------------------------------------------------------------ */

/** One PPI route the port takes at init. */
struct nrf52_route {
	uint32_t eep; /**< Address of the event endpoint. */
	uint32_t tep; /**< Address of the task endpoint. */
	uint8_t *ch; /**< Where the channel taken is stored. */
};

/**
 * @brief One-time hardware bring-up of the port.
 *
 * @param d The port's data block.
 * @return 0 on success, -1 where a channel could not be taken.
 */
static int nrf52_hw_init(struct nrf52_port_data *d)
{
	int32_t alarm_chan;
	size_t taken;

	k_work_init(&d->work, nrf52_work_handler);
	d->dl_role = NRF52_DL_NONE;

	d->hfxo_mgr = z_nrf_clock_control_get_onoff(
		CLOCK_CONTROL_NRF_SUBSYS_HF);
	if (d->hfxo_mgr == NULL) {
		return -1;
	}

	/*
	 * A compare channel on the kernel's own always-on counter, which
	 * is what the radio clock is pinned against whenever the HF
	 * crystal is given up. The driver hands these out rather than
	 * having its instance seized, but only as many as the image
	 * asked for, and another consumer of the driver may have taken
	 * them; this port cannot correct a clock it cannot measure, so
	 * the init fails here rather than the grid failing later.
	 */
	d->rtc_chan = z_nrf_rtc_timer_chan_alloc();
	if (d->rtc_chan < 0) {
		return -1;
	}
	/* And one for Core's wake alarm, which leaves the kernel's timeout
	 * list for it (nrf52_alarm.h): an image that gives the driver too
	 * few user channels fails here rather than leaving Core an alarm
	 * that cannot arm. */
	alarm_chan = z_nrf_rtc_timer_chan_alloc();
	if (alarm_chan < 0) {
		z_nrf_rtc_timer_chan_free(d->rtc_chan);
		d->rtc_chan = -1;
		return -1;
	}

	/*
	 * Eight PPI channels: COMPARE[SCHEDULE] -> TASKS_TXEN and
	 * COMPARE[SCHEDULE] -> TASKS_RXEN (exactly one enabled per
	 * armed op), EVENTS_ADDRESS -> CAPTURE[2] and EVENTS_END ->
	 * CAPTURE[3], and the always-on counter's COMPARE ->
	 * CAPTURE[BRIDGE] (those three always enabled), and
	 * EVENTS_BCMATCH -> TASKS_DISABLE, its fork capturing the TIMER into
	 * CAPTURE[3], enabled from a transmission's first watched octet until
	 * it ends (nrf52_tx_watch, nrf52_tx_stopped_mark); COMPARE[DEADLINE]
	 * -> TASKS_DISABLE, enabled while the compare holds a detection
	 * deadline, in a PPI group of its own, and EVENTS_ADDRESS -> that
	 * group's disable task, always enabled (nrf52_deadline_arm).
	 *
	 * Every channel this init can fail to take, and the debug pins'
	 * allocations after them, are taken before anything is started or
	 * bound: an init that fails gives back both counter channels and
	 * every PPI channel it took, cleared, and has started neither the
	 * radio clock nor the wake alarm, so a client may initialise again
	 * once what made it fail is gone.
	 */
	if (nrfx_gppi_group_alloc(nrf52_gppi_domain(),
				  &d->grp_detect_stop) != 0) {
		z_nrf_rtc_timer_chan_free(alarm_chan);
		z_nrf_rtc_timer_chan_free(d->rtc_chan);
		d->rtc_chan = -1;
		return -1;
	}
	{
		const uint32_t compare_eep =
			rstx_nrf52_timer_schedule_event_addr();
		const struct nrf52_route routes[] = {
			{ compare_eep,
			  nrf_radio_task_address_get(NRF_RADIO,
						     NRF_RADIO_TASK_TXEN),
			  &d->ch_txen },
			{ compare_eep,
			  nrf_radio_task_address_get(NRF_RADIO,
						     NRF_RADIO_TASK_RXEN),
			  &d->ch_rxen },
			{ nrf_radio_event_address_get(NRF_RADIO,
						      NRF_RADIO_EVENT_ADDRESS),
			  rstx_nrf52_timer_capture_task_addr(
				  RSTX_NRF52_CC_ADDRESS),
			  &d->ch_addr_capture },
			{ nrf_radio_event_address_get(NRF_RADIO,
						      NRF_RADIO_EVENT_END),
			  rstx_nrf52_timer_capture_task_addr(
				  RSTX_NRF52_CC_END),
			  &d->ch_end_capture },
			{ z_nrf_rtc_timer_compare_evt_address_get(d->rtc_chan),
			  rstx_nrf52_timer_capture_task_addr(
				  RSTX_NRF52_CC_BRIDGE),
			  &d->ch_bridge },
			{ nrf_radio_event_address_get(NRF_RADIO,
						      NRF_RADIO_EVENT_BCMATCH),
			  nrf_radio_task_address_get(NRF_RADIO,
						     NRF_RADIO_TASK_DISABLE),
			  &d->ch_tx_late },
			{ rstx_nrf52_timer_deadline_event_addr(),
			  nrf_radio_task_address_get(NRF_RADIO,
						     NRF_RADIO_TASK_DISABLE),
			  &d->ch_detect_stop },
			{ nrf_radio_event_address_get(NRF_RADIO,
						      NRF_RADIO_EVENT_ADDRESS),
			  nrfx_gppi_group_task_dis_addr(d->grp_detect_stop),
			  &d->ch_detect_disarm },
		};

		for (taken = 0U; taken < ARRAY_SIZE(routes); taken++) {
			if (nrf52_gppi_route_alloc(routes[taken].eep,
						   routes[taken].tep,
						   routes[taken].ch) != 0) {
				break;
			}
		}
		/* Debug pins (CONFIG_READYSTX_DEBUG_GPIO): attach GPIOTE pin
		 * tasks to the free FORK slots of the first four channels
		 * above and dedicated event channels (map in
		 * nrf52_debug_pins.c). Pure init-time hardware routing - the
		 * arm paths stay untouched and the build is on-air identical.
		 * Stub returns 0 when the option is off; a real allocation
		 * failure fails the init, having given back what it took
		 * itself, and the forks it attached go with the channels
		 * below. The commit-stop route's fork captures the TIMER into
		 * the END capture at the stop, the bit count a stopped
		 * transmission is reported from (nrf52_tx_stopped_mark); it
		 * is the port's, taken before the pins', and goes with its
		 * channel too. */
		if (taken < ARRAY_SIZE(routes) ||
		    nrfx_gppi_ep_to_ch_attach(
			    rstx_nrf52_timer_capture_task_addr(
				    RSTX_NRF52_CC_END),
			    d->ch_tx_late) != 0 ||
		    rstx_nrf52_debug_pins_init(d->ch_txen, d->ch_rxen,
					       d->ch_addr_capture,
					       d->ch_end_capture) != 0) {
			while (taken > 0U) {
				taken--;
				nrfx_gppi_conn_free(
					routes[taken].eep, routes[taken].tep,
					(nrfx_gppi_handle_t)*routes[taken].ch);
			}
			nrfx_gppi_group_free(d->grp_detect_stop);
			z_nrf_rtc_timer_chan_free(alarm_chan);
			z_nrf_rtc_timer_chan_free(d->rtc_chan);
			d->rtc_chan = -1;
			return -1;
		}
	}

	rstx_nrf52_alarm_init(&nrf52_alarm, alarm_chan);
	rstx_nrf52_timer_start();
	rstx_nrf52_timer_park_schedule();
	rstx_nrf52_timer_park_deadline();
	nrfx_gppi_group_ch_add(d->grp_detect_stop, d->ch_detect_stop);
	nrfx_gppi_channels_enable(nrf52_gppi_domain(),
				  BIT(d->ch_addr_capture) |
				  BIT(d->ch_end_capture) |
				  BIT(d->ch_bridge) |
				  BIT(d->ch_detect_disarm));

	/* Nothing in the build claims the RADIO vector (no
	 * BT / 802.15.4 driver); connect it directly at NVIC priority
	 * 1 so Zephyr APIs are legal in the ISR. */
	IRQ_CONNECT(RADIO_IRQn, 1, nrf52_radio_isr, NULL, 0);
	irq_enable(RADIO_IRQn);
	/* The radio clock's TIMER is this port's alone (its devicetree
	 * node stays disabled), and its interrupt serves the schedule
	 * compare and the receive deadline compare, each only while it
	 * is wanted, at the RADIO's priority (nrf52_timer_isr). */
	rstx_nrf52_timer_schedule_irq(false);
	IRQ_CONNECT(RSTX_NRF52_TIMER_IRQN, 1, nrf52_timer_isr, NULL, 0);
	irq_enable(RSTX_NRF52_TIMER_IRQN);

	return 0;
}

/**
 * @brief The port's sleep op: power the RADIO down and release the crystal.
 *
 * `SLEEP` is the one interval this port powers the radio down, releases
 * the crystal and stops the radio clock for, and it is bridged, which is
 * what carries this port's counter across `SLEEP` to within the two
 * crystals' frequency mismatch over the interval and one low-frequency
 * tick. Nothing about the RAL state makes an unbridged interval safe: a
 * caller that re-establishes its time reference afterwards would not
 * notice, which is a property of the caller and not of the port. The RAL
 * enters `SLEEP` whatever this returns, and a release whose pin could
 * not be taken keeps the crystal, which costs power and not the grid.
 *
 * @param port The port descriptor the RAL calls through.
 * @return 0.
 */
static int nrf52_port_sleep(const struct rstx_ral_port *port)
{
	struct nrf52_port_data *d = nrf52_data(port);

	if (!d->awake) {
		return 0;
	}
	/* POWER off resets the peripheral; wakeup reconfigures from
	 * scratch (notes "Minimal shape"). */
	nrf_radio_power_set(NRF_RADIO, false);
	rstx_nrf52_debug_power_mark(false);
	nrf52_crystal_release(d);
	d->awake = false;
	return 0;
}

/**
 * @brief The port's wakeup op: hold the crystal and power and configure the
 *        RADIO.
 *
 * @param port The port descriptor the RAL calls through.
 * @return 0 on success, or the negative error of the crystal request.
 */
static int nrf52_port_wakeup(const struct rstx_ral_port *port)
{
	struct nrf52_port_data *d = nrf52_data(port);
	int err;

	if (d->awake) {
		return 0;
	}

	/* The crystal has to be running before the radio is
	 * configured, and the interval it was gone for has to be
	 * closed before anything is scheduled against the clock. From
	 * here until the next sleep the crystal stays held and the radio
	 * powered, whatever the RAL arms. */
	err = nrf52_crystal_hold(d);
	if (err < 0) {
		return err;
	}

	nrf_radio_power_set(NRF_RADIO, false);
	nrf_radio_power_set(NRF_RADIO, true);
	rstx_nrf52_debug_power_mark(true);
	nrf52_radio_configure(d);
	d->awake = true;
	return 0;
}

/**
 * @brief The port's init op: bind the PHY and leave the radio in SLEEP.
 *
 * @param port The port descriptor the RAL calls through.
 * @param ral The RAL instance the port serves.
 * @return 0 on success, or the error of the hardware bring-up.
 */
static int nrf52_port_init(const struct rstx_ral_port *port,
			   struct rstx_ral *ral)
{
	const struct nrf52_port_ctx *ctx = port->ctx;
	struct nrf52_port_data *d = ctx->data;
	const struct rstx_nrf52_phy *phy = ctx->phy_get();

	/* The binding's pair, or the one measured for this part and PHY. */
	nrf52_cal_resolve(port);

	/* Bind the PHY of THIS port. Every port descriptor names one,
	 * so a re-init with the other getter re-programs the radio for
	 * it rather than leaving the previous PHY's registers. */
	d->phy = phy;
	__ASSERT_NO_MSG(d->phy != NULL);

	if (d->hw_ready) {
		/* Re-init: the instance initialized earlier over either port
		 * ends here. Its operation is finished with no end event and
		 * the radio quiesced, and every outcome from here on is the
		 * new instance's. */
		nrf52_op_finish(d);
		nrf52_radio_disable();
		(void)nrf52_port_sleep(port);
	} else {
		int err = nrf52_hw_init(d);

		if (err != 0) {
			return err;
		}
		d->hw_ready = true;
	}

	d->ral = ral;
	/* 0 dBm, a level every part in this family has, taken through
	 * the same parse a write takes so the pair it sets cannot
	 * disagree. */
	d->tx_level = rstx_nrf52_phy_tx_power_parse(
		nrf52_tx_power_table, ARRAY_SIZE(nrf52_tx_power_table), 0U,
		&d->tx_power_dbm);
	__ASSERT_NO_MSG(d->tx_level != NULL);
	/* phyBroadcastTxPower until written: phyMaxTxPower, so a client
	 * writing phyTxPower alone transmits at the level it bounds. */
	d->broadcast_power_dbm = nrf52_tx_power_table[0].dbm;
	d->rx_rmarker_offset = nrf52_init_rx_rmarker;
	d->tx_rmarker_offset = nrf52_init_tx_rmarker;
	d->channel = d->phy->default_channel;
	d->op_channel = d->channel;

	/*
	 * Hardware starts (and stays) in SLEEP: radio unpowered, crystal
	 * not held. The application wakes the RAL before scheduling.
	 *
	 * The crystal being off is what opens a bridged interval, and
	 * the two are one state: an interval is closed by the wake, so
	 * one has to be open for it to close. Opening it here also means
	 * the radio clock stops with the crystal from port init on, and
	 * counts only once something wakes the RAL.
	 */
	nrf_radio_power_set(NRF_RADIO, false);
	rstx_nrf52_debug_power_mark(false);
	d->awake = false;
	nrf52_crystal_release(d);
	return 0;
}

/**
 * @brief The port's time_now op: the current radio time.
 *
 * @param port The port descriptor the RAL calls through.
 * @return Radio time in ticks.
 */
static rstx_ral_instant_t nrf52_port_time_now(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	/* The TIMER's 32 bits plus the bridge's offset, modulo 2^32: the
	 * width tick_counter_width declares, read off the TIMER raw. */
	return rstx_nrf52_radio_serve(rstx_nrf52_timer_now());
}

/**
 * @brief The port's tx_arm op: arm a transmission at a PTA.
 *
 * @param port The port descriptor the RAL calls through.
 * @param packet The PacketBuffer to transmit.
 * @param tx_at The PTA the RSDU begins on air at, in radio ticks.
 * @return 0 when armed, -1 where the target is late.
 */
static int nrf52_port_tx_arm(const struct rstx_ral_port *port,
			     const struct rstx_ral_packet_buffer *packet,
			     rstx_ral_instant_t tx_at)
{
	struct nrf52_port_data *d = nrf52_data(port);
	uint64_t now;
	/* The RSDU must BEGIN on air at tx_at (spec PTA), so the CC
	 * fires the active PHY's transmit lead early - a lower bound of
	 * the span from the compare to the PTA at the antenna (PTA
	 * anchor conversion, see the PHY constants) - and
	 * phyTxRmarkerOffset earlier still, by the remainder a bench
	 * measured. The intake bound carries the same offset and a
	 * schedule lead that leaves this PHY's transmit path its whole
	 * room between the intake and the compare
	 * (RSTX_NRF52_BLE_TX_PATH_TICKS / _IEEE_), so a stored value
	 * spends none of it; the late check below answers only the
	 * latency between intake and arm, and a failed arm rejects the
	 * command at intake - never a shifted on-air PTA. */
	uint64_t cc_target;
	unsigned int key;
	int armed;

	__ASSERT_NO_MSG(d->awake && d->op == NRF52_OP_NONE);

	/* Entry-time sample: the late check must use a now from before
	 * the prepare work below eats the margin. */
	now = rstx_nrf52_timer_now();
	/* tx_at is an instant of the 32-bit counter the port serves,
	 * placed on the port's count by its signed difference from the
	 * sample; the compare target is then a difference of 64-bit
	 * placements, as every arm comparison below. */
	cc_target = rstx_nrf52_radio_place(now, tx_at) -
		    rstx_nrf52_phy_tx_lead(d->phy) - d->tx_rmarker_offset;

	/*
	 * A late TX is always dropped, never clamped: an out-of-phase
	 * transmission corrupts concurrent floods. ral_exec validated
	 * tx_at - offset >= now + min_schedule_lead at intake, but the
	 * synchronously emitted intake events and any interrupt burst
	 * may consume the margin before the arm; a failed arm makes the
	 * RAL reject the command at intake, keeping TxEnd within its
	 * specified status range.
	 */
	if ((int64_t)(cc_target - now) <= 0) {
		return -1;
	}

	nrf52_radio_wait_disabled();

	key = irq_lock();
	d->op = NRF52_OP_TX;
	d->arm_seq++;
	d->addr_seen = false;
	d->evt_flags = 0;
	d->crc_ok = false;

	/* Arm the schedule CC before any other register write so the
	 * margin in cc_target is not eaten by configuration (notes
	 * detail 2). Bailing out here is safe - the radio is off; the
	 * RAL rejects the command at intake. */
	armed = rstx_nrf52_timer_arm_schedule(cc_target);
	if (armed < 0) {
		d->op = NRF52_OP_NONE;
		irq_unlock(key);
		return -1;
	}

	/* PHY header, written into the head reservation ahead of the PSDU
	 * (see layout at the top of this file): the LENGTH octet always,
	 * preceded by the S0 octet where the PHY has one (BLE: the LLID,
	 * which the Length decides) and followed by the S1 octet where it
	 * has one (802.15.4: the Reserved bit, aired as zero). The length
	 * describes the octets aired, which is the PSDU - on 802.15.4 its
	 * FCS included, which the radio computes into its last two
	 * octets - and, for a protected transmission, the MIC the seal
	 * placed after the third region: `rsdu_length` does not count the
	 * MIC. */
	rstx_nrf52_phy_hdr_encode(d->phy,
				  rstx_ral_port_tx_air_len(d->ral, packet),
				  nrf52_tx_air_base(d, packet));
#ifdef CONFIG_READYSTX_SECURITY
	if (rstx_ral_port_secured(packet)) {
		/* Nothing of the frame after the header is final until the
		 * cipher's commits make it so, which may be after this
		 * returns: the RAL arms before its intake runs the cipher,
		 * and a commit may run it while the frame is on air. What
		 * the end zeroes is the whole frame's place, since a
		 * commit may write any of it. */
		d->tx_staged = 0U;
		d->tx_stage_used = (uint16_t)MIN(
			(uint32_t)RSTX_NRF52_TX_HDR_MAX +
				rstx_ral_port_tx_air_len(d->ral, packet) -
				d->phy->psdu_fcs_octets,
			sizeof(d->tx_frame));
	}
#endif
	d->tx_packet = packet;
	d->op_channel = d->channel;
	/* The radio half of the arm, on a radio that stays powered until
	 * the transmission concludes. */
	nrf52_radio_program(d);
	/* The first uncommitted octet's deadline, which every commit moves
	 * (nrf52_port_tx_commit). */
	d->tx_late_seen = false;
	d->tx_committed = rstx_ral_port_tx_commit_position(d->ral);
	/* A schedule compare that has fired by this stamp started no
	 * radio, ch_txen not yet enabled, and the arm refuses below. */
	d->tx_raw_origin = rstx_nrf52_timer_raw();
	d->tx_watch = (struct nrf52_tx_mark){ .t = d->tx_raw_origin,
					      .bcc = UINT32_MAX,
					      .committed = d->tx_committed };
	d->tx_watch_prev = d->tx_watch;
	nrf52_tx_watch(d);
	rstx_nrf52_timer_schedule_irq(true);

	nrfx_gppi_channels_enable(nrf52_gppi_domain(), BIT(d->ch_txen));

	/*
	 * PPI forwards event edges only while the channel is enabled: a
	 * COMPARE that pulsed between the CC arm above and the enable
	 * was dropped, TASKS_TXEN will never trigger and the operation
	 * would stay ACTIVE forever (no READY/ADDRESS/END, no
	 * detect timer for TX). The event register stays latched, so
	 * the miss is observable: event fired, radio never left
	 * DISABLED. The short settle covers the propagation of an edge
	 * that pulsed just after the enable.
	 */
	if (rstx_nrf52_timer_schedule_fired()) {
		k_busy_wait(1);
		if (nrf_radio_state_get(NRF_RADIO) ==
		    NRF_RADIO_STATE_DISABLED) {
			nrfx_gppi_channels_disable(nrf52_gppi_domain(),
						   BIT(d->ch_txen) |
						   BIT(d->ch_tx_late));
			rstx_nrf52_timer_schedule_irq(false);
			rstx_nrf52_timer_park_schedule();
			d->op = NRF52_OP_NONE;
			irq_unlock(key);
			/* Dropped like any late TX; the RAL rejects
			 * the command at intake. */
			return -1;
		}
	}
	irq_unlock(key);

	return 0;
}

/**
 * @brief The port's tx_commit op: move the armed transmission's commit
 *        position.
 *
 * The RAL moved the armed transmission's commit position: the
 * deadline the bit counter watches moves with it (nrf52_tx_watch).
 *
 * @param port The port descriptor the RAL calls through.
 * @param commit_pos The new commit position.
 */
static void nrf52_port_tx_commit(const struct rstx_ral_port *port,
				 uint16_t commit_pos)
{
	struct nrf52_port_data *d = nrf52_data(port);
	unsigned int key = irq_lock();

	d->tx_committed = commit_pos;
	if (d->op == NRF52_OP_TX) {
		nrf52_tx_watch(d);
	}
	irq_unlock(key);
}

/**
 * @brief The port's rx_arm op: arm a reception.
 *
 * @param port The port descriptor the RAL calls through.
 * @param packet The PacketBuffer to receive into.
 * @param params The reception's window, frame timeout and scan flag.
 * @return 0 when armed, -1 where the target is late.
 */
static int nrf52_port_rx_arm(const struct rstx_ral_port *port,
			     struct rstx_ral_packet_buffer *packet,
			     const struct rstx_ral_rx_params *params)
{
	struct nrf52_port_data *d = nrf52_data(port);
	uint64_t rx_min;
	uint64_t rx_max;
	uint64_t cc_target;
	uint64_t now;
	/* The longest length field the buffer affords: what follows the
	 * head reservation, every octet the field counts being one EasyDMA
	 * may write (rstx_nrf52_phy_rx_capacity). Taken once, here, from
	 * `buffer_size` as it stands at the arm. */
	uint16_t capacity = rstx_nrf52_phy_rx_capacity(d->phy,
						       packet->buffer_size,
						       (uint16_t)(packet->rsdu - packet->buffer_data));
	unsigned int key;
	int armed;

	now = rstx_nrf52_timer_now(); /* entry sample, detail 1 */
	/* The window's instants are the 32-bit counter's: rx_min_at placed
	 * on the port's count by its signed difference from the sample,
	 * and the window's end the first instant at or after it carrying
	 * rx_max_at's 32 bits. */
	rx_min = rstx_nrf52_radio_place(now, params->rx_min_at);
	rx_max = rx_min + (uint32_t)(params->rx_max_at - params->rx_min_at);
	cc_target = rx_min - rstx_nrf52_phy_lead(d->phy);

	__ASSERT_NO_MSG(d->awake && d->op == NRF52_OP_NONE);

	nrf52_radio_wait_disabled();

	key = irq_lock();
	d->op = NRF52_OP_RX;
	d->arm_seq++;
	d->op_channel = d->channel;
	d->rx_packet = packet;
	/* No more than the room behind the head reservation, which ends
	 * every write with the buffer. A longer frame is truncated there,
	 * its checksum fails over what arrived, and the RAL refuses it for
	 * the length its header states; the capacity holds the octets the
	 * FCS occupies, which the radio writes the link-quality octet or
	 * the check field into. */
	d->rx_maxlen = MIN(nrf52_air_max(d), capacity);
	d->rx_window = rstx_nrf52_phy_window(now, rx_min, rx_max);
	d->rx_frame_timeout = params->frame_timeout;
	d->rx_scan = params->scan;
	d->addr_seen = false;
	d->evt_flags = 0;
	d->crc_ok = false;
	d->rx_cutoff_status = RSTX_RAL_SUCCESS;
	d->frame_ended = false;

	/* Listen from rx_min_at - PHY lead so a frame whose PTA is exactly
	 * rx_min_at is fully receivable: its preamble starts
	 * preamble/address + PHY-header air before rx_min_at, exactly when
	 * the ramp-up completes. A scan listens from the same instant,
	 * since what scan removes is the detection deadline below. A
	 * compare the timer cannot arm ahead of the counter is a missed
	 * target: the radio cannot start listening at the requested time,
	 * so the reception is rejected at intake, as a late transmission
	 * is, and never started late. Nothing is armed yet. */
	armed = rstx_nrf52_timer_arm_schedule(cc_target);
	if (armed < 0) {
		d->op = NRF52_OP_NONE;
		d->rx_packet = NULL;
		irq_unlock(key);
		return -1;
	}
	rstx_nrf52_timer_schedule_irq(true);

	/* The RAM MAXLEN is clamped to, which nrf52_radio_program
	 * programs beside the length bound (rstx_nrf52_phy_maxlen). */
	d->rx_capacity = capacity;

	/* RSDU trigger chain: the RAL holds the listed set, and one BCC
	 * register walks it as a sequence - the lowest position is armed
	 * here, the ISR chains the rest (one BCC per position), and
	 * anything the chain cannot deliver in time is emitted from the
	 * conclude path or, for a reception cut short at its frame
	 * deadline, from what the radio wrote by the cut and had on air by
	 * the deadline (trig_cap). */
	d->trig_armed = rstx_ral_port_rx_trigger_next(d->ral, 0U);
	d->trig_certified = 0U;
	d->trig_emitted = 0U;
	d->trig_cap = UINT16_MAX;
	/* The trigger chain is recorded above because the radio half
	 * below programs the BCC from it, on a radio that stays powered
	 * until the reception concludes. */
	nrf52_radio_program(d);

	/* A scan has no detection deadline: a frame whose PTA precedes
	 * rx_min_at is disregarded and one whose PTA follows rx_max_at ends
	 * the scan ERROR_PTA_TIMEOUT (nrf52_rx_lock), and a scan that hears
	 * neither ends on a reception or on a cancel. */
	if (!params->scan) {
		/* Detection deadline = the window's end, the first
		 * instant at or after rx_min_at carrying rx_max_at, + the
		 * bound PHY's detect_ticks (its sync header rounded up to
		 * a whole multiple of 100 us: 100 us on Bluetooth, 200 us
		 * on 802.15.4, nrf52_phy.h), which IS the spec's
		 * detection interval - that constant increased by the
		 * window span - measured from rx_min_at.
		 * rstx_nrf52_phy_detect_dt() carries the anchor argument
		 * and the window's extended time, so a host test can
		 * execute it.
		 *
		 * Armed on the deadline compare at that radio tick
		 * (rstx_nrf52_timer_arm_deadline), before the RXEN route
		 * while still locked: the compare must belong to this op
		 * before its first event can conclude it (a conclude parks
		 * it; one armed afterwards would haunt the next op).
		 */
		struct rstx_nrf52_ticks dt =
			rstx_nrf52_phy_detect_dt(d->phy, &d->rx_window, now,
						 d->rx_rmarker_offset);

		nrf52_deadline_arm(d, NRF52_DL_DETECT, now, dt);
	}
	nrfx_gppi_channels_enable(nrf52_gppi_domain(), BIT(d->ch_rxen));

	/*
	 * Same missed-edge hazard as in tx_arm: a COMPARE that pulsed
	 * while the RXEN route was still disabled never starts the listen,
	 * and a listen started late is a missed target, so the reception
	 * is rejected at intake as such a transmission is (notes detail
	 * 4): everything the arm set up, the detection deadline included,
	 * is undone.
	 */
	if (rstx_nrf52_timer_schedule_fired()) {
		k_busy_wait(1);
		if (nrf_radio_state_get(NRF_RADIO) ==
		    NRF_RADIO_STATE_DISABLED) {
			nrf52_op_finish(d);
			irq_unlock(key);
			return -1;
		}
	}
	irq_unlock(key);

	return 0;
}

/**
 * @brief The port's op_abort op: end the operation in flight.
 *
 * @param port The port descriptor the RAL calls through.
 */
static void nrf52_port_op_abort(const struct rstx_ral_port *port)
{
	struct nrf52_port_data *d = nrf52_data(port);

	nrf52_op_finish(d);
	nrf52_radio_disable();
	/* Cancel returns the packet to its client. An ISR may have just
	 * cut reception short, so its DISABLE task must finish before
	 * the client can reuse the same memory. */
	nrf52_radio_wait_disabled();
}

/**
 * @brief The port's conf_apply op: write an attribute.
 *
 * @param port The port descriptor the RAL calls through.
 * @param attribute The attribute written.
 * @param value The value written.
 * @return 0 on success, -1 for an attribute this port does not serve, -2 for a
 *         value it refuses.
 */
static int nrf52_port_conf_apply(const struct rstx_ral_port *port,
				 enum rstx_ral_conf_attr attribute,
				 rstx_ral_conf_value_t value)
{
	struct nrf52_port_data *d = nrf52_data(port);

	switch (attribute) {
	case RSTX_RAL_ATTR_PHY_TX_POWER: {
		/* An upper bound in dBm, two's complement: any value
		 * from the part's lowest level up to phyMaxTxPower is
		 * valid, the radio transmits at the highest level not
		 * above it, and a Get reads the value written. */
		const struct rstx_nrf52_tx_level *level =
			rstx_nrf52_phy_tx_power_parse(
				nrf52_tx_power_table,
				ARRAY_SIZE(nrf52_tx_power_table), value,
				&d->tx_power_dbm);

		if (level == NULL) {
			return RSTX_RAL_PORT_CONF_INVALID_VALUE;
		}
		d->tx_level = rstx_nrf52_phy_tx_level_under(
			nrf52_tx_power_table, ARRAY_SIZE(nrf52_tx_power_table),
			d->tx_power_dbm, d->broadcast_power_dbm);
		if (d->awake) {
			nrf52_apply_tx_power(d);
		}
		return 0;
	}
	case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER: {
		/* The same dBm value space as phyTxPower, the RAL having
		 * refused a value above it; a value below the part's lowest
		 * level is refused here. Every PPDU airs at the highest
		 * level above neither value. */
		if (rstx_nrf52_phy_tx_power_parse(
			    nrf52_tx_power_table,
			    ARRAY_SIZE(nrf52_tx_power_table), value,
			    &d->broadcast_power_dbm) == NULL) {
			return RSTX_RAL_PORT_CONF_INVALID_VALUE;
		}
		d->tx_level = rstx_nrf52_phy_tx_level_under(
			nrf52_tx_power_table, ARRAY_SIZE(nrf52_tx_power_table),
			d->tx_power_dbm, d->broadcast_power_dbm);
		if (d->awake) {
			nrf52_apply_tx_power(d);
		}
		return 0;
	}
	case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO: {
		/* The number of a channel within the bound PHY's own
		 * plan. Any other value is INVALID_VALUE and changes
		 * nothing. Applied at the next arm. */
		uint16_t channel;

		if (!rstx_nrf52_phy_channel_parse(d->phy, value, &channel)) {
			return RSTX_RAL_PORT_CONF_INVALID_VALUE;
		}
		d->channel = channel;
		return 0;
	}
	case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
		/* Unsigned tick count; every uint32 the RAL passes is
		 * a valid offset. The RAL only calls
		 * conf_apply while no
		 * operation is active, so the stored value takes
		 * effect at the next conclude/arm, never
		 * mid-operation. */
		d->rx_rmarker_offset = value;
		return 0;
	case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
		/* Same encoding; applied to the next TX arm. */
		d->tx_rmarker_offset = value;
		return 0;
	default:
		return -1;
	}
}

/**
 * @brief The port's conf_read op: read an attribute.
 *
 * @param port The port descriptor the RAL calls through.
 * @param attribute The attribute read.
 * @param value Set to the attribute's value.
 * @return 0 on success, -1 for an attribute this port does not serve.
 */
static int nrf52_port_conf_read(const struct rstx_ral_port *port,
				enum rstx_ral_conf_attr attribute,
				rstx_ral_conf_value_t *value)
{
	const struct nrf52_port_data *d = nrf52_data(port);

	switch (attribute) {
	case RSTX_RAL_ATTR_PHY_TX_POWER:
		*value = (rstx_ral_conf_value_t)(int32_t)d->tx_power_dbm;
		return 0;
	case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER:
		*value = (rstx_ral_conf_value_t)(int32_t)d->broadcast_power_dbm;
		return 0;
	case RSTX_RAL_ATTR_PHY_MAX_TX_POWER:
		/* Served so phyTxPower validation has a visible bound
		 * (table entry 0 is the SoC maximum). */
		*value = (rstx_ral_conf_value_t)
			(int32_t)nrf52_tx_power_table[0].dbm;
		return 0;
	case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		/* The channel number Conf_Set accepted. */
		*value = d->channel;
		return 0;
	case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
		*value = d->rx_rmarker_offset;
		return 0;
	case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
		*value = d->tx_rmarker_offset;
		return 0;
	default:
		return -1;
	}
}

#ifdef CONFIG_READYSTX_SECURITY
/* ------------------------------------------------------------------ */
/* Cipher backend                                                      */
/* ------------------------------------------------------------------ */

/*
 * The cipher, and the part's own entropy source.
 *
 * The cipher is the portable CCM construction in `lib/crypto/`, over
 * an AES-128 block this family supplies from its ECB engine when
 * `CONFIG_READYSTX_NRF52_AES_ECB` is set (`nrf52_ecb.c`). Only the
 * block is the part's; the construction above it is the same code
 * every port links, which is what makes a hardware image and a
 * software one put identical octets on air.
 *
 * This family's CCM peripheral is not bound. It is a Bluetooth Link
 * Layer engine, and it authenticates the first octet of its input
 * packet whether a partition declared additional data or not, so the
 * integrity code it computes covers an octet outside the two regions
 * the code is taken over.
 *
 * The entropy source is the part's, which is the half of the cipher
 * that cannot be portable and the reason `RAL_Crypto_Iv_Seed_Command`
 * lives in the RAL at all.
 */

/** @brief The cipher's key state. */
static struct rstx_sw_ccm nrf52_ccm;

/**
 * @brief The cipher backend's set_key op.
 *
 * @param port The port descriptor the RAL calls through.
 * @param key The key to install.
 * @return 0.
 */
static int nrf52_crypto_set_key(const struct rstx_ral_port *port,
				const uint8_t *key)
{
	ARG_UNUSED(port);
	rstx_sw_ccm_set_key(&nrf52_ccm, key);
	return 0;
}

/**
 * @brief The cipher backend's clear_key op.
 *
 * The key state, and the copy the ECB engine's data area holds where
 * the image links that block: the provider knows where its copies are
 * (`rstx_aes_clear_key`).
 *
 * @param port The port descriptor the RAL calls through.
 */
static void nrf52_crypto_clear_key(const struct rstx_ral_port *port)
{
	ARG_UNUSED(port);
	rstx_sw_ccm_clear_key(&nrf52_ccm);
}

#if defined(CONFIG_READYSTX_SECURITY) && \
	!defined(CONFIG_READYSTX_NRF52_IV_SEED_RNG) && \
	!defined(CONFIG_READYSTX_NRF52_IV_SEED_CC310)
#error "READYSTX_SECURITY on nRF52 needs an IV seed source: the RNG peripheral (a nordic,nrf-rng node) or READYSTX_NRF52_IV_SEED_CC310"
#endif

#if defined(CONFIG_READYSTX_NRF52_IV_SEED_RNG) || \
	defined(CONFIG_READYSTX_NRF52_IV_SEED_CC310)
/**
 * @brief The fewest ticks past a read at which a sleep the reading thread
 *        arms wakes at the tick it names.
 *
 * The system timer writes no compare closer than
 * RSTX_NRF52_ALARM_MIN_AHEAD_TICKS counts past the counter, one count a
 * tick at this port's tick rate, and one tick more covers the counter
 * advancing between the read and the compare write.
 */
#define NRF52_SEED_WAKE_LEAD_TICKS (RSTX_NRF52_ALARM_MIN_AHEAD_TICKS + 1u)

/**
 * @brief The system tick at which a seed draw begun inside @p start is
 *        decided: the first whose whole ticks since the draw began reach
 *        CONFIG_READYSTX_NRF52_CSPRNG_BOUND_US.
 *
 * The draw began somewhere inside @p start, so whole ticks are counted
 * from the next one, and the bound is rounded up to ticks: the deciding
 * tick comes no earlier than the bound and before two ticks past it, and
 * the check a sleep to it wakes for at the tick after it, a timed wake
 * reaching the sleeping thread a tick past the tick it was armed for,
 * before three ticks past the bound; a wake the kernel delivers two
 * ticks late puts the check a tick later, before four ticks past the
 * bound, which is the time the port states.
 *
 * @param start The uptime tick the draw began inside.
 * @return The deciding tick.
 */
static inline int64_t nrf52_seed_deciding_tick(int64_t start)
{
	return start + 1 +
	       (int64_t)k_us_to_ticks_ceil64(CONFIG_READYSTX_NRF52_CSPRNG_BOUND_US);
}
#endif

#ifdef CONFIG_READYSTX_NRF52_IV_SEED_RNG
/**
 * @brief Read the RNG peripheral without blocking, until the draw is in
 *        or the port's draw bound has elapsed.
 *
 * Each read takes what the driver's interrupt-side pool holds and
 * returns at once; between reads the calling thread sleeps, so the work
 * queue it runs on is held for the draw's length while every other
 * thread runs. The verdict after each read is
 * the port helper's (rstx_ral_port_draw_verdict), against
 * CONFIG_READYSTX_NRF52_CSPRNG_BOUND_US, given the time the kernel's
 * uptime proves had elapsed when the read began: the uptime counts whole
 * ticks and the draw began inside one, so that is one tick less than the
 * ticks counted before the read.
 * The first read whose proven time reaches the bound decides, octets in
 * at it a draw and octets missing a failure; it comes at the deciding
 * tick, the bound rounded up to ticks one tick past the tick the draw
 * began inside, which the draw computes once. The system timer wakes a
 * sleeping thread no closer than NRF52_SEED_WAKE_LEAD_TICKS past the
 * read that arms it, and a wake reaches this thread a tick past the
 * tick it was armed for, so the reads come at that cadence while one
 * there, a tick late, still leaves the lead to the deciding tick, and
 * the last sleep is to the deciding tick itself
 * (rstx_ral_port_draw_wake). So the draw ends
 * no earlier than the bound and before three ticks past it, or before
 * four where the kernel delivers the wake two ticks late, which is the
 * time the port states. Anything holding the CPU from the work queue's
 * thread beyond that ends it later by as long as it holds it; that is
 * the port's defect against the time it states, and the draw still
 * fails cleanly.
 *
 * @param dev The RNG peripheral's entropy device.
 * @param staged Destination, at least @p len octets.
 * @param len Octets asked for.
 * @return 0 when every octet is in at a read up to the deciding one, -1
 *         for a driver error or octets still missing at the deciding
 *         read.
 */
static int nrf52_crypto_random_bounded(const struct device *dev,
				       uint8_t *staged, uint8_t len)
{
	const int64_t start = k_uptime_ticks();
	const int64_t deciding = nrf52_seed_deciding_tick(start);
	uint8_t filled = 0;

	for (;;) {
		const int64_t now = k_uptime_ticks();
		int got = entropy_get_entropy_isr(dev, staged + filled,
						  (uint16_t)(len - filled), 0);
		const uint64_t proven = (now - start > 1) ?
			k_ticks_to_us_floor64((uint64_t)(now - start - 1)) : 0u;
		enum rstx_ral_port_draw verdict;

		if (got < 0 || got > len - filled) {
			return -1;
		}
		filled = (uint8_t)(filled + got);
		verdict = rstx_ral_port_draw_verdict(
			filled, len,
			(proven > UINT32_MAX) ? UINT32_MAX : (uint32_t)proven,
			CONFIG_READYSTX_NRF52_CSPRNG_BOUND_US);
		if (verdict == RSTX_RAL_PORT_DRAW_DONE) {
			return 0;
		}
		if (verdict == RSTX_RAL_PORT_DRAW_FAILED) {
			return -1;
		}
		k_sleep(K_TIMEOUT_ABS_TICKS(rstx_ral_port_draw_wake(
			now, deciding, NRF52_SEED_WAKE_LEAD_TICKS)));
	}
}
#endif /* CONFIG_READYSTX_NRF52_IV_SEED_RNG */

#ifdef CONFIG_READYSTX_NRF52_IV_SEED_CC310
/*
 * The CryptoCell draw, on a helper thread of its own. sys_csrand_get on
 * the CryptoCell entropy driver blocks without a timeout, so the caller
 * hands the draw to the helper and waits for it at most the port's draw
 * bound.
 *
 * One atomic word carries a draw: its state and the generation of the
 * draw it belongs to, every transition a compare and swap on both. The
 * caller moves IDLE to PENDING under a new generation to hand a draw
 * over; the helper moves PENDING to DONE once it has answered, and the
 * caller, on its timeout, moves PENDING to ABANDONED. Whichever loses
 * acts on what the other left: a helper that finds ABANDONED erases its
 * octets and moves the word back to IDLE, and a caller whose timeout
 * finds DONE takes the answer, which was in by the check that decides
 * the draw, as the command asks of a source that did not fail. A draw
 * that finds the word anything but IDLE - the helper still inside a
 * draw given up on - fails at once. The caller takes an answer only
 * through the DONE of its own generation, so a wake-up the helper gave
 * an earlier draw is never read as a later one's, and octets leave the
 * helper's buffer only from a draw answered by its deciding check.
 *
 * The caller's wait ends at the deciding tick
 * (nrf52_seed_deciding_tick), an absolute timeout armed far ahead of it,
 * so the deciding check comes no earlier than the bound and before
 * three ticks past it, or before four where the kernel delivers the
 * wake two ticks late, which is the time the port states; a wake-up an earlier
 * draw gave late waits on for the same tick, never
 * deciding before it.
 */
/** @brief No draw handed over. */
#define NRF52_SEED_IDLE 0u
/** @brief A draw handed over and not answered. */
#define NRF52_SEED_PENDING 1u
/** @brief A draw the helper answered. */
#define NRF52_SEED_DONE 2u
/** @brief A draw its caller gave up on. */
#define NRF52_SEED_ABANDONED 3u
/** @brief The state's two bits below the generation. */
#define NRF52_SEED_STATE_MASK 3u
/** @brief Where the generation starts, above the state's two bits. */
#define NRF52_SEED_GEN_SHIFT 2u
#define NRF52_SEED_WORD(gen, st) \
	((atomic_val_t)(((gen) << NRF52_SEED_GEN_SHIFT) | (st)))

static uint8_t nrf52_seed_buf[RSTX_RAL_CRYPTO_IV_LEN];
static uint8_t nrf52_seed_len;
static uint32_t nrf52_seed_gen;
static int nrf52_seed_rc;
static atomic_t nrf52_seed_word = ATOMIC_INIT(0);
static K_SEM_DEFINE(nrf52_seed_go, 0, 1);
static K_SEM_DEFINE(nrf52_seed_done, 0, 1);

/** @brief The helper's priority from the hand-over of a draw: two above
 *  the lowest application priority, so an application's threads at the
 *  lowest two, a deferred log thread and a work queue above it, wait
 *  for a draw rather than holding it past its bound. A caller of a draw
 *  runs above it, as the main thread and the system work queue do: one
 *  at the lowest two would be preempted by a helper that spins, and its
 *  timeout would not run. */
#define NRF52_SEED_PRIO (K_LOWEST_APPLICATION_THREAD_PRIO - 2)
/** @brief The helper's priority before the first draw and once its
 *  caller gave a draw up: the lowest application priority, so a
 *  CryptoCell still spinning holds no thread above it off past the
 *  draw's bound and shares the CPU with one at it, the deferred log
 *  thread's default, as the kernel's time slicing allows, for as long
 *  as it spins. An answered draw leaves the helper at NRF52_SEED_PRIO
 *  blocked on `nrf52_seed_go`, which holds no thread off, until the
 *  next draw raises it there again. */
#define NRF52_SEED_ABANDONED_PRIO K_LOWEST_APPLICATION_THREAD_PRIO

/**
 * @brief The CryptoCell seed helper thread: one blocking draw per
 *        request, answered through `nrf52_seed_done`.
 *
 * Preemptible, below the system work queue and the main thread, at
 * NRF52_SEED_PRIO from the hand-over of a draw and at
 * NRF52_SEED_ABANDONED_PRIO once its caller gave the draw up: a
 * CryptoCell that spins rather than blocks keeps this thread busy, the
 * work queue and the main thread - a draw's callers - preempt it, the
 * caller's timeout runs, the threads below it and above the lowest
 * application priority are held off at most the draw's bound per draw,
 * and one at the lowest shares the CPU with it while it spins.
 *
 * @param p1 Unused.
 * @param p2 Unused.
 * @param p3 Unused.
 */
static void nrf52_seed_helper(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		uint32_t gen;

		(void)k_sem_take(&nrf52_seed_go, K_FOREVER);
		gen = nrf52_seed_gen;
		nrf52_seed_rc = (sys_csrand_get(nrf52_seed_buf,
						nrf52_seed_len) == 0) ? 0 : -1;
		if (atomic_cas(&nrf52_seed_word,
			       NRF52_SEED_WORD(gen, NRF52_SEED_PENDING),
			       NRF52_SEED_WORD(gen, NRF52_SEED_DONE))) {
			k_sem_give(&nrf52_seed_done);
		} else {
			memset(nrf52_seed_buf, 0, sizeof(nrf52_seed_buf));
			(void)atomic_cas(&nrf52_seed_word,
					 NRF52_SEED_WORD(gen,
							 NRF52_SEED_ABANDONED),
					 NRF52_SEED_WORD(gen, NRF52_SEED_IDLE));
		}
	}
}

K_THREAD_DEFINE(nrf52_seed_thread, CONFIG_READYSTX_NRF52_IV_SEED_STACK_SIZE,
		nrf52_seed_helper, NULL, NULL, NULL,
		NRF52_SEED_ABANDONED_PRIO, 0, 0);

/**
 * @brief Hand a draw to the CryptoCell helper and wait for it until the
 *        check that decides it, the first at or after the port's draw
 *        bound.
 *
 * @param staged Destination, at least @p len octets.
 * @param len Octets asked for.
 * @return 0 when the helper answered with every octet by the check
 *         that decides the draw, -1 for a driver error, a bound that
 *         elapsed first or a helper still inside an earlier draw.
 */
static int nrf52_crypto_random_helper(uint8_t *staged, uint8_t len)
{
	const atomic_val_t cur = atomic_get(&nrf52_seed_word);
	const uint32_t gen = ((uint32_t)cur >> NRF52_SEED_GEN_SHIFT) + 1u;
	const int64_t deciding = nrf52_seed_deciding_tick(k_uptime_ticks());
	bool answered = false;
	int rc;

	if (((uint32_t)cur & NRF52_SEED_STATE_MASK) != NRF52_SEED_IDLE ||
	    !atomic_cas(&nrf52_seed_word, cur,
			NRF52_SEED_WORD(gen, NRF52_SEED_PENDING))) {
		return -1;
	}
	k_sem_reset(&nrf52_seed_done);
	nrf52_seed_len = len;
	nrf52_seed_gen = gen;
	k_thread_priority_set(nrf52_seed_thread, NRF52_SEED_PRIO);
	k_sem_give(&nrf52_seed_go);
	while (k_sem_take(&nrf52_seed_done,
			  K_TIMEOUT_ABS_TICKS(deciding)) == 0) {
		if (atomic_get(&nrf52_seed_word) ==
		    NRF52_SEED_WORD(gen, NRF52_SEED_DONE)) {
			answered = true;
			break;
		}
		/* A wake-up an earlier draw's helper gave late: not this
		 * draw's answer, so wait on for what is left of the bound. */
	}
	if (!answered &&
	    atomic_cas(&nrf52_seed_word,
		       NRF52_SEED_WORD(gen, NRF52_SEED_PENDING),
		       NRF52_SEED_WORD(gen, NRF52_SEED_ABANDONED))) {
		k_thread_priority_set(nrf52_seed_thread,
				      NRF52_SEED_ABANDONED_PRIO);
		return -1;
	}
	/* Answered by the check that decides the draw: the one that woke
	 * it, or the compare and swap at the bound, which finds DONE only
	 * where the helper answered first. */
	rc = nrf52_seed_rc;
	if (rc == 0) {
		memcpy(staged, nrf52_seed_buf, len);
	}
	memset(nrf52_seed_buf, 0, sizeof(nrf52_seed_buf));
	atomic_set(&nrf52_seed_word, NRF52_SEED_WORD(gen, NRF52_SEED_IDLE));
	return rc;
}
#endif /* CONFIG_READYSTX_NRF52_IV_SEED_CC310 */

/**
 * @brief The cipher backend's random op: octets from the platform's
 *        cryptographically secure random number generator.
 *
 * @param port The port descriptor the RAL calls through.
 * @param out Destination of the octets, written only on success.
 * @param len Octets requested.
 * @return 0 on success, -1 where the device is not ready, the driver
 *         answers an error, the draw bound elapsed first or `len` is
 *         too wide.
 */
static int nrf52_crypto_random(const struct rstx_ral_port *port, uint8_t *out,
			       uint8_t len)
{
	uint8_t staged[RSTX_RAL_CRYPTO_IV_LEN];
	int rc;

	ARG_UNUSED(port);
	if (len > sizeof(staged)) {
		/* The op's own contract bounds a draw by this width
		 * (`random` in readystx/ral_port.h), so the staging is
		 * sized for every request the contract admits and a
		 * wider one is refused rather than served past it. */
		return -1;
	}
	/*
	 * Drawn into a local and copied only after the whole draw is in,
	 * because the untouched-on-failure half of this op's contract
	 * (`random` in readystx/ral_port.h) is a promise about the
	 * CALLER's octets, and the entropy API makes no statement about
	 * what it has written when it fails - it is a Zephyr API this port
	 * drives, not one ReadySTX defines.
	 *
	 * By default the generator is the part's RNG peripheral
	 * (entropy_nrf5.c), opened by its compatible rather than through
	 * the zephyr,entropy chosen, which on the nRF52840 names
	 * CryptoCell. The driver's blocking read waits on its pool's
	 * refill with no timeout and never returns an error, so the port
	 * reads it through the driver's non-blocking read and bounds the
	 * wait itself (nrf52_crypto_random_bounded). Where
	 * CONFIG_READYSTX_NRF52_IV_SEED_CC310 is set, the nRF52840 draws
	 * with sys_csrand_get from CryptoCell's CTR_DRBG (entropy_cc3xx.c)
	 * instead, which has no non-blocking read, so the draw runs on a
	 * helper thread waited for with the same bound
	 * (nrf52_crypto_random_helper).
	 */
#ifdef CONFIG_READYSTX_NRF52_IV_SEED_RNG
	{
		const struct device *dev = DEVICE_DT_GET_ONE(nordic_nrf_rng);

		rc = device_is_ready(dev) ?
			nrf52_crypto_random_bounded(dev, staged, len) : -1;
	}
#else
	rc = nrf52_crypto_random_helper(staged, len);
#endif
	if (rc == 0) {
		memcpy(out, staged, len);
	}
	/* Best effort at leaving no copy behind: a compiler may elide a
	 * write to a local that is dead afterwards, so this narrows the
	 * window rather than closing it. */
	memset(staged, 0, sizeof(staged));
	return rc;
}

/**
 * @brief Record how far tx_frame is final and move the watched deadline.
 *
 * How far into the frame after the PHY header this port holds tx_frame
 * final, and with it the deadline the bit counter watches, which moves
 * later with every octet the commits and the cipher make final
 * (nrf52_tx_watch). The transmission may already be on air.
 *
 * @param d The port's data block.
 * @param staged Octets after the PHY header that are final.
 */
static void nrf52_tx_stage(struct nrf52_port_data *d, uint16_t staged)
{
	unsigned int key = irq_lock();

	d->tx_staged = staged;
	if (d->op == NRF52_OP_TX) {
		nrf52_tx_watch(d);
	}
	irq_unlock(key);
}

/**
 * @brief The cipher backend's seal op: run the cipher into tx_frame.
 *
 * Run the cipher into this port's own storage, with the portable
 * construction over the part's AES block, out of place and counter mode
 * first, taking up where `progress` says the last run stopped: the body
 * octets committed since are read from the caller's buffer and never
 * written, and what lands in tx_frame is their ciphertext, one keystream
 * block at a time, each final for the radio as soon as it is written;
 * then every block of the integrity code's input the commits completed is
 * absorbed, over the caller's plaintext, and once the whole frame content
 * is committed the tag is written behind the body and made final - never
 * a plaintext octet of the body. A radio that would reach an octet before
 * it is final is stopped there rather than reading it (nrf52_tx_watch).
 * The counter stage outruns the air on both PHYs, and the tag is due only
 * where the MIC airs, after the whole body.
 *
 * The one bound this backend has of its own, a frame its storage
 * cannot hold, is one no frame the RAL's intake measured reaches, since
 * the storage holds the PHY's largest frame.
 *
 * @param port The port descriptor the RAL calls through.
 * @param nonce The CCM nonce.
 * @param aad The additional authenticated data.
 * @param aad_len Octets of `aad`.
 * @param body The caller's body plaintext.
 * @param body_len Octets of the body.
 * @param body_off Offset of the body into the RSDU.
 * @param mic_len Octets of the MIC.
 * @param committed The commit position.
 * @param progress Where the previous run stopped, updated.
 * @return 0 on success; nonzero where the engine could not run: -1 where
 *         the cipher failed, and RSTX_RAL_PORT_CIPHER_FAILED at the
 *         storage's own bound, which no frame the intake admits reaches.
 */
static int nrf52_crypto_seal(const struct rstx_ral_port *port,
			     const uint8_t *nonce, const uint8_t *aad,
			     uint16_t aad_len, const uint8_t *body,
			     uint16_t body_len, uint16_t body_off,
			     uint8_t mic_len, uint16_t committed,
			     struct rstx_ral_seal_progress *progress)
{
	struct nrf52_port_data *d = nrf52_data(port);
	uint8_t *out = &d->tx_frame[RSTX_NRF52_TX_HDR_MAX + body_off];
	const uint32_t whole = (uint32_t)aad_len + body_len;
	uint32_t present;
	uint16_t body_to;

	if ((uint32_t)RSTX_NRF52_TX_HDR_MAX + body_off + body_len +
	    mic_len > sizeof(d->tx_frame)) {
		/* A frame this port cannot compose. The RAL's intake has
		 * refused every frame past the PHY's own bound and the seal
		 * is handed the record of the packet that intake measured,
		 * so no frame reaches here; it stays as the storage's own
		 * bound, and reports as an engine that could not run. */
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
	while (progress->enciphered < body_to) {
		uint16_t from = progress->enciphered;
		uint16_t to = (uint16_t)MIN((uint32_t)body_to,
					    ((uint32_t)from /
					     RSTX_SW_CCM_BLOCK_LEN + 1U) *
						    RSTX_SW_CCM_BLOCK_LEN);

		if (rstx_sw_ccm_encipher(&nrf52_ccm, nonce, body, out, from,
					 to, progress->keystream.block,
					 &progress->keystream.counter) != 0) {
			return -1;
		}
		progress->enciphered = to;
		nrf52_tx_stage(d, (uint16_t)(body_off + to));
	}
	if (!progress->mac_started) {
		if (rstx_sw_ccm_mac_start(&nrf52_ccm, nonce, aad_len, body_len,
					  mic_len, progress->mac) != 0) {
			return -1;
		}
		progress->mac_started = true;
	}
	if (rstx_sw_ccm_mac_feed(&nrf52_ccm, progress->mac,
				 &progress->mac_fed, aad_len ? aad : NULL,
				 aad_len, body_len ? body : NULL, body_len,
				 present) != 0) {
		return -1;
	}
	if (present == whole && !progress->tagged) {
		if (rstx_sw_ccm_mac_finish(&nrf52_ccm, nonce, progress->mac,
					   mic_len, out + body_len) != 0) {
			return -1;
		}
		progress->tagged = true;
		nrf52_tx_stage(d, (uint16_t)(body_off + body_len + mic_len));
	}
	return 0;
}

/**
 * @brief The cipher backend's seal_clear op: place clear octets in tx_frame.
 *
 * The frame's clear octets the commits made available, the half the
 * cipher does not produce, put in place ahead of the body's place and
 * final at once: the radio reads the frame front to back, so these are
 * the octets it reads first, and a clear octet airs as written. The
 * RAL hands them over in order from the region's first, so what is
 * final grows from the frame's start.
 *
 * @param port The port descriptor the RAL calls through.
 * @param clear The frame's octets, indexed from the RSDU.
 * @param from First offset placed.
 * @param to Offset one past the last placed.
 */
static void nrf52_crypto_seal_clear(const struct rstx_ral_port *port,
				    const uint8_t *clear, uint16_t from,
				    uint16_t to)
{
	struct nrf52_port_data *d = nrf52_data(port);

	if (from >= to ||
	    (uint32_t)RSTX_NRF52_TX_HDR_MAX + to > sizeof(d->tx_frame)) {
		/* Nothing to place, or past the storage, where a frame no
		 * intake measured would reach: none of it is made final, so
		 * the radio is stopped short of it. */
		return;
	}
	memcpy(&d->tx_frame[RSTX_NRF52_TX_HDR_MAX + from], clear + from,
	       to - from);
	if (from <= d->tx_staged) {
		nrf52_tx_stage(d, to);
	}
}

/**
 * @brief The cipher backend's unseal op: verify a complete frame.
 *
 * Verify a complete frame, with the portable construction over the
 * part's AES block, at the conclusion, the counter stage running over
 * the octets no data event deciphered.
 *
 * @param port The port descriptor the RAL calls through.
 * @param nonce The CCM nonce.
 * @param aad The additional authenticated data.
 * @param aad_len Octets of `aad`.
 * @param body The body, deciphered in place.
 * @param body_len Octets of the body.
 * @param body_plain Octets of the body already deciphered.
 * @param mic The received MIC.
 * @param mic_len Octets of the MIC.
 * @return The result of rstx_sw_ccm_open_from().
 */
static int nrf52_crypto_unseal(const struct rstx_ral_port *port,
			       const uint8_t *nonce, const uint8_t *aad,
			       uint16_t aad_len, uint8_t *body,
			       uint16_t body_len, uint16_t body_plain,
			       const uint8_t *mic, uint8_t mic_len)
{
	ARG_UNUSED(port);
	return rstx_sw_ccm_open_from(&nrf52_ccm, nonce, aad, aad_len, body,
				     body_len, body_plain, mic_len, mic);
}

/**
 * @brief The cipher backend's decipher op: the counter stage over a range.
 *
 * The counter stage over the octets a data event reports, with the same
 * construction over the part's AES block, from the work item the event is
 * replayed in: every octet it reads is one EasyDMA has written, since the
 * event reports it delivered.
 *
 * @param port The port descriptor the RAL calls through.
 * @param nonce The CCM nonce.
 * @param body The body, deciphered in place.
 * @param from First body offset deciphered.
 * @param to Body offset one past the last deciphered.
 * @param carry The keystream block carried between calls.
 * @return The result of rstx_sw_ccm_decipher().
 */
static int nrf52_crypto_decipher(const struct rstx_ral_port *port,
				 const uint8_t *nonce, uint8_t *body,
				 uint16_t from, uint16_t to,
				 struct rstx_ral_keystream *carry)
{
	ARG_UNUSED(port);
	return rstx_sw_ccm_decipher(&nrf52_ccm, nonce, body, from, to,
				    carry->block, &carry->counter);
}

/** @brief The cipher backend of a security image. */
static const struct rstx_ral_crypto_backend nrf52_crypto = {
	.set_key = nrf52_crypto_set_key,
	.clear_key = nrf52_crypto_clear_key,
	.random = nrf52_crypto_random,
	.seal = nrf52_crypto_seal,
	.seal_clear = nrf52_crypto_seal_clear,
	.unseal = nrf52_crypto_unseal,
	.decipher = nrf52_crypto_decipher,
};

/** @brief The cipher backend the port descriptors bind. */
#define RSTX_NRF52_CRYPTO (&nrf52_crypto)
#else
/** @brief No cipher backend: the image is built without security. */
#define RSTX_NRF52_CRYPTO NULL
#endif /* CONFIG_READYSTX_SECURITY */

/** @brief The port ops both port descriptors share. */
static const struct rstx_ral_port_ops nrf52_port_ops = {
	.init = nrf52_port_init,
	.time_now = nrf52_port_time_now,
	.tx_arm = nrf52_port_tx_arm,
	.tx_commit = nrf52_port_tx_commit,
	.rx_arm = nrf52_port_rx_arm,
	.op_abort = nrf52_port_op_abort,
	.sleep = nrf52_port_sleep,
	.wakeup = nrf52_port_wakeup,
	.conf_apply = nrf52_port_conf_apply,
	.conf_read = nrf52_port_conf_read,
};

/*
 * rx_detect_ticks below serves the WORST-case deadline, the nominal
 * PHY detection interval plus the slack (RSTX_NRF52_DETECT_SLACK_TICKS
 * in nrf52_phy.h, host-executed, where the derivation and the
 * measurement behind it live). An upper layer that bounds a slot by
 * this deadline places the next action after the worst case, not after
 * the nominal one.
 */

/* One port descriptor per PHY: every constant here is a property of its
 * PHY, composed from the same shape constants as the PHY descriptor so
 * the two cannot drift. A second PHY adds a second port descriptor
 * beside the first, it does not make these fields mutable - the RAL
 * reads min_schedule_lead at command intake, reads rsdu_max_length
 * (rsduMaxLength) there, where the RSDU and a protected frame's MIC are
 * measured against it together, and at a partition's declaration, and
 * sets every
 * PacketBuffer's `rsdu` reference rsdu_offset octets into its
 * buffer_data. */
/** @brief The context of the Bluetooth port descriptor. */
static const struct nrf52_port_ctx nrf52_ble_ctx = {
	.data = &port_data,
	.phy_get = rstx_nrf52_phy_ble,
};

/** @brief The port descriptor of the Bluetooth LE 1M PHY. */
static const struct rstx_ral_port nrf52_ble_port = {
	.ops = &nrf52_port_ops,
	.tick_counter_width = RSTX_NRF52_RADIO_BITS,
	.tick_freq_hz = RSTX_NRF52_TICK_FREQ_HZ,
	.buffer_space_margin = RSTX_NRF52_BLE_PSDU_OFFSET,
	.rsdu_offset = RSTX_NRF52_BLE_PSDU_OFFSET,
	.rsdu_max_length = RSTX_NRF52_BLE_RSDU_MAX,
	.phy_max_packet_size = RSTX_NRF52_BLE_MAX_PACKET_SIZE,
	.psdu_fcs_octets = RSTX_NRF52_BLE_PSDU_FCS_OCTETS,
	/* The Bluetooth Core Specification defines this PHY, so the PHY PIB
	 * definitions ral-config-service.md imports from IEEE 802.15.4-2024
	 * do not describe it. The same constant is the PHY descriptor's
	 * `standard`, which is where a host suite reads it (nrf52_phy.h). */
	.phy_standard = RSTX_NRF52_BLE_PHY_STANDARD,
	.wakeup_ticks = CONFIG_READYSTX_NRF52_WAKEUP_TICKS,
	.min_schedule_lead = RSTX_NRF52_BLE_SCHEDULE_LEAD,
	.pta_air_lead = RSTX_NRF52_BLE_PTA_AIR_LEAD,
	/* 1 Mb/s, and the CRC airs after the RSDU and the MIC without the
	 * LENGTH octet counting it. */
	.octet_air_ticks = RSTX_NRF52_OCTET_1M_TICKS,
	.air_trailer_octets = RSTX_NRF52_BLE_CRC_OCTETS,
	.rx_detect_ticks = RSTX_NRF52_BLE_DETECT_TICKS +
			   RSTX_NRF52_DETECT_SLACK_TICKS,
	.tx_placement_accuracy = RSTX_NRF52_TX_PLACEMENT_ACCURACY_TICKS,
	.rx_measurement_tolerance = RSTX_NRF52_RX_MEASUREMENT_TOLERANCE_TICKS,
	/* The pair the two bounds are measured under, on this part. */
	.bound_tx_rmarker_offset = RSTX_NRF52_BLE_RMARKER_TX(
		IS_ENABLED(CONFIG_SOC_NRF52832)),
	.bound_rx_rmarker_offset = RSTX_NRF52_BLE_RMARKER_RX(
		IS_ENABLED(CONFIG_SOC_NRF52832)),
	/* The cast is what the shared `void *ctx` field costs a port
	 * whose context is immutable. The simulator keeps mutable node
	 * state behind the same field, so the field cannot be
	 * `const void *`; this context is const, lives in flash, and is
	 * only ever read back through a const pointer (nrf52_data). */
	.ctx = (void *)&nrf52_ble_ctx,
	/* Bound at build time and never at runtime, which is what makes
	 * the security mode a property of the image. */
	.crypto = RSTX_NRF52_CRYPTO,
};

const struct rstx_ral_port *rstx_nrf52_ble_port_get(void)
{
	return &nrf52_ble_port;
}

#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)

/** @brief The context of the IEEE 802.15.4 port descriptor. */
static const struct nrf52_port_ctx nrf52_ieee_ctx = {
	.data = &port_data,
	.phy_get = rstx_nrf52_phy_ieee,
};

/** @brief The port descriptor of the IEEE 802.15.4 O-QPSK PHY. */
static const struct rstx_ral_port nrf52_ieee_port = {
	.ops = &nrf52_port_ops,
	.tick_counter_width = RSTX_NRF52_RADIO_BITS,
	.tick_freq_hz = RSTX_NRF52_TICK_FREQ_HZ,
	/* The PHR as the radio stores it, and the two octets the FCS
	 * occupies behind a received RSDU and its MIC, which the radio
	 * writes the link-quality octet or the check field into. */
	.buffer_space_margin = RSTX_NRF52_IEEE_BUFFER_MARGIN,
	.rsdu_offset = RSTX_NRF52_IEEE_PSDU_OFFSET,
	.rsdu_max_length = RSTX_NRF52_IEEE_RSDU_MAX,
	.phy_max_packet_size = RSTX_NRF52_IEEE_MAX_PACKET_SIZE,
	/* The PHR's Frame Length counts the FCS that ends the PSDU. */
	.psdu_fcs_octets = RSTX_NRF52_IEEE_PSDU_FCS_OCTETS,
	/* IEEE 802.15.4-2024 defines this PHY (O-QPSK 250 kb/s at 2450
	 * MHz), so the PHY PIB definitions ral-config-service.md imports
	 * from that standard describe this instance's attributes. Shared
	 * with the PHY descriptor's `standard` as above. */
	.phy_standard = RSTX_NRF52_IEEE_PHY_STANDARD,
	.wakeup_ticks = CONFIG_READYSTX_NRF52_WAKEUP_TICKS,
	.min_schedule_lead = RSTX_NRF52_IEEE_SCHEDULE_LEAD,
	.pta_air_lead = RSTX_NRF52_IEEE_PTA_AIR_LEAD,
	/* 250 kb/s, and the FCS is counted by the PHR (psdu_fcs_octets),
	 * so nothing airs behind it that the PHR does not count. */
	.octet_air_ticks = RSTX_NRF52_OCTET_250K_TICKS,
	.air_trailer_octets = 0U,
	.rx_detect_ticks = RSTX_NRF52_IEEE_DETECT_TICKS +
			   RSTX_NRF52_DETECT_SLACK_TICKS,
	.tx_placement_accuracy = RSTX_NRF52_TX_PLACEMENT_ACCURACY_TICKS,
	.rx_measurement_tolerance = RSTX_NRF52_RX_MEASUREMENT_TOLERANCE_TICKS,
	.bound_tx_rmarker_offset = RSTX_NRF52_IEEE_RMARKER_TX(
		IS_ENABLED(CONFIG_SOC_NRF52832)),
	.bound_rx_rmarker_offset = RSTX_NRF52_IEEE_RMARKER_RX(
		IS_ENABLED(CONFIG_SOC_NRF52832)),
	.ctx = (void *)&nrf52_ieee_ctx, /* see the Bluetooth port above */
	.crypto = RSTX_NRF52_CRYPTO,
};

const struct rstx_ral_port *rstx_nrf52_ieee_port_get(void)
{
	/* One radio: initializing a RAL with this port ends every
	 * instance initialized earlier over either port, whatever PHY it
	 * ran. Taking it without initializing changes nothing. */
	return &nrf52_ieee_port;
}

#endif /* CONFIG_HAS_HW_NRF_RADIO_IEEE802154 */

/* ------------------------------------------------------------------ */
/* Core system-time port */
/* ------------------------------------------------------------------ */

/*
 * One kernel tick is one count of the always-on RTC, so the uptime is
 * the driver's reading of that counter, and its low bits are the
 * counter's.
 */
BUILD_ASSERT(CONFIG_SYS_CLOCK_TICKS_PER_SEC == RSTX_NRF52_RTC_HZ,
	     "system time is the always-on RTC's count, one tick per count");

/**
 * @brief The Core port's system_time_now op.
 *
 * System time on the view the radio's TIMER is on: the kernel's uptime,
 * then the RTC's register, with interrupts locked so the wrap's interrupt
 * cannot run between them, and the uptime stepped back a tick where it
 * reports a narrow counter's next tick early. Core pairs this reading
 * with a radio reading taken from the TIMER while the RAL is awake, so a
 * system reading a tick early would pair the radio instant with the tick
 * after its own.
 *
 * @param port The Core port descriptor, unused.
 * @return System time in ticks of the always-on RTC.
 */
static rstx_system_instant_t
nrf52_core_time_now(const struct rstx_core_port *port)
{
	unsigned int key;
	uint64_t read;
	uint32_t counter;

	ARG_UNUSED(port);
	key = irq_lock();
	read = (uint64_t)k_uptime_ticks();
	counter = nrf_rtc_counter_get(NRF_RTC1);
	irq_unlock(key);
	return (rstx_system_instant_t)rstx_nrf52_rtc_tick(
		read, counter, CONFIG_NRF_RTC_COUNTER_BIT_WIDTH);
}

/* The wake the port declares, served as `wakeupDuration`, covers its
 * longest wakeup: the bound on the crystal's start, the path beyond it
 * and the allowance for the interrupts taken meanwhile, so no image
 * serves a wake interval a failed or a slow wake outlasts. */
BUILD_ASSERT(RSTX_NRF52_WAKE_BOUND_TICKS(
		     CONFIG_READYSTX_NRF52_HFXO_START_TIMEOUT_US) <=
		     CONFIG_READYSTX_NRF52_WAKEUP_TICKS,
	     "readystx: CONFIG_READYSTX_NRF52_WAKEUP_TICKS, served as "
	     "wakeupDuration, is shorter than the longest wakeup "
	     "CONFIG_READYSTX_NRF52_HFXO_START_TIMEOUT_US allows");

/* The delivery the port declares is the one its alarm's header derives
 * for the counter width the kernel runs, or more for an application
 * whose work queue runs longer behind the alarm. The Kconfig default
 * is that figure exactly, so a derivation that moves either way fails
 * the build until the default follows it. */
BUILD_ASSERT(CONFIG_READYSTX_NRF52_ALARM_DELIVERY_DERIVED_TICKS ==
		     RSTX_NRF52_ALARM_DELIVERY_TICKS(
			     CONFIG_NRF_RTC_COUNTER_BIT_WIDTH),
	     "readystx: the Kconfig default of "
	     "CONFIG_READYSTX_NRF52_ALARM_DELIVERY_TICKS is not the delivery "
	     "nrf52_alarm.h derives for this counter width");
BUILD_ASSERT(CONFIG_READYSTX_NRF52_ALARM_DELIVERY_TICKS >=
		     RSTX_NRF52_ALARM_DELIVERY_TICKS(
			     CONFIG_NRF_RTC_COUNTER_BIT_WIDTH),
	     "readystx: CONFIG_READYSTX_NRF52_ALARM_DELIVERY_TICKS is below "
	     "the delivery nrf52_alarm.h derives for this counter width");

/**
 * @brief The Core port's alarm_cancel op.
 *
 * @param port The Core port descriptor, unused.
 */
static void nrf52_core_alarm_cancel(const struct rstx_core_port *port)
{
	ARG_UNUSED(port);
	rstx_nrf52_alarm_cancel(&nrf52_alarm);
}

/**
 * @brief The Core port's alarm_set op: arm the wake alarm.
 *
 * @param port The Core port descriptor, unused.
 * @param at The system instant to call @p fn at.
 * @param fn The function the alarm calls.
 * @param arg The argument @p fn is called with.
 * @return 0, or -ENODEV where the alarm has no channel bound.
 */
static int nrf52_core_alarm_set(const struct rstx_core_port *port,
				rstx_system_instant_t at,
				void (*fn)(void *arg), void *arg)
{
	ARG_UNUSED(port);
	return rstx_nrf52_alarm_set(&nrf52_alarm, at,
				    CONFIG_NRF_RTC_COUNTER_BIT_WIDTH, fn, arg);
}

/** @brief The Core system-time port descriptor. */
static const struct rstx_core_port nrf52_core_port = {
	.system_time_freq_hz = CONFIG_SYS_CLOCK_TICKS_PER_SEC,
	/* No exact integer radio/system clock ratio exists on
	 * hardware: Core scales by the frequency quotient. */
	.radio_ticks_per_system_tick = 0,
	.system_time_now = nrf52_core_time_now,
	/*
	 * The per-device bound on this part's clock over the interval a
	 * receive window's drift term measures, which begins and ends
	 * with the radio on and has the radio off in the middle. What
	 * Core adds is the pair - this figure bounds one device and a
	 * window absorbs two.
	 */
	.system_time_accuracy_ppb = RSTX_NRF52_CLOCK_ACCURACY_PPB,
	.alarm_set = nrf52_core_alarm_set,
	.alarm_cancel = nrf52_core_alarm_cancel,
	/* The call follows the instant by the sleep command the arming item
	 * issues behind it and the hop to Core
	 * (RSTX_NRF52_ALARM_DELIVERY_TICKS). */
	.alarm_delivery_ticks = CONFIG_READYSTX_NRF52_ALARM_DELIVERY_TICKS,
	/* From a conclusion to the RAL's sample at the next command's
	 * intake, apart from what the layer above takes inside the end
	 * event before its request, which that layer bounds itself: the
	 * radio ISR, the work item, the RAL's and Core's handling up to
	 * the end event's delivery, and Core's intake and issue of the
	 * next command down to the RAL's sample. The budget of the
	 * protection the image is built for, held to the derivation the
	 * decision and the row the span below names state. */
	.issue_path_ticks = RSTX_NRF52_ISSUE_PATH_TICKS(
		IS_ENABLED(CONFIG_READYSTX_NRF52_PHY_IEEE),
		IS_ENABLED(CONFIG_READYSTX_SECURITY)),
	.ctx = NULL,
};

const struct rstx_core_port *rstx_nrf52_core_port_get(void)
{
	return &nrf52_core_port;
}
