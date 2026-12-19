/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 PHY parameters: the descriptor the port
 *        programs into the RADIO.
 *
 * Not part of the public platform surface.
 *
 * One RAL instance runs one PHY: the descriptor is chosen by which
 * port getter the application binds (rstx_nrf52_ble_port_get(),
 * rstx_nrf52_ieee_port_get()), not by a runtime attribute, because
 * switching between radio standards changes the framing, the buffer
 * layout and the scheduling lead all at once. This header therefore
 * describes what a PHY IS; nrf52_port.c programs whichever one its
 * port descriptor names.
 *
 * Everything here is plain arithmetic over the descriptor - no MDK or
 * HAL header is included - so the rules below (the channel value, the
 * transmit power level, PHY header
 * conversion, arm lead) can be exercised
 * by a host test on native_sim, where the RADIO does not exist.
 */

#ifndef READYSTX_PLATFORM_NRF52_PHY_H_
#define READYSTX_PLATFORM_NRF52_PHY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <readystx/ral_port.h>

#include "nrf52_bridge.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Radio clock rate; 1 us = 16 ticks. */
#define RSTX_NRF52_TICK_FREQ_HZ 16000000U

/** Bits of an octet, what an octet count is multiplied by for the
 * RADIO's bit counter and for a register read an octet at a time. */
#define RSTX_NRF52_OCTET_BITS 8U

/*
 * Every timing constant in this port is a duration the datasheet or a
 * standard states in microseconds, so it is written that way and
 * converted here rather than pre-multiplied at each site. The
 * argument is whole microseconds: a duration that is not one - the
 * measured rmarker residuals, at 62.5 ns resolution - is a tick count
 * in its own right and is written as ticks, never rounded through
 * this macro.
 */
/** @brief Radio ticks per microsecond. */
#define RSTX_NRF52_TICKS_PER_US (RSTX_NRF52_TICK_FREQ_HZ / 1000000U)
/**
 * @brief A duration of whole microseconds, in radio ticks.
 *
 * @param us The duration, in whole microseconds.
 */
#define RSTX_NRF52_US_TICKS(us) ((us) * RSTX_NRF52_TICKS_PER_US)

/** How long the bridge's closing pin may wait for its compare, in
 * microseconds, counted from the pin's entry. The compare is set
 * RSTX_NRF52_BRIDGE_PIN_LEAD_TICKS ticks of the 32.768 kHz counter after
 * the read its target is taken from, one more where that tick is a
 * narrow counter's wrap (rstx_nrf52_bridge_pin_target), and the driver
 * reports the next tick on the last tick before a wrap, which puts
 * the target four ticks past the wrap and so never on one; the two cannot
 * hold together, so it fires at most five ticks, 152.6 us, after that
 * read; the rest, to 170 us, is the read's own distance from the entry,
 * one TIMER capture and the set. A set the driver refuses is taken again
 * from a fresh read, and the allowance does not reserve for it: a pin
 * whose compare a refusal pushes past the allowance ends on the software
 * capture. The handler's delivery is not in it either: at the allowance
 * a compare the counter, read before the abort, shows fired is read off
 * the counter (rstx_nrf52_bridge_pin_fired), and only one that has not
 * fired is closed on the software capture. */
#define RSTX_NRF52_BRIDGE_CLOSE_PIN_US 170U
/** @brief The closing pin's allowance in radio ticks. */
#define RSTX_NRF52_BRIDGE_CLOSE_PIN_TICKS \
	RSTX_NRF52_US_TICKS(RSTX_NRF52_BRIDGE_CLOSE_PIN_US)

/** The rest of the wakeup's path past the crystal and the closing pin,
 * in microseconds: the one poll step the crystal wait can overrun its
 * bound by, 10 us (RSTX_NRF52_HFXO_POLL_STEP_US); the radio's power
 * cycle and configuration, measured at 9 to 13 us across three
 * nRF52840 DKs, an nRF52 DK and two builds of the port, 13 us at most;
 * and the software capture a closing pin past its allowance falls back
 * to, a few attempts of a few microseconds each, given the 7 us the
 * poll step and the longest configuration leave of 30 us. A
 * wake that fails spends the poll step and the request's withdrawal
 * past the crystal's bound, inside the same figure. */
#define RSTX_NRF52_WAKE_REST_US 30U

/** The longest the port's wakeup takes beyond its wait for the HF
 * crystal to start, in microseconds: the closing pin's allowance and
 * the rest of the path, 200 us. */
#define RSTX_NRF52_WAKE_PATH_US \
	(RSTX_NRF52_BRIDGE_CLOSE_PIN_US + RSTX_NRF52_WAKE_REST_US)

/** What a wakeup is allowed for the interrupts taken while it runs, in
 * microseconds. The most read inside one wake of a timesync node on
 * Bluetooth LE 1M is 49.72 us, on an nRF52 DK, 53.70 us raised by the
 * tolerance of the clock it was read on; it is the largest of the wakes
 * sampled, and a follower, IEEE 802.15.4 and the random source's
 * interrupts were not. An image whose interrupts take longer raises
 * READYSTX_NRF52_WAKEUP_TICKS. */
#define RSTX_NRF52_WAKE_IRQ_US 80U

/** What the crystal wait's bound is divided by for the time the wait
 * runs past it. The bound counts the busy-waits alone, and each step's
 * fetch of the request's result and its loop come on top: a crystal
 * that never started was waited on up to 2214 us for a counted 2000 us
 * on the nRF52840 and 2205 us on the nRF52832, 10.7 percent over at
 * most, so an eighth of the bound is allowed for it; at 530 us the
 * fixed part of that time is more than the eighth, and the eighth and
 * the rest of the wakeup's path together hold it. */
#define RSTX_NRF52_HFXO_WAIT_OVERRUN_DIV 8U

/**
 * @brief The longest the port's wakeup takes, in radio ticks, for a
 *        bound on the crystal's start: the bound, the time the counted
 *        wait runs past it, the rest of the wakeup's path, and the
 *        allowance for interrupts.
 *
 * The RAL emits the wake's end event once the wakeup returns, so this
 * bounds the interval `wakeupDuration` states, for a wake that succeeds
 * and for one that fails.
 *
 * @param timeout_us The bound on the crystal's start, in whole
 *        microseconds.
 */
#define RSTX_NRF52_WAKE_BOUND_TICKS(timeout_us) \
	RSTX_NRF52_US_TICKS((timeout_us) + \
			    (timeout_us) / RSTX_NRF52_HFXO_WAIT_OVERRUN_DIV + \
			    RSTX_NRF52_WAKE_PATH_US + RSTX_NRF52_WAKE_IRQ_US)

/** Airtime of one octet at 1 Mbps (8 us). */
#define RSTX_NRF52_OCTET_1M_TICKS RSTX_NRF52_US_TICKS(8U)
/** Airtime of one octet at 250 kbps (32 us): the IEEE 802.15.4
 * 2450 MHz O-QPSK PHY carries 4 bits per symbol at 62.5 ksymbol/s. */
#define RSTX_NRF52_OCTET_250K_TICKS RSTX_NRF52_US_TICKS(32U)
/** Fast ramp-up (MODECNF0.RU): TXEN/RXEN to READY in 40 us. */
#define RSTX_NRF52_RAMPUP_FAST_TICKS RSTX_NRF52_US_TICKS(40U)

/**
 * Margin on top of the arm-to-PTA span the RECEIVE arm listens ahead by:
 * intake validation, the CC arm procedure and the post-arm register
 * writes (20 us). The scheduling lead must stay >= the arm-to-PTA span
 * plus this, or a reception targeted at the lead would find its compare
 * reached when it is written and be refused at the arm. The TRANSMIT
 * arm's room between the intake and its compare is a quantity of its
 * own, each PHY's transmit path below, because what that arm has to
 * finish before its compare fires is more than this, and it is the
 * transmit need that sizes each lead.
 */
#define RSTX_NRF52_ARM_MARGIN_TICKS RSTX_NRF52_US_TICKS(20U)

/** The longer of two leads, as a constant expression (the port
 * descriptors' initializers use it). */
/**
 * @param a The first lead, in radio ticks.
 * @param b The second lead, in radio ticks.
 */
#define RSTX_NRF52_LEAD_MAX(a, b) ((a) > (b) ? (a) : (b))

/* ------------------------------------------------------------------ */
/* Bluetooth LE 1M                                                     */
/* ------------------------------------------------------------------ */

/*
 * Shape constants of the BLE 1M PHY, in on-air octets. The port
 * descriptor's rsdu_offset / min_schedule_lead and the PHY descriptor
 * below are both composed from these, so the two can never disagree.
 *
 *   sync header : 1 preamble octet + 4 access-address octets
 *   PHY header  : the BLE LL PDU header, S0 (LLID) + LENGTH
 */
/** CRC octets the Bluetooth link layer appends after the PDU. Not
 * counted by the LENGTH octet, which is what crc_in_length says. */
#define RSTX_NRF52_BLE_CRC_OCTETS  3U
/** @brief Bluetooth sync header octets on air: 1 preamble octet and 4
 *  access-address octets. */
#define RSTX_NRF52_BLE_SYNC_OCTETS 5U
/** @brief Bluetooth PHY header octets on air: the LL PDU header, S0 (LLID)
 *  and LENGTH. */
#define RSTX_NRF52_BLE_HDR_OCTETS  2U

/** PacketBuffer head reservation: the PHY header, which EasyDMA reads
 * on TX and writes on RX immediately ahead of the PSDU. */
#define RSTX_NRF52_BLE_PSDU_OFFSET RSTX_NRF52_BLE_HDR_OCTETS

/** Arm-to-PTA span: ramp-up + sync header + PHY header = 96 us. The
 * receive arm listens this far ahead of rx_min_at. */
#define RSTX_NRF52_BLE_LEAD_TICKS                                        \
	(RSTX_NRF52_RAMPUP_FAST_TICKS +                                  \
	 (RSTX_NRF52_BLE_SYNC_OCTETS + RSTX_NRF52_BLE_HDR_OCTETS) *      \
		 RSTX_NRF52_OCTET_1M_TICKS)

/**
 * Transmit lead for this PHY: how far ahead of tx_at the transmit
 * compare fires before phyTxRmarkerOffset is added, which is the
 * PHY-characteristic offset a transmission is armed with and the
 * reference that offset counts beyond. It is a LOWER bound of the span
 * from the compare to the PTA at the antenna rather than the nominal
 * span above, because the offset is unsigned and is left the
 * non-negative remainder: the TXEN-to-ADDRESS span measured on
 * three nRF52840 DKs, plus the PHY header's airtime,
 * rounded down to whole microseconds - 95 us, 623 ns under that
 * population's mean span. The ADDRESS event marks the radio's own progress
 * through the frame, which the antenna follows rather than leads, so a
 * span measured to it bounds the span to the antenna from below. It is
 * a bound for the population measured and for the one nRF52832 measured
 * beside it, 500 ns under that part's median span: boards whose span
 * runs shorter by more than that margin need this constant lowered,
 * since no unsigned offset can move the compare later.
 */
#define RSTX_NRF52_BLE_TX_LEAD_TICKS RSTX_NRF52_US_TICKS(95U)

/**
 * The transmit path on this PHY: how long after the intake's sample of
 * the clock the transmit compare may fire, which is the scheduling lead
 * less the transmit lead. Inside it the port runs its late check and
 * its arm and enables the route from the compare, and a protected
 * transmission - armed before its intake runs the cipher - has its
 * first octets made final by that run, which the compare's own check
 * stops the frame for where they are not. Sized on the part: the
 * slowest frame shape there is on this PHY, a protected one whose
 * integrity code begins among the octets the radio fetches before its
 * bit counter starts, behind one authenticated octet and one encrypted
 * one, so that its whole tag - five AES blocks - is due when the radio
 * starts, on the slowest code layout measured, plus at least 8 us -
 * 128 us. The need moves with where the image places the code the path
 * calls, by up to 2.5 us between layouts of one source: the figure is the
 * slow layout's, not the layout of one image.
 */
#define RSTX_NRF52_BLE_TX_PATH_TICKS RSTX_NRF52_US_TICKS(128U)

/** Port min_schedule_lead for this PHY: the longer of what the receive
 * arm needs, the arm-to-PTA span plus the arm margin (116 us), and
 * what the transmit arm needs, its lead plus the transmit path (223
 * us). One bound serves both schedule commands, so it is the transmit
 * one. */
#define RSTX_NRF52_BLE_SCHEDULE_LEAD                                      \
	RSTX_NRF52_LEAD_MAX(RSTX_NRF52_BLE_LEAD_TICKS +                    \
				    RSTX_NRF52_ARM_MARGIN_TICKS,           \
			    RSTX_NRF52_BLE_TX_LEAD_TICKS +                 \
				    RSTX_NRF52_BLE_TX_PATH_TICKS)

/** Port pta_air_lead for this PHY: the part of the span above that is
 * ON AIR ahead of the PTA - the preamble, the access address and the
 * two-octet LL header, 56 us - and neither the ramp-up nor the arm margin, which
 * are radio readiness and not a transmission. */
#define RSTX_NRF52_BLE_PTA_AIR_LEAD                                      \
	((RSTX_NRF52_BLE_SYNC_OCTETS + RSTX_NRF52_BLE_HDR_OCTETS) *      \
	 RSTX_NRF52_OCTET_1M_TICKS)

/**
 * What the LENGTH octet can ANNOUNCE, which is a different quantity
 * from what this profile may carry. It bounds the airtime of a foreign
 * frame this receiver locks onto - eight bits, so 255 octets after the
 * header, whoever sent it.
 */
#define RSTX_NRF52_BLE_LENGTH_FIELD_MAX 255U

/**
 * The Bluetooth packet profile: a Data Physical Channel PDU. The PHY
 * descriptor and the PORT descriptor are both composed from the
 * constants below, so the two cannot disagree about what the frame is -
 * the port's bound is what the RAL rejects a transmission against, and
 * the PHY's is what the radio's MAXLEN is programmed from.
 *
 * The longest Length field this profile states is not the field's
 * range: a fixed-header profile is legal only over the payload lengths
 * its own PDU kind admits. A Data Physical Channel PDU's payload is at
 * most 251 octets (Bluetooth Core 6.3, Vol 6 Part B, section 2.4), so
 * the bound is the payload's, and no Length of 252 to 255 octets is a
 * payload any Data PDU may carry. The Payload field carries the RSDU and
 * a secured frame's MIC, and the CRC follows it, so this is the
 * profile's `rsduMaxLength` too (RSTX_NRF52_BLE_RSDU_MAX): a secured
 * RSDU is at most 251 less the MIC (ral-overview.md "RSDU Length"). The
 * bound is this binding's pick.
 */
#define RSTX_NRF52_BLE_MAX_PSDU     251U
/** `rsduMaxLength` on the Bluetooth PHY: the longest Length field, since
 * the Length counts the RSDU and the MIC and no CRC
 * (RSTX_NRF52_BLE_PSDU_FCS_OCTETS). */
#define RSTX_NRF52_BLE_RSDU_MAX     RSTX_NRF52_BLE_MAX_PSDU

/**
 * `phyMaxPacketSize` on the Bluetooth PHY: the largest Payload field of
 * a Data Physical Channel PDU, which the Bluetooth Core Specification
 * bounds at 251 octets, the MIC outside it (Version 6.3, Vol 6, Part B,
 * Section 2.4, printed page 3020). That Payload field carries the RAL's
 * RSDU and any MIC on this PHY; the PSDU bound above is the same figure, counting the
 * MIC inside it, so a secured RSDU of this binding is shorter than the
 * standard's largest Payload field by its MIC.
 */
#define RSTX_NRF52_BLE_MAX_PACKET_SIZE 251U
/** The CRC follows the PDU and the Length field does not count it, so
 * the length field counts no check field (the port's `psdu_fcs_octets`). */
#define RSTX_NRF52_BLE_PSDU_FCS_OCTETS 0U

/**
 * Bluetooth channel plan: 0..36 are the general-purpose channels the
 * data physical channel uses, 37..39 the primary advertising ones
 * (Vol 6 Part B, section 1.4.1). The accepted range is the group its
 * PDU kind belongs to and not the whole plan: a Data PDU on 37 is a
 * frame of the standard on a carrier the standard reserves to another
 * PDU kind. Default 36 = 2478 MHz, clear of the advertising channels
 * and of the 2.4 GHz Wi-Fi centers.
 */
#define RSTX_NRF52_BLE_CHANNEL_MIN         0U
/** @brief Highest Bluetooth channel the profile accepts. */
#define RSTX_NRF52_BLE_CHANNEL_MAX        36U
/** @brief Bluetooth channel the descriptor starts on, 36 (2478 MHz). */
#define RSTX_NRF52_BLE_CHANNEL_DEFAULT    36U

/**
 * The profile's S0 octets sit beside its bounds, because a PDU kind and
 * the lengths it may carry are one choice (see s0_short).
 *
 * LLID 0b10 starts an L2CAP message or carries a complete one, and an LL
 * Data PDU under it "shall not have the Length field set to 0 and should
 * not have it set to less than 4" (Bluetooth Core 6.3, Vol 6 Part B,
 * 2.4.1); below 4 the profile airs LLID 0b01, the continuation kind, of
 * which the Empty PDU is the Length 0 case.
 */
#define RSTX_NRF52_BLE_PROFILE_S0       0x02U
/** @brief S0 octet of a frame whose Length is below
 *  RSTX_NRF52_BLE_PROFILE_S0_MIN_LENGTH: LLID 0b01. */
#define RSTX_NRF52_BLE_PROFILE_S0_SHORT 0x01U
/**
 * @brief The CP field of the S0 octet: bit 5 of the Header field's first
 *        octet, set where a CTEInfo field follows the Length field.
 *
 * A received PDU with it set carries the CTEInfo field as the last octet
 * of its Header field (Bluetooth Core 6.3, Vol 6 Part B, 2.4), so its
 * Payload field, and the PSDU with it, begins one octet later than on
 * every PDU this profile airs; the port refuses such a PDU
 * (rstx_nrf52_phy_rx_header_refused).
 */
#define RSTX_NRF52_BLE_HDR_CP 0x20U
/** @brief Octets the CTEInfo field adds to a Bluetooth Header field
 *  whose CP field is set, on air behind the LENGTH octet; the port's S1
 *  field is empty, so the RADIO receives it as the PSDU's first octet. */
#define RSTX_NRF52_BLE_CTEINFO_OCTETS 1U
/** The first Length the profile airs under RSTX_NRF52_BLE_PROFILE_S0. */
#define RSTX_NRF52_BLE_PROFILE_S0_MIN_LENGTH 4U

/** Detection interval, PHY-characteristic part, which is this port's to
 * pick: the sync header airtime rounded up to a whole multiple of 100
 * us. 40 us of Bluetooth preamble and access address become 100 us. A
 * client reads the bound the binding serves, `phyDetectionInterval`, and
 * never this part. */
#define RSTX_NRF52_BLE_DETECT_TICKS RSTX_NRF52_US_TICKS(100U)

/** The two accuracy bounds this port DECLARES, its
 * radioTxPlacementAccuracy and radioRxMeasurementTolerance; what each
 * bound means - the residual with calibration in effect, total error
 * random term included - and the provenance rule are ReadySTX's, not
 * yet the specification's; the populations behind the terms are the
 * per-PHY rmarker calibration and receive-window residual measurements.
 *
 * One limit binds BOTH directions and is stated once: every figure
 * these measurements can take is differential - board against board, or a
 * chain against its own nominal - and a bias common to the whole
 * population is invisible to all of them, since an absolute on-air
 * PTA needs an RF reference they did not have. The stored
 * calibration pair itself is fitted to the cross-board grid, so each
 * declared bound is measured differential terms plus a declared
 * allowance for the common term no differential reaches.
 *
 * The measurement bound's differential terms: the calibrated systematic
 * residual is under a tick, the worst per-frame excursion within one
 * re-anchor period is under 600 ns on either PHY, and the instrument
 * floor puts the true figure above the quoted one - one microsecond
 * covers them with about 400 ns left as the receive chain's allowance.
 * The placement bound is wider because the transmit chain's common term
 * has the larger known member - the capture-to-air earliness, for which
 * an RF-verified half-microsecond figure exists - so its allowance is
 * the second microsecond, declared rather than measured. Both values are
 * shared by the two PHYs because the populations bound them together; a
 * PHY measured apart would get its own pair here. Both hold under the
 * calibrated `phyTxRmarkerOffset` and `phyRxRmarkerOffset` measured for
 * each part and PHY (RSTX_NRF52_RMARKER_*), which the port's descriptors
 * declare them under and starts every RAL instance at unless its binding
 * gives a pair of its own; under another pair the RAL serves them wider
 * by its distance from the measured one. */
#define RSTX_NRF52_TX_PLACEMENT_ACCURACY_TICKS  RSTX_NRF52_US_TICKS(2U)
/** @brief The radioRxMeasurementTolerance bound this port declares, in radio
 *  ticks. */
#define RSTX_NRF52_RX_MEASUREMENT_TOLERANCE_TICKS RSTX_NRF52_US_TICKS(1U)

/* The rmarker calibration measured per part and PHY, in whole radio
 * ticks: the receive value the ADDRESS-anchored chain latency t_rx is
 * reported less, the transmit value what the port's transmit lead
 * leaves of the compare-to-PTA span. The port declares the placement
 * and measurement bounds above under its part's pair for the bound PHY,
 * and starts each RAL instance at that pair where its binding gives no
 * calibration of its own. The bcast sample's calibrated pair is held to
 * these at build time. */
/** @brief Measured phyRxRmarkerOffset, nRF52840, Bluetooth LE 1M. */
#define RSTX_NRF52_RMARKER_RX_NRF52840_BLE  169U
/** @brief Measured phyTxRmarkerOffset, nRF52840, Bluetooth LE 1M. */
#define RSTX_NRF52_RMARKER_TX_NRF52840_BLE  10U
/** @brief Measured phyRxRmarkerOffset, nRF52840, IEEE 802.15.4 250K. */
#define RSTX_NRF52_RMARKER_RX_NRF52840_IEEE 693U
/** @brief Measured phyTxRmarkerOffset, nRF52840, IEEE 802.15.4 250K. */
#define RSTX_NRF52_RMARKER_TX_NRF52840_IEEE 8U
/** @brief Measured phyRxRmarkerOffset, nRF52832, Bluetooth LE 1M. */
#define RSTX_NRF52_RMARKER_RX_NRF52832_BLE  170U
/** @brief Measured phyTxRmarkerOffset, nRF52832, Bluetooth LE 1M. */
#define RSTX_NRF52_RMARKER_TX_NRF52832_BLE  8U

/** @brief The measured phyRxRmarkerOffset of a part and PHY, as a
 *  constant expression: @p nrf52832 true on an nRF52832, which has the
 *  Bluetooth PHY alone, @p ieee true for IEEE 802.15.4. */
#define RSTX_NRF52_RMARKER_RX_MEASURED(ieee, nrf52832)                     \
	((nrf52832) ? RSTX_NRF52_RMARKER_RX_NRF52832_BLE                   \
	 : (ieee)   ? RSTX_NRF52_RMARKER_RX_NRF52840_IEEE                  \
		    : RSTX_NRF52_RMARKER_RX_NRF52840_BLE)
/** @brief The measured phyTxRmarkerOffset of a part and PHY, on the
 *  terms of RSTX_NRF52_RMARKER_RX_MEASURED. */
#define RSTX_NRF52_RMARKER_TX_MEASURED(ieee, nrf52832)                     \
	((nrf52832) ? RSTX_NRF52_RMARKER_TX_NRF52832_BLE                   \
	 : (ieee)   ? RSTX_NRF52_RMARKER_TX_NRF52840_IEEE                  \
		    : RSTX_NRF52_RMARKER_TX_NRF52840_BLE)
/** @brief The measured phyRxRmarkerOffset of the Bluetooth LE 1M PHY on
 *  a part, @p nrf52832 true on an nRF52832: what the Bluetooth port
 *  descriptor declares and rstx_nrf52_phy_rmarker_measured() answers for
 *  that PHY, so a host test of the one holds the other. */
#define RSTX_NRF52_BLE_RMARKER_RX(nrf52832)                                \
	RSTX_NRF52_RMARKER_RX_MEASURED(false, nrf52832)
/** @brief The measured phyTxRmarkerOffset of the Bluetooth LE 1M PHY, on
 *  the terms of RSTX_NRF52_BLE_RMARKER_RX. */
#define RSTX_NRF52_BLE_RMARKER_TX(nrf52832)                                \
	RSTX_NRF52_RMARKER_TX_MEASURED(false, nrf52832)
/** @brief The measured phyRxRmarkerOffset of the IEEE 802.15.4 PHY, on
 *  the terms of RSTX_NRF52_BLE_RMARKER_RX for the IEEE port descriptor. */
#define RSTX_NRF52_IEEE_RMARKER_RX(nrf52832)                               \
	RSTX_NRF52_RMARKER_RX_MEASURED(true, nrf52832)
/** @brief The measured phyTxRmarkerOffset of the IEEE 802.15.4 PHY, on
 *  the terms of RSTX_NRF52_IEEE_RMARKER_RX. */
#define RSTX_NRF52_IEEE_RMARKER_TX(nrf52832)                               \
	RSTX_NRF52_RMARKER_TX_MEASURED(true, nrf52832)

/* ------------------------------------------------------------------ */
/* IEEE 802.15.4 250K (2450 MHz O-QPSK)                                */
/* ------------------------------------------------------------------ */

/*
 * Shape constants of the IEEE 802.15.4 250K PHY, in on-air octets.
 *
 *   sync header : 4 zero preamble octets + 1 SFD octet (0xA7). There
 *                 is no access address at all - the SFD delimits, so
 *                 BALEN is 0 and EVENTS_ADDRESS anchors on the end of
 *                 the SFD rather than the end of an address.
 *   PHY header  : the PHR octet, a 7-bit Frame Length and a Reserved
 *                 bit (IEEE 802.15.4-2024 13.1.3.1, Figure 13-4). Per
 *                 the standard that length is the PSDU's, and the
 *                 PSDU ends with the 2-octet FCS, which is what
 *                 PCNF0.CRCINC=Include programs.
 */
/** @brief IEEE 802.15.4 sync header octets on air: 4 zero preamble octets
 *  and the SFD octet. */
#define RSTX_NRF52_IEEE_SYNC_OCTETS 5U
/** @brief IEEE 802.15.4 PHY header octets on air: the PHR octet. */
#define RSTX_NRF52_IEEE_HDR_OCTETS  1U
/** @brief IEEE 802.15.4 FCS octets, the PSDU's last two. */
#define RSTX_NRF52_IEEE_FCS_OCTETS  2U

/** The PHR as the RADIO stores it: the port programs it as a 7-bit
 * LENGTH field and a 1-bit S1 field, and the RADIO stores each of S0,
 * LENGTH and S1 as an octet of its own whatever its width on air. One
 * octet on air, two in RAM: the LENGTH octet, then the S1 octet. The
 * length is read through the LFLEN mask (rstx_nrf52_phy_len_field),
 * which keeps the Reserved bit out of it whichever of the two octets
 * the RADIO stores a received one in, an observation owed on the
 * part. */
#define RSTX_NRF52_IEEE_RAM_HDR_OCTETS 2U

/** The PHR's Frame Length counts the FCS that ends the PSDU on this PHY,
 * the MAC Footer (the port's `psdu_fcs_octets`). The FCS is no RSDU
 * octet: the radio computes it on transmit and checks the received one
 * (CRCSTATUS), and the port places none of it in buffer_data. */
#define RSTX_NRF52_IEEE_PSDU_FCS_OCTETS RSTX_NRF52_IEEE_FCS_OCTETS

/** PacketBuffer head reservation: the PHR as the RADIO stores it, its
 * Frame Length octet and its Reserved-bit octet. */
#define RSTX_NRF52_IEEE_PSDU_OFFSET RSTX_NRF52_IEEE_RAM_HDR_OCTETS

/**
 * The margin is everything besides the RSDU the RADIO places in
 * buffer_data: the stored PHR - its Frame Length octet and its
 * Reserved-bit octet - ahead of the RSDU, and the two octets the FCS
 * occupies on air behind the RSDU and a protected frame's MIC. In
 * 802.15.4 mode the RADIO writes, behind the stored PHR, as many octets
 * as the Frame Length it admits counts: the octets ahead of the FCS,
 * then a link-quality octet where the FCS begins; and where it
 * truncates a frame at PCNF1.MAXLEN, MAXLEN octets, the last two of
 * them the check field, as the buffer-overrun fixture measured. So a
 * buffer of RSDU plus bufferSpaceMargin affords a MAXLEN of its RSDU
 * bound and the FCS, and the RADIO writes nothing past it.
 */
#define RSTX_NRF52_IEEE_BUFFER_MARGIN                                    \
	(RSTX_NRF52_IEEE_PSDU_OFFSET + RSTX_NRF52_IEEE_PSDU_FCS_OCTETS)

/**
 * The longest Frame Length this PHY states. IEEE 802.15.4-2024 bounds
 * the PSDU at 127 octets for this PHY (phyMaxPacketSize, 12.3.2, Table
 * 12-2, printed page 601), the FCS among them.
 */
#define RSTX_NRF52_IEEE_MAX_PSDU 127U

/** `rsduMaxLength` on this PHY: the 127-octet PSDU less the 2-octet FCS
 * that ends it, which is no RSDU octet - 125. A protected RSDU is at most
 * 125 less the MIC (ral-overview.md "RSDU Length"). */
#define RSTX_NRF52_IEEE_RSDU_MAX                                         \
	(RSTX_NRF52_IEEE_MAX_PSDU - RSTX_NRF52_IEEE_PSDU_FCS_OCTETS)

/**
 * `phyMaxPacketSize` on the IEEE 802.15.4 PHY: 127, what Table 12-2
 * (printed page 601) gives the 2450 MHz O-QPSK PHY, the same figure as
 * its PSDU bound above.
 */
#define RSTX_NRF52_IEEE_MAX_PACKET_SIZE 127U

/** The widest PSDU and the widest PHY header shell as EasyDMA reads it
 * across the PHYs this port binds, which is what a frame this port
 * composes for itself has to fit together with the MIC behind it: the
 * sealed frame's storage is one area for the one operation a RAL holds,
 * sized here rather than per PHY so a build binding either descriptor is
 * the same object. Both PHYs store a two-octet shell; nrf52_phy.c holds
 * the IEEE one to this bound. */
#define RSTX_NRF52_TX_MAX_PSDU RSTX_NRF52_BLE_MAX_PSDU
/** @brief The widest PHY header shell as EasyDMA reads it, across the PHYs
 *  this port binds. */
#define RSTX_NRF52_TX_HDR_MAX  RSTX_NRF52_BLE_PSDU_OFFSET

/** The standard that defines each PHY, which the rules of a Bluetooth LE
 * binding are conditioned on and this port selects a PHY's measured
 * receive and transmit offsets by. One constant
 * per PHY, named by the PHY descriptor's `standard` and by the port
 * descriptor's `phy_standard`, so the descriptor a host suite can read
 * and the one the RAL reads cannot disagree. */
#define RSTX_NRF52_BLE_PHY_STANDARD  RSTX_RAL_PHY_STANDARD_BLUETOOTH
/** @brief The standard that defines the IEEE 802.15.4 250K PHY. */
#define RSTX_NRF52_IEEE_PHY_STANDARD RSTX_RAL_PHY_STANDARD_IEEE_802_15_4

/** Arm-to-PTA span: ramp-up + sync header + PHY header = 232 us. The
 * receive arm listens this far ahead of rx_min_at. */
#define RSTX_NRF52_IEEE_LEAD_TICKS                                       \
	(RSTX_NRF52_RAMPUP_FAST_TICKS +                                  \
	 (RSTX_NRF52_IEEE_SYNC_OCTETS + RSTX_NRF52_IEEE_HDR_OCTETS) *    \
		 RSTX_NRF52_OCTET_250K_TICKS)

/** Transmit lead for this PHY, on the rule and for the population the
 * Bluetooth one states: the measured TXEN-to-ADDRESS span plus the PHR's
 * airtime, rounded down to whole microseconds - 212 us, 497 ns under
 * the measured mean span. It is 20 us short of the nominal span because the
 * ADDRESS event comes that much sooner after TXEN than the nominal
 * ramp-up and sync header predict. A pin span cannot tell how much of
 * that is the sync header reaching the air sooner and how much the event
 * firing early against it; the lead is a lower bound either way, because
 * the antenna trails the event. */
#define RSTX_NRF52_IEEE_TX_LEAD_TICKS RSTX_NRF52_US_TICKS(212U)

/** The transmit path on this PHY, on the rule the Bluetooth one states
 * and measured on the same part and layouts: its slowest frame shapes
 * are the integrity code behind three octets fetched before the bit
 * counter starts here, authenticated or encrypted, which need within a
 * few ticks of each other - 128 us. */
#define RSTX_NRF52_IEEE_TX_PATH_TICKS RSTX_NRF52_US_TICKS(128U)

/** Port min_schedule_lead for this PHY: the longer of the receive arm's
 * 252 us and the transmit arm's 340 us, so 340 us. */
#define RSTX_NRF52_IEEE_SCHEDULE_LEAD                                     \
	RSTX_NRF52_LEAD_MAX(RSTX_NRF52_IEEE_LEAD_TICKS +                   \
				    RSTX_NRF52_ARM_MARGIN_TICKS,           \
			    RSTX_NRF52_IEEE_TX_LEAD_TICKS +                \
				    RSTX_NRF52_IEEE_TX_PATH_TICKS)

/** Port pta_air_lead for this PHY: the preamble, the SFD and the PHR
 * that precede the PSDU on air, 192 us, and nothing else. */
#define RSTX_NRF52_IEEE_PTA_AIR_LEAD                                     \
	((RSTX_NRF52_IEEE_SYNC_OCTETS + RSTX_NRF52_IEEE_HDR_OCTETS) *    \
	 RSTX_NRF52_OCTET_250K_TICKS)

/** IEEE 802.15.4 2450 MHz channel plan: 11..26 at 2405 + 5(k-11) MHz
 * (802.15.4-2024, 11.1.3.3, printed page 565).
 *
 * Default 25 = 2475 MHz: still at the top of the band and clear of the
 * 2.4 GHz Wi-Fi centers, and deliberately NOT 26, which is what
 * everything else in this band defaults to - testbeds, other
 * synchronous-transmission stacks, ZigBee deployments. This PHY has no
 * access address to tell deployments apart, since the standard fixes
 * the SFD at 0xA7 for everyone, so the channel is the only separator
 * there is and a colliding default puts foreign frames with a valid FCS
 * into a ReadySTX receiver. A network that WANTS channel 26 sets it
 * through phyCurrentChannelInfo; nothing here prevents that. */
#define RSTX_NRF52_IEEE_CHANNEL_MIN     11U
/** @brief Highest IEEE 802.15.4 channel of the plan. */
#define RSTX_NRF52_IEEE_CHANNEL_MAX     26U
/** @brief IEEE 802.15.4 channel the descriptor starts on, 25 (2475 MHz). */
#define RSTX_NRF52_IEEE_CHANNEL_DEFAULT 25U

/** Detection interval: the same rounding rule as Bluetooth's, over a
 * sync header of 160 us (4 preamble octets plus the SFD). */
#define RSTX_NRF52_IEEE_DETECT_TICKS RSTX_NRF52_US_TICKS(200U)

/* ------------------------------------------------------------------ */
/* Channel plans                                                       */
/* ------------------------------------------------------------------ */

/** Channel-plan kinds a PHY descriptor can select. */
enum rstx_nrf52_chmap {
	/** Bluetooth channel plan (Core specification): the
	 * general-purpose channels 0..36 the data physical channel uses,
	 * at 2404 + 2k MHz (0..10) and 2428 + 2(k-11) MHz (11..36); the
	 * primary advertising channels are outside the plan this binding
	 * accepts. The whitening IV is the channel index itself. */
	RSTX_NRF52_CHMAP_BLE = 0,
	/** IEEE 802.15.4 2450 MHz plan: channels 11..26 at
	 * 2405 + 5(k-11) MHz. No whitening, hence no IV. */
	RSTX_NRF52_CHMAP_IEEE = 1,
};

/**
 * The parameters of one PHY, as its own standard defines them. Adding
 * a PHY means adding a descriptor plus the port descriptor that names
 * it - never a runtime branch in the arm path.
 *
 * Timing fields are radio ticks at RSTX_NRF52_TICK_FREQ_HZ and are
 * nominal: silicon residuals are the rmarker calibration attributes,
 * which the port applies on top.
 */
struct rstx_nrf52_phy {
	/** RADIO MODE register value (nrf_radio_mode_t). */
	uint8_t mode;

	/* Packet configuration (PCNF0/PCNF1). */
	uint8_t lflen;    /**< LENGTH field width in bits. */
	uint8_t s0len;    /**< S0 field width in octets. */
	uint8_t s1len;    /**< S1 field width in bits: a header bit after
			   *   the LENGTH field that is not the length's
			   *   (802.15.4's Reserved bit); 0 = none. */
	uint8_t balen;    /**< Base-address octets; on air balen + 1.
			   *   0 = the PHY has no access address (its SFD
			   *   delimits) and the port leaves BASE0/PREFIX0
			   *   alone. */
	uint8_t plen;     /**< PCNF0.PLEN (nrf_radio_preamble_length_t). */
	bool big_endian;  /**< PCNF1.ENDIAN: on-air bit order of the shell. */
	bool whiteen;     /**< PCNF1.WHITEEN; false = no whitening IV. */

	/*
	 * PHY header: hdr_octets are the octets on air between the end of
	 * the sync header and the start of the PSDU, which is what the
	 * bit counter and the header airtime count. ram_hdr_octets are
	 * the same fields as EasyDMA stores them, the PacketBuffer head
	 * reservation: one octet per field present, S0 then LENGTH then
	 * S1, whatever each field's width on air - so a PHR of one octet
	 * programmed as a LENGTH and an S1 field is two octets in RAM. The
	 * port writes them there before a TX (rstx_nrf52_phy_hdr_encode);
	 * s0_value is the fixed S0 octet where the PHY has one, and
	 * s0_short is the one a frame whose length field is below
	 * s0_min_length takes.
	 *
	 * They differ on Bluetooth because the standard bounds the LLID
	 * that carries an L2CAP message from below: an LL Data PDU under
	 * LLID 0b10 may not have Length 0 and should not have one below
	 * 4, and the kind that may is LLID 0b01, whose Length 0 case is
	 * the Empty PDU. The RAL accepts every RSDU length from zero, so
	 * the choice is made here per transmission, from the Length the
	 * frame airs, rather than refused at intake.
	 */
	/** PHY header octets on air between the sync header and the PSDU. */
	uint8_t hdr_octets;
	/** The PHY header as EasyDMA stores it: the PacketBuffer head
	 *  reservation, in octets. */
	uint8_t ram_hdr_octets;
	/** The fixed S0 octet, where the PHY has one. */
	uint8_t s0_value;
	/** The S0 octet of a frame whose length field is below
	 *  s0_min_length. */
	uint8_t s0_short;
	uint8_t s0_min_length; /**< First length field value s0_value
				*   airs under. */
	/** The S0 bits a received frame is refused for: the Bluetooth CP
	 *  field (RSTX_NRF52_BLE_HDR_CP); 0 on a PHY with no S0 octet. */
	uint8_t s0_refused;

	/* CRC (the checksum never covers the sync header). */
	uint8_t crc_len;    /**< CRC octets. */
	uint8_t crc_addr_mode; /**< CRCCNF.SKIPADDR (nrf_radio_crc_addr_t). */
	bool crc_in_length; /**< PCNF0.CRCINC: the on-air LENGTH octet
			     *   counts the CRC octets (802.15.4 PHR). */
	/** Octets of the CRC the length field counts (the 802.15.4 FCS,
	 *  the MAC Footer), which crc_in_length programs PCNF0.CRCINC from;
	 *  the port descriptor publishes the same constant as
	 *  `psdu_fcs_octets`. None of them is an RSDU octet, and the RADIO
	 *  stores none of them. */
	uint8_t psdu_fcs_octets;
	uint32_t crc_poly;  /**< CRCPOLY register value. */
	uint32_t crc_init;  /**< CRCINIT register value. */

	/* Access address: BASE0 plus the PREFIX0 octet (balen > 0). */
	/** BASE0 register value. */
	uint32_t base0;
	/** PREFIX0 octet, the access address's most significant octet. */
	uint8_t prefix0;
	/** RADIO.SFD value, or 0 where the PHY has no SFD register
	 *  meaning (the port then leaves the register alone). */
	uint32_t sfd;

	/**
	 * Octets EasyDMA writes AFTER the octets the received length
	 * field counts: PacketBuffer tailroom the port must keep free
	 * beyond them. 0 on both PHYs this port binds: the link-quality
	 * octet the radio writes in 802.15.4 mode lands where the FCS
	 * begins (nRF52840 PS "Receive sequence", and nrf_802154_core.c
	 * reads it at data[data[0] - 1]), in the two octets the FCS
	 * occupies and bufferSpaceMargin funds.
	 */
	uint8_t rx_tail_octets;

	/*
	 * Airtime and lead. The receive CC fires rampup + sync header +
	 * PHY header ticks before rx_min_at and the transmit CC
	 * tx_lead_ticks before tx_at, so on both paths the instant named
	 * is the RSDU's start on air and not the sync header's - the
	 * anchor conversion, expressed per PHY.
	 */
	uint16_t octet_ticks;         /**< Air time of one PSDU octet. The
				       *   two airtimes below are multiples
				       *   of it, and the frame-end and
				       *   arrival arithmetic count by it. */
	uint16_t rampup_ticks;        /**< TXEN/RXEN to READY. */
	uint16_t preamble_addr_ticks; /**< Preamble + access address or SFD. */
	uint16_t hdr_air_ticks;       /**< PHY-header air (hdr_octets). */
	uint16_t tx_lead_ticks;       /**< Transmit compare to the PTA at
				       *   the antenna, lower bound. */
	uint16_t detect_ticks;        /**< Detection interval, PHY part. */

	/* Limits and channel plan. */
	uint16_t rsdu_max_length; /**< The longest length field the
				       *   PHY states in a frame of this
				       *   binding: rsduMaxLength and the
				       *   FCS octets the field counts. */
	/** `phyMaxPacketSize`, the value the standard defining the PHY
	 *  gives it; the port descriptor serves the same constant. */
	uint16_t phy_max_packet_size;
	/** Lowest channel number the PHY's profile accepts. */
	uint16_t channel_min;
	/** Highest channel number the PHY's profile accepts. */
	uint16_t channel_max;
	/** Channel the PHY starts on. */
	uint16_t default_channel;
	/** The standard that defines this PHY, which the rules of a
	 *  Bluetooth LE binding are conditioned on; `phyCurrentCode`'s
	 *  zero does not depend on it. The port
	 *  descriptor beside this one publishes the same value as
	 *  `phy_standard`, both from the per-PHY constant below, so the
	 *  two cannot drift; this copy is the one a host suite can read. */
	enum rstx_ral_phy_standard standard;
	uint8_t chmap; /**< enum rstx_nrf52_chmap. */
};

/**
 * @brief Arm-to-PTA span of a PHY, in radio ticks.
 *
 * Arm-to-PTA span of a PHY: the lead the receive CC fires before
 * rx_min_at, so the radio is listening when an RSDU the window names
 * can begin. The port's min_schedule_lead is the longer of this plus the
 * arm margin and the transmit lead plus the PHY's transmit path,
 * expressed for the bound PHY as a compile-time constant
 * (RSTX_NRF52_BLE_SCHEDULE_LEAD / _IEEE_), so it covers both arms.
 *
 * @param phy The PHY descriptor.
 * @return rampup_ticks + preamble_addr_ticks + hdr_air_ticks.
 */
static inline uint32_t rstx_nrf52_phy_lead(const struct rstx_nrf52_phy *phy)
{
	return (uint32_t)phy->rampup_ticks + phy->preamble_addr_ticks +
	       phy->hdr_air_ticks;
}

/**
 * @brief Transmit lead of a PHY, in radio ticks.
 *
 * Transmit lead of a PHY: how far ahead of tx_at the transmit CC fires
 * before the client's phyTxRmarkerOffset is added. A lower bound of the
 * compare-to-PTA span on the population the constants above were
 * measured on, rather than the nominal span above, so the offset left
 * to calibrate there is not negative.
 *
 * @param phy The PHY descriptor.
 * @return The descriptor's tx_lead_ticks.
 */
static inline uint32_t rstx_nrf52_phy_tx_lead(const struct rstx_nrf52_phy *phy)
{
	return phy->tx_lead_ticks;
}

/**
 * How far before the receive arm's entry sample a window's extended
 * time starts. The PTA a reception determines is its ADDRESS capture,
 * which follows the arm, plus the PHY header's airtime less
 * phyRxRmarkerOffset, a 32-bit count, so nothing a reception judges
 * lies further than this before the sample.
 */
#define RSTX_NRF52_PHY_WINDOW_BACK_TICKS ((uint64_t)1 << 32)

/**
 * A receive window in time extended from the arm. Every instant a
 * reception judges - the arm's sample, the PTA it determines, its
 * END capture, the counter at a cut - is placed by its distance from
 * `origin`, which the arm puts ahead of all of them, so a distance
 * is exact for any instant less than 2^64 ticks past the origin:
 * over 36,000 years at the port's 16 MHz, which no reception
 * outlives. The window's own edges are distances from the same
 * origin, and so are the deadlines hung from its end, each exact
 * however far past 2^64 ticks it lies (struct rstx_nrf52_ticks):
 *
 *  - `min` is rx_min_at's, exact because intake admits rx_min_at at
 *    most half a period after the sample it takes, and the arm
 *    samples after intake;
 *  - `max` is the window's END: the first instant at or after rx_min_at
 *    carrying rx_max_at's value, `min` increased by (rx_max_at -
 *    rx_min_at) modulo 2^64. Every span is a window, the zero span
 *    included, and one ending 2^64 or more ticks past the origin ends
 *    there, at its whole distance.
 *
 * Ordering captures and deadlines by these distances rather than by
 * signed differences of counter values is what lets a window end, and
 * a deadline hung from it, lie half a period or more ahead: a signed
 * difference reads such an instant as already gone.
 */
struct rstx_nrf52_phy_window {
	/** The instant every distance of the window is measured from. */
	uint64_t origin;
	/** rx_min_at, as its distance from `origin`. */
	uint64_t min;
	/** The window's end, as its distance from `origin`. */
	struct rstx_nrf52_ticks max;
};

/**
 * @brief The window a receive arm declares.
 *
 * The window a receive arm declares, from its entry sample `now`.
 *
 * @param now The receive arm's entry sample of the radio counter.
 * @param rx_min_at The window's start, as the client named it.
 * @param rx_max_at The window's end, as the client named it.
 * @return The window: its origin RSTX_NRF52_PHY_WINDOW_BACK_TICKS before `now`,
 *         and its edges as distances from that origin.
 */
static inline struct rstx_nrf52_phy_window
rstx_nrf52_phy_window(uint64_t now, uint64_t rx_min_at, uint64_t rx_max_at)
{
	struct rstx_nrf52_phy_window w;

	w.origin = now - RSTX_NRF52_PHY_WINDOW_BACK_TICKS;
	w.min = rx_min_at - w.origin;
	w.max = rstx_nrf52_ticks_add(rstx_nrf52_ticks_of(w.min),
				     rx_max_at - rx_min_at);
	return w;
}

/**
 * @brief Ticks from a sample to the detection deadline of a scan = false
 *        reception.
 *
 * Ticks from `now` to the detection deadline of a scan = false RX,
 * whose anchor is rx_min_at: the deadline is
 * rx_min_at + (detect_ticks + (rx_max_at - rx_min_at)), which is the
 * window's end increased by detect_ticks. The window span reaches the
 * deadline through the window's end and must not be added again -
 * doing so charges the client's uncertainty twice and, for a
 * whole-slot discovery window, lands the deadline a slot past the slot
 * it bounds.
 *
 * A window whose end has already passed at this sample contributes
 * nothing, the deadline being then the bare detection interval from
 * now, so the arithmetic is defined over every sample; the arm passes
 * none such, since it rejects a reception whose compare it cannot arm
 * ahead of the counter.
 *
 * A frame is detected at its PTA as the reception determines it, which
 * is phyRxRmarkerOffset before the radio's capture places it, so a frame
 * determined at the interval's end is captured that offset after it:
 * the deadline waits the offset out, as the interval the RAL serves as
 * phyDetectionInterval counts it.
 *
 * @param phy The PHY descriptor, read for detect_ticks.
 * @param w The receive window.
 * @param now The sample of the radio counter.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @return The window's span left after `now`, 0 where its end has passed, plus
 *         detect_ticks and `rx_offset`, exact.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_phy_detect_dt(const struct rstx_nrf52_phy *phy,
			 const struct rstx_nrf52_phy_window *w, uint64_t now,
			 uint32_t rx_offset)
{
	uint64_t pos = now - w->origin;
	struct rstx_nrf52_ticks dt =
		rstx_nrf52_ticks_add(rstx_nrf52_deadline_remain(w->max, pos),
				     phy->detect_ticks);

	return rstx_nrf52_ticks_add(dt, rx_offset);
}

/**
 * @brief Whether a frame was detected after the detection interval ended.
 *
 * Whether a frame detected at `t_detect` was detected after the
 * detection interval of a scan = FALSE reception ended: the window's end
 * increased by `detect_ticks`, the PHY-characteristic part, which is
 * where rstx_nrf52_phy_detect_dt places the deadline. The interval is
 * closed at its end, so a frame detected exactly there is detected
 * within it. The deadline's compare fires at the interval's end and its
 * report follows by the handoff to the work item, so a frame can be
 * detected after the interval and before the deadline is reported;
 * judged on its own instant, it is no frame detected within the
 * interval, and the reception ends ERROR_DETECTION_TIMEOUT as it would
 * had the deadline been reported first. The end is placed at its
 * whole distance, as the window's own end is.
 *
 * @param w The receive window.
 * @param t_detect The instant the frame was detected, in radio ticks.
 * @param detect_ticks The detection interval's PHY-characteristic part, in
 *                     ticks.
 * @return True where `t_detect` lies past the window's end increased by
 *         `detect_ticks`.
 */
static inline bool
rstx_nrf52_phy_detect_past_interval(const struct rstx_nrf52_phy_window *w,
				    uint64_t t_detect, uint64_t detect_ticks)
{
	return rstx_nrf52_ticks_past(t_detect - w->origin,
				     rstx_nrf52_ticks_add(w->max,
							  detect_ticks));
}

/**
 * @brief Whether a locked frame was detected after a scan = FALSE
 *        reception's detection interval ended.
 *
 * Judged on the instant the frame is detected, which is its PTA as the
 * reception determines it: `t_rx`, the ADDRESS capture moved by the PHY
 * header's airtime and corrected by phyRxRmarkerOffset, the one
 * determination every comparison of the reception is made at. The
 * detection deadline waits the offset out (rstx_nrf52_phy_detect_dt), so
 * every frame this judges inside the interval is captured before it.
 *
 * @param phy The PHY descriptor, read for detect_ticks.
 * @param w The receive window.
 * @param t_rx The PTA the reception determined, in radio ticks.
 * @return True where `t_rx` lies past the detection interval's end.
 */
static inline bool
rstx_nrf52_phy_lock_detected_late(const struct rstx_nrf52_phy *phy,
				  const struct rstx_nrf52_phy_window *w,
				  uint64_t t_rx)
{
	return rstx_nrf52_phy_detect_past_interval(w, t_rx, phy->detect_ticks);
}

/**
 * @brief The instant a locked reception's frame deadline is measured from.
 *
 * Which instant a locked reception's frame deadline is measured from,
 * as its distance from the window's origin: rx_max_at, the instant the
 * Description sentence names, with scan set or not - the window's end.
 * Every judgement of the deadline - at the frame lock and on the END
 * capture - takes its anchor from here, so they cannot disagree about
 * which instant they bound.
 *
 * @param w The receive window.
 * @return The window's end, as its distance from the window's origin.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_phy_frame_anchor(const struct rstx_nrf52_phy_window *w)
{
	return w->max;
}

/**
 * @brief The frame deadline of a locked reception.
 *
 * The frame deadline of a locked reception as its distance from the
 * window's origin: the anchor above increased by frame_timeout, added
 * unwrapped and exact past 2^64 ticks, where frame_timeout is an
 * interval the RAL admits over the whole of RalInstant's range and 0
 * means the client asked for no deadline at all.
 *
 * @param w The receive window.
 * @param frame_timeout The client's frame timeout, in ticks; 0 asks for no
 *                      deadline.
 * @return The anchor increased by `frame_timeout`, as a distance from the
 *         window's origin, exact.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_phy_frame_deadline(const struct rstx_nrf52_phy_window *w,
			      uint64_t frame_timeout)
{
	return rstx_nrf52_ticks_add(rstx_nrf52_phy_frame_anchor(w),
				    frame_timeout);
}

/**
 * @brief The frame deadline of a locked reception, where the part's
 *        captures place it.
 *
 * The frame deadline of a locked reception as the radio's captures place
 * it: the deadline above increased by phyRxRmarkerOffset, exact. The
 * deadline bounds where the PPDU ends on air, and the port locates that
 * end as it locates the PTA (nrf52_rx_pta), from the part's capture less
 * phyRxRmarkerOffset, since the capture of the frame's end lags it by the
 * same receive chain as the capture its PTA is located from. So a PPDU
 * ending on air at the deadline is captured that offset after it, and
 * every judgement of a capture or a sample against the deadline -
 * at the frame lock, on the END capture and for the octets announced -
 * compares it with this instant: the END capture less the offset
 * against rx_max_at increased by frame_timeout, read without a
 * subtraction that could pass below the window's origin. A PPDU whose PTA
 * lies at rx_max_at and whose part after the PTA lasts frame_timeout is
 * received within its interval.
 *
 * @param w The receive window.
 * @param frame_timeout The client's frame timeout, in ticks.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @return The frame deadline increased by `rx_offset`, as a distance from
 *         the window's origin, exact.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_phy_frame_deadline_captured(const struct rstx_nrf52_phy_window *w,
				       uint64_t frame_timeout,
				       uint32_t rx_offset)
{
	return rstx_nrf52_ticks_add(rstx_nrf52_phy_frame_deadline(w,
								  frame_timeout),
				    rx_offset);
}

/**
 * @brief Ticks from a sample to the frame deadline of a locked reception.
 *
 * Ticks from `now` to the frame deadline of a locked reception, where
 * the part's captures place it (rstx_nrf52_phy_frame_deadline_captured),
 * which is what the deadline compare is armed for: a frame unfinished at
 * the sample ends on air after the sample less phyRxRmarkerOffset.
 * Sampled at the frame lock, which may be past the deadline itself,
 * since a client is free to pass a frame_timeout shorter than the
 * frame it then hears. A deadline already reached returns 0, and
 * the lock reads 0 as a deadline spent: the reception concludes
 * ERROR_FRAME_TIMEOUT there, the deadline applying after successful
 * frame detection.
 *
 * This is not a PHY property - no field of the descriptor appears in
 * it - and it lives here because the port's arithmetic is what the
 * host test can execute, and this is arithmetic the port must not get
 * wrong twice.
 *
 * @param w The receive window.
 * @param now The sample of the radio counter, taken at the frame lock.
 * @param frame_timeout The client's frame timeout, in ticks.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @return The ticks left to the deadline, or 0 where it is already reached.
 */
static inline struct rstx_nrf52_ticks
rstx_nrf52_phy_frame_dt(const struct rstx_nrf52_phy_window *w, uint64_t now,
			uint64_t frame_timeout, uint32_t rx_offset)
{
	return rstx_nrf52_deadline_remain(
		rstx_nrf52_phy_frame_deadline_captured(w, frame_timeout,
						       rx_offset),
		now - w->origin);
}

/**
 * @brief Whether a locked reception's END capture landed past its frame
 *        deadline.
 *
 * Whether a locked reception's END capture landed past the frame
 * deadline, anchor + frame_timeout (rstx_nrf52_phy_frame_deadline),
 * judged on the exact capture less phyRxRmarkerOffset, which is where
 * the frame ended on air: the capture is compared with the deadline
 * increased by the offset (rstx_nrf52_phy_frame_deadline_captured), the
 * instant the frame deadline compare is armed for
 * (rstx_nrf52_phy_frame_dt). Both place the
 * capture and the deadline by their distances from the window's origin,
 * so a frame cannot be admitted by one rule at the lock and condemned
 * by the other at its end. The edge is inclusive on the conforming
 * side: a frame ending exactly at the deadline spent exactly its
 * budget, the frame_timeout interval being closed at its end. Callers
 * gate on frame_timeout > 0, since 0 means "no deadline".
 *
 * @param w The receive window.
 * @param t_end The END capture, in radio ticks.
 * @param frame_timeout The client's frame timeout, in ticks; callers pass a
 *                      nonzero one.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @return True where `t_end` less `rx_offset` lies past the deadline; false
 *         where it lies at or before it.
 */
static inline bool
rstx_nrf52_phy_end_past_deadline(const struct rstx_nrf52_phy_window *w,
				 uint64_t t_end, uint64_t frame_timeout,
				 uint32_t rx_offset)
{
	return rstx_nrf52_ticks_past(t_end - w->origin,
				     rstx_nrf52_phy_frame_deadline_captured(
					     w, frame_timeout, rx_offset));
}

/*
 * How late the port's detection deadline can conclude, past the nominal
 * rx_max_at + detect_ticks. The deadline runs on the radio TIMER's
 * deadline compare, armed at the deadline's own radio tick
 * (rstx_nrf52_timer_arm_deadline in nrf52_private.h), so the compare
 * fires at the deadline and nothing of the kernel's timeout list lies on
 * its path: no conversion to kernel ticks, no announcement to wait for,
 * and no compare the kernel's RTC driver moves. A deadline the counter
 * reaches before its write holds is reported once the counter is there
 * and not before (rstx_nrf52_timer_reached in nrf52_bridge.h), so it is
 * never early either. The compare stops the radio through PPI at its
 * own radio tick (nrf52_deadline_arm in nrf52_port.c), so detection and
 * listening both end there whatever the system work queue holds; a
 * frame the radio captures disarms that stop in hardware, and one
 * captured within a PHY header's airtime ahead of the compare, detected
 * after the interval, is cut by the RADIO interrupt that judges it.
 * What follows the compare is the handoff - the TIMER interrupt, at the
 * RADIO's priority, to the k_work item that concludes the reception
 * with its end event - which phyDetectionInterval does not bound and the
 * served interval does not carry. The served interval exceeds the
 * compare by the slack, RSTX_NRF52_DETECT_SLACK_TICKS, the time the
 * RADIO interrupt is allowed for cutting a frame captured within a PHY
 * header's airtime ahead of the compare: 25 us, the longest cut measured
 * after the capture that raised it, 21.375 us on either part and PHY,
 * with 3.625 us of margin, and the slack is widened if a part exceeds
 * it. An application
 * that keeps the system workqueue busy delays the end event, and not
 * the radio's stop.
 *
 * What follows the end event - Core's handling, the layer above's
 * request, Core's issue and the RAL's intake up to its sample - is the
 * issue path the port's Core binding budgets on its own
 * (RSTX_NRF52_ISSUE_PATH_TICKS below), which Core counts after the
 * conclusion this interval bounds. Both are owed, since each is read
 * alone: this interval bounds the moment the radio stops listening, and
 * the issue path is Core's from any conclusion, measured from a frame's
 * RADIO END and so carrying a frame's handoff to its end event. Core
 * reserves the handoff after an empty window in the same budget, and
 * the derivation the budget is held to reads that path too, from the
 * radio's stop at the deadline compare through to the next command's
 * sample.
 *
 * The slack is served as part of rx_detect_ticks rather than hidden in
 * the port, because an upper layer that bounds a slot by this deadline
 * has to place the next action AFTER the worst case, not after the
 * nominal one: sizing the slot tail against the nominal value is
 * exactly one lead too tight, and shows as a follower that scans every
 * SECOND timeframe because its next window loses the race at RAL
 * intake.
 */

/**
 * @brief The detection deadline's slack, in radio ticks: the RADIO
 * interrupt's allowance for cutting a late-band frame (25 us).
 */
#define RSTX_NRF52_DETECT_SLACK_TICKS RSTX_NRF52_US_TICKS(25U)

/**
 * The issue path the port's Core binding declares: a budget no shorter
 * than the longest interval from the conclusion of an action - for a
 * reception that detects no frame, the moment its radio stops listening
 * - to the RAL's sample of radio time at the intake of the command Core
 * issues for the action after it, apart from what the layer above takes
 * between the end event's delivery and its request - the radio ISR, the
 * work item, the RAL's conclusion and Core's end handling up to that
 * delivery, and Core's intake of the request, its issue and the RAL's
 * intake up to its sample. One budget per protection, the same on
 * Bluetooth LE 1M and IEEE 802.15.4 and on both parts; the values stand
 * in the two definitions below alone, which a raise is the only edit to.
 *
 * A budget holds while it is no shorter than the derivation it is held
 * to, read on the bench at the end of every phase; how that derivation is
 * read, its terms, its margin and how a budget it exceeds is raised are
 * stated by the decision and the requirement row the span below names,
 * and the last reading is the record it names.
 *
 * Hopping and the log are in no derivation as terms of their own: the
 * images measured hop and log as the shipped images can, so what they
 * add is in the share they read. A layer above writes `coreChannelMap` at
 * run time, and Core then writes the channel of every action inside this
 * path, which is why hopping images are among those measured on both
 * PHYs, open and protected. The placement term is one because the
 * module's functions are 16-octet aligned while the kernel and the C
 * library code this path runs move with whatever is linked before them,
 * and that moves the path on either part's instruction cache; the share
 * of an image is read at one placement, and the term, a bound on how far
 * the pad sweep moves the share rather than its measured size, covers
 * every other. The system-clock interrupt is a term of its own because
 * the kernel's RTC1 interrupt may preempt the work item anywhere on this
 * path, so the clean share leaves out the costs the derivation's test
 * attributes to an interrupt, and the term adds the longest of them,
 * however many interrupts coincide in it.
 */

/** The issue path's budget on an unprotected image, either PHY, either
 * part. */
#define RSTX_NRF52_OPEN_ISSUE_PATH_TICKS RSTX_NRF52_US_TICKS(750U)
/** The issue path's budget on a protected image, either PHY, either
 * part. */
#define RSTX_NRF52_SEC_ISSUE_PATH_TICKS RSTX_NRF52_US_TICKS(900U)

/** The budget of the image built for `ieee` and `protected`, each 0 or 1:
 * what the port's Core binding declares as `issue_path_ticks`
 * (platform/nrf52/nrf52_port.c). The budget is the protection's on
 * either PHY, so `ieee` selects nothing; the port names both, as the
 * derivation is read per PHY and protection. */
/**
 * @param ieee 1 for the IEEE 802.15.4 PHY, 0 for Bluetooth LE 1M.
 * @param protected 1 for a protected image, 0 otherwise.
 */
#define RSTX_NRF52_ISSUE_PATH_TICKS(ieee, protected) \
	((protected) ? RSTX_NRF52_SEC_ISSUE_PATH_TICKS : \
		       RSTX_NRF52_OPEN_ISSUE_PATH_TICKS)

/**
 * @brief Whether a reception's PTA fell later than its window.
 *
 * Whether a reception's PTA fell later than the window the client
 * declared: past the window's end, the first instant at or after
 * rx_min_at carrying rx_max_at (struct rstx_nrf52_phy_window). The
 * upper edge is inclusive - a PTA exactly at the end is inside the
 * window.
 *
 * "After successful frame detection, if PTA is not detected by the time
 * expressed by rx_max_at" is this judgement, with scan set or not. The
 * radio detects a frame at its ADDRESS capture, one PHY header's
 * airtime ahead of the PTA that capture locates, so the port makes the
 * judgement there, on the determination it reports as t_rx: a frame
 * detected while its PTA is still ahead can have that PTA fall past the
 * window's end, and such a reception concludes ERROR_PTA_TIMEOUT at the
 * capture rather than running on (rstx_nrf52_phy_end_status).
 *
 * Not a PHY property - no descriptor field appears in it - and here
 * for the same reason as the deadline helpers above: it is arithmetic
 * a host test can execute.
 *
 * @param w The receive window.
 * @param t_rx The PTA the reception determined, in radio ticks.
 * @return True where `t_rx` lies past the window's end.
 */
static inline bool
rstx_nrf52_phy_pta_past_window(const struct rstx_nrf52_phy_window *w,
			       uint64_t t_rx)
{
	return rstx_nrf52_ticks_past(t_rx - w->origin, w->max);
}

/**
 * @brief Whether a reception's PTA fell earlier than its window.
 *
 * Whether a reception's PTA fell earlier than the window the client
 * declared - the lower edge's twin of the judgement above, inclusive at
 * rx_min_at (a PTA exactly there is inside the window). Both judgements
 * place the PTA by its distance from the window's origin, and the
 * window's end is never below its start, so no PTA is both.
 *
 * The band is real: the radio listens ahead of rx_min_at by the PHY
 * lead, a scan as any reception, and can lock on a shortened preamble,
 * so a frame whose PTA precedes the window is one this receiver can
 * lock.
 *
 * @param w The receive window.
 * @param t_rx The PTA the reception determined, in radio ticks.
 * @return True where `t_rx` lies before rx_min_at.
 */
static inline bool
rstx_nrf52_phy_pta_ahead_of_window(const struct rstx_nrf52_phy_window *w,
				   uint64_t t_rx)
{
	return t_rx - w->origin < w->min;
}

/**
 * @brief Whether the ADDRESS capture disregards the reception it locates.
 *
 * Whether the ADDRESS capture disregards the reception it locates: the
 * PTA precedes rx_min_at. Such a PPDU is not a detected frame of this
 * command, with scan set or not: the port takes the radio off it
 * without reporting it, puts the radio back to listening and leaves the
 * detection deadline armed, so the window stays open for a frame inside
 * it. A PTA past the window's end is not disregarded but concludes
 * ERROR_PTA_TIMEOUT (rstx_nrf52_phy_pta_past_window).
 *
 * @param w The receive window.
 * @param t_rx The PTA the capture locates, in radio ticks.
 * @return True where the PTA precedes rx_min_at.
 */
static inline bool
rstx_nrf52_phy_lock_disregards(const struct rstx_nrf52_phy_window *w,
			       uint64_t t_rx)
{
	return rstx_nrf52_phy_pta_ahead_of_window(w, t_rx);
}

/**
 * @brief Where a reception's frame ends on air.
 *
 * Where a reception's frame ends on air, which is what its frame
 * deadline is judged against. The END capture is where the radio
 * stopped, and for a frame the buffer could hold that is where the
 * frame ended. For one it could not - a decoded length above what the
 * programmed MAXLEN admits (rstx_nrf52_phy_rx_admitted) - the radio
 * stops after the octets it stored and their check field, while the
 * frame the transmitter sent runs on to the length its header
 * announced: that is where the PPDU ends, counted from the ADDRESS
 * capture across the PHY header, the octets the length field announced
 * and the check field behind them where the field does not count it.
 * Counted from the ADDRESS capture, that end carries the ADDRESS
 * capture's latency and not the residual by which the END capture lags
 * more - 0 to 4 ticks on IEEE 802.15.4, within a tick on Bluetooth LE
 * 1M - so it can stand that residual ahead of the END
 * capture the same frame arriving whole gives, the residual to within
 * which the deadline's edge holds on the part for every frame.
 * Raw like the END capture it stands in for: phyRxRmarkerOffset enters
 * through the deadline it is compared with
 * (rstx_nrf52_phy_frame_deadline_captured), as it does for the capture.
 *
 * @param phy The PHY descriptor.
 * @param t_end The END capture, in radio ticks.
 * @param t_address The ADDRESS capture, in radio ticks.
 * @param rsdu_length The decoded length field.
 * @param room The longest length field the reception admits whole
 *             (rstx_nrf52_phy_rx_admitted()).
 * @return `t_end` where `rsdu_length` is at most `room`, otherwise the end of
 *         the PPDU the length field announced, counted from `t_address`.
 */
static inline uint64_t rstx_nrf52_phy_frame_end(const struct rstx_nrf52_phy *phy,
						uint64_t t_end,
						uint64_t t_address,
						uint16_t rsdu_length,
						uint16_t room)
{
	if (rsdu_length <= room) {
		return t_end;
	}
	return t_address + phy->hdr_air_ticks +
	       ((uint64_t)rsdu_length +
		(phy->crc_in_length ? 0U : phy->crc_len)) * phy->octet_ticks;
}

/**
 * @brief Whether the END capture leaves a reception to its frame deadline.
 *
 * Whether the END capture concludes a reception or leaves it to the frame
 * deadline. A frame the length field announces past its deadline is timed
 * out, and where the radio stopped short of that deadline - a truncated
 * reception - the deadline has not yet come when END is judged: the
 * status is settled at the deadline and emitted after it, never before,
 * which is what the timer armed at the lock already does.
 *
 * @param status The status the END capture's judgement reached.
 * @param deadline_reached_at_end Whether the END capture itself lies past the
 *                                frame deadline.
 * @return True where `status` is ERROR_FRAME_TIMEOUT and the deadline had not
 *         come at the END capture.
 */
static inline bool rstx_nrf52_phy_end_waits_for_the_deadline(
	enum rstx_ral_status status, bool deadline_reached_at_end)
{
	return status == RSTX_RAL_ERROR_FRAME_TIMEOUT &&
	       !deadline_reached_at_end;
}

/**
 * @brief Whether the ADDRESS capture finds a locked frame's deadline spent.
 *
 * Whether the ADDRESS capture of a locked reception concludes it
 * ERROR_FRAME_TIMEOUT: the deadline is spent at the software sample
 * taken there (`dt`, rstx_nrf52_phy_frame_dt) and the frame has not
 * ended by it. The interrupt that services the capture can run after
 * the deadline with the frame's END latched beside it, and a frame that
 * ended is judged on its END capture, the interval closed at its end
 * (rstx_nrf52_phy_end_past_deadline), not by when its interrupt ran.
 * The port reads whether END has latched after it takes the sample, so
 * a frame whose END has not latched by then ends after the sample.
 *
 * @param dt rstx_nrf52_phy_frame_dt() at the sample.
 * @param end_latched Whether the frame's END had latched, read after the
 *                    sample.
 * @return True where the capture concludes ERROR_FRAME_TIMEOUT.
 */
static inline bool
rstx_nrf52_phy_lock_deadline_spent(struct rstx_nrf52_ticks dt,
				   bool end_latched)
{
	return rstx_nrf52_ticks_zero(dt) && !end_latched;
}

/**
 * What a reception was found to be at an instant the port can conclude
 * it - its ADDRESS capture or its END capture - one
 * flag per condition able to conclude it. Each site fills what it can
 * know and passes the rest as holding, and rstx_nrf52_phy_end_status
 * orders it.
 */
struct rstx_nrf52_phy_end_judgement {
	/** The PTA fell after rx_max_at (rstx_nrf52_phy_pta_past_window).
	 * Known from the ADDRESS capture on, and judged there: a reception
	 * the capture let through had its PTA inside the window, so the
	 * later sites pass it as false. */
	bool pta_late;
	/** The frame deadline is spent: at the capture, the anchor
	 * increased by frame_timeout is not after now less
	 * phyRxRmarkerOffset and the frame's END has not latched
	 * (rstx_nrf52_phy_lock_deadline_spent); at END, where the frame
	 * ends (rstx_nrf52_phy_frame_end) less that offset lies past it
	 * (rstx_nrf52_phy_frame_deadline_captured). */
	bool deadline_past;
	/** The radio's checksum verified over what it stored. */
	bool crc_ok;
	/** The stored PHY header refuses the frame
	 * (rstx_nrf52_phy_rx_header_refused). Known at END; the ADDRESS
	 * capture, which precedes the header's octets, passes it as
	 * false. */
	bool header_refused;
	/** The PHY header was not on air whole by the frame deadline
	 * (rstx_nrf52_phy_rx_header_by_deadline), so a refusal it carries
	 * was met after the deadline. False where no deadline is spent. */
	bool header_late;
};

/**
 * @brief The status a reception concludes with.
 *
 * The status a reception concludes with: the first condition in this
 * order that holds, SUCCESS where none does. The order is the order the
 * conditions are met on air, the first met closing the reception.
 *
 *  1. The PTA past rx_max_at. After successful frame detection, a PTA
 *     not detected by rx_max_at concludes ERROR_PTA_TIMEOUT. The
 *     condition is settled at rx_max_at, before the PHY header and
 *     before any frame deadline anchored there can be spent, so it
 *     outranks both.
 *  2. The PHY header. A Bluetooth PDU whose Header field has the CP
 *     field set concludes ERROR_FRAME_REJECTED: its PSDU would begin
 *     behind a CTEInfo field. The refusal is met when the header is
 *     received, ahead of the check field, so it outranks the checksum,
 *     and ahead of a frame deadline the header was on air by, so it
 *     outranks that deadline; a header the deadline came before
 *     (header_late) leaves the deadline's status.
 *  3. The frame deadline. A PPDU not received within frame_timeout
 *     concludes ERROR_FRAME_TIMEOUT, settled at the deadline's own
 *     instant, and the port's report of it is only ever late: the END
 *     capture judges a frame that ends between the deadline and that
 *     report, and it has to reach the verdict the report would have,
 *     whatever the checksum then says.
 *  4. The checksum, which yields to everything above: a frame any of
 *     them ends keeps that condition's status whatever its check field.
 *
 * A PTA before rx_min_at has no rung: such a PPDU concludes nothing
 * (rstx_nrf52_phy_lock_disregards). Nor does the length field: the
 * port reports the length it states with a frame that ended, SUCCESS
 * or ERROR_FRAME_CORRUPTED, and with ERROR_FRAME_TIMEOUT where the
 * header was on air by the deadline
 * (rstx_nrf52_phy_rx_header_by_deadline), and the RAL refuses one the
 * reception does not accept, ahead of the checksum's verdict and of
 * that deadline.
 *
 * Here rather than in the port because the order is the rule, and here
 * a host test can execute it.
 *
 * @param j What the reception was found to be.
 * @return ERROR_PTA_TIMEOUT, ERROR_FRAME_REJECTED, ERROR_FRAME_TIMEOUT or
 *         ERROR_FRAME_CORRUPTED for the first condition that holds, in that
 *         order, otherwise SUCCESS.
 */
static inline enum rstx_ral_status
rstx_nrf52_phy_end_status(const struct rstx_nrf52_phy_end_judgement *j)
{
	if (j->pta_late) {
		return RSTX_RAL_ERROR_PTA_TIMEOUT;
	}
	if (j->header_refused && !j->header_late) {
		return RSTX_RAL_ERROR_FRAME_REJECTED;
	}
	if (j->deadline_past) {
		return RSTX_RAL_ERROR_FRAME_TIMEOUT;
	}
	if (!j->crc_ok) {
		return RSTX_RAL_ERROR_FRAME_CORRUPTED;
	}
	return RSTX_RAL_SUCCESS;
}

/**
 * @brief RADIO.BCC for an RSDU trigger index.
 *
 * RADIO.BCC for the RSDU trigger index rsdu_index: the bit count, from
 * the instant the ADDRESS_BCSTART short starts the bit counter, at
 * which that octet has been received.
 *
 * The counter starts at the same anchor as everything else in this
 * port, the end of the sync header, so the PHY header lies INSIDE the
 * count: hdr_octets header octets and rsdu_index + 1 RSDU octets. Those
 * are the header's octets ON AIR, not the head reservation it occupies
 * in RAM, which is wider where a field narrower than an octet is stored
 * in an octet of its own (802.15.4's one-bit S1, ram_hdr_octets). The
 * count is in bits, and a multiple of 8 as every user of this register
 * writes it.
 *
 * The caller has an index the RAL already bounded below
 * rsdu_max_length, so the widest value this can produce is
 * hdr_octets + rsdu_max_length octets - 257 on the Bluetooth PHY,
 * 2056 bits: comfortably inside BCC's 32-bit range, and inside uint32
 * arithmetic throughout.
 *
 * @param phy The PHY descriptor.
 * @param rsdu_index The RSDU trigger index, below rsdu_max_length.
 * @return The bit count (hdr_octets + `rsdu_index` + 1) * 8.
 */
static inline uint32_t rstx_nrf52_phy_trigger_bcc(const struct rstx_nrf52_phy *phy,
						  uint16_t rsdu_index)
{
	return ((uint32_t)phy->hdr_octets + rsdu_index + 1U) * RSTX_NRF52_OCTET_BITS;
}

/**
 * PSDU octets the RADIO may read from RAM ahead of the air on a
 * transmission. The nRF52840 Product Specification says the RADIO
 * reads the packet through EasyDMA during the transmission and states
 * no depth for the read, so this is a bound this port assumes rather
 * than a figure the part publishes, and a transmit commit deadline is
 * placed this many octets ahead of its octet's air. A deeper read
 * than this would air an octet committed after the RADIO read it,
 * which is what a measurement of the deadline exists to rule
 * out.
 */
#define RSTX_NRF52_TX_FETCH_OCTETS 4U

/**
 * @brief RADIO.BCC for the commit deadline of one PSDU octet of a transmission.
 *
 * RADIO.BCC for the commit deadline of PSDU octet k of a transmission:
 * the bit count, from the instant ADDRESS_BCSTART starts the counter, at
 * which the octet RSTX_NRF52_TX_FETCH_OCTETS ahead of k in the PPDU
 * after the sync header has gone out - the PHY header's octets on air,
 * then the PSDU's (rstx_nrf52_phy_trigger_bcc counts the same way). A
 * PPI route from BCMATCH to TASKS_DISABLE stops the radio there when the
 * octet is still uncommitted. Zero where that point lies at or before
 * the counter's start: the octet is then due by the instant the radio
 * starts, and a compare of zero is met the moment the counter starts as
 * well.
 *
 * @param phy The PHY descriptor.
 * @param k The PSDU octet's index.
 * @return The bit count at which the octet RSTX_NRF52_TX_FETCH_OCTETS ahead of
 *         `k` has gone out, or 0 where that point lies at or before the
 *         counter's start.
 */
static inline uint32_t rstx_nrf52_phy_tx_deadline_bcc(
	const struct rstx_nrf52_phy *phy, uint16_t k)
{
	uint32_t ahead = (uint32_t)phy->hdr_octets + k;

	return (ahead > RSTX_NRF52_TX_FETCH_OCTETS)
		       ? (ahead - RSTX_NRF52_TX_FETCH_OCTETS) * RSTX_NRF52_OCTET_BITS
		       : 0U;
}

/**
 * @brief One past the last octet that shares a transmitted octet's commit
 *        deadline.
 *
 * One past the last PSDU octet whose commit deadline is the one octet
 * `k`'s is (rstx_nrf52_phy_tx_deadline_bcc), bounded by `limit`, the
 * end of the octets that have a commit deadline at all: the frame
 * content, and on a protected transmission its MIC behind it. A
 * transmission stopped at `k`'s deadline has every one of them due and
 * not held final, since what the port holds final is a prefix. Past
 * the first few octets each deadline is one octet of air after the
 * last, so the range is `k` alone; the octets whose fetch point lies
 * inside the aired PHY header share the instant the radio starts, and
 * a stop at any of them has all of them from `k` on due together.
 *
 * @param phy The PHY descriptor.
 * @param k The PSDU octet the radio was stopped at, below `limit`.
 * @param limit One past the last octet with a commit deadline.
 * @return One past the last octet due with `k`, greater than `k` and at
 *         most `limit`.
 */
static inline uint16_t rstx_nrf52_phy_tx_due_end(
	const struct rstx_nrf52_phy *phy, uint16_t k, uint16_t limit)
{
	uint32_t end = (uint32_t)k + 1U;

	if (rstx_nrf52_phy_tx_deadline_bcc(phy, k) == 0U) {
		/* hdr_octets + k is at most the fetch depth here, and the
		 * first octet whose fetch point lies past the counter's
		 * start is the one past it. */
		end = RSTX_NRF52_TX_FETCH_OCTETS + 1U - phy->hdr_octets;
	}
	return (uint16_t)((end < limit) ? end : limit);
}

/**
 * @brief On-air LENGTH octet for a frame.
 *
 * On-air LENGTH octet for a frame that airs air_len octets after its
 * header - the RSDU, and the MIC of a protected transmission. The field
 * states exactly those octets on both PHYs: the Bluetooth Length counts
 * the payload and the MIC and no CRC, and the 802.15.4 PHR is the
 * PSDU's length, the FCS in its last two octets included
 * (PCNF0.CRCINC=Include), which the radio computes and airs in place of
 * the two octets it then does not read from RAM. The RAL has bounded
 * air_len by rstx_nrf52_phy_air_max, so it fits the octet: at most 251
 * on Bluetooth and 127 on 802.15.4, each bound counting the MIC.
 *
 * @param phy The PHY descriptor, unused.
 * @param air_len Octets the frame airs after its PHY header, bounded by
 *                rstx_nrf52_phy_air_max().
 * @return `air_len` as an octet.
 */
static inline uint8_t rstx_nrf52_phy_len_encode(const struct rstx_nrf52_phy *phy,
						uint16_t air_len)
{
	(void)phy;
	return (uint8_t)air_len;
}

/**
 * @brief On-air S0 octet for a frame.
 *
 * On-air S0 octet for a frame whose length field is air_len - the
 * octets after the PHY header, the RSDU and the MIC behind it where the
 * frame carries one - where the PHY has an S0 octet at all. The value
 * is keyed on that field rather than on the RSDU because the field is
 * what the standard constrains: on Bluetooth an LL Data PDU under LLID
 * 0b10 should not have a Length below 4, so a shorter frame takes
 * s0_short (LLID 0b01), and Length 0 is then the Empty PDU. A PHY whose
 * two values are equal has no such distinction and the length does not
 * reach the air through this octet.
 *
 * @param phy The PHY descriptor.
 * @param air_len The frame's length field.
 * @return s0_short where `air_len` is below s0_min_length, otherwise s0_value.
 */
static inline uint8_t rstx_nrf52_phy_s0_encode(const struct rstx_nrf52_phy *phy,
					       uint16_t air_len)
{
	return air_len < phy->s0_min_length ? phy->s0_short : phy->s0_value;
}

/**
 * @brief Where the LENGTH octet stands in the stored PHY header.
 *
 * Where the LENGTH octet stands in the stored PHY header: after the S0
 * octets, and ahead of the S1 octet where the PHY has one. Bluetooth:
 * 1, behind the LLID octet. 802.15.4: 0, the Frame Length, with the S1
 * octet behind it.
 *
 * @param phy The PHY descriptor.
 * @return The octet's index, the PHY's s0len.
 */
static inline uint8_t rstx_nrf52_phy_len_index(const struct rstx_nrf52_phy *phy)
{
	return phy->s0len;
}

/**
 * @brief Whether a received frame's stored PHY header refuses it.
 *
 * Whether the PHY header the RADIO stored at the head of the
 * PacketBuffer refuses the frame: on Bluetooth, a Header field whose CP
 * field is set (s0_refused), read from the S0 octet, which the RADIO
 * stores ahead of the LENGTH octet and of the PSDU. A PHY with no S0
 * octet refuses nothing here. The port asks it before every RSDU
 * position it reports and at the frame's end, so such a frame reports
 * no position and concludes ERROR_FRAME_REJECTED where nothing else
 * concludes it (rstx_nrf52_phy_end_status).
 *
 * @param phy The PHY descriptor.
 * @param hdr The head of the PacketBuffer the frame was received into,
 *            where its first stored header octet is.
 * @return True where the stored header refuses the frame.
 */
static inline bool
rstx_nrf52_phy_rx_header_refused(const struct rstx_nrf52_phy *phy,
				 const uint8_t *hdr)
{
	return phy->s0len > 0U && (hdr[0] & phy->s0_refused) != 0U;
}

/**
 * @brief Octets a received PHY header runs past its LENGTH octet.
 *
 * Octets a received PHY header runs past its LENGTH octet: on Bluetooth
 * LE, a Header field whose CP field is set carries its CTEInfo field
 * behind the LENGTH octet (Bluetooth Core 6.3, Vol 6 Part B, 2.4), so it
 * ends RSTX_NRF52_BLE_CTEINFO_OCTETS later; every other header ends at
 * its LENGTH octet. The CP field is the one the port refuses, so this
 * is the header whose refusal is met once that octet is received.
 *
 * @param phy The PHY descriptor.
 * @param hdr The header octets as the RADIO stored them.
 * @return RSTX_NRF52_BLE_CTEINFO_OCTETS where the header refuses the
 *         frame, otherwise 0.
 */
static inline uint16_t
rstx_nrf52_phy_rx_header_ext_octets(const struct rstx_nrf52_phy *phy,
				    const uint8_t *hdr)
{
	return rstx_nrf52_phy_rx_header_refused(phy, hdr) ?
	       (uint16_t)RSTX_NRF52_BLE_CTEINFO_OCTETS : 0U;
}

/**
 * @brief Write the PHY header a transmission airs.
 *
 * The PHY header a transmission airs, written into the ram_hdr_octets
 * octets EasyDMA reads it from, for a frame whose length field is
 * air_len: the S0 octet where the PHY has one (rstx_nrf52_phy_s0_encode),
 * the LENGTH octet (rstx_nrf52_phy_len_encode), and the S1 octet where
 * the PHY has one. On 802.15.4 S1 is the PHR's Reserved bit, which is set
 * to zero on transmission (IEEE 802.15.4-2024 4.6), and it is written
 * rather than left to whatever the octet held, because the RADIO airs the
 * octet's low S1LEN bits as they stand.
 *
 * @param phy The PHY descriptor.
 * @param air_len The frame's length field.
 * @param hdr The ram_hdr_octets octets EasyDMA reads the header from.
 */
static inline void rstx_nrf52_phy_hdr_encode(const struct rstx_nrf52_phy *phy,
					     uint16_t air_len, uint8_t *hdr)
{
	uint8_t at = rstx_nrf52_phy_len_index(phy);

	if (phy->s0len > 0U) {
		hdr[0] = rstx_nrf52_phy_s0_encode(phy, air_len);
	}
	hdr[at] = rstx_nrf52_phy_len_encode(phy, air_len);
	if (phy->s1len > 0U) {
		hdr[at + 1U] = 0U;
	}
}

/**
 * @brief The widest run of octets the length field describes in a frame of this
 *        binding.
 *
 * The widest run of octets this PHY's length field describes after its
 * header in a frame of this binding: the PSDU bound, which counts a
 * protected frame's MIC on every PHY, since the RAL keeps the RSDU and
 * its MIC inside it together. What a transmission's MAXLEN admits, and
 * what a received length field may state.
 *
 * @param phy The PHY descriptor.
 * @return The PHY's rsdu_max_length.
 */
static inline uint16_t rstx_nrf52_phy_air_max(const struct rstx_nrf52_phy *phy)
{
	return phy->rsdu_max_length;
}

/**
 * @brief The length field a LENGTH octet carries.
 *
 * The length field a LENGTH octet carries: its low lflen bits, and none
 * above them. On 802.15.4 the field is the PHR's seven-bit Frame Length
 * and the octet's eighth bit is Reserved (IEEE 802.15.4-2024 13.1.3.1,
 * Figure 13-4), which a receiver ignores (4.6): the port programs that
 * bit as S1, and whatever the octet read here holds above the field,
 * wherever the RADIO stores that bit, the mask leaves it out of the
 * length. Bluetooth's LENGTH is the whole octet.
 *
 * @param phy The PHY descriptor.
 * @param len_octet The LENGTH octet.
 * @return The octet's low lflen bits.
 */
static inline uint16_t rstx_nrf52_phy_len_field(const struct rstx_nrf52_phy *phy,
						uint8_t len_octet)
{
	return (uint16_t)(len_octet & ((1U << phy->lflen) - 1U));
}

/**
 * @brief Octets a received LENGTH octet carries after the PHY header.
 *
 * Octets carried by a received LENGTH octet after the PHY header - the
 * inverse of rstx_nrf52_phy_len_encode(): the PSDU, its FCS included
 * where the PSDU counts one, and the MIC behind it on a protected frame,
 * which the RAL takes off. The length is the field the octet carries
 * (rstx_nrf52_phy_len_field), so a PHR whose Reserved bit is set is read
 * by its Frame Length. Returns false when the field cannot describe a
 * frame this PHY could have sent: shorter than the FCS a PSDU of this
 * PHY ends with, or above what the length field may state in a frame of
 * this binding (rstx_nrf52_phy_air_max). Such a frame delivers no octet
 * a trigger position could name, so the trigger chain reads it as no
 * length at all, *rsdu_length being 0 then; what the reception concludes
 * is the RAL's, which refuses the length the field states.
 *
 * @param phy The PHY descriptor.
 * @param len_octet The received LENGTH octet.
 * @param rsdu_length Set to the length, or to 0 where it is refused.
 * @return False where the length is below psdu_fcs_octets or above
 *         rstx_nrf52_phy_air_max().
 */
static inline bool rstx_nrf52_phy_len_decode(const struct rstx_nrf52_phy *phy,
					     uint8_t len_octet,
					     uint16_t *rsdu_length)
{
	int32_t len = (int32_t)rstx_nrf52_phy_len_field(phy, len_octet);

	if (len < (int32_t)phy->psdu_fcs_octets) {
		*rsdu_length = 0U;
		return false;
	}
	if (len > (int32_t)rstx_nrf52_phy_air_max(phy)) {
		*rsdu_length = 0U;
		return false;
	}
	*rsdu_length = (uint16_t)len;
	return true;
}

/**
 * @brief The longest length field a PacketBuffer affords a reception.
 *
 * The longest length field a reception into a PacketBuffer can store
 * without EasyDMA writing past the buffer: what follows the head
 * reservation, less the octets EasyDMA writes AFTER the octets the
 * length field counts (rx_tail_octets, none on either shipped PHY). The
 * octets the length field counts are all written to RAM, the FCS's
 * among them: on 802.15.4 the RADIO writes the link-quality octet where
 * the FCS begins and, on a frame it truncates, the check field into the
 * last two octets MAXLEN admits. The head reservation and those octets
 * are counted in bufferSpaceMargin, so a buffer sized to the RAL's
 * contract always has them; a smaller one yields correspondingly less,
 * and never wraps.
 *
 * @param phy The PHY descriptor.
 * @param buffer_size The PacketBuffer's size, in octets.
 * @param rsdu_offset The head reservation, in octets.
 * @return `buffer_size` less `rsdu_offset` and rx_tail_octets, or 0
 *         where the reservation and the tail do not fit in it.
 */
static inline uint16_t rstx_nrf52_phy_rx_capacity(
	const struct rstx_nrf52_phy *phy, uint16_t buffer_size,
	uint16_t rsdu_offset)
{
	uint16_t room;

	if (buffer_size <= rsdu_offset) {
		return 0U;
	}
	room = (uint16_t)(buffer_size - rsdu_offset);
	if (room < phy->rx_tail_octets) {
		return 0U;
	}
	return (uint16_t)(room - phy->rx_tail_octets);
}

/** The largest value PCNF1.MAXLEN holds, its eight bits. */
#define RSTX_NRF52_MAXLEN_MAX 255U

/**
 * @brief PCNF1.MAXLEN for an operation.
 *
 * PCNF1.MAXLEN, given the octets after the PHY header the operation may
 * carry (psdu_bound - the RSDU and a protected frame's MIC together,
 * rstx_nrf52_phy_air_max) and the octets of
 * RAM available for them (capacity - on a receive, the buffer past the
 * head reservation less the PHY's tailroom; on a transmit, where the RAL
 * has already validated the RSDU against the buffer, simply the
 * register's own range).
 *
 * The register is compared against the ON-AIR LENGTH field (a bench
 * measurement settles it, the Product Specification leaving open
 * whether the comparison happens before or after the radio subtracts the
 * CRC the field counts), and the field states exactly the octets
 * psdu_bound bounds - on 802.15.4 the PSDU and the FCS in it, 127 at
 * most, which is what Nordic's own driver programs. So the bound is the
 * value wanted and a contract-sized buffer always affords it.
 *
 * The capacity clamp stays regardless. What the measurement settles is
 * how MAXLEN is COMPARED, not how many octets EasyDMA then writes, and
 * a frame the register truncates is written to its full MAXLEN, the
 * check field in its last two octets, as the buffer-overrun fixture
 * measured, so a register bound above the RAM behind it would overrun
 * the buffer. A caller who sizes a buffer below the contract gets the
 * clamp, loses frames it had no room for, and never an overrun.
 *
 * @param phy The PHY descriptor, unused.
 * @param psdu_bound Octets after the PHY header the operation may carry.
 * @param capacity Octets of RAM available for them.
 * @return The smallest of `psdu_bound`, `capacity` and 255.
 */
static inline uint8_t rstx_nrf52_phy_maxlen(const struct rstx_nrf52_phy *phy,
					    uint16_t psdu_bound,
					    uint16_t capacity)
{
	uint16_t want = psdu_bound;

	(void)phy;

	if (want > capacity) {
		want = capacity;
	}
	if (want > RSTX_NRF52_MAXLEN_MAX) {
		want = RSTX_NRF52_MAXLEN_MAX;
	}
	return (uint8_t)want;
}

/**
 * @brief The longest length field a reception admits whole.
 *
 * The longest length field a reception programmed by rstx_nrf52_phy_maxlen
 * admits whole: MAXLEN itself, since the field and the register count the
 * same octets. A frame announcing more is truncated, and it is this
 * figure, not the PSDU bound the reception was given, that says whether a
 * received frame was (rstx_nrf52_phy_frame_end,
 * rstx_nrf52_phy_rx_sweep_bound).
 *
 * @param phy The PHY descriptor.
 * @param psdu_bound Octets after the PHY header the reception may carry.
 * @param capacity Octets of RAM available for them.
 * @return The MAXLEN rstx_nrf52_phy_maxlen() returns for the same arguments.
 */
static inline uint16_t rstx_nrf52_phy_rx_admitted(const struct rstx_nrf52_phy *phy,
						 uint16_t psdu_bound,
						 uint16_t capacity)
{
	return rstx_nrf52_phy_maxlen(phy, psdu_bound, capacity);
}

/**
 * @brief RSDU positions below which a reception's octets are in RAM as they
 *        arrive.
 *
 * RSDU positions below which a reception's octets are in RAM, where they
 * stay, as they arrive - the bound a trigger position is reported
 * against while the frame is still on air. `len` is the decoded length
 * field, clamped to what the reception stores, and `mic_len` the MIC a
 * protected reception carries, 0 otherwise: the RADIO stores the octets
 * the length field counts less the FCS, the RSDU and the MIC in the
 * order they aired, so every position below `len` less psdu_fcs_octets
 * is the frame's own as it arrives. The RAL announces only the RSDU's
 * positions of them.
 *
 * @param phy The PHY descriptor.
 * @param len The decoded length field, clamped to what the reception stores.
 * @param mic_len The MIC a protected reception carries, 0 otherwise; the
 *                bound does not depend on it.
 * @return `len` less psdu_fcs_octets, or 0 where that is negative.
 */
static inline uint16_t rstx_nrf52_phy_rx_arrival_bound(
	const struct rstx_nrf52_phy *phy, uint16_t len, uint16_t mic_len)
{
	(void)mic_len;
	return (len > phy->psdu_fcs_octets) ?
		(uint16_t)(len - phy->psdu_fcs_octets) : 0U;
}

/**
 * @brief PSDU octets a reception has written to RAM by an instant.
 *
 * PSDU octets a reception has written to RAM by an instant `elapsed`
 * ticks after its ADDRESS capture, as far as the airtime says: the PHY
 * header's air first, then one octet per octet_ticks, less the one that
 * may still be crossing EasyDMA, and never past `bound` - the arrival
 * bound of the decoded length and of what the reception stores
 * (rstx_nrf52_phy_rx_arrival_bound). A reception cut short at its frame
 * deadline reports a trigger for every listed position below it and
 * below what was on air by the deadline
 * (rstx_nrf52_phy_rx_octets_by_deadline) before its end event: those
 * octets reached RAM before the cut. It errs short
 * by construction, so no position it covers is one the radio had not
 * yet written: it counts one fewer than the octet times passed.
 *
 * @param phy The PHY descriptor.
 * @param elapsed Ticks since the ADDRESS capture.
 * @param bound The arrival bound (rstx_nrf52_phy_rx_arrival_bound()).
 * @return One fewer than the octet times passed after the PHY header's air, at
 *         most `bound`, and 0 where none has passed.
 */
static inline uint16_t rstx_nrf52_phy_rx_octets_by(
	const struct rstx_nrf52_phy *phy, uint64_t elapsed, uint16_t bound)
{
	uint64_t n;

	if (elapsed <= phy->hdr_air_ticks || phy->octet_ticks == 0U) {
		return 0U;
	}
	n = (elapsed - phy->hdr_air_ticks) / phy->octet_ticks;
	n = (n > 0U) ? n - 1U : 0U;
	return (n < bound) ? (uint16_t)n : bound;
}

/**
 * @brief PSDU octets of a locked frame on air by its frame deadline.
 *
 * How many of a locked frame's PSDU octets had arrived whole by its frame
 * deadline, rx_max_at increased by frame_timeout: the PHY header's air
 * from the ADDRESS capture first, the capture and the deadline both
 * placed where the part captures them
 * (rstx_nrf52_phy_frame_deadline_captured), then one octet per octet_ticks, each
 * counted where its last bit arrives, and an octet completing exactly at
 * the deadline counted, the interval being closed at its end. A
 * reception that ends ERROR_FRAME_TIMEOUT announces no listed position
 * at or past it, however late the port stops the radio or concludes:
 * an octet the radio delivers after the deadline arrived after the
 * interval its reception was bounded by. Both platforms count it the
 * way the simulator places a trigger, at the RSDU's start increased by
 * one octet time per octet through the position. A frame_timeout of 0
 * sets no deadline and bounds nothing.
 *
 * @param phy The PHY descriptor.
 * @param w The receive window.
 * @param t_address The ADDRESS capture, in radio ticks.
 * @param frame_timeout The client's frame timeout, in ticks; 0 asks for no
 *                      deadline.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @return The octets on air by the deadline, UINT16_MAX for no deadline.
 */
static inline uint16_t rstx_nrf52_phy_rx_octets_by_deadline(
	const struct rstx_nrf52_phy *phy, const struct rstx_nrf52_phy_window *w,
	uint64_t t_address, uint64_t frame_timeout, uint32_t rx_offset)
{
	struct rstx_nrf52_ticks left;
	uint64_t n;

	if (frame_timeout == 0U) {
		return UINT16_MAX;
	}
	left = rstx_nrf52_deadline_remain(
		rstx_nrf52_phy_frame_deadline_captured(w, frame_timeout,
						       rx_offset),
		t_address - w->origin);
	if (left.hi > 0U) {
		return UINT16_MAX;
	}
	if (left.lo <= phy->hdr_air_ticks || phy->octet_ticks == 0U) {
		return 0U;
	}
	n = (left.lo - phy->hdr_air_ticks) / phy->octet_ticks;
	return (n < UINT16_MAX) ? (uint16_t)n : UINT16_MAX;
}

/**
 * @brief Whether a locked frame's PHY header was on air by its frame
 *        deadline.
 *
 * Whether the PHY header of a locked frame, which states its length,
 * had arrived whole by its frame deadline: the header's air from the
 * ADDRESS capture, both placed where the part captures them
 * (rstx_nrf52_phy_frame_deadline_captured), a header completing exactly
 * at the deadline arriving within it, the interval being closed at its
 * end, as rstx_nrf52_phy_rx_octets_by_deadline() counts an octet. A
 * frame the deadline cuts short reports its length with
 * ERROR_FRAME_TIMEOUT only where this holds, since only then was the
 * length rule met before the deadline. A Bluetooth Header field whose
 * CP field is set ends `ext_octets` later, behind its CTEInfo field
 * (rstx_nrf52_phy_rx_header_ext_octets), and its refusal is met only
 * once that octet is received. A frame_timeout of 0 sets no deadline.
 *
 * @param phy The PHY descriptor.
 * @param w The receive window.
 * @param t_address The ADDRESS capture, in radio ticks.
 * @param frame_timeout The client's frame timeout, in ticks; 0 asks for no
 *                      deadline.
 * @param rx_offset The stored phyRxRmarkerOffset, in ticks.
 * @param ext_octets Octets of the header past the LENGTH octet.
 * @return True where the header had arrived by the deadline.
 */
static inline bool rstx_nrf52_phy_rx_header_by_deadline(
	const struct rstx_nrf52_phy *phy, const struct rstx_nrf52_phy_window *w,
	uint64_t t_address, uint64_t frame_timeout, uint32_t rx_offset,
	uint16_t ext_octets)
{
	struct rstx_nrf52_ticks left;

	if (frame_timeout == 0U) {
		return true;
	}
	left = rstx_nrf52_deadline_remain(
		rstx_nrf52_phy_frame_deadline_captured(w, frame_timeout,
						       rx_offset),
		t_address - w->origin);
	return left.hi > 0U ||
	       left.lo >= phy->hdr_air_ticks +
			  (uint64_t)ext_octets * phy->octet_ticks;
}

/**
 * @brief RSDU positions below which a concluding reception's octets are the
 *        frame's own.
 *
 * RSDU positions below which a concluding reception's octets are the
 * frame's own: the decoded length less the FCS octets it counts, which
 * the RADIO does not store - for a frame that arrived whole the RSDU and
 * the MIC, and for a frame the radio truncated what it stored ahead of
 * the check field it wrote at the truncation, which is no octet of the
 * frame (rstx_nrf52_phy_rx_admitted). On a PHY whose length field
 * counts no FCS the bound is the length.
 *
 * @param phy The PHY descriptor.
 * @param len The decoded length field, clamped to what the reception stores.
 * @param whole Whether the radio stored the frame whole; the bound does
 *              not depend on it.
 * @return `len` less psdu_fcs_octets, or 0 where that is negative.
 */
static inline uint16_t rstx_nrf52_phy_rx_sweep_bound(
	const struct rstx_nrf52_phy *phy, uint16_t len, bool whole)
{
	(void)whole;
	return (len > phy->psdu_fcs_octets) ?
		(uint16_t)(len - phy->psdu_fcs_octets) : 0U;
}

/**
 * @brief Parse a written phyCurrentChannelInfo value.
 *
 * phyCurrentChannelInfo. The value is the number of a channel within
 * the bound PHY's own plan and nothing else: the PHY, the band and the
 * operating mode are those of the PHY the port binds and are not part
 * of it. So the whole value is compared against the plan: one outside
 * [channel_min, channel_max], a plan channel with a higher bit set
 * included, is not the number of a channel in it.
 *
 * Returns false for a value outside the bound PHY's plan, which the
 * port turns into INVALID_VALUE with no state change. The channel
 * number stored is the value Conf_Get reports.
 *
 * @param phy The PHY descriptor.
 * @param value The value written.
 * @param channel Set to the channel number where the value is accepted.
 * @return False for a value outside [channel_min, channel_max].
 */
static inline bool rstx_nrf52_phy_channel_parse(const struct rstx_nrf52_phy *phy,
						uint32_t value,
						uint16_t *channel)
{
	if (value < phy->channel_min || value > phy->channel_max) {
		return false;
	}
	*channel = (uint16_t)value;
	return true;
}

/**
 * One transmit power level of the part's RADIO: the power in dBm and
 * the TXPOWER register value that selects it. A port lists the levels
 * its part has in descending order, the first being the one it serves
 * as phyMaxTxPower.
 */
struct rstx_nrf52_tx_level {
	int8_t dbm;   /**< Transmit power of this level, in dBm. */
	uint8_t code; /**< TXPOWER register value that selects it. */
};

/**
 * @brief Parse a written phyTxPower value.
 *
 * phyTxPower. ral-config-service.md defines the attribute by reference
 * to IEEE 802.15.4-2024, whose Table 12-2 gives it as the "Currently
 * configured upper-bound level of the transmit power of the device that
 * shall be equal or less than phyMaxTxPower in dBm." The value is dBm
 * in two's complement.
 *
 * `levels` holds the `count` levels the part has, at least one, in
 * descending order. A value from the lowest of them up to the first is
 * accepted: `*written` receives the value itself, which is what
 * Conf_Get reports, and the return value is the level the radio
 * transmits at - the highest one not above the value, so the bound
 * holds with the least power given up. A value above the first level
 * exceeds phyMaxTxPower, and one below the lowest level is a bound no
 * level meets; both return NULL and leave `*written` as it was, which
 * the port turns into INVALID_VALUE with no state change.
 *
 * @param levels The part's transmit power levels, in descending order.
 * @param count Number of entries in `levels`, at least one.
 * @param value The value written, dBm in two's complement.
 * @param written Set to the value where it is accepted.
 * @return The highest level not above the value, or NULL where the value is
 *         above the first level or below the lowest.
 */
static inline const struct rstx_nrf52_tx_level *
rstx_nrf52_phy_tx_power_parse(const struct rstx_nrf52_tx_level *levels,
			      size_t count, uint32_t value, int8_t *written)
{
	int32_t dbm = (int32_t)value;

	if (dbm > levels[0].dbm) {
		return NULL;
	}
	for (size_t i = 0U; i < count; i++) {
		if (levels[i].dbm <= dbm) {
			*written = (int8_t)dbm;
			return &levels[i];
		}
	}
	return NULL;
}

/**
 * @brief The level a PPDU is transmitted at under two bounds.
 *
 * phyTxPower and phyBroadcastTxPower. No command tells a broadcast from
 * another transmission, so the lower of the two values bounds every
 * PPDU, and the radio transmits at the highest level of the part that is
 * above neither.
 *
 * @param levels The part's transmit power levels, in descending order.
 * @param count Number of entries in `levels`, at least one.
 * @param tx_dbm phyTxPower, in dBm.
 * @param broadcast_dbm phyBroadcastTxPower, in dBm.
 * @return The highest level above neither value, or NULL where every level
 *         is above one of them.
 */
static inline const struct rstx_nrf52_tx_level *
rstx_nrf52_phy_tx_level_under(const struct rstx_nrf52_tx_level *levels,
			      size_t count, int8_t tx_dbm, int8_t broadcast_dbm)
{
	int8_t bound = tx_dbm < broadcast_dbm ? tx_dbm : broadcast_dbm;

	for (size_t i = 0U; i < count; i++) {
		if (levels[i].dbm <= bound) {
			return &levels[i];
		}
	}
	return NULL;
}

/** The frequency in MHz FREQUENCY is an offset from, with MAP at its
 * default. */
#define RSTX_NRF52_RADIO_BASE_MHZ 2400U
/** The bit of DATAWHITEIV the register holds at one whatever is written. */
#define RSTX_NRF52_DATAWHITEIV_FIXED_BIT 0x40U
/** MHz between two adjacent IEEE 802.15.4 channels of the 2450 MHz plan. */
#define RSTX_NRF52_IEEE_CHANNEL_STEP_MHZ 5U
/** The IEEE 802.15.4 channel number that plan's formula puts at
 * RSTX_NRF52_RADIO_BASE_MHZ: 2405 + 5 (k - 11) MHz is 2400 + 5 (k - 10) MHz. */
#define RSTX_NRF52_IEEE_CHANNEL_AT_BASE 10U
/** MHz between two adjacent Bluetooth channel indexes of one run. */
#define RSTX_NRF52_BLE_CHANNEL_STEP_MHZ 2U
/** The last Bluetooth channel index below the advertising channel 38. */
#define RSTX_NRF52_BLE_LOW_RUN_LAST 10U
/** The offset from RSTX_NRF52_RADIO_BASE_MHZ of Bluetooth channel index 0. */
#define RSTX_NRF52_BLE_LOW_RUN_MHZ 4U
/** The first Bluetooth channel index above the advertising channel 38. */
#define RSTX_NRF52_BLE_HIGH_RUN_FIRST 11U
/** The offset from RSTX_NRF52_RADIO_BASE_MHZ of Bluetooth channel index 11. */
#define RSTX_NRF52_BLE_HIGH_RUN_MHZ 28U

/**
 * @brief Resolve a channel number into the FREQUENCY offset and the whitening
 *        IV.
 *
 * Resolve a channel number of this PHY's plan into the FREQUENCY
 * register offset (2400 + N MHz) and the data-whitening IV. Only
 * called for channels inside [channel_min, channel_max]; the IV is
 * meaningless (and left 0) on a PHY without whitening.
 *
 * @param phy The PHY descriptor.
 * @param channel A channel within [channel_min, channel_max].
 * @param freq_offset Set to the FREQUENCY register offset from 2400 MHz.
 * @param whiten_iv Set to the data-whitening IV, 0 on a PHY without whitening.
 */
static inline void rstx_nrf52_phy_tune(const struct rstx_nrf52_phy *phy,
				       uint16_t channel, uint8_t *freq_offset,
				       uint8_t *whiten_iv)
{
	uint16_t offset;

	switch (phy->chmap) {
	case RSTX_NRF52_CHMAP_IEEE:
		/* 2405 + 5 * (channel - 11) MHz. */
		offset = (uint16_t)(RSTX_NRF52_IEEE_CHANNEL_STEP_MHZ *
				    (channel - RSTX_NRF52_IEEE_CHANNEL_AT_BASE));
		*whiten_iv = 0U;
		break;
	case RSTX_NRF52_CHMAP_BLE:
	default:
		if (channel <= RSTX_NRF52_BLE_LOW_RUN_LAST) {
			offset = RSTX_NRF52_BLE_LOW_RUN_MHZ +
				 (channel * RSTX_NRF52_BLE_CHANNEL_STEP_MHZ);
		} else {
			offset = RSTX_NRF52_BLE_HIGH_RUN_MHZ +
				 ((channel - RSTX_NRF52_BLE_HIGH_RUN_FIRST) *
				  RSTX_NRF52_BLE_CHANNEL_STEP_MHZ);
		}
		/* The whitening IV is the Bluetooth channel index; the
		 * port ORs in the register's fixed bit 6. */
		*whiten_iv = (uint8_t)channel;
		break;
	}

	*freq_offset = (uint8_t)offset;
}

/**
 * @brief The rmarker pair measured for this part and a PHY.
 *
 * The `phyRxRmarkerOffset` and `phyTxRmarkerOffset` the port starts a RAL
 * instance bound to @p p at where its binding gives none: the pair
 * measured on the part the image is built for. The nRF52832 has no IEEE
 * 802.15.4 mode, so its only pair is the Bluetooth one.
 *
 * @param p        The PHY the instance is bound to.
 * @param nrf52832 True on an nRF52832, false on an nRF52840.
 * @param rx       Receives the receive offset, in radio ticks.
 * @param tx       Receives the transmit offset, in radio ticks.
 */
static inline void rstx_nrf52_phy_rmarker_measured(
	const struct rstx_nrf52_phy *p, bool nrf52832, uint32_t *rx,
	uint32_t *tx)
{
	if (p->standard == RSTX_RAL_PHY_STANDARD_IEEE_802_15_4) {
		*rx = RSTX_NRF52_IEEE_RMARKER_RX(nrf52832);
		*tx = RSTX_NRF52_IEEE_RMARKER_TX(nrf52832);
	} else {
		*rx = RSTX_NRF52_BLE_RMARKER_RX(nrf52832);
		*tx = RSTX_NRF52_BLE_RMARKER_TX(nrf52832);
	}
}

/**
 * @brief The Bluetooth LE 1M PHY descriptor.
 *
 * The Bluetooth LE 1M PHY descriptor.
 *
 * @return The descriptor, which lives for the life of the image.
 */
const struct rstx_nrf52_phy *rstx_nrf52_phy_ble(void);

#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)
/**
 * @brief The IEEE 802.15.4 250K PHY descriptor.
 *
 * The IEEE 802.15.4 250K PHY descriptor; only on parts whose RADIO
 * has the mode (nRF52840/nRF52833, not nRF52832); the port itself
 * builds for the nRF52840 and nRF52832 only.
 *
 * @return The descriptor, which lives for the life of the image.
 */
const struct rstx_nrf52_phy *rstx_nrf52_phy_ieee(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_PHY_H_ */
