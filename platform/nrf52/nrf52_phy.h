/*
 * ReadySTX - nRF52 PHY parameters: the descriptor the port programs
 * into the RADIO. Not part of the public platform surface.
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
 * transmit power level, PHY header conversion, arm lead) are exercised
 * by the host suite tests/platform/phy on native_sim, where the RADIO
 * does not exist.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_PLATFORM_NRF52_PHY_H_
#define READYSTX_PLATFORM_NRF52_PHY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <readystx/ral_port.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Radio clock rate; 1 us = 16 ticks. */
#define RSTX_NRF52_TICK_FREQ_HZ 16000000U

/*
 * Every timing constant in this port is a duration the datasheet or a
 * standard states in microseconds, so it is written that way and
 * converted here rather than pre-multiplied at each site. The
 * argument is whole microseconds: a duration that is not one - the
 * measured rmarker residuals, at 62.5 ns resolution - is a tick count
 * in its own right and is written as ticks, never rounded through
 * this macro.
 */
#define RSTX_NRF52_TICKS_PER_US (RSTX_NRF52_TICK_FREQ_HZ / 1000000U)
#define RSTX_NRF52_US_TICKS(us) ((us) * RSTX_NRF52_TICKS_PER_US)

/* Airtime of one octet at 1 Mbps (8 us). */
#define RSTX_NRF52_OCTET_1M_TICKS RSTX_NRF52_US_TICKS(8U)
/* Airtime of one octet at 250 kbps (32 us): the IEEE 802.15.4
 * 2450 MHz O-QPSK PHY carries 4 bits per symbol at 62.5 ksymbol/s. */
#define RSTX_NRF52_OCTET_250K_TICKS RSTX_NRF52_US_TICKS(32U)
/* Fast ramp-up (MODECNF0.RU): TXEN/RXEN to READY in 40 us. */
#define RSTX_NRF52_RAMPUP_FAST_TICKS RSTX_NRF52_US_TICKS(40U)

/*
 * Margin on top of the arm-to-PTA span the RECEIVE arm listens ahead
 * by: intake validation, the CC arm procedure and the post-arm register
 * writes (20 us). The scheduling lead must stay >= the arm-to-PTA span,
 * or every minimally-late reception would start its listening late. The
 * TRANSMIT arm's room between the intake and its compare is a quantity
 * of its own, each PHY's transmit path below, because what that arm has
 * to finish before its compare fires is more than this.
 */
#define RSTX_NRF52_ARM_MARGIN_TICKS RSTX_NRF52_US_TICKS(20U)

/* The longer of two leads, as a constant expression (the port
 * descriptors' initializers use it). */
#define RSTX_NRF52_LEAD_MAX(a, b) ((a) > (b) ? (a) : (b))

/* ------------------------------------------------------------------ */
/* Bluetooth LE 1M                                                     */
/* ------------------------------------------------------------------ */

/*
 * Shape constants of the BLE 1M PHY, in on-air octets. The port
 * descriptor's psdu_offset / min_schedule_lead and the PHY descriptor
 * below are both composed from these, so the two can never disagree.
 *
 *   sync header : 1 preamble octet + 4 access-address octets
 *   PHY header  : the BLE LL PDU header, S0 (LLID) + LENGTH
 */
/* CRC octets the Bluetooth link layer appends after the PDU. Not
 * counted by the LENGTH octet, which is what crc_in_length says. */
#define RSTX_NRF52_BLE_CRC_OCTETS  3U
#define RSTX_NRF52_BLE_SYNC_OCTETS 5U
#define RSTX_NRF52_BLE_HDR_OCTETS  2U

/* PacketBuffer head reservation: the PHY header, which EasyDMA reads
 * on TX and writes on RX immediately ahead of the PSDU. */
#define RSTX_NRF52_BLE_PSDU_OFFSET RSTX_NRF52_BLE_HDR_OCTETS

/* Arm-to-PTA span: ramp-up + sync header + PHY header = 96 us. The
 * receive arm listens this far ahead of rx_min_at. */
#define RSTX_NRF52_BLE_LEAD_TICKS                                        \
	(RSTX_NRF52_RAMPUP_FAST_TICKS +                                  \
	 (RSTX_NRF52_BLE_SYNC_OCTETS + RSTX_NRF52_BLE_HDR_OCTETS) *      \
		 RSTX_NRF52_OCTET_1M_TICKS)

/*
 * Transmit lead for this PHY: how far ahead of tx_at the transmit
 * compare fires before phyTxRmarkerOffset is added, which is the
 * PHY-characteristic offset a transmission is armed with and the
 * reference that offset counts beyond. It is a LOWER bound of the span
 * from the compare to the PTA at the antenna rather than the nominal
 * span above, because the offset is unsigned and is left the
 * non-negative remainder: the TXEN-to-ADDRESS span measured on the
 * project bench's three nRF52840 DKs, plus the PHY header's airtime,
 * rounded down to whole microseconds - 95 us, 624 ns under that
 * population's span. The ADDRESS event marks the radio's own progress
 * through the frame, which the antenna follows rather than leads, so a
 * span measured to it bounds the span to the antenna from below. It is
 * a bound for the population measured and for the one nRF52832
 * measured beside it, 500 ns under that part's median span: boards
 * whose span runs shorter by more than that margin need this constant
 * lowered, since no unsigned offset can move the compare later.
 */
#define RSTX_NRF52_BLE_TX_LEAD_TICKS RSTX_NRF52_US_TICKS(95U)

/*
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
 * starts, plus at least 8 us - 118 us.
 */
#define RSTX_NRF52_BLE_TX_PATH_TICKS RSTX_NRF52_US_TICKS(118U)

/* Port min_schedule_lead for this PHY: the longer of what the receive
 * arm needs, the arm-to-PTA span plus the arm margin (116 us), and
 * what the transmit arm needs, its lead plus the transmit path (213
 * us). One bound serves both schedule commands, so it is the transmit
 * one. */
#define RSTX_NRF52_BLE_SCHEDULE_LEAD                                      \
	RSTX_NRF52_LEAD_MAX(RSTX_NRF52_BLE_LEAD_TICKS +                    \
				    RSTX_NRF52_ARM_MARGIN_TICKS,           \
			    RSTX_NRF52_BLE_TX_LEAD_TICKS +                 \
				    RSTX_NRF52_BLE_TX_PATH_TICKS)

/* Port pta_air_lead for this PHY: the part of the span above that is
 * ON AIR ahead of the PTA - the access address and the two-octet LL
 * header, 56 us - and neither the ramp-up nor the arm margin, which
 * are radio readiness and not a transmission. */
#define RSTX_NRF52_BLE_PTA_AIR_LEAD                                      \
	((RSTX_NRF52_BLE_SYNC_OCTETS + RSTX_NRF52_BLE_HDR_OCTETS) *      \
	 RSTX_NRF52_OCTET_1M_TICKS)

/*
 * What the LENGTH octet can ANNOUNCE, which is a different quantity
 * from what this profile may carry. It bounds the airtime of a foreign
 * frame this receiver locks onto - eight bits, so 255 octets after the
 * header, whoever sent it.
 */
#define RSTX_NRF52_BLE_LENGTH_FIELD_MAX 255U

/*
 * The Bluetooth packet profile: a Data Physical Channel PDU. The PHY
 * descriptor and the PORT descriptor are both composed from the
 * constants below, so the two cannot disagree about what the frame is -
 * the port's bound is what the RAL rejects a transmission against, and
 * the PHY's is what the radio's MAXLEN is programmed from.
 *
 * PHY_MAX_PSDU_LENGTH is not the LENGTH field's range: a fixed-header
 * profile is legal only over the payload lengths its own PDU kind
 * admits. A Data Physical Channel PDU's payload is at most 251 octets
 * (Bluetooth Core 6.3, Vol 6 Part B, section 2.4), so the bound is the
 * payload's, and no PSDU of 252 to 255 octets is a payload any Data PDU
 * may carry. The MIC a secured frame of this binding airs counts inside
 * the bound, as on every PHY: the complete on-air PSDU is `psdu_length`
 * plus `micSize` and may not exceed PHY_MAX_PSDU_LENGTH (ral-overview.md
 * "PSDULength"), so a secured PSDU is at most 251 less the MIC and its
 * Length field at most 251.
 */
#define RSTX_NRF52_BLE_MAX_PSDU     251U
/* The CRC follows the PDU, so the PSDU carries no check field of its own
 * (the port's `psdu_fcs_octets`). */
#define RSTX_NRF52_BLE_PSDU_FCS_OCTETS 0U

/*
 * Bluetooth channel plan: 0..36 are the general-purpose channels the
 * data physical channel uses, 37..39 the primary advertising ones
 * (Vol 6 Part B, section 1.4.1). The accepted range is the group its
 * PDU kind belongs to and not the whole plan: a Data PDU on 37 is a
 * frame of the standard on a carrier the standard reserves to another
 * PDU kind. Default 36 = 2478 MHz, clear of the advertising channels
 * and of the 2.4 GHz Wi-Fi centers.
 */
#define RSTX_NRF52_BLE_CHANNEL_MIN         0U
#define RSTX_NRF52_BLE_CHANNEL_MAX        36U
#define RSTX_NRF52_BLE_CHANNEL_DEFAULT    36U

/*
 * The profile's S0 octets sit beside its bounds, because a PDU kind and
 * the lengths it may carry are one choice (see s0_short).
 *
 * LLID 0b10 starts an L2CAP message or carries a complete one, and an LL
 * Data PDU under it "shall not have the Length field set to 0 and should
 * not have it set to less than 4" (Bluetooth Core 6.3, Vol 6 Part B,
 * 2.4.1); below 4 the profile airs LLID 0b01, the continuation kind, of
 * which the Empty PDU is the Length 0 case. */
#define RSTX_NRF52_BLE_PROFILE_S0       0x02U
#define RSTX_NRF52_BLE_PROFILE_S0_SHORT 0x01U
/* The first Length the profile airs under RSTX_NRF52_BLE_PROFILE_S0. */
#define RSTX_NRF52_BLE_PROFILE_S0_MIN_LENGTH 4U

/* Detection interval, PHY-characteristic part, which is this port's to
 * pick: the sync header airtime rounded up to a whole multiple of 100
 * us. 40 us of Bluetooth preamble and access address become 100 us. A
 * client reads the bound the binding serves, `phyDetectionInterval`, and
 * never this part. */
#define RSTX_NRF52_BLE_DETECT_TICKS RSTX_NRF52_US_TICKS(100U)

/* The two accuracy bounds this port DECLARES, its
 * TX_PLACEMENT_ACCURACY and TRX_MEASUREMENT_ACCURACY; what each
 * bound means - the residual with calibration in effect, total error
 * random term included - and the provenance rule are this project's,
 * and the populations behind the terms are the bench's per-PHY
 * rmarker calibration and receive-window residual measurements.
 *
 * One limit binds BOTH directions and is stated once: every figure
 * this bench can take is differential - board against board, or a
 * chain against its own nominal - and a bias common to the whole
 * population is invisible to all of them, since an absolute on-air
 * PTA needs an RF reference this bench does not have. The stored
 * calibration pair itself is fitted to the cross-board grid, so each
 * declared bound is measured differential terms plus a declared
 * allowance for the common term no differential reaches.
 *
 * The measurement bound's differential terms: the calibrated
 * systematic residual is under a tick, the worst per-frame excursion
 * within one re-anchor period is under 600 ns on either PHY, and the
 * instrument floor puts the true figure above the quoted one - one
 * microsecond covers them with about 400 ns left as the receive
 * chain's allowance. The placement bound is wider because the
 * transmit chain's common term has the larger known member - the
 * capture-to-air earliness, for which an RF-verified
 * half-microsecond figure exists - so its allowance is the second
 * microsecond, declared rather than measured. Both values are shared
 * by the two PHYs because the populations bound them together; a PHY
 * measured apart would get its own pair here. */
#define RSTX_NRF52_TX_PLACEMENT_ACCURACY_TICKS  RSTX_NRF52_US_TICKS(2U)
#define RSTX_NRF52_TRX_MEASUREMENT_ACCURACY_TICKS RSTX_NRF52_US_TICKS(1U)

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
#define RSTX_NRF52_IEEE_SYNC_OCTETS 5U
#define RSTX_NRF52_IEEE_HDR_OCTETS  1U
#define RSTX_NRF52_IEEE_FCS_OCTETS  2U

/* The PHR as the RADIO stores it: the port programs the Frame Length as
 * a 7-bit LENGTH field and the Reserved bit as a 1-bit S1 field, so the
 * Reserved bit is never read into the length, and the RADIO stores each
 * of S0, LENGTH and S1 as an octet of its own whatever its width on
 * air. One octet on air, two in RAM: the LENGTH octet, then the S1
 * octet. */
#define RSTX_NRF52_IEEE_RAM_HDR_OCTETS 2U

/* The FCS is the PSDU's own last two octets on this PHY: the MAC Footer
 * of the frame the PSDU is (the port's `psdu_fcs_octets`). The radio
 * computes it on transmit and the port delivers the received one there
 * (rstx_nrf52_phy_fcs_octets). */
#define RSTX_NRF52_IEEE_PSDU_FCS_OCTETS RSTX_NRF52_IEEE_FCS_OCTETS

/* PacketBuffer head reservation: the PHR as the RADIO stores it, its
 * Frame Length octet and its Reserved-bit octet. */
#define RSTX_NRF52_IEEE_PSDU_OFFSET RSTX_NRF52_IEEE_RAM_HDR_OCTETS

/*
 * The margin is the stored PHR - its Frame Length octet and its
 * Reserved-bit octet - and nothing else. In 802.15.4 mode the RADIO
 * stores the PHR, the octets it counts less the FCS, and then a
 * link-quality octet where the FCS would begin (nRF52840 PS "Receive
 * sequence"; nrf_802154_core.c, which stores the PHR as one octet, reads
 * it at data[data[0] - 1], and behind this port's two stored PHR octets
 * it lands at buffer_data[buffer_data[0]]). That is the PSDU's own first
 * FCS octet, which the port overwrites with the received FCS when the
 * reception concludes, so nothing is written past the PSDU. PCNF1.MAXLEN
 * is compared against the on-air Frame Length, and the PSDU counts the
 * octets it does, so a buffer of PSDU plus bufferSpaceMargin affords a
 * MAXLEN equal to its PSDU bound.
 */
#define RSTX_NRF52_IEEE_BUFFER_MARGIN RSTX_NRF52_IEEE_PSDU_OFFSET

/*
 * PHY_MAX_PSDU_LENGTH. IEEE 802.15.4-2024 bounds the PSDU at 127
 * octets for this PHY (phyMaxPacketSize, 12.3.2, Table 12-2, printed
 * page 601), the FCS among them, and the RAL PSDU is that standard's.
 */
#define RSTX_NRF52_IEEE_MAX_PSDU 127U

/* The widest PSDU and the widest PHY header shell as EasyDMA reads it
 * across the PHYs this port binds, which is what a frame this port
 * composes for itself has to fit together with the MIC behind it: the
 * sealed frame's storage is one area for the one operation a RAL holds,
 * sized here rather than per PHY so a build binding either descriptor is
 * the same object. Both PHYs store a two-octet shell; nrf52_phy.c holds
 * the IEEE one to this bound. */
#define RSTX_NRF52_TX_MAX_PSDU RSTX_NRF52_BLE_MAX_PSDU
#define RSTX_NRF52_TX_HDR_MAX  RSTX_NRF52_BLE_PSDU_OFFSET

/* The standard that defines each PHY: what the Configuration Service
 * consults before serving an attribute whose definition
 * ral-config-service.md imports from IEEE 802.15.4-2024. One constant
 * per PHY, named by the PHY descriptor's `standard` and by the port
 * descriptor's `phy_standard`, so the descriptor a host suite can read
 * and the one the RAL reads cannot disagree. */
#define RSTX_NRF52_BLE_PHY_STANDARD  RSTX_RAL_PHY_STANDARD_BLUETOOTH
#define RSTX_NRF52_IEEE_PHY_STANDARD RSTX_RAL_PHY_STANDARD_IEEE_802_15_4

/* Arm-to-PTA span: ramp-up + sync header + PHY header = 232 us. The
 * receive arm listens this far ahead of rx_min_at. */
#define RSTX_NRF52_IEEE_LEAD_TICKS                                       \
	(RSTX_NRF52_RAMPUP_FAST_TICKS +                                  \
	 (RSTX_NRF52_IEEE_SYNC_OCTETS + RSTX_NRF52_IEEE_HDR_OCTETS) *    \
		 RSTX_NRF52_OCTET_250K_TICKS)

/* Transmit lead for this PHY, on the rule and for the population the
 * Bluetooth one states: the measured TXEN-to-ADDRESS span plus the
 * PHR's airtime, rounded down to whole microseconds - 212 us, 498.5 ns
 * under the measured span. It is 20 us short of the nominal span
 * because the ADDRESS event comes that much sooner after TXEN than the
 * nominal ramp-up and sync header predict. A pin span cannot tell how
 * much of that is the sync header reaching the air sooner and how much
 * the event firing early against it; the lead is a lower bound either
 * way, because the antenna trails the event. */
#define RSTX_NRF52_IEEE_TX_LEAD_TICKS RSTX_NRF52_US_TICKS(212U)

/* The transmit path on this PHY, on the rule the Bluetooth one states
 * and measured on the same part: its slowest frame shape is the
 * integrity code behind two authenticated octets and one encrypted one,
 * all three fetched before the bit counter starts here - 121 us. */
#define RSTX_NRF52_IEEE_TX_PATH_TICKS RSTX_NRF52_US_TICKS(121U)

/* Port min_schedule_lead for this PHY: the longer of the receive arm's
 * 252 us and the transmit arm's 333 us, so 333 us. */
#define RSTX_NRF52_IEEE_SCHEDULE_LEAD                                     \
	RSTX_NRF52_LEAD_MAX(RSTX_NRF52_IEEE_LEAD_TICKS +                   \
				    RSTX_NRF52_ARM_MARGIN_TICKS,           \
			    RSTX_NRF52_IEEE_TX_LEAD_TICKS +                \
				    RSTX_NRF52_IEEE_TX_PATH_TICKS)

/* Port pta_air_lead for this PHY: the preamble, the SFD and the PHR
 * that precede the PSDU on air, 192 us, and nothing else. */
#define RSTX_NRF52_IEEE_PTA_AIR_LEAD                                     \
	((RSTX_NRF52_IEEE_SYNC_OCTETS + RSTX_NRF52_IEEE_HDR_OCTETS) *    \
	 RSTX_NRF52_OCTET_250K_TICKS)

/* IEEE 802.15.4 2450 MHz channel plan: 11..26 at 2405 + 5(k-11) MHz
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
#define RSTX_NRF52_IEEE_CHANNEL_MAX     26U
#define RSTX_NRF52_IEEE_CHANNEL_DEFAULT 25U

/* Detection interval: the same rounding rule as Bluetooth's, over a
 * sync header of 160 us (4 preamble octets plus the SFD). */
#define RSTX_NRF52_IEEE_DETECT_TICKS RSTX_NRF52_US_TICKS(200U)

/* ------------------------------------------------------------------ */
/* Channel plans                                                       */
/* ------------------------------------------------------------------ */

/** Channel-plan kinds a PHY descriptor can select. */
enum rstx_nrf52_chmap {
	/* Bluetooth channel plan (Core specification): data channels
	 * 0..36 at 2404 + 2k MHz (0..10) and 2428 + 2(k-11) MHz
	 * (11..36), advertising channels 37/38/39 at 2402/2426/2480 MHz.
	 * The whitening IV is the channel index itself. */
	RSTX_NRF52_CHMAP_BLE = 0,
	/* IEEE 802.15.4 2450 MHz plan: channels 11..26 at
	 * 2405 + 5(k-11) MHz. No whitening, hence no IV. */
	RSTX_NRF52_CHMAP_IEEE = 1,
};

/**
 * The parameters of one PHY, as its own standard defines them. Adding
 * a PHY means adding a descriptor plus the port descriptor that names
 * it - never a runtime branch in the arm path.
 *
 * Timing fields are radio ticks at RSTX_NRF52_TICK_FREQ_HZ and are
 * nominal: silicon residuals are the rmarker calibration
 * attributes, which the port applies on top.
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
	 * split into a length and a Reserved bit is two octets in RAM. The
	 * port writes them there before a TX (rstx_nrf52_phy_hdr_encode);
	 * s0_value is the fixed S0 octet where the PHY has one, and
	 * s0_short is the one a frame whose length field is below
	 * s0_min_length takes.
	 *
	 * They differ on Bluetooth because the standard bounds the LLID
	 * that carries an L2CAP message from below: an LL Data PDU under
	 * LLID 0b10 may not have Length 0 and should not have one below
	 * 4, and the kind that may is LLID 0b01, whose Length 0 case is
	 * the Empty PDU. The RAL accepts every PSDU length from zero, so
	 * the choice is made here per transmission, from the Length the
	 * frame airs, rather than refused at intake.
	 */
	uint8_t hdr_octets;
	uint8_t ram_hdr_octets;
	uint8_t s0_value;
	uint8_t s0_short;
	uint8_t s0_min_length; /**< First length field value s0_value
				*   airs under. */

	/* CRC (the checksum never covers the sync header). */
	uint8_t crc_len;    /**< CRC octets. */
	uint8_t crc_addr_mode; /**< CRCCNF.SKIPADDR (nrf_radio_crc_addr_t). */
	bool crc_in_length; /**< PCNF0.CRCINC: the on-air LENGTH octet
			     *   counts the CRC octets (802.15.4 PHR). */
	/** Octets of the CRC that are the PSDU's own last octets, because
	 *  the PHY's standard counts its checksum inside its PSDU (the
	 *  802.15.4 FCS, the MAC Footer) rather than after it. What the
	 *  PSDU counts rather than what the length field counts, which is
	 *  crc_in_length's and what PCNF0.CRCINC is programmed from; the
	 *  port descriptor publishes the same constant as `psdu_fcs_octets`. */
	uint8_t psdu_fcs_octets;
	uint32_t crc_poly;  /**< CRCPOLY register value. */
	uint32_t crc_init;  /**< CRCINIT register value. */

	/* Access address: BASE0 plus the PREFIX0 octet (balen > 0). */
	uint32_t base0;
	uint8_t prefix0;
	/** RADIO.SFD value, or 0 where the PHY has no SFD register
	 *  meaning (the port then leaves the register alone). */
	uint32_t sfd;

	/**
	 * Octets EasyDMA writes AFTER the received PSDU: PacketBuffer
	 * tailroom the port must keep free. 0 on both PHYs this port
	 * binds: the link-quality octet the radio writes in 802.15.4 mode
	 * lands on the PSDU's own first FCS octet (nRF52840 PS "Receive
	 * sequence", and nrf_802154_core.c reads it at data[data[0] - 1]),
	 * which the port then overwrites with the received FCS.
	 */
	uint8_t rx_tail_octets;

	/*
	 * Airtime and lead. The receive CC fires rampup + sync header +
	 * PHY header ticks before rx_min_at and the transmit CC
	 * tx_lead_ticks before tx_at, so on both paths the instant named
	 * is the PSDU's start on air and not the sync header's - the
	 * anchor conversion, expressed per PHY.
	 */
	uint16_t octet_ticks;         /**< Air time of one PSDU octet.
				       *   The two airtimes below are
				       *   multiples of it, and the
				       *   frame-end and arrival arithmetic
				       *   count by it. */
	uint16_t rampup_ticks;        /**< TXEN/RXEN to READY. */
	uint16_t preamble_addr_ticks; /**< Preamble + access address or SFD. */
	uint16_t hdr_air_ticks;       /**< PHY-header air (hdr_octets). */
	uint16_t tx_lead_ticks;       /**< Transmit compare to the PTA at
				       *   the antenna, lower bound. */
	uint16_t detect_ticks;        /**< Detection interval, PHY part. */

	/* Limits and channel plan. */
	uint16_t phy_max_psdu_length; /**< PHY_MAX_PSDU_LENGTH. */
	uint16_t channel_min;
	uint16_t channel_max;
	uint16_t default_channel;
	/** The standard that defines this PHY, which is what the
	 *  Configuration Service reads before serving an attribute group
	 *  only the PHYs of one standard belong to (the Bluetooth pair).
	 *  It also settles which case `phyCurrentCode`'s zero is served
	 *  under - a PHY IEEE 802.15.4-2024 defines or one it does not -
	 *  which the service does not read it for. The port descriptor
	 *  beside this one publishes the same value as `phy_standard`,
	 *  both from the per-PHY constant below, so the two cannot drift;
	 *  this copy is the one a host suite can read. */
	enum rstx_ral_phy_standard standard;
	uint8_t chmap; /**< enum rstx_nrf52_chmap. */
};

/* Arm-to-PTA span of a PHY: the lead the receive CC fires before
 * rx_min_at, so the radio is listening when a PSDU the window names
 * can begin. The port's min_schedule_lead is the longer of this plus the
 * arm margin and the transmit lead plus the PHY's transmit path,
 * expressed for the bound PHY as a compile-time constant
 * (RSTX_NRF52_BLE_SCHEDULE_LEAD / _IEEE_), so it covers both arms. */
static inline uint32_t rstx_nrf52_phy_lead(const struct rstx_nrf52_phy *phy)
{
	return (uint32_t)phy->rampup_ticks + phy->preamble_addr_ticks +
	       phy->hdr_air_ticks;
}

/* Transmit lead of a PHY: how far ahead of tx_at the transmit CC fires
 * before the client's phyTxRmarkerOffset is added. A lower bound of the
 * compare-to-PTA span on the population the constants above were
 * measured on, rather than the nominal span above, so the offset left
 * to calibrate there is not negative. */
static inline uint32_t rstx_nrf52_phy_tx_lead(const struct rstx_nrf52_phy *phy)
{
	return phy->tx_lead_ticks;
}

/*
 * How far before the receive arm's entry sample a window's extended
 * time starts. The PTA a reception determines is its ADDRESS capture,
 * which follows the arm, plus the PHY header's airtime less
 * phyRxRmarkerOffset, a 32-bit count, so nothing a reception judges
 * lies further than this before the sample.
 */
#define RSTX_NRF52_PHY_WINDOW_BACK_TICKS ((uint64_t)1 << 32)

/*
 * A receive window in time extended from the arm. Every instant a
 * reception judges - the arm's sample, the PTA it determines, its
 * END capture, the counter at a cut - is placed by its distance from
 * `origin`, which the arm puts ahead of all of them, so a distance
 * is exact for any instant less than 2^64 ticks past the origin:
 * over 36,000 years at the port's 16 MHz, which no reception
 * outlives. The window's own edges are distances from the same
 * origin:
 *
 *  - `min` is rx_min_at's, exact because intake admits rx_min_at at
 *    most half a period after the sample it takes, and the arm
 *    samples after intake;
 *  - `max` is the window's END: the first instant at or after rx_min_at
 *    carrying rx_max_at's value, `min` increased by (rx_max_at -
 *    rx_min_at) modulo 2^64. Every span is a window, the zero span
 *    included, and one that would end 2^64 or more ticks past the
 *    origin is held at the last distance a 64-bit count names.
 *
 * Ordering captures and deadlines by these distances rather than by
 * signed differences of counter values is what lets a window end, and
 * a deadline hung from it, lie half a period or more ahead: a signed
 * difference reads such an instant as already gone.
 */
struct rstx_nrf52_phy_window {
	uint64_t origin;
	uint64_t min;
	uint64_t max;
};

/* A sum of two tick distances, held at UINT64_MAX where it would pass
 * it: the last distance a 64-bit count names, and one no reception
 * reaches (struct rstx_nrf52_phy_window). */
static inline uint64_t rstx_nrf52_phy_ticks_add(uint64_t a, uint64_t b)
{
	return (b > UINT64_MAX - a) ? UINT64_MAX : a + b;
}

/* The window a receive arm declares, from its entry sample `now`. */
static inline struct rstx_nrf52_phy_window
rstx_nrf52_phy_window(uint64_t now, uint64_t rx_min_at, uint64_t rx_max_at)
{
	struct rstx_nrf52_phy_window w;

	w.origin = now - RSTX_NRF52_PHY_WINDOW_BACK_TICKS;
	w.min = rx_min_at - w.origin;
	w.max = rstx_nrf52_phy_ticks_add(w.min, rx_max_at - rx_min_at);
	return w;
}

/*
 * Ticks from `now` to the detection deadline of a scan = false RX,
 * whose anchor is rx_min_at: the deadline is
 * rx_min_at + (detect_ticks + (rx_max_at - rx_min_at)), which is the
 * window's end increased by detect_ticks. The window span reaches the
 * deadline through the window's end and must not be added again -
 * doing so charges the client's uncertainty twice and, for a
 * whole-slot discovery window, lands the deadline a slot past the slot
 * it bounds.
 *
 * A window whose end already passed at this sample (a late arm, after
 * intake validated the target) contributes nothing: the deadline is
 * then the bare detection interval from now.
 */
static inline uint64_t
rstx_nrf52_phy_detect_dt(const struct rstx_nrf52_phy *phy,
			 const struct rstx_nrf52_phy_window *w, uint64_t now)
{
	uint64_t pos = now - w->origin;
	uint64_t remain = (w->max > pos) ? w->max - pos : 0U;

	return rstx_nrf52_phy_ticks_add(remain, phy->detect_ticks);
}

/*
 * Which instant a locked reception's frame deadline is measured from,
 * as its distance from the window's origin: rx_max_at, the instant the
 * Description sentence names, with scan set or not - the window's end.
 * Every judgement of the deadline - at the frame lock and on the END
 * capture - takes its anchor from here, so they cannot disagree about
 * which instant they bound.
 */
static inline uint64_t
rstx_nrf52_phy_frame_anchor(const struct rstx_nrf52_phy_window *w)
{
	return w->max;
}

/*
 * The frame deadline of a locked reception as its distance from the
 * window's origin: the anchor above increased by frame_timeout, added
 * unwrapped and held at the last distance a 64-bit count names, where
 * frame_timeout is an interval the RAL admits over the whole of
 * RalInstant's range and 0 means the client asked for no deadline at
 * all.
 */
static inline uint64_t
rstx_nrf52_phy_frame_deadline(const struct rstx_nrf52_phy_window *w,
			      uint64_t frame_timeout)
{
	return rstx_nrf52_phy_ticks_add(rstx_nrf52_phy_frame_anchor(w),
					frame_timeout);
}

/*
 * Ticks from `now` to the frame deadline of a locked reception.
 * Sampled at the frame lock, which may be past the deadline itself,
 * since a client is free to pass a frame_timeout shorter than the frame
 * it then hears. A deadline already reached returns 0, and the lock
 * reads 0 as a deadline spent: the reception concludes
 * ERROR_FRAME_TIMEOUT there, the deadline applying after successful
 * frame detection.
 *
 * This is not a PHY property - no field of the descriptor appears in
 * it - and it lives here because the port's arithmetic is what the
 * host suite can execute, and this is arithmetic the port must not get
 * wrong twice.
 */
static inline uint64_t
rstx_nrf52_phy_frame_dt(const struct rstx_nrf52_phy_window *w, uint64_t now,
			uint64_t frame_timeout)
{
	uint64_t pos = now - w->origin;
	uint64_t deadline = rstx_nrf52_phy_frame_deadline(w, frame_timeout);

	return (deadline > pos) ? deadline - pos : 0U;
}

/*
 * Kernel ticks to arm for a deadline dt radio ticks away. The RX
 * detection deadline and the frame deadline both run on a k_timer (the
 * v1 limitation stated in nrf52_port.c), and the conversion may only
 * ever LENGTHEN a deadline - a kernel timer firing inside the interval
 * it bounds would time out a frame still arriving - so the quotient
 * rounds up and one whole kernel tick is added on top, because a
 * relative kernel timeout runs from the next tick announcement, not
 * from the instant it was armed. Both deadline sites in the port use
 * this one conversion, so the rounding rule cannot be right at one and
 * wrong at the other.
 *
 * Not a PHY property, and here for the same reason as the deadline
 * helpers above: it is arithmetic the host suite can execute. No
 * overflow for any dt a deadline helper returns, a distance held at
 * UINT64_MAX included (rstx_nrf52_phy_ticks_add): dt is split at the
 * radio rate before it is scaled, so the remainder's product is a
 * remainder below the radio rate times the kernel rate - both below
 * 2^32 - and the quotient's product is a part of the result, which is
 * dt scaled by the kernel rate over the radio's, plus at most two
 * ticks. At a kernel rate at most half the radio's that is below 2^63,
 * the range of a relative kernel tick count (nrf52_port.c holds the
 * build to that rate).
 */
static inline uint64_t rstx_nrf52_phy_deadline_kticks(uint64_t dt,
						      uint32_t sys_ticks_per_sec)
{
	return dt / RSTX_NRF52_TICK_FREQ_HZ * sys_ticks_per_sec +
	       ((dt % RSTX_NRF52_TICK_FREQ_HZ) * sys_ticks_per_sec +
		(RSTX_NRF52_TICK_FREQ_HZ - 1U)) /
		       RSTX_NRF52_TICK_FREQ_HZ + 1U;
}

/*
 * Whether a locked reception's END capture landed past the frame
 * deadline, anchor + frame_timeout - the same deadline the frame timer
 * is armed against (rstx_nrf52_phy_frame_deadline,
 * rstx_nrf52_phy_frame_dt), judged on the exact capture. Both place the
 * capture and the deadline by their distances from the window's
 * origin, so a frame cannot be admitted by one rule at the lock and
 * condemned by the other at its end. The edge is inclusive on the
 * conforming side: a frame ending exactly at the deadline spent
 * exactly its budget. Callers gate on frame_timeout > 0, since 0 means
 * "no deadline".
 */
static inline bool
rstx_nrf52_phy_end_past_deadline(const struct rstx_nrf52_phy_window *w,
				 uint64_t t_end, uint64_t frame_timeout)
{
	return t_end - w->origin >
	       rstx_nrf52_phy_frame_deadline(w, frame_timeout);
}

/*
 * How late the port's detection deadline can conclude, past the
 * nominal rx_max_at + detect_ticks. The deadline runs on a kernel
 * timer, and every term below LENGTHENS it deliberately - concluding
 * early would time out a frame still arriving:
 *
 *  - the radio-to-kernel tick conversion rounds up (the kernel rate
 *    need not divide the radio rate): under 1 tick,
 *  - the port adds one tick on top of that rounding: 1 tick,
 *  - a relative kernel timeout runs from the next tick announcement,
 *    not from the instant it was armed: under 1 tick.
 *
 * Three kernel ticks bound THAT part. What follows it is the work-item
 * handoff - system-clock ISR to k_work to the RAL event to the
 * client's next command - and no constant bounds that: it is a
 * software path whose length belongs to the application, not to this
 * port. The path term reserves three more kernel ticks plus the arm
 * margin for it, which is a MEASUREMENT and not a derivation: on the
 * project bench, with an idle system workqueue, 81 us of total slack
 * loses every window, 142 us wins 60 of 216 (so the real sum straddles
 * it, 4.65 kernel ticks) and 203 us holds all 385. An application that
 * keeps the system workqueue busy can exceed it: Core places the next
 * action after the interval this port declares, and nothing in Core
 * widens it.
 *
 * The slack is served as part of rx_detect_ticks rather than hidden in
 * the port, because an upper layer that bounds a slot by this deadline
 * has to place the next action AFTER the worst case, not after the
 * nominal one: sizing the slot tail against the nominal value is
 * exactly one lead too tight, and shows as a follower that scans every
 * SECOND timeframe because its next window loses the race at RAL
 * intake.
 *
 * Parameterized by the kernel tick rate so the host suite can execute
 * the arithmetic at the target's rate; the port instantiates them with
 * CONFIG_SYS_CLOCK_TICKS_PER_SEC.
 */
#define RSTX_NRF52_KERNEL_TICK_TICKS(sys_hz) \
	((RSTX_NRF52_TICK_FREQ_HZ + (sys_hz) - 1U) / (sys_hz))

/* Bounded above: kernel-timer quantization (the three terms). */
#define RSTX_NRF52_DETECT_QUANT_TICKS(sys_hz) \
	(3U * RSTX_NRF52_KERNEL_TICK_TICKS(sys_hz))
/* Measured, not derived: the work-item handoff to the client's next arm. */
#define RSTX_NRF52_DETECT_PATH_TICKS(sys_hz) \
	(3U * RSTX_NRF52_KERNEL_TICK_TICKS(sys_hz) + \
	 RSTX_NRF52_ARM_MARGIN_TICKS)

#define RSTX_NRF52_DETECT_SLACK_TICKS(sys_hz) \
	(RSTX_NRF52_DETECT_QUANT_TICKS(sys_hz) + \
	 RSTX_NRF52_DETECT_PATH_TICKS(sys_hz))

/*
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
 * the host suite can execute.
 */
static inline bool
rstx_nrf52_phy_pta_past_window(const struct rstx_nrf52_phy_window *w,
			       uint64_t t_rx)
{
	return t_rx - w->origin > w->max;
}

/*
 * Whether a reception's PTA fell earlier than the window the client
 * declared - the lower edge's twin of the judgement above, inclusive at
 * rx_min_at (a PTA exactly there is inside the window). Both judgements
 * place the PTA by its distance from the window's origin, and the
 * window's end is never below its start, so no PTA is both.
 *
 * The band is real: the radio listens ahead of rx_min_at by the PHY
 * lead - a scan from its arm - and can lock on a shortened preamble,
 * so a frame whose PTA precedes the window is one this receiver can
 * lock.
 */
static inline bool
rstx_nrf52_phy_pta_ahead_of_window(const struct rstx_nrf52_phy_window *w,
				   uint64_t t_rx)
{
	return t_rx - w->origin < w->min;
}

/*
 * Whether the ADDRESS capture disregards the reception it locates: the
 * PTA precedes rx_min_at. Such a PPDU is not a detected frame of this
 * command, with scan set or not: the port takes the radio off it
 * without reporting it, puts the radio back to listening and leaves the
 * detection deadline armed, so the window stays open for a frame inside
 * it. A PTA past the window's end is not disregarded but concludes
 * ERROR_PTA_TIMEOUT (rstx_nrf52_phy_pta_past_window).
 */
static inline bool
rstx_nrf52_phy_lock_disregards(const struct rstx_nrf52_phy_window *w,
			       uint64_t t_rx)
{
	return rstx_nrf52_phy_pta_ahead_of_window(w, t_rx);
}

/*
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
 * Raw like the END capture it stands in for; no rmarker enters either.
 */
static inline uint64_t rstx_nrf52_phy_frame_end(const struct rstx_nrf52_phy *phy,
						uint64_t t_end,
						uint64_t t_address,
						uint16_t psdu_length,
						uint16_t room)
{
	if (psdu_length <= room) {
		return t_end;
	}
	return t_address + phy->hdr_air_ticks +
	       ((uint64_t)psdu_length +
		(phy->crc_in_length ? 0U : phy->crc_len)) * phy->octet_ticks;
}

/*
 * Whether the END capture concludes a reception or leaves it to the
 * frame timer. A frame the length field announces past its deadline is
 * timed out, and where the radio stopped short of that deadline - a
 * truncated reception - the deadline has not yet come when END is
 * judged: the status is settled at the deadline and emitted after it,
 * never before, which is what the timer armed at the lock already does.
 */
static inline bool rstx_nrf52_phy_end_waits_for_the_deadline(
	enum rstx_ral_status status, bool deadline_reached_at_end)
{
	return status == RSTX_RAL_ERROR_FRAME_TIMEOUT &&
	       !deadline_reached_at_end;
}

/*
 * What a reception was found to be at an instant the port can conclude
 * it - its ADDRESS capture or its END capture - one
 * flag per condition able to conclude it. Each site fills what it can
 * know and passes the rest as holding, and rstx_nrf52_phy_end_status
 * orders it.
 */
struct rstx_nrf52_phy_end_judgement {
	/* The PTA fell after rx_max_at (rstx_nrf52_phy_pta_past_window).
	 * Known from the ADDRESS capture on, and judged there: a reception
	 * the capture let through had its PTA inside the window, so the
	 * later sites pass it as false. */
	bool pta_late;
	/* The frame deadline is spent: at the capture, the anchor
	 * increased by frame_timeout is not after now; at END,
	 * where the frame ends (rstx_nrf52_phy_frame_end) lies past it. */
	bool deadline_past;
	/* The radio's checksum verified over what it stored. */
	bool crc_ok;
};

/*
 * The status a reception concludes with: the first condition in this
 * order that holds, SUCCESS where none does.
 *
 *  1. The PTA past rx_max_at. After successful frame detection, a PTA
 *     not detected by rx_max_at concludes ERROR_PTA_TIMEOUT.
 *     The condition is settled at rx_max_at, before any frame deadline
 *     anchored there can be spent, so it outranks that deadline.
 *  2. The frame deadline. A PPDU not received within frame_timeout
 *     concludes ERROR_FRAME_TIMEOUT, settled at the deadline's own
 *     instant, and the frame timer that reports it is only ever late: the
 *     END capture judges a frame that ends between the deadline and that
 *     report, and it has to reach the verdict the report would have,
 *     whatever the rungs below then say.
 *  3. The checksum.
 *
 * A PTA before rx_min_at has no rung: such a PPDU concludes nothing
 * (rstx_nrf52_phy_lock_disregards). Nor does the length field: the
 * port reports the length it states with a frame that ended, SUCCESS
 * or ERROR_FRAME_CORRUPTED, and the RAL refuses one the reception does
 * not accept, ahead of the checksum's verdict.
 *
 * Here rather than in the port because the order is the rule, and here
 * the host suite executes it.
 */
static inline enum rstx_ral_status
rstx_nrf52_phy_end_status(const struct rstx_nrf52_phy_end_judgement *j)
{
	if (j->pta_late) {
		return RSTX_RAL_ERROR_PTA_TIMEOUT;
	}
	if (j->deadline_past) {
		return RSTX_RAL_ERROR_FRAME_TIMEOUT;
	}
	if (!j->crc_ok) {
		return RSTX_RAL_ERROR_FRAME_CORRUPTED;
	}
	return RSTX_RAL_SUCCESS;
}

/*
 * RADIO.BCC for the PSDU trigger index psdu_index: the bit count, from
 * the instant the ADDRESS_BCSTART short starts the bit counter, at
 * which that octet has been received.
 *
 * The counter starts at the same anchor as everything else in this
 * port, the end of the sync header, so the PHY header lies INSIDE the
 * count: hdr_octets header octets and psdu_index + 1 PSDU octets. Those
 * are the header's octets ON AIR, not the head reservation it occupies
 * in RAM, which is wider where a field narrower than an octet is stored
 * in an octet of its own (802.15.4's Reserved bit, ram_hdr_octets). The
 * count is in bits, and a multiple of 8 as every user of this register
 * writes it.
 *
 * The caller has an index the RAL already bounded below
 * phy_max_psdu_length, so the widest value this can produce is
 * hdr_octets + phy_max_psdu_length octets - 257 on the Bluetooth PHY,
 * 2056 bits: comfortably inside BCC's 32-bit range, and inside uint32
 * arithmetic throughout.
 */
static inline uint32_t rstx_nrf52_phy_trigger_bcc(const struct rstx_nrf52_phy *phy,
						  uint16_t psdu_index)
{
	return ((uint32_t)phy->hdr_octets + psdu_index + 1U) * 8U;
}

/*
 * PSDU octets the RADIO may read from RAM ahead of the air on a
 * transmission. The nRF52840 Product Specification says the RADIO
 * reads the packet through EasyDMA during the transmission and states
 * no depth for the read, so this is a bound this port assumes rather
 * than a figure the part publishes, and a transmit commit deadline is
 * placed this many octets ahead of its octet's air. A deeper read
 * than this would air an octet committed after the RADIO read it,
 * which is what the bench measurement of the deadline exists to rule
 * out.
 */
#define RSTX_NRF52_TX_FETCH_OCTETS 4U

/*
 * RADIO.BCC for the commit deadline of PSDU octet k of a transmission:
 * the bit count, from the instant ADDRESS_BCSTART starts the counter,
 * at which the octet RSTX_NRF52_TX_FETCH_OCTETS ahead of k in the PPDU
 * after the sync header has gone out - the PHY header's octets on air,
 * then the PSDU's (rstx_nrf52_phy_trigger_bcc counts the same way). A
 * PPI route from BCMATCH to TASKS_DISABLE stops the radio there when
 * the octet is still uncommitted. Zero where that point lies at or
 * before the counter's start: the octet is then due by the instant the
 * radio starts, and a compare of zero is met the moment the counter
 * starts as well.
 */
static inline uint32_t rstx_nrf52_phy_tx_deadline_bcc(
	const struct rstx_nrf52_phy *phy, uint16_t k)
{
	uint32_t ahead = (uint32_t)phy->hdr_octets + k;

	return (ahead > RSTX_NRF52_TX_FETCH_OCTETS)
		       ? (ahead - RSTX_NRF52_TX_FETCH_OCTETS) * 8U
		       : 0U;
}

/*
 * On-air LENGTH octet for a frame that airs air_len octets after its
 * header - the PSDU, and the MIC of a protected transmission. The field
 * states exactly those octets on both PHYs: the Bluetooth Length counts
 * the payload and the MIC and no CRC, and the 802.15.4 PHR is the
 * PSDU's length, the FCS in its last two octets included
 * (PCNF0.CRCINC=Include), which the radio computes and airs in place of
 * the two octets it then does not read from RAM. The RAL has bounded
 * air_len by rstx_nrf52_phy_air_max, so it fits the octet: at most 251
 * on Bluetooth and 127 on 802.15.4, each bound counting the MIC.
 */
static inline uint8_t rstx_nrf52_phy_len_encode(const struct rstx_nrf52_phy *phy,
						uint16_t air_len)
{
	(void)phy;
	return (uint8_t)air_len;
}

/*
 * On-air S0 octet for a frame whose length field is air_len - the
 * octets after the PHY header, the PSDU and the MIC behind it where the
 * frame carries one - where the PHY has an S0 octet at all. The value
 * is keyed on that field rather than on the PSDU because the field is
 * what the standard constrains: on Bluetooth an LL Data PDU under LLID
 * 0b10 should not have a Length below 4, so a shorter frame takes
 * s0_short (LLID 0b01), and Length 0 is then the Empty PDU.
 * A PHY whose two values are equal has no such distinction and the
 * length does not reach the air through this octet.
 */
static inline uint8_t rstx_nrf52_phy_s0_encode(const struct rstx_nrf52_phy *phy,
					       uint16_t air_len)
{
	return air_len < phy->s0_min_length ? phy->s0_short : phy->s0_value;
}

/*
 * Where the LENGTH octet stands in the stored PHY header: after the S0
 * octets, and ahead of the S1 octet where the PHY has one. Bluetooth:
 * 1, behind the LLID octet. 802.15.4: 0, the Frame Length, with the
 * Reserved bit's octet behind it.
 */
static inline uint8_t rstx_nrf52_phy_len_index(const struct rstx_nrf52_phy *phy)
{
	return phy->s0len;
}

/*
 * The PHY header a transmission airs, written into the ram_hdr_octets
 * octets EasyDMA reads it from, for a frame whose length field is
 * air_len: the S0 octet where the PHY has one (rstx_nrf52_phy_s0_encode),
 * the LENGTH octet (rstx_nrf52_phy_len_encode), and the S1 octet where
 * the PHY has one. On 802.15.4 S1 is the PHR's Reserved bit, which is set
 * to zero on transmission (IEEE 802.15.4-2024 4.6), and it is written
 * rather than left to whatever the octet held, because the RADIO airs
 * the octet's low S1LEN bits as they stand.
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

/*
 * The widest run of octets this PHY's length field describes after its
 * header in a frame of this binding: the PSDU bound, which counts a
 * protected frame's MIC on every PHY, since the RAL keeps the PSDU and
 * its MIC inside it together. What a transmission's MAXLEN admits, and
 * what a received length field may state.
 */
static inline uint16_t rstx_nrf52_phy_air_max(const struct rstx_nrf52_phy *phy)
{
	return phy->phy_max_psdu_length;
}

/*
 * The length field a LENGTH octet carries: its low lflen bits, and none
 * above them. On 802.15.4 the field is the PHR's seven-bit Frame Length
 * and the octet's eighth bit is Reserved (IEEE 802.15.4-2024 13.1.3.1,
 * Figure 13-4), which a receiver ignores (4.6): the port programs that
 * bit as S1 so the RADIO stores it apart, and whatever the octet read
 * here holds above the field, it is not the length. Bluetooth's LENGTH
 * is the whole octet.
 */
static inline uint16_t rstx_nrf52_phy_len_field(const struct rstx_nrf52_phy *phy,
						uint8_t len_octet)
{
	return (uint16_t)(len_octet & ((1U << phy->lflen) - 1U));
}

/*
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
 * length at all, *psdu_length being 0 then; what the reception concludes
 * is the RAL's, which refuses the length the field states.
 */
static inline bool rstx_nrf52_phy_len_decode(const struct rstx_nrf52_phy *phy,
					     uint8_t len_octet,
					     uint16_t *psdu_length)
{
	int32_t len = (int32_t)rstx_nrf52_phy_len_field(phy, len_octet);

	if (len < (int32_t)phy->psdu_fcs_octets) {
		*psdu_length = 0U;
		return false;
	}
	if (len > (int32_t)rstx_nrf52_phy_air_max(phy)) {
		*psdu_length = 0U;
		return false;
	}
	*psdu_length = (uint16_t)len;
	return true;
}

/*
 * Room a PacketBuffer leaves for a received PSDU: what follows the
 * head reservation, less the octets EasyDMA writes AFTER the PSDU
 * (rx_tail_octets, none on the PHYs this port binds). Both are counted
 * in bufferSpaceMargin, so a buffer sized to the RAL's contract always
 * has them; a smaller one yields correspondingly less, and never
 * wraps.
 */
static inline uint16_t rstx_nrf52_phy_rx_capacity(
	const struct rstx_nrf52_phy *phy, uint16_t buffer_size,
	uint16_t psdu_offset)
{
	uint16_t room;

	if (buffer_size <= psdu_offset) {
		return 0U;
	}
	room = (uint16_t)(buffer_size - psdu_offset);
	if (room <= phy->rx_tail_octets) {
		return 0U;
	}
	return (uint16_t)(room - phy->rx_tail_octets);
}

/*
 * PCNF1.MAXLEN, given the octets after the PHY header the operation may
 * carry (psdu_bound - the PSDU and a protected frame's MIC together,
 * rstx_nrf52_phy_air_max) and the octets of
 * RAM available for them (capacity - on a receive, the buffer past the
 * head reservation less the PHY's tailroom; on a transmit, where the RAL
 * has already validated the PSDU against the buffer, simply the
 * register's own range).
 *
 * The register is compared against the ON-AIR LENGTH field (a bench
 * measurement settles it, the Product Specification leaving open whether
 * the comparison happens before or after the radio subtracts the CRC the
 * field counts), and the field states exactly the octets psdu_bound
 * bounds - on 802.15.4 the PSDU and the FCS in it, 127 at most, which is
 * what Nordic's own driver programs. So the bound is the value wanted
 * and a contract-sized buffer always affords it.
 *
 * The capacity clamp stays regardless. What the measurement settles is
 * how MAXLEN is COMPARED, not how many octets EasyDMA then writes, and
 * a register bound above the RAM behind it would be a memory-safety bet
 * on the second question. A caller who sizes a buffer below the
 * contract gets the clamp, loses frames it had no room for, and never
 * an overrun.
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
	if (want > 255U) {
		want = 255U;
	}
	return (uint8_t)want;
}

/*
 * The longest length field a reception programmed by
 * rstx_nrf52_phy_maxlen admits whole: MAXLEN itself, since the field and
 * the register count the same octets. A frame announcing more is
 * truncated, and it is this figure, not the PSDU bound the reception was
 * given, that says whether a received frame was
 * (rstx_nrf52_phy_frame_end, rstx_nrf52_phy_rx_sweep_bound).
 */
static inline uint16_t rstx_nrf52_phy_rx_admitted(const struct rstx_nrf52_phy *phy,
						 uint16_t psdu_bound,
						 uint16_t capacity)
{
	return rstx_nrf52_phy_maxlen(phy, psdu_bound, capacity);
}

/*
 * PSDU positions below which a reception's octets are in RAM, where they
 * stay, as they arrive - the bound a trigger position is reported
 * against while the frame is still on air. `len` is the decoded length
 * field, clamped to what the reception stores, and `mic_len` the MIC a
 * protected reception carries, 0 otherwise.
 *
 * Every position below it on a PHY whose PSDU carries no FCS. On one
 * whose PSDU does, the FCS is the PSDU's last octets and the radio
 * writes a link-quality octet where it begins, so those positions are
 * the port's to fill at the conclusion (rstx_nrf52_phy_fcs_octets); and
 * a protected frame's MIC arrives where the FCS will stand and moves
 * behind the PSDU then, so a position there is deferred too. The
 * deferral is the one ral-executor.md allows: never later than the end
 * event.
 */
static inline uint16_t rstx_nrf52_phy_rx_arrival_bound(
	const struct rstx_nrf52_phy *phy, uint16_t len, uint16_t mic_len)
{
	uint16_t held;

	if (phy->psdu_fcs_octets == 0U) {
		return len;
	}
	held = (uint16_t)(phy->psdu_fcs_octets + mic_len);
	return (len > held) ? (uint16_t)(len - held) : 0U;
}

/*
 * PSDU octets a reception has written to RAM by an instant `elapsed`
 * ticks after its ADDRESS capture, as far as the airtime says: the PHY
 * header's air first, then one octet per octet_ticks, less the one that
 * may still be crossing EasyDMA, and never past `bound` - the arrival
 * bound of the decoded length and of what the reception stores
 * (rstx_nrf52_phy_rx_arrival_bound). A reception cut short at its frame
 * deadline reports a trigger for every listed position below it before
 * its end event: those octets reached RAM before the cut. It errs short
 * by construction, so no position it covers is one the radio had not
 * yet written.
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

/*
 * PSDU positions below which a concluding reception's octets are the
 * frame's own: the whole decoded length where the frame arrived whole,
 * with the FCS placed in the PSDU's last octets; for a frame the radio
 * truncated, what it stored ahead of the check field it wrote at the
 * truncation, which is no octet of the frame (rstx_nrf52_phy_rx_admitted).
 * On a PHY whose PSDU carries no FCS the two are the same.
 */
static inline uint16_t rstx_nrf52_phy_rx_sweep_bound(
	const struct rstx_nrf52_phy *phy, uint16_t len, bool whole)
{
	if (whole) {
		return len;
	}
	return (len > phy->psdu_fcs_octets) ?
		(uint16_t)(len - phy->psdu_fcs_octets) : 0U;
}

/*
 * The received FCS as the octets the PSDU carries it in, from the
 * radio's RXCRC register: the order IEEE 802.15.4-2024 7.2.11 airs it
 * in. The register holds the remainder with the coefficient the standard
 * transmits first in its most significant bit - the convention CRCPOLY
 * is written in - and the radio airs each octet least significant bit
 * first (PCNF1.ENDIAN little), so the first FCS octet carries the
 * register's top eight bits in reverse order, and so on down. Writes
 * psdu_fcs_octets octets to `out`, none on a PHY whose PSDU carries no
 * FCS.
 */
static inline void rstx_nrf52_phy_fcs_octets(const struct rstx_nrf52_phy *phy,
					     uint32_t rxcrc, uint8_t *out)
{
	for (uint8_t i = 0U; i < phy->psdu_fcs_octets; i++) {
		uint8_t octet = (uint8_t)(rxcrc >>
			(8U * (uint32_t)(phy->psdu_fcs_octets - 1U - i)));
		uint8_t rev = 0U;

		for (uint8_t b = 0U; b < 8U; b++) {
			rev = (uint8_t)((rev << 1) | ((octet >> b) & 1U));
		}
		out[i] = rev;
	}
}

/*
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

/*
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

/*
 * Resolve a channel number of this PHY's plan into the FREQUENCY
 * register offset (2400 + N MHz) and the data-whitening IV. Only
 * called for channels inside [channel_min, channel_max]; the IV is
 * meaningless (and left 0) on a PHY without whitening.
 */
static inline void rstx_nrf52_phy_tune(const struct rstx_nrf52_phy *phy,
				       uint16_t channel, uint8_t *freq_offset,
				       uint8_t *whiten_iv)
{
	uint16_t offset;

	switch (phy->chmap) {
	case RSTX_NRF52_CHMAP_IEEE:
		/* 2405 + 5 * (channel - 11) MHz. */
		offset = (uint16_t)(5U * (channel - 10U));
		*whiten_iv = 0U;
		break;
	case RSTX_NRF52_CHMAP_BLE:
	default:
		if (channel <= 10U) {
			offset = 4U + (channel * 2U);
		} else if (channel <= 36U) {
			offset = 28U + ((channel - 11U) * 2U);
		} else if (channel == 37U) {
			offset = 2U;
		} else if (channel == 38U) {
			offset = 26U;
		} else {
			offset = 80U;
		}
		/* The whitening IV is the Bluetooth channel index;
		 * the port ORs in the register's fixed bit 6. */
		*whiten_iv = (uint8_t)channel;
		break;
	}

	*freq_offset = (uint8_t)offset;
}

/* The Bluetooth LE 1M PHY descriptor. */
const struct rstx_nrf52_phy *rstx_nrf52_phy_ble(void);

#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)
/* The IEEE 802.15.4 250K PHY descriptor; only on parts whose RADIO
 * has the mode (nRF52840/nRF52833, not nRF52832). */
const struct rstx_nrf52_phy *rstx_nrf52_phy_ieee(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_PHY_H_ */
