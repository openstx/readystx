/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 PHY parameters.
 *
 * The PHYs this platform can run, each programmed exactly as its own
 * standard defines it. ReadySTX deliberately carries NO framing of its
 * own invention: a frame either port puts on air is a frame of its
 * standard carrying a ReadySTX PSDU.
 *
 * What that claim is, exactly, and what it is not. Each descriptor
 * fixes ONE packet profile of its standard - one PDU kind, one access
 * address or SFD, one channel group - and every frame it airs is a
 * well-formed instance of that profile, which is why the bounds below
 * are the profile's rather than the register field's. It is not a Link
 * Layer or a MAC: nothing here selects a PDU kind from framing state,
 * sequences a connection, or fills a standard's own address fields.
 * The payload is a ReadySTX PSDU (the Core header, on both PHYs) and no
 * receiver of either standard is meant to interpret it.
 *
 * Bluetooth LE 1M: every register value is the one Zephyr's Bluetooth
 * controller programs
 * (subsys/bluetooth/controller/ll_sw/nordic/hal/nrf5/radio/radio.c):
 * BALEN 3 with PREFIX0 = AA[31:24] and BASE0 = AA[23:0] << 8,
 * PCNF1.ENDIAN little, S0LEN 1, LFLEN 8, PLEN 8bit, CRC length three
 * with the address skipped, and DATAWHITEIV taking the channel index.
 *
 * IEEE 802.15.4 250K: every register value but one is the one Nordic's
 * own 802.15.4 driver programs (nrfxlib nrf_802154, nrf_802154_trx_init()
 * and channel_set()): no S0, PLEN 32bitZero, CRCINC Include, CRC length
 * two with the IEEE address mode, poly 0x011021, init 0, and
 * 2405 + 5(k-11) MHz. The one is the length field. That driver programs
 * the PHR as an 8-bit LENGTH; this port programs it as the standard draws
 * it, a 7-bit Frame Length (LFLEN 7) and the Reserved bit as a 1-bit S1,
 * and reads the length through the LFLEN mask, which keeps the Reserved
 * bit out of it wherever the RADIO stores that bit, so a receiver ignores
 * the bit as IEEE 802.15.4-2024 4.6 requires. The PHR on air is the same
 * octet either way.
 *
 * Timing values: the receive CC fires the nominal ramp-up + sync-header
 * air + PHY-header air before rx_min_at, and the transmit CC fires the
 * PHY's transmit lead before tx_at - a lower bound of the span from the
 * compare to the PTA at the antenna, so the RSDU begins on air at tx_at
 * once phyTxRmarkerOffset adds the remainder (the anchor conversion).
 * Silicon residuals are the rmarker attributes, applied by the port on
 * top, and they are per-PHY measurements rather than constants: on the
 * IEEE PHY the receive chain's latency runs several times the Bluetooth
 * one's, so a PHY without its own measurement is a PHY nothing
 * concurrent should run on.
 */

#include <zephyr/toolchain.h>

#include <hal/nrf_radio.h>

#include "nrf52_phy.h"

/**
 * The packet shell is counted twice, and the two counts differ. ON AIR,
 * hdr_octets are the octets between the bit-counter anchor and the PSDU
 * (rstx_nrf52_phy_trigger_bcc(), hdr_air_ticks): S0LEN octets plus
 * LFLEN and S1LEN bits, which must be whole octets. IN RAM,
 * ram_hdr_octets are the PacketBuffer head reservation: the RADIO
 * stores each of S0, LENGTH and S1 that is present as an octet of its
 * own whatever its width on air, so a one-octet PHR split into a length
 * and a Reserved bit takes two. A PHY with a shell of partial octets,
 * or a coded PHY inserting its CI and TERM1 bits after the address,
 * would break the first identity silently and every RSDU trigger with
 * it; a header reservation that is not the second puts the PSDU where
 * the RADIO does not. Each descriptor states its shell through these
 * macros so the assertions below can hold it to both counts it claims.
 */
/**
 * @param name The PHY's name, a string literal, for the assertion messages.
 * @param s0len The descriptor's S0 field width, in octets.
 * @param lflen The descriptor's LENGTH field width, in bits.
 * @param s1len The descriptor's S1 field width, in bits.
 * @param hdr_octets The descriptor's PHY header octets on air.
 * @param ram_hdr_octets The descriptor's PacketBuffer head reservation,
 *                       in octets.
 */
#define RSTX_NRF52_PHY_SHELL_ASSERT(name, s0len, lflen, s1len, hdr_octets, \
				    ram_hdr_octets)                       \
	BUILD_ASSERT((hdr_octets) * RSTX_NRF52_OCTET_BITS ==                \
		     (s0len) * RSTX_NRF52_OCTET_BITS + (lflen) + (s1len), \
		     name " PHY header must be whole octets on air, or "  \
			  "its RSDU trigger bit counts are wrong");        \
	BUILD_ASSERT((ram_hdr_octets) == (s0len) + ((lflen) > 0U ? 1U : 0U) + \
			 ((s1len) > 0U ? 1U : 0U),                         \
		     name " head reservation must be the octets the RADIO " \
			  "stores the PHY header in")

/**
 * Access address 0x13DD3B6B. Three things decide it, and legality is
 * only the first.
 *
 * The Core specification's structural rules for a data-channel
 * address: longest run of equal bits 4 (limit 6), 17 transitions
 * (limit 24), 2 transitions within the six most significant bits
 * (minimum 2), not the advertising address 0x8E89BED6 and not one bit
 * from it, four octets not all equal. It also meets the extra LE
 * Coded rules - 5 ones in the least significant octet (minimum 3), 9
 * transitions in the least significant 16 bits (limit 11) - which
 * cost nothing to keep.
 *
 * Then the properties those rules do NOT constrain, because an access
 * address is a sync word before it is an identifier. Two matter: it
 * should not correlate with a shifted copy of itself, and it should
 * not look like a preamble. This value's worst self-similarity across
 * any shift retaining a 16-bit overlap is 0.61, against 0.58 for the
 * address the SIG itself chose for advertising, and its longest
 * alternating run is 5 bits - short of the 8-bit 0xAA/0x55 pattern
 * that preambles, idle fills and test generators emit constantly.
 *
 * And reproducibility, so the number is checkable rather than
 * personal: every rule above is a computation any candidate value can
 * be put through.
 *
 * Separation is the third axis. An access address is what tells one
 * deployment's frames from another's, so this value stays at least 15
 * bits from every address a ReadySTX receiver must not answer - the
 * advertising address and the defaults of the other
 * synchronous-transmission stacks this hardware runs (the script keeps
 * that list) - and the radio rejects those frames before the RAL sees
 * them. A default that collides is not a theoretical risk: a receiver
 * that address-matches a foreign network synchronizes to it.
 *
 * Any address meeting the rules works; all nodes of a network must
 * simply agree on it.
 */
#define BLE_ACCESS_ADDRESS     ((uint32_t)RSTX_RAL_BLE_ACCESS_ADDRESS_INITIAL)

/*
 * The packet profile. A fixed-header binding picks one PDU kind and is
 * legal only within that kind's own bounds: its payload range, its
 * channel group, and the S0 octet each Length is spelled with. A Data
 * PDU on an advertising channel would be a frame of the standard on a
 * carrier the standard reserves to another PDU kind.
 *
 * The kind this binding airs is a Data Physical Channel PDU on a data
 * channel: its Payload field carries the RSDU, followed in a secured
 * image by the MIC, the two within the 251 octets the Length field counts,
 * and every Header field but the LLID and the Length is zero. LLID 0b10 is
 * the start of an L2CAP message or a complete one, the LL Data PDU a
 * Bluetooth receiver expects to carry payload, and it may not have Length
 * 0 and should not have one below 4 - so a shorter frame airs under LLID
 * 0b01, whose Length 0 case is the Empty PDU.
 */

/** The Bluetooth LL PDU header as PCNF0 spells it: the LLID octet (S0)
 * and an 8-bit LENGTH field, with no S1. */
#define BLE_S0LEN 1U
/** @brief Bluetooth LENGTH field width, in bits. */
#define BLE_LFLEN 8U
/** @brief Bluetooth S1 field width: none. */
#define BLE_S1LEN 0U

/** The Bluetooth LE 1M PHY descriptor. */
static const struct rstx_nrf52_phy nrf52_phy_ble_1m = {
	.mode = NRF_RADIO_MODE_BLE_1MBIT,
	.lflen = BLE_LFLEN,
	.s0len = BLE_S0LEN,
	.s1len = BLE_S1LEN,
	.balen = 3,
	.plen = NRF_RADIO_PREAMBLE_LENGTH_8BIT,
	/* Bluetooth is LSB-first on air. */
	.big_endian = false,
	.whiteen = true,
	.hdr_octets = RSTX_NRF52_BLE_HDR_OCTETS,
	.ram_hdr_octets = RSTX_NRF52_BLE_PSDU_OFFSET,
	/* The PDU kind this profile fixes; see the profile block above
	 * for what each value means and why a Length below 4 differs. */
	.s0_value = RSTX_NRF52_BLE_PROFILE_S0,
	.s0_short = RSTX_NRF52_BLE_PROFILE_S0_SHORT,
	.s0_min_length = RSTX_NRF52_BLE_PROFILE_S0_MIN_LENGTH,
	/* A received PDU with its CP field set is refused. */
	.s0_refused = RSTX_NRF52_BLE_HDR_CP,
	.crc_len = RSTX_NRF52_BLE_CRC_OCTETS,
	.crc_addr_mode = NRF_RADIO_CRC_ADDR_SKIP,
	/* The LL PDU header counts the payload and the MIC; the CRC
	 * follows the PDU and is not part of its LENGTH. */
	.crc_in_length = false,
	/* So the length field counts no check field. */
	.psdu_fcs_octets = RSTX_NRF52_BLE_PSDU_FCS_OCTETS,
	/* x^24 + x^10 + x^9 + x^6 + x^4 + x^3 + x + 1; the x^24 term is
	 * implicit in the 24-bit CRCPOLY field, so only the low
	 * coefficients are written (as Zephyr does). */
	.crc_poly = 0x65BUL,
	.crc_init = RSTX_RAL_BLE_CRC_INIT_INITIAL,
	.base0 = (BLE_ACCESS_ADDRESS << 8) & 0xFFFFFF00UL,
	.prefix0 = (uint8_t)(BLE_ACCESS_ADDRESS >> 24),
	/* The SFD register has no meaning outside 802.15.4 mode. */
	.sfd = 0,
	/* EasyDMA writes the PDU header and the PSDU, nothing after. */
	.rx_tail_octets = 0,
	.octet_ticks = RSTX_NRF52_OCTET_1M_TICKS,
	.rampup_ticks = RSTX_NRF52_RAMPUP_FAST_TICKS,
	.preamble_addr_ticks =
		RSTX_NRF52_BLE_SYNC_OCTETS * RSTX_NRF52_OCTET_1M_TICKS,
	.hdr_air_ticks =
		RSTX_NRF52_BLE_HDR_OCTETS * RSTX_NRF52_OCTET_1M_TICKS,
	.tx_lead_ticks = RSTX_NRF52_BLE_TX_LEAD_TICKS,
	.detect_ticks = RSTX_NRF52_BLE_DETECT_TICKS,
	.rsdu_max_length = RSTX_NRF52_BLE_MAX_PSDU,
	.phy_max_packet_size = RSTX_NRF52_BLE_MAX_PACKET_SIZE,
	/* The channel group this profile's PDU kind belongs to, not the
	 * whole channel plan. */
	.channel_min = RSTX_NRF52_BLE_CHANNEL_MIN,
	.channel_max = RSTX_NRF52_BLE_CHANNEL_MAX,
	.default_channel = RSTX_NRF52_BLE_CHANNEL_DEFAULT,
	.standard = RSTX_NRF52_BLE_PHY_STANDARD,
	.chmap = RSTX_NRF52_CHMAP_BLE,
};

RSTX_NRF52_PHY_SHELL_ASSERT("Bluetooth LE 1M", BLE_S0LEN, BLE_LFLEN,
			    BLE_S1LEN, RSTX_NRF52_BLE_HDR_OCTETS,
			    RSTX_NRF52_BLE_PSDU_OFFSET);

const struct rstx_nrf52_phy *rstx_nrf52_phy_ble(void)
{
	return &nrf52_phy_ble_1m;
}

#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)

/** The 802.15.4 PHR: one octet, which the standard draws as a seven-bit
 * Frame Length and a Reserved bit (IEEE 802.15.4-2024 13.1.3.1, Figure
 * 13-4), programmed here the same way: a seven-bit LENGTH and a one-bit
 * S1 the port writes zero, so the Reserved bit is aired as zero; on
 * reception the LFLEN mask keeps it out of the length wherever the RADIO
 * stores it; and no S0 at all.
 */
#define IEEE_S0LEN 0U
/** @brief IEEE 802.15.4 LENGTH field width, the Frame Length, in bits. */
#define IEEE_LFLEN 7U
/** @brief IEEE 802.15.4 S1 field width, the Reserved bit, in bits. */
#define IEEE_S1LEN 1U

/** The IEEE 802.15.4 250K PHY descriptor. */
static const struct rstx_nrf52_phy nrf52_phy_ieee_250k = {
	.mode = NRF_RADIO_MODE_IEEE802154_250KBIT,
	/* The PHR is one octet on air, its Frame Length and its Reserved
	 * bit; the rest of the packet shell does not exist on this PHY.
	 * BALEN 0 sits outside the range the PS documents for the field,
	 * and is what Nordic's own 802.15.4 driver programs: in 802.15.4
	 * mode the address matcher is bypassed entirely and the SFD
	 * delimits instead. */
	.lflen = IEEE_LFLEN,
	.s0len = IEEE_S0LEN,
	.s1len = IEEE_S1LEN,
	.balen = 0,
	.plen = NRF_RADIO_PREAMBLE_LENGTH_32BIT_ZERO,
	/* 802.15.4 is LSB-first on air, and has no data whitening. */
	.big_endian = false,
	.whiteen = false,
	.hdr_octets = RSTX_NRF52_IEEE_HDR_OCTETS,
	/* The PHR as the RADIO stores it: the LENGTH octet and the S1
	 * octet. */
	.ram_hdr_octets = RSTX_NRF52_IEEE_PSDU_OFFSET,
	/* The PHR is the whole header: s0len is 0 and neither S0 value
	 * ever reaches the air. */
	.s0_value = 0,
	.s0_short = 0,
	.s0_min_length = 0,
	.s0_refused = 0,
	.crc_len = RSTX_NRF52_IEEE_FCS_OCTETS,
	/* The IEEE CRC address mode starts the checksum at the first
	 * octet after the PHR, which is what the standard's FCS covers.
	 * Whitening off plus this mode also keeps the port clear of
	 * nRF52840 anomaly 245 (whitening together with the address in
	 * the CRC reports good frames as corrupt). */
	.crc_addr_mode = NRF_RADIO_CRC_ADDR_IEEE802154,
	/* The 802.15.4 PHR counts the FCS: PCNF0.CRCINC = Include. */
	.crc_in_length = true,
	/* And so does the PSDU, whose last two octets it is. */
	.psdu_fcs_octets = RSTX_NRF52_IEEE_PSDU_FCS_OCTETS,
	/* x^16 + x^12 + x^5 + 1. */
	.crc_poly = 0x011021UL,
	.crc_init = 0,
	/* No access address on this PHY. */
	.base0 = 0,
	.prefix0 = 0,
	/* The standard's start-of-frame delimiter. It is also the SFD
	 * register's reset value; the port writes it anyway, so the
	 * frame delimiter this PHY uses is stated rather than
	 * inherited. */
	.sfd = 0xA7U,
	/* In 802.15.4 mode the RADIO writes a link-quality octet where
	 * the FCS begins, behind the RSDU and any MIC, in the octets the
	 * Frame Length counts; nothing past them. */
	.rx_tail_octets = 0,
	.octet_ticks = RSTX_NRF52_OCTET_250K_TICKS,
	.rampup_ticks = RSTX_NRF52_RAMPUP_FAST_TICKS,
	/* 4 zero preamble octets + the SFD octet: EVENTS_ADDRESS fires
	 * at the end of the SFD, which is where the PHR - and therefore
	 * the RMARKER - begins. */
	.preamble_addr_ticks =
		RSTX_NRF52_IEEE_SYNC_OCTETS * RSTX_NRF52_OCTET_250K_TICKS,
	.hdr_air_ticks =
		RSTX_NRF52_IEEE_HDR_OCTETS * RSTX_NRF52_OCTET_250K_TICKS,
	.tx_lead_ticks = RSTX_NRF52_IEEE_TX_LEAD_TICKS,
	.detect_ticks = RSTX_NRF52_IEEE_DETECT_TICKS,
	/* The longest Frame Length, the standard's phyMaxPacketSize, the FCS
	 * among the octets it counts. */
	.rsdu_max_length = RSTX_NRF52_IEEE_MAX_PSDU,
	.phy_max_packet_size = RSTX_NRF52_IEEE_MAX_PACKET_SIZE,
	.channel_min = RSTX_NRF52_IEEE_CHANNEL_MIN,
	.channel_max = RSTX_NRF52_IEEE_CHANNEL_MAX,
	.default_channel = RSTX_NRF52_IEEE_CHANNEL_DEFAULT,
	.standard = RSTX_NRF52_IEEE_PHY_STANDARD,
	.chmap = RSTX_NRF52_CHMAP_IEEE,
};

RSTX_NRF52_PHY_SHELL_ASSERT("IEEE 802.15.4 250K", IEEE_S0LEN, IEEE_LFLEN,
			    IEEE_S1LEN, RSTX_NRF52_IEEE_HDR_OCTETS,
			    RSTX_NRF52_IEEE_PSDU_OFFSET);

/* The sealed frame's storage fits this PHY's stored shell ahead of the
 * PSDU (RSTX_NRF52_TX_HDR_MAX). */
BUILD_ASSERT(RSTX_NRF52_IEEE_PSDU_OFFSET <= RSTX_NRF52_TX_HDR_MAX,
	     "the IEEE 802.15.4 PHY header shell must fit the sealed "
	     "frame's head reservation");

const struct rstx_nrf52_phy *rstx_nrf52_phy_ieee(void)
{
	return &nrf52_phy_ieee_250k;
}

#endif /* CONFIG_HAS_HW_NRF_RADIO_IEEE802154 */
