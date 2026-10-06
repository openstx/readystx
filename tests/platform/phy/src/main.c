/*
 * readystx: nRF52 PHY descriptor rules
 *
 * The nRF52 platform port programs the radio from a PHY descriptor.
 * The descriptor's arithmetic - the phyCurrentChannelInfo value, the
 * transmit power level, the PHY-header LENGTH conversion, the channel
 * plans and the arm-to-PTA lead - is plain integer logic in
 * nrf52_phy.h, which includes no MDK or HAL header. This suite
 * therefore runs it on the host, where the RADIO does not exist: the
 * simulator oracle cannot reach port-internal rules, and the hardware
 * suites (M3) execute far later than the rules change.
 *
 * Most descriptors under test are synthetic, built from the shape
 * constants the real ones are composed from, because a rule test wants
 * a descriptor it can bend. The REAL descriptors are in the build too
 * (nrf52_phy.c compiles against the header stub in stub/hal/), and the
 * register-field tests hold them to the values their standards state -
 * the three MDK-enum fields excepted, whose values are the MDK's and
 * are deliberately not asserted here.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

#include <nrf52/nrf52_phy.h>

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
#include <string.h>

#include <zephyr/kernel.h>

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <nrf52/nrf52_port.h>
#endif

/* Bluetooth LE 1M shape: 5 sync octets, 2 header octets, an access
 * address, whitening, a CRC the header does not count, and the
 * Bluetooth channel plan. */
static const struct rstx_nrf52_phy phy_ble = {
	.lflen = 8,
	.s0len = 1,
	.s1len = 0,
	.balen = 3,
	.big_endian = false,
	.whiteen = true,
	.hdr_octets = RSTX_NRF52_BLE_HDR_OCTETS,
	.ram_hdr_octets = RSTX_NRF52_BLE_PSDU_OFFSET,
	.s0_value = RSTX_NRF52_BLE_PROFILE_S0,
	.s0_short = RSTX_NRF52_BLE_PROFILE_S0_SHORT,
	.s0_min_length = RSTX_NRF52_BLE_PROFILE_S0_MIN_LENGTH,
	.crc_len = 3,
	.crc_in_length = false,
	.psdu_fcs_octets = RSTX_NRF52_BLE_PSDU_FCS_OCTETS,
	.rampup_ticks = RSTX_NRF52_RAMPUP_FAST_TICKS,
	.preamble_addr_ticks =
		RSTX_NRF52_BLE_SYNC_OCTETS * RSTX_NRF52_OCTET_1M_TICKS,
	.hdr_air_ticks =
		RSTX_NRF52_BLE_HDR_OCTETS * RSTX_NRF52_OCTET_1M_TICKS,
	.octet_ticks = RSTX_NRF52_OCTET_1M_TICKS,
	.tx_lead_ticks = RSTX_NRF52_BLE_TX_LEAD_TICKS,
	.detect_ticks = RSTX_NRF52_BLE_DETECT_TICKS,
	.phy_max_psdu_length = RSTX_NRF52_BLE_MAX_PSDU,
	.channel_min = RSTX_NRF52_BLE_CHANNEL_MIN,
	.channel_max = RSTX_NRF52_BLE_CHANNEL_MAX,
	.default_channel = RSTX_NRF52_BLE_CHANNEL_DEFAULT,
	.chmap = RSTX_NRF52_CHMAP_BLE,
};

/* IEEE 802.15.4 250K shape: 5 sync octets (4 preamble + SFD), one PHR
 * octet on air - a seven-bit Frame Length that is the PSDU's length and
 * a Reserved bit, stored as two octets - a PSDU that ENDS with the FCS,
 * no access address, no whitening, channels 11..26. */
static const struct rstx_nrf52_phy phy_ieee = {
	.lflen = 7,
	.s0len = 0,
	.s1len = 1,
	.balen = 0,
	.big_endian = false,
	.whiteen = false,
	.hdr_octets = RSTX_NRF52_IEEE_HDR_OCTETS,
	.ram_hdr_octets = RSTX_NRF52_IEEE_PSDU_OFFSET,
	.crc_len = RSTX_NRF52_IEEE_FCS_OCTETS,
	.crc_in_length = true,
	.psdu_fcs_octets = RSTX_NRF52_IEEE_PSDU_FCS_OCTETS,
	.rx_tail_octets = 0,
	.rampup_ticks = RSTX_NRF52_RAMPUP_FAST_TICKS,
	.preamble_addr_ticks =
		RSTX_NRF52_IEEE_SYNC_OCTETS * RSTX_NRF52_OCTET_250K_TICKS,
	.hdr_air_ticks =
		RSTX_NRF52_IEEE_HDR_OCTETS * RSTX_NRF52_OCTET_250K_TICKS,
	.octet_ticks = RSTX_NRF52_OCTET_250K_TICKS,
	.tx_lead_ticks = RSTX_NRF52_IEEE_TX_LEAD_TICKS,
	.detect_ticks = RSTX_NRF52_IEEE_DETECT_TICKS,
	.phy_max_psdu_length = RSTX_NRF52_IEEE_MAX_PSDU,
	.channel_min = RSTX_NRF52_IEEE_CHANNEL_MIN,
	.channel_max = RSTX_NRF52_IEEE_CHANNEL_MAX,
	.default_channel = RSTX_NRF52_IEEE_CHANNEL_DEFAULT,
	.chmap = RSTX_NRF52_CHMAP_IEEE,
};

ZTEST_SUITE(nrf52_phy, NULL, NULL, NULL, NULL, NULL);

/*
 * The receive length bound the port derives from a PacketBuffer, exactly
 * as nrf52_port_rx_arm composes it: the shipped capacity helper, capped
 * by what the PHY's length field may state in a frame of this binding.
 * Only the MIN is the suite's - the subtraction and the bound under test
 * live in nrf52_phy.h.
 */
static uint16_t rx_psdu_bound(const struct rstx_nrf52_phy *phy,
			      uint16_t buffer_size, uint16_t psdu_offset)
{
	return MIN(rstx_nrf52_phy_air_max(phy),
		   rstx_nrf52_phy_rx_capacity(phy, buffer_size, psdu_offset));
}

/*
 * The Bluetooth timing table, whose transmit lead is the
 * PHY-characteristic advance a transmission is readied by - sync header
 * 40 us, PHY header 16 us, ramp-up 40 us, arm-to-PTA lead 96 us for the
 * receive arm, transmit lead 95 us.
 */
ZTEST(nrf52_phy, test_ble_shape_constants)
{
	zassert_equal(RSTX_NRF52_OCTET_1M_TICKS, 8U * 16U);
	zassert_equal(RSTX_NRF52_BLE_PSDU_OFFSET, 2U);
	zassert_equal(RSTX_NRF52_BLE_LEAD_TICKS, 96U * 16U);
	zassert_equal(RSTX_NRF52_BLE_TX_LEAD_TICKS, 95U * 16U);
	zassert_equal(RSTX_NRF52_BLE_MAX_PSDU, 251U);
	zassert_equal(rstx_nrf52_phy_lead(&phy_ble),
		      RSTX_NRF52_BLE_LEAD_TICKS);
	zassert_equal(rstx_nrf52_phy_tx_lead(&phy_ble),
		      RSTX_NRF52_BLE_TX_LEAD_TICKS);
}

/*
 * The Bluetooth port airs ONE packet profile, and each of its
 * bounds is that profile's rather than the register field's. A
 * fixed-header binding that took the register's range instead would
 * air a payload no Data PDU may carry, or put a Data PDU on a
 * carrier reserved to advertising - each a frame the standard
 * refuses while every register value in it stays legal.
 */
ZTEST(nrf52_phy, test_ble_packet_profile_bounds)
{
	/* The LENGTH octet's range is not a payload bound: it says what
	 * a FOREIGN frame can announce, which is what the airtime bound
	 * above is computed from. */
	zassert_equal(RSTX_NRF52_BLE_LENGTH_FIELD_MAX, 255U);
	zassert_true(RSTX_NRF52_BLE_MAX_PSDU < RSTX_NRF52_BLE_LENGTH_FIELD_MAX);
	/* The Payload field is at most 251 octets, and the octet reaches
	 * four past it (Bluetooth Core 6.3, Vol 6 Part B, 2.4). */
	zassert_equal(RSTX_NRF52_BLE_MAX_PSDU, 251U);
	zassert_equal(RSTX_NRF52_BLE_MAX_PSDU + 4U,
		      RSTX_NRF52_BLE_LENGTH_FIELD_MAX);

	/* The profile's channel group is the data physical channel's,
	 * 0..36, and stops below 37, the first of the three primary
	 * advertising channels. */
	zassert_equal(RSTX_NRF52_BLE_CHANNEL_MIN, 0U);
	zassert_equal(RSTX_NRF52_BLE_CHANNEL_MAX, 36U);
	zassert_true(RSTX_NRF52_BLE_CHANNEL_DEFAULT <=
		     RSTX_NRF52_BLE_CHANNEL_MAX);
}

/*
 * The LLID is keyed on the Length field the frame airs, which is the
 * field the standard constrains: an LL Data PDU under LLID 0b10 "shall
 * not have the Length field set to 0 and should not have it set to less
 * than 4" (Bluetooth Core 6.3, Vol 6 Part B, 2.4.1), so Lengths 0 to 3
 * air under 0b01 and every Length from 4 up under 0b10. The encoding is
 * handed the Length and not the PSDU: a protected frame's Length counts
 * the MIC behind the PSDU, so an empty protected PSDU airs a Length of 4
 * and takes 0b10, as the port's arm composes it
 * (`rstx_ral_port_tx_air_len`). Both edges of the boundary are asserted,
 * on the suite's descriptor and on the shipped one, so neither the
 * comparison nor the threshold can move without a failure here.
 */
ZTEST(nrf52_phy, test_ble_llid_is_keyed_on_the_length_field)
{
	const struct rstx_nrf52_phy *const ble[] = { &phy_ble,
						     rstx_nrf52_phy_ble() };

	for (size_t i = 0; i < ARRAY_SIZE(ble); i++) {
		zassert_equal(rstx_nrf52_phy_s0_encode(ble[i], 0U), 0x01U,
			      "Length 0 is the Empty PDU (%u)", (unsigned)i);
		zassert_equal(rstx_nrf52_phy_s0_encode(ble[i], 1U), 0x01U,
			      "Length 1 under 0b10 (%u)", (unsigned)i);
		zassert_equal(rstx_nrf52_phy_s0_encode(ble[i], 3U), 0x01U,
			      "Length 3 under 0b10 (%u)", (unsigned)i);
		zassert_equal(rstx_nrf52_phy_s0_encode(ble[i], 4U), 0x02U,
			      "Length 4 not under 0b10 (%u)", (unsigned)i);
		zassert_equal(rstx_nrf52_phy_s0_encode(
				      ble[i], RSTX_NRF52_BLE_LENGTH_FIELD_MAX),
			      0x02U, "the widest Length (%u)", (unsigned)i);
		/* An empty PSDU under a MIC is a Length of 4. */
		zassert_equal(rstx_nrf52_phy_s0_encode(ble[i], 0U + 4U),
			      0x02U, "an empty protected PSDU (%u)",
			      (unsigned)i);
	}
	/* The IEEE PHY has no S0 octet at all: nothing to spell. */
	zassert_equal(phy_ieee.s0len, 0U);
	zassert_equal(rstx_nrf52_phy_s0_encode(&phy_ieee, 0U), 0U);
	zassert_equal(rstx_nrf52_phy_s0_encode(&phy_ieee, 1U), 0U);
	zassert_equal(rstx_nrf52_phy_s0_encode(&phy_ieee, 4U), 0U);
}

/*
 * The PHY header a transmission airs, as the port writes it into the
 * octets EasyDMA reads. On 802.15.4 the PHR is a seven-bit Frame Length
 * and a Reserved bit, stored as a LENGTH octet and an S1 octet, and the
 * Reserved bit is set to zero on transmission (IEEE 802.15.4-2024 4.6):
 * the S1 octet is written 0 whatever it held, because the RADIO airs its
 * low bit as it stands. On Bluetooth the header is the LLID octet the
 * Length selects and the Length itself, and nothing follows them. Both are
 * held on the suite's descriptors and the shipped ones, each shell
 * pre-filled with what a previous frame could have left.
 */
ZTEST(nrf52_phy, test_hdr_encode_airs_the_reserved_bit_as_zero)
{
	const struct rstx_nrf52_phy *const ieee[] = { &phy_ieee,
						      rstx_nrf52_phy_ieee() };
	const struct rstx_nrf52_phy *const ble[] = { &phy_ble,
						     rstx_nrf52_phy_ble() };

	for (size_t i = 0; i < ARRAY_SIZE(ieee); i++) {
		uint8_t hdr[3] = { 0xFFU, 0xFFU, 0xEEU };

		zassert_equal(rstx_nrf52_phy_len_index(ieee[i]), 0U,
			      "the Frame Length leads the stored PHR (%u)",
			      (unsigned)i);
		rstx_nrf52_phy_hdr_encode(ieee[i], 11U, hdr);
		zassert_equal(hdr[0], 11U, "Frame Length (%u)", (unsigned)i);
		zassert_equal(hdr[1], 0U, "Reserved bit aired as 0 (%u)",
			      (unsigned)i);
		zassert_equal(hdr[2], 0xEEU,
			      "the PSDU's first octet is not the header's (%u)",
			      (unsigned)i);
		rstx_nrf52_phy_hdr_encode(ieee[i], RSTX_NRF52_IEEE_MAX_PSDU,
					  hdr);
		zassert_equal(hdr[0], 127U);
		zassert_equal(hdr[1], 0U);
	}
	for (size_t i = 0; i < ARRAY_SIZE(ble); i++) {
		uint8_t hdr[3] = { 0xFFU, 0xFFU, 0xEEU };

		zassert_equal(rstx_nrf52_phy_len_index(ble[i]), 1U,
			      "the Length follows the LLID octet (%u)",
			      (unsigned)i);
		rstx_nrf52_phy_hdr_encode(ble[i], 4U, hdr);
		zassert_equal(hdr[0], 0x02U, "LLID at Length 4 (%u)",
			      (unsigned)i);
		zassert_equal(hdr[1], 4U, "Length (%u)", (unsigned)i);
		zassert_equal(hdr[2], 0xEEU, "no S1 on Bluetooth (%u)",
			      (unsigned)i);
		rstx_nrf52_phy_hdr_encode(ble[i], 3U, hdr);
		zassert_equal(hdr[0], 0x01U, "LLID below Length 4 (%u)",
			      (unsigned)i);
		zassert_equal(hdr[1], 3U);
		zassert_equal(hdr[2], 0xEEU);
	}
}

/*
 * The MIC counts inside the PHY's bound on both PHYs. The complete on-air
 * PSDU is `psdu_length` plus the `micSize` of a protected frame's MIC and
 * may not exceed PHY_MAX_PSDU_LENGTH (ral-overview.md "PSDULength"), so a
 * secured Bluetooth frame's Length field states at most the 251 its
 * payload bound allows, the MIC among those octets, and the four Length
 * values above 251 describe no frame of this binding in any image. On
 * IEEE 802.15.4 the 127-octet PHR bound counts the MIC the same way. The
 * quantity is `rstx_nrf52_phy_air_max`, and each of its three readers is
 * held to it: the transmit MAXLEN, the receive length bound the port
 * composes, and the decode of a received length field.
 */
ZTEST(nrf52_phy, test_the_length_field_counts_the_mic_inside_the_bound)
{
	uint16_t decoded = 0xFFFFU;

	zassert_equal(rstx_nrf52_phy_air_max(&phy_ble), 251U);
	zassert_equal(rstx_nrf52_phy_air_max(rstx_nrf52_phy_ble()), 251U);
	zassert_equal(rstx_nrf52_phy_air_max(&phy_ieee),
		      RSTX_NRF52_IEEE_MAX_PSDU);

	/* Transmit: MAXLEN admits the bound and nothing past it, a
	 * protected frame's MIC included. */
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ble,
					    rstx_nrf52_phy_air_max(&phy_ble),
					    UINT8_MAX),
		      251U);
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ieee,
					    rstx_nrf52_phy_air_max(&phy_ieee),
					    UINT8_MAX),
		      RSTX_NRF52_IEEE_MAX_PSDU);

	/* Receive: a buffer with room behind the whole bound for the
	 * widest MIC still admits the bound alone - the MIC of a frame of
	 * this binding is one of those octets. */
	zassert_equal(rx_psdu_bound(&phy_ble,
				    RSTX_NRF52_BLE_MAX_PSDU +
					    RSTX_NRF52_BLE_PSDU_OFFSET + 16U,
				    RSTX_NRF52_BLE_PSDU_OFFSET),
		      251U);

	/* Decode: a Length of the whole bound is a frame, a protected
	 * PSDU of 251 less its MIC among them; the four above it are none. */
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ble, 251U, &decoded));
	zassert_equal(decoded, 251U);
	for (unsigned int v = RSTX_NRF52_BLE_MAX_PSDU + 1U;
	     v <= RSTX_NRF52_BLE_LENGTH_FIELD_MAX; v++) {
		zassert_false(rstx_nrf52_phy_len_decode(&phy_ble, (uint8_t)v,
							&decoded),
			      "BLE Length %u", v);
		zassert_equal(decoded, 0U);
		zassert_false(rstx_nrf52_phy_len_decode(rstx_nrf52_phy_ble(),
							(uint8_t)v, &decoded),
			      "shipped BLE Length %u", v);
	}
	/* The PHR's bound is 127 with the MIC inside it, and an octet
	 * whose Reserved bit is set carries its Frame Length in the seven
	 * bits below it. */
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 127U, &decoded));
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 255U, &decoded));
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);
}

/*
 * The IEEE timing table, the other PHY's advance - 32 us per octet,
 * sync header 160 us (4 preamble + SFD), PHY header 32 us (the PHR),
 * ramp-up 40 us, arm-to-PTA lead 232 us for the receive arm, transmit
 * lead 212 us.
 */
ZTEST(nrf52_phy, test_ieee_shape_constants)
{
	zassert_equal(RSTX_NRF52_OCTET_250K_TICKS, 32U * 16U);
	/* One PHR octet on air, stored as two: the Frame Length and the
	 * Reserved bit. */
	zassert_equal(RSTX_NRF52_IEEE_HDR_OCTETS, 1U);
	zassert_equal(RSTX_NRF52_IEEE_PSDU_OFFSET, 2U);
	zassert_equal(RSTX_NRF52_IEEE_LEAD_TICKS, 232U * 16U);
	zassert_equal(RSTX_NRF52_IEEE_TX_LEAD_TICKS, 212U * 16U);
	zassert_equal(rstx_nrf52_phy_lead(&phy_ieee),
		      RSTX_NRF52_IEEE_LEAD_TICKS);
	zassert_equal(rstx_nrf52_phy_tx_lead(&phy_ieee),
		      RSTX_NRF52_IEEE_TX_LEAD_TICKS);
}

/*
 * The ports compose the arm-to-PTA span as ramp-up plus sync header
 * plus PHY header, and keep min_schedule_lead no shorter than it. The
 * receive arm listens that far ahead of rx_min_at; the transmit arm
 * fires its own lead ahead of tx_at, a lower bound of the span the
 * radio takes from
 * the compare to the PTA at the antenna on the boards it was measured
 * on, so the calibration the client adds there is not negative. Those
 * leads ARE the port's answer to "the PTA appears on air at tx_at", and
 * the oracle cannot ask them: the sim ether places the PTA at tx_at by
 * construction, so nothing there distinguishes a lead composed
 * correctly from a lead composed at all. The rule matters more than the
 * number: a platform that widened its arm margin must still satisfy it.
 * What this asserts for the receive arm is the receive helper's
 * composition on both PHYs: an advance built from exactly those three
 * terms is no longer than the minimum they consist of, the third term
 * because the anchor is the start of the PSDU, behind the PHY header,
 * wherever the PHY puts that header. For the transmit arm it asserts
 * the transmit lead is SHORTER than that nominal span - the span the
 * radio measurably takes is shorter on both PHYs, so an advance equal
 * to the nominal one is longer than the minimum the specification
 * allows, and the schedule lead covers both arms - and no shorter than
 * what the PHY puts on air ahead of the PTA, which a span to the PTA
 * contains. Both hold for the fixtures and for the descriptors the port
 * ships, which are the leads a transmission is actually armed with.
 * That each arm site subtracts its helper - the transmit one beside the
 * client's phyTxRmarkerOffset calibration - is read in nrf52_port.c
 * rather than asserted here.
 */
ZTEST(nrf52_phy, test_schedule_lead_composition)
{
	const struct rstx_nrf52_phy *const ble[] = { &phy_ble,
						     rstx_nrf52_phy_ble() };
	const struct rstx_nrf52_phy *const ieee[] = { &phy_ieee,
						      rstx_nrf52_phy_ieee() };

	/* The bound must never fall below the span it protects, or a
	 * minimally-late reception would start listening late. */
	zassert_true(RSTX_NRF52_BLE_SCHEDULE_LEAD >= RSTX_NRF52_BLE_LEAD_TICKS);
	zassert_true(RSTX_NRF52_IEEE_SCHEDULE_LEAD >=
		     RSTX_NRF52_IEEE_LEAD_TICKS);
	/* Both leads are ramp-up + sync header + PHY header, nothing
	 * else - checked against the descriptors themselves. */
	zassert_equal(rstx_nrf52_phy_lead(&phy_ble),
		      (uint32_t)phy_ble.rampup_ticks +
			      phy_ble.preamble_addr_ticks + phy_ble.hdr_air_ticks);
	zassert_equal(rstx_nrf52_phy_lead(&phy_ieee),
		      (uint32_t)phy_ieee.rampup_ticks +
			      phy_ieee.preamble_addr_ticks +
			      phy_ieee.hdr_air_ticks);
	/* The transmit lead sits between what is on air ahead of the PTA
	 * and the nominal span, strictly below the latter - on the test
	 * descriptors and on the shipped ones alike. */
	for (size_t i = 0; i < ARRAY_SIZE(ble); i++) {
		zassert_true(rstx_nrf52_phy_tx_lead(ble[i]) <
				     rstx_nrf52_phy_lead(ble[i]),
			     "Bluetooth transmit lead %u is not shorter than "
			     "the nominal span", (unsigned int)i);
		zassert_true(rstx_nrf52_phy_tx_lead(ieee[i]) <
				     rstx_nrf52_phy_lead(ieee[i]),
			     "IEEE transmit lead %u is not shorter than the "
			     "nominal span", (unsigned int)i);
		zassert_true(rstx_nrf52_phy_tx_lead(ble[i]) >=
			     RSTX_NRF52_BLE_PTA_AIR_LEAD);
		zassert_true(rstx_nrf52_phy_tx_lead(ieee[i]) >=
			     RSTX_NRF52_IEEE_PTA_AIR_LEAD);
	}
}

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
/*
 * The board half of test_the_schedule_lead_covers_the_transmit_path: a
 * RAL bound to the nRF52 port, each PHY in turn, transmitting every
 * frame shape at targets swept one tick at a time across exactly the
 * bound its intake applies.
 *
 * The port is the shipped one but for its clock reading, which is
 * passed through to the port's own and the FIRST reading inside a
 * schedule call kept: that is the intake's sample, which the bound is
 * measured from, so each attempt knows how far beyond exactly the bound
 * its target lay as the intake judged it. Nothing else of the port is
 * touched, and what is asserted is the command's status and the end
 * event's.
 */
static struct rstx_ral lead_ral;
static struct rstx_ral_port lead_port;
static struct rstx_ral_port_ops lead_ops;
static const struct rstx_ral_port *lead_real;
static bool lead_watch;
static uint32_t lead_reads;
static rstx_ral_instant_t lead_intake;

static rstx_ral_instant_t lead_time_now(const struct rstx_ral_port *port)
{
	rstx_ral_instant_t t = lead_real->ops->time_now(port);

	if (lead_watch && lead_reads++ == 0U) {
		lead_intake = t;
	}
	return t;
}

static uint8_t lead_buf[RSTX_NRF52_TX_MAX_PSDU + 64U] __aligned(4);
static struct rstx_ral_packet_buffer *lead_pkt;
static int lead_cmd_status;
static rstx_ral_conf_value_t lead_conf_value;
static bool lead_conf_ok;
static bool lead_in_call;
static bool lead_end_in_call;
static int lead_end_status;

static void lead_on_end(int status);

static void lead_event(struct rstx_ral *ral, const struct rstx_ral_event *e,
		       void *user_data)
{
	ARG_UNUSED(ral);
	ARG_UNUSED(user_data);

	switch (e->id) {
	case RSTX_RAL_EVT_COMMAND_STATUS:
		lead_cmd_status = e->command_status.command_status;
		break;
	case RSTX_RAL_EVT_CONF_GET_END:
		lead_conf_ok = e->conf_get_end.command_status ==
			       RSTX_RAL_SUCCESS;
		lead_conf_value = e->conf_get_end.value;
		break;
	case RSTX_RAL_EVT_BUFFER_CREATE_END:
		if (e->buffer_create_end.command_status == RSTX_RAL_SUCCESS) {
			lead_pkt = e->buffer_create_end.packet_buffer;
		}
		break;
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		if (lead_in_call) {
			/* Ended inside the call that scheduled it: the
			 * sweep reads it once the call returns. */
			lead_end_in_call = true;
			lead_end_status = e->tx_schedule_end.command_status;
		} else {
			lead_on_end(e->tx_schedule_end.command_status);
		}
		break;
	default:
		break;
	}
}

static uint32_t lead_attr(enum rstx_ral_conf_attr attr)
{
	lead_conf_ok = false;
	(void)rstx_ral_conf_get(&lead_ral, attr);
	zassert_true(lead_conf_ok, "attribute %d unreadable", (int)attr);
	return (uint32_t)lead_conf_value;
}

/* One sweep: the client latency probed with targets the intake refuses
 * (nothing is transmitted for them), then targets from 16 ticks short
 * of exactly the bound to 48 beyond it, one tick apart, twice each. */
#define LEAD_PROBES 4U
#define LEAD_SHORT 16
#define LEAD_SPAN 64U
#define LEAD_REPS 2U
#define LEAD_NEAR 16

static struct k_work lead_work;
static K_SEM_DEFINE(lead_done, 0, 1);
static uint64_t lead_bound;
static bool lead_sealed;
static uint32_t lead_i;
static uint32_t lead_seq;
static int64_t lead_latency;
static int32_t lead_slack;
static uint8_t lead_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

static struct {
	uint32_t short_refused;  /* slack < 0, REJECTED */
	uint32_t short_accepted; /* slack < 0, ACCEPTED: the control fails */
	uint32_t refused;        /* slack >= 0, REJECTED */
	uint32_t concluded;      /* slack >= 0, ACCEPTED and SUCCESS */
	uint32_t late;           /* slack >= 0, ACCEPTED and not SUCCESS */
	uint32_t near;           /* concluded with 0 <= slack < LEAD_NEAR */
	int32_t worst;           /* slack of the first failure */
	int worst_status;
} lead_t;

static void lead_failed(int32_t slack, int status)
{
	if (lead_t.refused + lead_t.late == 1U) {
		lead_t.worst = slack;
		lead_t.worst_status = status;
	}
}

static void lead_next(void)
{
	while (lead_i < LEAD_PROBES + LEAD_SPAN * LEAD_REPS) {
		struct rstx_ral_tx_params tx = {
			.packet = lead_pkt,
			.packet_implicit_commit = true,
			.nonce = lead_nonce,
			.nonce_implicit_commit = true,
		};
		bool probe = lead_i < LEAD_PROBES;
		rstx_ral_instant_t now;

		lead_seq++;
		for (uint16_t j = 0U; j < lead_pkt->psdu_length; j++) {
			lead_pkt->psdu[j] = (uint8_t)(lead_seq + 7U * j);
		}
		memset(lead_nonce, 0x5a, sizeof(lead_nonce));
		lead_nonce[0] = (uint8_t)lead_seq;
		lead_nonce[1] = (uint8_t)(lead_seq >> 8);
		now = lead_real->ops->time_now(&lead_port);
		tx.tx_at = now + (probe ? 1U :
			   (uint64_t)((int64_t)lead_bound + lead_latency -
				      LEAD_SHORT +
				      (int64_t)((lead_i - LEAD_PROBES) /
						LEAD_REPS)));
		lead_cmd_status = -1;
		lead_end_in_call = false;
		lead_reads = 0U;
		lead_watch = true;
		lead_in_call = true;
		(void)rstx_ral_tx_schedule(&lead_ral, &tx);
		lead_in_call = false;
		lead_watch = false;
		lead_i++;
		if (probe) {
			lead_latency = MAX(lead_latency,
					   (int64_t)(lead_intake - now));
		}
		lead_slack = (int32_t)((int64_t)tx.tx_at -
				       (int64_t)(lead_intake + lead_bound));
		if (lead_cmd_status == RSTX_RAL_ACCEPTED) {
			if (lead_slack < 0) {
				lead_t.short_accepted++;
			}
			if (lead_end_in_call) {
				lead_on_end(lead_end_status);
			}
			return; /* the end event continues the sweep */
		}
		if (lead_slack < 0) {
			lead_t.short_refused++;
		} else {
			lead_t.refused++;
			lead_failed(lead_slack, lead_cmd_status);
		}
	}
	k_sem_give(&lead_done);
}

static void lead_on_end(int status)
{
	if (lead_slack >= 0) {
		if (status == RSTX_RAL_SUCCESS) {
			lead_t.concluded++;
			lead_t.near += lead_slack < LEAD_NEAR;
		} else {
			lead_t.late++;
			lead_failed(lead_slack, status);
		}
	}
	lead_next();
}

static void lead_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);
	lead_next();
}

/* One frame shape: `data` octets of PSDU ahead of any FCS, of which a
 * sealed frame authenticates the first `clear` and enciphers the rest;
 * UINT16_MAX is the most the PHY admits with the MIC behind it. */
static void lead_shape(const char *phy, const char *name, bool sealed,
		       uint16_t data, uint16_t clear, uint32_t phy_max,
		       uint32_t fcs, uint32_t mic)
{
	uint16_t len;

	if (data == UINT16_MAX) {
		data = (uint16_t)(phy_max - fcs - mic);
	}
	len = (uint16_t)(data + fcs);
	zassert_ok(rstx_ral_buffer_configure_regions(
			   &lead_ral, lead_pkt, sealed ? 0U : data,
			   sealed ? clear : 0U, len),
		   "%s %s: the partition was refused", phy, name);
	lead_pkt->psdu_length = len;
	lead_sealed = sealed;
	lead_i = 0U;
	lead_latency = 0;
	memset(&lead_t, 0, sizeof(lead_t));
	k_work_submit(&lead_work);
	zassert_ok(k_sem_take(&lead_done, K_SECONDS(20)),
		   "%s %s: the sweep did not finish - an accepted "
		   "transmission never ended", phy, name);
	/* The port's work item delivered the last end event; let it
	 * return before the next shape's commands. */
	k_msleep(2);
	TC_PRINT("lead on the part, %s %s: %u short of the bound refused, "
		 "%u at or beyond it concluded SUCCESS (%u within %d ticks), "
		 "%u refused and %u not SUCCESS there\n", phy, name,
		 lead_t.short_refused, lead_t.concluded, lead_t.near,
		 LEAD_NEAR, lead_t.refused, lead_t.late);
	zassert_equal(lead_t.short_accepted, 0U,
		      "%s %s: %u targets short of the bound were accepted, so "
		      "the intake's sample is not the one read here", phy,
		      name, lead_t.short_accepted);
	zassert_equal(lead_t.refused + lead_t.late, 0U,
		      "%s %s: %u refused and %u not SUCCESS at or beyond the "
		      "bound, the first %d ticks beyond it (status %d)", phy,
		      name, lead_t.refused, lead_t.late, lead_t.worst,
		      lead_t.worst_status);
	zassert_true(lead_t.short_refused > 0U && lead_t.near >= 8U,
		     "%s %s: the sweep did not cross exactly the bound (%u "
		     "short, %u near)", phy, name, lead_t.short_refused,
		     lead_t.near);
}

static void lead_on_the_part(const struct rstx_ral_port *real,
			     const char *phy)
{
	static const uint8_t key[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
	};
	uint32_t phy_max, margin, fcs, mic;

	lead_real = real;
	lead_ops = *real->ops;
	lead_ops.time_now = lead_time_now;
	lead_port = *real;
	lead_port.ops = &lead_ops;
	lead_pkt = NULL;
	k_work_init(&lead_work, lead_work_handler);

	zassert_ok(rstx_ral_init(&lead_ral, &lead_port, lead_event, NULL));
	zassert_ok(rstx_ral_state_wakeup(&lead_ral));
	phy_max = lead_attr(RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE);
	margin = lead_attr(RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN);
	fcs = lead_attr(RSTX_RAL_ATTR_FCS_LENGTH);
	mic = lead_attr(RSTX_RAL_ATTR_MIC_SIZE);
	zassert_true(mic > 0U, "%s: the image has no cipher", phy);
	zassert_true(phy_max + margin <= sizeof(lead_buf));
	zassert_ok(rstx_ral_buffer_create(&lead_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  lead_buf,
					  (uint16_t)(phy_max + margin)));
	zassert_not_null(lead_pkt);
	zassert_ok(rstx_ral_crypto_configure_key(&lead_ral, key,
						 sizeof(key)));
	/* No transmit calibration is stored, so the bound the intake
	 * applies is the port's own. */
	lead_bound = rstx_ral_tx_schedule_lead(&lead_ral);
	zassert_equal(lead_bound, real->min_schedule_lead);

	lead_shape(phy, "plain", false, 21U, 0U, phy_max, fcs, mic);
	lead_shape(phy, "sealed", true, 21U, 17U, phy_max, fcs, mic);
	lead_shape(phy, "sealed, longest", true, UINT16_MAX, 17U, phy_max,
		   fcs, mic);
	lead_shape(phy, "sealed, no clear region", true, 21U, 0U, phy_max,
		   fcs, mic);
	lead_shape(phy, "sealed, no clear region, longest", true, UINT16_MAX,
		   0U, phy_max, fcs, mic);
	lead_shape(phy, "sealed, authenticated only, 4 octets", true, 4U, 4U,
		   phy_max, fcs, mic);
	/* The integrity code among the octets the radio fetches before its
	 * bit counter starts, so the whole tag is due when the radio
	 * starts: at PSDU octet 1 behind one authenticated octet or one
	 * encrypted one, at octet 2 behind one authenticated octet and one
	 * encrypted one, and at octet 3 (one of those octets on IEEE
	 * 802.15.4) behind one authenticated and two encrypted octets or two
	 * authenticated and one encrypted - five AES blocks, the most a tag
	 * that early takes, and the last the slowest shape there is. */
	lead_shape(phy, "sealed, one authenticated octet", true, 1U, 1U,
		   phy_max, fcs, mic);
	lead_shape(phy, "sealed, one encrypted octet", true, 1U, 0U, phy_max,
		   fcs, mic);
	lead_shape(phy, "sealed, one authenticated and one encrypted octet",
		   true, 2U, 1U, phy_max, fcs, mic);
	lead_shape(phy, "sealed, one authenticated and two encrypted octets",
		   true, 3U, 1U, phy_max, fcs, mic);
	lead_shape(phy, "sealed, two authenticated and one encrypted octet",
		   true, 3U, 2U, phy_max, fcs, mic);

	zassert_ok(rstx_ral_state_sleep(&lead_ral));
}
#endif /* CONFIG_READYSTX_PLATFORM_NRF52 */

/*
 * The nRF52 port's scheduling lead covers its transmit path. One bound
 * serves both schedule commands, and the two arms need different
 * things from it: the receive arm listens the arm-to-PTA span ahead of
 * its window and wants the arm margin on top, while the transmit arm
 * fires its compare its own shorter lead ahead of tx_at, so at exactly
 * the bound the compare fires the bound less that lead after the
 * intake - and the arm, the route from the compare and, for a sealed
 * frame armed before its seal, the first octets the radio fetches all
 * have to be done by then, or the compare's own check stops the frame.
 * On the host this holds the composition: each PHY's bound is the
 * longer of the two needs, and on both PHYs it is the transmit one,
 * its transmit path the measured figure.
 *
 * On the part, where the suite is built with the nRF52 port and the
 * cipher, the same test drives the port: on each PHY, plain, sealed
 * and sealed with an empty clear region - whose first octets are a
 * keystream block - short and at the longest the PHY carries; sealed
 * with four authenticated octets and nothing encrypted, whose
 * integrity code begins at the first PSDU octet the radio's bit
 * counter judges on either PHY; and sealed frames whose integrity code
 * begins among the octets the radio fetches before that counter
 * starts, so that the whole tag is due when the radio starts - at
 * octet 1 behind one authenticated or one encrypted octet, at octet 2
 * behind one of each, and at octet 3, one of those octets on IEEE
 * 802.15.4, behind one authenticated and two encrypted octets or two
 * authenticated and one encrypted, the last three five AES blocks, the
 * most such a tag takes, and the last the slowest shape - at targets
 * one tick apart from short of exactly the bound the intake applied to
 * beyond it. Every target at or beyond the bound must be accepted and
 * conclude SUCCESS, which is what the served attribute promises a
 * client of the part; every target short of it must be refused, which
 * is the control that the instant measured from is the intake's; and
 * the sweep must have put targets within a tick or two of exactly the
 * bound, or it proved nothing about it. A transmission that never ends
 * fails the test rather than hanging it.
 */
ZTEST(nrf52_phy, test_the_schedule_lead_covers_the_transmit_path)
{
	zassert_equal(RSTX_NRF52_BLE_SCHEDULE_LEAD,
		      RSTX_NRF52_LEAD_MAX(RSTX_NRF52_BLE_LEAD_TICKS +
						  RSTX_NRF52_ARM_MARGIN_TICKS,
					  RSTX_NRF52_BLE_TX_LEAD_TICKS +
						  RSTX_NRF52_BLE_TX_PATH_TICKS));
	zassert_equal(RSTX_NRF52_IEEE_SCHEDULE_LEAD,
		      RSTX_NRF52_LEAD_MAX(RSTX_NRF52_IEEE_LEAD_TICKS +
						  RSTX_NRF52_ARM_MARGIN_TICKS,
					  RSTX_NRF52_IEEE_TX_LEAD_TICKS +
						  RSTX_NRF52_IEEE_TX_PATH_TICKS));
	/* The transmit path, as measured, is the larger need on both
	 * PHYs, so the bound is the transmit lead plus it. */
	zassert_equal(RSTX_NRF52_BLE_TX_PATH_TICKS, 118U * 16U);
	zassert_equal(RSTX_NRF52_IEEE_TX_PATH_TICKS, 121U * 16U);
	zassert_equal(RSTX_NRF52_BLE_SCHEDULE_LEAD, 213U * 16U);
	zassert_equal(RSTX_NRF52_IEEE_SCHEDULE_LEAD, 333U * 16U);
	zassert_true(RSTX_NRF52_BLE_SCHEDULE_LEAD >
		     RSTX_NRF52_BLE_LEAD_TICKS + RSTX_NRF52_ARM_MARGIN_TICKS);
	zassert_true(RSTX_NRF52_IEEE_SCHEDULE_LEAD >
		     RSTX_NRF52_IEEE_LEAD_TICKS + RSTX_NRF52_ARM_MARGIN_TICKS);

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
	lead_on_the_part(rstx_nrf52_ble_port_get(), "Bluetooth LE 1M");
#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)
	lead_on_the_part(rstx_nrf52_ieee_port_get(), "IEEE 802.15.4");
#endif
#endif
}

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
/*
 * The board half of test_a_protected_frame_is_judged_octet_by_octet: a
 * RAL bound to the nRF52 port, each PHY in turn, transmitting a protected
 * frame whose last input is committed after its radio has started, at
 * instants swept a step at a time across the deadline of the first octet
 * the cipher produces. What is asserted is the end event's status.
 */
#define CS_CLEAR 17U
#define CS_BODY 32U
#define CS_MAX 96U

static struct rstx_ral cs_ral;
static struct rstx_ral_packet_buffer *cs_pkt;
static uint8_t cs_buf[RSTX_NRF52_TX_MAX_PSDU + 64U] __aligned(4);
static int cs_cmd_status;
static rstx_ral_conf_value_t cs_conf_value;
static bool cs_conf_ok;
static struct k_work cs_work;
static K_SEM_DEFINE(cs_done, 0, 1);
static uint8_t cs_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];

static struct {
	const struct rstx_ral_port *port;
	/* The nonce is the input committed after the start; otherwise the
	 * frame content is, past its clear region. */
	bool nonce_last;
	uint32_t tx_lead;
	uint16_t content;
	int32_t from;  /* ticks after the radio starts, the first commit */
	int32_t step;
	uint32_t n;
	uint32_t i;
	uint32_t seq;
	int status[CS_MAX];
	int32_t at[CS_MAX]; /* ticks after the radio started, as issued */
} cs;

static void cs_event(struct rstx_ral *ral, const struct rstx_ral_event *e,
		     void *user_data)
{
	ARG_UNUSED(ral);
	ARG_UNUSED(user_data);

	switch (e->id) {
	case RSTX_RAL_EVT_COMMAND_STATUS:
		cs_cmd_status = e->command_status.command_status;
		break;
	case RSTX_RAL_EVT_CONF_GET_END:
		cs_conf_ok = e->conf_get_end.command_status == RSTX_RAL_SUCCESS;
		cs_conf_value = e->conf_get_end.value;
		break;
	case RSTX_RAL_EVT_BUFFER_CREATE_END:
		if (e->buffer_create_end.command_status == RSTX_RAL_SUCCESS) {
			cs_pkt = e->buffer_create_end.packet_buffer;
		}
		break;
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		cs.status[cs.i] = e->tx_schedule_end.command_status;
		cs.i++;
		k_work_submit(&cs_work);
		break;
	default:
		break;
	}
}

/* One attempt, on the system work queue the port replays its outcomes
 * on, so the commit issued here is serialised with them as a client's
 * command from an event is: the frame scheduled a few milliseconds
 * ahead, the clear region committed at once where the frame content is
 * the late input, and the late input committed once the radio clock has
 * passed the instant its compare starts the radio plus this attempt's
 * offset. The end event submits the next attempt. */
static void cs_next(struct k_work *work)
{
	ARG_UNUSED(work);

	while (cs.i < cs.n) {
		struct rstx_ral_tx_params tx = {
			.packet = cs_pkt,
			.packet_implicit_commit = cs.nonce_last,
			.nonce = cs_nonce,
			.nonce_implicit_commit = !cs.nonce_last,
		};
		rstx_ral_instant_t start;
		rstx_ral_instant_t target;

		cs.seq++;
		for (uint16_t j = 0U; j < cs.content; j++) {
			cs_pkt->psdu[j] = (uint8_t)(cs.seq * 3U + 11U * j);
		}
		memset(cs_nonce, 0x6b, sizeof(cs_nonce));
		cs_nonce[0] = (uint8_t)cs.seq;
		cs_nonce[1] = (uint8_t)(cs.seq >> 8);
		tx.tx_at = cs.port->ops->time_now(cs.port) +
			   RSTX_NRF52_US_TICKS(3000U);
		start = tx.tx_at - cs.tx_lead;
		cs_cmd_status = -1;
		(void)rstx_ral_tx_schedule(&cs_ral, &tx);
		if (cs_cmd_status != RSTX_RAL_ACCEPTED) {
			cs.status[cs.i] = -1;
			cs.at[cs.i] = 0;
			cs.i++;
			continue;
		}
		if (!cs.nonce_last) {
			(void)rstx_ral_tx_data_commit(
				&cs_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				(uint16_t)CS_CLEAR);
		}
		target = (rstx_ral_instant_t)((int64_t)start + cs.from +
					      cs.step * (int32_t)cs.i);
		while ((int64_t)(cs.port->ops->time_now(cs.port) - target) <
		       0) {
		}
		cs.at[cs.i] = (int32_t)((int64_t)cs.port->ops->time_now(cs.port) -
					(int64_t)start);
		if (cs.nonce_last) {
			(void)rstx_ral_nonce_commit(&cs_ral);
		} else {
			(void)rstx_ral_tx_data_commit(
				&cs_ral, RSTX_RAL_BUFFER_REGION_ABSOLUTE,
				cs.content);
		}
		return; /* the end event submits the next attempt */
	}
	k_sem_give(&cs_done);
}

static void cs_sweep(const char *phy, bool nonce_last, int32_t from,
		     int32_t step, uint32_t n)
{
	const int late = nonce_last ? RSTX_RAL_ERROR_NONCE_LATE :
				      RSTX_RAL_ERROR_TX_DATA_LATE;
	const char *what = nonce_last ? "nonce" : "frame content";
	uint32_t ok = 0U, late_n = 0U, other = 0U, ok_after = 0U;
	int32_t last_ok = INT32_MIN, first_late = INT32_MAX;
	int other_status = 0;

	zassert_true(n <= CS_MAX);
	cs.nonce_last = nonce_last;
	cs.from = from;
	cs.step = step;
	cs.n = n;
	cs.i = 0U;
	k_work_submit(&cs_work);
	zassert_ok(k_sem_take(&cs_done, K_SECONDS(10)),
		   "%s, %s last: the sweep did not finish - an accepted "
		   "transmission never ended", phy, what);
	k_msleep(2);
	for (uint32_t i = 0U; i < n; i++) {
		if (cs.status[i] == RSTX_RAL_SUCCESS) {
			ok++;
			ok_after += cs.at[i] > 0;
			last_ok = MAX(last_ok, cs.at[i]);
		} else if (cs.status[i] == late) {
			late_n++;
			first_late = MIN(first_late, cs.at[i]);
		} else {
			if (other++ == 0U) {
				other_status = cs.status[i];
			}
		}
	}
	TC_PRINT("octet by octet on the part, %s, %s committed after the "
		 "start: %u SUCCESS (%u issued after the radio started, the "
		 "last %d ticks after it), %u %s from %d ticks after it, %u "
		 "otherwise\n", phy, what, ok, ok_after, last_ok, late_n,
		 nonce_last ? "ERROR_NONCE_LATE" : "ERROR_TX_DATA_LATE",
		 first_late, other);
	zassert_equal(other, 0U,
		      "%s, %s last: %u attempts ended neither SUCCESS nor late "
		      "for that input, the first with status %d", phy, what,
		      other, other_status);
	zassert_true(ok_after > 0U,
		     "%s, %s last: no input committed after the radio started "
		     "was in time, so the transmission is still judged at its "
		     "start", phy, what);
	zassert_true(late_n > 0U,
		     "%s, %s last: the sweep never reached the deadline", phy,
		     what);
	zassert_true(last_ok < first_late + 2 * step,
		     "%s, %s last: a commit %d ticks after the start was in "
		     "time though one at %d ticks was late", phy, what, last_ok,
		     first_late);
}

static void cs_on_the_part(const struct rstx_ral_port *real,
			   const struct rstx_nrf52_phy *phy_desc,
			   const char *phy, int32_t span_us, int32_t step_us)
{
	static const uint8_t key[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
	};
	const int32_t step = (int32_t)RSTX_NRF52_US_TICKS((uint32_t)step_us);
	const int32_t from = -(int32_t)RSTX_NRF52_US_TICKS(64U);
	uint32_t n;
	uint32_t fcs, margin, phy_max;

	cs.port = real;
	cs.tx_lead = rstx_nrf52_phy_tx_lead(phy_desc);
	cs_pkt = NULL;
	k_work_init(&cs_work, cs_next);
	zassert_ok(rstx_ral_init(&cs_ral, real, cs_event, NULL));
	zassert_ok(rstx_ral_state_wakeup(&cs_ral));
	cs_conf_ok = false;
	(void)rstx_ral_conf_get(&cs_ral, RSTX_RAL_ATTR_FCS_LENGTH);
	zassert_true(cs_conf_ok);
	fcs = (uint32_t)cs_conf_value;
	cs_conf_ok = false;
	(void)rstx_ral_conf_get(&cs_ral, RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN);
	zassert_true(cs_conf_ok);
	margin = (uint32_t)cs_conf_value;
	cs_conf_ok = false;
	(void)rstx_ral_conf_get(&cs_ral, RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE);
	zassert_true(cs_conf_ok);
	phy_max = (uint32_t)cs_conf_value;
	zassert_true(phy_max + margin <= sizeof(cs_buf));
	zassert_ok(rstx_ral_buffer_create(&cs_ral,
					  RSTX_RAL_BUFFER_TYPE_GENERAL_PURPOSE,
					  cs_buf, (uint16_t)(phy_max + margin)));
	zassert_not_null(cs_pkt);
	zassert_ok(rstx_ral_crypto_configure_key(&cs_ral, key, sizeof(key)));
	cs.content = (uint16_t)(CS_CLEAR + CS_BODY);
	zassert_ok(rstx_ral_buffer_configure_regions(
		&cs_ral, cs_pkt, 0U, CS_CLEAR, (uint16_t)(cs.content + fcs)));
	cs_pkt->psdu_length = (uint16_t)(cs.content + fcs);
	n = (uint32_t)((span_us + 64) / step_us);

	cs_sweep(phy, false, from, step, n);
	cs_sweep(phy, true, from, step, n);
	zassert_ok(rstx_ral_state_sleep(&cs_ral));
}
#endif /* CONFIG_READYSTX_PLATFORM_NRF52 */

/*
 * A protected transmission's octets are judged each at its own commit
 * deadline and its nonce at the deadline of the first octet the cipher
 * produces, not all at the instant its radio starts. On the host this
 * holds the placement the part's half rests on: behind a clear region of
 * seventeen octets, the first encrypted octet's deadline is a bit count
 * past the counter's start on both PHYs, not the radio's start, and the
 * first octets are due at the start.
 *
 * On the part, where the suite is built with the nRF52 port and the
 * cipher, the same test drives the port on each PHY with a protected
 * frame of seventeen authenticated octets and thirty-two encrypted ones,
 * and commits its last input after the radio has started, swept a step
 * at a time from just before the start to past the frame's end: the
 * frame content past the clear region with the nonce committed with the
 * command, and the nonce with the frame committed with the command.
 * Every attempt must end SUCCESS or late for the input committed last -
 * never another status, the cipher failure included; some commit issued
 * after the radio started must be in time, which a transmission judged
 * at its start would refuse; some must be late, or the sweep never
 * reached the deadline; and the two must not interleave by more than the
 * sweep's step. A transmission that never ends fails the test rather than
 * hanging it.
 */
ZTEST(nrf52_phy, test_a_protected_frame_is_judged_octet_by_octet)
{
	const struct rstx_nrf52_phy *phys[] = { &phy_ble, &phy_ieee };

	for (size_t i = 0; i < ARRAY_SIZE(phys); i++) {
		zassert_equal(rstx_nrf52_phy_tx_deadline_bcc(phys[i], 0u), 0u,
			      "PHY %u: the first octet is not due at the start",
			      (unsigned int)i);
		zassert_true(rstx_nrf52_phy_tx_deadline_bcc(phys[i], 17u) > 0u,
			     "PHY %u: the first encrypted octet behind the "
			     "clear region is due at the radio's start",
			     (unsigned int)i);
		zassert_equal(rstx_nrf52_phy_tx_deadline_bcc(phys[i], 17u),
			      ((uint32_t)phys[i]->hdr_octets + 17u -
			       RSTX_NRF52_TX_FETCH_OCTETS) * 8u);
	}

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
	cs_on_the_part(rstx_nrf52_ble_port_get(), rstx_nrf52_phy_ble(),
		       "Bluetooth LE 1M", 560, 8);
#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154)
	cs_on_the_part(rstx_nrf52_ieee_port_get(), rstx_nrf52_phy_ieee(),
		       "IEEE 802.15.4", 2000, 32);
#endif
#endif
}

/*
 * The port's `pta_air_lead` is the part of the arm-to-PTA span that is
 * ON AIR: the sync header and the PHY header, and neither the ramp-up
 * nor the arm margin, which are radio readiness rather than a
 * transmission. This is the quantity a slot has to contain and the one a
 * coreTxOffset floor is computed from, and the oracle cannot ask it -
 * the sim ether puts the PTA on air at tx_at with nothing ahead of it,
 * so only the descriptors say what a real PHY transmits first. It is
 * also where the anchor's placement is pinned per PHY: the PTA sits
 * behind both headers on either PHY, so it is the start of the PSDU and
 * not the SFD, the access address or any marker the radio raises.
 */
ZTEST(nrf52_phy, test_pta_air_lead_is_the_header_airtime)
{
	zassert_equal(RSTX_NRF52_BLE_PTA_AIR_LEAD,
		      (uint32_t)phy_ble.preamble_addr_ticks +
			      phy_ble.hdr_air_ticks);
	zassert_equal(RSTX_NRF52_IEEE_PTA_AIR_LEAD,
		      (uint32_t)phy_ieee.preamble_addr_ticks +
			      phy_ieee.hdr_air_ticks);
	/* On air is strictly less than armed: the difference is exactly
	 * the ramp-up, which no slot contains. */
	zassert_equal(rstx_nrf52_phy_lead(&phy_ble) -
			      RSTX_NRF52_BLE_PTA_AIR_LEAD,
		      (uint32_t)phy_ble.rampup_ticks);
	zassert_equal(rstx_nrf52_phy_lead(&phy_ieee) -
			      RSTX_NRF52_IEEE_PTA_AIR_LEAD,
		      (uint32_t)phy_ieee.rampup_ticks);
	/*
	 * And the MAGNITUDES, computed here from the two standards'
	 * symbol rates rather than from the same macros the descriptors
	 * are built out of - a cross-check between a macro and the sum of
	 * its own terms is an identity and would pass on any octet count,
	 * including a wrong one.
	 *
	 * Bluetooth LE 1M carries one bit per microsecond, and what
	 * precedes the PDU is a one-octet preamble plus a four-octet
	 * access address plus the two-octet LL header: 7 * 8 = 56 us.
	 * The IEEE 802.15.4 2450 MHz O-QPSK PHY carries 250 kb/s, so an
	 * octet is 32 us, and what precedes the PSDU is a four-octet
	 * preamble plus the SFD octet plus the PHR octet: 6 * 32 = 192 us.
	 */
	zassert_equal(RSTX_NRF52_BLE_PTA_AIR_LEAD,
		      56u * RSTX_NRF52_TICK_FREQ_HZ / 1000000u,
		      "Bluetooth 1M puts 56 us on air ahead of the PTA");
	zassert_equal(RSTX_NRF52_IEEE_PTA_AIR_LEAD,
		      192u * RSTX_NRF52_TICK_FREQ_HZ / 1000000u,
		      "O-QPSK puts 192 us on air ahead of the PTA");
}

/*
 * Where the port places a transmitted octet's commit deadline -
 * RSTX_NRF52_TX_FETCH_OCTETS octets of the PPDU after the sync header
 * ahead of the octet's own air, counted from where the bit counter
 * starts, so the PHY header's octets ON AIR lie inside the count (one
 * on 802.15.4, whose PHR is stored as two) - and zero, due when the
 * radio starts, for an octet that close to the header.
 */
ZTEST(nrf52_phy, test_tx_deadline_leads_the_octet_by_the_fetch)
{
	const struct rstx_nrf52_phy *phys[] = { &phy_ble, &phy_ieee };
	const uint16_t hdr_air[] = { 2u, 1u };

	for (size_t i = 0; i < ARRAY_SIZE(phys); i++) {
		const struct rstx_nrf52_phy *phy = phys[i];
		uint16_t first_timed = (uint16_t)(RSTX_NRF52_TX_FETCH_OCTETS +
						  1u - hdr_air[i]);

		zassert_equal(phy->hdr_octets, hdr_air[i]);
		/* Every octet up to the fetch depth is due at the start. */
		for (uint16_t k = 0; k < first_timed; k++) {
			zassert_equal(rstx_nrf52_phy_tx_deadline_bcc(phy, k),
				      0u, "octet %u", k);
		}
		/* The first timed one is one octet into the count. */
		zassert_equal(rstx_nrf52_phy_tx_deadline_bcc(phy, first_timed),
			      8u);
		zassert_equal(rstx_nrf52_phy_tx_deadline_bcc(phy, 100u),
			      ((uint32_t)hdr_air[i] + 100u -
			       RSTX_NRF52_TX_FETCH_OCTETS) * 8u);
		/* Always ahead of the octet's own completion. */
		zassert_true(rstx_nrf52_phy_tx_deadline_bcc(phy, 100u) <
			     rstx_nrf52_phy_trigger_bcc(phy, 100u));
	}
}

/*
 * A reception cut short at its frame deadline owes the positions it
 * delivered, which are the PSDU octets it has in RAM at the cut, counted
 * from the ADDRESS capture - the PHY header's air, then one octet per
 * octet time, less the one EasyDMA may still be carrying, capped at the
 * arrival bound. The octet times are the two standards' own - Bluetooth
 * LE 1M 8 us, the O-QPSK PHY 32 us - and not the descriptor's field read
 * back.
 */
ZTEST(nrf52_phy, test_rx_octets_by_counts_what_reached_ram)
{
	const struct rstx_nrf52_phy *phys[] = { &phy_ble, &phy_ieee };
	const uint32_t octet_us[] = { 8u, 32u };

	for (size_t i = 0; i < ARRAY_SIZE(phys); i++) {
		const struct rstx_nrf52_phy *phy = phys[i];
		const uint64_t hdr = phy->hdr_air_ticks;
		const uint64_t oct = octet_us[i] * RSTX_NRF52_TICK_FREQ_HZ /
				     1000000u;

		zassert_equal(phy->octet_ticks, oct);
		/* Nothing of the PSDU before its header has passed. */
		zassert_equal(rstx_nrf52_phy_rx_octets_by(phy, hdr, 255), 0);
		/* One octet on air may still be crossing EasyDMA. */
		zassert_equal(rstx_nrf52_phy_rx_octets_by(phy, hdr + oct, 255),
			      0);
		zassert_equal(
			rstx_nrf52_phy_rx_octets_by(phy, hdr + 2u * oct - 1u,
						    255), 0);
		zassert_equal(
			rstx_nrf52_phy_rx_octets_by(phy, hdr + 2u * oct, 255),
			1);
		zassert_equal(
			rstx_nrf52_phy_rx_octets_by(phy, hdr + 11u * oct, 255),
			10);
		/* Never past the arrival bound. */
		zassert_equal(
			rstx_nrf52_phy_rx_octets_by(phy, hdr + 11u * oct, 6),
			6);
		zassert_equal(rstx_nrf52_phy_rx_octets_by(phy, UINT32_MAX, 6),
			      6);
	}
}

/*
 * The detection interval is anchored at rx_min_at, so the deadline is
 * the window's end + detect_ticks and the window span enters it exactly
 * once, through the window's end: a window ten times wider ends the
 * same interval past its own end, which is what keeps a whole-slot
 * discovery window inside its slot. The simulator oracle cannot reach
 * this: the deadline is computed in the port.
 *
 * And the window's end is the first instant at or after rx_min_at
 * carrying rx_max_at, placed by its distance from the arm rather than
 * compared as a counter value, so a window ending half a period or more
 * after the arm is its whole distance rather than one already gone, and
 * an rx_max_at below rx_min_at is a window across the wrap that the
 * deadline follows to the last distance a 64-bit count names.
 */
ZTEST(nrf52_phy, test_detection_deadline_anchor)
{
	const uint64_t now = 1000U;
	struct rstx_nrf52_phy_window w;

	w = rstx_nrf52_phy_window(now, now + 2000U, now + 5000U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      5000U + RSTX_NRF52_BLE_DETECT_TICKS);
	w = rstx_nrf52_phy_window(now, now + 2000U, now + 50000U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      50000U + RSTX_NRF52_BLE_DETECT_TICKS,
		      "a wider window may only cost its own span");
	w = rstx_nrf52_phy_window(now, now + 2000U, now + 500000U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ieee, &w, now),
		      500000U + RSTX_NRF52_IEEE_DETECT_TICKS);

	/* A whole-slot window at the bcast defaults (~31 ms): the
	 * deadline follows its end by the interval, not by the slot. */
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now) - 500000U,
		      RSTX_NRF52_BLE_DETECT_TICKS);

	/* Counter wraparound: distances from the arm, so a window
	 * straddling the wrap of the port's 64-bit counter is still just
	 * its span - and so is one straddling the wrap of the 32-bit
	 * TIMER beneath it, which the counter does not have. */
	w = rstx_nrf52_phy_window(UINT64_MAX - 0xFFFU,
				  UINT64_MAX - 0xFFFU + 1000U,
				  UINT64_MAX - 0xFFFU + 20000U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w,
					       UINT64_MAX - 0xFFFU),
		      20000U + RSTX_NRF52_BLE_DETECT_TICKS);
	w = rstx_nrf52_phy_window(0xFFFFF000U, 0xFFFFF000U + 1000ull,
				  0xFFFFF000U + 20000ull);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, 0xFFFFF000U),
		      20000U + RSTX_NRF52_BLE_DETECT_TICKS);

	/* Late arm (the window's end already gone at the entry sample):
	 * the bare interval from now. */
	w = rstx_nrf52_phy_window(now, now - 2U, now - 1U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ieee, &w, now),
		      RSTX_NRF52_IEEE_DETECT_TICKS);
	w = rstx_nrf52_phy_window(now, now, now);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      RSTX_NRF52_BLE_DETECT_TICKS);

	/* The whole range: a window ending half a period or more after
	 * the arm is its whole distance. A signed difference reads the
	 * second of these as a window already gone and arms the bare
	 * interval - the longest listen a client can ask for becoming the
	 * shortest. */
	w = rstx_nrf52_phy_window(now, now + 2000U, now + (uint64_t)INT64_MAX);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      (uint64_t)INT64_MAX + RSTX_NRF52_BLE_DETECT_TICKS);
	w = rstx_nrf52_phy_window(now, now + 2000U, now + (1ull << 63));
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      (1ull << 63) + RSTX_NRF52_BLE_DETECT_TICKS,
		      "a window ending half a period out read as gone");
	/* Two halves in a chain: a start a quarter period out and a span
	 * a quarter period and five ticks wide. */
	w = rstx_nrf52_phy_window(now, now + (1ull << 62),
				  now + (1ull << 63) + 5U);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      (1ull << 63) + 5U + RSTX_NRF52_BLE_DETECT_TICKS);

	/* An rx_max_at one below rx_min_at spans 2^64 - 1 ticks, a window
	 * across the wrap: its end lies past the last distance a 64-bit
	 * count names, and the deadline is held there rather than read
	 * as a window already gone. */
	w = rstx_nrf52_phy_window(now, now + 2000U, now + 1999U);
	zassert_equal(w.max, UINT64_MAX);
	zassert_equal(rstx_nrf52_phy_detect_dt(&phy_ble, &w, now),
		      UINT64_MAX - (now - w.origin) +
			      RSTX_NRF52_BLE_DETECT_TICKS,
		      "an inverted window read as gone");
}

/*
 * The frame deadline the port judges at the frame lock is its anchor,
 * rx_max_at, increased by frame_timeout - the same deadline as the
 * retrospective END comparison, so a frame cannot be judged by one
 * rule on the way in and another on the way out. The sim oracle cannot
 * reach this either: it is the port that turns the interval into a
 * timeout.
 *
 * And what the conversion does with a deadline already behind `now`: it
 * returns no remaining budget, which the lock reads as a deadline spent
 * - the deadline applies after successful frame detection, so a budget
 * gone by then concludes at the lock, held here on the arithmetic that
 * keeps it.
 *
 * frame_timeout is added to the window's end unwrapped, so a deadline
 * half a period or more past the lock is its whole distance, and one
 * hung from a window whose own end is that far out is held at the last
 * distance a 64-bit count names rather than read as spent.
 */
ZTEST(nrf52_phy, test_frame_deadline_anchor)
{
	const uint64_t now = 100000U;
	const uint64_t top = UINT64_MAX - 0xFFU;
	struct rstx_nrf52_phy_window w;

	/* Locked 200 ticks after rx_max_at, 800 ticks of budget: 600
	 * left. The PTA the frame arrived at plays no part - the anchor
	 * is the window's end. */
	w = rstx_nrf52_phy_window(now - 5000U, now - 1000U, now - 200U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, 800U), 600U);
	w = rstx_nrf52_phy_window(now - 5000U, now - 1000U, now);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, 800U), 800U);
	/* Locked before rx_max_at (an early frame in a wide window): the
	 * budget still runs from rx_max_at, so the deadline is further. */
	w = rstx_nrf52_phy_window(now - 5000U, now - 1000U, now + 5000U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, 800U), 5800U);

	/* Counter wraparound: a deadline just past the wrap is its plain
	 * distance and not ~2^64 ticks. */
	w = rstx_nrf52_phy_window(top - 5000U, top - 3000U, top);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, top, 1000U), 1000U);
	/* rx_max_at is 0xF00 = 3840 ticks back, so 1160 of the 5000
	 * remain - and the deadline itself sits past the wrap. */
	w = rstx_nrf52_phy_window(top - 9000U, top - 5000U, top - 0xF00U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, top, 5000U), 1160U);

	/* The deadline already gone at the lock: 0, which
	 * the lock reads as a deadline spent - a client may ask for less
	 * budget than the frame it then hears. */
	w = rstx_nrf52_phy_window(now - 5000U, now - 2000U, now - 900U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, 800U), 0U);
	w = rstx_nrf52_phy_window(now - 5000U, now - 2000U, now - 800U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, 800U), 0U);

	/* The whole range: a deadline half a period or more past the lock
	 * is its whole distance. The second and third are what a signed
	 * difference reads as a deadline already gone - the longest wait a
	 * client can ask for becoming the shortest. */
	w = rstx_nrf52_phy_window(now - 1000U, now - 500U, now + 600U);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now,
					      (uint64_t)INT64_MAX - 600U),
		      (uint64_t)INT64_MAX);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now,
					      (uint64_t)INT64_MAX - 599U),
		      1ull << 63, "a deadline half a period out read as spent");
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, (uint64_t)INT64_MAX),
		      (uint64_t)INT64_MAX + 600U);
	/* Hung from a window whose own end is half a period out, the sum
	 * passes the last distance a 64-bit count names and is held
	 * there. */
	w = rstx_nrf52_phy_window(now, now + 1000U, now + (1ull << 63));
	zassert_equal(rstx_nrf52_phy_frame_deadline(&w, (uint64_t)INT64_MAX),
		      UINT64_MAX);
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now, (uint64_t)INT64_MAX),
		      UINT64_MAX - (now - w.origin),
		      "a deadline past 2^64 wrapped");
	/* The other deadline site places the same instants the same way,
	 * so the two agree: a frame ending exactly at the deadline is
	 * admitted, one tick later is not. */
	w = rstx_nrf52_phy_window(now - 1000U, now - 500U, now + 600U);
	zassert_false(rstx_nrf52_phy_end_past_deadline(
		&w, now + (uint64_t)INT64_MAX, (uint64_t)INT64_MAX - 600U));
	zassert_true(rstx_nrf52_phy_end_past_deadline(
		&w, now + (1ull << 63), (uint64_t)INT64_MAX - 600U));

	/* The anchor itself: rx_max_at, whatever the PTA turned out to be
	 * and whether or not the reception scans - the helper takes no
	 * other instant. A PPDU ending exactly at rx_max_at +
	 * frame_timeout spent exactly its budget; one tick later it did
	 * not, and a frame that locked 900 ticks after rx_max_at has 1100
	 * of a 2000-tick budget left. */
	zassert_equal(rstx_nrf52_phy_frame_anchor(&w),
		      (now + 600U) - w.origin);
	zassert_false(rstx_nrf52_phy_end_past_deadline(&w, now + 2600U,
						       2000U));
	zassert_true(rstx_nrf52_phy_end_past_deadline(&w, now + 2601U,
						      2000U));
	zassert_equal(rstx_nrf52_phy_frame_dt(&w, now + 1500U, 2000U), 1100U);
}

/*
 * The bound that holds when frame_timeout is 0, which the RAL ignores.
 * Nothing bounds the reception then except the frame's own LENGTH field,
 * so the worst case is the whole shell at maximal payload, and the
 * number matters because it is what a slot has to absorb: 2.08 ms
 * already exceeds the 2.013 ms bcast slot, so ONE maximal foreign frame
 * overruns a slot boundary (the timing half of the M3 foreign-traffic
 * item).
 */
ZTEST(nrf52_phy, test_locked_reception_is_bounded_by_the_length_field)
{
	const uint32_t ble = (phy_ble.hdr_octets +
			      RSTX_NRF52_BLE_LENGTH_FIELD_MAX +
			      phy_ble.crc_len) * RSTX_NRF52_OCTET_1M_TICKS;
	/* The 802.15.4 FCS is the PSDU's own last two octets, so nothing
	 * follows the PSDU on air. */
	const uint32_t ieee = (phy_ieee.hdr_octets + RSTX_NRF52_IEEE_MAX_PSDU) *
			      RSTX_NRF52_OCTET_250K_TICKS;

	/* ADDRESS to END, in ticks: 2.08 ms and 4.10 ms. */
	zassert_equal(ble, 16U * 2080U);
	zassert_equal(ieee, 16U * 4096U);
	/* The 802.15.4 PHR is 7 bits and cannot announce more than the
	 * PSDU it counts, which is what keeps the second number finite. */
	zassert_true(RSTX_NRF52_IEEE_MAX_PSDU <= 127U);
}

/*
 * The RAL PSDU on the IEEE 802.15.4 PHY is that standard's, whose last
 * two octets are the FCS, so the bound this port serves is
 * phyMaxPacketSize itself, 127 for the O-QPSK PHY (Table 12-2) - on the
 * shared constant and on the shipped descriptor the RAL reads.
 * Bluetooth's CRC follows the PDU and its PSDU carries none. The two
 * declarations are what the service serves as `fcsLength` on each port: 2
 * and 0.
 */
ZTEST(nrf52_phy, test_ieee_psdu_bound_counts_the_fcs)
{
	zassert_equal(RSTX_NRF52_IEEE_MAX_PSDU, 127U,
		      "phyMaxPacketSize is the PSDU, its FCS included");
	zassert_equal(rstx_nrf52_phy_ieee()->phy_max_psdu_length, 127U);
	zassert_equal(rstx_nrf52_phy_ieee()->psdu_fcs_octets,
		      RSTX_NRF52_IEEE_FCS_OCTETS,
		      "the FCS is the PSDU's own last two octets");
	zassert_equal(rstx_nrf52_phy_ble()->psdu_fcs_octets, 0U,
		      "the Bluetooth CRC is no octet of the PSDU");
}

/*
 * bufferSpaceMargin is headroom plus tailroom. On this PHY the port's
 * part of it - all of it where no cipher is bound, the RAL adding the
 * MIC where one is - is the PHR ahead of the PSDU as the RADIO stores
 * it, its Frame Length octet and its Reserved-bit octet, and nothing
 * else: the link-quality octet the RADIO writes in 802.15.4 mode lands
 * on the PSDU's own first FCS octet, and PCNF1.MAXLEN is compared
 * against the Frame Length, which counts exactly what the PSDU counts.
 * So a buffer of PSDU plus margin affords the MAXLEN that admits its
 * PSDU.
 */
ZTEST(nrf52_phy, test_ieee_margin_is_the_phr)
{
	zassert_equal(RSTX_NRF52_IEEE_BUFFER_MARGIN,
		      RSTX_NRF52_IEEE_PSDU_OFFSET);
	zassert_equal(RSTX_NRF52_IEEE_BUFFER_MARGIN, 2U);
	zassert_equal(phy_ieee.rx_tail_octets, 0U,
		      "802.15.4 mode writes nothing past the PSDU");
	zassert_equal(rstx_nrf52_phy_ieee()->rx_tail_octets, 0U);

	/* A buffer sized to the RAL contract for a maximal PSDU affords
	 * the MAXLEN that admits it, unclamped. */
	zassert_equal(rstx_nrf52_phy_maxlen(
			      &phy_ieee, RSTX_NRF52_IEEE_MAX_PSDU,
			      rstx_nrf52_phy_rx_capacity(
				      &phy_ieee,
				      RSTX_NRF52_IEEE_MAX_PSDU +
					      RSTX_NRF52_IEEE_BUFFER_MARGIN,
				      RSTX_NRF52_IEEE_PSDU_OFFSET)),
		      RSTX_NRF52_IEEE_MAX_PSDU,
		      "a contract-sized buffer must not clamp MAXLEN");

	/* The Bluetooth PHY has no tailroom and a header that does not
	 * count the CRC: EasyDMA writes the PDU header and the octets the
	 * Length counts and stops, and MAXLEN is the bound it is handed,
	 * with nothing added for the checksum. */
	zassert_equal(phy_ble.rx_tail_octets, 0U);
	zassert_equal(RSTX_NRF52_BLE_PSDU_OFFSET, 2U);
	zassert_equal(rstx_nrf52_phy_maxlen(
			      &phy_ble, 100U,
			      rstx_nrf52_phy_rx_capacity(
				      &phy_ble,
				      100U + RSTX_NRF52_BLE_PSDU_OFFSET,
				      RSTX_NRF52_BLE_PSDU_OFFSET)),
		      100U);
}

/*
 * A buffer sized to the RAL contract, PSDU + bufferSpaceMargin,
 * receives a maximal PSDU, and a smaller one gives up PSDU octets one
 * for one: the length bound and the register are one number on both
 * PHYs.
 */
ZTEST(nrf52_phy, test_rx_length_bound_is_the_room_behind_the_header)
{
	/* A generously sized buffer is bounded by the PHY, not by RAM. */
	zassert_equal(rx_psdu_bound(&phy_ieee, 165U,
				    RSTX_NRF52_IEEE_PSDU_OFFSET),
		      RSTX_NRF52_IEEE_MAX_PSDU);
	/* A buffer sized exactly to the RAL contract for a maximal PSDU
	 * (PSDU + bufferSpaceMargin) still admits the whole PSDU. */
	zassert_equal(rx_psdu_bound(&phy_ieee,
				RSTX_NRF52_IEEE_MAX_PSDU +
					RSTX_NRF52_IEEE_BUFFER_MARGIN,
				RSTX_NRF52_IEEE_PSDU_OFFSET),
		      RSTX_NRF52_IEEE_MAX_PSDU);
	/* One octet below the contract loses one PSDU octet, in the
	 * length bound and in the register alike. */
	zassert_equal(rx_psdu_bound(&phy_ieee,
				RSTX_NRF52_IEEE_MAX_PSDU +
					RSTX_NRF52_IEEE_BUFFER_MARGIN - 1U,
				RSTX_NRF52_IEEE_PSDU_OFFSET),
		      RSTX_NRF52_IEEE_MAX_PSDU - 1U);
	zassert_equal(rstx_nrf52_phy_maxlen(
			      &phy_ieee, RSTX_NRF52_IEEE_MAX_PSDU,
			      rstx_nrf52_phy_rx_capacity(
				      &phy_ieee,
				      RSTX_NRF52_IEEE_MAX_PSDU +
					      RSTX_NRF52_IEEE_BUFFER_MARGIN - 1U,
				      RSTX_NRF52_IEEE_PSDU_OFFSET)),
		      RSTX_NRF52_IEEE_MAX_PSDU - 1U,
		      "an under-contract buffer clamps MAXLEN by what it "
		      "lacks and no more");
	/* Degenerate buffers: one octet of room, then none at all, and
	 * no wrap. */
	zassert_equal(rx_psdu_bound(&phy_ieee,
				    RSTX_NRF52_IEEE_PSDU_OFFSET + 1U,
				    RSTX_NRF52_IEEE_PSDU_OFFSET),
		      1U);
	zassert_equal(rx_psdu_bound(&phy_ieee,
				    RSTX_NRF52_IEEE_PSDU_OFFSET,
				    RSTX_NRF52_IEEE_PSDU_OFFSET),
		      0U);
	zassert_equal(rx_psdu_bound(&phy_ieee, 1U,
				    RSTX_NRF52_IEEE_PSDU_OFFSET),
		      0U);
	zassert_equal(rx_psdu_bound(&phy_ieee, 0U,
				    RSTX_NRF52_IEEE_PSDU_OFFSET),
		      0U);

	/* Bluetooth keeps every octet after the header for the PSDU. */
	zassert_equal(rx_psdu_bound(&phy_ble, 10U, 2U), 8U);
	zassert_equal(rx_psdu_bound(&phy_ble, 2U, 2U), 0U);
}

/*
 * PCNF1.MAXLEN never reaches past the buffer. The register is compared
 * against the LENGTH field, which on 802.15.4 counts the FCS the PSDU
 * counts too, so the PSDU bound is the value a maximal frame needs under
 * that reading - while never exceeding the RAM available, which is what
 * the other reading requires.
 */
ZTEST(nrf52_phy, test_register_maxlen_is_safe_under_both_readings)
{
	/* Roomy buffer: the register carries the standard's own 127, the
	 * value Nordic's driver programs. */
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ieee,
					       RSTX_NRF52_IEEE_MAX_PSDU, 163U),
		      127U);
	/* Tight buffer: never above the RAM there is. */
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ieee, 100U, 100U), 100U);
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ieee, 0U, 0U), 0U);
	/* Never above what the register can hold. */
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ble, 255U, 300U), 255U);

	/* On either PHY the register bound is the PSDU bound. */
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ble, 37U, 200U), 37U);
	zassert_equal(rstx_nrf52_phy_maxlen(&phy_ieee, 37U, 200U), 37U);

	/* Whatever the buffer, the register never promises more RAM than
	 * the caller left for the PSDU. */
	for (uint16_t cap = 0; cap <= 200U; cap++) {
		uint16_t bound = MIN(phy_ieee.phy_max_psdu_length, cap);

		zassert_true(rstx_nrf52_phy_maxlen(&phy_ieee, bound, cap) <=
			     cap, "capacity %u", cap);
	}
}

/*
 * A PHY whose header does not count the checksum (Bluetooth) - the
 * on-air Length is the PSDU length unchanged, up to the PHY's PSDU
 * bound.
 */
ZTEST(nrf52_phy, test_len_octet_without_crc)
{
	uint16_t decoded;

	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ble, 0U), 0U);
	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ble, 37U), 37U);
	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ble,
					        RSTX_NRF52_BLE_MAX_PSDU),
		      RSTX_NRF52_BLE_MAX_PSDU);

	zassert_true(rstx_nrf52_phy_len_decode(&phy_ble, 0U, &decoded));
	zassert_equal(decoded, 0U);
	zassert_true(rstx_nrf52_phy_len_decode(
		&phy_ble, (uint8_t)RSTX_NRF52_BLE_MAX_PSDU, &decoded));
	zassert_equal(decoded, RSTX_NRF52_BLE_MAX_PSDU);
}

/*
 * The 802.15.4 PHR is the PSDU's length and the PSDU counts its FCS
 * (PCNF0.CRCINC=Include), so the octet on air is the PSDU length the RAL
 * client sets, both ways, and the PHY's 127-octet PSDU bound is the
 * standard's 127. The radio computes the FCS into the PSDU's last two
 * octets rather than reading them.
 */
ZTEST(nrf52_phy, test_len_octet_with_fcs_inclusive_phr)
{
	uint16_t decoded;

	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ieee, 2U), 2U);
	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ieee, 11U), 11U);
	zassert_equal(rstx_nrf52_phy_len_encode(&phy_ieee,
						RSTX_NRF52_IEEE_MAX_PSDU),
		      127U, "a maximal PSDU is the standard's 127 octets");

	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 11U, &decoded));
	zassert_equal(decoded, 11U);
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 2U, &decoded));
	zassert_equal(decoded, 2U,
		      "a PHR of exactly the FCS is a PSDU holding its FCS alone");
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 127U, &decoded));
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);

	for (uint16_t psdu = RSTX_NRF52_IEEE_FCS_OCTETS;
	     psdu <= RSTX_NRF52_IEEE_MAX_PSDU; psdu++) {
		uint8_t on_air = rstx_nrf52_phy_len_encode(&phy_ieee, psdu);

		zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, on_air,
						       &decoded));
		zassert_equal(decoded, psdu, "round trip at psdu=%u", psdu);
	}
}

/*
 * A length field outside what the PHY could have sent describes no
 * frame - shorter than the FCS an 802.15.4 PSDU ends with, or above what
 * the field may state in a frame of this binding, which is the PSDU bound
 * in every image. The port reads no octet of either as the frame's: the
 * first names a PSDU without its FCS, the second more octets than any
 * frame of the binding carries. The field is the bits the standard gives
 * the length: on 802.15.4 the PHR's seven-bit Frame Length, its eighth
 * bit Reserved and ignored on reception (IEEE 802.15.4-2024 4.6), so a
 * PHR octet above 127 is read by the Frame Length below its Reserved bit
 * and cannot exceed the bound at all.
 */
ZTEST(nrf52_phy, test_len_octet_outside_the_phy_is_rejected)
{
	uint16_t decoded = 0xFFFFU;

	zassert_false(rstx_nrf52_phy_len_decode(&phy_ieee, 0U, &decoded));
	zassert_equal(decoded, 0U);
	zassert_false(rstx_nrf52_phy_len_decode(&phy_ieee, 1U, &decoded));
	zassert_equal(decoded, 0U);

	/* The top end: 127 is the largest the PHR's seven-bit Frame Length
	 * can state and decodes. An octet above it has the PHR's Reserved
	 * bit set, which is not the length's: 128 is a Frame Length of 0,
	 * refused as shorter than the FCS, 129 one of 1 alike, 130 one of 2,
	 * the FCS alone, and 255 one of 127. */
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 127U, &decoded));
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);
	zassert_false(rstx_nrf52_phy_len_decode(&phy_ieee, 128U, &decoded),
		      "a PHR of 128 is a Frame Length of 0");
	zassert_equal(decoded, 0U);
	zassert_false(rstx_nrf52_phy_len_decode(&phy_ieee, 129U, &decoded));
	zassert_equal(decoded, 0U);
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 130U, &decoded));
	zassert_equal(decoded, 2U);
	zassert_true(rstx_nrf52_phy_len_decode(&phy_ieee, 255U, &decoded),
		      "a PHR of 255 is a Frame Length of 127");
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);
	/* The shipped descriptor reads the same field. */
	zassert_true(rstx_nrf52_phy_len_decode(rstx_nrf52_phy_ieee(),
					       255U, &decoded));
	zassert_equal(decoded, RSTX_NRF52_IEEE_MAX_PSDU);

	/* Bluetooth's bound is its packet profile's payload and not the
	 * octet's own range. The four values above it describe a frame
	 * this binding could not have sent, a protected one's MIC being
	 * inside the bound. */
	for (unsigned int v = 0; v <= RSTX_NRF52_BLE_MAX_PSDU; v++) {
		zassert_true(rstx_nrf52_phy_len_decode(&phy_ble, (uint8_t)v,
						       &decoded),
			     "BLE LENGTH %u", v);
		zassert_equal(decoded, v);
	}
	for (unsigned int v = RSTX_NRF52_BLE_MAX_PSDU + 1U;
	     v <= RSTX_NRF52_BLE_LENGTH_FIELD_MAX; v++) {
		zassert_false(rstx_nrf52_phy_len_decode(&phy_ble, (uint8_t)v,
							&decoded),
			      "BLE LENGTH %u must be refused", v);
		zassert_equal(decoded, 0U);
	}
}

/*
 * On the Bluetooth PHY the value is the number of a channel in the
 * profile's plan, and a value that is not one is refused and leaves the
 * stored channel as it was. The refusals include values whose low
 * sixteen bits ARE a channel of the plan and whose higher bits are not
 * zero: the whole value is the channel number, so no part of it is
 * ignored.
 */
ZTEST(nrf52_phy, test_ble_channel_info_is_the_channel_number)
{
	uint16_t channel = 0xFFFFU;

	zassert_true(rstx_nrf52_phy_channel_parse(&phy_ble, 0U, &channel));
	zassert_equal(channel, 0U);
	zassert_true(rstx_nrf52_phy_channel_parse(&phy_ble, 36U, &channel));
	zassert_equal(channel, 36U);

	/* 37, 38 and 39 are the primary advertising channels, which this
	 * profile's Data PDU may not use, so they are rejected. */
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 37U, &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 39U, &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 40U, &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 0x10024U,
						   &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 0xFFFF0000U,
						   &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ble, 0xFFFFFFFFU,
						   &channel));
	zassert_equal(channel, 36U, "a refused value stored a channel");
}

/*
 * On the IEEE 802.15.4 PHY the value is the number of a channel in the
 * 2450 MHz plan, 11 to 26, and a value that is not one - below the
 * plan, above it, or a channel of it with a higher bit set - is
 * refused and leaves the stored channel as it was.
 */
ZTEST(nrf52_phy, test_ieee_channel_info_is_the_channel_number)
{
	uint16_t channel = 0xFFFFU;

	zassert_true(rstx_nrf52_phy_channel_parse(&phy_ieee, 11U, &channel));
	zassert_equal(channel, 11U);
	zassert_true(rstx_nrf52_phy_channel_parse(&phy_ieee, 26U, &channel));
	zassert_equal(channel, 26U);

	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ieee, 10U, &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ieee, 27U, &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ieee, 0x1001AU,
						   &channel));
	zassert_false(rstx_nrf52_phy_channel_parse(&phy_ieee, 0x8000000BU,
						   &channel));
	zassert_equal(channel, 26U, "a refused value stored a channel");
}

/* The levels of an nRF52840's TXPOWER register, as the port lists them:
 * descending, the first being phyMaxTxPower. The register codes are the
 * MDK's and are not what these tests are about, so each is written as
 * the level's own two's-complement octet. */
static const struct rstx_nrf52_tx_level tx_levels_840[] = {
	{ 8, 0x08U },	{ 7, 0x07U },	{ 6, 0x06U },	{ 5, 0x05U },
	{ 4, 0x04U },	{ 3, 0x03U },	{ 2, 0x02U },	{ 0, 0x00U },
	{ -4, 0xFCU },	{ -8, 0xF8U },	{ -12, 0xF4U }, { -16, 0xF0U },
	{ -20, 0xECU }, { -40, 0xD8U },
};

/* An nRF52832's: its levels stop at +4 dBm. */
static const struct rstx_nrf52_tx_level tx_levels_832[] = {
	{ 4, 0x04U },	{ 3, 0x03U },	{ 0, 0x00U },	{ -4, 0xFCU },
	{ -8, 0xF8U },	{ -12, 0xF4U }, { -16, 0xF0U }, { -20, 0xECU },
	{ -40, 0xD8U },
};

/*
 * phyTxPower is an upper bound. Every value from the lowest level up to
 * phyMaxTxPower is accepted, a Get reads back the value written rather
 * than the level chosen, and the level the radio transmits at is the
 * highest one not above the value. The values between two levels are the
 * ones this rule is about - +1 dBm programs 0 dBm and reads back +1 -
 * and the whole span is then walked against the definition itself: at or
 * below the value, and no level of the table between the two.
 */
ZTEST(nrf52_phy, test_tx_power_programs_the_highest_level_not_above_it)
{
	static const struct {
		int32_t written;
		int8_t level;
	} cases[] = {
		{ 8, 8 },   { 3, 3 },	  { 1, 0 },	{ 0, 0 },
		{ -1, -4 }, { -5, -8 },	  { -21, -40 }, { -39, -40 },
		{ -40, -40 },
	};
	const struct rstx_nrf52_tx_level *level;
	int8_t written;

	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		written = 99;
		level = rstx_nrf52_phy_tx_power_parse(
			tx_levels_840, ARRAY_SIZE(tx_levels_840),
			(uint32_t)cases[i].written, &written);
		zassert_not_null(level, "%d dBm refused", cases[i].written);
		zassert_equal(written, cases[i].written,
			      "%d dBm reads back as %d", cases[i].written,
			      written);
		zassert_equal(level->dbm, cases[i].level,
			      "%d dBm programs %d", cases[i].written,
			      level->dbm);
	}

	/* The nRF52832's ceiling is its own first level. */
	level = rstx_nrf52_phy_tx_power_parse(
		tx_levels_832, ARRAY_SIZE(tx_levels_832), 4U, &written);
	zassert_not_null(level);
	zassert_equal(level->dbm, 4);
	level = rstx_nrf52_phy_tx_power_parse(
		tx_levels_832, ARRAY_SIZE(tx_levels_832), 2U, &written);
	zassert_not_null(level);
	zassert_equal(written, 2);
	zassert_equal(level->dbm, 0);

	for (int32_t dbm = -40; dbm <= 8; dbm++) {
		level = rstx_nrf52_phy_tx_power_parse(
			tx_levels_840, ARRAY_SIZE(tx_levels_840),
			(uint32_t)dbm, &written);
		zassert_not_null(level, "%d dBm refused", dbm);
		zassert_equal(written, dbm);
		zassert_true(level->dbm <= dbm, "%d dBm programs %d", dbm,
			     level->dbm);
		for (size_t i = 0U; i < ARRAY_SIZE(tx_levels_840); i++) {
			zassert_false(tx_levels_840[i].dbm <= dbm &&
					      tx_levels_840[i].dbm > level->dbm,
				      "%d dBm skips the %d dBm level", dbm,
				      tx_levels_840[i].dbm);
		}
	}
}

/*
 * A value outside the span the part can honour is refused and changes
 * nothing - above phyMaxTxPower, which the attribute's own definition
 * forbids, and below the lowest level, a bound no level of the part
 * meets. Neither is clamped to the level at the edge, and the value a
 * Get would read is left as it was.
 */
ZTEST(nrf52_phy, test_tx_power_outside_the_levels_is_refused)
{
	static const int32_t refused_840[] = {
		9, 127, INT32_MAX, -41, -128, INT32_MIN,
	};
	int8_t written = 99;

	for (size_t i = 0U; i < ARRAY_SIZE(refused_840); i++) {
		zassert_is_null(rstx_nrf52_phy_tx_power_parse(
					tx_levels_840,
					ARRAY_SIZE(tx_levels_840),
					(uint32_t)refused_840[i], &written),
				"%d dBm accepted", refused_840[i]);
	}
	/* +5 is a level of the larger part and above the smaller one's
	 * phyMaxTxPower. */
	zassert_is_null(rstx_nrf52_phy_tx_power_parse(
		tx_levels_832, ARRAY_SIZE(tx_levels_832), 5U, &written));
	zassert_equal(written, 99, "a refused value was stored");
}

/*
 * The Bluetooth channel plan as the frequency register wants it,
 * 2400 + offset MHz, and the whitening IV beside it. An index is a
 * physical channel index as the Bluetooth Core Specification numbers
 * them (Vol 6, Part B, 1.4.1 and Table 1.3) and not a position in
 * frequency order: 37 lies below 0 and 38 between 10 and 11, and the
 * seven indices below reach every branch of the mapping. The same index
 * seeds the data whitening (Vol 6, Part B, 3.2); the port writes it
 * with the register's fixed bit 6 set, which holds the standard's
 * position 0.
 */
ZTEST(nrf52_phy, test_tune_ble_plan)
{
	static const struct {
		uint16_t channel;
		uint8_t offset;
	} expected[] = {
		{ 0, 4 },   /* 2404 MHz */
		{ 10, 24 }, /* 2424 MHz */
		{ 11, 28 }, /* 2428 MHz, the advertising gap skipped */
		{ 36, 78 }, /* 2478 MHz, the port default */
		{ 37, 2 },  /* 2402 MHz */
		{ 38, 26 }, /* 2426 MHz */
		{ 39, 80 }, /* 2480 MHz */
	};

	for (size_t i = 0; i < ARRAY_SIZE(expected); i++) {
		uint8_t offset;
		uint8_t iv;

		rstx_nrf52_phy_tune(&phy_ble, expected[i].channel, &offset,
				    &iv);
		zassert_equal(offset, expected[i].offset,
			      "channel %u", expected[i].channel);
		zassert_equal(iv, (uint8_t)expected[i].channel,
			      "the whitening IV is the channel index");
	}
}

/*
 * The IEEE 802.15.4 2450 MHz channel plan,
 * 2405 + 5 * (channel - 11) MHz for channels 11 to 26 (IEEE Std
 * 802.15.4-2024, 11.1.3.3, printed page 565), and no whitening and
 * therefore no IV.
 */
ZTEST(nrf52_phy, test_tune_ieee_plan)
{
	for (uint16_t channel = 11; channel <= 26; channel++) {
		uint8_t offset;
		uint8_t iv = 0xFFU;

		rstx_nrf52_phy_tune(&phy_ieee, channel, &offset, &iv);
		zassert_equal(2400U + offset, 2405U + 5U * (channel - 11U),
			      "channel %u", channel);
		zassert_equal(iv, 0U, "802.15.4 has no data whitening");
	}

	/* The endpoints, spelled out: 2405 MHz and 2480 MHz. */
	uint8_t offset;
	uint8_t iv;

	rstx_nrf52_phy_tune(&phy_ieee, 11U, &offset, &iv);
	zassert_equal(2400U + offset, 2405U);
	rstx_nrf52_phy_tune(&phy_ieee, 26U, &offset, &iv);
	zassert_equal(2400U + offset, 2480U);
}

/*
 * A PSDU trigger index becomes a BCC bit count measured from where
 * the ADDRESS_BCSTART short starts the bit counter - the end of the
 * sync header - so the PHY header lies INSIDE the count and the
 * octet at index i is complete after (hdr_octets + i + 1) * 8 bits.
 * Programming the register is the port's business on target; the
 * conversion is the part that can be silently wrong, and it is one
 * line of descriptor arithmetic here.
 */
ZTEST(nrf52_phy, test_trigger_bcc_counts_the_phy_header)
{
	/* Bluetooth carries S0 + LENGTH ahead of the PSDU, 802.15.4 the
	 * single PHR octet. */
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ble, 0U), (2U + 1U) * 8U);
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ble, 4U), (2U + 5U) * 8U);
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ieee, 0U), (1U + 1U) * 8U);
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ieee, 9U),
		      (1U + 10U) * 8U);
	/* The count is the header ON AIR. The shipped 802.15.4 PHR is one
	 * octet there and two in RAM, where its Reserved bit has an octet
	 * of its own, and the stored width must not reach the count. */
	zassert_equal(rstx_nrf52_phy_ieee()->ram_hdr_octets, 2U);
	zassert_equal(rstx_nrf52_phy_trigger_bcc(rstx_nrf52_phy_ieee(), 0U),
		      (1U + 1U) * 8U);

	/* Consecutive indexes are one octet apart on both PHYs: the
	 * counter counts octets on air after the anchor, not airtime -
	 * which is why one formula serves framings whose symbol rates
	 * differ fourfold. */
	for (uint16_t i = 0; i < 8U; i++) {
		zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ble, i + 1U) -
				      rstx_nrf52_phy_trigger_bcc(&phy_ble, i),
			      8U);
		zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ieee, i + 1U) -
				      rstx_nrf52_phy_trigger_bcc(&phy_ieee, i),
			      8U);
	}

	/* The widest index the RAL lets through is phy_max_psdu_length -
	 * 1; the count it produces is still whole octets and far inside
	 * the register's range. */
	zassert_equal(rstx_nrf52_phy_trigger_bcc(
			      &phy_ble, phy_ble.phy_max_psdu_length - 1U),
		      (2U + RSTX_NRF52_BLE_MAX_PSDU) * 8U);
	zassert_equal(rstx_nrf52_phy_trigger_bcc(
			      &phy_ieee, phy_ieee.phy_max_psdu_length - 1U),
		      (1U + 127U) * 8U);
}

/*
 * Why the port filters every trigger against the frame's own LENGTH
 * octet. On Bluetooth the bit counter runs on through the CRC that
 * follows the PSDU, so an index past the PSDU of a SHORT frame does not
 * miss - it matches on a CRC octet: index 12 for a 10-octet PSDU and its
 * 3-octet CRC, which would emit an RxData for an octet the PSDU never
 * had. On 802.15.4 the FCS is the PSDU's own last two octets and nothing
 * follows them, so the counter ends with the PSDU's last index.
 */
ZTEST(nrf52_phy, test_trigger_index_past_the_psdu_matches_in_the_checksum)
{
	const uint16_t len = 10U;
	/* Octets on air after the anchor: PHY header, PSDU, and on
	 * Bluetooth the CRC behind it. */
	const uint32_t ble_bits =
		((uint32_t)phy_ble.hdr_octets + len + phy_ble.crc_len) * 8U;
	const uint32_t ieee_bits =
		((uint32_t)phy_ieee.hdr_octets + len) * 8U;

	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ble,
						 len + phy_ble.crc_len - 1U),
		      ble_bits,
		      "the last CRC octet answers a trigger index");
	zassert_true(rstx_nrf52_phy_trigger_bcc(&phy_ble, len) < ble_bits,
		     "so does the first index past the PSDU");
	/* The last index the Bluetooth frame really has stops exactly one
	 * octet short of the CRC. */
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ble, len - 1U),
		      ((uint32_t)phy_ble.hdr_octets + len) * 8U);

	/* The 802.15.4 frame ends with its PSDU, the FCS the last two
	 * indexes of it. */
	zassert_equal(rstx_nrf52_phy_trigger_bcc(&phy_ieee, len - 1U),
		      ieee_bits, "the FCS is the PSDU's last index");
	zassert_true(rstx_nrf52_phy_trigger_bcc(&phy_ieee, len) > ieee_bits,
		     "no octet follows the PSDU on air");
}

/*
 * Where the PSDU counts its FCS, the port delivers the FCS in the PSDU's
 * last octets, and those positions are the conclusion's to fill: the
 * radio writes a link-quality octet where the FCS begins, and a protected
 * frame's MIC arrives where the FCS will stand and moves behind the PSDU
 * at the conclusion. So the chain reports a position while the frame is
 * on air only ahead of them, and the conclusion reports the rest once
 * they hold the frame's octets - every position of a whole frame, and of
 * a truncated one what the radio stored ahead of the check field it wrote
 * there. Bluetooth has no FCS in its PSDU and its MIC arrives where it
 * stays.
 */
ZTEST(nrf52_phy, test_fcs_positions_wait_for_the_conclusion)
{
	/* In flight: two FCS octets, and a protected frame's MIC too. */
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ieee, 20U, 0U),
		      18U);
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ieee, 24U, 4U),
		      18U, "the MIC arrives where the FCS will stand");
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ieee, 2U, 0U),
		      0U);
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ieee, 1U, 4U),
		      0U, "no wrap below the FCS");
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ble, 20U, 0U),
		      20U);
	zassert_equal(rstx_nrf52_phy_rx_arrival_bound(&phy_ble, 24U, 4U),
		      24U, "a Bluetooth MIC stays where it arrives");

	/* At the conclusion: a whole frame to its length, a truncated one
	 * ahead of the check field the radio wrote at the truncation. */
	zassert_equal(rstx_nrf52_phy_rx_sweep_bound(&phy_ieee, 20U, true),
		      20U);
	zassert_equal(rstx_nrf52_phy_rx_sweep_bound(&phy_ieee, 14U, false),
		      12U);
	zassert_equal(rstx_nrf52_phy_rx_sweep_bound(&phy_ieee, 1U, false),
		      0U);
	zassert_equal(rstx_nrf52_phy_rx_sweep_bound(&phy_ble, 14U, false),
		      14U);
	zassert_equal(rstx_nrf52_phy_rx_sweep_bound(&phy_ble, 14U, true),
		      14U);
}

/* IEEE 802.15.4-2024 7.2.11's FCS, computed the way a receiver checks a
 * frame: the CRC with that generator over the octets in the order they
 * are sent, least significant bit of each first. */
static uint16_t ieee_fcs_over(const uint8_t *p, size_t n)
{
	uint16_t crc = 0U;

	for (size_t i = 0U; i < n; i++) {
		crc ^= p[i];
		for (uint8_t b = 0U; b < 8U; b++) {
			crc = (crc & 1U) ? (uint16_t)((crc >> 1) ^ 0x8408U) :
					   (uint16_t)(crc >> 1);
		}
	}
	return crc;
}

/*
 * The FCS the port delivers in the PSDU's last two octets is the one
 * the frame carried, in the order it was sent. The radio's RXCRC holds
 * the remainder with the first-sent coefficient in its top bit, the
 * convention CRCPOLY is written in, and the radio airs each octet least
 * significant bit first; so a PSDU whose last two octets are what the
 * helper writes checks clean under the standard's own FCS - a residue
 * of zero - and the first octet is the remainder's low octet in that
 * order. Bluetooth has no FCS in its PSDU and gets nothing written.
 */
ZTEST(nrf52_phy, test_the_received_fcs_is_delivered_in_air_order)
{
	uint8_t psdu[12] = { 0x41, 0x88, 0x00, 0xcd, 0xab, 0xff, 0xff,
			     0x12, 0x34, 0x56 };
	uint16_t fcs = ieee_fcs_over(psdu, 10U);
	uint32_t rxcrc = 0U;
	uint8_t untouched[2] = { 0xa5, 0x5a };

	/* The register's value: the same remainder with its bits in the
	 * order the coefficients are sent, first-sent at the top. */
	for (uint8_t b = 0U; b < 16U; b++) {
		rxcrc |= (uint32_t)((fcs >> b) & 1U) << (15U - b);
	}
	rstx_nrf52_phy_fcs_octets(&phy_ieee, rxcrc, &psdu[10]);
	zassert_equal(psdu[10], (uint8_t)fcs, "the first FCS octet");
	zassert_equal(psdu[11], (uint8_t)(fcs >> 8), "the second FCS octet");
	zassert_equal(ieee_fcs_over(psdu, 12U), 0U,
		      "the PSDU with its FCS checks clean");

	rstx_nrf52_phy_fcs_octets(&phy_ble, rxcrc, untouched);
	zassert_equal(untouched[0], 0xa5);
	zassert_equal(untouched[1], 0x5a);
}

/*
 * The receive window's upper edge. The port judges it at the ADDRESS
 * capture that detects the frame, on the PTA that capture locates, with
 * scan set or not, and a PTA past it concludes ERROR_PTA_TIMEOUT there.
 * Inclusive at the window's end.
 *
 * The end is the first instant at or after rx_min_at carrying rx_max_at,
 * and a PTA is placed by its distance from the arm - so a window across
 * the counter's wrap, one wider than half the counter's period and one
 * whose rx_max_at lies below rx_min_at are each judged at their own end.
 */
ZTEST(nrf52_phy, test_pta_window_upper_edge)
{
	const uint64_t rx_min = 20000U;
	const uint64_t rx_max = 20500U;
	struct rstx_nrf52_phy_window w =
		rstx_nrf52_phy_window(10000U, rx_min, rx_max);

	zassert_false(rstx_nrf52_phy_pta_past_window(&w, rx_max - 1U));
	zassert_false(rstx_nrf52_phy_pta_past_window(&w, rx_max),
		      "a PTA exactly at rx_max_at is inside the window");
	zassert_true(rstx_nrf52_phy_pta_past_window(&w, rx_max + 1U),
		     "one tick past the window is outside it");
	zassert_true(rstx_nrf52_phy_pta_past_window(&w, rx_max + 1600U),
		     "a frame a detection interval late is outside it");

	/* Across the counter wrap: a window that ends just past the wrap
	 * accepts a PTA whose raw value is far smaller than its start. */
	w = rstx_nrf52_phy_window(UINT64_MAX - 0x1FU, UINT64_MAX - 0xFU, 10U);
	zassert_false(rstx_nrf52_phy_pta_past_window(&w, 5U));
	zassert_false(rstx_nrf52_phy_pta_past_window(&w, 10U));
	zassert_true(rstx_nrf52_phy_pta_past_window(&w, 11U));
	/* And a window longer than half the 32-bit TIMER's period, which
	 * the 64-bit counter admits: a PTA at its start is inside it,
	 * three quarters of a TIMER period before the window's end. */
	w = rstx_nrf52_phy_window(500U, 1000U, 1000U + 0xC0000000ull);
	zassert_false(rstx_nrf52_phy_pta_past_window(&w, 1000U),
		      "a PTA early in a window longer than 2^31 ticks");

	/* A window wider than half the counter's period: a PTA more than
	 * half a period past rx_min_at is still inside it, and the edge
	 * is where the window ends. */
	w = rstx_nrf52_phy_window(500U, 1000U, 1000U + (1ull << 63) + 50U);
	zassert_false(rstx_nrf52_phy_pta_past_window(
			      &w, 1000U + (1ull << 63) + 9U),
		      "a PTA half a period into a wider window read as late");
	zassert_false(rstx_nrf52_phy_pta_past_window(
		&w, 1000U + (1ull << 63) + 50U));
	zassert_true(rstx_nrf52_phy_pta_past_window(
		&w, 1000U + (1ull << 63) + 51U));

	/* An rx_max_at below rx_min_at runs across the wrap: a PTA past
	 * rx_max_at's value, and one more than half a period past
	 * rx_min_at, are inside the window. */
	w = rstx_nrf52_phy_window(500U, 1000U, 999U);
	zassert_false(rstx_nrf52_phy_pta_past_window(&w, 1000U + 5000U),
		      "a PTA inside an inverted window read as late");
	zassert_false(rstx_nrf52_phy_pta_past_window(&w,
						     1000U + (1ull << 63)));
}

/*
 * The receive window's lower edge, the twin of the upper one. A radio
 * listens ahead of rx_min_at and can lock on a shortened preamble, so a
 * frame whose PTA falls before the window is one the port locks - and
 * disregards at the same ADDRESS capture that judges the late edge.
 * Inclusive at rx_min_at (a zero-span window can succeed), and placed
 * by the PTA's distance from the arm - which a PTA the calibration
 * determines ahead of the arm's own sample, by up to the widest
 * phyRxRmarkerOffset, still has.
 */
ZTEST(nrf52_phy, test_pta_window_lower_edge)
{
	const uint64_t arm = 10000U;
	const uint64_t rx_min = 20000U;
	struct rstx_nrf52_phy_window w =
		rstx_nrf52_phy_window(arm, rx_min, rx_min + 500U);

	zassert_false(rstx_nrf52_phy_pta_ahead_of_window(&w, rx_min + 1U));
	zassert_false(rstx_nrf52_phy_pta_ahead_of_window(&w, rx_min),
		      "a PTA exactly at rx_min_at is inside the window");
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(&w, rx_min - 1U),
		     "one tick ahead of the window is outside it");
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(&w, rx_min - 640U),
		     "a frame a whole ramp-up early is outside it");
	/* A determination the calibration puts before the arm's sample. */
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(&w, arm - 3000U),
		     "a PTA determined ahead of the arm read as late");
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(
			     &w, arm - (uint64_t)UINT32_MAX),
		     "the widest calibration's PTA read as late");

	/* Across the counter wrap: a window that begins just past the wrap
	 * refuses a PTA whose raw value is far larger. */
	w = rstx_nrf52_phy_window(UINT64_MAX - 0x1FU, 5U, 50U);
	zassert_false(rstx_nrf52_phy_pta_ahead_of_window(&w, 10U));
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(&w,
							UINT64_MAX - 0xFU),
		     "a PTA ahead of a window that begins past the wrap");
	zassert_true(rstx_nrf52_phy_pta_ahead_of_window(&w, 4U));
	/* And late in a window longer than half the 32-bit TIMER's
	 * period: a PTA three quarters of a TIMER period past the
	 * window's start is not ahead of the window. */
	w = rstx_nrf52_phy_window(500U, 1000U, 1000U + 0xD0000000ull);
	zassert_false(rstx_nrf52_phy_pta_ahead_of_window(
			      &w, 1000U + 0xC0000000ull),
		      "a PTA late in a window longer than 2^31 ticks");
}

/*
 * What the ADDRESS capture disregards. A PTA ahead of rx_min_at is not
 * a detected frame of the command, so the port takes the radio off it
 * and listens again; a PTA inside the window is received, and one past
 * the window's end is not disregarded but concludes ERROR_PTA_TIMEOUT.
 * Late in a window nearly half the counter's period wide the PTA lies
 * more than half a period past rx_min_at, and placed by its distance
 * from the arm it is a late frame there, not an early one.
 */
ZTEST(nrf52_phy, test_lock_disregards_an_early_pta_only)
{
	const uint64_t arm = 10000U;
	const uint64_t rx_min = 20000U;
	const uint64_t rx_max = 20500U;
	const uint64_t wide_max = rx_min + (uint64_t)INT64_MAX - 10U;
	struct rstx_nrf52_phy_window w =
		rstx_nrf52_phy_window(arm, rx_min, rx_max);

	zassert_true(rstx_nrf52_phy_lock_disregards(&w, rx_min - 1U),
		     "a PTA one tick early is not a detected frame");
	zassert_false(rstx_nrf52_phy_lock_disregards(&w, rx_min));
	zassert_false(rstx_nrf52_phy_lock_disregards(&w, rx_max));
	zassert_false(rstx_nrf52_phy_lock_disregards(&w, rx_max + 1U),
		      "a late PTA is a timeout, not a disregarded frame");

	w = rstx_nrf52_phy_window(arm, rx_min, wide_max);
	zassert_false(rstx_nrf52_phy_pta_ahead_of_window(&w, wide_max + 20U),
		      "a late PTA half a period past rx_min_at read as early");
	zassert_true(rstx_nrf52_phy_pta_past_window(&w, wide_max + 20U));
	zassert_false(rstx_nrf52_phy_lock_disregards(&w, wide_max + 20U),
		      "a late PTA in a maximal window disregarded");
}

/*
 * The radio-to-kernel-tick conversion both port deadline timers arm
 * with (the detection deadline at the RX arm, the frame deadline at
 * the frame lock - one shared conversion, so the rounding rule cannot
 * be right at one site and wrong at the other). Its contract is "never
 * early": the armed kernel ticks must cover at least dt of radio time
 * whatever the rates, which is the quotient rounded up plus the one
 * tick a relative kernel timeout loses to the tick announcement.
 */
ZTEST(nrf52_phy, test_deadline_kernel_tick_conversion)
{
	const uint32_t hz = 32768U;

	/* Zero distance still arms a timeout: the +1 covers the fraction
	 * of the current kernel tick already spent. */
	zassert_equal(rstx_nrf52_phy_deadline_kticks(0U, hz), 1U);
	/* 489 radio ticks are just over one kernel tick at 32768 Hz
	 * (488.28 ticks): the quotient rounds up to 2, plus the one. */
	zassert_equal(rstx_nrf52_phy_deadline_kticks(489U, hz), 3U);
	/* At a rate that divides the radio clock the round-up must not
	 * add a tick of its own: one kernel tick is exactly 16000 radio
	 * ticks at 1000 Hz. */
	zassert_equal(rstx_nrf52_phy_deadline_kticks(16000U, 1000U), 2U);
	zassert_equal(rstx_nrf52_phy_deadline_kticks(16001U, 1000U), 3U);

	/* Far distances the deadline helpers produce on the port's 64-bit
	 * counter: 2^63 ticks, one a remainder past it, and the last
	 * distance a 64-bit count names, where a deadline past it is held
	 * - each where dt times the kernel rate does not fit 64 bits and
	 * the conversion still lands on the quotient rounded up plus one,
	 * below the 2^63 a relative kernel timeout holds. */
	zassert_equal(rstx_nrf52_phy_deadline_kticks(1ull << 63, hz),
		      18889465931478582ull);
	zassert_equal(rstx_nrf52_phy_deadline_kticks((1ull << 63) + 1234567u,
						     hz),
		      18889465931481111ull);
	zassert_equal(rstx_nrf52_phy_deadline_kticks(UINT64_MAX, hz),
		      37778931862957163ull);

	/* Never early, and never more than two kernel ticks late - the
	 * quantization share of the detect slack budget - over every dt
	 * whose product with the kernel rate the assertions below can
	 * form, which is past 2^32 ticks and so past a whole TIMER
	 * period. */
	for (uint64_t dt = 1U; dt < (1ull << 48); dt = dt * 3U + 7U) {
		uint64_t kt = rstx_nrf52_phy_deadline_kticks(dt, hz);

		zassert_true(kt * (uint64_t)RSTX_NRF52_TICK_FREQ_HZ >=
			     dt * hz, "early at dt=%llu",
			     (unsigned long long)dt);
		zassert_true(kt * (uint64_t)RSTX_NRF52_TICK_FREQ_HZ <
			     dt * hz + 2ull * RSTX_NRF52_TICK_FREQ_HZ,
			     "more than 2 kernel ticks late at dt=%llu",
			     (unsigned long long)dt);
	}
}

/*
 * The retrospective END comparison, the exact half of the frame
 * deadline (the kernel timer is merely not-early; a frame that DOES end
 * is judged on its END capture). Same deadline as
 * rstx_nrf52_phy_frame_dt - rx_max_at + frame_timeout - and inclusive
 * on the conforming side: ending exactly at the deadline spent exactly
 * the budget.
 */
ZTEST(nrf52_phy, test_end_deadline_judged_on_the_exact_capture)
{
	const uint64_t rx_max = 100000U;
	const uint64_t budget = 800U;
	struct rstx_nrf52_phy_window w =
		rstx_nrf52_phy_window(rx_max - 3000U, rx_max - 1000U, rx_max);

	zassert_false(rstx_nrf52_phy_end_past_deadline(
		&w, rx_max + budget - 1U, budget));
	zassert_false(rstx_nrf52_phy_end_past_deadline(&w, rx_max + budget,
						       budget),
		      "a frame ending exactly at the deadline is in budget");
	zassert_true(rstx_nrf52_phy_end_past_deadline(&w, rx_max + budget + 1U,
						      budget),
		     "one tick past the deadline is late");

	/* Across the counter wrap: a deadline just past the wrap of the
	 * 64-bit counter (2^64 - 0x100 + 0x200 = 0x100) is a plain
	 * distance, so an END at a numerically tiny capture is still
	 * inside the budget. */
	w = rstx_nrf52_phy_window(UINT64_MAX - 0x2FFU, UINT64_MAX - 0x1FFU,
				  UINT64_MAX - 0xFFU);
	zassert_false(rstx_nrf52_phy_end_past_deadline(&w, 0x100U, 0x200U));
	zassert_true(rstx_nrf52_phy_end_past_deadline(&w, 0x101U, 0x200U));

	/* A budget longer than half the 32-bit TIMER's period, which the
	 * 64-bit counter admits: a frame ending three quarters of a TIMER
	 * period before the deadline is inside it. */
	w = rstx_nrf52_phy_window(rx_max - 3000U, rx_max - 1000U, rx_max);
	zassert_false(rstx_nrf52_phy_end_past_deadline(
			      &w, rx_max + 100U, 0xC0000000ull + 100U),
		      "a frame far inside a budget past 2^31 ticks is late");

	/* Agreement with the timer's arming arithmetic: wherever the
	 * exact comparison says "in budget", frame_dt sampled at that
	 * instant still reports the nonnegative remainder the timer
	 * would have been armed with. */
	for (uint32_t k = 0; k <= budget; k += 100U) {
		uint64_t t_end = rx_max + budget - k;

		zassert_false(rstx_nrf52_phy_end_past_deadline(&w, t_end,
							       budget));
		zassert_equal(rstx_nrf52_phy_frame_dt(&w, t_end, budget), k,
			      "remainder at k=%u", k);
	}
}

/*
 * A frame deadline is judged against where the frame ends. For a
 * reception the buffer could hold that is the END capture; for one it
 * truncated, the radio stops after the octets it stored while the frame
 * the header announced runs on, so the end is the ADDRESS capture plus
 * the PHY header, the octets the length field announced and the check
 * field behind them where the field does not count it:
 * 256 + (40 + 3) * 128 = 5760 ticks for a 40-octet Bluetooth frame,
 * 512 + 42 * 512 = 22016 for a 42-octet 802.15.4 PSDU, whose FCS is its
 * own last two octets, both at a PSDU room of 14.
 */
ZTEST(nrf52_phy, test_frame_end_is_the_announced_frames_when_truncated)
{
	const struct rstx_nrf52_phy *ble = rstx_nrf52_phy_ble();
	const struct rstx_nrf52_phy *ieee = rstx_nrf52_phy_ieee();

	zassert_equal(rstx_nrf52_phy_frame_end(ble, 2433U, 0U, 40U, 14U),
		      5760U, "a truncated Bluetooth frame ends where it was "
		      "announced to");
	zassert_equal(rstx_nrf52_phy_frame_end(ieee, 7682U, 0U, 42U, 14U),
		      22016U, "a truncated 802.15.4 frame ends where it was "
		      "announced to");
	/* A frame the room holds, at the bound and below it, ends at its
	 * capture whatever it announced. */
	zassert_equal(rstx_nrf52_phy_frame_end(ble, 2433U, 0U, 14U, 14U),
		      2433U);
	zassert_equal(rstx_nrf52_phy_frame_end(ble, 900U, 0U, 3U, 14U),
		      900U);
	/* Counted from the ADDRESS capture, wherever the counter is. */
	zassert_equal(rstx_nrf52_phy_frame_end(ble, 0U, 0xFFFFF000U, 40U,
					       14U),
		      0xFFFFF000ull + 5760U);
	/* A length field no PSDU of the profile can carry decodes to none,
	 * so such a frame is judged where the radio stopped; the length it
	 * states is the RAL's to refuse. */
	zassert_equal(rstx_nrf52_phy_frame_end(ble, 900U, 0U, 0U, 14U), 900U);
}

/*
 * The radio stores a received PSDU into the supplied PacketBuffer and
 * no further, so what counts as truncated - and judged where its header
 * says it ends - is what the programmed MAXLEN admits, not the PSDU
 * bound the reception was given. MAXLEN is clamped to the capacity and
 * counts what the length field counts, the 802.15.4 FCS included, so a
 * 15-octet buffer (capacity 14) admits a PHR of 14 and a contract-sized
 * one (capacity 127) the whole 127, and on both PHYs admitted and bound
 * agree.
 */
ZTEST(nrf52_phy, test_rx_admitted_is_what_maxlen_stores)
{
	const struct rstx_nrf52_phy *ble = rstx_nrf52_phy_ble();
	const struct rstx_nrf52_phy *ieee = rstx_nrf52_phy_ieee();

	zassert_equal(rstx_nrf52_phy_rx_admitted(ieee, 14U, 14U), 14U,
		      "a buffer below the contract stores what it holds");
	zassert_equal(rstx_nrf52_phy_rx_admitted(ieee, 127U, 127U), 127U);
	zassert_equal(rstx_nrf52_phy_rx_admitted(ieee, 1U, 1U), 1U);
	zassert_equal(rstx_nrf52_phy_rx_admitted(ble, 14U, 14U), 14U);
	zassert_equal(rstx_nrf52_phy_rx_admitted(ble, 251U, 251U), 251U);
	/* So on the fixture's own buffer a 15-octet 802.15.4 frame is a
	 * truncated one, judged where its header says it ends, and a
	 * 14-octet one is whole. */
	zassert_equal(rstx_nrf52_phy_frame_end(ieee, 7168U, 0U, 15U,
			rstx_nrf52_phy_rx_admitted(ieee, 14U, 14U)),
		      512U + 15U * 512U);
	zassert_equal(rstx_nrf52_phy_frame_end(ieee, 7168U, 0U, 14U,
			rstx_nrf52_phy_rx_admitted(ieee, 14U, 14U)),
		      7168U);
}

/*
 * The END capture concludes a reception unless its frame is timed out
 * by a deadline the capture itself precedes - a truncated frame
 * announced past it - and then the frame timer armed at the lock
 * concludes it after the deadline, never before.
 */
ZTEST(nrf52_phy, test_end_waits_for_a_deadline_it_has_not_reached)
{
	zassert_true(rstx_nrf52_phy_end_waits_for_the_deadline(
			     RSTX_RAL_ERROR_FRAME_TIMEOUT, false),
		     "a timeout due at a deadline still ahead waits for it");
	zassert_false(rstx_nrf52_phy_end_waits_for_the_deadline(
			      RSTX_RAL_ERROR_FRAME_TIMEOUT, true),
		      "a deadline the capture passed concludes at END");
	zassert_false(rstx_nrf52_phy_end_waits_for_the_deadline(
			      RSTX_RAL_ERROR_FRAME_CORRUPTED, false));
	zassert_false(rstx_nrf52_phy_end_waits_for_the_deadline(
			      RSTX_RAL_SUCCESS, false));
	zassert_false(rstx_nrf52_phy_end_waits_for_the_deadline(
			      RSTX_RAL_ERROR_DETECTION_TIMEOUT, false));
}

/* A reception that ended with nothing wrong: every judgement passes. */
static struct rstx_nrf52_phy_end_judgement end_clean(void)
{
	return (struct rstx_nrf52_phy_end_judgement){
		.pta_late = false, .deadline_past = false, .crc_ok = true,
	};
}

/*
 * A PPDU not received within frame_timeout concludes
 * ERROR_FRAME_TIMEOUT whatever the END capture then says about it. The
 * deadline settles at its own instant and the frame timer that reports
 * it judges nothing else, so the END capture of a frame ending between
 * the deadline and that report reaches the same verdict. The first
 * case is that frame with its checksum failed.
 */
ZTEST(nrf52_phy, test_end_status_a_spent_deadline_precedes_the_frame)
{
	struct rstx_nrf52_phy_end_judgement j = end_clean();

	j.deadline_past = true;
	j.crc_ok = false;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_FRAME_TIMEOUT,
		      "a failed checksum does not outrank a spent deadline");

	/* The deadline alone. */
	j = end_clean();
	j.deadline_past = true;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_FRAME_TIMEOUT);
}

/*
 * A PTA past rx_max_at concludes ERROR_PTA_TIMEOUT ahead of everything
 * else a conclusion can know. It is settled at rx_max_at, so it
 * outranks a frame deadline anchored there that the same reception has
 * also spent - the case the ADDRESS capture meets when a client's
 * budget is shorter than the PTA's lateness - and it is not the frame
 * the command asked for, so nothing the frame itself says is judged:
 * its checksum.
 */
ZTEST(nrf52_phy, test_end_status_a_late_pta_precedes_everything)
{
	struct rstx_nrf52_phy_end_judgement j = end_clean();

	j.pta_late = true;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_PTA_TIMEOUT);
	j.deadline_past = true;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_PTA_TIMEOUT,
		      "a spent deadline outranked the PTA timeout");
	j.deadline_past = false;
	j.crc_ok = false;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_PTA_TIMEOUT,
		      "the checksum outranked the PTA timeout");
}

/*
 * Within the deadline the checksum decides. A reception whose frame
 * check sequence fails concludes ERROR_FRAME_CORRUPTED, and one every
 * judgement passes succeeds; the length field is not judged here,
 * because the length a frame states is the RAL's to measure against
 * the declaration.
 */
ZTEST(nrf52_phy, test_end_status_a_failed_checksum_concludes_corrupted)
{
	struct rstx_nrf52_phy_end_judgement j = end_clean();

	zassert_equal(rstx_nrf52_phy_end_status(&j), RSTX_RAL_SUCCESS);
	j.crc_ok = false;
	zassert_equal(rstx_nrf52_phy_end_status(&j),
		      RSTX_RAL_ERROR_FRAME_CORRUPTED,
		      "a failed checksum did not conclude corrupted");
}

/*
 * The detect-slack composition: what the port adds to the nominal
 * detection interval before serving rx_detect_ticks, so an upper
 * layer sizes its slot tail against the WORST-case deadline. Executed
 * at the target's 32768 Hz kernel rate, which no native_sim build
 * runs - which is why the macros take the rate as an argument.
 */
ZTEST(nrf52_phy, test_detect_slack_composition)
{
	const uint32_t hz = 32768U;

	/* ceil(16 MHz / 32768 Hz) = 489 radio ticks per kernel tick. */
	zassert_equal(RSTX_NRF52_KERNEL_TICK_TICKS(hz), 489U);
	zassert_equal(RSTX_NRF52_DETECT_QUANT_TICKS(hz), 3U * 489U);
	zassert_equal(RSTX_NRF52_DETECT_PATH_TICKS(hz),
		      3U * 489U + RSTX_NRF52_ARM_MARGIN_TICKS);
	zassert_equal(RSTX_NRF52_DETECT_SLACK_TICKS(hz),
		      RSTX_NRF52_DETECT_QUANT_TICKS(hz) +
			      RSTX_NRF52_DETECT_PATH_TICKS(hz));
	/* 3254 ticks = 203.375 us: above the measured straddle point of
	 * the work-item handoff (~142 us loses windows, 203 us holds
	 * all of them). */
	zassert_equal(RSTX_NRF52_DETECT_SLACK_TICKS(hz), 3254U);
	zassert_true(RSTX_NRF52_DETECT_SLACK_TICKS(hz) >=
		     RSTX_NRF52_US_TICKS(143U),
		     "the slack must clear the measured handoff");

	/* What the two ports serve as rx_detect_ticks at this rate. */
	zassert_equal(RSTX_NRF52_BLE_DETECT_TICKS +
			      RSTX_NRF52_DETECT_SLACK_TICKS(hz), 4854U);
	zassert_equal(RSTX_NRF52_IEEE_DETECT_TICKS +
			      RSTX_NRF52_DETECT_SLACK_TICKS(hz), 6454U);

	/* A coarser kernel clock can only widen the slack: quantization
	 * grows with the tick, never shrinks. */
	zassert_true(RSTX_NRF52_DETECT_SLACK_TICKS(100U) >
		     RSTX_NRF52_DETECT_SLACK_TICKS(10000U));
}

/*
 * The REAL Bluetooth LE 1M descriptor, field for field against the Core
 * specification's values (and Zephyr's controller, which programs the
 * same ones). The suite's synthetic descriptors pin the RULES; this holds
 * the shipped table to the values its standard states, and its `standard`
 * field declares which specification defines the PHY. The Configuration
 * Service's zero answer for `phyCurrentCode` on this binding is this
 * project's rule. mode/plen/crc_addr_mode are MDK enums, on the host
 * compiled against a stub, and are deliberately not asserted. The four
 * CRC fields asserted here carry the field's width, polynomial and
 * initial value in both directions at once: the RADIO checks a reception
 * against them and computes a transmission's from them, so a descriptor
 * naming a wrong one fails the receive duty and the transmit duty
 * together, and the value each takes is the standard's rather than this
 * project's. The fifth, `crc_addr_mode`, is where the check STARTS and is
 * the MDK enum excluded above, so nothing here grades it. The access
 * address split is the port's half of the `phyBleAccessAddress` rule: the
 * RADIO sends the ADDRESS field least significant octet and bit first
 * whatever PCNF1.ENDIAN says, so AA[31:24] in PREFIX0 and AA[23:0] in the
 * top of BASE0 at BALEN 3 is what puts bit 0 of the value first on air.
 * The `big_endian` assertion is about S0, LENGTH and the payload, the
 * only fields ENDIAN reaches, and says nothing about the address.
 * `crc_init`: the preset of the one register that computes and checks the
 * checksum, and the value the port serves as `phyBleCrcInit` before any
 * write. The S0 octets: LLID 0b10, the LL Data PDU that starts or
 * completes an L2CAP message, for every frame whose Length is 4 or more,
 * and LLID 0b01 below that.
 */
ZTEST(nrf52_phy, test_real_ble_descriptor_register_fields)
{
	const struct rstx_nrf52_phy *p = rstx_nrf52_phy_ble();

	/* Access address 0x13DD3B6B, split as PREFIX0 = AA[31:24] and
	 * BASE0 = AA[23:0] left-justified (BALEN 3). */
	zassert_equal(((uint32_t)p->prefix0 << 24) | (p->base0 >> 8),
		      0x13DD3B6BUL, "access address");
	zassert_equal(p->base0 & 0xFFU, 0U, "BASE0 low octet with BALEN 3");
	zassert_equal(p->balen, 3);

	/* LL PDU header: S0 (LLID 0b10) + 8-bit LENGTH and no S1, LSB
	 * first, whitened; two octets on air and two in RAM. */
	zassert_equal(p->s0len, 1);
	zassert_equal(p->lflen, 8);
	zassert_equal(p->s1len, 0);
	zassert_equal(p->s0_value, 0x02U, "LLID");
	zassert_false(p->big_endian, "Bluetooth is LSB-first on air");
	zassert_true(p->whiteen);
	zassert_equal(p->hdr_octets, RSTX_NRF52_BLE_HDR_OCTETS);
	zassert_equal(p->ram_hdr_octets, RSTX_NRF52_BLE_PSDU_OFFSET);

	/* CRC24, poly 0x65B, init 0x555555, not counted by LENGTH. */
	zassert_equal(p->crc_len, 3);
	zassert_false(p->crc_in_length);
	zassert_equal(p->psdu_fcs_octets, 0, "the CRC follows the PDU");
	zassert_equal(p->crc_poly, 0x65BUL);
	zassert_equal(p->crc_init, 0x555555UL);
	zassert_equal(p->sfd, 0U, "no SFD register meaning outside 802.15.4");
	zassert_equal(p->rx_tail_octets, 0);

	/* Timing and plan, equal to the shape constants the port
	 * descriptor is composed from - the two cannot drift. */
	zassert_equal(p->rampup_ticks, RSTX_NRF52_RAMPUP_FAST_TICKS);
	zassert_equal(p->preamble_addr_ticks,
		      RSTX_NRF52_BLE_SYNC_OCTETS * RSTX_NRF52_OCTET_1M_TICKS);
	zassert_equal(p->hdr_air_ticks,
		      RSTX_NRF52_BLE_HDR_OCTETS * RSTX_NRF52_OCTET_1M_TICKS);
	zassert_equal(p->detect_ticks, RSTX_NRF52_BLE_DETECT_TICKS);
	zassert_equal(rstx_nrf52_phy_lead(p), RSTX_NRF52_BLE_LEAD_TICKS);
	zassert_equal(rstx_nrf52_phy_tx_lead(p), RSTX_NRF52_BLE_TX_LEAD_TICKS);
	zassert_equal(p->phy_max_psdu_length, RSTX_NRF52_BLE_MAX_PSDU);
	zassert_equal(p->channel_min, RSTX_NRF52_BLE_CHANNEL_MIN);
	zassert_equal(p->channel_max, RSTX_NRF52_BLE_CHANNEL_MAX);
	zassert_equal(p->default_channel, RSTX_NRF52_BLE_CHANNEL_DEFAULT);
	zassert_equal(p->s0_value, RSTX_NRF52_BLE_PROFILE_S0);
	zassert_equal(p->s0_short, 0x01U, "LLID below Length 4");
	zassert_equal(p->s0_min_length, 4U);
	/* The standard this PHY declares, asserted against the literal
	 * rather than against the constant that sets it, so a wrong
	 * constant fails here. The port descriptor publishes this same
	 * constant to the RAL, which is what puts `phyCurrentCode` on
	 * this PHY outside the imported clause's reach - a Bluetooth PHY
	 * is not one IEEE 802.15.4-2024 defines, so the zero the service
	 * answers here is this binding's own pick rather than the
	 * standard's value. The declaration decides WHICH rule answers,
	 * not whether one does. */
	zassert_equal(p->standard, RSTX_RAL_PHY_STANDARD_BLUETOOTH);
	zassert_equal(p->chmap, RSTX_NRF52_CHMAP_BLE);
}

/*
 * The REAL IEEE 802.15.4 250K descriptor, against the standard's values
 * (and Nordic's nrf_802154 driver, which programs the same ones but the
 * length field's split): SFD 0xA7 with no access address, an
 * FCS-inclusive PHR and PSDU, the PHR drawn as the standard draws it - a
 * seven-bit Frame Length and a Reserved bit, one octet on air and two in
 * RAM - the ITU-T CRC16 with zero init, no whitening, nothing written
 * past the PSDU. The `standard` field is the one this test rests on - it
 * is what makes `phyCurrentCode` answer the standard's own zero here -
 * and it is a constant of a file no host suite links, so the shipped
 * declaration is asserted rather than assumed from the synthetic
 * descriptors that pin the rule. The FCS fields carry the frame-check
 * duty on this PHY the way the Bluetooth descriptor's do on that one,
 * with one asymmetry the standard itself puts there: `crc_in_length` says
 * the PHR counts the two FCS octets and `psdu_fcs_octets` that the PSDU
 * does, so the field this port computes on transmission is the PSDU's own
 * last two octets and part of the length the receiver reads back.
 * `crc_addr_mode` is excluded here as it is there, and it costs more on
 * this PHY: with whitening off it is also what keeps the port clear of
 * anomaly 245.
 */
ZTEST(nrf52_phy, test_real_ieee_descriptor_register_fields)
{
	const struct rstx_nrf52_phy *p = rstx_nrf52_phy_ieee();

	zassert_equal(p->sfd, 0xA7U, "the standard's SFD");
	zassert_equal(p->balen, 0, "no access address: the SFD delimits");
	zassert_equal(p->base0, 0U);
	zassert_equal(p->prefix0, 0U);

	zassert_equal(p->s0len, 0);
	zassert_equal(p->lflen, 7, "the PHR's Frame Length is seven bits");
	zassert_equal(p->s1len, 1, "the PHR's Reserved bit is S1");
	zassert_equal(p->s0_value, 0U);
	zassert_false(p->big_endian, "802.15.4 is LSB-first on air");
	zassert_false(p->whiteen, "802.15.4 has no data whitening");
	zassert_equal(p->hdr_octets, 1U, "one PHR octet on air");
	zassert_equal(p->ram_hdr_octets, 2U,
		      "the RADIO stores LENGTH and S1 as an octet each");

	zassert_equal(p->crc_len, RSTX_NRF52_IEEE_FCS_OCTETS);
	zassert_true(p->crc_in_length, "the PHR counts the FCS");
	zassert_equal(p->psdu_fcs_octets, RSTX_NRF52_IEEE_FCS_OCTETS,
		      "the PSDU counts the FCS");
	zassert_equal(p->crc_poly, 0x011021UL);
	zassert_equal(p->crc_init, 0U);
	zassert_equal(p->rx_tail_octets, 0,
		      "the link-quality octet lands inside the PSDU");

	zassert_equal(p->rampup_ticks, RSTX_NRF52_RAMPUP_FAST_TICKS);
	zassert_equal(p->preamble_addr_ticks,
		      RSTX_NRF52_IEEE_SYNC_OCTETS * RSTX_NRF52_OCTET_250K_TICKS);
	zassert_equal(p->hdr_air_ticks,
		      RSTX_NRF52_IEEE_HDR_OCTETS * RSTX_NRF52_OCTET_250K_TICKS);
	zassert_equal(p->detect_ticks, RSTX_NRF52_IEEE_DETECT_TICKS);
	zassert_equal(rstx_nrf52_phy_lead(p), RSTX_NRF52_IEEE_LEAD_TICKS);
	zassert_equal(rstx_nrf52_phy_tx_lead(p),
		      RSTX_NRF52_IEEE_TX_LEAD_TICKS);
	zassert_equal(p->phy_max_psdu_length, RSTX_NRF52_IEEE_MAX_PSDU);
	zassert_equal(p->channel_min, RSTX_NRF52_IEEE_CHANNEL_MIN);
	zassert_equal(p->channel_max, RSTX_NRF52_IEEE_CHANNEL_MAX);
	zassert_equal(p->default_channel, RSTX_NRF52_IEEE_CHANNEL_DEFAULT);
	/* The other half of the same pair. This PHY IS one IEEE
	 * 802.15.4-2024 defines - the 2450 MHz O-QPSK PHY, and not one of
	 * the two whose phyCurrentCode carries a real code - so the
	 * service serves the value that standard fixes for it. */
	zassert_equal(p->standard, RSTX_RAL_PHY_STANDARD_IEEE_802_15_4);
	zassert_equal(p->chmap, RSTX_NRF52_CHMAP_IEEE);
}

/*
 * The channel a fresh board transmits on when nothing configures one.
 * The IEEE default is 25 and deliberately not the plan's last channel,
 * because 26 is what every 802.15.4 stack on this bench defaults to
 * and a shared SFD leaves the channel as the only separator that PHY
 * has. The Bluetooth default is a data channel, not an advertising
 * one.
 */
ZTEST(nrf52_phy, test_channel_defaults_are_the_separated_ones)
{
	uint16_t channel = 0xFFFFU;

	zassert_equal(RSTX_NRF52_IEEE_CHANNEL_DEFAULT, 25U);
	zassert_not_equal(RSTX_NRF52_IEEE_CHANNEL_DEFAULT, 26U,
			  "26 is the neighbouring stacks' default");
	zassert_equal(RSTX_NRF52_BLE_CHANNEL_DEFAULT, 36U);

	/* Both defaults are values their own plan accepts. */
	zassert_true(rstx_nrf52_phy_channel_parse(
		&phy_ieee, RSTX_NRF52_IEEE_CHANNEL_DEFAULT, &channel));
	zassert_equal(channel, RSTX_NRF52_IEEE_CHANNEL_DEFAULT);

	zassert_true(rstx_nrf52_phy_channel_parse(
		&phy_ble, RSTX_NRF52_BLE_CHANNEL_DEFAULT, &channel));
	zassert_equal(channel, RSTX_NRF52_BLE_CHANNEL_DEFAULT);
}
