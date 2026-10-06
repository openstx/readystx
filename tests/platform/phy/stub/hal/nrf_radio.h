/*
 * Test stand-in for the MDK's <hal/nrf_radio.h>, so the REAL PHY
 * descriptors (platform/nrf52/nrf52_phy.c) compile into this suite and
 * their register fields are asserted rather than transcribed.
 *
 * Only the names nrf52_phy.c spells are provided. The three
 * enum-valued fields they feed (mode, plen, crc_addr_mode) are never
 * asserted against these stand-in values - their numeric values are
 * the MDK's business, and the copies hardware runs come from the
 * module's own build of the same source against the real header, not
 * from this one. Everything the suite does assert - CRC polynomials,
 * the access address, the SFD, the packet shell, timing and the
 * channel plans - is plain integer data this stub cannot influence.
 * A new MDK name in nrf52_phy.c fails this build loudly rather than
 * drifting silently.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_TEST_STUB_HAL_NRF_RADIO_H_
#define READYSTX_TEST_STUB_HAL_NRF_RADIO_H_

enum {
	NRF_RADIO_MODE_BLE_1MBIT,
	NRF_RADIO_MODE_IEEE802154_250KBIT,
};

enum {
	NRF_RADIO_PREAMBLE_LENGTH_8BIT,
	NRF_RADIO_PREAMBLE_LENGTH_32BIT_ZERO,
};

enum {
	NRF_RADIO_CRC_ADDR_SKIP,
	NRF_RADIO_CRC_ADDR_IEEE802154,
};

#endif /* READYSTX_TEST_STUB_HAL_NRF_RADIO_H_ */
