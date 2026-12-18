/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 platform port.
 *
 * RAL platform port for the nRF52 family: RADIO peripheral plus one
 * dedicated 32-bit TIMER at 16 MHz as the radio clock, whose 32 bits
 * are the counter the port declares, PPI-wired
 * absolute-time TX/RX and hardware PTA timestamp capture. Event delivery
 * context: the ISR records the outcome, and a k_work item calls the
 * rstx_ral_port_on_*() functions.
 *
 * Implementation-level, not an OpenSTX primitive surface: this is the
 * hardware binding beneath the RAL primitives (see
 * readystx/ral_port.h).
 *
 * The TIMER instance comes from the devicetree chosen node
 * "readystx,timer" (the module CMake passes RSTX_TIMER_BASE_ADDR).
 */

#ifndef READYSTX_NRF52_PORT_H_
#define READYSTX_NRF52_PORT_H_

#include <readystx/ral_port.h>
#include <readystx/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Get the nRF52 RAL platform port for the Bluetooth LE 1M PHY.
 *
 * One RAL instance runs one PHY: the port an application binds is
 * what selects the radio standard, because changing standard changes
 * the framing, the PacketBuffer layout and the scheduling lead
 * together. This port puts Bluetooth LL data PDUs on air - the
 * register set is the one Zephyr's Bluetooth controller programs, so
 * a standard Bluetooth receiver told the access address decodes the
 * frames, with the ReadySTX PSDU as their payload.
 *
 * `phyCurrentChannelInfo` on this port is the Bluetooth channel
 * index, and the range it accepts is the one the port's packet
 * profile belongs to rather than the whole plan: a Data PDU on an
 * advertising carrier is a frame of the standard on a channel the
 * standard reserves to another PDU kind. The port takes 0 to 36 and
 * defaults to 36 (2478 MHz). Values outside that range end
 * `RAL_Conf_Set_Cmd` with `INVALID_VALUE` and change nothing.
 *
 * There is one radio per SoC, shared by both of this platform's
 * ports: rstx_ral_init() over either ends every instance initialised
 * earlier over either, so a client does not use an earlier instance
 * again. Implementation-level, not an OpenSTX primitive: accessor
 * for the hardware binding (readystx/ral_port.h).
 *
 * @return Port descriptor to pass to rstx_ral_init().
 */
const struct rstx_ral_port *rstx_nrf52_ble_port_get(void);

#if defined(CONFIG_HAS_HW_NRF_RADIO_IEEE802154) || defined(__DOXYGEN__)
/**
 * @brief Get the nRF52 RAL platform port for the IEEE 802.15.4 250K
 *        (2450 MHz O-QPSK) PHY.
 *
 * The second PHY this platform offers: a frame this port puts on air
 * is a valid 802.15.4 PPDU - 4 zero preamble octets, SFD 0xA7, a PHY
 * header counting the FCS, the standard's CRC-16 - carrying the
 * ReadySTX PSDU as its payload, so an off-the-shelf 802.15.4 receiver
 * decodes the PHY layer. The register set is the one Nordic's own
 * 802.15.4 driver programs.
 *
 * `phyCurrentChannelInfo` on this port is the channel number alone,
 * 11 to 26 (2405 + 5(k-11) MHz), default 25 = 2475 MHz. A channel
 * outside the plan, or a value carrying anything above the channel
 * number, ends `RAL_Conf_Set_Cmd` with `INVALID_VALUE` and changes
 * nothing.
 *
 * `rsduMaxLength` is 125: the standard's 127-octet PSDU less the two
 * octets of the FCS that ends it, which is no RSDU octet. The radio
 * computes the FCS on transmit and checks it on reception, and the port
 * places none of it in `buffer_data`; a protected frame's MIC follows
 * the RSDU. `bufferSpaceMargin` is 4, which is what a caller adds to the
 * RSDU when sizing `buffer_data`: the two octets the PHR is stored as,
 * the LENGTH octet and the S1 octet, ahead of it, and the two octets the
 * FCS occupies behind it, which the radio writes the link-quality octet
 * or, on a frame it truncates, the check field into. PCNF1.MAXLEN is
 * compared against the PHR (measured), which counts the FCS, so a buffer
 * of that size affords the value its RSDU needs.
 *
 * Only available where the RADIO has the mode and the port builds: the
 * nRF52840 (the nRF52833's RADIO has the mode, and the port does not
 * build for that part).
 * There is one radio per SoC, shared by both of this platform's ports:
 * rstx_ral_init() over either ends every instance initialised earlier
 * over either, so a client does not use an earlier instance again.
 * Implementation-level, not an OpenSTX primitive: accessor for the
 * hardware binding (readystx/ral_port.h).
 *
 * @return Port descriptor to pass to rstx_ral_init().
 */
const struct rstx_ral_port *rstx_nrf52_ieee_port_get(void);
#endif

/**
 * @brief Give the port the rmarker calibration its RAL instance carries.
 * The values `phyRxRmarkerOffset` and `phyTxRmarkerOffset` hold from the
 * next rstx_ral_init() over either of this platform's ports, in radio
 * ticks. It is measured per PHY and per part, it enters with the RAL
 * instance rather than through a primitive,
 * and Core reads the transmit half with the rest of the RAL's quantities
 * when it is initialised, so it is in force from the first action. Call
 * before rstx_ral_init(), or before rstx_stack_init(); 0 for both is the
 * uncalibrated port. Until called, each init starts the pair at the one
 * measured for the part and the bound PHY
 * (rstx_nrf52_phy_rmarker_measured), under which the port declares
 * `radioTxPlacementAccuracy` and `radioRxMeasurementTolerance`; under
 * another pair the RAL serves both wider by its distance from that one.
 * Implementation-level, not an OpenSTX primitive.
 * @param rx_rmarker_offset Initial `phyRxRmarkerOffset`.
 * @param tx_rmarker_offset Initial `phyTxRmarkerOffset`.
 */
void rstx_nrf52_port_calibration_set(uint32_t rx_rmarker_offset,
				     uint32_t tx_rmarker_offset);

/**
 * @brief Get the Core system-time port bound to the Zephyr kernel
 *        clock.
 *
 * Implementation-level, not an OpenSTX primitive: hardware side of the
 * system time binding (k_uptime_ticks() at
 * CONFIG_SYS_CLOCK_TICKS_PER_SEC, driven by the always-on RTC, so it
 * is readable while the radio sleeps as core-overview.md requires),
 * and of the wake alarm Core takes a skip's sleep permission through:
 * an exact compare on an RTC channel the port owns, on the same clock,
 * whose handler submits a work item to the system work queue, the
 * context every RAL outcome reaches Core in.
 *
 * @return Port descriptor to pass to rstx_core_init().
 */
const struct rstx_core_port *rstx_nrf52_core_port_get(void);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_NRF52_PORT_H_ */
