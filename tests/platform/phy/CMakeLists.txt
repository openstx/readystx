# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(readystx_platform_phy_test)

target_sources(app PRIVATE src/main.c)

# The real PHY descriptors are in this build so their register fields
# are asserted, not transcribed. Where the module already compiles the
# nRF52 platform (the hardware boards, whose board fragment re-enables
# CONFIG_READYSTX_PLATFORM_NRF52 as the compile gate), the module's own
# MDK-compiled copy is the one under test and adding a second would be
# a duplicate definition. Everywhere else - native_sim, where the RADIO
# does not exist - the suite compiles nrf52_phy.c itself against
# stub/hal/nrf_radio.h (see the stub's comment), with the IEEE
# descriptor selected explicitly since no host Kconfig knows the
# 802.15.4-capable RADIO.
if(NOT CONFIG_READYSTX_PLATFORM_NRF52)
	target_sources(app PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/../../../platform/nrf52/nrf52_phy.c)
	target_include_directories(app PRIVATE stub)
	target_compile_definitions(app PRIVATE
		CONFIG_HAS_HW_NRF_RADIO_IEEE802154=1)
endif()
