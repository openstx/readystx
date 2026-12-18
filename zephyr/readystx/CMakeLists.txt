# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
# ReadySTX Zephyr module glue. Zephyr add_subdirectory()s this for every
# app in the workspace; without the CONFIG_READYSTX opt-in it is a no-op.

if(CONFIG_READYSTX)

if(DEFINED ZEPHYR_READYSTX_MODULE_DIR)
  set(RSTX_ROOT ${ZEPHYR_READYSTX_MODULE_DIR})
else()
  get_filename_component(RSTX_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

# Platforms are included as <sim/sim_port.h> / <nrf52/nrf52_port.h>,
# protocols as <bcast/bcast.h>.
zephyr_include_directories(
  ${RSTX_ROOT}/include
  ${RSTX_ROOT}/lib
  ${RSTX_ROOT}/platform
  ${RSTX_ROOT}/protocols
)

zephyr_library_named(readystx)

# Every function of this library starts on a 16-octet boundary on the
# nRF52 parts, so its phase against the flash's instruction cache does not
# follow the code linked before it. -fmin-function-alignment rather than
# -falign-functions, which GCC drops when it optimises for size, as these
# images build.
if(CONFIG_SOC_SERIES_NRF52X OR CONFIG_SOC_SERIES_NRF52)
  zephyr_library_compile_options(-fmin-function-alignment=16)
endif()

zephyr_library_sources(
  ${RSTX_ROOT}/src/ral/ral_exec.c
  ${RSTX_ROOT}/src/ral/ral_time.c
  ${RSTX_ROOT}/src/ral/ral_conf.c
  ${RSTX_ROOT}/src/ral/ral_buffer.c
  ${RSTX_ROOT}/src/ral/ral_crypto.c
)

# The cipher, compiled only into an image whose RAL has one: whether a
# RAL has a cipher is fixed when the image is built, and an image that
# carries no cipher is what makes that true.
#
# The CCM construction is portable and every port links it; the AES-128
# block under it comes from exactly one provider, chosen here, so that
# an image with a hardware engine and one without put identical octets
# on air. The nRF52 provider is added beside the rest of that port
# below.
zephyr_library_sources_ifdef(CONFIG_READYSTX_SECURITY
  ${RSTX_ROOT}/lib/crypto/rstx_sw_ccm.c
)
if(CONFIG_READYSTX_SECURITY AND NOT CONFIG_READYSTX_NRF52_AES_ECB)
  zephyr_library_sources(${RSTX_ROOT}/lib/crypto/rstx_sw_aes.c)
endif()

zephyr_library_sources_ifdef(CONFIG_READYSTX_CORE
  ${RSTX_ROOT}/src/core/core_exec.c
  ${RSTX_ROOT}/src/core/core_sync.c
  ${RSTX_ROOT}/src/core/core_conf.c
  ${RSTX_ROOT}/src/core/core_packet.c
)

zephyr_library_sources_ifdef(CONFIG_READYSTX_PLATFORM_SIM
  ${RSTX_ROOT}/platform/sim/sim_port.c
)

zephyr_library_sources_ifdef(CONFIG_READYSTX_PROTO_BCAST
  ${RSTX_ROOT}/protocols/bcast/bcast.c
)

# Application convenience API (umbrella stack bring-up), not spec code.
zephyr_library_sources(${RSTX_ROOT}/api/readystx_app.c)

# PHY contract: asking for the IEEE 802.15.4 PHY on a part whose RADIO
# has no such mode must fail here, not silently produce a Bluetooth
# image. The choice symbol reverts to its default when its hardware
# dependency is unmet; the _REQUESTED companion records the ask.
if(CONFIG_READYSTX_NRF52_PHY_IEEE_REQUESTED AND NOT CONFIG_READYSTX_NRF52_PHY_IEEE)
  message(FATAL_ERROR
    "readystx: the IEEE 802.15.4 PHY was requested (snippet rstx-phy-ieee) "
    "but this SoC's RADIO does not have the mode. Of the parts the port "
    "builds for, only the nRF52840 has it; the nRF52832 is Bluetooth-only.")
endif()

# The nRF52 port builds for the parts its timing figures are measured
# on - the issue path, the calibrations and, on the nRF52832, the
# detection interval's late-band cut among them - so another part of
# the family - the nRF52833, whose RADIO has both PHYs, among them - is
# refused here rather than at the port's own compile.
if(CONFIG_READYSTX_PLATFORM_NRF52 AND NOT (CONFIG_SOC_NRF52840 OR CONFIG_SOC_NRF52832))
  message(FATAL_ERROR
    "readystx: the nRF52 port is built for nRF52840 and nRF52832, the parts "
    "its timing figures are measured on; this SoC is neither.")
endif()

if(CONFIG_READYSTX_PLATFORM_NRF52)
  zephyr_library_sources(
    ${RSTX_ROOT}/platform/nrf52/nrf52_port.c
    ${RSTX_ROOT}/platform/nrf52/nrf52_phy.c
    ${RSTX_ROOT}/platform/nrf52/nrf52_timer.c
  )
  zephyr_library_sources_ifdef(CONFIG_READYSTX_DEBUG_GPIO
    ${RSTX_ROOT}/platform/nrf52/nrf52_debug_pins.c
  )
  # The AES block from the part's ECB engine, in place of the portable
  # one above. Exactly one of the two is ever linked.
  zephyr_library_sources_ifdef(CONFIG_READYSTX_NRF52_AES_ECB
    ${RSTX_ROOT}/platform/nrf52/nrf52_ecb.c
  )

  # Devicetree contract: the app dedicates one 32-bit TIMER with six CC
  # channels via /chosen { readystx,timer = &timerN; } and keeps its node
  # disabled so no Zephyr driver claims it. Four carry the schedule
  # compare and the three captures, CC4 is the bridge capture the
  # released HF crystal is measured against, and CC5 the receive
  # deadlines' compare. On both supported parts that means timer3 or
  # timer4, which have six.
  #
  # All three halves are checked here rather than trusted, because the
  # channel count is the one a smaller instance gets wrong in silence:
  # CAPTURE[4] or CC[5] on a four-channel instance addresses a register
  # that is not there, so the bridge would pin against nothing and a
  # reception's deadline would never fire, with no diagnostic anywhere.
  dt_has_chosen(RSTX_HAS_TIMER PROPERTY "readystx,timer")
  if(NOT RSTX_HAS_TIMER)
    message(FATAL_ERROR
      "readystx: missing /chosen { readystx,timer = &timerN; } in devicetree")
  endif()
  dt_chosen(RSTX_TIMER_NODE PROPERTY "readystx,timer")
  dt_node_has_status(RSTX_TIMER_OKAY PATH ${RSTX_TIMER_NODE} STATUS okay)
  if(RSTX_TIMER_OKAY)
    message(FATAL_ERROR
      "readystx: ${RSTX_TIMER_NODE} must stay 'disabled'; readystx owns it")
  endif()
  dt_prop(RSTX_TIMER_CC_NUM PATH ${RSTX_TIMER_NODE} PROPERTY "cc-num")
  if(NOT RSTX_TIMER_CC_NUM OR RSTX_TIMER_CC_NUM LESS 6)
    message(FATAL_ERROR
      "readystx: ${RSTX_TIMER_NODE} has cc-num = ${RSTX_TIMER_CC_NUM}; the "
      "radio clock needs 6 (schedule compare, three captures, the crystal "
      "bridge capture and the receive deadline compare). On nRF52 that is "
      "timer3 or timer4.")
  endif()
  dt_reg_addr(RSTX_TIMER_ADDR PATH ${RSTX_TIMER_NODE})
  zephyr_library_compile_definitions(RSTX_TIMER_BASE_ADDR=${RSTX_TIMER_ADDR})
endif()

endif() # CONFIG_READYSTX
