# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(readystx_bcast_sample)

target_sources(app PRIVATE src/main.c)

# The network key is octets, and a string that is not 32 hexadecimal
# characters is a key nobody can build: catching it here says which
# symbol is wrong, where a C-level failure would say which array
# initializer is.
if(CONFIG_READYSTX_SECURITY)
  string(LENGTH "${CONFIG_READYSTX_SAMPLE_NETWORK_KEY}" rstx_key_len)
  if(NOT rstx_key_len EQUAL 32 OR
     NOT "${CONFIG_READYSTX_SAMPLE_NETWORK_KEY}" MATCHES "^[0-9a-fA-F]+$")
    message(FATAL_ERROR
      "bcast: CONFIG_READYSTX_SAMPLE_NETWORK_KEY must be exactly 32 "
      "hexadecimal characters (128 bits); got "
      "'${CONFIG_READYSTX_SAMPLE_NETWORK_KEY}' of length ${rstx_key_len}.")
  endif()
endif()

# The hop list, judged here against the bound PHY's channel plan and
# handed to the source as numbers. A member the PHY does not have is
# refused by the radio at each action Core selects it for, and a run of
# those refusals ahead of the clock can stall the node at its start, so
# a list naming one is a build that must not fly. The plan is the
# port's own definition, read rather than restated, so the two cannot
# disagree; the list is parsed once, here, and the source builds its
# map from what this passes.
if(NOT "${CONFIG_READYSTX_SAMPLE_HOP_CHANNELS}" STREQUAL "")
  if(NOT "${CONFIG_READYSTX_SAMPLE_HOP_CHANNELS}" MATCHES
     "^(0|[1-9][0-9]*)(,(0|[1-9][0-9]*))*$")
    message(FATAL_ERROR
      "bcast: CONFIG_READYSTX_SAMPLE_HOP_CHANNELS is not a list of "
      "channel numbers separated by commas: "
      "'${CONFIG_READYSTX_SAMPLE_HOP_CHANNELS}'.")
  endif()
  if(CONFIG_READYSTX_NRF52_PHY_IEEE)
    set(rstx_plan IEEE)
    set(rstx_plan_name "IEEE 802.15.4")
  elseif(CONFIG_READYSTX_NRF52_PHY_BLE)
    set(rstx_plan BLE)
    set(rstx_plan_name "Bluetooth LE")
  else()
    message(FATAL_ERROR
      "bcast: CONFIG_READYSTX_SAMPLE_HOP_CHANNELS names channels of the "
      "bound PHY, and this build binds no PHY whose channel plan the "
      "sample can read.")
  endif()
  file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/../../platform/nrf52/nrf52_phy.h
       rstx_bounds
       REGEX "^#define RSTX_NRF52_${rstx_plan}_CHANNEL_(MIN|MAX)[ \t]")
  foreach(line IN LISTS rstx_bounds)
    if(line MATCHES "_CHANNEL_(MIN|MAX)[ \t]+([0-9]+)U?[ \t]*$")
      set(rstx_plan_${CMAKE_MATCH_1} ${CMAKE_MATCH_2})
    endif()
  endforeach()
  if(NOT DEFINED rstx_plan_MIN OR NOT DEFINED rstx_plan_MAX)
    message(FATAL_ERROR
      "bcast: platform/nrf52/nrf52_phy.h no longer defines "
      "RSTX_NRF52_${rstx_plan}_CHANNEL_MIN and _MAX as numbers, so the "
      "hop list cannot be judged against the bound PHY's plan.")
  endif()
  string(REPLACE "," ";" rstx_members "${CONFIG_READYSTX_SAMPLE_HOP_CHANNELS}")
  foreach(ch IN LISTS rstx_members)
    if(ch LESS rstx_plan_MIN OR ch GREATER rstx_plan_MAX)
      message(FATAL_ERROR
        "bcast: CONFIG_READYSTX_SAMPLE_HOP_CHANNELS names channel ${ch}, "
        "which is not a channel the bound PHY has: the ${rstx_plan_name} "
        "plan is ${rstx_plan_MIN}..${rstx_plan_MAX}.")
    endif()
  endforeach()
  target_compile_definitions(app PRIVATE
    SAMPLE_HOP_MEMBERS=${CONFIG_READYSTX_SAMPLE_HOP_CHANNELS})
endif()
