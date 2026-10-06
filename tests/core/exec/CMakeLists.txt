# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(readystx_core_exec_test)
target_sources(app PRIVATE src/main.c)

# The RAL serves every quantity Core reads at initialisation from the
# bound port's descriptor, so whether Core computes with the answer or
# with the field can only be told apart by a Configuration Service
# whose answer is not that field. Every read reaches the wrapper in
# src/main.c, which hands it to the service unchanged unless a test
# has armed an answer. Scoped to this image alone; no other suite and
# nothing shipped links through it.
target_link_options(app PUBLIC -Wl,--wrap=rstx_ral_conf_get)
