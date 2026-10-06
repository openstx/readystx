# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(readystx_ral_crypto_test)
target_sources(app PRIVATE src/main.c src/nonce.c)

# Every AES block this image computes is counted, and an out-of-place
# seal's destination read at each, by the wrapper in src/main.c: what a
# cipher costs is its block count on any machine, and the instants
# inside a seal are the blocks it computes. Scoped to this image alone;
# no other suite and nothing shipped links through it.
target_link_options(app PUBLIC -Wl,--wrap=rstx_aes_encrypt)
