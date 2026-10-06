<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# lib/ - portable building blocks, not ports and not spec code

What lives here is non-spec code that no hardware defines and that a
platform port LINKS rather than implements: portable, self-contained,
free of Zephyr and of any vendor library, and callable from the
contexts a radio outcome is replayed in.

The distinction from `platform/` is the one that matters. A port is a
binding to one machine - `platform/sim/`, `platform/nrf52/` - and there
are as many of them as there are machines. A library here is the same
code on every machine, offered to whichever port has no hardware doing
the job. `lib/crypto/` is the worked case, and it shows that
the seam is not always where the port boundary is. The RAL's cipher
backend is a port capability (`struct rstx_ral_crypto_backend` in
`include/readystx/ral_port.h`), but only part of a cipher is a machine's
business: the CCM construction is arithmetic and lives here, where both
ports bind it, while the AES-128 block underneath is chosen at build
time through `rstx_aes.h` - the portable `rstx_sw_aes.c` for a platform
with no engine, a part's own where there is one. Splitting it there is
what makes a hardware image and a software one put identical octets on
air, since a provider that supplies a block cannot change what a frame
looks like.

The construction also answers for a frame that is still arriving: its
counter stage can be run over any run of a body's octets on its own
(`rstx_sw_ccm_decipher`, carrying the last keystream block from one run
to the next), and the integrity check then taken over a body whose first
octets are plaintext already (`rstx_sw_ccm_open_from`), which is how a
reception's octets are made plain at the data event that reports them,
ahead of the check. And for a frame the radio is already reading: the
out-of-place seal enciphers counter mode first into its destination and
authenticates the source afterwards (`rstx_sw_ccm_seal_to`), so the
destination never holds the body in clear; and for a frame committed in
parts, the same two stages run a part at a time - the counter stage over
each run of octets, carrying its last keystream block
(`rstx_sw_ccm_encipher`), and the integrity code absorbing each block
once all its octets are available (`rstx_sw_ccm_mac_start`,
`rstx_sw_ccm_mac_feed`, `rstx_sw_ccm_mac_finish`), which together
compute the one seal.

The rules this project holds `src/` to do not apply: nothing here
implements normative text, and nothing here is reached by a rule of the
specifications except through the port that binds it.
