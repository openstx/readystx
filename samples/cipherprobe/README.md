<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# ReadySTX cipherprobe

A direct client of this part's cipher hardware - no RAL, no Core, no
radio - for the one question a host suite cannot ask: what does the
silicon compute, and what does it cost.

The RAL takes its cipher from the platform port, so which engine backs
it is a port decision. The nRF52 family offers two, and neither
datasheet answers the two questions a backend actually has to pass:

- **Does it compute the frame this tree transmits?** A backend that
  computes a different MIC over the same octets is not a faster
  backend, it is a second network that shares a key. So the probe runs
  each engine against `lib/crypto/`, which is the cipher every port
  binds and the one the published vectors grade.
- **What does it cost?** The cipher runs at the point of commit, inside
  the slot, before the port arms the radio. A backend pays for itself
  in that window or not at all.

The cipher's design follows from the answers, and this
application is what a reader runs to find them.

One thing about the default build is worth knowing before reading a
console: it links the PORTABLE AES block, which is not what a shipped
Mode 1 image on this family does. It has to. A probe whose own cipher
already ran on an engine would be comparing that engine with itself and
calling one side portable, so the comparison needs the other provider
underneath it. `engine.conf` is the build where the comparison is not
the point and the cost is.

## Build and run

One board and nothing else: the probe prints its results at boot and
stops. Nothing here transmits, so no second board and no channel plan
are involved.

    RSTX=<path-to-readystx>
    # Only when ReadySTX is not a manifest project of this workspace.
    export ZEPHYR_EXTRA_MODULES=$RSTX
    cd <west workspace root>

    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/cipherprobe -d /tmp/rstx-cp

Programming a board is an operator decision: name the board by its J-Link
serial rather than by a console path, which moves when any other board
is attached.

    nrfutil device list   # serials
    west flash -d /tmp/rstx-cp \
        --dev-id <sn>

Open the console BEFORE resetting the board, not after. The whole run
is over about two seconds after boot, so a console attached second sees
nothing and reads like a hang.

    picocom -b 115200 <console>            # or minicom, tio
    nrfutil device reset --serial-number <sn>

## What it prints, and how to read it

Six blocks, in order.

**The block engine against the portable one.** The probe asks the ECB
engine for AES over a counter block and asks `lib/crypto/` for the
keystream that same block produces, which is the one comparison that
decides whether the engine can stand under the CCM construction at all.
`yes` is the whole result.

**What each engine computes**, for a 4-octet body and a 232-octet one.
Read the three `ccm engine vs ...` lines together, because it is their
pattern and not any one of them that matters:

    ccm engine vs no authenticated input:   ct same, mic DIFFERS
    ccm engine vs one masked octet of aad:  ct same, mic same
    ccm engine in place (INPTR == OUTPTR):  ct same, mic DIFFERS

The first two say the CCM engine authenticates one octet whether the
declared partition has additional data or not: it agrees with one
masked octet of additional data and disagrees with none at all. The
ciphertext agrees throughout because counter mode does not read the
additional data, which is what would make a mismatch quiet - two nodes
whose constructions differ by that octet decrypt each other's payloads
correctly and reject every frame. The integrity code this tree
computes covers the declared regions and nothing else, which the first
line's construction is and the engine is not, so the engine does not
back the RAL. The third line is a separate fact about the same engine:
in place it computes its tag over ciphertext.

**What each engine costs**, nanoseconds per call averaged over 512.
`cipher seal` is whichever AES block the image linked, which the probe
names on its third line, so the same row means the portable cipher on
the default build and the shipped one under `engine.conf`. Nothing in
this block is derived from anything else in it: the block count is
printed because it relates the rows, and multiplying it by the block
under-predicts an engine-backed seal by two thirds, because a third of
such a seal is the construction's own work outside the blocks.

`cipher open` is the same construction in the other direction, and it
is here because the comparison it feeds is across directions: the
residuals set against these figures are measured decryptions, so a
seal alone leaves a reader to assume the two agree. They do - within
half a per cent at every body - which makes that an observation rather
than an argument. The verdict line above it is a sealed body opened
once, which is the only call of the loop whose tag can verify; the
rest run the same stages over the same lengths without one, as the
seal loop above re-seals what it sealed.

The three body sizes are chosen and not arbitrary. 4 octets is the
payload rstx-bcast floods by default, sealed behind its Core header;
232 is the largest `AE++` a Bluetooth frame carries behind the
fifteen-octet header rstx-bcast's protected frames carry and the tag,
`251 - 15 - 4`; 106 is its 802.15.4 twin, `127 - 2 - 15 - 4`, the 2
being the FCS that PSDU ends with, and it is here because the start
rule's fourth corner is the one whose residual nothing had timed. A
cipher's cost
grows with the body where the cost of arming a radio does not, so one
number would say nothing about the other.

**When the engine reads its input, and when it reads the tag.** Two
sweeps, and they answer the two halves of the start rule an engine
reading octets the radio is still writing would need. Both work the
same way: fire the cipher, wait a measured interval, overwrite part
of the INPUT, and see which side of the engine's read the store
landed on. A row reads

    block  0: read in ( 56000,  57000] ns after the cipher task

and the bracket is the sweep's own - the disturbance still reached the
output at the lower figure and no longer did at the upper. The
reference instant is the cipher task, `TASKS_KSGEN`, which is the task
an early cipher fires and the one the rule's arithmetic is written against;
CRYPT follows it by the ENDKSGEN short, so every figure here carries
the key generation stage inside it.

What a figure here is NOT is an absolute instant, and that is worth
knowing before one is read off: the interval is spun on a polled cycle
counter, and the `sweep resolution` lines above say what one pass of
that loop costs. The store therefore lands on a staircase whose tread
is wider than the step, so a bracket says where the NOMINAL sweep
crossed. Two readings survive that. Differences between two figures of
one sweep are sound, because both carry the same overhead; and a
bracket's LOWER edge is a bound, because the spin never returns before
its nominal interval, so the engine had not read that octet by then. A
figure taken as an absolute instant is neither.

Each crossing is the read of the LAST octet of the span the run
disturbs, which is `min(16, body)` octets of the body, and reading the
rows with that in mind is what says which quantity moves: an engine
reading octet by octet puts a rise of its own rate in the first
fifteen rows and a flat run after them.

`the offset to the first read` sweeps that first read twice over -
once over the programmed keystream length with the body held still,
and once over the body with the keystream an operation would program for
it. Two sweeps rather than one because an operation moves both at
once, and one sweep cannot say which of them moved it. `when the engine
reads the tag` is the other half, and it needs a different detector: a
disturbed tag changes a decrypt's output in no way at all, since
counter mode never reads it, so the verdict is MICSTATUS rather than a
comparison. A tag still verifying says the
engine had already taken the sound one.

## Variants

Each is a `.conf` fragment beside this file, applied with
`-Dcipherprobe_EXTRA_CONF_FILE=<name>.conf`.

    speed.conf      compile for speed rather than Zephyr's default size.
                    It exists to answer one objection - that a software
                    cipher compiled for size is not the fair comparison
                    for a peripheral - and it answers it: every
                    computed-octet line is identical and the portable
                    cost moves by about a ninth of the gap, 11 per cent
                    at both body sizes.
    engine.conf     take the cipher's AES block from the part's ECB
                    engine, which is what a shipped Mode 1 image does.
                    The `cipher seal` row is then the shipped cost,
                    measured rather than derived. It is also the
                    negative control for the two providers agreeing: if
                    they ever did not, the published vectors would fail
                    here and pass on the default build.

## What a run does not say

It says nothing about a frame on air. The engines are addressed
directly here, which is the point - a probe that armed an operation
would be measuring the port - so what backs the claim that the shipped
cipher still computes the right thing is the conformance suites, which
grade whichever block provider the image links.

And it is one part. The nRF52832 has the same core clock and the same
engines, and this application builds for it, but a cost measured on an
nRF52840 is a cost measured on an nRF52840.
