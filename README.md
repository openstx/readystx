# ReadySTX

Minimal, spec-driven implementation of the OpenSTX Radio Abstraction
Layer (RAL) and Core layer as a Zephyr module (vanilla Zephyr and
Nordic NCS), targeting the nRF52 family, plus a toy broadcast protocol
(one timesync node beacons, followers synchronize and receive).

Status: all 17 host test suites (770 tests) pass on
`native_sim/native/64`. The same suites, built as firmware, execute on
an nRF52840 DK with identical verdicts and counts, 770 tests on each.
Every sample variant and every suite builds without a warning for
`nrf52840dk/nrf52840` and `nrf52dk/nrf52832`, except the combinations
the build refuses on purpose, such as the IEEE 802.15.4 PHY on an
nRF52832, whose radio has no such mode.
**Hardware-validated** on two nRF52840 DKs: beacon lock, 100%
reception over thousands of timeframes, and mid-stream join after
follower reset - on BOTH PHYs the platform offers, Bluetooth LE 1M and
IEEE 802.15.4 250K, with the cipher and without it - and at 48-node
scale on a testbed, in sixteen configurations: the Glossy-style flood
and Robust Flooding, the cipher off and on, one carrier and a channel
map, on both PHYs. In every configuration 47 of 47 followers join, and
across all sixteen the flood loses 0.060 percent of
follower-timeframes over 36.5 follower-hours.

## Specifications

ReadySTX implements the OpenSTX working-group specifications at the
revisions below. Their text is not redistributed here.

- **RAL and Core.** The RAL services (Execution, Time, Configuration,
  Buffer Manager and Security), the Core services (Execution,
  Synchronization, Packet Manager and Configuration), the security
  overview, the primitives model and the glossary, from the Radio
  Abstraction Layer working group's repository
  (`openstx/wg-radio-abstraction-layer`), branch `develop` at
  `51bef51` (2026-10-02).
- **Protocol.** The Common Protocol Behavior section of the Protocol
  layer draft - the ASC procedure and the termination rules every
  protocol is held to - from the Protocol working group's repository
  (`openstx/wg-protocol`), pull request 3 at `83d3ec4` (2026-03-31).
  The draft's ROF and Crystal protocols are not implemented;
  `protocols/bcast` is this project's own protocol, held to that
  section.

Where the specifications leave a question open, or answer it
inconsistently, this implementation picks an answer, and the comments
at the code state the rule it follows.

## Layout

    include/readystx/   public API: ral.h, ral_port.h (platform port +
                        RAL instance type), core.h, core_types.h (Core
                        instance type), readystx.h (one-call bring-up
                        of the whole stack), os.h (thin Zephyr
                        pass-through)
    src/ral/            portable RAL services (executor, time, config,
                        buffer manager) over the platform port
    src/core/           portable Core services (execution, sync,
                        packet manager, configuration) over the RAL
    api/                the bring-up helper behind readystx.h; not spec
                        code, which is why it is not in src/
    lib/                portable building blocks a platform port LINKS
                        rather than implements, the same code on every
                        machine (lib/crypto: the CCM construction and
                        the software AES block the ports bind)
    platform/nrf52/     RAL port: nRF52 RADIO + dedicated TIMER + PPI
    platform/sim/       RAL port: deterministic simulator (host tests)
    protocols/bcast/    toy broadcast protocol
    samples/bcast/      Zephyr sample app, with its own README
                        (variants: *.conf beside it)
    samples/ralprobe/   direct RAL client, with its own README, for the
                        on-air checks the Core stack cannot make
                        because Core requests none of them (PSDU
                        trigger indexes, maximal frames, the receive
                        frame deadline)
    samples/cipherprobe/
                        direct client of the part's cipher hardware,
                        with its own README: what the silicon computes
                        over the frame this tree transmits, and what it
                        costs
    tests/              the ztest suites, listed below
    zephyr/             module glue: module.yml, Kconfig, CMakeLists,
                        snippets (ReadySTX-wide build variants)
    dts/bindings/       devicetree bindings the module defines
                        (readystx,debug-pins: which pins the nRF52
                        port routes radio events to)

## API documentation

The public headers carry Doxygen documentation. Every public
function's documentation names the OpenSTX specification primitive it
binds (command, solicited events, and the specification document they
live in), or states explicitly that it is implementation-level.
Structs and events map their fields to the specification's parameter
tables the same way. A header whose file-level comment declares the
WHOLE surface implementation-level carries that declaration to every
symbol the file defines: `platform/sim/sim_port.h` and
`include/readystx/os.h` are documented that way.

One part of that documentation is a precondition rather than a
description, so it is worth naming here too: no command function takes
a lock, and every command of an instance has to be issued either from
that instance's own event callback or from a single application context
serialized against the context the platform port delivers radio events
from - on nRF52, a work-queue handler. Calling a command from a second,
unserialized context preempts a state machine mid-update. The file-level
notes in `include/readystx/ral.h` and `include/readystx/core.h` state
the contract and what the race costs.

## Test suites

17 suites, 770 tests, all passing on `native_sim/native/64`. Built
for `nrf52840dk/nrf52840`, the same suites run on the board and report
the same verdicts and counts, suite by suite. Three of the
seventeen are the other half of the security pair: whether a RAL has a
cipher is fixed at build time, so `ral/crypto`, `core/execsec` and
`protocols/bcastsec` build a RAL that has one and every other suite one
that has none, and neither half can answer for the other. Each
conformance suite asserts on emitted event sequences (the normative
surface), all but one of them against the simulator platform:
`ral/port` binds a port of its own instead, because what it grades is
what the RAL does with a value a platform hands it, and a conforming
platform cannot show that. Two kinds of assertion sit beside the event
sequences without being one. The oracle's own observable state -
whether the simulated radio is awake, what it was armed for and when -
is how a suite checks that the events describe what the radio did. One
instrument goes further: the Core's dispatch depth, compiled in only
under `CONFIG_READYSTX_CORE_DISPATCH_DIAG`, because no event sequence
distinguishes a guarded dispatch from a nested one.
`platform/phy` and `platform/bridge` are the suites that are not
event-driven on the host: unit tests of port-internal rules the
simulator oracle cannot reach. Built for the board, both carry the
nRF52 port and each drives it as well - the bridge suite the port's
compare arm, the PHY suite a RAL bound to the port transmitting at
exactly the scheduling lead. `platform/sim` takes the simulator itself
as its subject rather than its oracle, for the wake alarm its Core
port offers: what it grades is what the port did rather than an event.

    ral/exec         99  RAL Execution Service: states and
                         transitions, TX/RX scheduling windows over
                         the counter's whole range,
                         timeouts, cancel, Rx_Data_Available triggers,
                         the cancel barrier and commands issued from
                         inside an event callback
    ral/time         13  RAL Time Service: Instant_Now/Instant_Diff,
                         compute_diff spec vectors, counter-width
                         masking and wraparound, the difference at the
                         64-bit width both ports declare, and what each
                         of the simulator's two counters does across
                         SLEEP
    ral/conf         28  RAL Configuration Service: Set/Get,
                         attribute set, the resolutions of the
                         attribute table's quirks, the attribute no
                         platform implements, the two whose one value
                         the service validates a write against, and
                         the FCS length and the nonce and MIC sizes of
                         an image with no cipher
    ral/buffer       37  RAL Buffer Manager / PacketBuffer: GPPB
                         lifecycle, range checks, TCPB rejection
                         paths (GPPB only), the PSDU length
                         a declaration may name, and the
                         three-region partition - the one partition a
                         RAL without a cipher can realise and the
                         refusal of every other. Also the
                         half of the security pair with no cipher: the
                         sizes it reports and the ERROR_UNSUPPORTED
                         every command of the RAL Security Service
                         ends with
    ral/crypto      115  RAL frame security, and it is a separate
                         IMAGE because whether a RAL has a cipher is
                         fixed at build time: the RAL Security
                         Service's key and seed commands, every copy of
                         a key zeroed, a transmission's nonce and a
                         reception's, their commit and the frame a
                         reception holds until it,
                         the cipher against published vectors at
                         every MIC width, every partition a cipher
                         supports and the key a protected one needs
                         at a schedule's intake, the buffer a caller sizes
                         by the margin, the PHY bound a MIC counts in,
                         the cipher run at every commit over what it
                         committed, with the caller's octets and length
                         left as it wrote them, each octet and the nonce
                         judged at their own deadlines, a transmission
                         armed before its cipher, a cipher its radio
                         outpaces ending late, a seal that never stages
                         plaintext, the range a data
                         event reports made plain at that event through
                         one keystream block carried between events,
                         the FCS checked before the cipher on
                         reception, the verification a
                         reception owes before its terminal event and
                         the octets it erases when it does not end
                         SUCCESS
    ral/port          8  what the RAL reports of the values a platform
                         hands it: a port that keeps bits above its
                         declared counter width, timestamps a reception
                         out of range and writes a configuration value
                         behind a read it then refuses, so what each
                         service normalises is separable from what a
                         port already did; and the two refusals a
                         port can answer with: a radio it cannot bring
                         up leaves the RAL in SLEEP, and one it will not
                         take down still lets the RAL enter SLEEP;
                         and the received lengths it refuses, measured
                         on a PHY whose PSDU counts its FCS; and a port
                         that judges each transmitted octet at its own
                         deadline, whose stops name the deadline missed
    core/exec       141  Core Execution Service: timeframes, slot
                         allocation, TX/RX/skip actions, cancel,
                         schedule capacities, the header parser's
                         refusals of frames Core did not build
    core/execsec     61  the Core under the cipher, and the half of
                         the Core pair with one: a Core driven directly
                         with the suite's own event sink, so the status
                         a secured reception ends in is asserted rather
                         than its consequence - a frame that fails its
                         integrity code and one whose cipher fails,
                         each reported as a failed reception beside a
                         clean twin that is delivered, the region a
                         secured transmission names for each protection,
                         a protected frame of any header shape, and a
                         frame refused for a Security Enabled bit its
                         reception does not ask for;
                         and the security attributes: protection off
                         until a key is installed and it is turned on,
                         `coreMicSize` handed to the RAL, a busy RAL's
                         refusals, the seed drawn at the first protected
                         transmission and again before a frame whose
                         TFC and TUC do not follow, the TUC wrapping
                         past 2^24, a supplied seed and source, and a
                         queued frame keeping the header and nonce of
                         its acceptance across a synchronization
    core/sync        51  Core Synchronization Service:
                         Tref_Set/Get/Sync, the bound on a Set
                         instant, TUC-less frames, the
                         frequency-quotient conversion path, the
                         conversions at spans past 64-bit products, and
                         the zero radio frequency Core refuses
    core/conf        25  Core Configuration Service: attribute
                         Set/Get, coreTuSize rules, capacities, and the
                         security attributes over a RAL with no cipher:
                         their initial values, the write-only key, the
                         carrier each value takes
    core/packet      16  Core Packet Manager: CorePacket lifecycle,
                         the capacity a create admits and the octets
                         it provides, the frame format on the sim
                         ether, buffer release and exhaustion, and the
                         unprotected partition every packet declares
    integration       1  two-node end-to-end timesync/follower
                         scenario driving Core directly
    protocols/bcastsec 28 rstx-bcast under the cipher, and the half
                         of the protocol pair with one: three nodes
                         flooding, octets on air that are not the
                         payload, concurrent relays that are
                         bit-identical, a distinct nonce per frame, a
                         tampered frame that reaches no protocol at any
                         offset of the authenticated header, and what
                         a secured start refuses
    protocols/bcast  90  rstx-bcast protocol end to end: lock, sync
                         loss under dropped receptions, re-lock, the
                         flood across four layouts, from a single relay
                         behind the beacon to 12 slots, the relayed
                         payload, discovery from EVERY start phase
                         across a whole timeframe and the scan step
                         that makes that hold, and the protocol's
                         liveness rule under refused radio arms -
                         including that its stall bound does not rest
                         on the platform clock and that its recovery
                         returns the CorePackets it took - and the
                         channel map: a hopping flood that delivers its
                         payload, a channel that moves within a
                         timeframe and between them, a scanning node
                         parked on one member, and a joiner the flood
                         finds. Two of them reach a repaired cycle by
                         forging the state a refused commit leaves,
                         which is the only road to the guard that stops
                         a retry stepping the discovery grid twice. Two
                         more hold the per-frame record at two of the
                         ends a node can stop at, since delivery
                         otherwise rides the next opening and a node
                         that stops opens nothing
    platform/phy     47  nRF52 PHY descriptor rules: the channel
                         value, the transmit power level a phyTxPower
                         bound selects, the PHY-header LENGTH
                         field and the MIC it counts inside the bound,
                         the 802.15.4 PHR's Reserved bit aired as zero
                         and never read into the length,
                         the FCS an 802.15.4 PSDU ends with and the
                         positions it defers, the LLID the Length
                         selects,
                         channel plans and packet-profile bounds, arm
                         lead, the scheduling lead each PHY's transmit
                         path needs (on the board, transmitted at
                         exactly, every frame shape), a protected
                         frame's octets and nonce judged at their own
                         deadlines (on the board, committed after the
                         radio starts), RX length
                         bounds, the PSDU
                         trigger bit counts, the receive window's edge
                         judgements and what a frame's detection
                         disregards, the kernel-tick deadline
                         arithmetic and the order a reception is
                         concluded in
    platform/bridge   9  the radio clock carried across SLEEP on a
                         released HF crystal: the low-frequency tick as
                         an exact radio span, the division remainder carried
                         rather than dropped, a coarse estimate that
                         never overtakes the correction nor moves the
                         counter backwards, and the seam across a
                         counter wrap; the 32-bit TIMER
                         extended to the 64-bit counter the port
                         declares, across every TIMER wrap; and
                         the schedule compare kept only where a reading
                         after the write leaves its target ahead, which
                         on the board also drives the port's own arm
    platform/sim      1  the simulator's Core port taken as the
                         subject, called directly: the wake alarm, once
                         at its instant, replaced, cancelled

## Building

ReadySTX is a west module. Two ways to wire it into a workspace:

1. **As a manifest repository** (self-contained workspace pinned to
   NCS v3.4.0 LTS):

       west init -m <readystx-url> readystx-ws
       cd readystx-ws && west update

   The module is auto-discovered; nothing else to configure.
2. **Inside an existing NCS v3.4.0 workspace**: export
   `ZEPHYR_EXTRA_MODULES=<path-to-readystx>` in the build
   environment (or add ReadySTX to that workspace's manifest).

Every command below runs `west` inside the NCS v3.4.0 toolchain
environment, from inside the west workspace. The toolchain is one
command to install and one to enter:

    nrfutil sdk-manager install v3.4.0
    nrfutil sdk-manager toolchain launch --ncs-version v3.4.0 --shell

Machine specifics - the workspace root, board serials - belong in the
environment, never in committed files.

Host tests, per suite (sysbuild is the NCS default; the binary lands
at `<outdir>/<app-dir-basename>/zephyr/zephyr.exe`):

    RSTX=<path-to-readystx>
    cd <workspace>
    west build -p -b native_sim/native/64 $RSTX/tests/ral/exec -d /tmp/rstx/x
    /tmp/rstx/x/exec/zephyr/zephyr.exe

A passing run ends with `PROJECT EXECUTION SUCCESSFUL`. Use plain
`native_sim` where the host has a 32-bit libc. Every suite is a
directory under `tests/` holding a `prj.conf`, so all seventeen run the
same way, one after another:

    for t in $(find $RSTX/tests -name prj.conf -printf '%h\n' | sort); do
        west build -p -b native_sim/native/64 $t -d /tmp/rstx/h &&
            /tmp/rstx/h/$(basename $t)/zephyr/zephyr.exe 2>&1 | tail -n 1
    done

Each of the seventeen lines should read `PROJECT EXECUTION
SUCCESSFUL`. The suites build for `nrf52840dk/nrf52840` the same way
and report their verdicts on the board's console.

## Target builds (nRF52)

Role selection is a config fragment next to the sample, not a config
flag:

    # the timesync (beacon) node
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast \
        -d /tmp/rstx-ts -- -Dbcast_EXTRA_CONF_FILE=ts.conf

    # a follower: the same application with no role fragment
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo

More fragments sit beside `ts.conf` and compose with it
(`"ts.conf;calibrated.conf"`), among them `calibrated.conf` (the
measured rmarker offsets, for a board of a target other than the
nRF52840 DK and the nRF52 DK, whose images apply them by default) and
`uncalibrated.conf` (the same switched off on those two),
`maxpower.conf` (+8 dBm), `testbed.conf` (periodic rather than
per-timeframe console reporting, for a 48-node collection),
`trace.conf` (the per-slot trace), `sec.conf` (the cipher) with
`wrongkey.conf` as its negative control, `hop.conf` (a channel per
slot), `rof.conf` (the Robust Flooding shape instead of the
Glossy-style one), `duty.conf` (a period of two timeframes, so the off
phase is the longer part of it) and `stop.conf` (the protocol stopped
and started again on a cycle, printing what each stop left).
`samples/bcast/README.md` says what each one is for. The flood layout
is not a sample variant at all: it belongs to the protocol
(`CONFIG_READYSTX_BCAST_NSLOTS` / `_NTX`, default 12 slots and 6
transmissions per node).

Variants of ReadySTX rather than of the sample are snippets instead:
`-S rstx-phy-ieee` for the IEEE 802.15.4 250K PHY, `-S rstx-debug-pins`
for the logic-analyzer pins, `-S rstx-timing-diag` for the per-reception
timing log. `nrf52dk/nrf52832` builds the same way (board overlays are
provided), Bluetooth only - its radio has no 802.15.4 mode. Every node
of a network runs the same PHY, channel plan, flood layout and security
variant; a network of mixed variants is radio silence.

`samples/ralprobe` is the second application, a direct RAL client with
its own README and its own fragments, for the on-air rules Core never
exercises.

The radio runs whichever PHY the bound platform port defines,
Bluetooth LE 1M by default, each programmed exactly as its own standard
does; `phyCurrentChannelInfo` selects the channel within it, and Core
writes it before every action it arms when it is given a channel map,
over a sequence both ends derive from what they already hold: the
network's own identifier, the timeframe counter already on air, and the
slot's own position, mixed rather than added (`hop.conf`).

### Flash and observe

Flashing reprograms a board, so name each one by its J-Link serial
rather than by a console path, which moves when another board is
attached (`nrfutil device list` lists them):

    west flash -d /tmp/rstx-ts --dev-id <serial-ts>
    west flash -d /tmp/rstx-fo --dev-id <serial-fo>

`west flash` rebuilds the image from the tree as it stands at flash
time; pass `--no-rebuild` to program exactly the image that was built.

The consoles are the J-Link virtual COM ports at 115200 8N1. The
timesync node logs `tx beacon N` every timeframe (about 31 ms); a
follower logs `scanning`, then `rx beacon N` with counters tracking the
timesync node and `lost=0` in steady state. Resetting the follower
mid-run re-locks it without touching the timesync node; resetting the
timesync node makes the follower rescan after 10 missed timeframes and
re-lock on the new grid.

## Scope

ReadySTX implements the OpenSTX specifications at the revisions named
above, and stops there. Four things a full synchronous-transmission
stack wants are not implemented yet:

- provisioning and network formation. The timesync role of the sample
  protocol is the whole join story.
- key management. There is no provisioning, no distribution and no
  rekeying: the network key is a build-time constant every node carries,
  which the protocol writes to Core at its start. A deployment
  whose key is in a committed default has confidentiality against
  nobody, which is the honest state of this tree rather than a defect
  to work around. A receiver holding a timeframe counter (TFC) refuses
  a frame of another slot or timeframe, but a frame replayed from an
  earlier boot of the same timesync node verifies once the network's
  counter has come back to the one it carries, because the monotonic
  epoch that would stop it is a key management layer's.
- authenticated discovery in an image carrying no cipher. There a node
  reads the time counter out of a plaintext header and acts on it with
  nothing to verify it against, which is the whole of that image by
  construction. A secured image does not have the exposure: a frame
  whose integrity code fails is reported as a failed reception and its
  header is never parsed, and every octet of that header is bound to
  the verdict - it is the authenticated region on every PHY, covered by
  the integrity code.
- clock rate steering. Followers re-anchor TREF from receptions only,
  with no discipline loop on the local oscillator.

The cipher beside key management and authenticated discovery is
present and is build-time. `CONFIG_READYSTX_SECURITY` builds
AES-CCM-128 over the encrypted region with a 4-octet integrity code
(`samples/bcast/sec.conf`); whether Core protects its frames is its
`coreSecurityEnabled` attribute, which the protocol of that image turns
on at its start once it has written the key; without it the image
carries no cipher at all and says so at its interface - every packet
declares the three-region partition as a single region carrying no
protection, and the RAL refuses any partition claiming protection it
cannot produce. The two are separate images and a network agrees on
one of them: a secured frame is eight octets longer than an unsecured
one of the same payload - the four-octet `Aux Sec` the protected header
carries and the four-octet integrity code - and an unsecured node reads
what follows the header as a payload of the wrong length and declines
it.

Two absences are in the API surface itself, where a reader of the
headers would otherwise have to notice them:

- `tx_options`. The Core TX command's parameter table carries one and
  `rstx_core_schedule_tx()` does not: the specification leaves the
  `TxOptions` type undefined, so there is nothing to bind and one fixed
  transmit behavior is what the API offers. The signature is expected
  to change once the working group defines the type.
- `phyBroadcastTxPower`. Named by the configuration service and not
  implemented: a second transmit power needs a broadcast/unicast
  distinction no OpenSTX primitive makes, so Set and Get both end with
  `NOT_ALLOWED`. `phyCurrentCode` is the near-miss beside it - it is
  served, and a Get reads 0 on both ports. The clause the RAL
  Configuration Service imports gives the attribute the value zero on
  every PHY IEEE 802.15.4-2024 defines other than the HRP UWB and CSS
  PHYs, which is where the IEEE 802.15.4 port's answer comes from; on
  the Bluetooth port the imported definition reaches nothing and the
  same zero is this binding's own pick. A Set of zero succeeds and
  changes nothing, and any other value fails validation.

Two further absences are by design rather than by schedule:

- no OS abstraction layer. `include/readystx/os.h` is a transparent
  pass-through to the Zephyr facilities the stack actually uses, in one
  header so a port to another RTOS has a single file to write. It is
  deliberately not a layer with semantics of its own.
- no private logging, tracing or deferred-event subsystem. Logs go
  through Zephyr's, and the nRF52 completion path is one ISR-fed
  `k_work`.

## Licence

ReadySTX is licensed under the Apache License, Version 2.0
(`LICENSE`). Every file of these kinds declares
`SPDX-License-Identifier: Apache-2.0` and
`Copyright (c) 2026 OpenSTX Foundation` in the comment it opens with:
C sources and headers, CMake lists, Kconfig files and `.conf`
fragments, devicetree overlays and YAML, and the README of each sample
and of `lib/`. Files of other kinds - this page, the licence text and
`.gitignore` - are covered by this section.
`CODE_OF_CONDUCT.md` is adapted from the Contributor Covenant, version
2.0, and its own attribution says so; contributors follow it.

The OpenSTX specifications this code implements are the working
groups' documents and are not redistributed here. Nor are the two PHY
standards the nRF52 port programs - the Bluetooth Core Specification and
IEEE Std 802.15.4 - which are free to obtain and not redistributable;
source comments cite them by clause and printed page.
