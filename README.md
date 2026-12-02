# ReadySTX

An implementation of the OpenSTX Radio Abstraction Layer (RAL) and Core
layer as a Zephyr module (vanilla Zephyr and Nordic NCS) for the nRF52
family, plus `bcast`, a small example broadcast protocol: one timesync
node beacons, followers synchronize to it and relay what they hear.

## Specifications

ReadySTX implements the OpenSTX working-group specifications at the
revisions below. Their text is not redistributed here.

- **RAL and Core.** The RAL services (Execution, Time, Configuration,
  Buffer Manager and Security), the Core services (Execution,
  Synchronization, Packet Manager and Configuration), the security
  overview, the primitives model and the glossary, from the Radio
  Abstraction Layer working group's repository
  (`openstx/wg-radio-abstraction-layer`), branch `develop` at
  `9141c76` (2026-11-26).
- **Protocol.** The Common Protocol Behavior section of the Protocol
  layer draft - the ASC procedure and the termination rules every
  protocol is held to - from the Protocol working group's repository
  (`openstx/wg-protocol`), pull request 3 at `83d3ec4` (2026-03-31).
  The draft's ROF and Crystal protocols are not implemented;
  `protocols/bcast` is ReadySTX's own protocol, not part of the
  specification, held to that section.

Not implemented: provisioning and network formation, key management
(the network key is a build-time setting of the sample, the same on
every node), and clock rate steering (followers re-anchor their time
reference from receptions only).

## Boards and PHYs

- `nrf52840dk/nrf52840`: Bluetooth LE 1M (default) and IEEE 802.15.4
  250K.
- `nrf52dk/nrf52832`: Bluetooth LE 1M only; its radio has no 802.15.4
  mode.
- `native_sim/native/64` (or plain `native_sim` on a host with a 32-bit
  libc): a deterministic radio simulator (`platform/sim`), which an
  application wires up itself through `rstx_ral_init()` and
  `rstx_core_init()`; the bcast sample runs on the two DKs only.

## Layout

    include/readystx/   public API: ral.h, ral_port.h (platform port and
                        RAL instance type), core.h, core_types.h,
                        readystx.h (one-call bring-up of the stack),
                        os.h (thin Zephyr pass-through)
    src/ral/            RAL services over the platform port
    src/core/           Core services over the RAL
    api/                the bring-up helper behind readystx.h
    lib/                portable building blocks the ports link
                        (lib/crypto: AES-CCM)
    platform/nrf52/     platform port: nRF52 RADIO, TIMER and PPI
    platform/sim/       platform port: deterministic simulator
    protocols/bcast/    the example broadcast protocol
    samples/bcast/      sample application running bcast
    zephyr/             module glue: module.yml, Kconfig, CMakeLists,
                        snippets
    dts/bindings/       devicetree bindings (readystx,debug-pins)

The sample has its own README, `samples/bcast/README.md`.

## API

The public headers carry Doxygen documentation naming the OpenSTX
primitive each function binds, or stating that it is
implementation-level. Commands are C functions and events are delivered
synchronously to a callback.

No command function takes a lock: every command of an instance must be
issued either from that instance's own event callback or from a single
application context serialized against the context the platform port
delivers radio events from (on nRF52, a work-queue handler). The
file-level notes in `include/readystx/ral.h` and
`include/readystx/core.h` state the contract.

## Adding ReadySTX to a west workspace

1. **As the manifest repository** (a self-contained workspace pinned to
   NCS v3.4.0):

       west init -m <readystx-url> readystx-ws
       cd readystx-ws && west update

   The module is discovered automatically.
2. **Inside an existing NCS v3.4.0 workspace**: add ReadySTX to that
   workspace's manifest, or export
   `ZEPHYR_EXTRA_MODULES=<path-to-readystx>` in the build environment.

Run `west` inside the NCS v3.4.0 toolchain environment, from inside the
workspace:

    nrfutil sdk-manager install v3.4.0
    nrfutil sdk-manager toolchain launch --ncs-version v3.4.0 --shell

The commands below use `RSTX=<path-to-readystx>`.

## Building and flashing the bcast sample

The role is chosen by a `.conf` fragment beside the sample:

    # the timesync (beacon) node
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast \
        -d /tmp/rstx-ts -- -Dbcast_EXTRA_CONF_FILE=ts.conf

    # a follower: the same application with no role fragment
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo

Pass fragments image-scoped as above (under sysbuild, bare
`-DCONFIG_...` flags do not reach the application), and separate several with
semicolons: `-Dbcast_EXTRA_CONF_FILE="ts.conf;sec.conf"`. Among the
fragments in `samples/bcast/`:

    sec.conf          AES-CCM-128 frame security
    hop.conf          a channel per slot, over a channel map
    rof.conf          Robust Flooding instead of the default Glossy flood
    duty.conf         a period of two timeframes, radio off for most of it
    maxpower.conf     the part's maximum transmit power
    calibrated.conf   apply the rmarker offsets on boards other than the
                      two DKs (which apply them by default)

`samples/bcast/README.md` describes every fragment, including the ones
not listed here.

Variants of ReadySTX itself are snippets:

    -S rstx-phy-ieee      IEEE 802.15.4 250K PHY (nRF52840 only)
    -S rstx-debug-pins    route radio events to GPIO for a logic analyzer

`nrf52dk/nrf52832` builds the same way. Every node of a network must
run the same PHY, channel plan, flood layout and security setting.

Flash each board by its J-Link serial (`nrfutil device list` lists
them):

    west flash -d /tmp/rstx-ts --dev-id <serial-ts>
    west flash -d /tmp/rstx-fo --dev-id <serial-fo>

`west flash` rebuilds from the tree as it is at flash time; pass
`--no-rebuild` to program exactly the image that was built.

The consoles are the J-Link virtual COM ports at 115200 8N1. The
timesync node logs `tx beacon N` every timeframe; a follower logs
`scanning`, then `rx beacon N` with the counter of the beacon it
received. Resetting either node makes the follower rescan and re-lock.

## Configuration

Options a user sets, with defaults and help text in `zephyr/Kconfig`
and `samples/bcast/Kconfig`:

- `CONFIG_READYSTX_SECURITY`: build the AES-CCM-128 cipher into the
  RAL. Without it the RAL has no cipher and refuses protected frames.
  With it, Core protects its frames once the layer above writes a key
  and sets the `coreSecurityEnabled` attribute (the bcast protocol
  does this at its start). `sec.conf` sets it for the sample.
- `CONFIG_READYSTX_BCAST_GLOSSY` / `CONFIG_READYSTX_BCAST_ROF`: the
  flood mode.
- `CONFIG_READYSTX_BCAST_NSLOTS`, `CONFIG_READYSTX_BCAST_NTX`: flood
  slots per timeframe and transmissions per node (defaults 12 and 6).
- `CONFIG_READYSTX_SAMPLE_SLOT_TU`, `CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU`:
  the sample's slot and timeframe length.
- `CONFIG_READYSTX_SAMPLE_CHANNEL`, `CONFIG_READYSTX_SAMPLE_TX_POWER`,
  `CONFIG_READYSTX_SAMPLE_NETWORK_KEY`: the sample's channel, transmit
  power and network key.

Set them through a `.conf` fragment as above.

## Licence and contributing

ReadySTX is licensed under the Apache License, Version 2.0 (`LICENSE`).
Source files carry `SPDX-License-Identifier: Apache-2.0` and
`Copyright (c) 2026 OpenSTX Foundation`; files without such a header
are covered by this section. Contributors follow `CODE_OF_CONDUCT.md`,
adapted from the Contributor Covenant, version 2.0.

The OpenSTX specifications are the working groups' documents and are
not redistributed here, nor are the Bluetooth Core Specification and
IEEE Std 802.15.4, which the nRF52 port programs to.
