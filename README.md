# Synchronous Transmissions or STX

Synchronous transmissions, or STX, is an approach to wireless communication in which several nodes transmit the same packet at the same instant. Concurrent transmissions are traditionally the realm of interference and packet loss; tightly synchronized, they instead make communication robust and reliable.

For an intuitive explanation, watch this short video:

[![Synchronous transmissions explained](https://img.youtube.com/vi/WK6w9lrCK0M/hqdefault.jpg)](https://youtube.com/shorts/WK6w9lrCK0M)

The OpenSTX Foundation develops an open specification for STX, and ReadySTX as its reference implementation, so that developers can easily evaluate the benefits of STX for their applications.

# ReadySTX

A reference implementation of the OpenSTX specification, currently its Radio Abstraction Layer (RAL) and Core layer. ReadySTX is provided as a module for the [Zephyr Project](https://www.zephyrproject.org/) real-time operating system (vanilla Zephyr and Nordic NCS) and supports the Nordic nRF52 series of Systems on a Chip (SoC): the nRF52840 and the nRF52832.

An example broadcast protocol, `bcast`, is provided as a ready-to-run demonstration. The demo consists of one timesync node and any number of followers: the timesync node beacons once per timeframe, and the followers synchronize to it and relay what they hear.

## Specification

ReadySTX implements the OpenSTX specification published at <https://github.com/openstx/public-specification>: the RAL services (Execution, Time, Configuration, Buffer Manager and Security), the Core services (Execution, Synchronization, Packet Manager and Configuration), the security overview, the primitives model and the glossary.

**Protocol layer.** `protocols/bcast` is ReadySTX's own protocol, built on the Core layer. It is not part of the specification.

Not yet implemented: provisioning and network formation, key management (the network key is a build-time setting of the sample, the same on every node), and clock rate steering (followers re-anchor their time reference from receptions only).

## Boards and PHYs

- `nrf52840dk/nrf52840`: Bluetooth LE 1M (default) and IEEE 802.15.4 250K.
- `nrf52dk/nrf52832`: Bluetooth LE 1M only; its radio has no 802.15.4 mode.
- `native_sim/native/64` (or plain `native_sim` on a host with a 32-bit libc): a deterministic radio simulator (`platform/sim`), which an application wires up itself through `rstx_ral_init()` and `rstx_core_init()`; the bcast sample runs on the two DKs only.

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

The public headers carry Doxygen documentation naming the OpenSTX primitive each function binds, or stating that it is implementation-level. Commands are C functions and events are delivered synchronously to a callback. For background on primitives and how the layers interact through them, see [Primitives and layer interaction](https://github.com/openstx/public-specification/blob/7276a30b78d7b6edba3870d0750c6a481f3089ce/spec-general-description/primitives.md#primitives-and-layer-interaction) in the specification.

**Thread synchronization.** Command functions take no locks. Issue an instance's commands from its event callback, or from code serialized with the context that delivers its events (on nRF52, the system work queue). `include/readystx/ral.h` and `include/readystx/core.h` state the contract.

## Setting up a west workspace

ReadySTX is a Zephyr module, built together with NCS v3.4.0 and Zephyr. Like NCS, it uses a west workspace to provide them. Setup takes two steps: install the toolchain, then create the workspace.

### Toolchain setup

Required are `west`, CMake, Ninja, the Zephyr SDK and the NCS Python packages, in versions that work with that NCS release. If they are already installed, skip this section.

Otherwise, install Nordic's toolchain, which bundles all of them:

    nrfutil install sdk-manager
    nrfutil sdk-manager toolchain install --ncs-version v3.4.0

Enter the toolchain shell:

    nrfutil sdk-manager toolchain launch --ncs-version v3.4.0 --shell

### Workspace setup

Use one of the two options below.

1. **New workspace with ReadySTX as the manifest.** Fetches NCS and Zephyr. No separate NCS installation is needed.

       west init -m <readystx-url> readystx-ws
       cd readystx-ws && west update
       export RSTX=$PWD/modules/lib/readystx

   To build an existing ReadySTX clone instead, put it in an otherwise empty directory and initialize the workspace there. NCS and Zephyr are cloned next to it:

       mkdir <ws> && cd <ws>
       git clone <readystx-url> readystx
       west init -l readystx && west update
       export RSTX=$PWD/readystx

2. **Existing NCS v3.4.0 workspace.** Either:

   - point the build at a ReadySTX clone:

         git clone <readystx-url> ~/src/readystx
         export RSTX=~/src/readystx
         export ZEPHYR_EXTRA_MODULES=$RSTX

   - or add ReadySTX to the workspace manifest `nrf/west.yml`, under `manifest: projects:`:

         - name: readystx
           url: <readystx-url>
           revision: <release tag, e.g. v3.1.2>
           path: modules/lib/readystx

     Then run `west update readystx` and `export RSTX=<workspace>/modules/lib/readystx`. This modifies Nordic's `nrf` repository and is lost when the SDK is updated or reinstalled.

## Building and flashing the bcast sample

A bcast network needs one timesync node and at least one follower. The role is set at build time by a Kconfig fragment, a `.conf` file added on top of the sample's `prj.conf`: `ts.conf` for the timesync node, none for a follower. Each is therefore built and flashed separately:

    # the timesync (beacon) node
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast \
        -d /tmp/rstx-ts -- -Dbcast_EXTRA_CONF_FILE=ts.conf

    # a follower: the same application with no role fragment
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo

Pass fragments image-scoped as above (under sysbuild, bare `-DCONFIG_...` flags do not reach the application), and separate several with semicolons: `-Dbcast_EXTRA_CONF_FILE="ts.conf;sec.conf"`.

Further fragments in `samples/bcast/` enable optional features, among them:

    sec.conf          AES-CCM-128 frame security
    hop.conf          a channel per slot, over a channel map
    rof.conf          Robust Flooding instead of the default Glossy flood
    duty.conf         a period of two timeframes, radio off for most of it
    diag.conf         the protocol's counters and per-timeframe lines on
                      the console, off by default
    maxpower.conf     the part's maximum transmit power
    calibrated.conf   apply the rmarker offsets on boards other than the
                      two DKs (which apply them by default)

`samples/bcast/README.md` describes all of them.

Variants of ReadySTX itself are Zephyr snippets, applied with `-S` to any application:

    -S rstx-phy-ieee      IEEE 802.15.4 250K PHY (nRF52840 only)
    -S rstx-debug-pins    route radio events to GPIO for a logic analyzer

`nrf52dk/nrf52832` builds the same way. Every node of a network must run the same PHY, channel plan, flood layout and security setting.

Flash each board by its J-Link serial number (listed by `nrfutil device list`):

    west flash -d /tmp/rstx-ts --dev-id <serial-no-ts>
    west flash -d /tmp/rstx-fo --dev-id <serial-no-fo>

`west flash` rebuilds from the tree as it is at flash time. Pass `--no-rebuild` to program exactly the image that was built.

The consoles are the J-Link virtual COM ports at 115200 8N1. The timesync node logs `running` every timeframe; a follower logs `scanning`, then `synced` in every timeframe it receives in. Built with `diag.conf` as well, they log `tx beacon N` and `rx beacon N` instead, N the counter of the beacon sent or received. Resetting either node makes the follower rescan and re-lock.

## Configuration

Options a user sets, with defaults and help text in `zephyr/Kconfig` and `samples/bcast/Kconfig`:

- `CONFIG_READYSTX_SECURITY`: build the AES-CCM-128 cipher into the RAL. Without it the RAL has no cipher and refuses protected frames. With it, Core protects its frames once the layer above writes a key and sets the `coreSecurityEnabled` attribute (the bcast protocol does this at its start). `sec.conf` sets it for the sample.
- `CONFIG_READYSTX_BCAST_GLOSSY` / `CONFIG_READYSTX_BCAST_ROF`: the flood mode.
- `CONFIG_READYSTX_BCAST_NSLOTS`, `CONFIG_READYSTX_BCAST_NTX`: flood slots per timeframe and transmissions per node (defaults 12 and 6).
- `CONFIG_READYSTX_SAMPLE_SLOT_TU`, `CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU`: the sample's slot and timeframe length.
- `CONFIG_READYSTX_SAMPLE_CHANNEL`, `CONFIG_READYSTX_SAMPLE_TX_POWER`, `CONFIG_READYSTX_SAMPLE_NETWORK_KEY`: the sample's channel, transmit power and network key.

Set them through a `.conf` fragment as above.

## Licence and contributing

ReadySTX is licensed under the Apache License, Version 2.0 (`LICENSE`). Source files carry `SPDX-License-Identifier: Apache-2.0` and `Copyright (c) 2026 OpenSTX Foundation`; files without such a header are covered by this section. Contributors follow `CODE_OF_CONDUCT.md`, adapted from the Contributor Covenant, version 2.0.

The OpenSTX specifications are the working groups' documents and are not redistributed here, nor are the Bluetooth Core Specification and IEEE Std 802.15.4, which the nRF52 port programs to.
