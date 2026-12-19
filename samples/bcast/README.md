<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# ReadySTX bcast

The toy broadcast protocol (`protocols/bcast`) driving the full stack: one timesync node beacons a counter once per timeframe, every other node scans, synchronizes to it and relays what it hears. There is no destination addressing and no routing - a node that receives in slot `k` transmits in slot `k+1` - so the network is whatever hears the beacon, at whatever depth. Every frame carries a short source address derived from the part, and a network identity of its own is optional (netid-a.conf, netid-b.conf).

It exists to exercise the Core and the RAL end to end on real silicon, not as a protocol to build on: the flood is the smallest thing that needs timeframes, slot actions, TREF synchronization and a radio that hits an absolute instant.

## Build and run

    RSTX=<path-to-readystx>
    # Only when ReadySTX is not a manifest project of this workspace,
    # which is the ordinary case for an existing NCS checkout: without
    # it the build reaches Kconfig and fails on an undefined READYSTX.
    export ZEPHYR_EXTRA_MODULES=$RSTX
    cd <west workspace root>

    # the timesync node
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-ts \
        -- -Dbcast_EXTRA_CONF_FILE=ts.conf

    # a follower: the same application with no role fragment
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo

Flash one board with each, naming it by its J-Link serial (`west flash -d /tmp/rstx-ts --dev-id <serial>`). A network needs exactly one timesync node, and every node must run the same PHY, channel and flood layout.

## Console

    [00:00:00.249,816] <inf> bcast_sample: ReadySTX bcast, role: follower
    [00:00:00.249,847] <inf> bcast_sample: rmarker calibration: rx=169 tx=10 ticks
    [00:00:00.251,037] <inf> bcast_sample: channel 36
    [00:00:00.251,037] <inf> bcast_sample: tx power 0 dBm (upper bound)
    [00:00:00.251,068] <inf> bcast_sample: coreShortAddress 0x78da, frames carry it as source
    [00:00:00.251,129] <inf> bcast_sample: flood: 12 slots, 6 tx per node, glossy
    [00:00:00.251,129] <inf> bcast_sample: payload: 4 octets
    [00:00:00.251,129] <inf> bcast_sample: reserved interval: 4294967295 TU
    [00:00:00.251,800] <inf> bcast_sample: scanning (resyncs=0)
    [00:00:00.251,800] <inf> bcast_sample: period: 1024 TU, flood 768 TU, off 256 TU
    [00:00:00.281,951] <inf> bcast_sample: rx beacon 262 (total=1 lost=0 frs=255 fx=0 relays=0 stale=0 txfail=0)

That is an image built with `diag.conf`. The counters are the protocol's diagnostics, which the default image does not build: it prints `diagnostics not built` once after the role line and `synced`, `running` or `scanning` where these lines carry counters.

The number after `rx beacon` is the counter the timesync node put in that beacon, and the rest are this node's own counters:

    total    timeframes this node received in
    lost     its cumulative miss count
    frs      the slot its FIRST reception of the most recent timeframe
             arrived in, or 255 for none - which is what a node that
             joined through the scan window prints, since the scan is
             not a slot of the grid it then adopts
    fx       its cumulative receptions in flood slots, so it advances
             by up to one per flood slot per timeframe once synced
    relays   its cumulative transmissions in flood slots that ended
             SUCCESS: under Glossy one in the slot after each
             reception while its budget lasts and a slot of the flood
             follows it, under Robust Flooding its whole budget after
             its first reception
    stale    receptions it heard and could not use as a synchronization
             source - a payload of another length, a sync Core
             refused, or on a protected run a counter with no room
             left - so a nonzero count on a running node means it
             hears the network without using it, and a run of them
             sends it back to scanning
    txfail   its cumulative transmissions in flood slots, its own
             beacons and relays alike, whose end event reported a
             failure: each was accepted and spent its budget, and none
             is in `relays`

A follower that has been synced for a while therefore prints a low `frs` (0 when the beacon slot itself reaches it) and an `fx` that grows with every timeframe. A timesync node prints `tx beacon` with the echoes it heard back instead, and `txfail` as above. A run whose reserved interval has ended, some 36 hours in, is started again on its own, numbering on from its counter. A run that terminated early is started again the same way, and the line names the cause: `terminated early (budget spent); starting again` where the interval ended after a last flood whose budget ran out with actions left, which is how a timesync node ends every interval at the default layout, and `terminated early (command refused); starting again` where Core did not accept one of its commands; with `persist.conf` it takes the store's boot step first, so its store lasts as long again, and a timesync node whose store's reserve ended its run `TFC_SPENT` is started again the same way. A `TFC_SPENT` at a protected counter's end is final.

`relays` is `relays_tx` of `struct rstx_bcast_stats`, and it is the one field that counts what the node SENT rather than what it heard: a follower that never relays still hears the timesync node's transmissions, and the timesync node still hears the other followers' relays, so every other counter reads it as a follower that relays. The per-slot trace (`CONFIG_READYSTX_SAMPLE_TRACE` in `Kconfig`, which `trace.conf` turns on) is what carries each of a node's slots, one record per slot, and `viewer/` beside this file draws it: every node, every slot and what each one did with it, as one self-contained HTML page from recorded consoles, or served live from boards while they run. `viewer/README.md` says how.

## Variants

Each is a `.conf` fragment beside the application, passed image-scoped so sysbuild routes it (`-Dbcast_EXTRA_CONF_FILE=...`), and they compose: `-Dbcast_EXTRA_CONF_FILE="ts.conf;calibrated.conf"`.

    ts.conf           this node is the timesync (beacon) node
    calibrated.conf   apply the measured rmarker offsets on a board of a
                      target other than the nRF52840 DK and the nRF52 DK,
                      whose images apply them by default (boards/*.conf,
                      unless a CONF_FILE replaces them); the bound PHY and
                      the part choose the numbers, fitted on one population
                      of boards
    maxpower.conf     transmit at the part's ceiling: +8 dBm on an
                      nRF52840, +4 dBm on an nRF52832
    duty.conf         a period of two of the PHY's timeframes, so a
                      Bluetooth LE flood of twelve 64 TU slots is on
                      for 768 TU and off for 1280 of every 2048, and an
                      IEEE 802.15.4 flood of twelve 128 TU slots on for
                      1536 TU and off for 2560 of every 4096. Every
                      node of a network takes it or none
    sec.conf          AES-CCM-128 over the beacon's encrypted region,
                      the protocol turning Core's protection on at its
                      start. The Core header's `Aux Sec` carries the
                      IV seed the timesync node's Core draws when its
                      start turns protection on, and the counter the
                      nonce is built from is the header's own timeframe
                      counter. Every node of a network takes this
                      fragment or none does: a secured frame carries
                      four octets of integrity code an unsecured node
                      reads as payload. The network's slot holds the
                      integrity code on either PHY, so a protected
                      image runs the period and the slot an open one
                      does. A secured node runs only on a short address
                      assigned to it - READYSTX_SAMPLE_SHORT_ADDR, or
                      the one a deployment writes into its copy of the
                      image - and refuses to come up without one,
                      since a protected network needs an address per
                      node that no other node of it uses
    persist.conf      on top of sec.conf: keep the TFC across a reboot
                      in flash, resuming above the mark it wrote
    production.conf   on top of sec.conf: the production image, which
                      keeps the TFC and is refused at the build without
                      protection, under a key any file of the sample
                      commits - it sets none, so a deployment supplies
                      its own in a fragment outside it - without the
                      hardware seed, with instrumentation, or with the
                      debug port open; it locks that port
    seed-cc310.conf   on top of sec.conf, nRF52840 only: draw the IV
                      seed from CryptoCell's CTR_DRBG instead of the RNG
                      peripheral
    hop.conf          change channel over the bound PHY's sample map:
                      Bluetooth LE data channels 10, 21 and 36, IEEE
                      802.15.4 channels 15, 20 and 25 - the fragment
                      sets a switch and the PHY selects the numbers,
                      because one PHY's channel numbers are not the
                      other's channels. Core selects a member per
                      action by mixing corePanId, its own timeframe
                      counter and the slot's start TUC, so the
                      sequence does not depend on how the map's size
                      relates to the slot duration. Every node of a
                      network carries the same map and the same PAN ID
                      or does not interoperate
    hop-ble-list.conf the Bluetooth LE sample map written out as a list
                      (CONFIG_READYSTX_SAMPLE_HOP_CHANNELS), which is
                      how an image hops over a map of its own. A list
                      is judged against the bound PHY's channel plan
                      when the image is configured, and one naming a
                      channel that PHY does not have is refused: this
                      one with `-S rstx-phy-ieee`, whose plan is
                      11..26
    rof.conf          flood in the Robust Flooding shape - transmit in
                      every following slot once the payload is in hand,
                      until the budget is spent - instead of
                      arming a transmission only after a reception.
                      Every node of a network agrees on the mode: wherever
                      a node's budget and its layout let it place more
                      than one transmission, the two put them in
                      different slots
    netid-a.conf      claim network identity A: corePanId 0x1234 and a
                      short address, which every transmitted frame
                      carries as its source. The PAN goes on air
                      nowhere, since a flood addresses no destination:
                      it selects the channel sequence
    netid-b.conf      the same switch under PAN 0x5678, so two nodes on
                      one carrier claim different networks. Without a
                      cipher the carrier is the boundary, and under
                      one the key is: two secured networks are kept
                      apart by holding keys of their own.
                      Either netid fragment overrides what an image
                      carries by default: a SHORT source derived from
                      the part, in every build, and under sec.conf a
                      non-broadcast PAN of its own
    diag.conf         build the protocol's diagnostics: the counters
                      the report lines carry and the per-timeframe
                      record. The default image prints its state
                      changes with no counters, and a console reader
                      that reads the counters refuses its console
    trace.conf        emit the per-slot trace as base64 `trc` blocks
                      beside the ordinary lines, for `viewer/`, on the
                      network's slot and offset, so a traced node
                      floods with an untraced one; builds the
                      diagnostics, which the trace is
    nolog.conf        print no reports and keep the console: the
                      module log level at 2, warnings and errors only
    quiet.conf        no UART and no console, so the radio-off state is
                      not woken by a console with nothing to print; the
                      log stays at level 2 in the SEGGER RTT buffer,
                      which a debugger reads over SWD, and a run is
                      witnessed by its partner's console

Variants of ReadySTX rather than of this sample are snippets: `-S rstx-phy-ieee` (IEEE 802.15.4 250K instead of Bluetooth LE 1M) and `-S rstx-debug-pins` (radio events on GPIO for a logic analyzer).

`sec.conf` leaves the network key the sample gives the protocol at its committed default, which is the honest state of this tree rather than a placeholder to forget: there is no provisioning and no rekeying, so a deployment has confidentiality against nobody until `CONFIG_READYSTX_SAMPLE_NETWORK_KEY` is something that is not published.

By default a rebooted secured node is a new node: it keeps no TFC, so every start after a reboot begins the timeframe counter at 0, where Core's initialisation leaves it. Each such return of the counter to a value it has taken makes the node's Core draw a new 4-octet IV seed at the enable, so its nonces repeat only where two of its draws are equal; a frame recorded before the reboot still passes the check when it is replayed in its own slot. `persist.conf` keeps the TFC across a reboot instead: a base in flash that reserves `CONFIG_READYSTX_SAMPLE_TFC_PERSIST_RESERVE` values ahead of the counter, mounted, written and its sector rotated before the radio is brought up and again at the start after a reserved interval or the store's reserve, with the protocol stopped, and rewritten between floods only, never erasing while the protocol runs; the timesync node resumes above it and is held below the reserve, so but for the residuals the option's help states it is held above every TFC it carried under the key, and its store lasts at least one more than `CONFIG_READYSTX_SAMPLE_TFC_PERSIST_WRITES` times half the reserve from each such step, where the layout's off phase holds the write's budget, and as long as the active sector takes its writes, before the node's run ends at its reserve and starts again behind the step. A failed write, a stored record it cannot read or whose CRC-32 fails, or a settings partition holding writes and no record, leaves the store unable to say what was carried, across every later boot once its mark is written: a start as the timesync node under that key then needs a key declared fresh, or the settings partition erased. So does a device reset during its first boot, from the start of the mount's write to an erased partition until its first record is written, although it carried nothing. A persisting follower's start is refused on a layout that leaves no write window between floods, or on an action slot of 0, so every base it writes to cover the network's TFC has one. An erased settings partition - a chip erase, or the recovery a locked board needs - holds no mark, and the node then counts from 0 again, its nonces apart only by its IV seed. `production.conf` builds the production image, which keeps the TFC, refuses the shipped example key, requires protection and the hardware seed, carries no instrumentation, and locks the debug port: a board running it is recovered, and erased, before it can be programmed again. A secured node does not let the counter wrap: no node of either role opens a timeframe numbered 2^32 - 1, and one whose next cycle would stops there, reported as an early termination, and a start that would is refused; an open image's counter wraps to 0 and the node runs on. Starting a counter over under a fresh IV seed, and assigning each node a short address and a provisioned key, are the work of a provisioning step this tree does not have.

The flood layout belongs to the protocol rather than to the sample: `CONFIG_READYSTX_BCAST_NSLOTS` and `_NTX` (default 12 slots, 6 transmissions per node) and `CONFIG_READYSTX_BCAST_ROF`, which `rof.conf` above sets. A network agrees on all of it.

The action slot, the offset and the period are the network's, and the sample carries them: `CONFIG_READYSTX_SAMPLE_SLOT_TU`, 64 TU on Bluetooth LE and 128 TU on IEEE 802.15.4, `CONFIG_READYSTX_SAMPLE_TX_OFFSET_TU`, 5 TU and 11 TU (7 TU and 14 TU with `duty.conf`), and `CONFIG_READYSTX_SAMPLE_TIMEFRAME_TU`, 1024 TU and 2048 TU. Each is the same for every node, port, protection and fragment, and changes only for the whole network at once: no frame says what slot or offset its sender runs, so every node of a network carries the same ones. The protocol checks neither against the PHY: sizing them to contain every node's frames is the configuration's, and a slot or an offset too short shows as failed transmissions and receptions rather than as a refused start. Both are greater than 0: the protocol has neither of its own.

Everything else the sample offers - the channel, the transmit power, the trace block size, the report period - is in `Kconfig` beside this file, with the reasoning in each option's help text.
