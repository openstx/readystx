<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# ReadySTX bcast

The toy broadcast protocol (`protocols/bcast`) driving the full stack:
one timesync node beacons a counter once per timeframe, every other
node scans, synchronizes to it and relays what it hears. There is no
destination addressing and no routing - a node that receives in slot
`k` transmits in slot `k+1` - so the network is whatever hears the
beacon, at whatever depth; a source identity is optional and off by
default (netid-a.conf, netid-b.conf).

It exists to exercise the Core and the RAL end to end on real silicon,
not as a protocol to build on: the flood is the smallest thing that
needs timeframes, slot actions, TREF synchronization and a radio that
hits an absolute instant.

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

Flash one board with each, naming it by its J-Link serial
(`west flash -d /tmp/rstx-ts --dev-id <serial>`); flashing bench
hardware is an operator decision. A network needs exactly one timesync
node, and every node must run the same PHY, channel and flood layout.

## Console

    [00:00:00.249] <inf> bcast_sample: ReadySTX bcast, role: follower
    [00:00:00.250] <inf> bcast_sample: channel 36
    [00:00:00.250] <inf> bcast_sample: tx power 0 dBm (upper bound)
    [00:00:00.251] <inf> bcast_sample: flood: 12 slots, 6 tx per node, glossy
    [00:00:00.252] <inf> bcast_sample: scanning (resyncs=0 rearms=0)
    [00:00:00.310] <inf> bcast_sample: rx beacon 553 (total=1 lost=0 frs=255 fx=0 rearms=0)

The number after `rx beacon` is the counter the timesync node put in
that beacon, and the rest are this node's own counters:

    total    timeframes this node received in
    lost     its cumulative miss count
    frs      the slot its FIRST reception of the most recent timeframe
             arrived in, or 255 for none - which is what a node that
             joined through the scan window prints, since the scan is
             not a slot of the grid it then adopts
    fx       its cumulative receptions in flood slots, so it advances
             by up to one per flood slot per timeframe once synced
    rearms   timeframe openings the liveness guard has had to repeat,
             counted on every line because a node that joined once
             and never rescanned can still be paying for them

A follower that has been synced for a while therefore prints a low
`frs` (0 when the beacon slot itself reaches it) and an `fx` that grows
with every timeframe. A timesync node prints `tx beacon` with the
echoes it heard back instead. `STALLED` is the liveness report: a node
that could not commit anything is off the air and stays there, which is
deliberate - a stalled bench node is evidence.

`relays_tx`, the retransmissions this node made inside flood slots, is
in `struct rstx_bcast_stats` and is deliberately not on this line: the
per-slot trace (`trace.conf`, below) is what carries a node's own
transmissions, one record per slot.

## Variants

Each is a `.conf` fragment beside the application, passed image-scoped
so sysbuild routes it (`-Dbcast_EXTRA_CONF_FILE=...`), and they
compose: `-Dbcast_EXTRA_CONF_FILE="ts.conf;calibrated.conf"`.

    ts.conf           this node is the timesync (beacon) node
    calibrated.conf   apply the measured rmarker offsets on a board of a
                      target other than the nRF52840 DK and the nRF52 DK,
                      whose images apply them by default (boards/*.conf,
                      unless a CONF_FILE replaces them); the bound PHY and
                      the part choose the numbers, one board population's
    uncalibrated.conf switch that calibration off in images of the two DK
                      targets, for measuring the uncalibrated bias
                      (applied after the board's fragment, so it wins)
    maxpower.conf     transmit at the part's ceiling: +8 dBm on an
                      nRF52840, +4 dBm on an nRF52832
    testbed.conf      report every 160 timeframes with cumulative
                      counters, for a collection of many consoles that
                      drops lines under load; state changes stay
                      immediate
    trace.conf        emit the per-slot trace as base64 `trc` blocks
    duty.conf         a period of two default timeframes, so the flood
                      is on for 792 TU and off for 1256 of every 2048.
                      Every node of a network takes it or none
    sec.conf          AES-CCM-128 over the beacon's encrypted region,
                      the protocol turning Core's protection on at its
                      start. The Core header's `Aux Sec` carries the
                      IV seed the timesync node's Core draws at its
                      first beacon, and
                      the counter the nonce is built from is the
                      header's own timeframe counter. Every node of a
                      network takes this fragment or none does: a
                      secured frame carries four octets of integrity
                      code an unsecured node reads as payload
    wrongkey.conf     the negative control for sec.conf, on ONE node
                      of a pair: a different network key, so every
                      beacon it hears fails its integrity code and it
                      delivers nothing. A run has passed when the
                      console never prints `rx beacon`
    hop.conf          change channel over the bound PHY's bench map:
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
    park-on.conf      bench control for hop.conf: a map of the single
                      member in the middle of hop.conf's (21 on
                      Bluetooth LE, 20 on IEEE 802.15.4). The node
                      never hops and the flood comes to it, so its
                      console measures how often a scanning node meets
                      a hopping network without following the sequence
    park-off.conf     the other half of that control: a single channel
                      between two of hop.conf's members (30 on
                      Bluetooth LE, 22 on IEEE 802.15.4). It must hear
                      nothing, which is what says a reception under
                      park-on.conf was the sequence rather than
                      adjacent-channel leakage.
    hop-ble-list.conf the Bluetooth LE bench map written out as a list
                      (CONFIG_READYSTX_SAMPLE_HOP_CHANNELS), which is
                      how an image hops over a map of its own. A list
                      is judged against the bound PHY's channel plan
                      when the image is configured, and one naming a
                      channel that PHY does not have is refused: this
                      one with `-S rstx-phy-ieee`, whose plan
                      is 11..26.
    rof.conf          flood in the Robust Flooding shape - transmit in
                      every following slot once the payload is in hand,
                      until the budget is spent - instead of
                      arming a transmission only after a reception.
                      Every node of a network agrees on the mode:
                      wherever a node's budget and its layout let it
                      place more than one transmission, the two put
                      them in different slots
    netid-a.conf      claim network identity A: corePanId 0x1234 and a
                      short address, which every transmitted frame
                      carries as its source. The PAN goes on air
                      nowhere, since a flood addresses no
                      destination: it selects the channel sequence
    netid-b.conf      the same switch under PAN 0x5678, so two nodes on
                      one carrier claim different networks. Without a
                      cipher the carrier is the boundary, and under
                      one the key is: two secured networks are kept
                      apart by holding keys of their own. Either
                      netid fragment overrides what an image carries
                      by default: a SHORT source derived from the
                      part, in every build, and under sec.conf a
                      non-broadcast PAN of its own
    stop.conf         stop the protocol on a cycle and start it again
                      on the same Core - about every 4.5 s on the
                      timesync node and 3.0 s on a follower by default,
                      stopped for 500 and 300 ms of it, each run a few
                      ms longer or shorter than the last so the stop
                      lands across the timeframe - printing one `stop N:`
                      line per cycle that says whether the stop left
                      the node idle, with protection off and the key
                      gone; a bench fragment for reading
                      rstx_bcast_stop() on the part, whose header says
                      how each word of the line is observed

Variants of ReadySTX rather than of this sample are snippets:
`-S rstx-phy-ieee` (IEEE 802.15.4 250K instead of Bluetooth LE 1M),
`-S rstx-debug-pins` (radio events on GPIO for a logic analyzer),
`-S rstx-timing-diag`.

`sec.conf` leaves the network key at its committed default, which is
the honest state of this tree rather than a placeholder to forget: there
is no provisioning and no rekeying, so a deployment has confidentiality
against nobody until `CONFIG_READYSTX_SECURITY_KEY` is something that is
not published. The RAL logs that at every startup.

A secured timesync node keeps nothing across a reboot: every start
begins the timeframe counter where Core's initialisation leaves it, and
the counter wraps at the end of its four octets. Each return of the
counter to a value it has taken makes the node's Core draw a new IV
seed, so its nonces repeat only where two of its draws are equal; a
frame recorded before a return still passes the check when it is
replayed in its own slot.

The flood layout belongs to the protocol rather than to the sample:
`CONFIG_READYSTX_BCAST_NSLOTS` and `_NTX` (default 12 slots, 6
transmissions per node) and `CONFIG_READYSTX_BCAST_ROF`, which
`rof.conf` above sets. A network agrees on all of it.

Everything else the sample offers - the channel, the transmit power,
the trace block size, the report period - is in `Kconfig` beside this
file, with the reasoning in each option's help text.

## Running it on a testbed

Nothing about the images is provider-specific; only the deployment and
the log collection are. A run on any testbed is this:

1. Build TWO images from this sample, same PHY, channel, power and flood
   layout: one with `ts.conf` and one without. Add `testbed.conf` to
   both, because a many-console collection drops lines under load, and
   `trace.conf` to both as well if the analysis is to report hops.
2. Deploy the timesync image to exactly ONE node and the follower image
   to every other. Which physical node is the source decides the shape
   of the network and nothing else; the protocol has no node ids.
3. Collect each node's console for the whole run, complete: the reports
   carry cumulative counters, so a missing report line costs nothing,
   while a truncated console makes a node's last report its own end of
   run. A dropped `trc` line is not free - it costs the whole block of
   timeframes it carried - which is why `testbed.conf` exists.

## What has been measured with it

Two nRF52840 DKs on a desk and 48 on a testbed: cold join, thousands
of timeframes at ratio 1.0000, cross-board slot spacing inside 31 ns
of nominal after calibration, and 47 of 47 followers joining at scale.
