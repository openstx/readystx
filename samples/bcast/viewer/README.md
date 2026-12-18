<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# The bcast slot viewer

A picture of a bcast network, slot by slot: one row per node, one column per action slot, the slots of each timeframe grouped and the timeframes running left to right. Each cell says what that node did with that slot. The report lines a node prints say how much it received; this says in which slot, which is the same as how many relays away from the timesync node it is, and it describes the timeframes in which nothing arrived as well.

It reads the `trc` lines an image built with `trace.conf` prints beside its ordinary console. Two programs draw the same page:

    slotview.py    a finished run: console logs in, one HTML file out
    slotlive.py    a running network: reads the boards' consoles and
                   serves the page on http://127.0.0.1:8115/

Both are Python 3 and its standard library, nothing else to install. `slotlive.py` reads serial ports and needs Linux; nrfutil is used only to find a board's port from its J-Link serial, and a console named by its port path never needs it. The page loads nothing from the network: the static page carries its data, and the live page asks `slotlive.py` for its own.

## Building trace images

`trace.conf` is a fragment of the sample like any other: add it to every image whose slots you want to see. `$RSTX` below is where this repository is checked out, built from a west workspace as the sample's README describes:

    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-ts \
        -- -Dbcast_EXTRA_CONF_FILE="ts.conf;trace.conf"
    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo \
        -- -Dbcast_EXTRA_CONF_FILE=trace.conf

A traced node floods with an untraced one, so a network may trace some of its nodes and not others; a node that prints no `trc` line simply has no row. The sample's README (`../README.md`) has the build in full, and `trace.conf` says what the trace costs.

## Reading the page

A cell's letter is the outcome of that slot:

    T     transmitted
    R     received
    RS    received and synchronized to it
    L     listened, nothing arrived
    E     reception failed
    TE    transmission failed
    X     the action was refused when it was requested, so the slot
          was skipped
    S     scan window, nothing heard
    SS    scan window in which the node joined
    SR    scan window that caught a frame of the network and did not
          join on it: the synchronization was refused, or, on a
          protected network, the timeframe counter it set is too
          close to its end to follow
    SD    scan window that caught a frame the node declined (its
          payload is shorter than the network's), so the node did
          not join
    RD    received, declined as stale: heard, but not used as a
          synchronization source (its payload is shorter than the
          network's, the synchronization was refused, or, on a
          protected network, the timeframe counter it set is too
          close to its end to follow)
    (blank)  an idle slot the node recorded
    .        no record for this node in this timeframe

The legend at the top of the page carries the same list with the colours, and hovering a cell names its node, timeframe and slot.

A flood relays in slot k+1 what a node received in slot k, so the slot in which a node usually first receives is its distance from the timesync node, in relays. The page shows it beside each row (`h0` for a node that hears the beacon itself, `h1`, `h2`, ...) and orders the rows by it; `order` switches to node order, the checkboxes on the left hide rows, and the slider, the arrows and `Timeframes shown` move and widen the window. `first join` jumps to the first timeframe in which any node joined.

A row starts at the node's first reception: that is what places its records on the network's clock, the beacon counter the timesync node sends. A node that has heard nothing yet has no row, and scan windows in which the node did not join (`S`, `SR`, `SD`) are counted rather than drawn, since a scan cycle is longer than a timeframe.

A console from a firmware older than `SD` wrote a declined scan window as `RD` in its first slot, and is read as a current one: a scan window records one slot and leaves the rest of the timeframe's slots blank, while a flood timeframe that declined a reception in its first slot always records what its second slot did, so `RD` with nothing after it reads as `SD`. With one slot per timeframe nothing tells the two apart, and such a record is counted as undecidable rather than drawn.

The header line describes the run:

    3 nodes, 600 timeframes, flood 12/6, channel 36,
    tx power at most ts 0 dBm, fo1 0 dBm, fo2 -8 dBm

that is, the nodes drawn, the timeframes in the window, the flood layout (slots per timeframe / transmissions per node), the channel, and the transmit power. The power is read from each node's boot line, `tx power N dBm (upper bound)`, and it is the configured upper bound, not a measurement: the radio transmits at the part's highest power level not above it. Where every node reported the same value the header names it once; otherwise it names each node's, and `?` for a node whose boot line was not in its console.

## A finished run

    python3 slotview.py <console logs, a directory of them, or a zip> \
        -o run.html

One console per file. A node's name on the page is the number ending its file name (`log_7.txt`, `node-7.log`), or the file name itself; two consoles that come out with the same name are refused, since the page could not tell them apart. A run is long, so 600 timeframes are drawn from just before the first node joins; `--from` and `--count` move and size that window, and what is left out is reported.

The two consoles in `fixtures/` are a two-board desk run, a timesync node and its follower, and show what a run looks like:

    python3 slotview.py fixtures/desk-pair-*.log -o run.html

## A running network

    python3 slotlive.py ts=<serial> fo1=<serial> fo2=<serial>
    python3 slotlive.py ts=/dev/ttyACM0 fo1=/dev/ttyACM1

then open http://127.0.0.1:8115/. Each argument is one board's console, named by its J-Link serial (its port is asked of nrfutil, and asked again whenever the port goes away) or by its port path, optionally with a label, `LABEL=CONSOLE`, which is the row's name on the page. Any number of boards can be watched, nRF52840 and nRF52832 alike. The page asks for new data once a second; while `follow` is ticked it keeps the newest timeframes in view, and moving the window unticks it.

Beside the slots, the header says how each console is being heard: `live`, `no trace yet`, `silent` until it has said anything, `quiet N s` when it has said nothing for `--quiet` seconds (default 3), and `port lost` when its port has gone; it is then reopened. A node that restarts - its boot banner again, its frame numbering starting over, or the beacon counter going back because the timesync node restarted - starts its row afresh, and the restarts are counted. A port another program is already reading is refused rather than shared, because two readers of one port each get half of its lines.

    --record DIR    also append each console to DIR/<label>.log, which
                    slotview.py draws afterwards (one run per directory)
    --count N       timeframes kept per node and shown (default 600)
    --bind ADDR     serve on another address than 127.0.0.1, which makes
                    the page reachable from other machines
    --port N        serve on another port than 8115

## A desk demonstration

Program one board with the timesync image and every other one with a follower image, all with `trace.conf`, start `slotlive.py` with their serials or ports, and open the page. Resetting a follower (`nrfutil device reset --serial-number <serial>`) shows its restart and its rejoin; resetting the timesync node restarts the network's counter, and every row starts afresh.

On a desk every board hears every other at nearly the same strength, and that matters to a flood. Followers relay the same frame in the same slot, so where two of them reach the timesync node equally strong it may decode neither: the followers' rows look whole while the timesync node's shows listens (`L`) where its receptions should be. Give the followers transmit powers a few dB apart and the strongest relay gets through. The power is `CONFIG_READYSTX_SAMPLE_TX_POWER`, set in a fragment of the follower's own, for example a file `fo-8.conf` holding `CONFIG_READYSTX_SAMPLE_TX_POWER=-8`:

    west build -p -b nrf52840dk/nrf52840 $RSTX/samples/bcast -d /tmp/rstx-fo2 \
        -- -Dbcast_EXTRA_CONF_FILE="trace.conf;/path/to/fo-8.conf"

A desk of five might run the timesync node and two followers at 0 dBm and the other two followers at -8 and -16 dBm; the header line then lists each node's power.

## Self-tests

    python3 slotview.py --selftest      # the decoder and the placement
    python3 slotlive.py --selftest      # all of the above, the console
                                        # code, and the live reader and
                                        # its server, over pseudo-terminals
    python3 consoleport.py --selftest   # the console code alone

None of them needs a board. The live self-test replays the two consoles in `fixtures/` through pseudo-terminals - a board reset mid-line, a restart without its banner, a port vanishing and coming back, a port another process holds - and holds what it decodes to what `slotview.py` decodes from the same files.

## The files

    rstx_trace.py    the trace's block format and its decoder
    slotview.py      the page, and the placement of records on the
                     network's clock
    slotlive.py      the live reader and its HTTP server
    consoleport.py   finding a board's console port and opening it
    fixtures/        two recorded consoles of one desk run
