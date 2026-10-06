<!--
Copyright (c) 2026 OpenSTX Foundation
SPDX-License-Identifier: Apache-2.0
-->
# ReadySTX ralprobe

A direct RAL client - no Core, no protocol - for controlled on-air
checks of the platform port:

- `RAL_Rx_Data_Available` and its trigger indexes
- a PSDU of the advertised `PHY_MAX_PSDU_LENGTH` against `PCNF1.MAXLEN`
  under `PCNF0.CRCINC`
- the receive frame deadline

The channel-switching fixture changes channel while running
(`hop.conf`), and the access-address fixture changes the Bluetooth
access address the same way (`aa-swap.conf`).

It is not scaffolding left over from bring-up. Any change to the port,
to a PHY descriptor or to a buffer margin has to re-run it.

## Build and run

A run pairs one transmitter with one receiver, both on the same PHY,
channel and frame size. The exceptions are the hop and access-address
runs below, where the two ends deliberately do not agree on a channel or
on an address.

    RSTX=<path-to-readystx>
    # Only when ReadySTX is not a manifest project of this workspace,
    # which is the ordinary case for an existing NCS checkout: without
    # it the build reaches Kconfig and fails on an undefined READYSTX.
    export ZEPHYR_EXTRA_MODULES=$RSTX
    cd <west workspace root>

    # transmitter
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe -d /tmp/rstx-ptx \
        -- -Dralprobe_EXTRA_CONF_FILE=tx.conf

    # receiver: the same application with no role fragment
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe -d /tmp/rstx-prx

Programming two boards is an operator decision: flash only the boards that
belong to ReadySTX, and name each by its J-Link serial rather than by a
console path, which moves when any other board is attached.

    nrfutil device list   # serials
    west flash -d /tmp/rstx-prx \
        --dev-id <sn-receiver>
    west flash -d /tmp/rstx-ptx \
        --dev-id <sn-transmitter>

Open the receiver's console first and leave it open: it prints one line
per frame, and the transmitter starts sending as soon as it boots.
Either order works - nothing here synchronizes - but a receiver started
second loses the frames it was not listening for, which reads like a
failure and is not.

    nrfutil device list   # console paths
    picocom -b 115200 <console-receiver>                  # or minicom, tio

A run has passed when the receiver's totals line shows `err=0`,
`ftimeout=0`, `ptimeout=0` and equal counts for the two buffers
(`tight=N/N slack=M/M`), with the trigger sets on the `rx` lines
complete and in order. The receiver scans under a window that covers
the transmitter's frames, since a frame whose PTA follows the window
ends the reception `ERROR_PTA_TIMEOUT`. The default pair should reach
that within seconds; each variant below narrows what "passed" means and
its own fragment header says so. `deadline-spent.conf` is the exception
worth stating here, because its pass criterion is inverted: its window
closes before every frame, so it must show `ptimeout` climbing with every
frame and no trigger event at all, since that is what says each reception
ended at the frame's detection.

## Console

    [00:00:00.250] <inf> ralprobe: ReadySTX ralprobe, role: receive
    [00:00:00.250] <inf> ralprobe: channel 36, psdu 16 of max 251, margin 2, buffers 18/22
    [00:00:00.250] <inf> ralprobe: phyCurrentCode 0, phyBleAccessAddress 13dd3b6b (a Bluetooth PHY)
    [00:00:00.250] <inf> ralprobe: triggers: 4 requested, 3 inside the frame, one past the PSDU
    [00:00:00.310] <inf> ralprobe: rx len=16 buf=tight trig=[0 8 15] of 4 requested, 3 inside
    [00:00:00.310] <inf> ralprobe:   totals rx=1 err=0 ftimeout=0 ptimeout=0 foreign=0 | tight=1/1 slack=0/0 | trig seen=3 missing=0 extra=0 spurious=0 disordered=0 late=0 data_bad=0 | seq d1=0 d2=0 d3=0 dother=0

The third start-up line is the one that says which port this image
bound, and it says it through the service rather than by printing a
descriptor field. `phyCurrentCode` is 0 whatever the bound PHY is, so it
identifies nothing by itself; `phyBleAccessAddress` belongs to a group
only a Bluetooth binding answers, so an image built with
`-S rstx-phy-ieee` is refused it and prints so. That separates a
Bluetooth binding from one that is not, which across the two ports this
tree ships is the whole distinction, and it is a distinction no host
suite can make: the two real port descriptors live in a file no host
suite links.

The totals line is one line however wide the terminal is, and its right
half is the verdict this sample exists for: a healthy run holds
`missing`, `extra`, `spurious`, `disordered`, `late` and `data_bad` at
zero for the whole run. Reading only `rx=` and the buffer ratios is how
a trigger defect goes unnoticed - those can be perfect while an index
arrives twice, out of order, or pointing at an octet the radio never
wrote.

The receiver alternates two PacketBuffers on purpose: one sized exactly
to the RAL's stated minimum (PSDU plus `bufferSpaceMargin`) and one four
octets larger. BOTH must receive every frame. A tight-buffer failure is
the MAXLEN defect - a register asking for octets the margin does not
fund rejects exactly the frames the buffer was sized for - not an open
question.

`trig=[...]` is what `RAL_Rx_Data_Available` delivered, in order; the
port owes one event per requested index that the frame's own length
octet admits, none after the end event, and none pointing at an octet
EasyDMA has not written.

`seq` is the far end's frame counter as this end sees it: octet 0 of
the frame, and how far it stepped since the last frame this receiver
heard. It answers the question the reception count cannot - whether the
frames NOT in that count were sent at all. A receiver hearing everything
reports `d1` and nothing else; a transmitter walking either bench
sequence below reports the sequence's own signature, because the frames
on the other channel, or the other address, were sent and not heard.
The counters always sum to one less than `rx`, since the first
reception has nothing to step from.

## Variants

    tx.conf              transmit one frame per period, each chained
                         from the end event of the last (nothing here
                         owns a timer)
    maxframe.conf        use the advertised PHY_MAX_PSDU_LENGTH instead
                         of the default 16 octets
    deadline-slack.conf  a frame_timeout that cannot be spent, so every
                         frame must complete and the deadline must
                         never fire
    deadline-spent.conf  a frame_timeout of one tick under a window
                         that closes before every frame, so every
                         reception must end ERROR_PTA_TIMEOUT at the
                         frame's detection, ahead of the deadline it
                         has spent, with no trigger event
    capture.conf         report every frame and transmit every 50 ms,
                         for a logic-analyzer capture
    hop.conf             (transmitter, on top of tx.conf) change
                         channel between frames, as a BENCH SEQUENCE
                         rather than a proposal - the simplest
                         deterministic one in the tree
    aa-swap.conf         (transmitter, on top of tx.conf) change the
                         Bluetooth access address between frames, two
                         frames per address, at the default period
    aa-near.conf         (transmitter, on top of aa-swap.conf) the same
                         at a 3 ms period
    stackprobe.conf      report the deepest each thread has been, for
                         the run that reads this application's computed
                         stack bound back. A measuring image and not a
                         deployment one: it raises every stack so a
                         peak past the shipped figure is REPORTED
                         rather than dying at the instant the reading
                         would have become interesting
    overflow-tx.conf     transmitter, on top of tx.conf: 40-octet frames
                         every 100 ms for the buffer-overrun fixture
    overflow-tx-max.conf the same at the PHY's advertised maximum
    overflow-rx.conf     receiver: a 16-octet buffer every frame overruns,
                         a frame deadline sized for between where a
                         truncated payload and the frame on air end,
                         and one record per reception with the port's
                         ADDRESS and END captures
    overflow-nodeadline.conf  control on top of overflow-rx.conf: no
                         frame deadline
    overflow-fullbuf.conf     control on top of overflow-rx.conf: a
                         buffer no frame of the PHY overruns
    overflow-band.conf        control on top of overflow-rx.conf: the
                         deadline sized for 10 us ahead of the truncated
                         END

Each fragment's own header says what a good run looks like. The PHY is
a ReadySTX snippet rather than a fragment here too: add
`-S rstx-phy-ieee` for the IEEE 802.15.4 250K PHY on both boards.

`hop.conf` breaks the pairing rule, and on purpose. It goes on the
TRANSMITTER only, on top of `tx.conf`; the receiver runs the
application unchanged and stays where it is, so it hears one channel of
the pair and not the other. It is the only ralprobe fragment that changes
channel at run time, and both images built from it do. What that buys is a witness: an attribute
that was stored but never applied, and a channel the arm failed to
program, both produce a receiver that hears
everything or nothing, and neither produces the `seq` signature the
fragment's header predicts. Add `-S rstx-debug-pins` to both boards to
capture the switch as well; the receiver's ADDRESS pin is what tells the
capture which transmissions were on its channel.

## An access address written between frames

This fixture asks the one question about `phyBleAccessAddress` no suite
can: whether a value the port accepts takes effect on the next operation
the RAL arms. On the nRF52 port that rule has a register path with two
halves. The port writes the address registers at every radio setup,
which is the wake from SLEEP, and it also writes them at the
configuration write while it is awake. The second half is the one this
fixture is for. Every operation arms on a radio the port has kept
powered since the wake and does not set up again, so nothing but the
write-time application can put a new address on air for it.

The transmitter writes the address from inside each transmission's end
event, two frames on the address the profile serves and two on
`READYSTX_PROBE_AA_SWAP_ADDRESS`, and arms the next frame right after
the write. The receiver runs the receive role unchanged on the served
address and hears two frames of every four. The two transmitter images
differ in one integer, the period, and in neither does a radio setup lie
between a write and the frame it has to reach: the port keeps the radio
powered and programmed beneath every armed operation, so the new
address reaches the air only if the port applies it at the write:

    transmitter                 fragments                          period
    near                        tx.conf;aa-swap.conf;aa-near.conf  3 ms
    control                     tx.conf;aa-swap.conf               20 ms

Both take `-S rstx-debug-pins`, whose fifth pin (P1.05 on the nRF52840
DK) is high while the RADIO block is powered. The receiver is
the receive image built above for the console, or the same image built
with `-S rstx-debug-pins` where a capture needs its ADDRESS pin.

    # 3 ms transmitter; drop aa-near.conf for the 20 ms one
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe \
        -d /tmp/rstx-aa-near -S rstx-debug-pins \
        -- '-Dralprobe_EXTRA_CONF_FILE=tx.conf;aa-swap.conf;aa-near.conf'

    # receiver, with the pins a capture reads
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe \
        -d /tmp/rstx-aa-rx -S rstx-debug-pins

The transmitter names the pair at start-up and counts the writes on its
report line:

    [00:00:00.250] <inf> ralprobe: bench sequence: access addresses 13dd3b6b and b89f3c49, 2 frames each
    [00:00:00.400] <inf> ralprobe: tx 50 frames of 16 octets (err=0) | swaps=25 swap_err=0 next on b89f3c49

What each image reads, from the receiver's `seq` counters and the
transmitter's power pin, for a port that applies the value at the write
and for one that applies it only at radio setup:

    period   applied at the write              applied only at setup
    3 ms     d1 and d3 balanced, d2 = 0;       every frame heard: d1 carries
    20 ms    power pin high throughout         the run, a lost frame is a
                                               d2 and two in a row a d3;
                                               the pin the same

Neither image is set up between frames, so each is a reading on its own
and the pair differs only in the gap. The power pin says the radio
stayed powered: a run whose pin falls between frames was set up after
all and says nothing about the write. A run is read only where the
transmitter's `err` and `swap_err` are 0, because a refused schedule is
retried one period further out. Where the steps alternate, `dother` is
the loss check as for the hop, and at 3 ms it is also the receiver
keeping up: the two frames of a pair are one period apart and it
re-arms from its own end event. Where every frame is heard the same
loss is a step of 2 and lands in `d2`, and two in a row land in `d3`,
so `d2` says the other address was heard only beside a balanced `d1`
and `d3`.

What the counters cannot see is a CONSTANT lag. An address that took
effect a fixed number of operations late would shift which two frames
of four are heard and leave the steps 1, 3, 1, 3 as they were. Where
the boundary lies is read off a capture instead: count the
transmitter's frames from its reset - its P1.01 pulses, the first after
the reset being frame 0 - and mark the ones during which the receiver's
ADDRESS pin toggled. With the rule, the heard frames are exactly those
whose number is 0 or 1 modulo 4. A lag of one operation moves them to 1
and 2.

It writes the access address only. `phyBleCrcInit` reaches the radio
through the same function and is not written here, so the checksum
half of the rule stays a reading of that function. The second address
is also a WRITTEN address on air, and no receiver of this fixture
listens on it: the receiver stays on the served address and reads the
written one only by its absence there, so how a written value is
split stays a reading. A receiver that is not ReadySTX reporting it -
a protocol analyzer - would witness it, and this fixture alone does
not. Flashing requires the operator's approval.

What makes the near arm a reading is a counterfactual beside it: the
same two images built with the access-address case of
`nrf52_port_conf_apply` not calling `nrf52_apply_ble_pair`, so that a
written address reaches the radio only at a setup. At the near period
that image hears every frame, and at the control period it hears the
pairs, like the shipped one. The patch is one deleted call and is not
part of this tree.

## A reception longer than its buffer

The overrun fixture asks where this port ends a reception whose PSDU is
longer than the receiving PacketBuffer can hold, which the RAL refuses
`ERROR_FRAME_REJECTED`. The port programs PCNF1.MAXLEN from the buffer's
room, which bounds what EasyDMA writes; what the fixture measures is
whether END then follows the truncated payload or the frame on air, and
which status a frame deadline between the two instants leaves the
reception with. The deadline is measured from `rx_max_at` and this
receiver does not know when its transmitter sends, so under the default
receive window it lies past every frame: the deadline half of the
fixture needs a window that bounds each frame's PTA, and
`overflow-rx.conf` says what a run shows without one.

    # transmitter: 40 octets, or overflow-tx-max.conf for the maximum
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe \
        -d /tmp/rstx-ovf-tx -S rstx-debug-cutoff \
        -- '-Dralprobe_EXTRA_CONF_FILE=tx.conf;overflow-tx.conf'

    # receiver; add overflow-nodeadline.conf, overflow-fullbuf.conf or overflow-band.conf
    # for a control
    west build -p \
        -b nrf52840dk/nrf52840 $RSTX/samples/ralprobe \
        -d /tmp/rstx-ovf-rx -S rstx-debug-cutoff \
        -- -Dralprobe_EXTRA_CONF_FILE=overflow-rx.conf

`rstx-debug-cutoff` supplies an alternative four-pin map on the nRF52840
DK: P1.01 is set at READY and cleared at END, P1.02 toggles at ADDRESS,
P1.03 at BCMATCH and P1.04 at DISABLED. Use it instead of
`rstx-debug-pins`; an aborted reception has no END edge, so P1.04 is the
cutoff witness.

Add `-S rstx-phy-ieee` to every image for 802.15.4. A receiver prints one
line per reception:

    overflow rx n=<count> seq=<octet 0> own=<0|1> status=<name>(<n>)
    len=<n> lenoct=<n> addr=<ticks> pta=+256 deadline=+<ticks>
    end=+<ticks>|none done=+<ticks> stored=<n> guard=ok|BAD
    trig=[<indexes>] tbad=<0|1> maxlen=14 pdustat=<n> crc=<n> |
    guard_bad=<count> tbad=<count>

(one line on the console, wrapped here; the literal values are the
Bluetooth receiver's configuration, and every placeholder is something
a run measures). Spans are radio ticks after the receiver's ADDRESS
capture. `guard` and `stored` say whether anything past the buffer was
written and how much of the frame reached RAM, and `trig` may hold only
positions the buffer stores. A logic-analyzer capture of the same
reception pairs each record with its END and DISABLED edges. Flashing
requires the operator's approval.

## What has been measured with it

9294 trigger events with none missing, extra, spurious, out of order,
late or pointing at an octet not yet in RAM; a maximal IEEE frame, a
PHR of 127, received by a buffer of the contract's size; 2649
receptions against a budget that cannot be spent beside 1950 against a
budget of one tick; and 4251 receptions of a transmitter changing channel
between every pair of frames, with no frame of the other channel heard
at all and a switch whose cost is under one percent of a 62.5 ns
sample; and an access address written from inside a transmission's end
event heard in pairs on the very next frame with no radio setup
between, where the same image without the write-time application heard
every frame.
