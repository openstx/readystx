#!/usr/bin/env python3
# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
"""The per-slot trace channel of samples/bcast, and how to read it.

One console format, one decoder: `slotview.py` beside this file draws
the picture of a finished run, and `slotlive.py` draws it from consoles
still running; both read the `trc` lines through this module.

The format description below is duplicated from the firmware
deliberately. A decoder must be able to read a console captured by a
firmware that no longer exists, so it carries the format rather than
deriving it from the build it happens to sit next to.

Line framing. A block reaches a console as one log line containing the
word `trc` followed by a space and the block in standard base64
(`A-Z a-z 0-9 + / =`). Everything else on the line is the logging
system's - a timestamp, a level, a module name - and everything else in
the console is ignored, so a decoder needs no agreement with whatever
collected it. One line carries exactly one block.

Block format, written by samples/bcast (version 1, little-endian):

    0      format version
    1      slots per record (1 to 32)
    2      records in this block
    3      flags, bit 0 = timesync node; bits 1-7 reserved, written 0
           and ignored on read, so a later firmware may define one
           without invalidating this decoder
    4-7    frame index of the first record, u32
    8-11   beacon counter of the first record, u32
    12..   per record: a counter-delta octet (255 escapes to a full
           u32), then the slot outcomes packed two per octet, low
           nibble first

`decode_block` checks the version and reads the flags without returning
them, so a consumer that needs the role reads it from the console's boot
banner, as both tools here do - which is worth knowing if a console
arrives without one.

Every record's slot area is the same width, so a decoder never guesses
where the next one starts once it has read the delta octet - which is
one octet, or five when it is the escape below. A block lost to the
collection costs its own timeframes and nothing after them.

Per-record arithmetic, all of it modulo 2^32:

  * The frame index increments by one per record from the header's
    value. It counts the FRAMES the node has completed since the
    protocol started, so it is monotonic and LOCAL: two nodes' indexes
    are not comparable, and their beacon counters are. A frame is one
    network timeframe for a node on the grid and a whole scan cycle -
    a discovery window plus the step that slides the scan grid - for
    one that is not, so an index is not a timeframe count across a
    stretch of scanning.
  * The beacon counter accumulates the delta octet. The first record of
    a block carries delta 0, so it restates the header's counter; a
    delta of 255 is not a delta but an escape, and the four octets
    after it are the counter itself. What a still counter means depends
    on the role in the header's flags: on a follower it is a timeframe
    that brought no reception, and on the timesync node, whose counter
    is its own beacon sequence, a beacon whose transmission did not
    conclude.
  * A slot outcome is one nibble, and the slot area is
    `ceil(nslots / 2)` octets: two outcomes per octet, low nibble first,
    with the unused high nibble of the last octet written 0 when
    `nslots` is odd. The codes are the OUTCOMES table below, appended to
    and never renumbered, because a stored console carries numbers
    rather than names; a nibble this decoder does not know is not a
    corrupt block and reads as its number.

Consoles older than SCAN_STALE_CODE. A firmware that predates code 12
wrote a scan window whose frame the node declined as RD (STALE_CODE),
the code of a declined reception in a flood slot, which a reader placing
records on the network's clock would take for a timeframe. `decode_block`
reads such a console as the firmware that writes code 12 would have
written it, by `reading()`, and the record says which it was: a scan
window's record is one slot, the rest of the layout's width written
idle, while a flood frame whose slot 0 declined a reception never ends
there - the node has spent none of its transmission budget, so the flood
requests slot 1 and the record carries what that slot did, or X where
the request was refused, and a stop drops the frame unrecorded. So with
two or more slots per record, RD followed by idle slots alone is a
declined scan window and reads SD; RD followed by anything else is a
flood frame and stays RD. With one slot per record the record is the
code alone and nothing in it, its block or its console tells the two
apart, since a console names no firmware: such a record is read as
written and `undecidable()` says so, and the tools count it apart and
place it nowhere - a flood frame a current firmware recorded at one
slot per record included, which is what a console naming no firmware
costs.

Corruption. A block that does not parse - shorter than its own header,
a wrong version, an impossible slot count, or an end reached inside a
record - is dropped whole and counted, never half-decoded into records
that would look real.

The two golden vectors that pin all of this are in `selftest()`, which
`slotview.py --selftest` runs: hand-built octets in the format above
rather than a capture, so they check a decoder against the FORMAT and a
reimplementation can check itself against them without a board. Only a
console from a real image checks a decoder against the encoder, and two
blocks of real consoles, one older than SCAN_STALE_CODE and one that
writes it, hold `reading()` to what the two firmwares put on a console.
"""

import base64
import re
import struct

TRACE_VERSION = 1
HDR = 12

# enum rstx_bcast_slot (protocols/bcast/bcast.h). Codes are stable and
# appended to, never renumbered, because a stored console carries the
# numbers and not the names. The colour belongs to the name it colours,
# so the whole vocabulary stays in one table even though only the
# picture paints with it.
OUTCOMES = [
    # code, short label, long name, colour
    (0, "",   "idle",                       "#f4f4f4"),
    (1, "T",  "transmitted",                "#3b7dd8"),
    (2, "R",  "received",                   "#2e9e4f"),
    (3, "RS", "received and synchronized",  "#1d6b33"),
    (4, "L",  "listened, nothing arrived",  "#b9b9b9"),
    (5, "E",  "reception failed",           "#d23b3b"),
    (6, "TE", "transmission failed",        "#8c2020"),
    (7, "X",  "refused at intake",          "#e08a1e"),
    (8, "S",  "scan window, nothing",       "#d6d6d6"),
    (9, "SS", "scan window, joined",        "#15803d"),
    (10, "RD", "received, declined as stale", "#a855f7"),
    (11, "SR", "scan window, not joined",     "#e879a6"),
    (12, "SD", "scan window, declined",       "#c4b5fd"),
]

# The flood receptions. A hop count reads these alone: a scan window is
# the whole of its record, so its slot index is not a distance, and a
# declined reception (STALE_CODE) did not put this node on the grid the
# frame came from.
RX_CODES = (2, 3)
# A reception in a flood slot this node declined as a synchronization
# source, so the node did not go on from it and did not relay it: its
# payload is not the protocol's length, Core refused the sync it was
# offered to, or, on a run that protects its frames, the counter that sync
# set left no room for the next flood timeframe. A scan window's declined
# frame is SCAN_STALE_CODE instead.
# It is a reception for the purpose of saying the radio heard something
# and NOT one for the purpose of saying the node is on the network.
STALE_CODE = 10
# The scan window that caught a frame, offered it to Core as a
# synchronization source and joined on it, so its counter is the beacon
# it heard. `received` below reads it as the node present for that
# timeframe.
JOIN_CODE = 9
# The scan window that caught a frame and did not join on it: Core
# refused the synchronization, and the node stays scanning; or it refused
# the map that follows it, and the run ends; or the counter the
# synchronization set left no room for the timeframe a join would open on
# a run that protects its frames, and the node terminates at its next
# opening. Either way the record carries the counter the node already
# held.
# Like SCAN_IDLE_CODE it is a scan cycle rather than a network timeframe.
SCAN_REFUSED_CODE = 11
# The scan window that caught a frame the node declined as not one of the
# protocol's, its payload of another length. The
# node did not join and stays scanning, and the record carries the
# counter it already held. Like SCAN_IDLE_CODE it is a scan cycle rather
# than a network timeframe. A console older than this code wrote it as
# STALE_CODE, and `reading()` restores it.
SCAN_STALE_CODE = 12
# The discovery window that heard nothing. It, SCAN_REFUSED_CODE and
# SCAN_STALE_CODE are the record kinds that are not a network timeframe: a scanning node's
# cycle is a timeframe plus the scan step that slides its discovery grid,
# so counting these as timeframes puts every record beside them further
# from the truth than the last. The window a node joined in is JOIN_CODE,
# and its counter is the beacon that places it exactly.
SCAN_IDLE_CODE = 8

RE_TRC = re.compile(r"\btrc ([A-Za-z0-9+/=]+)")


def reading(slots):
    """A record as a firmware that writes SCAN_STALE_CODE would have
    written it.

    A firmware older than code 12 wrote a declined scan window as
    STALE_CODE in slot 0. With two or more slots per record that record
    is recognised by the rest of it being idle, which no flood frame's
    is where slot 0 declined a reception: the node transmitted nothing
    in slot 0, so none of its budget of at least one transmission is
    spent, the flood requests slot 1 and the record carries its outcome
    or the refusal of its request, and a stop drops an incomplete frame
    rather than recording it. Every other record is returned as it was
    written, a one-slot record included (`undecidable`).
    """
    if len(slots) >= 2 and slots[0] == STALE_CODE and not any(slots[1:]):
        return bytes([SCAN_STALE_CODE]) + slots[1:]
    return slots


def undecidable(slots):
    """Whether a record may be a declined scan window or a flood frame
    whose one reception was declined, and nothing says which.

    Only at one slot per record: there a firmware older than
    SCAN_STALE_CODE wrote both as STALE_CODE alone, and a console does not
    say which firmware wrote it. Such a record is not placed on the
    network's clock, as a scan window is not, and is not counted as a
    scan window either: a reader counts it apart. A current firmware's
    one-slot record of a declined flood reception is among them, since
    nothing in a console says which firmware wrote it.
    """
    return len(slots) == 1 and slots[0] == STALE_CODE


def first_rx_slot(slots):
    """The slot a record first received in, or None for a timeframe with
    no flood reception in it.

    A flood relays in slot k+1 what it received in slot k, so this is a
    hop count: how many retransmissions away from the timesync node the
    record was taken. Scanned with bytes.find rather than a Python loop
    because a 48-node half-hour run is some 2.8 million records.
    """
    hits = [i for i in (slots.find(c) for c in RX_CODES) if i >= 0]
    return min(hits) if hits else None


def received(slots):
    """Whether the node was on the network for this record: a flood
    reception in it, or the scan window it joined in.

    A scan window that caught a frame and did not join (SR, SD) is not:
    the radio heard something, and the node stayed off the grid. The
    complement is what a loss figure counts: a timeframe the network ran
    and this node was not present for.
    """
    return first_rx_slot(slots) is not None or slots.find(JOIN_CODE) >= 0


def decode_block(blob):
    """One base64-decoded block -> [(index, counter, [outcome per slot])].

    Each record's outcomes are returned through `reading()`, so a console
    older than SCAN_STALE_CODE reads as a current one.

    Raises ValueError on anything it cannot read: a truncated or
    corrupted block is dropped with a count rather than half-decoded
    into records that would look real.
    """
    if len(blob) < HDR:
        raise ValueError("shorter than a header")
    version, nslots, count, _flags = blob[0], blob[1], blob[2], blob[3]
    if version != TRACE_VERSION:
        raise ValueError("format version %d, this decoder reads %d"
                         % (version, TRACE_VERSION))
    if not 1 <= nslots <= 32:
        raise ValueError("slots per record %d" % nslots)
    index, counter = struct.unpack_from("<II", blob, 4)
    width = (nslots + 1) // 2
    out = []
    pos = HDR
    for _ in range(count):
        if pos >= len(blob):
            raise ValueError("block ends inside record %d" % len(out))
        delta = blob[pos]
        pos += 1
        if delta == 255:
            if pos + 4 > len(blob):
                raise ValueError("block ends inside a counter escape")
            counter = struct.unpack_from("<I", blob, pos)[0]
            pos += 4
        else:
            # The firmware writes 0 for a block's first record, so this
            # is the header's counter unchanged. Applied unconditionally
            # rather than special-cased, so decoder and encoder agree by
            # construction instead of by agreement.
            counter = (counter + delta) & 0xFFFFFFFF
        if pos + width > len(blob):
            raise ValueError("block ends inside the slots of record %d"
                             % len(out))
        slots = bytearray()
        for i in range(width):
            octet = blob[pos + i]
            slots.append(octet & 0x0F)
            if len(slots) < nslots:
                slots.append((octet >> 4) & 0x0F)
        pos += width
        # bytes, not a list of ints: a 48-node half-hour run decodes to
        # some 2.8 million records, where the difference is hundreds of
        # megabytes.
        out.append((index, counter, reading(bytes(slots[:nslots]))))
        index = (index + 1) & 0xFFFFFFFF
    return out


def trace_blocks(text):
    """Yield each `trc` block of a console as its decoded records.

    Yields None for a block that cannot be read, so a caller counts what
    the collection cost it instead of silently skipping it: an
    unreadable block is missing timeframes, and missing timeframes are
    exactly the ones a loss figure is about.
    """
    for m in RE_TRC.finditer(text):
        try:
            yield decode_block(base64.b64decode(m.group(1), validate=True))
        except Exception:                         # noqa: BLE001
            yield None


def selftest():
    """Round-trip the block format against hand-built octets.

    The vectors are written the way the firmware writes them, so this
    checks the decoder against the FORMAT. It cannot check the decoder
    against the encoder - only a console from a real image does that,
    which is why the tools print what they decoded rather than assuming.
    """
    # Two records, 6 slots: a scan window that joined, then a flood
    # frame that received in slot 0 and relayed in slot 1.
    body = struct.pack("<BBBB", TRACE_VERSION, 6, 2, 0)
    body += struct.pack("<II", 41, 1000)
    body += bytes([0])                       # first record, delta unused
    body += bytes([9, 0, 0])                 # SS, then idle
    body += bytes([1])                       # counter +1
    body += bytes([3 | (1 << 4), 4 | (4 << 4), 4 | (4 << 4)])
    got = decode_block(body)
    assert got == [
        (41, 1000, bytes([9, 0, 0, 0, 0, 0])),
        (42, 1001, bytes([3, 1, 4, 4, 4, 4])),
    ], got

    # The counter escape carries an absolute value, which is what a
    # rejoin after a long silence needs.
    esc = struct.pack("<BBBB", TRACE_VERSION, 2, 2, 1)
    esc += struct.pack("<II", 7, 5)
    esc += bytes([0, 1 | (1 << 4)])
    esc += bytes([255]) + struct.pack("<I", 900) + bytes([2 | (2 << 4)])
    assert decode_block(esc) == [(7, 5, bytes([1, 1])),
                                 (8, 900, bytes([2, 2]))]

    for bad, why in ((b"", "empty"),
                     (struct.pack("<BBBB", 99, 6, 1, 0) + b"\0" * 12,
                      "version"),
                     (struct.pack("<BBBB", TRACE_VERSION, 6, 4, 0) +
                      struct.pack("<II", 0, 0) + b"\0", "truncated")):
        try:
            decode_block(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted a %s block" % why)

    # A console carries blocks among ordinary lines, and an unreadable
    # one is reported rather than skipped.
    console = ("[00:00:01.000,000] <inf> bcast_sample: trc %s\n"
               "[00:00:02.000,000] <inf> bcast_sample: rx beacon 7\n"
               "[00:00:03.000,000] <inf> bcast_sample: trc AAAA\n"
               % base64.b64encode(body).decode())
    assert [b is None for b in trace_blocks(console)] == [False, True]

    # A hop is the first FLOOD reception; a scan window is a whole
    # timeframe and its slot index is not a distance, so it has no hop
    # and still counts as a timeframe the node was present for.
    assert first_rx_slot(bytes([4, 4, 2, 1, 4, 3])) == 2
    assert first_rx_slot(bytes([4, 3, 2])) == 1        # RS counts, and first
    assert first_rx_slot(bytes([1, 4, 4])) is None
    assert first_rx_slot(bytes([9, 0, 0])) is None
    assert received(bytes([9, 0, 0]))
    assert not received(bytes([8, 0, 0]))
    assert not received(bytes([11, 0, 0]))       # a refused sync: no join
    assert not received(bytes([12, 0, 0]))       # a declined frame: no join
    assert first_rx_slot(bytes([12, 0, 0])) is None
    # Every code the firmware writes has a label; 12 is the last.
    assert [c for c, *_ in OUTCOMES] == list(range(13))
    assert not received(bytes([4, 1, 4, 1]))

    # A console written before SCAN_STALE_CODE existed. Two boards, a
    # follower of that firmware and a timesync node whose payload was one
    # octet short, so the follower declined every frame it caught: the
    # block below is that follower's first, 25 records of 12 slots, every
    # window that caught a frame written RD in slot 0 and idle after it,
    # one that caught nothing written S. The same pair with a follower
    # that writes SCAN_STALE_CODE wrote the second block. The old one
    # reads like the new one: each declined window is a scan window, and
    # none is a flood frame whose first reception was declined.
    old = decode_block(base64.b64decode(
        "AQwZAAAAAAAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAAAACgAA"
        "AAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAA"
        "AAAKAAAAAAAACgAAAAAAAAgAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAAAA"
        "CgAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAA=="))
    new = decode_block(base64.b64decode(
        "AQwZAAAAAAAAAAAAAAwAAAAAAAAMAAAAAAAADAAAAAAAAAwAAAAAAAAMAAAAAAAACAAA"
        "AAAAAAwAAAAAAAAMAAAAAAAADAAAAAAAAAwAAAAAAAAMAAAAAAAADAAAAAAAAAwAAAAA"
        "AAAMAAAAAAAADAAAAAAAAAwAAAAAAAAMAAAAAAAADAAAAAAAAAwAAAAAAAAMAAAAAAAA"
        "DAAAAAAAAAwAAAAAAAAMAAAAAAAADAAAAAAAAAwAAAAAAA=="))
    assert [s[0] for _i, _c, s in old] == \
        [SCAN_STALE_CODE] * 15 + [SCAN_IDLE_CODE] + [SCAN_STALE_CODE] * 9, old
    assert {s for _i, _c, s in old} == {s for _i, _c, s in new}, (old, new)
    # A flood frame never ends idle after its first slot: in it, as in
    # every real record, a declined reception in slot 0 is followed by
    # what slot 1 did, and it stays RD.
    assert reading(bytes([10, 4, 4, 1])) == bytes([10, 4, 4, 1])
    assert reading(bytes([10, 7, 0, 0])) == bytes([10, 7, 0, 0])
    assert reading(bytes([10, 0, 0, 0])) == bytes([12, 0, 0, 0])
    # At one slot per record nothing tells the two apart: the record is
    # read as it was written and said to be undecidable.
    assert reading(bytes([10])) == bytes([10]) and undecidable(bytes([10]))
    assert not undecidable(bytes([12])) and \
        not undecidable(bytes([10, 4])) and not undecidable(bytes([4]))


if __name__ == "__main__":
    # Runnable on its own so the decoder can be checked without either
    # tool and without a run: `python3 rstx_trace.py`.
    selftest()
    print("rstx_trace selftest ok")
