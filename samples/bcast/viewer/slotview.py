#!/usr/bin/env python3
# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
"""Render a readystx bcast run as a per-slot picture of the whole network.

    python3 slotview.py <console logs, a directory or a zip> -o run.html

A node's report lines answer how much it received. This answers where in the timeframe it received, which is the
same question as how far from the timesync node it is, and what it did
with every other slot. It reads the `trc` lines that an image built with
samples/bcast/trace.conf emits, and writes ONE self-contained HTML file:
no server, no packages, nothing fetched when it is opened. `--selftest`
checks the decoder against the block format; nothing in this repository
exercises the page's own controls, so a change to its script is checked
by opening the page.

Input is a zip of console logs (a testbed's job archive), a directory
of console logs, or single log files. Everything else in a console is ignored, so a log with no
trace in it simply contributes a node with no records - and the tool
says so rather than rendering an empty page.

The block format and its decoder are in rstx_trace.py beside this file,
and slotlive.py draws the same page from the consoles of boards still
running, served live.
"""

import argparse
import glob
import json
import os
import re
import sys
import zipfile

# Siblings are imported from this file's own directory, which `python3 -I`
# leaves off the path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rstx_trace import (OUTCOMES, RX_CODES, SCAN_IDLE_CODE,  # noqa: E402
                        SCAN_REFUSED_CODE, SCAN_STALE_CODE, selftest,
                        trace_blocks, undecidable)


def scan_idle(slots):
    """A discovery window the node did not join in: one that heard
    nothing (rstx_trace.SCAN_IDLE_CODE), one whose synchronization was
    refused (rstx_trace.SCAN_REFUSED_CODE), or one whose frame the node
    declined (rstx_trace.SCAN_STALE_CODE); the last two carry the counter
    the node already held.

    Slot 0 is the whole record for a scanning node: a scan window is one
    allocated slot and the rest of the record is idle.
    """
    return bool(slots) and slots[0] in (SCAN_IDLE_CODE, SCAN_REFUSED_CODE,
                                        SCAN_STALE_CODE)

RE_ANSI = re.compile(r"\x1b\[[0-9;]*[mDJ]")
# A testbed archive names a console log_<node>.txt; a file captured by
# hand is named by whoever captured it, so a trailing number is taken as
# the node too. Without one the file name IS the label, which is honest
# about not knowing rather than numbering the nodes by accident.
RE_LOGNAME = re.compile(r"(?:log_?|[-_])(\d+)\.(?:txt|log)$")
# Case-insensitive: the banner is "ReadySTX bcast", and a console from an
# older image spells it in lower case.
RE_ROLE = re.compile(r"readystx bcast, role: (\w+)", re.I)
# What an image built without the protocol's diagnostics
# (CONFIG_READYSTX_BCAST_DIAG) prints where a bench image prints its
# counters; such an image has no trace to give.
NO_DIAG = "diagnostics not built"
RE_CHANNEL = re.compile(r"channel (\d+)")
# The phyTxPower a node wrote, which is an upper bound and not the power
# itself: the radio transmits at the part's highest TXPOWER level not
# above it, so it is reported as "at most". The sample logs "tx power N
# dBm (upper bound)"; this reads that and the plain form a console of an
# older image carries.
RE_POWER = re.compile(r"tx power (-?\d+) dBm")
RE_FLOOD = re.compile(r"flood: (\d+) slots, (\d+) tx per node")
RE_TRACECFG = re.compile(r"trace v(\d+): (\d+) slots per record")
# A run that terminated early on a command Core refused: the sample's
# "terminated early (command refused); starting again", an older image's
# line naming no cause, and the "STALLED after N rearms" an older image
# printed for a node that stopped scheduling, which the committed consoles
# carry. "terminated early (budget spent)" is the end of an interval whose
# last flood spent its budget with actions left, and is not flagged.
RE_EARLY = re.compile(r"terminated early(?: \(command refused\))?; starting again|"
                      r"STALLED after \d+ rearms")


def die(msg):
    sys.exit("slotview: " + msg)


class Node:
    """One console: its configuration, its trace, and what it lacked."""

    def __init__(self, name):
        self.name = name
        m = RE_LOGNAME.search(os.path.basename(name))
        self.node = m.group(1) if m else os.path.basename(name)
        self.role = None
        self.channel = self.power = self.flood = None
        self.trace_slots = None
        self.by_index = []      # (index, counter, slots) in log order
        self.blocks = 0
        self.bad_blocks = 0
        self.ended_early = False
        # An image built without the protocol's diagnostics, which has
        # no trace to give.
        self.nodiag = False

    def hop(self):
        """The slot this node usually receives in, which is its distance.

        A flood relays what it received in slot k during slot k+1, so
        the slot a node FIRST hears is how many retransmissions away it
        is from the timesync node - a hop count, measured rather than
        assumed from a floor plan. Taken as the mode over the run,
        because a node at the edge of two hops takes whichever arrives.
        None for a node that never receives, and for the timesync node
        the answer is its own beacon rather than a distance.
        """
        seen = {}
        for _index, _counter, slots in self.by_index:
            first = next((i for i, v in enumerate(slots) if v in RX_CODES),
                         None)
            if first is not None:
                seen[first] = seen.get(first, 0) + 1
        if not seen:
            return None
        return max(seen, key=lambda k: seen[k])

    def timeframes(self):
        """Records keyed by the network's timeframe, not by the node's.

        The beacon counter is the only network-wide clock, and a node
        that receives nothing holds its last one - so keying on the
        counter alone would collapse exactly the missed timeframes,
        which are the ones worth looking at. The node's own frame index
        advances once per frame whether or not it heard anything, and on
        the grid a frame is one timeframe, so there index and counter
        advance together and one anchor converts between them.

        The anchor is the first record whose counter is FRESH - the
        first that changed, which is a reception - and every record kept
        is placed at its own distance from it. A node that never
        received has no anchor and no timeframe, and reports none rather
        than a made-up one.

        One record kind is dropped rather than placed: a discovery
        window the node did NOT join in, whether it heard nothing, its
        synchronization was refused or it declined the frame. A scanning node's cycle is a
        timeframe plus the scan step that slides its discovery grid,
        so such a record is not a network timeframe and
        counting it as one puts every record beside it further from the
        truth than the last. The window a node JOINED in is kept - its
        counter is the beacon it heard, which places it exactly - and
        so is every flood frame, which is one timeframe whether or not
        anything arrived in it. What the dropped ones say is how many
        windows a node opened before it joined, which the caller
        reports as a count. A record that may be either - a declined
        reception at one slot per record, from a firmware older than
        SCAN_STALE_CODE (rstx_trace.undecidable) - is dropped too and
        counted apart.
        """
        anchor = None
        prev = None
        for index, counter, _slots in self.by_index:
            if prev is not None and counter != prev:
                anchor = (index, counter)
                break
            prev = counter
        if anchor is None:
            return {}
        i0, e0 = anchor
        return {e0 + (index - i0): slots
                for index, _counter, slots in self.by_index
                if not scan_idle(slots) and not undecidable(slots)}

    def scan_idle_records(self):
        """Discovery windows this node opened and did not join in.

        The records timeframes() drops, counted so the page can say so.
        """
        return sum(1 for _i, _c, slots in self.by_index if scan_idle(slots))

    def undecidable_records(self):
        """Records that may be a scan window or a flood frame, which
        timeframes() drops and the page reports as a count."""
        return sum(1 for _i, _c, slots in self.by_index
                   if undecidable(slots))

    def feed(self, text):
        for line in text.splitlines():
            if NO_DIAG in line:
                self.nodiag = True
            m = RE_ROLE.search(line)
            if m:
                self.role = m.group(1)
            m = RE_FLOOD.search(line)
            if m:
                self.flood = (int(m.group(1)), int(m.group(2)))
            m = RE_TRACECFG.search(line)
            if m:
                self.trace_slots = int(m.group(2))
            if self.role is not None:
                m = RE_CHANNEL.search(line)
                if m and self.channel is None:
                    self.channel = int(m.group(1))
                m = RE_POWER.search(line)
                if m:
                    self.power = int(m.group(1))
            if RE_EARLY.search(line):
                self.ended_early = True

        for records in trace_blocks(text):
            self.blocks += 1
            if records is None:
                self.bad_blocks += 1
            else:
                self.by_index.extend(records)


# What a console file is called, in a directory or a zip.
CONSOLE_EXT = (".txt", ".log")


def read_inputs(paths):
    """Read every console in every input, or say which one it could not.

    A path that has moved and an archive that is damaged are the common
    ways this is called wrongly, and they are the reader's mistake rather
    than the tool's, so they end in the one-line `slotview:` diagnostic
    every other failure here uses. A console is a `.txt` file (a
    testbed's) or a `.log` file (what `slotlive.py --record` writes), in
    a directory or a zip. A directory with no console in it is not an
    error here: it reaches the no-consoles refusal below, which
    says more.
    """
    nodes = []
    for path in paths:
        try:
            if os.path.isdir(path):
                members = sorted(m for ext in CONSOLE_EXT for m in
                                 glob.glob(os.path.join(path, "*" + ext)))
                for member in members:
                    n = Node(member)
                    with open(member, errors="replace") as f:
                        n.feed(RE_ANSI.sub("", f.read()))
                    nodes.append(n)
            elif zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as zf:
                    for member in sorted(zf.namelist()):
                        if not member.endswith(CONSOLE_EXT):
                            continue
                        n = Node(member)
                        n.feed(RE_ANSI.sub(
                            "", zf.read(member).decode("utf-8", "replace")))
                        nodes.append(n)
            else:
                n = Node(path)
                with open(path, errors="replace") as f:
                    n.feed(RE_ANSI.sub("", f.read()))
                nodes.append(n)
        except (OSError, zipfile.BadZipFile) as exc:
            die("cannot read %s: %s"
                % (path, getattr(exc, "strerror", None) or exc))
    return [n for n in nodes if n.role or n.by_index]


def node_key(n):
    return (int(n.node) if n.node.isdigit() else 1 << 30, n.name)


def timeframes_selftest():
    """Check the placement rule, which the decoder's selftest cannot.

    rstx_trace.selftest() checks the block FORMAT. What places a record
    on the network's clock lives here, and so does its one non-obvious
    rule: a discovery window the node did not join in is not a network
    timeframe.
    """
    def node(records):
        n = Node("t")
        n.by_index = [(i, c, bytes(s)) for i, (c, s) in enumerate(records)]
        return n

    # A follower: two windows that heard nothing, the window it joined
    # in (counter 14), then two flood frames. The join and the floods
    # are placed at 14, 15, 16; the two empty windows are not placed at
    # all, because they are not timeframes.
    fl = node([(0, [8, 0, 0]), (0, [8, 0, 0]), (14, [9, 0, 0]),
               (15, [3, 1, 4]), (16, [4, 4, 4])])
    assert sorted(fl.timeframes()) == [14, 15, 16], sorted(fl.timeframes())
    assert fl.scan_idle_records() == 2

    # A window whose sync was refused is a scan cycle too, carrying the
    # counter the node already held: counted, not placed.
    sr = node([(0, [8, 0, 0]), (0, [11, 0, 0]), (14, [9, 0, 0]),
               (15, [3, 1, 4])])
    assert sorted(sr.timeframes()) == [14, 15], sorted(sr.timeframes())
    assert sr.scan_idle_records() == 2

    # So is a window whose frame the node declined (a payload of
    # another length).
    sd = node([(0, [12, 0, 0]), (0, [8, 0, 0]), (14, [9, 0, 0]),
               (15, [3, 1, 4])])
    assert sorted(sd.timeframes()) == [14, 15], sorted(sd.timeframes())
    assert sd.scan_idle_records() == 2

    # A node that joined in its FIRST window keeps that window: its
    # counter is the beacon it heard, so the record before the anchor is
    # placed exactly rather than dropped.
    j = node([(14, [9, 0, 0]), (15, [3, 1, 4])])
    assert sorted(j.timeframes()) == [14, 15], sorted(j.timeframes())
    assert j.scan_idle_records() == 0

    # A timesync node never scans, so every record it makes is a
    # timeframe - including the ones it spent beaconing into an empty
    # room before anything answered.
    ts = node([(7, [1, 4, 4]), (8, [1, 4, 4]), (9, [1, 2, 1])])
    assert sorted(ts.timeframes()) == [7, 8, 9], sorted(ts.timeframes())
    assert ts.scan_idle_records() == 0

    # A node that never received has no anchor and reports none.
    assert node([(0, [8, 0, 0]), (0, [8, 0, 0])]).timeframes() == {}

    # A follower of a firmware that wrote a declined scan window as RD,
    # from two blocks of one real console: its first, 25 windows that
    # declined a timesync node's frames of another length or caught
    # nothing, and the block it joined in once its own network's
    # timesync node was on air (index 941, counter 0). Only the join and
    # the flood frames after it are placed; the declined windows are scan
    # cycles, counted with the rest.
    rn = Node("t")
    rn.feed("trc AQwZAAAAAAAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAA"
            "AACgAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAA"
            "AAoAAAAAAAAKAAAAAAAACgAAAAAAAAgAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAA"
            "AKAAAAAAAACgAAAAAAAAoAAAAAAAAKAAAAAAAACgAAAAAAAAoAAAAAAA==\n"
            "trc AQwZAJ0DAAAAAAAAAAgAAAAAAAAIAAAAAAAACAAAAAAAAAgAAAAAAAAIAAAAAA"
            "AACAAAAAAAAAgAAAAAAAAIAAAAAAAACAAAAAAAAAgAAAAAAAAIAAAAAAAACAAAAAAA"
            "AAgAAAAAAAAIAAAAAAAACAAAAAAAAAgAAAAAAAAJAAAAAAABExISEhISARMSEhISEg"
            "ETEhISEhIBExISEhISARMSEhISEgETEhISEhIBExISEhISARMSEhISEg==\n")
    assert sorted(rn.timeframes()) == list(range(9)), sorted(rn.timeframes())
    assert rn.scan_idle_records() == 41, rn.scan_idle_records()

    # At one slot per record a declined reception may be either, so it
    # is neither placed nor counted as a scan window: it is counted
    # apart, as undecidable.
    one = node([(0, [8]), (0, [10]), (14, [9]), (15, [3]), (15, [10]),
                (17, [2])])
    assert sorted(one.timeframes()) == [14, 15, 17], sorted(one.timeframes())
    assert one.scan_idle_records() == 1 and one.undecidable_records() == 2

    # A directory of recorded consoles, as `slotlive.py --record` writes
    # them, is read as a testbed's directory is.
    here = os.path.dirname(os.path.abspath(__file__))
    got = read_inputs([os.path.join(here, "fixtures")])
    assert sorted(n.node for n in got) == ["101", "200"], [n.node for n in got]


def build_payload(nodes, count, start):
    """Everything the page needs, as one JSON-able dict.

    Bounded on purpose. A 48-node half-hour run holds some 2.8 million
    records, which is a JSON payload no browser will open, so a window
    of `count` timeframes is rendered and the caller is told what was
    left out rather than being handed a page that looks complete.
    """
    traced = [n for n in nodes if n.by_index]
    if not traced:
        die("no trace records in any log. An image built without "
            "samples/bcast/trace.conf logs no `trc` lines, and this tool "
            "has nothing to draw from the report lines alone%s."
            % ("; one is an image built without CONFIG_READYSTX_BCAST_DIAG, "
               "which has no trace to give" if any(n.nodiag for n in nodes)
               else ""))
    # Keyed by the node id, which is scraped from the file NAME. Two
    # inputs that use the same numbering - two job archives, two
    # directories of desk logs - would collapse here while the node
    # list keeps both, so every same-numbered node would render the
    # last-parsed node's slot grid under the first one's label, role
    # and hop. Nothing else in this tool can tell them apart, so it
    # refuses rather than draws a picture of the wrong node.
    clash = {}
    for n in traced:
        clash.setdefault(n.node, []).append(n.name)
    dup = {k: v for k, v in clash.items() if len(v) > 1}
    if dup:
        die("two inputs carry node %s; the page is keyed by node id and "
            "cannot tell them apart. Draw one run at a time."
            % "; ".join("%s (%s)" % (k, ", ".join(sorted(v)))
                        for k, v in sorted(dup.items())))
    rows = {n.node: n.timeframes() for n in traced}
    # A node needs one reception to be placed on the network's clock
    # (timeframes()), so a node that listened all run and heard nothing has
    # records and no row. That is the honest answer rather than a
    # made-up anchor, but it must be SAID: an empty row on the page and
    # a node absent from it look the same to a reader.
    unplaced = sorted(n.node for n in traced
                      if n.by_index and not rows[n.node])
    if unplaced:
        print("  %d node(s) received nothing all run, so their records "
              "cannot be placed on the network's clock and are not drawn: "
              "%s" % (len(unplaced), ", ".join(unplaced)))
    # The same honesty one record at a time: a discovery window the node
    # did not join in spans a timeframe plus the scan step, so it is not a
    # network timeframe and is counted instead of drawn.
    scanning = sum(n.scan_idle_records() for n in traced)
    if scanning:
        print("  %d discovery window(s) the node did not join in are "
              "counted, not drawn: a scan cycle is a timeframe plus the scan step, "
              "so those records are not network timeframes"
              % scanning)
    unsure = sum(n.undecidable_records() for n in traced)
    if unsure:
        print("  %d record(s) of one slot declined a reception and are "
              "counted, not drawn: a firmware older than code 12 (SD) "
              "wrote a declined scan window and a declined flood reception "
              "alike, and at one slot per record nothing tells them apart"
              % unsure)
    alltimeframes = sorted({e for r in rows.values() for e in r})
    if not alltimeframes:
        die("trace records decoded, but no node ever received: without "
            "one reception there is no beacon counter to place a "
            "timeframe on the network's clock.")

    # The formation of the network is what a first look is for, so the
    # window starts a little before the first node joins unless asked
    # for another instant.
    if start is None:
        joined = [e for e in alltimeframes
                  if any(3 in rows[n][e] or 9 in rows[n][e]
                         for n in rows if e in rows[n])]
        start = joined[0] - 2 if joined else alltimeframes[0]
    begin = next((i for i, e in enumerate(alltimeframes) if e >= start), 0)
    timeframes = alltimeframes[begin:begin + count]
    slots = max(len(s) for n in traced for _, _, s in n.by_index)
    return page_payload(traced, rows, timeframes, len(alltimeframes), slots)


def page_payload(traced, rows, timeframes, total, slots):
    """The dict the page reads, for the timeframes `timeframes` of `total`.

    `rows` maps each node id to its records keyed by timeframe
    (Node.timeframes()); only the timeframes in `timeframes` are carried.
    slotlive.py builds the same dict from consoles it is still
    reading, so the two pages draw from one shape.
    """
    rows = {node: {e: r[e] for e in timeframes if e in r} for node, r in rows.items()}
    return {
        "timeframes": timeframes,
        "total_timeframes": total,
        "dropped": total - len(timeframes),
        "slots": slots,
        "outcomes": [{"code": c, "label": l, "name": t, "colour": col}
                     for c, l, t, col in OUTCOMES],
        "nodes": [{
            "id": n.node,
            "role": n.role or "?",
            "flood": list(n.flood) if n.flood else None,
            "channel": n.channel,
            "power": n.power,
            "blocks": n.blocks,
            "bad": n.bad_blocks,
            "ended_early": n.ended_early,
            "hop": n.hop(),
            "frames": len(n.by_index),
            "rows": {str(e): list(s) for e, s in rows[n.node].items()},
        } for n in sorted(traced, key=node_key)],
    }


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>readystx slotview</title>
<style>
 :root { color-scheme: light dark; --fg:#111; --bg:#fff; --line:#ddd;
         --panel:#f7f7f7; }
 @media (prefers-color-scheme: dark) {
   :root { --fg:#eee; --bg:#161616; --line:#333; --panel:#1f1f1f; } }
 body { margin:0; font:13px/1.4 system-ui,sans-serif; color:var(--fg);
        background:var(--bg); }
 header { padding:10px 14px; border-bottom:1px solid var(--line);
          display:flex; gap:18px; align-items:center; flex-wrap:wrap; }
 h1 { font-size:15px; margin:0; letter-spacing:.06em; }
 main { display:flex; align-items:flex-start; }
 aside { width:210px; flex:none; padding:12px 14px;
         border-right:1px solid var(--line); background:var(--panel);
         position:sticky; top:0; max-height:100vh; overflow:auto; }
 #grid { flex:1; overflow:auto; padding:12px 14px; }
 table { border-collapse:collapse; }
 th { font-weight:600; font-size:11px; padding:2px 6px; text-align:right;
      white-space:nowrap; }
 thead th { text-align:center; color:#888; font-weight:500; }
 td { width:34px; height:22px; text-align:center; font-size:11px;
      font-weight:700; color:#fff; border:1px solid var(--bg); }
 td.idle { color:#999; }
 td.gstart, thead th.slotno.gstart { border-left:2px solid var(--fg); }
 thead th[colspan] { border-left:2px solid var(--fg); font-size:10px; }
 thead th.slotno { font-size:9px; padding:0 1px; color:#aaa; }
 label { display:block; margin:2px 0; font-size:12px; }
 .legend span { display:inline-block; margin-right:10px; white-space:nowrap; }
 .sw { display:inline-block; width:11px; height:11px; vertical-align:-1px;
       margin-right:3px; border:1px solid rgba(128,128,128,.4); }
 .warn { color:#c05621; }
 input[type=range] { width:100%; }
 button { font:inherit; padding:2px 8px; }
</style></head><body>
<header>
  <h1>readystx slotview</h1>
  <span id="cfg"></span>
  <span class="legend" id="legend"></span>
</header>
<main>
 <aside>
  <div><b>Timeframe</b> <span id="timeframelabel"></span></div>
  <input type="range" id="timeframe" min="0" value="0">
  <div style="margin:4px 0">Timeframes shown
    <select id="span">
      <option>1</option><option selected>6</option>
      <option>12</option><option>24</option></select></div>
  <div style="margin:4px 0 12px">
    <button id="prev">&larr;</button> <button id="next">&rarr;</button>
    <button id="firstjoin" title="first timeframe in which any node joins">
      first join</button>
    <button id="order" title="order rows by measured hop count, or by node id">
      order: hop</button>
  </div>
  <div><b>Nodes</b> <span id="shown"></span></div>
  <div style="margin:4px 0"><button id="all">all</button>
    <button id="none">none</button>
    <button id="invert">invert</button></div>
  <div id="filter"></div>
 </aside>
 <div id="grid"></div>
</main>
<script>
const DATA = __DATA__;
const OUT = {};
DATA.outcomes.forEach(o => OUT[o.code] = o);
const off = new Set();
let timeframeIdx = 0;
let byHop = true;

function fmtCfg() {
  const n = DATA.nodes.find(x => x.flood) || DATA.nodes[0];
  const bad = DATA.nodes.reduce((a, x) => a + x.bad, 0);
  let s = DATA.nodes.length + " nodes, " + DATA.timeframes.length + " timeframes";
  if (n && n.flood) s += ", flood " + n.flood[0] + "/" + n.flood[1];
  if (n && n.channel !== null) s += ", channel " + n.channel;
  /* Power is a per-node setting (a desk runs its followers apart), so
     one value is shown only where every node reported the same one;
     otherwise each node's, "?" where its boot line was not heard. */
  const pw = DATA.nodes.map(x => x.power);
  if (pw.length && pw.every(p => p !== null && p === pw[0]))
    s += ", tx power at most " + pw[0] + " dBm";
  else if (pw.some(p => p !== null))
    s += ", tx power at most " + DATA.nodes.map(x => x.id + " " +
      (x.power === null ? "?" : x.power + " dBm")).join(", ");
  if (bad) s += ' <span class="warn">' + bad + " unreadable blocks</span>";
  return s;
}

function drawLegend() {
  /* Two cells carry no letter and are the ones a screenshot cannot
     explain: an idle slot the node DID record, and a timeframe this
     node has no record for at all. Both are in the legend because
     hovering is not available to every reader of this page. */
  const idle = DATA.outcomes.find(o => o.code === 0);
  const extra =
    '<span><i class="sw" style="background:' + (idle ? idle.colour :
      "#f4f4f4") + '"></i>(blank) recorded ' +
    (idle ? idle.name : "idle") + ' slot</span>' +
    '<span><i class="sw" style="background:transparent;' +
    'border-style:dashed"></i>&#183; no record for this node in this ' +
    'timeframe</span>';
  document.getElementById("legend").innerHTML = DATA.outcomes
    .filter(o => o.label)
    .map(o => '<span><i class="sw" style="background:' + o.colour +
              '"></i>' + o.label + " " + o.name + "</span>").join("") +
    extra;
}

function drawFilter() {
  document.getElementById("filter").innerHTML = DATA.nodes.map(n =>
    '<label><input type="checkbox" data-id="' + n.id + '"' +
    (off.has(n.id) ? "" : " checked") + "> " + n.id +
    (n.role === "timesync" ? " (TS)" : n.hop === null ? "" :
     ' <span style="color:#888">hop ' + n.hop + "</span>") +
    (n.ended_early ? ' <span class="warn">ended early</span>' : "") +
    "</label>").join("");
  document.querySelectorAll("#filter input").forEach(cb =>
    cb.onchange = () => {
      cb.checked ? off.delete(cb.dataset.id) : off.add(cb.dataset.id);
      draw();
    });
}

/* Row order. The payload arrives in node-id order; hop order is what
   makes a 48-node page readable, because a flood's shape is distance
   from the source. The timesync node has no hop of its own and leads
   either way, and a node whose hop never resolved sorts last. */
function idKey(n) {
  const v = parseInt(n.id, 10);
  return isNaN(v) ? Number.MAX_SAFE_INTEGER : v;
}
function cmpId(a, b) {
  return idKey(a) - idKey(b) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}
function hopKey(n) {
  return n.role === "timesync" ? -1 : n.hop === null ? 1e9 : n.hop;
}
function draw() {
  const span = +document.getElementById("span").value;
  const shown = DATA.nodes.filter(n => !off.has(n.id));
  shown.sort(byHop ? (a, b) => hopKey(a) - hopKey(b) || cmpId(a, b)
                   : cmpId);
  const first = DATA.timeframes[timeframeIdx];
  const window = DATA.timeframes.slice(timeframeIdx, timeframeIdx + span);
  document.getElementById("timeframelabel").textContent =
    first + (span > 1 ? " .. " + window[window.length - 1] : "") +
    "  (of " + DATA.timeframes.length + ")";
  document.getElementById("shown").textContent =
    shown.length + "/" + DATA.nodes.length;
  /* One timeframe is a group of slot columns, and consecutive
     timeframes run left to right: the flood's shape is the pattern
     inside a group, and how the network settles is the pattern across
     them. */
  let h = "<table><thead><tr><th></th>";
  for (const e of window)
    h += '<th colspan="' + DATA.slots + '">' + e + "</th>";
  /* Slot numbers under the timeframe they belong to: which slot a
     reception landed in is the whole point of the picture, and hover
     text cannot be read from a screenshot or a printout. */
  h += "</tr><tr><th></th>";
  for (const e of window)
    for (let s = 0; s < DATA.slots; s++)
      h += '<th class="slotno' + (s === 0 ? " gstart" : "") + '">' +
           s + "</th>";
  h += "</tr></thead><tbody>";
  for (const n of shown) {
    h += "<tr><th>" + n.id +
         (n.role === "timesync" ? " TS" :
          n.hop === null ? "" : " h" + n.hop) + "</th>";
    for (const e of window) {
      const row = n.rows[e];
      for (let s = 0; s < DATA.slots; s++) {
        const code = row ? (row[s] === undefined ? 0 : row[s]) : 0;
        const o = OUT[code] || OUT[0];
        const title = "node " + n.id + ", timeframe " + e + ", slot " + s +
          ": " + (row ? o.name : "no record");
        h += '<td class="' + (s === 0 ? "gstart " : "") +
             (code ? "" : "idle") + '" style="background:' +
             (row ? o.colour : "transparent") + '" title="' + title + '">' +
             (row ? o.label : "\\u00b7") + "</td>";
      }
    }
    h += "</tr>";
  }
  document.getElementById("grid").innerHTML = h + "</tbody></table>";
}

function setTimeframe(i) {
  timeframeIdx = Math.max(0, Math.min(DATA.timeframes.length - 1, i));
  document.getElementById("timeframe").value = timeframeIdx;
  draw();
}

document.getElementById("cfg").innerHTML = fmtCfg();
drawLegend();
drawFilter();
const slider = document.getElementById("timeframe");
slider.max = DATA.timeframes.length - 1;
slider.oninput = () => setTimeframe(+slider.value);
document.getElementById("span").onchange = draw;
document.getElementById("order").onclick = (e) => {
  byHop = !byHop;
  e.target.textContent = "order: " + (byHop ? "hop" : "node");
  draw();
};
document.getElementById("prev").onclick = () => setTimeframe(timeframeIdx - 1);
document.getElementById("next").onclick = () => setTimeframe(timeframeIdx + 1);
document.getElementById("all").onclick =
  () => { off.clear(); drawFilter(); draw(); };
document.getElementById("none").onclick =
  () => { DATA.nodes.forEach(n => off.add(n.id)); drawFilter(); draw(); };
document.getElementById("invert").onclick = () => {
  DATA.nodes.forEach(n => off.has(n.id) ? off.delete(n.id) : off.add(n.id));
  drawFilter(); draw();
};
/* The formation of the network is the first thing worth looking at, so
   land on the first timeframe in which anyone joins rather than on timeframe 0. */
document.getElementById("firstjoin").onclick = () => {
  for (let i = 0; i < DATA.timeframes.length; i++) {
    const e = DATA.timeframes[i];
    if (DATA.nodes.some(n => (n.rows[e] || []).some(c => c === 3 || c === 9)))
      { setTimeframe(i); return; }
  }
};
setTimeframe(0);
document.getElementById("firstjoin").click();
</script></body></html>
"""


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("inputs", nargs="*",
                   help="console logs (.txt or .log), a directory of "
                        "them, or a zip of them")
    p.add_argument("-o", "--out", default="slotview.html")
    p.add_argument("-n", "--count", type=int, default=600, metavar="N",
                   help="timeframes to render (default 600). A whole "
                        "48-node run is millions of records and no page "
                        "opens it; what is left out is reported, never "
                        "silently dropped")
    p.add_argument("--from", dest="start", type=int, default=None,
                   metavar="TIMEFRAME",
                   help="timeframe to start at (default: just before the "
                        "first node joins)")
    p.add_argument("--selftest", action="store_true",
                   help="check the decoder against the format and exit")
    args = p.parse_args()

    if args.selftest:
        selftest()
        timeframes_selftest()
        print("selftest ok")
        return
    if not args.inputs:
        p.error("nothing to read")

    nodes = read_inputs(args.inputs)
    if not nodes:
        die("no readystx bcast consoles in %s" % ", ".join(args.inputs))
    payload = build_payload(nodes, args.count, args.start)

    with open(args.out, "w") as f:
        f.write(PAGE.replace("__DATA__", json.dumps(payload)))

    traced = payload["nodes"]
    bad = sum(n["bad"] for n in traced)
    print("%s: %d nodes, %d slots per timeframe" % (args.out, len(traced),
                                                    payload["slots"]))
    print("  timeframes %d-%d of %d decoded%s"
          % (payload["timeframes"][0], payload["timeframes"][-1],
             payload["total_timeframes"],
             "; %d NOT rendered, use --from/--count to reach them"
             % payload["dropped"] if payload["dropped"] else ""))
    print("  frames decoded %d, blocks %d%s"
          % (sum(n["frames"] for n in traced),
             sum(n["blocks"] for n in traced),
             ", %d UNREADABLE" % bad if bad else ""))
    quiet = [n["id"] for n in traced if not n["frames"]]
    if quiet:
        print("  no trace from: %s" % ", ".join(quiet))
    untraced = len(nodes) - len(traced)
    if untraced:
        print("  %d console(s) carried no trace at all (an image built "
              "without trace.conf)" % untraced)
    print("  " + "open it in a browser; nothing is fetched")


if __name__ == "__main__":
    main()
