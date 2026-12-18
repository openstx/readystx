#!/usr/bin/env python3
# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
"""Watch a readystx bcast network slot by slot, live, from its consoles.

    python3 slotlive.py ts=<serial> fo1=<serial> fo2=<serial>
    python3 slotlive.py ts=/dev/ttyACM2 fo1=/dev/ttyACM3
    # then open http://127.0.0.1:8115/

The live sibling of slotview.py, and the same picture: every
node's slots, timeframe by timeframe, read from the `trc` lines an
image built with samples/bcast/trace.conf emits. slotview.py renders a
finished run into one file and starts no server; this one reads the
consoles of boards that are running NOW, decodes each block as it
arrives (rstx_trace.py, the one decoder), and serves the page on
a local HTTP port. The page asks for the picture again once a second
and, while its `follow` box is ticked, keeps the newest timeframes in
view. It is a demonstration and a desk aid, not a record: nothing it
shows is graded anywhere, and a run worth keeping is recorded with
`--record` and drawn by slotview.py afterwards.

A console is named as a J-Link serial, whose port is asked of nrfutil
(consoleport.py; port paths on a desk renumber), or as a port path;
either may carry a label, `LABEL=CONSOLE`, which is the row's name on
the page. Without one the row is named by the serial or the port.

What the page says about a console beside its slots:
  * a console is listed as silent until it speaks, and its row fills
    once its node has received - one reception places its records on
    the network's clock, as in slotview.py (Node.timeframes);
  * a console that has said nothing for `--quiet` seconds is shown as
    quiet, and one whose port has gone (unplugged, re-enumerated) as
    lost; the reader reopens it, re-asking nrfutil for a serial, and a
    line the port lost half of is dropped rather than joined to what
    follows;
  * a node that restarts - its boot banner again, a frame index that
    goes backwards (a reboot whose banner was not heard, or the
    protocol started again), or a beacon counter that goes backwards
    (its timesync node restarted) - starts its row afresh and the
    restart is counted, since its old records cannot share a clock
    with the new ones;
  * a block that does not decode, a line a reset cut in half among
    them, is counted as unreadable, never half-drawn, and so is a
    stretch of more than 64 KiB without a line end (a wrong baud
    rate), which is dropped.

The newest `--count` records are kept per node, so a node left running
for hours costs what a minute does, and the newest `--count` timeframes
are shown up to the newest one every console still heard has reported
(payload).

The server binds 127.0.0.1 unless `--bind` says otherwise; the page
fetches nothing but its own data. Standard library only, as slotview.py
is. `--selftest` replays the recorded desk-pair consoles
(fixtures/desk-pair-*.log) through pseudo-terminals - a
board reset mid-line, a restart without its banner, a counter that
goes back, a port vanishing and coming back, a port another process
already reads, a console falling quiet - and
holds what the live reader decodes to what slotview.py decodes from
the same files, then the HTTP server to the page and data it serves;
it needs no board. The page's own controls are checked by opening it.
"""

import argparse
import json
import os
import re
import select
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Siblings are imported from this file's own directory, which `python3 -I`
# leaves off the path.
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import consoleport as cp                                    # noqa: E402
import slotview as sv                                       # noqa: E402

# Two consoles of one desk run, which the selftest replays.
FIXTURES = ("fixtures/desk-pair-101.log", "fixtures/desk-pair-200.log")
# A label is written into the page's markup as it stands, so it is held
# to characters that cannot be markup.
RE_LABEL = re.compile(r"^[A-Za-z0-9_.-]+$")
RETRY_S = 1.0
# The longest stretch without a line end a console is held to; a block
# line is a few hundred octets.
PENDING_MAX = 64 * 1024


def die(msg):
    sys.exit("slotlive: " + msg)


class Console:
    """One board's console: the node it describes, and how it is heard.

    Reader threads feed it and the HTTP thread reads it, both under
    `lock`. The node is a slotview.Node, so a record is decoded and
    placed exactly as the static page places it.
    """

    def __init__(self, label, port, lock, keep, resolve=None):
        self.label, self.port, self.lock, self.keep = label, port, lock, keep
        self.resolve = resolve
        self.node = self.fresh()
        self.restarts = 0
        self.bytes = 0
        self.last = None             # time.monotonic() of the last byte
        self.lost = None             # why the port is not open, or None
        self.pending = b""
        # The console is of an image built without the protocol's
        # diagnostics, which never prints a `trc` line.
        self.nodiag = False

    def fresh(self, old=None):
        n = sv.Node(self.label)
        n.node = self.label
        if old is not None:
            # A restart starts the records, not the tally of what the
            # console has cost.
            n.blocks, n.bad_blocks = old.blocks, old.bad_blocks
        return n

    def data(self, chunk, now):
        with self.lock:
            self.last = now
            *lines, self.pending = (self.pending + chunk).split(b"\n")
            for raw in lines:
                self.line(raw.decode("utf-8", "replace"))
            if len(self.pending) > PENDING_MAX:
                self.pending = b""
                self.node.bad_blocks += 1
            # Counted last, so a reader of `bytes` sees them decoded.
            self.bytes += len(chunk)

    def drop_partial(self):
        """A port that went away took the rest of its line with it."""
        with self.lock:
            self.pending = b""

    def line(self, text):
        text = sv.RE_ANSI.sub("", text).rstrip("\r")
        if sv.NO_DIAG in text:
            self.nodiag = True
        n = self.node
        if sv.RE_ROLE.search(text) and (n.role or n.by_index):
            self.node = n = self.fresh(n)
            self.restarts += 1
        before = len(n.by_index)
        n.feed(text)
        # A frame index that does not advance is a node numbering its
        # frames from zero again, and a beacon counter that goes back is
        # a network whose timesync node did: either way the records
        # before it cannot share a clock with those after it.
        cut = None
        for i in range(max(1, before), len(n.by_index)):
            (i0, c0, _), (i1, c1, _) = n.by_index[i - 1], n.by_index[i]
            if i1 <= i0 or c1 < c0:
                cut = i
        if cut is not None:
            del n.by_index[:cut]
            self.restarts += 1
        if len(n.by_index) > self.keep:
            del n.by_index[:-self.keep]


class Reader(threading.Thread):
    """Read one console until told to stop, reopening it when it goes."""

    def __init__(self, console, stop, record=None):
        super().__init__(name="slotlive-" + console.label, daemon=True)
        self.c, self.stop, self.record = console, stop, record
        self.opened = threading.Event()

    def lose(self, why):
        self.c.drop_partial()
        with self.c.lock:
            self.c.lost = why

    def run(self):
        first = True
        while not self.stop.is_set():
            fd = None
            try:
                if self.c.port is None or (not first and self.c.resolve):
                    self.c.port = self.c.resolve()
                # Every open, not only the first: a second reader that
                # attached while the port was gone shreds the lines.
                cp.sole_reader(self.c.port)
                fd = cp.open_console(self.c.port)
            except cp.Refused as exc:
                self.lose(str(exc))
                self.opened.set()
                return
            except BaseException as exc:                  # noqa: BLE001
                # Whatever the open or the serial lookup raised: a port
                # gone, or a board nrfutil cannot see yet, is a reason to
                # try again rather than to stop listening for it.
                self.lose("cannot open %s: %s" % (self.c.port, exc))
                first = False
                self.opened.set()
                self.stop.wait(RETRY_S)
                continue
            first = False
            with self.c.lock:
                self.c.lost = None
            self.opened.set()
            try:
                while not self.stop.is_set():
                    readable, _, _ = select.select([fd], [], [], 0.2)
                    if not readable:
                        continue
                    try:
                        chunk = os.read(fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        raise OSError("the port hung up")
                    if self.record:
                        self.record.write(chunk)
                        self.record.flush()
                    self.c.data(chunk, time.monotonic())
            except OSError as exc:
                self.lose("%s: %s" % (self.c.port,
                                      exc.strerror or exc))
            finally:
                os.close(fd)
            self.stop.wait(RETRY_S)


def payload(consoles, lock, count, quiet_s, now=None):
    """The page's data now: slotview's payload of the newest `count`
    timeframes, and how each console is being heard.

    Each board reports its timeframes a block at a time, at moments of
    its own, so the newest few timeframes are only ever on the board
    that reported last. The window therefore ends at the newest
    timeframe every board still heard has reported; a quiet board is
    left out of that horizon, so a lost port cannot freeze the view."""
    now = time.monotonic() if now is None else now
    with lock:
        nodes = [c.node for c in consoles]
        rows = {n.node: n.timeframes() for n in nodes}
        alltimeframes = sorted({e for r in rows.values() for e in r})
        heard = [max(rows[c.node.node]) for c in consoles
                 if rows[c.node.node] and c.last is not None
                 and now - c.last <= quiet_s]
        horizon = min(heard) if heard else None
        shown = [e for e in alltimeframes if horizon is None or e <= horizon]
        timeframes = shown[-count:] if count else []
        slots = max((len(s) for n in nodes for _, _, s in n.by_index),
                    default=0) or max((n.trace_slots or 0 for n in nodes),
                                      default=0)
        d = sv.page_payload(nodes, rows, timeframes, len(alltimeframes), slots)
        by_label = {c.label: c for c in consoles}
        for entry in d["nodes"]:
            c = by_label[entry["id"]]
            silent = None if c.last is None else round(now - c.last, 1)
            entry["live"] = {
                "port": c.port,
                "bytes": c.bytes,
                "restarts": c.restarts,
                "lost": c.lost,
                "nodiag": c.nodiag,
                "silent_s": silent,
                "quiet": silent is None or silent > quiet_s,
            }
    return d


LIVE_JS = r"""
/* Live (slotlive.py): the page asks for data.json once a second.
   While "follow" is ticked the window stays on the newest timeframes;
   moving the slider or the arrows unticks it. */
(function () {
  const hdr = document.querySelector("header");
  const ctl = document.createElement("label");
  ctl.style.display = "inline";
  ctl.innerHTML = '<input type="checkbox" id="follow" checked> follow';
  hdr.appendChild(ctl);
  const st = document.createElement("span");
  st.id = "live";
  hdr.appendChild(st);
  const follow = document.getElementById("follow");
  ["prev", "next", "firstjoin"].forEach(id => document.getElementById(id)
    .addEventListener("click", () => { follow.checked = false; }));
  slider.addEventListener("input", () => { follow.checked = false; });
  const spanOf = () => +document.getElementById("span").value;
  const toEnd = () => setTimeframe(Math.max(0, DATA.timeframes.length - spanOf()));
  follow.onchange = () => { if (follow.checked) toEnd(); };
  document.getElementById("span")
    .addEventListener("change", () => { if (follow.checked) toEnd(); });
  function heard(n) {
    const l = n.live;
    const s = l.lost ? '<span class="warn">port lost</span>'
      : l.nodiag ? '<span class="warn">no trace: built without CONFIG_READYSTX_BCAST_DIAG</span>'
      : l.silent_s === null ? '<span class="warn">silent</span>'
      : l.quiet ? '<span class="warn">quiet ' + l.silent_s + " s</span>"
      : n.frames ? "live" : "no trace yet";
    return "<b>" + n.id + "</b> " + s +
      (l.restarts ? " (restarted " + l.restarts + "x)" : "");
  }
  let shape = "";
  function refresh(fresh) {
    const first = DATA.timeframes[timeframeIdx];
    DATA = fresh;
    document.getElementById("cfg").innerHTML = fmtCfg();
    document.getElementById("live").innerHTML =
      DATA.nodes.map(heard).join(" &middot; ");
    const s = JSON.stringify(DATA.nodes.map(n =>
      [n.id, n.role, n.hop, n.ended_early]));
    if (s !== shape) { shape = s; drawFilter(); }
    slider.max = Math.max(0, DATA.timeframes.length - 1);
    if (follow.checked) toEnd();
    else { const i = DATA.timeframes.indexOf(first); setTimeframe(i < 0 ? 0 : i); }
    if (!DATA.timeframes.length)
      document.getElementById("timeframelabel").textContent =
        "no timeframe placed yet";
  }
  async function poll() {
    try {
      const r = await fetch("data.json", {cache: "no-store"});
      refresh(await r.json());
    } catch (e) {
      document.getElementById("live").innerHTML =
        '<span class="warn">slotlive.py is not answering</span>';
    }
    setTimeout(poll, 1000);
  }
  refresh(DATA);
  setTimeout(poll, 1000);
})();
"""

# The static page's script, and the two places the live page differs:
# DATA is replaced rather than fixed, and the live block runs last.
PAGE_DATA = "const DATA = __DATA__;"
PAGE_END = "</script></body></html>"
PAGE_TITLE = "readystx slotview"


def live_page():
    page = sv.PAGE
    for anchor in (PAGE_DATA, PAGE_END):
        if page.count(anchor) != 1:
            die("slotview.PAGE no longer carries %r once; the live page "
                "is built on it" % anchor)
    if page.count(PAGE_TITLE) != 2:
        die("slotview.PAGE no longer names itself %r in its title and "
            "heading" % PAGE_TITLE)
    return (page.replace(PAGE_DATA, "let DATA = __DATA__;")
                .replace(PAGE_END, LIVE_JS + PAGE_END)
                .replace(PAGE_TITLE, PAGE_TITLE + ", live"))


def serve(bind, port, data):
    """An HTTP server on (bind, port) answering `/` with the live page and
    `/data.json` with data(), in a thread of its own."""
    page = live_page()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                # Inside a script element: a "</" in a string (a port
                # path, an error) must not end it.
                body = page.replace("__DATA__",
                                    json.dumps(data()).replace("</", "<\\/"))
                kind = "text/html; charset=utf-8"
            elif path == "/data.json":
                body = json.dumps(data())
                kind = "application/json"
            else:
                self.send_error(404)
                return
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer((bind, port), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="slotlive-http",
                     daemon=True).start()
    return server


def parse_console(spec):
    """`[LABEL=]PORT-or-SERIAL` -> (label, port or None, serial or None)."""
    label, _, what = spec.rpartition("=")
    if what.isdigit():
        port, serial = None, what
    else:
        port, serial = what, None
    label = label or serial or os.path.basename(port)
    if not RE_LABEL.match(label):
        die("label %r: letters, digits, '.', '_' and '-' only" % label)
    return label, port, serial


def resolver(serial):
    """The lookup of a serial's port, asked again at every reopen. Its
    refusal is an OSError, so the reader retries it: a board being reset
    or re-enumerated is absent from nrfutil's list for a moment."""
    def resolve():
        try:
            return cp.port_of(serial)
        except cp.Refused as exc:
            raise OSError(str(exc))
    return resolve


# ------------------------------------------------------------------ #
# selftest                                                            #
# ------------------------------------------------------------------ #

def wait_for(cond, what, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for " + what)
        time.sleep(0.02)


def block_line(index, counters, nslots=12):
    """A `trc` line carrying one record per counter, in rstx_trace's
    format, every slot listened (4)."""
    import base64
    import struct
    body = struct.pack("<BBBBII", 1, nslots, len(counters), 0, index,
                       counters[0])
    prev = counters[0]
    for c in counters:
        body += bytes([c - prev]) + bytes([4 | 4 << 4] * ((nslots + 1) // 2))
        prev = c
    return b"<inf> bcast_sample: trc " + base64.b64encode(body) + b"\n"


def selftest():
    """The live path, against the static one, through pseudo-terminals."""
    import io
    import shutil
    import subprocess
    import tempfile
    sv.selftest()
    sv.timeframes_selftest()
    cp.selftest()
    logs = [os.path.join(HERE, p) for p in FIXTURES]
    for p in logs:
        if not os.path.exists(p):
            raise AssertionError("the recorded console %s is gone; this "
                                 "selftest replays it" % p)
    static = sv.read_inputs(logs)
    assert len(static) == 2 and all(n.by_index for n in static)
    raws = []
    for p in logs:
        with open(p, "rb") as f:
            raws.append(f.read())

    # The memory bounds, without a port: the newest `keep` records, and a
    # stretch without a line end dropped and counted.
    lock = threading.Lock()
    small = Console("s", None, lock, 5)
    small.data(raws[1], 0.0)
    assert small.node.by_index == static[1].by_index[-5:]
    small.data(b"x" * (PENDING_MAX + 1), 0.0)
    assert small.pending == b"" and small.node.bad_blocks == 1

    stop = threading.Event()
    tmp = tempfile.mkdtemp(prefix="slotlive-")
    ptys = [os.openpty() for _ in logs]
    # Console 1 is read through a link, so it can be pointed at another
    # port once its first one has gone: a board that re-enumerates.
    link = os.path.join(tmp, "port")
    os.symlink(os.ttyname(ptys[0][1]), link)
    keep = 1 << 20
    consoles = [Console(static[0].node, link, lock, keep),
                Console(static[1].node, os.ttyname(ptys[1][1]), lock, keep)]
    record = io.BytesIO()
    readers = [Reader(consoles[0], stop, record), Reader(consoles[1], stop)]
    holder = None
    try:
        for r in readers:
            r.start()
        for r, c in zip(readers, consoles):
            assert r.opened.wait(5) and c.lost is None, c.lost

        def feed(master, data, step):
            # Chunks that cut lines anywhere: a console arrives in
            # whatever pieces the port hands over.
            for i in range(0, len(data), step):
                os.write(master, data[i:i + step])

        def heard(c, want):
            def cond():
                with lock:
                    return c.bytes >= want
            return cond

        # 1. The second console straight through: what the live reader
        #    decodes is what slotview.py decodes from the same file.
        feed(ptys[1][0], raws[1], 37)
        wait_for(heard(consoles[1], len(raws[1])), "console 2")

        # 2. The first with a reset mid-line: half of its third block,
        #    then the board boots again and says it all over.
        lines = raws[0].split(b"\n")
        trc = [i for i, ln in enumerate(lines) if b" trc " in ln]
        cut = b"\n".join(lines[:trc[2]]) + b"\n" + lines[trc[2]][:120]
        feed(ptys[0][0], cut + raws[0], 53)
        wait_for(heard(consoles[0], len(cut) + len(raws[0])), "console 1")
        assert record.getvalue() == cut + raws[0]

        reset, plain = consoles
        with lock:
            for c, n in zip(consoles, static):
                ln = c.node
                assert (ln.role, ln.channel, ln.power, ln.flood,
                        ln.trace_slots) == (n.role, n.channel, n.power,
                                            n.flood, n.trace_slots)
                assert ln.by_index == n.by_index, c.label
                assert ln.timeframes() == n.timeframes() and ln.hop() == n.hop()
            assert plain.restarts == 0 and plain.node.bad_blocks == 0
            assert reset.restarts == 1, reset.restarts
            assert reset.node.bad_blocks == 1, reset.node.bad_blocks
            assert reset.node.blocks == static[0].blocks + 3

        # The payload is slotview's for the same records, up to the
        # newest timeframe both consoles have reported.
        rows = {n.node: n.timeframes() for n in static}
        alltimeframes = sorted({e for r in rows.values() for e in r})
        horizon = min(max(r) for r in rows.values())
        shown = [e for e in alltimeframes if e <= horizon]
        assert shown != alltimeframes, "the fixtures end on different timeframes"
        want = sv.page_payload(static, rows, shown, len(alltimeframes), 12)
        got = payload(consoles, lock, len(shown), 5.0)
        for e in got["nodes"]:
            assert not e.pop("live")["quiet"]
        for e in want["nodes"] + got["nodes"]:
            e["bad"] = e["blocks"] = None
        assert got == want

        # The window is the newest timeframes under that horizon only.
        assert payload(consoles, lock, 5, 5.0)["timeframes"] == shown[-5:]

        # A console gone quiet leaves the horizon: the window runs on to
        # what the one still heard has reported.
        with lock:
            lagging = min(consoles, key=lambda c: max(c.node.timeframes()))
            saved = lagging.last
            lagging.last = time.monotonic() - 10.0
        assert payload(consoles, lock, 5, 5.0)["timeframes"] == alltimeframes[-5:]
        with lock:
            lagging.last = saved

        # A beacon counter that goes back (the timesync node restarted)
        # starts the row again, the frame index still advancing.
        with lock:
            last_index, last_counter, _ = plain.node.by_index[-1]
        total = plain.bytes
        line = block_line(last_index + 1, [3, 4])
        feed(ptys[1][0], line, 64)
        wait_for(heard(plain, total + len(line)), "a counter going back")
        with lock:
            assert plain.restarts == 1, plain.restarts
            assert [c for _, c, _ in plain.node.by_index] == [3, 4]

        # A frame index that does not advance, with no banner, is a
        # restart too: the same index again.
        total = plain.bytes
        line = block_line(last_index + 3, [5, 6]) + block_line(
            last_index + 5, [7])
        line += block_line(last_index + 5, [8])
        feed(ptys[1][0], line, 64)
        wait_for(heard(plain, total + len(line)), "an unannounced restart")
        with lock:
            assert plain.restarts == 2, plain.restarts
            assert [c for _, c, _ in plain.node.by_index] == [8]

        # 3. Quiet: nothing said for longer than the threshold.
        time.sleep(0.3)
        q = payload(consoles, lock, 10, 0.2)
        assert all(e["live"]["quiet"] for e in q["nodes"])
        assert not any(e["live"]["lost"] for e in q["nodes"])

        # 4. The server: the page, its data, nothing else, on loopback,
        #    and a string that would end the script element escaped.
        with lock:
            plain.lost = "x</script>y"
        server = serve("127.0.0.1", 0,
                       lambda: payload(consoles, lock, 10, 5.0))
        try:
            host, port = server.server_address[:2]
            assert host == "127.0.0.1"
            base = "http://127.0.0.1:%d/" % port
            page = urllib.request.urlopen(base, timeout=5).read().decode()
            assert "let DATA = {" in page and "data.json" in page
            assert "__DATA__" not in page and "const DATA" not in page
            assert page.count("</script>") == 1
            d = json.loads(urllib.request.urlopen(base + "data.json",
                                                  timeout=5).read())
            assert [e["id"] for e in d["nodes"]] == ["101", "200"]
            assert len(d["timeframes"]) == 10
            try:
                urllib.request.urlopen(base + "x", timeout=5)
                raise AssertionError("served a path it has no page for")
            except urllib.error.HTTPError as exc:
                assert exc.code == 404
        finally:
            server.shutdown()
            server.server_close()
            with lock:
                plain.lost = None

        # 5. A port that vanishes mid-line is lost, the half line goes
        #    with it, and the records are kept.
        total = reset.bytes
        feed(ptys[0][0], lines[trc[0]][:100], 100)
        wait_for(heard(reset, total + 100), "a half line")
        for fd in ptys.pop(0):
            os.close(fd)
        wait_for(lambda: reset.lost is not None, "a lost port")
        p = payload(consoles, lock, 10, 5.0)
        e = next(e for e in p["nodes"] if e["id"] == reset.label)
        assert e["live"]["lost"] and e["rows"]
        with lock:
            assert reset.pending == b""
            bad = reset.node.bad_blocks

        # ... and it is read again where it comes back.
        ptys.insert(0, os.openpty())
        os.symlink(os.ttyname(ptys[0][1]), link + ".new")
        os.replace(link + ".new", link)
        wait_for(lambda: reset.lost is None, "the port reopened",
                 timeout=5 * RETRY_S + 5)
        total = reset.bytes
        tail = b"\n".join(lines[trc[-1]:trc[-1] + 1]) + b"\n"
        feed(ptys[0][0], tail, 64)
        wait_for(heard(reset, total + len(tail)), "the reopened port")
        with lock:
            assert reset.node.bad_blocks == bad, "a half line was joined"

        # 6. A port another process reads is refused, not shared.
        third = os.openpty()
        ptys.append(third)
        holder = subprocess.Popen(["sleep", "30"], pass_fds=[third[1]])
        shared = Console("shared", os.ttyname(third[1]), lock, keep)
        r = Reader(shared, stop)
        readers.append(r)
        r.start()
        assert r.opened.wait(5)
        r.join(5)
        assert not r.is_alive() and "already being read" in (shared.lost
                                                             or ""), \
            shared.lost
    finally:
        stop.set()
        if holder is not None:
            holder.kill()
            holder.wait()
        for r in readers:
            r.join(timeout=3)
        for master, slave in ptys:
            os.close(master)
            os.close(slave)
        shutil.rmtree(tmp)
    assert not any(r.is_alive() for r in readers), "a reader did not stop"
    print("selftest ok")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("consoles", nargs="*", metavar="[LABEL=]CONSOLE",
                   help="a J-Link serial (its port is asked of nrfutil) or "
                        "a port path, optionally labelled")
    p.add_argument("--bind", default="127.0.0.1",
                   help="address to serve on (default 127.0.0.1, this "
                        "machine only)")
    p.add_argument("--port", type=int, default=8115,
                   help="HTTP port (default 8115)")
    p.add_argument("-n", "--count", type=int, default=600, metavar="N",
                   help="newest records kept per node and newest "
                        "timeframes shown (default 600)")
    p.add_argument("--quiet", type=float, default=3.0, metavar="S",
                   help="seconds without a byte before a console is shown "
                        "as quiet (default 3)")
    p.add_argument("--record", metavar="DIR",
                   help="also append each console's bytes to "
                        "DIR/<label>.log, which slotview.py reads; one "
                        "run to a directory, since slotview.py does not "
                        "split a log at a restart")
    p.add_argument("--selftest", action="store_true",
                   help="replay the recorded desk pair through "
                        "pseudo-terminals and exit")
    args = p.parse_args()

    if args.selftest:
        selftest()
        return
    if not args.consoles:
        p.error("no console to read")
    if args.count < 1:
        p.error("--count must be at least 1")
    specs = [parse_console(s) for s in args.consoles]
    labels = [s[0] for s in specs]
    if len(set(labels)) != len(labels):
        die("two consoles share a label; the page is keyed by it")
    named = [s[1] or s[2].lstrip("0") for s in specs]
    if len(set(named)) != len(named):
        die("one console is named twice; two readers would split its lines")

    lock = threading.Lock()
    stop = threading.Event()
    consoles, readers, records = [], [], []
    if args.record:
        os.makedirs(args.record, exist_ok=True)
    for label, port, serial in specs:
        c = Console(label, port, lock, args.count,
                    resolver(serial) if serial else None)
        record = None
        if args.record:
            record = open(os.path.join(args.record, label + ".log"), "ab")
            records.append(record)
        consoles.append(c)
        readers.append(Reader(c, stop, record))
    for r in readers:
        r.start()
    for r, c in zip(readers, consoles):
        if not r.opened.wait(30):
            print("  %s: still asking nrfutil for its port" % c.label)
        else:
            print("  %s: %s" % (c.label, c.lost or "reading " + c.port))
    if not any(r.is_alive() for r in readers):
        die("no console could be read")

    try:
        server = serve(args.bind, args.port,
                       lambda: payload(consoles, lock, args.count,
                                       args.quiet))
    except OSError as exc:
        stop.set()
        die("cannot serve on %s:%d: %s" % (args.bind, args.port, exc))
    if args.bind != "127.0.0.1":
        print("  serving on %s: reachable from beyond this machine"
              % args.bind)
    print("open http://%s:%d/ ; Ctrl-C ends it"
          % ("127.0.0.1" if args.bind in ("127.0.0.1", "0.0.0.0", "")
             else args.bind, server.server_address[1]), flush=True)
    try:
        while any(r.is_alive() for r in readers):
            stop.wait(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        for r in readers:
            r.join(timeout=3)
        for record in records:
            record.close()
    for c in consoles:
        print("  %s: %d bytes, %d restart(s), %d block(s), %d unreadable"
              % (c.label, c.bytes, c.restarts, c.node.blocks,
                 c.node.bad_blocks))


if __name__ == "__main__":
    main()
