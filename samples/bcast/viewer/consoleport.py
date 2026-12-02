#!/usr/bin/env python3
# Copyright (c) 2026 OpenSTX Foundation
# SPDX-License-Identifier: Apache-2.0
"""A board's console: finding its port, and opening it to read.

    python3 consoleport.py                # the ports of the attached boards
    python3 consoleport.py --selftest

slotlive.py reads its consoles through this, and it is the whole of what
it needs from the machine: a port path opened raw at 115200 baud, a
refusal where another process already reads that port, and, for a board
named by its J-Link serial rather than by a port, the port nrfutil
reports for that serial. nrfutil is optional: a console named by its
port path never runs it. Standard library only, Linux.
"""

import json
import os
import stat
import subprocess
import sys
import termios

# The console of every board the sample runs on: 115200 baud, 8N1.
BAUD = termios.B115200
# How long `nrfutil device list` may take before it is a wedged probe
# rather than a slow one.
NRFUTIL_TIMEOUT_S = 120


class Refused(Exception):
    """What was asked will not be done, and the message says why."""


def readers_of(device):
    """The processes but this one holding the character device `device`
    open, as their pids.

    Read off each process's open descriptors in /proc, the kernel's own
    account of them, so the check needs no package. A process this user
    may not inspect is passed over, as an unprivileged `fuser` passes it
    over.
    """
    want = os.stat(device).st_rdev
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        raise Refused("no /proc to see whether another process reads " + device)
    found = []
    for pid in pids:
        if int(pid) == os.getpid():
            continue
        fds = os.path.join("/proc", pid, "fd")
        try:
            names = os.listdir(fds)
        except OSError:
            continue
        for fd in names:
            try:
                st = os.stat(os.path.join(fds, fd))
            except OSError:
                continue
            if stat.S_ISCHR(st.st_mode) and st.st_rdev == want:
                found.append(pid)
                break
    return found


def sole_reader(port):
    """Refuse a console another process is already reading.

    Two readers on one tty each get a part of the bytes, so every line
    arrives shredded and a node reads as one that said almost nothing.
    This process's own descriptors are not a second reader.
    """
    others = readers_of(port)
    if others:
        raise Refused("%s is already being read by pid(s) %s" % (port, " ".join(others)))


def open_console(port):
    """A board's console, opened for reading as a descriptor.

    Raw: no line discipline between the board and the reader, so the
    bytes read are the bytes sent, a CR and a partial line included.
    Non-blocking, and never this process's controlling terminal; the
    input the port held before the open is dropped.
    """
    fd = os.open(port, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = attrs[5] = BAUD
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIFLUSH)
    except BaseException:
        os.close(fd)
        raise
    return fd


def devices(command=("nrfutil",), timeout=NRFUTIL_TIMEOUT_S):
    """Attached debug probes, as `nrfutil --json device list` reports them.

    `command` is how nrfutil is run, for a machine that reaches it through
    a wrapper. nrfutil streams one JSON object per line and the device
    list rides on the task_end record; everything else is progress. The
    list sits in that record's own result payload, one level below the
    task envelope, so both nestings are accepted rather than assumed.
    """
    try:
        r = subprocess.run(list(command) + ["--json", "device", "list"],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Refused("nrfutil device list did not answer in %d s" % timeout)
    except OSError as exc:
        raise Refused("cannot run nrfutil (%s); name the console by its "
                      "port path instead" % (exc.strerror or exc))
    if r.returncode != 0:
        raise Refused("nrfutil device list failed: %s"
                      % (r.stderr.strip() or r.stdout.strip()))
    for line in r.stdout.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("type") != "task_end":
            continue
        for payload in (rec.get("data", {}).get("data"), rec.get("data")):
            if isinstance(payload, dict) and "devices" in payload:
                return payload["devices"]
    return []


def serial_of(dev):
    """A device's serial number without its zero padding: nrfutil prints
    it padded in JSON and unpadded in its table, and a bench writes down
    what the table said."""
    return str(dev.get("serialNumber", "?")).lstrip("0")


def console_of(dev):
    """The board's first VCOM, which is where a Zephyr console lands.

    A DK with a board controller exposes two; vcom 0 is the application
    core's. The J-Link OB on an nRF52 DK exposes one and says nothing
    about vcom, so a single port is taken as the answer.
    """
    ports = dev.get("serialPorts", [])
    if not ports:
        raise Refused("device %s reports no serial port; is the J-Link cable "
                      "in the debug connector?" % dev.get("serialNumber"))
    for p in ports:
        if p.get("vcom") == 0:
            return p["path"]
    return ports[0]["path"]


def port_of(serial, attached=None):
    """The console port of the board whose J-Link serial is `serial`,
    among `attached` (nrfutil asked when it is None)."""
    attached = devices() if attached is None else attached
    want = str(serial).lstrip("0")
    match = [d for d in attached if serial_of(d) == want]
    if not match:
        raise Refused("no attached board with serial %s (attached: %s)"
                      % (serial, ", ".join(serial_of(d) for d in attached)
                         or "none"))
    return console_of(match[0])


# A desk as `nrfutil --json device list` reports it: two DKs, one of them
# with a board controller's second VCOM listed first, and a probe with no
# serial port at all.
PLANTED = [
    {"serialNumber": "000111222333",
     "serialPorts": [{"path": "/dev/ttyACM7", "vcom": 1},
                     {"path": "/dev/ttyACM6", "vcom": 0}]},
    {"serialNumber": "000444555666", "serialPorts": [{"path": "/dev/ttyACM2"}]},
    {"serialNumber": "000777888999", "serialPorts": []},
]


def selftest():
    """The serial lookup over PLANTED, and the reader refusal over a
    pseudo-terminal another process holds; no board, no nrfutil."""
    assert port_of("111222333", PLANTED) == "/dev/ttyACM6"
    assert port_of("000444555666", PLANTED) == "/dev/ttyACM2"
    for serial, why in (("777888999", "no serial port"),
                        ("123", "no attached board")):
        try:
            port_of(serial, PLANTED)
        except Refused as exc:
            assert why in str(exc), exc
        else:
            raise AssertionError("serial %s was given a port" % serial)

    master, slave = os.openpty()
    name = os.ttyname(slave)
    try:
        sole_reader(name)            # this process's own descriptors
        fd = open_console(name)
        try:
            os.write(master, b"abc\r\n")
            got = b""
            for _ in range(100):
                try:
                    got += os.read(fd, 64)
                except BlockingIOError:
                    pass
                if got == b"abc\r\n":
                    break
                import time
                time.sleep(0.01)
            assert got == b"abc\r\n", got
        finally:
            os.close(fd)
        other = subprocess.Popen(["sleep", "30"], pass_fds=[slave])
        try:
            sole_reader(name)
        except Refused as exc:
            assert str(other.pid) in str(exc), exc
        else:
            raise AssertionError("a console another process holds was taken")
        finally:
            other.kill()
            other.wait()
    finally:
        os.close(master)
        os.close(slave)


def main():
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        print("consoleport selftest ok")
        return
    if sys.argv[1:]:
        sys.exit("usage: consoleport.py [--selftest]")
    try:
        attached = devices()
    except Refused as exc:
        sys.exit("consoleport: %s" % exc)
    for dev in attached:
        try:
            port = console_of(dev)
        except Refused:
            port = "(no serial port)"
        print("%-12s %s" % (serial_of(dev), port))


if __name__ == "__main__":
    main()
