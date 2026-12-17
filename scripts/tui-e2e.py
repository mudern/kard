#!/usr/bin/env python3
"""End-to-end check of kard-tui on real terminals.

Starts real `kard-tui` processes, each on a pseudo-terminal of its own, presses
what a person would press, and reads what they drew and how it is styled.
Nothing stands in for the
program: it takes the terminal over itself, the keys go in the way a keyboard
and a bracketed paste send them, and the screen is read back from what it wrote.

    cargo build --release -p kard-cli -p kard-tui
    python3 scripts/tui-e2e.py                     # the local `wrangler dev` relay
    python3 scripts/tui-e2e.py --token             # ... which requires an access token
    python3 scripts/tui-e2e.py --proxy socks5://127.0.0.1:7890
    python3 scripts/tui-e2e.py wss://relay.example/v1/ws --token-file <file> \\
        --proxy socks5://127.0.0.1:7890

With an endpoint given, that relay is used as it is: nothing is started, and the
checks that need the relay to go away are left out. The access token is only
ever in a file, which kard-tui reads itself.

`--proxy` puts the proxy in alice's and bob's settings. It may carry a login,
`socks5://user:password@127.0.0.1:1080`, for a proxy that asks for one:
`scripts/login-proxy.py` puts such a proxy in front of another one, for when
none at hand does. Alice's settings hold a password either way, to see that
neither it nor its username comes out of kard-tui again.

A settings file is one identity's whole setup: how to reach the relay, and
the buddies and the groups, each buddy's public identity in the file itself.
The clients here start as `kard-tui <file>`, the file on its own; one starts as
`kard <file>`, which hands over to kard-tui, from a file written by hand with
a group and two buddies in it.

A group is a convention between kard-tui's, as are a message's saying who else
it went to (cc) and whose words it holds (forwarded): nothing on the wire
checks any of it. What is checked here is that the clients keep to it with
each other, and that whoever is no buddy is not taken at their word.

The exit status is 0 when every check passed. The last screens are printed when
one did not, and with `--show`.

`WASM_OPT_BIN` is passed on to worker-build, which otherwise downloads
wasm-opt from GitHub on its own.
"""

from __future__ import annotations

import argparse
import codecs
import fcntl
import importlib.util
import os
import pty
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import socket
import threading
import time
import traceback
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELAY = ROOT / "crates" / "kard-relay"
# An identity's code is so many hexadecimal characters of its id; the list
# shows the first eight of a buddy's, by their name.
PREFIX = 16
# The terminals the clients get.
ROWS, COLS = 30, 120
UNREACHABLE = "✗ not forwarded: no one is connected as this identity"
CONGESTED = "✗ not forwarded: a relay limit was reached"
# The box a pane is drawn in.
FRAME = re.compile(r"[│┌┐└┘─├┤┬┴┼]+")
# How a character is shown, as far as this reads what xterm is told: the place
# of its colour in the palette (None for the terminal's own), and its
# attributes. ratatui's green reaches xterm as `32`, its colour 2: the first
# eight of the palette, which are a scheme's own colours.
GREEN, RED, YELLOW, MAGENTA, CYAN = 2, 1, 3, 5, 6
BOLD, DIM, REVERSED = 1, 2, 7
PLAIN = frozenset()
HOW_PLAIN = (None, PLAIN)


class Checks:
    """Every check, as it is made."""

    def __init__(self):
        self.count = 0
        self.failed = False
        self.skipped = 0

    def that(self, name, ok, detail=""):
        self.count += 1
        self.failed = self.failed or not ok
        word = "ok  " if ok else "FAIL"
        print(f"[{word}] {name}" + (f"   ({detail})" if detail else ""), flush=True)

    def skip(self, name, why):
        """A check that could not be made, said so: never counted as passed."""
        self.count += 1
        self.skipped += 1
        print(f"[skip] {name}   ({why})", flush=True)


# What starts kard-tui: in a session of its own, with the pseudo-terminal as its
# controlling terminal, which is how a terminal emulator starts a program. (A
# process only gets a controlling terminal before its program starts, and
# Python's `preexec_fn` is not safe beside the threads that read the terminals.)
CTTY = """\
import fcntl, os, sys, termios
os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
os.execv(sys.argv[1], sys.argv[1:])
"""

ESC = b"\x1b"
# An escape sequence, as far as this needs to tell one from text.
ESCAPES = re.compile(
    r"\x1b(?:\[[0-9;<=>?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[()][0-9A-Za-z]|.)",
    re.S,
)


def whole(seq):
    """Whether `seq`, from an Esc on, is all of an escape sequence."""
    if len(seq) == 1:
        return False
    if seq[1] == ord("["):
        return any(byte >= 0x40 for byte in seq[2:])
    if seq[1] == ord("]"):
        return seq.endswith(b"\x07") or seq.endswith(b"\x1b\\")
    return True


class Screen:
    """Just enough of a terminal to know what is on it.

    ratatui puts every character where it wants it, and says how it is styled.
    Where is kept here, and how: the colour, and whether it is bold, dim, or
    reversed. What is not redrawn stays, as in a terminal; and a character
    twice as wide as a column takes two cells, whose second is cleared when the
    first is written over, as terminals do.
    """

    def __init__(self, rows, cols):
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.pending = b""
        # How what is written from now on is shown.
        self.fg = None
        self.attrs = PLAIN
        self.resize(rows, cols)

    def resize(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.x = self.y = 0
        self.cells = [[" "] * cols for _ in range(rows)]
        self.halves = [[False] * cols for _ in range(rows)]
        self.looks = [[HOW_PLAIN] * cols for _ in range(rows)]

    def blank(self):
        self.cells = [[" "] * self.cols for _ in range(self.rows)]
        self.halves = [[False] * self.cols for _ in range(self.rows)]
        self.looks = [[HOW_PLAIN] * self.cols for _ in range(self.rows)]

    def how_now(self):
        """How what is written from now on is shown."""
        return self.fg, self.attrs

    def how(self, wanted):
        """How `wanted` is shown where it is first on a row: its colour and its
        attributes; None where it is nowhere."""
        for row, looks in zip(self.cells, self.looks):
            at = "".join(row).find(wanted)
            if at != -1:
                return looks[at]
        return None

    def feed(self, data):
        data, self.pending = self.pending + data, b""
        # An escape sequence cut in two reads is kept whole.
        last = data.rfind(ESC)
        if last != -1 and not whole(data[last:]):
            data, self.pending = data[:last], data[last:]
        self.show(self.decoder.decode(data))

    def show(self, text):
        at = 0
        for found in ESCAPES.finditer(text):
            self.puts(text[at:found.start()])
            self.does(found.group())
            at = found.end()
        self.puts(text[at:])

    def puts(self, text):
        for char in text:
            if char == "\r":
                self.x = 0
            elif char == "\n":
                self.y += 1
                if self.y >= self.rows:
                    self.cells.pop(0)
                    self.cells.append([" "] * self.cols)
                    self.halves.pop(0)
                    self.halves.append([False] * self.cols)
                    self.looks.pop(0)
                    self.looks.append([HOW_PLAIN] * self.cols)
                    self.y = self.rows - 1
            elif char == "\b":
                self.x = max(self.x - 1, 0)
            elif " " <= char != "\x7f" and self.x < self.cols:
                self.put(char)

    def put(self, char):
        """One character where the cursor is, and the cursor after it."""
        x, y = self.x, self.y
        row, halves, looks = self.cells[y], self.halves[y], self.looks[y]
        how = self.how_now()
        # On the second half of a wide character: that character is gone.
        if x > 0 and halves[x]:
            row[x - 1] = " "
            looks[x - 1] = HOW_PLAIN
            halves[x] = False
        if unicodedata.east_asian_width(char) in "WF" and x + 1 < self.cols:
            # It takes the next cell too. Was that the first half of a wide
            # character, the second is gone.
            if x + 2 < self.cols and halves[x + 2]:
                row[x + 2] = " "
                looks[x + 2] = HOW_PLAIN
                halves[x + 2] = False
            row[x] = char
            row[x + 1] = ""
            halves[x + 1] = True
            looks[x] = looks[x + 1] = how
            self.x = x + 2
        else:
            row[x] = char
            # On a wide character: its other half is gone.
            if x + 1 < self.cols and halves[x + 1]:
                row[x + 1] = " "
                looks[x + 1] = HOW_PLAIN
                halves[x + 1] = False
            looks[x] = how
            self.x = x + 1

    def does(self, seq):
        if seq[1] != "[":
            return
        asked, final = seq[2:-1], seq[-1]
        if asked.startswith("?"):
            # The alternate screen starts out blank.
            if asked == "?1049h":
                self.blank()
            return
        if final == "m":
            self.style(asked)
            return
        try:
            numbers = [int(part or 1) for part in asked.split(";")]
        except ValueError:
            return
        first = max(numbers[0], 1)
        second = max(numbers[1], 1) if len(numbers) > 1 else 1
        if final in "Hf":
            self.y, self.x = first - 1, second - 1
        elif final == "A":
            self.y -= first
        elif final == "B":
            self.y += first
        elif final == "C":
            self.x += first
        elif final == "D":
            self.x -= first
        elif final in "G`":
            self.x = first - 1
        elif final == "d":
            self.y = first - 1
        elif final == "J" and numbers[0] in (2, 3):
            self.blank()
        elif final == "K":
            row, halves, looks = self.cells[self.y], self.halves[self.y], self.looks[self.y]
            if numbers[0] == 0:
                row[self.x:] = [" "] * (self.cols - self.x)
                halves[self.x:] = [False] * (self.cols - self.x)
                looks[self.x:] = [HOW_PLAIN] * (self.cols - self.x)
            elif numbers[0] == 1:
                row[: self.x + 1] = [" "] * (self.x + 1)
                halves[: self.x + 1] = [False] * (self.x + 1)
                looks[: self.x + 1] = [HOW_PLAIN] * (self.x + 1)
            else:
                self.cells[self.y] = [" "] * self.cols
                self.halves[self.y] = [False] * self.cols
                self.looks[self.y] = [HOW_PLAIN] * self.cols
        self.x = min(max(self.x, 0), self.cols - 1)
        self.y = min(max(self.y, 0), self.rows - 1)

    def style(self, asked):
        """`\\x1b[…m`: how what is written from now on is shown. Only what ratatui
        asks for is understood: a colour by its place in the palette, and bold,
        dim, and reversed."""
        try:
            numbers = [int(part or 0) for part in asked.split(";")]
        except ValueError:
            return
        at = 0
        while at < len(numbers):
            number = numbers[at]
            if number == 0:
                self.fg, self.attrs = None, PLAIN
            elif number in (BOLD, DIM, REVERSED):
                self.attrs = self.attrs | {number}
            elif number == 22:
                self.attrs = self.attrs - {BOLD, DIM}
            elif number == 27:
                self.attrs = self.attrs - {REVERSED}
            elif 30 <= number <= 37 or 90 <= number <= 97:
                self.fg = number - 30 if number < 90 else number - 82
            elif number == 39:
                self.fg = None
            elif number in (38, 48, 58):
                # The colour itself is in what follows: `5` and a place in the
                # palette, or `2` and red, green, and blue.
                if at + 1 >= len(numbers):
                    return
                if number == 38 and numbers[at + 1] == 5:
                    self.fg = numbers[at + 2] if at + 2 < len(numbers) else -1
                at += 2 if numbers[at + 1] == 5 else 4
            at += 1


class Keys:
    """What xterm sends."""

    ENTER, TAB, ESC, BACKSPACE = "\r", "\t", "\x1b", "\x7f"
    F1, F2, F3, F4 = "\x1bOP", "\x1bOQ", "\x1bOR", "\x1bOS"
    UP, DOWN, LEFT, RIGHT = "\x1b[A", "\x1b[B", "\x1b[D", "\x1b[C"
    HOME, END, DELETE = "\x1b[H", "\x1b[F", "\x1b[3~"
    PAGE_UP, PAGE_DOWN = "\x1b[5~", "\x1b[6~"
    CTRL_C, CTRL_S, CTRL_U = "\x03", "\x13", "\x15"


class Tui:
    """One `kard-tui` on a pseudo-terminal: keys in, and what it drew."""

    def __init__(
        self, binary, home, name, settings=None, mode=0o600, through=None, file=None, text=None
    ):
        """`through` starts kard-tui in this one's place, as `kard <file>` does;
        `file` is the settings file, `text` what it says where it is not the
        `key = value` lines of `settings`."""
        self.name = name
        self.through = binary if through is None else through
        self.binary = binary
        self.home = home
        self.config = home / f"{name}.conf" if file is None else file
        self.config.write_text(
            text
            if text is not None
            else "# written by tui-e2e.py\n"
            + "".join(f"{key} = {value}\n" for key, value in settings.items())
        )
        os.chmod(self.config, mode)
        self.cols = COLS
        self.process = None
        self.raw = b""
        self.lock = threading.Lock()
        self.screen = Screen(ROWS, COLS)
        self.ended = threading.Event()

    def start(self):
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        self.mode = termios.tcgetattr(slave)
        env = dict(os.environ, TERM="xterm-256color")
        # A program asks the terminal how large it is, not these.
        env.pop("COLUMNS", None)
        env.pop("LINES", None)
        env.pop("NO_COLOR", None)
        self.process = subprocess.Popen(
            # The file of settings on its own, as `kard <file>` passes it on.
            [sys.executable, "-I", "-c", CTTY, str(self.through), str(self.config)],
            cwd=self.home,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
        )
        os.close(slave)
        self.master = master
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                # The other end of the terminal is gone: kard-tui left.
                break
            if not data:
                break
            with self.lock:
                self.raw += data
                self.screen.feed(data)
        self.ended.set()

    # ------------------------------------------------------------ what is on

    def rows(self):
        with self.lock:
            return ["".join(row).rstrip() for row in self.screen.cells]

    def flat(self):
        """The whole screen as one text. The frame around and between the panes
        is whitespace here, so that a line that was wrapped reads on."""
        return " ".join(FRAME.sub(" ", "\n".join(self.rows())).split())

    def top(self):
        """The title row."""
        return self.rows()[0]

    def typing(self):
        """Whether the message line has its prompt: the focus is on it. (Keys
        do different things either side of Tab.)"""
        with self.lock:
            footer = "".join(self.screen.cells[-1])
            return "INSERT" in footer

    def focus(self, on):
        """Puts the focus on the message line, or back on the conversations."""
        if self.typing() != on:
            self.press(Keys.TAB)
        return self.until(lambda: self.typing() == on, 5)

    def wait_for(self, wanted, timeout=20.0):
        """True once `wanted` is anywhere on the screen, spacing aside."""
        wanted = " ".join(wanted.split())
        return self.until(
            lambda: wanted in self.flat() or wanted in " ".join(" ".join(self.message_rows()).split()),
            timeout,
        )

    def message_rows(self):
        """Read wrapped lines in the message pane without conversation rows between them."""
        lines = []
        for row in self.rows():
            _, _, right = row.removeprefix("││").partition("││")
            if right:
                lines.append(right.removesuffix("││").strip())
        return lines

    def wait_message(self, body, *, sender=None, status=None, timeout=20):
        def matches():
            rows = self.message_rows()
            for header, text in zip(rows, rows[1:]):
                found = re.fullmatch(r"(.+) \| ([0-2]\d:[0-5]\d)(?: \| (.+))?", header)
                if (
                    found
                    and text == body
                    and (sender is None or found[1] == sender)
                    and (status is None or " ".join((found[3] or "").split()) == status)
                ):
                    return True
            return False
        return self.until(matches, timeout)

    def wait_top(self, wanted, timeout=20.0):
        """True once `wanted` is in the title row."""
        return self.until(lambda: wanted in self.top(), timeout)

    def without(self, unwanted, timeout=20.0):
        """True once `unwanted` is nowhere on the screen, spacing aside."""
        unwanted = " ".join(unwanted.split())
        return self.until(lambda: unwanted not in self.flat(), timeout)

    def how(self, wanted):
        """How `wanted` is shown where it is first on the screen: its colour and
        its attributes; None where it is nowhere."""
        with self.lock:
            return self.screen.how(wanted)

    def settled(self, timeout=30.0):
        """True once nothing on the screen is still being sent."""
        return self.until(lambda: "… sending" not in self.flat(), timeout)

    def until(self, holds, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if holds():
                return True
            if self.ended.is_set() or time.monotonic() > deadline:
                return False
            time.sleep(0.05)

    # ------------------------------------------------------------- what goes in

    def press(self, *keys):
        for key in keys:
            os.write(self.master, key.encode())
            # One key at a time: an Esc on its own is the Esc key only when
            # nothing follows it at once.
            time.sleep(0.03)

    def type(self, text):
        os.write(self.master, text.encode())

    def command(self, text):
        self.press(":")
        self.type(text)
        self.press(Keys.ENTER)

    def paste(self, text):
        self.type(f"\x1b[200~{text}\x1b[201~")

    def resize(self, rows, cols):
        with self.lock:
            self.screen.resize(rows, cols)
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    # --------------------------------------------------------- the terminal

    def modes(self):
        """Whether the terminal's canonical input, echo, and signal keys are on."""
        flags = termios.tcgetattr(self.master)[3]
        return tuple(bool(flags & flag) for flag in (termios.ICANON, termios.ECHO, termios.ISIG))

    def took_over(self):
        """Raw mode, the alternate screen, pastes as such, and no cursor, in
        that order."""
        marks = (b"\x1b[?1049h", b"\x1b[?2004h", b"\x1b[?25l")
        at = [self.raw.find(mark) for mark in marks]
        return (
            all(where != -1 for where in at)
            and at == sorted(at)
            and self.modes() == (False, False, False)
        )

    def gave_back(self):
        """The terminal as it was found, and nothing written after."""
        return (
            self.raw.endswith(b"\x1b[?1049l\x1b[?2004l\x1b[?25h")
            and self.modes() == (True, True, True)
            and termios.tcgetattr(self.master)[:4] == self.mode[:4]
        )

    def exit_code(self, timeout=20.0):
        self.ended.wait(timeout)
        return self.process.wait(timeout=timeout)

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        try:
            self.press(Keys.CTRL_C)
            self.process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()

    def shown(self):
        return "\n".join(
            f"{number:>3} │{row:<{self.cols}}│" for number, row in enumerate(self.rows(), 1)
        )


def listed(who, prefix):
    """What the conversations list says of the one whose code starts with
    `prefix`: the name a file gave them, and what is at the end of their row, a
    count of what is unread or nothing. Whoever is no buddy is a question mark
    and their whole code, and has no name. None where they are not in it."""
    for row in who.rows():
        found = re.search(rf"[> ] \? {prefix}\s*(\(\d+\))?\s*│", row)
        if found:
            return None, found[1]
        found = re.search(rf"[> ] (\S+) · {prefix[:8]}\s*(\(\d+\))?\s*│", row)
        if found:
            return found[1], found[2]
    return None


def grouped(who, name):
    """What the conversations list says of the group `name`: what is unread at
    the end of its row, or nothing. None where it is not in it."""
    for row in who.rows():
        found = re.search(rf"[>* ] # {re.escape(name)}(\s*\(\d+\))?\s*│", row)
        if found:
            return (found[1] or "").strip()
    return None


def closed_port():
    """A port nothing listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def split_proxy(address):
    """`socks5://host:port`, `http://[::1]:port`, or either with a login as
    `user:password@`, as the settings file has it."""
    found = re.fullmatch(
        r"(socks5|http)://(?:([^:/@]+)(?::([^@/]+))?@)?(\[[^\]]+\]|[^:/]+):(\d+)", address
    )
    if found is None:
        raise SystemExit(f"--proxy is written like socks5://127.0.0.1:1080, not {address}")
    settings = {"proxy": found[1], "proxy-host": found[4], "proxy-port": found[5]}
    if found[2] is not None:
        settings["proxy-user"] = found[2]
        settings["proxy-password"] = found[3] or ""
    return settings


def said(path):
    """What a settings file says: its settings, key by key; its groups, by name;
    and its buddies, in order, each with the text of the public identity that
    stands under `public`."""
    values, groups, buddies = {}, {}, []
    section, carried = None, None
    for raw in path.read_text().splitlines():
        if raw[:1] in (" ", "\t"):
            # A line of a public identity: it carries the one above it on.
            if carried is not None:
                carried.append(raw.strip())
            continue
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            kind, _, name = line[1 : line.rfind("]")].partition(" ")
            section = (kind, name.strip())
            if kind == "buddy":
                buddies.append([name.strip(), []])
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if section is None:
            values[key] = value
        elif section[0] == "group" and key == "members":
            groups[section[1]] = [member.strip() for member in value.split(",")]
        elif section[0] == "buddy" and key == "public":
            carried = buddies[-1][1]
            if value:
                carried.append(value)
    return values, groups, [[name, "\n".join(text)] for name, text in buddies]


def buddy_section(public):
    """A buddy's section of a settings file, as kard-tui writes it: the text of
    their public identity file, indented under `public`."""
    lines = public.read_text().strip().splitlines()
    return f"\n[buddy {public.stem}]\npublic =\n" + "".join(
        f"    {line}\n" for line in lines
    )


def local_relay():
    """local-e2e.py, for the `Relay` that starts and stops `wrangler dev`."""
    spec = importlib.util.spec_from_file_location(
        "kard_local_e2e", ROOT / "scripts" / "local-e2e.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(options, checks, home, relay, tuis):
    def kard(*words):
        return subprocess.run(
            [options.kard, *words], cwd=home, capture_output=True, text=True, check=True
        ).stdout

    proxy = options.proxy_settings

    def settings(name, key, **more):
        values = {
            "relay": options.endpoint,
            "key": str(home / f"{key}.key"),
            "name": "",
            "token-file": str(options.token_file) if options.token_file else "",
            "proxy": "none",
            "proxy-host": "",
            "proxy-port": "",
            "proxy-user": "",
            "proxy-password": "",
        }
        values.update(proxy)
        values.update(more)
        return values

    def start(name, key, mode=0o600, **more):
        made = Tui(options.kard_tui, home, name, settings(name, key, **more), mode)
        tuis.append(made)
        made.start()
        return made

    # ------------------------------------------------------------ identities
    # Before any client starts: one that cannot find its key stays in the
    # settings, and nothing brings it out of there.
    ids = {}
    for who in ("alice", "bob", "carol", "frank"):
        kard("keygen", "--out", f"{who}.key")
        kard("export", "--key", f"{who}.key", "--out", f"{who}.pub")
        ids[who] = kard("id", "--key", f"{who}.key").strip()
    a16, b16, c16, f16 = (ids[who][:PREFIX] for who in ("alice", "bob", "carol", "frank"))
    public = {who: (home / f"{who}.pub").read_text().strip() for who in ids}

    # Alice's settings hold a password, to see that it stays where it is. With
    # a proxy that asks for one it is the proxy's own: a SOCKS5 proxy that does
    # not ask is not shown a throwaway one.
    secret = proxy.get("proxy-password") or secrets.token_urlsafe(24)
    alice = start(
        "alice", "alice", **{"proxy-user": proxy.get("proxy-user", "alice"), "proxy-password": secret}
    )
    bob = start("bob", "bob")
    for who in (alice, bob):
        who.wait_for(" kard ")
    via = f"{proxy['proxy'].upper()} · " if proxy else ""

    for who in (alice, bob):
        checks.that(
            f"{who.name}: the terminal is taken over: raw mode, the alternate screen, "
            "pastes as such, and no cursor",
            who.took_over(),
        )
        checks.that(
            f"{who.name}: connected, and the title shows the identity and connection",
            who.wait_top("● Online", 90)
            and who.top().startswith(f"┌ kard / {who.name} ")
            and who.top().endswith(f"{via}● Online ┐"),
            who.top(),
        )
        checks.that(
            f"{who.name}: the dot and the word are green, as what is up",
            who.how("● Online") == (GREEN, PLAIN),
            str(who.how("● Online")),
        )

    # ------------------------------------------------------------------ keys
    alice.command("help")
    checks.that(":help shows the keys", alice.wait_for("Ctrl+C            leave kard-tui"))
    checks.that(
        "with what the marks after a message mean, and the whole fingerprint of this identity",
        alice.wait_for("✓ means the relay says it forwarded the message. 2/2 counts copies.")
        and alice.wait_for(f"me alice · {ids['alice']}")
        and alice.wait_for(f"Relay {options.endpoint}"),
        alice.shown(),
    )
    checks.that(
        "with how to mark a row, to pass a message on, and to keep a group, and that none of it "
        "is checked on the wire",
        alice.wait_for("Space mark another one to send to as well: one message, a copy for each")
        and alice.wait_for("f pass a message on: Enter over one, then choose whom it goes to")
        and alice.wait_for("F4 keep the chosen group in the settings file")
        and alice.wait_for("cc says who else a message went to, and forwarded")
        and alice.wait_for("nothing on the wire checks any of it."),
        alice.shown(),
    )
    alice.press(Keys.ESC)
    checks.that("and any key closes them", alice.without("Ctrl+C            leave kard-tui"))

    # ---------------------------------------------------------- a conversation
    alice.command("add")
    checks.that(":add asks for a public identity file", alice.wait_for(" Add a buddy "))
    alice.type("bob.pub")
    alice.press(Keys.ENTER)
    checks.that(
        "the conversation is in the list, named after the file",
        alice.wait_for(f"bob · {b16[:8]}") and alice.wait_for("added bob.pub"),
    )
    checks.that("Tab puts the focus on the message", alice.focus(True))
    alice.type("hello from alice")
    checks.that(
        "what is typed is shown on the line below",
        alice.wait_for("> hello from alice"),
        alice.shown(),
    )
    alice.press(Keys.ENTER)
    checks.that(
        "the message is sent, and what the relay said of it is shown with it",
        alice.wait_message("hello from alice", sender="alice", status="✓"),
        alice.shown(),
    )
    checks.that(
        "the sender is cyan, the success badge is green, and the body uses the default color",
        alice.how("alice |") == (CYAN, frozenset({BOLD}))
        and alice.how("✓") == (GREEN, PLAIN)
        and alice.how("hello from alice") == HOW_PLAIN,
        alice.shown(),
    )

    checks.that(
        "the other side gets it, under whoever signed it: the list shows a question mark and "
        "their whole code, the pane says they are no buddy",
        bob.wait_message("hello from alice", sender=f"?{a16}")
        and bob.wait_for(f"? not a buddy · {a16}")
        and listed(bob, a16) == (None, None)
        and bob.how("> ? ") == (None, frozenset({REVERSED}))
        and bob.how("hello from alice") == HOW_PLAIN
        and bob.how("? not a buddy") == (YELLOW, PLAIN),
        bob.shown(),
    )
    checks.that(
        "and is told what that means, until a public identity file is given",
        bob.wait_for("Not a buddy: whoever signed what is here"),
    )
    checks.that(
        "both clients show the nickname and local time above the body",
        alice.wait_message("hello from alice", sender="alice", status="✓")
        and bob.wait_message("hello from alice", sender=f"?{a16}"),
    )
    bob.command(f"add {home / 'alice.pub'}")
    checks.that(
        "a public identity file names the conversation, and the warning goes",
        bob.until(lambda: listed(bob, a16) == ("alice", None), 10)
        and bob.without("Not a buddy: whoever signed"),
        bob.shown(),
    )
    checks.that(
        "and each buddy added is kept in the settings file, their public identity in it",
        said(alice.config)[2] == [["bob", public["bob"]]]
        and said(bob.config)[2] == [["alice", public["alice"]]],
    )

    original = alice.config.read_text()
    alice.config.write_text(original + "\n[group check-reload]\nmembers = bob\n")
    alice.focus(False)
    alice.command("reload")
    checks.that(
        "a group edited on disk appears after :reload while the conversation stays open",
        alice.wait_for("contacts and groups reloaded")
        and alice.wait_for("# check-reload")
        and alice.wait_message("hello from alice", sender="alice", status="✓")
        and alice.wait_top("● Online"),
    )
    alice.config.write_text(original)
    alice.command("reload")
    checks.that("removing the group from config also refreshes the list", alice.without("# check-reload"))
    alice.focus(True)

    # ------------------------------------------------------------------ a group
    # A group is what each client has for it, a convention between kard-tui's:
    # each message is sealed for every member and sent on its own, and says it
    # is for the group. Nothing on the wire says so. A file written by hand: a
    # group, and the two buddies in it. Started as `kard <file>`, which becomes
    # kard-tui.
    frank_file = home / "frank.config"
    frank_settings = settings("frank", "frank")
    frank_settings["key"] = ""
    frank_settings["private-key"] = (home / "frank.key").read_bytes().hex()
    frank = Tui(
        options.kard_tui,
        home,
        "frank",
        through=options.kard,
        file=frank_file,
        text="# written by hand, for tui-e2e.py\n"
        + "".join(f"{key} = {value}\n" for key, value in frank_settings.items())
        + "\n[group friends]\nmembers = alice, bob\n"
        + buddy_section(home / "alice.pub")
        + buddy_section(home / "bob.pub"),
    )
    tuis.append(frank)
    frank.start()
    checks.that(
        "`kard <file>` connects as the identity embedded in the file",
        frank.wait_top("● Online", 90) and frank.top().startswith("┌ kard / frank "),
        frank.top(),
    )
    checks.that(
        "the group and the buddies in the file are in the list from the start, the group chosen "
        "as one inverted line, with a line of its own between it and the buddies",
        frank.wait_for("# friends · alice, bob")
        and frank.wait_for(f"alice · {a16[:8]}")
        and frank.wait_for(f"bob · {b16[:8]}")
        and frank.how("> # friends") == (None, frozenset({REVERSED}))
        and any(re.fullmatch(r"││─+││.*", row) for row in frank.rows()),
        frank.shown(),
    )
    checks.that(
        "and the group says what it is: a convention between clients, which nothing on the wire checks",
        frank.wait_for("A group is a convention between kard-tui's")
        and frank.wait_for("Nothing on the wire checks that."),
        frank.shown(),
    )
    frank.command("open #friends")
    frank.press("i")
    checks.that("i enters Insert mode", frank.wait_for("INSERT") and frank.typing())
    frank.type("hi all")
    frank.press(Keys.ESC, ":")
    checks.that("Esc preserves the draft and : starts Command mode", frank.wait_for("COMMAND"))
    frank.type("send")
    frank.press(Keys.ENTER)
    checks.that(
        "a message to the group is sent to each member: one line, with what became of it for both",
        frank.wait_message("hi all", status="✓ 2/2"),
        frank.shown(),
    )
    # What a message says of itself is read from a buddy's only. Alice and Bob
    # have no public identity file for Frank yet: to them it is a stranger's
    # message, shown whole as it came, and no group is taken in.
    checks.that(
        "it comes to each of them as a stranger's: in the list a question mark and their code in "
        "yellow, with what is unread in yellow too",
        alice.until(lambda: listed(alice, f16) == (None, "(1)"), 20)
        and bob.until(lambda: listed(bob, f16) == (None, "(1)"), 20)
        and alice.how(f"? {f16}") == (YELLOW, PLAIN),
        f"{listed(alice, f16)} {listed(bob, f16)} {alice.shown()}",
    )
    alice.focus(False)
    alice.press(Keys.DOWN)
    bob.press(Keys.DOWN)
    checks.that(
        "and what a stranger's message says of a group is not taken at their word: shown whole as "
        "it came, under the warning, and no group is taken in",
        alice.wait_for("[kard-tui 1]")
        and bob.wait_for("[kard-tui 1]")
        and alice.wait_for("Not a buddy: whoever signed what is here")
        and grouped(alice, "friends") is None
        and grouped(bob, "friends") is None,
        f"{alice.shown()}\n{bob.shown()}",
    )
    alice.press(Keys.F3)
    alice.type("frank.pub")
    alice.press(Keys.ENTER)
    bob.press(Keys.F3)
    bob.type("frank.pub")
    bob.press(Keys.ENTER)
    checks.that(
        "a public identity file makes him a buddy of each, kept in their settings files",
        alice.wait_for("added frank.pub")
        and bob.wait_for("added frank.pub")
        and said(alice.config)[2] == [["bob", public["bob"]], ["frank", public["frank"]]]
        and said(bob.config)[2] == [["alice", public["alice"]], ["frank", public["frank"]]],
        f"{said(alice.config)[2][0][0]} {said(bob.config)[2][0][0]}",
    )
    frank.focus(True)
    frank.type("again")
    frank.press(Keys.ENTER)
    checks.that(
        "from a buddy, a message that says it is for a group brings the group in: over the buddies, "
        "unread counted at it, and nothing at his own row",
        frank.wait_message("again", status="✓ 2/2")
        and alice.until(lambda: grouped(alice, "friends") == "(1)", 20)
        and bob.until(lambda: grouped(bob, "friends") == "(1)", 20)
        and listed(alice, f16) == ("frank", None)
        and listed(bob, f16) == ("frank", None)
        and alice.how("# friends") == (MAGENTA, frozenset({BOLD}))
        and alice.how("(1)") == (YELLOW, PLAIN),
        f"{alice.shown()}\n{bob.shown()}",
    )
    alice.press(Keys.UP, Keys.UP)
    checks.that(
        "chosen, it says it was told of by its members' messages, is not in the settings file yet, "
        "and how to keep it",
        alice.wait_for("# friends · frank, bob")
        and alice.wait_message("again", sender="frank")
        and alice.wait_for(
            "Told of by its members' messages, and not in the settings file yet: F4 keeps it "
            "there, and d forgets it for now."
        )
        and alice.wait_for("A group is a convention between kard-tui's")
        and alice.until(lambda: grouped(alice, "friends") == "", 5),
        alice.shown(),
    )
    alice.focus(True)
    alice.type("hello frank")
    alice.press(Keys.ENTER)
    checks.that(
        "what is said there goes to each member as a message of its own, and is in the group",
        alice.wait_message("hello frank", status="✓ 2/2")
        and frank.wait_message("hello frank", sender="alice")
        and frank.how("alice |") == (YELLOW, frozenset({BOLD})),
        f"{alice.shown()}\n{frank.shown()}",
    )
    alice.press(Keys.TAB, Keys.DOWN, Keys.DOWN)
    checks.that(
        "and only there: the conversation with him has none of it",
        alice.wait_for("[kard-tui 1]") and alice.without("hello frank"),
        alice.shown(),
    )
    alice.press(Keys.UP, Keys.UP, Keys.F4)
    checks.that(
        "F4 keeps a group its members told of in the settings file, with who they said is in it",
        alice.wait_for("kept friends in the settings file")
        and alice.without("Told of by its members' messages")
        and said(alice.config)[1] == {"friends": ["frank", "bob"]},
        f"{alice.shown()}\n{said(alice.config)[1]}",
    )

    # -------------------------------------------------------------------- a cc
    # One message to more than one: a row is marked with Space, and each copy
    # says who else got it. What is said that way is the sender's word.
    alice.press(Keys.DOWN, Keys.DOWN, " ")
    checks.that(
        "Space marks a row to send to as well: a star on it, and the hint says where one message goes",
        alice.wait_for(">* frank") and alice.wait_for("to frank as well · Space unmarks"),
        alice.shown(),
    )
    alice.press(Keys.UP)
    checks.that(
        "the star stays on the row, in the colour of what goes from here",
        alice.how("* frank") == (CYAN, PLAIN),
        f"{alice.how('* frank')} {alice.shown()}",
    )
    alice.command("clearcc")
    checks.that(":clearcc clears the mark", alice.without("* frank"))
    alice.command("cc frank")
    checks.that(":cc marks a named conversation", alice.wait_for("* frank"))
    bob.command("open alice")
    alice.press(Keys.TAB)
    alice.type("fyi")
    checks.that(
        "while typing, the hint says Enter sends to them too",
        alice.wait_for("> fyi") and alice.wait_for("to frank as well · Enter sends to them too"),
        alice.shown(),
    )
    frank.focus(False)
    frank.press(Keys.DOWN)
    alice.press(Keys.ENTER)
    checks.that(
        "one message, a copy for each, and under each who else the sender says got it",
        alice.wait_message("fyi", status="✓")
        and alice.until(lambda: "* frank" not in alice.flat(), 5)
        and bob.wait_for("fyi")
        and bob.wait_for("cc frank")
        and frank.wait_for("fyi")
        and frank.wait_for("cc bob"),
        f"{alice.shown()}\n{bob.shown()}\n{frank.shown()}",
    )

    # ------------------------------------------------------- passing a message on
    # A message is passed on with f: looked over, picked with Enter, and sent
    # to whoever is chosen. It then says whose words it holds, on the sender's
    # word as well.
    bob.focus(True)
    bob.type("from bob")
    bob.press(Keys.ENTER)
    alice.focus(False)
    alice.wait_for("from bob")
    alice.command("forward")
    checks.that(
        ":forward looks over the messages to pass one on: the newest first, and only that one shown",
        alice.wait_for("Pass on · 3 of 3")
        and alice.wait_for("from bob")
        and alice.without("fyi"),
        alice.shown(),
    )
    alice.press(Keys.UP)
    checks.that(
        "Up goes back through them",
        alice.wait_for("Pass on · 2 of 3")
        and alice.wait_for("fyi")
        and alice.without("from bob"),
        alice.shown(),
    )
    alice.press("j", Keys.ENTER)
    checks.that(
        "Enter picks it, and the hint says how to choose whom it goes to",
        alice.wait_for("Up, Down choose whom · Space mark more · Enter pass it on · Esc cancel")
        and alice.wait_for("fyi"),
        alice.shown(),
    )
    alice.press(Keys.DOWN, Keys.ENTER)
    checks.that(
        "and Enter passes it on, saying whose words it holds here and there",
        alice.wait_for("passed on to frank")
        and alice.wait_for("forwarded from bob")
        and frank.wait_for("forwarded from bob · alice's word")
        and frank.until(lambda: "from bob" in frank.message_rows(), 5),
        f"{alice.shown()}\n{frank.shown()}",
    )
    frank.press(Keys.UP, "f")
    checks.that(
        "what was said in a group is passed on the same way",
        frank.wait_for("Pass on · 3 of 3") and frank.wait_message("hello frank", sender="alice"),
        frank.shown(),
    )
    frank.press(Keys.ENTER, Keys.DOWN, Keys.ENTER)
    checks.that(
        "and it says where it was said, as the one passing it on says",
        frank.wait_for("passed on to alice")
        and alice.wait_for("forwarded from me, in # friends · frank's word")
        and alice.until(lambda: "hello frank" in alice.message_rows(), 5),
        f"{alice.shown()}\n{frank.shown()}",
    )

    # ------------------------------------------------- a group forgotten for now
    bob.focus(False)
    bob.command("open #friends")
    bob.press("d")
    checks.that(
        "d forgets a group only its members told of, for this session, and says so",
        bob.wait_for(
            "forgot friends: its members' messages told of it; it is not taken in again this session"
        )
        and bob.until(lambda: grouped(bob, "friends") is None, 5)
        and bob.wait_for("> alice"),
        bob.shown(),
    )
    frank.press(Keys.UP, Keys.TAB)
    frank.type("once more")
    frank.press(Keys.ENTER)
    bob.press(Keys.DOWN)
    checks.that(
        "what comes for it after that is in the conversation with the one who sent it, and says "
        "it was for the group",
        frank.wait_message("once more", status="✓ 2/2")
        and alice.until(lambda: grouped(alice, "friends") == "(1)", 20)
        and bob.wait_for("said for # friends: not taken in here")
        and bob.until(lambda: "once more" in bob.message_rows(), 5),
        f"{bob.shown()}\n{alice.shown()}",
    )
    alice.press("d")
    bob.press("d")
    checks.that(
        "forgetting a buddy also removes them from saved groups",
        alice.wait_for(f"forgot frank {f16}")
        and bob.wait_for(f"forgot frank {f16}")
        and said(alice.config)[1] == {"friends": ["bob"]}
        and said(alice.config)[2] == [["bob", public["bob"]]]
        and said(bob.config)[1] == {}
        and said(bob.config)[2] == [["alice", public["alice"]]],
        f"{alice.shown()}\n{bob.shown()} {said(alice.config)[1:]} {said(bob.config)[1:]}",
    )
    frank.focus(False)
    frank.press(Keys.UP, "d")
    checks.that(
        "a group in the file is not forgotten with d, and that is said",
        frank.wait_for("friends is a group: it is in the settings file, and d forgets a buddy")
        and frank.how("> # friends") == (None, frozenset({REVERSED})),
        frank.shown(),
    )
    frank.press(Keys.DOWN, "d")
    checks.that(
        "forgetting a buddy updates groups and preserves the embedded identity",
        frank.wait_for(f"forgot alice {a16}")
        # The group stays with its other member, in its own colour.
        and frank.how("# friends") == (MAGENTA, frozenset({BOLD}))
        and said(frank_file)[1] == {"friends": ["bob"]}
        and said(frank_file)[2] == [["bob", public["bob"]]]
        and secrets.compare_digest(
            said(frank_file)[0].get("private-key", ""), frank_settings["private-key"]
        )
        and frank_settings["private-key"].encode() not in frank.raw,
        frank.shown(),
    )

    # -------------------------------------------------------- typing and pastes
    bob.focus(True)
    bob.type("a, ")
    bob.paste("pasted line one\r\npasted line two")
    bob.type(" b")
    checks.that(
        "a bracketed paste goes in as one text, a line break becoming a space",
        bob.wait_for("> a, pasted line one pasted line two b"),
        bob.shown(),
    )
    bob.press(Keys.CTRL_U)
    checks.that("Ctrl+U clears what was typed", bob.without("pasted line one"))
    bob.type("你好，bob 收到")
    bob.press(Keys.ENTER)
    checks.that(
        "what a keyboard sent in UTF-8 is shown as it was typed, and sent",
        bob.wait_message("你好，bob 收到", status="✓"),
        bob.shown(),
    )
    checks.that(
        "and arrives as it was typed",
        alice.wait_for("你好，bob 收到"),
        alice.shown(),
    )

    # Longer than a row, and not a space in it: as Chinese is written.
    long = "今天天气不错我们一起去吃饭吧" * 4
    bob.type(long)
    bob.press(Keys.ENTER)
    checks.that(
        "a long message without spaces starts on the row of its marker, all of it there",
        alice.until(lambda: alice.flat().count("今") == long.count("今"), 20)
        and alice.wait_for("今天天气不错我们一起去吃饭吧"),
        alice.shown(),
    )

    # -------------------------------------------------------------- settings
    alice.press(Keys.F2)
    checks.that(
        "F2 shows the settings: the relay, the key, the token file, and the way there",
        alice.wait_for(" Settings ")
        and alice.wait_for(f"relay           {options.endpoint}")
        and alice.wait_for(f"key file        {home / 'alice.key'}")
        and alice.wait_for(f"proxy           {proxy.get('proxy', 'none')}"),
        alice.shown(),
    )
    checks.that(
        "the password is stars",
        alice.wait_for(f"proxy password  {'*' * len(secret)}"),
        alice.shown(),
    )
    alice.press(Keys.DOWN, Keys.DOWN, Keys.DOWN)
    following = {"none": "socks5", "socks5": "http", "http": "none"}
    alice.press(Keys.ENTER)
    checks.that(
        "Enter on the proxy takes the next way",
        alice.wait_for(f"proxy           {following[proxy.get('proxy', 'none')]}"),
    )
    alice.press(Keys.ENTER, Keys.ENTER)
    checks.that(
        "and three bring the first back",
        alice.wait_for(f"proxy           {proxy.get('proxy', 'none')}"),
    )
    alice.press(Keys.ESC)
    checks.that(
        "Esc leaves the settings, and drops what was changed there",
        alice.without(" Settings "),
    )
    was = alice.config.read_bytes()

    # Saved with a relay nothing answers at, which can be seen, and then as it
    # was.
    dead = f"ws://localhost:{closed_port()}/v1/ws"

    def relay_field(tui, text):
        tui.press(Keys.F2, Keys.ENTER, Keys.HOME)
        tui.press(*([Keys.DELETE] * 80))
        tui.type(text)
        tui.press(Keys.CTRL_S)

    relay_field(bob, dead)
    checks.that(
        "Ctrl+S saves what was changed, leaves the settings, and connects from it",
        bob.without(" Settings ") and bob.wait_top("could not connect: ", 60),
        bob.top(),
    )
    after = said(bob.config)
    checks.that(
        "the settings file has what was saved and the buddy there before, 0600, with nothing left beside it",
        after[0] == settings("bob", "bob", relay=dead)
        and after[2] == [["alice", public["alice"]]]
        and stat.S_IMODE(bob.config.stat().st_mode) == 0o600
        and not bob.config.with_suffix(".conf.new").exists(),
        ", ".join(f"{key}={value}" for key, value in after[0].items()),
    )
    relay_field(bob, options.endpoint)
    checks.that(
        "and changed back, it connects again",
        bob.without(" Settings ") and bob.wait_top("● Online", 90),
        bob.top(),
    )
    checks.that(
        "the settings file is as it was",
        said(bob.config)[0] == settings("bob", "bob") and said(bob.config)[2] == [["alice", public["alice"]]],
    )
    checks.that(
        "a settings screen nobody saved leaves the file alone",
        alice.config.read_bytes() == was,
    )

    relay_field(bob, "")
    checks.that(
        "settings that cannot be connected from are not saved, and the reason is shown",
        bob.wait_for("the relay's address is not set") and bob.wait_for(" Settings "),
        bob.shown(),
    )
    bob.press(Keys.ESC)
    checks.that(
        "and leaving them drops what was typed",
        bob.without(" Settings ") and bob.wait_top("● Online"),
    )

    # ---------------------------------------------------------- who is not there
    alice.press(Keys.F3)
    alice.type(str(home / "carol.pub"))
    alice.press(Keys.ENTER)
    alice.focus(True)
    alice.type("to carol")
    alice.press(Keys.ENTER)
    checks.that(
        "a message to no one is not forwarded, and says so",
        alice.wait_message("to carol", status="✗") and alice.wait_for(UNREACHABLE),
        alice.shown(),
    )

    # ------------------------------------------------------- choosing, scrolling
    bob.type("while carol is chosen")
    bob.press(Keys.ENTER)
    checks.that(
        "what comes for another conversation is counted at it, in yellow",
        alice.until(lambda: listed(alice, b16) == ("bob", "(1)"), 20)
        and alice.how("(1)") == (YELLOW, PLAIN),
        alice.shown(),
    )
    checks.that("Tab takes the focus back to the conversations", alice.focus(False))
    alice.press(Keys.UP)
    checks.that(
        "choosing it shows what came, and nothing is counted any more",
        alice.wait_for("while carol is chosen") and alice.until(lambda: listed(alice, b16) == ("bob", None), 5),
        alice.shown(),
    )
    # ------------------------------------------------ faster than the relay takes
    # The relay takes five messages a second from a connection, ten at a burst:
    # the rest are not forwarded, and nothing is queued for later. A bucket
    # left alone for two seconds and a half is full again. This client waits
    # for the relay's word on one message before it hands over the next, so on
    # a link slow enough it cannot send faster than the bucket fills: then
    # there is nothing here for it to show.
    alice.resize(75, COLS)
    bob.resize(75, COLS)
    time.sleep(2.5)
    for number in range(22):
        bob.type(f"fast {number:02d}")
        bob.press(Keys.ENTER)
    def word():
        """What the relay said of each short message, by number."""
        answers = {}
        rows = bob.message_rows()
        for header, body in zip(rows, rows[1:]):
            found = re.fullmatch(r"fast (\d\d)", body)
            if found and header.endswith((" | ✓", " | ✗")):
                answers[int(found[1])] = header[-1]
        return answers

    bob.until(lambda: len(word()) == 22, 20)
    words = word()
    took = sorted(number for number, word in words.items() if word == "✓")
    def came():
        return sorted(
            int(found[1])
            for row in alice.message_rows()
            if (found := re.fullmatch(r"fast (\d\d)", row))
        )

    if len(took) == 22:
        checks.skip(
            "what the relay would not take is said so, on the message",
            "all 22 were taken: this link is too slow for the client to outrun the relay",
        )
    else:
        checks.that(
            "what the relay would not take is said so, on the message",
            CONGESTED in bob.flat(),
            bob.shown(),
        )
        # What the bucket gives back while the rest are sent is taken too, five
        # a second: which those are is not something to hold the relay to.
        checks.that(
            "the first ten come through in order, every one is answered, and some are not taken",
            len(words) == 22
            and took[:10] == list(range(10))
            and took == sorted(took)
            and len(took) < 22,
            f"taken: {took}",
        )
        # What the relay took a moment to bring to the other side.
        checks.that(
            "and those, and only those, are what the other side got",
            alice.until(lambda: came() == took, 20),
            f"taken: {took}, came: {came()}",
        )

    # --------------------------------------------------------------- scrolling
    # Twenty long ones, two rows each on the other side: twice the pane. Ten
    # at a time, with the bucket full each time.
    def forwarded_batch(start_at):
        rows = bob.message_rows()
        forwarded = {
            int(found[1])
            for header, body in zip(rows, rows[1:])
            if (found := re.fullmatch(r"line (\d\d) x+", body)) and header.endswith(" | ✓")
        }
        return set(range(start_at, start_at + 10)) <= forwarded

    batches_forwarded = True
    for start_at in (0, 10):
        time.sleep(2.5)
        for number in range(start_at, start_at + 10):
            bob.paste(f"line {number:02d} " + "x" * 132)
            bob.press(Keys.ENTER)
        batches_forwarded &= bob.until(lambda: forwarded_batch(start_at), 20)
    checks.that(
        "taken a few at a time, all of them are forwarded",
        batches_forwarded,
        bob.shown(),
    )
    alice.resize(ROWS, COLS)
    bob.resize(ROWS, COLS)
    checks.that(
        "the newest line is at the bottom of the pane, and the whole pane is used",
        alice.wait_for("line 19 ") and alice.without("line 11 "),
        alice.shown(),
    )
    alice.press(Keys.PAGE_UP)
    checks.that(
        "PageUp scrolls back to what went before",
        alice.without("line 19 ") and alice.wait_for("line 10 ") and alice.without("line 07 "),
        alice.shown(),
    )
    alice.press(Keys.PAGE_DOWN)
    checks.that(
        "and PageDown returns to the newest",
        alice.wait_for("line 19 ") and alice.without("line 10 "),
        alice.shown(),
    )

    # -------------------------------------------------------------- forgetting
    alice.press("d")
    checks.that(
        "d forgets the chosen buddy, and says which",
        alice.wait_for(f"forgot bob {b16}") and alice.until(lambda: listed(alice, b16) is None, 5),
        alice.shown(),
    )
    checks.that(
        "and out of the settings file",
        said(alice.config)[2] == [["carol", public["carol"]]],
        str(said(alice.config)[2]),
    )
    # The bucket again: the last batch was a moment ago.
    time.sleep(2.5)
    bob.type("after being forgotten")
    bob.press(Keys.ENTER)
    checks.that(
        "who was forgotten comes back under the fingerprint alone, unread",
        alice.until(lambda: listed(alice, b16) == (None, "(1)"), 20),
        alice.shown(),
    )
    alice.press(Keys.DOWN)
    checks.that(
        "and chosen, it is said that they are no buddy, with the warning over what they sent",
        alice.wait_for(f"? not a buddy · {b16}")
        and alice.wait_for("after being forgotten")
        and alice.wait_for("Not a buddy: whoever signed what is here"),
        alice.shown(),
    )
    alice.press(Keys.UP)

    # ----------------------------------------------------------- the relay goes
    if relay is not None:
        relay.stop()
        checks.that(
            "losing the relay is said in red, with when the next try is",
            all(
                who.wait_top("● Offline · retrying in ", 120)
                and ("disconnected (" in who.top() or "could not connect: " in who.top())
                and who.how("● Offline") == (RED, PLAIN)
                for who in (alice, bob)
            ),
            " | ".join(who.top() for who in (alice, bob)),
        )
        relay.start()
        ready = time.perf_counter()
        checks.that(
            "and connected again by itself once it is back",
            all(who.wait_top("● Online", 150) for who in (alice, bob)),
            f"{time.perf_counter() - ready:.1f} s",
        )
        bob.type("after the restart")
        bob.press(Keys.ENTER)
        alice.press(Keys.DOWN)
        checks.that(
            "they talk again after the restart",
            alice.wait_for("after the restart"),
            alice.shown(),
        )
        alice.press(Keys.UP)

    # --------------------------------------------------------- a small terminal
    alice.resize(10, 40)
    checks.that(
        "a terminal too small is told so, and nothing else is drawn",
        alice.wait_for(
            "kard-tui needs at least 64 columns and 14 rows; this terminal has 40 and 10"
        ),
        alice.shown(),
    )
    alice.resize(ROWS, COLS)
    checks.that(
        "and a whole one again is drawn whole",
        alice.wait_for(" Conversations ") and alice.wait_for(f"carol · {c16[:8]}"),
        alice.shown(),
    )

    # ----------------------------------------------------------- the wrong token
    wrong = home / "wrong.token"
    right = options.token_file
    if right is not None:
        wrong.write_text(secrets.token_urlsafe(32) + "\n")
        os.chmod(wrong, 0o600)
        dave = start("dave", "carol", **{"token-file": str(wrong)})
        checks.that(
            "a wrong access token is refused once, and said to be final",
            dave.wait_top("● Offline · not retrying", 90)
            and dave.wait_for("the relay refused the access token"),
            dave.shown(),
        )
        dave.press(Keys.F2, Keys.DOWN, Keys.DOWN, Keys.ENTER, Keys.HOME)
        dave.press(*([Keys.DELETE] * len(str(wrong))))
        dave.type(str(right))
        dave.press(Keys.CTRL_S)
        checks.that(
            "and once the token file is put right in the settings, it connects",
            dave.wait_top("● Online", 90),
            dave.top(),
        )
    else:
        dave = None

    # ------------------------------------------ a settings file others can read
    erin = start(
        "erin",
        "nobody",
        mode=0o644,
        **{"proxy-password": secret},
    )
    checks.that(
        "a settings file others could read is refused, and the settings open on the reason",
        erin.wait_for("lets other users read this file") and erin.wait_for(" Settings "),
        erin.shown(),
    )
    checks.that("and nothing is connected with", not erin.wait_top("● Online", 1))
    checks.that("but the terminal is taken over all the same", erin.took_over())

    # -------------------------------------------------------------- what came out
    written = b"".join(who.raw for who in tuis)
    checks.that("the password is never written to a terminal", secret.encode() not in written)
    checks.that("and is on no screen", all(secret not in who.flat() for who in tuis))
    if relay is not None and relay.token is not None:
        checks.that(
            "the access token is never written to a terminal",
            relay.token.encode() not in written,
        )

    # ------------------------------------------------------------------ leaving
    # From adding a buddy, from the settings, from the settings a file that
    # could not be read opened, and from over the keys. Frank's is `kard`'s own
    # ending: it became kard-tui.
    leaving = [alice, bob, erin, frank] + ([dave] if dave is not None else [])
    alice.press(Keys.F3, Keys.CTRL_C)
    bob.press(Keys.F2, Keys.CTRL_C)
    erin.press(Keys.F3, Keys.CTRL_C)
    frank.focus(False)
    frank.command("quit")
    if dave is not None:
        dave.press(Keys.F1, Keys.CTRL_C)
    codes = [who.exit_code(20) for who in leaving]
    checks.that(
        "Ctrl+C and :quit leave with status 0",
        codes == [0] * len(leaving),
        str(codes),
    )
    checks.that(
        "and the terminal is given back as it was found, with nothing written after",
        all(who.gave_back() for who in leaving),
        " | ".join(f"{who.name}: {who.raw[-60:]!r}" for who in leaving if not who.gave_back()),
    )

    # ------------------------------------------------------- not on a terminal
    # Through `kard <file>` too, which hands over to kard-tui before anything else.
    for line in ([options.kard_tui, str(alice.config)], [options.kard, str(alice.config)]):
        piped = subprocess.run(
            line,
            cwd=home,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        checks.that(
            f"without a terminal {' '.join(Path(word).name for word in line)} says so, and leaves with status 2",
            piped.returncode == 2 and "needs a terminal" in piped.stderr,
            piped.stderr.strip(),
        )
    helped = subprocess.run(
        [options.kard_tui, "help"], capture_output=True, text=True, check=False
    )
    checks.that(
        "`kard-tui help` says how it is started",
        helped.returncode == 0 and "kard-tui [<file>] [--config <file>]" in helped.stdout,
    )
    helped = subprocess.run([options.kard, "help"], capture_output=True, text=True, check=False)
    checks.that(
        "and `kard help` says how the terminal client is started from there",
        helped.returncode == 0 and "kard <file>" in helped.stdout,
    )
    stray = subprocess.run(
        [options.kard, "no-such-settings.config"], capture_output=True, text=True, check=False
    )
    checks.that(
        "a word that is no command and no file is refused as before",
        stray.returncode == 2 and "unknown command no-such-settings.config" in stray.stderr,
        stray.stderr.strip().splitlines()[:1],
    )
    left = sorted(path.name for path in home.iterdir())
    wanted = sorted(
        [f"{who}.{kind}" for who in ("alice", "bob", "carol", "frank") for kind in ("key", "pub")]
        + ["frank.config"]
        + [f"{name}.conf" for name in ("alice", "bob", "erin")]
        + (["dave.conf", "wrong.token"] if right is not None else [])
        + (["relay.token"] if relay is not None and relay.token is not None else [])
    )
    checks.that(
        "nothing was written but keys, public identities, settings and the token files",
        left == wanted,
        ", ".join(left),
    )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "endpoint", nargs="?", help="a relay that is already there; the default starts one locally"
    )
    parser.add_argument("--kard-tui", default=str(ROOT / "target" / "release" / "kard-tui"))
    parser.add_argument("--kard", default=str(ROOT / "target" / "release" / "kard"))
    parser.add_argument("--token", action="store_true", help="the local relay requires an access token")
    parser.add_argument(
        "--token-file", type=Path, help="a private relay's access token, in a 0600 file of one line"
    )
    parser.add_argument(
        "--proxy",
        metavar="ADDRESS",
        help="go through socks5://host:port or http://host:port, with a login as "
             "user:password@ when the proxy asks for one",
    )
    parser.add_argument("--show", action="store_true", help="print the last screens whatever happened")
    parser.add_argument("--keep", action="store_true", help="keep the directory of keys and settings")
    parser.add_argument("--dump", type=Path, metavar="DIR", help="write what each terminal was sent to DIR")
    options = parser.parse_args()
    if options.endpoint and options.token:
        raise SystemExit("--token starts a local relay; --token-file is for one that is there")
    options.proxy_settings = split_proxy(options.proxy) if options.proxy else {}
    local = None
    if not options.endpoint:
        local = local_relay()
        options.endpoint = local.ENDPOINT

    checks = Checks()
    home = Path(tempfile.mkdtemp(prefix="kard-tui-e2e-"))
    tuis = []
    relay = None
    try:
        if local is not None:
            if "WASM_OPT_BIN" not in os.environ:
                print("note: WASM_OPT_BIN is not set; worker-build will download wasm-opt itself")
            relay = local.Relay(secrets.token_urlsafe(32) if options.token else None)
            if options.token:
                options.token_file = home / "relay.token"
                options.token_file.write_text(relay.token + "\n")
                os.chmod(options.token_file, 0o600)
            relay.start()
            print("relay up", flush=True)
        run(options, checks, home, relay, tuis)
    except Exception as error:
        traceback.print_exc()
        checks.that("the run went through", False, f"{type(error).__name__}: {error}")
    finally:
        if options.dump:
            options.dump.mkdir(parents=True, exist_ok=True)
            for who in tuis:
                (options.dump / f"{who.name}.raw").write_bytes(who.raw)
        for who in reversed(tuis):
            who.stop()
        if relay is not None:
            relay.stop()
            if relay.token is not None:
                (RELAY / ".dev.vars").unlink(missing_ok=True)

    if checks.failed or options.show:
        for who in tuis:
            print(f"\n--- {who.name}'s last screen\n{who.shown()}")
    how = "SOME FAILED" if checks.failed else "all passed"
    if checks.skipped and not checks.failed:
        how += f", {checks.skipped} could not be made"
    print(f"\n{checks.count} checks, {how}")
    if options.keep:
        print(f"keys and settings kept in {home}")
    else:
        for path in home.iterdir():
            path.unlink()
        home.rmdir()
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
