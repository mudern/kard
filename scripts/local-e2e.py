#!/usr/bin/env python3
"""End-to-end check of kard against the real Worker, run locally.

Starts `wrangler dev` in crates/kard-relay, connects real `kard connect`
clients to it, and checks what they see. Nothing leaves the machine, and
nothing is deployed.

    cargo build --release -p kard-cli
    python3 scripts/local-e2e.py            # an open relay
    python3 scripts/local-e2e.py --token    # a private relay

`WASM_OPT_BIN` is passed on to worker-build, which otherwise downloads
wasm-opt from GitHub on its own.

The exit status is 0 when every check passed. The transcript is printed
either way.
"""

from __future__ import annotations

import argparse
import os
import queue
import re
import secrets
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELAY = ROOT / "crates" / "kard-relay"
PORT = 8787
# The address the local relay is given as KARD_ENDPOINT on the command line;
# wrangler.toml holds the deployed one. A client has to use exactly this: the
# address is part of what a binding proof is made over.
ENDPOINT = f"ws://localhost:{PORT}/v1/ws"
WRANGLER = "wrangler@4.173.1"
PEOPLE = ("alice", "bob", "carol")
# How many hexadecimal characters of an identity id the client shows.
PREFIX = 16
UNREACHABLE = "unreachable (no connection is authenticated as that identity; nothing is queued)"
FORWARDED = "forwarded (not delivery-confirmed)"


class Checks:
    """Every check, as it is made."""

    def __init__(self):
        self.count = 0
        self.failed = False

    def that(self, name, ok, detail=""):
        self.count += 1
        self.failed = self.failed or not ok
        word = "ok  " if ok else "FAIL"
        print(f"[{word}] {name}" + (f"   ({detail})" if detail else ""), flush=True)


class Client:
    """One `kard connect` process: fed lines, and what it says."""

    def __init__(self, kard, home, who, label=None, extra=(), endpoint=ENDPOINT):
        self.who = who
        self.label = label or who
        self.args = [str(kard), "connect", "--key", f"{who}.key", *map(str, extra), endpoint]
        self.home = home
        self.lines = queue.Queue()
        self.transcript = []
        self.process = None

    def start(self):
        self.started = time.perf_counter()
        self.process = subprocess.Popen(
            self.args,
            cwd=self.home,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def say(self, line):
        try:
            self.process.stdin.write(line + "\n")
            self.process.stdin.flush()
        except BrokenPipeError:
            last = self.transcript[-1] if self.transcript else "nothing"
            raise AssertionError(
                f"{self.label} has ended; its last line was {last!r}"
            ) from None

    def next_line(self, timeout=20.0):
        """The next line. Raises when none comes, or when the client ended."""
        try:
            line = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"{self.label} said nothing for {timeout} s") from None
        if line is None:
            raise EOFError(f"{self.label} ended")
        self.transcript.append(line)
        return line

    def expect(self, start, timeout=20.0):
        """The next line, which must start with `start`."""
        line = self.next_line(timeout)
        if not line.startswith(start):
            raise AssertionError(f"{self.label}: expected {start!r}, got {line!r}")
        return line

    def until_connected(self, timeout=60.0):
        """`connected`, past any number of failed attempts; or what else came."""
        deadline = time.monotonic() + timeout
        while True:
            line = self.next_line(max(1.0, deadline - time.monotonic()))
            if line == "connected" or not line.startswith("could not connect:"):
                return line
            if time.monotonic() > deadline:
                return line

    def silent_for(self, seconds):
        """True when nothing at all came for `seconds`."""
        try:
            self.lines.get(timeout=seconds)
        except queue.Empty:
            return True
        return False

    def exit_code(self, timeout=20.0):
        return self.process.wait(timeout=timeout)

    def kill(self):
        if self.process is None:
            return
        # Closed here, so that nothing is left to flush into a dead pipe later.
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


class Relay:
    """`wrangler dev`, in a process group of its own so that all of it stops."""

    def __init__(self, token=None):
        self.token = token
        self.output = []
        self.process = None

    def start(self):
        """Brings it up, and returns once it answers."""
        if self.token is not None:
            dev_vars = RELAY / ".dev.vars"
            dev_vars.write_text(f"KARD_ACCESS_TOKEN={self.token}\n")
            os.chmod(dev_vars, 0o600)
        env = dict(os.environ, CI="true", WRANGLER_SEND_METRICS="false")
        self.output = []
        self.process = subprocess.Popen(
            [
                "npx", "--yes", WRANGLER, "dev",
                "--ip", "127.0.0.1", "--port", str(PORT),
                "--var", f"KARD_ENDPOINT:{ENDPOINT}",
            ],
            cwd=RELAY,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        threading.Thread(target=self._read, daemon=True).start()
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            if any("Ready on" in line for line in self.output):
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.2)
        raise RuntimeError("wrangler dev did not come up:\n" + "\n".join(self.output[-30:]))

    def _read(self):
        for line in self.process.stdout:
            self.output.append(line.rstrip("\n"))

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        os.killpg(self.process.pid, signal.SIGTERM)
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait()
        # The port is let go a moment after the process is gone.
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            probe = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "--max-time", "1", f"http://127.0.0.1:{PORT}/"],
                check=False,
            )
            if probe.returncode != 0:
                return
            time.sleep(0.2)


def wait_of(line):
    """The seconds in "… trying again in 953 ms" or "… in 2.500 s"."""
    found = re.search(r"trying again in ([\d.]+) (ms|s)$", line)
    if found is None:
        return None
    return float(found.group(1)) / (1000 if found.group(2) == "ms" else 1)


def what_was_stored(words):
    """What the run left in the relay's local state, `.wrangler/state`.

    Returns what the Durable Object holds beyond the local tooling's own
    bookkeeping, what that bookkeeping is, and which of `words` turned up
    anywhere: the Durable Object's storage, and the traces and request log
    that `wrangler dev` keeps locally.
    """
    state = RELAY / ".wrangler" / "state"
    ours, theirs, hits = [], [], []
    for path in sorted(state.rglob("*.sqlite")):
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            for (table,) in connection.execute("select name from sqlite_master where type = 'table'"):
                rows = connection.execute(f'select * from "{table}"').fetchall()
                if path.relative_to(state).parts[1] == "do":
                    if table.startswith(("_cf_", "__miniflare_")):
                        theirs.append(f"{table} ({len(rows)} rows)")
                    elif rows:
                        ours.append(f"{table} ({len(rows)} rows)")
                blob = "\n".join(repr(row) for row in rows)
                hits += [word for word in words if word in blob]
        finally:
            connection.close()
    return ours, theirs, hits


def run(options, checks):
    home = Path(tempfile.mkdtemp(prefix="kard-e2e-"))
    clients = []
    relay = Relay(secrets.token_urlsafe(32) if options.token else None)

    def kard(*words):
        return subprocess.run(
            [options.kard, *words], cwd=home, capture_output=True, text=True, check=False
        )

    def client(who, label=None, extra=(), endpoint=ENDPOINT):
        made = Client(options.kard, home, who, label, extra, endpoint)
        clients.append(made)
        return made

    try:
        # ------------------------------------------------------------ identities
        ids = {}
        for who in PEOPLE:
            kard("keygen", "--out", f"{who}.key")
            kard("export", "--key", f"{who}.key", "--out", f"{who}.pub")
            from_key = kard("id", "--key", f"{who}.key").stdout.strip()
            from_pub = kard("id", "--pub", f"{who}.pub").stdout.strip()
            ids[who] = from_key
            checks.that(
                f"{who}: the fingerprint is the same from the key file and from the public identity file",
                from_key == from_pub and re.fullmatch(r"[0-9a-f]{64}", from_key) is not None,
                from_key,
            )
        checks.that(
            "every private key file is 0600",
            all(stat.S_IMODE((home / f"{who}.key").stat().st_mode) == 0o600 for who in PEOPLE),
        )
        again = kard("keygen", "--out", "alice.key")
        checks.that(
            "a key file is never overwritten",
            again.returncode == 1 and "already exists" in again.stderr,
            again.stderr.strip(),
        )

        extra = ()
        if options.token:
            token_file = home / "relay.token"
            token_file.write_text(relay.token + "\n")
            os.chmod(token_file, 0o600)
            extra = ("--token-file", token_file)

        # ---------------------------------------------------------------- relay
        relay.start()
        print("relay up", flush=True)

        if options.token:
            wrong = home / "wrong.token"
            wrong.write_text(secrets.token_urlsafe(32) + "\n")
            os.chmod(wrong, 0o600)
            for name, more in (("no token", ()), ("a wrong token", ("--token-file", wrong))):
                stranger = client("carol", label=f"carol ({name})", extra=more)
                stranger.start()
                try:
                    line = stranger.next_line(30)
                    code = stranger.exit_code(10)
                except (TimeoutError, EOFError) as error:
                    line, code = str(error), None
                checks.that(
                    f"a client with {name} is refused, and does not keep trying",
                    line.startswith("could not connect: HTTP 401")
                    and "not trying again: the relay refused the access token" in line
                    and code == 1,
                    line,
                )

        # The same relay by another address: a proof is made over the address
        # as well, so this is an authentication failure, not a way in.
        elsewhere = client(
            "carol",
            label="carol (other address)",
            extra=extra,
            endpoint=f"ws://127.0.0.1:{PORT}/v1/ws",
        )
        elsewhere.start()
        line = elsewhere.next_line(30)
        checks.that(
            "a proof made for another address is refused (4006)",
            line.startswith(
                "could not connect: connection closed by the relay (4006, authentication failed); "
                "trying again in "
            ),
            line,
        )
        elsewhere.kill()

        alice = client("alice", extra=extra)
        bob = client("bob", label="bob 1", extra=extra)
        for who in (alice, bob):
            who.start()
            line = who.next_line(30)
            checks.that(
                f"{who.label} connects",
                line == "connected",
                f"{(time.perf_counter() - who.started) * 1000:.0f} ms from start to `connected`",
            )

        # ---------------------------------------------------------- unreachable
        alice.say("/send carol.pub is anyone there?")
        checks.that(
            "a message for someone who is offline is unreachable at once",
            alice.expect(UNREACHABLE) == UNREACHABLE,
        )

        # -------------------------------------------------------------- exchange
        alice.say("/send bob.pub Hello from Alice")
        checks.that(
            "the sender is told `forwarded`, and that it is no confirmation",
            alice.expect(FORWARDED) == FORWARDED,
        )
        line = bob.next_line()
        checks.that(
            "a sender whose public identity file was not used yet is unconfirmed",
            line == f"< [unconfirmed {ids['alice'][:PREFIX]}] Hello from Alice",
            line,
        )

        bob.say("/send alice.pub Hi Alice")
        bob.expect(FORWARDED)
        line = alice.next_line()
        checks.that(
            "a sender whose public identity file was used goes by its name and the start of its id",
            line == f"< [bob {ids['bob'][:PREFIX]}] Hi Alice",
            line,
        )

        # Terminal injection, through the whole of both clients and the relay.
        hostile = "\x1b[31mred\x1b[0m\x07\tline two? \r gone \x1b]0;pwned\x1b\\ 你好 😀"
        alice.say(f"/send bob.pub {hostile}")
        alice.expect(FORWARDED)
        line = bob.next_line()
        wanted = (
            f"< [alice {ids['alice'][:PREFIX]}] \\x1b[31mred\\x1b[0m\\x07\\tline two? \\r gone "
            "\\x1b]0;pwned\\x1b\\\\ 你好 😀"
        )
        checks.that(
            "what a message contains cannot act on the receiver's terminal",
            line == wanted and not any(ord(unit) < 0x20 for unit in line),
            line,
        )

        full = "x" * 4096
        alice.say(f"/send bob.pub {full}")
        alice.expect(FORWARDED)
        checks.that(
            "a 4096-byte message arrives whole",
            bob.next_line() == f"< [alice {ids['alice'][:PREFIX]}] {full}",
        )
        alice.say(f"/send bob.pub {full}x")
        checks.that(
            "a message one byte past the limit is not sent",
            alice.next_line() == "not sent: the message is 4097 bytes, and the limit is 4096",
        )

        # Latency: one message each way, sealed, opened, forwarded and answered.
        # At the relay's own limit for a sender, five packets a second, so that
        # the limit is never what is measured.
        rounds = 20
        seconds = 0.0
        for n in range(rounds):
            time.sleep(0.25)
            started = time.perf_counter()
            alice.say(f"/send bob.pub ping {n}")
            alice.expect(FORWARDED)
            bob.next_line()
            bob.say(f"/send alice.pub pong {n}")
            bob.expect(FORWARDED)
            alice.next_line()
            seconds += time.perf_counter() - started
        checks.that(
            f"{rounds} messages each way arrive",
            True,
            f"{seconds / rounds * 1000:.1f} ms for one there, one back, and both statuses",
        )

        # ------------------------------------------------------ no offline messages
        bob.say("/quit")
        checks.that("`/quit` leaves, with status 0", bob.exit_code() == 0)
        line = ""
        for _ in range(40):
            alice.say("/send bob.pub while you are away")
            line = alice.next_line()
            if line.startswith("unreachable"):
                break
            time.sleep(0.1)
        checks.that(
            "once the destination has left, sending is unreachable",
            line.startswith("unreachable"),
            line,
        )

        bob = client("bob", label="bob 2", extra=extra)
        bob.start()
        checks.that("the identity can come back", bob.next_line(30) == "connected")
        checks.that(
            "and nothing from while it was away arrives",
            bob.silent_for(1.5),
        )
        alice.say("/send bob.pub now that you are back")
        alice.expect(FORWARDED)
        checks.that(
            "a message sent now arrives",
            bob.next_line() == f"< [unconfirmed {ids['alice'][:PREFIX]}] now that you are back",
        )

        # ------------------------------------------------------ one key, one place
        third = client("bob", label="bob 3", extra=extra)
        third.start()
        line = bob.next_line(30)
        code = bob.exit_code(10)
        checks.that(
            "a second client with the same key replaces the first, which does not try again",
            line.startswith(
                "disconnected (connection closed by the relay (4005, replaced by a newer connection)); "
                "not trying again: another connection authenticated as this identity"
            )
            and code == 1,
            line,
        )
        checks.that("the new connection is the one that is on", third.next_line(30) == "connected")
        bob = third

        # ---------------------------------------------------------- the relay goes
        relay.stop()
        gone = [alice.next_line(30), bob.next_line(30)]
        checks.that(
            "losing the relay is said, with when the next attempt is",
            all(
                line.startswith("disconnected (") and "; trying again in " in line
                for line in gone
            ),
            " | ".join(gone),
        )
        # It stays down a while: every attempt fails, and the waits grow.
        seen = [gone[0], *(alice.next_line(30) for _ in range(3))]
        waits = [wait_of(line) for line in seen]
        ranges = [(0.5, 1), (1, 2), (2, 4), (4, 8)]
        checks.that(
            "the waits double, 1, 2, 4 and 8 seconds at most, each with a random part",
            all(
                wait is not None and low < wait <= high
                for wait, (low, high) in zip(waits, ranges)
            ),
            ", ".join(f"{wait:.2f} s" if wait is not None else "?" for wait in waits),
        )
        while True:
            try:
                bob.lines.get_nowait()
            except queue.Empty:
                break

        relay.start()
        ready = time.perf_counter()
        for who in (alice, bob):
            line = who.until_connected(90)
            checks.that(
                f"{who.label} is connected again by itself",
                line == "connected",
                f"{time.perf_counter() - ready:.2f} s after the relay answered",
            )

        alice.say("/send bob.pub after the restart")
        alice.expect(FORWARDED)
        line = bob.next_line()
        checks.that(
            "they talk again after the restart",
            line == f"< [unconfirmed {ids['alice'][:PREFIX]}] after the restart",
            line,
        )

        alice.say("/quit")
        bob.say("/quit")
        codes = [alice.exit_code(), bob.exit_code()]
        checks.that("both leave with status 0", codes == [0, 0], str(codes))

        # --------------------------------------------------------- what was left
        left = sorted(path.name for path in home.iterdir())
        expected = sorted(
            [f"{who}.{kind}" for who in PEOPLE for kind in ("key", "pub")]
            + (["relay.token", "wrong.token"] if options.token else [])
        )
        checks.that(
            "the clients wrote nothing but key and public identity files",
            left == expected,
            ", ".join(left),
        )

        relay_text = "\n".join(relay.output)
        leaked = [
            word
            for word in ("Hello from Alice", "Hi Alice", "ping ", "pong ", "while you are away", "你好")
            if word in relay_text
        ]
        if relay.token is not None and relay.token in relay_text:
            leaked.append("the access token")
        checks.that(
            "nothing that was said, and no token, is in the relay's output",
            not leaked,
            ", ".join(leaked),
        )
        checks.that(
            "no fingerprint is in the relay's output",
            not any(value in relay_text for value in ids.values()),
        )
        # The local tooling keeps a request log and traces of its own. What
        # must hold is that none of it is kard's, and that none of it is content.
        private = [
            "Hello from Alice",
            "Hi Alice",
            "ping ",
            "pong ",
            "while you are away",
            "你好",
            "after the restart",
            *ids.values(),
            *(["\x1b[31mred"] if True else []),
            *([] if relay.token is None else [relay.token]),
        ]
        ours, theirs, hits = what_was_stored(private)
        checks.that(
            "the Durable Object wrote nothing of its own to storage",
            not ours,
            f"only the local tooling's own: {', '.join(theirs)}" if theirs else "nothing at all",
        )
        checks.that(
            "no message, no fingerprint and no token is anywhere in the relay's local state",
            not hits,
            ", ".join(repr(word) for word in hits),
        )
    except Exception as error:
        checks.that("the run went through", False, f"{type(error).__name__}: {error}")
    finally:
        for who in clients:
            who.kill()
        relay.stop()
        (RELAY / ".dev.vars").unlink(missing_ok=True)
        print("\n--- what the clients said")
        for who in clients:
            for line in who.transcript:
                print(f"{who.label:>16} | {line!r}")
        print("\n--- relay output")
        for line in relay.output:
            print(f"relay | {line}")
        if options.keep:
            print(f"\nkeys kept in {home}")
        else:
            for path in home.iterdir():
                path.unlink()
            home.rmdir()

    return home


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--kard", default=str(ROOT / "target" / "release" / "kard"))
    parser.add_argument(
        "--token", action="store_true", help="the relay requires an access token"
    )
    parser.add_argument(
        "--keep", action="store_true", help="keep the directory of keys, 0600"
    )
    options = parser.parse_args()
    if "WASM_OPT_BIN" not in os.environ:
        print("note: WASM_OPT_BIN is not set; worker-build will download wasm-opt itself")
    checks = Checks()
    run(options, checks)
    print(f"\n{checks.count} checks, {'all passed' if not checks.failed else 'SOME FAILED'}")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
