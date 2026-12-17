#!/usr/bin/env python3
"""Checks a deployed kard relay with real `kard connect` processes.

Unlike `local-e2e.py`, this talks to a relay that is already deployed and
leaves it running. Throwaway identities are made in a private temporary
directory and removed at the end. The access token reaches the clients as a
file and is never printed.

    cargo build --release -p kard-cli
    python3 scripts/deployed-e2e.py wss://relay.example/v1/ws --token-file <file>
    python3 scripts/deployed-e2e.py wss://relay.example/v1/ws --token-file <file> --idle 90 --redeploy

`--idle N` has everyone say nothing for N seconds first. A relay that keeps
its routes in memory has to come through that unchanged.

`--redeploy` runs `wrangler deploy` on crates/kard-relay while clients are
connected, then waits for the platform to reset the relay onto the new code.
With the default code update strategy that happens five minutes after the
deploy, and every client has to notice and connect again.

`--proxy ADDRESS` has each client go through that proxy itself, as `kard
connect --proxy` does: `socks5://127.0.0.1:1080` or `http://proxy.example:8080`,
for a network from which the relay cannot be reached straight. `--proxy-file
FILE` is the same by `--proxy-file`: the address is in a 0600 file of one line,
where it may carry a username and a password, as
`socks5://user:password@127.0.0.1:1080`. `scripts/login-proxy.py` puts such a
proxy in front of another one, for when none at hand asks for a login.
`--socks HOST:PORT` is the older way, through proxychains4.

The exit status is 0 when every check passed. What the clients said is printed
as it happens.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELAY = ROOT / "crates" / "kard-relay"
WRANGLER = "wrangler@4.173.1"
PROXYCHAINS = "/usr/sbin/proxychains4"
# The platform defers a code update by five minutes; this leaves room for
# the deploy itself and for when the reset is noticed.
RESET_WITHIN = 420.0
HEX16 = r"[0-9a-f]{16}"
FORWARDED = r"^forwarded \(not delivery-confirmed\)$"
UNREACHABLE = (
    r"^unreachable \(no connection is authenticated as that identity; "
    r"nothing is queued\)$"
)
GAVE_UP = r"not trying again: (.*)$"


class Failure(Exception):
    """A check that cannot go on."""


class Checks:
    """Every check, as it is made."""

    def __init__(self):
        self.made = []

    def that(self, name, ok, detail=""):
        self.made.append((name, bool(ok)))
        mark = "ok  " if ok else "FAIL"
        print(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""), flush=True)

    def passed(self):
        return sum(1 for _, ok in self.made if ok)


def kard(binary, *args):
    return subprocess.run([binary, *args], check=True, capture_output=True, text=True).stdout


class Client:
    """One `kard connect` process. Its lines arrive on a queue, stamped."""

    def __init__(self, binary, endpoint, key, token_file, proxychains, proxy=None, proxy_file=None):
        self.name = key.stem
        command = proxychains + [binary, "connect", "--key", str(key)]
        if token_file is not None:
            command += ["--token-file", str(token_file)]
        if proxy is not None:
            command += ["--proxy", proxy]
        if proxy_file is not None:
            command += ["--proxy-file", str(proxy_file)]
        command.append(endpoint)
        self.started = time.monotonic()
        self.lines = queue.Queue()
        self.seen = []
        # A group of its own, so that all of it can be stopped at the end.
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1, start_new_session=True,
        )
        STARTED.append(self)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put((time.monotonic(), line.rstrip("\n")))
        self.lines.put((time.monotonic(), None))

    def wait(self, pattern, timeout=30.0):
        """The first line matching `pattern`: when it came, and what it said."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                at, line = self.lines.get(timeout=max(deadline - time.monotonic(), 0.01))
            except queue.Empty:
                raise Failure(
                    f"{self.name}: nothing matching {pattern!r} in {timeout:g} s; "
                    f"last lines: {self.seen[-4:]}"
                )
            if line is None:
                raise Failure(
                    f"{self.name}: ended with {self.process.returncode} before anything "
                    f"matching {pattern!r}; last lines: {self.seen[-4:]}"
                )
            self.seen.append(line)
            shown = line if len(line) <= 110 else line[:107] + "..."
            print(f"      {self.name:>18} +{at - self.started:6.2f} s  {shown}", flush=True)
            if re.search(pattern, line):
                return at, line

    def silent_for(self, seconds):
        """Nothing may arrive for `seconds`."""
        try:
            at, line = self.lines.get(timeout=max(seconds, 0.0))
        except queue.Empty:
            return
        self.lines.put((at, line))
        raise Failure(f"{self.name}: expected silence for {seconds:g} s, got {line!r}")

    def say(self, line):
        try:
            self.process.stdin.write(line + "\n")
            self.process.stdin.flush()
        except BrokenPipeError:
            raise Failure(f"{self.name} has ended; last lines: {self.seen[-4:]}") from None

    def code(self, timeout=20.0):
        """The exit code, once the process has ended (killed if it has not)."""
        try:
            return self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            self.stop()
            return "it did not end"

    def stop(self):
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.process.wait()


STARTED = []


def identity(binary, work, name):
    """A throwaway identity: its key file, its public file, its fingerprint
    from each, as `kard id` printed it."""
    key = work / f"{name}.key"
    public = work / f"{name}.pub"
    kard(binary, "keygen", "--out", str(key))
    kard(binary, "export", "--key", str(key), "--out", str(public))
    return key, public, kard(binary, "id", "--key", str(key)), kard(binary, "id", "--pub", str(public))


def run(options, checks, work, proxychains):
    files = {}
    fingerprint = {}
    for name in ("alice", "bob", "carol", "dave"):
        key, public, from_key, from_public = identity(options.kard, work, name)
        files[name] = (key, public)
        checks.that(
            f"{name}: the fingerprint is the same from the key file and from the public file",
            from_key == from_public and re.fullmatch(r"[0-9a-f]{64}\n", from_public) is not None,
        )
        fingerprint[name] = from_public.strip()

    def connect(name, token_file=options.token_file, tag=""):
        who = Client(options.kard, options.endpoint, files[name][0], token_file, proxychains,
                     options.proxy, options.proxy_file)
        who.name = name + tag
        return who

    alice = connect("alice")
    bob = connect("bob")
    took = {}
    for who in (alice, bob):
        at, _ = who.wait(r"^connected$")
        took[who.name] = at - who.started
    checks.that(
        "both connect to the relay", True,
        "start to 'connected': " + ", ".join(f"{name} {seconds:.2f} s" for name, seconds in took.items()),
    )
    alice_pub, bob_pub, carol_pub = files["alice"][1], files["bob"][1], files["carol"][1]

    if options.idle:
        # The relay keeps its routes in memory, and has to keep them.
        began = time.monotonic()
        for who in (alice, bob):
            who.silent_for(options.idle - (time.monotonic() - began))
        alice.say(f"/send {bob_pub} still here after {options.idle:g} s of silence")
        sent, _ = alice.wait(FORWARDED, timeout=20)
        bob.wait(rf"^< \[unconfirmed {HEX16}\] still here after {options.idle:g} s of silence$", timeout=20)
        checks.that(
            f"after {options.idle:g} s of silence the relay still knows both", True,
            f"answered {(time.monotonic() - sent) * 1000:.0f} ms after 'forwarded'",
        )

    # Bob has not used alice.pub unless the silence came first. Alice has used
    # bob.pub since, so he goes by his file's name.
    alice.say(f"/send {bob_pub} Hello Bob, over the deployed relay")
    sent, _ = alice.wait(FORWARDED)
    arrived, line = bob.wait(rf"^< \[(unconfirmed )?{HEX16}\] Hello Bob, over the deployed relay$")
    who = re.search(rf"\[(?:unconfirmed )?({HEX16})\]", line).group(1)
    checks.that(
        "a message reaches its recipient, under the sender's fingerprint prefix",
        who == fingerprint["alice"][:16],
        f"{(arrived - sent) * 1000:.0f} ms after 'forwarded'",
    )

    bob.say(f"/send {alice_pub} Hello Alice")
    sent, _ = bob.wait(FORWARDED)
    arrived, line = alice.wait(rf"^< \[bob {HEX16}\] Hello Alice$")
    who = re.search(rf"\[bob ({HEX16})\]", line).group(1)
    checks.that(
        "the reply arrives by the file's name, with the prefix of `kard id --key bob.key`",
        who == fingerprint["bob"][:16],
        f"{(arrived - sent) * 1000:.0f} ms after 'forwarded'",
    )

    longest = "x" * 4096
    alice.say(f"/send {bob_pub} {longest}")
    alice.wait(FORWARDED)
    bob.wait(rf"^< \[(alice )?{HEX16}\] {longest}$")
    checks.that("a 4096-byte message arrives whole", True)

    alice.say(f"/send {carol_pub} for Carol, who is offline")
    alice.wait(UNREACHABLE)
    checks.that("a recipient who is offline is 'unreachable'", True)
    carol = connect("carol")
    at, _ = carol.wait(r"^connected$")
    carol.silent_for(3)
    checks.that(
        "nothing was kept for Carol: she is told nothing on connecting", True,
        f"connected in {at - carol.started:.2f} s, then 3 s of silence",
    )

    if options.token_file is not None:
        dave = connect("dave", token_file=None)
        at, line = dave.wait(r"could not connect: .*" + GAVE_UP)
        why = re.search(GAVE_UP, line).group(1)
        code = dave.code()
        checks.that(
            "a client without the token is refused once and gives up",
            why == "the relay refused the access token" and code == 1,
            f"exit code {code} after {at - dave.started:.2f} s",
        )

    second = connect("alice", tag=" (second)")
    second.wait(r"^connected$")
    at, _ = alice.wait(
        r"disconnected \(.*\); not trying again: another connection authenticated as this identity"
    )
    code = alice.code()
    checks.that(
        "a second connection with the same key replaces the first, which leaves",
        code == 1,
        f"the first alice left with {code}, {at - second.started:.2f} s after the second began",
    )

    if options.redeploy:
        print("      redeploying the relay ...", flush=True)
        deploy = ["npx", "--yes", WRANGLER, "deploy"]
        if options.secrets_file is not None:
            deploy += ["--secrets-file", str(options.secrets_file)]
        done = subprocess.run(
            deploy, cwd=RELAY, env=os.environ, stdin=subprocess.DEVNULL,
            capture_output=True, text=True,
        )
        if done.returncode != 0:
            raise Failure("the deploy failed:\n" + done.stdout[-600:] + done.stderr[-600:])
        version = re.search(r"Current Version ID: (\S+)", done.stdout)
        finished = time.monotonic()
        print(f"      deployed, version {version.group(1) if version else '?'}", flush=True)
        for who in (second, bob, carol):
            at, line = who.wait(r"^(disconnected|could not connect) ", timeout=RESET_WITHIN)
            again, _ = who.wait(r"^connected$", timeout=90)
            checks.that(
                f"{who.name} is reset onto the new version and connects again", True,
                f"'{line.split(';')[0]}' {at - finished:+.1f} s after the deploy finished, "
                f"connected again {again - at:.1f} s later",
            )
        bob.say(f"/send {alice_pub} Still here after the redeploy")
        bob.wait(FORWARDED)
        second.wait(rf"^< \[unconfirmed {HEX16}\] Still here after the redeploy$")
        checks.that("messages flow again after the redeploy", True)

    # Those that left on purpose did so with 1; the rest are still connected.
    leaving = [who for who in STARTED if who.process.poll() is None]
    for who in leaving:
        who.say("/quit")
    codes = {who.name: who.code() for who in leaving}
    checks.that(
        "every client still connected leaves with 0 on /quit",
        all(code == 0 for code in codes.values()),
        ", ".join(f"{name} {code}" for name, code in codes.items()),
    )

    if options.proxy_file is not None:
        # The password in the file, as the file writes it: it was shown to a
        # proxy, and to no one else.
        login = re.search(r"://[^/@]*:([^@]+)@", options.proxy_file.read_text().strip())
        if login is not None:
            checks.that(
                "the proxy's password is never said by a client",
                all(login.group(1) not in line for who in STARTED for line in who.seen),
            )


def main():
    parser = argparse.ArgumentParser(description="Checks a deployed kard relay with real clients.")
    parser.add_argument("endpoint", help="the relay's address, exactly as it is configured")
    parser.add_argument("--token-file", type=pathlib.Path,
                        help="a private relay's access token, in a 0600 file of one line")
    parser.add_argument("--kard", default=str(ROOT / "target" / "release" / "kard"))
    parser.add_argument("--socks", metavar="HOST:PORT",
                        help="go through this SOCKS5 port, with proxychains4")
    parser.add_argument("--proxy", metavar="ADDRESS",
                        help="go through this proxy, socks5://host:port or http://host:port, "
                             "by the client's own means")
    parser.add_argument("--proxy-file", metavar="FILE", type=pathlib.Path,
                        help="the same, with the address in a 0600 file of one line, where it may "
                             "carry a username and a password: as `kard connect --proxy-file`")
    parser.add_argument("--idle", type=float, default=0.0, metavar="SECONDS")
    parser.add_argument("--redeploy", action="store_true",
                        help="run `wrangler deploy` while clients are connected")
    parser.add_argument("--secrets-file", type=pathlib.Path,
                        help="for --redeploy: the JSON file of secrets to deploy with")
    options = parser.parse_args()
    if sum(options.__dict__[name] is not None for name in ("socks", "proxy", "proxy_file")) > 1:
        parser.error("--socks, --proxy and --proxy-file are ways to the same end: one of them")

    work = pathlib.Path(tempfile.mkdtemp(prefix="kard-deployed-"))
    proxychains = []
    if options.socks:
        # Resolved at the far end, so that a poisoned resolver is not in the way.
        (work / "proxychains.conf").write_text(
            "strict_chain\nquiet_mode\nproxy_dns\ntcp_connect_time_out 10000\n"
            f"[ProxyList]\nsocks5 {options.socks.replace(':', ' ')}\n",
            encoding="ascii",
        )
        proxychains = [PROXYCHAINS, "-q", "-f", str(work / "proxychains.conf")]

    checks = Checks()
    stopped = None
    try:
        run(options, checks, work, proxychains)
    except Failure as failure:
        stopped = str(failure)
    finally:
        for who in STARTED:
            who.stop()
        shutil.rmtree(work, ignore_errors=True)
        print()
        if stopped:
            print(f"STOPPED: {stopped}")
        print(f"{checks.passed()} of {len(checks.made)} checks passed; "
              f"identities removed: {not work.exists()}")
    # Anything else that went wrong is left to surface as a traceback.
    whole = checks.made and checks.passed() == len(checks.made)
    return 0 if stopped is None and whole else 1


if __name__ == "__main__":
    sys.exit(main())
