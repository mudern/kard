#!/usr/bin/env python3
"""A proxy in front of another proxy, which insists on a login.

For checking a client's way with a proxy that asks for a username and a
password, when none at hand does. It speaks SOCKS5 (RFC 1928, offering the
username and password method of RFC 1929 and no other) and HTTP's CONNECT (RFC
9110, section 9.3.6, with Basic authentication), and has every tunnel made by
another proxy:

    python3 scripts/login-proxy.py --upstream socks5://127.0.0.1:7890
    python3 scripts/login-proxy.py --upstream http://127.0.0.1:7890 --user me

It listens on 127.0.0.1, and its first line says where, and what the login is.
Without `--password` it makes one up: this is for a login that protects
nothing, so it is said on standard output and nowhere else. Every connection
is then a line: what was asked for, and whether the login was right. A client
that does not give the login gets no tunnel, and the lines say so.

The exit status is 0 when it was stopped (Ctrl+C or SIGTERM) after at least one
tunnel was made, and 1 when none was.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import ipaddress
import os
import secrets
import signal
import socket
import struct
import sys
import threading

# The relay's name is handed over as it is written, for the far proxy to
# resolve; a longer one is not a name.
NAME_MAX = 255


class Closed(Exception):
    """The client went away in the middle of asking."""


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        try:
            part = sock.recv(count - len(data))
        except OSError as error:
            raise Closed(str(error)) from error
        if not part:
            raise Closed("closed")
        data += part
    return bytes(data)


def read_line(sock):
    """One line as HTTP writes it, without the end of it."""
    line = bytearray()
    while not line.endswith(b"\r\n"):
        line += read_exact(sock, 1)
        if len(line) > 8192:
            raise Closed("a line with no end")
    return bytes(line[:-2])


def encoded(host):
    """An address as SOCKS5 writes it: the name itself when it is one."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        if len(name) > NAME_MAX:
            raise Closed("name too long") from None
        return bytes([3, len(name)]) + name
    return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed


def authority(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class Upstream:
    """Another proxy, by its own protocol, that makes every tunnel."""

    def __init__(self, address):
        kind, _, rest = address.partition("://")
        host, _, port = rest.rpartition(":")
        if kind not in ("socks5", "http") or not host or not port.isdigit():
            raise SystemExit(f"--upstream is written like socks5://127.0.0.1:1080, not {address}")
        self.kind = kind
        self.host = host.strip("[]")
        self.port = int(port)

    def tunnel(self, host, port):
        """A socket connected to `host:port` through this proxy."""
        sock = socket.create_connection((self.host, self.port), timeout=30)
        try:
            if self.kind == "socks5":
                self._socks5(sock, host, port)
            else:
                self._connect(sock, host, port)
            sock.settimeout(None)
            return sock
        except (OSError, Closed):
            sock.close()
            raise Closed("the proxy ahead gave no tunnel") from None

    def _socks5(self, sock, host, port):
        sock.sendall(b"\x05\x01\x00")
        answer = read_exact(sock, 2)
        if answer != b"\x05\x00":
            raise Closed(f"the proxy ahead wants another method: {answer.hex()}")
        # CONNECT, by name or address: the proxy ahead resolves it.
        sock.sendall(b"\x05\x01\x00" + encoded(host) + struct.pack("!H", port))
        head = read_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise Closed(f"the proxy ahead says no: {head.hex()}")
        if head[3] == 1:
            rest = 4
        elif head[3] == 4:
            rest = 16
        else:
            rest = read_exact(sock, 1)[0]
        read_exact(sock, rest + 2)

    def _connect(self, sock, host, port):
        where = authority(host, port)
        sock.sendall(f"CONNECT {where} HTTP/1.1\r\nHost: {where}\r\n\r\n".encode())
        status = read_line(sock).split(b" ")
        while read_line(sock):
            pass
        if len(status) < 2 or status[1] != b"200":
            said = status[1] if len(status) >= 2 else b"?"
            raise Closed(f"the proxy ahead answers {said.decode('latin-1')}")


def socks5(client, upstream, user, password):
    """What SOCKS5 asks for, and a socket when the login was right."""
    # The greeting: the version, how many methods, and them.
    head = read_exact(client, 2)
    read_exact(client, head[1])
    client.sendall(b"\x05\x02")
    # RFC 1929: the version of this part, and the two lengths and their words.
    version = read_exact(client, 1)[0]
    name = read_exact(client, read_exact(client, 1)[0])
    word = read_exact(client, read_exact(client, 1)[0])
    if version != 1 or not hmac.compare_digest(name + b"\0" + word, user + b"\0" + password):
        client.sendall(b"\x01\x01")
        return "login refused"
    client.sendall(b"\x01\x00")

    version, command, _ = read_exact(client, 3)
    kind = read_exact(client, 1)[0]
    if kind == 1:
        host = str(ipaddress.IPv4Address(read_exact(client, 4)))
    elif kind == 4:
        host = str(ipaddress.IPv6Address(read_exact(client, 16)))
    elif kind == 3:
        host = read_exact(client, read_exact(client, 1)[0]).decode("idna")
    else:
        raise Closed(f"address type {kind}")
    port = struct.unpack("!H", read_exact(client, 2))[0]
    if version != 5 or command != 1:
        # Command not supported.
        client.sendall(b"\x05\x07\x00\x01" + b"\0" * 6)
        return "not a CONNECT"
    try:
        far = upstream.tunnel(host, port)
    except Closed as error:
        # Connection refused.
        client.sendall(b"\x05\x05\x00\x01" + b"\0" * 6)
        return str(error)
    client.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
    return far


def http_connect(client, upstream, user, password):
    """What HTTP's CONNECT asks for, and a socket when the login was right."""
    method, _, rest = read_line(client).decode("latin-1").partition(" ")
    where, _, _ = rest.partition(" ")
    headers = {}
    while True:
        line = read_line(client)
        if not line:
            break
        name, _, value = line.decode("latin-1").partition(":")
        headers[name.strip().lower()] = value.strip()
    if method.upper() != "CONNECT" or ":" not in where:
        client.sendall(
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        return "not a CONNECT"
    scheme, _, shown = headers.get("proxy-authorization", "").partition(" ")
    wanted = base64.b64encode(user + b":" + password)
    if scheme.lower() != "basic" or not hmac.compare_digest(shown.encode(), wanted):
        client.sendall(
            b'HTTP/1.1 407 Proxy Authentication Required\r\n'
            b'Proxy-Authenticate: Basic realm="kard"\r\n'
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        return "login refused"
    host, _, port = where.rpartition(":")
    try:
        far = upstream.tunnel(host.strip("[]"), int(port))
    except (Closed, ValueError) as error:
        client.sendall(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        return str(error)
    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    return far


def carry(source, target, both):
    try:
        while chunk := source.recv(65536):
            target.sendall(chunk)
    except OSError:
        pass
    finally:
        # Whichever way ended, the other one is told.
        for sock in both:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(client, upstream, user, password, number, counts):
    with client:
        client.settimeout(30)
        try:
            # SOCKS5 starts with its version, 5; HTTP with a method.
            if client.recv(1, socket.MSG_PEEK) == b"\x05":
                how = "SOCKS5"
                outcome = socks5(client, upstream, user, password)
            else:
                how = "CONNECT"
                outcome = http_connect(client, upstream, user, password)
        except (Closed, OSError) as error:
            counts["asked"] += 1
            print(f"#{number} left before it was answered: {error}", flush=True)
            return
        if isinstance(outcome, str):
            counts["refused"] += 1
            print(f"#{number} {how}: {outcome}", flush=True)
            return
        counts["tunnels"] += 1
        print(f"#{number} {how}: tunnel open, login right", flush=True)
        with outcome:
            threads = [
                threading.Thread(target=carry, args=(client, outcome, (client, outcome))),
                threading.Thread(target=carry, args=(outcome, client, (client, outcome))),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()


def main():
    parser = argparse.ArgumentParser(
        description="A proxy that insists on a login, in front of another proxy."
    )
    parser.add_argument("--upstream", required=True, metavar="ADDRESS",
                        help="socks5://host:port or http://host:port: the proxy every tunnel is "
                             "made by")
    parser.add_argument("--listen", default="127.0.0.1:0", metavar="HOST:PORT",
                        help="where to listen; port 0 picks one (the default)")
    parser.add_argument("--user", default="kard", help="the username to insist on")
    parser.add_argument("--password", help="the password to insist on; made up when not given")
    options = parser.parse_args()

    password = options.password or secrets.token_urlsafe(18)
    user, word = options.user.encode("ascii", "strict"), password.encode("ascii", "strict")
    if not 1 <= len(user) <= 255 or b":" in user or not 1 <= len(word) <= 255:
        parser.error("a username and a password are 1 to 255 ASCII characters; no : in the username")
    upstream = Upstream(options.upstream)
    host, _, port = options.listen.rpartition(":")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    server.settimeout(0.5)
    # The one place the login is said: a test's own, that protects nothing.
    print(
        f"login {options.user}:{password} at {host}:{server.getsockname()[1]}, "
        f"pid {os.getpid()}",
        flush=True,
    )

    stopping = threading.Event()
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: stopping.set())
    counts = {"tunnels": 0, "refused": 0, "asked": 0}
    number = 0
    while not stopping.is_set():
        try:
            client, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        number += 1
        threading.Thread(
            target=serve, args=(client, upstream, user, word, number, counts), daemon=True
        ).start()
    server.close()
    print(
        f"{counts['tunnels']} tunnels, {counts['refused']} refused, "
        f"{counts['asked']} left unanswered",
        flush=True,
    )
    return 0 if counts["tunnels"] else 1


if __name__ == "__main__":
    sys.exit(main())
