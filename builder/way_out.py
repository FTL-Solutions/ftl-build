"""The one way out of machine 1: a CONNECT proxy that knows a short list of names.

The coding tool runs as a user whose packets the kernel drops unless they go to this proxy (seal.sh), so the list below is
all it can reach. The proxy resolves names itself: the tool's user can't even ask a name server, which would be a way out
of its own. It never sees inside a connection. It refuses a name that resolves to a private or local address, so an
allowed name can't be pointed at the machine itself or at GitHub's internal metadata address.

THE LIMIT, SAID PLAINLY: content can still leave through a host on the list. The list is short, and the machine holds only
this customer's own repository and item.

    python3 -P way_out.py --port 8118 --allow api.anthropic.com,pypi.org,...
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import re
import socket
import sys

_ASK = re.compile(rb"^CONNECT ([A-Za-z0-9.-]{1,253}):443 HTTP/1\.[01]$")
HEAD_LIMIT, WAIT_S = 8192, 20


def allowed(name: str, allow: frozenset[str]) -> bool:
    return name.lower().rstrip(".") in allow          # whole names only: no suffixes, no patterns


def outside(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


async def _address(name: str) -> str | None:
    """One public address of the name, or None. The answer is what is connected to, so it can't change in between."""
    got = await asyncio.get_running_loop().getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    found = [g[4][0] for g in got]
    return found[0] if found and all(outside(a) for a in found) else None


async def _pump(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()                             # this side has finished; the other may still be answering
    except (ConnectionError, OSError):
        w.close()


def handler(allow: frozenset[str], log=lambda *a: print(*a, file=sys.stderr, flush=True)):
    async def one(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        async def no(code: str, why: str) -> None:
            log("refused", why)
            w.write(f"HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            await w.drain()
            w.close()
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), WAIT_S)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            w.close()
            return
        m = _ASK.match(head.split(b"\r\n", 1)[0])
        if m is None:
            return await no("403 Forbidden", "a request that isn't CONNECT to port 443")
        name = m.group(1).decode()
        if not allowed(name, allow):
            return await no("403 Forbidden", name)
        try:
            address = await asyncio.wait_for(_address(name), WAIT_S)
            if address is None:
                return await no("403 Forbidden", f"{name}, which points inside")
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(address, 443), WAIT_S)
        except (OSError, asyncio.TimeoutError):
            return await no("502 Bad Gateway", f"{name} didn't answer")
        w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await w.drain()
        try:
            await asyncio.gather(_pump(r, up_w), _pump(up_r, w))
        finally:
            up_w.close()
            w.close()
    return one


async def serve(port: int, allow: frozenset[str]) -> None:
    server = await asyncio.start_server(handler(allow), "127.0.0.1", port, limit=HEAD_LIMIT)
    print(f"the way out is open on {port}, to {len(allow)} names", file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--port", type=int, default=8118)
    a.add_argument("--allow", required=True)
    args = a.parse_args()
    asyncio.run(serve(args.port, frozenset(n.strip().lower() for n in args.allow.split(",") if n.strip())))
