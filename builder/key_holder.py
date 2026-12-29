"""Holds the key a build signs in with, so the coding tool never does.

Claude Code asks this program on its own machine and signs in with an invented key. This program puts the real one in its
place and passes the request on to the AI service. It runs as a user of its own, and the key comes in on its standard input:
never in a command line, an environment or a file. So nothing the tool runs, starts or leaves behind can read it, whatever
that is: a command, a hook, a package's script, a settings file for the next start.

THE LIMIT, SAID PLAINLY: what runs beside the tool can still ASK through here while a try runs, and that is paid for. So it
answers only requests that say they are Claude Code's, for the models this try may use, and a set number of them. The first
is a guard against an accident, such as a repository's own test that calls the AI service, and not against a program that
means to. The customer's spend limit is the last word.

And the AI service must not become a way out that seal.sh can't see: it can be asked to call an address itself, with a tool
of its own, a server it connects to or a picture it fetches. Claude Code needs none of these for a build, so a request that
asks for one, or for anything Claude Code doesn't send, stops here.

    echo KEY | python3 -I key_holder.py --port 8119 --to https://api.anthropic.com --models claude-haiku-5-5
"""
from __future__ import annotations

import argparse
import http.client
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PATHS = ("/v1/messages", "/v1/messages/count_tokens")
MOST_REQUESTS, MOST_BYTES, WAIT_S = 400, 40 * 1024 * 1024, 600
#: Not passed on: who signs in, which is this program's to say, and what belongs to one connection only.
OURS = {"authorization", "x-api-key", "cookie", "host", "content-length", "accept-encoding"}
ONE_HOP = {"connection", "keep-alive", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}
#: What Claude Code puts in a request, as measured on 25 Dec 2026 (2.1.356), and three plain settings it may add. The version is
#: pinned, and the look before every build would show it if a newer one sent more.
SENT = {"model", "messages", "system", "tools", "max_tokens", "stream", "thinking", "output_config", "context_management", "metadata",
        "tool_choice", "temperature", "stop_sequences"}
#: Where a picture or a document may come from: the request itself, never an address or a file kept elsewhere.
IN_THE_REQUEST = {"base64", "text", "content"}
PLAN, PLAN_NEEDS = "sk-ant-oat", "oauth-2025-04-20"


def read(body: bytes) -> dict:
    """The request, or ValueError. Read the one way everybody reads it: a name given twice could be one model here and another
    at the service."""
    def once(pairs: list[tuple[str, object]]) -> dict:
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("a name is given twice")
        return out
    try:
        asked = json.loads(body.decode("utf-8"), object_pairs_hook=once)
    except RecursionError:
        raise ValueError("it is too deep") from None
    if not isinstance(asked, dict) or not isinstance(asked.get("model"), str):
        raise ValueError("it names no model")
    return asked


def asks_for_more(asked: dict) -> bool:
    """Whether it asks for anything a build's own requests don't: above all, for the service to call an address itself."""
    tools = asked.get("tools") or []
    if set(asked) - SENT or not isinstance(tools, list) or any(not isinstance(t, dict) or t.get("type", "custom") != "custom" for t in tools):
        return True
    todo = [asked.get("messages"), asked.get("system")]
    while todo:
        part = todo.pop()
        if isinstance(part, dict):
            source = part.get("source")
            if isinstance(source, dict) and source.get("type") not in IN_THE_REQUEST:
                return True
            todo += part.values()
        elif isinstance(part, list):
            todo += part
    return False


def sign_in(headers: dict[str, str], key: str) -> dict[str, str]:
    """The request's headers with the real key in the place of whatever it came with."""
    out = {k: v for k, v in headers.items() if k.lower() not in OURS | ONE_HOP}
    if not key.startswith(PLAN):
        return {**out, "x-api-key": key}
    named = next((k for k in out if k.lower() == "anthropic-beta"), "anthropic-beta")
    given = [b.strip() for b in out.get(named, "").split(",") if b.strip()]
    return {**out, named: ",".join(given if PLAN_NEEDS in given else [*given, PLAN_NEEDS]), "Authorization": f"Bearer {key}"}


def serve(key: str, port: int, to: str, models: tuple[str, ...]) -> ThreadingHTTPServer:
    there, count, lock = urlsplit(to), [0], threading.Lock()

    class Holder(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _no(self, code: int, why: str) -> None:
            data = json.dumps({"type": "error", "error": {"type": "permission_error", "message": f"FTL: {why}"}}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            path, _, query = self.path.partition("?")
            if path not in PATHS or not self.headers.get("User-Agent", "").startswith("claude-cli/"):
                return self._no(403, "only the coding tool's own requests go through here")
            size = self.headers.get("Content-Length", "")
            if not size.isdigit() or int(size) > MOST_BYTES:
                return self._no(413, "the request has no length, or is too long")
            body = self.rfile.read(int(size))
            try:
                asked = read(body)
            except ValueError as why:
                return self._no(400, f"the request can't be read: {why}"[:200])
            if not asked["model"].startswith(models):
                return self._no(403, "this try may not use that model")
            if asks_for_more(asked):
                return self._no(403, "it asks for more than the coding tool's own requests do")
            with lock:
                count[0] += 1
                over = count[0] > MOST_REQUESTS
            if over:
                return self._no(403, "this try has made all the requests it may")
            self._pass_on(path + ("?beta=true" if "beta=true" in query else ""), body)

        def _pass_on(self, path: str, body: bytes) -> None:
            if there.scheme == "https":
                conn = http.client.HTTPSConnection(there.netloc, timeout=WAIT_S, context=ssl.create_default_context())
            else:
                conn = http.client.HTTPConnection(there.netloc, timeout=WAIT_S)
            begun = False
            try:
                conn.request("POST", path, body, sign_in(dict(self.headers.items()), key))
                got = conn.getresponse()                  # a redirect is an answer like any other: it is never followed
                begun = True
                self.send_response(got.status)
                for name, value in got.getheaders():
                    if name.lower() not in ONE_HOP | {"server", "date", "set-cookie"}:
                        self.send_header(name, value)
                self.end_headers()
                while part := got.read1(65536):
                    self.wfile.write(part)
                    self.wfile.flush()
            except (OSError, http.client.HTTPException):
                if not begun:
                    self._no(502, "the AI service couldn't be reached")
            finally:
                conn.close()

    return ThreadingHTTPServer(("127.0.0.1", port), Holder)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--models", required=True)
    a = p.parse_args()
    serve(sys.stdin.readline().strip(), a.port, a.to, tuple(a.models.split(","))).serve_forever()


if __name__ == "__main__":
    main()
