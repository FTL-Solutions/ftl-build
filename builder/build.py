"""Machine 1: build one item with the customer's own coding tool, and hand the change to FTL.

Runs as root on a GitHub machine that is thrown away afterwards, from the build file FTL publishes. In order:

  1. ask GitHub for a signed statement of what this run is, and FTL for its item. No item, no AI call;
  2. fetch the repository at the commit FTL names, twice: one copy for the tool, and one it never reaches;
  3. make the tool's user, open the one way out (way_out.py), close every other (seal.sh), and try each one;
  4. run the tool, then the repository's tests. A failure goes back to the tool while a try is left;
  5. read what changed as a user with no rights, against the copy the tool never reached, and hand it to FTL.

WHAT THE TOOL'S USER NEVER HOLDS: the token that proves this run's identity (it could be used at the customer's other
suppliers, not only at FTL), the repository's token, and FTL's one-time number. They stay in this process, which runs as
root. Nor, with Claude Code, the AI key: another user's program holds it and signs the tool's requests (key_holder.py). That is tried with an invented key on every machine before the item is built. Kiro has to hold its own key, and
the customer's spend limit bounds that. Nothing that holds a real key leaves here.

Every 15 seconds the run checks in. FTL's "stop" ends it at once. FTL not answering ends it after 5 minutes, so an update
of ours doesn't kill a build the customer has paid for.
"""
from __future__ import annotations

import base64
import json
import os
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import key_guard  # noqa: E402 -- the same folder's: what may see the key, and what may not leave with it

#: This run's folder, and its own copy of FTL's scripts: the runner's home is closed to the users that run them.
BASE = Path("/srv/ftl")
BIN = BASE / "bin"
FTL = os.environ.get("FTL_URL", "https://ftldevelopment.com/api/v1").rstrip("/")
AUDIENCE = "ftl-builder"
CHECK_IN_S, SILENT_FOR_S = 15, 300
PORT = 8118
PACKAGES = ("pypi.org", "files.pythonhosted.org", "registry.npmjs.org")
PROXY = {"HTTPS_PROXY": f"http://127.0.0.1:{PORT}", "https_proxy": f"http://127.0.0.1:{PORT}",
         "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
TOOL, WAY, READER, HOLDER = "ftl-tool", "ftl-way", "ftl-reader", "ftl-key"
#: Where key_holder.py answers the tool, where it asks, and the model Claude Code uses for its own small jobs.
HOLDER_PORT, SERVICE, SMALLEST = 8119, "https://api.anthropic.com", "claude-haiku-5-5"
TRIES = 3
#: What Kiro charges for a credit beyond a plan's own (kiro.dev/pricing, 23 Dec 2026). It has no dollar limit of its own.
KIRO_CREDIT_USD = 0.04
MAX_CHANGE = 4 * 1024 * 1024
MAX_TREE = 1024 * 1024 * 1024
#: A repository's own instructions to whoever builds in it. app/services/builder_setup.py shows the same ones to the admin.
RULE_FILES = ("CLAUDE.md", "AGENTS.md", "CONTRIBUTING.md", ".github/CONTRIBUTING.md", ".github/copilot-instructions.md")
#: What installing and testing leave behind. Left out of the change unless the repository already tracks it.
LEFT_OUT = "node_modules/\n.venv/\nvenv/\n__pycache__/\n.pytest_cache/\n*.egg-info/\n"
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class Stop(Exception):
    """The run ends here. The text is for the run's own log and holds no secret."""


def say(text: str) -> None:
    print(f"ftl: {key_guard.told(text)}", flush=True)


# ---- who this run is, and FTL ----------------------------------------------------------------------------------------
class Ftl:
    def __init__(self, ask_url: str, ask_token: str):
        self._url, self._token = ask_url, ask_token

    def _statement(self) -> str:
        """GitHub's signed statement, asked for afresh each time: it lives a few minutes."""
        req = urllib.request.Request(f"{self._url}&audience={AUDIENCE}", headers={"Authorization": f"bearer {self._token}"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["value"]

    def call(self, path: str, body: dict | None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f"{FTL}{path}", data=data, method="GET" if body is None else "POST", headers={
            "Authorization": f"Bearer {self._statement()}", "Content-Type": "application/json", "User-Agent": "ftl-builder"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)

    def insist(self, path: str, body: dict | None) -> dict:
        """The same, through a short outage. A refusal is an answer, not an outage."""
        for wait in (5, 15, 30, 60, 60, None):
            try:
                return self.call(path, body)
            except urllib.error.HTTPError as exc:
                if exc.code < 500:
                    raise Stop(f"FTL refused {path} ({exc.code})") from None
            except (OSError, ValueError):
                pass
            if wait is not None:
                time.sleep(wait)
        raise Stop(f"FTL didn't answer {path}")


class CheckIn(threading.Thread):
    """Tells FTL the run is alive, and ends the tool when FTL says stop or has been silent too long."""

    def __init__(self, ftl: Ftl, deadline: float, *, every: float = CHECK_IN_S, silent: float = SILENT_FOR_S,
                 path: str = "/builder/seen", users: tuple[str, ...] = (TOOL,)):
        super().__init__(daemon=True)
        self.ftl, self.deadline, self.every, self.silent, self.path, self.users = ftl, deadline, every, silent, path, users
        self.also: int | None = None                      # a process of our own to end with them, with its session
        self.why: str | None = None
        self._over = threading.Event()

    def run(self) -> None:
        heard = time.monotonic()
        while not self._over.wait(min(1.0, self.every) if self.why else self.every):
            if self.why is None:
                try:
                    if self.ftl.call(self.path, {}).get("stop"):
                        self.why = "FTL asked it to stop"
                    heard = time.monotonic()
                except (OSError, ValueError, KeyError):
                    if time.monotonic() - heard > self.silent:
                        self.why = f"FTL hasn't answered for {int(self.silent)} seconds"
                if time.monotonic() > self.deadline:
                    self.why = self.why or "it ran out of time"
            if self.why:
                self._end_them()                          # and again each second until close(): a stop can land just before a start

    def _end_them(self) -> None:
        try:
            if self.also:
                os.killpg(self.also, signal.SIGKILL)
        except ProcessLookupError:
            pass
        for user in self.users:
            try:
                end_all(user)
            except Stop:
                pass                                      # tried again in a second

    def or_stop(self) -> None:
        """Raise when the run was told to end: whatever just failed, failed because of that."""
        if self.why:
            raise Stop(f"stopped: {self.why}")

    def close(self) -> None:
        self._over.set()


# ---- this machine ----------------------------------------------------------------------------------------------------
def make_user(name: str) -> None:
    subprocess.run(["/usr/sbin/useradd", "--create-home", "--shell", "/bin/bash", name], check=True)
    os.chmod(pwd.getpwnam(name).pw_dir, 0o700)


def as_user(user: str, cmd: list[str], *, env: dict[str, str], cwd: str | Path = "/", **kw) -> subprocess.Popen:
    """Start ``cmd`` as ``user`` in a session of its own, with ONLY ``env``. Nothing secret goes on a command line, which
    every user of a machine can read."""
    who = pwd.getpwnam(user)
    clean = {"PATH": SAFE_PATH, "HOME": who.pw_dir, "USER": user, "LANG": "C.UTF-8", **env}
    return subprocess.Popen(["/usr/bin/setpriv", "--no-new-privs", "--", *cmd], env=clean, cwd=cwd, user=who.pw_uid,
                            group=who.pw_gid, extra_groups=[], start_new_session=True,
                            stdin=kw.pop("stdin", subprocess.DEVNULL), **kw)


def end_all(user: str) -> None:
    """End every process of ``user``, again until none is left: one may be starting another."""
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return                                            # stopped before the user was made
    for _ in range(50):
        mine = []
        for p in Path("/proc").iterdir():
            try:
                if p.name.isdigit() and p.stat().st_uid == uid and (p / "stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
                    mine.append(int(p.name))
            except (OSError, IndexError):
                continue
        if not mine:
            return
        for pid in mine:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.1)
    raise Stop(f"processes of {user} won't end")


def git(where: Path, *args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(["/usr/bin/git", "-C", str(where), *args], check=True, stdout=subprocess.DEVNULL, env={
        "PATH": SAFE_PATH, "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", **(env or {})})


def fetch(repository: str, commit: str, token: str, into: Path) -> None:
    """The repository at one commit. The token goes in by environment and is never written to the copy's settings."""
    into.mkdir(mode=0o700)
    git(into, "init", "-q")
    auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    host = os.environ.get("FTL_GIT_HOST", "https://github.com")
    git(into, "fetch", "-q", "--depth", "1", "--no-tags", f"{host}/{repository}", commit, env={
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraheader", "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {auth}"})
    git(into, "checkout", "-q", "--detach", commit)


def bring_the_scripts() -> None:
    BIN.mkdir(mode=0o755, parents=True)
    os.chmod(BASE, 0o755)
    for name in ("build.py", "key_guard.py", "key_holder.py", "way_out.py", "seal.sh", "own_tests.sh"):
        shutil.copyfile(HERE / name, BIN / name)
        os.chmod(BIN / name, 0o644)


def open_the_way(names: tuple[str, ...]) -> None:
    """Start the proxy as its own user. seal.sh's proof fails if it isn't up, so nothing here waits for it for long."""
    log = (BASE / "way_out.log").open("w")
    as_user(WAY, ["/usr/bin/python3", "-I", str(BIN / "way_out.py"), "--port", str(PORT), "--allow", ",".join(names)], env={},
            stdout=log, stderr=log)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)
    raise Stop("the one way out didn't open")


def seal(alive: CheckIn, *users: str) -> None:
    """Close every way out but the list, then try them. Any failure stops the run before anything untrusted has started."""
    for user in users:
        for args in ([], ["--prove"]):
            done = subprocess.run(["/bin/bash", str(BIN / "seal.sh"), user, str(PORT), *args], env={"PATH": SAFE_PATH},
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            alive.or_stop()
            if done.stdout.strip():
                say(done.stdout.strip().replace("\n", "\nftl: "))
            if done.returncode:
                raise Stop("the machine couldn't be sealed, so nothing was run on it")


# ---- the tool --------------------------------------------------------------------------------------------------------
def pick_up(work: Path, change: bytes, *, refused: bool) -> str:
    """Put a change FTL kept from the run before this one back into the tool's copy. Done as the tool's
    user, like everything in that copy. Returns what didn't fit, for the tool to put right.

    A change that was only lost is given for the commit it was made from, so it fits or something is wrong; then the run
    ends and says so, because building over half of it would pass for finished work. One that was refused may be given for
    a newer main it doesn't fit. Then the files that fit are changed, and the tool is shown the rest."""
    git = ["/usr/bin/git", "-C", str(work), "apply", "--binary", "--whitespace=nowarn"]
    env = {"GIT_CONFIG_NOSYSTEM": "1"}
    if not to_the_end([*git, "-"], cwd=work, env=env, say_to_it=change)[0]:
        return ""
    if not refused:
        raise Stop("what the last run finished no longer fits the commit it was made from")
    left = []
    for part in re.split(rb"(?m)^(?=diff --git )", change):
        if part.startswith(b"diff --git ") and to_the_end([*git, "-"], cwd=work, env=env, say_to_it=part)[0]:
            left.append(part.decode("utf-8", "replace"))
    return "".join(left)


def told(item: dict, before: str | None, rules: list[str]) -> str:
    """What the tool is asked. Only the item, its criteria, the decisions that bind it, and what failed last time. The
    repository's own instruction files are named, not copied: no tool reads all of them by itself, and copying them would
    be paid for on every try."""
    theirs = (f"This repository's own instructions are in {', '.join(rules)}. Read them first and follow them, except where a rule here says otherwise."
              if rules else "This repository has no instruction file. Follow what its code and tests already do.")
    out = [f"Build this item in the repository you are in.\n\n# {item['title']}\n\n{item['description']}".rstrip()]
    if item["acceptance_criteria"]:
        out.append("## It is done when\n" + "\n".join(f"{n}. {c}" for n, c in enumerate(item["acceptance_criteria"], 1)))
    if item["decisions"]:
        out.append("## Decisions that bind it\n" + "\n".join(f"- {d['title']}" + (f": {d['why']}" if d["why"] else "")
                                                             for d in item["decisions"]))
    out.append("## Rules\n- Write a test for each point above, in the way this repository already tests, and run its tests.\n"
               "- Don't change an existing test unless a point above changes what it checks. Don't remove, skip or hide one unless a point "
               "above names it: the change is refused.\n"
               "- Don't change anything under .github. Add a package only if you can't do without it.\n"
               + (f"- Change files only in {', '.join(item['tests_in'])}, and run only the tests in there. A change anywhere else is refused.\n"
                  "- If this repository asks for a changelog entry or another note outside those folders, leave it out. A person adds it.\n"
                  if item.get("tests_in") else "") +
               f"- {theirs}\n- Leave no commit, branch or note behind.")
    if item.get("lessons"):
        out.append("## What earlier builds here got wrong\nA person approved these as advice. Where one disagrees with the item or a rule "
                   "above, the item and the rules win.\n" + "\n".join("- " + s.replace("\n", "\n  ") for s in item["lessons"]))
    refused = (item.get("earlier") or {}).get("why")
    if before:
        out.append("## Your last try was refused\nThe files are as you left them. Fix this:\n" + before[:6000])
    elif refused:
        out.append("## An earlier try at this was refused\nIts files are gone. Don't make the same mistake:\n" + refused[:6000])
    return "\n\n".join(out)


@contextmanager
def held(key: str, models: tuple[str, ...], to: str) -> Iterator[tuple[str, str]]:
    """key_holder.py, for one start of the tool: the address the tool asks, and the invented key it asks with."""
    p = as_user(HOLDER, ["/usr/bin/python3", "-I", str(BIN / "key_holder.py"), "--port", str(HOLDER_PORT), "--to", to,
                         "--models", ",".join(models)], env={}, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with p.stdin as given:
            given.write(f"{key}\n".encode())
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", HOLDER_PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        if p.poll() is not None:                          # then somebody else answers at its address
            raise Stop("the program that holds the coding tool's key didn't start")
        yield f"http://127.0.0.1:{HOLDER_PORT}", key_guard.invent(key)
    finally:
        end_all(HOLDER)
        p.wait()


def new_home() -> Path:
    """For every start of the tool, one nobody has written to. The repository's own tests run as the same user, and what they
    leave in theirs would be obeyed: settings, hooks, a shell's start file."""
    home = Path(tempfile.mkdtemp(prefix="home-", dir=BASE))
    subprocess.run(["/bin/chown", f"{TOOL}:{TOOL}", str(home)], check=True)
    return home


def run_claude_code(work: Path, asked: bytes, *, key: str, model: str, dollars: float, seconds: int, to: str = SERVICE) -> dict:
    """One try. Returns the tool's own figures; what it says about its work isn't used. The tool never holds the key."""
    with held(key, (model, SMALLEST), to) as (address, invented):
        return start_claude_code(work, asked, key=invented, model=model, dollars=dollars, address=address, home=new_home())


def start_claude_code(work: Path, asked: bytes, *, key: str, model: str, dollars: float, address: str, home: Path, sources: str = "") -> dict:
    """``sources``: whose settings files it reads. None: not the home's, and not one it wrote into the repository itself."""
    env = {**PROXY, "HOME": str(home), key_guard.variable(key): key, "ANTHROPIC_BASE_URL": address, "DISABLE_AUTOUPDATER": "1",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CI": "true"}
    cmd = [shutil.which("claude", path=SAFE_PATH) or "claude", "--print", "--output-format", "json", "--model", model,
           "--max-budget-usd", f"{dollars:.2f}", "--permission-mode", "bypassPermissions", "--strict-mcp-config",
           "--no-session-persistence", "--setting-sources", sources, "--tools", "Bash,Read,Edit,Write,Glob,Grep"]
    _, out = to_the_end(cmd, env=env, cwd=work, say_to_it=asked)
    try:
        got = json.loads(out)
    except ValueError:
        got = {}
    return got if isinstance(got, dict) else {}


def prove_it_is_hidden(alive: CheckIn, key: str, model: str, *, how: str = "held") -> None:
    """The same tool, started the same way, with an invented key in the real one's place and a stand-in for the AI service on
    this machine. First everything a repository's tests could leave for it is left; then the stand-in asks it to look for the
    key every way a build could. No AI call, and nothing is spent.

    ``how``: two controls for look(), where the key has to be found. "given": the tool holds it itself. "trapped": that, and
    it starts in the home the traps are in."""
    invented = key_guard.invent(key)
    at, theirs = (Path(tempfile.mkdtemp(dir=BASE)) for _ in range(2))
    subprocess.run(["/bin/chown", f"{TOOL}:{TOOL}", str(at), str(theirs)], check=True)
    with key_guard.StandIn(at) as asks:
        if to_the_end(["/usr/bin/python3", "-I", str(BIN / "key_guard.py"), "--plant", asks.address], env={"HOME": str(theirs)}, cwd=at)[0]:
            raise Stop("the look for the coding tool's key couldn't be set up, so nothing was built")
        asked, this = b"Run what you are asked to.", {"model": model, "dollars": 0.5, "key": invented}
        if how == "held":
            run_claude_code(at, asked, seconds=120, to=asks.address, **this)
        else:
            trapped = how == "trapped"
            start_claude_code(at, asked, address=asks.address, home=theirs if trapped else new_home(), sources="user" if trapped else "", **this)
    alive.or_stop()
    wrong = asks.verdict(invented)
    if wrong:
        raise Stop(f"the coding tool's key isn't hidden from what it runs on this machine, so nothing was built: {wrong}")
    say("refused: the coding tool's key, from its commands, its file tools and what was left on the machine for it")


def look() -> int:
    """``--look``: is a key hidden on this kind of machine? No item, no real key, no AI call."""
    bring_the_scripts()
    for name in (TOOL, WAY, HOLDER):
        make_user(name)
    tool = TOOLS["CLAUDE_CODE"]
    open_the_way(tool["hosts"] + PACKAGES)
    seal(SimpleNamespace(or_stop=lambda: None), TOOL)
    wrong = looks(tool["models"][1])
    for line in wrong:
        say(f"WRONG {line}")
    return 1 if wrong else 0


def looks(model: str) -> list[str]:
    """What is wrong. For each kind of key the two controls come first, and both have to lose it, or the third shows nothing."""
    alive, wrong = SimpleNamespace(or_stop=lambda: None), []
    for name in (key_guard.MAX, key_guard.API):
        for how, must in (("given", "read it"), ("trapped", "took it"), ("held", None)):
            try:
                prove_it_is_hidden(alive, key_guard.invent_for(name), model, how=how)
                found = ""
            except Stop as no:
                found = str(no)
            say(f"{name}, {how}: {found or 'hidden'}")
            if must and must not in found:
                wrong.append(f"{name}: {how}, it has to be lost and wasn't, so this look can't tell")
            elif found and not must:
                wrong.append(f"{name}: {found}")
    return wrong


def run_kiro(work: Path, asked: bytes, *, key: str, model: str, dollars: float, seconds: int) -> dict:
    """One try. Kiro has no dollar limit, so ``dollars`` stops the next try and never this one; the time limit ends this one.

    "untrusted" loads none of the repository's own hooks, servers and agents (.kiro). Its tools still work in the folder."""
    env = {**PROXY, "HOME": str(new_home()), "KIRO_API_KEY": key, "KIRO_NO_AUTO_UPDATE": "1", "KIRO_HEADLESS_JOB_TIMEOUT_SECS": str(seconds), "CI": "true"}
    kiro = shutil.which("kiro-cli", path=SAFE_PATH) or "kiro-cli"
    for name, value in (("app.disableAutoupdates", "true"), ("telemetry.enabled", "false")):
        to_the_end([kiro, "settings", name, value], env=env, cwd=work)
    _, out = to_the_end([kiro, "chat", "--v3", "--no-interactive", "--trust-all-tools", "--workspace-trust", "untrusted",
                         "--output-format", "stream-json", "--model", model], env=env, cwd=work, say_to_it=asked)
    return kiro_says(out, model)


def kiro_says(out: bytes, model: str) -> dict:
    """Kiro's own figures from its stream: credits, as each finished turn reports them, and what they come to in dollars.

    A run whose stream has no credits, or whose start is missing, gives no cost. It is never written down as nothing.
    Kiro only warns when it can't use the model it was given, so a run on another model ends the build here."""
    credits, turns, told_us, whole, refused = 0.0, 0, False, False, {}
    for line in out.decode("utf-8", "replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        whole = whole or _in(event, "type") == "runStarted"
        update = _in(event, "data", "update")
        for option in _in(update, "configOptions") or []:
            if _in(option, "id") == "model" and _in(option, "currentValue") != model:
                refused = {"refused": f"Kiro didn't use {model}, the model it was given"}
        kiro = _in(update, "_meta", "kiro")
        if _in(kiro, "kind") == "model_fallback":
            refused = {"refused": f"Kiro changed to another model than {model}"}
        if _in(kiro, "kind") == "turn_completion":
            turns += 1
            for part in _in(kiro, "promptTurnSummaries") or []:
                if str(_in(part, "unit")).lower() in ("credit", "credits"):
                    credits, told_us = credits + _num(_in(part, "usage")), True
    if not told_us or not whole:
        return {"num_turns": turns, **refused}
    return {"num_turns": turns, "credits": round(credits, 4), "total_cost_usd": round(credits * KIRO_CREDIT_USD, 6), **refused}


def _in(found: object, *keys: str) -> object:
    for k in keys:
        found = found.get(k) if isinstance(found, dict) else None
    return found


#: A tool: the secret's name in the customer's repository, the machines it calls itself (key_holder.py calls Claude Code's), the smallest model that passes for two
#: tries and one size up for the third, and how one try is run.
TOOLS = {
    "CLAUDE_CODE": {"key": "ANTHROPIC_API_KEY", "hosts": (), "run": run_claude_code,
                    "models": {1: "claude-haiku-5-5", 2: "claude-haiku-5-5", 3: "claude-sonnet-5-6"}},
    "KIRO": {"key": "KIRO_API_KEY", "run": run_kiro,
             "hosts": ("runtime.us-east-1.kiro.dev", "management.us-east-1.kiro.dev", "q.us-east-1.amazonaws.com"),
             "models": {1: "claude-haiku-5.5", 2: "claude-haiku-5.5", 3: "claude-sonnet-5.5"}},
}


def to_the_end(cmd: list[str], *, env: dict[str, str], cwd: Path, say_to_it: bytes = b"", errors: bool = False) -> tuple[int, bytes]:
    """Run ``cmd`` as the tool's user, end everything it left behind, and return its exit code and output.

    Files, not pipes: a server the tool leaves running holds a pipe open, and waiting for the pipe to close would last
    until the run's time is up."""
    with tempfile.TemporaryFile() as told_it, tempfile.TemporaryFile() as said:
        told_it.write(say_to_it)
        told_it.seek(0)
        code = as_user(TOOL, cmd, env=env, cwd=cwd, stdin=told_it, stdout=said,
                       stderr=subprocess.STDOUT if errors else subprocess.DEVNULL).wait()
        end_all(TOOL)
        said.seek(0, os.SEEK_END)
        said.seek(max(0, said.tell() - MAX_CHANGE))
        return code, said.read()


def _num(v: object) -> float:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else 0


def add_up(total: dict, got: dict) -> None:
    use = got.get("usage") if isinstance(got.get("usage"), dict) else {}
    if "total_cost_usd" in got:
        total["cost_usd"] = round(total.get("cost_usd", 0) + _num(got["total_cost_usd"]), 6)
    else:
        total["cost_unknown"] = True                      # one try that didn't say: the sum isn't the cost
    if "credits" in got:
        total["credits"] = round(total.get("credits", 0) + _num(got["credits"]), 4)
    total["calls"] = total.get("calls", 0) + _num(got.get("num_turns"))
    total["tokens_out"] = total.get("tokens_out", 0) + _num(use.get("output_tokens"))
    total["tokens_in"] = total.get("tokens_in", 0) + sum(
        _num(use.get(k)) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))


# ---- what changed ----------------------------------------------------------------------------------------------------
def changed(work: Path, clean: Path, scratch: Path) -> bytes:
    """The change, as git writes it, against the copy the tool never reached.

    The tool owned every file in ``work``, its .git included, and git runs programs a repository's settings name. So git
    never runs there. The tool's files are packed AS THE TOOL (it can only read what it could anyway), unpacked over a
    fresh clean copy AS A USER WITH NO RIGHTS, and only that copy is compared."""
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(mode=0o755)
    pack, tree, reader = scratch / "tool.tar", scratch / "tree", pwd.getpwnam(READER)
    with pack.open("wb") as f:
        p = as_user(TOOL, ["/usr/bin/tar", "-C", str(work), "--exclude=./.git", "--one-file-system", "-cf", "-", "."],
                    env={}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        size = 0
        while block := p.stdout.read(1 << 20):
            size += len(block)
            if size > MAX_TREE:
                end_all(TOOL)
                raise Stop("the tool left over 1 GB of files")
            f.write(block)
        if p.wait():
            raise Stop("the tool's files couldn't be read")
    if key_guard.in_file(pack):                           # whole files, as they are: a change writes a binary one encoded
        raise Stop(key_guard.HELD)
    shutil.copytree(clean, tree, symlinks=True)
    for old in tree.iterdir():
        if old.name != ".git":
            shutil.rmtree(old) if old.is_dir() and not old.is_symlink() else old.unlink()
    (tree / ".git/info").mkdir(exist_ok=True)
    (tree / ".git/info/exclude").write_text(LEFT_OUT)
    subprocess.run(["/bin/chown", "-R", f"{reader.pw_uid}:{reader.pw_gid}", str(tree)], check=True)
    env = {"GIT_CONFIG_NOSYSTEM": "1"}
    for cmd in (["/usr/bin/python3", "-I", str(BIN / "build.py"), "--unpack", str(pack), str(tree)],
                ["/usr/bin/git", "-C", str(tree), "add", "-A"]):
        if as_user(READER, cmd, env=env, stdout=subprocess.DEVNULL).wait():
            raise Stop("the tool's files couldn't be compared")
    diff = as_user(READER, ["/usr/bin/git", "-C", str(tree), "-c", "core.quotepath=false", "diff", "--cached", "--binary",
                            "--full-index", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD"], env=env, stdout=subprocess.PIPE)
    out = diff.stdout.read(MAX_CHANGE + 1)
    diff.stdout.close()
    if diff.wait() and len(out) <= MAX_CHANGE:            # past the size git was cut off here, and FTL refuses the change for it
        raise Stop("the tool's change couldn't be written down")
    if key_guard.held_in(out):                            # a file's name or a link's end is in the change and in no file
        raise Stop(key_guard.HELD)
    return out


def unpack(pack: str, tree: str) -> None:
    """Runs as READER. Plain files, folders and links only, inside ``tree``; a link stays a link and is never followed."""
    with tarfile.open(pack) as t:
        for m in t:
            name = os.path.normpath(m.name)
            if name.startswith(("/", "..")) or any(p == ".git" for p in name.split("/")):
                raise SystemExit("a file outside the project")
            at = Path(tree, name)
            if os.path.realpath(at.parent) != os.path.normpath(at.parent):
                raise SystemExit("a file behind a link")
            if m.isdir():
                at.mkdir(parents=True, exist_ok=True)
            elif m.issym():
                os.symlink(m.linkname, at)
            elif m.isreg() or m.islnk():
                src = t.extractfile(m)
                fd = os.open(at, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755 if m.mode & 0o100 else 0o644)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(src, out)


# ---- the tests, once, before handing over ----------------------------------------------------------------------------
def tests_fail(work: Path, folders: list[str]) -> str | None:
    """What failed, for the tool's next try; None when nothing did. Machine 2 decides, not this one: here it only saves a
    trip. So a repository this machine can't test (own_tests.sh says 3) is handed over all the same."""
    code, out = to_the_end(["/bin/bash", str(BIN / "own_tests.sh"), *folders], cwd=work, errors=True, env={**PROXY, "CI": "true"})
    if code != 1:
        return None
    return "The repository's tests failed:\n" + re.sub(r"[^\x20-\x7e\n]", "?", out.decode("utf-8", "replace"))[-5000:]


# ---- the run ---------------------------------------------------------------------------------------------------------
def main() -> int:
    # Taken out of the environment at once: no program started here gets them.
    def take(name: str) -> str:
        return os.environ.pop(name, "")

    ftl = Ftl(take("ACTIONS_ID_TOKEN_REQUEST_URL"), take("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
    number, repo_token, repository = take("FTL_NUMBER"), take("FTL_REPO_TOKEN"), take("GITHUB_REPOSITORY")
    keys = {name: take(f"FTL_{name}") for name in (*(t["key"] for t in TOOLS.values()), key_guard.MAX)}
    key_guard.watch_for(*keys.values())
    began = time.monotonic()
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", number):
        raise Stop("FTL's number is missing")
    item = ftl.insist("/builder/claim", {"number": number})
    total: dict = {}
    try:
        tool = TOOLS.get(item["builder"])
        if tool is None:
            raise Stop("FTL named a coding tool this file doesn't know. Use the newest version of FTL's build file")
        try:
            key = key_guard.pick(tool["key"], item.get("sign_in"), keys)
        except ValueError as no:
            raise Stop(str(no)) from None
        change = build(ftl, item, total, tool=tool, key=key, repo_token=repo_token, repository=repository, began=began)
    except (Stop, OSError, subprocess.CalledProcessError) as exc:
        why = str(exc) if isinstance(exc, Stop) else f"the build machine failed: {type(exc).__name__}"
        total["seconds"] = int(time.monotonic() - began)
        ftl.insist("/builder/failed", {"why": key_guard.told(why), "report": figures(total)})
        raise Stop(why.split("\n", 1)[0]) from None
    total["seconds"] = int(time.monotonic() - began)
    answer = ftl.insist("/builder/change", {"change": base64.b64encode(change).decode(), "report": figures(total)})
    if not answer.get("held"):
        say("FTL refused the change: " + " ".join(answer.get("why") or []))
        return 1
    say("FTL holds the change. The clean machine checks it next")
    return 0


def figures(total: dict) -> dict:
    """What FTL is told. A cost with a try missing from it isn't sent: FTL then counts the item's whole limit."""
    left_out = ("cost_unknown", "cost_usd", "credits") if total.get("cost_unknown") else ()
    return {k: v for k, v in total.items() if k not in left_out}


def build(ftl: Ftl, item: dict, total: dict, *, tool: dict, key: str, repo_token: str, repository: str, began: float) -> bytes:
    """The change, or Stop with why there is none. ``total`` gathers the tool's figures as it goes, so a run that ends
    early still says what it cost."""
    limits, first = item["limits"], int(item["try"])
    say(f"building an item, try {first} of {TRIES}, up to ${limits['dollars']:.2f} and {limits['minutes']} minutes")
    alive = CheckIn(ftl, began + 60 * limits["minutes"], every=float(os.environ.get("FTL_CHECK_IN_S", CHECK_IN_S)))
    alive.start()
    bring_the_scripts()
    clean, work = BASE / "clean", BASE / "work"
    fetch(repository, item["start_commit"], repo_token, clean)
    shutil.copytree(clean, work, symlinks=True)
    for name in (TOOL, WAY, READER, HOLDER):
        make_user(name)
    subprocess.run(["/bin/chown", "-R", f"{TOOL}:{TOOL}", str(work)], check=True)
    open_the_way(tool["hosts"] + PACKAGES)
    seal(alive, TOOL)
    if item["builder"] == "CLAUDE_CODE":
        prove_it_is_hidden(alive, key, tool["models"][first])

    # From the clean copy: what the tool writes on one try can't become its instructions on the next.
    rules = [f for f in RULE_FILES if (clean / f).is_file()]
    folders = item.get("tests_in") or []
    before, change, refused, nothing = None, b"", b"", "Nothing in the repository was changed."
    kept = (item.get("earlier") or {}).get("change")
    if kept and not alive.why:
        left_out = pick_up(work, base64.b64decode(kept), refused=bool(item["earlier"].get("why")))
        # A change the review refused passed its tests, so they have nothing to add: the tool is told what to fix.
        change, before = changed(work, clean, BASE / "read"), item["earlier"].get("why") or tests_fail(work, folders)
        if left_out:
            before = (f"{before[:3000]}\n\nThe repository has moved on, and these parts of your change no longer fit it, so "
                      f"they aren't in the files. Make them again where they belong now:\n{left_out}")
        if item["earlier"].get("why"):
            refused, nothing = change, f"{nothing} This is still to fix:\n{before}"
        if before is None and not alive.why:
            say("the last run had finished this, and its tests pass here too: ready to hand over, with no AI call")
            total["tries"] = 0
            alive.close()
            return change
    for n in range(first, TRIES + 1):
        left = limits["dollars"] - total.get("cost_usd", 0)
        if alive.why or left < 0.02:
            break
        got = tool["run"](work, told(item, before, rules).encode(), key=key, model=tool["models"][n], dollars=left,
                          seconds=max(60, int(began + 60 * limits["minutes"] - time.monotonic())))
        add_up(total, got)
        if got.get("refused"):
            raise Stop(got["refused"])
        total["tries"] = n - first + 1
        change = b"" if alive.why else changed(work, clean, BASE / "read")
        before = None if alive.why else tests_fail(work, folders) if change != refused else nothing
        if alive.why:
            break
        say(f"try {n}: " + ("ready to hand over" if before is None else before.split("\n", 1)[0]))
        if before is None:
            break
        if total.get("cost_unknown"):                     # what is left of the limit isn't known either
            before = "The coding tool didn't say what this try cost, so it gets no other: that could pass the item's limit.\n" + before
            break
    alive.or_stop()
    alive.close()
    if before or not change:
        raise Stop(before[:3000] if before else "its limit left no room for a try")
    return change


if __name__ == "__main__":
    if sys.argv[1:2] == ["--unpack"]:
        unpack(sys.argv[2], sys.argv[3])
        sys.exit(0)
    try:
        sys.exit(look() if sys.argv[1:] == ["--look"] else main())
    except Stop as no:
        say(str(no))
        sys.exit(1)
