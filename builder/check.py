"""Machine 2: check the change FTL holds, on a clean machine that never saw the tool or the customer's key.

It gets the change from FTL, not from machine 1, and the repository from GitHub at the commit FTL names. clean_check does the judging. This file only brings it what it needs, seals the users its tests run as, and carries the
answer back. FTL reads the answer against the change IT holds, so this machine can't pass another one.

The change's tests are code an outside tool wrote. They run as users with no rights and no way out but the package sites
(not even the AI service: nothing here needs it), and this process, which can prove the run's identity, is root.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build as machine  # noqa: E402 -- the same folder's machine 1: FTL's calls, the check-in, the users and the seal

#: clean_check's own names (app/clean_check.py RUN_USERS). It finds them made, and sealed.
RUN_USERS = ("ftl-run-0", "ftl-run-1", "ftl-run-2", "ftl-run-3", "ftl-run-4", "ftl-run-5", "ftl-run-6")
MINUTES = 35


def main() -> int:
    def take(name: str) -> str:
        return os.environ.pop(name, "")

    ftl = machine.Ftl(take("ACTIONS_ID_TOKEN_REQUEST_URL"), take("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
    repo_token, repository = take("FTL_REPO_TOKEN"), take("GITHUB_REPOSITORY")
    number = take("FTL_NUMBER")
    if number:
        ftl.insist("/builder/claim?machine=check", {"number": number})
    held = ftl.insist("/builder/change", None)
    change = base64.b64decode(held["change"])
    if hashlib.sha256(change).hexdigest() != held["sha256"]:
        raise machine.Stop("the change didn't arrive whole")
    machine.say(f"checking a change of {len(change)} bytes")
    result: dict = {}
    try:
        result = judge(ftl, held, change, repo_token, repository)
    except (machine.Stop, OSError, ValueError, subprocess.CalledProcessError) as exc:
        # Not the change's fault, and never a pass: FTL's side reads "error" as "the checks couldn't run".
        result = {"version": 2, "passed": False, "base": held["start_commit"], "change_sha256": held["sha256"], "problems": [],
                  "error": str(exc) if isinstance(exc, machine.Stop) else f"the check machine failed: {type(exc).__name__}"}
    answer = ftl.insist("/builder/verdict", {"result": result})
    machine.say("FTL accepts the change" if answer.get("passed") else "FTL refused it: " + " ".join(answer.get("why") or []))
    return 0 if answer.get("passed") else 1


def judge(ftl: machine.Ftl, held: dict, change: bytes, repo_token: str, repository: str) -> dict:
    alive = machine.CheckIn(ftl, time.monotonic() + 60 * MINUTES, path="/builder/seen?machine=check", users=RUN_USERS,
                            every=float(os.environ.get("FTL_CHECK_IN_S", machine.CHECK_IN_S)))
    alive.start()
    machine.bring_the_scripts()
    base = machine.BASE
    machine.fetch(repository, held["start_commit"], repo_token, base / "checkout")
    (base / "change.patch").write_bytes(change)
    (base / "criteria.json").write_text(json.dumps(held.get("acceptance_criteria") or []))
    for name in (machine.WAY, *RUN_USERS):
        machine.make_user(name)
    machine.open_the_way(machine.PACKAGES)
    machine.seal(alive, *RUN_USERS)
    with tempfile.TemporaryFile() as said:
        p = subprocess.Popen(
            [os.environ.get("FTL_CHECK_PYTHON", sys.executable), "-P", "-m", "app.clean_check", "--repo", str(base / "checkout"),
             "--base", held["start_commit"], "--change", str(base / "change.patch"),
             "--approved", ",".join(held.get("approved_packages") or []), "--tests-in", ",".join(held.get("tests_in") or []),
             "--criteria", str(base / "criteria.json"), "--out", str(base / "result.json")],
            env={"PATH": machine.SAFE_PATH, "PYTHONPATH": str(machine.HERE.parent / "checks"), "HOME": "/root", "LANG": "C.UTF-8",
                 **machine.PROXY}, stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.STDOUT, start_new_session=True)
        alive.also = p.pid
        p.wait()
        alive.also = None
        said.seek(0)
        machine.say(said.read()[-4000:].decode("utf-8", "replace").strip().replace("\n", "\nftl: "))
    alive.or_stop()
    alive.close()
    return json.loads((base / "result.json").read_text())


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        sys.exit(main())
    except machine.Stop as no:
        machine.say(str(no))
        sys.exit(1)
