# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from app import kept_tests_gate, run_users, test_gate
from app.package_check import package_problems
from app.security_gate import _SKIP_SUFFIXES, GateError, scan_secrets, scan_static

VERSION = 2
MAX_CHANGE = 5 * 1024 * 1024
RUN_USERS = ("ftl-run-0", "ftl-run-1", "ftl-run-2", "ftl-run-3", "ftl-run-4", "ftl-run-5", "ftl-run-6")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_PR_SET_NO_NEW_PRIVS = 38


class CannotCheck(RuntimeError):
    pass


class Refused(RuntimeError):

    def __init__(self, *problems: dict[str, str]):
        super().__init__(problems[0]["what"])
        self.problems = list(problems)


def _problem(check: str, what: str, where: str = "") -> dict[str, str]:
    return {"check": check, "what": what[:600], "where": where[:300]}


def _git(repo: Path, *args: str, ok: tuple[int, ...] = (0,)) -> str:
    done = subprocess.run(
        ["git", "--literal-pathspecs", "-c", "core.hooksPath=/dev/null", "-c", "user.name=FTL",
         "-c", "user.email=ftl@example.invalid", *args], cwd=repo, env=test_gate.test_env(Path("/nonexistent")),
        capture_output=True, text=True, errors="replace", timeout=300)
    if done.returncode not in ok:
        raise subprocess.CalledProcessError(done.returncode, args[0], done.stdout, done.stderr)
    return done.stdout


def own_copy(checkout: Path, base: str, into: Path) -> Path:
    if not _SHA.match(base):
        raise CannotCheck("the start commit isn't a full commit id")
    config = checkout / ".git" / "config"
    if not config.is_file():
        raise CannotCheck("there is no checkout to check")
    if re.search(r"(?i)extraheader|://[^/\s]+@", config.read_text(errors="replace")):
        raise CannotCheck("the checkout still holds a GitHub token; check out without saving it")
    repo = into / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    for name in ("objects", "shallow"):
        src, dst = checkout / ".git" / name, repo / ".git" / name
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        elif src.is_file():
            shutil.copy(src, dst)
    try:
        _git(repo, "checkout", "--quiet", "-B", "change", base)
    except subprocess.CalledProcessError as exc:
        raise CannotCheck(f"the checkout doesn't hold the start commit {base[:12]}") from exc
    return repo


def apply_change(repo: Path, change: bytes, folders: tuple[str, ...] = ()) -> dict[str, Any]:
    if not change.strip():
        raise Refused(_problem("change", "The change is empty."))
    if len(change) > MAX_CHANGE:
        raise Refused(_problem("change", "The change is over 5 MB. Split the item into smaller ones."))
    patch = repo.parent / "change.patch"
    patch.write_bytes(change)
    try:
        _git(repo, "apply", "--index", "--binary", str(patch))
    except subprocess.CalledProcessError as exc:
        raise Refused(_problem("change", f"The change doesn't apply to the start commit: {(exc.stderr or '').strip()}")) from exc
    raw = _git(repo, "diff", "--cached", "--raw", "--no-renames", "-z", "HEAD").split("\0")
    touched, problems = [], []
    for head, name in zip(raw[0::2], raw[1::2]):
        mode, status = head.split()[1], head.split()[-1]
        touched.append((name, status))
        if name.lower().startswith((".github/workflows/", ".github/actions/")):
            problems.append(_problem("change", "The change edits the repository's own GitHub workflows, which a build may not do.", name))
        if folders and not name.startswith(tuple(f"{f}/" for f in folders)):
            problems.append(_problem("change", f"The change is outside {', '.join(folders)}. Builds here run only the tests in there, "
                                     "so nothing would check it.", name))
        if mode in ("120000", "160000"):
            problems.append(_problem("change", "The change adds a link or a submodule. Add the file itself instead.", name))
    if not touched:
        raise Refused(_problem("change", "The change leaves every file as it was."))
    if problems:
        raise Refused(*problems)
    _git(repo, "commit", "--quiet", "--no-verify", "-m", "the change")
    return {"head": _git(repo, "rev-parse", "HEAD").strip(), "tree": _git(repo, "rev-parse", "HEAD^{tree}").strip(),
            "touched": [n for n, _ in touched], "files": [n for n, s in touched if s != "D"]}


def added_lines(repo: Path, base: str, head: str, name: str) -> set[int]:
    out: set[int] = set()
    for line in _git(repo, "diff", "--unified=0", "--no-renames", "--no-color", "--no-ext-diff", "--text", base, head, "--",
                     name).split("\n"):
        hunk = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
        if hunk:
            start, n = int(hunk.group(1)), int(hunk.group(2) or 1)
            out.update(range(start, start + n))
    return out


async def scan(repo: Path, base: str, head: str, files: list[str]) -> list[dict[str, str]]:
    present = [f"./{f}" for f in files if not f.lower().endswith(_SKIP_SUFFIXES)]
    lines = {f: added_lines(repo, base, head, f) for f in files}

    def named(hit: dict[str, Any]) -> str:
        return os.path.normpath(str(hit["file"]))

    def at(hit: dict[str, Any]) -> str:
        return named(hit) if hit["line"] is None else f"{named(hit)}:{hit['line']}"

    def new(hit: dict[str, Any]) -> bool:
        known = lines.get(named(hit))
        return known is None or hit["line"] is None or hit["line"] in known

    found = [_problem("secret", f"This looks like a secret ({h['type']}). Read it from the environment instead.", at(h))
             for h in await scan_secrets(repo, present, strict=True) if new(h)]
    return found + [_problem("unsafe code", f"{h['message']} ({h['test_id']})", at(h))
                    for h in await scan_static(repo, present, strict=True)
                    if new(h) and (h["severity"], h["confidence"]) == ("HIGH", "HIGH")]


def seal() -> None:
    if os.geteuid() != 0:
        raise CannotCheck("the clean check must run as root, so that the tests can run as someone else")
    for name in RUN_USERS:
        try:
            pwd.getpwnam(name)
        except KeyError:
            subprocess.run(["useradd", "-M", "-U", "-s", "/usr/sbin/nologin", name], check=True, capture_output=True)
    os.environ[run_users.POOL_ENV] = ",".join(RUN_USERS)
    if ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise CannotCheck("the no-new-privileges bit couldn't be set")


async def kept(repo: Path, base: str, head: str, criteria: list[str]) -> tuple[list[dict[str, str]], list[str]]:
    got = await kept_tests_gate.run_kept_tests_gate(repo, base, head, acceptance_criteria=criteria)
    return [_problem("existing tests", f"A build keeps the tests that were there, and {why}. If the item needs that, one of its "
                     "acceptance criteria has to name the test.") for why in got.reasons], got.noted


async def _ran(repo: Path, commit: str, folders: tuple[str, ...], only: list[str] | None = None) -> test_gate.TestRunResult:
    if only is None:
        failed, run = "", await test_gate.run_tests_on_commit(repo, commit, folders=folders)
    else:
        failed, run = await test_gate._tests_in_a_clone(repo, [["checkout", "--quiet", "--detach", commit]], commit=commit, only=only,
                                                        folders=folders, timeout_s=test_gate.DEFAULT_TIMEOUT_S)
    if run is None or any(s.exit_code is None for s in run.suites):
        raise CannotCheck(f"The tests couldn't be counted, to see that none is hidden ({failed or run.reason}).")
    return run


async def ran_elsewhere(repo: Path, base: str, head: str, whole: int, new: test_gate.TestRunResult, new_files: list[str], had_suites: bool,
                        folders: tuple[str, ...]) -> tuple[int, int]:
    files = await kept_tests_gate.changed_test_files(repo, base, head)
    was = sorted({old for old, text, _, _ in files if text is not None})
    now = sorted({name for _, _, name, text in files if text is not None})
    first = await _ran(repo, base, folders)
    if had_suites and not first.suites:
        raise CannotCheck(f"The tests before the change couldn't be run: {first.reason}")
    before = first.tests_ran - ((await _ran(repo, base, folders, was)).tests_ran if was else 0)
    return before, whole - (new if now == new_files else await _ran(repo, head, folders, now)).tests_ran


async def run_the_tests(repo: Path, base: str, head: str, folders: tuple[str, ...] = (),
                        had_suites: bool = True) -> tuple[list[dict[str, str]], dict[str, Any]]:
    red_green = await test_gate.run_red_then_green(repo, base, head, folders=folders)
    seen: dict[str, Any] = {"new_test_files": red_green.files, "seen_failing_first": red_green.red_seen, "tests_ran": 0}
    if not red_green.ok:
        return [_problem("new tests", red_green.reason + _which(red_green.green), ", ".join(red_green.files))], seen
    whole = await test_gate.run_tests_on_commit(repo, head, folders=folders)
    seen["tests_ran"] = whole.tests_ran
    if not whole.green:
        return [_problem("tests", whole.reason + _which(whole))], seen
    before, after = await ran_elsewhere(repo, base, head, whole.tests_ran, red_green.green, red_green.files, had_suites, folders)
    seen["elsewhere"] = {"before": before, "after": after}
    if after < before:
        return [_problem("existing tests", f"In the test files the change didn't touch, {before} tests ran before it and {after} after. "
                         "Something it changed hides the others.")], seen
    return [], seen


def _which(run: test_gate.TestRunResult | None) -> str:
    names = [n for s in (run.suites if run else []) for n in s.failed]
    return f". Failed: {'; '.join(names[:10])}" if names else ""


async def check(checkout: Path, base: str, change: bytes, approved: set[str], folders: tuple[str, ...] = (),
                criteria: list[str] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"version": VERSION, "passed": False, "base": base, "tree": None, "tests": None,
                              "change_sha256": hashlib.sha256(change).hexdigest(), "problems": [], "error": None}
    work = Path(tempfile.mkdtemp(prefix="ftl-clean-"))
    try:
        repo = own_copy(checkout, base, work)
        before = test_gate.suites_in(repo, folders)
        new = apply_change(repo, change, folders)
        result["tree"] = new["tree"]
        if folders and any(s not in test_gate.suites_in(repo, folders) for s in before):
            raise Refused(_problem("tests", f"The change alters which tests run in {', '.join(folders)}. The folders were chosen for the "
                                   "tests they had, so a person makes that change."))
        if empty := [f for f in folders if not any(test_gate._TEST_FILE.search(n) for n in _git(repo, "ls-files", "--", f).splitlines())]:
            raise Refused(*(_problem("tests", f"The folder {f} holds no test, so nothing would check a change in it. The project's owner "
                                     "can choose another folder in the build setup.") for f in empty))
        problems = await scan(repo, base, new["head"], new["files"])
        problems += [_problem("package", p["what"], p["where"]) for p in
                     package_problems(repo, new["touched"], lambda path: _at(repo, base, path), approved)]
        lost, reworded = await kept(repo, base, new["head"], criteria or [])
        problems += lost
        if not problems:
            problems, result["tests"] = await run_the_tests(repo, base, new["head"], folders, bool(before))
            result["tests"].update(reworded=reworded[:20], reworded_in_all=len(reworded))
        result["problems"] = problems
        result["passed"] = not problems
    except Refused as exc:
        result["problems"] = exc.problems
    except (CannotCheck, GateError, test_gate.NoRunUser, OSError, subprocess.SubprocessError) as exc:
        result["error"] = str(exc)[:600] or type(exc).__name__
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return result


def _at(repo: Path, commit: str, path: str) -> str | None:
    try:
        return _git(repo, "show", f"{commit}:{path}")
    except subprocess.CalledProcessError:
        return None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="clean_check")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--change", type=Path, required=True)
    p.add_argument("--approved", default="", help="package names the customer has approved, separated by commas")
    p.add_argument("--criteria", type=Path, help="the item's acceptance criteria, a JSON list. A test one of them names may go")
    p.add_argument("--tests-in", default="", help="the only folders whose tests run, separated by commas; empty: all")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    change = b""
    try:
        change = a.change.read_bytes()
        seal()
        result = asyncio.run(check(a.repo.resolve(), a.base, change, {n for n in a.approved.split(",") if n.strip()},
                                   tuple(f for f in a.tests_in.split(",") if f),
                                   [str(c) for c in json.loads(a.criteria.read_text())] if a.criteria else []))
    except Exception as exc:
        result = {"version": VERSION, "passed": False, "base": a.base, "tree": None, "tests": None, "problems": [],
                  "change_sha256": hashlib.sha256(change).hexdigest(), "error": str(exc)[:600] or type(exc).__name__}
    a.out.write_text(json.dumps(result, indent=1))
    for problem in result["problems"]:
        print(f"{problem['check']}: {problem['what']} {problem['where']}".rstrip())
    print(f"The checks couldn't run: {result['error']}" if result["error"] else "passed" if result["passed"] else "refused")
    return 2 if result["error"] else 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
