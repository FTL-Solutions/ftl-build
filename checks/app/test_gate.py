# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import stat
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from uuid import uuid4

from app import run_users
from app.run_users import NoRunUser, RunUser

ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "TZ",
                 "LD_LIBRARY_PATH",
                 "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                 "https_proxy", "http_proxy", "no_proxy")

INSTALL_TIMEOUT_S = 900
DEFAULT_TIMEOUT_S = 900
MAX_REPORT_BYTES = 64 * 1024 * 1024
RUN_MARK = "FTL_TESTGATE_RUN"
LEFT_BEHIND = -2

_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__"}


@dataclass
class SuiteRun:
    kind: str
    directory: str
    command: list[str]
    exit_code: int | None
    tests_ran: int
    failures: int
    reason: str = ""
    failed: list[str] = field(default_factory=list)


@dataclass
class TestRunResult:
    green: bool
    tests_ran: int
    failures: int
    reason: str
    duration_ms: int
    commit: str | None = None
    suites: list[SuiteRun] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def test_env(home: Path, tmpdir: Path | None = None) -> dict:
    env = {k: os.environ[k] for k in ENV_ALLOWLIST if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.update({"HOME": str(home), "CI": "true", "GIT_TERMINAL_PROMPT": "0",
                "PYTHONDONTWRITEBYTECODE": "1", "npm_config_update_notifier": "false"})
    if tmpdir is not None:
        env.update({"TMPDIR": str(tmpdir), "TMP": str(tmpdir), "TEMP": str(tmpdir)})
    return env


def _dirs(repo_dir: Path, depth: int = 2):
    yield repo_dir
    if depth == 0:
        return
    for child in sorted(p for p in repo_dir.iterdir() if p.is_dir()):
        if child.name in _SKIP_DIRS or child.name.startswith("."):
            continue
        yield from _dirs(child, depth - 1)


def _has_python_tests(d: Path) -> bool:
    for pattern in ("test_*.py", "*_test.py"):
        for p in d.rglob(pattern):
            if not (_SKIP_DIRS & set(p.relative_to(d).parts)):
                return True
    return False


def _node_runner(d: Path) -> str | None:
    try:
        pkg = json.loads((d / "package.json").read_text())
    except (ValueError, OSError):
        return None
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    if "vitest" in deps:
        return "vitest"
    if "jest" in deps:
        return "jest"
    script = ((pkg.get("scripts") or {}).get("test") or "").strip()
    if script and "no test specified" not in script:
        return "uncountable"
    return None


def discover(repo_dir: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    python_roots: list[Path] = []
    for d in _dirs(repo_dir):
        if ((d / "requirements.txt").is_file() or (d / "pyproject.toml").is_file()) \
                and not any(r in d.parents for r in python_roots) and _has_python_tests(d):
            python_roots.append(d)
            found.append(("pytest", d))
        if (d / "package.json").is_file():
            runner = _node_runner(d)
            if runner:
                found.append((runner, d))
    return found


def suites_in(repo_dir: Path, folders: tuple[str, ...] = ()) -> list[tuple[str, Path, list[str] | None]]:
    found = discover(repo_dir)
    if not folders:
        return [(kind, d, None) for kind, d in found]
    kept: dict[tuple[str, Path], list[str] | None] = {}
    for name in folders:
        at = repo_dir / name
        inside = [s for s in found if s[1].is_relative_to(at)]
        kept.update(dict.fromkeys(inside))
        above = [] if inside else [s for s in found if at.is_relative_to(s[1])]
        nearest = max((len(d.parts) for _, d in above), default=0)
        for s in above:
            if len(s[1].parts) == nearest and kept.get(s, []) is not None:
                kept.setdefault(s, []).append(f"{at.relative_to(s[1]).as_posix()}/")
    return [(kind, d, part) for (kind, d), part in kept.items()]


def _files_of(kind: str, d: Path, repo_dir: Path, only: list[str]) -> list[str]:
    python = kind == "pytest"
    near = [x for k, x in discover(repo_dir) if (k == "pytest") == python]
    out = []
    for name in only:
        at = repo_dir / name
        if name.endswith(".py") != python or not at.is_relative_to(d):
            continue
        if d == max((x for x in near if at.is_relative_to(x)), key=lambda x: len(x.parts)):
            out.append(str(at.relative_to(d)))
    return out


class _PrologRead(Exception):
    pass


def declares_a_dtd(data: bytes) -> bool:
    import xml.parsers.expat as expat

    seen: list[bool] = []

    def doctype(*_args) -> None:
        seen.append(True)
        raise _PrologRead

    def element(*_args) -> None:
        raise _PrologRead

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = doctype
    parser.StartElementHandler = element
    try:
        parser.Parse(data, True)
    except (_PrologRead, expat.ExpatError):
        pass
    return bool(seen)


def _read_report(report: Path) -> bytes | None:
    try:
        fd = os.open(report, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REPORT_BYTES:
            return None
        chunks, left = [], MAX_REPORT_BYTES + 1
        while left > 0:
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        return None if len(data) > MAX_REPORT_BYTES else data
    finally:
        os.close(fd)


def count_from_report(kind: str, report: Path) -> tuple[int, int]:
    data = _read_report(report)
    if data is None:
        return 0, 0
    try:
        if kind == "pytest":
            if declares_a_dtd(data):
                return 0, 0
            root = ET.fromstring(data)
            suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
            total = sum(int(s.get("tests", 0)) for s in suites)
            skipped = sum(int(s.get("skipped", 0)) for s in suites)
            failed = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
            return max(total - skipped, 0), failed
        data = json.loads(data.decode("utf-8"))
        total = (int(data.get("numTotalTests", 0)) - int(data.get("numPendingTests", 0))
                 - int(data.get("numTodoTests", 0) or 0))
        return max(total, 0), int(data.get("numFailedTests", 0))
    except (ET.ParseError, ValueError, OSError):
        return 0, 0


def failed_names(kind: str, report: Path) -> list[str]:
    data = _read_report(report)
    if data is None or (kind == "pytest" and declares_a_dtd(data)):
        return []
    try:
        if kind == "pytest":
            names = [f"{c.get('classname', '')}::{c.get('name', '')}" for c in ET.fromstring(data).iter("testcase")
                     if c.find("failure") is not None or c.find("error") is not None]
        else:
            names = [str(a.get("fullName") or a.get("title")) for r in json.loads(data.decode("utf-8")).get("testResults") or []
                     for a in r.get("assertionResults") or [] if a.get("status") == "failed"]
    except (ET.ParseError, ValueError, AttributeError, TypeError):
        return []
    return [re.sub(r"\s+", " ", n)[:150] for n in names[:10]]


def _left_behind(sid: int, mark: str) -> list[int]:
    me, want, found = os.getpid(), f"{RUN_MARK}={mark}".encode(), []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == me:
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                fields = fh.read().rsplit(b")", 1)[1].split()
            if fields[0] in (b"Z", b"X"):
                continue
            if sid in (int(fields[2]), int(fields[3])):
                found.append(pid)
                continue
            with open(f"/proc/{pid}/environ", "rb") as fh:
                if want in fh.read().split(b"\0"):
                    found.append(pid)
        except (OSError, ValueError, IndexError):
            continue
    return found


EMPTY_SCANS_TO_END = 2
SETTLE_S = 0.1
END_PASSES = 12


def _end_the_run(sid: int, mark: str) -> list[int]:
    try:
        os.killpg(sid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    pids: list[int] = []
    empty = 0
    for _ in range(END_PASSES):
        pids = _left_behind(sid, mark)
        if not pids:
            empty += 1
            if empty >= EMPTY_SCANS_TO_END:
                return []
            time.sleep(SETTLE_S)
            continue
        empty = 0
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.05)
    return _left_behind(sid, mark)


async def _run(argv: list[str], cwd: Path, env: dict, timeout_s: int,
               user: RunUser | None = None) -> int | None:
    mark = uuid4().hex
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=str(cwd), env={**env, RUN_MARK: mark}, start_new_session=True,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            **run_users.as_user(user),
        )
    except OSError:
        return 127
    code: int | None
    try:
        code = await asyncio.wait_for(proc.wait(), timeout=timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        code = None
    left_of_user = await run_users.end_every_process_of(user) if user is not None else []
    if _end_the_run(proc.pid, mark) or left_of_user:
        return LEFT_BEHIND
    return code


def _code(code: int | None) -> str:
    if code == LEFT_BEHIND:
        return "a process it started could not be ended, so its report was not read"
    return "timed out" if code is None else f"exit code {code}"


async def _run_python(d: Path, work: Path, env: dict, timeout_s: int,
                      only: list[str] | None = None, user: RunUser | None = None) -> SuiteRun:
    venv = work / f"venv-{abs(hash(str(d)))}"
    report = work / f"pytest-{abs(hash(str(d)))}.xml"
    code = await _run([sys.executable, "-m", "venv", str(venv)], d, env, INSTALL_TIMEOUT_S, user=user)
    if code != 0:
        return SuiteRun("pytest", str(d), [], code, 0, 0, f"could not create a venv ({_code(code)})")
    pip = [str(venv / "bin" / "pip"), "install", "-q", "--disable-pip-version-check"]
    reqs = [f for f in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt")
            if (d / f).is_file()]
    install = pip + [a for f in reqs for a in ("-r", f)] if reqs else pip + ["."]
    code = await _run(install + ["pytest"], d, env, INSTALL_TIMEOUT_S, user=user)
    if code != 0:
        return SuiteRun("pytest", str(d), install, code, 0, 0,
                        f"dependencies failed to install ({_code(code)})")
    argv = [str(venv / "bin" / "python"), "-m", "pytest", "-q", "-p", "no:cacheprovider",
            f"--junitxml={report}"] + (["--", *only] if only else [])
    code = await _run(argv, d, env, timeout_s, user=user)
    ran, failed = (0, 0) if code == LEFT_BEHIND else count_from_report("pytest", report)
    return SuiteRun("pytest", str(d), argv, code, ran, failed, "" if code == 0 else _code(code),
                    failed_names("pytest", report) if failed else [])


async def _run_node(kind: str, d: Path, work: Path, env: dict, timeout_s: int,
                    only: list[str] | None = None, user: RunUser | None = None) -> SuiteRun:
    report = work / f"{kind}-{abs(hash(str(d)))}.json"
    install = (["npm", "ci", "--no-audit", "--no-fund"] if (d / "package-lock.json").is_file()
               else ["npm", "install", "--no-audit", "--no-fund"])
    code = await _run(install, d, env, INSTALL_TIMEOUT_S, user=user)
    if code != 0:
        return SuiteRun(kind, str(d), install, code, 0, 0,
                        f"dependencies failed to install ({_code(code)})")
    if kind == "vitest":
        argv = ["npx", "--no-install", "vitest", "run", "--reporter=json", f"--outputFile={report}"]
        argv += list(only or [])
    else:
        argv = ["npx", "--no-install", "jest", "--ci", "--json", f"--outputFile={report}"]
        argv += list(only or []) if (only or ["/"])[0].endswith("/") else ["--runTestsByPath", *only]
    code = await _run(argv, d, env, timeout_s, user=user)
    ran, failed = (0, 0) if code == LEFT_BEHIND else count_from_report(kind, report)
    return SuiteRun(kind, str(d), argv, code, ran, failed, "" if code == 0 else _code(code),
                    failed_names(kind, report) if failed else [])


def verdict(suites: list[SuiteRun], duration_ms: int, commit: str | None) -> TestRunResult:
    total = sum(s.tests_ran for s in suites)
    failures = sum(s.failures for s in suites)
    if not suites:
        return TestRunResult(False, 0, 0, "no test suite found: nothing was checked",
                             duration_ms, commit, suites)
    bad = [s for s in suites if s.exit_code != 0]
    if bad:
        why = "; ".join(f"{s.kind} in {s.directory}: {s.reason}" for s in bad)
        return TestRunResult(False, total, failures, f"tests red ({why})", duration_ms, commit, suites)
    if total == 0:
        return TestRunResult(False, 0, 0, "zero tests ran: an empty run is red",
                             duration_ms, commit, suites)
    return TestRunResult(True, total, failures, "", duration_ms, commit, suites)


async def run_project_tests(repo_dir: Path, *, timeout_s: int = DEFAULT_TIMEOUT_S,
                            commit: str | None = None,
                            only: list[str] | None = None, folders: tuple[str, ...] = (),
                            user: RunUser | None = None) -> TestRunResult:
    started = time.monotonic()
    repo_dir = Path(repo_dir)
    if user is None:
        why = _pool_problem()
        if why:
            return _refused(why, started, commit)
        if run_users.get_pool() is not None:
            try:
                async with run_users.lease() as leased:
                    await asyncio.to_thread(run_users.hand_over, repo_dir, leased)
                    return await run_project_tests(repo_dir, timeout_s=timeout_s, commit=commit,
                                                   only=only, folders=folders, user=leased)
            except NoRunUser as e:
                return _refused(str(e), started, commit)
    suites: list[SuiteRun] = []
    work = Path(tempfile.mkdtemp(prefix="codex-testgate-"))
    try:
        home, tmpdir = work / "home", work / "tmp"
        home.mkdir()
        tmpdir.mkdir()
        if user is not None:
            await asyncio.to_thread(run_users.hand_over, work, user)
        env = test_env(home, tmpdir)
        for kind, d, mine in suites_in(repo_dir, folders):
            rel = str(d.relative_to(repo_dir)) or "."
            if only is not None:
                mine = _files_of(kind, d, repo_dir, only)
                if not mine:
                    continue
            if kind == "pytest":
                run = await _run_python(d, work, env, timeout_s, mine, user)
            elif kind in ("vitest", "jest"):
                run = await _run_node(kind, d, work, env, timeout_s, mine, user)
            else:
                run = SuiteRun(kind, rel, [], None, 0, 0,
                               "package.json declares a test script whose runner is not "
                               "one whose tests can be counted (Vitest, Jest)")
            run.directory = rel
            suites.append(run)
    finally:
        await run_users.remove_tree(work, user)
    return verdict(suites, int((time.monotonic() - started) * 1000), commit)


def _pool_problem() -> str | None:
    try:
        run_users.get_pool()
    except (NoRunUser, KeyError) as e:
        return f"the run-user pool cannot be used ({e})"
    return None


def _refused(why: str, started: float, commit: str | None) -> TestRunResult:
    return TestRunResult(False, 0, 0, f"no run user could be leased, so nothing was run: {why}",
                         int((time.monotonic() - started) * 1000), commit, [])


async def run_tests_on_commit(repo_dir: Path, commit: str, *, folders: tuple[str, ...] = (),
                              timeout_s: int = DEFAULT_TIMEOUT_S) -> TestRunResult:
    started = time.monotonic()
    why = _pool_problem()
    if why:
        return _refused(why, started, commit)
    try:
        async with run_users.lease() as user:
            tmp = Path(tempfile.mkdtemp(prefix="codex-testsrc-"))
            try:
                src = tmp / "src"
                env = test_env(tmp)
                code = await _run(["git", "clone", "--quiet", "--no-local", "--no-checkout",
                                   str(repo_dir), str(src)], tmp, env, INSTALL_TIMEOUT_S)
                if code == 0:
                    code = await _run(["git", "-c", "core.hooksPath=/dev/null", "checkout",
                                       "--quiet", "--detach", commit], src, env, INSTALL_TIMEOUT_S)
                if code != 0:
                    return TestRunResult(False, 0, 0, f"could not check out {commit[:12]} to test it "
                                         f"({_code(code)})", int((time.monotonic() - started) * 1000),
                                         commit, [])
                if user is not None:
                    await asyncio.to_thread(run_users.hand_over, tmp, user)
                return await run_project_tests(src, timeout_s=timeout_s, commit=commit, folders=folders, user=user)
            finally:
                await run_users.remove_tree(tmp, user)
    except NoRunUser as e:
        return _refused(str(e), started, commit)


_TEST_FILE = re.compile(
    r"(^|/)(test_[^/]*\.py|[^/]*_test\.py|[^/]*\.(test|spec)\.(c|m)?[jt]sx?)$")

_DECLARES_A_SUITE = {"requirements.txt", "requirements-dev.txt", "requirements-test.txt", "pyproject.toml",
                     "package.json", "package-lock.json"}


@dataclass
class RedGreenResult:
    ok: bool
    reason: str
    files: list[str]
    base: str
    head: str
    red: TestRunResult | None = None
    green: TestRunResult | None = None
    red_seen: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _is_red(run: TestRunResult) -> tuple[bool, str]:
    if not run.suites:
        return False, "no suite held the new tests on the old code"
    for s in run.suites:
        if s.exit_code is None:
            return False, f"{s.kind} in {s.directory} timed out on the old code"
        if s.reason.startswith(("could not create a venv", "dependencies failed to install")):
            return False, f"the old code could not be installed to run the tests ({s.reason})"
        if s.exit_code == 0:
            return False, (f"{s.kind} in {s.directory} PASSED on the old code: "
                           "the new tests do not show the change")
    return True, ""


async def _changed_files(repo_dir: Path, base: str, head: str) -> list[str]:
    env = test_env(Path(tempfile.gettempdir()))
    proc = await asyncio.create_subprocess_exec(
        "git", "diff", "--name-only", "--diff-filter=AM", base, head,
        cwd=str(repo_dir), env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    if proc.returncode != 0:
        return []
    return sorted(out.decode().splitlines())


async def new_test_files(repo_dir: Path, base: str, head: str) -> list[str]:
    return [f for f in await _changed_files(repo_dir, base, head) if _TEST_FILE.search(f)]


async def run_red_then_green(repo_dir: Path, base: str, head: str, *, folders: tuple[str, ...] = (),
                             timeout_s: int = DEFAULT_TIMEOUT_S) -> RedGreenResult:
    files = await new_test_files(repo_dir, base, head)
    if not files:
        return RedGreenResult(False, "the change adds no test: nothing can be seen red first",
                              [], base, head)
    why = _pool_problem()
    if why:
        return RedGreenResult(False, f"no run user could be leased, so nothing was run: {why}",
                              files, base, head)
    try:
        failed, red = await _tests_in_a_clone(
            repo_dir, [["checkout", "--quiet", "--detach", base], ["checkout", head, "--", *files]],
            commit=base, only=files, folders=folders, timeout_s=timeout_s)
    except NoRunUser as e:
        return RedGreenResult(False, f"no run user could be leased, so nothing was run: {e}",
                              files, base, head)
    if red is None:
        return RedGreenResult(False, f"could not assemble the old code with the new tests ({failed})",
                              files, base, head)
    if not red.suites:
        lists = [f for f in await _changed_files(repo_dir, base, head) if Path(f).name in _DECLARES_A_SUITE]
        if lists:
            try:
                failed, red = await _tests_in_a_clone(
                    repo_dir, [["checkout", "--quiet", "--detach", base], ["checkout", head, "--", *files, *lists]],
                    commit=base, only=files, folders=folders, timeout_s=timeout_s)
            except NoRunUser as e:
                return RedGreenResult(False, f"no run user could be leased, so nothing was run: {e}",
                                      files, base, head)
            if red is None:
                return RedGreenResult(False, f"could not assemble the old code with the new tests ({failed})",
                                      files, base, head)
    red_ok, why = _is_red(red)
    if not red_ok:
        return RedGreenResult(False, why, files, base, head, red=red)
    try:
        failed, green = await _tests_in_a_clone(
            repo_dir, [["checkout", "--quiet", "--detach", head]],
            commit=head, only=files, folders=folders, timeout_s=timeout_s)
    except NoRunUser as e:
        return RedGreenResult(False, f"no run user could be leased, so nothing was run: {e}",
                              files, base, head, red=red, red_seen=True)
    if green is None:
        return RedGreenResult(False, f"could not check out the change ({failed})",
                              files, base, head, red=red, red_seen=True)
    if not green.green:
        return RedGreenResult(False, f"the new tests are not green on the change ({green.reason})",
                              files, base, head, red=red, green=green, red_seen=True)
    return RedGreenResult(True, "", files, base, head, red=red, green=green, red_seen=True)


async def _tests_in_a_clone(repo_dir: Path, checkouts: list[list[str]], *, commit: str,
                            only: list[str], folders: tuple[str, ...], timeout_s: int) -> tuple[str, TestRunResult | None]:
    async with run_users.lease() as user:
        tmp = Path(tempfile.mkdtemp(prefix="codex-redgreen-"))
        try:
            src = tmp / "src"
            env = test_env(tmp)
            code = await _run(["git", "clone", "--quiet", "--no-local", "--no-checkout",
                               str(repo_dir), str(src)], tmp, env, INSTALL_TIMEOUT_S)
            for step in checkouts:
                if code != 0:
                    break
                code = await _run(["git", "-c", "core.hooksPath=/dev/null", *step], src, env,
                                  INSTALL_TIMEOUT_S)
            if code != 0:
                return _code(code), None
            if user is not None:
                await asyncio.to_thread(run_users.hand_over, tmp, user)
            return "", await run_project_tests(src, timeout_s=timeout_s, commit=commit, only=only,
                                               folders=folders, user=user)
        finally:
            await run_users.remove_tree(tmp, user)
