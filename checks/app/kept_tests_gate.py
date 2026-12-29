# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import ast
import asyncio
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

TEST_FILE = re.compile(r"(^|/)(test_[^/]*\.py|[^/]*_test\.py|[^/]*\.(test|spec)\.(c|m)?[jt]sx?)$")
GIT_TIMEOUT_S = 120

_PY_SKIPS = {"skip", "skipif", "skipIf", "skipUnless", "xfail", "expectedFailure"}
_PY_CHECK_CALLS = re.compile(r"^(assert\w*|raises|warns|fail|deprecated_call)$")


@dataclass
class Found:
    skipped: bool
    checks: int
    text: str = ""


@dataclass
class KeptTests:
    blocked: bool
    reasons: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    emptied: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    allowed: list[str] = field(default_factory=list)
    noted: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class Unreadable(ValueError):
    pass


def _names(node: ast.AST) -> set[str]:
    return {n.attr if isinstance(n, ast.Attribute) else n.id
            for n in ast.walk(node) if isinstance(n, (ast.Attribute, ast.Name))}


def _marks_skip(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Tuple)):
        return any(_marks_skip(e) for e in node.elts)
    target = node.func if isinstance(node, ast.Call) else node
    return bool(_names(target) & _PY_SKIPS)


def _pytestmark(body: list[ast.stmt]) -> bool:
    return any(isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in s.targets)
               and _marks_skip(s.value) for s in body)


def _skips_itself(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for s in fn.body:
        if isinstance(s, ast.Return) and s is not fn.body[-1]:
            return True
        call = s.value if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) else None
        if call is not None:
            f = call.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in ("skip", "xfail", "skipTest"):
                return True
        if isinstance(s, ast.Raise) and s.exc is not None and "SkipTest" in _names(s.exc):
            return True
    return False


def _py_checks(fn: ast.AST) -> int:
    n = 0
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            n += not isinstance(node.test, ast.Constant)
        elif isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            n += bool(_PY_CHECK_CALLS.match(name))
    return n


def python_tests(source: str) -> dict[str, Found]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise Unreadable(str(exc)) from exc
    out: dict[str, Found] = {}

    def walk(body: list[ast.stmt], prefix: str, skipped: bool) -> None:
        skipped = skipped or _pytestmark(body)
        for s in body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name.startswith("test"):
                own = any(_marks_skip(d) for d in s.decorator_list) or _skips_itself(s)
                out[prefix + s.name] = Found(skipped or own, _py_checks(s), ast.dump(s))
            elif isinstance(s, ast.ClassDef):
                walk(s.body, f"{prefix}{s.name}::", skipped or any(_marks_skip(d) for d in s.decorator_list))
            elif isinstance(s, (ast.If, ast.Try, ast.With)):
                walk([c for c in ast.iter_child_nodes(s) if isinstance(c, ast.stmt)], prefix, skipped)

    walk(tree.body, "", False)
    return out


_JS_TEST = re.compile(
    r"(?<![\w.$])(?P<fn>it|test|describe|suite|xit|xtest|xdescribe|fit|fdescribe)(?P<mods>(?:\s*\.\s*\w+)*)\s*(?=[(`])")
_JS_NAME = re.compile(r"\s*(['\"`])(?P<name>(?:\\.|(?!\1).)*)\1", re.S)
_JS_CHECK = re.compile(r"(?<![\w$])(expect(?:TypeOf)?\s*[(.]|assert\w*\s*[(.]|\.should\b)")
_JS_SKIPS = {"skip", "todo", "fails", "failing", "skipIf", "runIf"}


_IN_A_WORD = re.compile(r"(?<![\w$])(?!(?:return|typeof|case|in|of|from|import|as|default|else|new|void)')[A-Za-z]+'[a-z]$")
_REGEX_AFTER = frozenset("(,=:[!&|?{};+*%~^>\n")


def _past_quoted(text: str, i: int) -> int:
    c, n = text[i], len(text)
    if c == "/":
        before = text[max(0, i - 40):i].rstrip(" \t")
        if text[i + 1:i + 2] == ">":
            return i
        if before and before[-1] not in _REGEX_AFTER and not re.search(r"\b(return|typeof|case|in|of)$", before):
            return i
        j, in_class = i + 1, False
        while j < n and text[j] != "\n":
            if text[j] == "\\":
                j += 1
            elif text[j] == "[":
                in_class = True
            elif text[j] == "]":
                in_class = False
            elif text[j] == "/" and not in_class:
                return j + 1
            j += 1
        return i
    if c not in "'\"`":
        return i
    if c == "'" and _IN_A_WORD.search(text[max(0, i - 12):i + 2]):
        return i
    j = i + 1
    while j < n and text[j] != c and not (c != "`" and text[j] == "\n"):
        j += 2 if text[j] == "\\" else 1
    return min(j + 1, n)


def _blank_js_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c, two = text[i], text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
            i = j
        elif (j := _past_quoted(text, i)) > i:
            out.append(text[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _past_parens(text: str, at: int) -> int:
    depth, i = 0, at
    while i < len(text):
        c = text[i]
        if (j := _past_quoted(text, i)) > i:
            i = j - 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise Unreadable("a bracket is never closed")


def js_tests(source: str) -> dict[str, Found]:
    text = _blank_js_comments(source)
    items = []
    for m in _JS_TEST.finditer(text):
        fn, mods = m.group("fn"), {x.strip() for x in m.group("mods").split(".") if x.strip()}
        at = m.end()
        if "each" in mods or "for" in mods or mods & {"skipIf", "runIf"}:
            if text[at] == "`":
                at = text.find("`", at + 1) + 1
            else:
                at = _past_parens(text, at)
            while at < len(text) and text[at].isspace():
                at += 1
        if at >= len(text) or text[at] != "(":
            continue
        named = _JS_NAME.match(text, at + 1)
        if named is None:
            continue
        items.append((m.start(), _past_parens(text, at), fn.endswith(("describe", "suite")), named.group("name"),
                      bool(mods & _JS_SKIPS) or fn.startswith("x"), "only" in mods or fn in ("fit", "fdescribe")))
    any_only = any(i[5] for i in items)
    out: dict[str, Found] = {}
    for start, end, group, name, skipped, only in items:
        if group:
            continue
        over = [g for g in items if g[2] and g[0] < start and end <= g[1]]
        shut_out = any_only and not (only or any(g[5] for g in over))
        body = text[start:end]
        key, twin = "::".join([g[3] for g in over] + [name]), 1
        while key in out:
            twin += 1
            key = "::".join([g[3] for g in over] + [f"{name} #{twin}"])
        out[key] = Found(skipped or shut_out or any(g[4] for g in over), len(_JS_CHECK.findall(body)), " ".join(body.split()))
    return out


def tests_in(path: str, source: str) -> dict[str, Found]:
    return python_tests(source) if path.endswith(".py") else js_tests(source)


def _named_by(criteria: list[str], path: str, test: str) -> bool:
    text = "\n".join(criteria)
    for w in (path, path.rsplit("/", 1)[-1], test, test.rsplit("::", 1)[-1]):
        if len(w) <= 3:
            continue
        plain = re.fullmatch(r"[A-Za-z]+(?: [A-Za-z]+){0,2}", w)
        around = (r"[\"'`\u2018\u201c]", r"[\"'`\u2019\u201d]") if plain else (r"(?<![\w/.-])", r"(?![\w/-])")
        if re.search(around[0] + re.escape(w) + around[1], text):
            return True
    return False


_PLAIN_TEST = re.compile(r"^[ \t]*(?:async\s+)?def\s+test|(?<![\w.$])x?(?:it|test)\b(?=[\w.\s]*[(`])", re.M)
_PLAIN_SKIP = re.compile(r"\bskip\w*|\bxfail\b|\bexpectedFailure\b|\.\s*(?:todo|only|fails|failing)\b|\b(?:xit|xtest|xdescribe|fit|fdescribe)\b")


def _plainly_weaker(old: str, new: str | None) -> str | None:
    was, now = len(_PLAIN_TEST.findall(old)), len(_PLAIN_TEST.findall(new or ""))
    if now < was:
        return f"{was} tests before, {now} now, by a plain count"
    skips = len(_PLAIN_SKIP.findall(new or "")) - len(_PLAIN_SKIP.findall(old))
    return f"{skips} more skips than before, by a plain count" if skips > 0 else None


def compare(files: list[tuple[str, str | None, str, str | None]], *, acceptance_criteria: list[str] | None = None,
            ran_before: int | None = None, ran_after: int | None = None) -> KeptTests:
    criteria = acceptance_criteria or []
    r = KeptTests(blocked=False)
    gone_by_request = False
    before: dict[tuple[str, str], Found] = {}
    after: dict[tuple[str, str], Found] = {}
    renamed = {}
    for old_path, old, new_path, new in files:
        renamed[old_path] = new_path
        if old is not None:
            try:
                before.update({(old_path, k): v for k, v in tests_in(old_path, old).items()})
            except Unreadable as exc:
                weaker = _plainly_weaker(old, new)
                if weaker and not _named_by(criteria, old_path, old_path):
                    r.unreadable.append(f"{old_path} ({exc} in it before the change; {weaker})")
                else:
                    r.noted.append(f"{old_path}: its tests couldn't be listed before the change, so they were only counted")
                    gone_by_request = gone_by_request or bool(weaker)
                    try:
                        after.update({(new_path, k): v for k, v in tests_in(new_path, new or "").items()})
                    except Unreadable:
                        pass
                continue
        if new is not None:
            try:
                after.update({(new_path, k): v for k, v in tests_in(new_path, new).items()})
            except Unreadable as exc:
                r.unreadable.append(f"{new_path} ({exc})")
    unreadable = {u.split(" (", 1)[0] for u in r.unreadable}
    fresh = {k: v for k, v in after.items() if (next((o for o, n in renamed.items() if n == k[0]), k[0]), k[1]) not in before}
    for (path, name), was in sorted(before.items()):
        new_path = renamed.get(path, path)
        if new_path in unreadable:
            continue
        now, at = after.get((new_path, name)), new_path
        if now is None:
            same_name = [(v.text != was.text, p, v) for (p, k), v in fresh.items() if k.rsplit("::", 1)[-1] == name.rsplit("::", 1)[-1]]
            if same_name:
                _changed, at, now = min(same_name, key=lambda c: c[:2])
        label = f"{path}::{name}"
        if now is None:
            fault = r.removed
        elif now.skipped and not was.skipped:
            fault = r.skipped
        elif was.checks and not now.checks:
            fault = r.emptied
        else:
            if now.text != was.text:
                r.noted.append(f"{label}: " + (f"now in {at}, and " if at != new_path else "")
                               + (f"{was.checks} checks before, {now.checks} now" if now.checks < was.checks else "its text changed"))
            continue
        if _named_by(criteria, path, name):
            r.allowed.append(label)
            gone_by_request = gone_by_request or fault is not r.emptied
        else:
            fault.append(label)
    for what, found in (("removes", r.removed), ("skips", r.skipped), ("empties", r.emptied)):
        if found:
            r.reasons.append(f"it {what} {len(found)} existing test(s): {_some(found)}")
    if r.unreadable:
        r.reasons.append(f"it leaves {len(r.unreadable)} test file(s) that can't be read: {_some(r.unreadable)}")
    if ran_before and ran_after is not None and ran_after < ran_before and not r.reasons:
        fewer = f"fewer tests ran on it ({ran_after}) than on the code before it ({ran_before})"
        (r.noted if gone_by_request else r.reasons).append(fewer + ("" if gone_by_request else ", and no removed test explains that"))
    r.blocked = bool(r.reasons)
    return r


def _some(names: list[str], most: int = 10) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


async def _git(repo_dir: Path, *args: str) -> bytes:
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/nonexistent",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    p = await asyncio.create_subprocess_exec("git", "-c", f"safe.directory={repo_dir}", *args, cwd=str(repo_dir), env=env,
                                             stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(p.communicate(), GIT_TIMEOUT_S)
    except asyncio.TimeoutError:
        p.kill()
        await p.wait()
        raise Unreadable(f"git {args[0]} did not finish within {GIT_TIMEOUT_S}s") from None
    if p.returncode != 0:
        raise Unreadable(f"git {args[0]} failed: {err.decode('utf-8', 'replace').strip()[:200]}")
    return out


async def changed_test_files(repo_dir: Path, base: str, head: str) -> list[tuple[str, str | None, str, str | None]]:
    raw = (await _git(repo_dir, "diff", "--name-status", "-z", "-M", base, head)).decode("utf-8", "replace").split("\0")
    out, i = [], 0
    while i < len(raw) and raw[i]:
        status = raw[i][0]
        two = status in "RC"
        old_path, new_path = raw[i + 1], raw[i + 2 if two else i + 1]
        i += 3 if two else 2
        if not (TEST_FILE.search(old_path) or TEST_FILE.search(new_path)):
            continue
        had = status in "MDRT" and TEST_FILE.search(old_path)
        has = status in "AMRCT" and TEST_FILE.search(new_path)
        old = (await _git(repo_dir, "show", f"{base}:{old_path}")).decode("utf-8", "replace") if had else None
        new = (await _git(repo_dir, "show", f"{head}:{new_path}")).decode("utf-8", "replace") if has else None
        out.append((new_path if status == "C" else old_path, old, new_path, new))
    return out


async def run_kept_tests_gate(repo_dir: Path, base: str, head: str, *, acceptance_criteria: list[str] | None = None,
                              ran_before: int | None = None, ran_after: int | None = None) -> KeptTests:
    try:
        files = await changed_test_files(repo_dir, base, head)
        return compare(files, acceptance_criteria=acceptance_criteria, ran_before=ran_before, ran_after=ran_after)
    except Unreadable as exc:
        return KeptTests(blocked=True, reasons=[f"its tests could not be compared with the ones before it: {exc}"])
