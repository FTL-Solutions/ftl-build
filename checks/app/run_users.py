# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import asyncio
import ctypes
import os
import pwd
import shutil
import stat
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import AsyncIterator

POOL_ENV = "CODEX_TESTGATE_RUN_USERS"

CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP = 5, 6, 7, 8
STRAY_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")
RUN_UMASK = 0o027

_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL = 47, 4
_CAPGET, _CAPSET = 125, 126


class NoRunUser(RuntimeError):
    pass


@dataclass(frozen=True)
class RunUser:
    name: str
    uid: int
    gid: int


def pool_names() -> list[str]:
    return [n.strip() for n in os.environ.get(POOL_ENV, "").split(",") if n.strip()]


class Pool:
    def __init__(self, names: list[str]):
        users = []
        for name in names:
            pw = pwd.getpwnam(name)
            if pw.pw_uid == 0 or pw.pw_uid == os.getuid():
                raise NoRunUser(f"{name} cannot be a run user: it is root or the service's own user")
            users.append(RunUser(name, pw.pw_uid, pw.pw_gid))
        self.users = users
        self.free = list(users)
        self.retired: set[int] = set()
        self._cond: asyncio.Condition | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def _condition(self) -> asyncio.Condition:
        loop = asyncio.get_running_loop()
        if self._cond is None or self._loop is not loop:
            self._cond, self._loop = asyncio.Condition(), loop
        return self._cond

    async def acquire(self) -> RunUser:
        cond = self._condition()
        async with cond:
            await cond.wait_for(lambda: bool(self.free) or len(self.retired) >= len(self.users))
            if not self.free:
                raise NoRunUser("every run user has been retired after a run left something behind; "
                                "the service must be restarted before it can test again")
            return self.free.pop(0)

    async def release(self, user: RunUser, clean: bool) -> None:
        cond = self._condition()
        async with cond:
            if clean:
                self.free.append(user)
            else:
                self.retired.add(user.uid)
            cond.notify_all()


_pool: Pool | None = None


def get_pool() -> Pool | None:
    global _pool
    names = pool_names()
    if not names:
        return None
    if _pool is None:
        _pool = Pool(names)
    return _pool


def as_user(user: RunUser | None) -> dict:
    if user is None:
        return {}
    return {"user": user.uid, "group": user.gid, "extra_groups": [], "umask": RUN_UMASK}


def live_pids(uid: int) -> list[int]:
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/status") as fh:
                fields = dict(line.split(":", 1) for line in fh if ":" in line)
        except OSError:
            continue
        if fields.get("State", "").split()[:1] in (["Z"], ["X"]):
            continue
        if str(uid) in fields.get("Uid", "").split()[:3]:
            found.append(int(entry))
    return found


_KILL_ALL = "import os, signal\ntry:\n    os.kill(-1, signal.SIGKILL)\nexcept ProcessLookupError:\n    pass\n"


async def end_every_process_of(user: RunUser) -> list[int]:
    left: list[int] = []
    for _ in range(10):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-c", _KILL_ALL, cwd="/", env={"PATH": "/usr/bin:/bin"},
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, **as_user(user))
        await proc.wait()
        left = await asyncio.to_thread(live_pids, user.uid)
        if not left:
            return []
        await asyncio.sleep(0.05)
    return left


def _reachable_by(st: os.stat_result, user: RunUser) -> bool:
    if st.st_uid == user.uid:
        return bool(st.st_mode & stat.S_IXUSR)
    if st.st_gid == user.gid:
        return bool(st.st_mode & stat.S_IXGRP)
    return bool(st.st_mode & stat.S_IXOTH)


def stray_files(user: RunUser, roots: tuple[str, ...] = STRAY_ROOTS) -> list[str]:
    found: list[str] = []
    stack = [r for r in roots if os.path.isdir(r)]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_uid == user.uid:
                found.append(e.path)
            if stat.S_ISDIR(st.st_mode) and _reachable_by(st, user):
                stack.append(e.path)
    return found


def hand_over(root: Path, user: RunUser) -> None:
    def one(path: str, is_dir: bool) -> None:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            os.chown(path, -1, user.gid, follow_symlinks=False)
            return
        os.chown(path, -1, user.gid)
        mode = stat.S_IMODE(st.st_mode) & ~0o007 | stat.S_IRGRP | stat.S_IWGRP
        if is_dir:
            mode |= stat.S_IXGRP | stat.S_ISGID | stat.S_IRWXU
        elif st.st_mode & stat.S_IXUSR:
            mode |= stat.S_IXGRP
        os.chmod(path, mode)

    one(str(root), True)
    for d, dirs, files in os.walk(root):
        for name in dirs:
            one(os.path.join(d, name), not os.path.islink(os.path.join(d, name)))
        for name in files:
            one(os.path.join(d, name), False)


_EMPTY_TREE = r'''
import os, shutil, stat, sys
top, me = sys.argv[1], os.getuid()
for d, dirs, _ in os.walk(top):
    for name in dirs:
        p = os.path.join(d, name)
        try:
            if os.lstat(p).st_uid == me:
                os.chmod(p, stat.S_IRWXU)
        except OSError:
            pass
for name in os.listdir(top):
    p = os.path.join(top, name)
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p, ignore_errors=True)
    else:
        try:
            os.unlink(p)
        except OSError:
            pass
'''


async def remove_tree(root: Path, user: RunUser | None) -> None:
    if user is not None and os.path.isdir(root):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-c", _EMPTY_TREE, str(root), cwd="/", env={"PATH": "/usr/bin:/bin"},
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, **as_user(user))
        await proc.wait()
        await end_every_process_of(user)
    await asyncio.to_thread(shutil.rmtree, root, True)


@asynccontextmanager
async def lease() -> AsyncIterator[RunUser | None]:
    pool = get_pool()
    if pool is None:
        yield None
        return
    user = await pool.acquire()
    clean = False
    try:
        yield user
    finally:
        try:
            alive = await end_every_process_of(user)
            stray = [] if alive else await asyncio.to_thread(stray_files, user)
            clean = not alive and not stray
        finally:
            await pool.release(user, clean)
