# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any


SCAN_TIMEOUT_SECONDS = 180

_PY_SUFFIXES = (".py", ".pyi")

_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".wasm", ".so", ".dylib",
)


_SCANNER = (sys.executable, "-P", "-m")


class GateError(RuntimeError):
    pass


async def _run(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise GateError(f"{cmd[0]} is not installed: {exc}") from exc

    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=SCAN_TIMEOUT_SECONDS)
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise GateError(
            f"{' '.join(cmd[:2])} did not finish within {SCAN_TIMEOUT_SECONDS}s"
        ) from exc

    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def scan_secrets(repo_dir: Path, files: list[str], *, strict: bool = False) -> list[dict[str, Any]]:
    if not files:
        return []

    code, out, err = await _run(
        [*_SCANNER, "detect_secrets", "scan",
         *(["--disable-filter", "detect_secrets.filters.allowlist.is_line_allowlisted"] if strict else []), *files], repo_dir
    )
    if code != 0:
        raise GateError(f"detect-secrets exited {code}: {err.strip()[:400]}")

    try:
        payload = json.loads(out or "{}")
    except json.JSONDecodeError as exc:
        raise GateError(f"detect-secrets produced unparseable output: {exc}") from exc

    findings: list[dict[str, Any]] = []
    for filename, hits in (payload.get("results") or {}).items():
        for hit in hits:
            findings.append({
                "file": filename,
                "line": hit.get("line_number"),
                "type": hit.get("type") or "unknown",
                "scanner": "detect-secrets",
            })
    return findings


async def scan_static(repo_dir: Path, files: list[str], *, strict: bool = False) -> list[dict[str, Any]]:
    py = [f for f in files if f.endswith(_PY_SUFFIXES)]
    if not py:
        return []

    code, out, err = await _run(
        [*_SCANNER, "bandit", "-f", "json", "-q", *(["--ignore-nosec"] if strict else []), *py], repo_dir
    )
    if code > 1:
        raise GateError(f"bandit exited {code}: {err.strip()[:400]}")

    try:
        payload = json.loads(out or "{}")
    except json.JSONDecodeError as exc:
        raise GateError(f"bandit produced unparseable output: {exc}") from exc

    findings: list[dict[str, Any]] = []
    for issue in payload.get("results") or []:
        findings.append({
            "file": issue.get("filename"),
            "line": issue.get("line_number"),
            "test_id": issue.get("test_id"),
            "type": issue.get("test_name") or issue.get("test_id") or "unknown",
            "severity": (issue.get("issue_severity") or "UNDEFINED").upper(),
            "confidence": (issue.get("issue_confidence") or "UNDEFINED").upper(),
            "message": (issue.get("issue_text") or "")[:300],
            "scanner": "bandit",
        })
    if strict:
        findings += [{"file": e.get("filename"), "line": None, "test_id": "unread", "type": "unread", "severity": "HIGH",
                      "confidence": "HIGH", "message": "This file couldn't be checked: " + str(e.get("reason") or "")[:200],
                      "scanner": "bandit"} for e in payload.get("errors") or []]
    return findings
