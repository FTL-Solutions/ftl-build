# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import json
import logging
import os
import re
import tomllib
from pathlib import Path
from typing import Any


_PIP_OPTION_ESCAPES = (
    "--index-url", "--extra-index-url", "-i ", "--find-links", "-f ",
    "--trusted-host", "-e ", "--editable", "--pre",
)
_PIP_SOURCE_ESCAPE_RE = re.compile(
    r"(^\s*-e\b)"
    r"|(\s@\s)"
    r"|(^\s*(git|hg|svn|bzr)\+)"
    r"|(^\s*https?://)"
    r"|(^\s*file:)"
    r"|(^\s*\.{0,2}/)",
    re.IGNORECASE,
)

_ALLOWED_PYPI = {
    "fastapi", "starlette", "uvicorn", "gunicorn", "hypercorn",
    "python-multipart", "jinja2", "aiofiles",
    "pydantic", "pydantic-settings", "pydantic-core", "email-validator",
    "python-dotenv",
    "asyncpg", "sqlalchemy", "alembic", "psycopg", "psycopg2-binary",
    "psycopg-binary", "greenlet",
    "passlib", "bcrypt", "python-jose", "pyjwt", "argon2-cffi",
    "httpx", "requests", "orjson", "python-dateutil", "pytz",
    "pytest", "pytest-asyncio", "pytest-cov", "anyio", "ruff", "mypy", "black",
}
_ALLOWED_NPM = {
    "react", "react-dom", "react-router-dom",
    "vite", "@vitejs/plugin-react", "@vitejs/plugin-react-swc", "typescript",
    "tailwindcss", "postcss", "autoprefixer", "@tailwindcss/forms", "clsx",
    "axios", "@tanstack/react-query", "zustand",
    "@types/react", "@types/react-dom", "@types/node", "eslint", "vitest",
    "@testing-library/react", "@testing-library/jest-dom", "jsdom",
    "@typescript-eslint/parser", "@typescript-eslint/eslint-plugin",
    "eslint-plugin-react-hooks", "eslint-plugin-react-refresh",
}


def normalise_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def normalise_npm(name: str) -> str:
    return name.strip().lower()


def parse_requirements(text: str) -> tuple[list[str], list[str]]:
    names: list[str] = []
    escapes: list[str] = []
    for raw_line in text.splitlines():
        original = raw_line.strip()
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        lowered = line.lower()
        if any(lowered.startswith(opt.strip()) or f" {opt.strip()}" in f" {lowered}"
               for opt in _PIP_OPTION_ESCAPES):
            escapes.append(original)
            continue
        if _PIP_SOURCE_ESCAPE_RE.search(line):
            escapes.append(original)
            continue
        spec = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
        if not m:
            escapes.append(original)
            continue
        names.append(m.group(1))
    return names, escapes
