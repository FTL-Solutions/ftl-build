# FTL checks a change with this file on a clean machine, before it opens a pull request.
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any, Callable, Iterator

from app import dependency_gate as dg

_REQUIREMENTS = re.compile(r"^(requirements|constraints)[^/]*\.(txt|in)$", re.I)
_UNREADABLE = re.compile(r"^(setup\.py|Pipfile|environment\.ya?ml|Cargo\.toml|go\.mod|Gemfile|composer\.json|pom\.xml|"
                         r"build\.gradle(\.kts)?|mix\.exs|Package\.swift|pubspec\.yaml|[^/]+\.(cs|fs|vb)proj|deno\.jsonc?|"
                         r"pnpm-workspace\.yaml|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock)$", re.I)
_REGISTRY_SETTINGS = re.compile(r"^(\.npmrc|\.yarnrc(\.yml)?|pip\.conf|pip\.ini|\.pypirc|uv\.toml|bunfig\.toml)$", re.I)
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_REGISTRY = "https://registry.npmjs.org/"
_INCLUDE = re.compile(r"\s*(?:-r|-c|--requirement|--constraint)[\s=]*(\S+)")

Declared = tuple[set[tuple[str, str]], set[str]]


def _npm_entries(section: Any) -> Iterator[tuple[str, str]]:
    if isinstance(section, dict):
        for name, spec in section.items():
            if isinstance(spec, dict):
                yield from _npm_entries({(name if k == "." else k): v for k, v in spec.items()})
            elif isinstance(spec, str):
                bare = name.rsplit("**/", 1)[-1]
                yield (bare[0] + bare[1:].split("@", 1)[0] if bare else bare), spec


def _package_json(text: str) -> Declared:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("it isn't a JSON object")
    names, elsewhere = set(), set()
    pnpm = data.get("pnpm") if isinstance(data.get("pnpm"), dict) else {}
    for block in (*(data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                                          "overrides", "resolutions")), pnpm.get("overrides")):
        for name, spec in _npm_entries(block):
            if spec.startswith("workspace:"):
                continue
            alias = re.match(r"npm:(@?[^@]+)", spec.strip())
            names.add(("npm", dg.normalise_npm(alias.group(1) if alias else name)))
            if not alias and re.search(r"[/:]", spec):
                elsewhere.add(f"{name}: {spec}")
    return names, elsewhere


def _requirements(text: str) -> Declared:
    lines, includes = [], set()
    for line in text.replace("\\\n", " ").splitlines():
        include = _INCLUDE.match(line)
        if not include:
            lines.append(line)
        elif "://" in line or not _REQUIREMENTS.match(Path(include.group(1)).name):
            includes.add(line.strip())
    names, elsewhere = dg.parse_requirements(re.sub(r"\s--hash=\S+", "", "\n".join(lines)))
    return {("pypi", dg.normalise_pypi(n)) for n in names}, set(elsewhere) | includes


def _pyproject(text: str) -> Declared:
    data = tomllib.loads(text)
    project, tool = data.get("project") or {}, data.get("tool") or {}
    lines = [*(project.get("dependencies") or []), *((data.get("build-system") or {}).get("requires") or [])]
    for group in (*(project.get("optional-dependencies") or {}).values(), *(data.get("dependency-groups") or {}).values(),
                  *((tool.get("pdm") or {}).get("dev-dependencies") or {}).values()):
        lines += [x for x in group if isinstance(x, str)]
    lines += (tool.get("uv") or {}).get("dev-dependencies") or []
    names, elsewhere = _requirements("\n".join(str(x) for x in lines))
    poetry = tool.get("poetry") or {}
    for block in (poetry.get("dependencies"), poetry.get("dev-dependencies"),
                  *((g or {}).get("dependencies") for g in (poetry.get("group") or {}).values())):
        for name, spec in (block or {}).items():
            if name.lower() == "python":
                continue
            names.add(("pypi", dg.normalise_pypi(name)))
            if isinstance(spec, (dict, list)) and re.search(r"'(git|url|path|file|source)':", str(spec)):
                elsewhere.add(f"{name}: {spec}")
    for where, block in (("tool.uv.sources", (tool.get("uv") or {}).get("sources")), ("tool.uv.index", (tool.get("uv") or {}).get("index")),
                         ("tool.poetry.source", poetry.get("source")), ("tool.pdm.source", (tool.get("pdm") or {}).get("source")),
                         ("tool.hatch.envs", (tool.get("hatch") or {}).get("envs")),
                         ("tool.setuptools.dynamic",
                          {k: v for k, v in ((tool.get("setuptools") or {}).get("dynamic") or {}).items()
                           if "dependencies" in k})):
        if block:
            elsewhere.add(f"{where}: {json.dumps(block, sort_keys=True, default=str)}")
    return names, elsewhere


def _npm_lock(text: str, direct: set[str]) -> tuple[set[str], set[str]]:
    data = json.loads(text)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("it is in npm's old format; write it again with npm 7 or newer")
    names, bad = set(), set()
    for key, entry in packages.items():
        if "node_modules/" not in key or not isinstance(entry, dict) or entry.get("link"):
            continue
        name, url = key.rsplit("node_modules/", 1)[1], str(entry.get("resolved") or "")
        real = str(entry.get("name") or name)
        names.add(real)
        if real != name and name in direct:
            bad.add(f"{real} under the name {name}")
        elif not url.startswith(f"{_REGISTRY}{real}/-/") and not (entry.get("inBundle") and not url):
            bad.add(f"{name} from {url or 'nowhere the file names'}")
    return names, bad


def _declared(name: str, text: str) -> Declared | None:
    if name == "package.json":
        return _package_json(text)
    if name == "pyproject.toml":
        return _pyproject(text)
    if _REQUIREMENTS.match(name):
        return _requirements(text)
    return None


def package_problems(repo: Path, changed: list[str], before: Callable[[str], str | None], approved: set[str]
                     ) -> list[dict[str, str]]:
    ok = {("npm", dg.normalise_npm(n)) for n in {*dg._ALLOWED_NPM, *approved}}
    ok |= {("pypi", dg.normalise_pypi(n)) for n in {*dg._ALLOWED_PYPI, *approved, "setuptools", "wheel", "hatchling"}}
    out: list[dict[str, str]] = []

    def refuse(path: str, what: str) -> None:
        out.append({"what": what, "where": path})

    for path in changed:
        name, file = Path(path).name, repo / path
        if not file.is_file() and not _REGISTRY_SETTINGS.match(name):
            continue
        if "node_modules" in Path(path).parts:
            refuse(path, "The change adds an installed package's own files. List the package instead.")
            continue
        if _UNREADABLE.match(name) or (name == "setup.cfg" and "install_requires" in file.read_text(errors="replace")):
            refuse(path, f"FTL can't check the packages in {name} yet, so a build may not change it.")
            continue
        if _REGISTRY_SETTINGS.match(name):
            refuse(path, "This file can change where packages come from, so a build may not change it.")
            continue
        try:
            text, old = file.read_text(encoding="utf-8", errors="replace"), before(path) or ""
            if name in _NPM_LOCKS:
                manifest = file.with_name("package.json")
                direct = {n for _, n in _package_json(manifest.read_text())[0]} if manifest.is_file() else set()
                asked_before = before(str(Path(path).with_name("package.json")))
                (names, bad), (had, had_bad) = _npm_lock(text, direct), _npm_lock(old, direct) if old else (set(), set())
                for entry in sorted(bad - had_bad)[:10]:
                    refuse(path, f"The lock file installs {entry}. Packages come only from the public registry, under their own name.")
                if old and asked_before and not direct - {n for _, n in _package_json(asked_before)[0]}:
                    for package in sorted(names - had)[:10]:
                        refuse(path, f"The lock file adds {package}, and package.json asks for nothing new.")
            elif (now := _declared(name, text)) is not None:
                was = (_declared(name, old) if old.strip() else None) or (set(), set())
                for entry in sorted(now[1] - was[1])[:10]:
                    refuse(path, f"This package doesn't come from the public registry: {entry}")
                for _, package in sorted(now[0] - was[0] - ok)[:10]:
                    refuse(path, f"{package} is a new package, and nobody has approved it. Build the item without it, "
                                 "or ask for it to be approved.")
        except (ValueError, AttributeError, TypeError, RecursionError) as exc:
            refuse(path, f"FTL couldn't read this file, so it can't say which packages it brings in: {exc}")
    return out
