#!/bin/bash
# own_tests.sh: the repository's own tests, run as the tool's user in the folder it worked in.
# Exit 0 they pass, 1 they fail, 3 nothing here to run, which isn't a failure: the clean machine decides.
# own_tests.sh FOLDER...: only the tests in these folders, which a person chose in FTL. A project in one runs
# whole. A folder inside a project runs by the nearest project above it.
set -uo pipefail
ran=0 failed=0
has_npm_test() { node -e 'process.exit((require(process.argv[1]).scripts || {}).test ? 0 : 1)' "$(realpath "$1/package.json")" 2>/dev/null; }
npm_ready() { [ -d node_modules ] || if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi; }
npm_tests() {
  cd "$1" && npm_ready || return 1
  if [ -z "${2:-}" ]; then npm test
  elif [ -x node_modules/.bin/vitest ]; then npx --no-install vitest run "$2/"
  else npx --no-install jest --ci "$2/"; fi
}
python_tests() {
  local v; v="$HOME/venv$(realpath "$1" | cksum | cut -d' ' -f1)"
  cd "$1" && { [ -d "$v" ] || python3 -m venv "$v"; } && \
    if [ -f requirements.txt ]; then "$v/bin/pip" install -q -r requirements.txt; else "$v/bin/pip" install -q -e .; fi && \
    "$v/bin/pip" install -q pytest && "$v/bin/python" -m pytest -q ${2:+"$2"}
}
is_project() { { [ -f "$1/package.json" ] && has_npm_test "$1"; } || [ -f "$1/requirements.txt" ] || [ -f "$1/pyproject.toml" ]; }
projects_under() { echo "$1"; find "$1" -mindepth 1 -maxdepth 2 \( -name node_modules -o -name .git -o -name .venv -o -name venv \) -prune -o -type d -print; }
part_of() {  # the folder $1, by the nearest project above it
  local up="$1"
  while [ "$up" != . ]; do up="$(dirname "$up")"; if is_project "$up"; then break; fi; done
  is_project "$up" || return 0
  local rel="$1"; [ "$up" = . ] || rel="${1#"$up"/}"
  ran=1
  echo "== the tests in $1"
  if [ -f "$up/package.json" ] && has_npm_test "$up"; then ( npm_tests "$up" "$rel" ) 2>&1 || failed=1
  else ( python_tests "$up" "$rel" ) 2>&1 || failed=1; fi
}
whole=()
for f in "$@"; do
  [ -d "$f" ] || { echo "The folder $f isn't in the repository."; failed=1 ran=1; continue; }
  held=""
  while read -r d; do if is_project "$d"; then held=1; break; fi; done < <(projects_under "$f")
  if [ -n "$held" ]; then whole+=("$f"); else part_of "$f"; fi
done
[ $# -gt 0 ] || whole=(.)
while read -r d; do
  if [ -f "$d/package.json" ] && has_npm_test "$d"; then
    ran=1
    echo "== npm test in $d"
    ( npm_tests "$d" ) 2>&1 || failed=1
  fi
  if { [ -f "$d/requirements.txt" ] || [ -f "$d/pyproject.toml" ]; } && \
     [ -n "$(find "$d" -maxdepth 4 \( -name node_modules -o -name .venv -o -name venv \) -prune -o \( -name 'test_*.py' -o -name '*_test.py' \) -print -quit)" ]; then
    ran=1
    echo "== pytest in $d"
    ( python_tests "$d" ) 2>&1 || failed=1
  fi
done < <(for f in ${whole[@]+"${whole[@]}"}; do projects_under "$f"; done | sort -u)
[ "$ran" = 1 ] || exit 3
exit "$failed"
