#!/usr/bin/env bash
# Runs every decky-vpn test suite; exits non-zero if any of them fails.
# scripts/build-installer.sh calls it before packaging anything, and it can be
# run by hand:  tests/run_all.sh
#
# Suites are discovered automatically — to add tests just drop a file here:
#   tests/backend/test_*.py, tests/packaging/test_*.py   python3 -m unittest
#   src/ (whole frontend)                                tsc --noEmit
#   tests/frontend/*.test.cjs                            node --test, against src/ui
#                                                        compiled into tests/.build
# Behaviour to test is defined in tests/SPEC.md.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Node lives outside the default PATH on the dev Deck.
for dir in "$HOME/.local/nodejs/bin" /usr/local/bin; do
  [[ -x "$dir/node" && ":$PATH:" != *":$dir:"* ]] && PATH="$dir:$PATH"
done
export PATH
TSC="$ROOT/node_modules/.bin/tsc"

FAILED=()
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

section "Python: backend + packaging"
python3 -m unittest discover -s tests -t . -p 'test_*.py' || FAILED+=("python")

section "TypeScript: typecheck"
if [[ -x "$TSC" ]]; then
  "$TSC" --noEmit -p . || FAILED+=("tsc")
else
  echo "tsc not found at $TSC — run pnpm install"; FAILED+=("tsc")
fi

section "Frontend: unit tests"
shopt -s nullglob
frontend_tests=(tests/frontend/*.test.cjs)
if ((${#frontend_tests[@]})); then
  BUILD=tests/.build/frontend
  rm -rf "$BUILD" && mkdir -p "$BUILD/node_modules/react"
  printf '{ "type": "commonjs" }\n' > "$BUILD/package.json"   # package.json at the root is "type": "module"
  cp tests/support/frontend/react-stub.cjs "$BUILD/node_modules/react/index.js"
  if "$TSC" -p tests/support/frontend/tsconfig.json; then
    node --test "${frontend_tests[@]}" || FAILED+=("frontend")
  else
    FAILED+=("frontend-build")
  fi
else
  echo "(no frontend tests yet)"
fi

echo
if ((${#FAILED[@]})); then
  printf '\033[31mFAILED: %s\033[0m\n' "${FAILED[*]}"
  exit 1
fi
printf '\033[32mAll test suites passed\033[0m\n'
