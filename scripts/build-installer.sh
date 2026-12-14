#!/usr/bin/env bash
# Builds the Decky VPN installer DeckyVPN-<version>.desktop and puts it into
# the folder that contains the project (one level above it), where it is
# easy to find.
#
#   scripts/build-installer.sh
#
# Steps — any failure stops the build and nothing is published:
#   1. tests/run_all.sh (backend, packaging, typecheck, frontend)
#   2. frontend build (dist/index.js)
#   3. stage an allowlist of runtime files as a clean plugin directory
#   4. pack it and embed it, together with installer/install.sh, in one
#      .desktop file (script lines "#S ", base64 payload lines "#P ")
#   5. verify the built installer: desktop-file-validate + tests/installer
#   6. publish next to the project folder (older installers there are removed)
#
# The result is double-clicked in Desktop Mode; it installs or updates the
# plugin on this Deck or any other one with Decky Loader.
#
#   scripts/build-installer.sh --candidate DIR
#
# Development only: builds the .desktop into DIR without running tests,
# verifying or publishing — used while writing tests/installer. A candidate
# is never published.
#
#   scripts/build-installer.sh --output-dir DIR
#
# Runs all release checks and writes the installer to DIR without pruning
# older installers. Used by GitHub Actions.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CANDIDATE_DIR=""
OUTPUT_DIR=""
case "$#:${1:-}" in
  0:) ;;
  2:--candidate) CANDIDATE_DIR="${2:?--candidate needs a directory}" ;;
  2:--output-dir) OUTPUT_DIR="${2:?--output-dir needs a directory}" ;;
  *) echo "Usage: $0 [--candidate DIR | --output-dir DIR]" >&2; exit 2 ;;
esac

for dir in "$HOME/.local/nodejs/bin" "$HOME/.var/app/com.visualstudio.code/data/node_modules/bin"; do
  [[ -d "$dir" && ":$PATH:" != *":$dir:"* ]] && PATH="$dir:$PATH"
done
export PATH

step() { printf '\n\033[1m▶ %s\033[0m\n' "$1"; }
die() { printf '\033[31m✗ %s\033[0m\n' "$1" >&2; exit 1; }

VERSION="$(python3 -c 'import json; print(json.load(open("package.json"))["version"])')"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "package.json version is not semver: $VERSION"
NAME="DeckyVPN-$VERSION.desktop"

# Runtime files that make up the plugin. Everything else (node_modules, src,
# tests, docs, bin-paused, source maps) stays out of the package.
PLUGIN_FILES=(plugin.json package.json main.py tray_agent.py LICENSE README.md dist/index.js
              assets/io.github.Dilichan.DeckyVPN.desktop assets/decky-vpn.svg
              THIRD_PARTY.md licenses/amneziawg-go.txt licenses/GPL-2.0.txt)
PLUGIN_BINS=(awg awg-quick amneziawg-go wg wg-quick resolvconf)

WORK="$(mktemp -d /tmp/deckyvpn-build.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [[ -z "$CANDIDATE_DIR" ]]; then
  step "1/6  Тесты"
  tests/run_all.sh || die "тесты не прошли — установщик не собран"
else
  step "1/6  Тесты — пропущены (--candidate, не для релиза)"
fi

step "2/6  Сборка фронтенда"
pnpm build >/dev/null || die "pnpm build failed"
[[ -s dist/index.js ]] || die "dist/index.js is missing after the build"

step "3/6  Состав плагина"
PKG="$WORK/decky-vpn"
mkdir -p "$PKG/bin" "$PKG/decky_vpn_core" "$PKG/assets/tray" "$PKG/dist" "$PKG/licenses"
for f in "${PLUGIN_FILES[@]}"; do
  [[ -f "$f" ]] || die "missing $f"
  cp "$f" "$PKG/$f"
done
cp decky_vpn_core/*.py "$PKG/decky_vpn_core/"
cp assets/tray/*.svg "$PKG/assets/tray/"
for b in "${PLUGIN_BINS[@]}"; do
  [[ -x "bin/$b" ]] || die "missing or not executable: bin/$b"
  cp "bin/$b" "$PKG/bin/$b"
done
find "$PKG" -type f | sed "s|$WORK/||" | sort

step "4/6  Упаковка"
# Deterministic archive: same inputs → same bytes → same checksum.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' \
    -C "$WORK" -czf "$WORK/payload.tar.gz" decky-vpn
SHA="$(sha256sum "$WORK/payload.tar.gz" | cut -d' ' -f1)"
echo "payload: $(du -h "$WORK/payload.tar.gz" | cut -f1), sha256 $SHA"

OUT="$WORK/$NAME"
{
  printf '#!/usr/bin/env xdg-open\n'
  printf '[Desktop Entry]\n'
  printf 'Type=Application\n'
  printf 'Version=1.5\n'
  printf 'Name=Decky VPN %s — установка\n' "$VERSION"
  printf 'Comment=Устанавливает или обновляет плагин Decky VPN для Decky Loader\n'
  printf 'Icon=system-software-install\n'
  printf 'Terminal=true\n'
  printf 'StartupNotify=false\n'
  # Bootstrap that extracts and runs the "#S " script; quoting per the Desktop
  # Entry Specification, see installer/desktop_exec.py.
  printf 'Exec=%s\n' "$(python3 installer/desktop_exec.py)"
  printf '\n# Embedded installer script (see installer/install.sh in the project).\n'
  sed -e "s/@VERSION@/$VERSION/g" -e "s/@PAYLOAD_SHA256@/$SHA/g" installer/install.sh | sed 's/^/#S /'
  printf '# Embedded plugin payload: base64 of a tar.gz.\n'
  base64 -w 76 "$WORK/payload.tar.gz" | sed 's/^/#P /'
} > "$OUT"
chmod 755 "$OUT"
echo "$NAME: $(du -h "$OUT" | cut -f1)"

if [[ -n "$CANDIDATE_DIR" ]]; then
  mkdir -p "$CANDIDATE_DIR"
  cp "$OUT" "$CANDIDATE_DIR/$NAME"
  printf '\n\033[33m● кандидат (не проверен, не опубликован): %s\033[0m\n' "$CANDIDATE_DIR/$NAME"
  exit 0
fi

step "5/6  Проверка установщика"
desktop-file-validate "$OUT" || die "desktop-file-validate rejected the installer"
desktop-file-validate "$PKG/assets/io.github.Dilichan.DeckyVPN.desktop" || die "invalid KDE launcher"
DECKYVPN_INSTALLER="$OUT" DECKYVPN_INSTALLER_VERSION="$VERSION" \
  python3 -m unittest discover -s tests/installer -t . -p 'test_*.py' \
  || die "проверка установщика не прошла — установщик не опубликован"

step "6/6  Публикация"
PUBLISH_DIR="${OUTPUT_DIR:-$(dirname "$ROOT")}"
mkdir -p "$PUBLISH_DIR"
cp "$OUT" "$PUBLISH_DIR/$NAME"
chmod 755 "$PUBLISH_DIR/$NAME"
# Only the latest version stays, so there is exactly one installer to click.
if [[ -z "$OUTPUT_DIR" ]]; then
  find "$PUBLISH_DIR" -maxdepth 1 -name 'DeckyVPN-*.desktop' ! -name "$NAME" -delete
fi
printf '\n\033[32m✓ %s\033[0m\n' "$PUBLISH_DIR/$NAME"
