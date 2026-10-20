#!/usr/bin/env bash
# Decky VPN installer.
#
# scripts/build-installer.sh embeds this script into a self-contained
# DeckyVPN-<version>.desktop file: script lines are prefixed with "#S ", the
# plugin payload (tar.gz, base64) with "#P ". The .desktop Exec line extracts
# this script and runs it as:  bash <script> <path-of-the-.desktop-file>
#
# User phase (default): unpack + verify the payload, check for Decky Loader,
#   confirm install/update, get the admin password (same flow as the official
#   Decky installer), then re-run this script as root for the root phase.
# Root phase (--root-phase STAGE USER_HOME): swap the plugin directory in
#   place, restart plugin_loader, check the bundled binaries actually run.
#
# User data lives outside the plugin directory (~/homebrew/data/decky-vpn,
# ~/homebrew/settings/decky-vpn) and is never touched.
set -uo pipefail

VERSION="@VERSION@"
PAYLOAD_SHA256="@PAYLOAD_SHA256@"
PLUGIN_NAME="decky-vpn"
TITLE="Decky VPN"
TEMP_PASSWORD="Decky!"   # the official Decky installer uses the same temporary password

# ── root phase ────────────────────────────────────────────────────────────────

root_phase() {
  local stage="$1" user_home="$2"
  local plugins="$user_home/homebrew/plugins"
  local dest="$plugins/$PLUGIN_NAME"
  local src="$stage/$PLUGIN_NAME"

  fail() { echo "ОШИБКА: $*"; exit 1; }

  [[ $EUID -eq 0 ]] || fail "root phase must run as root"
  [[ -d "$src" && -f "$src/plugin.json" ]] || fail "распакованный плагин не найден: $src"
  [[ -d "$plugins" ]] || fail "нет каталога плагинов Decky: $plugins"

  echo "Копирование файлов…"
  rm -rf "$dest.new" "$dest.old"
  cp -a "$src" "$dest.new" || fail "не удалось скопировать плагин"
  chown -R root:root "$dest.new"
  find "$dest.new" -type d -exec chmod 755 {} +
  find "$dest.new" -type f -exec chmod 644 {} +
  chmod 755 "$dest.new"/bin/*

  # Swap: the old version disappears only once the new one is in place.
  if [[ -e "$dest" ]]; then
    mv "$dest" "$dest.old" || fail "не удалось убрать старую версию"
  fi
  if ! mv "$dest.new" "$dest"; then
    [[ -e "$dest.old" ]] && mv "$dest.old" "$dest"
    fail "не удалось поставить новую версию (старая возвращена)"
  fi
  rm -rf "$dest.old"

  echo "Перезапуск Decky Loader…"
  systemctl restart plugin_loader.service || fail "не удалось перезапустить plugin_loader"
  local i
  for i in $(seq 1 20); do
    systemctl is-active --quiet plugin_loader.service && break
    sleep 0.5
  done
  systemctl is-active --quiet plugin_loader.service || fail "plugin_loader не запустился"

  echo "Проверка бинарников…"
  "$dest/bin/awg" --version >/dev/null 2>&1 || fail "bin/awg не запускается на этой системе"
  "$dest/bin/amneziawg-go" --version >/dev/null 2>&1 || fail "bin/amneziawg-go не запускается на этой системе"
  echo "Готово: $dest"
}

if [[ "${1:-}" == "--root-phase" ]]; then
  root_phase "${2:?stage}" "${3:?user home}"
  exit $?
fi

# ── user phase ────────────────────────────────────────────────────────────────

DESKTOP_FILE="${1:-}"
SELF="$0"
LOG="/tmp/deckyvpn-install-$(date +%Y%m%d-%H%M%S).log"
STAGE=""
PASS=""
TEMP_PASS_SET=0

exec > >(tee -a "$LOG") 2>&1

have_gui() { command -v zenity >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; }

# zenity without the GTK warning noise (same trick as the Decky installer)
zen() { zenity --title="$TITLE" "$@" 2> >(grep -vi 'gtk' >&2); }

say_error() {
  printf 'ОШИБКА: %b\n' "$1"
  if have_gui; then zen --error --width=420 --text="$1\n\nЖурнал: $LOG"; fi
}

confirm() {
  if have_gui; then zen --question --width=420 --text="$1"; return; fi
  local reply; printf '%b [y/N] ' "$1"; read -r reply; [[ "$reply" =~ ^[yYдД] ]]
}

cleanup() {
  if (( TEMP_PASS_SET )); then
    printf '%s\n' "$TEMP_PASSWORD" | sudo -S -k passwd -d "$USER" >/dev/null 2>&1 \
      && echo "Временный пароль удалён."
  fi
  [[ -n "$STAGE" ]] && rm -rf "$STAGE"
}
trap cleanup EXIT

die() { say_error "$1"; echo; echo "Нажмите Enter, чтобы закрыть окно."; read -r _; exit 1; }

installed_version() {
  local pkg="$HOME/homebrew/plugins/$PLUGIN_NAME/package.json"
  [[ -f "$pkg" ]] || return 0
  sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$pkg" | head -n1
}

# Returns 0 and sets PASS (empty when sudo needs no password), 1 if cancelled.
get_password() {
  if sudo -n true 2>/dev/null; then PASS=""; return 0; fi

  local status
  status="$(passwd -S "$USER" 2>/dev/null | awk '{print $2}')"
  if [[ "$status" == "NP" ]]; then
    confirm "У пользователя $USER не задан пароль администратора.\n\nКак и установщик Decky, установщик временно поставит пароль «$TEMP_PASSWORD» и уберёт его, когда закончит.\n\nПродолжить?" || return 1
    yes "$TEMP_PASSWORD" | passwd "$USER" >/dev/null 2>&1 \
      || { say_error "Не удалось временно задать пароль."; return 1; }
    TEMP_PASS_SET=1
    PASS="$TEMP_PASSWORD"
    return 0
  fi

  while :; do
    if have_gui; then
      PASS="$(zen --entry --hide-text --width=360 --text="Введите пароль администратора (sudo):")" || return 1
    else
      read -r -s -p "Пароль администратора (sudo): " PASS || return 1; echo
    fi
    if printf '%s\n' "$PASS" | sudo -S -k true 2>/dev/null; then return 0; fi
    if have_gui; then zen --warning --width=260 --text="Неверный пароль."; else echo "Неверный пароль."; fi
  done
}

echo "== Decky VPN $VERSION: установка =="

[[ -f "$DESKTOP_FILE" ]] || die "Не найден файл установщика. Запустите его двойным щелчком ещё раз."
[[ "$(uname -m)" == "x86_64" ]] || die "Установщик рассчитан на Steam Deck (x86_64), а здесь $(uname -m)."
[[ -f "$HOME/homebrew/services/PluginLoader" ]] \
  || die "Decky Loader не установлен.\nСначала установите Decky: https://decky.xyz"

echo "Распаковка…"
STAGE="$(mktemp -d /tmp/deckyvpn-stage.XXXXXX)" || die "Не удалось создать временный каталог."
sed -n 's/^#P //p' "$DESKTOP_FILE" | base64 -d > "$STAGE/payload.tar.gz" 2>/dev/null \
  || die "Не удалось прочитать содержимое установщика."
echo "$PAYLOAD_SHA256  $STAGE/payload.tar.gz" | sha256sum -c --status \
  || die "Установщик повреждён: контрольная сумма не совпала.\nСкачайте или скопируйте его заново."
tar -xzf "$STAGE/payload.tar.gz" -C "$STAGE" || die "Не удалось распаковать плагин."

old="$(installed_version)"
note="Ваши профили и настройки сохранятся."
if [[ -z "$old" ]]; then
  question="Установить Decky VPN $VERSION?\n\n$note"
elif [[ "$old" == "$VERSION" ]]; then
  question="Decky VPN $VERSION уже установлен.\nПереустановить?\n\n$note"
elif [[ "$(printf '%s\n%s\n' "$old" "$VERSION" | sort -V | tail -n1)" == "$VERSION" ]]; then
  question="Обновить Decky VPN $old → $VERSION?\n\n$note"
else
  question="Установлена более новая версия ($old).\nЗаменить её версией $VERSION?\n\n$note"
fi
confirm "$question" || { echo "Отменено."; exit 0; }

get_password || { echo "Отменено."; exit 0; }

echo "Установка…"
if [[ -n "$PASS" ]]; then
  printf '%s\n' "$PASS" | sudo -S -k bash "$SELF" --root-phase "$STAGE" "$HOME"
else
  sudo -n bash "$SELF" --root-phase "$STAGE" "$HOME"
fi
rc=$?
PASS=""

if (( rc != 0 )); then
  die "Установка не удалась."
fi

echo "Decky VPN $VERSION установлен."
if have_gui; then
  zen --info --width=420 --text="Decky VPN $VERSION установлен.\n\nВ Gaming Mode откройте меню «…» → Decky → VPN."
fi
exit 0
