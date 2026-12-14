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
#   place while Decky Loader is stopped. Validate the tools before the swap.
#
# User data lives outside the plugin directory (~/homebrew/data/decky-vpn,
# ~/homebrew/settings/decky-vpn) and is never touched.
set -uo pipefail

VERSION="@VERSION@"
PAYLOAD_SHA256="@PAYLOAD_SHA256@"
PLUGIN_NAME="decky-vpn"
TITLE="Decky VPN"

# ── root phase ────────────────────────────────────────────────────────────────

register_update_launchers() {
  local home="$1" plugin="$2" uid user runtime
  uid="$(stat -c %u -- "$home")" || return 1
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] || return 1
  user="$(id -nu "$uid")" || return 1
  runtime="/run/user/$uid"
  runuser -u "$user" -- env -u XDG_DATA_HOME -u XDG_CONFIG_HOME "HOME=$home" \
    "XDG_RUNTIME_DIR=$runtime" "DBUS_SESSION_BUS_ADDRESS=unix:path=$runtime/bus" \
    /usr/bin/python3 -I "$plugin/decky_vpn_core/desktop_launcher.py"
}

root_phase() {
  local stage="$1" user_home="$2" mode="${3:-}"
  local plugins="$user_home/homebrew/plugins"
  local dest="$plugins/$PLUGIN_NAME"
  local src="$stage/$PLUGIN_NAME"

  fail() { echo "ОШИБКА: $*"; exit 1; }

  [[ $EUID -eq 0 ]] || fail "root phase must run as root"
  [[ -d "$src" && -f "$src/plugin.json" ]] || fail "распакованный плагин не найден: $src"
  [[ -d "$plugins" ]] || fail "нет каталога плагинов Decky: $plugins"

  # Keep the working copies on the plugin filesystem. Decky only scans
  # plugin.json directly inside each plugin folder.
  local lock swap
  exec {lock}<"$plugins" || fail "не удалось открыть каталог плагинов"
  flock -n "$lock" || fail "другая установка уже выполняется"
  if [[ "$mode" == "--update-only" ]]; then
    local installed
    installed="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$dest/package.json" | head -n1)"
    [[ "$installed" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$installed" != "$VERSION" &&
       "$(printf '%s\n%s\n' "$installed" "$VERSION" | sort -V | tail -n1)" == "$VERSION" ]] ||
      fail "найденный выпуск больше не новее установленного"
  fi
  swap="$(mktemp -d "$plugins/.decky-vpn-install.XXXXXX")" || fail "не удалось создать временный каталог"

  echo "Копирование файлов…"
  if ! cp -a "$src" "$swap/new" ||
     ! chown -R root:root "$swap/new" ||
     ! find "$swap/new" -type d -exec chmod 755 {} + ||
     ! find "$swap/new" -type f -exec chmod 644 {} + ||
     ! chmod 755 "$swap/new"/bin/*; then
    rm -rf "$swap"
    fail "не удалось подготовить файлы плагина"
  fi

  echo "Проверка бинарников…"
  if ! "$swap/new/bin/awg" --version >/dev/null 2>&1 || ! "$swap/new/bin/amneziawg-go" --version >/dev/null 2>&1; then
    rm -rf "$swap"
    fail "инструменты AmneziaWG не запускаются на этой системе"
  fi

  echo "Остановка Decky Loader перед заменой файлов…"
  if ! systemctl stop plugin_loader.service; then
    rm -rf -- "$swap"
    fail "не удалось остановить Decky Loader, файлы плагина не заменены"
  fi

  if [[ -e "$dest" || -L "$dest" ]] && ! mv -T -- "$dest" "$swap/old"; then
    rm -rf -- "$swap"
    systemctl start plugin_loader.service || fail "старая версия на месте, но Decky Loader не запустился"
    fail "не удалось убрать старую версию"
  fi

  restore_previous() {
    if [[ -e "$swap/old" || -L "$swap/old" ]]; then
      mv -T -- "$swap/old" "$dest" || fail "не удалось вернуть предыдущую версию из $swap/old"
    fi
    rm -rf -- "$swap"
    systemctl start plugin_loader.service || fail "не удалось запустить Decky Loader после отмены установки"
  }

  if ! mv -T -- "$swap/new" "$dest"; then
    restore_previous
    fail "не удалось поставить новую версию"
  fi

  echo "Запуск Decky Loader с новой версией…"
  local i
  if systemctl start plugin_loader.service; then
    for i in $(seq 1 20); do
      if systemctl is-active --quiet plugin_loader.service; then
        rm -rf -- "$swap"
        if [[ "$mode" == "--update-only" ]] && ! register_update_launchers "$user_home" "$dest"; then
          echo "Не удалось обновить ярлыки Decky VPN."
        fi
        echo "Готово: $dest"
        return 0
      fi
      sleep 0.5
    done
  fi

  systemctl stop plugin_loader.service || fail "не удалось остановить Decky Loader для восстановления из $swap"
  mv -T -- "$dest" "$swap/failed" || fail "не удалось убрать новую версию для восстановления из $swap"
  restore_previous
  fail "не удалось запустить Decky Loader с новой версией"
}

if [[ "${1:-}" == "--root-phase" ]]; then
  root_phase "${2:?stage}" "${3:?user home}" "${4:-}"
  exit $?
fi

# ── user phase ────────────────────────────────────────────────────────────────

DESKTOP_FILE="${1:-}"
SELF="$0"
LOG="$(mktemp /tmp/deckyvpn-install-XXXXXXXX.log)" || exit 1
STAGE=""
PASS=""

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
    say_error "У пользователя $USER не задан пароль. Задайте свой пароль командой passwd в Konsole и снова запустите установщик."
    return 1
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

launcher_note="В Desktop Mode откройте Decky VPN с рабочего стола или из раздела «Интернет» в меню KDE."
if ! /usr/bin/python3 -I "$HOME/homebrew/plugins/$PLUGIN_NAME/decky_vpn_core/desktop_launcher.py"; then
  launcher_note="Не удалось добавить ярлыки Decky VPN."
  echo "$launcher_note"
fi

echo "Decky VPN $VERSION установлен."
if have_gui; then
  zen --info --width=420 --text="Decky VPN $VERSION установлен.\n\n$launcher_note\n\nВ Gaming Mode откройте меню «…» → Decky → VPN."
fi
exit 0
