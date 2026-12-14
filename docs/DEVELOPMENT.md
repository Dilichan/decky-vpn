# Руководство по разработке

## Что это за проект

`decky-vpn` - Decky Loader плагин для Steam Deck. Он управляет WireGuard и
AmneziaWG/AmneziaVPN туннелями из Gaming Mode и из значка в трее Desktop Mode.

Пользователь управляет только тремя вещами: переключатель VPN, выбор профиля и
выключатель плагина. Всё остальное бэкенд делает сам (см. «Автоматика»).

Проект остается в модели Python backend + React/TypeScript frontend. Это
нативный путь для Decky Loader. Полная перепись на C++ сейчас не является целью:
она добавит отдельный daemon или backend bridge, риски ABI/библиотек, упаковку
native binary и большую поверхность поломки после обновлений SteamOS. C++ стоит
рассматривать только как узкий helper, если реальные замеры покажут, что
проблема именно в Python-слое, а не в lifecycle, mode switching или сетевых
командах.

## Как работает приложение

- UI в Gaming Mode работает внутри Decky Quick Access Menu.
- Frontend вызывает Python backend через Decky callables.
- Backend запускается от root, потому что в `plugin.json` включен флаг `root`.
- VPN-инструменты лежат в `bin/` и подставляются первыми в `PATH`.
- Конфиги хранятся в data-директории плагина.
- Tray-agent в Desktop Mode запускается от пользователя `deck`.
- Tray-agent не выполняет privileged-команды напрямую. Он общается с backend по
  локальному Unix socket.

## Основные пути

Рабочая папка разработки:

```text
/home/deck/Downloads/Plagin VPN/decky-vpn
```

Установленный плагин Decky:

```text
/home/deck/homebrew/plugins/decky-vpn
```

Runtime data:

```text
/home/deck/homebrew/data/decky-vpn
```

Сохраненные VPN-конфиги:

```text
/home/deck/homebrew/data/decky-vpn/configs
```

Debug log:

```text
/home/deck/homebrew/data/decky-vpn/debug.log
```

Лог ограничен последними 100 строками.

Состояние, которым распоряжается root (файлы конфигов на время одной команды
`wg-quick`, pid-файлы прокси, сокет трея), — не в каталоге данных, который
Decky отдаёт пользователю, а в своём каталоге на tmpfs:

```text
/run/decky-vpn            0711  root
/run/decky-vpn/run        0700  копия профиля на время команды, потом удаляется
/run/decky-vpn/proxy      0700
/run/decky-vpn/tray.sock  0666
```

Root не пишет, не меняет права и не читает профили через симлинк в каталогах
пользователя; запись файлов там атомарная (временный файл + rename).

## Структура проекта

- `main.py`
  Минимальный Decky entrypoint. Добавляет директорию плагина в `sys.path`,
  импортирует `Plugin` и отдает его Decky Loader.

- `decky_vpn_core/plugin.py`
  Маленький composition root. Собирает backend mixins и содержит общий tunnel
  lock wrapper.

- `decky_vpn_core/core.py`
  Общий runtime-слой: пути, settings, безопасные логи, запуск команд,
  нормализация конфигов, SteamOS mode detection, поиск интерфейсов, cleanup
  plugin-owned туннелей.

- `decky_vpn_core/lifecycle.py`
  Decky hooks `_main` / `_unload` и watchdog: переподключение, уступка другому
  VPN, трей в Desktop Mode.

- `decky_vpn_core/control_api.py`
  Переключатель VPN для интерфейсов: `vpn_on`, `vpn_off`, `select_profile` и
  автоматические действия watchdog.

- `decky_vpn_core/tray_bridge.py`
  Unix socket server, lifecycle tray-agent и обработчики tray-действий.

- `decky_vpn_core/config_api.py`
  Импорт, удаление, нормализация и выбор активного конфига.

- `decky_vpn_core/tunnel_api.py`
  Низкоуровневые serialized `vpn_up` / `vpn_down` одного профиля.

- `decky_vpn_core/status_api.py`
  Статус (со сводным `state` и проверкой ответа сервера), проверка
  инструментов, включение/выключение плагина, UI debug logging.

- `decky_vpn_core/proxy_engine.py`
  Движок Hysteria 2 / sing-box. **Поддержка на паузе**: флаг
  `PROXY_PROTOCOLS_ENABLED = False` в `core.py`, бинарники вынесены в
  `bin-paused/`. Чтобы вернуть: включить флаг и перенести бинарники в `bin/`.

- `src/index.tsx`
  Логика и layout Gaming Mode панели.

- `src/ui/theme.ts`
  Токены дизайна двух тем (EVA-02 по умолчанию и System).

- `src/ui/styles.ts`
  Применение токенов: стили переключателя, карточек профилей, бейджей,
  scoped-CSS, а также выбор темы (хранится в `localStorage`).

- `src/ui/copy.ts`
  Тексты интерфейса, toast-уведомления, empty states, подписи и маленькие
  символы. Для правки wording начинать отсюда.

- `src/ui/view.ts`
  Что показывает панель для статуса: заголовок, строка под ним, положение
  переключателя, подписи профилей. Чистые функции, покрыты тестами.

- `src/ui/components.tsx`
  Небольшие presentational React-компоненты.

- `tray_agent.py`
  Desktop Mode tray-agent. Работает от `deck` и делегирует privileged VPN
  действия backend socket-у. Значок — родной StatusNotifierItem KDE, меню —
  dbusmenu, оба через Gio на session bus (без GTK и XEmbed: Plasma сама
  рисует SVG, поэтому значок чёткий). Меню: одна строка статуса, «Подключить /
  Отключить VPN», профили (если их больше одного), «Выключить плагин».
  Модель меню (`menu_model`) и выбор значка (`describe`) — чистые функции,
  покрыты тестами.

- `assets/tray/*.svg`
  SVG-иконки трея: `connected`, `disconnected`, `busy`, `warning`,
  `disabled`; правила цвета — в `docs/DESIGN.md`, раздел «Desktop tray».
  Агент копирует их в `$XDG_RUNTIME_DIR/decky-vpn-tray/` под именами с хешем
  содержимого, чтобы Plasma не показывала старый рисунок из кэша.

- `dist/index.js`
  Собранный frontend artifact, который читает Decky.

- `bin/`
  Поставка для Linux x86‑64 включает `amneziawg-go` из официального тега
  [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tags), `awg` и
  `awg-quick` из одного тега [amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools/tags),
  `wg` и `wg-quick` из [wireguard-tools](https://git.zx2c4.com/wireguard-tools/)
  и собственный `resolvconf` поверх `resolvectl`. Версии показывают команды
  `bin/amneziawg-go --version`, `bin/awg --version` и `bin/wg --version`.
  При сборке установщика эти файлы копируются из репозитория. Установка
  использует встроенный архив, поэтому доступ к репозиториям пакетов роутера
  не нужен.

- `tests/`
  Автотесты и их спецификация `SPEC.md`, см. раздел «Тесты».

- `installer/`, `scripts/build-installer.sh`
  Установщик и его сборка, см. «Сборка установщика». Готовый установщик
  появляется в папке, где лежит проект (на уровень выше корня проекта).

## Backend API

Интерфейсы (панель в Gaming Mode и трей) пользуются переключателем:

- `vpn_on(name=None)` — включить VPN; при выключенном плагине сначала включает
  его; `name` или выбранный профиль;
- `vpn_off()` — выключить VPN;
- `select_profile(name)` — выбрать профиль. При включённом VPN переключает
  туннель и пытается вернуть прежний профиль при ошибке настройки нового;
- `get_status()` — статус, в том числе `state`, `vpn_on`, `profile`,
  `plugin_enabled` (значения `state` — в docstring и `tests/SPEC.md` §9);
- `set_plugin_enabled(enabled)` / `get_plugin_enabled()`;
- `list_configs()`, `list_configs_typed()`, `import_config_from_path(path)`,
  `delete_config(name)`, `set_active_config(name)`, `get_active_config()`,
  `get_import_dir()`, `check_tools()`, `debug_log(event, details)`.
  Метода, который отдавал бы текст профиля (с ключом), нет.

Низкоуровневые `vpn_up(name)` / `vpn_down(name)` поднимают и опускают один
профиль; их вызывают переключатель и watchdog.

Мост трея (`tray.sock`, JSON-строки): `status`, `toggle`, `select_config`,
`enable_plugin`, `disable_plugin`, `check_updates`, `install_update`, `log`.
Перед обработкой запросов бэкенд проверяет UID соединения через
`SO_PEERCRED` и принимает только текущего пользователя рабочего стола и root.
Ярлык из меню KDE отправляет
`enable_plugin`, после чего бэкенд запускает обычный агент трея.

Имена методов считать публичным контрактом. Менять их только вместе с frontend,
tray bridge и `tests/SPEC.md`.

## Автоматика

- Включение VPN включает плагин.
- Выбор профиля при включённом VPN сразу переключает туннель. Откат под тем
  же `tunnel lock` срабатывает при ошибке `wg-quick up` / `awg-quick up`.
  Успешный `up` подтверждает настройку интерфейса. Если сервер позже не
  ответит на первое рукопожатие, новый профиль остаётся выбранным.
- Режимы Gaming/Desktop VPN не трогают: он остаётся в том состоянии, в
  котором его оставил пользователь. В Desktop Mode, пока плагин включён, есть
  значок в трее.
- При исчезновении туннеля watchdog переподключает выбранный профиль с
  задержкой 6–300 с после ошибок. Если `/proc/net/route` и
  `/proc/net/ipv6_route` не показывают обычного маршрута по умолчанию,
  попытки ждут его появления. Как только watchdog увидит маршрут, он
  сбрасывает задержку. Наличие маршрута само по себе не подтверждает
  доступность интернета или VPN-сервера.
- Watchdog замечает сон по скачку `CLOCK_BOOTTIME − CLOCK_MONOTONIC` от
  двух секунд. Когда появляется обычный сетевой маршрут, он один раз
  перезапускает включённый туннель. Если интерфейс исчез во сне, срабатывает
  обычное переподключение. [Системные часы Linux](https://man7.org/linux/man-pages/man3/clock_gettime.3.html)
- Залипший туннель: с интервалом от 10 с watchdog проверяет счётчики UAPI
  `rx_bytes` и `tx_bytes`. После 40 с без входящего трафика порог для
  перезапуска составляет 1 КиБ исходящего трафика, а при истёкших ключах
  достаточно любого исходящего трафика. Повторные
  перезапуски при серии зависаний ожидают 1, 2, 4, 8, 16 и затем 30 мин.
  Сон и подтверждённая смена режима сбрасывают задержку. Для этого контроля
  нужны счётчики UAPI и хотя бы одно успешное рукопожатие.
- Другой VPN (например, `amn0` приложения AmneziaVPN): плагин не подключается
  поверх него, а если тот включился позже — сам опускает свой туннель и
  выключает переключатель. `wg-quick down` в этом случае получает копию
  конфига с `Table = off`, чтобы не удалить общие правила маршрутизации
  другого VPN. Собственный интерфейс помечается сразу после создания через
  `ip link set dev … alias io.github.Dilichan.DeckyVPN`. Владение проверяется
  по `ifalias` текущего интерфейса. При удалении интерфейса метка исчезает,
  и `wg0`, созданный затем другим VPN, не наследует её. Оставшийся от старой
  версии интерфейс без метки считается внешним.
  [Логика `wg-quick`](https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/linux.bash),
  [псевдонимы интерфейсов в ip-link](https://man7.org/linux/man-pages/man8/ip-link.8.html).
- Выгрузка плагина (перезапуск Decky, выключение консоли) опускает туннель,
  но переключатель запоминается: после старта VPN поднимается снова.
- Выключение плагина опускает туннель, выключает переключатель и убирает
  значок трея; watchdog при этом не выполняет никаких команд.
- `state` становится `no_response` после 15 с без первого рукопожатия или
  при зависании, обнаруженном по UAPI. Для ядерного интерфейса `wg show`
  или `awg show` проверяется только до первого успешного рукопожатия на
  текущем интерфейсе. Переустановить ключи дальше пытается сам WireGuard.
  [Таймеры WireGuard](https://www.wireguard.com/protocol/)
- Упавший трей перезапускается с паузой 10 с → 10 мин, а не каждые 3 с.

## Нагрузка в простое

Проходы watchdog (3 с) и опросы статуса (4–5 с) не запускают процессов:
интерфейсы — из `/sys/class/net` и UAPI-сокетов `/var/run/{wireguard,amneziawg}`,
режим — из файлов сессий logind `/run/systemd/sessions`, рукопожатие и
счётчики — из UAPI-сокета (ответ моложе 2 с используется повторно), сеть — из
`/proc/net/route`, сон — по двум системным часам. Процессы (`awg-quick` и т. п.) запускаются только при
подключении и отключении. Это важно ещё и потому, что Decky Loader следит за
каталогом плагинов через inotify и в отладочном режиме пишет в журнал каждое
открытие файла: раньше `bin/wg` и `bin/awg` давали около 110 тысяч строк в
сутки.

## Правила VPN

AmneziaWG определяется по ключам в `AWG_KEYS` (`decky_vpn_core/core.py`):

```text
Jc, Jmin, Jmax,
S1, S2, S3, S4,
H1, H2, H3, H4,
I1, I2, I3, I4, I5,
AdvancedSecurity, HeaderProtectionKey, ContentPaddingAddition,
RekeyAfterTime, RekeyTimeout, RejectAfterTime, KeepaliveTimeout,
MaxHandshakeAttempts, RandomTrailers, DisableCookies
```

Если в конфиге есть хотя бы один такой ключ, используется `awg-quick`. Если нет,
используется `wg-quick`.

При импорте `vpn://` плагин извлекает вложенный клиентский `.conf` WireGuard
или AmneziaWG и переносит MTU из настроек клиента, если в `.conf` его нет.
Временный профиль для `wg-quick` и `awg-quick` исключает пользовательские
`PreUp`, `PostUp`, `PreDown` и `PostDown`. При подключении плагин сам добавляет
одну команду `PreUp` для назначения метки владения. Для AmneziaWG без явного `MTU` при подключении
применяется 1376, как в настольном клиенте AmneziaVPN для Linux.
[Исходники экспорта AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client/blob/5.1.1.10/client/core/controllers/selfhosted/exportController.cpp),
[значения MTU](https://github.com/amnezia-vpn/amnezia-client/blob/5.1.1.10/client/core/utils/constants/protocolConstants.h).

Конфиги содержат приватные ключи. Нельзя логировать raw config content.
При выборе файла `profile_io.py` открывает его с UID и группами пользователя
рабочего стола. Импорт из файла и распаковка `vpn://` ограничены 256 КиБ.

## Правила стабильности

- Все `up/down/cleanup` операции должны проходить через tunnel lock.
- Плагин удаляет только интерфейсы, которые сам может считать своими.
- Внешние VPN-интерфейсы, например `amn0`, нельзя удалять cleanup-ом.
- Переключение Gaming/Desktop Mode должно debounce-иться.
- Ambiguous mode evidence считается переходным состоянием и пропускается.
- Tray не должен запускать privileged VPN-команды напрямую.
- Settings должны иметь безопасные default-значения.
- Debug log должен быть secret-safe и capped до последних 100 строк.
- Внешние команды должны запускаться через `_run`, чтобы timeout убивал всю
  process group, а не только shell/wrapper.
- IPC-клиенты tray socket должны иметь ограничение по времени чтения/записи и
  размеру запроса.
- Периодический polling не должен запускать новый запрос, пока предыдущий еще
  не завершился.
- Визуальная кастомизация должна начинаться с `src/ui/*` и `assets/tray/*`.

## Определение режима SteamOS

Основной путь — сессии logind: сначала их файлы `/run/systemd/sessions/<id>`
(их же читает sd-login), если по ним не ясно — `loginctl`:

- Gaming Mode: активная user session с `gamescope`.
- Desktop Mode: активная user session с KDE/Plasma.

Fallback - скан `/proc`. Его не удалять без равноценно протестированной замены.

## Settings

Важные ключи:

- `active_config` — выбранный профиль;
- `active_iface` — интерфейс поднятого туннеля плагина;
- `vpn_was_active` — положение переключателя VPN (имя ключа историческое);
- `plugin_enabled` — плагин включён, по умолчанию `true`.

Ключ `desktop_cleanup_enabled` из старых версий больше не читается.

## Тесты

```sh
tests/run_all.sh
```

Прогоняет всё: бэкенд и состав поставки (`unittest`), типы фронтенда
(`tsc --noEmit`) и функции темы (`node --test`). Правила и контракт — в
[`tests/README.md`](../tests/README.md) и [`tests/SPEC.md`](../tests/SPEC.md).
Новый тест достаточно положить в нужную папку, он подхватится сам.

## Сборка установщика

Плагин не копируется в Decky вручную. Выпуск — это один файл-установщик:

```sh
scripts/build-installer.sh
```

1. `tests/run_all.sh` — если что-то упало, сборка останавливается;
2. `pnpm build` → `dist/index.js`;
3. в чистый каталог собираются только файлы рантайма (без `node_modules`,
   `src`, `tests`, `docs`, `bin-paused`, source map);
4. архив и `installer/install.sh` встраиваются в один
   `DeckyVPN-<version>.desktop`;
5. готовый файл проверяется: `desktop-file-validate` и тесты
   `tests/installer/`;
6. файл кладётся в папку, где лежит проект (на уровень выше корня
   проекта), старые версии оттуда удаляются.

Перед выпуском поднимите `version` в `package.json`.

### Выпуск при обновлении AmneziaWG

[GitHub Actions](../.github/workflows/amnezia-release.yml) раз в сутки
сравнивает числовые теги `vX.Y.Z` двух репозиториев AmneziaWG с версиями
бинарников в основной ветке. `amneziawg-go` и `amneziawg-tools` выпускаются
независимо от приложения AmneziaVPN. Если вышла новая версия компонента,
Actions собирает его из проверенного Git-тега на Ubuntu 22.04, повышает patch
в `package.json` и прогоняет обычную сборку с тестами. Тесты поставки
проверяют, в частности, архитектуру, зависимости ELF и совместимость с glibc.
После успешной сборки workflow записывает обновлённые файлы и тег `vX.Y.Z`,
загружает `.desktop` и `SHA256SUMS` и публикует релиз. Если публикация
прервалась после отправки тега, следующий запуск продолжит этот выпуск.

Ручной запуск **Actions → Release AmneziaWG update** по умолчанию только
собирает проверенный установщик в артефакты. Для публикации есть параметр
`publish`. Для планового запуска workflow должен быть в основной ветке, а
`GITHUB_TOKEN` должен иметь право отправить коммит и тег. Тот же установщик
можно запустить вручную в Desktop Mode.

Gaming Mode и трей используют общие методы `check_updates` и
`install_update` из `decky_vpn_core/updates.py`. Проверка запрашивает
опубликованный выпуск GitHub только по нажатию. В `get_status()` передаётся
найденная версия, поэтому оба меню показывают одно и то же действие.
Установка проверяет SHA-256 файла релиза, безопасно распаковывает архив и
передаёт установку отдельной службе `decky-vpn-update`, чтобы она продолжилась
при перезапуске Decky Loader. Журнал установки из плагина доступен через
`journalctl -u decky-vpn-update.service`.

## Установка в Decky

Двойной щелчок по `DeckyVPN-<version>.desktop` (лежит рядом с папкой
проекта) в Desktop Mode. Этот же файл можно передать другому владельцу
Steam Deck с Decky Loader.

Установщик показывает, что будет сделано (установка, обновление или
переустановка), спрашивает заданный пользователем пароль администратора,
проверяет бинарники, останавливает `plugin_loader` и заменяет каталог
плагина целиком. Если запуск Decky Loader с новой версией не удался,
установщик возвращает прежний каталог. Профили и настройки хранятся
отдельно в `~/homebrew/data/decky-vpn` и `~/homebrew/settings/decky-vpn`
и сохраняются при замене. Журнал установки: `/tmp/deckyvpn-install-*.log`.

`decky_vpn_core/desktop_launcher.py` устанавливает обычные исполняемые
`.desktop`-файлы в меню приложений и на рабочий стол из `xdg-user-dir DESKTOP`.
Ручной установщик вызывает этот скрипт в пользовательской фазе, а обновление
из плагина запускает его с полномочиями пользователя рабочего стола.
При отключении плагина сокет бэкенда остаётся доступен, поэтому ярлык
возвращает значок в трей с тем же профилем.

Decky загружает `main.py`, `dist/index.js` и берёт версию из `package.json`.
Флаг `root` нужен для настройки туннелей и маршрутов, а `api_version: 1` —
для экземпляра `Plugin` и вызовов из `@decky/api`. GitHub Release с этим
установщиком и каталог Decky Store имеют разные способы публикации.
[Шаблон плагина](https://github.com/SteamDeckHomebrew/decky-plugin-template),
[загрузка бэкенда Decky](https://github.com/SteamDeckHomebrew/decky-loader/blob/main/backend/decky_loader/plugin/sandboxed_plugin.py),
[каталог Decky Store](https://github.com/SteamDeckHomebrew/decky-plugin-database).

## Проверка после установки

Service и процессы:

```sh
systemctl is-active plugin_loader.service
ps -eo pid,ppid,stat,cmd | grep -E "PluginLoader|Decky Loader|decky-vpn|tray_agent" | grep -v grep
```

Сетевое состояние:

```sh
ip -brief addr | grep -E '(^amn|amnezia|wg|tun)' || true
ip rule show
```

Ожидаемое состояние, когда VPN плагина выключен:

- `decky-vpn` запущен под текущим Decky Loader.
- Plugin-owned интерфейс не активен.
- Внешний AmneziaVPN интерфейс вроде `amn0` может существовать и должен быть
  оставлен в покое.
- `ip rule` обычно содержит только `local`, `main`, `default`, если другой VPN
  сам не добавил правила.

Tray socket:

```sh
python3 - <<'PY'
import json, socket
path = "/run/decky-vpn/tray.sock"
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect(path)
s.sendall(json.dumps({"action": "status"}).encode() + b"\n")
print(s.recv(8192).decode())
s.close()
PY
```

## Логи

Decky service log:

```sh
journalctl -u plugin_loader.service --no-pager -n 200
```

Plugin debug log:

```sh
tail -n 100 /home/deck/homebrew/data/decky-vpn/debug.log
```

## Дизайн и кастомизация

Контракт для дизайнера лежит в `docs/DESIGN.md`.

Для визуальных изменений сначала использовать:

- `src/ui/theme.ts`
- `src/ui/copy.ts`
- `src/ui/components.tsx`
- `assets/tray/*.svg`

Для purely visual задач не трогать:

- `decky_vpn_core/*`
- `main.py`
- `bin/*`

## Следующие безопасные рефакторы

- Вынести command/tool execution из `core.py` в `decky_vpn_core/commands.py`.
- Вынести interface discovery/teardown из `core.py` в
  `decky_vpn_core/networking.py`.
- Вынести mode detection из `core.py` в `decky_vpn_core/mode.py`.
- Вынести pure config parsing/normalization после тестов на native Amnezia
  `vpn://`, AWG `.conf`, WG `.conf`.

Каждый split должен быть механическим и проходить сборку/проверки выше.
