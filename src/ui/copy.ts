// src/ui/copy.ts
// Русские тексты интерфейса decky-vpn
// Все строки вынесены сюда — не разбросаны по компонентам.
// Тексты трея Desktop Mode живут в tray_agent.py (трей написан на Python).

export const COPY = {

  // ─── Название ─────────────────────────────────────────────────────────────
  pluginName: 'DECKY VPN',

  update: {
    title: 'Обновление Decky VPN',
    check: 'Проверить обновления',
    checking: 'Проверяем обновления…',
    installing: 'Обновление…',
    install: (version: string) => `Обновить до ${version}`,
    confirm: 'Обновить',
    confirmMessage: (version: string) => `Установить Decky VPN ${version}? Decky Loader перезапустится.`,
    cancel: 'Отмена',
    current: 'Новый выпуск не найден.',
    started: 'Установка запущена. Decky Loader перезапустится.',
    error: 'Не удалось выполнить обновление.',
    retry: 'Установка не завершилась. Попробуйте ещё раз.',
  },

  // ─── Переключатель VPN ────────────────────────────────────────────────────
  vpn: {
    label: 'VPN',
  },

  // ─── Статус: крупное слово ────────────────────────────────────────────────
  status: {
    loading:       'ЗАГРУЗКА',
    connected:     'ПОДКЛЮЧЕНО',
    connecting:    'ПОДКЛЮЧЕНИЕ',
    disconnecting: 'ОТКЛЮЧЕНИЕ',
    switching:     'СМЕНА ПРОФИЛЯ',
    reconnecting:  'ПЕРЕПОДКЛЮЧЕНИЕ',
    noResponse:    'НЕТ ОТВЕТА',
    off:           'ОТКЛЮЧЕНО',
    blocked:       'ДРУГОЙ VPN',
    disabled:      'ПЛАГИН ВЫКЛЮЧЕН',
    noProfiles:    'НЕТ ПРОФИЛЕЙ',
    toolsMissing:  'УТИЛИТЫ ОТСУТСТВУЮТ',
  },

  // ─── Статус: строка под ним ───────────────────────────────────────────────
  detail: {
    profile:      (p: string) => `Профиль: ${p}`,
    reconnecting: 'Связь пропала — подключаюсь снова',
    noResponse:   (p: string) => p
      ? `Сервер «${p}» не отвечает. Проверьте интернет или выберите другой профиль`
      : 'Сервер не отвечает. Проверьте интернет или выберите другой профиль',
    blocked:      (ifaces: string) => ifaces
      ? `Работает другой VPN (${ifaces}). Выключите его, чтобы подключиться`
      : 'Работает другой VPN. Выключите его, чтобы подключиться',
    disabled:     'Включите VPN — плагин включится сам',
    noProfiles:   'Добавьте профиль кнопкой ниже',
    toolsMissing: 'Переустановите плагин',
  },

  // ─── Профили ──────────────────────────────────────────────────────────────
  profiles: {
    sectionLabel: 'Профили',

    connected:    'Подключён',
    connecting:   'Подключение...',
    reconnecting: 'Переподключение...',
    noResponse:   'Сервер не отвечает',
    selected:     'Выбран',
    tapToSelect:  'Нажмите, чтобы выбрать',
    tapToSwitch:  'Нажмите, чтобы переключиться',

    loading:   'Загрузка...',
  },

  // ─── Добавление профиля ───────────────────────────────────────────────────
  import: {
    button:  'Добавить профиль',
    formats: 'Файл .conf (WireGuard, AmneziaWG) или vpn://',
  },

  // ─── Меню профиля (⋮ или ☰ на геймпаде) ───────────────────────────────────
  profileMenu: {
    delete: 'Удалить профиль',
    open:   'Меню профиля',   // подсказка кнопки ☰ в нижней панели геймпада
  },

  // ─── Удаление ─────────────────────────────────────────────────────────────
  deleteConfirm: {
    title:         'Удалить профиль?',
    body:          (name: string) => `«${name}» будет удалён без возможности восстановления.`,
    activeWarning: 'VPN будет отключён перед удалением.',
    confirm:       'Удалить',
    cancel:        'Отмена',
  },

  // ─── Плагин ───────────────────────────────────────────────────────────────
  plugin: {
    sectionLabel: 'Плагин',
    label:        'Decky VPN',
    descOn:       'Включён. В Desktop Mode — значок в трее',
    descOff:      'Выключен: VPN и фоновая работа остановлены',
    themeLabel:   'Оформление',
    themes:       { eva02: 'EVA-02', system: 'Система' },
  },

  // ─── Toast-уведомления ────────────────────────────────────────────────────
  toasts: {
    connected:       { title: 'VPN подключён',          body: (p: string) => `Профиль: ${p}` },
    disconnected:    { title: 'VPN отключён',            body: '' },
    connectError:    { title: 'Не удалось подключить VPN', body: 'Проверьте интернет и профиль' },
    disconnectError: { title: 'Не удалось отключить VPN',  body: 'Попробуйте ещё раз' },
    switchRestored:  { title: (p: string) => `«${p}» не подключился`, body: (back: string) => `VPN работает через «${back}»` },
    imported:        { title: 'Профиль добавлен',        body: (n: string) => `«${n}»` },
    updated:         { title: 'Профиль обновлён',        body: (n: string) => `«${n}» заменён новым файлом` },
    importError:     { title: 'Не удалось добавить профиль', body: 'Нужен файл .conf или ссылка vpn://' },
    deleted:         { title: 'Профиль удалён',          body: (n: string) => `«${n}» удалён` },
    deleteError:     { title: 'Не удалось удалить профиль', body: 'Попробуйте ещё раз' },
    pluginEnabled:   { title: 'Плагин включён',          body: '' },
    pluginDisabled:  { title: 'Плагин выключен',         body: 'VPN и фоновая работа остановлены' },
    settingsError:   { title: 'Не удалось сохранить',    body: 'Попробуйте ещё раз' },
  },

  // ─── Overlay-индикатор ────────────────────────────────────────────────────
  overlay: {
    label:   'VPN',
    tooltip: (profile: string) => `VPN · ${profile}`,
  },

  // ─── Символы ─────────────────────────────────────────────────────────────
  // Используются в glyphActive / glyphSelected / glyphIdle (см. theme.ts).
  // Дублируются здесь для удобства UX-writer.
  glyphs: {
    activeTunnel: '▶',
    selected:     '●',
    idle:         '○',
    wg:           'WG',
    awg:          'AWG',
    menuButton:   '⋮',
    dropdown:     '▾',
    importArrow:  '+',
    warning:      '⚠',
    check:        '✓',
  },

} as const;
