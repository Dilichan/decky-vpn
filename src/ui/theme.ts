// src/ui/theme.ts
// Дизайн-токены для decky-vpn
// Две темы: EVA-02 (по умолчанию) и System (чистая тёмная)

export type ThemeVariant = 'eva02' | 'system';

// ─── EVA-02 ──────────────────────────────────────────────────────────────────
// Палитра: тёмный красно-чёрный фон, крапово-красный #BE1B26 (EVA-02),
//          оранжевый акцент #E86410 (детали EVA-02).
// Форма: прямоугольная (без border-radius), угловые L-скобки.
// Шрифт: Share Tech Mono — NERV-терминал.
export const EVA02 = {

  // ─── Фоны ────────────────────────────────────────────────────────────────
  bg:            '#0C0607',   // фон панели
  surface:       '#150B0B',   // фон строк, карточек
  surfaceHover:  '#1D0F0F',   // hover
  surfaceActive: '#220E0E',   // pressed

  // ─── Границы ─────────────────────────────────────────────────────────────
  border:        '#2D1515',   // обычная граница
  borderLight:   '#1A0B0B',   // тонкий разделитель
  borderActive:  '#BE1B26',   // активная / focus
  borderAccent:  '#E86410',   // вторичный акцент (правый верхний угол при ON)

  // ─── Основные цвета ───────────────────────────────────────────────────────
  primary:       '#BE1B26',   // EVA-02 красный: toggle ON, connected, selected border
  primaryDim:    '#7A1018',   // приглушённый primary
  accent:        '#E86410',   // оранжевый: selected profile, active tunnel border
  accentDim:     '#9A420A',   // приглушённый accent

  // ─── Состояния VPN ────────────────────────────────────────────────────────
  connected:         '#BE1B26',
  connectedGlow:     'rgba(190,27,38,0.45)',
  disconnected:      '#3D2020',
  connecting:        '#E86410',
  connectingGlow:    'rgba(232,100,16,0.45)',
  error:             '#FF3535',
  errorGlow:         'rgba(255,53,53,0.45)',
  warning:           '#FFAA3A',   // внешний VPN, missing tools
  warningGlow:       'rgba(255,170,58,0.35)',
  disabled:          '#1E0E0E',   // фон при plugin disabled

  // ─── Текст ────────────────────────────────────────────────────────────────
  textPrimary:   '#EDD8D8',   // основной
  textSecondary: '#907070',   // label, description
  textMuted:     '#5A3838',   // hint, placeholder, section header
  textAccent:    '#E86410',   // акцентный (имя активного профиля и т.д.)
  textError:     '#FF3535',
  textWarning:   '#FFAA3A',
  textDisabled:  '#4A2828',

  // ─── Toggle ──────────────────────────────────────────────────────────────
  // Форма: прямоугольная (width:42px, height:22px, border-radius:0)
  toggleOnBg:       '#BE1B26',
  toggleOnBorder:   '#D02030',
  toggleOnKnob:     '#EDD8D8',
  toggleOffBg:      '#2D1515',
  toggleOffBorder:  '#3D2020',
  toggleOffKnob:    '#5A3838',
  toggleDisBg:      '#1E0E0E',
  toggleDisKnob:    '#3A2020',
  toggleW:          42,    // px
  toggleH:          22,    // px

  // ─── Badges WG / AWG ─────────────────────────────────────────────────────
  wgBg:      '#0E1A33',
  wgText:    '#6A9FE0',
  wgBorder:  '#1A2D55',
  awgBg:     '#330E0E',
  awgText:   '#E86410',
  awgBorder: '#5A1A0A',

  // ─── Строки профилей: иконка-состояние ───────────────────────────────────
  glyphActive:   '▶',   // активный туннель (цвет: primary)
  glyphSelected: '●',   // выбранный профиль (цвет: accent)
  glyphIdle:     '○',   // обычный профиль (цвет: textMuted)
  glyphMenu:     '⋮',

  // ─── Индикатор статуса (ромб: transform rotate(45deg)) ───────────────────
  statusConnBg:   '#BE1B26',
  statusConnGlow: 'rgba(190,27,38,0.6)',
  statusDiscBg:   '#3D2020',
  statusBusyBg:   '#E86410',
  statusBusyGlow: 'rgba(232,100,16,0.6)',
  statusErrBg:    '#FF3535',
  statusWarnBg:   '#FFAA3A',
  statusDisBg:    '#2A1515',
  statusDotSize:  8,    // px (квадрат со скруглением = rotate 45deg)

  // ─── Overlay-индикатор над игрой ─────────────────────────────────────────
  overlayBg:        'rgba(190,27,38,0.85)',
  overlayBorder:    '#E86410',
  overlayText:      '#EDD8D8',
  overlayGlow:      'rgba(190,27,38,0.5)',
  overlayPaddingV:  4,     // px
  overlayPaddingH:  7,     // px
  overlayBottom:    12,    // px от нижнего края
  overlayRight:     12,    // px от правого края

  // ─── Декоративные L-скобки в углах ───────────────────────────────────────
  // top-left: primary (crimson); bottom-right: borderLight (dim)
  cornerPrimaryColor: '#BE1B26',
  cornerDimColor:     '#2D1515',
  cornerSize:         16,   // px — длина полки L
  cornerWidth:        2,    // px — толщина

  // ─── Типографика ─────────────────────────────────────────────────────────
  // Дизайнер выбрал Share Tech Mono, но в нём только латиница — русский UI
  // рисовался бы двумя шрифтами в одной строке. Noto Sans Mono и DejaVu Sans
  // Mono есть в каждом SteamOS и покрывают кириллицу целиком.
  fontUI:   '"Noto Sans Mono", "DejaVu Sans Mono", monospace',
  fontMono: '"Noto Sans Mono", "DejaVu Sans Mono", monospace',

  fontSizeLg:  14,   // основные label (VPN toggle title, profile name)
  fontSizeMd:  12,   // вторичные label (settings label)
  fontSizeSm:  10,   // description, status text
  fontSizeXs:  8,    // section header, badges, hints
  letterSpacingSection: '3px',
  letterSpacingStatus:  '2px',

  // ─── Spacing ─────────────────────────────────────────────────────────────
  rowPaddingV:  7,    // padding-top / bottom строки
  rowPaddingH:  14,   // padding-left / right строки
  sectionGap:   4,    // padding-bottom до первой строки секции

  // ─── Радиусы (угловой NERV-стиль — минимальные) ──────────────────────────
  radiusXs: 0,
  radiusSm: 1,
  radiusMd: 2,

  // ─── Иконки ──────────────────────────────────────────────────────────────
  iconSm:   12,
  iconMd:   13,
  iconLg:   18,

  // ─── SVG-путь щита (для shield icon, overlay icon, tray icon) ────────────
  shieldPath: 'M11 2L3 5.5V12c0 4.2 3.3 7.8 8 8.5 4.7-.7 8-4.3 8-8.5V5.5L11 2z',

  // ─── Scan-lines (CSS background-image для панели) ─────────────────────────
  // Применять как дополнительный слой в background:
  // repeating-linear-gradient(to bottom, transparent 0, transparent 2px, rgba(0,0,0,.06) 2px, rgba(0,0,0,.06) 3px)
  scanLineDark:  'rgba(0,0,0,0.06)',
  scanLineStep:  3,   // px, период scan-line

} as const;


// ─── SYSTEM ──────────────────────────────────────────────────────────────────
// Чистая тёмная тема в стиле Steam Deck / Decky Loader
export const SYSTEM = {

  bg:            '#1C1C1C',
  surface:       '#262626',
  surfaceHover:  '#303030',
  surfaceActive: '#383838',

  border:        '#333333',
  borderLight:   '#2A2A2A',
  borderActive:  '#1A9FFF',
  borderAccent:  '#1A9FFF',

  primary:       '#1A9FFF',
  primaryDim:    '#0F6DB5',
  accent:        '#1A9FFF',
  accentDim:     '#0F6DB5',

  connected:         '#3DBA71',
  connectedGlow:     'rgba(61,186,113,0.35)',
  disconnected:      '#5A5A5A',
  connecting:        '#E8A020',
  connectingGlow:    'rgba(232,160,32,0.35)',
  error:             '#E83520',
  errorGlow:         'rgba(232,53,32,0.35)',
  warning:           '#E8A020',
  warningGlow:       'rgba(232,160,32,0.35)',
  disabled:          '#282828',

  textPrimary:   '#EFEFEF',
  textSecondary: '#909090',
  textMuted:     '#606060',
  textAccent:    '#1A9FFF',
  textError:     '#E83520',
  textWarning:   '#E8A020',
  textDisabled:  '#505050',

  // Toggle — форма: pill (border-radius: 12px)
  toggleOnBg:       '#3DBA71',
  toggleOnBorder:   '#2E9058',
  toggleOnKnob:     '#FFFFFF',
  toggleOffBg:      '#383838',
  toggleOffBorder:  '#484848',
  toggleOffKnob:    '#808080',
  toggleDisBg:      '#2A2A2A',
  toggleDisKnob:    '#484848',
  toggleW:          44,
  toggleH:          24,

  wgBg:      '#0E1A33',
  wgText:    '#6A9FE0',
  wgBorder:  '#1A2D55',
  awgBg:     '#0E2A1A',
  awgText:   '#3DBA71',
  awgBorder: '#1A4530',

  glyphActive:   '●',
  glyphSelected: '●',
  glyphIdle:     '○',
  glyphMenu:     '⋮',

  // Индикатор статуса — круг (border-radius: 50%)
  statusConnBg:   '#3DBA71',
  statusConnGlow: 'rgba(61,186,113,0.5)',
  statusDiscBg:   '#5A5A5A',
  statusBusyBg:   '#E8A020',
  statusBusyGlow: 'rgba(232,160,32,0.5)',
  statusErrBg:    '#E83520',
  statusWarnBg:   '#E8A020',
  statusDisBg:    '#3A3A3A',
  statusDotSize:  8,

  overlayBg:        'rgba(61,186,113,0.90)',
  overlayBorder:    'rgba(255,255,255,0.2)',
  overlayText:      '#FFFFFF',
  overlayGlow:      'rgba(61,186,113,0.4)',
  overlayPaddingV:  5,
  overlayPaddingH:  8,
  overlayBottom:    14,
  overlayRight:     14,

  // Нет угловых L-скобок в System теме
  cornerPrimaryColor: 'transparent',
  cornerDimColor:     'transparent',
  cornerSize:         0,
  cornerWidth:        0,

  fontUI:   'system-ui, -apple-system, sans-serif',
  fontMono: '"SF Mono", "Fira Mono", "Courier New", monospace',

  fontSizeLg:  14,
  fontSizeMd:  13,
  fontSizeSm:  11,
  fontSizeXs:  10,
  letterSpacingSection: '1px',
  letterSpacingStatus:  '0',

  rowPaddingV:  9,
  rowPaddingH:  14,
  sectionGap:   5,

  radiusXs: 3,
  radiusSm: 4,
  radiusMd: 6,

  iconSm:   12,
  iconMd:   16,
  iconLg:   20,

  shieldPath: 'M11 2L3 5.5V12c0 4.2 3.3 7.8 8 8.5 4.7-.7 8-4.3 8-8.5V5.5L11 2z',

  scanLineDark: 'transparent',
  scanLineStep: 0,

} as const;


// ─── Экспорт ──────────────────────────────────────────────────────────────────
export const DEFAULT_THEME: ThemeVariant = 'eva02';

export const THEMES = {
  eva02:  EVA02,
  system: SYSTEM,
} as const;

/** Возвращает токены активной темы. */
export function getTheme(variant: ThemeVariant = DEFAULT_THEME) {
  return THEMES[variant];
}
