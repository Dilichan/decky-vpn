// src/ui/styles.ts
// Рантайм активной темы + theme-aware билдеры стилей.
// Токены приходят из theme.ts (EVA02 / SYSTEM), здесь — их применение к UI.

import type { CSSProperties } from "react";
import { useState, useEffect } from "react";
import { THEMES, DEFAULT_THEME, type ThemeVariant } from "./theme";

export type Theme = (typeof THEMES)[ThemeVariant];

// ── Рантайм выбора темы (persist в localStorage, без бэкенда) ──────────────────

const STORAGE_KEY = "decky-vpn-theme";

const readStored = (): ThemeVariant => {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "eva02" || v === "system") return v;
  } catch { /* localStorage недоступен — используем дефолт */ }
  return DEFAULT_THEME;
};

let _variant: ThemeVariant = readStored();
const _listeners = new Set<(v: ThemeVariant) => void>();

export const getThemeVariant = (): ThemeVariant => _variant;

export const setThemeVariant = (v: ThemeVariant) => {
  _variant = v;
  try { localStorage.setItem(STORAGE_KEY, v); } catch { /* ignore */ }
  _listeners.forEach((fn) => fn(v));
};

/** Хук: текущий вариант темы, ре-рендер при переключении. */
export const useThemeVariant = (): ThemeVariant => {
  const [v, setV] = useState(_variant);
  useEffect(() => {
    _listeners.add(setV);
    return () => { _listeners.delete(setV); };
  }, []);
  return v;
};

/** Хук: токены активной темы. */
export const useTheme = (): Theme => THEMES[useThemeVariant()];

// ── Билдеры стилей ─────────────────────────────────────────────────────────────

export type StatusState =
  | "connected" | "disconnected" | "busy" | "error" | "warning" | "disabled";

const statusColors = (t: Theme, state: StatusState): { bg: string; glow: string } => {
  switch (state) {
    case "connected":    return { bg: t.statusConnBg, glow: t.statusConnGlow };
    case "busy":         return { bg: t.statusBusyBg, glow: t.statusBusyGlow };
    case "error":        return { bg: t.statusErrBg,  glow: t.errorGlow };
    case "warning":      return { bg: t.statusWarnBg, glow: t.warningGlow };
    case "disabled":     return { bg: t.statusDisBg,  glow: "transparent" };
    case "disconnected":
    default:             return { bg: t.statusDiscBg, glow: "transparent" };
  }
};

/** Индикатор статуса: ромб (EVA, rotate 45°) или круг (System). */
export const statusIndicatorStyle = (
  t: Theme,
  variant: ThemeVariant,
  state: StatusState,
): CSSProperties => {
  const { bg, glow } = statusColors(t, state);
  const isDiamond = variant === "eva02";
  return {
    width: t.statusDotSize,
    height: t.statusDotSize,
    flexShrink: 0,
    background: bg,
    borderRadius: isDiamond ? t.radiusSm : "50%",
    transform: isDiamond ? "rotate(45deg)" : undefined,
    boxShadow: glow !== "transparent" ? `0 0 8px ${glow}` : "none",
    transition: "background 0.3s, box-shadow 0.3s",
  };
};

/** Overlay-индикатор поверх игры. */
export const overlayStyle = (t: Theme): CSSProperties => ({
  position: "fixed",
  bottom: t.overlayBottom,
  right: t.overlayRight,
  zIndex: 2147483647,
  display: "flex",
  alignItems: "center",
  gap: 4,
  padding: `${t.overlayPaddingV}px ${t.overlayPaddingH}px`,
  borderRadius: t.radiusMd,
  pointerEvents: "none",
  color: t.overlayText,
  background: t.overlayBg,
  border: `1px solid ${t.overlayBorder}`,
  boxShadow: `0 0 10px ${t.overlayGlow}`,
  fontFamily: t.fontUI,
  fontSize: t.fontSizeSm,
  letterSpacing: t.letterSpacingStatus,
  textTransform: "uppercase",
});

/** Короткая метка протокола для бейджа. switch, а не поиск в объекте:
 *  у литерала есть унаследованные ключи ("constructor", "toString"…). */
export const protocolLabel = (protocol: string): string => {
  switch (protocol) {
    case "awg":      return "AWG";
    case "hysteria": return "HY2";
    case "singbox":  return "SB";
    case "wg":
    default:         return "WG";
  }
};

/** Цвета бейджа по протоколу (берём из токенов активной темы). */
const protocolColors = (t: Theme, protocol: string): { bg: string; fg: string; border: string } => {
  switch (protocol) {
    case "awg":      return { bg: t.awgBg, fg: t.awgText, border: t.awgBorder };
    case "hysteria": return { bg: t.connectedGlow, fg: t.connected, border: t.connected };
    case "singbox":  return { bg: t.connectingGlow, fg: t.accent, border: t.accent };
    case "wg":
    default:         return { bg: t.wgBg, fg: t.wgText, border: t.wgBorder };
  }
};

/** Badge протокола (WG / AWG / HY2 / SB). */
export const badgeStyle = (t: Theme, protocol: string): CSSProperties => {
  const c = protocolColors(t, protocol);
  return {
    fontSize: t.fontSizeXs,
    padding: "1px 5px",
    borderRadius: t.radiusXs,
    fontWeight: 600,
    fontFamily: t.fontMono,
    background: c.bg,
    color: c.fg,
    border: `1px solid ${c.border}`,
    marginLeft: 6,
    verticalAlign: "middle",
    letterSpacing: "1px",
  };
};

/** Иконка-состояние строки профиля. */
export const rowGlyphStyle = (
  t: Theme,
  kind: "active" | "selected" | "idle",
): CSSProperties => ({
  width: t.iconLg,
  textAlign: "center",
  fontSize: t.fontSizeLg,
  lineHeight: `${t.iconLg}px`,
  color: kind === "active" ? t.primary : kind === "selected" ? t.accent : t.textMuted,
});

/** Кнопка «⋮» в строке профиля. */
export const menuButtonStyle = (t: Theme): CSSProperties => ({
  cursor: "pointer",
  padding: "4px 10px",
  borderRadius: t.radiusXs,
  fontSize: 18,
  lineHeight: 1,
  color: t.textSecondary,
  opacity: 0.7,
  userSelect: "none",
});

/** Обёртка панели: фон, шрифт, scan-lines. */
export const panelWrapperStyle = (t: Theme): CSSProperties => ({
  position: "relative",
  background: t.bg,
  backgroundImage:
    t.scanLineStep > 0
      ? `repeating-linear-gradient(to bottom, transparent 0, transparent ${t.scanLineStep - 1}px, ${t.scanLineDark} ${t.scanLineStep - 1}px, ${t.scanLineDark} ${t.scanLineStep}px)`
      : undefined,
  color: t.textPrimary,
  fontFamily: t.fontUI,
});

/** Заголовок секции в NERV-стиле: тонкий разделитель borderLight снизу. */
export const sectionHeaderStyle = (t: Theme): CSSProperties => ({
  fontFamily: t.fontUI,
  fontSize: t.fontSizeXs,
  letterSpacing: t.letterSpacingSection,
  textTransform: "uppercase",
  color: t.textMuted,
  padding: `10px ${t.rowPaddingH}px ${t.sectionGap}px`,
  marginBottom: t.sectionGap,
  borderBottom: `1px solid ${t.borderLight}`,
  fontWeight: 700,
});

/**
 * Угловая L-скоба (только EVA, cornerSize>0).
 * tl — primary, br — dim, tr — borderAccent: появляется, когда VPN включён.
 */
export const cornerStyle = (
  t: Theme,
  pos: "tl" | "br" | "tr",
): CSSProperties => {
  const base: CSSProperties = {
    position: "absolute",
    width: t.cornerSize,
    height: t.cornerSize,
    pointerEvents: "none",
    zIndex: 1,
  };
  const edge = (color: string) => `${t.cornerWidth}px solid ${color}`;
  if (pos === "tl") {
    return { ...base, top: 0, left: 0, borderTop: edge(t.cornerPrimaryColor), borderLeft: edge(t.cornerPrimaryColor) };
  }
  if (pos === "tr") {
    return { ...base, top: 0, right: 0, borderTop: edge(t.borderAccent), borderRight: edge(t.borderAccent) };
  }
  return { ...base, bottom: 0, right: 0, borderBottom: edge(t.cornerDimColor), borderRight: edge(t.cornerDimColor) };
};

/** Цвет текста статуса по состоянию VPN. */
export const statusTextColor = (t: Theme, state: StatusState): string => {
  switch (state) {
    case "connected":    return t.connected;
    case "busy":         return t.connecting;
    case "error":        return t.textError;
    case "warning":      return t.textWarning;
    case "disabled":     return t.textDisabled;
    case "disconnected":
    default:             return t.textSecondary;
  }
};

// ── Кастомный переключатель ────────────────────────────────────────────────────
// EVA-02 — прямоугольник (toggleW×toggleH, radius 0); System — «пилюля».
// Геометрия: дорожка border-box с рамкой 1px, бегунок с отступом 2px внутри.

const TOGGLE_GAP = 2;

export const toggleTrackStyle = (
  t: Theme,
  variant: ThemeVariant,
  checked: boolean,
  disabled: boolean,
): CSSProperties => ({
  position: "relative",
  flexShrink: 0,
  boxSizing: "border-box",
  width: t.toggleW,
  height: t.toggleH,
  borderRadius: variant === "eva02" ? t.radiusXs : t.toggleH / 2,
  background: disabled ? t.toggleDisBg : checked ? t.toggleOnBg : t.toggleOffBg,
  border: `1px solid ${disabled ? t.toggleDisBg : checked ? t.toggleOnBorder : t.toggleOffBorder}`,
  boxShadow: checked && !disabled ? `0 0 8px ${t.connectedGlow}` : "none",
  transition: "background 0.2s, border-color 0.2s, box-shadow 0.2s",
});

export const toggleKnobStyle = (
  t: Theme,
  variant: ThemeVariant,
  checked: boolean,
  disabled: boolean,
): CSSProperties => {
  const inner = t.toggleH - 2;                 // высота внутри рамки
  const size = inner - TOGGLE_GAP * 2;         // сторона бегунка
  const travel = t.toggleW - 2 - size - TOGGLE_GAP * 2;
  return {
    position: "absolute",
    top: TOGGLE_GAP,
    left: TOGGLE_GAP + (checked ? travel : 0),
    width: size,
    height: size,
    borderRadius: variant === "eva02" ? t.radiusXs : "50%",
    background: disabled ? t.toggleDisKnob : checked ? t.toggleOnKnob : t.toggleOffKnob,
    transition: "left 0.2s, background 0.2s",
  };
};

/**
 * Scoped CSS для подтягивания нативных Decky-контролов под тему.
 * Класс-обёртка .dvpn-root; .dvpn-off — плагин выключен.
 * Карточки профилей: .dvpn-row (+ --active / --selected). Фокус геймпада —
 * класс gpfocus, который Steam вешает на сфокусированный элемент.
 */
export const scopedCss = (t: Theme): string => `
.dvpn-root, .dvpn-root * { font-family: ${t.fontUI}; }
.dvpn-root [class*="gamepaddialog_FieldLabel"] { color: ${t.textPrimary}; }
.dvpn-root [class*="gamepaddialog_FieldDescription"] { color: ${t.textSecondary}; font-size: ${t.fontSizeSm}px; }
.dvpn-root.dvpn-off [class*="gamepaddialog_FieldLabel"] { color: ${t.textDisabled}; }

.dvpn-root .dvpn-row {
  position: relative;
  box-sizing: border-box;
  margin: 2px 0;
  padding-top: ${t.rowPaddingV}px;
  padding-bottom: ${t.rowPaddingV}px;
  background: ${t.surface};
  border: 1px solid ${t.border};
  border-radius: ${t.radiusSm}px;
  transition: background 0.15s, border-color 0.15s;
}
.dvpn-root .dvpn-row:hover { background: ${t.surfaceHover}; }
.dvpn-root .dvpn-row:active { background: ${t.surfaceActive}; }
.dvpn-root .dvpn-row--selected { border-left: 2px solid ${t.primary}; }
.dvpn-root .dvpn-row--active { border-left: 2px solid ${t.accent}; }
.dvpn-root .dvpn-row.gpfocus,
.dvpn-root .dvpn-row:focus-within { border-color: ${t.borderActive}; background: ${t.surfaceActive}; }
.dvpn-root.dvpn-off .dvpn-row { background: ${t.disabled}; border-color: ${t.borderLight}; }
.dvpn-root.dvpn-off .dvpn-row--selected { border-left-color: ${t.primaryDim}; }
.dvpn-root.dvpn-off .dvpn-row--active { border-left-color: ${t.accentDim}; }
`;
