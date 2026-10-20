import React, { FC, ReactNode, useRef } from "react";
import { Field } from "@decky/ui";

import {
  useTheme,
  useThemeVariant,
  badgeStyle,
  protocolLabel,
  menuButtonStyle,
  rowGlyphStyle,
  statusIndicatorStyle,
  toggleKnobStyle,
  toggleTrackStyle,
  type StatusState,
} from "./styles";

/** Переключатель в стиле темы (только визуал; действие — у ToggleRow). */
export const EvaToggle: FC<{ checked: boolean; disabled?: boolean }> = ({ checked, disabled = false }) => {
  const t = useTheme();
  const variant = useThemeVariant();
  return (
    <div role="switch" aria-checked={checked} aria-disabled={disabled} style={toggleTrackStyle(t, variant, checked, disabled)}>
      <div style={toggleKnobStyle(t, variant, checked, disabled)} />
    </div>
  );
};

// Если Steam пришлёт и onActivate, и onClick на одно нажатие, второе игнорируем.
const DOUBLE_FIRE_GUARD_MS = 300;

/**
 * Строка с переключателем вместо нативного ToggleField: его нельзя надёжно
 * перекрасить (хешированные классы Steam меняются с обновлениями).
 * Field сохраняет штатную навигацию геймпадом и подсветку фокуса.
 */
export const ToggleRow: FC<{
  label: ReactNode;
  description?: ReactNode;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}> = ({ label, description, checked, disabled = false, onChange }) => {
  const lastFireRef = useRef(0);
  const fire = () => {
    if (disabled) return;
    const now = Date.now();
    if (now - lastFireRef.current < DOUBLE_FIRE_GUARD_MS) return;
    lastFireRef.current = now;
    onChange(!checked);
  };
  return (
    <Field
      label={label}
      description={description}
      focusable
      highlightOnFocus
      disabled={disabled}
      onActivate={fire}
      onClick={fire}
      childrenContainerWidth="min"
      bottomSeparator="none"
    >
      <EvaToggle checked={checked} disabled={disabled} />
    </Field>
  );
};

/** Индикатор статуса VPN (ромб в EVA, круг в System). */
export const StatusDot: FC<{ state: StatusState }> = ({ state }) => {
  const t = useTheme();
  const variant = useThemeVariant();
  return <div style={statusIndicatorStyle(t, variant, state)} />;
};

/** Иконка-щит. Путь берётся из активной темы. */
export const ShieldIcon: FC<{ size?: number; color?: string }> = ({ size, color }) => {
  const t = useTheme();
  return (
    <svg
      viewBox="0 0 22 22"
      fill={color ?? "currentColor"}
      width={size ?? t.iconMd}
      height={size ?? t.iconMd}
      aria-hidden="true"
      style={{ display: "block" }}
    >
      <path d={t.shieldPath} />
    </svg>
  );
};

/** Badge протокола (WG / AWG / HY2 / SB). */
export const TypeBadge: FC<{ protocol: string }> = ({ protocol }) => {
  const t = useTheme();
  return (
    <span style={badgeStyle(t, protocol)}>
      {protocolLabel(protocol)}
    </span>
  );
};

/** Иконка-состояние строки профиля. */
export const ConfigStateIcon: FC<{ active: boolean; selected: boolean }> = ({ active, selected }) => {
  const t = useTheme();
  const kind = active ? "active" : selected ? "selected" : "idle";
  const glyph = active ? t.glyphActive : selected ? t.glyphSelected : t.glyphIdle;
  return <div style={rowGlyphStyle(t, kind)}>{glyph}</div>;
};

/** Кнопка контекстного меню профиля. */
export const ConfigMenuButton: FC<{ onClick: (event: React.MouseEvent<HTMLDivElement>) => void }> = ({ onClick }) => {
  const t = useTheme();
  return (
    <div
      onClick={onClick}
      style={menuButtonStyle(t)}
      onMouseEnter={(e) => (e.currentTarget.style.opacity = "1")}
      onMouseLeave={(e) => (e.currentTarget.style.opacity = "0.7")}
    >
      {t.glyphMenu}
    </div>
  );
};
