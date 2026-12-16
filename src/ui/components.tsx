import React, { FC, ReactNode, useRef } from "react";
import { Field, type FieldProps } from "@decky/ui";

import {
  useTheme,
  useThemeVariant,
  badgeStyle,
  protocolLabel,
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

/** Знак Decky VPN для списка плагинов и оверлея. */
export const VpnIcon: FC<{ size?: number; color?: string }> = ({ size, color }) => {
  const t = useTheme();
  return (
    <svg
      viewBox="0 0 22 22"
      fill="none"
      stroke={color ?? "currentColor"}
      strokeWidth="2.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      width={size ?? t.iconMd}
      height={size ?? t.iconMd}
      aria-hidden="true"
      style={{ display: "block" }}
    >
      <g transform="rotate(-24 11 11)">
        <path d="M8 7.4H6.6a3.6 3.6 0 0 0 0 7.2h4.2a3.6 3.6 0 0 0 3.5-2.8" />
        <path d="M14 14.6h1.4a3.6 3.6 0 0 0 0-7.2h-4.2a3.6 3.6 0 0 0-3.5 2.8" />
      </g>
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
  return (
    <svg viewBox="0 0 20 20" style={rowGlyphStyle(t, kind)} fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
      <circle cx="10" cy="10" r="6.4" />
      {active && <path d="m7.2 10 1.8 1.8 3.8-3.8" strokeLinecap="round" strokeLinejoin="round" />}
      {!active && selected && <circle cx="10" cy="10" r="2.3" fill="currentColor" stroke="none" />}
    </svg>
  );
};

export const ProfileMenuField: FC<Pick<FieldProps, "className" | "description" | "disabled" | "icon" | "label"> & {
  actionDescription: string;
  onOpen: (anchor: HTMLDivElement) => void;
}> = ({ actionDescription, onOpen, ...fieldProps }) => {
  const anchorRef = useRef<HTMLDivElement>(null);
  const lastOpenRef = useRef(0);
  const open = () => {
    if (fieldProps.disabled || !anchorRef.current) return;
    const now = Date.now();
    if (now - lastOpenRef.current < DOUBLE_FIRE_GUARD_MS) return;
    lastOpenRef.current = now;
    onOpen(anchorRef.current);
  };

  return (
    <div ref={anchorRef}>
      <Field
        {...fieldProps}
        focusable
        highlightOnFocus
        bottomSeparator="none"
        onActivate={open}
        onClick={open}
        onOKActionDescription={actionDescription}
      />
    </div>
  );
};

export const ImportIcon: FC = () => (
  <svg viewBox="0 0 18 18" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true" style={{ display: "block", margin: "auto" }}>
    <path d="M9 4v10M4 9h10" />
  </svg>
);
