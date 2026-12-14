// src/ui/view.ts
// Что показывает панель для ответа get_status: чистые функции без React,
// чтобы их можно было проверить тестами (tests/SPEC.md §13).

import { COPY } from "./copy";
import type { StatusState } from "./styles";

/** Сводное состояние из бэкенда (get_status → state). */
export type BackendState =
  | "disabled" | "no_profiles" | "off" | "connecting" | "connected"
  | "no_response" | "reconnecting" | "blocked";

export type UpdateStatus = { version: string | null; phase: "checking" | "installing" | null; failed?: boolean };

export interface VpnStatus {
  connected: boolean;
  active_config: string | null;
  active_ifaces: string[];
  external_ifaces?: string[];
  has_wg: boolean;
  has_awg: boolean;
  plugin_enabled?: boolean;
  vpn_on?: boolean;
  profile?: string | null;
  state?: BackendState;
  update?: UpdateStatus;
}

/** Действие, которое сейчас выполняется из панели. */
export type Busy = "on" | "off" | "switch" | null;

export interface StatusView {
  indicator: StatusState;  // цвет ромба/круга и заголовка
  title: string;           // крупное слово статуса
  detail: string;          // строка под ним
  toggleOn: boolean;       // положение переключателя VPN
  toggleEnabled: boolean;
}

const TUNNEL_STATES: readonly BackendState[] = ["connecting", "connected", "no_response", "reconnecting"];

/** Имя профиля для человека: имя файла без `.conf`. */
export const profileLabel = (name: string | null | undefined): string => {
  if (!name) return "";
  return name.toLowerCase().endsWith(".conf") ? name.slice(0, -5) : name;
};

/** Состояние из ответа; для старого бэкенда без `state` — по `connected`. */
export const backendState = (status: VpnStatus): BackendState => {
  const known: readonly string[] = ["disabled", "no_profiles", "off", "blocked", ...TUNNEL_STATES];
  if (status.state && known.includes(status.state)) return status.state;
  return status.connected ? "connected" : "off";
};

/** Туннель плагина поднят или поднимается (переключатель VPN включён). */
export const isTunnelState = (state: BackendState): boolean => TUNNEL_STATES.includes(state);

export function describeStatus(status: VpnStatus | null, busy: Busy): StatusView {
  if (!status) {
    return { indicator: "disconnected", title: COPY.status.loading, detail: "", toggleOn: false, toggleEnabled: false };
  }
  const state = backendState(status);
  const name = profileLabel(status.profile ?? status.active_config);

  if (busy) {
    const title = busy === "on" ? COPY.status.connecting
      : busy === "switch" ? COPY.status.switching
      : COPY.status.disconnecting;
    return { indicator: "busy", title, detail: name, toggleOn: busy !== "off", toggleEnabled: false };
  }

  const on = (indicator: StatusState, title: string, detail: string): StatusView =>
    ({ indicator, title, detail, toggleOn: true, toggleEnabled: true });
  const off = (indicator: StatusState, title: string, detail: string, toggleEnabled = true): StatusView =>
    ({ indicator, title, detail, toggleOn: false, toggleEnabled });

  switch (state) {
    case "connected":    return on("connected", COPY.status.connected, name);
    case "connecting":   return on("busy", COPY.status.connecting, name);
    case "reconnecting": return on("busy", COPY.status.reconnecting, COPY.detail.reconnecting);
    case "no_response":  return on("error", COPY.status.noResponse, COPY.detail.noResponse(name));
    case "blocked":
      return off("warning", COPY.status.blocked, COPY.detail.blocked((status.external_ifaces ?? []).join(", ")), false);
    case "no_profiles":  return off("disconnected", COPY.status.noProfiles, COPY.detail.noProfiles, false);
    case "disabled":     return off("disabled", COPY.status.disabled, COPY.detail.disabled);
    default:             return off("disconnected", COPY.status.off, name ? COPY.detail.profile(name) : "");
  }
}

/** Подпись под строкой профиля в списке. */
export function profileHint(name: string, status: VpnStatus | null, busy: Busy): string {
  if (!status) return "";
  const state = backendState(status);
  const selected = (status.profile ?? status.active_config) === name;
  if (selected) {
    if (busy === "on" || busy === "switch") return COPY.profiles.connecting;
    switch (state) {
      case "connected":    return COPY.profiles.connected;
      case "connecting":   return COPY.profiles.connecting;
      case "reconnecting": return COPY.profiles.reconnecting;
      case "no_response":  return COPY.profiles.noResponse;
      default:             return COPY.profiles.selected;
    }
  }
  return isTunnelState(state) ? COPY.profiles.tapToSwitch : COPY.profiles.tapToSelect;
}
