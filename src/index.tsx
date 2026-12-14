import React, { useState, useEffect, useCallback, useRef, FC } from "react";
import {
  PanelSection,
  PanelSectionRow,
  Field,
  ButtonItem,
  DropdownItem,
  ConfirmModal,
  showModal,
  Menu,
  MenuItem,
  showContextMenu,
  Spinner,
  Marquee,
  definePlugin,
} from "@decky/ui";
import {
  callable,
  toaster,
  useQuickAccessVisible,
  openFilePicker,
  routerHook,
} from "@decky/api";

import { ConfigMenuButton, ConfigStateIcon, ShieldIcon, StatusDot, ToggleRow, TypeBadge } from "./ui/components";
import { COPY } from "./ui/copy";
import {
  useTheme,
  setThemeVariant,
  getThemeVariant,
  overlayStyle,
  panelWrapperStyle,
  sectionHeaderStyle,
  cornerStyle,
  scopedCss,
  statusTextColor,
} from "./ui/styles";
import type { ThemeVariant } from "./ui/theme";
import {
  backendState,
  describeStatus,
  isTunnelState,
  profileHint,
  profileLabel,
  type Busy,
  type UpdateStatus,
  type VpnStatus,
} from "./ui/view";

// ── Backend callables ─────────────────────────────────────────────────────────

type Result = { ok: boolean; error?: string; name?: string; replaced?: boolean };
type UpdateResult = { ok: true; update: UpdateStatus } | { ok: false; error?: string };

const listConfigsTyped  = callable<[], { name: string; is_awg: boolean; protocol: string }[]>("list_configs_typed");
const deleteConfig      = callable<[string], Result>("delete_config");
const importConfig      = callable<[string], Result>("import_config_from_path");
const vpnOn             = callable<[string | null], Result>("vpn_on");
const vpnOff            = callable<[], Result>("vpn_off");
const selectProfile     = callable<[string], Result & { switched?: boolean; restored?: string }>("select_profile");
const setActiveConfig   = callable<[string], { ok: boolean }>("set_active_config");
const getImportDir      = callable<[], { ok: boolean; path: string }>("get_import_dir");
const getStatus         = callable<[], VpnStatus>("get_status");
const setPluginEnabled  = callable<[boolean], { ok: boolean; enabled: boolean }>("set_plugin_enabled");
const debugLog          = callable<[string, Record<string, any>?], { ok: boolean }>("debug_log");
const checkUpdates      = callable<[], UpdateResult>("check_updates");
const installUpdate     = callable<[string], UpdateResult>("install_update");

// ── Helpers ───────────────────────────────────────────────────────────────────

const uiLog = (event: string, details: Record<string, any> = {}) => {
  void debugLog(event, details).catch(() => {});
};

const errorText = (e: unknown) => e instanceof Error ? e.message : String(e);

const toastError = (title: string, body: string) =>
  toaster.toast({ title, body, duration: 6000, critical: true });

// ── Shared status bus — VpnPanel публикует, VpnTopBarIndicator подписывается ──

type StatusListener = (s: VpnStatus) => void;
const _statusListeners = new Set<StatusListener>();
let _lastStatus: VpnStatus | null = null;

const publishStatus = (s: VpnStatus) => {
  _lastStatus = s;
  _statusListeners.forEach(fn => fn(s));
};

const useStatusBus = (): VpnStatus | null => {
  const [status, setStatus] = useState<VpnStatus | null>(_lastStatus);
  useEffect(() => {
    _statusListeners.add(setStatus);
    return () => { _statusListeners.delete(setStatus); };
  }, []);
  return status;
};

const basename = (path: string) => path.split(/[\\/]/).pop() ?? path;

// ── Глобальный <style> для подтяжки нативных контролов под тему ────────────────

const ThemeStyle: FC = () => {
  const t = useTheme();
  return <style>{scopedCss(t)}</style>;
};

// ── Overlay-индикатор над игрой ──────────────────────────────────────────────

const VpnTopBarIndicator: FC = () => {
  const isVisible = useQuickAccessVisible();
  const busStatus = useStatusBus();
  const t = useTheme();

  // Поллим сами только когда QAM закрыт — когда открыт, VpnPanel уже поллит и публикует в шину
  useEffect(() => {
    if (isVisible) return;
    let stopped = false;

    const refresh = async () => {
      try {
        const s = await getStatus();
        if (!stopped) publishStatus(s);
      } catch {}
    };

    void refresh();
    const timer = setInterval(refresh, 30000);
    return () => { stopped = true; clearInterval(timer); };
  }, [isVisible]);

  useEffect(() => {
    uiLog("topbar.mount");
    return () => uiLog("topbar.unmount");
  }, []);

  // Значок только когда VPN действительно работает — не засоряем экран в игре
  if (!busStatus || backendState(busStatus) !== "connected") return null;
  const profile = profileLabel(busStatus.active_config);

  return (
    <div title={COPY.overlay.tooltip(profile || COPY.overlay.label)} style={overlayStyle(t)}>
      <ShieldIcon size={t.iconSm} color={t.overlayText} />
      <span>{COPY.overlay.label}</span>
    </div>
  );
};

// ── Заголовок секции ────────────────────────────────────────────────────────

const SectionHeader: FC<{ children: React.ReactNode }> = ({ children }) => {
  const t = useTheme();
  return <div style={sectionHeaderStyle(t)}>{children}</div>;
};

// ── Основная панель ───────────────────────────────────────────────────────────
//
// Пользователь видит только: работает ли VPN и через какой профиль, переключатель
// VPN, список профилей и выключатель плагина. Остальное делает бэкенд сам:
// включение VPN включает плагин, выбор профиля при включённом VPN переключает
// туннель, при другом VPN плагин отходит в сторону, обрывы переподключаются.

const VpnPanel: FC = () => {
  const isVisible = useQuickAccessVisible();
  const t = useTheme();

  const [profiles, setProfiles]       = useState<{ name: string; protocol: string }[]>([]);
  const [loadingProfiles, setLoading] = useState(true);
  const [status, setStatus]           = useState<VpnStatus | null>(_lastStatus);
  const [busy, setBusy]               = useState<Busy>(null);
  const [themeVariant, setThemeVariantState] = useState<ThemeVariant>(getThemeVariant());
  const [updateBusy, setUpdateBusy] = useState(false);
  const updateInFlight = useRef(false);
  const refreshInFlightRef = useRef(false);
  const actionInFlightRef = useRef(false);   // state `busy` lags a render behind a double press

  // ── Загрузка ─────────────────────────────────────────────────────────────────

  const loadProfiles = useCallback(async () => {
    try {
      const typed = await listConfigsTyped();
      setProfiles(typed.map(p => ({ name: p.name, protocol: p.protocol })));
      uiLog("profiles.loaded", { profiles: typed.map(p => p.name) });
    } catch (e) {
      uiLog("profiles.load_error", { error: errorText(e) });
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    if (refreshInFlightRef.current) return;
    refreshInFlightRef.current = true;
    try {
      const s = await getStatus();
      setStatus(s);
      publishStatus(s);
    } catch (e) {
      uiLog("refresh_status.error", { error: errorText(e) });
    } finally {
      refreshInFlightRef.current = false;
    }
  }, []);

  // ── Поллинг — только пока QAM открыт ────────────────────────────────────────

  useEffect(() => {
    uiLog("panel.visibility", { visible: isVisible });
    if (!isVisible) return;
    void loadProfiles();
    void refreshStatus();
    const timer = setInterval(refreshStatus, 4000);
    return () => clearInterval(timer);
  }, [isVisible, loadProfiles, refreshStatus]);

  // Одно действие за раз (Steam может прислать и onActivate, и onClick на одно
  // нажатие); после действия — свежий статус.
  const runAction = useCallback(async (kind: Busy, action: () => Promise<void>) => {
    if (actionInFlightRef.current) return;
    actionInFlightRef.current = true;
    setBusy(kind);
    try {
      await action();
    } catch (e) {
      uiLog("action.exception", { kind, error: errorText(e) });
      toastError(COPY.toasts.connectError.title, errorText(e));
    } finally {
      await refreshStatus();
      setBusy(null);
      actionInFlightRef.current = false;
    }
  }, [refreshStatus]);

  // ── Обработчики ───────────────────────────────────────────────────────────────

  const runUpdate = async (version: string | null) => {
    if (updateInFlight.current) return;
    updateInFlight.current = true;
    setUpdateBusy(true);
    try {
      const response = version ? await installUpdate(version) : await checkUpdates();
      if (!response.ok) {
        toastError(COPY.update.title, response.error ?? COPY.update.error);
        return;
      }
      setStatus(current => current && { ...current, update: response.update });
      if (version || !response.update.version) {
        toaster.toast({ title: COPY.update.title, body: version ? COPY.update.started : COPY.update.current });
      }
    } catch {
      toastError(COPY.update.title, COPY.update.error);
    } finally {
      updateInFlight.current = false;
      setUpdateBusy(false);
    }
  };

  const updateVersion = status?.update?.version ?? null;
  const handleUpdate = () => {
    if (!updateVersion) return void runUpdate(null);
    showModal(
      <ConfirmModal
        strTitle={COPY.update.title}
        strDescription={COPY.update.confirmMessage(updateVersion)}
        strOKButtonText={COPY.update.confirm}
        strCancelButtonText={COPY.update.cancel}
        onOK={() => runUpdate(updateVersion)}
      />
    );
  };

  const handleToggle = useCallback((checked: boolean) => {
    uiLog("toggle.click", { checked, state: status?.state, profile: status?.profile });
    if (checked) {
      void runAction("on", async () => {
        const res = await vpnOn(status?.profile ?? null);
        uiLog("vpn_on.result", { ok: res.ok, name: res.name, error: res.error });
        if (res.ok) {
          toaster.toast({ title: COPY.toasts.connected.title, body: COPY.toasts.connected.body(profileLabel(res.name)), duration: 3000 });
        } else {
          toastError(COPY.toasts.connectError.title, res.error ?? COPY.toasts.connectError.body);
        }
      });
    } else {
      void runAction("off", async () => {
        const res = await vpnOff();
        uiLog("vpn_off.result", { ok: res.ok, error: res.error });
        if (res.ok) {
          toaster.toast({ title: COPY.toasts.disconnected.title, body: COPY.toasts.disconnected.body, duration: 2500 });
        } else {
          toastError(COPY.toasts.disconnectError.title, res.error ?? COPY.toasts.disconnectError.body);
        }
      });
    }
  }, [status, runAction]);

  const handleSelectProfile = useCallback((name: string) => {
    if (actionInFlightRef.current || name === status?.profile) return;
    const switching = !!status && isTunnelState(backendState(status));
    uiLog("select_profile.click", { name, switching });
    void runAction(switching ? "switch" : null, async () => {
      if (!switching) setStatus(prev => prev ? { ...prev, profile: name } : prev);
      const res = await selectProfile(name);
      uiLog("select_profile.result", { name, ok: res.ok, switched: res.switched, restored: res.restored, error: res.error });
      if (res.ok) {
        if (res.switched) {
          toaster.toast({ title: COPY.toasts.connected.title, body: COPY.toasts.connected.body(profileLabel(name)), duration: 3000 });
        }
      } else if (res.restored) {
        toastError(COPY.toasts.switchRestored.title(profileLabel(name)),
          `${COPY.toasts.switchRestored.body(profileLabel(res.restored))}. ${res.error ?? ""}`);
      } else {
        toastError(COPY.toasts.connectError.title, res.error ?? COPY.toasts.connectError.body);
      }
    });
  }, [status, runAction]);

  const handlePluginEnabled = useCallback(async (enabled: boolean) => {
    uiLog("plugin_enabled.click", { enabled });
    try {
      const res = await setPluginEnabled(enabled);
      toaster.toast({
        title: res.enabled ? COPY.toasts.pluginEnabled.title : COPY.toasts.pluginDisabled.title,
        body: res.enabled ? COPY.toasts.pluginEnabled.body : COPY.toasts.pluginDisabled.body,
        duration: 3000,
      });
    } catch (e) {
      toastError(COPY.toasts.settingsError.title, errorText(e));
    } finally {
      await refreshStatus();
    }
  }, [refreshStatus]);

  const handleThemeChange = useCallback((next: ThemeVariant) => {
    uiLog("theme.change", { next, previous: getThemeVariant() });
    setThemeVariant(next);
    setThemeVariantState(next);
  }, []);

  const handleDelete = useCallback(async (name: string) => {
    uiLog("delete.start", { name });
    const res = await deleteConfig(name);   // бэкенд сам отключит VPN этого профиля
    uiLog("delete.result", { name, ok: res.ok, error: res.error });
    if (res.ok) {
      toaster.toast({ title: COPY.toasts.deleted.title, body: COPY.toasts.deleted.body(profileLabel(name)), duration: 2500 });
    } else {
      toastError(COPY.toasts.deleteError.title, res.error ?? COPY.toasts.deleteError.body);
    }
    await loadProfiles();
    await refreshStatus();
  }, [loadProfiles, refreshStatus]);

  const confirmDelete = useCallback((name: string) => {
    const isActive = status?.connected && status.active_config === name;
    showModal(
      <ConfirmModal
        strTitle={COPY.deleteConfirm.title}
        strDescription={`${COPY.deleteConfirm.body(profileLabel(name))}${isActive ? "\n" + COPY.deleteConfirm.activeWarning : ""}`}
        strOKButtonText={COPY.deleteConfirm.confirm}
        strCancelButtonText={COPY.deleteConfirm.cancel}
        bDestructiveWarning
        onOK={() => handleDelete(name)}
      />
    );
  }, [handleDelete, status]);

  // e: клик по «⋮» или нажатие ☰ на геймпаде — нужен только как якорь позиции меню.
  const openProfileMenu = useCallback((name: string, e: Event) => {
    showContextMenu(
      <Menu label={profileLabel(name)} onCancel={() => {}}>
        <MenuItem tone="destructive" onSelected={() => confirmDelete(name)}>
          {COPY.profileMenu.delete}
        </MenuItem>
      </Menu>,
      (e.currentTarget ?? e.target) as EventTarget,
    );
  }, [confirmDelete]);

  const handleImport = useCallback(async () => {
    uiLog("import.click");
    let path: string;
    let startDir = "/home/deck";
    try {
      const dir = await getImportDir();
      if (dir.ok && dir.path) startDir = dir.path;
    } catch {}
    try {
      const picked = await openFilePicker(
        0,             // FileSelectionType.FILE — выбор файла, не папки
        startDir,      // домашняя папка пользователя; можно перейти выше на SD/USB
        true,          // includeFiles
        true,          // includeFolders — нужно для навигации
        undefined,
        undefined,
        false,
        true,
      );
      path = picked.path;
    } catch {
      uiLog("import.cancel");
      return;
    }
    const res = await importConfig(path);
    uiLog("import.result", { fileName: basename(path), ok: res.ok, name: res.name, error: res.error });
    if (res.ok && res.name) {
      const done = res.replaced ? COPY.toasts.updated : COPY.toasts.imported;
      toaster.toast({ title: done.title, body: done.body(profileLabel(res.name)), duration: 3000 });
      // Новый профиль сразу выбран, если VPN не работает; работающий не трогаем.
      if (!status || !isTunnelState(backendState(status))) await setActiveConfig(res.name);
      await loadProfiles();
      await refreshStatus();
    } else {
      toastError(COPY.toasts.importError.title, res.error ?? COPY.toasts.importError.body);
    }
  }, [status, loadProfiles, refreshStatus]);

  // ── Производные ───────────────────────────────────────────────────────────────

  const view          = describeStatus(status, busy);
  const state         = status ? backendState(status) : null;
  const pluginEnabled = status?.plugin_enabled ?? true;
  const selected      = status?.profile ?? null;
  const tunnelName    = status?.connected ? status.active_config : null;
  const hasTools      = status ? (status.has_wg || status.has_awg) : true;
  const detailAccent  = state === "connected" || busy !== null || state === "connecting";
  const updateWaiting = updateBusy || !!status?.update?.phase;
  const updateRow = (
    <PanelSectionRow>
      <ButtonItem
        disabled={!status || updateWaiting}
        description={status?.update?.failed ? COPY.update.retry : undefined}
        onClick={handleUpdate}
        layout="below"
      >
        {updateVersion
          ? (updateWaiting ? COPY.update.installing : COPY.update.install(updateVersion))
          : (updateWaiting ? COPY.update.checking : COPY.update.check)}
      </ButtonItem>
    </PanelSectionRow>
  );

  const themeOptions = [
    { data: "eva02" as ThemeVariant, label: COPY.plugin.themes.eva02 },
    { data: "system" as ThemeVariant, label: COPY.plugin.themes.system },
  ];

  // ── Рендер ────────────────────────────────────────────────────────────────────

  return (
    <div className={pluginEnabled ? "dvpn-root" : "dvpn-root dvpn-off"} style={panelWrapperStyle(t)}>
      <ThemeStyle />
      {t.cornerSize > 0 && <div style={cornerStyle(t, "tl")} />}
      {t.cornerSize > 0 && state === "connected" && <div style={cornerStyle(t, "tr")} />}
      {t.cornerSize > 0 && <div style={cornerStyle(t, "br")} />}

      {/* ── VPN: переключатель и статус ── */}
      <PanelSection>
        {updateVersion && updateRow}
        <PanelSectionRow>
          <ToggleRow
            label={<span style={{ fontSize: t.fontSizeLg, fontWeight: 700 }}>{COPY.vpn.label}</span>}
            checked={view.toggleOn}
            disabled={!view.toggleEnabled}
            onChange={handleToggle}
          />
        </PanelSectionRow>

        <PanelSectionRow>
          <Field
            focusable={false}
            bottomSeparator="none"
            icon={<StatusDot state={view.indicator} />}
            label={
              <span style={{
                fontWeight: 700,
                fontSize: t.fontSizeLg,
                letterSpacing: t.letterSpacingStatus,
                textTransform: "uppercase",
                color: statusTextColor(t, view.indicator),
              }}>
                {view.title}
              </span>
            }
            description={
              view.detail
                ? <Marquee style={{ maxWidth: 220 }}>
                    <span style={{ color: detailAccent ? t.textAccent : statusTextColor(t, view.indicator) }}>
                      {view.detail}
                    </span>
                  </Marquee>
                : undefined
            }
          >
            {busy && <Spinner style={{ width: 20, height: 20 }} />}
          </Field>
        </PanelSectionRow>

        {!hasTools && (
          <PanelSectionRow>
            <Field
              focusable={false}
              bottomSeparator="none"
              label={<span style={{ color: t.textWarning }}>{COPY.status.toolsMissing}</span>}
              description={COPY.detail.toolsMissing}
            />
          </PanelSectionRow>
        )}
      </PanelSection>

      {/* ── ПРОФИЛИ ── */}
      <SectionHeader>{COPY.profiles.sectionLabel}</SectionHeader>
      <PanelSection>
        {loadingProfiles && profiles.length === 0 && (
          <PanelSectionRow>
            <Field focusable={false} bottomSeparator="none" label={COPY.profiles.loading}>
              <Spinner style={{ width: 18, height: 18 }} />
            </Field>
          </PanelSectionRow>
        )}

        {profiles.map(({ name, protocol }) => {
          const isActive   = name === tunnelName;
          const isSelected = name === selected;
          const rowClass = [
            "dvpn-row",
            isActive ? "dvpn-row--active" : isSelected ? "dvpn-row--selected" : "",
          ].filter(Boolean).join(" ");
          return (
            <PanelSectionRow key={name}>
              <Field
                className={rowClass}
                focusable
                highlightOnFocus
                bottomSeparator="none"
                onActivate={() => handleSelectProfile(name)}
                onClick={() => handleSelectProfile(name)}
                onOptionsButton={(e) => openProfileMenu(name, e as unknown as Event)}
                onOptionsActionDescription={COPY.profileMenu.open}
                icon={<ConfigStateIcon active={isActive} selected={isSelected} />}
                label={
                  <span style={{
                    fontWeight: isSelected || isActive ? 600 : 400,
                    fontSize: t.fontSizeLg,
                    color: isActive ? t.textAccent : t.textPrimary,
                  }}>
                    <Marquee style={{ maxWidth: 160 }}>{profileLabel(name)}</Marquee>
                    <TypeBadge protocol={protocol} />
                  </span>
                }
                description={profileHint(name, status, busy)}
              >
                <ConfigMenuButton
                  onClick={(e) => {
                    e.stopPropagation();
                    openProfileMenu(name, e as unknown as MouseEvent);
                  }}
                />
              </Field>
            </PanelSectionRow>
          );
        })}

        <PanelSectionRow>
          <ButtonItem
            label={COPY.import.button}
            description={COPY.import.formats}
            onClick={handleImport}
            disabled={busy !== null}
            layout="below"
          >
            {COPY.glyphs.importArrow}
          </ButtonItem>
        </PanelSectionRow>
      </PanelSection>

      {/* ── ПЛАГИН ── */}
      <SectionHeader>{COPY.plugin.sectionLabel}</SectionHeader>
      <PanelSection>
        <PanelSectionRow>
          <ToggleRow
            label={<span style={{ fontSize: t.fontSizeMd }}>{COPY.plugin.label}</span>}
            description={pluginEnabled ? COPY.plugin.descOn : COPY.plugin.descOff}
            checked={pluginEnabled}
            disabled={!status || busy !== null}
            onChange={handlePluginEnabled}
          />
        </PanelSectionRow>
        <PanelSectionRow>
          <DropdownItem
            label={COPY.plugin.themeLabel}
            rgOptions={themeOptions}
            selectedOption={themeVariant}
            onChange={(opt) => handleThemeChange(opt.data as ThemeVariant)}
            bottomSeparator="none"
          />
        </PanelSectionRow>
        {!updateVersion && updateRow}
      </PanelSection>
    </div>
  );
};

// ── Точка входа плагина ───────────────────────────────────────────────────────

export default definePlugin(() => {
  routerHook.addGlobalComponent("decky-vpn-indicator", VpnTopBarIndicator);
  uiLog("plugin.init", { mode: "globalComponent" });

  return {
    name: "decky-vpn",
    titleView: <span>{COPY.pluginName}</span>,
    content: <VpnPanel />,
    icon: <ShieldIcon />,
    alwaysRender: false,
    onDismount() {
      uiLog("plugin.dismount", { mode: "globalComponent" });
      routerHook.removeGlobalComponent("decky-vpn-indicator");
    },
  };
});
