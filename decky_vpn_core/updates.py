"""Manual releases shared by the Gaming Mode panel and the Desktop tray."""

import asyncio
import base64
import hashlib
import io
import json
import re
import shutil
import ssl
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .core import _DESKTOP_HOME, _PLUGIN_DIR, _STATE_DIR, _debug, _ensure_state_dirs, _run

REPOSITORY = "Dilichan/decky-vpn"
RELEASES = f"https://github.com/{REPOSITORY}/releases"
LATEST_RELEASE = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
MAX_INSTALLER = 16 * 1024 * 1024
MAX_PAYLOAD = 64 * 1024 * 1024
SYSTEM_CA_BUNDLES = (
    Path("/etc/ssl/cert.pem"),                   # SteamOS / Arch
    Path("/etc/ssl/certs/ca-certificates.crt"),  # Debian / Ubuntu
)


@dataclass(frozen=True)
class Release:
    version: str
    url: str
    sha256: str


def _version(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", value):
        raise ValueError("invalid release version")
    return tuple(map(int, value.split(".")))


def _release_from_metadata(installed: str, release: dict) -> Release | None:
    tag = release["tag_name"]
    version = tag.removeprefix("v")
    if release.get("prerelease") or release.get("draft") or _version(version) <= _version(installed):
        return None
    installer = f"DeckyVPN-{version}.desktop"
    for asset in release["assets"]:
        if asset.get("name") == installer and asset.get("state") == "uploaded":
            digest = asset.get("digest") or ""
            if re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                return Release(version, f"{RELEASES}/download/{tag}/{installer}", digest[7:])
    raise ValueError(f"В выпуске {version} нет установщика с контрольной суммой.")


def _github_tls_context() -> ssl.SSLContext:
    # Decky's bundled Python may use OpenSSL defaults that miss the host CA store.
    bundle = next((path for path in SYSTEM_CA_BUNDLES if path.is_file()), None)
    return ssl.create_default_context(cafile=str(bundle) if bundle else None)


def _latest_release() -> Release | None:
    installed = json.loads((_PLUGIN_DIR / "package.json").read_text(encoding="utf-8"))["version"]
    request = Request(LATEST_RELEASE, headers={"Accept": "application/vnd.github+json"})
    try:
        with urlopen(request, timeout=8, context=_github_tls_context()) as response:
            metadata = json.loads(response.read(1024 * 1024))
    except HTTPError as error:
        if error.code == 404:
            error.close()
            return None
        raise
    return _release_from_metadata(installed, metadata)


def _prepare_installer(release: Release, stage: Path):
    with urlopen(release.url, timeout=15, context=_github_tls_context()) as response:
        desktop = response.read(MAX_INSTALLER + 1)
    if len(desktop) > MAX_INSTALLER or hashlib.sha256(desktop).hexdigest() != release.sha256:
        raise ValueError("Installer size or checksum did not match")

    lines = desktop.splitlines()
    script = b"\n".join(line[3:] for line in lines if line.startswith(b"#S ")) + b"\n"
    if not script.startswith(b"#!/usr/bin/env bash\n"):
        raise ValueError("Installer script is missing")
    if f'VERSION="{release.version}"'.encode() not in script.splitlines():
        raise ValueError("Installer script version did not match the release")
    payload = base64.b64decode(b"".join(line[3:] for line in lines if line.startswith(b"#P ")), validate=True)
    if not re.search(rb'^PAYLOAD_SHA256="' + hashlib.sha256(payload).hexdigest().encode() + rb'"$', script, re.M):
        raise ValueError("Payload checksum did not match the installer")

    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        size = 0
        for member in archive:
            parts = PurePosixPath(member.name).parts
            size += member.size
            if (not parts or parts[0] != "decky-vpn" or ".." in parts
                    or not (member.isdir() or member.isfile()) or size > MAX_PAYLOAD):
                raise ValueError("Unexpected file in the installer")
            destination = stage.joinpath(*parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)

    plugin = stage / "decky-vpn"
    manifest = json.loads((plugin / "plugin.json").read_text(encoding="utf-8"))
    package = json.loads((plugin / "package.json").read_text(encoding="utf-8"))
    if (manifest.get("name") != "decky-vpn" or package.get("version") != release.version
            or not (plugin / "main.py").is_file() or not (plugin / "dist/index.js").is_file()):
        raise ValueError("Wrong plugin or version in the installer")
    (stage / "install.sh").write_bytes(script)


def _queue_installer(stage: Path):
    # Decky restarts as part of the installation. Use an independent system
    # service and leave time for the caller to receive the acknowledgement.
    command = [
        "systemd-run", "--unit=decky-vpn-update", "--on-active=2s",
        "--timer-property=AccuracySec=1s", "--collect", "--quiet",
        "/bin/bash", "-c",
        'trap \'rm -rf -- "$1"\' EXIT; /bin/bash "$1/install.sh" --root-phase "$1" "$2" --update-only',
        "decky-vpn-update", str(stage), _DESKTOP_HOME,
    ]
    rc, _, error = _run(command, timeout=8, debug=False)
    if rc != 0:
        raise RuntimeError(error or "systemd did not queue the installer")


class UpdateMixin:
    _update_release: Release | None = None
    _update_stage: Path | None = None
    _update_phase: str | None = None

    def _update_status(self) -> dict:
        stage = self._update_stage
        active = bool(stage and stage.exists())
        return {
            "version": self._update_release.version if self._update_release else None,
            "phase": "installing" if active else self._update_phase,
            "failed": stage is not None and not active,
        }

    async def check_updates(self) -> dict:
        if self._update_status()["phase"]:
            return {"ok": False, "error": "Обновление уже обрабатывается."}
        self._update_phase = "checking"
        self._update_stage = None
        try:
            self._update_release = await asyncio.to_thread(_latest_release)
        except Exception as error:
            _debug("update.check_failed", error=str(error))
            if isinstance(error, URLError) and isinstance(error.reason, ssl.SSLCertVerificationError):
                return {"ok": False, "error": "Не удалось проверить TLS-сертификат GitHub."}
            return {"ok": False, "error": "Не удалось проверить обновления на GitHub."}
        finally:
            self._update_phase = None
        return {"ok": True, "update": self._update_status()}

    async def install_update(self, version: str) -> dict:
        if self._update_status()["phase"]:
            return {"ok": False, "error": "Обновление уже обрабатывается."}
        release = self._update_release
        if not release or release.version != version:
            return {"ok": False, "error": "Выпуск изменился. Проверьте обновления снова."}

        self._update_phase = "installing"
        self._update_stage = None
        stage = None
        try:
            _ensure_state_dirs()
            stage = Path(tempfile.mkdtemp(prefix="update-", dir=_STATE_DIR))
            await asyncio.to_thread(_prepare_installer, release, stage)
            await asyncio.to_thread(_queue_installer, stage)
            self._update_stage, stage = stage, None
        except Exception as error:
            self._update_release = None
            _debug("update.install_failed", error=str(error))
            return {"ok": False, "error": "Не удалось скачать или запустить установщик."}
        finally:
            if stage:
                shutil.rmtree(stage, ignore_errors=True)
            self._update_phase = None
        return {"ok": True, "update": self._update_status()}
