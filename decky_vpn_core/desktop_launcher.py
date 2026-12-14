"""Register the KDE launchers with the desktop user's permissions."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

LAUNCHER = "io.github.Dilichan.DeckyVPN.desktop"


def _user_command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=4, check=True)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip()


def _session_data_home():
    if configured := os.environ.get("XDG_DATA_HOME"):
        return configured
    for line in _user_command("systemctl", "--user", "show-environment").splitlines():
        name, _, value = line.partition("=")
        if name == "XDG_DATA_HOME":
            return value
    return ""


def _install_entry(data: bytes, target: Path):
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_symlink() and target.is_file() and target.read_bytes() == data:
        if target.stat().st_mode & 0o777 != 0o755:
            target.chmod(0o755)
        return

    # Replace the old symlink or entry without leaving a partially written
    # launcher for Plasma to index.
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".decky-vpn-", delete=False) as temporary:
        path = Path(temporary.name)
    try:
        path.write_bytes(data)
        path.chmod(0o755)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)


def install_launchers(plugin_dir: Path, home: Path):
    assets = plugin_dir.resolve() / "assets"
    icon = str(assets / "decky-vpn.svg")
    # Desktop Entry string escapes also apply to absolute icon paths.
    icon = icon.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    entry = (assets / LAUNCHER).read_text(encoding="utf-8")
    data = entry.replace("Icon=preferences-system-network\n", f"Icon={icon}\n", 1).encode("utf-8")
    locations = [home / ".local" / "share" / "applications"]
    if data_home := _session_data_home():
        data_home = Path(data_home)
        if data_home.is_absolute() and data_home / "applications" not in locations:
            locations.append(data_home / "applications")

    desktop = Path(_user_command("xdg-user-dir", "DESKTOP") or home / "Desktop")
    # XDG user-dirs sets Desktop to HOME when the desktop directory is disabled.
    if desktop.is_absolute() and desktop != home:
        locations.append(desktop)

    for location in dict.fromkeys(locations):
        _install_entry(data, location / LAUNCHER)

    if shutil.which("kbuildsycoca6"):
        _user_command("kbuildsycoca6")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-dir", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.exit(1, "Run desktop_launcher.py as the desktop user.\n")
    install_launchers(args.plugin_dir, Path.home())


if __name__ == "__main__":
    main()
