"""
Stand-in for Decky Loader's `settings` module (the plugin does
`from settings import SettingsManager`).

Mirrors backend/decky_loader/settings.py from SteamDeckHomebrew/decky-loader
(main branch, checked 2026-09-26): settings live in
<settings_directory>/<name>.json, the file is created on first use,
read() swallows parse errors, and setSetting() commits immediately.
The homebrew-path migration and chown steps are dropped — they touch the
real Decky install.
"""

from json import dump, load
from os import makedirs, path
from typing import Any, Dict


class SettingsManager:
    def __init__(self, name: str, settings_directory: str | None = None) -> None:
        if settings_directory is None:
            raise ValueError("tests must pass an explicit settings_directory")
        self.path = path.join(settings_directory, name + ".json")
        makedirs(settings_directory, exist_ok=True)
        self.settings: Dict[str, Any] = {}
        try:
            open(self.path, "x", encoding="utf-8").close()
        except FileExistsError:
            self.read()

    def read(self):
        try:
            with open(self.path, "r", encoding="utf-8") as file:
                self.settings = load(file)
        except Exception as e:
            print(e)

    def commit(self):
        with open(self.path, "w+", encoding="utf-8") as file:
            dump(self.settings, file, indent=4, ensure_ascii=False)

    def getSetting(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    def setSetting(self, key: str, value: Any) -> Any:
        self.settings[key] = value
        self.commit()
