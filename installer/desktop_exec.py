#!/usr/bin/env python3
"""
Prints the Exec= value for the installer .desktop file.

The bootstrap is a small shell script run as `bash -c <script> %k`: %k is the
path of the .desktop file itself (KDE KIO DesktopExecParser → entryPath()).
It extracts the "#S " lines into a temp script and runs it with that path.

Quoting follows the Desktop Entry Specification ("The Exec key"): the argument
is wrapped in double quotes with " ` $ \\ escaped by a backslash, and then the
string-type escape rule doubles every backslash — so a literal $ in the file
reads "\\$". desktop-file-validate accepts this, and KDE runs it.
"""

BOOTSTRAP = (
    'f="$0"; '
    '[ -f "$f" ] || f="$(ls -t "$HOME"/Downloads/DeckyVPN-*.desktop 2>/dev/null | head -n 1)"; '
    's="$(mktemp /tmp/deckyvpn-installer.XXXXXX)" || exit 1; '
    'sed -n "s/^#S //p" "$f" > "$s"; '
    'if [ ! -s "$s" ]; then echo "Не удалось прочитать установщик: $f"; read -r _; exit 1; fi; '
    'bash "$s" "$f"; rc=$?; rm -f "$s"; exit "$rc"'
)


def quote_arg(arg: str) -> str:
    """Quote one argument per the spec's quoting rule."""
    for ch in ("\\", '"', "`", "$"):
        arg = arg.replace(ch, "\\" + ch)
    return f'"{arg}"'


def escape_string(value: str) -> str:
    """Apply the string-type escape rule (backslash → double backslash)."""
    return value.replace("\\", "\\\\")


def exec_value() -> str:
    return escape_string(f"bash -c {quote_arg(BOOTSTRAP)} %k")


if __name__ == "__main__":
    print(exec_value())
