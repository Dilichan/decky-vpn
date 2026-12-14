"""Bounded file reads, also runnable as the desktop user during import."""

import errno
import os
import stat
import sys

MAX_PROFILE_BYTES = 256 * 1024
NOT_FOUND = 2
DENIED = 3
BAD_FILE = 4
TOO_LARGE = 5


class ConfigFileError(ValueError):
    """A file that cannot be used as a VPN profile."""


def read_text_at(dir_fd: int | None, name, limit: int = MAX_PROFILE_BYTES, follow_symlinks: bool = False) -> str:
    """Read a small text file without blocking (FIFOs) and, by default, without
    following a symlink. Raises ConfigFileError for anything that is not one."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ConfigFileError("symlink") from e
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigFileError("not a regular file")
        if info.st_size > limit:
            raise ConfigFileError("file too large")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ConfigFileError("file too large")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        # Plain utf-8: a BOM stays in the text, so normalization can see and drop it.
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigFileError("not a text file") from e


def main(path: str) -> int:
    try:
        text = read_text_at(None, path, follow_symlinks=True)
    except FileNotFoundError:
        return NOT_FOUND
    except PermissionError:
        return DENIED
    except ConfigFileError as error:
        return TOO_LARGE if "large" in str(error) else BAD_FILE
    except (OSError, ValueError):
        return BAD_FILE
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
