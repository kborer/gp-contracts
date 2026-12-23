"""Descriptor-relative I/O with no symlink following."""
from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import secrets
import stat
from typing import Iterator

from .security import UnsafeInput

MAX_BYTES = 16 * 1024 * 1024
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _checked_path(path: str | Path, root: str | Path | None) -> Path:
    path = Path(path)
    if ".." in path.parts or (root is not None and ".." in Path(root).parts):
        raise UnsafeInput("path traversal")
    if root is None:
        return path.absolute()
    root = Path(root).absolute()
    path = path if path.is_absolute() else root / path
    if not path.is_relative_to(root):
        raise UnsafeInput("path escapes root")
    return path


def _open_at(name: str, flags: int, parent: int) -> int:
    try:
        return os.open(name, flags, dir_fd=parent)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafeInput("symlink is forbidden") from error
        if error.errno == errno.ENOTDIR:
            if stat.S_ISLNK(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                raise UnsafeInput("symlink is forbidden") from error
        raise


@contextmanager
def directory_fd(path: str | Path) -> Iterator[int]:
    path = _checked_path(path, None)
    fd = os.open(path.anchor, _DIR)
    try:
        for part in path.parts[1:]:
            next_fd = _open_at(part, _DIR, fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def read_bounded_regular_file(path: str | Path, max_bytes: int = MAX_BYTES, *,
                              root: str | Path | None = None) -> bytes:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("byte limit must be a nonnegative integer")
    path = _checked_path(path, root)
    with directory_fd(path.parent) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeInput("expected a regular file")
        fd = _open_at(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise UnsafeInput("expected a regular file")
            if info.st_size > max_bytes:
                raise UnsafeInput("file exceeds byte limit")
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise UnsafeInput("file exceeds byte limit")
            return data


def atomic_write_bytes(path: str | Path, data: bytes, mode: int = 0o644) -> None:
    if type(data) is not bytes or type(mode) is not int or not 0 <= mode <= 0o777:
        raise ValueError("expected bytes and a regular file mode")
    path = _checked_path(path, None)
    with directory_fd(path.parent) as parent:
        fcntl.flock(parent, fcntl.LOCK_EX)
        try:
            previous = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            previous = None
        if previous is not None and not stat.S_ISREG(previous.st_mode):
            raise UnsafeInput("target must be a regular file")
        temp = ".gp-write-" + secrets.token_hex(12)
        backup = temp + ".previous"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            if previous is not None:
                os.link(path.name, backup, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            os.fsync(parent)
            os.replace(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            try:
                os.fsync(parent)
            except OSError:
                if previous is None:
                    os.unlink(path.name, dir_fd=parent)
                else:
                    os.replace(backup, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                raise
        finally:
            for name in (temp, backup):
                try:
                    os.unlink(name, dir_fd=parent)
                except FileNotFoundError:
                    pass
