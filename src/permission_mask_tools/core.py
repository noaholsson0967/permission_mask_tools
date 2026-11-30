"""Core permission-mask checking logic.

The module models a permission mask as an integer in the range ``0o000`` to
``0o777``.  A path satisfies a mask when ``stat.S_IMODE(path.stat().st_mode)``
has every bit set that the mask has set.  This is a *required bits* check, not
an equality check: a file with mode ``0o777`` satisfies the mask ``0o020``.

Only the standard library is used so the package can run in restricted
environments without network access or package installation.
"""

from __future__ import annotations

import os
import stat
from typing import Union

PathLike = Union[str, bytes, os.PathLike]


class PermissionMaskError(ValueError):
    """Raised when a mask string or integer cannot be interpreted."""


# The set of octal digits permitted in a mask string.  We deliberately reject
# whitespace and prefixes such as ``0o`` so that callers get a single, obvious
# way to write a mask.
_OCTAL_DIGITS = set("01234567")


def parse_permission_mask(value: Union[int, str]) -> int:
    """Return *value* as an integer permission mask.

    ``int`` values are accepted when they fit in the range ``0`` to ``0o777``.
    Strings must contain one to four octal digits, for example ``"644"`` or
    ``"0755"``.  A leading zero is allowed and ignored for the purpose of the
    range check, so ``"0755"`` and ``"755"`` are equivalent.

    The range restriction is intentional: permission bits above ``0o777``
    include setuid, setgid, and sticky bits, which are not portable across
    filesystems and are not the concern of this library.
    """
    if isinstance(value, bool):
        # bool is a subclass of int; a boolean mask is almost certainly a bug.
        raise PermissionMaskError("boolean values are not valid permission masks")
    if isinstance(value, int):
        if value < 0 or value > 0o777:
            raise PermissionMaskError(
                f"integer permission mask must be between 0 and 0o777, got {value!r}"
            )
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise PermissionMaskError("empty string is not a valid permission mask")
        if not all(ch in _OCTAL_DIGITS for ch in text):
            raise PermissionMaskError(
                f"permission mask string must contain only octal digits, got {value!r}"
            )
        if len(text) > 4:
            raise PermissionMaskError(
                f"permission mask string is too long, got {value!r}"
            )
        number = int(text, 8)
        if number > 0o777:
            raise PermissionMaskError(
                f"permission mask must be between 0 and 0o777, got {value!r}"
            )
        return number
    raise PermissionMaskError(
        f"permission mask must be an int or str, got {type(value).__name__}"
    )


def format_permission_mask(mask: int) -> str:
    """Return *mask* as a three-digit octal string such as ``"644"``.

    The result always has exactly three digits, which is the conventional way
    to display POSIX permission bits.  Values outside the accepted range are
    rejected by :func:`parse_permission_mask` semantics, so this function also
    validates its input.
    """
    number = parse_permission_mask(mask)
    return format(number, "03o")


def check_permission_mask(
    path: PathLike,
    required: Union[int, str],
    *,
    follow_symlinks: bool = True,
) -> bool:
    """Return ``True`` when *path* has every bit set in *required*.

    ``required`` may be an integer or an octal string; it is normalised with
    :func:`parse_permission_mask`.  The check uses ``stat.S_IMODE`` on the
    ``st_mode`` field, so file-type bits (directory, regular file, symlink)
    are ignored.

    ``follow_symlinks`` defaults to ``True`` because callers usually want to
    inspect the target's permissions.  Passing ``False`` checks the link
    itself, which is useful on platforms where symlink permissions are
    meaningful.  On platforms that do not support ``lstat``-based mode
    inspection, ``follow_symlinks=False`` raises the same ``OSError`` that
    ``os.stat`` would raise.

    A missing path raises :class:`PermissionMaskError` so callers can
    distinguish "no such file" from "permissions do not match".
    """
    mask = parse_permission_mask(required)
    try:
        info = os.stat(path, follow_symlinks=follow_symlinks)
    except FileNotFoundError as exc:
        raise PermissionMaskError(f"path does not exist: {path!r}") from exc
    mode = stat.S_IMODE(info.st_mode)
    return (mode & mask) == mask
