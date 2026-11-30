"""Permission mask checking utilities.

This package exports the public API from :mod:`permission_mask_tools.core`.
"""

from .core import (
    PermissionMaskError,
    check_permission_mask,
    format_permission_mask,
    parse_permission_mask,
)

__all__ = [
    "PermissionMaskError",
    "check_permission_mask",
    "format_permission_mask",
    "parse_permission_mask",
]
