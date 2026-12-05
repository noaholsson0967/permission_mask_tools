# permission_mask_tools

Checks whether a path's permission bits satisfy a required mask, such as
group-writable or world-readable.

```python
import os
import tempfile
from permission_mask_tools import check_permission_mask, parse_permission_mask

with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "report.csv")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("data\n")
    os.chmod(path, 0o640)

    # True when the file has at least owner-read and owner-write bits set.
    check_permission_mask(path, 0o600)

    # Masks can be written as octal strings too, which reads better in configs.
    check_permission_mask(path, "640")

# Normalise a mask before storing it.
parse_permission_mask("0755")  # 493
```

The exported names are `check_permission_mask`, `parse_permission_mask`,
`format_permission_mask`, and the `PermissionMaskError` exception.

## Why this exists

Shell code often needs to answer questions like "is this file group-writable?"
without caring about the rest of the mode.  The obvious alternative is to call
`stat` and compare the full mode to a constant, but that breaks as soon as the
file has extra bits set.  This library implements a *required bits* check: the
path matches when every bit in the mask is present in the file mode.  A file
with mode `0o777` therefore satisfies the mask `0o020`.

The trade-off is that the library deliberately ignores setuid, setgid, and
sticky bits.  Masks are restricted to `0o000`–`0o777`, so a caller who needs
to inspect those bits must do so with `stat` directly.  In exchange, masks are
unambiguous across platforms and can be written as ordinary octal strings.

## Edge cases

A missing path raises `PermissionMaskError` rather than returning `False`.
That distinction matters in scripts: "the file is not there" is a different
problem from "the file is there but the permissions are wrong", and silently
treating both as `False` hides configuration mistakes.

Symlinks are followed by default, because that is what most callers expect.
Pass `follow_symlinks=False` to inspect the link itself; on platforms where
`chmod` on a symlink is not meaningful, the result reflects the link's own
mode as reported by `os.stat(..., follow_symlinks=False)`.

## Performance

The window keeps a bounded buffer, so `push` is constant time and memory does not
grow with the length of the stream. `peak` and `trough` are linear in the window
size, which is the trade that keeps `push` cheap.

