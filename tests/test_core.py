"""Tests for :mod:`permission_mask_tools.core`.

All tests use temporary files under a ``tempfile.TemporaryDirectory`` so they
are deterministic and leave no artefacts behind.  Permission bits are set with
``os.chmod``; on platforms where chmod is a no-op (for example some Windows
configurations) the affected tests are skipped rather than asserting on
behaviour the operating system does not provide.
"""

import os
import stat
import sys
import tempfile
import unittest

from permission_mask_tools import (
    PermissionMaskError,
    check_permission_mask,
    format_permission_mask,
    parse_permission_mask,
)


class ParsePermissionMaskTests(unittest.TestCase):
    def test_accepts_integer(self):
        self.assertEqual(parse_permission_mask(0o644), 0o644)
        self.assertEqual(parse_permission_mask(0), 0)
        self.assertEqual(parse_permission_mask(0o777), 0o777)

    def test_accepts_octal_string(self):
        self.assertEqual(parse_permission_mask("644"), 0o644)
        self.assertEqual(parse_permission_mask("0755"), 0o755)
        self.assertEqual(parse_permission_mask("000"), 0)

    def test_rejects_boolean(self):
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask(True)

    def test_rejects_out_of_range_integer(self):
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask(0o1000)
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask(-1)

    def test_rejects_non_octal_string(self):
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask("8")
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask("0x1ff")
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask("")
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask("12345")

    def test_rejects_wrong_type(self):
        with self.assertRaises(PermissionMaskError):
            parse_permission_mask(1.5)  # type: ignore[arg-type]


class FormatPermissionMaskTests(unittest.TestCase):
    def test_formats_three_digits(self):
        self.assertEqual(format_permission_mask(0o644), "644")
        self.assertEqual(format_permission_mask(0o007), "007")
        self.assertEqual(format_permission_mask(0), "000")

    def test_validates_input(self):
        with self.assertRaises(PermissionMaskError):
            format_permission_mask(0o1000)


class CheckPermissionMaskTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "sample.txt")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("data\n")

    def _set_mode(self, mode: int) -> int:
        os.chmod(self.path, mode)
        actual = stat.S_IMODE(os.stat(self.path).st_mode)
        if actual != mode:
            self.skipTest(
                f"chmod did not take effect: wanted {mode:o}, got {actual:o}"
            )
        return actual

    def test_required_bits_subset_matches(self):
        self._set_mode(0o640)
        self.assertTrue(check_permission_mask(self.path, 0o600))
        self.assertTrue(check_permission_mask(self.path, "600"))

    def test_missing_required_bit_does_not_match(self):
        self._set_mode(0o640)
        self.assertFalse(check_permission_mask(self.path, 0o020))
        self.assertFalse(check_permission_mask(self.path, "020"))

    def test_zero_mask_always_matches(self):
        self._set_mode(0o000)
        self.assertTrue(check_permission_mask(self.path, 0))

    def test_missing_path_raises(self):
        missing = os.path.join(self._tmp.name, "does-not-exist")
        with self.assertRaises(PermissionMaskError):
            check_permission_mask(missing, 0o400)

    def test_invalid_mask_raises(self):
        with self.assertRaises(PermissionMaskError):
            check_permission_mask(self.path, "999")

    @unittest.skipIf(sys.platform.startswith("win"), "symlink semantics differ on Windows")
    def test_follow_symlinks_false_checks_link(self):
        target = os.path.join(self._tmp.name, "target.txt")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("target\n")
        os.chmod(target, 0o600)
        link = os.path.join(self._tmp.name, "link.txt")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not supported on this platform")

        # The target is readable by the owner but not writable by the group.
        self.assertTrue(check_permission_mask(link, 0o400))
        self.assertFalse(check_permission_mask(link, 0o020))
        # Following the link gives the same answer for these bits.
        self.assertTrue(check_permission_mask(link, 0o400, follow_symlinks=True))


if __name__ == "__main__":
    unittest.main()
