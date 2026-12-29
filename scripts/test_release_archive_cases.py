"""Portable format and negative controls. No archive member is executed here."""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_release_archive as check


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="release controls ")
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.version = "0.3.0"

    def build(self, windows=True, omit=None, extra=None, link=None, executable=True):
        triple = "pc-windows-msvc" if windows else "unknown-linux-gnu"
        root = f"callscope-v{self.version}-x86_64-{triple}"
        archive = self.base / (root + (".zip" if windows else ".tar.gz"))
        suffix = ".exe" if windows else ""
        programs = check.programs(windows)
        files = sorted((check.COMMON_FILES | programs) - {omit})
        if extra:
            files.append(extra)
        if windows:
            with zipfile.ZipFile(archive, "w") as out:
                for path in files:
                    entry = zipfile.ZipInfo(root + "/" + path)
                    if path == link:
                        entry.create_system = 3
                        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                    with warnings.catch_warnings():
                        warnings.filterwarnings("ignore", message="Duplicate name:")
                        out.writestr(entry, b"sample")
        else:
            with tarfile.open(archive, "w:gz") as out:
                for path in files:
                    entry = tarfile.TarInfo(root + "/" + path)
                    entry.mode = 0o755 if executable and path in programs else 0o644
                    if path == link:
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "../test"
                    else:
                        entry.size = 6
                    out.addfile(entry, io.BytesIO(b"sample"))
        return archive

    def extract(self, windows, **options):
        archive = self.build(windows, **options)
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            package = check.unpack(archive, Path(tmp), self.version, windows)
            self.assertEqual((package / "sleigh/x86-64.sla").read_bytes(), b"sample")

    def test_valid_packages(self):
        for windows in (False, True):
            self.extract(windows)

    def test_incomplete_packages(self):
        for windows in (False, True):
            for missing in ("sleigh/x86-64.sla", "LICENSE",
                            "callscope-decomp.exe" if windows else "callscope-decomp",
                            "callscope-verifier.exe" if windows else "callscope-hub"):
                with self.subTest(windows=windows, missing=missing):
                    with self.assertRaisesRegex(ValueError, "missing archive members"):
                        self.extract(windows, omit=missing)

    def test_unexpected_and_duplicate_paths(self):
        for windows in (False, True):
            for path in ("../outside", "sleigh/../outside", "private.sqlite3",
                         "sleigh/LICENSE:stream", "LICENSE", "readme.md"):
                with self.subTest(windows=windows, path=path):
                    with self.assertRaisesRegex(ValueError, "duplicate|unexpected"):
                        self.extract(windows, extra=path)

    def test_symlinks_rejected(self):
        for windows in (False, True):
            with self.assertRaisesRegex(ValueError, "file type"):
                self.extract(windows, link="sleigh/x86-64.sla")

    def test_non_executable_worker(self):
        with self.assertRaisesRegex(ValueError, "missing execute permission"):
            self.extract(False, executable=False)

    def test_size_limit(self):
        with patch.object(check, "MAX_UNPACKED", 12):
            for windows in (False, True):
                with self.assertRaisesRegex(ValueError, "invalid member size"):
                    self.extract(windows)

    def test_checksum(self):
        archive = self.build()
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        row = f"{digest}  {archive.name}\n"
        manifest = self.base / "SHA256SUMS.txt"
        manifest.write_text(row, encoding="utf-8")
        self.assertEqual(check.verify_checksum(archive, manifest), digest)
        for bad in (row + row, "malformed", row.replace(digest, "0" * 64),
                    row.replace(archive.name, "other.zip")):
            manifest.write_text(bad, encoding="utf-8")
            with self.assertRaises(ValueError):
                check.verify_checksum(archive, manifest)

    def test_clean_environment(self):
        keys = ("CALLSCOPE_DECOMP_BIN", "CALLSCOPE_SLEIGH_DIR", "CALLSCOPE_REQUIRE_NATIVE_DECOMP",
                "LD_LIBRARY_PATH", "RUSTUP_HOME", "PYTHONPATH", "PATH")
        with patch.dict(os.environ, dict.fromkeys(keys, "bad-value")):
            self.assertNotIn("bad-value", check.clean_env(self.base).values())


if __name__ == "__main__":
    unittest.main()
