from __future__ import annotations

import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from scanner.jar_validator import ScanRejected, validate_event_jar


class JarValidatorTests(unittest.TestCase):
    def create_jar(self, entries: dict[str, bytes], *, duplicate: bool = False) -> Path:
        temporary = tempfile.NamedTemporaryFile(prefix="nekronex-test-", suffix=".jar", delete=False)
        path = Path(temporary.name)
        temporary.close()
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, payload in entries.items():
                archive.writestr(name, payload)
            if duplicate:
                archive.writestr("fabric.mod.json", b'{"id":"second"}')
        self.addCleanup(path.unlink, missing_ok=True)
        return path

    def test_fabric_jar_is_accepted(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
            "sample/Mod.class": b"\xca\xfe\xba\xbe",
        })
        self.assertEqual(validate_event_jar(str(path), "fabric"), "application/java-archive")

    def test_quilt_accepts_fabric_metadata(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
        })
        self.assertEqual(validate_event_jar(str(path), "quilt"), "application/java-archive")

    def test_forge_jar_is_accepted(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "META-INF/mods.toml": b"modLoader=\"javafml\"\n",
        })
        self.assertEqual(validate_event_jar(str(path), "forge"), "application/java-archive")

    def test_loader_metadata_mismatch_is_rejected(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
        })
        with self.assertRaises(ScanRejected):
            validate_event_jar(str(path), "forge")

    def test_path_traversal_is_rejected(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
            "../payload.class": b"x",
        })
        with self.assertRaises(ScanRejected):
            validate_event_jar(str(path), "fabric")

    def test_duplicate_case_insensitive_paths_are_rejected(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
        }, duplicate=True)
        with self.assertRaises(ScanRejected):
            validate_event_jar(str(path), "fabric")

    def test_invalid_loader_is_rejected(self) -> None:
        path = self.create_jar({
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "fabric.mod.json": b'{"schemaVersion":1,"id":"sample"}',
        })
        with self.assertRaises(ScanRejected):
            validate_event_jar(str(path), "vanilla")

    def test_corrupt_jar_is_rejected(self) -> None:
        descriptor, temporary_path = tempfile.mkstemp(prefix="nekronex-corrupt-", suffix=".jar")
        os.close(descriptor)
        path = Path(temporary_path)
        path.write_bytes(b"not a zip archive")
        self.addCleanup(path.unlink, missing_ok=True)
        with self.assertRaises(ScanRejected):
            validate_event_jar(str(path), "fabric")


if __name__ == "__main__":
    unittest.main()
