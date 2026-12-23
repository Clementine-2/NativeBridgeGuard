import json
import tempfile
import unittest
from pathlib import Path

from nativebridgeguard.manifest import parse_host_manifest


class ManifestBomCompatTests(unittest.TestCase):
    def _write(self, path: Path, text: str, bom: bool):
        data = text.encode("utf-8")
        if bom:
            data = b"\xef\xbb\xbf" + data  # UTF-8 BOM
        path.write_bytes(data)

    def _manifest_text(self, name, binary, origins):
        # Build with json.dumps so backslashes in platform paths are escaped
        # correctly (Windows paths like C:\Users\... would otherwise be invalid
        # JSON).
        return json.dumps({
            "name": name,
            "description": None,
            "path": binary,
            "type": "stdio",
            "allowed_origins": origins,
        })

    def test_parse_normal_utf8_no_bom(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        self._write(
            p,
            self._manifest_text("host", str(d / "h.exe"), ["chrome-extension://abc/"]),
            bom=False,
        )
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNotNone(m)
        self.assertEqual(m.name, "host")
        self.assertEqual(m.allowed_origins, ["chrome-extension://abc/"])
        self.assertTrue(m.binary_path.endswith("h.exe"))

    def test_parse_utf8_with_bom(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        self._write(
            p,
            self._manifest_text("host", str(d / "h.exe"), ["chrome-extension://abc/"]),
            bom=True,
        )
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNotNone(m)
        self.assertEqual(m.name, "host")
        self.assertEqual(m.allowed_origins, ["chrome-extension://abc/"])
        self.assertTrue(m.binary_path.endswith("h.exe"))

    def test_top_level_list_returns_none(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text("[]",encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNone(m)

    def test_top_level_null_returns_none(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text("null",encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNone(m)

    def test_top_level_int_returns_none(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text("123",encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNone(m)

    def test_top_level_bool_returns_none(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text("true",encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNone(m)

    def test_top_level_str_returns_none(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text('"just_a_string"',encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNone(m)

    def test_dirty_allowed_origins_filtered(self):
        d = Path(tempfile.mkdtemp())
        p = d / "m.json"
        p.write_text('{"name": "host", "path": "h.exe", "allowed_origins": [123, null, true, "chrome-extension://abc/"]}', encoding="utf-8")
        m = parse_host_manifest(str(p), "fallback")
        self.assertIsNotNone(m)
        self.assertEqual(m.allowed_origins, ["chrome-extension://abc/"])

if __name__ == "__main__":
    unittest.main()
