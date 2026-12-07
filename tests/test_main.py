"""Unit tests for MetaStrip."""

from __future__ import annotations

import io
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from src.main import PNG_SIGNATURE, scrub_file


def _make_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_jpeg_segment(marker: int, payload: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


class TestMetaStrip(unittest.TestCase):
    def test_cli_help(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("MetaStrip", result.stdout)
        self.assertIn("strip", result.stdout)

    def test_jpeg_strip_output_and_in_place(self) -> None:
        soi = b"\xFF\xD8"
        app0 = _make_jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
        app1 = _make_jpeg_segment(0xE1, b"Exif\x00\x00GPS_SECRET_COORDS")
        com = _make_jpeg_segment(0xFE, b"Camera Serial 12345")
        sos = _make_jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3F\x00") + b"\x11\x22\xFF\x00\x33"
        eoi = b"\xFF\xD9"
        raw_jpeg = soi + app0 + app1 + com + sos + eoi

        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "photo.jpg"
            out = Path(tmpdir) / "photo.clean.jpg"
            src.write_bytes(raw_jpeg)

            report = scrub_file(src, output_path=out)
            self.assertEqual(report.file_type, "jpeg")
            self.assertEqual(len(report.removed_items), 2)
            cleaned = out.read_bytes()
            self.assertNotIn(b"GPS_SECRET_COORDS", cleaned)
            self.assertNotIn(b"Camera Serial 12345", cleaned)
            self.assertIn(b"JFIF", cleaned)
            self.assertTrue(cleaned.endswith(eoi))

            # In-place strip on original
            report2 = scrub_file(src, in_place=True)
            self.assertEqual(len(report2.removed_items), 2)
            self.assertEqual(src.read_bytes(), cleaned)

    def test_png_strip(self) -> None:
        ihdr = _make_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        text = _make_png_chunk(b"tEXt", b"Author\x00Alice")
        ztxt = _make_png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"Hidden"))
        itxt = _make_png_chunk(b"iTXt", b"XML:com.adobe.xmp\x00\x00\x00\x00\x00<xmp/>")
        exif = _make_png_chunk(b"eXIf", b"MM\x00*")
        idat = _make_png_chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
        iend = _make_png_chunk(b"IEND", b"")
        raw_png = PNG_SIGNATURE + ihdr + text + ztxt + itxt + exif + idat + iend

        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "image.png"
            out = Path(tmpdir) / "image.clean.png"
            src.write_bytes(raw_png)

            report = scrub_file(src, output_path=out)
            self.assertEqual(report.file_type, "png")
            self.assertEqual(len(report.removed_items), 4)
            cleaned = out.read_bytes()
            self.assertTrue(cleaned.startswith(PNG_SIGNATURE))
            self.assertNotIn(b"Alice", cleaned)
            self.assertNotIn(b"eXIf", cleaned)
            self.assertIn(b"IHDR", cleaned)
            self.assertIn(b"IDAT", cleaned)
            self.assertIn(b"IEND", cleaned)

    def test_ooxml_docx_strip(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.comment = b"Secret archive comment"
            zf.writestr("word/document.xml", "<w:document>Hello</w:document>")
            zf.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Bob</dc:creator></cp:coreProperties>")
            zf.writestr("docProps/app.xml", "<Properties><Application>Word</Application></Properties>")

        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "report.docx"
            out = Path(tmpdir) / "report.clean.docx"
            src.write_bytes(buf.getvalue())

            report = scrub_file(src, output_path=out)
            self.assertEqual(report.file_type, "ooxml")
            self.assertGreaterEqual(len(report.removed_items), 3)

            with zipfile.ZipFile(out, "r") as zout:
                names = zout.namelist()
                self.assertIn("word/document.xml", names)
                self.assertNotIn("docProps/core.xml", names)
                self.assertNotIn("docProps/app.xml", names)
                self.assertEqual(zout.comment, b"")


if __name__ == "__main__":
    unittest.main()
