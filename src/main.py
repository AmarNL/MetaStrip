"""MetaStrip — Pure-Python metadata & privacy scrubber CLI."""

from __future__ import annotations

import argparse
import io
import os
import struct
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

__version__ = "0.1.0"

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_STRIP_CHUNKS = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}

JPEG_SOI = 0xD8
JPEG_EOI = 0xD9
JPEG_SOS = 0xDA
JPEG_TEM = 0x01
JPEG_RST_RANGE = range(0xD0, 0xD8)
JPEG_STRIP_MARKERS = set(range(0xE1, 0xF0)) | {0xFE}

OOXML_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".zip"}
JPEG_EXTENSIONS = {".jpg", ".jpeg"}
PNG_EXTENSIONS = {".png"}


@dataclass
class ScrubReport:
    """Summary of metadata items detected or removed from a file."""

    path: Path
    file_type: str
    removed_items: list[str]
    original_bytes: int
    cleaned_bytes: int


def _jpeg_marker_name(marker: int) -> str:
    if marker == 0xE1:
        return "APP1 (EXIF/XMP)"
    if 0xE2 <= marker <= 0xEF:
        return f"APP{marker - 0xE0}"
    if marker == 0xFE:
        return "COM (Comment)"
    return f"0xFF{marker:02X}"


def process_jpeg(data: bytes) -> tuple[bytes, list[str]]:
    """Strip APP1-APP15 and COM metadata markers from JPEG bytes."""
    if len(data) < 2 or data[0] != 0xFF or data[1] != JPEG_SOI:
        raise ValueError("Not a valid JPEG file (missing SOI marker).")

    out = bytearray(data[:2])
    removed: list[str] = []
    pos = 2
    n = len(data)

    while pos < n:
        if data[pos] != 0xFF:
            raise ValueError(f"Invalid JPEG structure at offset {pos}: expected 0xFF marker.")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1

        if marker == JPEG_EOI:
            out.extend((0xFF, JPEG_EOI))
            break

        if marker == JPEG_TEM or marker in JPEG_RST_RANGE:
            out.extend((0xFF, marker))
            continue

        if pos + 2 > n:
            raise ValueError("Truncated JPEG marker segment length.")
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            raise ValueError(f"Invalid JPEG segment length {seg_len} at offset {pos}.")

        if marker == JPEG_SOS:
            # Copy SOS header, then copy entropy-coded scan data until next unescaped marker.
            out.extend((0xFF, marker))
            out.extend(data[pos : pos + seg_len])
            pos += seg_len
            scan_start = pos
            while pos < n:
                if data[pos] == 0xFF:
                    if pos + 1 >= n:
                        pos += 1
                        break
                    nxt = data[pos + 1]
                    if nxt == 0x00 or nxt in JPEG_RST_RANGE:
                        pos += 2
                        continue
                    if nxt == 0xFF:
                        pos += 1
                        continue
                    # Found next marker
                    break
                pos += 1
            out.extend(data[scan_start:pos])
            continue

        if marker in JPEG_STRIP_MARKERS:
            removed.append(f"{_jpeg_marker_name(marker)} ({seg_len} bytes)")
        else:
            out.extend((0xFF, marker))
            out.extend(data[pos : pos + seg_len])

        pos += seg_len

    return bytes(out), removed


def process_png(data: bytes) -> tuple[bytes, list[str]]:
    """Strip non-critical text and EXIF/time chunks from PNG bytes."""
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("Not a valid PNG file (missing PNG signature).")

    out = bytearray(PNG_SIGNATURE)
    removed: list[str] = []
    pos = len(PNG_SIGNATURE)
    n = len(data)

    while pos < n:
        if pos + 8 > n:
            raise ValueError("Truncated PNG chunk header.")
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        total_chunk_len = 12 + length
        if pos + total_chunk_len > n:
            raise ValueError(f"Truncated PNG chunk {chunk_type!r}.")

        chunk_bytes = data[pos : pos + total_chunk_len]
        if chunk_type in PNG_STRIP_CHUNKS:
            removed.append(f"{chunk_type.decode('ascii', errors='replace')} ({length} bytes)")
        else:
            out.extend(chunk_bytes)

        pos += total_chunk_len
        if chunk_type == b"IEND":
            break

    return bytes(out), removed


def process_zip_ooxml(data: bytes) -> tuple[bytes, list[str]]:
    """Strip docProps/*.xml metadata and zip comments from ZIP/OOXML bytes."""
    in_buf = io.BytesIO(data)
    out_buf = io.BytesIO()
    removed: list[str] = []

    with zipfile.ZipFile(in_buf, "r") as zin:
        if zin.comment:
            removed.append(f"ZIP archive comment ({len(zin.comment)} bytes)")
        with zipfile.ZipFile(out_buf, "w") as zout:
            for info in zin.infolist():
                norm_name = info.filename.replace("\\", "/").lstrip("/")
                if norm_name.lower().startswith("docprops/"):
                    removed.append(f"{info.filename} ({info.file_size} bytes)")
                    continue

                payload = zin.read(info.filename)
                if info.comment:
                    removed.append(f"ZIP entry comment on {info.filename}")

                new_info = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                new_info.external_attr = info.external_attr
                new_info.create_system = info.create_system
                zout.writestr(new_info, payload)

    return out_buf.getvalue(), removed


def detect_file_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in JPEG_EXTENSIONS:
        return "jpeg"
    if ext in PNG_EXTENSIONS:
        return "png"
    if ext in OOXML_EXTENSIONS:
        return "ooxml"
    raise ValueError(f"Unsupported file type: {path.suffix or '(none)'}")


def scrub_bytes(file_type: str, data: bytes) -> tuple[bytes, list[str]]:
    if file_type == "jpeg":
        return process_jpeg(data)
    if file_type == "png":
        return process_png(data)
    if file_type == "ooxml":
        return process_zip_ooxml(data)
    raise ValueError(f"Unsupported file type: {file_type}")


def scrub_file(
    input_path: Path,
    output_path: Path | None = None,
    in_place: bool = False,
    dry_run: bool = False,
) -> ScrubReport:
    """Inspect or strip metadata from a file."""
    if not input_path.is_file():
        raise FileNotFoundError(f"File not found: {input_path}")

    file_type = detect_file_type(input_path)
    raw = input_path.read_bytes()
    cleaned, removed = scrub_bytes(file_type, raw)

    if not dry_run:
        if in_place:
            fd, tmp_name = tempfile.mkstemp(dir=str(input_path.parent), prefix=".metastrip_")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(cleaned)
                os.replace(tmp_name, input_path)
            except BaseException:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise
        elif output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(cleaned)

    return ScrubReport(
        path=input_path,
        file_type=file_type,
        removed_items=removed,
        original_bytes=len(raw),
        cleaned_bytes=len(cleaned),
    )


def _default_output_path(input_path: Path) -> Path:
    return input_path.with_name(f"{input_path.stem}.clean{input_path.suffix}")


def _print_report(report: ScrubReport, dry_run: bool, target: Path | None = None) -> None:
    action = "Detected" if dry_run else "Removed"
    print(f"[{report.file_type.upper()}] {report.path}")
    if report.removed_items:
        print(f"  {action} {len(report.removed_items)} metadata item(s):")
        for item in report.removed_items:
            print(f"    - {item}")
    else:
        print("  No removable metadata found.")
    saved = report.original_bytes - report.cleaned_bytes
    print(f"  Size: {report.original_bytes} -> {report.cleaned_bytes} bytes ({saved} bytes stripped)")
    if not dry_run and target is not None:
        print(f"  Output: {target}")


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        report = scrub_file(Path(args.file), dry_run=True)
    except (FileNotFoundError, ValueError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_report(report, dry_run=True)
    return 0


def cmd_strip(args: argparse.Namespace) -> int:
    input_path = Path(args.file)
    if args.in_place and args.output:
        print("Error: --in-place and --output cannot be used together.", file=sys.stderr)
        return 1

    output_path: Path | None = None
    if not args.in_place and not args.dry_run:
        output_path = Path(args.output) if args.output else _default_output_path(input_path)

    try:
        report = scrub_file(
            input_path=input_path,
            output_path=output_path,
            in_place=args.in_place,
            dry_run=args.dry_run,
        )
    except (FileNotFoundError, ValueError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    target = input_path if args.in_place else output_path
    _print_report(report, dry_run=args.dry_run, target=target)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metastrip",
        description="MetaStrip — pure-Python metadata scrubber for JPEG, PNG, and ZIP/OOXML files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_p = subparsers.add_parser("inspect", help="Inspect removable metadata without modifying the file.")
    inspect_p.add_argument("file", help="Path to JPEG, PNG, DOCX, XLSX, PPTX, or ZIP file.")
    inspect_p.set_defaults(func=cmd_inspect)

    strip_p = subparsers.add_parser("strip", help="Strip metadata from a file.")
    strip_p.add_argument("file", help="Path to input file.")
    strip_p.add_argument("-o", "--output", default=None, help="Output file path (default: <name>.clean<ext>).")
    strip_p.add_argument("--in-place", action="store_true", help="Overwrite the original file in place.")
    strip_p.add_argument("--dry-run", action="store_true", help="Report metadata without writing output.")
    strip_p.set_defaults(func=cmd_strip)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
