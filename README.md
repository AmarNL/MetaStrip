# MetaStrip

> **Guide & Preview:** [amarnl.github.io/guides/metastrip.html](https://amarnl.github.io/guides/metastrip.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (pure Python 3.12 stdlib, zero external dependencies)

Cross-platform metadata & privacy scrubber. Inspects and strips EXIF/APPn/comment markers from JPEG images, non-critical text/EXIF/time chunks from PNG images, and `docProps/*.xml` metadata + archive comments from ZIP/OOXML documents (`docx`, `xlsx`, `pptx`, `zip`).

## Features

- Dry-run inspection mode (`inspect` or `strip --dry-run`)
- JPEG scrubber: strips `APP1`–`APP15` (EXIF, XMP, IPTC, etc.) and `COM` markers while preserving JFIF (`APP0`) and image scan data
- PNG scrubber: strips `tEXt`, `zTXt`, `iTXt`, `eXIf`, and `tIME` chunks while preserving `IHDR`, `IDAT`, `IEND`, and rendering chunks
- ZIP/OOXML scrubber: strips `docProps/*` metadata files and ZIP comments from `.docx`, `.xlsx`, `.pptx`, and `.zip`
- Safe copy-by-default (`<name>.clean<ext>` or `-o`) with optional atomic `--in-place` mode

## Usage

Inspect metadata without modifying the file:

```bash
python -m src.main inspect photo.jpg
```

Strip metadata into a clean copy:

```bash
python -m src.main strip photo.jpg -o photo.clean.jpg
```

Strip metadata in place:

```bash
python -m src.main strip report.docx --in-place
```

## Running Tests

```bash
python -m unittest discover -s tests
```
