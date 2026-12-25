#!/usr/bin/env python3
"""Deterministic file-export verification oracles for macOS, Web, and iOS real-user audits.

Strictly stdlib-only Python 3.11+ (with optional ffprobe enrichment when installed).
Verifies exported/downloaded/saved files across:
  - Directory before/after snapshots (new & modified file detection + SHA-256)
  - Magic-byte format verification (catches empty files and extension mismatches)
  - Pure-Python PNG parser (IHDR dimensions, bit depth, RGBA alpha + zlib scanline transparency/uniformity check)
  - Pure-Python JPEG SOF dimension parser
  - Pure-Python PDF header/EOF/page-count/text-stream inspector
  - JSON, CSV/TSV (headers, row counts, filter predicates), Text/SVG/HTML, ZIP CRC, WAV, MP4/MOV
  - Differential export comparison (proving toggling Option X actually changes exported output)
"""

from __future__ import annotations

import csv
import io
import json
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path
from typing import Any, Sequence

from audit_core import analyze_wav_audio, sha256_file

# ---------------------------------------------------------------------------
# Directory Snapshot & Export File Discovery
# ---------------------------------------------------------------------------


def snapshot_directory(dir_path: str | Path, *, recursive: bool = True) -> dict[str, dict[str, Any]]:
    """Record every file inside dir_path with size, mtime_ns, and SHA-256."""
    root = Path(dir_path).expanduser().resolve()
    files: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return files
    iterator = root.rglob("*") if recursive else root.glob("*")
    for p in iterator:
        if not p.is_file():
            continue
        rel = str(p.relative_to(root))
        st = p.stat()
        files[rel] = {
            "path": str(p),
            "relative_path": rel,
            "size_bytes": int(st.st_size),
            "mtime_ns": int(st.st_mtime_ns),
            "sha256": sha256_file(p),
        }
    return files


def diff_directory_snapshots(
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Identify newly created, modified, and removed files between two directory snapshots."""
    added = [after[k] for k in sorted(set(after) - set(before))]
    removed = [before[k] for k in sorted(set(before) - set(after))]
    modified: list[dict[str, Any]] = []
    for k in sorted(set(before) & set(after)):
        if before[k]["sha256"] != after[k]["sha256"] or before[k]["size_bytes"] != after[k]["size_bytes"]:
            modified.append(
                {
                    "relative_path": k,
                    "path": after[k]["path"],
                    "before_sha256": before[k]["sha256"],
                    "after_sha256": after[k]["sha256"],
                    "before_size_bytes": before[k]["size_bytes"],
                    "after_size_bytes": after[k]["size_bytes"],
                }
            )
    return {
        "added_count": len(added),
        "modified_count": len(modified),
        "removed_count": len(removed),
        "added": added,
        "modified": modified,
        "removed": removed,
        "has_exported_files": bool(added or modified),
    }


# ---------------------------------------------------------------------------
# Magic-Byte File Format Detection
# ---------------------------------------------------------------------------

_EXT_TO_CANONICAL = {
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".webp": "webp",
    ".heic": "heic",
    ".heif": "heic",
    ".avif": "avif",
    ".pdf": "pdf",
    ".zip": "zip",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".mp4": "mp4",
    ".m4v": "mp4",
    ".m4a": "mp4",
    ".mov": "mov",
    ".wav": "wav",
    ".gz": "gzip",
    ".svg": "svg",
    ".html": "html",
    ".htm": "html",
    ".json": "json",
    ".jsonl": "text",
    ".csv": "csv",
    ".tsv": "csv",
    ".txt": "text",
    ".md": "text",
    ".xml": "xml",
    ".yaml": "text",
    ".yml": "text",
}


def detect_file_format(path: str | Path) -> dict[str, Any]:
    """Detect real file format from magic bytes and check whether the filename extension matches."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Exported file not found: {p}")
    size = p.stat().st_size
    ext = p.suffix.lower()
    expected_from_ext = _EXT_TO_CANONICAL.get(ext, ext.lstrip(".") or "unknown")

    with open(p, "rb") as fh:
        head = fh.read(512)

    detected = "unknown"
    if size == 0:
        detected = "empty"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        detected = "png"
    elif head.startswith(b"\xff\xd8\xff"):
        detected = "jpeg"
    elif head.startswith((b"GIF87a", b"GIF89a")):
        detected = "gif"
    elif len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        detected = "webp"
    elif len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        detected = "wav"
    elif head.startswith(b"%PDF-"):
        detected = "pdf"
    elif head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        detected = "zip"
    elif head.startswith(b"\x1f\x8b"):
        detected = "gzip"
    elif len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("ascii", errors="ignore").strip().lower()
        if brand in ("heic", "heix", "hevc", "mif1", "msf1"):
            detected = "heic"
        elif brand in ("avif", "avis"):
            detected = "avif"
        elif brand == "qt":
            detected = "mov"
        else:
            detected = "mp4"
    else:
        # Try UTF-8 text heuristics
        try:
            sample = head.decode("utf-8").lstrip("\ufeff \t\r\n")
            low = sample.lower()
            if "<svg" in low:
                detected = "svg"
            elif low.startswith("<!doctype html") or low.startswith("<html"):
                detected = "html"
            elif low.startswith("<?xml"):
                detected = "xml"
            elif sample.startswith(("{", "[")):
                # Validate entire file parses as JSON
                json.loads(p.read_text(encoding="utf-8"))
                detected = "json"
            elif ext in (".csv", ".tsv"):
                detected = "csv"
            else:
                detected = "text"
        except Exception:
            detected = "binary"

    # Allow mp4/mov container equivalence only if exact match or expected_from_ext matches
    ext_matches = (detected == expected_from_ext) or (
        expected_from_ext in ("mp4", "mov") and detected in ("mp4", "mov")
    ) or (expected_from_ext == "text" and detected in ("text", "csv", "json", "xml", "svg", "html"))

    return {
        "path": str(p),
        "size_bytes": int(size),
        "empty": size == 0,
        "sha256": sha256_file(p),
        "extension": ext,
        "detected_format": detected,
        "extension_matches_magic": bool(ext_matches) if size > 0 else False,
    }


# ---------------------------------------------------------------------------
# Pure-Python Format Inspectors
# ---------------------------------------------------------------------------


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_png_scanlines(raw: bytes, width: int, height: int, bpp: int) -> bytes:
    stride = width * bpp
    expected_len = height * (stride + 1)
    if len(raw) < expected_len:
        return b""
    out = bytearray(height * stride)
    pos = 0
    for row in range(height):
        ftype = raw[pos]
        pos += 1
        row_start = row * stride
        prev_start = (row - 1) * stride
        for i in range(stride):
            x = raw[pos + i]
            a = out[row_start + i - bpp] if i >= bpp else 0
            b = out[prev_start + i] if row > 0 else 0
            c = out[prev_start + i - bpp] if (row > 0 and i >= bpp) else 0
            if ftype == 0:
                val = x
            elif ftype == 1:
                val = (x + a) & 0xFF
            elif ftype == 2:
                val = (x + b) & 0xFF
            elif ftype == 3:
                val = (x + ((a + b) >> 1)) & 0xFF
            elif ftype == 4:
                val = (x + _paeth_predictor(a, b, c)) & 0xFF
            else:
                return b""
            out[row_start + i] = val
        pos += stride
    return bytes(out)


def inspect_png(path: str | Path, *, sample_pixels: bool = True) -> dict[str, Any]:
    """Inspect PNG dimensions, bit depth, color type, alpha channel, color chunks, and pixel alpha/uniformity."""
    data = Path(path).read_bytes()
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a valid PNG file: {path}")

    pos = 8
    ihdr: dict[str, Any] = {}
    idat_chunks: list[bytes] = []
    chunks_seen: list[str] = []
    text_meta: dict[str, str] = {}
    has_trns = False

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8].decode("latin1")
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        chunks_seen.append(ctype)
        if ctype == "IHDR" and len(cdata) >= 13:
            w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", cdata[:13])
            ihdr = {
                "width": w,
                "height": h,
                "bit_depth": bit_depth,
                "color_type": color_type,
                "interlace": interlace,
            }
        elif ctype == "IDAT":
            idat_chunks.append(cdata)
        elif ctype == "tRNS":
            has_trns = True
        elif ctype == "tEXt" and b"\x00" in cdata:
            k, v = cdata.split(b"\x00", 1)
            text_meta[k.decode("latin1", errors="ignore")] = v.decode("latin1", errors="ignore")
        elif ctype == "IEND":
            break

    if not ihdr:
        raise ValueError(f"PNG missing IHDR chunk: {path}")

    color_type = ihdr["color_type"]
    has_alpha = color_type in (4, 6) or has_trns
    result: dict[str, Any] = {
        "format": "png",
        "width": ihdr["width"],
        "height": ihdr["height"],
        "bit_depth": ihdr["bit_depth"],
        "color_type": color_type,
        "has_alpha": has_alpha,
        "has_srgb_chunk": "sRGB" in chunks_seen,
        "has_icc_chunk": "iCCP" in chunks_seen,
        "has_cicp_chunk": "cICP" in chunks_seen,
        "text_metadata": text_meta,
    }

    # Decode 8-bit non-interlaced RGB/RGBA/Grayscale/GrayAlpha pixels to verify transparency & non-blankness
    channels_map = {0: 1, 2: 3, 4: 2, 6: 4}
    total_px = ihdr["width"] * ihdr["height"]
    if (
        sample_pixels
        and ihdr["bit_depth"] == 8
        and ihdr["interlace"] == 0
        and color_type in channels_map
        and idat_chunks
        and total_px <= 2_500_000
    ):
        try:
            raw = zlib.decompress(b"".join(idat_chunks))
            ch = channels_map[color_type]
            pixels = _unfilter_png_scanlines(raw, ihdr["width"], ihdr["height"], ch)
            if pixels:
                step_px = max(1, total_px // 20000)
                sampled = 0
                transparent_px = 0
                semi_transparent_px = 0
                first_px = pixels[:ch]
                non_uniform = False
                for px_idx in range(0, total_px, step_px):
                    off = px_idx * ch
                    px = pixels[off : off + ch]
                    sampled += 1
                    if px != first_px:
                        non_uniform = True
                    if ch in (2, 4):
                        alpha = px[-1]
                        if alpha == 0:
                            transparent_px += 1
                        elif alpha < 255:
                            semi_transparent_px += 1
                result["pixel_stats"] = {
                    "sampled_pixels": sampled,
                    "non_uniform": non_uniform,
                    "transparent_pixel_ratio": round(transparent_px / sampled, 4) if sampled else 0.0,
                    "any_transparency_ratio": round((transparent_px + semi_transparent_px) / sampled, 4) if sampled else 0.0,
                }
        except zlib.error:
            result["pixel_stats_error"] = "IDAT zlib decompression failed"

    return result


def inspect_jpeg(path: str | Path) -> dict[str, Any]:
    """Parse JPEG SOF markers for exact width, height, precision, and color components."""
    data = Path(path).read_bytes()
    if len(data) < 4 or not data.startswith(b"\xff\xd8"):
        raise ValueError(f"Not a valid JPEG file: {path}")
    pos = 2
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > len(data):
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if marker in sof_markers and pos + 7 <= len(data):
            precision = data[pos + 2]
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            components = data[pos + 7] if pos + 7 < len(data) else 3
            return {
                "format": "jpeg",
                "width": int(width),
                "height": int(height),
                "precision_bits": int(precision),
                "components": int(components),
                "has_alpha": False,
            }
        pos += seg_len
    return {"format": "jpeg", "has_alpha": False}


def inspect_pdf(path: str | Path) -> dict[str, Any]:
    """Inspect PDF header, EOF trailer, page count, and readable text fragments."""
    data = Path(path).read_bytes()
    if not data.startswith(b"%PDF-"):
        raise ValueError(f"Not a valid PDF file: {path}")
    header_line = data[:24].split(b"\n", 1)[0].decode("latin1", errors="ignore").strip()
    has_eof = b"%%EOF" in data[-2048:]
    page_matches = re.findall(rb"/Type\s*/Page\b(?!s)", data)
    page_count = len(page_matches)

    # Collect raw text plus any FlateDecode decompressed stream text for substring checks
    text_fragments: list[str] = [data.decode("latin1", errors="ignore")]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        chunk = m.group(1)
        try:
            dec = zlib.decompress(chunk)
            text_fragments.append(dec.decode("latin1", errors="ignore"))
        except Exception:
            pass
    searchable = "\n".join(text_fragments)
    return {
        "format": "pdf",
        "header": header_line,
        "has_eof": has_eof,
        "page_count": page_count,
        "_searchable_text": searchable,
    }


def _get_nested_key(obj: Any, dotted: str) -> tuple[bool, Any]:
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def inspect_json(path: str | Path) -> dict[str, Any]:
    raw = Path(path).read_text(encoding="utf-8")
    parsed = json.loads(raw)
    info: dict[str, Any] = {
        "format": "json",
        "root_type": type(parsed).__name__,
        "_parsed": parsed,
        "_raw_text": raw,
    }
    if isinstance(parsed, dict):
        info["top_level_keys"] = sorted(parsed.keys())
    elif isinstance(parsed, list):
        info["item_count"] = len(parsed)
    return info


def inspect_csv(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8-sig")
    delimiter = "\t" if p.suffix.lower() == ".tsv" else ","
    reader = csv.DictReader(io.StringIO(raw), delimiter=delimiter)
    headers = list(reader.fieldnames or [])
    rows = list(reader)
    return {
        "format": "csv",
        "delimiter": delimiter,
        "headers": headers,
        "row_count": len(rows),
        "_rows": rows,
        "_raw_text": raw,
    }


def inspect_zip(path: str | Path) -> dict[str, Any]:
    with zipfile.ZipFile(str(path), "r") as zf:
        bad_member = zf.testzip()
        members = zf.namelist()
    return {
        "format": "zip",
        "crc_ok": bad_member is None,
        "first_bad_member": bad_member,
        "member_count": len(members),
        "members": members,
    }


def inspect_media(path: str | Path, *, positive_control_wav: str | Path | None = None) -> dict[str, Any]:
    fmt = detect_file_format(path)["detected_format"]
    if fmt == "wav":
        res = analyze_wav_audio(path, positive_control_wav=positive_control_wav)
        res["format"] = "wav"
        return res
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return {"format": fmt, "ffprobe_available": False}
    proc = subprocess.run(
        [ffprobe, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", str(path)],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"format": fmt, "ffprobe_available": True, "ffprobe_error": proc.stderr.strip()}
    probe = json.loads(proc.stdout)
    streams = probe.get("streams") or []
    vstreams = [s for s in streams if s.get("codec_type") == "video"]
    astreams = [s for s in streams if s.get("codec_type") == "audio"]
    fmt_info = probe.get("format") or {}
    out: dict[str, Any] = {
        "format": fmt,
        "ffprobe_available": True,
        "duration_s": float(fmt_info.get("duration", 0.0) or 0.0),
        "video_stream_count": len(vstreams),
        "audio_stream_count": len(astreams),
    }
    if vstreams:
        v0 = vstreams[0]
        out["width"] = int(v0.get("width", 0) or 0)
        out["height"] = int(v0.get("height", 0) or 0)
        out["video_codec"] = v0.get("codec_name")
        out["color_transfer"] = v0.get("color_transfer")
        out["color_primaries"] = v0.get("color_primaries")
    if astreams:
        out["audio_codec"] = astreams[0].get("codec_name")
    return out


def inspect_export_file(path: str | Path, *, positive_control_wav: str | Path | None = None) -> dict[str, Any]:
    """Run magic-byte detection plus deep format-appropriate inspection."""
    meta = detect_file_format(path)
    fmt = meta["detected_format"]
    details: dict[str, Any] = {}
    if fmt == "png":
        details = inspect_png(path)
    elif fmt == "jpeg":
        details = inspect_jpeg(path)
    elif fmt == "pdf":
        details = inspect_pdf(path)
    elif fmt == "json":
        details = inspect_json(path)
    elif fmt == "csv":
        details = inspect_csv(path)
    elif fmt == "zip":
        details = inspect_zip(path)
    elif fmt in ("wav", "mp4", "mov", "heic"):
        details = inspect_media(path, positive_control_wav=positive_control_wav)
    elif fmt in ("text", "svg", "html", "xml"):
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
        details = {
            "format": fmt,
            "char_count": len(raw),
            "line_count": len(raw.splitlines()),
            "_raw_text": raw,
        }
    return {**meta, "details": details}


def _strip_private_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_private_keys(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, list):
        return [_strip_private_keys(i) for i in obj]
    return obj


# ---------------------------------------------------------------------------
# Export Expectation Verification & Differential Comparison
# ---------------------------------------------------------------------------


def verify_export_expectations(
    path: str | Path,
    expectations: dict[str, Any] | None = None,
    *,
    positive_control_wav: str | Path | None = None,
) -> dict[str, Any]:
    """Assert declared format, structural, transparency, row, key, text, and media expectations on an export."""
    exp = expectations or {}
    inspected = inspect_export_file(path, positive_control_wav=positive_control_wav)
    details = inspected.get("details") or {}
    failures: list[str] = []
    checks: list[dict[str, Any]] = []

    def _check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "passed": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # Always require non-empty unless explicitly allowed
    if not exp.get("allow_empty", False):
        _check("non_empty", not inspected["empty"], f"size_bytes={inspected['size_bytes']}")

    if exp.get("min_bytes") is not None:
        _check("min_bytes", inspected["size_bytes"] >= int(exp["min_bytes"]), f"got {inspected['size_bytes']} < {exp['min_bytes']}")

    if exp.get("format"):
        want_fmt = str(exp["format"]).lower()
        got_fmt = inspected["detected_format"]
        _check("magic_format", got_fmt == want_fmt, f"expected {want_fmt}, got {got_fmt}")

    if exp.get("require_extension_match", True) and not inspected["empty"]:
        _check(
            "extension_matches_magic",
            inspected["extension_matches_magic"],
            f"ext={inspected['extension']} vs magic={inspected['detected_format']}",
        )

    # Image / Video dimension assertions
    for dim in ("width", "height"):
        if exp.get(dim) is not None:
            got = details.get(dim)
            _check(dim, got == int(exp[dim]), f"expected {exp[dim]}, got {got}")
        if exp.get(f"min_{dim}") is not None:
            got = details.get(dim) or 0
            _check(f"min_{dim}", got >= int(exp[f"min_{dim}"]), f"got {got} < {exp[f'min_{dim}']}")

    # Alpha & transparency assertions (PNG/JPEG)
    if "has_alpha" in exp:
        want_a = bool(exp["has_alpha"])
        got_a = bool(details.get("has_alpha", False))
        _check("has_alpha", got_a == want_a, f"expected has_alpha={want_a}, got {got_a}")

    px_stats = details.get("pixel_stats") or {}
    if exp.get("expect_transparent_pixels") is True:
        ratio = float(px_stats.get("any_transparency_ratio", 0.0))
        _check("transparent_pixels_present", ratio > 0.0, f"any_transparency_ratio={ratio}")
    elif exp.get("expect_transparent_pixels") is False and px_stats:
        ratio = float(px_stats.get("any_transparency_ratio", 0.0))
        _check("transparent_pixels_absent", ratio == 0.0, f"any_transparency_ratio={ratio}")

    if exp.get("expect_non_uniform") is True and px_stats:
        _check("non_uniform_image", bool(px_stats.get("non_uniform")), f"non_uniform={px_stats.get('non_uniform')}")

    # PDF assertions
    if details.get("format") == "pdf":
        _check("pdf_eof", bool(details.get("has_eof")), f"has_eof={details.get('has_eof')}")
        if exp.get("min_pages") is not None:
            _check("min_pages", (details.get("page_count") or 0) >= int(exp["min_pages"]), f"pages={details.get('page_count')}")
        if exp.get("page_count") is not None:
            _check("page_count", details.get("page_count") == int(exp["page_count"]), f"pages={details.get('page_count')}")

    # CSV assertions
    if details.get("format") == "csv":
        headers = details.get("headers") or []
        rows = details.get("_rows") or []
        for col in exp.get("required_columns") or []:
            _check(f"csv_column:{col}", col in headers, f"headers={headers}")
        if exp.get("row_count") is not None:
            _check("csv_row_count", len(rows) == int(exp["row_count"]), f"expected {exp['row_count']}, got {len(rows)}")
        if exp.get("min_rows") is not None:
            _check("csv_min_rows", len(rows) >= int(exp["min_rows"]), f"got {len(rows)} < {exp['min_rows']}")
        if exp.get("max_rows") is not None:
            _check("csv_max_rows", len(rows) <= int(exp["max_rows"]), f"got {len(rows)} > {exp['max_rows']}")
        for col, want_val in (exp.get("row_predicates") or {}).items():
            bad = [i for i, r in enumerate(rows) if str(r.get(col, "")) != str(want_val)]
            _check(
                f"csv_predicate:{col}=={want_val}",
                len(bad) == 0 and len(rows) > 0,
                f"mismatched_rows={len(bad)} of {len(rows)}",
            )

    # JSON assertions
    if details.get("format") == "json":
        parsed = details.get("_parsed")
        for key_path in exp.get("required_keys") or []:
            found, _ = _get_nested_key(parsed, str(key_path))
            _check(f"json_key:{key_path}", found, f"key {key_path!r} present={found}")
        for key_path, want_val in (exp.get("key_equals") or {}).items():
            found, got_val = _get_nested_key(parsed, str(key_path))
            _check(f"json_eq:{key_path}", found and got_val == want_val, f"expected {want_val!r}, got {got_val!r}")

    # ZIP assertions
    if details.get("format") == "zip":
        _check("zip_crc_ok", bool(details.get("crc_ok")), f"first_bad_member={details.get('first_bad_member')}")
        members = details.get("members") or []
        for req_m in exp.get("required_members") or []:
            _check(f"zip_member:{req_m}", req_m in members, f"present={req_m in members}")

    # Text / SVG / HTML / PDF / CSV / JSON substring assertions
    searchable_text = details.get("_searchable_text") or details.get("_raw_text") or ""
    if searchable_text or exp.get("required_substrings") or exp.get("forbidden_substrings"):
        for sub in exp.get("required_substrings") or []:
            _check(f"contains:{sub}", str(sub) in searchable_text, f"substring {sub!r} found={str(sub) in searchable_text}")
        for sub in exp.get("forbidden_substrings") or []:
            _check(f"excludes:{sub}", str(sub) not in searchable_text, f"forbidden substring {sub!r} present={str(sub) in searchable_text}")

    # WAV / Audio non-silence assertion
    if details.get("format") == "wav" and exp.get("expect_non_silent"):
        _check("wav_non_silent", not bool(details.get("all_silent")), f"rms_dbfs={details.get('rms_dbfs')}")

    passed = len(failures) == 0
    return {
        "passed": passed,
        "diagnosis_basis": "Observed behavior" if passed else "Measured difference",
        "path": str(path),
        "sha256": inspected["sha256"],
        "detected_format": inspected["detected_format"],
        "checks": checks,
        "failures": failures,
        "inspection": _strip_private_keys(inspected),
    }


def compare_exports(
    baseline_path: str | Path,
    variant_path: str | Path,
    *,
    expect_different: bool = True,
) -> dict[str, Any]:
    """Compare two exported files to prove a control toggle/option changed (or preserved) the output."""
    base = inspect_export_file(baseline_path)
    var = inspect_export_file(variant_path)
    identical = base["sha256"] == var["sha256"]
    deltas: dict[str, Any] = {
        "size_bytes_delta": var["size_bytes"] - base["size_bytes"],
        "format_changed": base["detected_format"] != var["detected_format"],
        "baseline_format": base["detected_format"],
        "variant_format": var["detected_format"],
    }
    bd = base.get("details") or {}
    vd = var.get("details") or {}
    for field in ("width", "height", "has_alpha", "page_count", "row_count", "member_count"):
        if field in bd or field in vd:
            if bd.get(field) != vd.get(field):
                deltas[field] = {"baseline": bd.get(field), "variant": vd.get(field)}
    if "pixel_stats" in bd and "pixel_stats" in vd:
        b_tr = bd["pixel_stats"].get("any_transparency_ratio")
        v_tr = vd["pixel_stats"].get("any_transparency_ratio")
        if b_tr != v_tr:
            deltas["any_transparency_ratio"] = {"baseline": b_tr, "variant": v_tr}

    passed = (not identical) if expect_different else identical
    return {
        "passed": passed,
        "diagnosis_basis": "Measured difference",
        "expect_different": bool(expect_different),
        "identical": identical,
        "sha256_changed": not identical,
        "baseline_sha256": base["sha256"],
        "variant_sha256": var["sha256"],
        "deltas": deltas,
    }
