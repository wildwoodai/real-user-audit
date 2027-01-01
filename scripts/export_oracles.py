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
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from fractions import Fraction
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
    ".exr": "exr",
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
    ".mkv": "mkv",
    ".webm": "webm",
    ".mxf": "mxf",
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
    ".edl": "text",
    ".xml": "xml",
    ".fcpxml": "xml",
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
    elif head.startswith(b"\x76\x2f\x31\x01"):
        detected = "exr"
    elif head.startswith(b"\x1a\x45\xdf\xa3"):
        detected = "webm" if b"webm" in head.lower() else "mkv"
    elif head.startswith(b"\x06\x0e\x2b\x34"):
        detected = "mxf"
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
    cicp_values: dict[str, int] | None = None
    icc_profile_name: str | None = None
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
        elif ctype == "cICP" and len(cdata) >= 4:
            cp_p, trc, mat, rng = struct.unpack(">BBBB", cdata[:4])
            cicp_values = {
                "color_primaries": cp_p,
                "transfer_characteristics": trc,
                "matrix_coefficients": mat,
                "video_full_range_flag": rng,
            }
        elif ctype == "iCCP" and b"\x00" in cdata:
            icc_profile_name = cdata.split(b"\x00", 1)[0].decode("latin1", errors="ignore")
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
        "icc_profile_name": icc_profile_name,
        "has_cicp_chunk": "cICP" in chunks_seen,
        "cicp": cicp_values,
        "text_metadata": text_meta,
    }

    # Decode 8-bit OR 16-bit non-interlaced RGB/RGBA/Grayscale/GrayAlpha pixels
    channels_map = {0: 1, 2: 3, 4: 2, 6: 4}
    total_px = ihdr["width"] * ihdr["height"]
    if (
        sample_pixels
        and ihdr["bit_depth"] in (8, 16)
        and ihdr["interlace"] == 0
        and color_type in channels_map
        and idat_chunks
        and total_px <= 2_500_000
    ):
        try:
            raw = zlib.decompress(b"".join(idat_chunks))
            ch = channels_map[color_type]
            bpc = ihdr["bit_depth"] // 8
            bpp = ch * bpc
            pixels = _unfilter_png_scanlines(raw, ihdr["width"], ihdr["height"], bpp)
            if pixels:
                step_px = max(1, total_px // 20000)
                sampled = 0
                transparent_px = 0
                semi_transparent_px = 0
                first_px = pixels[:bpp]
                non_uniform = False
                max_alpha = 65535 if bpc == 2 else 255
                for px_idx in range(0, total_px, step_px):
                    off = px_idx * bpp
                    px = pixels[off : off + bpp]
                    sampled += 1
                    if px != first_px:
                        non_uniform = True
                    if ch in (2, 4):
                        alpha = struct.unpack(">H", px[-2:])[0] if bpc == 2 else px[-1]
                        if alpha == 0:
                            transparent_px += 1
                        elif alpha < max_alpha:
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


_EXR_REQUIRED_ATTRIBUTES: tuple[str, ...] = (
    "channels",
    "compression",
    "dataWindow",
    "displayWindow",
    "lineOrder",
    "pixelAspectRatio",
    "screenWindowCenter",
    "screenWindowWidth",
)


def inspect_exr(path: str | Path) -> dict[str, Any]:
    """Pure-Python OpenEXR header validator checking magic bytes and all 8 spec-mandatory attributes."""
    data = Path(path).read_bytes()
    if len(data) < 12 or not data.startswith(b"\x76\x2f\x31\x01"):
        raise ValueError(f"Not a valid OpenEXR file: {path}")
    version_field = struct.unpack("<I", data[4:8])[0]
    version = version_field & 0xFF
    is_multipart = bool(version_field & 0x1000)
    pos = 8
    attributes: dict[str, str] = {}
    width = height = None
    header_terminated = False
    max_scan = min(len(data), 1024 * 1024)
    while pos < max_scan:
        if data[pos] == 0:
            header_terminated = True
            break
        nul1 = data.find(b"\x00", pos, max_scan)
        if nul1 < 0:
            break
        name = data[pos:nul1].decode("latin1", errors="replace")
        pos = nul1 + 1
        nul2 = data.find(b"\x00", pos, max_scan)
        if nul2 < 0 or nul2 + 5 > max_scan:
            break
        atype = data[pos:nul2].decode("latin1", errors="replace")
        pos = nul2 + 1
        asize = struct.unpack("<I", data[pos : pos + 4])[0]
        pos += 4
        if pos + asize > len(data):
            break
        aval = data[pos : pos + asize]
        pos += asize
        attributes[name] = atype
        if name == "dataWindow" and atype == "box2i" and asize == 16:
            xmin, ymin, xmax, ymax = struct.unpack("<iiii", aval)
            width = xmax - xmin + 1
            height = ymax - ymin + 1

    missing_required = [attr for attr in _EXR_REQUIRED_ATTRIBUTES if attr not in attributes]
    return {
        "format": "exr",
        "exr_version": version,
        "multipart": is_multipart,
        "header_terminated": header_terminated,
        "width": width,
        "height": height,
        "attribute_names": sorted(attributes.keys()),
        "missing_required_attributes": missing_required,
        "spec_valid": header_terminated and len(missing_required) == 0,
    }


def inspect_xml(path: str | Path) -> dict[str, Any]:
    """Validate XML / FCPXML / SVG structural well-formedness and optional xmllint check."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8", errors="replace")
    well_formed = False
    root_tag = None
    parse_error = None
    child_count = 0
    fcpxml_version = None
    try:
        root = ET.fromstring(raw)
        well_formed = True
        root_tag = root.tag.split("}")[-1]
        child_count = len(list(root))
        if root_tag == "fcpxml":
            fcpxml_version = root.attrib.get("version")
    except ET.ParseError as exc:
        parse_error = str(exc)

    xmllint_ok = None
    xmllint_err = None
    xmllint = shutil.which("xmllint")
    if xmllint:
        proc = subprocess.run(
            [xmllint, "--noout", str(p)], capture_output=True, text=True, shell=False, check=False, timeout=15
        )
        xmllint_ok = proc.returncode == 0
        if not xmllint_ok:
            xmllint_err = proc.stderr.strip()[:400]

    return {
        "format": "svg" if p.suffix.lower() == ".svg" else "xml",
        "well_formed": well_formed,
        "root_tag": root_tag,
        "child_count": child_count,
        "fcpxml_version": fcpxml_version,
        "parse_error": parse_error,
        "xmllint_ok": xmllint_ok,
        "xmllint_error": xmllint_err,
        "char_count": len(raw),
        "line_count": len(raw.splitlines()),
        "_raw_text": raw,
    }


def inspect_media(
    path: str | Path,
    *,
    positive_control_wav: str | Path | None = None,
    full_decode: bool = False,
) -> dict[str, Any]:
    fmt = detect_file_format(path)["detected_format"]
    if fmt == "wav":
        res = analyze_wav_audio(path, positive_control_wav=positive_control_wav)
        res["format"] = "wav"
        return res
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return {"format": fmt, "ffprobe_available": False}
    probe_args = [ffprobe, "-v", "error", "-print_format", "json", "-show_format", "-show_streams"]
    if full_decode:
        probe_args.append("-count_frames")
    probe_args.append(str(path))
    proc = subprocess.run(
        probe_args,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
        timeout=90 if full_decode else 30,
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
        "container_format_name": fmt_info.get("format_name"),
        "ffprobe_available": True,
        "duration_s": float(fmt_info.get("duration", 0.0) or 0.0),
        "bit_rate": int(fmt_info.get("bit_rate", 0) or 0),
        "video_stream_count": len(vstreams),
        "audio_stream_count": len(astreams),
    }
    if vstreams:
        v0 = vstreams[0]
        out["width"] = int(v0.get("width", 0) or 0)
        out["height"] = int(v0.get("height", 0) or 0)
        out["video_codec"] = v0.get("codec_name")
        out["video_profile"] = v0.get("profile")
        out["pix_fmt"] = v0.get("pix_fmt")
        out["avg_frame_rate"] = v0.get("avg_frame_rate")
        out["color_transfer"] = v0.get("color_transfer")
        out["color_primaries"] = v0.get("color_primaries")
        out["color_space"] = v0.get("color_space")
        out["color_range"] = v0.get("color_range")
        if v0.get("nb_read_frames") is not None:
            out["decoded_video_frames"] = int(v0["nb_read_frames"])
    if astreams:
        out["audio_codec"] = astreams[0].get("codec_name")
        if astreams[0].get("nb_read_frames") is not None:
            out["decoded_audio_frames"] = int(astreams[0]["nb_read_frames"])

    if full_decode and vstreams:
        # Packet PTS cadence drift check
        pproc = subprocess.run(
            [
                ffprobe,
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_packets",
                "-show_entries",
                "packet=pts_time,dts_time",
                "-of",
                "json",
                str(path),
            ],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
            timeout=90,
        )
        if pproc.returncode == 0 and pproc.stdout.strip():
            pkts = json.loads(pproc.stdout).get("packets") or []
            pts_list = sorted(float(p["pts_time"]) for p in pkts if "pts_time" in p)
            out["packet_count"] = len(pkts)
            out["pts_count"] = len(pts_list)
            avg_r = out.get("avg_frame_rate") or "0/0"
            if len(pts_list) >= 2 and "/" in avg_r and not avg_r.endswith("/0"):
                fps_f = float(Fraction(avg_r))
                if fps_f > 0:
                    drift_s = max(abs((pt - pts_list[0]) - idx / fps_f) for idx, pt in enumerate(pts_list))
                    out["max_pts_drift_ms"] = round(drift_s * 1000.0, 4)

        # Full-sequence decode check (catches mid-file tile errors & all-gray/solid-color renders!)
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg:
            dproc = subprocess.run(
                [
                    ffmpeg,
                    "-nostdin",
                    "-v",
                    "error",
                    "-i",
                    str(path),
                    "-map",
                    "0:v:0",
                    "-vf",
                    "scale=32:18",
                    "-pix_fmt",
                    "rgb24",
                    "-f",
                    "rawvideo",
                    "-",
                ],
                capture_output=True,
                shell=False,
                check=False,
                timeout=120,
            )
            stderr_txt = dproc.stderr.decode("utf-8", errors="replace").strip()
            out["full_decode_exit_code"] = dproc.returncode
            out["full_decode_errors"] = stderr_txt[:500] if stderr_txt else ""
            raw_vid = dproc.stdout
            fsize = 32 * 18 * 3
            nframes = len(raw_vid) // fsize
            uniform_frames = 0
            for fi in range(nframes):
                seg = raw_vid[fi * fsize : (fi + 1) * fsize]
                p0 = seg[:3]
                if all(abs(seg[k] - p0[k % 3]) <= 2 for k in range(0, fsize, 9)):
                    uniform_frames += 1
            out["full_decode_sampled_frames"] = nframes
            out["full_decode_uniform_frames"] = uniform_frames
            out["all_frames_uniform"] = nframes > 0 and uniform_frames == nframes
    return out


def check_os_interop(path: str | Path) -> dict[str, Any]:
    """Verify OS-native frameworks can actually decode the exported image or movie (catches EXR/MJPEG incompatibilities)."""
    p = Path(path).expanduser().resolve()
    fmt = detect_file_format(p)["detected_format"]
    if sys.platform == "darwin":
        if fmt in ("png", "jpeg", "exr", "heic", "webp", "gif"):
            sips = shutil.which("sips")
            if sips:
                proc = subprocess.run(
                    [sips, "-g", "pixelWidth", "-g", "pixelHeight", "-g", "format", str(p)],
                    capture_output=True,
                    text=True,
                    shell=False,
                    check=False,
                    timeout=15,
                )
                out_txt = proc.stdout + "\n" + proc.stderr
                ok = proc.returncode == 0 and "pixelWidth:" in out_txt and "<nil>" not in out_txt
                return {
                    "platform": "macos",
                    "tool": "sips/ImageIO",
                    "passed": ok,
                    "detail": out_txt.strip()[:400],
                }
        if fmt in ("mp4", "mov"):
            # Try mac_desktop_cu probe-media if compiled, else mdls/afinfo fallback
            try:
                from desktop_cu import DesktopCU

                cu = DesktopCU()
                res = cu.probe_media(p)
                return {
                    "platform": "macos",
                    "tool": "ImageIO/AVFoundation",
                    "passed": bool(res.get("decodable")),
                    "detail": res,
                }
            except Exception as exc:
                return {"platform": "macos", "tool": "AVFoundation", "passed": None, "detail": f"probe unavailable: {exc}"}
    return {"platform": sys.platform, "tool": "none", "passed": None, "detail": f"No OS-native probe for {fmt} on {sys.platform}"}


_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("macos_user_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("macos_external_volume", re.compile(r"/Volumes/[^/\s\"']+")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+\\")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("bearer_or_api_key", re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
)


def scan_redaction(
    target: str | Path,
    *,
    extra_patterns: Sequence[str] = (),
    allow_substrings: Sequence[str] = (),
) -> dict[str, Any]:
    """Scan exported feedback drafts, logs, or diagnostic previews for leaked user paths or private secrets."""
    root = Path(target).expanduser().resolve()
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
    patterns = list(_REDACTION_PATTERNS) + [
        (f"custom_{i}", re.compile(pat)) for i, pat in enumerate(extra_patterns, start=1)
    ]
    findings: list[dict[str, Any]] = []
    scanned = 0
    for f in files:
        if f.stat().st_size > 10 * 1024 * 1024:
            continue
        try:
            txt = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for line_no, line in enumerate(txt.splitlines(), start=1):
            for kind, rx in patterns:
                for m in rx.finditer(line):
                    val = m.group(0)
                    if any(allow in val for allow in allow_substrings):
                        continue
                    findings.append(
                        {
                            "file": str(f),
                            "line": line_no,
                            "kind": kind,
                            "match": val,
                        }
                    )
                    if len(findings) >= 100:
                        break
    return {
        "passed": len(findings) == 0,
        "diagnosis_basis": "Observed behavior" if not findings else "Measured difference",
        "files_scanned": scanned,
        "finding_count": len(findings),
        "findings": findings,
    }


def inspect_export_file(
    path: str | Path,
    *,
    positive_control_wav: str | Path | None = None,
    full_decode: bool = False,
) -> dict[str, Any]:
    """Run magic-byte detection plus deep format-appropriate inspection."""
    meta = detect_file_format(path)
    fmt = meta["detected_format"]
    details: dict[str, Any] = {}
    if fmt == "png":
        details = inspect_png(path)
    elif fmt == "jpeg":
        details = inspect_jpeg(path)
    elif fmt == "exr":
        details = inspect_exr(path)
    elif fmt == "pdf":
        details = inspect_pdf(path)
    elif fmt == "json":
        details = inspect_json(path)
    elif fmt == "csv":
        details = inspect_csv(path)
    elif fmt == "zip":
        details = inspect_zip(path)
    elif fmt in ("wav", "mp4", "mov", "mkv", "webm", "mxf", "heic"):
        details = inspect_media(path, positive_control_wav=positive_control_wav, full_decode=full_decode)
    elif fmt in ("xml", "svg"):
        details = inspect_xml(path)
    elif fmt in ("text", "html"):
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
    full_decode: bool = False,
    os_interop: bool = False,
) -> dict[str, Any]:
    """Assert declared format, structural, transparency, header, media, interop & redaction expectations on an export."""
    exp = expectations or {}
    inspected = inspect_export_file(path, positive_control_wav=positive_control_wav, full_decode=full_decode)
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

    # PNG bit-depth & cICP/iCCP assertions (catches 8-bit SDR written under HDR-PQ filename!)
    if details.get("format") == "png":
        if exp.get("bit_depth") is not None:
            _check("png_bit_depth", details.get("bit_depth") == int(exp["bit_depth"]), f"got {details.get('bit_depth')}")
        if exp.get("cicp") is not None:
            got_cicp = details.get("cicp") or {}
            for ck, cv in (exp["cicp"] or {}).items():
                _check(f"png_cicp:{ck}", got_cicp.get(ck) == int(cv), f"expected {cv}, got {got_cicp.get(ck)}")

    # OpenEXR mandatory spec-attribute validation (catches Apple ImageIO header rejections!)
    if details.get("format") == "exr":
        _check(
            "exr_spec_valid",
            bool(details.get("spec_valid")),
            f"missing_required_attributes={details.get('missing_required_attributes')}",
        )

    # XML / FCPXML / SVG structural validation
    if details.get("format") in ("xml", "svg"):
        _check("xml_well_formed", bool(details.get("well_formed")), f"parse_error={details.get('parse_error')}")
        if exp.get("root_tag") is not None:
            _check("xml_root_tag", details.get("root_tag") == exp["root_tag"], f"got {details.get('root_tag')}")
        if details.get("xmllint_ok") is False:
            _check("xmllint", False, str(details.get("xmllint_error")))

    # Full-sequence media validation (catches gray renders, tile errors, dropped streams, PTS drift)
    if full_decode and details.get("ffprobe_available"):
        _check("media_full_decode_ok", details.get("full_decode_exit_code", 0) == 0 and not details.get("full_decode_errors"), str(details.get("full_decode_errors") or "ok"))
        if not exp.get("allow_uniform_video", False) and details.get("all_frames_uniform") is True:
            _check("media_non_uniform_frames", False, f"all {details.get('full_decode_sampled_frames')} decoded frames are uniform/solid")
        if exp.get("video_stream_count") is not None:
            _check("video_stream_count", details.get("video_stream_count") == int(exp["video_stream_count"]), f"got {details.get('video_stream_count')}")
        if exp.get("audio_stream_count") is not None:
            _check("audio_stream_count", details.get("audio_stream_count") == int(exp["audio_stream_count"]), f"got {details.get('audio_stream_count')}")
        if exp.get("max_pts_drift_ms") is not None and details.get("max_pts_drift_ms") is not None:
            _check("pts_cadence_drift", float(details["max_pts_drift_ms"]) <= float(exp["max_pts_drift_ms"]), f"max_pts_drift_ms={details['max_pts_drift_ms']}")
        for tag_k in ("color_primaries", "color_transfer", "color_space", "color_range"):
            if exp.get(tag_k) is not None:
                _check(f"media_{tag_k}", details.get(tag_k) == exp[tag_k], f"expected {exp[tag_k]}, got {details.get(tag_k)}")

    interop_result = None
    if os_interop:
        interop_result = check_os_interop(path)
        if interop_result.get("passed") is not None:
            _check("os_native_interop", bool(interop_result["passed"]), str(interop_result.get("detail")))

    passed = len(failures) == 0
    return {
        "passed": passed,
        "diagnosis_basis": "Observed behavior" if passed else "Measured difference",
        "path": str(path),
        "sha256": inspected["sha256"],
        "detected_format": inspected["detected_format"],
        "checks": checks,
        "failures": failures,
        **({"os_interop": interop_result} if interop_result is not None else {}),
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
