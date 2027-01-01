#!/usr/bin/env python3
"""100% app-agnostic pure-Python perceptual visual oracle & local reference discovery engine.

Strictly stdlib-only Python 3.11+ (with optional `sips` / `ffmpeg` normalization via shell=False).
Provides:
  - Pure-Python PNG decoder (8/16-bit Grayscale, RGB, Indexed/Palette, Gray+Alpha, RGBA + tRNS)
    and RGBA PNG encoder
  - Optional Display-P3 -> sRGB ICC profile normalization (`sips`) & video/image conversion (`ffmpeg`)
  - Exact CIEDE2000 (Delta-E 2000) perceptual color difference & windowed 8x8 SSIM structural similarity
  - ROI inclusion cropping & repeatable ignore-box masking (for clocks, cursors, timestamps)
  - Pure-Python 3-up contact sheet renderer: REFERENCE | ACTUAL | AMPLIFIED PERCEPTUAL DIFF HEATMAP
  - Metamorphic visual relation verifiers (`identity`, `must_differ`, `luma_increase`, `luma_decrease`)
  - Read-only local reference-oracle discovery (`discover_local_oracles`) & SHA-256 locked manifests
"""

from __future__ import annotations

import binascii
import datetime as dt
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any, Sequence

from audit_core import sha256_file

# ---------------------------------------------------------------------------
# Named Perceptual Tolerance Presets (Always Overridable Per Check)
# ---------------------------------------------------------------------------

VISUAL_PRESETS: dict[str, dict[str, float]] = {
    "color_critical": {
        "max_mean_delta_e": 1.5,
        "max_p99_delta_e": 5.0,
        "min_ssim": 0.97,
        "max_pct_above_jnd": 5.0,
    },
    "ui_layout": {
        "max_mean_delta_e": 3.5,
        "max_p99_delta_e": 15.0,
        "min_ssim": 0.92,
        "max_pct_above_jnd": 12.0,
    },
    "document_render": {
        "max_mean_delta_e": 2.5,
        "max_p99_delta_e": 10.0,
        "min_ssim": 0.95,
        "max_pct_above_jnd": 8.0,
    },
    "metamorphic_identity": {
        "max_mean_delta_e": 1.0,
        "max_p99_delta_e": 3.0,
        "min_ssim": 0.99,
        "max_pct_above_jnd": 1.0,
    },
    "hdr_pq": {
        "max_mean_delta_e": 3.0,
        "max_p95_delta_e": 6.0,
        "max_p99_delta_e": 10.0,
        "max_midtone_pct": 3.0,
        "max_clip_pct": 0.1,
        "min_correlation": 0.85,
        "min_ssim": 0.95,
        "max_pct_above_jnd": 10.0,
    },
}

VALID_ORACLE_STRATEGIES: tuple[str, ...] = (
    "differential_app",
    "differential_cli",
    "design_spec",
    "procedural",
    "metamorphic",
    "user_supplied",
)

VALID_METAMORPHIC_RELATIONS: tuple[str, ...] = (
    "identity",
    "must_differ",
    "luma_increase",
    "luma_decrease",
)

# Precomputed sRGB [0..255] -> linear RGB lookup table
_SRGB_TO_LIN: tuple[float, ...] = tuple(
    (c / 255.0) / 12.92 if (c / 255.0) <= 0.04045 else (((c / 255.0) + 0.055) / 1.055) ** 2.4
    for c in range(256)
)

# D65 standard illuminant white point
_D65_XN = 0.95047
_D65_YN = 1.00000
_D65_ZN = 1.08883
_LAB_EPS = (6.0 / 29.0) ** 3
_LAB_KAPPA = (1.0 / 3.0) * ((29.0 / 6.0) ** 2)
_LAB_OFFSET = 4.0 / 29.0
_POW25_7 = 25.0 ** 7


# ---------------------------------------------------------------------------
# Pure-Python PNG Decoder & Encoder
# ---------------------------------------------------------------------------


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_scanlines(raw: bytes, width: int, height: int, bpp: int, stride: int) -> bytes:
    expected = height * (stride + 1)
    if len(raw) < expected:
        raise ValueError(f"Truncated PNG IDAT stream: got {len(raw)} bytes, expected >= {expected}")
    out = bytearray(height * stride)
    pos = 0
    for row in range(height):
        ftype = raw[pos]
        pos += 1
        row_start = row * stride
        prev_start = (row - 1) * stride
        if ftype == 0:
            out[row_start : row_start + stride] = raw[pos : pos + stride]
        elif ftype == 1:
            for i in range(stride):
                a = out[row_start + i - bpp] if i >= bpp else 0
                out[row_start + i] = (raw[pos + i] + a) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                b = out[prev_start + i] if row > 0 else 0
                out[row_start + i] = (raw[pos + i] + b) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                a = out[row_start + i - bpp] if i >= bpp else 0
                b = out[prev_start + i] if row > 0 else 0
                out[row_start + i] = (raw[pos + i] + ((a + b) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = out[row_start + i - bpp] if i >= bpp else 0
                b = out[prev_start + i] if row > 0 else 0
                c = out[prev_start + i - bpp] if (row > 0 and i >= bpp) else 0
                out[row_start + i] = (raw[pos + i] + _paeth(a, b, c)) & 0xFF
        else:
            raise ValueError(f"Unsupported PNG scanline filter type: {ftype}")
        pos += stride
    return bytes(out)


def decode_png_rgba(path: str | Path) -> tuple[int, int, bytearray]:
    """Decode a non-interlaced PNG (8-bit or 16-bit, color types 0/2/3/4/6) into 8-bit RGBA."""
    data = Path(path).read_bytes()
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a valid PNG file: {path}")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_chunks: list[bytes] = []
    palette: bytes = b""
    trns: bytes = b""

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(cdata) >= 13:
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(">IIBBBBB", cdata[:13])
        elif ctype == b"PLTE":
            palette = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat_chunks.append(cdata)
        elif ctype == b"IEND":
            break

    if width <= 0 or height <= 0:
        raise ValueError(f"PNG missing valid IHDR: {path}")
    if interlace != 0:
        raise ValueError(f"Interlaced PNG requires normalization via ffmpeg/sips: {path}")
    if bit_depth not in (8, 16):
        raise ValueError(f"Unsupported PNG bit depth {bit_depth} in {path}; normalize via sips/ffmpeg first")

    samples_per_px = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type)
    if samples_per_px is None:
        raise ValueError(f"Unsupported PNG color type {color_type} in {path}")

    bytes_per_sample = bit_depth // 8
    bpp = samples_per_px * bytes_per_sample
    stride = width * bpp
    raw = zlib.decompress(b"".join(idat_chunks))
    unfiltered = _unfilter_scanlines(raw, width, height, bpp, stride)

    rgba = bytearray(width * height * 4)
    total_px = width * height

    if color_type == 6 and bit_depth == 8:
        rgba[:] = unfiltered[: total_px * 4]
        return width, height, rgba

    if color_type == 2 and bit_depth == 8:
        trns_rgb = struct.unpack(">HHH", trns[:6]) if len(trns) >= 6 else None
        for i in range(total_px):
            s = i * 3
            d = i * 4
            r, g, b = unfiltered[s], unfiltered[s + 1], unfiltered[s + 2]
            a = 0 if (trns_rgb is not None and (r, g, b) == trns_rgb) else 255
            rgba[d] = r
            rgba[d + 1] = g
            rgba[d + 2] = b
            rgba[d + 3] = a
        return width, height, rgba

    if color_type == 0 and bit_depth == 8:
        trns_g = struct.unpack(">H", trns[:2])[0] if len(trns) >= 2 else None
        for i in range(total_px):
            g = unfiltered[i]
            d = i * 4
            rgba[d] = g
            rgba[d + 1] = g
            rgba[d + 2] = g
            rgba[d + 3] = 0 if (trns_g is not None and g == trns_g) else 255
        return width, height, rgba

    if color_type == 4 and bit_depth == 8:
        for i in range(total_px):
            g = unfiltered[i * 2]
            a = unfiltered[i * 2 + 1]
            d = i * 4
            rgba[d] = g
            rgba[d + 1] = g
            rgba[d + 2] = g
            rgba[d + 3] = a
        return width, height, rgba

    if color_type == 3 and bit_depth == 8:
        if not palette:
            raise ValueError(f"Indexed PNG missing PLTE chunk: {path}")
        for i in range(total_px):
            idx = unfiltered[i]
            poff = idx * 3
            d = i * 4
            if poff + 2 < len(palette):
                rgba[d] = palette[poff]
                rgba[d + 1] = palette[poff + 1]
                rgba[d + 2] = palette[poff + 2]
            rgba[d + 3] = trns[idx] if idx < len(trns) else 255
        return width, height, rgba

    # 16-bit paths -> high byte down-conversion to 8-bit
    if bit_depth == 16:
        for i in range(total_px):
            s = i * bpp
            d = i * 4
            if color_type == 6:
                rgba[d], rgba[d + 1], rgba[d + 2], rgba[d + 3] = unfiltered[s], unfiltered[s + 2], unfiltered[s + 4], unfiltered[s + 6]
            elif color_type == 2:
                rgba[d], rgba[d + 1], rgba[d + 2], rgba[d + 3] = unfiltered[s], unfiltered[s + 2], unfiltered[s + 4], 255
            elif color_type == 4:
                g = unfiltered[s]
                rgba[d], rgba[d + 1], rgba[d + 2], rgba[d + 3] = g, g, g, unfiltered[s + 2]
            elif color_type == 0:
                g = unfiltered[s]
                rgba[d], rgba[d + 1], rgba[d + 2], rgba[d + 3] = g, g, g, 255
        return width, height, rgba

    raise ValueError(f"Unsupported PNG encoding (color_type={color_type}, bit_depth={bit_depth}) in {path}")


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def write_png_rgba(path: str | Path, width: int, height: int, rgba: bytes | bytearray) -> Path:
    """Write an 8-bit RGBA PNG file using pure Python stdlib."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    ihdr = struct.pack(">IIBBBBB", int(width), int(height), 8, 6, 0, 0, 0)
    stride = int(width) * 4
    rows = bytearray(int(height) * (stride + 1))
    for y in range(int(height)):
        src_off = y * stride
        dst_off = y * (stride + 1)
        rows[dst_off] = 0
        rows[dst_off + 1 : dst_off + 1 + stride] = rgba[src_off : src_off + stride]
    idat = zlib.compress(bytes(rows), level=6)
    payload = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")
    out.write_bytes(payload)
    return out


def normalize_to_png(
    src_path: str | Path,
    work_dir: Path,
    *,
    tag: str = "img",
    normalize_srgb: bool = False,
    frame_time_s: float | None = None,
) -> Path:
    """Ensure input image/video frame is a clean non-interlaced PNG (optionally converted to sRGB)."""
    src = Path(src_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Visual file not found: {src}")

    ext = src.suffix.lower()
    out_png = work_dir / f"{tag}.png"
    is_video = ext in (".mov", ".mp4", ".m4v", ".webm", ".mkv")

    if is_video:
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise RuntimeError(f"ffmpeg is required to extract frame from video {src}")
        t_val = max(0.0, float(frame_time_s if frame_time_s is not None else 0.0))
        cmd = [ffmpeg, "-y", "-ss", f"{t_val:.3f}", "-i", str(src), "-frames:v", "1", str(out_png)]
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=30, check=False)
        if proc.returncode != 0 or not out_png.is_file():
            raise RuntimeError(f"ffmpeg frame extraction failed for {src}: {proc.stderr.strip()}")
        current = out_png
    elif ext != ".png":
        sips = shutil.which("sips")
        ffmpeg = shutil.which("ffmpeg")
        if sips:
            proc = subprocess.run([sips, "-s", "format", "png", str(src), "--out", str(out_png)], capture_output=True, text=True, shell=False, timeout=20, check=False)
            if proc.returncode != 0 or not out_png.is_file():
                raise RuntimeError(f"sips PNG conversion failed for {src}: {proc.stderr.strip()}")
            current = out_png
        elif ffmpeg:
            proc = subprocess.run([ffmpeg, "-y", "-i", str(src), "-frames:v", "1", str(out_png)], capture_output=True, text=True, shell=False, timeout=20, check=False)
            if proc.returncode != 0 or not out_png.is_file():
                raise RuntimeError(f"ffmpeg PNG conversion failed for {src}: {proc.stderr.strip()}")
            current = out_png
        else:
            raise RuntimeError(f"Non-PNG input {src} requires sips or ffmpeg for conversion")
    else:
        current = src

    if normalize_srgb and shutil.which("sips"):
        icc = Path("/System/Library/ColorSync/Profiles/sRGB Profile.icc")
        if icc.is_file():
            srgb_png = work_dir / f"{tag}.srgb.png"
            proc = subprocess.run(
                ["sips", "-m", str(icc), str(current), "--out", str(srgb_png)],
                capture_output=True,
                text=True,
                shell=False,
                timeout=20,
                check=False,
            )
            if proc.returncode == 0 and srgb_png.is_file():
                return srgb_png
    return current


# ---------------------------------------------------------------------------
# Colorimetry: Exact sRGB -> CIELAB (D65) & CIEDE2000 (Sharma-Wu-Dalal 2005)
# ---------------------------------------------------------------------------


def _lab_f(t: float) -> float:
    return t ** (1.0 / 3.0) if t > _LAB_EPS else (_LAB_KAPPA * t + _LAB_OFFSET)


def rgb_to_lab(r: int, g: int, b: int) -> tuple[float, float, float]:
    """Convert 8-bit sRGB pixel to CIELAB (L*, a*, b*) under D65."""
    rl = _SRGB_TO_LIN[r]
    gl = _SRGB_TO_LIN[g]
    bl = _SRGB_TO_LIN[b]
    x = (0.4124564 * rl + 0.3575761 * gl + 0.1804375 * bl) / _D65_XN
    y = (0.2126729 * rl + 0.7151522 * gl + 0.0721750 * bl) / _D65_YN
    z = (0.0193339 * rl + 0.1191920 * gl + 0.9503041 * bl) / _D65_ZN
    fx = _lab_f(x)
    fy = _lab_f(y)
    fz = _lab_f(z)
    return (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))


def ciede2000(lab1: tuple[float, float, float], lab2: tuple[float, float, float]) -> float:
    """Exact CIEDE2000 perceptual color difference Delta-E 2000."""
    L1, a1, b1 = lab1
    L2, a2, b2 = lab2
    if L1 == L2 and a1 == a2 and b1 == b2:
        return 0.0

    C1 = math.hypot(a1, b1)
    C2 = math.hypot(a2, b2)
    C_bar = 0.5 * (C1 + C2)
    C_bar7 = C_bar ** 7
    G = 0.5 * (1.0 - math.sqrt(C_bar7 / (C_bar7 + _POW25_7))) if C_bar > 0.0 else 0.0

    a1p = (1.0 + G) * a1
    a2p = (1.0 + G) * a2
    C1p = math.hypot(a1p, b1)
    C2p = math.hypot(a2p, b2)

    h1p = (math.degrees(math.atan2(b1, a1p)) % 360.0) if (b1 != 0.0 or a1p != 0.0) else 0.0
    h2p = (math.degrees(math.atan2(b2, a2p)) % 360.0) if (b2 != 0.0 or a2p != 0.0) else 0.0

    dLp = L2 - L1
    dCp = C2p - C1p
    if C1p * C2p == 0.0:
        dhp = 0.0
    else:
        diff_h = h2p - h1p
        if abs(diff_h) <= 180.0:
            dhp = diff_h
        elif diff_h > 180.0:
            dhp = diff_h - 360.0
        else:
            dhp = diff_h + 360.0
    dHp = 2.0 * math.sqrt(C1p * C2p) * math.sin(math.radians(dhp * 0.5))

    L_bar_p = 0.5 * (L1 + L2)
    C_bar_p = 0.5 * (C1p + C2p)
    if C1p * C2p == 0.0:
        h_bar_p = h1p + h2p
    else:
        if abs(h1p - h2p) <= 180.0:
            h_bar_p = 0.5 * (h1p + h2p)
        elif (h1p + h2p) < 360.0:
            h_bar_p = 0.5 * (h1p + h2p + 360.0)
        else:
            h_bar_p = 0.5 * (h1p + h2p - 360.0)

    T = (
        1.0
        - 0.17 * math.cos(math.radians(h_bar_p - 30.0))
        + 0.24 * math.cos(math.radians(2.0 * h_bar_p))
        + 0.32 * math.cos(math.radians(3.0 * h_bar_p + 6.0))
        - 0.20 * math.cos(math.radians(4.0 * h_bar_p - 63.0))
    )
    d_theta = 30.0 * math.exp(-(((h_bar_p - 275.0) / 25.0) ** 2))
    C_bar_p7 = C_bar_p ** 7
    RC = 2.0 * math.sqrt(C_bar_p7 / (C_bar_p7 + _POW25_7)) if C_bar_p > 0.0 else 0.0
    L_minus_50_sq = (L_bar_p - 50.0) ** 2
    SL = 1.0 + (0.015 * L_minus_50_sq) / math.sqrt(20.0 + L_minus_50_sq)
    SC = 1.0 + 0.045 * C_bar_p
    SH = 1.0 + 0.015 * C_bar_p * T
    RT = -math.sin(math.radians(2.0 * d_theta)) * RC

    tL = dLp / SL
    tC = dCp / SC
    tH = dHp / SH
    return math.sqrt(max(0.0, tL * tL + tC * tC + tH * tH + RT * tC * tH))


# ---------------------------------------------------------------------------
# ROI Parsing, Cropping, Resampling & Ignore-Zone Masking
# ---------------------------------------------------------------------------


def parse_box(box: str | Sequence[float] | dict[str, float], width: int, height: int) -> tuple[int, int, int, int]:
    """Parse ROI or ignore box (pixels or normalized 0..1) into clamped integer (x, y, w, h)."""
    if isinstance(box, str):
        parts = [float(p.strip()) for p in box.split(",") if p.strip()]
        if len(parts) != 4:
            raise ValueError(f"Box string must have 4 comma-separated numbers x,y,w,h; got {box!r}")
        rx, ry, rw, rh = parts
    elif isinstance(box, dict):
        rx = float(box.get("x", 0.0))
        ry = float(box.get("y", 0.0))
        rw = float(box.get("w", box.get("width", 1.0)))
        rh = float(box.get("h", box.get("height", 1.0)))
    else:
        if len(box) != 4:
            raise ValueError(f"Box sequence must have length 4; got {box!r}")
        rx, ry, rw, rh = [float(v) for v in box]

    normalized = (0.0 <= rx <= 1.0 and 0.0 <= ry <= 1.0 and 0.0 < rw <= 1.0 and 0.0 < rh <= 1.0)
    if normalized:
        x = int(round(rx * width))
        y = int(round(ry * height))
        w = max(1, int(round(rw * width)))
        h = max(1, int(round(rh * height)))
    else:
        x = int(round(rx))
        y = int(round(ry))
        w = max(1, int(round(rw)))
        h = max(1, int(round(rh)))

    x = max(0, min(width - 1, x))
    y = max(0, min(height - 1, y))
    w = max(1, min(width - x, w))
    h = max(1, min(height - y, h))
    return (x, y, w, h)


def _crop_rgba(rgba: bytes | bytearray, width: int, height: int, box: tuple[int, int, int, int]) -> tuple[int, int, bytearray]:
    bx, by, bw, bh = box
    out = bytearray(bw * bh * 4)
    for row in range(bh):
        s = ((by + row) * width + bx) * 4
        d = row * bw * 4
        out[d : d + bw * 4] = rgba[s : s + bw * 4]
    return bw, bh, out


def _resize_rgba_bilinear(rgba: bytes | bytearray, src_w: int, src_h: int, dst_w: int, dst_h: int) -> bytearray:
    if src_w == dst_w and src_h == dst_h:
        return bytearray(rgba)
    out = bytearray(dst_w * dst_h * 4)
    sx_ratio = src_w / float(dst_w)
    sy_ratio = src_h / float(dst_h)
    for y in range(dst_h):
        fy = (y + 0.5) * sy_ratio - 0.5
        y0 = max(0, min(src_h - 1, int(math.floor(fy))))
        y1 = min(src_h - 1, y0 + 1)
        wy = max(0.0, min(1.0, fy - y0))
        for x in range(dst_w):
            fx = (x + 0.5) * sx_ratio - 0.5
            x0 = max(0, min(src_w - 1, int(math.floor(fx))))
            x1 = min(src_w - 1, x0 + 1)
            wx = max(0.0, min(1.0, fx - x0))
            i00 = (y0 * src_w + x0) * 4
            i10 = (y0 * src_w + x1) * 4
            i01 = (y1 * src_w + x0) * 4
            i11 = (y1 * src_w + x1) * 4
            d = (y * dst_w + x) * 4
            w00 = (1.0 - wx) * (1.0 - wy)
            w10 = wx * (1.0 - wy)
            w01 = (1.0 - wx) * wy
            w11 = wx * wy
            for ch in range(4):
                val = (
                    rgba[i00 + ch] * w00
                    + rgba[i10 + ch] * w10
                    + rgba[i01 + ch] * w01
                    + rgba[i11 + ch] * w11
                )
                out[d + ch] = max(0, min(255, int(round(val))))
    return out


# ---------------------------------------------------------------------------
# 3-Up Contact Sheet Renderer (Pure Python Bitmap Labels + Perceptual Heatmap)
# ---------------------------------------------------------------------------

_FONT_5X7: dict[str, tuple[str, ...]] = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11110", "10001", "10001", "10001", "10001", "10001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "I": ("01110", "00100", "00100", "00100", "00100", "00100", "01110"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10001", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    " ": ("00000", "00000", "00000", "00000", "00000", "00000", "00000"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
}


def _draw_text(canvas: bytearray, cw: int, ch: int, x0: int, y0: int, text: str, color: tuple[int, int, int]) -> None:
    cx = x0
    for ch_char in text.upper():
        glyph = _FONT_5X7.get(ch_char, _FONT_5X7[" "])
        for gy, row_bits in enumerate(glyph):
            py = y0 + gy
            if py < 0 or py >= ch:
                continue
            for gx, bit in enumerate(row_bits):
                if bit != "1":
                    continue
                px = cx + gx
                if 0 <= px < cw:
                    off = (py * cw + px) * 4
                    canvas[off], canvas[off + 1], canvas[off + 2], canvas[off + 3] = color[0], color[1], color[2], 255
        cx += 6


def _heatmap_color(de: float) -> tuple[int, int, int]:
    if de < 1.0:
        return (22, 24, 34)      # imperceptible match
    if de < 2.0:
        return (14, 116, 144)    # sub-JND minor variance (teal)
    if de < 5.0:
        return (250, 204, 21)    # visible JND shift (yellow)
    if de < 12.0:
        return (249, 115, 22)    # clear mismatch (orange)
    return (244, 63, 94)         # severe discrepancy (crimson/magenta)


def render_diff_contact_sheet(
    out_path: str | Path,
    width: int,
    height: int,
    ref_rgba: bytes | bytearray,
    act_rgba: bytes | bytearray,
    delta_e_map: Sequence[float],
    ignore_mask: Sequence[bool],
    *,
    passed: bool,
) -> Path:
    """Render a 3-up PNG: REFERENCE (blue) | ACTUAL (green/red) | PERCEPTUAL DIFF HEATMAP (orange)."""
    pad = 8
    border = 3
    header_h = 18
    panel_w = width + border * 2
    panel_h = height + border * 2
    cw = pad * 4 + panel_w * 3
    ch = header_h + panel_h + pad * 2
    canvas = bytearray(cw * ch * 4)

    # Dark slate background (#12141a)
    for i in range(cw * ch):
        off = i * 4
        canvas[off], canvas[off + 1], canvas[off + 2], canvas[off + 3] = 18, 20, 26, 255

    # Build perceptual heatmap RGBA buffer
    heat = bytearray(width * height * 4)
    for y in range(height):
        for x in range(width):
            idx = y * width + x
            off = idx * 4
            if ignore_mask[idx]:
                # Hatched gray for masked/ignored pixels
                shade = 90 if ((x + y) % 6) < 3 else 55
                heat[off], heat[off + 1], heat[off + 2], heat[off + 3] = shade, shade, shade, 255
            else:
                hr, hg, hb = _heatmap_color(delta_e_map[idx])
                heat[off], heat[off + 1], heat[off + 2], heat[off + 3] = hr, hg, hb, 255

    panels = [
        ("REF", (59, 130, 246), ref_rgba),
        ("ACT PASS" if passed else "ACT FAIL", (34, 197, 94) if passed else (239, 68, 68), act_rgba),
        ("DIFF MAP", (245, 158, 11), heat),
    ]

    for p_idx, (label, bcol, src) in enumerate(panels):
        px0 = pad + p_idx * (panel_w + pad)
        py0 = header_h + pad
        _draw_text(canvas, cw, ch, px0 + 2, 5, label, bcol)

        # Draw colored border
        for by in range(py0, py0 + panel_h):
            for bx in range(px0, px0 + panel_w):
                if bx < px0 + border or bx >= px0 + panel_w - border or by < py0 + border or by >= py0 + panel_h - border:
                    off = (by * cw + bx) * 4
                    canvas[off], canvas[off + 1], canvas[off + 2], canvas[off + 3] = bcol[0], bcol[1], bcol[2], 255

        # Blit panel image (alpha-composited over subtle checkerboard so transparency stays visible!)
        ix0 = px0 + border
        iy0 = py0 + border
        for y in range(height):
            for x in range(width):
                idx = y * width + x
                s = idx * 4
                r, g, b, a = src[s], src[s + 1], src[s + 2], src[s + 3]
                if a < 255:
                    cb = 210 if ((x // 4 + y // 4) % 2 == 0) else 170
                    af = a / 255.0
                    r = int(round(r * af + cb * (1.0 - af)))
                    g = int(round(g * af + cb * (1.0 - af)))
                    b = int(round(b * af + cb * (1.0 - af)))
                # Subtle cyan tint on ignore-mask border on REF/ACT panels
                if p_idx < 2 and ignore_mask[idx]:
                    r = int(r * 0.6 + 60 * 0.4)
                    g = int(g * 0.6 + 180 * 0.4)
                    b = int(b * 0.6 + 210 * 0.4)
                d = ((iy0 + y) * cw + (ix0 + x)) * 4
                canvas[d], canvas[d + 1], canvas[d + 2], canvas[d + 3] = r, g, b, 255

    return write_png_rgba(out_path, cw, ch, canvas)


# ---------------------------------------------------------------------------
# Perceptual Comparison Core (CIEDE2000 + Windowed SSIM + Luma/Chroma)
# ---------------------------------------------------------------------------


def _compute_windowed_ssim(
    w: int,
    h: int,
    luma_ref: Sequence[float],
    luma_act: Sequence[float],
    ignore_mask: Sequence[bool],
) -> float:
    c1 = (0.01 * 255.0) ** 2
    c2 = (0.03 * 255.0) ** 2
    block = 8 if (w >= 8 and h >= 8) else max(1, min(w, h))

    weighted_sum = 0.0
    total_weight = 0

    for y0 in range(0, h, block):
        y1 = min(h, y0 + block)
        for x0 in range(0, w, block):
            x1 = min(w, x0 + block)
            xs: list[float] = []
            ys: list[float] = []
            for y in range(y0, y1):
                row_off = y * w
                for x in range(x0, x1):
                    idx = row_off + x
                    if not ignore_mask[idx]:
                        xs.append(luma_ref[idx])
                        ys.append(luma_act[idx])
            n = len(xs)
            if n == 0:
                continue
            mx = sum(xs) / n
            my = sum(ys) / n
            vx = sum((v - mx) ** 2 for v in xs) / n
            vy = sum((v - my) ** 2 for v in ys) / n
            cov = sum((xs[k] - mx) * (ys[k] - my) for k in range(n)) / n
            num = (2.0 * mx * my + c1) * (2.0 * cov + c2)
            den = (mx * mx + my * my + c1) * (vx + vy + c2)
            ssim_tile = num / den if den > 0.0 else 1.0
            weighted_sum += ssim_tile * n
            total_weight += n

    if total_weight == 0:
        return 1.0
    return weighted_sum / total_weight


def compare_visual_reference(
    reference_path: str | Path,
    actual_path: str | Path,
    *,
    preset: str | None = None,
    roi: str | Sequence[float] | dict[str, float] | None = None,
    ignore_boxes: Sequence[str | Sequence[float] | dict[str, float]] = (),
    max_mean_delta_e: float | None = None,
    max_p99_delta_e: float | None = None,
    min_ssim: float | None = None,
    max_pct_above_jnd: float | None = None,
    normalize_srgb: bool = False,
    ref_frame_time_s: float | None = None,
    actual_frame_time_s: float | None = None,
    max_analysis_dim: int = 512,
    allow_resize: bool = False,
    diff_out: str | Path | None = None,
) -> dict[str, Any]:
    """Compare actual visual output against a reference visual using CIEDE2000, SSIM, and ROI/ignore masks."""
    if preset is not None and preset not in VISUAL_PRESETS:
        raise ValueError(f"Invalid preset {preset!r}; expected one of {tuple(VISUAL_PRESETS)}")

    thresholds = dict(VISUAL_PRESETS[preset]) if preset else dict(VISUAL_PRESETS["ui_layout"])
    if max_mean_delta_e is not None:
        thresholds["max_mean_delta_e"] = float(max_mean_delta_e)
    if max_p99_delta_e is not None:
        thresholds["max_p99_delta_e"] = float(max_p99_delta_e)
    if min_ssim is not None:
        thresholds["min_ssim"] = float(min_ssim)
    if max_pct_above_jnd is not None:
        thresholds["max_pct_above_jnd"] = float(max_pct_above_jnd)

    ref_src = Path(reference_path).expanduser().resolve()
    act_src = Path(actual_path).expanduser().resolve()
    ref_sha = sha256_file(ref_src)
    act_sha = sha256_file(act_src)

    with tempfile.TemporaryDirectory(prefix="rua-visual-") as tmp:
        tmp_dir = Path(tmp)
        ref_png = normalize_to_png(ref_src, tmp_dir, tag="ref", normalize_srgb=normalize_srgb, frame_time_s=ref_frame_time_s)
        act_png = normalize_to_png(act_src, tmp_dir, tag="act", normalize_srgb=normalize_srgb, frame_time_s=actual_frame_time_s)

        rw, rh, ref_rgba = decode_png_rgba(ref_png)
        aw, ah, act_rgba = decode_png_rgba(act_png)

    src_dims = {"reference": {"w": rw, "h": rh}, "actual": {"w": aw, "h": ah}}
    if (rw, rh) != (aw, ah):
        if not allow_resize:
            return {
                "passed": False,
                "diagnosis_basis": "Measured difference",
                "preset": preset or "ui_layout",
                "reference_path": str(ref_src),
                "actual_path": str(act_src),
                "reference_sha256": ref_sha,
                "actual_sha256": act_sha,
                "dimensions": src_dims,
                "failures": [f"dimension_mismatch: reference={rw}x{rh} vs actual={aw}x{ah} (pass allow_resize=True if scaling expected)"],
                "metrics": {},
                "thresholds": thresholds,
            }
        act_rgba = _resize_rgba_bilinear(act_rgba, aw, ah, rw, rh)
        aw, ah = rw, rh

    # Apply ROI inclusion crop if specified
    roi_box = parse_box(roi, rw, rh) if roi is not None else (0, 0, rw, rh)
    if roi is not None:
        rw, rh, ref_rgba = _crop_rgba(ref_rgba, rw, rh, roi_box)
        aw, ah, act_rgba = _crop_rgba(act_rgba, aw, ah, roi_box)

    # Parse ignore boxes in ROI coordinates BEFORE optional downsampling
    parsed_ignores = [parse_box(b, rw, rh) for b in ignore_boxes]

    # Deterministic downsample for very large screenshots when max_analysis_dim > 0
    downsampled = False
    if max_analysis_dim > 0 and max(rw, rh) > max_analysis_dim:
        scale = max_analysis_dim / float(max(rw, rh))
        nw = max(1, int(round(rw * scale)))
        nh = max(1, int(round(rh * scale)))
        ref_rgba = _resize_rgba_bilinear(ref_rgba, rw, rh, nw, nh)
        act_rgba = _resize_rgba_bilinear(act_rgba, aw, ah, nw, nh)
        parsed_ignores = [
            (
                int(round(ix * scale)),
                int(round(iy * scale)),
                max(1, int(round(iw * scale))),
                max(1, int(round(ih * scale))),
            )
            for (ix, iy, iw, ih) in parsed_ignores
        ]
        rw, rh = nw, nh
        downsampled = True

    total_px = rw * rh
    ignore_mask = [False] * total_px
    for ix, iy, iw, ih in parsed_ignores:
        for y in range(max(0, iy), min(rh, iy + ih)):
            row_off = y * rw
            for x in range(max(0, ix), min(rw, ix + iw)):
                ignore_mask[row_off + x] = True

    delta_es: list[float] = []
    delta_e_map = [0.0] * total_px
    luma_ref = [0.0] * total_px
    luma_act = [0.0] * total_px

    sum_abs_rgb = 0.0
    sum_sq_rgb = 0.0
    sum_abs_a = 0.0
    max_ch_delta = 0
    sum_luma_shift = 0.0
    sum_chroma_shift = 0.0
    above_jnd_2 = 0
    above_jnd_5 = 0
    unmasked_count = 0

    for i in range(total_px):
        off = i * 4
        r1, g1, b1, a1 = ref_rgba[off], ref_rgba[off + 1], ref_rgba[off + 2], ref_rgba[off + 3]
        r2, g2, b2, a2 = act_rgba[off], act_rgba[off + 1], act_rgba[off + 2], act_rgba[off + 3]
        luma_ref[i] = 0.2126 * r1 + 0.7152 * g1 + 0.0722 * b1
        luma_act[i] = 0.2126 * r2 + 0.7152 * g2 + 0.0722 * b2

        if ignore_mask[i]:
            continue
        unmasked_count += 1

        dr = abs(r2 - r1)
        dg = abs(g2 - g1)
        db = abs(b2 - b1)
        da = abs(a2 - a1)
        if dr > max_ch_delta: max_ch_delta = dr
        if dg > max_ch_delta: max_ch_delta = dg
        if db > max_ch_delta: max_ch_delta = db
        sum_abs_rgb += dr + dg + db
        sum_sq_rgb += dr * dr + dg * dg + db * db
        sum_abs_a += da

        if r1 == r2 and g1 == g2 and b1 == b2:
            de = 0.0
        else:
            lab1 = rgb_to_lab(r1, g1, b1)
            lab2 = rgb_to_lab(r2, g2, b2)
            de = ciede2000(lab1, lab2)
            sum_luma_shift += lab2[0] - lab1[0]
            sum_chroma_shift += math.hypot(lab2[1], lab2[2]) - math.hypot(lab1[1], lab1[2])

        delta_e_map[i] = de
        delta_es.append(de)
        if de > 2.0:
            above_jnd_2 += 1
        if de > 5.0:
            above_jnd_5 += 1

    if unmasked_count == 0:
        raise ValueError("All pixels were masked out by ignore_boxes; at least one unmasked pixel is required.")

    delta_es.sort()
    mean_de = sum(delta_es) / unmasked_count
    p95_de = delta_es[min(unmasked_count - 1, int(math.floor(0.95 * (unmasked_count - 1))))]
    p99_de = delta_es[min(unmasked_count - 1, int(math.floor(0.99 * (unmasked_count - 1))))]
    max_de = delta_es[-1]
    pct_gt_2 = 100.0 * above_jnd_2 / unmasked_count
    pct_gt_5 = 100.0 * above_jnd_5 / unmasked_count
    mae_rgb = sum_abs_rgb / (unmasked_count * 3.0)
    mse_rgb = sum_sq_rgb / (unmasked_count * 3.0)
    rmse_rgb = math.sqrt(mse_rgb)
    psnr_db = 99.0 if mse_rgb <= 1e-12 else 20.0 * math.log10(255.0 / rmse_rgb)
    alpha_mae = sum_abs_a / unmasked_count
    mean_luma_shift = sum_luma_shift / unmasked_count
    mean_chroma_shift = sum_chroma_shift / unmasked_count
    ssim = _compute_windowed_ssim(rw, rh, luma_ref, luma_act, ignore_mask)

    failures: list[str] = []
    if mean_de > thresholds["max_mean_delta_e"]:
        failures.append(f"mean_delta_e2000={mean_de:.3f} > max_mean_delta_e={thresholds['max_mean_delta_e']}")
    if p99_de > thresholds["max_p99_delta_e"]:
        failures.append(f"p99_delta_e2000={p99_de:.3f} > max_p99_delta_e={thresholds['max_p99_delta_e']}")
    if ssim < thresholds["min_ssim"]:
        failures.append(f"ssim={ssim:.4f} < min_ssim={thresholds['min_ssim']}")
    if pct_gt_2 > thresholds["max_pct_above_jnd"]:
        failures.append(f"pct_pixels_delta_e_gt_2={pct_gt_2:.2f}% > max_pct_above_jnd={thresholds['max_pct_above_jnd']}%")

    passed = len(failures) == 0

    diff_sheet_path: str | None = None
    diff_sheet_sha: str | None = None
    if diff_out is not None:
        rendered = render_diff_contact_sheet(
            diff_out,
            rw,
            rh,
            ref_rgba,
            act_rgba,
            delta_e_map,
            ignore_mask,
            passed=passed,
        )
        diff_sheet_path = str(rendered.resolve())
        diff_sheet_sha = sha256_file(rendered)

    return {
        "passed": passed,
        "diagnosis_basis": "Observed behavior" if passed else "Measured difference",
        "preset": preset or "ui_layout",
        "reference_path": str(ref_src),
        "actual_path": str(act_src),
        "reference_sha256": ref_sha,
        "actual_sha256": act_sha,
        "diff_contact_sheet": diff_sheet_path,
        "diff_contact_sheet_sha256": diff_sheet_sha,
        "dimensions": {
            **src_dims,
            "roi": {"x": roi_box[0], "y": roi_box[1], "w": roi_box[2], "h": roi_box[3]},
            "analysis": {"w": rw, "h": rh, "downsampled": downsampled},
            "unmasked_pixels": unmasked_count,
            "masked_pixels": total_px - unmasked_count,
        },
        "thresholds": thresholds,
        "metrics": {
            "mean_delta_e2000": round(mean_de, 4),
            "p95_delta_e2000": round(p95_de, 4),
            "p99_delta_e2000": round(p99_de, 4),
            "max_delta_e2000": round(max_de, 4),
            "pct_pixels_delta_e_gt_2": round(pct_gt_2, 3),
            "pct_pixels_delta_e_gt_5": round(pct_gt_5, 3),
            "ssim": round(ssim, 5),
            "mae_rgb": round(mae_rgb, 4),
            "rmse_rgb": round(rmse_rgb, 4),
            "psnr_db": round(psnr_db, 3),
            "max_channel_delta": int(max_ch_delta),
            "alpha_mae": round(alpha_mae, 4),
            "mean_luma_shift_lab": round(mean_luma_shift, 4),
            "mean_chroma_shift_lab": round(mean_chroma_shift, 4),
        },
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# Metamorphic Visual Relation Verifier (Oracle-Free Invariance)
# ---------------------------------------------------------------------------


def verify_metamorphic_visual(
    before_path: str | Path,
    after_path: str | Path,
    *,
    relation: str,
    roi: str | Sequence[float] | dict[str, float] | None = None,
    ignore_boxes: Sequence[str | Sequence[float] | dict[str, float]] = (),
    min_delta_e: float = 2.0,
    min_changed_pct: float = 1.0,
    min_luma_shift: float = 3.0,
    normalize_srgb: bool = False,
    diff_out: str | Path | None = None,
) -> dict[str, Any]:
    """Verify an app-agnostic metamorphic visual relation between two states without an external renderer."""
    if relation not in VALID_METAMORPHIC_RELATIONS:
        raise ValueError(f"Invalid metamorphic relation {relation!r}; must be one of {VALID_METAMORPHIC_RELATIONS}")

    if relation == "identity":
        res = compare_visual_reference(
            before_path,
            after_path,
            preset="metamorphic_identity",
            roi=roi,
            ignore_boxes=ignore_boxes,
            normalize_srgb=normalize_srgb,
            diff_out=diff_out,
        )
        res["relation"] = relation
        return res

    # Run raw metrics without preset failures, then evaluate metamorphic predicate
    base = compare_visual_reference(
        before_path,
        after_path,
        preset="ui_layout",
        roi=roi,
        ignore_boxes=ignore_boxes,
        normalize_srgb=normalize_srgb,
        diff_out=None,
    )
    m = base.get("metrics") or {}
    failures: list[str] = []

    if relation == "must_differ":
        if m.get("mean_delta_e2000", 0.0) < min_delta_e and m.get("pct_pixels_delta_e_gt_2", 0.0) < min_changed_pct:
            failures.append(
                f"must_differ failed: mean_delta_e2000={m.get('mean_delta_e2000')} < {min_delta_e} "
                f"and pct_pixels_delta_e_gt_2={m.get('pct_pixels_delta_e_gt_2')}% < {min_changed_pct}%"
            )
    elif relation == "luma_increase":
        shift = float(m.get("mean_luma_shift_lab", 0.0))
        if shift < min_luma_shift:
            failures.append(f"luma_increase failed: mean_luma_shift_lab={shift:.3f} < +{min_luma_shift}")
    elif relation == "luma_decrease":
        shift = float(m.get("mean_luma_shift_lab", 0.0))
        if shift > -abs(min_luma_shift):
            failures.append(f"luma_decrease failed: mean_luma_shift_lab={shift:.3f} > -{abs(min_luma_shift)}")

    passed = len(failures) == 0
    # Re-render contact sheet with the true metamorphic pass/fail border if requested
    if diff_out is not None:
        # Render via compare_visual_reference with relaxed/tight thresholds matching passed status
        rendered = compare_visual_reference(
            before_path,
            after_path,
            roi=roi,
            ignore_boxes=ignore_boxes,
            max_mean_delta_e=1e9 if passed else -1.0,
            max_p99_delta_e=1e9 if passed else -1.0,
            min_ssim=-2.0 if passed else 2.0,
            max_pct_above_jnd=101.0 if passed else -1.0,
            normalize_srgb=normalize_srgb,
            diff_out=diff_out,
        )
        base["diff_contact_sheet"] = rendered["diff_contact_sheet"]
        base["diff_contact_sheet_sha256"] = rendered["diff_contact_sheet_sha256"]

    base["relation"] = relation
    base["passed"] = passed
    base["diagnosis_basis"] = "Observed behavior" if passed else "Measured difference"
    base["failures"] = failures
    return base


# ---------------------------------------------------------------------------
# Read-Only Local Oracle Discovery & SHA-256 Locked Reference Manifests
# ---------------------------------------------------------------------------

_CLI_ORACLE_CATALOG: dict[str, tuple[str, ...]] = {
    "media_color": ("ffmpeg", "ffprobe", "sips", "oiiotool", "ociocheck"),
    "image_vector": ("magick", "convert", "inkscape", "rsvg-convert", "qlmanage"),
    "document_pdf": ("pdftoppm", "mutool", "gs", "libreoffice", "soffice", "pandoc"),
    "audio_dsp": ("sox", "afinfo", "afconvert", "ffmpeg"),
    "browser_engines": ("google-chrome", "chromium", "safaridriver", "firefox", "node"),
    "3d_cad": ("blender", "openscad"),
}

_SKIP_WORKSPACE_DIRS = {".git", "node_modules", "build", "dist", "DerivedData", ".venv", "venv", "__pycache__", ".cache"}


def discover_local_oracles(
    *,
    workspace: str | Path | None = None,
    scan_apps: bool = True,
) -> dict[str, Any]:
    """Read-only probe of independent CLI engines, workspace design/golden assets, and installed macOS apps.

    Launches ZERO apps and installs ZERO packages. Output is strictly transient for Phase 0.5
    research and user-alignment proposals.
    """
    cli_by_archetype: dict[str, list[dict[str, str]]] = {}
    for archetype, bins in _CLI_ORACLE_CATALOG.items():
        found: list[dict[str, str]] = []
        for b in bins:
            resolved = shutil.which(b)
            if resolved:
                found.append({"name": b, "path": resolved})
        cli_by_archetype[archetype] = found

    workspace_assets: list[dict[str, str]] = []
    if workspace is not None:
        root = Path(workspace).expanduser().resolve()
        if root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                rel_depth = len(Path(dirpath).relative_to(root).parts)
                dirnames[:] = [d for d in dirnames if d not in _SKIP_WORKSPACE_DIRS and rel_depth < 3]
                for d in list(dirnames):
                    dl = d.lower()
                    if any(k in dl for k in ("golden", "__snapshots__", "storybook", "design-tokens", "fixtures")):
                        workspace_assets.append({"kind": "directory", "path": str(Path(dirpath) / d)})
                for fn in filenames:
                    fnl = fn.lower()
                    if (
                        fnl.endswith((".fig", ".ocio", ".icc"))
                        or fnl in ("design-contract.json", "tokens.json", "design-tokens.json")
                        or ("golden" in fnl and fnl.endswith((".png", ".jpg", ".jpeg", ".pdf", ".svg")))
                    ):
                        workspace_assets.append({"kind": "file", "path": str(Path(dirpath) / fn)})
                        if len(workspace_assets) >= 40:
                            break
                if len(workspace_assets) >= 40:
                    break

    installed_apps: list[str] = []
    if scan_apps and sys.platform == "darwin":
        apps_dir = Path("/Applications")
        if apps_dir.is_dir():
            try:
                installed_apps = sorted(
                    entry.name[:-4]
                    for entry in apps_dir.iterdir()
                    if entry.name.endswith(".app") and not entry.name.startswith(".")
                )
            except OSError:
                installed_apps = []

    return {
        "command": "discover-oracles",
        "host_platform": sys.platform,
        "universal_strategies": list(VALID_ORACLE_STRATEGIES),
        "available_cli_engines": cli_by_archetype,
        "workspace_reference_assets": workspace_assets,
        "installed_desktop_apps_count": len(installed_apps),
        "installed_desktop_apps": installed_apps,
    }


def register_reference_oracle(
    manifest_path: str | Path,
    *,
    oracle_id: str,
    capability: str,
    strategy: str,
    provenance: str,
    reference_file: str | Path | None = None,
    preset: str = "ui_layout",
    roi: str | Sequence[float] | dict[str, float] | None = None,
    ignore_boxes: Sequence[str | Sequence[float] | dict[str, float]] = (),
    metamorphic_relation: str | None = None,
    user_approved: bool = True,
) -> dict[str, Any]:
    """Lock an approved reference visual oracle (with SHA-256 digest & provenance) into reference-oracles.json."""
    if strategy not in VALID_ORACLE_STRATEGIES:
        raise ValueError(f"Invalid strategy {strategy!r}; must be one of {VALID_ORACLE_STRATEGIES}")
    if preset not in VISUAL_PRESETS:
        raise ValueError(f"Invalid preset {preset!r}; must be one of {tuple(VISUAL_PRESETS)}")
    if metamorphic_relation is not None and metamorphic_relation not in VALID_METAMORPHIC_RELATIONS:
        raise ValueError(f"Invalid metamorphic_relation {metamorphic_relation!r}")

    mpath = Path(manifest_path).expanduser().resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    if mpath.is_file():
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    else:
        manifest = {"schema_version": "1.0", "oracles": {}}

    entry: dict[str, Any] = {
        "oracle_id": str(oracle_id),
        "capability": str(capability),
        "strategy": strategy,
        "provenance": str(provenance),
        "preset": preset,
        "user_approved": bool(user_approved),
        "registered_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if roi is not None:
        entry["roi"] = roi
    if ignore_boxes:
        entry["ignore_boxes"] = list(ignore_boxes)
    if metamorphic_relation:
        entry["metamorphic_relation"] = metamorphic_relation

    if reference_file is not None:
        rf = Path(reference_file).expanduser().resolve()
        if not rf.is_file():
            raise FileNotFoundError(f"Reference visual file not found: {rf}")
        entry["reference_path"] = str(rf)
        entry["reference_sha256"] = sha256_file(rf)
        entry["size_bytes"] = int(rf.stat().st_size)

    manifest.setdefault("oracles", {})[str(oracle_id)] = entry
    mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return entry


def verify_oracle_manifest(manifest_path: str | Path) -> dict[str, Any]:
    """Verify every registered reference image in reference-oracles.json exists and matches its locked SHA-256."""
    mpath = Path(manifest_path).expanduser().resolve()
    if not mpath.is_file():
        return {"valid": False, "oracle_count": 0, "errors": [f"Manifest not found: {mpath}"]}
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    oracles = manifest.get("oracles") or {}
    errors: list[str] = []
    for oid, entry in oracles.items():
        if entry.get("reference_path"):
            p = Path(entry["reference_path"])
            if not p.is_file():
                errors.append(f"Oracle {oid!r}: missing reference file {p}")
            elif sha256_file(p) != entry.get("reference_sha256"):
                errors.append(f"Oracle {oid!r}: SHA-256 mismatch for {p}")
    return {"valid": not errors, "oracle_count": len(oracles), "errors": errors}


# ---------------------------------------------------------------------------
# v2.0 HDR PQ ΔEITP (ITU-R BT.2124 ICtCp), FP16 .rgba16f & Anti-False-Pass Controls
# ---------------------------------------------------------------------------

_M709_TO_XYZ = (
    (0.412391, 0.357584, 0.180481),
    (0.212639, 0.715169, 0.072192),
    (0.019331, 0.119195, 0.950532),
)
_M2020_TO_XYZ = (
    (0.636958, 0.144617, 0.168881),
    (0.262700, 0.677998, 0.059302),
    (0.000000, 0.028073, 1.060985),
)
_XYZ_TO_M2020 = (
    (1.716651, -0.355671, -0.253366),
    (-0.666684, 1.616481, 0.015769),
    (0.017640, -0.042771, 0.942103),
)
_LMS_2020 = (
    (1688.0 / 4096.0, 2146.0 / 4096.0, 262.0 / 4096.0),
    (683.0 / 4096.0, 2951.0 / 4096.0, 462.0 / 4096.0),
    (99.0 / 4096.0, 309.0 / 4096.0, 3688.0 / 4096.0),
)
_ITP_MAT = (
    (2048.0 / 4096.0, 2048.0 / 4096.0, 0.0),
    (3305.0 / 4096.0, -6806.5 / 4096.0, 3501.5 / 4096.0),
    (17933.0 / 4096.0, -17390.0 / 4096.0, -543.0 / 4096.0),
)
_PQ_M1 = 2610.0 / 16384.0
_PQ_M2 = 2523.0 / 32.0
_PQ_C1 = 3424.0 / 4096.0
_PQ_C2 = 2413.0 / 128.0
_PQ_C3 = 2392.0 / 128.0


def _mat3_vec(m: tuple[tuple[float, float, float], ...], v: tuple[float, float, float]) -> tuple[float, float, float]:
    return (
        m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
        m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
        m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
    )


def pq_oetf(nits: float) -> float:
    x = (max(0.0, nits) / 10000.0) ** _PQ_M1
    return ((_PQ_C1 + _PQ_C2 * x) / (1.0 + _PQ_C3 * x)) ** _PQ_M2


def pq_eotf(val: float) -> float:
    v = max(0.0, min(1.0, val))
    p = v ** (1.0 / _PQ_M2)
    num = max(0.0, p - _PQ_C1)
    den = max(1e-12, _PQ_C2 - _PQ_C3 * p)
    return 10000.0 * ((num / den) ** (1.0 / _PQ_M1))


def xyz_to_itp(xyz_nits: tuple[float, float, float]) -> tuple[float, float, float]:
    r2020 = _mat3_vec(_XYZ_TO_M2020, xyz_nits)
    lms = _mat3_vec(_LMS_2020, (max(0.0, r2020[0]), max(0.0, r2020[1]), max(0.0, r2020[2])))
    lms_pq = (pq_oetf(lms[0]), pq_oetf(lms[1]), pq_oetf(lms[2]))
    return _mat3_vec(_ITP_MAT, lms_pq)


def xyz_to_lab_d65(xyz_nits: tuple[float, float, float]) -> tuple[float, float, float]:
    x = (xyz_nits[0] / 100.0) / _D65_XN
    y = (xyz_nits[1] / 100.0) / _D65_YN
    z = (xyz_nits[2] / 100.0) / _D65_ZN
    fx, fy, fz = _lab_f(x), _lab_f(y), _lab_f(z)
    return (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))


def _decode_png_rgb_float(path: Path) -> tuple[int, int, list[tuple[float, float, float]], int]:
    """Decode 8-bit or 16-bit PNG directly into normalized [0..1] RGB floats without 8-bit quantization."""
    data = path.read_bytes()
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a PNG file: {path}")
    pos = 8
    w = h = bit_depth = color_type = interlace = 0
    idat: list[bytes] = []
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            w, h, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", cdata[:13])
        elif ctype == b"IDAT":
            idat.append(cdata)
        elif ctype == b"IEND":
            break
    if interlace != 0 or bit_depth not in (8, 16) or color_type not in (0, 2, 4, 6):
        # Fallback to standard 8-bit decoder for indexed/interlaced PNGs
        dw, dh, rgba = decode_png_rgba(path)
        pix = [(rgba[i * 4] / 255.0, rgba[i * 4 + 1] / 255.0, rgba[i * 4 + 2] / 255.0) for i in range(dw * dh)]
        return dw, dh, pix, 8

    ch_map = {0: 1, 2: 3, 4: 2, 6: 4}
    ch = ch_map[color_type]
    bpc = bit_depth // 8
    bpp = ch * bpc
    stride = w * bpp
    raw = zlib.decompress(b"".join(idat))
    unfiltered = _unfilter_scanlines(raw, w, h, bpp, stride)
    denom = 65535.0 if bit_depth == 16 else 255.0
    pixels: list[tuple[float, float, float]] = []
    if bit_depth == 16:
        vals = struct.unpack(f">{w * h * ch}H", unfiltered)
        for i in range(w * h):
            base = i * ch
            if ch in (1, 2):
                v = vals[base] / denom
                pixels.append((v, v, v))
            else:
                pixels.append((vals[base] / denom, vals[base + 1] / denom, vals[base + 2] / denom))
    else:
        for i in range(w * h):
            base = i * ch
            if ch in (1, 2):
                v = unfiltered[base] / denom
                pixels.append((v, v, v))
            else:
                pixels.append((unfiltered[base] / denom, unfiltered[base + 1] / denom, unfiltered[base + 2] / denom))
    return w, h, pixels, bit_depth


def decode_rgba16f_float(path: str | Path, *, allow_motion_only: bool = False) -> tuple[int, int, list[tuple[float, float, float]], dict[str, Any]]:
    """Load an IEEE-754 float16 RGBA capture + sidecar JSON, rejecting motionOnly bursts for color scoring."""
    raw_p = Path(path).expanduser().resolve()
    meta_p = raw_p.with_suffix(".json")
    if not meta_p.is_file():
        raise FileNotFoundError(f"Missing sidecar JSON for FP16 capture: {meta_p}")
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    if meta.get("motionOnly") and not allow_motion_only:
        raise ValueError("Refusing to score a motionOnly burst capture for colorimetry (use fresh single-frame capture-hdr)")
    w, h = int(meta["width"]), int(meta["height"])
    raw = raw_p.read_bytes()
    expected = w * h * 8
    if len(raw) < expected:
        raise ValueError(f"Truncated .rgba16f buffer: got {len(raw)} < {expected}")
    vals = struct.unpack(f"<{w * h * 4}e", raw[:expected])
    pixels: list[tuple[float, float, float]] = []
    for i in range(w * h):
        r, g, b = vals[i * 4], vals[i * 4 + 1], vals[i * 4 + 2]
        if not (math.isfinite(r) and math.isfinite(g) and math.isfinite(b)):
            raise ValueError("Non-finite float16 sample in capture")
        pixels.append((float(r), float(g), float(b)))
    return w, h, pixels, meta


def _encode_to_xyz_nits(
    pixels: Sequence[tuple[float, float, float]],
    encoding: str,
    white_nits: float = 100.0,
) -> list[tuple[float, float, float]]:
    out: list[tuple[float, float, float]] = []
    if encoding == "pq":
        for r, g, b in pixels:
            out.append(_mat3_vec(_M2020_TO_XYZ, (pq_eotf(r), pq_eotf(g), pq_eotf(b))))
    elif encoding == "linear709":
        if white_nits <= 0 or not math.isfinite(white_nits):
            raise ValueError("linear709 requires positive finite white_nits calibration scale")
        for r, g, b in pixels:
            x, y, z = _mat3_vec(_M709_TO_XYZ, (r, g, b))
            out.append((x * white_nits, y * white_nits, z * white_nits))
    elif encoding == "gamma24":
        for r, g, b in pixels:
            x, y, z = _mat3_vec(_M709_TO_XYZ, (max(0.0, r) ** 2.4, max(0.0, g) ** 2.4, max(0.0, b) ** 2.4))
            out.append((x * 100.0, y * 100.0, z * 100.0))
    elif encoding == "srgb":
        for r, g, b in pixels:
            lr = r / 12.92 if r <= 0.04045 else ((r + 0.055) / 1.055) ** 2.4
            lg = g / 12.92 if g <= 0.04045 else ((g + 0.055) / 1.055) ** 2.4
            lb = b / 12.92 if b <= 0.04045 else ((b + 0.055) / 1.055) ** 2.4
            x, y, z = _mat3_vec(_M709_TO_XYZ, (lr, lg, lb))
            out.append((x * 100.0, y * 100.0, z * 100.0))
    else:
        raise ValueError(f"Unsupported signal encoding: {encoding!r}")
    return out


def _downsample_float_grid(
    pixels: Sequence[tuple[float, float, float]],
    w: int,
    h: int,
    max_dim: int,
) -> tuple[int, int, list[tuple[float, float, float]]]:
    if max_dim <= 0 or max(w, h) <= max_dim:
        return w, h, list(pixels)
    scale = max_dim / float(max(w, h))
    nw = max(1, int(round(w * scale)))
    nh = max(1, int(round(h * scale)))
    out: list[tuple[float, float, float]] = []
    for y in range(nh):
        sy = min(h - 1, int((y + 0.5) * h / nh))
        for x in range(nw):
            sx = min(w - 1, int((x + 0.5) * w / nw))
            out.append(pixels[sy * w + sx])
    return nw, nh, out


def compare_hdr_or_linear_visual(
    reference_path: str | Path,
    actual_path: str | Path,
    *,
    target: str = "pq",
    ref_encoding: str | None = None,
    actual_encoding: str | None = None,
    white_nits: float = 100.0,
    black_control: bool = False,
    gray_control: bool = False,
    dark_detail: bool = False,
    opposite_reference: str | Path | None = None,
    opposite_encoding: str | None = None,
    min_correlation: float = 0.85,
    max_analysis_dim: int = 160,
) -> dict[str, Any]:
    """Compare SDR (ΔE2000) or HDR PQ (ITU-R BT.2124 ΔEITP) references against PNG or FP16 .rgba16f captures.

    Includes anti-false-pass correlation gating, black/gray/dark-detail controls, tonal zone breakdowns,
    and opposite-target mislabeling detection (e.g. PQ passed off as SDR or vice versa).
    """
    if target not in ("709", "pq"):
        raise ValueError("target must be '709' or 'pq'")

    def _load(p: Path, enc_override: str | None) -> tuple[int, int, list[tuple[float, float, float]], str]:
        if p.suffix.lower() == ".rgba16f":
            w, h, pix, meta = decode_rgba16f_float(p)
            return w, h, pix, enc_override or str(meta.get("format", "linear709"))
        w, h, pix, _ = _decode_png_rgb_float(p)
        default_enc = "pq" if target == "pq" else "srgb"
        return w, h, pix, enc_override or default_enc

    ref_p = Path(reference_path).expanduser().resolve()
    act_p = Path(actual_path).expanduser().resolve()
    rw, rh, ref_pix, ref_enc = _load(ref_p, ref_encoding)
    aw, ah, act_pix, act_enc = _load(act_p, actual_encoding)

    ref_xyz_full = _encode_to_xyz_nits(ref_pix, ref_enc, white_nits=white_nits)
    act_xyz_full = _encode_to_xyz_nits(act_pix, act_enc, white_nits=white_nits)

    # Full-resolution checks for black / gray controls before downsampling
    black_max_excursion = None
    gray_max_rel = None
    if black_control:
        if max(max(abs(c) for c in px) for px in ref_xyz_full) > 0.01:
            raise ValueError("black_control requires an intentional black reference (<= 0.01 nits)")
        black_max_excursion = max(max(abs(c) for c in px) for px in act_xyz_full)
    elif gray_control:
        ref0 = ref_xyz_full[0]
        if ref0[1] < 1.0:
            raise ValueError("gray_control requires a neutral gray reference with Y >= 1.0 nit")
        gray_max_rel = max(
            max(abs(px[0] - ref0[0]), abs(px[1] - ref0[1]), abs(px[2] - ref0[2])) / ref0[1]
            for px in act_xyz_full
        )

    rw2, rh2, ref_xyz = _downsample_float_grid(ref_xyz_full, rw, rh, max_analysis_dim)
    aw2, ah2, act_xyz = _downsample_float_grid(act_xyz_full, aw, ah, max_analysis_dim)
    if (rw2, rh2) != (aw2, ah2):
        # Resize actual grid to reference grid for metric computation
        aw2, ah2, act_xyz = _downsample_float_grid(act_xyz_full, aw, ah, max(rw2, rh2))
        if len(act_xyz) != len(ref_xyz):
            # Nearest resample onto exact rw2 x rh2
            resamp: list[tuple[float, float, float]] = []
            for y in range(rh2):
                sy = min(ah - 1, int((y + 0.5) * ah / rh2))
                for x in range(rw2):
                    sx = min(aw - 1, int((x + 0.5) * aw / rw2))
                    resamp.append(act_xyz_full[sy * aw + sx])
            act_xyz = resamp

    peak = 1000.0 if target == "pq" else 100.0
    diffs: list[float] = []
    mid_errs: list[float] = []
    clipped = 0
    log_y_ref: list[float] = []
    log_y_act: list[float] = []
    zones: dict[str, list[float]] = {"shadow": [], "midtone": [], "highlights": []}

    for r_xyz, a_xyz in zip(ref_xyz, act_xyz):
        yr, ya = max(0.0, r_xyz[1]), max(0.0, a_xyz[1])
        log_y_ref.append(math.log1p(yr))
        log_y_act.append(math.log1p(ya))
        if target == "pq":
            i1, t1, p1 = xyz_to_itp(r_xyz)
            i2, t2, p2 = xyz_to_itp(a_xyz)
            d = 720.0 * math.sqrt((i1 - i2) ** 2 + (t1 - t2) ** 2 + (p1 - p2) ** 2)
        else:
            d = ciede2000(xyz_to_lab_d65(r_xyz), xyz_to_lab_d65(a_xyz))
        diffs.append(d)
        if 5.0 < yr < 70.0:
            mid_errs.append(abs((ya - yr) / yr) * 100.0)
            zones["midtone"].append(d)
        elif yr <= 5.0:
            zones["shadow"].append(d)
        else:
            zones["highlights"].append(d)
        if (ya >= peak * 0.995 and yr < peak * 0.98) or (ya <= 0.003 and yr > 0.03):
            clipped += 1

    # Log-luma correlation gate (catches wrong frame / crop / UI overlay occlusion)
    n = len(diffs)
    mr = sum(log_y_ref) / n
    ma = sum(log_y_act) / n
    sr = math.sqrt(sum((v - mr) ** 2 for v in log_y_ref) / n)
    sa = math.sqrt(sum((v - ma) ** 2 for v in log_y_act) / n)
    if min(sr, sa) < (0.00001 if dark_detail else 0.001):
        corr = 0.0
    else:
        corr = sum((a - mr) * (b - ma) for a, b in zip(log_y_ref, log_y_act)) / (n * sr * sa)

    diffs_sorted = sorted(diffs)
    mean_d = sum(diffs) / n
    p95_d = diffs_sorted[min(n - 1, int(0.95 * (n - 1)))]
    mid_pct = sorted(mid_errs)[len(mid_errs) // 2] if len(mid_errs) >= 16 else None
    clip_pct = 100.0 * clipped / n

    mean_lo, mean_hi = (3.0, 5.0) if target == "pq" else (1.5, 3.0)
    p95_lo, p95_hi = (6.0, 10.0) if target == "pq" else (4.0, 6.0)

    failures: list[str] = []
    verdict = "Pass"
    if mean_d > mean_hi:
        verdict = "Fail"
        failures.append(f"mean={mean_d:.3f} > {mean_hi}")
    elif mean_d > mean_lo and verdict == "Pass":
        verdict = "Review"
    if p95_d > p95_hi:
        verdict = "Fail"
        failures.append(f"p95={p95_d:.3f} > {p95_hi}")
    elif p95_d > p95_lo and verdict == "Pass":
        verdict = "Review"
    if mid_pct is not None and mid_pct > 5.0:
        verdict = "Fail"
        failures.append(f"midtone_pct={mid_pct:.2f}% > 5.0%")
    if clip_pct > 0.5:
        verdict = "Fail"
        failures.append(f"clip_pct={clip_pct:.2f}% > 0.5%")

    if black_control and black_max_excursion is not None:
        if black_max_excursion > 0.1:
            verdict = "Fail"
            failures.append(f"black_control max_xyz_nits={black_max_excursion:.4f} > 0.1")
        elif black_max_excursion > 0.02 and verdict == "Pass":
            verdict = "Review"
    elif gray_control and gray_max_rel is not None:
        if gray_max_rel > 0.08:
            verdict = "Fail"
            failures.append(f"gray_control max_relative_excursion={gray_max_rel:.4f} > 0.08")
        elif gray_max_rel > 0.04 and verdict == "Pass":
            verdict = "Review"
    elif corr < min_correlation:
        verdict = "Inconclusive"
        failures.append(f"low_structural_correlation={corr:.4f} < {min_correlation} (possible wrong frame or UI occlusion)")
    elif dark_detail:
        yr_mean = sum(px[1] for px in ref_xyz) / n
        ya_mean = sum(px[1] for px in act_xyz) / n
        rel_off = abs((ya_mean / max(1e-9, yr_mean)) - 1.0)
        if rel_off > 0.10:
            verdict = "Fail"
            failures.append(f"dark_detail relative brightness offset={rel_off * 100:.2f}% > 10%")

    # Opposite-target cross-check (catches PQ codes mislabeled as SDR or vice versa)
    opposite_closer = False
    if opposite_reference is not None and not black_control:
        op_p = Path(opposite_reference).expanduser().resolve()
        ow, oh, op_pix, op_enc = _load(op_p, opposite_encoding or ("srgb" if target == "pq" else "pq"))
        op_xyz_full = _encode_to_xyz_nits(op_pix, op_enc, white_nits=white_nits)
        _, _, op_xyz = _downsample_float_grid(op_xyz_full, ow, oh, max_analysis_dim)
        if len(op_xyz) == len(act_xyz):
            wanted_dist = math.sqrt(sum((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2 for a, b in zip(ref_xyz, act_xyz)))
            wrong_dist = math.sqrt(sum((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2 for a, b in zip(op_xyz, act_xyz)))
            opposite_closer = wrong_dist < 0.5 * wanted_dist
            if opposite_closer:
                failures.append("actual output is >2x closer to opposite target (possible SDR/HDR mislabeling)")
                if verdict == "Pass":
                    verdict = "Fail"

    zone_stats = {
        k: {"mean": round(sum(v) / len(v), 4), "samples": len(v)}
        for k, v in zones.items()
        if v
    }
    return {
        "passed": verdict == "Pass",
        "verdict": verdict,
        "diagnosis_basis": "Observed behavior" if verdict == "Pass" else "Measured difference",
        "target": target,
        "unit": "ΔEITP" if target == "pq" else "ΔE2000",
        "reference_path": str(ref_p),
        "actual_path": str(act_p),
        "reference_sha256": sha256_file(ref_p),
        "actual_sha256": sha256_file(act_p),
        "metrics": {
            "mean": round(mean_d, 4),
            "p95": round(p95_d, 4),
            "midtone_pct": round(mid_pct, 3) if mid_pct is not None else None,
            "clip_pct": round(clip_pct, 3),
            "correlation": None if (black_control or gray_control) else round(corr, 5),
            "black_max_xyz_nits": round(black_max_excursion, 5) if black_max_excursion is not None else None,
            "gray_max_relative": round(gray_max_rel, 5) if gray_max_rel is not None else None,
            "opposite_target_closer": opposite_closer,
            "zones": zone_stats,
        },
        "failures": failures,
    }
