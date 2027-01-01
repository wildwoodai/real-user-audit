#!/usr/bin/env python3
"""Unified temporal glitch, transition continuity, and barcoded frame-identity oracle (v2.0).

Strictly stdlib-only Python 3.11+ (+ system `ffmpeg` / `ffprobe` when analyzing or generating
video streams; pure-Python pixel math & PNG rendering with ZERO pip dependencies).

Unifies and extends:
  - All 6 continuous-video temporal glitch detectors:
      1. BLACK_FLASH             (1..7 frame dark plunge with triad rebound)
      2. TILE_SCISSOR_GLITCH     (3x3 spatial tile partial/quadrant blackout + rebound)
      3. STROBE_FLICKER          (high-frequency alternating oscillations / triad luminance pops)
      4. VIEWPORT_DRAG_BLACKOUT  (sustained blackout rebounding to content)
      5. TONE_COLOR_SNAP         (persistent or transient 16-220 ms gamma/color snap on same scene)
      6. FREEZE_STALL            (unexpected mid-motion duplicate-frame stall)
  - Detector #7:
      7. EDGE_STRIP_OVERLAP      (outer left/right/top/bottom perimeter retains previous-scene
                                  content while center transitions — catches dual-aspect ghosting!)
  - Pure-Python Barcoded Numbered Audio-Pulsed Fixture Generator (`make_motion_fixture`)
  - Frame-Identity & Keypress-Aligned Pause/Step Scanner (`scan_motion_sequence`)
"""

from __future__ import annotations

import json
import math
import os
import shutil
import struct
import subprocess
import tempfile
import wave
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Sequence

from visual_oracles import decode_png_rgba, write_png_rgba

ANALYSIS_W = 96
ANALYSIS_H = 54
TILE_COLS = 3
TILE_ROWS = 3
TILE_W = ANALYSIS_W // TILE_COLS
TILE_H = ANALYSIS_H // TILE_ROWS

# Compact 5x7 pixel font for crisp zero-dep digits inside barcoded motion fixtures
_DIGIT_5X7: dict[str, tuple[str, ...]] = {
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("01110", "10000", "11110", "10001", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00001", "01110"),
}


def find_ffmpeg_pair(explicit_ffmpeg: str | None = None) -> tuple[str | None, str | None]:
    ff = explicit_ffmpeg or os.environ.get("FFMPEG_PATH") or shutil.which("ffmpeg")
    if ff and not Path(ff).is_file():
        ff = None
    fp = None
    if ff:
        cand = Path(ff).parent / ("ffprobe.exe" if os.name == "nt" else "ffprobe")
        fp = str(cand) if cand.is_file() else shutil.which("ffprobe")
    else:
        fp = shutil.which("ffprobe")
    return ff, fp


# ---------------------------------------------------------------------------
# 1. Pure-Python Barcoded Numbered Audio-Pulsed Fixture Generator & Decoder
# ---------------------------------------------------------------------------


def render_barcoded_frame_rgb(frame_index: int, width: int = 640, height: int = 360) -> bytes:
    """Render one 640x360 RGB24 frame carrying complementary 16-bit top/bottom barcodes + large frame number."""
    if not (0 <= frame_index <= 65535):
        raise ValueError("frame_index must be in 0..65535")
    buf = bytearray(width * height * 3)
    # Background slate gradient
    bg_top = (25, 48, 67)
    bg_bot = (19, 30, 42)
    top_row = bytes(bg_top) * width
    bot_row = bytes(bg_bot) * width
    split_y = int(height * 0.84)
    for y in range(height):
        row_bytes = top_row if y < split_y else bot_row
        off = y * width * 3
        buf[off : off + width * 3] = row_bytes

    def _fill_rect(x0: int, y0: int, x1: int, y1: int, rgb: tuple[int, int, int]) -> None:
        rx0, rx1 = max(0, x0), min(width, x1)
        ry0, ry1 = max(0, y0), min(height, y1)
        if rx1 <= rx0 or ry1 <= ry0:
            return
        span = bytes(rgb) * (rx1 - rx0)
        for yy in range(ry0, ry1):
            base = (yy * width + rx0) * 3
            buf[base : base + len(span)] = span

    # Complementary 20-bit barcodes (2 sync bits + 16 payload bits + 2 sync bits)
    top_bits = "10" + f"{frame_index:016b}" + "01"
    bot_bits = "01" + f"{65535 - frame_index:016b}" + "10"
    cell_w = width // 20
    top_y0, top_y1 = int(height * 0.022), int(height * 0.133)
    bot_y0, bot_y1 = int(height * 0.867), int(height * 0.978)
    for j, bit in enumerate(top_bits):
        _fill_rect(j * cell_w, top_y0, (j + 1) * cell_w, top_y1, (255, 255, 255) if bit == "1" else (0, 0, 0))
    for j, bit in enumerate(bot_bits):
        _fill_rect(j * cell_w, bot_y0, (j + 1) * cell_w, bot_y1, (255, 255, 255) if bit == "1" else (0, 0, 0))

    # Moving gold marker (visually proves forward/backward motion)
    mx = 16 + (frame_index * 19) % max(1, width - 32)
    my = int(height * 0.72)
    _fill_rect(mx - 11, my - 11, mx + 11, my + 11, (233, 170, 69))

    # Crisp 5-digit frame counter in center
    text = f"{frame_index:05d}"
    scale = max(6, width // 60)
    char_w = 5 * scale
    gap = scale * 2
    total_w = len(text) * char_w + (len(text) - 1) * gap
    start_x = (width - total_w) // 2
    start_y = int(height * 0.28)
    for idx, ch in enumerate(text):
        glyph = _DIGIT_5X7[ch]
        gx = start_x + idx * (char_w + gap)
        for gy, row_bits in enumerate(glyph):
            for col_i, on in enumerate(row_bits):
                if on == "1":
                    _fill_rect(
                        gx + col_i * scale,
                        start_y + gy * scale,
                        gx + (col_i + 1) * scale,
                        start_y + (gy + 1) * scale,
                        (248, 250, 252),
                    )
    return bytes(buf)


def decode_frame_barcode(rgb_or_rgba: bytes | bytearray, width: int, height: int, *, channels: int = 3) -> int | None:
    """Decode complementary 16-bit top/bottom frame-ID barcode independently of app UI timecode."""
    if width < 40 or height < 40 or channels not in (3, 4):
        return None
    if len(rgb_or_rgba) < width * height * channels:
        return None

    y_top = min(height - 1, max(0, int(round(height * 0.078))))
    y_bot = min(height - 1, max(0, int(round(height * 0.922))))

    top_vals: list[float] = []
    bot_vals: list[float] = []
    for j in range(20):
        x = min(width - 1, max(0, int((j + 0.5) * width / 20.0)))
        off_t = (y_top * width + x) * channels
        off_b = (y_bot * width + x) * channels
        top_vals.append((rgb_or_rgba[off_t] + rgb_or_rgba[off_t + 1] + rgb_or_rgba[off_t + 2]) / 3.0)
        bot_vals.append((rgb_or_rgba[off_b] + rgb_or_rgba[off_b + 1] + rgb_or_rgba[off_b + 2]) / 3.0)

    top_ptp = max(top_vals) - min(top_vals)
    bot_ptp = max(bot_vals) - min(bot_vals)
    if min(top_ptp, bot_ptp) < 16.0:
        return None

    t_mid = (max(top_vals) + min(top_vals)) * 0.5
    b_mid = (max(bot_vals) + min(bot_vals)) * 0.5
    top_bits = [v > t_mid for v in top_vals]
    bot_bits = [v > b_mid for v in bot_vals]

    if [not b for b in bot_bits] != top_bits:
        return None
    if [top_bits[0], top_bits[1], top_bits[18], top_bits[19]] != [True, False, False, True]:
        return None
    value = 0
    for bit in top_bits[2:18]:
        value = (value << 1) | (1 if bit else 0)
    return value


def make_motion_fixture(
    out_dir: str | Path,
    *,
    rate: str = "60",
    duration_s: float = 4.0,
    ffmpeg_path: str | None = None,
) -> dict[str, Any]:
    """Generate a lossless FFV1 + 48 kHz PCM audio-pulsed barcoded MKV fixture + JSON PTS ground truth."""
    ff, fp = find_ffmpeg_pair(ffmpeg_path)
    if not ff or not fp:
        raise FileNotFoundError("ffmpeg and ffprobe are required to encode barcoded motion fixtures")

    fps = Fraction(60 if rate == "vfr" else rate)
    count = int(round(float(fps) * float(duration_s)))
    if not (2 <= count <= 65535):
        raise ValueError(f"Frame count {count} out of valid range 2..65535")

    folder = Path(out_dir).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (rate.replace("/", "-") + ".mkv")
    if target.exists():
        raise FileExistsError(f"Fixture already exists: {target}")

    pts = [i / float(fps) + ((i // 5) / float(fps) if rate == "vfr" else 0.0) for i in range(count)]
    sr = 48000
    total_samples = int(round((pts[-1] + 1.0 / float(fps)) * sr))
    samples = [0] * total_samples
    for i, t in enumerate(pts):
        k0 = int(round(t * sr))
        amp = 19000 if (i % 10 == 0) else 8000
        for s in range(96):
            if k0 + s < total_samples:
                samples[k0 + s] = int(round(amp * math.sin(s * math.pi / 8.0)))

    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        wav_path = Path(tmp) / "pulses.wav"
        with wave.open(str(wav_path), "wb") as wf:
            wf.setparams((1, 2, sr, 0, "NONE", "NONE"))
            wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))

        cmd = [
            ff,
            "-n",
            "-v",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-video_size",
            "640x360",
            "-framerate",
            str(fps),
            "-i",
            "-",
            "-i",
            str(wav_path),
        ]
        if rate == "vfr":
            cmd += ["-vf", "setpts=N+floor(N/5)"]
        cmd += [
            "-fps_mode",
            "passthrough",
            "-c:v",
            "ffv1",
            "-pix_fmt",
            "bgr0",
            "-c:a",
            "pcm_s16le",
            str(target),
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
        assert proc.stdin is not None
        for i in range(count):
            proc.stdin.write(render_barcoded_frame_rgb(i, 640, 360))
        proc.stdin.close()
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        if proc.wait() != 0:
            raise RuntimeError(f"Fixture encode failed: {stderr}")

    probe_out = subprocess.check_output(
        [
            fp,
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_frames",
            "-show_entries",
            "frame=best_effort_timestamp_time",
            "-of",
            "json",
            str(target),
        ],
        text=True,
        shell=False,
    )
    observed_pts = [float(f["best_effort_timestamp_time"]) for f in json.loads(probe_out)["frames"]]
    max_err = max(abs(a - b) for a, b in zip(observed_pts, pts)) if len(observed_pts) == count else 999.0
    if len(observed_pts) != count or max_err > 0.002:
        raise RuntimeError(f"Fixture timestamp mismatch: expected {count} frames, got {len(observed_pts)}, max_err={max_err}")

    meta_path = target.with_suffix(".json")
    meta = {"rate": rate, "fps": float(fps), "frame_count": count, "pts": observed_pts, "video": target.name}
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return {"video_path": str(target), "meta_path": str(meta_path), "frame_count": count, "rate": rate}


# ---------------------------------------------------------------------------
# 2. Pure-Python 7-Class Temporal Glitch & Transition Continuity Analyzer
# ---------------------------------------------------------------------------


def _compute_frame_signature(rgb: bytes, w: int, h: int) -> dict[str, Any]:
    """Compute lightweight whole-frame, 3x3 tile, and center-vs-edge-strip metrics on an RGB24 frame."""
    total = w * h
    if total == 0:
        raise ValueError("Empty frame")

    y_vals = [0.0] * total
    r_sum = g_sum = b_sum = 0.0
    for i in range(total):
        r, g, b = rgb[i * 3], rgb[i * 3 + 1], rgb[i * 3 + 2]
        r_sum += r
        g_sum += g
        b_sum += b
        y_vals[i] = 0.2126 * r + 0.7152 * g + 0.0722 * b

    mean_y = sum(y_vals) / total
    dark_frac = sum(1 for v in y_vals if v < 12.0) / total
    bright_frac = sum(1 for v in y_vals if v > 245.0) / total

    # 3x3 tiles
    tw = max(1, w // TILE_COLS)
    th = max(1, h // TILE_ROWS)
    tiles: list[float] = []
    for ty in range(TILE_ROWS):
        for tx in range(TILE_COLS):
            acc = 0.0
            cnt = 0
            for yy in range(ty * th, min(h, (ty + 1) * th)):
                row_off = yy * w
                for xx in range(tx * tw, min(w, (tx + 1) * tw)):
                    acc += y_vals[row_off + xx]
                    cnt += 1
            tiles.append(acc / max(1, cnt))

    # Downsampled 24x18 luma vector for correlation & center-vs-edge-strip dual-aspect overlap check
    gw, gh = min(24, w), min(18, h)
    grid: list[float] = []
    center_vec: list[float] = []
    edge_left: list[float] = []
    edge_right: list[float] = []
    edge_top: list[float] = []
    edge_bottom: list[float] = []
    for gy in range(gh):
        sy = int((gy + 0.5) * h / gh)
        ny = gy / float(max(1, gh - 1))
        for gx in range(gw):
            sx = int((gx + 0.5) * w / gw)
            nx = gx / float(max(1, gw - 1))
            val = y_vals[sy * w + sx]
            grid.append(val)
            if 0.20 <= nx <= 0.80 and 0.20 <= ny <= 0.80:
                center_vec.append(val)
            if nx <= 0.14:
                edge_left.append(val)
            elif nx >= 0.86:
                edge_right.append(val)
            if ny <= 0.14:
                edge_top.append(val)
            elif ny >= 0.86:
                edge_bottom.append(val)

    return {
        "mean_y": mean_y,
        "mean_rgb": (r_sum / total, g_sum / total, b_sum / total),
        "dark_frac": dark_frac,
        "bright_frac": bright_frac,
        "tiles": tiles,
        "grid": grid,
        "center": center_vec,
        "edges": {
            "left": edge_left,
            "right": edge_right,
            "top": edge_top,
            "bottom": edge_bottom,
        },
    }


def _mad(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    return sum(abs(x - y) for x, y in zip(a, b)) / len(a)


def _pearson(a: Sequence[float], b: Sequence[float]) -> float:
    n = len(a)
    if n < 4 or n != len(b):
        return 0.0
    ma = sum(a) / n
    mb = sum(b) / n
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    da = math.sqrt(sum((x - ma) ** 2 for x in a))
    db = math.sqrt(sum((y - mb) ** 2 for y in b))
    if da < 1e-6 or db < 1e-6:
        return 1.0 if abs(ma - mb) < 1.0 else 0.0
    return num / (da * db)


def _std(vals: Sequence[float]) -> float:
    if len(vals) < 2:
        return 0.0
    m = sum(vals) / len(vals)
    return math.sqrt(sum((v - m) ** 2 for v in vals) / len(vals))


def analyze_frame_sequence(
    frames: Sequence[tuple[float, bytes, int, int]],
    *,
    expect_motion: bool = False,
    paused: bool = False,
    decode_barcodes: bool = False,
    keypress_time_s: float | None = None,
    expected_pts: Sequence[float] | None = None,
    fps_hint: float = 60.0,
) -> dict[str, Any]:
    """Run all 7 temporal glitch & transition detectors plus optional barcode/keypress identity checks.

    Each element in `frames` is `(timestamp_s, rgb24_bytes, width, height)`.
    """
    if not frames:
        raise ValueError("No frames provided for motion analysis")

    sigs: list[dict[str, Any]] = []
    times: list[float] = []
    barcodes: list[int | None] = []

    for ts, rgb, w, h in frames:
        times.append(float(ts))
        sigs.append(_compute_frame_signature(rgb, w, h))
        barcodes.append(decode_frame_barcode(rgb, w, h, channels=3) if decode_barcodes else None)

    n = len(sigs)
    anomalies: list[dict[str, Any]] = []

    def _add(kind: str, frame_idx: int, detail: str, severity: str = "High", **meta: Any) -> None:
        anomalies.append(
            {
                "kind": kind,
                "frame_index": int(frame_idx),
                "time_s": round(times[frame_idx], 4),
                "severity": severity,
                "detail": detail,
                **meta,
            }
        )

    # 1. BLACK_FLASH (1..6 frame dark plunge with triad rebound)
    idx = 1
    while idx < n - 1:
        pre = sigs[idx - 1]
        if pre["mean_y"] > 18.0 and sigs[idx]["mean_y"] < 8.0 and sigs[idx]["dark_frac"] > 0.85:
            end = idx
            while end < n and sigs[end]["mean_y"] < 8.0 and sigs[end]["dark_frac"] > 0.85:
                end += 1
            run_len = end - idx
            if end < n and sigs[end]["mean_y"] > 18.0:
                if run_len <= 7:
                    _add(
                        "BLACK_FLASH",
                        idx,
                        f"{run_len}-frame black flash (pre_y={pre['mean_y']:.1f} -> dark_y={sigs[idx]['mean_y']:.1f} -> post_y={sigs[end]['mean_y']:.1f})",
                        run_frames=run_len,
                    )
                else:
                    # 4. VIEWPORT_DRAG_BLACKOUT (sustained blackout rebounding to content)
                    dur_s = times[end] - times[idx]
                    _add(
                        "VIEWPORT_DRAG_BLACKOUT",
                        idx,
                        f"Sustained {run_len}-frame ({dur_s:.3f}s) blackout rebounding to content",
                        run_frames=run_len,
                        duration_s=round(dur_s, 4),
                    )
                idx = end
                continue
        idx += 1

    # 2. TILE_SCISSOR_GLITCH (3x3 tile partial blackout + rebound)
    for i in range(1, n - 1):
        pre_t = sigs[i - 1]["tiles"]
        cur_t = sigs[i]["tiles"]
        post_t = sigs[i + 1]["tiles"]
        dropped = [
            t
            for t in range(9)
            if pre_t[t] > 24.0 and post_t[t] > 24.0 and cur_t[t] < 8.0 and abs(pre_t[t] - post_t[t]) < 15.0
        ]
        if 1 <= len(dropped) <= 7:
            _add(
                "TILE_SCISSOR_GLITCH",
                i,
                f"{len(dropped)}/9 spatial tiles dropped to black and rebounded (tiles={dropped})",
                tiles=dropped,
            )

    # 3. STROBE_FLICKER (rapid alternating luminance sign-flips within 0.5s window)
    diffs_y = [sigs[i]["mean_y"] - sigs[i - 1]["mean_y"] for i in range(1, n)]
    win = max(6, int(round(fps_hint * 0.5)))
    i = 0
    while i < len(diffs_y):
        seg = diffs_y[i : i + win]
        sig_steps = [d for d in seg if abs(d) >= 10.0]
        flips = sum(1 for a, b in zip(sig_steps, sig_steps[1:]) if (a > 0) != (b > 0))
        if flips >= 3:
            _add("STROBE_FLICKER", i + 1, f"{flips} rapid alternating luminance reversals in <=0.5s window", flips=flips)
            i += win
        else:
            i += 1

    # 5. TONE_COLOR_SNAP (transient triad pop OR sustained step on SAME scene, corr >= 0.85)
    for i in range(1, n - 1):
        c_pre_post = _pearson(sigs[i - 1]["grid"], sigs[i + 1]["grid"])
        c_pre_cur = _pearson(sigs[i - 1]["grid"], sigs[i]["grid"])
        dy_pre_cur = abs(sigs[i]["mean_y"] - sigs[i - 1]["mean_y"])
        dy_pre_post = abs(sigs[i + 1]["mean_y"] - sigs[i - 1]["mean_y"])
        rgb_pop = max(abs(a - b) for a, b in zip(sigs[i]["mean_rgb"], sigs[i - 1]["mean_rgb"]))
        if c_pre_post >= 0.90 and c_pre_cur >= 0.85 and dy_pre_post < 4.0 and (dy_pre_cur >= 10.0 or rgb_pop >= 12.0):
            _add(
                "TONE_COLOR_SNAP",
                i,
                f"Transient same-scene tone/color snap (corr={c_pre_cur:.3f}, dy={dy_pre_cur:.1f}, max_rgb_delta={rgb_pop:.1f})",
                severity="Medium",
                subtype="transient_triad",
            )
        elif i >= 2 and i < n - 2:
            # Sustained step on same scene
            stable_before = abs(sigs[i - 1]["mean_y"] - sigs[i - 2]["mean_y"]) < 2.0
            stable_after = abs(sigs[i + 1]["mean_y"] - sigs[i]["mean_y"]) < 2.0
            if stable_before and stable_after and c_pre_cur >= 0.92 and dy_pre_cur >= 12.0:
                _add(
                    "TONE_COLOR_SNAP",
                    i,
                    f"Sustained same-scene tone/gamma step (corr={c_pre_cur:.3f}, dy={dy_pre_cur:.1f})",
                    severity="Medium",
                    subtype="sustained_step",
                )

    # 6. FREEZE_STALL (unexpected duplicate-frame run > 300 ms during expected motion)
    if expect_motion and not paused:
        stall_start: int | None = None
        for i in range(1, n):
            if _mad(sigs[i]["grid"], sigs[i - 1]["grid"]) < 0.25:
                if stall_start is None:
                    stall_start = i - 1
            else:
                if stall_start is not None:
                    dur_s = times[i - 1] - times[stall_start]
                    if dur_s >= 0.30 and (i - 1 - stall_start) >= 4:
                        _add(
                            "FREEZE_STALL",
                            stall_start,
                            f"Motion froze for {dur_s:.3f}s ({i - stall_start} duplicate frames)",
                            duration_s=round(dur_s, 4),
                        )
                    stall_start = None
        if stall_start is not None:
            dur_s = times[n - 1] - times[stall_start]
            if dur_s >= 0.30 and (n - 1 - stall_start) >= 4:
                _add(
                    "FREEZE_STALL",
                    stall_start,
                    f"Motion froze through end for {dur_s:.3f}s ({n - stall_start} duplicate frames)",
                    duration_s=round(dur_s, 4),
                )

    # 7. EDGE_STRIP_OVERLAP (Dual-Aspect Ghosting: center changes scene while textured outer edge strip stays frozen!)
    for i in range(1, n):
        center_delta = _mad(sigs[i]["center"], sigs[i - 1]["center"])
        if center_delta < 18.0:
            continue
        # Check whether an outer perimeter strip had real image texture (std >= 8.0) and stayed unchanged
        # while the center jumped to a different shot — and later clears (or stays mismatched)
        sticky_strips: list[str] = []
        for side in ("left", "right", "top", "bottom"):
            e_prev = sigs[i - 1]["edges"][side]
            e_cur = sigs[i]["edges"][side]
            if _std(e_prev) >= 8.0 and _mad(e_cur, e_prev) < 1.5:
                # Confirm it's not a permanent static window chrome border across the entire clip
                if i + 1 < n and _mad(sigs[i + 1]["edges"][side], e_cur) >= 6.0:
                    sticky_strips.append(side)
                elif i >= 2 and _mad(sigs[i - 2]["edges"][side], e_prev) >= 6.0:
                    sticky_strips.append(side)
        if sticky_strips:
            _add(
                "EDGE_STRIP_OVERLAP",
                i,
                f"Dual-aspect transition ghosting: center changed (MAD={center_delta:.1f}) while outer strip(s) {sticky_strips} retained prior picture",
                strips=sticky_strips,
                center_mad=round(center_delta, 2),
            )

    # Monotonic capture timestamps + barcode identity + pause-at-keypress verification
    barcode_events: list[dict[str, Any]] = []
    for i in range(1, n):
        if times[i] <= times[i - 1]:
            barcode_events.append({"frame_index": i, "flag": "nonmonotonic_capture_time", "time_s": times[i]})

    if decode_barcodes:
        last_valid: int | None = None
        for i, bid in enumerate(barcodes):
            if bid is None:
                barcode_events.append({"frame_index": i, "flag": "unreadable_id", "time_s": round(times[i], 4)})
                continue
            if last_valid is not None:
                if bid < last_valid:
                    barcode_events.append(
                        {
                            "frame_index": i,
                            "flag": "backward_jump",
                            "prev_id": last_valid,
                            "curr_id": bid,
                            "time_s": round(times[i], 4),
                        }
                    )
                elif bid > last_valid + 1:
                    barcode_events.append(
                        {
                            "frame_index": i,
                            "flag": "skipped_ids",
                            "prev_id": last_valid,
                            "curr_id": bid,
                            "skipped": bid - last_valid - 1,
                            "time_s": round(times[i], 4),
                        }
                    )
            last_valid = bid

        if keypress_time_s is not None:
            # Find the frame visible at keypress_time_s and compare against the final held frame
            kp_idx = min(range(n), key=lambda k: abs(times[k] - float(keypress_time_s)))
            kp_id = barcodes[kp_idx]
            held_id = next((b for b in reversed(barcodes) if b is not None), None)
            if kp_id is not None and held_id is not None and held_id != kp_id:
                barcode_events.append(
                    {
                        "frame_index": kp_idx,
                        "flag": "pause_keypress_drift",
                        "keypress_time_s": float(keypress_time_s),
                        "visible_at_keypress_id": kp_id,
                        "final_held_id": held_id,
                        "frame_delta": held_id - kp_id,
                    }
                )

    if expected_pts is not None:
        if len(expected_pts) != n:
            barcode_events.append(
                {"flag": "frame_count_mismatch", "expected": len(expected_pts), "observed": n}
            )
        else:
            cadence_err = max(abs((t - times[0]) - (e - expected_pts[0])) for t, e in zip(times, expected_pts))
            if cadence_err > 0.002:
                barcode_events.append({"flag": "cadence_mismatch", "max_drift_s": round(cadence_err, 5)})

    counts_by_kind: dict[str, int] = {}
    for a in anomalies:
        counts_by_kind[a["kind"]] = counts_by_kind.get(a["kind"], 0) + 1

    passed = len(anomalies) == 0 and not any(
        ev.get("flag") in ("backward_jump", "pause_keypress_drift", "frame_count_mismatch", "cadence_mismatch")
        for ev in barcode_events
    )
    return {
        "passed": passed,
        "diagnosis_basis": "Observed behavior" if passed else "Measured difference",
        "frame_count": n,
        "duration_s": round(times[-1] - times[0], 4) if n >= 2 else 0.0,
        "anomaly_count": len(anomalies),
        "anomaly_counts_by_kind": counts_by_kind,
        "anomalies": anomalies,
        "barcodes": barcodes if decode_barcodes else None,
        "barcode_events": barcode_events,
    }


def _load_rgba16f_as_rgb24(raw_path: Path) -> tuple[float, bytes, int, int]:
    meta = json.loads(raw_path.with_suffix(".json").read_text(encoding="utf-8"))
    w, h = int(meta["width"]), int(meta["height"])
    ts = float(meta["seconds"])
    raw = raw_path.read_bytes()
    out = bytearray(w * h * 3)
    # Decode IEEE-754 float16 RGBA (8 bytes/pixel) -> sRGB 8-bit preview for motion/barcode scan
    vals = struct.unpack(f"<{w * h * 4}e", raw[: w * h * 8])
    for i in range(w * h):
        for c in range(3):
            v = vals[i * 4 + c]
            if not math.isfinite(v) or v <= 0.0:
                out[i * 3 + c] = 0
            elif v >= 1.0:
                out[i * 3 + c] = 255
            else:
                out[i * 3 + c] = int(round((v ** (1.0 / 2.2)) * 255.0))
    return ts, bytes(out), w, h


def _crop_rgb24(rgb: bytes, w: int, h: int, roi: Sequence[float] | None) -> tuple[bytes, int, int]:
    if not roi:
        return rgb, w, h
    x, y, rw, rh = [float(v) for v in roi]
    x0 = max(0, min(w - 1, int(round(x * w))))
    y0 = max(0, min(h - 1, int(round(y * h))))
    cw = max(1, min(w - x0, int(round(rw * w))))
    ch = max(1, min(h - y0, int(round(rh * h))))
    out = bytearray(cw * ch * 3)
    for row in range(ch):
        src_off = ((y0 + row) * w + x0) * 3
        dst_off = row * cw * 3
        out[dst_off : dst_off + cw * 3] = rgb[src_off : src_off + cw * 3]
    return bytes(out), cw, ch


def _render_anomaly_contact_sheet(
    out_png: Path,
    frames: Sequence[tuple[float, bytes, int, int]],
    anomalies: Sequence[dict[str, Any]],
    max_rows: int = 6,
) -> str | None:
    if not anomalies:
        return None
    picked = list(anomalies)[:max_rows]
    _, _, fw, fh = frames[0]
    pad = 4
    sheet_w = fw * 3 + pad * 4
    sheet_h = len(picked) * (fh + pad) + pad
    rgba = bytearray(sheet_w * sheet_h * 4)
    for i in range(0, len(rgba), 4):
        rgba[i : i + 4] = b"\x14\x17\x1a\xff"

    for row_i, anom in enumerate(picked):
        fi = int(anom["frame_index"])
        triad = (max(0, fi - 1), fi, min(len(frames) - 1, fi + 1))
        y_off = pad + row_i * (fh + pad)
        for col_i, fidx in enumerate(triad):
            _, rgb, cw, ch = frames[fidx]
            if (cw, ch) != (fw, fh):
                continue
            x_off = pad + col_i * (fw + pad)
            for yy in range(fh):
                for xx in range(fw):
                    s = (yy * fw + xx) * 3
                    d = ((y_off + yy) * sheet_w + (x_off + xx)) * 4
                    rgba[d] = rgb[s]
                    rgba[d + 1] = rgb[s + 1]
                    rgba[d + 2] = rgb[s + 2]
                    rgba[d + 3] = 255
    write_png_rgba(out_png, sheet_w, sheet_h, bytes(rgba))
    return str(out_png.resolve())


def scan_motion_source(
    source_path: str | Path,
    *,
    roi: Sequence[float] | None = None,
    fps: float = 60.0,
    expect_motion: bool = False,
    paused: bool = False,
    fixture_json: str | Path | None = None,
    keypress_time_s: float | None = None,
    contact_sheet_out: str | Path | None = None,
    ffmpeg_path: str | None = None,
) -> dict[str, Any]:
    """Scan a recorded video file OR a burst directory of .rgba16f / .png frames."""
    src = Path(source_path).expanduser().resolve()
    expected_pts: list[float] | None = None
    decode_barcodes = False
    if fixture_json is not None:
        fdata = json.loads(Path(fixture_json).read_text(encoding="utf-8"))
        expected_pts = [float(t) for t in (fdata.get("pts") or [])] or None
        decode_barcodes = True

    frames: list[tuple[float, bytes, int, int]] = []
    if src.is_dir():
        raw_files = sorted(src.glob("*.rgba16f"))
        if raw_files:
            for rf in raw_files:
                ts, rgb, w, h = _load_rgba16f_as_rgb24(rf)
                rgb, w, h = _crop_rgb24(rgb, w, h, roi)
                frames.append((ts, rgb, w, h))
        else:
            png_files = sorted(src.glob("*.png"))
            for idx, pf in enumerate(png_files):
                w, h, rgba = decode_png_rgba(pf)
                rgb = bytearray(w * h * 3)
                for i in range(w * h):
                    rgb[i * 3 : i * 3 + 3] = rgba[i * 4 : i * 4 + 3]
                c_rgb, cw, ch = _crop_rgb24(bytes(rgb), w, h, roi)
                meta_p = pf.with_suffix(".json")
                ts = float(json.loads(meta_p.read_text())["seconds"]) if meta_p.is_file() else (idx / fps)
                frames.append((ts, c_rgb, cw, ch))
    else:
        ff, _ = find_ffmpeg_pair(ffmpeg_path)
        if not ff:
            raise FileNotFoundError("ffmpeg is required to scan video files")
        out_w, out_h = (640, 360) if decode_barcodes else (ANALYSIS_W, ANALYSIS_H)
        vf_parts = [f"fps={fps:.4f}"]
        if roi:
            rx, ry, rw, rh = [float(v) for v in roi]
            vf_parts.append(f"crop=iw*{rw:.6f}:ih*{rh:.6f}:iw*{rx:.6f}:ih*{ry:.6f}")
        vf_parts.append(f"scale={out_w}:{out_h}")
        cmd = [
            ff,
            "-nostdin",
            "-v",
            "error",
            "-i",
            str(src),
            "-vf",
            ",".join(vf_parts),
            "-pix_fmt",
            "rgb24",
            "-f",
            "rawvideo",
            "-",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
        assert proc.stdout is not None
        frame_bytes = out_w * out_h * 3
        idx = 0
        while True:
            buf = proc.stdout.read(frame_bytes)
            if len(buf) < frame_bytes:
                break
            frames.append((idx / fps, buf, out_w, out_h))
            idx += 1
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        if proc.wait() != 0 and not frames:
            raise RuntimeError(f"ffmpeg decode failed: {err}")

    result = analyze_frame_sequence(
        frames,
        expect_motion=expect_motion,
        paused=paused,
        decode_barcodes=decode_barcodes,
        keypress_time_s=keypress_time_s,
        expected_pts=expected_pts if not src.is_dir() else None,
        fps_hint=fps,
    )
    result["source"] = str(src)
    if contact_sheet_out is not None and result["anomalies"]:
        result["anomalies_contact_sheet"] = _render_anomaly_contact_sheet(
            Path(contact_sheet_out), frames, result["anomalies"]
        )
    return result
