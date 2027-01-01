# Motion, Temporal Glitches, Frame Identity & HDR Capture Oracles

Static single-frame screenshots are mathematically blind to 1-frame black flashes, backward pause jumps, stale-frame transition leaks, dual-aspect ghosting, and hardware display blackouts. This playbook governs **Stage 3** and transition checks across all stages of `/real-user-audit` v2.0.

---

## 1. Seven Automated Temporal & Transition Detectors (`motion_oracle.py`)

Run `scan-motion` on **every** continuous 60–120 fps screen recording (`.mov`/`.mp4`/`.mkv`/`.webm`) or native burst folder (`.rgba16f` / `.png`):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" scan-motion "$RUN/captures/transition.mov" \
  --fps 60 --expect-motion --roi "0.05,0.10,0.90,0.80" \
  --contact-sheet "$RUN/evidence/transition-anomalies.png"
```

| # | Detector | What It Catches |
| :---: | :--- | :--- |
| 1 | `BLACK_FLASH` | 1–7 frame full-viewport dark plunge with triad rebound (`F[t-1] → dark → F[t+k]`), ignoring true fade-to-black scenes |
| 2 | `TILE_SCISSOR_GLITCH` | 3×3 spatial tile quadrant/corner blackout + rebound missed by whole-frame brightness averages |
| 3 | `STROBE_FLICKER` | Rapid alternating luminance reversals (`>= 3` sign flips within `0.5 s`) during scrub/resize/playback |
| 4 | `VIEWPORT_DRAG_BLACKOUT` | Sustained viewport blackout rebounding to content during mouse-down drags or modal opens |
| 5 | `TONE_COLOR_SNAP` | Transient (16–220 ms) triad pop OR sustained gamma/color shift while structural correlation stays high (`>= 0.85`) |
| 6 | `FREEZE_STALL` | Unexpected mid-motion duplicate-frame stall (`>= 300 ms`) when `--expect-motion` is set |
| 7 | `EDGE_STRIP_OVERLAP` | **Dual-aspect transition ghosting:** center switches to a new shot while textured outer perimeter strips (left/right/top/bottom 14%) still hold the previous wider/taller picture |

Always inspect the generated 3-up `BEFORE | GLITCH | AFTER` contact sheet via `read_file`. Never dismiss an anomaly without verifying its source pixels.

---

## 2. Barcoded Numbered Audio-Pulsed Fixtures & Pause-at-Keypress Verification

Never trust an app's own on-screen timecode or frame counter as ground truth. Generate lossless, independently verifiable barcoded fixtures:

```sh
# Generate 60 fps CFR and synthetic VFR barcoded FFV1+PCM fixtures with exact PTS ground truth
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" make-motion-fixture "$RUN/numbered" --rate 60 --duration 6
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" make-motion-fixture "$RUN/numbered" --rate vfr --duration 6
```

Each frame carries:
- Complementary top & bottom 16-bit binary frame-ID barcodes (`10<16b>01` / `01<~16b>10`);
- Large human-readable 5-digit frame index & moving progress marker;
- Synchronized 48 kHz 2 ms audio pulse per frame (accented every 10th frame).

Verify playback continuity, step accuracy (`±1`), trim boundaries, and **exact Pause-at-Keypress identity**:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" scan-motion "$RUN/captures/pause-burst" \
  --fixture-json "$RUN/numbered/60.json" \
  --keypress-time-s 1.42 \
  --paused
```
Flags: `unreadable_id`, `backward_jump`, `skipped_ids`, `pause_keypress_drift` (final held barcode differs from the exact frame visible at `--keypress-time-s`), `frame_count_mismatch`, `cadence_mismatch`, and `nonmonotonic_capture_time`.

---

## 3. Critical Fresh Single-Frame FP16 HDR Capture Rule (`n047`)

Continuous high-rate screen capture streams can clamp extended dynamic range (EDR) linear highlights at `1.0` after SDR↔HDR transitions. Separate color capture from motion capture strictly:

- **For settled SDR/HDR color scoring (Stage 1):** ALWAYS take a **fresh single-frame FP16 capture** after the picture settles (`motionOnly: false`, verifying window bounds & display EDR headroom remained constant):
  ```sh
  mac_desktop_cu capture-hdr --window-id "$WID" --out-dir "$RUN/captures/col-case" --count 1
  ```
- **For motion, transitions, and pause bursts (Stages 1, 3, 5, 10):** Use bounded motion bursts (`motionOnly: true` — mechanically rejected by `visual_oracles.py` if accidentally passed to HDR color scoring):
  ```sh
  mac_desktop_cu capture-burst --window-id "$WID" --out-dir "$RUN/captures/burst-case" --count 120
  ```

---

## 4. Hardware Display Modeset & Tooltip Dwell Sentinels

1. **40 Hz Display Modeset Sentinel:** Screen recording captures compositor frames *above* physical display scan-out; an unrequested refresh-rate switch (e.g., 120 Hz → 59.94 Hz) blacks out the real monitor while looking clean in video. Poll `mac_desktop_cu display-modes` (macOS) or `WinCU.display_modes()` (Windows) across playback start/pause/quit and assert `display_modeset_count == 0` unless an explicit refresh-matching feature is being tested and cleanly restores the original mode on quit.
2. **Stationary Tooltip Dwell (`>= 1000 ms`):** Fast mouse sweeps miss framework `ToolTip` popups (which open after ~600–800 ms and can drop HDR headroom or break GPU compositing). Always call `hover-dwell --duration-ms 1100` on toolbar/transport/slider controls.
3. **Live Audio Positive-Control Proof:** Never infer working audio from advancing video or silent-tolerant checks. Record live playback output (`capture-audio` on macOS, WASAPI loopback on Windows) and run `analyze-wav --positive-control known-audible.wav` confirming `all_silent == false` and `silent_relative_to_control == false`.
