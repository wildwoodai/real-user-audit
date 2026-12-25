# Export File Oracles & Preview-to-Export Parity

Many of the costliest real-world bugs hide inside file exports: the UI preview looks right, clicking Export shows a green checkmark, yet the saved file is 0 bytes, wrong format, missing transparency, missing filter/watermark changes, or silently identical regardless of toggles.

---

## 1. Locating Exported Files by Platform

| Platform | Pre-Export Baseline | Post-Export Capture |
| :--- | :--- | :--- |
| **macOS Desktop** | `export_oracles.snapshot_directory(out_dir)` before Save/Export | `export_oracles.diff_directory_snapshots(before, after)` on target output folder (or Desktop/Downloads) |
| **Web** | `known = [f["filename"] for f in web.list_downloads()["files"]]` | `web.wait_download(known_files=known, timeout_ms=15000)` (waits until `.crdownload` finalizes) |
| **iOS Simulator** | `before = ios.snapshot_app_exports(bundle_id)` (`simctl get_app_container ... data`) | `ios.detect_exported_files(before, bundle_id)` across `Documents/` & `tmp/` (plus inspect Share Sheet / `UIActivityViewController` if sharing) |

---

## 2. Deterministic Format Checks (`export_oracles.py`)

Run `real_user_audit.py verify-export` on every exported file:

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-export /path/to/output.png \
  --expect-json '{"format":"png","width":1200,"height":800,"has_alpha":true,"expect_transparent_pixels":true,"expect_non_uniform":true}' \
  --compare-baseline /path/to/baseline-opaque.png
```

### Supported Assertion Keys (`--expect-json`)
- **Universal:** `format` (`png`, `jpeg`, `gif`, `webp`, `heic`, `pdf`, `zip`, `mp4`, `mov`, `wav`, `svg`, `html`, `json`, `csv`, `text`), `min_bytes`, `allow_empty` (default `false`), `require_extension_match` (default `true`).
- **PNG / JPEG / Media Dimensions:** `width`, `height`, `min_width`, `min_height`.
- **PNG Transparency & Visual Sanity (pure-Python `IHDR` + `zlib` scanline decoder):**
  - `has_alpha`: `true` / `false` (checks color type 4/6 or `tRNS`).
  - `expect_transparent_pixels`: `true` proves actual pixels have `alpha < 255` (verifying a "Transparent Background" toggle truly exported transparency!); `false` proves opaque output.
  - `expect_non_uniform`: `true` catches solid blank/white/black failed renders!
- **PDF:** `min_pages`, `page_count`, `required_substrings`, `forbidden_substrings` (scans raw + `FlateDecode` PDF streams + enforces `%PDF-` header and `%%EOF` trailer).
- **CSV / TSV:** `required_columns`, `row_count`, `min_rows`, `max_rows`, `row_predicates` (e.g., `{"status": "active"}` proves every exported row honors the active UI filter toggle!), `required_substrings`, `forbidden_substrings`.
- **JSON:** `required_keys` (supports dotted paths like `"meta.watermark"`), `key_equals` (e.g., `{"meta.watermark": true}`), `required_substrings`, `forbidden_substrings`.
- **SVG / HTML / Text / Markdown / XML:** `required_substrings`, `forbidden_substrings`.
- **ZIP / OOXML (`.docx`, `.xlsx`, `.pptx`):** automatic CRC check (`zipfile.testzip() == None`) + `required_members`.
- **WAV Audio:** `expect_non_silent: true` + optional `--positive-control-wav` (uses RMS/peak dBFS comparison).
- **MP4 / MOV / HEIC:** automatic `ffprobe` stream/codec/dimension/duration/color-transfer metadata when `ffprobe` is installed.

---

## 3. Differential Export Proof & Preview-to-Export Parity

1. **Differential Export Proof (`--compare-baseline`):**
   - For every toggle/option that claims to alter the exported file (e.g., `Include Watermark`, `Transparent Background`, `Filter: Active Only`, `Include Header Row`, `Quality: Low vs High`), compare the toggled export against the baseline export via `compare_exports(baseline, variant, expect_different=True)`.
   - If `identical == True`, the toggle is a **silent no-op on export** — record `fail` with `diagnosis_basis: "Measured difference"`.
   - Conversely, when testing **Toggle Reversibility** (`A=ON → B=ON → A=OFF`), compare against the clean `(A=OFF, B=ON)` export using `--expect-identical` (or identical semantic fields when timestamps vary).
2. **Preview-to-Export Visual Parity:**
   - For visual formats (PNG, JPEG, WebP, SVG rendered, or video keyframe), open both the **in-app preview screenshot** and the **exported file** with `read_file` to verify layout, text/watermark legibility, crop/aspect ratio, and color match.
3. **Ledger Inclusion:**
   - Always pass exported file paths in `evidence_paths` to `append_ledger_record(...)` so their SHA-256 digests are locked into the hash chain for blind independent verification.
