# Reference Visual & Output Oracles (100% App-Agnostic Playbook)

This reference governs **Phase 0.5 (Reference Oracles)** of `/real-user-audit`: discovering what a *successful* visual or rendered output should look like for **any** application domain, researching concrete ways to generate independent ground-truth references, aligning with the user on the chosen strategy (or taking their own suggestion), locking golden references with SHA-256 provenance, and verifying actual app outputs with perceptual metrics (**CIEDE2000** + **SSIM** + **ROI/ignore-masks** + **3-up diff heatmaps**).

> **Independence Principle:** Never use the target app's own rendering or export code path to generate its own ground-truth reference. A valid reference oracle must come from an independent tool/engine, upstream design/spec artifact, independent mathematical/procedural generator, human-curated golden, or mathematically guaranteed metamorphic relation.

---

## 1. Classify the Target App's Visual & Output Archetypes

After Phase 0 (`Analyze`), classify every capability whose correctness depends on rendered pixels, typography, layout, color, geometry, or media fidelity into one or more generic **Output Archetypes**:

| Output Archetype | Examples of User-Visible / Exported Outputs |
| :--- | :--- |
| **Media / Color / Photo / Shader** | Tone mapping, color-space conversion, HDR↔SDR transforms, exposure/contrast/filter grades, compositing, crops, video/image exports |
| **UI / Design System / Responsive Layout** | Brand color tokens, typography, spacing, Light/Dark themes, responsive desktop/mobile breakpoints, Dynamic Type (`AX5`), component states |
| **Document / PDF / Print / Vector / Chart** | Paginated PDF reports, vector SVG graphics, charts/plots, watermarks, print/bleed layouts, presentation slides |
| **Audio / DSP / Waveform** | Loudness/gain scaling, channel routing, silence detection, filters/EQ, codec export parity |
| **3D / CAD / Map / Geometry** | Camera projections, lighting/shading, CAD mesh renders, map tiles and overlays |
| **Structured Data + Visual Parity** | Filtered/sorted tables or charts whose rendered visualization must match exported CSV/JSON/PDF data |

---

## 2. Step-by-Step Phase 0.5 Workflow

### Step 0.5a · Read-Only Local Discovery + Research
1. Probe the host environment read-only (launches zero apps, installs zero packages):
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py discover-oracles \
     [--workspace /path/to/repo] [--no-scan-apps]
   ```
   This reports:
   - Installed independent CLI renderers/engines (`ffmpeg`, `sips`, `magick`, `inkscape`, `pdftoppm`, `libreoffice`, `sox`, `blender`, `qlmanage`, alternate browsers, etc.).
   - Existing workspace reference assets (`goldens/`, `__snapshots__/`, `design-contract.json`, `tokens.json`, `.fig`, `.icc`, `.ocio`).
   - Installed macOS desktop applications in `/Applications` (when `--no-scan-apps` is omitted) that could serve as independent third-party reference tools.
2. Research (`search_web` + docs + local probe) **2–4 concrete, independent reference-generation options** for each visual capability across the **5 Universal Oracle Strategies**:

| Strategy (`--strategy`) | How It Works | Strengths & Tradeoffs |
| :--- | :--- | :--- |
| **`differential_app`** | Run the exact same input media/data & settings through an independent installed desktop reference app (e.g., an industry-standard NLE/photo/vector/PDF/CAD app or alternate browser) to capture golden frames/exports. | Highest real-world fidelity for complex creative/media domains; may require a brief user-guided export or authorized desktop capture. |
| **`differential_cli`** | Generate golden outputs automatically via an independent installed CLI engine (`ffmpeg`, ColorSync `sips`, Poppler `pdftoppm`, Inkscape, LibreOffice, SoX, headless Chromium/WebKit). | 100% automated, deterministic, scriptable across many permutations. |
| **`design_spec`** | Pull ground-truth expected visuals from upstream design/specification sources (e.g., Figma frame exports, Storybook baselines, ICC/ColorChecker test targets, W3C reference renders). | Ideal for UI craft, brand systems, and spec-driven layouts. |
| **`procedural`** | Write a small standalone script in scratch space (Python/SVG/HTML/math) computing the exact expected visual from documented source rules (e.g., expected RGBA transparency + watermark composite, chart geometry, mathematical test pattern). | Zero external dependencies, exact mathematical ground truth when output geometry/colors are formally defined. |
| **`metamorphic`** | When **no** independent renderer exists (e.g., a novel proprietary creative effect), verify mathematically guaranteed **Metamorphic Relations** (`identity` after round-trip, `must_differ` on visible toggle, `luma_increase`/`luma_decrease` on exposure/theme shift). | Works on 100% of apps with zero external ground-truth renderer; catches silent no-ops, leaks, and wrong-direction transforms. |
| **`user_supplied`** | The user supplies existing golden PNGs/exports or captures key frames in their preferred tool and points the auditor to them. | Best when the owner already holds authoritative reference outputs or licensed tools. |

---

### Step 0.5b · Mandatory User Alignment Gate
Whenever no pre-approved `reference-oracles.json` manifest is already supplied, **present the researched options to the user before generating goldens** (using `ask_question` with your top recommendation first, plus the built-in freeform *"Other"* option so the user can suggest their own reference app or workflow!):

- Name each capability requiring visual ground truth.
- List **2–4 concrete researched options** tailored to what is installed/available, summarizing each option's fidelity, automation level, and runtime.
- Always include:
  - A recommended independent option (or combination, e.g., CLI differential + metamorphic fallback),
  - An explicit invitation for the user to **suggest their own preferred reference tool or supply existing golden files**, and
  - A clean **"Skip visual reference generation (structural + self-differential checks only)"** option.

---

### Step 0.5c · Generate, Visually Sanity-Check & Lock Provenance
Once the user selects a strategy (or provides their own):
1. Execute the approved reference generator strictly inside your scratch directory (never modify target repos or user project files; if driving a desktop reference app, use scratch copies of inputs).
2. **Visual Sanity Check:** Inspect every generated golden image with `read_file` to confirm it is not blank, cropped wrong, or misconfigured before trusting it as ground truth.
3. Lock each golden reference with its SHA-256 digest and provenance into `reference-oracles.json`:
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py register-oracle \
     --manifest reference-oracles.json \
     --id "export-transparent-watermark" \
     --capability "RGBA transparency + watermark composition" \
     --strategy procedural \
     --file reference-oracles/export-transparent-watermark.png \
     --provenance "Generated via independent scratch SVG/PNG compositor from documented 64x64 spec" \
     --preset color_critical \
     --roi "0,0,1,1"
   ```
4. Attach `visual_oracle` / `expected_visual_oracle` entries inside `interaction-inventory.json` (on controls, `combination_rules`, or `export_channels`) before running `generate-matrix`.

---

## 3. Perceptual Verification & Named Tolerance Presets (`verify-visual` / `verify-metamorphic`)

Naive byte-for-byte pixel equality breaks on minor anti-aliasing, font hinting, or GPU rounding. `visual_oracles.py` evaluates human-perceptual fidelity using **exact CIEDE2000 ($\Delta E_{00}$)** and **windowed $8 \times 8$ SSIM**, with ROI cropping and ignore-zone masking:

| Preset (`--preset`) | `max_mean_delta_e` | `max_p99_delta_e` | `min_ssim` | `max_pct_above_jnd` ($\Delta E_{00} > 2$) | Best For |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`color_critical`** | `1.5` | `5.0` | `0.97` | `5.0%` | Color pipelines, video/photo rendering, tone/grade fidelity |
| **`document_render`** | `2.5` | `10.0` | `0.95` | `8.0%` | PDF pages, SVG/vector renders, charts, print exports |
| **`ui_layout`** | `3.5` | `15.0` | `0.92` | `12.0%` | Cross-engine Web/Mobile UI, Figma mockups, responsive layouts |
| **`metamorphic_identity`** | `1.0` | `3.0` | `0.99` | `1.0%` | Round-trip reversibility (`A=ON → B=ON → A=OFF`), invariance |
| **`hdr_pq`** *(v2.0)* | `3.0 ΔEITP` | `6.0 p95` | `corr ≥ 0.85` | `clip ≤ 0.1%` | HDR10 PQ / FP16 `.rgba16f` EDR color pipelines (ITU-R BT.2124 ICtCp) |

### HDR PQ `ΔEITP`, FP16 `.rgba16f` & Anti-False-Pass Controls (v2.0)
Pass `--preset hdr_pq` (or `.rgba16f` inputs / `--black-control` / `--gray-control` / `--dark-detail` / `--opposite-reference`) to `verify-visual`:
- **16-bit PNG & FP16 `.rgba16f`:** Decodes 16-bit PNGs and IEEE-754 half-float `.rgba16f` linear captures directly without 8-bit quantization, rejecting `motionOnly: true` bursts for color scoring.
- **Anti-Occlusion Correlation Gate:** Forces `Inconclusive` if structural log-luma correlation drops below `0.85` (wrong frame, crop error, or UI overlay covering the viewport).
- **Black / Gray / Dark-Detail / Opposite-Target Controls:** `--black-control` rejects lifted blacks or stale bright objects `> 0.1` nits at full resolution; `--gray-control` rejects stale detail/tint `> 8%`; `--dark-detail` checks near-black relative brightness `<= 10%`; `--opposite-reference` detects SDR/HDR mislabeling when actual pixels sit `> 2x` closer to the opposite target.

All preset thresholds can be overridden per check (`--max-mean-delta-e`, `--max-p99-delta-e`, `--min-ssim`, `--max-pct-above-jnd`).

### Running Perceptual Visual Comparison + 3-Up Diff Heatmap
```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-visual \
  --reference reference-oracles/ref.png \
  --actual runs/actual.png \
  --preset color_critical \
  --roi "0.05,0.10,0.90,0.80" \
  --ignore-box "0.82,0.02,0.16,0.06" \
  --normalize-srgb \
  --diff-out runs/diff-3up.png
```
- Pass `--normalize-srgb` whenever comparing macOS/iOS Display-P3 screenshots against sRGB renders or exports.
- Pass `--ref-frame-time-s` / `--actual-frame-time-s` when comparing frames inside `.mov`/`.mp4`/`.webm` video files (extracted via local `ffmpeg`).
- Always inspect `diff-3up.png` (`REF` blue border | `ACT PASS/FAIL` green/red border | `DIFF MAP` perceptual heatmap with hatched gray ignore zones) via `read_file` and attach `reference`, `actual`, and `diff-3up.png` to `evidence_paths` in `audit-ledger.jsonl`.

### Running Metamorphic Visual Checks (No External Renderer Needed)
```sh
# 1. Prove toggling an option ON actually changes the rendered visual
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-metamorphic \
  --relation must_differ --before runs/off.png --after runs/on.png --diff-out runs/diff-toggle.png

# 2. Prove turning a toggle ON -> partner ON -> OFF returns cleanly to the baseline visual
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-metamorphic \
  --relation identity --before runs/clean.png --after runs/roundtrip.png --diff-out runs/diff-rt.png

# 3. Prove increasing exposure/brightness or switching Dark -> Light increases perceptual luminance
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-metamorphic \
  --relation luma_increase --before runs/dark.png --after runs/bright.png --diff-out runs/diff-luma.png
```
