---
name: real-user-audit
description: >-
  Cross-platform real-user audit protocol and zero-dependency tooling for testing
  macOS desktop apps, Web apps (desktop & mobile touch), and iOS/iPadOS touch apps
  end-to-end. Systematically analyzes every way a user can interact with the app
  (buttons, toggles, switches, radios, sliders, inputs, menus, shortcuts, gestures,
  imports/exports), synthesizes pairwise and high-risk 3-way control combinations
  with pre-execution expected display and file-export outcomes, executes only real
  user input (macOS CGEvent/AXMenuBar, Web CDP Input.*, iOS XCUITest Touch Bridge),
  verifies visual UI and exported files with deterministic oracles, and records a
  tamper-evident SHA-256 hash-chained ledger with blind independent verification.
  Use when auditing real user flows, control interactions, toggle combinations, or
  display and file-export behavior across macOS, Web, or iOS. Do not use for
  unit-test-only code reviews.
---

# Cross-Platform Real-User Audit (`real-user-audit`)

App-agnostic protocol and zero-external-dependency tooling for auditing **macOS desktop**, **Web (desktop & mobile touch)**, and **iOS / iPadOS touch** applications exactly as a real human operates them—including full interaction-surface discovery, combinatorial button/toggle/option testing, and verification of both **displayed UI** and **exported files**.

## Bundled References & Scripts (Load On Demand)

- **Interaction Discovery & Combinatorics:** [references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md](./references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md)
- **Reference Visual & Output Oracles:** [references/REFERENCE-VISUAL-ORACLES.md](./references/REFERENCE-VISUAL-ORACLES.md)
- **Export File Oracles:** [references/EXPORT-FILE-ORACLES.md](./references/EXPORT-FILE-ORACLES.md)
- **macOS Desktop Playbook:** [references/PLATFORM-MACOS.md](./references/PLATFORM-MACOS.md)
- **Web (Desktop & Mobile Touch) Playbook:** [references/PLATFORM-WEB.md](./references/PLATFORM-WEB.md)
- **iOS / iPadOS Touch Playbook:** [references/PLATFORM-IOS.md](./references/PLATFORM-IOS.md)
- **Unified CLI & Engines:** [scripts/real_user_audit.py](./scripts/real_user_audit.py), [scripts/audit_core.py](./scripts/audit_core.py), [scripts/interaction_matrix.py](./scripts/interaction_matrix.py), [scripts/export_oracles.py](./scripts/export_oracles.py), [scripts/visual_oracles.py](./scripts/visual_oracles.py)
- **Platform Drivers:** macOS ([scripts/mac_desktop_cu.swift](./scripts/mac_desktop_cu.swift), [scripts/desktop_cu.py](./scripts/desktop_cu.py)), Web ([scripts/web_cu.mjs](./scripts/web_cu.mjs), [scripts/web_cu.py](./scripts/web_cu.py)), iOS ([scripts/ios_cu.py](./scripts/ios_cu.py), [scripts/ios_touch_bridge/](./scripts/ios_touch_bridge/))

---

## Core 6-Phase Protocol: Analyze → Model → Observe → Act → Verify → Record

Every audit MUST run all six phases in order and store artifacts in a scratch directory (never inside the target repository).

### Phase 0 · Analyze (Full Interaction Surface Inventory)
1. **Detect Platform & Run Read-Only Preflight:**
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py preflight --platform <macos|web|ios|all>
   ```
   Verify permissions/toolchain before touching the app (macOS Accessibility & Screen Recording TCC; Web Node 24 + Chrome/Chromium; iOS `xcodebuild` + explicit Simulator UDID).
2. **Dual-Source Interaction Discovery** (see [INTERACTION-ANALYSIS-AND-COMBINATORICS.md](./references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md)):
   - **Static Source Analysis (when source is available):** Scan screens/routes/windows/menus/toolbars/event handlers/stores/export pipelines to extract every interactive control, discrete or boundary input domain, enablement/visibility guards, mutual exclusions, and **Source-Rule** expected outcomes for both display and file exports.
   - **Live UI Tree + Visual Crawl (always; primary source for black-box apps):** Visit every reachable window/route/tab/menu/sheet/popover, capture full-res PNG + live UI tree (`mac_desktop_cu snapshot`, `web_cu.mjs snapshot`, or `ios_cu.py snapshot_ax`), and inspect PNGs via `read_file` to catch custom canvas/icon controls invisible to static scans.
3. **Emit, Validate & Mechanically Audit `interaction-inventory.json`:** Record every surface, control (`button`, `toggle`, `checkbox`, `radio`, `segmented`, `dropdown`, `slider`, `stepper`, `text_input`, `file_picker`, `menu_item`, `shortcut`, `gesture`, `drag_drop`, `deep_link`, `export_trigger`, `mode`), `constraints[]`, `combination_rules[]`, and `export_channels[]`. Continuous controls (`slider`, `stepper`, `text_input`) auto-expand to standard boundary suites if `values` is omitted. Then run the **mechanical live-tree completeness gate** against every crawled UI snapshot & macOS `menu --list` dump so zero visible controls or menus are silently missed:
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py validate-inventory interaction-inventory.json
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py audit-inventory-coverage \
     --inventory interaction-inventory.json --snapshot crawl-main.json --snapshot crawl-modal.json [--menu mac-menus.json]
   ```

### Phase 0.5 · Reference Visual & Output Oracles (Research → User Alignment → Golden Generation)
Whenever correctness depends on rendered visual fidelity (color, media, layout, typography, PDF/vector, charts, 3D, or visual exports) and no pre-approved `reference-oracles.json` exists yet (see [REFERENCE-VISUAL-ORACLES.md](./references/REFERENCE-VISUAL-ORACLES.md)):
1. **Discover & Research Independent Candidate Oracles:** Run read-only local discovery (`discover-oracles`) plus targeted research to identify **2–4 concrete, independent ways** to generate ground-truth visual outputs across the 5 universal oracle strategies (`differential_app`, `differential_cli`, `design_spec`, `procedural`, `metamorphic`, `user_supplied`)—never reusing the target app's own code path as its own oracle:
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py discover-oracles [--workspace /path/to/repo]
   ```
2. **Collaboratively Align With the User:** Present the researched options for each key visual capability (explaining fidelity, automation level, and effort) via `ask_question`, explicitly asking whether the user wants to use one of the proposed options, **suggest their own preferred reference app/method or supply golden files**, or skip visual reference generation.
3. **Generate, Visually Inspect & Lock Goldens:** Execute the user-approved strategy in scratch space, visually sanity-check every generated golden via `read_file`, lock its SHA-256 digest & provenance via `register-oracle`, and attach `visual_oracle` specs into `interaction-inventory.json` before Phase 1:
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py register-oracle \
     --manifest reference-oracles.json --id "<id>" --capability "<capability>" \
     --strategy <differential_app|differential_cli|design_spec|procedural|metamorphic|user_supplied> \
     --file reference-oracles/<id>.png --provenance "<how generated>" --preset color_critical
   ```

### Phase 1 · Model (Combinatorial Matrix & Pre-Execution Expected Outcomes)
Never improvise expected outcomes *after* looking at a screenshot or download. Synthesize and commit the full test matrix **before** Phase 2:

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py generate-matrix \
  --inventory interaction-inventory.json \
  --out-json expected-outcomes-matrix.json \
  --out-md expected-outcomes-matrix.md \
  --mode exhaustive   # smoke | standard | exhaustive | full
```

- **`smoke`**: Primary baseline + 100% single controls + critical export paths.
- **`standard`**: 100% single-control coverage + **100% valid pairwise (`t=2`) covering array** per interacting feature cluster + high-risk `t=3` + all-cluster global-mode pairwise sweep (Light/Dark, Desktop/Mobile, Portrait/Landscape, `AX5`) + **conflict/mutual-exclusion guard cases** (`excludes`/`disabled_when`/`hidden_when`) + **reversibility for every boolean toggle** (`A=ON → partner=ON → A=OFF`) + differential export pairs.
- **`exhaustive` (recommended for deep audits)**: Automatically enumerates **100% of ALL valid Cartesian combinations** (`full_cartesian`) for every cluster whose valid state space is ≤ 64 (`--full-threshold`), uses `t=3` + `t=2` covering arrays for larger clusters, and adds all-pair **order-independence** (`A→B` == `B→A`), **mode-switch round-trips**, **Undo/Redo round-trips**, rapid double-trigger re-entrancy, and all-cluster global-mode crossing.
- **`full`**: Enumerates **100% of ALL valid Cartesian combinations** per cluster up to `--full-threshold` (default `512`), falling back to `t=3` + `t=2` only when a single cluster exceeds the safety cap, with exact per-cluster counts recorded in `summary.cluster_state_space_audit`.
- **Ambiguity Policy:** On source-backed / clear UI contracts, proceed directly while tagging any uncertain rows `oracle_basis: "Inferred"`. If `summary.recommend_user_confirmation` is `true` (>25% `Inferred` cases or destructive actions present) or the user asks to confirm, pause and present `expected-outcomes-matrix.md` before executing.

### Phase 2 · Observe (Baseline Capture)
Before each check/combination case:
1. Snapshot full-resolution visual state + live UI tree (AX / DOM+ARIA / XCUI) and inspect the screenshot via `read_file` before deciding targets.
2. If the case exercises an export channel, record a pre-export directory snapshot (`export_oracles.snapshot_directory`, Web `list_downloads()`, or iOS `snapshot_app_exports()`).

### Phase 3 · Act (Real User Input Only)
Drive the target app **exclusively** through real platform input mechanisms:

| Platform | Required Lock / Isolation | Real User Input Driver |
| :--- | :--- | :--- |
| **macOS Desktop** | `DesktopHidLock` (`~/.cache/master-qa-loop/locks/desktop-hid.lock`) + `--expect-pid` | `mac_desktop_cu` (`CGEvent` click/move/drag/scroll/key/type, `AXMenuBar`, LaunchServices `open-with`) |
| **Web (Desktop & Mobile Touch)** | Isolated `os.tmpdir()/rua-chrome-profile-*` + POSIX process group (`detached: true`) | `web_cu.mjs` / `WebCU` (CDP `Input.dispatchMouseEvent`, `dispatchKeyEvent`, `dispatchTouchEvent`; or Antigravity `browser` subagent for user-authenticated sessions) |
| **iOS / iPadOS Touch** | Explicit canonical Simulator UDID (never `"booted"`) + `IosSimulatorLock` | `IosCU` + zero-modification `ios_touch_bridge` XCUITest (`tap`, `double_tap`, `long_press`, `rapid_tap`, `swipe`, `adjust_slider`, `pinch`, `rotate_gesture`, `type_text`, `set_orientation`) |

### Phase 4 · Verify (Displayed UI + Export File Oracles + Runtime Signals)
1. **Displayed UI Verification:** Capture post-action full-res PNG + UI tree, inspect PNG via `read_file`, and compute `diff_ui_trees(before_tree, after_tree)` to confirm expected control states, disabled/hidden guards, focus changes, layout integrity (`>=44pt/px` mobile targets, zero horizontal overflow, zero keyboard occlusion), and preview updates.
2. **Export File Verification** (see [EXPORT-FILE-ORACLES.md](./references/EXPORT-FILE-ORACLES.md)):
   - Detect newly created/modified exported files (macOS output dir, Web `wait_download()`, iOS `detect_exported_files()`).
   - Run deterministic format, structure, alpha/transparency, PDF/CSV/JSON/SVG/ZIP/media assertions AND differential comparison against the baseline export:
     ```sh
     python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-export exported.png \
       --expect-json case-expect.json --compare-baseline baseline.png
     ```
   - Inspect visual exports (PNG/JPEG/PDF pages) via `read_file` to confirm **preview-to-export parity**.
3. **Perceptual Reference Visual & Metamorphic Verification** (when cases carry `expected_visual_oracle`):
   - Run `verify-visual` (CIEDE2000 $\Delta E_{00}$ + windowed SSIM + ROI/ignore-box masking + Display-P3→sRGB normalization + 3-up `REF | ACT | DIFF HEATMAP` PNG) or `verify-metamorphic` (`identity`, `must_differ`, `luma_increase`, `luma_decrease`):
     ```sh
     python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-visual \
       --reference reference-oracles/ref.png --actual actual.png --preset color_critical \
       [--roi x,y,w,h] [--ignore-box x,y,w,h] [--normalize-srgb] --diff-out diff-3up.png
     ```
   - Inspect `diff-3up.png` via `read_file` and attach reference, actual, and `diff-3up.png` in `evidence_paths`.
4. **Audio, Memory & Crash/Error Signals:**
   - macOS: `capture-audio` + `analyze_wav_audio(..., positive_control_wav=...)`, `check_watchdog_sentinel`, and `harvest-crashes` (`.ips`, kernel `memorystatus`, `launchd` signal exits).
   - Web: `web.signals()` (zero `console.error`, uncaught `page_errors`, `http_errors >= 400`, unexpected JS dialogs, target crashes, CLS/LoAF/heap metrics).
   - iOS: `ios.harvest_crashes(...)` (`JetsamEvent*.ips`, `.ips` crash reports) and SpringBoard unexpected alert checks.

### Phase 5 · Record & Blind Independent Verification
1. Append every check to a SHA-256 hash-chained JSONL ledger via `audit_core.append_ledger_record(...)` including `case_id`, `platform`, `combination`, `expected_display`, `expected_export`, `status`, `diagnosis_basis`, and `evidence_paths` (screenshots, tree JSONs, WAVs, crash logs, **and exported files**).
2. Classify every finding using the **5-tier diagnosis taxonomy**:

| Tier | `diagnosis_basis` | When to Use |
| :--- | :--- | :--- |
| 1 | `System record` | OS/runtime telemetry: `.ips` crash/Jetsam report, `kernel` `memorystatus`, `launchd` exit, `codesign`, CDP crash/HTTP status. |
| 2 | `Source rule` | Verified rule in app source, manifest, entitlements, schema, or build config explaining behavior. |
| 3 | `Likely mechanism` | Evidence-backed technical hypothesis when neither a system record nor single source rule proves causality yet. |
| 4 | `Observed behavior` | Reproducible user-visible behavior documented via PNG, UI tree diff, WAV, or export artifact without attributed root cause. |
| 5 | `Measured difference` | Quantitative delta against a declared oracle (export file check, differential export, colorimetry, RMS/peak dBFS, geometry, CLS). |

3. **Verify Ledger Integrity, Execution Completeness & Run Blind Independent Review:**
   ```sh
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-completeness \
     --matrix expected-outcomes-matrix.json --ledger audit-ledger.jsonl
   python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py blind-sample audit-ledger.jsonl --seed 42 --out blind-packet.json
   ```
   `verify-completeness` fails closed (exit `1`) if the SHA-256 ledger chain is invalid, **any** planned case in `expected-outcomes-matrix.json` was skipped, any executed non-blocked export case lacks an `export_oracle` verdict and hashed export file digest, or any executed non-blocked visual-oracle case lacks a `visual_oracle` verdict and hashed visual/diff evidence. Pass `blind_packet` (100% of non-pass checks + seeded 10% random sample of `pass` checks, stripped of auditor verdicts and narratives) to a fresh-context independent reviewer subagent (`Model: "inherit"`) before closing any audit.

---

## Non-Negotiable Safety & Integrity Rules

1. **Zero Permission Bypass:** Never bypass, spoof, or auto-grant macOS TCC permissions (`Accessibility`, `Screen Recording`, `Automation`). If missing, record `blocked` with System Settings guidance and stop.
2. **Zero Private Test Hooks:** Never inject debug backdoors, hidden IPC flags, or DOM `.click()` bypasses into the target app to simulate user input or export behavior.
3. **No Unit-Test Substitution:** Never mark an interactive UI or export check `pass` based on unit tests, service calls, or static inspection alone.
4. **Immutable Signed Artifacts & Keychain:** Never modify signed `.app` bundles, `Info.plist`, `/Applications`, or Keychain items. Compile helpers (`mac_desktop_cu`, `ios_touch_bridge`) strictly under `~/.cache/real-user-audit/`.
5. **Strict Hardware/Session Isolation:**
   - macOS: Hold `DesktopHidLock` (`~/.cache/master-qa-loop/locks/desktop-hid.lock`) + `--expect-pid` before HID actions, and run `watchdog` (warn 10 GiB RSS / 4 GiB swap; hard stop exit `42` at 14 GiB RSS / 8 GiB swap).
   - Web: Always use `web_cu.mjs` zero-orphan lifecycle (`rua-chrome-profile-*` temp profiles, `detached: true` process-group teardown, `PPID === 1` orphan reaper) and confirm zero leftover headless browsers after runs.
   - iOS: Always bind an explicit canonical Simulator UDID (refuse `"booted"`) and hold `IosSimulatorLock`.

---

## Verification Self-Tests

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/test_real_user_audit.py
node ~/.gemini/config/skills/real-user-audit/scripts/test_web_cu.mjs
```
