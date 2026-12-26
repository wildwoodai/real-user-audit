# real-user-audit

> **Methodical, zero-dependency real-user auditing for macOS desktop apps, Web apps (desktop & mobile touch), and iOS/iPadOS touch apps — mapping every clickable/tappable control, synthesizing button/toggle/slider combinations with pre-execution expected outcomes (both displayed UI and exported files), driving only real user input, and enforcing mechanical completeness and tamper-evident ledgers.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero External Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%20stdlib%20%2B%20Swift%205%20%2B%20Node%2024)-brightgreen.svg)](#bundled-zero-dependency-tools)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Web%20(Desktop%20%26%20Mobile%20Touch)%20%7C%20iOS%20Touch-blue.svg)](#platform-drivers)
[![Works With](https://img.shields.io/badge/works%20with-Antigravity%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20Cursor-informational.svg)](#installation)

---

## Why `real-user-audit` Exists

Real software rarely fails on a single happy-path unit test. It fails when a real person opens the actual app, flips two toggles together, drags a slider, switches modes, and clicks **Export**:

- **Missed interaction surfaces:** Hidden sub-menus, conditional toolbars, modal sheets, mobile touch targets (`< 44pt/px`), and keyboard-occluded inputs never get clicked by ad-hoc smoke checks.
- **Combinatorial toggle/button bugs:** Toggle `A` works alone and Toggle `B` works alone, yet `A=ON + B=ON` corrupts the layout, leaves `A`'s side-effects behind when turned back `OFF`, or fails to disable a mutually exclusive option (e.g., `Transparent Background` enabled while `JPEG` is selected).
- **Silent file-export lies:** The in-app preview looks right and the UI shows a green "Exported!" banner, while the actual saved/downloaded file is 0 bytes, has the wrong magic bytes (e.g., JPEG saved as `.png`), loses its alpha transparency channel, ignores active UI filters, or is byte-for-byte identical whether a toggle is `ON` or `OFF`.
- **Missing independent visual ground truth:** Even when an export succeeds and looks plausible, how do you know the rendered colors, layout, typography, or geometry actually match what an authoritative reference engine, design mockup, or mathematical spec says it *should* look like?
- **Hindsight rationalization & skipped checks:** Without committing expected outcomes *before* clicking and mechanically verifying execution completeness, automated audits quietly rationalize broken behavior or skip half the test plan.

**`real-user-audit`** solves this across **macOS Desktop**, **Web (desktop & mobile touch)**, and **iOS/iPadOS Simulator Touch** using a single 6-phase protocol and zero third-party packages.

---

## The 6-Phase Real-User Audit Protocol

```text
  Phase 0 · Analyze (Dual-Source Discovery + Mechanical Inventory Gate)
            Combine static source inspection (when available) + breadth-first live crawl
            of every window, route, tab, menu, sheet, popover, and modal.
            -> Run `audit-inventory-coverage` against live AX/DOM/XCUI trees & macOS
               `menu --list` dumps (exits non-zero if any visible control was missed).
                │
                ▼
  Phase 0.5 · Reference Visual Oracles (Research -> User Alignment -> Golden Generation)
            Run read-only `discover-oracles` + research 2-4 independent candidate ways to
            generate ground-truth visual outputs across 5 app-agnostic strategies
            (independent desktop app, CLI renderer, design/spec artifact, procedural math
            generator, or metamorphic invariants). Present options to the user so they can
            choose one, suggest their own tool/goldens, or skip — then lock SHA-256 goldens
            in `reference-oracles.json`.
                │
                ▼
  Phase 1 · Model (Combinatorial Permutations + Pre-Execution Expected Outcomes)
            Generate `expected-outcomes-matrix.json` & `.md` BEFORE touching the app:
            • 100% single-control & auto-expanded slider/stepper/text boundary coverage
            • 100% FULL valid Cartesian enumeration for small/medium clusters
              (`--mode exhaustive` <= 64, `--mode full` <= 512), with automatic
              100% pairwise (`t=2`) + `t=3` covering-array fallback for huge clusters
            • Conflict & mutual-exclusion guards (`excludes`, `disabled_when`, `hidden_when`)
            • Every-toggle reversibility (`ON -> partner ON -> OFF`), order-independence,
              mode round-trips, Undo/Redo round-trips, rapid double-trigger re-entrancy,
              and all-cluster global-mode sweeps (Light/Dark, Desktop/Mobile, Portrait/Landscape, AX5)
            • Pre-committed `expected_display` AND `expected_export` contracts
                │
                ▼
  Phase 2 · Observe (Baseline Capture)
            Full-res PNG + live UI tree (AX / DOM+ARIA / XCUI) + pre-export directory snapshot.
                │
                ▼
  Phase 3 · Act (Real User Input ONLY — Zero Private Test Hooks)
            • macOS: CGEvent pointer/drag/scroll/keys, AXMenuBar, LaunchServices `open-with`
            • Web:   Chrome CDP `Input.dispatchMouseEvent` / `dispatchKeyEvent` / `dispatchTouchEvent`
            • iOS:   Zero-target-modification XCUITest Touch Bridge (tap, double-tap, long-press,
                     rapid-tap, swipe/drag, slider adjust, pinch, rotate, soft keyboard)
                │
                ▼
  Phase 4 · Verify (Displayed UI + Deterministic Export File Oracles + Signals)
            • Visual PNG inspection + unified UI tree diff (`diff-trees`)
            • Export file verification (`verify-export`): magic bytes, PNG RGBA alpha &
              non-uniformity pixel scan, JPEG dimensions, PDF page count & FlateDecode text,
              CSV headers/row predicates, JSON dotted keys, ZIP CRC, WAV audio/ffprobe media,
              plus differential `baseline vs. toggled` export proof
            • Perceptual visual verification (`verify-visual` / `verify-metamorphic`):
              exact CIEDE2000 (Delta-E 2000) + windowed 8x8 SSIM + ROI/ignore-box masking
              + Display-P3->sRGB normalization + 3-up `REF | ACT | DIFF HEATMAP` PNG
            • Runtime signals: macOS `.ips`/kernel `memorystatus`/`launchd` crashes + RAM/swap
              circuit breaker; Web `console.error`/uncaught exceptions/HTTP 4xx-5xx/dialogs/CLS;
              iOS `JetsamEvent*.ips`/SpringBoard alerts/`<44pt`/keyboard occlusion
                │
                ▼
  Phase 5 · Record, Completeness Gate & Blind Independent Verification
            • Append every check + SHA-256 evidence digests (screenshots, trees, exports, logs)
              to an append-only SHA-256 hash-chained JSONL ledger using the 5-tier diagnosis taxonomy
            • Run `verify-completeness` (fails closed if any planned case was skipped, any
              export case lacks file evidence, or the ledger hash chain was tampered with)
            • Generate a zero-rationale `blind-sample` packet (100% non-pass + seeded 10% pass)
              for a fresh-context blind independent reviewer
```

---

## Coverage Modes

| Mode | Permutation Strategy | Best For |
| :--- | :--- | :--- |
| **`smoke`** | Default baseline + 100% single controls + critical export paths | Fast sanity verification |
| **`standard`** | 100% single controls + **100% valid pairwise (`t=2`)** per cluster + `t=3` on high-risk clusters + conflict guards + every-toggle reversibility + all-cluster global modes | Everyday feature & PR audits |
| **`exhaustive`** | **100% FULL valid Cartesian enumeration** for every cluster with ≤ 64 valid combinations (`--full-threshold`), `t=3` + `t=2` for larger clusters + all-pair order independence, mode round-trips, Undo/Redo, rapid-trigger re-entrancy | Deep pre-release audits |
| **`full`** | **100% FULL valid Cartesian enumeration** per cluster up to `--full-threshold` (default `512`), falling back to `t=3` + `t=2` only if a cluster exceeds the safety cap | Maximum permutation exhaustiveness |

---

## Bundled Zero-Dependency Tools

Every tool runs on standard system runtimes—zero `pip install`, zero `npm install`, zero modifications to target app source code:

| Component | Runtime | Purpose |
| :--- | :--- | :--- |
| [`scripts/real_user_audit.py`](scripts/real_user_audit.py) | Python 3.11+ stdlib | Unified CLI (`preflight`, `validate-inventory`, `audit-inventory-coverage`, `discover-oracles`, `register-oracle`, `verify-oracle-manifest`, `generate-matrix`, `verify-export`, `verify-visual`, `verify-metamorphic`, `diff-trees`, `analyze-wav`, `eval-memory`, `verify-ledger`, `verify-completeness`, `blind-sample`) |
| [`scripts/visual_oracles.py`](scripts/visual_oracles.py) | Python 3.11+ stdlib (+ optional `sips`/`ffmpeg`) | Pure-Python PNG codec, exact CIEDE2000 & windowed SSIM, ROI & ignore-box masking, 3-up `REF \| ACT \| DIFF HEATMAP` PNG renderer, metamorphic visual relations, read-only local oracle discovery, and SHA-256 locked reference manifests |
| [`scripts/interaction_matrix.py`](scripts/interaction_matrix.py) | Python 3.11+ stdlib | Inventory validator, automatic continuous-control boundary expansion, live-tree/menu completeness auditor, full-Cartesian & greedy `t=2`/`t=3` covering-array engine, sequence generator, and compositional display+export oracle resolver |
| [`scripts/export_oracles.py`](scripts/export_oracles.py) | Python 3.11+ stdlib (+ optional `ffprobe`) | Magic-byte verifier, pure-Python PNG (`IHDR` + `zlib` scanline transparency/uniformity), JPEG SOF, PDF (`%PDF`/`%%EOF`/pages/`FlateDecode` text), CSV predicates, JSON dotted keys, ZIP CRC, WAV/media, and differential export comparison |
| [`scripts/audit_core.py`](scripts/audit_core.py) | Python 3.11+ stdlib | 5-tier diagnosis taxonomy, SHA-256 hash-chained JSONL ledger, execution completeness gate, zero-rationale blind-review sampler, unified macOS/Web/iOS tree differ, WAV analyzer, memory guard, crash parser |
| [`scripts/mac_desktop_cu.swift`](scripts/mac_desktop_cu.swift) & [`desktop_cu.py`](scripts/desktop_cu.py) | macOS Swift 5 + Python 3.11+ | Native ScreenCaptureKit PNG/audio capture, live `AXUIElement` trees + numbered overlays, real `CGEvent` pointer/drag/scroll/keys, `AXMenuBar` traversal, `open-with`, single-seat `DesktopHidLock`, RAM/swap watchdog (exit `42`), `.ips`/`memorystatus`/`launchd` crash harvesting |
| [`scripts/web_cu.mjs`](scripts/web_cu.mjs) & [`web_cu.py`](scripts/web_cu.py) | Node 24 built-in WebSocket + Python 3.11+ | Zero-dep Chrome CDP driver with real `Input.dispatch*` (desktop pointer + mobile touch emulation), Shadow-DOM-aware DOM+ARIA snapshots + numbered overlays, `Browser.setDownloadBehavior` file-export capture, console/pageerror/HTTP/CLS signals, and strict zero-orphan POSIX process-group cleanup |
| [`scripts/ios_cu.py`](scripts/ios_cu.py) & [`scripts/ios_touch_bridge/`](scripts/ios_touch_bridge/) | Xcode + Python 3.11+ | Explicit-UDID iOS/iPadOS Simulator driver with per-UDID flock locking, lazily compiled zero-target-modification XCUITest Touch Bridge, `<44pt`/keyboard-occlusion/SpringBoard inspection, `simctl get_app_container` export detection, `SIGINT`-finalized `recordVideo`, and `.ips`/Jetsam crash harvesting |

### Platform Drivers & Playbooks
- **Protocol Entrypoint:** [`SKILL.md`](SKILL.md)
- **Interaction Discovery & Combinatorics:** [`references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md`](references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md)
- **Reference Visual & Output Oracles:** [`references/REFERENCE-VISUAL-ORACLES.md`](references/REFERENCE-VISUAL-ORACLES.md)
- **Export File Oracles:** [`references/EXPORT-FILE-ORACLES.md`](references/EXPORT-FILE-ORACLES.md)
- **macOS Desktop:** [`references/PLATFORM-MACOS.md`](references/PLATFORM-MACOS.md)
- **Web (Desktop & Mobile Touch):** [`references/PLATFORM-WEB.md`](references/PLATFORM-WEB.md)
- **iOS / iPadOS Touch:** [`references/PLATFORM-IOS.md`](references/PLATFORM-IOS.md)

---

## Safety & Integrity Guarantees

1. **Zero Permission Bypass:** Never spoofs or bypasses macOS TCC (`Accessibility`, `Screen Recording`, `Automation`). Missing permissions fail cleanly as `blocked`.
2. **Zero Private Test Hooks:** Never injects debug backdoors, hidden IPC commands, or DOM `.click()` shortcuts into target apps.
3. **Immutable Signed Artifacts:** Never modifies signed `.app` bundles, `Info.plist`, or Keychain items; helper binaries compile outside repositories into `~/.cache/real-user-audit/`.
4. **Hardware & Process Isolation:**
   - macOS uses an exclusive `DesktopHidLock` + `--expect-pid` focus guard + RAM/swap watchdog circuit breaker.
   - Web uses isolated temp profiles (`rua-chrome-profile-*`), POSIX process-group (`detached: true`) teardown on exit/signals, and a scoped `PPID === 1` orphan reaper that never touches the user's real browser.
   - iOS strictly rejects the fragile `"booted"` alias, requires an explicit canonical Simulator UUID, and holds a per-UDID lock.

---

## Installation

### Google Antigravity (Global Skill)
```bash
git clone https://github.com/wildwoodai/real-user-audit.git ~/.gemini/config/skills/real-user-audit
```
Then invoke `/real-user-audit` in chat against any macOS `.app`, Web URL, or iOS Simulator app.

### Claude Code / Codex / Cursor / Generic Agent Skills
Clone into your agent's skills directory (for example `~/.claude/skills/real-user-audit` or `.agents/skills/real-user-audit`).

---

## Quick CLI Usage & Self-Tests

```bash
SKILL_DIR="$HOME/.gemini/config/skills/real-user-audit"

# 1. Read-only preflight across macOS, Web, and iOS Simulator toolchains
python3 "$SKILL_DIR/scripts/real_user_audit.py" preflight --platform all

# 2. Mechanically audit live snapshots & menus against interaction-inventory.json
python3 "$SKILL_DIR/scripts/real_user_audit.py" audit-inventory-coverage \
  --inventory interaction-inventory.json \
  --snapshot crawl-main.json --menu mac-menus.json

# 3. Synthesize pre-execution combinatorial matrix (display + export expected outcomes)
python3 "$SKILL_DIR/scripts/real_user_audit.py" generate-matrix \
  --inventory interaction-inventory.json \
  --out-json expected-outcomes-matrix.json \
  --out-md expected-outcomes-matrix.md \
  --mode exhaustive

# 4. Verify an exported file + prove it differs from the untoggled baseline export
python3 "$SKILL_DIR/scripts/real_user_audit.py" verify-export export-transparent.png \
  --expect-json '{"format":"png","width":1200,"height":800,"has_alpha":true,"expect_transparent_pixels":true,"expect_non_uniform":true}' \
  --compare-baseline export-opaque.png

# 4b. Discover local reference tools & run perceptual visual comparison with 3-up diff heatmap
python3 "$SKILL_DIR/scripts/real_user_audit.py" discover-oracles --workspace .
python3 "$SKILL_DIR/scripts/real_user_audit.py" verify-visual \
  --reference reference-oracles/expected.png --actual runs/actual.png \
  --preset color_critical --ignore-box "0.82,0.02,0.16,0.06" --diff-out runs/diff-3up.png

# 5. Enforce 100% execution completeness & ledger integrity before blind review
python3 "$SKILL_DIR/scripts/real_user_audit.py" verify-completeness \
  --matrix expected-outcomes-matrix.json --ledger audit-ledger.jsonl
python3 "$SKILL_DIR/scripts/real_user_audit.py" blind-sample audit-ledger.jsonl --seed 42 --out blind-packet.json
```

### Run the Built-In Automated Verification Suites
All tests execute strictly in temporary directories with zero physical macOS HID events, zero user GUI launches, and zero leftover headless browser processes:

```bash
# Unified Python unit + read-only macOS/iOS + live local Web CDP + Xcode touch-bridge build suite
python3 -W error::ResourceWarning "$SKILL_DIR/scripts/test_real_user_audit.py"

# Standalone Node 24 Web CDP, mobile touch & zero-orphan hygiene suite
node "$SKILL_DIR/scripts/test_web_cu.mjs"
```

---

## License

MIT — see [LICENSE](LICENSE).
