# real-user-audit (v2.0)

> **Comprehensive, zero-dependency 12-stage real-user auditing across macOS Desktop, Windows Desktop, Web (desktop & mobile touch), and iOS/iPadOS Touch — automatically harvesting source & OS extension controls, running dual-persona workflows, stateful random walks with delta-debugging minimization, timed rapid-input stress bursts, 60–120 fps temporal/frame-identity/edge-strip motion checks, SDR CIEDE2000 & HDR PQ ΔEITP visual oracles, deep export/interop/redaction validation, disposable fault drills, soak trending, paired build comparison, and searchable offline HTML/CSV reports behind a frozen SHA-256 contract.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero External Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%20stdlib%20%2B%20Swift%205%20%2B%20Node%2024)-brightgreen.svg)](#bundled-zero-dependency-tools)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Web%20%7C%20iOS%20Touch-blue.svg)](#platform-drivers)

---

## Why `real-user-audit` v2.0 Exists

Shallow smoke tests and static end-state screenshots routinely miss high-severity defects that real users hit in minutes:

- **Hidden controls & modal traps:** Unvisited menus, dynamic flyouts, reassigned keyboard shortcuts that still fire original actions, scroll wheels mutating unfocused dropdowns, narrow-window clipping, and modals wiping live accessibility trees.
- **Impatient-user & persistence bugs:** Repeating a safe action deleting prior edits, cancelling an export leaving buttons stuck disabled, saving without typing a file extension failing silently, or reopening a saved project dropping per-item state.
- **Cross-workspace races & mid-flight commits:** Seeded multi-screen transitions leaking stale previews/grades across files, or rapid actions committing an unseen future target while an older frame remains on screen.
- **1-frame flashes, backward pauses & dual-aspect overlap:** Transitions flashing blank/prior frames, Pause settling behind the picture visible at keypress, or wider outgoing images ghosting behind narrower incoming images along outer viewport strips.
- **Silent file-swap corruption & third-party interop failures:** Replacing a queued file at the same path with equal size and mtime silently exporting the wrong take, or exports passing progress bars yet failing in Apple ImageIO / QuickTime / XML validators or decoding completely gray/corrupted mid-stream.
- **OS-extension & stale-install misattribution:** OS preview/thumbnail extensions returning broken framing or crediting an older installed app copy instead of the candidate build.

**`real-user-audit` v2.0** systematically exposes every one of these bug classes across **macOS, Windows, Web, and iOS** using one stdlib-only engine.

---

## The 12-Stage Protocol

| Stage | Focus | Key Automated Tooling |
| :---: | :--- | :--- |
| **0** | Setup, Build Identity & Pre-Launch Routing | `preflight`, `inspect-extensions`, `campaign-draft`, `campaign-freeze` |
| **1** | Core Fidelity, SDR CIEDE2000 & HDR PQ `ΔEITP` | `discover-oracles`, `register-oracle`, `verify-visual` (16-bit PNG, FP16 `.rgba16f`, black/gray/opposite controls), `verify-metamorphic` |
| **2** | Exhaustive Controls, Menus, Shortcuts, AX & OS Extensions | `harvest-sources`, `audit-inventory-coverage`, `audit-ax-retention`, `campaign-extra` |
| **3** | Motion, Transitions, Barcoded Frame Identity & Live Audio | `make-motion-fixture`, `scan-motion` (7 glitch classes incl. `EDGE_STRIP_OVERLAP`), `display-modes`, `analyze-wav` |
| **4** | Combinatorial Matrix & Stateful Random Walks (`RAND-*`) | `generate-matrix --include-personas`, seeded 25-step state-machine walks, `campaign-minimize` delta-debugger |
| **5** | Timed Rapid-Input & Async Race Bursts (`FAST-*`) | 10× & 30× timed bursts (`delivered == N`, `elapsed_seconds > 0`), mid-flight async commit race check |
| **6** | Dual-Persona Customer Workflows, Isolation & Redaction (`JOB-*`) | Impatient Beginner + Demanding Pro suites, same-basename isolation, `scan-redaction` |
| **7** | Output Integrity, Full Decode, Interop & Round-Trip (`X-*`) | `verify-export --full-decode --check-os-interop` (16-bit PNG `cICP`, OpenEXR, XML/FCPXML, PTS cadence, Apple ImageIO/AVFoundation `probe-media`) |
| **8** | Adversarial Fault Injection & Recovery (`FAULT-01..12`) | `fault-swap` (matched size & mtime), `fault-gauntlet` (NFC/NFD, long paths, read-only, corrupt), `fault-quota` (scratch DMG), 3-attempt crash protocol |
| **9** | Endurance Soak & Resource Trending (`SOAK`) | `trials-sample`, `trials-trend`, platform `watchdog` (exit `42` circuit breaker) |
| **10** | Cross-Release History & Paired Build Comparison (`REG-*`) | `trials-archive`, `--history`, `--retest-from`, `trials-compare` |
| **11** | Fresh-Context Blind Independent Verification (`REVIEW`) | `blind-sample`, canonical sample `revision` with automatic expiration on post-review edits, `campaign-report` (`Review.html`, `AUDIT-SUMMARY.md`, `FINDINGS.md`, CSVs) |

---

## Bundled Zero-Dependency Tools

| Module | Runtime | Role |
| :--- | :--- | :--- |
| `scripts/real_user_audit.py` | Python 3.11+ stdlib | Unified CLI for all 12 stages and all 4 platforms |
| `scripts/source_harvester.py` | Python 3.11+ stdlib | Static source harvester (XAML/C#, Swift, React/Vue/HTML), macOS `.appex` & Windows `AppxManifest` inspector, AX-tree retention regression check |
| `scripts/campaign_engine.py` | Python 3.11+ stdlib | Immutable pre-launch `draft`/`freeze`, signed `extra`, 6-state hash-chained `record`, seeded `RAND-*` fuzzer, `minimize` delta-debugger, 3-attempt crash audit, automatic `REVIEW` expiration |
| `scripts/interaction_matrix.py` | Python 3.11+ stdlib | Full-Cartesian + `t=2`/`t=3` covering arrays, conflict guards, toggle reversibility, order independence, undo/redo, and dual-persona suite generator |
| `scripts/motion_oracle.py` | Python 3.11+ stdlib (+ optional `ffmpeg`) | 7-class temporal glitch detector (incl. `EDGE_STRIP_OVERLAP`), pure-Python barcoded audio-pulsed fixture generator, keypress-aligned pause/step scanner, 3-up anomaly contact sheets |
| `scripts/visual_oracles.py` | Python 3.11+ stdlib (+ optional `sips`/`ffmpeg`) | Exact CIEDE2000, ITU-R BT.2124 HDR PQ `ΔEITP`, 16-bit PNG & FP16 `.rgba16f` loader, black/gray/dark-detail/opposite-target controls, windowed SSIM, 3-up heatmaps, metamorphic relations |
| `scripts/export_oracles.py` | Python 3.11+ stdlib (+ optional `ffprobe`/`sips`/`xmllint`) | Magic bytes, 8/16-bit PNG + `cICP`/`iCCP`, OpenEXR 8-attribute validator, XML/FCPXML/SVG, PDF, CSV, JSON, ZIP CRC, full-sequence media PTS/gray/tile decode, OS-native interop, privacy `scan-redaction` |
| `scripts/fault_drills.py` | Python 3.11+ stdlib | Disposable-copy matched-size/mtime swap, path/Unicode/corrupt/read-only gauntlet, and macOS scratch quota disk image helper |
| `scripts/trials_engine.py` | Python 3.11+ stdlib | Cross-platform process-tree resource sampler, leak trend analyzer, cross-release `history.jsonl` archive, and matched-seed paired build comparator |
| `scripts/report_synthesizer.py` | Python 3.11+ stdlib | Generates `AUDIT-SUMMARY.md`, `FINDINGS.md`, offline searchable `Review.html`, filtered `Visual-comparisons.html`, `All-checks.csv`, `Failed-checks.csv`, `Coverage-exceptions.csv`, `Untested.csv`, and `COVERAGE.json` |
| `scripts/mac_desktop_cu.swift` & `desktop_cu.py` | Swift 5 + Python 3.11+ | macOS CGEvent, AXUIElement, AXMenuBar, `hover-dwell`, `display-modes`, fresh FP16 `capture-hdr`, 120 Hz `capture-burst`, `capture-audio`, `probe-media` (ImageIO/AVFoundation), `watchdog`, `.ips`/`memorystatus`/`launchd` crash harvester |
| `scripts/win_cu.py` | Python 3.11+ (`ctypes` Win32 + PowerShell UIA3) | Windows 10/11 DPI-aware `SendInput`, UIA3 trees, `ddagrab`/`gdigrab`, 40 Hz modeset & modal sentinel, Event Log/CrashDumps/WER harvester, native `win_desktop_cu.exe` bridge |
| `scripts/web_cu.mjs` & `web_cu.py` | Node 24 + Python 3.11+ | Zero-dep Chrome CDP desktop & mobile touch driver, Shadow DOM snapshots, downloads, `hover_dwell`, `rapid_burst`, zero-orphan POSIX process-group cleanup |
| `scripts/ios_cu.py` & `ios_touch_bridge/` | Xcode + Python 3.11+ | Explicit-UDID iOS Simulator driver, zero-modification XCUITest Touch Bridge, `recordVideo` wired to `motion_oracle`, `simctl` export capture, Jetsam/`.ips` harvester |

---

## Installation

```bash
git clone https://github.com/wildwoodai/real-user-audit.git ~/.gemini/config/skills/real-user-audit
```

Run self-tests:
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B ~/.gemini/config/skills/real-user-audit/scripts/test_real_user_audit.py
node ~/.gemini/config/skills/real-user-audit/scripts/test_web_cu.mjs
```
