---
name: real-user-audit
description: >-
  Comprehensive 12-stage cross-platform real-user audit protocol and zero-dependency
  tooling for testing macOS desktop, Windows desktop, Web (desktop & mobile touch),
  and iOS/iPadOS touch applications end-to-end. Automatically harvests source & OS
  extension controls, synthesizes combinatorial matrices, dual-persona workflows
  (impatient beginner + demanding power user), seeded stateful random walks with
  delta-debugging minimization, timed rapid-input bursts, continuous 60-120 fps
  temporal/frame-identity/edge-strip motion audits, SDR CIEDE2000 & HDR PQ ΔEITP
  reference visual oracles, deep export/round-trip/OS-interop/redaction checks,
  disposable fault-injection drills (including matched-size/mtime file swaps),
  endurance soak trending, cross-release regression history, and searchable HTML/CSV
  reports behind a frozen SHA-256 baseline and blind independent verification.
  Use whenever running comprehensive real-user UI, interaction, playback, export,
  recovery, or release audits across macOS, Windows, Web, or iOS. Do not use for
  unit-test-only code reviews.
---

# Cross-Platform Real-User Audit v2.0 (`/real-user-audit`)

App-agnostic, zero-external-dependency protocol and unified CLI for auditing **macOS Desktop**, **Windows Desktop**, **Web (desktop & mobile touch)**, and **iOS / iPadOS Touch** applications strictly as a real human operates them — combining automated static+live interaction discovery, frozen 12-stage campaigns, continuous temporal/frame-identity verification, adversarial fault drills, and tamper-evident blind review.

## Bundled References (Load On Demand)

- **12-Stage Campaign, Modes & Dual-Persona Rules:** [references/CAMPAIGN-AND-STAGES.md](./references/CAMPAIGN-AND-STAGES.md)
- **Interaction Discovery & Combinatorics:** [references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md](./references/INTERACTION-ANALYSIS-AND-COMBINATORICS.md)
- **Motion, Temporal Glitches & Frame-Identity Oracles:** [references/MOTION-AND-TEMPORAL-ORACLES.md](./references/MOTION-AND-TEMPORAL-ORACLES.md)
- **Reference Visual & HDR PQ Oracles:** [references/REFERENCE-VISUAL-ORACLES.md](./references/REFERENCE-VISUAL-ORACLES.md)
- **Export, Interop & Redaction Oracles:** [references/EXPORT-FILE-ORACLES.md](./references/EXPORT-FILE-ORACLES.md)
- **OS Extensions & Adversarial Fault Drills:** [references/OS-EXTENSIONS-AND-FAULT-DRILLS.md](./references/OS-EXTENSIONS-AND-FAULT-DRILLS.md)
- **Platform Playbooks:** [macOS](./references/PLATFORM-MACOS.md) · [Windows](./references/PLATFORM-WINDOWS.md) · [Web](./references/PLATFORM-WEB.md) · [iOS](./references/PLATFORM-IOS.md)

CLI root: `RUA="$HOME/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py"` (always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B`).

---

## Core Operating Principles (Non-Negotiable)

1. **Test as BOTH Personas:** Drive every audit simultaneously as an **Impatient First-Time User** (follow visible labels, make plausible wrong turns, repeat safe actions while pending or already applied, press Cancel/Escape mid-flow, scroll over dropdowns, check misleading tooltips/copy) AND a **Demanding Power User** (verify exact frame/data identity, save→quit→cold-relaunch persistence, same-basename cross-folder isolation, multi-surface parity, and third-party receiving-app compatibility).
2. **Never Judge Transitions From a Settled Screenshot:** Watch cold opens, item switches, pauses, mode toggles, and modal dismissals frame-by-frame (`60–120 fps`) via `motion_oracle.py` — checking both **center AND outer edge strips** (catches dual-aspect ghosting) plus **visible frame at keypress** on pause/step.
3. **Freeze Expectations BEFORE Launching the App:** Draft (`campaign-draft`) and seal (`campaign-freeze`) `expected.jsonl` + `freeze.json` before interacting. Append newly discovered live controls via signed `campaign-extra` **before** activating them. Never edit frozen expectations to match observed behavior.
4. **Honest 6-State Dispositions Only:** Every case ends as `Pass`, `Fail`, `Partial`, `Blocked`, `Unavailable`, or `Inconclusive` (unrecorded stays `Untested`). A `Pass` strictly requires `"tested": true`, `"supported": true`, `steps`, `actual`, and an immutable hashed in-run evidence file. Never promote `Blocked`/`Unavailable`/`Inconclusive`/`Untested` to `Pass`.
5. **Stage-Boundary Progress & Separate Cause from Observation:** Run `campaign-progress --stage N` and report scope, counts, severity totals, top finding + confidence + evidence, and remaining gaps after every stage. Classify every finding using the **5-tier diagnosis taxonomy** (`System record`, `Source rule`, `Likely mechanism`, `Observed behavior`, `Measured difference`), never guessing root cause without proof.
6. **Mandatory 3-Attempt Crash Protocol:** On any crash (`"crash": true`), preserve original evidence and diagnostics, relaunch independently twice more, replay identical steps, and record all 3 attempts. Never merge crash issues in `review.json`.

---

## The 12-Stage Execution Matrix

Select a mode (`smoke`, `quick`, `standard`, `exhaustive`, `full` [default], `brute`, `release`). Omit `--seed` for fresh independent audits; pass `--retest-from PREVIOUS_RUN` in a **new** run directory for matched-seed bug-fix verification.

| Stage | Name | Mandatory Core Checks & Oracles |
| :---: | :--- | :--- |
| **0** | **Setup & Identity** | `preflight`, build signature/SHA-256, stale duplicate install check, pre-launch OS extension routing (`inspect-extensions`), display calibration, preferences backup, prior stable baseline check. |
| **1** | **Core Fidelity & Reference Oracles** | Phase 0.5 user-aligned reference visual oracles (`discover-oracles` → user alignment → `register-oracle`). Verify SDR (`CIEDE2000`) & HDR PQ (`ΔEITP` via fresh single-frame FP16 `capture-hdr`), positive-control `requires[]`, black/gray/opposite-target guards, and multi-surface parity. |
| **2** | **Controls, Menus, Shortcuts & OS Extensions** | `harvest-sources` (XAML/C#, Swift, React/Vue/HTML, `.appex`/`AppxManifest`) reconciled via `audit-inventory-coverage`; exercise every menu/shortcut/choice; `audit-ax-retention` across modal open/dismiss; narrow-window/zoom/fullscreen/multi-display geometry; scroll-over-dropdown safety; live OS extension provider attribution proof. |
| **3** | **Motion, Transitions, Frame Identity & Audio** | `make-motion-fixture` + `scan-motion` (7 glitch classes incl. `EDGE_STRIP_OVERLAP` dual-aspect ghosting, barcoded frame-ID monotonicity, keypress-aligned pause/step, 40 Hz hardware display modeset sentinel `display-modes`, live audio capture + positive-control RMS `analyze-wav`). |
| **4** | **Combinatorial Matrix & Stateful Random Walks** | `generate-matrix --include-personas` (full Cartesian for small/medium clusters, `t=3`/`t=2` for huge clusters, conflict guards, every-toggle reversibility, order independence, undo/redo) + seeded 25-step cross-workspace random walks (`RAND-*`) + delta-debugging `campaign-minimize` on any divergence. |
| **5** | **Timed Rapid-Input & Async Stress Bursts** | `FAST-*` 10× and 30× timed bursts (`delivered == N`, `elapsed_seconds > 0`) during active decode/load/seek/resize/mode-switch/popover/job states + mid-flight async commit race check (`FAST-async-commit`). |
| **6** | **Dual-Persona Customer Workflows & Isolation** | `JOB-beginner-persona` (cancel/Escape safety, repeat idempotency, tooltip/label truthfulness), `JOB-pro-persistence` (save without extension, quit, cold relaunch), `JOB-isolation` (same-basename files in distinct directories, reversed order), and `JOB-privacy-redaction` (`scan-redaction`). |
| **7** | **Output Integrity, Round-Trip & Interop** | `verify-export --full-decode --check-os-interop` across every offered format/container/preset: 16-bit PNG `cICP`/`iCCP`, OpenEXR 8 mandatory header attributes, XML/FCPXML/SVG validation, full-sequence decode (catches gray renders & mid-file tile corruption), packet-PTS cadence/bitrate, OS-native receiving-app decode (`probe-media`/`sips`), AND reopen round-trip inside the target app. |
| **8** | **Adversarial Fault Injection & Recovery** | Disposable-copy `FAULT-01..12` via `fault-swap` (matched size + matched mtime same-path replacement), `fault-gauntlet` (same-basename, Unicode NFC/NFD, long paths, read-only dest, corrupt/0-byte siblings), `fault-quota` (isolated scratch DMG), mid-job cancel & quit (`⌘W`/`⌘Q`/`Alt+F4`), and `harvest-crashes`. |
| **9** | **Endurance Soak & Resource Trending** | `trials-sample` + platform `watchdog` across timed soak checkpoints (`0.25h`–`12h` by mode) + idle settle check + `trials-trend` leak analysis. |
| **10** | **Cross-Release Regressions & Paired Compare** | Replay `--history history.jsonl` prior defects, compare matched-seed builds via `trials-compare`, and archive newly confirmed issues/fixes via `trials-archive`. |
| **11** | **Fresh-Context Blind Independent Verification** | Run `campaign-status` / `blind-sample` (100% non-Pass + recovered failures + seeded 10% Pass, stripped of auditor narratives). Fresh non-forked reviewer (`Model: "inherit"`) verifies raw evidence digests and submits `REVIEW` alone. Any later edit automatically expires `REVIEW`. |

---

## Standard End-to-End CLI Workflow

```sh
RUA="$HOME/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py"
RUN="/tmp/rua-runs/app-v1-2026"

# 1. Read-only preflight, source harvesting & OS extension inventory
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" preflight --platform macos --app "/path/to/App.app"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" harvest-sources --workspace "/path/to/repo" --bundle "/path/to/App.app" --out "$RUN/inventory-draft.json"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" inspect-extensions "/path/to/App.app"

# 2. Live crawl reconciliation & Phase 0.5 Reference Visual Oracle alignment
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" audit-inventory-coverage --inventory "$RUN/inventory.json" --snapshot "$RUN/crawl-main.json" --menu "$RUN/menus.json"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" discover-oracles --workspace "/path/to/repo"
# -> Present 2-4 independent visual oracle strategies to the user via ask_question before locking goldens!

# 3. Draft & freeze immutable pre-launch contract BEFORE interacting with the app
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-draft "$RUN" --platform macos --build "App 1.0 (abc123)" \
  --environment "macOS 15, Built-in XDR" --mode full --inventory "$RUN/inventory.json" [--history "$HOME/qa/history.jsonl"]
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-freeze "$RUN"

# 4. Execute stages 0..10 using real platform input ONLY; append newly discovered controls BEFORE activating them
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-extra "$RUN" "$RUN/new-controls.jsonl"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-record "$RUN" "$RUN/batch.jsonl"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-progress "$RUN" --stage 2

# 5. Delta-debug any failing RAND-* walk, verify exports/motion/faults, and synthesize executive closeout
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-minimize "$RUN" --case RAND-001
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" verify-export "$RUN/exports/out.exr" --full-decode --check-os-interop
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" scan-redaction "$RUN/exports/feedback-draft.txt"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-report "$RUN" --out-dir "$RUN/closeout"
```

Outputs in `$RUN/closeout`: `AUDIT-SUMMARY.md`, `FINDINGS.md`, `Review.html` (offline searchable review), `Visual-comparisons.html` (superseded panels filtered out), `All-checks.csv`, `Failed-checks.csv`, `Coverage-exceptions.csv`, `Untested.csv`, and `COVERAGE.json`.

---

## Safety & Integrity Guardrails

1. **Zero Permission Bypass:** Never spoof or auto-grant macOS TCC (`Accessibility`, `Screen Recording`, `Automation`). Record `Blocked` if missing.
2. **Zero Private Test Hooks & No Unit-Test Substitution:** Never inject debug backdoors or mark UI/export checks `Pass` from unit tests alone.
3. **Immutable Signed Artifacts & Originals:** Never modify signed app bundles, user originals, preferences (always backup & restore), or real volumes. Stage all fault drills and compiled helpers strictly under scratch dirs / `~/.cache/real-user-audit/`.
4. **Hardware & Session Isolation:** Hold `DesktopHidLock` (macOS/Windows) + `--expect-pid`, `IosSimulatorLock` + explicit canonical Simulator UDID (iOS), and isolated `rua-chrome-profile-*` + POSIX process-group cleanup (Web). Always run platform `watchdog` during heavy runs and restore original display mode & preferences at closeout.

## Verification Self-Tests

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B ~/.gemini/config/skills/real-user-audit/scripts/test_real_user_audit.py
node ~/.gemini/config/skills/real-user-audit/scripts/test_web_cu.mjs
```
