# macOS Desktop Audit Playbook (`mac_desktop_cu.swift` & `desktop_cu.py`)

Platform playbook for native and cross-platform macOS desktop applications (AppKit, SwiftUI, Catalyst, Electron, Tauri, Qt, custom Metal/OpenGL).

---

## 1. Compile & Preflight

Compile `mac_desktop_cu` outside target repositories (cached by SHA-256 in `~/.cache/real-user-audit/bin`):

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/desktop_cu.py ensure-binary
python3 ~/.gemini/config/skills/real-user-audit/scripts/desktop_cu.py preflight --app /Applications/Target.app
```

Exit codes of `mac_desktop_cu`:
- `0`: success
- `1`: runtime / system error
- `2`: usage / argument error
- `3`: macOS TCC permission denied (Accessibility or Screen Recording) — record `blocked`, never bypass!
- `4`: safety assertion failed (`--expect-pid` mismatch before HID dispatch)
- `42`: `watchdog` memory/swap circuit breaker tripped

---

## 2. CLI Subcommands (1–10)

```sh
# 1. Read-only system, TCC, display/EDR, disk, RAM/swap, and bundle/codesign check
mac_desktop_cu preflight [--bundle-id com.example.app] [--app /path/to/App.app]

# 2. Enumerate windows with PID, bundle_id, executable_path, bounds, and display EDR headroom
mac_desktop_cu windows [--bundle-id com.example] [--pid 1234] [--on-screen-only]

# 3. Full-res ScreenCaptureKit window PNG + live AXUIElement tree + numbered overlay PNG
mac_desktop_cu snapshot --window-id 42 --out shot.png \
  [--ax-out ax.json] [--annotated-out ann.png] [--ax-depth 6] [--max-nodes 400]

# 4. Real CGEvent pointer actions (always pass --expect-pid for focus safety)
mac_desktop_cu click --x 640 --y 360 [--double | --right] [--modifiers cmd,shift] [--expect-pid 1234]
mac_desktop_cu move --x 640 --y 360 [--expect-pid 1234]
mac_desktop_cu drag --from 200,500 --to 800,500 [--duration-ms 300] [--steps 20] [--expect-pid 1234]
mac_desktop_cu scroll --x 640 --y 360 --dy -120 [--dx 0] [--unit pixel|line] [--expect-pid 1234]

# 5. Real CGEvent keyboard shortcuts & Unicode typing
mac_desktop_cu key --key space [--modifiers cmd,shift,opt,ctrl] [--expect-pid 1234]
mac_desktop_cu type --text "Sample title" [--delay-ms 12] [--expect-pid 1234]

# 6. Inspect or trigger real AXMenuBar items
mac_desktop_cu menu --pid 1234 --list
mac_desktop_cu menu --pid 1234 --path "File > Export..."

# 7. Launch/open file with an explicit .app bundle (preserving bundle identity)
mac_desktop_cu open-with --app /path/to/App.app --file /path/to/sample.mov [--reveal-finder]

# 8. Capture live app/system audio via ScreenCaptureKit to PCM WAV + RMS/peak/silence JSON
mac_desktop_cu capture-audio --duration-s 3.0 --out audio.wav [--bundle-id com.example] [--pid 1234]

# 9. Poll proc_pid_rusage (phys_footprint) + vm.swapusage; write JSONL & trip sentinel/exit 42
mac_desktop_cu watchdog --process-prefix SampleApp [--pid 1234] \
  --interval-ms 1000 --warn-rss-gb 10 --stop-rss-gb 14 --stop-swap-gb 8 \
  --out mem.jsonl --sentinel-out sentinel.json [--max-seconds 0] [--exit-on-warn]

# 10. Harvest .ips reports + kernel com.apple.xnu:memorystatus (Default+) + launchd abnormal exits
mac_desktop_cu harvest-crashes --since 2026-12-25T17:00:00Z \
  --process-prefix SampleApp [--pids 1234,1235] [--out crashes.json]

# 11. Fresh single-frame FP16 extended-linear-sRGB capture for HDR/SDR colorimetry (solves continuous-stream clamp)
mac_desktop_cu capture-hdr --window-id 42 --out-dir ./hdr-cap --count 1

# 12. Bounded 120 Hz motion burst (motionOnly=true; rejected by color comparators)
mac_desktop_cu capture-burst --window-id 42 --out-dir ./burst-cap --count 120

# 13. Stationary pointer tooltip dwell (>= 1000 ms) so OS/framework tooltips open
mac_desktop_cu hover-dwell --x 640 --y 360 --duration-ms 1100 --expect-pid 1234

# 14. Snapshot online display modes & EDR headroom (hardware modeset sentinel)
mac_desktop_cu display-modes

# 15. Native Apple ImageIO / AVFoundation decodability probe for exported images/EXR/movies
mac_desktop_cu probe-media --file ./exports/out.exr
```

---

## 3. Python Workflow Example (With Export Oracle & Ledger)

```python
from pathlib import Path
from desktop_cu import DesktopCU, DesktopHidLock, track_handoff, check_watchdog_sentinel
from audit_core import append_ledger_record, diff_ui_trees, analyze_wav_audio
from export_oracles import snapshot_directory, diff_directory_snapshots, verify_export_expectations

cu = DesktopCU()
pre = cu.preflight(app="/Applications/Target.app")
assert pre["ready"], "Missing Accessibility or Screen Recording permission"

export_dir = Path("/tmp/audit-exports")
export_dir.mkdir(parents=True, exist_ok=True)

with DesktopHidLock(purpose="real-user-audit"):
    before_wins = cu.windows(bundle_id="com.example.target", on_screen_only=True)
    cu.open_with(app="/Applications/Target.app", file_path="/path/to/sample.mov")
    after_wins = cu.windows(bundle_id="com.example.target", on_screen_only=True)
    win = track_handoff(before_wins, after_wins, expected_bundle_prefix="com.example.target")["primary_window"]

    before_files = snapshot_directory(export_dir)
    cu.snapshot(window_id=win["window_id"], out="before.png", ax_out="before.ax.json")
    cu.menu(pid=win["pid"], path="File > Export...")
    # ... interact with Export sheet toggles & confirm Save into export_dir ...
    after_files = snapshot_directory(export_dir)
    created = diff_directory_snapshots(before_files, after_files)["added"]
    exp_check = verify_export_expectations(created[0]["path"], {"format": "png", "has_alpha": True})

    append_ledger_record(
        Path("audit-ledger.jsonl"),
        {
            "case_id": "PAIR-001",
            "platform": "macos",
            "status": "pass" if exp_check["passed"] else "fail",
            "diagnosis_basis": exp_check["diagnosis_basis"],
            "export_oracle": exp_check,
        },
        evidence_paths=["before.png", created[0]["path"]],
    )
```

---

## 4. macOS-Specific Safety Checkpoints
- **Single-Seat HID Lock:** Always hold `DesktopHidLock` (`~/.cache/master-qa-loop/locks/desktop-hid.lock`) during interactive steps.
- **Handoff & Bundle Parity:** Always call `track_handoff` after `open-with` so launcher-to-main-app handoffs and duplicate `.app` bundle mismatches are caught immediately.
- **Memory & Crash Telemetry:** Run `watchdog` during heavy renders/exports, check `check_watchdog_sentinel` after every heavy step, and run `harvest-crashes` after every stage or unexpected process exit.
