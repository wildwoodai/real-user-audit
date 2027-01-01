# Windows 10/11 Desktop Audit Playbook (`win_cu.py`)

Platform playbook for native and cross-platform Windows desktop applications (WinUI 3, WPF, WinForms, Avalonia, Win32/C++, Electron, Tauri, Qt, Direct3D/DirectComposition).

---

## 1. Read-Only Preflight

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
$RUA = "$HOME\.gemini\config\skills\real-user-audit\scripts\real_user_audit.py"
python -B $RUA preflight --platform windows --app "C:\Path\To\TargetApp.exe"
```

Checks:
- Windows host & Per-Monitor-V2 DPI awareness;
- Local `ffmpeg.exe` + `ddagrab` (DXGI Desktop Duplication) / `gdigrab` support;
- PowerShell UIA3 availability (`UIAutomationClient`);
- Optional pre-built native `win_desktop_cu.exe` helper (when installed under `~/.gemini/config/skills/windows-real-user-audit/scripts/` or `WIN_DESKTOP_CU_BIN`) for native WGC screenshots, per-PID WASAPI Process Loopback WAV recording, and DXGI `IDXGIAdapter3` VRAM telemetry.

---

## 2. Core Driver Capabilities (`scripts/win_cu.py`)

| Capability | Method / Tool | Guarantees |
| :--- | :--- | :--- |
| **Single-Seat HID Lock** | `WindowsHidLock` | Exclusive OS-level lock (`desktop-hid.lock`) ensuring strictly one GUI driver sends `SendInput` |
| **Safe Window Enumeration** | `WinCU.windows(process_prefix=...)` + `filter_windows_safely(...)` | Prefers exact process-name matching and excludes host IDEs/shells (`Code.exe`, `WindowsTerminal.exe`, `pwsh.exe`, `explorer.exe`) from title fallback |
| **Launcher → Studio Handoff** | Compare `before`/`after` window snapshots (`pid`, `hwnd`, `process_name`) | Re-verify `hwnd` and `pid` after every native-launcher-to-managed-app transition or modal dismiss |
| **COM UIA3 Accessibility Tree** | `WinCU.snapshot_uia(hwnd, out_json=...)` | Normalized directly into `audit_core.diff_ui_trees` and `source_harvester.check_ax_tree_retention` |
| **Unexpected OS Modal Sentinel** | `detect_suspicious_modals(windows)` | Flags `CredentialUIBroker.exe`, `consent.exe`, `WerFault.exe`, `wermgr.exe`, `smartscreen.exe` |
| **Hardware Display Modeset Check** | `WinCU.display_modes()` | Detects unrequested refresh-rate or resolution changes that black out physical displays below `ddagrab` |
| **Crash Harvesting** | `WinCU.harvest_crashes(since_iso=..., process_prefix=...)` | Queries Windows Application Event Log IDs `1000`, `1001`, `1026` (plus `%LOCALAPPDATA%\CrashDumps` & WER when native helper is present) |
| **MSIX / Shell Extension Audit** | `real_user_audit.py inspect-extensions AppxManifest.xml` | Inventories `ThumbnailHandler`, `DesktopPreviewHandler`, `FileTypeAssociation`, `StartupTask`, and `Protocol` before first launch |

---

## 3. Continuous 60 fps Recording & Temporal Verification

Record Windows GPU flip-model swapchains with FFmpeg `ddagrab` (or `gdigrab` fallback), then scan every frame with `motion_oracle.py`:

```powershell
# Scan recorded Windows session for all 7 glitch classes (including EDGE_STRIP_OVERLAP)
python -B $RUA scan-motion "$RUN\captures\win-session.mp4" --fps 60 --expect-motion `
  --contact-sheet "$RUN\evidence\win-anomalies.png"
```

---

## 4. Dual-GPU & Windows-Specific Checklist
- **Per-Monitor DPI Scaling:** Test at both `100%` and `150%`/`200%` DPI; confirm crisp controls, zero clipping at compact width, and accurate `F11`/Maximize taskbar hiding and restoration.
- **Zero-CUDA / Standard GPU Tier (when applicable):** Run targeted Stages 1, 3, and 9 with discrete vendor acceleration disabled/forced to standard D3D11/QSV/OpenCL and confirm zero vendor-DLL crashes or UMA memory leaks.
- **Explorer Shell & Quick View:** Independently audit Explorer Thumbnails (`dllhost.exe`), `Alt+P` Preview Pane (`prevhost.exe` — watch for double-step `TranslateAccelerator` keyboard bugs!), and Spacebar Quick View, verifying immediate file-handle release on close/unload.
- **Endurance & Handles:** Use `trials-sample` + `trials-trend` to monitor Working Set, Private Commit, and GDI/USER/Kernel handle counts across soak checkpoints.
