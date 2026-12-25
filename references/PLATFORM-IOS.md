# iOS / iPadOS Touch Audit Playbook (`ios_cu.py` & `ios_touch_bridge/`)

Platform playbook for native and cross-platform touch apps (SwiftUI, UIKit, React Native, Flutter, or Mobile Safari) running in Xcode iOS / iPadOS Simulators, with **zero modifications to target app source code**.

*(Physical iOS devices cannot receive automated touch injection from `simctl`/`devicectl`; document any physical-device-only checks such as camera, biometrics, or StoreKit hardware flows as an explicit owner spot-check list.)*

---

## 1. Preflight & Explicit Simulator UDID Rule

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py preflight --platform ios
```

- **Explicit UDID Always:** `ios_cu.py` strictly refuses `"booted"` and requires a canonical UUID from `preflight` (e.g. `11111111-2222-3333-4444-555555555555`).
- **Per-UDID Lock:** Always hold `IosSimulatorLock(udid)` so concurrent runs never interfere on the same simulator (different UDIDs may run in parallel if RAM allows).
- **Zero-Target-Modification Touch Bridge:** On first `start_bridge()`, `ios_cu.py` compiles the bundled `scripts/ios_touch_bridge/RealUserAuditTouchRunner.xcodeproj` once into `~/.cache/real-user-audit/ios-driver-build` via `xcodebuild build-for-testing` (SHA-256 stamp-cached) and launches it via `xcodebuild test-without-building` over a random-token `127.0.0.1` loopback channel.

---

## 2. Python Workflow Example (`IosCU` + Touch Combinations + Export Container Oracle)

```python
import time
from pathlib import Path
from ios_cu import IosCU, IosSimulatorLock
from audit_core import append_ledger_record, diff_ui_trees
from export_oracles import verify_export_expectations

UDID = "11111111-2222-3333-4444-555555555555"
BUNDLE_ID = "com.example.iosapp"
audit_start = time.time()

with IosSimulatorLock(UDID, purpose="real-user-audit"):
    with IosCU(UDID, bundle_id=BUNDLE_ID) as ios:
        ios.boot()
        ios.install("/path/to/Build/Products/Debug-iphonesimulator/Target.app")
        ios.configure_ui(appearance="dark", content_size="accessibility-extra-extra-extra-large")
        ios.launch(terminate_running=True)
        ios.start_bridge()

        # 1. Observe baseline (PNG + live single-IPC XCUI snapshot + container files)
        ios.screenshot("before.png", convert_to_srgb=True)
        ax_before = ios.snapshot_ax(out_json="before.xcui.json")
        exports_before = ios.snapshot_app_exports(BUNDLE_ID)

        # 2. Act via real XCUITest touch gestures
        ios.tap(identifier="transparentToggle")
        ios.adjust_slider(identifier="qualitySlider", position=0.85)
        ios.tap(label="Export PNG")

        # 3. Verify displayed UI, touch target floors, keyboard occlusion, exported files & crashes
        ios.screenshot("after.png", convert_to_srgb=True)
        ax_after = ios.snapshot_ax(out_json="after.xcui.json")
        ui_diff = diff_ui_trees(ax_before, ax_after, platform="ios")

        created = ios.detect_exported_files(exports_before, BUNDLE_ID)["added"]
        exp_check = verify_export_expectations(
            created[0]["path"],
            {"format": "png", "has_alpha": True, "expect_transparent_pixels": True},
        )
        crashes = ios.harvest_crashes(since_epoch_s=audit_start, process_prefix="Target")

        append_ledger_record(
            Path("audit-ledger.jsonl"),
            {
                "case_id": "PAIR-003",
                "platform": "ios",
                "status": "pass" if (exp_check["passed"] and not crashes["has_crash_or_jetsam"]) else "fail",
                "diagnosis_basis": "System record" if crashes["has_crash_or_jetsam"] else exp_check["diagnosis_basis"],
                "small_touch_targets": ax_after.get("smallTouchTargetsUnder44pt", []),
                "keyboard_occluded": ax_after.get("keyboardOccludedControls", []),
                "ui_diff": {"changed": ui_diff["changed_count"], "added": ui_diff["added_count"]},
                "export_oracle": exp_check,
            },
            evidence_paths=["before.png", "after.png", created[0]["path"]],
        )
```

---

## 3. Mandatory iOS Touch & Global-Mode Checks

Include these in your Phase 0–1 global modes & sequence cases whenever the app supports them:
1. **Touch Gestures:** `tap`, `double_tap`, `long_press`, `rapid_tap` (catches double-submit/double-export races), `swipe` (`up`, `down`, `left`, `right`, `edge-back`, `pull-to-refresh`, custom drag), `adjust_slider`, `pinch`, `rotate_gesture`.
2. **Touch Ergonomics & Occlusion:** Every `snapshot_ax()` automatically flags `smallTouchTargetsUnder44pt` (`< 44pt` HIG floor), `keyboardOccludedControls`, and `activeAlertsAndSheets` (including SpringBoard permission sheets & `UIActivityViewController` Share Sheets).
3. **Global Modes:**
   - Light ↔ Dark (`configure_ui(appearance="dark")`)
   - Dynamic Type Standard ↔ **`AX5`** (`configure_ui(content_size="accessibility-extra-extra-extra-large")`) verifying primary CTAs remain visible/hittable
   - Portrait ↔ Landscape (`set_orientation("landscapeLeft")` / `"portrait"`)
   - Deep Links / Universal Links (`ios.open_url("myapp://...")`), including while a sheet/modal is open
   - Hard Kill & Cold Relaunch (`ios.terminate()` → `ios.launch()`) verifying state persistence
4. **Video Recording (`recordVideo`):** Always use `ios.start_video_recording(...)` (waits for `Recording started`) and `ios.stop_video_recording()` (sends `SIGINT`, never `SIGKILL`, so the H.264 `moov` atom finalizes cleanly).
5. **Crash & Jetsam Harvesting:** Run `ios.harvest_crashes(...)` after every stage to detect `JetsamEvent*.ips` and crash `.ips` reports.
