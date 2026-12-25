# Web Audit Playbook (`web_cu.mjs` & `web_cu.py`)

Platform playbook for Web applications, SPAs, SSR apps, Canvas/WebGL tools, and PWAs across **desktop pointer/keyboard** AND **mobile-web touch** viewports.

---

## 1. Zero-Orphan Headless Browser Hygiene (Mandatory on macOS)

`web_cu.mjs` enforces `macos-headless-browser-hygiene.md` automatically:
1. Prefers Playwright's standalone `chrome-headless-shell` or `Chromium` over `/Applications/Google Chrome.app` when running headless on macOS so LaunchServices never routes `com.google.Chrome` login tabs to a headless process.
2. Uses an isolated temp profile `os.tmpdir()/rua-chrome-profile-*` (never the user's real browser profile).
3. Spawns Chrome in its own POSIX process group (`detached: true`) with synchronous `exit`/`SIGINT`/`SIGTERM`/`SIGHUP` process-tree teardown (`kill(-pid, 'SIGKILL')`) and deletes the temp profile.
4. Safely reaps ONLY orphaned (`PPID === 1`) automation processes inside `os.tmpdir()/rua-chrome-profile-*` — never touching the user's real Chrome windows.
5. After every Web audit, confirm zero leftover `rua-chrome-profile-` processes remain.

---

## 2. Preflight & Parity

Always audit against a **built preview/production server** (`vite preview`, `next start`, or live URL) with pinned `build_id` rather than a stale dev server.

```sh
node ~/.gemini/config/skills/real-user-audit/scripts/web_cu.mjs preflight
```

---

## 3. Python Workflow Example (`WebCU` + Export Download Interception)

```python
from pathlib import Path
from web_cu import WebCU
from audit_core import append_ledger_record, diff_ui_trees
from export_oracles import verify_export_expectations, compare_exports

dl_dir = Path("/tmp/rua-web-downloads")
with WebCU(headless=True, viewport="desktop", downloads_dir=dl_dir) as web:
    web.navigate("http://127.0.0.1:4173")

    # 1. Observe baseline
    snap_before = web.snapshot(out="before.png", dom_out="before.dom.json", annotated_out="before.ann.png")

    # 2. Act using real CDP Input.* events (never synthetic el.click())
    web.click(selector="#transparent-toggle")
    web.click(selector="#watermark-check")
    known = [f["filename"] for f in web.list_downloads()["files"]]
    web.click(selector="#export-btn")

    # 3. Verify displayed UI + downloaded export file + runtime signals
    dl = web.wait_download(known_files=known, timeout_ms=15000)
    assert dl["ok"], f"Export download failed: {dl}"
    snap_after = web.snapshot(out="after.png", dom_out="after.dom.json")
    dom_diff = diff_ui_trees(snap_before["dom"], snap_after["dom"], platform="web")
    exp_check = verify_export_expectations(
        dl["file"]["path"],
        {"format": "png", "has_alpha": True, "expect_transparent_pixels": True, "expect_non_uniform": True},
    )
    sigs = web.signals(clear=True)

    passed = exp_check["passed"] and not sigs["console_errors"] and not sigs["page_errors"] and not sigs["http_errors"]
    append_ledger_record(
        Path("audit-ledger.jsonl"),
        {
            "case_id": "PAIR-002",
            "platform": "web",
            "status": "pass" if passed else "fail",
            "diagnosis_basis": exp_check["diagnosis_basis"],
            "dom_diff_summary": {"changed": dom_diff["changed_count"], "added": dom_diff["added_count"]},
            "signals": sigs,
            "export_oracle": exp_check,
        },
        evidence_paths=["before.png", "after.png", dl["file"]["path"]],
    )
```

---

## 4. Mobile-Web Touch & Theme Sweeps

Switch viewports, touch emulation, and color schemes seamlessly inside the same session:

```python
web.set_viewport("mobile")                 # 390x844 @3x, mobile=True, hasTouch=True
web.emulate_media(color_scheme="dark")     # prefers-color-scheme: dark
web.touch_tap(selector="#menu-toggle")     # real Input.dispatchTouchEvent
web.touch_swipe((200, 680), (200, 180))    # real touch drag/scroll
web.touch_long_press(selector="#card-1", duration_ms=700)
```

Inspect `snap["dom"]["horizontalOverflow"]` (`scrollWidth > innerWidth`) and `snap["dom"]["smallTouchTargetsUnder44px"]` on mobile viewports!

---

## 5. Always-On Signals & Authenticated Browser Fallback
- **Always-On Failure Signals:** Any uncaught `page_errors`, `console_errors`, unexpected HTTP `4xx`/`5xx`, unexpected JS `alert`/`confirm`/`prompt` dialogs, `crashes`, or `CLS >= 0.05` must be investigated and recorded.
- **Authenticated User Sessions:** When auditing a web app behind SSO/2FA/cookies already signed into the user's live Antigravity browser pane (where isolated headless Chrome cannot sign in), delegate the interactive steps to the Antigravity `browser` subagent (`Model: "inherit"`) while still driving the exact Phase 0–1 `interaction-inventory.json`, `expected-outcomes-matrix.md`, `export_oracles.py`, and SHA-256 ledger!
