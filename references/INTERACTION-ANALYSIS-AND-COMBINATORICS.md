# Interaction Surface Analysis & Combinatorial Matrix Guide

This reference governs **Phase 0 (Analyze)** and **Phase 1 (Model)** of `/real-user-audit`: discovering every way a user can interact with a macOS, Web, or iOS touch app, modeling control combinations without combinatorial explosion, and committing unambiguous expected display and export outcomes *before* execution.

---

## 1. Dual-Source Interaction Surface Discovery (Phase 0)

Every app has two complementary sources of truth. Use **both** whenever source code is available; use live crawling alone for black-box apps (explicitly flagging uncertain outcomes as `oracle_basis: "Inferred"`).

### A. Static Source Scan (When Repository Is Present)
Search routes, windows, views, menus, toolbars, state stores, and export handlers for:
- **Action Triggers:** Buttons, menu items, toolbar icons, keyboard shortcuts, context menus, floating action buttons, pull-to-refresh, deep links / Universal Links.
- **State Controls:** Toggles/switches, checkboxes, radio groups, segmented controls, dropdowns/pickers, sliders/steppers, numeric & text inputs, file pickers / drag-and-drop zones.
- **Global Modes:** Light/Dark theme, Desktop/Tablet/Mobile viewport, Portrait/Landscape orientation, Dynamic Type (`AX5`), Pro/Basic mode, Offline/Online, Logged-in/Guest roles.
- **Export / Output Pipelines:** Save, Save As, Export, Download, Print/PDF, Copy to Clipboard, Share Sheet, Render/Encode. Record **which state controls modify each export** (`affector_control_ids`).
- **Constraints & Guards:** Conditional `disabled={...}`, `isEnabled`, conditional visibility (`if mode == .pro`), mutual-exclusion handlers (e.g., selecting `JPEG` disables `Transparent Background`), and preset auto-updates (selecting `Print` sets `DPI=300`).

### B. Breadth-First Live UI Tree & Visual Crawl (Mandatory on All Apps)
Navigate systematically through **every** reachable surface (breadth-first queue of windows, routes, tabs, menu bar branches, dialogs, sheets, popovers, drawers, right-click context menus, and conditional/Advanced sub-panels):
- **macOS:** `mac_desktop_cu windows` → `menu --list` (save JSON!) → `snapshot --out shot.png --ax-out ax.json --annotated-out ann.png` for each window, tab, sheet, and popover.
- **Web:** `web.navigate(url)` → `web.snapshot(out=..., dom_out=..., annotated_out=...)` across desktop + mobile viewports, opening every menu, tab, accordion, drawer, and modal.
- **iOS:** `ios.screenshot(...)` + `ios.snapshot_ax(out_json=...)` across every tab, navigation push, sheet, popover, and portrait/landscape layout.
- Inspect screenshots with `read_file` to catch custom canvas/WebGL/Metal/icon-only controls absent from accessibility/DOM trees.
- **Mechanical Inventory Completeness Gate:** Run `audit-inventory-coverage` against every captured live snapshot JSON and macOS `menu --list` JSON before moving to Phase 1:
  ```sh
  python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py audit-inventory-coverage \
    --inventory interaction-inventory.json \
    --snapshot crawl-main.json --snapshot crawl-settings.json [--menu mac-menus.json]
  ```
  Resolve every reported entry in `uninventoried_controls[]` until exit code `0` (`uninventoried_count == 0`).

### C. Automatic Boundary Expansion for Continuous Controls
When `values` is omitted on continuous/open controls, `interaction_matrix.py` automatically generates standard boundary domains:
- **`slider`** (optional `range: {"min": 0, "max": 100, "default": 50}`): expands to `[min, 25%, default, 75%, max]` (default `[0.0, 0.25, 0.5, 0.75, 1.0]`).
- **`stepper`** (optional `range: {"min": 0, "max": 10, "step": 1, "default": 1}`): expands to `[min, default, min+step, max]`.
- **`text_input`** (optional `invalid_values: [...]`): expands to `["", "Sample Audit Text", "Unicode — 日本語 🎨 12345", "   "]` plus any `default_value` and `invalid_values`.

---

## 2. `interaction-inventory.json` Schema

```json
{
  "app": {
    "name": "Badge Studio",
    "platform": "web",
    "target": "http://127.0.0.1:4173",
    "build_id": "abc1234"
  },
  "surfaces": [
    { "id": "main_editor", "title": "Main Editor", "route_or_window": "/" }
  ],
  "controls": [
    {
      "id": "export.format",
      "surface_id": "main_editor",
      "group_id": "export_panel",
      "kind": "segmented",
      "high_risk": true,
      "locator": { "selector": "#format-select" },
      "values": ["png", "jpeg", "csv"],
      "default_value": "png",
      "oracle_basis": "Source rule",
      "effects": {
        "display": {
          "by_value": {
            "png": "Preview badge shows PNG mode",
            "jpeg": "Preview badge shows JPEG mode; transparency toggle disabled",
            "csv": "Preview switches to tabular summary"
          }
        },
        "export": {
          "by_value": {
            "png": { "format": "png", "width": 64, "height": 64 },
            "jpeg": { "format": "jpeg", "has_alpha": false },
            "csv": { "format": "csv", "required_columns": ["id", "status"] }
          }
        }
      }
    },
    {
      "id": "export.transparent_bg",
      "surface_id": "main_editor",
      "group_id": "export_panel",
      "kind": "toggle",
      "locator": { "selector": "#transparent-toggle" },
      "values": [false, true],
      "default_value": false,
      "oracle_basis": "Source rule",
      "effects": {
        "display": {
          "by_value": {
            "true": "Checkerboard canvas visible behind graphic",
            "false": "Solid background visible behind graphic"
          }
        },
        "export": {
          "by_value": {
            "true": { "has_alpha": true, "expect_transparent_pixels": true },
            "false": { "expect_transparent_pixels": false }
          }
        }
      }
    },
    {
      "id": "export.watermark",
      "surface_id": "main_editor",
      "group_id": "export_panel",
      "kind": "checkbox",
      "locator": { "selector": "#watermark-check" },
      "values": [false, true],
      "default_value": false,
      "oracle_basis": "Source rule",
      "effects": {
        "display": {
          "by_value": {
            "true": "Watermark badge displayed on preview",
            "false": "Watermark badge absent"
          }
        },
        "export": {
          "by_value": {
            "true": { "expect_non_uniform": true },
            "false": {}
          }
        }
      }
    },
    {
      "id": "export.download_btn",
      "surface_id": "main_editor",
      "group_id": "export_panel",
      "kind": "export_trigger",
      "locator": { "selector": "#export-btn" },
      "values": ["trigger"],
      "default_value": "trigger",
      "oracle_basis": "Source rule",
      "effects": { "display": "Status banner announces completed export" }
    },
    {
      "id": "theme",
      "surface_id": "main_editor",
      "global_mode": true,
      "kind": "mode",
      "values": ["light", "dark"],
      "default_value": "light",
      "oracle_basis": "UI contract",
      "effects": { "display": "App surface adapts cleanly with readable contrast" }
    }
  ],
  "constraints": [
    {
      "id": "jpeg-no-alpha",
      "group_id": "export_panel",
      "type": "disabled_when",
      "when": { "export.format": ["jpeg", "csv"] },
      "targets": ["export.transparent_bg"],
      "message": "Transparent background toggle must be disabled when format is JPEG or CSV."
    },
    {
      "id": "jpeg-excludes-transparency",
      "group_id": "export_panel",
      "type": "excludes",
      "when": { "export.format": "jpeg" },
      "forbid": { "export.transparent_bg": true }
    }
  ],
  "combination_rules": [
    {
      "id": "png-transparent-watermark",
      "when": { "export.format": "png", "export.transparent_bg": true, "export.watermark": true },
      "oracle_basis": "Source rule",
      "expected_display": "Watermark visibly drawn over checkerboard transparent preview",
      "expected_export": { "format": "png", "has_alpha": true, "expect_transparent_pixels": true, "expect_non_uniform": true }
    }
  ],
  "export_channels": [
    {
      "id": "primary_export",
      "group_id": "export_panel",
      "high_risk": true,
      "trigger_control_id": "export.download_btn",
      "affector_control_ids": ["export.format", "export.transparent_bg", "export.watermark"],
      "expected_location": "downloads_dir",
      "preview_export_parity": true
    }
  ]
}
```

### Supported Constraint Types
| `type` | Fields | Meaning |
| :--- | :--- | :--- |
| `requires` | `when`, `require` | Whenever `when` holds, `require` must also hold for valid test combinations. |
| `excludes` | `when`, `forbid`, `message` | Combination of `when` + `forbid` is invalid; excluded from valid pairwise rows and turned into a **Conflict Guard** test case. |
| `mutually_exclusive` | `items` (list of condition dicts), `message` | At most one item in `items` may be active simultaneously; generates a Conflict Guard case. |
| `disabled_when` | `when`, `targets`, `message` | Target controls must be disabled in UI/AX/DOM whenever `when` holds; generates a Conflict Guard case. |
| `hidden_when` | `when`, `targets`, `message` | Target controls must be hidden from view and UI tree whenever `when` holds; generates a Conflict Guard case. |
| `auto_updates` | `when`, `set` | Selecting `when` automatically updates dependent control values in `set` (e.g., presets). |

---

## 3. Permutation Strategy: Full Cartesian (Small/Medium) + `t=3`/`t=2` (Large) + Full Sequences

- **Small & medium clusters (automatic 100% Full Cartesian):** When a dialog, toolbar, or export panel has a bounded valid state space (≤ 64 valid combinations in `--mode exhaustive`, or ≤ 512 in `--mode full`, customizable via `--full-threshold`), `interaction_matrix.py` enumerates **literally 100% of all constraint-valid permutations** (`category: "full_cartesian"`).
- **Large clusters (graceful `t=3` + `t=2` fallback):** When a cluster exceeds `full_threshold`, `interaction_matrix.py` falls back cleanly to **100% valid pairwise (`t=2`) + 3-way (`t=3`) covering arrays** and records the exact per-cluster strategy in `summary.cluster_state_space_audit`.
- **Every-Toggle Reversibility & Sequence Permutations:**
  - Tests `Toggle_i=ON → Partner=ON → Toggle_i=OFF` for **every** boolean toggle in every cluster (catching stale side-effect leaks).
  - Tests all-pair **Order Independence** (`B then A` == `A then B`), **Mode-Switch Round-Trips** (`Mode A → mutate toggle → Mode B → Mode A`), **Undo/Redo Round-Trips** (when `app.supports_undo_redo` is `true` or an Undo control is present), and **Rapid Double-Trigger Re-Entrancy** on export triggers (`exhaustive` / `full`).
  - Crosses Global Modes (Light/Dark, Viewport, Orientation, `AX5`, App Preferences) against representative controls from **every** feature cluster.

## 4. Generating the Pre-Execution Matrix & Verifying 100% Execution Completeness

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py generate-matrix \
  --inventory interaction-inventory.json \
  --out-json expected-outcomes-matrix.json \
  --out-md expected-outcomes-matrix.md \
  --mode exhaustive   # or --mode full --full-threshold 256
```

After execution, run the mechanical execution completeness gate before closing the audit:

```sh
python3 ~/.gemini/config/skills/real-user-audit/scripts/real_user_audit.py verify-completeness \
  --matrix expected-outcomes-matrix.json \
  --ledger audit-ledger.jsonl
```

`verify-completeness` exits non-zero if ledger integrity fails, any planned case in `expected-outcomes-matrix.json` is absent from `audit-ledger.jsonl`, or any executed non-blocked export case lacks an `export_oracle` verdict and hashed export artifact in `evidence_digests`.
