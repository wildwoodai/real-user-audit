#!/usr/bin/env python3
"""Interaction-surface validator, full-Cartesian & t-way combinatorial generator,
expected-outcome oracle resolver, and live-tree inventory completeness auditor.

Strictly stdlib-only Python 3.11+. Given an `interaction-inventory.json` describing an app's
screens/surfaces, controls (buttons, toggles, switches, radios, dropdowns, sliders, steppers,
inputs, menus, shortcuts, gestures), constraints (`requires`, `excludes`, `mutually_exclusive`,
`disabled_when`, `hidden_when`, `auto_updates`), `combination_rules`, and `export_channels`:
  1. Auto-expands standard boundary domains for continuous controls (`slider`, `stepper`, `text_input`)
  2. Mechanically audits live AX / DOM+ARIA / XCUI snapshots & macOS menu dumps against the inventory
     (`audit_inventory_coverage`) so zero visible buttons/toggles/sliders/menus are silently missed
  3. Generates deterministic pre-execution test matrices across 4 coverage modes:
       - `smoke`: default baseline + 100% single controls + critical export triggers
       - `standard`: 100% single controls + 100% pairwise (`t=2`) + high-risk `t=3` + conflict guards + reversibility
       - `exhaustive`: automatic 100% FULL valid Cartesian enumeration for clusters <= `full_threshold` (default 64),
         `t=3` + `t=2` for larger clusters, full-toggle reversibility, order-independence, undo/redo, mode round-trips,
         rapid-input re-entrancy, and all-cluster global-mode sweeps
       - `full`: 100% FULL valid Cartesian enumeration per cluster up to `full_threshold` (default 512) with
         explicit state-space audit and graceful `t=3`+`t=2` fallback only when a cluster exceeds safety cap
  4. Resolves compositional `expected_display` and `expected_export` outcomes BEFORE execution
"""

from __future__ import annotations

import copy
import itertools
import json
import random
import re
from pathlib import Path
from typing import Any, Sequence

from audit_core import ORACLE_BASES, PLATFORMS, _extract_ui_nodes, _normalize_ui_node

VALID_CONTROL_KINDS: tuple[str, ...] = (
    "button",
    "toggle",
    "checkbox",
    "radio",
    "segmented",
    "dropdown",
    "slider",
    "stepper",
    "text_input",
    "file_picker",
    "menu_item",
    "shortcut",
    "gesture",
    "drag_drop",
    "deep_link",
    "export_trigger",
    "navigation",
    "mode",
)

VALID_CONSTRAINT_TYPES: tuple[str, ...] = (
    "requires",
    "excludes",
    "mutually_exclusive",
    "disabled_when",
    "hidden_when",
    "auto_updates",
)

VALID_COVERAGE_MODES: tuple[str, ...] = ("smoke", "standard", "exhaustive", "full")

_DEFAULT_TEXT_BOUNDARIES: list[str] = [
    "",
    "Sample Audit Text",
    "Unicode — 日本語 🎨 12345",
    "   ",
]


# ---------------------------------------------------------------------------
# Condition / Predicate Matching
# ---------------------------------------------------------------------------


def _value_matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        if "in" in expected:
            return actual in expected["in"]
        if "not_in" in expected:
            return actual not in expected["not_in"]
        if "not" in expected:
            return actual != expected["not"]
        if "eq" in expected:
            return actual == expected["eq"]
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def matches_condition(
    assignment: dict[str, Any],
    condition: dict[str, Any],
    *,
    partial_ok: bool = False,
) -> bool:
    if not condition:
        return True
    for ctrl_id, expected in condition.items():
        if ctrl_id not in assignment:
            return False
        if not _value_matches(assignment[ctrl_id], expected):
            return False
    return True


def is_valid_assignment(
    assignment: dict[str, Any],
    constraints: Sequence[dict[str, Any]],
) -> bool:
    """Check whether a partial or full assignment obeys all hard validity constraints."""
    for c in constraints:
        ctype = str(c.get("type", ""))
        if ctype == "excludes":
            when = c.get("when") or {}
            forbid = c.get("forbid") or {}
            if matches_condition(assignment, when) and matches_condition(assignment, forbid):
                return False
        elif ctype == "mutually_exclusive":
            items = c.get("items") or []
            matched = 0
            for item in items:
                if isinstance(item, dict) and matches_condition(assignment, item):
                    matched += 1
                    if matched >= 2:
                        return False
        elif ctype == "requires":
            when = c.get("when") or {}
            req = c.get("require") or {}
            if matches_condition(assignment, when):
                for req_k, req_v in req.items():
                    if req_k in assignment and not _value_matches(assignment[req_k], req_v):
                        return False
        elif ctype in ("disabled_when", "hidden_when"):
            when = c.get("when") or {}
            targets = c.get("targets") or ([c["target"]] if c.get("target") else [])
            allowed_when_inactive = c.get("inactive_values", [False, None, "", "none", "off"])
            if matches_condition(assignment, when):
                for t in targets:
                    if t in assignment and assignment[t] not in allowed_when_inactive:
                        return False
    return True


def evaluate_state_constraints(
    assignment: dict[str, Any],
    constraints: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Compute auto-updated values, disabled controls, and hidden controls."""
    effective = dict(assignment)
    disabled: list[str] = []
    hidden: list[str] = []
    auto_applied: list[dict[str, Any]] = []

    for c in constraints:
        ctype = str(c.get("type", ""))
        when = c.get("when") or {}
        if ctype == "auto_updates" and matches_condition(effective, when):
            updates = c.get("set") or {}
            for k, v in updates.items():
                if effective.get(k) != v:
                    effective[k] = v
                    auto_applied.append({"control": k, "value": v, "rule_id": c.get("id", "")})

    for c in constraints:
        ctype = str(c.get("type", ""))
        when = c.get("when") or {}
        if ctype == "disabled_when" and matches_condition(effective, when):
            targets = c.get("targets") or ([c["target"]] if c.get("target") else [])
            for t in targets:
                if t not in disabled:
                    disabled.append(t)
        elif ctype == "hidden_when" and matches_condition(effective, when):
            targets = c.get("targets") or ([c["target"]] if c.get("target") else [])
            for t in targets:
                if t not in hidden:
                    hidden.append(t)

    return {
        "effective_values": effective,
        "disabled_controls": sorted(disabled),
        "hidden_controls": sorted(hidden),
        "auto_applied": auto_applied,
    }


# ---------------------------------------------------------------------------
# Automatic Boundary Domain Expansion & Inventory Validation
# ---------------------------------------------------------------------------


def _dedup_preserve(items: Sequence[Any]) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for x in items:
        sig = json.dumps(x, sort_keys=True)
        if sig not in seen:
            seen.add(sig)
            out.append(x)
    return out


def _control_domain(ctrl: dict[str, Any], *, auto_expand_boundaries: bool = True) -> list[Any]:
    vals = ctrl.get("values")
    if isinstance(vals, list) and len(vals) > 0:
        return list(vals)

    kind = str(ctrl.get("kind", ""))
    if kind in ("toggle", "checkbox"):
        return [False, True]

    if auto_expand_boundaries:
        rng = ctrl.get("range")
        if kind == "slider":
            if isinstance(rng, dict) and "min" in rng and "max" in rng:
                lo = float(rng["min"])
                hi = float(rng["max"])
                mid = float(rng.get("default", ctrl.get("default_value", (lo + hi) / 2.0)))
                q1 = round(lo + (hi - lo) * 0.25, 4)
                q3 = round(lo + (hi - lo) * 0.75, 4)
                pts = [lo, q1, mid, q3, hi]
                if all(float(p).is_integer() for p in pts):
                    pts = [int(p) for p in pts]
                return _dedup_preserve(pts)
            return [0.0, 0.25, 0.5, 0.75, 1.0]

        if kind == "stepper":
            if isinstance(rng, dict) and "min" in rng and "max" in rng:
                lo = rng["min"]
                hi = rng["max"]
                step = rng.get("step", 1)
                default = rng.get("default", ctrl.get("default_value", lo))
                return _dedup_preserve([lo, default, min(hi, lo + step), hi])
            return [0, 1, 2, 10]

        if kind == "text_input":
            samples = list(_DEFAULT_TEXT_BOUNDARIES)
            if "default_value" in ctrl and ctrl["default_value"] not in samples:
                samples.insert(0, ctrl["default_value"])
            for inv_v in ctrl.get("invalid_values") or []:
                samples.append(inv_v)
            return _dedup_preserve(samples)

    if "default_value" in ctrl:
        return [ctrl["default_value"]]
    return ["trigger"]


def _control_default(ctrl: dict[str, Any]) -> Any:
    if "default_value" in ctrl:
        return ctrl["default_value"]
    rng = ctrl.get("range")
    if isinstance(rng, dict) and "default" in rng:
        return rng["default"]
    dom = _control_domain(ctrl)
    return dom[0]


def validate_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    """Validate interaction-inventory.json and return errors, warnings, and summary stats."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(inventory, dict):
        return {"valid": False, "errors": ["Inventory must be a JSON object"], "warnings": [], "summary": {}}

    app = inventory.get("app")
    if not isinstance(app, dict):
        errors.append("Missing required 'app' object")
    else:
        if not app.get("name"):
            errors.append("app.name is required")
        platform = app.get("platform")
        if platform not in PLATFORMS:
            errors.append(f"app.platform must be one of {PLATFORMS}; got {platform!r}")

    controls = inventory.get("controls")
    if not isinstance(controls, list) or not controls:
        errors.append("controls must be a non-empty list")
        controls = []

    seen_ids: set[str] = set()
    control_map: dict[str, dict[str, Any]] = {}
    inferred_controls = 0
    auto_expanded_controls = 0
    for idx, ctrl in enumerate(controls):
        if not isinstance(ctrl, dict):
            errors.append(f"controls[{idx}] must be an object")
            continue
        cid = str(ctrl.get("id") or "").strip()
        if not cid:
            errors.append(f"controls[{idx}].id is required")
            continue
        if cid in seen_ids:
            errors.append(f"Duplicate control id: {cid!r}")
        seen_ids.add(cid)
        control_map[cid] = ctrl

        kind = str(ctrl.get("kind") or "")
        if kind not in VALID_CONTROL_KINDS:
            errors.append(f"Control {cid!r} has invalid kind {kind!r}; expected one of {VALID_CONTROL_KINDS}")

        basis = str(ctrl.get("oracle_basis") or "Source rule")
        if basis not in ORACLE_BASES:
            errors.append(f"Control {cid!r} has invalid oracle_basis {basis!r}; expected one of {ORACLE_BASES}")
        if basis == "Inferred":
            inferred_controls += 1

        if not ctrl.get("values") and kind in ("slider", "stepper", "text_input"):
            auto_expanded_controls += 1

        if not ctrl.get("effects"):
            warnings.append(f"Control {cid!r} has no declared 'effects' (display/export expected outcome)")

    constraints = inventory.get("constraints") or []
    if not isinstance(constraints, list):
        errors.append("constraints must be a list")
        constraints = []
    for idx, c in enumerate(constraints):
        if not isinstance(c, dict):
            errors.append(f"constraints[{idx}] must be an object")
            continue
        ctype = str(c.get("type") or "")
        if ctype not in VALID_CONSTRAINT_TYPES:
            errors.append(f"constraints[{idx}].type invalid: {ctype!r}")

    export_channels = inventory.get("export_channels") or []
    if not isinstance(export_channels, list):
        errors.append("export_channels must be a list")
        export_channels = []
    for idx, ch in enumerate(export_channels):
        if not isinstance(ch, dict):
            errors.append(f"export_channels[{idx}] must be an object")
            continue
        trig = ch.get("trigger_control_id")
        if trig and trig not in control_map:
            errors.append(f"export_channels[{idx}] references unknown trigger_control_id {trig!r}")
        for aff in ch.get("affector_control_ids") or []:
            if aff not in control_map:
                errors.append(f"export_channels[{idx}] references unknown affector_control_id {aff!r}")

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "summary": {
            "control_count": len(control_map),
            "constraint_count": len(constraints),
            "export_channel_count": len(export_channels),
            "inferred_control_count": inferred_controls,
            "auto_expanded_boundary_controls": auto_expanded_controls,
        },
    }


# ---------------------------------------------------------------------------
# Mechanical Live-Tree & Menu-Bar Inventory Completeness Auditor
# ---------------------------------------------------------------------------

_INTERACTIVE_ROLES = {
    "axbutton", "axcheckbox", "axradiobutton", "axpopupbutton", "axmenubutton",
    "axslider", "axincrementor", "axtextfield", "axtextarea", "axcombobox",
    "axdisclosuretriangle", "axtab", "axmenuitem", "axlink", "axsegmentedcontrol",
    "axswitch", "axcolorwell",
    "button", "checkbox", "radio", "switch", "toggle", "slider", "stepper",
    "input", "textbox", "searchbox", "search", "select", "combobox", "listbox",
    "tab", "menuitem", "menuitemcheckbox", "menuitemradio", "link", "segmented",
    "picker", "spinbutton", "summary", "textarea", "a",
}

_OS_BOILERPLATE_MENU_PREFIXES = (
    "apple >",
    "services >",
    "window > minimize",
    "window > zoom",
    "window > bring all to front",
    "help > search",
)


def _norm_tok(s: Any) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip().lower()


def _extract_menu_paths(menu_obj: Any, prefix: str = "") -> list[dict[str, Any]]:
    """Flatten macOS `mac_desktop_cu menu --list` JSON into actionable leaf menu items."""
    out: list[dict[str, Any]] = []
    if isinstance(menu_obj, dict):
        # Direct list under "items" / "menus" / "menu_bar" / "children"
        for k in ("menus", "menu_bar", "items", "children"):
            val = menu_obj.get(k)
            if isinstance(val, list):
                title = str(menu_obj.get("title") or "").strip()
                next_prefix = f"{prefix} > {title}" if (prefix and title) else (title or prefix)
                for child in val:
                    out.extend(_extract_menu_paths(child, next_prefix))
                return out
        # Leaf menu item dict
        path_str = str(menu_obj.get("path") or "").strip()
        title = str(menu_obj.get("title") or "").strip()
        if not path_str and title:
            path_str = f"{prefix} > {title}" if prefix else title
        if path_str and not menu_obj.get("is_separator", False) and title != "":
            out.append(
                {
                    "source": "menu_bar",
                    "role": "menu_item",
                    "menu_path": path_str,
                    "label": title,
                    "identifier": str(menu_obj.get("identifier") or ""),
                    "enabled": bool(menu_obj.get("enabled", True)),
                }
            )
    elif isinstance(menu_obj, list):
        for item in menu_obj:
            out.extend(_extract_menu_paths(item, prefix))
    return out


def audit_inventory_coverage(
    inventory: dict[str, Any],
    *,
    snapshots: Sequence[tuple[str, dict[str, Any]]] = (),
    menu_dumps: Sequence[tuple[str, Any]] = (),
    ignore_os_boilerplate_menus: bool = True,
) -> dict[str, Any]:
    """Mechanically diff live AX/DOM/XCUI snapshots & macOS menu dumps against interaction-inventory.json.

    Catches any visible interactive button, toggle, slider, input, tab, or menu item that was
    never added to the inventory — plus any inventory control never observed in live snapshots.
    """
    controls = inventory.get("controls") or []
    inv_tokens: list[tuple[str, set[str]]] = []
    for ctrl in controls:
        cid = str(ctrl.get("id") or "")
        toks: set[str] = {_norm_tok(cid)}
        loc = ctrl.get("locator")
        if isinstance(loc, dict):
            for k in ("identifier", "selector", "menu_path", "label", "title", "name", "id", "testId"):
                if loc.get(k):
                    v = _norm_tok(loc[k])
                    toks.add(v)
                    # Also strip leading # or [data-testid="..."] so DOM ids match selectors
                    if v.startswith("#"):
                        toks.add(v[1:])
                    m = re.search(r'data-testid\s*=\s*["\']([^"\']+)["\']', v)
                    if m:
                        toks.add(m.group(1))
        elif isinstance(loc, str) and loc.strip():
            v = _norm_tok(loc)
            toks.add(v)
            if v.startswith("#"):
                toks.add(v[1:])
        for k in ("label", "title", "name"):
            if ctrl.get(k):
                toks.add(_norm_tok(ctrl[k]))
        toks.discard("")
        inv_tokens.append((cid, toks))

    observed: list[dict[str, Any]] = []
    seen_obs_keys: set[str] = set()

    for src_name, snap in snapshots:
        for raw in _extract_ui_nodes(snap):
            norm = _normalize_ui_node(raw)
            role_low = _norm_tok(norm.get("role"))
            is_interactive = bool(raw.get("interactive")) or (role_low in _INTERACTIVE_ROLES)
            if not is_interactive:
                continue
            ident = _norm_tok(norm.get("identifier"))
            sel = _norm_tok(raw.get("selector"))
            lbl = _norm_tok(norm.get("label") or norm.get("title") or norm.get("text"))
            if not (ident or sel or lbl):
                continue
            dedup_key = f"ui:{role_low}:{ident or sel or lbl}"
            if dedup_key in seen_obs_keys:
                continue
            seen_obs_keys.add(dedup_key)
            observed.append(
                {
                    "source": src_name,
                    "kind": "ui_control",
                    "role": norm.get("role", ""),
                    "identifier": norm.get("identifier", ""),
                    "selector": raw.get("selector", ""),
                    "label": norm.get("label") or norm.get("title") or norm.get("text") or "",
                    "enabled": norm.get("enabled", True),
                    "_match_tokens": {t for t in (ident, sel, sel.lstrip("#") if sel.startswith("#") else "", lbl) if t},
                }
            )

    for src_name, mobj in menu_dumps:
        for item in _extract_menu_paths(mobj):
            mpath_low = _norm_tok(item["menu_path"])
            if ignore_os_boilerplate_menus and any(mpath_low.startswith(p) for p in _OS_BOILERPLATE_MENU_PREFIXES):
                continue
            dedup_key = f"menu:{mpath_low}"
            if dedup_key in seen_obs_keys:
                continue
            seen_obs_keys.add(dedup_key)
            observed.append(
                {
                    "source": src_name,
                    "kind": "menu_item",
                    "role": "menu_item",
                    "menu_path": item["menu_path"],
                    "identifier": item.get("identifier", ""),
                    "label": item.get("label", ""),
                    "enabled": item.get("enabled", True),
                    "_match_tokens": {t for t in (mpath_low, _norm_tok(item.get("identifier")), _norm_tok(item.get("label"))) if t},
                }
            )

    matched_inv_ids: set[str] = set()
    uninventoried: list[dict[str, Any]] = []
    matched_count = 0

    for obs in observed:
        otoks = obs["_match_tokens"]
        hit_cid = None
        for cid, itoks in inv_tokens:
            if otoks & itoks:
                hit_cid = cid
                break
        if hit_cid is not None:
            matched_count += 1
            matched_inv_ids.add(hit_cid)
        else:
            clean_obs = {k: v for k, v in obs.items() if not k.startswith("_")}
            uninventoried.append(clean_obs)

    # Controls declared in inventory (excluding abstract global_mode/shortcut/deep_link) not seen in snapshots
    unobserved_controls: list[str] = []
    for ctrl in controls:
        cid = str(ctrl.get("id") or "")
        if ctrl.get("global_mode") or ctrl.get("kind") in ("mode", "shortcut", "deep_link", "gesture", "drag_drop"):
            continue
        if cid not in matched_inv_ids:
            unobserved_controls.append(cid)

    total_obs = len(observed)
    cov_pct = round(100.0 * matched_count / total_obs, 2) if total_obs else 100.0
    return {
        "passed": len(uninventoried) == 0,
        "observed_interactive_count": total_obs,
        "matched_count": matched_count,
        "uninventoried_count": len(uninventoried),
        "inventory_coverage_pct": cov_pct,
        "uninventoried_controls": uninventoried,
        "unobserved_inventory_controls": unobserved_controls,
    }


# ---------------------------------------------------------------------------
# Full Valid Cartesian Enumerator & Deterministic t-Way Covering Array
# ---------------------------------------------------------------------------


def enumerate_all_valid_assignments(
    controls: Sequence[dict[str, Any]],
    constraints: Sequence[dict[str, Any]] = (),
    *,
    limit: int | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Enumerate all constraint-valid full Cartesian assignments up to `limit`.

    Returns `(assignments, truncated)` where `truncated=True` iff more than `limit`
    valid combinations exist.
    """
    param_order = [str(c["id"]) for c in controls]
    domains = {str(c["id"]): _control_domain(c) for c in controls}
    results: list[dict[str, Any]] = []
    truncated = False

    def _dfs(idx: int, current: dict[str, Any]) -> None:
        nonlocal truncated
        if truncated:
            return
        if idx == len(param_order):
            if is_valid_assignment(current, constraints):
                if limit is not None and len(results) >= limit:
                    truncated = True
                    return
                results.append(dict(current))
            return
        p = param_order[idx]
        for val in domains[p]:
            current[p] = val
            if is_valid_assignment(current, constraints):
                _dfs(idx + 1, current)
                if truncated:
                    break
        current.pop(p, None)

    if param_order:
        _dfs(0, {})
    return results, truncated


def _tuple_key(pairs: Sequence[tuple[str, Any]]) -> tuple[tuple[str, str], ...]:
    return tuple((k, json.dumps(v, sort_keys=True)) for k, v in pairs)


def _complete_valid_assignment(
    partial: dict[str, Any],
    param_order: Sequence[str],
    domains: dict[str, list[Any]],
    defaults: dict[str, Any],
    constraints: Sequence[dict[str, Any]],
) -> dict[str, Any] | None:
    missing = [p for p in param_order if p not in partial]
    if not missing:
        return dict(partial) if is_valid_assignment(partial, constraints) else None

    p = missing[0]
    ordered_vals = [defaults[p]] + [v for v in domains[p] if v != defaults[p]]
    for v in ordered_vals:
        candidate = dict(partial)
        candidate[p] = v
        if not is_valid_assignment(candidate, constraints):
            continue
        solved = _complete_valid_assignment(candidate, param_order, domains, defaults, constraints)
        if solved is not None:
            return solved
    return None


def generate_covering_array(
    controls: Sequence[dict[str, Any]],
    *,
    t: int = 2,
    constraints: Sequence[dict[str, Any]] = (),
    max_cases: int | None = None,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Generate a deterministic t-way (t=2 pairwise or t=3 three-way) covering array obeying constraints."""
    param_order = [str(c["id"]) for c in controls]
    domains = {str(c["id"]): _control_domain(c) for c in controls}
    defaults = {str(c["id"]): _control_default(c) for c in controls}

    eff_t = min(max(1, int(t)), len(param_order))
    if not param_order:
        return [], {"t": eff_t, "valid_tuples_total": 0, "valid_tuples_covered": 0, "coverage_pct": 100.0}

    uncovered: dict[tuple[tuple[str, str], ...], dict[str, Any]] = {}
    for combo_ids in itertools.combinations(param_order, eff_t):
        value_lists = [domains[cid] for cid in combo_ids]
        for vals in itertools.product(*value_lists):
            partial = dict(zip(combo_ids, vals))
            if not is_valid_assignment(partial, constraints):
                continue
            if _complete_valid_assignment(partial, param_order, domains, defaults, constraints) is None:
                continue
            key = _tuple_key(sorted(partial.items()))
            uncovered[key] = partial

    total_valid = len(uncovered)
    if total_valid == 0:
        return [], {"t": eff_t, "valid_tuples_total": 0, "valid_tuples_covered": 0, "coverage_pct": 100.0}

    rng = random.Random(int(seed))
    cases: list[dict[str, Any]] = []
    remaining = dict(uncovered)

    def _covered_keys(row: dict[str, Any]) -> list[tuple[tuple[str, str], ...]]:
        return [k for k, tup in remaining.items() if all(row.get(pk) == pv for pk, pv in tup.items())]

    while remaining:
        if max_cases is not None and len(cases) >= max_cases:
            break

        seed_key = next(iter(remaining))
        row = dict(remaining[seed_key])
        unassigned = [p for p in param_order if p not in row]
        rng.shuffle(unassigned)
        unassigned.sort(key=lambda p: -len(domains[p]))

        for p in unassigned:
            best_val = None
            best_score = -1
            for val in domains[p]:
                trial = dict(row)
                trial[p] = val
                if not is_valid_assignment(trial, constraints):
                    continue
                if _complete_valid_assignment(trial, param_order, domains, defaults, constraints) is None:
                    continue
                score = 0
                for tup in remaining.values():
                    if p not in tup or tup[p] != val:
                        continue
                    compatible = True
                    all_set = True
                    for tk, tv in tup.items():
                        if tk in trial:
                            if trial[tk] != tv:
                                compatible = False
                                break
                        else:
                            all_set = False
                    if compatible:
                        score += 10 if all_set else 1
                if score > best_score:
                    best_score = score
                    best_val = val

            if best_val is not None:
                row[p] = best_val
            else:
                completed = _complete_valid_assignment(row, param_order, domains, defaults, constraints)
                if completed is None:
                    break
                row = completed
                break

        completed_row = _complete_valid_assignment(row, param_order, domains, defaults, constraints)
        if completed_row is None:
            remaining.pop(seed_key, None)
            continue

        covered_now = _covered_keys(completed_row)
        if not covered_now:
            remaining.pop(seed_key, None)
            continue

        cases.append(completed_row)
        for k in covered_now:
            remaining.pop(k, None)

    covered_count = total_valid - len(remaining)
    pct = round(100.0 * covered_count / total_valid, 2) if total_valid else 100.0
    return cases, {
        "t": eff_t,
        "valid_tuples_total": total_valid,
        "valid_tuples_covered": covered_count,
        "coverage_pct": pct,
        "case_count": len(cases),
    }


# ---------------------------------------------------------------------------
# Compositional Expected-Outcome Resolution (Display & File Exports)
# ---------------------------------------------------------------------------


def _extract_effect_for_value(effect_spec: Any, value: Any) -> Any:
    if effect_spec is None:
        return None
    if isinstance(effect_spec, dict) and "by_value" in effect_spec and isinstance(effect_spec["by_value"], dict):
        by_val = effect_spec["by_value"]
        key_candidates = [value, str(value), str(value).lower()]
        if isinstance(value, bool):
            key_candidates.extend(["true" if value else "false", "on" if value else "off"])
        for kc in key_candidates:
            if kc in by_val:
                return copy.deepcopy(by_val[kc])
        return copy.deepcopy(effect_spec.get("default"))
    if isinstance(effect_spec, dict):
        val_str = str(value).lower() if isinstance(value, bool) else str(value)
        if val_str in ("true", "false") and set(effect_spec.keys()).issubset({"true", "false"}):
            return copy.deepcopy(effect_spec[val_str])
    return copy.deepcopy(effect_spec)


def _merge_export_assertions(base: dict[str, Any], addition: Any) -> dict[str, Any]:
    if not isinstance(addition, dict):
        if isinstance(addition, str) and addition.strip():
            base.setdefault("notes", []).append(addition.strip())
        return base
    for k, v in addition.items():
        if k in ("required_substrings", "forbidden_substrings", "required_keys", "required_columns", "required_members", "notes"):
            lst = base.setdefault(k, [])
            items = v if isinstance(v, list) else [v]
            for item in items:
                if item not in lst:
                    lst.append(item)
        elif k == "row_predicates" and isinstance(v, dict):
            base.setdefault("row_predicates", {}).update(v)
        else:
            base[k] = copy.deepcopy(v)
    return base


def _rank_oracle_basis(bases: Sequence[str]) -> str:
    if not bases:
        return "Inferred"
    for b in ("Inferred", "Domain invariant", "UI contract", "Source rule"):
        if b in bases:
            return b
    return bases[0]


def resolve_expected_outcomes(
    assignment: dict[str, Any],
    *,
    control_map: dict[str, dict[str, Any]],
    constraints: Sequence[dict[str, Any]],
    combination_rules: Sequence[dict[str, Any]],
    export_channel: dict[str, Any] | None = None,
    conflict_guard_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compose expected_display and expected_export deterministically BEFORE execution."""
    c_eval = evaluate_state_constraints(assignment, constraints)
    effective = c_eval["effective_values"]
    disabled = set(c_eval["disabled_controls"])
    hidden = set(c_eval["hidden_controls"])

    display_assertions: list[str] = []
    export_assertions: dict[str, Any] = {}
    visual_oracle: dict[str, Any] = {}
    audio_assertions: list[str] = []
    persistence_assertions: list[str] = []
    oracle_bases: list[str] = []

    for cid, val in sorted(effective.items()):
        ctrl = control_map.get(cid)
        if not ctrl or cid in hidden:
            continue
        oracle_bases.append(str(ctrl.get("oracle_basis") or "Source rule"))
        effects = ctrl.get("effects") or {}

        disp_eff = _extract_effect_for_value(effects.get("display"), val)
        if isinstance(disp_eff, str) and disp_eff.strip():
            display_assertions.append(f"[{cid}={val}] {disp_eff.strip()}")
        elif isinstance(disp_eff, list):
            for item in disp_eff:
                display_assertions.append(f"[{cid}={val}] {item}")
        elif isinstance(disp_eff, dict):
            display_assertions.append(f"[{cid}={val}] {json.dumps(disp_eff, sort_keys=True)}")

        exp_eff = _extract_effect_for_value(effects.get("export"), val)
        if exp_eff is not None and cid not in disabled:
            _merge_export_assertions(export_assertions, exp_eff)

        vis_eff = _extract_effect_for_value(effects.get("visual_oracle"), val)
        if isinstance(vis_eff, dict) and cid not in disabled:
            visual_oracle.update(copy.deepcopy(vis_eff))

        aud_eff = _extract_effect_for_value(effects.get("audio"), val)
        if aud_eff:
            audio_assertions.append(f"[{cid}={val}] {aud_eff}")

        pers_eff = _extract_effect_for_value(effects.get("persistence"), val)
        if pers_eff:
            persistence_assertions.append(f"[{cid}={val}] {pers_eff}")

    matched_rules: list[str] = []
    for idx, rule in enumerate(combination_rules):
        if not isinstance(rule, dict):
            continue
        when = rule.get("when") or {}
        if matches_condition(effective, when):
            rid = str(rule.get("id") or f"combo-rule-{idx + 1}")
            matched_rules.append(rid)
            if rule.get("oracle_basis"):
                oracle_bases.append(str(rule["oracle_basis"]))
            rd = rule.get("expected_display")
            if isinstance(rd, str) and rd.strip():
                display_assertions.append(f"[rule:{rid}] {rd.strip()}")
            elif isinstance(rd, list):
                for item in rd:
                    display_assertions.append(f"[rule:{rid}] {item}")
            rexp = rule.get("expected_export")
            if rexp is not None:
                _merge_export_assertions(export_assertions, rexp)
            rvis = rule.get("expected_visual_oracle")
            if isinstance(rvis, dict):
                visual_oracle.update(copy.deepcopy(rvis))

    if conflict_guard_meta:
        display_assertions.append(
            f"[conflict_guard] {conflict_guard_meta.get('expected_guard_behavior', 'Conflicting control must be disabled, hidden, auto-reset, or rejected cleanly without corrupting state.')}"
        )

    expected_display: dict[str, Any] = {
        "control_states": effective,
        "disabled_controls": sorted(disabled),
        "hidden_controls": sorted(hidden),
        "auto_applied": c_eval["auto_applied"],
        "assertions": display_assertions,
        "zero_runtime_errors": True,
    }
    if audio_assertions:
        expected_display["audio_assertions"] = audio_assertions
    if persistence_assertions:
        expected_display["persistence_assertions"] = persistence_assertions

    triggered_export = bool(export_channel is not None and not conflict_guard_meta)
    expected_export: dict[str, Any] = {"triggered": triggered_export}
    if triggered_export and export_channel is not None:
        expected_export["channel_id"] = export_channel.get("id", "export")
        expected_export["trigger_control_id"] = export_channel.get("trigger_control_id")
        expected_export["expected_location"] = export_channel.get("expected_location", "downloads_or_output_dir")
        channel_base: dict[str, Any] = {}
        for rule in export_channel.get("base_assertions") or []:
            _merge_export_assertions(channel_base, rule)
        if isinstance(export_channel.get("oracle_defaults"), dict):
            _merge_export_assertions(channel_base, export_channel["oracle_defaults"])
        _merge_export_assertions(channel_base, export_assertions)
        expected_export["file_assertions"] = channel_base
        expected_export["preview_export_parity"] = bool(export_channel.get("preview_export_parity", True))
        if isinstance(export_channel.get("visual_oracle"), dict) and not visual_oracle:
            visual_oracle.update(copy.deepcopy(export_channel["visual_oracle"]))

    res_out: dict[str, Any] = {
        "expected_display": expected_display,
        "expected_export": expected_export,
        "matched_combination_rules": matched_rules,
        "oracle_basis": _rank_oracle_basis(oracle_bases),
    }
    if visual_oracle and not conflict_guard_meta:
        res_out["expected_visual_oracle"] = visual_oracle
    return res_out


# ---------------------------------------------------------------------------
# Full Matrix Generation (Single + Full-Cartesian/Pairwise/3-Way + Guards + Sequences)
# ---------------------------------------------------------------------------


def _build_steps(
    assignment: dict[str, Any],
    control_map: dict[str, dict[str, Any]],
    export_channel: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for cid, val in assignment.items():
        ctrl = control_map.get(cid, {})
        steps.append(
            {
                "action": "set_control",
                "control_id": cid,
                "kind": ctrl.get("kind", "button"),
                "locator": ctrl.get("locator"),
                "value": val,
            }
        )
    if export_channel and export_channel.get("trigger_control_id"):
        trig_id = str(export_channel["trigger_control_id"])
        trig = control_map.get(trig_id, {})
        steps.append(
            {
                "action": "trigger_export",
                "control_id": trig_id,
                "kind": trig.get("kind", "export_trigger"),
                "locator": trig.get("locator"),
                "channel_id": export_channel.get("id", "export"),
            }
        )
    return steps


def generate_matrix(
    inventory: dict[str, Any],
    *,
    mode: str = "standard",
    seed: int = 42,
    full_threshold: int | None = None,
    max_three_way: int = 64,
    include_personas: bool = False,
) -> dict[str, Any]:
    """Build the complete pre-execution combinatorial expected-outcomes matrix.

    - `smoke`: default baseline + 100% single controls + primary exports
    - `standard`: 100% single + 100% pairwise (`t=2`) + high-risk `t=3` + conflict guards + full-toggle reversibility
    - `exhaustive`: auto-enumerates 100% FULL valid Cartesian combinations for clusters <= `full_threshold` (default 64),
      `t=3` + `t=2` for larger clusters, full-toggle reversibility, order-independence, undo/redo, mode round-trips,
      rapid-input re-entrancy, and all-cluster global-mode crossing
    - `full`: enumerates 100% FULL valid Cartesian combinations per cluster up to `full_threshold` (default 512)
      with fallback to `t=3` + `t=2` only if a cluster exceeds the safety cap
    """
    if mode not in VALID_COVERAGE_MODES:
        raise ValueError(f"Invalid mode {mode!r}; must be one of {VALID_COVERAGE_MODES}")

    validation = validate_inventory(inventory)
    if not validation["valid"]:
        raise ValueError("Invalid interaction inventory: " + "; ".join(validation["errors"]))

    eff_full_threshold = (
        int(full_threshold)
        if full_threshold is not None
        else (512 if mode == "full" else (64 if mode == "exhaustive" else 0))
    )

    app = inventory["app"]
    controls: list[dict[str, Any]] = list(inventory["controls"])
    constraints: list[dict[str, Any]] = list(inventory.get("constraints") or [])
    combination_rules: list[dict[str, Any]] = list(inventory.get("combination_rules") or [])
    export_channels: list[dict[str, Any]] = list(inventory.get("export_channels") or [])

    control_map = {str(c["id"]): c for c in controls}
    global_controls = [c for c in controls if c.get("global_mode") is True]
    trigger_only_ids = {str(ch.get("trigger_control_id")) for ch in export_channels if ch.get("trigger_control_id")}

    groups: dict[str, list[dict[str, Any]]] = {}
    for c in controls:
        if c.get("global_mode") is True:
            continue
        if str(c["id"]) in trigger_only_ids and len(_control_domain(c)) <= 1:
            continue
        gid = str(c.get("group_id") or c.get("surface_id") or "default")
        groups.setdefault(gid, []).append(c)

    group_export_channel: dict[str, dict[str, Any]] = {}
    for ch in export_channels:
        aff_set = set(ch.get("affector_control_ids") or [])
        for gid, gctrls in groups.items():
            if any(str(c["id"]) in aff_set for c in gctrls) or ch.get("group_id") == gid:
                group_export_channel[gid] = ch

    cases: list[dict[str, Any]] = []
    case_counter = 0
    seen_signatures: set[str] = set()

    def _add_case(
        *,
        category: str,
        group_id: str,
        combination: dict[str, Any],
        export_ch: dict[str, Any] | None = None,
        conflict_guard_meta: dict[str, Any] | None = None,
        sequence_steps: list[dict[str, Any]] | None = None,
        compare_against_case_id: str | None = None,
        title: str = "",
        destructive: bool = False,
        dedup: bool = True,
    ) -> str | None:
        nonlocal case_counter
        sig = json.dumps(
            {
                "category": category if not dedup else "state",
                "group": group_id,
                "combo": combination,
                "exp": export_ch.get("id") if export_ch else None,
                "guard": conflict_guard_meta.get("constraint_id") if conflict_guard_meta else None,
            },
            sort_keys=True,
        )
        if dedup and sig in seen_signatures:
            return None
        seen_signatures.add(sig)

        case_counter += 1
        prefix = {
            "baseline": "BASE",
            "single": "SGL",
            "pairwise": "PAIR",
            "three_way": "TRI",
            "full_cartesian": "FULL",
            "global_mode": "MODE",
            "conflict_guard": "GUARD",
            "sequence": "SEQ",
            "persona_beginner": "BEG",
            "persona_pro": "PRO",
        }.get(category, "CHK")
        case_id = f"{prefix}-{case_counter:03d}"

        resolved = resolve_expected_outcomes(
            combination,
            control_map=control_map,
            constraints=constraints,
            combination_rules=combination_rules,
            export_channel=export_ch,
            conflict_guard_meta=conflict_guard_meta,
        )
        if compare_against_case_id and resolved["expected_export"].get("triggered"):
            resolved["expected_export"]["compare_against_case_id"] = compare_against_case_id
            resolved["expected_export"]["expect_different_from_baseline"] = True

        steps = sequence_steps if sequence_steps is not None else _build_steps(combination, control_map, export_ch)
        is_destructive = destructive or any(bool(control_map.get(cid, {}).get("destructive")) for cid in combination)

        cases.append(
            {
                "case_id": case_id,
                "category": category,
                "group_id": group_id,
                "title": title or f"{category}:{group_id}",
                "platform": app["platform"],
                "combination": combination,
                "steps": steps,
                "expected_display": resolved["expected_display"],
                "expected_export": resolved["expected_export"],
                **({"expected_visual_oracle": resolved["expected_visual_oracle"]} if resolved.get("expected_visual_oracle") else {}),
                "matched_combination_rules": resolved["matched_combination_rules"],
                "oracle_basis": resolved["oracle_basis"],
                "destructive": is_destructive,
                **({"conflict_guard": conflict_guard_meta} if conflict_guard_meta else {}),
            }
        )
        return case_id

    group_baseline_ids: dict[str, str] = {}
    pairwise_stats: dict[str, Any] = {}
    three_way_stats: dict[str, Any] = {}
    cluster_state_space_audit: dict[str, Any] = {}
    covered_controls: set[str] = set()

    # 1. Baseline & 100% Single-Control Coverage (including auto-expanded boundaries)
    for gid, gctrls in groups.items():
        ch = group_export_channel.get(gid)
        defaults = {str(c["id"]): _control_default(c) for c in gctrls}
        if not is_valid_assignment(defaults, constraints):
            param_order = [str(c["id"]) for c in gctrls]
            domains = {str(c["id"]): _control_domain(c) for c in gctrls}
            solved = _complete_valid_assignment({}, param_order, domains, defaults, constraints)
            if solved:
                defaults = solved

        base_id = _add_case(
            category="baseline",
            group_id=gid,
            combination=defaults,
            export_ch=ch,
            title=f"Default baseline ({gid})",
            dedup=True,
        )
        if base_id:
            group_baseline_ids[gid] = base_id
            covered_controls.update(defaults.keys())

        for ctrl in gctrls:
            cid = str(ctrl["id"])
            dom = _control_domain(ctrl)
            def_val = defaults.get(cid, _control_default(ctrl))
            covered_controls.add(cid)
            for val in dom:
                if val == def_val and len(dom) > 1:
                    continue
                combo = dict(defaults)
                combo[cid] = val
                if not is_valid_assignment(combo, constraints):
                    param_order = [str(c["id"]) for c in gctrls]
                    domains = {str(c["id"]): _control_domain(c) for c in gctrls}
                    solved = _complete_valid_assignment({cid: val}, param_order, domains, defaults, constraints)
                    if solved is None:
                        continue
                    combo = solved
                _add_case(
                    category="single",
                    group_id=gid,
                    combination=combo,
                    export_ch=ch if (ch and cid in (ch.get("affector_control_ids") or [])) else None,
                    compare_against_case_id=group_baseline_ids.get(gid),
                    title=f"Single control {cid}={val}",
                    dedup=True,
                )

    for ch in export_channels:
        trig_id = str(ch.get("trigger_control_id") or "")
        if trig_id and trig_id not in covered_controls:
            covered_controls.add(trig_id)
            _add_case(
                category="single",
                group_id=str(ch.get("group_id") or "export"),
                combination={trig_id: "trigger"},
                export_ch=ch,
                title=f"Export trigger {trig_id}",
                dedup=True,
            )

    # 2. Smart Full-Cartesian vs. Pairwise (t=2) & 3-Way (t=3) Coverage per Cluster
    if mode in ("standard", "exhaustive", "full"):
        for gid, gctrls in groups.items():
            multi_val = [c for c in gctrls if len(_control_domain(c)) >= 2]
            if len(multi_val) < 2:
                continue
            ch = group_export_channel.get(gid)
            base_defaults = {str(c["id"]): _control_default(c) for c in gctrls}

            used_full = False
            if eff_full_threshold > 0:
                all_valid, truncated = enumerate_all_valid_assignments(
                    multi_val, constraints, limit=eff_full_threshold
                )
                if not truncated and all_valid:
                    used_full = True
                    cluster_state_space_audit[gid] = {
                        "strategy": "full_cartesian_100pct",
                        "valid_combinations_total": len(all_valid),
                        "valid_combinations_covered": len(all_valid),
                        "full_coverage_pct": 100.0,
                    }
                    pairwise_stats[gid] = {
                        "t": len(multi_val),
                        "valid_tuples_total": len(all_valid),
                        "valid_tuples_covered": len(all_valid),
                        "coverage_pct": 100.0,
                        "case_count": len(all_valid),
                    }
                    for idx, row in enumerate(all_valid, start=1):
                        full_combo = dict(base_defaults)
                        full_combo.update(row)
                        _add_case(
                            category="full_cartesian",
                            group_id=gid,
                            combination=full_combo,
                            export_ch=ch,
                            compare_against_case_id=group_baseline_ids.get(gid),
                            title=f"Full Cartesian {gid} #{idx}/{len(all_valid)}",
                            dedup=True,
                        )
                else:
                    cluster_state_space_audit[gid] = {
                        "strategy": "t3_plus_t2_covering_fallback",
                        "exceeded_full_threshold": eff_full_threshold,
                        "note": f"Valid state space exceeded full_threshold={eff_full_threshold}; using t=2 & t=3 covering arrays.",
                    }

            if not used_full:
                rows_t2, stats_t2 = generate_covering_array(multi_val, t=2, constraints=constraints, seed=seed)
                pairwise_stats[gid] = stats_t2
                for idx, row in enumerate(rows_t2, start=1):
                    full_combo = dict(base_defaults)
                    full_combo.update(row)
                    _add_case(
                        category="pairwise",
                        group_id=gid,
                        combination=full_combo,
                        export_ch=ch,
                        compare_against_case_id=group_baseline_ids.get(gid),
                        title=f"Pairwise {gid} #{idx}",
                        dedup=True,
                    )

                is_high_risk = any(bool(c.get("high_risk")) for c in gctrls) or bool(ch and ch.get("high_risk"))
                run_t3 = len(multi_val) >= 3 and (
                    mode in ("exhaustive", "full") or (mode == "standard" and is_high_risk)
                )
                if run_t3:
                    rows_t3, stats_t3 = generate_covering_array(
                        multi_val, t=3, constraints=constraints, max_cases=max_three_way, seed=seed + 7
                    )
                    three_way_stats[gid] = stats_t3
                    for idx, row in enumerate(rows_t3, start=1):
                        full_combo = dict(base_defaults)
                        full_combo.update(row)
                        _add_case(
                            category="three_way",
                            group_id=gid,
                            combination=full_combo,
                            export_ch=ch,
                            compare_against_case_id=group_baseline_ids.get(gid),
                            title=f"3-way {gid} #{idx}",
                            dedup=True,
                        )
                if gid not in cluster_state_space_audit:
                    cluster_state_space_audit[gid] = {
                        "strategy": "t3_plus_t2_covering" if run_t3 else "t2_pairwise_covering",
                        "pairwise_coverage_pct": stats_t2["coverage_pct"],
                    }

    # 3. Cross-Cluster Global Modes (crosses Global Modes against EVERY feature cluster!)
    if global_controls:
        for gc in global_controls:
            covered_controls.add(str(gc["id"]))
        if mode == "smoke":
            g_defaults = {str(c["id"]): _control_default(c) for c in global_controls}
            for gc in global_controls:
                cid = str(gc["id"])
                for val in _control_domain(gc):
                    combo = dict(g_defaults)
                    combo[cid] = val
                    _add_case(
                        category="global_mode",
                        group_id="global_modes",
                        combination=combo,
                        title=f"Global mode {cid}={val}",
                        dedup=True,
                    )
        else:
            # Cross global modes with representative controls from EVERY cluster (not capped at 2!)
            cluster_reps: list[dict[str, Any]] = []
            for gid, gctrls in groups.items():
                mv = [c for c in gctrls if len(_control_domain(c)) >= 2]
                if mv:
                    cluster_reps.append(mv[0])
            reps = list(global_controls) + cluster_reps
            rows_gm, stats_gm = generate_covering_array(
                reps, t=2, constraints=constraints, max_cases=max(16, len(reps) * 3), seed=seed + 19
            )
            pairwise_stats["global_modes"] = stats_gm
            for idx, row in enumerate(rows_gm, start=1):
                _add_case(
                    category="global_mode",
                    group_id="global_modes",
                    combination=row,
                    title=f"Cross-cluster global mode sweep #{idx}",
                    dedup=True,
                )

    # 4. Conflict / Mutual-Exclusion Guard Cases
    if mode in ("standard", "exhaustive", "full"):
        for idx, c in enumerate(constraints):
            ctype = str(c.get("type") or "")
            cid_label = str(c.get("id") or f"constraint-{idx + 1}")
            if ctype in ("excludes", "disabled_when", "hidden_when"):
                when = c.get("when") or {}
                guard_combo: dict[str, Any] = {}
                for k, v in when.items():
                    guard_combo[k] = v[0] if isinstance(v, list) else (v["in"][0] if isinstance(v, dict) and "in" in v else v)
                if ctype == "excludes":
                    forbid = c.get("forbid") or {}
                    for k, v in forbid.items():
                        guard_combo[k] = v[0] if isinstance(v, list) else v
                    behavior = c.get("message") or f"When {when}, conflicting setting {forbid} must be prevented, disabled, or warned without corrupting state/export."
                elif ctype == "disabled_when":
                    targets = c.get("targets") or ([c["target"]] if c.get("target") else [])
                    behavior = c.get("message") or f"When {when}, controls {targets} must be visually and functionally disabled."
                else:
                    targets = c.get("targets") or ([c["target"]] if c.get("target") else [])
                    behavior = c.get("message") or f"When {when}, controls {targets} must be hidden from view and accessibility tree."

                _add_case(
                    category="conflict_guard",
                    group_id=str(c.get("group_id") or "constraints"),
                    combination=guard_combo,
                    conflict_guard_meta={
                        "constraint_id": cid_label,
                        "constraint_type": ctype,
                        "expected_guard_behavior": behavior,
                    },
                    title=f"Conflict guard: {cid_label} ({ctype})",
                    dedup=False,
                )
            elif ctype == "mutually_exclusive":
                items = c.get("items") or []
                if len(items) >= 2 and isinstance(items[0], dict) and isinstance(items[1], dict):
                    guard_combo = {}
                    guard_combo.update(items[0])
                    guard_combo.update(items[1])
                    behavior = c.get("message") or f"Mutually exclusive options {items[0]} and {items[1]} cannot both be active simultaneously."
                    _add_case(
                        category="conflict_guard",
                        group_id=str(c.get("group_id") or "constraints"),
                        combination=guard_combo,
                        conflict_guard_meta={
                            "constraint_id": cid_label,
                            "constraint_type": ctype,
                            "expected_guard_behavior": behavior,
                        },
                        title=f"Mutual exclusion guard: {cid_label}",
                        dedup=False,
                    )

    # 5. Sequence Cases: ALL-Toggle Reversibility, Order Independence, Mode Round-Trips, Undo/Redo & Re-Entrancy
    supports_undo = bool(app.get("supports_undo_redo")) or any(
        "undo" in _norm_tok(c.get("id")) or "undo" in _norm_tok(c.get("label")) for c in controls
    )

    if mode in ("standard", "exhaustive", "full"):
        for gid, gctrls in groups.items():
            defaults = {str(c["id"]): _control_default(c) for c in gctrls}
            toggles = [
                c for c in gctrls
                if c.get("kind") in ("toggle", "checkbox") and _control_domain(c) == [False, True]
            ]

            # 5a. Reversibility for EVERY boolean toggle in the cluster!
            for idx_t, t_ctrl in enumerate(toggles):
                t_a = str(t_ctrl["id"])
                partner = toggles[(idx_t + 1) % len(toggles)] if len(toggles) >= 2 else None
                t_b = str(partner["id"]) if partner is not None else None
                final_state = dict(defaults)
                final_state[t_a] = False
                if t_b:
                    final_state[t_b] = True
                if not is_valid_assignment(final_state, constraints):
                    # Try standalone toggle reversibility if partner conflicts
                    final_state = dict(defaults)
                    final_state[t_a] = False
                    t_b = None
                if is_valid_assignment(final_state, constraints):
                    seq_steps = [{"action": "set_control", "control_id": t_a, "value": True}]
                    if t_b:
                        seq_steps.append({"action": "set_control", "control_id": t_b, "value": True})
                    seq_steps.append({"action": "set_control", "control_id": t_a, "value": False})
                    seq_steps.append({"action": "assert_matches_clean_state", "expected_state": final_state})
                    _add_case(
                        category="sequence",
                        group_id=gid,
                        combination=final_state,
                        export_ch=group_export_channel.get(gid),
                        sequence_steps=seq_steps,
                        title=(
                            f"Toggle reversibility: {t_a}=ON -> {t_b}=ON -> {t_a}=OFF ({gid})"
                            if t_b
                            else f"Toggle reversibility: {t_a}=ON -> {t_a}=OFF ({gid})"
                        ),
                        dedup=False,
                    )

            # 5b. Order Independence across ALL commuting toggle pairs in exhaustive/full (capped cleanly for huge groups)
            if mode in ("exhaustive", "full") and len(toggles) >= 2:
                pair_list = list(itertools.combinations([str(t["id"]) for t in toggles], 2))
                for t_a, t_b in pair_list[:15]:
                    both_on = dict(defaults)
                    both_on[t_a] = True
                    both_on[t_b] = True
                    if is_valid_assignment(both_on, constraints):
                        _add_case(
                            category="sequence",
                            group_id=gid,
                            combination=both_on,
                            sequence_steps=[
                                {"action": "set_control", "control_id": t_b, "value": True},
                                {"action": "set_control", "control_id": t_a, "value": True},
                                {"action": "assert_matches_reverse_order", "controls": [t_a, t_b]},
                            ],
                            title=f"Order independence: ({t_b} then {t_a}) == ({t_a} then {t_b})",
                            dedup=False,
                        )

            # 5c. Mode-Switch Round-Trip (Mode A -> mutate toggle -> Mode B -> back to Mode A)
            if mode in ("exhaustive", "full"):
                mode_ctrls = [c for c in gctrls if c.get("kind") in ("mode", "segmented", "navigation", "dropdown") and len(_control_domain(c)) >= 2]
                if mode_ctrls and toggles:
                    mc = mode_ctrls[0]
                    mc_id = str(mc["id"])
                    mc_vals = _control_domain(mc)
                    t_id = str(toggles[0]["id"])
                    rt_state = dict(defaults)
                    rt_state[mc_id] = mc_vals[0]
                    rt_state[t_id] = True
                    if is_valid_assignment(rt_state, constraints):
                        _add_case(
                            category="sequence",
                            group_id=gid,
                            combination=rt_state,
                            sequence_steps=[
                                {"action": "set_control", "control_id": mc_id, "value": mc_vals[0]},
                                {"action": "set_control", "control_id": t_id, "value": True},
                                {"action": "set_control", "control_id": mc_id, "value": mc_vals[1]},
                                {"action": "set_control", "control_id": mc_id, "value": mc_vals[0]},
                                {"action": "assert_mode_roundtrip_state_clean"},
                            ],
                            title=f"Mode round-trip: {mc_id}={mc_vals[0]} -> {t_id}=True -> {mc_id}={mc_vals[1]} -> {mc_vals[0]}",
                            dedup=False,
                        )

                # 5d. Undo / Redo round-trip if app supports undo/redo
                if supports_undo and toggles:
                    t_id = str(toggles[0]["id"])
                    ur_state = dict(defaults)
                    ur_state[t_id] = True
                    if is_valid_assignment(ur_state, constraints):
                        _add_case(
                            category="sequence",
                            group_id=gid,
                            combination=ur_state,
                            sequence_steps=[
                                {"action": "set_control", "control_id": t_id, "value": True},
                                {"action": "undo"},
                                {"action": "assert_control_value", "control_id": t_id, "value": defaults[t_id]},
                                {"action": "redo"},
                                {"action": "assert_control_value", "control_id": t_id, "value": True},
                            ],
                            title=f"Undo/Redo round-trip on {t_id} ({gid})",
                            dedup=False,
                        )

    if mode in ("exhaustive", "full"):
        for ch in export_channels:
            trig_id = str(ch.get("trigger_control_id") or "")
            if trig_id:
                _add_case(
                    category="sequence",
                    group_id=str(ch.get("group_id") or "export"),
                    combination={trig_id: "rapid_double_trigger"},
                    export_ch=ch,
                    sequence_steps=[
                        {"action": "rapid_trigger", "control_id": trig_id, "count": 2, "interval_ms": 90},
                        {"action": "assert_single_clean_export_no_crash"},
                    ],
                    title=f"Rapid double-trigger re-entrancy on {trig_id}",
                    dedup=False,
                )

    # 6. Dual-Persona Behavioral Suites (Impatient Beginner + Demanding Pro)
    if include_personas and mode in ("standard", "exhaustive", "full"):
        # 6a. Impatient Beginner: Cancel/Escape safety on pickers & export triggers
        cancel_targets = [c for c in controls if c.get("kind") in ("file_picker", "export_trigger")][:6]
        for ct in cancel_targets:
            cid_t = str(ct["id"])
            _add_case(
                category="persona_beginner",
                group_id=str(ct.get("group_id") or "beginner"),
                combination={cid_t: "cancel_dialog"},
                sequence_steps=[
                    {"action": "trigger", "control_id": cid_t},
                    {"action": "cancel_or_escape"},
                    {"action": "assert_prior_workspace_and_buttons_intact"},
                ],
                title=f"Beginner cancel safety: open then cancel {cid_t}",
                dedup=False,
            )

        # 6b. Impatient Beginner: Safe repeat idempotency on non-destructive action buttons
        repeat_targets = [
            c for c in controls
            if c.get("kind") in ("button", "menu_item") and not c.get("destructive")
        ][:4]
        for rt in repeat_targets:
            cid_r = str(rt["id"])
            _add_case(
                category="persona_beginner",
                group_id=str(rt.get("group_id") or "beginner"),
                combination={cid_r: "repeat_safe_action"},
                sequence_steps=[
                    {"action": "trigger", "control_id": cid_r},
                    {"action": "trigger", "control_id": cid_r},
                    {"action": "assert_idempotent_no_data_loss"},
                ],
                title=f"Beginner repeat idempotency: invoke {cid_r} twice",
                dedup=False,
            )

        # 6c. Impatient Beginner: Scroll-over-dropdown/slider trap guard
        scroll_traps = [c for c in controls if c.get("kind") in ("dropdown", "slider")][:3]
        if scroll_traps:
            st_ids = [str(c["id"]) for c in scroll_traps]
            _add_case(
                category="persona_beginner",
                group_id=str(scroll_traps[0].get("group_id") or "beginner"),
                combination={st_ids[0]: _control_default(scroll_traps[0])},
                sequence_steps=[
                    {"action": "hover_unfocused", "control_ids": st_ids},
                    {"action": "scroll_wheel", "delta_y": -180},
                    {"action": "assert_unfocused_controls_unchanged", "control_ids": st_ids},
                ],
                title=f"Beginner scroll-trap guard over {', '.join(st_ids)}",
                dedup=False,
            )

        # 6d. Demanding Pro: Save -> Quit -> Cold Relaunch persistence for stateful controls
        stateful = [c for c in controls if c.get("kind") in ("toggle", "checkbox", "dropdown", "slider", "segmented")]
        if stateful:
            pick = stateful[:3]
            mutated = {}
            for sc in pick:
                dom = _control_domain(sc)
                dval = _control_default(sc)
                alt = next((v for v in dom if v != dval), dval)
                mutated[str(sc["id"])] = alt
            if is_valid_assignment(mutated, constraints):
                _add_case(
                    category="persona_pro",
                    group_id=str(pick[0].get("group_id") or "pro"),
                    combination=mutated,
                    sequence_steps=[
                        *[{"action": "set_control", "control_id": k, "value": v} for k, v in mutated.items()],
                        {"action": "save_quit_and_cold_relaunch"},
                        {"action": "assert_state_persisted", "expected_state": mutated},
                    ],
                    title="Pro persistence: mutate state -> save -> quit -> cold relaunch",
                    dedup=False,
                )

        # 6e. Demanding Pro: Compact / narrow width & zoom geometry check
        _add_case(
            category="persona_pro",
            group_id="layout_geometry",
            combination={"window_geometry": "compact_and_zoom"},
            sequence_steps=[
                {"action": "resize_to_minimum_width"},
                {"action": "assert_zero_clipped_controls_or_toasts"},
                {"action": "toggle_zoom_and_fullscreen"},
                {"action": "assert_no_crash_and_bounds_restored"},
            ],
            title="Pro window geometry: compact minimum width, zoom, and fullscreen round-trip",
            dedup=False,
        )

    total_cases = len(cases)
    inferred_cases = sum(1 for c in cases if c.get("oracle_basis") == "Inferred")
    destructive_cases = sum(1 for c in cases if c.get("destructive"))
    export_cases = sum(1 for c in cases if c.get("expected_export", {}).get("triggered"))
    visual_oracle_cases = sum(1 for c in cases if bool(c.get("expected_visual_oracle")))
    guard_cases = sum(1 for c in cases if c.get("category") == "conflict_guard")
    full_cartesian_cases = sum(1 for c in cases if c.get("category") == "full_cartesian")
    single_cov_pct = round(100.0 * len(covered_controls) / len(controls), 2) if controls else 100.0
    inferred_ratio = round(inferred_cases / total_cases, 4) if total_cases else 0.0

    avg_pairwise_pct = (
        round(sum(s["coverage_pct"] for s in pairwise_stats.values()) / len(pairwise_stats), 2)
        if pairwise_stats
        else 100.0
    )

    return {
        "schema_version": "1.2",
        "app": app,
        "coverage_mode": mode,
        "full_threshold": eff_full_threshold,
        "seed": int(seed),
        "summary": {
            "total_controls": len(controls),
            "covered_controls": len(covered_controls),
            "single_control_coverage_pct": single_cov_pct,
            "total_cases": total_cases,
            "full_cartesian_cases": full_cartesian_cases,
            "cluster_state_space_audit": cluster_state_space_audit,
            "pairwise_groups": pairwise_stats,
            "pairwise_coverage_pct": avg_pairwise_pct,
            "three_way_groups": three_way_stats,
            "conflict_guard_cases": guard_cases,
            "export_cases": export_cases,
            "visual_oracle_cases": visual_oracle_cases,
            "inferred_cases": inferred_cases,
            "inferred_ratio": inferred_ratio,
            "destructive_cases": destructive_cases,
            "recommend_user_confirmation": bool(inferred_ratio > 0.25 or destructive_cases > 0),
        },
        "validation_warnings": validation["warnings"],
        "cases": cases,
    }


def render_matrix_markdown(matrix: dict[str, Any]) -> str:
    """Render expected-outcomes-matrix.json as a clean human-readable Markdown report."""
    app = matrix.get("app") or {}
    summary = matrix.get("summary") or {}
    lines: list[str] = [
        f"# Expected-Outcomes Interaction Matrix — {app.get('name', 'Target App')}",
        "",
        f"- **Platform:** `{app.get('platform', 'unknown')}`",
        f"- **Target:** `{app.get('target', 'unspecified')}`",
        f"- **Coverage Mode:** `{matrix.get('coverage_mode', 'standard')}` (full-Cartesian threshold: `{matrix.get('full_threshold', 0)}`)",
        f"- **Total Controls Covered:** {summary.get('covered_controls', 0)}/{summary.get('total_controls', 0)} ({summary.get('single_control_coverage_pct', 0)}%)",
        f"- **Pairwise Coverage (valid 2-way pairs):** {summary.get('pairwise_coverage_pct', 100.0)}%",
        f"- **Total Cases:** {summary.get('total_cases', 0)} (Full Cartesian: {summary.get('full_cartesian_cases', 0)}, Export cases: {summary.get('export_cases', 0)}, Visual oracle cases: {summary.get('visual_oracle_cases', 0)}, Conflict guards: {summary.get('conflict_guard_cases', 0)}, Inferred: {summary.get('inferred_cases', 0)})",
    ]
    if summary.get("cluster_state_space_audit"):
        lines.append("- **Cluster Permutation Strategies:** " + ", ".join(
            f"`{gid}`={info.get('strategy')}" for gid, info in sorted(summary["cluster_state_space_audit"].items())
        ))
    if summary.get("recommend_user_confirmation"):
        lines.append("- **Confirmation Recommended:** Yes (>25% inferred expectations or destructive actions present)")
    lines.extend(["", "## Test Cases & Pre-Execution Expected Outcomes", ""])
    lines.append("| Case ID | Category | Group | Combination | Expected Display | Expected Export | Oracle Basis |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")

    for case in matrix.get("cases") or []:
        combo_str = ", ".join(f"`{k}={v}`" for k, v in (case.get("combination") or {}).items())
        disp = case.get("expected_display") or {}
        disp_parts: list[str] = []
        if disp.get("disabled_controls"):
            disp_parts.append("Disabled: " + ", ".join(disp["disabled_controls"]))
        if disp.get("hidden_controls"):
            disp_parts.append("Hidden: " + ", ".join(disp["hidden_controls"]))
        for a in (disp.get("assertions") or [])[:4]:
            disp_parts.append(str(a))
        disp_text = "; ".join(disp_parts).replace("|", "\\|") or "State reflects selected values; zero errors"

        exp = case.get("expected_export") or {}
        if exp.get("triggered"):
            fa = exp.get("file_assertions") or {}
            exp_text = f"Export `{exp.get('channel_id')}`: " + json.dumps(fa, sort_keys=True)
            if exp.get("compare_against_case_id"):
                exp_text += f" (diff vs `{exp['compare_against_case_id']}`)"
            exp_text = exp_text.replace("|", "\\|")
        else:
            exp_text = "—"
        if case.get("expected_visual_oracle"):
            vo = case["expected_visual_oracle"]
            vo_tag = vo.get("oracle_id") or vo.get("metamorphic_relation") or vo.get("preset", "visual")
            exp_text = (exp_text + f"; Visual Oracle: `{vo_tag}`") if exp_text != "—" else f"Visual Oracle: `{vo_tag}`"

        lines.append(
            f"| `{case['case_id']}` | `{case['category']}` | `{case['group_id']}` | "
            f"{combo_str} | {disp_text} | {exp_text} | `{case.get('oracle_basis', 'Source rule')}` |"
        )

    lines.append("")
    return "\n".join(lines)


def load_inventory(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
