#!/usr/bin/env python3
"""App-agnostic static source & OS-extension control harvester for Real-User Audit v2.0.

Strictly stdlib-only Python 3.11+. Scans application source trees and packaged OS
bundles read-only to emit candidate interaction inventories across 4 platforms:
  - XAML + C# (Avalonia, WinUI 3, WPF)
  - Swift (SwiftUI, AppKit, UIKit)
  - Web (HTML, React JSX/TSX, Vue, Svelte)
  - OS Extensions & Manifests (macOS .app/.appex Info.plist, Windows AppxManifest)

Also provides `check_ax_tree_retention(...)` to catch accessibility-tree destruction
bugs (for example, opening a Settings sheet or modal removing existing controls from
the live AX/DOM/UIA3/XCUI tree).

Source matches are ALWAYS pre-execution candidates — never proof of live UI behavior.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterable, Sequence

from audit_core import _index_ui_nodes, sha256_file

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bin",
    "obj",
    "build",
    "dist",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "DerivedData",
    ".build",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
    "artifacts",
    "vendor",
    "Pods",
    ".tools",
}

_XAML_CONTROL_MAP: dict[str, str] = {
    "Button": "button",
    "AppBarButton": "button",
    "HyperlinkButton": "button",
    "RepeatButton": "button",
    "SplitButton": "button",
    "DropDownButton": "dropdown",
    "ToggleButton": "toggle",
    "ToggleSwitch": "toggle",
    "CheckBox": "checkbox",
    "RadioButton": "radio",
    "ComboBox": "dropdown",
    "ComboBoxItem": "dropdown",
    "Slider": "slider",
    "TextBox": "text_input",
    "NumberBox": "stepper",
    "NumericUpDown": "stepper",
    "PasswordBox": "text_input",
    "AutoSuggestBox": "text_input",
    "MenuBarItem": "menu_item",
    "MenuItem": "menu_item",
    "MenuFlyoutItem": "menu_item",
    "MenuFlyoutSubItem": "menu_item",
    "ToggleMenuFlyoutItem": "toggle",
    "Expander": "toggle",
    "TabItem": "navigation",
    "NavigationViewItem": "navigation",
    "ListBox": "dropdown",
    "ListView": "dropdown",
    "GridView": "dropdown",
    "ColorPicker": "dropdown",
    "DatePicker": "text_input",
    "CalendarDatePicker": "text_input",
}

_XAML_INTERACTIVE_EVENTS = {
    "Tapped",
    "DoubleTapped",
    "RightTapped",
    "PointerPressed",
    "PointerWheelChanged",
    "DragStarting",
    "Drop",
    "Click",
}


def _humanize(name: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))
    s = s.replace("_", " ").replace("-", " ")
    return re.sub(r"\s+", " ", s).strip()


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(text or "").lower()).strip("_")
    return s[:48] or "control"


def _walk_files(root: Path, suffixes: tuple[str, ...], max_files: int = 800) -> list[Path]:
    found: list[Path] = []
    if root.is_file():
        return [root] if root.suffix.lower() in suffixes else []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.lower().endswith(suffixes):
                found.append(Path(dirpath) / fn)
                if len(found) >= max_files:
                    return found
    return found


def _make_candidate(
    *,
    control_id: str,
    label: str,
    kind: str,
    surface_id: str,
    group_id: str,
    source: str,
    values: list[Any] | None = None,
    default_value: Any = None,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ctrl: dict[str, Any] = {
        "id": control_id,
        "label": label,
        "kind": kind,
        "surface_id": surface_id,
        "group_id": group_id,
        "oracle_basis": "Source rule",
        "source": source,
    }
    if values is not None:
        ctrl["values"] = values
    elif kind in ("toggle", "checkbox"):
        ctrl["values"] = [False, True]
        ctrl["default_value"] = False if default_value is None else default_value
    elif kind in ("button", "menu_item", "shortcut", "export_trigger", "file_picker"):
        ctrl["values"] = ["trigger"]
        ctrl["default_value"] = "trigger"
    if default_value is not None and "default_value" not in ctrl:
        ctrl["default_value"] = default_value
    if extra_meta:
        ctrl.update(extra_meta)
    return ctrl


# ---------------------------------------------------------------------------
# 1. XAML + C# Harvester (Avalonia, WinUI 3, WPF)
# ---------------------------------------------------------------------------


def harvest_xaml_csharp(root: str | Path, *, max_files: int = 400) -> dict[str, Any]:
    """Extract candidate controls, dynamic menus/dialogs, shortcuts, and enums from XAML + C# sources."""
    base = Path(root).expanduser().resolve()
    controls: list[dict[str, Any]] = []
    surfaces: dict[str, dict[str, Any]] = {}
    enums: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    files_scanned = 0

    def _add_surface(sid: str, title: str, ref: str) -> None:
        if sid not in surfaces:
            surfaces[sid] = {"id": sid, "title": title, "route_or_window": ref}

    # 1a. Parse *.xaml / *.axaml markup
    for xaml_path in _walk_files(base, (".xaml", ".axaml"), max_files=max_files):
        files_scanned += 1
        rel = str(xaml_path.relative_to(base)) if xaml_path != base else xaml_path.name
        stem = xaml_path.stem
        default_surface = _slug(stem)
        _add_surface(default_surface, _humanize(stem), rel)
        try:
            tree = ET.parse(xaml_path)
            xml_root = tree.getroot()
        except ET.ParseError:
            continue

        def _visit(node: ET.Element, group: str) -> None:
            tag = node.tag.split("}")[-1]
            attrs = {k.split("}")[-1]: v for k, v in node.attrib.items()}
            name = attrs.get("Name", "")
            cur_group = group
            if name and any(tok in name for tok in ("Workspace", "Panel", "Drawer", "Dialog", "Menu", "Toolbar", "View", "Section")):
                cur_group = _slug(name)
            if tag == "MenuBarItem" and attrs.get("Title"):
                cur_group = "menu_" + _slug(attrs["Title"])

            mapped_kind = _XAML_CONTROL_MAP.get(tag)
            matched_events = sorted(_XAML_INTERACTIVE_EVENTS.intersection(attrs))
            if mapped_kind or matched_events:
                kind = mapped_kind or "button"
                label = ""
                for attr_key in ("Title", "Content", "Header", "AutomationProperties.Name", "ToolTipService.ToolTip", "ToolTip.Tip", "Text"):
                    val = attrs.get(attr_key, "").strip()
                    if val and not val.startswith("{") and not (tag == "TextBox" and attr_key == "Text"):
                        label = val
                        break
                if tag == "Expander" and not label:
                    for desc in node.iter():
                        t = desc.attrib.get("Text", "").strip()
                        if t:
                            label = t
                            break
                label = label or _humanize(name or attrs.get("Click", "") or tag)
                if re.search(r"\b(export|save|convert|render|download)\b", label, re.I) and kind == "button":
                    kind = "export_trigger"
                elif re.search(r"\b(open folder|open file|browse|choose folder|add file|import)\b", label, re.I) and kind == "button":
                    kind = "file_picker"

                dedup_k = (cur_group, kind, label.lower())
                if dedup_k not in seen_keys:
                    seen_keys.add(dedup_k)
                    cid = f"xaml.{cur_group}.{_slug(name or label)}"
                    extra: dict[str, Any] = {"xaml_tag": tag}
                    if attrs.get("ToolTipService.ToolTip") or attrs.get("ToolTip.Tip"):
                        extra["tooltip"] = attrs.get("ToolTipService.ToolTip") or attrs.get("ToolTip.Tip")
                    if attrs.get("KeyboardAcceleratorTextOverride") or attrs.get("HotKey") or attrs.get("InputGesture"):
                        extra["shortcut"] = (
                            attrs.get("KeyboardAcceleratorTextOverride")
                            or attrs.get("HotKey")
                            or attrs.get("InputGesture")
                        )
                    if matched_events:
                        extra["events"] = matched_events
                    if kind == "slider":
                        try:
                            lo = float(attrs.get("Minimum", "0"))
                            hi = float(attrs.get("Maximum", "100"))
                            step = float(attrs.get("StepFrequency", attrs.get("TickFrequency", "1")))
                            extra["range"] = {"min": lo, "max": hi, "step": step, "default": lo}
                        except ValueError:
                            pass
                    if tag == "ComboBox":
                        opts: list[str] = []
                        for child in node:
                            ctag = child.tag.split("}")[-1]
                            if ctag == "ComboBoxItem":
                                cattrs = {k.split("}")[-1]: v for k, v in child.attrib.items()}
                                opt = cattrs.get("Content") or (child.text or "").strip()
                                if opt and not opt.startswith("{"):
                                    opts.append(opt)
                        if opts:
                            extra["values"] = opts
                            extra["default_value"] = opts[0]
                    controls.append(
                        _make_candidate(
                            control_id=cid,
                            label=label,
                            kind=kind,
                            surface_id=default_surface,
                            group_id=cur_group,
                            source=f"{rel}:{name or tag}",
                            values=extra.pop("values", None),
                            default_value=extra.pop("default_value", None),
                            extra_meta=extra,
                        )
                    )
            for child in node:
                _visit(child, cur_group)

        _visit(xml_root, default_surface)

    # 1b. Parse *.cs dynamic UI construction, dialogs, shortcuts, and enums
    cs_patterns: list[tuple[str, str]] = [
        (r'(?:CreateToolPill|CreateCompactToolButton)\(\s*"([^"]+)"', "button"),
        (r'(?:AddAction|AddToggle|AddItem|AddMenuItem)\([^,]+,\s*"([^"]+)"', "menu_item"),
        (r'new\s+(?:Toggle)?Menu(?:Flyout)?(?:Sub)?Item\s*\{\s*(?:Text|Header)\s*=\s*"([^"]+)"', "menu_item"),
        (r'new\s+(?:Button|HyperlinkButton|ComboBoxItem)\s*\{\s*Content\s*=\s*"([^"]+)"', "button"),
        (r'new\s+(?:CheckBox|ToggleSwitch|ToggleButton)\s*\{\s*(?:Header|Content)\s*=\s*"([^"]+)"', "toggle"),
        (r'(?:Primary|Secondary|Close)ButtonText\s*=\s*"([^"]+)"', "button"),
        (r'AutomationProperties\.SetName\(\s*\w+\s*,\s*"([^"]+)"', "button"),
        (r'new\s+NativeMenuItem\(\s*"([^"]+)"', "menu_item"),
    ]
    enum_re = re.compile(r"\b(?:public|internal)\s+enum\s+(\w+)\s*\{([^}]{1,2000})\}", re.S)

    for cs_path in _walk_files(base, (".cs",), max_files=max_files):
        files_scanned += 1
        rel = str(cs_path.relative_to(base)) if cs_path != base else cs_path.name
        try:
            code = cs_path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        group = _slug(cs_path.stem)
        surface_id = group
        for pat, kind in cs_patterns:
            for m in re.finditer(pat, code):
                label = m.group(1).strip()
                if not label or len(label) > 90:
                    continue
                line = code.count("\n", 0, m.start()) + 1
                dedup_k = (group, kind, label.lower())
                if dedup_k in seen_keys:
                    continue
                seen_keys.add(dedup_k)
                _add_surface(surface_id, _humanize(cs_path.stem), rel)
                controls.append(
                    _make_candidate(
                        control_id=f"cs.{group}.{_slug(label)}",
                        label=label,
                        kind=kind,
                        surface_id=surface_id,
                        group_id=group,
                        source=f"{rel}:{line}",
                    )
                )
        for em in enum_re.finditer(code):
            ename = em.group(1)
            body = re.sub(r"//[^\n]*|/\*.*?\*/", "", em.group(2), flags=re.S)
            members = [
                tok.split("=")[0].strip()
                for tok in body.split(",")
                if tok.strip() and re.match(r"^[A-Za-z_]\w*$", tok.split("=")[0].strip())
            ]
            if 2 <= len(members) <= 64:
                line = code.count("\n", 0, em.start()) + 1
                enums.append({"name": ename, "values": members, "source": f"{rel}:{line}"})

    return {
        "ecosystem": "xaml_csharp",
        "files_scanned": files_scanned,
        "surfaces": list(surfaces.values()),
        "controls": controls,
        "enums": enums,
    }


# ---------------------------------------------------------------------------
# 2. Swift Harvester (SwiftUI, AppKit, UIKit)
# ---------------------------------------------------------------------------


def harvest_swift_apple(root: str | Path, *, max_files: int = 400) -> dict[str, Any]:
    """Extract candidate controls, menus, shortcuts, and enums from SwiftUI/AppKit/UIKit sources."""
    base = Path(root).expanduser().resolve()
    controls: list[dict[str, Any]] = []
    surfaces: dict[str, dict[str, Any]] = {}
    enums: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    files_scanned = 0

    patterns: list[tuple[str, str]] = [
        (r'NSMenuItem\(\s*title:\s*"([^"\\]+)"', "menu_item"),
        (r'\b(?:item|viewItem|playbackItem|menuItem)\(\s*"([^"\\]+)"', "menu_item"),
        (r'\bButton\(\s*"([^"\\]+)"', "button"),
        (r'\bToggle\(\s*"([^"\\]+)"', "toggle"),
        (r'\bPicker\(\s*"([^"\\]+)"', "dropdown"),
        (r'\bMenu\(\s*"([^"\\]+)"', "menu_item"),
        (r'\bSlider\(\s*value:', "slider"),
        (r'\bStepper\(\s*"([^"\\]+)"', "stepper"),
        (r'\b(?:TextField|SecureField)\(\s*"([^"\\]+)"', "text_input"),
        (r'(?:dock|card|toolbar)\.(\w+)\.on(\w+)\s*=', "button"),
        (r'@IBAction\s+func\s+(\w+)\s*\(', "button"),
        (r'\.accessibilityIdentifier\(\s*"([^"\\]+)"', "button"),
        (r'\.keyboardShortcut\(\s*([^)]+)\)', "shortcut"),
    ]
    enum_re = re.compile(r"\benum\s+(\w+)[^{]*\{([^}]{1,2000})\}", re.S)

    for sw_path in _walk_files(base, (".swift",), max_files=max_files):
        files_scanned += 1
        rel = str(sw_path.relative_to(base)) if sw_path != base else sw_path.name
        try:
            code = sw_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        group = _slug(sw_path.stem)
        surface_id = group
        for pat, kind in patterns:
            for m in re.finditer(pat, code):
                line = code.count("\n", 0, m.start()) + 1
                if kind == "slider":
                    label = f"Slider ({sw_path.stem}:{line})"
                elif m.lastindex and m.lastindex >= 2:
                    label = f"{_humanize(m.group(1))} ({m.group(2)})"
                else:
                    label = m.group(1).strip()
                if not label or len(label) > 90:
                    continue
                dedup_k = (group, kind, label.lower())
                if dedup_k in seen_keys:
                    continue
                seen_keys.add(dedup_k)
                if surface_id not in surfaces:
                    surfaces[surface_id] = {"id": surface_id, "title": _humanize(sw_path.stem), "route_or_window": rel}
                controls.append(
                    _make_candidate(
                        control_id=f"swift.{group}.{_slug(label)}",
                        label=label,
                        kind=kind,
                        surface_id=surface_id,
                        group_id=group,
                        source=f"{rel}:{line}",
                    )
                )
        for em in enum_re.finditer(code):
            ename = em.group(1)
            cases = re.findall(r"\bcase\s+([A-Za-z_]\w*)", em.group(2))
            if 2 <= len(cases) <= 64:
                line = code.count("\n", 0, em.start()) + 1
                enums.append({"name": ename, "values": cases, "source": f"{rel}:{line}"})

    return {
        "ecosystem": "swift_apple",
        "files_scanned": files_scanned,
        "surfaces": list(surfaces.values()),
        "controls": controls,
        "enums": enums,
    }


# ---------------------------------------------------------------------------
# 3. Web Harvester (HTML, React JSX/TSX, Vue, Svelte)
# ---------------------------------------------------------------------------


def harvest_web_sources(root: str | Path, *, max_files: int = 400) -> dict[str, Any]:
    """Extract candidate interactive elements, ARIA roles, test IDs, and routes from web sources."""
    base = Path(root).expanduser().resolve()
    controls: list[dict[str, Any]] = []
    surfaces: dict[str, dict[str, Any]] = {}
    seen_keys: set[tuple[str, str, str]] = set()
    files_scanned = 0

    tag_re = re.compile(
        r"<(button|input|select|textarea|a|dialog)\b([^>]{0,600})>(?:([^<]{0,120})</\1>)?",
        re.I | re.S,
    )
    attr_re = re.compile(r'([A-Za-z0-9_:@-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')

    for web_path in _walk_files(base, (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte"), max_files=max_files):
        files_scanned += 1
        rel = str(web_path.relative_to(base)) if web_path != base else web_path.name
        try:
            code = web_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        group = _slug(web_path.stem)
        surface_id = group
        for m in tag_re.finditer(code):
            tag = m.group(1).lower()
            raw_attrs = m.group(2) or ""
            inner_text = re.sub(r"\s+", " ", (m.group(3) or "").strip())
            attrs = {k.lower(): (v1 if v1 is not None else v2) for k, v1, v2 in attr_re.findall(raw_attrs)}

            if tag == "a" and not (attrs.get("href") or "onclick" in raw_attrs.lower() or "@click" in raw_attrs.lower()):
                continue
            itype = attrs.get("type", "").lower()
            if tag == "input":
                if itype == "checkbox":
                    kind = "checkbox"
                elif itype == "radio":
                    kind = "radio"
                elif itype == "range":
                    kind = "slider"
                elif itype == "file":
                    kind = "file_picker"
                elif itype == "number":
                    kind = "stepper"
                elif itype in ("submit", "button", "reset"):
                    kind = "button"
                elif itype == "hidden":
                    continue
                else:
                    kind = "text_input"
            elif tag == "select":
                kind = "dropdown"
            elif tag == "textarea":
                kind = "text_input"
            elif tag == "dialog":
                kind = "mode"
            elif tag == "a":
                kind = "navigation"
            else:
                kind = "toggle" if "aria-pressed" in attrs or attrs.get("role") == "switch" else "button"

            label = (
                attrs.get("aria-label")
                or attrs.get("title")
                or attrs.get("placeholder")
                or (inner_text if inner_text and not inner_text.startswith("{") else "")
                or attrs.get("data-testid")
                or attrs.get("id")
                or attrs.get("name")
                or tag
            ).strip()
            if not label or len(label) > 90:
                continue

            if re.search(r"\b(export|download|save)\b", label, re.I) and kind == "button":
                kind = "export_trigger"

            line = code.count("\n", 0, m.start()) + 1
            dedup_k = (group, kind, label.lower())
            if dedup_k in seen_keys:
                continue
            seen_keys.add(dedup_k)
            if surface_id not in surfaces:
                surfaces[surface_id] = {"id": surface_id, "title": _humanize(web_path.stem), "route_or_window": rel}
            locator: dict[str, str] = {}
            if attrs.get("data-testid"):
                locator["selector"] = f'[data-testid="{attrs["data-testid"]}"]'
            elif attrs.get("id"):
                locator["selector"] = f'#{attrs["id"]}'
            extra: dict[str, Any] = {"html_tag": tag}
            if locator:
                extra["locator"] = locator
            controls.append(
                _make_candidate(
                    control_id=f"web.{group}.{_slug(attrs.get('data-testid') or attrs.get('id') or label)}",
                    label=label,
                    kind=kind,
                    surface_id=surface_id,
                    group_id=group,
                    source=f"{rel}:{line}",
                    extra_meta=extra,
                )
            )

    return {
        "ecosystem": "web",
        "files_scanned": files_scanned,
        "surfaces": list(surfaces.values()),
        "controls": controls,
        "enums": [],
    }


# ---------------------------------------------------------------------------
# 4. OS Extension & Bundle Manifest Inspector (macOS .app/.appex & Windows AppxManifest)
# ---------------------------------------------------------------------------


def inspect_os_extensions(target_path: str | Path) -> dict[str, Any]:
    """Read-only inspection of macOS .app/.appex plists or Windows Package.appxmanifest extensions.

    Verifies bundle identifier, version/build alignment between host and extensions,
    declared extension points, content types / UTIs, and executable presence + SHA-256.
    Never modifies the bundle or registers anything with the OS.
    """
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Target bundle or manifest not found: {p}")

    # macOS .app bundle
    if p.is_dir() and (p / "Contents" / "Info.plist").is_file():
        with (p / "Contents" / "Info.plist").open("rb") as fh:
            host = plistlib.load(fh)
        host_id = str(host.get("CFBundleIdentifier") or "")
        host_ver = str(host.get("CFBundleShortVersionString") or "")
        host_build = str(host.get("CFBundleVersion") or "")
        discrepancies: list[str] = []

        imported_utis: dict[str, list[str]] = {}
        for entry in host.get("UTImportedTypeDeclarations") or []:
            if isinstance(entry, dict) and entry.get("UTTypeIdentifier"):
                exts = ((entry.get("UTTypeTagSpecification") or {}).get("public.filename-extension")) or []
                if isinstance(exts, str):
                    exts = [exts]
                imported_utis[str(entry["UTTypeIdentifier"])] = [str(e) for e in exts]

        doc_types: list[dict[str, Any]] = []
        for dt_item in host.get("CFBundleDocumentTypes") or []:
            if isinstance(dt_item, dict):
                doc_types.append(
                    {
                        "name": dt_item.get("CFBundleTypeName"),
                        "role": dt_item.get("CFBundleTypeRole"),
                        "content_types": list(dt_item.get("LSItemContentTypes") or []),
                        "extensions": list(dt_item.get("CFBundleTypeExtensions") or []),
                    }
                )

        extensions: list[dict[str, Any]] = []
        plugins_dir = p / "Contents" / "PlugIns"
        if plugins_dir.is_dir():
            for appex in sorted(plugins_dir.glob("*.appex")):
                info_p = appex / "Contents" / "Info.plist"
                rec: dict[str, Any] = {"bundle_name": appex.name, "path": str(appex), "issues": []}
                if not info_p.is_file():
                    rec["issues"].append("Missing Contents/Info.plist")
                    discrepancies.append(f"{appex.name}: missing Info.plist")
                    extensions.append(rec)
                    continue
                with info_p.open("rb") as fh:
                    einfo = plistlib.load(fh)
                ns_ext = einfo.get("NSExtension") or {}
                ns_attrs = ns_ext.get("NSExtensionAttributes") or {}
                ext_id = str(einfo.get("CFBundleIdentifier") or "")
                ext_ver = str(einfo.get("CFBundleShortVersionString") or "")
                ext_build = str(einfo.get("CFBundleVersion") or "")
                exe_name = str(einfo.get("CFBundleExecutable") or "")
                ext_point = str(ns_ext.get("NSExtensionPointIdentifier") or "")
                ql_types = list(ns_attrs.get("QLSupportedContentTypes") or [])

                if host_id and ext_id and not ext_id.startswith(host_id + "."):
                    msg = f"{appex.name}: identifier {ext_id!r} does not share host prefix {host_id!r}"
                    rec["issues"].append(msg)
                    discrepancies.append(msg)
                if host_ver and ext_ver != host_ver:
                    msg = f"{appex.name}: version {ext_ver!r} != host {host_ver!r}"
                    rec["issues"].append(msg)
                    discrepancies.append(msg)
                if host_build and ext_build != host_build:
                    msg = f"{appex.name}: build {ext_build!r} != host {host_build!r}"
                    rec["issues"].append(msg)
                    discrepancies.append(msg)
                if len(ql_types) != len(set(ql_types)):
                    msg = f"{appex.name}: duplicate entries in QLSupportedContentTypes"
                    rec["issues"].append(msg)
                    discrepancies.append(msg)

                exe_path = appex / "Contents" / "MacOS" / exe_name if exe_name else None
                exe_sha = None
                if exe_path is not None and exe_path.is_file() and os.access(exe_path, os.X_OK):
                    exe_sha = sha256_file(exe_path)
                else:
                    msg = f"{appex.name}: missing or non-executable binary {exe_name!r}"
                    rec["issues"].append(msg)
                    discrepancies.append(msg)

                rec.update(
                    {
                        "identifier": ext_id,
                        "version": ext_ver,
                        "build": ext_build,
                        "extension_point": ext_point,
                        "principal_class": ns_ext.get("NSExtensionPrincipalClass"),
                        "executable": exe_name,
                        "executable_sha256": exe_sha,
                        "supported_content_type_count": len(ql_types),
                        "supported_content_types": sorted(str(t) for t in ql_types),
                    }
                )
                extensions.append(rec)

        return {
            "platform": "macos",
            "target": str(p),
            "host_identifier": host_id,
            "host_version": host_ver,
            "host_build": host_build,
            "imported_uti_count": len(imported_utis),
            "imported_utis": imported_utis,
            "document_type_count": len(doc_types),
            "document_types": doc_types,
            "extension_count": len(extensions),
            "extensions": extensions,
            "discrepancies": discrepancies,
            "valid": len(discrepancies) == 0,
        }

    # Windows AppxManifest.xml
    manifest_file = p / "AppxManifest.xml" if p.is_dir() else p
    if manifest_file.is_file() and manifest_file.suffix.lower() in (".xml", ".appxmanifest"):
        root_xml = ET.parse(manifest_file).getroot()
        identity = next((el for el in root_xml.iter() if el.tag.endswith("Identity")), None)
        extensions_win: list[dict[str, Any]] = []
        file_types: list[str] = []
        for el in root_xml.iter():
            tag = el.tag.split("}")[-1]
            if tag == "Extension" and el.attrib.get("Category"):
                extensions_win.append(
                    {
                        "category": el.attrib.get("Category"),
                        "executable": el.attrib.get("Executable"),
                        "entry_point": el.attrib.get("EntryPoint"),
                    }
                )
            elif tag == "FileType" and (el.text or "").strip():
                file_types.append((el.text or "").strip().lower())
            elif tag in ("ThumbnailHandler", "DesktopPreviewHandler", "StartupTask", "Protocol"):
                extensions_win.append({"category": tag, "attributes": dict(el.attrib)})
        return {
            "platform": "windows",
            "target": str(manifest_file),
            "identity_name": identity.attrib.get("Name") if identity is not None else None,
            "identity_version": identity.attrib.get("Version") if identity is not None else None,
            "extension_count": len(extensions_win),
            "extensions": extensions_win,
            "file_types": sorted(set(file_types)),
            "discrepancies": [],
            "valid": True,
        }

    raise ValueError(f"Unsupported bundle or manifest format: {p}")


# ---------------------------------------------------------------------------
# 5. Unified Workspace Harvester -> Valid `interaction-inventory.json` Draft
# ---------------------------------------------------------------------------


def harvest_workspace(
    workspace: str | Path,
    *,
    platform: str = "auto",
    bundle_path: str | Path | None = None,
    app_name: str | None = None,
    max_files_per_ecosystem: int = 400,
) -> dict[str, Any]:
    """Scan workspace sources + optional packaged bundle to emit an interaction-inventory.json draft."""
    root = Path(workspace).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Workspace not found: {root}")

    xaml_res = harvest_xaml_csharp(root, max_files=max_files_per_ecosystem)
    swift_res = harvest_swift_apple(root, max_files=max_files_per_ecosystem)
    web_res = harvest_web_sources(root, max_files=max_files_per_ecosystem)
    ext_res = inspect_os_extensions(bundle_path) if bundle_path is not None else None

    if platform == "auto":
        if ext_res:
            eff_platform = ext_res["platform"]
        elif swift_res["controls"] and not web_res["controls"]:
            eff_platform = "macos"
        elif xaml_res["controls"] and not swift_res["controls"]:
            eff_platform = "windows"
        elif web_res["controls"]:
            eff_platform = "web"
        else:
            eff_platform = "macos"
    else:
        eff_platform = platform

    surfaces_by_id: dict[str, dict[str, Any]] = {}
    controls: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    enums: list[dict[str, Any]] = []

    for sub in (xaml_res, swift_res, web_res):
        for s in sub["surfaces"]:
            surfaces_by_id.setdefault(s["id"], s)
        for c in sub["controls"]:
            base_id = c["id"]
            cid = base_id
            suffix = 2
            while cid in seen_ids:
                cid = f"{base_id}_{suffix}"
                suffix += 1
            c = dict(c, id=cid)
            seen_ids.add(cid)
            controls.append(c)
        enums.extend(sub["enums"])

    if not surfaces_by_id:
        surfaces_by_id["main"] = {"id": "main", "title": "Main Surface", "route_or_window": "/"}

    export_channels: list[dict[str, Any]] = []
    export_triggers = [c for c in controls if c["kind"] == "export_trigger"]
    for idx, trig in enumerate(export_triggers[:12], start=1):
        same_group = [
            c["id"]
            for c in controls
            if c["group_id"] == trig["group_id"]
            and c["id"] != trig["id"]
            and c["kind"] in ("toggle", "checkbox", "dropdown", "segmented", "radio", "slider")
        ][:8]
        export_channels.append(
            {
                "id": f"export_channel_{idx}",
                "group_id": trig["group_id"],
                "trigger_control_id": trig["id"],
                "affector_control_ids": same_group,
                "expected_location": "output_dir",
                "preview_export_parity": True,
            }
        )

    inventory: dict[str, Any] = {
        "app": {
            "name": app_name or root.name,
            "platform": eff_platform,
            "target": str(bundle_path or root),
            "supports_undo_redo": any("undo" in c["label"].lower() for c in controls),
        },
        "surfaces": list(surfaces_by_id.values()),
        "controls": controls,
        "constraints": [],
        "combination_rules": [],
        "export_channels": export_channels,
        "harvest_metadata": {
            "workspace": str(root),
            "ecosystems": {
                "xaml_csharp": {
                    "files_scanned": xaml_res["files_scanned"],
                    "controls_found": len(xaml_res["controls"]),
                    "enums_found": len(xaml_res["enums"]),
                },
                "swift_apple": {
                    "files_scanned": swift_res["files_scanned"],
                    "controls_found": len(swift_res["controls"]),
                    "enums_found": len(swift_res["enums"]),
                },
                "web": {
                    "files_scanned": web_res["files_scanned"],
                    "controls_found": len(web_res["controls"]),
                },
            },
            "discovered_enums_count": len(enums),
            "discovered_enums": enums[:100],
            "os_extensions": ext_res,
            "note": "Static source candidates only. Reconcile against live UI crawl via audit-inventory-coverage before freezing.",
        },
    }
    return inventory


# ---------------------------------------------------------------------------
# 6. Accessibility-Tree Health / Retention Regression Gate
# ---------------------------------------------------------------------------

_INTERACTIVE_ROLE_TOKENS = (
    "button",
    "checkbox",
    "switch",
    "toggle",
    "radio",
    "slider",
    "combobox",
    "popupbutton",
    "select",
    "textfield",
    "textbox",
    "textarea",
    "menuitem",
    "tab",
    "link",
    "stepper",
    "incrementor",
    "searchfield",
)


def _is_interactive_node(node: dict[str, Any]) -> bool:
    role = str(node.get("role") or "").lower()
    return any(tok in role for tok in _INTERACTIVE_ROLE_TOKENS)


def check_ax_tree_retention(
    before_tree: dict[str, Any],
    after_tree: dict[str, Any],
    *,
    min_retention_ratio: float = 0.80,
) -> dict[str, Any]:
    """Verify opening/closing a modal, sheet, or settings drawer does not wipe live interactive controls.

    Catches accessibility-tree destruction regressions where dismissing or opening a panel
    removes previously reachable interactive controls from macOS AX, Web ARIA, Windows UIA3,
    or iOS XCUI trees.
    """
    idx_before = _index_ui_nodes(before_tree)
    idx_after = _index_ui_nodes(after_tree)

    before_interactive = {k: v for k, v in idx_before.items() if _is_interactive_node(v)}
    after_interactive = {k: v for k, v in idx_after.items() if _is_interactive_node(v)}

    retained_keys = sorted(set(before_interactive) & set(after_interactive))
    dropped_keys = sorted(set(before_interactive) - set(after_interactive))
    added_keys = sorted(set(after_interactive) - set(before_interactive))

    before_count = len(before_interactive)
    retained_count = len(retained_keys)
    ratio = 1.0 if before_count == 0 else retained_count / float(before_count)
    passed = ratio >= float(min_retention_ratio)

    return {
        "passed": passed,
        "diagnosis_basis": "Observed behavior" if passed else "Measured difference",
        "before_interactive_count": before_count,
        "after_interactive_count": len(after_interactive),
        "retained_count": retained_count,
        "dropped_count": len(dropped_keys),
        "added_count": len(added_keys),
        "retention_ratio": round(ratio, 4),
        "min_retention_ratio": float(min_retention_ratio),
        "dropped_controls": [
            {
                "key": k,
                "role": before_interactive[k].get("role", ""),
                "label": before_interactive[k].get("label", ""),
                "identifier": before_interactive[k].get("identifier", ""),
            }
            for k in dropped_keys[:50]
        ],
    }
