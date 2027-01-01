#!/usr/bin/env python3
"""Comprehensive unit and read-only / local-loopback integration test suite for real-user-audit.

Runs strictly inside TemporaryDirectory():
- ZERO physical macOS HID mouse/keyboard events
- ZERO user GUI app launches
- ZERO mutations to user Chrome profiles or iOS Simulators
"""

from __future__ import annotations

import binascii
import http.server
import itertools
import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import wave
import zipfile
import zlib
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_core as ac  # noqa: E402
import desktop_cu as dcu  # noqa: E402
import export_oracles as eo  # noqa: E402
import interaction_matrix as im  # noqa: E402
import ios_cu as icu  # noqa: E402
import visual_oracles as vo  # noqa: E402
import web_cu as wcu  # noqa: E402


# ---------------------------------------------------------------------------
# Minimal Pure-Python Binary File Generators for Export Oracle Tests
# ---------------------------------------------------------------------------


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _write_test_png(path: Path, *, width: int = 8, height: int = 8, rgba: bool = True, transparent_bg: bool = False, stripe: bool = True) -> None:
    color_type = 6 if rgba else 2
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter None
        for x in range(width):
            is_fg = stripe and (2 <= x <= width - 3) and (2 <= y <= height - 3)
            if rgba:
                if is_fg:
                    raw_rows.extend((220, 40, 80, 255))
                elif transparent_bg:
                    raw_rows.extend((0, 0, 0, 0))
                else:
                    raw_rows.extend((255, 255, 255, 255))
            else:
                raw_rows.extend((220, 40, 80) if is_fg else (255, 255, 255))
    idat = zlib.compress(bytes(raw_rows))
    png = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")
    path.write_bytes(png)


def _write_minimal_jpeg(path: Path, *, width: int = 320, height: int = 240) -> None:
    # Minimal valid SOI + SOF0 + EOI markers
    sof0_payload = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x00\x03\x11\x00"
    seg = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    path.write_bytes(b"\xff\xd8" + seg + b"\xff\xd9")


def _write_minimal_pdf(path: Path, *, pages: int = 2, text: str = "Quarterly Audit Export") -> None:
    comp = zlib.compress(f"BT /F1 12 Tf ({text}) Tj ET".encode("latin1"))
    page_objs = "\n".join(f"{i + 1} 0 obj << /Type /Page >> endobj" for i in range(pages))
    body = (
        b"%PDF-1.4\n"
        + page_objs.encode("latin1")
        + b"\n99 0 obj << /Filter /FlateDecode >>\nstream\n"
        + comp
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    path.write_bytes(body)


def _write_pcm16_wav(path: Path, *, duration_s: float = 0.25, amplitude: float = 0.25) -> None:
    sr = 48000
    n = int(round(duration_s * sr))
    buf = bytearray()
    for i in range(n):
        v = amplitude * math.sin(2.0 * math.pi * 440.0 * (i / sr)) if amplitude > 0 else 0.0
        s16 = max(-32768, min(32767, int(round(v * 32767.0))))
        p = struct.pack("<h", s16)
        buf.extend(p)
        buf.extend(p)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(bytes(buf))


def _sample_inventory() -> dict:
    return {
        "app": {"name": "Export Studio", "platform": "web", "target": "http://127.0.0.1:4173"},
        "surfaces": [{"id": "main", "title": "Main"}],
        "controls": [
            {
                "id": "export.format",
                "surface_id": "main",
                "group_id": "export_panel",
                "kind": "segmented",
                "high_risk": True,
                "locator": {"selector": "#format"},
                "values": ["png", "jpeg", "csv"],
                "default_value": "png",
                "oracle_basis": "Source rule",
                "effects": {
                    "display": {"by_value": {"png": "PNG badge shown", "jpeg": "JPEG badge shown", "csv": "CSV table shown"}},
                    "export": {
                        "by_value": {
                            "png": {"format": "png", "width": 64, "height": 64},
                            "jpeg": {"format": "jpeg", "has_alpha": False},
                            "csv": {"format": "csv", "required_columns": ["id", "status"]},
                        }
                    },
                },
            },
            {
                "id": "export.transparent",
                "surface_id": "main",
                "group_id": "export_panel",
                "kind": "toggle",
                "locator": {"selector": "#transparent"},
                "values": [False, True],
                "default_value": False,
                "oracle_basis": "Source rule",
                "effects": {
                    "display": {"by_value": {"true": "Checkerboard visible", "false": "Solid white bg"}},
                    "export": {"by_value": {"true": {"has_alpha": True, "expect_transparent_pixels": True}, "false": {"expect_transparent_pixels": False}}},
                },
            },
            {
                "id": "export.watermark",
                "surface_id": "main",
                "group_id": "export_panel",
                "kind": "checkbox",
                "locator": {"selector": "#watermark"},
                "values": [False, True],
                "default_value": False,
                "oracle_basis": "Source rule",
                "effects": {
                    "display": {"by_value": {"true": "Watermark badge active", "false": "No watermark"}},
                    "export": {"by_value": {"true": {"expect_non_uniform": True}, "false": {}}},
                },
            },
            {
                "id": "export.active_only",
                "surface_id": "main",
                "group_id": "export_panel",
                "kind": "toggle",
                "locator": {"selector": "#active-only"},
                "values": [False, True],
                "default_value": False,
                "oracle_basis": "Source rule",
                "effects": {
                    "display": {"by_value": {"true": "Shows 2 active rows", "false": "Shows all 4 rows"}},
                    "export": {"by_value": {"true": {"row_predicates": {"status": "active"}}, "false": {}}},
                },
            },
            {
                "id": "export.btn",
                "surface_id": "main",
                "group_id": "export_panel",
                "kind": "export_trigger",
                "locator": {"selector": "#export-btn"},
                "values": ["trigger"],
                "default_value": "trigger",
                "oracle_basis": "Source rule",
                "effects": {"display": "Download completed status"},
            },
            {
                "id": "theme",
                "surface_id": "main",
                "global_mode": True,
                "kind": "mode",
                "values": ["light", "dark"],
                "default_value": "light",
                "oracle_basis": "UI contract",
                "effects": {"display": "Theme applies cleanly"},
            },
        ],
        "constraints": [
            {
                "id": "no-alpha-non-png",
                "group_id": "export_panel",
                "type": "disabled_when",
                "when": {"export.format": ["jpeg", "csv"]},
                "targets": ["export.transparent"],
                "message": "Transparent toggle must be disabled for JPEG and CSV.",
            },
            {
                "id": "exclude-jpeg-alpha",
                "group_id": "export_panel",
                "type": "excludes",
                "when": {"export.format": "jpeg"},
                "forbid": {"export.transparent": True},
            },
            {
                "id": "exclude-csv-alpha",
                "group_id": "export_panel",
                "type": "excludes",
                "when": {"export.format": "csv"},
                "forbid": {"export.transparent": True},
            },
        ],
        "combination_rules": [
            {
                "id": "csv-active-rows",
                "when": {"export.format": "csv", "export.active_only": True},
                "oracle_basis": "Source rule",
                "expected_display": "Filtered CSV preview shows 2 active records",
                "expected_export": {"format": "csv", "row_count": 2, "row_predicates": {"status": "active"}},
            },
            {
                "id": "csv-all-rows",
                "when": {"export.format": "csv", "export.active_only": False},
                "oracle_basis": "Source rule",
                "expected_export": {"format": "csv", "row_count": 4},
            },
        ],
        "export_channels": [
            {
                "id": "main_export",
                "group_id": "export_panel",
                "high_risk": True,
                "trigger_control_id": "export.btn",
                "affector_control_ids": ["export.format", "export.transparent", "export.watermark", "export.active_only"],
            }
        ],
    }


# ---------------------------------------------------------------------------
# 1. Audit Core Tests
# ---------------------------------------------------------------------------


class TestAuditCore(unittest.TestCase):
    def test_unified_tree_diff_across_macos_web_and_ios(self) -> None:
        # Web DOM+ARIA fixture
        web_before = {
            "nodes": [
                {"id": 1, "role": "checkbox", "identifier": "transparent", "label": "Transparent", "checked": False, "enabled": True, "frame": {"x": 10, "y": 10, "w": 20, "h": 20}},
                {"id": 2, "role": "status", "identifier": "status", "label": "Status", "text": "Ready", "enabled": True, "frame": {"x": 10, "y": 40, "w": 200, "h": 20}},
            ]
        }
        web_after = {
            "nodes": [
                {"id": 1, "role": "checkbox", "identifier": "transparent", "label": "Transparent", "checked": True, "enabled": False, "frame": {"x": 10, "y": 10, "w": 20, "h": 20}},
                {"id": 2, "role": "status", "identifier": "status", "label": "Status", "text": "Exported", "enabled": True, "frame": {"x": 10, "y": 40, "w": 200, "h": 20}},
            ]
        }
        wdiff = ac.diff_ui_trees(web_before, web_after, platform="web")
        self.assertTrue(wdiff["has_changes"])
        self.assertEqual(wdiff["changed_count"], 2)
        by_key = {c["key"]: c["changes"] for c in wdiff["changed"]}
        self.assertEqual(by_key["id:checkbox:transparent"]["checked"], {"before": False, "after": True})
        self.assertEqual(by_key["id:checkbox:transparent"]["enabled"], {"before": True, "after": False})
        self.assertEqual(by_key["id:status:status"]["text"], {"before": "Ready", "after": "Exported"})

        # iOS recursive XCUIElementSnapshot fixture
        ios_before = {
            "root": {
                "identifier": "rootView",
                "type": "group",
                "children": [
                    {"identifier": "exportToggle", "role": "toggle", "label": "Watermark", "value": "0", "isEnabled": True, "frame": {"x": 16, "y": 100, "w": 51, "h": 31}}
                ],
            }
        }
        ios_after = {
            "root": {
                "identifier": "rootView",
                "type": "group",
                "children": [
                    {"identifier": "exportToggle", "role": "toggle", "label": "Watermark", "value": "1", "isEnabled": True, "frame": {"x": 16, "y": 100, "w": 51, "h": 31}},
                    {"identifier": "doneBanner", "role": "text", "label": "Saved", "value": "Saved", "isEnabled": True, "frame": {"x": 16, "y": 200, "w": 120, "h": 24}},
                ],
            }
        }
        idiff = ac.diff_ui_trees(ios_before, ios_after, platform="ios")
        self.assertEqual(idiff["added_count"], 1)
        self.assertEqual(idiff["changed_count"], 1)

    def test_ledger_integrity_and_blind_verification_sampling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shot = tmp_dir / "shot.png"
            _write_test_png(shot)
            ledger = tmp_dir / "ledger.jsonl"

            for i in range(1, 11):
                ac.append_ledger_record(
                    ledger,
                    {
                        "case_id": f"PAIR-{i:03d}",
                        "platform": "web",
                        "status": "pass",
                        "diagnosis_basis": "Observed behavior",
                        "oracle_basis": "Source rule",
                        "expected_display": {"assertions": ["ok"]},
                        "auditor_secret_rationale": "SHOULD_NOT_LEAK",
                    },
                    evidence_paths=[shot],
                )
            ac.append_ledger_record(
                ledger,
                {
                    "case_id": "GUARD-011",
                    "platform": "web",
                    "status": "fail",
                    "diagnosis_basis": "Measured difference",
                    "oracle_basis": "Source rule",
                    "expected_display": {"disabled_controls": ["export.transparent"]},
                    "auditor_secret_rationale": "FAILED_BECAUSE_ENABLED",
                },
                evidence_paths=[shot],
            )

            ver = ac.verify_ledger_integrity(ledger)
            self.assertTrue(ver["valid"])
            self.assertEqual(ver["records"], 11)

            sample = ac.select_blind_verification_sample(ledger, seed=42, pass_sample_rate=0.10)
            self.assertEqual(sample["sampling_summary"]["non_pass_total"], 1)
            self.assertEqual(sample["sampling_summary"]["sampled_pass_count"], 1)
            self.assertEqual(sample["sampling_summary"]["blind_review_count"], 2)

            # Assert ZERO verdict/rationale leakage in blind_packet
            raw_blind = json.dumps(sample["blind_packet"])
            self.assertNotIn("SHOULD_NOT_LEAK", raw_blind)
            self.assertNotIn("FAILED_BECAUSE_ENABLED", raw_blind)
            for c in sample["blind_packet"]["cases"]:
                self.assertNotIn("status", c)
                self.assertNotIn("diagnosis_basis", c)
                self.assertIn("evidence_digests", c)

    def test_wav_memory_and_crash_analyzers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            silent = Path(tmp) / "silent.wav"
            tone = Path(tmp) / "tone.wav"
            _write_pcm16_wav(silent, amplitude=0.0)
            _write_pcm16_wav(tone, amplitude=0.3)
            res = ac.analyze_wav_audio(silent, positive_control_wav=tone)
            self.assertTrue(res["all_silent"])
            self.assertTrue(res["silent_relative_to_control"])

        mem = ac.evaluate_memory_guard(15 * ac.GIB, 2 * ac.GIB)
        self.assertEqual(mem["decision"], "stop")
        self.assertTrue(mem["should_stop"])


# ---------------------------------------------------------------------------
# 2. Interaction Matrix & Combinatorial Coverage Tests
# ---------------------------------------------------------------------------


class TestInteractionMatrix(unittest.TestCase):
    def test_pairwise_100_percent_coverage_and_constraints(self) -> None:
        inv = _sample_inventory()
        val = im.validate_inventory(inv)
        self.assertTrue(val["valid"], val["errors"])

        mat = im.generate_matrix(inv, mode="standard", seed=42)
        self.assertEqual(mat["summary"]["single_control_coverage_pct"], 100.0)
        self.assertEqual(mat["summary"]["pairwise_coverage_pct"], 100.0)
        self.assertGreaterEqual(mat["summary"]["conflict_guard_cases"], 3)
        self.assertGreaterEqual(mat["summary"]["export_cases"], 5)

        # Independently verify every valid 2-way pair in export_panel appears in non-guard cases
        panel_ctrls = [c for c in inv["controls"] if c.get("group_id") == "export_panel" and c["kind"] != "export_trigger"]
        panel_cases = [c for c in mat["cases"] if c["group_id"] == "export_panel" and c["category"] != "conflict_guard"]

        for c1, c2 in itertools.combinations(panel_ctrls, 2):
            for v1, v2 in itertools.product(c1["values"], c2["values"]):
                pair = {c1["id"]: v1, c2["id"]: v2}
                if not im.is_valid_assignment(pair, inv["constraints"]):
                    # Confirm no valid-state case violates the constraint!
                    for pc in panel_cases:
                        self.assertFalse(
                            pc["combination"].get(c1["id"]) == v1 and pc["combination"].get(c2["id"]) == v2,
                            f"Invalid pair {pair} leaked into case {pc['case_id']}",
                        )
                else:
                    found = any(
                        pc["combination"].get(c1["id"]) == v1 and pc["combination"].get(c2["id"]) == v2
                        for pc in panel_cases
                    )
                    self.assertTrue(found, f"Valid pairwise tuple {pair} missing from generated matrix!")

        # Verify combination_rules populated CSV row_count=2 when active_only=True
        csv_active_cases = [
            c for c in panel_cases
            if c["combination"].get("export.format") == "csv" and c["combination"].get("export.active_only") is True
        ]
        self.assertTrue(csv_active_cases)
        for c in csv_active_cases:
            fa = c["expected_export"]["file_assertions"]
            self.assertEqual(fa.get("format"), "csv")
            self.assertEqual(fa.get("row_count"), 2)
            self.assertEqual(fa.get("row_predicates"), {"status": "active"})
            self.assertIn("export.transparent", c["expected_display"]["disabled_controls"])

        # Verify Markdown report renders cleanly
        md = im.render_matrix_markdown(mat)
        self.assertIn("Expected-Outcomes Interaction Matrix", md)
        self.assertIn("Export Studio", md)
        self.assertIn("GUARD-", md)

    def test_exhaustive_mode_includes_full_cartesian_and_full_sequences(self) -> None:
        inv = _sample_inventory()
        inv["app"]["supports_undo_redo"] = True
        mat = im.generate_matrix(inv, mode="exhaustive", seed=42)

        # export_panel has 3*2*2*2 = 24 raw combos minus 8 invalid (jpeg/csv + transparent=True) = 16 valid combos!
        audit = mat["summary"]["cluster_state_space_audit"]["export_panel"]
        self.assertEqual(audit["strategy"], "full_cartesian_100pct")
        self.assertEqual(audit["valid_combinations_total"], 16)
        self.assertEqual(audit["full_coverage_pct"], 100.0)

        # Confirm literally ALL 16 valid permutations exist in non-guard export_panel cases
        panel_ctrls = [c for c in inv["controls"] if c.get("group_id") == "export_panel" and c["kind"] != "export_trigger"]
        all_valid, truncated = im.enumerate_all_valid_assignments(panel_ctrls, inv["constraints"])
        self.assertFalse(truncated)
        self.assertEqual(len(all_valid), 16)
        panel_cases = [c for c in mat["cases"] if c["group_id"] == "export_panel" and c["category"] != "conflict_guard"]
        for valid_combo in all_valid:
            self.assertTrue(
                any(all(pc["combination"].get(k) == v for k, v in valid_combo.items()) for pc in panel_cases),
                f"Missing valid Cartesian combination: {valid_combo}",
            )

        # Verify fallback to t=3 + t=2 when valid state space exceeds full_threshold
        mat_fallback = im.generate_matrix(inv, mode="full", full_threshold=4, seed=42)
        self.assertEqual(
            mat_fallback["summary"]["cluster_state_space_audit"]["export_panel"]["strategy"],
            "t3_plus_t2_covering_fallback",
        )
        self.assertEqual(mat_fallback["summary"]["pairwise_coverage_pct"], 100.0)
        self.assertIn("three_way", {c["category"] for c in mat_fallback["cases"]})

        # Verify sequence coverage: ALL 3 toggles get reversibility, plus order-independence, mode round-trip, undo/redo, rapid-trigger
        seq_titles = [c["title"] for c in mat["cases"] if c["category"] == "sequence"]
        for toggle_id in ("export.transparent", "export.watermark", "export.active_only"):
            self.assertTrue(
                any(f"Toggle reversibility: {toggle_id}=ON" in t for t in seq_titles),
                f"Expected reversibility sequence for {toggle_id} in {seq_titles}",
            )
        self.assertTrue(any("Order independence" in t for t in seq_titles))
        self.assertTrue(any("Mode round-trip" in t for t in seq_titles))
        self.assertTrue(any("Undo/Redo round-trip" in t for t in seq_titles))
        self.assertTrue(any("Rapid double-trigger" in t for t in seq_titles))

    def test_auto_boundary_expansion_and_all_cluster_global_modes(self) -> None:
        inv = {
            "app": {"name": "MultiCluster Studio", "platform": "macos", "target": "/Applications/Studio.app"},
            "controls": [
                {"id": "c1.slider", "group_id": "g1", "kind": "slider", "range": {"min": 0, "max": 100, "default": 50}, "oracle_basis": "Source rule", "effects": {"display": "Updates opacity"}},
                {"id": "c2.step", "group_id": "g2", "kind": "stepper", "range": {"min": 1, "max": 5, "step": 1, "default": 1}, "oracle_basis": "Source rule", "effects": {"display": "Updates copies"}},
                {"id": "c3.title", "group_id": "g3", "kind": "text_input", "oracle_basis": "Source rule", "effects": {"display": "Updates title"}},
                {"id": "theme", "global_mode": True, "kind": "mode", "values": ["light", "dark"], "default_value": "light", "oracle_basis": "UI contract", "effects": {"display": "Switches theme"}},
            ],
        }
        val = im.validate_inventory(inv)
        self.assertTrue(val["valid"], val["errors"])
        self.assertEqual(val["summary"]["auto_expanded_boundary_controls"], 3)

        mat = im.generate_matrix(inv, mode="standard", seed=42)
        slider_vals = {c["combination"].get("c1.slider") for c in mat["cases"] if "c1.slider" in c["combination"]}
        self.assertTrue({0, 25, 50, 75, 100}.issubset(slider_vals), f"Got slider vals: {slider_vals}")
        text_vals = {c["combination"].get("c3.title") for c in mat["cases"] if "c3.title" in c["combination"]}
        self.assertIn("", text_vals)
        self.assertTrue(any("日本語" in str(v) for v in text_vals))

        # Global modes must cross representatives from ALL 3 clusters (g1, g2, g3), not just 2!
        gm_keys = set()
        for c in mat["cases"]:
            if c["category"] == "global_mode":
                gm_keys.update(c["combination"].keys())
        self.assertTrue({"theme", "c1.slider", "c2.step", "c3.title"}.issubset(gm_keys), f"Global modes keys: {gm_keys}")

    def test_mechanical_inventory_coverage_and_execution_completeness_gates(self) -> None:
        cli = SCRIPT_DIR / "real_user_audit.py"
        inv = _sample_inventory()
        # Live Web snapshot contains an extra uninventoried button (#secret-reset)
        live_snap = {
            "nodes": [
                {"id": 1, "role": "select", "identifier": "format", "selector": "#format", "label": "Format", "interactive": True},
                {"id": 2, "role": "checkbox", "identifier": "transparent", "selector": "#transparent", "label": "Transparent", "interactive": True},
                {"id": 3, "role": "checkbox", "identifier": "watermark", "selector": "#watermark", "label": "Watermark", "interactive": True},
                {"id": 4, "role": "checkbox", "identifier": "active-only", "selector": "#active-only", "label": "Active Only", "interactive": True},
                {"id": 5, "role": "button", "identifier": "export-btn", "selector": "#export-btn", "label": "Export File", "interactive": True},
                {"id": 6, "role": "button", "identifier": "secret-reset", "selector": "#secret-reset", "label": "Reset All", "interactive": True},
            ]
        }
        # Live macOS menu dump contains an uninventoried app menu item ("File > Export PDF...") + OS boilerplate
        menu_dump = {
            "menus": [
                {"title": "Apple", "items": [{"title": "About This Mac", "path": "Apple > About This Mac"}]},
                {"title": "File", "items": [{"title": "Export PDF...", "path": "File > Export PDF...", "enabled": True}]},
            ]
        }

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            inv_p = d / "inv.json"
            snap_p = d / "snap.json"
            menu_p = d / "menu.json"
            inv_p.write_text(json.dumps(inv), encoding="utf-8")
            snap_p.write_text(json.dumps(live_snap), encoding="utf-8")
            menu_p.write_text(json.dumps(menu_dump), encoding="utf-8")

            # Must FAIL (exit 1) when #secret-reset and File > Export PDF... are missing!
            r_miss = subprocess.run(
                [sys.executable, str(cli), "audit-inventory-coverage", "--inventory", str(inv_p), "--snapshot", str(snap_p), "--menu", str(menu_p)],
                capture_output=True, text=True, shell=False, check=False,
            )
            self.assertEqual(r_miss.returncode, 1)
            cov_miss = json.loads(r_miss.stdout)
            self.assertFalse(cov_miss["passed"])
            self.assertEqual(cov_miss["uninventoried_count"], 2)

            # Add the 2 missing controls -> must PASS (exit 0, 100% coverage)!
            inv["controls"].extend([
                {"id": "toolbar.reset", "group_id": "export_panel", "kind": "button", "locator": {"selector": "#secret-reset"}, "values": ["trigger"], "oracle_basis": "Source rule", "effects": {"display": "Resets defaults"}},
                {"id": "menu.export_pdf", "group_id": "export_panel", "kind": "menu_item", "locator": {"menu_path": "File > Export PDF..."}, "values": ["trigger"], "oracle_basis": "Source rule", "effects": {"display": "Opens PDF export"}},
            ])
            inv_p.write_text(json.dumps(inv), encoding="utf-8")
            r_ok = subprocess.run(
                [sys.executable, str(cli), "audit-inventory-coverage", "--inventory", str(inv_p), "--snapshot", str(snap_p), "--menu", str(menu_p)],
                capture_output=True, text=True, shell=False, check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            cov_ok = json.loads(r_ok.stdout)
            self.assertTrue(cov_ok["passed"])
            self.assertEqual(cov_ok["inventory_coverage_pct"], 100.0)

            # Test Execution Completeness Gate (verify-completeness)
            mat_p = d / "matrix.json"
            mat = im.generate_matrix(inv, mode="smoke", seed=42)
            mat_p.write_text(json.dumps(mat), encoding="utf-8")
            ev_file = d / "out.png"
            _write_test_png(ev_file)
            ledger_p = d / "ledger.jsonl"

            # Also verify an export case lacking export_oracle fails completeness gate!
            ledger_no_exp = d / "ledger_no_exp.jsonl"
            for c in mat["cases"]:
                ac.append_ledger_record(
                    ledger_no_exp,
                    {"case_id": c["case_id"], "status": "pass", "diagnosis_basis": "Observed behavior"},
                    evidence_paths=[ev_file],
                )
            r_no_exp = subprocess.run(
                [sys.executable, str(cli), "verify-completeness", "--matrix", str(mat_p), "--ledger", str(ledger_no_exp)],
                capture_output=True, text=True, shell=False, check=False,
            )
            self.assertEqual(r_no_exp.returncode, 1)
            no_exp_obj = json.loads(r_no_exp.stdout)
            self.assertTrue(len(no_exp_obj["export_cases_missing_evidence"]) >= 1)

            # Record all but the last case -> must FAIL with missing_case_ids!
            for c in mat["cases"][:-1]:
                rec = {"case_id": c["case_id"], "status": "pass", "diagnosis_basis": "Observed behavior"}
                if c["expected_export"].get("triggered"):
                    rec["export_oracle"] = {"passed": True}
                ac.append_ledger_record(ledger_p, rec, evidence_paths=[ev_file])

            r_inc = subprocess.run(
                [sys.executable, str(cli), "verify-completeness", "--matrix", str(mat_p), "--ledger", str(ledger_p)],
                capture_output=True, text=True, shell=False, check=False,
            )
            self.assertEqual(r_inc.returncode, 1)
            inc_obj = json.loads(r_inc.stdout)
            self.assertEqual(inc_obj["missing_case_ids"], [mat["cases"][-1]["case_id"]])

            # Record the final case -> must PASS (exit 0, 100% executed)!
            last_c = mat["cases"][-1]
            last_rec = {"case_id": last_c["case_id"], "status": "pass", "diagnosis_basis": "Observed behavior"}
            if last_c["expected_export"].get("triggered"):
                last_rec["export_oracle"] = {"passed": True}
            ac.append_ledger_record(ledger_p, last_rec, evidence_paths=[ev_file])

            r_comp = subprocess.run(
                [sys.executable, str(cli), "verify-completeness", "--matrix", str(mat_p), "--ledger", str(ledger_p)],
                capture_output=True, text=True, shell=False, check=False,
            )
            self.assertEqual(r_comp.returncode, 0, r_comp.stdout + r_comp.stderr)
            comp_obj = json.loads(r_comp.stdout)
            self.assertTrue(comp_obj["passed"])
            self.assertEqual(comp_obj["execution_coverage_pct"], 100.0)


# ---------------------------------------------------------------------------
# 3. Export File Oracle Tests
# ---------------------------------------------------------------------------


class TestExportOracles(unittest.TestCase):
    def test_png_jpeg_pdf_csv_json_zip_and_differential_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            before = eo.snapshot_directory(d)

            png_trans = d / "transparent.png"
            png_opaque = d / "opaque.png"
            png_blank = d / "blank.png"
            jpg = d / "photo.jpg"
            fake_png = d / "lies.png"
            pdf = d / "report.pdf"
            csv_file = d / "active.csv"
            json_file = d / "meta.json"
            zip_file = d / "bundle.zip"

            _write_test_png(png_trans, width=16, height=16, rgba=True, transparent_bg=True, stripe=True)
            _write_test_png(png_opaque, width=16, height=16, rgba=False, transparent_bg=False, stripe=True)
            _write_test_png(png_blank, width=8, height=8, rgba=False, transparent_bg=False, stripe=False)
            _write_minimal_jpeg(jpg, width=320, height=240)
            _write_minimal_jpeg(fake_png, width=64, height=64)  # JPEG bytes saved with .png extension!
            _write_minimal_pdf(pdf, pages=2, text="Watermark Confirmed")
            csv_file.write_text("id,status,name\n1,active,Alpha\n2,active,Beta\n", encoding="utf-8")
            json_file.write_text(json.dumps({"meta": {"watermark": True}, "count": 2}), encoding="utf-8")
            with zipfile.ZipFile(zip_file, "w") as zf:
                zf.writestr("manifest.json", '{"ok":true}')

            after = eo.snapshot_directory(d)
            diff = eo.diff_directory_snapshots(before, after)
            self.assertEqual(diff["added_count"], 9)

            # Transparent RGBA PNG passes
            r_trans = eo.verify_export_expectations(
                png_trans,
                {"format": "png", "width": 16, "height": 16, "has_alpha": True, "expect_transparent_pixels": True, "expect_non_uniform": True},
            )
            self.assertTrue(r_trans["passed"], r_trans["failures"])

            # Opaque PNG fails transparency check
            r_op_fail = eo.verify_export_expectations(png_opaque, {"format": "png", "has_alpha": True})
            self.assertFalse(r_op_fail["passed"])
            self.assertEqual(r_op_fail["diagnosis_basis"], "Measured difference")

            # Blank solid PNG fails non_uniform check
            r_blank = eo.verify_export_expectations(png_blank, {"format": "png", "expect_non_uniform": True})
            self.assertFalse(r_blank["passed"])

            # JPEG passes; fake .png caught by magic bytes!
            r_jpg = eo.verify_export_expectations(jpg, {"format": "jpeg", "width": 320, "height": 240, "has_alpha": False})
            self.assertTrue(r_jpg["passed"], r_jpg["failures"])
            r_fake = eo.verify_export_expectations(fake_png, {"format": "png"})
            self.assertFalse(r_fake["passed"])

            # PDF passes pages + FlateDecode text check
            r_pdf = eo.verify_export_expectations(pdf, {"format": "pdf", "page_count": 2, "required_substrings": ["Watermark Confirmed"]})
            self.assertTrue(r_pdf["passed"], r_pdf["failures"])

            # CSV passes column, row count, and active predicate
            r_csv = eo.verify_export_expectations(
                csv_file,
                {"format": "csv", "required_columns": ["id", "status"], "row_count": 2, "row_predicates": {"status": "active"}},
            )
            self.assertTrue(r_csv["passed"], r_csv["failures"])

            # JSON passes nested dotted keys
            r_json = eo.verify_export_expectations(
                json_file,
                {"format": "json", "required_keys": ["meta.watermark"], "key_equals": {"meta.watermark": True, "count": 2}},
            )
            self.assertTrue(r_json["passed"], r_json["failures"])

            # ZIP passes CRC + member check
            r_zip = eo.verify_export_expectations(zip_file, {"format": "zip", "required_members": ["manifest.json"]})
            self.assertTrue(r_zip["passed"], r_zip["failures"])

            # Differential export check proves transparent vs opaque differs, identical fails expect_different
            cmp_diff = eo.compare_exports(png_opaque, png_trans, expect_different=True)
            self.assertTrue(cmp_diff["passed"])
            self.assertTrue(cmp_diff["sha256_changed"])
            cmp_noop = eo.compare_exports(png_opaque, png_opaque, expect_different=True)
            self.assertFalse(cmp_noop["passed"])


# ---------------------------------------------------------------------------
# 4. macOS Desktop Driver Live Read-Only Preflight & Compile Tests
# ---------------------------------------------------------------------------


class TestMacOSDriverReadOnly(unittest.TestCase):
    def test_compile_preflight_windows_watchdog_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # HID Lock contention check
            lock_path = tmp_dir / "desktop-hid.lock"
            with dcu.DesktopHidLock(lock_path, purpose="test-lock"):
                with self.assertRaises(dcu.HidLockError):
                    with dcu.DesktopHidLock(lock_path, timeout_s=0.05):
                        pass

            # Compile mac_desktop_cu.swift into temp dir & verify cache hit
            b1 = dcu.ensure_binary(build_dir=tmp_dir / "bin")
            self.assertTrue(b1.is_file())
            mtime1 = b1.stat().st_mtime_ns
            b2 = dcu.ensure_binary(build_dir=tmp_dir / "bin")
            self.assertEqual(b1, b2)
            self.assertEqual(b2.stat().st_mtime_ns, mtime1)

            cu = dcu.DesktopCU(binary_path=b1)
            pre = cu.preflight()
            self.assertEqual(pre["command"], "preflight")
            self.assertGreater(pre["physical_memory_bytes"], 0)

            wins = cu.windows(on_screen_only=True)
            self.assertEqual(wins["command"], "windows")
            self.assertIsInstance(wins["windows"], list)

            # Self-PID watchdog circuit breaker (exit 42)
            sentinel = tmp_dir / "sentinel.json"
            with self.assertRaises(dcu.WatchdogTriggeredError) as ctx:
                cu.run_watchdog(
                    out=tmp_dir / "wd.jsonl",
                    pid=os.getpid(),
                    interval_ms=150,
                    warn_rss_gb=0.0001,
                    stop_rss_gb=0.0001,
                    stop_swap_gb=256.0,
                    sentinel_out=sentinel,
                    max_seconds=2.0,
                )
            self.assertEqual(ctx.exception.returncode, 42)
            self.assertTrue(dcu.check_watchdog_sentinel(sentinel)["should_stop"])


# ---------------------------------------------------------------------------
# 5. iOS Touch Driver Validation, Read-Only Preflight & Xcode Build Test
# ---------------------------------------------------------------------------


class TestIosDriverReadOnlyAndBuild(unittest.TestCase):
    def test_explicit_udid_and_lock_and_preflight(self) -> None:
        with self.assertRaises(ValueError):
            icu.validate_udid("booted")
        with self.assertRaises(ValueError):
            icu.validate_udid("")
        with self.assertRaises(ValueError):
            icu.validate_udid("not-a-uuid")

        valid_u = icu.validate_udid("11111111-2222-3333-4444-555555555555")
        self.assertEqual(valid_u, "11111111-2222-3333-4444-555555555555")

        with tempfile.TemporaryDirectory() as tmp:
            with icu.IosSimulatorLock(valid_u, lock_dir=tmp):
                with self.assertRaises(icu.IosLockError):
                    with icu.IosSimulatorLock(valid_u, lock_dir=tmp, timeout_s=0.05):
                        pass

        pre = icu.ios_preflight()
        self.assertEqual(pre["platform"], "ios")
        self.assertTrue(pre["explicit_udid_enforced"])
        self.assertTrue(pre["touch_bridge_project_present"])
        self.assertTrue(pre["ready"], f"iOS preflight not ready: {pre}")

    def test_xcodebuild_touch_bridge_compiles_cleanly(self) -> None:
        # Read-only compile verification (boots zero simulators)
        with tempfile.TemporaryDirectory() as tmp:
            dd = Path(tmp) / "derived"
            xctestrun = icu.ensure_touch_bridge_built(derived_data_dir=dd)
            self.assertTrue(xctestrun.is_file(), f"Expected .xctestrun at {xctestrun}")
            mtime1 = xctestrun.stat().st_mtime_ns
            # Second call hits SHA-256 stamp cache instantly
            xctestrun2 = icu.ensure_touch_bridge_built(derived_data_dir=dd)
            self.assertEqual(xctestrun, xctestrun2)
            self.assertEqual(xctestrun2.stat().st_mtime_ns, mtime1)


# ---------------------------------------------------------------------------
# 6. End-to-End Local Web App Audit (WebCU + Matrix + Export Oracles + Zero Orphans)
# ---------------------------------------------------------------------------

_TEST_WEB_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Export Studio Audit Target</title></head>
<body>
  <h1>Export Studio</h1>
  <label>Format:
    <select id="format">
      <option value="png">png</option>
      <option value="jpeg">jpeg</option>
      <option value="csv">csv</option>
    </select>
  </label>
  <label><input type="checkbox" id="transparent" /> Transparent Background</label>
  <label><input type="checkbox" id="watermark" /> Include Watermark</label>
  <label><input type="checkbox" id="active-only" /> Active Rows Only</label>
  <button id="export-btn" type="button" style="min-width:120px;min-height:46px;">Export File</button>
  <canvas id="preview" width="64" height="64" style="display:block;border:1px solid #888;margin-top:8px;"></canvas>
  <div id="status" role="status" data-audit-output="true">Ready</div>
  <script>
    const fmt = document.getElementById('format');
    const tr = document.getElementById('transparent');
    const wm = document.getElementById('watermark');
    const act = document.getElementById('active-only');
    const status = document.getElementById('status');
    const canvas = document.getElementById('preview');
    const ctx = canvas.getContext('2d');
    const rows = [
      { id: 1, status: 'active', name: 'Alpha' },
      { id: 2, status: 'archived', name: 'Beta' },
      { id: 3, status: 'active', name: 'Gamma' },
      { id: 4, status: 'archived', name: 'Delta' },
    ];
    let counter = 0;

    function syncUI() {
      const f = fmt.value;
      if (f === 'jpeg' || f === 'csv') {
        tr.checked = false;
        tr.disabled = true;
      } else {
        tr.disabled = false;
      }
      ctx.clearRect(0, 0, 64, 64);
      if (!tr.checked) {
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, 64, 64);
      }
      ctx.fillStyle = '#2563eb';
      ctx.fillRect(16, 16, 32, 32);
      if (wm.checked) {
        ctx.fillStyle = '#dc2626';
        ctx.fillRect(4, 4, 14, 14);
      }
      const visRows = act.checked ? rows.filter(r => r.status === 'active') : rows;
      status.textContent = `fmt=${f}|tr=${tr.checked}|wm=${wm.checked}|rows=${visRows.length}`;
    }

    for (const el of [fmt, tr, wm, act]) el.addEventListener('change', syncUI);
    syncUI();

    document.getElementById('export-btn').addEventListener('click', () => {
      syncUI();
      counter++;
      const f = fmt.value;
      const a = document.createElement('a');
      if (f === 'csv') {
        const visRows = act.checked ? rows.filter(r => r.status === 'active') : rows;
        const lines = ['id,status,name', ...visRows.map(r => `${r.id},${r.status},${r.name}`)];
        const blob = new Blob([lines.join('\\n') + '\\n'], { type: 'text/csv' });
        a.href = URL.createObjectURL(blob);
        a.download = `export-${counter}.csv`;
        a.click();
      } else {
        const mime = f === 'jpeg' ? 'image/jpeg' : 'image/png';
        a.href = canvas.toDataURL(mime);
        a.download = `export-${counter}.${f}`;
        a.click();
      }
      status.textContent += '|exported=' + counter;
    });
  </script>
</body>
</html>
"""


class TestEndToEndWebAuditAndZeroOrphans(unittest.TestCase):
    def test_web_combinations_downloads_ledger_and_zero_orphans(self) -> None:
        pre = wcu.web_preflight()
        self.assertTrue(pre["ready"], f"Web preflight failed: {pre}")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                body = _TEST_WEB_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                dl_dir = tmp_dir / "downloads"
                ledger = tmp_dir / "ledger.jsonl"

                with wcu.WebCU(headless=True, viewport="desktop", downloads_dir=dl_dir) as web:
                    web.navigate(f"http://127.0.0.1:{port}/")
                    snap0 = web.snapshot(out=tmp_dir / "s0.png", dom_out=tmp_dir / "s0.dom.json", annotated_out=tmp_dir / "s0.ann.png")
                    self.assertTrue((tmp_dir / "s0.png").is_file())
                    self.assertTrue((tmp_dir / "s0.ann.png").is_file())

                    # Export 1: PNG opaque baseline
                    known = [f["filename"] for f in web.list_downloads()["files"]]
                    web.click(selector="#export-btn")
                    dl1 = web.wait_download(known_files=known, timeout_ms=10000)
                    self.assertTrue(dl1["ok"], dl1)
                    exp1 = eo.verify_export_expectations(
                        dl1["file"]["path"],
                        {"format": "png", "width": 64, "height": 64, "expect_transparent_pixels": False, "expect_non_uniform": True},
                    )
                    self.assertTrue(exp1["passed"], exp1["failures"])

                    # Export 2: PNG + Transparent ON + Watermark ON -> must have transparent pixels AND differ from opaque baseline!
                    web.click(selector="#transparent")
                    web.click(selector="#watermark")
                    known = [f["filename"] for f in web.list_downloads()["files"]]
                    web.click(selector="#export-btn")
                    dl2 = web.wait_download(known_files=known, timeout_ms=10000)
                    self.assertTrue(dl2["ok"], dl2)
                    exp2 = eo.verify_export_expectations(
                        dl2["file"]["path"],
                        {"format": "png", "width": 64, "height": 64, "has_alpha": True, "expect_transparent_pixels": True, "expect_non_uniform": True},
                    )
                    self.assertTrue(exp2["passed"], exp2["failures"])
                    cmp12 = eo.compare_exports(dl1["file"]["path"], dl2["file"]["path"], expect_different=True)
                    self.assertTrue(cmp12["passed"], cmp12)

                    # Conflict Guard: switching to JPEG disables #transparent & exports valid JPEG!
                    web.select_option("#format", "jpeg")
                    snap_jpg = web.snapshot(out=tmp_dir / "s_jpg.png")
                    tr_node = next(n for n in snap_jpg["dom"]["nodes"] if n["identifier"] == "transparent")
                    self.assertFalse(tr_node["enabled"], "Transparent toggle should be disabled in JPEG mode")
                    known = [f["filename"] for f in web.list_downloads()["files"]]
                    web.click(selector="#export-btn")
                    dl3 = web.wait_download(known_files=known, timeout_ms=10000)
                    self.assertTrue(dl3["ok"], dl3)
                    exp3 = eo.verify_export_expectations(dl3["file"]["path"], {"format": "jpeg", "width": 64, "height": 64, "has_alpha": False})
                    self.assertTrue(exp3["passed"], exp3["failures"])

                    # Combination: CSV + Active Rows Only ON (mobile touch tap!) -> exactly 2 active rows
                    web.set_viewport("mobile")
                    web.select_option("#format", "csv")
                    web.touch_tap(selector="#active-only")
                    known = [f["filename"] for f in web.list_downloads()["files"]]
                    web.touch_tap(selector="#export-btn")
                    dl4 = web.wait_download(known_files=known, timeout_ms=10000)
                    self.assertTrue(dl4["ok"], dl4)
                    exp4 = eo.verify_export_expectations(
                        dl4["file"]["path"],
                        {"format": "csv", "required_columns": ["id", "status", "name"], "row_count": 2, "row_predicates": {"status": "active"}},
                    )
                    self.assertTrue(exp4["passed"], exp4["failures"])

                    sigs = web.signals()
                    self.assertEqual(sigs["console_errors"], [])
                    self.assertEqual(sigs["page_errors"], [])
                    self.assertEqual(sigs["http_errors"], [])

                    ac.append_ledger_record(
                        ledger,
                        {
                            "case_id": "E2E-WEB-001",
                            "platform": "web",
                            "status": "pass",
                            "diagnosis_basis": "Observed behavior",
                            "oracle_basis": "Source rule",
                        },
                        evidence_paths=[tmp_dir / "s0.png", dl1["file"]["path"], dl2["file"]["path"], dl3["file"]["path"], dl4["file"]["path"]],
                    )
                    self.assertTrue(ac.verify_ledger_integrity(ledger)["valid"])

                # Verify ZERO orphaned rua-chrome-profile- browser processes remain after WebCU exit!
                ps = subprocess.run(["ps", "-axo", "pid=,ppid=,comm=,command="], capture_output=True, text=True, shell=False, check=True)
                leftovers = [
                    ln for ln in ps.stdout.splitlines()
                    if "--user-data-dir=" in ln
                    and "rua-chrome-profile-" in ln
                    and any(b in ln.lower() for b in ("chrome", "chromium", "msedge", "brave"))
                    and not ln.strip().split()[2].endswith(("sh", "zsh", "bash", "grep"))
                ]
                self.assertEqual(leftovers, [], f"Orphaned headless browser processes remained: {leftovers}")
        finally:
            srv.shutdown()
            srv.server_close()


class TestUnifiedCliSubcommands(unittest.TestCase):
    def test_cli_validate_generate_verify_export_and_blind_sample(self) -> None:
        cli = SCRIPT_DIR / "real_user_audit.py"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            inv_path = d / "inventory.json"
            inv_path.write_text(json.dumps(_sample_inventory(), indent=2), encoding="utf-8")
            mat_json = d / "matrix.json"
            mat_md = d / "matrix.md"

            r_val = subprocess.run([sys.executable, str(cli), "validate-inventory", str(inv_path)], capture_output=True, text=True, shell=False, check=True)
            self.assertTrue(json.loads(r_val.stdout)["valid"])

            r_mat = subprocess.run(
                [sys.executable, str(cli), "generate-matrix", "--inventory", str(inv_path), "--out-json", str(mat_json), "--out-md", str(mat_md), "--mode", "standard"],
                capture_output=True, text=True, shell=False, check=True,
            )
            self.assertEqual(json.loads(r_mat.stdout)["summary"]["pairwise_coverage_pct"], 100.0)
            self.assertTrue(mat_json.is_file() and mat_md.is_file())

            png_base = d / "base.png"
            png_var = d / "var.png"
            _write_test_png(png_base, width=12, height=12, rgba=False, transparent_bg=False)
            _write_test_png(png_var, width=12, height=12, rgba=True, transparent_bg=True)
            r_exp = subprocess.run(
                [
                    sys.executable, str(cli), "verify-export", str(png_var),
                    "--expect-json", json.dumps({"format": "png", "width": 12, "height": 12, "has_alpha": True, "expect_transparent_pixels": True}),
                    "--compare-baseline", str(png_base),
                ],
                capture_output=True, text=True, shell=False, check=True,
            )
            exp_obj = json.loads(r_exp.stdout)
            self.assertTrue(exp_obj["overall_passed"])
            self.assertTrue(exp_obj["comparison"]["sha256_changed"])

            ledger = d / "ledger.jsonl"
            ac.append_ledger_record(ledger, {"case_id": "C1", "status": "pass", "diagnosis_basis": "Observed behavior"}, evidence_paths=[png_var])
            ac.append_ledger_record(ledger, {"case_id": "C2", "status": "fail", "diagnosis_basis": "Measured difference"}, evidence_paths=[png_base])
            r_ver = subprocess.run([sys.executable, str(cli), "verify-ledger", str(ledger)], capture_output=True, text=True, shell=False, check=True)
            self.assertTrue(json.loads(r_ver.stdout)["valid"])

            blind_out = d / "blind.json"
            r_blind = subprocess.run([sys.executable, str(cli), "blind-sample", str(ledger), "--seed", "7", "--out", str(blind_out)], capture_output=True, text=True, shell=False, check=True)
            blind_obj = json.loads(r_blind.stdout)
            self.assertEqual(blind_obj["sampling_summary"]["blind_review_count"], 2)
            self.assertTrue(blind_out.is_file())


class TestVisualOraclesAndDiscovery(unittest.TestCase):
    def test_ciede2000_published_sharma_reference_and_png_roundtrip(self) -> None:
        # Sharma-Wu-Dalal (2005) Table 1 Pair #1: analytical Delta-E 2000 = 2.0425
        de1 = vo.ciede2000((50.0, 2.6772, -79.7751), (50.0, 0.0, -82.7485))
        self.assertAlmostEqual(de1, 2.0425, delta=0.001)
        # Pair #2: analytical Delta-E 2000 = 2.8615
        de2 = vo.ciede2000((50.0, 3.1571, -77.2803), (50.0, 0.0, -82.7485))
        self.assertAlmostEqual(de2, 2.8615, delta=0.001)
        # Identical Lab -> 0.0
        self.assertEqual(vo.ciede2000((62.0, -10.0, 22.0), (62.0, -10.0, 22.0)), 0.0)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "roundtrip.png"
            rgba = bytearray([10, 20, 30, 255, 200, 100, 50, 128, 0, 0, 0, 0, 255, 255, 255, 255])
            vo.write_png_rgba(p, 2, 2, rgba)
            w, h, dec = vo.decode_png_rgba(p)
            self.assertEqual((w, h), (2, 2))
            self.assertEqual(dec, rgba)

    def test_visual_comparison_roi_ignore_mask_and_3up_heatmap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            w, h = 64, 64
            base = bytearray(w * h * 4)
            shifted = bytearray(w * h * 4)
            clock_only = bytearray(w * h * 4)
            for y in range(h):
                for x in range(w):
                    i = (y * w + x) * 4
                    # Clean gradient + crisp blue center card
                    in_card = 16 <= x < 48 and 16 <= y < 48
                    r, g, b = (37, 99, 235) if in_card else (240 - x // 2, 240 - y // 2, 245)
                    base[i : i + 4] = bytes((r, g, b, 255))
                    # Global noticeable color shift (warmer/darker card)
                    sr, sg, sb = (180, 70, 50) if in_card else (r, g, b)
                    shifted[i : i + 4] = bytes((sr, sg, sb, 255))
                    # Identical EXCEPT bright-red dynamic clock badge in top-right (48..63, 0..15)
                    in_clock = x >= 48 and y < 16
                    cr, cg, cb = (240, 20, 20) if in_clock else (r, g, b)
                    clock_only[i : i + 4] = bytes((cr, cg, cb, 255))

            ref_p = vo.write_png_rgba(d / "ref.png", w, h, base)
            shift_p = vo.write_png_rgba(d / "shifted.png", w, h, shifted)
            clock_p = vo.write_png_rgba(d / "clock.png", w, h, clock_only)

            # 1. Identical passes color_critical with 0.0 dE and 1.0 SSIM
            same = vo.compare_visual_reference(ref_p, ref_p, preset="color_critical")
            self.assertTrue(same["passed"])
            self.assertEqual(same["metrics"]["mean_delta_e2000"], 0.0)
            self.assertEqual(same["metrics"]["ssim"], 1.0)

            # 2. Color-shifted fails color_critical & emits a valid 3-up diff contact sheet
            diff_png = d / "diff-3up.png"
            fail_res = vo.compare_visual_reference(ref_p, shift_p, preset="color_critical", diff_out=diff_png)
            self.assertFalse(fail_res["passed"])
            self.assertEqual(fail_res["diagnosis_basis"], "Measured difference")
            self.assertTrue(diff_png.is_file())
            png_meta = eo.inspect_png(diff_png)
            self.assertGreater(png_meta["width"], w * 3)
            self.assertTrue(png_meta["pixel_stats"]["non_uniform"])

            # 3. Dynamic clock defect fails WITHOUT ignore box, PASSES WITH ignore box or left-half ROI!
            no_mask = vo.compare_visual_reference(ref_p, clock_p, preset="color_critical")
            self.assertFalse(no_mask["passed"])
            with_mask = vo.compare_visual_reference(
                ref_p, clock_p, preset="color_critical", ignore_boxes=["48,0,16,16"], diff_out=d / "masked-3up.png"
            )
            self.assertTrue(with_mask["passed"], with_mask["failures"])
            self.assertEqual(with_mask["metrics"]["mean_delta_e2000"], 0.0)
            self.assertEqual(with_mask["dimensions"]["masked_pixels"], 256)

            left_roi = vo.compare_visual_reference(ref_p, clock_p, preset="color_critical", roi="0,0,32,64")
            self.assertTrue(left_roi["passed"], left_roi["failures"])

    def test_metamorphic_relations_discovery_manifest_and_completeness_gate(self) -> None:
        cli = SCRIPT_DIR / "real_user_audit.py"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            w, h = 32, 32
            dark = bytearray([30, 32, 38, 255] * (w * h))
            bright = bytearray([220, 224, 232, 255] * (w * h))
            dark_p = vo.write_png_rgba(d / "dark.png", w, h, dark)
            bright_p = vo.write_png_rgba(d / "bright.png", w, h, bright)

            # Metamorphic relations
            self.assertTrue(vo.verify_metamorphic_visual(dark_p, dark_p, relation="identity")["passed"])
            self.assertFalse(vo.verify_metamorphic_visual(dark_p, bright_p, relation="identity")["passed"])
            self.assertTrue(vo.verify_metamorphic_visual(dark_p, bright_p, relation="must_differ")["passed"])
            self.assertFalse(vo.verify_metamorphic_visual(dark_p, dark_p, relation="must_differ")["passed"])
            self.assertTrue(vo.verify_metamorphic_visual(dark_p, bright_p, relation="luma_increase")["passed"])
            self.assertFalse(vo.verify_metamorphic_visual(bright_p, dark_p, relation="luma_increase")["passed"])
            self.assertTrue(vo.verify_metamorphic_visual(bright_p, dark_p, relation="luma_decrease")["passed"])

            # Local read-only discovery CLI
            r_disc = subprocess.run(
                [sys.executable, str(cli), "discover-oracles", "--workspace", str(d), "--no-scan-apps"],
                capture_output=True, text=True, shell=False, check=True,
            )
            disc_obj = json.loads(r_disc.stdout)
            self.assertEqual(disc_obj["command"], "discover-oracles")
            self.assertIn("media_color", disc_obj["available_cli_engines"])

            # Register oracle & verify tamper detection
            man_p = d / "reference-oracles.json"
            subprocess.run(
                [
                    sys.executable, str(cli), "register-oracle",
                    "--manifest", str(man_p),
                    "--id", "dark-mode-golden",
                    "--capability", "Dark theme rendering",
                    "--strategy", "procedural",
                    "--file", str(dark_p),
                    "--provenance", "Unit test synthetic dark golden",
                    "--preset", "color_critical",
                ],
                capture_output=True, text=True, shell=False, check=True,
            )
            r_vm = subprocess.run([sys.executable, str(cli), "verify-oracle-manifest", str(man_p)], capture_output=True, text=True, shell=False, check=True)
            self.assertTrue(json.loads(r_vm.stdout)["valid"])

            # Matrix propagation + completeness gate enforcing visual_oracle evidence
            inv = _sample_inventory()
            inv["export_channels"][0]["visual_oracle"] = {"oracle_id": "dark-mode-golden", "preset": "color_critical"}
            mat = im.generate_matrix(inv, mode="smoke", seed=42)
            self.assertGreaterEqual(mat["summary"]["visual_oracle_cases"], 1)
            mat_p = d / "matrix.json"
            mat_p.write_text(json.dumps(mat), encoding="utf-8")

            # Missing visual_oracle verdict must FAIL verify-completeness!
            led_bad = d / "bad.jsonl"
            for c in mat["cases"]:
                rec = {"case_id": c["case_id"], "status": "pass", "diagnosis_basis": "Observed behavior"}
                if c["expected_export"].get("triggered"):
                    rec["export_oracle"] = {"passed": True}
                ac.append_ledger_record(led_bad, rec, evidence_paths=[dark_p])
            r_bad = subprocess.run([sys.executable, str(cli), "verify-completeness", "--matrix", str(mat_p), "--ledger", str(led_bad)], capture_output=True, text=True, shell=False, check=False)
            self.assertEqual(r_bad.returncode, 1)
            self.assertTrue(len(json.loads(r_bad.stdout)["visual_cases_missing_evidence"]) >= 1)

            # With visual_oracle verdict -> PASSES verify-completeness & blind-sample preserves expected_visual_oracle!
            led_ok = d / "ok.jsonl"
            for c in mat["cases"]:
                rec = {"case_id": c["case_id"], "status": "pass", "diagnosis_basis": "Observed behavior"}
                if c["expected_export"].get("triggered"):
                    rec["export_oracle"] = {"passed": True}
                if c.get("expected_visual_oracle"):
                    rec["expected_visual_oracle"] = c["expected_visual_oracle"]
                    rec["visual_oracle"] = {"passed": True, "metrics": {"mean_delta_e2000": 0.0, "ssim": 1.0}}
                ac.append_ledger_record(led_ok, rec, evidence_paths=[dark_p])
            r_ok = subprocess.run([sys.executable, str(cli), "verify-completeness", "--matrix", str(mat_p), "--ledger", str(led_ok)], capture_output=True, text=True, shell=False, check=False)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            blind = ac.select_blind_verification_sample(led_ok, seed=42, pass_sample_rate=1.0)
            self.assertTrue(any("expected_visual_oracle" in bc for bc in blind["blind_packet"]["cases"]))


class TestV2SourceHarvesterAndAxRetention(unittest.TestCase):
    def test_harvest_multi_ecosystem_and_extensions_and_ax_retention(self) -> None:
        import plistlib
        import source_harvester as sh

        with tempfile.TemporaryDirectory(prefix="rua-test-harv-") as tmp:
            root = Path(tmp) / "sample-repo"
            root.mkdir()
            (root / "MainWindow.xaml").write_text(
                '<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">'
                '<StackPanel Name="ConvertWorkspace">'
                '<Button Name="ExportBtn" Content="Export Movie" ToolTipService.ToolTip="Export now"/>'
                '<Slider Name="ExposureSlider" Minimum="-4" Maximum="4" StepFrequency="0.05"/>'
                '<CheckBox Name="ProtectHighlights" Content="Protect Highlights"/>'
                '</StackPanel></Window>',
                encoding="utf-8",
            )
            (root / "MainWindow.Tools.cs").write_text(
                'public enum ColorTarget { Rec709, HdrPq }\n'
                'var m = new MenuFlyoutItem { Text = "Reset Grade" };\n',
                encoding="utf-8",
            )
            (root / "CinemaView.swift").write_text(
                'enum ViewMode { case cinema, studio }\n'
                'let item = NSMenuItem(title: "Zoom Window", action: nil, keyEquivalent: "")\n'
                'Button("Toggle Scope") { }.keyboardShortcut("s", modifiers: .command)\n',
                encoding="utf-8",
            )
            (root / "App.tsx").write_text(
                'export function App() { return <div><button data-testid="save-btn">Save Report</button>'
                '<input type="checkbox" aria-label="Include Audio" /></div>; }\n',
                encoding="utf-8",
            )

            # Synthetic macOS .app with matching & mismatched .appex extension
            app_bundle = Path(tmp) / "Sample.app"
            (app_bundle / "Contents" / "PlugIns" / "PreviewExt.appex" / "Contents" / "MacOS").mkdir(parents=True)
            with (app_bundle / "Contents" / "Info.plist").open("wb") as fh:
                plistlib.dump(
                    {
                        "CFBundleIdentifier": "com.example.sample",
                        "CFBundleShortVersionString": "2.0",
                        "CFBundleVersion": "200",
                    },
                    fh,
                )
            exe = app_bundle / "Contents" / "PlugIns" / "PreviewExt.appex" / "Contents" / "MacOS" / "PreviewExt"
            exe.write_bytes(b"#!/bin/sh\nexit 0\n")
            os.chmod(exe, 0o755)
            with (app_bundle / "Contents" / "PlugIns" / "PreviewExt.appex" / "Contents" / "Info.plist").open("wb") as fh:
                plistlib.dump(
                    {
                        "CFBundleIdentifier": "com.example.sample.preview",
                        "CFBundleShortVersionString": "2.0",
                        "CFBundleVersion": "200",
                        "CFBundleExecutable": "PreviewExt",
                        "NSExtension": {
                            "NSExtensionPointIdentifier": "com.apple.quicklook.preview",
                            "NSExtensionPrincipalClass": "PreviewVC",
                            "NSExtensionAttributes": {"QLSupportedContentTypes": ["org.matroska.mkv", "org.smpte.mxf"]},
                        },
                    },
                    fh,
                )

            ext_ok = sh.inspect_os_extensions(app_bundle)
            self.assertTrue(ext_ok["valid"], ext_ok)
            self.assertEqual(ext_ok["extension_count"], 1)

            # Synthetic Windows AppxManifest.xml
            appx = Path(tmp) / "AppxManifest.xml"
            appx.write_text(
                '<Package><Identity Name="SampleWin" Version="2.0.0.0"/>'
                '<Extensions><Extension Category="windows.fileTypeAssociation"><FileType>.mkv</FileType></Extension>'
                '<ThumbnailHandler Clsid="1234"/></Extensions></Package>',
                encoding="utf-8",
            )
            win_ext = sh.inspect_os_extensions(appx)
            self.assertTrue(win_ext["valid"])
            self.assertIn(".mkv", win_ext["file_types"])

            inv = sh.harvest_workspace(root, platform="macos", bundle_path=app_bundle, app_name="Sample")
            self.assertGreaterEqual(len(inv["controls"]), 6)
            self.assertTrue(im.validate_inventory(inv)["valid"])

            # AX tree retention regression check (catches modal wiping controls)
            before_tree = {
                "nodes": [
                    {"role": "AXButton", "label": "Play", "identifier": "play"},
                    {"role": "AXButton", "label": "Pause", "identifier": "pause"},
                    {"role": "AXSlider", "label": "Scrub", "identifier": "scrub"},
                    {"role": "AXCheckBox", "label": "Mute", "identifier": "mute"},
                ]
            }
            wiped_tree = {"nodes": [{"role": "AXButton", "label": "Close Settings", "identifier": "close"}]}
            ret_ok = sh.check_ax_tree_retention(before_tree, before_tree)
            ret_bad = sh.check_ax_tree_retention(before_tree, wiped_tree)
            self.assertTrue(ret_ok["passed"])
            self.assertFalse(ret_bad["passed"])
            self.assertEqual(ret_bad["dropped_count"], 4)


class TestV2CampaignEngineTrialsAndReports(unittest.TestCase):
    def test_frozen_campaign_lifecycle_expiration_minimize_history_and_reports(self) -> None:
        import campaign_engine as ce
        import report_synthesizer as rs
        import trials_engine as te

        with tempfile.TemporaryDirectory(prefix="rua-test-camp-") as tmp:
            base = Path(tmp)
            run_a = base / "run-a"
            ce.campaign_draft(
                run_a,
                platform="macos",
                build="App 1.0 (aaa)",
                environment="macOS 15",
                mode="quick",
                seed=777,
                extra_cases=[
                    ce.make_case("CTRL-A", 1, "Positive control", "Control passes"),
                    ce.make_case("DEP-B", 1, "Dependent black check", "Requires CTRL-A", requires=["CTRL-A"]),
                    ce.make_case(
                        "RAND-001",
                        4,
                        "Seeded random walk",
                        "State stays consistent",
                        sequence=ce.generate_random_walk(ce.default_state_graph_from_inventory(), seed=777, length=8),
                    ),
                ],
            )
            seal = ce.campaign_freeze(run_a)
            self.assertTrue(seal["expected_sha256"])

            # Delta-debugging minimizer produces valid transition-preserving chunks
            cases, _ = ce.campaign_state(run_a)
            cands = ce.delta_debug_chunks(cases["RAND-001"]["sequence"])
            self.assertGreaterEqual(len(cands), 1)
            for cand in cands:
                self.assertTrue(all(a["after"] == b["before"] for a, b in zip(cand, cand[1:])))

            # Add signed extra control before activating
            ce.campaign_extra(run_a, [ce.make_case("EXTRA-01", 2, "Click newly discovered menu", "Menu opens")])

            ev_dir = run_a / "evidence"
            ev_dir.mkdir(parents=True)
            ev_file = ev_dir / "proof.txt"
            ev_file.write_text("observed evidence bytes\n", encoding="utf-8")
            # Superseded orphan diff PNG on disk to prove Visual-comparisons.html filters it out
            (ev_dir / "old-superseded-diff.png").write_bytes(b"placeholder")

            # Fail-closed checks: Pass without tested=true rejected
            with self.assertRaises(ValueError):
                ce.campaign_record(
                    run_a,
                    [{"ids": ["CTRL-A"], "status": "Pass", "steps": ["Run"], "actual": "ok", "evidence": "evidence/proof.txt"}],
                )
            # Fail-closed: DEP-B cannot Pass before positive control CTRL-A passes
            with self.assertRaises(ValueError):
                ce.campaign_record(
                    run_a,
                    [
                        {
                            "ids": ["DEP-B"],
                            "status": "Pass",
                            "tested": True,
                            "supported": True,
                            "steps": ["Run"],
                            "actual": "ok",
                            "evidence": "evidence/proof.txt",
                        }
                    ],
                )

            # Record CTRL-A Pass, then DEP-B Pass, then a crash Fail, and disposition all other non-REVIEW cases
            ce.campaign_record(
                run_a,
                [
                    {
                        "ids": ["CTRL-A"],
                        "status": "Pass",
                        "tested": True,
                        "supported": True,
                        "steps": ["Open control"],
                        "actual": "Control verified",
                        "evidence": "evidence/proof.txt",
                    }
                ],
            )
            cases, _ = ce.campaign_state(run_a)
            batch = []
            for cid, c in cases.items():
                if cid in ("CTRL-A", "REVIEW"):
                    continue
                if cid == "FAULT-04":
                    batch.append(
                        {
                            "ids": [cid],
                            "status": "Fail",
                            "issue": "BUG-001",
                            "title": "Silent wrong-take export on matched-mtime swap",
                            "severity": "High",
                            "confidence": "High",
                            "diagnosis_basis": "Observed behavior",
                            "start": "Take A queued",
                            "steps": ["Swap B onto A path", "Export"],
                            "actual": "Exported B silently",
                            "impact": "Wrong delivery",
                            "evidence": "evidence/proof.txt",
                        }
                    )
                elif cid == "UX-layout-geometry":
                    batch.append(
                        {
                            "ids": [cid],
                            "status": "Fail",
                            "issue": "BUG-CRASH",
                            "title": "Crash on Window Zoom",
                            "severity": "High",
                            "confidence": "High",
                            "diagnosis_basis": "System record",
                            "crash": True,
                            "attempts": ["Attempt 1 SIGABRT", "Attempt 2 SIGABRT"],
                            "start": "Clip fitted",
                            "steps": ["Window -> Zoom"],
                            "actual": "Process aborted",
                            "impact": "Crash",
                            "evidence": "evidence/proof.txt",
                        }
                    )
                elif cid == "REG-compare":
                    batch.append({"ids": [cid], "status": "Blocked", "actual": "No prior baseline available"})
                elif cid == "RAND-001":
                    batch.append(
                        {
                            "ids": [cid],
                            "status": "Pass",
                            "tested": True,
                            "supported": True,
                            "delivered": len(c["sequence"]),
                            "steps": ["Execute sequence"],
                            "actual": "All transitions clean",
                            "evidence": "evidence/proof.txt",
                        }
                    )
                elif cid.startswith("FAST-"):
                    batch.append(
                        {
                            "ids": [cid],
                            "status": "Pass",
                            "tested": True,
                            "supported": True,
                            "delivered": c["target_count"],
                            "elapsed_seconds": 1.25,
                            "steps": ["Run rapid burst"],
                            "actual": "All burst inputs clean",
                            "evidence": "evidence/proof.txt",
                        }
                    )
                else:
                    batch.append(
                        {
                            "ids": [cid],
                            "status": "Pass",
                            "tested": True,
                            "supported": True,
                            "steps": ["Execute check"],
                            "actual": "Observed passing",
                            "evidence": "evidence/proof.txt",
                        }
                    )
            ce.campaign_record(run_a, batch)

            # Submit independent Stage 11 REVIEW matching current sample revision
            cases_now, entries_now = ce.campaign_state(run_a, checked=True)
            sample = ce.compute_review_sample_for(cases_now, entries_now, 777)
            ce.campaign_record(
                run_a,
                [
                    {
                        "ids": ["REVIEW"],
                        "status": "Pass",
                        "tested": True,
                        "supported": True,
                        "reviewer": "independent_checker",
                        "revision": sample["revision"],
                        "check_all": sample["check_all"],
                        "check_passes": sample["check_passes"],
                        "steps": ["Audit sampled raw evidence"],
                        "actual": "Evidence reconciled",
                        "evidence": "evidence/proof.txt",
                    }
                ],
            )
            rep = rs.synthesize_campaign_reports(run_a, out_dir=run_a / "closeout")
            self.assertEqual(rep["recommendation"], "HOLD")
            self.assertTrue(rep["review_passed"])
            self.assertEqual(rep["incomplete_crash_replays"], ["BUG-CRASH"])
            self.assertEqual(rep["visual_panels_superseded_excluded"], 1)
            self.assertTrue((run_a / "closeout" / "Review.html").is_file())
            self.assertTrue((run_a / "closeout" / "AUDIT-SUMMARY.md").is_file())
            self.assertTrue((run_a / "closeout" / "FINDINGS.md").is_file())
            self.assertTrue((run_a / "closeout" / "Coverage-exceptions.csv").is_file())

            # Refusal to merge crash issue in review.json
            (run_a / "review.json").write_text(
                json.dumps({"BUG-CRASH": {"merge_into": "BUG-001", "reason": "bad merge"}}), encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                ce.apply_review_triage(run_a, entries_now)
            (run_a / "review.json").unlink()

            # Adding ANY extra case after REVIEW must automatically expire REVIEW to Inconclusive!
            ce.campaign_extra(run_a, [ce.make_case("EXTRA-LATE", 2, "Late discovery", "Expires review")])
            _, checked_after = ce.campaign_state(run_a, checked=True)
            rev_rec = [e for e in checked_after if "REVIEW" in e["ids"]][-1]
            self.assertEqual(rev_rec["status"], "Inconclusive")
            self.assertIn("Review sample expired", rev_rec["actual"])

            # Archive history & matched-seed paired run comparison
            hist = base / "history.jsonl"
            arch = te.archive_history(run_a, hist, ["BUG-001"])
            self.assertEqual(arch["appended_records"], 1)

            run_b = base / "run-b"
            ce.campaign_draft(
                run_b,
                platform="macos",
                build="App 1.1 (bbb)",
                environment="macOS 15",
                mode="quick",
                retest_from=run_a,
                history_path=hist,
            )
            ce.campaign_freeze(run_b)
            ev_b = run_b / "evidence"
            ev_b.mkdir()
            (ev_b / "ok.txt").write_text("fixed\n", encoding="utf-8")
            ce.campaign_record(
                run_b,
                [
                    {
                        "ids": ["FAULT-04", "REG-BUG-001"],
                        "status": "Pass",
                        "tested": True,
                        "supported": True,
                        "steps": ["Replay swap"],
                        "actual": "App detected swap cleanly",
                        "evidence": "evidence/ok.txt",
                    }
                ],
            )
            cmp_res = te.compare_runs(run_a, run_b)
            self.assertTrue(cmp_res["seed_match"])
            self.assertIn("FAULT-04", cmp_res["fixes"])

            # Resource trend leak detector
            flat_pts = [{"elapsed": i * 10.0, "rss": 100 * 1024**2, "cpu": 5.0, "handles": 50, "children": 0, "free_bytes": 10**9} for i in range(12)]
            leak_pts = [{"elapsed": i * 10.0, "rss": (100 + i * 20) * 1024**2, "cpu": 5.0, "handles": 50 + i * 40, "children": 0, "free_bytes": 10**9} for i in range(12)]
            self.assertTrue(te.compute_resource_trend(flat_pts)["passed"])
            self.assertFalse(te.compute_resource_trend(leak_pts)["passed"])


class TestV2MotionOracleAndHdrVisuals(unittest.TestCase):
    def test_temporal_glitch_edge_strip_overlap_and_barcodes(self) -> None:
        import motion_oracle as mo

        w, h = 96, 54

        def solid(r: int, g: int, b: int) -> bytes:
            return bytes([r, g, b]) * (w * h)

        def textured(seed_off: int) -> bytes:
            buf = bytearray(w * h * 3)
            for y in range(h):
                for x in range(w):
                    v = ((x * 13 + y * 29 + seed_off) % 180) + 40
                    off = (y * w + x) * 3
                    buf[off : off + 3] = bytes([v, (v + 30) % 255, (v + 60) % 255])
            return bytes(buf)

        # 1. BLACK_FLASH
        scene = textured(10)
        seq_bf = [(i / 60.0, solid(0, 0, 0) if i == 3 else scene, w, h) for i in range(8)]
        r_bf = mo.analyze_frame_sequence(seq_bf)
        self.assertFalse(r_bf["passed"])
        self.assertIn("BLACK_FLASH", r_bf["anomaly_counts_by_kind"])

        # 2. EDGE_STRIP_OVERLAP (dual-aspect ghosting: center changes to scene B while outer left/right retain scene A for 1 frame)
        scene_a = textured(10)
        scene_b = solid(220, 220, 220)
        hybrid = bytearray(scene_a)
        for y in range(h):
            for x in range(int(w * 0.18), int(w * 0.82)):
                off = (y * w + x) * 3
                hybrid[off : off + 3] = b"\xdc\xdc\xdc"
        seq_edge = [
            (0 / 60.0, scene_a, w, h),
            (1 / 60.0, scene_a, w, h),
            (2 / 60.0, bytes(hybrid), w, h),  # dual-aspect overlap frame!
            (3 / 60.0, scene_b, w, h),
            (4 / 60.0, scene_b, w, h),
        ]
        r_edge = mo.analyze_frame_sequence(seq_edge)
        self.assertFalse(r_edge["passed"])
        self.assertIn("EDGE_STRIP_OVERLAP", r_edge["anomaly_counts_by_kind"])

        # 3. Barcoded frame render + independent decode + Pause-at-Keypress drift detection
        f0 = mo.render_barcoded_frame_rgb(100, 320, 180)
        f1 = mo.render_barcoded_frame_rgb(101, 320, 180)
        f2 = mo.render_barcoded_frame_rgb(102, 320, 180)
        self.assertEqual(mo.decode_frame_barcode(f0, 320, 180), 100)
        self.assertEqual(mo.decode_frame_barcode(f2, 320, 180), 102)

        pause_ok = mo.analyze_frame_sequence(
            [(0.0, f0, 320, 180), (0.016, f1, 320, 180), (0.032, f1, 320, 180)],
            decode_barcodes=True,
            keypress_time_s=0.016,
            paused=True,
        )
        self.assertTrue(pause_ok["passed"])

        pause_drift = mo.analyze_frame_sequence(
            [(0.0, f0, 320, 180), (0.016, f1, 320, 180), (0.032, f2, 320, 180)],
            decode_barcodes=True,
            keypress_time_s=0.016,
            paused=True,
        )
        self.assertFalse(pause_drift["passed"])
        self.assertTrue(any(e["flag"] == "pause_keypress_drift" for e in pause_drift["barcode_events"]))

    def test_hdr_pq_delta_e_itp_fp16_and_anti_false_pass_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rua-test-hdr-") as tmp:
            d = Path(tmp)
            # Build patterned 32x32 FP16 linear709 capture + sidecar
            w, h = 32, 32
            floats = []
            for y in range(h):
                for x in range(w):
                    v = 0.05 + 0.9 * (x / (w - 1)) * (0.4 + 0.6 * (y / (h - 1)))
                    floats.extend([v, v * 0.9, v * 0.8, 1.0])
            raw_bytes = struct.pack(f"<{w * h * 4}e", *floats)
            ref_raw = d / "ref.rgba16f"
            act_raw = d / "act.rgba16f"
            ref_raw.write_bytes(raw_bytes)
            act_raw.write_bytes(raw_bytes)
            meta = {"width": w, "height": h, "seconds": 1.0, "format": "linear709", "motionOnly": False}
            ref_raw.with_suffix(".json").write_text(json.dumps(meta), encoding="utf-8")
            act_raw.with_suffix(".json").write_text(json.dumps(meta), encoding="utf-8")

            res_ok = vo.compare_hdr_or_linear_visual(ref_raw, act_raw, target="pq", white_nits=203.0)
            self.assertTrue(res_ok["passed"], res_ok)
            self.assertEqual(res_ok["unit"], "ΔEITP")
            self.assertAlmostEqual(res_ok["metrics"]["mean"], 0.0, places=3)

            # motionOnly=True must be rejected for color scoring
            bad_meta = dict(meta, motionOnly=True)
            act_raw.with_suffix(".json").write_text(json.dumps(bad_meta), encoding="utf-8")
            with self.assertRaises(ValueError):
                vo.decode_rgba16f_float(act_raw)

            # Black control catches lifted black pixel (> 0.1 nit)
            blk_ref = d / "blk_ref.rgba16f"
            blk_bad = d / "blk_bad.rgba16f"
            blk_ref.write_bytes(struct.pack(f"<{w * h * 4}e", *([0.0, 0.0, 0.0, 1.0] * (w * h))))
            lifted = [0.0, 0.0, 0.0, 1.0] * (w * h)
            lifted[0:3] = [0.05, 0.05, 0.05]  # 5 nits bright stale pixel!
            blk_bad.write_bytes(struct.pack(f"<{w * h * 4}e", *lifted))
            blk_ref.with_suffix(".json").write_text(json.dumps(meta), encoding="utf-8")
            blk_bad.with_suffix(".json").write_text(json.dumps(meta), encoding="utf-8")
            r_blk = vo.compare_hdr_or_linear_visual(blk_ref, blk_bad, target="pq", white_nits=100.0, black_control=True)
            self.assertFalse(r_blk["passed"])


class TestV2ExportsFaultDrillsAndWinCU(unittest.TestCase):
    def test_exr_xml_redaction_swap_gauntlet_and_win_cu(self) -> None:
        import fault_drills as fd
        import win_cu as wc

        with tempfile.TemporaryDirectory(prefix="rua-test-v2exp-") as tmp:
            d = Path(tmp)

            def _make_exr(include_all: bool) -> bytes:
                out = bytearray(b"\x76\x2f\x31\x01" + struct.pack("<I", 2))
                attrs = [
                    ("channels", "chlist", b"R\x00" + struct.pack("<iB3xii", 1, 0, 1, 1) + b"\x00"),
                    ("compression", "compression", b"\x00"),
                    ("dataWindow", "box2i", struct.pack("<iiii", 0, 0, 15, 15)),
                    ("displayWindow", "box2i", struct.pack("<iiii", 0, 0, 15, 15)),
                    ("lineOrder", "lineOrder", b"\x00"),
                    ("pixelAspectRatio", "float", struct.pack("<f", 1.0)),
                    ("screenWindowCenter", "v2f", struct.pack("<ff", 0.0, 0.0)),
                ]
                if include_all:
                    attrs.append(("screenWindowWidth", "float", struct.pack("<f", 1.0)))
                for name, atype, aval in attrs:
                    out.extend(name.encode() + b"\x00" + atype.encode() + b"\x00" + struct.pack("<I", len(aval)) + aval)
                out.append(0)  # end of header
                return bytes(out)

            good_exr = d / "good.exr"
            bad_exr = d / "missing_sww.exr"
            good_exr.write_bytes(_make_exr(True))
            bad_exr.write_bytes(_make_exr(False))

            r_exr_ok = eo.verify_export_expectations(good_exr, {"format": "exr"})
            r_exr_bad = eo.verify_export_expectations(bad_exr, {"format": "exr"})
            self.assertTrue(r_exr_ok["passed"], r_exr_ok)
            self.assertFalse(r_exr_bad["passed"])
            self.assertIn("screenWindowWidth", r_exr_bad["inspection"]["details"]["missing_required_attributes"])

            # XML / FCPXML validator
            good_xml = d / "markers.fcpxml"
            bad_xml = d / "broken.fcpxml"
            good_xml.write_text('<?xml version="1.0"?><fcpxml version="1.10"><resources/></fcpxml>', encoding="utf-8")
            bad_xml.write_text('<?xml version="1.0"?><fcpxml version="1.10"><resources></fcpxml>', encoding="utf-8")
            self.assertTrue(eo.verify_export_expectations(good_xml, {"format": "xml", "root_tag": "fcpxml"})["passed"])
            self.assertFalse(eo.verify_export_expectations(bad_xml, {"format": "xml", "root_tag": "fcpxml"})["passed"])

            # Redaction scanner
            leak_txt = d / "feedback.txt"
            clean_txt = d / "clean.txt"
            leak_txt.write_text("Log path: /Users/alice/Projects/app.log and /Volumes/ExternalDrive/take.mov\n", encoding="utf-8")
            clean_txt.write_text("Log path: <REDACTED_HOME>/app.log\n", encoding="utf-8")
            r_leak = eo.scan_redaction(leak_txt)
            self.assertFalse(r_leak["passed"])
            self.assertGreaterEqual(r_leak["finding_count"], 2)
            self.assertTrue(eo.scan_redaction(clean_txt)["passed"])

            # Matched-size & matched-mtime same-path swap drill
            fa = d / "take_a.bin"
            fb = d / "take_b.bin"
            fa.write_bytes(b"TAKE_A_CONTENT_12345")
            fb.write_bytes(b"TAKE_B_LONGER_REPLACEMENT_DATA_987654321")
            prep = fd.prepare_same_path_swap(d / "swap_scratch", fa, fb, match_size=True, match_mtime=True)
            swapped = fd.execute_same_path_swap(prep["manifest_path"])
            self.assertTrue(swapped["size_matched"])
            self.assertTrue(swapped["mtime_matched"])
            self.assertTrue(swapped["content_changed"])

            # Path gauntlet & cleanup
            gaunt = fd.prepare_path_gauntlet(d / "gauntlet_scratch", fa)
            self.assertGreaterEqual(gaunt["fixtures"]["long_path_length"], 220)
            self.assertTrue(Path(gaunt["fixtures"]["same_basename_a"]).is_file())
            self.assertTrue(Path(gaunt["fixtures"]["same_basename_b"]).is_file())
            cleaned = fd.cleanup_path_gauntlet(gaunt["manifest_path"])
            self.assertTrue(cleaned["readonly_dir_restored"])

            # Windows driver cross-platform parsers & guards
            self.assertEqual(wc.resolve_vk_code("space"), 0x20)
            norm_uia = wc.normalize_uia_tree([{"name": "Export", "automationId": "btnExport", "controlType": "ControlType.Button", "isEnabled": True, "rect": [0, 0, 100, 40]}])
            self.assertEqual(norm_uia["nodes"][0]["identifier"], "btnExport")
            filtered = wc.filter_windows_safely(
                [
                    {"process_name": "Code.exe", "title": "TargetApp - VSCode"},
                    {"process_name": "TargetApp.exe", "title": "TargetApp"},
                ],
                title_contains="TargetApp",
            )
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0]["process_name"], "TargetApp.exe")
            modals = wc.detect_suspicious_modals([{"process_name": "WerFault.exe", "title": "TargetApp has stopped working"}])
            self.assertEqual(len(modals), 1)

            # macOS native Swift probe-media & display-modes live smoke test
            if sys.platform == "darwin":
                import desktop_cu as dc

                cu = dc.DesktopCU()
                dm = cu.display_modes()
                self.assertGreaterEqual(dm["display_count"], 1)
                png_ok = d / "valid.png"
                vo.write_png_rgba(png_ok, 16, 16, bytes([40, 120, 200, 255] * 256))
                pr_ok = cu.probe_media(png_ok)
                self.assertTrue(pr_ok["decodable"], pr_ok)
                pr_bad = cu.probe_media(bad_exr)
                self.assertFalse(pr_bad["decodable"], pr_bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
