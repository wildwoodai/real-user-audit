#!/usr/bin/env python3
"""Unified CLI entrypoint for Cross-Platform Real-User Audit (macOS, Web, iOS touch)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from audit_core import (  # noqa: E402
    analyze_wav_audio,
    diff_ui_trees,
    evaluate_memory_guard,
    select_blind_verification_sample,
    verify_execution_completeness,
    verify_ledger_integrity,
)
from export_oracles import compare_exports, verify_export_expectations  # noqa: E402
from interaction_matrix import (  # noqa: E402
    VALID_COVERAGE_MODES,
    audit_inventory_coverage,
    generate_matrix,
    load_inventory,
    render_matrix_markdown,
    validate_inventory,
)
from visual_oracles import (  # noqa: E402
    VALID_METAMORPHIC_RELATIONS,
    VALID_ORACLE_STRATEGIES,
    VISUAL_PRESETS,
    compare_visual_reference,
    discover_local_oracles,
    register_reference_oracle,
    verify_metamorphic_visual,
    verify_oracle_manifest,
)


def _run_preflight(platform: str, *, app: str | None = None, bundle_id: str | None = None) -> dict[str, Any]:
    targets = ["macos", "web", "ios"] if platform == "all" else [platform]
    out: dict[str, Any] = {"command": "preflight", "platforms": {}}

    for target in targets:
        if target == "macos":
            try:
                from desktop_cu import DesktopCU

                cu = DesktopCU()
                out["platforms"]["macos"] = cu.preflight(bundle_id=bundle_id, app=app)
            except Exception as exc:
                out["platforms"]["macos"] = {"ready": False, "error": str(exc)}
        elif target == "web":
            try:
                from web_cu import web_preflight

                out["platforms"]["web"] = web_preflight()
            except Exception as exc:
                out["platforms"]["web"] = {"ready": False, "error": str(exc)}
        elif target == "ios":
            try:
                from ios_cu import ios_preflight

                out["platforms"]["ios"] = ios_preflight()
            except Exception as exc:
                out["platforms"]["ios"] = {"ready": False, "error": str(exc)}
    return out


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="real_user_audit.py",
        description="Cross-platform real-user audit CLI (macOS, Web, iOS touch)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight", help="Run read-only preflight for macos, web, ios, or all")
    p_pre.add_argument("--platform", choices=["macos", "web", "ios", "all"], default="all")
    p_pre.add_argument("--app", default=None, help="Optional macOS .app path")
    p_pre.add_argument("--bundle-id", default=None, help="Optional macOS bundle ID")

    p_val = sub.add_parser("validate-inventory", help="Validate interaction-inventory.json")
    p_val.add_argument("inventory")

    p_cov = sub.add_parser(
        "audit-inventory-coverage",
        help="Mechanically diff live AX/DOM/XCUI snapshots & macOS menu dumps against interaction-inventory.json",
    )
    p_cov.add_argument("--inventory", required=True)
    p_cov.add_argument("--snapshot", action="append", default=[], help="Live snapshot JSON file (repeatable)")
    p_cov.add_argument("--menu", action="append", default=[], help="macOS menu --list JSON file (repeatable)")
    p_cov.add_argument("--include-os-boilerplate-menus", action="store_true")
    p_cov.add_argument("--allow-gaps", action="store_true", help="Return exit 0 even if uninventoried controls exist")

    p_mat = sub.add_parser("generate-matrix", help="Generate full-Cartesian / pairwise / 3-way expected-outcomes matrix")
    p_mat.add_argument("--inventory", required=True)
    p_mat.add_argument("--out-json", default=None)
    p_mat.add_argument("--out-md", default=None)
    p_mat.add_argument("--mode", choices=list(VALID_COVERAGE_MODES), default="standard")
    p_mat.add_argument("--full-threshold", type=int, default=None, help="Max valid combinations per cluster to enumerate 100%% full Cartesian")
    p_mat.add_argument("--max-three-way", type=int, default=64, help="Cap for t=3 fallback cases on very large clusters")
    p_mat.add_argument("--seed", type=int, default=42)

    p_exp = sub.add_parser("verify-export", help="Verify exported file against expectations and/or baseline")
    p_exp.add_argument("file")
    p_exp.add_argument("--expect-json", default=None, help="JSON file or inline JSON object of expectations")
    p_exp.add_argument("--compare-baseline", default=None, help="Optional baseline export file for differential proof")
    p_exp.add_argument("--expect-identical", action="store_true", help="When comparing, assert identical instead of different")
    p_exp.add_argument("--positive-control-wav", default=None)

    p_diff = sub.add_parser("diff-trees", help="Diff two UI tree JSON files (macOS AX, Web DOM+ARIA, or iOS XCUI)")
    p_diff.add_argument("before")
    p_diff.add_argument("after")
    p_diff.add_argument("--platform", choices=["auto", "macos", "web", "ios"], default="auto")

    p_wav = sub.add_parser("analyze-wav", help="Analyze PCM WAV RMS/peak/silence")
    p_wav.add_argument("wav")
    p_wav.add_argument("--silence-dbfs", type=float, default=-60.0)
    p_wav.add_argument("--min-active-ratio", type=float, default=0.02)
    p_wav.add_argument("--positive-control", default=None)

    p_mem = sub.add_parser("eval-memory", help="Evaluate memory/swap circuit breaker")
    p_mem.add_argument("--phys-footprint-bytes", type=int, required=True)
    p_mem.add_argument("--swap-used-bytes", type=int, required=True)
    p_mem.add_argument("--warn-rss-gb", type=float, default=10.0)
    p_mem.add_argument("--stop-rss-gb", type=float, default=14.0)
    p_mem.add_argument("--stop-swap-gb", type=float, default=8.0)

    p_ver = sub.add_parser("verify-ledger", help="Verify SHA-256 hash-chained JSONL ledger integrity")
    p_ver.add_argument("ledger")

    p_comp = sub.add_parser(
        "verify-completeness",
        help="Mechanically verify 100%% of matrix cases were executed, verified, and chained in the ledger",
    )
    p_comp.add_argument("--matrix", required=True)
    p_comp.add_argument("--ledger", required=True)
    p_comp.add_argument("--skip-export-evidence-check", action="store_true")
    p_comp.add_argument("--skip-visual-evidence-check", action="store_true")

    p_disc = sub.add_parser(
        "discover-oracles",
        help="Read-only discovery of installed independent CLI renderers, workspace design assets, and desktop reference apps",
    )
    p_disc.add_argument("--workspace", default=None)
    p_disc.add_argument("--no-scan-apps", action="store_true")

    p_reg = sub.add_parser(
        "register-oracle",
        help="Lock an approved golden reference visual with SHA-256 digest & provenance into reference-oracles.json",
    )
    p_reg.add_argument("--manifest", required=True)
    p_reg.add_argument("--id", required=True)
    p_reg.add_argument("--capability", required=True)
    p_reg.add_argument("--strategy", choices=list(VALID_ORACLE_STRATEGIES), required=True)
    p_reg.add_argument("--provenance", required=True)
    p_reg.add_argument("--file", default=None)
    p_reg.add_argument("--preset", choices=list(VISUAL_PRESETS), default="ui_layout")
    p_reg.add_argument("--roi", default=None)
    p_reg.add_argument("--ignore-box", action="append", default=[])
    p_reg.add_argument("--metamorphic-relation", choices=list(VALID_METAMORPHIC_RELATIONS), default=None)

    p_vman = sub.add_parser("verify-oracle-manifest", help="Verify SHA-256 digests of registered reference visuals")
    p_vman.add_argument("manifest")

    p_vis = sub.add_parser(
        "verify-visual",
        help="Perceptually compare actual visual vs reference visual (CIEDE2000, SSIM, ROI/ignore masks, 3-up diff heatmap)",
    )
    p_vis.add_argument("--reference", required=True)
    p_vis.add_argument("--actual", required=True)
    p_vis.add_argument("--preset", choices=list(VISUAL_PRESETS), default="ui_layout")
    p_vis.add_argument("--roi", default=None)
    p_vis.add_argument("--ignore-box", action="append", default=[])
    p_vis.add_argument("--max-mean-delta-e", type=float, default=None)
    p_vis.add_argument("--max-p99-delta-e", type=float, default=None)
    p_vis.add_argument("--min-ssim", type=float, default=None)
    p_vis.add_argument("--max-pct-above-jnd", type=float, default=None)
    p_vis.add_argument("--normalize-srgb", action="store_true")
    p_vis.add_argument("--ref-frame-time-s", type=float, default=None)
    p_vis.add_argument("--actual-frame-time-s", type=float, default=None)
    p_vis.add_argument("--max-analysis-dim", type=int, default=512)
    p_vis.add_argument("--allow-resize", action="store_true")
    p_vis.add_argument("--diff-out", default=None)

    p_meta = sub.add_parser(
        "verify-metamorphic",
        help="Verify metamorphic visual relation (identity, must_differ, luma_increase, luma_decrease) without external renderer",
    )
    p_meta.add_argument("--relation", choices=list(VALID_METAMORPHIC_RELATIONS), required=True)
    p_meta.add_argument("--before", required=True)
    p_meta.add_argument("--after", required=True)
    p_meta.add_argument("--roi", default=None)
    p_meta.add_argument("--ignore-box", action="append", default=[])
    p_meta.add_argument("--min-delta-e", type=float, default=2.0)
    p_meta.add_argument("--min-changed-pct", type=float, default=1.0)
    p_meta.add_argument("--min-luma-shift", type=float, default=3.0)
    p_meta.add_argument("--normalize-srgb", action="store_true")
    p_meta.add_argument("--diff-out", default=None)

    p_blind = sub.add_parser("blind-sample", help="Build zero-rationale blind verification packet from ledger")
    p_blind.add_argument("ledger")
    p_blind.add_argument("--seed", type=int, default=42)
    p_blind.add_argument("--pass-rate", type=float, default=0.10)
    p_blind.add_argument("--out", default=None)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.cmd == "preflight":
        res = _run_preflight(args.platform, app=args.app, bundle_id=args.bundle_id)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "validate-inventory":
        inv = load_inventory(args.inventory)
        res = validate_inventory(inv)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["valid"] else 1

    if args.cmd == "audit-inventory-coverage":
        inv = load_inventory(args.inventory)
        snaps = [(str(p), json.loads(Path(p).read_text(encoding="utf-8"))) for p in args.snapshot]
        menus = [(str(p), json.loads(Path(p).read_text(encoding="utf-8"))) for p in args.menu]
        res = audit_inventory_coverage(
            inv,
            snapshots=snaps,
            menu_dumps=menus,
            ignore_os_boilerplate_menus=not args.include_os_boilerplate_menus,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if (res["passed"] or args.allow_gaps) else 1

    if args.cmd == "generate-matrix":
        inv = load_inventory(args.inventory)
        mat = generate_matrix(
            inv,
            mode=args.mode,
            seed=args.seed,
            full_threshold=args.full_threshold,
            max_three_way=args.max_three_way,
        )
        if args.out_json:
            out_j = Path(args.out_json)
            out_j.parent.mkdir(parents=True, exist_ok=True)
            out_j.write_text(json.dumps(mat, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.out_md:
            out_m = Path(args.out_md)
            out_m.parent.mkdir(parents=True, exist_ok=True)
            out_m.write_text(render_matrix_markdown(mat), encoding="utf-8")
        print(json.dumps({"summary": mat["summary"], "out_json": args.out_json, "out_md": args.out_md}, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-export":
        expectations: dict[str, Any] = {}
        if args.expect_json:
            p_exp = Path(args.expect_json)
            if p_exp.is_file():
                expectations = json.loads(p_exp.read_text(encoding="utf-8"))
            else:
                expectations = json.loads(args.expect_json)
        res = verify_export_expectations(
            args.file,
            expectations,
            positive_control_wav=args.positive_control_wav,
        )
        ok = res["passed"]
        if args.compare_baseline:
            cmp_res = compare_exports(
                args.compare_baseline,
                args.file,
                expect_different=not args.expect_identical,
            )
            res["comparison"] = cmp_res
            ok = ok and cmp_res["passed"]
        res["overall_passed"] = ok
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if ok else 1

    if args.cmd == "diff-trees":
        before = json.loads(Path(args.before).read_text(encoding="utf-8"))
        after = json.loads(Path(args.after).read_text(encoding="utf-8"))
        res = diff_ui_trees(before, after, platform=args.platform)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "analyze-wav":
        res = analyze_wav_audio(
            args.wav,
            silence_dbfs=args.silence_dbfs,
            min_active_ratio=args.min_active_ratio,
            positive_control_wav=args.positive_control,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "eval-memory":
        res = evaluate_memory_guard(
            args.phys_footprint_bytes,
            args.swap_used_bytes,
            warn_rss_gb=args.warn_rss_gb,
            stop_rss_gb=args.stop_rss_gb,
            stop_swap_gb=args.stop_swap_gb,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-ledger":
        res = verify_ledger_integrity(args.ledger)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["valid"] else 1

    if args.cmd == "verify-completeness":
        res = verify_execution_completeness(
            args.matrix,
            args.ledger,
            require_export_evidence=not args.skip_export_evidence_check,
            require_visual_evidence=not args.skip_visual_evidence_check,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

    if args.cmd == "discover-oracles":
        res = discover_local_oracles(workspace=args.workspace, scan_apps=not args.no_scan_apps)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "register-oracle":
        entry = register_reference_oracle(
            args.manifest,
            oracle_id=args.id,
            capability=args.capability,
            strategy=args.strategy,
            provenance=args.provenance,
            reference_file=args.file,
            preset=args.preset,
            roi=args.roi,
            ignore_boxes=args.ignore_box,
            metamorphic_relation=args.metamorphic_relation,
        )
        print(json.dumps(entry, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-oracle-manifest":
        res = verify_oracle_manifest(args.manifest)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["valid"] else 1

    if args.cmd == "verify-visual":
        res = compare_visual_reference(
            args.reference,
            args.actual,
            preset=args.preset,
            roi=args.roi,
            ignore_boxes=args.ignore_box,
            max_mean_delta_e=args.max_mean_delta_e,
            max_p99_delta_e=args.max_p99_delta_e,
            min_ssim=args.min_ssim,
            max_pct_above_jnd=args.max_pct_above_jnd,
            normalize_srgb=args.normalize_srgb,
            ref_frame_time_s=args.ref_frame_time_s,
            actual_frame_time_s=args.actual_frame_time_s,
            max_analysis_dim=args.max_analysis_dim,
            allow_resize=args.allow_resize,
            diff_out=args.diff_out,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

    if args.cmd == "verify-metamorphic":
        res = verify_metamorphic_visual(
            args.before,
            args.after,
            relation=args.relation,
            roi=args.roi,
            ignore_boxes=args.ignore_box,
            min_delta_e=args.min_delta_e,
            min_changed_pct=args.min_changed_pct,
            min_luma_shift=args.min_luma_shift,
            normalize_srgb=args.normalize_srgb,
            diff_out=args.diff_out,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

    if args.cmd == "blind-sample":
        res = select_blind_verification_sample(args.ledger, seed=args.seed, pass_sample_rate=args.pass_rate)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
