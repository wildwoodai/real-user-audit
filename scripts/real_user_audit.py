#!/usr/bin/env python3
"""Unified CLI entrypoint for Cross-Platform Real-User Audit v2.0 (macOS, Windows, Web, iOS)."""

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
    PLATFORMS,
    analyze_wav_audio,
    diff_ui_trees,
    evaluate_memory_guard,
    select_blind_verification_sample,
    verify_execution_completeness,
    verify_ledger_integrity,
)
from campaign_engine import (  # noqa: E402
    CAMPAIGN_MODES,
    campaign_draft,
    campaign_extra,
    campaign_freeze,
    campaign_progress,
    campaign_record,
    campaign_state,
    compute_review_sample_for,
    delta_debug_chunks,
)
from export_oracles import (  # noqa: E402
    compare_exports,
    scan_redaction,
    verify_export_expectations,
)
from fault_drills import (  # noqa: E402
    cleanup_path_gauntlet,
    cleanup_quota_volume,
    execute_same_path_swap,
    prepare_path_gauntlet,
    prepare_quota_volume,
    prepare_same_path_swap,
)
from interaction_matrix import (  # noqa: E402
    VALID_COVERAGE_MODES,
    audit_inventory_coverage,
    generate_matrix,
    load_inventory,
    render_matrix_markdown,
    validate_inventory,
)
from motion_oracle import make_motion_fixture, scan_motion_source  # noqa: E402
from report_synthesizer import synthesize_campaign_reports  # noqa: E402
from source_harvester import (  # noqa: E402
    check_ax_tree_retention,
    harvest_workspace,
    inspect_os_extensions,
)
from trials_engine import (  # noqa: E402
    archive_history,
    compare_runs,
    compute_resource_trend,
    sample_resources,
)
from visual_oracles import (  # noqa: E402
    VALID_METAMORPHIC_RELATIONS,
    VALID_ORACLE_STRATEGIES,
    VISUAL_PRESETS,
    compare_hdr_or_linear_visual,
    compare_visual_reference,
    discover_local_oracles,
    register_reference_oracle,
    verify_metamorphic_visual,
    verify_oracle_manifest,
)


def _run_preflight(platform: str, *, app: str | None = None, bundle_id: str | None = None) -> dict[str, Any]:
    targets = list(PLATFORMS) if platform == "all" else [platform]
    out: dict[str, Any] = {"command": "preflight", "platforms": {}}

    for target in targets:
        if target == "macos":
            try:
                from desktop_cu import DesktopCU

                cu = DesktopCU()
                out["platforms"]["macos"] = cu.preflight(bundle_id=bundle_id, app=app)
            except Exception as exc:
                out["platforms"]["macos"] = {"ready": False, "error": str(exc)}
        elif target == "windows":
            try:
                from win_cu import win_preflight

                out["platforms"]["windows"] = win_preflight(app=app)
            except Exception as exc:
                out["platforms"]["windows"] = {"ready": False, "error": str(exc)}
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


def _read_json_or_jsonl(path_str: str) -> list[dict[str, Any]]:
    p = Path(path_str)
    txt = p.read_text(encoding="utf-8-sig").strip()
    if not txt:
        return []
    if txt.startswith("["):
        return list(json.loads(txt))
    return [json.loads(line) for line in txt.splitlines() if line.strip()]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="real_user_audit.py",
        description="Cross-platform Real-User Audit v2.0 CLI (macOS, Windows, Web, iOS)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    # --- Preflight & Discovery ---
    p_pre = sub.add_parser("preflight", help="Run read-only preflight for macos, windows, web, ios, or all")
    p_pre.add_argument("--platform", choices=[*PLATFORMS, "all"], default="all")
    p_pre.add_argument("--app", default=None, help="Optional desktop app bundle/executable path")
    p_pre.add_argument("--bundle-id", default=None, help="Optional macOS bundle ID")

    p_harv = sub.add_parser("harvest-sources", help="Auto-harvest static controls, menus, shortcuts & enums from source repo")
    p_harv.add_argument("--workspace", required=True)
    p_harv.add_argument("--platform", choices=[*PLATFORMS, "auto"], default="auto")
    p_harv.add_argument("--bundle", default=None, help="Optional .app bundle or AppxManifest.xml")
    p_harv.add_argument("--app-name", default=None)
    p_harv.add_argument("--out", required=True, help="Output path for interaction-inventory.json draft")

    p_ext = sub.add_parser("inspect-extensions", help="Inspect macOS .app/.appex or Windows AppxManifest extensions read-only")
    p_ext.add_argument("target")

    p_ax = sub.add_parser("audit-ax-retention", help="Verify modal/settings open+dismiss did not drop live AX/DOM/UIA3 controls")
    p_ax.add_argument("--before", required=True)
    p_ax.add_argument("--after", required=True)
    p_ax.add_argument("--min-retention", type=float, default=0.80)

    p_val = sub.add_parser("validate-inventory", help="Validate interaction-inventory.json")
    p_val.add_argument("inventory")

    p_cov = sub.add_parser(
        "audit-inventory-coverage",
        help="Mechanically diff live AX/DOM/UIA3/XCUI snapshots & macOS menu dumps against interaction-inventory.json",
    )
    p_cov.add_argument("--inventory", required=True)
    p_cov.add_argument("--snapshot", action="append", default=[])
    p_cov.add_argument("--menu", action="append", default=[])
    p_cov.add_argument("--include-os-boilerplate-menus", action="store_true")
    p_cov.add_argument("--allow-gaps", action="store_true")

    p_mat = sub.add_parser("generate-matrix", help="Generate full-Cartesian / pairwise / 3-way / dual-persona matrix")
    p_mat.add_argument("--inventory", required=True)
    p_mat.add_argument("--out-json", default=None)
    p_mat.add_argument("--out-md", default=None)
    p_mat.add_argument("--mode", choices=list(VALID_COVERAGE_MODES), default="standard")
    p_mat.add_argument("--full-threshold", type=int, default=None)
    p_mat.add_argument("--max-three-way", type=int, default=64)
    p_mat.add_argument("--seed", type=int, default=42)
    p_mat.add_argument("--include-personas", action="store_true")

    # --- 12-Stage Frozen Campaign Lifecycle ---
    p_cd = sub.add_parser("campaign-draft", help="Draft a 12-stage frozen campaign before launching the target app")
    p_cd.add_argument("run_dir")
    p_cd.add_argument("--platform", choices=list(PLATFORMS), required=True)
    p_cd.add_argument("--build", required=True)
    p_cd.add_argument("--environment", required=True)
    p_cd.add_argument("--mode", choices=list(CAMPAIGN_MODES), default="full")
    p_cd.add_argument("--inventory", default=None)
    p_cd.add_argument("--matrix", default=None)
    p_cd.add_argument("--seed", type=int, default=None)
    p_cd.add_argument("--retest-from", default=None)
    p_cd.add_argument("--history", default=None)
    p_cd.add_argument("--hours", type=float, default=None)
    p_cd.add_argument("--reference-manifest", default=None)

    p_cf = sub.add_parser("campaign-freeze", help="Seal draft.jsonl and run.json with SHA-256 before launching app")
    p_cf.add_argument("run_dir")

    p_ce = sub.add_parser("campaign-extra", help="Append signed newly discovered live controls to extra.jsonl BEFORE activation")
    p_ce.add_argument("run_dir")
    p_ce.add_argument("cases_file")

    p_cr = sub.add_parser("campaign-record", help="Record validated hash-chained observation batch into results.jsonl")
    p_cr.add_argument("run_dir")
    p_cr.add_argument("batch_file")

    p_cp = sub.add_parser("campaign-progress", help="Print checked stage-boundary progress summary")
    p_cp.add_argument("run_dir")
    p_cp.add_argument("--stage", type=int, default=None)

    p_cs = sub.add_parser("campaign-status", help="Inspect campaign status and Stage 11 review sample revision")
    p_cs.add_argument("run_dir")

    p_cm = sub.add_parser("campaign-minimize", help="Generate delta-debugging reduction candidates for a failing RAND-* sequence")
    p_cm.add_argument("run_dir")
    p_cm.add_argument("--case", required=True)

    p_crep = sub.add_parser("campaign-report", help="Synthesize AUDIT-SUMMARY.md, FINDINGS.md, Review.html, CSVs & gallery")
    p_crep.add_argument("run_dir")
    p_crep.add_argument("--out-dir", default=None)
    p_crep.add_argument("--title", default=None)

    # --- Motion, Temporal & Barcoded Frame-Identity Oracles ---
    p_mf = sub.add_parser("make-motion-fixture", help="Generate barcoded numbered audio-pulsed lossless MKV fixture + PTS JSON")
    p_mf.add_argument("out_dir")
    p_mf.add_argument("--rate", default="60")
    p_mf.add_argument("--duration", type=float, default=4.0)

    p_sm = sub.add_parser("scan-motion", help="Scan video or burst directory for 7 temporal glitches + barcode/keypress drift")
    p_sm.add_argument("source")
    p_sm.add_argument("--roi", default=None, help="Normalized x,y,w,h")
    p_sm.add_argument("--fps", type=float, default=60.0)
    p_sm.add_argument("--expect-motion", action="store_true")
    p_sm.add_argument("--paused", action="store_true")
    p_sm.add_argument("--fixture-json", default=None)
    p_sm.add_argument("--keypress-time-s", type=float, default=None)
    p_sm.add_argument("--contact-sheet", default=None)

    # --- Adversarial Fault Drills ---
    p_fs = sub.add_parser("fault-swap", help="Prepare or execute matched-size/mtime same-path file swap drill")
    p_fs.add_argument("--action", choices=["prepare", "execute"], required=True)
    p_fs.add_argument("--scratch-dir", default=None)
    p_fs.add_argument("--file-a", default=None)
    p_fs.add_argument("--file-b", default=None)
    p_fs.add_argument("--manifest", default=None)
    p_fs.add_argument("--no-match-size", action="store_true")
    p_fs.add_argument("--no-match-mtime", action="store_true")

    p_fg = sub.add_parser("fault-gauntlet", help="Prepare or clean up disposable path/Unicode/corrupt/read-only fault gauntlet")
    p_fg.add_argument("--action", choices=["prepare", "cleanup"], required=True)
    p_fg.add_argument("--scratch-dir", default=None)
    p_fg.add_argument("--source-file", default=None)
    p_fg.add_argument("--manifest", default=None)

    p_fq = sub.add_parser("fault-quota", help="Prepare or detach a disposable macOS low-space quota volume in scratch dir")
    p_fq.add_argument("--action", choices=["prepare", "cleanup"], required=True)
    p_fq.add_argument("--scratch-dir", default=None)
    p_fq.add_argument("--size-mb", type=int, default=8)
    p_fq.add_argument("--mount-point", default=None)

    # --- Endurance Soak, History Archive & Paired Build Comparison ---
    p_ts = sub.add_parser("trials-sample", help="Sample target PID tree resources over an endurance window")
    p_ts.add_argument("pid", type=int)
    p_ts.add_argument("out_jsonl")
    p_ts.add_argument("--seconds", type=float, required=True)
    p_ts.add_argument("--interval", type=float, default=5.0)
    p_ts.add_argument("--name-hint", default=None)

    p_tt = sub.add_parser("trials-trend", help="Compute start-vs-end resource trends and flag leaks")
    p_tt.add_argument("resources_jsonl")

    p_ta = sub.add_parser("trials-archive", help="Archive confirmed issues & verified fixes into persistent history.jsonl")
    p_ta.add_argument("run_dir")
    p_ta.add_argument("history_jsonl")
    p_ta.add_argument("issues", nargs="*")

    p_tc = sub.add_parser("trials-compare", help="Compare two frozen audit runs (matched seed & environment)")
    p_tc.add_argument("baseline_dir")
    p_tc.add_argument("candidate_dir")

    # --- Export, Redaction, Visual & Ledger Oracles ---
    p_exp = sub.add_parser("verify-export", help="Verify exported file against expectations, full decode, OS interop & baseline")
    p_exp.add_argument("file")
    p_exp.add_argument("--expect-json", default=None)
    p_exp.add_argument("--compare-baseline", default=None)
    p_exp.add_argument("--expect-identical", action="store_true")
    p_exp.add_argument("--positive-control-wav", default=None)
    p_exp.add_argument("--full-decode", action="store_true")
    p_exp.add_argument("--check-os-interop", action="store_true")

    p_red = sub.add_parser("scan-redaction", help="Scan exported feedback drafts/logs for unredacted paths or secrets")
    p_red.add_argument("target")
    p_red.add_argument("--extra-pattern", action="append", default=[])
    p_red.add_argument("--allow", action="append", default=[])

    p_diff = sub.add_parser("diff-trees", help="Diff two UI tree JSON files (macOS AX, Windows UIA3, Web DOM, iOS XCUI)")
    p_diff.add_argument("before")
    p_diff.add_argument("after")
    p_diff.add_argument("--platform", choices=["auto", *PLATFORMS], default="auto")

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

    p_comp = sub.add_parser("verify-completeness", help="Verify 100%% of matrix cases were executed, verified, and chained")
    p_comp.add_argument("--matrix", required=True)
    p_comp.add_argument("--ledger", required=True)
    p_comp.add_argument("--skip-export-evidence-check", action="store_true")
    p_comp.add_argument("--skip-visual-evidence-check", action="store_true")

    p_disc = sub.add_parser("discover-oracles", help="Read-only discovery of installed CLI renderers, assets & reference apps")
    p_disc.add_argument("--workspace", default=None)
    p_disc.add_argument("--no-scan-apps", action="store_true")

    p_reg = sub.add_parser("register-oracle", help="Lock an approved golden reference visual into reference-oracles.json")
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

    p_vis = sub.add_parser("verify-visual", help="Compare actual visual vs reference (CIEDE2000, HDR PQ ΔEITP, SSIM, controls)")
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
    p_vis.add_argument("--target", choices=["709", "pq"], default=None)
    p_vis.add_argument("--white-nits", type=float, default=100.0)
    p_vis.add_argument("--black-control", action="store_true")
    p_vis.add_argument("--gray-control", action="store_true")
    p_vis.add_argument("--dark-detail", action="store_true")
    p_vis.add_argument("--opposite-reference", default=None)

    p_meta = sub.add_parser("verify-metamorphic", help="Verify metamorphic visual relation without external renderer")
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

    if args.cmd == "harvest-sources":
        inv = harvest_workspace(
            args.workspace,
            platform=args.platform,
            bundle_path=args.bundle,
            app_name=args.app_name,
        )
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "out": str(out_p),
                    "platform": inv["app"]["platform"],
                    "surfaces": len(inv["surfaces"]),
                    "controls": len(inv["controls"]),
                    "export_channels": len(inv["export_channels"]),
                    "ecosystems": inv["harvest_metadata"]["ecosystems"],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.cmd == "inspect-extensions":
        res = inspect_os_extensions(args.target)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["valid"] else 1

    if args.cmd == "audit-ax-retention":
        before = json.loads(Path(args.before).read_text(encoding="utf-8"))
        after = json.loads(Path(args.after).read_text(encoding="utf-8"))
        res = check_ax_tree_retention(before, after, min_retention_ratio=args.min_retention)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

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
            include_personas=args.include_personas,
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

    if args.cmd == "campaign-draft":
        res = campaign_draft(
            args.run_dir,
            platform=args.platform,
            build=args.build,
            environment=args.environment,
            mode=args.mode,
            inventory_path=args.inventory,
            matrix_path=args.matrix,
            seed=args.seed,
            retest_from=args.retest_from,
            history_path=args.history,
            hours=args.hours,
            reference_manifest=args.reference_manifest,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-freeze":
        res = campaign_freeze(args.run_dir)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-extra":
        rows = _read_json_or_jsonl(args.cases_file)
        res = campaign_extra(args.run_dir, rows)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-record":
        rows = _read_json_or_jsonl(args.batch_file)
        res = campaign_record(args.run_dir, rows)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-progress":
        res = campaign_progress(args.run_dir, stage=args.stage)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-status":
        folder = Path(args.run_dir).expanduser().resolve()
        cases, entries = campaign_state(folder, checked=True)
        man = json.loads((folder / "run.json").read_text(encoding="utf-8-sig"))
        sample = compute_review_sample_for(cases, entries, int(man.get("seed", 0)))
        prog = campaign_progress(folder)
        print(json.dumps({"progress": prog, "review_sample": sample}, indent=2, sort_keys=True))
        return 0

    if args.cmd == "campaign-minimize":
        cases, _ = campaign_state(args.run_dir, checked=False)
        case_obj = cases.get(args.case)
        if not case_obj or not case_obj.get("sequence"):
            raise ValueError(f"Case {args.case!r} has no sequence to minimize")
        cands = delta_debug_chunks(case_obj["sequence"])
        print(
            json.dumps(
                {
                    "case_id": args.case,
                    "original_length": len(case_obj["sequence"]),
                    "candidate_count": len(cands),
                    "candidates": cands,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.cmd == "campaign-report":
        res = synthesize_campaign_reports(args.run_dir, out_dir=args.out_dir, title=args.title)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "make-motion-fixture":
        res = make_motion_fixture(args.out_dir, rate=args.rate, duration_s=args.duration)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "scan-motion":
        roi = [float(x) for x in args.roi.split(",")] if args.roi else None
        res = scan_motion_source(
            args.source,
            roi=roi,
            fps=args.fps,
            expect_motion=args.expect_motion,
            paused=args.paused,
            fixture_json=args.fixture_json,
            keypress_time_s=args.keypress_time_s,
            contact_sheet_out=args.contact_sheet,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

    if args.cmd == "fault-swap":
        if args.action == "prepare":
            res = prepare_same_path_swap(
                args.scratch_dir,
                args.file_a,
                args.file_b,
                match_size=not args.no_match_size,
                match_mtime=not args.no_match_mtime,
            )
        else:
            res = execute_same_path_swap(args.manifest)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "fault-gauntlet":
        if args.action == "prepare":
            res = prepare_path_gauntlet(args.scratch_dir, args.source_file)
        else:
            res = cleanup_path_gauntlet(args.manifest)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "fault-quota":
        if args.action == "prepare":
            res = prepare_quota_volume(args.scratch_dir, size_mb=args.size_mb)
        else:
            res = cleanup_quota_volume(args.mount_point)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "trials-sample":
        res = sample_resources(
            args.pid,
            args.out_jsonl,
            seconds=args.seconds,
            interval=args.interval,
            process_name_hint=args.name_hint,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "trials-trend":
        res = compute_resource_trend(args.resources_jsonl)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

    if args.cmd == "trials-archive":
        res = archive_history(args.run_dir, args.history_jsonl, args.issues)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "trials-compare":
        res = compare_runs(args.baseline_dir, args.candidate_dir)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify-export":
        expectations: dict[str, Any] = {}
        if args.expect_json:
            p_exp = Path(args.expect_json)
            expectations = json.loads(p_exp.read_text(encoding="utf-8")) if p_exp.is_file() else json.loads(args.expect_json)
        res = verify_export_expectations(
            args.file,
            expectations,
            positive_control_wav=args.positive_control_wav,
            full_decode=args.full_decode,
            os_interop=args.check_os_interop,
        )
        ok = res["passed"]
        if args.compare_baseline:
            cmp_res = compare_exports(args.compare_baseline, args.file, expect_different=not args.expect_identical)
            res["comparison"] = cmp_res
            ok = ok and cmp_res["passed"]
        res["overall_passed"] = ok
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if ok else 1

    if args.cmd == "scan-redaction":
        res = scan_redaction(args.target, extra_patterns=args.extra_pattern, allow_substrings=args.allow)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["passed"] else 1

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
        use_hdr_engine = (
            args.preset == "hdr_pq"
            or args.target is not None
            or args.black_control
            or args.gray_control
            or args.dark_detail
            or args.opposite_reference is not None
            or str(args.actual).lower().endswith(".rgba16f")
            or str(args.reference).lower().endswith(".rgba16f")
        )
        if use_hdr_engine:
            res = compare_hdr_or_linear_visual(
                args.reference,
                args.actual,
                target=args.target or ("pq" if args.preset == "hdr_pq" else "709"),
                white_nits=args.white_nits,
                black_control=args.black_control,
                gray_control=args.gray_control,
                dark_detail=args.dark_detail,
                opposite_reference=args.opposite_reference,
            )
        else:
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
