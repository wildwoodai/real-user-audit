#!/usr/bin/env python3
"""12-stage frozen audit campaign engine for Real-User Audit v2.0.

Strictly stdlib-only Python 3.11+. Implements an immutable pre-launch contract,
deterministic seeded random-walk fuzzing with delta-debugging minimization, timed
rapid-input stress bursts, dual-persona customer workflows, adversarial fault-drill
scheduling, strict 6-state honest disposition recording with SHA-256 hash chaining,
mandatory 3-attempt crash tracking, positive-control dependency gating, non-destructive
review.json triage, and automatic independent-review expiration.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import random
import re
import secrets
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

from audit_core import (
    DIAGNOSIS_BASES,
    PLATFORMS,
    sha256_file,
    validate_diagnosis_basis,
)

STAGES: tuple[str, ...] = (
    "Setup & Identity",
    "Core Fidelity & Reference Oracles",
    "Controls, Menus, Shortcuts & OS Extensions",
    "Motion, Transitions, Frame Identity & Audio",
    "Combinatorial Matrix & Stateful Random Walks",
    "Timed Rapid-Input & Async Stress Bursts",
    "Dual-Persona Customer Workflows & Isolation",
    "Output Integrity, Round-Trip & Interop",
    "Adversarial Fault Injection & Recovery",
    "Endurance Soak & Resource Trending",
    "Cross-Release Regressions & Paired Comparison",
    "Fresh-Context Blind Independent Verification",
)

CAMPAIGN_MODES: tuple[str, ...] = (
    "smoke",
    "quick",
    "standard",
    "exhaustive",
    "full",
    "brute",
    "release",
)

STATUSES: tuple[str, ...] = (
    "Pass",
    "Fail",
    "Partial",
    "Blocked",
    "Unavailable",
    "Inconclusive",
)

SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low")
CONFIDENCES: tuple[str, ...] = ("High", "Medium", "Low")

DEFAULT_SOAK_HOURS: dict[str, float] = {
    "smoke": 0.0,
    "quick": 0.0,
    "standard": 0.0,
    "exhaustive": 0.25,
    "full": 0.5,
    "brute": 2.0,
    "release": 8.0,
}

RANDOM_WALK_COUNTS: dict[str, int] = {
    "smoke": 0,
    "quick": 0,
    "standard": 3,
    "exhaustive": 8,
    "full": 10,
    "brute": 100,
    "release": 200,
}

DEFAULT_FAST_ACTIONS: tuple[str, ...] = (
    "toggle primary transport or active state",
    "scrub or drag primary continuous control across full range",
    "mutate parameter and reset repeatedly",
    "switch items or documents mid-load",
    "open another item during active loading",
    "start, cancel, and restart primary export or job",
    "resize window while active or animating",
    "toggle primary display or theme mode while active",
    "open and dismiss popovers, menus, and settings sheets",
    "alternate primary workspace or view modes",
)

DEFAULT_FAULT_DRILLS: tuple[tuple[str, str, str], ...] = (
    (
        "FAULT-01",
        "Low-space quota volume during save or export",
        "Detect insufficient space cleanly, emit an actionable disk-space error without looping or publishing a truncated file, and leave originals untouched.",
    ),
    (
        "FAULT-02",
        "Non-writable / read-only destination directory",
        "Reject write cleanly with a clear permission error, preserve active state/queue, and allow choosing another destination.",
    ),
    (
        "FAULT-03",
        "Offline, deleted, or moved input source before action",
        "Report missing source specifically, keep unrelated items usable, and allow clean relink or re-add once restored.",
    ),
    (
        "FAULT-04",
        "Same-path input replacement with matched byte size and identical modification time before export/build",
        "Detect content change (or prompt for explicit relink) before exporting/processing; NEVER silently publish stale preview paired with replacement bytes.",
    ),
    (
        "FAULT-05",
        "Detach disposable scratch disk image or lose network mid-operation",
        "Abort cleanly with an accurate I/O/network error (never misattributing to format/codec), leave no partial output, and keep the app responsive.",
    ),
    (
        "FAULT-06",
        "Duplicate basenames in distinct directories opened or queued together",
        "Preserve per-path identity, preview, state, and output naming without cross-contaminating or overwriting.",
    ),
    (
        "FAULT-07",
        "Deep long filesystem path (220+ characters)",
        "Open, display, save, or fail gracefully with clear path guidance without crash or silent truncation.",
    ),
    (
        "FAULT-08",
        "Unicode filenames including composed (NFC) and decomposed (NFD) accents, emoji, and spaces",
        "Open, display, save, and reopen with identical path fidelity and zero mojibake or missing-file errors.",
    ),
    (
        "FAULT-09",
        "Corrupt, truncated, or zero-byte input opened while a valid document is already active",
        "Reject the broken input with a clear message while preserving the previously open valid document and active workspace.",
    ),
    (
        "FAULT-10",
        "Cancel an in-progress modal, file picker, or long-running job via Cancel button and Escape",
        "Abort cleanly without leaving buttons disabled, losing drafts, changing workspace unexpectedly, or writing partial files.",
    ),
    (
        "FAULT-11",
        "Close window / quit app during active work, cancel quit once, then quit cleanly",
        "Honor active-work confirmation, preserve unsaved state on cancel, and on confirmed quit leave zero orphan helpers, zero new crashes, and restored display/OS state.",
    ),
    (
        "FAULT-12",
        "Repair previously unreadable input at the same path and re-add / retry",
        "Clear the error state cleanly and allow re-adding/retrying the repaired file without requiring an app restart.",
    ),
)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def _atomic_write(path: Path, text: str, *, append: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not append:
        with path.open("x", encoding="utf-8", newline="\n") as fh:
            fh.write(text.rstrip("\n") + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return
    prior = path.read_text(encoding="utf-8-sig").rstrip("\n") if path.is_file() else ""
    with tempfile.NamedTemporaryFile(
        dir=path.parent, delete=False, mode="w", encoding="utf-8", newline="\n"
    ) as tf:
        if prior:
            tf.write(prior + "\n")
        tf.write(text.rstrip("\n") + "\n")
        tf.flush()
        os.fsync(tf.fileno())
        tmp_name = tf.name
    os.replace(tmp_name, path)


def make_case(
    case_id: str,
    stage: int,
    action: str,
    expected: str,
    *,
    area: str | None = None,
    start: str = "Frozen local QA environment on disposable test inputs.",
    **extra: Any,
) -> dict[str, Any]:
    if not isinstance(stage, int) or stage not in range(len(STAGES)):
        raise ValueError(f"stage must be an int in 0..{len(STAGES) - 1}, got {stage!r}")
    row: dict[str, Any] = {
        "id": str(case_id),
        "stage": int(stage),
        "area": area or STAGES[stage],
        "start": str(start),
        "action": str(action),
        "expected": str(expected),
    }
    row.update(extra)
    return row


def validate_case(row: dict[str, Any]) -> None:
    for field in ("id", "area", "action", "start", "expected"):
        val = row.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Case missing required non-empty string field {field!r}")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", row["id"]):
        raise ValueError(f"Invalid case id {row['id']!r}; allowed [A-Za-z0-9._-]+")
    st = row.get("stage")
    if type(st) is not int or st not in range(len(STAGES)):
        raise ValueError(f"Case {row['id']!r}: stage must be integer 0..{len(STAGES) - 1}")


# ---------------------------------------------------------------------------
# Stateful Random-Walk Fuzzer & Delta-Debugging Minimizer
# ---------------------------------------------------------------------------


def default_state_graph_from_inventory(inventory: dict[str, Any] | None = None) -> dict[str, list[dict[str, Any]]]:
    """Build a valid cross-surface state-transition graph from an interaction inventory (or generic fallback)."""
    surfaces = [s.get("id") for s in (inventory or {}).get("surfaces") or [] if s.get("id")]
    if len(surfaces) >= 2:
        primary = str(surfaces[0])
        graph: dict[str, list[dict[str, Any]]] = {}
        for idx, sid in enumerate(surfaces[:6]):
            sid_s = str(sid)
            other = str(surfaces[(idx + 1) % min(len(surfaces), 6)])
            actions = [
                {"command": f"interact primary control on {sid_s}", "after": sid_s},
                {"command": f"adjust continuous control on {sid_s}", "after": sid_s, "arg_range": (0, 100)},
                {"command": f"open and cancel modal or settings on {sid_s}", "after": sid_s},
                {"command": f"toggle secondary option on {sid_s}", "after": sid_s},
                {"command": f"switch surface to {other}", "after": other},
                {"command": "start background job or export", "after": "busy"},
            ]
            graph[sid_s] = actions
        graph["busy"] = [
            {"command": "inspect navigation interlock while busy", "after": "busy"},
            {"command": "cancel active job", "after": primary},
            {"command": "await job completion", "after": primary},
        ]
        return graph

    return {
        "main": [
            {"command": "toggle primary state", "after": "main"},
            {"command": "step or navigate item", "after": "main"},
            {"command": "adjust primary slider", "after": "main", "arg_range": (0, 100)},
            {"command": "toggle display or theme mode", "after": "main"},
            {"command": "open and dismiss settings", "after": "main"},
            {"command": "switch to adjacent item", "after": "main"},
            {"command": "enter alternate view", "after": "alternate"},
            {"command": "open export or batch panel", "after": "export"},
        ],
        "alternate": [
            {"command": "toggle primary state", "after": "alternate"},
            {"command": "adjust primary slider", "after": "alternate", "arg_range": (0, 100)},
            {"command": "toggle fullscreen or window zoom", "after": "alternate"},
            {"command": "return to main view", "after": "main"},
        ],
        "export": [
            {"command": "switch selected row", "after": "export"},
            {"command": "toggle preview comparison", "after": "export"},
            {"command": "toggle scope override", "after": "export"},
            {"command": "reset row overrides", "after": "export"},
            {"command": "start QA export job", "after": "busy"},
            {"command": "return to main view", "after": "main"},
        ],
        "busy": [
            {"command": "inspect navigation interlock while busy", "after": "busy"},
            {"command": "check progress readout", "after": "busy"},
            {"command": "cancel QA export job", "after": "export"},
            {"command": "await QA export completion", "after": "export"},
        ],
    }


def generate_random_walk(
    state_graph: dict[str, list[dict[str, Any]]],
    *,
    seed: int,
    length: int = 25,
    start_state: str | None = None,
) -> list[dict[str, Any]]:
    """Generate one deterministic seeded state-machine walk with jittered inter-step delays."""
    if not state_graph:
        raise ValueError("state_graph must not be empty")
    rng = random.Random(int(seed))
    place = start_state if start_state in state_graph else next(iter(state_graph))
    steps: list[dict[str, Any]] = []
    for _ in range(int(length)):
        options = state_graph.get(place) or state_graph[next(iter(state_graph))]
        choice = rng.choice(options)
        cmd = str(choice["command"])
        if "arg_range" in choice and isinstance(choice["arg_range"], (list, tuple)) and len(choice["arg_range"]) == 2:
            lo, hi = int(choice["arg_range"][0]), int(choice["arg_range"][1])
            cmd = f"{cmd} ({rng.randint(lo, hi)}%)"
        nxt = str(choice.get("after", place))
        if nxt not in state_graph:
            nxt = place
        steps.append(
            {
                "before": place,
                "command": cmd,
                "after": nxt,
                "delay_ms": rng.choice((0, 50, 120, 400, 1100)),
            }
        )
        place = nxt
    if place == "busy" and "busy" in state_graph:
        exit_choices = [c for c in state_graph["busy"] if c.get("after") != "busy"]
        if exit_choices:
            fin = exit_choices[-1]
            steps.append(
                {
                    "before": "busy",
                    "command": str(fin["command"]),
                    "after": str(fin["after"]),
                    "delay_ms": 0,
                }
            )
    return steps


def delta_debug_chunks(steps: Sequence[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Generate one delta-debugging reduction round preserving start state and transition continuity.

    Feed back the shortest candidate that still reproduces the bug until no smaller candidate reproduces.
    """
    seq = list(steps)
    if len(seq) <= 1:
        return []
    start_state = seq[0].get("before")
    candidates: list[list[dict[str, Any]]] = []
    seen: set[str] = set()
    width = len(seq) // 2
    while width >= 1:
        for i in range(0, len(seq), width):
            trial = seq[:i] + seq[i + width :]
            if not trial:
                continue
            if trial[0].get("before") != start_state:
                continue
            if not all(a.get("after") == b.get("before") for a, b in zip(trial, trial[1:])):
                continue
            key = json.dumps(trial, sort_keys=True)
            if key not in seen:
                seen.add(key)
                candidates.append(trial)
        width //= 2
    return candidates


# ---------------------------------------------------------------------------
# Dual-Persona, Stress, Fault, Soak, History & Review Case Synthesis
# ---------------------------------------------------------------------------


def synthesize_standard_campaign_cases(
    *,
    mode: str,
    seed: int,
    platform: str,
    inventory: dict[str, Any] | None = None,
    hours: float | None = None,
    history_records: Sequence[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Generate the non-inventory stages (0, 2-OS, 3-Motion, 4-RAND, 5-FAST, 6-JOB, 8-FAULT, 9-SOAK, 10-REG, 11-REVIEW)."""
    if mode not in CAMPAIGN_MODES:
        raise ValueError(f"Unsupported campaign mode {mode!r}; expected one of {CAMPAIGN_MODES}")

    out: list[dict[str, Any]] = []

    # Stage 0: Setup & Identity
    out.append(
        make_case(
            "ENV-identity",
            0,
            "Verify exact target build identity, signature/checksum, platform/OS/display environment, stale duplicate installs, pre-launch OS routing, and clean preferences backup.",
            "Exact signed build verified; zero accidental attribution to stale installed copies; pre-launch OS state and original file hashes recorded.",
            area="Setup",
        )
    )
    out.append(
        make_case(
            "ENV-baseline",
            0,
            "Identify immediately preceding stable release on this platform for paired comparison, or document its absence as Blocked.",
            "Verified baseline artifact recorded with matching environment, or marked Blocked with concrete explanation.",
            area="Setup",
        )
    )

    # Stage 2: OS Extensions, Accessibility Retention & Window Geometry
    out.append(
        make_case(
            "UX-ax-retention",
            2,
            "Capture live accessibility/DOM tree before opening Settings/modal, open Settings/modal, dismiss via Cancel/Escape, capture tree again, and run audit-ax-retention.",
            "Dismissing modals/sheets restores >=80% of previously reachable interactive controls with zero vanished primary transport or toolbar nodes.",
            area="Controls / Accessibility",
        )
    )
    out.append(
        make_case(
            "UX-layout-geometry",
            2,
            "Resize window to compact minimum width, zoom/maximize, toggle full screen, and move across displays (if available); inspect tooltips, confirmations, and controls.",
            "Zero crashes on zoom/fit/fullscreen, zero clipped confirmation banners or lost primary controls at compact width, and clean layout restore.",
            area="Controls / Geometry",
        )
    )
    out.append(
        make_case(
            "UX-scroll-over-controls",
            2,
            "Scroll vertically over scrollable inspector/settings panels containing dropdowns, sliders, and numeric fields using mouse wheel / trackpad.",
            "Scrolling the panel never silently mutates unfocused dropdowns, combo boxes, or sliders underneath the pointer.",
            area="Controls / Input Safety",
        )
    )
    if platform in ("macos", "windows"):
        out.append(
            make_case(
                "OS-extensions-inventory",
                2,
                "Inspect bundled OS extensions/handlers (Quick Look, Thumbnails, Explorer Preview, Share, URL schemes, default-app status) and verify live provider attribution on an uncached QA file.",
                "Bundle identifiers/versions match host; live host surfaces are genuinely served by the candidate build (never a stale copy or cached OS fallback) or explicitly marked Unavailable.",
                area="OS Integration",
            )
        )

    # Stage 3: Motion, Transitions, Frame Identity & Live Audio
    out.append(
        make_case(
            "MOT-transitions",
            3,
            "Record continuous 60-120 fps capture across cold open, item A->B switch, mode switch, modal open/dismiss, and scroll/scrub; run motion_oracle scan including edge-strip overlap and 40 Hz display modeset sentinel.",
            "Zero black flashes, zero tile/scissor blackouts, zero strobe flicker, zero dual-aspect edge-strip overlap, zero tone snaps, zero unrequested display modesets, and zero window disappears.",
            area="Motion & Transitions",
        )
    )
    out.append(
        make_case(
            "MOT-pause-step",
            3,
            "Play a barcoded numbered fixture, press Pause/Space at varied phases, step +1/-1 frame, and seek near both endpoints; compare held barcode against exact frame visible at keypress.",
            "Held frame matches the exact picture visible at keypress with zero backward jump, forward flash, skipped IDs, or premature EOF.",
            area="Motion & Frame Identity",
        )
    )
    out.append(
        make_case(
            "MOT-live-audio",
            3,
            "Capture live playback audio across representative media/audio states and compare RMS/active ratio against an audible positive-control WAV; test mute/unmute and volume.",
            "Expected audible paths produce non-silent output matching positive control; mute/unmute and volume readouts remain synchronized.",
            area="Audio",
        )
    )

    # Stage 4: Seeded Stateful Random Walks (RAND-*)
    state_graph = (inventory or {}).get("state_graph") or default_state_graph_from_inventory(inventory)
    walk_count = RANDOM_WALK_COUNTS[mode]
    for i in range(walk_count):
        walk_seed = int(seed) + i
        seq = generate_random_walk(state_graph, seed=walk_seed, length=25)
        out.append(
            make_case(
                f"RAND-{i + 1:03d}",
                4,
                f"Execute frozen 25-step stateful random walk (seed {walk_seed}) with recorded inter-step delays; delta-debug via campaign-minimize on any divergence.",
                "Every transition is legal, retained state agrees across surfaces, and zero corruption, stale preview, hang, or crash occurs.",
                area="Random Paths",
                seed=walk_seed,
                sequence=seq,
            )
        )

    # Stage 5: Timed Rapid-Input & Mid-Flight Async Stress Bursts (FAST-*)
    if mode not in ("smoke",):
        counts = (10,) if mode == "quick" else (10, 30)
        actions = DEFAULT_FAST_ACTIONS[:4] if mode == "quick" else DEFAULT_FAST_ACTIONS
        for idx, act in enumerate(actions):
            for cnt in counts:
                out.append(
                    make_case(
                        f"FAST-{idx + 1:02d}-{cnt}",
                        5,
                        f"Execute rapid burst: {act} ({cnt} inputs as quickly as observable). Record delivered count, elapsed_seconds, and final state.",
                        "Zero hangs, flashes, wrong-target saves, stale frames, orphan background jobs, or unexpected exits.",
                        area="Rapid Input",
                        target_count=cnt,
                    )
                )
        out.append(
            make_case(
                "FAST-async-commit",
                5,
                "Trigger an asynchronous state update (seek, reload, preview decode, or search) and immediately invoke Save/Add/Export before the async display finishes settling.",
                "Saved/added artifact matches the visibly displayed state (or clearly waits/blocks) — never silently saving an unseen target while an older item remains on screen.",
                area="Rapid Input / Async Race",
                target_count=4,
            )
        )

    # Stage 6: Dual-Persona Customer Workflows & Isolation (JOB-*)
    out.append(
        make_case(
            "JOB-beginner-persona",
            6,
            "Impatient first-time user journey: follow visible labels/defaults, take a plausible wrong turn, repeat a safe action while pending or already applied (e.g., repeat Add/Save/Refresh), cancel a dialog/picker, undo/redo past boundary, and inspect tooltips/badges/copy.",
            "Repeats are idempotent (never silently deleting prior edits); Cancel leaves workspace/drafts/buttons usable; Undo/Redo disable accurately at bounds; tooltips/labels/platform claims match actual state.",
            area="Customer Workflows / Beginner",
        )
    )
    out.append(
        make_case(
            "JOB-pro-persistence",
            6,
            "Demanding power-user journey: configure multiple items with distinct adjustments, save project/document (including omitting filename extension in save dialog), quit cleanly, cold-relaunch, reopen saved project, and export.",
            "Save succeeds cleanly with default extension; relaunch + reopen restores every per-item adjustment, setting, and exported output faithfully.",
            area="Customer Workflows / Persistence",
        )
    )
    out.append(
        make_case(
            "JOB-isolation",
            6,
            "Cross-item isolation: open Item A (custom state) -> Item B (different state) -> Item C sharing the EXACT basename of A in a different directory; return to A, export all three, then repeat in reverse order.",
            "Every preview, adjustment, metadata badge, and exported file belongs strictly to its own path with zero cross-contamination or stale cache bleed.",
            area="Customer Workflows / Isolation",
        )
    )
    out.append(
        make_case(
            "JOB-privacy-redaction",
            6,
            "Inspect any feedback form, bug-report draft, diagnostic preview, or exported log/sidecar via scan-redaction.",
            "Zero unredacted private user paths, external drive names, or unintended local secrets exposed in user-facing diagnostic previews or saved drafts.",
            area="Customer Workflows / Privacy",
        )
    )

    # Stage 7: Output Integrity & Third-Party Interop Sentinel
    out.append(
        make_case(
            "OUT-roundtrip-interop",
            7,
            "Verify every offered export format/preset independently (full-sequence decode, headers/tags, OS-native/third-party receiving-app compatibility) AND reopen exported outputs back inside the target app.",
            "Every export decodes cleanly in both independent OS/third-party tools and the app itself with zero corrupted frames, missing required headers, or contrast/data shifts.",
            area="Output Integrity",
        )
    )

    # Stage 8: Adversarial Fault Injection & Recovery (FAULT-01..12)
    if mode not in ("smoke",):
        drills = DEFAULT_FAULT_DRILLS[:4] if mode == "quick" else DEFAULT_FAULT_DRILLS
        for fid, action, expected in drills:
            out.append(
                make_case(
                    fid,
                    8,
                    action,
                    expected,
                    area="Recovery & Fault Drills",
                    start="Disposable isolated QA copies only — never touch user originals or real system volumes.",
                )
            )

    # Stage 9: Endurance Soak (SOAK)
    soak_hours = DEFAULT_SOAK_HOURS[mode] if hours is None else float(hours)
    if soak_hours > 0.0:
        out.append(
            make_case(
                "SOAK",
                9,
                f"Run continuous mixed interactive/playback/export workload for {soak_hours:g} hour(s) while sampling resources with trials-sample and watchdog; check idle settle afterward and run trials-trend.",
                "Memory, handles/FDs, CPU, and disk remain bounded without runaway leaks, hangs, or crashes; idle footprint settles cleanly after stopping active work.",
                area="Endurance",
                hours=soak_hours,
            )
        )

    # Stage 10: Cross-Release Regressions & Paired Comparison (REG-*)
    seen_prior: set[str] = set()
    for rec in history_records:
        if rec.get("platform") and rec.get("platform") != platform:
            continue
        issue_key = str(rec.get("issue") or "").strip()
        if not issue_key or issue_key in seen_prior:
            continue
        seen_prior.add(issue_key)
        out.append(
            make_case(
                f"REG-{re.sub(r'[^A-Za-z0-9_-]+', '-', issue_key)}",
                10,
                f"Replay historical issue {issue_key}: {rec.get('steps') or rec.get('title')}",
                str(rec.get("expected") or f"Prior issue {issue_key} ({rec.get('title')}) does not recur."),
                area="Regressions / History",
                start=str(rec.get("start") or "Frozen QA environment matching historical repro."),
                prior=rec,
            )
        )
    out.append(
        make_case(
            "REG-compare",
            10,
            "Compare candidate run against immediately preceding stable baseline run using trials-compare with matched seed and environment (or mark Blocked if no baseline exists).",
            "No uninvestigated functional, visual, timing, or resource regressions relative to prior stable build.",
            area="Regressions / Paired Compare",
        )
    )

    # Stage 11: Fresh-Context Blind Independent Verification (REVIEW)
    out.append(
        make_case(
            "REVIEW",
            11,
            "Fresh-context independent reviewer audits 100% of non-Pass checks plus seeded 10% Pass sample via blind-sample without auditor narratives, verifies evidence digests, and submits REVIEW alone.",
            "All sampled outcomes reconcile with immutable raw evidence; zero promoted untested/blocked passes; zero stale/superseded panels in final reports.",
            area="Independent Review",
        )
    )
    return out


def _matrix_cases_to_campaign_cases(matrix: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate interaction_matrix.py cases cleanly into Stage 1/2/4/6/7 frozen campaign cases."""
    out: list[dict[str, Any]] = []
    for mc in matrix.get("cases") or []:
        cid = str(mc.get("case_id") or "")
        cat = str(mc.get("category") or "single")
        group = str(mc.get("group_id") or "ui")
        combo = mc.get("combination") or {}
        combo_s = ", ".join(f"{k}={v}" for k, v in combo.items()) or "default state"
        if mc.get("expected_visual_oracle"):
            stage = 1
        elif (mc.get("expected_export") or {}).get("triggered"):
            stage = 7
        elif cat in ("full_cartesian", "pairwise", "three_way", "sequence", "conflict_guard"):
            stage = 4
        elif cat in ("persona_beginner", "persona_pro"):
            stage = 6
        else:
            stage = 2
        disp = mc.get("expected_display") or {}
        assertions = list(disp.get("assertions") or [])
        if disp.get("disabled_controls"):
            assertions.append("Disabled controls: " + ", ".join(disp["disabled_controls"]))
        if disp.get("hidden_controls"):
            assertions.append("Hidden controls: " + ", ".join(disp["hidden_controls"]))
        exp_text = "; ".join(assertions) or f"UI reflects {combo_s} accurately with zero errors."
        if (mc.get("expected_export") or {}).get("triggered"):
            exp_text += " Exported file satisfies all declared file assertions."
        out.append(
            make_case(
                cid,
                stage,
                f"{mc.get('title') or cid}: apply {combo_s}",
                exp_text,
                area=f"{cat} / {group}",
                combination=combo,
                oracle_basis=mc.get("oracle_basis", "Source rule"),
                expected_display=disp,
                expected_export=mc.get("expected_export"),
                expected_visual_oracle=mc.get("expected_visual_oracle"),
                steps_plan=mc.get("steps"),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Frozen Campaign Lifecycle: draft -> freeze -> extra -> record -> progress
# ---------------------------------------------------------------------------


def campaign_draft(
    run_dir: str | Path,
    *,
    platform: str,
    build: str,
    environment: str,
    mode: str = "full",
    inventory_path: str | Path | None = None,
    matrix_path: str | Path | None = None,
    seed: int | None = None,
    retest_from: str | Path | None = None,
    history_path: str | Path | None = None,
    hours: float | None = None,
    reference_manifest: str | Path | None = None,
    extra_cases: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Create a fresh run directory with run.json and draft.jsonl before launching the target app."""
    if platform not in PLATFORMS:
        raise ValueError(f"Unsupported platform {platform!r}; expected one of {PLATFORMS}")
    if mode not in CAMPAIGN_MODES:
        raise ValueError(f"Unsupported mode {mode!r}; expected one of {CAMPAIGN_MODES}")

    folder = Path(run_dir).expanduser().resolve()
    if (folder / "freeze.json").exists() or (folder / "draft.jsonl").exists():
        raise FileExistsError(f"Run directory already drafted or frozen: {folder}")
    folder.mkdir(parents=True, exist_ok=True)

    retest_meta: dict[str, Any] | None = None
    seed_source = "generated"
    if retest_from is not None:
        prev_dir = Path(retest_from).expanduser().resolve()
        prev_run = json.loads((prev_dir / "run.json").read_text(encoding="utf-8-sig"))
        seed = int(prev_run["seed"])
        seed_source = "retest"
        retest_meta = {
            "dir": str(prev_dir),
            "build": prev_run.get("build"),
            "seed": seed,
            "mode": prev_run.get("mode"),
        }
    elif seed is not None:
        seed = int(seed)
        seed_source = "explicit"
    else:
        seed = secrets.randbits(48)

    inventory: dict[str, Any] | None = None
    if inventory_path is not None:
        inventory = json.loads(Path(inventory_path).read_text(encoding="utf-8-sig"))

    history_records = _read_jsonl(Path(history_path)) if history_path is not None else []

    all_cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _push(items: Iterable[dict[str, Any]]) -> None:
        for item in items:
            validate_case(item)
            cid = item["id"]
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            all_cases.append(item)

    if matrix_path is not None:
        mat = json.loads(Path(matrix_path).read_text(encoding="utf-8-sig"))
        _push(_matrix_cases_to_campaign_cases(mat))
    elif inventory is not None:
        from interaction_matrix import generate_matrix

        mat_mode = "full" if mode in ("full", "brute", "release") else ("smoke" if mode in ("smoke", "quick") else mode)
        mat = generate_matrix(inventory, mode=mat_mode, seed=seed, include_personas=True)
        _push(_matrix_cases_to_campaign_cases(mat))

    _push(
        synthesize_standard_campaign_cases(
            mode=mode,
            seed=seed,
            platform=platform,
            inventory=inventory,
            hours=hours,
            history_records=history_records,
        )
    )
    _push(extra_cases)

    # Sort deterministically by stage while preserving relative order inside each stage
    all_cases.sort(key=lambda c: int(c["stage"]))

    manifest: dict[str, Any] = {
        "schema_version": 3,
        "platform": platform,
        "build": str(build),
        "environment": str(environment),
        "mode": mode,
        "seed": int(seed),
        "seed_source": seed_source,
        "created_utc": utc_now(),
        "planned_count": len(all_cases),
    }
    if retest_meta is not None:
        manifest["retest_of"] = retest_meta
    if reference_manifest is not None:
        rm = Path(reference_manifest).expanduser().resolve()
        manifest["reference_manifest"] = str(rm)
        manifest["reference_sha256"] = sha256_file(rm)

    _atomic_write(folder / "run.json", json.dumps(manifest, indent=2, sort_keys=True))
    _atomic_write(folder / "draft.jsonl", "\n".join(_dump(c) for c in all_cases))
    return {"run_dir": str(folder), "manifest": manifest, "planned_cases": len(all_cases)}


def campaign_freeze(run_dir: str | Path) -> dict[str, Any]:
    """Seal draft.jsonl and run.json with SHA-256 hashes before launching the target app."""
    folder = Path(run_dir).expanduser().resolve()
    if (folder / "freeze.json").exists():
        raise FileExistsError(f"Run is already frozen: {folder / 'freeze.json'}")
    rows = _read_jsonl(folder / "draft.jsonl")
    if not rows:
        raise ValueError("draft.jsonl is empty or missing")
    seen: set[str] = set()
    for r in rows:
        validate_case(r)
        if r["id"] in seen:
            raise ValueError(f"Duplicate case id in draft.jsonl: {r['id']}")
        seen.add(r["id"])
    exp_path = folder / "expected.jsonl"
    _atomic_write(exp_path, "\n".join(_dump(r) for r in rows))
    seal = {
        "frozen_utc": utc_now(),
        "expected_sha256": sha256_file(exp_path),
        "manifest_sha256": sha256_file(folder / "run.json"),
        "case_count": len(rows),
    }
    _atomic_write(folder / "freeze.json", json.dumps(seal, indent=2, sort_keys=True))
    return seal


def campaign_extra(run_dir: str | Path, new_cases: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Append newly discovered live controls to extra.jsonl with per-row SHA-256 signatures BEFORE activation."""
    folder = Path(run_dir).expanduser().resolve()
    cases, _ = campaign_state(folder, checked=False)
    if not new_cases:
        raise ValueError("Supply at least one new case")
    signed_lines: list[str] = []
    added_ids: list[str] = []
    for raw in new_cases:
        row = {k: v for k, v in raw.items() if k != "signature"}
        validate_case(row)
        if row["id"] in cases or row["id"] in added_ids:
            raise ValueError(f"Duplicate case ID: {row['id']}")
        sig = hashlib.sha256(_dump(row).encode("utf-8")).hexdigest()
        signed_row = dict(row, signature=sig)
        signed_lines.append(_dump(signed_row))
        added_ids.append(row["id"])
    _atomic_write(folder / "extra.jsonl", "\n".join(signed_lines), append=True)
    return {"added_count": len(added_ids), "added_ids": added_ids}


def _resolve_in_run_evidence(folder: Path, rel_path: str) -> tuple[Path, str]:
    if not isinstance(rel_path, str) or not rel_path.strip() or Path(rel_path).is_absolute():
        raise ValueError(f"Evidence path must be a non-empty relative path inside run_dir, got {rel_path!r}")
    resolved = (folder / rel_path).resolve()
    if not resolved.is_relative_to(folder.resolve()):
        raise ValueError(f"Evidence path escapes run_dir: {rel_path!r}")
    if not resolved.is_file() or resolved.stat().st_size <= 0:
        raise ValueError(f"Missing or empty evidence file: {rel_path!r}")
    return resolved, sha256_file(resolved)


def _latest_and_issues(
    cases: dict[str, dict[str, Any]],
    entries: Sequence[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], Counter]:
    latest: dict[str, dict[str, Any]] = {}
    issues: dict[str, dict[str, Any]] = {}
    for e in entries:
        for cid in e.get("ids") or []:
            latest[cid] = e
        if e.get("status") == "Fail":
            ikey = str(e.get("issue") or "")
            if ikey:
                if ikey not in issues:
                    issues[ikey] = dict(e)
                else:
                    if len(e.get("attempts") or []) >= len(issues[ikey].get("attempts") or []) and e.get("attempts"):
                        issues[ikey]["attempts"] = list(e["attempts"])
                    if e.get("crash"):
                        issues[ikey]["crash"] = True
                    # Merge affected case IDs across repeats of same issue
                    merged_ids = list(dict.fromkeys(list(issues[ikey].get("ids") or []) + list(e.get("ids") or [])))
                    issues[ikey]["ids"] = merged_ids
    totals = Counter(latest[cid]["status"] if cid in latest else "Untested" for cid in cases)
    return latest, issues, totals


def compute_review_sample_for(
    cases: dict[str, dict[str, Any]],
    entries: Sequence[dict[str, Any]],
    seed: int,
    *,
    pass_rate: float = 0.10,
) -> dict[str, Any]:
    """Build deterministic Stage 11 review sample + canonical revision hash that expires on any later change."""
    non_review_entries = [e for e in entries if "REVIEW" not in (e.get("ids") or [])]
    latest, _, _ = _latest_and_issues(cases, non_review_entries)

    non_pass_ids = sorted(
        cid for cid in cases if cid != "REVIEW" and latest.get(cid, {}).get("status", "Untested") != "Pass"
    )
    recovered_ids = sorted(
        {
            cid
            for e in non_review_entries
            if e.get("status") != "Pass"
            for cid in (e.get("ids") or [])
            if cid != "REVIEW" and latest.get(cid, {}).get("status") == "Pass"
        }
    )
    check_all = sorted(set(non_pass_ids) | set(recovered_ids))
    clean_passes = sorted(
        cid for cid in cases if cid != "REVIEW" and cid not in set(check_all) and latest.get(cid, {}).get("status") == "Pass"
    )

    rng = random.Random(int(seed) ^ 0x5A5A5A5A)
    sample_n = min(len(clean_passes), max(1, int(math.ceil(len(clean_passes) * pass_rate)))) if clean_passes and pass_rate > 0 else 0
    check_passes = sorted(rng.sample(clean_passes, sample_n)) if sample_n else []

    rev_payload = {
        "case_ids": sorted(cases.keys()),
        "entries": [
            {
                "seq": e.get("seq"),
                "ids": e.get("ids"),
                "status": e.get("status"),
                "evidence_sha256": e.get("evidence_sha256"),
                "record_sha256": e.get("record_sha256"),
            }
            for e in non_review_entries
        ],
        "check_all": check_all,
        "check_passes": check_passes,
    }
    revision = hashlib.sha256(_dump(rev_payload).encode("utf-8")).hexdigest()[:16]
    return {
        "revision": revision,
        "check_all": check_all,
        "check_passes": check_passes,
        "counts": {
            "total_non_review_cases": len(cases) - (1 if "REVIEW" in cases else 0),
            "check_all_count": len(check_all),
            "check_passes_count": len(check_passes),
            "clean_passes_total": len(clean_passes),
        },
    }


def _recheck_entries(
    folder: Path,
    cases: dict[str, dict[str, Any]],
    entries: Sequence[dict[str, Any]],
    manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    checked: list[dict[str, Any]] = []
    expected_prev = "0" * 64
    for raw in entries:
        e = dict(raw)
        # Verify hash-chain continuity if present
        if "record_sha256" in e:
            if e.get("prev_sha256") != expected_prev:
                e["chain_problem"] = "prev_sha256 mismatch"
            check_copy = {k: v for k, v in e.items() if k not in ("record_sha256", "chain_problem")}
            computed = hashlib.sha256(
                json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if computed != e.get("record_sha256"):
                e["chain_problem"] = "record_sha256 mismatch (tampered record)"
            expected_prev = str(e.get("record_sha256") or "")

        if e.get("status") == "Fail":
            try:
                _, digest = _resolve_in_run_evidence(folder, e.get("evidence", ""))
                if e.get("evidence_sha256") and digest != e["evidence_sha256"]:
                    raise ValueError("Evidence SHA-256 changed after recording")
            except (OSError, ValueError, TypeError) as exc:
                e["evidence_problem"] = str(exc)
                e["actual"] = str(e.get("actual", "")) + f" [Evidence invalid: {exc}]"
        elif e.get("status") == "Pass":
            try:
                if e.get("chain_problem"):
                    raise ValueError(e["chain_problem"])
                if e.get("tested") is not True or e.get("supported") is not True:
                    raise ValueError("Pass requires tested=true and supported=true")
                _, digest = _resolve_in_run_evidence(folder, e.get("evidence", ""))
                if digest != e.get("evidence_sha256"):
                    raise ValueError("Evidence SHA-256 changed after recording")
            except (OSError, ValueError, TypeError) as exc:
                e["status"] = "Inconclusive"
                e["actual"] = str(e.get("actual", "")) + f" [Evidence invalid: {exc}]"
        checked.append(e)

    # Check positive-control dependencies
    latest, _, _ = _latest_and_issues(cases, checked)
    for e in checked:
        if e.get("status") == "Pass":
            for cid in e.get("ids") or []:
                for req in cases.get(cid, {}).get("requires") or []:
                    if latest.get(req, {}).get("status") != "Pass":
                        e["status"] = "Inconclusive"
                        e["actual"] = str(e.get("actual", "")) + f" [Missing verified positive control {req}]"
                        break

    # Auto-expire REVIEW if any case/record changed after REVIEW was submitted
    current_sample = compute_review_sample_for(cases, checked, int(manifest.get("seed", 0)))
    for e in checked:
        if "REVIEW" in (e.get("ids") or []) and e.get("status") == "Pass":
            if e.get("revision") != current_sample["revision"]:
                e["status"] = "Inconclusive"
                e["actual"] = str(e.get("actual", "")) + " [Review sample expired]"

    return checked


def campaign_state(run_dir: str | Path, *, checked: bool = False) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Load and verify the frozen baseline, signed extra cases, and results ledger."""
    folder = Path(run_dir).expanduser().resolve()
    seal = json.loads((folder / "freeze.json").read_text(encoding="utf-8-sig"))
    exp_path = folder / "expected.jsonl"
    man_path = folder / "run.json"
    if sha256_file(exp_path) != seal["expected_sha256"] or sha256_file(man_path) != seal["manifest_sha256"]:
        raise ValueError("Frozen baseline (expected.jsonl or run.json) has been altered!")
    manifest = json.loads(man_path.read_text(encoding="utf-8-sig"))
    if manifest.get("reference_manifest") and manifest.get("reference_sha256"):
        rm = Path(manifest["reference_manifest"])
        if not rm.is_file() or sha256_file(rm) != manifest["reference_sha256"]:
            raise ValueError("Pinned reference manifest changed; resume with the pinned revision.")

    cases: dict[str, dict[str, Any]] = {}
    for row in _read_jsonl(exp_path):
        cases[row["id"]] = row

    for row in _read_jsonl(folder / "extra.jsonl"):
        sig = row.pop("signature", None)
        if sig != hashlib.sha256(_dump(row).encode("utf-8")).hexdigest():
            raise ValueError(f"Signed extra case altered: {row.get('id')}")
        validate_case(row)
        if row["id"] in cases:
            raise ValueError(f"Duplicate extra case ID: {row['id']}")
        cases[row["id"]] = row

    entries = _read_jsonl(folder / "results.jsonl")
    if checked:
        entries = _recheck_entries(folder, cases, entries, manifest)
    return cases, entries


def apply_review_triage(
    run_dir: str | Path,
    entries: Sequence[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Apply optional non-destructive review.json grouping/severity edits while refusing to merge crashes."""
    folder = Path(run_dir).expanduser().resolve()
    review_path = folder / "review.json"
    if not review_path.is_file():
        return list(entries), []
    review = json.loads(review_path.read_text(encoding="utf-8-sig"))
    observed = {e.get("issue") for e in entries if e.get("status") == "Fail" and e.get("issue")}
    crashes = {e.get("issue") for e in entries if e.get("crash") and e.get("issue")}
    copies = [dict(e) for e in entries]
    notes: list[str] = []

    for key, item in review.items():
        if key not in observed or not isinstance(item, dict) or not item.get("reason"):
            raise ValueError(f"Invalid review.json entry for {key!r}")
        extra_keys = set(item) - {"merge_into", "severity", "start", "reason"}
        if extra_keys:
            raise ValueError(f"Unsupported review.json keys for {key!r}: {sorted(extra_keys)}")
        dest = item.get("merge_into", key)
        if dest != key:
            if dest not in observed or "merge_into" in review.get(dest, {}) or ({key, dest} & crashes):
                raise ValueError(f"Unsafe or crash merge forbidden in review.json: {key!r} -> {dest!r}")
            if set(item) != {"merge_into", "reason"}:
                raise ValueError(f"Merge entries in review.json may only set merge_into and reason: {key!r}")
        if "severity" in item and item["severity"] not in SEVERITIES:
            raise ValueError(f"Invalid reviewed severity for {key!r}: {item['severity']!r}")
        for e in copies:
            if e.get("issue") != key:
                continue
            if e.get("status") == "Fail" and "start" in item:
                e["start"] = item["start"]
            e["issue"] = dest
        notes.append(f"- `{key}`" + (f" -> `{dest}`" if dest != key else "") + f": {item['reason']}")

    for e in copies:
        rule = review.get(e.get("issue"), {})
        if e.get("status") == "Fail" and "severity" in rule:
            e["severity"] = rule["severity"]
    return copies, notes


def campaign_record(run_dir: str | Path, payload: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Validate and atomically append hash-chained observation records to results.jsonl."""
    folder = Path(run_dir).expanduser().resolve()
    cases, entries = campaign_state(folder, checked=False)
    manifest = json.loads((folder / "run.json").read_text(encoding="utf-8-sig"))
    if not payload:
        raise ValueError("Empty observation batch")

    prev_hash = str(entries[-1].get("record_sha256", "0" * 64)) if entries else ("0" * 64)
    batch_lines: list[str] = []
    recorded_ids: set[str] = set()

    for raw in payload:
        data = dict(raw)
        if "expected" in data:
            raise ValueError("Never overwrite frozen expectations in observation records")
        ids = data.get("ids")
        if not isinstance(ids, list) or not ids or not set(ids) <= set(cases):
            raise ValueError(f"Unknown or missing case ids: {ids!r}")
        status = data.get("status")
        if status not in STATUSES:
            raise ValueError(f"Invalid status {status!r}; must be one of {STATUSES}")
        if not isinstance(data.get("actual"), str) or not data["actual"].strip():
            raise ValueError("Non-empty 'actual' behavior summary is required")

        for list_field in ("steps", "attempts"):
            if list_field in data:
                v = data[list_field]
                if list_field == "steps" and isinstance(v, str):
                    v = [v]
                if not isinstance(v, list) or not v or not all(isinstance(x, str) and x.strip() for x in v):
                    raise ValueError(f"{list_field!r} must be a non-empty list of non-empty strings")
                data[list_field] = v

        if "diagnosis_basis" in data and data["diagnosis_basis"] is not None:
            validate_diagnosis_basis(str(data["diagnosis_basis"]))

        if status in ("Pass", "Fail") and not data.get("steps"):
            raise ValueError(f"Status {status!r} requires non-empty 'steps'")

        if status == "Pass":
            if data.get("tested") is not True or data.get("supported") is not True:
                raise ValueError("Pass strictly requires tested=true and supported=true")
            _, digest = _resolve_in_run_evidence(folder, data.get("evidence", ""))
            data["evidence_sha256"] = digest
        elif status == "Fail":
            if data.get("severity") not in SEVERITIES:
                raise ValueError(f"Fail requires severity in {SEVERITIES}")
            if data.get("confidence") not in CONFIDENCES:
                raise ValueError(f"Fail requires confidence in {CONFIDENCES}")
            for req_f in ("issue", "title", "start", "impact"):
                if not isinstance(data.get(req_f), str) or not data[req_f].strip():
                    raise ValueError(f"Fail missing required field {req_f!r}")
            if data.get("crash") and not data.get("attempts"):
                raise ValueError("Crash findings must record attempts[] starting with the original crash")
            _, digest = _resolve_in_run_evidence(folder, data.get("evidence", ""))
            data["evidence_sha256"] = digest
        elif data.get("evidence"):
            _, digest = _resolve_in_run_evidence(folder, data["evidence"])
            data["evidence_sha256"] = digest

        # Case-specific quantitative & integrity gates on Pass
        if status == "Pass":
            for cid in ids:
                c = cases[cid]
                if c.get("sequence") and data.get("delivered") != len(c["sequence"]):
                    raise ValueError(f"{cid}: incomplete random walk (delivered != {len(c['sequence'])})")
                if cid == "REG-compare":
                    prev_b = data.get("compared_build")
                    if (
                        not isinstance(prev_b, str)
                        or not prev_b.strip()
                        or prev_b.strip() == manifest["build"].strip()
                        or type(data.get("compared_seed")) is not int
                        or data.get("compared_seed") != manifest["seed"]
                    ):
                        raise ValueError("REG-compare Pass requires distinct compared_build and matching compared_seed")
                if c.get("requires"):
                    checked_prior = _recheck_entries(folder, cases, entries, manifest)
                    prior_latest = _latest_and_issues(cases, checked_prior)[0]
                    for req in c["requires"]:
                        if prior_latest.get(req, {}).get("status") != "Pass":
                            raise ValueError(f"{cid}: missing verified positive control {req}")
                if cid == "SOAK" or cid.startswith("FAST-"):
                    el = data.get("elapsed_seconds", 0)
                    if not isinstance(el, (int, float)) or not math.isfinite(el) or el <= 0:
                        raise ValueError(f"{cid}: Pass requires positive finite elapsed_seconds")
                if cid == "SOAK" and float(data.get("elapsed_seconds", 0)) < float(c.get("hours", 0)) * 3600.0:
                    raise ValueError(f"SOAK: elapsed_seconds below required {c.get('hours')}h duration")
                if cid.startswith("FAST-") and c.get("target_count") is not None:
                    if data.get("delivered") != int(c["target_count"]):
                        raise ValueError(f"{cid}: delivered must equal {c['target_count']}")
                if cid == "REVIEW":
                    if len(payload) != 1 or len(ids) != 1 or not data.get("reviewer"):
                        raise ValueError("Submit REVIEW alone with 'reviewer' and immutable evidence")
                    remaining = set(cases) - {"REVIEW"} - {k for e in entries for k in (e.get("ids") or [])}
                    if remaining:
                        raise ValueError(f"Cannot record REVIEW while cases remain unrecorded: {len(remaining)} untested")
                    sample = compute_review_sample_for(cases, entries, int(manifest["seed"]))
                    if (
                        data.get("revision") != sample["revision"]
                        or sorted(data.get("check_all") or []) != sample["check_all"]
                        or sorted(data.get("check_passes") or []) != sample["check_passes"]
                    ):
                        raise ValueError("REVIEW must match current blind-sample revision, check_all, and check_passes")

        entry = dict(data)
        entry["seq"] = len(entries) + 1
        entry["recorded_utc"] = utc_now()
        entry["prev_sha256"] = prev_hash
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry["record_sha256"] = hashlib.sha256(canonical).hexdigest()
        prev_hash = entry["record_sha256"]

        batch_lines.append(_dump(entry))
        entries.append(entry)
        recorded_ids.update(ids)

    _atomic_write(folder / "results.jsonl", "\n".join(batch_lines), append=True)

    done_ids = {k for e in entries for k in (e.get("ids") or [])}
    completed_stages = sorted(
        {cases[cid]["stage"] for cid in recorded_ids}
        - {c["stage"] for cid, c in cases.items() if cid not in done_ids}
    )
    return {
        "recorded_events": len(batch_lines),
        "recorded_case_ids": sorted(recorded_ids),
        "completed_stages": completed_stages,
        "total_events": len(entries),
    }


def campaign_progress(run_dir: str | Path, *, stage: int | None = None) -> dict[str, Any]:
    """Compute checked per-stage progress summaries and top findings."""
    folder = Path(run_dir).expanduser().resolve()
    cases, raw = campaign_state(folder, checked=True)
    entries, _ = apply_review_triage(folder, raw)
    latest, _, totals = _latest_and_issues(cases, entries)

    stage_rows: list[dict[str, Any]] = []
    lines_out: list[str] = []
    for num, name in enumerate(STAGES):
        if stage is not None and num != stage:
            continue
        ids = {cid for cid, c in cases.items() if c["stage"] == num}
        if not ids:
            continue
        counts = Counter(latest[cid]["status"] if cid in latest else "Untested" for cid in ids)
        failures = [e for e in entries if e.get("status") == "Fail" and ids.intersection(e.get("ids") or [])]
        issues = {e["issue"]: e for e in failures if e.get("issue")}
        sev = Counter(e["severity"] for e in issues.values())
        top_finding = None
        if issues:
            top_key = min(issues, key=lambda k: SEVERITIES.index(issues[k]["severity"]))
            tf = issues[top_key]
            top_finding = {
                "issue": top_key,
                "severity": tf["severity"],
                "confidence": tf.get("confidence", "Unrecorded"),
                "title": tf["title"],
                "evidence": tf.get("evidence"),
            }
        invalid_ev = sum(bool(e.get("evidence_problem")) for e in failures)
        recorded = len(ids) - counts["Untested"]
        row = {
            "stage": num,
            "name": name,
            "recorded": recorded,
            "total": len(ids),
            "counts": {s: counts[s] for s in (*STATUSES, "Untested")},
            "distinct_findings": len(issues),
            "severity_counts": {s: sev[s] for s in SEVERITIES},
            "top_finding": top_finding,
            "invalid_finding_evidence": invalid_ev,
        }
        stage_rows.append(row)
        outcomes_txt = " · ".join(f"{s} {counts[s]}" for s in (*STATUSES, "Untested"))
        sev_txt = " · ".join(f"{s} {sev[s]}" for s in SEVERITIES)
        msg = f"Stage {num} · {name} · {recorded}/{len(ids)} recorded · {outcomes_txt} · Findings {len(issues)} ({sev_txt})"
        if top_finding:
            msg += f" · Top: {top_finding['issue']} ({top_finding['severity']}, {top_finding['confidence']} conf): {top_finding['title']}"
        if invalid_ev:
            msg += f" · INVALID EVIDENCE: {invalid_ev}"
        lines_out.append(msg)

    return {
        "run_dir": str(folder),
        "total_cases": len(cases),
        "totals": {s: totals[s] for s in (*STATUSES, "Untested")},
        "stages": stage_rows,
        "summary_lines": lines_out,
    }
