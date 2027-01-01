#!/usr/bin/env python3
"""Endurance soak resource sampler, trend analyzer, cross-release history archive, and paired comparator.

Strictly stdlib-only Python 3.11+ (with optional `psutil` fast path when installed).
Generalizes Stage 9 (Endurance) and Stage 10 (Regressions & Paired Build Comparison) across
macOS, Windows, Linux, and Web/browser server processes.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any, Sequence

from audit_core import sha256_file
from campaign_engine import (
    _atomic_write,
    _dump,
    _latest_and_issues,
    _read_jsonl,
    apply_review_triage,
    campaign_state,
    utc_now,
)


def _sample_pid_tree_stdlib(root_pid: int) -> dict[str, Any]:
    """Sample process tree RSS, CPU%, FD/handle count, and child count using OS builtins (no psutil required)."""
    sys_name = platform.system()
    if sys_name in ("Darwin", "Linux"):
        proc = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,rss=,%cpu=,comm="],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
            timeout=5,
        )
        if proc.returncode != 0:
            return {"alive": False}
        rows: list[tuple[int, int, int, float, str]] = []
        children_map: dict[int, list[int]] = {}
        by_pid: dict[int, tuple[int, int, float, str]] = {}
        for ln in proc.stdout.splitlines():
            parts = ln.strip().split(None, 4)
            if len(parts) < 5:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
                rss_kb = int(parts[2])
                cpu = float(parts[3])
                comm = parts[4].strip()
            except ValueError:
                continue
            rows.append((pid, ppid, rss_kb, cpu, comm))
            by_pid[pid] = (ppid, rss_kb, cpu, comm)
            children_map.setdefault(ppid, []).append(pid)

        if root_pid not in by_pid:
            return {"alive": False}

        # BFS collect recursive children
        tree_pids: list[int] = []
        queue = [root_pid]
        seen: set[int] = set()
        while queue:
            cur = queue.pop(0)
            if cur in seen or cur not in by_pid:
                continue
            seen.add(cur)
            tree_pids.append(cur)
            queue.extend(children_map.get(cur, []))

        rss_bytes = sum(by_pid[p][1] * 1024 for p in tree_pids)
        cpu_pct = round(sum(by_pid[p][2] for p in tree_pids), 2)
        handles = 0
        if sys_name == "Linux":
            for p in tree_pids:
                try:
                    handles += len(os.listdir(f"/proc/{p}/fd"))
                except OSError:
                    pass
        elif shutil.which("lsof"):
            lsof = subprocess.run(
                ["lsof", "-n", "-P", "-p", ",".join(str(p) for p in tree_pids)],
                capture_output=True,
                text=True,
                shell=False,
                check=False,
                timeout=5,
            )
            if lsof.returncode == 0:
                handles = max(0, len(lsof.stdout.splitlines()) - 1)
        return {
            "alive": True,
            "name": by_pid[root_pid][3],
            "rss": int(rss_bytes),
            "cpu": cpu_pct,
            "handles": int(handles),
            "children": max(0, len(tree_pids) - 1),
        }

    if sys_name == "Windows":
        ps_cmd = (
            f"$p = Get-Process -Id {int(root_pid)} -ErrorAction SilentlyContinue; "
            "if ($null -eq $p) { 'DEAD' } else { "
            "[PSCustomObject]@{ name=$p.ProcessName; rss=$p.WorkingSet64; handles=$p.HandleCount; cpu=$p.CPU } | ConvertTo-Json -Compress }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
            timeout=6,
        )
        out = proc.stdout.strip()
        if proc.returncode != 0 or not out or out == "DEAD":
            return {"alive": False}
        data = json.loads(out)
        return {
            "alive": True,
            "name": str(data.get("name") or ""),
            "rss": int(data.get("rss") or 0),
            "cpu": float(data.get("cpu") or 0.0),
            "handles": int(data.get("handles") or 0),
            "children": 0,
        }
    return {"alive": False}


def sample_resources(
    pid: int,
    out_jsonl: str | Path,
    *,
    seconds: float,
    interval: float = 5.0,
    process_name_hint: str | None = None,
) -> dict[str, Any]:
    """Sample target process tree resources for a bounded endurance soak window."""
    if interval < 0.25 or not (0 < seconds <= 43200):
        raise ValueError("interval must be >= 0.25s and 0 < seconds <= 43200")
    out_p = Path(out_jsonl).expanduser().resolve()
    if out_p.exists():
        raise FileExistsError(f"Output JSONL already exists: {out_p}")
    out_p.parent.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    samples = 0
    exited_early = False
    with out_p.open("x", encoding="utf-8", newline="\n") as fh:
        while True:
            elapsed = time.monotonic() - started
            snap = _sample_pid_tree_stdlib(int(pid))
            if not snap.get("alive"):
                exited_early = True
                break
            if process_name_hint and samples == 0:
                if process_name_hint.lower() not in str(snap.get("name", "")).lower():
                    raise ValueError(
                        f"PID {pid} process name {snap.get('name')!r} does not match hint {process_name_hint!r}"
                    )
            row: dict[str, Any] = {
                "time": utc_now(),
                "elapsed": round(elapsed, 3),
                "pid": int(pid),
                "rss": int(snap["rss"]),
                "cpu": float(snap["cpu"]),
                "handles": int(snap["handles"]),
                "children": int(snap["children"]),
                "free_bytes": int(shutil.disk_usage(out_p.parent).free),
            }
            if platform.system() == "Darwin" and shutil.which("pmset"):
                tproc = subprocess.run(
                    ["pmset", "-g", "therm"], capture_output=True, text=True, shell=False, check=False, timeout=3
                )
                if tproc.returncode == 0:
                    row["thermal"] = tproc.stdout.strip()
            elif shutil.which("nvidia-smi"):
                gproc = subprocess.run(
                    [
                        "nvidia-smi",
                        "--query-gpu=index,utilization.gpu,memory.used,temperature.gpu",
                        "--format=csv,noheader,nounits",
                    ],
                    capture_output=True,
                    text=True,
                    shell=False,
                    check=False,
                    timeout=3,
                )
                if gproc.returncode == 0:
                    row["gpu_device_metrics"] = gproc.stdout.strip()

            fh.write(_dump(row) + "\n")
            fh.flush()
            samples += 1
            if elapsed >= seconds:
                break
            time.sleep(min(interval, max(0.0, seconds - (time.monotonic() - started))))

    return {
        "out_jsonl": str(out_p),
        "samples": samples,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "exited_early": exited_early,
    }


def compute_resource_trend(
    points_or_path: str | Path | Sequence[dict[str, Any]],
    *,
    max_rss_growth_mb_per_min: float = 25.0,
    max_handle_growth: int = 250,
) -> dict[str, Any]:
    """Compare first-10% median vs last-10% median across endurance samples and flag leaks."""
    points = (
        _read_jsonl(Path(points_or_path))
        if isinstance(points_or_path, (str, Path))
        else list(points_or_path)
    )
    if len(points) < 2:
        raise ValueError("At least two resource samples are required to compute a trend")

    n = max(1, len(points) // 10)
    duration_s = float(points[-1]["elapsed"]) - float(points[0]["elapsed"])
    result: dict[str, Any] = {
        "sample_count": len(points),
        "duration_s": round(duration_s, 3),
        "metrics": {},
    }
    for key in ("rss", "cpu", "handles", "children", "free_bytes"):
        start_med = float(statistics.median([float(p.get(key, 0)) for p in points[:n]]))
        end_med = float(statistics.median([float(p.get(key, 0)) for p in points[-n:]]))
        peak = max(float(p.get(key, 0)) for p in points)
        result["metrics"][key] = {
            "start_median": round(start_med, 3),
            "end_median": round(end_med, 3),
            "change": round(end_med - start_med, 3),
            "peak": round(peak, 3),
        }

    rss_change_mb = result["metrics"]["rss"]["change"] / (1024.0 * 1024.0)
    mins = max(duration_s / 60.0, 1.0 / 60.0)
    rss_mb_per_min = rss_change_mb / mins
    handle_change = result["metrics"]["handles"]["change"]

    warnings: list[str] = []
    if rss_mb_per_min > max_rss_growth_mb_per_min and rss_change_mb > 32.0:
        warnings.append(
            f"RSS grew by {rss_change_mb:.1f} MiB ({rss_mb_per_min:.2f} MiB/min > {max_rss_growth_mb_per_min} MiB/min)"
        )
    if handle_change > max_handle_growth:
        warnings.append(f"Open FDs/handles grew by {handle_change:.0f} (> {max_handle_growth})")

    result["rss_growth_mb"] = round(rss_change_mb, 3)
    result["rss_growth_mb_per_min"] = round(rss_mb_per_min, 3)
    result["leak_warnings"] = warnings
    result["passed"] = len(warnings) == 0
    return result


# ---------------------------------------------------------------------------
# Cross-Release Regression History Archive (`history.jsonl`)
# ---------------------------------------------------------------------------


def archive_history(
    run_dir: str | Path,
    history_jsonl: str | Path,
    confirmed_issues: Sequence[str] = (),
) -> dict[str, Any]:
    """Archive confirmed failing issues and verified historical fixes into a persistent history.jsonl."""
    folder = Path(run_dir).expanduser().resolve()
    hist_path = Path(history_jsonl).expanduser().resolve()
    cases, raw = campaign_state(folder, checked=True)
    triaged, _ = apply_review_triage(folder, raw)
    latest, issues, _ = _latest_and_issues(cases, triaged)
    manifest = json.loads((folder / "run.json").read_text(encoding="utf-8-sig"))
    results_sha = sha256_file(folder / "results.jsonl")

    older = _read_jsonl(hist_path)
    prior_by_issue = {r["issue"]: r for r in older if r.get("platform") == manifest["platform"]}

    wanted = list(confirmed_issues) if confirmed_issues else sorted(issues.keys())
    unknown = set(wanted) - set(issues.keys())
    if unknown:
        raise ValueError(f"Cannot archive unobserved issues: {sorted(unknown)}")

    snapshots: list[dict[str, Any]] = []
    for ikey in wanted:
        e = issues[ikey]
        if e.get("evidence_problem"):
            raise ValueError(f"Cannot archive finding {ikey!r} with invalid evidence")
        if not e.get("evidence"):
            raise ValueError(f"Cannot archive finding {ikey!r} without evidence")
        earlier = prior_by_issue.get(ikey, {})
        steps_val = e.get("steps")
        steps_str = " -> ".join(steps_val) if isinstance(steps_val, list) else str(steps_val or "")
        snapshots.append(
            {
                "issue": ikey,
                "platform": manifest["platform"],
                "build": manifest["build"],
                "seen_utc": utc_now(),
                "status": "Fail",
                "first_seen_build": earlier.get("first_seen_build", manifest["build"]),
                "first_fixed_build": earlier.get("first_fixed_build"),
                "start": e.get("start", ""),
                "steps": steps_str,
                "expected": " ".join(cases[i]["expected"] for i in e.get("ids") or [] if i in cases),
                "title": e["title"],
                "severity": e["severity"],
                "confidence": e.get("confidence", "High"),
                "evidence": e["evidence"],
                "evidence_sha256": e.get("evidence_sha256"),
                "seed": manifest.get("seed"),
                "sequence": next((cases[i].get("sequence") for i in e.get("ids") or [] if cases.get(i, {}).get("sequence")), None),
                "results_sha256": results_sha,
                "recurrence": int(earlier.get("recurrence", 0)) + int(earlier.get("status") == "Pass"),
            }
        )

    # Record verified fixes for replayed historical issues that now Pass cleanly
    for cid, case in cases.items():
        prior = case.get("prior")
        if not prior or cid not in latest:
            continue
        ikey = prior["issue"]
        if ikey in set(wanted):
            continue
        rec = latest[cid]
        had_failure = any(cid in (x.get("ids") or []) and x.get("status") == "Fail" for x in raw)
        if rec.get("status") != "Pass" or not rec.get("evidence") or had_failure:
            continue
        base_item = prior_by_issue.get(ikey, prior)
        snapshots.append(
            dict(
                base_item,
                build=manifest["build"],
                status="Pass",
                seen_utc=utc_now(),
                first_fixed_build=base_item.get("first_fixed_build") or manifest["build"],
                evidence=rec["evidence"],
                evidence_sha256=rec.get("evidence_sha256"),
                results_sha256=results_sha,
            )
        )

    seen_keys = {(r.get("issue"), r.get("results_sha256"), r.get("status")) for r in older}
    appended = 0
    for snap in snapshots:
        k = (snap["issue"], snap["results_sha256"], snap["status"])
        if k not in seen_keys:
            _atomic_write(hist_path, _dump(snap), append=True)
            seen_keys.add(k)
            appended += 1

    return {
        "history_path": str(hist_path),
        "appended_records": appended,
        "total_history_records": len(_read_jsonl(hist_path)),
    }


# ---------------------------------------------------------------------------
# Matched-Seed Paired Build Comparator
# ---------------------------------------------------------------------------


def compare_runs(baseline_dir: str | Path, candidate_dir: str | Path) -> dict[str, Any]:
    """Compare two frozen audit runs on the same platform, checking seed & workload parity."""
    left_dir = Path(baseline_dir).expanduser().resolve()
    right_dir = Path(candidate_dir).expanduser().resolve()
    left = json.loads((left_dir / "run.json").read_text(encoding="utf-8-sig"))
    right = json.loads((right_dir / "run.json").read_text(encoding="utf-8-sig"))

    if left.get("platform") != right.get("platform"):
        raise ValueError(f"Platform mismatch: {left.get('platform')} vs {right.get('platform')}")
    if left.get("reference_sha256") != right.get("reference_sha256"):
        raise ValueError("Reference manifest SHA-256 mismatch; compare only runs pinned to identical reference oracles")

    loaded: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for d in (left_dir, right_dir):
        cases, entries = campaign_state(d, checked=True)
        triaged, _ = apply_review_triage(d, entries)
        latest, issues, _ = _latest_and_issues(cases, triaged)
        loaded.append((cases, latest, issues))

    both_ids = set(loaded[0][0]) & set(loaded[1][0])
    comparable = {cid for cid in both_ids if loaded[0][0][cid] == loaded[1][0][cid]}
    same_seed = left.get("seed") is not None and left.get("seed") == right.get("seed")
    if not same_seed:
        comparable = {cid for cid in comparable if not cid.startswith("RAND-")}

    random_ids = {
        cid
        for cases, _, _ in loaded
        for cid, c in cases.items()
        if c.get("sequence")
    }
    paired_workload = bool(
        same_seed
        and random_ids <= comparable
        and left.get("environment") == right.get("environment")
        and left.get("mode") == right.get("mode")
    )

    regressions: dict[str, list[str]] = {}
    fixes: dict[str, list[str]] = {}
    other_changes: dict[str, list[str]] = {}
    for cid in sorted(comparable):
        st_l = loaded[0][1].get(cid, {}).get("status", "Untested")
        st_r = loaded[1][1].get(cid, {}).get("status", "Untested")
        if st_l == st_r:
            continue
        if st_l == "Pass" and st_r == "Fail":
            regressions[cid] = [st_l, st_r]
        elif st_l == "Fail" and st_r == "Pass":
            fixes[cid] = [st_l, st_r]
        else:
            other_changes[cid] = [st_l, st_r]

    res: dict[str, Any] = {
        "platform": left["platform"],
        "builds": [left.get("build"), right.get("build")],
        "seeds": [left.get("seed"), right.get("seed")],
        "seed_match": same_seed,
        "environment_match": left.get("environment") == right.get("environment"),
        "paired_workload": paired_workload,
        "comparable_cases": len(comparable),
        "distinct_issue_counts": [len(loaded[0][2]), len(loaded[1][2])],
        "regression_count": len(regressions),
        "fix_count": len(fixes),
        "regressions": regressions,
        "fixes": fixes,
        "other_status_changes": other_changes,
    }

    if paired_workload and (left_dir / "resources.jsonl").is_file() and (right_dir / "resources.jsonl").is_file():
        res["resource_trends"] = [
            compute_resource_trend(left_dir / "resources.jsonl"),
            compute_resource_trend(right_dir / "resources.jsonl"),
        ]

    if paired_workload and (left_dir / "timings.jsonl").is_file() and (right_dir / "timings.jsonl").is_file():
        t_l = _read_jsonl(left_dir / "timings.jsonl")
        t_r = _read_jsonl(right_dir / "timings.jsonl")
        common_wl = sorted({x["workload"] for x in t_l if "workload" in x} & {x["workload"] for x in t_r if "workload" in x})
        res["timing_medians_s"] = {
            wl: [
                round(statistics.median(float(x["seconds"]) for x in t_l if x.get("workload") == wl), 4),
                round(statistics.median(float(x["seconds"]) for x in t_r if x.get("workload") == wl), 4),
            ]
            for wl in common_wl
        }
    return res
