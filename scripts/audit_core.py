#!/usr/bin/env python3
"""Shared stdlib-only core library for Cross-Platform Real-User Audit (macOS, Web, iOS).

Provides:
- 5-tier diagnosis taxonomy and oracle basis validation
- Tamper-evident SHA-256 hash-chained JSONL audit ledgers
- Seeded blind-verification packet builder (zero auditor-rationale leakage)
- Platform-agnostic UI tree diffing (macOS AX, Web DOM+ARIA, iOS XCUIElementSnapshot)
- Pure-Python PCM WAV audio analyzer with positive-control silence detection
- Memory/swap circuit-breaker evaluator & unified log crash/Jetsam parser
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import math
import os
import random
import re
import struct
import wave
from pathlib import Path
from typing import Any, Iterable, Sequence

DEFAULT_CACHE_ROOT = Path.home() / ".cache" / "real-user-audit"
DEFAULT_HID_LOCK_PATH = Path.home() / ".cache" / "master-qa-loop" / "locks" / "desktop-hid.lock"

DIAGNOSIS_BASES: tuple[str, ...] = (
    "System record",
    "Source rule",
    "Likely mechanism",
    "Observed behavior",
    "Measured difference",
)

ORACLE_BASES: tuple[str, ...] = (
    "Source rule",
    "UI contract",
    "Domain invariant",
    "Inferred",
)

PLATFORMS: tuple[str, ...] = ("macos", "windows", "web", "ios")

GIB = 1024 ** 3


@dataclasses.dataclass(frozen=True)
class MemoryThresholds:
    """Memory and swap circuit-breaker thresholds in GiB."""

    warn_rss_gb: float = 10.0
    stop_rss_gb: float = 14.0
    stop_swap_gb: float = 8.0
    warn_swap_gb: float | None = None

    @property
    def effective_warn_swap_gb(self) -> float:
        return float(self.stop_swap_gb * 0.5) if self.warn_swap_gb is None else float(self.warn_swap_gb)


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_diagnosis_basis(basis: str) -> str:
    if basis not in DIAGNOSIS_BASES:
        raise ValueError(f"Invalid diagnosis_basis {basis!r}; must be one of {DIAGNOSIS_BASES}")
    return basis


def validate_oracle_basis(basis: str) -> str:
    if basis not in ORACLE_BASES:
        raise ValueError(f"Invalid oracle_basis {basis!r}; must be one of {ORACLE_BASES}")
    return basis


# ---------------------------------------------------------------------------
# Unified UI Tree Normalization & Diffing (macOS AX, Web DOM+ARIA, iOS XCUI)
# ---------------------------------------------------------------------------


def _flatten_xcui_recursive(node: dict[str, Any], out: list[dict[str, Any]]) -> None:
    if not isinstance(node, dict):
        return
    copy = {k: v for k, v in node.items() if k != "children"}
    out.append(copy)
    children = node.get("children")
    if isinstance(children, list):
        for ch in children:
            _flatten_xcui_recursive(ch, out)


def _extract_ui_nodes(tree: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(tree, dict):
        return []
    for list_key in ("nodes", "elements", "controls"):
        val = tree.get(list_key)
        if isinstance(val, list):
            return [n for n in val if isinstance(n, dict)]
    if isinstance(tree.get("root"), dict):
        flat: list[dict[str, Any]] = []
        _flatten_xcui_recursive(tree["root"], flat)
        return flat
    return []


def _normalize_frame(node: dict[str, Any]) -> dict[str, float] | None:
    raw = node.get("frame") or node.get("bounds") or node.get("rect")
    if not isinstance(raw, dict):
        return None
    x = float(raw.get("x", raw.get("left", 0.0)))
    y = float(raw.get("y", raw.get("top", 0.0)))
    w = float(raw.get("w", raw.get("width", 0.0)))
    h = float(raw.get("h", raw.get("height", 0.0)))
    return {"x": round(x, 2), "y": round(y, 2), "w": round(w, 2), "h": round(h, 2)}


def _normalize_ui_node(node: dict[str, Any]) -> dict[str, Any]:
    role = str(node.get("role") or node.get("type") or node.get("tag") or "").strip()
    subrole = str(node.get("subrole") or node.get("inputType") or "").strip()
    ident = str(
        node.get("identifier")
        or node.get("testId")
        or node.get("domId")
        or node.get("selector")
        or ""
    ).strip()
    title = str(node.get("title") or "").strip()
    label = str(node.get("label") or node.get("ariaLabel") or node.get("name") or title or "").strip()
    text = str(node.get("text") or "").strip()
    desc = str(node.get("description") or "").strip()

    if "enabled" in node:
        enabled = bool(node["enabled"])
    elif "isEnabled" in node:
        enabled = bool(node["isEnabled"])
    elif "disabled" in node:
        enabled = not bool(node["disabled"])
    else:
        enabled = True

    focused = bool(node.get("focused", node.get("isFocused", False)))
    checked = node.get("checked", node.get("ariaChecked"))
    selected = node.get("selected", node.get("isSelected", node.get("ariaSelected")))
    pressed = node.get("pressed", node.get("ariaPressed"))
    expanded = node.get("expanded", node.get("ariaExpanded"))
    visible = node.get("visible", node.get("isVisible"))
    hittable = node.get("hittable", node.get("isHittable"))

    out: dict[str, Any] = {
        "id": node.get("id"),
        "role": role,
        "subrole": subrole,
        "identifier": ident,
        "title": title,
        "label": label,
        "description": desc,
        "value": node.get("value", ""),
        "enabled": enabled,
        "focused": focused,
        "frame": _normalize_frame(node),
    }
    if text:
        out["text"] = text
    if checked is not None:
        out["checked"] = checked
    if selected is not None:
        out["selected"] = selected
    if pressed is not None:
        out["pressed"] = pressed
    if expanded is not None:
        out["expanded"] = expanded
    if visible is not None:
        out["visible"] = bool(visible)
    if hittable is not None:
        out["hittable"] = bool(hittable)
    return out


def _ui_node_key(norm: dict[str, Any], ordinal: int) -> str:
    ident = norm.get("identifier") or ""
    role = norm.get("role") or ""
    subrole = norm.get("subrole") or ""
    title = norm.get("title") or ""
    label = norm.get("label") or ""
    desc = norm.get("description") or ""
    if ident:
        return f"id:{role}:{ident}"
    if title or desc:
        return f"lbl:{role}:{subrole}:{title}:{desc}"
    if label:
        return f"lbl:{role}:{subrole}:{label}:"
    frame = norm.get("frame") or {}
    qx = int(round(float(frame.get("x", 0.0)) / 10.0))
    qy = int(round(float(frame.get("y", 0.0)) / 10.0))
    return f"pos:{role}:{subrole}:{qx}:{qy}:{ordinal}"


def _index_ui_nodes(tree: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_nodes = _extract_ui_nodes(tree)
    indexed: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    for i, raw in enumerate(raw_nodes):
        norm = _normalize_ui_node(raw)
        base_key = _ui_node_key(norm, i)
        occ = counts.get(base_key, 0)
        counts[base_key] = occ + 1
        key = base_key if occ == 0 else f"{base_key}#{occ}"
        indexed[key] = norm
    return indexed


def _frame_changed(f1: Any, f2: Any, tol: float = 1.5) -> bool:
    if f1 is None and f2 is None:
        return False
    if not isinstance(f1, dict) or not isinstance(f2, dict):
        return f1 != f2
    for axis in ("x", "y", "w", "h"):
        if abs(float(f1.get(axis, 0.0)) - float(f2.get(axis, 0.0))) > tol:
            return True
    return False


def diff_ui_trees(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    platform: str = "auto",
) -> dict[str, Any]:
    """Compare two UI trees (macOS AX, Web DOM+ARIA, or iOS XCUI) and summarize mutations."""
    idx_before = _index_ui_nodes(before)
    idx_after = _index_ui_nodes(after)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    for key, node in idx_after.items():
        if key not in idx_before:
            added.append(
                {
                    "key": key,
                    "id": node.get("id"),
                    "role": node.get("role", ""),
                    "label": node.get("label", ""),
                    "value": node.get("value", ""),
                }
            )

    for key, node in idx_before.items():
        if key not in idx_after:
            removed.append(
                {
                    "key": key,
                    "id": node.get("id"),
                    "role": node.get("role", ""),
                    "label": node.get("label", ""),
                }
            )

    tracked_fields = (
        "title",
        "label",
        "text",
        "value",
        "enabled",
        "focused",
        "checked",
        "selected",
        "pressed",
        "expanded",
        "visible",
        "hittable",
        "description",
    )
    for key in sorted(set(idx_before.keys()) & set(idx_after.keys())):
        nb = idx_before[key]
        na = idx_after[key]
        diffs: dict[str, dict[str, Any]] = {}
        for field in tracked_fields:
            if field not in nb and field not in na:
                continue
            if nb.get(field) != na.get(field):
                diffs[field] = {"before": nb.get(field), "after": na.get(field)}
        if _frame_changed(nb.get("frame"), na.get("frame")):
            diffs["frame"] = {"before": nb.get("frame"), "after": na.get("frame")}
        if diffs:
            changed.append(
                {
                    "key": key,
                    "role": na.get("role", ""),
                    "label": na.get("label", ""),
                    "changes": diffs,
                }
            )

    focused_before = [k for k, n in idx_before.items() if n.get("focused") is True]
    focused_after = [k for k, n in idx_after.items() if n.get("focused") is True]

    return {
        "platform": platform,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "focus_changed": focused_before != focused_after,
        "focused_before": focused_before,
        "focused_after": focused_after,
        "added": added,
        "removed": removed,
        "changed": changed,
        "has_changes": bool(added or removed or changed or focused_before != focused_after),
    }


def diff_ax_trees(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Backwards-compatible alias for macOS AX tree diffing."""
    return diff_ui_trees(before, after, platform="macos")


# ---------------------------------------------------------------------------
# Pure-Python Offline Crash, Memory & Audio Analyzers
# ---------------------------------------------------------------------------

_SIGNAL_RE = re.compile(
    r"\b(SIGSEGV|SIGABRT|SIGKILL|SIGBUS|SIGTRAP|SIGILL|SIGFPE|SIGSYS)\b|"
    r"exited due to\s+([A-Z0-9_]+)|"
    r"signal\s+(\d+)",
    re.IGNORECASE,
)
_PID_IN_TEXT_RE = re.compile(r"(?:\[(\d+)\]|\((\d+)\)|\bpid[:=\s]+(\d+)\b)", re.IGNORECASE)


def _extract_pids_from_text(text: str) -> set[int]:
    found: set[int] = set()
    for m in _PID_IN_TEXT_RE.finditer(text):
        for grp in m.groups():
            if grp:
                found.add(int(grp))
    return found


def _extract_signal_from_text(text: str) -> str:
    m = _SIGNAL_RE.search(text)
    if not m:
        return ""
    for grp in m.groups():
        if grp:
            return grp.upper()
    return ""


def parse_unified_log_crashes(
    log_entries: Sequence[dict[str, Any]],
    process_prefix: str,
    pids: Iterable[int] = (),
    ips_reports: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Classify kernel memorystatus (Default+), launchd abnormal exits, and .ips crash reports."""
    prefix_lower = process_prefix.strip().lower()
    pid_set = {int(p) for p in pids}

    findings: list[dict[str, Any]] = []
    kernel_memorystatus: list[dict[str, Any]] = []
    launchd_exits: list[dict[str, Any]] = []
    ips_findings: list[dict[str, Any]] = []

    for entry in log_entries:
        if not isinstance(entry, dict):
            continue
        msg = str(entry.get("eventMessage") or entry.get("event_message") or "")
        msg_lower = msg.lower()
        proc_raw = str(entry.get("process") or entry.get("processImagePath") or "")
        proc_name = Path(proc_raw).name.lower() if proc_raw else ""
        subsystem = str(entry.get("subsystem") or "").lower()
        category = str(entry.get("category") or "").lower()
        msg_type = str(entry.get("messageType") or entry.get("message_type") or "Default")
        ts = str(entry.get("timestamp") or "")

        mentioned_pids = _extract_pids_from_text(msg)
        matches_pid = bool(mentioned_pids & pid_set)
        matches_prefix = bool(prefix_lower and prefix_lower in msg_lower)
        targets_app = matches_pid or matches_prefix

        is_kernel = proc_name == "kernel" or subsystem == "com.apple.xnu"
        if is_kernel:
            is_memstatus = (
                (subsystem == "com.apple.xnu" and "memorystatus" in category)
                or "memorystatus" in msg_lower
                or "jetsam" in msg_lower
                or "low swap" in msg_lower
            )
            if not is_memstatus:
                continue
            is_kill = any(k in msg_lower for k in ("killing", "killed", "jetsam"))
            is_low_swap = "low swap" in msg_lower or "compressor" in msg_lower or "vm_compressor" in msg_lower
            if not (targets_app or is_low_swap):
                continue

            kind = "jetsam_memorystatus" if is_kill else "low_swap_warning"
            severity = "high" if (is_kill and targets_app) or is_low_swap else "medium"
            rec = {
                "category": kind,
                "diagnosis_basis": "System record",
                "severity": severity,
                "timestamp": ts,
                "message_type": msg_type,
                "process": "kernel",
                "subsystem": entry.get("subsystem") or "",
                "category_name": entry.get("category") or "",
                "matched_pids": sorted(mentioned_pids & pid_set),
                "all_mentioned_pids": sorted(mentioned_pids),
                "mentions_target": targets_app,
                "summary": msg,
            }
            kernel_memorystatus.append(rec)
            findings.append(rec)
            continue

        is_launchd = proc_name == "launchd"
        if is_launchd:
            sig = _extract_signal_from_text(msg)
            is_abnormal = bool(sig) or any(
                k in msg_lower for k in ("exited due to", "abnormal", "crashed", "terminated due to")
            )
            if not (is_abnormal and targets_app):
                continue
            rec = {
                "category": "launchd_signal_exit",
                "diagnosis_basis": "System record",
                "severity": "high",
                "timestamp": ts,
                "message_type": msg_type,
                "process": "launchd",
                "signal": sig or "ABNORMAL",
                "matched_pids": sorted(mentioned_pids & pid_set),
                "all_mentioned_pids": sorted(mentioned_pids),
                "mentions_target": True,
                "summary": msg,
            }
            launchd_exits.append(rec)
            findings.append(rec)

    for rep in ips_reports or ():
        if not isinstance(rep, dict):
            continue
        bug_type = str(rep.get("bug_type") or "")
        app_name = str(rep.get("app_name") or rep.get("proc_name") or "")
        filename = str(rep.get("filename") or "")
        rep_pid = rep.get("pid")
        matches = (
            (prefix_lower and app_name.lower().startswith(prefix_lower))
            or (prefix_lower and filename.lower().startswith(prefix_lower))
            or (isinstance(rep_pid, int) and rep_pid in pid_set)
            or bug_type == "298"
        )
        if not matches:
            continue
        exc_info = rep.get("exception") if isinstance(rep.get("exception"), dict) else {}
        term_info = rep.get("termination") if isinstance(rep.get("termination"), dict) else {}
        sig = str(exc_info.get("signal") or term_info.get("indicator") or "")
        rec = {
            "category": "ips_jetsam_report" if bug_type == "298" else "ips_crash_report",
            "diagnosis_basis": "System record",
            "severity": "high",
            "timestamp": str(rep.get("timestamp") or rep.get("mtime_utc") or ""),
            "bug_type": bug_type,
            "app_name": app_name,
            "pid": rep_pid,
            "signal": sig,
            "path": str(rep.get("path") or ""),
            "sha256": str(rep.get("sha256") or ""),
            "summary": f"{filename or app_name} (bug_type={bug_type or 'unknown'}, signal={sig or 'none'})",
        }
        ips_findings.append(rec)
        findings.append(rec)

    return {
        "process_prefix": process_prefix,
        "pids": sorted(pid_set),
        "kernel_memorystatus_count": len(kernel_memorystatus),
        "launchd_exit_count": len(launchd_exits),
        "ips_report_count": len(ips_findings),
        "total_findings": len(findings),
        "has_crash_or_jetsam": bool(
            ips_findings
            or launchd_exits
            or any(f["mentions_target"] or f["category"] == "low_swap_warning" for f in kernel_memorystatus)
        ),
        "kernel_memorystatus": kernel_memorystatus,
        "launchd_exits": launchd_exits,
        "ips_reports": ips_findings,
        "findings": findings,
    }


def evaluate_memory_guard(
    phys_footprint_bytes: int,
    swap_used_bytes: int,
    *,
    warn_rss_gb: float = 10.0,
    stop_rss_gb: float = 14.0,
    stop_swap_gb: float = 8.0,
    warn_swap_gb: float | None = None,
) -> dict[str, Any]:
    """Evaluate memory & swap circuit-breaker thresholds before kernel Jetsam."""
    if phys_footprint_bytes < 0 or swap_used_bytes < 0:
        raise ValueError("Byte counts must be non-negative")
    thresholds = MemoryThresholds(
        warn_rss_gb=float(warn_rss_gb),
        stop_rss_gb=float(stop_rss_gb),
        stop_swap_gb=float(stop_swap_gb),
        warn_swap_gb=warn_swap_gb,
    )
    eff_warn_swap_gb = thresholds.effective_warn_swap_gb
    rss_gb = float(phys_footprint_bytes) / float(GIB)
    swap_gb = float(swap_used_bytes) / float(GIB)

    reasons: list[str] = []
    decision = "ok"

    if rss_gb >= stop_rss_gb:
        decision = "stop"
        reasons.append(f"phys_footprint {rss_gb:.2f} GiB >= stop threshold {stop_rss_gb:.2f} GiB")
    if swap_gb >= stop_swap_gb:
        decision = "stop"
        reasons.append(f"swap_used {swap_gb:.2f} GiB >= stop threshold {stop_swap_gb:.2f} GiB")

    if decision != "stop":
        if rss_gb >= warn_rss_gb:
            decision = "warn"
            reasons.append(f"phys_footprint {rss_gb:.2f} GiB >= warn threshold {warn_rss_gb:.2f} GiB")
        if swap_gb >= eff_warn_swap_gb:
            decision = "warn"
            reasons.append(f"swap_used {swap_gb:.2f} GiB >= warn threshold {eff_warn_swap_gb:.2f} GiB")

    return {
        "decision": decision,
        "should_pause": decision in ("warn", "stop"),
        "should_stop": decision == "stop",
        "reasons": reasons,
        "phys_footprint_bytes": int(phys_footprint_bytes),
        "phys_footprint_gb": round(rss_gb, 4),
        "swap_used_bytes": int(swap_used_bytes),
        "swap_used_gb": round(swap_gb, 4),
        "thresholds": {
            "warn_rss_gb": float(warn_rss_gb),
            "stop_rss_gb": float(stop_rss_gb),
            "warn_swap_gb": eff_warn_swap_gb,
            "stop_swap_gb": float(stop_swap_gb),
        },
    }


def _decode_pcm_samples(raw: bytes, sampwidth: int) -> list[float]:
    if not raw:
        return []
    if sampwidth == 1:
        return [(b - 128) / 128.0 for b in raw]
    if sampwidth == 2:
        count = len(raw) // 2
        vals = struct.unpack(f"<{count}h", raw[: count * 2])
        return [v / 32768.0 for v in vals]
    if sampwidth == 3:
        count = len(raw) // 3
        out: list[float] = []
        scale = 1.0 / 8388608.0
        for i in range(0, count * 3, 3):
            b0, b1, b2 = raw[i], raw[i + 1], raw[i + 2]
            val = b0 | (b1 << 8) | (b2 << 16)
            if val & 0x800000:
                val -= 0x1000000
            out.append(val * scale)
        return out
    if sampwidth == 4:
        count = len(raw) // 4
        vals = struct.unpack(f"<{count}i", raw[: count * 4])
        return [v / 2147483648.0 for v in vals]
    raise ValueError(f"Unsupported WAV sample width: {sampwidth} bytes")


def _analyze_single_wav(
    wav_path: Path,
    *,
    silence_dbfs: float,
    min_active_ratio: float,
) -> dict[str, Any]:
    with wave.open(str(wav_path), "rb") as wf:
        channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        sample_rate = wf.getframerate()
        nframes = wf.getnframes()
        raw = wf.readframes(nframes)

    if channels <= 0 or sample_rate <= 0:
        raise ValueError(f"Invalid WAV parameters in {wav_path}: channels={channels}, rate={sample_rate}")

    samples = _decode_pcm_samples(raw, sampwidth)
    duration_s = float(nframes) / float(sample_rate)

    if not samples:
        rms_dbfs = -120.0
        peak_dbfs = -120.0
        active_ratio = 0.0
    else:
        sum_sq = 0.0
        peak_abs = 0.0
        for s in samples:
            sum_sq += s * s
            a = abs(s)
            if a > peak_abs:
                peak_abs = a
        rms_lin = math.sqrt(sum_sq / len(samples))
        rms_dbfs = max(-120.0, 20.0 * math.log10(rms_lin)) if rms_lin > 1e-6 else -120.0
        peak_dbfs = max(-120.0, 20.0 * math.log10(peak_abs)) if peak_abs > 1e-6 else -120.0

        thresh_lin = 10.0 ** (silence_dbfs / 20.0)
        win_frames = max(1, int(round(sample_rate * 0.02)))
        win_scalars = win_frames * channels
        total_windows = max(1, (len(samples) + win_scalars - 1) // win_scalars)
        active_windows = 0
        for idx in range(0, len(samples), win_scalars):
            chunk = samples[idx : idx + win_scalars]
            if not chunk:
                continue
            w_rms = math.sqrt(sum(c * c for c in chunk) / len(chunk))
            if w_rms > thresh_lin:
                active_windows += 1
        active_ratio = active_windows / total_windows

    all_silent = (active_ratio < min_active_ratio) or (peak_dbfs <= silence_dbfs)
    return {
        "path": str(wav_path),
        "sha256": sha256_file(wav_path),
        "duration_s": round(duration_s, 4),
        "sample_rate": sample_rate,
        "channels": channels,
        "sample_width_bytes": sampwidth,
        "total_frames": nframes,
        "rms_dbfs": round(rms_dbfs, 3),
        "peak_dbfs": round(peak_dbfs, 3),
        "active_frame_ratio": round(active_ratio, 4),
        "silence_dbfs_threshold": float(silence_dbfs),
        "min_active_ratio_threshold": float(min_active_ratio),
        "all_silent": all_silent,
    }


def analyze_wav_audio(
    wav_path: str | Path,
    *,
    silence_dbfs: float = -60.0,
    min_active_ratio: float = 0.02,
    positive_control_wav: str | Path | None = None,
    control_drop_db_threshold: float = 20.0,
) -> dict[str, Any]:
    """Compute RMS/peak dBFS, detect silent playback, and optionally compare against a positive control WAV."""
    target = _analyze_single_wav(
        Path(wav_path),
        silence_dbfs=silence_dbfs,
        min_active_ratio=min_active_ratio,
    )
    if positive_control_wav is not None:
        ctrl = _analyze_single_wav(
            Path(positive_control_wav),
            silence_dbfs=silence_dbfs,
            min_active_ratio=min_active_ratio,
        )
        delta_db = round(target["rms_dbfs"] - ctrl["rms_dbfs"], 3)
        control_active = not ctrl["all_silent"]
        silent_vs_control = bool(
            control_active and (target["all_silent"] or (ctrl["rms_dbfs"] - target["rms_dbfs"]) >= control_drop_db_threshold)
        )
        target["positive_control"] = {
            "path": ctrl["path"],
            "sha256": ctrl["sha256"],
            "rms_dbfs": ctrl["rms_dbfs"],
            "peak_dbfs": ctrl["peak_dbfs"],
            "active_frame_ratio": ctrl["active_frame_ratio"],
            "all_silent": ctrl["all_silent"],
        }
        target["rms_delta_vs_control_db"] = delta_db
        target["silent_relative_to_control"] = silent_vs_control
    return target


# ---------------------------------------------------------------------------
# Tamper-Evident Append-Only Ledger & Blind Independent Verifier Sampling
# ---------------------------------------------------------------------------


def append_ledger_record(
    ledger_path: str | Path,
    record: dict[str, Any],
    *,
    evidence_paths: Sequence[str | Path] = (),
) -> dict[str, Any]:
    """Append a hash-chained JSONL audit record with SHA-256 evidence digests."""
    if "diagnosis_basis" in record and record["diagnosis_basis"] is not None:
        validate_diagnosis_basis(str(record["diagnosis_basis"]))
    if "oracle_basis" in record and record["oracle_basis"] is not None:
        validate_oracle_basis(str(record["oracle_basis"]))

    path = Path(ledger_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    prev_hash = "0" * 64
    seq = 1
    if path.is_file():
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            last = json.loads(lines[-1])
            prev_hash = str(last.get("record_sha256", prev_hash))
            seq = int(last.get("seq", len(lines))) + 1

    evidence_digests: list[dict[str, str]] = []
    for ev in evidence_paths:
        ev_path = Path(ev)
        evidence_digests.append(
            {
                "path": str(ev_path),
                "sha256": sha256_file(ev_path),
            }
        )

    entry = dict(record)
    entry["seq"] = seq
    entry["recorded_utc"] = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    entry["prev_sha256"] = prev_hash
    if evidence_digests:
        entry["evidence_digests"] = evidence_digests

    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
    entry["record_sha256"] = hashlib.sha256(canonical).hexdigest()

    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def verify_ledger_integrity(ledger_path: str | Path) -> dict[str, Any]:
    """Verify hash-chain continuity and evidence SHA-256 digests of an audit JSONL ledger."""
    path = Path(ledger_path)
    if not path.is_file():
        return {"valid": False, "records": 0, "errors": [f"Ledger not found: {path}"]}

    errors: list[str] = []
    expected_prev = "0" * 64
    count = 0
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        count += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {idx}: invalid JSON ({exc})")
            continue
        if obj.get("prev_sha256") != expected_prev:
            errors.append(f"Line {idx}: prev_sha256 mismatch")
        recorded_hash = obj.get("record_sha256")
        check_copy = {k: v for k, v in obj.items() if k != "record_sha256"}
        computed = hashlib.sha256(
            json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if recorded_hash != computed:
            errors.append(f"Line {idx}: record_sha256 mismatch (tampered record)")
        expected_prev = str(recorded_hash or "")

        for ev in obj.get("evidence_digests", []):
            ev_path = Path(ev.get("path", ""))
            if not ev_path.is_file():
                errors.append(f"Line {idx}: missing evidence file {ev_path}")
            elif sha256_file(ev_path) != ev.get("sha256"):
                errors.append(f"Line {idx}: SHA-256 mismatch for evidence {ev_path}")

    return {"valid": not errors, "records": count, "errors": errors}


_BLIND_SAFE_FIELDS = (
    "seq",
    "check_id",
    "case_id",
    "platform",
    "surface_id",
    "group_id",
    "combination",
    "steps",
    "expected_display",
    "expected_export",
    "expected_visual_oracle",
    "oracle_basis",
    "evidence_digests",
    "recorded_utc",
)


def select_blind_verification_sample(
    ledger_path: str | Path,
    *,
    seed: int = 42,
    pass_sample_rate: float = 0.10,
) -> dict[str, Any]:
    """Select 100% of non-pass records + a seeded random sample of pass records, stripped of auditor rationale.

    The returned ``blind_packet`` is safe to hand directly to a fresh-context independent reviewer:
    it contains ONLY check definitions, expected outcomes, and raw evidence file paths/digests
    — zero auditor status verdicts, diagnosis narratives, or pass/non-pass labels.
    """
    path = Path(ledger_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ledger not found: {path}")
    if not (0.0 <= pass_sample_rate <= 1.0):
        raise ValueError("pass_sample_rate must be between 0.0 and 1.0")

    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))

    non_pass = [r for r in records if str(r.get("status", "")).lower() != "pass"]
    passed = [r for r in records if str(r.get("status", "")).lower() == "pass"]

    rng = random.Random(int(seed))
    k = 0
    if passed and pass_sample_rate > 0.0:
        k = max(1, int(math.ceil(len(passed) * pass_sample_rate)))
        k = min(k, len(passed))
    sampled_pass = rng.sample(passed, k) if k > 0 else []

    combined = list(non_pass) + list(sampled_pass)
    # Shuffle deterministically so ordering does not reveal which checks were pass vs non-pass
    rng.shuffle(combined)

    blind_cases: list[dict[str, Any]] = []
    for rec in combined:
        clean = {field: rec[field] for field in _BLIND_SAFE_FIELDS if field in rec}
        blind_cases.append(clean)

    return {
        "ledger_path": str(path),
        "seed": int(seed),
        "pass_sample_rate": float(pass_sample_rate),
        "sampling_summary": {
            "total_records": len(records),
            "non_pass_total": len(non_pass),
            "pass_total": len(passed),
            "sampled_pass_count": len(sampled_pass),
            "blind_review_count": len(blind_cases),
        },
        "blind_packet": {
            "instructions": (
                "Inspect ONLY the raw evidence files listed in evidence_digests against "
                "expected_display and expected_export. Do not assume any case passed or failed."
            ),
            "cases": blind_cases,
        },
    }


def verify_execution_completeness(
    matrix_path: str | Path,
    ledger_path: str | Path,
    *,
    require_export_evidence: bool = True,
    require_visual_evidence: bool = True,
) -> dict[str, Any]:
    """Mechanically verify that 100% of planned matrix cases were executed, verified, and chained in the ledger.

    Fails closed if:
    - Ledger hash-chain or evidence SHA-256 integrity fails
    - Any planned `case_id` in `expected-outcomes-matrix.json` is missing from `audit-ledger.jsonl`
    - Any executed non-blocked export case lacks an `export_oracle` result or evidence digest
    - Any executed non-blocked visual-oracle case lacks a `visual_oracle` result or evidence digest
    """
    m_path = Path(matrix_path)
    l_path = Path(ledger_path)
    if not m_path.is_file():
        raise FileNotFoundError(f"Expected-outcomes matrix not found: {m_path}")

    matrix = json.loads(m_path.read_text(encoding="utf-8"))
    planned_cases: list[dict[str, Any]] = list(matrix.get("cases") or [])
    integrity = verify_ledger_integrity(l_path)

    executed_by_case: dict[str, list[dict[str, Any]]] = {}
    if l_path.is_file():
        for line in l_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            cid = str(obj.get("case_id") or obj.get("check_id") or "").strip()
            if cid:
                executed_by_case.setdefault(cid, []).append(obj)

    missing_case_ids: list[str] = []
    export_cases_missing_evidence: list[str] = []
    visual_cases_missing_evidence: list[str] = []
    status_counts: dict[str, int] = {}
    category_counts: dict[str, dict[str, int]] = {}

    for pc in planned_cases:
        cid = str(pc.get("case_id") or "")
        cat = str(pc.get("category") or "unknown")
        cat_bucket = category_counts.setdefault(cat, {"planned": 0, "executed": 0, "missing": 0})
        cat_bucket["planned"] += 1

        recs = executed_by_case.get(cid)
        if not recs:
            missing_case_ids.append(cid)
            cat_bucket["missing"] += 1
            continue

        cat_bucket["executed"] += 1
        latest = recs[-1]
        st = str(latest.get("status") or "unknown").lower()
        status_counts[st] = status_counts.get(st, 0) + 1

        expects_export = bool((pc.get("expected_export") or {}).get("triggered"))
        if require_export_evidence and expects_export and st != "blocked":
            has_oracle = isinstance(latest.get("export_oracle"), dict)
            has_ev = bool(latest.get("evidence_digests"))
            if not (has_oracle and has_ev):
                export_cases_missing_evidence.append(cid)

        expects_visual = bool(pc.get("expected_visual_oracle"))
        if require_visual_evidence and expects_visual and st != "blocked":
            has_voracle = isinstance(latest.get("visual_oracle"), dict)
            has_ev = bool(latest.get("evidence_digests"))
            if not (has_voracle and has_ev):
                visual_cases_missing_evidence.append(cid)

    total_planned = len(planned_cases)
    total_executed = total_planned - len(missing_case_ids)
    exec_pct = round(100.0 * total_executed / total_planned, 2) if total_planned else 100.0

    passed = (
        bool(integrity["valid"])
        and len(missing_case_ids) == 0
        and len(export_cases_missing_evidence) == 0
        and len(visual_cases_missing_evidence) == 0
    )
    return {
        "passed": passed,
        "matrix_path": str(m_path),
        "ledger_path": str(l_path),
        "ledger_integrity": integrity,
        "planned_case_count": total_planned,
        "executed_case_count": total_executed,
        "missing_case_count": len(missing_case_ids),
        "execution_coverage_pct": exec_pct,
        "missing_case_ids": missing_case_ids,
        "export_cases_missing_evidence": export_cases_missing_evidence,
        "visual_cases_missing_evidence": visual_cases_missing_evidence,
        "status_counts": status_counts,
        "category_breakdown": category_counts,
    }
