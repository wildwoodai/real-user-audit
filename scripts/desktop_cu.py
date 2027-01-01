#!/usr/bin/env python3
"""App-agnostic Python 3.11+ wrapper and macOS desktop CU client.

Strictly stdlib-only. Every subprocess call uses shell=False.
Delegates shared ledger, WAV, memory-guard, crash-log, and tree-diff primitives
to audit_core.py while remaining 100% backwards-compatible with macos-real-user-audit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

from audit_core import (
    DEFAULT_CACHE_ROOT,
    DEFAULT_HID_LOCK_PATH,
    DIAGNOSIS_BASES,
    GIB,
    MemoryThresholds,
    analyze_wav_audio,
    append_ledger_record,
    diff_ax_trees,
    diff_ui_trees,
    evaluate_memory_guard,
    parse_unified_log_crashes,
    sha256_file,
    validate_diagnosis_basis,
    verify_ledger_integrity,
)

DEFAULT_BUILD_DIR = DEFAULT_CACHE_ROOT / "bin"
DEFAULT_SWIFT_SOURCE = Path(__file__).resolve().parent / "mac_desktop_cu.swift"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DesktopCUError(RuntimeError):
    """Structured error raised when mac_desktop_cu exits non-zero."""

    def __init__(
        self,
        returncode: int,
        message: str,
        *,
        stderr: str = "",
        stdout: str = "",
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.message = message
        self.stderr = stderr
        self.stdout = stdout
        self.payload = payload or {}


class PermissionDeniedError(DesktopCUError):
    """Exit code 3: macOS TCC permission missing (Accessibility or Screen Recording)."""


class FrontmostPidMismatchError(DesktopCUError):
    """Exit code 4: --expect-pid safety assertion failed before HID dispatch."""


class WatchdogTriggeredError(DesktopCUError):
    """Exit code 42: Watchdog RSS/swap circuit breaker tripped."""


class HidLockError(RuntimeError):
    """Raised when the single-seat desktop HID mutex cannot be acquired."""

    def __init__(self, message: str, owner: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.owner = owner or {}


# ---------------------------------------------------------------------------
# Binary Compilation & SHA-256 Caching
# ---------------------------------------------------------------------------


def _swiftc_version_stamp() -> str:
    proc = subprocess.run(
        ["/usr/bin/xcrun", "swiftc", "--version"],
        capture_output=True,
        text=True,
        shell=False,
        check=True,
    )
    return (proc.stdout or proc.stderr).strip()


def ensure_binary(
    build_dir: str | Path | None = None,
    swift_source: str | Path | None = None,
) -> Path:
    """Compile mac_desktop_cu.swift outside the repo with SHA-256 stamp caching."""
    src = Path(swift_source) if swift_source is not None else DEFAULT_SWIFT_SOURCE
    if not src.is_file():
        raise FileNotFoundError(f"Swift source not found: {src}")

    out_dir = Path(build_dir).expanduser().resolve() if build_dir is not None else DEFAULT_BUILD_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    binary_path = out_dir / "mac_desktop_cu"
    stamp_path = out_dir / "mac_desktop_cu.sha256"

    src_hash = sha256_file(src)
    compiler_ver = _swiftc_version_stamp()
    combined_stamp = hashlib.sha256(f"{src_hash}\n{compiler_ver}\n".encode("utf-8")).hexdigest()

    if (
        binary_path.is_file()
        and os.access(binary_path, os.X_OK)
        and stamp_path.is_file()
        and stamp_path.read_text(encoding="utf-8").strip() == combined_stamp
    ):
        return binary_path

    fd, tmp_name = tempfile.mkstemp(prefix=".mac_desktop_cu.", dir=str(out_dir))
    os.close(fd)
    tmp_bin = Path(tmp_name)
    try:
        cmd = [
            "/usr/bin/xcrun",
            "swiftc",
            "-parse-as-library",
            "-swift-version",
            "5",
            "-O",
            str(src),
            "-o",
            str(tmp_bin),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            raise DesktopCUError(
                proc.returncode,
                f"Failed to compile {src.name}: {(proc.stderr or proc.stdout).strip()}",
                stderr=proc.stderr,
                stdout=proc.stdout,
            )
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, binary_path)

        stamp_tmp = out_dir / f".mac_desktop_cu.sha256.{os.getpid()}"
        stamp_tmp.write_text(combined_stamp + "\n", encoding="utf-8")
        os.replace(stamp_tmp, stamp_path)
    except Exception:
        if tmp_bin.exists():
            try:
                tmp_bin.unlink()
            except OSError:
                pass
        raise

    return binary_path


# ---------------------------------------------------------------------------
# Single-Seat Desktop HID Mutex
# ---------------------------------------------------------------------------


class DesktopHidLock:
    """Exclusive fcntl.flock context manager for physical macOS HID/capture ownership.

    Compatible with ~/.cache/master-qa-loop/locks/desktop-hid.lock.
    """

    def __init__(
        self,
        lock_path: str | Path | None = None,
        *,
        timeout_s: float = 0.0,
        poll_interval_s: float = 0.05,
        purpose: str = "real-user-audit-macos",
    ) -> None:
        self.lock_path = Path(lock_path).expanduser() if lock_path is not None else DEFAULT_HID_LOCK_PATH
        self.timeout_s = max(0.0, float(timeout_s))
        self.poll_interval_s = max(0.01, float(poll_interval_s))
        self.purpose = purpose
        self._fd: int | None = None
        self.metadata: dict[str, Any] = {}

    def _read_existing_owner(self) -> dict[str, Any]:
        try:
            raw = self.lock_path.read_text(encoding="utf-8").strip()
            if not raw:
                return {}
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {"raw": raw}
        except (OSError, json.JSONDecodeError):
            return {}

    def acquire(self) -> "DesktopHidLock":
        if self._fd is not None:
            return self
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o644)
        deadline = time.monotonic() + self.timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    owner = self._read_existing_owner()
                    os.close(fd)
                    raise HidLockError(
                        f"Desktop HID lock is held at {self.lock_path} by {owner or 'another process'}",
                        owner=owner,
                    )
                time.sleep(self.poll_interval_s)

        self._fd = fd
        self.metadata = {
            "pid": os.getpid(),
            "acquired_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "purpose": self.purpose,
            "hostname": socket.gethostname(),
            "argv0": sys.argv[0] if sys.argv else "",
        }
        payload = (json.dumps(self.metadata, sort_keys=True) + "\n").encode("utf-8")
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, payload)
        os.fsync(fd)
        return self

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.fsync(fd)
        except OSError:
            pass
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> "DesktopHidLock":
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# DesktopCU Client
# ---------------------------------------------------------------------------


def _normalize_modifiers(modifiers: str | Sequence[str] | None) -> str | None:
    if modifiers is None:
        return None
    if isinstance(modifiers, str):
        cleaned = modifiers.strip()
        return cleaned if cleaned else None
    joined = ",".join(str(m).strip() for m in modifiers if str(m).strip())
    return joined if joined else None


class DesktopCU:
    """Typed client for mac_desktop_cu wrapping all 10 subcommands (shell=False)."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        build_dir: str | Path | None = None,
        swift_source: str | Path | None = None,
        default_timeout_s: float = 60.0,
    ) -> None:
        self._binary_path = Path(binary_path) if binary_path is not None else None
        self._build_dir = build_dir
        self._swift_source = swift_source
        self.default_timeout_s = default_timeout_s

    @property
    def binary(self) -> Path:
        if self._binary_path is None:
            self._binary_path = ensure_binary(self._build_dir, self._swift_source)
        return self._binary_path

    def build_command(self, subcommand: str, args: Sequence[str] = ()) -> list[str]:
        return [str(self.binary), subcommand, *[str(a) for a in args]]

    def _run_json(
        self,
        subcommand: str,
        args: Sequence[str] = (),
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        cmd = self.build_command(subcommand, args)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout_s if timeout_s is not None else self.default_timeout_s,
            check=False,
        )
        parsed_out: dict[str, Any] = {}
        if proc.stdout.strip():
            try:
                loaded = json.loads(proc.stdout)
                if isinstance(loaded, dict):
                    parsed_out = loaded
            except json.JSONDecodeError:
                pass

        if proc.returncode != 0:
            err_payload: dict[str, Any] = {}
            err_msg = (proc.stderr or proc.stdout).strip() or f"Command {subcommand} failed with exit {proc.returncode}"
            if proc.stderr.strip():
                try:
                    loaded_err = json.loads(proc.stderr)
                    if isinstance(loaded_err, dict):
                        err_payload = loaded_err
                        err_msg = str(loaded_err.get("error", err_msg))
                except json.JSONDecodeError:
                    pass
            if proc.returncode == 3:
                raise PermissionDeniedError(
                    proc.returncode, err_msg, stderr=proc.stderr, stdout=proc.stdout, payload=err_payload or parsed_out
                )
            if proc.returncode == 4:
                raise FrontmostPidMismatchError(
                    proc.returncode, err_msg, stderr=proc.stderr, stdout=proc.stdout, payload=err_payload or parsed_out
                )
            if proc.returncode == 42:
                raise WatchdogTriggeredError(
                    proc.returncode, err_msg, stderr=proc.stderr, stdout=proc.stdout, payload=parsed_out or err_payload
                )
            raise DesktopCUError(
                proc.returncode, err_msg, stderr=proc.stderr, stdout=proc.stdout, payload=err_payload or parsed_out
            )

        if not parsed_out and proc.stdout.strip():
            raise DesktopCUError(
                1,
                f"Expected JSON object from {subcommand}, got non-object output",
                stderr=proc.stderr,
                stdout=proc.stdout,
            )
        return parsed_out

    def preflight(self, *, bundle_id: str | None = None, app: str | Path | None = None) -> dict[str, Any]:
        args: list[str] = []
        if bundle_id:
            args.extend(["--bundle-id", bundle_id])
        if app is not None:
            args.extend(["--app", str(app)])
        return self._run_json("preflight", args)

    def windows(
        self,
        *,
        bundle_id: str | None = None,
        pid: int | None = None,
        on_screen_only: bool = False,
    ) -> dict[str, Any]:
        args: list[str] = []
        if bundle_id:
            args.extend(["--bundle-id", bundle_id])
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        if on_screen_only:
            args.append("--on-screen-only")
        return self._run_json("windows", args)

    def snapshot(
        self,
        *,
        window_id: int,
        out: str | Path,
        ax_out: str | Path | None = None,
        annotated_out: str | Path | None = None,
        ax_depth: int = 6,
        max_nodes: int = 400,
    ) -> dict[str, Any]:
        args = [
            "--window-id",
            str(int(window_id)),
            "--out",
            str(out),
            "--ax-depth",
            str(int(ax_depth)),
            "--max-nodes",
            str(int(max_nodes)),
        ]
        if ax_out is not None:
            args.extend(["--ax-out", str(ax_out)])
        if annotated_out is not None:
            args.extend(["--annotated-out", str(annotated_out)])
        return self._run_json("snapshot", args)

    def click(
        self,
        x: float,
        y: float,
        *,
        double: bool = False,
        right: bool = False,
        modifiers: str | Sequence[str] | None = None,
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        if double and right:
            raise ValueError("Cannot specify both double=True and right=True")
        args = ["--x", f"{float(x):.3f}", "--y", f"{float(y):.3f}"]
        if double:
            args.append("--double")
        if right:
            args.append("--right")
        mod_str = _normalize_modifiers(modifiers)
        if mod_str:
            args.extend(["--modifiers", mod_str])
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("click", args)

    def move(self, x: float, y: float, *, expect_pid: int | None = None) -> dict[str, Any]:
        args = ["--x", f"{float(x):.3f}", "--y", f"{float(y):.3f}"]
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("move", args)

    def drag(
        self,
        from_xy: tuple[float, float],
        to_xy: tuple[float, float],
        *,
        duration_ms: int = 300,
        steps: int = 20,
        modifiers: str | Sequence[str] | None = None,
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        args = [
            "--from",
            f"{float(from_xy[0]):.3f},{float(from_xy[1]):.3f}",
            "--to",
            f"{float(to_xy[0]):.3f},{float(to_xy[1]):.3f}",
            "--duration-ms",
            str(int(duration_ms)),
            "--steps",
            str(int(steps)),
        ]
        mod_str = _normalize_modifiers(modifiers)
        if mod_str:
            args.extend(["--modifiers", mod_str])
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("drag", args)

    def scroll(
        self,
        x: float,
        y: float,
        dy: int,
        *,
        dx: int = 0,
        unit: str = "pixel",
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        if unit not in ("pixel", "line"):
            raise ValueError(f"Unsupported scroll unit: {unit!r}")
        args = [
            "--x",
            f"{float(x):.3f}",
            "--y",
            f"{float(y):.3f}",
            "--dy",
            str(int(dy)),
            "--dx",
            str(int(dx)),
            "--unit",
            unit,
        ]
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("scroll", args)

    def key(
        self,
        key_name: str,
        *,
        modifiers: str | Sequence[str] | None = None,
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        args = ["--key", str(key_name)]
        mod_str = _normalize_modifiers(modifiers)
        if mod_str:
            args.extend(["--modifiers", mod_str])
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("key", args)

    def type_text(
        self,
        text: str,
        *,
        delay_ms: int = 12,
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        args = ["--text", str(text), "--delay-ms", str(int(delay_ms))]
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("type", args)

    def menu(self, *, pid: int, path: str | None = None, list_items: bool = False) -> dict[str, Any]:
        args = ["--pid", str(int(pid))]
        if path and not list_items:
            args.extend(["--path", str(path)])
        else:
            args.append("--list")
        return self._run_json("menu", args)

    def open_with(
        self,
        *,
        file_path: str | Path,
        app: str | Path | None = None,
        reveal_finder: bool = False,
    ) -> dict[str, Any]:
        args = ["--file", str(file_path)]
        if app is not None:
            args.extend(["--app", str(app)])
        if reveal_finder:
            args.append("--reveal-finder")
        elif app is None:
            raise ValueError("open_with requires app=... unless reveal_finder=True")
        return self._run_json("open-with", args)

    def capture_audio(
        self,
        *,
        duration_s: float,
        out: str | Path,
        bundle_id: str | None = None,
        pid: int | None = None,
        sample_rate: int = 48000,
    ) -> dict[str, Any]:
        args = [
            "--duration-s",
            f"{float(duration_s):.3f}",
            "--out",
            str(out),
            "--sample-rate",
            str(int(sample_rate)),
        ]
        if bundle_id:
            args.extend(["--bundle-id", bundle_id])
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        return self._run_json("capture-audio", args, timeout_s=max(30.0, float(duration_s) + 20.0))

    def capture_hdr(self, *, window_id: int, out_dir: str | Path, count: int = 1) -> dict[str, Any]:
        """Fresh single-frame (or small N) FP16 extended-linear-sRGB capture for HDR/SDR colorimetry."""
        return self._run_json(
            "capture-hdr",
            ["--window-id", str(int(window_id)), "--out-dir", str(out_dir), "--count", str(int(count))],
            timeout_s=90.0,
        )

    def capture_burst(self, *, window_id: int, out_dir: str | Path, count: int = 120) -> dict[str, Any]:
        """Bounded 120 Hz ScreenCaptureKit motion burst (motionOnly=true; rejected by color comparators)."""
        return self._run_json(
            "capture-burst",
            ["--window-id", str(int(window_id)), "--out-dir", str(out_dir), "--count", str(int(count))],
            timeout_s=120.0,
        )

    def hover_dwell(
        self,
        x: float,
        y: float,
        *,
        duration_ms: int = 1100,
        expect_pid: int | None = None,
    ) -> dict[str, Any]:
        """Hold pointer stationary for >= 1000 ms so OS/framework tooltips actually open."""
        args = ["--x", f"{float(x):.3f}", "--y", f"{float(y):.3f}", "--duration-ms", str(int(duration_ms))]
        if expect_pid is not None:
            args.extend(["--expect-pid", str(int(expect_pid))])
        return self._run_json("hover-dwell", args, timeout_s=max(15.0, duration_ms / 1000.0 + 10.0))

    def display_modes(self) -> dict[str, Any]:
        """Snapshot online display modes and EDR headroom for hardware modeset monitoring."""
        return self._run_json("display-modes", [])

    def probe_media(self, file_path: str | Path) -> dict[str, Any]:
        """Verify native Apple ImageIO / AVFoundation decodability of an exported image or video."""
        return self._run_json("probe-media", ["--file", str(Path(file_path).expanduser().resolve())])

    def monitor_modesets(self, duration_s: float = 2.0, *, interval_s: float = 0.05) -> dict[str, Any]:
        """Poll online display modes over a window to detect unrequested refresh-rate blackouts."""
        baseline = self.display_modes().get("displays") or []
        sig = lambda ds: [(d.get("display_id"), d.get("width"), d.get("height"), d.get("refresh_rate_hz")) for d in ds]
        base_sig = sig(baseline)
        started = time.monotonic()
        changes: list[dict[str, Any]] = []
        samples = 1
        while (time.monotonic() - started) < duration_s:
            time.sleep(max(0.02, interval_s))
            cur = self.display_modes().get("displays") or []
            samples += 1
            cur_sig = sig(cur)
            if cur_sig != base_sig:
                changes.append({"elapsed_s": round(time.monotonic() - started, 3), "displays": cur})
                base_sig = cur_sig
        return {
            "samples": samples,
            "display_modeset_count": len(changes),
            "changes": changes,
            "passed": len(changes) == 0,
        }

    def build_watchdog_args(
        self,
        *,
        out: str | Path,
        process_prefix: str | None = None,
        pid: int | None = None,
        interval_ms: int = 1000,
        warn_rss_gb: float = 10.0,
        stop_rss_gb: float = 14.0,
        stop_swap_gb: float = 8.0,
        warn_swap_gb: float | None = None,
        sentinel_out: str | Path | None = None,
        max_seconds: float = 0.0,
        exit_on_warn: bool = False,
    ) -> list[str]:
        if not process_prefix and pid is None:
            raise ValueError("watchdog requires process_prefix and/or pid")
        args = [
            "--interval-ms",
            str(int(interval_ms)),
            "--warn-rss-gb",
            f"{float(warn_rss_gb):.3f}",
            "--stop-rss-gb",
            f"{float(stop_rss_gb):.3f}",
            "--stop-swap-gb",
            f"{float(stop_swap_gb):.3f}",
            "--out",
            str(out),
            "--max-seconds",
            f"{float(max_seconds):.3f}",
        ]
        if process_prefix:
            args.extend(["--process-prefix", str(process_prefix)])
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        if warn_swap_gb is not None:
            args.extend(["--warn-swap-gb", f"{float(warn_swap_gb):.3f}"])
        if sentinel_out is not None:
            args.extend(["--sentinel-out", str(sentinel_out)])
        if exit_on_warn:
            args.append("--exit-on-warn")
        return args

    def run_watchdog(
        self,
        *,
        out: str | Path,
        process_prefix: str | None = None,
        pid: int | None = None,
        interval_ms: int = 1000,
        warn_rss_gb: float = 10.0,
        stop_rss_gb: float = 14.0,
        stop_swap_gb: float = 8.0,
        warn_swap_gb: float | None = None,
        sentinel_out: str | Path | None = None,
        max_seconds: float = 5.0,
        exit_on_warn: bool = False,
    ) -> dict[str, Any]:
        args = self.build_watchdog_args(
            out=out,
            process_prefix=process_prefix,
            pid=pid,
            interval_ms=interval_ms,
            warn_rss_gb=warn_rss_gb,
            stop_rss_gb=stop_rss_gb,
            stop_swap_gb=stop_swap_gb,
            warn_swap_gb=warn_swap_gb,
            sentinel_out=sentinel_out,
            max_seconds=max_seconds,
            exit_on_warn=exit_on_warn,
        )
        timeout = max(30.0, float(max_seconds) + 15.0) if max_seconds > 0 else None
        return self._run_json("watchdog", args, timeout_s=timeout)

    def start_watchdog(
        self,
        *,
        out: str | Path,
        process_prefix: str | None = None,
        pid: int | None = None,
        interval_ms: int = 1000,
        warn_rss_gb: float = 10.0,
        stop_rss_gb: float = 14.0,
        stop_swap_gb: float = 8.0,
        warn_swap_gb: float | None = None,
        sentinel_out: str | Path | None = None,
        max_seconds: float = 0.0,
        exit_on_warn: bool = False,
    ) -> subprocess.Popen[str]:
        args = self.build_watchdog_args(
            out=out,
            process_prefix=process_prefix,
            pid=pid,
            interval_ms=interval_ms,
            warn_rss_gb=warn_rss_gb,
            stop_rss_gb=stop_rss_gb,
            stop_swap_gb=stop_swap_gb,
            warn_swap_gb=warn_swap_gb,
            sentinel_out=sentinel_out,
            max_seconds=max_seconds,
            exit_on_warn=exit_on_warn,
        )
        cmd = self.build_command("watchdog", args)
        return subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
        )

    def harvest_crashes(
        self,
        *,
        since: str,
        process_prefix: str,
        pids: Iterable[int] | None = None,
        out: str | Path | None = None,
    ) -> dict[str, Any]:
        args = ["--since", str(since), "--process-prefix", str(process_prefix)]
        if pids is not None:
            pid_list = [str(int(p)) for p in pids]
            if pid_list:
                args.extend(["--pids", ",".join(pid_list)])
        if out is not None:
            args.extend(["--out", str(out)])
        return self._run_json("harvest-crashes", args, timeout_s=90.0)

    @staticmethod
    def diff_ax_trees(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
        return diff_ax_trees(before, after)

    @staticmethod
    def track_handoff(
        before_windows: list[dict[str, Any]] | dict[str, Any],
        after_windows: list[dict[str, Any]] | dict[str, Any],
        *,
        expected_bundle_prefix: str | None = None,
    ) -> dict[str, Any]:
        return track_handoff(before_windows, after_windows, expected_bundle_prefix=expected_bundle_prefix)

    @staticmethod
    def check_watchdog_sentinel(sentinel_path: str | Path) -> dict[str, Any]:
        return check_watchdog_sentinel(sentinel_path)


# ---------------------------------------------------------------------------
# macOS Handoff Tracking & Sentinel Inspection
# ---------------------------------------------------------------------------


def _extract_window_list(obj: list[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(obj, list):
        return [w for w in obj if isinstance(w, dict)]
    if isinstance(obj, dict) and isinstance(obj.get("windows"), list):
        return [w for w in obj["windows"] if isinstance(w, dict)]
    return []


def track_handoff(
    before_windows: list[dict[str, Any]] | dict[str, Any],
    after_windows: list[dict[str, Any]] | dict[str, Any],
    *,
    expected_bundle_prefix: str | None = None,
) -> dict[str, Any]:
    """Detect launcher-to-main-app PID/executable handoffs and bundle mismatches."""
    b_list = _extract_window_list(before_windows)
    a_list = _extract_window_list(after_windows)

    b_pids = {int(w["pid"]) for w in b_list if "pid" in w}
    a_pids = {int(w["pid"]) for w in a_list if "pid" in w}
    b_execs = {str(w.get("executable_path", "")) for w in b_list if w.get("executable_path")}
    a_execs = {str(w.get("executable_path", "")) for w in a_list if w.get("executable_path")}
    b_wids = {int(w["window_id"]) for w in b_list if "window_id" in w}
    a_wids = {int(w["window_id"]) for w in a_list if "window_id" in w}

    new_pids = sorted(a_pids - b_pids)
    exited_pids = sorted(b_pids - a_pids)
    new_execs = sorted(a_execs - b_execs)
    exited_execs = sorted(b_execs - a_execs)

    handoff_detected = bool(
        (b_pids and a_pids and new_pids and (exited_pids or new_execs))
        or (b_execs and a_execs and new_execs)
    )

    mismatched_bundles: list[dict[str, Any]] = []
    if expected_bundle_prefix:
        prefix = expected_bundle_prefix.lower()
        for w in a_list:
            bid = str(w.get("bundle_id", ""))
            if bid and not bid.lower().startswith(prefix):
                mismatched_bundles.append(
                    {
                        "window_id": w.get("window_id"),
                        "pid": w.get("pid"),
                        "bundle_id": bid,
                        "executable_path": w.get("executable_path", ""),
                    }
                )

    def _window_area(w: dict[str, Any]) -> float:
        b = w.get("bounds") or {}
        return float(b.get("w", 0.0)) * float(b.get("h", 0.0))

    onscreen = [w for w in a_list if w.get("is_onscreen", True) and int(w.get("layer", 0)) == 0]
    pool = onscreen or a_list
    primary = max(pool, key=_window_area) if pool else None

    return {
        "handoff_detected": handoff_detected,
        "previous_pids": sorted(b_pids),
        "current_pids": sorted(a_pids),
        "new_pids": new_pids,
        "exited_pids": exited_pids,
        "previous_executables": sorted(b_execs),
        "current_executables": sorted(a_execs),
        "new_executables": new_execs,
        "exited_executables": exited_execs,
        "new_window_ids": sorted(a_wids - b_wids),
        "closed_window_ids": sorted(b_wids - a_wids),
        "bundle_mismatch": bool(mismatched_bundles),
        "mismatched_bundles": mismatched_bundles,
        "primary_window": primary,
    }


def check_watchdog_sentinel(sentinel_path: str | Path) -> dict[str, Any]:
    """Read a watchdog sentinel file safely without raising if absent or mid-write."""
    path = Path(sentinel_path)
    if not path.is_file():
        return {
            "exists": False,
            "state": "ok",
            "triggered": False,
            "should_pause": False,
            "should_stop": False,
            "reasons": [],
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Sentinel JSON is not an object")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {
            "exists": True,
            "state": "unknown",
            "triggered": False,
            "should_pause": True,
            "should_stop": False,
            "reasons": [f"Unreadable sentinel file: {exc}"],
        }
    state = str(data.get("state", "ok"))
    return {
        "exists": True,
        "state": state,
        "triggered": bool(data.get("triggered", state == "stop")),
        "should_pause": bool(data.get("should_pause", state in ("warn", "stop"))),
        "should_stop": bool(data.get("should_stop", state == "stop")),
        "reasons": list(data.get("reasons", [])),
        "raw": data,
    }


# ---------------------------------------------------------------------------
# Optional CLI Entrypoint
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="desktop_cu.py", description="macOS real-user desktop CU helper CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_bin = sub.add_parser("ensure-binary", help="Compile/cache mac_desktop_cu and print its path")
    p_bin.add_argument("--build-dir", default=None)

    p_pre = sub.add_parser("preflight", help="Run read-only preflight via mac_desktop_cu")
    p_pre.add_argument("--build-dir", default=None)
    p_pre.add_argument("--bundle-id", default=None)
    p_pre.add_argument("--app", default=None)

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

    p_ver = sub.add_parser("verify-ledger", help="Verify append-only JSONL ledger integrity")
    p_ver.add_argument("ledger")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(argv)
    if args.cmd == "ensure-binary":
        binary = ensure_binary(args.build_dir)
        print(json.dumps({"binary": str(binary)}, indent=2))
        return 0
    if args.cmd == "preflight":
        cu = DesktopCU(build_dir=args.build_dir)
        print(json.dumps(cu.preflight(bundle_id=args.bundle_id, app=args.app), indent=2, sort_keys=True))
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
