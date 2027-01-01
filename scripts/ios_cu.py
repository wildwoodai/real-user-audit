#!/usr/bin/env python3
"""Stdlib-only Python 3.11+ iOS / iPadOS Simulator real-user touch audit driver.

Enforces:
- Explicit canonical UUID Simulator UDIDs (refuses fragile "booted" alias)
- Per-UDID exclusive flock mutex (~/.cache/real-user-audit/locks/ios-sim-<UDID>.lock)
- Zero-target-code-modification XCUITest Touch Bridge compiled lazily into ~/.cache/real-user-audit/ios-driver-build
- App-container export file inspection via `xcrun simctl get_app_container` + export_oracles
- Graceful SIGINT H.264 `recordVideo` finalization and `.ips`/Jetsam/simulator log crash harvesting
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import http.server
import json
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Sequence

from audit_core import DEFAULT_CACHE_ROOT, sha256_file
from export_oracles import diff_directory_snapshots, snapshot_directory

UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
DEFAULT_IOS_BRIDGE_DIR = Path(__file__).resolve().parent / "ios_touch_bridge"
DEFAULT_IOS_DERIVED_DATA = DEFAULT_CACHE_ROOT / "ios-driver-build"
DEFAULT_IOS_LOCK_DIR = DEFAULT_CACHE_ROOT / "locks"


class IosCUError(RuntimeError):
    """Structured error raised by the iOS Simulator touch audit driver."""


class IosLockError(IosCUError):
    """Raised when an explicit Simulator UDID lock is already held."""


def validate_udid(udid: str) -> str:
    """Enforce explicit canonical UUID Simulator UDIDs (never accept 'booted')."""
    if not isinstance(udid, str) or not udid.strip():
        raise ValueError("iOS Simulator UDID is required (explicit UUID; never pass 'booted').")
    trimmed = udid.strip()
    if trimmed.lower() == "booted":
        raise ValueError("Refusing fragile 'booted' alias: always pass an explicit Simulator UDID.")
    if not UUID_RE.match(trimmed):
        raise ValueError(f"Invalid iOS Simulator UDID {trimmed!r}: expected canonical UUID format.")
    return trimmed.upper()


def infer_device_metrics(device_type_id: str = "", name: str = "") -> dict[str, Any]:
    hay = f"{device_type_id} {name}".lower()
    if "ipad-pro-13" in hay or "ipad pro 13" in hay:
        return {"scale": 2, "scale_label": "@2x", "logical_size": {"w": 1032, "h": 1376}, "color_space": "display-p3", "safe_area": {"top": 24, "bottom": 20}}
    if "ipad-mini" in hay or "ipad mini" in hay:
        return {"scale": 2, "scale_label": "@2x", "logical_size": {"w": 744, "h": 1133}, "color_space": "display-p3", "safe_area": {"top": 24, "bottom": 20}}
    if "ipad" in hay:
        return {"scale": 2, "scale_label": "@2x", "logical_size": {"w": 820, "h": 1180}, "color_space": "display-p3", "safe_area": {"top": 24, "bottom": 20}}
    if "iphone-se" in hay or "iphone se" in hay:
        return {"scale": 2, "scale_label": "@2x", "logical_size": {"w": 375, "h": 667}, "color_space": "display-p3", "safe_area": {"top": 20, "bottom": 0}}
    if "pro-max" in hay or "pro max" in hay or "plus" in hay:
        return {"scale": 3, "scale_label": "@3x", "logical_size": {"w": 440, "h": 956}, "color_space": "display-p3", "safe_area": {"top": 62, "bottom": 34}}
    return {"scale": 3, "scale_label": "@3x", "logical_size": {"w": 402, "h": 874}, "color_space": "display-p3", "safe_area": {"top": 62, "bottom": 34}}


class IosSimulatorLock:
    """Exclusive per-UDID flock context manager so concurrent runs never collide on the same simulator."""

    def __init__(
        self,
        udid: str,
        *,
        lock_dir: str | Path | None = None,
        timeout_s: float = 0.0,
        purpose: str = "real-user-audit-ios",
    ) -> None:
        self.udid = validate_udid(udid)
        base = Path(lock_dir).expanduser() if lock_dir is not None else DEFAULT_IOS_LOCK_DIR
        self.lock_path = base / f"ios-sim-{self.udid}.lock"
        self.timeout_s = max(0.0, float(timeout_s))
        self.purpose = purpose
        self._fd: int | None = None

    def acquire(self) -> "IosSimulatorLock":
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
                    os.close(fd)
                    raise IosLockError(f"Simulator lock already held for UDID {self.udid} at {self.lock_path}")
                time.sleep(0.05)
        self._fd = fd
        meta = {
            "pid": os.getpid(),
            "udid": self.udid,
            "purpose": self.purpose,
            "hostname": socket.gethostname(),
            "acquired_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, (json.dumps(meta, sort_keys=True) + "\n").encode("utf-8"))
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

    def __enter__(self) -> "IosSimulatorLock":
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _find_xctestrun(derived_data: Path) -> Path | None:
    products = derived_data / "Build" / "Products"
    if not products.is_dir():
        return None
    matches = sorted(products.glob("*.xctestrun"), key=lambda p: p.stat().st_mtime, reverse=True)
    return matches[0] if matches else None


def _bridge_source_stamp(bridge_dir: Path) -> str:
    h = hashlib.sha256()
    for rel in (
        "RealUserAuditHost/AppDelegate.swift",
        "RealUserAuditHost/Info.plist",
        "RealUserAuditUITests/RealUserAuditTouchBridgeTests.swift",
        "RealUserAuditUITests/Info.plist",
        "RealUserAuditTouchRunner.xcodeproj/project.pbxproj",
    ):
        p = bridge_dir / rel
        if p.is_file():
            h.update(rel.encode("utf-8"))
            h.update(sha256_file(p).encode("utf-8"))
    return h.hexdigest()


def ensure_touch_bridge_built(
    *,
    bridge_dir: str | Path | None = None,
    derived_data_dir: str | Path | None = None,
    timeout_s: float = 180.0,
) -> Path:
    """Compile the skill-owned XCUITest Touch Bridge once into cache with SHA-256 stamp caching."""
    src_dir = Path(bridge_dir).resolve() if bridge_dir is not None else DEFAULT_IOS_BRIDGE_DIR
    proj = src_dir / "RealUserAuditTouchRunner.xcodeproj"
    if not proj.is_dir():
        raise FileNotFoundError(f"Missing iOS touch bridge Xcode project: {proj}")

    out_dir = Path(derived_data_dir).expanduser().resolve() if derived_data_dir is not None else DEFAULT_IOS_DERIVED_DATA
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp_file = out_dir / ".bridge.sha256"
    expected_stamp = _bridge_source_stamp(src_dir)

    existing = _find_xctestrun(out_dir)
    if existing and stamp_file.is_file() and stamp_file.read_text(encoding="utf-8").strip() == expected_stamp:
        return existing

    cmd = [
        "xcodebuild",
        "build-for-testing",
        "-project",
        str(proj),
        "-scheme",
        "RealUserAuditTouchRunner",
        "-destination",
        "generic/platform=iOS Simulator",
        "-derivedDataPath",
        str(out_dir),
        "ONLY_ACTIVE_ARCH=YES",
        "CODE_SIGNING_ALLOWED=NO",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=timeout_s, check=False)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "")[-2000:]
        raise IosCUError(f"xcodebuild build-for-testing failed (exit={proc.returncode}): {tail}")

    built = _find_xctestrun(out_dir)
    if not built:
        raise IosCUError(f"xcodebuild succeeded but no .xctestrun found under {out_dir}")
    stamp_file.write_text(expected_stamp + "\n", encoding="utf-8")
    return built


def ios_preflight(*, derived_data_dir: str | Path | None = None) -> dict[str, Any]:
    """Read-only iOS Simulator toolchain preflight (boots zero simulators)."""
    if sys.platform != "darwin":
        return {
            "command": "preflight",
            "platform": "ios",
            "ready": False,
            "errors": [f"iOS Simulator auditing requires macOS; host is {sys.platform}"],
        }

    errors: list[str] = []
    warnings: list[str] = []
    xcode_ver = None
    xc_proc = subprocess.run(["xcodebuild", "-version"], capture_output=True, text=True, shell=False, timeout=15, check=False)
    if xc_proc.returncode == 0:
        xcode_ver = xc_proc.stdout.strip()
    else:
        errors.append(f"xcodebuild -version failed: {(xc_proc.stderr or xc_proc.stdout).strip()}")

    simulators: list[dict[str, Any]] = []
    sim_proc = subprocess.run(
        ["xcrun", "simctl", "list", "devices", "available", "-j"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=20,
        check=False,
    )
    if sim_proc.returncode == 0 and sim_proc.stdout.strip():
        try:
            data = json.loads(sim_proc.stdout)
            for runtime_key, dev_list in (data.get("devices") or {}).items():
                if "ios" not in runtime_key.lower() or not isinstance(dev_list, list):
                    continue
                for d in dev_list:
                    if not isinstance(d, dict) or d.get("isAvailable") is False or not d.get("udid"):
                        continue
                    simulators.append(
                        {
                            "udid": str(d["udid"]).upper(),
                            "name": str(d.get("name", "")),
                            "state": str(d.get("state", "Unknown")),
                            "runtime": runtime_key,
                            "metrics": infer_device_metrics(str(d.get("deviceTypeIdentifier", "")), str(d.get("name", ""))),
                        }
                    )
        except json.JSONDecodeError as exc:
            errors.append(f"Failed to parse simctl device list: {exc}")
    else:
        errors.append(f"xcrun simctl failed: {(sim_proc.stderr or sim_proc.stdout).strip()}")

    booted_count = sum(1 for s in simulators if s["state"].lower() == "booted")
    if booted_count > 1:
        warnings.append(f"{booted_count} simulators are booted; explicit UDID is strictly enforced.")
    if not simulators and not errors:
        errors.append("No available iOS Simulators found.")

    dd = Path(derived_data_dir).expanduser().resolve() if derived_data_dir is not None else DEFAULT_IOS_DERIVED_DATA
    cached_run = _find_xctestrun(dd)
    return {
        "command": "preflight",
        "platform": "ios",
        "ready": not errors,
        "xcode_version": xcode_ver,
        "sips_available": bool(shutil.which("sips")),
        "explicit_udid_enforced": True,
        "available_simulator_count": len(simulators),
        "booted_simulator_count": booted_count,
        "simulators": simulators[:12],
        "touch_bridge_project_present": (DEFAULT_IOS_BRIDGE_DIR / "RealUserAuditTouchRunner.xcodeproj").is_dir(),
        "touch_bridge_cached_xctestrun": str(cached_run) if cached_run else None,
        "warnings": warnings,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Stateful iOS Touch Audit Session (simctl + Loopback XCUITest Bridge)
# ---------------------------------------------------------------------------


class IosCU:
    """Explicit-UDID iOS/iPadOS Simulator real-user touch auditor."""

    def __init__(
        self,
        udid: str,
        *,
        bundle_id: str = "com.apple.mobilesafari",
        bridge_dir: str | Path | None = None,
        derived_data_dir: str | Path | None = None,
    ) -> None:
        self.udid = validate_udid(udid)
        self.bundle_id = bundle_id
        self.bridge_dir = Path(bridge_dir) if bridge_dir is not None else DEFAULT_IOS_BRIDGE_DIR
        self.derived_data_dir = Path(derived_data_dir) if derived_data_dir is not None else DEFAULT_IOS_DERIVED_DATA

        self._token = secrets.token_hex(24)
        self._server: http.server.ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._bridge_proc: subprocess.Popen[str] | None = None
        self._port: int | None = None
        self._connected = threading.Event()
        self._closed = False
        self._cmd_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._inflight: dict[str, tuple[threading.Event, dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self._video_proc: subprocess.Popen[str] | None = None

    def _run_simctl(self, args: Sequence[str], *, timeout_s: float = 60.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["xcrun", "simctl", *[str(a) for a in args]],
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout_s,
            check=False,
        )

    def boot(self, *, wait_bootstatus: bool = True) -> dict[str, Any]:
        r = self._run_simctl(["boot", self.udid])
        already = r.returncode != 0 and "already booted" in (r.stderr or "").lower()
        if r.returncode != 0 and not already:
            raise IosCUError(f"simctl boot failed for {self.udid}: {(r.stderr or r.stdout).strip()}")
        if wait_bootstatus:
            bs = self._run_simctl(["bootstatus", self.udid, "-b"], timeout_s=120.0)
            if bs.returncode != 0:
                raise IosCUError(f"simctl bootstatus failed: {(bs.stderr or bs.stdout).strip()}")
        return {"ok": True, "udid": self.udid, "already_booted": already}

    def shutdown(self) -> dict[str, Any]:
        r = self._run_simctl(["shutdown", self.udid])
        already = r.returncode != 0 and "shutdown" in (r.stderr or "").lower()
        if r.returncode != 0 and not already:
            raise IosCUError(f"simctl shutdown failed: {(r.stderr or r.stdout).strip()}")
        return {"ok": True, "udid": self.udid, "already_shutdown": already}

    def install(self, app_path: str | Path) -> dict[str, Any]:
        resolved = Path(app_path).expanduser().resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"iOS Simulator .app not found: {resolved}")
        r = self._run_simctl(["install", self.udid, str(resolved)], timeout_s=120.0)
        if r.returncode != 0:
            raise IosCUError(f"simctl install failed: {(r.stderr or r.stdout).strip()}")
        return {"ok": True, "udid": self.udid, "app_path": str(resolved)}

    def launch(self, bundle_id: str | None = None, *, terminate_running: bool = False, args: Sequence[str] = ()) -> dict[str, Any]:
        bid = bundle_id or self.bundle_id
        cmd = ["launch"]
        if terminate_running:
            cmd.append("--terminate-running-process")
        cmd.extend([self.udid, bid, *args])
        r = self._run_simctl(cmd)
        if r.returncode != 0:
            raise IosCUError(f"simctl launch failed for {bid}: {(r.stderr or r.stdout).strip()}")
        m = re.search(r":\s*(\d+)\s*$", r.stdout or "")
        return {"ok": True, "udid": self.udid, "bundle_id": bid, "pid": int(m.group(1)) if m else None}

    def terminate(self, bundle_id: str | None = None) -> dict[str, Any]:
        bid = bundle_id or self.bundle_id
        r = self._run_simctl(["terminate", self.udid, bid])
        not_running = r.returncode != 0 and "not running" in (r.stderr or "").lower()
        if r.returncode != 0 and not not_running:
            raise IosCUError(f"simctl terminate failed for {bid}: {(r.stderr or r.stdout).strip()}")
        return {"ok": True, "udid": self.udid, "bundle_id": bid, "already_stopped": not_running}

    def open_url(self, url: str) -> dict[str, Any]:
        r = self._run_simctl(["openurl", self.udid, str(url)])
        if r.returncode != 0:
            raise IosCUError(f"simctl openurl failed: {(r.stderr or r.stdout).strip()}")
        return {"ok": True, "udid": self.udid, "url": url}

    def configure_ui(
        self,
        *,
        appearance: str | None = None,
        content_size: str | None = None,
        increase_contrast: bool | None = None,
    ) -> dict[str, Any]:
        applied: list[dict[str, str]] = []
        if appearance is not None:
            val = appearance.lower()
            if val not in ("light", "dark"):
                raise ValueError(f"appearance must be 'light' or 'dark'; got {appearance!r}")
            r = self._run_simctl(["ui", self.udid, "appearance", val])
            if r.returncode != 0:
                raise IosCUError(f"simctl ui appearance failed: {(r.stderr or r.stdout).strip()}")
            applied.append({"trait": "appearance", "value": val})
        if content_size is not None:
            r = self._run_simctl(["ui", self.udid, "content_size", str(content_size)])
            if r.returncode != 0:
                raise IosCUError(f"simctl ui content_size failed: {(r.stderr or r.stdout).strip()}")
            applied.append({"trait": "content_size", "value": str(content_size)})
        if increase_contrast is not None:
            val = "enabled" if increase_contrast else "disabled"
            r = self._run_simctl(["ui", self.udid, "increase_contrast", val])
            if r.returncode != 0:
                raise IosCUError(f"simctl ui increase_contrast failed: {(r.stderr or r.stdout).strip()}")
            applied.append({"trait": "increase_contrast", "value": val})
        return {"ok": True, "udid": self.udid, "applied": applied}

    def screenshot(self, out_path: str | Path, *, convert_to_srgb: bool = False) -> dict[str, Any]:
        out = Path(out_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        r = self._run_simctl(["io", self.udid, "screenshot", "--type=png", str(out)])
        if r.returncode != 0:
            raise IosCUError(f"simctl screenshot failed: {(r.stderr or r.stdout).strip()}")
        srgb_path: str | None = None
        if convert_to_srgb and shutil.which("sips"):
            srgb_out = out.with_suffix(".srgb.png")
            sr = subprocess.run(
                ["sips", "-m", "/System/Library/ColorSync/Profiles/sRGB Profile.icc", str(out), "--out", str(srgb_out)],
                capture_output=True,
                text=True,
                shell=False,
                timeout=15,
                check=False,
            )
            if sr.returncode == 0 and srgb_out.is_file():
                srgb_path = str(srgb_out)
        return {
            "ok": True,
            "udid": self.udid,
            "path": str(out),
            "sha256": sha256_file(out),
            "srgb_path": srgb_path,
            "color_space": "display-p3",
        }

    def start_video_recording(self, out_path: str | Path, *, codec: str = "h264", start_timeout_s: float = 15.0) -> dict[str, Any]:
        if codec not in ("h264", "hevc"):
            raise ValueError("codec must be 'h264' or 'hevc'")
        out = Path(out_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            ["xcrun", "simctl", "io", self.udid, "recordVideo", f"--codec={codec}", "--force", str(out)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
        )
        deadline = time.monotonic() + start_timeout_s
        buf = ""
        assert proc.stderr is not None
        while time.monotonic() < deadline:
            line = proc.stderr.readline()
            if line:
                buf += line
                if "recording started" in buf.lower():
                    self._video_proc = proc
                    return {"ok": True, "udid": self.udid, "video_path": str(out), "codec": codec, "vfr": True}
            if proc.poll() is not None:
                raise IosCUError(f"recordVideo exited early (code={proc.returncode}): {buf.strip()}")
            time.sleep(0.05)
        proc.send_signal(signal.SIGINT)
        raise IosCUError(f"Timed out waiting for 'Recording started': {buf.strip()}")

    def stop_video_recording(self) -> dict[str, Any]:
        proc = self._video_proc
        self._video_proc = None
        if proc is None:
            return {"ok": True, "stopped": False}
        # Always send SIGINT (never SIGKILL) so H.264 moov atom finalizes cleanly
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=15.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5.0)
        finally:
            for pipe in (proc.stdout, proc.stderr, proc.stdin):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
        return {"ok": True, "stopped": True, "returncode": proc.returncode}

    # --- App Container File-Export Verification ---

    def get_app_data_container(self, bundle_id: str | None = None) -> Path:
        bid = bundle_id or self.bundle_id
        r = self._run_simctl(["get_app_container", self.udid, bid, "data"])
        if r.returncode != 0 or not r.stdout.strip():
            raise IosCUError(f"simctl get_app_container failed for {bid}: {(r.stderr or r.stdout).strip()}")
        return Path(r.stdout.strip())

    def snapshot_app_exports(self, bundle_id: str | None = None, *, subdirs: Sequence[str] = ("Documents", "tmp")) -> dict[str, dict[str, Any]]:
        container = self.get_app_data_container(bundle_id)
        combined: dict[str, dict[str, Any]] = {}
        for sub in subdirs:
            d = container / sub
            if d.is_dir():
                for rel, meta in snapshot_directory(d, recursive=True).items():
                    combined[f"{sub}/{rel}"] = meta
        return combined

    def detect_exported_files(
        self,
        before_snapshot: dict[str, dict[str, Any]],
        bundle_id: str | None = None,
        *,
        subdirs: Sequence[str] = ("Documents", "tmp"),
    ) -> dict[str, Any]:
        after_snapshot = self.snapshot_app_exports(bundle_id, subdirs=subdirs)
        return diff_directory_snapshots(before_snapshot, after_snapshot)

    def harvest_crashes(self, *, since_epoch_s: float, process_prefix: str = "") -> dict[str, Any]:
        dirs = [Path.home() / "Library" / "Logs" / "DiagnosticReports", Path("/Library/Logs/DiagnosticReports")]
        reports: list[dict[str, Any]] = []
        prefix_low = process_prefix.strip().lower()
        for d in dirs:
            if not d.is_dir():
                continue
            try:
                for p in d.iterdir():
                    if p.suffix.lower() not in (".ips", ".crash"):
                        continue
                    st = p.stat()
                    if st.st_mtime < since_epoch_s:
                        continue
                    name_low = p.name.lower()
                    is_jetsam = "jetsam" in name_low
                    if prefix_low and not (is_jetsam or prefix_low in name_low):
                        continue
                    reports.append(
                        {
                            "filename": p.name,
                            "path": str(p),
                            "is_jetsam": is_jetsam,
                            "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                            "sha256": sha256_file(p),
                            "diagnosis_basis": "System record",
                        }
                    )
            except OSError:
                continue
        return {
            "udid": self.udid,
            "has_crash_or_jetsam": bool(reports),
            "report_count": len(reports),
            "reports": reports,
        }

    # --- Loopback XCUITest Touch Bridge ---

    def _start_http_server(self) -> int:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.headers.get("X-RUA-Token") != parent._token:
                    self.send_response(403)
                    self.end_headers()
                    return
                if self.path != "/poll":
                    self.send_response(404)
                    self.end_headers()
                    return
                parent._connected.set()
                if parent._closed:
                    self.send_response(410)
                    self.end_headers()
                    return
                try:
                    cmd = parent._cmd_queue.get(timeout=10.0)
                    body = json.dumps(cmd).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except queue.Empty:
                    self.send_response(204)
                    self.end_headers()

            def do_POST(self) -> None:
                if self.headers.get("X-RUA-Token") != parent._token:
                    self.send_response(403)
                    self.end_headers()
                    return
                if self.path != "/result":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError:
                    payload = {}
                cmd_id = str(payload.get("id") or "")
                with parent._lock:
                    waiter = parent._inflight.pop(cmd_id, None)
                if waiter:
                    evt, box = waiter
                    box.update(payload)
                    evt.set()
                self.send_response(200)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server = srv
        self._port = int(srv.server_address[1])
        self._server_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._server_thread.start()
        return self._port

    def start_bridge(self, *, connect_timeout_s: float = 45.0) -> dict[str, Any]:
        if self._bridge_proc is not None and self._bridge_proc.poll() is None:
            return self.bridge_cmd("ping", {"bundleId": self.bundle_id})
        self._closed = False
        self._connected.clear()
        xctestrun = ensure_touch_bridge_built(bridge_dir=self.bridge_dir, derived_data_dir=self.derived_data_dir)
        port = self._start_http_server()

        env = dict(os.environ)
        env["TEST_RUNNER_RUA_BRIDGE_URL"] = f"http://127.0.0.1:{port}"
        env["TEST_RUNNER_RUA_BRIDGE_TOKEN"] = self._token
        env["TEST_RUNNER_RUA_TARGET_BUNDLE_ID"] = self.bundle_id

        self._bridge_proc = subprocess.Popen(
            [
                "xcodebuild",
                "test-without-building",
                "-xctestrun",
                str(xctestrun),
                "-destination",
                f"id={self.udid}",
                "-only-testing:RealUserAuditUITests/RealUserAuditTouchBridgeTests/testRealUserAuditTouchBridge",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
        )
        if not self._connected.wait(timeout=connect_timeout_s):
            self.stop_bridge()
            raise IosCUError(f"iOS XCUITest Touch Bridge did not connect within {connect_timeout_s}s for UDID {self.udid}")
        return self.bridge_cmd("ping", {"bundleId": self.bundle_id})

    def stop_bridge(self) -> None:
        self._closed = True
        proc = self._bridge_proc
        self._bridge_proc = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    self.bridge_cmd("shutdown", {}, timeout_s=4.0)
                except Exception:
                    pass
                try:
                    proc.wait(timeout=4.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            for pipe in (proc.stdout, proc.stderr, proc.stdin):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None

    def __enter__(self) -> "IosCU":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop_video_recording()
        self.stop_bridge()

    def bridge_cmd(self, action: str, params: dict[str, Any] | None = None, *, timeout_s: float = 30.0) -> dict[str, Any]:
        if self._server is None:
            raise IosCUError("Touch bridge not started; call start_bridge() first.")
        cmd_id = secrets.token_hex(8)
        evt = threading.Event()
        box: dict[str, Any] = {}
        with self._lock:
            self._inflight[cmd_id] = (evt, box)
        payload = {"id": cmd_id, "action": action, "params": {"bundleId": self.bundle_id, **(params or {})}}
        self._cmd_queue.put(payload)
        if not evt.wait(timeout=timeout_s):
            with self._lock:
                self._inflight.pop(cmd_id, None)
            raise IosCUError(f"iOS touch bridge command {action!r} timed out after {timeout_s}s")
        if not box.get("ok"):
            raise IosCUError(f"iOS touch bridge command {action!r} failed: {box.get('error', 'unknown error')}")
        return dict(box.get("result") or {})

    # Ergonomic real-touch methods
    def snapshot_ax(self, *, max_nodes: int = 250, out_json: str | Path | None = None) -> dict[str, Any]:
        res = self.bridge_cmd("snapshot_ax", {"maxNodes": int(max_nodes)})
        if out_json is not None:
            p = Path(out_json).expanduser().resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return res

    def tap(self, *, identifier: str | None = None, label: str | None = None, x: float | None = None, y: float | None = None, normalized: bool | None = None) -> dict[str, Any]:
        p: dict[str, Any] = {}
        if identifier: p["identifier"] = identifier
        if label: p["label"] = label
        if x is not None and y is not None:
            p["x"], p["y"] = float(x), float(y)
        if normalized is not None: p["normalized"] = bool(normalized)
        return self.bridge_cmd("tap", p)

    def double_tap(self, **kwargs: Any) -> dict[str, Any]:
        return self.bridge_cmd("double_tap", kwargs)

    def long_press(self, *, duration: float = 0.8, **kwargs: Any) -> dict[str, Any]:
        return self.bridge_cmd("long_press", {"duration": float(duration), **kwargs})

    def rapid_tap(self, *, count: int = 3, interval_ms: float = 90.0, **kwargs: Any) -> dict[str, Any]:
        return self.bridge_cmd("rapid_tap", {"count": int(count), "intervalMs": float(interval_ms), **kwargs})

    def swipe(self, *, direction: str | None = None, from_xy: tuple[float, float] | None = None, to_xy: tuple[float, float] | None = None, normalized: bool | None = None) -> dict[str, Any]:
        p: dict[str, Any] = {}
        if direction: p["direction"] = direction
        if from_xy and to_xy:
            p["fromX"], p["fromY"] = float(from_xy[0]), float(from_xy[1])
            p["toX"], p["toY"] = float(to_xy[0]), float(to_xy[1])
        if normalized is not None: p["normalized"] = bool(normalized)
        return self.bridge_cmd("swipe", p)

    def adjust_slider(self, *, position: float, identifier: str | None = None, label: str | None = None) -> dict[str, Any]:
        p: dict[str, Any] = {"position": float(position)}
        if identifier: p["identifier"] = identifier
        if label: p["label"] = label
        return self.bridge_cmd("adjust_slider", p)

    def pinch(self, *, scale: float = 1.6, velocity: float = 1.5, identifier: str | None = None, label: str | None = None) -> dict[str, Any]:
        p: dict[str, Any] = {"scale": float(scale), "velocity": float(velocity)}
        if identifier: p["identifier"] = identifier
        if label: p["label"] = label
        return self.bridge_cmd("pinch", p)

    def rotate_gesture(self, *, rotation: float = 0.785, velocity: float = 1.0) -> dict[str, Any]:
        return self.bridge_cmd("rotate_gesture", {"rotation": float(rotation), "velocity": float(velocity)})

    def type_text(self, text: str, *, identifier: str | None = None, label: str | None = None, clear_first: bool = False, submit: bool = False) -> dict[str, Any]:
        p: dict[str, Any] = {"text": str(text), "clearFirst": bool(clear_first), "submit": bool(submit)}
        if identifier: p["identifier"] = identifier
        if label: p["label"] = label
        return self.bridge_cmd("type_text", p)

    def press_key(self, key: str = "return") -> dict[str, Any]:
        return self.bridge_cmd("press_key", {"key": str(key)})

    def set_orientation(self, orientation: str) -> dict[str, Any]:
        return self.bridge_cmd("set_orientation", {"orientation": str(orientation)})

    def audit_video_recording(
        self,
        video_path: str | Path,
        *,
        fps: float = 60.0,
        expect_motion: bool = False,
        contact_sheet_out: str | Path | None = None,
    ) -> dict[str, Any]:
        """Run unified v2.0 7-class temporal glitch & edge-strip audit on a simctl recordVideo file."""
        from motion_oracle import scan_motion_source

        return scan_motion_source(
            video_path,
            fps=fps,
            expect_motion=expect_motion,
            contact_sheet_out=contact_sheet_out,
        )

    def rapid_burst(self, action_fn: Any, *, count: int = 10, interval_s: float = 0.04) -> dict[str, Any]:
        """Execute a real iOS touch action N times rapidly, recording delivered count and elapsed_seconds."""
        started = time.monotonic()
        delivered = 0
        for _ in range(int(count)):
            action_fn()
            delivered += 1
            if interval_s > 0:
                time.sleep(interval_s)
        return {
            "delivered": delivered,
            "elapsed_seconds": round(time.monotonic() - started, 4),
        }
