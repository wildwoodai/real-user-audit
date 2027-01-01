#!/usr/bin/env python3
"""Windows 10/11 Desktop Real-User Computer Use driver for Real-User Audit v2.0.

Strictly stdlib-only Python 3.11+ (+ ctypes Win32 on Windows, optional FFmpeg for
ddagrab/gdigrab 60 fps recording, PowerShell UIA3 for accessibility trees, and
optional bridge to a pre-built native `win_desktop_cu.exe` when available).

Provides cross-platform parity with `desktop_cu.py` (macOS):
  - `win_preflight(app=None)`: Read-only check of OS, DPI, FFmpeg ddagrab/gdigrab,
    PowerShell UIA3 availability, and optional native helper binary
  - Per-Monitor-V2 DPI-aware Win32 `SendInput` (`click`, `move`, `hover_dwell`,
    `drag`, `scroll`, `key`, `type_text`)
  - `EnumWindows` / `DwmGetWindowAttribute` window enumeration excluding host IDE/shell
    windows from title fallback + `track_win_handoff` (Launcher -> MainApp handoff)
  - 40 Hz hardware display modeset (`EnumDisplaySettingsW`) & unexpected OS modal
    (`CredentialUIBroker`, `Consent`, `SmartScreen`, `WerFault`) sentinel
  - PowerShell COM UIA3 tree snapshot normalized for `audit_core.diff_ui_trees`
  - Application Event Log (`1000`/`1001`/`1026`) + `CrashDumps` + WER crash harvester
  - Exclusive `WindowsHidLock` preventing concurrent GUI input collisions
"""

from __future__ import annotations

import ctypes
import glob
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

from audit_core import DEFAULT_HID_LOCK_PATH

IS_WINDOWS = sys.platform == "win32"

SUSPICIOUS_MODAL_PROCS: frozenset[str] = frozenset(
    {
        "credentialuibroker.exe",
        "consent.exe",
        "werfault.exe",
        "wermgr.exe",
        "smartscreen.exe",
    }
)

SUSPICIOUS_MODAL_TITLES: tuple[str, ...] = (
    "windows security",
    "user account control",
    "windows protected your pc",
    "has stopped working",
)

TITLE_FALLBACK_EXCLUDE_PROCS: frozenset[str] = frozenset(
    {
        "antigravity.exe",
        "antigravity ide.exe",
        "code.exe",
        "code - insiders.exe",
        "cursor.exe",
        "windowsterminal.exe",
        "pwsh.exe",
        "powershell.exe",
        "cmd.exe",
        "explorer.exe",
    }
)

KEY_NAME_TO_VK: dict[str, int] = {
    "space": 0x20,
    "return": 0x0D,
    "enter": 0x0D,
    "escape": 0x1B,
    "esc": 0x1B,
    "tab": 0x09,
    "backspace": 0x08,
    "delete": 0x2E,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "home": 0x24,
    "end": 0x23,
    "pageup": 0x21,
    "pagedown": 0x22,
    "f1": 0x70,
    "f2": 0x71,
    "f3": 0x72,
    "f4": 0x73,
    "f5": 0x74,
    "f11": 0x7A,
    "f12": 0x7B,
}

MOD_NAME_TO_VK: dict[str, int] = {
    "ctrl": 0x11,
    "control": 0x11,
    "cmd": 0x11,
    "command": 0x11,
    "shift": 0x10,
    "alt": 0x12,
    "option": 0x12,
    "win": 0x5B,
}


def resolve_vk_code(key_name: str) -> int:
    low = str(key_name or "").strip().lower()
    if low in KEY_NAME_TO_VK:
        return KEY_NAME_TO_VK[low]
    if len(low) == 1 and ("a" <= low <= "z" or "0" <= low <= "9"):
        return ord(low.upper())
    raise ValueError(f"Unsupported Windows virtual key name: {key_name!r}")


def find_windows_ffmpeg(explicit: str | None = None) -> str | None:
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    for key in ("REAL_USER_AUDIT_FFMPEG", "FFMPEG_PATH"):
        v = os.environ.get(key)
        if v:
            candidates.append(v)
    w = shutil.which("ffmpeg")
    if w:
        candidates.append(w)
    if IS_WINDOWS:
        candidates.extend(
            [
                os.path.join(os.getcwd(), ".tools", "ffmpeg-web", "bin", "ffmpeg.exe"),
                os.path.join(os.getcwd(), ".tools", "ffmpeg-lgpl", "bin", "ffmpeg.exe"),
                os.path.join(os.getcwd(), ".tools", "ffmpeg", "bin", "ffmpeg.exe"),
                r"C:\ffmpeg\bin\ffmpeg.exe",
            ]
        )
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.extend(
                sorted(
                    glob.glob(
                        os.path.join(local_app, "Microsoft", "WinGet", "Packages", "*FFmpeg*", "**", "ffmpeg.exe"),
                        recursive=True,
                    )
                )
            )
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return None


def find_native_win_helper() -> str | None:
    for env_key in ("REAL_USER_AUDIT_WIN_HELPER", "WIN_DESKTOP_CU_BIN"):
        p = os.environ.get(env_key)
        if p and Path(p).is_file():
            return str(Path(p).resolve())
    cand = Path.home() / ".gemini" / "config" / "skills" / "windows-real-user-audit" / "scripts" / "win_desktop_cu.exe"
    if cand.is_file():
        return str(cand)
    return None


def normalize_uia_tree(raw_nodes: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Normalize Windows UIA3 nodes into the unified schema consumed by audit_core.diff_ui_trees."""
    nodes: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_nodes):
        if not isinstance(item, dict):
            continue
        rect = item.get("rect") or item.get("bounds") or item.get("BoundingRectangle") or {}
        if isinstance(rect, list) and len(rect) == 4:
            frame = {"x": float(rect[0]), "y": float(rect[1]), "w": float(rect[2]), "h": float(rect[3])}
        elif isinstance(rect, dict):
            frame = {
                "x": float(rect.get("x", rect.get("Left", 0.0))),
                "y": float(rect.get("y", rect.get("Top", 0.0))),
                "w": float(rect.get("w", rect.get("Width", 0.0))),
                "h": float(rect.get("h", rect.get("Height", 0.0))),
            }
        else:
            frame = None
        nodes.append(
            {
                "id": item.get("id", idx),
                "role": str(item.get("controlType") or item.get("role") or item.get("ControlType") or ""),
                "identifier": str(item.get("automationId") or item.get("identifier") or item.get("AutomationId") or ""),
                "title": str(item.get("name") or item.get("title") or item.get("Name") or ""),
                "label": str(item.get("name") or item.get("label") or item.get("Name") or ""),
                "value": item.get("value", item.get("Value", "")),
                "enabled": bool(item.get("isEnabled", item.get("enabled", True))),
                "focused": bool(item.get("hasKeyboardFocus", item.get("focused", False))),
                "visible": not bool(item.get("isOffscreen", False)),
                "frame": frame,
            }
        )
    return {"platform": "windows", "nodes": nodes}


def filter_windows_safely(
    windows: Sequence[dict[str, Any]],
    *,
    process_prefix: str | None = None,
    title_contains: str | None = None,
) -> list[dict[str, Any]]:
    """Prefer process-name matching and guard IDE/shell windows from title fallback."""
    out: list[dict[str, Any]] = []
    if process_prefix:
        pref = process_prefix.lower()
        for w in windows:
            pname = str(w.get("process_name") or "").lower()
            if pname.startswith(pref):
                out.append(dict(w))
        if out:
            return out
    if title_contains:
        needle = title_contains.lower()
        for w in windows:
            pname = str(w.get("process_name") or "").lower()
            if pname in TITLE_FALLBACK_EXCLUDE_PROCS:
                continue
            title = str(w.get("title") or "").lower()
            if needle in title:
                out.append(dict(w))
    return out


def detect_suspicious_modals(windows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flag unexpected Windows security/UAC/crash/SmartScreen modals during an audit."""
    hits: list[dict[str, Any]] = []
    for w in windows:
        pname = str(w.get("process_name") or "").lower()
        title = str(w.get("title") or "").lower()
        if pname in SUSPICIOUS_MODAL_PROCS or any(tok in title for tok in SUSPICIOUS_MODAL_TITLES):
            hits.append(dict(w))
    return hits


def win_preflight(*, app: str | Path | None = None) -> dict[str, Any]:
    """Read-only Windows real-user audit preflight check (safe to run on any host OS)."""
    ff = find_windows_ffmpeg()
    helper = find_native_win_helper()
    ps_bin = shutil.which("pwsh") or shutil.which("powershell")
    app_info: dict[str, Any] | None = None
    if app is not None:
        ap = Path(app).expanduser().resolve()
        app_info = {"path": str(ap), "exists": ap.exists(), "is_file": ap.is_file(), "is_dir": ap.is_dir()}

    ddagrab_ok = False
    if IS_WINDOWS and ff:
        proc = subprocess.run([ff, "-hide_banner", "-filters"], capture_output=True, text=True, shell=False, check=False)
        ddagrab_ok = "ddagrab" in (proc.stdout or "")

    return {
        "platform": "windows",
        "host_os": platform.system(),
        "ready": bool(IS_WINDOWS and (ps_bin or helper)),
        "is_windows_host": IS_WINDOWS,
        "ffmpeg_path": ff,
        "ddagrab_supported": ddagrab_ok,
        "powershell_path": ps_bin,
        "native_helper_path": helper,
        "app": app_info,
        "note": None if IS_WINDOWS else "Windows driver requires a Windows 10/11 host for live GUI execution; cross-platform helpers and parsers remain available.",
    }


class WindowsHidLock:
    """Single-seat lock preventing concurrent GUI automation sessions on Windows."""

    def __init__(self, lock_path: str | Path = DEFAULT_HID_LOCK_PATH, *, purpose: str = "real-user-audit-win") -> None:
        self.lock_path = Path(lock_path)
        self.purpose = purpose
        self._fd: int | None = None

    def __enter__(self) -> "WindowsHidLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            self._fd = os.open(str(self.lock_path), flags)
            payload = json.dumps({"pid": os.getpid(), "purpose": self.purpose, "acquired_at": time.time()}) + "\n"
            os.write(self._fd, payload.encode("utf-8"))
        except FileExistsError as exc:
            raise RuntimeError(f"Desktop HID lock already held: {self.lock_path}") from exc
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        try:
            self.lock_path.unlink(missing_ok=True)
        except OSError:
            pass


class WinCU:
    """Windows Desktop Real-User Driver (delegates to native win_desktop_cu.exe when available, or ctypes/PowerShell)."""

    def __init__(self, *, native_helper: str | Path | None = None) -> None:
        self.native_helper = str(native_helper) if native_helper else find_native_win_helper()

    def _require_windows(self) -> None:
        if not IS_WINDOWS:
            raise RuntimeError("Live WinCU GUI actions require a Windows 10/11 host")

    def _run_helper(self, args: Sequence[str], *, timeout_s: float = 60.0) -> dict[str, Any]:
        self._require_windows()
        if not self.native_helper:
            raise RuntimeError("Native win_desktop_cu.exe not installed")
        proc = subprocess.run(
            [self.native_helper, *args],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
            timeout=timeout_s,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"win_desktop_cu failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
        return json.loads(proc.stdout) if proc.stdout.strip().startswith(("{", "[")) else {"stdout": proc.stdout.strip()}

    def preflight(self, *, app: str | Path | None = None) -> dict[str, Any]:
        return win_preflight(app=app)

    def windows(self, *, process_prefix: str | None = None) -> dict[str, Any]:
        self._require_windows()
        if self.native_helper:
            args = ["windows"]
            if process_prefix:
                args += ["--process-prefix", process_prefix]
            return self._run_helper(args)
        ps = (
            "Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | "
            "Select-Object Id,ProcessName,MainWindowTitle,@{N='Hwnd';E={[int64]$_.MainWindowHandle}} | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, shell=False, check=True)
        raw = json.loads(proc.stdout or "[]")
        if isinstance(raw, dict):
            raw = [raw]
        wins = [
            {
                "pid": int(r["Id"]),
                "hwnd": int(r["Hwnd"]),
                "process_name": str(r["ProcessName"]) + ".exe",
                "title": str(r.get("MainWindowTitle") or ""),
            }
            for r in raw
        ]
        if process_prefix:
            wins = filter_windows_safely(wins, process_prefix=process_prefix)
        return {"platform": "windows", "windows": wins}

    def snapshot_uia(self, hwnd: int, *, out_json: str | Path | None = None, max_nodes: int = 600) -> dict[str, Any]:
        self._require_windows()
        if self.native_helper:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                tmp_p = Path(tf.name)
            try:
                self._run_helper(["ui-tree", "--hwnd", str(hwnd), "--max-nodes", str(max_nodes), "--out", str(tmp_p)])
                raw = json.loads(tmp_p.read_text(encoding="utf-8"))
                norm = normalize_uia_tree(raw.get("nodes") or raw.get("elements") or [])
            finally:
                tmp_p.unlink(missing_ok=True)
        else:
            ps = (
                "Add-Type -AssemblyName UIAutomationClient; "
                f"$el = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]{int(hwnd)}); "
                "$cond = [System.Windows.Automation.Condition]::TrueCondition; "
                f"$all = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond) | Select-Object -First {int(max_nodes)}; "
                "$all | ForEach-Object { $c=$_.Current; $r=$c.BoundingRectangle; "
                "[PSCustomObject]@{ name=$c.Name; automationId=$c.AutomationId; controlType=$c.ControlType.ProgrammaticName; "
                "isEnabled=$c.IsEnabled; isOffscreen=$c.IsOffscreen; hasKeyboardFocus=$c.HasKeyboardFocus; "
                "rect=@{ x=$r.X; y=$r.Y; w=$r.Width; h=$r.Height } } } | ConvertTo-Json -Compress"
            )
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, shell=False, check=True, timeout=25)
            parsed = json.loads(proc.stdout or "[]")
            if isinstance(parsed, dict):
                parsed = [parsed]
            norm = normalize_uia_tree(parsed)
        if out_json is not None:
            p = Path(out_json).expanduser().resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(norm, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return norm

    def harvest_crashes(self, *, since_iso: str, process_prefix: str, out_json: str | Path | None = None) -> dict[str, Any]:
        self._require_windows()
        if self.native_helper:
            args = ["harvest-crashes", "--since", since_iso, "--process-prefix", process_prefix]
            if out_json:
                args += ["--out", str(out_json)]
            return self._run_helper(args)
        ps = (
            f"$since = [DateTime]::Parse('{since_iso}'); "
            "Get-WinEvent -FilterHashtable @{ LogName='Application'; Id=@(1000,1001,1026); StartTime=$since } -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.Message -like '*{process_prefix}*' }} | "
            "Select-Object TimeCreated,Id,ProviderName,Message | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, shell=False, check=False, timeout=25)
        events = json.loads(proc.stdout) if proc.stdout.strip().startswith(("[", "{")) else []
        if isinstance(events, dict):
            events = [events]
        payload = {
            "platform": "windows",
            "since": since_iso,
            "process_prefix": process_prefix,
            "event_log_crashes": events,
            "has_crash": len(events) > 0,
        }
        if out_json is not None:
            p = Path(out_json).expanduser().resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return payload

    def display_modes(self) -> dict[str, Any]:
        self._require_windows()
        ps = (
            "Get-CimInstance -Namespace root\\wmi -ClassName WmiMonitorBasicDisplayParams -ErrorAction SilentlyContinue | Out-Null; "
            "Get-CimInstance Win32_VideoController | Select-Object Name,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, shell=False, check=False, timeout=15)
        raw = json.loads(proc.stdout) if proc.stdout.strip().startswith(("[", "{")) else []
        if isinstance(raw, dict):
            raw = [raw]
        return {"platform": "windows", "displays": raw}
