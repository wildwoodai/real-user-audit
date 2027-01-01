#!/usr/bin/env python3
"""Stdlib-only Python 3.11+ client for zero-dep Node 24 Chrome CDP driver (web_cu.mjs).

Every subprocess call uses shell=False and guarantees clean process-group teardown on exit.
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Sequence

DEFAULT_WEB_MJS = Path(__file__).resolve().parent / "web_cu.mjs"


class WebCUError(RuntimeError):
    """Raised when web_cu.mjs fails to start or returns an error."""


def _find_node() -> str:
    node = shutil.which("node")
    if not node:
        raise WebCUError("node (>= 22/24 with built-in WebSocket) not found in PATH")
    return node


def web_preflight(*, chrome_path: str | Path | None = None, script_path: str | Path | None = None) -> dict[str, Any]:
    """Run read-only Web CDP preflight (detects Node, Chrome/Chromium, Playwright, and reaps stale orphans)."""
    node = _find_node()
    mjs = Path(script_path) if script_path is not None else DEFAULT_WEB_MJS
    cmd = [node, str(mjs), "preflight"]
    if chrome_path is not None:
        cmd.extend(["--chrome-path", str(chrome_path)])
    proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=20, check=False)
    if proc.stdout.strip():
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            pass
    raise WebCUError(f"web_cu preflight failed (exit={proc.returncode}): {(proc.stderr or proc.stdout).strip()}")


class WebCU:
    """Stateful context-managed Web real-user auditor backed by web_cu.mjs CDP session server."""

    def __init__(
        self,
        *,
        headless: bool = True,
        viewport: str = "desktop",
        downloads_dir: str | Path | None = None,
        chrome_path: str | Path | None = None,
        script_path: str | Path | None = None,
        startup_timeout_s: float = 25.0,
    ) -> None:
        self.headless = bool(headless)
        self.viewport = str(viewport)
        self.downloads_dir = Path(downloads_dir).expanduser().resolve() if downloads_dir is not None else None
        self.chrome_path = str(chrome_path) if chrome_path is not None else None
        self.script_path = Path(script_path) if script_path is not None else DEFAULT_WEB_MJS
        self.startup_timeout_s = float(startup_timeout_s)

        self._token = secrets.token_hex(24)
        self._proc: subprocess.Popen[str] | None = None
        self._port: int | None = None
        self.meta: dict[str, Any] = {}

    def start(self) -> "WebCU":
        if self._proc is not None:
            return self
        node = _find_node()
        cmd = [
            node,
            str(self.script_path),
            "serve",
            "--token",
            self._token,
            "--headless",
            "true" if self.headless else "false",
            "--viewport",
            self.viewport,
        ]
        if self.downloads_dir is not None:
            self.downloads_dir.mkdir(parents=True, exist_ok=True)
            cmd.extend(["--downloads-dir", str(self.downloads_dir)])
        if self.chrome_path:
            cmd.extend(["--chrome-path", self.chrome_path])

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
        )
        assert self._proc.stdout is not None
        ready_line = self._proc.stdout.readline()
        if not ready_line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            self.close()
            raise WebCUError(f"web_cu serve failed to start: {err.strip()}")
        try:
            info = json.loads(ready_line)
        except json.JSONDecodeError as exc:
            self.close()
            raise WebCUError(f"Invalid startup JSON from web_cu.mjs: {ready_line!r}") from exc
        if not info.get("ready") or not info.get("port"):
            self.close()
            raise WebCUError(f"web_cu serve did not report ready: {info}")
        self._port = int(info["port"])
        self.meta = info
        if self.downloads_dir is None and info.get("downloadsDir"):
            self.downloads_dir = Path(info["downloadsDir"])
        return self

    def close(self) -> None:
        proc = self._proc
        port = self._port
        self._proc = None
        self._port = None
        if port is not None:
            try:
                self._post("close", {}, port_override=port, timeout_s=5.0)
            except Exception:
                pass
        if proc is not None:
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            finally:
                for pipe in (proc.stdout, proc.stderr, proc.stdin):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass

    def __enter__(self) -> "WebCU":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _post(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 35.0,
        port_override: int | None = None,
    ) -> dict[str, Any]:
        port = port_override if port_override is not None else self._port
        if port is None:
            raise WebCUError("WebCU session is not started; use `with WebCU() as web:` or call `web.start()`")
        body = json.dumps({"action": action, "params": params or {}}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/cmd",
            data=body,
            headers={"Content-Type": "application/json", "X-RUA-Token": self._token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
                msg = err_obj.get("error", raw)
            except json.JSONDecodeError:
                msg = raw
            raise WebCUError(f"web_cu action {action!r} failed: {msg}") from exc

    def navigate(self, url: str, *, settle_ms: int = 80, timeout_ms: int = 30000) -> dict[str, Any]:
        return self._post("navigate", {"url": url, "settleMs": settle_ms, "timeoutMs": timeout_ms})

    def set_viewport(self, preset_or_dims: str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(preset_or_dims, str):
            return self._post("set_viewport", {"preset": preset_or_dims})
        return self._post("set_viewport", preset_or_dims)

    def emulate_media(
        self,
        *,
        color_scheme: str | None = None,
        reduced_motion: str | None = None,
        contrast: str | None = None,
    ) -> dict[str, Any]:
        return self._post(
            "emulate_media",
            {"colorScheme": color_scheme, "reducedMotion": reduced_motion, "contrast": contrast},
        )

    def snapshot(
        self,
        *,
        out: str | Path | None = None,
        dom_out: str | Path | None = None,
        annotated_out: str | Path | None = None,
        full_page: bool = False,
        max_nodes: int = 400,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"fullPage": bool(full_page), "maxNodes": int(max_nodes)}
        if out is not None:
            params["out"] = str(Path(out).resolve())
        if dom_out is not None:
            params["domOut"] = str(Path(dom_out).resolve())
        if annotated_out is not None:
            params["annotatedOut"] = str(Path(annotated_out).resolve())
        return self._post("snapshot", params)

    def click(
        self,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        double: bool = False,
        right: bool = False,
        modifiers: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"double": bool(double), "right": bool(right)}
        if selector is not None:
            params["selector"] = selector
        if x is not None and y is not None:
            params["x"] = float(x)
            params["y"] = float(y)
        if modifiers is not None:
            params["modifiers"] = list(modifiers) if not isinstance(modifiers, str) else modifiers
        return self._post("click", params)

    def hover(
        self,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        dwell_ms: int = 0,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"dwellMs": int(dwell_ms)}
        if selector is not None:
            params["selector"] = selector
        if x is not None and y is not None:
            params["x"] = float(x)
            params["y"] = float(y)
        return self._post("hover", params)

    def drag(
        self,
        from_xy: tuple[float, float],
        to_xy: tuple[float, float],
        *,
        steps: int = 18,
        step_delay_ms: int = 12,
    ) -> dict[str, Any]:
        return self._post(
            "drag",
            {
                "fromX": float(from_xy[0]),
                "fromY": float(from_xy[1]),
                "toX": float(to_xy[0]),
                "toY": float(to_xy[1]),
                "steps": int(steps),
                "stepDelayMs": int(step_delay_ms),
            },
        )

    def scroll(self, x: float, y: float, delta_y: float, *, delta_x: float = 0.0) -> dict[str, Any]:
        return self._post("scroll", {"x": float(x), "y": float(y), "deltaX": float(delta_x), "deltaY": float(delta_y)})

    def touch_tap(
        self,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if selector is not None:
            params["selector"] = selector
        if x is not None and y is not None:
            params["x"] = float(x)
            params["y"] = float(y)
        return self._post("touch_tap", params)

    def touch_long_press(
        self,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        duration_ms: int = 650,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"durationMs": int(duration_ms)}
        if selector is not None:
            params["selector"] = selector
        if x is not None and y is not None:
            params["x"] = float(x)
            params["y"] = float(y)
        return self._post("touch_long_press", params)

    def touch_swipe(
        self,
        from_xy: tuple[float, float],
        to_xy: tuple[float, float],
        *,
        steps: int = 14,
    ) -> dict[str, Any]:
        return self._post(
            "touch_swipe",
            {
                "fromX": float(from_xy[0]),
                "fromY": float(from_xy[1]),
                "toX": float(to_xy[0]),
                "toY": float(to_xy[1]),
                "steps": int(steps),
            },
        )

    def key(self, key_name: str, *, modifiers: Sequence[str] | str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"key": str(key_name)}
        if modifiers is not None:
            params["modifiers"] = list(modifiers) if not isinstance(modifiers, str) else modifiers
        return self._post("key", params)

    def type_text(
        self,
        text: str,
        *,
        selector: str | None = None,
        clear_first: bool = False,
        delay_ms: int = 10,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"text": str(text), "clearFirst": bool(clear_first), "delayMs": int(delay_ms)}
        if selector is not None:
            params["selector"] = selector
        return self._post("type", params)

    def select_option(self, selector: str, value: str) -> dict[str, Any]:
        return self._post("select_option", {"selector": selector, "value": str(value)})

    def upload_file(self, selector: str, files: Sequence[str | Path]) -> dict[str, Any]:
        return self._post("upload_file", {"selector": selector, "files": [str(Path(f).resolve()) for f in files]})

    def list_downloads(self) -> dict[str, Any]:
        return self._post("list_downloads")

    def wait_download(
        self,
        *,
        known_files: Sequence[str] = (),
        timeout_ms: int = 15000,
    ) -> dict[str, Any]:
        return self._post(
            "wait_download",
            {"knownFiles": list(known_files), "timeoutMs": int(timeout_ms)},
            timeout_s=max(20.0, timeout_ms / 1000.0 + 5.0),
        )

    def signals(self, *, clear: bool = False) -> dict[str, Any]:
        return self._post("signals", {"clear": bool(clear)})

    def hover_dwell(
        self,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        dwell_ms: int = 1100,
    ) -> dict[str, Any]:
        """Stationary pointer dwell (>= 1000 ms) to trigger hover tooltips and verify zero occlusion bugs."""
        return self.hover(selector=selector, x=x, y=y, dwell_ms=max(1000, int(dwell_ms)))

    def rapid_burst(self, action_fn: Any, *, count: int = 10, interval_s: float = 0.03) -> dict[str, Any]:
        """Execute a real user web action N times as fast as observable, returning delivered count & timing."""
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
