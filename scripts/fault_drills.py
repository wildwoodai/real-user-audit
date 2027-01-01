#!/usr/bin/env python3
"""Sandbox-safe, disposable-copy adversarial fault-injection drills for Real-User Audit v2.0.

Strictly stdlib-only Python 3.11+. NEVER modifies user originals or system drives.
All fixtures are staged inside an isolated scratch directory and include clean teardown:
  - Same-path input replacement with matched byte size and identical modification time
    (catches silent stale-preview / wrong-take export bugs like caching only path+size+mtime)
  - Path gauntlet: same-basename collision in distinct directories, Unicode NFC vs NFD,
    spaces/punctuation, deep long paths (220+ chars), read-only destination, corrupt/0-byte siblings
  - Disposable low-space quota disk image on macOS (`hdiutil` strictly inside scratch_dir)
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

from audit_core import sha256_file


def _ensure_disposable_scratch(scratch_dir: str | Path) -> Path:
    root = Path(scratch_dir).expanduser().resolve()
    if root in (Path("/"), Path.home().resolve()):
        raise ValueError(f"Refusing to run fault drills directly in unsafe directory: {root}")
    root.mkdir(parents=True, exist_ok=True)
    return root


# ---------------------------------------------------------------------------
# 1. Matched-Size & Matched-Mtime Same-Path File Swap Drill
# ---------------------------------------------------------------------------


def prepare_same_path_swap(
    scratch_dir: str | Path,
    file_a: str | Path,
    file_b: str | Path,
    *,
    match_size: bool = True,
    match_mtime: bool = True,
    pad_byte: bytes = b"\x00",
) -> dict[str, Any]:
    """Stage disposable copies of take A and take B to test silent same-path replacement detection.

    Steps for the auditor:
      1. Open/queue `active_path` (initially take A) in the target app and inspect its preview.
      2. Call `execute_same_path_swap(manifest_path)` to atomically replace `active_path` with take B
         while optionally matching exact byte size and preserving exact `atime_ns`/`mtime_ns`.
      3. Trigger export/save/process in the target app and verify whether it detects the replacement
         (good) or silently exports take B under take A's stale preview (Critical/High defect!).
    """
    root = _ensure_disposable_scratch(scratch_dir)
    src_a = Path(file_a).expanduser().resolve()
    src_b = Path(file_b).expanduser().resolve()
    if not src_a.is_file() or not src_b.is_file():
        raise FileNotFoundError("Both file_a and file_b must exist as regular files")
    if sha256_file(src_a) == sha256_file(src_b):
        raise ValueError("file_a and file_b have identical SHA-256; supply two distinct inputs")

    active_dir = root / "active"
    staging_dir = root / "staging"
    active_dir.mkdir(parents=True, exist_ok=True)
    staging_dir.mkdir(parents=True, exist_ok=True)

    active_path = active_dir / src_a.name
    staged_b = staging_dir / ("replacement_" + src_b.name)

    bytes_a = src_a.read_bytes()
    bytes_b = src_b.read_bytes()

    size_strategy = "exact_natural"
    if match_size and len(bytes_a) != len(bytes_b):
        target_size = max(len(bytes_a), len(bytes_b))
        if len(pad_byte) != 1:
            raise ValueError("pad_byte must be a single byte")
        if len(bytes_a) < target_size:
            bytes_a = bytes_a + pad_byte * (target_size - len(bytes_a))
        if len(bytes_b) < target_size:
            bytes_b = bytes_b + pad_byte * (target_size - len(bytes_b))
        size_strategy = "padded_to_equal_size"

    active_path.write_bytes(bytes_a)
    staged_b.write_bytes(bytes_b)
    st_a = active_path.stat()

    manifest = {
        "drill": "same_path_swap",
        "scratch_dir": str(root),
        "active_path": str(active_path),
        "staged_replacement_path": str(staged_b),
        "original_a_sha256": sha256_file(active_path),
        "replacement_b_sha256": sha256_file(staged_b),
        "size_bytes": int(st_a.st_size),
        "size_strategy": size_strategy,
        "match_size": bool(match_size),
        "match_mtime": bool(match_mtime),
        "orig_atime_ns": int(st_a.st_atime_ns),
        "orig_mtime_ns": int(st_a.st_mtime_ns),
        "swapped": False,
    }
    manifest_path = root / "swap-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"manifest_path": str(manifest_path), **manifest}


def execute_same_path_swap(manifest_path: str | Path) -> dict[str, Any]:
    """Atomically swap replacement B onto active_path, preserving exact size and mtime if configured."""
    mp = Path(manifest_path).expanduser().resolve()
    manifest = json.loads(mp.read_text(encoding="utf-8"))
    active_path = Path(manifest["active_path"])
    staged_b = Path(manifest["staged_replacement_path"])
    if not staged_b.is_file():
        raise FileNotFoundError(f"Staged replacement missing: {staged_b}")

    tmp = active_path.parent / (".swap_tmp_" + active_path.name)
    shutil.copyfile(staged_b, tmp)
    if manifest.get("match_mtime"):
        os.utime(tmp, ns=(int(manifest["orig_atime_ns"]), int(manifest["orig_mtime_ns"])))
    os.replace(tmp, active_path)
    if manifest.get("match_mtime"):
        os.utime(active_path, ns=(int(manifest["orig_atime_ns"]), int(manifest["orig_mtime_ns"])))

    st_after = active_path.stat()
    after_sha = sha256_file(active_path)
    manifest.update(
        {
            "swapped": True,
            "after_sha256": after_sha,
            "after_size_bytes": int(st_after.st_size),
            "after_mtime_ns": int(st_after.st_mtime_ns),
            "size_matched": int(st_after.st_size) == int(manifest["size_bytes"]),
            "mtime_matched": int(st_after.st_mtime_ns) == int(manifest["orig_mtime_ns"]),
            "content_changed": after_sha != manifest["original_a_sha256"],
        }
    )
    mp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


# ---------------------------------------------------------------------------
# 2. Filesystem Path, Unicode, Collision, Corrupt & Read-Only Gauntlet
# ---------------------------------------------------------------------------


def prepare_path_gauntlet(scratch_dir: str | Path, source_file: str | Path) -> dict[str, Any]:
    """Create isolated disposable copies exercising same-basename, NFC/NFD, long path, corrupt, and read-only faults."""
    root = _ensure_disposable_scratch(scratch_dir)
    src = Path(source_file).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Source file not found: {src}")

    name = src.name
    ext = src.suffix
    stem = src.stem

    # 1. Same basename in two distinct directories
    same_a = root / "same_basename" / "folder_a" / name
    same_b = root / "same_basename" / "folder_b" / name
    same_a.parent.mkdir(parents=True, exist_ok=True)
    same_b.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, same_a)
    shutil.copy2(src, same_b)

    # 2. Unicode NFC vs NFD (placed in separate dirs so APFS/HFS+ normalization never collides them)
    nfc_name = unicodedata.normalize("NFC", f"caf\u00e9_r\u00e9sum\u00e9_{stem}{ext}")
    nfd_name = unicodedata.normalize("NFD", f"cafe\u0301_re\u0301sume\u0301_{stem}{ext}")
    uni_nfc = root / "unicode_nfc" / nfc_name
    uni_nfd = root / "unicode_nfd" / nfd_name
    uni_nfc.parent.mkdir(parents=True, exist_ok=True)
    uni_nfd.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, uni_nfc)
    shutil.copy2(src, uni_nfd)

    # 3. Spaces and punctuation
    spaced = root / "spaces_punct" / f"take 01 (final #2) [v+1] & test_{name}"
    spaced.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, spaced)

    # 4. Deep long path (>= 220 characters total)
    deep_dir = root / "long_path"
    seg_i = 1
    while len(str(deep_dir / name)) < 225 and seg_i <= 12:
        deep_dir = deep_dir / f"nested_segment_{seg_i:02d}_audit_path_depth"
        seg_i += 1
    deep_dir.mkdir(parents=True, exist_ok=True)
    long_file = deep_dir / name
    shutil.copy2(src, long_file)

    # 5. Corrupt & zero-byte siblings
    corrupt_dir = root / "corrupt"
    corrupt_dir.mkdir(parents=True, exist_ok=True)
    zero_file = corrupt_dir / f"zero_byte_{name}"
    zero_file.write_bytes(b"")
    trunc_file = corrupt_dir / f"truncated_{name}"
    with src.open("rb") as fh:
        trunc_file.write_bytes(fh.read(min(128, max(8, src.stat().st_size // 4))))

    # 6. Read-only destination directory
    ro_dir = root / "readonly_dest"
    ro_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ro_dir, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    manifest = {
        "drill": "path_gauntlet",
        "scratch_dir": str(root),
        "source_sha256": sha256_file(src),
        "fixtures": {
            "same_basename_a": str(same_a),
            "same_basename_b": str(same_b),
            "unicode_nfc": str(uni_nfc),
            "unicode_nfd": str(uni_nfd),
            "spaces_punctuation": str(spaced),
            "long_path": str(long_file),
            "long_path_length": len(str(long_file)),
            "zero_byte": str(zero_file),
            "truncated": str(trunc_file),
            "readonly_dest_dir": str(ro_dir),
        },
    }
    mp = root / "gauntlet-manifest.json"
    mp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"manifest_path": str(mp), **manifest}


def cleanup_path_gauntlet(manifest_path: str | Path) -> dict[str, Any]:
    """Restore write permissions on readonly_dest_dir so scratch directories delete cleanly."""
    mp = Path(manifest_path).expanduser().resolve()
    manifest = json.loads(mp.read_text(encoding="utf-8"))
    ro_dir = Path((manifest.get("fixtures") or {}).get("readonly_dest_dir", ""))
    restored = False
    if ro_dir.is_dir():
        os.chmod(ro_dir, 0o755)
        restored = True
    return {"manifest_path": str(mp), "readonly_dir_restored": restored}


# ---------------------------------------------------------------------------
# 3. Disposable Low-Space Quota Disk Image (macOS hdiutil — Scratch Only)
# ---------------------------------------------------------------------------


def prepare_quota_volume(
    scratch_dir: str | Path,
    *,
    size_mb: int = 8,
    volume_name: str = "RUA_Quota_Scratch",
) -> dict[str, Any]:
    """Create and mount a tiny disposable macOS disk image strictly inside scratch_dir for safe low-space drills."""
    if sys.platform != "darwin":
        return {
            "supported": False,
            "platform": sys.platform,
            "note": "Disposable hdiutil quota volumes are macOS-only; use a small loop mount or quota dir on this OS.",
        }
    if not (2 <= int(size_mb) <= 512):
        raise ValueError("size_mb must be between 2 and 512 MB")
    root = _ensure_disposable_scratch(scratch_dir)
    dmg_path = root / f"{volume_name}.dmg"
    mount_point = root / f"mnt_{volume_name}"
    mount_point.mkdir(parents=True, exist_ok=True)
    if dmg_path.exists():
        raise FileExistsError(f"Quota image already exists: {dmg_path}")

    subprocess.run(
        [
            "hdiutil",
            "create",
            "-size",
            f"{int(size_mb)}m",
            "-fs",
            "HFS+",
            "-volname",
            volume_name,
            "-ov",
            str(dmg_path),
        ],
        check=True,
        capture_output=True,
        text=True,
        shell=False,
    )
    subprocess.run(
        [
            "hdiutil",
            "attach",
            str(dmg_path),
            "-mountpoint",
            str(mount_point),
            "-nobrowse",
            "-noautoopen",
        ],
        check=True,
        capture_output=True,
        text=True,
        shell=False,
    )
    free_bytes = shutil.disk_usage(mount_point).free
    return {
        "supported": True,
        "dmg_path": str(dmg_path),
        "mount_point": str(mount_point),
        "size_mb": int(size_mb),
        "free_bytes": int(free_bytes),
    }


def cleanup_quota_volume(mount_point: str | Path) -> dict[str, Any]:
    """Safely detach a previously mounted disposable quota volume."""
    mp = Path(mount_point).expanduser().resolve()
    if sys.platform != "darwin":
        return {"detached": False, "reason": "non-macos"}
    proc = subprocess.run(
        ["hdiutil", "detach", str(mp), "-force"],
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    return {
        "detached": proc.returncode == 0,
        "mount_point": str(mp),
        "stderr": proc.stderr.strip(),
    }
