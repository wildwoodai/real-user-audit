# OS-Host Extensions, Multi-Install Attribution & Adversarial Fault Drills

Real desktop, web, and mobile apps do not live in a single window on an infinite healthy disk. This playbook governs **Stage 2 OS-extension verification** and **Stage 8 disposable fault drills** (`FAULT-01..12`).

---

## 1. OS Integration & Extension Surface Auditing

Whenever an app ships OS extensions or shell integrations (macOS Quick Look Preview / Thumbnail `.appex`, Share/Action extensions, Menu Bar agents, URL schemes, Default-App handlers; Windows File Explorer Thumbnail/Preview handlers, Quick View, MSIX `StartupTask`; Web PWAs/Service Workers; iOS Share/Widget extensions):

### Step A · Pre-Launch Read-Only Bundle & Routing Inventory (Stage 0)
Run **before** launching the candidate app (launching can auto-register extensions or invalidate system caches):
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" inspect-extensions "/path/to/App.app"
# or Windows MSIX manifest:
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" inspect-extensions "/path/to/AppxManifest.xml"
```
Verify:
- Host and extension `CFBundleIdentifier` prefix, `CFBundleShortVersionString`, and `CFBundleVersion` match cleanly;
- Zero duplicate UTIs in `QLSupportedContentTypes` and zero unintended takeover of unrelated native types;
- Every declared extension binary exists, is executable, and has a recorded SHA-256;
- Check for **stale duplicate copies** in `/Applications` or `Program Files` — never let a default-app status badge or OS preview host silently attribute an older installed copy to the candidate build!

### Step B · Live Provider Attribution Proof (Stage 2)
1. Test **each OS host surface independently** (e.g., macOS: Finder Icon Thumbnail vs Spacebar Quick Look floating window vs Finder Inline Preview Pane; Windows: Explorer Thumbnail vs `Alt+P` Preview Pane vs Quick View).
2. Always test on a **uniquely named, uncached local QA file** so a cached stock OS preview never gets false pass credit.
3. Prove WHICH build/PID/extension actually served the view (correlate provider binary/logs/UI chrome). Mark uncertain attribution `Inconclusive` — registration alone never proves live rendering.
4. For interactive OS preview hosts, test: initial paused frame, Play/Pause (verify no post-pause overshoot!), ±1 step, track click AND playhead drag separately, selection change while playing/decoding (verify zero stale picture under new filename!), color/mode toggles, aspect ratio on extreme strips, and immediate file-handle release on close/unload.

---

## 2. Adversarial Fault Injection & Recovery Drills (`fault_drills.py`)

> **Ironclad Safety Rule:** Run ALL fault drills strictly on **disposable copies inside an isolated scratch directory**. Never fill, eject, or chmod a real user drive, real media library, or source repository.

### Drill A · Matched-Size & Matched-Mtime Same-Path Replacement (`FAULT-04`)
Catches one of the most dangerous silent-corruption bugs in production apps: caching queued/open assets purely by `(path, byte_size, mtime)` and silently exporting a replacement take under the old preview!
```sh
# 1. Stage disposable copies of Take A and Take B (padded/matched to identical byte size)
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-swap --action prepare \
  --scratch-dir "$RUN/faults/swap" --file-a "$QA_A" --file-b "$QA_B"

# 2. Open/queue $RUN/faults/swap/active/<name> in the target app and confirm Take A's preview

# 3. Atomically replace the active path with Take B while matching EXACT size and mtime_ns
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-swap --action execute \
  --manifest "$RUN/faults/swap/swap-manifest.json"

# 4. Trigger Export / Build / Convert in the target app and inspect the actual output bytes!
```
**Expected:** The app detects the content change before exporting or asks for deliberate relink — NEVER silently delivering Take B while displaying Take A's preview.

### Drill B · Path, Unicode, Same-Basename, Corrupt & Read-Only Gauntlet (`FAULT-02/06/07/08/09/12`)
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-gauntlet --action prepare \
  --scratch-dir "$RUN/faults/gauntlet" --source-file "$QA_SAMPLE"
# ... exercise same_basename_a vs same_basename_b, unicode_nfc vs unicode_nfd,
#     spaces_punctuation, long_path (>=225 chars), zero_byte/truncated while a valid doc is open,
#     and writing into readonly_dest_dir ...
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-gauntlet --action cleanup \
  --manifest "$RUN/faults/gauntlet/gauntlet-manifest.json"
```

### Drill C · Disposable Low-Space Quota Volume & Mid-Operation Detach (`FAULT-01/05`, macOS)
```sh
# Creates and mounts a tiny 8 MB HFS+ DMG strictly inside $RUN/faults/quota
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-quota --action prepare \
  --scratch-dir "$RUN/faults/quota" --size-mb 8
# ... export a >8 MB target to verify clean low-space error (no infinite retry loop, no truncated publish) ...
# ... or detach mid-read on a disposable copy to verify accurate I/O error (not "change output format") ...
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" fault-quota --action cleanup \
  --mount-point "$RUN/faults/quota/mnt_RUA_Quota_Scratch"
```

### Drill D · Privacy & Sensitive Path Redaction (`JOB-privacy-redaction`)
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" scan-redaction "$RUN/exports/bug-report-draft.json"
```
Flags any unredacted `/Users/<name>/`, `C:\Users\<name>\`, `/Volumes/<drive>`, email addresses, or token patterns inside user-facing feedback previews, local drafts, logs, or exported sidecars.
