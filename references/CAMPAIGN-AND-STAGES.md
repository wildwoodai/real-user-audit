# 12-Stage Campaign Lifecycle, Modes & Dual-Persona Rules

This reference defines the frozen pre-launch audit contract (`campaign_engine.py`), coverage modes, dual-persona testing rules, and independent review governance for `/real-user-audit` v2.0.

---

## 1. Coverage Modes

| Mode | Scope | Random Walks (`RAND-*`) | Rapid Bursts (`FAST-*`) | Soak (`SOAK`) |
| :--- | :--- | :---: | :---: | :---: |
| `smoke` | Setup, sentinel single controls, critical exports, core motion & review | `0` | `0` | `0h` |
| `quick` | Fast pre-check across core controls, 4 rapid bursts, 4 fault drills, motion & review | `0` | `4×10` | `0h` |
| `standard` | 100% single + pairwise (`t=2`) + dual-persona + 12 faults + 3 walks + 20 bursts | `3` | `10×(10,30)` | `0h` |
| `exhaustive` | Full Cartesian (`<= 64`) + `t=3`/`t=2` + dual-persona + 12 faults + 8 walks + 15-min soak | `8` | `10×(10,30)` | `0.25h` |
| `full` *(default)* | Full Cartesian (`<= 512`) + all 12 stages + 10 walks + 20 bursts + 30-min soak | `10` | `10×(10,30)` | `0.5h` |
| `brute` | `full` + 100 seeded 25-step random walks + 2-hour endurance soak | `100` | `10×(10,30)` | `2.0h` |
| `release` | `full` + 200 seeded random walks + paired baseline build comparison + 8–12h soak (`--hours`) | `200` | `10×(10,30)` | `8.0h` |

### Independent Audits vs. Matched-Seed Retests
- **Fresh independent audit:** Omit `--seed` and `--retest-from`. `campaign-draft` selects a fresh 48-bit random seed and seals it into `run.json`.
- **Bug-fix retest / paired build comparison:** Pass `--retest-from PREVIOUS_RUN` into a **new** run directory. This inherits the exact frozen seed and matching `RAND-*` sequences so `trials-compare PREVIOUS CANDIDATE` measures true deltas rather than noise.
- **Historical regression replay:** Pass `--history /path/to/history.jsonl` to inject prior confirmed defects into Stage 10 (`REG-*`) without resetting the fresh audit seed.

---

## 2. Dual-Persona Execution Rules

Execute every audit holding **two distinct user mental models** in mind:

### Persona A · The Impatient First-Time User
1. Follow visible labels, tooltips, and default buttons first (never rely on insider shortcuts).
2. Make a plausible wrong turn (e.g., open a picker and click Cancel / press Escape; enter an out-of-range or blank value; click a disabled-looking or unavailable option).
3. **Safe Repeat Idempotency:** Repeat a safe non-destructive command while feedback is pending or after it already succeeded (e.g., click *Add* or *Refresh* twice). Repeating an additive action must NEVER silently delete prior edits or lock controls.
4. **Scroll-Over-Control Trap:** Scroll vertically over inspector panels containing dropdowns/combo boxes/sliders; unfocused controls underneath the pointer must NEVER mutate silently.
5. **Copy, Tooltip & Privacy Audit:** Verify tooltips, platform/encoder claims, status badges, and error messages match actual live state, and run `scan-redaction` on feedback drafts and diagnostic previews.

### Persona B · The Demanding Power User
1. Make deliberate multi-item adjustments, verify exact frame/record/timecode identity across surfaces, save the project/document (**including omitting the file extension** in the OS save dialog), quit cleanly, cold-relaunch, reopen, and verify every adjustment and exported byte survived.
2. **Cross-Item Isolation (`JOB-isolation`):** Open Item A (custom settings) → Item B (distinct settings) → Item C sharing **the exact same basename as A in a different folder**; return to A, export all three, then repeat in reverse order. Zero cache or state leakage allowed.
3. **Third-Party Receiving-App Interop:** Never trust an in-app "Export complete!" banner. Reopen every exported artifact in an independent OS/third-party tool (`verify-export --full-decode --check-os-interop`) AND reopen it back inside the target app itself.

---

## 3. Immutable Frozen Plan & 6-State Honest Recording

```sh
# 1. Draft and review inferred expectations BEFORE opening the app
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-draft "$RUN" \
  --platform macos --build "MyApp 2.0 (sha)" --environment "macOS 15, Built-in XDR" \
  --mode full --inventory "$RUN/inventory.json"

# 2. Freeze immutable baseline (creates expected.jsonl + freeze.json)
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-freeze "$RUN"

# 3. Document newly discovered live controls BEFORE activating them
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-extra "$RUN" "$RUN/extra-controls.jsonl"

# 4. Record validated hash-chained observations
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-record "$RUN" "$RUN/batch.jsonl"

# 5. Report checked stage progress after EVERY stage
PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-progress "$RUN" --stage 2
```

### Strict Observation Schema

- **Pass record:**
  ```json
  {"ids":["SGL-001"],"status":"Pass","tested":true,"supported":true,"steps":["Click Play"],"actual":"Icon turns to Pause and barcoded frame advances 60 frames in 1.0s.","evidence":"evidence/play-burst.json"}
  ```
- **Fail record (with 5-tier diagnosis basis & optional crash flag):**
  ```json
  {"ids":["FAULT-04"],"status":"Fail","issue":"APP-001","title":"Silent wrong-take export after matched-mtime swap","severity":"High","confidence":"High","diagnosis_basis":"Observed behavior","proposed_cause":"Queue caches only path+size+mtime; internal verification pending.","start":"Item A queued and previewed","steps":["Swap Item B onto A path with identical size and mtime","Click Export"],"actual":"Export wrote 100% of Item B under Item A preview without warning.","impact":"Users can deliver the wrong file silently.","evidence":"evidence/swap-result.json"}
  ```
- **Crash record (mandatory 3-attempt replay):** Add `"crash": true` and `"attempts": ["Attempt 1: SIGABRT on Zoom", "Attempt 2: SIGABRT on Zoom", "Attempt 3: SIGABRT on Zoom"]`. Reports explicitly flag any crash with `len(attempts) != 3` as incomplete.
- **Delta-debugging a failing `RAND-*` walk:**
  ```sh
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$RUA" campaign-minimize "$RUN" --case RAND-004
  ```
  Replay the shortest candidate that still reproduces the bug and iterate until you reach a minimal reproducer.

---

## 4. Non-Destructive Triage (`review.json`) & Stage 11 Review Expiration

- Optional `RUN/review.json` can merge duplicate non-crash findings or refine reviewed severity/start text without altering immutable `results.jsonl`:
  ```json
  {"APP-009":{"merge_into":"APP-002","reason":"Same root control and trigger on second clip."}}
  ```
  Merging any `"crash": true` issue is mechanically rejected.
- **Stage 11 Blind Review (`REVIEW`):**
  1. Run `campaign-status "$RUN"` to read the exact `review_sample` (`revision`, `check_all`, `check_passes`).
  2. Spawn a fresh, non-forked reviewer (`Model: "inherit"`) with ONLY raw evidence and `blind-sample` (zero auditor narratives).
  3. Submit `REVIEW` alone via `campaign-record` including `reviewer`, `revision`, `check_all`, `check_passes`, and immutable review report `evidence`.
  4. **Automatic Expiration:** If any extra case or observation is recorded after `REVIEW`, `campaign_state(..., checked=True)` and `campaign-report` automatically downgrade `REVIEW` to `Inconclusive [Review sample expired]`.
