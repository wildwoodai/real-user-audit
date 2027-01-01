#!/usr/bin/env python3
"""Executive closeout & searchable HTML/Markdown/CSV report synthesizer for Real-User Audit v2.0.

Strictly stdlib-only Python 3.11+ and strictly read-only on the frozen audit run.
Generates:
  - AUDIT-SUMMARY.md         Executive recommendation (HOLD/CONDITIONAL/CLEAN), top findings,
                             12-stage progress matrix, 3-attempt crash audit, coverage limits
  - FINDINGS.md              Full categorized issues separating Observed Behavior from Proposed Cause
  - Review.html              Zero-CDN, offline searchable & filterable interactive review dashboard
  - All-checks.csv           Every scheduled & extra check with disposition, stage, issue & evidence
  - Failed-checks.csv        Every failing check with severity, confidence & diagnosis basis
  - Coverage-exceptions.csv  Every Partial / Blocked / Unavailable / Inconclusive / Untested row
  - Untested.csv             Remaining unrecorded checks
  - COVERAGE.json            Machine-readable completeness & disposition summary
  - Visual-comparisons.html  Filtered visual diff gallery excluding superseded/non-current panels
"""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from campaign_engine import (
    CONFIDENCES,
    SEVERITIES,
    STAGES,
    STATUSES,
    _latest_and_issues,
    apply_review_triage,
    campaign_progress,
    campaign_state,
    utc_now,
)


def _md_escape(val: Any) -> str:
    return str(val if val is not None else "").replace("|", "\\|").replace("\n", "<br>")


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in fieldnames})


def _render_review_html(
    *,
    title: str,
    manifest: dict[str, Any],
    recommendation: str,
    totals: Counter,
    issues_list: list[dict[str, Any]],
    all_rows: list[dict[str, Any]],
    stage_rows: list[dict[str, Any]],
) -> str:
    payload = {
        "title": title,
        "build": manifest.get("build", ""),
        "platform": manifest.get("platform", ""),
        "mode": manifest.get("mode", ""),
        "seed": manifest.get("seed", ""),
        "recommendation": recommendation,
        "totals": {s: totals[s] for s in (*STATUSES, "Untested")},
        "stages": stage_rows,
        "issues": issues_list,
        "checks": all_rows,
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    esc_title = html.escape(title)
    esc_rec = html.escape(recommendation)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc_title}</title>
<style>
:root {{
  --bg:#0f1216; --panel:#171c22; --panel2:#1e242c; --border:#2b3440;
  --text:#e6edf3; --muted:#9aa7b4; --accent:#6cb6ff;
  --crit:#ff5c77; --high:#ff8b5c; --med:#f2c94c; --low:#6cb6ff; --pass:#3fb950;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }}
header {{ padding:20px 24px; border-bottom:1px solid var(--border); background:var(--panel); display:flex; flex-wrap:wrap; gap:16px; justify-content:space-between; align-items:center; }}
h1 {{ margin:0; font-size:20px; }}
.meta {{ color:var(--muted); font-size:13px; margin-top:4px; }}
.rec {{ padding:6px 12px; border-radius:6px; font-weight:700; font-size:13px; letter-spacing:.03em; background:var(--panel2); border:1px solid var(--border); }}
.rec.HOLD {{ color:var(--crit); border-color:var(--crit); }}
.rec.CONDITIONAL {{ color:var(--med); border-color:var(--med); }}
.rec.CLEAN {{ color:var(--pass); border-color:var(--pass); }}
main {{ max-width:1400px; margin:0 auto; padding:20px 24px; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; margin-bottom:20px; }}
.kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:12px; }}
.kpi .label {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }}
.kpi .val {{ font-size:22px; font-weight:700; margin-top:4px; }}
.tabs {{ display:flex; gap:8px; margin-bottom:14px; }}
.tab {{ background:var(--panel); border:1px solid var(--border); color:var(--text); padding:8px 14px; border-radius:6px; cursor:pointer; font-size:13px; }}
.tab.active {{ background:var(--accent); color:#0b1017; border-color:var(--accent); font-weight:600; }}
.filters {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px; background:var(--panel); padding:12px; border:1px solid var(--border); border-radius:8px; }}
input,select {{ background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:7px 10px; font-size:13px; }}
input[type="search"] {{ flex:1; min-width:220px; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px 16px; margin-bottom:12px; }}
.card-head {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
.sev-Critical {{ background:rgba(255,92,119,.18); color:var(--crit); }}
.sev-High {{ background:rgba(255,139,92,.18); color:var(--high); }}
.sev-Medium {{ background:rgba(242,201,76,.18); color:var(--med); }}
.sev-Low {{ background:rgba(108,182,255,.18); color:var(--low); }}
.st-Pass {{ color:var(--pass); font-weight:600; }}
.st-Fail {{ color:var(--crit); font-weight:600; }}
.st-Blocked,.st-Unavailable,.st-Inconclusive,.st-Partial,.st-Untested {{ color:var(--med); }}
.grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:10px; }}
@media (max-width:860px) {{ .grid2 {{ grid-template-columns:1fr; }} }}
.box {{ background:var(--panel2); border-radius:6px; padding:10px 12px; font-size:13px; }}
.box h4 {{ margin:0 0 6px; font-size:11px; text-transform:uppercase; color:var(--muted); }}
table {{ width:100%; border-collapse:collapse; font-size:13px; background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; }}
th,td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
th {{ background:var(--panel2); color:var(--muted); font-size:12px; }}
code {{ background:var(--panel2); padding:1px 5px; border-radius:4px; font-size:12px; }}
a {{ color:var(--accent); text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>{esc_title}</h1>
    <div class="meta" id="metaLine"></div>
  </div>
  <div class="rec {esc_rec}" id="recBadge">RECOMMENDATION: {esc_rec}</div>
</header>
<main>
  <section class="kpis" id="kpis"></section>
  <div class="tabs">
    <button class="tab active" data-view="issues">Findings (<span id="issueCount">0</span>)</button>
    <button class="tab" data-view="checks">All Checks (<span id="checkCount">0</span>)</button>
    <button class="tab" data-view="stages">12-Stage Breakdown</button>
  </div>
  <div class="filters">
    <input type="search" id="q" placeholder="Search ID, title, area, steps, evidence, diagnosis basis...">
    <select id="sevFilter"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
    <select id="statusFilter"><option value="">All statuses</option><option>Pass</option><option>Fail</option><option>Partial</option><option>Blocked</option><option>Unavailable</option><option>Inconclusive</option><option>Untested</option></select>
    <select id="stageFilter"><option value="">All stages</option></select>
    <label style="display:flex;align-items:center;gap:6px;font-size:13px;"><input type="checkbox" id="crashOnly"> Crashes only</label>
  </div>
  <div id="content"></div>
</main>
<script>
const DATA = {data_json};
let activeView = "issues";
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]));
document.getElementById("metaLine").textContent = `${{DATA.platform}} · Build: ${{DATA.build}} · Mode: ${{DATA.mode}} · Seed: ${{DATA.seed}}`;
document.getElementById("issueCount").textContent = DATA.issues.length;
document.getElementById("checkCount").textContent = DATA.checks.length;

const stageSel = document.getElementById("stageFilter");
DATA.stages.forEach(s => {{
  const o = document.createElement("option");
  o.value = String(s.stage);
  o.textContent = `Stage ${{s.stage}}: ${{s.name}}`;
  stageSel.appendChild(o);
}});

const kpiItems = [
  ["Findings", DATA.issues.length],
  ["Pass", DATA.totals.Pass || 0],
  ["Fail", DATA.totals.Fail || 0],
  ["Inconclusive", DATA.totals.Inconclusive || 0],
  ["Blocked", DATA.totals.Blocked || 0],
  ["Unavailable", DATA.totals.Unavailable || 0],
  ["Untested", DATA.totals.Untested || 0],
];
document.getElementById("kpis").innerHTML = kpiItems.map(([k,v]) => `<div class="kpi"><div class="label">${{esc(k)}}</div><div class="val">${{esc(v)}}</div></div>`).join("");

function render() {{
  const q = document.getElementById("q").value.trim().toLowerCase();
  const sev = document.getElementById("sevFilter").value;
  const st = document.getElementById("statusFilter").value;
  const stg = document.getElementById("stageFilter").value;
  const crashOnly = document.getElementById("crashOnly").checked;
  const host = document.getElementById("content");

  if (activeView === "stages") {{
    host.innerHTML = `<table><thead><tr><th>Stage</th><th>Recorded</th><th>Pass</th><th>Fail</th><th>Partial</th><th>Blocked</th><th>Unavailable</th><th>Inconclusive</th><th>Untested</th><th>Findings</th></tr></thead><tbody>` +
      DATA.stages.map(s => `<tr><td><strong>Stage ${{s.stage}}</strong> · ${{esc(s.name)}}</td><td>${{s.recorded}}/${{s.total}}</td><td class="st-Pass">${{s.counts.Pass}}</td><td class="st-Fail">${{s.counts.Fail}}</td><td>${{s.counts.Partial}}</td><td>${{s.counts.Blocked}}</td><td>${{s.counts.Unavailable}}</td><td>${{s.counts.Inconclusive}}</td><td>${{s.counts.Untested}}</td><td>${{s.distinct_findings}}</td></tr>`).join("") +
      `</tbody></table>`;
    return;
  }}

  if (activeView === "issues") {{
    const list = DATA.issues.filter(it => {{
      if (sev && it.severity !== sev) return false;
      if (crashOnly && !it.crash) return false;
      if (stg !== "" && !(it.stages || []).includes(Number(stg))) return false;
      if (q && !JSON.stringify(it).toLowerCase().includes(q)) return false;
      return true;
    }});
    if (!list.length) {{ host.innerHTML = `<div class="card">No findings match the current filter.</div>`; return; }}
    host.innerHTML = list.map(it => `
      <div class="card">
        <div class="card-head">
          <div><code>${{esc(it.issue)}}</code> <strong>${{esc(it.title)}}</strong></div>
          <div>
            <span class="badge sev-${{esc(it.severity)}}">${{esc(it.severity)}}</span>
            <span class="badge" style="background:var(--panel2);color:var(--muted)">${{esc(it.confidence)}} confidence</span>
            ${{it.crash ? `<span class="badge sev-Critical">CRASH (${{(it.attempts||[]).length}}/3 attempts)</span>` : ""}}
          </div>
        </div>
        <div class="grid2">
          <div class="box">
            <h4>Observed Behavior (Immutable Evidence)</h4>
            <div><strong>Start:</strong> ${{esc(it.start)}}</div>
            <div><strong>Steps:</strong> ${{esc((it.steps||[]).join(" → "))}}</div>
            <div><strong>Actual:</strong> ${{esc(it.actual)}}</div>
            <div><strong>Impact:</strong> ${{esc(it.impact)}}</div>
            <div><strong>Evidence:</strong> <code>${{esc(it.evidence)}}</code></div>
          </div>
          <div class="box">
            <h4>Diagnosis Classification & Scope</h4>
            <div><strong>Diagnosis basis:</strong> <code>${{esc(it.diagnosis_basis || "Observed behavior")}}</code></div>
            <div><strong>Proposed cause:</strong> ${{esc(it.proposed_cause || "Unverified — observed behavior only.")}}</div>
            <div><strong>Cases (${{(it.ids||[]).length}}):</strong> <code>${{esc((it.ids||[]).join(", "))}}</code></div>
            ${{it.evidence_problem ? `<div class="st-Fail"><strong>Evidence warning:</strong> ${{esc(it.evidence_problem)}}</div>` : ""}}
          </div>
        </div>
      </div>`).join("");
    return;
  }}

  const rows = DATA.checks.filter(c => {{
    if (st && c.status !== st) return false;
    if (stg !== "" && String(c.stage) !== stg) return false;
    if (q && !JSON.stringify(c).toLowerCase().includes(q)) return false;
    return true;
  }});
  host.innerHTML = `<table><thead><tr><th>Case ID</th><th>Stage</th><th>Area</th><th>Status</th><th>Issue</th><th>Actual</th><th>Evidence</th></tr></thead><tbody>` +
    rows.slice(0, 1500).map(c => `<tr><td><code>${{esc(c.id)}}</code></td><td>${{c.stage}}</td><td>${{esc(c.area)}}</td><td class="st-${{esc(c.status)}}">${{esc(c.status)}}</td><td>${{c.issue ? `<code>${{esc(c.issue)}}</code>` : "—"}}</td><td>${{esc(c.actual)}}</td><td>${{c.evidence ? `<code>${{esc(c.evidence)}}</code>` : "—"}}</td></tr>`).join("") +
    `</tbody></table>`;
}}

document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => {{
  document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  activeView = btn.dataset.view;
  render();
}}));
["q","sevFilter","statusFilter","stageFilter","crashOnly"].forEach(id => document.getElementById(id).addEventListener("input", render));
render();
</script>
</body>
</html>
"""


def _render_visual_gallery_html(title: str, panels: list[dict[str, Any]], filtered_out: int) -> str:
    esc_title = html.escape(title)
    cards = []
    for p in panels:
        cards.append(
            f"<div class='card'><div><code>{html.escape(p['case_id'])}</code> · "
            f"<strong>{html.escape(p['status'])}</strong> · {html.escape(p.get('metric_summary', ''))}</div>"
            f"<div class='path'><code>{html.escape(p['image_path'])}</code></div></div>"
        )
    body = "\n".join(cards) if cards else "<p>No current visual diff panels recorded in ledger.</p>"
    return (
        f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{esc_title} · Visual Comparisons</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0f1216;color:#e6edf3;padding:20px;}"
        ".card{background:#171c22;border:1px solid #2b3440;border-radius:8px;padding:12px;margin:10px 0;}"
        ".meta{color:#9aa7b4;margin-bottom:14px;}code{background:#1e242c;padding:2px 6px;border-radius:4px;}</style>"
        f"</head><body><h1>{esc_title} · Current Visual Comparisons</h1>"
        f"<div class='meta'>Showing {len(panels)} current ledger-referenced panels (excluded {filtered_out} superseded/orphan panels).</div>"
        f"{body}</body></html>\n"
    )


def synthesize_campaign_reports(
    run_dir: str | Path,
    *,
    out_dir: str | Path | None = None,
    title: str | None = None,
) -> dict[str, Any]:
    """Read a frozen run strictly read-only and emit the complete executive closeout package."""
    folder = Path(run_dir).expanduser().resolve()
    dest = Path(out_dir).expanduser().resolve() if out_dir is not None else folder
    dest.mkdir(parents=True, exist_ok=True)

    manifest = json.loads((folder / "run.json").read_text(encoding="utf-8-sig"))
    seal = json.loads((folder / "freeze.json").read_text(encoding="utf-8-sig"))
    cases, raw_entries = campaign_state(folder, checked=True)
    entries, triage_notes = apply_review_triage(folder, raw_entries)
    latest, issues_map, totals = _latest_and_issues(cases, entries)
    prog = campaign_progress(folder)

    report_title = title or f"{manifest.get('platform', 'app').upper()} Real-User Audit · {manifest.get('build', '')}"

    # Sort issues by severity then issue ID
    issues_list: list[dict[str, Any]] = []
    for ikey, e in sorted(
        issues_map.items(),
        key=lambda kv: (SEVERITIES.index(kv[1]["severity"]), kv[0]),
    ):
        item = dict(e)
        item["stages"] = sorted({cases[cid]["stage"] for cid in (e.get("ids") or []) if cid in cases})
        issues_list.append(item)

    sev_counts = Counter(i["severity"] for i in issues_list)
    crash_issues = [i for i in issues_list if i.get("crash")]
    incomplete_crashes = [i["issue"] for i in crash_issues if len(i.get("attempts") or []) != 3]
    invalid_evidence = [e for e in entries if e.get("evidence_problem")]
    review_rec = latest.get("REVIEW")
    review_passed = bool(review_rec and review_rec.get("status") == "Pass")

    if sev_counts["Critical"] > 0 or sev_counts["High"] > 0 or crash_issues:
        recommendation = "HOLD"
    elif (
        sev_counts["Medium"] > 0
        or totals["Untested"] > 0
        or totals["Inconclusive"] > 0
        or totals["Partial"] > 0
        or not review_passed
        or invalid_evidence
    ):
        recommendation = "CONDITIONAL"
    else:
        recommendation = "CLEAN"

    # Build row tables
    all_rows: list[dict[str, Any]] = []
    failed_rows: list[dict[str, Any]] = []
    exception_rows: list[dict[str, Any]] = []
    untested_rows: list[dict[str, Any]] = []

    for cid, c in sorted(cases.items(), key=lambda kv: (kv[1]["stage"], kv[0])):
        rec = latest.get(cid)
        st = rec["status"] if rec else "Untested"
        row = {
            "id": cid,
            "stage": c["stage"],
            "stage_name": STAGES[c["stage"]],
            "area": c["area"],
            "status": st,
            "issue": (rec or {}).get("issue", ""),
            "severity": (rec or {}).get("severity", ""),
            "confidence": (rec or {}).get("confidence", ""),
            "diagnosis_basis": (rec or {}).get("diagnosis_basis", ""),
            "actual": (rec or {}).get("actual", ""),
            "evidence": (rec or {}).get("evidence", ""),
            "expected": c["expected"],
        }
        all_rows.append(row)
        if st == "Fail":
            failed_rows.append(row)
        elif st != "Pass":
            exception_rows.append(row)
        if st == "Untested":
            untested_rows.append(row)

    # Filter visual diff panels to strictly CURRENT ledger references (exclude superseded/orphan files)
    current_visual_panels: list[dict[str, Any]] = []
    referenced_visuals: set[str] = set()
    for cid, rec in sorted(latest.items()):
        vo = rec.get("visual_oracle")
        if isinstance(vo, dict) and vo.get("diff_contact_sheet"):
            img_p = str(vo["diff_contact_sheet"])
            referenced_visuals.add(Path(img_p).name)
            m = vo.get("metrics") or {}
            metric_txt = ", ".join(f"{k}={v}" for k, v in list(m.items())[:4])
            current_visual_panels.append(
                {"case_id": cid, "status": rec["status"], "image_path": img_p, "metric_summary": metric_txt}
            )
    disk_diff_files = {p.name for p in folder.glob("**/*diff*.png")}
    superseded_count = len(disk_diff_files - referenced_visuals)

    # Write CSVs
    csv_cols = [
        "id",
        "stage",
        "stage_name",
        "area",
        "status",
        "issue",
        "severity",
        "confidence",
        "diagnosis_basis",
        "actual",
        "evidence",
        "expected",
    ]
    _write_csv(dest / "All-checks.csv", csv_cols, all_rows)
    _write_csv(dest / "Failed-checks.csv", csv_cols, failed_rows)
    _write_csv(dest / "Coverage-exceptions.csv", csv_cols, exception_rows)
    _write_csv(dest / "Untested.csv", csv_cols, untested_rows)

    # Write AUDIT-SUMMARY.md
    summary_md: list[str] = [
        f"# {report_title}",
        "",
        f"Generated {utc_now()} · Platform `{manifest.get('platform')}` · Mode `{manifest.get('mode')}` · Seed `{manifest.get('seed')}` ({manifest.get('seed_source', 'recorded')})",
        "",
        f"**Release recommendation: {recommendation}.**",
        "",
        f"- **Scheduled checks:** {len(cases)} total · " + " · ".join(f"{s}: {totals[s]}" for s in (*STATUSES, "Untested")),
        f"- **Distinct issues:** {len(issues_list)} · " + " · ".join(f"{s}: {sev_counts[s]}" for s in SEVERITIES),
        f"- **Independent Stage 11 review:** `{review_rec['status'] if review_rec else 'Untested'}`"
        + (f" (reviewer: `{review_rec.get('reviewer')}`)" if review_rec and review_rec.get("reviewer") else ""),
        f"- **Frozen baseline:** `{seal['frozen_utc']}` · expected SHA-256 `{seal['expected_sha256']}`",
        "",
        "## What Matters First (Critical & High Findings)",
        "",
    ]
    top_issues = [i for i in issues_list if i["severity"] in ("Critical", "High")]
    if top_issues:
        summary_md.append("| Issue | Severity | Confidence | Diagnosis Basis | Observed Behavior | Evidence |")
        summary_md.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for i in top_issues:
            summary_md.append(
                f"| `{_md_escape(i['issue'])}` | {i['severity']} | {i.get('confidence','')} | "
                f"`{_md_escape(i.get('diagnosis_basis','Observed behavior'))}` | "
                f"{_md_escape(i['title'])} — {_md_escape(i['actual'])} | `{_md_escape(i.get('evidence',''))}` |"
            )
    else:
        summary_md.append("No Critical or High findings recorded.")

    summary_md.extend(["", "## 12-Stage Progress Matrix", ""])
    for line in prog["summary_lines"]:
        summary_md.append(f"- {line}")

    summary_md.extend(["", "## Crash Register (3-Attempt Protocol)", ""])
    if not crash_issues:
        summary_md.append("No application crash was recorded in observed checks.")
    else:
        summary_md.append("| Issue | Severity | Attempts | 3-Attempt Complete | Title | Evidence |")
        summary_md.append("| :--- | :--- | :---: | :---: | :--- | :--- |")
        for ci in crash_issues:
            att_n = len(ci.get("attempts") or [])
            summary_md.append(
                f"| `{_md_escape(ci['issue'])}` | {ci['severity']} | {att_n} | "
                f"{'Yes' if att_n == 3 else 'NO (Incomplete)'} | {_md_escape(ci['title'])} | `{_md_escape(ci.get('evidence',''))}` |"
            )

    if triage_notes:
        summary_md.extend(["", "## Non-Destructive Review Triage (`review.json`)", "", *triage_notes])

    if invalid_evidence:
        summary_md.extend(["", f"## Integrity Warnings ({len(invalid_evidence)} invalid finding evidence entries)", ""])
        for bad in invalid_evidence:
            summary_md.append(f"- `{bad.get('issue')}` ({bad.get('ids')}): {bad.get('evidence_problem')}")

    (dest / "AUDIT-SUMMARY.md").write_text("\n".join(summary_md) + "\n", encoding="utf-8")

    # Write FINDINGS.md (strictly separating Observed Behavior from Proposed Source Cause)
    findings_md: list[str] = [
        f"# Findings Catalog — {report_title}",
        "",
        "Every entry strictly separates **Observed Behavior** (reproducible user steps + immutable evidence) from **Proposed Source Cause** (explicit diagnosis basis and verification limits).",
        "",
        "| Issue | Severity | Confidence | Cases | Diagnosis Basis | Title |",
        "| :--- | :--- | :--- | :---: | :--- | :--- |",
    ]
    for i in issues_list:
        findings_md.append(
            f"| `{_md_escape(i['issue'])}` | {i['severity']} | {i.get('confidence','')} | "
            f"{len(i.get('ids') or [])} | `{_md_escape(i.get('diagnosis_basis','Observed behavior'))}` | {_md_escape(i['title'])} |"
        )
    findings_md.append("")
    for i in issues_list:
        steps_s = " -> ".join(i.get("steps") or []) if isinstance(i.get("steps"), list) else str(i.get("steps") or "")
        findings_md.extend(
            [
                f"## {i['issue']} — {i['title']}",
                "",
                f"- **Severity:** {i['severity']} · **Confidence:** {i.get('confidence','')} · **Crash:** {'Yes' if i.get('crash') else 'No'} · **Cases:** `{', '.join(i.get('ids') or [])}`",
                f"- **Observed Start:** {i.get('start','')}",
                f"- **Observed Steps:** {steps_s}",
                f"- **Observed Actual:** {i.get('actual','')}",
                f"- **Customer Impact:** {i.get('impact','')}",
                f"- **Evidence:** `{i.get('evidence','')}` (SHA-256 `{i.get('evidence_sha256','')}`)",
                f"- **Diagnosis Basis:** `{i.get('diagnosis_basis', 'Observed behavior')}`",
                f"- **Proposed Source Cause / Limits:** {i.get('proposed_cause', 'Not yet attributed in code — observed behavior only.')}",
                "",
            ]
        )
    (dest / "FINDINGS.md").write_text("\n".join(findings_md) + "\n", encoding="utf-8")

    # Write Review.html & Visual-comparisons.html
    (dest / "Review.html").write_text(
        _render_review_html(
            title=report_title,
            manifest=manifest,
            recommendation=recommendation,
            totals=totals,
            issues_list=issues_list,
            all_rows=all_rows,
            stage_rows=prog["stages"],
        ),
        encoding="utf-8",
    )
    (dest / "Visual-comparisons.html").write_text(
        _render_visual_gallery_html(report_title, current_visual_panels, superseded_count),
        encoding="utf-8",
    )

    coverage = {
        "generated_utc": utc_now(),
        "run_dir": str(folder),
        "out_dir": str(dest),
        "recommendation": recommendation,
        "total_cases": len(cases),
        "recorded_cases": len(cases) - totals["Untested"],
        "totals": {s: totals[s] for s in (*STATUSES, "Untested")},
        "distinct_issues": len(issues_list),
        "severity_counts": {s: sev_counts[s] for s in SEVERITIES},
        "crash_issues": len(crash_issues),
        "incomplete_crash_replays": incomplete_crashes,
        "invalid_evidence_count": len(invalid_evidence),
        "review_passed": review_passed,
        "visual_panels_current": len(current_visual_panels),
        "visual_panels_superseded_excluded": superseded_count,
        "artifacts": {
            "summary_md": str(dest / "AUDIT-SUMMARY.md"),
            "findings_md": str(dest / "FINDINGS.md"),
            "review_html": str(dest / "Review.html"),
            "visual_gallery_html": str(dest / "Visual-comparisons.html"),
            "all_checks_csv": str(dest / "All-checks.csv"),
            "failed_checks_csv": str(dest / "Failed-checks.csv"),
            "coverage_exceptions_csv": str(dest / "Coverage-exceptions.csv"),
            "untested_csv": str(dest / "Untested.csv"),
        },
    }
    (dest / "COVERAGE.json").write_text(json.dumps(coverage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return coverage
