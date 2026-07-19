#!/usr/bin/env python3
"""
Apple Intelligence Report Parsed
Tool by Bhargav Rathod (malwr4n6)
================================================
Parses Apple Intelligence Report JSON files and produces forensic-ready
output in CSV, TXT, and HTML formats.

Output columns (in order):
  Timestamp (UTC), Timestamp (Local), Event ID, User Trigger,
  Source App, Request, Response

Output files:
  1. apple_intelligence_parsed.csv
  2. apple_intelligence_parsed.txt
  3. apple_intelligence_parsed.html

Usage:
  python parse_apple_intelligence.py [input_file.json]
"""

import json
import csv
import re
import os
import sys
import html as html_mod
from datetime import datetime, timezone, timedelta
from collections import Counter

IST = timezone(timedelta(hours=5, minutes=30))
DEFAULT_INPUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "Apple_Intelligence_Report8March.json"
)

USE_CASE_TRIGGER_MAP = {
    "summarization": "Summarize",
    "synopsis": "Summarize",
    "text_summarizer": "Summarize",
    "textComposition.OpenEndedTone": "Compose",
    "textComposition.OpenEndedToneQueryResponseV2": "Compose",
    "writingTools.compose": "Compose",
    "textComposition.TakeawaysTransform": "Key Points",
    "takeaways_transform": "Key Points",
    "textComposition.BulletsTransform": "List",
    "bullets_transform": "List",
    "textComposition.TablesTransform": "Table",
    "tables_transform": "Table",
    "GenerativeAssistant.knowledge": "Knowledge",
    "GenerativeAssistant.knowledgeFallback": "Knowledge",
    "GenerativeAssistant.composition": "Compose",
    "GenerativeAssistant.visualIntelligenceCamera": "Visual Intelligence",
    "VisualGeneration.GenerativePlayground": "Image Generation",
    "memoryCreation": "Memory Creation",
    "photos_memories": "Memory Creation",
}

CLIENT_APP_MAP = {
    "com.apple.siri": "Siri",
    "com.apple.WritingToolsUIService": "Writing Tools",
    "com.apple.GenerativePlaygroundApp": "Image Playground",
    "com.apple.mobileslideshow": "Photos",
    "com.apple.mobilesafari": "Safari",
    "com.apple.mail": "Mail",
    "com.apple.mobilemail": "Mail",
    "com.apple.MobileSMS": "Messages",
    "com.apple.Notes": "Notes",
}


def epoch_to_utc(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError, TypeError):
        return str(ts)


def epoch_to_local(ts):
    try:
        return datetime.fromtimestamp(ts, tz=IST).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError, TypeError):
        return str(ts)


def extract_user_trigger(use_case, prompt_text, model):
    uc = use_case or ""
    for key, trigger in USE_CASE_TRIGGER_MAP.items():
        if key in uc:
            return trigger
    if model:
        for key, trigger in USE_CASE_TRIGGER_MAP.items():
            if key in model:
                return trigger
    if prompt_text and "templateID:" in prompt_text:
        m = re.search(r'templateID:\s*"([^"]+)"', prompt_text)
        if m:
            for key, trigger in USE_CASE_TRIGGER_MAP.items():
                if key in m.group(1):
                    return trigger
    if "VisualGeneration" in uc:
        return "Image Generation"
    if "GenerativeAssistant" in uc:
        return "Assistant"
    return uc if uc else "Unknown"


def extract_source_app(client_id, use_case):
    if client_id:
        for key, name in CLIENT_APP_MAP.items():
            if key in client_id:
                return name
        return client_id
    if use_case:
        if "safari" in use_case.lower():
            return "Safari"
        if "photo" in use_case.lower() or "memory" in use_case.lower():
            return "Photos"
    return ""


def extract_request(prompt_text):
    if not prompt_text:
        return ""
    s = prompt_text.strip()
    if s == "<image>":
        return "<image input>"
    if s.startswith("PromptTemplateInfo("):
        return _extract_from_template(s)
    if s.startswith("{") and '"prompt"' in s:
        try:
            parts = s.split("<n>", 1)
            obj = json.loads(parts[0])
            base = obj.get("prompt", "")
            orig = obj.get("originalText", "")
            r = base
            if orig:
                r += f" [on: {orig[:80]}...]" if len(orig) > 80 else f" [on: {orig}]"
            if len(parts) > 1:
                r += f" >> {parts[1]}"
            return r
        except json.JSONDecodeError:
            pass
    return s.replace("<n>", " | ")


def _extract_from_template(text):
    vb = re.search(r'variableBindings:\s*\[(.+?)\],\s*locale:', text, re.DOTALL)
    if vb:
        pairs = re.findall(r'"(\w+)":\s*"((?:[^"\\]|\\.)*)"', vb.group(1))
        parts = {}
        for k, v in pairs:
            if v and v.strip():
                parts[k] = v.replace("\\n", " ").replace("<n>", " ").strip()
        for k in ["userPrompt", "prompt", "userContent", "doc", "freeformStoryPromptQuery"]:
            if k in parts and parts[k]:
                val = parts[k]
                return val[:200] + "..." if len(val) > 200 else val
    matches = re.findall(r'string:\s*"((?:[^"\\]|\\.){10,})"', text)
    if matches:
        best = max(matches, key=len)
        return (best[:200] + "...").replace("<n>", " ") if len(best) > 200 else best.replace("<n>", " ")
    return "(template-based prompt)"


def extract_response(response_text):
    if not response_text:
        return ""
    s = response_text.strip()
    if s == "<tool-call>":
        return "<tool action triggered>"
    if "<image>" in s:
        t = s.replace("<image>", "").strip()
        return t if t else "<image generated>"
    if s.startswith("<file>"):
        t = s.replace("<file>", "").strip()
        try:
            return json.loads(t).get("content", t)
        except json.JSONDecodeError:
            return t if t else "<file generated>"
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            c = obj.get("content", "") or obj.get("body", "") or obj.get("summary", "")
            return c[:500] + "..." if len(c) > 500 else c
        except json.JSONDecodeError:
            pass
    return s[:500] + "..." if len(s) > 500 else s


def detect_platform(records):
    """Detect if report is from iOS/iPadOS or macOS based on Visual Intelligence trigger."""
    for r in records:
        if r.get("user_trigger") == "Visual Intelligence":
            return "iOS or iPadOS"
    return "macOS"


def parse_report(input_file):
    with open(input_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    model_reqs = data.get("modelRequests", [])
    pcc_reqs = data.get("privateCloudComputeRequests", [])
    records = []

    for e in model_reqs:
        ts = e.get("timestamp", 0)
        prompt = e.get("prompt", "")
        records.append({
            "timestamp_utc": epoch_to_utc(ts),
            "timestamp_local": epoch_to_local(ts),
            "timestamp_raw": ts,
            "event_id": e.get("identifier", ""),
            "user_trigger": extract_user_trigger(e.get("useCase", ""), prompt, e.get("model", "")),
            "source_app": extract_source_app(e.get("clientIdentifier", ""), e.get("useCase", "")),
            "request": extract_request(prompt),
            "response": extract_response(e.get("response", "")),
            "model": e.get("model", ""),
            "use_case": e.get("useCase", ""),
            "record_type": "Model_Request",
        })

    for e in pcc_reqs:
        ts = e.get("timestamp", 0)
        pipeline = e.get("pipelineKind", "")
        params = {}
        try:
            params = json.loads(e.get("pipelineParameters", "{}"))
        except (json.JSONDecodeError, TypeError):
            pass
        adapter = params.get("adapter", "")
        model = params.get("model", "")
        nodes = e.get("nodes", [])
        validated = sum(1 for n in nodes if n.get("nodeState") == "Validated")
        records.append({
            "timestamp_utc": epoch_to_utc(ts),
            "timestamp_local": epoch_to_local(ts),
            "timestamp_raw": ts,
            "event_id": e.get("requestId", ""),
            "user_trigger": extract_user_trigger("", "", adapter),
            "source_app": f"PCC ({pipeline})",
            "request": f"Pipeline: {pipeline}",
            "response": f"Adapter: {adapter}, Model: {model}, Nodes: {len(nodes)} ({validated} validated)",
            "model": model,
            "use_case": pipeline,
            "record_type": "PCC_Request",
        })

    return records, len(model_reqs), len(pcc_reqs)


CSV_HEADERS = [
    "Timestamp (UTC)", "Timestamp (Local)", "Event ID",
    "User Trigger", "Use Case (Raw)", "Source App", "Request", "Response",
    "Model", "Record Type"
]


def write_csv(records, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, quoting=csv.QUOTE_ALL)
        w.writerow(["# Apple Intelligence Report Parsed - Tool by Bhargav Rathod (malwr4n6)"])
        w.writerow(CSV_HEADERS)
        for r in records:
            w.writerow([
                r["timestamp_utc"], r["timestamp_local"], r["event_id"],
                r["user_trigger"], r["use_case"], r["source_app"],
                r["request"], r["response"],
                r["model"], r["record_type"],
            ])
    print(f"  [+] CSV:  {path} ({len(records)} rows)")


def _trunc(text, n=120):
    if not text:
        return ""
    c = text.replace("\n", " ").replace("\r", "")
    return c[:n] + "..." if len(c) > n else c


def write_txt(records, mc, pc, input_file, path):
    now = datetime.now(tz=IST).strftime("%Y-%m-%d %H:%M:%S IST")
    platform = detect_platform(records)
    L = []
    w = L.append
    w("=" * 100)
    w("  APPLE INTELLIGENCE REPORT PARSED")
    w("  Tool by Bhargav Rathod (malwr4n6)")
    w("=" * 100)
    w(f"  Source     : {os.path.basename(input_file)}")
    w(f"  Platform   : This report was exported from {platform}")
    w(f"  Generated  : {now}")
    w(f"  Model Requests : {mc}  |  PCC Requests : {pc}  |  Total : {len(records)}")
    if records:
        sr = sorted(records, key=lambda x: x["timestamp_raw"])
        w(f"  Time Range (UTC)   : {sr[0]['timestamp_utc']} -> {sr[-1]['timestamp_utc']}")
        w(f"  Time Range (Local) : {sr[0]['timestamp_local']} -> {sr[-1]['timestamp_local']}")
    w("=" * 100)
    w("")
    w("-" * 100)
    w("  ALL RECORDS (Chronological)")
    w("-" * 100)
    w("")
    for i, r in enumerate(records, 1):
        w(f"  [{i:03d}] UTC: {r['timestamp_utc']}  |  Local: {r['timestamp_local']}")
        w(f"        Event ID       : {r['event_id']}")
        w(f"        User Trigger   : {r['user_trigger']}")
        w(f"        Use Case (Raw) : {r['use_case']}")
        w(f"        Source App     : {r['source_app']}")
        if r["request"]:
            w(f"        Request      : {_trunc(r['request'])}")
        if r["response"]:
            w(f"        Response     : {_trunc(r['response'])}")
        w(f"        Model        : {r['model']}")
        w("")
    w("-" * 100)
    w("  STATISTICS")
    w("-" * 100)
    w("")
    mr = [r for r in records if r["record_type"] == "Model_Request"]
    for label, key in [("User Trigger", "user_trigger"), ("Source App", "source_app"), ("Model", "model")]:
        ctr = Counter(r[key] for r in mr if r[key])
        w(f"  By {label}:")
        for v, c in ctr.most_common():
            w(f"    {c:4d}  {v}")
        w("")
    w("=" * 100)
    w("  END OF REPORT")
    w("=" * 100)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print(f"  [+] TXT:  {path}")


def write_html(records, mc, pc, input_file, path):
    now = datetime.now(tz=IST).strftime("%Y-%m-%d %H:%M:%S IST")
    platform = detect_platform(records)
    mr = [r for r in records if r["record_type"] == "Model_Request"]
    pr = [r for r in records if r["record_type"] == "PCC_Request"]
    h = html_mod.escape

    triggers = sorted(set(r["user_trigger"] for r in mr))
    apps = sorted(set(r["source_app"] for r in mr if r["source_app"]))
    trig_opts = "\n".join(f'            <option value="{h(t)}">{h(t)}</option>' for t in triggers)
    app_opts = "\n".join(f'            <option value="{h(a)}">{h(a)}</option>' for a in apps)

    mrows = ""
    for r in mr:
        tc = r["user_trigger"].replace(" ", "")
        req = h(r["request"]).replace("\n", "<br>")
        resp = h(r["response"]).replace("\n", "<br>")
        mrows += f"""      <tr data-trigger="{h(r['user_trigger'])}" data-app="{h(r['source_app'])}">
        <td class="sel"><input type="checkbox" class="row-check"></td>
        <td class="ts">{h(r['timestamp_utc'])}</td>
        <td class="ts">{h(r['timestamp_local'])}</td>
        <td class="eid">{h(r['event_id'])}</td>
        <td><span class="trigger-badge trigger-{tc}">{h(r['user_trigger'])}</span></td>
        <td class="raw-uc">{h(r['use_case'])}</td>
        <td>{h(r['source_app'])}</td>
        <td class="req">{req}</td>
        <td class="resp">{resp}</td>
      </tr>
"""

    prows = ""
    for r in pr:
        tc = r["user_trigger"].replace(" ", "")
        prows += f"""      <tr>
        <td class="sel"><input type="checkbox" class="row-check"></td>
        <td class="ts">{h(r['timestamp_utc'])}</td>
        <td class="ts">{h(r['timestamp_local'])}</td>
        <td class="eid">{h(r['event_id'])}</td>
        <td><span class="trigger-badge trigger-{tc}">{h(r['user_trigger'])}</span></td>
        <td class="raw-uc">{h(r['use_case'])}</td>
        <td>{h(r['source_app'])}</td>
        <td class="req">{h(r['request'])}</td>
        <td class="resp">{h(r['response'])}</td>
      </tr>
"""

    pcc_html = ""
    if pr:
        pcc_html = f"""
<div class="section">
  <div class="section-title">Private Cloud Compute (PCC) Requests</div>
  <div style="overflow-x:auto;">
  <table>
    <thead>
      <tr>
        <th style="width:30px;"></th>
        <th>Timestamp (UTC)</th><th>Timestamp (Local)</th>
        <th>Event ID</th><th>User Trigger</th><th>Use Case (Raw)</th>
        <th>Source App</th><th>Request</th><th>Response</th>
      </tr>
    </thead>
    <tbody>
{prows}    </tbody>
  </table>
  </div>
</div>"""

    out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Apple Intelligence Report Parsed</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Helvetica Neue', sans-serif;
    background: #f5f5f7; color: #1d1d1f; padding: 20px;
  }}
  .header {{
    text-align:center; padding:30px 20px; background:white;
    border-radius:12px; margin-bottom:20px; box-shadow:0 1px 3px rgba(0,0,0,0.1);
  }}
  .header h1 {{ font-size:22px; font-weight:600; margin-bottom:4px; }}
  .header .author {{ font-size:13px; color:#636366; margin-bottom:8px; }}
  .header .meta {{ font-size:13px; color:#86868b; margin-top:6px; }}
  .stats {{
    display:flex; gap:12px; justify-content:center; margin:16px 0 0; flex-wrap:wrap;
  }}
  .stat-badge {{
    padding:6px 14px; border-radius:20px; font-size:12px; font-weight:500;
  }}
  .stat-badge.blue {{ background:#007aff; color:white; }}
  .stat-badge.green {{ background:#34c759; color:white; }}
  .stat-badge.orange {{ background:#ff9500; color:white; }}
  .section {{
    background:white; border-radius:12px; margin-bottom:20px;
    box-shadow:0 1px 3px rgba(0,0,0,0.1); overflow:hidden;
  }}
  .section-title {{
    padding:16px 20px; font-size:16px; font-weight:600;
    border-bottom:1px solid #e5e5ea; background:#fafafa;
  }}
  .platform-banner {{
    padding:10px 20px; font-size:13px; font-weight:500;
    border-bottom:1px solid #e5e5ea; background:#eef6ff; color:#1e40af;
  }}
  .toolbar {{
    padding:10px 20px; border-bottom:1px solid #e5e5ea;
    display:flex; gap:8px; align-items:center; flex-wrap:wrap;
  }}
  .toolbar button {{
    padding:6px 14px; border:1px solid #d1d1d6; border-radius:8px;
    font-size:12px; cursor:pointer; background:#fff;
  }}
  .toolbar button:hover {{ background:#f0f0f5; }}
  .toolbar .count {{ font-size:12px; color:#86868b; margin-left:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  thead th {{
    background:#f2f2f7; padding:10px 12px; text-align:left;
    font-weight:600; font-size:12px; color:#3a3a3c;
    border-bottom:2px solid #d1d1d6; cursor:pointer;
    user-select:none; white-space:nowrap;
  }}
  thead th:hover {{ background:#e5e5ea; }}
  .filter-row th {{
    background:#fff; padding:6px 4px; border-bottom:1px solid #e5e5ea; cursor:default;
  }}
  .filter-row input, .filter-row select {{
    width:100%; padding:4px 6px; border:1px solid #d1d1d6;
    border-radius:6px; font-size:11px; outline:none; background:#fafafa;
  }}
  .filter-row input:focus, .filter-row select:focus {{
    border-color:#007aff; background:#fff;
  }}
  tbody tr {{ border-bottom:1px solid #e5e5ea; transition:background 0.15s; }}
  tbody tr:hover {{ background:#f0f4ff; }}
  tbody tr.selected {{ background:#dbeafe; }}
  tbody td {{ padding:8px 12px; vertical-align:top; }}
  td.sel {{ width:30px; text-align:center; }}
  td.ts {{ white-space:nowrap; font-family:'SF Mono',monospace; font-size:11px; }}
  td.eid {{
    font-family:'SF Mono',monospace; font-size:10px; color:#636366;
    word-break:break-all;
  }}
  td.raw-uc {{
    font-family:'SF Mono',monospace; font-size:10px; color:#636366;
    word-break:break-all;
  }}
  td.req, td.resp {{
    white-space:pre-wrap; word-break:break-word; max-width:400px;
    font-size:11px; line-height:1.5;
  }}
  .trigger-badge {{
    display:inline-block; padding:2px 8px; border-radius:4px;
    font-size:11px; font-weight:600;
  }}
  .trigger-Summarize {{ background:#dbeafe; color:#1e40af; }}
  .trigger-Compose {{ background:#dcfce7; color:#166534; }}
  .trigger-List {{ background:#fef3c7; color:#92400e; }}
  .trigger-Knowledge {{ background:#ede9fe; color:#5b21b6; }}
  .trigger-Table {{ background:#fce7f3; color:#9d174d; }}
  .trigger-KeyPoints {{ background:#ffedd5; color:#9a3412; }}
  .trigger-VisualIntelligence {{ background:#e0e7ff; color:#3730a3; }}
  .trigger-ImageGeneration {{ background:#fae8ff; color:#86198f; }}
  .trigger-MemoryCreation {{ background:#ccfbf1; color:#115e59; }}
  .trigger-Assistant {{ background:#f1f5f9; color:#334155; }}
  .trigger-Unknown {{ background:#f3f4f6; color:#6b7280; }}
  .footer {{ text-align:center; padding:20px; font-size:12px; color:#86868b; }}
</style>
</head>
<body>

<div class="header">
  <h1>Apple Intelligence Report Parsed</h1>
  <div class="author">Tool by Bhargav Rathod (malwr4n6)</div>
  <div class="meta">Source: {h(os.path.basename(input_file))} &nbsp;|&nbsp; Generated: {now}</div>
  <div class="stats">
    <span class="stat-badge blue">Model Requests: {mc}</span>
    <span class="stat-badge green">PCC Requests: {pc}</span>
    <span class="stat-badge orange">Total: {len(records)}</span>
  </div>
</div>

<div class="section">
  <div class="section-title">Model Requests</div>
  <div class="platform-banner">
    &#x1F4F1; This report was exported from <strong>{platform}</strong>
  </div>
  <div class="toolbar">
    <button onclick="selectAll()">Select All</button>
    <button onclick="deselectAll()">Deselect All</button>
    <button onclick="copySelected()">Copy Selected Rows</button>
    <span class="count" id="selCount">0 selected</span>
  </div>
  <div style="overflow-x:auto;">
  <table id="modelTable">
    <thead>
      <tr class="filter-row">
        <th></th>
        <th><input type="datetime-local" id="f0" onchange="filterCols()" step="1"></th>
        <th><input type="datetime-local" id="f1" onchange="filterCols()" step="1"></th>
        <th><input type="text" id="f2" placeholder="Filter..." oninput="filterCols()"></th>
        <th>
          <select id="f3" onchange="filterCols()">
            <option value="">All Triggers</option>
{trig_opts}
          </select>
        </th>
        <th><input type="text" id="f4" placeholder="Filter..." oninput="filterCols()"></th>
        <th>
          <select id="f5" onchange="filterCols()">
            <option value="">All Apps</option>
{app_opts}
          </select>
        </th>
        <th><input type="text" id="f6" placeholder="Filter..." oninput="filterCols()"></th>
        <th><input type="text" id="f7" placeholder="Filter..." oninput="filterCols()"></th>
      </tr>
      <tr>
        <th style="width:30px;"><input type="checkbox" id="checkAll" onchange="toggleAll(this)"></th>
        <th onclick="sortTable(1)">Timestamp (UTC)</th>
        <th onclick="sortTable(2)">Timestamp (Local)</th>
        <th onclick="sortTable(3)">Event ID</th>
        <th onclick="sortTable(4)">User Trigger</th>
        <th onclick="sortTable(5)">Use Case (Raw)</th>
        <th onclick="sortTable(6)">Source App</th>
        <th onclick="sortTable(7)">Request</th>
        <th onclick="sortTable(8)">Response</th>
      </tr>
    </thead>
    <tbody>
{mrows}    </tbody>
  </table>
  </div>
</div>

{pcc_html}

<div class="footer">
  Apple Intelligence Report Parsed &mdash; Tool by Bhargav Rathod (malwr4n6) &mdash; Generated {now}
</div>

<script>
function filterCols() {{
  const rows = document.querySelectorAll('#modelTable tbody tr');
  const filters = [];
  for (let i = 0; i <= 7; i++) {{
    const el = document.getElementById('f' + i);
    if (!el) {{ filters.push(''); continue; }}
    let val = el.value;
    if (el.type === 'datetime-local' && val) {{
      val = val.replace('T', ' ');
    }}
    filters.push(val.toLowerCase());
  }}
  rows.forEach(row => {{
    let show = true;
    for (let i = 0; i <= 7; i++) {{
      if (!filters[i]) continue;
      const cell = row.cells[i + 1];
      if (!cell) {{ show = false; break; }}
      const cellText = cell.textContent.toLowerCase();
      if (i <= 1) {{
        if (cellText < filters[i]) {{ show = false; break; }}
      }} else {{
        if (!cellText.includes(filters[i])) {{ show = false; break; }}
      }}
    }}
    row.style.display = show ? '' : 'none';
  }});
}}

let sortDir = {{}};
function sortTable(colIdx) {{
  const table = document.getElementById('modelTable');
  const tbody = table.querySelector('tbody');
  const rows = Array.from(tbody.querySelectorAll('tr'));
  sortDir[colIdx] = !sortDir[colIdx];
  const dir = sortDir[colIdx] ? 1 : -1;
  rows.sort((a, b) => {{
    return a.cells[colIdx].textContent.trim()
      .localeCompare(b.cells[colIdx].textContent.trim()) * dir;
  }});
  rows.forEach(r => tbody.appendChild(r));
}}

function toggleAll(master) {{
  document.querySelectorAll('#modelTable .row-check').forEach(cb => {{
    const row = cb.closest('tr');
    if (row.style.display !== 'none') {{
      cb.checked = master.checked;
      row.classList.toggle('selected', master.checked);
    }}
  }});
  updateCount();
}}
function selectAll() {{
  document.querySelectorAll('#modelTable .row-check').forEach(cb => {{
    const row = cb.closest('tr');
    if (row.style.display !== 'none') {{
      cb.checked = true; row.classList.add('selected');
    }}
  }});
  document.getElementById('checkAll').checked = true;
  updateCount();
}}
function deselectAll() {{
  document.querySelectorAll('#modelTable .row-check').forEach(cb => {{
    cb.checked = false; cb.closest('tr').classList.remove('selected');
  }});
  document.getElementById('checkAll').checked = false;
  updateCount();
}}
function updateCount() {{
  const n = document.querySelectorAll('#modelTable .row-check:checked').length;
  document.getElementById('selCount').textContent = n + ' selected';
}}
function copySelected() {{
  const checked = document.querySelectorAll('#modelTable .row-check:checked');
  if (!checked.length) {{ alert('No rows selected.'); return; }}
  let text = 'Timestamp (UTC)\\tTimestamp (Local)\\tEvent ID\\tUser Trigger\\tUse Case (Raw)\\tSource App\\tRequest\\tResponse\\n';
  checked.forEach(cb => {{
    const cells = cb.closest('tr').querySelectorAll('td');
    const vals = [];
    for (let i = 1; i <= 8; i++) vals.push(cells[i] ? cells[i].textContent.trim() : '');
    text += vals.join('\\t') + '\\n';
  }});
  navigator.clipboard.writeText(text).then(() => {{
    alert(checked.length + ' row(s) copied to clipboard.');
  }}).catch(() => {{
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy');
    document.body.removeChild(ta);
    alert(checked.length + ' row(s) copied to clipboard.');
  }});
}}
document.querySelectorAll('#modelTable .row-check').forEach(cb => {{
  cb.addEventListener('change', () => {{
    cb.closest('tr').classList.toggle('selected', cb.checked);
    updateCount();
  }});
}});
</script>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"  [+] HTML: {path}")


def main():
    input_file = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT
    if not os.path.isfile(input_file):
        print(f"[ERROR] File not found: {input_file}")
        sys.exit(1)
    print(f"[*] Parsing: {input_file}")
    records, mc, pc = parse_report(input_file)
    print(f"[*] Found {mc} model requests, {pc} PCC requests")
    d = os.path.dirname(os.path.abspath(input_file))
    print("[*] Writing output files...")
    write_csv(records, os.path.join(d, "apple_intelligence_parsed.csv"))
    write_txt(records, mc, pc, input_file, os.path.join(d, "apple_intelligence_parsed.txt"))
    write_html(records, mc, pc, input_file, os.path.join(d, "apple_intelligence_parsed.html"))
    print("[*] Done!")


if __name__ == "__main__":
    main()
