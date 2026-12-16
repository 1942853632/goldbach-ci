"""Minimal experimental Web backend for end-to-end testing of Goldbach CI v4.

Runs locally (default http://0.0.0.0:8790) to:
  1. Submit real .tar.gz proof jobs (presets for Conjectures.CITest.* or custom Lean code)
     to Master `POST /ci/v4/jobs`.
  2. Receive and cryptographically verify HMAC-SHA256 webhooks from Master:
     - `POST /web/ci-v4/events` (running / phase[compiled] / completed / cancelled)
     - `POST /web/ci-v4/archived` (Merge Train PR archive results)
  3. Query `GET /ci/v4/jobs/{job_id}`, incremental logs `GET /ci/v4/jobs/{job_id}/log`,
     and cancel jobs `POST /ci/v4/jobs/{job_id}/cancel`.
  4. Test auth failure paths (invalid Web ingest token 401, tampered webhook signature 401).

Usage:
  uv run python tools/mock_web_backend.py \
      --master http://192.168.86.210:8780 \
      --web-token <CI_WEB_TOKEN> \
      --callback-host 192.168.86.152 --port 8790
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import socket
import tarfile
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx2
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

PRESETS: dict[str, dict[str, str]] = {
    "sum_odd_squares": {
        "label": "CITest: SumOddSquares (真证明 · standard)",
        "task_id": "T-citest-sum-odd-squares",
        "module": "Conjectures.CITest.SumOddSquares",
        "entry_file": "lean/Conjectures/CITest/SumOddSquares.lean",
        "kind": "verify_proof",
        "tier": "standard",
        "statement": "∀ n : ℕ, (∑ k ∈ Finset.range n, (2 * k + 1)) = n ^ 2",
        "code": (
            "import Mathlib\n\n"
            "theorem Conjectures.CITest.SumOddSquares :\n"
            "    ∀ n : ℕ, (∑ k ∈ Finset.range n, (2 * k + 1)) = n ^ 2 := by\n"
            "  intro n\n"
            "  induction n with\n"
            "  | zero => simp\n"
            "  | succ m ih =>\n"
            "    rw [Finset.sum_range_succ, ih]\n"
            "    ring\n"
        ),
    },
    "even_square": {
        "label": "CITest: EvenSquare (真证明 · standard)",
        "task_id": "T-citest-even-square",
        "module": "Conjectures.CITest.EvenSquare",
        "entry_file": "lean/Conjectures/CITest/EvenSquare.lean",
        "kind": "verify_proof",
        "tier": "standard",
        "statement": "∀ n : ℕ, Even (n ^ 2) → Even n",
        "code": (
            "import Mathlib\n\n"
            "theorem Conjectures.CITest.EvenSquare :\n"
            "    ∀ n : ℕ, Even (n ^ 2) → Even n := by\n"
            "  intro n h\n"
            "  simpa [sq, Nat.even_mul] using h\n"
        ),
    },
    "infinitely_many_primes": {
        "label": "CITest: InfinitelyManyPrimes (真证明 · grh)",
        "task_id": "T-citest-infinitely-many-primes",
        "module": "Conjectures.CITest.InfinitelyManyPrimes",
        "entry_file": "lean/Conjectures/CITest/InfinitelyManyPrimes.lean",
        "kind": "verify_proof",
        "tier": "grh",
        "statement": "∀ n : ℕ, ∃ p : ℕ, n < p ∧ Nat.Prime p",
        "code": (
            "import Mathlib\n\n"
            "theorem Conjectures.CITest.InfinitelyManyPrimes :\n"
            "    ∀ n : ℕ, ∃ p : ℕ, n < p ∧ Nat.Prime p := by\n"
            "  intro n\n"
            "  obtain ⟨p, hp_ge, hp_prime⟩ := Nat.exists_infinite_primes (n + 1)\n"
            "  exact ⟨p, by omega, hp_prime⟩\n"
        ),
    },
    "grh_auto_route": {
        "label": "GRH 实测: import Main (选 standard 也会自动路由到 grh!)",
        "task_id": "T-citest-grh-riemann",
        "module": "Conjectures.CITest.GrhRiemannCheck",
        "entry_file": "lean/Conjectures/CITest/GrhRiemannCheck.lean",
        "kind": "verify_proof",
        "tier": "standard",
        "statement": "RiemannHypothesis",
        "code": (
            "import Mathlib\n"
            "import Main\n\n"
            "theorem Conjectures.CITest.GrhRiemannCheck : RiemannHypothesis :=\n"
            "  riemannHypothesis\n"
        ),
    },
    "policy_reject_sorry": {
        "label": "反例测试: 含 sorry (应被 Policy v4 422 拒收)",
        "task_id": "T-citest-policy-sorry",
        "module": "Conjectures.CITest.EvenSquare",
        "entry_file": "lean/Conjectures/CITest/EvenSquare.lean",
        "kind": "verify_proof",
        "tier": "standard",
        "statement": "∀ n : ℕ, Even (n ^ 2) → Even n",
        "code": (
            "import Mathlib\n\n"
            "theorem Conjectures.CITest.EvenSquare :\n"
            "    ∀ n : ℕ, Even (n ^ 2) → Even n := by\n"
            "  sorry\n"
        ),
    },
    "goal_mismatch": {
        "label": "反例测试: 命题不匹配 (应编译通过但 Leck 判 goal_mismatch)",
        "task_id": "T-citest-goal-mismatch",
        "module": "Conjectures.CITest.EvenSquare",
        "entry_file": "lean/Conjectures/CITest/EvenSquare.lean",
        "kind": "verify_proof",
        "tier": "standard",
        "statement": "∀ n : ℕ, Even (n ^ 2) → Even n",
        "code": (
            "import Mathlib\n\n"
            "theorem Conjectures.CITest.EvenSquare : True := trivial\n"
        ),
    },
}


def detect_lan_ip(target_host: str = "192.168.86.210") -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target_host, 8780))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def make_targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_ci_v4_webhook(
    secret: str,
    timestamp_header: str | None,
    signature_header: str | None,
    raw_body: bytes,
    *,
    max_skew_s: int = 300,
) -> tuple[bool, str]:
    if not timestamp_header or not signature_header:
        return False, "missing signature headers"
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False, "invalid timestamp"
    if abs(int(time.time()) - ts) > max_skew_s:
        return False, f"timestamp skew > {max_skew_s}s"
    if not signature_header.startswith("sha256="):
        return False, "signature missing sha256= prefix"
    mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(f"sha256={mac}", signature_header):
        return False, "hmac mismatch"
    return True, "ok"


class SubmitBody(BaseModel):
    preset: str | None = None
    job_id: str | None = None
    task_id: str = "T-citest-custom"
    module: str = "Conjectures.CITest.EvenSquare"
    entry_file: str = "lean/Conjectures/CITest/EvenSquare.lean"
    kind: str = "verify_proof"
    tier: str = "standard"
    statement: str = "∀ n : ℕ, Even (n ^ 2) → Even n"
    code: str = ""
    submitter: str = "kingsznhone"
    submitter_github_id: int | None = 35349300
    use_bad_token: bool = False


def build_app(master_url: str, ingest_token: str, callback_secret: str, callback_base_url: str) -> FastAPI:
    app = FastAPI(title="Goldbach CI v4 Mock Web Backend")
    state: dict[str, Any] = {
        "master_url": master_url.rstrip("/"),
        "ingest_token": ingest_token,
        "callback_secret": callback_secret,
        "callback_base_url": callback_base_url.rstrip("/"),
        "submitted_jobs": [],
        "webhooks": [],
        "seen_event_ids": set(),
    }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return INDEX_HTML

    @app.get("/api/state")
    async def get_state() -> dict[str, Any]:
        return {
            "master_url": state["master_url"],
            "callback_base_url": state["callback_base_url"],
            "presets": PRESETS,
            "submitted_jobs": state["submitted_jobs"][:30],
            "webhooks": state["webhooks"][:50],
        }

    @app.post("/api/submit")
    async def submit(req: SubmitBody) -> dict[str, Any]:
        if req.preset and req.preset in PRESETS:
            p = PRESETS[req.preset]
            task_id = p["task_id"]
            module = p["module"]
            entry_file = p["entry_file"]
            kind = p["kind"]
            tier = req.tier or p["tier"]
            statement = p["statement"]
            code = p["code"]
        else:
            task_id = req.task_id
            module = req.module
            entry_file = req.entry_file
            kind = req.kind
            tier = req.tier
            statement = req.statement
            code = req.code

        job_id = req.job_id or f"webexp-{datetime.now(UTC).strftime('%H%M%S')}-{uuid.uuid4().hex[:6]}"
        clean_code = code.replace("\r\n", "\n").encode("utf-8")
        archive = make_targz({entry_file: clean_code})
        meta = {
            "job_id": job_id,
            "task_id": task_id,
            "kind": kind,
            "tier": tier,
            "module": module,
            "entry_file": entry_file,
            "frozen_statement": statement,
            "statement_sha256": sha256_bytes(statement.encode("utf-8")),
            "bundle_sha256": sha256_bytes(archive),
            "submitter": req.submitter,
            "submitter_github_id": req.submitter_github_id,
            "submitted_at": datetime.now(UTC).isoformat(),
            "model": "mock-web-exp",
            "harness": "mock-web-backend",
            "harness_version": "0.1",
            "callback_url": state["callback_base_url"],
        }
        tok = "WRONG-INVALID-TOKEN-FOR-AUTH-TEST" if req.use_bad_token else state["ingest_token"]
        async with httpx2.AsyncClient(timeout=20.0, trust_env=False) as client:
            resp = await client.post(
                f"{state['master_url']}/ci/v4/jobs",
                headers={"Authorization": f"Bearer {tok}"},
                data={"meta": json.dumps(meta)},
                files={"bundle": (f"{module}.tar.gz", archive, "application/gzip")},
            )
        try:
            body = resp.json()
        except Exception:
            body = {"raw": resp.text}
        record = {
            "job_id": job_id,
            "module": module,
            "tier": tier,
            "http_status": resp.status_code,
            "use_bad_token": req.use_bad_token,
            "response": body,
            "submitted_at": datetime.now(UTC).isoformat(),
        }
        state["submitted_jobs"].insert(0, record)
        return record

    @app.get("/api/job/{job_id}")
    async def proxy_job(job_id: str) -> dict[str, Any]:
        async with httpx2.AsyncClient(timeout=15.0, trust_env=False) as client:
            r = await client.get(
                f"{state['master_url']}/ci/v4/jobs/{job_id}",
                headers={"Authorization": f"Bearer {state['ingest_token']}"},
            )
        return {"http_status": r.status_code, "body": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text}

    @app.get("/api/job/{job_id}/log")
    async def proxy_log(job_id: str, offset: int = 0) -> dict[str, Any]:
        async with httpx2.AsyncClient(timeout=15.0, trust_env=False) as client:
            r = await client.get(
                f"{state['master_url']}/ci/v4/jobs/{job_id}/log",
                params={"offset": offset},
                headers={"Authorization": f"Bearer {state['ingest_token']}"},
            )
        return {"http_status": r.status_code, "body": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text}

    @app.post("/api/job/{job_id}/cancel")
    async def proxy_cancel(job_id: str) -> dict[str, Any]:
        async with httpx2.AsyncClient(timeout=15.0, trust_env=False) as client:
            r = await client.post(
                f"{state['master_url']}/ci/v4/jobs/{job_id}/cancel",
                headers={"Authorization": f"Bearer {state['ingest_token']}"},
                json={"reason": "cancelled_from_mock_web"},
            )
        return {"http_status": r.status_code, "body": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text}

    @app.post("/api/test-bad-webhook")
    async def test_bad_webhook() -> dict[str, Any]:
        """Self-test: send a forged signature to /web/ci-v4/events and confirm 401 rejection."""
        async with httpx2.AsyncClient(timeout=10.0, trust_env=False) as client:
            r = await client.post(
                f"{state['callback_base_url']}/events",
                content=b'{"event_id":"forged-test"}',
                headers={
                    "Content-Type": "application/json",
                    "X-Goldbach-CI-Timestamp": str(int(time.time())),
                    "X-Goldbach-CI-Signature": "sha256=" + "0" * 64,
                },
            )
        return {"http_status": r.status_code, "detail": r.text}

    async def _handle_webhook(endpoint: str, request: Request) -> dict[str, Any]:
        raw = await request.body()
        ts = request.headers.get("X-Goldbach-CI-Timestamp")
        sig = request.headers.get("X-Goldbach-CI-Signature")
        ok, reason = verify_ci_v4_webhook(state["callback_secret"], ts, sig, raw)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"raw": raw.decode("utf-8", errors="replace")}

        event_id = payload.get("event_id") if isinstance(payload, dict) else None
        duplicate = bool(event_id and event_id in state["seen_event_ids"])
        if ok and event_id:
            state["seen_event_ids"].add(event_id)

        entry = {
            "received_at": datetime.now(UTC).isoformat(),
            "endpoint": endpoint,
            "hmac_ok": ok,
            "hmac_reason": reason,
            "duplicate": duplicate,
            "timestamp_header": ts,
            "payload": payload,
        }
        state["webhooks"].insert(0, entry)
        if not ok:
            raise HTTPException(status_code=401, detail={"code": "invalid_webhook_signature", "reason": reason})
        return {"ok": True, "duplicate": duplicate}

    @app.post("/web/ci-v4/events")
    async def recv_events(request: Request) -> dict[str, Any]:
        return await _handle_webhook("/web/ci-v4/events", request)

    @app.post("/web/ci-v4/archived")
    async def recv_archived(request: Request) -> dict[str, Any]:
        return await _handle_webhook("/web/ci-v4/archived", request)

    return app


INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <title>Goldbach CI v4 — 实验 Web 后端</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:20px; }
    .wrap { max-width:1280px; margin:0 auto; display:grid; gap:16px; }
    .card { background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; }
    h1,h2,h3 { margin:0 0 10px; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
    .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
    button { background:#2563eb; color:#fff; border:none; border-radius:6px; padding:8px 14px; cursor:pointer; font-weight:600; }
    button.sec { background:#475569; }
    button.warn { background:#d97706; }
    button.err { background:#dc2626; }
    select, input, textarea { background:#0f172a; color:#e2e8f0; border:1px solid #475569; border-radius:6px; padding:7px 10px; font-family:ui-monospace,monospace; }
    textarea { width:100%; min-height:140px; box-sizing:border-box; }
    pre { background:#020617; color:#cbd5e1; padding:10px; border-radius:8px; overflow:auto; max-height:320px; font-size:12px; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; }
    .ok { background:#14532d; color:#86efac; }
    .fail { background:#7f1d1d; color:#fca5a5; }
    .info { background:#1e3a8a; color:#93c5fd; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th,td { text-align:left; border-bottom:1px solid #334155; padding:7px 6px; }
    .mono { font-family:ui-monospace,monospace; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="row" style="justify-content:space-between">
      <div>
        <h2>Goldbach CI v4 — 最小实验 Web 后端（发单 / 查状态 / 验签回执）</h2>
        <div id="cfgInfo" class="mono" style="font-size:12px;color:#94a3b8"></div>
      </div>
      <div class="row">
        <button class="warn" onclick="testBadToken()">测鉴权: 错 Web Token (期望401)</button>
        <button class="warn" onclick="testBadWebhook()">测鉴权: 伪造 HMAC 回调 (期望401)</button>
        <button class="sec" onclick="refresh()">刷新</button>
      </div>
    </div>
    <div id="authResult" style="margin-top:8px;font-size:13px" class="mono"></div>
  </div>

  <div class="card">
    <h3>1. 发送 CI 测试任务</h3>
    <div class="row" style="margin-bottom:10px">
      <select id="preset" onchange="loadPreset()" style="min-width:360px"></select>
      <select id="tier">
        <option value="standard">standard (2C4G)</option>
        <option value="grh">grh (4C8G)</option>
      </select>
      <button onclick="submitJob()">提交到 CI Master</button>
    </div>
    <div class="row" style="margin-bottom:8px">
      <input id="module" placeholder="Module" style="flex:1" />
      <input id="entryFile" placeholder="Entry File" style="flex:1" />
      <input id="statement" placeholder="Frozen Statement" style="flex:2" />
    </div>
    <textarea id="code" spellcheck="false"></textarea>
  </div>

  <div class="grid2">
    <div class="card">
      <h3>2. 已发送作业（点击查实时阶段 &amp; 日志）</h3>
      <table>
        <thead><tr><th>Job ID</th><th>模块 / 档位</th><th>HTTP</th><th>操作</th></tr></thead>
        <tbody id="jobsTbody"></tbody>
      </table>
      <h3 style="margin-top:14px">作业详情 &amp; 增量日志</h3>
      <pre id="jobDetail">点击上方作业的“查状态/日志”查看...</pre>
    </div>

    <div class="card">
      <h3>3. 收到的 Master Webhook 回执（自动 HMAC-SHA256 验签）</h3>
      <div id="webhooksBox"></div>
    </div>
  </div>
</div>
<script>
let PRESETS = {};
async function refresh() {
  const s = await (await fetch('/api/state')).json();
  document.getElementById('cfgInfo').textContent = `Master: ${s.master_url}  |  本机回调地址: ${s.callback_base_url}/{events,archived}`;
  if (!Object.keys(PRESETS).length) {
    PRESETS = s.presets;
    const sel = document.getElementById('preset');
    for (const [k, v] of Object.entries(PRESETS)) {
      const opt = document.createElement('option');
      opt.value = k; opt.textContent = v.label;
      sel.appendChild(opt);
    }
    loadPreset();
  }
  const tb = document.getElementById('jobsTbody');
  tb.innerHTML = s.submitted_jobs.map(j => `
    <tr>
      <td class="mono">${j.job_id}</td>
      <td class="mono">${j.module}<br/><span class="badge info">${j.tier}</span></td>
      <td><span class="badge ${j.http_status < 300 ? 'ok' : 'fail'}">${j.http_status}</span></td>
      <td>
        <button class="sec" onclick="inspectJob('${j.job_id}')">查状态/日志</button>
        <button class="err" onclick="cancelJob('${j.job_id}')">取消</button>
      </td>
    </tr>`).join('') || '<tr><td colspan="4" style="color:#94a3b8">尚未发送作业</td></tr>';

  const wb = document.getElementById('webhooksBox');
  wb.innerHTML = s.webhooks.map(w => `
    <div style="border:1px solid #334155;border-radius:8px;padding:8px;margin-bottom:8px">
      <div class="row" style="justify-content:space-between;margin-bottom:4px">
        <span class="mono"><b>${w.endpoint}</b> · ${w.payload?.event_type || w.payload?.archive_status || ''} · phase=${w.payload?.phase || '-'}</span>
        <span>
          <span class="badge ${w.hmac_ok ? 'ok' : 'fail'}">HMAC ${w.hmac_ok ? 'VERIFIED' : 'INVALID: ' + w.hmac_reason}</span>
          ${w.duplicate ? '<span class="badge info">DUP</span>' : ''}
        </span>
      </div>
      <pre style="max-height:150px;margin:0">${JSON.stringify(w.payload, null, 2)}</pre>
    </div>`).join('') || '<div style="color:#94a3b8">等待 Master 回调...</div>';
}
function loadPreset() {
  const p = PRESETS[document.getElementById('preset').value];
  if (!p) return;
  document.getElementById('tier').value = p.tier;
  document.getElementById('module').value = p.module;
  document.getElementById('entryFile').value = p.entry_file;
  document.getElementById('statement').value = p.statement;
  document.getElementById('code').value = p.code;
}
async function submitJob(useBadToken = false) {
  const payload = {
    task_id: 'T-' + document.getElementById('preset').value,
    module: document.getElementById('module').value,
    entry_file: document.getElementById('entryFile').value,
    tier: document.getElementById('tier').value,
    statement: document.getElementById('statement').value,
    code: document.getElementById('code').value,
    use_bad_token: useBadToken,
  };
  const r = await (await fetch('/api/submit', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) })).json();
  document.getElementById('jobDetail').textContent = JSON.stringify(r, null, 2);
  await refresh();
}
async function testBadToken() {
  const r = await (await fetch('/api/submit', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({preset:'even_square', use_bad_token:true}) })).json();
  document.getElementById('authResult').textContent = `[错 Web Token 测试] HTTP ${r.http_status} -> ${JSON.stringify(r.response)}`;
  await refresh();
}
async function testBadWebhook() {
  const r = await (await fetch('/api/test-bad-webhook', { method:'POST' })).json();
  document.getElementById('authResult').textContent = `[伪造 HMAC 回调测试] HTTP ${r.http_status} -> ${r.detail}`;
  await refresh();
}
async function inspectJob(jobId) {
  const [d, l] = await Promise.all([
    fetch(`/api/job/${jobId}`).then(r => r.json()),
    fetch(`/api/job/${jobId}/log?offset=0`).then(r => r.json()),
  ]);
  document.getElementById('jobDetail').textContent =
    `=== GET /ci/v4/jobs/${jobId} (HTTP ${d.http_status}) ===\n` +
    JSON.stringify(d.body, null, 2) +
    `\n\n=== GET /ci/v4/jobs/${jobId}/log (HTTP ${l.http_status}) ===\n` +
    (l.body?.content || JSON.stringify(l.body));
}
async function cancelJob(jobId) {
  const r = await (await fetch(`/api/job/${jobId}/cancel`, { method:'POST' })).json();
  document.getElementById('jobDetail').textContent = JSON.stringify(r, null, 2);
  await refresh();
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Minimal experimental Web backend for Goldbach CI v4")
    parser.add_argument(
        "--master",
        default=os.environ.get("CI_V4_MASTER_URL") or os.environ.get("CI_V2_MASTER_URL", "http://192.168.86.210:8780"),
    )
    parser.add_argument("--web-token", default=os.environ.get("CI_WEB_TOKEN", ""))
    parser.add_argument("--ingest-token", default=os.environ.get("CI_WEB_INGEST_TOKEN", ""))
    parser.add_argument("--callback-secret", default=os.environ.get("CI_WEB_CALLBACK_SECRET", ""))
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--callback-host", default="")
    args = parser.parse_args()

    ingest_tok = args.ingest_token or args.web_token
    cb_secret = args.callback_secret or args.web_token
    cb_host = args.callback_host or detect_lan_ip()
    cb_base = f"http://{cb_host}:{args.port}/web/ci-v4"
    print(f"[Mock Web] Master={args.master}")
    print(f"[Mock Web] Callback URL={cb_base}/{{events,archived}}")
    print(f"[Mock Web] Open UI: http://127.0.0.1:{args.port}/")
    app = build_app(args.master, ingest_tok, cb_secret, cb_base)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
