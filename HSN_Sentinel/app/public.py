"""Everything a public website needs on top of the local dashboard: CSV upload with per-visitor
privacy, request limits, and a live monitor of this site's own real traffic."""
from __future__ import annotations

import re
import tempfile
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus as unquote

from flask import Blueprint, current_app, jsonify, request, session

public = Blueprint("public", __name__)
ROOT = Path(__file__).resolve().parents[1]
MAX_ROWS = 5000
_lock = threading.Lock()          # one analysis at a time keeps a small server alive
_hits = defaultdict(deque)        # visitor -> request times
_uploads = defaultdict(deque)     # visitor -> upload times
_feed = deque(maxlen=300)
_totals = Counter()

RULES = (
    ("Secret file probe", "high", re.compile(r"(\.env|\.git/|wp-config|id_rsa|\.aws/|\.ssh/|backup\.(zip|sql))", re.I)),
    ("Path traversal", "critical", re.compile(r"(\.\./|\.\.\\|/etc/passwd)", re.I)),
    ("SQL injection", "critical", re.compile(r"(union\s+select|'\s*or\s+'?1|sleep\(\d|information_schema)", re.I)),
    ("Script injection (XSS)", "high", re.compile(r"(<script|javascript:|onerror\s*=)", re.I)),
    ("Admin panel scan", "medium", re.compile(r"(wp-login|wp-admin|phpmyadmin|xmlrpc\.php|/admin\b|cgi-bin|\.php$)", re.I)),
)
SCANNERS = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster)", re.I)


def classify(path: str, agent: str, recent: int):
    text = unquote(unquote(path))
    for name, level, pattern in RULES:
        if pattern.search(text):
            return name, level
    if SCANNERS.search(agent or ""):
        return "Scanning tool", "high"
    if recent > 300:
        return "Request flood", "medium"
    return "Normal", "info"


def mask(ip: str) -> str:
    """Visitors are real people: never show a full address."""
    if ":" in ip:
        return ":".join(ip.split(":")[:2]) + ":…"
    return ".".join(ip.split(".")[:2]) + ".x.x"


def _recent(queue: deque, seconds: int) -> int:
    now = time.time()
    while queue and now - queue[0] > seconds:
        queue.popleft()
    return len(queue)


def _error(code, message, status):
    return jsonify({"error": {"code": code, "message": message}}), status


def allowed_runs() -> set:
    return set(current_app.config["PUBLIC_RUNS"]) | set(session.get("runs", []))


@public.before_app_request
def watch_and_guard():
    path = request.path
    if path.startswith("/static/") or path == "/api/health":
        return None
    who = request.remote_addr or "unknown"
    if len(_hits) > 5000:
        _hits.clear()
    queue = _hits[who]
    recent = _recent(queue, 60) + 1
    queue.append(time.time())
    # The dashboard's own data calls would drown the feed, so only suspicious API calls are listed.
    if path != "/api/live" and (not path.startswith("/api/") or classify(request.full_path, request.user_agent.string, 0)[1] != "info"):
        full = request.full_path.rstrip("?")
        name, level = classify(full, request.user_agent.string, recent)
        _totals["requests"] += 1
        if level != "info":
            _totals["threats"] += 1
        _feed.appendleft({"time": datetime.now(timezone.utc).isoformat(), "ip": mask(who), "method": request.method,
                          "path": (request.path if level == "info" else full)[:120], "verdict": name, "severity": level})
    if recent > 900:
        return _error("rate_limited", "Too many requests, please slow down", 429)
    if not current_app.config["PUBLIC_MODE"] or not path.startswith("/api/"):
        return None
    if path in ("/api/live", "/api/analyze", "/api/runs"):
        return None
    # Every other endpoint is limited to the demo runs and this visitor's own uploads.
    match = re.match(r"^/api/(?:runs|reports)/([^/]+)", path)
    body = request.get_json(silent=True) if request.is_json else None
    run_id = (match.group(1) if match else None) or request.args.get("run_id") or (
        body.get("run_id") if isinstance(body, dict) else None)
    if run_id not in allowed_runs():
        return _error("run_not_found", "Run was not found", 404)
    if request.method == "POST" and run_id not in session.get("runs", []):
        return _error("read_only", "The demo runs are read-only. Upload your own file to triage it.", 403)
    return None


@public.after_app_request
def headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


@public.get("/api/live")
def live():
    return jsonify({"data": {"events": list(_feed)[:80], "requests": _totals["requests"], "threats": _totals["threats"],
                             "by_type": dict(Counter(e["verdict"] for e in _feed if e["severity"] != "info"))}})


@public.post("/api/analyze")
def analyze():
    upload = request.files.get("file")
    if request.headers.get("X-Requested-With") != "sentinel":
        return _error("invalid_request", "Upload through the Analyze page", 400)
    if upload is None or not (upload.filename or "").lower().endswith(".csv"):
        return _error("invalid_file", "Choose a .csv file", 400)
    queue = _uploads[request.remote_addr or "unknown"]
    if _recent(queue, 600) >= 6:
        return _error("rate_limited", "Upload limit reached. Try again in a few minutes.", 429)
    if not _lock.acquire(blocking=False):
        return _error("busy", "Another file is being analysed. Try again in a moment.", 429)
    try:
        queue.append(time.time())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "upload.csv"
            upload.save(path)
            with path.open("rb") as handle:
                rows = sum(1 for _ in handle) - 1
            if rows < 1:
                return _error("empty_file", "The file has no data rows", 400)
            if rows > MAX_ROWS:
                return _error("too_many_rows", f"The limit is {MAX_ROWS:,} rows; this file has {rows:,}", 400)
            state = run_analysis(path, current_app.config["SENTINEL"])
        if not state.events:
            return _error("unreadable", "No usable network flows found. Expected CICFlowMeter columns.", 400)
        current_app.extensions["sentinel_repo"].save_state(state, replace=False)
        session["runs"] = (session.get("runs", []) + [state.run_id])[-10:]
        return jsonify({"data": {"run_id": state.run_id, "events": len(state.events),
                                 "detections": len(state.detections)}})
    finally:
        _lock.release()


def run_analysis(path, config):
    from agents.supervisor_agent import SupervisorAgent
    from core.shared_state import RawInput, SourceType
    from orchestrator import Orchestrator

    state = Orchestrator(config).run(RawInput(path=str(path), source_type=SourceType.CSV))
    SupervisorAgent(config=config).run(state)
    return state
