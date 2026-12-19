"""HTTP routes for the Sentinel AI dashboard."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request, session

api = Blueprint("api", __name__, url_prefix="/api")


def _service():
    return current_app.extensions["sentinel_service"]


def _pagination():
    try:
        limit = int(request.args.get("limit", 50))
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return None, None, (jsonify({"error": {"code": "invalid_pagination", "message": "limit and offset must be integers"}}), 400)
    if limit < 1 or limit > 200 or offset < 0:
        return None, None, (jsonify({"error": {"code": "invalid_pagination", "message": "limit must be 1..200 and offset must be >= 0"}}), 400)
    return limit, offset, None


def _ok(data, **extra):
    return jsonify({"data": data, **extra})


@api.get("/health")
def health():
    try:
        db = current_app.extensions["sentinel_db"]
        db.query_one("SELECT 1")
        return _ok({"status": "ok", "database": "connected"})
    except Exception:
        current_app.logger.exception("Health check failed")
        return jsonify({"error": {"code": "database_unavailable", "message": "Database is unavailable"}}), 503


@api.get("/dashboard/stats")
def dashboard_stats():
    run_id = request.args.get("run_id") or None
    if run_id and not current_app.extensions["sentinel_repo"].run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    return _ok(_service().stats(run_id))


@api.get("/runs")
def runs():
    limit, offset, error = _pagination()
    if error: return error
    rows = _service().list_runs(limit, offset)
    if current_app.config["PUBLIC_MODE"]:
        mine = session.get("runs", [])
        demo = current_app.config["PUBLIC_RUNS"]
        rows = [r for r in (_service().get_run(i) for i in list(reversed(mine)) + list(reversed(demo))) if r]
        rows = [{k: v for k, v in r.items() if k != "source_path"} for r in rows[offset:offset + limit]]
    return _ok(rows, limit=limit, offset=offset)


@api.get("/runs/<run_id>")
def run_detail(run_id):
    run = _service().get_run(run_id)
    if run is not None and current_app.config["PUBLIC_MODE"]:
        run.pop("source_path", None)
    if run is None:
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    return _ok(run)


@api.get("/incidents")
def incidents():
    limit, offset, error = _pagination()
    if error: return error
    filters = {k: request.args.get(k) for k in ("run_id", "severity", "attack_type", "triage_status", "event_id") if request.args.get(k)}
    if request.args.get("min_risk_score"):
        try: filters["min_risk_score"] = float(request.args["min_risk_score"])
        except ValueError: return jsonify({"error": {"code": "invalid_filter", "message": "min_risk_score must be numeric"}}), 400
    data = _service().list_incidents(limit=limit, offset=offset, **filters)
    return _ok(data, limit=limit, offset=offset)


@api.get("/incidents/<incident_id>")
def incident_detail(incident_id):
    detail = _service().incident_detail(incident_id, request.args.get("run_id") or None)
    if detail is None:
        return jsonify({"error": {"code": "incident_not_found", "message": "Incident was not found"}}), 404
    return _ok(detail)


@api.get("/campaigns")
def campaigns():
    run_id = request.args.get("run_id")
    if not run_id:
        return jsonify({"error": {"code": "missing_run_id", "message": "run_id query parameter is required"}}), 400
    if not current_app.extensions["sentinel_repo"].run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    window = current_app.config["CORRELATION_WINDOW_SECONDS"]
    return _ok(_service().campaigns(run_id, window))


@api.post("/incidents/<incident_id>/status")
def set_incident_status(incident_id):
    """Record an analyst decision. JSON only, so another website cannot submit it with a plain form."""
    body = request.get_json(silent=True) if request.is_json else None
    if not isinstance(body, dict):
        return jsonify({"error": {"code": "invalid_body", "message": "A JSON object is required"}}), 400
    run_id, status = body.get("run_id"), body.get("status")
    allowed = ("open", "acknowledged", "resolved", "false_positive")
    if not isinstance(run_id, str) or status not in allowed:
        return jsonify({"error": {"code": "invalid_status", "message": "run_id and a status of " + ", ".join(allowed) + " are required"}}), 400
    repo = current_app.extensions["sentinel_repo"]
    if repo.get_incident(run_id, incident_id) is None:
        return jsonify({"error": {"code": "incident_not_found", "message": "Incident was not found"}}), 404
    return _ok(_service().serialize_rows(repo.update_incident_triage(run_id, incident_id, status)))


@api.get("/alerts")
def alerts():
    limit, offset, error = _pagination()
    if error: return error
    filters = {k: request.args.get(k) for k in ("run_id", "severity", "attack_type", "triage_status", "src_ip") if request.args.get(k)}
    return _ok(_service().list_alerts(limit=limit, offset=offset, **filters), limit=limit, offset=offset)


@api.get("/investigations")
def investigations():
    limit, offset, error = _pagination()
    if error: return error
    return _ok(_service().list_investigations(request.args.get("run_id"), limit, offset), limit=limit, offset=offset)


@api.get("/responses")
def responses():
    limit, offset, error = _pagination()
    if error: return error
    filters = {k: request.args.get(k) for k in ("run_id", "status", "action_type", "target") if request.args.get(k)}
    if request.args.get("max_priority"):
        try: filters["max_priority"] = int(request.args["max_priority"])
        except ValueError: return jsonify({"error": {"code": "invalid_filter", "message": "max_priority must be an integer"}}), 400
    return _ok(_service().list_responses(limit=limit, offset=offset, **filters), limit=limit, offset=offset)


@api.get("/events")
def events():
    limit, offset, error = _pagination()
    if error: return error
    filters = {k: request.args.get(k) for k in ("src_ip", "dst_ip", "user", "host", "event_type", "label", "start", "end") if request.args.get(k)}
    return _ok(_service().list_events(request.args.get("run_id"), limit, offset,
                                      order_by_time=request.args.get("order_by_time", "false").lower() == "true", **filters),
               limit=limit, offset=offset)


@api.get("/detections")
def detections():
    limit, offset, error = _pagination()
    if error: return error
    filters = {"attack_type": request.args.get("attack_type")} if request.args.get("attack_type") else {}
    if request.args.get("min_confidence"):
        try: filters["min_confidence"] = float(request.args["min_confidence"])
        except ValueError: return jsonify({"error": {"code": "invalid_filter", "message": "min_confidence must be numeric"}}), 400
    return _ok(_service().list_detections(request.args.get("run_id"), limit, offset, **filters), limit=limit, offset=offset)


@api.get("/reports/<run_id>")
def reports(run_id):
    if not current_app.extensions["sentinel_repo"].run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    report = _service().report(run_id)
    if report is None:
        return jsonify({"error": {"code": "report_not_found", "message": "Report was not found"}}), 404
    if current_app.config["PUBLIC_MODE"] and isinstance(report, dict):
        report = {k: v for k, v in report.items() if k != "output_paths"}  # server file paths stay private
    return _ok(report)


@api.get("/risk-assessments")
def risk_assessments():
    """List risk assessments for one run, including factors, rank and rationale."""
    run_id = request.args.get("run_id")
    if not run_id:
        return jsonify({"error": {"code": "missing_run_id", "message": "run_id query parameter is required"}}), 400
    repo = current_app.extensions["sentinel_repo"]
    if not repo.run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    limit, offset, error = _pagination()
    if error:
        return error
    filters = {}
    if request.args.get("severity"):
        filters["severity"] = request.args["severity"]
    if request.args.get("min_score"):
        try:
            filters["min_score"] = float(request.args["min_score"])
        except ValueError:
            return jsonify({"error": {"code": "invalid_filter", "message": "min_score must be numeric"}}), 400
    order_by = request.args.get("order_by", "rank")
    try:
        rows = repo.list_risk_assessments(
            run_id, order_by=order_by, limit=limit, offset=offset, **filters
        )
    except ValueError as exc:
        return jsonify({"error": {"code": "invalid_filter", "message": str(exc)}}), 400
    return _ok(_service().serialize_rows(rows), limit=limit, offset=offset)


@api.get("/runs/<run_id>/agent-runs")
def agent_runs_for_run(run_id):
    repo = current_app.extensions["sentinel_repo"]
    if not repo.run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    return _ok(_service().serialize_rows(repo.list_agent_runs(run_id)))


@api.get("/runs/<run_id>/errors")
def errors_for_run(run_id):
    repo = current_app.extensions["sentinel_repo"]
    if not repo.run_exists(run_id):
        return jsonify({"error": {"code": "run_not_found", "message": "Run was not found"}}), 404
    code = request.args.get("code") or None
    return _ok(_service().serialize_rows(repo.list_errors(run_id, code=code)))


# Query-parameter aliases for convenient frontend fetch calls.
@api.get("/agent-runs")
def agent_runs():
    run_id = request.args.get("run_id")
    if not run_id:
        return jsonify({"error": {"code": "missing_run_id", "message": "run_id query parameter is required"}}), 400
    return agent_runs_for_run(run_id)


@api.get("/errors")
def errors():
    run_id = request.args.get("run_id")
    if not run_id:
        return jsonify({"error": {"code": "missing_run_id", "message": "run_id query parameter is required"}}), 400
    return errors_for_run(run_id)
