"""Sentinel AI Flask application factory."""
from __future__ import annotations

import json
from pathlib import Path

from flask import Flask, jsonify, render_template
from werkzeug.exceptions import HTTPException

from config import get_config
from database import Database, SentinelRepository
from .public import public as public_blueprint
from .routes import api
from .services import DashboardService


def create_app(config=None, repository=None, database=None, public=False):
    cfg = config or get_config()
    cfg.validate()
    cfg.ensure_directories()

    app = Flask(
        __name__,
        template_folder="../frontend/templates",
        static_folder="../frontend/static",
    )
    app.config.update(
        SECRET_KEY=cfg.flask.secret_key,
        MAX_CONTENT_LENGTH=cfg.flask.max_upload_mb * 1024 * 1024,
        JSON_SORT_KEYS=False,
        CORRELATION_WINDOW_SECONDS=cfg.investigation.correlation_window_seconds,
    )
    db = database
    repo = repository
    if repo is None:
        db = db or Database.from_config(cfg)
        repo = SentinelRepository(db)
    elif db is None:
        db = getattr(repo, "db", None)

    app.extensions["sentinel_db"] = db
    app.extensions["sentinel_repo"] = repo
    app.extensions["sentinel_service"] = DashboardService(repo)
    app.config.update(SENTINEL=cfg, PUBLIC_MODE=public, PUBLIC_RUNS=[])
    metrics = Path(__file__).resolve().parents[1] / "ml" / "evaluation" / "metrics_real.json"
    if metrics.exists():
        app.config["REAL_RECALL"] = json.loads(metrics.read_text())["attacks_caught"]
    app.register_blueprint(public_blueprint)
    app.register_blueprint(api)

    # Frontend pages; templates and assets are supplied by the frontend owner.
    pages = {"/": "home", "/dashboard": "dashboard", "/analyze": "analyze", "/live": "live", "/network": "network",
             "/threats": "threats", "/investigations": "investigations", "/response": "response", "/reports": "reports"}
    for url, name in pages.items():
        app.add_url_rule(url, name + "_page", lambda name=name: render_template(name + ".html"))

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify({"error": {"code": "not_found", "message": "Resource was not found"}}), 404

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"error": {"code": "file_too_large", "message": "Request exceeds configured size limit"}}), 413

    @app.errorhandler(Exception)
    def internal_error(error):
        if isinstance(error, HTTPException):
            return jsonify({"error": {"code": error.name.lower().replace(" ", "_"), "message": error.description}}), error.code
        app.logger.exception("Unhandled API error", exc_info=error)
        return jsonify({"error": {"code": "internal_error", "message": "An unexpected server error occurred"}}), 500

    return app
