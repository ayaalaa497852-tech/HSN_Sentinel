"""Public website entry point:  gunicorn wsgi:app   (or  python wsgi.py  on your own computer)."""
import os
import secrets
from pathlib import Path

from werkzeug.middleware.proxy_fix import ProxyFix

from app import create_app
from app.public import run_analysis
from config import load_config

ROOT = Path(__file__).resolve().parent
config = load_config(config_file=str(ROOT / "config" / "sentinel_config.json"))
config.flask.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
config.flask.debug = False
config.flask.max_upload_mb = 8
config.ensure_directories()

app = create_app(config, public=True)
# Behind a hosting provider's proxy the visitor's address arrives in X-Forwarded-For.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=int(os.environ.get("PROXY_HOPS", "1")), x_proto=1)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True)

# Analyse the two real-traffic demo files once at startup.
repo = app.extensions["sentinel_repo"]
for name in ("cicids2017_real_mixed.csv", "cicids2017_real_ddos.csv"):
    state = run_analysis(ROOT / "data" / "samples" / name, config)
    repo.save_state(state, replace=False)
    app.config["PUBLIC_RUNS"].append(state.run_id)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
