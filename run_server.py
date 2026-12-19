"""Development entry point: python run_server.py"""
from config import get_config
from app import create_app

cfg = get_config()
app = create_app(cfg)

if __name__ == "__main__":
    app.run(host=cfg.flask.host, port=cfg.flask.port, debug=cfg.flask.debug)
