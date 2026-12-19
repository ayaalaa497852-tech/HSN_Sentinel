import os
from pathlib import Path

import pytest

from config import load_config
from database import Database, SentinelRepository
from database.sample_data import seed_sample_database
from ml.sentinel_model import SentinelModel


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def qa_config(tmp_path):
    return load_config(
        config_file=str(ROOT / "config" / "sentinel_config.json"),
        overrides={
            "env": "testing",
            "paths": {
                "data_dir": str(tmp_path / "data"),
                "sample_data_dir": str(tmp_path / "samples"),
                "reports_dir": str(tmp_path / "reports"),
                "logs_dir": str(tmp_path / "logs"),
            },
            "response": {"auto_execute": False},
        },
        environ={},
    )


@pytest.fixture(scope="session")
def detector_model():
    config = load_config(environ={})
    return SentinelModel.load(config.model_path(), config.detection.feature_columns)


@pytest.fixture
def repository(tmp_path):
    db = Database(str(tmp_path / "qa.sqlite"))
    try:
        yield SentinelRepository(db)
    finally:
        db.close()


@pytest.fixture
def seeded_repository(repository):
    seed_sample_database(repository.db)
    return repository


@pytest.fixture
def flask_app(qa_config, seeded_repository):
    from app import create_app

    app = create_app(qa_config, repository=seeded_repository)
    app.config["TESTING"] = True
    return app


@pytest.fixture(scope="session")
def browser():
    from playwright.sync_api import sync_playwright
    from playwright.sync_api import Error

    executable = os.environ.get("QA_CHROMIUM")
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(executable_path=executable)
        except Error:
            pytest.fail("Chromium launch failed. Run python -m playwright install chromium "
                        "or set QA_CHROMIUM to a working browser.", pytrace=True)
        try:
            yield browser
        finally:
            browser.close()
