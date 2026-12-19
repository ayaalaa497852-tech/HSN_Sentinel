"""The public website keeps each visitor's upload private and the demo read-only."""
import io
from pathlib import Path

import pytest

from app import create_app
from app.public import classify
from database import Database, SentinelRepository

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def site(qa_config, tmp_path):
    database = Database(str(tmp_path / "public.db"))
    app = create_app(qa_config, repository=SentinelRepository(database), database=database, public=True)
    yield app
    database.close()


def upload(client, data: bytes):
    return client.post("/api/analyze", data={"file": (io.BytesIO(data), "flows.csv")},
                       headers={"X-Requested-With": "sentinel"})


def test_upload_is_private_to_its_visitor(site):
    sample = (ROOT / "data" / "samples" / "cicids2017_real_mixed.csv").read_bytes()
    mine, other = site.test_client(), site.test_client()
    response = upload(mine, b"".join(sample.splitlines(keepends=True)[:101]))
    assert response.status_code == 200, response.get_json()
    run = response.get_json()["data"]["run_id"]
    assert mine.get(f"/api/events?run_id={run}").status_code == 200
    assert other.get(f"/api/events?run_id={run}").status_code == 404
    assert other.get("/api/runs").get_json()["data"] == []
    assert other.get("/api/events").status_code == 404


def test_bad_uploads_are_rejected(site):
    client = site.test_client()
    assert client.post("/api/analyze").status_code == 400
    assert upload(client, b"a,b\n").status_code == 400


@pytest.mark.parametrize("path", ["/.env", "/search?q=1+union+select+password", "/files?name=../../etc/passwd",
                                  "/wp-login.php", "/search?q=%3Cscript%3E"])
def test_live_rules_flag_each_demo_probe(path):
    assert classify(path, "Mozilla/5.0", 1)[1] != "info"


def test_normal_page_is_not_flagged():
    assert classify("/dashboard?run=run-1", "Mozilla/5.0", 1) == ("Normal", "info")
