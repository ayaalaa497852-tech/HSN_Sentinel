"""Release checks: Risk agent, orchestrator, date parsing, campaigns, triage, offline assets."""
from pathlib import Path

import pytest

from agents.monitor_agent.reader import _normalize_timestamp
from agents.risk_agent import RiskAgent
from app import create_app
from config import RISK_FACTORS, load_config
from core.shared_state import AgentName, AgentStatus, RawInput, make_mock_state
from database import Database, SentinelRepository
from main import analyse

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "samples" / "cicids2017_sample.csv"


@pytest.fixture
def cfg(tmp_path):
    return load_config(overrides={"detection": {"confidence_threshold": 0.2},
                                  "paths": {"reports_dir": str(tmp_path / "reports")},
                                  "database": {"sqlite_path": str(tmp_path / "db.sqlite")}}, environ={})


def test_risk_contract(cfg):
    state = make_mock_state(up_to=AgentName.RISK)
    RiskAgent(cfg).run(state)
    rows = state.risk_assessments
    assert len(rows) == len(state.detections)
    assert [r.rank for r in rows] == list(range(1, len(rows) + 1))
    for row in rows:
        assert set(row.factors) == set(RISK_FACTORS)
        assert row.risk_score == pytest.approx(
            100 * sum(cfg.risk.weights[k] * v for k, v in row.factors.items()), abs=0.051)


def test_risk_empty_is_skipped(cfg):
    state = make_mock_state(up_to=AgentName.RISK)
    state.detections = []
    RiskAgent(cfg).run(state)
    assert state.risk_assessments == [] and state.run_log[-1].status == AgentStatus.SKIPPED


def test_full_pipeline_completes(cfg):
    state = analyse(SAMPLE, cfg)
    assert state.metadata["supervisor.workflow_status"] == "completed"
    assert state.metadata["supervisor.validation"]["valid"] and not state.errors


def test_pipeline_stops_on_missing_file(cfg, tmp_path):
    state = analyse(tmp_path / "absent.csv", cfg)
    assert state.metadata["supervisor.workflow_status"] == "blocked"


@pytest.mark.parametrize("text,expected", [
    ("3/7/2017 13:05", "2017-07-03T13:05"),
    ("7/7/2017 3:30", "2017-07-07T15:30"),
    ("05/07/2017 02:15:09", "2017-07-05T14:15:09"),
    ("12/25/2026 09:00", "2026-12-25T09:00"),
    ("2026-11-17T20:00:00", "2026-11-17T20:00"),
])
def test_timestamps(text, expected):
    assert _normalize_timestamp(text).startswith(expected)


def test_campaigns_and_triage(cfg):
    state = analyse(SAMPLE, cfg)
    db = Database.from_config(cfg)
    repo = SentinelRepository(db)
    repo.save_state(state)
    client = create_app(cfg, repository=repo).test_client()
    groups = client.get(f"/api/campaigns?run_id={state.run_id}").get_json()["data"]
    ids = [i for g in groups for i in g["incident_ids"]]
    assert len(ids) == len(set(ids)) == len(state.detections)
    assert len(groups) < len(ids)

    url = f"/api/incidents/{ids[0]}/status"
    assert client.post(url, data={"run_id": state.run_id, "status": "resolved"}).status_code == 400
    assert client.post(url, json={"run_id": state.run_id, "status": "deleted"}).status_code == 400
    assert client.post(url, json={"run_id": "run-none", "status": "resolved"}).status_code == 404
    assert client.post(url, json={"run_id": state.run_id, "status": "resolved"}).status_code == 200
    assert client.get(f"/api/dashboard/stats?run_id={state.run_id}").get_json()["data"]["resolved_incidents"] == 1
    db.close()


def test_dashboard_needs_no_internet():
    html = (ROOT / "frontend" / "templates" / "base.html").read_text(encoding="utf-8")
    assert "https://" not in html
    for name in ("bootstrap.min.css", "bootstrap.bundle.min.js", "plotly-2.35.2.min.js"):
        assert (ROOT / "frontend" / "static" / "vendor" / name).stat().st_size > 1000


def test_demo_scenario_tells_the_story(tmp_path):
    cfg = load_config(config_file=str(ROOT / "config" / "sentinel_config.json"),
                      overrides={"paths": {"reports_dir": str(tmp_path)}}, environ={})
    state = analyse(ROOT / "data" / "samples" / "demo_scenario.csv", cfg)
    kinds = {d.attack_type.value for d in state.detections}
    assert {"port_scan", "brute_force", "privilege_escalation", "data_exfiltration", "dos"} <= kinds
    actions = {a.action_type.value for a in state.responses}
    assert {"isolate_host", "reset_credentials"} <= actions
    assert all(not a.automated for a in state.responses)
    assert max(len(i.related_event_ids) for i in state.investigations) > 1
