"""Agent handoffs, Flask contracts and browser smoke tests."""

from contextlib import contextmanager
from csv import DictReader
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
from threading import Thread
from urllib.request import urlopen

import pytest
from playwright.sync_api import expect
from werkzeug.serving import make_server

from app import create_app
from core.shared_state import AgentName, AgentStatus
from database.sample_data import SAMPLE_RUN_ID
from qa_demo import run_csv_pipeline


ROOT = Path(__file__).resolve().parents[1]


CDN_ASSETS = {
    "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css": (
        "text/css", "3c8f27e6009ccfd710a905e6dcf12d0ee3c6f2ac7da05b0572d3e0d12e736fc8"
    ),
    "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js": (
        "application/javascript", "0833b2e9c3a26c258476c46266e6877fc75218625162e0460be9a3a098a61c6c"
    ),
    "https://cdn.plot.ly/plotly-2.35.2.min.js": (
        "application/javascript", "6d21266ce1bd7d9e5ab4e115989c70c20de0382fd973a8f26ab58619eba4d603"
    ),
}


@pytest.fixture(scope="session")
def dashboard_assets():
    """Fetch the dashboard's pinned libraries with Python's verified TLS stack."""
    local = os.environ.get("QA_CDN_ASSETS") or str(ROOT / "frontend" / "static" / "vendor")
    assets = {}
    for url, (content_type, digest) in CDN_ASSETS.items():
        if local:
            body = (Path(local) / url.rsplit("/", 1)[1]).read_bytes()
        else:
            with urlopen(url, timeout=30) as response:
                body = response.read()
        assert sha256(body).hexdigest() == digest, f"Unexpected CDN asset bytes at {url}"
        assets[url] = (content_type, body)
    return assets


@contextmanager
def serve(server):
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_csv_to_agents_to_sqlite_to_api_and_dashboard(qa_config, repository, browser):
    source = ROOT / "data" / "samples" / "cicids2017_sample.csv"
    state = run_csv_pipeline(source, qa_config)

    assert {run.agent: run.status for run in state.run_log} == {
        agent: AgentStatus.SUCCESS for agent in AgentName
    }, [error.to_dict() for error in state.errors]
    assert state.events and state.detections and state.responses
    assert state.metadata["supervisor.workflow_status"] == "completed"
    assert state.metadata["supervisor.validation"]["valid"]
    assert not state.errors

    counts = repository.save_state(state)
    assert repository.db.query_all("PRAGMA foreign_key_check") == []
    app = create_app(qa_config, repository=repository)
    client = app.test_client()
    query = {"run_id": state.run_id, "limit": 200}
    events = {item["event_id"] for item in client.get(
        "/api/events", query_string=query).get_json()["data"]}
    incident = state.metadata["supervisor.incidents"][0]
    detail_response = client.get(f"/api/incidents/{incident['incident_id']}", query_string=query)
    assert detail_response.status_code == 200
    detail = detail_response.get_json()["data"]

    assert len(events) == counts["events"]
    assert set(detail["detection"]["event_ids"]) <= events
    assert set(detail["detection"]["event_ids"]) <= set(detail["investigation"]["related_event_ids"])
    assert detail["risk_assessment"]["investigation_id"] == detail["investigation"]["investigation_id"]
    assert detail["responses"]
    assert all(action["assessment_id"] == detail["risk_assessment"]["assessment_id"]
               and action["status"] == "proposed" and not action["automated"]
               for action in detail["responses"])
    report = client.get(f"/api/reports/{state.run_id}").get_json()["data"]
    assert report["run_id"] == state.run_id
    assert report["totals"]["incidents"] == counts["incidents"]

    page = browser.new_page()
    try:
        with serve(make_server("127.0.0.1", 0, app, threaded=True)) as url:
            page.goto(f"{url}/dashboard?source=api&run={state.run_id}")
            expect(page.locator("#srcPill")).to_have_text("LIVE API")
            expect(page.locator("#runId")).to_contain_text(state.run_id)
            expect(page.locator("#kpiEvents")).to_have_text(str(counts["events"]))
            expect(page.locator("#kpiIncidents")).to_have_text(str(counts["incidents"]))
    finally:
        page.close()


def test_failed_ingestion_stops_pipeline_and_is_reported(tmp_path, qa_config, repository):
    state = run_csv_pipeline(tmp_path / "absent.csv", qa_config)

    assert [run.agent for run in state.run_log] == [AgentName.INGESTION]
    assert state.metadata["supervisor.workflow_status"] == "blocked"
    assert not state.responses
    repository.save_state(state)
    client = create_app(qa_config, repository=repository).test_client()
    errors = client.get(f"/api/runs/{state.run_id}/errors").get_json()["data"]
    assert [error["code"] for error in errors] == ["io_error"]


def test_health_stats_and_run_detail(flask_app):
    client = flask_app.test_client()
    health = client.get("/api/health").get_json()["data"]
    assert health == {"status": "ok", "database": "connected"}
    run = client.get(f"/api/runs/{SAMPLE_RUN_ID}").get_json()["data"]
    stats = client.get("/api/dashboard/stats", query_string={"run_id": SAMPLE_RUN_ID}).get_json()["data"]
    assert run["events"] == stats["events"] == 5
    assert run["incidents"] == stats["total_incidents"] == 2
    assert stats["resolved_incidents"] == 1


@pytest.mark.parametrize("route", [
    "events", "detections", "alerts", "investigations", "risk-assessments",
    "responses", "incidents", "agent-runs",
])
def test_read_endpoints_return_records_for_selected_run(flask_app, route):
    response = flask_app.test_client().get(f"/api/{route}", query_string={"run_id": SAMPLE_RUN_ID})
    assert response.status_code == 200
    assert response.is_json
    assert response.get_json()["data"]


@pytest.mark.parametrize(("path", "status", "code"), [
    ("/api/events?limit=0", 400, "invalid_pagination"),
    ("/api/alerts?offset=foo", 400, "invalid_pagination"),
    ("/api/risk-assessments", 400, "missing_run_id"),
    ("/api/risk-assessments?run_id=run-mock00000001&order_by=invalid", 400, "invalid_filter"),
    ("/api/incidents?min_risk_score=high", 400, "invalid_filter"),
    ("/api/runs/run-missing", 404, "run_not_found"),
    ("/api/reports/run-missing", 404, "run_not_found"),
    ("/api/unknown", 404, "not_found"),
])
def test_api_errors_have_documented_shape(flask_app, path, status, code):
    response = flask_app.test_client().get(path)
    assert response.status_code == status
    error = response.get_json()["error"]
    assert error["code"] == code
    assert error["message"]


def test_per_run_event_pagination_returns_distinct_events(flask_app):
    client = flask_app.test_client()
    query = {"run_id": SAMPLE_RUN_ID, "limit": 2}
    first = client.get("/api/events", query_string={**query, "offset": 0}).get_json()
    second = client.get("/api/events", query_string={**query, "offset": 2}).get_json()
    assert first["limit"] == second["limit"] == 2
    assert second["offset"] == 2
    assert len(first["data"]) == len(second["data"]) == 2
    assert {row["event_id"] for row in first["data"]}.isdisjoint(
        row["event_id"] for row in second["data"]
    )


def test_read_only_api_preserves_method_not_allowed(flask_app):
    response = flask_app.test_client().post("/api/events")
    assert response.status_code == 405


@pytest.mark.parametrize("route", ["events", "detections", "investigations"])

def test_cross_run_pagination_returns_the_slice_of_combined_results(flask_app, route):
    client = flask_app.test_client()
    baseline = client.get(f"/api/{route}?limit=200")
    scoped = client.get(f"/api/{route}?run_id={SAMPLE_RUN_ID}&limit=200")
    assert baseline.status_code == scoped.status_code == 200
    offset = len(scoped.get_json()["data"])
    expected = baseline.get_json()["data"][offset:offset + 1]
    assert expected, "Fixture must have records in the second run"
    page = client.get(f"/api/{route}?limit=1&offset={offset}")
    assert page.status_code == 200
    assert page.get_json()["data"] == expected


def test_dashboard_api_mode_renders_all_pages_and_exports_run(flask_app, browser, dashboard_assets):
    context = browser.new_context(accept_downloads=True)
    try:
        def serve_asset(route):
            content_type, body = dashboard_assets[route.request.url]
            route.fulfill(status=200, content_type=content_type, body=body)

        for url in dashboard_assets:
            context.route(url, serve_asset)
        page = context.new_page()
        page_errors = []
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        query = f"?source=api&run={SAMPLE_RUN_ID}"
        checks = {
            "/dashboard": ("#kpiEvents", "5"),
            "/network": ("#nEvents", "5"),
            "/threats": ("#thCount", "(2 of 2)"),
            "/investigations": ("#tblInv", "Brute force"),
            "/response": ("#rcDone", "0"),
            "/reports": ("#rEvents", "5"),
        }
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            for path, (selector, expected) in checks.items():
                response = page.goto(url + path + query)
                assert response is not None and response.status == 200
                expect(page.locator("#srcPill")).to_have_text("LIVE API")
                expect(page.locator("#runId")).to_contain_text(SAMPLE_RUN_ID)
                expect(page.locator(selector)).to_contain_text(expected)
                if path == "/dashboard":
                    expect(page.locator("#chThreats .plotly")).to_have_count(1)
                if path == "/threats":
                    page.locator("#thSearch").fill("no-matching-incident")
                    expect(page.locator("#thCount")).to_have_text("(0 of 2)")
                    page.locator("#thSearch").clear()
                    page.locator("#tblThreats tbody tr").first.click()
                    expect(page.locator("#incidentDrawer")).to_have_class(re.compile(r"\bshow\b"))
            with page.expect_download() as download:
                page.locator("#btnJson").click()
            exported = json.loads(Path(download.value.path()).read_text(encoding="utf-8"))
            assert exported["run_id"] == SAMPLE_RUN_ID
            assert len(exported["events"]) == 5
            with page.expect_download() as download:
                page.locator("#btnCsv").click()
            with Path(download.value.path()).open(encoding="utf-8", newline="") as csv_file:
                incidents = list(DictReader(csv_file))
            assert len(incidents) == 2
            assert all(row["attack_type"] == "brute_force" and row["status"] for row in incidents)
            assert page_errors == []
    finally:
        context.close()


def test_dashboard_labels_mock_and_reports_api_failure(flask_app, browser):
    page = browser.new_page()
    try:
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            page.goto(url + "/dashboard?source=mock")
            expect(page.locator("#srcPill")).to_have_text("MOCK DATA")
            expect(page.locator("#mockBanner")).to_be_visible()

            page.route(re.compile(r".*/api/runs\?limit=1$"), lambda route: route.fulfill(status=503, body="Unavailable"))
            page.goto(url + "/dashboard?source=api")
            expect(page.locator("#srcPill")).to_have_text("NO DATA")
            expect(page.locator("#loadError")).to_contain_text("Could not load data")

            page.goto(url + "/dashboard?source=auto")
            expect(page.locator("#srcPill")).to_have_text("MOCK DATA")
            expect(page.locator("#mockBanner")).to_be_visible()
    finally:
        page.close()


def test_dashboard_sidebar_keeps_the_selected_run_and_mode(flask_app, browser):
    page = browser.new_page()
    try:
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            page.goto(f"{url}/dashboard?source=api&run={SAMPLE_RUN_ID}")
            expect(page.locator("#srcPill")).to_have_text("LIVE API")
            page.get_by_role("button", name="Explore").click()
            page.get_by_role("link", name="Network").click()
            assert page.url.endswith(f"/network?source=api&run={SAMPLE_RUN_ID}")
    finally:
        page.close()


def test_static_cloud_demo_works_without_external_requests(browser):
    dist = ROOT / "cloud_static"
    if not (dist / "index.html").is_file():
        pytest.skip("Pass the optional --cloud archive to prepare_qa_workspace.py")
    handler = partial(SimpleHTTPRequestHandler, directory=dist)
    page = browser.new_page(accept_downloads=True)
    try:
        with serve(ThreadingHTTPServer(("127.0.0.1", 0), handler)) as url:
            requests = []
            page.on("request", lambda request: requests.append(request.url))
            page.goto(url)
            page.get_by_role("button", name="Brand bait").click()
            expect(page.locator("#score")).to_have_text(re.compile(r"^89\b"))
            page.get_by_role("button", name="Cloud docs").click()
            expect(page.locator("#score")).to_have_text(re.compile(r"^5\b"))

            page.goto(url + "/#headers")
            page.locator("#provider").select_option("Vercel")
            with page.expect_download() as download:
                page.locator("#download").click()
            config = json.loads(Path(download.value.path()).read_text(encoding="utf-8"))
            assert config["outputDirectory"] == "dist"
            assert len(config["headers"][0]["headers"]) == 6

            page.goto(url + "/#dashboard")
            page.locator("#wave").click()
            expect(page.locator("#requests")).to_have_text("420")
            expect(page.locator("#flags")).to_have_text("37")
            page.locator("#reset").click()
            expect(page.locator("#requests")).to_have_text("0")

            page.goto(url + "/#cloud")
            page.locator("#measure").click()
            expect(page.locator("#timing")).to_contain_text("ms")
            assert requests and all(request.startswith(url + "/") for request in requests)
    finally:
        page.close()



def test_dashboard_flagged_rate_uses_distinct_detection_events(flask_app, browser):
    client = flask_app.test_client()
    query = {"run_id": SAMPLE_RUN_ID}
    events = client.get("/api/events", query_string=query).get_json()["data"]
    detections = client.get("/api/detections", query_string=query).get_json()["data"]
    flagged_ids = {event_id for row in detections for event_id in row["event_ids"]}
    assert len(flagged_ids) == len(events) == 5
    expected = f"{100 * len(flagged_ids) / len(events):.1f}% of events flagged"
    page = browser.new_page()
    try:
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            page.goto(f"{url}/dashboard?source=api&run={SAMPLE_RUN_ID}")
            expect(page.locator("#kpiEvents")).to_have_text("5")
            assert page.locator("#kpiEventsHint").inner_text() == expected
    finally:
        page.close()


def test_dashboard_errors_for_an_unknown_explicit_run(flask_app, browser):
    page = browser.new_page()
    try:
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            page.goto(url + "/dashboard?source=api&run=run-absent")
            expect(page.locator("#srcPill")).not_to_have_text("LOADING")
            assert page.locator("#srcPill").inner_text() == "NO DATA"
    finally:
        page.close()


def test_dashboard_csv_identifiers_match_incident_api(flask_app, browser):
    client = flask_app.test_client()
    response = client.get("/api/incidents", query_string={"run_id": SAMPLE_RUN_ID})
    assert response.status_code == 200
    expected = {item["incident_id"] for item in response.get_json()["data"]}
    assert len(expected) == 2
    page = browser.new_page(accept_downloads=True)
    try:
        with serve(make_server("127.0.0.1", 0, flask_app, threaded=True)) as url:
            page.goto(f"{url}/reports?source=api&run={SAMPLE_RUN_ID}")
            expect(page.locator("#rDet")).to_have_text("2")
            with page.expect_download() as download:
                page.locator("#btnCsv").click()
            with Path(download.value.path()).open(encoding="utf-8", newline="") as csv_file:
                exported_ids = {item["incident_id"] for item in DictReader(csv_file)}
            assert exported_ids == expected
    finally:
        page.close()
