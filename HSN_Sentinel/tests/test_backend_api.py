import os
import tempfile
import unittest

from config import load_config
from database import Database, SentinelRepository
from database.sample_data import seed_sample_database
from app import create_app


class BackendApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "api-test.db")
        cfg = load_config(overrides={"database": {"sqlite_path": self.db_path},
                                     "paths": {"data_dir": self.tmp.name,
                                               "sample_data_dir": self.tmp.name,
                                               "models_dir": self.tmp.name,
                                               "reports_dir": self.tmp.name,
                                               "logs_dir": self.tmp.name},
                                     "flask": {"debug": False}})
        self.db = Database(self.db_path)
        seed_sample_database(self.db)
        self.repo = SentinelRepository(self.db)
        self.app = create_app(cfg, repository=self.repo, database=self.db)
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["data"]["status"], "ok")

    def test_dashboard_stats(self):
        response = self.client.get("/api/dashboard/stats")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()["data"]
        self.assertIn("incidents", data)
        self.assertIn("critical_alerts", data)
        self.assertEqual(data["total_incidents"], data["incidents"])

    def test_required_lists(self):
        for endpoint in ("incidents", "alerts", "investigations", "responses"):
            response = self.client.get(f"/api/{endpoint}")
            self.assertEqual(response.status_code, 200, endpoint)
            self.assertIn("data", response.get_json())

    def test_incident_detail_lookup(self):
        incidents = self.repo.list_incidents(limit=1)
        runs = self.repo.list_runs(limit=1)
        if incidents and runs:
            item = incidents[0]
            run_id = runs[0]["run_id"]
            response = self.client.get(f"/api/incidents/{item.incident_id}?run_id={run_id}")
            self.assertEqual(response.status_code, 200)

    def test_pagination_validation(self):
        response = self.client.get("/api/incidents?limit=999")
        self.assertEqual(response.status_code, 400)

    def test_missing_run(self):
        response = self.client.get("/api/dashboard/stats?run_id=missing-run")
        self.assertEqual(response.status_code, 404)


    def test_risk_assessments_endpoint(self):
        run_id = self.repo.list_runs(limit=1)[0]["run_id"]
        response = self.client.get(f"/api/risk-assessments?run_id={run_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("data", response.get_json())

    def test_agent_runs_endpoint(self):
        run_id = self.repo.list_runs(limit=1)[0]["run_id"]
        response = self.client.get(f"/api/runs/{run_id}/agent-runs")
        self.assertEqual(response.status_code, 200)
        self.assertIn("data", response.get_json())

    def test_errors_endpoint(self):
        run_id = self.repo.list_runs(limit=1)[0]["run_id"]
        response = self.client.get(f"/api/runs/{run_id}/errors")
        self.assertEqual(response.status_code, 200)
        self.assertIn("data", response.get_json())


if __name__ == "__main__":
    unittest.main()
