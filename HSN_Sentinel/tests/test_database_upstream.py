"""
tests/test_database.py -- Unit tests for Person 10 (SQLite persistence layer: database/).

Run from the project root:
    SENTINEL_ENV=testing python -m unittest tests.test_database -v        (or: python -m pytest tests/test_database.py)

Only core/ + config.py + database/ are needed.  One test class at the end runs the REAL teammates' agents
(Persons 6, 7, 8, 9) and is skipped automatically when those packages are not on the path.
"""
from __future__ import annotations

import copy
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import load_config
from core.shared_state import (
    IOC, ActionStatus, ActionType, AgentName, AttackType, Detection, Investigation, LogEvent, PipelineStage,
    Report, ResponseAction, RiskAssessment, Severity, SharedState, TimelineEntry, ValidationError, make_mock_state,
)
from database import (
    AlertRecord, Database, DatabaseError, DuplicateRecordError, IncidentRecord, IntegrityViolationError,
    RecordNotFoundError, SentinelRepository, TriageStatus, get_database, reset_database,
)
from database import models as m
from database.sample_data import (
    SAMPLE_RUN_ID, SECOND_RUN_ID, build_sample_state, dump_sample_records, seed_sample_database,
)

TS = "2026-11-19T10:00:{:02d}+00:00"


def _comparable(state: SharedState) -> dict:
    """to_dict() without raw_input.records (records are not duplicated in the database)."""
    d = state.to_dict()
    d["raw_input"]["records"] = []
    return d


class DbCase(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(":memory:")
        self.addCleanup(self.db.close)
        self.repo = SentinelRepository(self.db)


# --------------------------------------------------------------------------- #
class TestDatabaseBasics(unittest.TestCase):
    def test_initialize_creates_tables_indexes_and_version(self):
        with Database(":memory:") as db:
            names = {r["name"] for r in db.query_all("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue(set(m.TABLE_NAMES).issubset(names))
            idx = {r["name"] for r in db.query_all("SELECT name FROM sqlite_master WHERE type='index'")}
            for stmt in m.INDEX_STATEMENTS:
                self.assertIn(stmt.split()[5], idx)
            self.assertEqual(db.schema_version(), m.DB_SCHEMA_VERSION)
            meta = {r["key"]: r["value"] for r in db.query_all("SELECT * FROM schema_meta")}
            self.assertEqual(meta["db_schema_version"], str(m.DB_SCHEMA_VERSION))
            self.assertEqual(meta["shared_schema_version"], "1.0.0")

    def test_initialize_is_idempotent(self):
        with Database(":memory:") as db:
            before = db.table_counts()
            db.initialize()
            db.initialize()
            self.assertEqual(db.table_counts(), before)

    def test_foreign_keys_are_on(self):
        with Database(":memory:") as db:
            self.assertEqual(db.scalar("PRAGMA foreign_keys"), 1)

    def test_from_config_testing_profile_is_in_memory(self):
        cfg = load_config(overrides={"env": "testing"}, environ={})
        with Database.from_config(cfg) as db:
            self.assertTrue(db.is_memory)

    def test_file_database_persists_between_connections(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(overrides={"database": {"sqlite_path": str(Path(tmp) / "sub" / "s.db")}}, environ={})
            with Database.from_config(cfg) as db:
                SentinelRepository(db).save_state(build_sample_state())
            with Database.from_config(cfg) as db:
                self.assertEqual(SentinelRepository(db).get_run(SAMPLE_RUN_ID)["events"], 5)
                self.assertEqual(db.integrity_problems(), [])

    def test_newer_database_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "future.db")
            con = sqlite3.connect(path)
            con.execute("PRAGMA user_version = 99")
            con.close()
            with self.assertRaises(DatabaseError):
                Database(path)

    def test_closed_database_raises(self):
        db = Database(":memory:")
        db.close()
        with self.assertRaises(DatabaseError):
            db.query_all("SELECT 1")

    def test_transaction_commit_and_rollback(self):
        with Database(":memory:") as db:
            with db.transaction():
                db.execute("INSERT INTO schema_meta(key, value) VALUES ('a', '1')")
            with self.assertRaises(RuntimeError):
                with db.transaction():
                    db.execute("INSERT INTO schema_meta(key, value) VALUES ('b', '2')")
                    raise RuntimeError("boom")
            self.assertIsNotNone(db.query_one("SELECT 1 FROM schema_meta WHERE key='a'"))
            self.assertIsNone(db.query_one("SELECT 1 FROM schema_meta WHERE key='b'"))

    def test_nested_transaction_rolls_back_only_inner_block(self):
        with Database(":memory:") as db:
            with db.transaction():
                db.execute("INSERT INTO schema_meta(key, value) VALUES ('outer', '1')")
                with self.assertRaises(RuntimeError):
                    with db.transaction():
                        db.execute("INSERT INTO schema_meta(key, value) VALUES ('inner', '1')")
                        raise RuntimeError("inner failure")
            self.assertIsNotNone(db.query_one("SELECT 1 FROM schema_meta WHERE key='outer'"))
            self.assertIsNone(db.query_one("SELECT 1 FROM schema_meta WHERE key='inner'"))

    def test_errors_are_translated(self):
        with Database(":memory:") as db:
            with self.assertRaises(DuplicateRecordError):
                db.execute("INSERT INTO schema_meta(key, value) VALUES ('db_schema_version', 'x')")
            with self.assertRaises(IntegrityViolationError):          # parent run does not exist
                db.execute("INSERT INTO run_metadata(run_id, metadata_json) VALUES ('nope', '{}')")
            with self.assertRaises(DatabaseError):
                db.execute("SELECT * FROM table_that_does_not_exist")

    def test_get_database_is_cached_and_resettable(self):
        reset_database()
        try:
            a, b = get_database(), get_database()
            self.assertIs(a, b)
            reset_database()
            self.assertIsNot(get_database(), a)
        finally:
            reset_database()


# --------------------------------------------------------------------------- #
class TestSaveLoadState(DbCase):
    def test_full_state_round_trip(self):
        state = build_sample_state()
        counts = self.repo.save_state(state)
        self.assertEqual(counts["events"], 5)
        self.assertEqual(counts["detections"], 2)
        self.assertEqual(counts["alerts"], 2)
        self.assertEqual(counts["investigations"], 2)
        self.assertEqual(counts["risk_assessments"], 2)
        self.assertEqual(counts["responses"], 3)
        self.assertEqual(counts["incidents"], 2)
        self.assertEqual(counts["reports"], 1)
        self.assertEqual(self.db.integrity_problems(), [])
        loaded = self.repo.load_state(SAMPLE_RUN_ID)
        self.assertEqual(_comparable(loaded), _comparable(state))          # invariant I10 through the database

    def test_partial_pipeline_state_round_trip(self):
        state = make_mock_state(up_to=AgentName.RISK)                       # events, detections, investigations only
        self.repo.save_state(state)
        loaded = self.repo.load_state(state.run_id)
        self.assertEqual(_comparable(loaded), _comparable(state))
        self.assertIsNone(self.repo.get_report(state.run_id))
        self.assertEqual(self.repo.list_risk_assessments(state.run_id), [])

    def test_empty_state_round_trip(self):
        state = SharedState(run_id="run-empty0000001")
        self.repo.save_state(state)
        self.assertEqual(_comparable(self.repo.load_state("run-empty0000001")), _comparable(state))

    def test_load_missing_run_returns_none(self):
        self.assertIsNone(self.repo.load_state("run-missing"))
        self.assertIsNone(self.repo.get_run("run-missing"))

    def test_save_replaces_existing_run_without_duplicates(self):
        state = build_sample_state()
        self.repo.save_state(state)
        self.repo.save_state(state)
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["events"], 5)
        self.assertEqual(self.db.table_counts()["events"], 5)
        self.assertEqual(len(self.repo.list_runs()), 1)

    def test_save_without_replace_raises_and_keeps_old_data(self):
        state = build_sample_state()
        self.repo.save_state(state)
        with self.assertRaises(DuplicateRecordError):
            self.repo.save_state(state, replace=False)
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["events"], 5)

    def test_save_is_atomic_when_a_reference_is_broken(self):
        state = build_sample_state()
        state.detections[0].event_ids.append("evt-does-not-exist")          # violates invariant I3
        with self.assertRaises(IntegrityViolationError):
            self.repo.save_state(state)
        self.assertFalse(self.repo.run_exists(SAMPLE_RUN_ID))
        self.assertTrue(all(n == 0 for t, n in self.db.table_counts().items() if t != "schema_meta"))

    def test_failed_replace_keeps_the_previous_version(self):
        state = build_sample_state()
        self.repo.save_state(state)
        broken = copy.deepcopy(state)
        broken.responses[0].assessment_id = "ra-unknown"
        with self.assertRaises(IntegrityViolationError):
            self.repo.save_state(broken)
        self.assertEqual(_comparable(self.repo.load_state(SAMPLE_RUN_ID)), _comparable(state))

    def test_same_ids_in_two_runs_do_not_collide(self):
        self.repo.save_state(build_sample_state(SAMPLE_RUN_ID))
        self.repo.save_state(build_sample_state(SECOND_RUN_ID))
        self.assertEqual(self.db.table_counts()["events"], 10)
        self.assertEqual(self.repo.get_event(SAMPLE_RUN_ID, "evt-0001").event_id,
                         self.repo.get_event(SECOND_RUN_ID, "evt-0001").event_id)
        self.assertEqual(self.db.integrity_problems(), [])

    def test_delete_run_cascades_and_keeps_other_runs(self):
        self.repo.save_state(build_sample_state(SAMPLE_RUN_ID))
        self.repo.save_state(build_sample_state(SECOND_RUN_ID))
        self.assertTrue(self.repo.delete_run(SAMPLE_RUN_ID))
        self.assertFalse(self.repo.delete_run(SAMPLE_RUN_ID))
        self.assertIsNone(self.repo.get_run(SAMPLE_RUN_ID))
        counts = self.db.table_counts()
        for table, rows in (("events", 5), ("detections", 2), ("alerts", 2), ("investigations", 2),
                            ("risk_assessments", 2), ("response_actions", 3), ("incidents", 2), ("reports", 1),
                            ("timeline_entries", 5), ("iocs", 2), ("agent_runs", 5)):
            self.assertEqual(counts[table], rows, table)
        self.assertEqual(self.db.integrity_problems(), [])

    def test_metadata_and_final_report_are_kept(self):
        self.repo.save_state(build_sample_state())
        self.assertEqual(self.repo.get_run_metadata(SAMPLE_RUN_ID)["supervisor.workflow_status"], "completed")
        self.assertIn("incidents", self.repo.get_final_report(SAMPLE_RUN_ID)["totals"])
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["workflow_status"], "completed")

    def test_errors_and_run_log_are_stored(self):
        state = build_sample_state()
        state.add_error(AgentName.DETECTION, "parse_error", "bad record #3", recoverable=True, details={"idx": 3})
        self.repo.save_state(state)
        errors = self.repo.list_errors(SAMPLE_RUN_ID)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].details, {"idx": 3})
        self.assertEqual(len(self.repo.list_errors(SAMPLE_RUN_ID, code="timeout")), 0)
        self.assertEqual([r.agent for r in self.repo.list_agent_runs(SAMPLE_RUN_ID)],
                         [r.agent for r in state.run_log])
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["error_count"], 1)

    def test_bad_alert_dict_fails_before_anything_is_written(self):
        state = build_sample_state()
        state.metadata["detection.alerts"][0]["severity"] = "bogus"
        with self.assertRaises(ValidationError):
            self.repo.save_state(state)
        self.assertFalse(self.repo.run_exists(SAMPLE_RUN_ID))

    def test_unicode_and_json_columns_round_trip(self):
        state = build_sample_state()
        state.events[0].raw = "Failed password for مستخدم from 203.0.113.50"
        state.events[0].attributes = {"nested": {"a": [1, 2, 3]}, "arabic": "تجربة"}
        self.repo.save_state(state)
        self.assertEqual(self.repo.get_event(SAMPLE_RUN_ID, "evt-0001").attributes["arabic"], "تجربة")
        self.assertEqual(_comparable(self.repo.load_state(SAMPLE_RUN_ID)), _comparable(state))


# --------------------------------------------------------------------------- #
class TestRuns(DbCase):
    def test_create_run_and_update(self):
        run_id = self.repo.create_run(source_type="csv", source_path="x.csv", options={"a": 1})
        self.assertTrue(run_id.startswith("run-"))
        run = self.repo.get_run(run_id)
        self.assertEqual((run["stage"], run["source_type"], run["options"]), ("created", "csv", {"a": 1}))
        self.repo.update_run(run_id, stage=PipelineStage.INGESTED, workflow_status="partial")
        self.assertEqual(self.repo.get_run(run_id)["stage"], "ingested")
        with self.assertRaises(RecordNotFoundError):
            self.repo.update_run("run-nope", stage="failed")
        with self.assertRaises(ValidationError):
            self.repo.update_run(run_id, stage="not-a-stage")
        with self.assertRaises(DuplicateRecordError):
            self.repo.create_run(run_id)

    def test_list_runs_newest_first_filter_and_pagination(self):
        for i in range(5):
            self.repo.create_run(f"run-{i}", created_at=TS.format(i), stage="responded" if i % 2 == 0 else "failed")
        self.assertEqual([r["run_id"] for r in self.repo.list_runs()], [f"run-{i}" for i in (4, 3, 2, 1, 0)])
        self.assertEqual([r["run_id"] for r in self.repo.list_runs(stage="failed")], ["run-3", "run-1"])
        self.assertEqual([r["run_id"] for r in self.repo.list_runs(limit=2, offset=1)], ["run-3", "run-2"])
        with self.assertRaises(ValidationError):
            self.repo.list_runs(limit=-1)


# --------------------------------------------------------------------------- #
class TestEvents(DbCase):
    def setUp(self):
        super().setUp()
        self.run = self.repo.create_run("run-ev")

    def _event(self, i, **kw):
        base = dict(event_id=f"evt-{i}", timestamp=TS.format(i), source="auth.log", event_type="login_failed",
                    src_ip="203.0.113.50", dst_ip="10.0.0.5", user="admin", host="srv-01",
                    features={"duration": float(i)})
        base.update(kw)
        return LogEvent(**base)

    def test_add_get_and_unknown_run(self):
        e = self._event(1)
        self.repo.add_event(self.run, e)
        self.assertEqual(self.repo.get_event(self.run, "evt-1").to_dict(), e.to_dict())
        self.assertIsNone(self.repo.get_event(self.run, "evt-99"))
        with self.assertRaises(RecordNotFoundError):
            self.repo.add_event("run-unknown", e)
        with self.assertRaises(DuplicateRecordError):
            self.repo.add_event(self.run, e)

    def test_bulk_insert_is_all_or_nothing(self):
        events = [self._event(i) for i in range(1, 4)] + [self._event(1)]      # duplicate id at the end
        with self.assertRaises(DuplicateRecordError):
            self.repo.add_events(self.run, events)
        self.assertEqual(self.repo.count_events(self.run), 0)
        self.assertEqual(self.repo.add_events(self.run, events[:3]), 3)

    def test_order_filters_time_range_and_pagination(self):
        self.repo.add_events(self.run, [self._event(5, src_ip="198.51.100.7", user="root"), self._event(2),
                                        self._event(9, event_type="login_success", host="srv-02"), self._event(3)])
        self.assertEqual([e.event_id for e in self.repo.list_events(self.run)],
                         ["evt-5", "evt-2", "evt-9", "evt-3"])                   # agent order preserved
        self.assertEqual([e.event_id for e in self.repo.list_events(self.run, order_by_time=True)],
                         ["evt-2", "evt-3", "evt-5", "evt-9"])
        self.assertEqual([e.event_id for e in self.repo.list_events(self.run, src_ip="198.51.100.7")], ["evt-5"])
        self.assertEqual(self.repo.count_events(self.run, user="admin"), 3)
        self.assertEqual(self.repo.count_events(self.run, event_type="login_success", host="srv-02"), 1)
        in_range = self.repo.list_events(self.run, start=TS.format(3), end=TS.format(5), order_by_time=True)
        self.assertEqual([e.event_id for e in in_range], ["evt-3", "evt-5"])
        zulu = self.repo.count_events(self.run, start="2026-11-19T10:00:04Z")     # 'Z' suffix works as well
        self.assertEqual(zulu, 2)
        self.assertEqual([e.event_id for e in self.repo.list_events(self.run, limit=2, offset=1)], ["evt-2", "evt-9"])

    def test_update_label_and_delete(self):
        self.repo.add_event(self.run, self._event(1))
        self.assertEqual(self.repo.update_event_label(self.run, "evt-1", "attack").label, "attack")
        with self.assertRaises(RecordNotFoundError):
            self.repo.update_event_label(self.run, "evt-9", "x")
        self.assertTrue(self.repo.delete_event(self.run, "evt-1"))
        self.assertFalse(self.repo.delete_event(self.run, "evt-1"))

    def test_event_in_use_cannot_be_deleted(self):
        self.repo.save_state(build_sample_state())
        with self.assertRaises(IntegrityViolationError):
            self.repo.delete_event(SAMPLE_RUN_ID, "evt-0001")
        self.assertIsNotNone(self.repo.get_event(SAMPLE_RUN_ID, "evt-0001"))

    def test_check_constraints_on_raw_sql(self):
        with self.assertRaises(IntegrityViolationError):
            self.db.execute("INSERT INTO events(run_id, event_id, timestamp, timestamp_epoch, source, dst_port) "
                            "VALUES (?, 'x', 't', 0, 's', 70000)", (self.run,))


# --------------------------------------------------------------------------- #
class TestDetectionsAndCascade(DbCase):
    def test_add_get_list_filters(self):
        run = self.repo.create_run("run-d")
        self.repo.add_events(run, [LogEvent(event_id=f"evt-{i}", timestamp=TS.format(i), source="s") for i in range(1, 5)])
        d1 = Detection(event_ids=["evt-3", "evt-1"], attack_type=AttackType.DOS, confidence=0.6, detection_id="det-1",
                       explanation={"duration": 0.5})
        d2 = Detection(event_ids=["evt-2"], attack_type=AttackType.PORT_SCAN, confidence=0.9, detection_id="det-2")
        self.repo.add_detection(run, d1)
        self.repo.add_detection(run, d2)
        self.assertEqual(self.repo.get_detection(run, "det-1").to_dict(), d1.to_dict())      # event order kept
        self.assertEqual([d.detection_id for d in self.repo.list_detections(run)], ["det-1", "det-2"])
        self.assertEqual([d.detection_id for d in self.repo.list_detections(run, attack_type="port_scan")], ["det-2"])
        self.assertEqual([d.detection_id for d in self.repo.list_detections(run, min_confidence=0.7)], ["det-2"])
        with self.assertRaises(ValidationError):
            self.repo.list_detections(run, attack_type="nonsense")
        with self.assertRaises(IntegrityViolationError):
            self.repo.add_detection(run, Detection(event_ids=["evt-404"], attack_type="dos", confidence=0.5))

    def test_deleting_a_detection_cascades_to_everything_derived_from_it(self):
        self.repo.save_state(build_sample_state())
        self.assertTrue(self.repo.delete_detection(SAMPLE_RUN_ID, "det-0002"))
        counts = self.repo.get_run(SAMPLE_RUN_ID)
        self.assertEqual((counts["detections"], counts["alerts"], counts["investigations"], counts["risk_assessments"],
                          counts["incidents"]), (1, 1, 1, 1, 1))
        self.assertEqual(counts["responses"], 1)                  # act-0001/0002 hung on ra-0002
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["events"], 5)        # events are never deleted
        self.assertEqual(self.db.integrity_problems(), [])


# --------------------------------------------------------------------------- #
class TestAlerts(DbCase):
    def setUp(self):
        super().setUp()
        self.repo.save_state(build_sample_state())
        self.alert = build_sample_state().metadata["detection.alerts"][0]

    def test_from_person6_dict_and_getters(self):
        record = self.repo.get_alert(SAMPLE_RUN_ID, self.alert["alert_id"])
        self.assertEqual(record.attack_type, AttackType.BRUTE_FORCE)
        self.assertEqual(record.triage_status, TriageStatus.OPEN)
        self.assertEqual(record.event_ids, self.alert["event_ids"])
        self.assertEqual(self.repo.get_alert_for_detection(SAMPLE_RUN_ID, self.alert["detection_id"]).alert_id,
                         record.alert_id)
        self.assertIsNone(self.repo.get_alert(SAMPLE_RUN_ID, "alr-nope"))

    def test_add_alert_validation_duplicates_and_parent(self):
        other = dict(self.alert, alert_id="alr-zzzz")
        with self.assertRaises(DuplicateRecordError):                      # one alert per detection
            self.repo.add_alert(SAMPLE_RUN_ID, other)
        with self.assertRaises(IntegrityViolationError):                   # unknown detection
            self.repo.add_alert(SAMPLE_RUN_ID, dict(self.alert, alert_id="alr-new", detection_id="det-404"))
        with self.assertRaises(ValidationError):
            AlertRecord.from_dict({"alert_id": "a"})
        with self.assertRaises(ValidationError):
            AlertRecord.from_dict(dict(self.alert, confidence=1.5))
        with self.assertRaises(RecordNotFoundError):
            self.repo.add_alert("run-unknown", self.alert)

    def test_list_order_filters_and_update(self):
        by_sev = self.repo.list_alerts(SAMPLE_RUN_ID)
        self.assertEqual([a.severity for a in by_sev], [Severity.CRITICAL, Severity.CRITICAL])
        self.repo.save_state(build_sample_state(SECOND_RUN_ID))
        self.assertEqual(len(self.repo.list_alerts()), 4)                  # all runs
        self.assertEqual(len(self.repo.list_alerts(severity="critical", attack_type="brute_force")), 4)
        self.assertEqual(self.repo.list_alerts(severity="low"), [])
        updated = self.repo.update_alert_triage(SAMPLE_RUN_ID, self.alert["alert_id"], "false_positive", notes="lab test")
        self.assertEqual((updated.triage_status, updated.notes), (TriageStatus.FALSE_POSITIVE, "lab test"))
        self.assertGreaterEqual(updated.updated_at, updated.created_at)
        self.assertEqual(len(self.repo.list_alerts(triage_status="false_positive")), 1)
        with self.assertRaises(RecordNotFoundError):
            self.repo.update_alert_triage(SAMPLE_RUN_ID, "alr-nope", "open")
        with self.assertRaises(ValidationError):
            self.repo.update_alert_triage(SAMPLE_RUN_ID, self.alert["alert_id"], "closed")

    def test_delete_alert(self):
        self.assertTrue(self.repo.delete_alert(SAMPLE_RUN_ID, self.alert["alert_id"]))
        self.assertFalse(self.repo.delete_alert(SAMPLE_RUN_ID, self.alert["alert_id"]))


# --------------------------------------------------------------------------- #
class TestInvestigations(DbCase):
    def setUp(self):
        super().setUp()
        self.repo.save_state(make_mock_state(up_to=AgentName.INVESTIGATION))     # events + detections only
        self.inv = Investigation(
            investigation_id="inv-x", detection_id="det-0001", summary="s", related_event_ids=["evt-0002", "evt-0001"],
            timeline=[TimelineEntry(TS.format(2), "evt-0002", "second"), TimelineEntry(TS.format(1), "evt-0001", "first")],
            iocs=[IOC("ip", "203.0.113.50", "attacker"), IOC("user", "admin", "targeted")],
            affected_hosts=["srv-01"], affected_users=["admin"], tactics=["Credential Access"], techniques=["T1110"],
            findings=["f1", "f2"], confidence=0.8)

    def test_round_trip_keeps_order_of_every_list(self):
        self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, self.inv)
        loaded = self.repo.get_investigation(SAMPLE_RUN_ID_MOCK, "inv-x")
        self.assertEqual(loaded.to_dict(), self.inv.to_dict())
        self.assertEqual(self.repo.get_investigation_for_detection(SAMPLE_RUN_ID_MOCK, "det-0001").investigation_id, "inv-x")
        self.assertEqual([i.investigation_id for i in self.repo.list_investigations(SAMPLE_RUN_ID_MOCK)], ["inv-x"])

    def test_one_investigation_per_detection(self):
        self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, self.inv)
        with self.assertRaises(DuplicateRecordError):
            self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, Investigation(detection_id="det-0001", summary="again",
                                                                          investigation_id="inv-y"))

    def test_broken_related_event_rolls_back_the_whole_report(self):
        bad = Investigation(detection_id="det-0001", summary="s", investigation_id="inv-bad",
                            related_event_ids=["evt-0001", "evt-404"], iocs=[IOC("ip", "1.2.3.4")])
        with self.assertRaises(IntegrityViolationError):
            self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, bad)
        self.assertIsNone(self.repo.get_investigation(SAMPLE_RUN_ID_MOCK, "inv-bad"))
        self.assertEqual(self.db.table_counts()["iocs"], 0)

    def test_unknown_detection_is_rejected(self):
        with self.assertRaises(IntegrityViolationError):
            self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, Investigation(detection_id="det-404", summary="s"))

    def test_find_iocs_across_runs(self):
        self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, self.inv)
        self.repo.save_state(build_sample_state(SECOND_RUN_ID))
        hits = self.repo.find_iocs("203.0.113.50")
        self.assertEqual({h["run_id"] for h in hits}, {SAMPLE_RUN_ID_MOCK, SECOND_RUN_ID})
        self.assertEqual(len(self.repo.find_iocs(ioc_type="user")), 1)
        self.assertEqual(len(self.repo.find_iocs("203.0.113.50", run_id=SECOND_RUN_ID)), 2)
        self.assertEqual(self.repo.find_iocs("9.9.9.9"), [])
        with self.assertRaises(ValidationError):
            self.repo.find_iocs(ioc_type="mac_address")

    def test_delete_investigation_blocked_while_used_by_risk(self):
        self.repo.save_state(build_sample_state(SECOND_RUN_ID))
        with self.assertRaises(IntegrityViolationError):
            self.repo.delete_investigation(SECOND_RUN_ID, "inv-0001")
        self.repo.add_investigation(SAMPLE_RUN_ID_MOCK, self.inv)
        self.assertTrue(self.repo.delete_investigation(SAMPLE_RUN_ID_MOCK, "inv-x"))
        self.assertEqual(self.db.table_counts()["timeline_entries"], 5)       # only the second run's remain


SAMPLE_RUN_ID_MOCK = "run-mock00000001"


# --------------------------------------------------------------------------- #
class TestRiskResponsesReport(DbCase):
    def setUp(self):
        super().setUp()
        self.repo.save_state(build_sample_state())

    def test_risk_ordering_filters(self):
        self.assertEqual([r.rank for r in self.repo.list_risk_assessments(SAMPLE_RUN_ID)], [1, 2])
        self.assertEqual([r.assessment_id for r in self.repo.list_risk_assessments(SAMPLE_RUN_ID, order_by="seq")],
                         ["ra-0001", "ra-0002"])
        self.assertEqual([r.assessment_id for r in self.repo.list_risk_assessments(SAMPLE_RUN_ID, order_by="score")],
                         ["ra-0002", "ra-0001"])
        self.assertEqual([r.severity for r in self.repo.list_risk_assessments(SAMPLE_RUN_ID, severity="critical")],
                         [Severity.CRITICAL])
        self.assertEqual(len(self.repo.list_risk_assessments(SAMPLE_RUN_ID, min_score=80)), 1)
        self.assertEqual(self.repo.get_risk_assessment_for_detection(SAMPLE_RUN_ID, "det-0001").assessment_id, "ra-0001")
        with self.assertRaises(ValidationError):
            self.repo.list_risk_assessments(SAMPLE_RUN_ID, order_by="color")

    def test_risk_constraints(self):
        with self.assertRaises(IntegrityViolationError):                  # CHECK risk_score <= 100 (bypassing core)
            self.db.execute("UPDATE risk_assessments SET risk_score = 101 WHERE assessment_id = 'ra-0001'")
        with self.assertRaises(DuplicateRecordError):                     # one assessment per detection
            self.repo.add_risk_assessment(SAMPLE_RUN_ID, RiskAssessment(
                detection_id="det-0001", risk_score=5, severity="info", assessment_id="ra-dup"))

    def test_response_filters_and_status_update(self):
        urgent = self.repo.list_responses(run_id=SAMPLE_RUN_ID, max_priority=1)
        self.assertEqual([a.action_id for a in urgent], ["act-0001", "act-0002"])
        self.assertEqual([a.action_id for a in self.repo.list_responses(run_id=SAMPLE_RUN_ID, order_by="seq")],
                         ["act-0001", "act-0002", "act-0003"])
        self.assertEqual(len(self.repo.list_responses(action_type=ActionType.BLOCK_IP)), 1)
        self.assertEqual(len(self.repo.list_responses(target="admin")), 1)
        self.assertEqual(len(self.repo.list_responses(assessment_id="ra-0002")), 2)
        action = self.repo.update_response_status(SAMPLE_RUN_ID, "act-0001", ActionStatus.APPROVED)
        self.assertEqual(action.status, ActionStatus.APPROVED)
        self.assertFalse(action.automated)
        self.assertEqual(len(self.repo.list_responses(status="approved")), 1)
        with self.assertRaises(RecordNotFoundError):
            self.repo.update_response_status(SAMPLE_RUN_ID, "act-404", "approved")

    def test_automated_actions_are_impossible(self):
        with self.assertRaises(IntegrityViolationError):
            self.db.execute("UPDATE response_actions SET automated = 1 WHERE action_id = 'act-0001'")
        state = build_sample_state("run-auto0000001")
        state.responses[0].automated = True
        with self.assertRaises(IntegrityViolationError):
            self.repo.save_state(state)
        self.assertFalse(self.repo.run_exists("run-auto0000001"))

    def test_response_needs_an_existing_assessment(self):
        with self.assertRaises(IntegrityViolationError):
            self.repo.add_response(SAMPLE_RUN_ID, ResponseAction(assessment_id="ra-404", action_type="monitor",
                                                                 target="x", rationale="r"))
        new = self.repo.add_response(SAMPLE_RUN_ID, ResponseAction(
            assessment_id="ra-0001", action_type="escalate", target="srv-01", rationale="r", action_id="act-new"))
        self.assertEqual(self.repo.get_response(SAMPLE_RUN_ID, "act-new").to_dict(), new.to_dict())
        self.assertTrue(self.repo.delete_response(SAMPLE_RUN_ID, "act-new"))

    def test_report_save_replace_delete(self):
        original = self.repo.get_report(SAMPLE_RUN_ID)
        self.assertEqual(original.totals["events"], 5)
        changed = Report(run_id=SAMPLE_RUN_ID, title="New", summary="s", report_id="rep-new",
                         totals={"events": 5}, output_paths={"json": "/tmp/x.json"})
        self.repo.save_report(SAMPLE_RUN_ID, changed)
        self.assertEqual(self.repo.get_report(SAMPLE_RUN_ID).to_dict(), changed.to_dict())
        self.assertEqual(self.db.table_counts()["reports"], 1)
        self.assertTrue(self.repo.delete_report(SAMPLE_RUN_ID))
        self.assertIsNone(self.repo.get_report(SAMPLE_RUN_ID))
        with self.assertRaises(RecordNotFoundError):
            self.repo.save_report("run-unknown", changed)


# --------------------------------------------------------------------------- #
class TestIncidents(DbCase):
    def setUp(self):
        super().setUp()
        seed_sample_database(self.db, with_workflow_updates=False)
        self.supervisor_dict = build_sample_state().metadata["supervisor.incidents"][0]

    def test_from_person9_dict(self):
        inc = self.repo.get_incident(SAMPLE_RUN_ID, self.supervisor_dict["incident_id"])
        self.assertEqual(inc.completeness.value, "complete")                    # supervisor "status" -> completeness
        self.assertEqual(inc.triage_status, TriageStatus.OPEN)
        self.assertEqual(inc.related_event_ids, self.supervisor_dict["related_event_ids"])
        self.assertEqual(inc.iocs, self.supervisor_dict["iocs"])
        self.assertNotIn("event_trace", inc.to_dict())

    def test_unassessed_incident_without_risk(self):
        run = self.repo.create_run("run-inc")
        self.repo.add_events(run, [LogEvent(event_id="evt-1", timestamp=TS.format(1), source="s")])
        self.repo.add_detection(run, Detection(event_ids=["evt-1"], attack_type="anomaly", confidence=0.7,
                                               detection_id="det-1"))
        inc = self.repo.add_incident(run, {"incident_id": "incident-det-1", "detection_id": "det-1",
                                           "attack_type": "anomaly", "confidence": 0.7, "severity": None,
                                           "risk_score": None, "event_ids": ["evt-1"],
                                           "related_event_ids": ["evt-1"], "status": "incomplete"})
        self.assertIsNone(inc.severity)
        self.assertEqual(inc.completeness.value, "incomplete")
        self.assertEqual(self.repo.get_incident_detail(run, "incident-det-1")["risk_assessment"], None)

    def test_list_order_filters(self):
        incidents = self.repo.list_incidents(SAMPLE_RUN_ID)
        self.assertEqual([i.risk_score for i in incidents], [86.0, 78.5])
        self.assertEqual(len(self.repo.list_incidents()), 4)
        self.assertEqual(len(self.repo.list_incidents(severity="high")), 2)
        self.assertEqual(len(self.repo.list_incidents(min_risk_score=80)), 2)
        self.assertEqual(len(self.repo.list_incidents(SAMPLE_RUN_ID, event_id="evt-0005")), 1)   # det-0002 only
        self.assertEqual(len(self.repo.list_incidents(SAMPLE_RUN_ID, event_id="evt-0001")), 2)   # related to both
        self.assertEqual(self.repo.list_incidents(triage_status="resolved"), [])
        self.assertEqual(len(self.repo.list_incidents(limit=1)), 1)

    def test_update_triage_and_delete(self):
        inc = self.repo.update_incident_triage(SAMPLE_RUN_ID, "incident-det-0001", TriageStatus.RESOLVED, notes="done")
        self.assertEqual((inc.triage_status, inc.notes), (TriageStatus.RESOLVED, "done"))
        with self.assertRaises(RecordNotFoundError):
            self.repo.update_incident_triage(SAMPLE_RUN_ID, "incident-nope", "open")
        self.assertTrue(self.repo.delete_incident(SAMPLE_RUN_ID, "incident-det-0001"))
        self.assertEqual(self.db.integrity_problems(), [])
        self.assertEqual(self.repo.get_run(SAMPLE_RUN_ID)["detections"], 2)      # only the incident row went away

    def test_incident_detail_joins_every_related_table(self):
        detail = self.repo.get_incident_detail(SAMPLE_RUN_ID, "incident-det-0002")
        self.assertEqual(detail["incident"]["risk_score"], 86.0)
        self.assertEqual(detail["detection"]["detection_id"], "det-0002")
        self.assertEqual(detail["alert"]["alert_id"], "alr-0002")
        self.assertEqual(detail["investigation"]["investigation_id"], "inv-0002")
        self.assertEqual(detail["risk_assessment"]["assessment_id"], "ra-0002")
        self.assertEqual([a["action_id"] for a in detail["responses"]], ["act-0001", "act-0002"])
        self.assertEqual([e["event_id"] for e in detail["events"]], ["evt-0001", "evt-0002", "evt-0003", "evt-0004", "evt-0005"])
        self.assertIsNone(self.repo.get_incident_detail(SAMPLE_RUN_ID, "incident-nope"))

    def test_incident_record_validation(self):
        with self.assertRaises(ValidationError):
            IncidentRecord.from_dict({"incident_id": "i"})
        with self.assertRaises(ValidationError):
            IncidentRecord.from_dict(dict(self.supervisor_dict, risk_score=140))
        with self.assertRaises(ValidationError):
            IncidentRecord.from_dict(dict(self.supervisor_dict, attack_type="alien"))
        with self.assertRaises(DuplicateRecordError):
            self.repo.add_incident(SAMPLE_RUN_ID, self.supervisor_dict)


# --------------------------------------------------------------------------- #
class TestStatisticsAndSampleData(DbCase):
    def test_statistics(self):
        seed_sample_database(self.db)
        stats = self.repo.get_statistics()
        self.assertEqual((stats["runs"], stats["events"], stats["incidents"], stats["responses"]), (2, 10, 4, 6))
        self.assertEqual(stats["incidents_by_severity"], {"high": 2, "critical": 2})
        self.assertEqual(stats["alerts_by_triage_status"], {"open": 3, "acknowledged": 1})
        self.assertEqual(stats["responses_by_status"], {"proposed": 5, "approved": 1})
        self.assertEqual(stats["top_source_ips"], {"203.0.113.50": 10})
        one = self.repo.get_statistics(SECOND_RUN_ID)
        self.assertEqual((one["runs"], one["events"], one["detections"]), (1, 5, 2))
        self.assertEqual(self.repo.get_statistics("run-none")["events"], 0)

    def test_sample_data_builds_a_consistent_database(self):
        seed_sample_database(self.db)
        self.assertEqual(self.db.integrity_problems(), [])
        counts = self.db.table_counts()
        self.assertEqual((counts["runs"], counts["events"], counts["alerts"], counts["incidents"]), (2, 10, 4, 4))
        dump = dump_sample_records(self.db)
        self.assertEqual(set(dump), set(m.TABLE_NAMES))
        self.assertEqual(dump["events"]["rows_in_run"], 5)
        self.assertEqual(dump["events"]["sample"][0]["features_json"]["failed_logins_1m"], 1.0)

    def test_drop_all_and_reinitialize(self):
        seed_sample_database(self.db)
        self.db.drop_all()
        self.assertEqual(self.db.schema_version(), 0)
        self.db.initialize()
        self.assertEqual(self.db.table_counts()["events"], 0)


# --------------------------------------------------------------------------- #
class TestConcurrency(unittest.TestCase):
    def test_parallel_writers_share_one_database_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Database(str(Path(tmp) / "c.db")) as db:
                repo = SentinelRepository(db)
                errors = []

                def work(n: int) -> None:
                    try:
                        for k in range(3):
                            repo.save_state(build_sample_state(f"run-t{n}-{k}"))
                            repo.list_incidents()
                    except Exception as exc:                  # pragma: no cover - only on failure
                        errors.append(exc)

                threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                self.assertEqual(errors, [])
                self.assertEqual(len(repo.list_runs()), 12)
                self.assertEqual(db.table_counts()["events"], 60)
                self.assertEqual(db.integrity_problems(), [])


# --------------------------------------------------------------------------- #
try:                                              # the real teammates' agents (optional)
    from agents.detection_agent import DetectionAgent, MockModel
    from agents.investigation_agent import InvestigationAgent
    from agents.response_agent import ResponseAgent
    from agents.supervisor_agent import SupervisorAgent
    from examples.response_risk_bridge import TemporaryRiskAgent
    _HAVE_AGENTS = True
except ImportError:                               # pragma: no cover
    _HAVE_AGENTS = False


@unittest.skipUnless(_HAVE_AGENTS, "teammates' agent packages are not on the path")
class TestWithRealAgents(DbCase):
    """Detection (P6) -> Investigation (P7) -> Risk (bridge) -> Response (P8) -> Supervisor (P9) -> database."""

    def test_pipeline_output_is_stored_and_reloaded_exactly(self):
        cfg = load_config(overrides={"env": "testing"}, environ={})
        with tempfile.TemporaryDirectory() as tmp:
            cfg.paths.reports_dir = tmp
            state = make_mock_state(up_to=AgentName.DETECTION)
            for agent in (DetectionAgent(config=cfg, model=MockModel()), InvestigationAgent(cfg),
                          TemporaryRiskAgent(cfg), ResponseAgent(cfg)):
                agent.run(state)
            SupervisorAgent(cfg).run(state)
        counts = self.repo.save_state(state)
        self.assertEqual(counts["alerts"], len(state.detections))
        self.assertEqual(counts["incidents"], len(state.detections))
        self.assertEqual(self.db.integrity_problems(), [])
        self.assertEqual(_comparable(self.repo.load_state(state.run_id)), _comparable(state))
        top = self.repo.list_incidents(state.run_id)[0]
        detail = self.repo.get_incident_detail(state.run_id, top.incident_id)
        self.assertTrue(detail["responses"])
        self.assertEqual(self.repo.get_final_report(state.run_id)["totals"]["incidents"], len(state.detections))


if __name__ == "__main__":
    unittest.main()
