
import pytest

from database import Database, SentinelRepository
from database.db import IntegrityViolationError
from database.sample_data import SAMPLE_RUN_ID, SECOND_RUN_ID, build_sample_state


def test_state_round_trip_preserves_links_after_database_reopen(tmp_path):
    path = tmp_path / "sentinel.sqlite"
    state = build_sample_state()
    original = Database(str(path))
    try:
        SentinelRepository(original).save_state(state)
    finally:
        original.close()

    reopened = Database(str(path))
    try:
        repo = SentinelRepository(reopened)
        reloaded = repo.load_state(state.run_id)
        expected = state.to_dict()
        expected["raw_input"]["records"] = []
        assert reloaded.to_dict() == expected
        assert reopened.query_all("PRAGMA foreign_key_check") == []
    finally:
        reopened.close()


def test_invalid_replacement_rolls_back_entire_run(seeded_repository):
    repo = seeded_repository
    original = repo.load_state(SAMPLE_RUN_ID).to_dict()
    invalid = build_sample_state(SAMPLE_RUN_ID)
    invalid.detections[0].event_ids = ["evt-missing"]

    with pytest.raises(IntegrityViolationError):
        repo.save_state(invalid)

    assert repo.load_state(SAMPLE_RUN_ID).to_dict() == original
    assert repo.db.query_all("PRAGMA foreign_key_check") == []


def test_triage_and_cascade_are_scoped_to_one_run(seeded_repository):
    repo = seeded_repository
    first = repo.get_incident(SAMPLE_RUN_ID, "incident-det-0001")
    second = repo.get_incident(SECOND_RUN_ID, "incident-det-0001")

    assert first.triage_status.value == "resolved"
    assert second.triage_status.value == "open"
    assert repo.delete_run(SAMPLE_RUN_ID)
    assert repo.load_state(SAMPLE_RUN_ID) is None
    assert repo.get_incident(SAMPLE_RUN_ID, first.incident_id) is None
    assert repo.get_incident(SECOND_RUN_ID, second.incident_id) == second
