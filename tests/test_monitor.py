from agents.monitor_agent.monitor import MonitorAgent
from core.shared_state import AgentStatus, ErrorCode, PipelineStage, RawInput, SharedState


def test_csv_rows_normalize_into_unique_events(tmp_path, qa_config):
    csv_path = tmp_path / "flows.csv"
    csv_path.write_text(
        " Timestamp , Flow Duration ,Destination Port,Total Length of Fwd Packets,"
        "Total Length of Bwd Packets,Protocol,Label\n"
        "2026-11-19T10:00:00Z,250000,443,80,120,6,BENIGN\n"
        "2026-11-19T10:00:01Z,900000,53,33,45,17,BENIGN\n",
        encoding="utf-8",
    )
    qa_config.ingestion.batch_size = 1
    state = SharedState(raw_input=RawInput(path=str(csv_path), source_type="csv"))

    assert MonitorAgent(qa_config).run(state) is state

    assert state.stage == PipelineStage.INGESTED
    assert state.run_log[-1].status == AgentStatus.SUCCESS
    assert not state.errors
    assert len({event.event_id for event in state.events}) == 2
    first, second = state.events
    assert (first.duration, first.dst_port, first.bytes_in, first.bytes_out) == (0.25, 443, 120, 80)
    assert first.label == "BENIGN"
    assert second.dst_port == 53
    assert set(first.features) == set(qa_config.detection.feature_columns)


def test_invalid_row_is_reported_while_valid_row_is_retained(qa_config):
    state = SharedState(raw_input=RawInput(records=[
        {"duration": "invalid", "bytes_in": "bad"},
        {"Flow Duration": 500000, "Destination Port": 443},
    ]))

    MonitorAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.PARTIAL
    assert len(state.events) == 1
    assert state.events[0].duration == 0.5
    assert state.errors[0].code == ErrorCode.VALIDATION_ERROR
    assert state.errors[0].recoverable


def test_missing_input_file_fails_with_io_error(tmp_path, qa_config):
    state = SharedState(raw_input=RawInput(path=str(tmp_path / "absent.csv")))

    MonitorAgent(qa_config).run(state)

    assert state.stage == PipelineStage.FAILED
    assert state.run_log[-1].status == AgentStatus.FAILED
    assert state.errors[-1].code == ErrorCode.IO_ERROR
    assert not state.events
