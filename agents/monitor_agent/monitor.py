from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from agents.monitor_agent.reader import (
    FEATURE_COLUMNS_9,
    iter_csv_batches,
    normalize_row_to_event_dict,
)
from core.shared_state import (
    AgentFailure,
    AgentName,
    BaseAgent,
    ErrorCode,
    LogEvent,
    SharedState,
    new_id,
)


class MonitorAgent(BaseAgent):
    """Ingests network flow / CICIDS2017 CSV files or raw dicts into SharedState.events."""

    name: AgentName = AgentName.INGESTION

    def __init__(self, config: Any = None, batch_size: int = 50) -> None:
        super().__init__(config=config)
        if batch_size <= 0:
            raise ValueError("batch_size must be > 0")
        self.batch_size = batch_size

    def _resolve_batch_size(self) -> int:
        if self.config is not None:
            ingestion_cfg = getattr(self.config, "ingestion", None)
            cfg_batch = getattr(ingestion_cfg, "batch_size", None)
            if isinstance(cfg_batch, int) and cfg_batch > 0:
                return cfg_batch
        return self.batch_size

    def _build_log_event(self, payload: Dict[str, Any]) -> LogEvent:
        features: Dict[str, float] = {}
        raw_features = payload.get("features") or {}
        for key in FEATURE_COLUMNS_9:
            features[key] = float(raw_features.get(key, 0.0))

        return LogEvent(
            event_id=new_id("evt"),
            timestamp=payload["timestamp"],
            source=payload["source"],
            event_type=payload.get("event_type", "network_flow"),
            src_ip=payload.get("src_ip"),
            dst_ip=payload.get("dst_ip"),
            src_port=payload.get("src_port"),
            dst_port=payload.get("dst_port"),
            protocol=payload.get("protocol"),
            user=payload.get("user"),
            host=payload.get("host"),
            bytes_in=int(payload.get("bytes_in", 0)),
            bytes_out=int(payload.get("bytes_out", 0)),
            duration=float(payload.get("duration", 0.0)),
            label=payload.get("label"),
            features=features,
            attributes=payload.get("attributes") or {},
            raw=payload.get("raw"),
        )

    def _collect_csv_files(self, path_obj: Path) -> List[Path]:
        if not path_obj.exists():
            raise AgentFailure(
                code=ErrorCode.IO_ERROR,
                message=f"Input path does not exist: {path_obj}",
                recoverable=False,
                details={"path": str(path_obj)},
            )
        if path_obj.is_file():
            if path_obj.suffix.lower() != ".csv":
                raise AgentFailure(
                    code=ErrorCode.INVALID_INPUT,
                    message=f"Expected a .csv file, got: {path_obj}",
                    recoverable=False,
                    details={"path": str(path_obj)},
                )
            return [path_obj]

        csv_files = sorted(p for p in path_obj.glob("*.csv") if p.is_file())
        if not csv_files:
            raise AgentFailure(
                code=ErrorCode.IO_ERROR,
                message=f"No .csv files found in directory: {path_obj}",
                recoverable=False,
                details={"path": str(path_obj)},
            )
        return csv_files

    def process(self, state: SharedState) -> None:
        raw_input = state.raw_input
        batch_size = self._resolve_batch_size()

        events: List[LogEvent] = []
        rejected_events: List[Dict[str, Any]] = []

        if raw_input.path:
            path_obj = Path(raw_input.path)
            csv_files = self._collect_csv_files(path_obj)

            for csv_file in csv_files:
                try:
                    batch_iter = iter_csv_batches(csv_file, batch_size=batch_size)
                    for valid_batch, rejected_batch in batch_iter:
                        for rej in rejected_batch:
                            rejected_events.append(rej)
                            state.add_error(
                                agent=self.name,
                                code=ErrorCode(rej.get("code", ErrorCode.VALIDATION_ERROR.value)),
                                message=f"Rejected row {rej.get('row_index')} in {csv_file.name}: {rej.get('reason')}",
                                recoverable=True,
                                details={"source": csv_file.name, "row_index": rej.get("row_index")},
                            )
                        for item in valid_batch:
                            try:
                                events.append(self._build_log_event(item))
                            except Exception as exc:
                                rejected_events.append({
                                    "source": csv_file.name,
                                    "code": ErrorCode.VALIDATION_ERROR.value,
                                    "reason": str(exc),
                                    "raw": item.get("raw"),
                                })
                                state.add_error(
                                    agent=self.name,
                                    code=ErrorCode.VALIDATION_ERROR,
                                    message=f"Invalid LogEvent in {csv_file.name}: {exc}",
                                    recoverable=True,
                                    details={"source": csv_file.name},
                                )
                except AgentFailure:
                    raise
                except Exception as exc:
                    raise AgentFailure(
                        code=ErrorCode.PARSE_ERROR,
                        message=f"Failed reading CSV file {csv_file}: {exc}",
                        recoverable=False,
                        details={"path": str(csv_file)},
                    ) from exc

        elif raw_input.records:
            source_label = str(raw_input.options.get("source", "raw_records"))
            for idx, rec in enumerate(raw_input.records):
                payload, rej = normalize_row_to_event_dict(
                    row=rec,
                    source_name=source_label,
                    row_index=idx,
                )
                if rej is not None:
                    rejected_events.append(rej)
                    state.add_error(
                        agent=self.name,
                        code=ErrorCode(rej.get("code", ErrorCode.VALIDATION_ERROR.value)),
                        message=f"Rejected record index {idx}: {rej.get('reason')}",
                        recoverable=True,
                        details={"row_index": idx},
                    )
                    continue
                if payload is not None:
                    try:
                        events.append(self._build_log_event(payload))
                    except Exception as exc:
                        rejected_events.append({
                            "source": source_label,
                            "row_index": idx,
                            "code": ErrorCode.VALIDATION_ERROR.value,
                            "reason": str(exc),
                            "raw": payload.get("raw"),
                        })
                        state.add_error(
                            agent=self.name,
                            code=ErrorCode.VALIDATION_ERROR,
                            message=f"Invalid LogEvent at index {idx}: {exc}",
                            recoverable=True,
                            details={"row_index": idx},
                        )
        else:
            raise AgentFailure(
                code=ErrorCode.MISSING_INPUT,
                message="RawInput must provide either `path` or non-empty `records`.",
                recoverable=False,
            )

        state.metadata["ingestion.rejected_events"] = rejected_events
        state.metadata["ingestion.accepted_count"] = len(events)
        state.metadata["ingestion.rejected_count"] = len(rejected_events)
        state.write_output(self.name, "events", events)
