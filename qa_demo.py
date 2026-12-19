"""Run the supplied agents on local CSV data and persist a QA demo run."""

import argparse
import json
from pathlib import Path

from agents.detection_agent import DetectionAgent
from agents.investigation_agent import InvestigationAgent
from agents.monitor_agent.monitor import MonitorAgent
from agents.response_agent import ResponseAgent
from agents.supervisor_agent import SupervisorAgent
from config import load_config
from core.shared_state import AgentStatus, RawInput, SharedState
from database import Database, SentinelRepository
from agents.risk_agent import RiskAgent


def run_csv_pipeline(csv_path, config):
    """Drive the public agent methods (same order as orchestrator.py)."""
    state = SharedState(raw_input=RawInput(path=str(csv_path), source_type="csv"))
    for agent_type in (
        MonitorAgent,
        DetectionAgent,
        InvestigationAgent,
        RiskAgent,
        ResponseAgent,
    ):
        agent_type(config=config).run(state)
        if state.run_log[-1].status == AgentStatus.FAILED:
            break
    SupervisorAgent(config=config).run(state)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=Path("data/samples/cicids2017_sample.csv"))
    parser.add_argument("--db", type=Path, default=Path("qa-runtime/pipeline.sqlite"))
    parser.add_argument("--reports", type=Path, default=Path("qa-runtime/reports"))
    args = parser.parse_args()
    config = load_config(
        config_file=str(Path(__file__).resolve().parent / "config" / "sentinel_config.json"),
        overrides={
            "database": {"sqlite_path": str(args.db.resolve())},
            "paths": {"reports_dir": str(args.reports.resolve())},
        },
        environ={},
    )
    state = run_csv_pipeline(args.csv, config)
    database = Database.from_config(config)
    try:
        counts = SentinelRepository(database).save_state(state, replace=False)
    finally:
        database.close()
    status = state.metadata["supervisor.workflow_status"]
    print(json.dumps({
        "run_id": state.run_id,
        "workflow_status": status,
        "rows": counts,
        "reports": state.metadata["supervisor.output_paths"],
        "errors": [error.to_dict() for error in state.errors],
        "dashboard_path": f"/?source=api&run={state.run_id}",
    }, indent=2))
    return 1 if status == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
