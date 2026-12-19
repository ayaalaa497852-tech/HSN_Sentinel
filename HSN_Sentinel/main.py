"""Sentinel AI entry point: analyse a CSV, store the run, optionally open the dashboard.

    python main.py                 analyse the demo scenario and start the dashboard
    python main.py --csv FILE      analyse your own CSV
    python main.py --no-serve      analyse only
"""
import argparse
import sys
import threading
import webbrowser
from pathlib import Path

from agents.supervisor_agent import SupervisorAgent
from config import get_config
from core.shared_state import RawInput, SourceType
from database import Database, SentinelRepository
from orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parent


def analyse(csv_path, config):
    state = Orchestrator(config).run(RawInput(path=str(csv_path), source_type=SourceType.CSV))
    SupervisorAgent(config=config).run(state)
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--csv", type=Path, default=ROOT / "data" / "samples" / "demo_scenario.csv")
    parser.add_argument("--no-serve", action="store_true", help="do not start the dashboard")
    args = parser.parse_args(argv)

    config = get_config()
    # The sample detector is tuned for a 0.2 threshold (ml/model_report.md).
    if config.detection.confidence_threshold == 0.5:
        from config import load_config
        config = load_config(config_file=str(ROOT / "config" / "sentinel_config.json"))
    config.ensure_directories()

    state = analyse(args.csv.resolve(), config)
    database = Database.from_config(config)
    try:
        SentinelRepository(database).save_state(state, replace=False)
    finally:
        database.close()

    status = state.metadata["supervisor.workflow_status"]
    print(f"Run {state.run_id}: {status}")
    print(f"  events={len(state.events)} detections={len(state.detections)} "
          f"responses={len(state.responses)} errors={len(state.errors)}")
    for error in state.errors[:5]:
        print(f"  ! {error.message}")
    if status == "blocked":
        return 1
    if args.no_serve:
        return 0

    from app import create_app
    config.flask.debug = False
    url = f"http://127.0.0.1:{config.flask.port}/dashboard?run={state.run_id}"
    print(f"\nDashboard: {url}\nPress Ctrl+C to stop.")
    threading.Timer(1.5, webbrowser.open, [url]).start()
    create_app(config).run(host="127.0.0.1", port=config.flask.port, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
