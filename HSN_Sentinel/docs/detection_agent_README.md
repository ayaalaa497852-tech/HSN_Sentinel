# Sentinel AI - Detection Agent (Person 6)

Extract this zip at the **project root**. It adds `agents/detection_agent/` (3 modules + `__init__.py`),
`tests/test_detection_agent.py` and `docs/`.

> **IMPORTANT:** delete the old flat file `agents/detection_agent.py` (Person 3's rule-based version) if it exists.
> A package and a module with the same name conflict. The contract import
> `from agents.detection_agent import DetectionAgent` now resolves to this package.

Requires: `config.py`, `core/shared_state.py` (Person 1). The real model additionally needs
`ml/sentinel_model.py` + `ml/models/detector.joblib` (Person 5) and `preprocessing/` (Person 4).
`MockModel` needs none of them.

## Run the tests

    SENTINEL_ENV=testing python -m unittest tests/test_detection_agent.py      # Windows cmd: set SENTINEL_ENV=testing

Tests that need the real model are skipped automatically when `ml/models/detector.joblib` is absent.

## Use

    from agents.detection_agent import DetectionAgent, MockModel

    DetectionAgent().run(state)                      # real model from cfg.model_path()
    DetectionAgent(model=MockModel()).run(state)     # independent testing (no ml/, no scikit-learn)

## What it does

1. Loads the model with `SentinelModel.load(cfg.model_path(), expected_feature_columns=cfg.detection.feature_columns)`.
   The bundle contains the approved preprocessing pipeline, so `predict_events()` = preprocessing + prediction.
   The model is **never retrained or modified** (a test checks the file hash is unchanged).
2. Scores every event in `state.events`.
3. Emits one `Detection` per suspicious event: model says attack **and** `confidence >= cfg.detection.confidence_threshold`
   (boundary is inclusive). Benign events are never emitted; `attack_type` is never `normal`;
   a flagged event whose label is not in `AttackType` becomes `anomaly`.
4. Writes `state.detections` sorted by event timestamp, then `detection_id`.
   `detection_id` = `det-` + 12 hex derived from the event id, so the same input always gives the same ids.
5. Writes structured alerts and a run summary to `state.metadata`.

## Output = the agreed Detection schema (unchanged)

`event_ids, attack_type, confidence, detection_id, anomaly_score, model_name, model_version, detected_at, explanation`
(exactly the fields of `core.shared_state.Detection`; `model_version` comes from `cfg.detection.model_version`).

The contract has **no severity or alert field on Detection** (severity belongs to the Risk agent), so severity and alerts
are published in `state.metadata` (contract rule R10) instead of changing the schema:

| Key | Content |
|---|---|
| `detection.alerts` | one alert dict per detection, same order: `alert_id, detection_id, event_ids, attack_type, severity, confidence, anomaly_score, title, summary, first_seen, last_seen, src_ip, dst_ip, src_port, dst_port, protocol, user, host, top_features, model_name, model_version, detected_at, severity_basis, schema_version` |
| `detection.summary` | `model_name, model_version, model_is_mock, model_attack_threshold, confidence_threshold, events_scored, events_skipped, flagged_by_model, below_confidence_threshold, inconsistent_predictions, detections, by_attack_type, by_severity` |

## Severity rule (documented)

    detection_score = 100 * confidence
    severity        = Severity.from_score(detection_score, cfg.risk.severity_thresholds)

With the default bands: below 20 = info, 20-39 = low, 40-59 = medium, 60-79 = high, 80+ = critical.
Bands come from `config.risk.severity_thresholds` (nothing hard-coded). This is a **preliminary** triage label;
the Risk agent still assigns the final severity.

## Errors (per contract)

| Situation | Handling |
|---|---|
| Model file absent | `AgentFailure(model_not_found)` |
| Model cannot be loaded (or `ml` cannot be imported) | `AgentFailure(model_load_failed)` |
| Model columns differ from `cfg.detection.feature_columns` | `AgentFailure(feature_mismatch)` |
| Event missing a feature key, or not scoreable | recoverable `validation_error`, event skipped, run ends `PARTIAL` |
| No event could be scored at all | `AgentFailure(internal_error)` |
| `state.events` empty | writes `[]`, run ends `SKIPPED` (the model is not even loaded) |

## Decision needed from Person 1 / config owner (threshold)

The model was tuned to flag an attack at probability >= **0.2** (Person 5's report), but the contract default is
`detection.confidence_threshold = 0.5`. The agent obeys the contract value, so with the default some low-confidence
attacks are dropped. On the sample data: 0.5 -> 106 detections, 0.2 -> 110. The dropped count is visible in
`detection.summary["below_confidence_threshold"]`. To keep the tuned recall, set the config to 0.2:

    {"detection": {"confidence_threshold": 0.2}}      # via the config JSON file, no code change

## Known notes

- The shipped model was trained on synthetic data, so its confidence values are very high (most alerts are `critical`).
  Retrain on real CICIDS2017 before the final demo (Person 5); this agent needs no change.
- One Detection per event (no grouping of related events). Grouping can be added later without a schema change.
