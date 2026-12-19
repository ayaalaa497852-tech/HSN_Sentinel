# Sentinel AI - Model Report

**Owner:** Person 5 (ML Model Developer) · **Trained:** 2026-11-25T21:20:04.419838+00:00 · **Model file:** `ml/models/detector.joblib`

> **WARNING - development model.** Trained on synthetic/sample data, so the numbers below only prove that the pipeline works. Retrain on the real CICIDS2017 files before the final demo:
> `python -m ml.training.train --input data/raw/ --max-per-class 50000`

## 1. Summary

| Item | Value |
|---|---|
| Selected model | `rf_balanced` (RandomForest, class_weight=balanced_subsample) |
| Attack threshold on 1 - P(normal) | **0.2** (tuned for F2 on out-of-bag data: max F2 on out-of-bag predictions) |
| Secondary detector | IsolationForest trained on normal traffic (gives `anomaly_score`) |
| Input features | the 9 contract columns of `config.detection.feature_columns`, same order |
| Test recall (attacks caught) | **0.9757** |
| Missed attacks (false-negative rate) | **0.0243** |
| False alarms (false-positive rate) | 0.065 |
| Macro F1 across attack types | 0.9466 |

## 2. Data

- Source: synthetic (data/prepare_dataset.generate_dev_sample)
- Rows loaded: 6500 · exact duplicates removed before splitting: 0
- Stratified split (seed 42): train 5200 / test 1300 (test size 0.2)
- Preprocessing (Person 4) fitted on the train split only. Columns constant in training: src_port, failed_logins_1m, conn_count_1m, unique_dst_ports_1m, error_rate_1m

| Class (after dedup) | Rows |
|---|---:|
| normal | 3000 |
| dos | 1250 |
| brute_force | 750 |
| anomaly | 500 |
| port_scan | 250 |
| malware | 250 |
| privilege_escalation | 250 |
| data_exfiltration | 250 |

## 3. Model comparison (held-out test set)

Selection is made on **out-of-bag training scores** (F2, then macro F1), never on the test set.

| Model | Recall | Precision | F1 | F2 | Missed attacks (FNR) | False alarms (FPR) | Macro F1 | Threshold |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rf_balanced (selected) | 0.9757 | 0.946 | 0.9606 | 0.9696 | 0.0243 | 0.065 | 0.9466 | 0.2 |
| rf_unweighted | 0.9814 | 0.9296 | 0.9548 | 0.9706 | 0.0186 | 0.0867 | 0.9408 | 0.15 |
| isolation_forest | 0.4686 | 0.9213 | 0.6212 | 0.5196 | 0.5314 | 0.0467 | - | - |

Why not accuracy alone: with 80% benign traffic a model that says "normal" every time scores 80% accuracy and
catches nothing. We therefore optimise **recall / F2** (a missed attack is worse than a false alarm) and report
the false-negative rate explicitly.

## 4. Test-set results of the selected model

**Attack vs normal**

| Recall (detection rate) | Precision | F1 | F2 | Missed attacks (FNR) | False alarms (FPR) | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|
| 0.9757 | 0.946 | 0.9606 | 0.9696 | 0.0243 (17 flows) | 0.065 (39 flows) | 0.9569 |

| actual \ predicted | normal | attack |
|---|---:|---:|
| **normal** | 561 | 39 |
| **attack** | 17 | 683 |


**Per attack type**

Accuracy 0.9431 · Macro precision 0.9402 · Macro recall 0.9559 · Macro F1 0.9466 · Weighted F1 0.9454

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| normal | 0.9706 | 0.935 | 0.9525 | 600 |
| anomaly | 0.6457 | 0.82 | 0.7225 | 100 |
| brute_force | 0.9247 | 0.9 | 0.9122 | 150 |
| data_exfiltration | 1.0 | 1.0 | 1.0 | 50 |
| dos | 1.0 | 0.992 | 0.996 | 250 |
| malware | 0.9804 | 1.0 | 0.9901 | 50 |
| port_scan | 1.0 | 1.0 | 1.0 | 50 |
| privilege_escalation | 1.0 | 1.0 | 1.0 | 50 |

| actual \ predicted | normal | anomaly | brute_force | data_exfiltration | dos | malware | port_scan | privilege_escalation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **normal** | 561 | 35 | 4 | 0 | 0 | 0 | 0 | 0 |
| **anomaly** | 11 | 82 | 7 | 0 | 0 | 0 | 0 | 0 |
| **brute_force** | 5 | 10 | 135 | 0 | 0 | 0 | 0 | 0 |
| **data_exfiltration** | 0 | 0 | 0 | 50 | 0 | 0 | 0 | 0 |
| **dos** | 1 | 0 | 0 | 0 | 248 | 1 | 0 | 0 |
| **malware** | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 0 |
| **port_scan** | 0 | 0 | 0 | 0 | 0 | 0 | 50 | 0 |
| **privilege_escalation** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 50 |


![Confusion matrix](evaluation/confusion_matrix.png)
![Binary confusion matrix](evaluation/confusion_matrix_binary.png)

## 5. Feature importance

| Feature | Importance |
|---|---:|
| duration | 0.3517 |
| bytes_out | 0.2918 |
| bytes_in | 0.2547 |
| dst_port | 0.1018 |
| src_port | 0.0 |
| failed_logins_1m | 0.0 |
| conn_count_1m | 0.0 |
| unique_dst_ports_1m | 0.0 |
| error_rate_1m | 0.0 |

Only the flow features carry signal on CICIDS2017: `src_port` (absent from MachineLearningCSV) and the four
`*_1m` windowed features are 0 in flow data (see Person 2/4 docs). This limits how well similar attacks
(e.g. web attacks vs normal HTTP) can be separated. Adding more CICFlowMeter features (packet rates, flag
counts, IAT) would need an ACR on `DEFAULT_FEATURE_COLUMNS` plus matching changes in Ingestion.

## 6. How to load and use the model (Person 6 - Detection agent)

```python
from config import get_config
from core.shared_state import AgentFailure, ErrorCode
from ml.sentinel_model import ModelError, SentinelModel

cfg = get_config()
try:
    model = SentinelModel.load(cfg.model_path())      # ml/models/detector.joblib
except ModelError as exc:                            # exc.code: model_not_found | model_load_failed | feature_mismatch
    raise AgentFailure(ErrorCode(exc.code), str(exc))

preds = model.predict_events(state.events)          # one Prediction per event, same order
for event, p in zip(state.events, preds):
    if p.is_attack and p.confidence >= cfg.detection.confidence_threshold:
        # Detection(event_ids=[event.event_id], attack_type=p.attack_type, confidence=p.confidence,
        #           anomaly_score=p.anomaly_score, model_name=model.model_name,
        #           model_version=cfg.detection.model_version, explanation=p.explanation)
        ...
```

`Prediction` fields: `attack_type` (AttackType value), `is_attack`, `confidence`, `attack_probability`,
`class_probabilities`, `anomaly_score` (0-1), `is_anomalous`, `explanation` (feature -> contribution).

**Threshold note for Person 1 / Person 6:** the model flags an attack when `attack_probability >= 0.2`,
and then `confidence = attack_probability`. The contract only emits a Detection when
`confidence >= detection.confidence_threshold` (default 0.5). To keep the recall the model was tuned for, set
`detection.confidence_threshold` to **0.2** through a config JSON file
(`{"detection": {"confidence_threshold": 0.2}}`); no code change is needed.

## 7. Reproduce

```bash
pip install -r requirements.txt
python -m ml.training.train --input data/raw/ --max-per-class 50000     # real CICIDS2017
python -m ml.training.evaluate --input data/raw/                         # re-evaluate a saved model
python -m pytest tests/test_ml_model.py
```

Environment: python 3.13.18, sklearn 1.9.1, pandas 3.0.5, numpy 2.5.3 · training time 2.7 s ·
model SHA-256 `a66e1159cad392dc...`
