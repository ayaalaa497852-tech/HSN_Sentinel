"""
ml/sentinel_model.py  --  Load the trained Sentinel AI detector and run predictions.

OWNER: Person 5 (ML Model Developer).

This is the ONLY module the Detection agent (Person 6) needs from ml/:

    from ml.sentinel_model import SentinelModel, ModelError

    model = SentinelModel.load(cfg.model_path())          # ml/models/detector.joblib
    preds = model.predict_events(state.events)            # one Prediction per LogEvent, same order
    for ev, p in zip(state.events, preds):
        if p.is_attack and p.confidence >= cfg.detection.confidence_threshold:
            ...  # build a Detection(event_ids=[ev.event_id], attack_type=p.attack_type, ...)

The bundle (joblib file) is a plain dict, so loading needs only scikit-learn, joblib, pandas, numpy
and the `preprocessing` package (Person 4). No custom class is pickled.

Decision rule (cybersecurity oriented: a missed attack costs more than a false alarm)
    attack_probability = 1 - P(normal)
    is_attack          = attack_probability >= attack_threshold      (threshold tuned for recall, F2)
    attack_type        = most likely NON-normal class when is_attack, else "normal"
    confidence         = attack_probability when is_attack, else P(normal)
    anomaly_score      = IsolationForest score scaled to [0, 1] (higher = more unusual), 0.0 if absent
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

import numpy as np
import pandas as pd

BUNDLE_FORMAT = "sentinel-detector/1"


class ModelError(RuntimeError):
    """Raised when the model bundle is missing, unreadable or incompatible.

    `code` uses the ErrorCode values of core.shared_state so the Detection agent can forward it:
    model_not_found | model_load_failed | feature_mismatch
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Prediction:
    attack_type: str                    # AttackType value ("normal", "dos", "port_scan", ...)
    is_attack: bool
    confidence: float                   # see module docstring, in [0, 1]
    attack_probability: float           # 1 - P(normal), in [0, 1]
    class_probabilities: Dict[str, float]
    anomaly_score: float = 0.0          # IsolationForest, [0, 1]
    is_anomalous: bool = False          # IsolationForest flag (unusual compared with normal traffic)
    explanation: Dict[str, float] = field(default_factory=dict)   # feature -> contribution (sums to <= 1)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SentinelModel:
    """Wrapper around the saved bundle: preprocessing + classifier + optional anomaly detector."""

    def __init__(self, bundle: Dict[str, Any]) -> None:
        self.bundle = bundle
        self.classifier = bundle["classifier"]
        self.anomaly_detector = bundle.get("anomaly_detector")
        self.anomaly_params: Dict[str, float] = bundle.get("anomaly_params") or {}
        self.feature_columns: List[str] = list(bundle["feature_columns"])
        self.label_classes: List[str] = list(bundle["label_classes"])
        self.attack_threshold: float = float(bundle.get("attack_threshold", 0.5))
        self.model_name: str = bundle.get("model_name", "sentinel_detector")
        self.model_version: str = bundle.get("model_version", "0.0.0")
        self.metrics: Dict[str, Any] = bundle.get("metrics", {})
        self.pipeline = _pipeline_from_state(bundle["preprocessor_state"])
        if self.pipeline.output_columns != list(bundle["model_input_columns"]):
            raise ModelError("feature_mismatch", "preprocessor output columns differ from the model input columns")

        # class ids known by the classifier -> names
        self._class_ids = [int(c) for c in self.classifier.classes_]
        self._class_names = [self.label_classes[i] for i in self._class_ids]
        self._normal_pos = self._class_names.index("normal") if "normal" in self._class_names else None
        importances = getattr(self.classifier, "feature_importances_", None)
        cols = self.pipeline.output_columns
        self._importances = (np.asarray(importances, dtype=float) if importances is not None
                             else np.full(len(cols), 1.0 / len(cols)))

    # ------------------------------------------------------------------ #
    # Loading / saving
    # ------------------------------------------------------------------ #
    @classmethod
    def load(cls, path: Union[str, Path], expected_feature_columns: Optional[Sequence[str]] = None
             ) -> "SentinelModel":
        """Load ml/models/detector.joblib. Raises ModelError with a contract error code."""
        import joblib

        p = Path(path)
        if not p.is_file():
            raise ModelError("model_not_found", f"model file not found: {p}")
        try:
            bundle = joblib.load(p)
        except Exception as exc:  # noqa: BLE001 - any unpickling problem is a load failure
            raise ModelError("model_load_failed", f"cannot load model {p}: {type(exc).__name__}: {exc}") from exc
        if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
            raise ModelError("model_load_failed", f"{p} is not a Sentinel detector bundle ({BUNDLE_FORMAT})")
        if expected_feature_columns is None:
            expected_feature_columns = _config_feature_columns()
        if list(bundle["feature_columns"]) != list(expected_feature_columns):
            raise ModelError("feature_mismatch",
                             f"model trained on {bundle['feature_columns']}, config expects {list(expected_feature_columns)}")
        try:
            return cls(bundle)
        except ModelError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ModelError("model_load_failed", f"invalid bundle content in {p}: {exc}") from exc

    # ------------------------------------------------------------------ #
    # Prediction
    # ------------------------------------------------------------------ #
    def transform(self, data: Union[pd.DataFrame, Iterable[Any]]) -> pd.DataFrame:
        return self.pipeline.transform(data if isinstance(data, pd.DataFrame) else list(data))

    def predict_proba_frame(self, X: pd.DataFrame) -> pd.DataFrame:
        proba = self.classifier.predict_proba(X.to_numpy())
        return pd.DataFrame(proba, columns=self._class_names, index=X.index)

    def anomaly_scores(self, X: pd.DataFrame) -> np.ndarray:
        """IsolationForest score mapped to [0, 1]; 0.0 everywhere when no detector was trained."""
        if self.anomaly_detector is None:
            return np.zeros(len(X))
        raw = -self.anomaly_detector.score_samples(X.to_numpy())      # higher = more anomalous
        lo, hi = self.anomaly_params.get("score_min", raw.min()), self.anomaly_params.get("score_max", raw.max())
        span = hi - lo if hi > lo else 1.0
        return np.clip((raw - lo) / span, 0.0, 1.0)

    def predict_frame(self, data: Union[pd.DataFrame, Iterable[Any]], top_k: int = 5) -> List[Prediction]:
        """Predict for a DataFrame (CICIDS or Sentinel columns) or a list of LogEvents/dicts. Row order kept."""
        X = self.transform(data)
        if X.empty:
            return []
        P = self.predict_proba_frame(X)
        p_normal = P["normal"].to_numpy() if self._normal_pos is not None else np.zeros(len(P))
        attack_prob = np.clip(1.0 - p_normal, 0.0, 1.0)
        attack_cols = [c for c in P.columns if c != "normal"]
        an_scores = self.anomaly_scores(X)
        an_thr = float(self.anomaly_params.get("flag_threshold", 1.01))
        Xv = X.to_numpy(dtype=float)

        out: List[Prediction] = []
        for i in range(len(X)):
            is_attack = bool(attack_cols) and bool(attack_prob[i] >= self.attack_threshold)
            if is_attack:
                row = P.iloc[i][attack_cols]
                attack_type = str(row.idxmax())
                confidence = float(attack_prob[i])
            else:
                attack_type = "normal"
                confidence = float(p_normal[i])
            out.append(Prediction(
                attack_type=attack_type, is_attack=is_attack,
                confidence=round(confidence, 6), attack_probability=round(float(attack_prob[i]), 6),
                class_probabilities={c: round(float(P.iat[i, j]), 6) for j, c in enumerate(P.columns)},
                anomaly_score=round(float(an_scores[i]), 6), is_anomalous=bool(an_scores[i] >= an_thr),
                explanation=self._explain(Xv[i], top_k)))
        return out

    def predict_events(self, events: Iterable[Any], top_k: int = 5) -> List[Prediction]:
        """Convenience for the Detection agent: `model.predict_events(state.events)`."""
        return self.predict_frame(list(events), top_k)

    def _explain(self, x: np.ndarray, top_k: int) -> Dict[str, float]:
        """Approximate per-event contribution: global importance x |scaled value|, normalised to sum 1."""
        raw = self._importances * (np.abs(x) + 1e-3)
        total = raw.sum()
        if total <= 0:
            return {}
        cols = self.pipeline.output_columns
        order = np.argsort(-raw)[:top_k]
        return {cols[j]: round(float(raw[j] / total), 4) for j in order if raw[j] > 0}

    def info(self) -> Dict[str, Any]:
        return {"model_name": self.model_name, "model_version": self.model_version,
                "algorithm": type(self.classifier).__name__, "classes": self._class_names,
                "attack_threshold": self.attack_threshold, "feature_columns": self.feature_columns,
                "trained_at": self.bundle.get("trained_at"), "has_anomaly_detector": self.anomaly_detector is not None}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _config_feature_columns() -> List[str]:
    try:
        from config import get_config
        return list(get_config().detection.feature_columns)
    except Exception:  # noqa: BLE001
        from config import DEFAULT_FEATURE_COLUMNS
        return list(DEFAULT_FEATURE_COLUMNS)


def _pipeline_from_state(state: Dict[str, Any]):
    """Rebuild Person 4's PreprocessingPipeline from get_state() output (mirrors PreprocessingPipeline.load)."""
    from preprocessing.cleaner import DataCleaner
    from preprocessing.feature_engineering import FeatureTransformer, LabelEncoder
    from preprocessing.pipeline import PreprocessingPipeline

    t = state["transformer"]
    pipe = PreprocessingPipeline(state["feature_columns"], t["include_protocol"], t["drop_constant"],
                                 state["label_col"])
    pipe.cleaner = DataCleaner.from_state(state["cleaner"])
    pipe.transformer = FeatureTransformer.from_state(t)
    pipe.encoder = LabelEncoder(state["label_classes"])
    pipe.fitted, pipe.fitted_at_ = True, state.get("fitted_at")
    pipe.fit_report_ = {"rows_out": state.get("n_training_rows")}
    if pipe.output_columns != state["output_columns"]:
        raise ModelError("feature_mismatch", "preprocessor output columns differ from saved state")
    return pipe
