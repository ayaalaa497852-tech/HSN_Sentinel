"""
config.py  --  Sentinel AI central configuration (single source of truth for all tunable values).

OWNER: Person 1 (Lead Architect).  Other members MUST NOT edit this file.
Need a new setting?  Open an Architecture Change Request (docs/architecture.md, section 10).

Usage
    from config import get_config
    cfg = get_config()
    cfg.detection.confidence_threshold       # 0.5
    cfg.model_path()                         # absolute Path to the joblib model

Precedence (lowest -> highest)
    dataclass defaults  <  environment profile  <  JSON file  <  environment variables  <  overrides=

    * Profile:  SENTINEL_ENV = development (default) | testing | production
    * JSON file: path in SENTINEL_CONFIG_FILE or load_config(config_file=...)
                 {"detection": {"confidence_threshold": 0.7}, "flask": {"port": 8000}}
    * Env var:   SENTINEL_<SECTION>__<FIELD>=value   e.g. SENTINEL_FLASK__PORT=8000
                 lists: comma separated or JSON; dicts: JSON.

Dependencies: Python >= 3.10 standard library ONLY.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent
ENV_PREFIX = "SENTINEL_"
VALID_ENVS = ("development", "testing", "production")
DEFAULT_SECRET = "change-me-in-production"
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
VALID_REPORT_FORMATS = ("json", "markdown", "html")

# Fixed names of the Risk agent factors (each factor value is in [0, 1]). Do not rename.
RISK_FACTORS = ("detection_confidence", "asset_criticality", "event_volume", "ioc_reputation", "recurrence")
SEVERITY_LEVELS = ("low", "medium", "high", "critical")

# Canonical model input columns. Ingestion MUST fill every key in LogEvent.features (0.0 if unknown);
# Detection MUST use exactly these columns in this order. Changing this list invalidates trained models.
DEFAULT_FEATURE_COLUMNS = (
    "duration", "bytes_in", "bytes_out", "src_port", "dst_port",
    "failed_logins_1m", "conn_count_1m", "unique_dst_ports_1m", "error_rate_1m",
)


class ConfigError(ValueError):
    """Raised when configuration is malformed or invalid."""


# --------------------------------------------------------------------------- #
# Sections
# --------------------------------------------------------------------------- #
@dataclass
class PathsConfig:
    data_dir: str = "data"
    sample_data_dir: str = "data/samples"
    models_dir: str = "ml/models"
    reports_dir: str = "reports"
    logs_dir: str = "logs"


@dataclass
class DatabaseConfig:
    sqlite_path: str = "data/sentinel.db"     # ":memory:" is allowed (used by the testing profile)
    timeout_seconds: float = 10.0


@dataclass
class FlaskConfig:
    host: str = "127.0.0.1"
    port: int = 5000
    debug: bool = False
    secret_key: str = DEFAULT_SECRET
    max_upload_mb: int = 16


@dataclass
class PipelineConfig:
    continue_on_error: bool = False           # False = fail-fast: stop at the first FAILED agent
    max_retries: int = 1                      # retries for AgentFailure(recoverable=True)
    agent_timeout_seconds: float = 300.0


@dataclass
class IngestionConfig:
    max_records: int = 100_000
    drop_malformed: bool = True               # True: skip bad records + add recoverable AgentError
    default_timezone: str = "UTC"


@dataclass
class DetectionConfig:
    model_file: str = "detector.joblib"       # resolved inside paths.models_dir
    model_version: str = "0.1.0"
    confidence_threshold: float = 0.5         # emit a Detection only if confidence >= threshold
    feature_columns: List[str] = field(default_factory=lambda: list(DEFAULT_FEATURE_COLUMNS))


@dataclass
class InvestigationConfig:
    correlation_window_seconds: int = 300     # +/- window around a detection when collecting related events
    max_related_events: int = 500
    watchlist_ips: List[str] = field(default_factory=list)


@dataclass
class RiskConfig:
    # risk_score = 100 * sum(weights[f] * factor[f]); weights must sum to 1.0
    weights: Dict[str, float] = field(default_factory=lambda: {
        "detection_confidence": 0.35, "asset_criticality": 0.25, "event_volume": 0.15,
        "ioc_reputation": 0.15, "recurrence": 0.10})
    # lower bound (inclusive) of each severity band on the 0-100 scale; below "low" => info
    severity_thresholds: Dict[str, float] = field(default_factory=lambda: {
        "low": 20.0, "medium": 40.0, "high": 60.0, "critical": 80.0})
    critical_assets: List[str] = field(default_factory=list)    # hostnames/IPs treated as criticality 1.0


@dataclass
class ResponseConfig:
    auto_execute: bool = False                # Sentinel AI only RECOMMENDS actions. Keep False.
    report_formats: List[str] = field(default_factory=lambda: ["json", "markdown"])
    max_actions_per_assessment: int = 3


@dataclass
class LoggingConfig:
    level: str = "INFO"
    file_name: str = "sentinel.log"           # inside paths.logs_dir
    console: bool = True


_SECTION_NAMES = ("paths", "database", "flask", "pipeline", "ingestion", "detection",
                  "investigation", "risk", "response", "logging")

_PROFILES: Dict[str, Dict[str, Dict[str, Any]]] = {
    "development": {"flask": {"debug": True}, "logging": {"level": "DEBUG"}},
    "testing": {"database": {"sqlite_path": ":memory:"}, "logging": {"level": "WARNING", "console": False},
                "paths": {"reports_dir": "reports/test", "logs_dir": "logs/test"}},
    "production": {"flask": {"debug": False}, "logging": {"level": "INFO"}},
}


@dataclass
class SentinelConfig:
    env: str = "development"
    paths: PathsConfig = field(default_factory=PathsConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    flask: FlaskConfig = field(default_factory=FlaskConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    investigation: InvestigationConfig = field(default_factory=InvestigationConfig)
    risk: RiskConfig = field(default_factory=RiskConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    # ---- path helpers ------------------------------------------------------ #
    def resolve_path(self, relative: str) -> Path:
        """Absolute path for a project-relative path (absolute inputs are returned unchanged)."""
        p = Path(relative)
        return p if p.is_absolute() else PROJECT_ROOT / p

    def model_path(self) -> Path:
        return self.resolve_path(self.paths.models_dir) / self.detection.model_file

    def database_path(self) -> str:
        """SQLite path string (':memory:' is passed through untouched)."""
        s = self.database.sqlite_path
        return s if s == ":memory:" else str(self.resolve_path(s))

    def ensure_directories(self) -> None:
        """Create runtime directories. Explicit call only - importing this module has no side effects."""
        for name in ("data_dir", "sample_data_dir", "models_dir", "reports_dir", "logs_dir"):
            self.resolve_path(getattr(self.paths, name)).mkdir(parents=True, exist_ok=True)
        if self.database.sqlite_path != ":memory:":
            Path(self.database_path()).parent.mkdir(parents=True, exist_ok=True)

    # ---- (de)serialization & validation ----------------------------------- #
    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def validate(self) -> "SentinelConfig":
        """Raise ConfigError listing every problem found; return self when valid."""
        e: List[str] = []
        if self.env not in VALID_ENVS:
            e.append(f"env must be one of {VALID_ENVS}, got {self.env!r}")
        if not (1 <= self.flask.port <= 65535):
            e.append("flask.port must be in 1..65535")
        if self.env == "production" and self.flask.secret_key == DEFAULT_SECRET:
            e.append("flask.secret_key must be changed in production")
        if self.pipeline.max_retries < 0:
            e.append("pipeline.max_retries must be >= 0")
        if self.pipeline.agent_timeout_seconds <= 0:
            e.append("pipeline.agent_timeout_seconds must be > 0")
        if self.ingestion.max_records <= 0:
            e.append("ingestion.max_records must be > 0")
        if not (0.0 <= self.detection.confidence_threshold <= 1.0):
            e.append("detection.confidence_threshold must be in [0, 1]")
        cols = self.detection.feature_columns
        if not cols or len(set(cols)) != len(cols):
            e.append("detection.feature_columns must be non-empty and unique")
        if self.investigation.correlation_window_seconds <= 0:
            e.append("investigation.correlation_window_seconds must be > 0")
        w = self.risk.weights
        if set(w) != set(RISK_FACTORS):
            e.append(f"risk.weights keys must be exactly {RISK_FACTORS}")
        elif any(v < 0 for v in w.values()) or abs(sum(w.values()) - 1.0) > 1e-6:
            e.append("risk.weights must be >= 0 and sum to 1.0")
        t = self.risk.severity_thresholds
        if set(t) != set(SEVERITY_LEVELS):
            e.append(f"risk.severity_thresholds keys must be exactly {SEVERITY_LEVELS}")
        else:
            vals = [t[k] for k in SEVERITY_LEVELS]
            if vals != sorted(vals) or len(set(vals)) != 4 or vals[0] < 0 or vals[-1] > 100:
                e.append("risk.severity_thresholds must be strictly ascending within [0, 100]")
        bad = [f for f in self.response.report_formats if f not in VALID_REPORT_FORMATS]
        if bad or not self.response.report_formats:
            e.append(f"response.report_formats must be a non-empty subset of {VALID_REPORT_FORMATS}")
        if self.response.max_actions_per_assessment < 1:
            e.append("response.max_actions_per_assessment must be >= 1")
        if self.logging.level not in VALID_LOG_LEVELS:
            e.append(f"logging.level must be one of {VALID_LOG_LEVELS}")
        if e:
            raise ConfigError("Invalid configuration: " + "; ".join(e))
        return self


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def _apply_mapping(cfg: SentinelConfig, mapping: Dict[str, Any], source: str) -> None:
    if not isinstance(mapping, dict):
        raise ConfigError(f"{source}: top level must be an object")
    for key, value in mapping.items():
        if key == "env":
            cfg.env = value
            continue
        if key not in _SECTION_NAMES:
            raise ConfigError(f"{source}: unknown section '{key}'")
        if not isinstance(value, dict):
            raise ConfigError(f"{source}: section '{key}' must be an object")
        section = getattr(cfg, key)
        valid = {f.name for f in dataclasses.fields(section)}
        for name, item in value.items():
            if name not in valid:
                raise ConfigError(f"{source}: unknown setting '{key}.{name}'")
            setattr(section, name, copy.deepcopy(item))


def _coerce(raw: str, current: Any, label: str) -> Any:
    try:
        if isinstance(current, bool):
            v = raw.strip().lower()
            if v in ("1", "true", "yes", "on"):
                return True
            if v in ("0", "false", "no", "off"):
                return False
            raise ValueError("expected a boolean")
        if isinstance(current, int):
            return int(raw)
        if isinstance(current, float):
            return float(raw)
        if isinstance(current, list):
            text = raw.strip()
            return json.loads(text) if text.startswith("[") else [p.strip() for p in text.split(",") if p.strip()]
        if isinstance(current, dict):
            return json.loads(raw)
        return raw
    except ValueError as exc:
        raise ConfigError(f"environment variable {label}: cannot parse {raw!r} ({exc})") from exc


def _apply_environment(cfg: SentinelConfig, environ: Dict[str, str]) -> None:
    special = {ENV_PREFIX + "ENV", ENV_PREFIX + "CONFIG_FILE"}
    for key, raw in environ.items():
        if not key.startswith(ENV_PREFIX) or key in special:
            continue
        body = key[len(ENV_PREFIX):].lower()
        if "__" not in body:
            raise ConfigError(f"environment variable {key}: expected SENTINEL_<SECTION>__<FIELD>")
        section_name, field_name = body.split("__", 1)
        if section_name not in _SECTION_NAMES:
            raise ConfigError(f"environment variable {key}: unknown section '{section_name}'")
        section = getattr(cfg, section_name)
        if field_name not in {f.name for f in dataclasses.fields(section)}:
            raise ConfigError(f"environment variable {key}: unknown setting '{section_name}.{field_name}'")
        setattr(section, field_name, _coerce(raw, getattr(section, field_name), key))


def load_config(config_file: Optional[str] = None, overrides: Optional[Dict[str, Any]] = None,
                environ: Optional[Dict[str, str]] = None) -> SentinelConfig:
    """Build and validate a fresh SentinelConfig (not cached). `environ` defaults to os.environ."""
    environ = dict(os.environ) if environ is None else environ
    overrides = overrides or {}
    path = config_file or environ.get(ENV_PREFIX + "CONFIG_FILE")
    file_data: Dict[str, Any] = {}
    if path:
        try:
            file_data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read config file {path!r}: {exc}") from exc
    env_name = overrides.get("env") or environ.get(ENV_PREFIX + "ENV") or file_data.get("env") or "development"
    if env_name not in VALID_ENVS:
        raise ConfigError(f"env must be one of {VALID_ENVS}, got {env_name!r}")

    cfg = SentinelConfig(env=env_name)
    _apply_mapping(cfg, _PROFILES[env_name], f"profile:{env_name}")
    _apply_mapping(cfg, file_data, f"file:{path}")
    _apply_environment(cfg, environ)
    _apply_mapping(cfg, overrides, "overrides")
    cfg.env = env_name
    return cfg.validate()


_CONFIG: Optional[SentinelConfig] = None


def get_config(reload: bool = False) -> SentinelConfig:
    """Process-wide cached configuration (what agents should call)."""
    global _CONFIG
    if _CONFIG is None or reload:
        _CONFIG = load_config()
    return _CONFIG


def reset_config() -> None:
    """Drop the cached configuration (used by tests)."""
    global _CONFIG
    _CONFIG = None


if __name__ == "__main__":
    print(json.dumps(get_config().to_dict(), indent=2))
