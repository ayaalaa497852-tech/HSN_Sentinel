"""Sentinel AI preprocessing package (Person 4)."""
from preprocessing.cleaner import DataCleaner, PreprocessingError, remove_duplicates
from preprocessing.feature_engineering import (
    FeatureTransformer, LabelEncoder, events_to_frame, project_to_sentinel_features,
)
from preprocessing.pipeline import (
    PreprocessingPipeline, TrainingSet, TransformResult, default_feature_columns, stratified_split,
)

__all__ = [
    "DataCleaner", "FeatureTransformer", "LabelEncoder", "PreprocessingError", "PreprocessingPipeline",
    "TrainingSet", "TransformResult", "default_feature_columns", "events_to_frame",
    "project_to_sentinel_features", "remove_duplicates", "stratified_split",
]
