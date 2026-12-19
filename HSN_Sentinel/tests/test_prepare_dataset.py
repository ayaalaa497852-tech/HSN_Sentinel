"""
tests/test_prepare_dataset.py -- Independent unit tests for Person 2 (CICIDS2017 dataset preparation).

Compatible with both `pytest` (`SENTINEL_ENV=testing pytest tests/test_prepare_dataset.py`)
and Python's standard library `unittest` (`python -m unittest tests/test_prepare_dataset.py`).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from config import DEFAULT_FEATURE_COLUMNS
from core.shared_state import AttackType
from data.prepare_dataset import (
    CICIDS2017_LABEL_MAP,
    build_sentinel_feature_table,
    clean_column_names,
    create_stratified_sample,
    generate_dev_sample,
    inspect_and_clean,
    map_label_to_attack_type,
    normalize_raw_label,
    prepare_dataset,
)


class TestPrepareDataset(unittest.TestCase):
    def test_all_label_mappings_match_frozen_attack_type_enum(self) -> None:
        allowed = {e.value for e in AttackType}
        for raw_key, mapped in CICIDS2017_LABEL_MAP.items():
            self.assertIn(mapped, allowed, f"Unrecognized AttackType {mapped!r} for {raw_key!r}")
        self.assertEqual(map_label_to_attack_type("BENIGN"), "normal")
        self.assertEqual(map_label_to_attack_type("DoS Hulk"), "dos")
        self.assertEqual(map_label_to_attack_type("PortScan"), "port_scan")
        self.assertEqual(map_label_to_attack_type("SSH-Patator"), "brute_force")
        self.assertEqual(map_label_to_attack_type("Heartbleed"), "data_exfiltration")
        self.assertEqual(map_label_to_attack_type("BrandNewAttack"), "unknown")

    def test_mojibake_web_attack_label_normalization(self) -> None:
        self.assertEqual(normalize_raw_label("Web Attack \ufffd Brute Force"), "Web Attack - Brute Force")
        self.assertEqual(normalize_raw_label("Web Attack \x96 XSS"), "Web Attack - XSS")
        self.assertEqual(normalize_raw_label("Web Attack \u2013 Sql Injection"), "Web Attack - Sql Injection")
        self.assertEqual(map_label_to_attack_type("Web Attack \ufffd Brute Force"), "brute_force")

    def test_clean_column_names_strips_whitespace_and_duplicate_header(self) -> None:
        df = pd.DataFrame({
            " Destination Port": [80],
            " Flow Duration ": [1000],
            "Fwd Header Length": [64],
            "Fwd Header Length.1": [64],
            " Label": ["BENIGN"],
        })
        cleaned, info = clean_column_names(df)
        self.assertEqual(list(cleaned.columns), ["Destination Port", "Flow Duration", "Fwd Header Length", "Label"])
        self.assertIn("Fwd Header Length.1", info["dropped_duplicate_columns"])
        self.assertGreaterEqual(info["renamed_columns_count"], 3)

    def test_inf_nan_and_negative_handling_never_silently_drops_rows(self) -> None:
        df = pd.DataFrame({
            " Destination Port": [80, 22, 443],
            " Flow Duration": [-500, 1_000_000, 2_000_000],
            "Total Length of Fwd Packets": [100.0, 200.0, 300.0],
            "Total Length of Bwd Packets": [50.0, 150.0, 250.0],
            "Flow Bytes/s": [np.inf, np.nan, 500.0],
            "Flow Packets/s": [10.0, -np.inf, 20.0],
            "Init_Win_bytes_forward": [-1, 8192, 29200],
            " Label": ["DoS Hulk", "Heartbleed", "BENIGN"],
        })
        cleaned, report = inspect_and_clean(df)

        # Default policy preserves all 3 rows (no silent deletion of rare attack Heartbleed!)
        self.assertEqual(len(cleaned), 3)
        self.assertEqual(report["rows_dropped_total"], 0)
        self.assertEqual(report["infinite_values"]["rows_affected"], 2)
        self.assertEqual(report["infinite_values"]["attack_rows_affected"], 2)
        self.assertEqual(report["negative_values"]["by_column"].get("Flow Duration"), 1)

        # No NaN or Inf remain in numeric features
        self.assertFalse(np.isinf(cleaned[["Flow Bytes/s", "Flow Packets/s"]].to_numpy()).any())
        self.assertFalse(cleaned[["Flow Bytes/s", "Flow Packets/s"]].isna().any().any())

        # Negative Flow Duration clipped to 0, but Init_Win_bytes_forward=-1 sentinel preserved
        self.assertEqual(cleaned.loc[0, "Flow Duration"], 0)
        self.assertEqual(cleaned.loc[0, "Init_Win_bytes_forward"], -1)
        self.assertTrue(bool(cleaned.loc[0, "has_invalid_values"]))
        self.assertTrue(bool(cleaned.loc[1, "has_invalid_values"]))
        self.assertFalse(bool(cleaned.loc[2, "has_invalid_values"]))

    def test_duplicates_detected_without_silent_removal(self) -> None:
        base = generate_dev_sample(seed=7, rows_per_attack=2, benign_rows=4)
        dup_df = pd.concat([base, base.iloc[[0, 1]]], ignore_index=True)

        kept, report_keep = inspect_and_clean(dup_df, deduplicate=False)
        self.assertEqual(len(kept), len(dup_df))
        self.assertEqual(report_keep["duplicate_rows"]["detected"], 2)
        self.assertFalse(report_keep["duplicate_rows"]["removed"])

        deduped, report_drop = inspect_and_clean(dup_df, deduplicate=True)
        self.assertEqual(len(deduped), len(base))
        self.assertTrue(report_drop["duplicate_rows"]["removed"])

    def test_sentinel_feature_projection_matches_config_columns(self) -> None:
        raw = generate_dev_sample(seed=42, rows_per_attack=2, benign_rows=4)
        cleaned, _ = inspect_and_clean(raw)
        sentinel_df = build_sentinel_feature_table(cleaned)

        self.assertEqual(list(sentinel_df.columns[: len(DEFAULT_FEATURE_COLUMNS)]), list(DEFAULT_FEATURE_COLUMNS))
        for col in DEFAULT_FEATURE_COLUMNS:
            self.assertTrue(pd.api.types.is_float_dtype(sentinel_df[col]), f"{col} must be float")
        # duration converted from microseconds to seconds
        self.assertAlmostEqual(
            sentinel_df.loc[0, "duration"],
            cleaned.loc[0, "Flow Duration"] / 1_000_000.0,
            places=6,
        )

    def test_stratified_sample_is_deterministic_and_preserves_rare_classes(self) -> None:
        raw = generate_dev_sample(seed=42, rows_per_attack=8, benign_rows=38)
        cleaned, _ = inspect_and_clean(raw)
        s1 = create_stratified_sample(cleaned, sample_size=60, seed=99, min_per_class=2)
        s2 = create_stratified_sample(cleaned, sample_size=60, seed=99, min_per_class=2)

        pd.testing.assert_frame_equal(s1, s2)
        self.assertEqual(len(s1), 60)
        # All 15 CICIDS2017 classes preserved
        self.assertEqual(s1["raw_label"].nunique(), 15)
        self.assertGreaterEqual(int((s1["raw_label"] == "Heartbleed").sum()), 2)

    def test_end_to_end_prepare_dataset_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw_dir = tmp_dir / "raw"
            raw_dir.mkdir()
            sample = generate_dev_sample(seed=12, rows_per_attack=2, benign_rows=6)
            sample.to_csv(raw_dir / "day1.csv", index=False)

            out_clean = tmp_dir / "out" / "clean.csv"
            out_sentinel = tmp_dir / "out" / "sentinel.csv"
            out_sample = tmp_dir / "out" / "sample.csv"
            out_report = tmp_dir / "out" / "report.json"

            clean_df, report = prepare_dataset(
                input_path=raw_dir,
                output_path=out_clean,
                sentinel_output_path=out_sentinel,
                sample_output_path=out_sample,
                report_output_path=out_report,
                sample_size=30,
                seed=42,
            )

            self.assertTrue(out_clean.exists())
            self.assertTrue(out_sentinel.exists())
            self.assertTrue(out_sample.exists())
            self.assertTrue(out_report.exists())
            self.assertEqual(len(clean_df), len(sample))

            saved_report = json.loads(out_report.read_text(encoding="utf-8"))
            self.assertEqual(saved_report["load"]["files_loaded"], 1)
            self.assertEqual(saved_report["sample_rows"], 30)

            with self.assertRaises(FileNotFoundError):
                prepare_dataset(input_path=tmp_dir / "does_not_exist.csv")
            with self.assertRaises(ValueError):
                inspect_and_clean(sample, inf_policy="invalid_policy")


if __name__ == "__main__":
    unittest.main()
