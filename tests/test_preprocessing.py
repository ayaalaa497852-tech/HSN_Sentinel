"""
tests/test_preprocessing.py -- Unit tests for Person 4 (preprocessing module).

Run:  SENTINEL_ENV=testing pytest tests/test_preprocessing.py     (or python -m unittest tests/test_preprocessing.py)
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import DEFAULT_FEATURE_COLUMNS
from core.shared_state import AgentName, AttackType, make_mock_state
from data.prepare_dataset import generate_dev_sample, inspect_and_clean
from preprocessing import (
    DataCleaner, LabelEncoder, PreprocessingError, PreprocessingPipeline,
    events_to_frame, project_to_sentinel_features, remove_duplicates, stratified_split,
)
from preprocessing.pipeline import main as cli_main

COLS = list(DEFAULT_FEATURE_COLUMNS)


def _features(n: int = 40, seed: int = 0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    return pd.DataFrame({
        "duration": rng.exponential(2.0, n), "bytes_in": rng.integers(0, 50_000, n).astype(float),
        "bytes_out": rng.integers(0, 20_000, n).astype(float), "src_port": rng.integers(1024, 65535, n).astype(float),
        "dst_port": rng.choice([22.0, 80.0, 443.0], n), "failed_logins_1m": rng.integers(0, 5, n).astype(float),
        "conn_count_1m": rng.integers(1, 30, n).astype(float), "unique_dst_ports_1m": rng.integers(1, 8, n).astype(float),
        "error_rate_1m": rng.random(n),
        "attack_type": rng.choice(["normal", "dos", "brute_force"], n),
    })


class TestCleaner(unittest.TestCase):
    def test_inf_nan_negative_and_range_handling(self) -> None:
        df = _features(10)
        df.loc[0, "duration"] = np.inf
        df.loc[1, "bytes_in"] = -5.0
        df.loc[2, "dst_port"] = 99999.0
        df.loc[3, "error_rate_1m"] = 7.0
        df.loc[4, "bytes_out"] = np.nan
        df["conn_count_1m"] = df["conn_count_1m"].astype(object)
        df.loc[5, "conn_count_1m"] = "garbage"
        cleaner = DataCleaner(COLS).fit(df)
        res = cleaner.transform(df)
        self.assertFalse(res.data.isna().any().any())
        self.assertFalse(np.isinf(res.data.to_numpy()).any())
        self.assertEqual(res.data.loc[1, "bytes_in"], 0.0)
        self.assertEqual(res.data.loc[2, "dst_port"], 65535.0)
        self.assertEqual(res.data.loc[3, "error_rate_1m"], 1.0)
        t = res.report["totals"]
        self.assertEqual((t["infinite"], t["negative_clipped"], t["out_of_range_clipped"], t["non_numeric"]), (1, 1, 2, 1))
        self.assertEqual(int(res.repaired.sum()), 6)
        self.assertEqual(len(res.data), len(df))  # never drops rows

    def test_original_dataframe_is_not_modified(self) -> None:
        df = _features(10)
        df.loc[0, "duration"] = np.inf
        snapshot = df.copy(deep=True)
        DataCleaner(COLS).fit(df).transform(df)
        PreprocessingPipeline().fit_transform(df)
        pd.testing.assert_frame_equal(df, snapshot)

    def test_unusable_row_is_flagged_not_dropped_at_inference(self) -> None:
        df = _features(10)
        pipe = PreprocessingPipeline().fit(df)
        bad = df.copy()
        bad.loc[3, COLS] = np.nan
        res = pipe.transform_with_report(bad)
        self.assertEqual(len(res.X), len(bad))
        self.assertTrue(bool(res.unusable.iloc[3]))
        self.assertFalse(res.X.isna().any().any())

    def test_missing_required_column_raises(self) -> None:
        with self.assertRaises(PreprocessingError):
            DataCleaner(COLS).sanitize(_features(5).drop(columns=["bytes_in"]))

    def test_duplicates_same_label_removed_conflicting_label_kept(self) -> None:
        f = _features(5)[COLS]
        feats = pd.concat([f, f.iloc[[0]], f.iloc[[1]]], ignore_index=True)
        labels = pd.Series(["dos"] * 5 + ["dos", "normal"])
        keep, rep = remove_duplicates(feats, labels)
        self.assertEqual(rep["duplicates_removed"], 1)      # row 5 only; row 6 has a different label
        self.assertTrue(bool(keep.iloc[6]))


class TestFeatureEngineering(unittest.TestCase):
    def test_projection_from_cicids_matches_prepare_dataset_rules(self) -> None:
        cleaned, _ = inspect_and_clean(generate_dev_sample(seed=1, rows_per_attack=2, benign_rows=4))
        out = project_to_sentinel_features(cleaned, COLS)
        self.assertEqual(list(out.columns[:9]), COLS)
        self.assertAlmostEqual(out.loc[0, "duration"], cleaned.loc[0, "Flow Duration"] / 1e6, places=9)
        self.assertEqual(out.loc[0, "bytes_in"], cleaned.loc[0, "Total Length of Bwd Packets"])
        self.assertTrue((out["conn_count_1m"] == 0.0).all())

    def test_projection_strips_leading_space_headers(self) -> None:
        raw = pd.DataFrame({" Destination Port": [80], " Flow Duration": [2_000_000],
                            "Total Length of Fwd Packets": [10.0], "Total Length of Bwd Packets": [20.0]})
        out = project_to_sentinel_features(raw, COLS)
        self.assertEqual(out.loc[0, "duration"], 2.0)
        self.assertEqual(out.loc[0, "dst_port"], 80)

    def test_label_encoder_is_fixed_and_covers_every_attack_type(self) -> None:
        enc = LabelEncoder()
        self.assertEqual(enc.classes, tuple(e.value for e in AttackType))
        ids = enc.encode(pd.Series(["normal", "dos", "never_seen"]))
        self.assertEqual(enc.decode(ids), ["normal", "dos", "unknown"])
        self.assertEqual(int(ids.iloc[0]), 0)


class TestPipeline(unittest.TestCase):
    def test_output_columns_and_order_follow_config_regardless_of_input_order(self) -> None:
        df = _features(30)
        pipe = PreprocessingPipeline().fit(df)
        a = pipe.transform(df)
        shuffled = df[list(reversed(df.columns))]
        b = pipe.transform(shuffled)
        self.assertEqual(list(a.columns), COLS)
        pd.testing.assert_frame_equal(a, b)

    def test_scaling_is_applied_and_learned_from_train_only(self) -> None:
        train = _features(60, seed=1)
        pipe = PreprocessingPipeline()
        ts = pipe.fit_transform(train)
        for col in ("duration", "bytes_in", "conn_count_1m"):
            self.assertAlmostEqual(float(ts.X[col].median()), 0.0, places=9)   # robust centring
        shifted = train.copy()
        shifted["bytes_in"] += 1_000_000
        self.assertGreater(pipe.transform(shifted)["bytes_in"].median(), ts.X["bytes_in"].median() + 1.0)  # not refit
        self.assertEqual(list(ts.X.columns), COLS)

    def test_training_dedupes_but_inference_keeps_every_row(self) -> None:
        df = _features(20)
        dup = pd.concat([df, df.iloc[:3]], ignore_index=True)
        pipe = PreprocessingPipeline()
        ts = pipe.fit_transform(dup)
        self.assertEqual(len(ts.X), 20)
        self.assertEqual(ts.report["duplicates"]["duplicates_removed"], 3)
        self.assertEqual(len(pipe.transform(dup)), 23)
        self.assertEqual(len(PreprocessingPipeline().fit_transform(dup, deduplicate=False).X), 23)

    def test_training_drops_unusable_and_missing_label_rows_and_reports_them(self) -> None:
        df = _features(12)
        df.loc[0, COLS] = np.nan
        df.loc[1, "attack_type"] = np.nan
        ts = PreprocessingPipeline().fit_transform(df)
        self.assertEqual(ts.report["rows_dropped_unusable"], 1)
        self.assertEqual(ts.report["rows_dropped_missing_label"], 1)
        self.assertEqual(len(ts.X), 10)
        self.assertEqual(len(ts.y), 10)

    def test_labels_and_binary_target(self) -> None:
        ts = PreprocessingPipeline().fit_transform(_features(30))
        self.assertTrue(set(ts.y_name) <= {"normal", "dos", "brute_force"})
        self.assertTrue(((ts.y_binary == 0) == (ts.y_name == "normal")).all())

    def test_save_load_roundtrip_gives_identical_output_and_json_files(self) -> None:
        df = _features(40)
        pipe = PreprocessingPipeline(include_protocol=True)
        pipe.fit(df.assign(protocol=["tcp", "udp", 6, 17] * 10))
        with tempfile.TemporaryDirectory() as tmp:
            pipe.save(tmp)
            self.assertTrue((Path(tmp) / "preprocessor.json").exists())
            schema = json.loads((Path(tmp) / "feature_schema.json").read_text())
            self.assertEqual(schema["feature_columns"], COLS)
            loaded = PreprocessingPipeline.load(tmp)
            sample = df.assign(protocol=["udp"] * 40)
            pd.testing.assert_frame_equal(pipe.transform(sample), loaded.transform(sample))
            self.assertEqual(loaded.output_columns, pipe.output_columns)

    def test_load_rejects_feature_mismatch(self) -> None:
        pipe = PreprocessingPipeline().fit(_features(20))
        with tempfile.TemporaryDirectory() as tmp:
            pipe.save(tmp)
            with self.assertRaises(PreprocessingError) as ctx:
                PreprocessingPipeline.load(tmp, expected_feature_columns=COLS[:-1])
            self.assertIn("feature_mismatch", str(ctx.exception))
            with self.assertRaises(PreprocessingError):
                PreprocessingPipeline.load(tmp + "/nope")

    def test_transform_before_fit_raises(self) -> None:
        with self.assertRaises(PreprocessingError):
            PreprocessingPipeline().transform(_features(3))

    def test_protocol_one_hot_and_unknown_category(self) -> None:
        df = _features(20).assign(protocol=["6", "17", "1", "99"] * 5)
        pipe = PreprocessingPipeline(include_protocol=True).fit(df)
        X = pipe.transform(df)
        self.assertEqual(list(X.columns), COLS + ["protocol_tcp", "protocol_udp", "protocol_icmp", "protocol_other"])
        self.assertEqual(X.loc[0, "protocol_tcp"], 1.0)
        self.assertEqual(X.loc[3, "protocol_other"], 1.0)
        self.assertTrue((X[[c for c in X.columns if c.startswith("protocol_")]].sum(axis=1) == 1.0).all())

    def test_drop_constant_is_opt_in_and_constants_always_reported(self) -> None:
        df = _features(30)
        df["failed_logins_1m"] = 0.0
        keep_all = PreprocessingPipeline().fit(df)
        self.assertEqual(keep_all.output_columns, COLS)
        self.assertIn("failed_logins_1m", keep_all.fit_report_["feature_analysis"]["constant_columns"])
        dropped = PreprocessingPipeline(drop_constant=True).fit(df)
        self.assertNotIn("failed_logins_1m", dropped.output_columns)
        self.assertEqual(dropped.output_columns, [c for c in COLS if c != "failed_logins_1m"])

    def test_train_and_inference_paths_agree_on_log_events(self) -> None:
        """Training on a frame and transforming the equivalent LogEvents must give the same numbers."""
        state = make_mock_state(up_to=AgentName.DETECTION)
        frame = pd.DataFrame([e.features for e in state.events])[COLS]
        pipe = PreprocessingPipeline().fit(frame.assign(attack_type="normal"), deduplicate=False)
        via_events = pipe.transform_events(state.events)
        via_frame = pipe.transform(frame)
        self.assertEqual(len(via_events), len(state.events))
        pd.testing.assert_frame_equal(via_events.reset_index(drop=True), via_frame.reset_index(drop=True))
        # dict events work too
        pd.testing.assert_frame_equal(pipe.transform([{"features": e.features} for e in state.events]),
                                      via_frame.reset_index(drop=True))

    def test_missing_feature_key_in_event_is_imputed_not_fatal(self) -> None:
        pipe = PreprocessingPipeline().fit(_features(20))
        res = pipe.transform_with_report([{"features": {"duration": 1.0}}])
        self.assertEqual(len(res.X), 1)
        self.assertFalse(res.X.isna().any().any())
        self.assertTrue(bool(res.repaired.iloc[0]))

    def test_end_to_end_on_cicids_sample_columns(self) -> None:
        sample = generate_dev_sample(seed=3, rows_per_attack=4, benign_rows=12)
        cleaned, _ = inspect_and_clean(sample)
        tr, te = stratified_split(cleaned["attack_type"], 0.25, seed=1)
        pipe = PreprocessingPipeline()
        ts = pipe.fit_transform(cleaned.iloc[tr])
        X_te = pipe.transform(cleaned.iloc[te])
        self.assertEqual(list(ts.X.columns), list(X_te.columns))
        self.assertEqual(len(X_te), len(te))
        self.assertTrue(np.isfinite(X_te.to_numpy()).all())


class TestSplitAndCli(unittest.TestCase):
    def test_stratified_split_is_deterministic_disjoint_and_keeps_rare_class_in_train(self) -> None:
        labels = pd.Series(["a"] * 20 + ["b"] * 10 + ["rare"] * 1)
        t1, e1 = stratified_split(labels, 0.2, seed=5)
        t2, e2 = stratified_split(labels, 0.2, seed=5)
        np.testing.assert_array_equal(t1, t2)
        self.assertEqual(set(t1) & set(e1), set())
        self.assertEqual(len(t1) + len(e1), len(labels))
        self.assertIn(30, t1)   # the single 'rare' row must stay in train

    def test_cli_writes_outputs_and_never_touches_the_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "in.csv"
            cleaned, _ = inspect_and_clean(generate_dev_sample(seed=2, rows_per_attack=3, benign_rows=9))
            cleaned.to_csv(src, index=False)
            digest = hashlib.sha256(src.read_bytes()).hexdigest()
            out = Path(tmp) / "out"
            self.assertEqual(cli_main(["--input", str(src), "--output-dir", str(out)]), 0)
            self.assertEqual(hashlib.sha256(src.read_bytes()).hexdigest(), digest)
            res = pd.read_csv(out / "sample_transformed.csv")
            self.assertEqual(list(res.columns), ["split", "attack_type", "label_id", "is_attack"] + COLS)
            self.assertEqual(set(res["split"]), {"train", "test"})
            report = json.loads((out / "preprocessing_report.json").read_text())
            self.assertTrue(report["input_unchanged"])
            self.assertTrue((out / "artifacts" / "preprocessor.json").exists())

    def test_cli_refuses_to_overwrite_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample_transformed.csv"
            target.write_text("a,b\n1,2\n")
            with self.assertRaises(SystemExit):
                cli_main(["--input", str(target), "--output-dir", tmp])
            self.assertEqual(target.read_text(), "a,b\n1,2\n")


if __name__ == "__main__":
    unittest.main()
