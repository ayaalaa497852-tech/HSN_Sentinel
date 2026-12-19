# Sentinel AI test report (16 December 2026)

Automated suite: **230 passed, 1 skipped** (the optional static Cloud test), on Linux with
Python 3.13 and Chromium. Windows and `run.bat` have not been executed by this report.

A browser walkthrough of `python main.py` loaded all six pages with live data, resolved an
incident, and made no requests to other hosts. The only console error was a missing favicon.

| Demo run | Value |
|---|---|
| Events / detections | 65 / 37 |
| Attack flows detected | 35 of 35 |
| Benign flows flagged | 2 of 30 |

The demo scenario is synthetic and derived from training-like data, so these counts show the
workflow works and are not an accuracy measurement. Model metrics: `ml/model_report.md`.

## Earlier defects

QA-01 (no orchestrator or Risk agent): fixed. QA-03 to QA-08 (API and dashboard): covered by
passing regression tests. QA-02 (model trained on synthetic data): **still open**.

## Also fixed
Day/month swap in CICIDS2017 timestamps; incomplete `requirements.txt`; dashboard dependence
on internet libraries; no way to resolve an incident; ungrouped repeat incidents.
