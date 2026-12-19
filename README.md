# HSN Sentinel

Multi-agent network threat detection with a public web interface.

    python -m pip install -r requirements.txt
    python wsgi.py          # website on http://127.0.0.1:5000
    python -m pytest        # needs requirements-qa.txt and a Playwright Chromium

Windows: double-click `run_website.bat`. Arabic guide: `GUIDE_AR.md`.

Model: `ml/models/cicids2017_flow.joblib`, trained with `ml/training/train_real.py` on CICIDS2017
(Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and
Intrusion Traffic Characterization", ICISSP 2018). Metrics: `ml/evaluation/metrics_real.json`.
Files without CICFlowMeter statistics fall back to the original synthetic-data model.
