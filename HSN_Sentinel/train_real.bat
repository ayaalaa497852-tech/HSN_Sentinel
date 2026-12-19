@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run run.bat once first. & pause & exit /b 1)
if not exist data\raw\*.csv (echo Put the CICIDS2017 CSV files in data\raw first. & pause & exit /b 1)
if not exist backup_model mkdir backup_model
if not exist backup_model\detector.joblib copy ml\models\detector.joblib backup_model\ >nul
if not exist backup_model\model_report.md copy ml\model_report.md backup_model\ >nul
if not exist backup_model\evaluation xcopy /e /i /q ml\evaluation backup_model\evaluation >nul
.venv\Scripts\python.exe -m ml.training.train --input data\raw --max-per-class 50000 || goto :fail
echo.
echo Done. Note the "threshold=" value above and put it in config\sentinel_config.json
echo as confidence_threshold. The new results are in ml\model_report.md.
pause
exit /b 0
:fail
echo Training failed. The old model is saved in backup_model.
pause
exit /b 1
