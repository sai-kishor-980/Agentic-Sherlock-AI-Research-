@echo off
title Agentic Sherlock AI - Inference Gateway (:8010)
cd /d "%~dp0"
echo ========================================================
echo   Starting Agentic Sherlock AI Inference Gateway on http://0.0.0.0:8010 (all hosts)
echo ========================================================
python -m uvicorn inference.app.main:app --host 0.0.0.0 --port 8010 --reload
pause
