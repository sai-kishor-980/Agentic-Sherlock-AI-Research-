@echo off
title Agentic Sherlock AI - Backend API (:8000)
cd /d "%~dp0backend"
echo ========================================================
echo   Starting Agentic Sherlock AI Backend on http://0.0.0.0:8000 (all hosts)
echo ========================================================
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
pause
