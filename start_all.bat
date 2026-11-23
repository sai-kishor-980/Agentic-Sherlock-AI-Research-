@echo off
title Agentic Sherlock AI Launcher
echo ========================================================
echo   Launching Agentic Sherlock AI (H-MACFR Platform)
echo ========================================================
echo.
echo 1. Starting Backend API (port 8000)...
start "Agentic Sherlock Backend (:8000)" cmd /k "cd /d %~dp0backend && python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"

echo 2. Starting Frontend Web UI (port 5173)...
start "Agentic Sherlock Frontend (:5173)" cmd /k "cd /d %~dp0frontend && npm run dev"

echo.
echo All core services launched in dedicated terminal windows!
echo Web UI:            http://localhost:5173
echo Backend API Docs:  http://127.0.0.1:8000/docs
echo Health Check:      http://127.0.0.1:8000/api/v1/health
echo.
pause
