@echo off
title VOID SENTINEL
cd /d "%~dp0"
if exist ".venv\Scripts\void-sentinel.exe" (
    ".venv\Scripts\void-sentinel.exe" %*
) else (
    python -m voidsentinel %*
)
if errorlevel 1 pause
