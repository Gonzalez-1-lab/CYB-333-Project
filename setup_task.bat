@echo off
REM Creates a daily Task Scheduler job for KEV Watch at 8:00 AM.
REM Run this once from Command Prompt inside the kev_watch folder.
schtasks /Create /TN "KEV Watch Daily" /TR "\"%~dp0run_kev_watch.bat\"" /SC DAILY /ST 08:00 /F
if %errorlevel% neq 0 (
    echo Task creation failed.
    exit /b %errorlevel%
)
echo Task "KEV Watch Daily" created. Test it with  schtasks /Run /TN "KEV Watch Daily"
