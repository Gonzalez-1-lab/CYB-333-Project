@echo off
REM Run KEV Watch from Windows Task Scheduler.
REM Change the python.exe path below if Anaconda is installed somewhere else.
cd /d "%~dp0"
if not exist logs mkdir logs
"%USERPROFILE%\anaconda3\envs\secauto\python.exe" kev_watch.py >> logs\task_scheduler_output.txt 2>&1
