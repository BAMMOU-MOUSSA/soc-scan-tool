@echo off
cd /d "%~dp0.."
pip install flask -q
python -m web.app
pause
