@echo off
cd /d "%~dp0"
if not exist node_modules (
  echo First run, installing dependencies...
  call npm install --no-audit --no-fund
)
echo Starting ChatGPT 2FA Session Manager...
node --use-env-proxy server.js
pause
