@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist node_modules (
  echo 首次运行，正在安装依赖...
  call npm install --no-audit --no-fund
)
echo 启动 ChatGPT 2FA Session Manager...
node server.js
pause
