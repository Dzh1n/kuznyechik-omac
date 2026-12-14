@echo off
chcp 65001 >nul
rem Сборка и автопроверка
cd /d "%~dp0\.."
if exist bin rmdir /s /q bin
call build.bat || exit /b 1
bin\test_system.exe || exit /b 1
