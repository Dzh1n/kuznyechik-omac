@echo off
chcp 65001 >nul
rem Сборка. Нужен gcc (MSYS2, пакет mingw-w64-ucrt-x86_64-gcc)
cd /d "%~dp0"
if not exist bin mkdir bin

set CFLAGS=-O2 -std=gnu11 -I src
set LIB=src\kuznyechik.c src\modes.c src\omac.c src\stribog.c src\random.c src\hash.c
set APP=src\auth.c src\actions.c src\files.c src\check.c
set LIBS=-lbcrypt

gcc %CFLAGS% -o bin\crypto_system.exe src\main.c %LIB% %APP% %LIBS% || exit /b 1
gcc %CFLAGS% -o bin\auth_key_gen.exe src\auth_key_generator.c %LIB% %APP% %LIBS% || exit /b 1
gcc %CFLAGS% -o bin\test_system.exe tests\test_crypto_system.c %LIB% %APP% %LIBS% || exit /b 1
echo Готово. Программы собраны в bin\
