@echo off
rem KozVM Standalone - MSVC derleme betigi
rem "x64 Native Tools Command Prompt for VS 2022" icinde calistirin.
where cmake >nul 2>nul
if errorlevel 1 (
    echo cmake bulunamadi. Visual Studio 2022 kurulumunda "Desktop development with C++" secili olmali.
    exit /b 1
)
cmake -S . -B build || exit /b 1
cmake --build build --config Release || exit /b 1
echo.
echo Derleme tamamlandi: build\Release\KozVM-Standalone.exe
echo unicorn.dll otomatik olarak yanina kopyalanir.
pause
