@echo off
setlocal
cd /d "%~dp0.."
where cl.exe >nul 2>nul
if errorlevel 1 call :setup
if errorlevel 1 exit /b 1
if not exist target\research mkdir target\research
cl.exe /nologo /W4 /WX /EHsc /std:c++17 /DUNICODE /D_UNICODE /MT tools\etw-header\main.cpp /Fo:target\research\etw-header.obj /Fe:target\research\zerogate-etw-header.exe /link advapi32.lib
exit /b %errorlevel%

:setup
set "VSROOT="
for /f "usebackq delims=" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%I"
if not defined VSROOT (
    echo Visual Studio C++ Build Tools not found. Use an x64 Native Tools prompt. 1>&2
    exit /b 1
)
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat"
exit /b %errorlevel%
