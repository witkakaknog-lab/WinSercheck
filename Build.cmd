@echo off
setlocal
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo [ERROR] Built-in .NET Framework 4.x compiler not found at %CSC%
    pause
    exit /b 1
)
echo Compiling compact single-file WinSercheck.exe (zero SDK, zero NuGet, zero bin/obj)...
"%CSC%" /nologo /target:exe /platform:x64 /optimize+ /debug- /r:System.Management.dll /r:System.ServiceProcess.dll /r:System.DirectoryServices.dll /r:System.Xml.dll /r:System.Xml.Linq.dll /r:System.Web.Extensions.dll /out:"%~dp0WinSercheck.exe" "%~dp0WinSercheck.cs"
if errorlevel 1 (
    echo [FAILED] Compilation error.
    pause
    exit /b 1
)
for %%F in ("%~dp0WinSercheck.exe") do echo [OK] Built WinSercheck.exe (Size: %%~zF bytes - copy ONLY this .exe to servers!)
pause
