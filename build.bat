@echo off
setlocal
cd /d "%~dp0"

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo 找不到 C# 编译器 csc.exe
  echo 请确认已安装 .NET Framework 4.x
  exit /b 1
)

"%CSC%" /nologo /utf8output /codepage:65001 /platform:x64 /target:winexe /win32manifest:"%~dp0app.manifest" /out:"%~dp0FolderWhoLock.exe" /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll "%~dp0Program.cs"
if errorlevel 1 (
  echo.
  echo 编译失败
  exit /b 1
)

echo 编译成功: "%~dp0FolderWhoLock.exe"
exit /b 0
