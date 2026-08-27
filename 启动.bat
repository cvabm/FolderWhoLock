@echo off
cd /d "%~dp0"
if not exist "FolderWhoLock.exe" (
  echo 正在编译...
  call "%~dp0build.bat"
  if errorlevel 1 (
    echo.
    pause
    exit /b 1
  )
)
start "" "%~dp0FolderWhoLock.exe" %*
