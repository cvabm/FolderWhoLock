@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist "%~dp0FolderWhoLock.exe" (
  call "%~dp0build.bat"
  if errorlevel 1 pause & exit /b 1
)

reg add "HKCU\Software\Classes\Directory\shell\FolderWhoLock" /ve /d "查看此文件夹被谁占用" /f >nul
reg add "HKCU\Software\Classes\Directory\shell\FolderWhoLock" /v Icon /d "%SystemRoot%\System32\imageres.dll,8" /f >nul
reg add "HKCU\Software\Classes\Directory\shell\FolderWhoLock\command" /ve /d "\"%~dp0FolderWhoLock.exe\" \"%%1\"" /f >nul

reg add "HKCU\Software\Classes\Directory\Background\shell\FolderWhoLock" /ve /d "查看此文件夹被谁占用" /f >nul
reg add "HKCU\Software\Classes\Directory\Background\shell\FolderWhoLock" /v Icon /d "%SystemRoot%\System32\imageres.dll,8" /f >nul
reg add "HKCU\Software\Classes\Directory\Background\shell\FolderWhoLock\command" /ve /d "\"%~dp0FolderWhoLock.exe\" \"%%V\"" /f >nul

echo 已添加到资源管理器右键菜单：查看此文件夹被谁占用
echo 在文件夹上或文件夹空白处右键即可使用。
pause
