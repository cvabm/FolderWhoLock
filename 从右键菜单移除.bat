@echo off
chcp 65001 >nul
reg delete "HKCU\Software\Classes\Directory\shell\FolderLock" /f >nul 2>&1
reg delete "HKCU\Software\Classes\Directory\Background\shell\FolderLock" /f >nul 2>&1
reg delete "HKCU\Software\Classes\Directory\shell\FolderWhoLock" /f >nul 2>&1
reg delete "HKCU\Software\Classes\Directory\Background\shell\FolderWhoLock" /f >nul 2>&1
echo 已从右键菜单移除。
pause
