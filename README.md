# FolderWhoLock

Windows 文件夹占用查看器：找出谁占用了文件夹或文件，并可强制结束占用进程。

需要管理员权限（已在清单中声明）。

## 功能

- Restart Manager、资源管理器窗口、进程工作目录 / 程序路径扫描
- 可选深度扫描（文件句柄）
- 保护系统关键进程，不会被结束
- 结束 explorer 时可自动重启桌面
- 资源管理器右键菜单：查看此文件夹被谁占用
- 命令行扫描：`FolderWhoLock.exe /scan "路径" [/nodeep] [/out 结果.txt]`

## 编译

需要已安装 .NET Framework 4.x（使用系统自带 `csc.exe`）。

```bat
build.bat
```

成功后生成 `FolderWhoLock.exe`。

## 使用

- 双击 `启动.bat`，或把文件夹拖到窗口上
- `添加到右键菜单.bat`：在文件夹上右键即可扫描
- `从右键菜单移除.bat`：卸载右键项
