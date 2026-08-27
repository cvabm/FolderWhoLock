using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace FolderWhoLock
{
    static class Native
    {
        public const int CCH_RM_MAX_APP_NAME = 255;
        public const int CCH_RM_MAX_SVC_NAME = 63;
        public const int ERROR_MORE_DATA = 234;
        public const int ProcessBasicInformation = 0;
        public const int ProcessWow64Information = 26;
        public const int SystemExtendedHandleInformation = 64;
        public const uint PROCESS_TERMINATE = 0x0001;
        public const uint PROCESS_DUP_HANDLE = 0x0040;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        public const uint DUPLICATE_SAME_ACCESS = 0x00000002;
        public const uint FILE_SHARE_READ = 1;
        public const uint FILE_SHARE_WRITE = 2;
        public const uint FILE_SHARE_DELETE = 4;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const uint FILE_READ_ATTRIBUTES = 0x80;
        public const uint GENERIC_READ = 0x80000000;

        public enum RM_APP_TYPE
        {
            RmUnknownApp = 0,
            RmMainWindow = 1,
            RmOtherWindow = 2,
            RmService = 3,
            RmExplorer = 4,
            RmConsole = 5,
            RmCritical = 1000
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RM_UNIQUE_PROCESS
        {
            public int dwProcessId;
            public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)]
            public string strAppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)]
            public string strServiceShortName;
            public RM_APP_TYPE ApplicationType;
            public uint AppStatus;
            public uint TSSessionId;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bRestartable;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID_AND_ATTRIBUTES
        {
            public LUID Luid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privilege;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr ExitStatus;
            public IntPtr PebBaseAddress;
            public IntPtr AffinityMask;
            public IntPtr BasePriority;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
        {
            public IntPtr Object;
            public IntPtr UniqueProcessId;
            public IntPtr HandleValue;
            public uint GrantedAccess;
            public ushort CreatorBackTraceIndex;
            public ushort ObjectTypeIndex;
            public uint HandleAttributes;
            public uint Reserved;
        }

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

        [DllImport("rstrtmgr.dll")]
        public static extern int RmEndSession(uint pSessionHandle);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        public static extern int RmRegisterResources(
            uint pSessionHandle,
            uint nFiles,
            string[] rgsFilenames,
            uint nApplications,
            [In] RM_UNIQUE_PROCESS[] rgApplications,
            uint nServices,
            string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll")]
        public static extern int RmGetList(
            uint dwSessionHandle,
            out uint pnProcInfoNeeded,
            ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps,
            ref uint lpdwRebootReasons);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr CreateFile(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int GetFinalPathNameByHandle(IntPtr hFile, StringBuilder lpszFilePath, int cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll")]
        public static extern uint GetFileType(IntPtr hFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int GetLongPathName(string lpszShortPath, StringBuilder lpszLongPath, int cchBuffer);

        public const uint FILE_TYPE_DISK = 1;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            IntPtr hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            uint dwDesiredAccess,
            bool bInheritHandle,
            uint dwOptions);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle,
            bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState,
            int BufferLength,
            IntPtr PreviousState,
            IntPtr ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool GetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            int TokenInformationLength,
            out int ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool LookupAccountSid(
            string lpSystemName,
            IntPtr Sid,
            StringBuilder lpName,
            ref int cchName,
            StringBuilder lpReferencedDomainName,
            ref int cchReferencedDomainName,
            out int peUse);

        [DllImport("ntdll.dll")]
        public static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            IntPtr processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll")]
        public static extern int NtQuerySystemInformation(int systemInformationClass, IntPtr systemInformation, int systemInformationLength, out int returnLength);

        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    }

    sealed class Occupant
    {
        public int Pid;
        public string Name;
        public string User;
        public string ExePath;
        public string Reasons;
        public bool IsProtected;
        public string ProtectHint;
        public Native.RM_APP_TYPE AppType;
    }

    static class Privilege
    {
        public static void EnableDebug()
        {
            IntPtr token;
            if (!Native.OpenProcessToken(Native.GetCurrentProcess(), Native.TOKEN_ADJUST_PRIVILEGES | Native.TOKEN_QUERY, out token))
                return;
            try
            {
                Native.LUID luid;
                if (!Native.LookupPrivilegeValue(null, "SeDebugPrivilege", out luid))
                    return;
                Native.TOKEN_PRIVILEGES tp = new Native.TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Privilege.Luid = luid;
                tp.Privilege.Attributes = Native.SE_PRIVILEGE_ENABLED;
                Native.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally
            {
                Native.CloseHandle(token);
            }
        }
    }

    static class Scanner
    {
        public delegate void ProgressHandler(string message);

        public static string Normalize(string path)
        {
            if (string.IsNullOrEmpty(path))
                return "";
            string p = path.Trim();
            if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
                p = p.Substring(4);
            if (p.StartsWith(@"\??\", StringComparison.Ordinal))
                p = p.Substring(4);
            if (p.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
                p = @"\\" + p.Substring(4);
            try
            {
                p = Path.GetFullPath(p);
            }
            catch
            {
            }
            return p.TrimEnd('\\', '/').ToLowerInvariant();
        }

        public static bool EqualsOrInside(string path, string root)
        {
            string a = Normalize(path);
            string b = Normalize(root);
            if (a.Length == 0 || b.Length == 0)
                return false;
            if (a == b)
                return true;
            return a.StartsWith(b + "\\", StringComparison.Ordinal);
        }

        static bool IsProtectedName(string name)
        {
            if (string.IsNullOrEmpty(name))
                return false;
            string n = name;
            if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                n = n.Substring(0, n.Length - 4);
            switch (n.ToLowerInvariant())
            {
                case "idle":
                case "system":
                case "registry":
                case "memory compression":
                case "secure system":
                case "smss":
                case "csrss":
                case "wininit":
                case "winlogon":
                case "services":
                case "lsass":
                case "lsaiso":
                    return true;
                default:
                    return false;
            }
        }

        static void FillProcess(Occupant o)
        {
            int self = Process.GetCurrentProcess().Id;
            if (o.Pid == 0 || o.Pid == 4 || o.Pid == self)
            {
                o.IsProtected = true;
                o.ProtectHint = o.Pid == self ? "本工具自身" : "系统关键进程";
            }

            try
            {
                using (Process p = Process.GetProcessById(o.Pid))
                {
                    o.Name = p.ProcessName;
                    try { o.ExePath = p.MainModule.FileName; }
                    catch { o.ExePath = QueryImagePath(o.Pid); }
                }
            }
            catch
            {
                if (string.IsNullOrEmpty(o.Name))
                    o.Name = QueryImagePath(o.Pid);
                if (!string.IsNullOrEmpty(o.Name) && o.Name.IndexOf('\\') >= 0)
                {
                    try { o.Name = Path.GetFileNameWithoutExtension(o.Name); }
                    catch { }
                }
                if (string.IsNullOrEmpty(o.Name))
                    o.Name = "(无法读取)";
            }

            if (string.IsNullOrEmpty(o.ExePath))
                o.ExePath = QueryImagePath(o.Pid);
            if (string.IsNullOrEmpty(o.User))
                o.User = QueryUser(o.Pid);

            if (!o.IsProtected && IsProtectedName(o.Name))
            {
                o.IsProtected = true;
                o.ProtectHint = "系统关键进程";
            }
            if (o.AppType == Native.RM_APP_TYPE.RmCritical)
            {
                o.IsProtected = true;
                o.ProtectHint = "Restart Manager 标记为关键进程";
            }
        }

        static string QueryImagePath(int pid)
        {
            IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero)
                h = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION, false, pid);
            if (h == IntPtr.Zero)
                return "";
            try
            {
                int size = 1024;
                StringBuilder sb = new StringBuilder(size);
                if (Native.QueryFullProcessImageName(h, 0, sb, ref size))
                    return sb.ToString();
            }
            finally
            {
                Native.CloseHandle(h);
            }
            return "";
        }

        static string QueryUser(int pid)
        {
            IntPtr hProcess = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero)
                hProcess = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION, false, pid);
            if (hProcess == IntPtr.Zero)
                return "";
            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!Native.OpenProcessToken(hProcess, Native.TOKEN_QUERY, out hToken))
                    return "";
                int len = 0;
                Native.GetTokenInformation(hToken, 1, IntPtr.Zero, 0, out len);
                if (len == 0)
                    return "";
                IntPtr buf = Marshal.AllocHGlobal(len);
                try
                {
                    if (!Native.GetTokenInformation(hToken, 1, buf, len, out len))
                        return "";
                    IntPtr sid = Marshal.ReadIntPtr(buf);
                    int cchName = 256;
                    int cchDom = 256;
                    int use;
                    StringBuilder name = new StringBuilder(256);
                    StringBuilder dom = new StringBuilder(256);
                    if (!Native.LookupAccountSid(null, sid, name, ref cchName, dom, ref cchDom, out use))
                        return "";
                    if (dom.Length > 0)
                        return dom.ToString() + "\\" + name.ToString();
                    return name.ToString();
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                    Native.CloseHandle(hToken);
                Native.CloseHandle(hProcess);
            }
        }

        static void Add(Dictionary<int, Occupant> map, int pid, string reason, Native.RM_APP_TYPE appType)
        {
            if (pid <= 0)
                return;
            Occupant o;
            if (!map.TryGetValue(pid, out o))
            {
                o = new Occupant();
                o.Pid = pid;
                o.Name = "";
                o.User = "";
                o.ExePath = "";
                o.Reasons = "";
                o.AppType = appType;
                map[pid] = o;
            }
            if (appType != Native.RM_APP_TYPE.RmUnknownApp)
                o.AppType = appType;
            if (string.IsNullOrEmpty(reason))
                return;
            if (string.IsNullOrEmpty(o.Reasons))
                o.Reasons = reason;
            else if (o.Reasons.IndexOf(reason, StringComparison.OrdinalIgnoreCase) < 0)
                o.Reasons = o.Reasons + "；" + reason;
        }

        static string RmTypeText(Native.RM_APP_TYPE t)
        {
            switch (t)
            {
                case Native.RM_APP_TYPE.RmMainWindow: return "窗口程序";
                case Native.RM_APP_TYPE.RmOtherWindow: return "后台窗口";
                case Native.RM_APP_TYPE.RmService: return "服务";
                case Native.RM_APP_TYPE.RmExplorer: return "资源管理器";
                case Native.RM_APP_TYPE.RmConsole: return "控制台";
                case Native.RM_APP_TYPE.RmCritical: return "关键进程";
                default: return "占用资源";
            }
        }

        static void CollectResources(string root, bool includeFiles, bool recursive, int max, List<string> list)
        {
            if (list.Count >= max)
                return;
            if (File.Exists(root) || Directory.Exists(root))
            {
                string full = ToLongPath(root);
                if (list.IndexOf(full) < 0)
                    list.Add(full);
            }
            if (!includeFiles || !Directory.Exists(root))
                return;

            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0 && list.Count < max)
            {
                string dir = stack.Pop();
                try
                {
                    string[] files = Directory.GetFiles(dir);
                    for (int i = 0; i < files.Length && list.Count < max; i++)
                        list.Add(ToLongPath(files[i]));
                    string[] dirs = Directory.GetDirectories(dir);
                    for (int i = 0; i < dirs.Length && list.Count < max; i++)
                    {
                        string longDir = ToLongPath(dirs[i]);
                        list.Add(longDir);
                        if (recursive)
                            stack.Push(dirs[i]);
                    }
                }
                catch
                {
                }
            }
        }

        static string ToLongPath(string path)
        {
            if (string.IsNullOrEmpty(path))
                return path;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int n = Native.GetLongPathName(path, sb, 1024);
                if (n > 0 && n < 1024)
                    return sb.ToString();
            }
            catch
            {
            }
            try { return Path.GetFullPath(path); }
            catch { return path; }
        }

        static void ScanRestartManager(string target, List<string> resources, Dictionary<int, Occupant> map, ProgressHandler progress)
        {
            if (resources.Count == 0)
                return;
            if (progress != null)
                progress("正在通过 Restart Manager 查询占用...");

            uint session;
            string key = Guid.NewGuid().ToString("N");
            int rc = Native.RmStartSession(out session, 0, key);
            if (rc != 0)
                return;
            try
            {
                string[] files = resources.ToArray();
                rc = Native.RmRegisterResources(session, (uint)files.Length, files, 0, null, 0, null);
                if (rc != 0)
                    return;

                uint needed = 0;
                uint count = 0;
                uint reboot = 0;
                rc = Native.RmGetList(session, out needed, ref count, null, ref reboot);
                if ((rc != 0 && rc != Native.ERROR_MORE_DATA) || needed == 0)
                {
                    if (progress != null)
                        progress("Restart Manager 未发现占用进程");
                    return;
                }

                Native.RM_PROCESS_INFO[] infos = new Native.RM_PROCESS_INFO[needed];
                count = needed;
                rc = Native.RmGetList(session, out needed, ref count, infos, ref reboot);
                if (rc != 0)
                    return;

                if (progress != null)
                    progress("Restart Manager 找到 " + count + " 个占用进程");
                for (int i = 0; i < count && i < infos.Length; i++)
                {
                    int pid = infos[i].Process.dwProcessId;
                    string extra = RmTypeText(infos[i].ApplicationType);
                    if (!string.IsNullOrEmpty(infos[i].strAppName))
                        extra = extra + " / " + infos[i].strAppName;
                    if (!string.IsNullOrEmpty(infos[i].strServiceShortName))
                        extra = extra + " [" + infos[i].strServiceShortName + "]";
                    Add(map, pid, extra, infos[i].ApplicationType);
                }
            }
            finally
            {
                Native.RmEndSession(session);
            }
        }

        static void ScanExplorerWindows(string target, Dictionary<int, Occupant> map, ProgressHandler progress)
        {
            if (progress != null)
                progress("正在检查资源管理器窗口...");
            try
            {
                Type t = Type.GetTypeFromProgID("Shell.Application");
                if (t == null)
                    return;
                object shell = Activator.CreateInstance(t);
                object windows = t.InvokeMember("Windows", BindingFlags.InvokeMethod, null, shell, null);
                if (windows == null)
                    return;
                int count = Convert.ToInt32(windows.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, windows, null));
                for (int i = 0; i < count; i++)
                {
                    object win = null;
                    try
                    {
                        win = windows.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, windows, new object[] { i });
                    }
                    catch
                    {
                        continue;
                    }
                    if (win == null)
                        continue;

                    string folderPath = "";
                    try
                    {
                        object loc = win.GetType().InvokeMember("LocationURL", BindingFlags.GetProperty, null, win, null);
                        string url = loc as string;
                        if (!string.IsNullOrEmpty(url) && url.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
                        {
                            try
                            {
                                Uri uri = new Uri(url);
                                folderPath = uri.LocalPath;
                            }
                            catch
                            {
                            }
                        }
                    }
                    catch
                    {
                    }

                    if (string.IsNullOrEmpty(folderPath))
                    {
                        try
                        {
                            object doc = win.GetType().InvokeMember("Document", BindingFlags.GetProperty, null, win, null);
                            object folder = doc.GetType().InvokeMember("Folder", BindingFlags.GetProperty, null, doc, null);
                            object self = folder.GetType().InvokeMember("Self", BindingFlags.GetProperty, null, folder, null);
                            folderPath = self.GetType().InvokeMember("Path", BindingFlags.GetProperty, null, self, null) as string;
                        }
                        catch
                        {
                        }
                    }

                    if (string.IsNullOrEmpty(folderPath) || !EqualsOrInside(folderPath, target))
                        continue;

                    try
                    {
                        object hwndObj = win.GetType().InvokeMember("HWND", BindingFlags.GetProperty, null, win, null);
                        IntPtr hwnd = new IntPtr(Convert.ToInt64(hwndObj));
                        uint pid;
                        Native.GetWindowThreadProcessId(hwnd, out pid);
                        Add(map, (int)pid, "资源管理器窗口: " + folderPath, Native.RM_APP_TYPE.RmExplorer);
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }
        }

        static bool ReadBytes(IntPtr hProcess, IntPtr addr, byte[] buf)
        {
            IntPtr read;
            return Native.ReadProcessMemory(hProcess, addr, buf, buf.Length, out read) && read.ToInt64() == buf.Length;
        }

        static IntPtr ReadPtr(IntPtr hProcess, IntPtr addr, bool wow64)
        {
            if (wow64)
            {
                byte[] b = new byte[4];
                if (!ReadBytes(hProcess, addr, b))
                    return IntPtr.Zero;
                return new IntPtr(unchecked((int)BitConverter.ToUInt32(b, 0)));
            }
            byte[] p = new byte[IntPtr.Size];
            if (!ReadBytes(hProcess, addr, p))
                return IntPtr.Zero;
            if (IntPtr.Size == 8)
                return new IntPtr(BitConverter.ToInt64(p, 0));
            return new IntPtr(BitConverter.ToInt32(p, 0));
        }

        static string QueryCwd(int pid)
        {
            IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, pid);
            if (h == IntPtr.Zero)
                return "";
            try
            {
                bool wow64 = false;
                Native.IsWow64Process(h, out wow64);

                if (wow64)
                {
                    IntPtr pebBuf = Marshal.AllocHGlobal(IntPtr.Size);
                    try
                    {
                        int retLen;
                        if (Native.NtQueryInformationProcess(h, Native.ProcessWow64Information, pebBuf, IntPtr.Size, out retLen) != 0)
                            return "";
                        IntPtr peb32 = Marshal.ReadIntPtr(pebBuf);
                        if (peb32 == IntPtr.Zero)
                            return "";
                        IntPtr procParams = ReadPtr(h, new IntPtr(peb32.ToInt64() + 0x10), true);
                        if (procParams == IntPtr.Zero)
                            return "";
                        byte[] us = new byte[8];
                        if (!ReadBytes(h, new IntPtr(procParams.ToInt64() + 0x24), us))
                            return "";
                        int length = BitConverter.ToUInt16(us, 0);
                        uint buffer = BitConverter.ToUInt32(us, 4);
                        if (length == 0 || buffer == 0 || length > 4096)
                            return "";
                        byte[] data = new byte[length];
                        IntPtr n;
                        if (!Native.ReadProcessMemory(h, new IntPtr(buffer), data, data.Length, out n))
                            return "";
                        return Encoding.Unicode.GetString(data, 0, (int)n.ToInt64()).TrimEnd('\0');
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(pebBuf);
                    }
                }

                int pbiSize = Marshal.SizeOf(typeof(Native.PROCESS_BASIC_INFORMATION));
                IntPtr pbiBuf = Marshal.AllocHGlobal(pbiSize);
                try
                {
                    int retLen;
                    if (Native.NtQueryInformationProcess(h, Native.ProcessBasicInformation, pbiBuf, pbiSize, out retLen) != 0)
                        return "";
                    Native.PROCESS_BASIC_INFORMATION pbi = (Native.PROCESS_BASIC_INFORMATION)Marshal.PtrToStructure(pbiBuf, typeof(Native.PROCESS_BASIC_INFORMATION));
                    if (pbi.PebBaseAddress == IntPtr.Zero)
                        return "";
                    IntPtr procParams = ReadPtr(h, new IntPtr(pbi.PebBaseAddress.ToInt64() + 0x20), false);
                    if (procParams == IntPtr.Zero)
                        return "";
                    byte[] us = new byte[16];
                    if (!ReadBytes(h, new IntPtr(procParams.ToInt64() + 0x38), us))
                        return "";
                    int length = BitConverter.ToUInt16(us, 0);
                    IntPtr buffer = new IntPtr(BitConverter.ToInt64(us, 8));
                    if (length == 0 || buffer == IntPtr.Zero || length > 4096)
                        return "";
                    byte[] data = new byte[length];
                    IntPtr n;
                    if (!Native.ReadProcessMemory(h, buffer, data, data.Length, out n))
                        return "";
                    return Encoding.Unicode.GetString(data, 0, (int)n.ToInt64()).TrimEnd('\0');
                }
                finally
                {
                    Marshal.FreeHGlobal(pbiBuf);
                }
            }
            catch
            {
                return "";
            }
            finally
            {
                Native.CloseHandle(h);
            }
        }

        static void ScanProcessLocations(string target, Dictionary<int, Occupant> map, bool modules, ProgressHandler progress)
        {
            if (progress != null)
                progress("正在检查进程工作目录与程序路径...");
            Process[] processes;
            try { processes = Process.GetProcesses(); }
            catch { return; }

            for (int i = 0; i < processes.Length; i++)
            {
                Process p = processes[i];
                try
                {
                    if (progress != null && (i % 40) == 0)
                        progress("正在检查进程工作目录与程序路径... " + (i + 1) + "/" + processes.Length);

                    string cwd = QueryCwd(p.Id);
                    if (EqualsOrInside(cwd, target))
                        Add(map, p.Id, "工作目录: " + cwd, Native.RM_APP_TYPE.RmUnknownApp);

                    string exe = "";
                    try { exe = p.MainModule.FileName; }
                    catch { exe = QueryImagePath(p.Id); }
                    if (EqualsOrInside(exe, target))
                        Add(map, p.Id, "程序位于该目录", Native.RM_APP_TYPE.RmUnknownApp);

                    if (modules)
                    {
                        try
                        {
                            foreach (ProcessModule m in p.Modules)
                            {
                                try
                                {
                                    if (EqualsOrInside(m.FileName, target))
                                    {
                                        Add(map, p.Id, "已加载模块: " + m.ModuleName, Native.RM_APP_TYPE.RmUnknownApp);
                                        break;
                                    }
                                }
                                catch
                                {
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    p.Dispose();
                }
            }
        }

        sealed class PathQuery
        {
            readonly AutoResetEvent _start = new AutoResetEvent(false);
            readonly AutoResetEvent _done = new AutoResetEvent(false);
            readonly StringBuilder _sb = new StringBuilder(1024);
            IntPtr _handle;
            string _path;
            volatile bool _stop;
            public bool TimedOut;

            public PathQuery()
            {
                Thread t = new Thread(Worker);
                t.IsBackground = true;
                t.Start();
            }

            void Worker()
            {
                while (!_stop)
                {
                    _start.WaitOne();
                    if (_stop)
                        return;
                    _path = null;
                    try
                    {
                        if (Native.GetFileType(_handle) == Native.FILE_TYPE_DISK)
                        {
                            _sb.Length = 0;
                            int n = Native.GetFinalPathNameByHandle(_handle, _sb, 1024, 0);
                            if (n > 0 && n < 1024)
                                _path = _sb.ToString();
                        }
                    }
                    catch
                    {
                    }
                    try { _done.Set(); }
                    catch { }
                }
            }

            public string Query(IntPtr handle, int timeoutMs)
            {
                TimedOut = false;
                _handle = handle;
                _done.Reset();
                _start.Set();
                if (_done.WaitOne(timeoutMs))
                    return _path;
                TimedOut = true;
                _stop = true;
                return null;
            }
        }

        static void ScanHandles(string target, Dictionary<int, Occupant> map, ProgressHandler progress)
        {
            if (progress != null)
                progress("正在扫描文件句柄（深度扫描）...");

            string probePath = target;
            uint flags = Native.FILE_FLAG_BACKUP_SEMANTICS;
            if (File.Exists(target) && !Directory.Exists(target))
                flags = 0;
            IntPtr probe = Native.CreateFile(
                probePath,
                Native.FILE_READ_ATTRIBUTES,
                Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE | Native.FILE_SHARE_DELETE,
                IntPtr.Zero,
                Native.OPEN_EXISTING,
                flags,
                IntPtr.Zero);
            bool ownProbe = false;
            if (probe == new IntPtr(-1) || probe == IntPtr.Zero)
            {
                try
                {
                    probePath = Path.GetTempFileName();
                    ownProbe = true;
                    probe = Native.CreateFile(
                        probePath,
                        Native.FILE_READ_ATTRIBUTES,
                        Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE | Native.FILE_SHARE_DELETE,
                        IntPtr.Zero,
                        Native.OPEN_EXISTING,
                        0,
                        IntPtr.Zero);
                }
                catch
                {
                    probe = IntPtr.Zero;
                }
            }

            int length = 1 << 20;
            IntPtr buffer = IntPtr.Zero;
            Dictionary<int, IntPtr> procCache = new Dictionary<int, IntPtr>();
            PathQuery query = new PathQuery();
            try
            {
                int retLen;
                int status;
                for (;;)
                {
                    buffer = Marshal.AllocHGlobal(length);
                    status = Native.NtQuerySystemInformation(Native.SystemExtendedHandleInformation, buffer, length, out retLen);
                    if (status == unchecked((int)0xC0000004))
                    {
                        Marshal.FreeHGlobal(buffer);
                        buffer = IntPtr.Zero;
                        length = retLen + 65536;
                        if (length < 0 || length > 128 * 1024 * 1024)
                            return;
                        continue;
                    }
                    if (status != 0)
                        return;
                    break;
                }

                long handleCount = Marshal.ReadIntPtr(buffer).ToInt64();
                int offset = IntPtr.Size * 2;
                int stride = Marshal.SizeOf(typeof(Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
                int myPid = Process.GetCurrentProcess().Id;
                int fileType = -1;
                long probeValue = probe != IntPtr.Zero && probe != new IntPtr(-1) ? probe.ToInt64() : -1;

                if (probeValue > 0)
                {
                    for (int i = 0; i < handleCount; i++)
                    {
                        Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX entry =
                            (Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)Marshal.PtrToStructure(
                                new IntPtr(buffer.ToInt64() + offset + (long)i * stride),
                                typeof(Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
                        if ((int)entry.UniqueProcessId.ToInt64() == myPid && entry.HandleValue.ToInt64() == probeValue)
                        {
                            fileType = entry.ObjectTypeIndex;
                            break;
                        }
                    }
                }
                if (fileType < 0)
                {
                    if (progress != null)
                        progress("无法识别文件句柄类型，已跳过深度句柄扫描");
                    return;
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(20);
                int matched = 0;
                int hung = 0;
                for (int i = 0; i < handleCount; i++)
                {
                    if (DateTime.UtcNow > deadline)
                    {
                        if (progress != null)
                            progress("句柄扫描超时，已返回当前结果");
                        break;
                    }
                    if ((i & 4095) == 0 && progress != null)
                        progress("正在扫描文件句柄... " + i + "/" + handleCount);

                    Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX entry =
                        (Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)Marshal.PtrToStructure(
                            new IntPtr(buffer.ToInt64() + offset + (long)i * stride),
                            typeof(Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));

                    int pid = (int)entry.UniqueProcessId.ToInt64();
                    if (pid <= 0 || pid == myPid)
                        continue;
                    if (entry.ObjectTypeIndex != fileType)
                        continue;

                    IntPtr hProc;
                    if (!procCache.TryGetValue(pid, out hProc))
                    {
                        hProc = Native.OpenProcess(Native.PROCESS_DUP_HANDLE, false, pid);
                        procCache[pid] = hProc;
                    }
                    if (hProc == IntPtr.Zero)
                        continue;

                    IntPtr dup;
                    if (!Native.DuplicateHandle(hProc, entry.HandleValue, Native.GetCurrentProcess(), out dup, 0, false, Native.DUPLICATE_SAME_ACCESS))
                        continue;
                    bool closeDup = true;
                    try
                    {
                        string path = query.Query(dup, 40);
                        if (query.TimedOut)
                        {
                            closeDup = false;
                            hung++;
                            query = new PathQuery();
                            if (hung >= 8)
                            {
                                if (progress != null)
                                    progress("部分句柄无响应，已停止句柄扫描");
                                break;
                            }
                            continue;
                        }
                        if (string.IsNullOrEmpty(path))
                            continue;
                        if (EqualsOrInside(path, target))
                        {
                            Add(map, pid, "打开了文件: " + TrimLongPath(path), Native.RM_APP_TYPE.RmUnknownApp);
                            matched++;
                        }
                    }
                    finally
                    {
                        if (closeDup)
                            Native.CloseHandle(dup);
                    }
                }
                if (progress != null)
                    progress("句柄扫描完成，匹配 " + matched + " 条");
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
                if (probe != IntPtr.Zero && probe != new IntPtr(-1))
                    Native.CloseHandle(probe);
                if (ownProbe)
                {
                    try { File.Delete(probePath); }
                    catch { }
                }
                foreach (KeyValuePair<int, IntPtr> kv in procCache)
                {
                    if (kv.Value != IntPtr.Zero)
                        Native.CloseHandle(kv.Value);
                }
            }
        }

        static string TrimLongPath(string path)
        {
            string n = path;
            if (n.StartsWith(@"\\?\", StringComparison.Ordinal))
                n = n.Substring(4);
            return n;
        }

        public static List<Occupant> Scan(string target, bool includeFiles, bool deep, ProgressHandler progress)
        {
            Dictionary<int, Occupant> map = new Dictionary<int, Occupant>();
            List<string> resources = new List<string>();
            int max = deep ? 1200 : 250;
            CollectResources(target, includeFiles, deep, max, resources);
            ScanRestartManager(target, resources, map, progress);
            ScanExplorerWindows(target, map, progress);
            ScanProcessLocations(target, map, deep, progress);
            if (deep)
                ScanHandles(target, map, progress);

            if (progress != null)
                progress("正在整理进程信息...");
            int selfPid = Process.GetCurrentProcess().Id;
            if (map.ContainsKey(selfPid))
                map.Remove(selfPid);
            List<Occupant> list = new List<Occupant>();
            foreach (Occupant o in map.Values)
            {
                FillProcess(o);
                if (string.IsNullOrEmpty(o.Reasons))
                    o.Reasons = "占用该路径";
                list.Add(o);
            }
            list.Sort(delegate(Occupant a, Occupant b)
            {
                int c = string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                if (c != 0)
                    return c;
                return a.Pid.CompareTo(b.Pid);
            });
            return list;
        }
    }

    sealed class MainForm : Form
    {
        readonly TextBox _txtPath;
        readonly CheckBox _chkFiles;
        readonly CheckBox _chkDeep;
        readonly CheckBox _chkTree;
        readonly CheckBox _chkRestartExplorer;
        readonly Button _btnBrowse;
        readonly Button _btnScan;
        readonly Button _btnKill;
        readonly Button _btnKillAll;
        readonly Button _btnSelectAll;
        readonly Button _btnSelectNone;
        readonly ListView _list;
        readonly Label _status;
        readonly Label _hint;
        BackgroundWorker _worker;
        string _pendingPath;
        bool _autoScan;

        public MainForm(string initialPath, bool autoScan)
        {
            _autoScan = autoScan;
            Font uiFont;
            try { uiFont = new Font("Microsoft YaHei UI", 9f); }
            catch { uiFont = SystemFonts.MessageBoxFont; }
            Font = uiFont;
            Text = "文件夹占用查看器";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(860, 520);
            Size = new Size(1000, 640);
            KeyPreview = true;
            AllowDrop = true;

            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 58;
            header.BackColor = Color.FromArgb(24, 52, 92);

            Label title = new Label();
            title.AutoSize = false;
            title.Dock = DockStyle.Fill;
            title.ForeColor = Color.White;
            title.Font = new Font(uiFont.FontFamily, 13f, FontStyle.Bold);
            title.TextAlign = ContentAlignment.MiddleLeft;
            title.Padding = new Padding(16, 0, 0, 0);
            title.Text = "查看文件夹被谁占用，并可强制结束占用进程";
            header.Controls.Add(title);

            Panel toolbar = new Panel();
            toolbar.Dock = DockStyle.Top;
            toolbar.Height = 108;
            toolbar.Padding = new Padding(12, 10, 12, 6);

            Label lblPath = new Label();
            lblPath.Text = "路径";
            lblPath.AutoSize = true;
            lblPath.Location = new Point(12, 16);

            _txtPath = new TextBox();
            _txtPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _txtPath.Location = new Point(48, 12);
            _txtPath.Width = 680;
            _txtPath.Height = 24;
            if (!string.IsNullOrEmpty(initialPath))
                _txtPath.Text = initialPath;

            _btnBrowse = new Button();
            _btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBrowse.Text = "浏览...";
            _btnBrowse.Location = new Point(738, 10);
            _btnBrowse.Size = new Size(88, 28);
            _btnBrowse.Click += OnBrowse;

            _btnScan = new Button();
            _btnScan.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnScan.Text = "扫描占用";
            _btnScan.Location = new Point(832, 10);
            _btnScan.Size = new Size(132, 28);
            _btnScan.BackColor = Color.FromArgb(39, 140, 86);
            _btnScan.ForeColor = Color.White;
            _btnScan.FlatStyle = FlatStyle.Flat;
            _btnScan.Click += delegate { StartScan(); };

            _chkFiles = new CheckBox();
            _chkFiles.AutoSize = true;
            _chkFiles.Checked = true;
            _chkFiles.Text = "同时扫描目录内文件（推荐）";
            _chkFiles.Location = new Point(48, 46);

            _chkDeep = new CheckBox();
            _chkDeep.AutoSize = true;
            _chkDeep.Checked = true;
            _chkDeep.Text = "深度扫描（含文件句柄，更全）";
            _chkDeep.Location = new Point(280, 46);

            _chkTree = new CheckBox();
            _chkTree.AutoSize = true;
            _chkTree.Checked = true;
            _chkTree.Text = "结束时杀掉进程树";
            _chkTree.Location = new Point(560, 46);

            _chkRestartExplorer = new CheckBox();
            _chkRestartExplorer.AutoSize = true;
            _chkRestartExplorer.Checked = true;
            _chkRestartExplorer.Text = "若结束 explorer 则自动重启桌面";
            _chkRestartExplorer.Location = new Point(48, 72);

            _hint = new Label();
            _hint.AutoSize = true;
            _hint.ForeColor = Color.FromArgb(90, 90, 90);
            _hint.Text = "可把文件夹拖到窗口上。系统关键进程已保护，不会被结束。";
            _hint.Location = new Point(360, 74);

            toolbar.Controls.Add(lblPath);
            toolbar.Controls.Add(_txtPath);
            toolbar.Controls.Add(_btnBrowse);
            toolbar.Controls.Add(_btnScan);
            toolbar.Controls.Add(_chkFiles);
            toolbar.Controls.Add(_chkDeep);
            toolbar.Controls.Add(_chkTree);
            toolbar.Controls.Add(_chkRestartExplorer);
            toolbar.Controls.Add(_hint);

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 52;
            bottom.Padding = new Padding(12, 8, 12, 8);

            _btnSelectAll = new Button();
            _btnSelectAll.Text = "全选可结束项";
            _btnSelectAll.Size = new Size(112, 28);
            _btnSelectAll.Location = new Point(12, 10);
            _btnSelectAll.Click += delegate { CheckKillable(true); };

            _btnSelectNone = new Button();
            _btnSelectNone.Text = "取消全选";
            _btnSelectNone.Size = new Size(88, 28);
            _btnSelectNone.Location = new Point(132, 10);
            _btnSelectNone.Click += delegate { CheckKillable(false); };

            _btnKill = new Button();
            _btnKill.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnKill.Text = "强制结束所选";
            _btnKill.Size = new Size(132, 32);
            _btnKill.Location = new Point(688, 8);
            _btnKill.BackColor = Color.FromArgb(185, 55, 42);
            _btnKill.ForeColor = Color.White;
            _btnKill.FlatStyle = FlatStyle.Flat;
            _btnKill.Click += delegate { KillSelected(false); };

            _btnKillAll = new Button();
            _btnKillAll.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnKillAll.Text = "强制结束全部可杀项";
            _btnKillAll.Size = new Size(148, 32);
            _btnKillAll.Location = new Point(828, 8);
            _btnKillAll.Click += delegate { KillSelected(true); };

            _status = new Label();
            _status.AutoSize = false;
            _status.Location = new Point(232, 14);
            _status.Size = new Size(440, 22);
            _status.Text = "选择一个文件夹后点击「扫描占用」";
            _status.TextAlign = ContentAlignment.MiddleLeft;

            bottom.Controls.Add(_btnSelectAll);
            bottom.Controls.Add(_btnSelectNone);
            bottom.Controls.Add(_status);
            bottom.Controls.Add(_btnKill);
            bottom.Controls.Add(_btnKillAll);

            _list = new ListView();
            _list.Dock = DockStyle.Fill;
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.GridLines = true;
            _list.CheckBoxes = true;
            _list.HideSelection = false;
            _list.ShowItemToolTips = true;
            _list.Columns.Add("进程名", 140);
            _list.Columns.Add("PID", 70);
            _list.Columns.Add("用户", 150);
            _list.Columns.Add("占用原因", 280);
            _list.Columns.Add("能否结束", 80);
            _list.Columns.Add("程序路径", 320);
            _list.DoubleClick += OnListDoubleClick;
            _list.KeyDown += OnListKeyDown;
            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem miKill = new ToolStripMenuItem("强制结束此项");
            miKill.Click += delegate
            {
                if (_list.FocusedItem == null) return;
                foreach (ListViewItem it in _list.Items) it.Checked = false;
                _list.FocusedItem.Checked = true;
                KillSelected(false);
            };
            ToolStripMenuItem miOpen = new ToolStripMenuItem("打开程序位置");
            miOpen.Click += OnListDoubleClick;
            ToolStripMenuItem miCopy = new ToolStripMenuItem("复制选中信息");
            miCopy.Click += delegate
            {
                OnListKeyDown(_list, new KeyEventArgs(Keys.Control | Keys.C));
            };
            menu.Items.Add(miKill);
            menu.Items.Add(miOpen);
            menu.Items.Add(miCopy);
            _list.ContextMenuStrip = menu;

            Controls.Add(_list);
            Controls.Add(bottom);
            Controls.Add(toolbar);
            Controls.Add(header);

            _txtPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnScan.Anchor = AnchorStyles.Top | AnchorStyles.Right;

            toolbar.Resize += delegate
            {
                int rightPad = 12;
                int scanLeft = toolbar.ClientSize.Width - _btnScan.Width - rightPad;
                if (scanLeft < 200)
                    scanLeft = 200;
                _btnScan.Left = scanLeft;
                _btnBrowse.Left = _btnScan.Left - _btnBrowse.Width - 8;
                int pathWidth = _btnBrowse.Left - _txtPath.Left - 8;
                if (pathWidth > 40)
                    _txtPath.Width = pathWidth;
            };

            Load += delegate
            {
                if (_autoScan && !string.IsNullOrEmpty(_txtPath.Text))
                    StartScan();
            };
            KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.F5)
                    StartScan();
            };
            _txtPath.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    StartScan();
                }
            };
            DragEnter += delegate(object s, DragEventArgs e)
            {
                if (e.Data.GetDataPresent(DataFormats.FileDrop))
                    e.Effect = DragDropEffects.Copy;
            };
            DragDrop += delegate(object s, DragEventArgs e)
            {
                string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (files != null && files.Length > 0)
                {
                    _txtPath.Text = files[0];
                    StartScan();
                }
            };
        }

        void OnBrowse(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择要检查占用的文件夹";
                dlg.ShowNewFolderButton = false;
                if (Directory.Exists(_txtPath.Text))
                    dlg.SelectedPath = _txtPath.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    _txtPath.Text = dlg.SelectedPath;
                    StartScan();
                }
            }
        }

        void OnListDoubleClick(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0)
                return;
            Occupant o = _list.SelectedItems[0].Tag as Occupant;
            if (o == null || string.IsNullOrEmpty(o.ExePath) || !File.Exists(o.ExePath))
                return;
            try
            {
                Process.Start("explorer.exe", "/select,\"" + o.ExePath + "\"");
            }
            catch
            {
            }
        }

        void OnListKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Control && e.KeyCode == Keys.C && _list.SelectedItems.Count > 0)
            {
                StringBuilder sb = new StringBuilder();
                foreach (ListViewItem item in _list.SelectedItems)
                {
                    for (int i = 0; i < item.SubItems.Count; i++)
                    {
                        if (i > 0) sb.Append('\t');
                        sb.Append(item.SubItems[i].Text);
                    }
                    sb.AppendLine();
                }
                try { Clipboard.SetText(sb.ToString()); }
                catch { }
                e.Handled = true;
            }
        }

        void CheckKillable(bool check)
        {
            foreach (ListViewItem item in _list.Items)
            {
                Occupant o = item.Tag as Occupant;
                item.Checked = check && o != null && !o.IsProtected;
            }
        }

        void SetBusy(bool busy)
        {
            _btnScan.Enabled = !busy;
            _btnBrowse.Enabled = !busy;
            _btnKill.Enabled = !busy;
            _btnKillAll.Enabled = !busy;
            _btnSelectAll.Enabled = !busy;
            _btnSelectNone.Enabled = !busy;
            _txtPath.Enabled = !busy;
            _chkFiles.Enabled = !busy;
            _chkDeep.Enabled = !busy;
            Cursor = busy ? Cursors.WaitCursor : Cursors.Default;
        }

        void StartScan()
        {
            string path = (_txtPath.Text ?? "").Trim().Trim('"');
            if (path.Length == 0)
            {
                MessageBox.Show(this, "请先填写或选择一个文件夹（也支持单个文件）。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!Directory.Exists(path) && !File.Exists(path))
            {
                MessageBox.Show(this, "路径不存在：\n" + path, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (_worker != null && _worker.IsBusy)
                return;

            _pendingPath = path;
            _list.Items.Clear();
            SetBusy(true);
            _status.Text = "正在扫描，请稍候...";

            bool includeFiles = _chkFiles.Checked;
            bool deep = _chkDeep.Checked;
            _worker = new BackgroundWorker();
            _worker.WorkerReportsProgress = true;
            _worker.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                e.Result = Scanner.Scan(_pendingPath, includeFiles, deep, delegate(string msg)
                {
                    _worker.ReportProgress(0, msg);
                });
            };
            _worker.ProgressChanged += delegate(object s, ProgressChangedEventArgs e)
            {
                string msg = e.UserState as string;
                if (!string.IsNullOrEmpty(msg))
                    _status.Text = msg;
            };
            _worker.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                SetBusy(false);
                if (e.Error != null)
                {
                    _status.Text = "扫描失败";
                    MessageBox.Show(this, e.Error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                List<Occupant> result = e.Result as List<Occupant>;
                Bind(result);
            };
            _worker.RunWorkerAsync();
        }

        void Bind(List<Occupant> result)
        {
            _list.BeginUpdate();
            _list.Items.Clear();
            int killable = 0;
            if (result != null)
            {
                for (int i = 0; i < result.Count; i++)
                {
                    Occupant o = result[i];
                    ListViewItem item = new ListViewItem(string.IsNullOrEmpty(o.Name) ? "(未知)" : o.Name);
                    item.SubItems.Add(o.Pid.ToString());
                    item.SubItems.Add(o.User ?? "");
                    item.SubItems.Add(o.Reasons ?? "");
                    item.SubItems.Add(o.IsProtected ? "否" : "是");
                    item.SubItems.Add(o.ExePath ?? "");
                    item.Tag = o;
                    if (o.IsProtected)
                    {
                        item.ForeColor = Color.Gray;
                        item.Checked = false;
                        if (!string.IsNullOrEmpty(o.ProtectHint))
                            item.ToolTipText = o.ProtectHint;
                    }
                    else
                    {
                        item.Checked = true;
                        killable++;
                    }
                    _list.Items.Add(item);
                }
            }
            _list.EndUpdate();

            int total = _list.Items.Count;
            if (total == 0)
                _status.Text = "未发现占用进程。若仍无法删除，请勾选「深度扫描」后再试。";
            else
                _status.Text = "找到 " + total + " 个相关进程，其中 " + killable + " 个可强制结束。";
        }

        void KillSelected(bool allKillable)
        {
            List<Occupant> targets = new List<Occupant>();
            foreach (ListViewItem item in _list.Items)
            {
                Occupant o = item.Tag as Occupant;
                if (o == null || o.IsProtected)
                    continue;
                if (allKillable || item.Checked)
                    targets.Add(o);
            }
            if (targets.Count == 0)
            {
                MessageBox.Show(this, "没有可结束的进程。请先扫描并勾选非保护进程。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("即将强制结束以下 " + targets.Count + " 个进程：");
            sb.AppendLine();
            int show = Math.Min(targets.Count, 20);
            for (int i = 0; i < show; i++)
                sb.AppendLine("  " + targets[i].Name + "  (PID " + targets[i].Pid + ")");
            if (targets.Count > show)
                sb.AppendLine("  ... 还有 " + (targets.Count - show) + " 个");
            sb.AppendLine();
            sb.Append("未保存的数据会丢失，是否继续？");

            if (MessageBox.Show(this, sb.ToString(), "确认强制结束", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;

            bool killedExplorer = false;
            int ok = 0;
            int fail = 0;
            StringBuilder errors = new StringBuilder();
            foreach (Occupant o in targets)
            {
                if (string.Equals(o.Name, "explorer", StringComparison.OrdinalIgnoreCase))
                    killedExplorer = true;
                string err;
                if (KillOne(o.Pid, _chkTree.Checked, out err))
                    ok++;
                else
                {
                    fail++;
                    errors.AppendLine(o.Name + " (PID " + o.Pid + "): " + err);
                }
            }

            if (killedExplorer && _chkRestartExplorer.Checked)
            {
                Thread.Sleep(400);
                try { Process.Start("explorer.exe"); }
                catch { }
            }

            string summary = "成功结束 " + ok + " 个进程";
            if (fail > 0)
                summary = summary + "，失败 " + fail + " 个";
            if (fail > 0)
                MessageBox.Show(this, summary + "\n\n" + errors.ToString(), Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            else
                MessageBox.Show(this, summary + "。将重新扫描占用情况。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);

            StartScan();
        }

        static bool KillOne(int pid, bool tree, out string error)
        {
            error = "";
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id)
            {
                error = "受保护进程";
                return false;
            }

            if (tree)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = "taskkill.exe";
                    psi.Arguments = "/F /PID " + pid + " /T";
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    using (Process p = Process.Start(psi))
                    {
                        if (p != null)
                        {
                            p.WaitForExit(10000);
                            if (p.ExitCode == 0)
                                return true;
                            error = (p.StandardError.ReadToEnd() + " " + p.StandardOutput.ReadToEnd()).Trim();
                        }
                    }
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
            }

            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    p.Kill();
                    return true;
                }
            }
            catch (Exception ex)
            {
                if (string.IsNullOrEmpty(error))
                    error = ex.Message;
            }

            IntPtr h = Native.OpenProcess(Native.PROCESS_TERMINATE, false, pid);
            if (h != IntPtr.Zero)
            {
                try
                {
                    if (Native.TerminateProcess(h, 1))
                        return true;
                    error = "TerminateProcess 失败，错误码 " + Marshal.GetLastWin32Error();
                }
                finally
                {
                    Native.CloseHandle(h);
                }
            }
            else if (string.IsNullOrEmpty(error))
            {
                error = "无法打开进程，错误码 " + Marshal.GetLastWin32Error();
            }
            return false;
        }
    }

    static class Program
    {
        [DllImport("kernel32.dll")]
        static extern bool AttachConsole(int dwProcessId);

        [DllImport("kernel32.dll")]
        static extern bool AllocConsole();

        [STAThread]
        static void Main(string[] args)
        {
            Privilege.EnableDebug();

            string guiPath = null;
            string scanPath = null;
            string outFile = null;
            bool scanOnly = false;
            bool deep = true;
            bool includeFiles = true;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].Trim().Trim('"');
                if (a.Length == 0)
                    continue;
                if (a[0] == '/' || a[0] == '-')
                {
                    string flag = a.TrimStart('/', '-');
                    if (string.Equals(flag, "scan", StringComparison.OrdinalIgnoreCase))
                    {
                        scanOnly = true;
                        if (i + 1 < args.Length && args[i + 1].Length > 0 && args[i + 1][0] != '/' && args[i + 1][0] != '-')
                            scanPath = args[++i].Trim().Trim('"');
                    }
                    else if (string.Equals(flag, "out", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                        outFile = args[++i].Trim().Trim('"');
                    else if (string.Equals(flag, "deep", StringComparison.OrdinalIgnoreCase))
                        deep = true;
                    else if (string.Equals(flag, "nodeep", StringComparison.OrdinalIgnoreCase))
                        deep = false;
                    else if (string.Equals(flag, "nofiles", StringComparison.OrdinalIgnoreCase))
                        includeFiles = false;
                }
                else if (Directory.Exists(a) || File.Exists(a))
                {
                    guiPath = a;
                    if (scanPath == null)
                        scanPath = a;
                }
            }

            if (scanOnly)
            {
                RunCliScan(scanPath, outFile, includeFiles, deep);
                return;
            }

            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.ThreadException += delegate(object sender, System.Threading.ThreadExceptionEventArgs e)
                {
                    MessageBox.Show(e.Exception.ToString(), "文件夹占用查看器");
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    MessageBox.Show(Convert.ToString(e.ExceptionObject), "文件夹占用查看器");
                };
                Application.Run(new MainForm(guiPath, guiPath != null));
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.ToString(), "文件夹占用查看器");
            }
        }

        static void RunCliScan(string path, string outFile, bool includeFiles, bool deep)
        {
            if (!AttachConsole(-1))
                AllocConsole();
            if (string.IsNullOrEmpty(path) || (!Directory.Exists(path) && !File.Exists(path)))
            {
                Console.WriteLine("用法: FolderWhoLock.exe /scan \"文件夹路径\" [/nodeep] [/out 结果.txt]");
                Environment.ExitCode = 2;
                return;
            }

            Console.WriteLine("正在扫描: " + path);
            List<Occupant> list = Scanner.Scan(path, includeFiles, deep, delegate(string msg)
            {
                Console.WriteLine(msg);
            });

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("路径: " + path);
            sb.AppendLine("进程数: " + list.Count);
            sb.AppendLine("进程名\tPID\t用户\t能否结束\t占用原因\t程序路径");
            for (int i = 0; i < list.Count; i++)
            {
                Occupant o = list[i];
                sb.AppendLine(string.Join("\t", new string[] {
                    o.Name,
                    o.Pid.ToString(),
                    o.User,
                    o.IsProtected ? "否" : "是",
                    o.Reasons,
                    o.ExePath
                }));
            }

            string text = sb.ToString();
            Console.WriteLine(text);
            if (!string.IsNullOrEmpty(outFile))
            {
                File.WriteAllText(outFile, text, Encoding.UTF8);
                Console.WriteLine("已写入: " + outFile);
            }
            Environment.ExitCode = list.Count > 0 ? 0 : 1;
        }
    }
}
