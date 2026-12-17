# 常驻的「隐藏自动化 Chrome 窗口」守护（从任务栏 / Alt-Tab 里也看不到）。
# 由 Node（lib/browser.js）在服务启动时拉起并常驻，每 ~25ms 扫一遍顶层窗口：
#   - 位置在屏幕左侧很远处（left < -10000）的可见窗口
#   - 或者属于「自动化 Chrome 进程」（命令行带 --window-position=-32000）
# 只处理上述窗口，不会动用户自己的 Chrome / 其它程序。
# 输出：READY（编译完成）/ HIDDEN n（这一轮藏了 n 个窗口）
# 父进程（Node）退出后自己结束。
param(
  [int]$ParentPid = 0,
  [int]$IntervalMs = 25,
  [switch]$Once
)
$ErrorActionPreference = 'SilentlyContinue'

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class WinHideWatch {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int idx);
  [DllImport("user32.dll")] public static extern int SetWindowLong(IntPtr h, int idx, int val);
  public const int GWL_EXSTYLE = -20;
  public const int WS_EX_TOOLWINDOW = 0x00000080;
  public const int WS_EX_APPWINDOW = 0x00040000;
  public static int Hide(int[] pids) {
    HashSet<uint> set = new HashSet<uint>();
    if (pids != null) foreach (int p in pids) set.Add((uint)p);
    int n = 0;
    EnumWindows((h, l) => {
      if (!IsWindowVisible(h)) return true;
      RECT r;
      if (!GetWindowRect(h, out r)) return true;
      uint pid;
      GetWindowThreadProcessId(h, out pid);
      if (r.L < -10000 || set.Contains(pid)) {
        int ex = GetWindowLong(h, GWL_EXSTYLE);
        ex = (ex | WS_EX_TOOLWINDOW) & ~WS_EX_APPWINDOW;
        SetWindowLong(h, GWL_EXSTYLE, ex);
        ShowWindow(h, 0);
        n++;
      }
      return true;
    }, IntPtr.Zero);
    return n;
  }
}
"@

Write-Output 'READY'

function Get-AutoChromePids {
  $list = New-Object System.Collections.Generic.List[int]
  foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='chrome.exe'")) {
    if ($p.CommandLine -and ($p.CommandLine -like '*--window-position=-32000*')) { $list.Add([int]$p.ProcessId) }
  }
  return $list.ToArray()
}

if ($Once) {
  $n = [WinHideWatch]::Hide((Get-AutoChromePids))
  Write-Output ('HIDDEN ' + $n)
  exit 0
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$pids = @()
$nextCim = 0
$nextParent = 1000

while ($true) {
  $now = [int]$sw.ElapsedMilliseconds

  # 每 2 秒刷新一次「自动化 Chrome」进程表（按命令行里的 --window-position=-32000 识别）
  if ($now -ge $nextCim) {
    $nextCim = $now + 5000
    $pids = Get-AutoChromePids
  }

  $n = [WinHideWatch]::Hide($pids)
  if ($n -gt 0) { Write-Output ('HIDDEN ' + $n) }

  if ($ParentPid -gt 0 -and $now -ge $nextParent) {
    $nextParent = $now + 1000
    if (-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { break }
  }

  Start-Sleep -Milliseconds $IntervalMs
}
