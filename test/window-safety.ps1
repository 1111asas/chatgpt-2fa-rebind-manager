param([string]$ScriptPath = "$PSScriptRoot/../lib/hide-chrome-window.ps1")
$ErrorActionPreference = 'Stop'

# Parse the production code without starting its loop or touching the desktop.
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path -LiteralPath $ScriptPath).Path, [ref]$null, [ref]$errors)
if ($errors) { throw ($errors -join "`n") }
$source = $tree.Find({ param($node)
  $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
  $node.Value.Contains('public class WinHideWatch')
}, $true).Value
if (!$source) { throw 'Missing window guard' }

# Simulate an ordinary minimized window and a window on a monitor to the left.
# Only the production Hide method is used. No native methods are imported.
$method = $source.Substring($source.IndexOf('public static int Hide('))
if ($method -match 'DllImport|extern') { throw 'Unexpected native API in test' }
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
public class WindowFixture {
  struct RECT { public int L; }
  const int GWL_EXSTYLE = -20, WS_EX_TOOLWINDOW = 128, WS_EX_APPWINDOW = 262144;
  public static int Writes = 0;
  static void EnumWindows(Func<IntPtr, IntPtr, bool> visit, IntPtr arg) {
    visit(new IntPtr(1), arg);
    visit(new IntPtr(2), arg);
  }
  static bool IsWindowVisible(IntPtr h) { return true; }
  static bool GetWindowRect(IntPtr h, out RECT r) {
    r = new RECT { L = h.ToInt32() == 1 ? -32000 : -12000 };
    return true;
  }
  static uint GetWindowThreadProcessId(IntPtr h, out uint id) { id = (uint)h.ToInt32(); return 1; }
  static int GetWindowLong(IntPtr h, int i) { return WS_EX_APPWINDOW; }
  static int SetWindowLong(IntPtr h, int i, int v) { Writes++; return 0; }
  static bool ShowWindow(IntPtr h, int n) { Writes++; return true; }
  $method
"@
[void][WindowFixture]::Hide(@())
[void][WindowFixture]::Hide(@(99))
if ([WindowFixture]::Writes) { throw 'An unrelated desktop window was modified' }
Write-Output 'PASS: minimized and negative-coordinate desktop windows are untouched'

# Exercise the actual process filter with synthetic process records.
$filter = $tree.Find({ param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
  $node.Name -eq 'Get-AutoChromePids'
}, $true)
$selectProcesses = $filter.Body.GetScriptBlock()
function Get-CimInstance {
  param($ClassName, $Filter)
  [pscustomobject]@{ ProcessId = 1; ParentProcessId = 20; CommandLine = 'chrome.exe --window-position=-32000,-32000' }
  [pscustomobject]@{ ProcessId = 2; ParentProcessId = 10; CommandLine = 'chrome.exe' }
}
foreach ($ParentPid in 0, 10) {
  if (@(& $selectProcesses).Count) { throw "Unexpected Chrome selection for parent $ParentPid" }
}
Write-Output 'PASS: separate Chrome processes and missing parent IDs are excluded'
