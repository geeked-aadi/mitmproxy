@echo off
setlocal
cd /d "%~dp0"
set "SELF=%~f0"

echo [1/5] Cleaning up leftover processes on ports 8787, 8788, 8080, 5173...
set "SVC_MODE=cleanup"
call :runps

echo [2/5] Starting FastAPI Gateway (port 8787) and DPDP Gateway (port 8788)...
start "FastAPI Gateway" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='FastAPI Gateway'; $env:GATEWAY_MODE='ENFORCE'; $env:PROMPT_FLAG_MODE='block'; $env:FILE_FLAG_MODE='block'; $env:SHORT_INPUT_MAX_TOKENS='0'; $env:DEBERTA_ONNX_DIR='models/deberta-v3-base-prompt-injection-v2/onnx'; py -3.14 -m gateway.serve"
if exist ".venv-dpdp\Scripts\python.exe" (
    start "DPDP Gateway" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='DPDP Gateway'; .\.venv-dpdp\Scripts\python.exe -m dpdp_gateway.serve"
) else (
    start "DPDP Gateway" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='DPDP Gateway'; py -3.14 -m dpdp_gateway.serve"
)

echo [3/5] Waiting for gateways GET /ready (up to 90s)...
set "SVC_MODE=wait"
call :runps

echo [4/5] Starting remaining services...
start "mitmdump Proxy" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='mitmdump Proxy'; py -3.14 -m dpdp_proxy.runner"
start "Supervisor Service" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='Supervisor Service'; py -3.14 -m supervisor.service"
start "Admin Panel" powershell.exe -NoExit -ExecutionPolicy Bypass -Command "$Host.UI.RawUI.WindowTitle='Admin Panel'; Set-Location -LiteralPath '.\admin\panel'; npm run dev"

echo [5/5] Tiling windows into a 2x2 grid...
set "SVC_MODE=tile"
call :runps

endlocal
exit /b 0

:: ---------------------------------------------------------------------------
:: Helper: runs the PowerShell block below (after the marker) using SVC_MODE.
:: ---------------------------------------------------------------------------
:runps
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:SELF); Invoke-Expression $s.Substring($s.LastIndexOf('#'+'PS_BEGIN'))"
exit /b 0

#PS_BEGIN
$ErrorActionPreference = 'SilentlyContinue'

switch ($env:SVC_MODE) {

    'cleanup' {
        Get-NetTCPConnection -State Listen |
            Where-Object { $_.LocalPort -in 8787, 8788, 8080, 5173 } |
            ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
        Get-CimInstance Win32_Process |
            Where-Object { $_.CommandLine -match 'gateway\.serve|dpdp_gateway\.serve|proxy\.runner|dpdp_proxy\.runner|supervisor\.service' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
        Start-Sleep -Seconds 1
    }

    'wait' {
        $deadline = (Get-Date).AddSeconds(90)
        $piOk = $false
        $dpdpOk = $false
        while ((Get-Date) -lt $deadline) {
            if (-not $piOk) {
                try {
                    $r = Invoke-WebRequest 'http://127.0.0.1:8787/ready' -UseBasicParsing -TimeoutSec 2
                    if ($r.StatusCode -eq 200) { $piOk = $true }
                } catch {}
            }
            if (-not $dpdpOk) {
                try {
                    $r2 = Invoke-WebRequest 'http://127.0.0.1:8788/ready' -UseBasicParsing -TimeoutSec 2
                    if ($r2.StatusCode -eq 200) { $dpdpOk = $true }
                } catch {}
            }
            if ($piOk -and $dpdpOk) { break }
            Start-Sleep -Milliseconds 500
        }
        if ($piOk)   { Write-Host '      FastAPI Gateway is ready.' }
        else         { Write-Host '      FastAPI Gateway not ready after 90s - continuing anyway.' }
        if ($dpdpOk) { Write-Host '      DPDP Gateway is ready.' }
        else         { Write-Host '      DPDP Gateway not ready after 90s - continuing anyway.' }
    }

    'tile' {
        Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;

public class WinTile {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
    public delegate bool EnumProc(IntPtr h, IntPtr l);

    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool MoveWindow(IntPtr h, int x, int y, int w, int ht, bool repaint);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int attr, out RECT r, int size);

    public static IntPtr Find(string title) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            if (!IsWindowVisible(h)) return true;
            StringBuilder sb = new StringBuilder(256);
            GetWindowText(h, sb, 256);
            if (sb.ToString().Contains(title)) { found = h; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    // Moves a window so its VISIBLE frame fills the slot (compensates for Win10/11 invisible borders)
    public static void Place(IntPtr h, int x, int y, int w, int ht) {
        ShowWindow(h, 9); // SW_RESTORE
        MoveWindow(h, x, y, w, ht, true);
        RECT wr, fr;
        GetWindowRect(h, out wr);
        if (DwmGetWindowAttribute(h, 9, out fr, 16) == 0) {
            int li = fr.Left - wr.Left, ti = fr.Top - wr.Top;
            int ri = wr.Right - fr.Right, bi = wr.Bottom - fr.Bottom;
            MoveWindow(h, x - li, y - ti, w + li + ri, ht + ti + bi, true);
        }
    }
}
"@
        [WinTile]::SetProcessDPIAware() | Out-Null
        Add-Type -AssemblyName System.Windows.Forms

        $a = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $w = [int]($a.Width / 2)
        $h = [int]($a.Height / 2)

        # Layout:  [ Gateway ][ Proxy ]
        #          [Supervisor][ Admin ]
        $slots = [ordered]@{
            'FastAPI Gateway'    = @(0,  0)
            'mitmdump Proxy'     = @($w, 0)
            'Supervisor Service' = @(0,  $h)
            'Admin Panel'        = @($w, $h)
        }

        $pending = @($slots.Keys)
        $end = (Get-Date).AddSeconds(30)
        while ($pending.Count -gt 0 -and (Get-Date) -lt $end) {
            foreach ($t in @($pending)) {
                $hwnd = [WinTile]::Find($t)
                if ($hwnd -ne [IntPtr]::Zero) {
                    [WinTile]::Place($hwnd, $a.X + $slots[$t][0], $a.Y + $slots[$t][1], $w, $h)
                    $pending = @($pending | Where-Object { $_ -ne $t })
                }
            }
            Start-Sleep -Milliseconds 200
        }
        if ($pending.Count -gt 0) { Write-Host ('      Could not find window(s): ' + ($pending -join ', ')) }
    }
}
