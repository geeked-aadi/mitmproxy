<#
.SYNOPSIS
    Register the background Supabase sync worker (`llmgw-sync`) as a Windows service via NSSM.

.DESCRIPTION
    Runs `python -m admin.sync.worker --config <gateway.yaml>` under the low-privilege
    gateway service account (`llmgw-svc`) with automatic restart and UTF-8 encoding.
    Secrets are read from environment or ACL-restricted files (`SUPABASE_SERVICE_KEY_FILE`),
    never passed on the command line.

.EXAMPLE
    .\admin\sync\install_service.ps1 -PythonExe "C:\Python311\python.exe" -SupabaseUrl "https://xxx.supabase.co"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ServiceName = "llmgw-sync",
    [string]$RepoRoot = "",
    [string]$PythonExe = "",
    [string]$NssmPath = "nssm.exe",
    [string]$ConfigPath = "C:\ProgramData\llmgw\config\gateway.yaml",
    [string]$DataRoot = "C:\ProgramData\llmgw",
    [string]$ServiceAccount = "llmgw-svc",
    [SecureString]$ServicePassword = $null,
    [string]$SupabaseUrl = "",
    [string]$SupabaseServiceKeyFile = "C:\ProgramData\llmgw\secrets\supabase_service_key.txt"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$resolvedRepo = if ($RepoRoot) { (Resolve-Path $RepoRoot).Path } else { (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
$resolvedPython = if ($PythonExe) { (Resolve-Path $PythonExe).Path } else { (Get-Command "python.exe").Source }
$nssm = (Get-Command $NssmPath -ErrorAction Stop).Source
$logsDir = Join-Path $DataRoot "logs"
New-Item -ItemType Directory -Path $logsDir -Force | Out-Null

$args = "-m admin.sync.worker"
if ($ConfigPath -and (Test-Path $ConfigPath)) {
    $args = "$args --config `"$ConfigPath`""
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Install/update NSSM Windows service")) {
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
    }
    if (-not $existing) {
        & $nssm install $ServiceName $resolvedPython $args | Out-Null
    } else {
        & $nssm set $ServiceName Application $resolvedPython | Out-Null
        & $nssm set $ServiceName AppParameters $args | Out-Null
    }
    & $nssm set $ServiceName DisplayName "Prompt Injection Gateway (Sync Worker)" | Out-Null
    & $nssm set $ServiceName Description "Mirrors local hash-chained audit logs to Supabase" | Out-Null
    & $nssm set $ServiceName AppDirectory $resolvedRepo | Out-Null
    & $nssm set $ServiceName Start SERVICE_AUTO_START | Out-Null
    & $nssm set $ServiceName AppStdout (Join-Path $logsDir "$ServiceName.out.log") | Out-Null
    & $nssm set $ServiceName AppStderr (Join-Path $logsDir "$ServiceName.err.log") | Out-Null
    & $nssm set $ServiceName AppRotateFiles 1 | Out-Null
    & $nssm set $ServiceName AppRotateOnline 1 | Out-Null
    & $nssm set $ServiceName AppRotateBytes 10485760 | Out-Null
    & $nssm set $ServiceName AppRestartDelay 5000 | Out-Null
    & $nssm set $ServiceName AppExit Default Restart | Out-Null
    & $nssm set $ServiceName DependOnService "llmgw-gateway" | Out-Null

    $envExtra = @(
        "PYTHONUTF8=1",
        "PYTHONIOENCODING=utf-8",
        "SUPABASE_SERVICE_KEY_FILE=$SupabaseServiceKeyFile"
    )
    if ($SupabaseUrl) { $envExtra += "SUPABASE_URL=$SupabaseUrl" }
    if ($ConfigPath) { $envExtra += "GATEWAY_CONFIG=$ConfigPath" }
    & $nssm set $ServiceName AppEnvironmentExtra @envExtra | Out-Null

    if ($ServicePassword) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ServicePassword)
        try {
            $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            & $nssm set $ServiceName ObjectName ".\$ServiceAccount" $plain | Out-Null
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    Start-Service -Name $ServiceName
    Write-Host "Service '$ServiceName' installed and started."
}
