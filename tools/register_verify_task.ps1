<#
.SYNOPSIS
    Register a Windows Scheduled Task to verify the segmented audit chain and compare with Supabase.

.DESCRIPTION
    Example scheduled task for Server Edition: runs `python tools/verify_chain.py` every hour
    under the gateway service account (or SYSTEM), writing a JSON report and logging a Windows
    Event / exit status on chain mismatch.

.EXAMPLE
    .\tools\register_verify_task.ps1 -PythonExe "C:\Python311\python.exe" -EventsPath "C:\ProgramData\llmgw\data\audit\events.jsonl"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TaskName = "llmgw-verify-audit-chain",
    [string]$RepoRoot = "",
    [string]$PythonExe = "python.exe",
    [string]$EventsPath = "data\audit\events.jsonl",
    [string]$ManifestPath = "data\audit\chain_manifest.json",
    [string]$ReportPath = "data\audit\last_verify.json",
    [int]$IntervalMinutes = 60,
    [string]$RunAsUser = "SYSTEM"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$resolvedRepo = if ($RepoRoot) { (Resolve-Path $RepoRoot).Path } else { (Resolve-Path (Join-Path $PSScriptRoot "..")).Path }
$verifyScript = Join-Path $resolvedRepo "tools\verify_chain.py"
$psCmd = "& `"$PythonExe`" `"$verifyScript`" --events `"$EventsPath`" --manifest `"$ManifestPath`" --json | Set-Content -Path `"$ReportPath`" -Encoding UTF8; exit `$LASTEXITCODE"

$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$psCmd`"" `
    -WorkingDirectory $resolvedRepo

$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration ([TimeSpan]::MaxValue)

$principal = New-ScheduledTaskPrincipal -UserId $RunAsUser -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task")) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Registered scheduled task '$TaskName' running every $IntervalMinutes minute(s)."
}
