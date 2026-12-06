<#
.SYNOPSIS
    Idempotently remove Prompt Injection Gateway Windows services and firewall rules.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$DataRoot = "C:\ProgramData\llmgw",

    [string]$ServiceAccount = "llmgw-svc",

    [switch]$PurgeData,

    [switch]$RemoveServiceAccount
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "uninstall.ps1 must be run from an elevated Administrator PowerShell session."
}

$nssmCmd = Get-Command "nssm.exe" -ErrorAction SilentlyContinue
$serviceNames = @("llmgw-pac", "llmgw-proxy", "llmgw-gateway")

foreach ($name in $serviceNames) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne "Stopped" -and $PSCmdlet.ShouldProcess($name, "Stop service")) {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        }
        $winswExe = Join-Path (Join-Path $DataRoot "services") "$name.exe"
        if ($PSCmdlet.ShouldProcess($name, "Remove service")) {
            if (Test-Path $winswExe) {
                & $winswExe uninstall 2>$null | Out-Null
            }
            elseif ($nssmCmd) {
                & $nssmCmd.Source remove $name confirm | Out-Null
            }
            else {
                & sc.exe delete $name | Out-Null
            }
        }
        Write-Host "Removed service $name"
    }
}

$fwScript = Join-Path $PSScriptRoot "firewall.ps1"
if (Test-Path $fwScript) {
    & $fwScript -Action Remove
}

if ($PurgeData -and (Test-Path $DataRoot)) {
    if ($PSCmdlet.ShouldProcess($DataRoot, "Delete data directory")) {
        Remove-Item -Path $DataRoot -Recurse -Force
        Write-Host "Removed $DataRoot"
    }
}

if ($RemoveServiceAccount) {
    $user = Get-LocalUser -Name $ServiceAccount -ErrorAction SilentlyContinue
    if ($user -and $PSCmdlet.ShouldProcess($ServiceAccount, "Remove local service account")) {
        Remove-LocalUser -Name $ServiceAccount
        Write-Host "Removed local service account $ServiceAccount"
    }
}

Write-Host "Uninstall complete."
