<#
.SYNOPSIS
    Install or remove the Prompt Injection Gateway public CA certificate on a local Windows test machine.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$CertPath = "C:\ProgramData\llmgw\public\llmgw-ca-cert.cer",

    [string]$PacUrl = "",

    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run install-ca-local.ps1 from an elevated Administrator PowerShell prompt."
}

if ($Uninstall) {
    if (Test-Path $CertPath) {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
        & certutil.exe -delstore Root $cert.Thumbprint
    }
    else {
        & certutil.exe -delstore Root "Prompt Injection Gateway Local CA"
    }
    Write-Host "Removed local CA from Trusted Root Certification Authorities."
    return
}

if ($PacUrl -and -not (Test-Path $CertPath)) {
    $tmpCert = Join-Path $env:TEMP "llmgw-ca-cert.cer"
    Invoke-WebRequest -Uri $PacUrl -OutFile $tmpCert -UseBasicParsing
    $CertPath = $tmpCert
}

if (-not (Test-Path $CertPath)) {
    throw "Public CA certificate not found at '$CertPath'. Pass -CertPath or -PacUrl http://<LAN_IP>:8088/llmgw-ca-cert.cer"
}

$raw = Get-Content -Path $CertPath -Encoding UTF8 -Raw
if ($raw -match "PRIVATE KEY") {
    throw "Refusing to install '$CertPath': file contains PRIVATE KEY material!"
}

& certutil.exe -addstore -f Root $CertPath
if ($LASTEXITCODE -ne 0) {
    throw "certutil -addstore failed (exit $LASTEXITCODE)"
}

Write-Host "Installed public CA into LocalMachine\Root successfully."
