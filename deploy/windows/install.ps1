<#
.SYNOPSIS
    Idempotent installer for Prompt Injection Gateway Windows Server services.

.DESCRIPTION
    Configures:
      1. Dedicated low-privilege local service account with SeServiceLogonRight.
      2. Protected directories under C:\ProgramData\llmgw with strict icacls ACLs.
      3. CA initialization (if missing) and public-only folder (proxy.pac + public CA cert, NEVER the key).
      4. Three Windows services via NSSM or WinSW:
         - llmgw-gateway (uvicorn on 127.0.0.1:8787)
         - llmgw-proxy   (python -m proxy.runner; depends on llmgw-gateway and polls /ready)
         - llmgw-pac     (python -m proxy.pac_server serving public/ on LAN IP)
      5. Scoped Windows Firewall rules (TCP 8080, TCP 8088, optional UDP 51820).
      6. High performance power plan with sleep and hibernate disabled.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$LanIp,

    [int]$ProxyPort = 8080,

    [int]$PacPort = 8088,

    [int]$GatewayPort = 8787,

    [string[]]$ClientSubnets = @("192.168.1.0/24"),

    [switch]$EnableWireGuard,

    [int]$WireGuardPort = 51820,

    [ValidateSet("Auto", "NSSM", "WinSW")]
    [string]$ServiceManager = "Auto",

    [string]$NssmPath = "",

    [string]$WinSwPath = "",

    [string]$RepoRoot = "",

    [string]$PythonExe = "",

    [string]$DataRoot = "C:\ProgramData\llmgw",

    [string]$ServiceAccount = "llmgw-svc",

    [SecureString]$ServicePassword = $null,

    [string]$GatewayToken = "",

    [string]$SupabaseServiceKey = "",

    [switch]$SkipPowerPlan,

    [switch]$SkipServiceStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "install.ps1 must be run from an elevated Administrator PowerShell session."
    }
}

function Assert-ValidLanIp([string]$Ip) {
    if ([string]::IsNullOrWhiteSpace($Ip) -or $Ip -eq "0.0.0.0" -or $Ip -eq "::") {
        throw "LanIp must be a specific server LAN IPv4/IPv6 address (never 0.0.0.0)."
    }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$parsed)) {
        throw "Invalid LanIp: '$Ip'"
    }
}

function New-RandomPassword([int]$Length = 28) {
    $chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#%^&*-_=+"
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $out = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) {
        [void]$out.Append($chars[$bytes[$i] % $chars.Length])
    }
    return $out.ToString()
}

function Ensure-ServiceAccount([string]$AccountName, [string]$PlainPassword) {
    $existing = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
    $secPass = ConvertTo-SecureString $PlainPassword -AsPlainText -Force
    if (-not $existing) {
        New-LocalUser -Name $AccountName `
            -Password $secPass `
            -FullName "Prompt Injection Gateway Service Account" `
            -Description "Low-privilege service account for llmgw-gateway, llmgw-proxy, llmgw-pac" `
            -PasswordNeverExpires `
            -UserMayNotChangePassword | Out-Null
        Write-Host "Created local service account .\$AccountName"
    }
    else {
        Set-LocalUser -Name $AccountName -Password $secPass -PasswordNeverExpires $true | Out-Null
        Write-Host "Updated password for existing local service account .\$AccountName"
    }

    # Grant SeServiceLogonRight and deny interactive logon via secedit
    $sid = (New-Object System.Security.Principal.NTAccount($AccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $tmpDir = Join-Path $env:TEMP ("llmgw-sec-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $exportInf = Join-Path $tmpDir "current.inf"
        $applyInf = Join-Path $tmpDir "apply.inf"
        $sdbPath = Join-Path $tmpDir "secedit.sdb"
        & secedit.exe /export /cfg $exportInf /areas USER_RIGHTS | Out-Null
        $lines = Get-Content -Path $exportInf -Encoding Unicode

        $serviceLine = ($lines | Where-Object { $_ -match "^SeServiceLogonRight\s*=" } | Select-Object -First 1)
        if ($serviceLine) {
            if ($serviceLine -notmatch [regex]::Escape($sid)) {
                $newServiceLine = "$serviceLine,*$sid"
            }
            else {
                $newServiceLine = $serviceLine
            }
        }
        else {
            $newServiceLine = "SeServiceLogonRight = *$sid"
        }

        $denyLine = ($lines | Where-Object { $_ -match "^SeDenyInteractiveLogonRight\s*=" } | Select-Object -First 1)
        if ($denyLine) {
            if ($denyLine -notmatch [regex]::Escape($sid)) {
                $newDenyLine = "$denyLine,*$sid"
            }
            else {
                $newDenyLine = $denyLine
            }
        }
        else {
            $newDenyLine = "SeDenyInteractiveLogonRight = *$sid"
        }

        $infContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
$newServiceLine
$newDenyLine
"@
        Set-Content -Path $applyInf -Value $infContent -Encoding Unicode
        & secedit.exe /configure /db $sdbPath /cfg $applyInf /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit failed granting SeServiceLogonRight (exit $LASTEXITCODE)"
        }
    }
    finally {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Set-ProtectedAcl([string]$Path, [string]$AccountAccess) {
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    & icacls.exe $Path /inheritance:r | Out-Null
    & icacls.exe $Path /remove:g "Users" "Authenticated Users" "Everyone" 2>$null | Out-Null
    & icacls.exe $Path /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" $AccountAccess | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed on '$Path' (exit $LASTEXITCODE)"
    }
}

function Resolve-ServiceManager([string]$Preferred, [string]$ExplicitNssm, [string]$ExplicitWinSw) {
    if ($Preferred -eq "NSSM" -or $Preferred -eq "Auto") {
        if ($ExplicitNssm -and (Test-Path $ExplicitNssm)) {
            return @{ Kind = "NSSM"; Path = (Resolve-Path $ExplicitNssm).Path }
        }
        $cmd = Get-Command "nssm.exe" -ErrorAction SilentlyContinue
        if ($cmd) {
            return @{ Kind = "NSSM"; Path = $cmd.Source }
        }
        if ($Preferred -eq "NSSM") {
            throw "ServiceManager=NSSM requested, but nssm.exe was not found."
        }
    }
    if ($Preferred -eq "WinSW" -or $Preferred -eq "Auto") {
        if ($ExplicitWinSw -and (Test-Path $ExplicitWinSw)) {
            return @{ Kind = "WinSW"; Path = (Resolve-Path $ExplicitWinSw).Path }
        }
        $cmd = Get-Command "winsw.exe" -ErrorAction SilentlyContinue
        if ($cmd) {
            return @{ Kind = "WinSW"; Path = $cmd.Source }
        }
        throw "Neither nssm.exe nor winsw.exe was found on PATH or via -NssmPath/-WinSwPath."
    }
}

function Stop-And-WaitService([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
    }
}

function Configure-NssmService {
    param(
        [string]$Nssm,
        [string]$Name,
        [string]$DisplayName,
        [string]$Description,
        [string]$AppExe,
        [string]$AppArgs,
        [string]$WorkDir,
        [string]$LogBase,
        [string]$User,
        [string]$Password,
        [string[]]$EnvLines,
        [string]$DependsOn = ""
    )

    Stop-And-WaitService $Name
    $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $existing) {
        & $Nssm install $Name $AppExe $AppArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "nssm install $Name failed" }
    }
    else {
        & $Nssm set $Name Application $AppExe | Out-Null
        & $Nssm set $Name AppParameters $AppArgs | Out-Null
    }

    & $Nssm set $Name DisplayName $DisplayName | Out-Null
    & $Nssm set $Name Description $Description | Out-Null
    & $Nssm set $Name AppDirectory $WorkDir | Out-Null
    & $Nssm set $Name Start SERVICE_AUTO_START | Out-Null
    & $Nssm set $Name ObjectName ".\$User" $Password | Out-Null
    & $Nssm set $Name AppStdout "$LogBase.out.log" | Out-Null
    & $Nssm set $Name AppStderr "$LogBase.err.log" | Out-Null
    & $Nssm set $Name AppRotateFiles 1 | Out-Null
    & $Nssm set $Name AppRotateOnline 1 | Out-Null
    & $Nssm set $Name AppRotateBytes 10485760 | Out-Null
    & $Nssm set $Name AppRotateSeconds 86400 | Out-Null
    & $Nssm set $Name AppRestartDelay 5000 | Out-Null
    & $Nssm set $Name AppExit Default Restart | Out-Null
    if ($EnvLines -and $EnvLines.Count -gt 0) {
        & $Nssm set $Name AppEnvironmentExtra @EnvLines | Out-Null
    }
    if ($DependsOn) {
        & $Nssm set $Name DependOnService $DependsOn | Out-Null
    }

    & sc.exe failure $Name reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
}

function Configure-WinSwService {
    param(
        [string]$WinSwSource,
        [string]$ServiceDir,
        [string]$Name,
        [string]$DisplayName,
        [string]$Description,
        [string]$AppExe,
        [string]$AppArgs,
        [string]$WorkDir,
        [string]$LogDir,
        [string]$User,
        [string]$Password,
        [hashtable]$EnvMap,
        [string]$DependsOn = ""
    )

    New-Item -ItemType Directory -Path $ServiceDir -Force | Out-Null
    $wrapperExe = Join-Path $ServiceDir "$Name.exe"
    $wrapperXml = Join-Path $ServiceDir "$Name.xml"

    Stop-And-WaitService $Name
    if (Test-Path $wrapperExe) {
        & $wrapperExe uninstall 2>$null | Out-Null
    }
    Copy-Item -Path $WinSwSource -Destination $wrapperExe -Force

    $envXml = ($EnvMap.GetEnumerator() | ForEach-Object {
        "  <env name=`"$([System.Security.SecurityElement]::Escape($_.Key))`" value=`"$([System.Security.SecurityElement]::Escape($_.Value))`" />"
    }) -join "`n"
    $dependXml = if ($DependsOn) { "  <depend>$([System.Security.SecurityElement]::Escape($DependsOn))</depend>`n" } else { "" }

    $xmlContent = @"
<service>
  <id>$Name</id>
  <name>$DisplayName</name>
  <description>$Description</description>
  <executable>$([System.Security.SecurityElement]::Escape($AppExe))</executable>
  <arguments>$([System.Security.SecurityElement]::Escape($AppArgs))</arguments>
  <workingdirectory>$([System.Security.SecurityElement]::Escape($WorkDir))</workingdirectory>
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="5 sec" />
  <onfailure action="restart" delay="10 sec" />
  <onfailure action="restart" delay="30 sec" />
  <resetfailure>1 day</resetfailure>
  <serviceaccount>
    <domain>.</domain>
    <user>$([System.Security.SecurityElement]::Escape($User))</user>
    <password>$([System.Security.SecurityElement]::Escape($Password))</password>
    <allowservicelogon>true</allowservicelogon>
  </serviceaccount>
$dependXml  <logpath>$([System.Security.SecurityElement]::Escape($LogDir))</logpath>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>10</keepFiles>
  </log>
$envXml
</service>
"@
    Set-Content -Path $wrapperXml -Value $xmlContent -Encoding UTF8
    & $wrapperExe install | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "WinSW install $Name failed" }
}

Assert-Admin
Assert-ValidLanIp $LanIp

$resolvedRepo = if ($RepoRoot) { (Resolve-Path $RepoRoot).Path } else { (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
$resolvedPython = if ($PythonExe) {
    (Resolve-Path $PythonExe).Path
}
elseif (Test-Path (Join-Path $resolvedRepo ".venv\Scripts\python.exe")) {
    (Resolve-Path (Join-Path $resolvedRepo ".venv\Scripts\python.exe")).Path
}
else {
    $pyCmd = Get-Command "python.exe" -ErrorAction SilentlyContinue
    if (-not $pyCmd) { throw "python.exe not found; specify -PythonExe" }
    $pyCmd.Source
}

$mgr = Resolve-ServiceManager -Preferred $ServiceManager -ExplicitNssm $NssmPath -ExplicitWinSw $WinSwPath
Write-Host "Using service manager: $($mgr.Kind) ($($mgr.Path))"

$plainPassword = if ($ServicePassword) {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ServicePassword)
    try { [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
else {
    New-RandomPassword
}

Ensure-ServiceAccount -AccountName $ServiceAccount -PlainPassword $plainPassword

$caDir = Join-Path $DataRoot "ca"
$secretsDir = Join-Path $DataRoot "secrets"
$configDir = Join-Path $DataRoot "config"
$publicDir = Join-Path $DataRoot "public"
$logsDir = Join-Path $DataRoot "logs"
$dataAuditDir = Join-Path $DataRoot "data\audit"
$dataSyncDir = Join-Path $DataRoot "data\sync"
$servicesDir = Join-Path $DataRoot "services"

Set-ProtectedAcl -Path $DataRoot -AccountAccess "${ServiceAccount}:(OI)(CI)RX"
Set-ProtectedAcl -Path $caDir -AccountAccess "${ServiceAccount}:(OI)(CI)M"
Set-ProtectedAcl -Path $secretsDir -AccountAccess "${ServiceAccount}:(OI)(CI)R"
Set-ProtectedAcl -Path $configDir -AccountAccess "${ServiceAccount}:(OI)(CI)R"
Set-ProtectedAcl -Path $publicDir -AccountAccess "${ServiceAccount}:(OI)(CI)RX"
Set-ProtectedAcl -Path $logsDir -AccountAccess "${ServiceAccount}:(OI)(CI)M"
Set-ProtectedAcl -Path (Join-Path $DataRoot "data") -AccountAccess "${ServiceAccount}:(OI)(CI)M"
Set-ProtectedAcl -Path $dataAuditDir -AccountAccess "${ServiceAccount}:(OI)(CI)M"
Set-ProtectedAcl -Path $dataSyncDir -AccountAccess "${ServiceAccount}:(OI)(CI)M"
if ($mgr.Kind -eq "WinSW") {
    Set-ProtectedAcl -Path $servicesDir -AccountAccess "${ServiceAccount}:(OI)(CI)RX"
}

# Store secrets in ACL-restricted files if supplied (or generate GATEWAY_TOKEN if absent)
$gwTokenFile = Join-Path $secretsDir "gateway_token.txt"
if ($GatewayToken) {
    Set-Content -Path $gwTokenFile -Value $GatewayToken -Encoding UTF8 -NoNewline
}
elseif (-not (Test-Path $gwTokenFile)) {
    $genToken = [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N")
    Set-Content -Path $gwTokenFile -Value $genToken -Encoding UTF8 -NoNewline
}
$effectiveToken = (Get-Content -Path $gwTokenFile -Encoding UTF8 -Raw).Trim()

$supaKeyFile = Join-Path $secretsDir "supabase_service_key.txt"
if ($SupabaseServiceKey) {
    Set-Content -Path $supaKeyFile -Value $SupabaseServiceKey -Encoding UTF8 -NoNewline
}
$effectiveSupaKey = if (Test-Path $supaKeyFile) { (Get-Content -Path $supaKeyFile -Encoding UTF8 -Raw).Trim() } else { "" }

# Copy users.yaml and gateway.yaml (if present in repo) into protected configDir if not already present
$repoUsersYaml = Join-Path $resolvedRepo "config\users.yaml"
$dstUsersYaml = Join-Path $configDir "users.yaml"
if ((Test-Path $repoUsersYaml) -and -not (Test-Path $dstUsersYaml)) {
    Copy-Item -Path $repoUsersYaml -Destination $dstUsersYaml -Force
}
elseif (-not (Test-Path $dstUsersYaml)) {
    Set-Content -Path $dstUsersYaml -Value "`"127.0.0.1`": `"local-admin`"`n" -Encoding UTF8
}

$repoGwYaml = Join-Path $resolvedRepo "config\gateway.yaml"
$dstGwYaml = Join-Path $configDir "gateway.yaml"
if ((Test-Path $repoGwYaml) -and -not (Test-Path $dstGwYaml)) {
    Copy-Item -Path $repoGwYaml -Destination $dstGwYaml -Force
}

# Initialize mitmproxy CA in protected confdir if absent
$caCertPem = Join-Path $caDir "mitmproxy-ca-cert.pem"
if (-not (Test-Path $caCertPem)) {
    Write-Host "Initializing mitmproxy local CA in $caDir..."
    & $resolvedPython -c "from pathlib import Path; from mitmproxy.certs import CertStore; CertStore.from_store(Path(r'$caDir'), 'mitmproxy', 2048)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $caCertPem)) {
        throw "Failed to initialize mitmproxy CA in $caDir"
    }
}

# Re-apply strict ACLs on CA private key files after initialization
Set-ProtectedAcl -Path $caDir -AccountAccess "${ServiceAccount}:(OI)(CI)M"

# Generate proxy.pac and copy ONLY public CA cert into publicDir
$env:PROXY_LISTEN_HOST = $LanIp
$env:PROXY_LISTEN_PORT = "$ProxyPort"
$env:PROXY_CONFDIR = $caDir
$env:PROXY_PUBLIC_DIR = $publicDir
& $resolvedPython -m proxy.pac --proxy-host $LanIp --proxy-port $ProxyPort --public-dir $publicDir --ca-cert $caCertPem
if ($LASTEXITCODE -ne 0) {
    throw "Failed to generate proxy.pac and public CA cert"
}

# Service environment variables (UTF-8 everywhere, no secrets on command lines)
$sharedEnvMap = [ordered]@{
    PYTHONUTF8                = "1"
    PYTHONIOENCODING          = "utf-8"
    GATEWAY_URL               = "http://127.0.0.1:$GatewayPort"
    GATEWAY_TOKEN             = $effectiveToken
    GATEWAY_TOKEN_FILE        = $gwTokenFile
    USERS_YAML_PATH           = $dstUsersYaml
    PROXY_LISTEN_HOST         = $LanIp
    PROXY_LISTEN_PORT         = "$ProxyPort"
    PROXY_CONFDIR             = $caDir
    PROXY_FLOW_DETAIL         = "0"
    PROXY_PAC_HOST            = $LanIp
    PROXY_PAC_PORT            = "$PacPort"
    PROXY_PUBLIC_DIR          = $publicDir
    PROXY_SPOOL_PATH          = (Join-Path $dataAuditDir "proxy_spool.jsonl")
    PROXY_WIREGUARD_ENABLED   = $(if ($EnableWireGuard) { "true" } else { "false" })
    PROXY_WIREGUARD_PORT      = "$WireGuardPort"
    PROXY_WIREGUARD_CONF      = (Join-Path $caDir "wireguard.conf")
    PROXY_WIREGUARD_PEERS_PATH = (Join-Path $configDir "wireguard_peers.yaml")
}
if ($effectiveSupaKey) {
    $sharedEnvMap["SUPABASE_SERVICE_KEY"] = $effectiveSupaKey
    $sharedEnvMap["SUPABASE_SERVICE_KEY_FILE"] = $supaKeyFile
}
if (Test-Path $dstGwYaml) {
    $sharedEnvMap["GATEWAY_CONFIG"] = $dstGwYaml
}
$sharedEnvLines = @($sharedEnvMap.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })

if ($mgr.Kind -eq "NSSM") {
    Configure-NssmService -Nssm $mgr.Path -Name "llmgw-gateway" `
        -DisplayName "Prompt Injection Gateway (API)" `
        -Description "FastAPI detection gateway on 127.0.0.1:$GatewayPort" `
        -AppExe $resolvedPython `
        -AppArgs "-m uvicorn gateway.app:app --host 127.0.0.1 --port $GatewayPort" `
        -WorkDir $resolvedRepo `
        -LogBase (Join-Path $logsDir "llmgw-gateway") `
        -User $ServiceAccount -Password $plainPassword `
        -EnvLines $sharedEnvLines

    Configure-NssmService -Nssm $mgr.Path -Name "llmgw-proxy" `
        -DisplayName "Prompt Injection Gateway (Proxy)" `
        -Description "mitmdump edge proxy on ${LanIp}:${ProxyPort}" `
        -AppExe $resolvedPython `
        -AppArgs "-m proxy.runner" `
        -WorkDir $resolvedRepo `
        -LogBase (Join-Path $logsDir "llmgw-proxy") `
        -User $ServiceAccount -Password $plainPassword `
        -EnvLines $sharedEnvLines `
        -DependsOn "llmgw-gateway"

    Configure-NssmService -Nssm $mgr.Path -Name "llmgw-pac" `
        -DisplayName "Prompt Injection Gateway (PAC Server)" `
        -Description "Static HTTP server for proxy.pac and public CA cert on ${LanIp}:${PacPort}" `
        -AppExe $resolvedPython `
        -AppArgs "-m proxy.pac_server" `
        -WorkDir $resolvedRepo `
        -LogBase (Join-Path $logsDir "llmgw-pac") `
        -User $ServiceAccount -Password $plainPassword `
        -EnvLines $sharedEnvLines
}
else {
    Configure-WinSwService -WinSwSource $mgr.Path -ServiceDir $servicesDir -Name "llmgw-gateway" `
        -DisplayName "Prompt Injection Gateway (API)" `
        -Description "FastAPI detection gateway on 127.0.0.1:$GatewayPort" `
        -AppExe $resolvedPython `
        -AppArgs "-m uvicorn gateway.app:app --host 127.0.0.1 --port $GatewayPort" `
        -WorkDir $resolvedRepo -LogDir $logsDir `
        -User $ServiceAccount -Password $plainPassword -EnvMap $sharedEnvMap

    Configure-WinSwService -WinSwSource $mgr.Path -ServiceDir $servicesDir -Name "llmgw-proxy" `
        -DisplayName "Prompt Injection Gateway (Proxy)" `
        -Description "mitmdump edge proxy on ${LanIp}:${ProxyPort}" `
        -AppExe $resolvedPython `
        -AppArgs "-m proxy.runner" `
        -WorkDir $resolvedRepo -LogDir $logsDir `
        -User $ServiceAccount -Password $plainPassword -EnvMap $sharedEnvMap `
        -DependsOn "llmgw-gateway"

    Configure-WinSwService -WinSwSource $mgr.Path -ServiceDir $servicesDir -Name "llmgw-pac" `
        -DisplayName "Prompt Injection Gateway (PAC Server)" `
        -Description "Static HTTP server for proxy.pac and public CA cert on ${LanIp}:${PacPort}" `
        -AppExe $resolvedPython `
        -AppArgs "-m proxy.pac_server" `
        -WorkDir $resolvedRepo -LogDir $logsDir `
        -User $ServiceAccount -Password $plainPassword -EnvMap $sharedEnvMap
}

# Firewall rules
& (Join-Path $PSScriptRoot "firewall.ps1") `
    -Action Install `
    -ClientSubnets $ClientSubnets `
    -ListenIp $LanIp `
    -ProxyPort $ProxyPort `
    -PacPort $PacPort `
    -EnableWireGuard:$EnableWireGuard `
    -WireGuardPort $WireGuardPort

# Power plan: High performance + disable sleep and hibernate
if (-not $SkipPowerPlan) {
    Write-Host "Configuring Windows High performance power plan and disabling sleep/hibernate..."
    & powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c | Out-Null
    & powercfg.exe /change standby-timeout-ac 0 | Out-Null
    & powercfg.exe /change hibernate-timeout-ac 0 | Out-Null
    & powercfg.exe /hibernate off | Out-Null
}

if (-not $SkipServiceStart) {
    foreach ($svcName in @("llmgw-gateway", "llmgw-proxy", "llmgw-pac")) {
        Write-Host "Starting service $svcName..."
        Start-Service -Name $svcName
    }
}

Write-Host "Installation complete. Run .\deploy\windows\verify.ps1 -LanIp $LanIp to verify."
