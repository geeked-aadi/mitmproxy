<#
.SYNOPSIS
    Verify Prompt Injection Gateway Windows Server host deployment, listeners, ACLs, PAC server, and power plan.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LanIp,

    [int]$ProxyPort = 8080,

    [int]$PacPort = 8088,

    [int]$GatewayPort = 8787,

    [switch]$EnableWireGuard,

    [int]$WireGuardPort = 51820,

    [string]$DataRoot = "C:\ProgramData\llmgw",

    [switch]$AllowLegacyHealthFallback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$failures = New-Object System.Collections.Generic.List[string]

function Add-Check([bool]$Ok, [string]$PassMsg, [string]$FailMsg) {
    if ($Ok) {
        Write-Host "[PASS] $PassMsg" -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] $FailMsg" -ForegroundColor Red
        [void]$failures.Add($FailMsg)
    }
}

# 1. Windows Services
foreach ($svcName in @("llmgw-gateway", "llmgw-proxy", "llmgw-pac")) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if (-not $svc) {
        Add-Check $false "" "Service '$svcName' is not installed"
        continue
    }
    $wmi = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
    $isAuto = $wmi -and ($wmi.StartMode -eq "Auto")
    Add-Check ($svc.Status -eq "Running" -and $isAuto) `
        "Service '$svcName' is Running (StartMode=$($wmi.StartMode), Account=$($wmi.StartName))" `
        "Service '$svcName' status=$($svc.Status) startMode=$($wmi.StartMode)"
}

# 2. Gateway /health and /ready
try {
    $health = Invoke-RestMethod -Uri "http://127.0.0.1:$GatewayPort/health" -TimeoutSec 5
    Add-Check ($health.status -eq "ok") "Gateway /health returned ok" "Gateway /health returned unexpected status"
}
catch {
    Add-Check $false "" "Gateway /health unreachable: $($_.Exception.Message)"
}

try {
    $readyResp = Invoke-WebRequest -Uri "http://127.0.0.1:$GatewayPort/ready" -TimeoutSec 5 -UseBasicParsing
    $readyJson = $readyResp.Content | ConvertFrom-Json
    Add-Check ($readyResp.StatusCode -eq 200 -and $readyJson.ready -eq $true) `
        "Gateway /ready returned HTTP 200 ready=true" `
        "Gateway /ready returned HTTP $($readyResp.StatusCode) ready=$($readyJson.ready)"
}
catch {
    if ($AllowLegacyHealthFallback -and $_.Exception.Message -match "404") {
        Write-Host "[WARN] Gateway /ready returned 404 (pre-Server-Edition gateway); allowed via -AllowLegacyHealthFallback" -ForegroundColor Yellow
    }
    else {
        Add-Check $false "" "Gateway /ready failed: $($_.Exception.Message)"
    }
}

# 3. Listening sockets (only intended ports, no wildcard 0.0.0.0 exposure, no mitmweb)
$tcpListeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
$gwListeners = @($tcpListeners | Where-Object { $_.LocalPort -eq $GatewayPort })
$gwLoopbackOnly = ($gwListeners.Count -gt 0) -and ($gwListeners | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") }).Count -eq 0
Add-Check $gwLoopbackOnly `
    "Gateway port $GatewayPort bound strictly to loopback" `
    "Gateway port $GatewayPort listener missing or exposed beyond loopback: $(($gwListeners | ForEach-Object { $_.LocalAddress }) -join ',')"

$proxyListeners = @($tcpListeners | Where-Object { $_.LocalPort -eq $ProxyPort })
$proxyLanOnly = ($proxyListeners.Count -gt 0) -and ($proxyListeners | Where-Object { $_.LocalAddress -ne $LanIp }).Count -eq 0
Add-Check $proxyLanOnly `
    "Proxy port $ProxyPort bound strictly to $LanIp" `
    "Proxy port $ProxyPort listener mismatch (expected only $LanIp): $(($proxyListeners | ForEach-Object { $_.LocalAddress }) -join ',')"

$pacListeners = @($tcpListeners | Where-Object { $_.LocalPort -eq $PacPort })
$pacLanOnly = ($pacListeners.Count -gt 0) -and ($pacListeners | Where-Object { $_.LocalAddress -ne $LanIp }).Count -eq 0
Add-Check $pacLanOnly `
    "PAC server port $PacPort bound strictly to $LanIp" `
    "PAC server port $PacPort listener mismatch (expected only $LanIp): $(($pacListeners | ForEach-Object { $_.LocalAddress }) -join ',')"

$mitmwebListeners = @($tcpListeners | Where-Object { $_.LocalPort -eq 8081 })
Add-Check ($mitmwebListeners.Count -eq 0) `
    "mitmweb port 8081 is not listening" `
    "mitmweb port 8081 is unexpectedly listening"

$udpListeners = Get-NetUDPEndpoint -LocalPort $WireGuardPort -ErrorAction SilentlyContinue
if ($EnableWireGuard) {
    $wgOk = ($udpListeners | Where-Object { $_.LocalAddress -eq $LanIp }).Count -gt 0
    Add-Check $wgOk "WireGuard UDP $WireGuardPort listening on $LanIp" "WireGuard UDP $WireGuardPort not listening on $LanIp"
}
else {
    Add-Check ($null -eq $udpListeners -or @($udpListeners).Count -eq 0) `
        "WireGuard UDP $WireGuardPort is disabled/not listening" `
        "WireGuard UDP $WireGuardPort is listening while WireGuard is disabled"
}

# 4. Firewall rules scoped to subnets
$fwRules = @(Get-NetFirewallRule -DisplayName "llmgw-*" -ErrorAction SilentlyContinue)
Add-Check ($fwRules.Count -ge 2) "Found $($fwRules.Count) llmgw-* firewall rules" "Expected llmgw-* firewall rules are missing"
foreach ($r in $fwRules) {
    $addrFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r
    $remotes = @($addrFilter.RemoteAddress)
    $scopedOk = ($remotes.Count -gt 0) -and ($remotes -notcontains "Any") -and ($remotes -notcontains "*")
    Add-Check $scopedOk `
        "Firewall rule '$($r.DisplayName)' scoped to: $($remotes -join ', ')" `
        "Firewall rule '$($r.DisplayName)' is not subnet-scoped ($($remotes -join ', '))"
}

# 5. Public folder hygiene & PAC HTTP serving check
$publicDir = Join-Path $DataRoot "public"
if (Test-Path $publicDir) {
    $badFiles = @(Get-ChildItem -Path $publicDir -File | Where-Object { $_.Name -match "key" -or $_.Name -eq "mitmproxy-ca.pem" })
    Add-Check ($badFiles.Count -eq 0) `
        "public/ contains no private key files" `
        "public/ contains forbidden key files: $(($badFiles | ForEach-Object { $_.Name }) -join ', ')"
}
else {
    Add-Check $false "" "public/ directory missing at $publicDir"
}

try {
    $pacResp = Invoke-WebRequest -Uri "http://${LanIp}:${PacPort}/proxy.pac" -TimeoutSec 5 -UseBasicParsing
    Add-Check ($pacResp.StatusCode -eq 200 -and $pacResp.Content -match "FindProxyForURL") `
        "PAC endpoint served proxy.pac cleanly" `
        "PAC endpoint returned unexpected content"

    $certResp = Invoke-WebRequest -Uri "http://${LanIp}:${PacPort}/llmgw-ca-cert.pem" -TimeoutSec 5 -UseBasicParsing
    $certOk = ($certResp.StatusCode -eq 200) -and ($certResp.Content -match "BEGIN CERTIFICATE") -and ($certResp.Content -notmatch "PRIVATE KEY")
    Add-Check $certOk `
        "PAC endpoint served public CA certificate only" `
        "Public CA cert endpoint missing or contained private key"

    $keyBlocked = $false
    try {
        $null = Invoke-WebRequest -Uri "http://${LanIp}:${PacPort}/mitmproxy-ca-key.pem" -TimeoutSec 5 -UseBasicParsing
    }
    catch {
        $keyBlocked = $true
    }
    Add-Check $keyBlocked "PAC endpoint rejected key request" "PAC endpoint allowed key request!"
}
catch {
    Add-Check $false "" "PAC server check failed: $($_.Exception.Message)"
}

# 6. ACLs on protected CA and secrets folders
foreach ($prot in @((Join-Path $DataRoot "ca"), (Join-Path $DataRoot "secrets"))) {
    if (Test-Path $prot) {
        $acl = Get-Acl -Path $prot
        $badAce = @($acl.Access | Where-Object { $_.IdentityReference.Value -match "\\(Users|Everyone)$|Authenticated Users" })
        Add-Check ($badAce.Count -eq 0) `
            "Protected ACL on $prot excludes Users/Everyone" `
            "Protected ACL on $prot grants access to: $(($badAce | ForEach-Object { $_.IdentityReference.Value }) -join ', ')"
    }
    else {
        Add-Check $false "" "Protected folder missing: $prot"
    }
}

# 7. Active Windows power plan (High performance) and sleep/hibernate disabled
$activeScheme = (& powercfg.exe /getactivescheme) -join "`n"
$isHighPerf = $activeScheme -match "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" -or $activeScheme -match "High performance"
Add-Check $isHighPerf `
    "Active power plan is High performance ($activeScheme)" `
    "Active power plan is NOT High performance: $activeScheme"

$standbyOut = (& powercfg.exe /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE) -join "`n"
$standbyZero = $standbyOut -match "Current AC Power Setting Index:\s*0x00000000"
Add-Check $standbyZero `
    "AC sleep timeout (STANDBYIDLE) is 0 (disabled)" `
    "AC sleep timeout (STANDBYIDLE) is not 0"

$hibOut = (& powercfg.exe /query SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE) -join "`n"
$hibZero = $hibOut -match "Current AC Power Setting Index:\s*0x00000000"
$hibAvail = (& powercfg.exe /a) -join "`n"
$hibDisabled = $hibZero -or ($hibAvail -match "Hibernation has not been enabled")
Add-Check $hibDisabled `
    "Hibernate is disabled (HIBERNATEIDLE=0 / hibernation off)" `
    "Hibernate appears enabled: $hibOut"

if ($failures.Count -gt 0) {
    Write-Host "`nVerification FAILED with $($failures.Count) issue(s)." -ForegroundColor Red
    exit 1
}

Write-Host "`nAll verification checks PASSED." -ForegroundColor Green
exit 0
