<#
.SYNOPSIS
    Configure or remove Windows Defender Firewall rules for Prompt Injection Gateway.

.DESCRIPTION
    Creates inbound allow rules scoped strictly to client subnets:
      - llmgw-proxy-tcp-<ProxyPort>      (TCP, default 8080)
      - llmgw-pac-tcp-<PacPort>          (TCP, default 8088)
      - llmgw-wireguard-udp-<WgPort>     (UDP, default 51820, ONLY when -EnableWireGuard is set)
    The detection gateway (127.0.0.1:8787) stays loopback-only and is NEVER exposed.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Install", "Remove")]
    [string]$Action = "Install",

    [string[]]$ClientSubnets = @("192.168.1.0/24"),

    [string]$ListenIp = "",

    [int]$ProxyPort = 8080,

    [int]$PacPort = 8088,

    [switch]$EnableWireGuard,

    [int]$WireGuardPort = 51820
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Remove-LlmgwFirewallRules {
    $existing = Get-NetFirewallRule -DisplayName "llmgw-*" -ErrorAction SilentlyContinue
    if ($existing) {
        foreach ($rule in $existing) {
            if ($PSCmdlet.ShouldProcess($rule.DisplayName, "Remove firewall rule")) {
                Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            }
        }
    }
}

if ($Action -eq "Remove") {
    Remove-LlmgwFirewallRules
    Write-Host "Removed all llmgw-* firewall rules."
    return
}

if (-not $ClientSubnets -or $ClientSubnets.Count -eq 0) {
    throw "ClientSubnets must contain at least one subnet/CIDR (do not expose to Any)."
}
foreach ($subnet in $ClientSubnets) {
    if ($subnet -eq "*" -or $subnet -ieq "Any" -or $subnet -eq "0.0.0.0/0") {
        throw "Refusing wildcard subnet '$subnet'; specify explicit client LAN/VPN subnets."
    }
}

Remove-LlmgwFirewallRules

$commonLocal = @{}
if ($ListenIp) {
    $commonLocal["LocalAddress"] = $ListenIp
}

$proxyRuleName = "llmgw-proxy-tcp-$ProxyPort"
if ($PSCmdlet.ShouldProcess($proxyRuleName, "Create inbound TCP rule on port $ProxyPort")) {
    New-NetFirewallRule `
        -Name $proxyRuleName `
        -DisplayName $proxyRuleName `
        -Description "Prompt Injection Gateway mitmdump proxy (scoped to client subnets)" `
        -Direction Inbound `
        -Action Allow `
        -Enabled True `
        -Protocol TCP `
        -LocalPort $ProxyPort `
        -RemoteAddress $ClientSubnets `
        -Profile Domain,Private `
        @commonLocal | Out-Null
}

$pacRuleName = "llmgw-pac-tcp-$PacPort"
if ($PSCmdlet.ShouldProcess($pacRuleName, "Create inbound TCP rule on port $PacPort")) {
    New-NetFirewallRule `
        -Name $pacRuleName `
        -DisplayName $pacRuleName `
        -Description "Prompt Injection Gateway PAC/public CA server (scoped to client subnets)" `
        -Direction Inbound `
        -Action Allow `
        -Enabled True `
        -Protocol TCP `
        -LocalPort $PacPort `
        -RemoteAddress $ClientSubnets `
        -Profile Domain,Private `
        @commonLocal | Out-Null
}

if ($EnableWireGuard) {
    $wgRuleName = "llmgw-wireguard-udp-$WireGuardPort"
    if ($PSCmdlet.ShouldProcess($wgRuleName, "Create inbound UDP rule on port $WireGuardPort")) {
        New-NetFirewallRule `
            -Name $wgRuleName `
            -DisplayName $wgRuleName `
            -Description "Prompt Injection Gateway WireGuard mode (scoped to client subnets)" `
            -Direction Inbound `
            -Action Allow `
            -Enabled True `
            -Protocol UDP `
            -LocalPort $WireGuardPort `
            -RemoteAddress $ClientSubnets `
            -Profile Domain,Private,Public `
            @commonLocal | Out-Null
    }
}

Write-Host "Configured llmgw firewall rules for subnets: $($ClientSubnets -join ', ')"
