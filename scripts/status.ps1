$ErrorActionPreference = 'SilentlyContinue'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)

$o = [ordered]@{}
$o.elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$o.psVersion = $PSVersionTable.PSVersion.ToString()

$svc = Get-Service -Name MpsSvc
if ($svc) { $o.firewallService = [string]$svc.Status } else { $o.firewallService = 'Unknown' }

$o.hasNetSecurity = [bool](Get-Command -Name Get-NetFirewallRule)

$profiles = @()
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
    $profiles += [ordered]@{ name = [string]$p.Name; enabled = ([string]$p.Enabled -eq 'True') }
}
$o.profiles = $profiles

$connections = @()
foreach ($c in @(Get-NetConnectionProfile -ErrorAction Stop)) {
    $connections += [ordered]@{
        name     = [string]$c.Name
        iface    = [string]$c.InterfaceAlias
        category = [string]$c.NetworkCategory
    }
}
$o.connections = $connections

ConvertTo-Json -InputObject $o -Compress -Depth 6
