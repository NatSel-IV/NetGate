$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

if (-not (Get-Command -Name Get-NetFirewallRule)) {
    [Console]::Error.WriteLine('NO_NETSECURITY')
    exit 2
}

$list = New-Object System.Collections.ArrayList

$rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Direction -eq 'Outbound' -and $_.Group -eq 'NetGate' -and $_.Action -eq 'Block' -and $_.DisplayName -cmatch '^NetGate::[0-9a-f]{16}$' })
foreach ($r in $rules) {
    $app = $r | Get-NetFirewallApplicationFilter
    $program = ''
    if (-not $app.Program) { throw '缺少规则的程序路径' }
    $program = [Environment]::ExpandEnvironmentVariables([string]$app.Program)
    [void]$list.Add([ordered]@{
        name    = [string]$r.DisplayName
        program = $program
        enabled = ([string]$r.Enabled -eq 'True')
        block   = ([string]$r.Action -eq 'Block')
    })
}

ConvertTo-Json -InputObject @($list) -Compress -Depth 4
