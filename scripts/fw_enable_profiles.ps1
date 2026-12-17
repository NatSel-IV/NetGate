param(
    [Parameter(Position = 0)][string]$Profiles = ''
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

if (-not (Get-Command -Name Set-NetFirewallProfile -ErrorAction SilentlyContinue)) {
    'ERR: 当前系统缺少 NetSecurity 模块，需要 Windows 8 / Server 2012 及以上版本'
    exit 2
}

try {
    $names = @($Profiles -split ',' | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    if (!$names.Count) { throw '未选择配置档' }
    foreach ($name in $names) {
        if ($name -notin @('Public','Private','Domain')) { throw '配置档名称无效' }
    }
    Set-NetFirewallProfile -Name $names -Enabled True
    $active = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.Enabled -eq 'True' })
    foreach ($name in $names) {
        if ($active.Name -notcontains $name) { throw ('未确认开启配置档：' + $name) }
    }
    'OK'
}
catch {
    'ERR: ' + $_.Exception.Message
    exit 1
}
