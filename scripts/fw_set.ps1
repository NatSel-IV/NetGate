param(
    [Parameter(Position = 0)][string]$RuleName,
    [Parameter(Position = 1)][string]$ProgramPath,
    [Parameter(Position = 2)][string]$State = 'block',
    [Parameter(Position = 3)][string]$Description = ''
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

if (-not (Get-Command -Name New-NetFirewallRule -ErrorAction SilentlyContinue)) {
    'ERR: 当前系统缺少 NetSecurity 模块，需要 Windows 8 / Server 2012 及以上版本'
    exit 2
}

if ([string]::IsNullOrWhiteSpace($RuleName) -or [string]::IsNullOrWhiteSpace($ProgramPath)) {
    'ERR: 参数缺失（规则名或程序路径为空）'
    exit 4
}


if ($RuleName -cnotmatch '^NetGate::[0-9a-f]{16}$' -or $State -notin @('block','allow')) {
    'ERR: 规则名或操作无效'
    exit 4
}

function Get-OwnedRule {
    # 无匹配是正常情况，查询失败则中止。不要将显示名称当作唯一标识。
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
        $_.DisplayName -eq $RuleName -and $_.Group -eq 'NetGate' -and
        $_.Direction -eq 'Outbound' -and $_.Action -eq 'Block'
    })
    foreach ($rule in $rules) {
        $filter = $rule | Get-NetFirewallApplicationFilter
        $actual = [Environment]::ExpandEnvironmentVariables([string]$filter.Program)
        if ($actual -ne $ProgramPath) { throw '同名规则路径不一致，请检查防火墙规则' }
        $rule
    }
}

try {
    $existing = @(Get-OwnedRule)
    if ($State -eq 'block') {
        if (-not (Test-Path -LiteralPath $ProgramPath -PathType Leaf)) {
            throw ('程序文件不存在：' + $ProgramPath)
        }
        if ($existing.Count -eq 0) {
            $params = @{
                DisplayName = $RuleName
                Group = 'NetGate'
                Description = $Description
                Direction = 'Outbound'
                Action = 'Block'
                Program = $ProgramPath
                Profile = 'Any'
                Enabled = 'True'
            }
            New-NetFirewallRule @params | Out-Null
        } else {
            foreach ($rule in $existing) {
                Set-NetFirewallRule -InputObject $rule -Profile Any -Enabled True | Out-Null
            }
        }
        $check = @(Get-OwnedRule | Where-Object { [string]$_.Enabled -eq 'True' })
        if ($check.Count -eq 0) { throw '写入后未找到已启用的阻断规则' }
    } else {
        foreach ($rule in $existing) {
            Remove-NetFirewallRule -InputObject $rule | Out-Null
        }
        if (@(Get-OwnedRule).Count -gt 0) { throw '删除后仍有阻断规则' }
    }
    'OK'
}
catch {
    'ERR: ' + $_.Exception.Message
    exit 1
}
