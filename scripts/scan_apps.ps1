$ErrorActionPreference = 'SilentlyContinue'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

# 路径 -> 应用信息。PowerShell 哈希表键默认不区分大小写，正好用于去重。
$map = @{}

function Register-App([string]$Name, [string]$Icon, [string]$Publisher, [string]$Source, [string]$Install) {
    if ([string]::IsNullOrWhiteSpace($Name)) { return }
    if ([string]::IsNullOrWhiteSpace($Icon)) { return }

    $p = $Icon.Trim()
    if ($p -match '^"([^"]+)"') {
        $p = $Matches[1]
    }
    else {
        $p = $p -replace ',\s*-?\d+\s*$', ''
    }
    $p = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
    if ($p -notmatch '(?i)\.exe$') { return }
    $p = $p -replace '^\\\\\?\\', ''
    if ([string]::IsNullOrWhiteSpace($p)) { return }

    if (-not $map.ContainsKey($p)) {
        $map[$p] = [pscustomobject]@{
            Name      = $Name.Trim()
            Path      = $p
            Publisher = $Publisher
            Source    = $Source
            Install   = $Install
            Running   = $false
        }
    }
}

# 1) 卸载信息（含 32 位视图与当前用户安装）
$roots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($root in $roots) {
    Get-ItemProperty -Path $root -ErrorAction SilentlyContinue | ForEach-Object {
        Register-App $_.DisplayName $_.DisplayIcon $_.Publisher 'registry' $_.InstallLocation
    }
}

# 2) 开始菜单快捷方式（覆盖免安装、绿色版应用）
try {
    $shell = New-Object -ComObject WScript.Shell
    $dirs = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'),
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
    )
    foreach ($dir in $dirs) {
        Get-ChildItem -Path $dir -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            $target = ''
            try { $target = $shell.CreateShortcut($_.FullName).TargetPath } catch { $target = '' }
            if (-not [string]::IsNullOrWhiteSpace($target)) {
                Register-App $_.BaseName $target '' 'startmenu'
            }
        }
    }
}
catch { }

# 3) 正在运行的进程（覆盖手动启动、无安装记录的程序）
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pth = $_.Path
    if ([string]::IsNullOrWhiteSpace($pth)) { return }
    if ($map.ContainsKey($pth)) {
        $map[$pth].Running = $true
        return
    }
    $nm = $_.Description
    if ([string]::IsNullOrWhiteSpace($nm)) { $nm = $_.ProcessName }
    $co = $_.Company
    Register-App $nm $pth $co 'process'
    if ($map.ContainsKey($pth)) { $map[$pth].Running = $true }
}

$result = @()
foreach ($v in $map.Values) { $result += $v }

ConvertTo-Json -InputObject @($result) -Compress -Depth 4
