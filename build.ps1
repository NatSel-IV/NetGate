# 一键构建脚本（Windows / GNU 工具链）。
#
# 为什么需要它：
#   * rust 的 x86_64-pc-windows-gnu 工具链自带 gcc 只用于链接，缺少 as.exe / ar.exe，
#     必须让 PATH 上有一个真正的 MinGW-w64（这里用便携版 w64devkit）。
#   * rust 自带的 libgcc_eh.a / libmingwex.a 在 lib\self-contained 下，
#     不加进 LIBRARY_PATH 会报 "cannot find -lgcc_eh"。
#
# 用 MSVC 工具链时直接 `cargo build --release` 即可，无需本脚本。
#
# 用法：  .\build.ps1                       等价于 cargo build --release
#         .\build.ps1 -ExtraArgs "--verbose"

param(
    [string[]]$ExtraArgs = @()
)

try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$cargoExe = Join-Path $cargoBin 'cargo.exe'
$mingw = Join-Path $env:USERPROFILE 'tools\w64devkit\bin'
$rustLibs = Join-Path $env:USERPROFILE '.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\lib\self-contained'

$parts = @($cargoBin)
if (Test-Path $mingw) {
    $parts += $mingw
}
else {
    Write-Host "[warn] 未找到 $mingw（MinGW-w64 / w64devkit），链接可能失败" -ForegroundColor Yellow
}
$env:PATH = ($parts -join ';') + ';' + $env:PATH

if (Test-Path $rustLibs) {
    $env:LIBRARY_PATH = $rustLibs
}
else {
    Write-Host "[warn] 未找到 rust 自带运行库目录（使用 MSVC 工具链时可忽略）" -ForegroundColor Yellow
}

if (-not (Test-Path $cargoExe)) {
    Write-Host "[fail] 未找到 cargo：$cargoExe" -ForegroundColor Red
    $global:LASTEXITCODE = 1
    return
}

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

$argList = @('build', '--release') + $ExtraArgs
$argLine = ($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '

# 直接走 .NET Process：PowerShell 会把原生程序的 stderr 当成 ErrorRecord，
# 在 $ErrorActionPreference='Stop' 的环境下会把「构建成功但打印了进度」误判成终止错误。
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $cargoExe
$psi.Arguments = $argLine
$psi.WorkingDirectory = $projectRoot
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true

$proc = [System.Diagnostics.Process]::Start($psi)
$stdoutTask = $proc.StandardOutput.ReadToEndAsync()
$stderrTask = $proc.StandardError.ReadToEndAsync()
$proc.WaitForExit()
$code = $proc.ExitCode

foreach ($block in @($stdoutTask.Result, $stderrTask.Result)) {
    foreach ($line in ($block -split "`r?`n")) {
        if ($line.Trim().Length -gt 0) { Write-Host $line }
    }
}

if ($code -eq 0) {
    $exe = Join-Path $projectRoot 'target\release\netgate.exe'
    if (Test-Path $exe) {
        $mb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
        Write-Host "[ok] 构建完成：$exe ($mb MB)" -ForegroundColor Green
    }
}
else {
    Write-Host "[fail] cargo 退出码 $code" -ForegroundColor Red
}

$global:LASTEXITCODE = $code
