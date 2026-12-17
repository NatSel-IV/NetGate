//! PowerShell 桥接层。
//!
//! 为什么要绕一层 PowerShell：Windows 防火墙的 `netsh` 输出是本地化的，
//! 解析「是否有规则」「动作是阻断还是放行」在不同语言版本上并不可靠；
//! 而 `Get-NetFirewallRule` 返回的是结构化对象，配合 `ConvertTo-Json` 就是稳定契约。
//!
//! 仅执行编译进程序的脚本。参数单独以 JSON 传递，不拼接到脚本中。

use std::process::Command;

const S_STATUS: &str = include_str!("../scripts/status.ps1");
const S_QUERY: &str = include_str!("../scripts/fw_query.ps1");
const S_SET: &str = include_str!("../scripts/fw_set.ps1");
const S_SCAN: &str = include_str!("../scripts/scan_apps.ps1");
const S_ENABLE_PROFILES: &str = include_str!("../scripts/fw_enable_profiles.ps1");

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn run_ps(script: &str, args: &[String]) -> Result<String, String> {
    let body = match script {
        "status.ps1" => S_STATUS,
        "fw_query.ps1" => S_QUERY,
        "fw_set.ps1" => S_SET,
        "scan_apps.ps1" => S_SCAN,
        "fw_enable_profiles.ps1" => S_ENABLE_PROFILES,
        _ => return Err("未知脚本".into()),
    };
    let params = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let code = format!(
        r#"
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        [string[]]$values = ConvertFrom-Json -InputObject $env:NETGATE_PARAMS
        & {{
{body}
        }} @values
    "#
    );
    let mut last_err = String::new();
    for exe in ["powershell.exe", "pwsh.exe"] {
        let mut cmd = Command::new(exe);
        cmd.env("NETGATE_PARAMS", &params).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &code,
        ]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.output() {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stdout = stdout.trim_start_matches('\u{feff}').trim();
                if output.status.success() || stdout.starts_with("ERR:") {
                    return Ok(stdout.to_owned());
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("{script} 执行失败：{}", stderr.trim()));
            }
            Err(err) => last_err = format!("无法启动 {exe}：{err}"),
        }
    }
    Err(last_err)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn invalid_operation_is_rejected_before_any_rule_access() {
        let args = [
            "NetGate::0123456789abcdef",
            r"C:\含 空格\test's,file.exe",
            "invalid",
            "测试",
        ]
        .map(str::to_owned);
        let out = run_ps("fw_set.ps1", &args).unwrap();
        assert!(out.contains("规则名或操作无效"), "{out}");
    }
}
