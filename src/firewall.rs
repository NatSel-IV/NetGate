//! 防火墙后端：查询 / 新增 / 删除「按程序」的出站阻断规则。
//!
//! 设计要点：
//! * 规则名固定为 `NetGate::<16 位哈希>`，可精确回收，不会误删用户自己的规则；
//! * 每次「阻断」都是幂等操作（原位更新已有规则），避免重复规则互相覆盖；
//! * 删除只按我们自己命名的规则删，删除前不触碰其它规则；
//! * 所有失败都向上抛出可读原因（最常见的是「需要管理员权限」）。

use serde::Deserialize;

use crate::model::{RuleInfo, RULE_GROUP, RULE_PREFIX};
use crate::ps;

#[derive(Clone, Debug, Default)]
pub struct Status {
    pub elevated: bool,
    pub firewall_service: String,
    pub ps_version: String,
    pub has_net_security: bool,
    pub profiles: Vec<(String, bool)>,
    pub connections: Vec<(String, String, String)>,
}

/// 网络连接类别（`NetworkCategory`）→ Windows 防火墙配置档名。
pub fn profile_name_for_category(category: &str) -> Option<&'static str> {
    match category {
        "DomainAuthenticated" | "Domain" => Some("Domain"),
        "Private" => Some("Private"),
        "Public" => Some("Public"),
        _ => None,
    }
}

/// 配置档的中文显示名。
pub fn profile_display(name: &str) -> &'static str {
    match name {
        "Public" => t!("公用网络", "Public"),
        "Private" => t!("专用网络", "Private"),
        "Domain" => t!("域网络", "Domain"),
        _ => t!("当前网络", "Current network"),
    }
}

impl Status {
    /// 当前活动连接对应的防火墙配置档（去重）。
    pub fn active_profiles(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (_, _, category) in &self.connections {
            if let Some(name) = profile_name_for_category(category) {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    }

    /// 当前活动的、但 Windows 防火墙处于**关闭**状态的配置档。
    ///
    /// 非空意味着：即使规则已经写进系统，Windows 也不会执行任何过滤，
    /// 阻断不会生效。这是「显示已阻断但应用照样联网」的根因。
    pub fn disabled_active_profiles(&self) -> Vec<&'static str> {
        self.active_profiles()
            .into_iter()
            .filter(|name| {
                self.profiles
                    .iter()
                    .any(|(profile, enabled)| profile.eq_ignore_ascii_case(name) && !*enabled)
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct RawStatus {
    elevated: Option<bool>,
    #[serde(rename = "firewallService")]
    firewall_service: Option<String>,
    #[serde(rename = "psVersion")]
    ps_version: Option<String>,
    #[serde(rename = "hasNetSecurity")]
    has_net_security: Option<bool>,
    profiles: Option<Vec<RawProfile>>,
    connections: Option<Vec<RawConnection>>,
}

#[derive(Deserialize)]
struct RawProfile {
    name: Option<String>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct RawConnection {
    name: Option<String>,
    iface: Option<String>,
    category: Option<String>,
}

#[derive(Deserialize)]
struct RawRule {
    name: Option<String>,
    program: Option<String>,
    enabled: Option<bool>,
    block: Option<bool>,
}

fn preview(text: &str) -> String {
    let text = text.trim();
    if text.chars().count() > 160 {
        format!("{}…", text.chars().take(160).collect::<String>())
    } else {
        text.to_string()
    }
}

/// 读取权限状态、防火墙服务状态、网络配置档与当前连接。
pub fn status() -> Result<Status, String> {
    let raw = ps::run_ps("status.ps1", &[])?;
    let parsed: RawStatus = serde_json::from_str(raw.trim()).map_err(|err| {
        tf!(
            "解析系统状态失败：{err}（原始输出：{}）",
            "Cannot read system status: {err} (output: {})",
            preview(&raw)
        )
    })?;

    Ok(Status {
        elevated: parsed.elevated.unwrap_or(false),
        firewall_service: parsed.firewall_service.unwrap_or_else(|| "Unknown".into()),
        ps_version: parsed.ps_version.unwrap_or_default(),
        has_net_security: parsed.has_net_security.unwrap_or(true),
        profiles: parsed
            .profiles
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                (
                    p.name.unwrap_or_else(|| "?".into()),
                    p.enabled.unwrap_or(false),
                )
            })
            .collect(),
        connections: parsed
            .connections
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                (
                    c.name.unwrap_or_default(),
                    c.iface.unwrap_or_default(),
                    c.category.unwrap_or_default(),
                )
            })
            .collect(),
    })
}

/// 列出所有 `NetGate::` 规则。
pub fn query_rules() -> Result<Vec<RuleInfo>, String> {
    let raw = ps::run_ps("fw_query.ps1", &[])?;
    let text = raw.trim();
    if text.is_empty() {
        return Err(t!("防火墙规则查询没有返回结果", "No firewall rules returned").into());
    }

    let items: Vec<RawRule> = match serde_json::from_str::<Vec<RawRule>>(text) {
        Ok(items) => items,
        // 只有一条规则时某些 PowerShell 版本会直接输出对象而不是数组
        Err(_) => match serde_json::from_str::<RawRule>(text) {
            Ok(single) => vec![single],
            Err(err) => {
                return Err(tf!(
                    "解析防火墙规则失败：{err}（原始输出：{}）",
                    "Cannot read firewall rules: {err} (output: {})",
                    preview(text)
                ))
            }
        },
    };

    for item in &items {
        let path = item.program.as_deref().unwrap_or_default();
        let expected = crate::model::rule_name_for(&crate::model::stable_id(path));
        if path.is_empty() || item.name.as_deref() != Some(expected.as_str()) {
            return Err(tf!(
                "NetGate 规则名称与程序路径不符，请核对：{path}",
                "Check rule name and path: {path}"
            ));
        }
    }
    Ok(items
        .into_iter()
        .filter_map(|item| {
            let name = item.name?;
            if !name.starts_with(RULE_PREFIX) {
                return None;
            }
            Some(RuleInfo {
                name,
                program: item.program.unwrap_or_default(),
                enabled: item.enabled.unwrap_or(false),
                block: item.block.unwrap_or(false),
            })
        })
        .collect())
}

/// 幂等地把某个程序设为「阻断」或「放行」。
///
/// `block == false` 时只删除 NetGate 自己的规则，回到系统默认策略。
pub fn set_block(id: &str, path: &str, name: &str, block: bool) -> Result<(), String> {
    if id != crate::model::stable_id(path)
        || !std::path::Path::new(path).is_absolute()
        || !path.to_ascii_lowercase().ends_with(".exe")
    {
        return Err(t!(
            "应用路径与规则 ID 不匹配，或不是 EXE 绝对路径",
            "Invalid executable path or mismatched rule ID"
        )
        .into());
    }
    let rule = crate::model::rule_name_for(id);
    let description = format!("{RULE_GROUP} 托管规则｜{name}｜{path}");
    let state = if block { "block" } else { "allow" };

    let args = vec![
        rule.clone(),
        path.to_string(),
        state.to_string(),
        description,
    ];
    let raw = ps::run_ps("fw_set.ps1", &args)?;
    let text = raw.trim();

    if text.starts_with("OK") {
        return Ok(());
    }
    if let Some(rest) = text.strip_prefix("ERR:") {
        let reason = rest.trim();
        return Err(explain(reason));
    }
    Err(tf!(
        "防火墙脚本返回了未知结果：{}",
        "Unexpected firewall response: {}",
        preview(text)
    ))
}

/// 打开指定配置档的 Windows 防火墙（需要管理员权限）。
///
/// 只应在用户确认后调用：开启防火墙会同时启用系统的入站过滤。
pub fn enable_profiles(profiles: &[String]) -> Result<(), String> {
    if profiles.is_empty()
        || profiles
            .iter()
            .any(|n| !matches!(n.as_str(), "Public" | "Domain" | "Private"))
    {
        return Err(t!(
            "请选择有效的防火墙配置档",
            "Select a valid firewall profile"
        )
        .into());
    }
    let list = profiles.join(",");
    let raw = ps::run_ps("fw_enable_profiles.ps1", &[list])?;
    let text = raw.trim();
    if text.starts_with("OK") {
        return Ok(());
    }
    if let Some(rest) = text.strip_prefix("ERR:") {
        return Err(explain(rest.trim()));
    }
    Err(tf!(
        "设置防火墙配置档返回了未知结果：{}",
        "Unexpected profile response: {}",
        preview(text)
    ))
}

/// 把系统错误翻译成用户能照着做的提示。
fn explain(reason: &str) -> String {
    let lower = reason.to_lowercase();
    let needs_admin = lower.contains("access is denied")
        || lower.contains("拒绝访问")
        || lower.contains("0x80070005")
        || lower.contains("requires elevation")
        || lower.contains("权限");

    if needs_admin {
        tf!(
            "{reason}\n（提示：修改防火墙规则需要管理员权限，请点击右上角「以管理员身份重启」）",
            "{reason}\nRun as administrator to change firewall rules."
        )
    } else if lower.contains("no_netsecurity") || lower.contains("netsecurity") {
        tf!("{reason}\n（提示：当前系统缺少 NetSecurity 模块，需要 Windows 8 / Server 2012 及以上）","{reason}\nWindows NetSecurity module missing.")
    } else {
        reason.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_with(profiles: &[(&str, bool)], categories: &[&str]) -> Status {
        Status {
            elevated: true,
            firewall_service: "Running".into(),
            ps_version: String::new(),
            has_net_security: true,
            profiles: profiles
                .iter()
                .map(|(name, enabled)| (name.to_string(), *enabled))
                .collect(),
            connections: categories
                .iter()
                .map(|c| ("net".to_string(), "eth".to_string(), c.to_string()))
                .collect(),
        }
    }

    #[test]
    fn active_public_profile_is_detected() {
        let s = status_with(
            &[("Domain", true), ("Private", false), ("Public", false)],
            &["Public"],
        );
        assert_eq!(s.active_profiles(), vec!["Public"]);
        assert_eq!(s.disabled_active_profiles(), vec!["Public"]);
    }

    #[test]
    fn enabled_profile_is_not_reported_as_disabled() {
        let s = status_with(
            &[("Domain", true), ("Private", true), ("Public", true)],
            &["Public", "Private"],
        );
        assert!(s.disabled_active_profiles().is_empty());
    }

    #[test]
    fn no_connection_means_nothing_to_warn_about() {
        let s = status_with(
            &[("Domain", true), ("Private", false), ("Public", false)],
            &[],
        );
        assert!(s.active_profiles().is_empty());
        assert!(s.disabled_active_profiles().is_empty());
    }

    #[test]
    fn domain_profile_maps_from_authenticated_category() {
        let s = status_with(
            &[("Domain", true), ("Private", false), ("Public", false)],
            &["DomainAuthenticated"],
        );
        assert_eq!(s.active_profiles(), vec!["Domain"]);
        assert!(s.disabled_active_profiles().is_empty());
    }
}
