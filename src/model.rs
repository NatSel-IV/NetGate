//! 领域模型：应用条目、网络状态、风险分级、路径规范化与稳定 ID。

use serde::{Deserialize, Serialize};

/// 所有由本程序创建的防火墙规则都以该前缀命名，便于识别与清理。
pub const RULE_PREFIX: &str = "NetGate::";
/// 规则分组名（在 wf.msc 里会归到同一组）。
pub const RULE_GROUP: &str = "NetGate";

/// 一个应用的网络访问状态。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetState {
    /// 未创建阻断规则（按系统默认策略放行）。
    Allowed,
    /// NetGate 已启用阻断规则，实际拦截取决于当前网络防火墙和系统策略。
    Blocked,
    /// 期望阻断，但规则不存在 / 被禁用（配置漂移）。
    Drift,
    /// 规则读取失败，无法判断。
    Unknown,
}

impl NetState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => t!("默认策略", "Default"),
            Self::Blocked => t!("阻断规则", "Blocked"),
            Self::Drift => t!("未生效", "Inactive"),
            Self::Unknown => t!("未知", "Unknown"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Allowed => t!(
                "NetGate 未设置阻断，仍受其他系统策略影响",
                "No NetGate block. Other system policies may apply."
            ),
            Self::Blocked => t!(
                "NetGate 已启用阻断规则，实际拦截取决于当前网络防火墙和系统策略",
                "Active rule. Effect depends on Windows Firewall and system policies."
            ),
            Self::Drift => t!(
                "记录了阻断意图，但系统里没有对应的生效规则，可点击「重新应用」修复",
                "Block requested but no active rule found."
            ),
            Self::Unknown => t!(
                "无法读取防火墙规则，状态未知",
                "Could not read firewall rules."
            ),
        }
    }
}

/// 规则在系统里的实际落地情况。用于逐条回答「规则到底有没有生效」。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleStatus {
    /// 没有规则，也不需要有。
    NotManaged,
    /// 规则存在、动作是阻断、且已启用。
    Active,
    /// 规则存在但被禁用。
    Disabled,
    /// 期望有规则，但系统里查不到。
    Missing,
    /// 规则读取失败，无法确认。
    Unreadable,
}

impl RuleStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotManaged => t!("无规则", "No rule"),
            Self::Active => t!("已启用", "Enabled"),
            Self::Disabled => t!("规则已禁用", "Rule disabled"),
            Self::Missing => t!("规则缺失", "Rule missing"),
            Self::Unreadable => t!("读取失败", "Read failed"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::NotManaged => t!(
                "系统里没有本程序为该应用创建的规则",
                "No NetGate firewall rule for this app"
            ),
            Self::Active => t!(
                "出站阻断规则已存在且处于启用状态",
                "Outbound block rule enabled"
            ),
            Self::Disabled => t!(
                "规则存在，但在系统里被禁用了，实际不会拦截流量",
                "Rule disabled in Windows. Traffic may pass."
            ),
            Self::Missing => t!(
                "记录过阻断意图，但系统里找不到对应规则（可能被策略清理）",
                "The stored rule is missing from Windows"
            ),
            Self::Unreadable => t!(
                "本次没能读取防火墙规则，无法确认",
                "Unable to verify the firewall rule"
            ),
        }
    }
}

/// 风险分级：只影响「是否需要警示 / 二次确认」，不再决定「能不能操作」。
///
/// 所有分级都允许单独阻断或放行；关键进程必须显式确认后才执行。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    /// 普通应用。
    Normal,
    /// 系统组件或微软签名程序：默认二次确认（可在设置里关掉）。
    System,
    /// 系统关键进程：强制警示 + 勾选确认，不提供跳过开关。
    Critical,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "",
            Self::System => t!("系统组件", "System"),
            Self::Critical => t!("关键进程", "Critical"),
        }
    }

    /// 是否必须勾选「我已了解风险」才能继续（仅关键进程）。
    pub fn requires_ack(self) -> bool {
        matches!(self, Self::Critical)
    }

    /// 是否需要二次确认。
    pub fn needs_confirm(self, confirm_system: bool) -> bool {
        match self {
            Self::Normal => false,
            Self::System => confirm_system,
            Self::Critical => true,
        }
    }
}

/// 应用信息的来源。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Registry,
    StartMenu,
    Process,
    /// 只在系统里发现了 NetGate 规则，但没有扫描到对应程序。
    Rule,
    Saved,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::Registry => t!("已安装", "Installed"),
            Self::StartMenu => t!("快捷方式", "Shortcut"),
            Self::Process => t!("运行中", "Running"),
            Self::Rule => t!("仅规则", "Rule only"),
            Self::Saved => t!("本地记录", "Local record"),
        }
    }
}

/// 从系统读出的 NetGate 规则。
#[derive(Clone, Debug)]
pub struct RuleInfo {
    pub name: String,
    pub program: String,
    pub enabled: bool,
    pub block: bool,
}

/// 需要警示的系统关键进程清单。
///
/// 这里的条目**不是禁止操作**，而是「必须先看到后果再操作」。
const CRITICAL_EXES: &[&str] = &[
    "system",
    "registry",
    "memcompression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "audiodg.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "wudfhost.exe",
    // 自我保护：断掉自己会导致无法恢复其它应用的规则
    "netgate.exe",
];

/// 规范化程序路径：去引号、去扩展前缀、统一分隔符、转小写。
pub fn norm_path(path: &str) -> String {
    let mut s = path.trim().trim_matches('"').trim().to_string();
    for prefix in ["\\\\?\\", "\\\\.\\"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
            break;
        }
    }
    s = s.replace('/', "\\");
    while s.ends_with('\\') && s.len() > 3 {
        s.pop();
    }
    s.to_lowercase()
}

pub fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 由路径推导稳定 ID（FNV-1a 64 位）。路径不变则 ID 不变，可在多次运行间持久化。
pub fn stable_id(path: &str) -> String {
    let normalized = norm_path(path);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in normalized.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub fn rule_name_for(id: &str) -> String {
    format!("{RULE_PREFIX}{id}")
}

/// 从规则名反解 ID；名字不规范时退回按程序路径计算。
pub fn id_from_rule(rule: &RuleInfo) -> String {
    match rule.name.strip_prefix(RULE_PREFIX) {
        Some(rest) if !rest.is_empty() => rest.to_string(),
        _ => stable_id(&rule.program),
    }
}

/// 风险分级：关键进程 > Windows 目录 / 微软签名 > 普通应用。
pub fn classify(path: &str, publisher: Option<&str>, self_exe: &str) -> Tier {
    let exe = base_name(path).to_ascii_lowercase();
    if CRITICAL_EXES.iter().any(|c| *c == exe) {
        return Tier::Critical;
    }

    let normalized = norm_path(path);
    if !self_exe.is_empty() && normalized == norm_path(self_exe) {
        return Tier::Critical;
    }

    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let windir = norm_path(&windir);
    if !windir.is_empty() && normalized.starts_with(&format!("{windir}\\")) {
        return Tier::System;
    }

    if let Some(publisher) = publisher {
        if publisher.to_ascii_lowercase().contains("microsoft") {
            return Tier::System;
        }
    }

    Tier::Normal
}

/// 针对具体进程给出的后果说明。批量确认时会逐条列出，单条操作时显示在确认框里。
pub fn critical_warning(path: &str) -> &'static str {
    let exe = base_name(path).to_ascii_lowercase();
    match exe.as_str() {
        "svchost.exe" => {
            t!("承载 DNS、DHCP、网络位置感知等核心服务。阻断后整机可能完全无法上网（域名解析与网络状态都会失效），且需要管理员权限才能恢复。","Hosts DNS, DHCP and network awareness. Blocking may disconnect the entire computer. Recovery requires administrator rights.")
        }
        "lsass.exe" => {
            t!("本地安全认证子系统，负责登录与凭据校验。阻断可能影响域认证、登录与部分单点登录流程。","Handles sign-in and credential checks. Blocking may interrupt domain access or single sign-on.")
        }
        "lsaiso.exe" => t!("隔离的本地安全认证组件，阻断可能影响凭据保护与虚拟化安全功能。","Isolated authentication service. Changes may affect credentials and virtualization security."),
        "services.exe" | "wininit.exe" => {
            t!("系统服务控制管理器相关进程。阻断可能导致系统服务异常、启动过程变慢或部分功能不可用。","Service manager. Blocking may slow startup or interrupt Windows services.")
        }
        "winlogon.exe" | "csrss.exe" | "smss.exe" => {
            t!("Windows 会话与子系统核心进程。阻断可能导致系统不稳定，恢复需要重启或管理员操作。","Windows session component. Recovery may require restarting or administrator rights.")
        }
        "msmpeng.exe" | "nissrv.exe" | "mpcmdrun.exe" | "securityhealthservice.exe"
        | "securityhealthsystray.exe" | "smartscreen.exe" => {
            t!("Windows 安全中心 / Defender 组件。阻断后云保护、特征更新与安全状态上报都会失效，机器会静默失去这层防护。","Windows Security component. Blocking can interrupt security updates and cloud protection.")
        }
        "trustedinstaller.exe" | "tiworker.exe" => {
            t!("Windows 模块安装器。阻断会影响系统更新、组件安装与部分软件升级。","Windows Modules Installer. Blocking may interrupt updates and installation.")
        }
        "netgate.exe" => {
            t!("这是 NetGate 自己。阻断后本程序无法再写入或删除任何防火墙规则，等于失去恢复其它应用网络的手段。","This is NetGate itself. Blocking could interfere with managing other apps.")
        }
        "system" | "registry" | "memcompression" | "secure system" => {
            t!("系统内核相关项，本身不走常规网络栈，阻断通常无效，且可能引发难以排查的异常。","Kernel component. Blocking may be ineffective or disrupt system behavior.")
        }
        "wudfhost.exe" => t!("用户态驱动框架宿主。阻断可能影响部分外设、打印与驱动相关的联网功能。","Driver framework. Changes may disrupt peripherals and printing."),
        "fontdrvhost.exe" => t!("字体驱动宿主。阻断可能影响在线字体加载与部分应用的文字渲染。","Font driver. Changes may affect online fonts and text rendering."),
        "audiodg.exe" => t!("音频设备图形隔离进程。阻断一般无影响，但会让依赖音频的云端功能失效。","Audio isolation. Cloud audio features may stop working."),
        _ => t!("该进程被归类为系统关键组件。阻断可能影响系统功能，恢复需要管理员权限。","Critical Windows component. Changes may disrupt Windows and require administrator access to recover."),
    }
}

/// 持久化的期望状态。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Desired {
    pub path: String,
    pub name: String,
    pub block: bool,
    pub updated_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_across_case_quotes_and_separators() {
        assert_eq!(
            stable_id("C:\\Apps\\Foo.exe"),
            stable_id("\"c:/apps/FOO.EXE\"")
        );
        assert_ne!(
            stable_id("C:\\Apps\\Foo.exe"),
            stable_id("C:\\Apps\\Bar.exe")
        );
    }

    #[test]
    fn extended_prefix_and_trailing_slash_are_removed() {
        assert_eq!(norm_path("\\\\?\\C:\\Tools\\a.exe"), "c:\\tools\\a.exe");
        assert_eq!(norm_path("C:\\Tools\\"), "c:\\tools");
    }

    #[test]
    fn critical_processes_are_detected() {
        assert_eq!(
            classify("C:\\Windows\\System32\\svchost.exe", None, ""),
            Tier::Critical
        );
        assert_eq!(
            classify("C:\\Windows\\System32\\lsass.exe", None, ""),
            Tier::Critical
        );
        assert_eq!(
            classify("C:\\Program Files\\NetGate\\netgate.exe", None, ""),
            Tier::Critical
        );
    }

    #[test]
    fn windows_binaries_are_system_tier() {
        assert_eq!(
            classify("C:\\Windows\\System32\\notepad.exe", None, ""),
            Tier::System
        );
    }

    #[test]
    fn microsoft_signed_apps_need_confirmation() {
        assert_eq!(
            classify("D:\\Edge\\msedge.exe", Some("Microsoft Corporation"), ""),
            Tier::System
        );
    }

    #[test]
    fn ordinary_apps_are_normal() {
        assert_eq!(
            classify(
                "C:\\Program Files\\Foo\\foo.exe",
                Some("Foo Inc"),
                "C:\\netgate.exe"
            ),
            Tier::Normal
        );
    }

    #[test]
    fn self_exe_is_always_critical() {
        let me = "C:\\Tools\\netgate.exe";
        assert_eq!(classify(me, None, me), Tier::Critical);
    }

    #[test]
    fn every_tier_is_operable_only_critical_demands_ack() {
        // 关键进程不再是「禁止操作」，而是「必须确认」
        assert!(!Tier::Normal.needs_confirm(true));
        assert!(Tier::System.needs_confirm(true));
        assert!(!Tier::System.needs_confirm(false));
        assert!(
            Tier::Critical.needs_confirm(false),
            "关键进程即使关掉设置也必须确认"
        );
        assert!(Tier::Critical.requires_ack());
        assert!(!Tier::System.requires_ack());
    }

    #[test]
    fn critical_warnings_are_specific() {
        assert!(critical_warning("C:\\Windows\\System32\\svchost.exe").contains("DNS"));
        assert!(critical_warning("C:\\Windows\\System32\\lsass.exe").contains("认证"));
        assert!(!critical_warning("C:\\Windows\\System32\\unknown-critical.exe").is_empty());
    }

    #[test]
    fn rule_id_round_trips() {
        let id = stable_id("C:\\Apps\\Foo.exe");
        let rule = RuleInfo {
            name: rule_name_for(&id),
            program: "C:\\Apps\\Foo.exe".into(),
            enabled: true,
            block: true,
        };
        assert_eq!(id_from_rule(&rule), id);
        assert!(rule_name_for(&id).starts_with(RULE_PREFIX));
    }
}
