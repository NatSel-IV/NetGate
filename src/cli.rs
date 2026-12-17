//! 命令行模式：无界面地查看状态 / 列表 / 规则，便于脚本化与自动化验证。
//!
//! 用法：
//!   netgate                         启动图形界面
//!   netgate --status                打印权限、防火墙服务、网络配置档
//!   netgate --list-rules            打印所有 NetGate 规则
//!   netgate --scan                  打印扫描到的应用（JSON 行）
//!   netgate --block <程序路径>      为指定程序创建出站阻断规则
//!   netgate --allow <程序路径>      删除该程序的阻断规则
//!   netgate --self-test             自检（环境、脚本、分级、持久化）

use crate::discovery;
use crate::firewall;
use crate::model::{base_name, classify, critical_warning, rule_name_for, stable_id, Tier};
use crate::store::Store;

pub fn run(args: &[String]) -> i32 {
    #[cfg(windows)]
    enable_utf8_console();

    match args.first().map(|s| s.as_str()).unwrap_or("") {
        "--help" | "-h" | "help" => {
            help();
            0
        }
        "--status" => cmd_status(),
        "--list-rules" => cmd_rules(),
        "--scan" => cmd_scan(),
        "--block" => cmd_set(
            args.get(1).map(|s| s.as_str()).unwrap_or(""),
            true,
            force(args),
        ),
        "--allow" => cmd_set(
            args.get(1).map(|s| s.as_str()).unwrap_or(""),
            false,
            force(args),
        ),
        "--self-test" => cmd_self_test(),
        "--fix-firewall" => cmd_fix_firewall(),
        other => {
            eprintln!("未知参数：{other}\n");
            help();
            2
        }
    }
}

#[cfg(windows)]
fn enable_utf8_console() {
    extern "system" {
        fn SetConsoleOutputCP(code_page: u32) -> i32;
    }
    unsafe {
        SetConsoleOutputCP(65001);
    }
}

fn help() {
    println!(
        "NetGate — 本机应用网络访问控制\n\
         \n\
         用法：\n\
         \x20 netgate-cli --status               查看权限 / 防火墙 / 网络状态\n\
         \x20 netgate-cli --list-rules           列出 NetGate 创建的规则\n\
         \x20 netgate-cli --scan                 扫描本机应用\n\
         \x20 netgate-cli --block <程序路径> [--force]   阻断指定程序的出站网络\n\
         \x20 netgate-cli --allow <程序路径> [--force]   恢复指定程序的出站网络\n\
         \x20 netgate-cli --self-test            自检\n\
         \x20 netgate-cli --fix-firewall         开启当前活动网络配置档的 Windows 防火墙\n\
         \n\
         \x20 图形界面请直接双击 NetGate.exe。\n\
         系统关键进程需要额外的 --force 才能操作（会先打印后果说明）。\n\
         注意：修改防火墙规则需要管理员权限。"
    );
}

fn force(args: &[String]) -> bool {
    args.iter().any(|a| a == "--force" || a == "-f")
}

fn cmd_status() -> i32 {
    match firewall::status() {
        Ok(status) => {
            println!(
                "权限            : {}",
                if status.elevated {
                    "管理员"
                } else {
                    "普通用户"
                }
            );
            println!("防火墙服务      : {}", status.firewall_service);
            println!(
                "NetSecurity 模块: {}",
                if status.has_net_security {
                    "可用"
                } else {
                    "缺失"
                }
            );
            println!("PowerShell      : {}", status.ps_version);
            let profiles = status
                .profiles
                .iter()
                .map(|(name, on)| format!("{name}={}", if *on { "开" } else { "关" }))
                .collect::<Vec<_>>()
                .join(" ");
            println!("配置档          : {profiles}");
            for (name, iface, category) in &status.connections {
                println!("网络连接        : {name} / {iface} / {category}");
            }
            let disabled = status.disabled_active_profiles();
            if !disabled.is_empty() {
                let names = disabled
                    .iter()
                    .map(|n| firewall::profile_display(n))
                    .collect::<Vec<_>>()
                    .join("、");
                println!();
                println!("警告            : 当前网络（{names}）的 Windows 防火墙已关闭！");
                println!(
                    "                  NetGate 写入的阻断规则不会生效（系统不会做任何过滤）。"
                );
                println!("                  解决：在管理员终端运行 netgate-cli --fix-firewall");
                println!("                        或到「Windows 安全中心 → 防火墙和网络保护」里打开当前网络的防火墙。");
            }
            if !status.elevated {
                println!("\n提示：当前为普通权限，可读取状态但无法修改防火墙规则。");
            }
            0
        }
        Err(err) => {
            eprintln!("读取状态失败：{err}");
            1
        }
    }
}

/// 开启当前活动网络配置档的 Windows 防火墙。
///
/// 只有「规则写成功、但当前配置档防火墙本身是关的」导致阻断不生效时才需要它。
fn cmd_fix_firewall() -> i32 {
    let status = match firewall::status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("读取状态失败：{err}");
            return 1;
        }
    };
    let disabled = status.disabled_active_profiles();
    if disabled.is_empty() {
        if status.connections.is_empty() {
            println!("当前没有活动的网络连接，无需处理。");
        } else {
            println!("当前活动网络的防火墙配置档均已开启，无需处理。");
        }
        return 0;
    }

    let names: Vec<String> = disabled.iter().map(|s| s.to_string()).collect();
    let shown = disabled
        .iter()
        .map(|n| firewall::profile_display(n))
        .collect::<Vec<_>>()
        .join("、");
    println!("将开启以下配置档的 Windows 防火墙：{shown}");
    println!("（开启后 Windows 会同时启用入站过滤，可能影响局域网共享 / 被其它设备发现）");
    match firewall::enable_profiles(&names) {
        Ok(()) => {
            println!("已确认开启所选防火墙配置档。");
            0
        }
        Err(err) => {
            eprintln!("开启失败：{err}");
            1
        }
    }
}

fn cmd_rules() -> i32 {
    match firewall::query_rules() {
        Ok(rules) => {
            if rules.is_empty() {
                println!("没有 NetGate 规则。");
                return 0;
            }
            for rule in rules {
                println!(
                    "{}  动作={}  启用={}  {}",
                    rule.name,
                    if rule.block { "Block" } else { "Allow" },
                    if rule.enabled { "是" } else { "否" },
                    rule.program
                );
            }
            0
        }
        Err(err) => {
            eprintln!("读取规则失败：{err}");
            1
        }
    }
}

fn cmd_scan() -> i32 {
    match discovery::scan_apps() {
        Ok(list) => {
            println!("扫描到 {} 个程序：", list.len());
            for candidate in list {
                println!(
                    "{}  [{}]{}  {}",
                    candidate.name,
                    candidate.source.label(),
                    if candidate.running { " 运行中" } else { "" },
                    candidate.path
                );
            }
            0
        }
        Err(err) => {
            eprintln!("扫描失败：{err}");
            1
        }
    }
}

fn cmd_set(path: &str, block: bool, force: bool) -> i32 {
    let path = path.trim();
    if path.is_empty() {
        eprintln!(
            "用法：netgate {} <程序路径> [--force]",
            if block { "--block" } else { "--allow" }
        );
        return 2;
    }
    if block && !std::path::Path::new(path).is_file() {
        eprintln!("文件不存在：{path}");
        return 2;
    }

    let Ok(absolute) = std::path::absolute(path) else {
        eprintln!("路径无效：{path}");
        return 2;
    };
    let path = absolute.to_string_lossy();
    let path = path.trim_start_matches(r"\\?\");
    let id = stable_id(path);
    let tier = classify(path, None, "");
    if tier.requires_ack() {
        if !force {
            eprintln!("需要确认：{} 属于系统关键进程。", base_name(path));
            eprintln!("{}", critical_warning(path));
            eprintln!();
            eprintln!("确认要操作请追加 --force 参数（等价于在界面里勾选「我已了解风险」）。");
            return 3;
        }
        eprintln!("注意：{} 是关键进程，已按 --force 继续。", base_name(path));
        eprintln!("{}", critical_warning(path));
        eprintln!();
    }

    let name = base_name(path);
    match firewall::set_block(&id, path, name, block) {
        Ok(()) => {
            let mut store = Store::load();
            store.set_desired(&id, path, name, block);
            if let Err(err) = store.save() {
                eprintln!("规则已修改，配置保存失败：{err}");
                return 1;
            }
            println!(
                "{}：{}（规则 {}）",
                if block {
                    "阻断规则已启用"
                } else {
                    "已解除 NetGate 限制"
                },
                path,
                rule_name_for(&id)
            );
            0
        }
        Err(err) => {
            eprintln!("操作失败：{err}");
            1
        }
    }
}

fn cmd_self_test() -> i32 {
    let mut checks: Vec<(bool, String, String)> = Vec::new();

    match firewall::status() {
        Ok(status) => checks.push((
            true,
            "系统状态".into(),
            format!(
                "PowerShell {}，防火墙服务 {}，{}",
                status.ps_version,
                status.firewall_service,
                if status.elevated {
                    "管理员权限"
                } else {
                    "普通权限"
                }
            ),
        )),
        Err(err) => checks.push((false, "系统状态".into(), err)),
    }

    match firewall::query_rules() {
        Ok(rules) => checks.push((
            true,
            "规则读取".into(),
            format!("{} 条 NetGate 规则", rules.len()),
        )),
        Err(err) => checks.push((false, "规则读取".into(), err)),
    }

    match discovery::scan_apps() {
        Ok(list) => {
            let running = list.iter().filter(|c| c.running).count();
            checks.push((
                !list.is_empty(),
                "应用扫描".into(),
                format!("{} 个程序，其中 {} 个运行中", list.len(), running),
            ));
        }
        Err(err) => checks.push((false, "应用扫描".into(), err)),
    }

    let tier_ok = classify("C:\\Windows\\System32\\svchost.exe", None, "") == Tier::Critical
        && classify("C:\\Windows\\System32\\notepad.exe", None, "") == Tier::System
        && classify("C:\\Program Files\\Foo\\foo.exe", None, "") == Tier::Normal;
    checks.push((
        tier_ok,
        "风险分级".into(),
        "svchost→关键进程，Windows 目录→系统组件，普通目录→可操作".into(),
    ));

    let stable = stable_id("C:\\Apps\\Foo.exe") == stable_id("\"c:/apps/FOO.EXE\"");
    checks.push((
        stable,
        "稳定 ID".into(),
        "大小写 / 引号 / 分隔符不影响 ID".into(),
    ));

    let temp = std::env::temp_dir().join("netgate-selftest");
    let _ = std::fs::create_dir_all(&temp);
    let mut probe = Store {
        dir: temp.clone(),
        path: temp.join("state.json"),
        data: Default::default(),
        load_error: None,
    };
    probe.set_desired("deadbeefdeadbeef", "C:\\probe.exe", "probe", true);
    let save_ok = probe.save().is_ok();
    let persisted = std::fs::read_to_string(&probe.path)
        .map(|text| text.contains("deadbeefdeadbeef"))
        .unwrap_or(false);
    checks.push((
        save_ok && persisted,
        "状态持久化".into(),
        format!("{}", probe.path.display()),
    ));

    let mut failed = 0usize;
    for (ok, name, detail) in &checks {
        println!(
            "{:<6} {:<8} {}",
            if *ok { "[PASS]" } else { "[FAIL]" },
            name,
            detail
        );
        if !ok {
            failed += 1;
        }
    }

    println!();
    println!(
        "状态文件：{}",
        Store::app_dir().join("state.json").display()
    );
    println!("日志目录：{}", Store::app_dir().join("logs").display());
    if failed == 0 {
        println!("自检通过：{} 项检查全部正常。", checks.len());
        0
    } else {
        println!("自检失败：{} / {} 项异常。", failed, checks.len());
        1
    }
}
