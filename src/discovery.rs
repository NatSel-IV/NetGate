//! 应用发现：注册表卸载项 + 开始菜单快捷方式 + 正在运行的进程。
//!
//! 三路来源合并去重，尽量覆盖「已安装 / 绿色版 / 手动启动」三类程序。
//! 只保留磁盘上真实存在、且以 `.exe` 结尾的路径。

use std::collections::HashSet;

use serde::Deserialize;

use crate::model::{base_name, norm_path, Source};
use crate::ps;

#[derive(Clone, Debug)]
pub struct Candidate {
    pub name: String,
    pub path: String,
    pub publisher: Option<String>,
    pub source: Source,
    pub running: bool,
    pub install: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawApp {
    name: Option<String>,
    path: Option<String>,
    publisher: Option<String>,
    source: Option<String>,
    running: Option<bool>,
    install: Option<String>,
}

pub fn scan_apps() -> Result<Vec<Candidate>, String> {
    let raw = ps::run_ps("scan_apps.ps1", &[])?;
    let text = raw.trim();
    if text.is_empty() || text == "[]" {
        return Ok(Vec::new());
    }

    let items: Vec<RawApp> = match serde_json::from_str::<Vec<RawApp>>(text) {
        Ok(items) => items,
        Err(_) => match serde_json::from_str::<RawApp>(text) {
            Ok(single) => vec![single],
            Err(err) => {
                return Err(format!(
                    "解析应用列表失败：{err}（原始输出前 160 字符：{}）",
                    text.chars().take(160).collect::<String>()
                ))
            }
        },
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Candidate> = Vec::with_capacity(items.len());

    for item in items {
        let Some(path) = item.path.filter(|p| !p.trim().is_empty()) else {
            continue;
        };
        let lower = path.to_ascii_lowercase();
        if !lower.ends_with(".exe") {
            continue;
        }
        if !std::path::Path::new(&path).is_file() {
            // 卸载项里的 DisplayIcon 常常指向已经不存在的文件
            continue;
        }
        let key = norm_path(&path);
        if !seen.insert(key) {
            continue;
        }

        let name = item
            .name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                let base = base_name(&path);
                base.strip_suffix(".exe")
                    .or_else(|| base.strip_suffix(".EXE"))
                    .unwrap_or(base)
                    .to_string()
            });

        let publisher = item
            .publisher
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());

        let source = match item.source.as_deref() {
            Some("startmenu") => Source::StartMenu,
            Some("process") => Source::Process,
            _ => Source::Registry,
        };

        out.push(Candidate {
            name,
            path,
            publisher,
            source,
            install: item.install,
            running: item.running.unwrap_or(false),
        });
    }

    out.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(out)
}
