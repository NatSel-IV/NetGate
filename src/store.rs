//! 持久化：`%APPDATA%\NetGate\state.json`。
//!
//! 保存三样东西：每个应用的期望网络状态、界面设置、窗口尺寸。
//! 写入采用「临时文件 + 原子替换」，避免断电 / 崩溃把配置写坏。

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::Desired;
use crate::theme::ThemeMode;
use crate::timeutil;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 涉及系统组件时二次确认（默认开）。关键进程不受此开关影响，始终强制确认。
    pub confirm_system: bool,
    /// 刷新时自动修复「期望阻断但规则未生效」的条目（需要管理员权限）。
    pub auto_repair: bool,
    /// 列表里是否显示系统组件与关键进程。
    pub show_system: bool,
    pub window_size: [f32; 2],
    pub theme: ThemeMode,
    pub english: bool,
    pub accent: [u8; 3],
    pub tray: bool,
    pub monitor: bool,
    pub repo: String,
    pub auto_update: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            confirm_system: true,
            auto_repair: false,
            show_system: true,
            window_size: [1240.0, 800.0],
            theme: ThemeMode::Light,
            english: false,
            accent: [0, 89, 190],
            tray: true,
            monitor: true,
            repo: option_env!("NETGATE_REPO").unwrap_or_default().into(),
            auto_update: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Persist {
    pub version: u32,
    pub desired: BTreeMap<String, Desired>,
    pub settings: Settings,
    pub controls: crate::hotkeys::Profiles,
}

impl Default for Persist {
    fn default() -> Self {
        Self {
            version: 1,
            desired: BTreeMap::new(),
            settings: Settings::default(),
            controls: Default::default(),
        }
    }
}

pub struct Store {
    pub dir: PathBuf,
    pub path: PathBuf,
    pub data: Persist,
    /// 加载失败的原因（例如 JSON 损坏），用于在界面上提示。
    pub load_error: Option<String>,
}

impl Store {
    /// `%APPDATA%\NetGate`
    pub fn app_dir() -> PathBuf {
        match std::env::var("APPDATA") {
            Ok(base) if !base.trim().is_empty() => PathBuf::from(base).join("NetGate"),
            _ => std::env::temp_dir().join("NetGate"),
        }
    }

    pub fn load() -> Self {
        let dir = Self::app_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("state.json");

        let mut load_error = None;
        let data = match std::fs::read_to_string(&path) {
            Ok(text) => match parse_persist(&text) {
                Ok(data) => data,
                Err(err) => {
                    load_error = Some(format!("状态文件解析失败，已回退为默认配置：{err}"));
                    Persist::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Persist::default(),
            Err(e) => {
                load_error = Some(format!("读取配置失败：{e}"));
                Persist::default()
            }
        };

        Self {
            dir,
            path,
            data,
            load_error,
        }
    }

    pub fn save(&self) -> Result<(), String> {
        if self.load_error.is_some() {
            return Err(
                "原配置读取失败，已暂停写入以保护原文件。请检查 state.json 后重启。".into(),
            );
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let json = serde_json::to_string_pretty(&self.data)
            .map_err(|err| format!("序列化状态失败：{err}"))?;
        let tmp = self
            .path
            .with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::write(&tmp, json).map_err(|err| format!("写入状态文件失败：{err}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|err| format!("替换状态文件失败：{err}"))
    }

    pub fn want_block(&self, id: &str) -> bool {
        self.data.desired.get(id).map(|d| d.block).unwrap_or(false)
    }

    pub fn blocked_count(&self) -> usize {
        self.data.desired.values().filter(|d| d.block).count()
    }

    /// 记录期望状态。`block == false` 表示移除记录（回到系统默认放行）。
    pub fn set_desired(&mut self, id: &str, path: &str, name: &str, block: bool) {
        if block {
            self.data.desired.insert(
                id.to_string(),
                Desired {
                    path: path.to_string(),
                    name: name.to_string(),
                    block: true,
                    updated_ms: timeutil::now_ms(),
                },
            );
        } else {
            self.data.desired.remove(id);
        }
    }
}

/// 容忍被外部工具写入的 UTF-8 BOM —— 否则整份配置会被当成损坏而回退默认值。
fn parse_persist(raw: &str) -> Result<Persist, serde_json::Error> {
    serde_json::from_str(raw.trim_start_matches('\u{feff}'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desired_is_recorded_and_removed() {
        let mut store = Store {
            dir: std::env::temp_dir(),
            path: std::env::temp_dir().join("netgate-test-state.json"),
            data: Persist::default(),
            load_error: None,
        };
        assert!(!store.want_block("abc"));
        store.set_desired("abc", "C:\\a.exe", "A", true);
        assert!(store.want_block("abc"));
        assert_eq!(store.blocked_count(), 1);
        store.set_desired("abc", "C:\\a.exe", "A", false);
        assert!(!store.want_block("abc"));
        assert_eq!(store.blocked_count(), 0);
    }

    #[test]
    fn upgrade_from_04_and_round_trip_preferences() {
        let mut p = parse_persist(r#"{"version":1,"controls":{"demo":{"rate":[1,65536],"keys":["Ctrl+G",""]}},"settings":{"theme":"Light"}}"#).unwrap();
        assert_eq!(p.controls["demo"].seconds, 0);
        assert!(!p.settings.auto_update);
        assert!(p.settings.tray && p.settings.monitor);
        p.settings.english = true;
        p.settings.accent = [21, 154, 63];
        p.controls.get_mut("demo").unwrap().seconds = 90;
        let copy = parse_persist(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(copy.settings.accent, [21, 154, 63]);
        assert!(copy.settings.english);
        assert_eq!(copy.controls["demo"].seconds, 90);
        assert_eq!(copy.controls["demo"].rate, [1, 65536]);
        assert_eq!(copy.controls["demo"].keys, ["Ctrl+G", ""]);
    }
    #[test]
    fn settings_defaults_are_safe() {
        let s = Settings::default();
        assert!(s.confirm_system);
        assert!(!s.auto_repair);
        assert!(s.show_system);
    }

    #[test]
    fn state_file_with_bom_still_loads() {
        let json = r#"{"version":1,"desired":{},"settings":{"theme":"Light"}}"#;
        let with_bom = format!("\u{feff}{json}");
        let parsed = parse_persist(&with_bom).expect("BOM 不应导致解析失败");
        assert_eq!(parsed.settings.theme, crate::theme::ThemeMode::Light);
        // 缺少字段时用默认值补齐
        assert!(parsed.settings.confirm_system);
    }

    #[test]
    fn parse_error_preserves_original_file() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("netgate-error-{}.json", std::process::id()));
        std::fs::write(&path, "bad json").unwrap();
        let store = Store {
            dir,
            path,
            data: Persist::default(),
            load_error: Some("bad json".into()),
        };
        assert!(store.save().is_err());
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "bad json");
        std::fs::remove_file(&store.path).unwrap();
    }
}
