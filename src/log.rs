//! 操作日志：内存里一份给界面用，磁盘上一份 JSONL 供事后排查。
//!
//! 位置：`%APPDATA%\NetGate\logs\YYYY-MM-DD.log`

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::timeutil;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    pub ms: i64,
    pub level: LogLevel,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub ok: bool,
}

pub struct Logger {
    dir: PathBuf,
    sink: Mutex<Option<(String, File)>>,
}

impl Logger {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            sink: Mutex::new(None),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn append(&self, entry: &LogEntry) -> Result<(), String> {
        let line = serde_json::to_string(entry).map_err(|err| err.to_string())?;
        let file_name = timeutil::log_file_name();

        let mut guard = self
            .sink
            .lock()
            .map_err(|_| "日志写入锁已损坏".to_string())?;
        let need_open = match guard.as_ref() {
            Some((name, _)) => name != &file_name,
            None => true,
        };
        if need_open {
            let path = self.dir.join(&file_name);
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|err| format!("打开日志文件失败：{err}"))?;
            *guard = Some((file_name, file));
        }
        if let Some((_, file)) = guard.as_mut() {
            writeln!(file, "{line}").map_err(|err| format!("写入日志失败：{err}"))?;
        }
        Ok(())
    }

    /// 读取当天日志的最后 `limit` 条，用于启动时回填界面。
    pub fn tail(&self, limit: usize) -> Vec<LogEntry> {
        let path = self.dir.join(timeutil::log_file_name());
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut entries: Vec<LogEntry> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<LogEntry>(line).ok())
            .collect();
        if entries.len() > limit {
            entries.drain(0..entries.len() - limit);
        }
        entries
    }
}
