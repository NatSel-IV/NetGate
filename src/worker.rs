//! 后台工作线程。
//!
//! 界面线程只负责画与收事件；所有会阻塞的动作（PowerShell 往返、逐个建规则）
//! 都在这条独立线程里串行执行，避免 netsh / PS 与界面互相抢时间片造成卡顿。

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use crate::discovery::{self, Candidate};
use crate::firewall;
use crate::log::{LogEntry, LogLevel, Logger};
use crate::model::RuleInfo;
use crate::timeutil;

#[derive(Clone, Debug)]
pub struct Target {
    pub id: String,
    pub path: String,
    pub name: String,
}

pub enum Job {
    Refresh,
    SetStates {
        targets: Vec<Target>,
        block: bool,
    },
    /// 打开指定配置档的 Windows 防火墙（用户确认后才会派发）
    EnableProfiles {
        profiles: Vec<String>,
    },
}

pub enum Event {
    Busy(bool),
    ScanStarted,
    Apps(Vec<Candidate>),
    AppsFailed(String),
    Rules(Vec<RuleInfo>),
    RulesFailed(String),
    Status(firewall::Status),
    Progress {
        done: usize,
        total: usize,
        current: String,
    },
    OpResult {
        id: String,
        path: String,
        name: String,
        block: bool,
        ok: bool,
        error: Option<String>,
    },
    BatchDone {
        ok: usize,
        failed: usize,
    },
    ProfilesEnabled {
        ok: bool,
        error: Option<String>,
    },
    Log(LogEntry),
    Error(String),
}

pub fn spawn(tx: Sender<Event>, logger: Arc<Logger>) -> Sender<Job> {
    let (job_tx, job_rx): (Sender<Job>, Receiver<Job>) = channel();

    std::thread::Builder::new()
        .name("netgate-worker".into())
        .spawn(move || {
            while let Ok(job) = job_rx.recv() {
                let _ = tx.send(Event::Busy(true));
                match job {
                    Job::Refresh => refresh(&tx, &logger),
                    Job::SetStates { targets, block } => set_states(&tx, &logger, targets, block),
                    Job::EnableProfiles { profiles } => {
                        enable_profiles(&tx, &logger, profiles);
                        refresh(&tx, &logger)
                    }
                }
                let _ = tx.send(Event::Busy(false));
            }
        })
        .expect("无法启动后台工作线程");

    job_tx
}

fn log_line(
    tx: &Sender<Event>,
    logger: &Logger,
    level: LogLevel,
    action: &str,
    target: String,
    ok: bool,
    detail: &str,
) {
    let entry = LogEntry {
        ts: timeutil::now_stamp(),
        ms: timeutil::now_ms(),
        level,
        action: action.to_string(),
        target,
        detail: detail.to_string(),
        ok,
    };
    // 日志写盘失败不应该影响主流程，但要通过事件让界面知道
    if let Err(err) = logger.append(&entry) {
        let _ = tx.send(Event::Error(format!("日志写入失败：{err}")));
    }
    let _ = tx.send(Event::Log(entry));
}

fn refresh(tx: &Sender<Event>, logger: &Logger) {
    let _ = tx.send(Event::ScanStarted);

    match firewall::status() {
        Ok(status) => {
            let _ = tx.send(Event::Status(status));
        }
        Err(err) => {
            let _ = tx.send(Event::Error(format!("读取系统状态失败：{err}")));
        }
    }

    match firewall::query_rules() {
        Ok(rules) => {
            let _ = tx.send(Event::Rules(rules));
        }
        Err(err) => {
            let _ = tx.send(Event::RulesFailed(err));
        }
    }

    match discovery::scan_apps() {
        Ok(list) => {
            let count = list.len();
            let running = list.iter().filter(|c| c.running).count();
            let _ = tx.send(Event::Apps(list));
            log_line(
                tx,
                logger,
                LogLevel::Info,
                "刷新",
                "应用列表".into(),
                true,
                &format!("扫描到 {count} 个程序，其中 {running} 个正在运行"),
            );
        }
        Err(err) => {
            let _ = tx.send(Event::AppsFailed(err.clone()));
            log_line(
                tx,
                logger,
                LogLevel::Error,
                "刷新",
                "应用列表".into(),
                false,
                &err,
            );
        }
    }
}

fn set_states(tx: &Sender<Event>, logger: &Logger, targets: Vec<Target>, block: bool) {
    let total = targets.len();
    let mut ok = 0usize;
    let mut failed = 0usize;
    let action = if block {
        "阻断网络"
    } else {
        "允许联网"
    };

    for (index, target) in targets.iter().enumerate() {
        let _ = tx.send(Event::Progress {
            done: index,
            total,
            current: target.name.clone(),
        });

        let started = std::time::Instant::now();
        let result = firewall::set_block(&target.id, &target.path, &target.name, block);
        let elapsed = started.elapsed().as_millis();

        let (success, error) = match result {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };

        let detail = match &error {
            Some(err) => format!("失败：{err}"),
            None => format!("成功，耗时 {elapsed} ms"),
        };

        log_line(
            tx,
            logger,
            if success {
                LogLevel::Info
            } else {
                LogLevel::Error
            },
            action,
            format!("{}（{}）", target.name, target.path),
            success,
            &detail,
        );

        let _ = tx.send(Event::OpResult {
            id: target.id.clone(),
            path: target.path.clone(),
            name: target.name.clone(),
            block,
            ok: success,
            error,
        });

        if success {
            ok += 1;
        } else {
            failed += 1;
        }
    }

    let _ = tx.send(Event::Progress {
        done: total,
        total,
        current: String::new(),
    });
    let _ = tx.send(Event::BatchDone { ok, failed });
}

fn enable_profiles(tx: &Sender<Event>, logger: &Logger, profiles: Vec<String>) {
    let result = firewall::enable_profiles(&profiles);
    let (ok, error) = match result {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err)),
    };

    let who = profiles
        .iter()
        .map(|p| firewall::profile_display(p).to_string())
        .collect::<Vec<_>>()
        .join("、");
    let detail = match &error {
        Some(err) => format!("失败：{err}"),
        None => "已确认配置档开启".to_string(),
    };
    log_line(
        tx,
        logger,
        if ok { LogLevel::Info } else { LogLevel::Error },
        "开启防火墙",
        who,
        ok,
        &detail,
    );

    let _ = tx.send(Event::ProfilesEnabled { ok, error });
}
