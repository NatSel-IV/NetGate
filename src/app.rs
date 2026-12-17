//! 主界面：应用列表、搜索筛选、开关切换、批量操作、日志与错误提示。
//!
//! 视觉约定见 `theme.rs`：所有圆角都从 `R_XS / R_SM / R_MD / R_LG` 取，胶囊取高度的一半。
//! 列表用固定行高 + 虚拟化绘制，圆角只画在行背景上，不影响行高与点击热区。

use std::collections::HashSet;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, Rect, Rounding, Stroke, Vec2};

use crate::discovery::Candidate;
use crate::firewall::{self, Status};
use crate::log::{LogEntry, LogLevel, Logger};
use crate::model::{
    base_name, classify, critical_warning, id_from_rule, norm_path, stable_id, NetState, RuleInfo,
    RuleStatus, Source, Tier,
};
use crate::processes::{self, Groups, Instance, Process};
use crate::store::Store;
use crate::theme::{self, Palette, ThemeMode, R_MD};
use crate::widgets;
use crate::{
    traffic::meter::{bytes, Monitor, Stats, Usage},
    tray::Tray,
    updates,
};
#[path = "dashboard.rs"]
mod dashboard;
use crate::{
    hotkeys::{Keys, Profile},
    traffic::Engine,
};

struct Editor {
    profile: Profile,
    enabled: bool,
    error: String,
    critical: bool,
    ack: bool,
}

use crate::worker::{Event, Job, Target};

const ROW_H: f32 = 52.;
const HEADER_H: f32 = 30.;
const C_SEL: f32 = 38.;
const C_STATE: f32 = 120.;
const C_TIER: f32 = 101.;
const C_ACT: f32 = 84.;
const COL_GAP: f32 = 8.;

/// 窗口 / 任务栏图标（64×64 原始 RGBA，避免为解码 PNG 再引一个依赖）。
const ICON_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
const ICON_SIZE: u32 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Blocked,
    Allowed,
    Running,
    Protected,
}

impl Filter {
    fn label(self) -> &'static str {
        match self {
            Self::All => t!("全部", "All"),
            Self::Blocked => t!("阻断规则", "Blocked"),
            Self::Allowed => t!("默认策略", "Default"),
            Self::Running => t!("运行中", "Running"),
            Self::Protected => t!("系统组件", "System"),
        }
    }

    const ALL: [Filter; 5] = [
        Filter::All,
        Filter::Blocked,
        Filter::Allowed,
        Filter::Running,
        Filter::Protected,
    ];
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Info,
    Ok,
    Warn,
    Err,
}

impl Kind {
    fn color(self, pal: &Palette) -> Color32 {
        match self {
            Self::Info => pal.accent,
            Self::Ok => pal.ok,
            Self::Warn => pal.warn,
            Self::Err => pal.block,
        }
    }
}

struct Toast {
    text: String,
    kind: Kind,
    expire: f64,
}

struct Banner {
    kind: Kind,
    title: String,
    detail: String,
}

pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub path: String,
    pub publisher: String,
    pub source: Source,
    pub running: bool,
    pub tier: Tier,
    pub state: NetState,
    pub rule_status: RuleStatus,
    pub rule: Option<RuleInfo>,
    pub wanted_block: bool,
    pub pending: bool,
    pub error: Option<String>,
}

#[derive(Clone)]
struct Confirm {
    process: Option<Instance>,
    ids: Vec<String>,
    block: bool,
    headline: String,
    details: Vec<String>,
    /// (进程名, 后果说明)
    critical: Vec<(String, &'static str)>,
    ack_required: bool,
    acked: bool,
}

#[derive(Clone)]
struct BatchResult {
    name: String,
    block: bool,
    ok: bool,
    detail: String,
}

struct Action {
    ids: Vec<String>,
    block: bool,
    confirmed: bool,
}

pub struct NetGateApp {
    tray: Option<Box<Tray>>,
    monitor: Option<Monitor>,
    monitor_failed: bool,
    stats: Stats,
    sampled: Instant,
    stats_open: bool,
    updates: updates::Check,
    keys: Option<Keys>,
    engine: Engine,
    samples: Option<Receiver<Vec<Process>>>,
    processes: Vec<Process>,
    groups: Groups,
    expanded: HashSet<String>,
    editor: Option<Editor>,
    cands: Vec<Candidate>,
    rules: Vec<RuleInfo>,
    entries: Vec<AppEntry>,
    apps_ok: bool,
    rules_ok: bool,
    status: Option<Status>,
    logger: Arc<Logger>,
    store: Store,
    tx: Sender<Job>,
    rx: Receiver<Event>,
    logs: Vec<LogEntry>,
    busy: bool,
    scanning: bool,
    progress: Option<(usize, usize, String)>,
    search: String,
    filter: Filter,
    selection: HashSet<String>,
    pending_action: Option<Action>,
    confirm: Option<Confirm>,
    banner: Option<Banner>,
    toasts: Vec<Toast>,
    settings_open: bool,
    now: f64,
    size_dirty: Option<Instant>,
    confirm_profiles: Vec<String>,
    logs_open: bool,
    elevation: Option<std::process::Child>,
    pal: Palette,
    batch_results: Vec<BatchResult>,
    batch_total: usize,
    show_batch: bool,
}

pub fn run() -> Result<(), String> {
    let mut store = Store::load();
    store.data.settings.theme = ThemeMode::Light;
    let size = store.data.settings.window_size;
    crate::ENGLISH.with(|v| v.set(store.data.settings.english));

    let logger = Arc::new(Logger::new(Store::app_dir().join("logs")).map_err(|err| {
        tf!(
            "无法初始化日志目录：{err}",
            "Log folder unavailable ({err})"
        )
    })?);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(size)
            .with_min_inner_size([860.0, 540.0])
            .with_title(t!(
                "NetGate · 应用网络访问控制",
                "NetGate · App network control"
            ))
            .with_icon(std::sync::Arc::new(egui::IconData {
                rgba: ICON_RGBA.to_vec(),
                width: ICON_SIZE,
                height: ICON_SIZE,
            })),
        ..Default::default()
    };

    eframe::run_native(
        "NetGate",
        options,
        Box::new(move |cc| {
            let font_ok = install_cjk_font(&cc.egui_ctx);
            theme::apply(&cc.egui_ctx, theme::tinted(store.data.settings.accent));
            let (tx, rx) = std::sync::mpsc::channel();
            let jobs = crate::worker::spawn(tx, logger.clone());
            let mut app = NetGateApp::new(store, logger, font_ok, jobs, rx);
            let keys = Keys::new(cc.egui_ctx.clone());
            if let Err(err) = keys.set(&app.store.data.controls) {
                app.set_banner(
                    Kind::Err,
                    t!("注册快捷键失败", "Hotkey registration failed"),
                    err,
                );
            }
            app.keys = Some(keys);
            app.tray = Tray::new(cc);
            let pref = &app.store.data.settings;
            if let Some(tray) = &app.tray {
                tray.configure(pref.tray, pref.english);
            }
            if pref.auto_update {
                app.updates.start(&pref.repo, &cc.egui_ctx);
            }
            app.samples = Some(processes::watch(cc.egui_ctx.clone()));
            app.refresh();
            Ok(Box::new(app) as Box<dyn eframe::App>)
        }),
    )
    .map_err(|err| tf!("图形界面初始化失败：{err}", "GUI startup failed ({err})"))
}

/// 图形界面没有控制台，启动期失败写进 `%APPDATA%\NetGate\startup-error.log`。
pub fn report_startup_error(err: &str) {
    use std::io::Write;

    let dir = Store::app_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("startup-error.log");
    let line = format!("{}  {}\n", crate::timeutil::now_stamp(), err);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

/// 加载系统中文字体。egui 自带字体不含 CJK 字形，必须替换，否则全是方块。
fn install_cjk_font(ctx: &egui::Context) -> bool {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();

    if let Ok(custom) = std::env::var("NETGATE_FONT") {
        if !custom.trim().is_empty() {
            candidates.push(std::path::PathBuf::from(custom));
        }
    }

    if let Ok(windir) = std::env::var("SystemRoot") {
        let fonts_dir = std::path::Path::new(&windir).join("Fonts");
        for name in ["msyh.ttc", "Deng.ttf", "simhei.ttf"] {
            candidates.push(fonts_dir.join(name));
        }
        if let Ok(entries) = std::fs::read_dir(&fonts_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                let is_single_font = name.ends_with(".ttf") || name.ends_with(".otf");
                let looks_cjk = name.contains("yahei")
                    || name.contains("hei")
                    || name.contains("song")
                    || name.contains("kai")
                    || name.contains("ming")
                    || name.contains("noto")
                    || name.contains("han")
                    || name.contains("msjh");
                if is_single_font && looks_cjk {
                    candidates.push(path);
                }
            }
        }
    }

    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(1, "cjk".to_owned());
            }
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.push("cjk".to_owned());
            }
            ctx.set_fonts(fonts);
            return true;
        }
    }
    false
}

impl NetGateApp {
    fn new(
        store: Store,
        logger: Arc<Logger>,
        font_ok: bool,
        job_tx: Sender<Job>,
        rx: Receiver<Event>,
    ) -> Self {
        let pal = theme::tinted(store.data.settings.accent);
        crate::ENGLISH.with(|v| v.set(store.data.settings.english));

        let mut app = Self {
            tray: None,
            monitor: None,
            monitor_failed: false,
            stats: Stats::default(),
            sampled: Instant::now(),
            stats_open: false,
            updates: Default::default(),
            keys: None,
            engine: Default::default(),
            samples: None,
            processes: Vec::new(),
            groups: Default::default(),
            expanded: Default::default(),
            editor: None,
            cands: Vec::new(),
            rules: Vec::new(),
            entries: Vec::new(),
            apps_ok: false,
            rules_ok: false,
            status: None,
            logs: logger.tail(200),
            logger,
            store,
            tx: job_tx,
            rx,
            busy: false,
            scanning: false,
            progress: None,
            search: String::new(),
            filter: Filter::All,
            selection: HashSet::new(),
            pending_action: None,
            confirm: None,
            banner: None,
            toasts: Vec::new(),
            settings_open: false,
            now: 0.0,
            size_dirty: None,
            confirm_profiles: Vec::new(),
            logs_open: false,
            elevation: None,
            pal,
            batch_results: Vec::new(),
            batch_total: 0,
            show_batch: true,
        };

        if let Some(err) = app.store.load_error.clone() {
            app.set_banner(
                Kind::Warn,
                t!("配置读取异常", "Could not load preferences"),
                err,
            );
        }
        if !font_ok {
            app.set_banner(
                Kind::Warn,
                t!("未找到可用的中文字体","No Chinese font found"),
                t!("界面文字可能显示为方块。可设置环境变量 NETGATE_FONT 指向一个 .ttf 中文字体文件后重启。","Set NETGATE_FONT to a Chinese TTF file and restart if characters are missing.")
                    .to_string(),
            );
        }
        app
    }

    fn refresh(&mut self) {
        if self.busy {
            return;
        }
        if let Err(err) = self.tx.send(Job::Refresh) {
            self.set_banner(Kind::Err, t!("刷新失败", "Refresh failed"), err.to_string());
            return;
        }
        self.busy = true;
        self.scanning = true;
    }

    fn can_edit(&self) -> bool {
        !self.busy
            && self.store.load_error.is_none()
            && self.status.as_ref().is_some_and(|s| s.elevated)
    }

    fn save(&mut self) {
        if let Err(err) = self.store.save() {
            self.set_banner(Kind::Err, t!("保存失败", "Save failed"), err);
        }
    }

    // ---------- 事件泵 ----------

    fn pump(&mut self, ctx: &egui::Context) {
        self.now = ctx.input(|i| i.time);
        if let Some(child) = self.elevation.as_mut() {
            match child.try_wait() {
                Ok(None) => ctx.request_repaint_after(Duration::from_millis(150)),
                Ok(Some(result)) if result.success() => {
                    self.elevation = None;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                _ => {
                    self.elevation = None;
                    self.toast(
                        Kind::Warn,
                        t!(
                            "管理员重启已取消或未能启动",
                            "Elevation cancelled or unavailable"
                        ),
                    );
                }
            }
        }
        loop {
            match self.rx.try_recv() {
                Ok(event) => self.handle(event),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if self.busy {
                        self.busy = false;
                        self.scanning = false;
                        self.rules_ok = false;
                        for entry in &mut self.entries {
                            entry.pending = false;
                        }
                        self.set_banner(
                            Kind::Err,
                            t!("后台任务中断", "Worker stopped"),
                            t!(
                                "请重启并刷新规则。",
                                "Restart NetGate and refresh the rules."
                            ),
                        );
                    }
                    break;
                }
            }
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Busy(flag) => {
                self.busy = flag;
                if !flag {
                    self.progress = None;
                    if std::mem::take(&mut self.scanning) && self.apps_ok && self.rules_ok {
                        self.maybe_auto_repair();
                    }
                }
            }
            Event::ScanStarted => {
                self.scanning = true;
                self.status = None;
                self.apps_ok = false;
                self.rules_ok = false;
            }
            Event::Status(status) => {
                self.status = Some(status);
            }
            Event::Apps(list) => {
                self.cands = list;
                self.regroup();
                self.apps_ok = true;
                self.rebuild();
            }
            Event::AppsFailed(err) => {
                self.apps_ok = false;
                self.cands.clear();
                self.rebuild();
                self.set_banner(Kind::Err, t!("应用列表获取失败", "App scan failed"), err);
            }
            Event::Rules(list) => {
                self.rules = list;
                self.rules_ok = true;
                self.rebuild();
                self.sync_rules();
            }
            Event::RulesFailed(err) => {
                self.rules_ok = false;
                self.rules.clear();
                self.rebuild();
                self.set_banner(
                    Kind::Err,
                    t!("防火墙规则读取失败", "Could not read firewall rules"),
                    err,
                );
            }
            Event::Progress {
                done,
                total,
                current,
            } => {
                self.progress = Some((done, total, current));
            }
            Event::OpResult {
                id,
                path,
                name,
                block,
                ok,
                error,
            } => {
                if ok {
                    self.store.set_desired(&id, &path, &name, block);
                    self.save();
                    self.rules.retain(|r| id_from_rule(r) != id);
                    if block {
                        self.rules.push(RuleInfo {
                            name: crate::model::rule_name_for(&id),
                            program: path.clone(),
                            enabled: true,
                            block: true,
                        });
                    }
                }
                let mut banner: Option<(String, String)> = None;
                if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
                    entry.pending = false;
                    if ok {
                        entry.error = None;
                        entry.state = if block {
                            NetState::Blocked
                        } else {
                            NetState::Allowed
                        };
                        entry.wanted_block = block;
                        entry.rule = if block {
                            self.rules.last().cloned()
                        } else {
                            None
                        };
                        entry.rule_status = if block {
                            RuleStatus::Active
                        } else {
                            RuleStatus::NotManaged
                        };
                    } else {
                        entry.error = error.clone();
                        if let Some(message) = &error {
                            banner = Some((
                                tf!("{} 操作失败", "{} failed", entry.name),
                                message.clone(),
                            ));
                        }
                    }
                }
                self.batch_results.push(BatchResult {
                    name: name.clone(),
                    block,
                    ok,
                    detail: match &error {
                        Some(err) => err.clone(),
                        None => {
                            if block {
                                t!("已启用阻断规则", "Block enabled").into()
                            } else {
                                t!("已解除限制", "Restrictions removed").into()
                            }
                        }
                    },
                });
                // 规则写成功了，但如果当前网络的防火墙配置档本身是关的，
                // Windows 根本不会过滤 —— 必须明确告诉用户，否则就是“显示已阻断但照样联网”。
                if ok && block && banner.is_none() {
                    if let Some(status) = self.status.as_ref() {
                        let disabled = status.disabled_active_profiles();
                        if !disabled.is_empty() {
                            let names = disabled
                                .iter()
                                .map(|name| firewall::profile_display(name))
                                .collect::<Vec<_>>()
                                .join("、");
                            banner = Some((
                                t!("规则已写入，但当前网络防火墙未开启","Rule saved while firewall is off").to_string(),
                                tf!("当前连接使用「{names}」配置档，而该配置档的 Windows 防火墙处于关闭状态，规则不会拦截流量。请点击顶栏的「开启防火墙」。","Enable the firewall for {names} in the top bar for this rule to take effect."
                                ),
                            ));
                        }
                    }
                }
                if let Some((title, detail)) = banner {
                    self.set_banner(Kind::Err, title, detail);
                }
            }
            Event::BatchDone { ok, failed } => {
                self.rebuild();
                if failed == 0 {
                    self.toast(Kind::Ok, tf!("操作完成：成功 {ok} 项", "{ok} completed"));
                } else {
                    self.toast(
                        Kind::Err,
                        tf!(
                            "操作完成：成功 {ok} 项，失败 {failed} 项（明细见批量结果）",
                            "{ok} succeeded, {failed} failed. See batch results."
                        ),
                    );
                }
            }
            Event::ProfilesEnabled { ok, error } => {
                if ok {
                    self.toast(
                        Kind::Ok,
                        t!(
                            "已确认所选防火墙配置档开启",
                            "Selected firewall profiles enabled"
                        ),
                    );
                } else if let Some(message) = error {
                    self.set_banner(
                        Kind::Err,
                        t!("开启防火墙失败", "Could not enable firewall"),
                        message,
                    );
                }
            }
            Event::Log(entry) => {
                self.logs.push(entry);
                let excess = self.logs.len().saturating_sub(500);
                if excess > 0 {
                    self.logs.drain(0..excess);
                }
            }
            Event::Error(message) => {
                self.set_banner(Kind::Err, t!("系统提示", "Notice"), message);
            }
        }
    }

    fn set_banner(&mut self, kind: Kind, title: impl Into<String>, detail: impl Into<String>) {
        self.banner = Some(Banner {
            kind,
            title: title.into(),
            detail: detail.into(),
        });
    }

    fn toast(&mut self, kind: Kind, text: impl Into<String>) {
        let expire = self.now + if matches!(kind, Kind::Err) { 9.0 } else { 4.5 };
        self.toasts.push(Toast {
            text: text.into(),
            kind,
            expire,
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    // ---------- 数据重建与同步 ----------

    fn regroup(&mut self) {
        self.groups = Groups::build(&self.cands, &self.processes);
        let mut next = self.engine.rules.clone();
        for (path, p) in &mut next {
            p.sync(path, &self.groups);
        }
        if next != self.engine.rules {
            if let Err(e) = self.engine.apply(next) {
                self.set_banner(Kind::Err, t!("进程组更新失败", "Could not update group"), e);
            }
        }
    }
    fn change_pid(&mut self, app_id: &str, id: Instance, confirmed: bool) {
        if !self.can_edit() {
            return;
        }
        let Some(entry) = self.entries.iter().find(|e| e.id == app_id) else {
            return;
        };
        let root = norm_path(&entry.path);
        let Some(proc) = self
            .groups
            .items
            .get(&root)
            .and_then(|list| list.iter().find(|p| p.id == id))
        else {
            self.toast(Kind::Warn, t!("该进程已退出", "Process exited"));
            return;
        };
        if processes::identify(id.pid) != Some((proc.path.clone(), id)) {
            self.toast(
                Kind::Warn,
                t!("该进程已退出或 PID 已变更", "Process exited or PID changed"),
            );
            return;
        }
        let mut next = self.engine.rules.clone();
        let p = next.entry(root.clone()).or_default();
        p.sync(&root, &self.groups);
        p.toggle(id);
        let block = p.blocks(id);
        let label = format!("{} · PID {}", base_name(&proc.path), id.pid);
        if !confirmed
            && entry
                .tier
                .needs_confirm(self.store.data.settings.confirm_system)
        {
            let critical = entry.tier.requires_ack();
            self.confirm = Some(Confirm {
                process: Some(id),
                ids: vec![entry.id.clone()],
                block,
                headline: label,
                details: vec![t!("仅调整这个进程。系统组件的网络变化可能影响其他应用。","This change affects one process. Other apps may depend on this system component.").into()],
                critical: if critical {
                    vec![(entry.name.clone(), critical_warning(&proc.path))]
                } else {
                    vec![]
                },
                ack_required: critical,
                acked: false,
            });
            return;
        }
        match self.engine.apply(next) {
            Ok(()) => {
                let verb = if block {
                    t!("已阻断进程", "Process blocked")
                } else {
                    t!("已解除进程阻断", "Process unblocked")
                };
                self.log_local(verb, label.clone(), true, t!("单个进程", "Single process"));
                self.toast(Kind::Info, format!("{verb} · {label}"));
                self.rebuild();
            }
            Err(e) => self.set_banner(Kind::Err, t!("进程控制失败", "Process control failed"), e),
        }
    }

    fn rebuild(&mut self) {
        let self_exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let mut entries: Vec<AppEntry> = Vec::new();
        {
            let mut rule_by_path: std::collections::HashMap<String, &RuleInfo> =
                std::collections::HashMap::new();
            for rule in &self.rules {
                let key = norm_path(&rule.program);
                if rule.enabled {
                    rule_by_path.insert(key, rule);
                } else {
                    rule_by_path.entry(key).or_insert(rule);
                }
            }

            let mut seen: HashSet<String> = HashSet::new();

            for cand in &self.cands {
                let key = norm_path(&cand.path);
                if !seen.insert(key.clone()) {
                    continue;
                }
                let rule = rule_by_path.get(&key).copied();
                if self.groups.aliases.contains_key(&key)
                    && rule.is_none()
                    && !self.engine.rules.contains_key(&key)
                    && !self.store.data.controls.contains_key(&stable_id(&key))
                {
                    continue;
                }
                entries.push(make_entry(
                    &cand.name,
                    &cand.path,
                    cand.publisher.as_deref(),
                    cand.source,
                    if self.processes.is_empty() {
                        cand.running
                    } else {
                        self.groups.items.contains_key(&key)
                    },
                    rule,
                    &self.store,
                    &self_exe,
                    self.rules_ok,
                ));
            }

            for root in self.groups.items.keys() {
                if self.apps_ok && seen.insert(root.clone()) {
                    entries.push(make_entry(
                        base_name(root),
                        root,
                        None,
                        Source::Process,
                        true,
                        rule_by_path.get(root).copied(),
                        &self.store,
                        &self_exe,
                        self.rules_ok,
                    ));
                }
            }
            // 系统里存在、但扫描不到程序的规则也要显示出来，否则无法回收
            for rule in &self.rules {
                let key = norm_path(&rule.program);
                if key.is_empty() || !key.ends_with(".exe") {
                    continue;
                }
                if !seen.insert(key) {
                    continue;
                }
                let name = base_name(&rule.program).to_string();
                entries.push(make_entry(
                    &name,
                    &rule.program,
                    None,
                    Source::Rule,
                    false,
                    rule_by_path.get(&norm_path(&rule.program)).copied(),
                    &self.store,
                    &self_exe,
                    self.rules_ok,
                ));
            }
            for (id, d) in &self.store.data.desired {
                if d.block && *id == stable_id(&d.path) && seen.insert(norm_path(&d.path)) {
                    entries.push(make_entry(
                        &d.name,
                        &d.path,
                        None,
                        Source::Saved,
                        false,
                        None,
                        &self.store,
                        &self_exe,
                        self.rules_ok,
                    ));
                }
            }
        }

        for (id, p) in &self.store.data.controls {
            if stable_id(&p.path) == *id && !entries.iter().any(|e| &e.id == id) {
                entries.push(make_entry(
                    &p.name,
                    &p.path,
                    None,
                    Source::Saved,
                    false,
                    None,
                    &self.store,
                    &self_exe,
                    self.rules_ok,
                ));
            }
        }
        for path in self.engine.rules.keys() {
            if !entries.iter().any(|e| norm_path(&e.path) == *path) {
                entries.push(make_entry(
                    base_name(path),
                    path,
                    None,
                    Source::Saved,
                    false,
                    None,
                    &self.store,
                    &self_exe,
                    self.rules_ok,
                ));
            }
        }
        for e in &mut entries {
            if self
                .engine
                .rules
                .get(&norm_path(&e.path))
                .is_some_and(|p| p.blocked || !p.exceptions.is_empty())
            {
                e.state = NetState::Blocked;
            }
        }
        let old_by_id: std::collections::HashMap<_, _> =
            self.entries.iter().map(|e| (&e.id, e)).collect();
        for entry in entries.iter_mut() {
            if let Some(old) = old_by_id.get(&entry.id) {
                entry.pending = old.pending;
                entry.error = old.error.clone();
            }
        }

        entries.sort_by(|a, b| {
            b.running
                .cmp(&a.running)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let alive: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
        self.selection.retain(|id| alive.contains(id));
        self.entries = entries;
    }

    /// 规则同步：系统里已有、但本地状态文件没记录的阻断规则，直接接管。
    ///
    /// 覆盖所有分级——包括系统组件与关键进程，否则重装 / 换机器后那些规则会变成"孤儿"。
    fn sync_rules(&mut self) {
        if !self.rules_ok {
            return;
        }

        let mut adopted = 0usize;
        let mut adopted_critical = 0usize;
        let self_exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        for rule in &self.rules {
            if !rule.block || !rule.enabled {
                continue;
            }
            let id = id_from_rule(rule);
            if self.store.data.desired.contains_key(&id) {
                continue;
            }
            let name = base_name(&rule.program).to_string();
            let tier = classify(&rule.program, None, &self_exe);
            if tier == Tier::Critical {
                adopted_critical += 1;
            }
            // 逐条给结果反馈：同步了哪些规则要能一条条查到
            self.log_local(
                t!("规则同步", "Sync rules"),
                format!("{name}（{}）", rule.program),
                true,
                &tf!(
                    "已接管为受管状态（分级：{}）",
                    "Imported rule ({})",
                    match tier {
                        Tier::Normal => t!("普通应用", "App"),
                        Tier::System => t!("系统组件", "System"),
                        Tier::Critical => t!("关键进程", "Critical"),
                    }
                ),
            );
            self.store.set_desired(&id, &rule.program, &name, true);
            adopted += 1;
        }

        if adopted == 0 {
            return;
        }
        if let Err(err) = self.store.save() {
            self.set_banner(
                Kind::Err,
                t!("同步规则后保存失败", "Could not save synced rules"),
                err,
            );
        }
        self.rebuild();
        let detail = if adopted_critical > 0 {
            tf!(
                "接管 {adopted} 条已有阻断规则（含 {adopted_critical} 条系统关键进程）",
                "Imported {adopted} blocks including {adopted_critical} critical processes"
            )
        } else {
            tf!("接管 {adopted} 条已有阻断规则", "Imported {adopted} blocks")
        };
        self.toast(Kind::Info, detail.clone());
        self.log_local(
            t!("规则同步", "Sync rules"),
            tf!("{adopted} 条", "{adopted} rules"),
            true,
            &detail,
        );
    }

    fn maybe_auto_repair(&mut self) {
        if !self.store.data.settings.auto_repair || !self.can_edit() {
            return;
        }
        // 只有本轮确实扫描到且明确托管的普通应用可自动恢复。
        let ids: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                e.state == NetState::Drift
                    && e.wanted_block
                    && e.tier == Tier::Normal
                    && !matches!(e.source, Source::Rule | Source::Saved)
            })
            .map(|e| e.id.clone())
            .collect();
        if !ids.is_empty() {
            self.toast(
                Kind::Info,
                tf!(
                    "正在恢复 {} 条普通应用规则",
                    "Restoring {} app rules",
                    ids.len()
                ),
            );
            self.request_set(ids, true, true);
        }
    }

    fn log_local(&self, action: &str, target: String, ok: bool, detail: &str) {
        let entry = LogEntry {
            ts: crate::timeutil::now_stamp(),
            ms: crate::timeutil::now_ms(),
            level: if ok { LogLevel::Info } else { LogLevel::Error },
            action: action.to_string(),
            target,
            detail: detail.to_string(),
            ok,
        };
        let _ = self.logger.append(&entry);
    }

    // ---------- 操作 ----------

    /// `confirmed == false` 时按分级决定是否需要弹确认框。
    fn request_set(&mut self, ids: Vec<String>, block: bool, confirmed: bool) {
        self.change(ids, block, confirmed, false);
    }
    fn change(&mut self, ids: Vec<String>, block: bool, confirmed: bool, live: bool) {
        if ids.is_empty() || !self.can_edit() {
            return;
        }

        let mut targets: Vec<Target> = Vec::new();
        let mut critical: Vec<(String, &'static str)> = Vec::new();
        let mut system_names: Vec<String> = Vec::new();
        let confirm_system = self.store.data.settings.confirm_system;
        let mut needs_confirm = ids.len() > 1;

        for id in &ids {
            let Some(entry) = self.entries.iter().find(|e| &e.id == id) else {
                continue;
            };
            if entry.tier.needs_confirm(confirm_system) {
                needs_confirm = true;
            }
            match entry.tier {
                Tier::Critical => {
                    critical.push((entry.name.clone(), critical_warning(&entry.path)))
                }
                Tier::System => system_names.push(entry.name.clone()),
                Tier::Normal => {}
            }
            targets.push(Target {
                id: entry.id.clone(),
                path: entry.path.clone(),
                name: entry.name.clone(),
            });
        }

        if targets.is_empty() {
            return;
        }

        if needs_confirm && !confirmed {
            let verb = if block {
                t!("阻断网络", "Block")
            } else {
                t!("解除阻断", "Unblock")
            };
            let mut details = vec![tf!(
                "即将对 {} 个应用执行「{verb}」。",
                "{verb} {} apps.",
                targets.len()
            )];
            if !system_names.is_empty() {
                details.push(tf!(
                    "其中 {} 个是系统组件（位于 Windows 目录或发布者标为 Microsoft）。",
                    "Includes {} Windows or Microsoft components.",
                    system_names.len()
                ));
            }
            if !critical.is_empty() {
                details.push(tf!(
                    "其中 {} 个是系统关键进程，阻断后可能影响系统核心功能。",
                    "Includes {} critical processes. Core system features may stop working.",
                    critical.len()
                ));
                details.push(if block {
                    t!(
                        "恢复需要管理员权限，并可能需要重启相关服务。",
                        "Recovery may require administrator rights and a service restart."
                    )
                    .to_string()
                } else {
                    t!(
                        "将移除 NetGate 阻断规则，其他系统策略仍然有效。",
                        "NetGate blocks will be removed. Other system policies still apply."
                    )
                    .to_string()
                });
            }
            self.confirm = Some(Confirm {
                process: None,
                ids: targets.iter().map(|t| t.id.clone()).collect(),
                block,
                headline: tf!("{verb} · {} 个应用", "{verb} · {} apps", targets.len()),
                details,
                ack_required: !critical.is_empty(),
                acked: false,
                critical,
            });
            return;
        }

        if live {
            let mut next = self.engine.rules.clone();
            for target in &targets {
                let root = norm_path(&target.path);
                let policy = next.entry(root.clone()).or_default();
                policy.sync(&root, &self.groups);
                let seconds = self
                    .store
                    .data
                    .controls
                    .get(&target.id)
                    .map_or(0, |p| p.seconds);
                policy.timed_group(block, seconds, Instant::now());
            }
            if let Err(err) = self.engine.apply(next) {
                self.set_banner(
                    Kind::Err,
                    t!("实时断网失败", "Could not apply live control"),
                    err,
                );
                return;
            }
            let summary = if targets.len() == 1 {
                targets[0].name.clone()
            } else {
                tf!("{} 个应用", "{} apps", targets.len())
            };
            let verb = if block {
                t!("已开启实时断网", "Group blocked")
            } else {
                t!("已关闭实时断网", "Group unblocked")
            };
            self.log_local(verb, summary.clone(), true, "TCP / UDP");
            self.toast(Kind::Info, format!("{summary} · {verb}"));
            self.rebuild();
            // Releasing an older permanent rule still needs the original firewall backend.
            targets.retain(|t| {
                !block
                    && self
                        .entries
                        .iter()
                        .any(|e| e.id == t.id && (e.rule.is_some() || e.wanted_block))
            });
            if targets.is_empty() {
                return;
            }
            if !self.rules_ok {
                self.set_banner(
                    Kind::Warn,
                    t!("旧防火墙规则尚未解除", "Legacy firewall rules remain"),
                    t!("请先刷新规则后再解除", "Refresh rules before trying again"),
                );
                return;
            }
        }
        let count = targets.len();
        let ids: Vec<_> = targets.iter().map(|t| t.id.clone()).collect();
        if let Err(err) = self.tx.send(Job::SetStates { targets, block }) {
            self.set_banner(
                Kind::Err,
                t!("后台任务派发失败", "Could not queue action"),
                err.to_string(),
            );
            return;
        }
        for entry in &mut self.entries {
            if ids.contains(&entry.id) {
                entry.pending = true;
                entry.error = None;
            }
        }
        self.batch_results.clear();
        self.batch_total = count;
        self.show_batch = true;
        self.busy = true;
    }

    fn relaunch_as_admin(&mut self) {
        let exe = match std::env::current_exe() {
            Ok(path) => path,
            Err(err) => {
                self.set_banner(
                    Kind::Err,
                    t!("无法获取自身路径", "Could not locate NetGate"),
                    err.to_string(),
                );
                return;
            }
        };
        let quoted = exe.to_string_lossy().replace('\'', "''");
        let script = format!(
            "$ErrorActionPreference='Stop'; Start-Process -FilePath '{quoted}' -Verb RunAs"
        );

        if self.size_dirty.take().is_some() {
            self.save();
        }
        let mut command = std::process::Command::new("powershell.exe");
        command
            .arg("-NoProfile")
            .arg("-WindowStyle")
            .arg("Hidden")
            .arg("-Command")
            .arg(script);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }

        match command.spawn() {
            Ok(child) => {
                self.elevation = Some(child);
                self.toast(
                    Kind::Info,
                    t!(
                        "请在系统 UAC 对话框中确认",
                        "Approve the Windows prompt to continue"
                    ),
                );
            }
            Err(err) => self.set_banner(
                Kind::Err,
                t!("提权失败", "Elevation failed"),
                err.to_string(),
            ),
        }
    }

    fn open_path(&self, path: &std::path::Path) {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }

    // ---------- 绘制：顶栏 ----------

    fn draw_top(&mut self, ctx: &egui::Context) {
        let p = self.pal;
        let elevated = self.status.as_ref().is_some_and(|s| s.elevated);
        let disabled = self
            .status
            .as_ref()
            .map(Status::disabled_active_profiles)
            .unwrap_or_default();
        let info = format!("{}\n{}", self.connection_summary(), self.profile_summary());
        let (health, color) = match &self.status {
            None if self.busy => (t!("正在检查", "Checking"), p.dim),
            None => (t!("状态未知", "Unknown"), p.warn),
            Some(s) if !s.has_net_security => (t!("缺少 NetSecurity", "No NetSecurity"), p.block),
            Some(s) if !s.firewall_service.eq_ignore_ascii_case("running") => {
                (t!("防火墙服务异常", "Firewall error"), p.block)
            }
            Some(_) if !disabled.is_empty() => (t!("防火墙未开启", "Firewall off"), p.warn),
            Some(s) if s.active_profiles().is_empty() => (t!("无活动网络", "No network"), p.dim),
            Some(s)
                if s.active_profiles()
                    .iter()
                    .any(|a| !s.profiles.iter().any(|(n, _)| n == a)) =>
            {
                (t!("配置档未知", "Unknown profile"), p.warn)
            }
            _ => (t!("防火墙已开启", "Firewall on"), p.ok),
        };
        let blocked = self
            .entries
            .iter()
            .filter(|e| e.state == NetState::Blocked)
            .count();
        let drift = self
            .entries
            .iter()
            .filter(|e| e.state == NetState::Drift)
            .count();
        let lock = self.editor.is_some()
            || self.elevation.is_some()
            || self.confirm.is_some()
            || !self.confirm_profiles.is_empty();
        egui::TopBottomPanel::top("top")
            .show_separator_line(false)
            .min_height(
                68. + if disabled.is_empty() { 0. } else { 41. }
                    + if self.banner.is_some() { 27. } else { 0. },
            )
            .frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(22., 12.)))
            .show(ctx, |ui| {
                if lock {
                    ui.disable();
                }
                ui.horizontal(|ui| {
                    ui.set_height(44.);
                    let (logo, _) = ui.allocate_exact_size(Vec2::splat(39.), egui::Sense::hover());
                    let brush = ui.painter();
                    let c = logo.center();
                    brush.rect(
                        logo,
                        13.,
                        p.accent,
                        Stroke::new(1_f32, Color32::from_white_alpha(135)),
                    );
                    let line = Stroke::new(1.55_f32, Color32::WHITE);
                    brush.circle_stroke(c, 12., line);
                    brush.add(egui::Shape::ellipse_stroke(c, vec2(5.4, 12.), line));
                    brush.line_segment([c - vec2(12., 0.), c + vec2(12., 0.)], line);
                    ui.add_space(2.);
                    ui.label(
                        egui::RichText::new("NetGate")
                            .size(26.)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(6.);
                    widgets::pill(ui, health, color, p.chip, 12.5).on_hover_text(&info);
                    if ui.available_width() > 810. {
                        let msg = if self.scanning {
                            t!("正在扫描应用…","Scanning apps…").into()
                        } else if let Some((n, total, name)) = &self.progress {
                            tf!("处理中 {n}/{total}  {}","Working {n}/{total}  {}",
                                name.chars().take(10).collect::<String>()
                            )
                        } else {
                            tf!("{} 个应用    ·    {} 条阻断    ·    {} 待修复","{} apps    ·    {} blocked    ·    {} inactive",
                                self.entries.len(),
                                blocked,
                                drift
                            )
                        };
                        ui.label(egui::RichText::new(msg).size(13.).color(p.dim))
                            .on_hover_text(&info);
                    }
                    if self.busy {
                        ui.spinner();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(t!("设置","Settings")).clicked() {
                            self.settings_open = true;
                        }
                        if ui
                            .add_enabled(!self.busy, egui::Button::new(t!("刷新","Refresh")))
                            .clicked()
                        {
                            if self.store.load_error.is_none() {
                                self.banner = None;
                            }
                            self.refresh();
                        }
                        if elevated {
                            widgets::pill(ui, t!("管理员","Admin"), p.ok, p.chip, 12.);
                        } else if ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new(
                                    egui::RichText::new(t!("以管理员身份重启","Run as admin")).color(Color32::WHITE),
                                )
                                .fill(p.accent),
                            )
                            .on_hover_text(t!("普通权限可浏览，修改规则需管理员权限","Administrator privileges required to change rules"))
                            .clicked()
                        {
                            self.relaunch_as_admin();
                        }
                    });
                });
                if !disabled.is_empty() {
                    let names = disabled
                        .iter()
                        .map(|n| firewall::profile_display(n))
                        .collect::<Vec<_>>()
                        .join("、");
                    egui::Frame::none()
                        .fill(p.chip)
                        .stroke(Stroke::new(1_f32, p.warn.gamma_multiply(0.38)))
                        .rounding(16.)
                        .inner_margin(egui::Margin::symmetric(13., 4.))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    p.warn,
                                    tf!("{names}防火墙已关闭  ·  实时断网和限速可独立使用","{names} firewall off   ·   Live blocks and limits work independently"),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if elevated {
                                            if ui
                                                .add_enabled(
                                                    !self.busy,
                                                    egui::Button::new(t!("开启防火墙","Enable firewall")),
                                                )
                                                .clicked()
                                            {
                                                self.confirm_profiles = disabled
                                                    .iter()
                                                    .map(|v| v.to_string())
                                                    .collect();
                                            }
                                        } else {
                                            ui.label(
                                                egui::RichText::new(t!("请先以管理员身份重启","Run as administrator first"))
                                                    .size(12.5)
                                                    .color(p.dim),
                                            );
                                        }
                                    },
                                );
                            });
                        });
                }
                if let Some(b) = &self.banner {
                    let mut close = false;
                    ui.horizontal(|ui| {
                        close = ui.small_button(t!("关闭","Close")).clicked();
                        ui.colored_label(b.kind.color(&p), &b.title);
                        ui.add(
                            egui::Label::new(egui::RichText::new(&b.detail).color(p.dim))
                                .truncate(),
                        )
                        .on_hover_text(&b.detail);
                    });
                    if close {
                        self.banner = None;
                    }
                }
            });
    }

    fn draw_profiles(&mut self, ctx: &egui::Context) {
        if self.confirm_profiles.is_empty() {
            return;
        }
        let labels = self
            .confirm_profiles
            .iter()
            .map(|s| firewall::profile_display(s))
            .collect::<Vec<_>>()
            .join("、");
        egui::Window::new(t!("开启 Windows 防火墙", "Enable Windows Firewall"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(tf!(
                    "将开启{labels}的防火墙，同时启用入站过滤。",
                    "Enable inbound filtering for {labels}."
                ));
                ui.colored_label(
                    self.pal.warn,
                    t!(
                        "这可能影响局域网共享和设备发现。",
                        "LAN sharing and discovery may be affected."
                    ),
                );
                ui.horizontal(|ui| {
                    if ui.button(t!("取消", "Cancel")).clicked() {
                        self.confirm_profiles.clear();
                    }
                    if ui.button(t!("确认开启", "Enable")).clicked() {
                        let profiles = std::mem::take(&mut self.confirm_profiles);
                        match self.tx.send(Job::EnableProfiles { profiles }) {
                            Ok(()) => self.busy = true,
                            Err(e) => self.set_banner(
                                Kind::Err,
                                t!("开启失败", "Could not enable"),
                                e.to_string(),
                            ),
                        }
                    }
                });
            });
    }

    fn profile_summary(&self) -> String {
        let Some(status) = self.status.as_ref() else {
            return t!("读取中", "Loading").into();
        };
        if status.profiles.is_empty() {
            return t!("无策略信息", "No policy data").into();
        }
        status
            .profiles
            .iter()
            .map(|(name, enabled)| {
                format!(
                    "{} {}",
                    match name.as_str() {
                        "Domain" => t!("域", "Domain"),
                        "Private" => t!("专用", "Private"),
                        "Public" => t!("公用", "Public"),
                        other => other,
                    },
                    if *enabled {
                        t!("开", "On")
                    } else {
                        t!("关", "Off")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    fn connection_summary(&self) -> String {
        let Some(status) = self.status.as_ref() else {
            return t!("网络读取中", "Reading networks").into();
        };
        if status.connections.is_empty() {
            return t!("当前无网络连接", "Offline").into();
        }
        status
            .connections
            .iter()
            .map(|(name, iface, category)| {
                let category = match category.as_str() {
                    "DomainAuthenticated" => t!("域网络", "Domain"),
                    "Private" => t!("专用网络", "Private"),
                    "Public" => t!("公用网络", "Public"),
                    other => other,
                };
                if iface.is_empty() {
                    format!("{name}（{category}）")
                } else {
                    format!("{name} / {iface}（{category}）")
                }
            })
            .collect::<Vec<_>>()
            .join("；")
    }

    // ---------- 绘制：日志 ----------

    fn draw_bottom(&mut self, ctx: &egui::Context) {
        let pal = self.pal;
        let mut clear = false;
        let mut open_dir = false;
        let logs = &self.logs;
        let count = self.logs.len();
        let dir = self.logger.dir().display().to_string();

        egui::TopBottomPanel::bottom("logs")
            .show_separator_line(false)
            .exact_height(if self.logs_open {
                (ctx.screen_rect().height() * 0.23).clamp(115., 200.)
            } else {
                54.
            })
            .frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(24., 9.)))
            .show(ctx, |ui| {
                if self.editor.is_some()
                    || self.confirm.is_some()
                    || !self.confirm_profiles.is_empty()
                {
                    ui.disable();
                }
                ui.horizontal(|ui| {
                    if ui
                        .button(if self.logs_open {
                            t!("收起日志", "Hide log")
                        } else {
                            t!("操作日志", "Activity")
                        })
                        .clicked()
                    {
                        self.logs_open = !self.logs_open;
                    }
                    if ui.button(t!("流量统计", "Traffic")).clicked() {
                        self.stats_open = true;
                    }
                    if !self.logs_open {
                        if self.monitor.is_some() {
                            ui.colored_label(
                                pal.accent,
                                format!(
                                    "↑ {}/s    ↓ {}/s",
                                    bytes(self.stats.all.rate[0]),
                                    bytes(self.stats.all.rate[1])
                                ),
                            );
                            ui.separator();
                        }
                        if let Some(tray) = &self.tray {
                            if ui.button(t!("收至托盘", "Hide to tray")).clicked() {
                                tray.hide();
                            }
                        }
                    }
                    if self.logs_open {
                        ui.label(
                            egui::RichText::new(tf!("{count} 条记录", "{count} records"))
                                .color(pal.dim),
                        );
                        if ui
                            .button(t!("打开日志目录", "Open logs"))
                            .on_hover_text(&dir)
                            .clicked()
                        {
                            open_dir = true;
                        }
                        if ui.button(t!("清空显示", "Clear view")).clicked() {
                            clear = true;
                        }
                    } else if let Some(entry) = logs.last() {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "{}    {}   ·   {}",
                                    entry.ts.get(11..).unwrap_or_default(),
                                    entry.action,
                                    entry.detail
                                ))
                                .color(if entry.ok { pal.dim } else { pal.block })
                                .size(12.5),
                            )
                            .truncate(),
                        );
                    }
                });
                if !self.logs_open {
                    return;
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if logs.is_empty() {
                            ui.label(
                                egui::RichText::new(t!("暂无操作记录", "No activity yet"))
                                    .color(pal.dim),
                            );
                        }
                        for entry in logs.iter().rev().take(400) {
                            let color = if !entry.ok {
                                pal.block
                            } else {
                                match entry.level {
                                    LogLevel::Error => pal.block,
                                    LogLevel::Warn => pal.warn,
                                    LogLevel::Info => pal.dim,
                                }
                            };
                            let clock = entry.ts.get(11..).unwrap_or(entry.ts.as_str()).to_string();
                            ui.label(
                                egui::RichText::new(format!(
                                    "{clock}  {}  {}  {}",
                                    entry.action, entry.target, entry.detail
                                ))
                                .monospace()
                                .size(11.0)
                                .color(color),
                            );
                        }
                    });
            });

        if clear {
            self.logs.clear();
        }
        if open_dir {
            let path = self.logger.dir().to_path_buf();
            self.open_path(&path);
        }
    }

    // ---------- 绘制：主列表 ----------

    fn draw_central(&mut self, ctx: &egui::Context) {
        let p = self.pal;
        let mut edit_id = None;
        let mut toggle_pid = None;
        let mut clear_live = false;
        let editable = self.can_edit();
        let lock = self.editor.is_some()
            || self.elevation.is_some()
            || self.confirm.is_some()
            || !self.confirm_profiles.is_empty();
        egui::CentralPanel::default()
            .frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(20., 1.)))
            .show(ctx, |ui| {
                if lock {
                    ui.disable();
                }
                theme::glass(&p).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    ui.horizontal(|ui| {
                        let width = (ui.available_width() - 492.).clamp(204., 390.);
                        let search = widgets::text_input(
                            ui,
                            &mut self.search,
                            t!("搜索应用、路径或发布者","Search apps, paths or publishers"),
                            width,
                        );
                        if ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
                            search.request_focus();
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            egui::Frame::none()
                                .fill(p.chip)
                                .rounding(19.)
                                .inner_margin(3.)
                                .stroke(Stroke::new(1_f32, p.border))
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.x = 2.;
                                    for f in Filter::ALL.into_iter().rev() {
                                        let active = self.filter == f;
                                        let text = egui::RichText::new(f.label())
                                            .size(13.)
                                            .color(if active { p.text } else { p.dim });
                                        let button = egui::Button::new(text)
                                            .min_size(vec2(70., 30.))
                                            .rounding(16.)
                                            .fill(if active {
                                                p.card_hover
                                            } else {
                                                Color32::TRANSPARENT
                                            })
                                            .stroke(if active {
                                                Stroke::new(1_f32, p.border)
                                            } else {
                                                Stroke::NONE
                                            });
                                        if ui.add(button).clicked() {
                                            self.filter = f;
                                        }
                                    }
                                });
                        });
                    });
                    ui.add_space(1.);
                    let show_system = self.store.data.settings.show_system;
                    let idxs =
                        visible_indices(&self.entries, &self.search, self.filter, show_system);
                    retain_visible(&mut self.selection, &self.entries, &idxs);
                    let count = self.selection.len();
                    ui.horizontal(|ui| {
                        ui.set_height(32.);
                        let mut all = count > 0 && count == idxs.len();
                        ui.add_space(2.);
                        if widgets::checkbox(ui, "select_visible", &mut all, !idxs.is_empty())
                            .on_hover_text(t!("全选当前列表","Select all visible"))
                            .changed()
                        {
                            self.selection.clear();
                            if all {
                                self.selection
                                    .extend(idxs.iter().map(|&i| self.entries[i].id.clone()));
                            }
                        }
                        if count > 0 {
                            ui.label(
                                egui::RichText::new(tf!("已选 {count} 项","{count} selected")).color(p.accent),
                            );
                            for (block, label, color) in
                                [(true, t!("批量阻断","Block selected"), p.block), (false, t!("批量解除","Unblock"), p.ok)]
                            {
                                if ui
                                    .add_enabled(
                                        editable,
                                        egui::Button::new(egui::RichText::new(label).color(color)),
                                    )
                                    .on_disabled_hover_text(t!("请等待刷新完成并以管理员身份运行","Wait for refresh and run as administrator"))
                                    .clicked()
                                {
                                    self.pending_action = Some(Action {
                                        ids: self.selection.iter().cloned().collect(),
                                        block,
                                        confirmed: false,
                                    });
                                }
                            }
                            if ui.button(t!("取消选择","Deselect")).clicked() {
                                self.selection.clear();
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(tf!("显示 {} 项","{} shown", idxs.len()))
                                    .color(p.dim)
                                    .size(13.),
                            );
                            if editable && !self.engine.rules.is_empty() {
                                if ui
                                    .button(t!("暂停全部实时控制","Stop live controls"))
                                    .on_hover_text(t!("解除本次会话的实时断网和限速，保留旧防火墙规则","Remove session blocks and limits. Keep legacy firewall rules."))
                                    .clicked()
                                {
                                    clear_live = true;
                                    return;
                                }
                            }
                            if !editable && !self.busy {
                                ui.label(egui::RichText::new(t!("只读模式","Read only")).color(p.dim).size(12.));
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mut show = show_system || self.filter == Filter::Protected;
                            if widgets::checkbox(
                                ui,
                                "show_system",
                                &mut show,
                                self.filter != Filter::Protected,
                            )
                            .changed()
                            {
                                self.store.data.settings.show_system = show;
                                self.save();
                            }
                            ui.label(egui::RichText::new(t!("显示系统组件","Show system apps")).color(p.dim).size(13.));
                        });
                    });

                    if self.show_batch && !self.batch_results.is_empty() {
                        let failed = self.batch_results.iter().filter(|r| !r.ok).count();
                        ui.horizontal(|ui| {
                            let text = tf!("处理进度 {}/{}    失败 {failed} 项","Processed {}/{}    Failed {failed}",
                                self.batch_results.len(),
                                self.batch_total
                            );
                            ui.colored_label(if failed > 0 { p.warn } else { p.ok }, text)
                                .on_hover_ui(|ui| {
                                    for r in self.batch_results.iter().rev().take(8) {
                                        ui.label(format!(
                                            "{}  {}  {}",
                                            r.name,
                                            if r.block { t!("阻断","Block") } else { t!("解除","Unblock") },
                                            r.detail
                                        ));
                                    }
                                });
                            if ui.small_button(t!("收起","Hide")).clicked() {
                                self.show_batch = false;
                            }
                        });
                    }

                    ui.spacing_mut().item_spacing.y = 0.;
                    draw_header(ui, &p);
                    if idxs.is_empty() {
                        ui.add_space((ui.available_height() * 0.35).max(0.));
                        ui.vertical_centered(|ui| {
                            if self.scanning {
                                ui.spinner();
                            }
                            ui.colored_label(
                                p.dim,
                                if self.scanning {
                                    t!("正在扫描本机应用…","Scanning installed apps…")
                                } else if !self.apps_ok {
                                    t!("应用扫描未完成，请刷新重试","Scan incomplete. Refresh to retry.")
                                } else {
                                    t!("没有匹配的应用","No apps found")
                                },
                            );
                            if !self.scanning
                                && (!self.search.is_empty() || self.filter != Filter::All)
                                && ui.button(t!("重置筛选","Reset filters")).clicked()
                            {
                                self.search.clear();
                                self.filter = Filter::All;
                            }
                        });
                        return;
                    }
                    let key = egui::Id::new("last_filter");
                    let current = (self.filter as u8, self.search.clone(), show_system);
                    let changed = ctx.data_mut(|d| {
                        let changed =
                            d.get_temp::<(u8, String, bool)>(key).as_ref() != Some(&current);
                        if changed {
                            d.insert_temp(key, current);
                        }
                        changed
                    });
                    let mut scroll = egui::ScrollArea::vertical().auto_shrink([false, false]);
                    if changed {
                        scroll = scroll.vertical_scroll_offset(0.);
                    }
                    let mut rows = Vec::with_capacity(idxs.len());
                    for &idx in &idxs {
                        let e = &self.entries[idx];
                        rows.push((idx, None));
                        if self.expanded.contains(&e.id) {
                            if let Some(members) = self.groups.items.get(&norm_path(&e.path)) {
                                rows.extend(members.iter().map(|p| (idx, Some(p))));
                            }
                        }
                    }
                    scroll.show_rows(ui, ROW_H, rows.len(), |ui, range| {
                        for i in range {
                            let (idx, child) = rows[i];
                            let entry = &self.entries[idx];
                            let path = norm_path(&entry.path);
                            let policy = self.engine.rules.get(&path);
                            if let Some(proc) = child {
                                if draw_process(ui, proc, editable, &p, policy,self.monitor.as_ref().map(|_|self.stats.procs.get(&proc.id).copied().unwrap_or_default())) {
                                    toggle_pid = Some((entry.id.clone(), proc.id));
                                }
                            } else {
                                let count = self.groups.items.get(&path).map_or(0, Vec::len);
                                if let Some(action) = draw_row(
                                    ui,
                                    entry,
                                    editable,
                                    &mut self.selection,
                                    &p,
                                    policy,
                                    &mut edit_id,
                                    count,
                                    &mut self.expanded,
                                    self.monitor.as_ref().map(|_|self.stats.apps.get(&path).copied().unwrap_or_default()),
                                ) {
                                    self.pending_action = Some(action);
                                }
                            }
                        }
                    });
                });
            });
        if let Some((app, id)) = toggle_pid {
            self.change_pid(&app, id, false);
        }
        if clear_live {
            let _ = self.engine.apply(Default::default());
            self.rebuild();
        }
        if let Some(id) = edit_id {
            self.edit(&id);
        }
    }

    // ---------- 绘制：设置 / 确认 / toast ----------

    fn draw_settings(&mut self, ctx: &egui::Context) {
        if !self.settings_open || self.editor.is_some() {
            return;
        }
        let pal = self.pal;
        let mut open = true;
        let state_file = self.store.path.display().to_string();
        let log_dir = self.logger.dir().display().to_string();
        let editable = self.can_edit();
        let blocked: Vec<String> = self
            .entries
            .iter()
            .filter(|e| matches!(e.state, NetState::Blocked | NetState::Drift))
            .map(|e| e.id.clone())
            .collect();
        let blocked_count = blocked.len();
        let mut clear_all = false;
        let mut open_logs = false;
        let mut dirty = false;

        {
            let settings = &mut self.store.data.settings;
            egui::Window::new(t!("设置","Settings"))
                .open(&mut open)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .id(egui::Id::new("preferences"))
                .default_height(570.)
                .default_width(490.0)
                .vscroll(true)
                .max_height((ctx.screen_rect().height()-95.).max(300.))
                .show(ctx, |ui| {
                    ui.set_width(490.);
                    dirty |= dashboard::preferences(ui,settings,&mut self.updates,self.tray.is_some());
                    ui.separator();
                    ui.horizontal(|ui| {
                        dirty |= widgets::checkbox(
                            ui,
                            "confirm_system",
                            &mut settings.confirm_system,
                            true,
                        )
                        .changed();
                        ui.label(
                            egui::RichText::new(t!("系统组件操作前二次确认","Confirm changes to system components"))
                                .size(12.0)
                                .color(pal.text),
                        );
                    });
                    ui.label(
                        egui::RichText::new(t!("关键进程不受此开关影响，始终需要勾选确认。","Critical processes always require confirmation."))
                            .size(10.5)
                            .color(pal.dim),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        dirty |=
                            widgets::checkbox(ui, "auto_repair", &mut settings.auto_repair, true)
                                .changed();
                        ui.label(
                            egui::RichText::new(t!("刷新时自动修复普通应用的缺失或禁用规则","Repair missing or disabled rules for regular apps on refresh"))
                                .size(12.0)
                                .color(pal.text),
                        );
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        dirty |=
                            widgets::checkbox(ui, "show_system", &mut settings.show_system, true)
                                .changed();
                        ui.label(
                            egui::RichText::new(t!("在列表中显示系统组件与关键进程","Include system components and critical processes"))
                                .size(12.0)
                                .color(pal.text),
                        );
                    });
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(t!("批量操作仅包含当前筛选下的勾选项。多项操作需确认。","Bulk actions apply to visible selections and require confirmation."))
                            .size(10.5)
                            .color(pal.dim),
                    );

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new(tf!("状态文件：{state_file}","State file: {state_file}"))
                            .size(10.5)
                            .color(pal.dim),
                    );
                    ui.label(
                        egui::RichText::new(tf!("日志目录：{log_dir}","Log folder: {log_dir}"))
                            .size(10.5)
                            .color(pal.dim),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(t!("打开日志目录","Open logs")).clicked() {
                            open_logs = true;
                        }
                        if ui
                            .add_enabled(
                                editable && blocked_count > 0,
                                egui::Button::new(
                                    egui::RichText::new(tf!("清理全部规则（{blocked_count}）","Remove all rules ({blocked_count})"))
                                        .color(pal.block),
                                ),
                            )
                            .on_hover_text(
                                t!("删除全部 NetGate 阻断规则和对应记录（含已禁用和缺失项）","Remove all NetGate block rules and records, including missing and disabled items"),
                            )
                            .clicked()
                        {
                            clear_all = true;
                        }
                    });
                });
        }
        self.settings_open = open;

        if dirty {
            let pref = &self.store.data.settings;
            self.pal = theme::tinted(pref.accent);
            theme::apply(ctx, self.pal);
            crate::ENGLISH.with(|v| v.set(pref.english));
            if let Some(tray) = &self.tray {
                tray.configure(pref.tray, pref.english);
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                t!(
                    "NetGate · 应用网络访问控制",
                    "NetGate · App network control"
                )
                .into(),
            ));
            self.save();
        }
        if open_logs {
            let path = self.logger.dir().to_path_buf();
            self.open_path(&path);
        }
        if clear_all {
            self.settings_open = false;
            let critical: Vec<_> = self
                .entries
                .iter()
                .filter(|e| e.tier == Tier::Critical && blocked.contains(&e.id))
                .map(|e| (e.name.clone(), critical_warning(&e.path)))
                .collect();
            self.confirm = Some(Confirm {
                process: None,
                ids: blocked,
                block: false,
                headline: tf!(
                    "清理全部规则 · {blocked_count} 个应用",
                    "Remove all rules · {blocked_count} apps"
                ),
                details: vec![
                    t!(
                        "将关闭实时断网并删除 NetGate 的旧防火墙规则。限速设置保留。",
                        "Remove session blocks and old firewall rules. Keep bandwidth preferences."
                    )
                    .to_string(),
                    t!(
                        "其他程序和系统策略不变。",
                        "Other apps and system policies remain unchanged."
                    )
                    .to_string(),
                ],
                ack_required: !critical.is_empty(),
                critical,
                acked: false,
            });
        }
    }

    fn draw_confirm(&mut self, ctx: &egui::Context) {
        let Some(mut confirm) = self.confirm.take() else {
            return;
        };
        let pal = self.pal;
        let mut cancel = false;
        let mut proceed = false;

        egui::Window::new(t!("确认操作", "Confirm action"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(520.0);
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(&confirm.headline)
                        .size(14.0)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(8.0);
                for line in &confirm.details {
                    ui.label(egui::RichText::new(line).size(11.5).color(pal.dim));
                }

                if !confirm.critical.is_empty() {
                    ui.add_space(8.0);
                    egui::Frame::default()
                        .fill(pal.card)
                        .rounding(Rounding::same(R_MD))
                        .stroke(Stroke::new(1.0_f32, pal.block.gamma_multiply(0.6)))
                        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(t!(
                                    "系统关键进程 · 可能的后果",
                                    "Critical processes · Possible consequences"
                                ))
                                .size(11.5)
                                .strong()
                                .color(pal.block),
                            );
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical()
                                .max_height(148.)
                                .show(ui, |ui| {
                                    for (name, warning) in &confirm.critical {
                                        ui.label(
                                            egui::RichText::new(format!("• {name}"))
                                                .size(11.0)
                                                .strong()
                                                .color(pal.text),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!("   {warning}"))
                                                .size(10.5)
                                                .color(pal.dim),
                                        );
                                        ui.add_space(2.0);
                                    }
                                });
                        });
                }

                if confirm.ack_required {
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        widgets::checkbox(ui, "ack", &mut confirm.acked, true);
                        ui.label(
                            egui::RichText::new(t!(
                                "我已了解上述后果，仍要执行",
                                "I understand the risks and want to continue"
                            ))
                            .size(11.5)
                            .color(pal.warn),
                        );
                    });
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button(t!("取消", "Cancel")).clicked() {
                        cancel = true;
                    }
                    let (label, color) = if confirm.block {
                        (t!("确认阻断", "Block"), pal.block)
                    } else {
                        (t!("确认放行", "Unblock"), pal.ok)
                    };
                    let enabled = !confirm.ack_required || confirm.acked;
                    if ui
                        .add_enabled(
                            enabled,
                            egui::Button::new(egui::RichText::new(label).color(color)),
                        )
                        .clicked()
                    {
                        proceed = true;
                    }
                });
            });

        if proceed {
            if let Some(instance) = confirm.process {
                self.change_pid(&confirm.ids[0], instance, true);
                return;
            }
            self.pending_action = Some(Action {
                ids: confirm.ids.clone(),
                block: confirm.block,
                confirmed: true,
            });
        } else if cancel {
            // 用户主动取消
        } else {
            self.confirm = Some(confirm);
        }
    }

    fn draw_toasts(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|toast| toast.expire > self.now);
        if self.toasts.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let pal = self.pal;
        let toasts: Vec<(String, Color32)> = self
            .toasts
            .iter()
            .map(|t| (t.text.clone(), t.kind.color(&pal)))
            .collect();

        egui::Area::new(egui::Id::new("netgate-toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-18.0, -18.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (text, color) in toasts {
                    egui::Frame::default()
                        .fill(pal.panel)
                        .rounding(Rounding::same(R_MD))
                        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.7)))
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(text).size(11.5).color(color));
                        });
                    ui.add_space(4.0);
                }
            });
    }

    // ---------- 窗口尺寸 ----------

    fn sync_window_size(&mut self, ctx: &egui::Context) {
        let size = ctx.screen_rect().size();
        if size.x < 850. || size.y < 530. || ctx.input(|i| i.viewport().maximized.unwrap_or(false))
        {
            return;
        }
        let stored = self.store.data.settings.window_size;
        if (size.x - stored[0]).abs() > 2.0 || (size.y - stored[1]).abs() > 2.0 {
            self.store.data.settings.window_size = [size.x, size.y];
            self.size_dirty = Some(Instant::now());
        }
        if let Some(at) = self.size_dirty {
            if at.elapsed() > Duration::from_millis(900) {
                self.save();
                self.size_dirty = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(950).saturating_sub(at.elapsed()));
            }
        }
    }
}

impl eframe::App for NetGateApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.pump(ctx);
        self.background(ctx);
        if let Some(sample) = self.samples.as_ref().and_then(|rx| rx.try_recv().ok()) {
            if sample != self.processes {
                self.processes = sample;
                self.regroup();
                if self.apps_ok {
                    self.rebuild();
                }
            }
        }
        let was_modal = self.editor.is_some() || self.confirm.is_some();
        self.poll_controls(ctx);
        if !was_modal && (self.editor.is_some() || self.confirm.is_some()) {
            if let Some(tray) = &self.tray {
                if tray.hidden() {
                    tray.show();
                }
            }
        }
        if let Some(err) = self.engine.warning.take() {
            self.set_banner(Kind::Warn, t!("连接过滤提示", "Connection filter"), err);
        }
        if ctx.input(|i| i.viewport().close_requested()) && self.busy && !self.scanning {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.toast(
                Kind::Warn,
                t!(
                    "正在写入规则，请在操作完成后退出",
                    "Writing rules. Wait for the operation to finish before closing."
                ),
            );
        }
        if self.tray.as_ref().is_some_and(|tray| tray.hidden()) && self.now > 0.3 {
            return;
        }
        self.sync_window_size(ctx);
        theme::backdrop(ctx, &self.pal);
        self.draw_top(ctx);
        self.draw_bottom(ctx);
        self.draw_central(ctx);
        if self.confirm.is_none() && self.confirm_profiles.is_empty() {
            self.draw_settings(ctx);
        }
        self.draw_profiles(ctx);
        self.draw_confirm(ctx);
        self.draw_editor(ctx);
        self.dashboard(ctx);
        self.draw_toasts(ctx);

        if let Some(action) = self.pending_action.take() {
            self.change(action.ids, action.block, action.confirmed, true);
            ctx.request_repaint();
        }
        if self.busy || self.elevation.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
    }
}

// ---------- 列表绘制辅助 ----------

fn retain_visible(selected: &mut HashSet<String>, entries: &[AppEntry], indices: &[usize]) {
    if selected.is_empty() {
        return;
    }
    let visible: HashSet<_> = indices.iter().map(|&i| entries[i].id.as_str()).collect();
    selected.retain(|id| visible.contains(id.as_str()));
}

fn visible_indices(
    entries: &[AppEntry],
    search: &str,
    filter: Filter,
    show_system: bool,
) -> Vec<usize> {
    let needle = search.trim().to_lowercase();
    let mut out = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if !show_system && filter != Filter::Protected && entry.tier != Tier::Normal {
            continue;
        }
        let matched = match filter {
            Filter::All => true,
            Filter::Blocked => matches!(entry.state, NetState::Blocked | NetState::Drift),
            Filter::Allowed => entry.state == NetState::Allowed,
            Filter::Running => entry.running,
            Filter::Protected => entry.tier != Tier::Normal,
        };
        if !matched {
            continue;
        }
        if !needle.is_empty() {
            let hit = entry.name.to_lowercase().contains(&needle)
                || entry.path.to_lowercase().contains(&needle)
                || entry.publisher.to_lowercase().contains(&needle);
            if !hit {
                continue;
            }
        }
        out.push(idx);
    }
    out
}

fn draw_header(ui: &mut egui::Ui, pal: &Palette) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), HEADER_H),
        egui::Sense::hover(),
    );
    let inner = rect.shrink2(vec2(8.0, 0.0));
    let (sel, name, path, state, tier, act) = column_rects(inner);

    let painter = ui.painter();
    for (r, text) in [
        (name, t!("应用 / 进程", "App / process")),
        (path, t!("路径 / 实时网速", "Path / current rates")),
        (state, t!("规则状态", "Status")),
        (tier, t!("定时 / 限速 / 热键", "Controls")),
        (act, t!("断网开关", "Block")),
    ] {
        let (pos, align) = if r == act {
            (r.center(), Align2::CENTER_CENTER)
        } else {
            (r.left_center(), Align2::LEFT_CENTER)
        };
        painter.text(pos, align, text, FontId::proportional(12.5), pal.dim);
    }
    let _ = sel;
    painter.rect_filled(
        Rect::from_min_max(
            pos2(inner.left(), rect.bottom() - 0.5),
            pos2(inner.right(), rect.bottom()),
        ),
        Rounding::same(0.5),
        pal.border,
    );
}

/// 返回 (选择列, 应用列, 路径列, 状态列, 类型列, 操作列)
fn column_rects(inner: Rect) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let mut x = inner.left();
    let sel = Rect::from_min_size(pos2(x, inner.top()), vec2(C_SEL, inner.height()));
    x += C_SEL;
    let width = (inner.width() * 0.265).clamp(192., 340.);
    let name = Rect::from_min_size(pos2(x, inner.top()), vec2(width, inner.height()));
    x += width;

    let act = Rect::from_min_size(
        pos2(inner.right() - C_ACT, inner.top()),
        vec2(C_ACT, inner.height()),
    );
    let tier = Rect::from_min_size(
        pos2(act.left() - COL_GAP - C_TIER, inner.top()),
        vec2(C_TIER, inner.height()),
    );
    let state = Rect::from_min_size(
        pos2(tier.left() - COL_GAP - C_STATE, inner.top()),
        vec2(C_STATE, inner.height()),
    );
    let path_left = x.max(inner.left());
    let path_right = (state.left() - COL_GAP).max(path_left + 40.0);
    let path = Rect::from_min_max(
        pos2(path_left, inner.top()),
        pos2(path_right, inner.bottom()),
    );
    (sel, name, path, state, tier, act)
}

fn draw_process(
    ui: &mut egui::Ui,
    proc: &Process,
    editable: bool,
    p: &Palette,
    policy: Option<&crate::traffic::Policy>,
    usage: Option<Usage>,
) -> bool {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), egui::Sense::hover());
    let (_, name, path, state, tier, act) = column_rects(rect.shrink2(vec2(8., 0.)));
    let paint = ui.painter();
    let on = policy.is_some_and(|r| r.blocks(proc.id));
    paint.rect_filled(
        rect.shrink(1.),
        10.,
        if response.hovered() {
            p.card_hover
        } else {
            p.chip
        },
    );
    let mid = name.left_center() + vec2(9., 0.);
    paint.line_segment(
        [mid - vec2(0., 24.), mid + vec2(0., 24.)],
        Stroke::new(1_f32, p.border),
    );
    paint.line_segment([mid, mid + vec2(13., 0.)], Stroke::new(1_f32, p.border));
    let text = |r: Rect, x: f32, y: f32, s: &str, fg: Color32, size: f32| {
        paint.with_clip_rect(ui.clip_rect().intersect(r)).text(
            r.left_center() + vec2(x, y),
            Align2::LEFT_CENTER,
            s,
            FontId::proportional(size),
            fg,
        );
    };
    text(name, 30., -9., base_name(&proc.path), p.text, 13.);
    text(
        name,
        30.,
        10.,
        &tf!(
            "PID {}   ·   父进程 {}",
            "PID {}   ·   Parent {}",
            proc.id.pid,
            proc.parent
        ),
        p.dim,
        11.,
    );
    text(
        path,
        0.,
        if usage.is_some() { -9. } else { 0. },
        &proc.path,
        p.dim,
        12.,
    );
    if let Some(u) = usage {
        text(path, 0., 10., &dashboard::speeds(u), p.accent, 11.5);
    }
    text(tier, 0., -9., &format!("TCP  {}", proc.tcp), p.text, 12.);
    text(
        tier,
        0.,
        9.,
        &tf!("本机  {}", "Local  {}", proc.local),
        p.dim,
        11.,
    );
    draw_pill_at(
        ui,
        state.left_center(),
        if on {
            t!("已阻断", "Blocked")
        } else {
            t!("未阻断", "Unblocked")
        },
        if on { p.block } else { p.dim },
        p.card,
        12.,
    );
    response.on_hover_text(tf!(
        "{}\n连接数是系统快照，已有连接不代表仍在传输。",
        "{}\nConnection counts are snapshots and may include inactive sockets.",
        proc.path
    ));
    let action = widgets::switch(
        ui,
        act,
        &format!("pid-{}-{}", proc.id.pid, proc.id.born),
        on,
        editable,
        p,
    )
    .on_hover_text(t!(
        "只切换此 PID，进程退出后自动失效",
        "Only this instance, until it exits"
    ));
    editable && action.clicked()
}

fn draw_row(
    ui: &mut egui::Ui,
    entry: &AppEntry,
    editable: bool,
    selection: &mut HashSet<String>,
    p: &Palette,
    policy: Option<&crate::traffic::Policy>,
    edit_id: &mut Option<String>,
    count: usize,
    expanded: &mut HashSet<String>,
    usage: Option<Usage>,
) -> Option<Action> {
    let (row, resp) =
        ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), egui::Sense::hover());
    let mut selected = selection.contains(&entry.id);
    let rect = row.shrink2(vec2(0., 1.));
    if selected || resp.hovered() {
        ui.painter()
            .rect_filled(rect, 13., if selected { p.selection } else { p.card });
    }
    let (sel, mut name, path, state, tier, act) = column_rects(rect.shrink2(vec2(8., 0.)));
    if count > 0 {
        let open = expanded.contains(&entry.id);
        let c = name.left_center() + vec2(9., 0.);
        let a = if open { vec2(4., -2.) } else { vec2(-2., 4.) };
        let b = if open { vec2(-4., -2.) } else { vec2(-2., -4.) };
        let tip = if open { vec2(0., 2.) } else { vec2(2., 0.) };
        ui.painter().add(egui::Shape::line(
            vec![c + a, c + tip, c + b],
            Stroke::new(1.8_f32, p.accent),
        ));
        if ui
            .interact(
                name,
                ui.id().with(("expand", &entry.id)),
                egui::Sense::click(),
            )
            .on_hover_text(t!("展开或收起独立进程", "Expand or collapse processes"))
            .clicked()
        {
            if !expanded.remove(&entry.id) {
                expanded.insert(entry.id.clone());
            }
        }
    }
    name.min.x += 22.;
    let check = Rect::from_center_size(sel.center(), Vec2::splat(26.));
    if widgets::checkbox_at(ui, check, ("sel", &entry.id), &mut selected, true).changed() {
        if selected {
            selection.insert(entry.id.clone());
        } else {
            selection.remove(&entry.id);
        }
    }
    let painter = ui.painter();
    painter.line_segment(
        [
            pos2(name.left(), row.bottom()),
            pos2(act.right(), row.bottom()),
        ],
        Stroke::new(0.6_f32, p.border),
    );
    let c = name.left_center() + vec2(16., 0.);
    let hues = [
        (45, 142, 241),
        (119, 103, 220),
        (18, 155, 143),
        (62, 112, 191),
        (214, 111, 57),
        (194, 86, 152),
    ];
    let (r, g, b) = hues[entry
        .name
        .bytes()
        .fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize))
        % hues.len()];
    let badge = Rect::from_center_size(c, Vec2::splat(32.));
    painter.rect(
        badge,
        10.,
        Color32::from_rgb(r, g, b),
        Stroke::new(1_f32, Color32::from_white_alpha(91)),
    );
    painter.rect_filled(
        badge.shrink(1.).with_max_y(c.y + 2.),
        egui::Rounding {
            nw: 9.,
            ne: 9.,
            sw: 1.,
            se: 1.,
        },
        Color32::from_white_alpha(9),
    );
    let letter = entry
        .name
        .chars()
        .find(|ch| ch.is_alphanumeric())
        .unwrap_or('·')
        .to_uppercase()
        .to_string();
    painter.text(
        c,
        Align2::CENTER_CENTER,
        letter,
        FontId::proportional(17.),
        Color32::WHITE,
    );
    if entry.running {
        painter.circle(
            c + vec2(13., 12.),
            4.5,
            Color32::from_rgb(40, 214, 151),
            Stroke::new(1.5_f32, p.panel),
        );
    }
    let mut hint = format!(
        "{}\n{}\n{}",
        entry.path,
        entry.source.label(),
        if entry.running {
            t!("正在运行", "Running")
        } else {
            t!("未运行", "Stopped")
        }
    );
    if let Some(err) = &entry.error {
        hint.push_str(&tf!(
            "\n上次操作失败：{err}",
            "\nLast operation failed: {err}"
        ));
    }
    if let Some(rule) = &entry.rule {
        hint.push_str(&format!("\n{}", rule.name));
    }
    let label = |rect: Rect, text: &str, color: Color32, size: f32| {
        let galley = painter.layout_no_wrap(text.to_owned(), FontId::proportional(size), color);
        let mut start = rect.left_center();
        start.y -= galley.size().y * 0.5;
        if galley.size().x > rect.width() {
            let mut clip = rect;
            clip.max.x -= 14.;
            painter
                .with_clip_rect(clip.intersect(ui.clip_rect()))
                .galley(start, galley, color);
            painter.text(
                clip.right_center(),
                Align2::LEFT_CENTER,
                "…",
                FontId::proportional(size),
                color,
            );
        } else {
            painter.galley(start, galley, color);
        }
    };
    let mut title = name;
    title.min.x += 43.;
    title.max.x -= 10.;
    let subtitle = if entry.publisher.is_empty() {
        base_name(&entry.path)
    } else {
        &entry.publisher
    };
    let caption = if count == 0 {
        entry.name.clone()
    } else {
        format!("{}  ({count})", entry.name)
    };
    label(title.translate(vec2(0., -9.)), &caption, p.text, 14.5);
    label(
        title.translate(vec2(0., 10.)),
        if entry.tier == Tier::Normal {
            subtitle
        } else {
            entry.tier.label()
        },
        if entry.tier == Tier::Normal {
            p.dim
        } else {
            p.warn
        },
        11.5,
    );
    if let Some(u) = usage {
        label(path.translate(vec2(0., -9.)), &entry.path, p.dim, 12.);
        label(
            path.translate(vec2(0., 10.)),
            &dashboard::speeds(u),
            if u.rate == [0, 0] { p.dim } else { p.accent },
            12.,
        );
        hint.push_str(&format!(
            "\n↑ {}   ↓ {}",
            bytes(u.total[0]),
            bytes(u.total[1])
        ));
    } else {
        label(path, &entry.path, p.dim, 12.5);
    }
    let limit = policy.is_some_and(|p| p.limit);
    let resp = ui.interact(
        tier,
        ui.id().with(("control", &entry.id)),
        egui::Sense::click(),
    );
    let button = Rect::from_center_size(tier.center(), vec2(94., 29.));
    painter.rect(
        button,
        15.,
        if resp.hovered() { p.card_hover } else { p.card },
        Stroke::new(1_f32, p.border),
    );
    painter.text(
        button.center(),
        Align2::CENTER_CENTER,
        if limit {
            t!("限速中", "Limited")
        } else {
            t!("定时 · 限速", "Configure")
        },
        FontId::proportional(12.5),
        if limit { p.accent } else { p.text },
    );
    if resp.clicked() {
        *edit_id = Some(entry.id.clone());
    }
    if let Some(p) = policy {
        resp.on_hover_text(tf!(
            "上传 {} B/s   下载 {} B/s（0 不限）",
            "Upload {} B/s   Download {} B/s (0 unlimited)",
            p.rate[0],
            p.rate[1]
        ));
    }
    hint.push_str(&format!("\n{}", entry.tier.label()));
    ui.interact(
        if count > 0 { path } else { name.union(path) },
        ui.id().with(("name", &entry.id)),
        egui::Sense::hover(),
    )
    .on_hover_text(hint);
    let color = match entry.state {
        NetState::Blocked => p.block,
        NetState::Allowed => p.ok,
        NetState::Drift => p.warn,
        NetState::Unknown => p.dim,
    };
    let timer;
    let text = if entry.pending {
        t!("处理中…", "Pending…")
    } else if let Some(n) = policy.and_then(|r| r.remaining(Instant::now())) {
        timer = format!(
            "{} {}:{:02}",
            if policy.unwrap().exceptions.is_empty() {
                t!("恢复", "Resume")
            } else {
                t!("部分", "Partial")
            },
            n / 60,
            n % 60
        );
        &timer
    } else if policy.is_some_and(|r| !r.exceptions.is_empty()) {
        t!("部分断网", "Partial")
    } else if policy.is_some_and(|r| r.blocked) {
        t!("整组断网", "Group blocked")
    } else if entry.state == NetState::Blocked {
        t!("防火墙规则", "Firewall rule")
    } else if limit {
        t!("限速中", "Limited")
    } else if entry.state == NetState::Drift {
        entry.rule_status.label()
    } else {
        entry.state.label()
    };
    draw_pill_at(
        ui,
        state.left_center(),
        text,
        color,
        color.gamma_multiply(if p.dark { 0.115 } else { 0.09 }),
        12.,
    );
    ui.interact(
        state,
        ui.id().with(("status", &entry.id)),
        egui::Sense::hover(),
    )
    .on_hover_text(format!(
        "{}\n{}",
        if policy.is_some_and(|r| r.blocked) {
            t!(
                "当前会话已阻断 TCP / UDP",
                "TCP and UDP blocked for this session"
            )
        } else {
            entry.state.hint()
        },
        entry.rule_status.hint()
    ));
    let enabled = editable && !entry.pending;
    let on = policy.is_some_and(|r| r.blocked);
    let tip = if !enabled {
        t!(
            "只读或任务处理中。修改规则需要管理员权限。",
            "Busy or read only. Administrator rights required."
        )
    } else if on {
        t!("解除 NetGate 阻断", "Remove NetGate block")
    } else if entry.state == NetState::Drift {
        t!("重新应用阻断规则", "Reapply block")
    } else {
        t!(
            "阻断整个应用及配套进程，退出 NetGate 后恢复",
            "Block this app and its helpers until NetGate exits"
        )
    };
    let response = widgets::switch(ui, act, &entry.id, on, enabled, p).on_hover_text(tip);
    if enabled && response.clicked() {
        return Some(Action {
            ids: vec![entry.id.clone()],
            block: !on,
            confirmed: false,
        });
    }
    None
}

/// 在指定位置画一枚胶囊，返回其宽度。
fn draw_pill_at(
    ui: &mut egui::Ui,
    left_center: egui::Pos2,
    text: &str,
    fg: Color32,
    bg: Color32,
    size: f32,
) -> f32 {
    let font = FontId::proportional(size);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let w = galley.size().x + 18.0;
    let h = (galley.size().y + 6.0).max(18.0);
    let rect = Rect::from_min_size(pos2(left_center.x, left_center.y - h * 0.5), vec2(w, h));
    ui.painter().rect_filled(rect, Rounding::same(h * 0.5), bg);
    ui.painter().galley(
        pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg,
    );
    w
}

#[allow(clippy::too_many_arguments)]
fn make_entry(
    name: &str,
    path: &str,
    publisher: Option<&str>,
    source: Source,
    running: bool,
    rule: Option<&RuleInfo>,
    store: &Store,
    self_exe: &str,
    rules_ok: bool,
) -> AppEntry {
    let id = rule.map(id_from_rule).unwrap_or_else(|| stable_id(path));
    let wanted = store.want_block(&id);

    let rule_status = if !rules_ok {
        RuleStatus::Unreadable
    } else {
        match rule {
            Some(r) if r.block && r.enabled => RuleStatus::Active,
            Some(r) if r.block => RuleStatus::Disabled,
            Some(_) => RuleStatus::NotManaged,
            None => {
                if wanted {
                    RuleStatus::Missing
                } else {
                    RuleStatus::NotManaged
                }
            }
        }
    };

    let state = if !rules_ok {
        NetState::Unknown
    } else {
        match rule_status {
            RuleStatus::Active => NetState::Blocked,
            RuleStatus::Missing => NetState::Drift,
            RuleStatus::Disabled => NetState::Drift,
            _ => NetState::Allowed,
        }
    };

    let display = {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            let base = base_name(path);
            base.strip_suffix(".exe")
                .or_else(|| base.strip_suffix(".EXE"))
                .unwrap_or(base)
                .to_string()
        } else {
            trimmed.to_string()
        }
    };

    AppEntry {
        id,
        name: display,
        path: path.to_string(),
        publisher: publisher.unwrap_or("").to_string(),
        source,
        running,
        tier: classify(path, publisher, self_exe),
        state,
        rule_status,
        rule: rule.cloned(),
        wanted_block: wanted,
        pending: false,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    fn setup(case: &str) -> (NetGateApp, Receiver<Job>) {
        let dir = std::env::temp_dir().join(format!("netgate-{}-{case}", std::process::id()));
        let store = Store {
            path: dir.join("state.json"),
            dir: dir.clone(),
            data: Default::default(),
            load_error: None,
        };
        let (jobs, read) = channel();
        let mut app = NetGateApp::new(
            store,
            Arc::new(Logger::new(dir).unwrap()),
            true,
            jobs,
            channel().1,
        );
        app.status = Some(Status {
            elevated: true,
            has_net_security: true,
            ..Default::default()
        });
        app.apps_ok = true;
        app.rules_ok = true;
        for name in ["foo.exe", "bar.exe", "svchost.exe"] {
            app.cands.push(Candidate {
                name: name.into(),
                install: None,
                path: format!(r"C:\Apps\{name}"),
                publisher: None,
                source: Source::Registry,
                running: false,
            });
        }
        app.rebuild();
        (app, read)
    }

    #[test]
    fn filtering_removes_hidden_selections_and_protected_tab_works() {
        let (mut app, _) = setup("filter");
        app.selection = app.entries.iter().map(|e| e.id.clone()).collect();
        let rows = visible_indices(&app.entries, "Foo", Filter::All, false);
        retain_visible(&mut app.selection, &app.entries, &rows);
        assert_eq!(app.selection.len(), 1);
        assert!(app.selection.contains(&stable_id(r"C:\Apps\foo.exe")));
        assert_eq!(
            visible_indices(&app.entries, "", Filter::Protected, false).len(),
            1
        );
        app.rules_ok = false;
        app.rebuild();
        assert!(visible_indices(&app.entries, "", Filter::Allowed, true).is_empty());
    }

    #[test]
    fn failed_operation_never_reverses_previous_intent() {
        let (mut app, read) = setup("failure");
        let path = r"C:\Apps\foo.exe";
        let id = stable_id(path);
        for block in [true, false] {
            app.store.set_desired(&id, path, "foo", block);
            app.rebuild();
            app.request_set(vec![id.clone()], block, false);
            assert!(matches!(read.try_recv(), Ok(Job::SetStates { .. })));
            app.handle(Event::OpResult {
                id: id.clone(),
                path: path.into(),
                name: "foo".into(),
                block,
                ok: false,
                error: Some("mock error".into()),
            });
            assert_eq!(app.store.want_block(&id), block);
            assert!(!app.entries.iter().find(|e| e.id == id).unwrap().pending);
            app.handle(Event::Busy(false));
        }
    }

    #[test]
    fn editing_requires_admin_and_critical_confirmation() {
        let (mut app, read) = setup("confirm");
        app.status.as_mut().unwrap().elevated = false;
        app.request_set(vec![stable_id(r"C:\Apps\foo.exe")], true, false);
        assert!(!app.busy);
        app.status.as_mut().unwrap().elevated = true;
        app.store.data.settings.confirm_system = false;
        app.request_set(vec![stable_id(r"C:\Apps\svchost.exe")], true, false);
        assert!(app.confirm.take().unwrap().ack_required);
        app.request_set(
            vec![stable_id(r"C:\Apps\bar.exe"), stable_id(r"C:\Apps\foo.exe")],
            true,
            false,
        );
        assert!(app.confirm.is_some());
        assert!(read.try_recv().is_err());
    }

    #[test]
    fn auto_repair_excludes_critical_system_and_missing_apps() {
        let (mut app, read) = setup("repair");
        app.store.data.settings.auto_repair = true;
        app.cands[1].publisher = Some("Microsoft Corporation".into());
        for path in [
            r"C:\Apps\foo.exe",
            r"C:\Apps\bar.exe",
            r"C:\Apps\svchost.exe",
            r"C:\Apps\gone.exe",
        ] {
            app.store.set_desired(&stable_id(path), path, "test", true);
        }
        app.rebuild();
        assert_eq!(app.entries.len(), 4);
        app.maybe_auto_repair();
        let Job::SetStates { targets, .. } = read.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "foo.exe");
    }
    #[test]
    fn disconnected_worker_does_not_leave_pending_actions() {
        let (mut app, read) = setup("disconnect");
        drop(read);
        let id = stable_id(r"C:\Apps\foo.exe");
        app.request_set(vec![id.clone()], true, false);
        assert!(!app.store.want_block(&id));
        assert!(!app.busy && app.entries.iter().all(|e| !e.pending));
    }

    #[test]
    fn successful_change_survives_rebuild_and_updates_tooltip() {
        let (mut app, _) = setup("success");
        let path = r"C:\Apps\foo.exe";
        let id = stable_id(path);
        for block in [true, false] {
            app.handle(Event::OpResult {
                id: id.clone(),
                path: path.into(),
                name: "foo".into(),
                block,
                ok: true,
                error: None,
            });
            app.rebuild();
            let row = app.entries.iter().find(|e| e.id == id).unwrap();
            assert_eq!(row.rule.is_some(), block);
            assert_eq!(row.state == NetState::Blocked, block);
            assert_eq!(app.store.want_block(&id), block);
        }
        std::fs::remove_file(&app.store.path).unwrap();
    }
}
#[path = "controls.rs"]
mod controls;
