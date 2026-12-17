use super::*;
pub(super) fn speeds(u: Usage) -> String {
    format!("↑ {}/s    ↓ {}/s", bytes(u.rate[0]), bytes(u.rate[1]))
}
pub(super) fn preferences(
    ui: &mut egui::Ui,
    s: &mut crate::store::Settings,
    check: &mut updates::Check,
    has_tray: bool,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.strong("NetGate");
        ui.label(format!("v{}", updates::VERSION));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            changed |= ui
                .selectable_value(&mut s.english, true, "English")
                .changed();
            changed |= ui
                .selectable_value(&mut s.english, false, "简体中文")
                .changed();
        });
    });
    ui.horizontal(|ui| {
        ui.label(t!("主题色", "Accent"));
        for rgb in [
            [0, 89, 190],
            [0, 115, 109],
            [107, 73, 202],
            [182, 49, 97],
            [167, 80, 0],
            [56, 80, 112],
        ] {
            let c = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
            let (r, res) = ui.allocate_exact_size(Vec2::splat(24.), egui::Sense::click());
            ui.painter().circle_filled(r.center(), 9., c);
            if s.accent == rgb {
                ui.painter()
                    .circle_stroke(r.center(), 11.5, Stroke::new(1.4_f32, c));
            }
            if res.clicked() {
                s.accent = rgb;
                changed = true;
            }
        }
        changed |= ui.color_edit_button_srgb(&mut s.accent).changed();
    });
    if has_tray {
        changed |= ui
            .checkbox(
                &mut s.tray,
                t!("最小化时收至系统托盘", "Minimize to the system tray"),
            )
            .changed();
    } else {
        ui.small(t!(
            "系统托盘不可用，最小化时保留任务栏图标",
            "Tray unavailable. Minimize keeps the taskbar icon."
        ));
    }
    changed |= ui
        .checkbox(
            &mut s.monitor,
            t!(
                "统计本次运行的网速和流量",
                "Track app speeds and traffic during this session"
            ),
        )
        .changed();
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(t!("GitHub 仓库", "GitHub repo"));
        if ui
            .add(
                egui::TextEdit::singleline(&mut s.repo)
                    .desired_width(192.)
                    .hint_text("owner/NetGate")
                    .char_limit(140),
            )
            .changed()
        {
            changed = true;
            s.auto_update = false;
            *check = Default::default();
        }
        if ui
            .add_enabled(
                updates::valid(&s.repo) && !matches!(check.status, Some(updates::Status::Checking)),
                egui::Button::new(t!("检查更新", "Check now")),
            )
            .clicked()
        {
            check.start(&s.repo, ui.ctx());
        }
    });
    if updates::valid(&s.repo) {
        changed |= ui
            .checkbox(
                &mut s.auto_update,
                t!(
                    "启动时检查正式版，只提示不安装",
                    "Check for stable releases at startup. Notify only."
                ),
            )
            .changed();
        match &check.status {
            Some(updates::Status::Checking) => {
                ui.small(t!("查询中…", "Checking…"));
            }
            Some(updates::Status::Latest) => {
                ui.small(t!("已是最新版本", "Up to date"));
            }
            Some(updates::Status::Failed) => {
                ui.small(t!(
                    "查询失败，请检查网络、仓库名称或正式版发布记录。",
                    "Check your connection, repository and published releases."
                ));
            }
            Some(updates::Status::New(v)) => {
                ui.hyperlink_to(
                    format!("{} {v} ↗", t!("查看新版", "View release")),
                    format!("https://github.com/{}/releases/latest", s.repo),
                );
            }
            _ => {}
        }
    } else {
        ui.small(t!(
            "填入公开仓库的 用户名/仓库名 后可检查更新。留空不会联网。",
            "Enter owner/repo for public releases. Leave blank to disable checks."
        ));
    }
    changed
}
impl NetGateApp {
    pub(super) fn background(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        match self.engine.expire(now) {
            Ok(list) if !list.is_empty() => {
                self.rebuild();
                for key in list {
                    let verb = t!("定时阻断已解除", "Timed block ended");
                    self.toast(Kind::Ok, format!("{} · {verb}", base_name(&key)));
                    self.log_local(verb, key, true, "TCP / UDP");
                }
            }
            Err(err) => self.set_banner(Kind::Err, t!("定时恢复失败", "Timer failed"), err),
            _ => {}
        }
        if self.updates.poll() {
            self.set_banner(
                Kind::Info,
                t!("有新版本", "Update available"),
                t!(
                    "打开设置查看 GitHub 发布页",
                    "Open Settings to view the release"
                ),
            );
        }
        let enabled = self.store.data.settings.monitor;
        if !enabled {
            self.monitor_failed = false;
            if self.monitor.take().is_some() {
                self.stats.zero_rates();
            }
            return;
        }
        if self.monitor.is_none()
            && !self.monitor_failed
            && self.status.as_ref().is_some_and(|s| s.elevated)
        {
            match Monitor::start() {
                Ok(m) => {
                    self.monitor = Some(m);
                    self.sampled = Instant::now();
                }
                Err(e) => {
                    self.monitor_failed = true;
                    self.set_banner(
                        Kind::Warn,
                        t!("流量统计不可用", "Traffic monitor unavailable"),
                        e,
                    );
                }
            }
        }
        if let Some(err) = self.monitor.as_mut().and_then(Monitor::error) {
            self.monitor = None;
            self.monitor_failed = true;
            self.stats.zero_rates();
            self.set_banner(
                Kind::Warn,
                t!("流量统计已停止", "Traffic monitor stopped"),
                err,
            );
        }
        if let Some(m) = &self.monitor {
            let elapsed = now.saturating_duration_since(self.sampled);
            if elapsed >= Duration::from_secs(1) {
                self.stats.sample(&self.groups, m.drain(), elapsed);
                self.sampled = now;
            }
            ctx.request_repaint_after(
                Duration::from_secs(1).saturating_sub(self.sampled.elapsed()),
            );
        }
    }
    pub(super) fn dashboard(&mut self, ctx: &egui::Context) {
        if !self.stats_open {
            return;
        }
        let mut open = true;
        let pal = self.pal;
        let mut clear = false;
        let mut retry = false;
        let stats = &self.stats;
        egui::Window::new(t!("流量统计","Traffic")).id(egui::Id::new("traffic")).open(&mut open)
            .resizable(false).collapsible(false).default_width(620.)
            .anchor(Align2::CENTER_CENTER,Vec2::ZERO)
            .show(ctx,|ui|{
                ui.set_width(620.);
                ui.horizontal(|ui|{
                    ui.strong(t!("本次运行","This session"));
                    ui.colored_label(pal.accent,format!("↑ {}    {}/s",bytes(stats.all.total[0]),bytes(stats.all.rate[0])));
                    ui.colored_label(pal.ok,format!("↓ {}    {}/s",bytes(stats.all.total[1]),bytes(stats.all.rate[1])));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                        clear=ui.small_button(t!("清零","Reset")).clicked();
                    });
                });
                if self.monitor.is_some() {
                    let (r,_)=ui.allocate_exact_size(vec2(ui.available_width(),96.),egui::Sense::hover());
                    let paint=ui.painter();
                    paint.rect_filled(r,12.,pal.card);
                    let plot=r.shrink2(vec2(12.,10.));
                    for i in 0..=3{
                        let y=plot.bottom()-plot.height()*i as f32/3.;
                        paint.line_segment([pos2(plot.left(),y),pos2(plot.right(),y)],Stroke::new(0.5_f32,pal.border));
                    }
                    let max=stats.history.iter().flatten().copied().max().unwrap_or_default().max(1) as f32;
                    for (dir,color) in [(0,pal.accent),(1,pal.ok)]{
                        let pts:Vec<_>=stats.history.iter().rev().enumerate().map(|(i,v)|pos2(plot.right()-i as f32/59.*plot.width(),plot.bottom()-v[dir] as f32/max*plot.height())).collect();
                        if pts.len()>1 {paint.add(egui::Shape::line(pts,Stroke::new(1.8_f32,color)));}
                    }
                    ui.small(t!("最近 60 次采样   ·   按应用累计，含回环和重传，可能高于网卡流量。","Last 60 samples   ·   App totals include loopback and retries, so they may exceed NIC traffic."));
                }else if self.monitor_failed {
                    retry=ui.button(t!("重新启动统计","Retry monitor")).clicked();
                }else{
                    ui.label(t!("统计未开启。请确认已授权管理员权限并在设置中开启统计。","Monitoring is off. Run as administrator and enable it in Settings."));
                }
                ui.separator();
                let mut rows:Vec<_>=stats.apps.iter().collect();
                rows.sort_by_key(|(_,v)|std::cmp::Reverse(v.total.iter().sum::<u64>()));
                if rows.is_empty(){ui.label(t!("等待可识别的应用流量…","Waiting for identifiable app traffic…"));}
                else{
                    let labels:std::collections::HashMap<_,_>=self.entries.iter().map(|e|(norm_path(&e.path),e.name.as_str())).collect();
                    let row=|ui:&mut egui::Ui, name:&str,speed:&str,up:&str,down:&str,path:&str|{
                        ui.horizontal(|ui|{
                            for (w,s) in [(177.,name),(201.,speed),(102.,up),(102.,down)]{
                                ui.add_sized([w,26.],egui::Label::new(egui::RichText::new(s).size(12.)).truncate()).on_hover_text(path);
                            }
                        });
                    };
                    row(ui,t!("应用","App"),t!("实时网速","Current rates"),t!("累计上传","Sent"),t!("累计下载","Received"),"");
                    egui::ScrollArea::vertical().max_height((ctx.screen_rect().height()-320.).clamp(80.,340.)).show_rows(ui,26.,rows.len(),|ui,range|{
                        for i in range {
                            let (path,u)=rows[i];
                            row(ui,labels.get(path).copied().unwrap_or_else(||base_name(path)),&speeds(*u),&bytes(u.total[0]),&bytes(u.total[1]),path);
                        }
                    });
                }
            });
        self.stats_open = open;
        if retry {
            self.monitor_failed = false;
        }
        if clear {
            if let Some(m) = &self.monitor {
                m.drain();
            }
            self.stats = Stats::default();
            self.sampled = Instant::now();
        }
    }
}
