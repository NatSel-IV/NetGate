use super::*;
impl NetGateApp {
    pub(super) fn edit(&mut self, id: &str) {
        let Some(e) = self.entries.iter().find(|e| e.id == id) else {
            return;
        };
        let mut profile = self
            .store
            .data
            .controls
            .get(id)
            .cloned()
            .unwrap_or_default();
        profile.path = e.path.clone();
        profile.name = e.name.clone();
        let enabled = self
            .engine
            .rules
            .get(&norm_path(&e.path))
            .is_some_and(|r| r.limit);
        self.editor = Some(Editor {
            profile,
            enabled,
            error: String::new(),
            critical: e
                .tier
                .needs_confirm(self.store.data.settings.confirm_system),
            ack: false,
        });
    }
    fn apply_editor(&mut self, d: &Editor) -> Result<(), String> {
        let mut p = d.profile.clone();
        let id = stable_id(&p.path);
        if !self.can_edit() {
            return Err(t!(
                "请等待启动完成，或检查管理员权限和配置文件",
                "Wait for startup or check permissions and configuration"
            )
            .into());
        }
        if d.enabled && p.rate == [0, 0] {
            return Err(t!(
                "请填写至少一个方向的限速，最低 1 B/s",
                "Set at least one limit of 1 B/s or more"
            )
            .into());
        }
        if d.critical && !d.ack && (d.enabled || p.keys.iter().any(|k| !k.trim().is_empty())) {
            return Err(t!(
                "请先确认操作系统组件的风险",
                "Acknowledge system component risks first"
            )
            .into());
        }
        for k in &mut p.keys {
            *k = k.trim().into()
        }
        let mut profiles = self.store.data.controls.clone();
        if p.seconds == 0 && p.rate == [0, 0] && p.keys.iter().all(String::is_empty) {
            profiles.remove(&id);
        } else {
            profiles.insert(id, p.clone());
        }
        let keys = self
            .keys
            .as_ref()
            .ok_or(t!("快捷键服务不可用", "Hotkeys unavailable"))?;
        keys.set(&profiles)?;
        let before = self.engine.rules.clone();
        let mut next = before.clone();
        let r = next.entry(norm_path(&p.path)).or_default();
        r.sync(&norm_path(&p.path), &self.groups);
        r.limit = d.enabled;
        r.rate = p.rate;
        if let Err(e) = self.engine.apply(next) {
            let _ = keys.set(&self.store.data.controls);
            return Err(e);
        }
        let old = std::mem::replace(&mut self.store.data.controls, profiles);
        if let Err(e) = self.store.save() {
            self.store.data.controls = old;
            let _ = keys.set(&self.store.data.controls);
            let _ = self.engine.apply(before);
            return Err(e);
        }
        self.toast(
            Kind::Ok,
            tf!(
                "{} · 已保存，限速{}",
                "{} · Saved, limits {}",
                p.name,
                if d.enabled {
                    t!("开启", "On")
                } else {
                    t!("关闭", "Off")
                }
            ),
        );
        Ok(())
    }
    pub(super) fn draw_editor(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.editor.take() else {
            return;
        };
        let mut save = false;
        let mut cancel = false;
        let mut start = false;
        let pal = self.pal;
        egui::Window::new(t!("定时断网、限速与快捷键","Timer, limits and hotkeys"))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .default_width(490.)
            .vscroll(true)
            .max_height((ctx.screen_rect().height()-90.).max(310.))
            .show(ctx, |ui| {
                ui.set_width(490.);
                ui.label(egui::RichText::new(&d.profile.name).size(18.).strong());
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&d.profile.path)
                            .size(12.)
                            .color(pal.dim),
                    )
                    .truncate(),
                )
                .on_hover_text(&d.profile.path);
                ui.separator();
                ui.horizontal(|ui|{
                    ui.label(t!("整组断网后自动恢复","Resume group after"));
                    ui.add(egui::DragValue::new(&mut d.profile.seconds).range(0..=86400).suffix(t!(" 秒"," sec")));
                    for (n,name) in [(0,t!("手动","Manual")),(5,"5 s"),(30,"30 s"),(300,"5 min")]{
                        if ui.small_button(name).clicked(){d.profile.seconds=n;}
                    }
                });
                ui.small(t!("0 表示手动恢复。时长用于下次整组开关或快捷键。","0 means manual resume. Applies to the next group toggle or hotkey."));
                ui.separator();
                ui.checkbox(&mut d.enabled, t!("启用限速","Enable limits"));
                ui.label(
                    egui::RichText::new(t!("每秒字节数 · 0 表示该方向不限速，1 KiB/s = 1024 B/s","Bytes per second · 0 for unlimited, 1 KiB/s = 1024 B/s"))
                        .size(12.)
                        .color(pal.dim),
                );
                for (i, label) in [t!("上传","Upload"), t!("下载","Download")].iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(*label);
                        let v = &mut d.profile.rate[i];
                        ui.add(
                            egui::DragValue::new(v)
                                .range(0..=1_000_000_000u64)
                                .speed(1.)
                                .suffix(" B/s"),
                        );
                        for (n, s) in [
                            (0, t!("不限","Off")),
                            (1, "1 B/s"),
                            (102400, "100 KiB/s"),
                            (1048576, "1 MiB/s"),
                        ] {
                            if ui.small_button(s).clicked() {
                                *v = n;
                            }
                        }
                    });
                }
                ui.label(
                    egui::RichText::new(t!("极低速可能超时。断网优先，恢复联网后继续原限速。","Low rates may time out. Limits resume after unblocking."))
                        .size(12.)
                        .color(pal.warn),
                );
                ui.separator();
                for (i, label) in [t!("断网 / 恢复","Block / resume"), t!("限速 / 取消","Limit / resume")].iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(*label);
                        ui.add(
                            egui::TextEdit::singleline(&mut d.profile.keys[i])
                                .desired_width(250.)
                                .hint_text(t!("未设置","Unassigned")),
                        );
                        if ui.small_button(t!("清除","Clear")).clicked() {
                            d.profile.keys[i].clear();
                        }
                    });
                }
                ui.label(
                    egui::RichText::new(
                        t!("手动输入组合键，例如 Ctrl+Alt+G、Shift+F8 或 F9。留空即不绑定。","Enter Ctrl+Alt+G, Shift+F8 or F9. Leave blank for no shortcut."),
                    )
                    .size(12.)
                    .color(pal.dim),
                );
                ui.label(
                    egui::RichText::new(
                        t!("最小化后快捷键仍有效。退出后解除实时控制，保留数值和按键。","Hotkeys work in the tray. Exiting releases controls and saves preferences."),
                    )
                    .size(12.)
                    .color(pal.dim),
                );
                if d.critical {
                    ui.checkbox(&mut d.ack, t!("我了解限制系统组件可能影响系统连接","I understand that restricting system components may affect connectivity"));
                }
                if !d.error.is_empty() {
                    ui.colored_label(pal.block, &d.error);
                }
                ui.horizontal(|ui| {
                    save = ui.button(t!("保存并应用","Save and apply")).clicked();
                    if d.profile.seconds>0 {
                        start=ui.button(t!("保存并立即断网","Save and block now")).clicked();
                        save|=start;
                    }
                    cancel = ui.button(t!("取消","Cancel")).clicked();
                });
            });
        if save {
            match self.apply_editor(&d) {
                Ok(()) => {
                    if start {
                        self.change(vec![stable_id(&d.profile.path)], true, false, true);
                    }
                    return;
                }
                Err(e) => d.error = e,
            }
        }
        if !cancel {
            self.editor = Some(d)
        }
    }
    pub(super) fn poll_controls(&mut self, ctx: &egui::Context) {
        if !self.engine.rules.is_empty() {
            let deadline = self.engine.rules.values().filter_map(|r| r.until).min();
            let interval = Duration::from_millis(400);
            ctx.request_repaint_after(deadline.map_or(interval, |t| {
                t.saturating_duration_since(Instant::now()).min(interval)
            }));
        }
        if let Some(e) = self.engine.error() {
            self.rebuild();
            self.set_banner(Kind::Err, t!("实时控制已停止", "Live control stopped"), e);
        }
        while let Some((id, limit)) = self.keys.as_ref().and_then(|k| k.events.try_recv().ok()) {
            if !self.can_edit()
                || self.editor.is_some()
                || self.confirm.is_some()
                || !self.confirm_profiles.is_empty()
                || self.settings_open
            {
                self.toast(
                    Kind::Warn,
                    t!(
                        "任务进行中或设置窗口已打开，快捷键未执行",
                        "Busy or settings open. Hotkey skipped."
                    ),
                );
                continue;
            }
            let Some(p) = self.store.data.controls.get(&id).cloned() else {
                continue;
            };
            let Some(e) = self.entries.iter().find(|e| e.id == id) else {
                continue;
            };
            let key = norm_path(&p.path);
            if !limit {
                let block = !self.engine.rules.get(&key).is_some_and(|r| r.blocked);
                self.change(vec![id], block, false, true);
            } else {
                let mut next = self.engine.rules.clone();
                let r = next.entry(key.clone()).or_default();
                r.sync(&key, &self.groups);
                r.limit = !r.limit;
                r.rate = p.rate;
                let enabled = r.limit;
                if enabled
                    && e.tier
                        .needs_confirm(self.store.data.settings.confirm_system)
                {
                    self.edit(&id);
                    if let Some(d) = self.editor.as_mut() {
                        d.enabled = true;
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    continue;
                }
                match self.engine.apply(next) {
                    Ok(()) => self.toast(
                        Kind::Info,
                        tf!(
                            "{} · 限速{}",
                            "{} · Limits {}",
                            p.name,
                            if enabled {
                                t!("开启", "On")
                            } else {
                                t!("关闭", "Off")
                            }
                        ),
                    ),
                    Err(err) => self.set_banner(
                        Kind::Err,
                        t!("切换限速失败", "Could not toggle limits"),
                        err,
                    ),
                }
            }
            if self.confirm.is_some() || self.editor.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            }
        }
    }
}
