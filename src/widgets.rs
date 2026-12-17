//! 圆角控件。
//!
//! egui 0.29 的 Checkbox 方框、`RichText::background_color` 都是纯方角矩形，
//! 而需求要求胶囊 / 勾选框 / 输入框在任何状态下都保持圆角轮廓，
//! 所以这三个控件在这里自绘：圆角半径只从 `theme` 的档位取。

use eframe::egui::{self, Color32, Rect, Response, Rounding, Sense, Stroke, Ui, Vec2};

use crate::theme::{Palette, R_MD, R_XS};

/// 胶囊：半径 = 高度的一半，宽度随笔内容自适应。
pub fn pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, size: f32) -> Response {
    let font = egui::FontId::proportional(size);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let pad = Vec2::new(9.0, 3.0);
    let desired = galley.size() + pad * 2.0;
    let (rect, response) = ui.allocate_exact_size(desired, Sense::hover());
    paint_pill(ui, rect, galley, bg);
    response
}

fn paint_pill(ui: &Ui, rect: Rect, galley: std::sync::Arc<egui::Galley>, bg: Color32) {
    let radius = Rounding::same(rect.height() * 0.5);
    ui.painter().rect_filled(rect, radius, bg);
    let pos = egui::pos2(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().galley(pos, galley, Color32::WHITE);
}

/// 圆角勾选框（自动分配 18×18 空间）。
pub fn checkbox(
    ui: &mut Ui,
    salt: impl std::hash::Hash,
    checked: &mut bool,
    enabled: bool,
) -> Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
    checkbox_at(ui, rect, salt, checked, enabled)
}

/// 圆角勾选框（固定矩形，列表行内使用，保证点击热区与行高不被改变）。
pub fn checkbox_at(
    ui: &mut Ui,
    rect: Rect,
    salt: impl std::hash::Hash,
    checked: &mut bool,
    enabled: bool,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let mut response = ui.interact(rect, ui.id().with(salt), sense);

    if enabled && response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }

    let p = palette(ui);
    let (fill, stroke) = if !enabled {
        (p.card, Stroke::new(1.0_f32, p.border))
    } else if *checked {
        (p.accent, Stroke::new(1.0_f32, p.accent))
    } else if response.hovered() {
        (p.card_hover, Stroke::new(1.0_f32, p.accent))
    } else {
        (p.card, Stroke::new(1.0_f32, p.border))
    };

    let box_rect = Rect::from_center_size(rect.center(), Vec2::splat(18.0));
    ui.painter()
        .rect(box_rect, Rounding::same(R_XS), fill, stroke);

    if *checked {
        let c = box_rect.center();
        let points = vec![
            c + Vec2::new(-4.4, 0.2),
            c + Vec2::new(-1.4, 3.2),
            c + Vec2::new(4.6, -3.6),
        ];
        ui.painter().add(egui::Shape::line(
            points,
            Stroke::new(2.0_f32, Color32::WHITE),
        ));
    }

    response
}

/// 圆角输入框：自绘背景 + 无边框 TextEdit 叠在上面。
pub fn text_input(ui: &mut Ui, text: &mut String, hint: &str, width: f32) -> Response {
    let p = palette(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 36.), Sense::hover());
    let bg = ui.painter().add(egui::Shape::Noop);
    let center = rect.left_center() + egui::vec2(18., -1.);
    let pen = Stroke::new(1.6_f32, p.dim);
    ui.painter().circle_stroke(center, 5.5, pen);
    ui.painter().line_segment(
        [center + egui::vec2(4., 4.), center + egui::vec2(8., 8.)],
        pen,
    );
    let mut field = rect.shrink2(egui::vec2(8., 4.));
    field.min.x += 24.;
    field.max.x -= 24.;
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(field)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let response = child.add(
        egui::TextEdit::singleline(text)
            .id_salt("search")
            .frame(false)
            .hint_text(egui::RichText::new(hint).color(p.dim))
            .desired_width(field.width()),
    );
    let focus = response.has_focus();
    ui.painter().set(
        bg,
        egui::Shape::rect_filled(rect, 18., if focus { p.card_hover } else { p.card }),
    );
    ui.painter().rect_stroke(
        rect,
        18.,
        Stroke::new(1_f32, if focus { p.accent } else { p.border }),
    );
    if !text.is_empty() {
        let c = rect.right_center() - egui::vec2(17., 0.);
        let clear = ui.interact(
            Rect::from_center_size(c, Vec2::splat(24.)),
            ui.id().with("clear_search"),
            Sense::click(),
        );
        ui.painter().circle_filled(c, 8., p.chip);
        for dy in [-3., 3.] {
            let v = egui::vec2(3., dy);
            ui.painter().line_segment([c - v, c + v], pen);
        }
        if clear.on_hover_text("清除搜索").clicked() {
            text.clear();
            response.request_focus();
        }
    }
    response
}

/// 可点击的胶囊开关，滑块跟随规则状态。
pub fn switch(ui: &mut Ui, rect: Rect, id: &str, on: bool, enabled: bool, p: &Palette) -> Response {
    let uid = ui.id().with(("block", id));
    let response = ui.interact(
        rect,
        uid,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let t = ui.ctx().animate_bool_with_time(uid, on, 0.16);
    let track = Rect::from_center_size(rect.center(), egui::vec2(43., 24.));
    let off = if p.dark {
        Color32::from_white_alpha(50)
    } else {
        Color32::from_rgba_unmultiplied(54, 76, 107, 73)
    };
    let fill = if on {
        Color32::from_rgb(232, 69, 94)
    } else {
        off
    };
    let outline = if enabled && (response.hovered() || response.has_focus()) {
        p.accent
    } else {
        p.border
    };
    ui.painter()
        .rect(track, 12., fill, Stroke::new(1_f32, outline));
    let c = track.left_center() + egui::vec2(12. + 19. * t, 0.);
    ui.painter()
        .circle_filled(c + egui::vec2(0., 1.), 10., Color32::from_black_alpha(35));
    ui.painter().circle_filled(c, 9.6, Color32::WHITE);
    response
}

/// 卡片外壳：统一 R_MD 圆角 + 细边框 + 内边距。
pub fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::default()
        .fill(p.panel)
        .rounding(Rounding::same(R_MD))
        .stroke(Stroke::new(1.0_f32, p.border))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
}

/// 从当前上下文的视觉风格反推调色板（自绘控件用）。
pub fn palette(ui: &Ui) -> Palette {
    let mode = if ui.visuals().dark_mode {
        crate::theme::ThemeMode::Dark
    } else {
        crate::theme::ThemeMode::Light
    };
    crate::theme::palette(mode)
}
