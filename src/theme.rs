//! 视觉令牌 + 主题。
//!
//! 圆角按层级分档，全项目只从这几个常量取值，避免各处半径漂移：
//! * `R_XS` 小控件（勾选框、行内小标签）
//! * `R_SM` 标准控件（按钮、输入框、下拉、行内按钮）
//! * `R_MD` 卡片与列表行、菜单弹层
//! * `R_LG` 窗口与弹窗
//! * 胶囊 = 自身高度的一半（见 `widgets::pill`）

use eframe::egui::{self, Color32, Rounding, Stroke, Vec2};

pub const R_XS: f32 = 6.0;
pub const R_SM: f32 = 14.0;
pub const R_MD: f32 = 20.0;
pub const R_LG: f32 = 22.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "暗色",
            Self::Light => "亮色",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,
    /// 窗口主背景
    pub bg: Color32,
    /// 面板 / 卡片底
    pub panel: Color32,
    /// 控件底（按钮、输入框、列表行）
    pub card: Color32,
    pub card_hover: Color32,
    /// 隔行底色（与 card 差异极小，避免出现方块条纹）
    pub row_alt: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub border: Color32,
    pub ok: Color32,
    pub block: Color32,
    pub warn: Color32,
    pub accent: Color32,
    /// 胶囊底
    pub chip: Color32,
    /// 选中行底色
    pub selection: Color32,
}

pub fn palette(mode: ThemeMode) -> Palette {
    let rgb = Color32::from_rgb;
    let tint = Color32::from_rgba_unmultiplied;
    match mode {
        ThemeMode::Dark => Palette {
            dark: true,
            bg: rgb(10, 19, 40),
            panel: rgb(26, 39, 63),
            card: Color32::from_rgba_premultiplied(14, 17, 21, 21),
            card_hover: Color32::from_rgba_premultiplied(26, 32, 40, 40),
            row_alt: Color32::from_white_alpha(7),
            text: rgb(247, 250, 255),
            dim: rgb(181, 201, 225),
            border: Color32::from_white_alpha(28),
            ok: rgb(98, 239, 192),
            block: rgb(255, 147, 157),
            warn: rgb(255, 206, 127),
            accent: rgb(130, 212, 255),
            chip: tint(8, 21, 49, 95),
            selection: tint(50, 161, 248, 58),
        },
        ThemeMode::Light => Palette {
            dark: false,
            bg: rgb(215, 232, 255),
            panel: rgb(246, 250, 255),
            card: Color32::from_rgba_premultiplied(112, 112, 112, 112),
            card_hover: Color32::from_rgba_premultiplied(210, 210, 210, 210),
            row_alt: Color32::from_white_alpha(26),
            text: rgb(17, 36, 68),
            dim: rgb(65, 86, 116),
            border: Color32::from_rgba_premultiplied(10, 19, 32, 52),
            ok: rgb(0, 109, 81),
            block: rgb(176, 34, 58),
            warn: rgb(132, 75, 10),
            accent: rgb(0, 89, 190),
            chip: Color32::from_rgba_premultiplied(9, 14, 22, 28),
            selection: tint(45, 143, 252, 43),
        },
    }
}

/// 平滑色场与两道弧形光带，按窗口尺寸缩放。网格只在重绘时生成。
pub fn backdrop(ctx: &egui::Context, p: &Palette) {
    use egui::{pos2, Mesh};
    let rect = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    let mut mesh = Mesh::default();
    let (w, h) = (56, 38);
    let cursor = ctx.pointer_hover_pos().unwrap_or(rect.center());
    for j in 0..=h {
        for i in 0..=w {
            let x = i as f32 / w as f32;
            let y = j as f32 / h as f32;
            let glow = |u: f32, v: f32| (-u * u - v * v).exp();
            let a = glow((x - 0.08) * 3.1, (y - 0.04) * 3.7);
            let b = glow((x - 0.84) * 3.4, (y - 0.26) * 3.0);
            let c = glow((x - 0.35) * 2.7, (y - 0.98) * 3.8);
            let d = glow(
                (y - 0.82 + 0.69 * x + 0.15 * (x * 6.0).sin()) * 6.2,
                (x - 0.5) * 1.6,
            );
            let color = if p.dark {
                Color32::from_rgb(
                    (9. + 6. * a + 65. * b + 8. * c + 3. * d) as u8,
                    (20. + 68. * a + 26. * b + 33. * c + 52. * d) as u8,
                    (44. + 89. * a + 105. * b + 75. * c + 74. * d) as u8,
                )
            } else {
                Color32::from_rgb(
                    (221. - 86. * a + 12. * b - 47. * c - 60. * d) as u8,
                    (234. + 4. * a - 49. * b - 21. * c - 3. * d) as u8,
                    (250. + 5. * a + 4. * b) as u8,
                )
            };
            let pos = pos2(
                rect.left() + x * rect.width(),
                rect.top() + y * rect.height(),
            );
            let shine = glow((pos.x - cursor.x) / 200., (pos.y - cursor.y) / 130.);
            mesh.colored_vertex(
                pos,
                color
                    .lerp_to_gamma(p.accent, (a * 0.09 + b * 0.05 + c * 0.08).min(0.16))
                    .lerp_to_gamma(Color32::WHITE, shine * if p.dark { 0.12 } else { 0.3 }),
            );
            if i < w && j < h {
                let q = j * (w + 1) + i;
                mesh.add_triangle(q, q + 1, q + w + 1);
                mesh.add_triangle(q + 1, q + w + 2, q + w + 1);
            }
        }
    }
    painter.add(mesh);
    // 光带边缘用渐隐的曲线描绘，透过面板可见。
    for k in 0..3 {
        let pts = (0..=120)
            .map(|i| {
                let x = i as f32 / 120.;
                let y = 0.82 - 0.69 * x - 0.15 * (x * 6.).sin() + k as f32 * 0.045;
                pos2(
                    rect.left() + x * rect.width(),
                    rect.top() + y * rect.height(),
                )
            })
            .collect();
        painter.add(egui::Shape::line(
            pts,
            Stroke::new(1.5_f32, Color32::from_rgba_premultiplied(5, 5, 5, 1)),
        ));
    }
}

pub fn glass(p: &Palette) -> egui::Frame {
    egui::Frame::none()
        .fill(if p.dark {
            Color32::from_rgba_unmultiplied(11, 24, 48, 142)
        } else {
            Color32::from_rgba_premultiplied(136, 140, 148, 148)
        })
        .stroke(Stroke::new(
            1_f32,
            Color32::from_white_alpha(if p.dark { 44 } else { 219 }),
        ))
        .rounding(R_LG)
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0., 6.),
            blur: 18.,
            spread: 0.,
            color: Color32::from_rgba_unmultiplied(4, 21, 57, if p.dark { 45 } else { 22 }),
        })
        .inner_margin(egui::Margin::symmetric(16., 12.))
}

/// 把圆角与配色一次性写进 `Context` 的 Style。
pub fn tinted(rgb: [u8; 3]) -> Palette {
    let mut p = palette(ThemeMode::Light);
    let [r, g, b] = rgb;
    let color = Color32::from_rgb(r, g, b);
    let mut accent = color;
    // Preserve readability even if the user picks a very light tint.
    while accent.to_normalized_gamma_f32()[0] * 0.21
        + accent.to_normalized_gamma_f32()[1] * 0.72
        + accent.to_normalized_gamma_f32()[2] * 0.07
        > 0.46
    {
        accent = accent.lerp_to_gamma(Color32::BLACK, 0.1);
    }
    p.accent = accent;
    p.selection = Color32::from_rgba_unmultiplied(r, g, b, 40);
    p
}
pub fn apply(ctx: &egui::Context, p: Palette) {
    let mut style = (*ctx.style()).clone();
    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg;
    visuals.window_fill = p.panel;
    visuals.extreme_bg_color = p.card;
    visuals.faint_bg_color = p.row_alt;
    visuals.code_bg_color = p.card;
    visuals.override_text_color = Some(p.text);

    // 圆角：窗口最大、菜单次之；控件级在下面统一设置
    visuals.window_rounding = Rounding::same(R_LG);
    visuals.menu_rounding = Rounding::same(R_MD);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 10.0),
        blur: 30.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if p.dark { 110 } else { 38 }),
    };
    visuals.popup_shadow = visuals.window_shadow;

    visuals.selection.bg_fill = p.selection;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.block;

    // 所有交互态共用同一个 R_SM：悬停/按下/禁用/选中都是同一副圆角轮廓
    for w in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        w.rounding = Rounding::same(R_SM);
        w.expansion = 0.0;
    }

    visuals.widgets.noninteractive.bg_fill = p.panel;
    visuals.widgets.noninteractive.weak_bg_fill = p.panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);

    visuals.widgets.inactive.bg_fill = p.card;
    visuals.widgets.inactive.weak_bg_fill = p.card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);

    visuals.widgets.hovered.bg_fill = p.card_hover;
    visuals.widgets.hovered.weak_bg_fill = p.card_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);

    visuals.widgets.active.bg_fill = p.card_hover;
    visuals.widgets.active.weak_bg_fill = p.card_hover;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);

    visuals.widgets.open.bg_fill = p.card_hover;
    visuals.widgets.open.weak_bg_fill = p.card_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text);

    style.visuals = visuals;
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.));
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size = Vec2::new(44.0, 26.0);
    style.spacing.icon_width = 16.0;
    style.spacing.icon_width_inner = 10.0;
    let active = if p.dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(active);
    ctx.set_style_of(active, style);
}
