//! v5 design system: solid white/cream cards, one cyan accent, no
//! gradients, no glass blur. Tokens come from
//! `launcher-redesign-reference-v5.html` (approved 2026-12-02).

use egui::{
    Color32, CornerRadius, FontId, Frame, Margin, Response, RichText, Shadow, Stroke,
    TextureHandle, TextureOptions, Ui, Vec2,
};
use std::path::Path;

// ---- v5 tokens (see the mockup :root) ----
pub const INK: Color32 = Color32::from_rgb(0x2B, 0x2D, 0x42);
pub const SLATE: Color32 = Color32::from_rgb(0x5F, 0x68, 0x75);
pub const LINE: Color32 = Color32::from_rgb(0xE5, 0xE7, 0xEB);
/// The accent token is named "yellow" in the mockup but holds the cyan value.
pub const ACCENT: Color32 = Color32::from_rgb(0x22, 0xD3, 0xEE);
pub const ACCENT_DEEP: Color32 = Color32::from_rgb(0x0E, 0x74, 0x90);
pub const TEAL: Color32 = Color32::from_rgb(0x0E, 0xA5, 0xE9);
pub const TEAL_TEXT: Color32 = Color32::from_rgb(0x03, 0x69, 0xA1);
pub const GREEN: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const ONLINE_TEXT: Color32 = Color32::from_rgb(0x0E, 0x7A, 0x4C);
pub const OFFLINE_RED: Color32 = Color32::from_rgb(0xE8, 0x68, 0x64);
pub const CARD: Color32 = Color32::WHITE;
pub const INPUT: Color32 = Color32::from_rgb(0xF3, 0xF4, 0xF6);
pub const TOGGLE_OFF: Color32 = Color32::from_rgb(0xD1, 0xD5, 0xDB);
pub const ART_FALLBACK: Color32 = Color32::from_rgb(0xBF, 0xE3, 0xF0);
pub const WHITE_96: Color32 = Color32::from_rgba_unmultiplied_const(255, 255, 255, 245);
pub const WHITE_95: Color32 = Color32::from_rgba_unmultiplied_const(255, 255, 255, 242);

/// Light visuals for v5: white cards over the key art, ink text.
/// Panels are transparent so the artwork shows through; the cards
/// themselves are drawn as solid white frames.
pub fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::light();
    v.panel_fill = egui::Color32::TRANSPARENT;
    v.window_fill = CARD;
    v.override_text_color = Some(INK);
    v
}

/// Load the key art (or a custom background) as a texture.
/// The bundled art is a JPEG, so the `image` crate needs the `jpeg` feature.
pub fn load_background(ctx: &egui::Context, custom: Option<&Path>) -> Option<TextureHandle> {
    let bytes = custom
        .and_then(|path| std::fs::read(path).ok())
        .or_else(|| Some(include_bytes!("../assets/keyart-overfield.jpg").to_vec()))?;
    let image = image::load_from_memory(&bytes).ok()?.to_rgba8();
    let (width, height) = image.dimensions();
    let pixels = image.into_raw();
    Some(ctx.load_texture(
        "overfield-keyart",
        egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], &pixels),
        TextureOptions::LINEAR,
    ))
}

/// Paint the key art cover-fit over the whole window. No scrim: the
/// artwork stays fully visible and the UI lives on solid white cards.
pub fn paint_background(ui: &Ui, texture: Option<&TextureHandle>) {
    let rect = ui.max_rect();
    let painter = ui.painter();
    if let Some(texture) = texture {
        let size = texture.size();
        let (tw, th) = (size[0] as f32, size[1] as f32);
        let (rw, rh) = (rect.width(), rect.height());
        let scale = (rw / tw).max(rh / th);
        let (uv_w, uv_h) = (rw / (tw * scale), rh / (th * scale));
        let uv = egui::Rect::from_min_max(
            egui::pos2((1.0 - uv_w) / 2.0, (1.0 - uv_h) / 2.0),
            egui::pos2((1.0 + uv_w) / 2.0, (1.0 + uv_h) / 2.0),
        );
        painter.image(texture.id(), rect, uv, Color32::WHITE);
    } else {
        painter.rect_filled(rect, CornerRadius::ZERO, ART_FALLBACK);
    }
}

/// The single white card used for every panel and modal.
pub fn card_frame() -> Frame {
    Frame {
        inner_margin: Margin::same(24),
        outer_margin: Margin::ZERO,
        corner_radius: CornerRadius::same(12),
        shadow: Shadow {
            offset: [0, 12],
            blur: 28,
            spread: 0,
            color: Color32::from_black_alpha(36),
        },
        fill: CARD,
        stroke: Stroke::new(1.0, LINE),
    }
}

/// Panel heading (mockup `.panel h2`): 23px, 900, ink.
pub fn section_title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(23.0).strong().color(INK));
}

/// Panel sub-text (mockup `.p-sub`): 13.5px, slate.
pub fn panel_sub(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.5).color(SLATE));
}

/// The input box alone (grey rounded field, accent border on focus).
pub fn input_box(ui: &mut Ui, value: &mut String, password: bool, hint: &str) -> Response {
    let frame_resp = Frame {
        inner_margin: Margin {
            left: 14,
            right: 14,
            top: 11,
            bottom: 11,
        },
        outer_margin: Margin::ZERO,
        corner_radius: CornerRadius::same(10),
        shadow: Shadow::NONE,
        fill: INPUT,
        stroke: Stroke::NONE,
    }
    .show(ui, |ui| {
        ui.add(
            egui::TextEdit::singleline(value)
                .password(password)
                .hint_text(hint)
                .font(FontId::proportional(15.0))
                .desired_width(f32::INFINITY),
        )
    });
    let resp = frame_resp.inner;
    if resp.has_focus() {
        ui.painter().rect_stroke(
            frame_resp.response.rect,
            CornerRadius::same(10),
            Stroke::new(1.0, ACCENT),
            egui::StrokeKind::Middle,
        );
    }
    resp
}

/// A labelled text field (mockup `.field`): label above, grey rounded
/// input, accent border while focused, white while focused.
pub fn text_field(
    ui: &mut Ui,
    label: &str,
    value: &mut String,
    password: bool,
    hint: &str,
) -> Response {
    ui.add_space(16.0);
    ui.label(RichText::new(label).size(12.5).strong().color(INK));
    ui.add_space(6.0);
    input_box(ui, value, password, hint)
}

/// A bare input box with no label (e.g. the server search field).
pub fn bare_field(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    input_box(ui, value, false, hint)
}

/// Full-width pill button, 48px tall (mockup `.btn`).
fn pill_button(ui: &mut Ui, text: &str, fill: Color32, text_color: Color32) -> Response {
    ui.add_sized(
        [ui.available_width(), 48.0],
        egui::Button::new(RichText::new(text).size(16.0).strong().color(text_color))
            .fill(fill)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(24)),
    )
}

/// Primary CTA: solid cyan, dark bold text (mockup `.btn-yellow`).
pub fn accent_button(ui: &mut Ui, text: &str) -> Response {
    ui.add_space(20.0);
    pill_button(ui, text, ACCENT, INK)
}

/// Secondary action: white, 1px line border, dark text (mockup `.btn-ghost`).
pub fn ghost_button(ui: &mut Ui, text: &str) -> Response {
    ui.add_space(12.0);
    pill_button(ui, text, CARD, INK)
}

/// Dark action: solid charcoal, white text (mockup `.btn-dark`).
pub fn dark_button(ui: &mut Ui, text: &str) -> Response {
    ui.add_space(20.0);
    pill_button(ui, text, INK, Color32::WHITE)
}

/// Small inline button for rows and dialogs: white, 1px line border.
pub fn small_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.5).strong().color(INK))
            .fill(CARD)
            .stroke(Stroke::new(1.0, LINE))
            .corner_radius(CornerRadius::same(8)),
    )
}

/// Toggle switch, 46x26 (mockup `.toggle`): on = deep cyan, knob right;
/// off = grey, knob left.
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(46.0, 26.0), egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
    }
    let painter = ui.painter();
    let bg = if *on { ACCENT_DEEP } else { TOGGLE_OFF };
    painter.rect_filled(rect, CornerRadius::same(13), bg);
    let knob_x = if *on {
        rect.max.x - 3.0 - 10.0
    } else {
        rect.min.x + 3.0 + 10.0
    };
    painter.circle_filled(egui::pos2(knob_x, rect.center().y), 10.0, Color32::WHITE);
    resp
}

/// Small status dot (mockup `.gdot`): 9px, green when online, red when not.
pub fn dot(ui: &mut Ui, online: bool, radius: f32) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::splat(radius * 2.0 + 2.0), egui::Sense::hover());
    let color = if online { GREEN } else { OFFLINE_RED };
    ui.painter().circle_filled(rect.center(), radius, color);
}

/// A key/value row (mockup `.kv`): slate label left, ink value right.
pub fn kv_row(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(14.0).color(SLATE));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(value).size(14.0).strong().color(INK));
        });
    });
}

/// A teal link (mockup `.linkrow a`, `.backlink`).
pub fn link(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.5).strong().color(TEAL_TEXT)).frame(false),
    )
}
