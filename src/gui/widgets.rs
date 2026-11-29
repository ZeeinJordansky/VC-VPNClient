//! Небольшие переиспользуемые элементы интерфейса и векторные иконки.

use super::theme::{Palette, strong};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Response, RichText, Sense, Stroke, Ui, Vec2, pos2, vec2};
use std::f32::consts::PI;

pub fn card<R>(ui: &mut Ui, p: &Palette, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn banner(ui: &mut Ui, fill: Color32, edge: Color32, text: &str) -> bool {
    let mut closed = false;
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, edge.gamma_multiply(0.5)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let w = (ui.available_width() - 34.0).max(50.0);
                ui.allocate_ui_with_layout(vec2(w, 0.0), egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true), |ui| {
                    ui.set_width(w);
                    ui.add(egui::Label::new(RichText::new(text).color(edge)).wrap());
                });
                if ui.add(egui::Button::new(RichText::new("×").size(18.0)).frame(false)).on_hover_text("Скрыть").clicked() {
                    closed = true;
                }
            });
        });
    closed
}

pub fn primary_button(ui: &mut Ui, p: &Palette, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(p.on_accent).font(strong(14.0)))
            .fill(p.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6)),
    )
}

pub fn danger_button(ui: &mut Ui, p: &Palette, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(p.danger).corner_radius(CornerRadius::same(6)))
}

pub fn small_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).size(13.0)).min_size(vec2(0.0, 26.0)))
}

pub fn page_header(ui: &mut Ui, p: &Palette, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).font(strong(24.0)).color(p.text));
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).color(p.muted));
    }
    ui.add_space(12.0);
}

pub fn section_label(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(2.0);
    ui.label(RichText::new(text.to_uppercase()).size(11.5).color(p.muted).font(strong(11.5)));
}

/// Сегментированный переключатель. Возвращает `true`, если значение изменилось.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, p: &Palette, value: &mut T, options: &[(T, &str)], enabled: bool) -> bool {
    let mut changed = false;
    egui::Frame::new()
        .fill(p.sidebar)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(3))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.horizontal(|ui| {
                for (v, label) in options {
                    let selected = *value == *v;
                    let text = if selected { RichText::new(*label).color(p.on_accent).font(strong(13.5)) } else { RichText::new(*label).color(p.muted).size(13.5) };
                    let btn = egui::Button::new(text)
                        .fill(if selected { p.accent } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6))
                        .min_size(vec2(120.0, 28.0));
                    if ui.add_enabled(enabled, btn).clicked() && !selected {
                        *value = *v;
                        changed = true;
                    }
                }
            });
        });
    changed
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    Off,
    Busy,
    On,
}

/// Большая круглая кнопка включения VPN.
pub fn power_button(ui: &mut Ui, p: &Palette, state: PowerState, diameter: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(diameter), Sense::click());
    let painter = ui.painter_at(rect.expand(4.0));
    let c = rect.center();
    let r = diameter / 2.0;
    let hovered = resp.hovered();
    let (ring, fill, icon) = match state {
        PowerState::On => (p.accent_strong, p.accent, p.on_accent),
        PowerState::Busy => (p.warn, p.surface, p.warn),
        PowerState::Off => (if hovered { p.accent } else { p.border }, if hovered { p.surface_hover } else { p.surface }, if hovered { p.accent } else { p.muted }),
    };
    painter.circle(c, r - 2.0, fill, Stroke::new(3.0, ring));
    if state == PowerState::On {
        painter.circle_stroke(c, r - 12.0, Stroke::new(1.5, p.on_accent.gamma_multiply(0.25)));
    }
    if state == PowerState::Busy {
        // Вращающаяся дуга — анимация только пока идёт подключение.
        let t = ui.input(|i| i.time) as f32;
        let start = t * 4.0;
        painter.add(egui::Shape::line(arc(c, r - 2.0, start, start + PI * 0.6, 24), Stroke::new(4.0, p.accent)));
        ui.ctx().request_repaint();
    }
    power_icon(&painter, c, r * 0.36, Stroke::new(r * 0.07, icon));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn arc(c: Pos2, r: f32, a0: f32, a1: f32, n: usize) -> Vec<Pos2> {
    (0..=n).map(|i| {
        let a = a0 + (a1 - a0) * i as f32 / n as f32;
        pos2(c.x + r * a.cos(), c.y + r * a.sin())
    }).collect()
}

pub fn power_icon(painter: &egui::Painter, c: Pos2, r: f32, stroke: Stroke) {
    // Дуга с разрывом сверху и вертикальная черта.
    painter.add(egui::Shape::line(arc(c, r, -PI / 2.0 + 0.75, 3.0 * PI / 2.0 - 0.75, 32), stroke));
    painter.line_segment([pos2(c.x, c.y - r * 1.25), pos2(c.x, c.y - r * 0.15)], stroke);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Power,
    Servers,
    Subscriptions,
    Logs,
    Settings,
}

pub fn draw_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = Stroke::new(1.6, color);
    let c = rect.center();
    let u = rect.width() / 16.0;
    match icon {
        Icon::Power => power_icon(painter, c + vec2(0.0, u), 5.5 * u, s),
        Icon::Servers => {
            for dy in [-4.5, 0.0, 4.5] {
                let y = c.y + dy * u;
                painter.line_segment([pos2(c.x - 3.0 * u, y), pos2(c.x + 6.5 * u, y)], s);
                painter.circle_filled(pos2(c.x - 6.0 * u, y), 1.3 * u, color);
            }
        }
        Icon::Subscriptions => {
            let o = pos2(c.x - 5.5 * u, c.y + 5.5 * u);
            painter.circle_filled(o, 1.6 * u, color);
            painter.add(egui::Shape::line(arc(o, 6.0 * u, -PI / 2.0, 0.0, 12), s));
            painter.add(egui::Shape::line(arc(o, 10.5 * u, -PI / 2.0, 0.0, 16), s));
        }
        Icon::Logs => {
            let r = Rect::from_center_size(c, vec2(10.0 * u, 13.0 * u));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            for dy in [-3.0, 0.0, 3.0] {
                let y = c.y + dy * u;
                painter.line_segment([pos2(r.left() + 2.5 * u, y), pos2(r.right() - 2.5 * u, y)], s);
            }
        }
        Icon::Settings => {
            for (dy, knob) in [(-4.0, 2.5), (0.0, -2.5), (4.0, 1.0)] {
                let y = c.y + dy * u;
                painter.line_segment([pos2(c.x - 6.5 * u, y), pos2(c.x + 6.5 * u, y)], s);
                painter.circle(pos2(c.x + knob * u, y), 1.8 * u, painter_bg(painter), s);
            }
        }
    }
}

fn painter_bg(painter: &egui::Painter) -> Color32 {
    painter.ctx().global_style().visuals.panel_fill
}

pub fn nav_item(ui: &mut Ui, p: &Palette, selected: bool, icon: Icon, label: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click());
    let painter = ui.painter();
    let bg = if selected { p.accent_soft } else if resp.hovered() { p.surface_hover } else { Color32::TRANSPARENT };
    painter.rect_filled(rect, CornerRadius::same(7), bg);
    if selected {
        painter.rect_filled(Rect::from_min_size(rect.left_top() + vec2(0.0, 9.0), vec2(3.0, 20.0)), CornerRadius::same(2), p.accent);
    }
    let color = if selected { p.accent } else { p.muted };
    let icon_rect = Rect::from_center_size(pos2(rect.left() + 24.0, rect.center().y), Vec2::splat(18.0));
    draw_icon(painter, icon_rect, icon, color);
    painter.text(
        pos2(rect.left() + 44.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        if selected { strong(14.0) } else { FontId::proportional(14.0) },
        if selected { p.text } else { p.muted },
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

pub fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} {}", UNITS[0]) } else { format!("{v:.1} {}", UNITS[i]) }
}

pub fn date_from_unix(ts: u64) -> String {
    let (y, m, d) = vc::logger::civil_from_days((ts / 86_400) as i64);
    format!("{d:02}.{m:02}.{y}")
}

pub fn ago(ts: u64) -> String {
    let now = vc::model::unix_now();
    let d = now.saturating_sub(ts);
    match d {
        0..=59 => "только что".into(),
        60..=3599 => format!("{} мин назад", d / 60),
        3600..=86_399 => format!("{} ч назад", d / 3600),
        _ => date_from_unix(ts),
    }
}

pub fn uptime(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

/// Скрывает секретную часть адреса подписки (токен в пути/параметрах).
pub fn mask_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            let has_more = u.path().len() > 1 || u.query().is_some();
            format!("{}://{}{}", u.scheme(), host, if has_more { "/•••" } else { "" })
        }
        Err(_) => "•••".into(),
    }
}

/// Размещает содержимое по центру строки. Ширина берётся с прошлого кадра,
/// поэтому первый кадр может быть смещён — egui сразу перерисует его.
pub fn centered_row<R>(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let key = egui::Id::unique(("vc-centered", id));
    let last: Option<f32> = ui.ctx().data(|d| d.get_temp(key));
    let avail = ui.available_width();
    let inner = ui.horizontal(|ui| {
        ui.add_space(((avail - last.unwrap_or(avail)) / 2.0).max(0.0));
        ui.scope(add)
    });
    let w = inner.inner.response.rect.width();
    if last.is_none_or(|l| (l - w).abs() > 0.5) {
        ui.ctx().data_mut(|d| d.insert_temp(key, w));
        ui.ctx().request_discard("centering");
    }
    inner.inner.inner
}
