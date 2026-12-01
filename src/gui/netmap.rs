//! Отрисовка точечной карты мира с маркерами «вы» и «выход VPN».
//!
//! Карта статична: рисуется только при перерисовке окна (по событию или раз в
//! секунду при активном таймере сеанса), анимаций и отдельного таймера нет.

use super::theme::Palette;
use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, Sense, Shape, Stroke, Ui, epaint::QuadraticBezierShape, pos2, vec2};
use vc::worldmap;

pub struct Marker {
    pub lat: f64,
    pub lon: f64,
    pub label: String,
    pub primary: bool,
}

/// Один раз строит альфа-текстуру карты. При прокрутке интерфейс рисует
/// один textured quad вместо нескольких тысяч отдельных графических фигур.
pub fn load_texture(ctx: &egui::Context) -> egui::TextureHandle {
    const WIDTH: usize = 960;
    const HEIGHT: usize = 376;
    const SCALE: f32 = 4.0;
    const DOT_RADIUS: f32 = 2.7;

    let mut pixels = vec![Color32::TRANSPARENT; WIDTH * HEIGHT];
    for (col, row) in worldmap::land_cells() {
        let center_x = ((col as f32 + 0.5) * SCALE).round() as i32;
        let center_y = ((row as f32 + 0.5) * SCALE).round() as i32;
        for dy in -3..=3 {
            for dx in -3..=3 {
                let x = center_x + dx;
                let y = center_y + dy;
                if x < 0 || y < 0 || x >= WIDTH as i32 || y >= HEIGHT as i32 {
                    continue;
                }
                let distance = ((dx * dx + dy * dy) as f32).sqrt();
                let alpha = ((DOT_RADIUS + 0.5 - distance).clamp(0.0, 1.0) * 255.0).round() as u8;
                if alpha > 0 {
                    pixels[y as usize * WIDTH + x as usize] =
                        Color32::from_rgba_unmultiplied(255, 255, 255, alpha);
                }
            }
        }
    }

    let image = egui::ColorImage::new([WIDTH, HEIGHT], pixels);
    ctx.load_texture("vc-world-map", image, egui::TextureOptions::LINEAR)
}

/// Рисует карту шириной `width`; высота определяется пропорциями сетки.
pub fn show(ui: &mut Ui, p: &Palette, width: f32, markers: &[Marker], texture: &egui::TextureHandle) {
    let height = (width / worldmap::aspect()).round();
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter_at(rect.expand(2.0));
    let land = if p.bg.r() < 128 { Color32::from_rgb(0x3A, 0x47, 0x4E) } else { Color32::from_rgb(0xB9, 0xC4, 0xC9) };
    let to_pos = |lat: f64, lon: f64| -> Pos2 {
        let (x, y) = worldmap::project(lat, lon);
        pos2(rect.left() + x * rect.width(), rect.top() + y * rect.height())
    };

    painter.image(
        texture.id(),
        rect,
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        land,
    );

    // Дуга «вы → выход VPN» — по квадратичной кривой, приподнятой над прямой.
    let home = markers.iter().find(|m| !m.primary);
    let exit = markers.iter().find(|m| m.primary);
    if let (Some(a), Some(b)) = (home, exit) {
        let pa = to_pos(a.lat, a.lon);
        let pb = to_pos(b.lat, b.lon);
        let dist = pa.distance(pb);
        if dist > 6.0 {
            let mid = pa + (pb - pa) * 0.5;
            let ctrl = pos2(mid.x, (mid.y - dist * 0.35).max(rect.top() + 4.0));
            painter.add(Shape::QuadraticBezier(QuadraticBezierShape::from_points_stroke(
                [pa, ctrl, pb],
                false,
                Color32::TRANSPARENT,
                Stroke::new(1.6, p.accent.gamma_multiply(0.85)),
            )));
        }
    }

    let font = FontId::proportional(11.5);
    let mut label_rects: Vec<Rect> = Vec::new();
    // Сначала вторичный маркер, затем основной — основной рисуется поверх.
    let mut ordered: Vec<&Marker> = markers.iter().collect();
    ordered.sort_by_key(|m| m.primary);
    for m in ordered {
        let pos = to_pos(m.lat, m.lon);
        let (color, r) = if m.primary { (p.accent, 4.5) } else { (p.muted, 3.5) };
        painter.circle_filled(pos, r + 5.0, color.gamma_multiply(0.18));
        painter.circle_filled(pos, r, color);
        painter.circle_stroke(pos, r, Stroke::new(1.5, p.surface));

        if m.label.is_empty() {
            continue;
        }
        let galley = painter.layout_no_wrap(m.label.clone(), font.clone(), p.text);
        let size = galley.size() + vec2(10.0, 4.0);
        // Подпись справа от точки; у правого края — слева; при наложении — ниже.
        let mut anchor = pos2(pos.x + r + 6.0, pos.y - size.y / 2.0);
        if anchor.x + size.x > rect.right() {
            anchor.x = pos.x - r - 6.0 - size.x;
        }
        let mut lr = Rect::from_min_size(anchor, size);
        if label_rects.iter().any(|o| o.intersects(lr)) {
            lr = lr.translate(vec2(0.0, size.y + 2.0));
        }
        lr = lr.translate(vec2(0.0, (rect.top() - lr.top()).max(0.0) + (rect.bottom() - lr.bottom()).min(0.0)));
        painter.rect_filled(lr, 4.0, p.surface.gamma_multiply(0.92));
        painter.rect_stroke(lr, 4.0, Stroke::new(1.0, if m.primary { p.accent.gamma_multiply(0.6) } else { p.border }), egui::StrokeKind::Inside);
        painter.text(lr.center(), Align2::CENTER_CENTER, &m.label, font.clone(), p.text);
        label_rects.push(lr);
    }
}
